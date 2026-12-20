// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

func defaultConfigPath() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(dir) {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return ""
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "lugh", "config.yaml")
}

// loadCLIConfig reports whether a file was loaded, even if it lists no
// identities. An explicit -config= disables discovery.
func loadCLIConfig(path string, explicit bool) (parsedConfig, bool, error) {
	if !explicit {
		path = defaultConfigPath()
	}
	if path != "" {
		cfg, err := loadConfig(path)
		if err == nil {
			return cfg, true, nil
		}
		if explicit || !errors.Is(err, os.ErrNotExist) {
			return parsedConfig{}, false, fmt.Errorf("%s: %w", path, err)
		}
	}
	return parsedConfig{Slots: defaultSlotConfig()}, false, nil
}

// Run starts the command-line agent.
func Run() {
	flag.Usage = func() {
		fmt.Fprint(os.Stderr, cliUsageIntro)
		if hardwarePQEnabled {
			fmt.Fprintf(os.Stderr, "\t\t%s\n", experimentalHardwarePQ)
		}
		fmt.Fprint(os.Stderr, cliUsageDetails)
	}

	socketPath := flag.String("l", "", cliHelpSocket)
	configPath := flag.String("config", "", cliHelpConfig)
	resetFlag := flag.Bool("really-delete-all-piv-keys", false, cliHelpReset)
	setupFlag := flag.Bool("setup", false, cliHelpSetup)
	dumpFlag := flag.Bool("dump", false, cliHelpDump)
	storageFlag := flag.Bool("storage", false, cliHelpStorage)
	verifyPath := flag.String("verify-attestation", "", cliHelpVerify)
	publicKeysPath := flag.String("public-keys", "", cliHelpPublicKeys)
	quietFlag := flag.Bool("q", false, cliHelpQuiet)
	flag.Parse()

	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(1)
	}

	visited := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	verifyRequested := visited["verify-attestation"] || visited["public-keys"]
	if *storageFlag && (verifyRequested || *setupFlag || *dumpFlag || visited["l"] || visited["config"]) {
		log.Fatal(cliStorageConflict)
	}
	if verifyRequested {
		log.SetFlags(0)
		if *verifyPath == "" || *publicKeysPath == "" {
			log.Fatal(cliVerifyNeedsBothPaths)
		}
		if *setupFlag || *dumpFlag || visited["l"] || visited["really-delete-all-piv-keys"] {
			log.Fatal(cliVerifyConflict)
		}
	}
	if *setupFlag && *dumpFlag {
		log.Fatalln(cliSetupDumpConflict)
	}
	if !*setupFlag && visited["really-delete-all-piv-keys"] {
		log.Fatalln(cliResetRequiresSetup)
	}
	if *resetFlag && visited["config"] {
		log.Fatal(cliResetConflict)
	}

	if *quietFlag {
		quietNotify = true
	}

	defer wslDetachLastConnectedBusID()
	if *storageFlag {
		log.SetFlags(0)
		if err := runPIVStorage(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *resetFlag {
		log.SetFlags(0)
		yk := connectForSetup()
		defer yk.Close()
		runReset(yk)
		fmt.Println(cliResetComplete)
		return
	}

	// Setup loads config only after attempting recovery.
	var cfg parsedConfig
	if !*setupFlag {
		if !*dumpFlag && !verifyRequested && *socketPath == "" {
			flag.Usage()
			os.Exit(1)
		}
		var err error
		cfg, _, err = loadCLIConfig(*configPath, visited["config"])
		if err != nil {
			log.Fatalln(cliConfigLoadFailed, err)
		}
	}

	if verifyRequested {
		if !cfg.Attestation {
			log.Fatal(cliVerifyNeedsAttestation)
		}
		if err := verifyAttestations(*verifyPath, *publicKeysPath, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}

	memoryErr := protectPQMemory()

	if *dumpFlag {
		log.SetFlags(0)
		if err := runDumpWithClient(nil, cfg, os.Stdout); err != nil {
			log.Fatal(err)
		}
	} else if *setupFlag {
		log.SetFlags(0)
		if err := runSetupWithClient(nil, *configPath, visited["config"], nil); err != nil {
			if errors.Is(err, errSetupPINBlocked) {
				wslDetachLastConnectedBusID()
				os.Exit(1)
			}
			log.Fatal(err)
		}
	} else {
		if memoryErr != nil {
			log.Printf(daemonSwapWarning, memoryErr)
		}
		runAgent(*socketPath, cfg)
	}
}

// runDumpWithClient prints the configured identities; a nil client uses PC/SC.
func runDumpWithClient(client *piv.Client, cfg parsedConfig, out io.Writer) error {
	yk, err := openYKWithClient(client)
	if err != nil {
		return fmt.Errorf("%s %w", setupMsgConnectFailed, err)
	}
	defer yk.Close()
	layout, err := resolveRuntimeLayout(yk, cfg)
	if err != nil {
		return err
	}
	return printKeys(out, yk, layout.slots, cfg.Attestation, layout.serial, layout.index)
}

// errSetupPINBlocked reports that setup stopped after printing the lockout notice.
var errSetupPINBlocked = errors.New("PIN blocked")

// runSetupWithClient runs -setup; a nil client uses PC/SC and nil sio uses the terminal.
func runSetupWithClient(client *piv.Client, cfgPath string, explicitCfg bool, sio *setupIO) error {
	yk, err := openYKWithClient(client)
	if err != nil {
		return fmt.Errorf("%s %w", setupMsgConnectFailed, err)
	}
	card := &setupDevice{YubiKey: yk, client: client, io: sio}
	defer card.Close()
	if isYKPINBlocked(yk) {
		printPINLockout(card.errOut())
		return errSetupPINBlocked
	}
	if recovered, err := resumeSetup(card); err != nil {
		return err
	} else if recovered {
		return nil
	}
	cfg, hasConfigFile, err := loadCLIConfig(cfgPath, explicitCfg)
	if err != nil {
		return fmt.Errorf("%s %w", cliConfigLoadFailed, err)
	}
	selected, err := selectSetupSlots(yk, cfg)
	if err != nil {
		return err
	}
	plan, err := preflightSetup(yk.Version(), selected)
	if err != nil {
		return err
	}
	if !cfg.ExplicitSlots {
		for i := range plan {
			plan[i].keepPolicy = true
		}
	}
	return runSetupReconciliation(card, plan, cfg, hasConfigFile)
}

func validateSlotPurposes(yk runtimeToken, slots []slotConfig) error {
	for _, sc := range slots {
		if sc.isPaired() || sc.PostQuantum == PostQuantumPQ || sc.isSplit() {
			if !sc.isSplit() && !hardwarePQEnabled {
				return errHardwareBuildRequired
			}
			// Validate complete new identities per request so other sockets remain usable.
			continue
		}
		pub, err := getCryptoPublicKey(yk, sc.Slot)
		if err != nil {
			continue
		}
		if _, ok := pub.(*mldsa.PublicKey); ok {
			// Keep other configured sockets usable; this slot is gated per request.
			continue
		}
		if _, err := unpairedPublicKey(sc, pub); err != nil {
			return fmt.Errorf(daemonSlotPurposeMismatch, slotDisplayName(sc), sc.Purpose, err)
		}
	}
	return nil
}

func runAgent(socketPath string, cfg parsedConfig) {
	// Restrict socket permissions from the moment they are created.
	syscall.Umask(0077)

	if term.IsTerminal(int(os.Stdin.Fd())) {
		log.Println(daemonBackgroundWarning)
		log.Println(daemonMultipleInstancesWarning)
		log.Println(daemonServiceSuggestion)
	}

	// All agents share a single YubiKey session and mutex, since PIV
	// smartcards can only handle one transaction at a time.
	yks := &ykSession{cfg: cfg, socketPath: socketPath, connect: func() (agentToken, error) { return openYK() }, notify: showNotification}
	var err error
	if yk, openErr := yks.connect(); openErr == nil {
		var layout runtimeLayout
		layout, err = yks.installToken(yk)
		if err == nil && !cfg.ExplicitSlots && layout.enrollmentAbsent && upstreamUpgradeEligible(yk) {
			log.Printf(daemonPQUpgradeSuggestion, socketPath)
		}
	} else {
		yks.slots, err = offlineRuntimeSlots(cfg)
		yks.offline = true
	}
	if err != nil {
		log.Fatalln(daemonConfigMismatch, err)
	}

	yks.mu.Lock()
	if err := yks.listen(yks.slots...); err != nil {
		yks.closeToken()
		log.Fatalln(err)
	}
	yks.mu.Unlock()
	defer func() {
		yks.mu.Lock()
		defer yks.mu.Unlock()
		for _, l := range yks.listeners {
			l.Close()
		}
	}()

	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(c)
	for s := range c {
		yks.mu.Lock()
		yks.closing = s != syscall.SIGHUP
		yks.closeToken()
		yks.mu.Unlock()
		if s != syscall.SIGHUP {
			return
		}
	}
}

// Open all new sockets before changing an offline identity or serving requests.
// The caller must hold s.mu.
func (s *ykSession) listen(slots ...slotConfig) error {
	existing := len(s.agents)
	for _, sc := range slots {
		if sc.componentOnly() || slices.ContainsFunc(s.agents, func(a *Agent) bool { return a.slotConfig.Name == sc.Name }) {
			continue
		}
		l, err := listenSocket(socketPathForSlot(s.socketPath, sc))
		if err != nil {
			for _, opened := range s.listeners[existing:] {
				opened.Close()
			}
			s.listeners = slices.Delete(s.listeners, existing, len(s.listeners))
			s.agents = slices.Delete(s.agents, existing, len(s.agents))
			return err
		}
		s.listeners = append(s.listeners, l)
		s.agents = append(s.agents, &Agent{session: s, slotConfig: sc})
	}
	for _, a := range s.agents[:existing] {
		i := slices.IndexFunc(slots, func(sc slotConfig) bool { return !sc.componentOnly() && sc.Name == a.slotConfig.Name })
		if i < 0 {
			continue
		}
		sc := slots[i]
		if sc.isClassicalP384() && !a.slotConfig.isClassicalP384() {
			log.Printf(daemonNonPQWarning, socketPathForSlot(s.socketPath, sc), slotDisplayName(sc))
		}
		a.slotConfig = sc
	}
	for i := existing; i < len(s.agents); i++ {
		a, l := s.agents[i], s.listeners[i]
		log.Printf(daemonListening, l.Addr(), slotDisplayName(a.slotConfig))
		if a.slotConfig.isClassicalP384() {
			log.Printf(daemonNonPQWarning, l.Addr(), slotDisplayName(a.slotConfig))
		}
		go a.serve(l)
	}
	return nil
}

func listenSocket(path string) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode().Type() == os.ModeSocket {
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf(daemonRemoveSocketFailed, err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf(daemonCreateSocketFolderFailed, err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf(daemonListenFailed, err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, fmt.Errorf(daemonSocketPermissionsFailed, err)
	}
	return l, nil
}

func (a *Agent) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			type temporary interface {
				Temporary() bool
			}
			if err, ok := err.(temporary); ok && err.Temporary() {
				log.Println(daemonTemporaryAcceptError, err)
				time.Sleep(1 * time.Second)
				continue
			}
			log.Fatalln(daemonAcceptFailed, err)
		}
		go a.serveConn(c)
	}
}

// ykSession holds the shared YubiKey connection state. All Agent instances
// share a single ykSession so that reconnections are visible across goroutines
// and the physical smartcard is never accessed concurrently.
type ykSession struct {
	token      agentToken
	mu         sync.Mutex
	closing    bool
	offline    bool // started without a token; adopt the first one's layout
	serial     uint32
	cfg        parsedConfig
	slots      []slotConfig
	socketPath string
	agents     []*Agent
	listeners  []net.Listener
	connect    func() (agentToken, error)
	pinPrompt  func(uint32, int) (string, error)
	notify     func(slotConfig) error
}

type agentToken interface {
	runtimeToken
	AttestationCertificate() (*x509.Certificate, error)
	PrivateKey(piv.Slot, crypto.PublicKey, piv.KeyAuth) (crypto.PrivateKey, error)
	Retries() (int, error)
	Close() error
}

func (s *ykSession) installToken(yk agentToken) (layout runtimeLayout, err error) {
	defer func() {
		if err != nil {
			yk.Close()
			wslDetachLastConnectedBusID()
		}
	}()
	if isYKPINBlocked(yk) {
		logPINLockout()
	}
	layout, err = resolveRuntimeLayout(yk, s.cfg)
	if err != nil {
		return runtimeLayout{}, err
	}
	if layout.serial == 0 {
		return runtimeLayout{}, errors.New(msgNoUsableSerial)
	}
	if err := validateSlotPurposes(yk, layout.slots); err != nil {
		return runtimeLayout{}, err
	}
	if s.offline {
		if err := s.listen(layout.slots...); err != nil {
			return runtimeLayout{}, err
		}
	} else if s.slots != nil && !slices.Equal(layout.slots, s.slots) {
		return runtimeLayout{}, errors.New(daemonEnrollmentMismatch)
	}
	s.token, s.serial, s.slots, s.offline = yk, layout.serial, layout.slots, false
	return layout, nil
}

func (s *ykSession) closeToken() error {
	defer wslDetachLastConnectedBusID()
	if s.token == nil {
		return nil
	}
	token := s.token
	s.token = nil
	return token.Close()
}

// Agent services one logical identity over its UNIX socket. A paired identity
// owns two PIV slots on the same shared YubiKey connection.
type Agent struct {
	session    *ykSession
	slotConfig slotConfig
}

var _ agent.ExtendedAgent = &Agent{}

func (a *Agent) serveConn(c net.Conn) {
	defer c.Close()
	if err := agent.ServeAgent(a, c); err != io.EOF {
		log.Println(daemonClientError, err)
	}
}

func healthy(yk agentToken) bool {
	// We can't use Serial because it locks the session on older firmwares, and
	// can't use Retries because it fails when the session is unlocked.
	_, err := yk.AttestationCertificate()
	return err == nil
}

func (a *Agent) ensureYK() error {
	if a.session.closing {
		return errors.New(daemonStopping)
	}
	if a.session.token == nil || !healthy(a.session.token) {
		if err := a.session.reconnect(); err != nil {
			return err
		}
	}
	if !slices.Contains(a.session.slots, a.slotConfig) {
		// A socket opened at an offline start that the token doesn't have.
		return errors.New(daemonNoSocketIdentity)
	}
	return nil
}

func (s *ykSession) reconnect() error {
	if s.token != nil {
		s.closeToken()
	}
	yk, err := s.connect()
	if err != nil {
		return err
	}
	_, err = s.installToken(yk)
	return err
}

func openYK() (*piv.YubiKey, error) {
	return openYKWithClient(nil)
}

// openYKWithClient opens the first usable card; a nil client uses PC/SC.
func openYKWithClient(client *piv.Client) (yk *piv.YubiKey, err error) {
	// Injected backends bypass the host's PC/SC reader, so skip WSL USB attachment.
	if client == nil || client.Backend == nil {
		if err = wslFindAndAttachYubiKey(); err != nil {
			return nil, err
		}
	}
	if client == nil {
		client = &piv.Client{}
	}
	cards, err := client.Cards()
	if err != nil {
		return nil, err
	}
	if len(cards) == 0 {
		return nil, errors.New(msgNoYubiKey)
	}
	// TODO: support multiple YubiKeys. For now, select the first one that opens
	// successfully, to skip any internal unused smart card readers.
	for _, card := range cards {
		yk, err = client.Open(card)
		if err == nil {
			return yk, nil
		}
	}
	return nil, err
}

func (a *Agent) Close() error {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()
	return a.session.closeToken()
}

// promptPIN uses the same PIN UI for card operations without implying touch.
func (s *ykSession) promptPIN() (string, error) {
	retries, _ := s.token.Retries()
	if s.pinPrompt != nil {
		return s.pinPrompt(s.serial, retries)
	}
	return getPIN(s.serial, retries)
}

func (k *runtimeKey) getPIN() (string, error) {
	removeNotification()
	pin, err := k.session.promptPIN()
	if err == nil {
		k.notify(daemonRenotifyFailed)
	}
	return pin, err
}

func (a *Agent) List() ([]*agent.Key, error) {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf(daemonReachFailed, err)
	}

	k, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	return []*agent.Key{{
		Format:  k.public.Type(),
		Blob:    k.public.Marshal(),
		Comment: fmt.Sprintf("YubiKey #%d PIV Slot %s", a.session.serial, slotDisplayName(a.slotConfig)),
	}}, nil
}

func configuredPublicKey(yk runtimeToken, sc slotConfig) (ssh.PublicKey, error) {
	public, _, err := configuredPublicKeyInfo(yk, sc)
	return public, err
}

func configuredPublicKeyInfo(yk runtimeToken, sc slotConfig) (ssh.PublicKey, piv.KeyInfo, error) {
	if sc.isSplit() {
		return nil, piv.KeyInfo{}, errors.New(daemonSplitNeedsRecord)
	}
	if sc.isPaired() {
		for _, slot := range [...]piv.Slot{sc.Slot, sc.PairedSlot} {
			if _, err := readClassicalCertificate(yk, slot); err != nil && !errors.Is(err, piv.ErrNotFound) {
				return nil, piv.KeyInfo{}, err
			}
		}
		return hardwarePairedPublicKeyInfo(yk, sc)
	}
	if sc.PostQuantum == PostQuantumPQ && !hardwarePQEnabled {
		return nil, piv.KeyInfo{}, errHardwareBuildRequired
	}
	info, err := getCryptoPublicKeyInfo(yk, sc.Slot)
	if err != nil {
		return nil, piv.KeyInfo{}, err
	}
	public, err := unpairedPublicKey(sc, info.PublicKey)
	info.PINPolicy = 0 // Leave unmanaged key authorization to piv-go.
	return public, info, err
}

func unpairedPublicKey(sc slotConfig, pubKey crypto.PublicKey) (ssh.PublicKey, error) {
	if sc.PostQuantum == PostQuantumPQ {
		return nil, fmt.Errorf(daemonMissingPQIdentity, sc.Slot)
	}
	if _, ok := pubKey.(*mldsa.PublicKey); ok {
		return nil, errors.New(daemonMLDSANeedsPair)
	}
	wantCurve, wantName := elliptic.P256(), "P-256"
	if sc.isClassicalP384() {
		wantCurve, wantName = elliptic.P384(), "P-384"
	}
	p, ok := pubKey.(*ecdsa.PublicKey)
	if !ok || p == nil || p.Curve != wantCurve || p.X == nil || p.Y == nil || !p.Curve.IsOnCurve(p.X, p.Y) {
		return nil, fmt.Errorf(daemonUnsupportedClassicalKey, pubKey, wantName)
	}
	pk, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf(daemonProcessPublicKeyFailed, err)
	}
	return pk, nil
}

func getCryptoPublicKey(yk runtimeToken, slot piv.Slot) (crypto.PublicKey, error) {
	info, err := getCryptoPublicKeyInfo(yk, slot)
	return info.PublicKey, err
}

func getCryptoPublicKeyInfo(yk runtimeToken, slot piv.Slot) (piv.KeyInfo, error) {
	cert, certErr := readClassicalCertificate(yk, slot)
	if certErr != nil && !errors.Is(certErr, piv.ErrNotFound) {
		return piv.KeyInfo{}, certErr
	}
	if supportsKeyInfo(yk) {
		info, err := yk.KeyInfo(slot)
		if err == nil {
			if info.PublicKey == nil {
				return piv.KeyInfo{}, errors.New(daemonMetadataMissingPublicKey)
			}
			return info, nil
		}
		if !metadataCommandUnsupported(err) {
			return piv.KeyInfo{}, fmt.Errorf(daemonGetMetadataFailed, err)
		}
	}
	if certErr != nil {
		return piv.KeyInfo{}, fmt.Errorf(daemonGetCertificateFailed, certErr)
	}
	return piv.KeyInfo{PublicKey: cert.PublicKey}, nil
}

func readClassicalCertificate(yk runtimeToken, slot piv.Slot) (*x509.Certificate, error) {
	cert, err := yk.Certificate(slot)
	if err != nil {
		return nil, fmt.Errorf(daemonCheckCertificateFailed, slot, err)
	}
	if cert == nil {
		return nil, fmt.Errorf(msgEmptySlotCertificate, slot)
	}
	if declaresPIVHybrid(cert) {
		return nil, fmt.Errorf(daemonRefuseHybridComponent, slot)
	}
	return cert, nil
}

func supportsKeyInfo(yk interface{ Version() piv.Version }) bool {
	v := yk.Version()
	return v.Major > 5 || (v.Major == 5 && v.Minor >= 3)
}

func metadataCommandUnsupported(err error) bool {
	status, ok := apduStatus(err)
	// Function or instruction not supported, not a missing slot or other error.
	return ok && (status == apduStatusFunctionNotSupported || status == apduStatusInstructionNotSupported)
}

func (a *Agent) Signers() ([]ssh.Signer, error) {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf(daemonReachFailed, err)
	}

	k, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	if _, ok := k.public.(*pqwire.KEMPublicKey); ok {
		return nil, errors.New(daemonKEMCannotSign)
	}
	return []ssh.Signer{&agentSigner{agent: a, public: k.public}}, nil
}

func (k *runtimeKey) privateKeyWithPolicy(slot piv.Slot, public crypto.PublicKey, pinPolicy piv.PINPolicy, prompt func() (string, error)) (crypto.PrivateKey, error) {
	auth := piv.KeyAuth{PINPolicy: pinPolicy}
	if pinPolicy != piv.PINPolicyNever {
		if prompt == nil {
			prompt = k.getPIN
		}
		auth.PINPrompt = prompt
	}
	return k.session.token.PrivateKey(slot, public, auth)
}

func (k *runtimeKey) signer() (ssh.AlgorithmSigner, error) {
	pin := k.info.PINPolicy
	if public, ok := k.public.(*pqwire.CompositePublicKey); ok {
		if k.index == nil {
			return k.hardwareSigner(public, pin)
		}
		classical, err := k.privateKeyWithPolicy(k.slotConfig.Slot, public.Classical(), pin, nil)
		if err != nil {
			return nil, err
		}
		pq := &lazyPQSigner{agent: k.Agent, index: k.index, record: k.record, publicKey: public.PQ(), sealed: pin != piv.PINPolicyNever}
		return pqwire.NewCompositeSigner(public, pq, classical)
	}
	cryptoKey, ok := k.public.(ssh.CryptoPublicKey)
	if !ok {
		return nil, fmt.Errorf(daemonKeyTypeCannotSign, k.public.Type())
	}
	priv, err := k.privateKeyWithPolicy(k.slotConfig.Slot, cryptoKey.CryptoPublicKey(), pin, nil)
	if err != nil {
		return nil, fmt.Errorf(daemonPreparePrivateKeyFailed, err)
	}
	return NewSignerFromKey(priv)
}

func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf(daemonReachFailed, err)
	}
	if !a.slotConfig.isSplit() && !a.slotConfig.isPaired() && !hasSplitSlots(a.session.slots) {
		defer func() {
			if wslLastAttachedBusID != "" {
				a.session.closeToken()
			}
		}()
	}

	k, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	pk := k.public
	if key == nil || !bytes.Equal(pk.Marshal(), key.Marshal()) {
		return nil, fmt.Errorf(daemonNoMatchingKey)
	}
	if a.slotConfig.isPaired() {
		defer k.clearPairedPIN()
	}
	if public, ok := pk.(*pqwire.KEMPublicKey); ok {
		req, err := pqwire.ParseKEMRequest(public, data, flags)
		if err != nil {
			return nil, err
		}
		k.notifyTouch = k.shouldNotifyTouch()
		k.notify(daemonNotifyFailed)
		defer removeNotification()
		sig, err := k.decapsulate(public, req)
		if err != nil && isPINBlocked(err) {
			logPINLockout()
		}
		return sig, err
	}
	if flags&(pqwire.SignatureFlagMLKEM768X25519|pqwire.SignatureFlagMLKEM768P256|pqwire.SignatureFlagMLKEM768P384) != 0 {
		return nil, errors.New(daemonKEMIdentityMismatch)
	}
	if _, ok := pk.(*pqwire.CompositePublicKey); ok && flags != 0 {
		return nil, errors.New(daemonCompositeFlagsUnsupported)
	}

	alg, peer, err := standaloneSignAlgorithm(pk, data, flags)
	if err != nil {
		return nil, err
	}

	if peer != nil && a.slotConfig.Purpose != PurposeEncryption {
		return nil, fmt.Errorf(daemonECDHPurposeMismatch, slotDisplayName(a.slotConfig), a.slotConfig.Purpose)
	}
	if peer == nil && a.slotConfig.Purpose == PurposeEncryption {
		return nil, fmt.Errorf(daemonSignPurposeMismatch, slotDisplayName(a.slotConfig))
	}
	k.notifyTouch = k.shouldNotifyTouch()
	s, err := k.signer()
	if err != nil {
		return nil, err
	}

	k.notify(daemonNotifyFailed)
	defer removeNotification()

	var sig *ssh.Signature
	if peer != nil {
		log.Printf(daemonECDHRequested, ssh.MarshalAuthorizedKey(key), slotDisplayName(a.slotConfig))
		pivSigner, ok := s.(*yubiKeySigner)
		if !ok {
			return nil, errors.New(daemonNoStandaloneECDH)
		}
		sig, err = pivSigner.ecdhPeer(peer)
	} else {
		log.Printf(daemonSignatureRequested, ssh.MarshalAuthorizedKey(key), slotDisplayName(a.slotConfig))
		sig, err = s.SignWithAlgorithm(rand.Reader, data, alg)
	}
	if err != nil && isPINBlocked(err) {
		logPINLockout()
	}
	return sig, err
}

// standaloneSignAlgorithm rejects ambiguous flags, wrong key types and malformed
// ECDH peers before preparing or invoking the card's private key.
func standaloneSignAlgorithm(pk ssh.PublicKey, data []byte, flags agent.SignatureFlags) (string, *ecdh.PublicKey, error) {
	alg := pk.Type()
	if flags == 0 {
		return alg, nil, nil
	}
	if flags != SignatureFlagECDH {
		return "", nil, fmt.Errorf(daemonUnsupportedSignFlags, flags)
	}
	if pk.Type() != ssh.KeyAlgoECDSA256 {
		return "", nil, fmt.Errorf(daemonSignFlagsKeyMismatch, flags, ssh.KeyAlgoECDSA256, pk.Type())
	}
	peer, err := pqwire.ParseECDHPeer(ecdh.P256(), data)
	return KeyAlgoECDH256, peer, err
}

func (k *runtimeKey) pivECDHWithPolicy(slot piv.Slot, public *ecdh.PublicKey, pinPolicy piv.PINPolicy, prompt func() (string, error)) (ecdhKeyAgreement, error) {
	var pivPublic crypto.PublicKey = public
	var curve elliptic.Curve
	switch public.Curve() {
	case ecdh.P256():
		curve = elliptic.P256()
	case ecdh.P384():
		curve = elliptic.P384()
	}
	if curve != nil {
		x, y := elliptic.Unmarshal(curve, public.Bytes())
		// piv-go selects its NIST EC private key from an ECDSA public key.
		pivPublic = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
	}
	key, err := k.privateKeyWithPolicy(slot, pivPublic, pinPolicy, prompt)
	if err != nil {
		return nil, err
	}
	agreement, ok := key.(ecdhKeyAgreement)
	if !ok {
		return nil, fmt.Errorf(daemonPIVKeyNoECDH, slot)
	}
	return agreement, nil
}

func (k *runtimeKey) decapsulate(public *pqwire.KEMPublicKey, req pqwire.KEMRequest) (*ssh.Signature, error) {
	pin := k.info.PINPolicy
	if k.index == nil {
		return k.hardwareDecapsulateWithPolicy(public, req, pin)
	}
	agreement, err := k.pivECDHWithPolicy(k.slotConfig.Slot, public.Classical(), pin, nil)
	if err != nil {
		return nil, err
	}
	pq := &lazyPQDecapsulator{agent: k.Agent, index: k.index, record: k.record, sealed: pin != piv.PINPolicyNever}
	return pqwire.DecapsulateKEM(public, pq, agreement, req)
}

func (k *runtimeKey) shouldNotifyTouch() bool {
	if k.session.notify == nil || k.slotConfig.SkipTouch {
		return false
	}
	if k.info.TouchPolicy != 0 || k.slotConfig.isClassicalP384() || supportsKeyInfo(k.session.token) {
		return k.info.TouchPolicy != piv.TouchPolicyNever
	}
	// Pre-5.3 attestation clears PIN authorization, so probe unmanaged slots only before prompting.
	info, err := splitKeyInfo(k.session.token, k.session.serial)(k.slotConfig.Slot)
	return err != nil || info.TouchPolicy != piv.TouchPolicyNever
}

func (k *runtimeKey) notify(msg string) {
	if k.notifyTouch {
		if err := k.session.notify(k.slotConfig); err != nil {
			log.Println(msg, err)
		}
	}
}

func (a *Agent) Extension(extensionType string, contents []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

var ErrOperationUnsupported = errors.New(daemonOperationUnsupported)

func (a *Agent) Add(key agent.AddedKey) error {
	return ErrOperationUnsupported
}
func (a *Agent) Remove(key ssh.PublicKey) error {
	return ErrOperationUnsupported
}
func (a *Agent) RemoveAll() error {
	return a.Close()
}
func (a *Agent) Lock(passphrase []byte) error {
	return ErrOperationUnsupported
}
func (a *Agent) Unlock(passphrase []byte) error {
	return ErrOperationUnsupported
}
