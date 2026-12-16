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
		yk := connectForSetup()
		defer yk.Close()
		slots, err := resolveRuntimeSlots(yk, cfg)
		if err != nil {
			log.Fatal(err)
		}
		var index *pqIndex
		if hasSplitSlots(slots) {
			index, err = boundPQIndex(yk, slots)
			if err != nil {
				log.Fatal(err)
			}
		}
		if err := printKeys(os.Stdout, yk, slots, cfg.Attestation, index); err != nil {
			log.Fatal(err)
		}
	} else if *setupFlag {
		log.SetFlags(0)
		yk := connectForSetup()
		card := &setupDevice{YubiKey: yk}
		if isYKPINBlocked(yk) {
			printPINLockout(os.Stderr)
			yk.Close()
			wslDetachLastConnectedBusID()
			os.Exit(1)
		}
		defer card.Close()
		if recovered, err := resumeSetup(card); err != nil {
			card.Close()
			log.Fatal(err)
		} else if recovered {
			return
		}
		cfg, hasConfigFile, err := loadCLIConfig(*configPath, visited["config"])
		if err != nil {
			card.Close()
			log.Fatalln(cliConfigLoadFailed, err)
		}
		selected, err := selectSetupSlots(yk, cfg)
		if err != nil {
			log.Fatal(err)
		}
		plan, err := preflightSetup(yk.Version(), selected)
		if err != nil {
			log.Fatalln(err)
		}
		if !cfg.ExplicitSlots {
			for i := range plan {
				plan[i].keepPolicy = true
			}
		}
		if err := runSetupReconciliation(card, plan, cfg, hasConfigFile); err != nil {
			card.Close()
			log.Fatal(err)
		}
	} else {
		if memoryErr != nil {
			log.Printf(daemonSwapWarning, memoryErr)
		}
		runAgent(*socketPath, cfg)
	}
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
	yks := &ykSession{
		cfg:        cfg,
		socketPath: socketPath,
		connect:    func() (agentToken, error) { return openYK() },
		notify:     showNotification,
	}
	if err := yks.discoverSlots(); err != nil {
		log.Fatal(err)
	}

	yks.mu.Lock()
	for _, sc := range yks.slots {
		if sc.componentOnly() {
			continue
		}
		if err := yks.listen(sc); err != nil {
			log.Fatalln(err)
		}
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

// listen serves sc on its UNIX socket. The caller must hold s.mu.
func (s *ykSession) listen(sc slotConfig) error {
	agentSocketPath := socketPathForSlot(s.socketPath, sc)
	a := &Agent{session: s, slotConfig: sc}

	if info, err := os.Lstat(agentSocketPath); err == nil && info.Mode().Type() == os.ModeSocket {
		if err := os.Remove(agentSocketPath); err != nil {
			return fmt.Errorf(daemonRemoveSocketFailed, err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(agentSocketPath), 0700); err != nil {
		return fmt.Errorf(daemonCreateSocketFolderFailed, err)
	}
	l, err := net.Listen("unix", agentSocketPath)
	if err != nil {
		return fmt.Errorf(daemonListenFailed, err)
	}
	if err := os.Chmod(agentSocketPath, 0600); err != nil {
		l.Close()
		return fmt.Errorf(daemonSocketPermissionsFailed, err)
	}
	s.agents = append(s.agents, a)
	s.listeners = append(s.listeners, l)

	log.Printf(daemonListening, agentSocketPath, slotDisplayName(sc))
	if sc.isClassicalP384() {
		log.Printf(daemonNonPQWarning, agentSocketPath, slotDisplayName(sc))
	}

	go func() {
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
	}()
	return nil
}

// adopt replaces the layout guessed at an offline start with the one on the
// first connected token, opening sockets for any new identities.
func (s *ykSession) adopt(yk agentToken) error {
	slots, err := resolveRuntimeSlots(yk, s.cfg)
	if err == nil {
		err = validateSlotPurposes(yk, slots)
	}
	if err != nil {
		return err
	}
	for _, sc := range slots {
		if sc.componentOnly() {
			continue
		}
		i := slices.IndexFunc(s.agents, func(a *Agent) bool { return a.slotConfig.Name == sc.Name })
		if i >= 0 {
			if sc.isClassicalP384() && !s.agents[i].slotConfig.isClassicalP384() {
				log.Printf(daemonNonPQWarning, socketPathForSlot(s.socketPath, sc), slotDisplayName(sc))
			}
			s.agents[i].slotConfig = sc
		} else if err := s.listen(sc); err != nil {
			return err
		}
	}
	s.slots, s.offline = slots, false
	return nil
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

// discoverSlots initializes a fresh session before opening any listeners.
func (s *ykSession) discoverSlots() error {
	yk, err := s.connect()
	if err != nil {
		s.offline = true
		s.slots, err = offlineRuntimeSlots(s.cfg)
		if err != nil {
			return fmt.Errorf(daemonConfigMismatch, err)
		}
		return nil
	}
	if isYKPINBlocked(yk) {
		logPINLockout()
	}
	s.slots, err = resolveRuntimeSlots(yk, s.cfg)
	if err == nil && !s.cfg.ExplicitSlots && upstreamUpgradeAvailable(yk) {
		log.Printf(daemonPQUpgradeSuggestion, s.socketPath)
	}
	if err == nil {
		err = s.setToken(yk, true)
	}
	if err != nil {
		err = fmt.Errorf(daemonConfigMismatch, err)
		if closeErr := yk.Close(); closeErr != nil {
			return errors.Join(err,
				fmt.Errorf(daemonStartupCloseFailed, closeErr))
		}
		return err
	}

	// Release the exclusive connection until a client needs card access.
	if err := s.closeToken(); err != nil {
		return fmt.Errorf(daemonStartupCloseFailed, err)
	}
	return nil
}

func (s *ykSession) setToken(token agentToken, validate bool) error {
	serial, err := token.Serial()
	if err != nil {
		return fmt.Errorf(daemonIdentifyFailed, err)
	}
	if serial == 0 {
		return errors.New(msgNoUsableSerial)
	}
	s.serial = serial
	if validate {
		if err := validateSlotPurposes(token, s.slots); err != nil {
			return err
		}
	}
	s.token = token
	return nil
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
	if isYKPINBlocked(yk) {
		logPINLockout()
	}
	adopted := s.offline
	if adopted {
		err = s.adopt(yk)
	}
	if err == nil {
		err = s.setToken(yk, !adopted)
	}
	if err != nil {
		yk.Close()
		return err
	}
	if !adopted {
		slots, err := resolveRuntimeSlots(yk, s.cfg)
		if err == nil && !slices.Equal(slots, s.slots) {
			err = errors.New(daemonEnrollmentMismatch)
		}
		if err != nil {
			s.closeToken()
			return err
		}
	}
	return nil
}

func openYK() (yk *piv.YubiKey, err error) {
	err = wslFindAndAttachYubiKey()
	if err != nil {
		return nil, err
	}
	cards, err := piv.Cards()
	if err != nil {
		return nil, err
	}
	if len(cards) == 0 {
		return nil, errors.New(msgNoYubiKey)
	}
	// TODO: support multiple YubiKeys. For now, select the first one that opens
	// successfully, to skip any internal unused smart card readers.
	for _, card := range cards {
		yk, err = piv.Open(card)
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

func (a *Agent) getPIN() (string, error) {
	// attempt to remove the notification if there's a PIN prompt and notify again later
	removeNotification()
	pin, err := a.session.promptPIN()

	// re-notify if a PIN was successfully entered (not cancelled, or errored)
	if err == nil {
		err := a.showNotification()
		if err != nil {
			// notification failure is not a hard failure
			log.Println(daemonRenotifyFailed, err)
		}
	}

	return pin, err
}

func (a *Agent) List() ([]*agent.Key, error) {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf(daemonReachFailed, err)
	}

	pk, _, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	return []*agent.Key{{
		Format:  pk.Type(),
		Blob:    pk.Marshal(),
		Comment: fmt.Sprintf("YubiKey #%d PIV Slot %s", a.session.serial, slotDisplayName(a.slotConfig)),
	}}, nil
}

func configuredPublicKey(yk runtimeToken, sc slotConfig) (ssh.PublicKey, error) {
	if sc.isSplit() {
		return nil, errors.New(daemonSplitNeedsRecord)
	}
	if sc.isPaired() {
		if _, err := readClassicalCertificate(yk, sc.Slot); err != nil && !errors.Is(err, piv.ErrNotFound) {
			return nil, err
		}
		if _, err := readClassicalCertificate(yk, sc.PairedSlot); err != nil && !errors.Is(err, piv.ErrNotFound) {
			return nil, err
		}
		return hardwarePairedPublicKey(yk, sc)
	}
	if sc.PostQuantum == PostQuantumPQ && !hardwarePQEnabled {
		return nil, errHardwareBuildRequired
	}
	pub, err := getCryptoPublicKey(yk, sc.Slot)
	if err != nil {
		return nil, err
	}
	return unpairedPublicKey(sc, pub)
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
	cert, certErr := readClassicalCertificate(yk, slot)
	if certErr != nil && !errors.Is(certErr, piv.ErrNotFound) {
		return nil, certErr
	}
	if supportsKeyInfo(yk) {
		info, err := yk.KeyInfo(slot)
		if err == nil {
			if info.PublicKey == nil {
				return nil, errors.New(daemonMetadataMissingPublicKey)
			}
			return info.PublicKey, nil
		}
		if !metadataCommandUnsupported(err) {
			return nil, fmt.Errorf(daemonGetMetadataFailed, err)
		}
	}
	if certErr != nil {
		return nil, fmt.Errorf(daemonGetCertificateFailed, certErr)
	}
	return cert.PublicKey, nil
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
	return ok && (status == 0x6a81 || status == 0x6d00)
}

func (a *Agent) Signers() ([]ssh.Signer, error) {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf(daemonReachFailed, err)
	}

	pk, _, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	if _, ok := pk.(*pqwire.KEMPublicKey); ok {
		return nil, errors.New(daemonKEMCannotSign)
	}
	return []ssh.Signer{&agentSigner{agent: a, public: pk}}, nil
}

func (a *Agent) privateKey(slot piv.Slot, public crypto.PublicKey) (crypto.PrivateKey, error) {
	return a.privateKeyWithPolicy(slot, public, 0, nil)
}

// prompt overrides a.getPIN so paired hardware PQ operations can share one PINPolicyAlways prompt.
func (a *Agent) privateKeyWithPolicy(slot piv.Slot, public crypto.PublicKey, pinPolicy piv.PINPolicy, prompt func() (string, error)) (crypto.PrivateKey, error) {
	var auth piv.KeyAuth
	if pinPolicy == piv.PINPolicyNever {
		auth = piv.KeyAuth{PINPolicy: piv.PINPolicyNever}
	} else {
		if prompt == nil {
			prompt = a.getPIN
		}
		auth = piv.KeyAuth{PINPrompt: prompt, PINPolicy: pinPolicy}
	}
	return a.session.token.PrivateKey(slot, public, auth)
}

func (a *Agent) signer(pk ssh.PublicKey, index *pqIndex) (ssh.AlgorithmSigner, error) {
	if public, ok := pk.(*pqwire.CompositePublicKey); ok {
		if index != nil {
			record, err := a.slotConfig.pqRecord(index)
			if err != nil {
				return nil, err
			}
			info, err := a.splitSlotInfo(a.slotConfig.Slot)
			if err != nil {
				return nil, err
			}
			classical, err := a.privateKeyWithPolicy(a.slotConfig.Slot, public.Classical(), info.PINPolicy, nil)
			if err != nil {
				return nil, err
			}
			return pqwire.NewCompositeSigner(public, &lazyPQSigner{agent: a, index: index, record: record, publicKey: public.PQ(), sealed: info.PINPolicy != piv.PINPolicyNever}, classical)
		}
		return a.hardwareSigner(public)
	}
	cryptoKey, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return nil, fmt.Errorf(daemonKeyTypeCannotSign, pk.Type())
	}
	public := cryptoKey.CryptoPublicKey()
	var priv crypto.PrivateKey
	var err error
	if a.slotConfig.isClassicalP384() {
		info, infoErr := a.splitSlotInfo(a.slotConfig.Slot)
		if infoErr != nil {
			return nil, infoErr
		}
		priv, err = a.privateKeyWithPolicy(a.slotConfig.Slot, public, info.PINPolicy, nil)
	} else {
		priv, err = a.privateKey(a.slotConfig.Slot, public)
	}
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

	pk, index, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	if key == nil || !bytes.Equal(pk.Marshal(), key.Marshal()) {
		return nil, fmt.Errorf(daemonNoMatchingKey)
	}
	if public, ok := pk.(*pqwire.KEMPublicKey); ok {
		req, err := pqwire.ParseKEMRequest(public, data, flags)
		if err != nil {
			return nil, err
		}
		if err := a.showNotification(); err != nil {
			log.Println(daemonNotifyFailed, err)
		}
		defer removeNotification()
		sig, err := a.decapsulate(public, req, index)
		if err != nil && isPINBlocked(err) {
			logPINLockout()
		}
		return sig, err
	}
	if flags&(pqwire.SignatureFlagMLKEM768X25519|pqwire.SignatureFlagMLKEM768P384) != 0 {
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
	s, err := a.signer(pk, index)
	if err != nil {
		return nil, err
	}

	err = a.showNotification()
	if err != nil {
		// notification failure is not a hard failure
		log.Println(daemonNotifyFailed, err)
	}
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

func (a *Agent) pivECDH(slot piv.Slot, public *ecdh.PublicKey) (ecdhKeyAgreement, error) {
	return a.pivECDHWithPolicy(slot, public, 0, nil)
}

// prompt overrides a.getPIN so paired hardware KEM operations can share one PINPolicyAlways prompt.
func (a *Agent) pivECDHWithPolicy(slot piv.Slot, public *ecdh.PublicKey, pinPolicy piv.PINPolicy, prompt func() (string, error)) (ecdhKeyAgreement, error) {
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
	key, err := a.privateKeyWithPolicy(slot, pivPublic, pinPolicy, prompt)
	if err != nil {
		return nil, err
	}
	agreement, ok := key.(ecdhKeyAgreement)
	if !ok {
		return nil, fmt.Errorf(daemonPIVKeyNoECDH, slot)
	}
	return agreement, nil
}

func (a *Agent) decapsulate(public *pqwire.KEMPublicKey, req pqwire.KEMRequest, index *pqIndex) (*ssh.Signature, error) {
	if index != nil {
		record, err := a.slotConfig.pqRecord(index)
		if err != nil {
			return nil, err
		}
		info, err := a.splitSlotInfo(a.slotConfig.Slot)
		if err != nil {
			return nil, err
		}
		agreement, err := a.pivECDHWithPolicy(a.slotConfig.Slot, public.Classical(), info.PINPolicy, nil)
		if err != nil {
			return nil, err
		}
		pq := &lazyPQDecapsulator{agent: a, index: index, record: record, sealed: info.PINPolicy != piv.PINPolicyNever}
		return pqwire.DecapsulateKEM(public, pq, agreement, req)
	}
	return a.hardwareDecapsulate(public, req)
}

func (a *Agent) splitSlotInfo(slot piv.Slot) (piv.KeyInfo, error) {
	return splitKeyInfo(a.session.token, a.session.serial)(slot)
}

func (a *Agent) slotTouchNever() bool {
	if a.slotConfig.SkipTouch {
		return true
	}
	info, err := a.splitSlotInfo(a.slotConfig.Slot)
	return err == nil && info.TouchPolicy == piv.TouchPolicyNever
}

func (a *Agent) showNotification() error {
	if a.session.notify == nil || a.slotTouchNever() {
		return nil
	}
	return a.session.notify(a.slotConfig)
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
