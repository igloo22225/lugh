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

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

// Run starts the command-line agent.
func Run() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of yubikey-agent:\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Setup:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup\n")
		fmt.Fprintf(os.Stderr, "\t\tProvision PQ signing on a fresh supported token; KEM requires explicit YAML configuration.\n")
		if hardwarePQEnabled {
			fmt.Fprintf(os.Stderr, "\t\t%s\n", experimentalHardwarePQ)
		}
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup -slot SLOT\n")
		fmt.Fprintf(os.Stderr, "\t\tGenerate a key on a specific slot. Can be run on an already-\n")
		fmt.Fprintf(os.Stderr, "\t\tprovisioned YubiKey to add a slot without wiping existing keys.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup -touch POLICY\n")
		fmt.Fprintf(os.Stderr, "\t\tSet the touch policy for generated keys. POLICY is one of:\n")
		fmt.Fprintf(os.Stderr, "\t\t  always  - require a physical touch for every operation (default)\n")
		fmt.Fprintf(os.Stderr, "\t\t  never   - never require a touch\n")
		fmt.Fprintf(os.Stderr, "\t\t  cached  - require a touch, then cache for 15 seconds\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup -pin-policy POLICY\n")
		fmt.Fprintf(os.Stderr, "\t\tSet the PIN policy for generated keys. POLICY is one of:\n")
		fmt.Fprintf(os.Stderr, "\t\t  once    - require a PIN once per session (default)\n")
		fmt.Fprintf(os.Stderr, "\t\t  always  - require a PIN for every operation\n")
		fmt.Fprintf(os.Stderr, "\t\t  never   - never require a PIN\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup -config CONFIG\n")
		fmt.Fprintf(os.Stderr, "\t\tProvision the identities defined in the config file.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Dump:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -dump\n")
		fmt.Fprintf(os.Stderr, "\t\tShow all public keys in the layout saved on the connected YubiKey\n")
		fmt.Fprintf(os.Stderr, "\t\t(the Authentication slot on legacy or unprovisioned keys).\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -dump -config CONFIG\n")
		fmt.Fprintf(os.Stderr, "\t\tShow public keys for identities in the config file. If\n")
		fmt.Fprintf(os.Stderr, "\t\tattestation is enabled in the config, attestation strings\n")
		fmt.Fprintf(os.Stderr, "\t\tare printed alongside each key.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  PIV storage:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -storage\n")
		fmt.Fprintf(os.Stderr, "\t\tShow per-key and shared PIV storage (firmware below 6).\n")
		fmt.Fprintf(os.Stderr, "\t\tPrompts for the PIV PIN if needed to count protected objects.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Verify attestations offline:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -config CONFIG -verify-attestation PAIRS -public-keys KEYS\n")
		fmt.Fprintf(os.Stderr, "\t\tCheck certificate pairs against OpenSSH public keys, one entry per line.\n")
		fmt.Fprintf(os.Stderr, "\t\tRequires attestation: true in CONFIG. Does not check a trusted root.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Agent:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -l PATH\n")
		fmt.Fprintf(os.Stderr, "\t\tRun the saved enrollment (default socket: PATH).\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -l PATH -config CONFIG\n")
		fmt.Fprintf(os.Stderr, "\t\tRun one socket per identity; paired classical slots are components only.\n")
		fmt.Fprintf(os.Stderr, "\t\tPATH is used as a base: each named identity\n")
		fmt.Fprintf(os.Stderr, "\t\tproduces PATH-<name> (e.g. -l /tmp/agent.sock with an identity\n")
		fmt.Fprintf(os.Stderr, "\t\tnamed \"main\" creates /tmp/agent.sock-main). Use name: \"\"\n")
		fmt.Fprintf(os.Stderr, "\t\tfor PATH itself; omitting name uses the slot name.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Quiet:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -q\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\t\t(Darwin only) don't beep on press notifications.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Slots:\n")
		fmt.Fprintf(os.Stderr, "\tAuthentication     9a   (default when no config is provided)\n")
		fmt.Fprintf(os.Stderr, "\tSignature          9c\n")
		fmt.Fprintf(os.Stderr, "\tKeyManagement      9d\n")
		fmt.Fprintf(os.Stderr, "\tCardAuthentication 9e\n")
		fmt.Fprintf(os.Stderr, "\tRetired            82-95 (hex; use the ID in config or -slot)\n")
		fmt.Fprintf(os.Stderr, "\n")
	}

	socketPath := flag.String("l", "", "agent: path of the UNIX socket to listen on")
	configPath := flag.String("config", "", "agent/setup: path to YAML config file")
	resetFlag := flag.Bool("really-delete-all-piv-keys", false, "setup: reset the PIV applet")
	setupFlag := flag.Bool("setup", false, "setup: configure a new YubiKey")
	setupSlot := flag.String("slot", "", "setup: PIV slot to configure (Authentication, Signature, KeyManagement, CardAuthentication, or retired slot 82-95)")
	touchFlag := flag.String("touch", "always", `setup: touch policy for generated keys ("always", "never", or "cached")`)
	pinPolicyFlag := flag.String("pin-policy", "once", `setup: PIN policy for generated keys ("once", "always", or "never")`)
	dumpFlag := flag.Bool("dump", false, "dump: show all public keys on the connected YubiKey")
	storageFlag := flag.Bool("storage", false, "storage: show stored PIV bytes per key (firmware below 6)")
	verifyPath := flag.String("verify-attestation", "", "verify: path to attestation certificate pairs")
	publicKeysPath := flag.String("public-keys", "", "verify: path to OpenSSH public keys")
	quietFlag := flag.Bool("q", false, "quiet: Don't send beep on alert.")
	flag.Parse()

	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(1)
	}

	visited := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	verifyRequested := visited["verify-attestation"] || visited["public-keys"]
	if *storageFlag && (verifyRequested || *setupFlag || *dumpFlag || visited["l"] || visited["config"]) {
		log.Fatal("-storage cannot be combined with setup, dump, agent, config, or attestation verification options")
	}
	if verifyRequested {
		log.SetFlags(0)
		if *verifyPath == "" || *publicKeysPath == "" {
			log.Fatal("-verify-attestation and -public-keys must be used together")
		}
		if *setupFlag || *dumpFlag || visited["l"] || visited["slot"] ||
			visited["touch"] || visited["pin-policy"] || visited["really-delete-all-piv-keys"] {
			log.Fatal("attestation verification cannot be combined with agent, dump, or setup options")
		}
	}
	if *setupFlag && *dumpFlag {
		log.Fatalln("-setup and -dump are mutually exclusive")
	}
	if !*setupFlag && (visited["slot"] || visited["touch"] || visited["pin-policy"] || visited["really-delete-all-piv-keys"]) {
		log.Fatalln("-slot, -touch, -pin-policy, and -really-delete-all-piv-keys require -setup")
	}
	if *resetFlag && (visited["config"] || visited["slot"] || visited["touch"] || visited["pin-policy"]) {
		log.Fatal("-really-delete-all-piv-keys cannot be combined with -config, -slot, -touch, or -pin-policy; run it alone, then run -setup")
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
		fmt.Println("✅ PIV applet reset. Run yubikey-agent -setup to provision a new key.")
		return
	}

	cfg := parsedConfig{Slots: defaultSlotConfig()}
	if *configPath != "" {
		var err error
		cfg, err = loadConfig(*configPath)
		if err != nil {
			log.Fatalln("Failed to load config:", err)
		}
	}

	if verifyRequested {
		if !cfg.Attestation {
			log.Fatal("attestation verification requires attestation: true in the config")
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
		touchPolicy, err := parseTouchPolicy(*touchFlag)
		if err != nil {
			log.Fatalln(err)
		}
		pinPolicy, err := parsePINPolicy(*pinPolicyFlag)
		if err != nil {
			log.Fatalln(err)
		}
		yk := connectForSetup()
		if isYKPINBlocked(yk) {
			printPINLockout(os.Stderr)
			yk.Close()
			wslDetachLastConnectedBusID()
			os.Exit(1)
		}
		defer yk.Close()
		conditional := cfg.conditional != nil
		selected := cfg.Slots
		if conditional || !visited["slot"] || len(cfg.AutoPQ) != 0 {
			resolved, err := selectSetupSlots(yk, cfg)
			if err != nil {
				log.Fatal(err)
			}
			if cfg.ExplicitSlots {
				cfg.Slots, cfg.AutoPQ = resolved, nil
			}
			selected = resolved
		}
		if visited["slot"] {
			sc, err := slotForSetup(*setupSlot, selected)
			if err != nil {
				log.Fatalln(err)
			}
			if conditional && !slices.Contains(selected, sc) {
				log.Fatalf("slot %s is not configured for the connected YubiKey", sc.Slot)
			}
			if sc.isPaired() {
				var pair []slotConfig
				for _, item := range selected {
					if item.Slot == sc.Slot || item.Slot == sc.PairedSlot {
						pair = append(pair, item)
					}
				}
				selected = pair
			} else {
				selected = []slotConfig{sc}
			}
		}
		if err := validateSetupSelection(cfg, selected); err != nil {
			log.Fatal(err)
		}
		plan, err := preflightSetup(yk.Version(), selected, touchPolicy, pinPolicy)
		if err != nil {
			log.Fatalln(err)
		}
		if !cfg.ExplicitSlots && !visited["slot"] && !visited["touch"] && !visited["pin-policy"] {
			for i := range plan {
				plan[i].keepPolicy = true
			}
		}
		if err := runSetupReconciliation(yk, plan, cfg, *configPath != ""); err != nil {
			log.Fatal(err)
		}
	} else {
		if *socketPath == "" {
			flag.Usage()
			os.Exit(1)
		}
		if memoryErr != nil {
			log.Printf("Warning: post-quantum secrets may be written to swap (%v). Run the agent with the systemd unit; see systemd.md.", memoryErr)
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
			return fmt.Errorf("slot %s is configured for %s but does not contain a P-256 key: %w",
				slotDisplayName(sc), sc.Purpose, err)
		}
	}
	return nil
}

func runAgent(socketPath string, cfg parsedConfig) {
	// Restrict socket permissions from the moment they are created.
	syscall.Umask(0077)

	if term.IsTerminal(int(os.Stdin.Fd())) {
		log.Println("Warning: yubikey-agent is meant to run as a background daemon.")
		log.Println("Running multiple instances is likely to lead to conflicts.")
		log.Println("Consider using the launchd or systemd services.")
	}

	// All agents share a single YubiKey session and mutex, since PIV
	// smartcards can only handle one transaction at a time.
	yks := &ykSession{cfg: cfg, socketPath: socketPath, connect: func() (agentToken, error) { return openYK() }, notify: showNotification}
	var err error
	if yk, openErr := yks.connect(); openErr == nil {
		if isYKPINBlocked(yk) {
			logPINLockout()
		}
		yks.slots, err = resolveRuntimeSlots(yk, cfg)
		if err == nil && !cfg.ExplicitSlots && upstreamUpgradeAvailable(yk) {
			log.Printf("A post-quantum key can be added next to your existing key: run yubikey-agent -setup. It will be served on %s-pq.", socketPath)
		}
		if err == nil {
			err = yks.setToken(yk)
		}
		if err != nil {
			yk.Close()
		}
	} else {
		yks.slots, err = offlineRuntimeSlots(cfg)
		yks.offline = true
	}
	if err != nil {
		log.Fatalln("Slot configuration mismatch:", err)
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
			return fmt.Errorf("failed to remove old agent socket: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(agentSocketPath), 0700); err != nil {
		return fmt.Errorf("failed to create UNIX socket folder: %w", err)
	}
	l, err := net.Listen("unix", agentSocketPath)
	if err != nil {
		return fmt.Errorf("failed to listen on UNIX socket: %w", err)
	}
	if err := os.Chmod(agentSocketPath, 0600); err != nil {
		l.Close()
		return fmt.Errorf("failed to restrict UNIX socket permissions: %w", err)
	}
	s.agents = append(s.agents, a)
	s.listeners = append(s.listeners, l)

	log.Printf("Listening on %s (%s)", agentSocketPath, slotDisplayName(sc))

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
					log.Println("Temporary Accept error, sleeping 1s:", err)
					time.Sleep(1 * time.Second)
					continue
				}
				log.Fatalln("Failed to accept connections:", err)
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

func (s *ykSession) setToken(token agentToken) error {
	serial, err := token.Serial()
	if err != nil {
		return fmt.Errorf("cannot identify YubiKey: %w", err)
	}
	if serial == 0 {
		return errors.New("YubiKey has no usable serial")
	}
	s.serial = serial
	if err := validateSlotPurposes(token, s.slots); err != nil {
		return err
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
		log.Println("Agent client connection ended with error:", err)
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
		return errors.New("agent is stopping")
	}
	if a.session.token == nil || !healthy(a.session.token) {
		if err := a.session.reconnect(); err != nil {
			return err
		}
	}
	if !slices.Contains(a.session.slots, a.slotConfig) {
		// A socket opened at an offline start that the token doesn't have.
		return errors.New("YubiKey enrollment has no identity for this socket")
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
	if s.offline {
		err = s.adopt(yk)
	}
	if err == nil {
		err = s.setToken(yk)
	}
	if err != nil {
		yk.Close()
		return err
	}
	slots, err := resolveRuntimeSlots(yk, s.cfg)
	if err == nil && !slices.Equal(slots, s.slots) {
		err = errors.New("YubiKey enrollment does not match the daemon's listeners; restart with the intended token")
	}
	if err != nil {
		s.closeToken()
		return err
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
		return nil, errors.New("no YubiKey detected")
	}
	// TODO: support multiple YubiKeys. For now, select the first one that opens
	// successfully, to skip any internal unused smart card readers.
	for _, card := range cards {
		yk, err = piv.Open(card)
		if err == nil {
			return
		}
	}
	return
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
			log.Println("Re-notify failed:", err)
		}
	}

	return pin, err
}

func (a *Agent) List() ([]*agent.Key, error) {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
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
		return nil, errors.New("split identity requires a bound on-card PQ record")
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
		return nil, fmt.Errorf("slot %s does not contain the configured PQ identity", sc.Slot)
	}
	if _, ok := pubKey.(*mldsa.PublicKey); ok {
		return nil, errors.New("an ML-DSA SSH identity requires a configured ML-DSA-44/Ed25519 pair")
	}
	p, ok := pubKey.(*ecdsa.PublicKey)
	if !ok || p == nil || p.Curve != elliptic.P256() || p.X == nil || p.Y == nil || !p.Curve.IsOnCurve(p.X, p.Y) {
		return nil, fmt.Errorf("unsupported classical public key %T (only P-256 is supported)", pubKey)
	}
	pk, err := ssh.NewPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to process public key: %w", err)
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
				return nil, errors.New("key metadata has no public key")
			}
			return info.PublicKey, nil
		}
		if !metadataCommandUnsupported(err) {
			return nil, fmt.Errorf("could not get key metadata: %w", err)
		}
	}
	if certErr != nil {
		return nil, fmt.Errorf("could not get certificate: %w", certErr)
	}
	return cert.PublicKey, nil
}

func readClassicalCertificate(yk runtimeToken, slot piv.Slot) (*x509.Certificate, error) {
	cert, err := yk.Certificate(slot)
	if err != nil {
		return nil, fmt.Errorf("checking certificate in slot %s: %w", slot, err)
	}
	if cert == nil {
		return nil, fmt.Errorf("slot %s returned an empty certificate", slot)
	}
	if declaresPIVHybrid(cert) {
		return nil, fmt.Errorf("slot %s has a PIV hybrid certificate; refusing to expose its classical component", slot)
	}
	return cert, nil
}

func supportsKeyInfo(yk interface{ Version() piv.Version }) bool {
	v := yk.Version()
	return v.Major > 5 || (v.Major == 5 && v.Minor >= 3)
}

func metadataCommandUnsupported(err error) bool {
	var status interface{ Status() uint16 }
	if !errors.As(err, &status) {
		return false
	}
	// Function or instruction not supported, not a missing slot or other error.
	return status.Status() == 0x6a81 || status.Status() == 0x6d00
}

func (a *Agent) Signers() ([]ssh.Signer, error) {
	a.session.mu.Lock()
	defer a.session.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}

	pk, _, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	if _, ok := pk.(*pqwire.KEMPublicKey); ok {
		return nil, errors.New("KEM identities do not support SSH signatures")
	}
	return []ssh.Signer{&agentSigner{agent: a, public: pk}}, nil
}

func (a *Agent) privateKey(slot piv.Slot, public crypto.PublicKey) (crypto.PrivateKey, error) {
	return a.privateKeyWithPolicy(slot, public, 0, nil)
}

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
		return nil, fmt.Errorf("key type %s cannot sign", pk.Type())
	}
	public := cryptoKey.CryptoPublicKey()
	priv, err := a.privateKey(a.slotConfig.Slot, public)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare private key: %w", err)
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
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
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
		return nil, fmt.Errorf("no private keys match the requested public key")
	}
	if public, ok := pk.(*pqwire.KEMPublicKey); ok {
		req, err := pqwire.ParseKEMRequest(public, data, flags)
		if err != nil {
			return nil, err
		}
		if err := a.showNotification(); err != nil {
			log.Println("Notify failed:", err)
		}
		defer removeNotification()
		sig, err := a.decapsulate(public, req, index)
		if err != nil && isPINBlocked(err) {
			logPINLockout()
		}
		return sig, err
	}
	if flags&(pqwire.SignatureFlagMLKEM768X25519|pqwire.SignatureFlagMLKEM768P384) != 0 {
		return nil, errors.New("KEM request does not match this identity")
	}
	if _, ok := pk.(*pqwire.CompositePublicKey); ok && flags != 0 {
		return nil, errors.New("composite SSH signatures do not accept operation or RSA flags")
	}

	alg, peer, err := standaloneSignAlgorithm(pk, data, flags)
	if err != nil {
		return nil, err
	}

	if peer != nil && a.slotConfig.Purpose != PurposeEncryption {
		return nil, fmt.Errorf("ECDH requested on slot %s which is configured for %s, not encryption",
			slotDisplayName(a.slotConfig), a.slotConfig.Purpose)
	}
	if peer == nil && a.slotConfig.Purpose == PurposeEncryption {
		return nil, fmt.Errorf("signature requested on slot %s which is configured for encryption only",
			slotDisplayName(a.slotConfig))
	}
	s, err := a.signer(pk, index)
	if err != nil {
		return nil, err
	}

	err = a.showNotification()
	if err != nil {
		// notification failure is not a hard failure
		log.Println("Notify failed:", err)
	}
	defer removeNotification()

	var sig *ssh.Signature
	if peer != nil {
		log.Printf("ECDH requested using key: %s / %s", ssh.MarshalAuthorizedKey(key), slotDisplayName(a.slotConfig))
		pivSigner, ok := s.(*yubiKeySigner)
		if !ok {
			return nil, errors.New("signer does not support standalone ECDH")
		}
		sig, err = pivSigner.ecdhPeer(peer)
	} else {
		log.Printf("Signature requested using key: %s / %s", ssh.MarshalAuthorizedKey(key), slotDisplayName(a.slotConfig))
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
		return "", nil, fmt.Errorf("unsupported or combined signature flags %#x", flags)
	}
	if pk.Type() != ssh.KeyAlgoECDSA256 {
		return "", nil, fmt.Errorf("operation flags %#x require a %s key, not %s", flags, ssh.KeyAlgoECDSA256, pk.Type())
	}
	peer, err := pqwire.ParseECDHPeer(ecdh.P256(), data)
	return KeyAlgoECDH256, peer, err
}

func (a *Agent) pivECDH(slot piv.Slot, public *ecdh.PublicKey) (ecdhKeyAgreement, error) {
	return a.pivECDHWithPolicy(slot, public, 0, nil)
}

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
		return nil, fmt.Errorf("PIV key in slot %s does not support ECDH", slot)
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

var ErrOperationUnsupported = errors.New("operation unsupported")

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
