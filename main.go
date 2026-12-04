// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/term"
)

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of yubikey-agent:\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Setup:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup\n")
		fmt.Fprintf(os.Stderr, "\t\tProvision PQ signing on a fresh supported token; KEM requires explicit YAML configuration.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup -slot SLOT\n")
		fmt.Fprintf(os.Stderr, "\t\tGenerate a key on a specific slot. Can be run on an already-\n")
		fmt.Fprintf(os.Stderr, "\t\tprovisioned YubiKey to add a slot without wiping existing keys.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup -slot SLOT -algorithm ALGORITHM\n")
		fmt.Fprintf(os.Stderr, "\t\tChoose %s.\n", setupAlgorithmChoices())
		if hardwarePQEnabled {
			fmt.Fprintf(os.Stderr, "\t\t%s\n", experimentalHardwarePQ)
		}
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -setup -touch POLICY\n")
		fmt.Fprintf(os.Stderr, "\t\tSet the touch policy for generated keys. POLICY is one of:\n")
		fmt.Fprintf(os.Stderr, "\t\t  always  - require a physical touch for every operation (default)\n")
		fmt.Fprintf(os.Stderr, "\t\t  never   - never require a touch\n")
		fmt.Fprintf(os.Stderr, "\t\t  cached  - require a touch, then cache for 15 seconds\n")
		fmt.Fprintf(os.Stderr, "\t\tnever and cached only apply to classical and standalone keys;\n")
		fmt.Fprintf(os.Stderr, "\t\tpost-quantum pairs need always.\n")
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
		fmt.Fprintf(os.Stderr, "\t\tRun the saved enrollment (default legacy socket: PATH).\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -l PATH -config CONFIG\n")
		fmt.Fprintf(os.Stderr, "\t\tRun one socket per identity; paired classical slots are components only.\n")
		fmt.Fprintf(os.Stderr, "\t\tPATH is used as a base: each named identity\n")
		fmt.Fprintf(os.Stderr, "\t\tproduces PATH-<name> (e.g. -l /tmp/agent.sock with an identity\n")
		fmt.Fprintf(os.Stderr, "\t\tnamed \"main\" creates /tmp/agent.sock-main). Use name: \"\"\n")
		fmt.Fprintf(os.Stderr, "\t\tfor PATH itself; omitting name uses the slot name or mlkem768 for software-only KEM.\n")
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
	algorithmFlag := flag.String("algorithm", "auto", "setup: key algorithm ("+setupAlgorithmChoices()+")")
	touchFlag := flag.String("touch", "always", `setup: touch policy for generated keys ("always", "never", or "cached")`)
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
		if *setupFlag || *dumpFlag || visited["l"] || visited["algorithm"] ||
			visited["slot"] || visited["touch"] || visited["really-delete-all-piv-keys"] {
			log.Fatal("attestation verification cannot be combined with agent, dump, or setup options")
		}
	}
	if *setupFlag && *dumpFlag {
		log.Fatalln("-setup and -dump are mutually exclusive")
	}
	if !*setupFlag && (visited["algorithm"] || visited["slot"] || visited["touch"] || visited["really-delete-all-piv-keys"]) {
		log.Fatalln("-algorithm, -slot, -touch, and -really-delete-all-piv-keys require -setup")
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

	protectPQMemory()

	if *dumpFlag {
		log.SetFlags(0)
		yk := connectForSetup()
		defer yk.Close()
		slots, err := resolveRuntimeSlots(yk, cfg)
		if err != nil {
			log.Fatal(err)
		}
		var f *pqIndex
		if hasSplitSlots(slots) {
			f, err = boundPQIndex(yk, slots)
			if err != nil {
				log.Fatal(err)
			}
		}
		if err := printKeys(os.Stdout, yk, slots, cfg.Attestation, f); err != nil {
			log.Fatal(err)
		}
	} else if *setupFlag {
		log.SetFlags(0)
		algorithm, err := parseSetupAlgorithm(*algorithmFlag)
		if err != nil {
			log.Fatalln(err)
		}
		if algorithm != 0 && !visited["slot"] {
			log.Fatalln("a non-auto -algorithm requires an explicit -slot")
		}
		touchPolicy, err := parseTouchPolicy(*touchFlag)
		if err != nil {
			log.Fatalln(err)
		}
		yk := connectForSetup()
		defer yk.Close()
		conditional := cfg.conditional != nil
		selected := cfg.Slots
		if conditional || !visited["slot"] || len(cfg.AutoPQ) != 0 {
			resolved, err := selectSetupSlots(yk, cfg, algorithm != 0 || *resetFlag)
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
			selected = []slotConfig{sc}
		}
		if algorithm == algorithmMLKEM768 && (!cfg.ExplicitSlots || configuredSlotAlgorithm(selected[0]) != algorithmMLKEM768) {
			log.Fatalln("ML-KEM generation requires an explicit KEM identity in the YAML configuration")
		}
		if err := validateSetupSelection(cfg, selected); err != nil {
			log.Fatal(err)
		}
		if *resetFlag && slices.ContainsFunc(selected, func(sc slotConfig) bool { return sc.isSplit() || sc.isPaired() }) {
			log.Fatal("cannot reset PIV to provision a hybrid enrollment")
		}
		plan, err := preflightSetup(yk.Version(), selected, algorithm, touchPolicy)
		if err != nil {
			log.Fatalln(err)
		}
		if *resetFlag {
			for _, sc := range plan {
				if err := validateClassicalSigningGeneration(yk.Version(), cfg, sc); err != nil {
					log.Fatal(err)
				}
			}
			runResetSetup(yk, plan, cfg.Attestation, touchPolicy)
		} else {
			if !cfg.ExplicitSlots && !visited["slot"] && !visited["touch"] {
				for i := range plan {
					plan[i].keepPolicy = true
				}
			}
			if err := runSetupReconciliation(yk, plan, cfg, *configPath != ""); err != nil {
				log.Fatal(err)
			}
		}
	} else {
		if *socketPath == "" {
			flag.Usage()
			os.Exit(1)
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
		switch sc.Purpose {
		case PurposeEncryption:
			switch p := pub.(type) {
			case *ecdsa.PublicKey:
				if p == nil || (p.Curve != elliptic.P256() && p.Curve != elliptic.P384()) {
					return fmt.Errorf("slot %s is configured for encryption but contains an unsupported ECDSA key (only NIST P-256, P-384, and X25519 are supported)",
						slotDisplayName(sc))
				}
			case *ecdh.PublicKey:
				if p == nil || p.Curve() != ecdh.X25519() {
					return fmt.Errorf("slot %s is configured for encryption but contains an unsupported ECDH key (only NIST P-256, P-384, and X25519 are supported)",
						slotDisplayName(sc))
				}
			case *mlkem.EncapsulationKey768:
				if sc.PostQuantum == PostQuantumClassical {
					return fmt.Errorf("slot %s is configured as classical but contains ML-KEM", slotDisplayName(sc))
				}
			default:
				return fmt.Errorf("slot %s is configured for encryption but contains a %T key (expected ECDSA P-256, P-384, or X25519)",
					slotDisplayName(sc), pub)
			}
		default:
			switch pub.(type) {
			case *ecdsa.PublicKey, ed25519.PublicKey, *rsa.PublicKey:
			default:
				return fmt.Errorf("slot %s is configured for signature but contains a %T key (expected ECDSA, Ed25519, or RSA)",
					slotDisplayName(sc), pub)
			}
		}
	}
	return nil
}

func runAgent(socketPath string, cfg parsedConfig) {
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
		yks.slots, err = resolveRuntimeSlots(yk, cfg)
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
	a := &Agent{yks: s, slotConfig: sc}

	if info, err := os.Lstat(agentSocketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(agentSocketPath); err != nil {
			return fmt.Errorf("failed to remove old agent socket: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(agentSocketPath), 0777); err != nil {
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
	yk         agentToken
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
	notify     func() error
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
	s.yk = token
	return nil
}

func (s *ykSession) closeToken() error {
	defer wslDetachLastConnectedBusID()
	if s.yk == nil {
		return nil
	}
	token := s.yk
	s.yk = nil
	return token.Close()
}

// Agent services one logical identity over its UNIX socket. A paired identity
// owns two PIV slots on the same shared YubiKey connection.
type Agent struct {
	yks        *ykSession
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
	if a.yks.closing {
		return errors.New("agent is stopping")
	}
	if a.yks.yk == nil || !healthy(a.yks.yk) {
		if err := a.yks.reconnect(); err != nil {
			return err
		}
	}
	if !slices.Contains(a.yks.slots, a.slotConfig) {
		// A socket opened at an offline start that the token doesn't have.
		return errors.New("YubiKey enrollment has no identity for this socket")
	}
	return nil
}

func (s *ykSession) reconnect() error {
	if s.yk != nil {
		s.closeToken()
	}
	yk, err := s.connect()
	if err != nil {
		return err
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
	a.yks.mu.Lock()
	defer a.yks.mu.Unlock()
	return a.yks.closeToken()
}

// promptPIN uses the same PIN UI for card operations without implying touch.
func (s *ykSession) promptPIN() (string, error) {
	retries, _ := s.yk.Retries()
	if s.pinPrompt != nil {
		return s.pinPrompt(s.serial, retries)
	}
	return getPIN(s.serial, retries)
}

func (a *Agent) getPIN() (string, error) {
	// attempt to remove the notification if there's a PIN prompt and notify again later
	removeNotification()
	pin, err := a.yks.promptPIN()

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
	a.yks.mu.Lock()
	defer a.yks.mu.Unlock()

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
		Comment: fmt.Sprintf("YubiKey #%d PIV Slot %s", a.yks.serial, slotDisplayName(a.slotConfig)),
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
	if kem, ok := pubKey.(*mlkem.EncapsulationKey768); ok && sc.Purpose == PurposeEncryption && sc.PostQuantum != PostQuantumClassical {
		return newKEMPublicKey(kem, nil)
	}
	if sc.PostQuantum == PostQuantumPQ {
		return nil, fmt.Errorf("slot %s does not contain the configured PQ identity", sc.Slot)
	}
	if _, ok := pubKey.(*mldsa.PublicKey); ok {
		return nil, errors.New("an ML-DSA SSH identity requires a configured ML-DSA-44/Ed25519 pair")
	}
	// X25519 uses a private sidecar format; it is not an SSH signing key.
	if ecdhPub, ok := pubKey.(*ecdh.PublicKey); ok {
		return newX25519SSHPublicKey(ecdhPub), nil
	}
	switch pubKey.(type) {
	case *ecdsa.PublicKey:
	case *rsa.PublicKey:
	case ed25519.PublicKey:
	default:
		return nil, fmt.Errorf("unexpected public key type: %T", pubKey)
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
	a.yks.mu.Lock()
	defer a.yks.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}

	pk, _, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	if _, ok := pk.(*kemPublicKey); ok {
		return nil, errors.New("KEM identities do not support SSH signatures")
	}
	return []ssh.Signer{&agentSigner{agent: a, public: pk}}, nil
}

func (a *Agent) privateKey(slot piv.Slot, public crypto.PublicKey) (crypto.PrivateKey, error) {
	auth := piv.KeyAuth{PINPrompt: a.getPIN}
	if a.slotConfig.isPaired() || a.slotConfig.isSplit() {
		// Public key binding has checked the on-card PIN policies.
		auth.PINPolicy = piv.PINPolicyOnce
	}
	return a.yks.yk.PrivateKey(slot, public, auth)
}

func (a *Agent) signer(pk ssh.PublicKey, f *pqIndex) (ssh.AlgorithmSigner, error) {
	if public, ok := pk.(*compositePublicKey); ok {
		if f != nil {
			r, err := a.slotConfig.pqRecord(f)
			if err != nil {
				return nil, err
			}
			classical, err := a.privateKey(a.slotConfig.Slot, public.classical)
			if err != nil {
				return nil, err
			}
			return newCompositeSigner(public, &lazyPQSigner{a: a, f: f, r: r, pub: public.pq}, classical)
		}
		return a.hardwareSigner(public)
	}
	var public crypto.PublicKey
	switch pk := pk.(type) {
	case *x25519SSHPublicKey:
		public = pk.pub
	case ssh.CryptoPublicKey:
		public = pk.CryptoPublicKey()
	default:
		return nil, fmt.Errorf("key type %s cannot sign", pk.Type())
	}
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
	a.yks.mu.Lock()
	defer a.yks.mu.Unlock()

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}
	if !a.slotConfig.isSplit() && !a.slotConfig.isPaired() && !hasSplitSlots(a.yks.slots) {
		defer func() {
			if wslLastAttachedBusID != "" {
				a.yks.closeToken()
			}
		}()
	}

	pk, f, err := a.publicKey()
	if err != nil {
		return nil, err
	}
	if key == nil || !bytes.Equal(pk.Marshal(), key.Marshal()) {
		return nil, fmt.Errorf("no private keys match the requested public key")
	}
	if public, ok := pk.(*kemPublicKey); ok {
		req, err := parseKEMRequest(public, data, flags)
		if err != nil {
			return nil, err
		}
		if !a.slotConfig.isPureSoftwareKEM() {
			if err := a.showNotification(); err != nil {
				log.Println("Notify failed:", err)
			}
			defer removeNotification()
		}
		return a.decapsulate(public, req, f)
	}
	if flags&(SignatureFlagMLKEM768|SignatureFlagMLKEM768X25519|SignatureFlagMLKEM768P256|SignatureFlagMLKEM768P384) != 0 {
		return nil, errors.New("KEM request does not match this identity")
	}
	if _, ok := pk.(*compositePublicKey); ok && flags != 0 {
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
	s, err := a.signer(pk, f)
	if err != nil {
		return nil, err
	}

	err = a.showNotification()
	if err != nil {
		// notification failure is not a hard failure
		log.Println("Notify failed:", err)
	}
	defer removeNotification()

	log.Printf("Signature requested using key: %s / %s", ssh.MarshalAuthorizedKey(key), slotDisplayName(a.slotConfig))
	if peer != nil {
		pivSigner, ok := s.(*yubiKeySigner)
		if !ok {
			return nil, errors.New("signer does not support standalone ECDH")
		}
		return pivSigner.ecdhPeer(peer)
	}
	if _, ok := pk.(*compositePublicKey); ok {
		// A failed half must not repeat a completed touch/signature operation.
		return s.SignWithAlgorithm(rand.Reader, data, alg)
	}

	var signature *ssh.Signature
	for {
		signature, err = s.SignWithAlgorithm(rand.Reader, data, alg)
		if err == nil || strings.Contains(err.Error(), "cancelled") || strings.Contains(err.Error(), "exit status 1") {
			break
		}
	}
	return signature, err
}

// standaloneSignAlgorithm rejects ambiguous flags, wrong key types and malformed
// ECDH peers before preparing or invoking the card's private key.
func standaloneSignAlgorithm(pk ssh.PublicKey, data []byte, flags agent.SignatureFlags) (string, *ecdh.PublicKey, error) {
	alg := pk.Type()
	var curve ecdh.Curve
	var expected string
	switch flags {
	case 0:
		return alg, nil, nil
	case agent.SignatureFlagRsaSha256:
		expected, alg = ssh.KeyAlgoRSA, ssh.SigAlgoRSASHA2256
	case agent.SignatureFlagRsaSha512:
		expected, alg = ssh.KeyAlgoRSA, ssh.SigAlgoRSASHA2512
	case SignatureFlagECDH:
		expected, alg, curve = ssh.KeyAlgoECDSA256, KeyAlgoECDH256, ecdh.P256()
	case SignatureFlagECDHP384:
		expected, alg, curve = ssh.KeyAlgoECDSA384, KeyAlgoECDH384, ecdh.P384()
	case SignatureFlagX25519ECDH:
		expected, alg, curve = "x25519", KeyAlgoECDHX25519, ecdh.X25519()
	default:
		return "", nil, fmt.Errorf("unsupported or combined signature flags %#x", flags)
	}
	if pk.Type() != expected {
		return "", nil, fmt.Errorf("operation flags %#x require a %s key, not %s", flags, expected, pk.Type())
	}
	if curve != nil {
		peer, err := parseECDHPeer(curve, data)
		return alg, peer, err
	}
	return alg, nil, nil
}

func (a *Agent) pivECDH(slot piv.Slot, public *ecdh.PublicKey) (ecdhKeyAgreement, error) {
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
	key, err := a.privateKey(slot, pivPublic)
	if err != nil {
		return nil, err
	}
	agreement, ok := key.(ecdhKeyAgreement)
	if !ok {
		return nil, fmt.Errorf("PIV key in slot %s does not support ECDH", slot)
	}
	return agreement, nil
}

func (a *Agent) decapsulate(public *kemPublicKey, req kemRequest, f *pqIndex) (*ssh.Signature, error) {
	if f != nil {
		r, err := a.slotConfig.pqRecord(f)
		if err != nil {
			return nil, err
		}
		var agreement ecdhKeyAgreement
		if public.classical != nil {
			agreement, err = a.pivECDH(a.slotConfig.Slot, public.classical)
			if err != nil {
				return nil, err
			}
		}
		return decapsulateKEM(public, &lazyPQDecapsulator{a: a, f: f, r: r}, agreement, req)
	}
	return a.hardwareDecapsulate(public, req)
}

func (a *Agent) showNotification() error {
	if a.slotConfig.SkipTouch || a.yks.notify == nil {
		return nil
	}
	return a.yks.notify()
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
