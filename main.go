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
		fmt.Fprintf(os.Stderr, "\t\tShow all public keys on the connected YubiKey for slots\n")
		fmt.Fprintf(os.Stderr, "\t\tdefined in the config (or the Authentication slot by default).\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -dump -config CONFIG\n")
		fmt.Fprintf(os.Stderr, "\t\tShow public keys for identities in the config file. If\n")
		fmt.Fprintf(os.Stderr, "\t\tattestation is enabled in the config, attestation strings\n")
		fmt.Fprintf(os.Stderr, "\t\tare printed alongside each key.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Verify attestations offline:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -config CONFIG -verify-attestation PAIRS -public-keys KEYS\n")
		fmt.Fprintf(os.Stderr, "\t\tCheck certificate pairs against OpenSSH public keys, one entry per line.\n")
		fmt.Fprintf(os.Stderr, "\t\tRequires attestation: true in CONFIG. Does not check a trusted root.\n")
		fmt.Fprintf(os.Stderr, "\n")
		fmt.Fprintf(os.Stderr, "  Agent:\n")
		fmt.Fprintf(os.Stderr, "\tyubikey-agent -l PATH\n")
		fmt.Fprintf(os.Stderr, "\t\tRun the agent with a single socket at PATH, using the\n")
		fmt.Fprintf(os.Stderr, "\t\tAuthentication slot (9a). This is the default behavior.\n")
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
		printKeys(yk, cfg.Slots, cfg.Attestation)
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
		runAgent(*socketPath, cfg.Slots)
	}
}

func validateSlotPurposes(yk *piv.YubiKey, slots []slotConfig) error {
	for _, sc := range slots {
		pub, err := getCryptoPublicKey(yk, sc.Slot)
		if err != nil {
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

func runAgent(socketPath string, slots []slotConfig) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		log.Println("Warning: yubikey-agent is meant to run as a background daemon.")
		log.Println("Running multiple instances is likely to lead to conflicts.")
		log.Println("Consider using the launchd or systemd services.")
	}

	// All agents share a single YubiKey session and mutex, since PIV
	// smartcards can only handle one transaction at a time.
	var agents []*Agent
	yks := &ykSession{mu: &sync.Mutex{}}

	if yk, err := openYK(); err == nil {
		yks.serial, _ = yk.Serial()
		if err := validateSlotPurposes(yk, slots); err != nil {
			yk.Close()
			log.Fatalln("Slot configuration mismatch:", err)
		}
		yks.yk = yk
	}

	for _, sc := range slots {
		agentSocketPath := socketPathForSlot(socketPath, sc)
		a := &Agent{yks: yks, slot: sc.Slot, slotConfig: sc}

		os.Remove(agentSocketPath)
		if err := os.MkdirAll(filepath.Dir(agentSocketPath), 0777); err != nil {
			log.Fatalln("Failed to create UNIX socket folder:", err)
		}
		l, err := net.Listen("unix", agentSocketPath)
		if err != nil {
			log.Fatalln("Failed to listen on UNIX socket:", err)
		}

		log.Printf("Listening on %s (slot %s)", agentSocketPath, slotDisplayName(sc))

		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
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

		agents = append(agents, a)
	}

	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	for range c {
		for _, a := range agents {
			a.Close()
		}
	}
}

// ykSession holds the shared YubiKey connection state. All Agent instances
// share a single ykSession so that reconnections are visible across goroutines
// and the physical smartcard is never accessed concurrently.
type ykSession struct {
	yk     *piv.YubiKey
	mu     *sync.Mutex
	serial uint32
}

// Agent services a single PIV slot over its own UNIX socket. Multiple Agents
// share the same ykSession (and its mutex) to coordinate YubiKey access.
type Agent struct {
	yks        *ykSession
	slot       piv.Slot
	slotConfig slotConfig
}

var _ agent.ExtendedAgent = &Agent{}

func (a *Agent) serveConn(c net.Conn) {
	if err := agent.ServeAgent(a, c); err != io.EOF {
		log.Println("Agent client connection ended with error:", err)
	}
}

func healthy(yk *piv.YubiKey) bool {
	// We can't use Serial because it locks the session on older firmwares, and
	// can't use Retries because it fails when the session is unlocked.
	_, err := yk.AttestationCertificate()
	return err == nil
}

func (a *Agent) ensureYK() error {
	err := wslFindAndAttachYubiKey()
	if err != nil {
		return err
	}
	if a.yks.yk == nil || !healthy(a.yks.yk) {
		if a.yks.yk != nil {
			log.Println("Reconnecting to the YubiKey...")
			a.yks.yk.Close()
		} else {
			log.Println("Connecting to the YubiKey...")
		}
		yk, err := a.connectToYK()
		if err != nil {
			return err
		}
		a.yks.yk = yk
	}
	return nil
}

func (a *Agent) connectToYK() (*piv.YubiKey, error) {
	yk, err := openYK()
	if err != nil {
		return nil, err
	}
	// Cache the serial number locally because requesting it on older firmwares
	// requires switching application, which drops the PIN cache.
	a.yks.serial, _ = yk.Serial()
	return yk, nil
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
	if a.yks.yk != nil {
		log.Println("Received HUP, dropping YubiKey transaction...")
		err := a.yks.yk.Close()
		a.yks.yk = nil
		return err
	}
	return nil
}

func (a *Agent) getPIN() (string, error) {
	r, _ := a.yks.yk.Retries()

	// attempt to remove the notification if there's a PIN prompt and notify again later
	removeNotification()

	pin, err := getPIN(a.yks.serial, r)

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

	if err := wslFindAndAttachYubiKey(); err != nil {
		return nil, err
	}

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}

	pk, err := getPublicKey(a.yks.yk, a.slot)
	if err != nil {
		return nil, err
	}
	return []*agent.Key{{
		Format:  pk.Type(),
		Blob:    pk.Marshal(),
		Comment: fmt.Sprintf("YubiKey #%d PIV Slot %s", a.yks.serial, slotDisplayName(a.slotConfig)),
	}}, nil
}

func getPublicKey(yk *piv.YubiKey, slot piv.Slot) (ssh.PublicKey, error) {
	pubKey, err := getCryptoPublicKey(yk, slot)
	if err != nil {
		return nil, err
	}
	// X25519 keys are not supported by ssh.NewPublicKey; wrap them in our
	// custom type that uses the ssh-ed25519 wire format.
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

	if err := wslFindAndAttachYubiKey(); err != nil {
		return nil, err
	}

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}

	s, err := a.signer()
	if err != nil {
		return nil, err
	}
	return []ssh.Signer{s}, nil
}

func (a *Agent) signer() (*yubiKeySigner, error) {
	pub, err := getCryptoPublicKey(a.yks.yk, a.slot)
	if err != nil {
		return nil, err
	}
	priv, err := a.yks.yk.PrivateKey(
		a.slot,
		pub,
		piv.KeyAuth{PINPrompt: a.getPIN},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare private key: %w", err)
	}
	s, err := NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to prepare signer: %w", err)
	}
	return s, nil
}

func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.yks.mu.Lock()
	defer a.yks.mu.Unlock()

	if err := wslFindAndAttachYubiKey(); err != nil {
		return nil, err
	}

	if err := a.ensureYK(); err != nil {
		return nil, fmt.Errorf("could not reach YubiKey: %w", err)
	}
	defer wslDetachLastConnectedBusID()

	s, err := a.signer()
	if err != nil {
		return nil, err
	}

	pk, err := getPublicKey(a.yks.yk, a.slot)
	if err != nil {
		return nil, err
	}
	if key == nil || !bytes.Equal(pk.Marshal(), key.Marshal()) {
		return nil, fmt.Errorf("no private keys match the requested public key")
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

	err = a.showNotification()
	if err != nil {
		// notification failure is not a hard failure
		log.Println("Notify failed:", err)
	}
	defer removeNotification()

	log.Printf("Signature requested using key: %s / %s", ssh.MarshalAuthorizedKey(key), slotDisplayName(a.slotConfig))
	if peer != nil {
		return s.ecdhPeer(peer)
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

func (a *Agent) showNotification() error {
	if a.slotConfig.SkipTouch {
		return nil
	}
	return showNotification()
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
