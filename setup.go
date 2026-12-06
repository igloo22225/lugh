// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"runtime/debug"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// Version can be set at link time to override debug.BuildInfo.Main.Version,
// which is "(devel)" when building from within the module. See
// golang.org/issue/29814 and golang.org/issue/29228.
var Version string

func init() {
	if Version != "" {
		return
	}
	if buildInfo, ok := debug.ReadBuildInfo(); ok {
		Version = buildInfo.Main.Version
		return
	}
	Version = "(unknown version)"
}

// Zero selects the existing firmware- and purpose-dependent default.
func parseSetupAlgorithm(s string) (piv.Algorithm, error) {
	switch s {
	case "auto":
		return 0, nil
	case "p384":
		return piv.AlgorithmEC384, nil
	case "ed25519":
		return piv.AlgorithmEd25519, nil
	case "x25519":
		return piv.AlgorithmX25519, nil
	case "ml-kem768":
		return algorithmMLKEM768, nil
	}
	if hardwarePQEnabled {
		switch s {
		case "ml-dsa44":
			return algorithmMLDSA44, nil
		case "ml-dsa65":
			return algorithmMLDSA65, nil
		case "ml-dsa87":
			return algorithmMLDSA87, nil
		}
	}
	return 0, fmt.Errorf("invalid algorithm %q: choose %s", s, setupAlgorithmChoices())
}

func isMLDSAAlgorithm(algorithm piv.Algorithm) bool {
	return algorithm == algorithmMLDSA44 || algorithm == algorithmMLDSA65 || algorithm == algorithmMLDSA87
}

func setupAlgorithmChoices() string {
	if hardwarePQEnabled {
		return "auto, p384, ed25519, x25519, ml-dsa44, ml-dsa65, ml-dsa87, or ml-kem768"
	}
	return "auto, p384, ed25519, or x25519 (ml-kem768 only with a pure software KEM slot)"
}

// configuredSlotAlgorithm is the algorithm required by a configured role, or
// zero when the slot follows the legacy firmware-dependent selection.
func configuredSlotAlgorithm(sc slotConfig) piv.Algorithm {
	switch {
	case sc.isPureSoftwareKEM():
		return algorithmMLKEM768
	case sc.SignatureAlgorithm == KeyAlgoMLDSA87P384:
		if sc.PostQuantum == PostQuantumPQ {
			return algorithmMLDSA87
		}
		return piv.AlgorithmEC384
	case sc.isSplit() && sc.Purpose == PurposeSignature:
		return piv.AlgorithmEd25519
	case sc.isSplit() && sc.KEMCurve == "p256":
		return piv.AlgorithmEC256
	case sc.isSplit() && sc.KEMCurve == "p384":
		return piv.AlgorithmEC384
	case sc.isSplit():
		return piv.AlgorithmX25519
	case sc.PostQuantum == PostQuantumPQ && sc.Purpose == PurposeSignature:
		return algorithmMLDSA44
	case sc.PostQuantum == PostQuantumPQ:
		return algorithmMLKEM768
	case sc.componentOnly() && sc.Purpose == PurposeSignature:
		return piv.AlgorithmEd25519
	case sc.componentOnly() && sc.KEMCurve == "p384":
		return piv.AlgorithmEC384
	case sc.componentOnly():
		return piv.AlgorithmX25519
	default:
		return 0
	}
}

func setupAlgorithm(version piv.Version, sc slotConfig, override piv.Algorithm) (piv.Algorithm, error) {
	if !sc.validSignatureProfile(sc.SignatureAlgorithm) {
		return 0, errors.New("invalid signature algorithm configuration")
	}
	if sc.isPureSoftwareKEM() {
		if override != 0 && override != algorithmMLKEM768 {
			return 0, errors.New("-algorithm conflicts with pure software ML-KEM")
		}
		return 0, nil
	}
	if (sc.isPaired() || sc.Provider == "hardware" || sc.PostQuantum == PostQuantumPQ) && !sc.isSplit() && !hardwarePQEnabled {
		return 0, errors.New("hardware PQ provider is not available in this build")
	}
	if sc.isPaired() && version.Major < 6 {
		return 0, errors.New(experimentalHardwarePQ)
	}
	if sc.isSplit() && (sc.KEMCurve == "p256" || sc.KEMCurve == "p384") && !supportsSlotAttestation(version) {
		return 0, errors.New("split NIST-curve KEM needs PIV slot metadata or attestation (firmware 4.3+)")
	}
	if sc.isSplit() && sc.Purpose == PurposeSignature && sc.SignatureAlgorithm == KeyAlgoMLDSA87P384 && !supportsSlotAttestation(version) {
		return 0, errors.New("P-384 split signature needs PIV slot metadata or attestation (firmware 4.3+)")
	}
	required := configuredSlotAlgorithm(sc)
	if required != 0 && override != 0 && override != required {
		return 0, errors.New("-algorithm conflicts with the configured role and purpose")
	}

	algorithm := required
	if algorithm == 0 {
		algorithm = override
	}
	if algorithm == 0 {
		algorithm = piv.AlgorithmEC384
		if version.Major < 4 {
			// No P-384 before 4.0; use P-256 like the original setup.
			algorithm = piv.AlgorithmEC256
		}
		if supportsEd25519(version) {
			algorithm = piv.AlgorithmEd25519
			if sc.Purpose == PurposeEncryption {
				algorithm = piv.AlgorithmX25519
			}
		}
	}
	switch algorithm {
	case piv.AlgorithmEC256:
		if (!sc.isSplit() || sc.KEMCurve != "p256") && version.Major >= 4 {
			return 0, errors.New("P-256 setup is only available for an explicit mlkem768p256 identity")
		}
	case piv.AlgorithmEC384:
	case piv.AlgorithmEd25519:
		if sc.Purpose != PurposeSignature {
			return 0, errors.New("Ed25519 is incompatible with an encryption slot")
		}
	case piv.AlgorithmX25519:
		if sc.Purpose != PurposeEncryption {
			return 0, errors.New("X25519 is incompatible with a signature slot")
		}
	case algorithmMLDSA44, algorithmMLDSA65, algorithmMLDSA87:
		if sc.Purpose != PurposeSignature || sc.PostQuantum == PostQuantumClassical {
			return 0, errors.New("ML-DSA conflicts with the configured role or purpose")
		}
	case algorithmMLKEM768:
		if sc.Purpose != PurposeEncryption || sc.PostQuantum == PostQuantumClassical {
			return 0, errors.New("ML-KEM conflicts with the configured role or purpose")
		}
	default:
		return 0, fmt.Errorf("unsupported setup algorithm %d", algorithm)
	}
	if algorithm == piv.AlgorithmEC384 && version.Major < 4 {
		return 0, errors.New("P-384 key generation requires YubiKey firmware >= 4.0.0; upgrade the device or select a supported configuration")
	}
	if (algorithm == piv.AlgorithmEd25519 || algorithm == piv.AlgorithmX25519) && !supportsEd25519(version) {
		return 0, errors.New("Ed25519 and X25519 require firmware >= 5.7.0")
	}
	if (isMLDSAAlgorithm(algorithm) || algorithm == algorithmMLKEM768) && !hardwarePQEnabled {
		return 0, errors.New("hardware PQ provider is not available in this build")
	}
	if (isMLDSAAlgorithm(algorithm) || algorithm == algorithmMLKEM768) && version.Major < 6 {
		return 0, errors.New(experimentalHardwarePQ)
	}
	return algorithm, nil
}

type setupSlot struct {
	slotConfig
	piv.Key
	keepP256   bool
	keepPolicy bool
}

// preflightSetup resolves all selected keys before any device mutation.
func preflightSetup(version piv.Version, slots []slotConfig, override piv.Algorithm, touch piv.TouchPolicy) ([]setupSlot, error) {
	if version == (piv.Version{Patch: 1}) {
		return nil, errors.New("unresolved development firmware version 0.0.1")
	}
	planned := make([]setupSlot, 0, len(slots))
	seen := make(map[uint32]bool, len(slots))
	pureKEM := false
	for _, sc := range slots {
		if sc.isPaired() && !slices.ContainsFunc(slots, func(peer slotConfig) bool {
			return peer.Slot == sc.PairedSlot && peer.PairedSlot == sc.Slot && peer.PostQuantum != sc.PostQuantum && peer.PostQuantum != "" && peer.Purpose == sc.Purpose
		}) {
			return nil, fmt.Errorf("slot %s requires its reciprocal pair in the same setup", slotDisplayName(sc))
		}
		if sc.isPureSoftwareKEM() {
			if pureKEM {
				return nil, errors.New("only one standalone software ML-KEM identity is supported per enrollment")
			}
			pureKEM = true
		} else {
			if seen[sc.Slot.Key] {
				return nil, fmt.Errorf("slot %s is configured more than once for setup", slotDisplayName(sc))
			}
			seen[sc.Slot.Key] = true
		}
		if (sc.isPaired() || (sc.isSplit() && !sc.isPureSoftwareKEM())) && touch != piv.TouchPolicyAlways {
			return nil, fmt.Errorf("slot %s requires -touch always for a fixed-policy pair", slotDisplayName(sc))
		}
		algorithm, err := setupAlgorithm(version, sc, override)
		if err != nil {
			return nil, fmt.Errorf("slot %s: %w", slotDisplayName(sc), err)
		}
		slotTouch := touch
		if !sc.isSplit() && (sc.componentOnly() || (!sc.isPaired() && sc.SkipTouch)) {
			slotTouch = piv.TouchPolicyNever
		}
		planned = append(planned, setupSlot{slotConfig: sc, Key: piv.Key{
			Algorithm: algorithm, PINPolicy: piv.PINPolicyOnce, TouchPolicy: slotTouch,
		}, keepP256: override == 0 && !sc.isSplit() && !sc.isPaired()})
	}
	return planned, nil
}

// A saved classical identity can be kept, but generating a new one on older
// firmware (including replacing a lost or changed key) requires explicit YAML.
func validateClassicalSigningGeneration(v piv.Version, cfg parsedConfig, sc setupSlot) error {
	if !supportsEd25519(v) && (sc.Algorithm == piv.AlgorithmEC384 || sc.Algorithm == piv.AlgorithmEC256) && sc.Purpose == PurposeSignature && !sc.isSplit() &&
		!(cfg.ExplicitSlots && slices.Contains(cfg.Slots, sc.slotConfig)) {
		return fmt.Errorf("to generate a classical SSH key in %s on firmware older than 5.7, select ssh-classical for that slot in a YAML config", slotDisplayName(sc.slotConfig))
	}
	return nil
}

func parseTouchPolicy(s string) (piv.TouchPolicy, error) {
	switch s {
	case "always":
		return piv.TouchPolicyAlways, nil
	case "never":
		return piv.TouchPolicyNever, nil
	case "cached":
		return piv.TouchPolicyCached, nil
	default:
		return 0, fmt.Errorf("invalid touch policy %q: must be \"always\", \"never\", or \"cached\"", s)
	}
}

func touchPolicyLabel(tp piv.TouchPolicy) string {
	switch tp {
	case piv.TouchPolicyAlways:
		return "always"
	case piv.TouchPolicyNever:
		return "never"
	case piv.TouchPolicyCached:
		return "cached (15s)"
	default:
		return "unknown"
	}
}

func retrieveManagementKey(yk *piv.YubiKey) []byte {
	fmt.Print("PIN: ")
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	defer clear(pin)
	fmt.Print("\n")
	if err != nil {
		log.Fatalln("Failed to read PIN:", err)
	}
	md, err := yk.Metadata(string(pin))
	if err != nil {
		log.Fatalln("Failed to retrieve management key (wrong PIN?):", err)
	}
	if md == nil || md.ManagementKey == nil {
		log.Fatalln("No PIN-protected management key is stored on the device.")
	}
	return *md.ManagementKey
}

func connectForSetup() *piv.YubiKey {
	err := wslFindAndAttachYubiKey()
	if err != nil {
		log.Fatalln(err)
	}

	yk, err := openYK()
	if err != nil {
		log.Fatalln("Failed to connect to the YubiKey:", err)
	}
	return yk
}

func runReset(yk *piv.YubiKey) {
	if err := printDestructiveWarning(os.Stdout,
		"DANGER: RESET PIV APPLET",
		"This will permanently delete all PIV keys on this YubiKey.",
		"SSH access may break and existing ciphertext may become",
		"undecryptable."); err != nil {
		log.Fatalln("Failed to display reset warning:", err)
	}
	fmt.Print(`To reset the PIV applet, type "delete": `)
	var res string
	if _, err := fmt.Scanln(&res); err != nil {
		log.Fatalln("Failed to read response:", err)
	}
	if res != "delete" {
		log.Fatalln("Aborting...")
	}

	fmt.Println("Resetting YubiKey PIV applet...")
	if err := yk.Reset(); err != nil {
		log.Fatalln("Failed to reset YubiKey:", err)
	}
}

func slotOccupied(yk *piv.YubiKey, slot piv.Slot) (bool, error) {
	var metadataErr error
	if supportsKeyInfo(yk) {
		info, err := yk.KeyInfo(slot)
		switch {
		case err == nil:
			if info.PublicKey == nil {
				return false, errors.New("key metadata has no public key")
			}
			return true, nil
		case errors.Is(err, piv.ErrNotFound):
			// A certificate object may still exist even when the key is absent.
		case metadataCommandUnsupported(err):
			metadataErr = err
		default:
			return false, fmt.Errorf("get key metadata: %w", err)
		}
	}
	_, err := yk.Certificate(slot)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, piv.ErrNotFound):
		if metadataErr != nil {
			return false, fmt.Errorf("cannot confirm an empty slot without metadata: %w", metadataErr)
		}
		if !supportsKeyInfo(yk) && supportsSlotAttestation(yk.Version()) {
			// Pre-metadata firmware can still detect generated keys that
			// don't have a stored slot certificate.
			if _, err := yk.Attest(slot); !errors.Is(err, piv.ErrNotFound) {
				return err == nil, err
			}
		}
		return false, nil
	default:
		return false, fmt.Errorf("get certificate: %w", err)
	}
}

// PIV attestation can identify a FIPS model for PIN/PUK length checks.
// It does not report which algorithms the card currently accepts.
func hasFIPSFormfactor(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal([]int{1, 3, 6, 1, 4, 1, 41482, 3, 9}) && len(ext.Value) == 1 {
			switch piv.Formfactor(ext.Value[0]) {
			case piv.FormfactorUSBAKeychainFIPS, piv.FormfactorUSBANanoFIPS,
				piv.FormfactorUSBCKeychainFIPS, piv.FormfactorUSBCNanoFIPS,
				piv.FormfactorUSBCLightningKeychainFIPS:
				return true
			}
		}
	}
	return false
}

func hasFIPSAttestation(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	// The factory F9 certificate can carry a dedicated FIPS extension.
	for _, ext := range cert.Extensions {
		if ext.Id.Equal([]int{1, 3, 6, 1, 4, 1, 41482, 3, 10}) {
			return true
		}
	}
	return hasFIPSFormfactor(cert)
}

func isKnownFIPSModel(yk interface {
	AttestationCertificate() (*x509.Certificate, error)
	Certificate(piv.Slot) (*x509.Certificate, error)
}) bool {
	if cert, err := yk.AttestationCertificate(); err == nil && hasFIPSAttestation(cert) {
		return true
	}
	// Existing certificates may contain the same public extension. Reading
	// them does not generate keys or invoke any user PIV private key.
	for _, slot := range pivIdentitySlots() {
		if cert, err := yk.Certificate(slot); err == nil && hasFIPSFormfactor(cert) {
			return true
		}
	}
	return false
}

func validateSetupSelection(cfg parsedConfig, selected []slotConfig) error {
	if !cfg.ExplicitSlots || !hasSplitSlots(selected) {
		return nil
	}
	for _, sc := range cfg.Slots {
		if sc.isSplit() && !slices.Contains(selected, sc) {
			return errors.New("selecting one slot would leave the configured split enrollment incomplete; set up all configured split roles together")
		}
	}
	return nil
}

func printSetupProviderWarnings(out io.Writer, version piv.Version, slots []slotConfig, onTokenPQ bool) {
	softwarePQ := hasSplitSlots(slots)
	if hardwarePQEnabled && onTokenPQ {
		fmt.Fprintln(out, "\n🧪 "+experimentalHardwarePQ)
		if !softwarePQ {
			fmt.Fprintln(out, "🔐 The PQ private operations run on the YubiKey.")
		} else {
			fmt.Fprintln(out, "🔐 Hardware-backed identities do their post-quantum work on the YubiKey.")
		}
	}
	if softwarePQ {
		fmt.Fprintln(out, "\n⚠️  Post-quantum protection runs on this computer for these identities:")
		for _, sc := range slots {
			switch {
			case sc.isPureSoftwareKEM():
				fmt.Fprintf(out, "    • %s (no PIV key slot)\n", slotDisplayName(sc))
			case sc.isSplit():
				fmt.Fprintf(out, "    • %s\n", slotDisplayName(sc))
			}
		}
		fmt.Fprintln(out, `
    This helps protect against attacks from future quantum computers
    or against advances in traditional cryptanalysis.
    Your YubiKey keeps the post-quantum part of your key encrypted.
    After you unlock the YubiKey with your PIV PIN, your computer reads
    that part to sign or decrypt.`)
		if version.Major < 6 {
			fmt.Fprintln(out, "    YubiKeys with firmware 6 or later can do this themselves,\n    but this one can't.")
		}
		fmt.Fprintln(out, `
    Your computer could copy that part of your key. Only enter your PIN
    on a computer you trust.`)
		if slices.ContainsFunc(slots, func(sc slotConfig) bool { return sc.isSplit() && !sc.isPureSoftwareKEM() }) {
			fmt.Fprintln(out, `
    For hybrid keys, your YubiKey still handles the classical part of
    signing or encryption. When it blinks, touch it once to approve.`)
		}
	}
}

func printSetupSSHCompatibilityWarning(out io.Writer, version piv.Version, plan setupReconciliation) {
	isP384Hybrid := func(sc slotConfig) bool {
		return sc.SignatureAlgorithm == KeyAlgoMLDSA87P384
	}
	if !slices.ContainsFunc(plan.slots, isP384Hybrid) {
		return
	}
	if !supportsEd25519(version) && slices.ContainsFunc(plan.changes, func(change setupChange) bool {
		_, recovering := plan.recoverPQ[byte(change.slot.Slot.Key)]
		return change.newPQ && !recovering && isP384Hybrid(change.slot.slotConfig)
	}) {
		fmt.Fprintln(out, `
⚠️  Mainline OpenSSH does not support ssh-mldsa87-p384.
    Your yubikey does not support ed25519, which is used in the supported
    ssh-mldsa44-ed25519 construction. We're going to generate a
    ssh-mldsa87-p384 key for you, but it may not work with your
    implementation of SSH, even if it's updated.

    If your version of SSH does not support ssh-mldsa87-p384, it is
    strongly recommended that you temporarily use software MLDSA-backed
    keys until you are able to acquire a Yubikey with either firmware
    5.7+ (which will keep ed25519 keys in hardware) or firmware 6.0+
    (which will keep both ed25519 and MLDSA keys in hardware).`)
		return
	}
	fmt.Fprintf(out, "\n⚠️  Mainline OpenSSH does not support %s.\n", KeyAlgoMLDSA87P384)
	fmt.Fprintln(out, "    Use this hybrid when your SSH client and server both support it.")
}

func printClassicalSetupWarning(out io.Writer, sc slotConfig, algorithm piv.Algorithm) {
	if sc.isSplit() || sc.isPaired() || sc.PostQuantum == PostQuantumPQ || isMLDSAAlgorithm(algorithm) || algorithm == algorithmMLKEM768 {
		return
	}
	kind := "Classical"
	switch algorithm {
	case piv.AlgorithmEC256:
		kind = "P-256"
	case piv.AlgorithmEC384:
		kind = "P-384"
	case piv.AlgorithmEd25519:
		kind = "Ed25519"
	case piv.AlgorithmX25519:
		kind = "X25519"
	}
	if sc.Purpose == PurposeEncryption {
		fmt.Fprintf(out, "❌  NOT POST-QUANTUM: %s key agreement in slot %s has no ML-KEM component.\n", kind, slotDisplayName(sc))
		return
	}
	if algorithm == piv.AlgorithmEC256 || algorithm == piv.AlgorithmEC384 {
		kind = "ECDSA " + kind
	}
	fmt.Fprintf(out, "❌  NOT POST-QUANTUM: %s SSH signing in slot %s has no ML-DSA component.\n", kind, slotDisplayName(sc))
}

func runResetSetup(yk *piv.YubiKey, slots []setupSlot, attestation bool, touchPolicy piv.TouchPolicy) {
	var standalone []slotConfig
	var hasPQKeys bool
	for _, sc := range slots {
		hasPQKeys = hasPQKeys || isMLDSAAlgorithm(sc.Algorithm) || sc.Algorithm == algorithmMLKEM768
		if !isMLDSAAlgorithm(sc.Algorithm) {
			standalone = append(standalone, sc.slotConfig)
		}
	}
	card, ok := any(yk).(pqObjectCard)
	if !ok {
		log.Fatal("on-card enrollment needs the PIV object overlay; rebuild with make")
	}
	serial, err := yk.Serial()
	if err != nil {
		log.Fatalf("Cannot read token serial: %v", err)
	}
	if serial == 0 {
		log.Fatal("YubiKey has no usable serial")
	}
	printSetupProviderWarnings(os.Stdout, yk.Version(), nil, hasPQKeys)
	for _, sc := range slots {
		printClassicalSetupWarning(os.Stdout, sc.slotConfig, sc.Algorithm)
	}
	runReset(yk)
	if len(standalone) != 0 {
		if err := preflightEnrollmentPins(yk, serial, standalone, nil); err != nil {
			log.Fatalf("Enrollment metadata preflight: %v", err)
		}
	}
	key := setupPINAndManagementKey(yk, false)
	defer clear(key)
	if len(standalone) != 0 {
		marker := &enrollmentPins{Version: 1, Serial: serial, Pending: true}
		if err := writeEnrollmentPins(card, key, marker, false); err != nil {
			log.Fatalf("Reserving pending enrollment: %v", err)
		}
	}
	if touchPolicy != piv.TouchPolicyAlways {
		log.Printf("ℹ️  Touch policy: %s", touchPolicyLabel(touchPolicy))
	}
	for _, sc := range slots {
		generateAndStoreKey(yk, key, sc, attestation)
	}
	if len(standalone) != 0 {
		pins, err := makeEnrollmentPins(yk, serial, standalone, nil)
		if err != nil {
			log.Fatalf("Verifying enrollment: %v", err)
		}
		if err := writeEnrollmentPins(card, key, pins, true); err != nil {
			log.Fatalf("Writing enrollment metadata to the YubiKey: %v", err)
		}
	}
	printSetupComplete(os.Stdout, slots, hasPQKeys)
}

func printSetupComplete(out io.Writer, slots []setupSlot, hasPQKeys bool) {
	fmt.Fprintln(out)
	if hasPQKeys {
		fmt.Fprintln(out, "✅ Key provisioning completed.")
	} else {
		fmt.Fprintln(out, "✅ Done! This YubiKey is ready to go.")
	}
	var touch piv.TouchPolicy
	for _, sc := range slots {
		if sc.isPureSoftwareKEM() {
			continue
		}
		if sc.TouchPolicy == piv.TouchPolicyAlways {
			touch = piv.TouchPolicyAlways
			break
		}
		if sc.TouchPolicy == piv.TouchPolicyCached {
			touch = piv.TouchPolicyCached
		}
	}
	switch touch {
	case piv.TouchPolicyAlways:
		fmt.Fprintln(out, "🤏 When the YubiKey blinks, touch it to authorize the operation.")
	case piv.TouchPolicyCached:
		fmt.Fprintln(out, "🤏 When the YubiKey blinks, touch it to authorize the operation (cached for 15s).")
	}
	if !hasPQKeys {
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Next steps: ensure yubikey-agent is running via launchd/systemd/...,")
		fmt.Fprintln(out, `set the SSH_AUTH_SOCK environment variable, and test with "ssh-add -L"`)
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, "💭 Remember: everything breaks, have a backup plan.")
}

func makeSetupPQInputs(slots []slotConfig, classical map[piv.Slot]crypto.PublicKey) (_ []pqInput, err error) {
	var inputs []pqInput
	defer func() {
		if err != nil {
			clearSetupPQInputs(inputs)
		}
	}()
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		seedSize := mlkem.SeedSize
		if sc.Purpose == PurposeSignature {
			seedSize = mldsa.PrivateKeySize
		}
		seed := make([]byte, seedSize)
		if _, err = rand.Read(seed); err != nil {
			clear(seed)
			return nil, err
		}
		inputs = append(inputs, pqInput{Seed: seed})
		r, err := deriveSetupPQRecord(sc, classical[sc.Slot], seed)
		if err != nil {
			return nil, err
		}
		inputs[len(inputs)-1].Slot = r.Slot
		inputs[len(inputs)-1].Pub = r.Pub
	}
	return inputs, nil
}

// deriveSetupPQRecord uses the same derivation for newly generated and
// authenticated, previously sealed seeds.
func deriveSetupPQRecord(sc slotConfig, classical crypto.PublicKey, seed []byte) (*pqRecord, error) {
	if sc.Purpose == PurposeSignature {
		params := mldsa.MLDSA44()
		switch normalizeSignatureAlgorithm(sc.SignatureAlgorithm) {
		case "":
			if _, ok := classical.(ed25519.PublicKey); !ok {
				return nil, fmt.Errorf("slot %s is not Ed25519", sc.Slot)
			}
		case KeyAlgoMLDSA87P384:
			params = mldsa.MLDSA87()
			if setupPublicAlgorithm(classical) != piv.AlgorithmEC384 {
				return nil, fmt.Errorf("slot %s is not P-384", sc.Slot)
			}
		default:
			return nil, errors.New("unsupported split signature algorithm")
		}
		pq, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			return nil, err
		}
		pub, err := newCompositePublicKey(pq.PublicKey(), classical)
		if err != nil {
			return nil, err
		}
		return &pqRecord{Slot: byte(sc.Slot.Key), Pub: pub.Marshal()}, nil
	}

	pq, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, err
	}
	if sc.isPureSoftwareKEM() {
		pub, err := newKEMPublicKey(pq.EncapsulationKey(), nil)
		if err != nil {
			return nil, err
		}
		return &pqRecord{Pub: pub.Marshal()}, nil
	}
	c, err := pivKEMPublicKey(classical)
	if err != nil {
		return nil, fmt.Errorf("slot %s: %w", sc.Slot, err)
	}
	if c.Curve() != sc.kemClassicalCurve() {
		return nil, fmt.Errorf("slot %s uses the wrong KEM curve", sc.Slot)
	}
	pub, err := newKEMPublicKey(pq.EncapsulationKey(), c)
	if err != nil {
		return nil, err
	}
	return &pqRecord{Slot: byte(sc.Slot.Key), Pub: pub.Marshal()}, nil
}

func clearSetupPQInputs(inputs []pqInput) {
	for i := range inputs {
		clear(inputs[i].Seed)
	}
}

func printSetupPQKeys(out io.Writer, yk attestationSource, f *pqIndex, slots []slotConfig, attestation bool) error {
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		r, err := sc.pqRecord(f)
		if err != nil {
			return err
		}
		pub, err := r.publicKey()
		if err != nil {
			return err
		}
		if sc.isPureSoftwareKEM() {
			fmt.Fprintf(out, "\n🔑 %s public key (no PIV key slot):\n", slotDisplayName(sc))
		} else {
			fmt.Fprintf(out, "\n🔑 Slot %s split public key:\n", slotDisplayName(sc))
		}
		if _, err := out.Write(ssh.MarshalAuthorizedKey(pub)); err != nil {
			return err
		}
		if attestation {
			if err := printIdentityAttestation(out, yk, sc); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(out, "🔐 Encrypted PQ seeds and public enrollment metadata saved on the YubiKey.")
	fmt.Fprintln(out, "💾 Keep a backup identity; losing or resetting this YubiKey loses its stored PQ seeds.")
	return nil
}

const pivCredentialMaxBytes = 8

type pivCredentialPolicy struct {
	minimum         int
	countCharacters bool
}

func newPIVCredentialPolicy(version piv.Version, fips bool) pivCredentialPolicy {
	policy := pivCredentialPolicy{minimum: 6}
	if version.Major > 5 || (version.Major == 5 && version.Minor >= 7) {
		policy.countCharacters = true
		if fips {
			policy.minimum = pivCredentialMaxBytes
		}
	}
	return policy
}

func (p pivCredentialPolicy) lengthDescription() string {
	if !p.countCharacters {
		return "6–8 bytes"
	}
	if p.minimum == 8 {
		return "exactly 8 characters (8 bytes)"
	}
	return "6–8 characters (up to 8 bytes in UTF-8)"
}

func (p pivCredentialPolicy) validate(pin []byte) error {
	// PIV carries the credential in an eight-byte field even on firmware
	// that counts Unicode code points for its minimum length.
	if len(pin) > pivCredentialMaxBytes {
		return fmt.Errorf("the input uses %d bytes; PIV allows at most %d", len(pin), pivCredentialMaxBytes)
	}
	length, unit := len(pin), "bytes"
	if p.countCharacters {
		length, unit = 0, "characters"
		for remaining := pin; len(remaining) != 0; {
			r, size := utf8.DecodeRune(remaining)
			if r == utf8.RuneError && size == 1 {
				return errors.New("the input is not valid UTF-8")
			}
			length++
			remaining = remaining[size:]
		}
	}
	if length < p.minimum {
		return fmt.Errorf("the input has %d %s; at least %d are required", length, unit, p.minimum)
	}
	return nil
}

func explainPIVCredentialRejection(err error) error {
	// For CHANGE REFERENCE DATA, 0x6985 is a rejection of the new value.
	var cardErr interface{ Status() uint16 }
	if errors.As(err, &cardErr) && cardErr.Status() == 0x6985 {
		return fmt.Errorf("%w. The new value passed the length check; the card may have rejected a character or a value that fails its complexity policy. Try a different value", err)
	}
	return err
}

func readNewPIVCredential(policy pivCredentialPolicy) ([]byte, error) {
	for {
		fmt.Print("🔢 New YubiKey PIN/PUK: ")
		pin, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			clear(pin)
			return nil, err
		}
		if err := policy.validate(pin); err != nil {
			clear(pin)
			fmt.Printf("PIN/PUK rejected: %v. Expected %s. Try again.\n", err, policy.lengthDescription())
			continue
		}
		return pin, nil
	}
}

func setupPINAndManagementKey(yk *piv.YubiKey, authorizePIN bool) []byte {
	policy := newPIVCredentialPolicy(yk.Version(), isKnownFIPSModel(yk))
	fmt.Printf("\n🔢 Choose a YubiKey PIV PIN/PUK of %s.\n", policy.lengthDescription())
	fmt.Println("    Setup uses the same value for both.")
	fmt.Println("❌  If both are blocked by too many incorrect attempts, a PIV reset")
	fmt.Println("    is required and erases the keys.")
	fmt.Println("")
	pin, err := readNewPIVCredential(policy)
	if err != nil {
		log.Fatalln("Failed to read PIN:", err)
	}
	defer clear(pin)
	fmt.Print("🔢 Repeat YubiKey PIN/PUK: ")
	repeat, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Print("\n")
	if err != nil {
		log.Fatalln("Failed to read PIN:", err)
	} else if !bytes.Equal(repeat, pin) {
		log.Fatalln("PINs don't match!")
	}
	defer clear(repeat)

	fmt.Println("")
	fmt.Println("🧪 Reticulating splines...")

	// Let the card validate both new codes before replacing its management key.
	if err := setDefaultPIN(yk, string(pin), func() ([]byte, error) {
		fmt.Print("🔢 Current YubiKey PIN: ")
		defer fmt.Print("\n")
		return term.ReadPassword(int(os.Stdin.Fd()))
	}); err != nil {
		log.Fatalf("Could not change the YubiKey PIV PIN: %v. Check `ykman piv info` before retrying.", explainPIVCredentialRejection(err))
	}
	if err := yk.SetPUK(piv.DefaultPUK, string(pin)); err != nil {
		log.Fatalf("Could not change the YubiKey PIV PUK: %v. The PIN has already changed. Check `ykman piv info` before retrying.", explainPIVCredentialRejection(err))
	}

	key := make([]byte, 24)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	if err := yk.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		log.Fatalf("Could not change the PIV management key: %v. The PIN and PUK have already changed.", err)
	}
	if err := yk.SetMetadata(key, &piv.Metadata{
		ManagementKey: &key,
	}); err != nil {
		log.Fatalln("Failed to save management key metadata:", err)
	}
	if authorizePIN {
		if err := yk.VerifyPIN(string(pin)); err != nil {
			log.Fatalf("Could not verify the new PIV PIN before sealing PQ seeds: %v", err)
		}
	}

	return key
}

// setDefaultPIN replaces the factory PIN. A setup that stopped after this
// step left the default management key, so a rerun asks for the PIN it set.
func setDefaultPIN(yk interface{ SetPIN(string, string) error }, pin string, currentPIN func() ([]byte, error)) error {
	err := yk.SetPIN(piv.DefaultPIN, pin)
	if !errors.As(err, new(piv.AuthErr)) {
		return err
	}
	fmt.Println("The PIN is no longer the default; an earlier setup may have changed it.")
	current, err := currentPIN()
	if err != nil {
		return err
	}
	defer clear(current)
	return yk.SetPIN(string(current), pin)
}

func generateAndStoreKey(yk *piv.YubiKey, managementKey []byte, sc setupSlot, attestation bool) crypto.PublicKey {
	pub, err := yk.GenerateKey(managementKey, sc.Slot, sc.Key)
	if err != nil {
		log.Fatalf("Could not generate the requested key in PIV slot %s: %v. Setup stopped without switching algorithms.", sc.Slot, err)
	}
	if !sc.isPaired() && !sc.isSplit() {
		if sc.Algorithm == algorithmMLKEM768 {
			if err := printConfiguredPublicKey(os.Stdout, yk, sc.slotConfig, attestation); err != nil {
				log.Fatalf("Failed to print configured public key for slot %s: %v", sc.Slot.String(), err)
			}
		} else {
			storeAndPrintStandaloneKey(yk, managementKey, sc.slotConfig, sc.Algorithm, pub)
			if attestation {
				if err := printIdentityAttestation(os.Stdout, yk, sc.slotConfig); err != nil {
					log.Fatal(err)
				}
			}
		}
	}
	return pub
}

func needsStoredCertificate(yk *piv.YubiKey, slot piv.Slot) bool {
	if !supportsKeyInfo(yk) {
		return true
	}
	info, err := yk.KeyInfo(slot)
	if metadataCommandUnsupported(err) {
		return true
	}
	if err != nil {
		log.Fatalln("Failed to read generated key metadata:", err)
	}
	if info.PublicKey == nil {
		log.Fatalln("Generated key metadata has no public key")
	}
	return false
}

func storeAndPrintStandaloneKey(yk *piv.YubiKey, managementKey []byte, sc slotConfig, algorithm piv.Algorithm, pub crypto.PublicKey) {
	if (algorithm == piv.AlgorithmEC256 || algorithm == piv.AlgorithmEC384 || algorithm == piv.AlgorithmEd25519) && needsStoredCertificate(yk, sc.Slot) {
		priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			log.Fatalln("Failed to generate parent key:", err)
		}
		// Legacy devices need this stored wrapper for public-key discovery.
		parent := &x509.Certificate{
			Subject: pkix.Name{
				Organization:       []string{"yubikey-agent"},
				OrganizationalUnit: []string{Version},
			},
			PublicKey: priv.Public(),
		}
		template := &x509.Certificate{
			Subject: pkix.Name{
				CommonName: "SSH key",
			},
			NotAfter:     time.Now().AddDate(42, 0, 0),
			NotBefore:    time.Now(),
			SerialNumber: randomSerialNumber(),
			KeyUsage:     x509.KeyUsageKeyAgreement | x509.KeyUsageDigitalSignature,
		}
		certBytes, err := x509.CreateCertificate(rand.Reader, template, parent, pub, priv)
		if err != nil {
			log.Fatalln("Failed to generate certificate:", err)
		}
		cert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			log.Fatalln("Failed to parse certificate:", err)
		}
		if err := yk.SetCertificate(managementKey, sc.Slot, cert); err != nil {
			log.Fatalln("Failed to store certificate:", err)
		}
	}
	if isMLDSAAlgorithm(algorithm) {
		pemKey, err := marshalPublicKeyPEM(pub)
		if err != nil {
			log.Fatalln("Failed to encode PIV public key:", err)
		}
		fmt.Printf("\n🔑 Slot %s PIV public key (SPKI PEM, not an SSH identity):\n%s", sc.Slot, pemKey)
		return
	}
	sshKey, err := unpairedPublicKey(sc, pub)
	if err != nil {
		log.Fatalln("Failed to generate public key:", err)
	}

	keyMsg := ""

	if sc.Purpose == PurposeEncryption {
		keyMsg = " [encryption only - will not work for SSH]"
	}

	fmt.Println("")
	fmt.Printf("🔑 Slot %s SSH public key%s:\n", sc.Slot.String(), keyMsg)
	os.Stdout.Write(ssh.MarshalAuthorizedKey(sshKey))
}

func supportsEd25519(v piv.Version) bool {
	return v.Major > 5 || (v.Major == 5 && v.Minor >= 7)
}

func randomSerialNumber() *big.Int {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		log.Fatalln("Failed to generate serial number:", err)
	}
	return serialNumber
}
