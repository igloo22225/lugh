// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package agent

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"runtime/debug"
	"slices"
	"unicode/utf8"

	"filippo.io/yubikey-agent/internal/pqwire"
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

func isMLDSAAlgorithm(algorithm piv.Algorithm) bool {
	return algorithm == algorithmMLDSA44 || algorithm == algorithmMLDSA87
}

// configuredSlotAlgorithm is the algorithm required by a configured role, or
// zero when the slot follows the legacy firmware-dependent selection.
func configuredSlotAlgorithm(sc slotConfig) piv.Algorithm {
	switch {
	case sc.SignatureAlgorithm == pqwire.KeyAlgoMLDSA87P384:
		if sc.PostQuantum == PostQuantumPQ {
			return algorithmMLDSA87
		}
		return piv.AlgorithmEC384
	case sc.isSplit() && sc.Purpose == PurposeSignature:
		return piv.AlgorithmEd25519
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

func setupAlgorithm(version piv.Version, sc slotConfig) (piv.Algorithm, error) {
	if !sc.validSignatureProfile(sc.SignatureAlgorithm) {
		return 0, errors.New("invalid signature algorithm configuration")
	}
	if !sc.isSplit() && !sc.isPaired() {
		return 0, nil
	}
	if !supportsSlotAttestation(version) {
		return 0, errors.New("PQ key generation requires YubiKey firmware 4.3 or later")
	}
	if sc.isPaired() && !hardwarePQEnabled {
		return 0, errors.New("hardware PQ provider is not available in this build")
	}
	if sc.isPaired() && version.Major < 6 {
		return 0, errors.New(experimentalHardwarePQ)
	}
	algorithm := configuredSlotAlgorithm(sc)
	switch algorithm {
	case piv.AlgorithmEC384:
	case piv.AlgorithmEd25519:
		if sc.Purpose != PurposeSignature {
			return 0, errors.New("Ed25519 is incompatible with an encryption slot")
		}
	case piv.AlgorithmX25519:
		if sc.Purpose != PurposeEncryption {
			return 0, errors.New("X25519 is incompatible with a signature slot")
		}
	case algorithmMLDSA44, algorithmMLDSA87:
		if sc.Purpose != PurposeSignature || sc.PostQuantum == PostQuantumClassical {
			return 0, errors.New("ML-DSA conflicts with the configured role or purpose")
		}
	case algorithmMLKEM768:
		if sc.Purpose != PurposeEncryption || sc.PostQuantum != PostQuantumPQ || !sc.isPaired() {
			return 0, errors.New("ML-KEM conflicts with the configured role or purpose")
		}
	default:
		return 0, fmt.Errorf("unsupported setup algorithm %d", algorithm)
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
	keepPolicy bool
}

// preflightSetup resolves all selected keys before any device mutation.
func preflightSetup(version piv.Version, slots []slotConfig, touch piv.TouchPolicy, pin piv.PINPolicy) ([]setupSlot, error) {
	if version == (piv.Version{Patch: 1}) {
		return nil, errors.New("unresolved development firmware version 0.0.1")
	}
	if err := rejectSplitOnNative(version, slots); err != nil {
		return nil, err
	}
	if pin == 0 {
		pin = piv.PINPolicyOnce
	}
	planned := make([]setupSlot, 0, len(slots))
	seen := make(map[uint32]bool, len(slots))
	for _, sc := range slots {
		if slot, ok := lookupSlot(fmt.Sprintf("%x", sc.Slot.Key)); !ok || slot != sc.Slot {
			return nil, fmt.Errorf("invalid PIV slot for %s", slotDisplayName(sc))
		}
		if sc.isPaired() && !slices.ContainsFunc(slots, func(peer slotConfig) bool {
			return peer.Slot == sc.PairedSlot && peer.PairedSlot == sc.Slot && peer.PostQuantum != sc.PostQuantum && peer.PostQuantum != "" && peer.Purpose == sc.Purpose
		}) {
			return nil, fmt.Errorf("slot %s requires its reciprocal pair in the same setup", slotDisplayName(sc))
		}
		if seen[sc.Slot.Key] {
			return nil, fmt.Errorf("slot %s is configured more than once for setup", slotDisplayName(sc))
		}
		seen[sc.Slot.Key] = true
		algorithm, err := setupAlgorithm(version, sc)
		if err != nil {
			return nil, fmt.Errorf("slot %s: %w", slotDisplayName(sc), err)
		}
		slotPIN := pin
		if sc.pinPolicy != 0 {
			slotPIN = sc.pinPolicy
		}
		slotTouch := touch
		if sc.componentOnly() {
			slotTouch = piv.TouchPolicyNever
		} else if sc.touchPolicy != 0 {
			slotTouch = sc.touchPolicy
		} else if sc.SkipTouch {
			slotTouch = piv.TouchPolicyNever
		}
		planned = append(planned, setupSlot{slotConfig: sc, Key: piv.Key{
			Algorithm: algorithm, PINPolicy: slotPIN, TouchPolicy: slotTouch,
		}})
	}
	return planned, nil
}

func parsePINPolicy(s string) (piv.PINPolicy, error) {
	switch s {
	case "once":
		return piv.PINPolicyOnce, nil
	case "always":
		return piv.PINPolicyAlways, nil
	case "never":
		return piv.PINPolicyNever, nil
	default:
		return 0, fmt.Errorf("invalid PIN policy %q: must be \"once\", \"always\", or \"never\"", s)
	}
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
		if isPINBlocked(err) {
			printPINLockout(os.Stderr)
		}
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
		fmt.Fprintln(out, "🔐 The PQ private operations run on the YubiKey.")
	}
	if softwarePQ {
		fmt.Fprintln(out, "\n⚠️  Post-quantum protection runs on this computer for these identities:")
		for _, sc := range slots {
			if sc.isSplit() {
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
		fmt.Fprintln(out, `
    For hybrid keys, your YubiKey still handles the classical part of
    signing or encryption.`)
	}
}

func printSetupComplete(out io.Writer, slots []setupSlot) {
	fmt.Fprintln(out)
	fmt.Fprintln(out, "✅ Done! This YubiKey is ready to go.")
	var touch piv.TouchPolicy
	var baseSSH, namedSSH bool
	for _, sc := range slots {
		if sc.TouchPolicy == piv.TouchPolicyAlways {
			touch = piv.TouchPolicyAlways
		} else if sc.TouchPolicy == piv.TouchPolicyCached && touch != piv.TouchPolicyAlways {
			touch = piv.TouchPolicyCached
		}
		if sc.componentOnly() || sc.Purpose != PurposeSignature {
			continue
		}
		if sc.Name == "" {
			baseSSH = true
		} else {
			namedSSH = true
		}
	}
	switch touch {
	case piv.TouchPolicyAlways:
		fmt.Fprintln(out, "🤏 When the YubiKey blinks, touch it to authorize the operation.")
	case piv.TouchPolicyCached:
		fmt.Fprintln(out, "🤏 When the YubiKey blinks, touch it to authorize the operation (cached for 15s).")
	}
	if baseSSH || namedSSH {
		fmt.Fprintln(out)
		fmt.Fprintln(out, "Next steps: ensure yubikey-agent is running via launchd, systemd, or another service.")
		if baseSSH {
			fmt.Fprintln(out, `Set SSH_AUTH_SOCK to the base socket and test with "ssh-add -L".`)
		}
		if namedSSH {
			fmt.Fprintln(out, "For named SSH identities, run with -l PATH and set IdentityAgent")
			fmt.Fprintln(out, "to PATH-<name> in your SSH config.")
		}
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
		record, err := deriveSetupPQRecord(sc, classical[sc.Slot], seed)
		if err != nil {
			return nil, err
		}
		inputs[len(inputs)-1].Slot = record.Slot
		inputs[len(inputs)-1].Pub = record.Pub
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
		case pqwire.KeyAlgoMLDSA87P384:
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
		pub, err := pqwire.NewCompositePublicKey(pq.PublicKey(), classical)
		if err != nil {
			return nil, err
		}
		return &pqRecord{Slot: byte(sc.Slot.Key), Pub: pub.Marshal()}, nil
	}

	pq, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, err
	}
	c, err := pivKEMPublicKey(classical)
	if err != nil {
		return nil, fmt.Errorf("slot %s: %w", sc.Slot, err)
	}
	if c.Curve() != sc.kemClassicalCurve() {
		return nil, fmt.Errorf("slot %s uses the wrong KEM curve", sc.Slot)
	}
	pub, err := pqwire.NewKEMPublicKey(pq.EncapsulationKey(), c)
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

func printSetupPQKeys(out io.Writer, yk attestationSource, index *pqIndex, slots []slotConfig, attestation bool) error {
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		record, err := sc.pqRecord(index)
		if err != nil {
			return err
		}
		pub, err := record.publicKey()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "\n🔑 Slot %s split public key:\n", slotDisplayName(sc))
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
		if isPINBlocked(err) {
			printPINLockout(os.Stderr)
		}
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
			if isPINBlocked(err) {
				printPINLockout(os.Stderr)
			}
			log.Fatalf("Could not verify the new PIV PIN before sealing PQ seeds: %v", err)
		}
	}

	return key
}

// setDefaultPIN replaces the factory PIN. A setup that stopped after this
// step left the default management key, so a rerun asks for the PIN it set.
func setDefaultPIN(yk interface{ SetPIN(string, string) error }, pin string, currentPIN func() ([]byte, error)) error {
	err := yk.SetPIN(piv.DefaultPIN, pin)
	var authErr piv.AuthErr
	if !errors.As(err, &authErr) || authErr.Retries == 0 {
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

func generateAndStoreKey(yk *piv.YubiKey, managementKey []byte, sc setupSlot) crypto.PublicKey {
	pub, err := yk.GenerateKey(managementKey, sc.Slot, sc.Key)
	if err != nil {
		log.Fatalf("Could not generate the requested key in PIV slot %s: %v. Setup stopped without switching algorithms.", sc.Slot, err)
	}
	return pub
}

func supportsEd25519(v piv.Version) bool {
	return v.Major > 5 || (v.Major == 5 && v.Minor >= 7)
}
