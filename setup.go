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
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"runtime/debug"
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

func isMLDSAAlgorithm(algorithm piv.Algorithm) bool {
	return algorithm == algorithmMLDSA44 || algorithm == algorithmMLDSA65 || algorithm == algorithmMLDSA87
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
	fmt.Print("\n")
	if err != nil {
		log.Fatalln("Failed to read PIN:", err)
	}
	md, err := yk.Metadata(string(pin))
	if err != nil {
		log.Fatalln("Failed to retrieve management key (wrong PIN?):", err)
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
	fmt.Print(`Do you want to reset the PIV applet? This will delete all PIV keys. Type "delete": `)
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

func runSetupSlots(yk *piv.YubiKey, slots []slotConfig, forceOverwrite bool, attestation bool, touchPolicy piv.TouchPolicy) {
	// Check for occupied slots (based on what the user submitted in their config)
	var occupied []slotConfig
	for _, sc := range slots {
		if busy, err := slotOccupied(yk, sc.Slot); err != nil || busy {
			occupied = append(occupied, sc)
		}
	}

	if len(occupied) > 0 && !forceOverwrite {
		log.Println("‼️  The following slots already have keys configured:")
		for _, sc := range occupied {
			log.Printf("  %s", slotDisplayName(sc))
		}
		log.Println("")
		log.Println("If you want to wipe all PIV keys and start fresh,")
		log.Println("use --really-delete-all-piv-keys ⚠️")
		log.Println("")
		log.Println("To set up an additional slot without wiping, use -slot:")
		log.Println("  yubikey-agent -setup -slot Signature")
		log.Fatalln("Possible slots: Authentication, Signature, KeyManagement, CardAuthentication, or retired slots 82-95")
	}

	// Determine whether this is a fresh device or a previously provisioned one.
	// A fresh device will still have the default management key.
	var key []byte
	if err := yk.SetManagementKey(piv.DefaultManagementKey, piv.DefaultManagementKey); err == nil {
		key = setupPINAndManagementKey(yk)
	} else {
		log.Println("Existing device configuration detected.")
		key = retrieveManagementKey(yk)
	}

	sigAlgorithm := piv.AlgorithmEC256
	if supportsEd25519(yk.Version()) {
		sigAlgorithm = piv.AlgorithmEd25519
		log.Println("ℹ️  Using Ed25519 for signature slots, x25519 for encryption slots (firmware >= 5.7.0)")
	} else {
		log.Println("ℹ️  Using ECDSA P-256 for signature and encryptionslots (Ed25519 requires firmware >= 5.7.0)")
	}

	if touchPolicy != piv.TouchPolicyAlways {
		log.Printf("ℹ️  Touch policy: %s", touchPolicyLabel(touchPolicy))
	}
	for _, sc := range slots {
		generateAndStoreKey(yk, key, sc, sigAlgorithm, attestation, touchPolicy)
	}

	fmt.Println("")
	fmt.Println("✅ Done! This YubiKey is ready to go.")
	if touchPolicy == piv.TouchPolicyAlways {
		fmt.Println("🤏 When the YubiKey blinks, touch it to authorize the login.")
	} else if touchPolicy == piv.TouchPolicyCached {
		fmt.Println("🤏 When the YubiKey blinks, touch it to authorize the login (cached for 15s).")
	}
	fmt.Println("")
	fmt.Println("Next steps: ensure yubikey-agent is running via launchd/systemd/...,")
	fmt.Println(`set the SSH_AUTH_SOCK environment variable, and test with "ssh-add -L"`)
	fmt.Println("")
	fmt.Println("💭 Remember: everything breaks, have a backup plan for when this YubiKey does.")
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

func setupPINAndManagementKey(yk *piv.YubiKey) []byte {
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

func generateAndStoreKey(yk *piv.YubiKey, managementKey []byte, sc slotConfig, algorithm piv.Algorithm, attestation bool, touchPolicy piv.TouchPolicy) {
	if sc.Purpose == PurposeEncryption && supportsEd25519(yk.Version()) {
		algorithm = piv.AlgorithmX25519
	}
	if sc.SkipTouch {
		touchPolicy = piv.TouchPolicyNever
	}
	pub, err := yk.GenerateKey(managementKey, sc.Slot, piv.Key{
		Algorithm:   algorithm,
		PINPolicy:   piv.PINPolicyOnce,
		TouchPolicy: touchPolicy,
	})
	if err != nil {
		log.Fatalln("Failed to generate key:", err)
	}
	var sshKey ssh.PublicKey

	if algorithm == piv.AlgorithmEC256 || algorithm == piv.AlgorithmEd25519 {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			log.Fatalln("Failed to generate parent key:", err)
		}
		// Generate and store a certificate in the slot. We do this for two reasons:
		// - We don't want to generate a fresh attestation every time we need the public key
		// - We need to check if the slot is used when setting up (could be done with yk.KeyInfo on firmware >= 5.3.0)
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
		sshKey, err = ssh.NewPublicKey(pub)
		if err != nil {
			log.Fatalln("Failed to generate public key:", err)
		}
	} else if algorithm == piv.AlgorithmX25519 {
		// X.509 doesn't support X25519 public keys
		ecdhPub, ok := pub.(*ecdh.PublicKey)
		if !ok {
			log.Fatalln("Expected X25519 public key, got:", fmt.Sprintf("%T", pub))
		}
		sshKey = newX25519SSHPublicKey(ecdhPub)
	} else {
		log.Fatalln("Unknown algorithm:", algorithm)
	}

	keyMsg := ""

	if sc.Purpose == PurposeEncryption {
		keyMsg = " [encryption only - will not work for SSH]"
	}

	fmt.Println("")
	fmt.Printf("🔑 Slot %s SSH public key%s:\n", sc.Slot.String(), keyMsg)
	os.Stdout.Write(ssh.MarshalAuthorizedKey(sshKey))
	if attestation {
		fmt.Printf("🧾 Slot %s Attestation:\n", sc.Slot.String())
		fmt.Println(generateValidationCert(yk, sc.Slot))
	}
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
