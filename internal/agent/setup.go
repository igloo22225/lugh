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

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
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
	Version = setupMsgUnknownVersion
}

func isMLDSAAlgorithm(algorithm piv.Algorithm) bool {
	return algorithm == algorithmMLDSA44 || algorithm == algorithmMLDSA87
}

// configuredSlotAlgorithm is the algorithm required by a configured role, or
// zero when the slot follows the legacy firmware-dependent selection.
func configuredSlotAlgorithm(sc slotConfig) piv.Algorithm {
	switch {
	case sc.isClassicalP384():
		return piv.AlgorithmEC384
	case sc.SignatureAlgorithm == pqwire.KeyAlgoMLDSA87P384:
		if sc.PostQuantum == PostQuantumPQ {
			return algorithmMLDSA87
		}
		return piv.AlgorithmEC384
	case sc.isSplit() || sc.componentOnly():
		if sc.Purpose == PurposeSignature {
			return piv.AlgorithmEd25519
		}
		switch sc.KEMCurve {
		case "p256":
			return piv.AlgorithmEC256
		case "p384":
			return piv.AlgorithmEC384
		default:
			return piv.AlgorithmX25519
		}
	case sc.PostQuantum == PostQuantumPQ && sc.Purpose == PurposeSignature:
		return algorithmMLDSA44
	case sc.PostQuantum == PostQuantumPQ:
		return algorithmMLKEM768
	default:
		return 0
	}
}

func setupAlgorithm(version piv.Version, sc slotConfig) (piv.Algorithm, error) {
	if !sc.validSignatureProfile(sc.SignatureAlgorithm) {
		return 0, errors.New(setupMsgInvalidSignatureAlgorithm)
	}
	if !sc.isSplit() && !sc.isPaired() && !sc.isClassicalP384() {
		return 0, nil
	}
	if !supportsSlotAttestation(version) {
		return 0, errors.New(setupMsgPQFirmwareRequired)
	}
	if sc.isPaired() && !hardwarePQEnabled {
		return 0, errors.New(setupMsgHardwarePQUnavailable)
	}
	if sc.isPaired() && version.Major < 6 {
		return 0, errors.New(experimentalHardwarePQ)
	}
	algorithm := configuredSlotAlgorithm(sc)
	switch algorithm {
	case piv.AlgorithmEC256, piv.AlgorithmEC384:
	case piv.AlgorithmEd25519:
		if sc.Purpose != PurposeSignature {
			return 0, errors.New(setupMsgEd25519EncryptionConflict)
		}
	case piv.AlgorithmX25519:
		if sc.Purpose != PurposeEncryption {
			return 0, errors.New(setupMsgX25519SignatureConflict)
		}
	case algorithmMLDSA44, algorithmMLDSA87:
		if sc.Purpose != PurposeSignature || sc.PostQuantum == PostQuantumClassical {
			return 0, errors.New(setupMsgMLDSARoleConflict)
		}
	case algorithmMLKEM768:
		if sc.Purpose != PurposeEncryption || sc.PostQuantum != PostQuantumPQ || !sc.isPaired() {
			return 0, errors.New(setupMsgMLKEMRoleConflict)
		}
	default:
		return 0, fmt.Errorf(setupMsgUnsupportedAlgorithm, algorithm)
	}
	if (algorithm == piv.AlgorithmEd25519 || algorithm == piv.AlgorithmX25519) && !supportsEd25519(version) {
		return 0, errors.New(setupMsgModernCurveFirmwareRequired)
	}
	return algorithm, nil
}

type setupSlot struct {
	slotConfig
	piv.Key
	keepPolicy bool
}

// preflightSetup resolves all selected keys before any device mutation.
func preflightSetup(version piv.Version, slots []slotConfig) ([]setupSlot, error) {
	if version == (piv.Version{Patch: 1}) {
		return nil, errors.New(setupMsgUnresolvedFirmware)
	}
	if err := rejectSplitOnNative(version, slots); err != nil {
		return nil, err
	}
	planned := make([]setupSlot, 0, len(slots))
	seen := make(map[uint32]bool, len(slots))
	for _, sc := range slots {
		if slot, ok := lookupSlotID(sc.Slot.Key); !ok || slot != sc.Slot {
			return nil, fmt.Errorf(setupMsgInvalidPIVSlot, slotDisplayName(sc))
		}
		if sc.isPaired() && !slices.ContainsFunc(slots, func(peer slotConfig) bool {
			return peer.Slot == sc.PairedSlot && peer.PairedSlot == sc.Slot && peer.PostQuantum != sc.PostQuantum && peer.PostQuantum != "" && peer.Purpose == sc.Purpose
		}) {
			return nil, fmt.Errorf(setupMsgReciprocalPairRequired, slotDisplayName(sc))
		}
		if seen[sc.Slot.Key] {
			return nil, fmt.Errorf(setupMsgDuplicateSlot, slotDisplayName(sc))
		}
		seen[sc.Slot.Key] = true
		algorithm, err := setupAlgorithm(version, sc)
		if err != nil {
			return nil, fmt.Errorf(setupMsgSlotError, slotDisplayName(sc), err)
		}
		slotPIN := piv.PINPolicyOnce
		if sc.pinPolicy != 0 {
			slotPIN = sc.pinPolicy
		}
		slotTouch := piv.TouchPolicyAlways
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
		return 0, fmt.Errorf(setupMsgInvalidPINPolicy, s)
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
		return 0, fmt.Errorf(setupMsgInvalidTouchPolicy, s)
	}
}

type storedManagementKeyToken interface {
	Metadata(pin string) (*piv.Metadata, error)
	ReadObject(tag uint32) ([]byte, error)
	SetPIN(oldPIN, newPIN string) error
	SetPUK(oldPUK, newPUK string) error
}

func isConditionsNotSatisfied(err error) bool {
	status, ok := apduStatus(err)
	return ok && status == 0x6985
}

var errNoStoredManagementKey = errors.New(setupMsgNoStoredManagementKey)

func retrieveStoredManagementKey(yk storedManagementKeyToken, pin []byte, readNewPIN func() ([]byte, error)) (mgmtKey, activePIN []byte, err error) {
	activePIN = pin
	md, err := yk.Metadata(string(pin))
	if err != nil && isConditionsNotSatisfied(err) {
		// FIPS can block protected metadata after PIN verification while a
		// credential is still at its default. Confirm storage before changes.
		if stored, serr := hasStoredManagementKeyFlag(yk); serr != nil || !stored {
			return nil, nil, err
		}
		if string(pin) == piv.DefaultPIN {
			newPIN, nerr := readNewPIN()
			if nerr != nil {
				clear(newPIN)
				return nil, nil, nerr
			}
			defer func() {
				if err != nil {
					clear(newPIN)
				}
			}()
			if serr := yk.SetPIN(piv.DefaultPIN, string(newPIN)); serr != nil {
				return nil, nil, fmt.Errorf(setupMsgChangePINFailed, explainPIVCredentialRejection(serr))
			}
			activePIN = newPIN
			md, err = yk.Metadata(string(activePIN))
		}
		// The management key and PIN are non-default. Only try the factory
		// PUK if metadata is still blocked, so a custom PUK loses no retries.
		if err != nil && isConditionsNotSatisfied(err) {
			if serr := yk.SetPUK(piv.DefaultPUK, string(activePIN)); serr != nil {
				return nil, nil, fmt.Errorf(setupMsgChangePUKFailed, explainPIVCredentialRejection(serr))
			}
			md, err = yk.Metadata(string(activePIN))
		}
	}
	if err != nil {
		return nil, nil, err
	}
	if md == nil || md.ManagementKey == nil {
		return nil, nil, errNoStoredManagementKey
	}
	return *md.ManagementKey, activePIN, nil
}

func (c *setupDevice) retrieveManagementKey() []byte {
	fmt.Print(setupMsgPINPrompt)
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	defer clear(pin)
	fmt.Print("\n")
	if err != nil {
		log.Fatalln(setupMsgReadPINFailed, err)
	}
	readNewPIN := func() ([]byte, error) {
		policy := newPIVCredentialPolicy(c.Version(), isKnownFIPSModel(c.YubiKey))
		fmt.Printf(setupMsgChooseCredential, policy.lengthDescription())
		fmt.Println(setupMsgSharedCredential)
		fmt.Println(setupMsgCredentialLockout)
		fmt.Println(setupMsgCredentialLockoutErases)
		fmt.Println("")
		newPIN, err := readNewPIVCredential(policy)
		if err != nil {
			return nil, err
		}
		fmt.Print(setupMsgRepeatCredential)
		repeat, err := term.ReadPassword(int(os.Stdin.Fd()))
		defer clear(repeat)
		fmt.Println()
		if err == nil && !bytes.Equal(repeat, newPIN) {
			err = errors.New(setupMsgPINMismatch)
		}
		return newPIN, err
	}
	mgmtKey, activePIN, err := retrieveStoredManagementKey(c.YubiKey, pin, readNewPIN)
	if err != nil {
		if err == errNoStoredManagementKey {
			log.Fatalln(err)
		}
		if isPINBlocked(err) {
			printPINLockout(os.Stderr)
		}
		log.Fatalln(setupMsgRetrieveManagementKeyFailed, err)
	}
	if !bytes.Equal(activePIN, pin) {
		defer clear(activePIN)
	}
	c.rememberPIN(activePIN)
	return mgmtKey
}

func connectForSetup() *piv.YubiKey {
	yk, err := openYK()
	if err != nil {
		log.Fatalln(setupMsgConnectFailed, err)
	}
	return yk
}

func runReset(yk *piv.YubiKey) {
	if err := printDestructiveWarning(os.Stdout,
		setupMsgResetWarningTitle,
		setupMsgResetWarningKeys,
		setupMsgResetWarningAccess,
		setupMsgResetWarningUndecryptable); err != nil {
		log.Fatalln(setupMsgResetWarningFailed, err)
	}
	fmt.Print(setupMsgResetPrompt)
	var res string
	if _, err := fmt.Scanln(&res); err != nil {
		log.Fatalln(setupMsgReadResponseFailed, err)
	}
	if res != "delete" {
		log.Fatalln(setupMsgAborting)
	}

	fmt.Println(setupMsgResetting)
	if err := yk.Reset(); err != nil {
		log.Fatalln(setupMsgResetFailed, err)
	}
}

func slotOccupied(yk *piv.YubiKey, slot piv.Slot) (bool, error) {
	var metadataErr error
	if supportsKeyInfo(yk) {
		info, err := yk.KeyInfo(slot)
		switch {
		case err == nil:
			if info.PublicKey == nil {
				return false, errors.New(setupMsgMetadataNoPublicKey)
			}
			return true, nil
		case errors.Is(err, piv.ErrNotFound):
			// A certificate object may still exist even when the key is absent.
		case metadataCommandUnsupported(err):
			metadataErr = err
		default:
			return false, fmt.Errorf(setupMsgGetKeyMetadata, err)
		}
	}
	_, err := yk.Certificate(slot)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, piv.ErrNotFound):
		if metadataErr != nil {
			return false, fmt.Errorf(setupMsgCannotConfirmEmptySlot, metadataErr)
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
		return false, fmt.Errorf(setupMsgGetCertificate, err)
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

func printSetupProviderWarnings(out io.Writer, version piv.Version, slots []slotConfig, onTokenPQ bool) {
	softwarePQ := hasSplitSlots(slots)
	if hardwarePQEnabled && onTokenPQ {
		fmt.Fprintln(out, setupMsgHardwarePQWarningPrefix+experimentalHardwarePQ)
		fmt.Fprintln(out, setupMsgHardwarePQOperations)
	}
	if softwarePQ {
		fmt.Fprintln(out, setupMsgSoftwarePQWarning)
		for _, sc := range slots {
			if sc.isSplit() {
				fmt.Fprintf(out, setupMsgSoftwarePQSlot, slotDisplayName(sc))
			}
		}
		fmt.Fprintln(out, setupMsgSoftwarePQExplanation)
		if version.Major < 6 {
			fmt.Fprint(out, setupMsgSoftwarePQFirmware+"\n")
		}
		fmt.Fprintln(out, setupMsgSoftwarePQTrust)
		fmt.Fprintln(out, setupMsgSoftwarePQClassical)
	}
	if slices.ContainsFunc(slots, func(sc slotConfig) bool { return sc.isClassicalP384() }) {
		fmt.Fprintln(out, setupMsgNonPQWarning)
		for _, sc := range slots {
			if sc.isClassicalP384() {
				fmt.Fprintf(out, setupMsgNonPQSlot, slotDisplayName(sc))
			}
		}
		fmt.Fprint(out, setupMsgNonPQExplanation)
	}
}

func printSetupComplete(out io.Writer, slots []setupSlot) {
	fmt.Fprintln(out)
	fmt.Fprintln(out, setupMsgComplete)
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
		fmt.Fprintln(out, setupMsgTouchRequired)
	case piv.TouchPolicyCached:
		fmt.Fprintln(out, setupMsgTouchCachedHint)
	}
	if baseSSH || namedSSH {
		fmt.Fprintln(out)
		fmt.Fprintln(out, setupMsgNextSteps)
		if baseSSH {
			fmt.Fprintln(out, setupMsgBaseSSHNextSteps)
		}
		if namedSSH {
			fmt.Fprintln(out, setupMsgNamedSSHNextSteps)
			fmt.Fprintln(out, setupMsgNamedSSHConfig)
		}
	}
	fmt.Fprintln(out)
	fmt.Fprintln(out, setupMsgBackupReminder)
}

func makeSetupPQSeeds(slots []slotConfig) (_ []pqInput, err error) {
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
		inputs = append(inputs, pqInput{Slot: byte(sc.Slot.Key), Seed: seed})
	}
	return inputs, nil
}

func deriveSetupPQInputs(inputs []pqInput, slots []slotConfig, classical map[piv.Slot]crypto.PublicKey) error {
	i := 0
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		record, err := deriveSetupPQRecord(sc, classical[sc.Slot], inputs[i].Seed)
		if err != nil {
			return err
		}
		inputs[i].Pub = record.Pub
		i++
	}
	return nil
}

func makeSetupPQInputs(slots []slotConfig, classical map[piv.Slot]crypto.PublicKey) ([]pqInput, error) {
	inputs, err := makeSetupPQSeeds(slots)
	if err != nil {
		return nil, err
	}
	if err := deriveSetupPQInputs(inputs, slots, classical); err != nil {
		clearSetupPQInputs(inputs)
		return nil, err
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
				return nil, fmt.Errorf(setupMsgSlotNotEd25519, sc.Slot)
			}
		case pqwire.KeyAlgoMLDSA87P384:
			params = mldsa.MLDSA87()
			if setupPublicAlgorithm(classical) != piv.AlgorithmEC384 {
				return nil, fmt.Errorf(setupMsgSlotNotP384, sc.Slot)
			}
		default:
			return nil, errors.New(setupMsgUnsupportedSplitSignature)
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
		return nil, fmt.Errorf(setupMsgSlotError, sc.Slot, err)
	}
	if c.Curve() != sc.kemClassicalCurve() {
		return nil, fmt.Errorf(setupMsgWrongKEMCurve, sc.Slot)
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
		record, err := sc.pqRecord(index)
		if err != nil {
			return err
		}
		pub, err := record.publicKey()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, setupMsgSplitPublicKey, slotDisplayName(sc))
		if _, err := out.Write(ssh.MarshalAuthorizedKey(pub)); err != nil {
			return err
		}
		if attestation {
			if err := printIdentityAttestation(out, yk, sc); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(out, setupMsgPQMetadataSaved)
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
		return setupMsgCredentialLengthBytes
	}
	if p.minimum == 8 {
		return setupMsgCredentialLengthFIPS
	}
	return setupMsgCredentialLengthCharacters
}

func (p pivCredentialPolicy) validate(pin []byte) error {
	// PIV carries the credential in an eight-byte field even on firmware
	// that counts Unicode code points for its minimum length.
	if len(pin) > pivCredentialMaxBytes {
		return fmt.Errorf(setupMsgCredentialTooManyBytes, len(pin), pivCredentialMaxBytes)
	}
	length, unit := len(pin), setupMsgCredentialUnitBytes
	if p.countCharacters {
		length, unit = 0, setupMsgCredentialUnitCharacters
		for remaining := pin; len(remaining) != 0; {
			r, size := utf8.DecodeRune(remaining)
			if r == utf8.RuneError && size == 1 {
				return errors.New(setupMsgCredentialInvalidUTF8)
			}
			length++
			remaining = remaining[size:]
		}
	}
	if length < p.minimum {
		return fmt.Errorf(setupMsgCredentialTooShort, length, unit, p.minimum)
	}
	return nil
}

func explainPIVCredentialRejection(err error) error {
	// For CHANGE REFERENCE DATA, 0x6985 is a rejection of the new value.
	if isConditionsNotSatisfied(err) {
		return fmt.Errorf(setupMsgCredentialCardRejection, err)
	}
	return err
}

func readNewPIVCredential(policy pivCredentialPolicy) ([]byte, error) {
	for {
		fmt.Print(setupMsgNewCredentialPrompt)
		pin, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			clear(pin)
			return nil, err
		}
		if err := policy.validate(pin); err != nil {
			clear(pin)
			fmt.Printf(setupMsgCredentialRejected, err, policy.lengthDescription())
			continue
		}
		return pin, nil
	}
}

func (c *setupDevice) setupPINAndManagementKey(authorizePIN bool) []byte {
	policy := newPIVCredentialPolicy(c.Version(), isKnownFIPSModel(c.YubiKey))
	fmt.Printf(setupMsgChooseCredential, policy.lengthDescription())
	fmt.Println(setupMsgSharedCredential)
	fmt.Println(setupMsgCredentialLockout)
	fmt.Println(setupMsgCredentialLockoutErases)
	fmt.Println("")
	pin, err := readNewPIVCredential(policy)
	if err != nil {
		log.Fatalln(setupMsgReadPINFailed, err)
	}
	defer clear(pin)
	fmt.Print(setupMsgRepeatCredential)
	repeat, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Print("\n")
	if err != nil {
		log.Fatalln(setupMsgReadPINFailed, err)
	} else if !bytes.Equal(repeat, pin) {
		log.Fatalln(setupMsgPINMismatch)
	}
	defer clear(repeat)

	fmt.Println("")
	fmt.Println(setupMsgReticulating)

	// Let the card validate both new codes before replacing its management key.
	if err := setDefaultPIN(c.YubiKey, string(pin), func() ([]byte, error) {
		fmt.Print(setupMsgCurrentPINPrompt)
		defer fmt.Print("\n")
		return term.ReadPassword(int(os.Stdin.Fd()))
	}); err != nil {
		if isPINBlocked(err) {
			printPINLockout(os.Stderr)
		}
		log.Fatalf(setupMsgChangePINFailed, explainPIVCredentialRejection(err))
	}
	if err := c.YubiKey.SetPUK(piv.DefaultPUK, string(pin)); err != nil {
		log.Fatalf(setupMsgChangePUKFailed, explainPIVCredentialRejection(err))
	}

	key := make([]byte, 24)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	if err := c.YubiKey.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		log.Fatalf(setupMsgChangeManagementKeyFailed, err)
	}
	if err := c.YubiKey.SetMetadata(key, &piv.Metadata{
		ManagementKey: &key,
	}); err != nil {
		log.Fatalln(setupMsgSaveManagementKeyFailed, err)
	}
	if authorizePIN {
		if err := c.YubiKey.VerifyPIN(string(pin)); err != nil {
			if isPINBlocked(err) {
				printPINLockout(os.Stderr)
			}
			log.Fatalf(setupMsgVerifyNewPINFailed, err)
		}
	}

	c.rememberPIN(pin)
	return key
}

// setDefaultPIN replaces the factory PIN. A setup that stopped after this
// step left the default management key, so a rerun asks for the PIN it set.
// currentPIN is a callback so it prompts only on non-default PINs and tests can stub it.
func setDefaultPIN(yk interface{ SetPIN(string, string) error }, pin string, currentPIN func() ([]byte, error)) error {
	err := yk.SetPIN(piv.DefaultPIN, pin)
	var authErr piv.AuthErr
	if !errors.As(err, &authErr) || authErr.Retries == 0 {
		return err
	}
	fmt.Println(setupMsgNonDefaultPIN)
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
		log.Fatalf(setupMsgGenerateKeyFailed, sc.Slot, err)
	}
	return pub
}

func supportsEd25519(v piv.Version) bool {
	return v.Major > 5 || (v.Major == 5 && v.Minor >= 7)
}
