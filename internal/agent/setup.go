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

// defaultSetupTouchPolicy is the touch policy for keys without an explicit one.
var defaultSetupTouchPolicy = piv.TouchPolicyAlways

// setupIO overrides setup terminal I/O and prompts; nil fields use the terminal.
type setupIO struct {
	out                    io.Writer
	errOut                 io.Writer
	readPIN                func() ([]byte, error) // result is copied; setup clears its copy
	confirm                func(string) (bool, error)
	confirmReplacement     func() error
	confirmNonPQ           func([]slotConfig) error
	confirmUnverifiedPre53 func([]slotConfig, bool) error
	confirmUpstreamUpgrade func() error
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
		slotTouch := defaultSetupTouchPolicy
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

var errNoStoredManagementKey = errors.New(setupMsgNoStoredManagementKey)

func retrieveStoredManagementKey(yk storedManagementKeyToken, pin []byte, readNewPIN func() ([]byte, error)) (mgmtKey, activePIN []byte, err error) {
	activePIN = pin
	md, err := yk.Metadata(string(pin))
	if err != nil && isConditionsNotSatisfied(err) {
		// 5.7.4 FIPS can block protected metadata while a credential is still at its default.
		if !hasStoredManagementKeyFlag(yk) {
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
		// Retry metadata before changing the factory PUK to spare custom PUK retries.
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

func (c *setupDevice) retrieveManagementKey() ([]byte, error) {
	out := c.out()
	fmt.Fprint(out, setupMsgPINPrompt)
	pin, err := c.readPIN()
	defer clear(pin)
	fmt.Fprint(out, "\n")
	if err != nil {
		return nil, fmt.Errorf("%s %w", setupMsgReadPINFailed, err)
	}
	mgmtKey, activePIN, err := retrieveStoredManagementKey(c.YubiKey, pin, c.readConfirmedNewCredential)
	if err != nil {
		if err == errNoStoredManagementKey {
			return nil, err
		}
		if isPINBlocked(err) {
			printPINLockout(c.errOut())
		}
		return nil, fmt.Errorf("%s %w", setupMsgRetrieveManagementKeyFailed, err)
	}
	if !bytes.Equal(activePIN, pin) {
		defer clear(activePIN)
	}
	c.rememberPIN(activePIN)
	return mgmtKey, nil
}

func connectForSetup() *piv.YubiKey {
	yk, err := openYK()
	if err != nil {
		log.Fatalln(setupMsgConnectFailed, err)
	}
	return yk
}

func runReset(yk *piv.YubiKey) {
	if err := runResetWithIO(yk, os.Stdin, os.Stdout); err != nil {
		log.Fatalln(err)
	}
}

// runResetWithIO asks for confirmation on in/out; nil uses the terminal.
func runResetWithIO(yk *piv.YubiKey, in io.Reader, out io.Writer) error {
	if in == nil {
		in = os.Stdin
	}
	if out == nil {
		out = os.Stdout
	}
	if err := printDestructiveWarning(out,
		setupMsgResetWarningTitle,
		setupMsgResetWarningKeys,
		setupMsgResetWarningAccess,
		setupMsgResetWarningUndecryptable); err != nil {
		return fmt.Errorf("%s %w", setupMsgResetWarningFailed, err)
	}
	fmt.Fprint(out, setupMsgResetPrompt)
	var res string
	if _, err := fmt.Fscanln(in, &res); err != nil {
		return fmt.Errorf("%s %w", setupMsgReadResponseFailed, err)
	}
	if res != "delete" {
		return errors.New(setupMsgAborting)
	}

	fmt.Fprintln(out, setupMsgResetting)
	if err := yk.Reset(); err != nil {
		return fmt.Errorf("%s %w", setupMsgResetFailed, err)
	}
	return nil
}

func slotOccupied(yk *piv.YubiKey, slot piv.Slot) (bool, error) {
	if supportsKeyInfo(yk) {
		state, err := inspectSetupSlot(yk, 0, slot)
		return state.occupied, err
	}
	// Check certificates first: pre-5.3 attestation fails on imported keys and clears PIN authorization.
	if _, err := yk.Certificate(slot); err == nil {
		return true, nil
	} else if !errors.Is(err, piv.ErrNotFound) {
		return false, fmt.Errorf(setupMsgGetCertificate, err)
	}
	if supportsSlotAttestation(yk.Version()) {
		if _, err := yk.Attest(slot); !errors.Is(err, piv.ErrNotFound) {
			return err == nil, err
		}
	}
	return false, nil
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

func pivCredentialCountsCharacters(v piv.Version) bool {
	return v.Major > 5 || (v.Major == 5 && v.Minor >= 7)
}

func newPIVCredentialPolicy(version piv.Version, fips bool) pivCredentialPolicy {
	policy := pivCredentialPolicy{minimum: 6, countCharacters: pivCredentialCountsCharacters(version)}
	if policy.countCharacters && fips {
		policy.minimum = pivCredentialMaxBytes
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
		if !utf8.Valid(pin) {
			return errors.New(setupMsgCredentialInvalidUTF8)
		}
		length, unit = utf8.RuneCount(pin), setupMsgCredentialUnitCharacters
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

func readNewPIVCredential(policy pivCredentialPolicy, out io.Writer, readPIN func() ([]byte, error)) ([]byte, error) {
	for {
		fmt.Fprint(out, setupMsgNewCredentialPrompt)
		pin, err := readPIN()
		fmt.Fprintln(out)
		if err != nil {
			clear(pin)
			return nil, err
		}
		if err := policy.validate(pin); err != nil {
			clear(pin)
			fmt.Fprintf(out, setupMsgCredentialRejected, err, policy.lengthDescription())
			continue
		}
		return pin, nil
	}
}

func (c *setupDevice) readConfirmedNewCredential() ([]byte, error) {
	v := c.Version()
	// Only firmware 5.7+ changes the minimum credential length on FIPS models.
	fips := pivCredentialCountsCharacters(v) && isKnownFIPSModel(c.YubiKey)
	policy := newPIVCredentialPolicy(v, fips)
	out := c.out()
	fmt.Fprintf(out, setupMsgChooseCredential, policy.lengthDescription())
	fmt.Fprintln(out, setupMsgSharedCredential)
	fmt.Fprintln(out, setupMsgCredentialLockout)
	fmt.Fprintln(out, setupMsgCredentialLockoutErases)
	fmt.Fprintln(out, "")
	newPIN, err := readNewPIVCredential(policy, out, c.readPIN)
	if err != nil {
		return nil, err
	}
	fmt.Fprint(out, setupMsgRepeatCredential)
	repeat, err := c.readPIN()
	defer clear(repeat)
	fmt.Fprintln(out)
	if err == nil && !bytes.Equal(repeat, newPIN) {
		err = errors.New(setupMsgPINMismatch)
	}
	if err != nil {
		clear(newPIN)
		return nil, err
	}
	return newPIN, nil
}

func setupCurrentPIN(input []byte) string {
	if len(input) == 0 {
		return piv.DefaultPIN
	}
	return string(input)
}

func (c *setupDevice) setupPINAndManagementKey(defaultPINVerified bool) (_ []byte, err error) {
	out := c.out()
	var current []byte
	if !defaultPINVerified {
		fmt.Fprint(out, setupMsgCurrentPINPrompt)
		var err error
		current, err = c.readPIN()
		fmt.Fprintln(out)
		if err != nil {
			clear(current)
			return nil, fmt.Errorf("%s %w", setupMsgReadPINFailed, err)
		}
	}
	pin, err := c.readConfirmedNewCredential()
	if err != nil {
		clear(current)
		return nil, fmt.Errorf("%s %w", setupMsgReadPINFailed, err)
	}
	defer clear(pin)
	fmt.Fprintln(out)
	fmt.Fprintln(out, setupMsgReticulating)

	// Let the card validate both new codes before replacing its management key.
	err = c.YubiKey.SetPIN(setupCurrentPIN(current), string(pin))
	clear(current)
	if err != nil {
		if isPINBlocked(err) {
			printPINLockout(c.errOut())
		}
		return nil, fmt.Errorf(setupMsgChangePINFailed, explainPIVCredentialRejection(err))
	}
	if err := c.YubiKey.SetPUK(piv.DefaultPUK, string(pin)); err != nil {
		return nil, fmt.Errorf(setupMsgChangePUKFailed, explainPIVCredentialRejection(err))
	}

	key := make([]byte, 24)
	defer func() {
		if err != nil {
			clear(key)
		}
	}()
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := c.YubiKey.SetManagementKey(piv.DefaultManagementKey, key); err != nil {
		return nil, fmt.Errorf(setupMsgChangeManagementKeyFailed, err)
	}
	if err := c.YubiKey.SetMetadata(key, &piv.Metadata{
		ManagementKey: &key,
	}); err != nil {
		return nil, fmt.Errorf("%s %w", setupMsgSaveManagementKeyFailed, err)
	}
	if err := c.YubiKey.VerifyPIN(string(pin)); err != nil {
		if isPINBlocked(err) {
			printPINLockout(c.errOut())
		}
		return nil, fmt.Errorf(setupMsgVerifyNewPINFailed, err)
	}

	c.rememberPIN(pin)
	return key, nil
}

func generateAndStoreKey(yk *piv.YubiKey, managementKey []byte, sc setupSlot) (crypto.PublicKey, error) {
	pub, err := yk.GenerateKey(managementKey, sc.Slot, sc.Key)
	if err != nil {
		return nil, fmt.Errorf(setupMsgGenerateKeyFailed, sc.Slot, err)
	}
	return pub, nil
}

func supportsEd25519(v piv.Version) bool {
	return v.Major > 5 || (v.Major == 5 && v.Minor >= 7)
}
