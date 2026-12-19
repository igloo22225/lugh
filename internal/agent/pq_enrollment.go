package agent

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
)

// runtimeToken permits all resolution and binding checks to run against a card
// or a test token, without requiring private-key operations.
type runtimeToken interface {
	Serial() (uint32, error)
	Version() piv.Version
	KeyInfo(piv.Slot) (piv.KeyInfo, error)
	Certificate(piv.Slot) (*x509.Certificate, error)
}

func (sc slotConfig) pqRecord(index *pqIndex) (*pqRecord, error) {
	if !sc.isSplit() {
		return nil, errors.New(enrollmentNotSplit)
	}
	if sc.Purpose == PurposeSignature {
		switch normalizeSignatureAlgorithm(sc.SignatureAlgorithm) {
		case "", pqwire.KeyAlgoMLDSA87P384:
		default:
			return nil, errors.New(enrollmentUnsupportedSplitAlgorithm)
		}
	}
	return index.record(byte(sc.Slot.Key), sc.pqSuite())
}

// keyInfo abstracts metadata vs. pre-5.3 attestation and lets tests pass KeyInfo directly.
func validateSplitEnrollment(index *pqIndex, serial uint32, slots []slotConfig, keyInfo func(piv.Slot) (piv.KeyInfo, error)) error {
	if index.Serial != serial {
		return fmt.Errorf(enrollmentSerialMismatch, index.Serial, serial)
	}
	seen := make(map[string]bool)
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		record, err := sc.pqRecord(index)
		if err != nil {
			return fmt.Errorf(enrollmentSlotError, slotDisplayName(sc), err)
		}
		id := string(record.Pub)
		if seen[id] {
			return fmt.Errorf(enrollmentDuplicateSplitIdentity)
		}
		seen[id] = true
	}
	// Validate every record, not only the identity requested on this socket.
	for i := range index.Keys {
		record := &index.Keys[i]
		pub, err := record.publicKey()
		if err != nil {
			return fmt.Errorf(enrollmentRecordError, i, err)
		}
		slot, ok := lookupSlotID(uint32(record.Slot))
		if !ok {
			return fmt.Errorf(enrollmentInvalidClassicalSlot, record.Slot)
		}
		info, err := keyInfo(slot)
		if err != nil {
			return fmt.Errorf(msgClassicalSlotError, slot, err)
		}
		if !validPQPINPolicy(info.PINPolicy) || !validPQTouchPolicy(info.TouchPolicy) {
			return fmt.Errorf(enrollmentInvalidClassicalPolicy, slot)
		}
		switch k := pub.(type) {
		case *pqwire.CompositePublicKey:
			if !setupPublicEqual(info.PublicKey, k.Classical()) ||
				(k.Type() == pqwire.KeyAlgoMLDSA87P384 && info.Algorithm != 0 && info.Algorithm != piv.AlgorithmEC384) {
				return fmt.Errorf(enrollmentClassicalSigningMismatch, slot)
			}
		case *pqwire.KEMPublicKey:
			p, err := pivKEMPublicKey(info.PublicKey)
			if err != nil || !p.Equal(k.Classical()) {
				return fmt.Errorf(enrollmentClassicalKEMMismatch, slot)
			}
		default:
			return fmt.Errorf(enrollmentUnsupportedRecordType, pub.Type())
		}
	}
	return nil
}

// Public enrollment metadata is stored on the card. A pending marker prevents
// runtime use while setup changes the identity or its sealed seed.
type enrollmentPins struct {
	Version              int
	Serial               uint32
	Pending              bool
	Slots                []enrollmentSlot
	Records              []enrollmentRecord
	NativeReplacements   []nativeReplacement
	PendingClassical     []classicalReplacement
	ExternalReplacements []externalHybridReplacement
}

// A pending replacement pins the old key binding, or the exact certificate
// digest when it does not also authorize replacing an unowned seed.
type externalHybridReplacement struct {
	Slot            byte
	Binding         [sha256.Size]byte
	CertificateOnly bool // Does not authorize replacing an unowned seed entry.
}

// A pending native pair is authorized for regeneration, never for reuse.
type nativeReplacement struct {
	PQ, Classical      uint8
	Name               string
	Purpose            SlotPurpose
	KEMCurve           string
	SignatureAlgorithm string
	SkipTouch          bool
	PINPolicy          piv.PINPolicy
	TouchPolicy        piv.TouchPolicy
}

func (r nativeReplacement) configs() (classical, pq slotConfig) {
	pqSlot, _ := lookupSlotID(uint32(r.PQ))
	classicalSlot, _ := lookupSlotID(uint32(r.Classical))
	pq = slotConfig{Slot: pqSlot, PairedSlot: classicalSlot, Name: r.Name, Purpose: r.Purpose,
		Provider: "hardware", PostQuantum: PostQuantumPQ, KEMCurve: r.KEMCurve,
		SignatureAlgorithm: r.SignatureAlgorithm, SkipTouch: r.SkipTouch, pinPolicy: r.PINPolicy, touchPolicy: r.TouchPolicy}
	classical = slotConfig{Slot: classicalSlot, PairedSlot: pqSlot, Purpose: r.Purpose,
		Provider: "hardware", PostQuantum: PostQuantumClassical, KEMCurve: r.KEMCurve,
		SignatureAlgorithm: r.SignatureAlgorithm, pinPolicy: r.PINPolicy}
	return classical, pq
}

// A pending standalone P-384 enrollment reserves its slot across interrupted
// setups on non-staged firmware, where no PQ seed proves the slot or policies.
// Configless retries refuse; same-config retries can finish publication without
// regenerating a key whose deterministic certificate already matches.
type classicalReplacement struct {
	Slot        uint8
	Name        string
	SkipTouch   bool
	PINPolicy   piv.PINPolicy
	TouchPolicy piv.TouchPolicy
}

func (r classicalReplacement) config() slotConfig {
	slot, _ := lookupSlotID(uint32(r.Slot))
	return slotConfig{
		Slot:               slot,
		Name:               r.Name,
		Purpose:            PurposeSignature,
		Provider:           "legacy",
		SignatureAlgorithm: ssh.KeyAlgoECDSA384,
		SkipTouch:          r.SkipTouch,
	}
}

type enrollmentSlot struct {
	Slot               uint32
	Name               string
	Purpose            SlotPurpose
	Provider           string
	Role               PostQuantumRole
	Pair               uint32
	KEMCurve           string
	SignatureAlgorithm string
	SkipTouch          bool
	Public             []byte
}

func (a enrollmentSlot) sameMetadata(b enrollmentSlot) bool {
	return a.Slot == b.Slot && a.Name == b.Name && a.Purpose == b.Purpose &&
		a.Provider == b.Provider && a.Role == b.Role && a.Pair == b.Pair &&
		a.KEMCurve == b.KEMCurve && a.SignatureAlgorithm == b.SignatureAlgorithm &&
		a.SkipTouch == b.SkipTouch
}

type enrollmentRecord struct {
	Slot   byte
	Public []byte
}

func pinSlot(sc slotConfig, pub []byte) enrollmentSlot {
	return enrollmentSlot{Slot: sc.Slot.Key, Name: sc.Name, Purpose: sc.Purpose, Provider: sc.Provider, Role: sc.PostQuantum, Pair: sc.PairedSlot.Key, KEMCurve: normalizeKEMCurve(sc.KEMCurve), SignatureAlgorithm: normalizeSignatureAlgorithm(sc.SignatureAlgorithm), SkipTouch: sc.SkipTouch, Public: bytes.Clone(pub)}
}

func nativeSigningPin(s enrollmentSlot) bool {
	return s.Provider == "hardware" && s.Purpose == PurposeSignature && s.Role == PostQuantumPQ && s.Pair != 0
}

func (p *enrollmentPins) configs() ([]slotConfig, error) {
	if p.Version != 1 || len(p.Slots) == 0 || len(p.Slots) > cardManifestMaxSlots || len(p.Records) > cardManifestMaxSlots {
		return nil, errors.New(enrollmentInvalidPins)
	}
	var slots []slotConfig
	seenSockets := make(map[string]bool)
	for _, s := range p.Slots {
		slot, ok := lookupSlotID(s.Slot)
		sc := slotConfig{Slot: slot, Name: s.Name, Purpose: s.Purpose, Provider: s.Provider, PostQuantum: s.Role, KEMCurve: normalizeKEMCurve(s.KEMCurve), SignatureAlgorithm: normalizeSignatureAlgorithm(s.SignatureAlgorithm), SkipTouch: s.SkipTouch}
		if !ok || (s.Purpose != PurposeSignature && s.Purpose != PurposeEncryption) ||
			(s.Provider != "" && s.Provider != "legacy" && s.Provider != "split" && s.Provider != "hardware") {
			return nil, errors.New(enrollmentInvalidPinnedSlot)
		}
		if sc.isSplit() && sc.PostQuantum != "" ||
			sc.Provider == "hardware" && sc.Purpose == PurposeEncryption && sc.PostQuantum == PostQuantumPQ && s.Pair == 0 {
			return nil, errors.New(enrollmentInvalidPinnedRole)
		}
		if s.KEMCurve != "" {
			split := sc.isSplit() && sc.PostQuantum == "" && s.Pair == 0 &&
				(s.KEMCurve == "p256" || s.KEMCurve == "p384" || s.KEMCurve == "x25519")
			native := sc.Provider == "hardware" && s.Pair != 0 &&
				(s.KEMCurve == "p256" || s.KEMCurve == "p384") &&
				(sc.PostQuantum == PostQuantumPQ || sc.PostQuantum == PostQuantumClassical)
			if sc.Purpose != PurposeEncryption || (!split && !native) {
				return nil, errors.New(enrollmentInvalidPinnedKEMCurve)
			}
		}
		if s.Pair != 0 {
			var found bool
			sc.PairedSlot, found = lookupSlotID(s.Pair)
			if !found {
				return nil, errors.New(enrollmentInvalidPinnedPair)
			}
		}
		if !sc.validSignatureProfile(s.SignatureAlgorithm) {
			return nil, errors.New(enrollmentInvalidPinnedAlgorithm)
		}
		if !sc.componentOnly() {
			if seenSockets[sc.Name] {
				return nil, errors.New(enrollmentDuplicatePinnedSocket)
			}
			seenSockets[sc.Name] = true
		}
		slots = append(slots, sc)
	}
	return slots, nil
}

var errPendingEnrollment = errors.New(enrollmentProvisioningIncomplete)

func checkSplitPins(p *enrollmentPins, index *pqIndex, slots []slotConfig) error {
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		record, err := sc.pqRecord(index)
		if err != nil {
			return err
		}
		want := pinSlot(sc, nil)
		if !slices.ContainsFunc(p.Slots, func(pin enrollmentSlot) bool {
			pin.SignatureAlgorithm = normalizeSignatureAlgorithm(pin.SignatureAlgorithm)
			return pin.sameMetadata(want) && bytes.Equal(pin.Public, record.Pub)
		}) {
			return fmt.Errorf(enrollmentSplitMetadataMismatch, slotDisplayName(sc))
		}
	}
	return nil
}

func hasSplitSlots(slots []slotConfig) bool {
	return slices.ContainsFunc(slots, func(sc slotConfig) bool { return sc.isSplit() })
}

func rejectSplitOnNative(v piv.Version, slots []slotConfig) error {
	if !tokenSupportsNativePQ(v) || !hasSplitSlots(slots) {
		return nil
	}
	var names []string
	for _, sc := range slots {
		if sc.isSplit() {
			names = append(names, slotDisplayName(sc))
		}
	}
	if !hardwarePQEnabled {
		return fmt.Errorf(enrollmentSoftwarePQNeedsHardwareBuild, strings.Join(names, ", "))
	}
	return fmt.Errorf(enrollmentSoftwarePQNeedsNewLayout, strings.Join(names, ", "))
}

// cardPQLayout contains public pins only. Private operations fetch their
// sealed seed from the live card.
func cardPQLayout(p *enrollmentPins) (*pqIndex, error) {
	index := &pqIndex{Serial: p.Serial, Keys: make([]pqRecord, len(p.Records))}
	for i, r := range p.Records {
		index.Keys[i] = pqRecord{Slot: r.Slot, Pub: r.Public}
	}
	if err := validatePQIndex(index); err != nil {
		return nil, fmt.Errorf(enrollmentInvalidPublicMetadata, err)
	}
	return index, nil
}

func makeEnrollmentPins(yk runtimeToken, serial uint32, slots []slotConfig, index *pqIndex) (*enrollmentPins, error) {
	p := &enrollmentPins{Version: 1, Serial: serial}
	for _, sc := range slots {
		if sc.componentOnly() {
			p.Slots = append(p.Slots, pinSlot(sc, nil))
			continue
		}
		var pub []byte
		if sc.isSplit() {
			if index == nil {
				return nil, errors.New(enrollmentMissingSplitRecords)
			}
			record, err := sc.pqRecord(index)
			if err != nil {
				return nil, err
			}
			pub = record.Pub
		} else {
			key, err := configuredPublicKey(yk, sc)
			if err != nil {
				return nil, err
			}
			pub = key.Marshal()
		}
		p.Slots = append(p.Slots, pinSlot(sc, pub))
	}
	if index != nil {
		for _, record := range index.Keys {
			p.Records = append(p.Records, enrollmentRecord{Slot: record.Slot, Public: bytes.Clone(record.Pub)})
		}
	}
	return p, nil
}

func verifyClassicalP384SlotInfo(yk runtimeToken, serial uint32, sc slotConfig, pinnedPublic []byte) (ssh.PublicKey, piv.KeyInfo, error) {
	cert, err := readClassicalCertificate(yk, sc.Slot)
	if err != nil && !errors.Is(err, piv.ErrNotFound) {
		return nil, piv.KeyInfo{}, err
	}
	info, err := splitKeyInfo(yk, serial)(sc.Slot)
	if err != nil {
		return nil, piv.KeyInfo{}, err
	}
	pub, err := unpairedPublicKey(sc, info.PublicKey)
	if err != nil {
		return nil, piv.KeyInfo{}, err
	}
	if cert != nil && !setupPublicEqual(cert.PublicKey, info.PublicKey) {
		return nil, piv.KeyInfo{}, fmt.Errorf(enrollmentPinnedKeyChanged, sc.Slot)
	}
	if pinnedPublic != nil && !bytes.Equal(pub.Marshal(), pinnedPublic) {
		return nil, piv.KeyInfo{}, fmt.Errorf(enrollmentPinnedKeyChanged, sc.Slot)
	}
	if card, ok := yk.(pqObjectReader); ok {
		binding, err := cardKeyBinding(info.PublicKey)
		if err != nil {
			return nil, piv.KeyInfo{}, err
		}
		obj, err := readCardPQObjectBound(card, byte(sc.Slot.Key), binding, true)
		if err != nil && !errors.Is(err, piv.ErrNotFound) && !errors.Is(err, errForeignCardPQObject) {
			return nil, piv.KeyInfo{}, err
		}
		if obj != nil {
			hasHybrid := obj.hybrid >= 0
			clearCardPQObject(obj)
			if hasHybrid {
				return nil, piv.KeyInfo{}, fmt.Errorf(enrollmentClassicalP384HybridConflict, sc.Slot)
			}
		}
	}
	return pub, info, nil
}

func verifyClassicalP384Slot(yk runtimeToken, serial uint32, sc slotConfig, pinnedPublic []byte) (ssh.PublicKey, error) {
	pub, _, err := verifyClassicalP384SlotInfo(yk, serial, sc, pinnedPublic)
	return pub, err
}

func verifyPinnedToken(yk runtimeToken, p *enrollmentPins, slots []slotConfig) error {
	for i, sc := range slots {
		if sc.isSplit() || sc.componentOnly() {
			continue
		}
		if sc.isClassicalP384() {
			if _, err := verifyClassicalP384Slot(yk, p.Serial, sc, p.Slots[i].Public); err != nil {
				return err
			}
			continue
		}
		pub, err := configuredPublicKey(yk, sc)
		if err != nil {
			return fmt.Errorf(enrollmentPinnedSlotError, sc.Slot, err)
		}
		if !bytes.Equal(pub.Marshal(), p.Slots[i].Public) {
			return fmt.Errorf(enrollmentPinnedKeyChanged, sc.Slot)
		}
	}
	return nil
}

func readAndValidateSplit(yk runtimeToken, serial uint32, slots []slotConfig) (*pqIndex, error) {
	index, _, err := readAndValidateSplitSlot(yk, serial, slots, piv.Slot{})
	return index, err
}

func readAndValidateSplitSlot(yk runtimeToken, serial uint32, slots []slotConfig, slot piv.Slot) (*pqIndex, piv.KeyInfo, error) {
	pins, err := readEnrollmentPins(yk, serial)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, piv.KeyInfo{}, setupRecoveryHint(yk, errors.New(enrollmentMissingPublicMetadata))
	}
	if err != nil {
		return nil, piv.KeyInfo{}, err
	}
	keyInfo := splitKeyInfo(yk, serial)
	var selected piv.KeyInfo
	index, err := validatePinnedSplitWithInfo(serial, slots, pins, func(s piv.Slot) (piv.KeyInfo, error) {
		info, err := keyInfo(s)
		if s == slot {
			selected = info
		}
		return info, err
	})
	return index, selected, err
}

func validatePinnedSplit(yk runtimeToken, serial uint32, slots []slotConfig, pins *enrollmentPins) (*pqIndex, error) {
	return validatePinnedSplitWithInfo(serial, slots, pins, splitKeyInfo(yk, serial))
}

func validatePinnedSplitWithInfo(serial uint32, slots []slotConfig, pins *enrollmentPins, keyInfo func(piv.Slot) (piv.KeyInfo, error)) (*pqIndex, error) {
	index, err := cardPQLayout(pins)
	if err != nil {
		return nil, err
	}
	if err := validateSplitEnrollment(index, serial, slots, keyInfo); err != nil {
		return nil, err
	}
	if err := checkSplitPins(pins, index, slots); err != nil {
		return nil, err
	}
	return index, nil
}

func pivIdentitySlots() [24]piv.Slot {
	slots := [24]piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication}
	for id := uint32(0x82); id <= 0x95; id++ {
		slots[4+id-0x82], _ = piv.RetiredKeyManagementSlot(id)
	}
	return slots
}

func possibleSplitLayout(yk runtimeToken) (bool, error) {
	if !supportsEd25519(yk.Version()) {
		return false, nil
	}
	info, err := yk.KeyInfo(piv.SlotKeyManagement)
	if errors.Is(err, piv.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	p, ok := info.PublicKey.(*ecdh.PublicKey)
	if !ok || p == nil || p.Curve() != ecdh.X25519() ||
		!validPQPINPolicy(info.PINPolicy) || !validPQTouchPolicy(info.TouchPolicy) {
		return false, nil
	}
	first, err := yk.KeyInfo(piv.SlotAuthentication)
	if errors.Is(err, piv.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	_, ok = first.PublicKey.(ed25519.PublicKey)
	return ok && validPQPINPolicy(first.PINPolicy) && validPQTouchPolicy(first.TouchPolicy), nil
}

func possibleNativeSigningLayout(yk runtimeToken) (bool, error) {
	if !hardwarePQCapable(yk.Version()) {
		return false, nil
	}
	info, err := yk.KeyInfo(piv.SlotSignature)
	if errors.Is(err, piv.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf(enrollmentCheckSigningSlotFailed, err)
	}
	pq, ok := info.PublicKey.(*mldsa.PublicKey)
	if !ok || pq == nil || *pq == (mldsa.PublicKey{}) {
		return false, nil
	}
	auth, err := yk.KeyInfo(piv.SlotAuthentication)
	if errors.Is(err, piv.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf(enrollmentCheckAuthenticationFailed, err)
	}
	switch key := auth.PublicKey.(type) {
	case ed25519.PublicKey:
		return pq.Parameters() == mldsa.MLDSA44() && len(key) == ed25519.PublicKeySize, nil
	case *ecdsa.PublicKey:
		return pq.Parameters() == mldsa.MLDSA87() && key != nil && key.Curve == elliptic.P384() &&
			key.X != nil && key.Y != nil && key.Curve.IsOnCurve(key.X, key.Y), nil
	default:
		return false, nil
	}
}

// Without a manifest, a seed object must not be silently exposed as a legacy
// classical identity. Inspect all supported PIV data slots.
func hasStructuralOwnedPQSeed(yk runtimeToken) (bool, error) {
	card, ok := yk.(pqObjectReader)
	if !ok {
		return false, errCardPQObjectReadRequired
	}
	for _, slot := range pivIdentitySlots() {
		obj, err := readCardPQObject(card, byte(slot.Key))
		if errors.Is(err, piv.ErrNotFound) || errors.Is(err, errForeignCardPQObject) {
			continue
		}
		if err != nil {
			return false, err
		}
		owned := obj.ownsHybrid()
		clearCardPQObject(obj)
		if owned {
			return true, nil
		}
	}
	return false, nil
}

func hasUntrackedCardPQSeed(yk runtimeToken) (bool, error) {
	if needsSetupObjectStaging(yk.Version()) {
		// Staging can remove certificates or invalidate old bindings. Structural
		// ownership proves inconsistency, but does not authorize adopting a seed.
		return hasStructuralOwnedPQSeed(yk)
	}
	for _, slot := range pivIdentitySlots() {
		if owned, err := ownsCardPQSeed(yk, slot); err != nil || owned {
			return owned, err
		}
	}
	return false, nil
}

var errUnpinnedPQSeed = errors.New(enrollmentSeedWithoutMetadata)

// ownsCardPQSeed reports whether slot holds this agent's PQ seed, bound to the
// slot's current classical key.
func ownsCardPQSeed(yk runtimeToken, slot piv.Slot) (bool, error) {
	card, ok := yk.(pqObjectReader)
	if !ok {
		return false, errCardPQObjectReadRequired
	}
	binding, _, err := currentSlotBinding(yk, slot)
	if err != nil {
		return false, err
	}
	if _, canAttest := yk.(attestationSource); !supportsKeyInfo(yk) && supportsSlotAttestation(yk.Version()) && canAttest {
		// Stored certificates may be absent or stale during setup. Only the
		// attested live key can establish a usable current binding here.
		serial, err := yk.Serial()
		if err != nil {
			return false, err
		}
		info, err := splitKeyInfo(yk, serial)(slot)
		if errors.Is(err, piv.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		binding, err = cardKeyBinding(info.PublicKey)
		if err != nil {
			return false, err
		}
	}
	obj, err := readCardPQObjectBound(card, byte(slot.Key), binding, true)
	if errors.Is(err, piv.ErrNotFound) || errors.Is(err, errForeignCardPQObject) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer clearCardPQObject(obj)
	return obj.ownsHybrid(), nil
}

func checkUnpinnedPQState(yk runtimeToken) error {
	untracked, err := hasUntrackedCardPQSeed(yk)
	if err != nil {
		return fmt.Errorf(enrollmentCheckPQDataFailed, err)
	}
	if untracked {
		return setupRecoveryHint(yk, errUnpinnedPQSeed)
	}
	native, err := possibleNativeSigningLayout(yk)
	if err != nil {
		return err
	}
	if native {
		return errors.New(enrollmentNativeSigningNeedsLayout)
	}
	suspect, err := possibleSplitLayout(yk)
	if err != nil {
		return fmt.Errorf(enrollmentCheckLayoutFailed, err)
	}
	if suspect {
		return errors.New(enrollmentPossibleSplitWithoutMetadata)
	}
	return nil
}

func isPinnedHybridSlot(pins *enrollmentPins, slot piv.Slot) bool {
	return slices.ContainsFunc(pins.Records, func(r enrollmentRecord) bool {
		return r.Slot == byte(slot.Key)
	}) || slices.ContainsFunc(pins.Slots, func(p enrollmentSlot) bool {
		return p.Slot == slot.Key && (p.Provider == "split" || p.Provider == "hardware" || p.Pair != 0)
	})
}

func verifyEnrolledClassicalP384(yk runtimeToken, serial uint32, pins *enrollmentPins, sc slotConfig) error {
	if pins != nil {
		if isPinnedHybridSlot(pins, sc.Slot) {
			return fmt.Errorf(enrollmentClassicalP384HybridConflict, sc.Slot)
		}
		i := slices.IndexFunc(pins.Slots, func(p enrollmentSlot) bool {
			return p.Slot == sc.Slot.Key && p.Pair == 0 && p.Provider == "legacy" &&
				p.Purpose == PurposeSignature && p.Role == "" && p.SignatureAlgorithm == ssh.KeyAlgoECDSA384
		})
		if i >= 0 {
			_, err := verifyClassicalP384Slot(yk, serial, sc, pins.Slots[i].Public)
			return err
		}
	}
	err := fmt.Errorf(enrollmentClassicalP384NotProvisioned, slotDisplayName(sc))
	if pins == nil {
		err = setupRecoveryHint(yk, err)
	}
	return err
}

type runtimeLayout struct {
	slots            []slotConfig
	serial           uint32
	index            *pqIndex
	enrollmentAbsent bool
}

func resolveRuntimeSlots(yk runtimeToken, cfg parsedConfig) ([]slotConfig, error) {
	layout, err := resolveRuntimeLayout(yk, cfg)
	return layout.slots, err
}

func resolveRuntimeLayout(yk runtimeToken, cfg parsedConfig) (runtimeLayout, error) {
	if yk.Version() == (piv.Version{Patch: 1}) {
		return runtimeLayout{}, errors.New(enrollmentUnresolvedFirmware)
	}
	cfg, err := cfg.forDevice(yk)
	if err != nil {
		return runtimeLayout{}, err
	}
	serial, err := yk.Serial()
	if err != nil {
		return runtimeLayout{}, fmt.Errorf(enrollmentReadSerialFailed, err)
	}
	pins, err := readEnrollmentPins(yk, serial)
	layout := runtimeLayout{serial: serial, enrollmentAbsent: errors.Is(err, piv.ErrNotFound)}
	if err != nil && !layout.enrollmentAbsent {
		return runtimeLayout{}, err
	}
	switch {
	case cfg.ExplicitSlots:
		layout.slots, err = explicitRuntimeSlots(yk, cfg, serial, pins)
	case layout.enrollmentAbsent:
		if err := checkUnpinnedPQState(yk); err != nil {
			return runtimeLayout{}, err
		}
		layout.slots = defaultSlotConfig()
		return layout, nil
	default:
		layout.slots, err = pins.configs()
		if err == nil {
			err = rejectSplitOnNative(yk.Version(), layout.slots)
		}
	}
	if err != nil {
		return runtimeLayout{}, err
	}
	if hasSplitSlots(layout.slots) || !cfg.ExplicitSlots && len(pins.Records) != 0 {
		layout.index, err = validatePinnedSplit(yk, serial, layout.slots, pins)
		if err != nil {
			return runtimeLayout{}, err
		}
	}
	if !cfg.ExplicitSlots {
		if err := verifyPinnedToken(yk, pins, layout.slots); err != nil {
			return runtimeLayout{}, err
		}
	}
	return layout, nil
}

func explicitRuntimeSlots(yk runtimeToken, cfg parsedConfig, serial uint32, pins *enrollmentPins) ([]slotConfig, error) {
	slots := cfg.Slots
	var err error
	if len(cfg.AutoPQ) != 0 {
		slots, err = cfg.resolveAutoPQ(pins, nil, func(sc slotConfig, wire []byte) error {
			return verifyAutoPQPin(yk, sc, wire)
		})
		if err != nil {
			return nil, err
		}
	}
	if pins == nil && needsSetupObjectStaging(yk.Version()) {
		if err := checkUnpinnedPQState(yk); err != nil {
			return nil, err
		}
	}
	if err := rejectSplitOnNative(yk.Version(), slots); err != nil {
		return nil, err
	}
	if pins == nil && hasSplitSlots(slots) {
		return nil, setupRecoveryHint(yk, errors.New(enrollmentMissingPublicMetadata))
	}
	for _, sc := range slots {
		if sc.isClassicalP384() {
			if err := verifyEnrolledClassicalP384(yk, serial, pins, sc); err != nil {
				return nil, err
			}
		} else if !sc.isSplit() && !sc.isPaired() && pins != nil && isPinnedHybridSlot(pins, sc.Slot) {
			return nil, fmt.Errorf(enrollmentLegacyHybridConflict, sc.Slot)
		}
	}
	for _, sc := range cfg.Slots {
		if !sc.isPaired() || sc.componentOnly() {
			continue
		}
		if pins != nil {
			i := slices.IndexFunc(pins.Slots, func(p enrollmentSlot) bool {
				return p.Slot == sc.Slot.Key && p.Pair == sc.PairedSlot.Key && p.Provider == sc.Provider &&
					p.Purpose == sc.Purpose && p.Role == sc.PostQuantum &&
					normalizeKEMCurve(p.KEMCurve) == normalizeKEMCurve(sc.KEMCurve) &&
					normalizeSignatureAlgorithm(p.SignatureAlgorithm) == sc.SignatureAlgorithm
			})
			if i >= 0 {
				if err := verifyAutoPQPin(yk, sc, pins.Slots[i].Public); err != nil {
					return nil, err
				}
				continue
			}
		}
		return nil, fmt.Errorf(enrollmentNativePairNotProvisioned, slotDisplayName(sc), sc.pqSuite(), sc.PairedSlot)
	}
	return slots, nil
}

func offlineRuntimeSlots(cfg parsedConfig) ([]slotConfig, error) {
	if cfg.conditional != nil {
		return nil, errors.New(enrollmentConditionalNeedsToken)
	}
	if cfg.ExplicitSlots {
		return cfg.Slots, nil
	}
	return defaultSlotConfig(), nil
}

func selectSetupSlots(yk *piv.YubiKey, cfg parsedConfig) ([]slotConfig, error) {
	return selectSetupForToken(yk, cfg, func(slot piv.Slot) (bool, error) { return slotOccupied(yk, slot) })
}

// slotOccupied is injected so tests can run slot selection without a live YubiKey.
func selectSetupForToken(yk runtimeToken, cfg parsedConfig, slotOccupied func(piv.Slot) (bool, error)) ([]slotConfig, error) {
	cfg, err := cfg.forDevice(yk)
	if err != nil {
		return nil, err
	}
	v := yk.Version()
	if v == (piv.Version{Patch: 1}) {
		return nil, errors.New(enrollmentUnresolvedFirmware)
	}
	finish := func(slots []slotConfig, err error) ([]slotConfig, error) {
		if err != nil {
			return nil, err
		}
		if err := rejectSplitOnNative(v, slots); err != nil {
			return nil, err
		}
		return slots, nil
	}
	if len(cfg.AutoPQ) == 0 && cfg.ExplicitSlots {
		return finish(cfg.Slots, nil)
	}
	serial, err := yk.Serial()
	if err != nil {
		return nil, fmt.Errorf(enrollmentReadSerialFailed, err)
	}
	if len(cfg.AutoPQ) != 0 {
		pins, err := autoPQPins(yk, serial)
		if err != nil {
			return nil, err
		}
		if !hardwarePQCapable(v) {
			slotOccupied = nil
		}
		slots, err := cfg.resolveAutoPQ(pins, slotOccupied, nil)
		return finish(slots, err)
	}
	pins, err := readEnrollmentPinsForSetup(yk, serial, true)
	if err == nil && pins.Pending && (len(pins.ExternalReplacements) != 0 || len(pins.PendingClassical) != 0) {
		return nil, errors.New(enrollmentPendingNeedsConfig)
	}
	if err == nil && len(pins.NativeReplacements) != 0 {
		if !hardwarePQCapable(v) {
			return nil, errHardwareBuildRequired
		}
		var slots []slotConfig
		if upstreamUpgradeEligible(yk) && !slices.ContainsFunc(pins.NativeReplacements, func(r nativeReplacement) bool {
			return uint32(r.PQ) == piv.SlotAuthentication.Key || uint32(r.Classical) == piv.SlotAuthentication.Key
		}) {
			// The pending marker of an interrupted upgrade names only the new pair.
			slots = append(slots, upstreamLegacySlot)
		}
		for _, replacement := range pins.NativeReplacements {
			classical, pq := replacement.configs()
			slots = append(slots, classical, pq)
		}
		return slots, nil
	}
	if err == nil && len(pins.Slots) != 0 {
		slots, err := pins.configs()
		if err != nil {
			return nil, err
		}
		if hardwarePQCapable(v) && hasSplitSlots(slots) {
			cfg.Slots = slots
			for i, sc := range slots {
				if sc.isSplit() {
					cfg.AutoPQ = append(cfg.AutoPQ, i)
				}
			}
			slots, err = cfg.resolveAutoPQ(pins, slotOccupied, nil)
		}
		return finish(slots, err)
	}
	if err != nil && !errors.Is(err, piv.ErrNotFound) {
		return nil, err
	}
	if !supportsSlotAttestation(v) {
		if pub, err := configuredPublicKey(yk, defaultSlotConfig()[0]); err == nil && pub != nil {
			return defaultSlotConfig(), nil
		}
		return nil, errors.New(setupMsgPQFirmwareRequired)
	}
	if pins != nil && pins.Pending {
		if upstreamUpgradeEligible(yk) {
			if slotOccupied != nil {
				slots, err := ownedUpstreamResumeSlots(yk, slotOccupied)
				if err != nil {
					return nil, err
				}
				if len(slots) != 0 {
					return finish(slots, nil)
				}
			}
			return nil, errors.New(enrollmentPendingNeedsConfig)
		}
		owned, err := ownsCardPQSeed(yk, piv.SlotAuthentication)
		if err != nil {
			return nil, err
		}
		if owned {
			return finish(freshSigningSlots(v), nil)
		}
		if slotOccupied != nil {
			for _, slot := range pivIdentitySlots() {
				occupied, err := slotOccupied(slot)
				if err != nil {
					return nil, err
				}
				if occupied {
					return nil, errors.New(enrollmentPendingNeedsConfig)
				}
			}
			// A pending setup may have left a seed after its key disappeared.
			owned, err := hasStructuralOwnedPQSeed(yk)
			if err != nil {
				return nil, err
			}
			if owned {
				return nil, errors.New(enrollmentPendingNeedsConfig)
			}
			return finish(freshSigningSlots(v), nil)
		}
		return nil, errors.New(enrollmentPendingNeedsConfig)
	}
	if stateErr := checkUnpinnedPQState(yk); stateErr != nil {
		if errors.Is(stateErr, errUnpinnedPQSeed) && !hardwarePQCapable(v) {
			if upstreamUpgradeEligible(yk) {
				if slotOccupied != nil {
					slots, err := ownedUpstreamResumeSlots(yk, slotOccupied)
					if err != nil {
						return nil, err
					}
					if len(slots) != 0 {
						return finish(slots, nil)
					}
				}
			} else {
				// The setup plan must authenticate and keep this hybrid before republishing.
				owned, err := ownsCardPQSeed(yk, piv.SlotAuthentication)
				if err != nil {
					return nil, err
				}
				if owned {
					return finish(freshSigningSlots(v), nil)
				}
			}
			return nil, fmt.Errorf(enrollmentSeedWithoutMetadataRetry, stateErr)
		}
		return nil, stateErr
	}
	if upstreamUpgradeEligible(yk) {
		return finish(upstreamUpgradeSlots(yk, slotOccupied))
	}
	if !supportsEd25519(v) {
		occupied, err := slotOccupied(piv.SlotAuthentication)
		if err != nil {
			return nil, fmt.Errorf(enrollmentCheckDefaultHybridSlotFailed, err)
		}
		if occupied {
			if pub, err := configuredPublicKey(yk, defaultSlotConfig()[0]); err == nil && pub != nil {
				return defaultSlotConfig(), nil
			}
			return nil, errors.New(enrollmentDefaultHybridSlotOccupied)
		}
		return finish(freshSigningSlots(v), nil)
	}
	occupied, err := slotOccupied(piv.SlotAuthentication)
	if err != nil {
		return nil, err
	}
	if occupied {
		return defaultSlotConfig(), nil
	}
	for _, slot := range []piv.Slot{piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication} {
		occupied, err := slotOccupied(slot)
		if err != nil {
			return nil, fmt.Errorf(enrollmentCheckFreshSlotFailed, slot, err)
		}
		if occupied {
			return nil, fmt.Errorf(enrollmentFreshSlotOccupied, slot)
		}
	}
	return finish(freshSigningSlots(v), nil)
}

func freshSigningSlots(v piv.Version) []slotConfig {
	if !supportsEd25519(v) {
		return []slotConfig{{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}}
	}
	if hardwarePQCapable(v) {
		return freshHardwareSigningSlots()
	}
	return defaultSplitSigningSlots()
}

// upstreamLegacySlot is the P-256 key from upstream yubikey-agent setup, kept
// on the base socket. It matches an ssh-classical identity in a config.
var upstreamLegacySlot = slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "legacy"}

// upstreamUpgradeEligible reports whether Authentication holds a P-256 key
// from upstream setup (certificate issued by O=yubikey-agent) and this build
// can add a hybrid next to it.
func upstreamUpgradeEligible(yk runtimeToken) bool {
	v := yk.Version()
	if !supportsSlotAttestation(v) || tokenSupportsNativePQ(v) && !hardwarePQCapable(v) {
		return false
	}
	cert, err := readClassicalCertificate(yk, piv.SlotAuthentication)
	if err != nil || !slices.Contains(cert.Issuer.Organization, "yubikey-agent") {
		return false
	}
	pub, err := getCryptoPublicKey(yk, piv.SlotAuthentication)
	if err != nil {
		return false
	}
	certKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	_, err = unpairedPublicKey(upstreamLegacySlot, pub)
	return err == nil && ok && certKey.Equal(pub)
}

// ownedUpstreamResumeSlots finds an unpublished upstream upgrade before
// considering vacant slots. Multiple owned seeds cannot be safely guessed.
func ownedUpstreamResumeSlots(yk runtimeToken, occupied func(piv.Slot) (bool, error)) ([]slotConfig, error) {
	card, ok := yk.(pqObjectReader)
	if !ok {
		return nil, errCardPQObjectReadRequired
	}
	candidates := [3]piv.Slot{piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication}
	var found piv.Slot
	for i := range 23 {
		var slot piv.Slot
		if i < len(candidates) {
			slot = candidates[i]
		} else {
			slot, _ = piv.RetiredKeyManagementSlot(uint32(0x95 - (i - len(candidates))))
		}
		// Avoid metadata and attestation calls for slots without a seed object.
		data, err := card.ReadObject(cardPQDataTag(byte(slot.Key)))
		clear(data)
		if errors.Is(err, piv.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf(enrollmentCheckPQDataFailed, err)
		}
		owned, err := ownsCardPQSeed(yk, slot)
		if err != nil {
			return nil, err
		}
		if owned {
			if found.Key != 0 {
				return nil, errors.New(setupMsgUntrackedPQSeeds)
			}
			found = slot
		}
	}
	if found.Key == 0 {
		return nil, nil
	}
	// For a native upgrade, the old hybrid slot is the classical component;
	// it is reusable while other slots retain their real occupancy.
	used := occupied
	occupied = func(slot piv.Slot) (bool, error) {
		if slot == found {
			return false, nil
		}
		return used(slot)
	}
	return upstreamUpgradeLayout(yk, found, occupied)
}

// upstreamUpgradeSlots keeps the upstream key and adds a hybrid named "pq"
// in a vacant slot, preferring standard slots.
func upstreamUpgradeSlots(yk runtimeToken, occupied func(piv.Slot) (bool, error)) ([]slotConfig, error) {
	var reserved [256]bool
	reserved[piv.SlotAuthentication.Key] = true
	slot, err := vacantAutoPQSlot(PurposeSignature, &reserved, occupied)
	if err != nil {
		return nil, err
	}
	if slot.Key == 0 {
		return nil, errors.New(enrollmentNoFreePQSlot)
	}
	return upstreamUpgradeLayout(yk, slot, occupied)
}

func upstreamUpgradeLayout(yk runtimeToken, slot piv.Slot, occupied func(piv.Slot) (bool, error)) ([]slotConfig, error) {
	pq := slotConfig{Slot: slot, Name: "pq", Purpose: PurposeSignature, Provider: "split"}
	if !supportsEd25519(yk.Version()) {
		pq.SignatureAlgorithm = pqwire.KeyAlgoMLDSA87P384
	}
	cfg := parsedConfig{Slots: []slotConfig{upstreamLegacySlot, pq}}
	if !hardwarePQCapable(yk.Version()) {
		return cfg.Slots, nil
	}
	cfg.AutoPQ = []int{1}
	return cfg.resolveAutoPQ(nil, occupied, nil)
}
