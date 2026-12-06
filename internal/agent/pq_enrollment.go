package agent

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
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
		return nil, errors.New("slot is not a split identity")
	}
	typ := pqwire.KeyAlgoMLDSA44ED25519
	if sc.Purpose == PurposeSignature {
		switch normalizeSignatureAlgorithm(sc.SignatureAlgorithm) {
		case "":
		case pqwire.KeyAlgoMLDSA87P384:
			typ = pqwire.KeyAlgoMLDSA87P384
		default:
			return nil, errors.New("unsupported split signature algorithm")
		}
	}
	slot := byte(sc.Slot.Key)
	if sc.Purpose == PurposeEncryption {
		typ = pqwire.KeyAlgoMLKEM768X25519
		switch sc.KEMCurve {
		case "p384":
			typ = pqwire.KeyAlgoMLKEM768P384
		}
	}
	return index.record(slot, typ)
}

func validateSplitEnrollment(index *pqIndex, serial uint32, slots []slotConfig, keyInfo func(piv.Slot) (piv.KeyInfo, error)) error {
	if index.Serial != serial {
		return fmt.Errorf("PQ enrollment belongs to token %d, not %d", index.Serial, serial)
	}
	seen := make(map[string]bool)
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		record, err := sc.pqRecord(index)
		if err != nil {
			return fmt.Errorf("slot %s: %w", slotDisplayName(sc), err)
		}
		id := string(record.Pub)
		if seen[id] {
			return fmt.Errorf("split identity configured more than once")
		}
		seen[id] = true
	}
	// Validate every record, not only the identity requested on this socket.
	for i := range index.Keys {
		record := &index.Keys[i]
		pub, err := record.publicKey()
		if err != nil {
			return fmt.Errorf("PQ record %d: %w", i, err)
		}
		slot, ok := lookupSlot(fmt.Sprintf("%x", record.Slot))
		if !ok {
			return fmt.Errorf("invalid classical slot %x", record.Slot)
		}
		info, err := keyInfo(slot)
		if err != nil {
			return fmt.Errorf("classical slot %s: %w", slot, err)
		}
		if !validPQPINPolicy(info.PINPolicy) || !validPQTouchPolicy(info.TouchPolicy) {
			return fmt.Errorf("classical slot %s requires a valid PIN and touch policy", slot)
		}
		switch k := pub.(type) {
		case *pqwire.CompositePublicKey:
			if !setupPublicEqual(info.PublicKey, k.Classical()) ||
				(k.Type() == pqwire.KeyAlgoMLDSA87P384 && info.Algorithm != 0 && info.Algorithm != piv.AlgorithmEC384) {
				return fmt.Errorf("classical slot %s does not match PQ signing record", slot)
			}
		case *pqwire.KEMPublicKey:
			p, err := pivKEMPublicKey(info.PublicKey)
			if err != nil || !p.Equal(k.Classical()) {
				return fmt.Errorf("classical slot %s does not match PQ KEM record", slot)
			}
		default:
			return fmt.Errorf("unsupported PQ record type %q", pub.Type())
		}
	}
	return nil
}

// Public enrollment metadata is stored on the card. A pending marker prevents
// runtime use while setup changes the identity or its sealed seed.
type enrollmentPins struct {
	Version            int
	Serial             uint32
	Pending            bool
	Slots              []enrollmentSlot
	Records            []enrollmentRecord
	NativeReplacements []nativeReplacement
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
	pqSlot, _ := lookupSlot(fmt.Sprintf("%x", r.PQ))
	classicalSlot, _ := lookupSlot(fmt.Sprintf("%x", r.Classical))
	pq = slotConfig{Slot: pqSlot, PairedSlot: classicalSlot, Name: r.Name, Purpose: r.Purpose,
		Provider: "hardware", PostQuantum: PostQuantumPQ, KEMCurve: r.KEMCurve,
		SignatureAlgorithm: r.SignatureAlgorithm, SkipTouch: r.SkipTouch, pinPolicy: r.PINPolicy, touchPolicy: r.TouchPolicy}
	classical = slotConfig{Slot: classicalSlot, PairedSlot: pqSlot, Purpose: r.Purpose,
		Provider: "hardware", PostQuantum: PostQuantumClassical, KEMCurve: r.KEMCurve,
		SignatureAlgorithm: r.SignatureAlgorithm, pinPolicy: r.PINPolicy}
	return classical, pq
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
	if p.Version != 1 || len(p.Slots) == 0 || len(p.Slots) > 25 || len(p.Records) > 25 {
		return nil, errors.New("invalid public enrollment pins")
	}
	var slots []slotConfig
	seenSockets := make(map[string]bool)
	for _, s := range p.Slots {
		slot, ok := lookupSlot(fmt.Sprintf("%x", s.Slot))
		sc := slotConfig{Slot: slot, Name: s.Name, Purpose: s.Purpose, Provider: s.Provider, PostQuantum: s.Role, KEMCurve: normalizeKEMCurve(s.KEMCurve), SignatureAlgorithm: normalizeSignatureAlgorithm(s.SignatureAlgorithm), SkipTouch: s.SkipTouch}
		if !ok || (s.Purpose != PurposeSignature && s.Purpose != PurposeEncryption) ||
			(s.Provider != "" && s.Provider != "legacy" && s.Provider != "split" && s.Provider != "hardware") {
			return nil, errors.New("invalid slot in public enrollment pins")
		}
		if sc.isSplit() && sc.PostQuantum != "" ||
			sc.Provider == "hardware" && sc.Purpose == PurposeEncryption && sc.PostQuantum == PostQuantumPQ && s.Pair == 0 {
			return nil, errors.New("invalid PQ role in public enrollment pins")
		}
		if s.KEMCurve != "" {
			split := sc.isSplit() && sc.PostQuantum == "" && s.Pair == 0 &&
				(s.KEMCurve == "p384" || s.KEMCurve == "x25519")
			native := sc.Provider == "hardware" && s.Pair != 0 && s.KEMCurve == "p384" &&
				(sc.PostQuantum == PostQuantumPQ || sc.PostQuantum == PostQuantumClassical)
			if sc.Purpose != PurposeEncryption || (!split && !native) {
				return nil, errors.New("invalid KEM curve in public enrollment pins")
			}
		}
		if s.Pair != 0 {
			var found bool
			sc.PairedSlot, found = lookupSlot(fmt.Sprintf("%x", s.Pair))
			if !found {
				return nil, errors.New("invalid paired slot in public enrollment pins")
			}
		}
		if !sc.validSignatureProfile(s.SignatureAlgorithm) {
			return nil, errors.New("invalid signature algorithm in public enrollment pins")
		}
		if !sc.componentOnly() {
			if seenSockets[sc.Name] {
				return nil, errors.New("duplicate socket in public enrollment pins")
			}
			seenSockets[sc.Name] = true
		}
		slots = append(slots, sc)
	}
	return slots, nil
}

var errPendingEnrollment = errors.New("incomplete enrollment provisioning; finish or reset setup before using this token")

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
			return pin.Slot == want.Slot && pin.Name == want.Name &&
				pin.Purpose == want.Purpose && pin.Provider == want.Provider &&
				pin.Role == want.Role && pin.Pair == want.Pair && pin.KEMCurve == want.KEMCurve &&
				normalizeSignatureAlgorithm(pin.SignatureAlgorithm) == want.SignatureAlgorithm &&
				pin.SkipTouch == want.SkipTouch && bytes.Equal(pin.Public, record.Pub)
		}) {
			return fmt.Errorf("split identity %s differs from on-card public metadata", slotDisplayName(sc))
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
		return fmt.Errorf("software PQ identities %s cannot be used: this YubiKey supports native hardware post-quantum keys; see the README for hardware build instructions, then re-run -setup", strings.Join(names, ", "))
	}
	return fmt.Errorf("software PQ identities %s cannot be used on firmware 6 or later; re-run yubikey-agent -setup with free slots or explicit pq-slot values", strings.Join(names, ", "))
}

// cardPQLayout contains public pins only. Private operations fetch their
// sealed seed from the live card.
func cardPQLayout(p *enrollmentPins) (*pqIndex, error) {
	index := &pqIndex{Serial: p.Serial, Keys: make([]pqRecord, len(p.Records))}
	for i, r := range p.Records {
		index.Keys[i] = pqRecord{Slot: r.Slot, Pub: r.Public}
	}
	if err := validatePQIndex(index); err != nil {
		return nil, fmt.Errorf("invalid public metadata for on-card PQ: %w", err)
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
				return nil, errors.New("missing PQ records for split enrollment")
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

func verifyPinnedToken(yk runtimeToken, p *enrollmentPins, slots []slotConfig) error {
	for i, sc := range slots {
		if sc.isSplit() || sc.componentOnly() {
			continue
		}
		pub, err := configuredPublicKey(yk, sc)
		if err != nil {
			return fmt.Errorf("pinned slot %s: %w", sc.Slot, err)
		}
		if !bytes.Equal(pub.Marshal(), p.Slots[i].Public) {
			return fmt.Errorf("pinned public key in slot %s changed", sc.Slot)
		}
	}
	return nil
}

func readAndValidateSplit(yk runtimeToken, serial uint32, slots []slotConfig) (*pqIndex, error) {
	pins, err := readEnrollmentPins(yk, serial)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, errors.New("on-card public enrollment metadata is missing")
	}
	if err != nil {
		return nil, err
	}
	return validatePinnedSplit(yk, serial, slots, pins)
}

func validatePinnedSplit(yk runtimeToken, serial uint32, slots []slotConfig, pins *enrollmentPins) (*pqIndex, error) {
	index, err := cardPQLayout(pins)
	if err != nil {
		return nil, err
	}
	if err := validateSplitEnrollment(index, serial, slots, splitKeyInfo(yk, serial)); err != nil {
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
		return false, fmt.Errorf("checking signing slot: %w", err)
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
		return false, fmt.Errorf("checking authentication slot: %w", err)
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
func hasUntrackedCardPQSeed(yk runtimeToken) (bool, error) {
	for _, slot := range pivIdentitySlots() {
		if owned, err := ownsCardPQSeed(yk, slot); err != nil || owned {
			return owned, err
		}
	}
	return false, nil
}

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
		return fmt.Errorf("checking on-card PQ data: %w", err)
	}
	if untracked {
		return errors.New("on-card PQ seed has no enrollment metadata; refusing to infer a layout")
	}
	native, err := possibleNativeSigningLayout(yk)
	if err != nil {
		return err
	}
	if native {
		return errors.New("native ML-DSA requires a current on-card enrollment")
	}
	suspect, err := possibleSplitLayout(yk)
	if err != nil {
		return fmt.Errorf("checking existing token layout: %w", err)
	}
	if suspect {
		return errors.New("token has a possible split enrollment without on-card public metadata")
	}
	return nil
}

func resolveRuntimeSlots(yk runtimeToken, cfg parsedConfig) ([]slotConfig, error) {
	if yk.Version() == (piv.Version{Patch: 1}) {
		return nil, errors.New("unresolved development firmware version 0.0.1")
	}
	cfg, err := cfg.forDevice(yk)
	if err != nil {
		return nil, err
	}
	if cfg.ExplicitSlots {
		slots := cfg.Slots
		serial, err := yk.Serial()
		if err != nil {
			return nil, fmt.Errorf("reading token serial: %w", err)
		}
		pins, err := readEnrollmentPins(yk, serial)
		if err != nil && !errors.Is(err, piv.ErrNotFound) {
			return nil, err
		}
		if len(cfg.AutoPQ) != 0 {
			slots, err = cfg.resolveAutoPQ(pins, nil, func(sc slotConfig, wire []byte) error {
				return verifyAutoPQPin(yk, sc, wire)
			})
			if err != nil {
				return nil, err
			}
		}
		if err := rejectSplitOnNative(yk.Version(), slots); err != nil {
			return nil, err
		}
		for _, sc := range cfg.Slots {
			if sc.Purpose != PurposeSignature || !sc.isPaired() || sc.componentOnly() {
				continue
			}
			if pins != nil {
				i := slices.IndexFunc(pins.Slots, func(p enrollmentSlot) bool {
					return p.Slot == sc.Slot.Key && p.Pair == sc.PairedSlot.Key && p.Provider == sc.Provider &&
						p.Purpose == sc.Purpose && p.Role == sc.PostQuantum &&
						normalizeSignatureAlgorithm(p.SignatureAlgorithm) == sc.SignatureAlgorithm
				})
				if i >= 0 {
					if err := verifyAutoPQPin(yk, sc, pins.Slots[i].Public); err != nil {
						return nil, err
					}
					continue
				}
			}
			return nil, fmt.Errorf("native signing pair %s (%s, classical slot %s) is not in the on-card enrollment; run yubikey-agent -setup with the same -config to review the diff",
				slotDisplayName(sc), sc.signatureSuite(), sc.PairedSlot)
		}
		if hasSplitSlots(slots) {
			if pins == nil {
				return nil, errors.New("on-card public enrollment metadata is missing")
			}
			if _, err := validatePinnedSplit(yk, serial, slots, pins); err != nil {
				return nil, err
			}
		}
		return slots, nil
	}
	serial, err := yk.Serial()
	if err != nil {
		return nil, fmt.Errorf("reading token serial: %w", err)
	}
	p, err := readEnrollmentPins(yk, serial)
	if err == nil {
		slots, err := p.configs()
		if err != nil {
			return nil, err
		}
		if err := rejectSplitOnNative(yk.Version(), slots); err != nil {
			return nil, err
		}
		if hasSplitSlots(slots) || len(p.Records) != 0 {
			if _, err := validatePinnedSplit(yk, serial, slots, p); err != nil {
				return nil, err
			}
		}
		if err := verifyPinnedToken(yk, p, slots); err != nil {
			return nil, err
		}
		return slots, nil
	}
	if !errors.Is(err, piv.ErrNotFound) {
		return nil, err
	}
	if err := checkUnpinnedPQState(yk); err != nil {
		return nil, err
	}
	return defaultSlotConfig(), nil
}

func offlineRuntimeSlots(cfg parsedConfig) ([]slotConfig, error) {
	if cfg.conditional != nil {
		return nil, errors.New("connect the intended YubiKey before starting with conditional identities")
	}
	if cfg.ExplicitSlots {
		return cfg.Slots, nil
	}
	return defaultSlotConfig(), nil
}

func selectSetupSlots(yk *piv.YubiKey, cfg parsedConfig) ([]slotConfig, error) {
	return selectSetupForToken(yk, cfg, func(slot piv.Slot) (bool, error) { return slotOccupied(yk, slot) })
}

func selectSetupForToken(yk runtimeToken, cfg parsedConfig, slotOccupied func(piv.Slot) (bool, error)) ([]slotConfig, error) {
	cfg, err := cfg.forDevice(yk)
	if err != nil {
		return nil, err
	}
	v := yk.Version()
	if v == (piv.Version{Patch: 1}) {
		return nil, errors.New("unresolved development firmware version 0.0.1")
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
		return nil, fmt.Errorf("reading token serial: %w", err)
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
		return nil, errors.New("PQ key generation requires YubiKey firmware 4.3 or later")
	}
	if pins != nil && pins.Pending {
		if upstreamUpgradeEligible(yk) {
			return finish(upstreamUpgradeSlots(yk, slotOccupied, true))
		}
		// A pending marker without saved slots may only infer the normal
		// signing profile. Recovery rejects other unselected seed objects.
		return finish(freshSigningSlots(v), nil)
	}
	if err := checkUnpinnedPQState(yk); err != nil {
		return nil, err
	}
	if upstreamUpgradeEligible(yk) {
		return finish(upstreamUpgradeSlots(yk, slotOccupied, false))
	}
	if !supportsEd25519(v) {
		occupied, err := slotOccupied(piv.SlotAuthentication)
		if err != nil {
			return nil, fmt.Errorf("checking Authentication before default hybrid setup: %w", err)
		}
		if occupied {
			if pub, err := configuredPublicKey(yk, defaultSlotConfig()[0]); err == nil && pub != nil {
				return defaultSlotConfig(), nil
			}
			return nil, errors.New("Authentication (9a) is occupied; use an explicit YAML config to add ssh-mldsa87-p384 in a free slot without changing the existing key")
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
	// age-plugin-yubikey owns no fixed slot, but can use any retired
	// slot. Its presence is not a reason to block default signing.
	for _, slot := range []piv.Slot{piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication} {
		occupied, err := slotOccupied(slot)
		if err != nil {
			return nil, fmt.Errorf("checking slot %s before fresh setup: %w", slot, err)
		}
		if occupied {
			return nil, fmt.Errorf("slot %s is occupied; use explicit slot configuration instead of fresh inference", slot)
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

// upstreamUpgradeAvailable reports whether configless -setup would offer the
// upgrade: the token has no enrollment yet.
func upstreamUpgradeAvailable(yk runtimeToken) bool {
	serial, err := yk.Serial()
	if err != nil {
		return false
	}
	_, err = readEnrollmentPins(yk, serial)
	return errors.Is(err, piv.ErrNotFound) && upstreamUpgradeEligible(yk)
}

// upstreamUpgradeSlots keeps the upstream key and adds a hybrid named "pq" in
// vacant slots, standard slots first. When resuming, a slot holding this
// setup's unpublished seed counts as vacant so the same slot is completed.
func upstreamUpgradeSlots(yk runtimeToken, occupied func(piv.Slot) (bool, error), resume bool) ([]slotConfig, error) {
	if resume {
		used := occupied
		occupied = func(slot piv.Slot) (bool, error) {
			if owned, err := ownsCardPQSeed(yk, slot); err != nil || owned {
				return false, err
			}
			return used(slot)
		}
	}
	var reserved [256]bool
	reserved[piv.SlotAuthentication.Key] = true
	slot, err := vacantAutoPQSlot(PurposeSignature, &reserved, occupied)
	if err != nil {
		return nil, err
	}
	if slot.Key == 0 {
		return nil, errors.New("no free slot for a post-quantum key next to the existing Authentication key")
	}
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
