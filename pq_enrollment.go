package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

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

func (sc slotConfig) pqRecord(f *pqIndex) (*pqRecord, error) {
	if !sc.isSplit() {
		return nil, errors.New("slot is not a split identity")
	}
	typ := KeyAlgoMLDSA44ED25519
	if sc.Purpose == PurposeSignature {
		switch normalizeSignatureAlgorithm(sc.SignatureAlgorithm) {
		case "":
		case KeyAlgoMLDSA87P384:
			typ = KeyAlgoMLDSA87P384
		default:
			return nil, errors.New("unsupported split signature algorithm")
		}
	}
	slot := byte(sc.Slot.Key)
	if sc.Purpose == PurposeEncryption {
		typ = KeyAlgoMLKEM768X25519
		switch sc.KEMCurve {
		case "p256":
			typ = KeyAlgoMLKEM768P256
		case "p384":
			typ = KeyAlgoMLKEM768P384
		}
		if sc.isPureSoftwareKEM() {
			typ, slot = KeyAlgoMLKEM768, 0
		}
	}
	return f.record(slot, typ)
}

func validateSplitEnrollment(f *pqIndex, serial uint32, slots []slotConfig, keyInfo func(piv.Slot) (piv.KeyInfo, error)) error {
	if f.Serial != serial {
		return fmt.Errorf("PQ enrollment belongs to token %d, not %d", f.Serial, serial)
	}
	seen := make(map[string]bool)
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		r, err := sc.pqRecord(f)
		if err != nil {
			return fmt.Errorf("slot %s: %w", slotDisplayName(sc), err)
		}
		id := string(r.Pub)
		if seen[id] {
			return fmt.Errorf("split identity configured more than once")
		}
		seen[id] = true
	}
	// Validate every record, not only the identity requested on this socket.
	for i := range f.Keys {
		r := &f.Keys[i]
		pub, err := r.publicKey()
		if err != nil {
			return fmt.Errorf("PQ record %d: %w", i, err)
		}
		if r.Slot == 0 {
			// publicKey only permits pure KEMs in slot zero.
			continue
		}
		slot, ok := lookupSlot(fmt.Sprintf("%x", r.Slot))
		if !ok {
			return fmt.Errorf("invalid classical slot %x", r.Slot)
		}
		info, err := keyInfo(slot)
		if err != nil {
			return fmt.Errorf("classical slot %s: %w", slot, err)
		}
		if info.PINPolicy != piv.PINPolicyOnce || info.TouchPolicy != piv.TouchPolicyAlways {
			return fmt.Errorf("classical slot %s requires PIN-once and touch-always", slot)
		}
		switch k := pub.(type) {
		case *compositePublicKey:
			if !setupPublicEqual(info.PublicKey, k.classical) ||
				(k.Type() == KeyAlgoMLDSA87P384 && info.Algorithm != 0 && info.Algorithm != piv.AlgorithmEC384) {
				return fmt.Errorf("classical slot %s does not match PQ signing record", slot)
			}
		case *kemPublicKey:
			p, err := pivKEMPublicKey(info.PublicKey)
			if err != nil || !p.Equal(k.classical) {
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
	Version int
	Serial  uint32
	Pending bool
	Slots   []enrollmentSlot
	Records []enrollmentRecord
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
	Slot        byte
	Public      []byte
	Certificate bool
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
		pure := sc.isPureSoftwareKEM()
		if (!ok && !(s.Slot == 0 && pure)) || (s.Purpose != PurposeSignature && s.Purpose != PurposeEncryption) ||
			(s.Provider != "" && s.Provider != "legacy" && s.Provider != "split" && s.Provider != "hardware") {
			return nil, errors.New("invalid slot in public enrollment pins")
		}
		if pure {
			if s.Pair != 0 || s.SkipTouch {
				return nil, errors.New("invalid software-only KEM in public enrollment pins")
			}
			// Pure software KEM has no associated PIV key.
			sc.Slot = piv.Slot{}
		}
		if s.KEMCurve != "" {
			split := sc.isSplit() && sc.PostQuantum == "" && s.Pair == 0 &&
				(s.KEMCurve == "p256" || s.KEMCurve == "p384" || s.KEMCurve == "x25519")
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

func checkSplitPins(p *enrollmentPins, f *pqIndex, slots []slotConfig) error {
	for _, sc := range slots {
		if !sc.isSplit() {
			continue
		}
		r, err := sc.pqRecord(f)
		if err != nil {
			return err
		}
		want := pinSlot(sc, nil)
		if !slices.ContainsFunc(p.Slots, func(pin enrollmentSlot) bool {
			return pin.Slot == want.Slot && pin.Name == want.Name &&
				pin.Purpose == want.Purpose && pin.Provider == want.Provider &&
				pin.Role == want.Role && pin.Pair == want.Pair && pin.KEMCurve == want.KEMCurve &&
				normalizeSignatureAlgorithm(pin.SignatureAlgorithm) == want.SignatureAlgorithm &&
				pin.SkipTouch == want.SkipTouch && bytes.Equal(pin.Public, r.Pub)
		}) {
			return fmt.Errorf("split identity %s differs from on-card public metadata", slotDisplayName(sc))
		}
	}
	return nil
}

func hasSplitSlots(slots []slotConfig) bool {
	return slices.ContainsFunc(slots, func(sc slotConfig) bool { return sc.isSplit() })
}

// cardPQLayout contains public pins only. Private operations fetch their
// sealed seed from the live card.
func cardPQLayout(p *enrollmentPins) (*pqIndex, error) {
	f := &pqIndex{Serial: p.Serial, Keys: make([]pqRecord, len(p.Records))}
	for i, r := range p.Records {
		f.Keys[i] = pqRecord{Slot: r.Slot, Pub: r.Public, Certificate: r.Certificate}
	}
	if err := validatePQIndex(f); err != nil {
		return nil, fmt.Errorf("invalid public metadata for on-card PQ: %w", err)
	}
	return f, nil
}

func makeEnrollmentPins(yk runtimeToken, serial uint32, slots []slotConfig, f *pqIndex) (*enrollmentPins, error) {
	p := &enrollmentPins{Version: 1, Serial: serial}
	for _, sc := range slots {
		if sc.componentOnly() {
			p.Slots = append(p.Slots, pinSlot(sc, nil))
			continue
		}
		var pub []byte
		if sc.isSplit() {
			if f == nil {
				return nil, errors.New("missing PQ records for split enrollment")
			}
			r, err := sc.pqRecord(f)
			if err != nil {
				return nil, err
			}
			pub = r.Pub
		} else {
			key, err := configuredPublicKey(yk, sc)
			if err != nil {
				return nil, err
			}
			pub = key.Marshal()
		}
		p.Slots = append(p.Slots, pinSlot(sc, pub))
	}
	if f != nil {
		for _, r := range f.Keys {
			p.Records = append(p.Records, enrollmentRecord{Slot: r.Slot, Public: bytes.Clone(r.Pub), Certificate: r.Certificate})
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
	f, err := cardPQLayout(pins)
	if err != nil {
		return nil, err
	}
	if err := validateSplitEnrollment(f, serial, slots, splitKeyInfo(yk, serial)); err != nil {
		return nil, err
	}
	if err := checkSplitPins(pins, f, slots); err != nil {
		return nil, err
	}
	return f, nil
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
	if !ok || p == nil || p.Curve() != ecdh.X25519() || info.PINPolicy != piv.PINPolicyOnce || info.TouchPolicy != piv.TouchPolicyAlways {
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
	return ok && first.PINPolicy == piv.PINPolicyOnce && first.TouchPolicy == piv.TouchPolicyAlways, nil
}

// Without a manifest, a seed object must not be silently exposed as a legacy
// classical identity. Inspect all supported PIV data slots, including the
// unassociated slot used by pure ML-KEM; tombstones are not live seeds.
func hasUntrackedCardPQSeed(yk runtimeToken) (bool, error) {
	card, ok := yk.(pqObjectReader)
	if !ok {
		return false, errCardPQObjectReadRequired
	}
	var slots [25]byte
	for i, slot := range pivIdentitySlots() {
		slots[i+1] = byte(slot.Key)
	}
	for _, slot := range slots {
		obj, err := readCardPQObject(card, slot)
		if errors.Is(err, piv.ErrNotFound) || errors.Is(err, errForeignCardPQObject) {
			continue
		}
		if err != nil {
			return false, err
		}
		if obj.ownsHybrid() || (obj.owned >= 0 && obj.entries[obj.owned].name != cardPQTombstone) {
			return true, nil
		}
	}
	return false, nil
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
	untracked, err := hasUntrackedCardPQSeed(yk)
	if err != nil {
		return nil, fmt.Errorf("checking on-card PQ data: %w", err)
	}
	if untracked {
		return nil, errors.New("on-card PQ seed has no enrollment metadata; refusing to infer a layout")
	}
	if hardwarePQEnabled && yk.Version().Major >= 6 {
		// Do not expose the classical half of the old default hardware pair
		// as the original standalone Authentication identity.
		info, err := yk.KeyInfo(piv.SlotSignature)
		if err != nil && !errors.Is(err, piv.ErrNotFound) {
			return nil, fmt.Errorf("checking signing slot: %w", err)
		}
		if _, ok := info.PublicKey.(*mldsa.PublicKey); ok {
			return nil, errors.New("native ML-DSA requires a current on-card enrollment")
		}
	}
	suspect, err := possibleSplitLayout(yk)
	if err != nil {
		return nil, fmt.Errorf("checking existing token layout: %w", err)
	}
	if suspect {
		return nil, errors.New("token has a possible split enrollment without on-card public metadata")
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

func selectSetupSlots(yk *piv.YubiKey, cfg parsedConfig, explicitCLI bool) ([]slotConfig, error) {
	return selectSetupForToken(yk, cfg, explicitCLI, func(slot piv.Slot) (bool, error) { return slotOccupied(yk, slot) })
}

func selectSetupForToken(yk runtimeToken, cfg parsedConfig, explicitCLI bool, slotOccupied func(piv.Slot) (bool, error)) ([]slotConfig, error) {
	cfg, err := cfg.forDevice(yk)
	if err != nil {
		return nil, err
	}
	if len(cfg.AutoPQ) == 0 && (cfg.ExplicitSlots || explicitCLI) {
		return cfg.Slots, nil
	}
	v := yk.Version()
	if v == (piv.Version{Patch: 1}) {
		return nil, errors.New("unresolved development firmware version 0.0.1")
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
		if v.Major < 6 {
			slotOccupied = nil
		}
		return cfg.resolveAutoPQ(pins, slotOccupied, nil)
	}
	pins, err := readEnrollmentPinsForSetup(yk, serial, true)
	if err == nil && len(pins.Slots) != 0 {
		return pins.configs()
	}
	if err != nil && !errors.Is(err, piv.ErrNotFound) {
		return nil, err
	}
	if !supportsSlotAttestation(v) {
		return nil, errors.New("default PQ signing requires firmware 4.3 or later; select ssh-classical in a YAML config if this token supports P-384")
	}
	if pins != nil && pins.Pending {
		// A pending marker without saved slots may only infer the normal
		// signing profile. Recovery rejects other unselected seed objects.
		return freshSigningSlots(v), nil
	}
	untracked, err := hasUntrackedCardPQSeed(yk)
	if err != nil {
		return nil, fmt.Errorf("checking on-card PQ data: %w", err)
	}
	if untracked {
		return nil, errors.New("on-card PQ seed has no enrollment metadata; refusing to infer a setup layout")
	}
	if !supportsEd25519(v) {
		occupied, err := slotOccupied(piv.SlotAuthentication)
		if err != nil {
			return nil, fmt.Errorf("checking Authentication before default hybrid setup: %w", err)
		}
		if occupied {
			return nil, errors.New("Authentication (9a) is occupied; use an explicit YAML config to add ssh-mldsa87-p384 in a free slot without changing the existing key")
		}
		return freshSigningSlots(v), nil
	}
	suspect, err := possibleSplitLayout(yk)
	if err != nil {
		return nil, err
	}
	if suspect {
		return nil, errors.New("possible incomplete or unpinned split enrollment; explicit setup is required")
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
	return freshSigningSlots(v), nil
}

func freshSigningSlots(v piv.Version) []slotConfig {
	if !supportsEd25519(v) {
		return []slotConfig{{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: KeyAlgoMLDSA87P384}}
	}
	if v.Major >= 6 && hardwarePQEnabled {
		return freshHardwareSigningSlots()
	}
	return defaultSplitSigningSlots()
}
