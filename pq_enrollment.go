package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"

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

func pivIdentitySlots() [24]piv.Slot {
	slots := [24]piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication}
	for id := uint32(0x82); id <= 0x95; id++ {
		slots[4+id-0x82], _ = piv.RetiredKeyManagementSlot(id)
	}
	return slots
}
