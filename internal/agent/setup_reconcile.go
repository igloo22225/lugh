package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509"
	"errors"
	"fmt"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

type setupChange struct {
	slot                           setupSlot
	public                         crypto.PublicKey
	adopt                          *pqRecord
	previous                       *pqRecord         // Unpinned owned hybrid recovered during a pending replacement.
	certificate                    *x509.Certificate // Exact certificate approved for replacement.
	generate, newPQ, replace, skip bool
	reason                         string
}

type setupReconciliation struct {
	slots          []slotConfig
	changes        []setupChange
	dropPQ         map[byte]bool
	cardSlots      map[uint32]setupCardSlot
	recoverPQ      map[byte]int
	pendingChecked bool
}

type setupIdentity uint32

func setupIdentityOf(sc slotConfig) setupIdentity {
	return setupIdentity(sc.Slot.Key)
}

// checkSetupLayout checks the merged layout, not just each input layout: a
// selected slot can otherwise strand an old pair or claim an existing socket.
func checkSetupLayout(slots []slotConfig) error {
	ids := make(map[setupIdentity]bool, len(slots))
	sockets := make(map[string]bool, len(slots))
	physical := make(map[uint32]slotConfig, len(slots))
	for _, sc := range slots {
		id := setupIdentityOf(sc)
		if ids[id] {
			return fmt.Errorf("identity for slot %s is configured more than once", slotDisplayName(sc))
		}
		ids[id] = true
		physical[sc.Slot.Key] = sc
		if !sc.componentOnly() {
			if sockets[sc.Name] {
				return fmt.Errorf("socket %q is configured more than once", sc.Name)
			}
			sockets[sc.Name] = true
		}
	}
	for _, sc := range slots {
		if !sc.isPaired() {
			continue
		}
		peer, ok := physical[sc.PairedSlot.Key]
		if sc.isSplit() || !ok || peer.isSplit() || peer.PairedSlot.Key != sc.Slot.Key ||
			(sc.PostQuantum != PostQuantumPQ && sc.PostQuantum != PostQuantumClassical) ||
			(peer.PostQuantum != PostQuantumPQ && peer.PostQuantum != PostQuantumClassical) ||
			peer.PostQuantum == sc.PostQuantum || peer.Purpose != sc.Purpose || peer.KEMCurve != sc.KEMCurve ||
			peer.SignatureAlgorithm != sc.SignatureAlgorithm {
			return fmt.Errorf("slot %s requires a reciprocal, complementary pair", slotDisplayName(sc))
		}
	}
	return nil
}

type setupCardSlot struct {
	info            piv.KeyInfo
	occupied        bool
	knownPolicy     bool
	unverifiedEmpty bool
}

// Inspect metadata first. A certificate is evidence of an occupied object,
// but never evidence of the on-device policy. On older cards a verified slot
// attestation supplies the same public key and policy as metadata.
func inspectSetupSlot(yk runtimeToken, serial uint32, slot piv.Slot) (setupCardSlot, error) {
	var info piv.KeyInfo
	var err error
	canProveEmpty := false
	if supportsKeyInfo(yk) {
		info, err = yk.KeyInfo(slot)
		if errors.Is(err, piv.ErrNotFound) {
			canProveEmpty = true
		} else if err != nil && !metadataCommandUnsupported(err) {
			return setupCardSlot{}, fmt.Errorf("reading metadata for slot %s: %w", slot, err)
		}
	} else if supportsSlotAttestation(yk.Version()) {
		if _, ok := yk.(interface {
			Attest(piv.Slot) (*x509.Certificate, error)
			AttestationCertificate() (*x509.Certificate, error)
		}); ok {
			info, err = splitKeyInfo(yk, serial)(slot)
			if errors.Is(err, piv.ErrNotFound) {
				canProveEmpty = true
			} else if err != nil {
				return setupCardSlot{}, fmt.Errorf("attesting slot %s: %w", slot, err)
			}
		} else {
			err = errors.New("slot attestation unavailable")
		}
	} else {
		// Firmware before 4.3 cannot prove that a certificate-free slot is empty.
		err = errors.New("slot metadata and attestation unavailable")
	}
	if err == nil {
		if info.PublicKey == nil {
			return setupCardSlot{}, fmt.Errorf("slot %s metadata has no public key", slot)
		}
		return setupCardSlot{info: info, occupied: true, knownPolicy: true}, nil
	}
	cert, certErr := yk.Certificate(slot)
	if certErr == nil {
		if cert == nil {
			return setupCardSlot{}, fmt.Errorf("slot %s returned an empty certificate", slot)
		}
		return setupCardSlot{info: piv.KeyInfo{PublicKey: cert.PublicKey}, occupied: true}, nil
	}
	if !errors.Is(certErr, piv.ErrNotFound) {
		return setupCardSlot{}, fmt.Errorf("reading certificate for slot %s: %w", slot, certErr)
	}
	if !supportsKeyInfo(yk) && !supportsSlotAttestation(yk.Version()) {
		return setupCardSlot{}, nil
	}
	if !canProveEmpty {
		return setupCardSlot{}, fmt.Errorf("cannot determine whether slot %s is empty: %w", slot, err)
	}
	return setupCardSlot{unverifiedEmpty: !supportsKeyInfo(yk)}, nil
}

func setupPublicAlgorithm(pub crypto.PublicKey) piv.Algorithm {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if len(p) == ed25519.PublicKeySize {
			return piv.AlgorithmEd25519
		}
	case *ecdsa.PublicKey:
		if p != nil && p.X != nil && p.Y != nil && p.Curve != nil && p.Curve.IsOnCurve(p.X, p.Y) {
			switch p.Curve {
			case elliptic.P256():
				return piv.AlgorithmEC256
			case elliptic.P384():
				return piv.AlgorithmEC384
			}
		}
	case *ecdh.PublicKey:
		if p != nil {
			switch p.Curve() {
			case ecdh.X25519():
				return piv.AlgorithmX25519
			case ecdh.P256():
				return piv.AlgorithmEC256
			case ecdh.P384():
				return piv.AlgorithmEC384
			}
		}
	case *mldsa.PublicKey:
		if p != nil && *p != (mldsa.PublicKey{}) {
			switch p.Parameters() {
			case mldsa.MLDSA44():
				return algorithmMLDSA44
			case mldsa.MLDSA87():
				return algorithmMLDSA87
			}
		}
	case *mlkem.EncapsulationKey768:
		if p != nil && *p != (mlkem.EncapsulationKey768{}) {
			return algorithmMLKEM768
		}
	}
	return 0
}

func setupPublicEqual(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	// PIV represents NIST keys as ECDSA while hybrid records use ECDH.
	if x, err := pivKEMPublicKey(a); err == nil {
		if y, err := pivKEMPublicKey(b); err == nil {
			return x.Equal(y)
		}
	}
	switch x := a.(type) {
	case ed25519.PublicKey:
		y, ok := b.(ed25519.PublicKey)
		return ok && bytes.Equal(x, y)
	case *mldsa.PublicKey:
		return x != nil && *x != (mldsa.PublicKey{}) && x.Equal(b)
	case *mlkem.EncapsulationKey768:
		y, ok := b.(*mlkem.EncapsulationKey768)
		return ok && x != nil && y != nil && *x != (mlkem.EncapsulationKey768{}) && *y != (mlkem.EncapsulationKey768{}) && bytes.Equal(x.Bytes(), y.Bytes())
	default:
		if x, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
			return x.Equal(b)
		}
		return false
	}
}

func setupRecordClassical(record *pqRecord) (crypto.PublicKey, error) {
	pub, err := record.publicKey()
	if err != nil {
		return nil, err
	}
	switch p := pub.(type) {
	case *pqwire.CompositePublicKey:
		return p.Classical(), nil
	case *pqwire.KEMPublicKey:
		return p.Classical(), nil
	default:
		return nil, errors.New("unsupported PQ record")
	}
}

// A certificate declaring a hybrid must not be used as a classical key.
func declaresPIVHybrid(cert *x509.Certificate) bool {
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(hybridExtensionOID) {
			return true
		}
	}
	return false
}

// A pair shares one pin; check both components so selecting one half cannot
// hide a changed peer or replace a compatible one.
func setupPairPublics(sc slotConfig, wire []byte) (crypto.PublicKey, crypto.PublicKey, error) {
	record := pqRecord{Slot: byte(sc.Slot.Key), Pub: wire}
	pub, err := record.publicKey()
	if err != nil {
		return nil, nil, err
	}
	switch p := pub.(type) {
	case *pqwire.CompositePublicKey:
		if sc.Purpose == PurposeSignature && p.Type() == sc.signatureSuite() {
			return p.PQ(), p.Classical(), nil
		}
	case *pqwire.KEMPublicKey:
		if sc.Purpose == PurposeEncryption && p.Classical().Curve() == sc.kemClassicalCurve() {
			return p.PQ(), p.Classical(), nil
		}
	}
	return nil, nil, errors.New("invalid pinned hardware pair")
}

func validSetupStandalonePin(wire []byte) bool {
	if pub, err := ssh.ParsePublicKey(wire); err == nil {
		return bytes.Equal(pub.Marshal(), wire)
	}
	var encoded struct {
		Type string
		Key  []byte
	}
	if err := ssh.Unmarshal(wire, &encoded); err != nil || !bytes.Equal(ssh.Marshal(encoded), wire) {
		return false
	}
	switch encoded.Type {
	case "x25519":
		_, err := ecdh.X25519().NewPublicKey(encoded.Key)
		return err == nil
	default:
		return false
	}
}

// Only an existing reciprocal hardware pair may retain either of its keys.
func pinnedHardwarePair(oldSlots []slotConfig, sc slotConfig) bool {
	if !sc.isPaired() || sc.Provider != "hardware" {
		return false
	}
	for _, old := range oldSlots {
		if old.Provider == "hardware" && old.isPaired() &&
			old.Slot == sc.Slot && old.PairedSlot == sc.PairedSlot &&
			old.PostQuantum == sc.PostQuantum && old.Purpose == sc.Purpose &&
			normalizeSignatureAlgorithm(old.SignatureAlgorithm) == normalizeSignatureAlgorithm(sc.SignatureAlgorithm) &&
			normalizeKEMCurve(old.KEMCurve) == normalizeKEMCurve(sc.KEMCurve) {
			return true
		}
	}
	return false
}

func matchesNativeReplacement(r nativeReplacement, sc slotConfig) bool {
	if sc.Provider != "hardware" || sc.Purpose != r.Purpose ||
		normalizeKEMCurve(sc.KEMCurve) != normalizeKEMCurve(r.KEMCurve) ||
		normalizeSignatureAlgorithm(sc.SignatureAlgorithm) != normalizeSignatureAlgorithm(r.SignatureAlgorithm) {
		return false
	}
	switch sc.PostQuantum {
	case PostQuantumPQ:
		return sc.Slot.Key == uint32(r.PQ) && sc.PairedSlot.Key == uint32(r.Classical)
	case PostQuantumClassical:
		return sc.Slot.Key == uint32(r.Classical) && sc.PairedSlot.Key == uint32(r.PQ)
	default:
		return false
	}
}

func pendingNativeReplacement(pins *enrollmentPins, sc slotConfig) bool {
	if pins != nil && pins.Pending {
		for _, r := range pins.NativeReplacements {
			if matchesNativeReplacement(r, sc) {
				return true
			}
		}
	}
	return false
}

func pendingOwnedPQSeed(yk runtimeToken, states map[uint32]setupCardSlot, slot byte) (bool, error) {
	card, ok := yk.(pqObjectReader)
	if !ok {
		return false, errCardPQObjectReadRequired
	}
	obj, err := readCardPQObjectBound(card, slot, cardSlotBinding(states, slot), true)
	if errors.Is(err, piv.ErrNotFound) || errors.Is(err, errForeignCardPQObject) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer clearCardPQObject(obj)
	return obj.ownsHybrid(), nil
}

func planSetupReconciliation(yk runtimeToken, serial uint32, selected []setupSlot, old *enrollmentPins, store *pqIndex) (setupReconciliation, error) {
	plan := setupReconciliation{dropPQ: make(map[byte]bool)}
	pending := old != nil && old.Pending
	selectedIDs := make(map[setupIdentity]bool, len(selected))
	selectedPhysical := make(map[uint32]bool, len(selected))
	for _, s := range selected {
		id := setupIdentityOf(s.slotConfig)
		if selectedIDs[id] {
			return plan, fmt.Errorf("slot %s is selected more than once", slotDisplayName(s.slotConfig))
		}
		selectedIDs[id] = true
		selectedPhysical[uint32(id)] = true
	}
	if old != nil && old.Pending && len(old.Slots) == 0 && len(old.Records) == 0 && len(old.NativeReplacements) == 0 {
		if old.Serial != serial || old.Version != 1 {
			return plan, errors.New("invalid pending public enrollment pins")
		}
		old = nil
	}

	var oldSlots []slotConfig
	if old != nil {
		if old.Serial != serial {
			return plan, errors.New("public enrollment pins have the wrong serial")
		}
		if len(old.Slots) != 0 {
			var err error
			oldSlots, err = old.configs()
			if err != nil {
				return plan, err
			}
		} else if !old.Pending || old.Version != 1 {
			return plan, errors.New("invalid pending public enrollment pins")
		}
		if err := checkSetupLayout(oldSlots); err != nil {
			return plan, fmt.Errorf("invalid pinned layout: %w", err)
		}
	}
	if pending && old != nil {
		for _, r := range old.NativeReplacements {
			var pqMatch, classicalMatch bool
			for _, s := range selected {
				switch s.PostQuantum {
				case PostQuantumPQ:
					pqMatch = pqMatch || matchesNativeReplacement(r, s.slotConfig)
				case PostQuantumClassical:
					classicalMatch = classicalMatch || matchesNativeReplacement(r, s.slotConfig)
				}
			}
			if !pqMatch || !classicalMatch {
				return plan, fmt.Errorf("interrupted native pair %02x/%02x requires both original slots and the same purpose and algorithm", r.Classical, r.PQ)
			}
		}
	}
	// Moving one half would leave the old pair pinned but incomplete. Fail
	// before mutation so restoring the original configuration remains safe.
	for _, s := range selected {
		if !s.isPaired() {
			continue
		}
		for _, previous := range oldSlots {
			if previous.Provider == "hardware" && previous.isPaired() &&
				previous.Slot == s.Slot && previous.PairedSlot != s.PairedSlot {
				return plan, fmt.Errorf("cannot move the pinned pair in slot %s; restore its original pq-slot", s.Slot)
			}
		}
	}
	if store != nil {
		if old == nil || store.Serial != serial {
			return plan, errors.New("PQ layout has no matching public enrollment metadata")
		}
		if err := validatePQIndex(store); err != nil {
			return plan, err
		}
	}
	if old != nil {
		count := 0
		if store != nil {
			count = len(store.Keys)
		}
		if len(old.Records) != count {
			return plan, errors.New("PQ layout differs from public enrollment metadata")
		}
		pins := make(map[byte][]byte, count)
		for _, r := range old.Records {
			if _, ok := pins[r.Slot]; ok {
				return plan, errors.New("duplicate PQ record in public enrollment pins")
			}
			pins[r.Slot] = r.Public
		}
		if store != nil {
			for i := range store.Keys {
				record := &store.Keys[i]
				if pinned, ok := pins[record.Slot]; !ok || !bytes.Equal(pinned, record.Pub) {
					return plan, errors.New("PQ layout differs from public enrollment metadata")
				}
			}
		}
		for i, sc := range oldSlots {
			if !sc.isSplit() {
				continue
			}
			record, err := sc.pqRecord(store)
			if err != nil || !bytes.Equal(old.Slots[i].Public, record.Pub) {
				return plan, fmt.Errorf("pinned split identity in slot %s differs from the card's PQ layout", slotDisplayName(sc))
			}
		}
	}

	states := make(map[uint32]setupCardSlot)
	plan.cardSlots = states
	stateFor := func(slot piv.Slot) (setupCardSlot, error) {
		if state, ok := states[slot.Key]; ok {
			return state, nil
		}
		state, err := inspectSetupSlot(yk, serial, slot)
		if err == nil {
			states[slot.Key] = state
		}
		return state, err
	}
	changedBinding := make(map[uint32]bool)
	checkBinding := func(slot piv.Slot, match bool) error {
		if match {
			return nil
		}
		if selectedPhysical[slot.Key] {
			changedBinding[slot.Key] = true
			return nil
		}
		return fmt.Errorf("unselected pinned public key in slot %s changed or is unavailable", slot)
	}
	for i, sc := range oldSlots {
		if sc.isSplit() || sc.componentOnly() {
			continue
		}
		if sc.isPaired() {
			pq, classical, err := setupPairPublics(sc, old.Slots[i].Public)
			if err != nil {
				return plan, fmt.Errorf("pinned pair in slot %s: %w", sc.Slot, err)
			}
			pqState, err := stateFor(sc.Slot)
			if err != nil {
				return plan, err
			}
			classicalState, err := stateFor(sc.PairedSlot)
			if err != nil {
				return plan, err
			}
			matchingPolicy := pqState.knownPolicy && classicalState.knownPolicy &&
				validPQPINPolicy(pqState.info.PINPolicy) && pqState.info.PINPolicy == classicalState.info.PINPolicy &&
				validPQTouchPolicy(pqState.info.TouchPolicy) && classicalState.info.TouchPolicy == piv.TouchPolicyNever
			if err := checkBinding(sc.Slot, matchingPolicy && setupPublicEqual(pqState.info.PublicKey, pq)); err != nil {
				return plan, err
			}
			if err := checkBinding(sc.PairedSlot, matchingPolicy && setupPublicEqual(classicalState.info.PublicKey, classical)); err != nil {
				return plan, err
			}
			continue
		}
		if !validSetupStandalonePin(old.Slots[i].Public) {
			return plan, fmt.Errorf("invalid pinned public key in slot %s", sc.Slot)
		}
		state, err := stateFor(sc.Slot)
		if err != nil {
			return plan, err
		}
		match := false
		if state.info.PublicKey != nil {
			pub, err := unpairedPublicKey(sc, state.info.PublicKey)
			match = err == nil && bytes.Equal(pub.Marshal(), old.Slots[i].Public)
		}
		if err := checkBinding(sc.Slot, match); err != nil {
			return plan, err
		}
	}

	records := make(map[byte]*pqRecord)
	if store != nil {
		for i := range store.Keys {
			record := &store.Keys[i]
			records[record.Slot] = record
			slot, ok := lookupSlot(fmt.Sprintf("%x", record.Slot))
			if !ok {
				return plan, fmt.Errorf("invalid PQ record slot %02x", record.Slot)
			}
			expected, err := setupRecordClassical(record)
			if err != nil {
				return plan, err
			}
			state, err := stateFor(slot)
			if err != nil {
				return plan, err
			}
			match := state.knownPolicy && validPQPINPolicy(state.info.PINPolicy) && validPQTouchPolicy(state.info.TouchPolicy) &&
				setupPublicEqual(state.info.PublicKey, expected)
			if err := checkBinding(slot, match); err != nil {
				return plan, fmt.Errorf("PQ record binding: %w", err)
			}
			if !match {
				plan.dropPQ[record.Slot] = true
			}
		}
	}

	// Replace configurations by logical identity, preserving unselected slots.
	for _, sc := range oldSlots {
		if !selectedIDs[setupIdentityOf(sc)] {
			plan.slots = append(plan.slots, sc)
		}
	}
	if old == nil && !selectedPhysical[piv.SlotAuthentication.Key] {
		// Match the pre-pins legacy behavior: keep an already served base
		// Authentication identity when enrolling only an additional slot.
		sc := defaultSlotConfig()[0]
		pub, err := getCryptoPublicKey(yk, sc.Slot)
		if err == nil {
			if _, err := unpairedPublicKey(sc, pub); err == nil {
				plan.slots = append(plan.slots, sc)
				states[sc.Slot.Key] = setupCardSlot{info: piv.KeyInfo{PublicKey: pub}, occupied: true}
			}
		} else if !errors.Is(err, piv.ErrNotFound) {
			return plan, fmt.Errorf("checking legacy Authentication identity: %w", err)
		}
	}

	for _, s := range selected {
		change := setupChange{slot: s}
		var cert *x509.Certificate
		record := records[byte(s.Slot.Key)]
		state, err := stateFor(s.Slot)
		if err != nil {
			return plan, err
		}
		algorithm := setupPublicAlgorithm(state.info.PublicKey)
		if (isMLDSAAlgorithm(algorithm) || algorithm == algorithmMLKEM768) && s.PostQuantum == PostQuantumPQ {
			current := false
			for _, previous := range oldSlots {
				current = current || (previous.Provider == "hardware" && previous.isPaired() &&
					previous.Slot == s.Slot && previous.PairedSlot == s.PairedSlot &&
					previous.PostQuantum == PostQuantumPQ)
			}
			if !current && !pendingNativeReplacement(old, s.slotConfig) {
				return plan, fmt.Errorf("slot %s contains an older or unpinned PQ key; use a free slot for a new enrollment", s.Slot)
			}
		}
		cert, err = yk.Certificate(s.Slot)
		if err != nil && !errors.Is(err, piv.ErrNotFound) {
			return plan, fmt.Errorf("checking certificate in slot %s: %w", s.Slot, err)
		}
		change.certificate = cert
		if cert != nil && declaresPIVHybrid(cert) && record == nil {
			var owned bool
			if pending {
				if card, ok := yk.(pqObjectReader); ok {
					obj, err := readCardPQObjectBound(card, byte(s.Slot.Key), cardSlotBinding(states, byte(s.Slot.Key)), true)
					if err != nil && !errors.Is(err, piv.ErrNotFound) {
						return plan, err
					}
					owned = obj.ownsHybrid()
					clearCardPQObject(obj)
				}
			}
			if !s.isSplit() && !owned {
				return plan, fmt.Errorf("slot %s has an unowned PIV hybrid certificate; refusing to replace it", s.Slot)
			}
			change.adopt, err = hybridRecordFromCertificate(cert, s.Slot)
			if err != nil {
				return plan, fmt.Errorf("reading PIV hybrid in slot %s: %w", s.Slot, err)
			}
			if owned {
				change.previous = change.adopt
			}
		}
		if !s.isSplit() && !s.isPaired() {
			// A selected classical role must never expose a hybrid component.
			hybrid := record != nil || change.previous != nil || cert != nil && declaresPIVHybrid(cert)
			for _, old := range oldSlots {
				if old.Slot == s.Slot && old.isPaired() {
					hybrid = true
				}
			}
			if card, ok := yk.(pqObjectReader); ok && !hybrid && state.occupied && algorithm == piv.AlgorithmEC256 {
				obj, err := readCardPQObjectBound(card, byte(s.Slot.Key), cardSlotBinding(states, byte(s.Slot.Key)), true)
				if errors.Is(err, errForeignCardPQObject) {
					hybrid = true
				} else if err != nil && !errors.Is(err, piv.ErrNotFound) {
					return plan, err
				}
				if obj != nil {
					hybrid = obj.hybrid >= 0
					clearCardPQObject(obj)
				}
			}
			if !hybrid && state.occupied && algorithm == piv.AlgorithmEC256 &&
				(state.info.Algorithm == 0 || state.info.Algorithm == algorithm) &&
				(s.Purpose == PurposeSignature || s.Purpose == PurposeEncryption) {
				if _, err := unpairedPublicKey(s.slotConfig, state.info.PublicKey); err == nil {
					change.public = state.info.PublicKey
					if state.knownPolicy {
						change.slot.PINPolicy = state.info.PINPolicy
						change.slot.TouchPolicy = state.info.TouchPolicy
					}
				}
			}
			if change.public == nil {
				change.skip = true
				change.adopt = nil
				change.previous = nil
				delete(plan.dropPQ, byte(s.Slot.Key))
				// Preserve any existing pin rather than reclassifying or
				// removing it when this selection cannot be provisioned.
				for _, old := range oldSlots {
					if old.Slot == s.Slot {
						plan.slots = append(plan.slots, old)
					}
				}
			} else {
				sc := s.slotConfig
				sc.pinPolicy, sc.touchPolicy = 0, 0
				plan.slots = append(plan.slots, sc)
			}
			plan.changes = append(plan.changes, change)
			continue
		}
		sc := s.slotConfig
		sc.pinPolicy, sc.touchPolicy = 0, 0
		plan.slots = append(plan.slots, sc)
		compatibleAlgorithm := algorithm != 0 && algorithm == s.Algorithm
		if state.info.Algorithm != 0 && state.info.Algorithm != algorithm {
			compatibleAlgorithm = false
		}
		migratingSplit := record != nil && s.isPaired() && tokenSupportsNativePQ(yk.Version())
		if s.keepPolicy && !migratingSplit && !pendingNativeReplacement(old, s.slotConfig) && (s.isSplit() || s.isPaired()) && !changedBinding[s.Slot.Key] && state.knownPolicy {
			change.slot.PINPolicy = state.info.PINPolicy
			change.slot.TouchPolicy = state.info.TouchPolicy
		}
		compatible := state.knownPolicy && compatibleAlgorithm && state.info.PINPolicy == change.slot.PINPolicy && state.info.TouchPolicy == change.slot.TouchPolicy && !changedBinding[s.Slot.Key]
		roleChanged := false
		if record != nil {
			pub, err := record.publicKey()
			if err != nil {
				return plan, err
			}
			_, signing := pub.(*pqwire.CompositePublicKey)
			roleChanged = signing != (s.Purpose == PurposeSignature)
		}
		if roleChanged {
			compatible = false
		}
		if migratingSplit {
			compatible = false
		}
		compatibleRecord := false
		if s.isSplit() && record != nil && !plan.dropPQ[byte(s.Slot.Key)] {
			wanted, err := s.slotConfig.pqRecord(store)
			compatibleRecord = err == nil && wanted == record
		}
		if change.adopt != nil {
			index := &pqIndex{Serial: serial, Keys: []pqRecord{*change.adopt}}
			adoptErr := validateSplitEnrollment(index, serial, []slotConfig{s.slotConfig}, splitKeyInfo(yk, serial))
			if change.previous != nil && (!compatible || !s.isSplit() || adoptErr != nil) {
				change.adopt = nil
				plan.dropPQ[byte(s.Slot.Key)] = true
				change.replace = true
				change.reason = "existing encrypted PQ identity is incompatible"
			} else {
				change.previous = nil
				if !compatible || !s.isSplit() || record != nil {
					return plan, fmt.Errorf("existing PIV hybrid in slot %s does not match the requested key or policy", s.Slot)
				}
				if adoptErr != nil {
					return plan, fmt.Errorf("adopting PIV hybrid in slot %s: %w", s.Slot, adoptErr)
				}
			}
		}
		pendingSeed := false
		if s.isSplit() && pending && record == nil && change.adopt == nil && compatible {
			pendingSeed, err = pendingOwnedPQSeed(yk, states, byte(s.Slot.Key))
			if err != nil {
				return plan, err
			}
		}
		canKeep := compatible
		if s.isSplit() {
			canKeep = canKeep && (compatibleRecord || change.adopt != nil || pendingSeed)
			change.newPQ = !compatibleRecord && change.adopt == nil
		} else if s.isPaired() {
			canKeep = canKeep && !pendingNativeReplacement(old, s.slotConfig) && pinnedHardwarePair(oldSlots, s.slotConfig) && !changedBinding[s.PairedSlot.Key]
		}
		if canKeep {
			change.public = state.info.PublicKey
		} else {
			change.generate = true
			change.replace = change.replace || state.occupied || changedBinding[s.Slot.Key] || record != nil
			if change.replace && change.reason == "" {
				switch {
				case changedBinding[s.Slot.Key]:
					change.reason = "the card no longer matches the saved public key or its policy"
				case migratingSplit:
					change.reason = "the software PQ identity must be replaced with an on-card pair"
				case roleChanged:
					change.reason = "the slot changes between signing and key agreement"
				case !state.knownPolicy:
					change.reason = "the slot is occupied but its PIN/touch policy cannot be verified"
				case !compatibleAlgorithm:
					change.reason = "the key algorithm does not match the requested setup"
				case compatible && record != nil:
					change.reason = "existing encrypted PQ identity is incompatible"
				case compatible:
					change.reason = "setup will not reuse an existing key in a new PQ identity"
				default:
					change.reason = "the PIN or touch policy does not match the requested setup"
				}
			}
			if record != nil {
				plan.dropPQ[byte(s.Slot.Key)] = true
			}
		}
		if s.isSplit() && change.generate {
			change.newPQ = true
		}
		plan.changes = append(plan.changes, change)
	}
	// A change to either half requires fresh keys for both halves.
	for i := range plan.changes {
		change := &plan.changes[i]
		if !change.slot.isPaired() || !change.generate {
			continue
		}
		for j := range plan.changes {
			peer := &plan.changes[j]
			if peer.slot.Slot != change.slot.PairedSlot || peer.slot.PairedSlot != change.slot.Slot || peer.generate {
				continue
			}
			peer.generate = true
			peer.public = nil
			slot := byte(peer.slot.Slot.Key)
			if states[peer.slot.Slot.Key].occupied || changedBinding[peer.slot.Slot.Key] || records[slot] != nil {
				peer.replace = true
				peer.reason = "the paired PQ slot is being replaced; both halves will be regenerated"
			}
			if records[slot] != nil {
				plan.dropPQ[slot] = true
			}
		}
	}
	for i := range plan.changes {
		change := &plan.changes[i]
		if !change.generate {
			change.certificate = nil
			continue
		}
		slot := change.slot.Slot
		record := records[byte(slot.Key)]
		state := states[slot.Key]
		if card, ok := yk.(pqObjectReader); ok && !change.slot.isSplit() {
			// Never strand a hybrid owned by another tool.
			obj, err := readCardPQObjectBound(card, byte(slot.Key), cardSlotBinding(states, byte(slot.Key)), true)
			if err != nil && !errors.Is(err, piv.ErrNotFound) {
				return plan, err
			}
			if obj != nil {
				hasHybrid := obj.hybrid >= 0 && record == nil &&
					!(pending && obj.ownsHybrid() && (change.previous != nil || pendingNativeReplacement(old, change.slot.slotConfig))) &&
					state.occupied && state.info.PublicKey != nil
				clearCardPQObject(obj)
				if hasHybrid {
					return plan, fmt.Errorf("slot %s has C2SP hybrid data; refusing to replace the key", slot)
				}
			}
		}
		if change.certificate != nil {
			change.replace = true
		}
	}
	if err := checkSetupLayout(plan.slots); err != nil {
		return plan, err
	}
	if err := rejectSplitOnNative(yk.Version(), plan.slots); err != nil {
		return plan, err
	}
	return plan, nil
}
