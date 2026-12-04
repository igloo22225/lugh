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
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

type setupChange struct {
	slot                     setupSlot
	public                   crypto.PublicKey
	adopt                    *pqRecord
	certificate              *x509.Certificate // Exact certificate approved for replacement.
	generate, newPQ, replace bool
	reason                   string
}

type setupReconciliation struct {
	slots          []slotConfig
	changes        []setupChange
	dropPQ         map[byte]bool
	cardSlots      map[uint32]setupCardSlot
	recoverPQ      map[byte]int
	pendingChecked bool
}

// A software-only identity owns record zero and no PIV slot; older pins
// may have used a physical slot as a label.
type setupIdentity struct {
	pure bool
	slot uint32
}

func setupIdentityOf(sc slotConfig) setupIdentity {
	if sc.isPureSoftwareKEM() {
		return setupIdentity{pure: true}
	}
	return setupIdentity{slot: sc.Slot.Key}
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
		if !id.pure {
			physical[sc.Slot.Key] = sc
		}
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
	info        piv.KeyInfo
	occupied    bool
	knownPolicy bool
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
		// Firmware before 4.3 can't prove a slot empty. As in the original
		// setup, a slot without a certificate counts as empty.
		canProveEmpty = true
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
	if !canProveEmpty {
		return setupCardSlot{}, fmt.Errorf("cannot determine whether slot %s is empty: %w", slot, err)
	}
	return setupCardSlot{}, nil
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
			case mldsa.MLDSA65():
				return algorithmMLDSA65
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

func setupRecordClassical(r *pqRecord) (crypto.PublicKey, error) {
	pub, err := r.publicKey()
	if err != nil {
		return nil, err
	}
	switch p := pub.(type) {
	case *compositePublicKey:
		return p.classical, nil
	case *kemPublicKey:
		return p.classical, nil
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
	r := pqRecord{Slot: byte(sc.Slot.Key), Pub: wire}
	pub, err := r.publicKey()
	if err != nil {
		return nil, nil, err
	}
	switch p := pub.(type) {
	case *compositePublicKey:
		if sc.Purpose == PurposeSignature && p.Type() == sc.signatureSuite() {
			return p.pq, p.classical, nil
		}
	case *kemPublicKey:
		if sc.Purpose == PurposeEncryption && p.classical != nil && p.classical.Curve() == sc.kemClassicalCurve() {
			return p.pq, p.classical, nil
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
	case KeyAlgoMLKEM768:
		_, err := (&pqRecord{Slot: 0, Pub: wire}).publicKey()
		return err == nil
	default:
		return false
	}
}

func planSetupReconciliation(yk runtimeToken, serial uint32, selected []setupSlot, old *enrollmentPins, store *pqIndex) (setupReconciliation, error) {
	plan := setupReconciliation{dropPQ: make(map[byte]bool)}
	selectedIDs := make(map[setupIdentity]bool, len(selected))
	selectedPhysical := make(map[uint32]bool, len(selected))
	for _, s := range selected {
		id := setupIdentityOf(s.slotConfig)
		if selectedIDs[id] {
			return plan, fmt.Errorf("slot %s is selected more than once", slotDisplayName(s.slotConfig))
		}
		selectedIDs[id] = true
		if !id.pure {
			selectedPhysical[id.slot] = true
		}
	}
	if old != nil && old.Pending && len(old.Slots) == 0 && len(old.Records) == 0 {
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
		var err error
		oldSlots, err = old.configs()
		if err != nil {
			return plan, err
		}
		if err := checkSetupLayout(oldSlots); err != nil {
			return plan, fmt.Errorf("invalid pinned layout: %w", err)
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
				r := &store.Keys[i]
				if pinned, ok := pins[r.Slot]; !ok || !bytes.Equal(pinned, r.Pub) {
					return plan, errors.New("PQ layout differs from public enrollment metadata")
				}
			}
		}
		for i, sc := range oldSlots {
			if !sc.isSplit() {
				continue
			}
			r, err := sc.pqRecord(store)
			if err != nil || !bytes.Equal(old.Slots[i].Public, r.Pub) {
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
	matchedStandalone := make(map[uint32]bool)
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
			for _, part := range []struct {
				slot  piv.Slot
				pub   crypto.PublicKey
				touch piv.TouchPolicy
			}{
				{sc.Slot, pq, piv.TouchPolicyAlways}, {sc.PairedSlot, classical, piv.TouchPolicyNever},
			} {
				state, err := stateFor(part.slot)
				if err != nil {
					return plan, err
				}
				matches := state.knownPolicy && state.info.PINPolicy == piv.PINPolicyOnce && state.info.TouchPolicy == part.touch && setupPublicEqual(state.info.PublicKey, part.pub)
				if err := checkBinding(part.slot, matches); err != nil {
					return plan, err
				}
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
		matchedStandalone[sc.Slot.Key] = match
	}

	records := make(map[byte]*pqRecord)
	if store != nil {
		for i := range store.Keys {
			r := &store.Keys[i]
			records[r.Slot] = r
			if r.Slot == 0 {
				continue
			}
			slot, ok := lookupSlot(fmt.Sprintf("%x", r.Slot))
			if !ok {
				return plan, fmt.Errorf("invalid PQ record slot %02x", r.Slot)
			}
			expected, err := setupRecordClassical(r)
			if err != nil {
				return plan, err
			}
			state, err := stateFor(slot)
			if err != nil {
				return plan, err
			}
			match := state.knownPolicy && state.info.PINPolicy == piv.PINPolicyOnce && state.info.TouchPolicy == piv.TouchPolicyAlways && setupPublicEqual(state.info.PublicKey, expected)
			if err := checkBinding(slot, match); err != nil {
				return plan, fmt.Errorf("PQ record binding: %w", err)
			}
			if !match {
				plan.dropPQ[r.Slot] = true
			}
		}
	}

	// Replace configurations by logical identity, preserving all unselected
	// slots and their order. A pure KEM is global even if its label changes.
	for _, sc := range oldSlots {
		if !selectedIDs[setupIdentityOf(sc)] {
			plan.slots = append(plan.slots, sc)
		}
	}
	if old == nil && !selectedPhysical[piv.SlotAuthentication.Key] {
		// Match the pre-pins legacy behavior: keep an already served base
		// Authentication identity when enrolling only an additional slot.
		sc := defaultSlotConfig()[0]
		pub, err := configuredPublicKey(yk, sc)
		if err == nil && pub != nil {
			plan.slots = append(plan.slots, sc)
			if pk, ok := pub.(ssh.CryptoPublicKey); ok {
				states[sc.Slot.Key] = setupCardSlot{info: piv.KeyInfo{PublicKey: pk.CryptoPublicKey()}}
			}
		} else if err != nil && !errors.Is(err, piv.ErrNotFound) {
			return plan, fmt.Errorf("checking legacy Authentication identity: %w", err)
		}
	}
	for _, s := range selected {
		if !s.isPaired() && !s.isSplit() && isMLDSAAlgorithm(s.Algorithm) {
			continue
		}
		plan.slots = append(plan.slots, s.slotConfig)
	}
	if err := checkSetupLayout(plan.slots); err != nil {
		return plan, err
	}

	for _, s := range selected {
		change := setupChange{slot: s}
		id := setupIdentityOf(s.slotConfig)
		var cert *x509.Certificate
		record := records[byte(s.Slot.Key)]
		if !id.pure {
			state, err := stateFor(s.Slot)
			if err != nil {
				return plan, err
			}
			algorithm := setupPublicAlgorithm(state.info.PublicKey)
			if isMLDSAAlgorithm(algorithm) && s.Purpose == PurposeSignature && s.PostQuantum == PostQuantumPQ {
				current := false
				for _, old := range oldSlots {
					current = current || (old.Slot == s.Slot && old.PairedSlot == s.PairedSlot &&
						nativeSigningPin(pinSlot(old, nil)))
				}
				if !current {
					return plan, fmt.Errorf("slot %s contains an older or unpinned ML-DSA key; use a free slot for a new enrollment", s.Slot)
				}
			}
			cert, err = yk.Certificate(s.Slot)
			if err != nil && !errors.Is(err, piv.ErrNotFound) {
				return plan, fmt.Errorf("checking certificate in slot %s: %w", s.Slot, err)
			}
			if cert != nil && declaresPIVHybrid(cert) {
				if record == nil || !record.Certificate {
					if !s.isSplit() {
						return plan, fmt.Errorf("slot %s has an unowned PIV hybrid certificate; refusing to replace it", s.Slot)
					}
					change.adopt, err = hybridRecordFromCertificate(cert, s.Slot)
					if err != nil {
						return plan, fmt.Errorf("reading PIV hybrid in slot %s: %w", s.Slot, err)
					}
				}
			}
			compatibleAlgorithm := algorithm != 0 && (algorithm == s.Algorithm || (s.keepP256 && algorithm == piv.AlgorithmEC256))
			if state.info.Algorithm != 0 && state.info.Algorithm != algorithm {
				compatibleAlgorithm = false
			}
			if s.keepPolicy && !s.isSplit() && !s.isPaired() && matchedStandalone[s.Slot.Key] && state.knownPolicy &&
				state.info.PINPolicy >= piv.PINPolicyNever && state.info.PINPolicy <= piv.PINPolicyMatchAlways &&
				state.info.TouchPolicy >= piv.TouchPolicyNever && state.info.TouchPolicy <= piv.TouchPolicyCached {
				change.slot.PINPolicy = state.info.PINPolicy
				change.slot.TouchPolicy = state.info.TouchPolicy
				// An implicit rerun checks the saved identity, not the
				// algorithm that would be chosen for an empty slot today.
				compatibleAlgorithm = algorithm != 0 && (state.info.Algorithm == 0 || state.info.Algorithm == algorithm)
			}
			compatible := state.knownPolicy && compatibleAlgorithm && state.info.PINPolicy == change.slot.PINPolicy && state.info.TouchPolicy == change.slot.TouchPolicy && !changedBinding[s.Slot.Key]
			roleChanged := false
			if record != nil {
				pub, err := record.publicKey()
				if err != nil {
					return plan, err
				}
				_, signing := pub.(*compositePublicKey)
				roleChanged = signing != (s.Purpose == PurposeSignature)
			}
			retireHybrid := record != nil && record.Certificate && !s.isSplit()
			// Replacing a hybrid with a standalone identity must not expose
			// the old classical component as a different kind of key.
			if roleChanged || retireHybrid {
				compatible = false
			}
			if compatible {
				change.public = state.info.PublicKey
			} else {
				change.generate = true
				if card, ok := yk.(pqObjectReader); ok && !s.isSplit() {
					// An interrupted enrollment may have written slot data
					// without a certificate. Do not strand another tool's key.
					obj, err := readCardPQObject(card, byte(s.Slot.Key))
					switch {
					case errors.Is(err, piv.ErrNotFound):
					case err != nil:
						return plan, err
					case obj.hybrid >= 0 && (record == nil || !record.Certificate):
						return plan, fmt.Errorf("slot %s has C2SP hybrid data; refusing to replace the key", s.Slot)
					}
				}
				change.replace = state.occupied || changedBinding[s.Slot.Key] || record != nil
				if change.replace {
					switch {
					case changedBinding[s.Slot.Key]:
						change.reason = "the card no longer matches the saved public key or its policy"
					case roleChanged:
						change.reason = "the slot changes between signing and key agreement"
					case retireHybrid:
						change.reason = "the existing hybrid will be replaced by a standalone key"
					case !state.knownPolicy:
						change.reason = "the slot is occupied but its PIN/touch policy cannot be verified"
					case !compatibleAlgorithm:
						change.reason = "the key algorithm does not match the requested setup"
					default:
						change.reason = "the PIN or touch policy does not match the requested setup"
					}
				}
				if record != nil {
					plan.dropPQ[byte(s.Slot.Key)] = true
				}
			}
			if change.adopt != nil {
				if change.generate || record != nil {
					return plan, fmt.Errorf("existing PIV hybrid in slot %s does not match the requested key or policy", s.Slot)
				}
				index := &pqIndex{Serial: serial, Keys: []pqRecord{*change.adopt}}
				if err := validateSplitEnrollment(index, serial, []slotConfig{s.slotConfig}, splitKeyInfo(yk, serial)); err != nil {
					return plan, fmt.Errorf("adopting PIV hybrid in slot %s: %w", s.Slot, err)
				}
			}
		}
		if s.isSplit() {
			recordSlot := byte(s.Slot.Key)
			if id.pure {
				recordSlot = 0
			}
			r := records[recordSlot]
			compatibleRecord := false
			if r != nil && !plan.dropPQ[recordSlot] {
				wanted, err := s.slotConfig.pqRecord(store)
				compatibleRecord = err == nil && wanted == r
			}
			if !compatibleRecord && change.adopt == nil {
				change.newPQ = true
				if r != nil {
					plan.dropPQ[recordSlot] = true
					change.replace = true
					if change.reason == "" {
						change.reason = "existing encrypted PQ identity is incompatible"
					}
				}
			}
		}
		if cert != nil && (change.generate || change.newPQ) {
			change.certificate = cert
			change.replace = true
			if change.reason == "" {
				change.reason = "the slot certificate will be replaced; the compatible PIV private key will be kept"
			}
		}
		plan.changes = append(plan.changes, change)
	}
	return plan, nil
}
