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
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
)

type setupChange struct {
	slot                           setupSlot
	public                         crypto.PublicKey
	adopt                          *pqRecord
	previous                       *pqRecord         // Unpinned owned hybrid recovered during a pending replacement.
	certificate                    *x509.Certificate // Exact certificate approved for replacement.
	staleCertificate               bool              // Pending setup can replace this certificate after its key changed.
	replaceExternalHybrid          bool              // Replace an unowned entry, never an agent-owned seed.
	generate, newPQ, replace, skip bool
	reason                         string
}

func (c setupChange) replacementCertificate() *x509.Certificate {
	if c.staleCertificate || (c.generate && c.replace && (c.newPQ || c.slot.isClassicalP384())) {
		return c.certificate
	}
	return nil
}

func (c setupChange) replacesOwnedHybrid() bool {
	return c.slot.isClassicalP384() && c.staleCertificate &&
		c.certificate != nil && declaresPIVHybrid(c.certificate)
}

type setupReconciliation struct {
	slots                []slotConfig
	changes              []setupChange
	dropPQ               map[byte]bool
	prevSealed           map[byte]bool
	cardSlots            map[uint32]setupCardSlot
	recoverPQ            map[byte]int
	omittedClassicalP384 []piv.Slot
	recoveringManifest   bool
	pendingChecked       bool
	confirmPendingRekey  func(slotConfig, string) error
}

// checkSetupLayout checks the merged layout, not just each input layout: a
// selected slot can otherwise strand an old pair or claim an existing socket.
func checkSetupLayout(slots []slotConfig) error {
	sockets := make(map[string]bool, len(slots))
	physical := make(map[uint32]slotConfig, len(slots))
	for _, sc := range slots {
		if _, dup := physical[sc.Slot.Key]; dup {
			return fmt.Errorf(setupMsgDuplicateIdentity, slotDisplayName(sc))
		}
		physical[sc.Slot.Key] = sc
		if !sc.componentOnly() {
			if sockets[sc.Name] {
				return fmt.Errorf(setupMsgDuplicateSocket, sc.Name)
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
			return fmt.Errorf(setupMsgComplementaryPairRequired, slotDisplayName(sc))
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
			return setupCardSlot{}, fmt.Errorf(setupMsgReadSlotMetadata, slot, err)
		}
	} else if supportsSlotAttestation(yk.Version()) {
		if _, ok := yk.(attestationSource); ok {
			info, err = splitKeyInfo(yk, serial)(slot)
			if errors.Is(err, piv.ErrNotFound) {
				canProveEmpty = true
			} else if err != nil {
				return setupCardSlot{}, fmt.Errorf(setupMsgAttestSlot, slot, err)
			}
		} else {
			err = errors.New(setupMsgAttestationUnavailable)
		}
	} else {
		// Firmware before 4.3 cannot prove that a certificate-free slot is empty.
		err = errors.New(setupMsgMetadataAndAttestationUnavailable)
	}
	if err == nil {
		if info.PublicKey == nil {
			return setupCardSlot{}, fmt.Errorf(setupMsgSlotMetadataNoPublicKey, slot)
		}
		return setupCardSlot{info: info, occupied: true, knownPolicy: true}, nil
	}
	cert, certErr := yk.Certificate(slot)
	if certErr == nil {
		if cert == nil {
			return setupCardSlot{}, fmt.Errorf(msgEmptySlotCertificate, slot)
		}
		return setupCardSlot{info: piv.KeyInfo{PublicKey: cert.PublicKey}, occupied: true}, nil
	}
	if !errors.Is(certErr, piv.ErrNotFound) {
		return setupCardSlot{}, fmt.Errorf(setupMsgReadSlotCertificate, slot, certErr)
	}
	if !supportsKeyInfo(yk) && !supportsSlotAttestation(yk.Version()) {
		return setupCardSlot{}, nil
	}
	if !canProveEmpty {
		return setupCardSlot{}, fmt.Errorf(setupMsgCannotDetermineEmptySlot, slot, err)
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

func setupCertificatePublicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	if cert.PublicKey != nil {
		return cert.PublicKey, nil
	}
	// ParseCertificate leaves X25519 PublicKey nil even though its SPKI is valid.
	return x509.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
}

func pqPublicClassical(pub ssh.PublicKey) (crypto.PublicKey, error) {
	switch p := pub.(type) {
	case *pqwire.CompositePublicKey:
		return p.Classical(), nil
	case *pqwire.KEMPublicKey:
		return p.Classical(), nil
	default:
		return nil, errors.New(setupMsgUnsupportedPQRecord)
	}
}

func setupRecordClassical(record *pqRecord) (crypto.PublicKey, error) {
	pub, err := record.publicKey()
	if err != nil {
		return nil, err
	}
	return pqPublicClassical(pub)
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
	return nil, nil, errors.New(setupMsgInvalidPinnedPair)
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

func pinnedClassicalP384(oldSlots []slotConfig, sc slotConfig) bool {
	if !sc.isClassicalP384() {
		return false
	}
	for _, old := range oldSlots {
		if old.Slot == sc.Slot && old.isClassicalP384() {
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

func pendingClassicalReplacement(pins *enrollmentPins, sc slotConfig) (classicalReplacement, bool) {
	if pins != nil && pins.Pending && sc.isClassicalP384() {
		for _, r := range pins.PendingClassical {
			if uint32(r.Slot) == sc.Slot.Key {
				return r, true
			}
		}
	}
	return classicalReplacement{}, false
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

type setupPlanner struct {
	yk             runtimeToken
	serial         uint32
	pending        bool
	old            *enrollmentPins
	oldSlots       []slotConfig
	store          *pqIndex
	selectedSlots  map[uint32]bool
	states         map[uint32]setupCardSlot
	changedBinding map[uint32]bool
	records        map[byte]*pqRecord
	plan           setupReconciliation
}

func planSetupReconciliation(yk runtimeToken, serial uint32, selected []setupSlot, old *enrollmentPins, store *pqIndex) (setupReconciliation, error) {
	p := setupPlanner{
		yk:             yk,
		serial:         serial,
		pending:        old != nil && old.Pending,
		old:            old,
		store:          store,
		selectedSlots:  make(map[uint32]bool, len(selected)),
		states:         make(map[uint32]setupCardSlot),
		changedBinding: make(map[uint32]bool),
		records:        make(map[byte]*pqRecord),
		plan:           setupReconciliation{dropPQ: make(map[byte]bool)},
	}
	p.plan.cardSlots = p.states
	if err := p.validateInputs(selected); err != nil {
		return p.plan, err
	}
	if err := p.verifyExistingBindings(); err != nil {
		return p.plan, err
	}
	if err := p.preserveUnselectedSlots(); err != nil {
		return p.plan, err
	}
	for _, s := range selected {
		if err := p.planSelectedSlot(s); err != nil {
			return p.plan, err
		}
	}
	p.propagatePairedRegeneration()
	if err := p.checkGeneratedSlots(); err != nil {
		return p.plan, err
	}
	if err := checkSetupLayout(p.plan.slots); err != nil {
		return p.plan, err
	}
	if err := rejectSplitOnNative(yk.Version(), p.plan.slots); err != nil {
		return p.plan, err
	}
	return p.plan, nil
}

func (p *setupPlanner) stateFor(slot piv.Slot) (setupCardSlot, error) {
	if state, ok := p.states[slot.Key]; ok {
		return state, nil
	}
	state, err := inspectSetupSlot(p.yk, p.serial, slot)
	if err == nil {
		p.states[slot.Key] = state
	}
	return state, err
}

func (p *setupPlanner) checkBinding(slot piv.Slot, match bool) error {
	if match {
		return nil
	}
	if p.selectedSlots[slot.Key] {
		p.changedBinding[slot.Key] = true
		return nil
	}
	return fmt.Errorf(setupMsgUnselectedKeyChanged, slot)
}

func (p *setupPlanner) validateInputs(selected []setupSlot) error {
	for _, s := range selected {
		if p.selectedSlots[s.Slot.Key] {
			return fmt.Errorf(setupMsgSelectedSlotTwice, slotDisplayName(s.slotConfig))
		}
		p.selectedSlots[s.Slot.Key] = true
	}
	if p.old != nil && p.old.Pending && len(p.old.Slots) == 0 && len(p.old.Records) == 0 &&
		len(p.old.NativeReplacements) == 0 && len(p.old.PendingClassical) == 0 && len(p.old.ExternalReplacements) == 0 {
		if p.old.Serial != p.serial || p.old.Version != 1 {
			return errors.New(setupMsgInvalidPendingPins)
		}
		p.old = nil
	}

	if p.old != nil {
		if p.old.Serial != p.serial {
			return errors.New(setupMsgWrongPinsSerial)
		}
		if len(p.old.Slots) != 0 {
			var err error
			p.oldSlots, err = p.old.configs()
			if err != nil {
				return err
			}
		} else if !p.old.Pending || p.old.Version != 1 {
			return errors.New(setupMsgInvalidPendingPins)
		}
		if err := checkSetupLayout(p.oldSlots); err != nil {
			return fmt.Errorf(setupMsgInvalidPinnedLayout, err)
		}
	}
	for _, s := range selected {
		if !s.isClassicalP384() {
			continue
		}
		for _, previous := range p.oldSlots {
			if previous.Provider == "hardware" && previous.isPaired() &&
				(previous.Slot == s.Slot || previous.PairedSlot == s.Slot) {
				return fmt.Errorf(setupMsgCannotReplaceNativeHalf, s.Slot)
			}
		}
	}
	if p.pending && p.old != nil {
		for _, r := range p.old.NativeReplacements {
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
				return fmt.Errorf(setupMsgInterruptedNativePair, r.Classical, r.PQ)
			}
		}
		for _, r := range p.old.PendingClassical {
			if !slices.ContainsFunc(selected, func(s setupSlot) bool {
				return s.isClassicalP384() && s.Slot.Key == uint32(r.Slot)
			}) {
				return fmt.Errorf(setupMsgInterruptedPendingClassical, r.Slot, r.Slot)
			}
		}
		for _, r := range p.old.ExternalReplacements {
			if !slices.ContainsFunc(selected, func(s setupSlot) bool {
				return s.Slot.Key == uint32(r.Slot) && (s.isSplit() || s.isClassicalP384() && r.CertificateOnly)
			}) {
				if r.CertificateOnly {
					return fmt.Errorf(setupMsgInterruptedPendingCert, r.Slot, r.Slot)
				}
				return fmt.Errorf(setupMsgInterruptedExternalHybrid, r.Slot)
			}
		}
	}
	// Moving one half would leave the old pair pinned but incomplete. Fail
	// before mutation so restoring the original configuration remains safe.
	for _, s := range selected {
		if !s.isPaired() {
			continue
		}
		for _, previous := range p.oldSlots {
			if previous.Provider == "hardware" && previous.isPaired() &&
				previous.Slot == s.Slot && previous.PairedSlot != s.PairedSlot {
				return fmt.Errorf(setupMsgCannotMovePinnedPair, s.Slot)
			}
		}
	}
	if p.store != nil {
		if p.old == nil || p.store.Serial != p.serial {
			return errors.New(setupMsgNoMatchingEnrollment)
		}
		if err := validatePQIndex(p.store); err != nil {
			return err
		}
	}
	if p.old != nil {
		count := 0
		if p.store != nil {
			count = len(p.store.Keys)
		}
		if len(p.old.Records) != count {
			return errors.New(setupMsgDifferentPQLayout)
		}
		pins := make(map[byte][]byte, count)
		for _, r := range p.old.Records {
			if _, ok := pins[r.Slot]; ok {
				return errors.New(setupMsgDuplicatePQRecord)
			}
			pins[r.Slot] = r.Public
		}
		if p.store != nil {
			for i := range p.store.Keys {
				record := &p.store.Keys[i]
				if pinned, ok := pins[record.Slot]; !ok || !bytes.Equal(pinned, record.Pub) {
					return errors.New(setupMsgDifferentPQLayout)
				}
			}
		}
		for i, sc := range p.oldSlots {
			if !sc.isSplit() {
				continue
			}
			record, err := sc.pqRecord(p.store)
			if err != nil || !bytes.Equal(p.old.Slots[i].Public, record.Pub) {
				return fmt.Errorf(setupMsgDifferentPinnedSplit, slotDisplayName(sc))
			}
		}
	}
	return nil
}

func (p *setupPlanner) verifyExistingBindings() error {
	for i, sc := range p.oldSlots {
		if sc.isSplit() || sc.componentOnly() {
			continue
		}
		if sc.isPaired() {
			pq, classical, err := setupPairPublics(sc, p.old.Slots[i].Public)
			if err != nil {
				return fmt.Errorf(setupMsgPinnedPair, sc.Slot, err)
			}
			pqState, err := p.stateFor(sc.Slot)
			if err != nil {
				return err
			}
			classicalState, err := p.stateFor(sc.PairedSlot)
			if err != nil {
				return err
			}
			matchingPolicy := pqState.knownPolicy && classicalState.knownPolicy &&
				validPQPINPolicy(pqState.info.PINPolicy) && pqState.info.PINPolicy == classicalState.info.PINPolicy &&
				validPQTouchPolicy(pqState.info.TouchPolicy) && classicalState.info.TouchPolicy == piv.TouchPolicyNever
			if err := p.checkBinding(sc.Slot, matchingPolicy && setupPublicEqual(pqState.info.PublicKey, pq)); err != nil {
				return err
			}
			if err := p.checkBinding(sc.PairedSlot, matchingPolicy && setupPublicEqual(classicalState.info.PublicKey, classical)); err != nil {
				return err
			}
			continue
		}
		if !validSetupStandalonePin(p.old.Slots[i].Public) {
			return fmt.Errorf(setupMsgInvalidPinnedPublicKey, sc.Slot)
		}
		state, err := p.stateFor(sc.Slot)
		if err != nil {
			return err
		}
		match := false
		if state.info.PublicKey != nil {
			pub, err := unpairedPublicKey(sc, state.info.PublicKey)
			match = err == nil && bytes.Equal(pub.Marshal(), p.old.Slots[i].Public)
		}
		if err := p.checkBinding(sc.Slot, match); err != nil {
			return err
		}
	}
	if p.store != nil {
		for i := range p.store.Keys {
			record := &p.store.Keys[i]
			p.records[record.Slot] = record
			slot, ok := lookupSlotID(uint32(record.Slot))
			if !ok {
				return fmt.Errorf(setupMsgInvalidPQRecordSlot, record.Slot)
			}
			expected, err := setupRecordClassical(record)
			if err != nil {
				return err
			}
			state, err := p.stateFor(slot)
			if err != nil {
				return err
			}
			match := state.knownPolicy && validPQPINPolicy(state.info.PINPolicy) && validPQTouchPolicy(state.info.TouchPolicy) &&
				setupPublicEqual(state.info.PublicKey, expected)
			if err := p.checkBinding(slot, match); err != nil {
				return fmt.Errorf(setupMsgPQRecordBinding, err)
			}
			if !match {
				p.plan.dropPQ[record.Slot] = true
			}
		}
	}
	return nil
}

func (p *setupPlanner) preserveUnselectedSlots() error {
	// Replace configurations by logical identity, preserving unselected slots.
	for _, sc := range p.oldSlots {
		if !p.selectedSlots[sc.Slot.Key] {
			p.plan.slots = append(p.plan.slots, sc)
		}
	}
	if p.old == nil && !p.selectedSlots[piv.SlotAuthentication.Key] {
		// Match the pre-pins legacy behavior: keep an already served base
		// Authentication identity when enrolling only an additional slot.
		sc := defaultSlotConfig()[0]
		pub, err := getCryptoPublicKey(p.yk, sc.Slot)
		if err == nil {
			if _, err := unpairedPublicKey(sc, pub); err == nil {
				state, err := p.stateFor(sc.Slot)
				if err != nil {
					return err
				}
				if !setupPublicEqual(state.info.PublicKey, pub) {
					return fmt.Errorf(setupMsgUnselectedKeyChanged, sc.Slot)
				}
				p.plan.slots = append(p.plan.slots, sc)
			}
		} else if !errors.Is(err, piv.ErrNotFound) {
			return fmt.Errorf(setupMsgCheckLegacyIdentity, err)
		}
	}
	return nil
}

func (p *setupPlanner) planSelectedSlot(s setupSlot) error {
	change := setupChange{slot: s}
	record := p.records[byte(s.Slot.Key)]
	state, err := p.stateFor(s.Slot)
	if err != nil {
		return err
	}
	algorithm := setupPublicAlgorithm(state.info.PublicKey)
	if (isMLDSAAlgorithm(algorithm) || algorithm == algorithmMLKEM768) && s.PostQuantum == PostQuantumPQ {
		current := false
		for _, previous := range p.oldSlots {
			current = current || (previous.Provider == "hardware" && previous.isPaired() &&
				previous.Slot == s.Slot && previous.PairedSlot == s.PairedSlot &&
				previous.PostQuantum == PostQuantumPQ)
		}
		if !current && !pendingNativeReplacement(p.old, s.slotConfig) {
			return fmt.Errorf(setupMsgOlderOrUnpinnedPQKey, s.Slot)
		}
	}
	cert, err := p.yk.Certificate(s.Slot)
	if err != nil && !errors.Is(err, piv.ErrNotFound) {
		return fmt.Errorf(setupMsgCheckCertificate, s.Slot, err)
	}
	change.certificate = cert
	hybridCert := cert != nil && declaresPIVHybrid(cert)
	var certPublic crypto.PublicKey
	if cert != nil {
		certPublic = cert.PublicKey
	}
	if p.pending && (s.isSplit() || s.isClassicalP384()) && hybridCert && certPublic == nil {
		certPublic, err = setupCertificatePublicKey(cert)
		if err != nil {
			return fmt.Errorf(setupMsgReadHybrid, s.Slot, err)
		}
	}
	if p.pending && (s.isSplit() || s.isClassicalP384()) && certPublic != nil && !setupPublicEqual(state.info.PublicKey, certPublic) {
		change.staleCertificate, err = p.pendingCertificateAllowed(s.Slot, cert, certPublic)
		if err != nil {
			return err
		}
	}
	var owned bool
	if p.pending && hybridCert && record == nil && !change.staleCertificate {
		if card, ok := p.yk.(pqObjectReader); ok {
			obj, err := readCardPQObjectBound(card, byte(s.Slot.Key), cardSlotBinding(p.states, byte(s.Slot.Key)), true)
			if err != nil && !errors.Is(err, piv.ErrNotFound) {
				return err
			}
			owned = obj.ownsHybrid()
			clearCardPQObject(obj)
		}
	}
	change.replaceExternalHybrid = s.isSplit() && record == nil && !owned && !change.staleCertificate &&
		(hybridCert || cert == nil) && p.hasPendingExternalBinding(s.Slot)
	if hybridCert && record == nil && !change.replaceExternalHybrid && !change.staleCertificate {
		if !s.isSplit() && !owned {
			return fmt.Errorf(setupMsgUnownedHybridCertificate, s.Slot)
		}
		change.adopt, err = hybridRecordFromCertificate(cert, s.Slot)
		if err != nil {
			if !p.pending && s.isSplit() && !owned && algorithm == piv.AlgorithmEC256 &&
				errors.Is(err, errUnsupportedHybridSuite) && setupPublicEqual(state.info.PublicKey, cert.PublicKey) {
				change.replaceExternalHybrid = true
			} else {
				return fmt.Errorf(setupMsgReadHybrid, s.Slot, err)
			}
		}
		if owned {
			change.previous = change.adopt
		}
	}
	if !s.isSplit() && !s.isPaired() && !s.isClassicalP384() {
		return p.planLegacySlot(change, state, algorithm, record, cert)
	}
	sc := s.slotConfig
	sc.pinPolicy, sc.touchPolicy = 0, 0
	p.plan.slots = append(p.plan.slots, sc)
	compatibleAlgorithm := algorithm != 0 && algorithm == s.Algorithm
	if state.info.Algorithm != 0 && state.info.Algorithm != algorithm {
		compatibleAlgorithm = false
	}
	migratingSplit := record != nil && s.isPaired() && tokenSupportsNativePQ(p.yk.Version())
	if s.keepPolicy && !migratingSplit && !pendingNativeReplacement(p.old, s.slotConfig) && (s.isSplit() || s.isPaired() || s.isClassicalP384()) && !p.changedBinding[s.Slot.Key] && state.knownPolicy {
		change.slot.PINPolicy = state.info.PINPolicy
		change.slot.TouchPolicy = state.info.TouchPolicy
	}
	compatible := !change.replaceExternalHybrid && state.knownPolicy && compatibleAlgorithm &&
		state.info.PINPolicy == change.slot.PINPolicy && state.info.TouchPolicy == change.slot.TouchPolicy && !p.changedBinding[s.Slot.Key]
	roleChanged := false
	if record != nil {
		pub, err := record.publicKey()
		if err != nil {
			return err
		}
		_, signing := pub.(*pqwire.CompositePublicKey)
		roleChanged = signing != (s.Purpose == PurposeSignature)
	}
	if roleChanged || migratingSplit || (record != nil && s.isClassicalP384()) {
		compatible = false
	}
	compatibleRecord := false
	if s.isSplit() && record != nil && !p.plan.dropPQ[byte(s.Slot.Key)] {
		wanted, err := s.slotConfig.pqRecord(p.store)
		compatibleRecord = err == nil && wanted == record
	}
	if change.adopt != nil {
		pub, err := change.adopt.publicKey()
		if err != nil {
			return err
		}
		classical, err := pqPublicClassical(pub)
		if err != nil {
			return err
		}
		if !setupPublicEqual(state.info.PublicKey, classical) {
			return fmt.Errorf(setupMsgHybridBindingMismatch, s.Slot)
		}
		if compatible && s.isSplit() && pub.Type() == s.pqSuite() &&
			validPQPINPolicy(state.info.PINPolicy) && validPQTouchPolicy(state.info.TouchPolicy) {
			change.previous = nil
		} else {
			change.adopt = nil
			compatible = false
			if change.previous != nil {
				p.plan.dropPQ[byte(s.Slot.Key)] = true
				change.replace = true
				change.reason = setupMsgIncompatibleEncryptedIdentity
			} else if s.isSplit() {
				if p.pending {
					return fmt.Errorf(setupMsgInterruptedHybrid, byte(s.Slot.Key))
				}
				change.replaceExternalHybrid = true
			}
		}
	}
	pendingSeed := false
	if s.isSplit() && p.pending && record == nil && change.adopt == nil && compatible {
		pendingSeed, err = pendingOwnedPQSeed(p.yk, p.states, byte(s.Slot.Key))
		if err != nil {
			return err
		}
	}
	canKeep := compatible
	if s.isSplit() {
		canKeep = canKeep && (compatibleRecord || change.adopt != nil || pendingSeed)
		change.newPQ = !compatibleRecord && change.adopt == nil
	} else if s.isPaired() {
		canKeep = canKeep && !pendingNativeReplacement(p.old, s.slotConfig) && pinnedHardwarePair(p.oldSlots, s.slotConfig) && !p.changedBinding[s.PairedSlot.Key]
	} else if s.isClassicalP384() {
		canKeep = canKeep && record == nil && pinnedClassicalP384(p.oldSlots, s.slotConfig)
		if canKeep && cert != nil {
			canKeep = !declaresPIVHybrid(cert) && setupPublicEqual(cert.PublicKey, state.info.PublicKey)
		}
		if canKeep {
			if card, ok := p.yk.(pqObjectReader); ok {
				obj, readErr := readCardPQObjectBound(card, byte(s.Slot.Key), cardSlotBinding(p.states, byte(s.Slot.Key)), true)
				if readErr != nil && !errors.Is(readErr, piv.ErrNotFound) && !errors.Is(readErr, errForeignCardPQObject) {
					return readErr
				}
				canKeep = obj == nil || obj.hybrid < 0
				clearCardPQObject(obj)
			}
		}
		if r, ok := pendingClassicalReplacement(p.old, s.slotConfig); p.pending && ok &&
			compatible && record == nil && !change.staleCertificate &&
			r.PINPolicy == change.slot.PINPolicy && r.TouchPolicy == change.slot.TouchPolicy {
			if card, ok := p.yk.(pqObjectReader); ok {
				canKeep, err = matchesClassicalP384Enrollment(p.yk, card,
					setupState{serial: p.serial, pins: p.old, store: p.store}, &p.plan,
					s.Slot, state, cert, r.PINPolicy, r.TouchPolicy)
				if err != nil {
					return err
				}
			}
		}
	}
	if canKeep {
		change.public = state.info.PublicKey
	} else {
		change.generate = true
		change.replace = change.replace || state.occupied || p.changedBinding[s.Slot.Key] || record != nil
		if card, ok := p.yk.(pqObjectReader); ok && record != nil && s.isSplit() && !change.replaceExternalHybrid {
			// Adoption pins the public key without taking ownership of the seed.
			slot := byte(s.Slot.Key)
			obj, err := readCardPQObjectBound(card, slot, cardSlotBinding(p.states, slot), true)
			if err != nil && !errors.Is(err, piv.ErrNotFound) && !errors.Is(err, errForeignCardPQObject) {
				return err
			}
			defer clearCardPQObject(obj)
			if obj != nil && !obj.ownsHybrid() && obj.hybrid == 0 && len(obj.entries) == 1 {
				recBinding, err := cardPQBinding(record)
				if err != nil {
					return err
				}
				change.replaceExternalHybrid = bytes.Equal(recBinding, obj.binding) && (!p.pending || p.hasPendingExternalBinding(s.Slot))
			}
		}
		if change.replace && change.reason == "" {
			switch {
			case p.changedBinding[s.Slot.Key]:
				change.reason = setupMsgChangedBindingReason
			case migratingSplit:
				change.reason = setupMsgMigrateSplitReason
			case roleChanged:
				change.reason = setupMsgChangedRoleReason
			case record != nil && s.isClassicalP384():
				change.reason = setupMsgIncompatibleEncryptedIdentity
			case change.replaceExternalHybrid:
				change.reason = setupMsgReplaceExternalHybridReason
			case !state.knownPolicy:
				change.reason = setupMsgUnknownPolicyReason
			case !compatibleAlgorithm:
				change.reason = setupMsgAlgorithmMismatchReason
			case compatible && record != nil:
				change.reason = setupMsgIncompatibleEncryptedIdentity
			case compatible:
				change.reason = setupMsgCannotReuseKeyReason
			default:
				change.reason = setupMsgPolicyMismatchReason
			}
		}
		if record != nil {
			p.plan.dropPQ[byte(s.Slot.Key)] = true
		}
	}
	if s.isSplit() && change.generate {
		change.newPQ = true
	}
	p.plan.changes = append(p.plan.changes, change)
	return nil
}

func (p *setupPlanner) hasPendingExternalBinding(slot piv.Slot) bool {
	if p.pending && p.old != nil {
		for _, r := range p.old.ExternalReplacements {
			if slot.Key == uint32(r.Slot) && !r.CertificateOnly && bytes.Equal(r.Binding[:], cardSlotBinding(p.states, r.Slot)) {
				return true
			}
		}
	}
	return false
}

func (p *setupPlanner) pendingCertificateAllowed(slot piv.Slot, cert *x509.Certificate, certPublic crypto.PublicKey) (bool, error) {
	if p.old == nil {
		return false, nil
	}
	for _, r := range p.old.ExternalReplacements {
		if slot.Key != uint32(r.Slot) {
			continue
		}
		if r.CertificateOnly {
			return r.Binding == sha256.Sum256(cert.Raw), nil
		}
		binding, err := cardKeyBinding(certPublic)
		return bytes.Equal(r.Binding[:], binding), err
	}
	return false, nil
}

func (p *setupPlanner) planLegacySlot(change setupChange, state setupCardSlot, algorithm piv.Algorithm, record *pqRecord, cert *x509.Certificate) error {
	s := change.slot
	// A selected classical role must never expose a hybrid component.
	hybrid := record != nil || change.previous != nil || cert != nil && declaresPIVHybrid(cert)
	for _, old := range p.oldSlots {
		if old.Slot == s.Slot && old.isPaired() {
			hybrid = true
		}
	}
	if card, ok := p.yk.(pqObjectReader); ok && !hybrid && state.occupied && algorithm == piv.AlgorithmEC256 {
		obj, err := readCardPQObjectBound(card, byte(s.Slot.Key), cardSlotBinding(p.states, byte(s.Slot.Key)), true)
		if errors.Is(err, errForeignCardPQObject) {
			hybrid = true
		} else if err != nil && !errors.Is(err, piv.ErrNotFound) {
			return err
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
		delete(p.plan.dropPQ, byte(s.Slot.Key))
		// Preserve any existing pin rather than reclassifying or
		// removing it when this selection cannot be provisioned.
		for _, old := range p.oldSlots {
			if old.Slot == s.Slot {
				p.plan.slots = append(p.plan.slots, old)
			}
		}
	} else {
		sc := s.slotConfig
		sc.pinPolicy, sc.touchPolicy = 0, 0
		p.plan.slots = append(p.plan.slots, sc)
	}
	p.plan.changes = append(p.plan.changes, change)
	return nil
}

// A change to either half requires fresh keys for both halves.
func (p *setupPlanner) propagatePairedRegeneration() {
	for i := range p.plan.changes {
		change := &p.plan.changes[i]
		if !change.slot.isPaired() || !change.generate {
			continue
		}
		for j := range p.plan.changes {
			peer := &p.plan.changes[j]
			if peer.slot.Slot != change.slot.PairedSlot || peer.slot.PairedSlot != change.slot.Slot || peer.generate {
				continue
			}
			peer.generate = true
			peer.public = nil
			slot := byte(peer.slot.Slot.Key)
			if p.states[peer.slot.Slot.Key].occupied || p.changedBinding[peer.slot.Slot.Key] || p.records[slot] != nil {
				peer.replace = true
				peer.reason = setupMsgPairedReplacementReason
			}
			if p.records[slot] != nil {
				p.plan.dropPQ[slot] = true
			}
		}
	}
}

func (p *setupPlanner) checkGeneratedSlots() error {
	for i := range p.plan.changes {
		change := &p.plan.changes[i]
		if !change.generate {
			if !change.staleCertificate {
				change.certificate = nil
			}
			continue
		}
		slot := change.slot.Slot
		record := p.records[byte(slot.Key)]
		state := p.states[slot.Key]
		if card, ok := p.yk.(pqObjectReader); ok && !change.slot.isSplit() {
			// Never strand a hybrid owned by another tool.
			obj, err := readCardPQObjectBound(card, byte(slot.Key), cardSlotBinding(p.states, byte(slot.Key)), true)
			if err != nil && !errors.Is(err, piv.ErrNotFound) {
				return err
			}
			if obj != nil {
				foreign := false
				if state.occupied && state.info.PublicKey != nil {
					for i := range obj.entries {
						if i != obj.hybrid && i != obj.owner {
							foreign = true
							break
						}
					}
				}
				hasHybrid := obj.hybrid >= 0 && record == nil &&
					!(p.pending && obj.ownsHybrid() && (change.previous != nil || pendingNativeReplacement(p.old, change.slot.slotConfig))) &&
					state.occupied && state.info.PublicKey != nil
				clearCardPQObject(obj)
				if foreign {
					return fmt.Errorf(setupMsgC2SPForeignEntries, slot)
				}
				if hasHybrid {
					return fmt.Errorf(setupMsgC2SPHybridData, slot)
				}
			}
		}
		if change.certificate != nil {
			change.replace = true
		}
	}
	return nil
}
