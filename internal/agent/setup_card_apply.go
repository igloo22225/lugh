package agent

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
)

type hybridCertificateCard interface {
	Certificate(piv.Slot) (*x509.Certificate, error)
	SetCertificate([]byte, piv.Slot, *x509.Certificate) error
}

type certificateDeleter interface {
	DeleteCertificate([]byte, piv.Slot) error
}

func cardSlotBinding(states map[uint32]setupCardSlot, slot byte) []byte {
	state := states[uint32(slot)]
	if !state.occupied || state.info.PublicKey == nil {
		return nil
	}
	binding, _ := cardKeyBinding(state.info.PublicKey)
	return binding
}

// An approved external hybrid replacement makes its old slot binding stale.
// Only allow the standard hybrid entry itself, not a shared object or an
// entry type we do not understand.
func setupNewPQBinding(card pqObjectReader, states map[uint32]setupCardSlot, change *setupChange) ([]byte, error) {
	slot := byte(change.slot.Slot.Key)
	binding := cardSlotBinding(states, slot)
	if !change.replaceExternalHybrid {
		return binding, nil
	}
	obj, err := readCardPQObjectBound(card, slot, binding, true)
	if errors.Is(err, piv.ErrNotFound) {
		return binding, nil
	}
	if err != nil {
		return nil, err
	}
	defer clearCardPQObject(obj)
	if obj != nil && obj.hybrid == 0 && len(obj.entries) == 1 {
		entry := obj.entries[0]
		if entry.entryType == cardPQEntryPlain || (entry.entryType == cardPQEntrySealed && len(entry.value) >= pqNonceSize+pqTagSize) {
			return nil, nil
		}
	}
	return binding, nil
}

func cardSlotSealed(states map[uint32]setupCardSlot, slot byte) bool {
	return states[uint32(slot)].info.PINPolicy != piv.PINPolicyNever
}

// A pinned record whose binding is no longer current cannot authorize a
// replacement or deletion of the slot's current data.
func setupPreviousPQRecord(card pqObjectReader, states map[uint32]setupCardSlot, record *pqRecord) (*pqRecord, error) {
	if record == nil {
		return record, nil
	}
	return setupPreviousPQRecordBound(card, cardSlotBinding(states, record.Slot), record)
}

func setupPreviousPQRecordBound(card pqObjectReader, currentBinding []byte, record *pqRecord) (*pqRecord, error) {
	binding, err := cardPQBinding(record)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(binding, currentBinding) {
		return nil, nil
	}
	obj, err := readCardPQObjectBound(card, record.Slot, currentBinding, true)
	if errors.Is(err, piv.ErrNotFound) {
		return record, nil
	}
	if err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, nil
	}
	clearCardPQObject(obj)
	return record, nil
}

func planNeedsExistingIrisKey(card pqObjectReader, s setupState, plan setupReconciliation, previous map[byte]*pqRecord) bool {
	for slot := range plan.recoverPQ {
		if previousSlotSealed(plan, slot) {
			return true
		}
	}
	for _, change := range plan.changes {
		if change.adopt != nil && cardSlotSealed(plan.cardSlots, change.adopt.Slot) {
			return true
		}
	}
	for slot := range plan.dropPQ {
		record, ok := previous[slot]
		if !ok {
			var err error
			record, err = setupPreviousPQRecord(card, plan.cardSlots, setupDropPQRecord(s, plan, slot))
			if err != nil {
				return true
			}
		}
		if record == nil {
			continue
		}
		if previousSlotSealed(plan, slot) {
			return true
		}
	}
	return false
}

func planNeedsNewIrisKey(plan setupReconciliation) bool {
	for _, change := range plan.changes {
		if !change.newPQ || change.slot.PINPolicy == piv.PINPolicyNever {
			continue
		}
		slot := byte(change.slot.Slot.Key)
		if _, recovering := plan.recoverPQ[slot]; !recovering || plan.dropPQ[slot] {
			return true
		}
	}
	return false
}

func setupExternalReplacementChange(plan setupReconciliation, slot byte) *setupChange {
	for i := range plan.changes {
		c := &plan.changes[i]
		if byte(c.slot.Slot.Key) == slot && c.replaceExternalHybrid {
			return c
		}
	}
	return nil
}

// preflightSetupPQRecords checks generation policy and destination objects before PIV key changes.
func preflightSetupPQRecords(yk runtimeToken, index *pqIndex, plan setupReconciliation, changed bool) error {
	if i := slices.IndexFunc(plan.changes, func(c setupChange) bool {
		return c.generate && c.slot.PINPolicy == piv.PINPolicyNever
	}); i >= 0 {
		v := yk.Version()
		if card, ok := yk.(attestationToken); ok &&
			(v.Major > 5 || v.Major == 5 && (v.Minor > 7 || v.Minor == 7 && v.Patch >= 1)) && isKnownFIPSModel(card) {
			return fmt.Errorf(setupMsgFIPSNeverPIN, slotDisplayName(plan.changes[i].slot.slotConfig))
		}
	}
	if index == nil && !changed {
		return nil
	}
	card, ok := yk.(pqObjectCard)
	if !ok {
		return errors.New(setupMsgPQObjectSupportRequired)
	}
	if index != nil {
		for i := range index.Keys {
			record := &index.Keys[i]
			if plan.dropPQ[record.Slot] {
				if ext := setupExternalReplacementChange(plan, record.Slot); ext != nil {
					binding, err := setupNewPQBinding(card, plan.cardSlots, ext)
					if err == nil {
						err = preflightHybridPQRecord(card, record.Slot, nil, binding)
					}
					if err != nil {
						return fmt.Errorf(setupMsgCheckSlotReplacement, record.Slot, err)
					}
					continue
				}
				currentBinding := cardSlotBinding(plan.cardSlots, record.Slot)
				previous, err := setupPreviousPQRecordBound(card, currentBinding, record)
				if err != nil {
					return err
				}
				if err := preflightHybridPQRecord(card, record.Slot, previous, currentBinding); err != nil {
					return fmt.Errorf(setupMsgCheckSlotReplacement, record.Slot, err)
				}
				continue
			}
			// Adoption does not claim ownership. Check the binding and
			// entry type without requiring the agent's ownership marker.
			binding, err := cardPQBinding(record)
			if err != nil {
				return err
			}
			obj, err := readCardPQObjectBound(card, record.Slot, cardSlotBinding(plan.cardSlots, record.Slot), true)
			if err != nil {
				return err
			}
			if obj == nil {
				return fmt.Errorf(setupMsgNoCurrentHybridEntry, record.Slot)
			}
			expectedEntryType := cardPQEntrySealed
			if !cardSlotSealed(plan.cardSlots, record.Slot) {
				expectedEntryType = cardPQEntryPlain
			}
			matches := obj.hybrid >= 0 && obj.entries[obj.hybrid].entryType == expectedEntryType && bytes.Equal(obj.binding, binding)
			clearCardPQObject(obj)
			if !matches {
				return fmt.Errorf(setupMsgNoMatchingHybridEntry, record.Slot)
			}
		}
	}
	for _, change := range plan.changes {
		slot := byte(change.slot.Slot.Key)
		if _, recover := plan.recoverPQ[slot]; recover {
			continue
		}
		if change.previous != nil {
			if err := preflightHybridPQRecord(card, slot, change.previous, cardSlotBinding(plan.cardSlots, slot)); err != nil {
				return fmt.Errorf(setupMsgCheckSlotReplacement, slot, err)
			}
		} else if change.newPQ && setupPQRecord(index, slot) == nil {
			if plan.cardSlots[uint32(slot)].unverifiedEmpty {
				data, err := card.ReadObject(cardPQDataTag(slot))
				clear(data)
				if err == nil {
					return fmt.Errorf(setupMsgExistingPIVObject, slot)
				}
				if !errors.Is(err, piv.ErrNotFound) {
					return fmt.Errorf(setupMsgReadPQData, slot, err)
				}
				continue
			}
			binding, err := setupNewPQBinding(card, plan.cardSlots, &change)
			if err != nil {
				return err
			}
			if err := preflightHybridPQRecord(card, slot, nil, binding); err != nil {
				return err
			}
		}
	}
	return nil
}

func setupPQRecord(index *pqIndex, slot byte) *pqRecord {
	if index != nil {
		for i := range index.Keys {
			if index.Keys[i].Slot == slot {
				return &index.Keys[i]
			}
		}
	}
	return nil
}

func setupDropPQRecord(s setupState, plan setupReconciliation, slot byte) *pqRecord {
	if record := setupPQRecord(s.store, slot); record != nil {
		return record
	}
	for _, change := range plan.changes {
		if change.previous != nil && change.previous.Slot == slot {
			return change.previous
		}
	}
	return nil
}

// Pending seeds may temporarily have newPQ set until recovery authenticates
// them. Every other new PQ key must have a freshly generated classical half.
func checkSetupNonWrapping(plan setupReconciliation, allowRecovery bool) error {
	for i, change := range plan.changes {
		if change.newPQ && !change.generate {
			index, recovering := plan.recoverPQ[byte(change.slot.Slot.Key)]
			if !allowRecovery || !recovering || index != i {
				return errors.New(setupMsgRefuseNewSeedOnExistingKey)
			}
		}
		if change.slot.isPaired() {
			found := false
			for _, peer := range plan.changes {
				if peer.slot.Slot == change.slot.PairedSlot && peer.slot.PairedSlot == change.slot.Slot {
					found = true
					if change.generate != peer.generate {
						return errors.New(setupMsgRefuseNewPQOnExistingClassical)
					}
					break
				}
			}
			if !found {
				return errors.New(setupMsgRefuseIncompletePQPair)
			}
		}
	}
	return nil
}

// Publish public pins only after new PIV keys and PQ seed objects have
// been checked. The pending marker prevents use of a partially applied plan.
// authorize and generate are callbacks so prompts wait past preflight and tests can stub them.
func applySetupReconciliation(yk runtimeToken, s setupState, plan setupReconciliation, authorize func() ([]byte, error), generate func(setupSlot) (crypto.PublicKey, error)) (*pqIndex, error) {
	card, ok := yk.(pqObjectCard)
	if !ok {
		return nil, errors.New(setupMsgEnrollmentObjectSupportRequired)
	}
	certCard, deleter, err := preflightApplySetup(yk, s, plan)
	if err != nil {
		return nil, err
	}
	previous, err := resolveDroppedPQRecords(card, s, &plan)
	if err != nil {
		return nil, err
	}
	needsExistingIrisKey := planNeedsExistingIrisKey(card, s, plan, previous)
	needsIrisKey := needsExistingIrisKey || planNeedsNewIrisKey(plan)
	var managementKey, key []byte
	if len(plan.slots) != 0 {
		managementKey, err = authorize()
		if err != nil {
			return nil, err
		}
	}
	index := s.store
	if needsExistingIrisKey {
		key, err = readCardPQKey(card)
		if err != nil {
			return nil, err
		}
		defer clear(key)
	}
	if len(plan.recoverPQ) != 0 {
		index, err = recoverPendingSetupRecords(yk, card, s, &plan, key, previous)
		if err != nil {
			return nil, err
		}
	}
	if err := checkSetupNonWrapping(plan, false); err != nil {
		return nil, err
	}
	// A failed authentication must not publish a pending marker and
	// leave unrelated identities unavailable.
	index, err = authenticateSetupPQRecords(card, s, plan, key, index, previous)
	if err != nil {
		return nil, err
	}
	if plan.recoveringManifest {
		if index != nil {
			if err := validateSplitEnrollment(index, s.serial, plan.slots, splitKeyInfo(yk, s.serial)); err != nil {
				return nil, err
			}
		}
		pins, err := makeEnrollmentPins(yk, s.serial, plan.slots, index)
		if err != nil {
			return nil, err
		}
		if err := createRecoveredEnrollmentPins(card, managementKey, pins); err != nil {
			return nil, fmt.Errorf(setupMsgPublishEnrollment, err)
		}
		return index, nil
	}
	device, isDevice := yk.(*setupDevice)
	if isDevice && device.objects != nil {
		// Pending on-card seed recovery can refine the approved plan. Persist
		// that refinement (including any renewed replacement approval) before
		// generation, so another process does not reinterpret it from YAML.
		if err := device.objects.checkpointPlan(s, plan); err != nil {
			return nil, err
		}
	}
	var newSlots []slotConfig
	newChanges := make(map[byte]*setupChange)
	for i := range plan.changes {
		change := &plan.changes[i]
		if change.newPQ {
			newSlots = append(newSlots, change.slot.slotConfig)
			newChanges[byte(change.slot.Slot.Key)] = change
		}
	}
	storeChanged := len(newSlots) != 0 || len(plan.dropPQ) != 0
	pending, err := pendingEnrollmentForSetup(s, plan)
	if err != nil {
		return nil, err
	}
	if pending != nil {
		if err := writeEnrollmentPins(card, managementKey, pending, s.pins != nil); err != nil {
			return nil, fmt.Errorf(setupMsgReserveEnrollment, err)
		}
	}
	if storeChanged && key == nil && needsIrisKey {
		key, err = ensureCardPQKey(card, managementKey)
		if err != nil {
			return nil, err
		}
		defer clear(key)
	}
	// The affected-firmware transaction seals and saves seeds before generation.
	var inputs []pqInput
	if isDevice && device.objects != nil {
		inputs, err = device.objects.seeds(newSlots, plan, key)
	} else {
		inputs, err = makeSetupPQSeeds(newSlots)
	}
	if err != nil {
		return nil, err
	}
	defer clearSetupPQInputs(inputs)
	classical, err := generateSetupKeys(yk, device, deleter, plan, authorize, generate)
	if err != nil {
		return nil, err
	}
	if storeChanged {
		if err := deriveSetupPQInputs(inputs, newSlots, classical); err != nil {
			return nil, err
		}
		index, err = buildSetupPQIndex(s, plan, index, inputs)
		if err != nil {
			return nil, err
		}
	}
	if index != nil {
		if err := validateSplitEnrollment(index, s.serial, plan.slots, splitKeyInfo(yk, s.serial)); err != nil {
			return nil, err
		}
	}
	if err := writeSetupPQRecords(card, certCard, managementKey, key, plan, index, inputs, previous, newChanges, storeChanged); err != nil {
		return nil, err
	}
	for _, change := range plan.changes {
		if change.generate && change.slot.isClassicalP384() {
			if err := writeClassicalCertificate(certCard, managementKey, change.slot.Slot, classical[change.slot.Slot], change.replacementCertificate()); err != nil {
				return nil, err
			}
		}
	}
	pins, err := makeEnrollmentPins(yk, s.serial, plan.slots, index)
	if err != nil {
		return nil, err
	}
	if len(plan.slots) != 0 {
		if err := writeEnrollmentPins(card, managementKey, pins, s.pins != nil || pending != nil); err != nil {
			return nil, fmt.Errorf(setupMsgPublishEnrollment, err)
		}
	}
	return index, nil
}

func preflightApplySetup(yk runtimeToken, s setupState, plan setupReconciliation) (hybridCertificateCard, certificateDeleter, error) {
	if plan.recoveringManifest {
		if err := checkManifestRecoveryPlan(plan); err != nil {
			return nil, nil, err
		}
		card, ok := yk.(pqObjectReader)
		if !ok {
			return nil, nil, errCardPQObjectReadRequired
		}
		index := &pqIndex{Serial: s.serial}
		for _, change := range plan.changes {
			if change.adopt != nil {
				index.Keys = append(index.Keys, *change.adopt)
			}
		}
		pins, err := makeEnrollmentPins(yk, s.serial, plan.slots, index)
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, preflightRecoveredEnrollmentPins(card, pins)
	}
	if s.pins != nil && s.pins.Pending && !plan.pendingChecked {
		return nil, nil, errors.New(setupMsgPendingNotChecked)
	}
	if len(plan.slots) == 0 && len(plan.dropPQ) != 0 {
		return nil, nil, errors.New(setupMsgNoPublishableEnrollment)
	}
	if err := checkSetupNonWrapping(plan, s.pins != nil && s.pins.Pending && plan.pendingChecked); err != nil {
		return nil, nil, err
	}
	certCard, canWriteCert := yk.(hybridCertificateCard)
	deleter, canDeleteCert := yk.(certificateDeleter)
	for _, change := range plan.changes {
		if change.newPQ && !canWriteCert {
			return nil, nil, errors.New(setupMsgWritableCertificateRequired)
		}
		if change.generate && change.slot.isClassicalP384() && !canWriteCert {
			return nil, nil, errors.New(setupMsgClassicalCertificateRequired)
		}
		if change.certificate != nil {
			slot := change.slot.Slot
			current, err := yk.Certificate(slot)
			if err != nil || current == nil || !bytes.Equal(current.Raw, change.certificate.Raw) {
				return nil, nil, fmt.Errorf(setupMsgCertificateChanged, slot)
			}
			if change.generate && change.replacementCertificate() == nil && !canDeleteCert {
				return nil, nil, errors.New(setupMsgCertificateRemovalSupportRequired)
			}
		}
	}
	if len(plan.slots) != 0 {
		if err := preflightEnrollmentPins(yk, s.serial, plan.slots, s.pins); err != nil {
			return nil, nil, err
		}
	}
	return certCard, deleter, nil
}

func resolveDroppedPQRecords(card pqObjectReader, s setupState, plan *setupReconciliation) (map[byte]*pqRecord, error) {
	previous := make(map[byte]*pqRecord, len(plan.dropPQ))
	for slot := range plan.dropPQ {
		if setupExternalReplacementChange(*plan, slot) != nil {
			previous[slot] = nil
			continue
		}
		record := setupDropPQRecord(s, *plan, slot)
		if _, recovering := plan.recoverPQ[slot]; record == nil && !recovering {
			previous[slot] = nil
			continue
		}
		binding := cardSlotBinding(plan.cardSlots, slot)
		for _, change := range plan.changes {
			if byte(change.slot.Slot.Key) != slot {
				continue
			}
			_, oldBinding, stale, err := staleClassicalHybridBinding(change)
			if err != nil {
				return nil, err
			}
			if stale {
				binding = oldBinding
				// The saved plan omits this cache. Rebuild it once from the
				// original object view when resuming a staged setup.
				if _, ok := plan.prevSealed[slot]; !ok {
					obj, err := readCardPQObjectBound(card, slot, binding, true)
					if err != nil {
						return nil, err
					}
					if !obj.ownsHybrid() {
						clearCardPQObject(obj)
						return nil, fmt.Errorf(setupMsgPendingSeedNotCurrent, slot)
					}
					err = recordPreviousSlotSealing(plan, slot, obj.entries[obj.hybrid].entryType)
					clearCardPQObject(obj)
					if err != nil {
						return nil, err
					}
				}
			}
			break
		}
		if record != nil {
			var err error
			record, err = setupPreviousPQRecordBound(card, binding, record)
			if err != nil {
				return nil, err
			}
		}
		previous[slot] = record
	}
	return previous, nil
}

func authenticateSetupPQRecords(card pqObjectReader, s setupState, plan setupReconciliation, key []byte, index *pqIndex, previous map[byte]*pqRecord) (*pqIndex, error) {
	for _, change := range plan.changes {
		if change.adopt == nil {
			continue
		}
		seed, err := openCardPQRecord(card, key, change.adopt, cardSlotSealed(plan.cardSlots, change.adopt.Slot))
		clear(seed)
		if err != nil {
			return nil, fmt.Errorf(setupMsgAuthenticateHybrid, change.slot.Slot, err)
		}
		if index == s.store {
			index = &pqIndex{Serial: s.serial}
			if s.store != nil {
				index.Keys = append(index.Keys, s.store.Keys...)
			}
		}
		index.Keys = append(index.Keys, *change.adopt)
	}
	for slot, record := range previous {
		if record == nil {
			continue
		}
		seed, err := openCardPQRecord(card, key, record, previousSlotSealed(plan, slot))
		clear(seed)
		if err != nil {
			return nil, err
		}
	}
	return index, nil
}

// pendingEnrollmentForSetup returns only a marker that still needs to be
// written. A restart can keep using the same on-card pending marker.
func pendingEnrollmentForSetup(s setupState, plan setupReconciliation) (*enrollmentPins, error) {
	if len(plan.slots) == 0 || (len(plan.dropPQ) == 0 && !slices.ContainsFunc(plan.changes, func(c setupChange) bool { return c.generate || c.newPQ })) {
		return nil, nil
	}
	marker, err := buildPendingEnrollmentMarker(s, plan)
	if err != nil || cardManifestSamePins(s.pins, marker) {
		return nil, err
	}
	return marker, nil
}

func buildPendingEnrollmentMarker(s setupState, plan setupReconciliation) (*enrollmentPins, error) {
	marker := &enrollmentPins{Version: 1, Serial: s.serial, Pending: true}
	if s.pins != nil {
		marker.ExternalReplacements = append(marker.ExternalReplacements, s.pins.ExternalReplacements...)
		marker.PendingClassical = append(marker.PendingClassical, s.pins.PendingClassical...)
	}
	for _, change := range plan.changes {
		sc := change.slot
		if change.generate && sc.isPaired() && !sc.componentOnly() {
			marker.NativeReplacements = append(marker.NativeReplacements, nativeReplacement{
				PQ: byte(sc.Slot.Key), Classical: byte(sc.PairedSlot.Key), Name: sc.Name, Purpose: sc.Purpose,
				KEMCurve: sc.KEMCurve, SignatureAlgorithm: sc.SignatureAlgorithm, SkipTouch: sc.SkipTouch,
				PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy,
			})
		}
		if change.generate && sc.isClassicalP384() {
			// Non-staged setups need a durable reservation even before a
			// standalone key has a certificate to identify it on retry.
			replacement := classicalReplacement{
				Slot: byte(sc.Slot.Key), Name: sc.Name, SkipTouch: sc.SkipTouch,
				PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy,
			}
			if i := slices.IndexFunc(marker.PendingClassical, func(r classicalReplacement) bool { return r.Slot == replacement.Slot }); i >= 0 {
				marker.PendingClassical[i] = replacement
			} else {
				marker.PendingClassical = append(marker.PendingClassical, replacement)
			}
		}
		if change.generate && (change.replaceExternalHybrid || change.replacementCertificate() != nil) {
			slot := byte(sc.Slot.Key)
			if !slices.ContainsFunc(marker.ExternalReplacements, func(r externalHybridReplacement) bool { return r.Slot == slot }) {
				replacement := externalHybridReplacement{Slot: slot, CertificateOnly: !change.replaceExternalHybrid}
				if replacement.CertificateOnly {
					replacement.Binding = sha256.Sum256(change.replacementCertificate().Raw)
				} else {
					copy(replacement.Binding[:], cardSlotBinding(plan.cardSlots, slot))
				}
				marker.ExternalReplacements = append(marker.ExternalReplacements, replacement)
			}
		}
	}
	if s.pins != nil {
		if len(s.pins.Slots) != 0 {
			oldSlots, err := s.pins.configs()
			if err != nil {
				return nil, err
			}
			for i, sc := range oldSlots {
				replaced := false
				for _, change := range plan.changes {
					if change.generate && (sc.Slot == change.slot.Slot ||
						sc.isPaired() && sc.PairedSlot == change.slot.Slot) {
						replaced = true
						break
					}
				}
				if !replaced {
					marker.Slots = append(marker.Slots, s.pins.Slots[i])
				}
			}
		}
		for _, r := range s.pins.Records {
			if !plan.dropPQ[r.Slot] {
				marker.Records = append(marker.Records, r)
			}
		}
	} else if len(marker.ExternalReplacements) != 0 || len(marker.PendingClassical) != 0 {
		// Pin the base identity kept from before enrollment, since retry now
		// has a manifest and will not discover the pre-enrollment base again.
		for _, sc := range plan.slots {
			if sc.Slot != piv.SlotAuthentication || sc.isSplit() || sc.isPaired() {
				continue
			}
			if slices.ContainsFunc(plan.changes, func(change setupChange) bool {
				return change.slot.Slot == sc.Slot && change.generate
			}) {
				continue
			}
			pub, err := unpairedPublicKey(sc, plan.cardSlots[sc.Slot.Key].info.PublicKey)
			if err != nil {
				return nil, err
			}
			marker.Slots = append(marker.Slots, pinSlot(sc, pub.Marshal()))
		}
	}
	return marker, nil
}

// authorize and generate stay callbacks for conditional prompts and test stubs.
func generateSetupKeys(yk runtimeToken, device *setupDevice, deleter certificateDeleter, plan setupReconciliation, authorize func() ([]byte, error), generate func(setupSlot) (crypto.PublicKey, error)) (map[piv.Slot]crypto.PublicKey, error) {
	classical := make(map[piv.Slot]crypto.PublicKey)
	for _, change := range plan.changes {
		pub := change.public
		if change.generate {
			if change.certificate != nil && change.replacementCertificate() == nil {
				slot := change.slot.Slot
				mgmt, err := authorize()
				if err != nil {
					return nil, err
				}
				if err := deleter.DeleteCertificate(mgmt, slot); err != nil {
					return nil, fmt.Errorf(setupMsgRemoveCertificate, slot, err)
				}
				if _, err := yk.Certificate(slot); !errors.Is(err, piv.ErrNotFound) {
					if err != nil {
						return nil, fmt.Errorf(setupMsgReadAfterCertificateRemoval, slot, err)
					}
					return nil, fmt.Errorf(setupMsgVerifyCertificateRemoval, slot)
				}
			}
			if device != nil && device.objects != nil {
				mgmt, err := authorize()
				if err != nil {
					return nil, err
				}
				pub, err = device.objects.generate(device.YubiKey, change.slot, mgmt)
				if err != nil {
					return nil, fmt.Errorf(setupMsgGenerateReplacementKey, change.slot.Slot, err)
				}
			} else {
				var err error
				pub, err = generate(change.slot)
				if err != nil {
					return nil, err
				}
			}
		}
		if change.newPQ || (change.generate && change.slot.isClassicalP384()) {
			classical[change.slot.Slot] = pub
		}
	}
	return classical, nil
}

func buildSetupPQIndex(s setupState, plan setupReconciliation, existing *pqIndex, inputs []pqInput) (*pqIndex, error) {
	index := &pqIndex{Serial: s.serial}
	if existing != nil {
		for _, record := range existing.Keys {
			if !plan.dropPQ[record.Slot] {
				index.Keys = append(index.Keys, record)
			}
		}
	}
	for _, input := range inputs {
		record := pqRecord{Slot: input.Slot, Pub: input.Pub}
		if _, err := hybridCertificate(&record); err != nil {
			return nil, err
		}
		index.Keys = append(index.Keys, record)
	}
	if len(index.Keys) == 0 {
		return nil, nil
	}
	return index, nil
}

func writeSetupPQRecords(card pqObjectCard, certCard hybridCertificateCard, managementKey, key []byte, plan setupReconciliation, index *pqIndex, inputs []pqInput, previous map[byte]*pqRecord, newChanges map[byte]*setupChange, storeChanged bool) error {
	for slot, i := range plan.recoverPQ {
		if record := setupPQRecord(index, slot); record != nil {
			if err := writeHybridCertificate(certCard, managementKey, record, plan.changes[i].replacementCertificate()); err != nil {
				return err
			}
		}
	}
	if !storeChanged {
		return nil
	}
	for _, input := range inputs {
		change := newChanges[input.Slot]
		record := setupPQRecord(index, input.Slot)
		binding, err := setupNewPQBinding(card, plan.cardSlots, change)
		if err != nil {
			return err
		}
		if err := writeCardPQRecord(card, managementKey, key, record, input.Seed, previous[input.Slot],
			change.slot.PINPolicy != piv.PINPolicyNever, cardSlotSealed(plan.cardSlots, input.Slot), binding); err != nil {
			return err
		}
		if err := writeHybridCertificate(certCard, managementKey, record, change.replacementCertificate()); err != nil {
			return err
		}
	}
	for slot := range plan.dropPQ {
		if setupPQRecord(index, slot) == nil && previous[slot] != nil {
			if err := discardCardPQRecord(card, managementKey, key, previous[slot], previousSlotSealed(plan, slot)); err != nil {
				return err
			}
		}
	}
	return nil
}
