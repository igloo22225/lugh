package agent

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
)


// Ignore stale data before parsing its entries, except for tracked records and
// missing manifests on staging firmware. Interrupted staging can leave an
// owned seed without its original binding.
func readPendingSetupPQObject(yk runtimeToken, card pqObjectReader, s setupState, plan *setupReconciliation, slot byte) (*cardPQObject, error) {
	if setupPQRecord(s.store, slot) != nil || (s.pins == nil && needsSetupObjectStaging(yk.Version())) {
		return readCardPQObject(card, slot)
	}
	data, err := card.ReadObject(cardPQDataTag(slot))
	if err != nil {
		clear(data)
		return nil, fmt.Errorf(setupMsgReadPQData, slot, err)
	}
	if !bytes.HasPrefix(data, []byte(cardPQDataMagic)) {
		clear(data)
		return nil, errForeignCardPQObject
	}
	pivSlot, _ := lookupSlotID(uint32(slot))
	binding, hasKey, err := currentSlotBinding(yk, pivSlot)
	if err != nil {
		clear(data)
		return nil, err
	}
	if !hasKey {
		state, known := plan.cardSlots[uint32(slot)]
		if !known && supportsSlotAttestation(yk.Version()) {
			if _, ok := yk.(attestationSource); ok {
				state, err = inspectSetupSlot(yk, s.serial, pivSlot)
				if err != nil {
					clear(data)
					return nil, err
				}
			}
		}
		if state.occupied && state.info.PublicKey != nil {
			binding, err = cardKeyBinding(state.info.PublicKey)
			if err != nil {
				clear(data)
				return nil, err
			}
			hasKey = true
		}
	}
	if !hasKey || (len(data) >= len(cardPQDataMagic)+sha256.Size &&
		!bytes.Equal(data[len(cardPQDataMagic):len(cardPQDataMagic)+sha256.Size], binding)) {
		clear(data)
		return nil, nil
	}
	obj, err := parseCardPQObject(slot, data)
	if err != nil {
		clear(data)
		return nil, fmt.Errorf(setupMsgParsePQData, slot, err)
	}
	return obj, nil
}


func preparePendingSetupRecovery(yk runtimeToken, s setupState, plan *setupReconciliation) error {
	if s.pins != nil && !s.pins.Pending {
		return nil
	}
	card, ok := yk.(pqObjectReader)
	if !ok {
		return errCardPQObjectReadRequired
	}
	if s.pins == nil {
		return prepareLostManifestRecovery(yk, card, s, plan)
	}
	return preparePendingReplacementRecovery(yk, card, s, plan)
}

// With no manifest, all owned seeds must belong to completed identities in
// the requested layout before the manifest can be reconstructed.
func prepareLostManifestRecovery(yk runtimeToken, card pqObjectReader, s setupState, plan *setupReconciliation) error {
	for _, slot := range pivIdentitySlots() {
		obj, err := readPendingSetupPQObject(yk, card, s, plan, byte(slot.Key))
		if errors.Is(err, piv.ErrNotFound) || errors.Is(err, errForeignCardPQObject) {
			continue
		}
		if err != nil {
			return err
		}
		owned := obj.ownsHybrid()
		clearCardPQObject(obj)
		if !owned {
			continue
		}
		if !slices.ContainsFunc(plan.changes, func(c setupChange) bool {
			return c.adopt != nil && c.adopt.Slot == byte(slot.Key)
		}) {
			return fmt.Errorf(setupMsgUntrackedPQSeedsSlot, slot.Key, setupMsgUntrackedPQSeeds)
		}
		plan.recoveringManifest = true
	}
	if plan.recoveringManifest {
		return checkManifestRecoveryPlan(*plan)
	}
	return nil
}

func preparePendingReplacementRecovery(yk runtimeToken, card pqObjectReader, s setupState, plan *setupReconciliation) error {
	for slot := range plan.dropPQ {
		if setupPQRecord(s.store, slot) != nil {
			return fmt.Errorf(setupMsgInterruptedPQReplacement, slot)
		}
	}
	oldSlots, err := s.pins.configs()
	if err != nil && len(s.pins.Slots) != 0 {
		return err
	}
	for _, change := range plan.changes {
		if !change.replace {
			continue
		}
		for _, old := range oldSlots {
			if old.Slot.Key == change.slot.Slot.Key {
				return fmt.Errorf(setupMsgInterruptedIdentityReplacement, slotDisplayName(old))
			}
		}
	}
	selected := make(map[byte]int)
	for i, change := range plan.changes {
		slot := byte(change.slot.Slot.Key)
		selected[slot] = i
	}
	plan.recoverPQ = make(map[byte]int)
	for _, pivSlot := range pivIdentitySlots() {
		slot := byte(pivSlot.Key)
		obj, err := readPendingSetupPQObject(yk, card, s, plan, slot)
		if errors.Is(err, piv.ErrNotFound) || errors.Is(err, errForeignCardPQObject) {
			continue
		}
		if err != nil {
			return err
		}
		if obj == nil {
			continue
		}
		owned, hasHybrid := obj.ownsHybrid(), obj.hybrid >= 0
		clearCardPQObject(obj)
		if !owned {
			if i, ok := selected[slot]; ok && hasHybrid && !plan.changes[i].slot.isSplit() {
				return fmt.Errorf(setupMsgUnownedC2SPHybridData, slot)
			}
			continue
		}
		if setupPQRecord(s.store, slot) != nil {
			continue
		}
		i, ok := selected[slot]
		if !ok {
			return fmt.Errorf(setupMsgUnselectedPendingSeed, slot)
		}
		change := &plan.changes[i]
		if change.skip {
			return fmt.Errorf(setupMsgInterruptedHybrid, slot)
		}
		if change.previous != nil {
			continue
		}
		if change.generate || !change.slot.isSplit() {
			// The old certificate may have been removed just before
			// key generation. Authenticate the still-current seed.
			change.generate = true
			change.replace = true
			change.reason = setupMsgInterruptedHybridReason
			plan.dropPQ[slot] = true
			plan.recoverPQ[slot] = i
		} else if change.adopt == nil {
			// A newly written seed without a certificate can be recovered.
			plan.recoverPQ[slot] = i
		}
	}
	plan.pendingChecked = true
	return nil
}

func checkManifestRecoveryPlan(plan setupReconciliation) error {
	kept := 0
	for _, c := range plan.changes {
		var action string
		switch {
		case c.replace:
			action = "would replace key"
		case c.generate:
			action = "would generate key"
		case c.newPQ:
			action = "would add PQ key"
		}
		if action != "" {
			return fmt.Errorf(setupMsgRecoveryRefusedSlot, slotDisplayName(c.slot.slotConfig), action, setupMsgUntrackedPQSeeds)
		}
		if !c.skip {
			kept++
		}
	}
	if len(plan.dropPQ) != 0 {
		return fmt.Errorf(setupMsgRecoveryRefusedLayout, "would remove PQ keys", setupMsgUntrackedPQSeeds)
	}
	if kept != len(plan.slots) {
		return fmt.Errorf(setupMsgRecoveryRefusedLayout, "layout includes identities not selected for recovery", setupMsgUntrackedPQSeeds)
	}
	return nil
}

// Check the original binding and name before reconstructing the identity.
// A sealed entry also requires its original Iris key.
func recoverPendingSetupRecords(yk runtimeToken, card pqObjectReader, s setupState, plan *setupReconciliation, key []byte, previous map[byte]*pqRecord) (*pqIndex, error) {
	f := &pqIndex{Serial: s.serial}
	if s.store != nil {
		f.Keys = append(f.Keys, s.store.Keys...)
	}
	for i := range plan.changes {
		change := &plan.changes[i]
		slot := byte(change.slot.Slot.Key)
		if index, ok := plan.recoverPQ[slot]; !ok || index != i {
			continue
		}
		public := plan.cardSlots[uint32(slot)].info.PublicKey
		binding := cardSlotBinding(plan.cardSlots, slot)
		obj, err := readCardPQObjectBound(card, slot, binding, true)
		if err != nil {
			return nil, err
		}
		if obj == nil {
			return nil, fmt.Errorf(setupMsgPendingSeedNotCurrent, slot)
		}
		defer clearCardPQObject(obj)
		if !obj.ownsHybrid() {
			return nil, fmt.Errorf(setupMsgPendingSeedNotOwned, slot)
		}
		sealed := cardSlotSealed(plan.cardSlots, slot)
		entryType := obj.entries[obj.hybrid].entryType
		if (entryType != cardPQEntryPlain && entryType != cardPQEntrySealed) ||
			(entryType == cardPQEntrySealed) != sealed {
			return nil, fmt.Errorf(setupMsgPendingHybridPolicyMismatch, slot)
		}
		cert, err := yk.Certificate(change.slot.Slot)
		if !errors.Is(err, piv.ErrNotFound) && (err != nil || !change.staleCertificate || cert == nil || change.certificate == nil || !bytes.Equal(cert.Raw, change.certificate.Raw)) {
			return nil, fmt.Errorf(setupMsgPendingCertificateNotEmpty, slot)
		}
		seed, oid, err := openHybridSeed(obj, key, slot, sealed)
		if err != nil {
			return nil, fmt.Errorf(setupMsgAuthenticatePendingHybrid, slot, err)
		}
		// The authenticated entry tells us its suite. P-384 alone does not
		// distinguish an ML-DSA signing seed from an ML-KEM agreement seed.
		stored := slotConfig{Slot: change.slot.Slot, Provider: "split"}
		switch {
		case oid.Equal(hybridMLDSA44OID):
			stored.Purpose = PurposeSignature
		case oid.Equal(hybridMLDSA87OID):
			stored.Purpose, stored.SignatureAlgorithm = PurposeSignature, pqwire.KeyAlgoMLDSA87P384
		case oid.Equal(hybridMLKEM768OID):
			stored.Purpose = PurposeEncryption
			if setupPublicAlgorithm(public) == piv.AlgorithmEC384 {
				stored.KEMCurve = "p384"
			}
		default:
			clear(seed)
			return nil, fmt.Errorf(setupMsgAuthenticatePendingHybrid, slot, errors.New(setupMsgUnsupportedStoredPQSuite))
		}
		record, err := deriveSetupPQRecord(stored, public, seed)
		clear(seed)
		if err != nil {
			return nil, fmt.Errorf(setupMsgDerivePendingHybrid, slot, err)
		}
		clearCardPQObject(obj)
		if !plan.dropPQ[slot] && stored.pqSuite() != change.slot.pqSuite() {
			// The exact certificate digest in the pending marker proves this
			// is the old identity, not a new identity from a different setup.
			if plan.confirmPendingRekey == nil || !matchesPendingOldCertificate(s.pins, record) {
				return nil, fmt.Errorf(setupMsgPendingHybridSuiteMismatch, slot, stored.pqSuite(), change.slot.pqSuite())
			}
			if err := preflightHybridPQRecord(card, slot, record, cardSlotBinding(plan.cardSlots, slot)); err != nil {
				return nil, fmt.Errorf(setupMsgCheckSlotReplacement, slot, err)
			}
			if err := plan.confirmPendingRekey(change.slot.slotConfig, stored.pqSuite()); err != nil {
				return nil, err
			}
			change.generate, change.replace, change.newPQ = true, true, true
			change.public = nil
			plan.dropPQ[slot] = true
			previous[slot] = record
			change.previous = record
			delete(plan.recoverPQ, slot)
			continue
		}
		if plan.dropPQ[slot] {
			if err := preflightHybridPQRecord(card, slot, record, binding); err != nil {
				return nil, fmt.Errorf(setupMsgCheckSlotReplacement, slot, err)
			}
			previous[slot] = record
			change.previous = record
			delete(plan.recoverPQ, slot)
			continue
		}
		f.Keys = append(f.Keys, *record)
		change.newPQ = false
	}
	if len(f.Keys) == 0 {
		return nil, nil
	}
	if err := validatePQIndex(f); err != nil {
		return nil, fmt.Errorf(setupMsgInvalidRecoveredPQLayout, err)
	}
	return f, nil
}

func matchesPendingOldCertificate(pins *enrollmentPins, record *pqRecord) bool {
	if pins == nil || !pins.Pending {
		return false
	}
	for _, replacement := range pins.ExternalReplacements {
		if replacement.Slot == record.Slot && replacement.CertificateOnly {
			cert, err := hybridCertificate(record)
			return err == nil && sha256.Sum256(cert.Raw) == replacement.Binding
		}
	}
	return false
}
