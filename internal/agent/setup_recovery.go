package agent

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
)

// Read the binding before parsing a new slot's entries, since stale data is
// ignored even when its entries are malformed.
func readPendingSetupPQObject(yk runtimeToken, card pqObjectReader, s setupState, plan *setupReconciliation, slot byte) (*cardPQObject, error) {
	if setupPQRecord(s.store, slot) != nil {
		return readCardPQObject(card, slot)
	}
	data, err := card.ReadObject(cardPQDataTag(slot))
	if err != nil {
		clear(data)
		return nil, fmt.Errorf("reading PQ data for slot %02x: %w", slot, err)
	}
	if !bytes.HasPrefix(data, []byte(cardPQDataMagic)) {
		clear(data)
		return nil, errForeignCardPQObject
	}
	pivSlot, _ := lookupSlot(fmt.Sprintf("%x", slot))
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
		return nil, fmt.Errorf("parsing PQ data for slot %02x: %w", slot, err)
	}
	return obj, nil
}

// Inventory owned seeds before authorization or writes, so unselected seeds
// cannot be silently omitted from an interrupted enrollment.
func preparePendingSetupRecovery(yk runtimeToken, s setupState, plan *setupReconciliation) error {
	if s.pins == nil || !s.pins.Pending {
		return nil
	}
	card, ok := yk.(pqObjectReader)
	if !ok {
		return errCardPQObjectReadRequired
	}
	for slot := range plan.dropPQ {
		if setupPQRecord(s.store, slot) != nil {
			return fmt.Errorf("interrupted replacement of pinned PQ record %02x cannot be resumed safely", slot)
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
			if setupIdentityOf(old) == setupIdentityOf(change.slot.slotConfig) {
				return fmt.Errorf("interrupted replacement of pinned identity %s cannot be resumed safely", slotDisplayName(old))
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
				return fmt.Errorf("slot %02x has unowned C2SP hybrid data; refusing to replace the key", slot)
			}
			continue
		}
		if setupPQRecord(s.store, slot) != nil {
			continue
		}
		i, ok := selected[slot]
		if !ok {
			return fmt.Errorf("pending enrollment has an unselected PQ seed in slot %02x; retry with the original YAML configuration", slot)
		}
		change := &plan.changes[i]
		if change.skip {
			return fmt.Errorf("slot %02x has an interrupted hybrid; retry with its hybrid configuration", slot)
		}
		if change.previous != nil {
			continue
		}
		if change.generate || !change.slot.isSplit() {
			// The old certificate may have been removed just before
			// key generation. Authenticate the still-current seed.
			change.generate = true
			change.replace = true
			change.reason = "the interrupted hybrid will be replaced"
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
		obj, err := readCardPQObjectBound(card, slot, cardSlotBinding(plan.cardSlots, slot), true)
		if err != nil {
			return nil, err
		}
		if obj == nil {
			return nil, fmt.Errorf("pending PQ seed in slot %02x is no longer current", slot)
		}
		defer clearCardPQObject(obj)
		if !obj.ownsHybrid() {
			return nil, fmt.Errorf("pending PQ seed in slot %02x is not an owned hybrid", slot)
		}
		sealed := cardSlotSealed(plan.cardSlots, slot)
		if (obj.entries[obj.hybrid].entryType == cardPQEntrySealed) != sealed {
			return nil, fmt.Errorf("pending PIV hybrid in slot %02x does not match its PIN policy", slot)
		}
		if _, err := yk.Certificate(change.slot.Slot); !errors.Is(err, piv.ErrNotFound) {
			return nil, fmt.Errorf("pending PIV hybrid in slot %02x no longer has an empty certificate slot", slot)
		}
		seed, oid, err := openHybridSeed(obj, key, slot, sealed)
		if err != nil {
			return nil, fmt.Errorf("authenticating pending hybrid in slot %02x: %w", slot, err)
		}
		config, public := change.slot.slotConfig, change.public
		if plan.dropPQ[slot] {
			public = plan.cardSlots[uint32(slot)].info.PublicKey
			config = slotConfig{Slot: change.slot.Slot, Provider: "split"}
			switch {
			case oid.Equal(hybridMLDSA44OID):
				config.Purpose = PurposeSignature
			case oid.Equal(hybridMLDSA87OID):
				config.Purpose, config.SignatureAlgorithm = PurposeSignature, pqwire.KeyAlgoMLDSA87P384
			case oid.Equal(hybridMLKEM768OID):
				config.Purpose = PurposeEncryption
				if setupPublicAlgorithm(public) == piv.AlgorithmEC384 {
					config.KEMCurve = "p384"
				}
			}
		}
		record, err := deriveSetupPQRecord(config, public, seed)
		clear(seed)
		if err != nil {
			return nil, fmt.Errorf("deriving pending PIV hybrid in slot %02x: %w", slot, err)
		}
		wantOID, err := hybridKeyOID(record)
		if err != nil {
			return nil, err
		}
		if !wantOID.Equal(oid) {
			return nil, fmt.Errorf("pending PIV hybrid in slot %02x does not match the requested suite", slot)
		}
		clearCardPQObject(obj)
		if plan.dropPQ[slot] {
			if err := preflightHybridPQRecord(card, slot, record, cardSlotBinding(plan.cardSlots, slot)); err != nil {
				return nil, fmt.Errorf("checking replacement of slot %02x: %w", slot, err)
			}
			previous[slot] = record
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
		return nil, fmt.Errorf("invalid recovered PQ layout: %w", err)
	}
	return f, nil
}
