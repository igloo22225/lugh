package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
)

// A pending marker has the old layout, so inventory owned seeds before any
// authorization or writes to avoid silently omitting unselected seeds.
func preparePendingSetupRecovery(yk runtimeToken, s setupState, plan *setupReconciliation) error {
	if s.pins == nil || !s.pins.Pending {
		return nil
	}
	card, ok := yk.(pqObjectReader)
	if !ok {
		return errCardPQObjectReadRequired
	}
	for _, change := range plan.changes {
		if change.replace {
			return fmt.Errorf("interrupted replacement of %s cannot be resumed safely: the pending enrollment does not journal the old binding", slotDisplayName(change.slot.slotConfig))
		}
	}
	if len(plan.dropPQ) != 0 {
		return errors.New("interrupted PQ replacement cannot be resumed safely: the pending enrollment does not journal the old binding")
	}
	selected := make(map[byte]int)
	for i, change := range plan.changes {
		if (!change.newPQ && change.adopt == nil) || !change.slot.isSplit() {
			continue
		}
		slot := byte(change.slot.Slot.Key)
		if change.slot.isPureSoftwareKEM() {
			slot = 0
		}
		selected[slot] = i
	}
	var slots [25]byte
	for i, slot := range pivIdentitySlots() {
		slots[i+1] = byte(slot.Key)
	}
	plan.recoverPQ = make(map[byte]int)
	for _, slot := range slots {
		obj, err := readCardPQObject(card, slot)
		if errors.Is(err, piv.ErrNotFound) || errors.Is(err, errForeignCardPQObject) {
			continue
		}
		if err != nil {
			return err
		}
		if obj.ownsHybrid() {
			if old := setupPQRecord(s.store, slot); old != nil {
				if !old.Certificate {
					return fmt.Errorf("interrupted replacement of pinned PQ record %02x cannot be resumed safely", slot)
				}
				continue
			}
			i, ok := selected[slot]
			if !ok {
				return fmt.Errorf("pending enrollment has an unselected PQ seed in slot %02x; retry with the original YAML configuration", slot)
			}
			change := plan.changes[i]
			if change.generate {
				return fmt.Errorf("pending PQ seed in slot %02x cannot be recovered with the requested key or policy", slot)
			}
			// If the certificate was already published, the adoption path
			// verifies it and its seed together before publishing the pins.
			if change.adopt == nil {
				plan.recoverPQ[slot] = i
			}
			continue
		}
		if obj.owned < 0 || obj.entries[obj.owned].name == cardPQTombstone {
			continue
		}
		if old := setupPQRecord(s.store, slot); old != nil {
			name, err := cardPQName(s.serial, old)
			if err != nil || obj.entries[obj.owned].name != name {
				return fmt.Errorf("interrupted replacement of pinned PQ record %02x cannot be resumed safely: the stored identity differs from its old pin", slot)
			}
			if err := cardPQCheckPrevious(obj, slot, old); err != nil {
				return fmt.Errorf("interrupted replacement of pinned PQ record %02x cannot be resumed safely: %w", slot, err)
			}
			continue
		}
		i, ok := selected[slot]
		if !ok {
			return fmt.Errorf("pending enrollment has an unselected PQ seed in slot %02x; retry with the original YAML configuration", slot)
		}
		if plan.changes[i].generate {
			return fmt.Errorf("pending PQ seed in slot %02x cannot be recovered with the requested key or policy", slot)
		}
		plan.recoverPQ[slot] = i
	}
	plan.pendingChecked = true
	return nil
}

// Authenticate the original tag, binding and name before reconstructing the
// public identity. The Iris key must exist; never initialize or reseal it.
func recoverPendingSetupRecords(yk runtimeToken, card pqObjectReader, s setupState, plan *setupReconciliation, key []byte) (*pqIndex, error) {
	f := &pqIndex{Serial: s.serial}
	if s.store != nil {
		f.Keys = append(f.Keys, s.store.Keys...)
	}
	aead, err := pqGCM(key)
	if err != nil {
		return nil, err
	}
	for i := range plan.changes {
		change := &plan.changes[i]
		slot := byte(change.slot.Slot.Key)
		if change.slot.isPureSoftwareKEM() {
			slot = 0
		}
		if index, ok := plan.recoverPQ[slot]; !ok || index != i {
			continue
		}
		obj, err := readCardPQObject(card, slot)
		if err != nil {
			return nil, err
		}
		if obj.ownsHybrid() {
			if _, err := yk.Certificate(change.slot.Slot); !errors.Is(err, piv.ErrNotFound) {
				return nil, fmt.Errorf("pending PIV hybrid in slot %02x no longer has an empty certificate slot", slot)
			}
			seed, err := readHybridSeedForRecovery(obj, key, slot)
			if err != nil {
				return nil, err
			}
			r, err := deriveSetupPQRecord(change.slot.slotConfig, change.public, seed)
			clear(seed)
			if err != nil {
				return nil, err
			}
			r.Certificate = true
			verified, err := cardPQOpenEntry(obj, key, s.serial, r)
			clear(verified)
			if err != nil {
				return nil, fmt.Errorf("validating pending PIV hybrid in slot %02x: %w", slot, err)
			}
			f.Keys = append(f.Keys, *r)
			change.newPQ = false
			continue
		}
		if change.slot.Purpose != PurposeEncryption {
			return nil, errors.New("ML-DSA enrollment requires a C2SP slot certificate")
		}
		if obj.owned < 0 {
			return nil, fmt.Errorf("pending PQ seed in slot %02x disappeared", slot)
		}
		entry := obj.entries[obj.owned]
		prefix := fmt.Sprintf("%s%08x/", cardPQSeedPrefix, s.serial)
		if !strings.HasPrefix(entry.name, prefix) {
			return nil, fmt.Errorf("pending PQ seed in slot %02x belongs to another token or is not a seed", slot)
		}
		seed, err := aead.Open(nil, entry.value[:pqNonceSize], entry.value[pqNonceSize:], cardPQAAD(slot, obj.binding, entry.name))
		if err != nil {
			return nil, fmt.Errorf("authenticating pending PQ seed in slot %02x failed", slot)
		}
		r, deriveErr := deriveSetupPQRecord(change.slot.slotConfig, change.public, seed)
		clear(seed)
		if deriveErr != nil {
			return nil, fmt.Errorf("deriving pending PQ identity in slot %02x: %w", slot, deriveErr)
		}
		// This rechecks the complete name/hash, SPKI binding, seed and tag,
		// including the requested suite and its classical public key.
		verified, err := cardPQOpenEntry(obj, key, s.serial, r)
		clear(verified)
		if err != nil {
			return nil, fmt.Errorf("validating pending PQ identity in slot %02x: %w", slot, err)
		}
		candidate := &pqIndex{Serial: s.serial, Keys: []pqRecord{*r}}
		if _, err := change.slot.slotConfig.pqRecord(candidate); err != nil {
			return nil, fmt.Errorf("pending PQ identity in slot %02x does not match the requested suite: %w", slot, err)
		}
		f.Keys = append(f.Keys, *r)
		change.newPQ = false
	}
	if err := validatePQIndex(f); err != nil {
		return nil, fmt.Errorf("invalid recovered PQ layout: %w", err)
	}
	return f, nil
}
