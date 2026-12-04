package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
)

type hybridCertificateCard interface {
	Certificate(piv.Slot) (*x509.Certificate, error)
	SetCertificate([]byte, piv.Slot, *x509.Certificate) error
}

// preflightSetupPQRecords checks destination objects before PIV key changes.
func preflightSetupPQRecords(yk runtimeToken, f *pqIndex, plan setupReconciliation, changed bool) error {
	if f == nil && !changed {
		return nil
	}
	card, ok := yk.(pqObjectCard)
	if !ok {
		return errors.New("on-card software PQ needs the PIV object overlay; rebuild with make")
	}
	if f != nil {
		for i := range f.Keys {
			r := &f.Keys[i]
			if r.Certificate && plan.dropPQ[r.Slot] {
				if err := preflightHybridPQRecord(card, r.Slot, r); err != nil {
					return fmt.Errorf("checking replacement of slot %02x: %w", r.Slot, err)
				}
				continue
			}
			if r.Certificate {
				// Adoption does not claim ownership. Check the binding and
				// sealed entry without requiring the agent's ownership marker.
				obj, err := readCardPQObject(card, r.Slot)
				if err != nil {
					return err
				}
				binding, err := cardPQBinding(r)
				if err != nil {
					return err
				}
				if obj.hybrid < 0 || obj.entries[obj.hybrid].typ != 1 || !bytes.Equal(obj.binding, binding) {
					return fmt.Errorf("slot %02x has no matching sealed PIV hybrid entry", r.Slot)
				}
				continue
			}
			if err := preflightCardPQRecord(card, r.Slot, r); err != nil {
				return err
			}
		}
	}
	for _, change := range plan.changes {
		if !change.newPQ {
			continue
		}
		slot := byte(change.slot.Slot.Key)
		if change.slot.isPureSoftwareKEM() {
			slot = 0
		}
		if _, recover := plan.recoverPQ[slot]; recover {
			continue
		}
		if setupPQRecord(f, slot) == nil {
			preflight := preflightCardPQRecord
			if slot != 0 {
				preflight = preflightHybridPQRecord
			}
			if err := preflight(card, slot, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

func setupPQRecord(f *pqIndex, slot byte) *pqRecord {
	if f != nil {
		for i := range f.Keys {
			if f.Keys[i].Slot == slot {
				return &f.Keys[i]
			}
		}
	}
	return nil
}

// Publish public pins only after new PIV keys and sealed seed objects have
// been checked. The pending marker prevents use of a partially applied plan.
func applySetupReconciliation(yk runtimeToken, s setupState, plan setupReconciliation, authorize func() []byte, generate func(setupSlot) crypto.PublicKey) (*pqIndex, error) {
	card, ok := yk.(pqObjectCard)
	if !ok {
		return nil, errors.New("on-card enrollment needs the PIV object overlay; rebuild with make")
	}
	if s.pins != nil && s.pins.Pending && !plan.pendingChecked {
		return nil, errors.New("pending enrollment has not been checked for unselected PQ seeds")
	}
	if len(plan.slots) == 0 && len(plan.dropPQ) != 0 {
		return nil, errors.New("replacement would leave no publishable enrollment")
	}
	certCard, canWriteCert := yk.(hybridCertificateCard)
	deleter, canDeleteCert := yk.(interface {
		DeleteCertificate([]byte, piv.Slot) error
	})
	var approvedCertificates [256]*x509.Certificate
	for _, change := range plan.changes {
		if change.newPQ && !change.slot.isPureSoftwareKEM() && !canWriteCert {
			return nil, errors.New("split enrollment needs a writable PIV certificate slot")
		}
		if change.certificate != nil {
			slot := change.slot.Slot
			current, err := yk.Certificate(slot)
			if err != nil || current == nil || !bytes.Equal(current.Raw, change.certificate.Raw) {
				return nil, fmt.Errorf("certificate in slot %s changed after planning; rerun setup", slot)
			}
			if !change.newPQ && !canDeleteCert {
				return nil, errors.New("certificate removal requires PIV object support; rebuild with make")
			}
			approvedCertificates[slot.Key] = change.certificate
		}
	}
	if len(plan.slots) != 0 {
		if err := preflightEnrollmentPins(yk, s.serial, plan.slots, s.pins); err != nil {
			return nil, err
		}
	}
	var managementKey, key []byte
	if len(plan.slots) != 0 {
		managementKey = authorize()
	}
	f := s.store
	if len(plan.recoverPQ) != 0 {
		var err error
		key, err = readCardPQKey(card)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		f, err = recoverPendingSetupRecords(yk, card, s, &plan, key)
		if err != nil {
			return nil, err
		}
	}
	for _, change := range plan.changes {
		if change.adopt == nil {
			continue
		}
		if key == nil {
			var err error
			key, err = readCardPQKey(card)
			if err != nil {
				return nil, err
			}
			defer clear(key)
		}
		seed, err := openCardPQRecord(card, key, s.serial, change.adopt)
		clear(seed)
		if err != nil {
			return nil, fmt.Errorf("authenticating PIV hybrid in slot %s: %w", change.slot.Slot, err)
		}
		if f == s.store {
			f = &pqIndex{Serial: s.serial}
			if s.store != nil {
				f.Keys = append(f.Keys, s.store.Keys...)
			}
		}
		f.Keys = append(f.Keys, *change.adopt)
	}
	var newSlots []slotConfig
	hasHardwareWrites := false
	for _, change := range plan.changes {
		if change.newPQ {
			newSlots = append(newSlots, change.slot.slotConfig)
		}
		hasHardwareWrites = hasHardwareWrites || change.generate
	}
	storeChanged := len(newSlots) != 0 || len(plan.dropPQ) != 0
	pending := len(plan.slots) != 0 && (hasHardwareWrites || storeChanged)
	var pendingRoot []byte
	if pending && (s.pins == nil || !s.pins.Pending) {
		marker := enrollmentPins{Version: 1, Serial: s.serial}
		if s.pins != nil {
			marker = *s.pins
		}
		marker.Pending = true
		if err := writeEnrollmentPins(card, managementKey, &marker, s.pins != nil); err != nil {
			return nil, fmt.Errorf("reserving pending enrollment: %w", err)
		}
		for slot := range plan.dropPQ {
			if r := setupPQRecord(s.store, slot); r != nil && r.Certificate {
				var err error
				pendingRoot, err = card.ReadObject(cardManifestObject)
				if err != nil {
					return nil, fmt.Errorf("reading pending enrollment: %w", err)
				}
				break
			}
		}
	}
	if storeChanged {
		var err error
		if key == nil {
			key, err = ensureCardPQKey(card, managementKey)
			if err != nil {
				return nil, err
			}
			defer clear(key)
		}
		// Check access to old seeds before replacing their classical companions.
		for slot := range plan.dropPQ {
			seed, err := openCardPQRecord(card, key, s.serial, setupPQRecord(s.store, slot))
			clear(seed)
			if err != nil {
				return nil, err
			}
		}
	}
	classical := make(map[piv.Slot]crypto.PublicKey, len(newSlots))
	for _, change := range plan.changes {
		pub := change.public
		if change.generate {
			if change.certificate != nil && !change.newPQ {
				slot := change.slot.Slot
				if err := deleter.DeleteCertificate(authorize(), slot); err != nil {
					return nil, fmt.Errorf("removing old certificate in slot %s: %w", slot, err)
				}
				if _, err := yk.Certificate(slot); !errors.Is(err, piv.ErrNotFound) {
					return nil, fmt.Errorf("cannot verify certificate removal in slot %s", slot)
				}
			}
			pub = generate(change.slot)
		}
		if change.newPQ && !change.slot.isPureSoftwareKEM() {
			classical[change.slot.Slot] = pub
		}
	}
	var inputs []pqInput
	if storeChanged {
		var err error
		inputs, err = makeSetupPQInputs(newSlots, classical)
		if err != nil {
			return nil, err
		}
		defer clearSetupPQInputs(inputs)
		existing := f
		f = &pqIndex{Serial: s.serial}
		if existing != nil {
			for _, r := range existing.Keys {
				if !plan.dropPQ[r.Slot] {
					f.Keys = append(f.Keys, r)
				}
			}
		}
		for _, input := range inputs {
			r := pqRecord{Slot: input.Slot, Pub: input.Pub, Certificate: input.Slot != 0}
			if r.Certificate {
				if _, err := hybridCertificate(&r); err != nil {
					return nil, err
				}
			}
			f.Keys = append(f.Keys, r)
		}
		if len(f.Keys) == 0 {
			f = nil
		}
	}
	if f != nil {
		if err := validateSplitEnrollment(f, s.serial, plan.slots, splitKeyInfo(yk, s.serial)); err != nil {
			return nil, err
		}
	}
	pins, err := makeEnrollmentPins(yk, s.serial, plan.slots, f)
	if err != nil {
		return nil, err
	}
	for slot := range plan.recoverPQ {
		r := setupPQRecord(f, slot)
		if r != nil && r.Certificate {
			if err := writeHybridCertificate(certCard, managementKey, r, nil); err != nil {
				return nil, err
			}
		}
	}
	if storeChanged {
		for _, input := range inputs {
			r := setupPQRecord(f, input.Slot)
			if err := writeCardPQRecord(card, managementKey, key, s.serial, r, input.Seed, setupPQRecord(s.store, input.Slot)); err != nil {
				return nil, err
			}
			if r.Certificate {
				if err := writeHybridCertificate(certCard, managementKey, r, approvedCertificates[input.Slot]); err != nil {
					return nil, err
				}
			}
		}
		for slot := range plan.dropPQ {
			if setupPQRecord(f, slot) == nil {
				if err := discardCardPQRecord(card, managementKey, key, s.serial, setupPQRecord(s.store, slot)); err != nil {
					return nil, err
				}
			}
		}
	}
	if len(plan.slots) != 0 {
		var err error
		if pendingRoot != nil {
			err = publishReplacementPins(card, managementKey, pins, pendingRoot)
		} else {
			err = writeEnrollmentPins(card, managementKey, pins, s.pins != nil || pending)
		}
		if err != nil {
			return nil, fmt.Errorf("publishing public enrollment: %w", err)
		}
	}
	return f, nil
}
