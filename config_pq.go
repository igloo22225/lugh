package main

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
)

func supportsAutomaticPQPlacement(algorithm string) bool {
	switch algorithm {
	case KeyAlgoMLDSA44ED25519, KeyAlgoMLKEM768X25519, KeyAlgoMLKEM768:
		return true
	default:
		return false
	}
}

func autoPQPins(yk runtimeToken, serial uint32) (*enrollmentPins, error) {
	pins, err := readEnrollmentPinsForSetup(yk, serial, true)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, nil
	}
	return pins, err
}

// Only setup may allocate slots. Runtime can use on-token placement only if
// it was saved for this token, so a firmware change does not move enrolled keys.
func (cfg parsedConfig) resolveAutoPQ(pins *enrollmentPins, occupied func(piv.Slot) (bool, error), verify func(slotConfig, []byte) error) ([]slotConfig, error) {
	if pins == nil && occupied == nil {
		return cfg.Slots, nil
	}
	var saved []slotConfig
	var pinned, reserved [256]bool
	if pins != nil {
		if len(pins.Slots) != 0 {
			var err error
			saved, err = pins.configs()
			if err != nil {
				return nil, err
			}
			if err := checkSetupLayout(saved); err != nil {
				return nil, fmt.Errorf("invalid pinned layout: %w", err)
			}
		}
		for _, sc := range saved {
			pinned[sc.Slot.Key] = true
		}
		for _, record := range pins.Records {
			pinned[record.Slot] = true
		}
	}
	reserved = pinned
	for _, sc := range cfg.Slots {
		reserved[sc.Slot.Key] = true
	}

	var resolved []slotConfig
	next := 0
	for _, i := range cfg.AutoPQ {
		base := cfg.Slots[i]
		pq, err := savedAutoPQ(base, saved, pins, verify)
		if err != nil {
			return nil, err
		}
		if pq.Slot.Key == 0 && occupied != nil && !pinned[base.Slot.Key] {
			if pins != nil && pins.Pending {
				return nil, fmt.Errorf("interrupted setup for %s: specify PQ placement explicitly to resume", slotDisplayName(base))
			}
			if !base.isPureSoftwareKEM() {
				used, err := occupied(base.Slot)
				if err != nil {
					return nil, fmt.Errorf("checking classical slot %s for automatic placement: %w", base.Slot, err)
				}
				if used {
					continue // Do not change an existing key's policy to make it a pair.
				}
			}
			slot, err := vacantAutoPQSlot(base.Purpose, &reserved, occupied)
			if err != nil {
				return nil, err
			}
			if slot.Key != 0 {
				pq = slotConfig{Slot: slot, Purpose: base.Purpose, Provider: "hardware", PostQuantum: PostQuantumPQ, PairedSlot: base.Slot}
			}
		}
		if pq.Slot.Key == 0 {
			continue
		}
		if resolved == nil {
			resolved = make([]slotConfig, 0, len(cfg.Slots)+len(cfg.AutoPQ))
		}
		resolved = append(resolved, cfg.Slots[next:i]...)
		pq.Name = base.Name
		if pq.isPaired() {
			resolved = append(resolved, slotConfig{Slot: base.Slot, Purpose: base.Purpose, Provider: pq.Provider, PostQuantum: PostQuantumClassical, PairedSlot: pq.Slot})
		}
		resolved = append(resolved, pq)
		reserved[pq.Slot.Key] = true
		next = i + 1
	}
	if resolved == nil {
		return cfg.Slots, nil
	}
	resolved = append(resolved, cfg.Slots[next:]...)
	if err := checkSetupLayout(resolved); err != nil {
		return nil, fmt.Errorf("automatic PQ placement conflicts with the configured identities: %w", err)
	}
	return resolved, nil
}

func savedAutoPQ(base slotConfig, saved []slotConfig, pins *enrollmentPins, verify func(slotConfig, []byte) error) (slotConfig, error) {
	want := KeyAlgoMLDSA44ED25519
	if base.isPureSoftwareKEM() {
		want = KeyAlgoMLKEM768
	} else if base.Purpose == PurposeEncryption {
		want = KeyAlgoMLKEM768X25519
	}
	for i, sc := range saved {
		if sc.isSplit() || sc.PostQuantum != PostQuantumPQ || sc.Purpose != base.Purpose || sc.PairedSlot != base.Slot ||
			(base.isPureSoftwareKEM() && sc.Name != base.Name) {
			continue
		}
		wire := pins.Slots[i].Public
		key, err := (&pqRecord{Slot: byte(base.Slot.Key), Pub: wire}).publicKey()
		if err != nil || key.Type() != want {
			return slotConfig{}, fmt.Errorf("saved on-token PQ identity %s does not match requested algorithm %s", slotDisplayName(sc), want)
		}
		if verify != nil {
			if err := verify(sc, wire); err != nil {
				return slotConfig{}, err
			}
		}
		return sc, nil
	}
	return slotConfig{}, nil
}

func vacantAutoPQSlot(purpose SlotPurpose, reserved *[256]bool, occupied func(piv.Slot) (bool, error)) (piv.Slot, error) {
	// Retired key-management slots are used by age-plugin-yubikey. Leave
	// them available unless the user explicitly chooses one.
	candidates := [4]piv.Slot{piv.SlotSignature, piv.SlotAuthentication, piv.SlotKeyManagement, piv.SlotCardAuthentication}
	if purpose == PurposeEncryption {
		candidates = [4]piv.Slot{piv.SlotKeyManagement, piv.SlotCardAuthentication, piv.SlotAuthentication, piv.SlotSignature}
	}
	for _, slot := range candidates {
		if reserved[slot.Key] {
			continue
		}
		used, err := occupied(slot)
		if err != nil {
			return piv.Slot{}, fmt.Errorf("checking PQ slot %s for automatic placement: %w", slot, err)
		}
		if !used {
			return slot, nil
		}
	}
	return piv.Slot{}, nil
}

func verifyAutoPQPin(yk runtimeToken, sc slotConfig, wire []byte) error {
	key, err := configuredPublicKey(yk, sc)
	if err != nil {
		return fmt.Errorf("checking saved on-token PQ identity %s: %w", slotDisplayName(sc), err)
	}
	if !bytes.Equal(key.Marshal(), wire) {
		return fmt.Errorf("saved on-token PQ identity %s has changed", slotDisplayName(sc))
	}
	return nil
}
