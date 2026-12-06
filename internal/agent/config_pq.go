package agent

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
)

func tokenSupportsNativePQ(v piv.Version) bool { return v.Major >= 6 }

func hardwarePQCapable(v piv.Version) bool { return hardwarePQEnabled && tokenSupportsNativePQ(v) }

func supportsAutomaticPQPlacement(algorithm string) bool {
	switch algorithm {
	case pqwire.KeyAlgoMLDSA44ED25519, pqwire.KeyAlgoMLDSA87P384, pqwire.KeyAlgoMLKEM768X25519, pqwire.KeyAlgoMLKEM768P384:
		return true
	default:
		return false
	}
}

// P-384 hybrids only became eligible for automatic placement on firmware 6.
func (cfg parsedConfig) forAutomaticPQVersion(v piv.Version) parsedConfig {
	if tokenSupportsNativePQ(v) {
		return cfg
	}
	isP384 := func(i int) bool {
		sc := cfg.Slots[i]
		return sc.SignatureAlgorithm == pqwire.KeyAlgoMLDSA87P384 || sc.KEMCurve == "p384"
	}
	if slices.ContainsFunc(cfg.AutoPQ, isP384) {
		cfg.AutoPQ = slices.DeleteFunc(slices.Clone(cfg.AutoPQ), isP384)
	}
	return cfg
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
	if pins != nil && pins.Pending {
		for _, r := range pins.NativeReplacements {
			reserved[r.PQ] = true
			reserved[r.Classical] = true
		}
	}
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
		if pins != nil && pins.Pending {
			for _, r := range pins.NativeReplacements {
				if uint32(r.Classical) != base.Slot.Key && uint32(r.PQ) != base.Slot.Key {
					continue
				}
				if uint32(r.Classical) != base.Slot.Key {
					return nil, fmt.Errorf("interrupted native pair reserves slot %s for its PQ component", base.Slot)
				}
				_, pendingPQ := r.configs()
				pendingPQ.Purpose, pendingPQ.KEMCurve, pendingPQ.SignatureAlgorithm = base.Purpose, base.KEMCurve, base.SignatureAlgorithm
				if !matchesNativeReplacement(r, pendingPQ) || pq.Slot.Key != 0 && !matchesNativeReplacement(r, pq) {
					return nil, fmt.Errorf("interrupted native pair for %s requires its original purpose and algorithm", slotDisplayName(base))
				}
				if pq.Slot.Key == 0 && occupied != nil {
					pq = pendingPQ
				}
			}
		}
		if pq.Slot.Key == 0 && occupied != nil {
			if pins != nil && pins.Pending {
				return nil, fmt.Errorf("interrupted setup for %s: specify PQ placement explicitly to resume", slotDisplayName(base))
			}
			pinnedSplit := slices.ContainsFunc(saved, func(sc slotConfig) bool {
				return sc.Slot == base.Slot && sc.isSplit()
			})
			if pinned[base.Slot.Key] && !pinnedSplit {
				return nil, fmt.Errorf("%s: classical slot %s has an incompatible enrolled key; choose another piv-slot or specify pq-slot to replace it", slotDisplayName(base), base.Slot)
			}
			used, err := occupied(base.Slot)
			if err != nil {
				return nil, fmt.Errorf("checking classical slot %s for automatic placement: %w", base.Slot, err)
			}
			if used && !pinnedSplit {
				return nil, fmt.Errorf("%s: classical slot %s already holds an unpinned key; choose another piv-slot or specify pq-slot to replace it", slotDisplayName(base), base.Slot)
			}
			slot, err := vacantAutoPQSlot(base.Purpose, &reserved, occupied)
			if err != nil {
				return nil, err
			}
			if slot.Key == 0 {
				return nil, fmt.Errorf("no free PQ slot for %s; free a slot or specify pq-slot to replace it", slotDisplayName(base))
			}
			pq = slotConfig{Slot: slot, Purpose: base.Purpose, Provider: "hardware", PostQuantum: PostQuantumPQ, PairedSlot: base.Slot}
		}
		if pq.Slot.Key == 0 {
			continue
		}
		if resolved == nil {
			resolved = make([]slotConfig, 0, len(cfg.Slots)+len(cfg.AutoPQ))
		}
		resolved = append(resolved, cfg.Slots[next:i]...)
		pq.Name, pq.Emoji = base.Name, base.Emoji
		pq.pinPolicy, pq.touchPolicy, pq.SkipTouch = base.pinPolicy, base.touchPolicy, base.SkipTouch
		pq.SignatureAlgorithm, pq.KEMCurve = base.SignatureAlgorithm, base.KEMCurve
		resolved = append(resolved, slotConfig{Slot: base.Slot, Purpose: base.Purpose, Provider: pq.Provider, PostQuantum: PostQuantumClassical, PairedSlot: pq.Slot, KEMCurve: base.KEMCurve, SignatureAlgorithm: base.SignatureAlgorithm, pinPolicy: base.pinPolicy})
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
	want := base.signatureSuite()
	if base.Purpose == PurposeEncryption {
		want = pqwire.KeyAlgoMLKEM768X25519
		if base.KEMCurve == "p384" {
			want = pqwire.KeyAlgoMLKEM768P384
		}
	}
	for i, sc := range saved {
		if sc.isSplit() || sc.PostQuantum != PostQuantumPQ || sc.Purpose != base.Purpose || sc.PairedSlot != base.Slot {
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
	// Prefer standard slots; use vacant retired slots from high to low so
	// existing credentials and low slots used by other tools are left alone.
	candidates := [4]piv.Slot{piv.SlotSignature, piv.SlotAuthentication, piv.SlotKeyManagement, piv.SlotCardAuthentication}
	if purpose == PurposeEncryption {
		candidates = [4]piv.Slot{piv.SlotKeyManagement, piv.SlotCardAuthentication, piv.SlotAuthentication, piv.SlotSignature}
	}
	for i := range 24 {
		var slot piv.Slot
		if i < len(candidates) {
			slot = candidates[i]
		} else {
			slot, _ = piv.RetiredKeyManagementSlot(uint32(0x95 - (i - len(candidates))))
		}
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
		reserved[slot.Key] = true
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
