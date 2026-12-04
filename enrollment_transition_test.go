package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

func TestLegacySetupToConfiglessResolution(t *testing.T) {
	root := enrollmentTestEnv(t)
	const yaml = `identities:
  - name: login
    algorithm: ssh-classical
    piv-slot: "9a"
  - algorithm: ecdh-classical
    piv-slot: "9d"
`
	path := filepath.Join(root, "legacy.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	card := &enrollmentTestToken{serial: 876, version: piv.Version{Major: 5, Minor: 7}, infos: map[piv.Slot]piv.KeyInfo{}}
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize)).Public()
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatal(err)
	}
	public := map[piv.Slot]crypto.PublicKey{piv.SlotAuthentication: ed, piv.SlotKeyManagement: x.PublicKey()}
	apply := func(selected []slotConfig) {
		t.Helper()
		state, err := loadSetupState(card)
		if err != nil {
			t.Fatal(err)
		}
		slots, err := preflightSetup(card.Version(), selected, 0, piv.TouchPolicyAlways)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planSetupReconciliation(card, card.serial, slots, state.pins, state.store)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := applySetupReconciliation(card, state, plan, func() []byte { return make([]byte, 24) }, func(slot setupSlot) crypto.PublicKey {
			pub := public[slot.Slot]
			card.infos[slot.Slot] = piv.KeyInfo{Algorithm: slot.Algorithm, PINPolicy: slot.PINPolicy, TouchPolicy: slot.TouchPolicy, PublicKey: pub}
			return pub
		}); err != nil {
			t.Fatal(err)
		}
	}
	apply(cfg.Slots)
	resolved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || !slices.Equal(resolved, cfg.Slots) {
		t.Fatalf("configless legacy resolution: %+v, %v", resolved, err)
	}
	offline, err := offlineRuntimeSlots(parsedConfig{})
	if err != nil || !slices.Equal(offline, defaultSlotConfig()) {
		t.Fatalf("offline must use defaults without a card: %+v, %v", offline, err)
	}
	wantSockets := []string{"/run/agent-login", "/run/agent-KeyManagement"}
	pins, err := readEnrollmentPins(card, card.serial)
	if err != nil {
		t.Fatal(err)
	}
	for i, sc := range cfg.Slots {
		if sc.Provider != "legacy" || socketPathForSlot("/run/agent", sc) != wantSockets[i] {
			t.Fatalf("changed legacy layout: %+v", sc)
		}
		key, err := unpairedPublicKey(sc, public[sc.Slot])
		if err != nil {
			t.Fatal(err)
		}
		if sha256.Sum256(key.Marshal()) != sha256.Sum256(pins.Slots[i].Public) {
			t.Errorf("public ID changed for %s", sc.Slot)
		}
	}
	additional, err := slotForSetup("9C", nil)
	if err != nil {
		t.Fatal(err)
	}
	public[additional.Slot] = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize)).Public()
	apply([]slotConfig{additional})
	resolved, err = resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || !slices.Equal(resolved, append(slices.Clone(cfg.Slots), additional)) {
		t.Fatalf("additive setup lost legacy slots: %v, %v", resolved, err)
	}
	if got := socketPathForSlot("/run/agent", resolved[2]); got != "/run/agent-Signature" {
		t.Errorf("added socket: %q", got)
	}
}

func TestCardEnrollmentTracksExtraPQRecordsWithoutAutoExposing(t *testing.T) {
	card, _, inputs := enrollmentFixture(t, 877)
	extra, ok := piv.RetiredKeyManagementSlot(0x83)
	if !ok {
		t.Fatal("invalid fixture slot")
	}
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x44}, ed25519.SeedSize)).Public()
	card.infos[extra] = piv.KeyInfo{PublicKey: public, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}
	extraSlot := slotConfig{Slot: extra, Name: slotName(extra), Purpose: PurposeSignature, Provider: "split"}
	extraInputs, err := makeSetupPQInputs([]slotConfig{extraSlot}, map[piv.Slot]crypto.PublicKey{extra: public})
	if err != nil {
		t.Fatal(err)
	}
	defer clearSetupPQInputs(extraInputs)
	inputs = append(inputs, extraInputs...)
	defaults := defaultSplitSlots()
	f := publishTestEnrollment(t, card, card.serial, defaults, inputs)
	resolved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || !slices.Equal(resolved, defaults) {
		t.Fatalf("unexpected configless sockets: %v, %v", resolved, err)
	}
	pins, err := readEnrollmentPins(card, card.serial)
	if err != nil || len(pins.Records) != 3 {
		t.Fatalf("dormant record was not retained: %+v, %v", pins, err)
	}
	info := card.infos[extra]
	delete(card.infos, extra)
	if _, err := resolveRuntimeSlots(card, parsedConfig{}); !errors.Is(err, piv.ErrNotFound) {
		t.Fatalf("ignored dormant slot binding: %v", err)
	}
	card.infos[extra] = info
	slots := append(slices.Clone(defaults), extraSlot)
	pins, err = makeEnrollmentPins(card, card.serial, slots, f)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentPins(card, nil, pins, true); err != nil {
		t.Fatal(err)
	}
	resolved, err = resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || !slices.Equal(resolved, slots) {
		t.Fatalf("explicit extra slot lost without YAML: %v, %v", resolved, err)
	}
	if got := socketPathForSlot("/run/agent", resolved[2]); got != "/run/agent-83" {
		t.Errorf("extra PQ socket: %q", got)
	}
}
