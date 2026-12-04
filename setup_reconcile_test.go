package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509"
	"errors"
	"io"
	"reflect"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type reconcileTestToken struct {
	serial     uint32
	version    piv.Version
	infos      map[piv.Slot]piv.KeyInfo
	infoErrors map[piv.Slot]error
	certs      map[piv.Slot]*x509.Certificate
}

func (c *reconcileTestToken) Serial() (uint32, error) { return c.serial, nil }
func (c *reconcileTestToken) Version() piv.Version    { return c.version }
func (c *reconcileTestToken) KeyInfo(slot piv.Slot) (piv.KeyInfo, error) {
	if err := c.infoErrors[slot]; err != nil {
		return piv.KeyInfo{}, err
	}
	if info, ok := c.infos[slot]; ok {
		return info, nil
	}
	return piv.KeyInfo{}, piv.ErrNotFound
}
func (c *reconcileTestToken) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if cert, ok := c.certs[slot]; ok {
		return cert, nil
	}
	return nil, piv.ErrNotFound
}

func reconcileInfo(pub crypto.PublicKey, algorithm piv.Algorithm) piv.KeyInfo {
	return piv.KeyInfo{PublicKey: pub, Algorithm: algorithm, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}
}

func reconcileSlot(sc slotConfig, algorithm piv.Algorithm) setupSlot {
	return setupSlot{slotConfig: sc, Key: piv.Key{Algorithm: algorithm, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}}
}

func reconcileSignFixture(t *testing.T) (*reconcileTestToken, *enrollmentPins, *pqIndex) {
	t.Helper()
	const serial = 817
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{4}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := newCompositePublicKey(dsa.Public().(*mldsa.PublicKey), ed)
	if err != nil {
		t.Fatal(err)
	}
	card := &reconcileTestToken{serial: serial, version: piv.Version{Major: 5, Minor: 7}, infos: map[piv.Slot]piv.KeyInfo{
		piv.SlotAuthentication: reconcileInfo(ed, piv.AlgorithmEd25519),
	}}
	sc := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split"}
	wire := pub.Marshal()
	store := &pqIndex{Serial: serial, Keys: []pqRecord{{
		Slot: 0x9a, Pub: bytes.Clone(wire), Certificate: true,
	}}}
	pins := &enrollmentPins{Version: 1, Serial: serial, Slots: []enrollmentSlot{pinSlot(sc, wire)}, Records: []enrollmentRecord{{Slot: 0x9a, Public: bytes.Clone(wire), Certificate: true}}}
	return card, pins, store
}

func reconcileRetired(t *testing.T, n uint32) piv.Slot {
	t.Helper()
	slot, ok := piv.RetiredKeyManagementSlot(n)
	if !ok {
		t.Fatal("invalid retired slot")
	}
	return slot
}

func TestReconcileDoesNotReclassifyCertificateBackedSigning(t *testing.T) {
	card, pins, store := reconcileSignFixture(t)
	legacy := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "legacy"}
	plan, err := planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(legacy, piv.AlgorithmEd25519)}, pins, store)
	if err != nil || !plan.changes[0].generate || !plan.changes[0].replace || plan.changes[0].newPQ || !plan.dropPQ[0x9a] {
		t.Fatalf("hybrid was not scheduled for key replacement: %+v, %v", plan, err)
	}
}

func TestReconcileReuseAndAdopt(t *testing.T) {
	card, pins, store := reconcileSignFixture(t)
	sc, err := pins.configs()
	if err != nil {
		t.Fatal(err)
	}
	selected := reconcileSlot(sc[0], piv.AlgorithmEd25519)
	plan, err := planSetupReconciliation(card, card.serial, []setupSlot{selected}, pins, store)
	if err != nil || len(plan.changes) != 1 || plan.changes[0].generate || plan.changes[0].newPQ || plan.changes[0].replace || len(plan.dropPQ) != 0 {
		t.Fatalf("same identity was not retained: %+v, %v", plan, err)
	}
	legacy := sc[0]
	legacy.Provider = "legacy"
	legacyPub, err := unpairedPublicKey(legacy, card.infos[piv.SlotAuthentication].PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pins.Slots[0] = pinSlot(legacy, legacyPub.Marshal())
	pins.Records = nil
	plan, err = planSetupReconciliation(card, card.serial, []setupSlot{selected}, pins, nil)
	if err != nil || len(plan.changes) != 1 || plan.changes[0].generate || !plan.changes[0].newPQ || plan.changes[0].replace {
		t.Fatalf("compatible on-card key was not adopted: %+v, %v", plan, err)
	}
}

func TestReconcileExplicitReplacement(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*reconcileTestToken)
	}{
		{"changed public key", func(c *reconcileTestToken) {
			info := c.infos[piv.SlotAuthentication]
			info.PublicKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)).Public()
			c.infos[piv.SlotAuthentication] = info
		}},
		{"empty card slot", func(c *reconcileTestToken) { delete(c.infos, piv.SlotAuthentication) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, pins, store := reconcileSignFixture(t)
			tc.alter(card)
			slots, _ := pins.configs()
			plan, err := planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(slots[0], piv.AlgorithmEd25519)}, pins, store)
			if err != nil || !plan.changes[0].generate || !plan.changes[0].newPQ || !plan.changes[0].replace || !plan.dropPQ[0x9a] {
				t.Fatalf("changed hybrid did not require approved replacement: %+v, %v", plan, err)
			}
		})
	}
}

func TestReconcileRejectsUnselectedAndCorruptBindings(t *testing.T) {
	card, pins, store := reconcileSignFixture(t)
	extra := slotConfig{Slot: reconcileRetired(t, 0x83), Name: "new", Provider: "split", Purpose: PurposeEncryption, KEMCurve: "p384"}
	selected := []setupSlot{reconcileSlot(extra, piv.AlgorithmEC384)}
	info := card.infos[piv.SlotAuthentication]
	info.PublicKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)).Public()
	card.infos[piv.SlotAuthentication] = info
	if _, err := planSetupReconciliation(card, card.serial, selected, pins, store); err == nil {
		t.Fatal("changed unselected split record was accepted")
	}
	card, pins, store = reconcileSignFixture(t)
	store.Serial++
	if _, err := planSetupReconciliation(card, card.serial, selected, pins, store); err == nil {
		t.Fatal("store for another token was accepted")
	}
}

func TestReconcilePureSoftwareRecordIsGlobal(t *testing.T) {
	const serial = 818
	slot83 := reconcileRetired(t, 0x83)
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{6}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := newKEMPublicKey(kem.EncapsulationKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	pure := slotConfig{Slot: slot83, Name: "pure", Provider: "split", Purpose: PurposeEncryption, PostQuantum: PostQuantumPQ}
	wire := pub.Marshal()
	store := &pqIndex{Serial: serial, Keys: []pqRecord{{Slot: 0, Pub: wire}}}
	pins := &enrollmentPins{Version: 1, Serial: serial, Slots: []enrollmentSlot{pinSlot(pure, wire)}, Records: []enrollmentRecord{{Slot: 0, Public: wire}}}
	card := &setupObjectTestToken{
		reconcileTestToken: reconcileTestToken{serial: serial, version: piv.Version{Major: 5, Minor: 7}, infos: make(map[piv.Slot]piv.KeyInfo)},
		objects:            make(map[uint32][]byte),
	}
	physical := slotConfig{Slot: slot83, Name: "physical", Provider: "legacy", Purpose: PurposeEncryption}
	pure.Slot = piv.Slot{}
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	layout, err := readAndValidateSplit(card, serial, []slotConfig{pure})
	if err != nil || !reflect.DeepEqual(layout, store) {
		t.Fatalf("existing card pins should match slotless YAML: %+v, %v", layout, err)
	}
	plan, err := planSetupReconciliation(card, serial, []setupSlot{reconcileSlot(physical, piv.AlgorithmX25519), reconcileSlot(pure, 0)}, pins, store)
	if err != nil || len(plan.slots) != 2 || !plan.changes[0].generate || plan.changes[1].newPQ || plan.changes[1].replace || len(plan.dropPQ) != 0 {
		t.Fatalf("pure record was not retained independently of physical slot: %+v, %v", plan, err)
	}
}

func TestReconcilePreservesExistingP256Hybrid(t *testing.T) {
	const serial = 819
	priv, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{4}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := newKEMPublicKey(kem.EncapsulationKey(), priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	sc := slotConfig{Slot: piv.SlotKeyManagement, Name: "kem", Provider: "split", Purpose: PurposeEncryption, KEMCurve: "p256"}
	wire := pub.Marshal()
	store := &pqIndex{Serial: serial, Keys: []pqRecord{{Slot: byte(sc.Slot.Key), Pub: wire}}}
	pins := &enrollmentPins{Version: 1, Serial: serial, Slots: []enrollmentSlot{pinSlot(sc, wire)}, Records: []enrollmentRecord{{Slot: byte(sc.Slot.Key), Public: wire}}}
	card := &reconcileTestToken{serial: serial, version: piv.Version{Major: 5, Minor: 4}, infos: map[piv.Slot]piv.KeyInfo{sc.Slot: reconcileInfo(priv.PublicKey(), piv.AlgorithmEC256)}}
	selected := reconcileSlot(sc, piv.AlgorithmEC256)
	plan, err := planSetupReconciliation(card, serial, []setupSlot{selected}, pins, store)
	if err != nil || plan.changes[0].generate || plan.changes[0].newPQ || plan.changes[0].replace {
		t.Fatalf("existing split P-256 was not retained: %+v, %v", plan, err)
	}
	legacy := slotConfig{Slot: sc.Slot, Name: "kem", Provider: "legacy", Purpose: PurposeEncryption}
	selected = reconcileSlot(legacy, piv.AlgorithmEC384)
	selected.keepP256 = true
	plan, err = planSetupReconciliation(card, serial, []setupSlot{selected}, pins, store)
	if err != nil || plan.changes[0].generate || len(plan.dropPQ) != 0 {
		t.Fatalf("legacy auto did not preserve P-256 and its dormant record: %+v, %v", plan, err)
	}
	selected.keepP256 = false
	plan, err = planSetupReconciliation(card, serial, []setupSlot{selected}, pins, store)
	if err != nil || !plan.changes[0].generate || !plan.changes[0].replace || !plan.dropPQ[byte(sc.Slot.Key)] {
		t.Fatalf("explicit P-384 did not replace P-256: %+v, %v", plan, err)
	}
}

func TestReconcilePolicyAndUnselectedLegacyPins(t *testing.T) {
	card, _, _ := reconcileSignFixture(t)
	legacy := slotConfig{Slot: piv.SlotAuthentication, Provider: "legacy", Purpose: PurposeSignature}
	info := card.infos[legacy.Slot]
	info.TouchPolicy = piv.TouchPolicyNever
	card.infos[legacy.Slot] = info
	pub, err := unpairedPublicKey(legacy, info.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pins := &enrollmentPins{Version: 1, Serial: card.serial, Slots: []enrollmentSlot{pinSlot(legacy, pub.Marshal())}}
	selected := reconcileSlot(legacy, piv.AlgorithmEd25519)
	selected.keepPolicy = true
	plan, err := planSetupReconciliation(card, card.serial, []setupSlot{selected}, pins, nil)
	if err != nil || plan.changes[0].generate || plan.changes[0].slot.TouchPolicy != piv.TouchPolicyNever {
		t.Fatalf("matching standalone pin did not preserve policy: %+v, %v", plan, err)
	}
	selected.keepPolicy = false
	plan, err = planSetupReconciliation(card, card.serial, []setupSlot{selected}, pins, nil)
	if err != nil || !plan.changes[0].generate || !plan.changes[0].replace {
		t.Fatalf("explicit touch policy change was not warned: %+v, %v", plan, err)
	}
	extra := slotConfig{Slot: reconcileRetired(t, 0x83), Name: "extra", Provider: "legacy", Purpose: PurposeSignature}
	plan, err = planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(extra, piv.AlgorithmEd25519)}, pins, nil)
	if err != nil || len(plan.slots) != 2 || plan.slots[0] != legacy {
		t.Fatalf("unselected legacy slot was not retained: %+v, %v", plan, err)
	}
	info.PublicKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize)).Public()
	card.infos[legacy.Slot] = info
	if _, err := planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(extra, piv.AlgorithmEd25519)}, pins, nil); err == nil {
		t.Fatal("changed unselected legacy identity was accepted")
	}
}

func TestReconcileCertificateAndReadFailures(t *testing.T) {
	card, _, _ := reconcileSignFixture(t)
	legacy := slotConfig{Slot: piv.SlotAuthentication, Provider: "legacy", Purpose: PurposeSignature}
	selected := []setupSlot{reconcileSlot(legacy, piv.AlgorithmEd25519)}
	pub := card.infos[legacy.Slot].PublicKey
	delete(card.infos, legacy.Slot)
	card.certs = map[piv.Slot]*x509.Certificate{legacy.Slot: {PublicKey: pub}}
	plan, err := planSetupReconciliation(card, card.serial, selected, nil, nil)
	if err != nil || !plan.changes[0].generate || !plan.changes[0].replace {
		t.Fatalf("certificate without known policy was not treated as occupied: %+v, %v", plan, err)
	}
	card.certs = nil
	card.infoErrors = map[piv.Slot]error{legacy.Slot: io.ErrClosedPipe}
	if _, err := planSetupReconciliation(card, card.serial, selected, nil, nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("metadata error was not propagated: %v", err)
	}
	card.infoErrors = nil
	card.version = piv.Version{Major: 4, Minor: 2}
	plan, err = planSetupReconciliation(card, card.serial, selected, nil, nil)
	if err != nil || !plan.changes[0].generate || plan.changes[0].replace {
		t.Fatalf("old-card slot without a certificate was not treated as empty: %+v, %v", plan, err)
	}
	if a, err := setupAlgorithm(piv.Version{Major: 3, Minor: 4}, legacy, 0); err != nil || a != piv.AlgorithmEC256 {
		t.Fatalf("pre-4.0 classical setup did not use P-256: %v, %v", a, err)
	}
}

func TestReconcilePendingAndPrePinsLegacy(t *testing.T) {
	card, pins, store := reconcileSignFixture(t)
	pins.Pending = true
	slots, _ := pins.configs()
	plan, err := planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(slots[0], piv.AlgorithmEd25519)}, pins, store)
	if err != nil || plan.changes[0].generate || plan.changes[0].newPQ {
		t.Fatalf("pending snapshot did not preserve the prior identity: %+v, %v", plan, err)
	}
	empty := &enrollmentPins{Version: 1, Serial: card.serial, Pending: true}
	legacy := slotConfig{Slot: piv.SlotAuthentication, Provider: "legacy", Purpose: PurposeSignature}
	plan, err = planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(legacy, piv.AlgorithmEd25519)}, empty, nil)
	if err != nil || plan.changes[0].generate {
		t.Fatalf("empty pending marker did not behave as a fresh enrollment: %+v, %v", plan, err)
	}
	extra := slotConfig{Slot: reconcileRetired(t, 0x83), Name: "extra", Provider: "legacy", Purpose: PurposeSignature}
	plan, err = planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(extra, piv.AlgorithmEd25519)}, nil, nil)
	if err != nil || len(plan.slots) != 2 || plan.slots[0] != defaultSlotConfig()[0] {
		t.Fatalf("pre-pins Authentication identity was not retained: %+v, %v", plan, err)
	}
}

func TestReconcileReplacementLeavesOtherRecordIntact(t *testing.T) {
	card, pins, store := reconcileSignFixture(t)
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{7}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := newKEMPublicKey(kem.EncapsulationKey(), x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	kemSlot := slotConfig{Slot: piv.SlotKeyManagement, Name: "kem", Provider: "split", Purpose: PurposeEncryption}
	wire := pub.Marshal()
	record := pqRecord{Slot: byte(kemSlot.Slot.Key), Pub: wire}
	before := bytes.Clone(store.Keys[0].Pub)
	store.Keys = append(store.Keys, record)
	pins.Records = append(pins.Records, enrollmentRecord{Slot: record.Slot, Public: wire})
	pins.Slots = append(pins.Slots, pinSlot(kemSlot, wire))
	card.infos[kemSlot.Slot] = reconcileInfo(x.PublicKey(), piv.AlgorithmX25519)
	changed := card.infos[kemSlot.Slot]
	changed.TouchPolicy = piv.TouchPolicyNever
	card.infos[kemSlot.Slot] = changed
	plan, err := planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(kemSlot, piv.AlgorithmX25519)}, pins, store)
	if err != nil || !plan.dropPQ[record.Slot] || plan.dropPQ[0x9a] || !bytes.Equal(store.Keys[0].Pub, before) || len(plan.slots) != 2 {
		t.Fatalf("KEM replacement affected the unselected signing record: %+v, %v", plan, err)
	}
}
