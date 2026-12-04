package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"os"
	"slices"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

func TestFreshCardPQAndAddKEMWithoutReplacingSigning(t *testing.T) {
	home := enrollmentTestEnv(t)
	token := &setupObjectTestToken{reconcileTestToken: reconcileTestToken{
		serial: 3018, version: piv.Version{Major: 5, Minor: 7}, infos: map[piv.Slot]piv.KeyInfo{},
	}, objects: map[uint32][]byte{}}
	newKey := func(sc setupSlot) crypto.PublicKey {
		var pub crypto.PublicKey
		switch sc.Algorithm {
		case piv.AlgorithmEd25519:
			pub = ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public()
		case piv.AlgorithmEC384:
			pk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub = pk.Public()
		default:
			t.Fatalf("unexpected classical algorithm: %v", sc.Algorithm)
		}
		token.infos[sc.Slot] = piv.KeyInfo{PublicKey: pub, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return pub
	}
	config := parsedConfig{Slots: defaultSplitSigningSlots(), ExplicitSlots: true}
	state, err := loadSetupState(token)
	if err != nil {
		t.Fatal(err)
	}
	plan := func(cfg parsedConfig, state setupState) setupReconciliation {
		t.Helper()
		slots, err := preflightSetup(token.version, cfg.Slots, 0, piv.TouchPolicyAlways)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planSetupReconciliation(token, state.serial, slots, state.pins, state.store)
		if err != nil {
			t.Fatal(err)
		}
		if err := preflightSetupPQRecords(token, state.store, plan, true); err != nil {
			t.Fatal(err)
		}
		return plan
	}
	firstPlan := plan(config, state)
	if err := preflightSetupPQRecords(&token.reconcileTestToken, nil, firstPlan, true); err == nil {
		t.Fatal("provisioning without the overlay did not fail closed")
	}
	authorize := func() []byte { return make([]byte, 24) }
	first, err := applySetupReconciliation(token, state, firstPlan, authorize, newKey)
	if err != nil {
		t.Fatal(err)
	}
	original, err := readEnrollmentPins(token, token.serial)
	if err != nil || len(original.Records) != 1 {
		t.Fatalf("card did not retain its public enrollment: %v", err)
	}
	originalRecord := setupPQRecord(first, 0x9a)
	originalObject := bytes.Clone(token.objects[0x5fa19a])
	if originalRecord == nil || len(originalObject) == 0 {
		t.Fatal("missing on-card signing identity")
	}
	config.Slots = append(config.Slots,
		slotConfig{Slot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"},
		slotConfig{Name: "pure", Purpose: PurposeEncryption, Provider: "split", PostQuantum: PostQuantumPQ},
	)
	state, err = loadSetupState(token)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := applySetupReconciliation(token, state, plan(config, state), authorize, func(sc setupSlot) crypto.PublicKey {
		if sc.Slot != piv.SlotKeyManagement {
			t.Fatalf("setup replaced an existing key or used a PIV key slot for standalone ML-KEM: %s", sc.Slot)
		}
		return newKey(sc)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(originalObject, token.objects[0x5fa19a]) || !bytes.Equal(originalRecord.Pub, setupPQRecord(updated, 0x9a).Pub) {
		t.Fatal("adding PQ identities replaced the existing signing key")
	}
	sealingKey, err := readCardPQKey(token)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(sealingKey)
	for _, slot := range []byte{0x9a, 0x9d, 0} {
		r := setupPQRecord(updated, slot)
		if r == nil {
			t.Fatalf("missing record for slot %02x", slot)
		}
		seed, err := openCardPQRecord(token, sealingKey, token.serial, r)
		clear(seed)
		if err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("setup changed the local home directory: %v, %v", entries, err)
	}
	slots, err := resolveRuntimeSlots(token, parsedConfig{})
	if err != nil || !slices.Equal(slots, config.Slots) {
		t.Fatalf("configless restart did not recover the card layout: %v, %v", slots, err)
	}
	state, err = loadSetupState(token)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range plan(config, state).changes {
		if change.generate || change.newPQ || change.replace {
			t.Fatalf("repeated setup would replace a key: %+v", change)
		}
	}
}

func TestStandaloneMLDSAReplacementAuthorizesCertificateRemoval(t *testing.T) {
	enrollmentTestEnv(t)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := &setupObjectTestToken{reconcileTestToken: reconcileTestToken{
		serial: 3019, version: piv.Version{Major: 6},
		infos: map[piv.Slot]piv.KeyInfo{piv.SlotSignature: reconcileInfo(ec.Public(), piv.AlgorithmEC256)},
		certs: map[piv.Slot]*x509.Certificate{piv.SlotSignature: {PublicKey: ec.Public()}},
	}, objects: map[uint32][]byte{}}
	state, err := loadSetupState(token)
	if err != nil {
		t.Fatal(err)
	}
	sc := slotConfig{Slot: piv.SlotSignature, Name: "Signature", Purpose: PurposeSignature}
	plan, err := planSetupReconciliation(token, state.serial, []setupSlot{reconcileSlot(sc, algorithmMLDSA44)}, state.pins, state.store)
	if err != nil || len(plan.slots) != 0 || plan.changes[0].certificate == nil {
		t.Fatalf("unexpected plan: %+v, %v", plan, err)
	}
	authorize := func() []byte { return make([]byte, 24) }
	if _, err := applySetupReconciliation(token, state, plan, authorize, func(setupSlot) crypto.PublicKey { return ec.Public() }); err != nil {
		t.Fatal(err)
	}
}

type setupObjectTestToken struct {
	reconcileTestToken
	objects map[uint32][]byte
}

func (t *setupObjectTestToken) ReadObject(id uint32) ([]byte, error) {
	if data, ok := t.objects[id]; ok {
		return bytes.Clone(data), nil
	}
	return nil, piv.ErrNotFound
}

func (t *setupObjectTestToken) WriteObject(_ []byte, id uint32, data []byte) error {
	t.objects[id] = bytes.Clone(data)
	return nil
}

func (t *setupObjectTestToken) SetCertificate(_ []byte, slot piv.Slot, cert *x509.Certificate) error {
	if t.certs == nil {
		t.certs = make(map[piv.Slot]*x509.Certificate)
	}
	t.certs[slot] = cert
	return nil
}

func (t *setupObjectTestToken) DeleteCertificate(managementKey []byte, slot piv.Slot) error {
	if managementKey == nil {
		return errors.New("missing management key")
	}
	delete(t.certs, slot)
	return nil
}
