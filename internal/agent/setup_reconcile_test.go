package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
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
	pub, err := pqwire.NewCompositePublicKey(dsa.Public().(*mldsa.PublicKey), ed)
	if err != nil {
		t.Fatal(err)
	}
	card := &reconcileTestToken{serial: serial, version: piv.Version{Major: 5, Minor: 7}, infos: map[piv.Slot]piv.KeyInfo{
		piv.SlotAuthentication: reconcileInfo(ed, piv.AlgorithmEd25519),
	}}
	sc := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split"}
	wire := pub.Marshal()
	store := &pqIndex{Serial: serial, Keys: []pqRecord{{
		Slot: 0x9a, Pub: bytes.Clone(wire),
	}}}
	pins := &enrollmentPins{Version: 1, Serial: serial, Slots: []enrollmentSlot{pinSlot(sc, wire)}, Records: []enrollmentRecord{{Slot: 0x9a, Public: bytes.Clone(wire)}}}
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
	if err != nil || !plan.changes[0].skip || plan.changes[0].generate || plan.changes[0].replace || len(plan.dropPQ) != 0 ||
		len(plan.slots) != 1 || !plan.slots[0].isSplit() {
		t.Fatalf("hybrid was not safely preserved: %+v, %v", plan, err)
	}
}

func TestReconcileReuseAndReplaceStandalone(t *testing.T) {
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
	plan, err = planSetupReconciliation(card, card.serial, []setupSlot{selected}, nil, nil)
	if err != nil || len(plan.changes) != 1 || !plan.changes[0].generate || !plan.changes[0].newPQ ||
		!plan.changes[0].replace || plan.changes[0].public != nil {
		t.Fatalf("standalone key was not replaced: %+v, %v", plan, err)
	}
}

func TestReconcileDoesNotWrapStandaloneSplitKeys(t *testing.T) {
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		config    slotConfig
		algorithm piv.Algorithm
		public    crypto.PublicKey
	}{
		{"Ed25519 signing", slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split"}, piv.AlgorithmEd25519, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public()},
		{"X25519 encryption", slotConfig{Slot: piv.SlotKeyManagement, Purpose: PurposeEncryption, Provider: "split"}, piv.AlgorithmX25519, x.PublicKey()},
		{"P-384 signing", slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}, piv.AlgorithmEC384, p384.Public()},
		{"P-384 encryption", slotConfig{Slot: piv.SlotKeyManagement, Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"}, piv.AlgorithmEC384, p384.Public()},
	} {
		for _, certified := range []bool{false, true} {
			name := tc.name
			if certified {
				name += " with certificate"
			} else {
				name += " without certificate"
			}
			t.Run(name, func(t *testing.T) {
				card := &reconcileTestToken{serial: 817, version: piv.Version{Major: 5, Minor: 7},
					infos: map[piv.Slot]piv.KeyInfo{tc.config.Slot: reconcileInfo(tc.public, tc.algorithm)}}
				var cert *x509.Certificate
				if certified {
					cert = &x509.Certificate{PublicKey: tc.public}
					card.certs = map[piv.Slot]*x509.Certificate{tc.config.Slot: cert}
				}
				plan, err := planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(tc.config, tc.algorithm)}, nil, nil)
				if err != nil || len(plan.changes) != 1 {
					t.Fatalf("planning: %+v, %v", plan, err)
				}
				change := plan.changes[0]
				if !change.generate || !change.newPQ || !change.replace || change.public != nil || change.certificate != cert {
					t.Fatalf("standalone key was not replaced: %+v", change)
				}
			})
		}
	}
}

func TestReconcileCannotLeaveUnselectedSplitOnNativeFirmware(t *testing.T) {
	if !hardwarePQEnabled {
		t.Skip("hardware provider is not enabled")
	}
	card, pins, store := reconcileSignFixture(t)
	card.version = piv.Version{Major: 6}
	slots, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLKEM768X25519, PIVSlot: "9d", PQSlot: "9c"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := preflightSetup(card.version, slots)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planSetupReconciliation(card, card.serial, selected, pins, store); err == nil {
		t.Fatal("setup left an old split identity enabled")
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

func TestReconcilePolicyAndUnselectedLegacyPins(t *testing.T) {
	card, _, _ := reconcileSignFixture(t)
	legacy := slotConfig{Slot: piv.SlotAuthentication, Provider: "legacy", Purpose: PurposeSignature}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	info := reconcileInfo(key.Public(), piv.AlgorithmEC256)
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
	if err != nil || plan.changes[0].generate || plan.changes[0].replace || plan.changes[0].skip || plan.changes[0].public == nil {
		t.Fatalf("existing P-256 key was not preserved: %+v, %v", plan, err)
	}
	extra := slotConfig{Slot: reconcileRetired(t, 0x83), Name: "extra", Provider: "legacy", Purpose: PurposeSignature}
	plan, err = planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(extra, piv.AlgorithmEd25519)}, pins, nil)
	if err != nil || len(plan.slots) != 1 || plan.slots[0] != legacy || !plan.changes[0].skip {
		t.Fatalf("unselected legacy slot was not retained: %+v, %v", plan, err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	info.PublicKey = other.Public()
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
	if err != nil || !plan.changes[0].skip || plan.changes[0].generate || plan.changes[0].replace {
		t.Fatalf("non-P-256 certificate was not skipped: %+v, %v", plan, err)
	}
	card.version = piv.Version{Major: 5, Minor: 7, Patch: 4}
	unsupported := cardStoreTestStatus(apduStatusInstructionNotSupported)
	card.infoErrors = map[piv.Slot]error{legacy.Slot: unsupported}
	if state, err := inspectSetupSlot(card, card.serial, legacy.Slot); err != nil || !state.occupied || state.knownPolicy {
		t.Fatalf("unsupported metadata lost certificate occupancy: %+v, %v", state, err)
	}
	card.certs = nil
	if _, err := inspectSetupSlot(card, card.serial, legacy.Slot); !errors.Is(err, unsupported) {
		t.Fatalf("unsupported metadata was treated as an empty slot: %v", err)
	}
	card.infoErrors[legacy.Slot] = io.ErrClosedPipe
	if _, err := planSetupReconciliation(card, card.serial, selected, nil, nil); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("metadata error was not propagated: %v", err)
	}
	card.infoErrors = nil
	card.version = piv.Version{Major: 4, Minor: 2}
	plan, err = planSetupReconciliation(card, card.serial, selected, nil, nil)
	if err != nil || !plan.changes[0].skip || plan.changes[0].generate || plan.changes[0].replace || len(plan.slots) != 0 {
		t.Fatalf("old-card slot without a certificate was not skipped: %+v, %v", plan, err)
	}
	if a, err := setupAlgorithm(piv.Version{Major: 3, Minor: 4}, legacy); err != nil || a != 0 {
		t.Fatalf("pre-4.0 classical slot was not deferred to reconciliation: %v, %v", a, err)
	}
}

func TestReconcileMissingDeviceAttestationCertificate(t *testing.T) {
	_, slotCert := legacyAttestationFixture(t)
	sc := slotConfig{Slot: piv.SlotAuthentication, Provider: "split", Purpose: PurposeSignature}
	selected := []setupSlot{reconcileSlot(sc, piv.AlgorithmEC256)}
	for _, version := range []piv.Version{{Major: 4, Minor: 3, Patch: 7}, {Major: 5, Minor: 2}} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			card := &legacyAttestationToken{
				enrollmentTestToken: enrollmentTestToken{serial: 817, version: version},
				slotCert:            slotCert,
				deviceErr:           piv.ErrNotFound,
			}
			_, err := inspectSetupSlot(card, card.serial, sc.Slot)
			if err == nil || errors.Is(err, piv.ErrNotFound) {
				t.Fatalf("slot inspection accepted missing device attestation: %v", err)
			}
			plan, err := planSetupReconciliation(card, card.serial, selected, nil, nil)
			if err == nil || errors.Is(err, piv.ErrNotFound) {
				t.Fatalf("reconciliation accepted missing device attestation: %+v, %v", plan, err)
			}
		})
	}
}

func TestReconcileUnverifiedEmptySlots(t *testing.T) {
	sc := slotConfig{Slot: piv.SlotAuthentication, Provider: "split", Purpose: PurposeSignature}
	selected := []setupSlot{reconcileSlot(sc, piv.AlgorithmEC256)}
	for _, tc := range []struct {
		name            string
		version         piv.Version
		unverifiedEmpty bool
	}{
		{"before attestation", piv.Version{Major: 4, Minor: 2}, false},
		{"first attestation", piv.Version{Major: 4, Minor: 3}, true},
		{"last before metadata", piv.Version{Major: 5, Minor: 2}, true},
		{"first metadata", piv.Version{Major: 5, Minor: 3}, false},
		{"later metadata", piv.Version{Major: 5, Minor: 7}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &legacyAttestationToken{
				enrollmentTestToken: enrollmentTestToken{serial: 817, version: tc.version},
				slotErr:             piv.ErrNotFound,
			}
			state, err := inspectSetupSlot(card, card.serial, sc.Slot)
			if err != nil || state.occupied || state.unverifiedEmpty != tc.unverifiedEmpty {
				t.Fatalf("unexpected slot inspection: %+v, %v", state, err)
			}
			plan, err := planSetupReconciliation(card, card.serial, selected, nil, nil)
			if err != nil || plan.cardSlots[sc.Slot.Key].unverifiedEmpty != tc.unverifiedEmpty ||
				len(plan.changes) != 1 || !plan.changes[0].generate {
				t.Fatalf("unexpected empty-slot plan: %+v, %v", plan, err)
			}
		})
	}

	_, slotCert := legacyAttestationFixture(t)
	card := &legacyAttestationToken{
		enrollmentTestToken: enrollmentTestToken{
			serial: 817, version: piv.Version{Major: 5, Minor: 2},
			certs: map[piv.Slot]*x509.Certificate{sc.Slot: slotCert},
		},
		slotErr: piv.ErrNotFound,
	}
	state, err := inspectSetupSlot(card, card.serial, sc.Slot)
	if err != nil || !state.occupied || state.unverifiedEmpty {
		t.Fatalf("certificate-backed slot was marked empty: %+v, %v", state, err)
	}
}

type reconcileObjectReadErrorToken struct {
	*setupObjectTestToken
	data []byte
}

func (t *reconcileObjectReadErrorToken) ReadObject(uint32) ([]byte, error) {
	return t.data, io.ErrClosedPipe
}

func TestPreflightUnverifiedEmptySlotPQData(t *testing.T) {
	sc := slotConfig{Slot: piv.SlotAuthentication, Provider: "split", Purpose: PurposeSignature}
	slot := byte(sc.Slot.Key)
	entry, err := cardPQEncodeEntry("other.example/entry", cardPQEntryPlain, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	object := append([]byte(cardPQDataMagic), bytes.Repeat([]byte{0x42}, 32)...)
	object = append(object, entry...)
	card := &setupObjectTestToken{
		reconcileTestToken: reconcileTestToken{version: piv.Version{Major: 5, Minor: 2}},
		objects:            map[uint32][]byte{cardPQDataTag(slot): object},
	}
	plan := setupReconciliation{
		changes:   []setupChange{{slot: reconcileSlot(sc, piv.AlgorithmEC256), newPQ: true}},
		cardSlots: map[uint32]setupCardSlot{sc.Slot.Key: {unverifiedEmpty: true}},
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"piv data", object},
		{"foreign data", []byte("other application")},
		{"empty object", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card.objects[cardPQDataTag(slot)] = tc.data
			if err := preflightSetupPQRecords(card, nil, plan, true); err == nil {
				t.Fatal("unverified slot's PIV data was treated as stale")
			}
		})
	}
	card.objects[cardPQDataTag(slot)] = object
	plan.cardSlots[sc.Slot.Key] = setupCardSlot{}
	if err := preflightSetupPQRecords(card, nil, plan, true); err != nil {
		t.Fatalf("proven-empty slot no longer ignores stale data: %v", err)
	}
	plan.cardSlots[sc.Slot.Key] = setupCardSlot{unverifiedEmpty: true}
	delete(card.objects, cardPQDataTag(slot))
	if err := preflightSetupPQRecords(card, nil, plan, true); err != nil {
		t.Fatalf("missing PIV data was rejected: %v", err)
	}
	failing := &reconcileObjectReadErrorToken{setupObjectTestToken: card, data: []byte("sensitive")}
	if err := preflightSetupPQRecords(failing, nil, plan, true); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("PIV data read error was not propagated: %v", err)
	}
	if !bytes.Equal(failing.data, make([]byte, len(failing.data))) {
		t.Fatal("PIV data returned with a read error was not cleared")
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
	if err != nil || !plan.changes[0].skip || plan.changes[0].generate {
		t.Fatalf("empty pending marker exposed a non-P-256 key: %+v, %v", plan, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card.version = piv.Version{Major: 5, Minor: 4, Patch: 2}
	info := reconcileInfo(key.Public(), piv.AlgorithmEC256)
	card.infos[piv.SlotAuthentication] = info
	extra := slotConfig{Slot: reconcileRetired(t, 0x83), Name: "extra", Provider: "legacy", Purpose: PurposeSignature}
	plan, err = planSetupReconciliation(card, card.serial, []setupSlot{reconcileSlot(extra, 0)}, nil, nil)
	if err != nil || len(plan.slots) != 1 || plan.slots[0] != defaultSlotConfig()[0] || !plan.changes[0].skip {
		t.Fatalf("pre-pins Authentication identity was not retained: %+v, %v", plan, err)
	}
	b, err := newSetupBackup(card.serial, card.version)
	mustSetup(t, err)
	mustSetup(t, b.savePlan(setupState{}, plan))
	saved := b.Keys[piv.SlotAuthentication.Key]
	if saved == nil || !saved.KnownPolicy || saved.OldPolicy.PINPolicy != info.PINPolicy || saved.OldPolicy.TouchPolicy != info.TouchPolicy {
		t.Fatal("checkpoint lost the retained Authentication key's policies")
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
	pub, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), x.PublicKey())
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

func TestReconcileLegacyP256CertificatesAndHybridFirmware(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []SlotPurpose{PurposeSignature, PurposeEncryption} {
		t.Run(string(purpose), func(t *testing.T) {
			sc := slotConfig{Slot: piv.SlotAuthentication, Provider: "legacy", Purpose: purpose}
			card := &reconcileTestToken{serial: 817, version: piv.Version{Major: 4, Minor: 2},
				certs: map[piv.Slot]*x509.Certificate{sc.Slot: {PublicKey: key.Public()}}}
			selected, err := preflightSetup(card.version, []slotConfig{sc})
			if err != nil {
				t.Fatal(err)
			}
			plan, err := planSetupReconciliation(card, card.serial, selected, nil, nil)
			if err != nil || len(plan.slots) != 1 || len(plan.changes) != 1 {
				t.Fatalf("legacy plan: %+v, %v", plan, err)
			}
			change := plan.changes[0]
			if change.skip || change.generate || change.replace || change.public != key.Public() {
				t.Fatalf("legacy key was not kept: %+v", change)
			}
			if _, err := configuredPublicKey(card, sc); err != nil {
				t.Fatalf("legacy public key is unusable: %v", err)
			}
		})
	}
	for _, sc := range []slotConfig{
		{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384},
		{Slot: piv.SlotKeyManagement, Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"},
	} {
		if _, err := preflightSetup(piv.Version{Major: 4, Minor: 2}, []slotConfig{sc}); err == nil {
			t.Fatal("old hybrid firmware was accepted")
		}
	}
}

func TestClassicalP384ReplacementRefusesForeignC2SPEntry(t *testing.T) {
	cfg := classicalP384TestConfig(t)
	slot := cfg.Slots[0].Slot
	card := newRecoveryTestToken()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustSetup(t, err)
	card.infos[slot] = reconcileInfo(key.Public(), piv.AlgorithmEC256)
	binding, err := cardKeyBinding(key.Public())
	mustSetup(t, err)
	entry, err := cardPQEncodeEntry("other.example/entry", cardPQEntryPlain, []byte("keep"))
	mustSetup(t, err)
	object := append(append([]byte(cardPQDataMagic), binding...), entry...)
	card.objects[cardPQDataTag(byte(slot.Key))] = bytes.Clone(object)
	selected, err := preflightSetup(card.version, cfg.Slots)
	mustSetup(t, err)
	_, err = planSetupReconciliation(card, card.serial, selected, nil, nil)
	if err == nil || err.Error() != fmt.Sprintf(setupMsgC2SPForeignEntries, slot) ||
		!bytes.Equal(card.objects[cardPQDataTag(byte(slot.Key))], object) || card.generations != 0 {
		t.Fatalf("foreign C2SP entry was not protected: %v", err)
	}
}

func TestManifestRecoveryRefusalNamesSlotAndReason(t *testing.T) {
	sc := slotConfig{Slot: piv.SlotSignature, Name: "key", Provider: "legacy", Purpose: PurposeSignature}
	for _, tc := range []struct {
		action string
		change setupChange
	}{
		{"would replace key", setupChange{replace: true}},
		{"would generate key", setupChange{generate: true}},
		{"would add PQ key", setupChange{newPQ: true}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			tc.change.slot.slotConfig = sc
			err := checkManifestRecoveryPlan(setupReconciliation{slots: []slotConfig{sc}, changes: []setupChange{tc.change}})
			want := fmt.Sprintf(setupMsgRecoveryRefusedSlot, slotDisplayName(sc), tc.action, setupMsgUntrackedPQSeeds)
			if err == nil || err.Error() != want {
				t.Fatalf("recovery refusal = %v, want %q", err, want)
			}
		})
	}
}

func TestReconcilePinnedClassicalP384CannotKeepConflicts(t *testing.T) {
	cfg := classicalP384TestConfig(t)
	slot := cfg.Slots[0].Slot
	for _, tc := range []struct {
		name    string
		mutate  func(*testing.T, *recoveryTestToken)
		wantErr string
	}{
		{name: "stale certificate", mutate: func(t *testing.T, card *recoveryTestToken) {
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			mustSetup(t, err)
			card.certs[slot], err = classicalCertificate(key.Public())
			mustSetup(t, err)
		}},
		{name: "bound hybrid", mutate: func(t *testing.T, card *recoveryTestToken) {
			card.objects[cardPQDataTag(byte(slot.Key))] = diagnosticHybridObject(t, card.infos[slot].PublicKey, false)
		}, wantErr: fmt.Sprintf(setupMsgC2SPHybridData, slot)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := newRecoveryTestToken()
			recoveryTestEnroll(t, card, cfg.Slots)
			tc.mutate(t, card)
			state, err := loadSetupState(card)
			mustSetup(t, err)
			selected, err := preflightSetup(card.version, cfg.Slots)
			mustSetup(t, err)
			plan, err := planSetupReconciliation(card, state.serial, selected, state.pins, state.store)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || err.Error() != tc.wantErr) {
				t.Fatalf("planning error = %v, want %q", err, tc.wantErr)
			}
			if len(plan.changes) != 1 || !plan.changes[0].generate || !plan.changes[0].replace {
				t.Fatalf("conflicting pinned P-384 was kept: %+v", plan.changes)
			}
		})
	}
}

func TestPendingX25519HybridCertificateUsesDecodedPublicKey(t *testing.T) {
	card := newRecoveryTestToken()
	sc := slotConfig{Slot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "split"}
	recoveryTestEnroll(t, card, []slotConfig{sc})
	cert := card.certs[sc.Slot]
	if cert == nil || cert.PublicKey != nil {
		t.Fatal("fixture must have an X25519 certificate without x509 PublicKey")
	}
	binding, err := cardKeyBinding(card.infos[sc.Slot].PublicKey)
	mustSetup(t, err)
	marker := &enrollmentPins{Version: 1, Serial: card.serial, Pending: true, ExternalReplacements: []externalHybridReplacement{{Slot: byte(sc.Slot.Key)}}}
	copy(marker.ExternalReplacements[0].Binding[:], binding)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	mustSetup(t, err)
	info := card.infos[sc.Slot]
	info.PublicKey = key.PublicKey()
	card.infos[sc.Slot] = info
	selected, err := preflightSetup(card.version, []slotConfig{sc})
	mustSetup(t, err)
	plan, err := planSetupReconciliation(card, card.serial, selected, marker, nil)
	if err != nil || len(plan.changes) != 1 || !plan.changes[0].staleCertificate || !plan.changes[0].generate {
		t.Fatalf("pending X25519 certificate was not authorized for replacement: %+v, %v", plan.changes, err)
	}
}

func TestPendingCertificateReplacementCannotBeOmitted(t *testing.T) {
	card := newRecoveryTestToken()
	slot := byte(piv.SlotKeyManagement.Key)
	marker := &enrollmentPins{Version: 1, Serial: card.serial, Pending: true, ExternalReplacements: []externalHybridReplacement{{Slot: slot, CertificateOnly: true}}}
	selected, err := preflightSetup(card.version, defaultSplitSigningSlots())
	mustSetup(t, err)
	_, err = planSetupReconciliation(card, card.serial, selected, marker, nil)
	if err == nil || err.Error() != fmt.Sprintf(setupMsgInterruptedPendingCert, slot, slot) {
		t.Fatalf("omitted pending certificate replacement was accepted: %v", err)
	}
}
