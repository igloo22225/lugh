package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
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
		slots, err := preflightSetup(token.version, cfg.Slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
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
		t.Fatal("provisioning without PIV object support did not fail closed")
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
	)
	state, err = loadSetupState(token)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := applySetupReconciliation(token, state, plan(config, state), authorize, func(sc setupSlot) crypto.PublicKey {
		if sc.Slot != piv.SlotKeyManagement {
			t.Fatalf("setup replaced an existing key: %s", sc.Slot)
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
	for _, slot := range []byte{0x9a, 0x9d} {
		r := setupPQRecord(updated, slot)
		if r == nil {
			t.Fatalf("missing record for slot %02x", slot)
		}
		seed, err := openCardPQRecord(token, sealingKey, r, true)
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

type setupAttestationTestToken struct {
	*reconcileTestToken
	deviceCert, slotCert *x509.Certificate
	attested             []piv.Slot
}

func (t *setupAttestationTestToken) Attest(slot piv.Slot) (*x509.Certificate, error) {
	t.attested = append(t.attested, slot)
	return t.slotCert, nil
}

func (t *setupAttestationTestToken) AttestationCertificate() (*x509.Certificate, error) {
	return t.deviceCert, nil
}

func TestPrintSetupIdentitiesKeptAttestations(t *testing.T) {
	card, _, store := reconcileSignFixture(t)
	device, slot := legacyAttestationFixture(t)
	classical, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	changes := []setupChange{
		{slot: reconcileSlot(slotConfig{Slot: piv.SlotAuthentication, Name: "split", Purpose: PurposeSignature, Provider: "split"}, piv.AlgorithmEd25519)},
		{slot: reconcileSlot(slotConfig{Slot: piv.SlotSignature, Name: "classical", Purpose: PurposeSignature}, piv.AlgorithmEC256), public: classical.Public()},
		{slot: reconcileSlot(slotConfig{Slot: piv.SlotKeyManagement, Name: "encryption", Purpose: PurposeEncryption}, piv.AlgorithmEC256), public: encryption.Public()},
	}
	splitKey, err := store.Keys[0].publicKey()
	if err != nil {
		t.Fatal(err)
	}
	classicalKey, err := ssh.NewPublicKey(classical.Public())
	if err != nil {
		t.Fatal(err)
	}
	encryptionKey, err := ssh.NewPublicKey(encryption.Public())
	if err != nil {
		t.Fatal(err)
	}
	bundle := base64.StdEncoding.EncodeToString(slot.Raw) + "|" + base64.StdEncoding.EncodeToString(device.Raw)
	for _, enabled := range []bool{false, true} {
		name := "without attestation"
		if enabled {
			name = "with attestation"
		}
		t.Run(name, func(t *testing.T) {
			token := &setupAttestationTestToken{reconcileTestToken: card, deviceCert: device, slotCert: slot}
			var out bytes.Buffer
			if err := printSetupIdentities(&out, token, store, changes, enabled); err != nil {
				t.Fatalf("printing identities: %v", err)
			}
			text := out.String()
			for _, key := range []ssh.PublicKey{splitKey, classicalKey} {
				if !strings.Contains(text, string(ssh.MarshalAuthorizedKey(key))) {
					t.Errorf("missing public key %s", key.Type())
				}
			}
			if strings.Contains(text, string(ssh.MarshalAuthorizedKey(encryptionKey))) != enabled {
				t.Errorf("unexpected retained encryption key output: %s", text)
			}
			if strings.Contains(text, "not usable for SSH login") != enabled {
				t.Errorf("unexpected encryption key guidance: %s", text)
			}
			wantAttested := []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotKeyManagement}
			if !enabled {
				wantAttested = nil
			}
			if strings.Count(text, bundle) != len(wantAttested) || len(token.attested) != len(wantAttested) {
				t.Errorf("unexpected attestation output or slots: %s, %v", text, token.attested)
			}
			for _, slot := range wantAttested {
				if !slices.Contains(token.attested, slot) {
					t.Errorf("missing attestation for %s", slot)
				}
			}
		})
	}
}

func TestPrintSetupComplete(t *testing.T) {
	base := setupSlot{slotConfig: slotConfig{Purpose: PurposeSignature, Provider: "split"}}
	named := setupSlot{slotConfig: slotConfig{Name: "repositories", Purpose: PurposeSignature, Provider: "split"}}
	encryption := setupSlot{slotConfig: slotConfig{Purpose: PurposeEncryption, Provider: "split"}}
	classicalHalf := setupSlot{slotConfig: slotConfig{Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumClassical, PairedSlot: piv.SlotSignature}}
	pqHalf := setupSlot{slotConfig: slotConfig{Name: "repositories", Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumPQ, PairedSlot: piv.SlotAuthentication}}
	for _, tc := range []struct {
		name     string
		slots    []setupSlot
		baseSSH  bool
		namedSSH bool
	}{
		{"base SSH", []setupSlot{base}, true, false},
		{"named SSH", []setupSlot{encryption, named}, false, true},
		{"encryption only", []setupSlot{encryption}, false, false},
		{"paired named SSH", []setupSlot{classicalHalf, pqHalf}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			printSetupComplete(&out, tc.slots)
			text := out.String()
			for _, instruction := range []string{"SSH_AUTH_SOCK", "ssh-add -L"} {
				if got := strings.Contains(text, instruction); got != tc.baseSSH {
					t.Errorf("%q present = %t, want %t: %s", instruction, got, tc.baseSSH, text)
				}
			}
			for _, instruction := range []string{"IdentityAgent", "PATH-<name>"} {
				if got := strings.Contains(text, instruction); got != tc.namedSSH {
					t.Errorf("%q present = %t, want %t: %s", instruction, got, tc.namedSSH, text)
				}
			}
			if !tc.baseSSH && !tc.namedSSH && strings.Contains(strings.ToLower(text), "ssh") {
				t.Errorf("unexpected SSH instructions: %s", text)
			}
		})
	}
}

func TestPrintKeysEncryptionLabel(t *testing.T) {
	x, y := elliptic.P256().ScalarBaseMult([]byte{1})
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	token := &setupAttestationTestToken{reconcileTestToken: &reconcileTestToken{
		version: piv.Version{Major: 5, Minor: 7},
		infos:   map[piv.Slot]piv.KeyInfo{piv.SlotKeyManagement: reconcileInfo(key, piv.AlgorithmEC256)},
	}}
	var out bytes.Buffer
	sc := slotConfig{Slot: piv.SlotKeyManagement, Name: "encryption", Purpose: PurposeEncryption}
	if err := printKeys(&out, token, []slotConfig{sc}, false, nil); err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "not usable for SSH login") ||
		!strings.Contains(out.String(), string(ssh.MarshalAuthorizedKey(public))) {
		t.Fatalf("missing encryption key or SSH warning: %s", out.String())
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

func TestSetupSkipsClassicalWhileProvisioningHybrid(t *testing.T) {
	token := newRecoveryTestToken()
	hybrid := defaultSplitSigningSlots()[0]
	classical := slotConfig{Slot: piv.SlotSignature, Name: "classical", Purpose: PurposeSignature, Provider: "legacy"}
	state, plan, err := recoveryTestPlan(t, token, []slotConfig{hybrid, classical})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.slots) != 1 || plan.slots[0] != hybrid || len(plan.changes) != 2 ||
		!plan.changes[0].generate || !plan.changes[0].newPQ || !plan.changes[1].skip {
		t.Fatalf("mixed plan: %+v", plan)
	}
	var out bytes.Buffer
	printSetupSkipped(&out, plan.changes)
	if !strings.Contains(out.String(), "Signature / classical") ||
		!strings.Contains(out.String(), "Non-PQ") {
		t.Fatalf("missing skip warning: %s", out.String())
	}
	if setupOnlySkipped(plan, state.pins, true) {
		t.Fatal("mixed plan was treated as a no-op")
	}
	if _, err := recoveryTestApply(t, token, state, plan, true); err != nil {
		t.Fatal(err)
	}
	pins, err := readEnrollmentPins(token, token.serial)
	if err != nil || len(pins.Slots) != 1 || pins.Slots[0].Slot != hybrid.Slot.Key ||
		token.generations != 1 {
		t.Fatalf("skipped slot was pinned or hybrid was not provisioned: %+v, %v", pins, err)
	}
}

func TestSetupAllClassicalSkippedWithoutMutation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version piv.Version
		pub     crypto.PublicKey
	}{
		{"empty old card", piv.Version{Major: 4, Minor: 2}, nil},
		{"Ed25519", piv.Version{Major: 5, Minor: 7}, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &setupObjectTestToken{reconcileTestToken: reconcileTestToken{
				serial: 3020, version: tc.version, infos: make(map[piv.Slot]piv.KeyInfo),
			}, objects: make(map[uint32][]byte)}
			sc := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "legacy"}
			if tc.pub != nil {
				card.infos[sc.Slot] = reconcileInfo(tc.pub, piv.AlgorithmEd25519)
			}
			selected, err := preflightSetup(tc.version, []slotConfig{sc}, piv.TouchPolicyAlways, piv.PINPolicyOnce)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := planSetupReconciliation(card, card.serial, selected, nil, nil)
			if err != nil || len(plan.slots) != 0 || len(plan.changes) != 1 ||
				!plan.changes[0].skip || plan.changes[0].generate || plan.changes[0].replace {
				t.Fatalf("classical slot was not skipped: %+v, %v", plan, err)
			}
			if !setupOnlySkipped(plan, nil, false) || len(card.objects) != 0 {
				t.Fatal("skipped-only plan would authorize or mutate the card")
			}
		})
	}
}

func TestApplyRejectsPQWrappingBeforeAuthorization(t *testing.T) {
	split := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split"}
	classical := slotConfig{Slot: piv.SlotAuthentication, PairedSlot: piv.SlotSignature, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumClassical}
	pq := slotConfig{Slot: piv.SlotSignature, PairedSlot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumPQ}
	for _, tc := range []struct {
		name    string
		changes []setupChange
		recover map[byte]int
		want    string
	}{
		{"new seed on existing key", []setupChange{{slot: reconcileSlot(split, piv.AlgorithmEd25519), newPQ: true}}, nil, "new PQ seed"},
		{"unverified recovery", []setupChange{{slot: reconcileSlot(split, piv.AlgorithmEd25519), newPQ: true}}, map[byte]int{0x9a: 0}, "new PQ seed"},
		{"new PQ half", []setupChange{{slot: reconcileSlot(classical, piv.AlgorithmEd25519)}, {slot: reconcileSlot(pq, algorithmMLDSA44), generate: true}}, nil, "pair a new PQ key"},
		{"new classical half", []setupChange{{slot: reconcileSlot(classical, piv.AlgorithmEd25519), generate: true}, {slot: reconcileSlot(pq, algorithmMLDSA44)}}, nil, "pair a new PQ key"},
		{"missing pair half", []setupChange{{slot: reconcileSlot(classical, piv.AlgorithmEd25519), generate: true}}, nil, "incomplete PQ pair"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := newRecoveryTestToken()
			plan := setupReconciliation{slots: []slotConfig{split}, changes: tc.changes, recoverPQ: tc.recover, pendingChecked: true}
			authorized, generated := false, false
			_, err := applySetupReconciliation(token, setupState{serial: token.serial}, plan, func() []byte {
				authorized = true
				return nil
			}, func(setupSlot) crypto.PublicKey {
				generated = true
				return nil
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) || authorized || generated || len(token.writes) != 0 {
				t.Fatalf("unsafe plan reached authorization or writes: %v, authorized=%v generated=%v writes=%v", err, authorized, generated, token.writes)
			}
		})
	}
}

func TestUnverifiedPre53Slots(t *testing.T) {
	slots := []slotConfig{
		{Slot: piv.Slot{Key: 0x82}, Name: "first"},
		{Slot: piv.Slot{Key: 0x83}},
		{Slot: piv.Slot{Key: 0x84}},
		{Slot: piv.Slot{Key: 0x85}},
		{Slot: piv.Slot{Key: 0x86}, Name: "second"},
		{Slot: piv.Slot{Key: 0x87}},
	}
	plan := setupReconciliation{
		changes: []setupChange{
			{slot: setupSlot{slotConfig: slots[0]}, generate: true},
			{slot: setupSlot{slotConfig: slots[1]}},
			{slot: setupSlot{slotConfig: slots[2]}, generate: true, replace: true},
			{slot: setupSlot{slotConfig: slots[3]}, generate: true},
			{slot: setupSlot{slotConfig: slots[4]}, generate: true},
			{slot: setupSlot{slotConfig: slots[5]}, generate: true},
		},
		cardSlots: map[uint32]setupCardSlot{
			slots[0].Slot.Key: {unverifiedEmpty: true},
			slots[1].Slot.Key: {unverifiedEmpty: true},
			slots[2].Slot.Key: {unverifiedEmpty: true},
			slots[3].Slot.Key: {},
			slots[4].Slot.Key: {unverifiedEmpty: true},
		},
	}
	if got, want := unverifiedPre53Slots(plan), []slotConfig{slots[0], slots[4]}; !slices.Equal(got, want) {
		t.Fatalf("unverifiedPre53Slots() = %v, want %v", got, want)
	}
}
