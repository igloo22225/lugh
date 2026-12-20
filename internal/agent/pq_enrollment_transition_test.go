package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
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
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encryption, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := map[piv.Slot]crypto.PublicKey{piv.SlotAuthentication: signing.Public(), piv.SlotKeyManagement: encryption.Public()}
	for slot, pub := range public {
		card.infos[slot] = reconcileInfo(pub, piv.AlgorithmEC256)
	}
	apply := func(selected []slotConfig) {
		t.Helper()
		state, err := loadSetupState(card)
		if err != nil {
			t.Fatal(err)
		}
		slots, err := preflightSetup(card.Version(), selected)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planSetupReconciliation(card, card.serial, slots, state.pins, state.store)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := applySetupReconciliation(card, state, plan, func() ([]byte, error) { return make([]byte, 24), nil }, func(slot setupSlot) (crypto.PublicKey, error) {
			t.Fatalf("existing P-256 slot was regenerated: %s", slot.Slot)
			return nil, nil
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
	additional := slotConfig{Slot: piv.SlotSignature, Name: slotName(piv.SlotSignature), Purpose: PurposeSignature}
	extra, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public[additional.Slot] = extra.Public()
	card.infos[additional.Slot] = reconcileInfo(extra.Public(), piv.AlgorithmEC256)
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

// upstreamTestToken has an upstream yubikey-agent key in 9a and an
// age-plugin-yubikey key in retired slot 82.
func upstreamTestToken(t *testing.T, v piv.Version) *recoveryTestToken {
	t.Helper()
	token := newRecoveryTestToken()
	token.version = v
	token.certs = make(map[piv.Slot]*x509.Certificate)
	for slot, issuer := range map[piv.Slot]string{piv.SlotAuthentication: "yubikey-agent", reconcileRetired(t, 0x82): "age-plugin-yubikey"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token.infos[slot] = reconcileInfo(key.Public(), piv.AlgorithmEC256)
		token.certs[slot] = &x509.Certificate{PublicKey: key.Public(), Issuer: pkix.Name{Organization: []string{issuer}}}
	}
	return token
}

func upstreamTestSelect(t *testing.T, token *recoveryTestToken, cfg parsedConfig) []slotConfig {
	t.Helper()
	slots, err := selectSetupForToken(token, cfg, func(slot piv.Slot) (bool, error) {
		_, ok := token.infos[slot]
		return ok, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return slots
}

func TestUpstreamConfiglessUpgrade(t *testing.T) {
	enrollmentTestEnv(t)
	configless := parsedConfig{Slots: defaultSlotConfig()}
	for _, tc := range []struct {
		version   piv.Version
		algorithm string
	}{
		{piv.Version{Major: 5, Minor: 7}, ""},
		{piv.Version{Major: 5, Minor: 4}, pqwire.KeyAlgoMLDSA87P384},
	} {
		want := []slotConfig{upstreamLegacySlot, {Slot: piv.SlotSignature, Name: "pq", Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: tc.algorithm}}
		token := upstreamTestToken(t, tc.version)
		if got := upstreamTestSelect(t, token, configless); !slices.Equal(got, want) {
			t.Fatalf("%v: configless upgrade selected %+v", tc.version, got)
		}

		// Interrupt the configless upgrade after its seed is written, then resume.
		state, plan, err := recoveryTestPlan(t, token, want)
		if err != nil {
			t.Fatal(err)
		}
		token.failPublication = true
		if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
			t.Fatal("publication was not interrupted")
		}
		token.failPublication, token.verified = false, false
		resumed := upstreamTestSelect(t, token, configless)
		if !slices.Equal(resumed, want) {
			t.Fatalf("%v: resume moved the PQ key: %+v", tc.version, resumed)
		}
		state, plan, err = recoveryTestPlan(t, token, resumed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := recoveryTestApply(t, token, state, plan, false); err != nil {
			t.Fatal(err)
		}
		token.verified = false
		layout, err := resolveRuntimeLayout(token, parsedConfig{})
		slots := layout.slots
		if err != nil || !slices.Equal(slots, want) {
			t.Fatalf("%v: configless runtime: %+v, %v", tc.version, slots, err)
		}
		if a, b := socketPathForSlot("/run/lugh.sock", slots[0]), socketPathForSlot("/run/lugh.sock", slots[1]); a != "/run/lugh.sock" || b != "/run/lugh.sock-pq" {
			t.Fatalf("sockets %q, %q", a, b)
		}
		if layout.enrollmentAbsent && upstreamUpgradeEligible(token) {
			t.Fatal("upgrade still offered after setup")
		}
	}
	if hardwarePQEnabled {
		token := upstreamTestToken(t, piv.Version{Major: 6})
		got := upstreamTestSelect(t, token, configless)
		if len(got) != 3 || got[0] != upstreamLegacySlot || got[1].Slot != piv.SlotSignature || got[2].Slot != piv.SlotKeyManagement || got[2].Name != "pq" {
			t.Fatalf("firmware 6 upgrade: %+v", got)
		}
	}
}

func TestUpstreamConfiglessUpgradeLostManifest(t *testing.T) {
	enrollmentTestEnv(t)
	token := upstreamTestToken(t, piv.Version{Major: 5, Minor: 4, Patch: 2})
	configless := parsedConfig{Slots: defaultSlotConfig()}
	want := []slotConfig{upstreamLegacySlot, {Slot: piv.SlotSignature, Name: "pq", Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}}
	slots := upstreamTestSelect(t, token, configless)
	if !slices.Equal(slots, want) {
		t.Fatalf("initial upgrade selected %+v", slots)
	}
	state, plan, err := recoveryTestPlan(t, token, slots)
	mustSetup(t, err)
	token.failPublication, token.loseManifest = true, true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
		t.Fatal("publication was not interrupted")
	}
	if _, present := token.objects[cardManifestObject]; present {
		t.Fatal("manifest survived interrupted publication")
	}
	owned, err := ownsCardPQSeed(token, piv.SlotSignature)
	if err != nil || !owned {
		t.Fatalf("missing owned signature seed: %v", err)
	}
	seed := bytes.Clone(token.objects[cardPQDataTag(0x9c)])
	iris := bytes.Clone(token.objects[cardPQIrisObject])

	// Add a second valid, independently bound seed under the same Iris key.
	records, seeds := hybridTestRecords(t)
	extra := records[2]
	extra.Slot = 0x95
	extraSlot := reconcileRetired(t, 0x95)
	pub, err := extra.publicKey()
	mustSetup(t, err)
	classical, err := pqPublicClassical(pub)
	mustSetup(t, err)
	token.infos[extraSlot] = reconcileInfo(classical, piv.AlgorithmEC384)
	token.certs[extraSlot], err = hybridCertificate(extra)
	mustSetup(t, err)
	key, err := readCardPQKey(token)
	mustSetup(t, err)
	err = writeCardPQRecord(token, nil, key, extra, seeds[2], nil, true, false, nil)
	clear(key)
	mustSetup(t, err)
	owned, err = ownsCardPQSeed(token, extraSlot)
	if err != nil || !owned {
		t.Fatalf("missing extra owned seed: %v", err)
	}
	token.failPublication, token.verified, token.writes = false, false, nil
	generations, certMutations := token.generations, token.certMutations
	_, err = selectSetupForToken(token, configless, func(slot piv.Slot) (bool, error) {
		_, ok := token.infos[slot]
		return ok, nil
	})
	if err == nil || !strings.Contains(err.Error(), setupMsgUntrackedPQSeeds) {
		t.Fatalf("ambiguous owned seeds were not rejected: %v", err)
	}
	if len(token.writes) != 0 || token.generations != generations || token.certMutations != certMutations {
		t.Fatal("refused recovery modified the card")
	}

	delete(token.objects, cardPQDataTag(0x95))
	delete(token.infos, extraSlot)
	delete(token.certs, extraSlot)
	slots = upstreamTestSelect(t, token, configless)
	if !slices.Equal(slots, want) {
		t.Fatalf("resume selected %+v", slots)
	}
	state, plan, err = recoveryTestPlan(t, token, slots)
	mustSetup(t, err)
	_, err = recoveryTestApply(t, token, state, plan, false)
	mustSetup(t, err)
	if token.generations != generations || token.certMutations != certMutations || !slices.Equal(token.writes, []uint32{cardManifestObject}) {
		t.Fatalf("recovery changed keys or certificates, or wrote unexpected objects: %x", token.writes)
	}
	if !bytes.Equal(seed, token.objects[cardPQDataTag(0x9c)]) || !bytes.Equal(iris, token.objects[cardPQIrisObject]) {
		t.Fatal("recovery changed the seed or Iris key")
	}
	token.verified = false
	pins, err := readEnrollmentPins(token, token.serial)
	mustSetup(t, err)
	recovered, err := pins.configs()
	if err != nil || pins.Pending || !slices.Equal(recovered, want) {
		t.Fatalf("recovered enrollment: %+v, %v", recovered, err)
	}
}

func TestUpstreamUpgradeResumeUsesOwnedSlotBeforeVacancy(t *testing.T) {
	enrollmentTestEnv(t)
	token := upstreamTestToken(t, piv.Version{Major: 5, Minor: 4, Patch: 2})
	occupiedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustSetup(t, err)
	token.infos[piv.SlotSignature] = reconcileInfo(occupiedKey.Public(), piv.AlgorithmEC256)
	configless := parsedConfig{Slots: defaultSlotConfig()}
	want := []slotConfig{upstreamLegacySlot, {Slot: piv.SlotKeyManagement, Name: "pq", Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}}
	slots := upstreamTestSelect(t, token, configless)
	if !slices.Equal(slots, want) {
		t.Fatalf("initial upgrade selected %+v", slots)
	}
	state, plan, err := recoveryTestPlan(t, token, slots)
	mustSetup(t, err)
	token.failPublication = true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
		t.Fatal("publication was not interrupted")
	}
	token.failPublication, token.verified, token.writes = false, false, nil
	delete(token.infos, piv.SlotSignature)
	delete(token.certs, piv.SlotSignature)

	// Both pending and lost-manifest retries must find the seed in 9d,
	// even though the earlier candidate 9c is now vacant.
	if slots = upstreamTestSelect(t, token, configless); !slices.Equal(slots, want) {
		t.Fatalf("pending resume selected %+v", slots)
	}
	delete(token.objects, cardManifestObject)
	if slots = upstreamTestSelect(t, token, configless); !slices.Equal(slots, want) {
		t.Fatalf("lost-manifest resume selected %+v", slots)
	}
	seed := bytes.Clone(token.objects[cardPQDataTag(0x9d)])
	generations, certMutations := token.generations, token.certMutations
	state, plan, err = recoveryTestPlan(t, token, slots)
	mustSetup(t, err)
	_, err = recoveryTestApply(t, token, state, plan, false)
	mustSetup(t, err)
	if token.generations != generations || token.certMutations != certMutations ||
		!bytes.Equal(seed, token.objects[cardPQDataTag(0x9d)]) {
		t.Fatal("recovery changed the existing hybrid key")
	}
}

func TestPendingClassicalManifest(t *testing.T) {
	token := &enrollmentTestToken{serial: 3018, version: piv.Version{Major: 5, Minor: 4, Patch: 3}}
	marker := &enrollmentPins{
		Version: 1, Serial: token.serial, Pending: true,
		PendingClassical: []classicalReplacement{{
			Slot: byte(piv.SlotKeyManagement.Key), Name: "p384", SkipTouch: true,
			PINPolicy: piv.PINPolicyNever, TouchPolicy: piv.TouchPolicyAlways,
		}},
		ExternalReplacements: []externalHybridReplacement{{
			Slot: byte(piv.SlotKeyManagement.Key), Binding: sha256.Sum256([]byte("old certificate")), CertificateOnly: true,
		}},
	}
	if err := writeEnrollmentPins(token, nil, marker, false); err != nil {
		t.Fatal(err)
	}
	got, err := readEnrollmentPinsForSetup(token, token.serial, true)
	if err != nil || !cardManifestSamePins(got, marker) {
		t.Fatalf("pending classical manifest round trip: %+v, %v", got, err)
	}
	_, err = selectSetupForToken(token, parsedConfig{}, func(piv.Slot) (bool, error) { return false, nil })
	if err == nil || err.Error() != enrollmentPendingNeedsConfig {
		t.Fatalf("configless retry accepted pending classical slot: %v", err)
	}
	conflict := *marker
	conflict.ExternalReplacements = slices.Clone(marker.ExternalReplacements)
	conflict.ExternalReplacements[0].CertificateOnly = false
	if _, err := normalizeCardManifestPins(&conflict); err == nil {
		t.Fatal("accepted a non-certificate replacement sharing the pending slot")
	}
	conflict = *marker
	conflict.PendingClassical = append(slices.Clone(marker.PendingClassical), classicalReplacement{
		Slot: byte(piv.SlotSignature.Key), Name: "p384", PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways,
	})
	if _, err := normalizeCardManifestPins(&conflict); err == nil {
		t.Fatal("accepted duplicate pending socket names")
	}
	conflict = *marker
	conflict.Pending = false
	if _, err := normalizeCardManifestPins(&conflict); err == nil {
		t.Fatal("accepted classical replacement without a pending marker")
	}
}
