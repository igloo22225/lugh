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
	"testing"

	"filippo.io/yubikey-agent/internal/pqwire"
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
		slots, err := preflightSetup(card.Version(), selected, piv.TouchPolicyAlways, piv.PINPolicyOnce)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := planSetupReconciliation(card, card.serial, slots, state.pins, state.store)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := applySetupReconciliation(card, state, plan, func() []byte { return make([]byte, 24) }, func(slot setupSlot) crypto.PublicKey {
			t.Fatalf("existing P-256 slot was regenerated: %s", slot.Slot)
			return nil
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

func TestUpstreamUpgradeMatchesExampleConfig(t *testing.T) {
	enrollmentTestEnv(t)
	example, err := loadConfig("../../config_example_upstream.yaml")
	if err != nil {
		t.Fatal(err)
	}
	configless := parsedConfig{Slots: defaultSlotConfig()}
	for _, tc := range []struct {
		version   piv.Version
		algorithm string
	}{
		{piv.Version{Major: 5, Minor: 7}, ""},
		{piv.Version{Major: 5, Minor: 4}, pqwire.KeyAlgoMLDSA87P384},
	} {
		want := []slotConfig{upstreamLegacySlot, {Slot: piv.SlotSignature, Name: "pq", Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: tc.algorithm}}
		implicit := upstreamTestToken(t, tc.version)
		if got := upstreamTestSelect(t, implicit, configless); !slices.Equal(got, want) {
			t.Fatalf("%v: configless upgrade selected %+v", tc.version, got)
		}
		if got := upstreamTestSelect(t, implicit, example); !slices.Equal(got, want) {
			t.Fatalf("%v: example config selected %+v", tc.version, got)
		}

		// Interrupt the configless upgrade after its seed is written, then resume.
		state, plan, err := recoveryTestPlan(t, implicit, want)
		if err != nil {
			t.Fatal(err)
		}
		implicit.failPublication = true
		if _, err := recoveryTestApply(t, implicit, state, plan, true); err == nil {
			t.Fatal("publication was not interrupted")
		}
		implicit.failPublication, implicit.verified = false, false
		resumed := upstreamTestSelect(t, implicit, configless)
		if !slices.Equal(resumed, want) {
			t.Fatalf("%v: resume moved the PQ key: %+v", tc.version, resumed)
		}
		state, plan, err = recoveryTestPlan(t, implicit, resumed)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := recoveryTestApply(t, implicit, state, plan, false); err != nil {
			t.Fatal(err)
		}

		explicit := upstreamTestToken(t, tc.version)
		state, plan, err = recoveryTestPlan(t, explicit, upstreamTestSelect(t, explicit, example))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := recoveryTestApply(t, explicit, state, plan, true); err != nil {
			t.Fatal(err)
		}
		for _, token := range []*recoveryTestToken{implicit, explicit} {
			token.verified = false
			slots, err := resolveRuntimeSlots(token, parsedConfig{})
			if err != nil || !slices.Equal(slots, want) {
				t.Fatalf("%v: configless runtime: %+v, %v", tc.version, slots, err)
			}
			if a, b := socketPathForSlot("/run/yubikey-agent.sock", slots[0]), socketPathForSlot("/run/yubikey-agent.sock", slots[1]); a != "/run/yubikey-agent.sock" || b != "/run/yubikey-agent.sock-pq" {
				t.Fatalf("sockets %q, %q", a, b)
			}
			if upstreamUpgradeAvailable(token) {
				t.Fatal("upgrade still offered after setup")
			}
		}
	}
	if hardwarePQEnabled {
		token := upstreamTestToken(t, piv.Version{Major: 6})
		implicit, explicit := upstreamTestSelect(t, token, configless), upstreamTestSelect(t, token, example)
		if !slices.Equal(implicit, explicit) || len(implicit) != 3 || implicit[1].Slot != piv.SlotSignature || implicit[2].Slot != piv.SlotKeyManagement || implicit[2].Name != "pq" {
			t.Fatalf("firmware 6 upgrade: configless %+v, example %+v", implicit, explicit)
		}
	}
}
