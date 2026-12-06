package agent

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
)

func TestConfigRejectsInvalidIdentities(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{"old list schema", "- keyslots:\n  - Authentication:\n    - provider: legacy\n"},
		{"removed auto-pq", "auto-pq: false\n"},
		{"unknown identity field", "identities:\n  - algorithm: ssh-classical\n    piv-slot: \"9a\"\n    extra-slot: \"9c\"\n"},
		{"duplicate physical aliases", "identities:\n  - name: first\n    algorithm: ssh-classical\n    piv-slot: Authentication\n  - name: second\n    algorithm: ecdh-classical\n    piv-slot: \"9a\"\n"},
		{"duplicate socket names", "identities:\n  - name: login\n    algorithm: ssh-classical\n    piv-slot: \"9a\"\n  - name: login\n    algorithm: ecdh-classical\n    piv-slot: \"9d\"\n"},
		{"removed standalone KEM", "identities:\n  - algorithm: mlkem768\n"},
		{"removed native KEM", "identities:\n  - algorithm: mlkem768\n    pq-slot: \"9d\"\n"},
		{"removed P-256 hybrid", "identities:\n  - algorithm: mlkem768" + "p256\n    piv-slot: \"9d\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(path); err == nil {
				t.Fatalf("accepted invalid configuration:\n%s", tc.yaml)
			}
		})
	}
}

func TestConfigEmoji(t *testing.T) {
	for _, tc := range []struct {
		name  string
		emoji string
		valid bool
	}{
		{"absent", "", true},
		{"variation selector", "🛡️", true},
		{"joined emoji", "👩‍💻", true},
		{"32 bytes", strings.Repeat("x", 32), true},
		{"over 32 bytes", strings.Repeat("x", 33), false},
		{"newline", "🔑\n", false},
		{"tab", "\t", false},
		{"null", "\x00", false},
		{"delete", "\x7f", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.yaml")
			data := "identities:\n  - name: main\n    algorithm: ssh-classical\n    piv-slot: \"9a\"\n    emoji: " + strconv.Quote(tc.emoji) + "\n"
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadConfig(path)
			if !tc.valid {
				if err == nil || !strings.Contains(err.Error(), "emoji") {
					t.Fatalf("invalid emoji %q: %v", tc.emoji, err)
				}
				return
			}
			if err != nil || len(cfg.Slots) != 1 || cfg.Slots[0].Emoji != tc.emoji {
				t.Fatalf("emoji %q: %+v, %v", tc.emoji, cfg.Slots, err)
			}
		})
	}

	id := identityConfig{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9c", Emoji: "🔑"}
	slots, err := id.slots()
	if err != nil || len(slots) != 2 || !slots[0].componentOnly() || slots[0].Emoji != "" || slots[1].Emoji != id.Emoji {
		t.Fatalf("paired identity emoji: %+v, %v", slots, err)
	}
}

func TestEmojiDoesNotChangePinnedLayout(t *testing.T) {
	old := slotConfig{Slot: piv.SlotAuthentication, Name: "main", Purpose: PurposeSignature, Provider: "legacy"}
	pins := &enrollmentPins{Version: 1, Slots: []enrollmentSlot{pinSlot(old, nil)}}
	updated := old
	updated.Emoji = "🔑"
	plan := setupReconciliation{slots: []slotConfig{updated}, changes: []setupChange{{skip: true}}}
	if !samePinnedLayout([]slotConfig{old}, plan.slots) || !setupOnlySkipped(plan, pins, false) {
		t.Fatal("adding emoji changed the pinned layout")
	}
	plan.slots[0].Emoji = "🛡️"
	if !samePinnedLayout([]slotConfig{updated}, plan.slots) || !setupOnlySkipped(plan, pins, false) {
		t.Fatal("editing emoji changed the pinned layout")
	}
	plan.slots[0].Name = "other"
	if samePinnedLayout([]slotConfig{old}, plan.slots) || setupOnlySkipped(plan, pins, false) {
		t.Fatal("a changed identity name matched the pinned layout")
	}
	if samePinnedLayout([]slotConfig{old}, nil) {
		t.Fatal("different layout lengths matched")
	}
	pins = &enrollmentPins{Version: 1, Slots: []enrollmentSlot{pinSlot(updated, nil)}}
	saved, err := pins.configs()
	if err != nil || len(saved) != 1 || saved[0].Emoji != "" {
		t.Fatalf("emoji was saved in the pinned layout: %+v, %v", saved, err)
	}
}

func TestIdentityAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		algorithm string
		placement string
		slot      piv.Slot
		name      string
		purpose   SlotPurpose
		provider  string
		signature string
		curve     string
	}{
		{"ssh-classical", "    piv-slot: \"9a\"\n", piv.SlotAuthentication, "Authentication", PurposeSignature, "legacy", "", ""},
		{"ssh-mldsa87-p384", "    piv-slot: \"9a\"\n", piv.SlotAuthentication, "Authentication", PurposeSignature, "split", pqwire.KeyAlgoMLDSA87P384, ""},
		{"mlkem768x25519", "    piv-slot: \"9d\"\n", piv.SlotKeyManagement, "KeyManagement", PurposeEncryption, "split", "", ""},
		{"mlkem768p384", "    piv-slot: \"9d\"\n", piv.SlotKeyManagement, "KeyManagement", PurposeEncryption, "split", "", "p384"},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.yaml")
			data := "attestation: false\nidentities:\n  - algorithm: " + tc.algorithm + "\n    pin-policy: always\n    touch-policy: cached\n" + tc.placement
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadConfig(path)
			if err != nil || !cfg.ExplicitSlots || cfg.Attestation || len(cfg.Slots) != 1 {
				t.Fatalf("configuration: %+v, %v", cfg, err)
			}
			sc := cfg.Slots[0]
			if sc.Slot != tc.slot || sc.Name != tc.name || sc.Purpose != tc.purpose ||
				sc.Provider != tc.provider || sc.SignatureAlgorithm != tc.signature ||
				sc.pinPolicy != piv.PINPolicyAlways || sc.touchPolicy != piv.TouchPolicyCached ||
				sc.KEMCurve != tc.curve {
				t.Fatalf("identity %s: %+v", tc.algorithm, sc)
			}
		})
	}

	path := filepath.Join(t.TempDir(), "base.yaml")
	data := "identities:\n  - name: \"\"\n    algorithm: ssh-classical\n    piv-slot: \"9a\"\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil || len(cfg.Slots) != 1 || socketPathForSlot("/run/agent", cfg.Slots[0]) != "/run/agent" {
		t.Fatalf("explicit base socket: %+v, %v", cfg, err)
	}
	if hardwarePQEnabled {
		cfg := loadPlacementConfig(t, "identities:\n  - algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n    pq-slot: \"83\"\n    pin-policy: always\n    touch-policy: cached\n")
		plan, err := preflightSetup(piv.Version{Major: 6}, cfg.Slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
		if err != nil {
			t.Fatal(err)
		}
		for _, sc := range plan {
			wantTouch := piv.TouchPolicyCached
			if sc.PostQuantum == PostQuantumClassical {
				wantTouch = piv.TouchPolicyNever
			}
			if sc.PINPolicy != piv.PINPolicyAlways || sc.TouchPolicy != wantTouch {
				t.Fatalf("paired policy: %+v", plan)
			}
		}
	}
}

func loadPlacementConfig(t *testing.T, yaml string) parsedConfig {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestBundledConfigs(t *testing.T) {
	for _, path := range []string{
		"../../config_default.yaml",
		"../../config_example.yaml",
		"../../config_example_hardware.yaml",
		"testdata/config_test.yaml",
		"testdata/config_test_hardware.yaml",
	} {
		t.Run(path, func(t *testing.T) {
			cfg, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.conditional) != 0 {
				for _, id := range cfg.conditional {
					slots, err := id.slots()
					if err != nil || id.Emoji == "" || len(slots) == 0 || slots[len(slots)-1].Emoji != id.Emoji {
						t.Fatalf("identity emoji was not parsed: %+v, %+v, %v", id, slots, err)
					}
				}
			} else if filepath.Base(path) != "config_default.yaml" {
				for _, sc := range cfg.Slots {
					if !sc.componentOnly() && sc.Emoji == "" {
						t.Fatalf("identity has no emoji: %+v", sc)
					}
				}
			}
			if strings.HasPrefix(filepath.Base(path), "config_test") {
				return
			}
			for _, sc := range cfg.Slots {
				if sc.Slot.Key >= 0x82 && sc.Slot.Key <= 0x95 {
					t.Fatalf("sample config uses retired slot: %+v", sc)
				}
			}
		})
	}
}

type profileTestToken struct {
	enrollmentTestToken
	attestation    *x509.Certificate
	attestationErr error
}

func (c *profileTestToken) AttestationCertificate() (*x509.Certificate, error) {
	return c.attestation, c.attestationErr
}

func TestUnifiedProvisioningProfile(t *testing.T) {
	cfg, err := loadConfig("testdata/config_test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	common := []string{"", "ssh-mldsa87-p384", "login-p384"}
	nonfips := []string{"", "ssh-mldsa87-p384", "kem", "login-p384"}
	pq := nonfips
	if hardwarePQEnabled {
		pq = append(slices.Clone(nonfips), "native-sign", "native-kem")
	}
	for _, tc := range []struct {
		name    string
		version piv.Version
		fips    bool
		want    []string
	}{
		{"older", piv.Version{Major: 4, Minor: 3}, false, common},
		{"5.7 non-FIPS", piv.Version{Major: 5, Minor: 7}, false, nonfips},
		{"5.7 FIPS", piv.Version{Major: 5, Minor: 7}, true, []string{"", "ssh-mldsa44-ed25519", "login-p384"}},
		{"PQ development firmware", piv.Version{Major: 6}, false, pq},
		{"PQ FIPS firmware", piv.Version{Major: 6}, true, func() []string {
			names := []string{"", "ssh-mldsa44-ed25519", "login-p384"}
			if hardwarePQEnabled {
				names = append(names, "native-sign", "native-kem")
			}
			return names
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{}
			if tc.fips {
				cert.Extensions = []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 10}}}
			}
			token := &profileTestToken{enrollmentTestToken: enrollmentTestToken{serial: 3010, version: tc.version}, attestation: cert}
			slots, err := selectSetupForToken(token, cfg, func(piv.Slot) (bool, error) { return false, nil })
			if tc.version.Major >= 6 && !hardwarePQEnabled {
				if err == nil || !strings.Contains(err.Error(), "native hardware post-quantum keys") {
					t.Fatalf("stock build accepted firmware 6 software identities: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			plan, err := preflightSetup(tc.version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, sc := range plan {
				if sc.componentOnly() {
					continue
				}
				names = append(names, sc.Name)
				if sc.Name == "login-p384" || sc.Name == "kem" {
					wantAlgorithm := piv.AlgorithmX25519
					if sc.Name == "login-p384" {
						wantAlgorithm = piv.AlgorithmEC384
						if sc.KEMCurve != "p384" {
							t.Fatalf("wrong agreement curve: %+v", sc)
						}
					}
					if hardwarePQCapable(tc.version) {
						wantAlgorithm = algorithmMLKEM768
						if !sc.isPaired() {
							t.Fatalf("agreement is not a hardware pair: %+v", sc)
						}
					} else if !sc.isSplit() {
						t.Fatalf("agreement is not split: %+v", sc)
					}
					if sc.Algorithm != wantAlgorithm {
						t.Fatalf("wrong planned agreement for %s: %+v", sc.Name, sc)
					}
				} else if sc.Name == "native-kem" && (!sc.isPaired() || sc.Algorithm != algorithmMLKEM768) {
					t.Fatalf("wrong planned agreement for %s: %+v", sc.Name, sc)
				}
			}
			if !slices.Equal(names, tc.want) {
				t.Fatalf("planned identities = %q, want %q", names, tc.want)
			}
		})
	}
	t.Run("before 4.3", func(t *testing.T) {
		cfg := loadPlacementConfig(t, `identities:
  - name: legacy
    algorithm: ssh-classical
    piv-slot: "9a"
    requires: pre57
  - name: fips
    algorithm: ssh-classical
    piv-slot: "9a"
    requires: fips
  - name: unconditional
    algorithm: ecdh-classical
    piv-slot: "9d"
`)
		version := piv.Version{Major: 4, Minor: 2}
		token := &profileTestToken{
			enrollmentTestToken: enrollmentTestToken{version: version},
			attestationErr:      errors.New("unexpected attestation certificate request"),
		}
		slots, err := selectSetupForToken(token, cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := preflightSetup(version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
		if err != nil {
			t.Fatal(err)
		}
		if len(plan) != 2 || plan[0].Name != "legacy" || plan[1].Name != "unconditional" ||
			plan[0].Algorithm != 0 || plan[1].Algorithm != 0 {
			t.Fatalf("planned identities: %+v", plan)
		}
	})
	if _, err := offlineRuntimeSlots(cfg); err == nil {
		t.Fatal("opened conditional sockets before discovering the token")
	}
}

func TestAutomaticPQPlacement(t *testing.T) {
	for _, tc := range []struct {
		algorithm string
		pivSlot   string
		slot      piv.Slot
		purpose   SlotPurpose
		signature string
		curve     string
	}{
		{"ssh-mldsa44-ed25519", "9a", piv.SlotAuthentication, PurposeSignature, "", ""},
		{"ssh-mldsa87-p384", "9a", piv.SlotAuthentication, PurposeSignature, pqwire.KeyAlgoMLDSA87P384, ""},
		{"mlkem768x25519", "9d", piv.SlotKeyManagement, PurposeEncryption, "", ""},
		{"mlkem768p384", "9d", piv.SlotKeyManagement, PurposeEncryption, "", "p384"},
	} {
		for _, version := range []piv.Version{{Major: 5, Minor: 7}, {Major: 6}} {
			name := tc.algorithm + "/5.7"
			if version.Major == 6 {
				name = tc.algorithm + "/6.0"
			}
			t.Run(name, func(t *testing.T) {
				enrollmentTestEnv(t)
				yaml := "identities:\n  - name: selected\n    emoji: 🛡️\n    algorithm: " + tc.algorithm + "\n    pin-policy: never\n    skip-touch: true\n"
				if tc.pivSlot != "" {
					yaml += "    piv-slot: \"" + tc.pivSlot + "\"\n"
				}
				cfg := loadPlacementConfig(t, yaml)
				token := &enrollmentTestToken{serial: 3030, version: version, infos: map[piv.Slot]piv.KeyInfo{}}
				slots, err := selectSetupForToken(token, cfg, func(piv.Slot) (bool, error) { return false, nil })
				if version.Major >= 6 && !hardwarePQEnabled {
					if err == nil || !strings.Contains(err.Error(), "native hardware post-quantum keys") {
						t.Fatalf("stock build accepted software PQ on firmware 6: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, sc := range slots {
					if sc.pinPolicy != piv.PINPolicyNever || sc.PostQuantum != PostQuantumClassical && !sc.SkipTouch {
						t.Fatalf("placement lost PIN or touch policy: %+v", slots)
					}
				}
				plan, err := preflightSetup(version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
				if err != nil {
					t.Fatal(err)
				}
				for _, sc := range plan {
					if sc.PINPolicy != piv.PINPolicyNever || sc.TouchPolicy != piv.TouchPolicyNever {
						t.Fatalf("planned PIN or touch policy lost: %+v", plan)
					}
				}
				wantHardware := hardwarePQCapable(version)
				if !wantHardware {
					if len(slots) != 1 {
						t.Fatalf("expected one software identity: %+v", slots)
					}
					sc := slots[0]
					if !sc.isSplit() || sc.Slot != tc.slot || sc.Name != "selected" || sc.Emoji != "🛡️" || sc.Purpose != tc.purpose ||
						sc.SignatureAlgorithm != tc.signature || sc.KEMCurve != tc.curve {
						t.Fatalf("software identity changed: %+v", sc)
					}
					return
				}
				var pq, classical slotConfig
				for _, sc := range slots {
					if sc.PostQuantum == PostQuantumPQ {
						pq = sc
					} else if sc.PostQuantum == PostQuantumClassical {
						classical = sc
					}
				}
				if pq.Provider != "hardware" || pq.Name != "selected" || pq.Emoji != "🛡️" || pq.Purpose != tc.purpose {
					t.Fatalf("missing hardware PQ identity: %+v", slots)
				}
				if tc.purpose == PurposeSignature {
					if pq.Slot != piv.SlotSignature {
						t.Fatalf("fresh signing must prefer 9c: %+v", slots)
					}
				} else {
					if pq.Slot != piv.SlotCardAuthentication {
						t.Fatalf("KEM selected wrong non-retired slot: %+v", slots)
					}
				}
				if len(slots) != 2 || classical.Provider != "hardware" || classical.Slot != tc.slot ||
					classical.PairedSlot != pq.Slot || pq.PairedSlot != classical.Slot ||
					classical.SignatureAlgorithm != tc.signature || pq.SignatureAlgorithm != tc.signature ||
					classical.KEMCurve != tc.curve || pq.KEMCurve != tc.curve {
					t.Fatalf("incorrect hardware pair: %+v", slots)
				}
			})
		}
	}
}

func TestAutomaticPQPlacementRespectsReservations(t *testing.T) {
	for _, tc := range []struct {
		name          string
		extraIdentity string
		occupied      []uint32
		want          piv.Slot
	}{
		{"configured 9c", "  - name: other\n    algorithm: ssh-classical\n    piv-slot: \"9c\"\n", nil, piv.SlotKeyManagement},
		{"occupied 9c and 9d", "", []uint32{0x9c, 0x9d}, piv.SlotCardAuthentication},
		{"occupied classical component", "", []uint32{0x9a}, piv.Slot{}},
		{"retired fallback", "", []uint32{0x9c, 0x9d, 0x9e}, reconcileRetired(t, 0x95)},
		{"occupied retired fallback", "", []uint32{0x9c, 0x9d, 0x9e, 0x95, 0x94}, reconcileRetired(t, 0x93)},
		{"reserved retired fallback", "  - name: other\n    algorithm: ssh-classical\n    piv-slot: \"95\"\n", []uint32{0x9c, 0x9d, 0x9e}, reconcileRetired(t, 0x94)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enrollmentTestEnv(t)
			yaml := "identities:\n  - name: selected\n    algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n"
			cfg := loadPlacementConfig(t, yaml+tc.extraIdentity)
			occupied := make(map[uint32]bool)
			for _, slot := range tc.occupied {
				occupied[slot] = true
			}
			token := &enrollmentTestToken{serial: 3031, version: piv.Version{Major: 6}, infos: map[piv.Slot]piv.KeyInfo{}}
			slots, err := selectSetupForToken(token, cfg, func(slot piv.Slot) (bool, error) { return occupied[slot.Key], nil })
			if !hardwarePQEnabled || tc.want == (piv.Slot{}) {
				if err == nil {
					t.Fatalf("accepted unavailable hardware placement: %+v", slots)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var selected slotConfig
			for _, sc := range slots {
				if sc.Name == "selected" && !sc.componentOnly() {
					selected = sc
				}
			}
			if selected.Provider != "hardware" || selected.Slot != tc.want ||
				occupied[selected.Slot.Key] || selected.PairedSlot != piv.SlotAuthentication {
				t.Fatalf("used a reserved or unexpected PQ slot: %+v", slots)
			}
			if strings.Contains(tc.extraIdentity, `"9c"`) {
				found := false
				for _, sc := range slots {
					found = found || sc.Name == "other" && sc.Slot == piv.SlotSignature && sc.Provider == "legacy"
				}
				if !found {
					t.Fatalf("configured conventional slot was lost: %+v", slots)
				}
			}
		})
	}
	t.Run("unreadable slot occupancy", func(t *testing.T) {
		enrollmentTestEnv(t)
		cfg := loadPlacementConfig(t, "identities:\n  - name: selected\n    algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n")
		token := &enrollmentTestToken{serial: 3037, version: piv.Version{Major: 6}, infos: map[piv.Slot]piv.KeyInfo{}}
		slots, err := selectSetupForToken(token, cfg, func(piv.Slot) (bool, error) {
			return false, errors.New("cannot determine slot occupancy")
		})
		if err == nil {
			for _, sc := range slots {
				if sc.Provider == "hardware" {
					t.Fatalf("selected hardware without proving slots empty: %+v", slots)
				}
			}
		}
	})
}

func TestAutomaticPQMigratesSplitEnrollment(t *testing.T) {
	enrollmentTestEnv(t)
	token, _, inputs := enrollmentFixture(t, 3033)
	token.version = piv.Version{Major: 6}
	yaml := "identities:\n  - name: login\n    algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n"
	cfg := loadPlacementConfig(t, yaml)
	publishTestEnrollment(t, token, token.serial, cfg.Slots, inputs[:1])
	before := token.writes
	occupied := func(slot piv.Slot) (bool, error) {
		_, ok := token.infos[slot]
		return ok, nil
	}
	for _, config := range []parsedConfig{cfg, {}} {
		selected, err := selectSetupForToken(token, config, occupied)
		if !hardwarePQEnabled {
			if err == nil || !strings.Contains(err.Error(), "native hardware post-quantum keys") {
				t.Fatalf("stock setup accepted software enrollment: %+v, %v", selected, err)
			}
		} else {
			if err != nil || len(selected) != 2 || hasSplitSlots(selected) {
				t.Fatalf("setup did not select a hardware replacement: %+v, %v", selected, err)
			}
			planned, err := preflightSetup(token.version, selected, piv.TouchPolicyAlways, piv.PINPolicyOnce)
			if err != nil {
				t.Fatal(err)
			}
			state, err := loadSetupState(token)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := planSetupReconciliation(token, state.serial, planned, state.pins, state.store)
			if err != nil || !plan.dropPQ[0x9a] || !plan.changes[0].replace || !plan.changes[0].generate {
				t.Fatalf("replacement was not confirmed and dropped: %+v, %v", plan, err)
			}
		}
		if _, err := resolveRuntimeSlots(token, config); err == nil || !strings.Contains(err.Error(), "-setup") {
			t.Fatalf("runtime accepted software enrollment: %v", err)
		}
	}
	offline, err := offlineRuntimeSlots(cfg)
	if err != nil || !reflect.DeepEqual(offline, cfg.Slots) {
		t.Fatalf("offline changed a software enrollment: %+v, %v", offline, err)
	}
	if token.writes != before {
		t.Fatal("resolution changed card objects")
	}
}

func TestAutomaticHybridUsesHardwarePins(t *testing.T) {
	if !hardwarePQEnabled {
		t.Skip("hardware provider is not enabled")
	}
	enrollmentTestEnv(t)
	yaml := "identities:\n  - name: login\n    emoji: 🔑\n    algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n"
	explicit := loadPlacementConfig(t, yaml+"    pq-slot: \"83\"\n")
	base, _, store := reconcileSignFixture(t)
	card := &setupObjectTestToken{reconcileTestToken: *base, objects: make(map[uint32][]byte)}
	card.version = piv.Version{Major: 6}
	public, err := store.Keys[0].publicKey()
	if err != nil {
		t.Fatal(err)
	}
	composite := public.(*pqwire.CompositePublicKey)
	classical := card.infos[piv.SlotAuthentication]
	classical.TouchPolicy = piv.TouchPolicyNever
	card.infos[piv.SlotAuthentication] = classical
	pq, _ := piv.RetiredKeyManagementSlot(0x83)
	card.infos[pq] = reconcileInfo(composite.PQ(), algorithmMLDSA44)
	pins, err := makeEnrollmentPins(card, card.serial, explicit.Slots, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	before := maps.Clone(card.objects)
	cfg := loadPlacementConfig(t, yaml)
	selected, err := selectSetupForToken(card, cfg, func(piv.Slot) (bool, error) { return true, nil })
	if err != nil || !reflect.DeepEqual(selected, explicit.Slots) {
		t.Fatalf("setup changed pinned hardware pair: %+v, %v", selected, err)
	}
	online, err := resolveRuntimeSlots(card, cfg)
	if err != nil || !reflect.DeepEqual(online, explicit.Slots) {
		t.Fatalf("online ignored hardware pair pins: %+v, %v", online, err)
	}
	offline, err := offlineRuntimeSlots(cfg)
	if err != nil || !reflect.DeepEqual(offline, cfg.Slots) {
		t.Fatalf("offline ignored configured fallback: %+v, %v", offline, err)
	}
	changed := bytes.Clone(composite.Classical().(ed25519.PublicKey))
	changed[0]++
	classical.PublicKey = ed25519.PublicKey(changed)
	card.infos[piv.SlotAuthentication] = classical
	if _, err := resolveRuntimeSlots(card, cfg); err == nil {
		t.Fatal("accepted a hardware pair whose classical key no longer matches its pins")
	}
	if !reflect.DeepEqual(card.objects, before) {
		t.Fatal("resolution changed card objects")
	}
}

func TestVacantAutoPQSlot(t *testing.T) {
	for _, tc := range []struct {
		purpose SlotPurpose
		first   piv.Slot
	}{
		{PurposeSignature, piv.SlotSignature},
		{PurposeEncryption, piv.SlotKeyManagement},
	} {
		var reserved [256]bool
		slot, err := vacantAutoPQSlot(tc.purpose, &reserved, func(piv.Slot) (bool, error) { return false, nil })
		if err != nil || slot != tc.first {
			t.Fatalf("first %s slot = %s, %v", tc.purpose, slot, err)
		}
	}

	var reserved [256]bool
	reserved[piv.SlotSignature.Key] = true
	slot, err := vacantAutoPQSlot(PurposeSignature, &reserved, func(slot piv.Slot) (bool, error) {
		if slot == piv.SlotSignature {
			t.Fatal("probed a reserved slot")
		}
		return false, nil
	})
	if err != nil || slot != piv.SlotAuthentication {
		t.Fatalf("selected reserved or unexpected slot: %s, %v", slot, err)
	}

	var blocked [256]bool
	for _, slot := range []piv.Slot{piv.SlotSignature, piv.SlotAuthentication, piv.SlotKeyManagement, piv.SlotCardAuthentication} {
		blocked[slot.Key] = true
	}
	failure := errors.New("unreadable retired slot")
	_, err = vacantAutoPQSlot(PurposeSignature, &blocked, func(slot piv.Slot) (bool, error) {
		if slot.Key != 0x95 {
			t.Fatalf("unexpected first retired slot %s", slot)
		}
		return false, failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("lost occupancy error: %v", err)
	}
}

func TestAutomaticPQRetiredCacheAndExhaustion(t *testing.T) {
	if !hardwarePQEnabled {
		t.Skip("hardware provider is not enabled")
	}
	cfg := loadPlacementConfig(t, "identities:\n  - name: sign\n    algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n  - name: kem\n    algorithm: mlkem768x25519\n    piv-slot: \"9d\"\n")
	token := &enrollmentTestToken{serial: 3039, version: piv.Version{Major: 6}}
	probes := make(map[uint32]int)
	slots, err := selectSetupForToken(token, cfg, func(slot piv.Slot) (bool, error) {
		probes[slot.Key]++
		return slot.Key == 0x9c || slot.Key == 0x9e || slot.Key == 0x95, nil
	})
	if err != nil || len(slots) != 4 || slots[1].Slot.Key != 0x94 || slots[3].Slot.Key != 0x93 {
		t.Fatalf("automatic retired placements: %+v, %v", slots, err)
	}
	for _, key := range []uint32{0x9c, 0x9e, 0x95} {
		if probes[key] != 1 {
			t.Fatalf("occupied slot %02x probed %d times", key, probes[key])
		}
	}
	_, err = selectSetupForToken(token, cfg, func(slot piv.Slot) (bool, error) {
		return slot.Key != 0x9a && slot.Key != 0x9d, nil
	})
	if err == nil || !strings.Contains(err.Error(), "no free PQ slot") || !strings.Contains(err.Error(), "sign") {
		t.Fatalf("exhausted card did not report an actionable error: %v", err)
	}
}

func TestSavedAutoPQMatchesP384Profiles(t *testing.T) {
	sign := newCompositeP384TestFixture(t).pub
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{7}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	classical, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{8}, 48))
	if err != nil {
		t.Fatal(err)
	}
	agreement, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), classical.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		base slotConfig
		wire []byte
	}{
		{slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}, sign.Marshal()},
		{slotConfig{Slot: piv.SlotKeyManagement, Purpose: PurposeEncryption, KEMCurve: "p384"}, agreement.Marshal()},
	} {
		pq := slotConfig{Slot: piv.SlotSignature, Purpose: tc.base.Purpose, Provider: "hardware", PostQuantum: PostQuantumPQ, PairedSlot: tc.base.Slot}
		pins := &enrollmentPins{Slots: []enrollmentSlot{{Public: tc.wire}}}
		if got, err := savedAutoPQ(tc.base, []slotConfig{pq}, pins, nil); err != nil || got.Slot != pq.Slot {
			t.Fatalf("saved P-384 profile not reused: %+v, %v", got, err)
		}
		wrong := tc.base
		wrong.SignatureAlgorithm, wrong.KEMCurve = "", ""
		if _, err := savedAutoPQ(wrong, []slotConfig{pq}, pins, nil); err == nil {
			t.Fatal("accepted a saved P-384 pair for a different requested profile")
		}
	}
}

func TestNativeRequirementDoesNotNeedFIPSAttestation(t *testing.T) {
	cfg := loadPlacementConfig(t, "identities:\n  - algorithm: ssh-classical\n    piv-slot: \"9a\"\n    requires: native-pq\n")
	token := &profileTestToken{
		enrollmentTestToken: enrollmentTestToken{version: piv.Version{Major: 6}},
		attestationErr:      errors.New("attestation unavailable"),
	}
	slots, err := cfg.forDevice(token)
	if hardwarePQEnabled {
		if err != nil || len(slots.Slots) != 1 {
			t.Fatalf("native requirement depended on attestation: %+v, %v", slots, err)
		}
	} else if err == nil || strings.Contains(err.Error(), "attestation") {
		t.Fatalf("stock native requirement used attestation: %v", err)
	}
}

func TestP384SetupOnOlderFirmwareDoesNotReadPins(t *testing.T) {
	for _, algorithm := range []string{"ssh-mldsa87-p384", "mlkem768p384"} {
		t.Run(algorithm, func(t *testing.T) {
			cfg := loadPlacementConfig(t, "identities:\n  - algorithm: "+algorithm+"\n    piv-slot: \"9a\"\n")
			token := &enrollmentTestToken{version: piv.Version{Major: 5, Minor: 7}, serialErr: errors.New("unexpected serial read")}
			slots, err := selectSetupForToken(token, cfg, nil)
			if err != nil || !reflect.DeepEqual(slots, cfg.Slots) {
				t.Fatalf("older firmware P-384 setup changed: %+v, %v", slots, err)
			}
		})
	}
}

func TestHardwareTestConfigExtendsAutomaticProfile(t *testing.T) {
	if !hardwarePQEnabled {
		t.Skip("hardware provider is not enabled")
	}
	base, err := loadConfig("testdata/config_test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	extra, err := loadConfig("testdata/config_test_hardware.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, fips := range []bool{false, true} {
		cert := &x509.Certificate{}
		if fips {
			cert.Extensions = []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 10}}}
		}
		token := &profileTestToken{enrollmentTestToken: enrollmentTestToken{serial: 3044, version: piv.Version{Major: 6}}, attestation: cert}
		old, err := selectSetupForToken(token, base, func(piv.Slot) (bool, error) { return false, nil })
		if err != nil {
			t.Fatal(err)
		}
		selected, err := selectSetupForToken(token, extra, nil)
		if err != nil {
			t.Fatal(err)
		}
		merged := slices.DeleteFunc(old, func(sc slotConfig) bool {
			return slices.ContainsFunc(selected, func(next slotConfig) bool { return next.Slot == sc.Slot })
		})
		merged = append(merged, selected...)
		if err := checkSetupLayout(merged); err != nil {
			t.Fatalf("FIPS=%v: hardware fixture conflicts with automatic profile: %v", fips, err)
		}
	}
}
