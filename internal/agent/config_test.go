package agent

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
)

func TestLoadCLIConfig(t *testing.T) {
	home, xdg := t.TempDir(), t.TempDir()
	t.Setenv("HOME", home)
	write := func(path, data string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}

	fallback := filepath.Join(home, ".config", "lugh", "config.yaml")
	write(fallback, "attestation: true\n")
	for _, dir := range []string{"", "relative"} {
		t.Setenv("XDG_CONFIG_HOME", dir)
		cfg, loaded, err := loadCLIConfig("", false)
		if err != nil || !loaded || !cfg.Attestation {
			t.Fatalf("HOME config not loaded for XDG %q: %v", dir, err)
		}
	}

	t.Setenv("XDG_CONFIG_HOME", xdg)
	path := filepath.Join(xdg, "lugh", "config.yaml")
	if _, loaded, err := loadCLIConfig("", false); err != nil || loaded {
		t.Fatalf("missing XDG config: loaded=%t, err=%v", loaded, err)
	}
	if _, _, err := loadCLIConfig(path, true); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing explicit config: %v", err)
	}

	write(path, `identities:
  - name: login
    algorithm: ssh-classical
    piv-slot: "9a"
`)
	cfg, loaded, err := loadCLIConfig("", false)
	if err != nil || !loaded || !cfg.ExplicitSlots || cfg.Attestation ||
		len(cfg.Slots) != 1 || cfg.Slots[0].Name != "login" {
		t.Fatalf("XDG identities: %+v, %v", cfg, err)
	}

	write(path, "identities: [\n")
	if _, _, err := loadCLIConfig("", false); err == nil {
		t.Fatal("ignored malformed XDG config")
	}
	if _, loaded, err := loadCLIConfig("", true); err != nil || loaded {
		t.Fatalf("-config=: loaded=%t, err=%v", loaded, err)
	}
	cfg, loaded, err = loadCLIConfig(fallback, true)
	if err != nil || !loaded || !cfg.Attestation {
		t.Fatalf("explicit config did not override XDG: %v", err)
	}
}

func TestConfigRejectsInvalidIdentities(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{"old list schema", "- keyslots:\n  - Authentication:\n    - provider: legacy\n"},
		{"unknown identity field", "identities:\n  - algorithm: ssh-classical\n    piv-slot: \"9a\"\n    extra-slot: \"9c\"\n"},
		{"duplicate physical aliases", "identities:\n  - name: first\n    algorithm: ssh-classical\n    piv-slot: Authentication\n  - name: second\n    algorithm: ecdh-classical\n    piv-slot: \"9a\"\n"},
		{"duplicate socket names", "identities:\n  - name: login\n    algorithm: ssh-classical\n    piv-slot: \"9a\"\n  - name: login\n    algorithm: ecdh-classical\n    piv-slot: \"9d\"\n"},
		{"unsupported algorithm", "identities:\n  - algorithm: mlkem768\n    piv-slot: \"9d\"\n"},
		{"P-384 without opt-in", "identities:\n  - algorithm: ecdsa-sha2-nistp384\n    piv-slot: \"9a\"\n"},
		{"conditional P-384 without opt-in", "identities:\n  - algorithm: ecdsa-sha2-nistp384\n    piv-slot: \"9a\"\n    requires: pre57\n"},
		{"opt-in on hybrid", "identities:\n  - algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n    allow-non-pq: true\n"},
		{"P-384 with PQ slot", "identities:\n  - algorithm: ecdsa-sha2-nistp384\n    piv-slot: \"9a\"\n    pq-slot: \"9c\"\n    allow-non-pq: true\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(path); err == nil {
				t.Fatalf("accepted invalid configuration:\n%s", tc.yaml)
			} else if tc.name == "P-384 with PQ slot" && !strings.Contains(err.Error(), fmt.Sprintf(msgConfigClassicalSlotRequired, ssh.KeyAlgoECDSA384)) {
				t.Fatalf("expected classical slot error, got: %v", err)
			}
		})
	}
}

func TestConfigHardwarePQSlotRequiresHardwareBuild(t *testing.T) {
	if hardwarePQEnabled {
		t.Skip("software build only")
	}
	path := filepath.Join(t.TempDir(), "agent.yaml")
	data := "identities:\n  - algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n    pq-slot: \"9c\"\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); !errors.Is(err, errHardwareBuildRequired) {
		t.Fatalf("expected hardware build error, got: %v", err)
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
				if err == nil {
					t.Fatalf("accepted invalid emoji %q", tc.emoji)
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
		{"ecdsa-sha2-nistp384", "    piv-slot: \"9a\"\n    allow-non-pq: true\n", piv.SlotAuthentication, "Authentication", PurposeSignature, "legacy", ssh.KeyAlgoECDSA384, ""},
		{"ssh-mldsa87-p384", "    piv-slot: \"9a\"\n", piv.SlotAuthentication, "Authentication", PurposeSignature, "split", pqwire.KeyAlgoMLDSA87P384, ""},
		{"mlkem768x25519", "    piv-slot: \"9d\"\n", piv.SlotKeyManagement, "KeyManagement", PurposeEncryption, "split", "", ""},
		{"mlkem768p256", "    piv-slot: \"9d\"\n", piv.SlotKeyManagement, "KeyManagement", PurposeEncryption, "split", "", "p256"},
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
			if sc.isClassicalP384() != (tc.algorithm == ssh.KeyAlgoECDSA384) {
				t.Fatalf("identity %s has unexpected classical P-384 classification", tc.algorithm)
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
		plan, err := preflightSetup(piv.Version{Major: 6}, cfg.Slots)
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
		"../../config_example_upstream.yaml",
	} {
		t.Run(path, func(t *testing.T) {
			if _, err := loadConfig(path); err != nil {
				t.Fatal(err)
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

func TestConfigDeviceRequirements(t *testing.T) {
	cfg := loadPlacementConfig(t, `identities:
  - name: pre57-sign
    algorithm: ssh-mldsa87-p384
    piv-slot: "9a"
    requires: pre57
  - name: ed25519-sign
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9a"
    requires: ed25519
  - name: x25519-kem
    algorithm: mlkem768x25519
    piv-slot: "9d"
    requires: x25519
  - name: fips-kem
    algorithm: mlkem768p384
    piv-slot: "9d"
    requires: fips
  - name: native-sign
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "8d"
    pq-slot: "8e"
    requires: native-pq
`)
	for _, tc := range []struct {
		name    string
		version piv.Version
		fips    bool
		want    []string
	}{
		{"pre-5.7", piv.Version{Major: 5, Minor: 4}, false, []string{"pre57-sign"}},
		{"5.7 non-FIPS", piv.Version{Major: 5, Minor: 7}, false, []string{"ed25519-sign", "x25519-kem"}},
		{"5.7 FIPS", piv.Version{Major: 5, Minor: 7}, true, []string{"ed25519-sign", "fips-kem"}},
		{"firmware 6 non-FIPS", piv.Version{Major: 6}, false, []string{"ed25519-sign", "x25519-kem", "native-sign"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{}
			if tc.fips {
				cert.Extensions = []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 10}}}
			}
			token := &profileTestToken{enrollmentTestToken: enrollmentTestToken{serial: 3010, version: tc.version}, attestation: cert}
			slots, err := selectSetupForToken(token, cfg, func(piv.Slot) (bool, error) { return false, nil })
			if tc.version.Major >= 6 && !hardwarePQEnabled {
				if err == nil {
					t.Fatal("stock build accepted firmware 6 software identities")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			plan, err := preflightSetup(tc.version, slots)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, sc := range plan {
				if !sc.componentOnly() {
					names = append(names, sc.Name)
				}
			}
			if !slices.Equal(names, tc.want) {
				t.Fatalf("planned identities = %q, want %q", names, tc.want)
			}
		})
	}
	t.Run("before 4.3 skips attestation", func(t *testing.T) {
		legacyCfg := loadPlacementConfig(t, `identities:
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
		slots, err := selectSetupForToken(token, legacyCfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(slots) != 2 || slots[0].Name != "legacy" || slots[1].Name != "unconditional" {
			t.Fatalf("selected identities: %+v", slots)
		}
	})
	t.Run("5.7 only needs attestation for FIPS-dependent requirements", func(t *testing.T) {
		token := &profileTestToken{
			enrollmentTestToken: enrollmentTestToken{version: piv.Version{Major: 5, Minor: 7, Patch: 4}},
			attestationErr:      errors.New("attestation unavailable"),
		}
		for _, requirement := range []string{"ed25519", "fips", "x25519"} {
			cfg := loadPlacementConfig(t, "identities:\n  - algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n    requires: "+requirement+"\n")
			resolved, err := cfg.forDevice(token)
			if requirement == "ed25519" {
				if err != nil || len(resolved.Slots) != 1 {
					t.Fatalf("ed25519 without attestation: %+v, %v", resolved, err)
				}
			} else if !errors.Is(err, token.attestationErr) {
				t.Fatalf("%s without attestation: got %v, want attestation error", requirement, err)
			}
		}
	})
	t.Run("native-pq skips attestation", func(t *testing.T) {
		nativeCfg := loadPlacementConfig(t, "identities:\n  - algorithm: ssh-classical\n    piv-slot: \"9a\"\n    requires: native-pq\n")
		token := &profileTestToken{
			enrollmentTestToken: enrollmentTestToken{version: piv.Version{Major: 6}},
			attestationErr:      errors.New("attestation unavailable"),
		}
		slots, err := nativeCfg.forDevice(token)
		if hardwarePQEnabled {
			if err != nil || len(slots.Slots) != 1 {
				t.Fatalf("native requirement depended on attestation: %+v, %v", slots, err)
			}
		} else if err == nil || errors.Is(err, token.attestationErr) {
			t.Fatalf("stock native requirement failed unexpectedly: %v", err)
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
		{"mlkem768p256", "9d", piv.SlotKeyManagement, PurposeEncryption, "", "p256"},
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
					if err == nil {
						t.Fatal("stock build accepted software PQ on firmware 6")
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
				plan, err := preflightSetup(version, slots)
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
				if len(slots) != 2 || pq.Provider != "hardware" || pq.Name != "selected" || pq.Emoji != "🛡️" || pq.Purpose != tc.purpose ||
					classical.Provider != "hardware" || classical.Slot != tc.slot || pq.Slot == tc.slot ||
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
		wantErr       bool
	}{
		{"configured 9c", "  - name: other\n    algorithm: ssh-classical\n    piv-slot: \"9c\"\n", nil, false},
		{"occupied classical component", "", []uint32{0x9a}, true},
		{"retired fallback", "", []uint32{0x9c, 0x9d, 0x9e}, false},
		{"no free slots", "", []uint32{0x9c, 0x9d, 0x9e, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95}, true},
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
			if !hardwarePQEnabled || tc.wantErr {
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
			if selected.Provider != "hardware" || selected.Slot == piv.SlotAuthentication ||
				occupied[selected.Slot.Key] || selected.PairedSlot != piv.SlotAuthentication ||
				(tc.extraIdentity != "" && selected.Slot == piv.SlotSignature) {
				t.Fatalf("used a reserved or unexpected PQ slot: %+v", slots)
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
			t.Fatalf("selected hardware without proving slots empty: %+v", slots)
		}
	})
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
	card.version = piv.Version{Major: 5, Minor: 7}
	if slots, err := selectSetupForToken(card, cfg, nil); err != nil || !reflect.DeepEqual(slots, explicit.Slots) {
		t.Fatalf("firmware change discarded saved hardware placement: %+v, %v", slots, err)
	}
	card.version = piv.Version{Major: 6}
	online, err := resolveRuntimeSlots(card, cfg)
	if err != nil || !reflect.DeepEqual(online, explicit.Slots) {
		t.Fatalf("online ignored hardware pair pins: %+v, %v", online, err)
	}
	offline, err := offlineRuntimeSlots(cfg)
	if err != nil || !reflect.DeepEqual(offline, cfg.Slots) {
		t.Fatalf("offline ignored configured fallback: %+v, %v", offline, err)
	}

	newSuite := strings.Replace(yaml, "ssh-mldsa44-ed25519", "ssh-mldsa87-p384", 1)
	rekey := loadPlacementConfig(t, newSuite)
	conflicting := loadPlacementConfig(t, newSuite+"  - name: other\n    algorithm: ssh-mldsa87-p384\n    piv-slot: \"83\"\n")
	occupied := func(piv.Slot) (bool, error) { return true, nil }
	if _, err := selectSetupForToken(card, conflicting, occupied); err == nil || !strings.Contains(err.Error(), "slot 83 is already the PQ half") {
		t.Fatalf("setup did not explain the conflict with the saved PQ slot: %v", err)
	}
	selected, err = selectSetupForToken(card, rekey, occupied)
	if err != nil {
		t.Fatalf("setup rejected a same-slot algorithm change: %v", err)
	}
	prepared, err := preflightSetup(card.version, selected)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planSetupReconciliation(card, card.serial, prepared, pins, nil)
	if err != nil || len(plan.changes) != 2 || !plan.changes[0].replace || !plan.changes[1].replace {
		t.Fatalf("setup did not plan a replacement of both halves: %+v, %v", plan.changes, err)
	}
	if _, err := resolveRuntimeSlots(card, rekey); err == nil {
		t.Fatal("runtime accepted the old keys for the requested new algorithm")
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

func TestSavedAutoPQMatchesNISTProfiles(t *testing.T) {
	sign := newCompositeP384TestFixture(t).pub
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{7}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	agreement := func(curve ecdh.Curve, size int) []byte {
		t.Helper()
		classical := testKEMPrivateKey(t, curve, size, 8)
		pub, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), classical.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		return pub.Marshal()
	}
	for _, tc := range []struct {
		base slotConfig
		wire []byte
	}{
		{slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}, sign.Marshal()},
		{slotConfig{Slot: piv.SlotKeyManagement, Purpose: PurposeEncryption, KEMCurve: "p256"}, agreement(ecdh.P256(), 32)},
		{slotConfig{Slot: piv.SlotKeyManagement, Purpose: PurposeEncryption, KEMCurve: "p384"}, agreement(ecdh.P384(), 48)},
	} {
		pq := slotConfig{Slot: piv.SlotSignature, Purpose: tc.base.Purpose, Provider: "hardware", PostQuantum: PostQuantumPQ, PairedSlot: tc.base.Slot}
		pins := &enrollmentPins{Slots: []enrollmentSlot{{Public: tc.wire}}}
		if got, err := savedAutoPQ(tc.base, []slotConfig{pq}, pins, false); err != nil || got.Slot != pq.Slot {
			t.Fatalf("saved %s profile not reused: %+v, %v", tc.base.pqSuite(), got, err)
		}
		wrong := tc.base
		wrong.SignatureAlgorithm, wrong.KEMCurve = "", ""
		if tc.base.KEMCurve == "p256" {
			wrong.KEMCurve = "p384"
		}
		if _, err := savedAutoPQ(wrong, []slotConfig{pq}, pins, false); err == nil {
			t.Fatalf("accepted a saved %s pair for %s", tc.base.pqSuite(), wrong.pqSuite())
		}
	}
}
