package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

func TestConfigRejectsInvalidIdentities(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{"old list schema", "- keyslots:\n  - Authentication:\n    - provider: legacy\n"},
		{"unknown identity field", "identities:\n  - algorithm: ssh-classical\n    piv-slot: \"9a\"\n    extra-slot: \"9c\"\n"},
		{"duplicate physical aliases", "identities:\n  - name: first\n    algorithm: ssh-classical\n    piv-slot: Authentication\n  - name: second\n    algorithm: ecdh-classical\n    piv-slot: \"9a\"\n"},
		{"duplicate socket names", "identities:\n  - name: login\n    algorithm: ssh-classical\n    piv-slot: \"9a\"\n  - name: login\n    algorithm: ecdh-classical\n    piv-slot: \"9d\"\n"},
		{"automatic skips touch", "identities:\n  - algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n    skip-touch: true\n"},
		{"pure KEM with physical slot", "identities:\n  - algorithm: mlkem768\n    piv-slot: \"9d\"\n"},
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
		pure      bool
	}{
		{"ssh-classical", "    piv-slot: \"9a\"\n", piv.SlotAuthentication, "Authentication", PurposeSignature, "legacy", "", "", false},
		{"ssh-mldsa87-p384", "    piv-slot: \"9a\"\n", piv.SlotAuthentication, "Authentication", PurposeSignature, "split", KeyAlgoMLDSA87P384, "", false},
		{"mlkem768", "", piv.Slot{}, "mlkem768", PurposeEncryption, "split", "", "", true},
		{"mlkem768p256", "    piv-slot: \"9d\"\n", piv.SlotKeyManagement, "KeyManagement", PurposeEncryption, "split", "", "p256", false},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.yaml")
			data := "attestation: false\nidentities:\n  - algorithm: " + tc.algorithm + "\n" + tc.placement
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
				sc.KEMCurve != tc.curve || sc.isPureSoftwareKEM() != tc.pure {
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
		"config_default.yaml",
		"config_example.yaml",
		"config_example_hardware.yaml",
		"config_test.yaml",
		"config_test_hardware.yaml",
	} {
		t.Run(path, func(t *testing.T) {
			cfg, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(path, "config_test") {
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
	attestation *x509.Certificate
}

func (c *profileTestToken) AttestationCertificate() (*x509.Certificate, error) {
	return c.attestation, nil
}

func TestUnifiedProvisioningProfile(t *testing.T) {
	cfg, err := loadConfig("config_test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	common := []string{"", "ssh-mldsa87-p384", "login-p384", "ecdh-p384", "age-p256", "pure-mlkem"}
	nonfips := []string{"", "ssh-ed25519", "ssh-mldsa87-p384", "kem", "login-p384", "x25519", "age-p256", "pure-mlkem"}
	pq := nonfips
	if hardwarePQEnabled {
		pq = append(slices.Clone(nonfips), "native-sign", "native-kem", "native-mlkem")
	}
	for _, tc := range []struct {
		name    string
		version piv.Version
		fips    bool
		want    []string
	}{
		{"older", piv.Version{Major: 4, Minor: 3}, false, common},
		{"5.7 non-FIPS", piv.Version{Major: 5, Minor: 7}, false, nonfips},
		{"5.7 FIPS", piv.Version{Major: 5, Minor: 7}, true, []string{"", "ssh-ed25519", "ssh-mldsa44-ed25519", "login-p384", "age-p256", "pure-mlkem"}},
		{"PQ development firmware", piv.Version{Major: 6}, false, pq},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{}
			if tc.fips {
				cert.Extensions = []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 10}}}
			}
			token := &profileTestToken{enrollmentTestToken: enrollmentTestToken{version: tc.version}, attestation: cert}
			slots, err := selectSetupForToken(token, cfg, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := preflightSetup(tc.version, slots, 0, piv.TouchPolicyAlways)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, sc := range plan {
				if sc.componentOnly() {
					continue
				}
				names = append(names, sc.Name)
				if sc.Name == "login-p384" && (!sc.isSplit() || sc.Algorithm != piv.AlgorithmEC384) ||
					sc.Name == "kem" && (!sc.isSplit() || sc.Algorithm != piv.AlgorithmX25519) ||
					sc.Name == "x25519" && (sc.isSplit() || sc.Algorithm != piv.AlgorithmX25519) ||
					sc.Name == "native-kem" && (!sc.isPaired() || sc.Algorithm != algorithmMLKEM768) {
					t.Fatalf("wrong planned agreement for %s: %+v", sc.Name, sc)
				}
			}
			if !slices.Equal(names, tc.want) {
				t.Fatalf("planned identities = %q, want %q", names, tc.want)
			}
		})
	}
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
		pure      bool
		hardware  bool
	}{
		{"ssh-mldsa44-ed25519", "9a", piv.SlotAuthentication, PurposeSignature, "", "", false, true},
		{"ssh-mldsa87-p384", "9a", piv.SlotAuthentication, PurposeSignature, KeyAlgoMLDSA87P384, "", false, false},
		{"mlkem768x25519", "9d", piv.SlotKeyManagement, PurposeEncryption, "", "", false, true},
		{"mlkem768", "", piv.Slot{}, PurposeEncryption, "", "", true, true},
	} {
		for _, version := range []piv.Version{{Major: 5, Minor: 7}, {Major: 6}} {
			name := tc.algorithm + "/5.7"
			if version.Major == 6 {
				name = tc.algorithm + "/6.0"
			}
			t.Run(name, func(t *testing.T) {
				enrollmentTestEnv(t)
				yaml := "identities:\n  - name: selected\n    algorithm: " + tc.algorithm + "\n"
				if tc.pivSlot != "" {
					yaml += "    piv-slot: \"" + tc.pivSlot + "\"\n"
				}
				cfg := loadPlacementConfig(t, yaml)
				token := &enrollmentTestToken{serial: 3030, version: version, infos: map[piv.Slot]piv.KeyInfo{}}
				slots, err := selectSetupForToken(token, cfg, false, func(piv.Slot) (bool, error) { return false, nil })
				if err != nil {
					t.Fatal(err)
				}
				wantHardware := version.Major >= 6 && hardwarePQEnabled && tc.hardware
				if !wantHardware {
					if len(slots) != 1 {
						t.Fatalf("expected one software identity: %+v", slots)
					}
					sc := slots[0]
					if !sc.isSplit() || sc.Slot != tc.slot || sc.Name != "selected" || sc.Purpose != tc.purpose ||
						sc.SignatureAlgorithm != tc.signature || sc.KEMCurve != tc.curve || sc.isPureSoftwareKEM() != tc.pure {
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
				if pq.Provider != "hardware" || pq.Name != "selected" || pq.Purpose != tc.purpose {
					t.Fatalf("missing hardware PQ identity: %+v", slots)
				}
				if tc.purpose == PurposeSignature {
					if pq.Slot != piv.SlotSignature {
						t.Fatalf("fresh signing must prefer 9c: %+v", slots)
					}
				} else {
					want := piv.SlotCardAuthentication
					if tc.pure {
						want = piv.SlotKeyManagement
					}
					if pq.Slot != want {
						t.Fatalf("KEM selected wrong non-retired slot: %+v", slots)
					}
				}
				if tc.pure {
					if len(slots) != 1 || pq.PairedSlot != (piv.Slot{}) {
						t.Fatalf("pure KEM acquired a classical component: %+v", slots)
					}
				} else if len(slots) != 2 || classical.Provider != "hardware" || classical.Slot != tc.slot ||
					classical.PairedSlot != pq.Slot || pq.PairedSlot != classical.Slot {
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
			slots, err := selectSetupForToken(token, cfg, false, func(slot piv.Slot) (bool, error) { return occupied[slot.Key], nil })
			if err != nil {
				t.Fatal(err)
			}
			var selected slotConfig
			for _, sc := range slots {
				if sc.Name == "selected" && !sc.componentOnly() {
					selected = sc
				}
			}
			if tc.want == (piv.Slot{}) || !hardwarePQEnabled {
				if !selected.isSplit() || selected.Slot != piv.SlotAuthentication {
					t.Fatalf("expected software placement: %+v", slots)
				}
			} else if selected.Provider != "hardware" || selected.Slot != tc.want ||
				occupied[selected.Slot.Key] || selected.PairedSlot != piv.SlotAuthentication {
				t.Fatalf("used a reserved or unexpected PQ slot: %+v", slots)
			}
			if tc.extraIdentity != "" {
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
		slots, err := selectSetupForToken(token, cfg, false, func(piv.Slot) (bool, error) {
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

func TestAutomaticPQPreservesSplitEnrollment(t *testing.T) {
	enrollmentTestEnv(t)
	token, _, inputs := enrollmentFixture(t, 3033)
	token.version = piv.Version{Major: 6}
	yaml := "identities:\n  - name: login\n    algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n"
	cfg := loadPlacementConfig(t, yaml)
	publishTestEnrollment(t, token, token.serial, cfg.Slots, inputs)
	before := token.writes
	selected, err := selectSetupForToken(token, cfg, false, func(slot piv.Slot) (bool, error) {
		_, ok := token.infos[slot]
		return ok, nil
	})
	if err != nil || !reflect.DeepEqual(selected, cfg.Slots) {
		t.Fatalf("setup migrated a software enrollment: %+v, %v", selected, err)
	}
	online, err := resolveRuntimeSlots(token, cfg)
	if err != nil || !reflect.DeepEqual(online, cfg.Slots) {
		t.Fatalf("online changed a software enrollment: %+v, %v", online, err)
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
	yaml := "identities:\n  - name: login\n    algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n"
	explicit := loadPlacementConfig(t, yaml+"    pq-slot: \"83\"\n")
	base, _, store := reconcileSignFixture(t)
	card := &setupObjectTestToken{reconcileTestToken: *base, objects: make(map[uint32][]byte)}
	card.version = piv.Version{Major: 6}
	public, err := store.Keys[0].publicKey()
	if err != nil {
		t.Fatal(err)
	}
	composite := public.(*compositePublicKey)
	classical := card.infos[piv.SlotAuthentication]
	classical.TouchPolicy = piv.TouchPolicyNever
	card.infos[piv.SlotAuthentication] = classical
	pq, _ := piv.RetiredKeyManagementSlot(0x83)
	card.infos[pq] = reconcileInfo(composite.pq, algorithmMLDSA44)
	pins, err := makeEnrollmentPins(card, card.serial, explicit.Slots, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	before := maps.Clone(card.objects)
	cfg := loadPlacementConfig(t, yaml)
	selected, err := selectSetupForToken(card, cfg, false, func(piv.Slot) (bool, error) { return true, nil })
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
	changed := bytes.Clone(composite.classical.(ed25519.PublicKey))
	changed[0] ^= 0x80
	classical.PublicKey = ed25519.PublicKey(changed)
	card.infos[piv.SlotAuthentication] = classical
	if _, err := resolveRuntimeSlots(card, cfg); err == nil {
		t.Fatal("accepted a hardware pair whose classical key no longer matches its pins")
	}
	if !reflect.DeepEqual(card.objects, before) {
		t.Fatal("resolution changed card objects")
	}
}
