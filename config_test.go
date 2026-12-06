package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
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
		{"ssh-mldsa87-p384", "    piv-slot: \"9a\"\n", piv.SlotAuthentication, "Authentication", PurposeSignature, "split", KeyAlgoMLDSA87P384, ""},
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
	attestation    *x509.Certificate
	attestationErr error
}

func (c *profileTestToken) AttestationCertificate() (*x509.Certificate, error) {
	return c.attestation, c.attestationErr
}

func TestUnifiedProvisioningProfile(t *testing.T) {
	cfg, err := loadConfig("config_test.yaml")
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
					if !sc.isSplit() {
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

func TestHardwareTestConfigExtendsProfile(t *testing.T) {
	if !hardwarePQEnabled {
		t.Skip("hardware provider is not enabled")
	}
	base, err := loadConfig("config_test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	extra, err := loadConfig("config_test_hardware.yaml")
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
			t.Fatalf("FIPS=%v: hardware fixture conflicts with base profile: %v", fips, err)
		}
	}
}
