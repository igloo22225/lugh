package main

import (
	"os"
	"path/filepath"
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
		"config_test.yaml",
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
