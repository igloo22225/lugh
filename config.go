package main

import (
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/go-piv/piv-go/v2/piv"
	"gopkg.in/yaml.v3"
)

type SlotPurpose string

const (
	PurposeSignature  SlotPurpose = "signature"
	PurposeEncryption SlotPurpose = "encryption"
)

type PostQuantumRole string

const (
	PostQuantumPQ        PostQuantumRole = "pq"
	PostQuantumClassical PostQuantumRole = "classical"
)

var slotNames = map[string]piv.Slot{
	"Authentication":     piv.SlotAuthentication,
	"Signature":          piv.SlotSignature,
	"KeyManagement":      piv.SlotKeyManagement,
	"CardAuthentication": piv.SlotCardAuthentication,
}

func lookupSlot(name string) (piv.Slot, bool) {
	if slot, ok := slotNames[name]; ok {
		return slot, true
	}
	id, err := strconv.ParseUint(name, 16, 32)
	if err != nil {
		return piv.Slot{}, false
	}
	for _, slot := range slotNames {
		if slot.Key == uint32(id) {
			return slot, true
		}
	}
	return piv.RetiredKeyManagementSlot(uint32(id))
}

type slotConfig struct {
	Slot               piv.Slot
	Name               string
	Purpose            SlotPurpose
	SkipTouch          bool
	PostQuantum        PostQuantumRole
	PairedSlot         piv.Slot
	KEMCurve           string
	SignatureAlgorithm string
	Provider           string
}

func (sc slotConfig) isSplit() bool { return sc.Provider == "split" }

func (sc slotConfig) isPureSoftwareKEM() bool {
	return sc.isSplit() && sc.Purpose == PurposeEncryption && sc.PostQuantum == PostQuantumPQ
}

func (sc slotConfig) isPaired() bool {
	return sc.PairedSlot.Key != 0
}

func (sc slotConfig) componentOnly() bool {
	return sc.isPaired() && sc.PostQuantum == PostQuantumClassical
}

type configFile struct {
	Identities  []identityConfig `yaml:"identities"`
	AutoPQ      *bool            `yaml:"auto-pq,omitempty"`
	Attestation bool             `yaml:"attestation"`
}

type identityConfig struct {
	Name      *string `yaml:"name"`
	Algorithm string  `yaml:"algorithm"`
	PIVSlot   string  `yaml:"piv-slot"`
	PQSlot    string  `yaml:"pq-slot"`
	SkipTouch bool    `yaml:"skip-touch"`
	Requires  string  `yaml:"requires,omitempty"`
}

type parsedConfig struct {
	Slots         []slotConfig
	AutoPQ        []int // Indices in Slots eligible for automatic on-token placement.
	Attestation   bool
	ExplicitSlots bool
	conditional   []identityConfig
	autoPQ        bool
}

func (id identityConfig) slots() ([]slotConfig, error) {
	sc := slotConfig{Purpose: PurposeSignature, Provider: "legacy", SkipTouch: id.SkipTouch}
	if id.PIVSlot != "" {
		var ok bool
		sc.Slot, ok = lookupSlot(id.PIVSlot)
		if !ok {
			return nil, fmt.Errorf("invalid piv-slot %q (use 9a/9c/9d/9e or a retired slot 82–95)", id.PIVSlot)
		}
	}
	var pqSlot piv.Slot
	if id.PQSlot != "" {
		var ok bool
		pqSlot, ok = lookupSlot(id.PQSlot)
		if !ok {
			return nil, fmt.Errorf("invalid pq-slot %q (use 9a/9c/9d/9e or a retired slot 82–95)", id.PQSlot)
		}
	}
	if pqSlot.Key != 0 && pqSlot == sc.Slot {
		return nil, fmt.Errorf("piv-slot and pq-slot must refer to different slots")
	}
	switch id.Algorithm {
	case "ssh-classical", "ecdh-classical":
		if id.Algorithm == "ecdh-classical" {
			sc.Purpose = PurposeEncryption
		}
		if sc.Slot.Key == 0 || pqSlot.Key != 0 {
			return nil, fmt.Errorf("%s requires a piv-slot and no PQ key", id.Algorithm)
		}
	case KeyAlgoMLKEM768:
		if sc.Slot.Key != 0 {
			return nil, fmt.Errorf("%s cannot have a classical piv-slot", id.Algorithm)
		}
		sc.Purpose, sc.PostQuantum = PurposeEncryption, PostQuantumPQ
		if pqSlot.Key == 0 {
			sc.Provider = "split"
		} else {
			sc.Slot, sc.Provider = pqSlot, "hardware"
		}
	case KeyAlgoMLDSA44ED25519, KeyAlgoMLDSA87P384, KeyAlgoMLKEM768X25519, KeyAlgoMLKEM768P256, KeyAlgoMLKEM768P384:
		if sc.Slot.Key == 0 {
			return nil, fmt.Errorf("%s requires a classical piv-slot", id.Algorithm)
		}
		switch id.Algorithm {
		case KeyAlgoMLDSA44ED25519:
		case KeyAlgoMLDSA87P384:
			sc.SignatureAlgorithm = KeyAlgoMLDSA87P384
		default:
			sc.Purpose = PurposeEncryption
			switch id.Algorithm {
			case KeyAlgoMLKEM768P256:
				sc.KEMCurve = "p256"
			case KeyAlgoMLKEM768P384:
				sc.KEMCurve = "p384"
			}
		}
		sc.Provider = "split"
		if pqSlot.Key != 0 && id.Algorithm == KeyAlgoMLKEM768P256 {
			return nil, fmt.Errorf("%s does not support an explicit on-token pq-slot", id.Algorithm)
		}
	default:
		return nil, fmt.Errorf("unknown identity algorithm %q", id.Algorithm)
	}
	if sc.SkipTouch && (sc.isSplit() || pqSlot.Key != 0) {
		return nil, fmt.Errorf("skip-touch is only supported for classical identities")
	}
	switch {
	case id.Name != nil:
		sc.Name = *id.Name
	case id.Algorithm == KeyAlgoMLKEM768:
		sc.Name = KeyAlgoMLKEM768
	default:
		sc.Name = slotName(sc.Slot)
	}
	if pqSlot.Key != 0 && pqSlot != sc.Slot {
		classical := slotConfig{Slot: sc.Slot, Purpose: sc.Purpose, Provider: "hardware", PostQuantum: PostQuantumClassical,
			PairedSlot: pqSlot, KEMCurve: sc.KEMCurve, SignatureAlgorithm: sc.SignatureAlgorithm}
		sc.Slot, sc.PairedSlot = pqSlot, classical.Slot
		sc.Provider, sc.PostQuantum = "hardware", PostQuantumPQ
		return []slotConfig{classical, sc}, nil
	}
	return []slotConfig{sc}, nil
}

func loadConfig(path string) (parsedConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return parsedConfig{}, fmt.Errorf("failed to read config file: %w", err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var cfg configFile
	if err := dec.Decode(&cfg); err != nil && err != io.EOF {
		return parsedConfig{}, fmt.Errorf("failed to parse config file: use a YAML mapping with an identities list: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return parsedConfig{}, fmt.Errorf("expected a single YAML configuration document")
	}
	autoPQ := cfg.AutoPQ == nil || *cfg.AutoPQ
	out := parsedConfig{Attestation: cfg.Attestation, autoPQ: autoPQ}
	if len(cfg.Identities) == 0 {
		out.Slots = defaultSlotConfig()
		return out, nil
	}
	for _, id := range cfg.Identities {
		switch id.Requires {
		case "":
		case "pre57", "ed25519", "x25519", "fips", "native-pq":
			out.conditional = cfg.Identities
		default:
			return parsedConfig{}, fmt.Errorf("unknown identity requirement %q", id.Requires)
		}
	}
	out.ExplicitSlots = true
	if out.conditional != nil {
		return out, nil
	}
	return out.expandIdentities(cfg.Identities, nil)
}

func (cfg parsedConfig) expandIdentities(identities []identityConfig, enabled func(string) bool) (parsedConfig, error) {
	cfg.conditional = nil
	for i, id := range identities {
		if enabled != nil && !enabled(id.Requires) {
			continue
		}
		if id.PQSlot != "" && !hardwarePQEnabled {
			return parsedConfig{}, fmt.Errorf("identity %d: %w", i+1, errHardwareBuildRequired)
		}
		slots, err := id.slots()
		if err != nil {
			return parsedConfig{}, fmt.Errorf("identity %d: %w", i+1, err)
		}
		if cfg.autoPQ && hardwarePQEnabled && id.PQSlot == "" && supportsAutomaticPQPlacement(id.Algorithm) {
			cfg.AutoPQ = append(cfg.AutoPQ, len(cfg.Slots))
		}
		cfg.Slots = append(cfg.Slots, slots...)
	}
	if len(cfg.Slots) == 0 {
		return parsedConfig{}, fmt.Errorf("no configured identities match the connected YubiKey")
	}
	if err := checkSetupLayout(cfg.Slots); err != nil {
		return parsedConfig{}, fmt.Errorf("identities: %w", err)
	}
	return cfg, nil
}

func (cfg parsedConfig) forDevice(yk runtimeToken) (parsedConfig, error) {
	if cfg.conditional == nil {
		return cfg, nil
	}
	v := yk.Version()
	if v == (piv.Version{Patch: 1}) {
		if !hardwarePQEnabled {
			return parsedConfig{}, fmt.Errorf("YubiKey reported the development firmware placeholder 0.0.1; rebuild with make hardware")
		}
		return parsedConfig{}, fmt.Errorf("YubiKey reported unresolved development firmware version 0.0.1")
	}
	if !supportsSlotAttestation(v) {
		return parsedConfig{}, fmt.Errorf("conditional identities require YubiKey firmware 4.3 or later; the connected device reported %d.%d.%d", v.Major, v.Minor, v.Patch)
	}
	modern := supportsEd25519(v)
	var fips bool
	if modern {
		token, ok := yk.(interface {
			AttestationCertificate() (*x509.Certificate, error)
		})
		if !ok {
			return parsedConfig{}, fmt.Errorf("conditional identities require device model information")
		}
		cert, err := token.AttestationCertificate()
		if err != nil {
			return parsedConfig{}, fmt.Errorf("checking device model for conditional identities: %w", err)
		}
		if cert == nil {
			return parsedConfig{}, fmt.Errorf("conditional identities require the device attestation certificate")
		}
		fips = hasFIPSAttestation(cert)
	}
	return cfg.expandIdentities(cfg.conditional, func(requirement string) bool {
		switch requirement {
		case "":
			return true
		case "pre57":
			return !modern
		case "ed25519":
			return modern
		case "x25519":
			return modern && !fips
		case "fips":
			return modern && fips
		case "native-pq":
			return hardwarePQEnabled && v.Major >= 6 && !fips
		default:
			return false
		}
	})
}

func defaultSlotConfig() []slotConfig {
	return []slotConfig{{Slot: piv.SlotAuthentication, Name: "", Purpose: PurposeSignature}}
}

func defaultSplitSigningSlots() []slotConfig {
	return []slotConfig{{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split"}}
}

func normalizeKEMCurve(curve string) string {
	if curve == "x25519" {
		return ""
	}
	return curve
}

func normalizeSignatureAlgorithm(algorithm string) string {
	if algorithm == KeyAlgoMLDSA44ED25519 {
		return ""
	}
	return algorithm
}

func (sc slotConfig) validSignatureProfile(algorithm string) bool {
	if algorithm == "" {
		return true
	}
	if sc.Purpose != PurposeSignature {
		return false
	}
	if sc.isSplit() {
		return sc.PostQuantum == "" && !sc.isPaired() &&
			(algorithm == KeyAlgoMLDSA44ED25519 || algorithm == KeyAlgoMLDSA87P384)
	}
	return algorithm == KeyAlgoMLDSA87P384 && sc.Provider == "hardware" && sc.isPaired() &&
		(sc.PostQuantum == PostQuantumPQ || sc.PostQuantum == PostQuantumClassical)
}

func (sc slotConfig) signatureSuite() string {
	if sc.SignatureAlgorithm == "" {
		return KeyAlgoMLDSA44ED25519
	}
	return sc.SignatureAlgorithm
}

func socketPathForSlot(basePath string, sc slotConfig) string {
	if sc.Name == "" {
		return basePath
	}
	return basePath + "-" + sc.Name
}

func slotName(slot piv.Slot) string {
	for name, candidate := range slotNames {
		if slot == candidate {
			return name
		}
	}
	return slot.String()
}

func slotDisplayName(sc slotConfig) string {
	if sc.isPureSoftwareKEM() {
		if sc.Name == "" {
			return "Software ML-KEM-768"
		}
		return fmt.Sprintf("Software ML-KEM-768 / %s", sc.Name)
	}
	for name, s := range slotNames {
		if s == sc.Slot {
			if sc.Name != "" && sc.Name != name {
				return fmt.Sprintf("%s / %s", name, sc.Name)
			}
			return name
		}
	}
	hex := sc.Slot.String()
	if sc.Name != "" {
		return fmt.Sprintf("Retired(%s) / %s", hex, sc.Name)
	}
	return fmt.Sprintf("Retired(%s)", hex)
}

func slotForSetup(name string, slots []slotConfig) (slotConfig, error) {
	slot, ok := lookupSlot(name)
	if !ok {
		return slotConfig{}, fmt.Errorf("unknown slot name %q (use a named slot, standard hex ID 9a/9c/9d/9e, or retired slot hex ID 82-95)", name)
	}
	for _, sc := range slots {
		if sc.Slot == slot && !sc.isPureSoftwareKEM() {
			return sc, nil
		}
	}
	return slotConfig{Slot: slot, Name: slotName(slot), Purpose: PurposeSignature}, nil
}
