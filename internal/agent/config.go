package agent

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"

	"filippo.io/yubikey-agent/internal/pqwire"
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
	Emoji              string
	Purpose            SlotPurpose
	SkipTouch          bool
	pinPolicy          piv.PINPolicy
	touchPolicy        piv.TouchPolicy
	PostQuantum        PostQuantumRole
	PairedSlot         piv.Slot
	KEMCurve           string
	SignatureAlgorithm string
	Provider           string
}

func validPQPINPolicy(p piv.PINPolicy) bool {
	return p == piv.PINPolicyNever || p == piv.PINPolicyOnce || p == piv.PINPolicyAlways
}

func validPQTouchPolicy(t piv.TouchPolicy) bool {
	return t == piv.TouchPolicyNever || t == piv.TouchPolicyAlways || t == piv.TouchPolicyCached
}

func (sc slotConfig) isSplit() bool { return sc.Provider == "split" }

func (sc slotConfig) isPaired() bool {
	return sc.PairedSlot.Key != 0
}

func (sc slotConfig) componentOnly() bool {
	return sc.isPaired() && sc.PostQuantum == PostQuantumClassical
}

type configFile struct {
	Identities  []identityConfig `yaml:"identities"`
	Attestation bool             `yaml:"attestation"`
}

type identityConfig struct {
	Name        *string `yaml:"name"`
	Emoji       string  `yaml:"emoji,omitempty"`
	Algorithm   string  `yaml:"algorithm"`
	PIVSlot     string  `yaml:"piv-slot"`
	PQSlot      string  `yaml:"pq-slot"`
	SkipTouch   bool    `yaml:"skip-touch"`
	PINPolicy   string  `yaml:"pin-policy"`
	TouchPolicy string  `yaml:"touch-policy"`
	Requires    string  `yaml:"requires,omitempty"`
}

type parsedConfig struct {
	Slots         []slotConfig
	AutoPQ        []int // Indices in Slots eligible for automatic on-token placement.
	Attestation   bool
	ExplicitSlots bool
	conditional   []identityConfig
}

func (id identityConfig) slots() ([]slotConfig, error) {
	if len(id.Emoji) > 32 {
		return nil, errors.New("emoji must be at most 32 bytes")
	}
	for _, r := range id.Emoji {
		if r < 0x20 || r == 0x7f {
			return nil, errors.New("emoji must not contain ASCII control characters")
		}
	}
	sc := slotConfig{Purpose: PurposeSignature, Provider: "legacy", SkipTouch: id.SkipTouch}
	if id.PINPolicy != "" {
		var err error
		sc.pinPolicy, err = parsePINPolicy(id.PINPolicy)
		if err != nil {
			return nil, fmt.Errorf("invalid pin-policy: %w", err)
		}
	}
	if id.TouchPolicy != "" {
		var err error
		sc.touchPolicy, err = parseTouchPolicy(id.TouchPolicy)
		if err != nil {
			return nil, fmt.Errorf("invalid touch-policy: %w", err)
		}
	}
	if sc.SkipTouch && sc.touchPolicy != 0 && sc.touchPolicy != piv.TouchPolicyNever {
		return nil, errors.New("skip-touch conflicts with touch-policy other than never")
	}
	if sc.touchPolicy == piv.TouchPolicyNever {
		sc.SkipTouch = true
	}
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
	case pqwire.KeyAlgoMLDSA44ED25519, pqwire.KeyAlgoMLDSA87P384, pqwire.KeyAlgoMLKEM768X25519, pqwire.KeyAlgoMLKEM768P384:
		if sc.Slot.Key == 0 {
			return nil, fmt.Errorf("%s requires a classical piv-slot", id.Algorithm)
		}
		switch id.Algorithm {
		case pqwire.KeyAlgoMLDSA44ED25519:
		case pqwire.KeyAlgoMLDSA87P384:
			sc.SignatureAlgorithm = pqwire.KeyAlgoMLDSA87P384
		default:
			sc.Purpose = PurposeEncryption
			switch id.Algorithm {
			case pqwire.KeyAlgoMLKEM768P384:
				sc.KEMCurve = "p384"
			}
		}
		sc.Provider = "split"
	default:
		return nil, fmt.Errorf("unknown identity algorithm %q", id.Algorithm)
	}
	switch {
	case id.Name != nil:
		sc.Name = *id.Name
	default:
		sc.Name = slotName(sc.Slot)
	}
	sc.Emoji = id.Emoji
	if pqSlot.Key != 0 && pqSlot != sc.Slot {
		classical := slotConfig{Slot: sc.Slot, Purpose: sc.Purpose, Provider: "hardware", PostQuantum: PostQuantumClassical,
			PairedSlot: pqSlot, KEMCurve: sc.KEMCurve, SignatureAlgorithm: sc.SignatureAlgorithm, pinPolicy: sc.pinPolicy}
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
	out := parsedConfig{Attestation: cfg.Attestation}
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
		if hardwarePQEnabled && id.PQSlot == "" && supportsAutomaticPQPlacement(id.Algorithm) {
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
		return cfg.forAutomaticPQVersion(yk.Version()), nil
	}
	v := yk.Version()
	if v == (piv.Version{Patch: 1}) {
		if !hardwarePQEnabled {
			return parsedConfig{}, fmt.Errorf("YubiKey reported the development firmware placeholder 0.0.1; see the README for hardware build instructions")
		}
		return parsedConfig{}, fmt.Errorf("YubiKey reported unresolved development firmware version 0.0.1")
	}
	modern := supportsEd25519(v)
	var fips bool
	needsFIPS := slices.ContainsFunc(cfg.conditional, func(id identityConfig) bool {
		return id.Requires == "fips" || id.Requires == "x25519"
	})
	if modern && (needsFIPS || !tokenSupportsNativePQ(v)) {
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
	cfg, err := cfg.expandIdentities(cfg.conditional, func(requirement string) bool {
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
			return hardwarePQCapable(v)
		default:
			return false
		}
	})
	if err != nil {
		return parsedConfig{}, err
	}
	return cfg.forAutomaticPQVersion(v), nil
}

func defaultSlotConfig() []slotConfig {
	return []slotConfig{{Slot: piv.SlotAuthentication, Name: "", Purpose: PurposeSignature}}
}

func defaultSplitSigningSlots() []slotConfig {
	return []slotConfig{{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split"}}
}

// normalizeKEMCurve canonicalizes the default X25519 KEM as "" in memory;
// the on-card manifest encodes that default as enum 0.
func normalizeKEMCurve(curve string) string {
	if curve == "x25519" {
		return ""
	}
	return curve
}

// normalizeSignatureAlgorithm canonicalizes the default Ed25519 + ML-DSA-44
// signing profile as "" in memory; the on-card manifest encodes it as enum 0.
func normalizeSignatureAlgorithm(algorithm string) string {
	if algorithm == pqwire.KeyAlgoMLDSA44ED25519 {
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
			(algorithm == pqwire.KeyAlgoMLDSA44ED25519 || algorithm == pqwire.KeyAlgoMLDSA87P384)
	}
	return algorithm == pqwire.KeyAlgoMLDSA87P384 && sc.Provider == "hardware" && sc.isPaired() &&
		(sc.PostQuantum == PostQuantumPQ || sc.PostQuantum == PostQuantumClassical)
}

func (sc slotConfig) signatureSuite() string {
	if sc.SignatureAlgorithm == "" {
		return pqwire.KeyAlgoMLDSA44ED25519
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
		if sc.Slot == slot {
			return sc, nil
		}
	}
	return slotConfig{Slot: slot, Name: slotName(slot), Purpose: PurposeSignature}, nil
}
