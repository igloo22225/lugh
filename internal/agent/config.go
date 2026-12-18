package agent

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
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

func lookupSlotID(id uint32) (piv.Slot, bool) {
	for _, slot := range slotNames {
		if slot.Key == id {
			return slot, true
		}
	}
	return piv.RetiredKeyManagementSlot(id)
}

func lookupSlot(name string) (piv.Slot, bool) {
	if slot, ok := slotNames[name]; ok {
		return slot, true
	}
	id, err := strconv.ParseUint(name, 16, 32)
	if err != nil {
		return piv.Slot{}, false
	}
	return lookupSlotID(uint32(id))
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

func (sc slotConfig) isClassicalP384() bool {
	return sc.Provider == "legacy" && sc.Purpose == PurposeSignature &&
		sc.PostQuantum == "" && !sc.isPaired() &&
		sc.SignatureAlgorithm == ssh.KeyAlgoECDSA384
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
	AllowNonPQ  bool    `yaml:"allow-non-pq,omitempty"`
	Requires    string  `yaml:"requires,omitempty"`
}

type parsedConfig struct {
	Slots         []slotConfig
	AutoPQ        []int // Indices in Slots eligible for automatic on-token placement.
	Attestation   bool
	ExplicitSlots bool
	conditional   []identityConfig
}

func (id identityConfig) validateNonPQOptIn() error {
	if id.Algorithm == ssh.KeyAlgoECDSA384 && !id.AllowNonPQ {
		return fmt.Errorf(msgConfigNonPQOptInRequired, id.Algorithm)
	}
	if id.Algorithm != ssh.KeyAlgoECDSA384 && id.AllowNonPQ {
		return fmt.Errorf(msgConfigNonPQOptInUnexpected, id.Algorithm)
	}
	return nil
}

func (id identityConfig) slots() ([]slotConfig, error) {
	if len(id.Emoji) > 32 {
		return nil, errors.New(msgConfigEmojiTooLong)
	}
	for _, r := range id.Emoji {
		if r < 0x20 || r == 0x7f {
			return nil, errors.New(msgConfigEmojiControl)
		}
	}
	sc := slotConfig{Purpose: PurposeSignature, Provider: "legacy", SkipTouch: id.SkipTouch}
	if id.PINPolicy != "" {
		var err error
		sc.pinPolicy, err = parsePINPolicy(id.PINPolicy)
		if err != nil {
			return nil, fmt.Errorf(msgConfigInvalidPINPolicy, err)
		}
	}
	if id.TouchPolicy != "" {
		var err error
		sc.touchPolicy, err = parseTouchPolicy(id.TouchPolicy)
		if err != nil {
			return nil, fmt.Errorf(msgConfigInvalidTouchPolicy, err)
		}
	}
	if sc.SkipTouch && sc.touchPolicy != 0 && sc.touchPolicy != piv.TouchPolicyNever {
		return nil, errors.New(msgConfigSkipTouchConflict)
	}
	if sc.touchPolicy == piv.TouchPolicyNever {
		sc.SkipTouch = true
	}
	if id.PIVSlot != "" {
		var ok bool
		sc.Slot, ok = lookupSlot(id.PIVSlot)
		if !ok {
			return nil, fmt.Errorf(msgConfigInvalidPIVSlot, id.PIVSlot)
		}
	}
	var pqSlot piv.Slot
	if id.PQSlot != "" {
		var ok bool
		pqSlot, ok = lookupSlot(id.PQSlot)
		if !ok {
			return nil, fmt.Errorf(msgConfigInvalidPQSlot, id.PQSlot)
		}
	}
	if err := id.validateNonPQOptIn(); err != nil {
		return nil, err
	}
	if pqSlot.Key != 0 && pqSlot == sc.Slot {
		return nil, fmt.Errorf(msgConfigSamePairSlots)
	}
	switch id.Algorithm {
	case ssh.KeyAlgoECDSA384:
		if sc.Slot.Key == 0 || pqSlot.Key != 0 {
			return nil, fmt.Errorf(msgConfigClassicalSlotRequired, id.Algorithm)
		}
		sc.SignatureAlgorithm = ssh.KeyAlgoECDSA384
	case "ssh-classical", "ecdh-classical":
		if id.Algorithm == "ecdh-classical" {
			sc.Purpose = PurposeEncryption
		}
		if sc.Slot.Key == 0 || pqSlot.Key != 0 {
			return nil, fmt.Errorf(msgConfigClassicalSlotRequired, id.Algorithm)
		}
	case pqwire.KeyAlgoMLDSA44ED25519, pqwire.KeyAlgoMLDSA87P384,
		pqwire.KeyAlgoMLKEM768X25519, pqwire.KeyAlgoMLKEM768P256, pqwire.KeyAlgoMLKEM768P384:
		if sc.Slot.Key == 0 {
			return nil, fmt.Errorf(msgConfigHybridSlotRequired, id.Algorithm)
		}
		switch id.Algorithm {
		case pqwire.KeyAlgoMLDSA44ED25519:
		case pqwire.KeyAlgoMLDSA87P384:
			sc.SignatureAlgorithm = pqwire.KeyAlgoMLDSA87P384
		case pqwire.KeyAlgoMLKEM768X25519:
			sc.Purpose = PurposeEncryption
		case pqwire.KeyAlgoMLKEM768P256:
			sc.Purpose, sc.KEMCurve = PurposeEncryption, "p256"
		case pqwire.KeyAlgoMLKEM768P384:
			sc.Purpose, sc.KEMCurve = PurposeEncryption, "p384"
		}
		sc.Provider = "split"
	default:
		return nil, fmt.Errorf(msgConfigUnknownAlgorithm, id.Algorithm)
	}
	if id.Name != nil {
		sc.Name = *id.Name
	} else {
		sc.Name = slotName(sc.Slot)
	}
	sc.Emoji = id.Emoji
	if pqSlot.Key != 0 {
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
		return parsedConfig{}, fmt.Errorf(msgConfigReadFile, err)
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var cfg configFile
	if err := dec.Decode(&cfg); err != nil && err != io.EOF {
		return parsedConfig{}, fmt.Errorf(msgConfigParseFile, err)
	}
	if err := dec.Decode(new(yaml.Node)); err != io.EOF {
		return parsedConfig{}, fmt.Errorf(msgConfigSingleDocument)
	}
	out := parsedConfig{Attestation: cfg.Attestation}
	if len(cfg.Identities) == 0 {
		out.Slots = defaultSlotConfig()
		return out, nil
	}
	for i, id := range cfg.Identities {
		if err := id.validateNonPQOptIn(); err != nil {
			return parsedConfig{}, fmt.Errorf(msgConfigIdentityError, i+1, err)
		}
		switch id.Requires {
		case "":
		case "pre57", "ed25519", "x25519", "fips", "native-pq":
			out.conditional = cfg.Identities
		default:
			return parsedConfig{}, fmt.Errorf(msgConfigUnknownRequirement, id.Requires)
		}
	}
	out.ExplicitSlots = true
	if out.conditional != nil {
		return out, nil
	}
	return out.expandIdentities(cfg.Identities, nil)
}

// enabled filters conditional identities for a specific device; loadConfig passes nil.
func (cfg parsedConfig) expandIdentities(identities []identityConfig, enabled func(string) bool) (parsedConfig, error) {
	cfg.conditional = nil
	for i, id := range identities {
		if enabled != nil && !enabled(id.Requires) {
			continue
		}
		slots, err := id.slots()
		if err != nil {
			return parsedConfig{}, fmt.Errorf(msgConfigIdentityError, i+1, err)
		}
		if id.PQSlot != "" && !hardwarePQEnabled {
			return parsedConfig{}, fmt.Errorf(msgConfigIdentityError, i+1, errHardwareBuildRequired)
		}
		if hardwarePQEnabled && id.PQSlot == "" && len(slots) == 1 && slots[0].isSplit() {
			cfg.AutoPQ = append(cfg.AutoPQ, len(cfg.Slots))
		}
		cfg.Slots = append(cfg.Slots, slots...)
	}
	if len(cfg.Slots) == 0 {
		return parsedConfig{}, fmt.Errorf(msgConfigNoMatchingIdentities)
	}
	if err := checkSetupLayout(cfg.Slots); err != nil {
		return parsedConfig{}, fmt.Errorf(msgConfigIdentitiesError, err)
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
			return parsedConfig{}, fmt.Errorf(msgConfigDevelopmentFirmwareBuild)
		}
		return parsedConfig{}, fmt.Errorf(msgConfigDevelopmentFirmwareUnresolved)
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
			return parsedConfig{}, fmt.Errorf(msgConfigDeviceModelRequired)
		}
		cert, err := token.AttestationCertificate()
		if err != nil {
			return parsedConfig{}, fmt.Errorf(msgConfigCheckDeviceModel, err)
		}
		if cert == nil {
			return parsedConfig{}, fmt.Errorf(msgConfigDeviceCertificateRequired)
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
	if algorithm == ssh.KeyAlgoECDSA384 {
		return sc.Provider == "legacy" && sc.PostQuantum == "" && !sc.isPaired()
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

func (sc slotConfig) pqSuite() string {
	if sc.Purpose == PurposeEncryption {
		switch sc.KEMCurve {
		case "p256":
			return pqwire.KeyAlgoMLKEM768P256
		case "p384":
			return pqwire.KeyAlgoMLKEM768P384
		default:
			return pqwire.KeyAlgoMLKEM768X25519
		}
	}
	return sc.signatureSuite()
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
		return fmt.Sprintf(msgConfigNamedRetiredSlot, hex, sc.Name)
	}
	return fmt.Sprintf(msgConfigRetiredSlotName, hex)
}
