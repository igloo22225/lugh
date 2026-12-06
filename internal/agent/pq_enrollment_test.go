package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"maps"
	"math/big"
	"reflect"
	"strings"
	"testing"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
)

type enrollmentTestToken struct {
	serial    uint32
	version   piv.Version
	infos     map[piv.Slot]piv.KeyInfo
	serialErr error
	infoCalls int
	objects   map[uint32][]byte
	certs     map[piv.Slot]*x509.Certificate
	writes    int
}

func (t *enrollmentTestToken) Serial() (uint32, error) { return t.serial, t.serialErr }
func (t *enrollmentTestToken) Version() piv.Version    { return t.version }
func (t *enrollmentTestToken) KeyInfo(slot piv.Slot) (piv.KeyInfo, error) {
	t.infoCalls++
	info, ok := t.infos[slot]
	if !ok {
		return piv.KeyInfo{}, piv.ErrNotFound
	}
	return info, nil
}
func (t *enrollmentTestToken) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if cert := t.certs[slot]; cert != nil {
		return cert, nil
	}
	return nil, piv.ErrNotFound
}

func (t *enrollmentTestToken) SetCertificate(_ []byte, slot piv.Slot, cert *x509.Certificate) error {
	if t.certs == nil {
		t.certs = make(map[piv.Slot]*x509.Certificate)
	}
	t.certs[slot] = cert
	return nil
}

func (t *enrollmentTestToken) ReadObject(id uint32) ([]byte, error) {
	if data, ok := t.objects[id]; ok {
		return bytes.Clone(data), nil
	}
	return nil, piv.ErrNotFound
}

func (t *enrollmentTestToken) WriteObject(_ []byte, id uint32, data []byte) error {
	if t.objects == nil {
		t.objects = make(map[uint32][]byte)
	}
	t.writes++
	t.objects[id] = bytes.Clone(data)
	return nil
}

func enrollmentTestEnv(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("HOME", root)
	return root
}

func defaultSplitSlots() []slotConfig {
	return []slotConfig{
		{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split"},
		{Slot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "split"},
	}
}

func TestSplitPreflightAndFreshSelection(t *testing.T) {
	enrollmentTestEnv(t)
	cfg := parsedConfig{Slots: defaultSlotConfig()}
	token := &enrollmentTestToken{serial: 41, version: piv.Version{Major: 5, Minor: 7}, infos: make(map[piv.Slot]piv.KeyInfo)}
	occupied := map[piv.Slot]bool{}
	isOccupied := func(slot piv.Slot) (bool, error) { return occupied[slot], nil }
	selectSlots := func() ([]slotConfig, error) { return selectSetupForToken(token, cfg, isOccupied) }
	for _, v := range []piv.Version{{Major: 5, Minor: 7}, {Major: 6}} {
		token.version = v
		slots, err := selectSlots()
		if v.Major >= 6 && !hardwarePQEnabled {
			if err == nil || !strings.Contains(err.Error(), "native hardware post-quantum keys") {
				t.Fatalf("stock fresh setup accepted software PQ on firmware 6: %v", err)
			}
			continue
		}
		want := defaultSplitSigningSlots()
		if v.Major == 6 && hardwarePQEnabled {
			want = freshHardwareSigningSlots()
		}
		if err != nil || !reflect.DeepEqual(slots, want) {
			t.Fatalf("fresh selection %v: %+v, %v", v, slots, err)
		}
	}
	token.version = piv.Version{Major: 5, Minor: 4, Patch: 3}
	slots, err := selectSlots()
	if err != nil {
		t.Fatal(err)
	}
	oldPlan, err := preflightSetup(token.version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
	if err != nil || len(oldPlan) != 1 || oldPlan[0].Slot != piv.SlotAuthentication ||
		oldPlan[0].Algorithm != piv.AlgorithmEC384 || !oldPlan[0].isSplit() ||
		oldPlan[0].SignatureAlgorithm != pqwire.KeyAlgoMLDSA87P384 || oldPlan[0].Name != "" {
		t.Fatalf("firmware %v must provision only the P-384 hybrid on the base socket: %+v, %v", token.version, oldPlan, err)
	}
	occupied[piv.SlotAuthentication] = true
	if _, err := selectSlots(); err == nil {
		t.Fatal("default hybrid setup did not protect the occupied Authentication slot")
	}
	token.version = piv.Version{Patch: 1}
	if _, err := selectSlots(); err == nil {
		t.Fatal("accepted unresolved development firmware")
	}
	token.version = piv.Version{Major: 5, Minor: 7}
	occupied[piv.SlotAuthentication] = true
	slots, err = selectSlots()
	if err != nil || !reflect.DeepEqual(slots, defaultSlotConfig()) {
		t.Fatalf("legacy populated token: %+v, %v", slots, err)
	}
	delete(occupied, piv.SlotAuthentication)
	occupied[piv.SlotKeyManagement] = true
	if _, err := selectSlots(); err == nil {
		t.Fatal("accepted partially occupied split slots")
	}
	plan, err := preflightSetup(token.version, defaultSplitSlots(), piv.TouchPolicyAlways, piv.PINPolicyOnce)
	if err != nil || len(plan) != 2 || plan[0].Algorithm != piv.AlgorithmEd25519 || plan[1].Algorithm != piv.AlgorithmX25519 || plan[0].TouchPolicy != piv.TouchPolicyAlways || plan[1].TouchPolicy != piv.TouchPolicyAlways {
		t.Fatalf("split plan: %+v, %v", plan, err)
	}
	plan, err = preflightSetup(token.version, defaultSplitSlots(), piv.TouchPolicyNever, piv.PINPolicyNever)
	if err != nil || len(plan) != 2 || plan[0].TouchPolicy != piv.TouchPolicyNever || plan[0].PINPolicy != piv.PINPolicyNever {
		t.Fatalf("split no-PIN/no-touch plan: %+v, %v", plan, err)
	}
	defaults := defaultSplitSlots()
	twoRoles := parsedConfig{ExplicitSlots: true, Slots: defaults}
	if err := validateSetupSelection(twoRoles, defaults[:1]); err == nil {
		t.Fatal("single named slot silently selected half a split enrollment")
	}
	if err := validateSetupSelection(twoRoles, defaults); err != nil {
		t.Fatal(err)
	}
}

func enrollmentFixture(t *testing.T, serial uint32) (*enrollmentTestToken, *pqIndex, []pqInput) {
	t.Helper()
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	dsaSeed := bytes.Repeat([]byte{3}, mldsa.PrivateKeySize)
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), dsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	sign, err := pqwire.NewCompositePublicKey(dsa.PublicKey(), ed)
	if err != nil {
		t.Fatal(err)
	}
	kemSeed := bytes.Repeat([]byte{4}, mlkem.SeedSize)
	kem, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		t.Fatal(err)
	}
	encrypt, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	inputs := []pqInput{{Slot: 0x9a, Pub: sign.Marshal(), Seed: dsaSeed}, {Slot: 0x9d, Pub: encrypt.Marshal(), Seed: kemSeed}}
	f := &pqIndex{Serial: serial}
	for _, input := range inputs {
		f.Keys = append(f.Keys, fixturePQRecord(t, input))
	}
	return &enrollmentTestToken{serial: serial, version: piv.Version{Major: 5, Minor: 7}, infos: map[piv.Slot]piv.KeyInfo{
		piv.SlotAuthentication: {PublicKey: ed, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways},
		piv.SlotKeyManagement:  {PublicKey: x.PublicKey(), PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways},
	}}, f, inputs
}

func fixturePQRecord(t *testing.T, input pqInput) pqRecord {
	t.Helper()
	r := pqRecord{Slot: input.Slot, Pub: bytes.Clone(input.Pub)}
	_, err := r.publicKey()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func publishTestEnrollment(t *testing.T, token interface {
	runtimeToken
	pqObjectCard
	hybridCertificateCard
}, serial uint32, slots []slotConfig, inputs []pqInput) *pqIndex {
	t.Helper()
	f := &pqIndex{Serial: serial}
	key, err := ensureCardPQKey(token, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	for _, input := range inputs {
		r := fixturePQRecord(t, input)
		if err := writeCardPQRecord(token, nil, key, &r, input.Seed, nil, true, false, nil); err != nil {
			t.Fatal(err)
		}
		if err := writeHybridCertificate(token, nil, &r); err != nil {
			t.Fatal(err)
		}
		f.Keys = append(f.Keys, r)
	}
	pins, err := makeEnrollmentPins(token, serial, slots, f)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentPins(token, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCardEnrollmentResolutionAndBinding(t *testing.T) {
	enrollmentTestEnv(t)
	token, _, inputs := enrollmentFixture(t, 1234)
	slots := defaultSplitSlots()
	f := publishTestEnrollment(t, token, token.serial, slots, inputs)
	pins, err := readEnrollmentPins(token, token.serial)
	if err != nil {
		t.Fatal(err)
	}
	if len(pins.Slots) != 2 || len(pins.Records) != 2 {
		t.Fatalf("missing published identities: %+v", pins)
	}
	before := maps.Clone(token.objects)
	writes := token.writes
	resolved, err := resolveRuntimeSlots(token, parsedConfig{})
	if err != nil || !reflect.DeepEqual(resolved, slots) {
		t.Fatalf("configless card resolution: %+v, %v", resolved, err)
	}
	if _, err := readAndValidateSplit(token, token.serial, slots); err != nil {
		t.Fatal(err)
	}
	if token.writes != writes || !reflect.DeepEqual(token.objects, before) {
		t.Fatal("runtime resolution changed card objects")
	}
	if err := validateSplitEnrollment(f, token.serial+1, slots, token.KeyInfo); err == nil {
		t.Fatal("accepted a different token serial")
	}
	info := token.infos[piv.SlotAuthentication]
	noPIN := info
	noPIN.PINPolicy, noPIN.TouchPolicy = piv.PINPolicyNever, piv.TouchPolicyNever
	token.infos[piv.SlotAuthentication] = noPIN
	if err := validateSplitEnrollment(f, token.serial, slots, token.KeyInfo); err != nil {
		t.Fatalf("certificate-backed split policy was rejected: %v", err)
	}
	token.infos[piv.SlotAuthentication] = info
	cfg := parsedConfig{ExplicitSlots: true, Slots: append([]slotConfig(nil), slots...)}
	cfg.Slots[0].Name = "renamed"
	if _, err := resolveRuntimeSlots(token, cfg); err == nil {
		t.Fatal("changed socket name bypassed the enrollment")
	}
}

func TestUnpinnedSplitLayoutDoesNotDowngrade(t *testing.T) {
	enrollmentTestEnv(t)
	token, _, _ := enrollmentFixture(t, 2345)
	cfg := parsedConfig{Slots: defaultSlotConfig()}
	if _, err := resolveRuntimeSlots(token, cfg); err == nil {
		t.Fatal("reclassified an unpinned split layout as legacy")
	}
	delete(token.infos, piv.SlotAuthentication)
	if _, err := resolveRuntimeSlots(token, cfg); err == nil {
		t.Fatal("reclassified an incomplete split layout as legacy")
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token.infos = map[piv.Slot]piv.KeyInfo{piv.SlotAuthentication: {PublicKey: p256.Public(), PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}}
	slots, err := resolveRuntimeSlots(token, cfg)
	if err != nil || !reflect.DeepEqual(slots, defaultSlotConfig()) {
		t.Fatalf("legacy P-256 was not preserved: %+v, %v", slots, err)
	}
	token.serialErr = errors.New("serial unavailable")
	if _, err := resolveRuntimeSlots(token, cfg); err == nil {
		t.Fatal("accepted unknown token serial")
	}
}

func TestUntrackedCardSeedsNeverFallBackToLegacy(t *testing.T) {
	fixture, _, inputs := enrollmentFixture(t, 2346)
	retired, _ := piv.RetiredKeyManagementSlot(0x83)
	card := &enrollmentTestToken{serial: 2346, version: piv.Version{Major: 5, Minor: 7}, infos: map[piv.Slot]piv.KeyInfo{retired: fixture.infos[piv.SlotAuthentication]}}
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	r := fixturePQRecord(t, pqInput{Slot: 0x83, Pub: inputs[0].Pub, Seed: inputs[0].Seed})
	if err := writeCardPQRecord(card, nil, key, &r, inputs[0].Seed, nil, true, false, nil); err != nil {
		t.Fatal(err)
	}
	live := card.infos[retired]
	stale := live
	stale.PublicKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)).Public()
	card.infos[retired] = stale
	if found, err := hasUntrackedCardPQSeed(card); err != nil || found {
		t.Fatalf("stale-binding seed was not ignored: %v, %v", found, err)
	}
	card.infos[retired] = live
	if found, err := hasUntrackedCardPQSeed(card); err != nil || !found {
		t.Fatalf("live-binding seed was not detected: %v, %v", found, err)
	}
	writes := card.writes
	if _, err := resolveRuntimeSlots(card, parsedConfig{}); err == nil || card.writes != writes {
		t.Fatal("untracked card seed fell back to a legacy identity or wrote the card")
	}
	if err := discardCardPQRecord(card, nil, key, &r, true); err != nil {
		t.Fatal(err)
	}
	delete(card.infos, retired)
	writes = card.writes
	slots, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || !reflect.DeepEqual(slots, defaultSlotConfig()) || card.writes != writes {
		t.Fatalf("discarded seed prevented legacy resolution: %+v, %v", slots, err)
	}
}

func TestExistingP256KeyIsNotSuspectedSplit(t *testing.T) {
	token, _, _ := enrollmentFixture(t, 3017)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token.infos[piv.SlotKeyManagement] = piv.KeyInfo{PublicKey: &p256.PublicKey, Algorithm: piv.AlgorithmEC256, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}
	if suspect, err := possibleSplitLayout(token); err != nil || suspect {
		t.Fatalf("existing P-256 key treated as an unpinned hybrid: %v, %v", suspect, err)
	}
}

func TestPendingCardEnrollmentFailsClosed(t *testing.T) {
	token, _, _ := enrollmentFixture(t, 3012)
	if err := writeEnrollmentPins(token, nil, &enrollmentPins{Version: 1, Serial: token.serial, Pending: true}, false); err != nil {
		t.Fatal(err)
	}
	writes := token.writes
	if _, err := resolveRuntimeSlots(token, parsedConfig{}); !errors.Is(err, errPendingEnrollment) {
		t.Fatalf("pending enrollment was not diagnosed: %v", err)
	}
	explicit := parsedConfig{ExplicitSlots: true, Slots: defaultSlotConfig()}
	if _, err := resolveRuntimeSlots(token, explicit); !errors.Is(err, errPendingEnrollment) {
		t.Fatalf("explicit layout bypassed pending enrollment: %v", err)
	}
	if token.writes != writes {
		t.Fatal("reading a pending enrollment wrote card objects")
	}
}

func TestUnpinnedNativeSigningIsNotAdopted(t *testing.T) {
	if !hardwarePQEnabled {
		t.Skip("hardware provider is not enabled")
	}
	token, index, _ := enrollmentFixture(t, 3015)
	token.version = piv.Version{Major: 6}
	pub, err := index.Keys[0].publicKey()
	if err != nil {
		t.Fatal(err)
	}
	hybrid := pub.(*pqwire.CompositePublicKey)
	token.infos[piv.SlotSignature] = piv.KeyInfo{PublicKey: hybrid.PQ(), PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}
	token.infos[piv.SlotAuthentication] = piv.KeyInfo{PublicKey: hybrid.Classical(), PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}
	for _, cfg := range []parsedConfig{{}, {Slots: freshHardwareSigningSlots(), ExplicitSlots: true}} {
		if _, err := resolveRuntimeSlots(token, cfg); err == nil {
			t.Fatal("unpinned native signing or its classical component was served")
		}
	}
	if token.writes != 0 {
		t.Fatal("probing older signing keys changed the card")
	}
}

func TestNativeFirmwareRejectsSplitSetupAndRuntime(t *testing.T) {
	slots := defaultSplitSlots()
	slots[0].Name = "login"
	cfg := parsedConfig{ExplicitSlots: true, Slots: slots}
	token := &enrollmentTestToken{serial: 3040, version: piv.Version{Major: 6}}
	check := func(err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "login") || !strings.Contains(err.Error(), "kem") || !strings.Contains(err.Error(), "-setup") {
			t.Fatalf("missing identity names or setup instruction: %v", err)
		}
		if !hardwarePQEnabled && !strings.Contains(err.Error(), "README") {
			t.Fatalf("missing hardware build instruction: %v", err)
		}
	}
	_, err := selectSetupForToken(token, cfg, nil)
	check(err)
	_, err = preflightSetup(token.version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
	check(err)
	_, err = resolveRuntimeSlots(token, cfg)
	check(err)
	if _, err := preflightSetup(piv.Version{Major: 5, Minor: 7}, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce); err != nil {
		t.Fatalf("older firmware software setup changed: %v", err)
	}
}

func TestUnpinnedNativeSigningGuardParity(t *testing.T) {
	if !hardwarePQEnabled {
		t.Skip("hardware provider is not enabled")
	}
	_, index, _ := enrollmentFixture(t, 3041)
	pub, err := index.Keys[0].publicKey()
	if err != nil {
		t.Fatal(err)
	}
	sign44 := pub.(*pqwire.CompositePublicKey)
	sign87 := newCompositeP384TestFixture(t).pub
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		pq        *mldsa.PublicKey
		classical crypto.PublicKey
		block     bool
	}{
		{"ML-DSA-44 and Ed25519", sign44.PQ(), sign44.Classical(), true},
		{"ML-DSA-87 and P-384", sign87.PQ(), sign87.Classical(), true},
		{"incomplete pair", sign44.PQ(), nil, true},
		{"unrelated ML-DSA and P-256", sign44.PQ(), p256.Public(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := &enrollmentTestToken{serial: 3041, version: piv.Version{Major: 6}, infos: map[piv.Slot]piv.KeyInfo{
				piv.SlotSignature: {PublicKey: tc.pq},
			}}
			if tc.classical != nil {
				token.infos[piv.SlotAuthentication] = piv.KeyInfo{PublicKey: tc.classical}
			}
			occupied := func(slot piv.Slot) (bool, error) {
				_, ok := token.infos[slot]
				return ok, nil
			}
			runtime, runtimeErr := resolveRuntimeSlots(token, parsedConfig{})
			setup, setupErr := selectSetupForToken(token, parsedConfig{Slots: defaultSlotConfig()}, occupied)
			if tc.block {
				if runtimeErr == nil || setupErr == nil {
					t.Fatalf("unpinned pair was accepted: runtime %v, setup %v", runtimeErr, setupErr)
				}
			} else if runtimeErr != nil || setupErr != nil || !reflect.DeepEqual(runtime, defaultSlotConfig()) || !reflect.DeepEqual(setup, defaultSlotConfig()) {
				t.Fatalf("legacy key was not preserved: runtime %+v, %v; setup %+v, %v", runtime, runtimeErr, setup, setupErr)
			}
			if token.writes != 0 {
				t.Fatal("probing changed the card")
			}
		})
	}
	token := &enrollmentTestToken{version: piv.Version{Major: 6}, infos: map[piv.Slot]piv.KeyInfo{
		piv.SlotSignature:      {PublicKey: sign87.PQ()},
		piv.SlotAuthentication: {PublicKey: &ecdsa.PublicKey{Curve: elliptic.P384()}},
	}}
	if suspect, err := possibleNativeSigningLayout(token); err != nil || suspect {
		t.Fatalf("invalid P-384 point suspected as a pair: %v, %v", suspect, err)
	}
	token.infos[piv.SlotAuthentication] = piv.KeyInfo{PublicKey: &ecdsa.PublicKey{
		Curve: elliptic.P384(), X: big.NewInt(1), Y: big.NewInt(1),
	}}
	if suspect, err := possibleNativeSigningLayout(token); err != nil || suspect {
		t.Fatalf("off-curve P-384 point suspected as a pair: %v, %v", suspect, err)
	}
	token.infos[piv.SlotSignature] = piv.KeyInfo{PublicKey: &mldsa.PublicKey{}}
	if suspect, err := possibleNativeSigningLayout(token); err != nil || suspect {
		t.Fatalf("zero ML-DSA key suspected as a pair: %v, %v", suspect, err)
	}
}

type restrictedCertificateToken struct {
	attestation  *x509.Certificate
	certificates map[piv.Slot]*x509.Certificate
}

func (t restrictedCertificateToken) AttestationCertificate() (*x509.Certificate, error) {
	if t.attestation == nil {
		return nil, piv.ErrNotFound
	}
	return t.attestation, nil
}
func (t restrictedCertificateToken) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if cert := t.certificates[slot]; cert != nil {
		return cert, nil
	}
	return nil, piv.ErrNotFound
}

func TestFIPSModelUsesReadableCertificates(t *testing.T) {
	factory := &x509.Certificate{Extensions: []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 10}}}}
	if !isKnownFIPSModel(restrictedCertificateToken{attestation: factory}) {
		t.Fatal("missed a factory FIPS certificate on a freshly reset PIV applet")
	}
	formfactor := func(form byte) *x509.Certificate {
		return &x509.Certificate{Extensions: []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 9}, Value: []byte{form}}}}
	}
	token := restrictedCertificateToken{certificates: map[piv.Slot]*x509.Certificate{piv.SlotSignature: formfactor(0x81)}}
	if !isKnownFIPSModel(token) {
		t.Fatal("missed readable FIPS certificate")
	}
	token.certificates[piv.SlotSignature] = formfactor(0x03)
	if isKnownFIPSModel(token) || isKnownFIPSModel(restrictedCertificateToken{}) {
		t.Fatal("treated a non-FIPS or unknown form factor as a known FIPS model")
	}
}

func TestDefaultSetupPreservesPre43P256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := &enrollmentTestToken{
		serial: 3050, version: piv.Version{Major: 4, Minor: 2},
		certs: map[piv.Slot]*x509.Certificate{piv.SlotAuthentication: {PublicKey: key.Public()}},
	}
	slots, err := selectSetupForToken(token, parsedConfig{Slots: defaultSlotConfig()}, func(piv.Slot) (bool, error) {
		return true, nil
	})
	if err != nil || !reflect.DeepEqual(slots, defaultSlotConfig()) || token.writes != 0 {
		t.Fatalf("default setup did not preserve legacy P-256: %+v, %v", slots, err)
	}
}
