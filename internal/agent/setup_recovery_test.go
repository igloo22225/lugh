package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
)

type recoveryTestToken struct {
	setupObjectTestToken
	verified        bool
	loseManifest    bool
	serialAfterPIN  bool
	failPublication bool
	failCertificate bool
	failDelete      bool
	failGeneration  bool
	failPQWrite     bool
	certMutations   int
	failPQSlot      byte
	writes          []uint32
	generations     int
	authorizations  int
}

func (*recoveryTestToken) AttestationCertificate() (*x509.Certificate, error) {
	return &x509.Certificate{}, nil
}

func (c *recoveryTestToken) Serial() (uint32, error) {
	if c.verified {
		c.serialAfterPIN = true
		return 0, errors.New("Serial reselected the PIV applet after PIN verification")
	}
	return c.serial, nil
}

func (c *recoveryTestToken) ReadObject(tag uint32) ([]byte, error) {
	if tag == cardPQIrisObject && !c.verified {
		return nil, cardStoreTestStatus(0x6982)
	}
	return c.setupObjectTestToken.ReadObject(tag)
}

func (c *recoveryTestToken) WriteObject(key []byte, tag uint32, data []byte) error {
	c.writes = append(c.writes, tag)
	if c.failPQWrite && tag == cardPQDataTag(c.failPQSlot) {
		return errors.New("PQ write interrupted")
	}
	if c.failPublication && tag == cardManifestObject && data[len(cardManifestMagic)+4]&cardManifestPending == 0 {
		if c.loseManifest {
			delete(c.objects, tag)
		}
		return cardStoreTestStatus(0x6700)
	}
	return c.setupObjectTestToken.WriteObject(key, tag, data)
}

func (c *recoveryTestToken) SetCertificate(key []byte, slot piv.Slot, cert *x509.Certificate) error {
	c.certMutations++
	if c.failCertificate {
		return errors.New("certificate write interrupted")
	}
	return c.setupObjectTestToken.SetCertificate(key, slot, cert)
}

func (c *recoveryTestToken) DeleteCertificate(key []byte, slot piv.Slot) error {
	c.certMutations++
	if c.failDelete {
		return errors.New("certificate removal interrupted")
	}
	return c.setupObjectTestToken.DeleteCertificate(key, slot)
}

type pre53RecoveryTestToken struct {
	*recoveryTestToken
	deviceCert, slotCert *x509.Certificate
	clearedPIN           bool
}

func (c *pre53RecoveryTestToken) Attest(slot piv.Slot) (*x509.Certificate, error) {
	if c.verified {
		c.clearedPIN = true
	}
	c.verified = false
	if slot != piv.SlotAuthentication || c.slotCert == nil {
		return nil, piv.ErrNotFound
	}
	return c.slotCert, nil
}

func (c *pre53RecoveryTestToken) AttestationCertificate() (*x509.Certificate, error) {
	return c.deviceCert, nil
}

func (*pre53RecoveryTestToken) PrivateKey(piv.Slot, crypto.PublicKey, piv.KeyAuth) (crypto.PrivateKey, error) {
	return nil, errors.New("unexpected private key request")
}
func (*pre53RecoveryTestToken) Retries() (int, error) { return 3, nil }
func (*pre53RecoveryTestToken) Close() error          { return nil }

func newRecoveryTestToken() *recoveryTestToken {
	return &recoveryTestToken{setupObjectTestToken: setupObjectTestToken{
		reconcileTestToken: reconcileTestToken{serial: 3018, version: piv.Version{Major: 5, Minor: 7}, infos: map[piv.Slot]piv.KeyInfo{}},
		objects:            map[uint32][]byte{},
	}}
}

func recoveryTestPlan(t *testing.T, token *recoveryTestToken, slots []slotConfig) (setupState, setupReconciliation, error) {
	t.Helper()
	state, err := loadSetupState(token)
	if err != nil {
		return state, setupReconciliation{}, err
	}
	selected, err := preflightSetup(token.version, slots)
	if err != nil {
		return state, setupReconciliation{}, err
	}
	plan, err := planSetupReconciliation(token, state.serial, selected, state.pins, state.store)
	if err != nil {
		return state, plan, err
	}
	if err := preparePendingSetupRecovery(token, state, &plan); err != nil {
		return state, plan, err
	}
	if err := preflightSetupPQRecords(token, state.store, plan, true); err != nil {
		return state, plan, err
	}
	return state, plan, nil
}

func recoveryTestApply(t *testing.T, token *recoveryTestToken, state setupState, plan setupReconciliation, allowGeneration bool) (*pqIndex, error) {
	t.Helper()
	return applySetupReconciliation(token, state, plan, func() ([]byte, error) {
		token.authorizations++
		token.verified = true
		return make([]byte, 24), nil
	}, func(sc setupSlot) (crypto.PublicKey, error) {
		if token.failGeneration {
			panic("generation interrupted")
		}
		if !allowGeneration {
			t.Fatalf("unexpected PIV key generation for %s", sc.Slot)
		}
		token.generations++
		var pub crypto.PublicKey
		switch sc.Algorithm {
		case piv.AlgorithmEd25519:
			key, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub = key
		case piv.AlgorithmX25519:
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub = key.PublicKey()
		case piv.AlgorithmEC256, piv.AlgorithmEC384:
			curve := elliptic.P384()
			if sc.Algorithm == piv.AlgorithmEC256 {
				curve = elliptic.P256()
			}
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub = key.Public()
		default:
			t.Fatalf("unexpected PIV algorithm %v", sc.Algorithm)
		}
		token.infos[sc.Slot] = piv.KeyInfo{PublicKey: pub, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return pub, nil
	})
}

func recoveryTestEnroll(t *testing.T, token *recoveryTestToken, slots []slotConfig) *pqIndex {
	t.Helper()
	state, plan, err := recoveryTestPlan(t, token, slots)
	if err != nil {
		t.Fatal(err)
	}
	index, err := recoveryTestApply(t, token, state, plan, true)
	if err != nil {
		t.Fatal(err)
	}
	token.verified = false
	return index
}

func interruptBeforeRecoveryTestGeneration(t *testing.T, token *recoveryTestToken, state setupState, plan setupReconciliation) {
	t.Helper()
	token.failGeneration = true
	defer func() {
		token.failGeneration = false
		if recovered := recover(); recovered != "generation interrupted" {
			t.Fatalf("expected interrupted generation, got %v", recovered)
		}
	}()
	_, _ = recoveryTestApply(t, token, state, plan, true)
}

func classicalP384TestConfig(t *testing.T) parsedConfig {
	t.Helper()
	return loadPlacementConfig(t, `identities:
  - {name: p384, algorithm: ecdsa-sha2-nistp384, piv-slot: "9c", allow-non-pq: true}
`)
}

func TestClassicalP384EnrollmentAndIdempotency(t *testing.T) {
	cfg := classicalP384TestConfig(t)
	if _, err := preflightSetup(piv.Version{Major: 4, Minor: 2}, cfg.Slots); err == nil {
		t.Fatal("P-384 setup accepted firmware 4.2")
	}
	token := newRecoveryTestToken()
	token.version = piv.Version{Major: 5, Minor: 7, Patch: 4}
	recoveryTestEnroll(t, token, cfg.Slots)
	slot := cfg.Slots[0].Slot
	cert := token.certs[slot]
	if cert == nil || len(cert.Signature) != 0 || declaresPIVHybrid(cert) || !setupPublicEqual(cert.PublicKey, token.infos[slot].PublicKey) {
		t.Fatal("setup did not write an unsigned standalone P-384 certificate")
	}
	public, err := ssh.NewPublicKey(cert.PublicKey)
	mustSetup(t, err)
	pins, err := readEnrollmentPins(token, token.serial)
	if err != nil || len(pins.Slots) != 1 || pins.Slots[0].SignatureAlgorithm != ssh.KeyAlgoECDSA384 || !bytes.Equal(pins.Slots[0].Public, public.Marshal()) {
		t.Fatalf("standalone P-384 was not pinned: %+v, %v", pins, err)
	}
	if slots, err := resolveRuntimeSlots(token, cfg); err != nil || len(slots) != 1 || !slots[0].isClassicalP384() {
		t.Fatalf("enrolled P-384 did not resolve: %+v, %v", slots, err)
	}
	_, plan, err := recoveryTestPlan(t, token, cfg.Slots)
	if err != nil || len(plan.changes) != 1 || plan.changes[0].generate || plan.changes[0].replace {
		t.Fatalf("repeated setup was not idempotent: %+v, %v", plan.changes, err)
	}
}

func TestClassicalP384AttestedStaleCertificate(t *testing.T) {
	cfg := classicalP384TestConfig(t)
	cfg.Slots[0].Slot = piv.SlotAuthentication
	token := newRecoveryTestToken()
	recoveryTestEnroll(t, token, cfg.Slots)
	token.version = piv.Version{Major: 5, Minor: 2, Patch: 4}
	deviceCert, fixture := legacyAttestationFixture(t)
	attested := *fixture
	attested.Extensions = slices.Clone(fixture.Extensions)
	for i := range attested.Extensions {
		if attested.Extensions[i].Id.Equal([]int{1, 3, 6, 1, 4, 1, 41482, 3, 3}) {
			attested.Extensions[i].Value = []byte{5, 2, 4}
		}
	}
	serial, err := asn1.Marshal(int64(token.serial))
	mustSetup(t, err)
	attested.Extensions = append(attested.Extensions, pkix.Extension{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 7}, Value: serial})
	attested.PublicKey = token.infos[cfg.Slots[0].Slot].PublicKey
	card := &pre53RecoveryTestToken{recoveryTestToken: token, deviceCert: deviceCert, slotCert: &attested}
	agent := &Agent{session: &ykSession{token: card, serial: token.serial, slots: cfg.Slots}, slotConfig: cfg.Slots[0]}
	if _, err := resolveRuntimeSlots(card, cfg); err != nil {
		t.Fatalf("attested P-384 did not resolve: %v", err)
	}
	replacement, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mustSetup(t, err)
	attested.PublicKey = replacement.Public()
	for _, runtimeCfg := range []parsedConfig{cfg, {}} {
		if _, err := resolveRuntimeSlots(card, runtimeCfg); err == nil {
			t.Fatal("runtime accepted a stale standalone certificate")
		}
	}
	if _, err := agent.publicKey(); err == nil {
		t.Fatal("agent accepted a stale standalone certificate")
	}
}

func TestClassicalP384HybridConflicts(t *testing.T) {
	cfg := classicalP384TestConfig(t)
	classical := cfg.Slots[0]
	token := newRecoveryTestToken()
	recoveryTestEnroll(t, token, cfg.Slots)
	token.objects[cardPQDataTag(byte(classical.Slot.Key))] = diagnosticHybridObject(t, token.infos[classical.Slot].PublicKey, false)
	for _, runtimeCfg := range []parsedConfig{cfg, {}} {
		if _, err := resolveRuntimeSlots(token, runtimeCfg); err == nil || !strings.Contains(err.Error(), "enrolled as part of a post-quantum hybrid") {
			t.Fatalf("bound hybrid object was accepted: %v", err)
		}
	}

	token = newRecoveryTestToken()
	split := slotConfig{Slot: classical.Slot, Name: classical.Name, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}
	state, plan, err := recoveryTestPlan(t, token, []slotConfig{split})
	mustSetup(t, err)
	token.failCertificate = true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
		t.Fatal("expected interrupted hybrid certificate publication")
	}
	token.failCertificate, token.verified, token.writes = false, false, nil
	_, _, err = recoveryTestPlan(t, token, cfg.Slots)
	if err == nil || err.Error() != fmt.Sprintf(setupMsgC2SPHybridData, classical.Slot) || len(token.writes) != 0 {
		t.Fatalf("pending hybrid was not protected: %v", err)
	}

	card, pins, slots := manifestTestPins(t)
	card.version = piv.Version{Major: 6}
	mustSetup(t, writeEnrollmentPins(card, nil, pins, false))
	classical.Slot = slots[1].Slot
	if _, err := resolveRuntimeSlots(card, parsedConfig{ExplicitSlots: true, Slots: []slotConfig{classical}}); err == nil || !strings.Contains(err.Error(), "enrolled as part of a post-quantum hybrid") {
		t.Fatalf("runtime exposed a hardware hybrid half: %v", err)
	}
}

func TestPendingConfiglessSelection(t *testing.T) {
	token := newRecoveryTestToken()
	marker := &enrollmentPins{Version: 1, Serial: token.serial, Pending: true}
	mustSetup(t, writeEnrollmentPins(token, nil, marker, false))
	occupied := func(slot piv.Slot) (bool, error) { _, ok := token.infos[slot]; return ok, nil }
	slots, err := selectSetupForToken(token, parsedConfig{}, occupied)
	if err != nil || !slices.Equal(slots, freshSigningSlots(token.version)) {
		t.Fatalf("vacant pending setup did not resume fresh signing: %+v, %v", slots, err)
	}
	marker.PendingClassical = []classicalReplacement{{Slot: byte(piv.SlotSignature.Key), Name: "p384", PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}}
	mustSetup(t, writeEnrollmentPins(token, nil, marker, true))
	if _, err := selectSetupForToken(token, parsedConfig{}, occupied); err == nil || !strings.Contains(err.Error(), enrollmentPendingNeedsConfig) {
		t.Fatalf("vacant pending P-384 accepted configless retry: %v", err)
	}
	marker.PendingClassical = nil
	mustSetup(t, writeEnrollmentPins(token, nil, marker, true))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustSetup(t, err)
	token.infos[piv.SlotAuthentication] = reconcileInfo(key.Public(), piv.AlgorithmEC256)
	token.certs = map[piv.Slot]*x509.Certificate{piv.SlotAuthentication: {PublicKey: key.Public(), Issuer: pkix.Name{Organization: []string{"yubikey-agent"}}}}
	if _, err := selectSetupForToken(token, parsedConfig{}, occupied); err == nil || !strings.Contains(err.Error(), enrollmentPendingNeedsConfig) {
		t.Fatalf("pending setup was inferred as an upstream upgrade: %v", err)
	}
}

func TestClassicalP384LostManifestRecovery(t *testing.T) {
	cfg := classicalP384TestConfig(t)
	token := newRecoveryTestToken()
	recoveryTestEnroll(t, token, cfg.Slots)
	before, err := readEnrollmentPins(token, token.serial)
	mustSetup(t, err)
	slot := cfg.Slots[0].Slot
	public, cert := token.infos[slot].PublicKey, bytes.Clone(token.certs[slot].Raw)
	generations, certMutations := token.generations, token.certMutations
	delete(token.objects, cardManifestObject)
	token.writes = nil
	state, plan, err := recoveryTestPlan(t, token, cfg.Slots)
	if err != nil || !plan.recoveringManifest || plan.changes[0].generate || plan.changes[0].replace {
		t.Fatalf("standalone manifest was not recoverable without replacing the key: %+v, %v", plan, err)
	}
	_, err = recoveryTestApply(t, token, state, plan, false)
	mustSetup(t, err)
	after, err := readEnrollmentPins(token, token.serial)
	if err != nil || !cardManifestSamePins(before, after) || token.generations != generations || token.certMutations != certMutations ||
		!setupPublicEqual(public, token.infos[slot].PublicKey) || !bytes.Equal(cert, token.certs[slot].Raw) || !slices.Equal(token.writes, []uint32{cardManifestObject}) {
		t.Fatalf("recovery changed the standalone identity: %v", err)
	}
	delete(plan.cardSlots, slot.Key)
	if _, err := keepRecoveredClassicalP384(token, token, state, &plan, &plan.changes[0], token.certs[slot]); err == nil {
		t.Fatal("allowed P-384 recovery without the inspected key and policy")
	}

	delete(token.objects, cardManifestObject)
	token.verified = false
	other := slotConfig{Slot: piv.SlotKeyManagement, Name: "other", Purpose: PurposeSignature, Provider: "legacy"}
	_, plan, err = recoveryTestPlan(t, token, []slotConfig{other})
	if err != nil || !slices.Equal(plan.omittedClassicalP384, []piv.Slot{slot}) {
		t.Fatalf("omitted standalone P-384 was not reported: %+v, %v", plan.omittedClassicalP384, err)
	}
}

func TestClassicalP384LostManifestRecoveryWithSplit(t *testing.T) {
	cfg := classicalP384TestConfig(t)
	token := newRecoveryTestToken()
	split := slotConfig{Slot: piv.SlotAuthentication, Name: "hybrid", Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}
	slots := []slotConfig{split, cfg.Slots[0]}
	recoveryTestEnroll(t, token, slots)
	classical := cfg.Slots[0]
	classical.Slot = split.Slot
	if _, err := resolveRuntimeSlots(token, parsedConfig{ExplicitSlots: true, Slots: []slotConfig{classical}}); err == nil || !strings.Contains(err.Error(), "enrolled as part of a post-quantum hybrid") {
		t.Fatalf("runtime exposed a split hybrid half: %v", err)
	}
	before, err := readEnrollmentPins(token, token.serial)
	mustSetup(t, err)
	delete(token.objects, cardManifestObject)
	if _, err := resolveRuntimeSlots(token, parsedConfig{ExplicitSlots: true, Slots: slots}); err == nil || !strings.Contains(err.Error(), enrollmentMissingPublicMetadata) {
		t.Fatalf("mixed missing manifest lost metadata hint: %v", err)
	}
	state, plan, err := recoveryTestPlan(t, token, slots)
	if err != nil || !plan.recoveringManifest {
		t.Fatalf("mixed manifest was not recoverable: %v", err)
	}
	_, err = recoveryTestApply(t, token, state, plan, false)
	mustSetup(t, err)
	after, err := readEnrollmentPins(token, token.serial)
	if err != nil || !cardManifestSamePins(before, after) {
		t.Fatalf("recovery changed the enrolled identities: %v", err)
	}
}

func TestClassicalP384MissingManifestRecoveryHint(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := classicalP384TestConfig(t)
	token := newRecoveryTestToken()
	recoveryTestEnroll(t, token, cfg.Slots)
	token.version = piv.Version{Major: 5, Minor: 4, Patch: 2}
	delete(token.objects, cardManifestObject)
	path, err := setupBackupPath(token.serial)
	mustSetup(t, err)
	mustSetup(t, os.MkdirAll(filepath.Dir(path), 0700))
	mustSetup(t, os.WriteFile(path, []byte("interrupted setup"), 0600))
	if _, err := resolveRuntimeSlots(token, cfg); err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("missing standalone manifest omitted recovery-file hint: %v", err)
	}
}

func TestClassicalP384PendingAddition(t *testing.T) {
	cfg := classicalP384TestConfig(t)
	token := newRecoveryTestToken()
	token.version = piv.Version{Major: 5, Minor: 4, Patch: 3}
	state, plan, err := recoveryTestPlan(t, token, cfg.Slots)
	mustSetup(t, err)
	token.failPublication = true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
		t.Fatal("expected interrupted publication")
	}
	token.failPublication, token.verified = false, false
	marker, err := readEnrollmentPinsForSetup(token, token.serial, true)
	if err != nil || !marker.Pending || len(marker.PendingClassical) != 1 || marker.PendingClassical[0].Slot != byte(cfg.Slots[0].Slot.Key) {
		t.Fatalf("missing pending P-384 reservation: %+v, %v", marker, err)
	}
	if _, err := selectSetupForToken(token, parsedConfig{}, nil); err == nil || !strings.Contains(err.Error(), enrollmentPendingNeedsConfig) {
		t.Fatalf("pending P-384 accepted configless retry: %v", err)
	}
	slot := cfg.Slots[0].Slot
	public, cert, generations := token.infos[slot].PublicKey, bytes.Clone(token.certs[slot].Raw), token.generations
	state, plan, err = recoveryTestPlan(t, token, cfg.Slots)
	if err != nil || plan.changes[0].generate || plan.changes[0].replace {
		t.Fatalf("completed P-384 was not retained: %+v, %v", plan, err)
	}
	token.writes = nil
	_, err = recoveryTestApply(t, token, state, plan, false)
	mustSetup(t, err)
	pins, err := readEnrollmentPins(token, token.serial)
	if err != nil || pins.Pending || token.generations != generations || !setupPublicEqual(public, token.infos[slot].PublicKey) ||
		!bytes.Equal(cert, token.certs[slot].Raw) || !slices.Contains(token.writes, cardManifestObject) {
		t.Fatalf("retry changed the completed key or failed to publish it: %+v, %v", pins, err)
	}
}

func TestClassicalP384InterruptedReplacement(t *testing.T) {
	for _, point := range []string{"publication", "certificate", "seed discard"} {
		t.Run(point, func(t *testing.T) {
			cfg := classicalP384TestConfig(t)
			classical := cfg.Slots[0]
			split := slotConfig{Slot: classical.Slot, Name: classical.Name, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}
			if point == "seed discard" {
				split.Purpose, split.SignatureAlgorithm = PurposeEncryption, ""
				cfg = loadPlacementConfig(t, `identities:
  - {name: p384, algorithm: ecdsa-sha2-nistp384, piv-slot: "9c", pin-policy: never, allow-non-pq: true}
`)
			}
			token := newRecoveryTestToken()
			recoveryTestEnroll(t, token, []slotConfig{split})
			oldPublic := token.infos[classical.Slot].PublicKey
			state, plan, err := recoveryTestPlan(t, token, cfg.Slots)
			if err != nil || !plan.changes[0].generate || !plan.changes[0].replace {
				t.Fatalf("hybrid replacement did not require a new key: %v", err)
			}
			switch point {
			case "publication":
				token.failPublication = true
			case "certificate":
				token.failCertificate = true
			case "seed discard":
				token.failPQWrite, token.failPQSlot = true, byte(classical.Slot.Key)
			}
			if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
				t.Fatal("expected interrupted replacement")
			}
			newPublic := token.infos[classical.Slot].PublicKey
			cert, generations := bytes.Clone(token.certs[classical.Slot].Raw), token.generations
			token.failPQWrite, token.failPublication, token.failCertificate, token.verified = false, false, false, false
			state, plan, err = recoveryTestPlan(t, token, cfg.Slots)
			mustSetup(t, err)
			regenerate := point != "publication"
			if plan.changes[0].generate != regenerate {
				t.Fatalf("unexpected recovery plan: %+v", plan.changes[0])
			}
			_, err = recoveryTestApply(t, token, state, plan, regenerate)
			mustSetup(t, err)
			if regenerate {
				generations++
			}
			finalPublic := token.infos[classical.Slot].PublicKey
			finalCert := token.certs[classical.Slot]
			if token.generations != generations || setupPublicEqual(oldPublic, finalPublic) ||
				setupPublicEqual(newPublic, finalPublic) == regenerate || finalCert == nil ||
				bytes.Equal(cert, finalCert.Raw) == regenerate || declaresPIVHybrid(finalCert) || !setupPublicEqual(finalCert.PublicKey, finalPublic) {
				t.Fatal("retry did not preserve or replace the key and certificate as required")
			}
			obj, err := readCardPQObject(token, byte(classical.Slot.Key))
			if err != nil && !errors.Is(err, piv.ErrNotFound) {
				t.Fatal(err)
			}
			if obj != nil {
				defer clearCardPQObject(obj)
				if obj.hybrid >= 0 {
					t.Fatal("replacement retained the old hybrid seed")
				}
			}
			pins, err := readEnrollmentPins(token, token.serial)
			if err != nil || pins.Pending || len(pins.Slots) != 1 || len(pins.Records) != 0 || pins.Slots[0].SignatureAlgorithm != ssh.KeyAlgoECDSA384 {
				t.Fatalf("replacement did not publish the standalone enrollment: %+v, %v", pins, err)
			}
		})
	}
}

type stagingCredentialTestCard struct {
	objects  map[uint32][]byte
	pin      string
	verified bool
	verifyN  int
}

func (c *stagingCredentialTestCard) ReadObject(tag uint32) ([]byte, error) {
	if slices.Contains(pivPINProtectedTags, tag) && !c.verified {
		return nil, cardStoreTestStatus(0x6982)
	}
	data, ok := c.objects[tag]
	if !ok {
		return nil, piv.ErrNotFound
	}
	return bytes.Clone(data), nil
}

func (c *stagingCredentialTestCard) VerifyPIN(pin string) error {
	c.verifyN++
	if pin != c.pin {
		return piv.AuthErr{Retries: 2}
	}
	c.verified = true
	return nil
}

func TestStagingDefaultCredentials(t *testing.T) {
	for _, tc := range []struct {
		name       string
		objects    map[uint32][]byte
		pin        string
		wantErr    bool
		wantVerify int
	}{
		{"fresh with PIN-gated empty objects", nil, piv.DefaultPIN, false, 1},
		{"stored credentials", map[uint32][]byte{0x5fc109: {1}}, piv.DefaultPIN, true, 1},
		{"oversized public object", map[uint32][]byte{0x5fc106: make([]byte, setupLargeObject+1)}, piv.DefaultPIN, true, 0},
		{"oversized protected object", map[uint32][]byte{0x5fc108: make([]byte, setupLargeObject+1)}, piv.DefaultPIN, true, 1},
		{"non-default PIN", nil, "654321", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &stagingCredentialTestCard{objects: tc.objects, pin: tc.pin}
			err := checkStagingDefaultCredentials(card)
			if card.verifyN != tc.wantVerify ||
				tc.wantErr && (err == nil || err.Error() != setupMsgStagingDefaultCredentialsPopulated) ||
				!tc.wantErr && err != nil {
				t.Fatalf("credential check = %v (verify=%d), wantErr=%t verify=%d", err, card.verifyN, tc.wantErr, tc.wantVerify)
			}
		})
	}
}

func TestPendingSplitRecoveryRejectsPresentCertificate(t *testing.T) {
	token := newRecoveryTestToken()
	slots := defaultSplitSigningSlots()
	state, plan, err := recoveryTestPlan(t, token, slots)
	mustSetup(t, err)
	token.failCertificate = true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
		t.Fatal("expected interrupted certificate write")
	}
	token.failCertificate, token.verified = false, false
	state, plan, err = recoveryTestPlan(t, token, slots)
	mustSetup(t, err)
	slot := byte(slots[0].Slot.Key)
	// A pending split rekey can both recover and discard an old seed.
	plan.dropPQ[slot] = true
	cert := &x509.Certificate{PublicKey: token.infos[slots[0].Slot].PublicKey, Raw: []byte("current certificate")}
	token.certs = map[piv.Slot]*x509.Certificate{slots[0].Slot: cert}
	plan.changes[0].certificate = cert
	plan.changes[0].generate, plan.changes[0].replace = true, true
	if !plan.changes[0].newPQ || plan.changes[0].staleCertificate {
		t.Fatal("fixture must be a non-stale pending split rekey")
	}
	token.writes = nil
	generations := token.generations
	_, err = recoveryTestApply(t, token, state, plan, false)
	if err == nil || err.Error() != fmt.Sprintf(setupMsgPendingCertificateNotEmpty, slot) || len(token.writes) != 0 || token.generations != generations {
		t.Fatalf("pending split recovery accepted a present certificate: %v", err)
	}
}

func TestResumePendingPublicationPreservesSeedsAndPublicIDs(t *testing.T) {
	cfg := loadPlacementConfig(t, `identities:
  - name: ""
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9a"
  - name: sign-p384
    algorithm: ssh-mldsa87-p384
    piv-slot: "9c"
  - name: kem
    algorithm: mlkem768x25519
    piv-slot: "9d"
  - name: kem-p384
    algorithm: mlkem768p384
    piv-slot: "9e"
`)
	for _, tc := range []struct {
		name         string
		additive     bool
		lostManifest bool
	}{
		{"fresh inferred signing", false, false},
		{"fresh P-384 signing after lost manifest", false, true},
		{"additive original YAML", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := enrollmentTestEnv(t)
			token := newRecoveryTestToken()
			if tc.lostManifest {
				token.version = piv.Version{Major: 5, Minor: 6} // Same default suite as 5.2.4, with KeyInfo for this fake.
			}
			original, err := selectSetupForToken(token, cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			var oldObject, oldPublic []byte
			if tc.additive {
				state, plan, err := recoveryTestPlan(t, token, defaultSplitSigningSlots())
				if err != nil {
					t.Fatal(err)
				}
				index, err := recoveryTestApply(t, token, state, plan, true)
				if err != nil {
					t.Fatal(err)
				}
				oldObject = bytes.Clone(token.objects[cardPQDataTag(0x9a)])
				oldPublic = bytes.Clone(setupPQRecord(index, 0x9a).Pub)
				token.verified = false
			}
			slots := freshSigningSlots(token.version)
			if tc.additive {
				slots = original
			}
			state, plan, err := recoveryTestPlan(t, token, slots)
			if err != nil {
				t.Fatal(err)
			}
			token.failPublication = true
			if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
				t.Fatal("expected failure during public publication")
			}
			token.failPublication = false
			objects := make(map[byte][]byte)
			publicIDs := make(map[byte][sha256.Size]byte)
			for _, sc := range slots {
				if !sc.isSplit() {
					continue
				}
				slot := byte(sc.Slot.Key)
				objects[slot] = bytes.Clone(token.objects[cardPQDataTag(slot)])
				obj, err := parseCardPQObject(slot, objects[slot])
				if err != nil {
					t.Fatalf("missing sealed seed in slot %02x: %v", slot, err)
				}
				record, err := readHybridRecord(token, sc.Slot)
				if !obj.ownsHybrid() || err != nil {
					t.Fatalf("missing PIV hybrid in slot %02x: %v", slot, err)
				}
				publicIDs[slot] = sha256.Sum256(record.Pub)
			}
			iris := bytes.Clone(token.objects[cardPQIrisObject])
			generations := token.generations
			token.verified = false
			version := token.version
			if tc.lostManifest {
				delete(token.objects, cardManifestObject)
				token.version = piv.Version{Major: 5, Minor: 2, Patch: 4}
			}
			implicit, err := selectSetupForToken(token, parsedConfig{}, func(slot piv.Slot) (bool, error) {
				_, ok := token.infos[slot]
				return ok, nil
			})
			token.version = version
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = recoveryTestPlan(t, token, implicit)
			if tc.additive {
				if err == nil {
					t.Fatal("configless subset was not rejected")
				}
				marker := token.objects[cardManifestObject]
				delete(token.objects, cardManifestObject)
				_, _, err := recoveryTestPlan(t, token, implicit)
				if err == nil {
					t.Fatal("missing manifest allowed recovery of only one of several seeds")
				}
				token.objects[cardManifestObject] = marker
				slots, err = selectSetupForToken(token, cfg, nil)
				if err != nil || !slices.Equal(slots, original) {
					t.Fatalf("original YAML layout changed: %v", err)
				}
			} else {
				if err != nil {
					t.Fatalf("default signing recovery rejected: %v", err)
				}
				slots = implicit
			}
			state, plan, err = recoveryTestPlan(t, token, slots)
			if err != nil {
				t.Fatal(err)
			}
			token.writes = nil
			index, err := recoveryTestApply(t, token, state, plan, false)
			if err != nil {
				t.Fatal(err)
			}
			if token.serialAfterPIN || token.generations != generations {
				t.Fatal("recovery reselected the applet or generated a PIV key")
			}
			if !bytes.Equal(iris, token.objects[cardPQIrisObject]) {
				t.Fatal("recovery rewrote the Iris key")
			}
			key, err := readCardPQKey(token)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(key)
			for slot, before := range objects {
				if !bytes.Equal(before, token.objects[cardPQDataTag(slot)]) || slices.Contains(token.writes, cardPQDataTag(slot)) {
					t.Fatalf("recovery rewrote the sealed seed in slot %02x", slot)
				}
				record := setupPQRecord(index, slot)
				if record == nil {
					t.Fatalf("missing recovered public identity in slot %02x", slot)
				}
				if publicIDs[slot] != sha256.Sum256(record.Pub) {
					t.Fatalf("public identity changed in slot %02x", slot)
				}
				seed, err := openCardPQRecord(token, key, record, true)
				clear(seed)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.additive && (!bytes.Equal(oldObject, token.objects[cardPQDataTag(0x9a)]) || !bytes.Equal(oldPublic, setupPQRecord(index, 0x9a).Pub)) {
				t.Fatal("additive recovery changed the already pinned signing identity")
			}
			pins, err := readEnrollmentPins(token, token.serial)
			if err != nil || pins.Pending || len(pins.Records) != len(objects) {
				t.Fatalf("recovered enrollment was not published: %v", err)
			}
			if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
				t.Fatalf("recovery wrote local metadata: %v, %v", entries, err)
			}
		})
	}
}

func missingManifestFixture(t *testing.T) (*recoveryTestToken, []slotConfig, *enrollmentPins) {
	t.Helper()
	card := newRecoveryTestToken()
	card.version = piv.Version{Major: 5, Minor: 4, Patch: 2}
	cfg := loadPlacementConfig(t, `identities:
  - {name: cloudflare.sock,     algorithm: ssh-classical,    piv-slot: "9a"}
  - {name: jdc.sock,            algorithm: ssh-classical,    piv-slot: "9c"}
  - {name: other.sock,          algorithm: ecdh-classical,   piv-slot: "9d"}
  - {name: cloudflare-pq.sock,  algorithm: ssh-mldsa87-p384, piv-slot: "95"}
  - {name: jdc-pq.sock,         algorithm: ssh-mldsa87-p384, piv-slot: "94"}
  - {name: cloudflare-kem.sock, algorithm: mlkem768p384,     piv-slot: "93"}
  - {name: jdc-kem.sock,        algorithm: mlkem768p384,     piv-slot: "92"}
`)
	slots, err := selectSetupForToken(card, cfg, nil)
	mustSetup(t, err)
	card.certs = make(map[piv.Slot]*x509.Certificate)
	for _, sc := range slots[:2] {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		mustSetup(t, err)
		card.certs[sc.Slot] = &x509.Certificate{PublicKey: &key.PublicKey}
		card.infos[sc.Slot] = reconcileInfo(&key.PublicKey, piv.AlgorithmEC256)
	}
	state, plan, err := recoveryTestPlan(t, card, slots)
	mustSetup(t, err)
	card.failPublication, card.loseManifest = true, true
	if _, err := recoveryTestApply(t, card, state, plan, true); err == nil {
		t.Fatal("expected the final manifest update to fail")
	}
	card.failPublication, card.verified, card.writes = false, false, nil
	if _, present := card.objects[cardManifestObject]; present || len(card.objects[cardManifestShardTag(1, 0)]) == 0 {
		t.Fatal("expected missing root and surviving public shard")
	}
	var keys pqIndex
	for _, sc := range slots[3:] {
		record, err := readHybridRecord(card, sc.Slot)
		mustSetup(t, err)
		keys.Keys = append(keys.Keys, *record)
	}
	// The empty legacy KeyManagement slot was skipped in the original setup.
	want, err := makeEnrollmentPins(card, card.serial, slices.Concat(slots[:2], slots[3:]), &keys)
	mustSetup(t, err)
	return card, slots, want
}

func TestRecoverMissingManifestOnlyPublishesPublicMetadata(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	fixture, original, want := missingManifestFixture(t)
	if _, err := selectSetupForToken(fixture, parsedConfig{}, nil); !errors.Is(err, errUnpinnedPQSeed) || !strings.Contains(err.Error(), "original complete configuration") {
		t.Fatalf("missing configuration lost the recovery diagnosis: %v", err)
	}
	_, bank0, err := cardManifestEncode(want, 0)
	mustSetup(t, err)
	wrongKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mustSetup(t, err)
	seedTag := cardPQDataTag(byte(original[3].Slot.Key))
	obj, err := readCardPQObject(fixture, byte(original[3].Slot.Key))
	mustSetup(t, err)
	corruptSeed := bytes.Clone(fixture.objects[seedTag])
	ciphertext := obj.entries[obj.hybrid].value
	corruptSeed[bytes.Index(corruptSeed, ciphertext)+len(ciphertext)-1] ^= 1
	clearCardPQObject(obj)
	rootOnly := []uint32{cardManifestObject}
	otherBank := []uint32{cardManifestShardTag(0, 0), cardManifestObject}
	for _, tc := range []struct {
		name       string
		mutate     func(*recoveryTestToken, *[]slotConfig)
		afterPlan  func(*recoveryTestToken)
		wantErr    string
		wantWrites []uint32
	}{
		{name: "reuse bank 0 when bank 1 empty", mutate: func(c *recoveryTestToken, _ *[]slotConfig) {
			delete(c.objects, cardManifestShardTag(1, 0))
			c.objects[cardManifestShardTag(0, 0)] = bank0[0]
		}, wantWrites: rootOnly},
		{name: "use other bank", mutate: func(c *recoveryTestToken, _ *[]slotConfig) {
			c.objects[cardManifestShardTag(1, 0)] = []byte("different public data")
		}, wantWrites: otherBank},
		{name: "both banks occupied", mutate: func(c *recoveryTestToken, _ *[]slotConfig) {
			c.objects[cardManifestShardTag(1, 0)] = []byte("different public data")
			c.objects[cardManifestShardTag(0, 0)] = []byte("foreign object")
		}, wantErr: "neither enrollment public bank"},
		{name: "incomplete config", mutate: func(_ *recoveryTestToken, slots *[]slotConfig) {
			*slots = (*slots)[:len(*slots)-1]
		}, wantErr: setupMsgUntrackedPQSeeds},
		{name: "omitted authentication key", mutate: func(_ *recoveryTestToken, slots *[]slotConfig) {
			*slots = (*slots)[1:]
		}, wantErr: setupMsgUntrackedPQSeeds},
		{name: "changed policy", mutate: func(_ *recoveryTestToken, slots *[]slotConfig) {
			(*slots)[3].pinPolicy = piv.PINPolicyNever
		}, wantErr: setupMsgUntrackedPQSeeds},
		{name: "wrong hardware key", mutate: func(c *recoveryTestToken, slots *[]slotConfig) {
			slot := (*slots)[3].Slot
			info := c.infos[slot]
			info.PublicKey = wrongKey.Public()
			c.infos[slot] = info
		}, wantErr: "does not match the current card key"},
		{name: "missing Iris", mutate: func(c *recoveryTestToken, _ *[]slotConfig) {
			delete(c.objects, cardPQIrisObject)
		}, wantErr: "reading PIN-protected Iris sealing key"},
		{name: "damaged seed", mutate: func(c *recoveryTestToken, _ *[]slotConfig) {
			c.objects[seedTag] = corruptSeed
		}, wantErr: "authenticating PIV hybrid"},
		{name: "root came back", afterPlan: func(c *recoveryTestToken) {
			c.objects[cardManifestObject] = []byte("unexpected enrollment object")
		}, wantErr: "card enrollment already exists"},
		{name: "stale seed on staging firmware", mutate: func(c *recoveryTestToken, _ *[]slotConfig) {
			c.objects[cardPQDataTag(0x82)] = c.objects[cardPQDataTag(0x95)]
		}, wantErr: setupMsgUntrackedPQSeeds},
		{name: "stale seed on unaffected firmware", mutate: func(c *recoveryTestToken, _ *[]slotConfig) {
			c.objects[cardPQDataTag(0x82)] = c.objects[cardPQDataTag(0x95)]
			c.version.Patch = 3
		}, wantWrites: rootOnly},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := *fixture
			card.infos, card.certs, card.objects = maps.Clone(fixture.infos), maps.Clone(fixture.certs), maps.Clone(fixture.objects)
			card.authorizations = 0
			slots := slices.Clone(original)
			if tc.mutate != nil {
				tc.mutate(&card, &slots)
			}
			state, plan, err := recoveryTestPlan(t, &card, slots)
			if err == nil && tc.afterPlan != nil {
				tc.afterPlan(&card)
			}
			objects := make(map[uint32][]byte, len(card.objects))
			for tag, data := range card.objects {
				objects[tag] = bytes.Clone(data)
			}
			if err == nil {
				_, err = recoveryTestApply(t, &card, state, plan, false)
			}
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("recovery error = %v, want %q", err, tc.wantErr)
			}
			if !slices.Equal(card.writes, tc.wantWrites) || card.certMutations != fixture.certMutations || card.generations != fixture.generations || card.serialAfterPIN {
				t.Fatalf("recovery touched more than new public metadata: writes=%x", card.writes)
			}
			for tag, data := range objects {
				if !bytes.Equal(card.objects[tag], data) {
					t.Fatalf("recovery changed existing object %06x", tag)
				}
			}
			if tc.wantErr == "" {
				pins, err := readEnrollmentPins(&card, card.serial)
				mustSetup(t, err)
				if !cardManifestSamePins(pins, want) {
					t.Fatal("recovery changed the layout or public identities")
				}
			}
		})
	}
}

func TestPre53RecoverMissingManifestBeforeAttestationClearsPIN(t *testing.T) {
	token := newRecoveryTestToken()
	sc := slotConfig{Slot: piv.SlotAuthentication, Name: "legacy-pq", Purpose: PurposeSignature,
		Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384, touchPolicy: piv.TouchPolicyNever}
	slots := []slotConfig{sc}
	original := recoveryTestEnroll(t, token, slots)
	pins, err := readEnrollmentPins(token, token.serial)
	mustSetup(t, err)
	delete(token.objects, cardManifestObject)
	token.version = piv.Version{Major: 4, Minor: 3, Patch: 7}
	token.writes = nil
	generations, certMutations := token.generations, token.certMutations
	objects := make(map[uint32][]byte, len(token.objects))
	for tag, data := range token.objects {
		objects[tag] = bytes.Clone(data)
	}
	deviceCert, slotCert := legacyAttestationFixture(t)
	// The signed fixture has a P-256 key; expose the enrolled P-384 key in
	// this fake while retaining its signed firmware and policy extensions.
	attested := *slotCert
	attested.PublicKey = token.infos[sc.Slot].PublicKey
	card := &pre53RecoveryTestToken{recoveryTestToken: token, deviceCert: deviceCert, slotCert: &attested}
	state, err := loadSetupState(card)
	mustSetup(t, err)
	selected, err := preflightSetup(card.Version(), slots)
	mustSetup(t, err)
	plan, err := planSetupReconciliation(card, state.serial, selected, state.pins, state.store)
	mustSetup(t, err)
	mustSetup(t, preparePendingSetupRecovery(card, state, &plan))
	mustSetup(t, preflightSetupPQRecords(card, state.store, plan, true))
	if !plan.recoveringManifest {
		t.Fatal("expected missing-manifest recovery")
	}
	authorized := false
	index, err := applySetupReconciliation(card, state, plan, func() ([]byte, error) {
		authorized = true
		card.verified = true
		return make([]byte, 24), nil
	}, func(sc setupSlot) (crypto.PublicKey, error) {
		t.Fatalf("unexpected PIV key generation for %s", sc.Slot)
		return nil, nil
	})
	mustSetup(t, err)
	if !authorized || !card.clearedPIN {
		t.Fatal("recovery did not authorize before attestation cleared the PIN")
	}
	if !slices.Equal(token.writes, []uint32{cardManifestObject}) || token.generations != generations ||
		token.certMutations != certMutations || token.serialAfterPIN || !bytes.Equal(index.Keys[0].Pub, original.Keys[0].Pub) {
		t.Fatalf("recovery changed more than the manifest: writes=%x", token.writes)
	}
	for tag, data := range objects {
		if !bytes.Equal(token.objects[tag], data) {
			t.Fatalf("recovery changed existing object %06x", tag)
		}
	}
	got, err := readEnrollmentPins(card, token.serial)
	mustSetup(t, err)
	if !cardManifestSamePins(got, pins) {
		t.Fatal("recovery changed the public enrollment")
	}
}

func failedSigningRecoveryFixture(t *testing.T) (*recoveryTestToken, []slotConfig) {
	t.Helper()
	token := newRecoveryTestToken()
	slots := defaultSplitSigningSlots()
	state, plan, err := recoveryTestPlan(t, token, slots)
	if err != nil {
		t.Fatal(err)
	}
	token.failPublication = true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
		t.Fatal("expected interrupted publication")
	}
	token.failPublication = false
	token.verified = false
	return token, slots
}

func TestPendingRecoveryRejectsMismatchesWithoutWrites(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*testing.T, *recoveryTestToken)
	}{
		{"wrong token serial", func(t *testing.T, token *recoveryTestToken) {
			token.serial++
		}},
		{"changed card key", func(t *testing.T, token *recoveryTestToken) {
			info := token.infos[piv.SlotAuthentication]
			info.PublicKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)).Public()
			token.infos[piv.SlotAuthentication] = info
		}},
		{"damaged ciphertext", func(t *testing.T, token *recoveryTestToken) {
			data := token.objects[cardPQDataTag(0x9a)]
			obj, err := readCardPQObject(token, 0x9a)
			if err != nil {
				t.Fatal(err)
			}
			ciphertext := obj.entries[obj.hybrid].value
			start := bytes.Index(data, ciphertext)
			data[start+len(ciphertext)-1]++
		}},
		{"missing pending marker and hybrid certificate", func(_ *testing.T, token *recoveryTestToken) {
			delete(token.objects, cardManifestObject)
			delete(token.certs, piv.SlotAuthentication)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, slots := failedSigningRecoveryFixture(t)
			tc.mutate(t, token)
			token.writes = nil
			generations := token.generations
			state, plan, err := recoveryTestPlan(t, token, slots)
			if err == nil {
				_, err = recoveryTestApply(t, token, state, plan, false)
			}
			if err == nil {
				t.Fatal("mismatched or unauthenticated pending seed was accepted")
			}
			if len(token.writes) != 0 || token.generations != generations || token.serialAfterPIN {
				t.Fatalf("failed recovery mutated the card or reselected the applet: writes=%x", token.writes)
			}
		})
	}
}

func TestPendingRecoveryRefusesAlreadyReplacedPinnedRecord(t *testing.T) {
	token := newRecoveryTestToken()
	signing := defaultSplitSigningSlots()
	state, plan, err := recoveryTestPlan(t, token, signing)
	if err != nil {
		t.Fatal(err)
	}
	_, err = recoveryTestApply(t, token, state, plan, true)
	if err != nil {
		t.Fatal(err)
	}
	token.verified = false
	kem := slotConfig{Slot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"}
	selected := append(append([]slotConfig(nil), signing...), kem)
	state, plan, err = recoveryTestPlan(t, token, selected)
	if err != nil {
		t.Fatal(err)
	}
	token.failPublication = true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
		t.Fatal("expected interrupted publication")
	}
	token.failPublication = false
	replacement, err := deriveSetupPQRecord(signing[0], token.infos[piv.SlotAuthentication].PublicKey, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := hybridCertificate(replacement)
	if err != nil {
		t.Fatal(err)
	}
	token.certs[piv.SlotAuthentication] = cert
	token.verified = false
	token.writes = nil
	_, _, err = recoveryTestPlan(t, token, selected)
	if err == nil || len(token.writes) != 0 {
		t.Fatalf("already replaced record did not fail closed: %v", err)
	}
}

func TestSetupReplacesOwnedHybridAndKeepsOtherEnrollment(t *testing.T) {
	token := newRecoveryTestToken()
	signing := defaultSplitSigningSlots()[0]
	kem := slotConfig{Slot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"}
	recoveryTestEnroll(t, token, []slotConfig{signing, kem})
	kept := bytes.Clone(token.objects[cardPQDataTag(byte(kem.Slot.Key))])
	keptCert := bytes.Clone(token.certs[kem.Slot].Raw)
	before := bytes.Clone(token.certs[signing.Slot].Raw)
	signing.SignatureAlgorithm = pqwire.KeyAlgoMLDSA87P384
	s, plan, err := recoveryTestPlan(t, token, []slotConfig{signing})
	if err != nil || !plan.changes[0].replace || !plan.changes[0].generate ||
		!bytes.Equal(plan.changes[0].certificate.Raw, before) {
		t.Fatalf("owned hybrid not scheduled for replacement: %v", err)
	}
	token.failDelete = true // Rekey must replace the certificate without deleting it.
	if _, err := recoveryTestApply(t, token, s, plan, true); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(token.certs[signing.Slot].Raw, before) ||
		!bytes.Equal(token.objects[cardPQDataTag(byte(kem.Slot.Key))], kept) ||
		!bytes.Equal(token.certs[kem.Slot].Raw, keptCert) {
		t.Fatal("replacement did not change only the selected identity")
	}
	got, err := readAndValidateSplit(token, token.serial, []slotConfig{kem, signing})
	if err != nil || len(got.Keys) != 2 {
		t.Fatalf("replacement enrollment did not resolve: %v", err)
	}

	signing.Provider, signing.SignatureAlgorithm = "legacy", ""
	token.verified = false
	s, plan, err = recoveryTestPlan(t, token, []slotConfig{signing})
	if err != nil || !plan.changes[0].skip || plan.changes[0].replace || plan.changes[0].generate || len(plan.dropPQ) != 0 {
		t.Fatalf("hybrid-to-classical selection was not skipped: %v", err)
	}
	if len(plan.slots) != 2 || !slices.ContainsFunc(plan.slots, func(sc slotConfig) bool { return sc.Slot == signing.Slot && sc.isSplit() }) {
		t.Fatal("skipping classical selection lost the existing hybrid")
	}
}

func TestResumeInterruptedReplacement(t *testing.T) {
	for _, tc := range []struct {
		name, point, sibling string
	}{
		{"pending marker", "pending marker", "pinned"},
		{"generated key", "generated key", "pinned"},
		{"PQ record", "PQ record", "pinned"},
		{"certificate publication", "certificate publication", "pinned"},
		{"empty marker", "pending marker", ""},
		{"dormant record", "pending marker", "dormant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := newRecoveryTestToken()
			signing := defaultSplitSigningSlots()[0]
			kem := slotConfig{Slot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"}
			if tc.sibling == "dormant" {
				kem.KEMCurve = ""
			}
			slots := []slotConfig{signing}
			if tc.sibling != "" {
				slots = append(slots, kem)
			}
			initial := recoveryTestEnroll(t, token, slots)
			oldPublic := bytes.Clone(setupPQRecord(initial, byte(signing.Slot.Key)).Pub)
			oldCert := bytes.Clone(token.certs[signing.Slot].Raw)
			var keptPublic, keptObject, keptCert []byte
			if tc.sibling != "" {
				keptPublic = bytes.Clone(setupPQRecord(initial, byte(kem.Slot.Key)).Pub)
				keptObject = bytes.Clone(token.objects[cardPQDataTag(byte(kem.Slot.Key))])
				keptCert = bytes.Clone(token.certs[kem.Slot].Raw)
			}
			if tc.sibling == "dormant" {
				pins, err := readEnrollmentPins(token, token.serial)
				if err != nil {
					t.Fatal(err)
				}
				pins.Slots = pins.Slots[:1]
				if err := writeEnrollmentPins(token, nil, pins, true); err != nil {
					t.Fatal(err)
				}
			}
			signing.SignatureAlgorithm = pqwire.KeyAlgoMLDSA87P384
			state, plan, err := recoveryTestPlan(t, token, []slotConfig{signing})
			if err != nil || !plan.changes[0].replace || !plan.changes[0].generate {
				t.Fatalf("replacement was not planned: %v", err)
			}
			switch tc.point {
			case "generated key":
				token.failPQWrite, token.failPQSlot = true, byte(signing.Slot.Key)
			case "PQ record":
				token.failCertificate = true
			case "certificate publication":
				token.failPublication = true
			}
			if tc.point == "pending marker" {
				interruptBeforeRecoveryTestGeneration(t, token, state, plan)
			} else if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
				t.Fatal("expected interrupted replacement")
			}
			token.failPQWrite, token.failCertificate, token.failPublication = false, false, false
			wantSlots, wantRecords := 0, 0
			if tc.sibling == "pinned" {
				wantSlots = 1
			}
			if tc.sibling != "" {
				wantRecords = 1
			}
			marker, err := readEnrollmentPinsForSetup(token, token.serial, true)
			if err != nil || !marker.Pending || len(marker.Slots) != wantSlots || len(marker.Records) != wantRecords ||
				(wantSlots != 0 && marker.Slots[0].Slot != kem.Slot.Key) ||
				(wantRecords != 0 && marker.Records[0].Slot != byte(kem.Slot.Key)) {
				t.Fatalf("unexpected pending marker: %+v, %v", marker, err)
			}
			if tc.point != "certificate publication" && (token.certs[signing.Slot] == nil || !bytes.Equal(token.certs[signing.Slot].Raw, oldCert)) {
				t.Fatal("old certificate did not survive until publication of its replacement")
			}
			generations := token.generations
			token.verified = false
			state, plan, err = recoveryTestPlan(t, token, []slotConfig{signing})
			if err != nil {
				t.Fatalf("planning recovery: %v", err)
			}
			regenerate := tc.point == "pending marker" || tc.point == "generated key"
			result, err := recoveryTestApply(t, token, state, plan, regenerate)
			if err != nil {
				t.Fatalf("resuming replacement: %v", err)
			}
			if regenerate {
				generations++
			}
			if token.generations != generations {
				t.Fatalf("unexpected generation count: got %d, want %d", token.generations, generations)
			}
			if tc.sibling != "" {
				if !bytes.Equal(token.objects[cardPQDataTag(byte(kem.Slot.Key))], keptObject) ||
					!bytes.Equal(token.certs[kem.Slot].Raw, keptCert) {
					t.Fatal("recovery changed the unrelated identity")
				}
			}
			pins, err := readEnrollmentPins(token, token.serial)
			if err != nil || pins.Pending || len(pins.Slots) != wantSlots+1 {
				t.Fatalf("replacement enrollment was not published: %+v, %v", pins, err)
			}
			record := setupPQRecord(result, byte(signing.Slot.Key))
			if record == nil || bytes.Equal(record.Pub, oldPublic) {
				t.Fatal("replacement hybrid was not published")
			}
			slots = []slotConfig{signing}
			if tc.sibling == "pinned" {
				slots = append(slots, kem)
			}
			result, err = readAndValidateSplit(token, token.serial, slots)
			if err != nil {
				t.Fatalf("replacement hybrid is unusable: %v", err)
			}
			if tc.sibling != "" {
				record := setupPQRecord(result, byte(kem.Slot.Key))
				if record == nil || !bytes.Equal(record.Pub, keptPublic) {
					t.Fatal("published enrollment changed the unrelated identity")
				}
			}
		})
	}
}

func TestPendingReplacementRefusesUnownedHybrid(t *testing.T) {
	token := newRecoveryTestToken()
	signing := defaultSplitSigningSlots()[0]
	kem := slotConfig{Slot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"}
	recoveryTestEnroll(t, token, []slotConfig{signing, kem})
	signing.SignatureAlgorithm = pqwire.KeyAlgoMLDSA87P384
	state, plan, err := recoveryTestPlan(t, token, []slotConfig{signing})
	if err != nil {
		t.Fatal(err)
	}
	interruptBeforeRecoveryTestGeneration(t, token, state, plan)
	tag := cardPQDataTag(byte(signing.Slot.Key))
	obj, err := parseCardPQObject(byte(signing.Slot.Key), token.objects[tag])
	if err != nil || !obj.ownsHybrid() {
		t.Fatalf("missing owned hybrid: %v", err)
	}
	external := append([]byte(cardPQDataMagic), obj.binding...)
	external = append(external, obj.entries[obj.hybrid].raw...)
	token.objects[tag] = bytes.Clone(external)
	cert := bytes.Clone(token.certs[signing.Slot].Raw)
	token.verified = false
	token.writes = nil
	generations := token.generations
	state, plan, err = recoveryTestPlan(t, token, []slotConfig{signing})
	if err == nil {
		_, err = recoveryTestApply(t, token, state, plan, false)
	}
	if err == nil || len(token.writes) != 0 || token.generations != generations ||
		!bytes.Equal(external, token.objects[tag]) || !bytes.Equal(cert, token.certs[signing.Slot].Raw) {
		t.Fatalf("unowned hybrid was not protected: %v", err)
	}
}

func TestPendingReplacementAuthenticatesOldSeed(t *testing.T) {
	token := newRecoveryTestToken()
	signing := defaultSplitSigningSlots()[0]
	recoveryTestEnroll(t, token, []slotConfig{signing})
	signing.SignatureAlgorithm = pqwire.KeyAlgoMLDSA87P384
	manifest := bytes.Clone(token.objects[cardManifestObject])
	tag := cardPQDataTag(byte(signing.Slot.Key))
	obj, err := readCardPQObject(token, byte(signing.Slot.Key))
	if err != nil || !obj.ownsHybrid() {
		t.Fatalf("missing owned hybrid: %v", err)
	}
	ciphertext := obj.entries[obj.hybrid].value
	offset := bytes.Index(token.objects[tag], ciphertext)
	if offset < 0 {
		t.Fatal("hybrid ciphertext not found")
	}
	token.objects[tag][offset+len(ciphertext)-1]++
	clearCardPQObject(obj)
	token.writes = nil
	generations := token.generations
	state, plan, err := recoveryTestPlan(t, token, []slotConfig{signing})
	if err == nil {
		_, err = recoveryTestApply(t, token, state, plan, false)
	}
	if err == nil || len(token.writes) != 0 || token.generations != generations ||
		!bytes.Equal(manifest, token.objects[cardManifestObject]) {
		t.Fatalf("unauthenticated old seed was replaced: %v", err)
	}
}

func TestResumeBeforeHybridCertificatePublication(t *testing.T) {
	testResumeBeforeHybridCertificatePublication(t, defaultSplitSigningSlots()[0])
}

func TestResumePendingP256Hybrid(t *testing.T) {
	testResumeBeforeHybridCertificatePublication(t, slotConfig{
		Slot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p256",
	})
}

func testResumeBeforeHybridCertificatePublication(t *testing.T, sc slotConfig) {
	t.Helper()
	card := newRecoveryTestToken()
	slots := []slotConfig{sc}
	state, plan, err := recoveryTestPlan(t, card, slots)
	if err != nil {
		t.Fatal(err)
	}
	card.failCertificate = true
	if _, err := recoveryTestApply(t, card, state, plan, true); err == nil {
		t.Fatal("expected a failed certificate write")
	}
	tag := cardPQDataTag(byte(sc.Slot.Key))
	seedObject := bytes.Clone(card.objects[tag])
	card.failCertificate, card.verified = false, false
	state, plan, err = recoveryTestPlan(t, card, slots)
	if err != nil {
		t.Fatal(err)
	}
	if i, ok := plan.recoverPQ[byte(sc.Slot.Key)]; plan.changes[0].generate || !plan.changes[0].newPQ || !ok || i != 0 {
		t.Fatalf("owned pending seed was not selected for recovery: %+v", plan)
	}
	result, err := recoveryTestApply(t, card, state, plan, false)
	if err != nil {
		t.Fatal(err)
	}
	record, err := sc.pqRecord(result)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readHybridRecord(card, sc.Slot)
	if err != nil || !bytes.Equal(got.Pub, record.Pub) || !bytes.Equal(seedObject, card.objects[tag]) {
		t.Fatalf("recovery changed the sealed record or public key: %v", err)
	}
	pins, err := readEnrollmentPins(card, card.serial)
	if err != nil || pins.Pending || len(pins.Slots) != 1 || pins.Slots[0].KEMCurve != sc.KEMCurve {
		t.Fatalf("recovered %s enrollment: %+v, %v", sc.pqSuite(), pins, err)
	}
}

func TestPendingRecoveryDoesNotWrapAnotherStandaloneKey(t *testing.T) {
	token, slots := failedSigningRecoveryFixture(t)
	extra := slotConfig{Slot: piv.SlotSignature, Name: "extra", Purpose: PurposeSignature, Provider: "split"}
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)).Public()
	token.infos[extra.Slot] = reconcileInfo(public, piv.AlgorithmEd25519)
	token.writes = nil
	_, plan, err := recoveryTestPlan(t, token, append(slots, extra))
	if err != nil || len(plan.changes) != 2 {
		t.Fatalf("planning recovery: %+v, %v", plan, err)
	}
	change := plan.changes[1]
	if !change.generate || !change.newPQ || !change.replace || change.public != nil || len(token.writes) != 0 {
		t.Fatalf("unseeded key was not marked for replacement: %+v", change)
	}
}

func TestPendingRecoveryRejectsDifferentHybridSuite(t *testing.T) {
	token := newRecoveryTestToken()
	original := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"}
	state, plan, err := recoveryTestPlan(t, token, []slotConfig{original})
	if err != nil {
		t.Fatal(err)
	}
	token.failCertificate = true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil {
		t.Fatal("expected interrupted certificate publication")
	}
	token.failCertificate, token.verified = false, false
	other := slotConfig{Slot: original.Slot, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}
	token.writes = nil
	generations := token.generations
	state, plan, err = recoveryTestPlan(t, token, []slotConfig{other})
	if err == nil {
		_, err = recoveryTestApply(t, token, state, plan, false)
	}
	if err == nil || len(token.writes) != 0 || token.generations != generations {
		t.Fatalf("pending seed was rebound to another suite: %v", err)
	}
}

func TestPendingRekeyCanReplaceVerifiedOldSeedAfterApproval(t *testing.T) {
	token := newRecoveryTestToken()
	slot := piv.SlotAuthentication
	signing := slotConfig{Slot: slot, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}
	agreement := slotConfig{Slot: slot, Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p384"}
	recoveryTestEnroll(t, token, []slotConfig{signing})
	state, plan, err := recoveryTestPlan(t, token, []slotConfig{agreement})
	if err != nil {
		t.Fatal(err)
	}
	interruptBeforeRecoveryTestGeneration(t, token, state, plan)
	// An older delete-first build could lose the certificate before generation.
	delete(token.certs, slot)
	token.verified, token.writes = false, nil
	state, plan, err = recoveryTestPlan(t, token, []slotConfig{agreement})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recoveryTestApply(t, token, state, plan, false); err == nil || len(token.writes) != 0 {
		t.Fatalf("old seed was accepted for replacement without approval: %v", err)
	}

	b, err := newSetupBackup(state.serial, setupTestVersion)
	if err != nil {
		t.Fatal(err)
	}
	b.Scope, b.Phase = "agent-only", "applying"
	tx := &setupObjects{path: filepath.Join(t.TempDir(), "backup"), b: b}
	if err := tx.checkpointPlan(state, plan); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(tx.path)
	if err != nil {
		t.Fatal(err)
	}
	restore := func() {
		t.Helper()
		tx.b, err = loadSetupBackup(tx.path, state.serial, setupTestVersion)
		if err != nil {
			t.Fatal(err)
		}
		state, plan, err = tx.b.plan()
		if err != nil {
			t.Fatal(err)
		}
	}
	restore()
	declined := errors.New("replacement declined")
	var prompt bytes.Buffer
	plan.confirmPendingRekey = pendingRekeyConfirmation(&prompt, func() error { return declined })
	token.verified = false
	generations := token.generations
	if _, err := recoveryTestApply(t, token, state, plan, false); !errors.Is(err, declined) {
		t.Fatalf("saved-plan decline was not honored: %v", err)
	}
	after, err := os.ReadFile(tx.path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) || len(token.writes) != 0 || token.generations != generations || token.certs[slot] != nil {
		t.Fatal("declined refinement mutated card or checkpoint")
	}

	restore()
	prompt.Reset()
	plan.confirmPendingRekey = pendingRekeyConfirmation(&prompt, func() error { return nil })
	token.verified = true
	key, err := readCardPQKey(token)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	previous, err := resolveDroppedPQRecords(token, state, &plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recoverPendingSetupRecords(token, token, state, &plan, key, previous); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prompt.String(), "Slot 9a") ||
		!strings.Contains(prompt.String(), signing.pqSuite()) || !strings.Contains(prompt.String(), agreement.pqSuite()) {
		t.Fatal("resumed confirmation omitted slot or old/new suites")
	}
	if err := tx.checkpointPlan(state, plan); err != nil {
		t.Fatal(err)
	}
	restore()
	if !plan.changes[0].generate || plan.changes[0].previous == nil || len(plan.recoverPQ) != 0 || len(token.writes) != 0 || token.generations != generations {
		t.Fatal("approved refinement was not durable before mutation")
	}
	if _, err := recoveryTestApply(t, token, state, plan, true); err != nil {
		t.Fatalf("could not finish the approved rekey: %v", err)
	}
	if _, err := readAndValidateSplit(token, token.serial, []slotConfig{agreement}); err != nil {
		t.Fatalf("replacement could not be read after publication: %v", err)
	}
}

func TestSetupReplacesExternalP256Hybrid(t *testing.T) {
	slot := reconcileRetired(t, 0x82)
	sc := slotConfig{Slot: slot, Name: "nopin", Purpose: PurposeSignature, Provider: "split",
		pinPolicy: piv.PINPolicyNever, touchPolicy: piv.TouchPolicyNever}
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kem := pqTestInputs(t)[1]
	extension, _, err := hybridPublicSPKI(&pqRecord{Slot: kem.Slot, Pub: kem.Pub})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), ExtraExtensions: []pkix.Extension{
		{Id: hybridExtensionOID, Critical: true, Value: extension},
	}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, oldKey.Public(), oldKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := cardKeyBinding(oldKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	value, err := encodeHybridSeedForOID(hybridMLKEM768OID, kem.Seed)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := cardPQEncodeEntry(cardPQHybrid, cardPQEntryPlain, value)
	if err != nil {
		t.Fatal(err)
	}
	card := newRecoveryTestToken()
	card.infos[slot] = reconcileInfo(oldKey.Public(), piv.AlgorithmEC256)
	card.certs = map[piv.Slot]*x509.Certificate{slot: cert}
	card.objects[cardPQDataTag(byte(slot.Key))] = append(append([]byte(cardPQDataMagic), binding...), entry...)
	state, plan, err := recoveryTestPlan(t, card, []slotConfig{sc})
	if err != nil {
		t.Fatal(err)
	}
	requireExternalReplacementDiff(t, state, plan)
	index, err := recoveryTestApply(t, card, state, plan, true)
	if err != nil {
		t.Fatal(err)
	}
	record, err := sc.pqRecord(index)
	if err != nil {
		t.Fatal(err)
	}
	clearSeed, err := openCardPQRecord(card, nil, record, false)
	clear(clearSeed)
	if err != nil {
		t.Fatalf("replacement did not install a plaintext signing seed: %v", err)
	}
	if card.infos[slot].TouchPolicy != piv.TouchPolicyNever {
		t.Fatal("replacement ignored the requested touch policy")
	}
}

func TestSetupReplacesExternalP256SigningHybrid(t *testing.T) {
	card := newRecoveryTestToken()
	slot := reconcileRetired(t, 0x82)
	slots := []slotConfig{{Slot: slot, Name: "sign", Purpose: PurposeSignature, Provider: "split"}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustSetup(t, err)
	card.infos[slot] = reconcileInfo(key.Public(), piv.AlgorithmEC256)
	sign := pqTestInputs(t)[0]
	extension, _, err := hybridPublicSPKI(&pqRecord{Slot: byte(slot.Key), Pub: sign.Pub})
	mustSetup(t, err)
	setCertificate := func(value []byte) {
		t.Helper()
		cert, err := unsignedSlotCertificate(key.Public(), []pkix.Extension{{Id: hybridExtensionOID, Critical: true, Value: value}}, "hybrid")
		mustSetup(t, err)
		card.certs = map[piv.Slot]*x509.Certificate{slot: cert}
	}
	setCertificate(extension)
	state, plan, err := recoveryTestPlan(t, card, slots)
	mustSetup(t, err)
	requireExternalReplacementDiff(t, state, plan)
	setCertificate(append(extension, 0))
	if _, _, err := recoveryTestPlan(t, card, slots); err == nil {
		t.Fatal("accepted trailing data in the ML-DSA-44 extension")
	}
}

func requireExternalReplacementDiff(t *testing.T, state setupState, plan setupReconciliation) {
	t.Helper()
	var diff bytes.Buffer
	printSetupChanges(&diff, plan.changes, state.pins, true)
	if !strings.Contains(diff.String(), "Replace Retired(82)") {
		t.Fatalf("missing replacement in setup diff: %s", &diff)
	}
}

func externalKEMHybridFixture(t *testing.T, curve string) (*recoveryTestToken, slotConfig, []byte) {
	t.Helper()
	card := newRecoveryTestToken()
	slot, _ := piv.RetiredKeyManagementSlot(0x82)
	sc := slotConfig{Slot: slot, Name: "kem", Purpose: PurposeEncryption, Provider: "split", KEMCurve: curve}
	state, plan, err := recoveryTestPlan(t, card, []slotConfig{sc})
	if err != nil {
		t.Fatal(err)
	}
	first, err := recoveryTestApply(t, card, state, plan, true)
	if err != nil {
		t.Fatal(err)
	}
	id := cardPQDataTag(byte(slot.Key))
	obj, err := parseCardPQObject(byte(slot.Key), card.objects[id])
	if err != nil || !obj.ownsHybrid() {
		t.Fatalf("missing agent-owned standard credential: %v", err)
	}
	// Leave the exact standard record and certificate, without agent ownership.
	external := append([]byte(cardPQDataMagic), obj.binding...)
	external = append(external, obj.entries[obj.hybrid].raw...)
	card.objects[id] = bytes.Clone(external)
	delete(card.objects, cardManifestObject)
	card.verified = false
	return card, sc, first.Keys[0].Pub
}

func TestAdoptExternalP256HybridWithoutRewritingIt(t *testing.T) {
	testAdoptExternalHybridWithoutRewritingIt(t, "p256")
}

func TestAdoptExternalP384HybridWithoutRewritingIt(t *testing.T) {
	testAdoptExternalHybridWithoutRewritingIt(t, "p384")
}

func testAdoptExternalHybridWithoutRewritingIt(t *testing.T, curve string) {
	t.Helper()
	card, sc, oldPublic := externalKEMHybridFixture(t, curve)
	slot := sc.Slot
	id := cardPQDataTag(byte(slot.Key))
	external := bytes.Clone(card.objects[id])
	state, plan, err := recoveryTestPlan(t, card, []slotConfig{sc})
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Clone(card.certs[slot].Raw)
	card.writes, card.certMutations = nil, 0
	adopted, err := recoveryTestApply(t, card, state, plan, false)
	if err != nil {
		t.Fatal(err)
	}
	record, err := sc.pqRecord(adopted)
	if err != nil || !bytes.Equal(record.Pub, oldPublic) || card.certMutations != 0 ||
		!bytes.Equal(card.objects[id], external) || !bytes.Equal(card.certs[slot].Raw, raw) ||
		slices.Contains(card.writes, id) || slices.Contains(card.writes, cardPQIrisObject) {
		t.Fatal("adoption changed the existing hybrid identity")
	}
	sc.Provider, sc.KEMCurve = "legacy", ""
	if _, err := configuredPublicKey(card, sc); err == nil {
		t.Fatal("exposed the classical part of a hybrid")
	}
	card.verified = false
	card.writes = nil
	state, plan, err = recoveryTestPlan(t, card, []slotConfig{sc})
	if err != nil || len(plan.changes) != 1 || !plan.changes[0].skip ||
		plan.changes[0].generate || plan.changes[0].replace || len(plan.dropPQ) != 0 ||
		!setupOnlySkipped(plan, state.pins, false) || len(card.writes) != 0 ||
		!bytes.Equal(card.objects[id], external) || !bytes.Equal(card.certs[slot].Raw, raw) {
		t.Fatalf("classical selection changed or exposed an external hybrid: %+v, %v", plan, err)
	}
}

func TestSetupReplacesAdoptedP256Hybrid(t *testing.T) {
	card, sc, oldPublic := externalKEMHybridFixture(t, "p256")
	tag := cardPQDataTag(byte(sc.Slot.Key))
	external := bytes.Clone(card.objects[tag])
	recoveryTestEnroll(t, card, []slotConfig{sc})
	if !bytes.Equal(card.objects[tag], external) {
		t.Fatal("adoption rewrote the external seed")
	}

	sc.pinPolicy = piv.PINPolicyNever
	slots := []slotConfig{sc}
	shared, err := cardPQEncodeEntry("other.example/data", cardPQEntryPlain, []byte{1})
	mustSetup(t, err)
	card.objects[tag] = append(bytes.Clone(external), shared...)
	card.writes = nil
	if _, _, err := recoveryTestPlan(t, card, slots); err == nil || len(card.writes) != 0 {
		t.Fatalf("replacement did not protect the shared object: %v", err)
	}
	card.objects[tag] = external
	state, plan, err := recoveryTestPlan(t, card, slots)
	mustSetup(t, err)
	if state.pins == nil || state.store == nil {
		t.Fatal("adoption did not pin the external hybrid")
	}
	requireExternalReplacementDiff(t, state, plan)
	index, err := recoveryTestApply(t, card, state, plan, true)
	mustSetup(t, err)
	record, err := sc.pqRecord(index)
	mustSetup(t, err)
	obj, err := readCardPQObject(card, record.Slot)
	mustSetup(t, err)
	defer clearCardPQObject(obj)
	if !obj.ownsHybrid() || bytes.Equal(record.Pub, oldPublic) || card.infos[sc.Slot].PINPolicy != piv.PINPolicyNever {
		t.Fatal("replacement did not install a new owned P-256 hybrid with the requested policy")
	}
}

func TestSetupReplacesIncompatibleExternalP384Hybrid(t *testing.T) {
	for _, changeSuite := range []bool{true, false} {
		name := "PIN policy"
		if changeSuite {
			name = "signing suite"
		}
		t.Run(name, func(t *testing.T) {
			card, sc, _ := externalKEMHybridFixture(t, "p384")
			oldInfo := card.infos[sc.Slot]
			wantPIN := piv.PINPolicyOnce
			if changeSuite {
				sc.Purpose, sc.KEMCurve, sc.SignatureAlgorithm = PurposeSignature, "", pqwire.KeyAlgoMLDSA87P384
			} else {
				sc.pinPolicy, wantPIN = piv.PINPolicyNever, piv.PINPolicyNever
			}
			slots := []slotConfig{sc}
			if changeSuite {
				baseKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				card.infos[piv.SlotAuthentication] = reconcileInfo(baseKey.Public(), piv.AlgorithmEC256)
				tag := cardPQDataTag(byte(sc.Slot.Key))
				external := card.objects[tag]
				shared, err := cardPQEncodeEntry("other.example/data", cardPQEntryPlain, []byte{1})
				if err != nil {
					t.Fatal(err)
				}
				for _, data := range [][]byte{append(bytes.Clone(external), shared...), []byte("foreign object")} {
					card.objects[tag] = data
					state, plan, err := recoveryTestPlan(t, card, slots)
					if err == nil {
						t.Fatal("preflight accepted shared or foreign data")
					}
					requireExternalReplacementDiff(t, state, plan)
				}
				card.objects[tag] = external
			}
			state, plan, err := recoveryTestPlan(t, card, slots)
			if err != nil {
				t.Fatal(err)
			}
			requireExternalReplacementDiff(t, state, plan)
			if changeSuite {
				func() {
					card.failGeneration = true
					defer func() {
						if recovered := recover(); recovered != "generation interrupted" {
							t.Fatalf("expected interrupted generation, got %v", recovered)
						}
					}()
					_, _ = recoveryTestApply(t, card, state, plan, true)
				}()
				card.failGeneration, card.verified = false, false
				if _, _, err := recoveryTestPlan(t, card, defaultSplitSigningSlots()); err == nil {
					t.Fatal("retry omitted the reserved external slot")
				}
				newKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				binding, err := cardKeyBinding(newKey.Public())
				if err != nil {
					t.Fatal(err)
				}
				tag := cardPQDataTag(byte(sc.Slot.Key))
				external := card.objects[tag]
				rebound, newInfo := bytes.Clone(external), oldInfo
				copy(rebound[len(cardPQDataMagic):], binding)
				newInfo.PublicKey = newKey.Public()
				card.infos[sc.Slot], card.objects[tag] = newInfo, rebound
				if _, _, err := recoveryTestPlan(t, card, slots); err == nil {
					t.Fatal("retry authorized replacement of a different key")
				}
				card.infos[sc.Slot], card.objects[tag] = oldInfo, external
				state, plan, err = recoveryTestPlan(t, card, slots)
				if err != nil {
					t.Fatal(err)
				}
				requireExternalReplacementDiff(t, state, plan)
			}
			index, err := recoveryTestApply(t, card, state, plan, true)
			if err != nil {
				t.Fatal(err)
			}
			record, err := sc.pqRecord(index)
			if err != nil {
				t.Fatal(err)
			}
			var key []byte
			if wantPIN != piv.PINPolicyNever {
				key, err = readCardPQKey(card)
				if err != nil {
					t.Fatal(err)
				}
				defer clear(key)
			}
			seed, err := openCardPQRecord(card, key, record, wantPIN != piv.PINPolicyNever)
			clear(seed)
			if err != nil {
				t.Fatalf("replacement seed is not usable: %v", err)
			}
			if changeSuite {
				card.verified = false
				saved, err := resolveRuntimeSlots(card, parsedConfig{})
				if err != nil || !slices.ContainsFunc(saved, func(sc slotConfig) bool {
					return sc.Slot == piv.SlotAuthentication && !sc.isSplit()
				}) {
					t.Fatalf("retry did not preserve the base identity: %+v, %v", saved, err)
				}
			}
			if got := card.infos[sc.Slot]; got.PINPolicy != wantPIN || setupPublicEqual(got.PublicKey, oldInfo.PublicKey) {
				t.Fatalf("replacement did not generate a key with PIN policy %v", wantPIN)
			}
		})
	}
}
