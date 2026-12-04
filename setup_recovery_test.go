package main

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
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type recoveryTestToken struct {
	setupObjectTestToken
	verified        bool
	serialAfterPIN  bool
	failPublication bool
	failCertificate bool
	writes          []uint32
	generations     int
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
	if c.failPublication && tag == cardManifestObject && data[len(cardManifestMagic)+4]&cardManifestPending == 0 {
		return cardStoreTestStatus(0x6700)
	}
	return c.setupObjectTestToken.WriteObject(key, tag, data)
}

func (c *recoveryTestToken) SetCertificate(key []byte, slot piv.Slot, cert *x509.Certificate) error {
	if c.failCertificate {
		return errors.New("certificate write interrupted")
	}
	return c.setupObjectTestToken.SetCertificate(key, slot, cert)
}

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
	selected, err := preflightSetup(token.version, slots, 0, piv.TouchPolicyAlways)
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
	return applySetupReconciliation(token, state, plan, func() []byte {
		token.verified = true
		return make([]byte, 24)
	}, func(sc setupSlot) crypto.PublicKey {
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
		case piv.AlgorithmEC256:
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub = key.Public()
		case piv.AlgorithmEC384:
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			pub = key.Public()
		default:
			t.Fatalf("unexpected PIV algorithm %v", sc.Algorithm)
		}
		token.infos[sc.Slot] = piv.KeyInfo{PublicKey: pub, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return pub
	})
}

func TestResumePendingPublicationPreservesSeedsAndPublicIDs(t *testing.T) {
	cfg, err := loadConfig("config_test.yaml")
	if err != nil || !cfg.ExplicitSlots {
		t.Fatalf("loading original YAML: %v", err)
	}
	for _, tc := range []struct {
		name     string
		additive bool
		full     bool
	}{
		{"fresh inferred signing", false, false},
		{"additive original YAML", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := enrollmentTestEnv(t)
			token := newRecoveryTestToken()
			original, err := selectSetupForToken(token, cfg, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			var oldObject, oldPublic []byte
			if tc.additive {
				state, plan, err := recoveryTestPlan(t, token, defaultSplitSigningSlots())
				if err != nil {
					t.Fatal(err)
				}
				f, err := recoveryTestApply(t, token, state, plan, true)
				if err != nil {
					t.Fatal(err)
				}
				oldObject = bytes.Clone(token.objects[cardPQDataBase|0x9a])
				oldPublic = bytes.Clone(setupPQRecord(f, 0x9a).Pub)
				token.verified = false
			}
			slots := defaultSplitSigningSlots()
			if tc.full {
				slots = original
			}
			state, plan, err := recoveryTestPlan(t, token, slots)
			if err != nil {
				t.Fatal(err)
			}
			token.failPublication = true
			if _, err := recoveryTestApply(t, token, state, plan, true); err == nil || !strings.Contains(err.Error(), "publishing public enrollment") {
				t.Fatalf("expected failure during public publication, got %v", err)
			}
			token.failPublication = false
			objects := make(map[byte][]byte)
			publicIDs := make(map[byte][sha256.Size]byte)
			for _, sc := range slots {
				if !sc.isSplit() {
					continue
				}
				slot := byte(sc.Slot.Key)
				if sc.isPureSoftwareKEM() {
					slot = 0
				}
				objects[slot] = bytes.Clone(token.objects[cardPQDataBase|uint32(slot)])
				obj, err := parseCardPQObject(slot, objects[slot])
				if err != nil {
					t.Fatalf("missing sealed seed in slot %02x: %v", slot, err)
				}
				if slot == 0 {
					if obj.owned < 0 {
						t.Fatal("missing standalone seed")
					}
					continue
				}
				r, err := readHybridRecord(token, sc.Slot)
				if !obj.ownsHybrid() || err != nil {
					t.Fatalf("missing PIV hybrid in slot %02x: %v", slot, err)
				}
				publicIDs[slot] = sha256.Sum256(r.Pub)
			}
			iris := bytes.Clone(token.objects[cardPQIrisObject])
			generations := token.generations
			token.verified = false
			implicit, err := selectSetupForToken(token, parsedConfig{}, false, func(slot piv.Slot) (bool, error) {
				_, ok := token.infos[slot]
				return ok, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = recoveryTestPlan(t, token, implicit)
			if tc.full {
				if err == nil || !strings.Contains(err.Error(), "original YAML") {
					t.Fatalf("configless subset was not rejected: %v", err)
				}
			} else if err != nil {
				t.Fatalf("default signing recovery rejected: %v", err)
			}
			if tc.full {
				slots, err = selectSetupForToken(token, cfg, false, nil)
				if err != nil || !slices.Equal(slots, original) {
					t.Fatalf("original YAML layout changed: %v", err)
				}
			} else {
				slots = implicit
			}
			state, plan, err = recoveryTestPlan(t, token, slots)
			if err != nil {
				t.Fatal(err)
			}
			token.writes = nil
			f, err := recoveryTestApply(t, token, state, plan, false)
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
				if !bytes.Equal(before, token.objects[cardPQDataBase|uint32(slot)]) || slices.Contains(token.writes, cardPQDataBase|uint32(slot)) {
					t.Fatalf("recovery rewrote the sealed seed in slot %02x", slot)
				}
				r := setupPQRecord(f, slot)
				if r == nil {
					t.Fatalf("missing recovered public identity in slot %02x", slot)
				}
				if slot != 0 && publicIDs[slot] != sha256.Sum256(r.Pub) {
					t.Fatalf("public identity changed in slot %02x", slot)
				}
				seed, err := openCardPQRecord(token, key, token.serial, r)
				clear(seed)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.additive && (!bytes.Equal(oldObject, token.objects[cardPQDataBase|0x9a]) || !bytes.Equal(oldPublic, setupPQRecord(f, 0x9a).Pub)) {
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

func failedSigningRecoveryFixture(t *testing.T) (*recoveryTestToken, []slotConfig) {
	t.Helper()
	token := newRecoveryTestToken()
	slots := defaultSplitSigningSlots()
	state, plan, err := recoveryTestPlan(t, token, slots)
	if err != nil {
		t.Fatal(err)
	}
	token.failPublication = true
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil || !strings.Contains(err.Error(), "publishing public enrollment") {
		t.Fatalf("expected interrupted publication: %v", err)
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
			data := token.objects[cardPQDataBase|0x9a]
			obj, err := readCardPQObject(token, 0x9a)
			if err != nil {
				t.Fatal(err)
			}
			ciphertext := obj.entries[obj.hybrid].value
			start := bytes.Index(data, ciphertext)
			data[start+len(ciphertext)-1] ^= 1
		}},
		{"missing pending marker", func(t *testing.T, token *recoveryTestToken) {
			delete(token.objects, cardManifestObject)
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
	if _, err := recoveryTestApply(t, token, state, plan, true); err == nil || !strings.Contains(err.Error(), "publishing public enrollment") {
		t.Fatalf("expected interrupted publication: %v", err)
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
	initial := []slotConfig{signing, kem}
	s, plan, err := recoveryTestPlan(t, token, initial)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recoveryTestApply(t, token, s, plan, true); err != nil {
		t.Fatal(err)
	}
	kept := bytes.Clone(token.objects[cardPQDataBase|kem.Slot.Key])
	keptCert := bytes.Clone(token.certs[kem.Slot].Raw)
	before := bytes.Clone(token.certs[signing.Slot].Raw)
	signing.SignatureAlgorithm = KeyAlgoMLDSA87P384
	token.verified = false
	s, plan, err = recoveryTestPlan(t, token, []slotConfig{signing})
	if err != nil || !plan.changes[0].replace || !plan.changes[0].generate ||
		!bytes.Equal(plan.changes[0].certificate.Raw, before) {
		t.Fatalf("owned hybrid not scheduled for replacement: %v", err)
	}
	if _, err := recoveryTestApply(t, token, s, plan, true); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(token.certs[signing.Slot].Raw, before) ||
		!bytes.Equal(token.objects[cardPQDataBase|kem.Slot.Key], kept) ||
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
	if err != nil || !plan.changes[0].replace || !plan.changes[0].generate {
		t.Fatalf("retiring hybrid did not require replacement: %v", err)
	}
	if _, err := recoveryTestApply(t, token, s, plan, true); err != nil {
		t.Fatal(err)
	}
	pins, err := readEnrollmentPins(token, token.serial)
	if err != nil || len(pins.Records) != 1 || pins.Records[0].Slot != byte(kem.Slot.Key) {
		t.Fatalf("legacy replacement did not retire only the selected seed: %v", err)
	}
	if _, err := token.Certificate(signing.Slot); !errors.Is(err, piv.ErrNotFound) {
		t.Fatalf("stale hybrid certificate survived: %v", err)
	}
}

func TestResumeBeforeHybridCertificatePublication(t *testing.T) {
	card := newRecoveryTestToken()
	slots := defaultSplitSigningSlots()
	state, plan, err := recoveryTestPlan(t, card, slots)
	if err != nil {
		t.Fatal(err)
	}
	card.failCertificate = true
	if _, err := recoveryTestApply(t, card, state, plan, true); err == nil || !strings.Contains(err.Error(), "certificate write interrupted") {
		t.Fatalf("expected a failed certificate write, got %v", err)
	}
	seedObject := bytes.Clone(card.objects[cardPQDataBase|piv.SlotAuthentication.Key])
	card.failCertificate, card.verified = false, false
	state, plan, err = recoveryTestPlan(t, card, slots)
	if err != nil {
		t.Fatal(err)
	}
	result, err := recoveryTestApply(t, card, state, plan, false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readHybridRecord(card, piv.SlotAuthentication)
	if err != nil || !bytes.Equal(got.Pub, result.Keys[0].Pub) ||
		!bytes.Equal(seedObject, card.objects[cardPQDataBase|piv.SlotAuthentication.Key]) {
		t.Fatalf("recovery changed the sealed record or public key: %v", err)
	}
}

func TestAdoptExternalP256HybridWithoutRewritingIt(t *testing.T) {
	card := newRecoveryTestToken()
	slot, _ := piv.RetiredKeyManagementSlot(0x82)
	sc := slotConfig{Slot: slot, Name: "age", Purpose: PurposeEncryption, Provider: "split", KEMCurve: "p256"}
	state, plan, err := recoveryTestPlan(t, card, []slotConfig{sc})
	if err != nil {
		t.Fatal(err)
	}
	first, err := recoveryTestApply(t, card, state, plan, true)
	if err != nil {
		t.Fatal(err)
	}
	id := cardPQDataBase | slot.Key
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
	state, plan, err = recoveryTestPlan(t, card, []slotConfig{sc})
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Clone(card.certs[slot].Raw)
	card.writes = nil
	adopted, err := recoveryTestApply(t, card, state, plan, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(adopted.Keys[0].Pub, first.Keys[0].Pub) ||
		!bytes.Equal(card.objects[id], external) || !bytes.Equal(card.certs[slot].Raw, raw) ||
		slices.Contains(card.writes, id) || slices.Contains(card.writes, cardPQIrisObject) {
		t.Fatal("adoption changed the existing age identity")
	}
	sc.Provider, sc.KEMCurve = "legacy", ""
	if _, err := configuredPublicKey(card, sc); err == nil {
		t.Fatal("exposed the classical part of a hybrid")
	}
}
