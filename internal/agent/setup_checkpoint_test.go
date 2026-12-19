package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
)

type setupGenerationFake struct {
	enrollmentTestToken
	generated int
	lost      bool
	before    func()
}

func (c *setupGenerationFake) GenerateKey(_ []byte, slot piv.Slot, policy piv.Key) (crypto.PublicKey, error) {
	if c.before != nil {
		c.before()
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	c.generated++
	c.infos[slot] = piv.KeyInfo{PublicKey: &key.PublicKey, Algorithm: policy.Algorithm, PINPolicy: policy.PINPolicy, TouchPolicy: policy.TouchPolicy}
	if c.lost {
		return nil, errors.New("lost generation reply")
	}
	return &key.PublicKey, nil
}

func TestSetupRecordedReplacementRollsForwardSameSeed(t *testing.T) {
	tx := prepareObjectTest(t, &setupObjectFake{data: map[uint32][]byte{}}, false)
	tx.b.Phase = "applying"
	old, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mustSetup(t, err)
	sc := setupSlot{slotConfig: slotConfig{Slot: piv.SlotSignature, Provider: "split", Purpose: PurposeSignature, SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}, Key: piv.Key{Algorithm: piv.AlgorithmEC384, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}}
	oldDER, err := publicDER(&old.PublicKey)
	mustSetup(t, err)
	tx.b.Keys[sc.Slot.Key] = &setupSavedKey{Old: oldDER, OldPolicy: sc.Key, Target: sc.Key, Generate: true, KnownPolicy: true}
	key := bytes.Repeat([]byte{42}, 32)
	plan := setupReconciliation{changes: []setupChange{{slot: sc, generate: true, newPQ: true}}}
	inputs, err := tx.seeds([]slotConfig{sc.slotConfig}, plan, key)
	mustSetup(t, err)
	defer clearSetupPQInputs(inputs)
	raw, err := os.ReadFile(tx.path)
	mustSetup(t, err)
	if bytes.Contains(raw, key) || bytes.Contains(tx.b.Seeds[byte(sc.Slot.Key)].Data, inputs[0].Seed) {
		t.Fatal("plaintext sealing key or seed exported")
	}
	card := &setupGenerationFake{enrollmentTestToken: enrollmentTestToken{serial: 1234, version: piv.Version{Major: 5, Minor: 3}, infos: map[piv.Slot]piv.KeyInfo{}}}
	card.before = func() {
		b, err := loadSetupBackup(tx.path, 1234, setupTestVersion)
		if err != nil || !b.Keys[sc.Slot.Key].Started || len(b.Seeds[byte(sc.Slot.Key)].Data) == 0 {
			t.Fatalf("generation preceded seed/intent checkpoint: %v", err)
		}
	}
	_, err = tx.generate(card, sc, nil)
	mustSetup(t, err)
	tx = reloadObjectTest(t, tx)
	mustSetup(t, tx.validateKeys(card))
	pub, err := tx.generate(card, sc, nil)
	if err != nil || card.generated != 1 || !setupPublicEqual(pub, card.infos[sc.Slot].PublicKey) {
		t.Fatalf("replacement regenerated: %v", err)
	}
	again, err := tx.seeds([]slotConfig{sc.slotConfig}, plan, key)
	mustSetup(t, err)
	defer clearSetupPQInputs(again)
	if !bytes.Equal(inputs[0].Seed, again[0].Seed) {
		t.Fatal("recovery selected a different seed")
	}
	card.infos[sc.Slot] = piv.KeyInfo{PublicKey: &old.PublicKey, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
	if tx.validateKeys(card) == nil {
		t.Fatal("stale/reprovisioned hardware accepted")
	}
	tx.b.Operation = strings.Repeat("0", 32)
	if _, err := tx.seeds([]slotConfig{sc.slotConfig}, plan, key); err == nil {
		t.Fatal("sealed seed not bound to operation")
	}
	sc.Slot, sc.PINPolicy = piv.SlotAuthentication, piv.PINPolicyNever
	plan.changes[0].slot = sc
	unsealed, err := tx.seeds([]slotConfig{sc.slotConfig}, plan, nil)
	mustSetup(t, err)
	defer clearSetupPQInputs(unsealed)
	if !bytes.Equal(unsealed[0].Seed, tx.b.Seeds[byte(sc.Slot.Key)].Data) {
		t.Fatal("PIN-never seed was unexpectedly sealed")
	}
}

func TestSetupInitialIrisRecovery(t *testing.T) {
	for _, kind := range []string{"absent", "keyless", "unsent"} {
		t.Run(kind, func(t *testing.T) {
			card := &setupObjectFake{data: map[uint32][]byte{}, interrupt: cardPQIrisObject, unsent: kind == "unsent"}
			if kind == "keyless" {
				card.data[cardPQIrisObject] = []byte{0xe1, 0}
			}
			tx := prepareObjectTest(t, card, false)
			mustSetup(t, tx.drain(nil))
			if _, err := ensureCardPQKey(tx, nil); err == nil {
				t.Fatal("lost/unsent Iris reply ignored")
			}
			created := bytes.Clone(card.data[cardPQIrisObject])
			tx = reloadObjectTest(t, tx)
			card.interrupt, card.unsent = 0, false
			writes := len(card.writes)
			key, err := ensureCardPQKey(tx, nil)
			mustSetup(t, err)
			defer clear(key)
			if kind != "unsent" && (len(card.writes) != writes || !bytes.Equal(card.data[cardPQIrisObject], created)) {
				t.Fatal("recovery rotated the created Iris")
			}
			if kind == "unsent" && len(card.writes) != writes+1 {
				t.Fatal("unsent initial write was not retried")
			}
			sc := setupSlot{slotConfig: slotConfig{Slot: piv.SlotSignature, Provider: "split", Purpose: PurposeSignature, SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}, Key: piv.Key{PINPolicy: piv.PINPolicyOnce}}
			inputs, err := tx.seeds([]slotConfig{sc.slotConfig}, setupReconciliation{changes: []setupChange{{slot: sc, newPQ: true}}}, key)
			mustSetup(t, err)
			clearSetupPQInputs(inputs)
			b, err := loadSetupBackup(tx.path, 1234, setupTestVersion)
			mustSetup(t, err)
			if b.IrisExpected != nil || b.Objects[cardPQIrisObject] != nil || b.Controls[cardPQIrisObject] != objectDigest(setupObjectValue{true, card.data[cardPQIrisObject]}) {
				t.Fatal("seed checkpoint lacks durable Iris control or exported Iris")
			}
			delete(card.data, cardPQIrisObject)
			if kind == "keyless" {
				card.data[cardPQIrisObject] = []byte{0xe1, 0}
			}
			tx = &setupObjects{card: card, path: tx.path, b: b}
			tx.resetView()
			writes = len(card.writes)
			if tx.validateObjects() == nil {
				t.Fatal("old absent/keyless Iris accepted")
			}
			if _, err := ensureCardPQKey(tx, nil); err == nil || len(card.writes) != writes {
				t.Fatal("lost sealing key allowed reinitialization")
			}
		})
	}
}

func TestSetupLostGenerationReplyIsAmbiguous(t *testing.T) {
	tx := prepareObjectTest(t, &setupObjectFake{data: map[uint32][]byte{}}, false)
	sc := setupSlot{slotConfig: slotConfig{Slot: piv.SlotSignature}, Key: piv.Key{Algorithm: piv.AlgorithmEC384, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}}
	tx.b.Keys[sc.Slot.Key] = &setupSavedKey{Generate: true, Target: sc.Key}
	card := &setupGenerationFake{enrollmentTestToken: enrollmentTestToken{serial: 1234, version: piv.Version{Major: 5, Minor: 3}, infos: map[piv.Slot]piv.KeyInfo{}}, lost: true}
	if _, err := tx.generate(card, sc, nil); err == nil {
		t.Fatal("lost reply ignored")
	}
	tx = reloadObjectTest(t, tx)
	if err := tx.validateKeys(card); !errors.Is(err, errAmbiguousSetupKey) {
		t.Fatalf("generation gap auto-adopted: %v", err)
	}
	if _, err := tx.generate(card, sc, nil); !errors.Is(err, errAmbiguousSetupKey) || card.generated != 1 || len(tx.b.Keys[sc.Slot.Key].New) != 0 {
		t.Fatalf("ambiguous key regenerated or accepted: %v", err)
	}
}

func TestSetupMultipleGenerationGapsRefuseApproval(t *testing.T) {
	tx := prepareObjectTest(t, &setupObjectFake{data: map[uint32][]byte{}}, false)
	tx.b.Firmware, tx.b.Phase = piv.Version{Major: 5, Minor: 3}, "applying"
	card := &setupGenerationFake{enrollmentTestToken: enrollmentTestToken{serial: tx.b.Serial, version: tx.b.Firmware, infos: map[piv.Slot]piv.KeyInfo{}}}
	policy := piv.Key{Algorithm: piv.AlgorithmEC384, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}
	for _, slot := range []piv.Slot{piv.SlotAuthentication, piv.SlotSignature} {
		tx.b.Keys[slot.Key] = &setupSavedKey{Generate: true, Started: true, Target: policy}
		_, err := card.GenerateKey(nil, slot, policy)
		mustSetup(t, err)
	}
	err := tx.approveAmbiguousKeys(card, nil, func(string) (bool, error) {
		t.Fatal("offered approval for multiple uncheckpointed keys")
		return false, nil
	})
	if err == nil || errors.Is(err, errAmbiguousSetupKey) || err.Error() != setupMsgMultipleAmbiguousKeys {
		t.Fatalf("expected corrupt recovery journal error, got %v", err)
	}
}

type confirmationAttestationCard struct {
	*legacyAttestationToken
	generations int
	onAttest    func()
}

func (c *confirmationAttestationCard) Attest(slot piv.Slot) (*x509.Certificate, error) {
	if c.onAttest != nil {
		c.onAttest()
	}
	return c.legacyAttestationToken.Attest(slot)
}
func (c *confirmationAttestationCard) GenerateKey([]byte, piv.Slot, piv.Key) (crypto.PublicKey, error) {
	c.generations++
	return nil, errors.New("confirmation must not regenerate")
}

func TestGenerationGapOperatorConfirmation(t *testing.T) {
	for _, mode := range []string{"approve", "decline", "nil", "noninteractive", "control-changed", "other-key-invalid", "recorded-new-mismatch", "wrong-policy", "control-changes-during-prompt", "checkpoint-fails"} {
		t.Run(mode, func(t *testing.T) {
			const control = uint32(0x5fc106)
			objects := &setupObjectFake{data: map[uint32][]byte{control: []byte("control")}}
			tx := prepareObjectTest(t, objects, false)
			device, live := legacyAttestationFixture(t)
			old, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			mustSetup(t, err)
			oldDER, err := publicDER(&old.PublicKey)
			mustSetup(t, err)
			liveDER, err := publicDER(live.PublicKey)
			mustSetup(t, err)
			policy := piv.Key{Algorithm: piv.AlgorithmEC256, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}
			tx.b.Firmware, tx.b.Phase = piv.Version{Major: 4, Minor: 3, Patch: 7}, "applying"
			tx.b.Keys[piv.SlotAuthentication.Key] = &setupSavedKey{Old: oldDER, OldPolicy: policy, Target: policy, KnownPolicy: true, Generate: true, Started: true}
			pinVerified := true
			objects.onRead = func(tag uint32) error {
				if !pinVerified && (tag == 0x5fc109 || tag == cardPQIrisObject) {
					return errors.New("PIN verification required")
				}
				return nil
			}
			verifyPIN := func() error {
				pinVerified = true
				return nil
			}
			card := &confirmationAttestationCard{
				legacyAttestationToken: &legacyAttestationToken{enrollmentTestToken: enrollmentTestToken{serial: 1234, version: tx.b.Firmware}, deviceCert: device, slotCert: live},
				onAttest:               func() { pinVerified = false },
			}
			switch mode {
			case "control-changed":
				objects.data[control] = []byte("changed")
			case "other-key-invalid":
				tx.b.Keys[piv.SlotSignature.Key] = &setupSavedKey{Old: oldDER, KnownPolicy: true, OldPolicy: policy}
			case "recorded-new-mismatch":
				tx.b.Keys[piv.SlotAuthentication.Key].New = oldDER
			case "wrong-policy":
				tx.b.Keys[piv.SlotAuthentication.Key].Target.TouchPolicy = piv.TouchPolicyAlways
			}
			mustSetup(t, tx.save())
			if mode == "approve" {
				if err := tx.validateKeys(card); !errors.Is(err, errAmbiguousSetupKey) {
					t.Fatalf("uncheckpointed same-policy key adopted: %v", err)
				}
			}
			before, err := os.ReadFile(tx.path)
			mustSetup(t, err)
			calls := 0
			var confirm func(string) (bool, error)
			if mode != "nil" {
				confirm = func(prompt string) (bool, error) {
					calls++
					if !strings.Contains(prompt, setupPublicFingerprint(oldDER)) || !strings.Contains(prompt, setupPublicFingerprint(liveDER)) || len(tx.b.Keys[piv.SlotAuthentication.Key].New) != 0 {
						t.Fatal("fingerprints missing or key adopted before approval")
					}
					switch mode {
					case "noninteractive":
						return false, errors.New("interactive terminal unavailable")
					case "control-changes-during-prompt":
						objects.data[control] = []byte("changed while answering")
					case "checkpoint-fails":
						mustSetup(t, os.Mkdir(tx.path+".tmp", 0700))
					}
					return mode != "decline", nil
				}
			}
			err = tx.approveAmbiguousKeys(card, verifyPIN, confirm)
			after, readErr := os.ReadFile(tx.path)
			mustSetup(t, readErr)
			if mode == "approve" {
				if err != nil || calls != 1 {
					t.Fatalf("approved recovery failed: %v", err)
				}
				b, err := loadSetupBackup(tx.path, 1234, tx.b.Firmware)
				if err != nil || !bytes.Equal(b.Keys[piv.SlotAuthentication.Key].New, liveDER) {
					t.Fatalf("approved key not durable: %v", err)
				}
				tx.b = b
				mustSetup(t, tx.validateKeys(card))
				mustSetup(t, tx.approveAmbiguousKeys(card, verifyPIN, func(string) (bool, error) { t.Fatal("recorded key prompted again"); return false, nil }))
				if err := tx.approveAmbiguousKeys(card, func() error { return errors.New("pin verify failed") }, func(string) (bool, error) { t.Fatal("prompted after verifyPIN error"); return false, nil }); err == nil {
					t.Fatal("verifyPIN error ignored")
				}
				pub, err := tx.generate(card, setupSlot{slotConfig: slotConfig{Slot: piv.SlotAuthentication}, Key: policy}, nil)
				if err != nil || !setupPublicEqual(pub, live.PublicKey) {
					t.Fatalf("approved key not reused: %v", err)
				}
			} else {
				if err == nil || !bytes.Equal(before, after) || (mode != "recorded-new-mismatch" && len(tx.b.Keys[piv.SlotAuthentication.Key].New) != 0) {
					t.Fatalf("failed confirmation changed checkpoint: %v", err)
				}
				noPrompt := mode == "nil" || mode == "control-changed" || mode == "other-key-invalid" || mode == "recorded-new-mismatch" || mode == "wrong-policy"
				if (noPrompt && calls != 0) || (!noPrompt && calls != 1) {
					t.Fatal("confirmation happened at the wrong time")
				}
			}
			if card.generations != 0 || card.infoCalls != 0 || len(objects.writes) != 0 {
				t.Fatal("confirmation mutated hardware or bypassed attestation")
			}
		})
	}
}

func diagnosticHybridObject(t *testing.T, pub crypto.PublicKey, owned bool) []byte {
	t.Helper()
	binding, err := cardKeyBinding(pub)
	mustSetup(t, err)
	data := append([]byte(cardPQDataMagic), binding...)
	if owned {
		entry, err := cardPQEncodeEntry(cardPQHybridOwner, cardPQEntryPlain, nil)
		mustSetup(t, err)
		data = append(data, entry...)
	}
	entry, err := cardPQEncodeEntry(cardPQHybrid, cardPQEntryPlain, []byte("opaque seed entry"))
	mustSetup(t, err)
	return append(data, entry...)
}

func TestStagedHybridCannotFallBackToUpstreamP256(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, legacy := legacyAttestationFixture(t)
	upstream := *legacy
	upstream.Issuer = pkix.Name{Organization: []string{"yubikey-agent"}}
	hybrid, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	mustSetup(t, err)
	card := &enrollmentTestToken{serial: 1234, version: setupTestVersion, certs: map[piv.Slot]*x509.Certificate{piv.SlotAuthentication: &upstream}, objects: map[uint32][]byte{}}
	path, err := setupBackupPath(card.serial)
	mustSetup(t, err)
	mustSetup(t, os.MkdirAll(filepath.Dir(path), 0700))
	mustSetup(t, os.WriteFile(path, []byte("unrelated recovery file"), 0600))
	if _, _, err := findSetupBackup(card); err == nil {
		t.Fatal("affected setup ignored corrupt checkpoint")
	}
	cause := errors.New("inconsistent enrollment")
	if setupRecoveryHint(card, cause) == cause {
		t.Fatal("affected inconsistency omitted recovery guidance")
	}
	configs := []parsedConfig{{}, {ExplicitSlots: true, Slots: defaultSlotConfig()}}
	for _, cfg := range configs {
		if slots, err := resolveRuntimeSlots(card, cfg); err != nil || len(slots) != 1 || slots[0].Slot != piv.SlotAuthentication {
			t.Fatalf("healthy upstream identity rejected: %v", err)
		}
	}
	tag := cardPQDataTag(byte(piv.SlotSignature.Key))
	card.objects[tag] = diagnosticHybridObject(t, &hybrid.PublicKey, true)
	for _, cfg := range configs {
		if slots, err := resolveRuntimeSlots(card, cfg); !errors.Is(err, errUnpinnedPQSeed) || slots != nil || !strings.Contains(err.Error(), path) {
			t.Fatalf("staged hybrid fell back to legacy: %v", err)
		}
	}
	mustSetup(t, os.Remove(path))
	if _, err := resolveRuntimeSlots(card, parsedConfig{}); !errors.Is(err, errUnpinnedPQSeed) {
		t.Fatalf("missing file hid pending enrollment: %v", err)
	}
	card.objects[tag] = diagnosticHybridObject(t, &hybrid.PublicKey, false)
	if _, err := resolveRuntimeSlots(card, parsedConfig{}); err != nil || card.writes != 0 {
		t.Fatalf("foreign object blocked runtime or caused mutation: %v", err)
	}
	mustSetup(t, os.WriteFile(path, []byte("corrupt checkpoint"), 0600))
	card.version, card.serialErr = piv.Version{Major: 5, Minor: 4, Patch: 3}, errors.New("serial must not be read")
	if path, b, err := findSetupBackup(card); err != nil || path != "" || b != nil || setupRecoveryHint(card, cause) != cause {
		t.Fatalf("newer firmware consulted recovery: %v", err)
	}
	if _, err := prepareSetupObjects(&setupObjectFake{}, 1234, card.version, setupState{}, setupReconciliation{}, func(string) (bool, error) { t.Fatal("newer setup prompted"); return false, nil }); err == nil {
		t.Fatal("newer firmware accepted staging")
	}
}

func TestNeedsSetupObjectStaging(t *testing.T) {
	for _, tc := range []struct {
		version piv.Version
		want    bool
	}{
		{piv.Version{Patch: 1}, false},
		{piv.Version{Major: 4, Minor: 2}, true},
		{piv.Version{Major: 4, Minor: 3, Patch: 7}, true},
		{piv.Version{Major: 5, Minor: 2, Patch: 4}, true},
		{piv.Version{Major: 5, Minor: 3}, true},
		{piv.Version{Major: 5, Minor: 4, Patch: 2}, true},
		{piv.Version{Major: 5, Minor: 4, Patch: 3}, false},
		{piv.Version{Major: 5, Minor: 5}, false},
		{piv.Version{Major: 6}, false},
	} {
		t.Run(fmt.Sprintf("%d.%d.%d", tc.version.Major, tc.version.Minor, tc.version.Patch), func(t *testing.T) {
			if got := needsSetupObjectStaging(tc.version); got != tc.want {
				t.Fatalf("needsSetupObjectStaging(%v) = %v, want %v", tc.version, got, tc.want)
			}
		})
	}
}

func TestSetupStagesAndFindsCheckpointOn542(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	card := newRecoveryTestToken()
	card.version = piv.Version{Major: 5, Minor: 4, Patch: 2}
	const largeCert = 2885
	fake := &setupObjectFake{data: map[uint32][]byte{
		piv.SlotAuthentication.Object: bytes.Repeat([]byte{0x41}, 2805),
		piv.SlotSignature.Object:      bytes.Repeat([]byte{0x42}, largeCert),
	}}
	state := setupState{serial: card.serial}
	tx, err := prepareSetupObjects(fake, card.serial, card.version, state, setupReconciliation{}, func(string) (bool, error) {
		return true, nil
	})
	mustSetup(t, err)
	path, saved, err := findSetupBackup(card)
	mustSetup(t, err)
	if path != tx.path || saved == nil || !slices.Equal(saved.RemoveOrder, []uint32{piv.SlotSignature.Object}) ||
		!bytes.Equal(saved.Objects[piv.SlotSignature.Object].Original.Data, fake.data[piv.SlotSignature.Object]) {
		t.Fatal("setup did not checkpoint the oversized original for staged recovery")
	}
	_, slotCert := legacyAttestationFixture(t)
	card.objects[cardPQDataTag(byte(piv.SlotSignature.Key))] = diagnosticHybridObject(t, slotCert.PublicKey, true)
	cfg := parsedConfig{ExplicitSlots: true, Slots: defaultSlotConfig()}
	if _, err := resolveRuntimeSlots(card, cfg); !errors.Is(err, errUnpinnedPQSeed) {
		t.Fatalf("explicit classical configuration accepted an orphaned PQ seed: %v", err)
	}
}

func TestAffectedSeedBindingUsesAttestationButStaleOwnershipStillDiagnoses(t *testing.T) {
	device, live := legacyAttestationFixture(t)
	old, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustSetup(t, err)
	card := &legacyAttestationToken{enrollmentTestToken: enrollmentTestToken{serial: 1234, version: piv.Version{Major: 4, Minor: 3, Patch: 7}, objects: map[uint32][]byte{}}, deviceCert: device, slotCert: live}
	tag := cardPQDataTag(byte(piv.SlotAuthentication.Key))
	card.objects[tag] = diagnosticHybridObject(t, live.PublicKey, true)
	if owned, err := ownsCardPQSeed(card, piv.SlotAuthentication); err != nil || !owned {
		t.Fatalf("attested binding not recognized: %v", err)
	}
	card.objects[tag] = diagnosticHybridObject(t, &old.PublicKey, true)
	der, err := publicDER(&old.PublicKey)
	mustSetup(t, err)
	for _, staleCert := range []bool{false, true} {
		card.certs = nil
		if staleCert {
			card.certs = map[piv.Slot]*x509.Certificate{piv.SlotAuthentication: {PublicKey: &old.PublicKey, RawSubjectPublicKeyInfo: der}}
		}
		if owned, err := ownsCardPQSeed(card, piv.SlotAuthentication); err != nil || owned {
			t.Fatalf("stale seed adopted: %v", err)
		}
		if found, err := hasUntrackedCardPQSeed(card); err != nil || !found {
			t.Fatalf("stale ownership not diagnosed: %v", err)
		}
		if _, err := resolveRuntimeSlots(card, parsedConfig{}); !errors.Is(err, errUnpinnedPQSeed) {
			t.Fatalf("generation gap allowed legacy fallback: %v", err)
		}
	}
	if card.infoCalls != 0 {
		t.Fatal("affected firmware binding used KeyInfo instead of attestation")
	}
}

type importedSetupCard struct {
	setupObjectFake
	cert *x509.Certificate
}

func (c *importedSetupCard) Serial() (uint32, error) { return 1234, nil }
func (c *importedSetupCard) Version() piv.Version    { return setupTestVersion }
func (c *importedSetupCard) KeyInfo(piv.Slot) (piv.KeyInfo, error) {
	return piv.KeyInfo{}, errors.New("KeyInfo unavailable")
}
func (c *importedSetupCard) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if slot == piv.SlotSignature {
		return c.cert, nil
	}
	return nil, piv.ErrNotFound
}
func (c *importedSetupCard) Attest(piv.Slot) (*x509.Certificate, error) { return nil, piv.ErrNotFound }
func (c *importedSetupCard) AttestationCertificate() (*x509.Certificate, error) {
	return nil, piv.ErrNotFound
}

func TestUnrelatedImportedKeyObjectsPreservedWithoutIdentityClaim(t *testing.T) {
	_, cert := legacyAttestationFixture(t)
	raw, err := setupCertificateObject(cert)
	mustSetup(t, err)
	raw = append(raw, bytes.Repeat([]byte{5}, 2885-len(raw))...)
	for _, destructive := range []bool{false, true} {
		t.Run(fmt.Sprintf("selected=%t", destructive), func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			card := &importedSetupCard{setupObjectFake: setupObjectFake{data: map[uint32][]byte{piv.SlotSignature.Object: bytes.Clone(raw)}}, cert: cert}
			plan := setupReconciliation{}
			if destructive {
				plan.changes = []setupChange{{slot: setupSlot{slotConfig: slotConfig{Slot: piv.SlotSignature}}, generate: true, replace: true}}
			}
			tx, err := prepareSetupObjects(card, 1234, setupTestVersion, setupState{}, plan, func(string) (bool, error) { return true, nil })
			if destructive {
				if err == nil || tx != nil || len(card.writes) != 0 {
					t.Fatal("selected imported key bypassed hardware verification")
				}
				return
			}
			mustSetup(t, err)
			if tx.b.Keys[piv.SlotSignature.Key].KnownPolicy {
				t.Fatal("certificate treated as private-key proof")
			}
			mustSetup(t, tx.validateKeys(card))
			mustSetup(t, tx.drain(nil))
			tx = reloadObjectTest(t, tx)
			mustSetup(t, tx.validateKeys(card))
			tx.b.Phase, tx.b.RestoreOrder = "restoring", []uint32{piv.SlotSignature.Object}
			mustSetup(t, tx.publish(nil))
			if !bytes.Equal(card.data[piv.SlotSignature.Object], raw) {
				t.Fatal("imported certificate object changed")
			}
			tx.b.Plan.Slots = []slotConfig{{Slot: piv.SlotSignature, Provider: "legacy", Purpose: PurposeSignature}}
			if tx.validateKeys(card) == nil {
				t.Fatal("enrolled imported identity accepted without proof")
			}
		})
	}
}

func TestSetupProtectedMetadataRecovery(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 24)
	got, err := setupManagementKey(append([]byte{0x88, 26, 0x89, 24}, key...))
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("cannot recover staged Printed Information: %v", err)
	}
	clear(got)
}
