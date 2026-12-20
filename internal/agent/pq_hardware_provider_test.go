//go:build pivpqc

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
	"crypto/x509"
	"errors"
	"slices"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func enrolledHardwareSigningPair(t *testing.T) (*fixtureHardwareToken, []slotConfig) {
	t.Helper()
	card := &fixtureHardwareToken{
		enrollmentTestToken: enrollmentTestToken{serial: 3050, version: piv.Version{Major: 6}, infos: make(map[piv.Slot]piv.KeyInfo)},
		private:             make(map[piv.Slot]crypto.PrivateKey),
	}
	slots, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9c"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := preflightSetup(card.version, slots)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadSetupState(card)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planSetupReconciliation(card, card.serial, selected, state.pins, state.store)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x32}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	classical := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize))
	_, err = applySetupReconciliation(card, state, plan, func() ([]byte, error) { return nil, nil }, func(sc setupSlot) (crypto.PublicKey, error) {
		var private crypto.PrivateKey = classical
		var public crypto.PublicKey = classical.Public()
		if sc.PostQuantum == PostQuantumPQ {
			private, public = pq, pq.PublicKey()
		}
		card.private[sc.Slot] = private
		card.infos[sc.Slot] = piv.KeyInfo{PublicKey: public, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return public, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	card.writes = 0
	return card, slots
}

func TestNativeSetupDoesNotPairStandaloneKeys(t *testing.T) {
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	x256, y256 := elliptic.P256().ScalarBaseMult([]byte{1})
	p256 := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x256, Y: y256}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), bytes.NewReader(bytes.Repeat([]byte{3}, 256)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		algorithm string
		slot      string
		key       piv.Algorithm
		public    crypto.PublicKey
	}{
		{"Ed25519 signing", pqwire.KeyAlgoMLDSA44ED25519, "9a", piv.AlgorithmEd25519, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public()},
		{"X25519 encryption", pqwire.KeyAlgoMLKEM768X25519, "9d", piv.AlgorithmX25519, x.PublicKey()},
		{"P-384 signing", pqwire.KeyAlgoMLDSA87P384, "9a", piv.AlgorithmEC384, p384.Public()},
		{"P-256 encryption", pqwire.KeyAlgoMLKEM768P256, "9d", piv.AlgorithmEC256, p256},
		{"P-384 encryption", pqwire.KeyAlgoMLKEM768P384, "9d", piv.AlgorithmEC384, p384.Public()},
	} {
		for _, certified := range []bool{false, true} {
			name := tc.name
			if certified {
				name += " with certificate"
			} else {
				name += " without certificate"
			}
			t.Run(name, func(t *testing.T) {
				slots, err := (identityConfig{Algorithm: tc.algorithm, PIVSlot: tc.slot, PQSlot: "9c"}).slots()
				if err != nil {
					t.Fatal(err)
				}
				info := reconcileInfo(tc.public, tc.key)
				info.TouchPolicy = piv.TouchPolicyNever
				card := &reconcileTestToken{serial: 3051, version: piv.Version{Major: 6}, infos: map[piv.Slot]piv.KeyInfo{slots[0].Slot: info}}
				var cert *x509.Certificate
				if certified {
					cert = &x509.Certificate{PublicKey: tc.public}
					card.certs = map[piv.Slot]*x509.Certificate{slots[0].Slot: cert}
				}
				selected, err := preflightSetup(card.version, slots)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := planSetupReconciliation(card, card.serial, selected, nil, nil)
				if err != nil || len(plan.changes) != 2 {
					t.Fatalf("planning: %+v, %v", plan, err)
				}
				if !plan.changes[0].generate || !plan.changes[0].replace || plan.changes[0].certificate != cert ||
					!plan.changes[1].generate || plan.changes[0].public != nil || plan.changes[1].public != nil {
					t.Fatalf("standalone key was paired instead of replaced: %+v", plan.changes)
				}
			})
		}
	}
}

func TestNativeSetupRejectsUnpinnedPQKeys(t *testing.T) {
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{4}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{5}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		algorithm string
		public    crypto.PublicKey
		key       piv.Algorithm
	}{
		{"ML-DSA", pqwire.KeyAlgoMLDSA44ED25519, dsa.PublicKey(), algorithmMLDSA44},
		{"ML-KEM", pqwire.KeyAlgoMLKEM768X25519, kem.EncapsulationKey(), algorithmMLKEM768},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slots, err := (identityConfig{Algorithm: tc.algorithm, PIVSlot: "9a", PQSlot: "9c"}).slots()
			if err != nil {
				t.Fatal(err)
			}
			card := &reconcileTestToken{serial: 3052, version: piv.Version{Major: 6},
				infos: map[piv.Slot]piv.KeyInfo{slots[1].Slot: reconcileInfo(tc.public, tc.key)}}
			selected, err := preflightSetup(card.version, slots)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := planSetupReconciliation(card, card.serial, selected, nil, nil); err == nil {
				t.Fatal("unpinned PQ key was accepted")
			}
		})
	}
}

func TestNativeSetupKeepsOnlyIntactPinnedPairs(t *testing.T) {
	otherPQ, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x34}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*fixtureHardwareToken)
		keep   bool
	}{
		{"intact", func(*fixtureHardwareToken) {}, true},
		{"changed classical key", func(card *fixtureHardwareToken) {
			info := card.infos[piv.SlotAuthentication]
			info.PublicKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)).Public()
			card.infos[piv.SlotAuthentication] = info
		}, false},
		{"changed PQ key", func(card *fixtureHardwareToken) {
			info := card.infos[piv.SlotSignature]
			info.PublicKey = otherPQ.PublicKey()
			card.infos[piv.SlotSignature] = info
		}, false},
		{"missing classical key", func(card *fixtureHardwareToken) { delete(card.infos, piv.SlotAuthentication) }, false},
		{"missing PQ key", func(card *fixtureHardwareToken) { delete(card.infos, piv.SlotSignature) }, false},
		{"changed PQ policy", func(card *fixtureHardwareToken) {
			info := card.infos[piv.SlotSignature]
			info.TouchPolicy = piv.TouchPolicyNever
			card.infos[piv.SlotSignature] = info
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card, slots := enrolledHardwareSigningPair(t)
			tc.mutate(card)
			state, err := loadSetupState(card)
			if err != nil {
				t.Fatal(err)
			}
			selected, err := preflightSetup(card.version, slots)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := planSetupReconciliation(card, card.serial, selected, state.pins, state.store)
			if err != nil || len(plan.changes) != 2 {
				t.Fatalf("planning: %+v, %v", plan, err)
			}
			for _, change := range plan.changes {
				if change.generate == tc.keep || change.replace == tc.keep {
					t.Fatalf("pair was partially reused or unnecessarily replaced: %+v", plan.changes)
				}
			}
		})
	}
}

func nativeRetryApply(t *testing.T, card *recoveryTestToken, state setupState, plan setupReconciliation, stopAfter ...int) (*pqIndex, error) {
	t.Helper()
	return applySetupReconciliation(card, state, plan, func() ([]byte, error) {
		card.verified = true
		return make([]byte, 24), nil
	}, func(sc setupSlot) (crypto.PublicKey, error) {
		if card.failGeneration || len(stopAfter) != 0 && card.generations == stopAfter[0] {
			panic("generation interrupted")
		}
		card.generations++
		seed := byte(0x40 + card.generations)
		var public crypto.PublicKey
		switch sc.Algorithm {
		case piv.AlgorithmEd25519:
			public = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public()
		case algorithmMLDSA44:
			key, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{seed}, mldsa.PrivateKeySize))
			if err != nil {
				t.Fatal(err)
			}
			public = key.PublicKey()
		default:
			t.Fatalf("unexpected native algorithm %v", sc.Algorithm)
		}
		card.infos[sc.Slot] = piv.KeyInfo{PublicKey: public, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return public, nil
	})
}

func nativeRetryKeptIdentity(card *recoveryTestToken) slotConfig {
	x, y := elliptic.P256().ScalarBaseMult([]byte{1})
	public := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	sc := slotConfig{Slot: piv.SlotKeyManagement, Name: "kept", Purpose: PurposeSignature, Provider: "legacy"}
	card.infos[sc.Slot] = reconcileInfo(public, piv.AlgorithmEC256)
	card.certs = map[piv.Slot]*x509.Certificate{sc.Slot: {Raw: []byte("kept certificate"), PublicKey: public}}
	return sc
}

func TestNativeRetryAfterPartialGeneration(t *testing.T) {
	card := newRecoveryTestToken()
	card.version = piv.Version{Major: 6}
	pair, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9c"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	state, plan, err := recoveryTestPlan(t, card, pair)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if got := recover(); got != "generation interrupted" {
				t.Fatalf("expected interruption after one native key, got %v", got)
			}
		}()
		_, _ = nativeRetryApply(t, card, state, plan, 1)
	}()
	if card.generations != 1 || card.infos[pair[0].Slot].PublicKey == nil {
		t.Fatal("the first native component was not generated")
	}
	first := card.infos[pair[0].Slot].PublicKey
	card.verified = false
	marker, err := readEnrollmentPinsForSetup(card, card.serial, true)
	if err != nil || !marker.Pending || len(marker.Slots) != 0 || len(marker.NativeReplacements) != 1 {
		t.Fatalf("partial native setup did not retain its intent: %+v, %v", marker, err)
	}
	state, plan, err = recoveryTestPlan(t, card, pair)
	if err != nil {
		t.Fatalf("planning partial native retry: %v", err)
	}
	if _, err := nativeRetryApply(t, card, state, plan); err != nil {
		t.Fatalf("resuming partial native setup: %v", err)
	}
	if card.generations != 3 || setupPublicEqual(first, card.infos[pair[0].Slot].PublicKey) ||
		card.infos[pair[1].Slot].PublicKey == nil {
		t.Fatal("partial native retry did not regenerate both halves")
	}
	card.verified = false
	if _, err := resolveRuntimeSlots(card, parsedConfig{}); err != nil {
		t.Fatalf("resumed native pair is unusable: %v", err)
	}
}

func TestNativeRetryAfterFailedPublication(t *testing.T) {
	card := newRecoveryTestToken()
	card.version = piv.Version{Major: 6}
	kept := nativeRetryKeptIdentity(card)
	state, plan, err := recoveryTestPlan(t, card, []slotConfig{kept})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recoveryTestApply(t, card, state, plan, false); err != nil {
		t.Fatal(err)
	}
	keptPublic := card.infos[kept.Slot].PublicKey
	keptCert := bytes.Clone(card.certs[kept.Slot].Raw)
	pair, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9c"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	card.verified = false
	state, plan, err = recoveryTestPlan(t, card, pair)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nativeRetryApply(t, card, state, plan); err != nil {
		t.Fatal(err)
	}
	oldClassical := card.infos[pair[0].Slot].PublicKey
	oldPQ := card.infos[pair[1].Slot].PublicKey
	replacement := slices.Clone(pair)
	for i := range replacement {
		replacement[i].pinPolicy = piv.PINPolicyAlways
	}
	card.verified = false
	state, plan, err = recoveryTestPlan(t, card, replacement)
	if err != nil {
		t.Fatal(err)
	}
	generations := card.generations
	card.failPublication = true
	if _, err := nativeRetryApply(t, card, state, plan); err == nil {
		t.Fatal("expected final publication to fail")
	}
	card.failPublication = false
	card.verified = false
	marker, err := readEnrollmentPinsForSetup(card, card.serial, true)
	if err != nil || !marker.Pending || len(marker.Slots) != 1 || marker.Slots[0].Slot != kept.Slot.Key {
		t.Fatalf("pending marker did not retain the authorized pair: %+v, %v", marker, err)
	}
	if _, err := resolveRuntimeSlots(card, parsedConfig{}); !errors.Is(err, errPendingEnrollment) {
		t.Fatalf("runtime accepted an interrupted enrollment: %v", err)
	}
	configless, err := selectSetupForToken(card, parsedConfig{}, func(piv.Slot) (bool, error) { return false, nil })
	if err != nil || len(configless) != 2 || configless[0].Slot != pair[0].Slot ||
		configless[1].Slot != pair[1].Slot || configless[0].pinPolicy != piv.PINPolicyAlways ||
		configless[1].pinPolicy != piv.PINPolicyAlways {
		t.Fatalf("configless retry did not restore the pending pair and policy: %+v, %v", configless, err)
	}
	interruptedClassical := card.infos[pair[0].Slot].PublicKey
	interruptedPQ := card.infos[pair[1].Slot].PublicKey
	if card.generations != generations+2 || setupPublicEqual(interruptedClassical, oldClassical) || setupPublicEqual(interruptedPQ, oldPQ) {
		t.Fatal("publication failure did not follow actual replacement of both halves")
	}
	card.writes = nil
	generations = card.generations
	selected, err := preflightSetup(card.version, pair)
	if err != nil {
		t.Fatal(err)
	}
	rejected := [][]setupSlot{selected[:1], selected[1:]}
	for _, config := range []identityConfig{
		{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9e"},
		{Algorithm: pqwire.KeyAlgoMLDSA87P384, PIVSlot: "9a", PQSlot: "9c"},
		{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "9c", PQSlot: "9a"},
	} {
		slots, err := config.slots()
		if err != nil {
			t.Fatal(err)
		}
		attempt, err := preflightSetup(card.version, slots)
		if err != nil {
			t.Fatal(err)
		}
		rejected = append(rejected, attempt)
	}
	for _, attempt := range rejected {
		if _, err := planSetupReconciliation(card, card.serial, attempt, marker, nil); err == nil {
			t.Fatal("partial or wrong pending pair was accepted")
		}
	}
	unrelated, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "82", PQSlot: "9e"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	card.infos[unrelated[1].Slot] = reconcileInfo(interruptedPQ, algorithmMLDSA44)
	unrelatedSelected, err := preflightSetup(card.version, unrelated)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planSetupReconciliation(card, card.serial, append(slices.Clone(selected), unrelatedSelected...), marker, nil); err == nil {
		t.Fatal("pending intent authorized an unrelated unpinned PQ key")
	}
	delete(card.infos, unrelated[1].Slot)
	if len(card.writes) != 0 || card.generations != generations {
		t.Fatal("rejected selections mutated the card")
	}

	cfg := loadPlacementConfig(t, "identities:\n  - name: retry\n    algorithm: ssh-mldsa44-ed25519\n    piv-slot: \"9a\"\n")
	occupied := func(slot piv.Slot) (bool, error) {
		_, ok := card.infos[slot]
		return ok, nil
	}
	resolved, err := selectSetupForToken(card, cfg, occupied)
	if err != nil || len(resolved) != 2 || resolved[0].Slot != pair[0].Slot || resolved[1].Slot != pair[1].Slot {
		t.Fatalf("automatic retry did not reuse the authorized pair: %+v, %v", resolved, err)
	}
	state, err = loadSetupState(card)
	if err != nil {
		t.Fatal(err)
	}
	selected, err = preflightSetup(card.version, resolved)
	if err != nil {
		t.Fatal(err)
	}
	for i := range selected {
		selected[i].keepPolicy = true
	}
	plan, err = planSetupReconciliation(card, card.serial, selected, state.pins, state.store)
	if err != nil {
		t.Fatalf("planning native retry: %v", err)
	}
	if err := preparePendingSetupRecovery(card, state, &plan); err != nil {
		t.Fatal(err)
	}
	if err := preflightSetupPQRecords(card, state.store, plan, true); err != nil {
		t.Fatal(err)
	}
	if _, err := nativeRetryApply(t, card, state, plan); err != nil {
		t.Fatalf("resuming native enrollment: %v", err)
	}
	if card.generations != generations+2 || setupPublicEqual(card.infos[pair[0].Slot].PublicKey, interruptedClassical) ||
		setupPublicEqual(card.infos[pair[1].Slot].PublicKey, interruptedPQ) {
		t.Fatal("retry did not regenerate both halves")
	}
	for _, sc := range resolved {
		if info := card.infos[sc.Slot]; info.PINPolicy != piv.PINPolicyOnce {
			t.Fatalf("retry reused the interrupted PIN policy in %s: %v", sc.Slot, info.PINPolicy)
		}
	}
	if !setupPublicEqual(card.infos[kept.Slot].PublicKey, keptPublic) || !bytes.Equal(card.certs[kept.Slot].Raw, keptCert) {
		t.Fatal("retry changed the unrelated identity")
	}
	card.verified = false
	pins, err := readEnrollmentPins(card, card.serial)
	if err != nil || pins.Pending || len(pins.NativeReplacements) != 0 {
		t.Fatalf("retry did not publish the completed enrollment: %+v, %v", pins, err)
	}
	if _, err := resolveRuntimeSlots(card, cfg); err != nil {
		t.Fatalf("completed native enrollment is unusable: %v", err)
	}
}

func TestNativeRetryAfterSplitCertificateRemoval(t *testing.T) {
	for _, mode := range []string{"valid old seed", "corrupted old seed", "unowned hybrid"} {
		t.Run(mode, func(t *testing.T) {
			card := newRecoveryTestToken()
			split := defaultSplitSigningSlots()[0]
			state, plan, err := recoveryTestPlan(t, card, []slotConfig{split})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := recoveryTestApply(t, card, state, plan, true); err != nil {
				t.Fatal(err)
			}
			pair, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9c"}).slots()
			if err != nil {
				t.Fatal(err)
			}
			card.version = piv.Version{Major: 6}
			card.verified = false
			state, plan, err = recoveryTestPlan(t, card, pair)
			if err != nil {
				t.Fatal(err)
			}
			card.failGeneration = true
			func() {
				defer func() {
					if got := recover(); got != "generation interrupted" {
						t.Fatalf("expected interruption after certificate removal, got %v", got)
					}
				}()
				_, _ = nativeRetryApply(t, card, state, plan)
			}()
			card.failGeneration = false
			if _, err := card.Certificate(split.Slot); !errors.Is(err, piv.ErrNotFound) {
				t.Fatalf("old certificate was not removed: %v", err)
			}
			tag := cardPQDataTag(byte(split.Slot.Key))
			obj, err := readCardPQObject(card, byte(split.Slot.Key))
			if err != nil || !obj.ownsHybrid() {
				t.Fatalf("missing owned old hybrid: %v", err)
			}
			if mode == "corrupted old seed" {
				ciphertext := obj.entries[obj.hybrid].value
				offset := bytes.Index(card.objects[tag], ciphertext)
				if offset < 0 {
					t.Fatal("old ciphertext not found")
				}
				card.objects[tag][offset+len(ciphertext)-1]++
			}
			if mode == "unowned hybrid" {
				external := append([]byte(cardPQDataMagic), obj.binding...)
				card.objects[tag] = append(external, obj.entries[obj.hybrid].raw...)
			}
			clearCardPQObject(obj)
			card.verified = false
			card.writes = nil
			generations := card.generations
			state, plan, err = recoveryTestPlan(t, card, pair)
			if mode == "unowned hybrid" {
				if err == nil || len(card.writes) != 0 || card.generations != generations {
					t.Fatalf("unowned hybrid was not protected: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("planning recovery after certificate removal: %v", err)
			}
			_, err = nativeRetryApply(t, card, state, plan)
			if mode == "corrupted old seed" {
				if err == nil || len(card.writes) != 0 || card.generations != generations {
					t.Fatalf("corrupted old hybrid was replaced: %v", err)
				}
				return
			}
			if err != nil || card.generations != generations+2 {
				t.Fatalf("native migration did not resume: %v", err)
			}
			card.verified = false
			if _, err := resolveRuntimeSlots(card, parsedConfig{}); err != nil {
				t.Fatalf("resumed native migration is unusable: %v", err)
			}
		})
	}
}

func TestMovingNativePQSlotFailsClosedAndRollbackWorks(t *testing.T) {
	card, original := enrolledHardwareSigningPair(t)
	manifest := bytes.Clone(card.objects[cardManifestObject])
	moved, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9d"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadSetupState(card)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := preflightSetup(card.version, moved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planSetupReconciliation(card, card.serial, selected, state.pins, state.store); err == nil {
		t.Fatal("moving a pinned PQ slot was accepted")
	}
	if card.writes != 0 || !bytes.Equal(manifest, card.objects[cardManifestObject]) {
		t.Fatal("failed move changed the card")
	}
	selected, err = preflightSetup(card.version, original)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planSetupReconciliation(card, card.serial, selected, state.pins, state.store)
	if err != nil || len(plan.changes) != 2 {
		t.Fatalf("planning rollback: %+v, %v", plan, err)
	}
	for _, change := range plan.changes {
		if change.generate || change.replace {
			t.Fatalf("rollback would replace the original pair: %+v", plan.changes)
		}
	}
	resolved, err := resolveRuntimeSlots(card, parsedConfig{Slots: original, ExplicitSlots: true})
	if err != nil {
		t.Fatalf("original configuration no longer resolves: %v", err)
	}
	session := &ykSession{slots: resolved, connect: func() (agentToken, error) { return card, nil }}
	client := testPQClient(t, session, original[1])
	keys, err := client.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("listing the restored pair: %v", err)
	}
	message := []byte("pinned pair after pq-slot rollback")
	signature, err := client.SignWithFlags(keys[0], message, 0)
	if err != nil {
		t.Fatalf("signing with the restored pair: %v", err)
	}
	public, err := hardwarePairedPublicKey(card, original[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := public.Verify(message, signature); err != nil || card.writes != 0 {
		t.Fatalf("restored pair cannot sign without writes: %v, writes=%d", err, card.writes)
	}
}

func hardwarePairedPublicKey(yk runtimeToken, sc slotConfig) (ssh.PublicKey, error) {
	public, _, err := hardwarePairedPublicKeyInfo(yk, sc)
	return public, err
}

type fixtureHardwareToken struct {
	enrollmentTestToken
	private      map[piv.Slot]crypto.PrivateKey
	simulatePIN  bool
	authPrompts  int
	privateCalls int
}

func (*fixtureHardwareToken) AttestationCertificate() (*x509.Certificate, error) {
	return &x509.Certificate{}, nil
}
func (*fixtureHardwareToken) Retries() (int, error) { return 3, nil }
func (*fixtureHardwareToken) Close() error          { return nil }
func (f *fixtureHardwareToken) PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	f.privateCalls++
	if auth.PINPolicy != f.infos[slot].PINPolicy || (auth.PINPolicy == piv.PINPolicyNever) != (auth.PINPrompt == nil) {
		return nil, errors.New("hardware pair was not given the slot's PIV authorization")
	}
	if f.simulatePIN && auth.PINPrompt != nil {
		f.authPrompts++
		if _, err := auth.PINPrompt(); err != nil {
			return nil, err
		}
	}
	if expected, ok := f.infos[slot].PublicKey.(*ecdsa.PublicKey); ok {
		actual, ok := public.(*ecdsa.PublicKey)
		if !ok || !expected.Equal(actual) {
			return nil, errors.New("PIV ECDH requires the slot's ECDSA public key")
		}
	}
	if k := f.private[slot]; k != nil {
		return k, nil
	}
	return nil, piv.ErrNotFound
}

func TestHardwareAdapterUsesFrozenWire(t *testing.T) {
	f := loadPQH1Fixture(t)
	ed := ed25519.NewKeyFromSeed(f.Seeds.Ed25519)
	x, err := ecdh.X25519().NewPrivateKey(f.Seeds.X25519)
	if err != nil {
		t.Fatal(err)
	}
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), f.Seeds.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(f.Seeds.MLKEM768)
	if err != nil {
		t.Fatal(err)
	}

	card := &fixtureHardwareToken{
		enrollmentTestToken: enrollmentTestToken{serial: 12345678, version: piv.Version{Major: 6}, infos: make(map[piv.Slot]piv.KeyInfo)},
		private:             make(map[piv.Slot]crypto.PrivateKey),
	}
	slots := append(freshHardwareSigningSlots(),
		slotConfig{Slot: piv.SlotCardAuthentication, PairedSlot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "hardware", PostQuantum: PostQuantumPQ},
		slotConfig{Slot: piv.SlotKeyManagement, PairedSlot: piv.SlotCardAuthentication, Purpose: PurposeEncryption, Provider: "hardware", PostQuantum: PostQuantumClassical},
	)
	for _, sc := range slots {
		pin := piv.PINPolicyAlways
		if sc.Purpose == PurposeSignature {
			pin = piv.PINPolicyNever
		}
		info := piv.KeyInfo{PINPolicy: pin, TouchPolicy: piv.TouchPolicyNever}
		var priv crypto.PrivateKey
		switch {
		case sc.PostQuantum == PostQuantumPQ && sc.Purpose == PurposeSignature:
			info.PublicKey, priv = dsa.PublicKey(), fixtureDeterministicSigner{dsa}
		case sc.PostQuantum == PostQuantumPQ:
			info.PublicKey, priv = kem.EncapsulationKey(), kem
		case sc.Purpose == PurposeSignature:
			info.PublicKey, priv = ed.Public(), ed
		default:
			info.PublicKey, priv = x.PublicKey(), x
		}
		card.infos[sc.Slot], card.private[sc.Slot] = info, priv
	}
	for _, sc := range slots {
		if sc.PostQuantum != PostQuantumPQ {
			continue
		}
		if _, err := hardwarePairedPublicKey(card, sc); err != nil {
			t.Fatalf("matching pair policies rejected: %v", err)
		}
		info := card.infos[sc.Slot]
		mismatch := info
		mismatch.PINPolicy = piv.PINPolicyOnce
		card.infos[sc.Slot] = mismatch
		if _, err := hardwarePairedPublicKey(card, sc); err == nil {
			t.Fatal("accepted mismatched pair PIN policies")
		}
		card.infos[sc.Slot] = info
	}

	pins, err := makeEnrollmentPins(card, card.serial, slots, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	root := bytes.Clone(card.objects[cardManifestObject])
	card.objects[cardManifestObject][len(cardManifestMagic)+4] &^= cardManifestNativeSigning
	manifestTestResealRoot(card.objects[cardManifestObject])
	if _, err := resolveRuntimeSlots(card, parsedConfig{}); err == nil {
		t.Fatal("older native signing manifest was served")
	}
	card.objects[cardManifestObject] = root
	cfg := parsedConfig{}
	resolved, err := resolveRuntimeSlots(card, cfg)
	if err != nil {
		t.Fatal(err)
	}
	card.simulatePIN = true
	prompts := 0
	s := &ykSession{cfg: cfg, slots: resolved, connect: func() (agentToken, error) { return card, nil }, pinPrompt: func(uint32, int) (string, error) {
		prompts++
		return "123456", nil
	}}
	for _, sc := range resolved {
		if sc.componentOnly() {
			continue
		}
		client := testPQClient(t, s, sc)
		keys, err := client.List()
		if err != nil || len(keys) != 1 {
			t.Fatalf("list hardware key: %v", err)
		}
		var wantPublic, data, wantReply []byte
		var flags uint32
		if sc.Purpose == PurposeSignature {
			wantPublic, data, wantReply, flags = f.Signing.PublicBlob, f.Signing.Message, f.Signing.Reply, f.Signing.Flags
		} else {
			wantPublic, data, wantReply, flags = f.Hybrid.PublicBlob, f.Hybrid.Ciphertext, f.Hybrid.Reply, f.Hybrid.Flags
		}
		if !bytes.Equal(keys[0].Marshal(), wantPublic) {
			t.Fatal("hardware public blob differs from frozen wire")
		}
		beforePrompts, beforeAuthPrompts := prompts, card.authPrompts
		sig, err := client.SignWithFlags(keys[0], data, agent.SignatureFlags(flags))
		if err != nil || !bytes.Equal(fixturePacket(append([]byte{14}, fixtureString(ssh.Marshal(sig))...)), wantReply) {
			t.Fatalf("hardware reply differs from frozen wire: %v", err)
		}
		wantPrompts := 0
		if sc.Purpose == PurposeEncryption {
			wantPrompts = 1
		}
		if prompts-beforePrompts != wantPrompts || card.authPrompts-beforeAuthPrompts != 2*wantPrompts {
			t.Fatalf("paired PIN prompts: user=%d handles=%d", prompts-beforePrompts, card.authPrompts-beforeAuthPrompts)
		}
	}
}

func TestNativeP384Pairs(t *testing.T) {
	card := &fixtureHardwareToken{
		enrollmentTestToken: enrollmentTestToken{serial: 3018, version: piv.Version{Major: 6}, infos: make(map[piv.Slot]piv.KeyInfo)},
		private:             make(map[piv.Slot]crypto.PrivateKey),
	}
	cfg := loadPlacementConfig(t, `identities:
  - name: native-sign-p384
    algorithm: ssh-mldsa87-p384
    piv-slot: "8a"
    pq-slot: "8b"
  - name: native-kem-p384
    algorithm: mlkem768p384
    piv-slot: "8c"
    pq-slot: "91"
`)
	slots, err := selectSetupForToken(card, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(slots) != 4 {
		t.Fatalf("expected both native P-384 pairs, got %v", slots)
	}
	selected, err := preflightSetup(card.version, slots)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadSetupState(card)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planSetupReconciliation(card, state.serial, selected, state.pins, state.store)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{0x42}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{0x51}, 48))
	if err != nil {
		t.Fatal(err)
	}
	x, y := elliptic.Unmarshal(elliptic.P384(), p384.PublicKey().Bytes())
	ecPublic := &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}
	f := newCompositeP384TestFixture(t)
	index, err := applySetupReconciliation(card, state, plan, func() ([]byte, error) { return nil, nil }, func(sc setupSlot) (crypto.PublicKey, error) {
		var priv crypto.PrivateKey
		var pub crypto.PublicKey
		switch {
		case sc.Algorithm == algorithmMLKEM768:
			priv, pub = pq, pq.EncapsulationKey()
		case sc.Algorithm == algorithmMLDSA87:
			priv, pub = f.pqSigner, f.pqSigner.Public()
		case sc.Algorithm == piv.AlgorithmEC384 && sc.Purpose == PurposeEncryption:
			priv, pub = p384, ecPublic
		case sc.Algorithm == piv.AlgorithmEC384:
			priv, pub = f.cardSigner, f.cardSigner.Public()
		default:
			t.Fatalf("unexpected native pair algorithm: %v", sc.Algorithm)
		}
		card.private[sc.Slot] = priv
		card.infos[sc.Slot] = piv.KeyInfo{PublicKey: pub, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return pub, nil
	})
	if _, hasIris := card.objects[cardPQIrisObject]; err != nil || index != nil || hasIris {
		t.Fatalf("native setup must not initialize software PQ storage: %v", err)
	}
	resolved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || !samePinnedLayout(resolved, slots) {
		t.Fatalf("native P-384 layout did not survive publication: %v, %v", resolved, err)
	}
	session := &ykSession{slots: resolved, connect: func() (agentToken, error) { return card, nil }}
	for _, sc := range resolved {
		if sc.componentOnly() {
			continue
		}
		client := testPQClient(t, session, sc)
		keys, err := client.List()
		if err != nil || len(keys) != 1 {
			t.Fatalf("list native P-384 identity: %v", err)
		}
		if sc.Purpose == PurposeSignature {
			if !bytes.Equal(keys[0].Marshal(), f.pub.Marshal()) {
				t.Fatal("native signing identity differs from the existing wire format")
			}
			message := []byte("native P-384 composite signing")
			sig, err := client.SignWithFlags(keys[0], message, 0)
			if err != nil || f.pub.Verify(message, sig) != nil || !slices.Equal(f.calls, []string{"card", "pq"}) {
				t.Fatalf("native P-384 signing: calls=%v, %v", f.calls, err)
			}
			continue
		}
		peer, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{0x27}, 48))
		if err != nil {
			t.Fatal(err)
		}
		wantP384, err := peer.ECDH(p384.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		pub, err := pqwire.NewKEMPublicKey(pq.EncapsulationKey(), p384.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		wantPQ, ciphertext := pq.EncapsulationKey().Encapsulate()
		sig, err := client.SignWithFlags(keys[0], append(ciphertext, peer.PublicKey().Bytes()...), pqwire.SignatureFlagMLKEM768P384)
		want := pub.CombineSecrets(wantPQ, wantP384, peer.PublicKey())
		if err != nil || keys[0].Type() != pqwire.KeyAlgoMLKEM768P384 || sig.Format != pqwire.KeyAlgoMLKEM768P384 || !bytes.Equal(sig.Blob, want) {
			t.Fatalf("incorrect native P-384 KEM reply: %v", err)
		}
	}
}

func TestAutomaticNativeP384PairsSurviveEnrollment(t *testing.T) {
	cfg := loadPlacementConfig(t, "identities:\n  - name: sign\n    algorithm: ssh-mldsa87-p384\n    piv-slot: \"9a\"\n  - name: kem\n    algorithm: mlkem768p384\n    piv-slot: \"9d\"\n")
	card := &fixtureHardwareToken{
		enrollmentTestToken: enrollmentTestToken{serial: 3042, version: piv.Version{Major: 6}, infos: make(map[piv.Slot]piv.KeyInfo)},
	}
	slots, err := selectSetupForToken(card, cfg, func(piv.Slot) (bool, error) { return false, nil })
	if err != nil {
		t.Fatal(err)
	}
	planned, err := preflightSetup(card.version, slots)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadSetupState(card)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planSetupReconciliation(card, state.serial, planned, state.pins, state.store)
	if err != nil {
		t.Fatal(err)
	}
	sign := newCompositeP384TestFixture(t)
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{0x42}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	classical, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{0x51}, 48))
	if err != nil {
		t.Fatal(err)
	}
	x, y := elliptic.Unmarshal(elliptic.P384(), classical.PublicKey().Bytes())
	kemPublic := &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}
	_, err = applySetupReconciliation(card, state, plan, func() ([]byte, error) { return nil, nil }, func(sc setupSlot) (crypto.PublicKey, error) {
		var pub crypto.PublicKey
		switch {
		case sc.Algorithm == algorithmMLDSA87:
			pub = sign.pq.PublicKey()
		case sc.Algorithm == algorithmMLKEM768:
			pub = kem.EncapsulationKey()
		case sc.Purpose == PurposeSignature:
			pub = sign.card.Public()
		default:
			pub = kemPublic
		}
		card.infos[sc.Slot] = piv.KeyInfo{PublicKey: pub, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return pub, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveRuntimeSlots(card, cfg)
	if err != nil || !samePinnedLayout(resolved, slots) {
		t.Fatalf("automatic P-384 pairs did not survive enrollment: %+v, %v", resolved, err)
	}
}

func enrolledHardwareP256Pair(t *testing.T) (*fixtureHardwareToken, []slotConfig, *pqwire.KEMPublicKey) {
	t.Helper()
	slots, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLKEM768P256, PIVSlot: "9d", PQSlot: "93"}).slots()
	mustSetup(t, err)
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{0x51}, 32))
	mustSetup(t, err)
	classical, err := key.ECDH()
	mustSetup(t, err)
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{0x42}, mlkem.SeedSize))
	mustSetup(t, err)
	pub, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), classical.PublicKey())
	mustSetup(t, err)
	card := &fixtureHardwareToken{
		enrollmentTestToken: enrollmentTestToken{
			serial: 3061, version: piv.Version{Major: 6},
			infos: map[piv.Slot]piv.KeyInfo{
				slots[0].Slot: {PublicKey: key.Public(), Algorithm: piv.AlgorithmEC256, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever},
				slots[1].Slot: reconcileInfo(kem.EncapsulationKey(), piv.AlgorithmMLKEM768),
			},
		},
		private: map[piv.Slot]crypto.PrivateKey{slots[0].Slot: classical, slots[1].Slot: kem},
	}
	pins, err := makeEnrollmentPins(card, card.serial, slots, nil)
	mustSetup(t, err)
	mustSetup(t, writeEnrollmentPins(card, nil, pins, false))
	return card, slots, pub
}

func TestNativeP256KEM(t *testing.T) {
	card, slots, pub := enrolledHardwareP256Pair(t)
	session := &ykSession{slots: slots, connect: func() (agentToken, error) { return card, nil }}
	client := testPQClient(t, session, slots[1])
	keys, err := client.List()
	if err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Marshal(), pub.Marshal()) {
		t.Fatalf("native P-256 KEM public key mismatch: %v", err)
	}
	peer := testKEMPrivateKey(t, ecdh.P256(), 32, 0x27)
	classical, err := peer.ECDH(pub.Classical())
	mustSetup(t, err)
	secret, ciphertext := pub.PQ().Encapsulate()
	request := append(ciphertext, peer.PublicKey().Bytes()...)
	if _, err := client.SignWithFlags(keys[0], request, pqwire.SignatureFlagMLKEM768P384); err == nil || card.privateCalls != 0 {
		t.Fatalf("wrong flag reached the native P-256 pair: calls=%d, error=%v", card.privateCalls, err)
	}
	sig, err := client.SignWithFlags(keys[0], request, pqwire.SignatureFlagMLKEM768P256)
	want := pub.CombineSecrets(secret, classical, peer.PublicKey())
	if err != nil || sig.Format != pqwire.KeyAlgoMLKEM768P256 || !bytes.Equal(sig.Blob, want) {
		t.Fatalf("incorrect native P-256 KEM reply: %v", err)
	}
}

func TestNativeP256PairRejectsClassicalSelection(t *testing.T) {
	card, _, _ := enrolledHardwareP256Pair(t)
	legacy, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), bytes.Repeat([]byte{0x52}, 32))
	mustSetup(t, err)
	card.infos[piv.SlotAuthentication] = reconcileInfo(legacy.Public(), piv.AlgorithmEC256)
	for _, algorithm := range []string{"ssh-classical", "ecdh-classical"} {
		resolve := func(slot string) ([]slotConfig, error) {
			t.Helper()
			slots, err := (identityConfig{Algorithm: algorithm, PIVSlot: slot}).slots()
			mustSetup(t, err)
			return resolveRuntimeSlots(card, parsedConfig{ExplicitSlots: true, Slots: slots})
		}
		if _, err := resolve("9d"); err == nil {
			t.Fatalf("%s exposed the pinned P-256 component", algorithm)
		}
		if got, err := resolve("9a"); err != nil || len(got) != 1 || got[0].Slot != piv.SlotAuthentication {
			t.Fatalf("%s rejected the unpaired P-256 slot: %v, %v", algorithm, got, err)
		}
	}
}

func TestNativeSetupReplacesSoftwareEnrollment(t *testing.T) {
	oldCard, _, inputs := enrollmentFixture(t, 3043)
	card := &setupObjectTestToken{
		reconcileTestToken: reconcileTestToken{
			serial: oldCard.serial, version: piv.Version{Major: 6},
			infos: map[piv.Slot]piv.KeyInfo{piv.SlotAuthentication: oldCard.infos[piv.SlotAuthentication]},
		},
		objects: make(map[uint32][]byte),
	}
	publishTestEnrollment(t, card, card.serial, defaultSplitSigningSlots(), inputs[:1])
	occupied := func(slot piv.Slot) (bool, error) {
		_, ok := card.infos[slot]
		return ok, nil
	}
	slots, err := selectSetupForToken(card, parsedConfig{}, occupied)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := preflightSetup(card.version, slots)
	if err != nil {
		t.Fatal(err)
	}
	for i := range selected {
		selected[i].keepPolicy = true
	}
	state, err := loadSetupState(card)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := planSetupReconciliation(card, card.serial, selected, state.pins, state.store)
	if err != nil || !plan.changes[0].replace || !plan.dropPQ[0x9a] {
		t.Fatalf("software replacement was not planned: %+v, %v", plan, err)
	}
	if plan.changes[0].slot.TouchPolicy != piv.TouchPolicyNever {
		t.Fatal("migration retained the old split touch policy on the classical component")
	}
	if err := preflightSetupPQRecords(card, state.store, plan, true); err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x52}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	classical := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, ed25519.SeedSize)).Public()
	store, err := applySetupReconciliation(card, state, plan, func() ([]byte, error) { return make([]byte, 24), nil }, func(sc setupSlot) (crypto.PublicKey, error) {
		pub := classical
		if sc.PostQuantum == PostQuantumPQ {
			pub = pq.PublicKey()
		}
		card.infos[sc.Slot] = piv.KeyInfo{PublicKey: pub, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return pub, nil
	})
	if err != nil || store != nil {
		t.Fatalf("software record was not removed: %+v, %v", store, err)
	}
	if _, err := card.Certificate(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
		t.Fatalf("old hybrid certificate remained: %v", err)
	}
	obj, err := readCardPQObject(card, byte(piv.SlotAuthentication.Key))
	if err != nil {
		t.Fatal(err)
	}
	defer clearCardPQObject(obj)
	if obj.ownsHybrid() {
		t.Fatal("old software PQ seed remained")
	}
	resolved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || !samePinnedLayout(resolved, slots) || hasSplitSlots(resolved) {
		t.Fatalf("replacement did not bind as a hardware pair: %+v, %v", resolved, err)
	}
}

func TestNativeMLKEMDecapsulationPolicies(t *testing.T) {
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{0x42}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	classical, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x27}, 32))
	if err != nil {
		t.Fatal(err)
	}
	public, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), classical.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	secret, ciphertext := kem.EncapsulationKey().Encapsulate()
	req, err := pqwire.ParseKEMRequest(public, append(ciphertext, peer.PublicKey().Bytes()...), pqwire.SignatureFlagMLKEM768X25519)
	if err != nil {
		t.Fatal(err)
	}
	classicalSecret, err := peer.ECDH(classical.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	slot := slotConfig{Slot: piv.SlotCardAuthentication, PairedSlot: piv.SlotKeyManagement, Purpose: PurposeEncryption, Provider: "hardware", PostQuantum: PostQuantumPQ}
	card := &fixtureHardwareToken{
		enrollmentTestToken: enrollmentTestToken{infos: make(map[piv.Slot]piv.KeyInfo)},
		private:             map[piv.Slot]crypto.PrivateKey{slot.Slot: kem, slot.PairedSlot: classical},
	}
	a := &Agent{session: &ykSession{token: card}, slotConfig: slot}
	for _, tc := range []struct {
		name    string
		pin     piv.PINPolicy
		touch   piv.TouchPolicy
		allowed bool
	}{
		{"never", piv.PINPolicyNever, piv.TouchPolicyNever, true},
		{"once", piv.PINPolicyOnce, piv.TouchPolicyCached, true},
		{"always", piv.PINPolicyAlways, piv.TouchPolicyAlways, true},
		{"match once", piv.PINPolicyMatchOnce, piv.TouchPolicyNever, false},
		{"match always", piv.PINPolicyMatchAlways, piv.TouchPolicyNever, false},
		{"default PIN", piv.PINPolicy(0), piv.TouchPolicyNever, false},
		{"default touch", piv.PINPolicyOnce, piv.TouchPolicy(0), false},
		{"unknown touch", piv.PINPolicyOnce, piv.TouchPolicy(255), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card.infos[slot.Slot] = piv.KeyInfo{PublicKey: kem.EncapsulationKey(), PINPolicy: tc.pin, TouchPolicy: tc.touch}
			card.infos[slot.PairedSlot] = piv.KeyInfo{PublicKey: classical.PublicKey(), PINPolicy: tc.pin, TouchPolicy: piv.TouchPolicyNever}
			before := card.privateCalls
			k, err := a.publicKey()
			if !tc.allowed {
				if err == nil || card.privateCalls != before {
					t.Fatalf("expected policy rejection before private key access: calls=%d, error=%v", card.privateCalls-before, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer k.clearPairedPIN()
			sig, err := k.decapsulate(public, req)
			if err != nil {
				t.Fatal(err)
			}
			want := public.CombineSecrets(secret, classicalSecret, peer.PublicKey())
			if card.privateCalls != before+2 || sig == nil || sig.Format != pqwire.KeyAlgoMLKEM768X25519 || !bytes.Equal(sig.Blob, want) {
				t.Fatalf("valid policy failed decapsulation: calls=%d, signature=%v", card.privateCalls-before, sig)
			}
		})
	}
}

func TestExplicitNativeKEMRequiresPin(t *testing.T) {
	kem, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{0x42}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	classical, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	slots, err := (identityConfig{Algorithm: pqwire.KeyAlgoMLKEM768X25519, PIVSlot: "9d", PQSlot: "9e"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	cfg := parsedConfig{Slots: slots, ExplicitSlots: true}
	card := &fixtureHardwareToken{
		enrollmentTestToken: enrollmentTestToken{
			serial:  3060,
			version: piv.Version{Major: 6},
			infos: map[piv.Slot]piv.KeyInfo{
				slots[0].Slot: {PublicKey: classical.PublicKey(), Algorithm: piv.AlgorithmX25519, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever},
				slots[1].Slot: {PublicKey: kem.EncapsulationKey(), Algorithm: algorithmMLKEM768, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways},
			},
		},
	}
	if _, err := resolveRuntimeSlots(card, cfg); err == nil {
		t.Fatal("accepted unpinned explicit native KEM pair")
	}
	pins, err := makeEnrollmentPins(card, card.serial, slots, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveRuntimeSlots(card, cfg); err != nil {
		t.Fatalf("rejected pinned explicit native KEM pair: %v", err)
	}
	other, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	info := card.infos[slots[0].Slot]
	info.PublicKey = other.PublicKey()
	card.infos[slots[0].Slot] = info
	if _, err := resolveRuntimeSlots(card, cfg); err == nil {
		t.Fatal("accepted explicit native KEM pair after key change")
	}
}
