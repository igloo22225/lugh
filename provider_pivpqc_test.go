//go:build pivpqc

package main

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
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func enrolledHardwareSigningPair(t *testing.T) (*fixtureHardwareToken, []slotConfig) {
	t.Helper()
	card := &fixtureHardwareToken{
		enrollmentTestToken: enrollmentTestToken{serial: 3050, version: piv.Version{Major: 6}, infos: make(map[piv.Slot]piv.KeyInfo)},
		private:             make(map[piv.Slot]crypto.PrivateKey),
	}
	slots, err := (identityConfig{Algorithm: KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9c"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	selected, err := preflightSetup(card.version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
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
	_, err = applySetupReconciliation(card, state, plan, func() []byte { return nil }, func(sc setupSlot) crypto.PublicKey {
		var private crypto.PrivateKey = classical
		var public crypto.PublicKey = classical.Public()
		if sc.PostQuantum == PostQuantumPQ {
			private, public = pq, pq.PublicKey()
		}
		card.private[sc.Slot] = private
		card.infos[sc.Slot] = piv.KeyInfo{PublicKey: public, Algorithm: sc.Algorithm, PINPolicy: sc.PINPolicy, TouchPolicy: sc.TouchPolicy}
		return public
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
		{"Ed25519 signing", KeyAlgoMLDSA44ED25519, "9a", piv.AlgorithmEd25519, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public()},
		{"X25519 encryption", KeyAlgoMLKEM768X25519, "9d", piv.AlgorithmX25519, x.PublicKey()},
		{"P-384 signing", KeyAlgoMLDSA87P384, "9a", piv.AlgorithmEC384, p384.Public()},
		{"P-384 encryption", KeyAlgoMLKEM768P384, "9d", piv.AlgorithmEC384, p384.Public()},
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
				selected, err := preflightSetup(card.version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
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
		{"ML-DSA", KeyAlgoMLDSA44ED25519, dsa.PublicKey(), algorithmMLDSA44},
		{"ML-KEM", KeyAlgoMLKEM768X25519, kem.EncapsulationKey(), algorithmMLKEM768},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slots, err := (identityConfig{Algorithm: tc.algorithm, PIVSlot: "9a", PQSlot: "9c"}).slots()
			if err != nil {
				t.Fatal(err)
			}
			card := &reconcileTestToken{serial: 3052, version: piv.Version{Major: 6},
				infos: map[piv.Slot]piv.KeyInfo{slots[1].Slot: reconcileInfo(tc.public, tc.key)}}
			selected, err := preflightSetup(card.version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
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
			selected, err := preflightSetup(card.version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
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

func TestMovingNativePQSlotFailsClosedAndRollbackWorks(t *testing.T) {
	card, original := enrolledHardwareSigningPair(t)
	manifest := bytes.Clone(card.objects[cardManifestObject])
	moved, err := (identityConfig{Algorithm: KeyAlgoMLDSA44ED25519, PIVSlot: "9a", PQSlot: "9d"}).slots()
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadSetupState(card)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := preflightSetup(card.version, moved, piv.TouchPolicyAlways, piv.PINPolicyOnce)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planSetupReconciliation(card, card.serial, selected, state.pins, state.store); err == nil {
		t.Fatal("moving a pinned PQ slot was accepted")
	}
	if card.writes != 0 || !bytes.Equal(manifest, card.objects[cardManifestObject]) {
		t.Fatal("failed move changed the card")
	}
	selected, err = preflightSetup(card.version, original, piv.TouchPolicyAlways, piv.PINPolicyOnce)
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
	slots := []slotConfig{
		{Slot: piv.SlotSignature, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumPQ, PairedSlot: piv.SlotAuthentication},
		{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumClassical, PairedSlot: piv.SlotSignature},
		{Slot: piv.SlotCardAuthentication, PairedSlot: piv.SlotKeyManagement, Name: "kem", Purpose: PurposeEncryption, Provider: "hardware", PostQuantum: PostQuantumPQ},
		{Slot: piv.SlotKeyManagement, PairedSlot: piv.SlotCardAuthentication, Purpose: PurposeEncryption, Provider: "hardware", PostQuantum: PostQuantumClassical},
	}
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
	cfg, err := loadConfig("config_test_hardware.yaml")
	if err != nil {
		t.Fatal(err)
	}
	slots, err := selectSetupForToken(card, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	slots = slices.DeleteFunc(slots, func(sc slotConfig) bool {
		return sc.KEMCurve != "p384" && sc.SignatureAlgorithm != KeyAlgoMLDSA87P384
	})
	if len(slots) != 4 {
		t.Fatalf("expected both native P-384 pairs, got %v", slots)
	}
	selected, err := preflightSetup(card.version, slots, piv.TouchPolicyAlways, piv.PINPolicyOnce)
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
	index, err := applySetupReconciliation(card, state, plan, func() []byte { return nil }, func(sc setupSlot) crypto.PublicKey {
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
		return pub
	})
	if _, hasIris := card.objects[cardPQIrisObject]; err != nil || index != nil || hasIris {
		t.Fatalf("native setup must not initialize software PQ storage: %v", err)
	}
	resolved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || !slices.Equal(resolved, slots) {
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
		wantPQ, ciphertext := pq.EncapsulationKey().Encapsulate()
		sig, err := client.SignWithFlags(keys[0], append(ciphertext, peer.PublicKey().Bytes()...), SignatureFlagMLKEM768P384)
		want := ssh.Marshal(struct{ PQ, P384 []byte }{wantPQ, wantP384})
		if err != nil || keys[0].Type() != KeyAlgoMLKEM768P384 || sig.Format != KeyAlgoMLKEM768P384 || !bytes.Equal(sig.Blob, want) {
			t.Fatalf("native P-384 reply differs from the existing wire format: %v", err)
		}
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
	public, err := newKEMPublicKey(kem.EncapsulationKey(), classical.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	secret, ciphertext := kem.EncapsulationKey().Encapsulate()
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
			sig, err := a.hardwareDecapsulate(public, kemRequest{ciphertext: ciphertext, peer: peer.PublicKey()})
			if !tc.allowed {
				if err == nil || sig != nil || card.privateCalls != before {
					t.Fatalf("unsupported policy reached private key: signature=%v, calls=%d, error=%v", sig, card.privateCalls-before, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := ssh.Marshal(struct{ PQ, Classical []byte }{secret, classicalSecret})
			if card.privateCalls != before+2 || sig == nil || sig.Format != KeyAlgoMLKEM768X25519 || !bytes.Equal(sig.Blob, want) {
				t.Fatalf("valid policy failed decapsulation: calls=%d, signature=%v", card.privateCalls-before, sig)
			}
		})
	}
}
