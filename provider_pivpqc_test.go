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

type fixtureHardwareToken struct {
	enrollmentTestToken
	private map[piv.Slot]crypto.PrivateKey
}

func (*fixtureHardwareToken) AttestationCertificate() (*x509.Certificate, error) {
	return &x509.Certificate{}, nil
}
func (*fixtureHardwareToken) Retries() (int, error) { return 3, nil }
func (*fixtureHardwareToken) Close() error          { return nil }
func (f *fixtureHardwareToken) PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	if auth.PINPolicy != piv.PINPolicyOnce || auth.PINPrompt == nil {
		return nil, errors.New("hardware pair was not given PIV authorization")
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
		info := piv.KeyInfo{PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}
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
		if sc.PostQuantum == PostQuantumPQ {
			info.TouchPolicy = piv.TouchPolicyAlways
		}
		card.infos[sc.Slot], card.private[sc.Slot] = info, priv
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
	s := &ykSession{cfg: cfg, slots: resolved, connect: func() (agentToken, error) { return card, nil }}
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
		sig, err := client.SignWithFlags(keys[0], data, agent.SignatureFlags(flags))
		if err != nil || !bytes.Equal(fixturePacket(append([]byte{14}, fixtureString(ssh.Marshal(sig))...)), wantReply) {
			t.Fatalf("hardware reply differs from frozen wire: %v", err)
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
	slots, err := selectSetupForToken(card, cfg, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	slots = slices.DeleteFunc(slots, func(sc slotConfig) bool {
		return sc.KEMCurve != "p384" && sc.SignatureAlgorithm != KeyAlgoMLDSA87P384
	})
	if len(slots) != 4 {
		t.Fatalf("expected both native P-384 pairs, got %v", slots)
	}
	selected, err := preflightSetup(card.version, slots, 0, piv.TouchPolicyAlways)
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
