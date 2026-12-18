package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"testing"

	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type trackingDecapsulator struct {
	crypto.Decapsulator
	calls int
}

func (k *trackingDecapsulator) Decapsulate(ciphertext []byte) ([]byte, error) {
	k.calls++
	return k.Decapsulator.Decapsulate(ciphertext)
}

type fixedAgreement struct {
	secret []byte
	calls  int
}

func (a *fixedAgreement) ECDH(*ecdh.PublicKey) ([]byte, error) {
	a.calls++
	return bytes.Clone(a.secret), nil
}

func TestKEMSidecarContract(t *testing.T) {
	pq, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{0x42}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	x := testKEMPrivateKey(t, ecdh.X25519(), 32, 0x51)
	peer := testKEMPrivateKey(t, ecdh.X25519(), 32, 0x27)
	p256 := testKEMPrivateKey(t, ecdh.P256(), 32, 0x51)
	p256Peer := testKEMPrivateKey(t, ecdh.P256(), 32, 0x27)
	p384 := testKEMPrivateKey(t, ecdh.P384(), 48, 0x51)
	p384Peer := testKEMPrivateKey(t, ecdh.P384(), 48, 0x27)
	p521 := testKEMPrivateKey(t, ecdh.P521(), 66, 0x01)
	pqPublic := pq.EncapsulationKey()
	if _, err := pqwire.NewKEMPublicKey(pqPublic, nil); err == nil {
		t.Fatal("accepted a missing classical public key")
	}
	if _, err := pqwire.NewKEMPublicKey(pqPublic, p521.PublicKey()); err == nil {
		t.Fatal("accepted a P-521 hybrid")
	}
	if _, err := pivKEMPublicKey(p521.PublicKey()); err == nil {
		t.Fatal("accepted a P-521 PIV KEM public key")
	}
	px, py := elliptic.Unmarshal(elliptic.P521(), p521.PublicKey().Bytes())
	if _, err := pivKEMPublicKey(&ecdsa.PublicKey{Curve: elliptic.P521(), X: px, Y: py}); err == nil {
		t.Fatal("accepted a P-521 PIV ECDSA key for KEM")
	}
	hybrid, err := pqwire.NewKEMPublicKey(pqPublic, x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p256Hybrid, err := pqwire.NewKEMPublicKey(pqPublic, p256.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p384Hybrid, err := pqwire.NewKEMPublicKey(pqPublic, p384.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	wantPQ, ciphertext := pqPublic.Encapsulate()
	wantX, err := peer.ECDH(x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	hybridData := append(bytes.Clone(ciphertext), peer.PublicKey().Bytes()...)
	wantP256, err := p256Peer.ECDH(p256.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p256Data := append(bytes.Clone(ciphertext), p256Peer.PublicKey().Bytes()...)
	if len(p256Data) != 1153 {
		t.Fatalf("P-256 ciphertext length = %d, want 1153", len(p256Data))
	}
	wantP384, err := p384Peer.ECDH(p384.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p384Data := append(bytes.Clone(ciphertext), p384Peer.PublicKey().Bytes()...)
	keys := &trackingDecapsulator{Decapsulator: pq}
	for _, tc := range []struct {
		name      string
		pub       *pqwire.KEMPublicKey
		packed    []byte
		data      []byte
		flag      agent.SignatureFlags
		agreement ecdhKeyAgreement
		response  []byte
	}{
		{"mlkem768x25519", hybrid, append(pqPublic.Bytes(), x.PublicKey().Bytes()...), hybridData, 0x20000000, x,
			hybrid.CombineSecrets(wantPQ, wantX, peer.PublicKey())},
		{"mlkem768p256", p256Hybrid, append(pqPublic.Bytes(), p256.PublicKey().Bytes()...), p256Data, 0x08000000, p256,
			p256Hybrid.CombineSecrets(wantPQ, wantP256, p256Peer.PublicKey())},
		{"mlkem768p384", p384Hybrid, append(pqPublic.Bytes(), p384.PublicKey().Bytes()...), p384Data, 0x10000000, p384,
			p384Hybrid.CombineSecrets(wantPQ, wantP384, p384Peer.PublicKey())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantPublic := ssh.Marshal(struct {
				Type string
				Key  []byte
			}{tc.name, tc.packed})
			if tc.pub.Type() != tc.name || !bytes.Equal(tc.pub.Marshal(), wantPublic) {
				t.Fatal("incorrect packed public identity")
			}
			parsed, err := pqwire.ParsePublicKey(wantPublic)
			if err != nil || parsed.Type() != tc.name || !bytes.Equal(parsed.Marshal(), wantPublic) {
				t.Fatalf("public key round-trip failed: %v", err)
			}
			req, err := pqwire.ParseKEMRequest(tc.pub, tc.data, tc.flag)
			if err != nil {
				t.Fatal(err)
			}
			keys.calls = 0
			sig, err := pqwire.DecapsulateKEM(tc.pub, keys, tc.agreement, req)
			if err != nil || sig == nil {
				t.Fatalf("decapsulation failed: %v", err)
			}
			if sig.Format != tc.name || len(sig.Rest) != 0 || !bytes.Equal(sig.Blob, tc.response) || keys.calls != 1 {
				t.Fatal("incorrect secret response or PQ operation count")
			}
		})
	}

	zeroPeer := append(bytes.Clone(ciphertext), make([]byte, 32)...)
	offCurveP256Peer := append(bytes.Clone(ciphertext), make([]byte, 65)...)
	offCurveP256Peer[mlkem.CiphertextSize768] = 4 // Uncompressed (0, 0).
	outOfRangeP384Peer := bytes.Clone(p384Data)
	elliptic.P384().Params().P.FillBytes(outOfRangeP384Peer[mlkem.CiphertextSize768+1 : mlkem.CiphertextSize768+49])
	for _, tc := range []struct {
		name  string
		pub   *pqwire.KEMPublicKey
		data  []byte
		flags agent.SignatureFlags
	}{
		{"P-256 hybrid flag on X25519", hybrid, hybridData, 0x08000000},
		{"P-256 hybrid flag on P-384", p384Hybrid, p384Data, pqwire.SignatureFlagMLKEM768P256},
		{"X25519 hybrid flag on P-256", p256Hybrid, p256Data, pqwire.SignatureFlagMLKEM768X25519},
		{"P-384 hybrid flag on P-256", p256Hybrid, p256Data, pqwire.SignatureFlagMLKEM768P384},
		{"retired 0x04000000 on P-256", p256Hybrid, p256Data, 0x04000000},
		{"retired P-384 hybrid flag", p384Hybrid, p384Data, 0x02000000},
		{"retired P-256 hybrid flag", p384Hybrid, p384Data, 0x04000000},
		{"retired pure ML-KEM flag", p384Hybrid, hybridData[:mlkem.CiphertextSize768], 0x10000000},
		{"retired X25519 ECDH flag", hybrid, peer.PublicKey().Bytes(), 0x20000000},
		{"cross-curve P-384 flag", hybrid, hybridData, pqwire.SignatureFlagMLKEM768P384},
		{"cross-curve X25519 flag", p384Hybrid, p384Data, pqwire.SignatureFlagMLKEM768X25519},
		{"mixed hybrid flags", hybrid, hybridData, pqwire.SignatureFlagMLKEM768P384 | pqwire.SignatureFlagMLKEM768X25519},
		{"extra flag", hybrid, hybridData, pqwire.SignatureFlagMLKEM768X25519 | agent.SignatureFlagRsaSha256},
		{"short P-256 ciphertext", p256Hybrid, p256Data[:1152], pqwire.SignatureFlagMLKEM768P256},
		{"long P-256 ciphertext", p256Hybrid, append(p256Data, 0), pqwire.SignatureFlagMLKEM768P256},
		{"P-256 off-curve point", p256Hybrid, offCurveP256Peer, pqwire.SignatureFlagMLKEM768P256},
		{"P-384 out-of-range coordinate", p384Hybrid, outOfRangeP384Peer, pqwire.SignatureFlagMLKEM768P384},
		{"zero peer", hybrid, zeroPeer, pqwire.SignatureFlagMLKEM768X25519},
	} {
		if _, err := pqwire.ParseKEMRequest(tc.pub, tc.data, tc.flags); err == nil {
			t.Errorf("pre-auth validation accepted %s", tc.name)
		}
	}

	// A nonzero low-order peer passes public input validation, then the real
	// X25519 operation fails without reaching the ML-KEM private key.
	lowOrder := bytes.Clone(zeroPeer)
	lowOrder[mlkem.CiphertextSize768] = 1
	xReq, err := pqwire.ParseKEMRequest(hybrid, lowOrder, pqwire.SignatureFlagMLKEM768X25519)
	if err != nil {
		t.Fatal(err)
	}
	keys.calls = 0
	if sig, err := pqwire.DecapsulateKEM(hybrid, keys, x, xReq); err == nil || sig != nil || keys.calls != 0 {
		t.Fatal("failed X25519 agreement reached PQ or returned partial output")
	}
	if sig, err := pqwire.DecapsulateKEM(hybrid, keys, nil, xReq); err == nil || sig != nil || keys.calls != 0 {
		t.Fatal("missing classical agreement reached PQ or returned output")
	}
	if sig, err := pqwire.DecapsulateKEM(p256Hybrid, keys, p256, pqwire.KEMRequest{}); err == nil || sig != nil || keys.calls != 0 {
		t.Fatal("missing P-256 peer reached PQ or returned output")
	}

	for _, tc := range []struct {
		pub  *pqwire.KEMPublicKey
		data []byte
		flag agent.SignatureFlags
		peer *ecdh.PublicKey
		size int
	}{
		{p256Hybrid, p256Data, pqwire.SignatureFlagMLKEM768P256, p256Peer.PublicKey(), 32},
		{p384Hybrid, p384Data, pqwire.SignatureFlagMLKEM768P384, p384Peer.PublicKey(), 48},
	} {
		req, err := pqwire.ParseKEMRequest(tc.pub, tc.data, tc.flag)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range [][]byte{
			append([]byte{0}, bytes.Repeat([]byte{1}, tc.size-1)...),
			append(make([]byte, tc.size-1), 1),
		} {
			agreement := &fixedAgreement{secret: secret}
			keys.calls = 0
			sig, err := pqwire.DecapsulateKEM(tc.pub, keys, agreement, req)
			want := tc.pub.CombineSecrets(wantPQ, secret, tc.peer)
			if err != nil || sig == nil || sig.Format != tc.pub.Type() || !bytes.Equal(sig.Blob, want) || agreement.calls != 1 || keys.calls != 1 {
				t.Fatalf("%s zero-prefixed secret was not preserved: %v", tc.pub.Type(), err)
			}
		}
		for _, secret := range [][]byte{
			make([]byte, tc.size),
			bytes.Repeat([]byte{1}, tc.size-1),
			bytes.Repeat([]byte{1}, tc.size+1),
		} {
			agreement := &fixedAgreement{secret: secret}
			keys.calls = 0
			if sig, err := pqwire.DecapsulateKEM(tc.pub, keys, agreement, req); err == nil || sig != nil || keys.calls != 0 {
				t.Fatalf("%s invalid %d-byte secret reached PQ or returned output", tc.pub.Type(), len(secret))
			}
		}
	}
}
