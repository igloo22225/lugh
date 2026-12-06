package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"testing"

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
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x27}, 32))
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{0x51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{0x51}, 48))
	if err != nil {
		t.Fatal(err)
	}
	p384Peer, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{0x27}, 48))
	if err != nil {
		t.Fatal(err)
	}
	pqPublic := pq.EncapsulationKey()
	if _, err := newKEMPublicKey(pqPublic, nil); err == nil {
		t.Fatal("accepted a missing classical public key")
	}
	if _, err := newKEMPublicKey(pqPublic, p256.PublicKey()); err == nil {
		t.Fatal("accepted a P-256 hybrid")
	}
	if _, err := pivKEMPublicKey(p256.PublicKey()); err == nil {
		t.Fatal("accepted a P-256 PIV KEM public key")
	}
	px, py := elliptic.Unmarshal(elliptic.P256(), p256.PublicKey().Bytes())
	if _, err := pivKEMPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256(), X: px, Y: py}); err == nil {
		t.Fatal("accepted a P-256 PIV ECDSA key for KEM")
	}
	if _, err := parseKEMRequest(&kemPublicKey{pq: pqPublic}, nil, 0); err == nil {
		t.Fatal("accepted a request without a classical public key")
	}
	hybrid, err := newKEMPublicKey(pqPublic, x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p384Hybrid, err := newKEMPublicKey(pqPublic, p384.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	wantPQ, ciphertext := pqPublic.Encapsulate()
	wantX, err := peer.ECDH(x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	hybridData := append(bytes.Clone(ciphertext), peer.PublicKey().Bytes()...)
	wantP384, err := p384Peer.ECDH(p384.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	p384Data := append(bytes.Clone(ciphertext), p384Peer.PublicKey().Bytes()...)
	keys := &trackingDecapsulator{Decapsulator: pq}
	for _, tc := range []struct {
		name      string
		pub       *kemPublicKey
		packed    []byte
		data      []byte
		flag      agent.SignatureFlags
		agreement ecdhKeyAgreement
		response  []byte
	}{
		{"mlkem768x25519", hybrid, append(pqPublic.Bytes(), x.PublicKey().Bytes()...), hybridData, 0x20000000, x,
			ssh.Marshal(struct{ PQ, X []byte }{wantPQ, wantX})},
		{"mlkem768p384", p384Hybrid, append(pqPublic.Bytes(), p384.PublicKey().Bytes()...), p384Data, 0x10000000, p384,
			ssh.Marshal(struct{ PQ, P384 []byte }{wantPQ, wantP384})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantPublic := ssh.Marshal(struct {
				Type string
				Key  []byte
			}{tc.name, tc.packed})
			if tc.pub.Type() != tc.name || !bytes.Equal(tc.pub.Marshal(), wantPublic) {
				t.Fatal("incorrect packed public identity")
			}
			req, err := parseKEMRequest(tc.pub, tc.data, tc.flag)
			if err != nil {
				t.Fatal(err)
			}
			keys.calls = 0
			sig, err := decapsulateKEM(tc.pub, keys, tc.agreement, req)
			if err != nil || sig == nil {
				t.Fatalf("decapsulation failed: %v", err)
			}
			if sig.Format != tc.name || len(sig.Rest) != 0 || !bytes.Equal(sig.Blob, tc.response) || keys.calls != 1 {
				t.Fatal("incorrect secret response or PQ operation count")
			}
		})
	}

	zeroPeer := append(bytes.Clone(ciphertext), make([]byte, 32)...)
	outOfRangeP384Peer := bytes.Clone(p384Data)
	elliptic.P384().Params().P.FillBytes(outOfRangeP384Peer[mlkem.CiphertextSize768+1 : mlkem.CiphertextSize768+49])
	for _, tc := range []struct {
		name  string
		pub   *kemPublicKey
		data  []byte
		flags agent.SignatureFlags
	}{
		{"retired X25519 hybrid flag", hybrid, hybridData, 0x08000000},
		{"retired P-384 hybrid flag", p384Hybrid, p384Data, 0x02000000},
		{"retired P-256 hybrid flag", p384Hybrid, p384Data, 0x04000000},
		{"retired pure ML-KEM flag", p384Hybrid, hybridData[:mlkem.CiphertextSize768], 0x10000000},
		{"retired X25519 ECDH flag", hybrid, peer.PublicKey().Bytes(), 0x20000000},
		{"cross-curve P-384 flag", hybrid, hybridData, SignatureFlagMLKEM768P384},
		{"cross-curve X25519 flag", p384Hybrid, p384Data, SignatureFlagMLKEM768X25519},
		{"mixed hybrid flags", hybrid, hybridData, SignatureFlagMLKEM768P384 | SignatureFlagMLKEM768X25519},
		{"extra flag", hybrid, hybridData, SignatureFlagMLKEM768X25519 | agent.SignatureFlagRsaSha256},
		{"P-384 out-of-range coordinate", p384Hybrid, outOfRangeP384Peer, SignatureFlagMLKEM768P384},
		{"zero peer", hybrid, zeroPeer, SignatureFlagMLKEM768X25519},
	} {
		if _, err := parseKEMRequest(tc.pub, tc.data, tc.flags); err == nil {
			t.Errorf("pre-auth validation accepted %s", tc.name)
		}
	}

	// A nonzero low-order peer passes public input validation, then the real
	// X25519 operation fails without reaching the ML-KEM private key.
	lowOrder := bytes.Clone(zeroPeer)
	lowOrder[mlkem.CiphertextSize768] = 1
	xReq, err := parseKEMRequest(hybrid, lowOrder, SignatureFlagMLKEM768X25519)
	if err != nil {
		t.Fatal(err)
	}
	keys.calls = 0
	if sig, err := decapsulateKEM(hybrid, keys, x, xReq); err == nil || sig != nil || keys.calls != 0 {
		t.Fatal("failed X25519 agreement reached PQ or returned partial output")
	}
	if sig, err := decapsulateKEM(hybrid, keys, nil, xReq); err == nil || sig != nil || keys.calls != 0 {
		t.Fatal("missing classical agreement reached PQ or returned output")
	}
	if sig, err := decapsulateKEM(&kemPublicKey{pq: pqPublic}, keys, x, xReq); err == nil || sig != nil || keys.calls != 0 {
		t.Fatal("missing classical public key reached PQ or returned output")
	}
	p384Req, err := parseKEMRequest(p384Hybrid, p384Data, SignatureFlagMLKEM768P384)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{
		make([]byte, 48),
		append([]byte{0}, bytes.Repeat([]byte{1}, 47)...),
	} {
		agreement := &fixedAgreement{secret: secret}
		keys.calls = 0
		sig, err := decapsulateKEM(p384Hybrid, keys, agreement, p384Req)
		want := ssh.Marshal(struct{ PQ, P384 []byte }{wantPQ, secret})
		if err != nil || sig == nil || sig.Format != KeyAlgoMLKEM768P384 || !bytes.Equal(sig.Blob, want) || agreement.calls != 1 || keys.calls != 1 {
			t.Fatalf("P-384 zero-prefixed secret was not preserved: %v", err)
		}
	}
	for _, size := range []int{47, 49} {
		agreement := &fixedAgreement{secret: make([]byte, size)}
		keys.calls = 0
		if sig, err := decapsulateKEM(p384Hybrid, keys, agreement, p384Req); err == nil || sig != nil || keys.calls != 0 {
			t.Fatalf("P-384 secret length %d reached PQ or returned output", size)
		}
	}
}
