package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"testing"
)

type fixedStandaloneAgreement struct {
	secret []byte
	calls  int
}

func (a *fixedStandaloneAgreement) ECDH(*ecdh.PublicKey) ([]byte, error) {
	a.calls++
	return bytes.Clone(a.secret), nil
}

func TestStandaloneECDHSecretValidation(t *testing.T) {
	peer, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 48)
	secret[1], secret[47] = 42, 19
	agreement := &fixedStandaloneAgreement{secret: secret}
	sig, err := standaloneECDH(agreement, peer.PublicKey())
	if err != nil || sig.Format != KeyAlgoECDH384 || len(sig.Blob) != 52 || binary.BigEndian.Uint32(sig.Blob[:4]) != 48 || !bytes.Equal(sig.Blob[4:], secret) {
		t.Fatalf("lost fixed-width P-384 secret: %v, %v", sig, err)
	}
	agreement.secret = make([]byte, 47)
	if _, err := standaloneECDH(agreement, peer.PublicKey()); err == nil {
		t.Fatal("accepted a short P-384 shared secret")
	}

	xPeer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xWant, err := xPeer.ECDH(xKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	xSig, err := standaloneECDH(xKey, xPeer.PublicKey())
	if err != nil || xSig.Format != KeyAlgoECDHX25519 || len(xSig.Blob) != 36 || binary.BigEndian.Uint32(xSig.Blob[:4]) != 32 || !bytes.Equal(xSig.Blob[4:], xWant) {
		t.Fatalf("incorrect X25519 response: %v, %v", xSig, err)
	}
	agreement.secret = make([]byte, 32)
	if _, err := standaloneECDH(agreement, xPeer.PublicKey()); err == nil {
		t.Fatal("accepted all-zero X25519 shared secret")
	}
}
