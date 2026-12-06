package pqwire

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/mlkem"
	"testing"
)

type trackingDecapsulator struct {
	crypto.Decapsulator
	calls int
}

func (k *trackingDecapsulator) Decapsulate(ciphertext []byte) ([]byte, error) {
	k.calls++
	return k.Decapsulator.Decapsulate(ciphertext)
}

func TestKEMMissingClassicalPublicKey(t *testing.T) {
	pq, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{0x42}, mlkem.SeedSize))
	if err != nil {
		t.Fatal(err)
	}
	incomplete := &KEMPublicKey{pq: pq.EncapsulationKey()}
	if _, err := ParseKEMRequest(incomplete, nil, 0); err == nil {
		t.Fatal("accepted a request without a classical public key")
	}
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x51}, 32))
	if err != nil {
		t.Fatal(err)
	}
	public, err := NewKEMPublicKey(pq.EncapsulationKey(), x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	_, ciphertext := pq.EncapsulationKey().Encapsulate()
	request, err := ParseKEMRequest(public, append(ciphertext, x.PublicKey().Bytes()...), SignatureFlagMLKEM768X25519)
	if err != nil {
		t.Fatal(err)
	}
	keys := &trackingDecapsulator{Decapsulator: pq}
	if sig, err := DecapsulateKEM(incomplete, keys, x, request); err == nil || sig != nil || keys.calls != 0 {
		t.Fatal("missing classical public key reached PQ or returned output")
	}
}
