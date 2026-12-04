package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"testing"

	"golang.org/x/crypto/ssh"
)

// pqTestInputs provides deterministic signing and hybrid KEM fixtures.
func pqTestInputs(t *testing.T) []pqInput {
	t.Helper()
	signSeed := bytes.Repeat([]byte{0x41}, mldsa.PrivateKeySize)
	kemSeed := bytes.Repeat([]byte{0x52}, mlkem.SeedSize)
	sign, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), signSeed)
	if err != nil {
		t.Fatal(err)
	}
	signPub, err := newCompositePublicKey(sign.PublicKey(), ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x63}, ed25519.SeedSize)).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		t.Fatal(err)
	}
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{0x74}, 32))
	if err != nil {
		t.Fatal(err)
	}
	kemPub, err := newKEMPublicKey(kem.EncapsulationKey(), x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return []pqInput{{Slot: 0x9a, Pub: signPub.Marshal(), Seed: signSeed}, {Slot: 0x9d, Pub: kemPub.Marshal(), Seed: kemSeed}}
}

func TestPQPublicP384KEM(t *testing.T) {
	seed := bytes.Repeat([]byte{0x48}, mlkem.SeedSize)
	kem, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{0x29}, 48))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := newKEMPublicKey(kem.EncapsulationKey(), p384.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	wire := struct {
		Type string
		Key  []byte
	}{KeyAlgoMLKEM768P384, nil}
	f := &pqIndex{Serial: 42, Keys: []pqRecord{{Slot: 0x83, Pub: pub.Marshal()}}}
	if err := validatePQIndex(f); err != nil {
		t.Fatal(err)
	}
	r, err := f.record(0x83, KeyAlgoMLKEM768P384)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := r.publicKey()
	if err != nil || !bytes.Equal(parsed.Marshal(), pub.Marshal()) || !parsed.(*kemPublicKey).classical.Equal(p384.PublicKey()) {
		t.Fatalf("P-384 public key mismatch: %v", err)
	}
	if err := checkPQSeed(r, seed); err != nil {
		t.Fatal(err)
	}
	if _, err := f.record(0x83, KeyAlgoMLKEM768P256); err == nil {
		t.Fatal("P-384 record matched the P-256 type")
	}
	wire.Key = append(kem.EncapsulationKey().Bytes(), append([]byte{4}, make([]byte, p384PublicKeySize-1)...)...)
	if _, err := (&pqRecord{Slot: 0x83, Pub: ssh.Marshal(wire)}).publicKey(); err == nil {
		t.Fatal("accepted an off-curve P-384 public key")
	}
	p256, err := ecdh.P256().NewPrivateKey(bytes.Repeat([]byte{0x29}, 32))
	if err != nil {
		t.Fatal(err)
	}
	wire.Key = append(kem.EncapsulationKey().Bytes(), p256.PublicKey().Bytes()...)
	if _, err := (&pqRecord{Slot: 0x83, Pub: ssh.Marshal(wire)}).publicKey(); err == nil {
		t.Fatal("accepted P-256 point under P-384 type")
	}
}
