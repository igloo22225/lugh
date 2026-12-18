package agent

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"testing"

	"github.com/igloo22225/lugh/internal/pqwire"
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
	signPub, err := pqwire.NewCompositePublicKey(sign.PublicKey(), ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x63}, ed25519.SeedSize)).Public().(ed25519.PublicKey))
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
	kemPub, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return []pqInput{{Slot: 0x9a, Pub: signPub.Marshal(), Seed: signSeed}, {Slot: 0x9d, Pub: kemPub.Marshal(), Seed: kemSeed}}
}

func TestPQPublicIndex(t *testing.T) {
	inputs := pqTestInputs(t)
	f := &pqIndex{Serial: 12345678, Keys: []pqRecord{
		fixturePQRecord(t, inputs[0]),
		{Slot: inputs[1].Slot, Pub: inputs[1].Pub},
	}}
	if err := validatePQIndex(f); err != nil {
		t.Fatal(err)
	}
	for i, typ := range []string{pqwire.KeyAlgoMLDSA44ED25519, pqwire.KeyAlgoMLKEM768X25519} {
		r, err := f.record(inputs[i].Slot, typ)
		if err != nil || !bytes.Equal(r.Pub, inputs[i].Pub) {
			t.Fatalf("record %d lookup failed: %v", i, err)
		}
		if err := checkPQSeed(r, inputs[i].Seed); err != nil {
			t.Fatalf("record %d seed rejected: %v", i, err)
		}
		wrong := bytes.Clone(inputs[i].Seed)
		wrong[0]++
		if err := checkPQSeed(r, wrong); err == nil {
			t.Fatalf("record %d accepted a different seed", i)
		}
	}
	if _, err := f.record(0x9a, pqwire.KeyAlgoMLKEM768X25519); err == nil {
		t.Fatal("wrong record role matched")
	}
	tests := map[string]*pqIndex{
		"zero serial":        {Keys: f.Keys},
		"duplicate slot":     {Serial: f.Serial, Keys: []pqRecord{f.Keys[0], {Slot: f.Keys[0].Slot, Pub: f.Keys[1].Pub}}},
		"duplicate identity": {Serial: f.Serial, Keys: []pqRecord{f.Keys[0], {Slot: 0x83, Pub: f.Keys[0].Pub}}},
		"trailing public":    {Serial: f.Serial, Keys: []pqRecord{{Slot: 0x9a, Pub: append(bytes.Clone(f.Keys[0].Pub), 0)}}},
		"signing slot zero":  {Serial: f.Serial, Keys: []pqRecord{{Slot: 0, Pub: f.Keys[0].Pub}}},
		"unknown slot":       {Serial: f.Serial, Keys: []pqRecord{{Slot: 1, Pub: f.Keys[0].Pub}}},
		"KEM slot zero":      {Serial: f.Serial, Keys: []pqRecord{{Slot: 0, Pub: f.Keys[1].Pub}}},
	}
	for name, invalid := range tests {
		t.Run(name, func(t *testing.T) {
			if err := validatePQIndex(invalid); err == nil {
				t.Fatal("invalid public index accepted")
			}
		})
	}
}

func testKEMPrivateKey(t *testing.T, curve ecdh.Curve, size int, fill byte) *ecdh.PrivateKey {
	t.Helper()
	key, err := curve.NewPrivateKey(bytes.Repeat([]byte{fill}, size))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestPQPublicNISTKEM(t *testing.T) {
	seed := bytes.Repeat([]byte{0x48}, mlkem.SeedSize)
	kem, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{0x29}, 48))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), p384.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	wire := struct {
		Type string
		Key  []byte
	}{pqwire.KeyAlgoMLKEM768P384, nil}
	f := &pqIndex{Serial: 42, Keys: []pqRecord{{Slot: 0x83, Pub: pub.Marshal()}}}
	if err := validatePQIndex(f); err != nil {
		t.Fatal(err)
	}
	r, err := f.record(0x83, pqwire.KeyAlgoMLKEM768P384)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPQSeed(r, seed); err != nil {
		t.Fatal(err)
	}
	if _, err := f.record(0x83, pqwire.KeyAlgoMLKEM768X25519); err == nil {
		t.Fatal("P-384 record matched the X25519 type")
	}
	wire.Key = append(kem.EncapsulationKey().Bytes(), append([]byte{4}, make([]byte, len(p384.PublicKey().Bytes())-1)...)...)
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

	wire.Type = pqwire.KeyAlgoMLKEM768P256
	f.Keys[0].Pub = ssh.Marshal(wire)
	if _, err := f.record(0x83, pqwire.KeyAlgoMLKEM768P256); err != nil {
		t.Fatal(err)
	}
	if _, err := f.record(0x83, pqwire.KeyAlgoMLKEM768P384); err == nil {
		t.Fatal("P-256 record matched the P-384 type")
	}
	offCurve := make([]byte, len(p256.PublicKey().Bytes()))
	offCurve[0] = 4
	for _, point := range [][]byte{offCurve, p384.PublicKey().Bytes()} {
		wire.Key = append(kem.EncapsulationKey().Bytes(), point...)
		f.Keys[0].Pub = ssh.Marshal(wire)
		if err := validatePQIndex(f); err == nil {
			t.Fatalf("accepted invalid %d-byte point under P-256 type", len(point))
		}
	}
}
