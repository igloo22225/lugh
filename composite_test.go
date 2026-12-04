package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/asn1"
	"io"
	"math/big"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

type trackingSigner struct {
	crypto.Signer
	name    string
	calls   *[]string
	message []byte
	opts    crypto.SignerOpts
	result  []byte
}

func (s *trackingSigner) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	*s.calls = append(*s.calls, s.name)
	s.message = append(s.message[:0], message...)
	s.opts = opts
	result, err := s.Signer.Sign(random, message, opts)
	s.result = append(s.result[:0], result...)
	return result, err
}

func TestCompositeSSHContract(t *testing.T) {
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{0x42}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x17}, ed25519.SeedSize))
	edPublic := ed.Public().(ed25519.PublicKey)
	pub, err := newCompositePublicKey(pq.PublicKey(), edPublic)
	if err != nil {
		t.Fatal(err)
	}
	packed := append(pq.PublicKey().Bytes(), edPublic...)
	wantPublic := ssh.Marshal(struct {
		Type string
		Key  []byte
	}{"ssh-mldsa44-ed25519", packed})
	if pub.Type() != "ssh-mldsa44-ed25519" || !bytes.Equal(pub.Marshal(), wantPublic) {
		t.Fatal("incorrect composite public key encoding")
	}
	if parsed, err := parseCompositePublicKey(KeyAlgoMLDSA44ED25519, packed); err != nil || !bytes.Equal(parsed.Marshal(), wantPublic) {
		t.Fatalf("composite public key round trip: %v", err)
	}

	var calls []string
	signer, err := newCompositeSigner(pub, &trackingSigner{Signer: pq, name: "pq", calls: &calls}, &trackingSigner{Signer: ed, name: "ed", calls: &calls})
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("SSH authentication message")
	sig, err := signer.Sign(rand.Reader, message)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != "ssh-mldsa44-ed25519" || len(sig.Blob) != 2420+64 || len(sig.Rest) != 0 || !slices.Equal(calls, []string{"ed", "pq"}) {
		t.Fatal("incorrect composite signature encoding or operation order")
	}

	// Independently construct the OpenSSH message and check both packed halves.
	digest := sha512.Sum512(message)
	m := append([]byte("CompositeAlgorithmSignatures2025COMPSIG-MLDSA44-Ed25519-SHA512\x00"), digest[:]...)
	if err := mldsa.Verify(pq.PublicKey(), m, sig.Blob[:2420], &mldsa.Options{Context: "COMPSIG-MLDSA44-Ed25519-SHA512"}); err != nil {
		t.Fatalf("ML-DSA signature or context: %v", err)
	}
	if !ed25519.Verify(edPublic, m, sig.Blob[2420:]) {
		t.Fatal("invalid Ed25519 component")
	}
	if err := pub.Verify(message, sig); err != nil {
		t.Fatalf("composite signature rejected: %v", err)
	}
	// Neither component is optional, even if the other one is valid.
	for _, offset := range []int{0, 2420} {
		sig.Blob[offset] ^= 1
		if err := pub.Verify(message, sig); err == nil {
			t.Errorf("accepted a corrupted signature at offset %d", offset)
		}
		sig.Blob[offset] ^= 1
	}
}

type compositeP384TestFixture struct {
	pq         *mldsa.PrivateKey
	card       *ecdsa.PrivateKey
	pub        *compositePublicKey
	signer     *compositeSigner
	pqSigner   *trackingSigner
	cardSigner *trackingSigner
	calls      []string
}

func newCompositeP384TestFixture(t *testing.T) *compositeP384TestFixture {
	t.Helper()
	f := new(compositeP384TestFixture)
	var err error
	f.pq, err = mldsa.NewPrivateKey(mldsa.MLDSA87(), bytes.Repeat([]byte{0x42}, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	f.card, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.pub, err = newCompositePublicKey(f.pq.PublicKey(), &f.card.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f.pqSigner = &trackingSigner{Signer: f.pq, name: "pq", calls: &f.calls}
	f.cardSigner = &trackingSigner{Signer: f.card, name: "card", calls: &f.calls}
	f.signer, err = newCompositeSigner(f.pub, f.pqSigner, f.cardSigner)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCompositeP384PublicKey(t *testing.T) {
	f := newCompositeP384TestFixture(t)
	point := elliptic.Marshal(elliptic.P384(), f.card.PublicKey.X, f.card.PublicKey.Y)
	packed := append(f.pq.PublicKey().Bytes(), ssh.Marshal(struct{ Q []byte }{point})...)
	want := ssh.Marshal(struct {
		Type string
		Key  []byte
	}{"ssh-mldsa87-p384", packed})
	if f.pub.Type() != "ssh-mldsa87-p384" || !bytes.Equal(f.pub.Marshal(), want) {
		t.Fatal("incorrect P-384 composite public key encoding")
	}
	parsed, err := parseCompositePublicKey("ssh-mldsa87-p384", packed)
	if err != nil {
		t.Fatal(err)
	}
	classical, ok := parsed.classical.(*ecdsa.PublicKey)
	if !ok || !classical.Equal(&f.card.PublicKey) || parsed.pq.Parameters() != mldsa.MLDSA87() || !bytes.Equal(parsed.Marshal(), want) {
		t.Fatal("parsed P-384 public key did not preserve the binding")
	}

	off := mldsa.MLDSA87PublicKeySize
	compressed := bytes.Clone(packed)
	compressed[off+4] = 2
	offCurve := bytes.Clone(packed)
	clear(offCurve[off+5:])
	for name, key := range map[string][]byte{
		"short":      packed[:len(packed)-1],
		"trailing":   append(bytes.Clone(packed), 0),
		"compressed": compressed,
		"off curve":  offCurve,
	} {
		if _, err := parseCompositePublicKey(KeyAlgoMLDSA87P384, key); err == nil {
			t.Errorf("accepted %s composite public key", name)
		}
	}
	if _, err := parseCompositePublicKey(KeyAlgoMLDSA44ED25519, packed); err == nil {
		t.Fatal("accepted P-384 key under the Ed25519 type")
	}
}

func TestCompositeP384SSHContract(t *testing.T) {
	f := newCompositeP384TestFixture(t)
	data := []byte("SSH authentication message for ML-DSA-87 and P-384")
	sig, err := f.signer.Sign(rand.Reader, data)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != "ssh-mldsa87-p384" || len(sig.Rest) != 0 || !slices.Equal(f.calls, []string{"card", "pq"}) {
		t.Fatal("incorrect P-384 signature format or signing order")
	}

	// Build the transcript independently from the literal draft label, and
	// check the card receives SHA-384 of it rather than the SHA-512 prehash.
	prehash := sha512.Sum512(data)
	transcript := append([]byte("CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512\x00"), prehash[:]...)
	cardDigest := sha512.Sum384(transcript)
	if !bytes.Equal(f.cardSigner.message, cardDigest[:]) || f.cardSigner.opts.HashFunc() != crypto.SHA384 {
		t.Fatal("P-384 signer did not receive SHA-384 of the representative")
	}
	if err := mldsa.Verify(f.pq.PublicKey(), transcript, sig.Blob[:4627], &mldsa.Options{Context: "COMPSIG-MLDSA87-ECDSA-P384-SHA512"}); err != nil {
		t.Fatalf("invalid ML-DSA-87 signature: %v", err)
	}
	var values struct{ R, S *big.Int }
	suffix := sig.Blob[4627:]
	if err := ssh.Unmarshal(suffix, &values); err != nil || values.R == nil || values.S == nil || !bytes.Equal(ssh.Marshal(values), suffix) {
		t.Fatalf("ECDSA components are not two canonical SSH mpints: %v", err)
	}
	var fromDER struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(f.cardSigner.result, &fromDER)
	if err != nil || len(rest) != 0 || values.R.Cmp(fromDER.R) != 0 || values.S.Cmp(fromDER.S) != 0 {
		t.Fatalf("PIV DER was not faithfully converted to SSH mpints: %v", err)
	}
	if !ecdsa.Verify(&f.card.PublicKey, cardDigest[:], values.R, values.S) {
		t.Fatal("invalid P-384 component")
	}
	if err := f.pub.Verify(data, sig); err != nil {
		t.Fatalf("P-384 composite signature rejected: %v", err)
	}
}

func TestCompositeP384RejectsMalformedSignatures(t *testing.T) {
	f := newCompositeP384TestFixture(t)
	data := []byte("malformed signature cases")
	sig, err := f.signer.Sign(rand.Reader, data)
	if err != nil {
		t.Fatal(err)
	}
	var scalars struct{ R, S *big.Int }
	if err := ssh.Unmarshal(sig.Blob[mldsa.MLDSA87SignatureSize:], &scalars); err != nil {
		t.Fatal(err)
	}
	encode := func(v []byte) []byte { return ssh.Marshal(struct{ V []byte }{v}) }
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	pq := bytes.Clone(sig.Blob[:mldsa.MLDSA87SignatureSize])
	r := ssh.Marshal(struct{ V *big.Int }{scalars.R})
	s := ssh.Marshal(struct{ V *big.Int }{scalars.S})
	order := elliptic.P384().Params().N
	badR := new(big.Int).Add(scalars.R, big.NewInt(1))
	if badR.Cmp(order) >= 0 {
		badR.SetInt64(1)
	}
	for _, tc := range []struct {
		name string
		blob []byte
	}{
		{"missing PQ", sig.Blob[:mldsa.MLDSA87SignatureSize-1]},
		{"missing s", join(pq, r)},
		{"negative r", join(pq, encode([]byte{0x80}), s)},
		{"redundant r zero", join(pq, encode([]byte{0, 1}), s)},
		{"r equals order", join(pq, ssh.Marshal(struct{ V *big.Int }{order}), s)},
		{"trailing", append(bytes.Clone(sig.Blob), 0)},
		{"invalid ECDSA", join(pq, ssh.Marshal(struct{ V *big.Int }{badR}), s)},
	} {
		if err := f.pub.Verify(data, &ssh.Signature{Format: sig.Format, Blob: tc.blob}); err == nil {
			t.Errorf("accepted %s signature", tc.name)
		}
	}
	if err := f.pub.Verify(data, &ssh.Signature{Format: KeyAlgoMLDSA44ED25519, Blob: sig.Blob}); err == nil {
		t.Fatal("accepted signature with the wrong algorithm")
	}
}

func TestCompositeP384CanonicalMPInts(t *testing.T) {
	highBit := new(big.Int).Lsh(big.NewInt(1), 383)
	lastScalar := new(big.Int).Sub(elliptic.P384().Params().N, big.NewInt(1))
	for _, value := range []*big.Int{
		big.NewInt(1), big.NewInt(127), big.NewInt(128), big.NewInt(255),
		big.NewInt(256), highBit, lastScalar,
	} {
		want := ssh.Marshal(struct{ V *big.Int }{value})
		if got := appendCompositeMPInt(nil, value); !bytes.Equal(got, want) {
			t.Fatalf("incorrect mpint encoding for %s: %x, want %x", value, got, want)
		}
		withRest := append(bytes.Clone(want), 0xa5)
		got, rest, err := parseCompositeMPInt(withRest)
		if err != nil || got.Cmp(value) != 0 || !bytes.Equal(rest, []byte{0xa5}) {
			t.Fatalf("incorrect mpint parsing for %s: %v", value, err)
		}
	}
}
