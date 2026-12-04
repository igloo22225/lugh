package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

var (
	hybridExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 3, 1}
	hybridMLDSA44OID   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	hybridMLDSA87OID   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	hybridMLKEM768OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	hybridUnsignedOID  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 36}
)

type hybridPrivateKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// hybridKeyOID also rejects slotless KEMs and invalid split identities.
func hybridKeyOID(r *pqRecord) (asn1.ObjectIdentifier, error) {
	if r == nil || r.Slot == 0 {
		return nil, errors.New("hybrid record requires a physical slot")
	}
	if _, ok := lookupSlot(fmt.Sprintf("%x", r.Slot)); !ok {
		return nil, errors.New("invalid hybrid slot")
	}
	pub, err := r.publicKey()
	if err != nil {
		return nil, err
	}
	switch pub.Type() {
	case KeyAlgoMLDSA44ED25519:
		return hybridMLDSA44OID, nil
	case KeyAlgoMLDSA87P384:
		return hybridMLDSA87OID, nil
	case KeyAlgoMLKEM768X25519, KeyAlgoMLKEM768P256, KeyAlgoMLKEM768P384:
		return hybridMLKEM768OID, nil
	default:
		return nil, errors.New("unsupported hybrid public key")
	}
}

// The RFC 5958 v1 value is zero; the inner [0] is IMPLICIT and primitive.
func encodeHybridSeed(r *pqRecord, seed []byte) ([]byte, error) {
	oid, err := hybridKeyOID(r)
	if err != nil {
		return nil, err
	}
	want := mldsa.PrivateKeySize
	if oid.Equal(hybridMLKEM768OID) {
		want = mlkem.SeedSize
	}
	if len(seed) != want {
		return nil, errors.New("invalid hybrid seed length")
	}
	inner := make([]byte, 2+len(seed))
	defer clear(inner)
	inner[0], inner[1] = 0x80, byte(len(seed))
	copy(inner[2:], seed)
	return asn1.Marshal(hybridPrivateKey{Version: 0, Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid}, PrivateKey: inner})
}

func decodeHybridSeed(der []byte) ([]byte, asn1.ObjectIdentifier, error) {
	var key hybridPrivateKey
	rest, err := asn1.Unmarshal(der, &key)
	if err != nil || len(rest) != 0 {
		return nil, nil, errors.New("invalid hybrid private key DER")
	}
	canonical, err := asn1.Marshal(key)
	if err != nil || !bytes.Equal(canonical, der) {
		clear(canonical)
		return nil, nil, errors.New("noncanonical hybrid private key DER")
	}
	clear(canonical)
	if key.Version != 0 || len(key.Algorithm.Parameters.FullBytes) != 0 {
		return nil, nil, errors.New("invalid hybrid private key version or parameters")
	}
	want := mldsa.PrivateKeySize
	switch {
	case key.Algorithm.Algorithm.Equal(hybridMLDSA44OID), key.Algorithm.Algorithm.Equal(hybridMLDSA87OID):
	case key.Algorithm.Algorithm.Equal(hybridMLKEM768OID):
		want = mlkem.SeedSize
	default:
		return nil, nil, errors.New("unsupported hybrid private key algorithm")
	}
	if len(key.PrivateKey) != 2+want || key.PrivateKey[0] != 0x80 || int(key.PrivateKey[1]) != want {
		return nil, nil, errors.New("hybrid private key must use the seed-only form")
	}
	return bytes.Clone(key.PrivateKey[2:]), key.Algorithm.Algorithm, nil
}

// Recovery authenticates the standard entry without a certificate. The
// caller must verify the object's binding and, once available, the resulting
// seed against the certificate and its algorithm.
func readHybridSeedForRecovery(obj *cardPQObject, key []byte, slot byte) ([]byte, error) {
	seed, _, err := openHybridSeed(obj, key, slot)
	return seed, err
}

func openHybridSeed(obj *cardPQObject, key []byte, slot byte) ([]byte, asn1.ObjectIdentifier, error) {
	if slot == 0 {
		return nil, nil, errors.New("hybrid seed requires a physical slot")
	}
	if _, ok := lookupSlot(fmt.Sprintf("%x", slot)); !ok {
		return nil, nil, errors.New("invalid hybrid slot")
	}
	if len(key) != pqKeySize {
		return nil, nil, errors.New("invalid Iris sealing key length")
	}
	if obj == nil || len(obj.binding) != 32 || obj.hybrid < 0 || obj.hybrid >= len(obj.entries) {
		return nil, nil, errors.New("missing on-card hybrid entry or binding")
	}
	entry := obj.entries[obj.hybrid]
	if entry.name != cardPQHybrid || entry.typ != 1 || len(entry.value) < pqNonceSize+pqTagSize {
		return nil, nil, errors.New("invalid or unsealed hybrid entry")
	}
	aead, err := pqGCM(key)
	if err != nil {
		return nil, nil, err
	}
	der, err := aead.Open(nil, entry.value[:pqNonceSize], entry.value[pqNonceSize:], cardPQAAD(slot, obj.binding, cardPQHybrid))
	if err != nil {
		return nil, nil, errors.New("on-card hybrid entry authentication failed")
	}
	defer clear(der)
	return decodeHybridSeed(der)
}
