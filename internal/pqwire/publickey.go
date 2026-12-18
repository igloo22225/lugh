package pqwire

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/ssh"
)

// Both PQ wire formats pack the component public keys into a single SSH string.
func marshalPQPublicKey(typ string, pq, classical []byte) []byte {
	return ssh.Marshal(struct {
		Type string
		Key  []byte
	}{typ, slices.Concat(pq, classical)})
}

// ParsePublicKey parses a canonical composite signing or hybrid KEM SSH key.
func ParsePublicKey(data []byte) (ssh.PublicKey, error) {
	var wire struct {
		Type string
		Key  []byte
	}
	if err := ssh.Unmarshal(data, &wire); err != nil || !bytes.Equal(ssh.Marshal(wire), data) {
		return nil, errors.New("invalid PQ public key encoding")
	}
	switch wire.Type {
	case KeyAlgoMLDSA44ED25519, KeyAlgoMLDSA87P384:
		return parseCompositePublicKey(wire.Type, wire.Key)
	case KeyAlgoMLKEM768X25519, KeyAlgoMLKEM768P256, KeyAlgoMLKEM768P384:
		want := mlkem.EncapsulationKeySize768
		var curve ecdh.Curve
		switch wire.Type {
		case KeyAlgoMLKEM768X25519:
			want += x25519Size
			curve = ecdh.X25519()
		case KeyAlgoMLKEM768P256:
			want += p256PublicKeySize
			curve = ecdh.P256()
		case KeyAlgoMLKEM768P384:
			want += p384PublicKeySize
			curve = ecdh.P384()
		}
		if len(wire.Key) != want {
			return nil, errors.New("invalid ML-KEM public key length")
		}
		pq, err := mlkem.NewEncapsulationKey768(wire.Key[:mlkem.EncapsulationKeySize768])
		if err != nil {
			return nil, fmt.Errorf("invalid ML-KEM public key: %w", err)
		}
		classical, err := curve.NewPublicKey(wire.Key[mlkem.EncapsulationKeySize768:])
		if err != nil {
			return nil, fmt.Errorf("invalid %s public key: %w", wire.Type, err)
		}
		return NewKEMPublicKey(pq, classical)
	default:
		return nil, errors.New("unsupported PQ public key type")
	}
}

// ParseECDHPeer validates an ECDH peer before a private operation.
func ParseECDHPeer(curve ecdh.Curve, data []byte) (*ecdh.PublicKey, error) {
	peer, err := curve.NewPublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("invalid ECDH peer: %w", err)
	}
	if curve == ecdh.X25519() {
		var zero [32]byte
		if subtle.ConstantTimeCompare(data, zero[:]) == 1 {
			return nil, errors.New("invalid all-zero X25519 peer")
		}
	}
	return peer, nil
}
