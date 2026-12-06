package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

const (
	pqNonceSize  = 12
	pqTagSize    = 16
	pqKeySize    = 32
	// A Slot has 256 possible byte values, matching validatePQIndex's [256]bool.
	// This bounds parsing and allocation for malformed metadata while covering
	// all 24 physical PIV slots (4 standard and 20 retired).
	maxPQRecords = 256
)

// pqIndex is the transient public index of on-card records.
type pqIndex struct {
	Serial uint32
	Keys   []pqRecord
}

type pqRecord struct {
	Slot        byte
	Pub         []byte
	Certificate bool
}

type pqInput struct {
	Slot byte
	Pub  []byte
	Seed []byte
}

// publicKey parses the complete, canonical SSH public blob, including its
// algorithm-specific checks. The ssh package does not know these private types.
func (r *pqRecord) publicKey() (ssh.PublicKey, error) {
	if r == nil {
		return nil, errors.New("missing PQ record")
	}
	var wire struct {
		Type string
		Key  []byte
	}
	if err := ssh.Unmarshal(r.Pub, &wire); err != nil || !bytes.Equal(ssh.Marshal(wire), r.Pub) {
		return nil, errors.New("invalid PQ public key encoding")
	}
	switch wire.Type {
	case KeyAlgoMLDSA44ED25519, KeyAlgoMLDSA87P384:
		if r.Slot == 0 {
			return nil, errors.New("composite signing requires a physical slot")
		}
		return parseCompositePublicKey(wire.Type, wire.Key)
	case KeyAlgoMLKEM768, KeyAlgoMLKEM768X25519, KeyAlgoMLKEM768P256, KeyAlgoMLKEM768P384:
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
		if curve != nil && r.Slot == 0 {
			return nil, errors.New("hybrid KEM requires a physical slot")
		}
		if curve == nil && r.Slot != 0 {
			return nil, errors.New("pure software KEM requires slot zero")
		}
		if len(wire.Key) != want {
			return nil, errors.New("invalid ML-KEM public key length")
		}
		pq, err := mlkem.NewEncapsulationKey768(wire.Key[:mlkem.EncapsulationKeySize768])
		if err != nil {
			return nil, fmt.Errorf("invalid ML-KEM public key: %w", err)
		}
		var classical *ecdh.PublicKey
		if curve != nil {
			classical, err = curve.NewPublicKey(wire.Key[mlkem.EncapsulationKeySize768:])
			if err != nil {
				return nil, fmt.Errorf("invalid %s public key: %w", wire.Type, err)
			}
		}
		return newKEMPublicKey(pq, classical)
	default:
		return nil, errors.New("unsupported PQ public key type")
	}
}

func (f *pqIndex) record(slot byte, typ string) (*pqRecord, error) {
	if f == nil {
		return nil, errors.New("missing PQ enrollment")
	}
	for i := range f.Keys {
		if f.Keys[i].Slot != slot {
			continue
		}
		pub, err := f.Keys[i].publicKey()
		if err != nil {
			return nil, err
		}
		if pub.Type() == typ {
			return &f.Keys[i], nil
		}
	}
	return nil, fmt.Errorf("PQ enrollment has no %s record for slot %02x", typ, slot)
}

func validatePQIndex(f *pqIndex) error {
	if f == nil || f.Serial == 0 || len(f.Keys) == 0 || len(f.Keys) > maxPQRecords {
		return errors.New("invalid PQ enrollment metadata or record count")
	}
	var slots [256]bool
	ids := make(map[[sha256.Size]byte]bool, len(f.Keys))
	for i := range f.Keys {
		r := &f.Keys[i]
		pub, err := r.publicKey()
		if err != nil {
			return fmt.Errorf("invalid PQ record %d: %w", i, err)
		}
		if _, signing := pub.(*compositePublicKey); signing && !r.Certificate {
			return errors.New("ML-DSA enrollment requires a C2SP slot certificate")
		}
		id := sha256.Sum256(r.Pub)
		if slots[r.Slot] || ids[id] {
			return errors.New("duplicate PQ slot or public identity")
		}
		slots[r.Slot] = true
		ids[id] = true
	}
	return nil
}

func (r *pqRecord) validateLegacyKEM() error {
	pub, err := r.publicKey()
	if err != nil {
		return err
	}
	if _, ok := pub.(*kemPublicKey); !ok {
		return errors.New("ML-DSA enrollment requires a C2SP slot certificate")
	}
	return nil
}

func pqGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// checkPQSeed derives the public PQ half instead of trusting a successful tag.
func checkPQSeed(r *pqRecord, seed []byte) error {
	pub, err := r.publicKey()
	if err != nil {
		return err
	}
	switch pub := pub.(type) {
	case *compositePublicKey:
		key, err := mldsa.NewPrivateKey(pub.pq.Parameters(), seed)
		if err != nil || subtle.ConstantTimeCompare(key.PublicKey().Bytes(), pub.pq.Bytes()) != 1 {
			return errors.New("PQ seed does not match signing public key")
		}
	case *kemPublicKey:
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil || subtle.ConstantTimeCompare(key.EncapsulationKey().Bytes(), pub.pq.Bytes()) != 1 {
			return errors.New("PQ seed does not match KEM public key")
		}
	default:
		return errors.New("unsupported PQ public key")
	}
	return nil
}
