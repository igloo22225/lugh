package agent

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
)

const (
	pqNonceSize = 12
	pqTagSize   = 16
	pqKeySize   = 32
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
	Slot byte
	Pub  []byte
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
	if _, ok := lookupSlotID(uint32(r.Slot)); !ok {
		return nil, errors.New("PQ record requires a physical slot")
	}
	return pqwire.ParsePublicKey(r.Pub)
}

func (index *pqIndex) record(slot byte, typ string) (*pqRecord, error) {
	if index == nil {
		return nil, errors.New("missing PQ enrollment")
	}
	for i := range index.Keys {
		if index.Keys[i].Slot != slot {
			continue
		}
		pub, err := index.Keys[i].publicKey()
		if err != nil {
			return nil, err
		}
		if pub.Type() == typ {
			return &index.Keys[i], nil
		}
	}
	return nil, fmt.Errorf("PQ enrollment has no %s record for slot %02x", typ, slot)
}

func validatePQIndex(index *pqIndex) error {
	if index == nil || index.Serial == 0 || len(index.Keys) == 0 || len(index.Keys) > maxPQRecords {
		return errors.New("invalid PQ enrollment metadata or record count")
	}
	var slots [256]bool
	ids := make(map[[sha256.Size]byte]bool, len(index.Keys))
	for i := range index.Keys {
		record := &index.Keys[i]
		if _, err := record.publicKey(); err != nil {
			return fmt.Errorf("invalid PQ record %d: %w", i, err)
		}
		id := sha256.Sum256(record.Pub)
		if slots[record.Slot] || ids[id] {
			return errors.New("duplicate PQ slot or public identity")
		}
		slots[record.Slot] = true
		ids[id] = true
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
func checkPQSeed(record *pqRecord, seed []byte) error {
	pub, err := record.publicKey()
	if err != nil {
		return err
	}
	return checkPQSeedForPublicKey(pub, seed)
}

func checkPQSeedForPublicKey(pub ssh.PublicKey, seed []byte) error {
	switch pub := pub.(type) {
	case *pqwire.CompositePublicKey:
		key, err := mldsa.NewPrivateKey(pub.PQ().Parameters(), seed)
		if err != nil || subtle.ConstantTimeCompare(key.PublicKey().Bytes(), pub.PQ().Bytes()) != 1 {
			return errors.New("PQ seed does not match signing public key")
		}
	case *pqwire.KEMPublicKey:
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil || subtle.ConstantTimeCompare(key.EncapsulationKey().Bytes(), pub.PQ().Bytes()) != 1 {
			return errors.New("PQ seed does not match KEM public key")
		}
	default:
		return errors.New("unsupported PQ public key")
	}
	return nil
}
