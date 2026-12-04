package main

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/go-piv/piv-go/v2/piv"
)

// These optional interfaces are provided by the PIV object overlay. In
// particular, reads do not select an applet or change the PIN state.
type pqObjectReader interface {
	ReadObject(uint32) ([]byte, error)
}

type pqObjectCard interface {
	pqObjectReader
	WriteObject([]byte, uint32, []byte) error
}

const (
	cardPQIrisObject  = uint32(0x5fc121)
	cardPQDataBase    = uint32(0x5fa100)
	cardPQDataMagic   = "c2sp.org/piv-data"
	cardPQNamespace   = "filippo.io/yubikey-agent/"
	cardPQSeedPrefix  = cardPQNamespace + "pq-seed/v1/"
	cardPQHybrid      = "c2sp.org/piv-hybrid"
	cardPQHybridOwner = cardPQNamespace + "piv-hybrid/v1"
	cardPQTombstone   = cardPQNamespace + "pq-deleted/v1"
)

var errForeignCardPQObject = errors.New("foreign PIV data object")

func cardPQPINRequired(err error) bool {
	var status interface{ Status() uint16 }
	return errors.As(err, &status) && status.Status() == 0x6982
}

// cardPQTLVs parses definite-length BER while retaining the original encoding
// of every field, so unknown Iris fields survive an update unchanged.
type cardPQTLV struct {
	tag   string
	raw   []byte
	value []byte
}

func cardPQTLVs(data []byte) ([]cardPQTLV, error) {
	var fields []cardPQTLV
	seen := make(map[string]bool)
	for len(data) != 0 {
		start := data
		if data[0] == 0 {
			return nil, errors.New("invalid BER tag in Iris object")
		}
		i := 1
		if data[0]&0x1f == 0x1f {
			if i >= len(data) || data[i]&0x7f == 0 {
				return nil, errors.New("invalid BER tag in Iris object")
			}
			for {
				if i >= len(data) {
					return nil, errors.New("truncated BER tag in Iris object")
				}
				b := data[i]
				i++
				if b&0x80 == 0 {
					break
				}
			}
			if i == 2 && data[1] < 31 {
				return nil, errors.New("noncanonical BER tag in Iris object")
			}
		}
		tag := string(data[:i])
		if seen[tag] {
			return nil, errors.New("duplicate BER tag in Iris object")
		}
		seen[tag] = true
		if i >= len(data) {
			return nil, errors.New("missing BER length in Iris object")
		}
		length := int(data[i])
		i++
		if length&0x80 != 0 {
			n := length & 0x7f
			if n == 0 || n > 2 || n > len(data)-i || data[i] == 0 {
				return nil, errors.New("invalid BER length in Iris object")
			}
			length = 0
			for j := range n {
				length = length<<8 | int(data[i+j])
			}
			i += n
			if length < 128 {
				return nil, errors.New("noncanonical BER length in Iris object")
			}
		}
		if length > len(data)-i {
			return nil, errors.New("truncated BER value in Iris object")
		}
		end := i + length
		fields = append(fields, cardPQTLV{tag: tag, raw: start[:end], value: start[i:end]})
		data = data[end:]
	}
	return fields, nil
}

func cardPQAppendTLV(dst []byte, tag byte, value []byte) ([]byte, error) {
	n := len(value)
	if n > 0xffff {
		return nil, errors.New("Iris field is too large")
	}
	dst = append(dst, tag)
	switch {
	case n < 128:
		dst = append(dst, byte(n))
	case n < 256:
		dst = append(dst, 0x81, byte(n))
	default:
		dst = append(dst, 0x82, byte(n>>8), byte(n))
	}
	return append(dst, value...), nil
}

// An existing Iris object without E1 is foreign and must not be rewritten.
// An E1 without C1 is a valid container in which a key may be created.
func cardPQParseIris(data []byte) (outer []cardPQTLV, inner []cardPQTLV, key []byte, err error) {
	outer, err = cardPQTLVs(data)
	if err != nil {
		return nil, nil, nil, err
	}
	var found bool
	for _, field := range outer {
		if field.tag != "\xe1" {
			continue
		}
		found = true
		inner, err = cardPQTLVs(field.value)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, sub := range inner {
			if sub.tag == "\xc1" {
				if len(sub.value) != pqKeySize {
					return nil, nil, nil, errors.New("invalid Iris sealing key length")
				}
				key = sub.value
			}
		}
	}
	if !found {
		return nil, nil, nil, errors.New("foreign Iris object has no E1 container")
	}
	return outer, inner, key, nil
}

func readCardPQKey(card pqObjectReader) ([]byte, error) {
	data, err := card.ReadObject(cardPQIrisObject)
	if err != nil {
		clear(data)
		return nil, fmt.Errorf("reading PIN-protected Iris sealing key: %w", err)
	}
	defer clear(data)
	_, _, key, err := cardPQParseIris(data)
	if err != nil {
		return nil, fmt.Errorf("parsing Iris sealing key: %w", err)
	}
	if key == nil {
		return nil, errors.New("Iris object has no sealing key")
	}
	return bytes.Clone(key), nil
}

func ensureCardPQKey(card pqObjectCard, managementKey []byte) ([]byte, error) {
	data, err := card.ReadObject(cardPQIrisObject)
	missing := errors.Is(err, piv.ErrNotFound)
	if err != nil && !missing {
		clear(data)
		return nil, fmt.Errorf("reading PIN-protected Iris sealing key: %w", err)
	}
	defer clear(data)
	var outer, inner []cardPQTLV
	if !missing {
		var key []byte
		outer, inner, key, err = cardPQParseIris(data)
		if err != nil {
			return nil, fmt.Errorf("parsing Iris sealing key: %w", err)
		}
		if key != nil {
			return bytes.Clone(key), nil
		}
	}
	key := make([]byte, pqKeySize)
	if _, err := rand.Read(key); err != nil {
		clear(key)
		return nil, fmt.Errorf("generating Iris sealing key: %w", err)
	}
	defer clear(key)
	var value []byte
	for _, field := range inner {
		value = append(value, field.raw...)
	}
	value, err = cardPQAppendTLV(value, 0xc1, key)
	if err != nil {
		return nil, err
	}
	defer clear(value)
	var encoded []byte
	if missing {
		encoded, err = cardPQAppendTLV(encoded, 0xe1, value)
	} else {
		for _, field := range outer {
			if field.tag == "\xe1" {
				encoded, err = cardPQAppendTLV(encoded, 0xe1, value)
				if err != nil {
					break
				}
			} else {
				encoded = append(encoded, field.raw...)
			}
		}
	}
	if err != nil {
		clear(encoded)
		return nil, err
	}
	defer clear(encoded)
	if err := card.WriteObject(managementKey, cardPQIrisObject, encoded); err != nil {
		return nil, fmt.Errorf("writing Iris sealing key: %w", err)
	}
	check, err := card.ReadObject(cardPQIrisObject)
	if err != nil {
		clear(check)
		return nil, fmt.Errorf("reading back Iris sealing key: %w", err)
	}
	defer clear(check)
	if !bytes.Equal(check, encoded) {
		return nil, errors.New("Iris sealing key read-back mismatch")
	}
	return bytes.Clone(key), nil
}

// The entry name is part of piv-data's authenticated data. Including serial
// and the full public identity hash binds them without changing the piv-data
// sealing algorithm or its associated-data encoding.
func cardPQName(serial uint32, r *pqRecord) (string, error) {
	if serial == 0 {
		return "", errors.New("invalid token serial for PQ record")
	}
	if err := r.validateLegacyKEM(); err != nil {
		return "", err
	}
	id := sha256.Sum256(r.Pub)
	return fmt.Sprintf("%s%08x/%x", cardPQSeedPrefix, serial, id), nil
}

func cardPQBinding(r *pqRecord) ([]byte, error) {
	classical, err := setupRecordClassical(r)
	if err != nil {
		return nil, err
	}
	if r.Slot == 0 {
		// publicKey already enforces pure ML-KEM for slot zero. The helper
		// returns a typed nil *ecdh.PublicKey for that case.
		return nil, nil
	}
	if _, ok := lookupSlot(fmt.Sprintf("%x", r.Slot)); !ok || classical == nil {
		return nil, errors.New("invalid associated PQ slot")
	}
	der, err := x509.MarshalPKIXPublicKey(classical)
	if err != nil {
		return nil, fmt.Errorf("encoding classical public key: %w", err)
	}
	hash := sha256.Sum256(der)
	return hash[:], nil
}

type cardPQEntry struct {
	name  string
	typ   byte
	value []byte
	raw   []byte
}

type cardPQObject struct {
	binding []byte
	entries []cardPQEntry
	owned   int // index of the legacy seed or tombstone, or -1
	hybrid  int // index of the standard piv-hybrid entry, or -1
	owner   int // index of our hybrid ownership marker, or -1
}

func (obj *cardPQObject) ownsHybrid() bool {
	return obj != nil && obj.hybrid >= 0 && obj.owner >= 0
}

func parseCardPQObject(slot byte, data []byte) (*cardPQObject, error) {
	if !bytes.HasPrefix(data, []byte(cardPQDataMagic)) {
		return nil, errForeignCardPQObject
	}
	data = data[len(cardPQDataMagic):]
	obj := &cardPQObject{owned: -1, hybrid: -1, owner: -1}
	if slot != 0 {
		if _, ok := lookupSlot(fmt.Sprintf("%x", slot)); !ok {
			return nil, errors.New("invalid associated PQ slot")
		}
		if len(data) < sha256.Size {
			return nil, errors.New("truncated PIV data binding")
		}
		obj.binding, data = data[:sha256.Size], data[sha256.Size:]
	}
	seen := make(map[string]bool)
	for len(data) != 0 {
		start := data
		n := int(data[0])
		if n == 0 || len(data) < 1+n+3 {
			return nil, errors.New("malformed PIV data entry")
		}
		nameBytes := data[1 : 1+n]
		for _, b := range nameBytes {
			if b < 0x21 || b > 0x7e {
				return nil, errors.New("invalid PIV data entry name")
			}
		}
		name := string(nameBytes)
		if seen[name] {
			return nil, errors.New("duplicate PIV data entry")
		}
		seen[name] = true
		typ := data[1+n]
		size := int(binary.BigEndian.Uint16(data[2+n : 4+n]))
		if size > len(data)-(4+n) {
			return nil, errors.New("truncated PIV data entry")
		}
		end := 4 + n + size
		entry := cardPQEntry{name: name, typ: typ, value: data[4+n : end], raw: start[:end]}
		if name == cardPQHybrid {
			obj.hybrid = len(obj.entries)
		} else if name == cardPQHybridOwner {
			if slot == 0 || typ != 0 || len(entry.value) != 0 {
				return nil, errors.New("invalid hybrid ownership marker")
			}
			obj.owner = len(obj.entries)
		} else if strings.HasPrefix(name, cardPQNamespace) {
			if obj.owned != -1 {
				return nil, errors.New("duplicate owned PQ data entries")
			}
			switch {
			case name == cardPQTombstone:
				if typ != 0 || len(entry.value) != 0 {
					return nil, errors.New("invalid PQ tombstone")
				}
			case strings.HasPrefix(name, cardPQSeedPrefix):
				suffix := strings.TrimPrefix(name, cardPQSeedPrefix)
				if len(suffix) != 8+1+2*sha256.Size || suffix[8] != '/' {
					return nil, errors.New("invalid PQ entry identity")
				}
				var serial [4]byte
				var identity [sha256.Size]byte
				_, e1 := hex.Decode(serial[:], []byte(suffix[:8]))
				_, e2 := hex.Decode(identity[:], []byte(suffix[9:]))
				if e1 != nil || e2 != nil || binary.BigEndian.Uint32(serial[:]) == 0 ||
					strings.ToLower(suffix) != suffix {
					return nil, errors.New("invalid PQ entry identity")
				}
				if typ != 1 || size != pqNonceSize+pqTagSize+mlkem.SeedSize {
					return nil, errors.New("invalid or unsealed PQ data entry")
				}
			default:
				return nil, errors.New("unknown yubikey-agent PIV data namespace")
			}
			obj.owned = len(obj.entries)
		}
		obj.entries = append(obj.entries, entry)
		data = data[end:]
	}
	if len(obj.entries) == 0 {
		return nil, errors.New("PIV data object has no entries")
	}
	return obj, nil
}

func readCardPQObject(card pqObjectReader, slot byte) (*cardPQObject, error) {
	data, err := card.ReadObject(cardPQDataBase | uint32(slot))
	if err != nil {
		clear(data)
		return nil, fmt.Errorf("reading PQ data for slot %02x: %w", slot, err)
	}
	obj, err := parseCardPQObject(slot, data)
	if err != nil {
		clear(data)
		return nil, fmt.Errorf("parsing PQ data for slot %02x: %w", slot, err)
	}
	return obj, nil
}

func cardPQCheckPrevious(obj *cardPQObject, slot byte, previous *pqRecord) error {
	return cardPQCheckLegacyPrevious(obj, slot, previous, nil, false)
}

// bindingKnown is set only after the new classical key is known. A foreign
// entry can be retained only if its existing binding will remain unchanged.
func cardPQCheckLegacyPrevious(obj *cardPQObject, slot byte, previous *pqRecord, binding []byte, bindingKnown bool) error {
	if previous != nil && previous.Certificate {
		return errors.New("refusing to replace a standard hybrid record with a legacy record")
	}
	if previous != nil && previous.Slot != slot {
		return errors.New("previous PQ record has the wrong slot")
	}
	if obj == nil {
		if previous != nil {
			return errors.New("previously pinned on-card PQ record is missing")
		}
		return nil
	}
	if obj.owned < 0 || obj.entries[obj.owned].name == cardPQTombstone {
		if previous != nil {
			return errors.New("previously pinned on-card PQ record is missing")
		}
	} else {
		if previous == nil {
			return errors.New("untracked on-card PQ seed; refusing to overwrite")
		}
		if err := previous.validateLegacyKEM(); err != nil {
			return err
		}
		id := sha256.Sum256(previous.Pub)
		if !strings.HasSuffix(obj.entries[obj.owned].name, fmt.Sprintf("/%x", id)) {
			return errors.New("on-card PQ record does not match the previous pin")
		}
		binding, err := cardPQBinding(previous)
		if err != nil {
			return err
		}
		if !bytes.Equal(binding, obj.binding) {
			return errors.New("on-card PQ record has the wrong classical binding")
		}
	}
	if slot != 0 && (obj.owned < 0 || len(obj.entries) != 1) &&
		(!bindingKnown || !bytes.Equal(binding, obj.binding)) {
		return errors.New("associated PIV data object contains other applications' entries; refusing replacement")
	}
	return nil
}

func cardPQCheckHybridPrevious(obj *cardPQObject, slot byte, previous *pqRecord, binding []byte, bindingKnown bool) error {
	if slot == 0 {
		return errors.New("hybrid record requires a physical slot")
	}
	if _, ok := lookupSlot(fmt.Sprintf("%x", slot)); !ok {
		return errors.New("invalid hybrid slot")
	}
	if previous != nil && !previous.Certificate {
		if obj != nil && (obj.hybrid >= 0 || obj.owner >= 0) {
			return errors.New("unapproved standard hybrid entry; refusing replacement")
		}
		return cardPQCheckLegacyPrevious(obj, slot, previous, binding, bindingKnown)
	}
	if previous != nil {
		if previous.Slot != slot {
			return errors.New("previous PQ record has the wrong slot")
		}
		if _, err := hybridKeyOID(previous); err != nil {
			return fmt.Errorf("invalid previous hybrid record: %w", err)
		}
	}
	if obj == nil {
		if previous != nil {
			return errors.New("previously pinned on-card hybrid record is missing")
		}
		return nil
	}
	if obj.owner >= 0 && obj.hybrid < 0 {
		return errors.New("hybrid ownership marker has no hybrid entry")
	}
	if obj.owned >= 0 && obj.entries[obj.owned].name != cardPQTombstone {
		return errors.New("untracked legacy PQ entry; refusing replacement")
	}
	if obj.hybrid >= 0 {
		if previous == nil || !obj.ownsHybrid() {
			return errors.New("unapproved standard hybrid entry; refusing replacement")
		}
		oldBinding, err := cardPQBinding(previous)
		if err != nil {
			return err
		}
		if !bytes.Equal(oldBinding, obj.binding) {
			return errors.New("on-card hybrid record has the wrong classical binding")
		}
		entry := obj.entries[obj.hybrid]
		if entry.typ != 1 || len(entry.value) < pqNonceSize+pqTagSize {
			return errors.New("invalid or unsealed hybrid entry")
		}
	} else if previous != nil {
		return errors.New("previously pinned on-card hybrid record is missing")
	}
	for i := range obj.entries {
		if i == obj.hybrid || i == obj.owner || i == obj.owned {
			continue
		}
		if !bindingKnown || !bytes.Equal(binding, obj.binding) {
			return errors.New("associated PIV data object contains other applications' entries; refusing replacement")
		}
	}
	return nil
}

// Called before generating a new traditional key, when its binding is unknown.
func preflightHybridPQRecord(card pqObjectReader, slot byte, previous *pqRecord) error {
	obj, err := readCardPQObject(card, slot)
	if errors.Is(err, piv.ErrNotFound) {
		obj = nil
	} else if err != nil {
		return err
	}
	return cardPQCheckHybridPrevious(obj, slot, previous, nil, false)
}

func preflightCardPQRecord(card pqObjectReader, slot byte, previous *pqRecord) error {
	if slot != 0 {
		if _, ok := lookupSlot(fmt.Sprintf("%x", slot)); !ok {
			return errors.New("invalid associated PQ slot")
		}
	}
	obj, err := readCardPQObject(card, slot)
	if errors.Is(err, piv.ErrNotFound) {
		return cardPQCheckPrevious(nil, slot, previous)
	}
	if err != nil {
		return err
	}
	return cardPQCheckPrevious(obj, slot, previous)
}

func cardPQAAD(slot byte, binding []byte, name string) []byte {
	tag := cardPQDataBase | uint32(slot)
	aad := make([]byte, 0, 3+len(binding)+len(name))
	aad = append(aad, byte(tag>>16), byte(tag>>8), byte(tag))
	aad = append(aad, binding...)
	return append(aad, name...)
}

func cardPQOpenEntry(obj *cardPQObject, key []byte, serial uint32, r *pqRecord) ([]byte, error) {
	if r == nil || obj == nil {
		return nil, errors.New("missing on-card PQ record")
	}
	if r.Certificate {
		oid, err := hybridKeyOID(r)
		if err != nil {
			return nil, err
		}
		binding, err := cardPQBinding(r)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(obj.binding, binding) {
			return nil, errors.New("on-card hybrid record has the wrong classical binding")
		}
		seed, storedOID, err := openHybridSeed(obj, key, r.Slot)
		if err != nil {
			return nil, err
		}
		if !oid.Equal(storedOID) {
			clear(seed)
			return nil, errors.New("hybrid private key algorithm does not match the certificate")
		}
		if err := checkPQSeed(r, seed); err != nil {
			clear(seed)
			return nil, err
		}
		return seed, nil
	}
	if len(key) != pqKeySize {
		return nil, errors.New("invalid Iris sealing key length")
	}
	name, err := cardPQName(serial, r)
	if err != nil {
		return nil, err
	}
	binding, err := cardPQBinding(r)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(obj.binding, binding) {
		return nil, errors.New("on-card PQ record has the wrong classical binding")
	}
	if obj.owned < 0 || obj.entries[obj.owned].name != name {
		return nil, errors.New("on-card PQ record does not match the pinned identity")
	}
	entry := obj.entries[obj.owned]
	aead, err := pqGCM(key)
	if err != nil {
		return nil, err
	}
	seed, err := aead.Open(nil, entry.value[:pqNonceSize], entry.value[pqNonceSize:], cardPQAAD(r.Slot, binding, name))
	if err != nil {
		return nil, errors.New("on-card PQ record authentication failed")
	}
	if err := checkPQSeed(r, seed); err != nil {
		clear(seed)
		return nil, err
	}
	return seed, nil
}

func openCardPQRecord(card pqObjectReader, key []byte, serial uint32, r *pqRecord) ([]byte, error) {
	if r == nil {
		return nil, errors.New("missing PQ record")
	}
	obj, err := readCardPQObject(card, r.Slot)
	if err != nil {
		return nil, err
	}
	return cardPQOpenEntry(obj, key, serial, r)
}

func cardPQEncodeEntry(name string, typ byte, value []byte) ([]byte, error) {
	if len(name) == 0 || len(name) > 255 || len(value) > 65535 {
		return nil, errors.New("invalid PIV data entry size")
	}
	out := make([]byte, 0, 4+len(name)+len(value))
	out = append(out, byte(len(name)))
	out = append(out, name...)
	out = append(out, typ)
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...), nil
}

func cardPQWriteVerified(card pqObjectCard, managementKey []byte, slot byte, data []byte) error {
	tag := cardPQDataBase | uint32(slot)
	if err := card.WriteObject(managementKey, tag, data); err != nil {
		return fmt.Errorf("writing PQ data for slot %02x: %w", slot, err)
	}
	check, err := card.ReadObject(tag)
	if err != nil {
		return fmt.Errorf("reading back PQ data for slot %02x: %w", slot, err)
	}
	if !bytes.Equal(data, check) {
		return errors.New("on-card PQ data read-back mismatch")
	}
	return nil
}

func cardPQCheckKey(card pqObjectReader, key []byte) error {
	if len(key) != pqKeySize {
		return errors.New("invalid Iris sealing key length")
	}
	actual, err := readCardPQKey(card)
	if err != nil {
		return err
	}
	defer clear(actual)
	if subtle.ConstantTimeCompare(actual, key) != 1 {
		return errors.New("sealing key does not match Iris object")
	}
	return nil
}

func writeCardPQRecord(card pqObjectCard, managementKey, key []byte, serial uint32, r *pqRecord, seed []byte, previous *pqRecord) error {
	if r == nil {
		return errors.New("missing PQ record")
	}
	name := cardPQHybrid
	var err error
	if r.Certificate {
		if _, err := hybridKeyOID(r); err != nil {
			return err
		}
	} else {
		name, err = cardPQName(serial, r)
		if err != nil {
			return err
		}
	}
	binding, err := cardPQBinding(r)
	if err != nil {
		return err
	}
	if err := checkPQSeed(r, seed); err != nil {
		return err
	}
	if err := cardPQCheckKey(card, key); err != nil {
		return err
	}
	obj, err := readCardPQObject(card, r.Slot)
	if errors.Is(err, piv.ErrNotFound) {
		obj = nil
	} else if err != nil {
		return err
	}
	if r.Certificate {
		err = cardPQCheckHybridPrevious(obj, r.Slot, previous, binding, true)
	} else {
		err = cardPQCheckLegacyPrevious(obj, r.Slot, previous, binding, true)
	}
	if err != nil {
		return err
	}
	if previous != nil {
		oldSeed, err := cardPQOpenEntry(obj, key, serial, previous)
		if err != nil {
			return fmt.Errorf("authenticating previous on-card PQ record: %w", err)
		}
		clear(oldSeed)
	}
	aead, err := pqGCM(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, pqNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generating PQ record nonce: %w", err)
	}
	plaintext := seed
	if r.Certificate {
		plaintext, err = encodeHybridSeed(r, seed)
		if err != nil {
			return err
		}
		defer clear(plaintext)
	}
	value := aead.Seal(nonce, nonce, plaintext, cardPQAAD(r.Slot, binding, name))
	entry, err := cardPQEncodeEntry(name, 1, value)
	if err != nil {
		return err
	}
	data := append([]byte(cardPQDataMagic), binding...)
	if obj != nil {
		for i, old := range obj.entries {
			if i != obj.owned && (!r.Certificate || (i != obj.hybrid && i != obj.owner)) {
				data = append(data, old.raw...)
			}
		}
	}
	if r.Certificate {
		marker, err := cardPQEncodeEntry(cardPQHybridOwner, 0, nil)
		if err != nil {
			return err
		}
		data = append(data, marker...)
	}
	data = append(data, entry...)
	return cardPQWriteVerified(card, managementKey, r.Slot, data)
}

func discardCardPQRecord(card pqObjectCard, managementKey, key []byte, serial uint32, previous *pqRecord) error {
	if previous == nil {
		return errors.New("missing previously pinned PQ record")
	}
	if previous.Certificate {
		if _, err := hybridKeyOID(previous); err != nil {
			return err
		}
	} else if _, err := cardPQName(serial, previous); err != nil {
		return err
	}
	obj, err := readCardPQObject(card, previous.Slot)
	if errors.Is(err, piv.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if previous.Certificate {
		if obj.hybrid < 0 {
			if obj.owner >= 0 {
				return errors.New("hybrid ownership marker has no hybrid entry")
			}
			return nil
		}
		if !obj.ownsHybrid() {
			return errors.New("refusing to discard an unowned hybrid entry")
		}
	} else if obj.owned < 0 || obj.entries[obj.owned].name == cardPQTombstone {
		return nil
	}
	if err := cardPQCheckKey(card, key); err != nil {
		return err
	}
	oldSeed, err := cardPQOpenEntry(obj, key, serial, previous)
	if err != nil {
		return fmt.Errorf("authenticating PQ record to discard: %w", err)
	}
	clear(oldSeed)
	data := append([]byte(cardPQDataMagic), obj.binding...)
	kept := 0
	for i, entry := range obj.entries {
		remove := i == obj.owned
		if previous.Certificate {
			remove = i == obj.hybrid || i == obj.owner
		}
		if !remove {
			data = append(data, entry.raw...)
			kept++
		}
	}
	if kept == 0 {
		tombstone, err := cardPQEncodeEntry(cardPQTombstone, 0, nil)
		if err != nil {
			return err
		}
		data = append(data, tombstone...)
	}
	return cardPQWriteVerified(card, managementKey, previous.Slot, data)
}
