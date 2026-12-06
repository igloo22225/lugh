package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/cryptobyte"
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
	cardPQHybrid      = "c2sp.org/piv-hybrid"
	cardPQHybridOwner = cardPQNamespace + "piv-hybrid/v1"
)

func cardPQDataTag(slot byte) uint32 {
	return cardPQDataBase + uint32(slot)
}

const (
	cardPQEntryPlain  byte = 0
	cardPQEntrySealed byte = 1
)

var errForeignCardPQObject = errors.New("foreign PIV data object")

func cardPQPINRequired(err error) bool {
	var status interface{ Status() uint16 }
	return errors.As(err, &status) && status.Status() == 0x6982
}

// cardPQTLVs parses definite-length BER. FullBytes retains the original
// encoding of every field, so unknown Iris fields survive an update unchanged.
func cardPQTLVs(data []byte) ([]asn1.RawValue, error) {
	type tag struct {
		class, number int
		compound      bool
	}
	seen := make(map[tag]bool)
	var fields []asn1.RawValue
	for len(data) != 0 {
		var field asn1.RawValue
		rest, err := asn1.Unmarshal(data, &field)
		if err != nil {
			return nil, fmt.Errorf("invalid BER in Iris object: %w", err)
		}
		// asn1 accepts a 0x00 tag byte, which is never a valid Iris field.
		if field.Class == asn1.ClassUniversal && field.Tag == 0 && !field.IsCompound {
			return nil, errors.New("invalid BER tag in Iris object")
		}
		t := tag{field.Class, field.Tag, field.IsCompound}
		if seen[t] {
			return nil, errors.New("duplicate BER tag in Iris object")
		}
		seen[t] = true
		fields = append(fields, field)
		data = rest
	}
	return fields, nil
}

// Iris uses private-class tag 1 both for the constructed E1 container and,
// inside it, for the primitive C1 sealing key.
func cardPQIsE1(field asn1.RawValue) bool {
	return field.Class == asn1.ClassPrivate && field.Tag == 1 && field.IsCompound
}

func cardPQIsC1(field asn1.RawValue) bool {
	return field.Class == asn1.ClassPrivate && field.Tag == 1 && !field.IsCompound
}

// An existing Iris object without E1 is foreign and must not be rewritten.
// An E1 without C1 is a valid container in which a key may be created.
func cardPQParseIris(data []byte) (outer []asn1.RawValue, inner []asn1.RawValue, key []byte, err error) {
	outer, err = cardPQTLVs(data)
	if err != nil {
		return nil, nil, nil, err
	}
	var found bool
	for _, field := range outer {
		if !cardPQIsE1(field) {
			continue
		}
		found = true
		inner, err = cardPQTLVs(field.Bytes)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, sub := range inner {
			if cardPQIsC1(sub) {
				if len(sub.Bytes) != pqKeySize {
					return nil, nil, nil, errors.New("invalid Iris sealing key length")
				}
				key = sub.Bytes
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
	var outer, inner []asn1.RawValue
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
	c1, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassPrivate, Tag: 1, Bytes: key})
	if err != nil {
		return nil, err
	}
	defer clear(c1)
	var value []byte
	for _, field := range inner {
		value = append(value, field.FullBytes...)
	}
	value = append(value, c1...)
	defer clear(value)
	e1, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassPrivate, Tag: 1, IsCompound: true, Bytes: value})
	if err != nil {
		return nil, err
	}
	defer clear(e1)
	var encoded []byte
	if missing {
		encoded = e1
	} else {
		for _, field := range outer {
			if cardPQIsE1(field) {
				encoded = append(encoded, e1...)
			} else {
				encoded = append(encoded, field.FullBytes...)
			}
		}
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

func cardKeyBinding(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("encoding classical public key: %w", err)
	}
	hash := sha256.Sum256(der)
	return hash[:], nil
}

func currentSlotBinding(yk runtimeToken, slot piv.Slot) ([]byte, bool, error) {
	if supportsKeyInfo(yk) {
		info, err := yk.KeyInfo(slot)
		if err == nil && info.PublicKey != nil {
			binding, err := cardKeyBinding(info.PublicKey)
			return binding, err == nil, err
		}
		if errors.Is(err, piv.ErrNotFound) {
			return nil, false, nil
		}
		if !metadataCommandUnsupported(err) {
			return nil, false, err
		}
	}
	cert, err := yk.Certificate(slot)
	if errors.Is(err, piv.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	pub, err := x509.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, false, fmt.Errorf("parsing classical public key: %w", err)
	}
	binding, err := cardKeyBinding(pub)
	return binding, err == nil, err
}

func cardPQBinding(record *pqRecord) ([]byte, error) {
	classical, err := setupRecordClassical(record)
	if err != nil {
		return nil, err
	}
	if _, ok := lookupSlot(fmt.Sprintf("%x", record.Slot)); !ok || classical == nil {
		return nil, errors.New("invalid associated PQ slot")
	}
	return cardKeyBinding(classical)
}

type cardPQEntry struct {
	name      string
	entryType byte
	value     []byte
	raw       []byte
}

type cardPQObject struct {
	binding []byte
	entries []cardPQEntry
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
	s := cryptobyte.String(data[len(cardPQDataMagic):])
	obj := &cardPQObject{hybrid: -1, owner: -1}
	if _, ok := lookupSlot(fmt.Sprintf("%x", slot)); !ok {
		return nil, errors.New("invalid associated PQ slot")
	}
	if !s.ReadBytes(&obj.binding, sha256.Size) {
		return nil, errors.New("truncated PIV data binding")
	}
	seen := make(map[string]bool)
	for !s.Empty() {
		start := s
		var nameBytes, value cryptobyte.String
		var entryType uint8
		if !s.ReadUint8LengthPrefixed(&nameBytes) || nameBytes.Empty() ||
			!s.ReadUint8(&entryType) || !s.ReadUint16LengthPrefixed(&value) {
			return nil, errors.New("malformed PIV data entry")
		}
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
		// raw is the whole entry: everything consumed since start.
		entry := cardPQEntry{name: name, entryType: entryType, value: value, raw: start[:len(start)-len(s)]}
		if name == cardPQHybrid {
			obj.hybrid = len(obj.entries)
		} else if name == cardPQHybridOwner {
			if entryType != cardPQEntryPlain || len(entry.value) != 0 {
				return nil, errors.New("invalid hybrid ownership marker")
			}
			obj.owner = len(obj.entries)
		}
		obj.entries = append(obj.entries, entry)
	}
	return obj, nil
}

func readCardPQObject(card pqObjectReader, slot byte) (*cardPQObject, error) {
	return readCardPQObjectBound(card, slot, nil, false)
}

// A stale binding invalidates the entire associated object, including entries
// that would otherwise fail parsing.
func readCardPQObjectBound(card pqObjectReader, slot byte, currentBinding []byte, ignoreStale bool) (*cardPQObject, error) {
	if _, ok := lookupSlot(fmt.Sprintf("%x", slot)); !ok {
		return nil, errors.New("invalid associated PQ slot")
	}
	data, err := card.ReadObject(cardPQDataTag(slot))
	if err != nil {
		clear(data)
		return nil, fmt.Errorf("reading PQ data for slot %02x: %w", slot, err)
	}
	if ignoreStale && bytes.HasPrefix(data, []byte(cardPQDataMagic)) &&
		len(data) >= len(cardPQDataMagic)+sha256.Size &&
		!bytes.Equal(data[len(cardPQDataMagic):len(cardPQDataMagic)+sha256.Size], currentBinding) {
		clear(data)
		return nil, nil
	}
	obj, err := parseCardPQObject(slot, data)
	if err != nil {
		clear(data)
		return nil, fmt.Errorf("parsing PQ data for slot %02x: %w", slot, err)
	}
	return obj, nil
}

func clearCardPQObject(obj *cardPQObject) {
	if obj == nil {
		return
	}
	for _, entry := range obj.entries {
		clear(entry.raw)
	}
}

// A foreign entry can be retained only if its existing binding will remain
// unchanged; before generating a key the new binding is not yet known.
func cardPQCheckHybridPrevious(obj *cardPQObject, slot byte, previous *pqRecord, binding []byte, bindingKnown bool, currentBinding []byte) error {
	if slot == 0 {
		return errors.New("hybrid record requires a physical slot")
	}
	if _, ok := lookupSlot(fmt.Sprintf("%x", slot)); !ok {
		return errors.New("invalid hybrid slot")
	}
	if previous == nil && obj != nil && !bytes.Equal(obj.binding, currentBinding) {
		obj = nil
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
		if entry.entryType != cardPQEntryPlain && (entry.entryType != cardPQEntrySealed || len(entry.value) < pqNonceSize+pqTagSize) {
			return errors.New("invalid hybrid entry")
		}
	} else if previous != nil {
		return errors.New("previously pinned on-card hybrid record is missing")
	}
	for i := range obj.entries {
		if i == obj.hybrid || i == obj.owner {
			continue
		}
		if !bindingKnown || !bytes.Equal(binding, obj.binding) {
			return errors.New("associated PIV data object contains other applications' entries; refusing replacement")
		}
	}
	return nil
}

// Called before generating a new traditional key, when its binding is unknown.
func preflightHybridPQRecord(card pqObjectReader, slot byte, previous *pqRecord, currentBinding []byte) error {
	obj, err := readCardPQObjectBound(card, slot, currentBinding, previous == nil)
	if errors.Is(err, piv.ErrNotFound) {
		obj = nil
	} else if err != nil {
		return err
	}
	defer clearCardPQObject(obj)
	return cardPQCheckHybridPrevious(obj, slot, previous, nil, false, currentBinding)
}

func cardPQAAD(slot byte, binding []byte, name string) []byte {
	b := cryptobyte.NewBuilder(make([]byte, 0, 3+len(binding)+len(name)))
	b.AddUint24(cardPQDataTag(slot))
	b.AddBytes(binding)
	b.AddBytes([]byte(name))
	return b.BytesOrPanic()
}

func cardPQOpenEntry(obj *cardPQObject, key []byte, record *pqRecord, sealed bool) ([]byte, error) {
	if record == nil || obj == nil {
		return nil, errors.New("missing on-card PQ record")
	}
	oid, err := hybridKeyOID(record)
	if err != nil {
		return nil, err
	}
	binding, err := cardPQBinding(record)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(obj.binding, binding) {
		return nil, errors.New("on-card hybrid record has the wrong classical binding")
	}
	seed, storedOID, err := openHybridSeed(obj, key, record.Slot, sealed)
	if err != nil {
		return nil, err
	}
	if !oid.Equal(storedOID) {
		clear(seed)
		return nil, errors.New("hybrid private key algorithm does not match the certificate")
	}
	if err := checkPQSeed(record, seed); err != nil {
		clear(seed)
		return nil, err
	}
	return seed, nil
}

func openCardPQRecord(card pqObjectReader, key []byte, record *pqRecord, sealed bool) ([]byte, error) {
	if record == nil {
		return nil, errors.New("missing PQ record")
	}
	obj, err := readCardPQObject(card, record.Slot)
	if err != nil {
		return nil, err
	}
	defer clearCardPQObject(obj)
	return cardPQOpenEntry(obj, key, record, sealed)
}

func cardPQEncodeEntry(name string, entryType byte, value []byte) ([]byte, error) {
	if len(name) == 0 {
		return nil, errors.New("invalid PIV data entry size")
	}
	b := cryptobyte.NewBuilder(make([]byte, 0, 4+len(name)+len(value)))
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(name)) })
	b.AddUint8(entryType)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(value) })
	out, err := b.Bytes()
	if err != nil {
		return nil, errors.New("invalid PIV data entry size")
	}
	return out, nil
}

func cardPQWriteVerified(card pqObjectCard, managementKey []byte, slot byte, data []byte) error {
	defer clear(data)
	tag := cardPQDataTag(slot)
	if err := card.WriteObject(managementKey, tag, data); err != nil {
		return fmt.Errorf("writing PQ data for slot %02x: %w", slot, err)
	}
	check, err := card.ReadObject(tag)
	defer clear(check)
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

func writeCardPQRecord(card pqObjectCard, managementKey, key []byte, record *pqRecord, seed []byte, previous *pqRecord, sealed, prevSealed bool, currentBinding []byte) error {
	if record == nil {
		return errors.New("missing PQ record")
	}
	if _, err := hybridKeyOID(record); err != nil {
		return err
	}
	binding, err := cardPQBinding(record)
	if err != nil {
		return err
	}
	if err := checkPQSeed(record, seed); err != nil {
		return err
	}
	if sealed || previous != nil && prevSealed {
		if err := cardPQCheckKey(card, key); err != nil {
			return err
		}
	}
	obj, err := readCardPQObjectBound(card, record.Slot, currentBinding, previous == nil)
	if errors.Is(err, piv.ErrNotFound) {
		obj = nil
	} else if err != nil {
		return err
	}
	defer clearCardPQObject(obj)
	if err := cardPQCheckHybridPrevious(obj, record.Slot, previous, binding, true, currentBinding); err != nil {
		return err
	}
	if previous != nil {
		oldSeed, err := cardPQOpenEntry(obj, key, previous, prevSealed)
		if err != nil {
			return fmt.Errorf("authenticating previous on-card PQ record: %w", err)
		}
		clear(oldSeed)
	}
	value, err := encodeHybridSeed(record, seed)
	if err != nil {
		return err
	}
	defer clear(value)
	entryType := cardPQEntryPlain
	if sealed {
		aead, err := pqGCM(key)
		if err != nil {
			return err
		}
		nonce := make([]byte, pqNonceSize)
		if _, err := rand.Read(nonce); err != nil {
			return fmt.Errorf("generating PQ record nonce: %w", err)
		}
		value = aead.Seal(nonce, nonce, value, cardPQAAD(record.Slot, binding, cardPQHybrid))
		entryType = cardPQEntrySealed
	}
	entry, err := cardPQEncodeEntry(cardPQHybrid, entryType, value)
	if err != nil {
		return err
	}
	if !sealed {
		defer clear(entry)
	}
	data := append([]byte(cardPQDataMagic), binding...)
	if obj != nil && bytes.Equal(obj.binding, binding) {
		for i, old := range obj.entries {
			if i != obj.hybrid && i != obj.owner {
				data = append(data, old.raw...)
			}
		}
	}
	marker, err := cardPQEncodeEntry(cardPQHybridOwner, cardPQEntryPlain, nil)
	if err != nil {
		return err
	}
	data = append(data, marker...)
	data = append(data, entry...)
	return cardPQWriteVerified(card, managementKey, record.Slot, data)
}

func discardCardPQRecord(card pqObjectCard, managementKey, key []byte, previous *pqRecord, prevSealed bool) error {
	if previous == nil {
		return errors.New("missing previously pinned PQ record")
	}
	if _, err := hybridKeyOID(previous); err != nil {
		return err
	}
	obj, err := readCardPQObject(card, previous.Slot)
	if errors.Is(err, piv.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer clearCardPQObject(obj)
	if obj.hybrid < 0 {
		if obj.owner >= 0 {
			return errors.New("hybrid ownership marker has no hybrid entry")
		}
		return nil
	}
	if !obj.ownsHybrid() {
		return errors.New("refusing to discard an unowned hybrid entry")
	}
	if prevSealed {
		if err := cardPQCheckKey(card, key); err != nil {
			return err
		}
	}
	oldSeed, err := cardPQOpenEntry(obj, key, previous, prevSealed)
	if err != nil {
		return fmt.Errorf("authenticating PQ record to discard: %w", err)
	}
	clear(oldSeed)
	data := append([]byte(cardPQDataMagic), obj.binding...)
	for i, entry := range obj.entries {
		if i != obj.hybrid && i != obj.owner {
			data = append(data, entry.raw...)
		}
	}
	return cardPQWriteVerified(card, managementKey, previous.Slot, data)
}
