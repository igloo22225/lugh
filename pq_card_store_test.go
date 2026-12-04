package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"errors"
	"fmt"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type cardStoreTestCard struct {
	objects    map[uint32][]byte
	readErr    error
	dropWrites bool
	writes     int
}

func (c *cardStoreTestCard) ReadObject(tag uint32) ([]byte, error) {
	if c.readErr != nil {
		return nil, c.readErr
	}
	data, ok := c.objects[tag]
	if !ok {
		return nil, fmt.Errorf("missing object: %w", piv.ErrNotFound)
	}
	return bytes.Clone(data), nil
}

func (c *cardStoreTestCard) WriteObject(_ []byte, tag uint32, data []byte) error {
	c.writes++
	if !c.dropWrites {
		c.objects[tag] = bytes.Clone(data)
	}
	return nil
}

type cardStoreTestStatus uint16

func (s cardStoreTestStatus) Error() string  { return "card status" }
func (s cardStoreTestStatus) Status() uint16 { return uint16(s) }

func TestCardPQIrisOwnership(t *testing.T) {
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	key, err := ensureCardPQKey(card, nil)
	if err != nil || len(key) != 32 {
		t.Fatalf("create sealing key: %v", err)
	}
	original := bytes.Clone(card.objects[cardPQIrisObject])
	again, err := ensureCardPQKey(card, nil)
	if err != nil || !bytes.Equal(key, again) || card.writes != 1 {
		t.Fatalf("existing key changed or was rewritten: %v", err)
	}
	clear(again)
	got, err := readCardPQKey(card)
	if err != nil || !bytes.Equal(key, got) || !bytes.Equal(original, card.objects[cardPQIrisObject]) {
		t.Fatalf("reading key mutated object: %v", err)
	}
	clear(got)
	clear(key)

	// Preserve both the unknown outer TLV and the unknown field inside E1.
	card.objects[cardPQIrisObject] = []byte{0xc3, 1, 0x77, 0xe1, 4, 0xc2, 2, 0xaa, 0xbb}
	key, err = ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	data := card.objects[cardPQIrisObject]
	if !bytes.HasPrefix(data, []byte{0xc3, 1, 0x77, 0xe1, 38, 0xc2, 2, 0xaa, 0xbb, 0xc1, 32}) {
		t.Fatal("unknown Iris fields not preserved")
	}
	malformed := [][]byte{
		{0xc3, 1, 0}, // existing foreign Iris has no E1
		{0xe1, 4, 0xc1, 0, 0xc1, 0},
	}
	for _, input := range malformed {
		card.objects[cardPQIrisObject] = bytes.Clone(input)
		writes := card.writes
		if _, err := ensureCardPQKey(card, nil); err == nil || card.writes != writes {
			t.Fatalf("malformed or foreign Iris accepted: %x", input)
		}
	}
	card.readErr = cardStoreTestStatus(0x6982)
	_, err = readCardPQKey(card)
	if !cardPQPINRequired(err) || cardPQPINRequired(fmt.Errorf("wrapped: %w", cardStoreTestStatus(0x6a82))) || cardPQPINRequired(errors.New("corrupt")) {
		t.Fatal("PIN status did not survive wrapping or another error was treated as PIN-required")
	}
}

func cardStoreTestPure(t *testing.T) (*pqRecord, []byte) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, mlkem.SeedSize)
	key, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := newKEMPublicKey(key.EncapsulationKey(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &pqRecord{Slot: 0, Pub: pub.Marshal()}, seed
}

func TestCardPQRecordsOwnershipAndBinding(t *testing.T) {
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	inputs := pqTestInputs(t)
	pure, pureSeed := cardStoreTestPure(t)
	records := []*pqRecord{{Slot: inputs[1].Slot, Pub: inputs[1].Pub}, pure}
	seeds := [][]byte{inputs[1].Seed, pureSeed}
	const serial = 12345678
	for i, r := range records {
		if err := preflightCardPQRecord(card, r.Slot, nil); err != nil {
			t.Fatal(err)
		}
		if err := writeCardPQRecord(card, nil, key, serial, r, seeds[i], nil); err != nil {
			t.Fatal(err)
		}
		got, err := openCardPQRecord(card, key, serial, r)
		if err != nil || !bytes.Equal(got, seeds[i]) {
			t.Fatalf("open slot %02x: %v", r.Slot, err)
		}
		clear(got)
		if _, err := openCardPQRecord(card, key, serial+1, r); err == nil {
			t.Fatal("wrong token serial accepted")
		}
		// Open with the specified piv-data AAD, independently of cardPQAAD.
		obj, err := parseCardPQObject(r.Slot, card.objects[cardPQDataBase|uint32(r.Slot)])
		if err != nil {
			t.Fatal(err)
		}
		entry := obj.entries[obj.owned]
		aad := []byte{0x5f, 0xa1, r.Slot}
		aad = append(aad, obj.binding...)
		aad = append(aad, entry.name...)
		block, _ := aes.NewCipher(key)
		aead, _ := cipher.NewGCM(block)
		got, err = aead.Open(nil, entry.value[:12], entry.value[12:], aad)
		if err != nil || !bytes.Equal(got, seeds[i]) {
			t.Fatalf("nonconformant piv-data sealed entry: %v", err)
		}
		clear(got)
	}
	associatedTag := cardPQDataBase | uint32(records[0].Slot)
	associated := bytes.Clone(card.objects[associatedTag])
	card.objects[associatedTag][len(cardPQDataMagic)] ^= 1
	if _, err := openCardPQRecord(card, key, serial, records[0]); err == nil {
		t.Fatal("wrong classical binding accepted")
	}
	card.objects[associatedTag] = associated
	// A foreign entry in the same object must survive discard.
	foreign, err := cardPQEncodeEntry("other.example/entry", 0, []byte("keep"))
	if err != nil {
		t.Fatal(err)
	}
	tag := cardPQDataBase
	card.objects[tag] = append(card.objects[tag], foreign...)
	if err := discardCardPQRecord(card, nil, key, serial, pure); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(card.objects[tag], append([]byte(cardPQDataMagic), foreign...)) {
		t.Fatal("discard failed to remove seed or preserve unrelated entry")
	}
	// Discard without neighbors must replace the ciphertext with a tombstone.
	sign := records[0]
	if err := discardCardPQRecord(card, nil, key, serial, sign); err != nil {
		t.Fatal(err)
	}
	obj, err := parseCardPQObject(sign.Slot, card.objects[cardPQDataBase|uint32(sign.Slot)])
	if err != nil || obj.owned < 0 || obj.entries[obj.owned].name != cardPQTombstone {
		t.Fatalf("missing owned tombstone: %v", err)
	}
}

func TestCardPQRejectsMalformedAndFailedWrite(t *testing.T) {
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	r, seed := cardStoreTestPure(t)
	if err := writeCardPQRecord(card, nil, key, 1, r, seed, nil); err != nil {
		t.Fatal(err)
	}
	data := bytes.Clone(card.objects[cardPQDataBase])
	obj, err := parseCardPQObject(0, data)
	if err != nil {
		t.Fatal(err)
	}
	card.objects[cardPQDataBase] = append(bytes.Clone(data), obj.entries[obj.owned].raw...)
	if err := preflightCardPQRecord(card, 0, r); err == nil {
		t.Fatal("duplicate seed entry accepted")
	}
	plaintext := bytes.Clone(data)
	plaintext[len(cardPQDataMagic)+1+len(obj.entries[obj.owned].name)] = 0
	card.objects[cardPQDataBase] = plaintext
	if err := preflightCardPQRecord(card, 0, r); err == nil {
		t.Fatal("plaintext seed entry accepted")
	}
	tampered := bytes.Clone(data)
	tampered[len(tampered)-1] ^= 1
	card.objects[cardPQDataBase] = tampered
	if _, err := openCardPQRecord(card, key, 1, r); err == nil {
		t.Fatal("tampered ciphertext authenticated")
	}
	card.objects[cardPQDataBase] = bytes.Clone(data)
	card.dropWrites = true
	if err := discardCardPQRecord(card, nil, key, 1, r); err == nil {
		t.Fatal("discard reported success without erasing old ciphertext")
	}
	if !bytes.Equal(card.objects[cardPQDataBase], data) {
		t.Fatal("test card unexpectedly changed")
	}
}
