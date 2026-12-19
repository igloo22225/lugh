package agent

import (
	"bytes"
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

func TestCardPQRecordsOwnershipAndBinding(t *testing.T) {
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	inputs := pqTestInputs(t)
	records := []*pqRecord{{Slot: inputs[1].Slot, Pub: inputs[1].Pub}, {Slot: 0x82, Pub: inputs[1].Pub}}
	for _, r := range records {
		if err := preflightHybridPQRecord(card, r.Slot, nil, nil); err != nil {
			t.Fatal(err)
		}
		if err := writeCardPQRecord(card, nil, key, r, inputs[1].Seed, nil, true, true, nil); err != nil {
			t.Fatal(err)
		}
		got, err := openCardPQRecord(card, key, r, true)
		if err != nil || !bytes.Equal(got, inputs[1].Seed) {
			t.Fatalf("open slot %02x: %v", r.Slot, err)
		}
		clear(got)
	}
	associatedTag := cardPQDataTag(records[0].Slot)
	associated := bytes.Clone(card.objects[associatedTag])
	card.objects[associatedTag][len(cardPQDataMagic)]++
	if _, err := openCardPQRecord(card, key, records[0], true); err == nil {
		t.Fatal("wrong classical binding accepted")
	}
	card.objects[associatedTag] = associated
	// A foreign entry in the same object must survive discard.
	foreign, err := cardPQEncodeEntry("other.example/entry", cardPQEntryPlain, []byte("keep"))
	if err != nil {
		t.Fatal(err)
	}
	tag := cardPQDataTag(records[1].Slot)
	binding, err := cardPQBinding(records[1])
	if err != nil {
		t.Fatal(err)
	}
	card.objects[tag] = append(card.objects[tag], foreign...)
	if err := preflightHybridPQRecord(card, records[1].Slot, records[1], binding); err == nil {
		t.Fatal("preflight allowed replacing a foreign entry's binding")
	}
	if err := writeCardPQRecord(card, nil, key, records[1], inputs[1].Seed, records[1], true, true, binding); err != nil {
		t.Fatalf("replacement with unchanged binding: %v", err)
	}
	if !bytes.Contains(card.objects[tag], foreign) {
		t.Fatal("replacement lost unrelated entry")
	}
	before := bytes.Clone(card.objects[tag])
	newRecord := &pqRecord{Slot: records[1].Slot, Pub: inputs[0].Pub}
	if err := writeCardPQRecord(card, nil, key, newRecord, inputs[0].Seed, records[1], true, true, binding); err == nil {
		t.Fatal("replacement changed a foreign entry's binding")
	}
	if !bytes.Equal(card.objects[tag], before) {
		t.Fatal("rejected replacement changed foreign entry")
	}
	if err := discardCardPQRecord(card, nil, key, records[1], true); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(card.objects[tag], append(append([]byte(cardPQDataMagic), binding...), foreign...)) {
		t.Fatal("discard failed to remove seed or preserve unrelated entry")
	}
	// Without neighbors, leave an empty bound object that can be reused.
	first := records[0]
	if err := discardCardPQRecord(card, nil, key, first, true); err != nil {
		t.Fatal(err)
	}
	obj, err := readCardPQObject(card, first.Slot)
	if err != nil || len(obj.entries) != 0 {
		t.Fatalf("discard did not clear owned entries: %v", err)
	}
	if err := preflightHybridPQRecord(card, first.Slot, nil, obj.binding); err != nil {
		t.Fatalf("empty object blocked preflight: %v", err)
	}
	if err := writeCardPQRecord(card, nil, key, first, inputs[1].Seed, nil, true, false, obj.binding); err != nil {
		t.Fatalf("empty object blocked re-enrollment: %v", err)
	}
}

func TestCardPQRejectsSlotZero(t *testing.T) {
	card := &cardStoreTestCard{objects: map[uint32][]byte{cardPQDataBase: []byte(cardPQDataMagic)}}
	if _, err := readCardPQObject(card, 0); err == nil {
		t.Fatal("accepted an unassociated PQ object")
	}
	if _, err := parseCardPQObject(0, card.objects[cardPQDataBase]); err == nil {
		t.Fatal("parsed an unassociated PQ object")
	}
}

func TestCardPQRejectsOversizedWrite(t *testing.T) {
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	if err := cardPQWriteVerified(card, nil, 0x82, make([]byte, 3053)); err == nil || card.writes != 0 {
		t.Fatalf("oversized PQ data: writes = %d, error = %v", card.writes, err)
	}
}

func TestCardPQRejectsMalformedAndFailedWrite(t *testing.T) {
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	input := pqTestInputs(t)[1]
	r, seed := &pqRecord{Slot: input.Slot, Pub: input.Pub}, input.Seed
	if err := writeCardPQRecord(card, nil, key, r, seed, nil, true, true, nil); err != nil {
		t.Fatal(err)
	}
	tag := cardPQDataTag(r.Slot)
	data := bytes.Clone(card.objects[tag])
	obj, err := parseCardPQObject(r.Slot, data)
	if err != nil {
		t.Fatal(err)
	}
	card.objects[tag] = append(bytes.Clone(data), obj.entries[obj.hybrid].raw...)
	if err := preflightHybridPQRecord(card, r.Slot, r, nil); err == nil {
		t.Fatal("duplicate hybrid entry accepted")
	}
	invalidType := bytes.Clone(data)
	hybrid := obj.entries[obj.hybrid]
	offset := len(data) - len(hybrid.raw) + 1 + len(hybrid.name)
	invalidType[offset] = 2
	card.objects[tag] = invalidType
	if err := preflightHybridPQRecord(card, r.Slot, r, nil); err == nil {
		t.Fatal("invalid hybrid entry type accepted")
	}
	tampered := bytes.Clone(data)
	tampered[len(tampered)-1]++
	card.objects[tag] = tampered
	if _, err := openCardPQRecord(card, key, r, true); err == nil {
		t.Fatal("tampered ciphertext authenticated")
	}
	writes := card.writes
	if err := writeCardPQRecord(card, nil, key, r, seed, r, true, true, nil); err == nil {
		t.Fatal("replaced a record whose previous seed could not authenticate")
	}
	if err := discardCardPQRecord(card, nil, key, r, true); err == nil {
		t.Fatal("discarded a record whose seed could not authenticate")
	}
	if card.writes != writes || !bytes.Equal(card.objects[tag], tampered) {
		t.Fatal("failed authentication modified the on-card record")
	}
	card.objects[tag] = bytes.Clone(data)
	card.dropWrites = true
	if err := discardCardPQRecord(card, nil, key, r, true); err == nil {
		t.Fatal("discard reported success without erasing old ciphertext")
	}
	if !bytes.Equal(card.objects[tag], data) {
		t.Fatal("test card unexpectedly changed")
	}
}
