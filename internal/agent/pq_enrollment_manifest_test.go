package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
)

type manifestTestCard struct {
	enrollmentTestToken
	data                   map[uint32][]byte
	certs                  map[uint32]*x509.Certificate
	failWrite              uint32
	dropWrite              uint32
	loseObjectOnWriteError bool
	writes                 int
}

func (c *manifestTestCard) ReadObject(tag uint32) ([]byte, error) {
	data, ok := c.data[tag]
	if !ok {
		return nil, fmt.Errorf("missing object: %w", piv.ErrNotFound)
	}
	return bytes.Clone(data), nil
}

func (c *manifestTestCard) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if cert := c.certs[slot.Key]; cert != nil {
		return cert, nil
	}
	return nil, piv.ErrNotFound
}

func (c *manifestTestCard) WriteObject(_ []byte, tag uint32, data []byte) error {
	c.writes++
	// Model the card independently of the writer's production constant.
	if len(data) > 3052 {
		return fmt.Errorf("card rejected %d-byte object", len(data))
	}
	if tag == c.failWrite {
		if c.loseObjectOnWriteError {
			delete(c.data, tag)
		}
		return errors.New("injected write failure")
	}
	if tag != c.dropWrite {
		c.data[tag] = bytes.Clone(data)
	}
	return nil
}

func manifestTestPins(t *testing.T) (*manifestTestCard, *enrollmentPins, []slotConfig) {
	t.Helper()
	const serial = 12345678
	card := &manifestTestCard{enrollmentTestToken: enrollmentTestToken{serial: serial}, data: make(map[uint32][]byte)}
	pins := &enrollmentPins{Version: 1, Serial: serial}
	var slots []slotConfig
	for i := range 3 {
		classical, _ := piv.RetiredKeyManagementSlot(uint32(0x82 + 2*i))
		pq, _ := piv.RetiredKeyManagementSlot(classical.Key + 1)
		ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
		mldsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), bytes.Repeat([]byte{byte(i + 1)}, mldsa.PrivateKeySize))
		if err != nil {
			t.Fatal(err)
		}
		public, err := pqwire.NewCompositePublicKey(mldsaKey.PublicKey(), ed.Public())
		if err != nil {
			t.Fatal(err)
		}
		primary := slotConfig{Slot: pq, PairedSlot: classical, Purpose: PurposeSignature, Name: fmt.Sprintf("pair-%d", i), Provider: "hardware", PostQuantum: PostQuantumPQ}
		peer := slotConfig{Slot: classical, PairedSlot: pq, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumClassical}
		slots = append(slots, primary, peer)
		pins.Slots = append(pins.Slots, pinSlot(primary, public.Marshal()), pinSlot(peer, nil))
	}
	return card, pins, slots
}

func manifestTestCertificatePins(t *testing.T) (*manifestTestCard, *enrollmentPins, []slotConfig) {
	t.Helper()
	const serial = 12345678
	card := &manifestTestCard{
		enrollmentTestToken: enrollmentTestToken{serial: serial},
		data:                make(map[uint32][]byte),
		certs:               make(map[uint32]*x509.Certificate),
	}
	pins := &enrollmentPins{Version: 1, Serial: serial}
	var slots []slotConfig
	for i := range 8 {
		slot, ok := lookupSlot(fmt.Sprintf("%x", 0x82+i))
		if !ok {
			t.Fatalf("missing retired slot %x", 0x82+i)
		}
		sc := slotConfig{Slot: slot, Name: fmt.Sprintf("cert-%d", i), Provider: "split"}
		var classical crypto.PublicKey
		var seed []byte
		if i%2 == 0 {
			sc.Purpose = PurposeSignature
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i + 1)}, ed25519.SeedSize))
			classical = key.Public()
			seed = bytes.Repeat([]byte{byte(i + 11)}, mldsa.PrivateKeySize)
		} else {
			sc.Purpose = PurposeEncryption
			key, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{byte(i + 1)}, 32))
			if err != nil {
				t.Fatal(err)
			}
			classical = key.PublicKey()
			seed = bytes.Repeat([]byte{byte(i + 11)}, mlkem.SeedSize)
		}
		record, err := deriveSetupPQRecord(sc, classical, seed)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := hybridCertificate(record)
		if err != nil {
			t.Fatal(err)
		}
		card.certs[slot.Key] = cert
		slots = append(slots, sc)
		pins.Slots = append(pins.Slots, pinSlot(sc, record.Pub))
		pins.Records = append(pins.Records, enrollmentRecord{Slot: record.Slot, Public: bytes.Clone(record.Pub)})
	}
	return card, pins, slots
}

func manifestTestResealRoot(root []byte) {
	sum := sha256.Sum256(root[:len(root)-sha256.Size])
	copy(root[len(root)-sha256.Size:], sum[:])
}

func TestCardManifestKEMCurveWireCompatibility(t *testing.T) {
	card, pins, slots := manifestTestCertificatePins(t)
	records, _ := hybridTestRecords(t)
	record := *records[3]
	record.Slot = byte(slots[0].Slot.Key)
	cert, err := hybridCertificate(&record)
	if err != nil {
		t.Fatal(err)
	}
	card.certs[slots[0].Slot.Key] = cert
	slots[0].Purpose, slots[0].KEMCurve = PurposeEncryption, "p384"
	pins.Slots[0] = pinSlot(slots[0], record.Pub)
	pins.Records[0].Public = bytes.Clone(record.Pub)
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	manifest, err := readCardManifest(card, pins.Serial, false)
	if err != nil || !cardManifestSamePins(&manifest.pins, pins) {
		t.Fatalf("P-384 manifest did not round trip: %v", err)
	}
	root := card.data[cardManifestObject]
	curve := len(cardManifestMagic) + 9 + len(manifest.blobs)*(2+sha256.Size) + 5
	if root[curve] != 2 {
		t.Fatalf("P-384 encoded as %d, want 2", root[curve])
	}
	root[curve] = 1
	manifestTestResealRoot(root)
	if got, err := readEnrollmentPins(card, pins.Serial); err == nil || got != nil {
		t.Fatal("reserved curve value was accepted")
	}
}

func TestCardManifestRoundTripPendingAndPublish(t *testing.T) {
	card, pins, slots := manifestTestPins(t)
	card.version = piv.Version{Major: 5, Minor: 3}
	card.failWrite = cardManifestBackup // 5.3 must publish without a backup.
	if _, err := readEnrollmentPins(card, pins.Serial); !errors.Is(err, piv.ErrNotFound) {
		t.Fatalf("missing root did not report not-found: %v", err)
	}
	if err := preflightEnrollmentPins(card, pins.Serial, slots, nil); err != nil {
		t.Fatal(err)
	}
	marker := &enrollmentPins{Version: 1, Serial: pins.Serial, Pending: true}
	if err := writeEnrollmentPins(card, nil, marker, false); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnrollmentPins(card, pins.Serial); !errors.Is(err, errPendingEnrollment) {
		t.Fatalf("runtime accepted pending enrollment: %v", err)
	}
	if err := writeEnrollmentPins(card, nil, pins, true); err != nil {
		t.Fatal(err)
	}
	got, err := readEnrollmentPins(card, pins.Serial)
	if err != nil || !cardManifestSamePins(got, pins) {
		t.Fatalf("round trip: %v", err)
	}
	manifest, err := readCardManifest(card, pins.Serial, true)
	if err != nil || manifest.shards < 2 {
		t.Fatalf("expected sharded public data: %v", err)
	}
	if len(card.data[cardManifestShardTag(manifest.bank, 0)]) != 3052 {
		t.Fatal("publication did not exercise a full-size shard")
	}
	oldObjects := make(map[uint32][]byte)
	for i := range manifest.shards {
		tag := cardManifestShardTag(manifest.bank, i)
		oldObjects[tag] = bytes.Clone(card.data[tag])
	}
	pending := *pins
	pending.Pending = true
	if err := writeEnrollmentPins(card, nil, &pending, true); err != nil {
		t.Fatal(err)
	}
	got, err = readEnrollmentPinsForSetup(card, pins.Serial, true)
	if err != nil || !cardManifestSamePins(got, &pending) {
		t.Fatalf("pending did not retain pins: %v", err)
	}
	if err := writeEnrollmentPins(card, nil, pins, true); err != nil {
		t.Fatal(err)
	}
	next, err := readCardManifest(card, pins.Serial, false)
	if err != nil || next.bank == manifest.bank {
		t.Fatalf("publication did not switch banks: %v", err)
	}
	for tag, data := range oldObjects {
		if !bytes.Equal(card.data[tag], data) {
			t.Fatal("pending marker or publication changed previously active objects")
		}
	}
}

func TestCardManifestFailureKeepsPendingAndActiveData(t *testing.T) {
	card, pins, _ := manifestTestPins(t)
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	old, err := readCardManifest(card, pins.Serial, false)
	if err != nil {
		t.Fatal(err)
	}
	pending := *pins
	pending.Pending = true
	if err := writeEnrollmentPins(card, nil, &pending, true); err != nil {
		t.Fatal(err)
	}
	pendingRoot := bytes.Clone(card.data[cardManifestObject])
	active := bytes.Clone(card.data[cardManifestShardTag(old.bank, 0)])
	card.failWrite = cardManifestShardTag(cardManifestOtherBank(old.bank), 0)
	if err := writeEnrollmentPins(card, nil, pins, true); err == nil {
		t.Fatal("injected publication failure was ignored")
	}
	if !bytes.Equal(card.data[cardManifestObject], pendingRoot) || !bytes.Equal(card.data[cardManifestShardTag(old.bank, 0)], active) {
		t.Fatal("failed publication modified pending root or active public data")
	}
	got, err := readEnrollmentPinsForSetup(card, pins.Serial, true)
	if err != nil || !cardManifestSamePins(got, &pending) {
		t.Fatalf("pending recovery lost previous pins: %v", err)
	}
	card.failWrite = 0
	card.dropWrite = cardManifestShardTag(cardManifestOtherBank(old.bank), 0)
	if err := writeEnrollmentPins(card, nil, pins, true); err == nil {
		t.Fatal("silent write failure was not detected by read-back")
	}
}

func TestCardManifestReplacementRetainsPendingEnrollment(t *testing.T) {
	card, pins, _ := manifestTestPins(t)
	card.version = piv.Version{Major: 5, Minor: 2, Patch: 3}
	card.loseObjectOnWriteError = true
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	pending := *pins
	pending.Pending = true
	if err := writeEnrollmentPins(card, nil, &pending, true); err != nil {
		t.Fatal(err)
	}
	card.failWrite = cardManifestObject
	if err := writeEnrollmentPins(card, nil, pins, true); err == nil {
		t.Fatal("interrupted root replacement reported success")
	}
	if _, err := readEnrollmentPins(card, pins.Serial); !errors.Is(err, errPendingEnrollment) {
		t.Fatalf("runtime did not honor interrupted enrollment: %v", err)
	}
	got, err := readEnrollmentPinsForSetup(card, pins.Serial, true)
	if err != nil || !cardManifestSamePins(got, &pending) {
		t.Fatalf("setup lost the pending layout: %v", err)
	}
	card.failWrite = 0
	if err := writeEnrollmentPins(card, nil, pins, true); err != nil {
		t.Fatal(err)
	}
	got, err = readEnrollmentPins(card, pins.Serial)
	if err != nil || !cardManifestSamePins(got, pins) {
		t.Fatalf("setup could not finish publication: %v", err)
	}
}

func TestCardManifestCorruptionAndForeignObjects(t *testing.T) {
	card, pins, slots := manifestTestPins(t)
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	manifest, err := readCardManifest(card, pins.Serial, false)
	if err != nil {
		t.Fatal(err)
	}
	original := card.data
	reset := func() {
		card.data = make(map[uint32][]byte, len(original))
		for tag, data := range original {
			card.data[tag] = bytes.Clone(data)
		}
	}
	first := cardManifestShardTag(manifest.bank, 0)
	last := cardManifestShardTag(manifest.bank, manifest.shards-1)
	for _, tc := range []struct {
		name   string
		mutate func(map[uint32][]byte)
	}{
		{"wrong shard serial", func(data map[uint32][]byte) { data[first][len(cardManifestShardMagic)]++ }},
		{"corrupt shard", func(data map[uint32][]byte) { data[last][len(data[last])-1]++ }},
		{"short aggregate", func(data map[uint32][]byte) {
			// A resealed shard with a valid checksum still has to match the root.
			data[last] = data[last][:len(data[last])-1]
			binary.BigEndian.PutUint16(data[last][len(cardManifestShardMagic)+6:], uint16(len(data[last])-cardManifestShardHeader))
			sum := sha256.Sum256(data[last][cardManifestShardHeader:])
			copy(data[last][len(cardManifestShardMagic)+8:cardManifestShardHeader], sum[:])
		}},
		{"wrong shard count", func(data map[uint32][]byte) {
			data[cardManifestObject][len(cardManifestMagic)+5]++
			manifestTestResealRoot(data[cardManifestObject])
		}},
	} {
		reset()
		tc.mutate(card.data)
		if got, err := readEnrollmentPins(card, pins.Serial); err == nil || got != nil {
			t.Errorf("%s was served: %v", tc.name, err)
		}
	}
	reset()
	delete(card.data, last)
	if _, err := readEnrollmentPins(card, pins.Serial); err == nil || errors.Is(err, piv.ErrNotFound) {
		t.Fatalf("missing referenced shard looked like an absent enrollment: %v", err)
	}

	reset()
	foreignTag := cardManifestShardTag(cardManifestOtherBank(manifest.bank), 0)
	foreign := []byte("foreign application data")
	card.data[foreignTag] = bytes.Clone(foreign)
	writes := card.writes
	if err := preflightEnrollmentPins(card, pins.Serial, slots, pins); err == nil || card.writes != writes {
		t.Fatal("preflight accepted a foreign public object")
	}
	if err := writeEnrollmentPins(card, nil, pins, true); err == nil || !bytes.Equal(card.data[foreignTag], foreign) {
		t.Fatal("publication overwrote a foreign public object")
	}
	card.data[cardManifestObject] = []byte("foreign manifest")
	if err := writeEnrollmentPins(card, nil, pins, true); err == nil || !bytes.Equal(card.data[cardManifestObject], []byte("foreign manifest")) {
		t.Fatal("publication overwrote a foreign manifest")
	}
}

func TestCardManifestCertificateReferences(t *testing.T) {
	card, pins, slots := manifestTestCertificatePins(t)
	if err := preflightEnrollmentPins(card, pins.Serial, slots, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	manifest, err := readCardManifest(card, pins.Serial, false)
	if err != nil || manifest.shards != 0 || len(card.data) != 1 || !cardManifestSamePins(&manifest.pins, pins) {
		t.Fatalf("certificate records were not stored as shard-free references: %v", err)
	}
	root := bytes.Clone(card.data[cardManifestObject])
	blobs := len(cardManifestMagic) + 9
	records := blobs + len(manifest.blobs)*(2+sha256.Size)
	for _, slot := range pins.Slots {
		records += 10 + len(slot.Name)
	}
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"certificate descriptor redirected", func(b []byte) { b[blobs+1] = byte(pins.Records[1].Slot) }},
		{"record redirected", func(b []byte) { b[records+1] = manifest.recordRefs[1] }},
	} {
		bad := bytes.Clone(root)
		tc.mutate(bad)
		manifestTestResealRoot(bad)
		card.data[cardManifestObject] = bad
		if got, err := readEnrollmentPins(card, pins.Serial); err == nil || got != nil || errors.Is(err, piv.ErrNotFound) {
			t.Errorf("%s was served or looked absent: %v", tc.name, err)
		}
	}
	card.data[cardManifestObject] = root
	slot := uint32(pins.Records[0].Slot)
	delete(card.certs, slot)
	if got, err := readEnrollmentPins(card, pins.Serial); err == nil || got != nil || errors.Is(err, piv.ErrNotFound) {
		t.Fatalf("missing certificate was served or looked absent: %v", err)
	}
	writes := card.writes
	if err := writeEnrollmentPins(card, nil, pins, true); err == nil || card.writes != writes || !bytes.Equal(root, card.data[cardManifestObject]) {
		t.Fatal("missing referenced certificate permitted overwriting the manifest")
	}
}
