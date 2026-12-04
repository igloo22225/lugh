package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"encoding/asn1"
	"testing"
)

func hybridTestRecords(t *testing.T) ([]*pqRecord, [][]byte) {
	t.Helper()
	inputs := pqTestInputs(t)
	records := []*pqRecord{
		{Slot: inputs[0].Slot, Pub: inputs[0].Pub, Certificate: true},
		{Slot: inputs[1].Slot, Pub: inputs[1].Pub, Certificate: true},
	}
	seeds := [][]byte{inputs[0].Seed, inputs[1].Seed}
	dsaSeed := bytes.Repeat([]byte{0x31}, mldsa.PrivateKeySize)
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), dsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	x, y := elliptic.P384().ScalarBaseMult([]byte{2})
	pub, err := newCompositePublicKey(dsa.PublicKey(), &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y})
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, &pqRecord{Slot: 0x9a, Pub: pub.Marshal(), Certificate: true})
	seeds = append(seeds, dsaSeed)
	kem, err := mlkem.NewDecapsulationKey768(inputs[1].Seed)
	if err != nil {
		t.Fatal(err)
	}
	for _, bits := range []int{32, 48} {
		curve := ecdh.P256()
		if bits == 48 {
			curve = ecdh.P384()
		}
		private, err := curve.NewPrivateKey(bytes.Repeat([]byte{0x23}, bits))
		if err != nil {
			t.Fatal(err)
		}
		pub, err := newKEMPublicKey(kem.EncapsulationKey(), private.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, &pqRecord{Slot: 0x9d, Pub: pub.Marshal(), Certificate: true})
		seeds = append(seeds, inputs[1].Seed)
	}
	return records, seeds
}

func TestHybridSeedDER(t *testing.T) {
	records, seeds := hybridTestRecords(t)
	for i, r := range records {
		der, err := encodeHybridSeed(r, seeds[i])
		if err != nil {
			t.Fatal(err)
		}
		oid, err := hybridKeyOID(r)
		if err != nil {
			t.Fatal(err)
		}
		oidLast := byte(17)
		if oid.Equal(hybridMLDSA87OID) {
			oidLast = 19
		}
		if oid.Equal(hybridMLKEM768OID) {
			oidLast = 2
		}
		oidBranch := byte(3)
		if oid.Equal(hybridMLKEM768OID) {
			oidBranch = 4
		}
		want := []byte{0x30, byte(20 + len(seeds[i])), 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, oidBranch, oidLast, 0x04, byte(2 + len(seeds[i])), 0x80, byte(len(seeds[i]))}
		want = append(want, seeds[i]...)
		if !bytes.Equal(der, want) {
			t.Fatalf("wrong RFC 9881/9935 DER for record %d: %x", i, der)
		}
		got, gotOID, err := decodeHybridSeed(der)
		if err != nil || !gotOID.Equal(oid) || !bytes.Equal(got, seeds[i]) {
			t.Fatalf("seed round trip %d: %v", i, err)
		}
		clear(got)
	}
	r, seed := records[0], seeds[0]
	der, err := encodeHybridSeed(r, seed)
	if err != nil {
		t.Fatal(err)
	}
	var key hybridPrivateKey
	if _, err := asn1.Unmarshal(der, &key); err != nil {
		t.Fatal(err)
	}
	bad := [][]byte{append(bytes.Clone(der), 0)}
	for _, mutate := range []func(*hybridPrivateKey){
		func(k *hybridPrivateKey) { k.Version = 1 },
		func(k *hybridPrivateKey) { k.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 2, 3} },
		func(k *hybridPrivateKey) { k.PrivateKey = append([]byte{0x04, byte(len(seed))}, seed...) },
	} {
		copyKey := key
		mutate(&copyKey)
		encoded, err := asn1.Marshal(copyKey)
		if err != nil {
			t.Fatal(err)
		}
		bad = append(bad, encoded)
	}
	for i, input := range bad {
		if _, _, err := decodeHybridSeed(input); err == nil {
			t.Fatalf("accepted malformed private key %d", i)
		}
	}
}

func TestHybridCardOwnershipAndRecovery(t *testing.T) {
	records, seeds := hybridTestRecords(t)
	r, seed := records[0], seeds[0]
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if err := preflightHybridPQRecord(card, r.Slot, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeCardPQRecord(card, nil, key, 1, r, seed, nil); err != nil {
		t.Fatal(err)
	}
	tag := cardPQDataBase | uint32(r.Slot)
	obj, err := readCardPQObject(card, r.Slot)
	if err != nil || !obj.ownsHybrid() || obj.owned >= 0 || obj.hybrid < 0 {
		t.Fatalf("wrong ownership: %v", err)
	}
	got, err := readHybridSeedForRecovery(obj, key, r.Slot)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("recover: %v", err)
	}
	clear(got)
	// Model an externally owned standard entry by removing our marker only.
	obj, err = readCardPQObject(card, r.Slot)
	if err != nil {
		t.Fatal(err)
	}
	external := append([]byte(cardPQDataMagic), obj.binding...)
	for i, entry := range obj.entries {
		if i != obj.owner {
			external = append(external, entry.raw...)
		}
	}
	card.objects[tag] = bytes.Clone(external)
	obj, err = readCardPQObject(card, r.Slot)
	if err != nil || obj.ownsHybrid() {
		t.Fatal("external entry treated as owned")
	}
	got, err = openCardPQRecord(card, key, 1, r)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("external entry not readable: %v", err)
	}
	clear(got)
	if err := writeCardPQRecord(card, nil, key, 1, r, seed, r); err == nil {
		t.Fatal("external entry was overwritten")
	}
	if err := discardCardPQRecord(card, nil, key, 1, r); err == nil {
		t.Fatal("external entry was discarded")
	}
	if !bytes.Equal(card.objects[tag], external) {
		t.Fatal("external entries changed")
	}
}

func TestHybridLegacyMigrationAndDowngrade(t *testing.T) {
	records, seeds := hybridTestRecords(t)
	standard, seed := records[1], seeds[1]
	legacy := *standard
	legacy.Certificate = false
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if err := writeCardPQRecord(card, nil, key, 1, &legacy, seed, nil); err != nil {
		t.Fatal(err)
	}
	if err := preflightCardPQRecord(card, legacy.Slot, &legacy); err != nil {
		t.Fatal(err)
	}
	if err := writeCardPQRecord(card, nil, key, 1, standard, seed, &legacy); err != nil {
		t.Fatalf("migration: %v", err)
	}
	obj, err := readCardPQObject(card, standard.Slot)
	if err != nil || obj.owned >= 0 || !obj.ownsHybrid() {
		t.Fatal("legacy entry was not cleanly migrated")
	}
	if err := writeCardPQRecord(card, nil, key, 1, &legacy, seed, standard); err == nil {
		t.Fatal("automatic downgrade allowed")
	}
}

func TestHybridSealingInteroperability(t *testing.T) {
	records, seeds := hybridTestRecords(t)
	r, seed := records[0], seeds[0]
	card := &cardStoreTestCard{objects: make(map[uint32][]byte)}
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	if err := writeCardPQRecord(card, nil, key, 1, r, seed, nil); err != nil {
		t.Fatal(err)
	}
	obj, err := readCardPQObject(card, r.Slot)
	if err != nil {
		t.Fatal(err)
	}
	entry := obj.entries[obj.hybrid]
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	aad := append([]byte{0x5f, 0xa1, r.Slot}, obj.binding...)
	aad = append(aad, "c2sp.org/piv-hybrid"...)
	der, err := aead.Open(nil, entry.value[:12], entry.value[12:], aad)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeHybridSeed(r, seed)
	if err != nil || !bytes.Equal(der, encoded) {
		t.Fatalf("sealed data does not contain standard seed-only DER: %v", err)
	}
	clear(der)
	clear(encoded)

	// ML-DSA-44 and ML-DSA-87 seeds have equal length; a successful
	// authentication and matching seed alone must not mask the wrong OID.
	wrongDER, err := encodeHybridSeed(records[2], seed)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	value := aead.Seal(nonce, nonce, wrongDER, aad)
	clear(wrongDER)
	tampered := *obj
	tampered.entries = append([]cardPQEntry(nil), obj.entries...)
	tampered.entries[obj.hybrid].value = value
	recovered, err := readHybridSeedForRecovery(&tampered, key, r.Slot)
	if err != nil || !bytes.Equal(recovered, seed) {
		t.Fatalf("recovery could not parse the valid alternative OID: %v", err)
	}
	if _, err := cardPQOpenEntry(&tampered, key, 1, r); err == nil {
		t.Fatal("private key OID inconsistent with certificate accepted")
	}
}
