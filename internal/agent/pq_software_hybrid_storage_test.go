package agent

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
)

type hybridTestCertificateCard struct {
	cert   *x509.Certificate
	writes int
	drop   bool
}

func (c *hybridTestCertificateCard) Certificate(piv.Slot) (*x509.Certificate, error) {
	if c.cert == nil {
		return nil, piv.ErrNotFound
	}
	return c.cert, nil
}

func (c *hybridTestCertificateCard) SetCertificate(_ []byte, _ piv.Slot, cert *x509.Certificate) error {
	c.writes++
	if !c.drop {
		c.cert = cert
	}
	return nil
}

func hybridTestRecords(t *testing.T) ([]*pqRecord, [][]byte) {
	t.Helper()
	inputs := pqTestInputs(t)
	records := []*pqRecord{
		{Slot: inputs[0].Slot, Pub: inputs[0].Pub},
		{Slot: inputs[1].Slot, Pub: inputs[1].Pub},
	}
	seeds := [][]byte{inputs[0].Seed, inputs[1].Seed}
	dsaSeed := bytes.Repeat([]byte{0x31}, mldsa.PrivateKeySize)
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), dsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	x, y := elliptic.P384().ScalarBaseMult([]byte{2})
	pub, err := pqwire.NewCompositePublicKey(dsa.PublicKey(), &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y})
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, &pqRecord{Slot: 0x9a, Pub: pub.Marshal()})
	seeds = append(seeds, dsaSeed)
	kem, err := mlkem.NewDecapsulationKey768(inputs[1].Seed)
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdh.P384().NewPrivateKey(bytes.Repeat([]byte{0x23}, 48))
	if err != nil {
		t.Fatal(err)
	}
	pubKEM, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), private.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	records = append(records, &pqRecord{Slot: 0x9d, Pub: pubKEM.Marshal()})
	seeds = append(seeds, inputs[1].Seed)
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

func TestHybridCertificateRoundTrip(t *testing.T) {
	records, _ := hybridTestRecords(t)
	for i, r := range records {
		cert, err := hybridCertificate(r)
		if err != nil {
			t.Fatalf("certificate %d: %v", i, err)
		}
		if len(cert.Raw) > 3052 {
			t.Fatalf("certificate %d exceeds PIV size", i)
		}
		if cert.Version != 3 || len(cert.Signature) != 0 || len(cert.Extensions) != 1 || !cert.Extensions[0].Critical || !cert.Extensions[0].Id.Equal(hybridExtensionOID) {
			t.Fatal("incorrect unsigned certificate")
		}
		var outer unsignedSlotCertificateDER
		if rest, err := asn1.Unmarshal(cert.Raw, &outer); err != nil || len(rest) != 0 || !outer.SignatureAlgorithm.Algorithm.Equal(hybridUnsignedOID) || len(outer.SignatureAlgorithm.Parameters.FullBytes) != 0 || outer.Signature.BitLength != 0 {
			t.Fatal("incorrect RFC 9925 signature")
		}
		slot, _ := lookupSlot(fmt.Sprintf("%02x", r.Slot))
		card := &hybridTestCertificateCard{cert: cert}
		got, err := readHybridRecord(card, slot)
		if err != nil || got.Slot != r.Slot || !bytes.Equal(got.Pub, r.Pub) {
			t.Fatalf("certificate round trip %d: %v", i, err)
		}
	}
}

func TestHybridCertificateRejectsInvalidExtensions(t *testing.T) {
	records, _ := hybridTestRecords(t)
	cert, err := hybridCertificate(records[0])
	if err != nil {
		t.Fatal(err)
	}
	var outer unsignedSlotCertificateDER
	if _, err := asn1.Unmarshal(cert.Raw, &outer); err != nil {
		t.Fatal(err)
	}
	var tbs unsignedSlotTBSCertificate
	if _, err := asn1.Unmarshal(outer.TBS.FullBytes, &tbs); err != nil {
		t.Fatal(err)
	}
	slot := piv.SlotAuthentication
	for name, mutate := range map[string]func(*unsignedSlotTBSCertificate){
		"missing":     func(v *unsignedSlotTBSCertificate) { v.Extensions = nil },
		"noncritical": func(v *unsignedSlotTBSCertificate) { v.Extensions[0].Critical = false },
		"wrong algorithm": func(v *unsignedSlotTBSCertificate) {
			v.Extensions[0].Value = []byte{0x30, 0x08, 0x30, 0x03, 0x06, 0x01, 0x2a, 0x03, 0x01, 0x00}
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := tbs
			v.Extensions = append([]pkix.Extension(nil), tbs.Extensions...)
			mutate(&v)
			encoded, err := asn1.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			modified := outer
			modified.TBS.FullBytes = encoded
			encoded, err = asn1.Marshal(modified)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := hybridRecordFromCertificate(&x509.Certificate{Raw: encoded}, slot); err == nil {
				t.Fatal("invalid hybrid certificate accepted")
			}
		})
	}
	if _, err := hybridRecordFromCertificate(&x509.Certificate{Raw: append(bytes.Clone(cert.Raw), 0)}, slot); err == nil {
		t.Fatal("trailing certificate data accepted")
	}
}

func TestHybridCertificateWriteProtection(t *testing.T) {
	records, _ := hybridTestRecords(t)
	card := &hybridTestCertificateCard{}
	if err := writeHybridCertificate(card, nil, records[0], nil); err != nil {
		t.Fatal(err)
	}
	if err := writeHybridCertificate(card, nil, records[0], nil); err != nil || card.writes != 1 {
		t.Fatalf("idempotent write: %v", err)
	}
	if err := writeHybridCertificate(card, nil, records[2], nil); err == nil || card.writes != 1 {
		t.Fatal("overwrote existing certificate")
	}
	dropped := &hybridTestCertificateCard{drop: true}
	if err := writeHybridCertificate(dropped, nil, records[0], nil); err == nil {
		t.Fatal("failed certificate write reported success")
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
	if err := preflightHybridPQRecord(card, r.Slot, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := writeCardPQRecord(card, nil, key, r, seed, nil, true, true, nil); err != nil {
		t.Fatal(err)
	}
	tag := cardPQDataTag(r.Slot)
	obj, err := readCardPQObject(card, r.Slot)
	if err != nil || !obj.ownsHybrid() || obj.hybrid < 0 {
		t.Fatalf("wrong ownership: %v", err)
	}
	got, _, err := openHybridSeed(obj, key, r.Slot, true)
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
	got, err = openCardPQRecord(card, key, r, true)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("external entry not readable: %v", err)
	}
	clear(got)
	if err := writeCardPQRecord(card, nil, key, r, seed, r, true, true, nil); err == nil {
		t.Fatal("external entry was overwritten")
	}
	if err := discardCardPQRecord(card, nil, key, r, true); err == nil {
		t.Fatal("external entry was discarded")
	}
	if !bytes.Equal(card.objects[tag], external) {
		t.Fatal("external entries changed")
	}

	binding := bytes.Clone(obj.binding)
	if err := preflightHybridPQRecord(card, r.Slot, nil, binding); err == nil {
		t.Fatal("matching external entry was ignored")
	}
	foreign, err := cardPQEncodeEntry("other.example/entry", cardPQEntryPlain, []byte("stale"))
	if err != nil {
		t.Fatal(err)
	}
	stale := append(bytes.Clone(external), foreign...)
	stale[len(cardPQDataMagic)]++
	card.objects[tag] = stale
	if ignored, err := readCardPQObjectBound(card, r.Slot, binding, true); err != nil || ignored != nil {
		t.Fatalf("stale binding was not ignored: %v", err)
	}
	if err := preflightHybridPQRecord(card, r.Slot, nil, binding); err != nil {
		t.Fatalf("stale binding blocked preflight: %v", err)
	}
	if err := writeCardPQRecord(card, nil, nil, r, seed, nil, false, false, binding); err != nil {
		t.Fatalf("replace stale entry with plaintext: %v", err)
	}
	obj, err = readCardPQObject(card, r.Slot)
	encoded, encodeErr := encodeHybridSeed(r, seed)
	if err != nil || encodeErr != nil || !obj.ownsHybrid() || len(obj.entries) != 2 ||
		obj.entries[obj.hybrid].entryType != cardPQEntryPlain || !bytes.Equal(obj.entries[obj.hybrid].value, encoded) {
		t.Fatalf("invalid plaintext hybrid or stale entries retained: %v, %v", err, encodeErr)
	}
	clear(encoded)
	got, err = openCardPQRecord(card, nil, r, false)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("open plaintext hybrid: %v", err)
	}
	clear(got)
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
	if err := writeCardPQRecord(card, nil, key, r, seed, nil, true, true, nil); err != nil {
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
	recovered, oid, err := openHybridSeed(&tampered, key, r.Slot, true)
	if err != nil || !oid.Equal(hybridMLDSA87OID) || !bytes.Equal(recovered, seed) {
		t.Fatalf("recovery could not parse the valid alternative OID: %v", err)
	}
	if _, err := cardPQOpenEntry(&tampered, key, r, true); err == nil {
		t.Fatal("private key OID inconsistent with certificate accepted")
	}
}
