package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
)

const slotCertificateMaxSize = 3052

var errUnsupportedHybridSuite = errors.New("unsupported hybrid public key algorithm")

var (
	hybridExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 3, 1}
	hybridMLDSA44OID   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	hybridMLDSA87OID   = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
	hybridMLKEM768OID  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	hybridUnsignedOID  = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 36}
)

type hybridSPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type hybridPrivateKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// parseHybridRecord validates the split identity once and returns its parsed
// public key and algorithm OID.
func parseHybridRecord(record *pqRecord) (ssh.PublicKey, asn1.ObjectIdentifier, error) {
	if record == nil || record.Slot == 0 {
		return nil, nil, errors.New("hybrid record requires a physical slot")
	}
	if _, ok := lookupSlotID(uint32(record.Slot)); !ok {
		return nil, nil, errors.New("invalid hybrid slot")
	}
	pub, err := record.publicKey()
	if err != nil {
		return nil, nil, err
	}
	switch pub.Type() {
	case pqwire.KeyAlgoMLDSA44ED25519:
		return pub, hybridMLDSA44OID, nil
	case pqwire.KeyAlgoMLDSA87P384:
		return pub, hybridMLDSA87OID, nil
	case pqwire.KeyAlgoMLKEM768X25519, pqwire.KeyAlgoMLKEM768P256, pqwire.KeyAlgoMLKEM768P384:
		return pub, hybridMLKEM768OID, nil
	default:
		return nil, nil, errors.New("unsupported hybrid public key")
	}
}

// hybridKeyOID validates the split identity and returns its algorithm OID.
func hybridKeyOID(record *pqRecord) (asn1.ObjectIdentifier, error) {
	_, oid, err := parseHybridRecord(record)
	return oid, err
}

// The RFC 5958 v1 value is zero; the inner [0] is IMPLICIT and primitive.
func encodeHybridSeed(record *pqRecord, seed []byte) ([]byte, error) {
	oid, err := hybridKeyOID(record)
	if err != nil {
		return nil, err
	}
	return encodeHybridSeedForOID(oid, seed)
}

func encodeHybridSeedForOID(oid asn1.ObjectIdentifier, seed []byte) ([]byte, error) {
	want := mldsa.PrivateKeySize
	if oid.Equal(hybridMLKEM768OID) {
		want = mlkem.SeedSize
	}
	if len(seed) != want {
		return nil, errors.New("invalid hybrid seed length")
	}
	inner, err := asn1.MarshalWithParams(seed, "tag:0")
	if err != nil {
		return nil, err
	}
	defer clear(inner)
	return asn1.Marshal(hybridPrivateKey{Version: 0, Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid}, PrivateKey: inner})
}

func decodeHybridSeed(der []byte) ([]byte, asn1.ObjectIdentifier, error) {
	var key hybridPrivateKey
	rest, err := asn1.Unmarshal(der, &key)
	defer clear(key.PrivateKey)
	if err != nil || len(rest) != 0 {
		return nil, nil, errors.New("invalid hybrid private key DER")
	}
	canonical, err := asn1.Marshal(key)
	if err != nil || !bytes.Equal(canonical, der) {
		clear(canonical)
		return nil, nil, errors.New("noncanonical hybrid private key DER")
	}
	clear(canonical)
	if key.Version != 0 || len(key.Algorithm.Parameters.FullBytes) != 0 {
		return nil, nil, errors.New("invalid hybrid private key version or parameters")
	}
	want := mldsa.PrivateKeySize
	switch {
	case key.Algorithm.Algorithm.Equal(hybridMLDSA44OID), key.Algorithm.Algorithm.Equal(hybridMLDSA87OID):
	case key.Algorithm.Algorithm.Equal(hybridMLKEM768OID):
		want = mlkem.SeedSize
	default:
		return nil, nil, errors.New("unsupported hybrid private key algorithm")
	}
	var seed []byte
	rest, err = asn1.UnmarshalWithParams(key.PrivateKey, &seed, "tag:0")
	if err != nil || len(rest) != 0 || len(seed) != want {
		clear(seed)
		return nil, nil, errors.New("hybrid private key must use the seed-only form")
	}
	return seed, key.Algorithm.Algorithm, nil
}

// openHybridSeed opens the entry without a certificate. Callers must verify
// the object's binding, seed and algorithm against the certificate.
func openHybridSeed(obj *cardPQObject, key []byte, slot byte, sealed bool) ([]byte, asn1.ObjectIdentifier, error) {
	if slot == 0 {
		return nil, nil, errors.New("hybrid seed requires a physical slot")
	}
	if _, ok := lookupSlotID(uint32(slot)); !ok {
		return nil, nil, errors.New("invalid hybrid slot")
	}
	if obj == nil || len(obj.binding) != 32 || obj.hybrid < 0 || obj.hybrid >= len(obj.entries) {
		return nil, nil, errors.New("missing on-card hybrid entry or binding")
	}
	entry := obj.entries[obj.hybrid]
	if entry.name != cardPQHybrid {
		return nil, nil, errors.New("invalid hybrid entry")
	}
	if !sealed {
		if entry.entryType != cardPQEntryPlain || len(entry.value) == 0 {
			return nil, nil, errors.New("invalid plaintext hybrid entry")
		}
		return decodeHybridSeed(entry.value)
	}
	if len(key) != pqKeySize {
		return nil, nil, errors.New("invalid Iris sealing key length")
	}
	if entry.entryType != cardPQEntrySealed || len(entry.value) < pqNonceSize+pqTagSize {
		return nil, nil, errors.New("invalid sealed hybrid entry")
	}
	aead, err := pqGCM(key)
	if err != nil {
		return nil, nil, err
	}
	der, err := aead.Open(nil, entry.value[:pqNonceSize], entry.value[pqNonceSize:], cardPQAAD(slot, obj.binding, cardPQHybrid))
	if err != nil {
		return nil, nil, errors.New("on-card hybrid entry authentication failed")
	}
	defer clear(der)
	return decodeHybridSeed(der)
}

func hybridPublicSPKI(record *pqRecord) ([]byte, crypto.PublicKey, error) {
	pub, oid, err := parseHybridRecord(record)
	if err != nil {
		return nil, nil, err
	}
	var pq []byte
	var classical crypto.PublicKey
	switch p := pub.(type) {
	case *pqwire.CompositePublicKey:
		pq, classical = p.PQ().Bytes(), p.Classical()
	case *pqwire.KEMPublicKey:
		pq, classical = p.PQ().Bytes(), p.Classical()
	default:
		return nil, nil, errors.New("unsupported hybrid public key")
	}
	der, err := asn1.Marshal(hybridSPKI{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: pq, BitLength: len(pq) * 8},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("encoding hybrid public key: %w", err)
	}
	return der, classical, nil
}

func parseHybridPublicSPKI(der []byte, classical crypto.PublicKey) (ssh.PublicKey, error) {
	var spki hybridSPKI
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid hybrid public key DER")
	}
	canonical, err := asn1.Marshal(spki)
	if err != nil || !bytes.Equal(canonical, der) || len(spki.Algorithm.Parameters.FullBytes) != 0 ||
		spki.PublicKey.BitLength != len(spki.PublicKey.Bytes)*8 {
		return nil, errors.New("noncanonical hybrid public key DER")
	}
	switch {
	case spki.Algorithm.Algorithm.Equal(hybridMLDSA44OID), spki.Algorithm.Algorithm.Equal(hybridMLDSA87OID):
		params := mldsa.MLDSA44()
		if spki.Algorithm.Algorithm.Equal(hybridMLDSA87OID) {
			params = mldsa.MLDSA87()
		}
		pq, err := mldsa.NewPublicKey(params, spki.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid hybrid ML-DSA public key: %w", err)
		}
		if p, ok := classical.(*ecdsa.PublicKey); ok && p != nil && p.Curve == elliptic.P256() &&
			p.X != nil && p.Y != nil && p.Curve.IsOnCurve(p.X, p.Y) {
			return nil, fmt.Errorf("%w: P-256 signing hybrid", errUnsupportedHybridSuite)
		}
		return pqwire.NewCompositePublicKey(pq, classical)
	case spki.Algorithm.Algorithm.Equal(hybridMLKEM768OID):
		pq, err := mlkem.NewEncapsulationKey768(spki.PublicKey.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid hybrid ML-KEM public key: %w", err)
		}
		key, err := pivKEMPublicKey(classical)
		if err != nil {
			return nil, err
		}
		return pqwire.NewKEMPublicKey(pq, key)
	default:
		return nil, errUnsupportedHybridSuite
	}
}

// ParseCertificate accepts trailing fields within the certificate and TBS
// sequences. Reject those while retaining the optional X.509 unique IDs.
func checkHybridCertificateDER(der []byte) error {
	var outer unsignedSlotCertificateDER
	rest, err := asn1.Unmarshal(der, &outer)
	if err != nil || len(rest) != 0 {
		return errors.New("invalid certificate DER")
	}
	canonical, err := asn1.Marshal(outer)
	if err != nil || !bytes.Equal(canonical, der) ||
		outer.TBS.Class != 0 || outer.TBS.Tag != asn1.TagSequence || !outer.TBS.IsCompound {
		return errors.New("noncanonical certificate DER")
	}
	data := outer.TBS.Bytes
	for i, tag := range []int{0, asn1.TagInteger, asn1.TagSequence, asn1.TagSequence, asn1.TagSequence, asn1.TagSequence, asn1.TagSequence} {
		var field asn1.RawValue
		data, err = asn1.Unmarshal(data, &field)
		if err != nil || field.Tag != tag || (i == 0 && (field.Class != 2 || !field.IsCompound)) ||
			(i != 0 && field.Class != 0) {
			return errors.New("invalid certificate TBS fields")
		}
	}
	last := 0
	for len(data) != 0 {
		var field asn1.RawValue
		data, err = asn1.Unmarshal(data, &field)
		if err != nil || field.Class != 2 || field.Tag < 1 || field.Tag > 3 || field.Tag <= last ||
			(field.Tag == 3 && !field.IsCompound) || (field.Tag != 3 && field.IsCompound) {
			return errors.New("invalid trailing certificate TBS field")
		}
		last = field.Tag
	}
	return nil
}

func hybridRecordFromCertificate(cert *x509.Certificate, slot piv.Slot) (*pqRecord, error) {
	known, ok := lookupSlotID(slot.Key)
	if !ok || known != slot {
		return nil, errors.New("invalid hybrid slot")
	}
	if cert == nil || len(cert.Raw) == 0 {
		return nil, errors.New("missing hybrid certificate DER")
	}
	if err := checkHybridCertificateDER(cert.Raw); err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(cert.Raw)
	if err != nil {
		return nil, fmt.Errorf("parsing hybrid certificate: %w", err)
	}
	if cert.Version != 3 {
		return nil, errors.New("hybrid certificate must be X.509 v3")
	}
	// The X.509 parser tolerates extra fields within SubjectPublicKeyInfo.
	// Check its DER structure without requiring its key encoding to be the
	// canonical encoding used separately for the piv-data binding.
	var classical hybridSPKI
	rest, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &classical)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid classical certificate public key DER")
	}
	canonical, err := asn1.Marshal(classical)
	if err != nil || !bytes.Equal(canonical, cert.RawSubjectPublicKeyInfo) ||
		classical.PublicKey.BitLength != len(classical.PublicKey.Bytes)*8 {
		return nil, errors.New("noncanonical classical certificate public key DER")
	}
	// ParseCertificate leaves PublicKey nil for X25519, while the standalone
	// PKIX parser supports it.
	classicalKey, err := x509.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, fmt.Errorf("invalid classical certificate public key: %w", err)
	}
	var extension *pkix.Extension
	for i := range cert.Extensions {
		ext := &cert.Extensions[i]
		if ext.Id.Equal(hybridExtensionOID) {
			if extension != nil {
				return nil, errors.New("duplicate hybrid certificate extension")
			}
			extension = ext
		}
	}
	if extension == nil || !extension.Critical {
		return nil, errors.New("missing critical hybrid certificate extension")
	}
	pub, err := parseHybridPublicSPKI(extension.Value, classicalKey)
	if err != nil {
		return nil, err
	}
	return &pqRecord{Slot: byte(slot.Key), Pub: pub.Marshal()}, nil
}

func readHybridRecord(card interface {
	Certificate(piv.Slot) (*x509.Certificate, error)
}, slot piv.Slot) (*pqRecord, error) {
	cert, err := card.Certificate(slot)
	if err != nil {
		return nil, fmt.Errorf("reading hybrid certificate: %w", err)
	}
	return hybridRecordFromCertificate(cert, slot)
}

type unsignedSlotValidity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

type unsignedSlotTBSCertificate struct {
	Version      int `asn1:"explicit,tag:0"`
	SerialNumber *big.Int
	Signature    pkix.AlgorithmIdentifier
	Issuer       asn1.RawValue
	Validity     unsignedSlotValidity
	Subject      asn1.RawValue
	PublicKey    asn1.RawValue
	Extensions   []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

type unsignedSlotCertificateDER struct {
	TBS                asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

func unsignedSlotCertificate(classical crypto.PublicKey, extensions []pkix.Extension, kind string) (*x509.Certificate, error) {
	classicalDER, err := x509.MarshalPKIXPublicKey(classical)
	if err != nil {
		return nil, fmt.Errorf("encoding %s public key: %w", kind, err)
	}
	// RFC 9925's placeholder name, reused as the nonempty subject.
	name := []byte{0x30, 0x10, 0x31, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x01, 0x0c, 0x00}
	algorithm := pkix.AlgorithmIdentifier{Algorithm: hybridUnsignedOID}
	tbs, err := asn1.Marshal(unsignedSlotTBSCertificate{
		Version:      2,
		SerialNumber: big.NewInt(1),
		Signature:    algorithm,
		Issuer:       asn1.RawValue{FullBytes: name},
		Validity:     unsignedSlotValidity{time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC)},
		Subject:      asn1.RawValue{FullBytes: name},
		PublicKey:    asn1.RawValue{FullBytes: classicalDER},
		Extensions:   extensions,
	})
	if err != nil {
		return nil, fmt.Errorf("encoding %s certificate: %w", kind, err)
	}
	der, err := asn1.Marshal(unsignedSlotCertificateDER{TBS: asn1.RawValue{FullBytes: tbs}, SignatureAlgorithm: algorithm})
	if err != nil {
		return nil, fmt.Errorf("encoding %s certificate: %w", kind, err)
	}
	// YubiKey's documented 3052-byte limit is the DER certificate size.
	if len(der) > slotCertificateMaxSize {
		return nil, fmt.Errorf("%s certificate exceeds %d-byte PIV certificate limit", kind, slotCertificateMaxSize)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing generated %s certificate: %w", kind, err)
	}
	return cert, nil
}

func hybridCertificate(record *pqRecord) (*x509.Certificate, error) {
	pqDER, classical, err := hybridPublicSPKI(record)
	if err != nil {
		return nil, err
	}
	return unsignedSlotCertificate(classical, []pkix.Extension{{Id: hybridExtensionOID, Critical: true, Value: pqDER}}, "hybrid")
}

func classicalCertificate(pub crypto.PublicKey) (*x509.Certificate, error) {
	if _, ok := pub.(*ecdsa.PublicKey); !ok || setupPublicAlgorithm(pub) != piv.AlgorithmEC384 {
		return nil, errors.New("classical certificate requires a P-384 ECDSA public key")
	}
	return unsignedSlotCertificate(pub, nil, "classical")
}

func writeUnsignedSlotCertificate(card hybridCertificateCard, managementKey []byte, slot piv.Slot, cert *x509.Certificate, replace *x509.Certificate, kind string) error {
	previous, err := card.Certificate(slot)
	if err == nil {
		if previous != nil && bytes.Equal(previous.Raw, cert.Raw) {
			return nil
		}
		if previous == nil || replace == nil || !bytes.Equal(previous.Raw, replace.Raw) {
			return errors.New("slot has an existing certificate; refusing to overwrite")
		}
	} else if !errors.Is(err, piv.ErrNotFound) {
		return fmt.Errorf("reading existing slot certificate: %w", err)
	}
	if err := card.SetCertificate(managementKey, slot, cert); err != nil {
		return fmt.Errorf("writing %s certificate: %w", kind, err)
	}
	check, err := card.Certificate(slot)
	if err != nil {
		return fmt.Errorf("reading back %s certificate: %w", kind, err)
	}
	if check == nil || !bytes.Equal(check.Raw, cert.Raw) {
		return fmt.Errorf("%s certificate read-back mismatch", kind)
	}
	return nil
}

func writeHybridCertificate(card hybridCertificateCard, managementKey []byte, record *pqRecord, replace *x509.Certificate) error {
	cert, err := hybridCertificate(record)
	if err != nil {
		return err
	}
	slot, _ := lookupSlotID(uint32(record.Slot))
	return writeUnsignedSlotCertificate(card, managementKey, slot, cert, replace, "hybrid")
}

func writeClassicalCertificate(card hybridCertificateCard, managementKey []byte, slot piv.Slot, pub crypto.PublicKey, replace *x509.Certificate) error {
	cert, err := classicalCertificate(pub)
	if err != nil {
		return err
	}
	return writeUnsignedSlotCertificate(card, managementKey, slot, cert, replace, "classical")
}
