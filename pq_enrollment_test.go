package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type enrollmentTestToken struct {
	serial    uint32
	version   piv.Version
	infos     map[piv.Slot]piv.KeyInfo
	serialErr error
	infoCalls int
	objects   map[uint32][]byte
	certs     map[piv.Slot]*x509.Certificate
	writes    int
}

func (t *enrollmentTestToken) Serial() (uint32, error) { return t.serial, t.serialErr }

func (t *enrollmentTestToken) Version() piv.Version { return t.version }

func (t *enrollmentTestToken) KeyInfo(slot piv.Slot) (piv.KeyInfo, error) {
	t.infoCalls++
	info, ok := t.infos[slot]
	if !ok {
		return piv.KeyInfo{}, piv.ErrNotFound
	}
	return info, nil
}

func (t *enrollmentTestToken) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if cert := t.certs[slot]; cert != nil {
		return cert, nil
	}
	return nil, piv.ErrNotFound
}

func (t *enrollmentTestToken) SetCertificate(_ []byte, slot piv.Slot, cert *x509.Certificate) error {
	if t.certs == nil {
		t.certs = make(map[piv.Slot]*x509.Certificate)
	}
	t.certs[slot] = cert
	return nil
}

func (t *enrollmentTestToken) ReadObject(id uint32) ([]byte, error) {
	if data, ok := t.objects[id]; ok {
		return bytes.Clone(data), nil
	}
	return nil, piv.ErrNotFound
}

func (t *enrollmentTestToken) WriteObject(_ []byte, id uint32, data []byte) error {
	if t.objects == nil {
		t.objects = make(map[uint32][]byte)
	}
	t.writes++
	t.objects[id] = bytes.Clone(data)
	return nil
}

type restrictedCertificateToken struct {
	attestation  *x509.Certificate
	certificates map[piv.Slot]*x509.Certificate
}

func (t restrictedCertificateToken) AttestationCertificate() (*x509.Certificate, error) {
	if t.attestation == nil {
		return nil, piv.ErrNotFound
	}
	return t.attestation, nil
}

func (t restrictedCertificateToken) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if cert := t.certificates[slot]; cert != nil {
		return cert, nil
	}
	return nil, piv.ErrNotFound
}

func TestFIPSModelUsesReadableCertificates(t *testing.T) {
	factory := &x509.Certificate{Extensions: []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 10}}}}
	if !isKnownFIPSModel(restrictedCertificateToken{attestation: factory}) {
		t.Fatal("missed a factory FIPS certificate on a freshly reset PIV applet")
	}
	formfactor := func(form byte) *x509.Certificate {
		return &x509.Certificate{Extensions: []pkix.Extension{{Id: []int{1, 3, 6, 1, 4, 1, 41482, 3, 9}, Value: []byte{form}}}}
	}
	token := restrictedCertificateToken{certificates: map[piv.Slot]*x509.Certificate{piv.SlotSignature: formfactor(0x81)}}
	if !isKnownFIPSModel(token) {
		t.Fatal("missed readable FIPS certificate")
	}
	token.certificates[piv.SlotSignature] = formfactor(0x03)
	if isKnownFIPSModel(token) || isKnownFIPSModel(restrictedCertificateToken{}) {
		t.Fatal("treated a non-FIPS or unknown form factor as a known FIPS model")
	}
}
