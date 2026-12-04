package main

import (
	"bytes"
	"crypto/x509"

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
