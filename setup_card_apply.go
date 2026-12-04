package main

import (
	"crypto/x509"

	"github.com/go-piv/piv-go/v2/piv"
)

type hybridCertificateCard interface {
	Certificate(piv.Slot) (*x509.Certificate, error)
	SetCertificate([]byte, piv.Slot, *x509.Certificate) error
}
