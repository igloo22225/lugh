package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type legacyAttestationToken struct {
	enrollmentTestToken
	deviceCert *x509.Certificate
	slotCert   *x509.Certificate
}

func (t *legacyAttestationToken) AttestationCertificate() (*x509.Certificate, error) {
	return t.deviceCert, nil
}

func (t *legacyAttestationToken) Attest(piv.Slot) (*x509.Certificate, error) {
	return t.slotCert, nil
}

func legacyAttestationFixture(t *testing.T) (device, slot *x509.Certificate) {
	t.Helper()
	data, err := os.ReadFile("testdata/piv-4.3.7-attestation.pem")
	if err != nil {
		t.Fatal(err)
	}
	devicePEM, rest := pem.Decode(data)
	slotPEM, _ := pem.Decode(rest)
	if devicePEM == nil || slotPEM == nil {
		t.Fatal("invalid legacy attestation fixture")
	}
	if device, err = x509.ParseCertificate(devicePEM.Bytes); err != nil {
		t.Fatal(err)
	}
	if slot, err = x509.ParseCertificate(slotPEM.Bytes); err != nil {
		t.Fatal(err)
	}
	return device, slot
}

func TestSplitKeyInfoLegacyAttestation(t *testing.T) {
	deviceCert, slotCert := legacyAttestationFixture(t)
	legacy := piv.Version{Major: 4, Minor: 3, Patch: 7}
	const serial = 12345678
	for _, tc := range []struct {
		name    string
		version piv.Version
		serial  uint32
		slot    piv.Slot
		ok      bool
	}{
		{"4.3.7 without signed serial", legacy, serial, piv.SlotAuthentication, true},
		{"wrong slot", legacy, serial, piv.SlotKeyManagement, false},
		{"wrong legacy firmware", piv.Version{Major: 4, Minor: 3, Patch: 8}, serial, piv.SlotAuthentication, false},
		{"missing serial on 5.x", piv.Version{Major: 5, Minor: 2}, serial, piv.SlotAuthentication, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			yk := &legacyAttestationToken{
				enrollmentTestToken: enrollmentTestToken{serial: tc.serial, version: tc.version},
				deviceCert:          deviceCert,
				slotCert:            slotCert,
			}
			info, err := splitKeyInfo(yk, tc.serial)(tc.slot)
			if (err == nil) != tc.ok {
				t.Fatalf("attestation accepted = %t, want %t: %v", err == nil, tc.ok, err)
			}
			if tc.ok && (info.PINPolicy != piv.PINPolicyOnce || info.TouchPolicy != piv.TouchPolicyNever) {
				t.Fatalf("expected the slot's signed policy: %+v", info)
			}
		})
	}
}
