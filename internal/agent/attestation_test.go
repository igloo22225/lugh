package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

type legacyAttestationToken struct {
	enrollmentTestToken
	deviceCert *x509.Certificate
	slotCert   *x509.Certificate
	deviceErr  error
	slotErr    error
}

func (t *legacyAttestationToken) AttestationCertificate() (*x509.Certificate, error) {
	return t.deviceCert, t.deviceErr
}

func (t *legacyAttestationToken) Attest(piv.Slot) (*x509.Certificate, error) {
	return t.slotCert, t.slotErr
}

func legacyAttestationFixture(t *testing.T) (device, slot *x509.Certificate) {
	t.Helper()
	// TestMain installs the shared fake root CA for parallel fake-YubiKey
	// tests; the real 4.3.7 fixture chains to Yubico's built-in CAs.
	prev := attestationVerifier
	attestationVerifier = piv.Verifier{}
	t.Cleanup(func() { attestationVerifier = prev })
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

func TestSplitKeyInfoLegacyAttestationErrors(t *testing.T) {
	_, slotCert := legacyAttestationFixture(t)
	for _, version := range []piv.Version{{Major: 4, Minor: 3, Patch: 7}, {Major: 5, Minor: 2}} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			yk := &legacyAttestationToken{
				enrollmentTestToken: enrollmentTestToken{serial: 12345678, version: version},
				slotCert:            slotCert,
				deviceErr:           fmt.Errorf("missing: %w", piv.ErrNotFound),
			}
			_, err := splitKeyInfo(yk, yk.serial)(piv.SlotAuthentication)
			if err == nil || errors.Is(err, piv.ErrNotFound) {
				t.Fatalf("missing device certificate misclassified: %v", err)
			}
			yk.deviceErr = io.ErrClosedPipe
			_, err = splitKeyInfo(yk, yk.serial)(piv.SlotAuthentication)
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("device certificate read error not wrapped: %v", err)
			}
			yk.slotErr = piv.ErrNotFound
			_, err = splitKeyInfo(yk, yk.serial)(piv.SlotAuthentication)
			if !errors.Is(err, piv.ErrNotFound) {
				t.Fatalf("empty attestation slot error changed: %v", err)
			}
		})
	}
}

func TestVerifyLegacyAttestations(t *testing.T) {
	device, slot := legacyAttestationFixture(t)
	if device.BasicConstraintsValid {
		t.Fatal("legacy fixture unexpectedly has Basic Constraints")
	}
	pair := base64.StdEncoding.EncodeToString(slot.Raw) + "|" + base64.StdEncoding.EncodeToString(device.Raw)
	leaf, err := verifyAttestationPair(pair)
	if err != nil || !leaf.Equal(slot) {
		t.Fatalf("verifying legacy attestation: %v", err)
	}
	key, err := ssh.NewPublicKey(slot.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	attestationsPath := filepath.Join(dir, "attestations")
	keysPath := filepath.Join(dir, "keys")
	if err := os.WriteFile(attestationsPath, []byte(pair+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keysPath, ssh.MarshalAuthorizedKey(key), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := verifyAttestations(attestationsPath, keysPath, &out); err != nil {
		t.Fatalf("verifying legacy attestation file: %v", err)
	}
}

func TestVerifyAttestationPairBasicConstraints(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	now := time.Now()
	for _, tc := range []struct {
		name string
		isCA bool
	}{
		{"CA", true},
		{"explicit non-CA", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				PublicKey: key.Public(), KeyUsage: x509.KeyUsageCertSign,
				BasicConstraintsValid: true, IsCA: tc.isCA,
			}
			issuerDER, err := x509.CreateCertificate(rand.Reader, issuer, issuer, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			leaf := &x509.Certificate{
				SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "slot"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, key.Public(), key)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := x509.ParseCertificate(issuerDER)
			if err != nil || !parsed.BasicConstraintsValid || parsed.IsCA != tc.isCA {
				t.Fatalf("issuer constraints: %+v, %v", parsed, err)
			}
			pair := base64.StdEncoding.EncodeToString(leafDER) + "|" + base64.StdEncoding.EncodeToString(issuerDER)
			if _, err := verifyAttestationPair(pair); (err == nil) != tc.isCA {
				t.Fatalf("attestation accepted = %t, want %t: %v", err == nil, tc.isCA, err)
			}
		})
	}
}
