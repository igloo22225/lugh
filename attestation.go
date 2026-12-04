package main

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

func generateValidationCert(yk *piv.YubiKey, slot piv.Slot) string {
	attest, err := yk.Attest(slot)
	if err != nil {
		log.Fatalf("Unable to attest for slot %s", slot.String())
	}
	intermediate, err := yk.AttestationCertificate()
	if err != nil {
		log.Fatalf("Unable to retrieve intermediate certificate.")
	}
	return fmt.Sprintf("%s|%s",
		base64.StdEncoding.EncodeToString(attest.Raw),
		base64.StdEncoding.EncodeToString(intermediate.Raw))
}

type attestationSource interface {
	Attest(piv.Slot) (*x509.Certificate, error)
	AttestationCertificate() (*x509.Certificate, error)
}

func supportsSlotAttestation(v piv.Version) bool {
	return v.Major > 4 || (v.Major == 4 && v.Minor >= 3)
}

// Older PIV cards have slot attestation but not GET METADATA. Don't use an
// unverified slot certificate as evidence of a split key's PIN/touch policy.
func splitKeyInfo(yk runtimeToken, serial uint32) func(piv.Slot) (piv.KeyInfo, error) {
	if supportsKeyInfo(yk) {
		return yk.KeyInfo
	}
	return func(slot piv.Slot) (piv.KeyInfo, error) {
		attester, ok := yk.(attestationSource)
		version := yk.Version()
		if !ok || !supportsSlotAttestation(version) {
			return piv.KeyInfo{}, errors.New("split PIV keys require slot metadata or attestation")
		}
		slotCert, err := attester.Attest(slot)
		if err != nil {
			return piv.KeyInfo{}, err
		}
		deviceCert, err := attester.AttestationCertificate()
		if err != nil {
			return piv.KeyInfo{}, err
		}
		// Some YubiKey 4 device certificates lack Basic Constraints; piv-go
		// accounts for that below. Require a signature from this device key.
		if slotCert == nil || deviceCert == nil ||
			deviceCert.CheckSignature(slotCert.SignatureAlgorithm, slotCert.RawTBSCertificate, slotCert.Signature) != nil {
			return piv.KeyInfo{}, errors.New("slot certificate was not signed by the card attestation key")
		}
		proof, err := piv.Verify(deviceCert, slotCert)
		if err != nil {
			return piv.KeyInfo{}, err
		}
		serialMatches := serial != 0 && proof.Serial == serial
		if serial != 0 && proof.Serial == 0 && version.Major == 4 && proof.Version == version {
			// YubiKey 4 omits the serial from the signed slot certificate.
			// A present serial extension must still match, even if it is zero.
			serialMatches = true
			for _, ext := range slotCert.Extensions {
				if ext.Id.Equal([]int{1, 3, 6, 1, 4, 1, 41482, 3, 7}) {
					serialMatches = false
					break
				}
			}
		}
		if proof.Slot != slot || !serialMatches {
			return piv.KeyInfo{}, errors.New("slot attestation does not match this token and slot")
		}
		return piv.KeyInfo{PublicKey: slotCert.PublicKey, PINPolicy: proof.PINPolicy, TouchPolicy: proof.TouchPolicy}, nil
	}
}

func printKeys(yk *piv.YubiKey, slots []slotConfig, includeAttestations bool) {
	for _, sc := range slots {
		name := slotDisplayName(sc)
		key, err := getPublicKey(yk, sc.Slot)
		if err != nil {
			fmt.Printf("------------------------------\n")
			fmt.Printf("Key (%s): UNUSED\n", name)
			if includeAttestations {
				fmt.Printf("Attestation (%s): N/A\n", name)
			}
		} else {
			fmt.Printf("------------------------------\n")
			label := "Key"
			if sc.Purpose == PurposeEncryption {
				label = "Key [encryption only - will not work for SSH]"
			}
			fmt.Printf("%s (%s): %s", label, name, ssh.MarshalAuthorizedKey(key))
			if includeAttestations {
				fmt.Printf("Attestation (%s): %s\n", name, generateValidationCert(yk, sc.Slot))
			}
		}
	}
	fmt.Println("")
}
