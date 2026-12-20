package agent

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

// attestationVerifier's zero value uses piv-go's built-in Yubico attestation
// roots, matching piv.Verify; tests override Roots for fake cards.
var attestationVerifier piv.Verifier

type attestationSource interface {
	Attest(piv.Slot) (*x509.Certificate, error)
	AttestationCertificate() (*x509.Certificate, error)
}

type attestationToken interface {
	runtimeToken
	attestationSource
}

// A hardware pair has two slot certificates issued by the same device
// certificate. Keep both leaves together and include the issuer only once.
func printIdentityAttestation(out io.Writer, yk attestationSource, sc slotConfig) error {
	name := slotDisplayName(sc)
	leaf, err := yk.Attest(sc.Slot)
	if err != nil {
		return fmt.Errorf(msgAttestSlot, sc.Slot, err)
	}
	var classical *x509.Certificate
	if sc.isPaired() {
		classical, err = yk.Attest(sc.PairedSlot)
		if err != nil {
			return fmt.Errorf(msgAttestSlot, sc.PairedSlot, err)
		}
	}
	issuer, err := yk.AttestationCertificate()
	if err != nil {
		return fmt.Errorf(msgAttestReadDeviceCertificate, err)
	}
	if leaf == nil || len(leaf.Raw) == 0 || issuer == nil || len(issuer.Raw) == 0 ||
		(sc.isPaired() && (classical == nil || len(classical.Raw) == 0)) {
		return fmt.Errorf(msgAttestIncomplete, name)
	}
	encoding := base64.StdEncoding
	size := encoding.EncodedLen(len(leaf.Raw)) + 1 + encoding.EncodedLen(len(issuer.Raw))
	if classical != nil {
		name += msgAttestBothHardwareComponents
		size += 1 + encoding.EncodedLen(len(classical.Raw))
	} else if sc.isSplit() {
		name += msgAttestClassicalComponentOnly
	}
	bundle := encoding.AppendEncode(make([]byte, 0, size), leaf.Raw)
	if classical != nil {
		bundle = encoding.AppendEncode(append(bundle, '|'), classical.Raw)
	}
	bundle = encoding.AppendEncode(append(bundle, '|'), issuer.Raw)
	_, err = fmt.Fprintf(out, msgAttestReport, name, bundle)
	return err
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
			return piv.KeyInfo{}, errors.New(msgAttestMetadataRequired)
		}
		slotCert, err := attester.Attest(slot)
		if err != nil {
			return piv.KeyInfo{}, err
		}
		deviceCert, err := attester.AttestationCertificate()
		if err != nil {
			if errors.Is(err, piv.ErrNotFound) {
				return piv.KeyInfo{}, errors.New(msgAttestDeviceCertificateMissing)
			}
			return piv.KeyInfo{}, fmt.Errorf(msgAttestReadDeviceCertificate, err)
		}
		// Some YubiKey 4 device certificates lack Basic Constraints; piv-go
		// accounts for that below. Require a signature from this device key.
		if slotCert == nil || deviceCert == nil ||
			deviceCert.CheckSignature(slotCert.SignatureAlgorithm, slotCert.RawTBSCertificate, slotCert.Signature) != nil {
			return piv.KeyInfo{}, errors.New(msgAttestBadSignature)
		}
		proof, err := attestationVerifier.Verify(deviceCert, slotCert)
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
			return piv.KeyInfo{}, errors.New(msgAttestTokenSlotMismatch)
		}
		return piv.KeyInfo{PublicKey: slotCert.PublicKey, PINPolicy: proof.PINPolicy, TouchPolicy: proof.TouchPolicy}, nil
	}
}

func marshalPublicKeyPEM(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func printConfiguredPublicKey(out io.Writer, yk attestationToken, sc slotConfig, attestation bool) error {
	key, err := configuredPublicKey(yk, sc)
	if sc.isPaired() && errors.Is(err, piv.ErrNotFound) {
		_, err := fmt.Fprintf(out, msgKeyIncompletePair, sc.Slot, sc.Slot, sc.PairedSlot, err)
		return err
	}
	if err != nil {
		return fmt.Errorf(msgKeyPublicIdentityUnavailable, sc.Slot, err)
	}
	identitySlot := sc.Slot
	if sc.componentOnly() {
		identitySlot = sc.PairedSlot
	}
	if _, err := fmt.Fprintf(out, msgKeyPIVIdentity, identitySlot, ssh.MarshalAuthorizedKey(key)); err != nil {
		return err
	}
	if attestation {
		return printIdentityAttestation(out, yk, sc)
	}
	return nil
}

func printKeys(out io.Writer, yk attestationToken, slots []slotConfig, includeAttestations bool, serial uint32, index *pqIndex) error {
	for _, sc := range slots {
		if sc.componentOnly() {
			continue
		}
		name := slotDisplayName(sc)
		fmt.Fprintln(out, "------------------------------")
		label, separator := msgKeyLabel, " "
		if sc.Purpose == PurposeEncryption {
			label = msgKeyEncryptionLabel
		}
		var encoded []byte
		var key ssh.PublicKey
		var err error
		switch {
		case sc.isSplit():
			var record *pqRecord
			record, err = sc.pqRecord(index)
			if err == nil {
				key, err = record.publicKey()
			}
		case sc.isPaired():
			key, err = configuredPublicKey(yk, sc)
		case sc.isClassicalP384():
			if serial == 0 {
				serial, err = yk.Serial()
			}
			if err == nil {
				key, err = verifyClassicalP384Slot(yk, serial, sc, nil)
			}
		default:
			var pub crypto.PublicKey
			pub, err = getCryptoPublicKey(yk, sc.Slot)
			if err == nil {
				if _, ok := pub.(*mldsa.PublicKey); ok && sc.PostQuantum == "" {
					label, separator = msgKeyMLDSALabel, "\n"
					encoded, err = marshalPublicKeyPEM(pub)
				} else {
					key, err = unpairedPublicKey(sc, pub)
				}
			}
		}
		if err == nil && key != nil {
			encoded = ssh.MarshalAuthorizedKey(key)
		}
		if err != nil {
			if errors.Is(err, piv.ErrNotFound) && !sc.isPaired() {
				// The key can be absent while its certificate object still exists.
				_, certErr := yk.Certificate(sc.Slot)
				switch {
				case certErr == nil:
					fmt.Fprintf(out, msgKeyNoKey, name)
				case errors.Is(certErr, piv.ErrNotFound):
					fmt.Fprintf(out, msgKeyUnused, name)
				default:
					fmt.Fprintf(out, msgKeyError, name, certErr)
				}
			} else {
				fmt.Fprintf(out, msgKeyError, name, err)
			}
			continue
		}
		if _, err := fmt.Fprintf(out, "%s (%s):%s%s", label, name, separator, encoded); err != nil {
			return err
		}
		if includeAttestations {
			if err := printIdentityAttestation(out, yk, sc); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintln(out)
	return err
}
