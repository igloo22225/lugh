package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	// SignatureFlagMLKEM768 requests pure ML-KEM-768 decapsulation.
	SignatureFlagMLKEM768 agent.SignatureFlags = 0x10000000
	// SignatureFlagMLKEM768X25519 requests paired ML-KEM-768 and X25519 decapsulation.
	SignatureFlagMLKEM768X25519 agent.SignatureFlags = 0x08000000
	// SignatureFlagMLKEM768P256 requests paired ML-KEM-768 and P-256 decapsulation.
	SignatureFlagMLKEM768P256 agent.SignatureFlags = 0x04000000
	// SignatureFlagMLKEM768P384 requests paired ML-KEM-768 and P-384 decapsulation.
	SignatureFlagMLKEM768P384 agent.SignatureFlags = 0x02000000
)

const (
	KeyAlgoMLKEM768       = "mlkem768"
	KeyAlgoMLKEM768X25519 = "mlkem768x25519"
	KeyAlgoMLKEM768P256   = "mlkem768p256"
	KeyAlgoMLKEM768P384   = "mlkem768p384"
	x25519Size            = 32
	p256PublicKeySize     = 65
	p384PublicKeySize     = 97
	p384SharedSecretSize  = 48
)

// kemPublicKey is a private agent identity for encryption, not SSH signing.
// A nil classical key denotes an unpaired ML-KEM identity.
type kemPublicKey struct {
	pq        *mlkem.EncapsulationKey768
	classical *ecdh.PublicKey
}

func newKEMPublicKey(pq *mlkem.EncapsulationKey768, classical *ecdh.PublicKey) (*kemPublicKey, error) {
	if pq == nil || *pq == (mlkem.EncapsulationKey768{}) {
		return nil, errors.New("missing ML-KEM-768 public key")
	}
	if classical != nil {
		switch classical.Curve() {
		case ecdh.X25519():
			var zero [x25519Size]byte
			if subtle.ConstantTimeCompare(classical.Bytes(), zero[:]) == 1 {
				return nil, errors.New("invalid all-zero X25519 public key")
			}
		case ecdh.P256(), ecdh.P384():
		default:
			return nil, errors.New("hybrid KEM requires an X25519, P-256, or P-384 public key")
		}
	}
	return &kemPublicKey{pq: pq, classical: classical}, nil
}

func pivKEMPublicKey(pub crypto.PublicKey) (*ecdh.PublicKey, error) {
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		if pub == nil || (pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384()) || pub.X == nil || pub.Y == nil {
			return nil, errors.New("PIV KEM requires a P-256 or P-384 public key")
		}
		key, err := pub.ECDH()
		if err != nil {
			return nil, fmt.Errorf("invalid PIV EC public key: %w", err)
		}
		return key, nil
	case *ecdh.PublicKey:
		if pub == nil || (pub.Curve() != ecdh.X25519() && pub.Curve() != ecdh.P256() && pub.Curve() != ecdh.P384()) {
			return nil, errors.New("PIV KEM requires an X25519, P-256, or P-384 public key")
		}
		return pub, nil
	default:
		return nil, fmt.Errorf("unsupported PIV KEM public key type %T", pub)
	}
}

func (sc slotConfig) kemClassicalCurve() ecdh.Curve {
	switch sc.KEMCurve {
	case "p384":
		return ecdh.P384()
	case "p256":
		return ecdh.P256()
	default:
		return ecdh.X25519()
	}
}

func (k *kemPublicKey) Type() string {
	if k.classical != nil {
		if k.classical.Curve() == ecdh.P256() {
			return KeyAlgoMLKEM768P256
		}
		if k.classical.Curve() == ecdh.P384() {
			return KeyAlgoMLKEM768P384
		}
		return KeyAlgoMLKEM768X25519
	}
	return KeyAlgoMLKEM768
}

func (k *kemPublicKey) Marshal() []byte {
	var classical []byte
	if k.classical != nil {
		classical = k.classical.Bytes()
	}

	return marshalPQPublicKey(k.Type(), k.pq.Bytes(), classical)
}

func (k *kemPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	return errors.New("KEM keys do not support signature verification")
}

type ecdhKeyAgreement interface {
	ECDH(*ecdh.PublicKey) ([]byte, error)
}

type kemRequest struct {
	ciphertext []byte
	peer       *ecdh.PublicKey
}

// parseKEMRequest binds an exact flag and point format to the listed identity
// and validates the request before any private operation.
func parseKEMRequest(pub *kemPublicKey, data []byte, flags agent.SignatureFlags) (kemRequest, error) {
	want, peerSize := SignatureFlagMLKEM768, 0
	var curve ecdh.Curve
	if pub.classical != nil {
		curve = pub.classical.Curve()
		switch curve {
		case ecdh.P256():
			want, peerSize = SignatureFlagMLKEM768P256, p256PublicKeySize
		case ecdh.P384():
			want, peerSize = SignatureFlagMLKEM768P384, p384PublicKeySize
		case ecdh.X25519():
			want, peerSize = SignatureFlagMLKEM768X25519, x25519Size
		default:
			return kemRequest{}, errors.New("unsupported hybrid KEM curve")
		}
	}
	if flags != want {
		return kemRequest{}, fmt.Errorf("decapsulation flag does not match %s", pub.Type())
	}
	if len(data) != mlkem.CiphertextSize768+peerSize {
		return kemRequest{}, fmt.Errorf("invalid %s ciphertext length %d", pub.Type(), len(data))
	}
	req := kemRequest{ciphertext: data[:mlkem.CiphertextSize768]}
	if curve != nil {
		peer, err := parseECDHPeer(curve, data[mlkem.CiphertextSize768:])
		if err != nil {
			return kemRequest{}, err
		}
		req.peer = peer
	}
	return req, nil
}

// decapsulateKEM returns one SSH string per raw shared secret. The request
// must come from parseKEMRequest; hybrid ECDH runs before software unlock.
func decapsulateKEM(pub *kemPublicKey, pq interface{ Decapsulate([]byte) ([]byte, error) }, classical ecdhKeyAgreement, req kemRequest) (*ssh.Signature, error) {
	if pq == nil {
		return nil, errors.New("missing ML-KEM-768 private key")
	}

	var classicalSecret []byte
	if pub.classical != nil {
		curve := pub.classical.Curve()
		name, secretSize := "X25519", x25519Size
		switch curve {
		case ecdh.P256():
			name = "P-256"
		case ecdh.P384():
			name, secretSize = "P-384", p384SharedSecretSize
		}
		if classical == nil {
			return nil, fmt.Errorf("missing %s private key", name)
		}
		var err error
		classicalSecret, err = classical.ECDH(req.peer)
		if err != nil {
			return nil, fmt.Errorf("%s agreement failed: %w", name, err)
		}
		defer clear(classicalSecret)
		if len(classicalSecret) != secretSize {
			return nil, fmt.Errorf("invalid %s shared secret length %d", name, len(classicalSecret))
		}
		if curve == ecdh.X25519() {
			var zero [x25519Size]byte
			if subtle.ConstantTimeCompare(classicalSecret, zero[:]) == 1 {
				return nil, errors.New("invalid all-zero X25519 shared secret")
			}
		}
	}

	pqSecret, err := pq.Decapsulate(req.ciphertext)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 decapsulation failed: %w", err)
	}
	defer clear(pqSecret)
	if len(pqSecret) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("invalid ML-KEM-768 shared secret length %d", len(pqSecret))
	}

	blob := make([]byte, 0, 4+mlkem.SharedKeySize+4+len(classicalSecret))
	blob = binary.BigEndian.AppendUint32(blob, mlkem.SharedKeySize)
	blob = append(blob, pqSecret...)
	if classicalSecret != nil {
		blob = binary.BigEndian.AppendUint32(blob, uint32(len(classicalSecret)))
		blob = append(blob, classicalSecret...)
	}
	return &ssh.Signature{Format: pub.Type(), Blob: blob}, nil
}
