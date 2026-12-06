package agent

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
)

func pivKEMPublicKey(pub crypto.PublicKey) (*ecdh.PublicKey, error) {
	switch pub := pub.(type) {
	case *ecdsa.PublicKey:
		if pub == nil || pub.Curve != elliptic.P384() || pub.X == nil || pub.Y == nil {
			return nil, errors.New("PIV KEM requires a P-384 public key")
		}
		key, err := pub.ECDH()
		if err != nil {
			return nil, fmt.Errorf("invalid PIV EC public key: %w", err)
		}
		return key, nil
	case *ecdh.PublicKey:
		if pub == nil || (pub.Curve() != ecdh.X25519() && pub.Curve() != ecdh.P384()) {
			return nil, errors.New("PIV KEM requires an X25519 or P-384 public key")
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
	default:
		return ecdh.X25519()
	}
}
