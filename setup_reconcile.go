package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
)

// A software-only identity owns record zero and no PIV slot; older pins
// may have used a physical slot as a label.
type setupIdentity struct {
	pure bool
	slot uint32
}

func setupIdentityOf(sc slotConfig) setupIdentity {
	if sc.isPureSoftwareKEM() {
		return setupIdentity{pure: true}
	}
	return setupIdentity{slot: sc.Slot.Key}
}

// checkSetupLayout checks the merged layout, not just each input layout: a
// selected slot can otherwise strand an old pair or claim an existing socket.
func checkSetupLayout(slots []slotConfig) error {
	ids := make(map[setupIdentity]bool, len(slots))
	sockets := make(map[string]bool, len(slots))
	physical := make(map[uint32]slotConfig, len(slots))
	for _, sc := range slots {
		id := setupIdentityOf(sc)
		if ids[id] {
			return fmt.Errorf("identity for slot %s is configured more than once", slotDisplayName(sc))
		}
		ids[id] = true
		if !id.pure {
			physical[sc.Slot.Key] = sc
		}
		if !sc.componentOnly() {
			if sockets[sc.Name] {
				return fmt.Errorf("socket %q is configured more than once", sc.Name)
			}
			sockets[sc.Name] = true
		}
	}
	for _, sc := range slots {
		if !sc.isPaired() {
			continue
		}
		peer, ok := physical[sc.PairedSlot.Key]
		if sc.isSplit() || !ok || peer.isSplit() || peer.PairedSlot.Key != sc.Slot.Key ||
			(sc.PostQuantum != PostQuantumPQ && sc.PostQuantum != PostQuantumClassical) ||
			(peer.PostQuantum != PostQuantumPQ && peer.PostQuantum != PostQuantumClassical) ||
			peer.PostQuantum == sc.PostQuantum || peer.Purpose != sc.Purpose || peer.KEMCurve != sc.KEMCurve ||
			peer.SignatureAlgorithm != sc.SignatureAlgorithm {
			return fmt.Errorf("slot %s requires a reciprocal, complementary pair", slotDisplayName(sc))
		}
	}
	return nil
}

func setupPublicAlgorithm(pub crypto.PublicKey) piv.Algorithm {
	switch p := pub.(type) {
	case ed25519.PublicKey:
		if len(p) == ed25519.PublicKeySize {
			return piv.AlgorithmEd25519
		}
	case *ecdsa.PublicKey:
		if p != nil && p.X != nil && p.Y != nil && p.Curve != nil && p.Curve.IsOnCurve(p.X, p.Y) {
			switch p.Curve {
			case elliptic.P256():
				return piv.AlgorithmEC256
			case elliptic.P384():
				return piv.AlgorithmEC384
			}
		}
	case *ecdh.PublicKey:
		if p != nil {
			switch p.Curve() {
			case ecdh.X25519():
				return piv.AlgorithmX25519
			case ecdh.P256():
				return piv.AlgorithmEC256
			case ecdh.P384():
				return piv.AlgorithmEC384
			}
		}
	case *mldsa.PublicKey:
		if p != nil && *p != (mldsa.PublicKey{}) {
			switch p.Parameters() {
			case mldsa.MLDSA44():
				return algorithmMLDSA44
			case mldsa.MLDSA65():
				return algorithmMLDSA65
			case mldsa.MLDSA87():
				return algorithmMLDSA87
			}
		}
	case *mlkem.EncapsulationKey768:
		if p != nil && *p != (mlkem.EncapsulationKey768{}) {
			return algorithmMLKEM768
		}
	}
	return 0
}

func setupRecordClassical(r *pqRecord) (crypto.PublicKey, error) {
	pub, err := r.publicKey()
	if err != nil {
		return nil, err
	}
	switch p := pub.(type) {
	case *compositePublicKey:
		return p.classical, nil
	case *kemPublicKey:
		return p.classical, nil
	default:
		return nil, errors.New("unsupported PQ record")
	}
}
