//go:build pivpqc

package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

const hardwarePQEnabled = true

const (
	algorithmMLDSA44  = piv.AlgorithmMLDSA44
	algorithmMLDSA65  = piv.AlgorithmMLDSA65
	algorithmMLDSA87  = piv.AlgorithmMLDSA87
	algorithmMLKEM768 = piv.AlgorithmMLKEM768
)

var errHardwareBuildRequired = errors.New("on-token PQ requires the optional hardware-enabled build")

func freshHardwareSigningSlots() []slotConfig {
	return []slotConfig{
		{Slot: piv.SlotSignature, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumPQ, PairedSlot: piv.SlotAuthentication},
		{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumClassical, PairedSlot: piv.SlotSignature},
	}
}

func hardwarePairedPublicKey(yk runtimeToken, sc slotConfig) (ssh.PublicKey, error) {
	if sc.componentOnly() {
		sc.Slot, sc.PairedSlot = sc.PairedSlot, sc.Slot
	}
	pq, err := yk.KeyInfo(sc.Slot)
	if err != nil {
		return nil, fmt.Errorf("PQ slot %s: %w", sc.Slot, err)
	}
	classical, err := yk.KeyInfo(sc.PairedSlot)
	if err != nil {
		return nil, fmt.Errorf("classical slot %s: %w", sc.PairedSlot, err)
	}
	if pq.PINPolicy != piv.PINPolicyOnce || classical.PINPolicy != piv.PINPolicyOnce ||
		pq.TouchPolicy != piv.TouchPolicyAlways || classical.TouchPolicy != piv.TouchPolicyNever {
		return nil, errors.New("paired keys require PIN-once on both slots, PQ touch-always, and classical touch-never")
	}
	if sc.Purpose == PurposeSignature {
		pqKey, ok := pq.PublicKey.(*mldsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("PQ slot %s must contain an ML-DSA key", sc.Slot)
		}
		pub, err := newCompositePublicKey(pqKey, classical.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("signing slots %s and %s: %w", sc.Slot, sc.PairedSlot, err)
		}
		if want := sc.signatureSuite(); pub.Type() != want {
			return nil, fmt.Errorf("signing slots %s and %s must use %s", sc.Slot, sc.PairedSlot, want)
		}
		return pub, nil
	}
	pqKey, ok := pq.PublicKey.(*mlkem.EncapsulationKey768)
	if !ok {
		return nil, fmt.Errorf("PQ slot %s must contain ML-KEM-768", sc.Slot)
	}
	classicalKey, err := pivKEMPublicKey(classical.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("classical slot %s: %w", sc.PairedSlot, err)
	}
	if want := sc.kemClassicalCurve(); classicalKey.Curve() != want {
		return nil, fmt.Errorf("classical slot %s must contain %s", sc.PairedSlot, want)
	}
	return newKEMPublicKey(pqKey, classicalKey)
}

func (a *Agent) hardwareSigner(public *compositePublicKey) (ssh.AlgorithmSigner, error) {
	pq, err := a.privateKey(a.slotConfig.Slot, public.pq)
	if err != nil {
		return nil, err
	}
	classical, err := a.privateKey(a.slotConfig.PairedSlot, public.classical)
	if err != nil {
		return nil, err
	}
	return newCompositeSigner(public, pq, classical)
}

func (a *Agent) hardwareDecapsulate(public *kemPublicKey, req kemRequest) (*ssh.Signature, error) {
	pq, err := a.privateKey(a.slotConfig.Slot, public.pq)
	if err != nil {
		return nil, err
	}
	decapsulator, ok := pq.(crypto.Decapsulator)
	if !ok {
		return nil, errors.New("PIV key does not support ML-KEM decapsulation")
	}
	var agreement ecdhKeyAgreement
	if public.classical != nil {
		agreement, err = a.pivECDH(a.slotConfig.PairedSlot, public.classical)
		if err != nil {
			return nil, err
		}
	}
	return decapsulateKEM(public, decapsulator, agreement, req)
}
