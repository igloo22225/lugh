//go:build pivpqc

package agent

import (
	"crypto"
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
)

const hardwarePQEnabled = true

const (
	algorithmMLDSA44  = piv.AlgorithmMLDSA44
	algorithmMLDSA87  = piv.AlgorithmMLDSA87
	algorithmMLKEM768 = piv.AlgorithmMLKEM768
)

var errHardwareBuildRequired = errors.New(msgHardwareBuildRequired)

func freshHardwareSigningSlots() []slotConfig {
	return []slotConfig{
		{Slot: piv.SlotSignature, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumPQ, PairedSlot: piv.SlotAuthentication},
		{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "hardware", PostQuantum: PostQuantumClassical, PairedSlot: piv.SlotSignature},
	}
}

func hardwarePairedPublicKeyInfo(yk runtimeToken, sc slotConfig) (ssh.PublicKey, piv.KeyInfo, error) {
	if sc.componentOnly() {
		sc.Slot, sc.PairedSlot = sc.PairedSlot, sc.Slot
	}
	pq, err := yk.KeyInfo(sc.Slot)
	if err != nil {
		return nil, piv.KeyInfo{}, fmt.Errorf(hardwarePQSlotError, sc.Slot, err)
	}
	classical, err := yk.KeyInfo(sc.PairedSlot)
	if err != nil {
		return nil, piv.KeyInfo{}, fmt.Errorf(msgClassicalSlotError, sc.PairedSlot, err)
	}
	if !validPQPINPolicy(pq.PINPolicy) || pq.PINPolicy != classical.PINPolicy ||
		!validPQTouchPolicy(pq.TouchPolicy) || classical.TouchPolicy != piv.TouchPolicyNever {
		return nil, piv.KeyInfo{}, errors.New(hardwarePairPolicyMismatch)
	}
	if sc.Purpose == PurposeSignature {
		pqKey, ok := pq.PublicKey.(*mldsa.PublicKey)
		if !ok {
			return nil, piv.KeyInfo{}, fmt.Errorf(hardwareSlotNeedsMLDSA, sc.Slot)
		}
		pub, err := pqwire.NewCompositePublicKey(pqKey, classical.PublicKey)
		if err != nil {
			return nil, piv.KeyInfo{}, fmt.Errorf(hardwareSigningSlotsError, sc.Slot, sc.PairedSlot, err)
		}
		if want := sc.signatureSuite(); pub.Type() != want {
			return nil, piv.KeyInfo{}, fmt.Errorf(hardwareSigningSuiteMismatch, sc.Slot, sc.PairedSlot, want)
		}
		return pub, pq, nil
	}
	pqKey, ok := pq.PublicKey.(*mlkem.EncapsulationKey768)
	if !ok {
		return nil, piv.KeyInfo{}, fmt.Errorf(hardwareSlotNeedsMLKEM, sc.Slot)
	}
	classicalKey, err := pivKEMPublicKey(classical.PublicKey)
	if err != nil {
		return nil, piv.KeyInfo{}, fmt.Errorf(msgClassicalSlotError, sc.PairedSlot, err)
	}
	if want := sc.kemClassicalCurve(); classicalKey.Curve() != want {
		return nil, piv.KeyInfo{}, fmt.Errorf(hardwareClassicalCurveMismatch, sc.PairedSlot, want)
	}
	pub, err := pqwire.NewKEMPublicKey(pqKey, classicalKey)
	return pub, pq, err
}

// hardwarePairPrompt shares an always-required PIN only within one operation.
func (k *runtimeKey) hardwarePairPrompt(pinPolicy piv.PINPolicy) func() (string, error) {
	if pinPolicy != piv.PINPolicyAlways {
		return nil
	}
	return func() (string, error) {
		if k.pairedPIN != nil {
			return string(k.pairedPIN), nil
		}
		pin, err := k.getPIN()
		if err == nil {
			k.pairedPIN = []byte(pin)
		}
		return pin, err
	}
}

func (k *runtimeKey) hardwareSigner(public *pqwire.CompositePublicKey, pinPolicy piv.PINPolicy) (ssh.AlgorithmSigner, error) {
	prompt := k.hardwarePairPrompt(pinPolicy)
	pq, err := k.privateKeyWithPolicy(k.slotConfig.Slot, public.PQ(), pinPolicy, prompt)
	if err != nil {
		return nil, err
	}
	classical, err := k.privateKeyWithPolicy(k.slotConfig.PairedSlot, public.Classical(), pinPolicy, prompt)
	if err != nil {
		return nil, err
	}
	return pqwire.NewCompositeSigner(public, pq, classical)
}

func (k *runtimeKey) hardwareDecapsulateWithPolicy(public *pqwire.KEMPublicKey, req pqwire.KEMRequest, pinPolicy piv.PINPolicy) (*ssh.Signature, error) {
	prompt := k.hardwarePairPrompt(pinPolicy)
	pq, err := k.privateKeyWithPolicy(k.slotConfig.Slot, public.PQ(), pinPolicy, prompt)
	if err != nil {
		return nil, err
	}
	decapsulator, ok := pq.(crypto.Decapsulator)
	if !ok {
		return nil, errors.New(hardwareNoDecapsulation)
	}
	agreement, err := k.pivECDHWithPolicy(k.slotConfig.PairedSlot, public.Classical(), pinPolicy, prompt)
	if err != nil {
		return nil, err
	}
	return pqwire.DecapsulateKEM(public, decapsulator, agreement, req)
}
