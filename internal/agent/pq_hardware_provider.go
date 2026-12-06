//go:build pivpqc

package agent

import (
	"crypto"
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"fmt"
	"io"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

const hardwarePQEnabled = true

const (
	algorithmMLDSA44  = piv.AlgorithmMLDSA44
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
	if !validPQPINPolicy(pq.PINPolicy) || pq.PINPolicy != classical.PINPolicy ||
		!validPQTouchPolicy(pq.TouchPolicy) || classical.TouchPolicy != piv.TouchPolicyNever {
		return nil, errors.New("paired keys require matching PIN policies (never, once, or always), a valid PQ touch policy, and classical touch-never")
	}
	if sc.Purpose == PurposeSignature {
		pqKey, ok := pq.PublicKey.(*mldsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("PQ slot %s must contain an ML-DSA key", sc.Slot)
		}
		pub, err := pqwire.NewCompositePublicKey(pqKey, classical.PublicKey)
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
	return pqwire.NewKEMPublicKey(pqKey, classicalKey)
}

// hardwarePairPrompt shares an always-required PIN only within one operation.
func hardwarePairPrompt(a *Agent, pinPolicy piv.PINPolicy) (func() (string, error), func()) {
	if pinPolicy != piv.PINPolicyAlways {
		return nil, func() {}
	}
	var cached []byte
	return func() (string, error) {
		if cached == nil {
			pin, err := a.getPIN()
			if err != nil {
				return "", err
			}
			cached = []byte(pin)
		}
		return string(cached), nil
	}, func() {
		clear(cached)
		cached = nil
	}
}

type hardwareCompositeSigner struct {
	ssh.AlgorithmSigner
	cleanup func()
}

func (s *hardwareCompositeSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(rand, data, s.PublicKey().Type())
}

func (s *hardwareCompositeSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	defer s.cleanup()
	return s.AlgorithmSigner.SignWithAlgorithm(rand, data, algorithm)
}

func (a *Agent) hardwareSigner(public *pqwire.CompositePublicKey) (ssh.AlgorithmSigner, error) {
	info, err := a.session.token.KeyInfo(a.slotConfig.Slot)
	if err != nil {
		return nil, fmt.Errorf("PQ slot %s: %w", a.slotConfig.Slot, err)
	}
	prompt, cleanup := hardwarePairPrompt(a, info.PINPolicy)
	pq, err := a.privateKeyWithPolicy(a.slotConfig.Slot, public.PQ(), info.PINPolicy, prompt)
	if err != nil {
		cleanup()
		return nil, err
	}
	classical, err := a.privateKeyWithPolicy(a.slotConfig.PairedSlot, public.Classical(), info.PINPolicy, prompt)
	if err != nil {
		cleanup()
		return nil, err
	}
	signer, err := pqwire.NewCompositeSigner(public, pq, classical)
	if err != nil {
		cleanup()
		return nil, err
	}
	return &hardwareCompositeSigner{AlgorithmSigner: signer, cleanup: cleanup}, nil
}

func (a *Agent) hardwareDecapsulate(public *pqwire.KEMPublicKey, req pqwire.KEMRequest) (*ssh.Signature, error) {
	info, err := a.session.token.KeyInfo(a.slotConfig.Slot)
	if err != nil {
		return nil, fmt.Errorf("PQ slot %s: %w", a.slotConfig.Slot, err)
	}
	if !validPQPINPolicy(info.PINPolicy) || !validPQTouchPolicy(info.TouchPolicy) {
		return nil, fmt.Errorf("PQ slot %s has an unsupported PIN or touch policy", a.slotConfig.Slot)
	}
	var prompt func() (string, error)
	if info.PINPolicy == piv.PINPolicyAlways {
		var cleanup func()
		prompt, cleanup = hardwarePairPrompt(a, info.PINPolicy)
		defer cleanup()
	}
	pq, err := a.privateKeyWithPolicy(a.slotConfig.Slot, public.PQ(), info.PINPolicy, prompt)
	if err != nil {
		return nil, err
	}
	decapsulator, ok := pq.(crypto.Decapsulator)
	if !ok {
		return nil, errors.New("PIV key does not support ML-KEM decapsulation")
	}
	agreement, err := a.pivECDHWithPolicy(a.slotConfig.PairedSlot, public.Classical(), info.PINPolicy, prompt)
	if err != nil {
		return nil, err
	}
	return pqwire.DecapsulateKEM(public, decapsulator, agreement, req)
}
