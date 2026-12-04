package main

import (
	"crypto"
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"
)

var errCardPQObjectReadRequired = errors.New("on-card PQ storage requires PIV object support; rebuild with make")

func boundPQIndex(yk runtimeToken, slots []slotConfig) (*pqIndex, error) {
	serial, err := yk.Serial()
	if err != nil {
		return nil, fmt.Errorf("read YubiKey serial for PQ enrollment: %w", err)
	}
	return readAndValidateSplit(yk, serial, slots)
}

func (a *Agent) publicKey() (ssh.PublicKey, *pqIndex, error) {
	if !a.slotConfig.isSplit() {
		key, err := configuredPublicKey(a.yks.yk, a.slotConfig)
		return key, nil, err
	}
	// Serial is captured when this connection is opened. Serial() reselects
	// PIV on older cards, clearing the session's PIN authorization.
	f, err := readAndValidateSplit(a.yks.yk, a.yks.serial, a.yks.slots)
	if err != nil {
		return nil, nil, err
	}
	r, err := a.slotConfig.pqRecord(f)
	if err != nil {
		return nil, nil, err
	}
	key, err := r.publicKey()
	return key, f, err
}

// withPQSeed keeps neither the Iris key nor the seed in the session.
// Hybrid callers reach this only after the classical operation.
func (a *Agent) withPQSeed(f *pqIndex, r *pqRecord, use func([]byte) error) error {
	// f and r are from the already validated public binding for this
	// request. Do not repeat card metadata operations after the touch.
	if f.Serial != a.yks.serial {
		return errors.New("invalid on-card PQ unlock request")
	}
	card, ok := a.yks.yk.(pqObjectReader)
	if !ok {
		return errCardPQObjectReadRequired
	}
	read := func() ([]byte, error) {
		key, err := readCardPQKey(card)
		defer clear(key)
		if err != nil {
			return nil, err
		}
		return openCardPQRecord(card, key, a.yks.serial, r)
	}
	seed, err := read()
	if err != nil && a.slotConfig.isPureSoftwareKEM() && cardPQPINRequired(err) {
		clear(seed)
		// The encrypted record is public. Reject a missing or malformed
		// record before asking for a PIN to read the protected Iris key.
		if err := preflightCardPQRecord(card, r.Slot, r); err != nil {
			return err
		}
		verifier, ok := a.yks.yk.(interface{ VerifyPIN(string) error })
		if !ok {
			return errors.New("on-card pure ML-KEM requires PIV PIN verification")
		}
		pin, promptErr := a.yks.promptPIN()
		if promptErr != nil {
			return fmt.Errorf("prompting for YubiKey PIN: %w", promptErr)
		}
		if verifyErr := verifier.VerifyPIN(pin); verifyErr != nil {
			return fmt.Errorf("verifying YubiKey PIN: %w", verifyErr)
		}
		seed, err = read()
	}
	defer clear(seed)
	if err != nil {
		return err
	}
	return use(seed)
}

type lazyPQSigner struct {
	a   *Agent
	f   *pqIndex
	r   *pqRecord
	pub *mldsa.PublicKey
}

func (s *lazyPQSigner) Public() crypto.PublicKey { return s.pub }

func (s *lazyPQSigner) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) (sig []byte, err error) {
	err = s.a.withPQSeed(s.f, s.r, func(seed []byte) error {
		key, err := mldsa.NewPrivateKey(s.pub.Parameters(), seed)
		if err != nil {
			return err
		}
		sig, err = key.Sign(rand, message, opts)
		return err
	})
	return sig, err
}

type lazyPQDecapsulator struct {
	a *Agent
	f *pqIndex
	r *pqRecord
}

func (d *lazyPQDecapsulator) Decapsulate(ciphertext []byte) (secret []byte, err error) {
	err = d.a.withPQSeed(d.f, d.r, func(seed []byte) error {
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return err
		}
		secret, err = key.Decapsulate(ciphertext)
		return err
	})
	return secret, err
}
