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
		key, err := configuredPublicKey(a.session.token, a.slotConfig)
		return key, nil, err
	}
	// Serial is captured when this connection is opened. Serial() reselects
	// PIV on older cards, clearing the session's PIN authorization.
	index, err := readAndValidateSplit(a.session.token, a.session.serial, a.session.slots)
	if err != nil {
		return nil, nil, err
	}
	record, err := a.slotConfig.pqRecord(index)
	if err != nil {
		return nil, nil, err
	}
	key, err := record.publicKey()
	return key, index, err
}

// withPQSeed keeps neither the Iris key nor the seed in the session.
// Hybrid callers reach this only after the classical operation.
func (a *Agent) withPQSeed(index *pqIndex, record *pqRecord, sealed bool, use func([]byte) error) error {
	// index and record are from the already validated public binding for this
	// request. Do not repeat card metadata operations after the touch.
	if index.Serial != a.session.serial {
		return errors.New("invalid on-card PQ unlock request")
	}
	card, ok := a.session.token.(pqObjectReader)
	if !ok {
		return errCardPQObjectReadRequired
	}
	var err error
	var key []byte
	if sealed {
		key, err = readCardPQKey(card)
		defer clear(key)
		if err != nil {
			return err
		}
	}
	seed, err := openCardPQRecord(card, key, record, sealed)
	defer clear(seed)
	if err != nil {
		return err
	}
	return use(seed)
}

type lazyPQSigner struct {
	agent     *Agent
	index     *pqIndex
	record    *pqRecord
	publicKey *mldsa.PublicKey
	sealed    bool
}

func (s *lazyPQSigner) Public() crypto.PublicKey { return s.publicKey }

func (s *lazyPQSigner) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) (sig []byte, err error) {
	err = s.agent.withPQSeed(s.index, s.record, s.sealed, func(seed []byte) error {
		key, err := mldsa.NewPrivateKey(s.publicKey.Parameters(), seed)
		if err != nil {
			return err
		}
		sig, err = key.Sign(rand, message, opts)
		return err
	})
	return sig, err
}

type lazyPQDecapsulator struct {
	agent  *Agent
	index  *pqIndex
	record *pqRecord
	sealed bool
}

func (d *lazyPQDecapsulator) Decapsulate(ciphertext []byte) (secret []byte, err error) {
	err = d.agent.withPQSeed(d.index, d.record, d.sealed, func(seed []byte) error {
		key, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return err
		}
		secret, err = key.Decapsulate(ciphertext)
		return err
	})
	return secret, err
}
