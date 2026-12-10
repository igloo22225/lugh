package agent

import (
	"crypto"
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"fmt"
	"io"
)

func boundPQIndex(yk runtimeToken, slots []slotConfig) (*pqIndex, error) {
	serial, err := yk.Serial()
	if err != nil {
		return nil, fmt.Errorf(daemonReadPQSerialFailed, err)
	}
	return readAndValidateSplit(yk, serial, slots)
}

// withPQSeed keeps neither the Iris key nor the seed in the session.
// Hybrid callers reach this only after the classical operation.
// use scopes plaintext seed lifetime so buffers are always cleared on return.
func (a *Agent) withPQSeed(index *pqIndex, record *pqRecord, sealed bool, use func([]byte) error) error {
	// index and record are from the already validated public binding for this
	// request. Do not repeat card metadata operations after the touch.
	if index.Serial != a.session.serial {
		return errors.New(daemonInvalidPQUnlock)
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
