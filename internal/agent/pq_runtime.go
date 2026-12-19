package agent

import (
	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

// A runtimeKey and its live policies belong to just one agent request.
type runtimeKey struct {
	*Agent
	public      ssh.PublicKey
	index       *pqIndex
	record      *pqRecord
	info        piv.KeyInfo
	notifyTouch bool
	pairedPIN   []byte
}

func (k *runtimeKey) clearPairedPIN() {
	clear(k.pairedPIN)
	k.pairedPIN = nil
}

func (a *Agent) publicKey() (runtimeKey, error) {
	k := runtimeKey{Agent: a}
	s := a.session
	var err error
	switch {
	case a.slotConfig.isClassicalP384():
		k.public, k.info, err = verifyClassicalP384SlotInfo(s.token, s.serial, a.slotConfig, nil)
	case a.slotConfig.isSplit():
		// Serial() reselects PIV on older cards and clears PIN authorization.
		k.index, k.info, err = readAndValidateSplitSlot(s.token, s.serial, s.slots, a.slotConfig.Slot)
		if err != nil {
			return runtimeKey{}, err
		}
		k.record, err = a.slotConfig.pqRecord(k.index)
		if err == nil {
			k.public, err = k.record.publicKey()
		}
	default:
		k.public, k.info, err = configuredPublicKeyInfo(s.token, a.slotConfig)
	}
	return k, err
}
