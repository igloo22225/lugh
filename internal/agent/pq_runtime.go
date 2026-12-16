package agent

import "golang.org/x/crypto/ssh"

func (a *Agent) publicKey() (ssh.PublicKey, *pqIndex, error) {
	if a.slotConfig.isClassicalP384() {
		key, err := verifyClassicalP384Slot(a.session.token, a.session.serial, a.slotConfig, nil)
		return key, nil, err
	}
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
