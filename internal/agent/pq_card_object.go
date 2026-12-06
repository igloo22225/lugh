package agent

import "errors"

var errCardPQObjectReadRequired = errors.New("on-card PQ storage requires PIV object support; rebuild with make")

// These optional interfaces are provided by the PIV object overlay. In
// particular, reads do not select an applet or change the PIN state.
type pqObjectReader interface {
	ReadObject(uint32) ([]byte, error)
}

type pqObjectCard interface {
	pqObjectReader
	WriteObject([]byte, uint32, []byte) error
}

func cardPQPINRequired(err error) bool {
	var status interface{ Status() uint16 }
	return errors.As(err, &status) && status.Status() == 0x6982
}
