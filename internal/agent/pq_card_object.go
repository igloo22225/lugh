package agent

import "errors"

var errCardPQObjectReadRequired = errors.New(msgCardPQObjectReadRequired)

// The piv-go fork provides these interfaces. Reads do not select an applet or
// change the PIN state.
type pqObjectReader interface {
	ReadObject(uint32) ([]byte, error)
}

type pqObjectCard interface {
	pqObjectReader
	WriteObject([]byte, uint32, []byte) error
}

const (
	apduStatusPINRequired             uint16 = 0x6982
	apduStatusConditionsNotSatisfied  uint16 = 0x6985
	apduStatusFunctionNotSupported    uint16 = 0x6A81
	apduStatusInstructionNotSupported uint16 = 0x6D00
)

func apduStatus(err error) (uint16, bool) {
	var status interface{ Status() uint16 }
	if !errors.As(err, &status) {
		return 0, false
	}
	return status.Status(), true
}

func cardPQPINRequired(err error) bool {
	status, ok := apduStatus(err)
	return ok && status == apduStatusPINRequired
}

func isConditionsNotSatisfied(err error) bool {
	status, ok := apduStatus(err)
	return ok && status == apduStatusConditionsNotSatisfied
}
