//go:build !pivpqc

package agent

import (
	"errors"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
)

const hardwarePQEnabled = false

// Sentinels allow shared setup code to identify unavailable PQ algorithms.
const (
	algorithmMLDSA44 piv.Algorithm = -1 - iota
	algorithmMLDSA87
	algorithmMLKEM768
)

var errHardwareBuildRequired = errors.New(msgHardwareBuildRequired)

func freshHardwareSigningSlots() []slotConfig { return nil }

func hardwarePairedPublicKey(runtimeToken, slotConfig) (ssh.PublicKey, error) {
	return nil, errHardwareBuildRequired
}

func (*Agent) hardwareSigner(*pqwire.CompositePublicKey) (ssh.AlgorithmSigner, error) {
	return nil, errHardwareBuildRequired
}

func (*Agent) hardwareDecapsulate(*pqwire.KEMPublicKey, pqwire.KEMRequest) (*ssh.Signature, error) {
	return nil, errHardwareBuildRequired
}
