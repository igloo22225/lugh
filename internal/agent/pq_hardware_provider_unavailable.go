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

func hardwarePairedPublicKeyInfo(runtimeToken, slotConfig) (ssh.PublicKey, piv.KeyInfo, error) {
	return nil, piv.KeyInfo{}, errHardwareBuildRequired
}

func (*runtimeKey) hardwareSigner(*pqwire.CompositePublicKey, piv.PINPolicy) (ssh.AlgorithmSigner, error) {
	return nil, errHardwareBuildRequired
}

func (*runtimeKey) hardwareDecapsulateWithPolicy(*pqwire.KEMPublicKey, pqwire.KEMRequest, piv.PINPolicy) (*ssh.Signature, error) {
	return nil, errHardwareBuildRequired
}
