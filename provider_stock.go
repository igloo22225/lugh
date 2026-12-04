//go:build !pivpqc

package main

import (
	"errors"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

const hardwarePQEnabled = false

// Selectors for CLI parsing in the stock build. Only the explicit pure
// software KEM selection can pass preflight; none is sent to stock piv-go.
const (
	algorithmMLDSA44 piv.Algorithm = -1 - iota
	algorithmMLDSA65
	algorithmMLDSA87
	algorithmMLKEM768
)

var errHardwareBuildRequired = errors.New("on-token PQ requires the optional hardware-enabled build")

func freshHardwareSigningSlots() []slotConfig { return nil }

func hardwarePairedPublicKey(runtimeToken, slotConfig) (ssh.PublicKey, error) {
	return nil, errHardwareBuildRequired
}

func (*Agent) hardwareSigner(*compositePublicKey) (ssh.AlgorithmSigner, error) {
	return nil, errHardwareBuildRequired
}

func (*Agent) hardwareDecapsulate(*kemPublicKey, kemRequest) (*ssh.Signature, error) {
	return nil, errHardwareBuildRequired
}
