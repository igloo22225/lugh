package main

import (
	"bytes"
	"fmt"

	"github.com/go-piv/piv-go/v2/piv"
)

func tokenSupportsNativePQ(v piv.Version) bool { return v.Major >= 6 }

func hardwarePQCapable(v piv.Version) bool { return hardwarePQEnabled && tokenSupportsNativePQ(v) }

func verifyNativePQPin(yk runtimeToken, sc slotConfig, wire []byte) error {
	key, err := configuredPublicKey(yk, sc)
	if err != nil {
		return fmt.Errorf("checking saved on-token PQ identity %s: %w", slotDisplayName(sc), err)
	}
	if !bytes.Equal(key.Marshal(), wire) {
		return fmt.Errorf("saved on-token PQ identity %s has changed", slotDisplayName(sc))
	}
	return nil
}
