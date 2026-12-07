package agent

import (
	"bytes"
	"errors"
	"fmt"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
)

// Only setup replaces its connection. The PIN is retained for this command
// on firmware that can lose the session when deleting an enrollment object.
type setupCard struct {
	*piv.YubiKey
	reader string
	serial uint32
	pin    []byte
}

func (c *setupCard) rememberPIN(pin []byte) {
	if needsManifestBackup(c) {
		c.pin = bytes.Clone(pin)
	}
}

func (c *setupCard) Close() error {
	clear(c.pin)
	if c.YubiKey == nil {
		return nil
	}
	err := c.YubiKey.Close()
	c.YubiKey = nil
	return err
}

const pcscNotTransacted = 0x80100016

func hasPCSCCode(err error, codes ...uint32) bool {
	var coded interface{ PCSCCode() uint32 }
	if !errors.As(err, &coded) {
		return false
	}
	for _, code := range codes {
		if coded.PCSCCode() == code {
			return true
		}
	}
	return false
}

func (c *setupCard) reopenAfterDelete() error {
	const (
		noSmartCard       = 0x8010000c
		unknownReader     = 0x80100009
		readerUnavailable = 0x80100017
		removedCard       = 0x80100069
	)
	_ = c.YubiKey.Close() // The transaction may already be gone.
	c.YubiKey = nil
	deadline := time.Now().Add(10 * time.Second)
	// The 5.2.4 reader can briefly report its old state before disappearing.
	time.Sleep(2 * time.Second)
	for {
		yk, err := piv.Open(c.reader)
		if err == nil {
			serial, err := yk.Serial()
			if err == nil && serial != c.serial {
				err = errors.New("YubiKey changed while reopening PIV")
			}
			if err == nil {
				err = yk.VerifyPIN(string(c.pin))
			}
			if err != nil {
				yk.Close()
				return err
			}
			c.YubiKey = yk
			return nil
		}
		if !hasPCSCCode(err, noSmartCard, unknownReader, pcscNotTransacted, readerUnavailable, removedCard) ||
			time.Until(deadline) < 250*time.Millisecond {
			return fmt.Errorf("reopening PIV after deleting an enrollment object: %w", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (c *setupCard) writeManifestObject(key []byte, tag uint32, data []byte) error {
	if needsManifestBackup(c) {
		old, err := c.ReadObject(tag)
		if err == nil {
			if bytes.Equal(old, data) {
				return nil
			}
			if err := c.DeleteObject(key, tag); err != nil {
				if !hasPCSCCode(err, pcscNotTransacted) {
					return err
				}
				if err := c.reopenAfterDelete(); err != nil {
					return err
				}
			}
			if _, err := c.ReadObject(tag); err == nil {
				return errors.New("deleted enrollment object is still present")
			} else if !errors.Is(err, piv.ErrNotFound) {
				return err
			}
		} else if !errors.Is(err, piv.ErrNotFound) {
			return err
		}
	}
	return c.WriteObject(key, tag, data)
}
