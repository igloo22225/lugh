package agent

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/term"
)

// The card session stays exclusive except for bounded in-process reconnect
// during drain on affected firmware; no OS/pcscd reader repair is attempted.
// PIN memory is only needed to restore authorization after an older card's
// Serial/attestation calls or drain reconnect; it is never serialized.
type setupDevice struct {
	*piv.YubiKey
	objects *setupObjects
	pin     []byte
}

// Staged setup can need to verify the PIN again after reconnecting or after
// a pre-5.3 Serial/attestation call clears authorization.
func (c *setupDevice) rememberPIN(pin []byte) {
	if needsSetupObjectStaging(c.Version()) {
		clear(c.pin)
		c.pin = bytes.Clone(pin)
	}
}
func (c *setupDevice) Close() error {
	clear(c.pin)
	if c.YubiKey == nil {
		return nil
	}
	return c.YubiKey.Close()
}

const (
	drainReconnectTimeout  = 5 * time.Second
	drainReconnectInterval = 250 * time.Millisecond
)

func (c *setupDevice) reconnect(serial uint32, version piv.Version, tag uint32) error {
	if len(c.pin) == 0 {
		return errors.New(setupMsgPINRequiredForRecovery)
	}
	fmt.Fprintf(os.Stderr, setupMsgDrainReconnecting, tag)
	if c.YubiKey != nil {
		_ = c.YubiKey.Close()
		c.YubiKey = nil
	}
	deadline := time.Now().Add(drainReconnectTimeout)
	var lastErr error
	for {
		time.Sleep(drainReconnectInterval)
		yk, err := openYK()
		if err != nil {
			lastErr = err
		} else {
			gotSerial, err := yk.Serial()
			if err != nil {
				_ = yk.Close()
				lastErr = err
			} else if gotSerial != serial || yk.Version() != version {
				_ = yk.Close()
				return errors.New(setupMsgReconnectCardMismatch)
			} else if err := yk.VerifyPIN(string(c.pin)); err != nil {
				_ = yk.Close()
				return err
			} else {
				c.YubiKey = yk
				if c.objects != nil {
					c.objects.card = yk
				}
				return nil
			}
		}
		if !time.Now().Before(deadline) {
			return lastErr
		}
	}
}
func (c *setupDevice) verifyPIN() error {
	if len(c.pin) == 0 {
		return errors.New(setupMsgPINRequiredForRecovery)
	}
	return c.YubiKey.VerifyPIN(string(c.pin))
}

func (c *setupDevice) ReadObject(tag uint32) ([]byte, error) {
	if c.objects != nil {
		return c.objects.ReadObject(tag)
	}
	return c.YubiKey.ReadObject(tag)
}
func (c *setupDevice) WriteObject(mgmt []byte, tag uint32, data []byte) error {
	if c.objects != nil {
		return c.objects.WriteObject(mgmt, tag, data)
	}
	return c.YubiKey.WriteObject(mgmt, tag, data)
}
func (c *setupDevice) DeleteObject(mgmt []byte, tag uint32) error {
	if c.objects != nil {
		return c.objects.DeleteObject(mgmt, tag)
	}
	return c.YubiKey.DeleteObject(mgmt, tag)
}

func setupCertificateObject(cert *x509.Certificate) ([]byte, error) {
	b := cryptobyte.NewBuilder(nil)
	b.AddASN1(0x70, func(b *cryptobyte.Builder) { b.AddBytes(cert.Raw) })
	b.AddBytes([]byte{0x71, 1, 0, 0xfe, 0})
	return b.Bytes()
}

func parseSetupCertificate(data []byte) (*x509.Certificate, error) {
	s := cryptobyte.String(data)
	var der, info cryptobyte.String
	if !s.ReadASN1(&der, 0x70) || !s.ReadASN1(&info, 0x71) || len(info) != 1 {
		return nil, errors.New(setupMsgInvalidStagedCertificate)
	}
	if info[0]&1 != 0 {
		r, err := gzip.NewReader(bytes.NewReader(der))
		if err != nil {
			return nil, err
		}
		defer r.Close()
		der, err = io.ReadAll(io.LimitReader(r, 1<<20))
		if err != nil {
			return nil, err
		}
	}
	return x509.ParseCertificate(der)
}

func (c *setupDevice) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if c.objects != nil {
		return c.objects.Certificate(slot)
	}
	return c.YubiKey.Certificate(slot)
}
func (c *setupDevice) SetCertificate(mgmt []byte, slot piv.Slot, cert *x509.Certificate) error {
	if c.objects == nil {
		return c.YubiKey.SetCertificate(mgmt, slot, cert)
	}
	data, err := setupCertificateObject(cert)
	if err != nil {
		return err
	}
	return c.objects.WriteObject(mgmt, slot.Object, data)
}
func (c *setupDevice) DeleteCertificate(mgmt []byte, slot piv.Slot) error {
	if c.objects == nil {
		return c.YubiKey.DeleteCertificate(mgmt, slot)
	}
	return c.objects.DeleteObject(mgmt, slot.Object)
}

func finishSetupObjects(c *setupDevice, mgmt []byte) error {
	t := c.objects
	if err := c.verifyPIN(); err != nil {
		return err
	}
	if err := t.publish(mgmt); err != nil {
		return err
	}
	if err := t.validateKeys(c.YubiKey); err != nil {
		return err
	}
	if err := c.verifyPIN(); err != nil {
		return err
	}
	for tag, obj := range t.b.Objects {
		v, err := readSetupObject(c.YubiKey, tag)
		if err != nil {
			return err
		}
		match := v.equal(obj.Final)
		clear(v.Data)
		if !match {
			return fmt.Errorf(setupMsgFinalPhysicalObjectMismatch, tag)
		}
	}
	if err := t.validateObjects(); err != nil {
		return err
	}
	// These calls deliberately bypass the setup view, including certificates.
	pins, err := readEnrollmentPins(c.YubiKey, t.b.Serial)
	if err != nil {
		return err
	}
	slots, err := pins.configs()
	if err != nil {
		return err
	}
	if err := verifyPinnedToken(c.YubiKey, pins, slots); err != nil {
		return err
	}
	if len(pins.Records) != 0 {
		index, err := validatePinnedSplit(c.YubiKey, t.b.Serial, slots, pins)
		if err != nil {
			return err
		}
		if err := c.verifyPIN(); err != nil {
			return err
		}
		var key []byte
		defer func() { clear(key) }()
		for i := range index.Keys {
			r := &index.Keys[i]
			slot, _ := lookupSlotID(uint32(r.Slot))
			info, err := splitKeyInfo(c.YubiKey, t.b.Serial)(slot)
			if err != nil {
				return err
			}
			sealed := info.PINPolicy != piv.PINPolicyNever
			if sealed && key == nil {
				if err := c.verifyPIN(); err != nil {
					return err
				}
				key, err = readCardPQKey(c.YubiKey)
				if err != nil {
					return err
				}
			}
			seed, err := openCardPQRecord(c.YubiKey, key, r, sealed)
			clear(seed)
			if err != nil {
				return err
			}
		}
	}
	t.b.Phase = "complete"
	if err := t.save(); err != nil {
		return err
	}
	if err := removeSetupBackup(t.path); err != nil {
		return fmt.Errorf(setupMsgRecoveryRemoveFailed, err)
	}
	c.objects = nil
	return nil
}

func applyRecoverableSetup(c *setupDevice, s setupState, p setupReconciliation, mgmt []byte) (_ *pqIndex, err error) {
	t := c.objects
	defer func() {
		if err != nil {
			err = fmt.Errorf("%w\n%s", err, setupRecoveryInstruction(t.path))
		}
	}()
	if err := t.validateKeys(c.YubiKey); err != nil {
		return nil, err
	}
	if err := c.verifyPIN(); err != nil {
		return nil, err
	}
	if err := t.validateObjects(); err != nil {
		return nil, err
	}
	if err := t.reconcileIris(); err != nil {
		return nil, err
	}
	if err := t.reconcileIntent(); err != nil {
		return nil, err
	}
	reconnected := false
	if c.YubiKey != nil {
		t.reconnect = func(tag uint32) error {
			reconnected = true
			return c.reconnect(t.b.Serial, t.b.Firmware, tag)
		}
		defer func() { t.reconnect = nil }()
	}
	if err := t.drain(mgmt); err != nil {
		return nil, err
	}
	if reconnected {
		if err := t.validateKeys(c.YubiKey); err != nil {
			return nil, err
		}
		if err := c.verifyPIN(); err != nil {
			return nil, err
		}
	}
	if err := t.validateObjects(); err != nil {
		return nil, err
	}
	var index *pqIndex
	if t.b.Phase == "applying" {
		t.resetView()
		index, err = applySetupReconciliation(c, s, p, func() []byte { return mgmt }, func(setupSlot) crypto.PublicKey {
			panic("recoverable setup bypassed generation checkpoint")
		})
		if err != nil {
			return nil, err
		}
		if err := t.preparePublication(); err != nil {
			return nil, err
		}
	}
	if err := finishSetupObjects(c, mgmt); err != nil {
		return nil, err
	}
	return index, nil
}

// Called before slot selection or loading normal enrollment/configuration.
// Newer firmware does not even compute the file path.
func resumeSetup(c *setupDevice) (bool, error) {
	path, b, err := findSetupBackup(c)
	if err != nil {
		if path == "" {
			return false, err
		}
		return false, fmt.Errorf("%w\n%s", err, setupRecoveryInstruction(path))
	}
	if b == nil {
		return false, nil
	}
	s, p, err := b.plan()
	if err != nil {
		return false, fmt.Errorf("%w\n%s", err, setupRecoveryInstruction(path))
	}
	p.confirmPendingRekey = pendingRekeyConfirmation(os.Stdout, confirmSetupReplacement)
	fmt.Fprintln(os.Stderr, setupMsgInterruptedSetupDetected)
	fmt.Fprintln(os.Stderr, setupRecoveryInstruction(path))
	if b.IrisExportConsent {
		fmt.Fprintln(os.Stderr, setupMsgRecoveryContainsIrisBackup)
	}
	c.objects = &setupObjects{card: c.YubiKey, path: path, b: b}
	mgmt, err := recoveryManagementKey(c)
	if err != nil {
		return true, fmt.Errorf("%w\n%s", err, setupRecoveryInstruction(path))
	}
	defer clear(mgmt)
	if err := c.objects.approveAmbiguousKeys(c.YubiKey, c.verifyPIN, setupConfirm); err != nil {
		return true, fmt.Errorf("%w\n%s", err, setupRecoveryInstruction(path))
	}
	_, err = applyRecoverableSetup(c, s, p, mgmt)
	if err != nil {
		return true, err
	}
	fmt.Fprintln(os.Stdout, setupMsgSavedSetupCompleted)
	return true, nil
}

func recoveryManagementKey(c *setupDevice) ([]byte, error) {
	fmt.Fprint(os.Stderr, setupMsgPINPrompt)
	pin, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	defer clear(pin)
	if err != nil {
		return nil, err
	}
	if err := c.YubiKey.VerifyPIN(string(pin)); err != nil {
		return nil, err
	}
	c.rememberPIN(pin)
	if err := c.objects.validateObjects(); err != nil {
		return nil, err
	}
	// Oversized Printed Information may itself be absent during staging.
	// Only in that case use its exact approved snapshot, after PIN verification.
	var data []byte
	if saved := c.objects.b.Objects[0x5fc109]; saved != nil {
		data = bytes.Clone(saved.Original.Data)
	} else {
		data, err = c.YubiKey.ReadObject(0x5fc109)
		if err != nil {
			return nil, err
		}
	}
	defer clear(data)
	return setupManagementKey(data)
}

// The unprotected pivman object is readable even when FIPS blocks Metadata.
func hasStoredManagementKeyFlag(card pqObjectReader) (bool, error) {
	data, err := card.ReadObject(0x5fff00)
	if errors.Is(err, piv.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	s := cryptobyte.String(data)
	var container cryptobyte.String
	if !s.ReadASN1(&container, 0x80) || !s.Empty() {
		return false, nil
	}
	var flags cryptobyte.String
	for !container.Empty() {
		var field cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !container.ReadAnyASN1(&field, &tag) {
			return false, nil
		}
		if tag == 0x81 {
			if flags != nil || len(field) != 1 {
				return false, nil
			}
			flags = field
		}
	}
	return flags != nil && flags[0]&0x02 != 0, nil
}

func setupManagementKey(data []byte) ([]byte, error) {
	s := cryptobyte.String(data)
	var container cryptobyte.String
	if !s.ReadASN1(&container, 0x88) {
		return nil, errors.New(setupMsgInvalidProtectedManagementMetadata)
	}
	var key []byte
	for !container.Empty() {
		var field cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !container.ReadAnyASN1(&field, &tag) {
			return nil, errors.New(setupMsgInvalidProtectedMetadataField)
		}
		if tag == 0x89 {
			if key != nil || (len(field) != 16 && len(field) != 24 && len(field) != 32) {
				return nil, errors.New(setupMsgInvalidProtectedManagementKey)
			}
			key = field
		}
	}
	if key == nil {
		return nil, errors.New(setupMsgNoStoredManagementKey)
	}
	return bytes.Clone(key), nil
}
