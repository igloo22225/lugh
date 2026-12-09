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

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/term"
)

// The card session stays exclusive. No reconnecting or service/reader repair is
// attempted here. PIN memory is only needed to restore authorization after an
// older card's Serial/attestation calls; it is never serialized.
type setupDevice struct {
	*piv.YubiKey
	objects *setupObjects
	pin     []byte
}

func (c *setupDevice) rememberPIN(pin []byte) {
	if firmwareBefore53(c.Version()) {
		clear(c.pin)
		c.pin = bytes.Clone(pin)
	}
}
func (c *setupDevice) Close() error { clear(c.pin); return c.YubiKey.Close() }
func (c *setupDevice) verifyPIN() error {
	if len(c.pin) == 0 {
		return errors.New("current PIN required for recovery inventory")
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
		return nil, errors.New("invalid staged certificate object")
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
			return fmt.Errorf("final physical object %06x does not match checkpoint", tag)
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
		return fmt.Errorf("setup completed and verified, but its complete recovery checkpoint could not be removed: %w", err)
	}
	c.objects = nil
	return nil
}

func applyRecoverableSetup(c *setupDevice, s setupState, p setupReconciliation, authorize func() []byte) (_ *pqIndex, err error) {
	t := c.objects
	defer func() {
		if err != nil {
			err = fmt.Errorf("%w\n%s", err, setupRecoveryInstruction(t.path))
		}
	}()
	mgmt := authorize()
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
	if err := t.drain(mgmt); err != nil {
		return nil, err
	}
	if err := t.validateObjects(); err != nil {
		return nil, err
	}
	var index *pqIndex
	if t.b.Phase == "applying" {
		t.resetView()
		index, err = applySetupReconciliation(c, s, p, authorize, func(setupSlot) crypto.PublicKey {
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
	fmt.Fprintln(os.Stderr, "Interrupted setup detected. Restoring saved objects and completing the saved enrollment before considering any new configuration.")
	fmt.Fprintln(os.Stderr, setupRecoveryInstruction(path))
	if b.IrisExportConsent {
		fmt.Fprintln(os.Stderr, "This recovery file contains the explicitly authorized oversized Iris backup, including its shared sealing key, until recovery completes.")
	}
	c.objects = &setupObjects{card: c.YubiKey, path: path, b: b}
	mgmt, err := recoveryManagementKey(c)
	if err != nil {
		return true, fmt.Errorf("%w\n%s", err, setupRecoveryInstruction(path))
	}
	defer clear(mgmt)
	if err := c.objects.approveAmbiguousKeys(c.YubiKey, setupConfirm); err != nil {
		return true, fmt.Errorf("%w\n%s", err, setupRecoveryInstruction(path))
	}
	_, err = applyRecoverableSetup(c, s, p, func() []byte { return mgmt })
	if err != nil {
		return true, err
	}
	fmt.Fprintln(os.Stdout, "Saved setup completed and physically verified; recovery file removed. Rerun -setup to apply any new configuration.")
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

func setupManagementKey(data []byte) ([]byte, error) {
	s := cryptobyte.String(data)
	var container cryptobyte.String
	if !s.ReadASN1(&container, 0x88) {
		return nil, errors.New("invalid saved protected management metadata")
	}
	var key []byte
	for !container.Empty() {
		var field cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !container.ReadAnyASN1(&field, &tag) {
			return nil, errors.New("invalid protected metadata field")
		}
		if tag == 0x89 {
			if key != nil || (len(field) != 16 && len(field) != 24 && len(field) != 32) {
				return nil, errors.New("invalid protected management key")
			}
			key = field
		}
	}
	if key == nil {
		return nil, errors.New(setupMsgNoStoredManagementKey)
	}
	return bytes.Clone(key), nil
}
