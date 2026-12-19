package agent

import (
	"errors"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

func TestNewPIVCredentialLength(t *testing.T) {
	legacy := piv.Version{Major: 5, Minor: 6}
	modern := piv.Version{Major: 5, Minor: 7}
	for _, tc := range []struct {
		name    string
		version piv.Version
		fips    bool
		pin     string
		valid   bool
	}{
		{"legacy counts bytes", legacy, false, "£££", true},
		{"modern rejects fewer than six code points", modern, false, "£££", false},
		{"modern accepts six code points", modern, false, "A£7890", true},
		{"modern rejects more than eight bytes", modern, false, "£££123", false},
		{"modern rejects invalid UTF-8", modern, false, "4608379\xff", false},
		{"FIPS rejects seven characters", modern, true, "1234567", false},
		{"FIPS accepts eight characters", modern, true, "12345678", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := newPIVCredentialPolicy(tc.version, tc.fips).validate([]byte(tc.pin))
			if (err == nil) != tc.valid {
				t.Fatalf("credential %q: valid = %t, want %t: %v", tc.pin, err == nil, tc.valid, err)
			}
		})
	}
}

type pinTestToken struct{ pin string }

func (t *pinTestToken) SetPIN(old, pin string) error {
	if old != t.pin {
		return piv.AuthErr{Retries: 2}
	}
	t.pin = pin
	return nil
}

func TestSetupRerunAfterPINChange(t *testing.T) {
	token := &pinTestToken{pin: "234567"} // changed by an interrupted setup
	err := setDefaultPIN(token, "345678", func() ([]byte, error) { return []byte("234567"), nil })
	if err != nil || token.pin != "345678" {
		t.Fatalf("rerun did not use the current PIN: %q, %v", token.pin, err)
	}
}

type blockedPINChangeToken struct{ calls int }

func (t *blockedPINChangeToken) SetPIN(_, _ string) error {
	t.calls++
	return piv.AuthErr{Retries: 0}
}

func TestSetDefaultPINDoesNotPromptAfterLockout(t *testing.T) {
	card := &blockedPINChangeToken{}
	err := setDefaultPIN(card, "234567", func() ([]byte, error) {
		t.Fatal("prompted for current PIN after lockout")
		return nil, nil
	})
	if !isPINBlocked(err) || card.calls != 1 {
		t.Fatalf("expected one failed attempt and a lockout error: calls=%d, error=%v", card.calls, err)
	}
}

type storedKeyTestToken struct {
	pin, puk string
	flags    byte
	calls    string
}

func (c *storedKeyTestToken) Metadata(pin string) (*piv.Metadata, error) {
	if pin != c.pin {
		return nil, piv.AuthErr{Retries: 2}
	}
	if c.pin == piv.DefaultPIN || c.puk == piv.DefaultPUK {
		return nil, cardStoreTestStatus(0x6985)
	}
	key := []byte("stored key")
	return &piv.Metadata{ManagementKey: &key}, nil
}

func (c *storedKeyTestToken) ReadObject(tag uint32) ([]byte, error) {
	c.calls += "read "
	if tag != 0x5fff00 {
		return nil, piv.ErrNotFound
	}
	return []byte{0x80, 3, 0x81, 1, c.flags}, nil
}

func (c *storedKeyTestToken) SetPIN(old, pin string) error {
	c.calls += "PIN "
	if old != c.pin {
		return piv.AuthErr{Retries: 2}
	}
	c.pin = pin
	return nil
}

func (c *storedKeyTestToken) SetPUK(old, puk string) error {
	c.calls += "PUK "
	if old != c.puk || puk != c.pin {
		return piv.AuthErr{Retries: 2}
	}
	c.puk = puk
	return nil
}

func TestRetrieveStoredManagementKey(t *testing.T) {
	const customPIN = "76543210"
	for _, tc := range []struct {
		name, pin, puk string
		flags          byte
		wantCalls      string
		wantErr        error
	}{
		{"mgmt-only", piv.DefaultPIN, piv.DefaultPUK, 2, "read prompt PIN PUK ", nil},
		{"PIN+mgmt", customPIN, piv.DefaultPUK, 2, "read PUK ", nil},
		{"PUK+mgmt", piv.DefaultPIN, "87654321", 2, "read prompt PIN ", nil},
		{"not stored", piv.DefaultPIN, piv.DefaultPUK, 0, "read ", cardStoreTestStatus(0x6985)},
		{"wrong PIN", "wrong", piv.DefaultPUK, 2, "", piv.AuthErr{Retries: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &storedKeyTestToken{pin: tc.pin, puk: tc.puk, flags: tc.flags}
			if tc.pin == "wrong" {
				card.pin = customPIN
			}
			key, pin, err := retrieveStoredManagementKey(card, []byte(tc.pin), func() ([]byte, error) {
				card.calls += "prompt "
				return []byte(customPIN), nil
			})
			if !errors.Is(err, tc.wantErr) || card.calls != tc.wantCalls {
				t.Fatalf("calls = %q, err = %v; want %q, %v", card.calls, err, tc.wantCalls, tc.wantErr)
			}
			if err == nil && (string(key) != "stored key" || string(pin) != customPIN) {
				t.Fatalf("unexpected management key or active PIN: %q, %q", key, pin)
			}
		})
	}
}
