package agent

import (
	"bytes"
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
		{"legacy FIPS counts six bytes", legacy, true, "£££", true},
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

func TestSetupCurrentPIN(t *testing.T) {
	if setupCurrentPIN(nil) != piv.DefaultPIN || setupCurrentPIN([]byte("234567")) != "234567" {
		t.Fatal("only an empty current PIN should select the factory default")
	}
}

func TestStoredManagementKeyFlag(t *testing.T) {
	for _, data := range [][]byte{
		{0x80, 3, 0x81, 1, 2, 0},          // trailing byte
		{0x80, 6, 0x81, 1, 2, 0x81, 1, 2}, // duplicate flags
		{0x80, 4, 0x81, 2, 2, 0},          // wrong length
		{0x80, 4, 0x81, 1, 2, 0x82},       // malformed sibling
	} {
		if hasStoredManagementKeyFlag(&cardStoreTestCard{objects: map[uint32][]byte{0x5fff00: data}}) {
			t.Fatalf("accepted malformed pivman flags: %x", data)
		}
	}
}

func TestSetupManagementKeyFields(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 16)
	field := append([]byte{0x89, 16}, key...)
	data := append([]byte{0x88, 20, 0x81, 0}, field...)
	data = append(data, 0)
	got, err := setupManagementKey(data)
	clear(data)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("key with unrelated fields and trailing data: %x, %v", got, err)
	}
	duplicate := append(append([]byte{0x88, 36}, field...), field...)
	if _, err := setupManagementKey(duplicate); err == nil || err.Error() != setupMsgInvalidProtectedManagementKey {
		t.Fatalf("duplicate key: %v", err)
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
