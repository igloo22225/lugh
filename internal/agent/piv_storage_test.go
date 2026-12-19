package agent

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type storagePINTestToken struct {
	enrollmentTestToken
	verified bool
}

func (t *storagePINTestToken) ReadObject(tag uint32) ([]byte, error) {
	switch tag {
	case 0x5fc103, 0x5fc108, 0x5fc109, cardPQIrisObject:
		if !t.verified {
			return nil, errors.New("protected object read before PIN verification")
		}
		return nil, cardStoreTestStatus(0x6985)
	}
	return t.enrollmentTestToken.ReadObject(tag)
}

func TestPIVStorageBlockedAfterPINVerification(t *testing.T) {
	card := &storagePINTestToken{enrollmentTestToken: enrollmentTestToken{version: piv.Version{Major: 5, Minor: 7, Patch: 4}}}
	attempts := 0
	r, err := collectPIVStorage(card, func() error {
		attempts++
		card.verified = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []uint32{0x5fc103, 0x5fc108, 0x5fc109, cardPQIrisObject}
	if attempts != 1 || !slices.Equal(r.unreadable, want) {
		t.Fatalf("PIN attempts = %d, unreadable = %x; want 1, %x", attempts, r.unreadable, want)
	}
}

func TestPIVStoragePINFailureStopsBeforeReporting(t *testing.T) {
	card := &storagePINTestToken{enrollmentTestToken: enrollmentTestToken{version: piv.Version{Major: 5, Minor: 7}}}
	var out bytes.Buffer
	invalidPIN := piv.AuthErr{Retries: 2}
	attempts := 0
	err := printPIVStorage(&out, card, func() error {
		attempts++
		return invalidPIN
	})
	if !errors.Is(err, invalidPIN) || attempts != 1 || out.Len() != 0 {
		t.Fatalf("failed PIN verification did not stop the scan: attempts=%d, err=%v, output=%q", attempts, err, out.String())
	}
}

func TestPIVStorageSetupOrderBoundary(t *testing.T) {
	order := []byte("allocation order")
	for _, tc := range []struct {
		name           string
		version        piv.Version
		wantEnrollment int
	}{
		{"5.4.2", piv.Version{Major: 5, Minor: 4, Patch: 2}, len(order)},
		{"5.4.3", piv.Version{Major: 5, Minor: 4, Patch: 3}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &enrollmentTestToken{
				version: tc.version,
				objects: map[uint32][]byte{setupOrderObject: order},
			}
			r, err := collectPIVStorage(card, nil)
			if err != nil {
				t.Fatal(err)
			}
			if r.enrollment != tc.wantEnrollment {
				t.Fatalf("enrollment = %d, want %d", r.enrollment, tc.wantEnrollment)
			}
		})
	}
}
