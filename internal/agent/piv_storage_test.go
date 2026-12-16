package agent

import (
	"bytes"
	"errors"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type storagePINTestToken struct{ enrollmentTestToken }

func (t *storagePINTestToken) ReadObject(tag uint32) ([]byte, error) {
	if tag == cardPQIrisObject {
		return nil, cardStoreTestStatus(0x6982)
	}
	return t.enrollmentTestToken.ReadObject(tag)
}

func TestPIVStoragePINFailureStopsBeforeReporting(t *testing.T) {
	card := &storagePINTestToken{enrollmentTestToken{version: piv.Version{Major: 5, Minor: 7}}}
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
