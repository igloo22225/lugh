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

func TestPIVStorageUnassociatedDataIsShared(t *testing.T) {
	data := []byte("unassociated application data")
	card := &enrollmentTestToken{version: piv.Version{Major: 5, Minor: 7}, objects: map[uint32][]byte{cardPQDataBase: data}}
	report, err := collectPIVStorage(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.other != len(data) || report.slots[0].data != 0 {
		t.Fatalf("unassociated data misattributed: other=%d, slot=%d", report.other, report.slots[0].data)
	}
}
