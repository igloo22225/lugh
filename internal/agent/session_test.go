package agent

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type discoveryTestToken struct {
	runtimeObjectTestToken
	closes   int
	closeErr error
}

func (t *discoveryTestToken) Close() error {
	t.closes++
	return t.closeErr
}

func TestStartupDiscoveryReleasesToken(t *testing.T) {
	// The same key is usable on both tokens, but their layouts differ.
	cfg := loadPlacementConfig(t, `identities:
  - name: legacy
    algorithm: ecdh-classical
    piv-slot: "9d"
    requires: pre57
  - name: modern
    algorithm: ecdh-classical
    piv-slot: "9d"
    requires: ed25519
`)
	slot := slotConfig{
		Slot:     piv.SlotKeyManagement,
		Name:     "legacy",
		Purpose:  PurposeEncryption,
		Provider: "legacy",
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var card discoveryTestToken
	card.serial = 123
	card.agreeEC = key
	card.version = piv.Version{Major: 5, Minor: 4}

	for _, tc := range []struct {
		name         string
		version      piv.Version
		wantMismatch bool
	}{
		{"reuse on request", card.version, false},
		{"different layout", piv.Version{Major: 5, Minor: 7}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startup, live := card, card
			live.version = tc.version
			opens := 0
			s := &ykSession{
				cfg: cfg,
				connect: func() (agentToken, error) {
					opens++
					if opens == 1 {
						return &startup, nil
					}
					return &live, nil
				},
			}
			if err := s.discoverSlots(); err != nil {
				t.Fatal(err)
			}
			if opens != 1 || startup.closes != 1 || s.token != nil {
				t.Fatalf("startup: opens=%d closes=%d token=%v",
					opens, startup.closes, s.token)
			}
			if s.offline || s.serial != card.serial ||
				!slices.Equal(s.slots, []slotConfig{slot}) {
				t.Fatalf("offline=%v serial=%d slots=%+v",
					s.offline, s.serial, s.slots)
			}

			a := &Agent{session: s, slotConfig: slot}
			if tc.wantMismatch {
				_, err := a.List()
				want := daemonEnrollmentMismatch
				if err == nil ||
					!strings.Contains(err.Error(), want) {
					t.Fatalf("want mismatch; got %v", err)
				}
				if opens != 2 || live.closes != 1 ||
					s.token != nil {
					t.Fatalf("opens=%d closes=%d token=%v",
						opens, live.closes, s.token)
				}
				return
			}
			for i := range 2 {
				keys, err := a.List()
				if err != nil || len(keys) != 1 {
					t.Fatalf("List #%d: keys=%v err=%v",
						i+1, keys, err)
				}
				if opens != 2 || live.closes != 0 ||
					s.token != &live {
					t.Fatalf("List #%d: opens=%d closes=%d",
						i+1, opens, live.closes)
				}
			}
		})
	}
}

func TestStartupDiscoveryErrors(t *testing.T) {
	closeErr := errors.New("test close failure")
	for _, tc := range []struct {
		name        string
		invalidSlot bool
	}{
		{"close failure", false},
		{"validation and close failure", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			card := &discoveryTestToken{closeErr: closeErr}
			card.serial = 123
			if tc.invalidSlot {
				seed := make([]byte, ed25519.SeedSize)
				card.signEd25519 = ed25519.NewKeyFromSeed(seed)
			}
			s := &ykSession{connect: func() (agentToken, error) {
				return card, nil
			}}
			err := s.discoverSlots()
			if err == nil {
				t.Fatal("unexpected discovery success")
			}

			msg := err.Error()
			mismatch := strings.HasPrefix(msg,
				"Slot configuration mismatch:")
			if mismatch != tc.invalidSlot {
				t.Fatalf("wrong startup error: %v", err)
			}
			if tc.invalidSlot &&
				!strings.Contains(msg, "classical key") {
				t.Fatalf("missing validation error: %v", err)
			}
			if !strings.Contains(msg, "release YubiKey") ||
				!errors.Is(err, closeErr) {
				t.Fatalf("missing startup close error: %v", err)
			}
			if card.closes != 1 || s.token != nil {
				t.Fatalf("startup failure: closes=%d token=%v",
					card.closes, s.token)
			}
		})
	}
}
