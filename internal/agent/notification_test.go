package agent

import (
	"testing"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
)

func TestTouchNotificationMessage(t *testing.T) {
	for _, tc := range []struct {
		name string
		slot slotConfig
		want string
	}{
		{"with emoji", slotConfig{Slot: piv.SlotAuthentication, Name: "main", Emoji: "🔑"}, "Please touch your YubiKey for 🔑 Authentication / main."},
		{"without emoji", slotConfig{Slot: piv.SlotAuthentication, Name: "main"}, "Please touch your YubiKey for Authentication / main."},
		{"slot name", slotConfig{Slot: piv.SlotSignature, Name: "Signature", Emoji: "🛡️"}, "Please touch your YubiKey for 🛡️ Signature."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := touchNotificationMessage(tc.slot); got != tc.want {
				t.Fatalf("message = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPowershellLiteral(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"", "''"},
		{`$x "quoted" '); $(bad) #`, `'$x "quoted" ''); $(bad) #'`},
		{"‘’‚‛'", "'‘‘’’‚‚‛‛'''"},
	} {
		if got := powershellLiteral(tc.input); got != tc.want {
			t.Errorf("powershellLiteral(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}

func TestNotificationCanBeReplacedWhileDismissing(t *testing.T) {
	var state notificationState
	firstDismissed := make(chan struct{})
	finishDismissal := make(chan struct{})
	t.Cleanup(func() { close(finishDismissal) })
	if err := state.show(func() (func(), error) {
		return func() {
			close(firstDismissed)
			<-finishDismissal
		}, nil
	}); err != nil {
		t.Fatal(err)
	}
	state.remove()
	state.remove()
	select {
	case <-firstDismissed:
	case <-time.After(time.Second):
		t.Fatal("the first notification was not dismissed")
	}

	replacementDismissed := make(chan struct{})
	if err := state.show(func() (func(), error) {
		return func() { close(replacementDismissed) }, nil
	}); err != nil {
		t.Fatal(err)
	}
	state.remove()
	select {
	case <-replacementDismissed:
	case <-time.After(time.Second):
		t.Fatal("the replacement notification was not dismissed")
	}
}
