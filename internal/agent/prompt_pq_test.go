package agent

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

func TestSetupReplacementRequiresExactConfirmation(t *testing.T) {
	const phrase = "YESIMSUREIWANTTOWIPEKEYS"
	for _, tc := range []struct {
		name, input string
		ok          bool
	}{
		{"exact", phrase + "\n", true},
		{"old confirmation", "replace\n", false},
		{"extra whitespace", phrase + " \n", false},
		{"unfinished line", phrase, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := readSetupReplacementConfirmation(strings.NewReader(tc.input), io.Discard)
			if (err == nil) != tc.ok {
				t.Fatalf("confirmation error = %v, want acceptance=%t", err, tc.ok)
			}
		})
	}
}

func TestUpstreamUpgradeDefaultsToNo(t *testing.T) {
	for input, ok := range map[string]bool{"y\n": true, "yes\n": true, "\n": false, "n\n": false, "y": false, "": false} {
		if err := readUpstreamUpgradeConfirmation(strings.NewReader(input), io.Discard); (err == nil) != ok {
			t.Errorf("answer %q: error = %v, want acceptance=%t", input, err, ok)
		}
	}
}

func TestUnverifiedPre53RequiresExactConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		ok          bool
	}{
		{"exact", "YESIMSURE\n", true},
		{"lowercase", "yesimsure\n", false},
		{"extra whitespace", "YESIMSURE \n", false},
		{"empty", "\n", false},
		{"unfinished line", "YESIMSURE", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := readUnverifiedPre53Confirmation(strings.NewReader(tc.input), io.Discard, nil, false)
			if tc.ok {
				if err != nil {
					t.Fatalf("confirmation error = %v, want nil", err)
				}
			} else if err == nil || err.Error() != "setup not confirmed; no keys were changed" {
				t.Fatalf("confirmation error = %v, want rejection", err)
			}
		})
	}
}

func TestUnverifiedPre53ConfirmationPrompt(t *testing.T) {
	const warning = "💥 You've got a YubiKey with firmware below 5.3 that has a management key set. We suspect you've previously used PIV for something other than yubikey-agent!\n" +
		"If you've previously generated keys and imported them into your YubiKey, it's impossible for us to identify them automatically.\n" +
		"If you have done so, we may interpret the slot as 'empty' when in fact it contains key material. Keys generated on-YubiKey are identifiable automatically and will be flagged correctly.\n\n"
	for _, tc := range []struct {
		name          string
		slots         []slotConfig
		hasConfigFile bool
		prompt        string
	}{
		{
			name: "config",
			slots: []slotConfig{
				{Slot: piv.SlotAuthentication, Name: "main"},
				{Slot: piv.SlotSignature},
			},
			hasConfigFile: true,
			prompt:        "You've given us a config, which will have us generating keys in slots Authentication / main, Signature. Are you certain these slots are safe? Type yes im sure in all caps with no spaces to confirm: ",
		},
		{
			name:   "no config",
			slots:  []slotConfig{{Slot: piv.SlotKeyManagement}},
			prompt: "We're running without a config. Slot KeyManagement looks like it's free - are you certain there is no imported key present in the slot? Type yes im sure in all caps with no spaces to confirm: ",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			if err := readUnverifiedPre53Confirmation(strings.NewReader("YESIMSURE\n"), &output, tc.slots, tc.hasConfigFile); err != nil {
				t.Fatal(err)
			}
			if got, want := output.String(), warning+tc.prompt; got != want {
				t.Errorf("prompt = %q, want %q", got, want)
			}
		})
	}
}
