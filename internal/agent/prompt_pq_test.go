package agent

import (
	"io"
	"strings"
	"testing"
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

func TestReadNonPQConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		ok          bool
	}{
		{"exact", "YESNONPQ\n", true},
		{"empty", "\n", false},
		{"lowercase", "yesnonpq\n", false},
		{"extra whitespace", "YESNONPQ \n", false},
		{"unfinished line", "YESNONPQ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := readNonPQConfirmation(strings.NewReader(tc.input), io.Discard, nil)
			if (err == nil) != tc.ok {
				t.Fatalf("confirmation error = %v, want acceptance=%t", err, tc.ok)
			}
		})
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
			if (err == nil) != tc.ok {
				t.Fatalf("confirmation error = %v, want acceptance=%t", err, tc.ok)
			}
		})
	}
}
