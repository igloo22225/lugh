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
