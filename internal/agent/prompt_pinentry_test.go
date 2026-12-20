//go:build !darwin

package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/twpayne/go-pinentry-minimal/pinentry"
)

// fakePinentryScript speaks the Assuan protocol like pinentry: it logs every
// command to $FAKE_PINENTRY_LOG and answers GETPIN with the PIN hunter22, or
// with a cancellation when $FAKE_PINENTRY_CANCEL is 1. It uses only shell
// builtins, so it runs with an empty PATH.
const fakePinentryScript = `#!/bin/sh
echo "OK Pleased to meet you"
while IFS= read -r line; do
	printf '%s\n' "$line" >>"$FAKE_PINENTRY_LOG"
	case "$line" in
	GETPIN)
		if [ "$FAKE_PINENTRY_CANCEL" = 1 ]; then
			echo "ERR 83886179 Operation cancelled"
		else
			echo "D hunter22"
			echo "OK"
		fi
		;;
	BYE)
		echo "OK"
		exit 0
		;;
	*)
		echo "OK"
		;;
	esac
done
`

// pinentryTestEnv isolates HOME, GNUPGHOME, and PATH (an empty directory, so
// no system pinentry is found) and returns the HOME directory and the path of
// the pinentry transcript log.
func pinentryTestEnv(t *testing.T) (home, transcript string) {
	t.Helper()
	if _, err := os.Stat(wslPathToPowershell); err == nil {
		t.Skipf("%s exists: getPIN uses the WSL prompt instead of pinentry", wslPathToPowershell)
	}
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("GNUPGHOME", filepath.Join(home, ".gnupg"))
	t.Setenv("PATH", t.TempDir())
	t.Setenv("GPG_TTY", "/dev/pts/lugh-test")
	t.Setenv("FAKE_PINENTRY_CANCEL", "")
	transcript = filepath.Join(t.TempDir(), "pinentry.log")
	t.Setenv("FAKE_PINENTRY_LOG", transcript)
	return home, transcript
}

// writeFakePinentry writes fakePinentryScript as an executable named
// pinentry in dir and returns its path.
func writeFakePinentry(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "pinentry")
	if err := os.WriteFile(path, []byte(fakePinentryScript), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func readPinentryTranscript(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading pinentry transcript: %v", err)
	}
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

// TestGetPINPinentry verifies that getPIN runs the pinentry program named in
// ~/.gnupg/gpg-agent.conf, describes the key and its remaining tries, enables
// external password caching keyed by serial, and returns the entered PIN.
func TestGetPINPinentry(t *testing.T) {
	home, transcript := pinentryTestEnv(t)
	gnupg := filepath.Join(home, ".gnupg")
	if err := os.Mkdir(gnupg, 0o700); err != nil {
		t.Fatal(err)
	}
	// Outside PATH: only gpg-agent.conf can lead getPIN to it. The pinentry
	// library reads pinentry-program as a single \S+ token, which would cut
	// an absolute path short when TMPDIR contains spaces, so the program is
	// named relative to the working directory instead.
	binDir := t.TempDir()
	writeFakePinentry(t, binDir)
	t.Chdir(binDir)
	conf := "# test configuration\ndefault-cache-ttl 600\npinentry-program ./pinentry\n"
	if err := os.WriteFile(filepath.Join(gnupg, "gpg-agent.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}

	pin, err := getPIN(12345678, 3)
	if err != nil {
		t.Fatalf("getPIN: %v", err)
	}
	if pin != "hunter22" {
		t.Errorf("getPIN = %q, want %q", pin, "hunter22")
	}

	got := readPinentryTranscript(t, transcript)
	want := []string{
		"OPTION ttyname=/dev/pts/lugh-test",
		"SETTITLE " + promptPINTitle,
		"SETDESC " + fmt.Sprintf(promptPinentryDescription, 12345678, 3),
		"SETPROMPT " + promptPinentryPrompt,
		"OPTION allow-external-password-cache",
		"SETKEYINFO --yubikey-id-12345678",
		"GETPIN",
		"BYE",
	}
	if !slices.Equal(got, want) {
		t.Errorf("pinentry transcript:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	i := slices.IndexFunc(got, func(l string) bool { return strings.HasPrefix(l, "SETDESC ") })
	if i < 0 || !strings.Contains(got[i], "12345678") || !strings.Contains(got[i], "3 tries remaining") {
		t.Errorf("SETDESC does not name serial 12345678 with 3 tries remaining: %q", got)
	}
}

// TestGetPINPinentryCancel verifies that cancelling the pinentry dialog (found
// on PATH without a gpg-agent.conf) fails getPIN with the cancellation.
func TestGetPINPinentryCancel(t *testing.T) {
	_, transcript := pinentryTestEnv(t)
	writeFakePinentry(t, os.Getenv("PATH"))
	t.Setenv("FAKE_PINENTRY_CANCEL", "1")

	pin, err := getPIN(87654321, 1)
	if err == nil {
		t.Fatalf("getPIN = %q, want a cancellation error", pin)
	}
	if !pinentry.IsCancelled(err) {
		t.Errorf("getPIN error %v is not a pinentry cancellation", err)
	}
	if pin != "" {
		t.Errorf("getPIN returned PIN %q with its error", pin)
	}
	got := readPinentryTranscript(t, transcript)
	if !slices.Contains(got, "SETKEYINFO --yubikey-id-87654321") || !slices.Contains(got, "GETPIN") {
		t.Errorf("pinentry transcript %q lacks the key info or GETPIN", got)
	}
	if got[len(got)-1] != "BYE" {
		t.Errorf("pinentry was not closed with BYE after the cancellation: %q", got)
	}
}

// TestGetPINPinentryMissing verifies that getPIN fails cleanly when no
// pinentry program is configured or found on PATH.
func TestGetPINPinentryMissing(t *testing.T) {
	_, transcript := pinentryTestEnv(t)

	pin, err := getPIN(12345678, 3)
	if err == nil {
		t.Fatalf("getPIN = %q without a pinentry program, want an error", pin)
	}
	if !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("getPIN error = %v, want %v", err, exec.ErrNotFound)
	}
	if pin != "" {
		t.Errorf("getPIN returned PIN %q with its error", pin)
	}
	if _, err := os.Stat(transcript); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a pinentry program ran (transcript stat: %v)", err)
	}
}
