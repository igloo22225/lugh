//go:build !hardware

package agent

import (
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
)

// TestMain sets up process-wide state once so fakeyk tests can run in
// parallel: one isolated HOME shared by every environment, one attestation
// verifier, fast drain reconnects, and a silenced standard logger. Tests that
// need to inspect log output must not run in parallel (see
// eachSoftwareFirmwareSequential).
//
// fakeyk caches its default RSA-2048 attestation roots process-wide, one per
// issuer and validity, so creating one card per firmware profile here pins
// every root that later cards chain to. Trusting exactly those roots keeps
// device certificates (5FFF01) hardware-faithful in size, signature algorithm,
// and issuer, and never changes attestationVerifier while tests run.
func TestMain(m *testing.M) {
	os.Exit(runFakeTestMain(m))
}

func runFakeTestMain(m *testing.M) int {
	home, err := os.MkdirTemp("", "lugh-test-home-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "creating test home:", err)
		return 1
	}
	defer os.RemoveAll(home)
	if err := os.Setenv("HOME", home); err != nil {
		fmt.Fprintln(os.Stderr, "setting HOME:", err)
		return 1
	}
	if err := os.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config")); err != nil {
		fmt.Fprintln(os.Stderr, "setting XDG_CONFIG_HOME:", err)
		return 1
	}

	roots := x509.NewCertPool()
	for _, fw := range append(append(fakeyk.Firmwares(), fakeyk.Firmware542FIPS), fakeyk.Firmware437NotSupported) {
		roots.AddCert(fakeyk.New(fw, 1).AttestationRoot())
	}
	attestationVerifier = piv.Verifier{Roots: roots}

	drainReconnectInterval = 2 * time.Millisecond
	log.SetOutput(io.Discard)
	log.SetFlags(0)

	fakeTestMainActive = true
	return m.Run()
}
