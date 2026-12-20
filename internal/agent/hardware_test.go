//go:build hardware

package agent

// Hardware tests run the shared end-to-end tests against dedicated physical
// test YubiKeys and check that fakeyk answers lugh's APDUs like the real key:
//
//	LUGH_TEST_HARDWARE_SERIALS=<serial>[,<serial>...] go test -tags hardware -count=1 -p 1 ./internal/agent
//
// They wipe the allowlisted keys, so no other process may use them meanwhile.
// Keys with firmware 6 or later are skipped unless the tests are built with
// native PQ support: add -modfile=hardware.mod -tags=hardware,pivpqc. A 6.0.0
// key is skipped unless it runs the 6.0.0-beta.1 prerelease.

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/hwtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
	"github.com/igloo22225/yubikey-piv-tests/smartcard/pcsc"
)

func TestMain(m *testing.M) {
	serials, err := hwtest.SerialsFromEnv("LUGH_TEST_HARDWARE_SERIALS")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	// Main fails closed when serials is empty: only allowlisted test keys
	// may ever be wiped.
	hwtest.Main(m, hwtest.Config{
		AllowedSerials:       serials,
		ConflictingProcesses: []string{"lugh", "yubikey-agent", "gpg-agent", "scdaemon"},
	})
}

// hardwareTests are the shared end-to-end tests that also run against real
// hardware keys. The remaining fakeyk tests need the fake to simulate
// unplugging, refused touches, crashes, full storage, or firmware profiles not
// present on hardware. skipNativePQ marks the tests that skip themselves via
// lcSkipNative on native-PQ firmware (6 or later), so TestHardwareKeys skips
// them before resetting the key.
var hardwareTests = []struct {
	name         string
	test         func(t *testing.T, e *fakeEnv)
	skipNativePQ bool
}{
	{"FiveStageLifecycle", fakeTestFiveStageLifecycle, true},
	{"DumpAttestationVerify", fakeTestDumpAttestationVerify, true},
	{"StorageReport", fakeTestStorageReport, true},
	{"AgentListAndSign", fakeTestAgentListAndSign, false},
	{"AgentWrongPINAndLockout", fakeTestAgentWrongPINAndLockout, false},
	{"AgentPINPolicies", fakeTestAgentPINPolicies, false},
	{"AgentForgetAndReconnect", fakeTestAgentForgetAndReconnect, false},
	{"AgentConcurrent", fakeTestAgentConcurrent, false},
	{"AgentOtherAppAndReset", fakeTestAgentOtherAppAndReset, false},
	{"SetupIdempotent", fakeTestSetupIdempotent, false},
	{"SetupCredentialsAndFIPS", fakeTestSetupCredentialsAndFIPS, false},
	{"SetupResetAndReprovision", fakeTestSetupResetAndReprovision, false},
	{"SetupUpstreamUpgrade", fakeTestSetupUpstreamUpgrade, false},
	{"SetupOtherToolPreserved", fakeTestSetupOtherToolPreserved, false},
}

// hardwareKeyVersion converts the firmware version hwtest read from k.
func hardwareKeyVersion(k *hwtest.Key) piv.Version {
	return piv.Version{Major: k.Version.Major, Minor: k.Version.Minor, Patch: k.Version.Patch}
}

// firmware600BetaRelease is the only 6.0.0 prerelease fakeyk.Firmware600Beta
// models, as reported by hwtest.ReadProfile.
const firmware600BetaRelease = "6.0.0-beta.1"

// skipUnqualifiedHardware skips k, before anything resets it or marks it as
// used in hwtest, unless lugh's hardware tests are qualified for its
// firmware. Firmware 6 or later requires lugh built with native on-token PQ
// support, and a 6.0.0 key must run firmware600BetaRelease, the only 6.0.0
// build measured; the release is read with the read-only readHardwareFirmware
// probe.
func skipUnqualifiedHardware(t *testing.T, k *hwtest.Key) {
	t.Helper()
	if k.Version.Major < 6 {
		return
	}
	if !hardwarePQEnabled {
		t.Skipf("firmware %v requires native PQ support: run with -modfile=hardware.mod -tags=hardware,pivpqc", k)
	}
	if k.Version != fakeyk.Firmware600Beta.Version() {
		return
	}
	firmware, err := readHardwareFirmware(k)
	if err != nil {
		t.Fatalf("reading the firmware release of %v: %v", k, err)
	}
	if firmware != firmware600BetaRelease {
		t.Skipf("%v runs firmware %s; only the %s build of 6.0.0 is qualified", k, firmware, firmware600BetaRelease)
	}
}

// TestHardwareKeys runs hardwareTests against each connected test key, each
// test starting from a factory-reset key. Unqualified keys are skipped once,
// before any test resets them. newHardwareEnv makes setup generate keys with
// touch policy never so the run is unattended.
func TestHardwareKeys(t *testing.T) {
	for _, k := range hwtest.Keys(t) {
		t.Run(k.String(), func(t *testing.T) {
			skipUnqualifiedHardware(t, k)
			for _, tt := range hardwareTests {
				t.Run(tt.name, func(t *testing.T) {
					if tt.skipNativePQ && k.Version.Major >= 6 {
						t.Skipf("firmware %v uses native PQ slots", k)
					}
					k.Reset(t)
					e := newHardwareEnv(t, k.Backend(), k.Serial, hardwareKeyVersion(k), k.FIPS)
					tt.test(t, e)
				})
			}
		})
	}
}

// fakeykProfileFor returns the fakeyk profile modeling exactly the firmware
// version and FIPS mode of k, or nil. Firmware437NotSupported is not a
// measured profile, so it never stands in for a 4.3.7 key. Firmware600Beta
// models only firmware600BetaRelease, so callers first skip any other 6.0.0
// build with skipUnqualifiedHardware.
func fakeykProfileFor(k *hwtest.Key) *fakeyk.Firmware {
	profiles := append(fakeyk.Firmwares(), fakeyk.Firmware542FIPS)
	for _, fw := range profiles {
		if fw.Version() == k.Version && fw.FIPS() == k.FIPS {
			return fw
		}
	}
	return nil
}

// readHardwareFirmware reads k's firmware string, prerelease qualifier
// included, over a plain PC/SC connection closed before returning, so Reset
// can take the key exclusively. It bypasses k.Connect and k.Backend, which
// mark k as used: hwtest.Main resets every used key on exit, and a key this
// probe makes skip, or whose tests -run filters out, must stay untouched.
// Callers probe before k.Reset, so a skipped key is never wiped.
func readHardwareFirmware(k *hwtest.Key) (string, error) {
	c, err := pcsc.Backend().Connect(k.Reader(), smartcard.Shared)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close(smartcard.LeaveCard) }()
	resp, err := c.Transmit([]byte{0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08})
	if err != nil {
		return "", fmt.Errorf("selecting PIV: %w", err)
	}
	// 9000, or 61xx with the application template left unread.
	if n := len(resp); n < 2 || (resp[n-2] != 0x61 && (resp[n-2] != 0x90 || resp[n-1] != 0x00)) {
		return "", fmt.Errorf("selecting PIV: unexpected response %x", resp)
	}
	firmware, _, err := hwtest.ReadProfile(c)
	return firmware, err
}

// newParityFakeEnv is newFakeEnv with the physical key's serial number, so
// GET SERIAL and attestation certificates match the key's, and with setup
// generating keys with touch policy never like newHardwareEnv does, so key
// metadata matches too.
func newParityFakeEnv(t *testing.T, fw *fakeyk.Firmware, serial uint32) *fakeEnv {
	t.Helper()
	card := fakeyk.NewTest(t, fw, serial)
	v := fw.Version()
	e := newEnv(t, fakeyk.NewBackend(card), serial, piv.Version{Major: v.Major, Minor: v.Minor, Patch: v.Patch}, fw.FIPS())
	e.card, e.fw = card, fw
	roots := x509.NewCertPool()
	roots.AddCert(card.AttestationRoot())
	prevVerifier := attestationVerifier
	attestationVerifier = piv.Verifier{Roots: roots}
	t.Cleanup(func() { attestationVerifier = prevVerifier })
	prevTouch := defaultSetupTouchPolicy
	defaultSetupTouchPolicy = piv.TouchPolicyNever
	t.Cleanup(func() { defaultSetupTouchPolicy = prevTouch })
	return e
}

// hardwareParityMessage is signed by every identity in the parity flow; it is
// fixed so both runs send the same commands.
var hardwareParityMessage = []byte("lugh hardware APDU parity")

// hardwareParityFlow is lugh's core path on a factory-default card: configless
// setup, configless -dump, then a daemon serving the dumped keys, each
// signing identity listing exactly its dumped key and producing a signature
// that verifies. Key agreement is left out: fakeyk models it only on some
// profiles.
//
// Every connection goes through unlocked, and log records lugh's exchanges.
// Setup on firmware before 5.4.3 stages objects by iterating an unordered
// map, so the order of its GET DATA replies (9000 or 6A82) differs between
// runs; there setup runs unrecorded and log starts with -dump.
func hardwareParityFlow(t *testing.T, e *fakeEnv, unlocked smartcard.Backend, log *hwtest.Exchanges) {
	t.Helper()
	staged := needsSetupObjectStaging(e.version)
	if staged {
		e.setBackend(unlocked)
	} else {
		e.setBackend(log.Record(unlocked))
	}
	if stdout, stderr, err := e.setupFreshConfigless(fakeDefaultPIN); err != nil {
		t.Fatalf("configless setup: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if staged {
		e.setBackend(log.Record(unlocked))
	}
	dump, err := e.runDumpConfigless(false)
	if err != nil {
		t.Fatalf("configless dump: %v\n%s", err, dump)
	}
	keys, _, err := parseDumpOutput(dump)
	if err != nil {
		t.Fatalf("parsing dump: %v\n%s", err, dump)
	}

	d, err := e.startDaemonConfigless()
	if err != nil {
		t.Fatalf("starting daemon: %v", err)
	}
	defer d.close()
	d.session.mu.Lock()
	var slots []slotConfig
	for _, a := range d.session.agents {
		slots = append(slots, a.slotConfig)
	}
	d.session.mu.Unlock()

	var signers []string
	for _, sc := range slots {
		name := slotDisplayName(sc)
		pub, ok := keys[name]
		if !ok {
			t.Errorf("daemon serves %s, which -dump does not list:\n%s", name, dump)
			continue
		}
		if sc.Purpose != PurposeSignature {
			continue
		}
		c, closeClient := d.dial(sc.Name)
		listed, err := c.List()
		switch {
		case err != nil:
			t.Errorf("listing %s: %v", name, err)
		case len(listed) != 1 || !bytes.Equal(listed[0].Blob, pub.Marshal()):
			t.Errorf("%s lists %v, want only its dumped %s key", name, listed, pub.Type())
		default:
			verifySignOp(t, c, pub, hardwareParityMessage)
		}
		closeClient()
		signers = append(signers, pub.Type())
	}
	if !slices.Contains(signers, e.defaultSignAlg()) {
		t.Errorf("daemon signing identities %v lack the default %s identity", signers, e.defaultSignAlg())
	}
}

// TestHardwareAPDUParity runs hardwareParityFlow against each connected test
// key and against the fakeyk profile of the same firmware, and checks with
// hwtest.Compare that the fake received the same commands and answered them
// like the key. Values that legitimately differ between two cards (keys,
// signatures, challenges, stored objects) only need the same TLV structure.
// Both cards are unlocked with hwtest.UnlockOnConnect below the recorder, so
// they see the same commands but only lugh's are compared.
func TestHardwareAPDUParity(t *testing.T) {
	for _, k := range hwtest.Keys(t) {
		t.Run(k.String(), func(t *testing.T) {
			skipUnqualifiedHardware(t, k)
			fw := fakeykProfileFor(k)
			if fw == nil {
				fips := ""
				if k.FIPS {
					fips = " FIPS"
				}
				t.Skipf("no fakeyk profile models firmware %v%s exactly; nothing to compare %v against", k.Version, fips, k)
			}
			var hwLog, fakeLog hwtest.Exchanges
			var keyRan, fakeRan bool
			onKey := t.Run("key", func(t *testing.T) {
				keyRan = true
				k.Reset(t)
				e := newHardwareEnv(t, k.Backend(), k.Serial, hardwareKeyVersion(k), k.FIPS)
				hardwareParityFlow(t, e, hwtest.UnlockOnConnect(k.Backend()), &hwLog)
			})
			onFake := t.Run("fake "+fw.String(), func(t *testing.T) {
				fakeRan = true
				e := newParityFakeEnv(t, fw, k.Serial)
				hardwareParityFlow(t, e, hwtest.UnlockOnConnect(e.baseBackend), &fakeLog)
			})
			if !keyRan || !fakeRan {
				// -run filtered out one side, leaving nothing to compare.
				return
			}
			if onKey != onFake {
				t.Errorf("the fake does not behave like the key (key passed: %v, fake passed: %v)", onKey, onFake)
			}
			if err := hwtest.Compare(&hwLog, &fakeLog); err != nil {
				t.Errorf("the fake does not answer like the key: %v", err)
			}
		})
	}
}
