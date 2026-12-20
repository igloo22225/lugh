package agent

// Shared harness for end-to-end tests that drive lugh's real setup, dump,
// storage, and daemon code paths over APDUs, either against an in-memory
// fakeyk card or against a physical test key (hardware build tag).
//
// In fake builds, TestMain (fakeyk_testmain_test.go) isolates HOME and
// XDG_CONFIG_HOME once for the whole process, trusts fakeyk's process-wide
// default attestation roots, shortens drain reconnects, and silences the
// standard logger, so environments share no mutable package state and
// firmware subtests run in parallel (see parallelIfSafe). Each fake card gets
// a unique serial, which keeps per-serial files under the shared HOME apart.
// Tests that inspect log output use captureLogs and must stay sequential. In
// hardware builds there is no such TestMain: environments isolate HOME with
// t.Setenv and change package variables per test, so nothing runs in
// parallel. All interactive state that the daemon goroutines read (PINs,
// prompts, notifications, the PIV client) is guarded by fakeEnv.mu.

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/hwtest"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	// fakeTestMainActive is set by the fake-build TestMain once it has
	// installed the process-wide state that lets environments run in
	// parallel. It is never set in hardware builds.
	fakeTestMainActive bool
	// fakeSerialCounter counts the serials handed out by nextFakeSerial.
	fakeSerialCounter atomic.Uint32
)

// parallelIfSafe marks t parallel when TestMain has made environments
// independent. Only call it from tests that own their fakeEnv and neither call
// t.Setenv nor captureLogs.
func parallelIfSafe(t *testing.T) {
	if fakeTestMainActive {
		t.Parallel()
	}
}

// nextFakeSerial returns a serial no other fake card in this process uses:
// fakeTestSerial, fakeTestSerial+1, ...
func nextFakeSerial() uint32 {
	return fakeTestSerial + fakeSerialCounter.Add(1) - 1
}

// smartcardPIVBackend adapts a smartcard.Backend (fakeyk, hwtest) to the
// piv.Backend transport, which always connects exclusively.
type smartcardPIVBackend struct{ smartcard.Backend }

func (b smartcardPIVBackend) Connect(reader string) (piv.Conn, error) {
	c, err := b.Backend.Connect(reader, smartcard.Exclusive)
	if err != nil {
		return nil, err
	}
	return smartcardPIVConn{c}, nil
}

// smartcardPIVConn closes like PC/SC SCardDisconnect(SCARD_LEAVE_CARD), which
// is what piv-go's own PC/SC transport does.
type smartcardPIVConn struct{ smartcard.Conn }

func (c smartcardPIVConn) Close() error { return c.Conn.Close(smartcard.LeaveCard) }

func newPIVClientFromSmartcard(b smartcard.Backend) *piv.Client {
	return &piv.Client{Backend: smartcardPIVBackend{b}}
}

// Firmware matrices.

// allSoftwareFirmwares lists every fakeyk profile lugh supports without
// native PQ hardware.
func allSoftwareFirmwares() []*fakeyk.Firmware {
	return []*fakeyk.Firmware{
		fakeyk.Firmware437, fakeyk.Firmware437NotSupported, fakeyk.Firmware524, fakeyk.Firmware542FIPS,
		fakeyk.Firmware543FIPS, fakeyk.Firmware571, fakeyk.Firmware574, fakeyk.Firmware574FIPS,
	}
}

// measuredECDHFirmwares lists the profiles whose key agreement (GENERAL
// AUTHENTICATE tag 85) was measured on hardware; others fail with
// fakeyk.ErrNotModeled.
func measuredECDHFirmwares() []*fakeyk.Firmware {
	return []*fakeyk.Firmware{
		fakeyk.Firmware524, fakeyk.Firmware542FIPS, fakeyk.Firmware543FIPS, fakeyk.Firmware574, fakeyk.Firmware574FIPS,
	}
}

// pre543Firmwares lists the profiles with the fragile-object crash bug.
func pre543Firmwares() []*fakeyk.Firmware {
	return []*fakeyk.Firmware{fakeyk.Firmware437, fakeyk.Firmware437NotSupported, fakeyk.Firmware524, fakeyk.Firmware542FIPS}
}

func post543Firmwares() []*fakeyk.Firmware {
	return []*fakeyk.Firmware{fakeyk.Firmware543FIPS, fakeyk.Firmware571, fakeyk.Firmware574, fakeyk.Firmware574FIPS}
}

func eachSoftwareFirmware(t *testing.T, fn func(*testing.T, *fakeEnv)) {
	eachFirmware(t, allSoftwareFirmwares(), fn)
}

func eachECDHFirmware(t *testing.T, fn func(*testing.T, *fakeEnv)) {
	eachFirmware(t, measuredECDHFirmwares(), fn)
}

func eachPre543Firmware(t *testing.T, fn func(*testing.T, *fakeEnv)) {
	eachFirmware(t, pre543Firmwares(), fn)
}

// eachSoftwareFirmwareSequential is eachSoftwareFirmware with sequential
// subtests, for tests that change process-wide state such as the standard
// logger's output (captureLogs).
func eachSoftwareFirmwareSequential(t *testing.T, fn func(*testing.T, *fakeEnv)) {
	t.Helper()
	runFirmwares(t, allSoftwareFirmwares(), false, fn)
}

// eachFirmware runs fn in a subtest per profile, each with a fresh
// factory-default card and environment. The subtests run in parallel when
// parallelIfSafe allows, so fn must not call t.Setenv or captureLogs.
func eachFirmware(t *testing.T, fws []*fakeyk.Firmware, fn func(*testing.T, *fakeEnv)) {
	t.Helper()
	runFirmwares(t, fws, true, fn)
}

func runFirmwares(t *testing.T, fws []*fakeyk.Firmware, parallel bool, fn func(*testing.T, *fakeEnv)) {
	t.Helper()
	for _, fw := range fws {
		name := fw.String()
		if fw == fakeyk.Firmware437NotSupported {
			// Firmware437 has the same version string.
			name += " 6A81"
		}
		t.Run(name, func(t *testing.T) {
			if parallel {
				parallelIfSafe(t)
			}
			fn(t, newFakeEnv(t, fw))
		})
	}
}

// Capability predicates. They depend only on version, fips, and fw, so they
// describe physical keys (fw == nil) as well as fake ones.

// supportsECDH reports whether PIV key agreement can be exercised: always on
// hardware, and on fakeyk only where it was measured.
func (e *fakeEnv) supportsECDH() bool {
	return e.fw == nil || slices.Contains(measuredECDHFirmwares(), e.fw)
}

func (e *fakeEnv) supportsEd25519() bool { return supportsEd25519(e.version) }

func (e *fakeEnv) supportsX25519() bool { return supportsEd25519(e.version) && !e.fips }

func (e *fakeEnv) supportsMetadata() bool {
	return e.version.Major > 5 || (e.version.Major == 5 && e.version.Minor >= 3)
}

// isFIPS57 reports a 5.7+ FIPS key: no X25519, no PIN policy never, and
// PIN-protected operations gated on non-default credentials.
func (e *fakeEnv) isFIPS57() bool { return e.fips && supportsEd25519(e.version) }

// isFragile reports firmware on which setup stages data objects.
func (e *fakeEnv) isFragile() bool { return needsSetupObjectStaging(e.version) }

func (e *fakeEnv) allowsPINNever() bool { return !e.isFIPS57() }

// hasOpenPGP reports whether SELECT OpenPGP succeeds; the measured 5.4.2 FIPS
// configuration disables it.
func (e *fakeEnv) hasOpenPGP() bool { return e.fw != fakeyk.Firmware542FIPS }

// defaultSignAlg is the signing suite lugh -setup picks for a fresh key
// without a config file (freshSigningSlots and upstreamUpgradeLayout).
func (e *fakeEnv) defaultSignAlg() string {
	if supportsEd25519(e.version) {
		return pqwire.KeyAlgoMLDSA44ED25519
	}
	return pqwire.KeyAlgoMLDSA87P384
}

func (e *fakeEnv) defaultKEMAlg() string {
	if e.supportsX25519() {
		return pqwire.KeyAlgoMLKEM768X25519
	}
	return pqwire.KeyAlgoMLKEM768P384
}

const (
	// fakeTestSerial is the first serial nextFakeSerial hands out.
	fakeTestSerial uint32 = 12345678
	// fakeDefaultPIN is valid on every profile, including the 8-character and
	// complexity rules of 5.7.4 FIPS.
	fakeDefaultPIN = "hunter22"
	// fakePINCancel queued as a PIN makes the prompt fail as if cancelled.
	fakePINCancel = "\x00cancel"
	// maxSetupPINFallbacks bounds how often one setup run may answer with the
	// harness PIN once its queue is drained, so a PIN that setup keeps
	// rejecting fails the run instead of looping forever.
	maxSetupPINFallbacks = 8
)

// fakeEnv is one card (fake or physical) plus an isolated user environment
// and scripted answers for every interactive prompt.
//
// Touch functions that block (waiting for the test to "touch") must be
// installed with setTouchFunc rather than card.SetTouchFunc: fakeDaemon.close
// cancels their context before it waits for the daemon's session lock, which
// the request awaiting the touch holds.
type fakeEnv struct {
	t        *testing.T
	card     *fakeyk.Card     // nil on hardware
	fw       *fakeyk.Firmware // nil on hardware
	version  piv.Version
	fips     bool
	serial   uint32
	hardware bool // backed by a physical key: keys must use touch policy never
	reader   string

	// baseBackend is the unwrapped transport; it implements AdvanceReader on fakeyk.
	baseBackend smartcard.Backend
	home        string
	sockDir     string

	mu sync.Mutex
	// backend and client are the possibly wrapped transport used by lugh.
	backend smartcard.Backend
	client  *piv.Client

	pin                  string
	setupPINQueue        []string
	setupPINFallbacks    int // harness-PIN answers in the current setup run
	confirmQueue         []bool
	confirmDefault       bool
	confirmLog           []string
	replaceInput         string
	nonPQInput           string
	unverifiedPre53Input string
	upstreamUpgradeInput string
	agentPINQueue        []string
	onAgentPrompt        func()
	promptRetries        []int
	notifications        []slotConfig

	// touchCtx parents the contexts of touch functions installed by
	// setTouchFunc; cancelPendingTouch cancels it and keeps it canceled
	// until every touchHolds caller resumes.
	touchCtx    context.Context
	touchCancel context.CancelFunc
	touchHolds  int
}

// newFakeEnv creates a factory-default fake card with a unique serial. The
// test fails if the card ever crashes (see fakeyk.ErrCrashed).
func newFakeEnv(t *testing.T, fw *fakeyk.Firmware, opts ...fakeyk.Option) *fakeEnv {
	t.Helper()
	serial := nextFakeSerial()
	card := fakeyk.NewTest(t, fw, serial, opts...)
	v := fw.Version()
	e := newEnv(t, fakeyk.NewBackend(card), serial, piv.Version{Major: v.Major, Minor: v.Minor, Patch: v.Patch}, fw.FIPS())
	e.card, e.fw = card, fw
	if fakeTestMainActive {
		// TestMain already trusts the default root every card chains to.
		return e
	}
	// Fake attestations chain to the card's own root, not Yubico's. This
	// changes a package variable: not for parallel tests.
	roots := x509.NewCertPool()
	roots.AddCert(card.AttestationRoot())
	prev := attestationVerifier
	attestationVerifier = piv.Verifier{Roots: roots}
	t.Cleanup(func() { attestationVerifier = prev })
	return e
}

// newHardwareEnv wraps a physical test key's backend (from hwtest). Every
// connection reads the serial number, unlocking hwtest's write guard, and
// setup generates keys with touch policy never so runs stay unattended. It
// changes a package variable: not for parallel tests.
func newHardwareEnv(t *testing.T, backend smartcard.Backend, serial uint32, version piv.Version, fips bool) *fakeEnv {
	t.Helper()
	e := newEnv(t, hwtest.UnlockOnConnect(backend), serial, version, fips)
	e.hardware = true
	prevTouch := defaultSetupTouchPolicy
	defaultSetupTouchPolicy = piv.TouchPolicyNever
	t.Cleanup(func() { defaultSetupTouchPolicy = prevTouch })
	return e
}

// newEnv uses TestMain's shared HOME while fakeTestMainActive; otherwise it
// isolates HOME and XDG_CONFIG_HOME per test with t.Setenv.
func newEnv(t *testing.T, backend smartcard.Backend, serial uint32, version piv.Version, fips bool) *fakeEnv {
	t.Helper()
	var home string
	if fakeTestMainActive {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			t.Fatalf("reading home directory: %v", err)
		}
	} else {
		home = t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	}
	// UNIX socket paths are limited to ~104 bytes; t.TempDir can exceed that.
	sockDir, err := os.MkdirTemp("", "lugh-t-*")
	if err != nil {
		t.Fatalf("creating socket directory: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	readers, err := backend.Readers()
	if err != nil || len(readers) == 0 {
		t.Fatalf("listing readers: %v (%d found)", err, len(readers))
	}
	e := &fakeEnv{
		t: t, version: version, fips: fips, serial: serial, reader: readers[0],
		baseBackend: backend, home: home, sockDir: sockDir, pin: fakeDefaultPIN,
	}
	e.setBackend(backend)
	return e
}

// setBackend replaces the transport used by every later connection,
// including daemon reconnects.
func (e *fakeEnv) setBackend(b smartcard.Backend) {
	client := newPIVClientFromSmartcard(b)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.backend, e.client = b, client
}

// wrapBackend stacks fn on the current transport (e.g. a fakeyk.FaultBackend);
// use setBackend(e.baseBackend) to remove all wrappers.
func (e *fakeEnv) wrapBackend(fn func(smartcard.Backend) smartcard.Backend) {
	e.mu.Lock()
	current := e.backend
	e.mu.Unlock()
	e.setBackend(fn(current))
}

func (e *fakeEnv) pivClient() *piv.Client {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.client
}

func (e *fakeEnv) readerName() string { return e.reader }

// advanceReader advances the fake card's clock without connecting. Physical
// keys only have the wall clock, so it sleeps instead.
func (e *fakeEnv) advanceReader(d time.Duration) {
	e.t.Helper()
	if e.hardware {
		time.Sleep(d)
		return
	}
	adv, ok := e.baseBackend.(interface {
		AdvanceReader(string, time.Duration) error
	})
	if !ok {
		e.t.Fatalf("backend %T cannot advance the reader clock", e.baseBackend)
	}
	if err := adv.AdvanceReader(e.readerName(), d); err != nil {
		e.t.Fatalf("advancing reader clock: %v", err)
	}
}

// openYK connects like lugh does. The connection is exclusive: close it
// before running setup or letting a daemon reconnect.
func (e *fakeEnv) openYK() (*piv.YubiKey, error) {
	return openYKWithClient(e.pivClient())
}

func (e *fakeEnv) mustOpenYK() *piv.YubiKey {
	e.t.Helper()
	yk, err := e.openYK()
	if err != nil {
		e.t.Fatalf("opening card: %v", err)
	}
	return yk
}

// Touch.

// setTouchFunc installs fn as the fake card's touch function (see
// fakeyk.Card.SetTouchFunc); nil restores immediate touches. Besides the
// card's own cancellation, fn's context is canceled by cancelPendingTouch, so
// a blocking fn must return once ctx is done.
func (e *fakeEnv) setTouchFunc(fn func(context.Context) bool) {
	e.t.Helper()
	if e.card == nil {
		e.t.Fatal("setTouchFunc needs a fake card")
	}
	if fn == nil {
		e.card.SetTouchFunc(nil)
		return
	}
	e.card.SetTouchFunc(func(ctx context.Context) bool {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		e.mu.Lock()
		parent := e.touchContextLocked()
		e.mu.Unlock()
		defer context.AfterFunc(parent, cancel)()
		return fn(ctx)
	})
}

// touchContextLocked returns the parent context of setTouchFunc touches. The
// caller must hold e.mu.
func (e *fakeEnv) touchContextLocked() context.Context {
	if e.touchCtx == nil {
		e.touchCtx, e.touchCancel = context.WithCancel(context.Background())
	}
	return e.touchCtx
}

// cancelPendingTouch cancels the context of every running setTouchFunc touch
// and of those that start before resume is called; later touches get a fresh
// context again. It does not unplug the card.
func (e *fakeEnv) cancelPendingTouch() (resume func()) {
	e.mu.Lock()
	e.touchContextLocked()
	e.touchCancel()
	e.touchHolds++
	e.mu.Unlock()
	return sync.OnceFunc(func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.touchHolds--; e.touchHolds == 0 {
			e.touchCtx, e.touchCancel = nil, nil
		}
	})
}

// Scripted interaction.

// setPIN changes the PIN the harness answers with; it does not touch the card.
func (e *fakeEnv) setPIN(pin string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pin = pin
}

// queueSetupPINs scripts the next setup PIN prompts (current, new, repeat,
// storage...); once drained, prompts answer with the harness PIN.
func (e *fakeEnv) queueSetupPINs(pins ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.setupPINQueue = append(e.setupPINQueue, pins...)
}

func (e *fakeEnv) queueConfirms(answers ...bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.confirmQueue = append(e.confirmQueue, answers...)
}

// setConfirmDefault sets the answer once the confirm queue is drained.
func (e *fakeEnv) setConfirmDefault(v bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.confirmDefault = v
}

// confirmQuestions returns every question passed to setupIO.confirm.
func (e *fakeEnv) confirmQuestions() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.confirmLog)
}

// The approve helpers type the exact phrase each destructive prompt requires;
// without them every such prompt is declined.

func (e *fakeEnv) approveReplacement() { e.setInput(&e.replaceInput, "YESIMSUREIWANTTOWIPEKEYS\n") }

func (e *fakeEnv) approveNonPQ() { e.setInput(&e.nonPQInput, "YESNONPQ\n") }

func (e *fakeEnv) approveUnverifiedPre53() { e.setInput(&e.unverifiedPre53Input, "YESIMSURE\n") }

func (e *fakeEnv) approveUpstreamUpgrade() { e.setInput(&e.upstreamUpgradeInput, "yes\n") }

func (e *fakeEnv) resetApprovals() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.replaceInput, e.nonPQInput, e.unverifiedPre53Input, e.upstreamUpgradeInput = "", "", "", ""
}

func (e *fakeEnv) setInput(field *string, v string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	*field = v
}

func (e *fakeEnv) input(field *string) io.Reader {
	e.mu.Lock()
	defer e.mu.Unlock()
	return strings.NewReader(*field)
}

// queueAgentPINs scripts the daemon's next PIN prompts; once drained, it
// answers with the harness PIN.
func (e *fakeEnv) queueAgentPINs(pins ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.agentPINQueue = append(e.agentPINQueue, pins...)
}

// setOnAgentPrompt runs fn on every daemon PIN prompt, while the daemon holds
// its session lock: fn must not issue agent requests synchronously.
func (e *fakeEnv) setOnAgentPrompt(fn func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onAgentPrompt = fn
}

// prompts returns the retry counter shown at each daemon PIN prompt.
func (e *fakeEnv) prompts() []int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.promptRetries)
}

func (e *fakeEnv) resetPrompts() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.promptRetries = nil
}

// notified returns the identities for which the daemon showed a touch
// notification.
func (e *fakeEnv) notified() []slotConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.notifications)
}

func (e *fakeEnv) resetNotified() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.notifications = nil
}

func (e *fakeEnv) nextSetupPIN() ([]byte, error) {
	e.mu.Lock()
	pin := e.pin
	if len(e.setupPINQueue) > 0 {
		pin, e.setupPINQueue = e.setupPINQueue[0], e.setupPINQueue[1:]
	} else if e.setupPINFallbacks++; e.setupPINFallbacks > maxSetupPINFallbacks {
		e.mu.Unlock()
		return nil, errors.New("fakeEnv: repeated fallback PIN rejected")
	}
	e.mu.Unlock()
	if pin == fakePINCancel {
		return nil, errors.New("cancelled")
	}
	return []byte(pin), nil
}

func (e *fakeEnv) answerConfirm(question string) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.confirmLog = append(e.confirmLog, question)
	if len(e.confirmQueue) == 0 {
		return e.confirmDefault, nil
	}
	answer := e.confirmQueue[0]
	e.confirmQueue = e.confirmQueue[1:]
	return answer, nil
}

// agentPIN implements ykSession.pinPrompt.
func (e *fakeEnv) agentPIN(_ uint32, retries int) (string, error) {
	e.mu.Lock()
	e.promptRetries = append(e.promptRetries, retries)
	pin, hook := e.pin, e.onAgentPrompt
	if len(e.agentPINQueue) > 0 {
		pin, e.agentPINQueue = e.agentPINQueue[0], e.agentPINQueue[1:]
	}
	e.mu.Unlock()
	if hook != nil {
		hook()
	}
	if pin == fakePINCancel {
		return "", errors.New("cancelled")
	}
	return pin, nil
}

// recordNotification implements ykSession.notify without OS dialogs.
func (e *fakeEnv) recordNotification(sc slotConfig) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.notifications = append(e.notifications, sc)
	return nil
}

// setupIO routes setup prompts to the scripted answers. Destructive
// confirmations go through the real prompt_pq.go parsers, which print their
// warnings to out.
func (e *fakeEnv) setupIO(out, errOut io.Writer) *setupIO {
	return &setupIO{
		out:     out,
		errOut:  errOut,
		readPIN: e.nextSetupPIN,
		confirm: e.answerConfirm,
		confirmReplacement: func() error {
			return readSetupReplacementConfirmation(e.input(&e.replaceInput), out)
		},
		confirmNonPQ: func(slots []slotConfig) error {
			return readNonPQConfirmation(e.input(&e.nonPQInput), out, slots)
		},
		confirmUnverifiedPre53: func(slots []slotConfig, hasConfigFile bool) error {
			return readUnverifiedPre53Confirmation(e.input(&e.unverifiedPre53Input), out, slots, hasConfigFile)
		},
		confirmUpstreamUpgrade: func() error {
			return readUpstreamUpgradeConfirmation(e.input(&e.upstreamUpgradeInput), out)
		},
	}
}

// CLI entry points.

// writeConfig writes yaml to a new file outside the discovery path, so
// configless runs stay configless.
func (e *fakeEnv) writeConfig(yaml string) string {
	e.t.Helper()
	f, err := os.CreateTemp(e.t.TempDir(), "config-*.yaml")
	if err != nil {
		e.t.Fatalf("creating config: %v", err)
	}
	_, err = f.WriteString(yaml)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		e.t.Fatalf("writing config: %v", err)
	}
	return f.Name()
}

// runSetup runs lugh -setup [-config=cfgPath].
func (e *fakeEnv) runSetup(cfgPath string, explicitCfg bool) (stdout, stderr string, err error) {
	e.mu.Lock()
	e.setupPINFallbacks = 0
	e.mu.Unlock()
	var out, errOut bytes.Buffer
	err = runSetupWithClient(e.pivClient(), cfgPath, explicitCfg, e.setupIO(&out, &errOut))
	return out.String(), errOut.String(), err
}

func (e *fakeEnv) runSetupConfigless() (stdout, stderr string, err error) {
	return e.runSetup("", false)
}

func (e *fakeEnv) runSetupYAML(yaml string) (stdout, stderr string, err error) {
	return e.runSetup(e.writeConfig(yaml), true)
}

// setupFreshConfigless runs configless setup on a factory-default card,
// choosing pin as the new PIN and PUK; the harness PIN becomes pin. Use
// runSetupConfigless with queueSetupPINs for other PIN sequences.
func (e *fakeEnv) setupFreshConfigless(pin string) (stdout, stderr string, err error) {
	defer e.scriptFreshSetupPINs(pin)()
	return e.runSetupConfigless()
}

// setupFreshYAML is setupFreshConfigless with the config yaml.
func (e *fakeEnv) setupFreshYAML(yaml, pin string) (stdout, stderr string, err error) {
	defer e.scriptFreshSetupPINs(pin)()
	return e.runSetupYAML(yaml)
}

// scriptFreshSetupPINs replaces the setup PIN queue with a factory-default
// card's prompts: the current PIN (empty for the default), then the new PIN
// and its repeat. Staged firmware verifies the default PIN itself, so it asks
// no current PIN. The harness PIN becomes pin for prompts after the queue.
// The returned func, deferred until setup returns, drops unconsumed entries;
// if the new PIN was never fully entered, the card kept its PIN, so it also
// restores the previous harness PIN.
func (e *fakeEnv) scriptFreshSetupPINs(pin string) (done func()) {
	queue := []string{"", pin, pin}
	if e.isFragile() {
		queue = queue[1:]
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prevPIN := e.pin
	e.pin = pin
	e.setupPINQueue = queue
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if len(e.setupPINQueue) > 0 {
			e.pin = prevPIN
			e.setupPINQueue = nil
		}
	}
}

// resetRandom feeds piv-go's ykReset, which draws the wrong PIN and then the
// wrong PUK it uses to block both as crypto/rand.Int(r, 100_000_000). That
// reads 4 bytes and masks the first to its low 3 bits (max-1 has 27 bits), so
// both draws are accepted at once: 0x05790123 = 91816227 and 0x04ee1234 =
// 82711092. Uniform draws are below 100000 one time in a thousand, too short
// for the card's 6-digit minimum, and the reset then fails with a length
// error instead of a retry count.
var resetRandom = []byte{0x05, 0x79, 0x01, 0x23, 0x04, 0xee, 0x12, 0x34}

const (
	resetBlockingPIN = "91816227"
	resetBlockingPUK = "82711092"
)

// runReset runs lugh -setup -really-delete-all-piv-keys, answering the
// confirmation with confirmLine (e.g. "delete\n"). On fake cards, the PIN
// and PUK are blocked with resetBlockingPIN and resetBlockingPUK, which the
// card's real credentials must not equal.
func (e *fakeEnv) runReset(confirmLine string) (stdout string, err error) {
	client := e.pivClient()
	if !e.hardware {
		e.mu.Lock()
		pin := e.pin
		e.mu.Unlock()
		if pin == resetBlockingPIN || pin == resetBlockingPUK {
			return "", fmt.Errorf("fakeEnv: harness PIN %s would unblock the reset", pin)
		}
		client = &piv.Client{Backend: client.Backend, Rand: io.MultiReader(bytes.NewReader(resetRandom), rand.Reader)}
	}
	yk, err := openYKWithClient(client)
	if err != nil {
		return "", err
	}
	defer yk.Close()
	var out bytes.Buffer
	err = runResetWithIO(yk, strings.NewReader(confirmLine), &out)
	return out.String(), err
}

func (e *fakeEnv) runDump(cfg parsedConfig) (stdout string, err error) {
	var out bytes.Buffer
	err = runDumpWithClient(e.pivClient(), cfg, &out)
	return out.String(), err
}

// runDumpConfigless runs lugh -dump with the discovered (normally absent)
// config, optionally with attestation enabled.
func (e *fakeEnv) runDumpConfigless(attestation bool) (stdout string, err error) {
	cfg, _, err := loadCLIConfig("", false)
	if err != nil {
		return "", err
	}
	cfg.Attestation = cfg.Attestation || attestation
	return e.runDump(cfg)
}

// runStorage runs lugh -storage, answering its PIN prompt with pin.
func (e *fakeEnv) runStorage(pin string) (stdout, stderr string, err error) {
	var out, errOut bytes.Buffer
	err = runPIVStorageWithClient(e.pivClient(), &out, &errOut, func() ([]byte, error) {
		if pin == fakePINCancel {
			return nil, errors.New("cancelled")
		}
		return []byte(pin), nil
	})
	return out.String(), errOut.String(), err
}

// shortDrainReconnect speeds up setup's reconnect polling after a staged
// object drain. TestMain already did so while fakeTestMainActive; otherwise
// it changes a package variable: not for parallel tests.
func (e *fakeEnv) shortDrainReconnect() {
	if fakeTestMainActive {
		return
	}
	prev := drainReconnectInterval
	drainReconnectInterval = 2 * time.Millisecond
	e.t.Cleanup(func() { drainReconnectInterval = prev })
}

// logCapture collects the standard logger's output. Daemon goroutines log
// concurrently, so reads are synchronized with writes.
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logCapture) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logCapture) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// silenceLogs keeps the standard logger quiet for the test. TestMain already
// discards it while fakeTestMainActive; otherwise it captures the output.
func (e *fakeEnv) silenceLogs() {
	if !fakeTestMainActive {
		e.captureLogs()
	}
}

// captureLogs redirects the standard logger (without timestamps) until the
// test ends. It changes process-wide state: not for parallel tests.
func (e *fakeEnv) captureLogs() *logCapture {
	c := new(logCapture)
	out, flags := log.Writer(), log.Flags()
	log.SetOutput(c)
	log.SetFlags(0)
	e.t.Cleanup(func() {
		log.SetOutput(out)
		log.SetFlags(flags)
	})
	return c
}

// Daemon.

// fakeDaemon is a running lugh agent serving the env's card on real UNIX
// sockets under env.sockDir.
type fakeDaemon struct {
	env     *fakeEnv
	session *ykSession

	closeOnce sync.Once // close's shutdown; concurrent callers await it

	mu     sync.Mutex
	closed bool
	conns  []net.Conn     // client ends opened by dial and pipe
	wg     sync.WaitGroup // pipe servers; Add only under mu while !closed
}

// startDaemon starts the agent like runAgent: it installs the card if one is
// reachable (or starts offline), then opens every identity socket. Errors are
// those runAgent would exit with. The daemon stops when the test ends.
func (e *fakeEnv) startDaemon(cfg parsedConfig) (*fakeDaemon, error) {
	base := filepath.Join(e.sockDir, "lugh")
	s := &ykSession{
		cfg:        cfg,
		socketPath: base,
		connect: func() (agentToken, error) {
			// Avoid returning a typed nil *piv.YubiKey as a non-nil agentToken.
			yk, err := openYKWithClient(e.pivClient())
			if err != nil {
				return nil, err
			}
			return yk, nil
		},
		pinPrompt: e.agentPIN,
		notify:    e.recordNotification,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if yk, openErr := s.connect(); openErr == nil {
		var layout runtimeLayout
		layout, err = s.installToken(yk)
		if err == nil && !cfg.ExplicitSlots && layout.enrollmentAbsent && upstreamUpgradeEligible(yk) {
			log.Printf(daemonPQUpgradeSuggestion, base)
		}
	} else {
		s.slots, err = offlineRuntimeSlots(cfg)
		s.offline = true
	}
	if err != nil {
		return nil, err
	}
	if err := s.listen(s.slots...); err != nil {
		s.closeToken()
		return nil, err
	}
	d := &fakeDaemon{env: e, session: s}
	e.t.Cleanup(d.close)
	return d, nil
}

// startDaemonConfigless starts the agent with the discovered (normally
// absent) config, like lugh -l.
func (e *fakeEnv) startDaemonConfigless() (*fakeDaemon, error) {
	cfg, _, err := loadCLIConfig("", false)
	if err != nil {
		return nil, err
	}
	return e.startDaemon(cfg)
}

func (e *fakeEnv) startDaemonYAML(yaml string) (*fakeDaemon, error) {
	cfg, err := loadConfig(e.writeConfig(yaml))
	if err != nil {
		return nil, err
	}
	return e.startDaemon(cfg)
}

// socketPath returns the socket of the identity named name ("" for the base
// socket).
func (d *fakeDaemon) socketPath(name string) string {
	return socketPathForSlot(d.session.socketPath, slotConfig{Name: name})
}

// track registers client for close to end and, if serve is non-nil, runs
// serve in a goroutine that close awaits. Once the daemon is closed, it
// closes client instead and reports false.
func (d *fakeDaemon) track(client net.Conn, serve func()) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		client.Close()
		return false
	}
	d.conns = append(d.conns, client)
	if serve != nil {
		d.wg.Go(serve)
	}
	return true
}

// dial connects to an identity socket like an SSH client.
func (d *fakeDaemon) dial(name string) (agent.ExtendedAgent, func()) {
	t := d.env.t
	t.Helper()
	conn, err := net.Dial("unix", d.socketPath(name))
	if err != nil {
		t.Fatalf("dialing %s: %v", d.socketPath(name), err)
	}
	// After close, requests fail on the closed connection.
	d.track(conn, nil)
	return agent.NewClient(conn), func() { conn.Close() }
}

// pipe serves the named identity over an in-memory connection, bypassing the
// socket listener. After close, requests fail on the closed connection.
func (d *fakeDaemon) pipe(name string) (agent.ExtendedAgent, func()) {
	t := d.env.t
	t.Helper()
	d.session.mu.Lock()
	i := slices.IndexFunc(d.session.agents, func(a *Agent) bool { return a.slotConfig.Name == name })
	var a *Agent
	if i >= 0 {
		a = d.session.agents[i]
	}
	d.session.mu.Unlock()
	if a == nil {
		t.Fatalf("daemon serves no identity named %q", name)
	}
	client, server := net.Pipe()
	if !d.track(client, func() { a.serveConn(server) }) {
		server.Close()
	}
	return agent.NewClient(client), func() { client.Close() }
}

// close stops the daemon like SIGTERM: client connections end, pending
// setTouchFunc touches are canceled, listeners and the card connection close,
// and in-process pipe servers are awaited. Servers of dialed connections exit
// as soon as they read EOF from their closed client ends. Concurrent and
// later calls wait for the first to finish, then do nothing.
func (d *fakeDaemon) close() {
	d.closeOnce.Do(d.shutdown)
}

func (d *fakeDaemon) shutdown() {
	d.mu.Lock()
	d.closed = true
	conns := d.conns
	d.conns = nil
	d.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
	// A request awaiting a touch holds the session lock.
	defer d.env.cancelPendingTouch()()
	s := d.session
	s.mu.Lock()
	s.closing = true
	for _, l := range s.listeners {
		l.Close()
	}
	s.closeToken()
	s.mu.Unlock()
	d.wg.Wait()
}

// Public keys and cryptographic checks, matching
// internal/testutil/yubikeyverify.

// parsePublicKeyLine parses an OpenSSH authorized_keys line ("type base64
// [comment]") of any key type lugh serves.
func parsePublicKeyLine(line string) (ssh.PublicKey, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil, fmt.Errorf("public key line %q: want \"<type> <base64>\"", line)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, fmt.Errorf("public key line %q: %w", line, err)
	}
	var key ssh.PublicKey
	switch fields[0] {
	case pqwire.KeyAlgoMLDSA44ED25519, pqwire.KeyAlgoMLDSA87P384,
		pqwire.KeyAlgoMLKEM768X25519, pqwire.KeyAlgoMLKEM768P256, pqwire.KeyAlgoMLKEM768P384:
		key, err = pqwire.ParsePublicKey(blob)
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoED25519:
		key, err = ssh.ParsePublicKey(blob)
	default:
		return nil, fmt.Errorf("public key line %q: unsupported key type", line)
	}
	if err != nil {
		return nil, fmt.Errorf("public key line %q: %w", line, err)
	}
	if key.Type() != fields[0] || !bytes.Equal(key.Marshal(), blob) {
		return nil, fmt.Errorf("public key line %q: type does not match its encoding", line)
	}
	return key, nil
}

// parseDumpOutput parses printKeys output. keys maps each identity's display
// name (slotDisplayName) to its SSH public key, for both signing ("Key (...)")
// and encryption identities. attestations maps the same names (without the
// "; both hardware components" / "; classical component only" suffix) to the
// "leaf[|classical]|device" base64 bundle. UNUSED, NO KEY, and ERROR entries
// and bare ML-DSA PEM keys are not SSH identities and are skipped.
func parseDumpOutput(dump string) (keys map[string]ssh.PublicKey, attestations map[string]string, err error) {
	keys, attestations = make(map[string]ssh.PublicKey), make(map[string]string)
	// Identity names seen so far (including UNUSED and failed ones), and the
	// latest, whose attestation follows it.
	identities := make(map[string]bool)
	lastName := ""
	inPEM := false
	for line := range strings.Lines(dump) {
		line = strings.TrimSuffix(line, "\n")
		if inPEM {
			inPEM = !strings.HasPrefix(line, "-----END ")
			continue
		}
		if strings.HasPrefix(line, msgKeyMLDSALabel+" (") {
			inPEM = true
			continue
		}
		var label string
		switch {
		case strings.HasPrefix(line, msgKeyLabel+" ("):
			label = msgKeyLabel
		case strings.HasPrefix(line, msgKeyEncryptionLabel+" ("):
			label = msgKeyEncryptionLabel
		case strings.HasPrefix(line, "Attestation ("):
			label = "Attestation"
		default:
			continue
		}
		// Display names can contain ")" (e.g. "Retired(82)"); values cannot
		// contain "): ".
		rest := strings.TrimPrefix(line, label+" (")
		i := strings.LastIndex(rest, "): ")
		if i < 0 {
			return nil, nil, fmt.Errorf("malformed dump line %q", line)
		}
		name, value := rest[:i], rest[i+len("): "):]
		if label == "Attestation" {
			attestations[attestedIdentity(name, lastName, identities)] = value
			continue
		}
		identities[name], lastName = true, name
		if value == "UNUSED" || strings.HasPrefix(value, "NO KEY") || strings.HasPrefix(value, "ERROR: ") {
			continue
		}
		key, err := parsePublicKeyLine(value)
		if err != nil {
			return nil, nil, fmt.Errorf("identity %s: %w", name, err)
		}
		keys[name] = key
	}
	return keys, attestations, nil
}

// attestedIdentity strips the component qualifier printIdentityAttestation
// appends to label, unless the qualifier is part of an identity's own name.
func attestedIdentity(label, lastName string, identities map[string]bool) string {
	stripped := label
	for _, suffix := range []string{msgAttestBothHardwareComponents, msgAttestClassicalComponentOnly} {
		if base, ok := strings.CutSuffix(label, suffix); ok {
			if base == lastName {
				return base
			}
			stripped = base
		}
	}
	if identities[label] {
		return label
	}
	return stripped
}

// The verify helpers report with t.Errorf and return, so they can also run in
// goroutines.

// verifySignOp signs msg through the agent and verifies the signature; for
// composite keys, pqwire verifies both the classical and ML-DSA components.
func verifySignOp(t *testing.T, c agent.ExtendedAgent, pub ssh.PublicKey, msg []byte) {
	t.Helper()
	sig, err := c.Sign(pub, msg)
	if err != nil {
		t.Errorf("signing with %s: %v", pub.Type(), err)
		return
	}
	if sig == nil || sig.Format != pub.Type() {
		t.Errorf("signature %v: want format %q", sig, pub.Type())
		return
	}
	if err := pub.Verify(msg, sig); err != nil {
		t.Errorf("verifying %s signature: %v", pub.Type(), err)
	}
}

// verifyKEMOp encapsulates to pub (ML-KEM-768 plus ephemeral ECDH) and checks
// that the agent derives the same combined shared secret.
func verifyKEMOp(t *testing.T, c agent.ExtendedAgent, pub *pqwire.KEMPublicKey) {
	t.Helper()
	pqSecret, ciphertext := pub.PQ().Encapsulate()
	curve := pub.Classical().Curve()
	ephemeral, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Errorf("generating ephemeral key: %v", err)
		return
	}
	classicalSecret, err := ephemeral.ECDH(pub.Classical())
	if err != nil {
		t.Errorf("ephemeral ECDH: %v", err)
		return
	}
	flags := pqwire.SignatureFlagMLKEM768X25519
	switch curve {
	case ecdh.P256():
		flags = pqwire.SignatureFlagMLKEM768P256
	case ecdh.P384():
		flags = pqwire.SignatureFlagMLKEM768P384
	}
	sig, err := c.SignWithFlags(pub, append(ciphertext, ephemeral.PublicKey().Bytes()...), flags)
	if err != nil {
		t.Errorf("decapsulating with %s: %v", pub.Type(), err)
		return
	}
	want := pub.CombineSecrets(pqSecret, classicalSecret, ephemeral.PublicKey())
	if sig == nil || sig.Format != pub.Type() || len(sig.Rest) != 0 || len(sig.Blob) != 32 || !bytes.Equal(sig.Blob, want) {
		t.Errorf("%s response %v does not carry the expected combined shared secret", pub.Type(), sig)
	}
}

// verifyClassicalECDHOp runs an ephemeral P-256 key agreement with an
// ecdh-classical identity and checks the shared secret.
func verifyClassicalECDHOp(t *testing.T, c agent.ExtendedAgent, pub ssh.PublicKey) {
	t.Helper()
	cpk, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		t.Errorf("%s is not a classical key", pub.Type())
		return
	}
	ecdsaPub, ok := cpk.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok || ecdsaPub.Curve != elliptic.P256() {
		t.Errorf("%s is not a P-256 key", pub.Type())
		return
	}
	cardPub, err := ecdsaPub.ECDH()
	if err != nil {
		t.Errorf("converting card key: %v", err)
		return
	}
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Errorf("generating ephemeral key: %v", err)
		return
	}
	want, err := ephemeral.ECDH(cardPub)
	if err != nil {
		t.Errorf("ephemeral ECDH: %v", err)
		return
	}
	sig, err := c.SignWithFlags(pub, ephemeral.PublicKey().Bytes(), SignatureFlagECDH)
	if err != nil {
		t.Errorf("ECDH with %s: %v", pub.Type(), err)
		return
	}
	var got struct{ Secret []byte }
	if sig == nil || sig.Format != KeyAlgoECDH256 || ssh.Unmarshal(sig.Blob, &got) != nil || !bytes.Equal(got.Secret, want) {
		t.Errorf("ECDH response %v does not carry the expected shared secret", sig)
	}
}

// verifySocketIdentity checks that a socket serves exactly expected and that
// the key works: KEM identities decapsulate, others sign.
func verifySocketIdentity(t *testing.T, sockPath string, expected ssh.PublicKey) {
	t.Helper()
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		t.Errorf("dialing %s: %v", sockPath, err)
		return
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		t.Errorf("setting deadline: %v", err)
		return
	}
	c := agent.NewClient(conn)
	keys, err := c.List()
	if err != nil {
		t.Errorf("listing %s: %v", sockPath, err)
		return
	}
	if len(keys) != 1 || !bytes.Equal(keys[0].Blob, expected.Marshal()) {
		t.Errorf("%s serves %v, want only %s", sockPath, keys, ssh.MarshalAuthorizedKey(expected))
		return
	}
	if kem, ok := expected.(*pqwire.KEMPublicKey); ok {
		verifyKEMOp(t, c, kem)
		return
	}
	msg := make([]byte, 32)
	rand.Read(msg)
	verifySignOp(t, c, expected, msg)
}

// Card-state seeding over real APDUs. Each helper opens and closes its own
// exclusive connection, so no daemon may hold the card meanwhile.

// pivmanProtectedManagementKey is the pivman data object (5FFF00) with the
// "management key stored in protected metadata" flag that ykman writes.
var pivmanProtectedManagementKey = []byte{0x80, 0x03, 0x81, 0x01, 0x02}

// seedUpstreamYubikeyAgent reproduces upstream yubikey-agent -setup: PIN and
// PUK set to pin, a random management key in protected metadata (5FC109),
// and a P-256 key in slot 9a with a certificate issued by O=yubikey-agent.
// withPivmanFlag also writes ykman's 5FFF00 flag, which upstream never does.
// The harness PIN becomes pin.
func (e *fakeEnv) seedUpstreamYubikeyAgent(pin string, withPivmanFlag bool) (ssh.PublicKey, []byte) {
	e.t.Helper()
	mgmt := e.seedCredentials(pin, pin, true, withPivmanFlag)
	touch := piv.TouchPolicyAlways
	if e.hardware {
		touch = piv.TouchPolicyNever
	}
	yk := e.mustOpenYK()
	defer yk.Close()
	pub, err := yk.GenerateKey(mgmt, piv.SlotAuthentication, piv.Key{
		Algorithm: piv.AlgorithmEC256, PINPolicy: piv.PINPolicyOnce, TouchPolicy: touch,
	})
	if err != nil {
		e.t.Fatalf("generating upstream key: %v", err)
	}
	if err := yk.SetCertificate(mgmt, piv.SlotAuthentication, e.testCertificate(pub, "yubikey-agent")); err != nil {
		e.t.Fatalf("storing upstream certificate: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		e.t.Fatalf("converting upstream key: %v", err)
	}
	return sshPub, mgmt
}

// seedOtherToolCredentials configures non-default credentials as another PIV
// tool would and returns the new management key. With setPivmanFlag the key
// is PIN-protected like ykman --protect (5FC109 plus the 5FFF00 flag);
// without it the key is stored nowhere on the card. The harness PIN becomes
// pin.
func (e *fakeEnv) seedOtherToolCredentials(pin, puk string, setPivmanFlag bool) []byte {
	e.t.Helper()
	return e.seedCredentials(pin, puk, setPivmanFlag, setPivmanFlag)
}

// seedCredentials changes PIN, PUK, then the management key, the order 5.7.4
// FIPS requires before it accepts protected writes.
func (e *fakeEnv) seedCredentials(pin, puk string, storeMgmt, pivmanFlag bool) []byte {
	e.t.Helper()
	yk := e.mustOpenYK()
	defer yk.Close()
	if err := yk.SetPIN(piv.DefaultPIN, pin); err != nil {
		e.t.Fatalf("changing PIN: %v", err)
	}
	e.setPIN(pin)
	if err := yk.SetPUK(piv.DefaultPUK, puk); err != nil {
		e.t.Fatalf("changing PUK: %v", err)
	}
	mgmt := make([]byte, 24)
	rand.Read(mgmt)
	if err := yk.SetManagementKey(piv.DefaultManagementKey, mgmt); err != nil {
		e.t.Fatalf("changing management key: %v", err)
	}
	if storeMgmt {
		if err := yk.SetMetadata(mgmt, &piv.Metadata{ManagementKey: &mgmt}); err != nil {
			e.t.Fatalf("storing protected management key: %v", err)
		}
	}
	if pivmanFlag {
		if err := yk.WriteObject(mgmt, 0x5fff00, pivmanProtectedManagementKey); err != nil {
			e.t.Fatalf("writing pivman flag: %v", err)
		}
	}
	return mgmt
}

// seedSlotKey generates a key in slot. withCert also stores a certificate for
// it, issued by a throwaway test CA so no PIN or touch is needed. On 5.7.4
// FIPS, seed credentials first: generation is refused while any is default.
func (e *fakeEnv) seedSlotKey(mgmt []byte, slot piv.Slot, key piv.Key, withCert bool) crypto.PublicKey {
	e.t.Helper()
	if e.hardware {
		// Physical test keys run unattended.
		key.TouchPolicy = piv.TouchPolicyNever
	}
	yk := e.mustOpenYK()
	defer yk.Close()
	pub, err := yk.GenerateKey(mgmt, slot, key)
	if err != nil {
		e.t.Fatalf("generating key in slot %s: %v", slot, err)
	}
	if withCert {
		if err := yk.SetCertificate(mgmt, slot, e.testCertificate(pub, "lugh-test")); err != nil {
			e.t.Fatalf("storing certificate in slot %s: %v", slot, err)
		}
	}
	return pub
}

// testCertificate issues a certificate for pub from an ephemeral CA named
// O=org, the construction upstream yubikey-agent uses.
func (e *fakeEnv) testCertificate(pub crypto.PublicKey, org string) *x509.Certificate {
	e.t.Helper()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		e.t.Fatalf("generating issuer key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		e.t.Fatalf("generating serial: %v", err)
	}
	parent := &x509.Certificate{
		Subject:   pkix.Name{Organization: []string{org}, OrganizationalUnit: []string{"test"}},
		PublicKey: issuerKey.Public(),
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "SSH key"},
		NotBefore:    now,
		NotAfter:     now.AddDate(42, 0, 0),
		KeyUsage:     x509.KeyUsageKeyAgreement | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, issuerKey)
	if err != nil {
		e.t.Fatalf("creating certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		e.t.Fatalf("parsing certificate: %v", err)
	}
	return cert
}

// seedRawObject writes data (without the outer 0x53 tag) to a PIV object.
func (e *fakeEnv) seedRawObject(mgmt []byte, tag uint32, data []byte) {
	e.t.Helper()
	yk := e.mustOpenYK()
	defer yk.Close()
	if err := yk.WriteObject(mgmt, tag, data); err != nil {
		e.t.Fatalf("writing object %06x: %v", tag, err)
	}
}

// readRawObject reads a PIV object, verifying pin first unless it is empty
// (protected objects such as 5FC109 need it).
func (e *fakeEnv) readRawObject(pin string, tag uint32) ([]byte, error) {
	yk, err := e.openYK()
	if err != nil {
		return nil, err
	}
	defer yk.Close()
	if pin != "" {
		if err := yk.VerifyPIN(pin); err != nil {
			return nil, err
		}
	}
	return yk.ReadObject(tag)
}

// recoverMgmtKey reads the PIN-protected management key from 5FC109.
func (e *fakeEnv) recoverMgmtKey(pin string) ([]byte, error) {
	yk, err := e.openYK()
	if err != nil {
		return nil, err
	}
	defer yk.Close()
	md, err := yk.Metadata(pin)
	if err != nil {
		return nil, err
	}
	if md == nil || md.ManagementKey == nil {
		return nil, errNoStoredManagementKey
	}
	return bytes.Clone(*md.ManagementKey), nil
}
