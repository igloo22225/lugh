package agent

// End-to-end SSH-agent runtime tests: a real lugh daemon serving a fakeyk card
// (or a physical test key through the fakeTest* helpers) over real piv-go.

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// rtTimeout bounds every wait for a daemon request that must not hang.
const rtTimeout = 30 * time.Second

type rtIdentity struct {
	name, algorithm, slot string
	opts                  []string // extra "key: value" lines
}

func rtYAML(ids ...rtIdentity) string {
	var b strings.Builder
	b.WriteString("identities:\n")
	for _, id := range ids {
		fmt.Fprintf(&b, "  - name: %q\n    algorithm: %s\n    piv-slot: %q\n", id.name, id.algorithm, id.slot)
		for _, opt := range id.opts {
			fmt.Fprintf(&b, "    %s\n", opt)
		}
	}
	return b.String()
}

// rtTouchOpt keeps physical keys unattended and makes fake cards count touches.
func rtTouchOpt(e *fakeEnv) string {
	if e.hardware {
		return "touch-policy: never"
	}
	return "touch-policy: always"
}

func rtTouches(e *fakeEnv) int {
	if e.card == nil {
		return 0
	}
	return e.card.Touches()
}

func rtBackend(e *fakeEnv) smartcard.Backend {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.backend
}

func rtSlot(t *testing.T, name string) piv.Slot {
	t.Helper()
	slot, ok := lookupSlot(name)
	if !ok {
		t.Fatalf("unknown slot %q", name)
	}
	return slot
}

func rtComment(e *fakeEnv, slot piv.Slot, name string) string {
	return fmt.Sprintf("YubiKey #%d PIV Slot %s", e.serial, slotDisplayName(slotConfig{Slot: slot, Name: name}))
}

// rtComments maps each identity that setup enrolls on a factory-default card
// to the comment its socket lists. Split firmware serves the configured
// classical slot. Native PQ firmware (6 or later in hardware builds) serves a
// composite signing identity from the PQ slot setup allocates next to it, in
// configuration order, on a card holding no other keys.
func rtComments(t *testing.T, e *fakeEnv, ids ...rtIdentity) map[string]string {
	t.Helper()
	native := hardwarePQCapable(e.version)
	var reserved [256]bool
	for _, id := range ids {
		reserved[rtSlot(t, id.slot).Key] = true
	}
	vacant := func(piv.Slot) (bool, error) { return false, nil }
	comments := make(map[string]string, len(ids))
	for _, id := range ids {
		slot := rtSlot(t, id.slot)
		if native && (id.algorithm == pqwire.KeyAlgoMLDSA44ED25519 || id.algorithm == pqwire.KeyAlgoMLDSA87P384) {
			pq, err := vacantAutoPQSlot(PurposeSignature, &reserved, vacant)
			if err != nil || pq.Key == 0 {
				t.Fatalf("no PQ slot for identity %q: %v", id.name, err)
			}
			reserved[pq.Key] = true
			slot = pq
		}
		comments[id.name] = rtComment(e, slot, id.name)
	}
	return comments
}

// rtConfiglessComment is the comment of the identity configless setup
// enrolls: the default signing suite in the Authentication slot.
func rtConfiglessComment(t *testing.T, e *fakeEnv) string {
	t.Helper()
	return rtComments(t, e, rtIdentity{algorithm: e.defaultSignAlg(), slot: "9a"})[""]
}

func rtMsg() []byte {
	msg := make([]byte, 32)
	rand.Read(msg)
	return msg
}

func rtUnrelatedKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// rtSetup provisions a factory-default card with fakeDefaultPIN as PIN and
// PUK (configless when yaml is empty), then clears the card session so the
// daemon starts without a verified PIN.
func rtSetup(t *testing.T, e *fakeEnv, yaml string) {
	t.Helper()
	if e.card != nil {
		e.shortDrainReconnect()
	}
	var stdout, stderr string
	var err error
	if yaml == "" {
		stdout, stderr, err = e.setupFreshConfigless(fakeDefaultPIN)
	} else {
		stdout, stderr, err = e.setupFreshYAML(yaml, fakeDefaultPIN)
	}
	if err != nil {
		t.Fatalf("setup: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	rtClearCardSession(t, e)
}

// rtClearCardSession warm-resets the card through another application's
// connection, clearing PIN verification. No daemon may hold the card.
func rtClearCardSession(t *testing.T, e *fakeEnv) {
	t.Helper()
	conn, err := rtBackend(e).Connect(e.readerName(), smartcard.Exclusive)
	if err != nil {
		t.Fatalf("connecting as another application: %v", err)
	}
	if err := conn.Close(smartcard.ResetCard); err != nil {
		t.Fatalf("resetting card: %v", err)
	}
}

// rtForget makes the daemon release the card, clears the card session, and
// forgets recorded prompts.
func rtForget(t *testing.T, e *fakeEnv, c agent.ExtendedAgent) {
	t.Helper()
	if err := c.RemoveAll(); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	rtClearCardSession(t, e)
	e.resetPrompts()
}

func rtStart(t *testing.T, e *fakeEnv, yaml string) *fakeDaemon {
	t.Helper()
	var d *fakeDaemon
	var err error
	if yaml == "" {
		d, err = e.startDaemonConfigless()
	} else {
		d, err = e.startDaemonYAML(yaml)
	}
	if err != nil {
		t.Fatalf("starting daemon: %v", err)
	}
	return d
}

func rtAgent(t *testing.T, d *fakeDaemon, name string) *Agent {
	t.Helper()
	d.session.mu.Lock()
	defer d.session.mu.Unlock()
	for _, a := range d.session.agents {
		if a.slotConfig.Name == name {
			return a
		}
	}
	t.Fatalf("daemon serves no identity named %q", name)
	return nil
}

// rtList checks that c serves exactly one key with the comment want and
// returns it.
func rtList(t *testing.T, c agent.ExtendedAgent, want string) ssh.PublicKey {
	t.Helper()
	keys, err := c.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("List returned %d keys, want 1", len(keys))
	}
	if keys[0].Comment != want {
		t.Errorf("key comment %q, want %q", keys[0].Comment, want)
	}
	pub, err := parsePublicKeyLine(keys[0].Format + " " + base64.StdEncoding.EncodeToString(keys[0].Blob))
	if err != nil {
		t.Fatalf("parsing listed key: %v", err)
	}
	return pub
}

func rtWantPrompts(t *testing.T, e *fakeEnv, want ...int) {
	t.Helper()
	if got := e.prompts(); !slices.Equal(got, want) {
		t.Errorf("PIN prompts showed retries %v, want %v", got, want)
	}
}

func rtWantTouches(t *testing.T, e *fakeEnv, before, delta int) {
	t.Helper()
	if e.card == nil {
		return
	}
	if got := e.card.Touches() - before; got != delta {
		t.Errorf("card was touched %d times, want %d", got, delta)
	}
}

func rtAwait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(rtTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func rtAwaitErr(t *testing.T, ch <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(rtTimeout):
		t.Fatalf("%s hung", what)
		return nil
	}
}

// rtBlockingTouch blocks every touch until its context is canceled, then
// refuses it. entered receives once per touch that started.
func rtBlockingTouch(entered chan<- struct{}) func(context.Context) bool {
	return func(ctx context.Context) bool {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return false
	}
}

// 1. Listing and signing.

func TestFakeAgentListAndSign(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, fakeTestAgentListAndSign)
}

func fakeTestAgentListAndSign(t *testing.T, e *fakeEnv) {
	e.silenceLogs()
	rtSetup(t, e, "")
	d := rtStart(t, e, "")
	c, done := d.dial("")
	defer done()
	pub := rtList(t, c, rtConfiglessComment(t, e))
	if pub.Type() != e.defaultSignAlg() {
		t.Fatalf("served %s key, want %s", pub.Type(), e.defaultSignAlg())
	}

	touches := rtTouches(e)
	const n = 3
	for range n {
		verifySignOp(t, c, pub, rtMsg())
	}
	rtWantPrompts(t, e, 3)
	rtWantTouches(t, e, touches, n)

	// Signers from the wire client.
	signers, err := c.Signers()
	if err != nil || len(signers) != 1 {
		t.Fatalf("client Signers: %d, %v", len(signers), err)
	}
	if !slices.Equal(signers[0].PublicKey().Marshal(), pub.Marshal()) {
		t.Errorf("client signer serves a different key")
	}
	msg := rtMsg()
	sig, err := signers[0].Sign(rand.Reader, msg)
	if err != nil {
		t.Fatalf("client signer: %v", err)
	}
	if err := pub.Verify(msg, sig); err != nil {
		t.Errorf("client signer signature: %v", err)
	}

	// In-process Agent.Signers through the same locked request path.
	a := rtAgent(t, d, "")
	local, err := a.Signers()
	if err != nil || len(local) != 1 {
		t.Fatalf("Agent.Signers: %d, %v", len(local), err)
	}
	if !slices.Equal(local[0].PublicKey().Marshal(), pub.Marshal()) {
		t.Errorf("Agent signer serves a different key")
	}
	if sig, err = local[0].Sign(rand.Reader, msg); err != nil {
		t.Fatalf("Agent signer: %v", err)
	}
	if err := pub.Verify(msg, sig); err != nil {
		t.Errorf("Agent signer signature: %v", err)
	}
	as, ok := local[0].(ssh.AlgorithmSigner)
	if !ok {
		t.Fatalf("Agent signer %T is not an AlgorithmSigner", local[0])
	}
	if sig, err = as.SignWithAlgorithm(rand.Reader, msg, pub.Type()); err != nil {
		t.Fatalf("Agent signer with %s: %v", pub.Type(), err)
	}
	if err := pub.Verify(msg, sig); err != nil {
		t.Errorf("Agent signer %s signature: %v", pub.Type(), err)
	}
	rtWantTouches(t, e, touches, n+3)

	// Requests that must fail before reaching the card.
	touches = rtTouches(e)
	if _, err := as.SignWithAlgorithm(rand.Reader, msg, ssh.KeyAlgoRSA); err == nil {
		t.Errorf("Agent signer accepted algorithm %s", ssh.KeyAlgoRSA)
	}
	unrelated := rtUnrelatedKey(t)
	if _, err := c.Sign(unrelated, msg); err == nil {
		t.Errorf("signing with an unrelated key succeeded")
	}
	if _, err := a.Sign(unrelated, msg); err == nil || !strings.Contains(err.Error(), daemonNoMatchingKey) {
		t.Errorf("Agent.Sign with an unrelated key: %v, want %q", err, daemonNoMatchingKey)
	}
	rtWantTouches(t, e, touches, 0)
	rtWantPrompts(t, e, 3)
}

// rtFirstReaderBroken lists an extra reader first whose Connect fails, like an
// internal smart card reader without a usable card.
type rtFirstReaderBroken struct{ smartcard.Backend }

const rtBrokenReader = "Broken Internal Reader 00"

func (b rtFirstReaderBroken) Readers() ([]string, error) {
	readers, err := b.Backend.Readers()
	return append([]string{rtBrokenReader}, readers...), err
}

func (b rtFirstReaderBroken) Connect(reader string, mode smartcard.ShareMode) (smartcard.Conn, error) {
	if reader == rtBrokenReader {
		return nil, &smartcard.Error{Op: "connect", Code: smartcard.SCardEReaderUnavailable, Msg: "broken reader"}
	}
	return b.Backend.Connect(reader, mode)
}

// rtNoReaders is a PC/SC service that fails to list readers.
type rtNoReaders struct{ smartcard.Backend }

func (rtNoReaders) Readers() ([]string, error) {
	return nil, &smartcard.Error{Op: "list readers", Code: smartcard.SCardENoReadersAvailable}
}

func TestFakeAgentListEdgeCases(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, func(t *testing.T, e *fakeEnv) {
		e.silenceLogs()
		comment := rtComment(e, piv.SlotAuthentication, "")

		// Unconfigured card: the daemon starts, but there is no key to list.
		d := rtStart(t, e, "")
		c, _ := d.dial("")
		if keys, err := c.List(); err == nil {
			t.Errorf("unconfigured card listed %d keys", len(keys))
		}
		d.close()

		rtSetup(t, e, "")

		// Absent card: offline start, then adoption once plugged.
		e.card.Unplug()
		d = rtStart(t, e, "")
		c, _ = d.dial("")
		if _, err := c.List(); err == nil {
			t.Errorf("listing without a card succeeded")
		}
		if _, err := rtAgent(t, d, "").List(); err == nil || !strings.Contains(err.Error(), msgNoYubiKey) {
			t.Errorf("Agent.List without a card: %v, want %q", err, msgNoYubiKey)
		}
		e.card.Plug()
		pub := rtList(t, c, comment)
		d.close()

		// Broken transport: every APDU fails until the fault clears.
		var fb *fakeyk.FaultBackend
		e.wrapBackend(func(b smartcard.Backend) smartcard.Backend {
			fb = fakeyk.NewFaultBackend(b, fakeyk.FaultRule{Count: -1, Err: fakeyk.ErrFaultReaderUnavailable})
			return fb
		})
		d = rtStart(t, e, "")
		c, _ = d.dial("")
		if _, err := c.List(); err == nil {
			t.Errorf("listing through a failing transport succeeded")
		}
		if fb.Injected() == 0 {
			t.Errorf("no fault was injected")
		}
		fb.ClearRules()
		rtList(t, c, comment)
		d.close()
		e.setBackend(e.baseBackend)

		// PC/SC service that cannot list readers.
		e.setBackend(rtNoReaders{e.baseBackend})
		d = rtStart(t, e, "")
		c, _ = d.dial("")
		if _, err := c.List(); err == nil {
			t.Errorf("listing without readers succeeded")
		}
		e.setBackend(e.baseBackend)
		rtList(t, c, comment)
		d.close()

		// A broken first reader is skipped.
		e.setBackend(rtFirstReaderBroken{e.baseBackend})
		rtClearCardSession(t, e)
		e.resetPrompts()
		d = rtStart(t, e, "")
		c, _ = d.dial("")
		if got := rtList(t, c, comment); !slices.Equal(got.Marshal(), pub.Marshal()) {
			t.Errorf("multi-reader daemon served another key")
		}
		verifySignOp(t, c, pub, rtMsg())
		rtWantPrompts(t, e, 3)
		d.close()

		// A first card held exclusively by another application is skipped.
		decoy := fakeyk.NewTest(t, e.fw, nextFakeSerial())
		multi := fakeyk.NewBackend(decoy, e.card)
		readers, err := multi.Readers()
		if err != nil || len(readers) != 2 {
			t.Fatalf("readers %v: %v", readers, err)
		}
		held, err := multi.Connect(readers[0], smartcard.Exclusive)
		if err != nil {
			t.Fatalf("holding decoy card: %v", err)
		}
		e.setBackend(multi)
		d = rtStart(t, e, "")
		c, _ = d.dial("")
		rtList(t, c, comment)
		verifySignOp(t, c, pub, rtMsg())
		d.close()
		held.Close(smartcard.LeaveCard)
		e.setBackend(e.baseBackend)

		// Reset card: nothing left to list.
		if out, err := e.runReset("delete\n"); err != nil {
			t.Fatalf("reset: %v\n%s", err, out)
		}
		d = rtStart(t, e, "")
		c, _ = d.dial("")
		if keys, err := c.List(); err == nil {
			t.Errorf("reset card listed %d keys", len(keys))
		}
	})
}

// 2. KEM and classical ECDH.

func TestFakeAgentKEMAndECDH(t *testing.T) {
	parallelIfSafe(t)
	eachECDHFirmware(t, func(t *testing.T, e *fakeEnv) {
		e.silenceLogs()
		ids := []rtIdentity{
			{name: "", algorithm: e.defaultSignAlg(), slot: "9a"},
			{name: "kem256", algorithm: pqwire.KeyAlgoMLKEM768P256, slot: "9d"},
			{name: "kem384", algorithm: pqwire.KeyAlgoMLKEM768P384, slot: "9e"},
		}
		if e.supportsX25519() {
			ids = append(ids, rtIdentity{name: "kemx", algorithm: pqwire.KeyAlgoMLKEM768X25519, slot: "9c"})
		}
		rtSetup(t, e, rtYAML(ids...))
		mgmt, err := e.recoverMgmtKey(fakeDefaultPIN)
		if err != nil {
			t.Fatalf("recovering management key: %v", err)
		}
		e.seedSlotKey(mgmt, rtSlot(t, "82"), piv.Key{
			Algorithm: piv.AlgorithmEC256, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways,
		}, true)
		rtClearCardSession(t, e)
		ids = append(ids, rtIdentity{name: "ecdh", algorithm: "ecdh-classical", slot: "82"})
		d := rtStart(t, e, rtYAML(ids...))

		clients := make(map[string]agent.ExtendedAgent)
		pubs := make(map[string]ssh.PublicKey)
		for _, id := range ids {
			c, done := d.dial(id.name)
			defer done()
			clients[id.name] = c
			pubs[id.name] = rtList(t, c, rtComment(e, rtSlot(t, id.slot), id.name))
			want := id.algorithm
			if want == "ecdh-classical" {
				want = ssh.KeyAlgoECDSA256
			}
			if pubs[id.name].Type() != want {
				t.Fatalf("identity %q serves %s, want %s", id.name, pubs[id.name].Type(), want)
			}
		}
		verifyKEMs := func() {
			t.Helper()
			for _, id := range ids {
				if kem, ok := pubs[id.name].(*pqwire.KEMPublicKey); ok {
					verifyKEMOp(t, clients[id.name], kem)
				}
			}
			verifyClassicalECDHOp(t, clients["ecdh"], pubs["ecdh"])
		}
		verifyKEMs()

		// A well-formed P-256 KEM request: an ML-KEM-768 ciphertext for the
		// identity and a valid ephemeral P-256 point, accepted under its flag.
		kemPub, kemAgent := pubs["kem256"], rtAgent(t, d, "kem256")
		kem256, ok := kemPub.(*pqwire.KEMPublicKey)
		if !ok {
			t.Fatalf("kem256 serves %T, want a KEM key", kemPub)
		}
		_, ciphertext := kem256.PQ().Encapsulate()
		ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generating ephemeral key: %v", err)
		}
		kemRequest := append(ciphertext, ephemeral.PublicKey().Bytes()...)
		if _, err := clients["kem256"].SignWithFlags(kemPub, kemRequest, pqwire.SignatureFlagMLKEM768P256); err != nil {
			t.Fatalf("well-formed P-256 KEM request: %v", err)
		}

		touches := rtTouches(e)
		msg := rtMsg()
		wantErr := func(what string, err error, substr string) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), substr) {
				t.Errorf("%s: %v, want error containing %q", what, err, substr)
			}
		}

		// KEM identity: the same well-formed request is refused as a
		// signature and under any other flag, by the flag check itself.
		for _, flags := range []agent.SignatureFlags{
			0, pqwire.SignatureFlagMLKEM768P384, pqwire.SignatureFlagMLKEM768X25519, SignatureFlagECDH,
		} {
			if _, err := clients["kem256"].SignWithFlags(kemPub, kemRequest, flags); err == nil {
				t.Errorf("P-256 KEM identity accepted flags %#x over the wire", flags)
			}
			_, err := kemAgent.SignWithFlags(kemPub, kemRequest, flags)
			wantErr(fmt.Sprintf("P-256 KEM identity with flags %#x", flags), err, "decapsulation flag does not match")
		}
		_, err = kemAgent.Signers()
		wantErr("KEM Agent.Signers", err, daemonKEMCannotSign)

		// Composite signing identity: no KEM, ECDH, or RSA flags.
		signPub, signAgent := pubs[""], rtAgent(t, d, "")
		for _, flags := range []agent.SignatureFlags{
			pqwire.SignatureFlagMLKEM768X25519, pqwire.SignatureFlagMLKEM768P384, pqwire.SignatureFlagMLKEM768P256,
		} {
			if _, err := clients[""].SignWithFlags(signPub, msg, flags); err == nil {
				t.Errorf("signing identity accepted KEM flags %#x over the wire", flags)
			}
			_, err := signAgent.SignWithFlags(signPub, msg, flags)
			wantErr(fmt.Sprintf("signing identity with flags %#x", flags), err, daemonKEMIdentityMismatch)
		}
		for _, flags := range []agent.SignatureFlags{SignatureFlagECDH, agent.SignatureFlagRsaSha256} {
			if _, err := clients[""].SignWithFlags(signPub, msg, flags); err == nil {
				t.Errorf("composite identity accepted flags %#x over the wire", flags)
			}
			_, err := signAgent.SignWithFlags(signPub, msg, flags)
			wantErr(fmt.Sprintf("composite identity with flags %#x", flags), err, daemonCompositeFlagsUnsupported)
		}

		// ecdh-classical identity: no plain signatures, no malformed peers.
		ecdhPub, ecdhAgent := pubs["ecdh"], rtAgent(t, d, "ecdh")
		if _, err := clients["ecdh"].Sign(ecdhPub, msg); err == nil {
			t.Errorf("ecdh-classical identity signed over the wire")
		}
		_, err = ecdhAgent.Sign(ecdhPub, msg)
		wantErr("ecdh-classical signature", err, fmt.Sprintf(daemonSignPurposeMismatch, slotDisplayName(ecdhAgent.slotConfig)))
		offCurve := make([]byte, 65)
		offCurve[0] = 4
		for _, peer := range [][]byte{nil, {1, 2, 3}, offCurve} {
			if _, err := clients["ecdh"].SignWithFlags(ecdhPub, peer, SignatureFlagECDH); err == nil {
				t.Errorf("ECDH with malformed peer %x succeeded over the wire", peer)
			}
			if _, err := ecdhAgent.SignWithFlags(ecdhPub, peer, SignatureFlagECDH); err == nil {
				t.Errorf("ECDH with malformed peer %x succeeded", peer)
			}
		}
		combined := SignatureFlagECDH | agent.SignatureFlagRsaSha256
		_, err = ecdhAgent.SignWithFlags(ecdhPub, msg, combined)
		wantErr("ecdh-classical with combined flags", err, fmt.Sprintf(daemonUnsupportedSignFlags, combined))

		rtWantTouches(t, e, touches, 0)
		// Rejections leave the session usable.
		verifyKEMs()
	})
}

// 3. Wrong PIN, lockout, and cancellation.

func TestFakeAgentWrongPINAndLockout(t *testing.T) {
	eachSoftwareFirmwareSequential(t, fakeTestAgentWrongPINAndLockout)
}

func fakeTestAgentWrongPINAndLockout(t *testing.T, e *fakeEnv) {
	const wrongPIN = "87654321"
	logs := e.captureLogs()
	rtSetup(t, e, "")
	d := rtStart(t, e, "")
	c, done := d.dial("")
	defer done()
	comment := rtConfiglessComment(t, e)
	pub := rtList(t, c, comment)

	// A cancelled prompt fails without touching or spending a retry.
	touches := rtTouches(e)
	e.queueAgentPINs(fakePINCancel)
	if _, err := c.Sign(pub, rtMsg()); err == nil {
		t.Fatalf("signing with a cancelled PIN prompt succeeded")
	}
	rtWantTouches(t, e, touches, 0)
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3, 3)

	// A wrong PIN spends one retry; the right one restores them.
	rtForget(t, e, c)
	e.queueAgentPINs(wrongPIN)
	if _, err := c.Sign(pub, rtMsg()); err == nil {
		t.Fatalf("signing with a wrong PIN succeeded")
	}
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3, 2)
	rtForget(t, e, c)
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3)

	// Three wrong PINs block the PIN.
	rtForget(t, e, c)
	const lockoutHint = "ykman piv access unblock-pin"
	if strings.Contains(logs.String(), lockoutHint) {
		t.Fatalf("lockout logged before the PIN was blocked:\n%s", logs)
	}
	e.queueAgentPINs(wrongPIN, wrongPIN, wrongPIN)
	for range 3 {
		if _, err := c.Sign(pub, rtMsg()); err == nil {
			t.Fatalf("signing with a wrong PIN succeeded")
		}
	}
	rtWantPrompts(t, e, 3, 2, 1)
	if !strings.Contains(logs.String(), lockoutHint) {
		t.Errorf("PIN lockout was not logged:\n%s", logs)
	}
	// Even the right PIN cannot sign now, but the key is still listed.
	if _, err := c.Sign(pub, rtMsg()); err == nil {
		t.Fatalf("signing with a blocked PIN succeeded")
	}
	if got := rtList(t, c, comment); !slices.Equal(got.Marshal(), pub.Marshal()) {
		t.Errorf("blocked card lists another key")
	}

	// Unblocking with the PUK (set to the PIN by setup) restores signing.
	if err := c.RemoveAll(); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	yk := e.mustOpenYK()
	err := yk.Unblock(fakeDefaultPIN, fakeDefaultPIN)
	yk.Close()
	if err != nil {
		t.Fatalf("unblocking PIN: %v", err)
	}
	rtClearCardSession(t, e)
	e.resetPrompts()
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3)
}

// 4. PIN policies.

func TestFakeAgentPINPolicies(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, fakeTestAgentPINPolicies)
}

func fakeTestAgentPINPolicies(t *testing.T, e *fakeEnv) {
	e.silenceLogs()
	touch := rtTouchOpt(e)
	ids := []rtIdentity{
		{name: "", algorithm: e.defaultSignAlg(), slot: "9a", opts: []string{"pin-policy: once", touch}},
		{name: "always", algorithm: e.defaultSignAlg(), slot: "9c", opts: []string{"pin-policy: always", touch}},
	}
	if e.allowsPINNever() {
		ids = append(ids, rtIdentity{name: "never", algorithm: e.defaultSignAlg(), slot: "9d", opts: []string{"pin-policy: never", touch}})
	}
	yaml := rtYAML(ids...)
	rtSetup(t, e, yaml)
	d := rtStart(t, e, yaml)
	comments := rtComments(t, e, ids...)

	wantPrompts := map[string][]int{"": {3}, "never": nil}
	for i, id := range ids {
		c, done := d.dial(id.name)
		pub := rtList(t, c, comments[id.name])
		if i > 0 {
			rtForget(t, e, c)
		}
		touches := rtTouches(e)
		verifySignOp(t, c, pub, rtMsg())
		verifySignOp(t, c, pub, rtMsg())
		got := e.prompts()
		if id.name == "always" {
			// Every signature prompts. The first shows the factory retry
			// count; once the PIN is verified, piv-go cannot read the
			// counter, so later prompts show none.
			if len(got) != 2 || got[0] != 3 {
				t.Errorf("identity %q: PIN prompts %v, want two prompts, the first showing 3 retries", id.name, got)
			}
		} else if !slices.Equal(got, wantPrompts[id.name]) {
			t.Errorf("identity %q: PIN prompts %v, want %v", id.name, got, wantPrompts[id.name])
		}
		rtWantTouches(t, e, touches, 2)
		done()
	}
}

// 5. Touch policies.

func TestFakeAgentTouchPolicies(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, func(t *testing.T, e *fakeEnv) {
		e.silenceLogs()
		alg := e.defaultSignAlg()
		ids := []rtIdentity{
			{name: "", algorithm: alg, slot: "9a", opts: []string{"touch-policy: always"}},
			{name: "never", algorithm: alg, slot: "9c", opts: []string{"touch-policy: never"}},
			{name: "skip", algorithm: alg, slot: "9d", opts: []string{"skip-touch: true"}},
			{name: "cached", algorithm: alg, slot: "9e", opts: []string{"touch-policy: cached"}},
		}
		yaml := rtYAML(ids...)
		rtSetup(t, e, yaml)
		d := rtStart(t, e, yaml)
		c, done := d.dial("")
		defer done()
		pub := rtList(t, c, rtComment(e, piv.SlotAuthentication, ""))
		verifySignOp(t, c, pub, rtMsg())
		rtWantPrompts(t, e, 3)

		// Refused touch: the signature fails, the PIN stays verified.
		e.resetNotified()
		e.card.SetTouch(false)
		touches := rtTouches(e)
		if _, err := c.Sign(pub, rtMsg()); err == nil {
			t.Fatalf("signing without touch succeeded")
		}
		notified := e.notified()
		if len(notified) == 0 {
			t.Errorf("no touch notification for a touch-policy always key")
		}
		for _, sc := range notified {
			if sc.Name != "" {
				t.Errorf("touch notification for identity %q", sc.Name)
			}
		}
		e.card.SetTouch(true)
		verifySignOp(t, c, pub, rtMsg())
		rtWantTouches(t, e, touches, 1)
		rtWantPrompts(t, e, 3)

		// Touch policy never (explicit or via skip-touch) needs no touch.
		for name, slot := range map[string]piv.Slot{"never": piv.SlotSignature, "skip": piv.SlotKeyManagement} {
			cn, doneN := d.dial(name)
			pubN := rtList(t, cn, rtComment(e, slot, name))
			e.card.SetTouch(false)
			e.resetNotified()
			touches := rtTouches(e)
			verifySignOp(t, cn, pubN, rtMsg())
			rtWantTouches(t, e, touches, 0)
			if n := len(e.notified()); n != 0 {
				t.Errorf("identity %q showed %d touch notifications", name, n)
			}
			e.card.SetTouch(true)
			doneN()
		}

		// Cached touch: valid for 15 seconds after the touch.
		cc, doneC := d.dial("cached")
		defer doneC()
		pubC := rtList(t, cc, rtComment(e, piv.SlotCardAuthentication, "cached"))
		touches = rtTouches(e)
		verifySignOp(t, cc, pubC, rtMsg())
		rtWantTouches(t, e, touches, 1)
		e.advanceReader(5 * time.Second)
		verifySignOp(t, cc, pubC, rtMsg())
		rtWantTouches(t, e, touches, 1)
		e.advanceReader(16 * time.Second)
		verifySignOp(t, cc, pubC, rtMsg())
		rtWantTouches(t, e, touches, 2)
		rtWantPrompts(t, e, 3)

		// Unplugging during a pending touch fails the request without hanging.
		entered := make(chan struct{}, 1)
		e.setTouchFunc(rtBlockingTouch(entered))
		errc := make(chan error, 1)
		go func() {
			_, err := c.Sign(pub, rtMsg())
			errc <- err
		}()
		rtAwait(t, entered, "touch prompt")
		e.card.Unplug()
		if err := rtAwaitErr(t, errc, "signing after unplug"); err == nil {
			t.Errorf("signing succeeded although the card was unplugged during touch")
		}
		e.card.Plug()
		e.setTouchFunc(nil)
		e.resetPrompts()
		verifySignOp(t, c, pub, rtMsg())
		rtWantPrompts(t, e, 3)

		// Stopping the daemon during a pending touch does not deadlock.
		entered = make(chan struct{}, 1)
		e.setTouchFunc(rtBlockingTouch(entered))
		go func() {
			_, err := c.Sign(pub, rtMsg())
			errc <- err
		}()
		rtAwait(t, entered, "touch prompt")
		closed := make(chan struct{})
		go func() {
			d.close()
			close(closed)
		}()
		rtAwait(t, closed, "daemon close during a pending touch")
		if err := rtAwaitErr(t, errc, "signing during close"); err == nil {
			t.Errorf("signing succeeded although the daemon stopped during touch")
		}
		e.setTouchFunc(nil)
	})
}

// 6. Forget, offline start, replug, card swap, and transport faults.

func TestFakeAgentForgetAndReconnect(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, fakeTestAgentForgetAndReconnect)
}

func fakeTestAgentForgetAndReconnect(t *testing.T, e *fakeEnv) {
	e.silenceLogs()
	rtSetup(t, e, "")
	d := rtStart(t, e, "")
	c, done := d.dial("")
	defer done()
	comment := rtConfiglessComment(t, e)
	pub := rtList(t, c, comment)
	verifySignOp(t, c, pub, rtMsg())
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3)

	// The daemon holds the card exclusively until RemoveAll.
	if conn, err := rtBackend(e).Connect(e.readerName(), smartcard.Exclusive); err == nil {
		conn.Close(smartcard.LeaveCard)
		t.Fatalf("another application opened the card while the daemon held it")
	}
	if err := c.RemoveAll(); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	conn, err := rtBackend(e).Connect(e.readerName(), smartcard.Exclusive)
	if err != nil {
		t.Fatalf("RemoveAll did not release the card: %v", err)
	}
	if err := conn.Close(smartcard.ResetCard); err != nil {
		t.Fatalf("resetting card: %v", err)
	}
	if got := rtList(t, c, comment); !slices.Equal(got.Marshal(), pub.Marshal()) {
		t.Errorf("reconnected daemon serves another key")
	}
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3, 3)

	// Forgetting again without disturbing the card still reconnects.
	if err := c.RemoveAll(); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	verifySignOp(t, c, pub, rtMsg())
	if n := len(e.prompts()); n > 3 {
		t.Errorf("reconnect prompted %d times", n-2)
	}
}

func TestFakeAgentOfflineAndReplug(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, func(t *testing.T, e *fakeEnv) {
		e.silenceLogs()
		yaml := rtYAML(
			rtIdentity{name: "", algorithm: e.defaultSignAlg(), slot: "9a"},
			rtIdentity{name: "second", algorithm: e.defaultSignAlg(), slot: "9c"},
		)
		rtSetup(t, e, yaml)

		// Offline start: only the base socket, then adoption of the layout.
		e.card.Unplug()
		d := rtStart(t, e, "")
		c, done := d.dial("")
		defer done()
		if _, err := c.List(); err == nil {
			t.Fatalf("listing without a card succeeded")
		}
		if _, err := os.Stat(d.socketPath("second")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("offline daemon opened the second socket: %v", err)
		}
		e.card.Plug()
		comment := rtComment(e, piv.SlotAuthentication, "")
		pub := rtList(t, c, comment)
		c2, done2 := d.dial("second")
		defer done2()
		pub2 := rtList(t, c2, rtComment(e, piv.SlotSignature, "second"))
		verifySignOp(t, c, pub, rtMsg())
		verifySignOp(t, c2, pub2, rtMsg())
		rtWantPrompts(t, e, 3)

		// Swapping the held card for one enrolled with another layout is
		// refused until the original card returns. The other card is
		// enrolled configless (Authentication only) through its own backend
		// while the daemon keeps holding this one.
		other := fakeyk.NewTest(t, e.fw, nextFakeSerial())
		if !fakeTestMainActive {
			roots := x509.NewCertPool()
			roots.AddCert(e.card.AttestationRoot())
			roots.AddCert(other.AttestationRoot())
			prevVerifier := attestationVerifier
			attestationVerifier = piv.Verifier{Roots: roots}
			t.Cleanup(func() { attestationVerifier = prevVerifier })
		}
		e.setBackend(fakeyk.NewBackend(other))
		if stdout, stderr, err := e.setupFreshConfigless(fakeDefaultPIN); err != nil {
			t.Fatalf("enrolling the other card: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		rtList(t, c, comment)
		verifySignOp(t, c, pub, rtMsg())
		e.card.Unplug()
		a := rtAgent(t, d, "")
		if _, err := a.List(); err == nil || !strings.Contains(err.Error(), daemonEnrollmentMismatch) {
			t.Errorf("List with a swapped card: %v, want %q", err, daemonEnrollmentMismatch)
		}
		if _, err := a.Sign(pub, rtMsg()); err == nil || !strings.Contains(err.Error(), daemonEnrollmentMismatch) {
			t.Errorf("Sign with a swapped card: %v, want %q", err, daemonEnrollmentMismatch)
		}
		if _, err := c.List(); err == nil {
			t.Errorf("listing with a swapped card succeeded over the wire")
		}
		if _, err := c.Sign(pub, rtMsg()); err == nil {
			t.Errorf("signing with a swapped card succeeded over the wire")
		}
		e.setBackend(e.baseBackend)
		e.card.Plug()
		e.resetPrompts()
		rtList(t, c, comment)
		rtList(t, c2, rtComment(e, piv.SlotSignature, "second"))
		verifySignOp(t, c, pub, rtMsg())
		verifySignOp(t, c2, pub2, rtMsg())
		rtWantPrompts(t, e, 3)

		// Unplug and replug mid-session: reconnect and re-prompt.
		e.card.Unplug()
		e.card.Plug()
		e.resetPrompts()
		rtList(t, c, comment)
		verifySignOp(t, c, pub, rtMsg())
		verifySignOp(t, c2, pub2, rtMsg())
		rtWantPrompts(t, e, 3)

		// Transport faults that break the daemon's connection.
		if err := c.RemoveAll(); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
		var fb *fakeyk.FaultBackend
		e.wrapBackend(func(b smartcard.Backend) smartcard.Backend {
			fb = fakeyk.NewFaultBackend(b)
			return fb
		})
		verifySignOp(t, c, pub, rtMsg())
		fb.AddRule(fakeyk.FaultRule{Err: fakeyk.ErrFaultResetCard, InvalidateConn: true})
		verifySignOp(t, c, pub, rtMsg())
		if n := fb.Injected(); n != 1 {
			t.Errorf("%d faults injected, want 1", n)
		}
		fb.AddRule(fakeyk.FaultRule{
			Match: fakeyk.MatchINS(0x87), Action: fakeyk.FaultAfterTransmit,
			Err: fakeyk.ErrFaultNotTransacted, InvalidateConn: true,
		})
		if _, err := c.Sign(pub, rtMsg()); err == nil {
			t.Errorf("signing succeeded although its response was lost")
		}
		verifySignOp(t, c, pub, rtMsg())
		if n := fb.Injected(); n != 2 {
			t.Errorf("%d faults injected, want 2", n)
		}
		e.setBackend(e.baseBackend)
	})
}

// 7. Concurrency.

func TestFakeAgentConcurrent(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, fakeTestAgentConcurrent)
}

func fakeTestAgentConcurrent(t *testing.T, e *fakeEnv) {
	e.silenceLogs()
	touch := rtTouchOpt(e)
	ids := []rtIdentity{
		{name: "", algorithm: e.defaultSignAlg(), slot: "9a", opts: []string{"pin-policy: once", touch}},
		{name: "second", algorithm: e.defaultSignAlg(), slot: "9c", opts: []string{"pin-policy: once", touch}},
	}
	yaml := rtYAML(ids...)
	rtSetup(t, e, yaml)
	d := rtStart(t, e, yaml)
	pubs := make(map[string]ssh.PublicKey)
	for name, comment := range rtComments(t, e, ids...) {
		c, done := d.dial(name)
		pubs[name] = rtList(t, c, comment)
		done()
	}

	type client struct {
		c   agent.ExtendedAgent
		pub ssh.PublicKey
	}
	var clients []client
	for i := range 6 {
		name := ""
		if i%2 == 1 {
			name = "second"
		}
		open := d.dial
		if i%3 == 0 {
			open = d.pipe
		}
		c, done := open(name)
		defer done()
		clients = append(clients, client{c, pubs[name]})
	}

	touches := rtTouches(e)
	const perClient = 3
	var wg sync.WaitGroup
	for _, cl := range clients {
		wg.Go(func() {
			for range perClient {
				verifySignOp(t, cl.c, cl.pub, rtMsg())
			}
		})
	}
	wg.Wait()
	rtWantPrompts(t, e, 3)
	rtWantTouches(t, e, touches, len(clients)*perClient)
}

// 8. Other applications, unsupported operations, and idle power-down.

func TestFakeAgentOtherAppAndReset(t *testing.T) {
	eachSoftwareFirmwareSequential(t, fakeTestAgentOtherAppAndReset)
}

func fakeTestAgentOtherAppAndReset(t *testing.T, e *fakeEnv) {
	logs := e.captureLogs()
	rtSetup(t, e, "")
	d := rtStart(t, e, "")
	c, done := d.dial("")
	defer done()
	comment := rtConfiglessComment(t, e)
	pub := rtList(t, c, comment)
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3)

	// Another application selects a different applet once lugh lets go.
	if conn, err := rtBackend(e).Connect(e.readerName(), smartcard.Exclusive); err == nil {
		conn.Close(smartcard.LeaveCard)
		t.Fatalf("another application opened the card while the daemon held it")
	}
	if err := c.RemoveAll(); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	func() {
		conn, err := rtBackend(e).Connect(e.readerName(), smartcard.Exclusive)
		if err != nil {
			t.Fatalf("RemoveAll did not release the card: %v", err)
		}
		defer func() {
			if err := conn.Close(smartcard.LeaveCard); err != nil {
				t.Errorf("closing other application: %v", err)
			}
		}()
		selectOpenPGP := []byte{0x00, 0xa4, 0x04, 0x00, 0x06, 0xd2, 0x76, 0x00, 0x01, 0x24, 0x01}
		selectManagement := []byte{0x00, 0xa4, 0x04, 0x00, 0x08, 0xa0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17}
		// Fake profiles say whether OpenPGP is enabled. A physical key may
		// have it disabled (like the measured 5.4.2 FIPS key): there SELECT
		// OpenPGP answers 6A82 and Management is selected instead.
		applets := [][]byte{selectManagement}
		if e.hasOpenPGP() {
			applets = [][]byte{selectOpenPGP, selectManagement}
		}
		for i, apdu := range applets {
			resp, err := conn.Transmit(apdu)
			if err != nil || len(resp) < 2 {
				t.Fatalf("selecting another applet %x: %x, %v", apdu, resp, err)
			}
			sw := uint16(resp[len(resp)-2])<<8 | uint16(resp[len(resp)-1])
			if sw == 0x9000 {
				return
			}
			if !e.hardware || sw != 0x6a82 || i == len(applets)-1 {
				t.Fatalf("selecting another applet %x: status %04x", apdu, sw)
			}
		}
	}()
	e.resetPrompts()
	rtList(t, c, comment)
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3)

	// Another application resets the card.
	rtForget(t, e, c)
	rtList(t, c, comment)
	verifySignOp(t, c, pub, rtMsg())
	rtWantPrompts(t, e, 3)

	// Unsupported operations.
	a := rtAgent(t, d, "")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"Add":    a.Add(agent.AddedKey{PrivateKey: key}),
		"Remove": a.Remove(pub),
		"Lock":   a.Lock([]byte("passphrase")),
		"Unlock": a.Unlock([]byte("passphrase")),
	} {
		if !errors.Is(err, ErrOperationUnsupported) {
			t.Errorf("Agent.%s: %v, want %v", name, err, ErrOperationUnsupported)
		}
	}
	if _, err := a.Extension("session-bind@openssh.com", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Errorf("Agent.Extension: %v, want %v", err, agent.ErrExtensionUnsupported)
	}
	for name, err := range map[string]error{
		"Add":    c.Add(agent.AddedKey{PrivateKey: key}),
		"Remove": c.Remove(pub),
		"Lock":   c.Lock([]byte("passphrase")),
		"Unlock": c.Unlock([]byte("passphrase")),
	} {
		if err == nil {
			t.Errorf("client %s succeeded", name)
		}
	}
	if _, err := c.Extension("session-bind@openssh.com", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Errorf("client Extension: %v, want %v", err, agent.ErrExtensionUnsupported)
	}
	if got := rtList(t, c, comment); !slices.Equal(got.Marshal(), pub.Marshal()) {
		t.Errorf("unsupported operations changed the served key")
	}
	verifySignOp(t, c, pub, rtMsg())

	// Closing the client end of a connection ends serveConn cleanly.
	client, server := net.Pipe()
	defer server.Close()
	served := make(chan struct{})
	go func() {
		a.serveConn(server)
		close(served)
	}()
	rtList(t, agent.NewClient(client), comment)
	client.Close()
	rtAwait(t, served, "serveConn to return after the client closed")
	if strings.Contains(logs.String(), daemonClientError) {
		t.Errorf("clean client close logged an error:\n%s", logs)
	}
}

func TestFakeAgentIdlePowerDown(t *testing.T) {
	parallelIfSafe(t)
	eachSoftwareFirmware(t, func(t *testing.T, e *fakeEnv) {
		e.silenceLogs()
		rtSetup(t, e, "")
		d := rtStart(t, e, "")
		c, done := d.dial("")
		defer done()
		pub := rtList(t, c, rtComment(e, piv.SlotAuthentication, ""))
		verifySignOp(t, c, pub, rtMsg())
		rtWantPrompts(t, e, 3)

		if err := c.RemoveAll(); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
		// Past fakeyk's 8s idle power-down, outside its unmodeled 5–8s window.
		e.advanceReader(9 * time.Second)
		e.resetPrompts()
		touches := rtTouches(e)
		verifySignOp(t, c, pub, rtMsg())
		rtWantPrompts(t, e, 3)
		rtWantTouches(t, e, touches, 1)
	})
}
