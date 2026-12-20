//go:build pivpqc

package agent

// End-to-end tests of native on-token PQ against fakeyk.Firmware600Beta
// through the real v2pq piv-go client.
//
// Firmware600Beta models the 6.0.0 beta 1 firmware as Firmware571 plus a
// pre-release version, AES-only management keys, and ML-DSA keys. These tests
// deliberately never send APDUs the profile leaves unmodeled (they fail with
// fakeyk.ErrNotModeled):
//
//   - ML-KEM-768 generation and decapsulation: the hardware KEM path stays
//     covered by the software-key mocks in pq_hardware_provider_test.go.
//   - ECDH (GENERAL AUTHENTICATE tag 85): copied from Firmware571, where key
//     agreement was never measured.
//   - ATTEST of ML-DSA slots: fakeyk/piv.go refuses to invent the format, so
//     every -dump here runs with attestation disabled.
//
// Those operations remain covered by pq_hardware_provider_test.go and by the
// physical 6.0 beta release harness (docs/release-harness.md).

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-piv/piv-go/v2/piv"
	"github.com/igloo22225/lugh/internal/pqwire"
	"github.com/igloo22225/yubikey-piv-tests/fakeyk"
	"github.com/igloo22225/yubikey-piv-tests/smartcard"
	"golang.org/x/crypto/ssh"
)

// Management key algorithm identifiers (GET METADATA 9B tag 01).
const (
	fakePQAlg3DES   byte = 0x03
	fakePQAlgAES128 byte = 0x08
	fakePQAlgAES192 byte = 0x0a
	fakePQAlgAES256 byte = 0x0c
)

func fakePQRetired(t *testing.T, key uint32) piv.Slot {
	t.Helper()
	slot, ok := piv.RetiredKeyManagementSlot(key)
	if !ok {
		t.Fatalf("no retired slot %#x", key)
	}
	return slot
}

func fakePQKeyInfo(t *testing.T, e *fakeEnv, slot piv.Slot) piv.KeyInfo {
	t.Helper()
	yk := e.mustOpenYK()
	defer yk.Close()
	info, err := yk.KeyInfo(slot)
	if err != nil {
		t.Fatalf("KeyInfo(%s): %v", slot, err)
	}
	return info
}

func fakePQExpectInfo(t *testing.T, slot piv.Slot, info piv.KeyInfo, alg piv.Algorithm, pin piv.PINPolicy, touch piv.TouchPolicy) {
	t.Helper()
	if info.Algorithm != alg || info.PINPolicy != pin || info.TouchPolicy != touch {
		t.Errorf("slot %s: algorithm %v, PIN policy %v, touch policy %v; want %v, %v, %v",
			slot, info.Algorithm, info.PINPolicy, info.TouchPolicy, alg, pin, touch)
	}
}

// fakePQPair reads both halves of a native pair from GET METADATA and builds
// the composite SSH key lugh must serve for them.
func fakePQPair(t *testing.T, e *fakeEnv, pqSlot, classicalSlot piv.Slot) (*pqwire.CompositePublicKey, piv.KeyInfo, piv.KeyInfo) {
	t.Helper()
	yk := e.mustOpenYK()
	defer yk.Close()
	pq, err := yk.KeyInfo(pqSlot)
	if err != nil {
		t.Fatalf("KeyInfo(%s): %v", pqSlot, err)
	}
	classical, err := yk.KeyInfo(classicalSlot)
	if err != nil {
		t.Fatalf("KeyInfo(%s): %v", classicalSlot, err)
	}
	pqKey, ok := pq.PublicKey.(*mldsa.PublicKey)
	if !ok {
		t.Fatalf("slot %s holds %T, want ML-DSA", pqSlot, pq.PublicKey)
	}
	pub, err := pqwire.NewCompositePublicKey(pqKey, classical.PublicKey)
	if err != nil {
		t.Fatalf("composite key from %s + %s: %v", pqSlot, classicalSlot, err)
	}
	return pub, pq, classical
}

func fakePQSameKey(a, b ssh.PublicKey) bool {
	return a != nil && b != nil && bytes.Equal(a.Marshal(), b.Marshal())
}

func fakePQSign(t *testing.T, d *fakeDaemon, name string, pub ssh.PublicKey) {
	t.Helper()
	c, done := d.dial(name)
	defer done()
	msg := make([]byte, 32)
	rand.Read(msg)
	verifySignOp(t, c, pub, msg)
}

// fakePQRaw drives the card with raw APDUs, for commands piv-go cannot send
// (piv-go always writes AES management keys on 5.4+).
type fakePQRaw struct {
	t    *testing.T
	conn smartcard.Conn
}

func openFakePQRaw(t *testing.T, e *fakeEnv) *fakePQRaw {
	t.Helper()
	conn, err := e.baseBackend.Connect(e.readerName(), smartcard.Exclusive)
	if err != nil {
		t.Fatalf("raw connect: %v", err)
	}
	r := &fakePQRaw{t: t, conn: conn}
	if _, sw := r.transmit(0x00, 0xa4, 0x04, 0x00, 0x05, 0xa0, 0x00, 0x00, 0x03, 0x08); sw != 0x9000 {
		conn.Close(smartcard.LeaveCard)
		t.Fatalf("SELECT PIV: SW %04x", sw)
	}
	return r
}

func (r *fakePQRaw) close() {
	if err := r.conn.Close(smartcard.LeaveCard); err != nil {
		r.t.Errorf("raw close: %v", err)
	}
}

func (r *fakePQRaw) transmit(cmd ...byte) ([]byte, uint16) {
	r.t.Helper()
	resp, err := r.conn.Transmit(cmd)
	if err != nil {
		r.t.Fatalf("transmit % x: %v", cmd, err)
	}
	if len(resp) < 2 {
		r.t.Fatalf("transmit % x: short response % x", cmd, resp)
	}
	n := len(resp) - 2
	return resp[:n], uint16(resp[n])<<8 | uint16(resp[n+1])
}

// mgmtMetadata returns the management key algorithm and whether it is the
// factory default (GET METADATA 9B).
func (r *fakePQRaw) mgmtMetadata() (alg byte, isDefault bool) {
	r.t.Helper()
	data, sw := r.transmit(0x00, 0xf7, 0x00, 0x9b)
	if sw != 0x9000 {
		r.t.Fatalf("GET METADATA 9B: SW %04x", sw)
	}
	var haveAlg, haveDefault bool
	for len(data) >= 2 && len(data) >= 2+int(data[1]) {
		tag, value := data[0], data[2:2+int(data[1])]
		data = data[2+int(data[1]):]
		switch {
		case tag == 0x01 && len(value) == 1:
			alg, haveAlg = value[0], true
		case tag == 0x05 && len(value) == 1:
			isDefault, haveDefault = value[0] == 0x01, true
		}
	}
	if !haveAlg || !haveDefault || len(data) != 0 {
		r.t.Fatalf("malformed management key metadata")
	}
	return alg, isDefault
}

// authenticateMgmt performs mutual management-key authentication with key.
func (r *fakePQRaw) authenticateMgmt(alg byte, key []byte) {
	r.t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		r.t.Fatalf("management cipher: %v", err)
	}
	resp, sw := r.transmit(0x00, 0x87, alg, 0x9b, 0x04, 0x7c, 0x02, 0x80, 0x00)
	if sw != 0x9000 || len(resp) != 20 || !bytes.Equal(resp[:4], []byte{0x7c, 0x12, 0x80, 0x10}) {
		r.t.Fatalf("management witness: % x SW %04x", resp, sw)
	}
	witness := make([]byte, 16)
	block.Decrypt(witness, resp[4:])
	challenge := make([]byte, 16)
	rand.Read(challenge)
	cmd := append([]byte{0x00, 0x87, alg, 0x9b, 0x26, 0x7c, 0x24, 0x80, 0x10}, witness...)
	cmd = append(append(cmd, 0x81, 0x10), challenge...)
	resp, sw = r.transmit(cmd...)
	want := make([]byte, 16)
	block.Encrypt(want, challenge)
	if sw != 0x9000 || len(resp) != 20 || !bytes.Equal(resp[:4], []byte{0x7c, 0x12, 0x82, 0x10}) || !bytes.Equal(resp[4:], want) {
		r.t.Fatalf("management authentication: % x SW %04x", resp, sw)
	}
}

func (r *fakePQRaw) setMgmt(alg byte, key []byte) uint16 {
	r.t.Helper()
	cmd := append([]byte{0x00, 0xff, 0xff, 0xff, byte(3 + len(key)), alg, 0x9b, byte(len(key))}, key...)
	_, sw := r.transmit(cmd...)
	return sw
}

func TestFakeHardwarePQVersionAndConfiglessSetup(t *testing.T) {
	parallelIfSafe(t)
	e := newFakeEnv(t, fakeyk.Firmware600Beta)

	if got := e.card.Firmware().String(); got != "6.0.0.beta.1" {
		t.Errorf("profile %q, want 6.0.0.beta.1", got)
	}
	// The PIV applet itself reports the pre-release placeholder.
	raw := openFakePQRaw(t, e)
	if v, sw := raw.transmit(0x00, 0xfd, 0x00, 0x00); sw != 0x9000 || !bytes.Equal(v, []byte{0, 0, 1}) {
		t.Errorf("PIV GET VERSION = % x SW %04x, want 00 00 01", v, sw)
	}
	raw.close()
	// v2pq piv-go resolves it from management READ CONFIG page 1.
	yk := e.mustOpenYK()
	if v := yk.Version(); v != (piv.Version{Major: 6, Minor: 0, Patch: 0}) {
		t.Errorf("Version() = %+v, want 6.0.0", v)
	}
	yk.Close()

	if _, stderr, err := e.setupFreshConfigless(fakeDefaultPIN); err != nil {
		t.Fatalf("configless setup: %v\n%s", err, stderr)
	}
	pub, pq, classical := fakePQPair(t, e, piv.SlotSignature, piv.SlotAuthentication)
	fakePQExpectInfo(t, piv.SlotSignature, pq, piv.AlgorithmMLDSA44, piv.PINPolicyOnce, piv.TouchPolicyAlways)
	fakePQExpectInfo(t, piv.SlotAuthentication, classical, piv.AlgorithmEd25519, piv.PINPolicyOnce, piv.TouchPolicyNever)
	if _, ok := classical.PublicKey.(ed25519.PublicKey); !ok {
		t.Errorf("Authentication holds %T, want Ed25519", classical.PublicKey)
	}
	if pub.Type() != pqwire.KeyAlgoMLDSA44ED25519 || pub.Type() != e.defaultSignAlg() {
		t.Fatalf("composite type %s, want %s", pub.Type(), pqwire.KeyAlgoMLDSA44ED25519)
	}

	dump, err := e.runDumpConfigless(false)
	if err != nil {
		t.Fatalf("configless dump: %v", err)
	}
	keys, attestations, err := parseDumpOutput(dump)
	if err != nil {
		t.Fatalf("parsing dump: %v\n%s", err, dump)
	}
	if len(keys) != 1 || !fakePQSameKey(keys["Signature"], pub) || len(attestations) != 0 {
		t.Errorf("dump keys %v, attestations %v; want only Signature = %s", keys, attestations, ssh.MarshalAuthorizedKey(pub))
	}
	if strings.Contains(dump, msgKeyLabel+" (Authentication)") || strings.Contains(dump, msgKeyMLDSALabel) {
		t.Errorf("dump prints a pair component as its own identity:\n%s", dump)
	}

	d, err := e.startDaemonConfigless()
	if err != nil {
		t.Fatalf("starting daemon: %v", err)
	}
	e.resetPrompts()
	touches := e.card.Touches()
	verifySocketIdentity(t, d.socketPath(""), pub)
	fakePQSign(t, d, "", pub)
	// Only the PQ half requires touch; the classical half is touch-never.
	if got := e.card.Touches() - touches; got != 2 {
		t.Errorf("2 composite signatures took %d touches, want 2", got)
	}
	// PIN policy once: verified for the first half, cached for the rest.
	if got := e.prompts(); len(got) != 1 {
		t.Errorf("PIN prompts %v, want exactly one", got)
	}
	d.close()

	_, stderr, err := e.runStorage(fakeDefaultPIN)
	want := fmt.Sprintf(msgPIVStorageFirmwareRequired, 6, 0, 0)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("-storage error %v, want %q", err, want)
	}
	if strings.Contains(stderr, msgPIVStoragePINPrompt) {
		t.Errorf("-storage prompted for a PIN before refusing firmware 6: %q", stderr)
	}
}

const fakePQMultiYAML = `identities:
  - name: main
    algorithm: %s
    piv-slot: "9a"
    pq-slot: "95"
  - name: p384pq
    algorithm: ssh-mldsa87-p384
    piv-slot: "9c"
  - name: classical
    algorithm: ecdsa-sha2-nistp384
    piv-slot: "82"
    allow-non-pq: true
`

func TestFakeHardwarePQMultiIdentityAndSlotPlacement(t *testing.T) {
	parallelIfSafe(t)
	e := newFakeEnv(t, fakeyk.Firmware600Beta)
	e.silenceLogs()
	s82, s95 := fakePQRetired(t, 0x82), fakePQRetired(t, 0x95)

	initial := fmt.Sprintf(fakePQMultiYAML, pqwire.KeyAlgoMLDSA44ED25519)
	e.approveNonPQ()
	if _, stderr, err := e.setupFreshYAML(initial, fakeDefaultPIN); err != nil {
		t.Fatalf("setup: %v\n%s", err, stderr)
	}

	type identities struct{ main, p384pq, classical ssh.PublicKey }
	read := func(mainPQ, mainClassical piv.Algorithm) identities {
		t.Helper()
		main, pq, cl := fakePQPair(t, e, s95, piv.SlotAuthentication)
		fakePQExpectInfo(t, s95, pq, mainPQ, piv.PINPolicyOnce, piv.TouchPolicyAlways)
		fakePQExpectInfo(t, piv.SlotAuthentication, cl, mainClassical, piv.PINPolicyOnce, piv.TouchPolicyNever)
		// Automatic placement takes the first free standard slot after the
		// configured ones (9c, 9a, 82, 95): KeyManagement.
		p384pq, pq, cl := fakePQPair(t, e, piv.SlotKeyManagement, piv.SlotSignature)
		fakePQExpectInfo(t, piv.SlotKeyManagement, pq, piv.AlgorithmMLDSA87, piv.PINPolicyOnce, piv.TouchPolicyAlways)
		fakePQExpectInfo(t, piv.SlotSignature, cl, piv.AlgorithmEC384, piv.PINPolicyOnce, piv.TouchPolicyNever)
		if p384pq.Type() != pqwire.KeyAlgoMLDSA87P384 {
			t.Errorf("p384pq type %s", p384pq.Type())
		}
		info := fakePQKeyInfo(t, e, s82)
		fakePQExpectInfo(t, s82, info, piv.AlgorithmEC384, piv.PINPolicyOnce, piv.TouchPolicyAlways)
		classical, err := ssh.NewPublicKey(info.PublicKey)
		if err != nil {
			t.Fatalf("classical key: %v", err)
		}
		for _, slot := range []piv.Slot{piv.SlotCardAuthentication, fakePQRetired(t, 0x94)} {
			yk := e.mustOpenYK()
			_, err := yk.KeyInfo(slot)
			yk.Close()
			if !errors.Is(err, piv.ErrNotFound) {
				t.Errorf("slot %s: %v, want empty", slot, err)
			}
		}
		return identities{main, p384pq, classical}
	}
	names := map[string]string{
		"main":      slotDisplayName(slotConfig{Slot: s95, Name: "main"}),
		"p384pq":    slotDisplayName(slotConfig{Slot: piv.SlotKeyManagement, Name: "p384pq"}),
		"classical": slotDisplayName(slotConfig{Slot: s82, Name: "classical"}),
	}
	check := func(yaml string, want identities) {
		t.Helper()
		cfg, err := loadConfig(e.writeConfig(yaml))
		if err != nil {
			t.Fatalf("loading config: %v", err)
		}
		dump, err := e.runDump(cfg)
		if err != nil {
			t.Fatalf("dump: %v", err)
		}
		keys, _, err := parseDumpOutput(dump)
		if err != nil {
			t.Fatalf("parsing dump: %v\n%s", err, dump)
		}
		if len(keys) != 3 || !fakePQSameKey(keys[names["main"]], want.main) ||
			!fakePQSameKey(keys[names["p384pq"]], want.p384pq) || !fakePQSameKey(keys[names["classical"]], want.classical) {
			t.Errorf("configured dump:\n%s\nwant main %s, p384pq %s, classical %s", dump,
				ssh.MarshalAuthorizedKey(want.main), ssh.MarshalAuthorizedKey(want.p384pq), ssh.MarshalAuthorizedKey(want.classical))
		}
		dump, err = e.runDumpConfigless(false)
		if err != nil {
			t.Fatalf("configless dump: %v", err)
		}
		keys, _, err = parseDumpOutput(dump)
		if err != nil {
			t.Fatalf("parsing configless dump: %v\n%s", err, dump)
		}
		if len(keys) != 3 || !fakePQSameKey(keys[names["main"]], want.main) ||
			!fakePQSameKey(keys[names["p384pq"]], want.p384pq) || !fakePQSameKey(keys[names["classical"]], want.classical) {
			t.Errorf("configless dump:\n%s\nwant main %s, p384pq %s, classical %s", dump,
				ssh.MarshalAuthorizedKey(want.main), ssh.MarshalAuthorizedKey(want.p384pq), ssh.MarshalAuthorizedKey(want.classical))
		}
		d, err := e.startDaemon(cfg)
		if err != nil {
			t.Fatalf("starting daemon: %v", err)
		}
		verifySocketIdentity(t, d.socketPath("main"), want.main)
		verifySocketIdentity(t, d.socketPath("p384pq"), want.p384pq)
		verifySocketIdentity(t, d.socketPath("classical"), want.classical)
		d.close()
	}

	before := read(piv.AlgorithmMLDSA44, piv.AlgorithmEd25519)
	if before.main.Type() != pqwire.KeyAlgoMLDSA44ED25519 || before.classical.Type() != ssh.KeyAlgoECDSA384 {
		t.Fatalf("enrolled types %s, %s", before.main.Type(), before.classical.Type())
	}
	check(initial, before)

	// Re-running the same config changes nothing.
	out, stderr, err := e.runSetupYAML(initial)
	if err != nil {
		t.Fatalf("idempotent setup: %v\n%s", err, stderr)
	}
	if !strings.Contains(out, setupMsgAlreadyComplete) {
		t.Errorf("idempotent setup output lacks %q:\n%s", setupMsgAlreadyComplete, out)
	}
	again := read(piv.AlgorithmMLDSA44, piv.AlgorithmEd25519)
	if !fakePQSameKey(again.main, before.main) || !fakePQSameKey(again.p384pq, before.p384pq) || !fakePQSameKey(again.classical, before.classical) {
		t.Fatal("idempotent setup changed keys")
	}

	// Replace main's pair in place with ML-DSA-87 + P-384.
	replaced := fmt.Sprintf(fakePQMultiYAML, pqwire.KeyAlgoMLDSA87P384)
	e.approveReplacement()
	if _, stderr, err := e.runSetupYAML(replaced); err != nil {
		t.Fatalf("replacement setup: %v\n%s", err, stderr)
	}
	after := read(piv.AlgorithmMLDSA87, piv.AlgorithmEC384)
	if after.main.Type() != pqwire.KeyAlgoMLDSA87P384 || fakePQSameKey(after.main, before.main) {
		t.Errorf("main after replacement: %s", ssh.MarshalAuthorizedKey(after.main))
	}
	if !fakePQSameKey(after.p384pq, before.p384pq) || !fakePQSameKey(after.classical, before.classical) {
		t.Error("replacing main changed other identities")
	}
	check(replaced, after)

	t.Run("requires native-pq", func(t *testing.T) {
		parallelIfSafe(t)
		const yaml = `identities:
  - name: nativepq
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9a"
    pq-slot: "9c"
    requires: native-pq
  - name: fallback
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9d"
`
		for _, tc := range []struct {
			fw     *fakeyk.Firmware
			native bool
		}{{fakeyk.Firmware600Beta, true}, {fakeyk.Firmware574, false}} {
			e := newFakeEnv(t, tc.fw)
			cfg, err := loadConfig(e.writeConfig(yaml))
			if err != nil {
				t.Fatalf("loading config: %v", err)
			}
			yk := e.mustOpenYK()
			dev, err := cfg.forDevice(yk)
			yk.Close()
			if err != nil {
				t.Fatalf("%v: forDevice: %v", tc.fw, err)
			}
			var native []slotConfig
			var fallback int
			for _, sc := range dev.Slots {
				switch sc.Name {
				case "nativepq":
					native = append(native, sc)
					if sc.PostQuantum != PostQuantumPQ || !sc.isPaired() || sc.Provider != "hardware" {
						t.Errorf("%v: nativepq slot %+v is not the PQ half of a hardware pair", tc.fw, sc)
					}
				case "fallback":
					fallback++
				}
			}
			if wantNative := map[bool]int{true: 1, false: 0}[tc.native]; len(native) != wantNative || fallback != 1 {
				t.Errorf("%v: %d nativepq and %d fallback slots, want %d and 1", tc.fw, len(native), fallback, wantNative)
			}
			if len(native) == 1 {
				pq := native[0]
				if !slices.ContainsFunc(dev.Slots, func(sc slotConfig) bool {
					return sc.Slot == pq.PairedSlot && sc.PairedSlot == pq.Slot && sc.Name == "" &&
						sc.PostQuantum == PostQuantumClassical && sc.Provider == "hardware"
				}) {
					t.Errorf("%v: nativepq PQ slot %s lacks its classical component in slot %s: %+v",
						tc.fw, pq.Slot, pq.PairedSlot, dev.Slots)
				}
			}
		}
	})
}

func TestFakeHardwarePQPoliciesAndLockout(t *testing.T) {
	parallelIfSafe(t)
	t.Run("pin always prompts once per composite signature", func(t *testing.T) {
		parallelIfSafe(t)
		e := newFakeEnv(t, fakeyk.Firmware600Beta)
		const yaml = `identities:
  - name: always
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9a"
    pq-slot: "9c"
    pin-policy: always
    touch-policy: never
`
		if _, stderr, err := e.setupFreshYAML(yaml, fakeDefaultPIN); err != nil {
			t.Fatalf("setup: %v\n%s", err, stderr)
		}
		pub, pq, classical := fakePQPair(t, e, piv.SlotSignature, piv.SlotAuthentication)
		fakePQExpectInfo(t, piv.SlotSignature, pq, piv.AlgorithmMLDSA44, piv.PINPolicyAlways, piv.TouchPolicyNever)
		fakePQExpectInfo(t, piv.SlotAuthentication, classical, piv.AlgorithmEd25519, piv.PINPolicyAlways, piv.TouchPolicyNever)
		d, err := e.startDaemonYAML(yaml)
		if err != nil {
			t.Fatalf("starting daemon: %v", err)
		}
		e.resetPrompts()
		for i := 1; i <= 2; i++ {
			fakePQSign(t, d, "always", pub)
			if got := e.prompts(); len(got) != i {
				t.Fatalf("after %d composite signatures: PIN prompts %v, want %d", i, got, i)
			}
		}
	})

	t.Run("touch always and cached", func(t *testing.T) {
		parallelIfSafe(t)
		e := newFakeEnv(t, fakeyk.Firmware600Beta)
		const yaml = `identities:
  - name: touchalways
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9a"
    pq-slot: "9c"
    touch-policy: always
  - name: touchcached
    algorithm: ssh-mldsa87-p384
    piv-slot: "9d"
    pq-slot: "9e"
    touch-policy: cached
`
		if _, stderr, err := e.setupFreshYAML(yaml, fakeDefaultPIN); err != nil {
			t.Fatalf("setup: %v\n%s", err, stderr)
		}
		always, pq, classical := fakePQPair(t, e, piv.SlotSignature, piv.SlotAuthentication)
		fakePQExpectInfo(t, piv.SlotSignature, pq, piv.AlgorithmMLDSA44, piv.PINPolicyOnce, piv.TouchPolicyAlways)
		fakePQExpectInfo(t, piv.SlotAuthentication, classical, piv.AlgorithmEd25519, piv.PINPolicyOnce, piv.TouchPolicyNever)
		cached, pq, classical := fakePQPair(t, e, piv.SlotCardAuthentication, piv.SlotKeyManagement)
		fakePQExpectInfo(t, piv.SlotCardAuthentication, pq, piv.AlgorithmMLDSA87, piv.PINPolicyOnce, piv.TouchPolicyCached)
		fakePQExpectInfo(t, piv.SlotKeyManagement, classical, piv.AlgorithmEC384, piv.PINPolicyOnce, piv.TouchPolicyNever)

		d, err := e.startDaemonYAML(yaml)
		if err != nil {
			t.Fatalf("starting daemon: %v", err)
		}
		e.resetPrompts()
		e.resetNotified()
		step := func(name string, pub ssh.PublicKey, wantTouches int) {
			t.Helper()
			before := e.card.Touches()
			fakePQSign(t, d, name, pub)
			if got := e.card.Touches() - before; got != wantTouches {
				t.Errorf("%s signature took %d touches, want %d", name, got, wantTouches)
			}
		}
		touchalwaysNotified := func(n []slotConfig) bool {
			return !slices.ContainsFunc(n, func(sc slotConfig) bool { return sc.Name != "touchalways" })
		}
		// The first signature notifies for touch, then re-notifies after
		// the PIN prompt dismissed the first notification.
		step("touchalways", always, 1)
		if n := e.notified(); len(n) != 2 || !touchalwaysNotified(n) {
			t.Errorf("first touchalways signature notifications %+v, want 2 for touchalways", n)
		}
		// With the PIN cached, the second signature notifies once.
		e.resetNotified()
		step("touchalways", always, 1)
		if n := e.notified(); len(n) != 1 || !touchalwaysNotified(n) {
			t.Errorf("second touchalways signature notifications %+v, want 1 for touchalways", n)
		}

		step("touchcached", cached, 1)
		e.advanceReader(5 * time.Second)
		step("touchcached", cached, 0)
		e.advanceReader(16 * time.Second)
		step("touchcached", cached, 1)

		// A refused touch fails the request but keeps the verified PIN.
		e.card.SetTouch(false)
		c, done := d.dial("touchalways")
		before := e.card.Touches()
		if _, err := c.Sign(always, []byte("no touch")); err == nil {
			t.Error("signature without touch succeeded")
		}
		done()
		if e.card.Touches() != before {
			t.Error("refused touch was counted")
		}
		e.card.SetTouch(true)
		step("touchalways", always, 1)
		if got := e.prompts(); len(got) != 1 {
			t.Errorf("PIN prompts %v, want one for the whole session", got)
		}
	})

	t.Run("pin once reconnect and lockout", func(t *testing.T) {
		parallelIfSafe(t)
		e := newFakeEnv(t, fakeyk.Firmware600Beta)
		e.silenceLogs()
		const yaml = `identities:
  - name: once
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9a"
    pq-slot: "9c"
    pin-policy: once
    touch-policy: never
`
		if _, stderr, err := e.setupFreshYAML(yaml, fakeDefaultPIN); err != nil {
			t.Fatalf("setup: %v\n%s", err, stderr)
		}
		pub, _, _ := fakePQPair(t, e, piv.SlotSignature, piv.SlotAuthentication)
		d, err := e.startDaemonYAML(yaml)
		if err != nil {
			t.Fatalf("starting daemon: %v", err)
		}
		c, done := d.dial("once")
		defer done()
		msg := []byte("lugh native pq")
		sign := func() error {
			t.Helper()
			sig, err := c.Sign(pub, msg)
			if err == nil {
				if verr := pub.Verify(msg, sig); verr != nil {
					t.Errorf("composite signature does not verify: %v", verr)
				}
			}
			return err
		}
		e.resetPrompts()
		for range 2 {
			if err := sign(); err != nil {
				t.Fatalf("signing: %v", err)
			}
		}
		p := e.prompts()
		if len(p) != 1 {
			t.Fatalf("PIN prompts %v, want one", p)
		}
		maxTries := p[0]

		// RemoveAll drops the card connection; the next request reconnects
		// and must ask for the PIN again.
		if err := c.RemoveAll(); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
		if err := sign(); err != nil {
			t.Fatalf("signing after RemoveAll: %v", err)
		}
		if p := e.prompts(); len(p) != 2 || p[1] != maxTries {
			t.Fatalf("PIN prompts after RemoveAll %v", p)
		}

		e.card.Unplug()
		if err := sign(); err == nil {
			t.Fatal("signing while unplugged succeeded")
		}
		e.card.Plug()
		if err := sign(); err != nil {
			t.Fatalf("signing after replug: %v", err)
		}
		if p := e.prompts(); len(p) != 3 || p[2] != maxTries {
			t.Fatalf("PIN prompts after replug %v", p)
		}
		if keys, err := c.List(); err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Blob, pub.Marshal()) {
			t.Fatalf("List after replug: %v, %v", keys, err)
		}

		// Wrong PINs count down; a correct one restores the counter.
		if err := c.RemoveAll(); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
		e.resetPrompts()
		e.queueAgentPINs("11223344", "11223355")
		for range 2 {
			if err := sign(); err == nil {
				t.Fatal("signing with a wrong PIN succeeded")
			}
		}
		if err := sign(); err != nil {
			t.Fatalf("signing with the right PIN: %v", err)
		}
		if p := e.prompts(); len(p) != 3 || p[0] != maxTries || p[1] != maxTries-1 || p[2] != maxTries-2 {
			t.Fatalf("PIN prompt retries %v, want %d, %d, %d", p, maxTries, maxTries-1, maxTries-2)
		}

		// Exhaust every try: the PIN blocks, signing stays refused, and the
		// identity is still listed.
		if err := c.RemoveAll(); err != nil {
			t.Fatalf("RemoveAll: %v", err)
		}
		e.resetPrompts()
		wrong := make([]string, maxTries)
		for i := range wrong {
			wrong[i] = fmt.Sprintf("1122%04d", 3400+i)
		}
		e.queueAgentPINs(wrong...)
		for range maxTries {
			if err := sign(); err == nil {
				t.Fatal("signing with a wrong PIN succeeded")
			}
		}
		if p := e.prompts(); len(p) != maxTries || p[maxTries-1] != 1 {
			t.Fatalf("PIN prompt retries before lockout %v", p)
		}
		if err := sign(); err == nil {
			t.Fatal("signing with a blocked PIN succeeded")
		}
		if keys, err := c.List(); err != nil || len(keys) != 1 || !bytes.Equal(keys[0].Blob, pub.Marshal()) {
			t.Fatalf("List after lockout: %v, %v", keys, err)
		}
	})
}

func TestFakeHardwarePQSafetyAndRefusals(t *testing.T) {
	parallelIfSafe(t)
	t.Run("AES-only management key", func(t *testing.T) {
		parallelIfSafe(t)
		e := newFakeEnv(t, fakeyk.Firmware600Beta)
		raw := openFakePQRaw(t, e)
		alg, isDefault := raw.mgmtMetadata()
		if alg != fakePQAlgAES192 || !isDefault {
			t.Fatalf("factory management key: algorithm %#02x default %v, want AES-192 default", alg, isDefault)
		}
		raw.authenticateMgmt(alg, piv.DefaultManagementKey)
		tdes := make([]byte, 24)
		rand.Read(tdes)
		if sw := raw.setMgmt(fakePQAlg3DES, tdes); sw != 0x6a80 {
			t.Errorf("3DES management key: SW %04x, want 6a80", sw)
		}
		if alg, isDefault := raw.mgmtMetadata(); alg != fakePQAlgAES192 || !isDefault {
			t.Errorf("refused 3DES key changed the management key: %#02x default %v", alg, isDefault)
		}
		aes256 := make([]byte, 32)
		rand.Read(aes256)
		if sw := raw.setMgmt(fakePQAlgAES256, aes256); sw != 0x9000 {
			t.Fatalf("AES-256 management key: SW %04x", sw)
		}
		if alg, isDefault := raw.mgmtMetadata(); alg != fakePQAlgAES256 || isDefault {
			t.Errorf("after AES-256: %#02x default %v", alg, isDefault)
		}
		raw.authenticateMgmt(fakePQAlgAES256, aes256)
		if sw := raw.setMgmt(fakePQAlgAES192, piv.DefaultManagementKey); sw != 0x9000 {
			t.Fatalf("restoring default management key: SW %04x", sw)
		}
		raw.close()

		if _, stderr, err := e.setupFreshConfigless(fakeDefaultPIN); err != nil {
			t.Fatalf("configless setup: %v\n%s", err, stderr)
		}
		mgmt, err := e.recoverMgmtKey(fakeDefaultPIN)
		if err != nil {
			t.Fatalf("recovering management key: %v", err)
		}
		raw = openFakePQRaw(t, e)
		defer raw.close()
		alg, isDefault = raw.mgmtMetadata()
		wantLen := map[byte]int{fakePQAlgAES128: 16, fakePQAlgAES192: 24, fakePQAlgAES256: 32}[alg]
		if wantLen == 0 || isDefault || len(mgmt) != wantLen || bytes.Equal(mgmt, piv.DefaultManagementKey) {
			t.Fatalf("setup management key: algorithm %#02x default %v, %d stored bytes", alg, isDefault, len(mgmt))
		}
		raw.authenticateMgmt(alg, mgmt)
		if sw := raw.setMgmt(fakePQAlg3DES, tdes); sw != 0x6a80 {
			t.Errorf("3DES management key after setup: SW %04x, want 6a80", sw)
		}
	})

	t.Run("GET METADATA of every native algorithm", func(t *testing.T) {
		parallelIfSafe(t)
		e := newFakeEnv(t, fakeyk.Firmware600Beta)
		s82, s83 := fakePQRetired(t, 0x82), fakePQRetired(t, 0x83)
		for _, tc := range []struct {
			slot piv.Slot
			key  piv.Key
		}{
			{piv.SlotAuthentication, piv.Key{Algorithm: piv.AlgorithmEd25519, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}},
			{piv.SlotSignature, piv.Key{Algorithm: piv.AlgorithmMLDSA44, PINPolicy: piv.PINPolicyAlways, TouchPolicy: piv.TouchPolicyAlways}},
			{piv.SlotKeyManagement, piv.Key{Algorithm: piv.AlgorithmMLDSA65, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyCached}},
			{piv.SlotCardAuthentication, piv.Key{Algorithm: piv.AlgorithmEC256, PINPolicy: piv.PINPolicyNever, TouchPolicy: piv.TouchPolicyNever}},
			{s82, piv.Key{Algorithm: piv.AlgorithmEC384, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}},
			{s83, piv.Key{Algorithm: piv.AlgorithmMLDSA87, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}},
		} {
			pub := e.seedSlotKey(piv.DefaultManagementKey, tc.slot, tc.key, false)
			info := fakePQKeyInfo(t, e, tc.slot)
			fakePQExpectInfo(t, tc.slot, info, tc.key.Algorithm, tc.key.PINPolicy, tc.key.TouchPolicy)
			switch want := pub.(type) {
			case *mldsa.PublicKey:
				got, ok := info.PublicKey.(*mldsa.PublicKey)
				wantParams := map[piv.Algorithm]mldsa.Parameters{
					piv.AlgorithmMLDSA44: mldsa.MLDSA44(), piv.AlgorithmMLDSA65: mldsa.MLDSA65(), piv.AlgorithmMLDSA87: mldsa.MLDSA87(),
				}[tc.key.Algorithm]
				if !ok || got.Parameters() != wantParams || !bytes.Equal(got.Bytes(), want.Bytes()) {
					t.Errorf("slot %s: metadata key %T does not match the generated %v key", tc.slot, info.PublicKey, tc.key.Algorithm)
				}
			case ed25519.PublicKey:
				if !want.Equal(info.PublicKey) {
					t.Errorf("slot %s: metadata Ed25519 key mismatch", tc.slot)
				}
			case *ecdsa.PublicKey:
				curve := map[piv.Algorithm]elliptic.Curve{piv.AlgorithmEC256: elliptic.P256(), piv.AlgorithmEC384: elliptic.P384()}[tc.key.Algorithm]
				if want.Curve != curve || !want.Equal(info.PublicKey) {
					t.Errorf("slot %s: metadata EC key mismatch", tc.slot)
				}
			default:
				t.Errorf("slot %s: generated %T", tc.slot, pub)
			}
		}
	})

	t.Run("no software fallback when slots are exhausted", func(t *testing.T) {
		parallelIfSafe(t)
		e := newFakeEnv(t, fakeyk.Firmware600Beta)
		// Occupy every candidate PQ slot, leaving only the configured
		// classical slot (Authentication) free.
		filler := piv.Key{Algorithm: piv.AlgorithmEC256, PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyNever}
		occupied := []piv.Slot{piv.SlotSignature, piv.SlotKeyManagement, piv.SlotCardAuthentication}
		for k := uint32(0x82); k <= 0x95; k++ {
			occupied = append(occupied, fakePQRetired(t, k))
		}
		seeded := make(map[piv.Slot]crypto.PublicKey, len(occupied))
		for _, slot := range occupied {
			seeded[slot] = e.seedSlotKey(piv.DefaultManagementKey, slot, filler, false)
		}
		const yaml = `identities:
  - name: pq
    algorithm: ssh-mldsa44-ed25519
    piv-slot: "9a"
`
		_, _, err := e.setupFreshYAML(yaml, fakeDefaultPIN)
		want := fmt.Sprintf(msgAutoPQNoFreeSlot, slotDisplayName(slotConfig{Slot: piv.SlotAuthentication, Name: "pq"}))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("setup with no free PQ slot: %v, want %q", err, want)
		}

		yk := e.mustOpenYK()
		if _, err := yk.KeyInfo(piv.SlotAuthentication); !errors.Is(err, piv.ErrNotFound) {
			t.Errorf("Authentication after refused setup: %v, want empty", err)
		}
		for _, slot := range occupied {
			info, err := yk.KeyInfo(slot)
			if err != nil || info.Algorithm != piv.AlgorithmEC256 || !seeded[slot].(*ecdsa.PublicKey).Equal(info.PublicKey) {
				t.Errorf("slot %s changed after refused setup: %+v, %v", slot, info, err)
			}
		}
		if _, err := yk.ReadObject(cardPQDataTag(byte(piv.SlotAuthentication.Key))); !errors.Is(err, piv.ErrNotFound) {
			t.Errorf("software PQ seed object for Authentication: %v, want none", err)
		}
		// Credentials stay factory defaults: nothing was provisioned.
		if err := yk.VerifyPIN(piv.DefaultPIN); err != nil {
			t.Errorf("default PIN after refused setup: %v", err)
		}
		if err := yk.Close(); err != nil {
			t.Errorf("closing card: %v", err)
		}
		raw := openFakePQRaw(t, e)
		defer raw.close()
		if alg, isDefault := raw.mgmtMetadata(); alg != fakePQAlgAES192 || !isDefault {
			t.Errorf("management key after refused setup: %#02x default %v", alg, isDefault)
		}
	})
}
