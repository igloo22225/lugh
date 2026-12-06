package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"testing"

	"filippo.io/yubikey-agent/internal/pqwire"
	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func TestIsPINBlocked(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"other error", errors.New("card error"), false},
		{"retries remaining", piv.AuthErr{Retries: 2}, false},
		{"blocked", piv.AuthErr{Retries: 0}, true},
		{"wrapped blocked", fmt.Errorf("sign: %w", piv.AuthErr{Retries: 0}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPINBlocked(tc.err); got != tc.want {
				t.Errorf("isPINBlocked(%v) = %t, want %t", tc.err, got, tc.want)
			}
		})
	}
}

type lockoutRetryToken struct {
	retries int
	err     error
}

func (t lockoutRetryToken) Retries() (int, error) { return t.retries, t.err }

func TestIsYKPINBlocked(t *testing.T) {
	for _, tc := range []struct {
		name string
		card lockoutRetryToken
		want bool
	}{
		{"blocked", lockoutRetryToken{retries: 0}, true},
		{"retries remaining", lockoutRetryToken{retries: 3}, false},
		{"unlocked session", lockoutRetryToken{err: errors.New("expected error code from empty pin")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isYKPINBlocked(tc.card); got != tc.want {
				t.Errorf("isYKPINBlocked() = %t, want %t", got, tc.want)
			}
		})
	}
}

type lockoutLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockoutLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockoutLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func captureLockoutLog(t *testing.T) *lockoutLog {
	t.Helper()
	var output lockoutLog
	previous := log.Writer()
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(previous) })
	return &output
}

type lockoutSigningToken struct{ *standaloneTestToken }

func (t *lockoutSigningToken) PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	key, err := t.standaloneTestToken.PrivateKey(slot, public, auth)
	if err != nil {
		return nil, err
	}
	return &lockoutSigningKey{key.(*standaloneTestPrivateKey)}, nil
}

type lockoutSigningKey struct{ *standaloneTestPrivateKey }

func (k *lockoutSigningKey) ECDH(*ecdh.PublicKey) ([]byte, error) {
	k.token.operations++
	return nil, k.token.signErr
}

func TestSignWithFlagsLogsPINLockout(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name    string
		purpose SlotPurpose
		data    []byte
		flags   agent.SignatureFlags
	}{
		{"sign", PurposeSignature, []byte("message"), 0},
		{"ecdh", PurposeEncryption, peer.PublicKey().Bytes(), SignatureFlagECDH},
	} {
		for _, retries := range []int{0, 2} {
			t.Run(fmt.Sprintf("%s/retries=%d", operation.name, retries), func(t *testing.T) {
				output := captureLockoutLog(t)
				slot := slotConfig{Slot: piv.SlotKeyManagement, Name: "KeyManagement", Purpose: operation.purpose, Provider: "legacy"}
				card := &lockoutSigningToken{&standaloneTestToken{
					enrollmentTestToken: &enrollmentTestToken{serial: 962, version: piv.Version{Major: 5, Minor: 4}, infos: map[piv.Slot]piv.KeyInfo{
						slot.Slot: {Algorithm: piv.AlgorithmEC256, PublicKey: &key.PublicKey},
					}},
					key: key, signErr: piv.AuthErr{Retries: retries},
				}}
				session := &ykSession{token: card, serial: card.serial, slots: []slotConfig{slot}, notify: func(slotConfig) error { return nil }}
				a := &Agent{session: session, slotConfig: slot}
				sig, err := a.SignWithFlags(public, operation.data, operation.flags)
				if sig != nil || !errors.Is(err, card.signErr) || card.operations != 1 {
					t.Fatalf("unexpected operation result: signature=%v, operations=%d, error=%v", sig, card.operations, err)
				}
				if got := strings.Contains(output.String(), "ykman piv access unblock-pin"); got != (retries == 0) {
					t.Errorf("PIN unblock guidance logged = %t for %d retries: %s", got, retries, output)
				}
			})
		}
	}
}

type lockoutKEMToken struct {
	*runtimeObjectTestToken
	err error
}

func (t *lockoutKEMToken) PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	if _, err := t.runtimeObjectTestToken.PrivateKey(slot, public, auth); err != nil {
		return nil, err
	}
	return lockoutAgreement{t.err}, nil
}

type lockoutAgreement struct{ err error }

func (a lockoutAgreement) ECDH(*ecdh.PublicKey) ([]byte, error) { return nil, a.err }

func TestDecapsulationLogsPINLockout(t *testing.T) {
	cfg := loadPlacementConfig(t, "identities:\n  - name: kem\n    algorithm: mlkem768x25519\n    piv-slot: \"9d\"\n")
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{2}, mlkem.SeedSize)
	pq, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	public, err := pqwire.NewKEMPublicKey(pq.EncapsulationKey(), x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	card := &runtimeObjectTestToken{
		testPQToken: testPQToken{serial: 321, agreeX25519: x},
		objects:     make(map[uint32][]byte), verified: true,
	}
	publishTestEnrollment(t, card, card.serial, cfg.Slots, []pqInput{
		{Slot: byte(piv.SlotKeyManagement.Key), Pub: public.Marshal(), Seed: seed},
	})
	peer, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	_, ciphertext := pq.EncapsulationKey().Encapsulate()
	data := append(ciphertext, peer.PublicKey().Bytes()...)
	for _, retries := range []int{0, 2} {
		t.Run(fmt.Sprintf("retries=%d", retries), func(t *testing.T) {
			output := captureLockoutLog(t)
			token := &lockoutKEMToken{runtimeObjectTestToken: card, err: piv.AuthErr{Retries: retries}}
			session := &ykSession{token: token, serial: card.serial, slots: cfg.Slots, notify: func(slotConfig) error { return nil }}
			a := &Agent{session: session, slotConfig: cfg.Slots[0]}
			sig, err := a.SignWithFlags(public, data, pqwire.SignatureFlagMLKEM768X25519)
			if sig != nil || !errors.Is(err, token.err) {
				t.Fatalf("unexpected decapsulation result: signature=%v, error=%v", sig, err)
			}
			if got := strings.Contains(output.String(), "ykman piv access unblock-pin"); got != (retries == 0) {
				t.Errorf("PIN unblock guidance logged = %t for %d retries: %s", got, retries, output)
			}
		})
	}
}

type reconnectLockoutToken struct {
	*standaloneTestToken
	lockoutRetryToken
}

func (t *reconnectLockoutToken) Retries() (int, error) { return t.lockoutRetryToken.Retries() }

func TestReconnectPINLockoutDoesNotPreventConnection(t *testing.T) {
	slot := slotConfig{Slot: piv.SlotKeyManagement, Name: "KeyManagement", Purpose: PurposeSignature, Provider: "legacy"}
	for _, tc := range []struct {
		name string
		lockoutRetryToken
		wantLog bool
	}{
		{"blocked", lockoutRetryToken{retries: 0}, true},
		{"retries remaining", lockoutRetryToken{retries: 3}, false},
		{"unlocked session", lockoutRetryToken{err: errors.New("expected error code from empty pin")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output := captureLockoutLog(t)
			card := &reconnectLockoutToken{
				standaloneTestToken: &standaloneTestToken{enrollmentTestToken: &enrollmentTestToken{
					serial: 962, version: piv.Version{Major: 5, Minor: 4},
				}},
				lockoutRetryToken: tc.lockoutRetryToken,
			}
			slots := []slotConfig{slot}
			session := &ykSession{cfg: parsedConfig{ExplicitSlots: true, Slots: slots}, slots: slots,
				connect: func() (agentToken, error) { return card, nil }}
			if err := session.reconnect(); err != nil || session.token != card {
				t.Fatalf("reconnect failed: %v", err)
			}
			if got := strings.Contains(output.String(), "ykman piv access unblock-pin"); got != tc.wantLog {
				t.Errorf("PIN unblock guidance logged = %t, want %t: %s", got, tc.wantLog, output)
			}
		})
	}
}

type blockedPINChangeToken struct{ calls int }

func (t *blockedPINChangeToken) SetPIN(_, _ string) error {
	t.calls++
	return piv.AuthErr{Retries: 0}
}

func TestSetDefaultPINDoesNotPromptAfterLockout(t *testing.T) {
	card := &blockedPINChangeToken{}
	err := setDefaultPIN(card, "234567", func() ([]byte, error) {
		t.Fatal("prompted for current PIN after lockout")
		return nil, nil
	})
	if !isPINBlocked(err) || card.calls != 1 {
		t.Fatalf("expected one failed attempt and a lockout error: calls=%d, error=%v", card.calls, err)
	}
}
