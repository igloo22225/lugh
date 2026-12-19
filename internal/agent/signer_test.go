package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type standaloneTestToken struct {
	*enrollmentTestToken
	key           *ecdsa.PrivateKey
	preparations  int
	operations    int
	secret        []byte
	signErr       error
	wantPINPolicy piv.PINPolicy
}

func (*standaloneTestToken) AttestationCertificate() (*x509.Certificate, error) {
	return &x509.Certificate{}, nil
}
func (*standaloneTestToken) Retries() (int, error) { return 3, nil }
func (*standaloneTestToken) Close() error          { return nil }
func (t *standaloneTestToken) PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	t.preparations++
	if slot != piv.SlotKeyManagement || !t.key.PublicKey.Equal(public) || auth.PINPolicy != t.wantPINPolicy ||
		(auth.PINPrompt == nil) != (t.wantPINPolicy == piv.PINPolicyNever) {
		return nil, errors.New("unexpected private-key request")
	}
	return &standaloneTestPrivateKey{token: t}, nil
}

type standaloneTestPrivateKey struct{ token *standaloneTestToken }

func (k *standaloneTestPrivateKey) Public() crypto.PublicKey { return &k.token.key.PublicKey }
func (k *standaloneTestPrivateKey) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	k.token.operations++
	if k.token.signErr != nil && k.token.operations == 1 {
		return nil, k.token.signErr
	}
	return k.token.key.Sign(r, digest, opts)
}
func (k *standaloneTestPrivateKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	k.token.operations++
	if k.token.secret != nil {
		return bytes.Clone(k.token.secret), nil
	}
	key, err := k.token.key.ECDH()
	if err != nil {
		return nil, err
	}
	return key.ECDH(peer)
}

func TestStandaloneSigningDoesNotRetryErrors(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"authentication", piv.AuthErr{Retries: 2}},
		{"card", errors.New("card failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slot := slotConfig{Slot: piv.SlotKeyManagement, Name: "KeyManagement", Purpose: PurposeSignature, Provider: "legacy"}
			card := &standaloneTestToken{
				enrollmentTestToken: &enrollmentTestToken{serial: 962, version: piv.Version{Major: 5, Minor: 4}, infos: map[piv.Slot]piv.KeyInfo{
					slot.Slot: {Algorithm: piv.AlgorithmEC256, PublicKey: &key.PublicKey},
				}},
				key:     key,
				signErr: tc.err,
			}
			session := &ykSession{token: card, serial: card.serial, slots: []slotConfig{slot}}
			a := &Agent{session: session, slotConfig: slot}
			sig, err := a.SignWithFlags(public, []byte("message"), 0)
			if sig != nil || !errors.Is(err, tc.err) || card.operations != 1 {
				t.Fatalf("signing error was lost or retried: signature=%v, operations=%d, error=%v", sig, card.operations, err)
			}
		})
	}
}

func TestSigningNotifiesWithIdentity(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		touch     piv.TouchPolicy
		skipTouch bool
		wantCalls int
	}{
		{"touch required", piv.TouchPolicyAlways, false, 1},
		{"touch disabled on key", piv.TouchPolicyNever, false, 0},
		{"notifications disabled", piv.TouchPolicyAlways, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			slot := slotConfig{Slot: piv.SlotKeyManagement, Name: "main", Emoji: "🔑", Purpose: PurposeSignature, Provider: "legacy", SkipTouch: tc.skipTouch}
			card := &standaloneTestToken{
				enrollmentTestToken: &enrollmentTestToken{serial: 962, version: piv.Version{Major: 5, Minor: 4}, infos: map[piv.Slot]piv.KeyInfo{
					slot.Slot: {Algorithm: piv.AlgorithmEC256, PublicKey: &key.PublicKey, TouchPolicy: tc.touch},
				}},
				key: key,
			}
			var got slotConfig
			calls := 0
			session := &ykSession{token: card, serial: card.serial, slots: []slotConfig{slot}, notify: func(sc slotConfig) error {
				calls++
				got = sc
				return nil
			}}
			a := &Agent{session: session, slotConfig: slot}
			message := []byte("message")
			sig, err := a.SignWithFlags(public, message, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := public.Verify(message, sig); err != nil {
				t.Fatal(err)
			}
			if calls != tc.wantCalls || calls != 0 && got != slot {
				t.Fatalf("notification calls = %d, slot = %+v; want %d, %+v", calls, got, tc.wantCalls, slot)
			}
		})
	}
}

func TestListenSocketPermissions(t *testing.T) {
	parent := filepath.Join(shortSocketDir(t), "private")
	socket := filepath.Join(parent, "agent.sock")
	s := &ykSession{socketPath: socket}
	var err error
	func() {
		mask := syscall.Umask(0)
		defer syscall.Umask(mask)
		err = s.listen(slotConfig{})
	}()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, l := range s.listeners {
			l.Close()
		}
	})
	for _, tc := range []struct {
		path string
		mode os.FileMode
	}{
		{parent, 0700},
		{socket, 0600},
	} {
		info, err := os.Stat(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != tc.mode {
			t.Errorf("%s permissions = %04o, want %04o", tc.path, info.Mode().Perm(), tc.mode)
		}
	}
}

// shortSocketDir returns a temporary directory short enough to hold UNIX
// sockets. t.TempDir() is too long on macOS, where socket paths are limited
// to 103 bytes and $TMPDIR alone is ~49.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lugh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestStandaloneECDHAgent(t *testing.T) {
	for _, tc := range []struct {
		name      string
		curve     elliptic.Curve
		ecdhCurve ecdh.Curve
		algorithm piv.Algorithm
		flag      agent.SignatureFlags
		format    string
		secretLen int
	}{
		{"P-256 existing identity", elliptic.P256(), ecdh.P256(), piv.AlgorithmEC256, 0x40000000, "ecdh-sha2-nistp256", 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			peer, err := tc.ecdhCurve.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			keyECDH, err := key.ECDH()
			if err != nil {
				t.Fatal(err)
			}
			want, err := peer.ECDH(keyECDH.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			slot := slotConfig{Slot: piv.SlotKeyManagement, Name: "KeyManagement", Purpose: PurposeEncryption, Provider: "legacy"}
			card := &standaloneTestToken{
				enrollmentTestToken: &enrollmentTestToken{serial: 962, version: piv.Version{Major: 5, Minor: 4}, infos: map[piv.Slot]piv.KeyInfo{
					piv.SlotKeyManagement: {Algorithm: tc.algorithm, PublicKey: &key.PublicKey},
				}},
				key: key,
			}
			if err := validateSlotPurposes(card, []slotConfig{slot}); err != nil {
				t.Fatal(err)
			}
			session := &ykSession{token: card, serial: card.serial, slots: []slotConfig{slot}}
			a := &Agent{session: session, slotConfig: slot}
			public, err := configuredPublicKey(card, slot)
			if err != nil {
				t.Fatal(err)
			}
			check := func(sig *ssh.Signature, err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
				if sig.Format != tc.format || len(sig.Blob) != 4+tc.secretLen || binary.BigEndian.Uint32(sig.Blob[:4]) != uint32(tc.secretLen) || !bytes.Equal(sig.Blob[4:], want) {
					t.Fatalf("wrong ECDH response: format=%q blob=%x", sig.Format, sig.Blob)
				}
			}
			check(a.SignWithFlags(public, peer.PublicKey().Bytes(), tc.flag))
			client := testPQClient(t, session, slot)
			keys, err := client.List()
			if err != nil || len(keys) != 1 {
				t.Fatalf("list: %v, %v", keys, err)
			}
			check(client.SignWithFlags(keys[0], peer.PublicKey().Bytes(), tc.flag))

			valid := peer.PublicKey().Bytes()
			offCurve := make([]byte, len(valid))
			offCurve[0] = 4
			for _, invalid := range []struct {
				name  string
				data  []byte
				flags agent.SignatureFlags
			}{
				{"retired X25519 ECDH flag", valid, 0x20000000},
				{"retired P-384 ECDH flag", valid, 0x01000000},
				{"retired pure ML-KEM flag", valid, 0x10000000},
				{"P-256 hybrid flag", valid, 0x08000000},
				{"retired P-384 hybrid flag", valid, 0x02000000},
				{"retired P-256 hybrid flag", valid, 0x04000000},
				{"extra flag", valid, tc.flag | agent.SignatureFlagRsaSha256},
				{"truncated peer", valid[:len(valid)-1], tc.flag},
				{"off-curve peer", offCurve, tc.flag},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					beforePrepare, beforeOps := card.preparations, card.operations
					if _, err := a.SignWithFlags(public, invalid.data, invalid.flags); err == nil {
						t.Fatal("invalid operation accepted")
					}
					if card.preparations != beforePrepare || card.operations != beforeOps {
						t.Fatal("invalid operation reached the private key")
					}
				})
			}
			beforePrepare, beforeOps := card.preparations, card.operations
			a.slotConfig.Purpose = PurposeSignature
			if _, err := a.SignWithFlags(public, valid, tc.flag); err == nil {
				t.Fatal("ECDH accepted on a signature-only slot")
			}
			a.slotConfig.Purpose = PurposeEncryption
			if _, err := a.SignWithFlags(public, valid, 0); err == nil {
				t.Fatal("signature accepted on an encryption-only slot")
			}
			if card.preparations != beforePrepare || card.operations != beforeOps {
				t.Fatal("wrong-purpose request reached the private key")
			}
			before := card.operations
			card.secret = make([]byte, tc.secretLen-1)
			if _, err := a.SignWithFlags(public, valid, tc.flag); err == nil || card.operations != before+1 {
				t.Fatalf("invalid card response was lost or retried: operations=%d error=%v", card.operations-before, err)
			}
		})
	}
}

type fixedStandaloneAgreement struct {
	secret []byte
	calls  int
}

func (a *fixedStandaloneAgreement) ECDH(*ecdh.PublicKey) ([]byte, error) {
	a.calls++
	return bytes.Clone(a.secret), nil
}

func TestStandaloneECDHSecretValidation(t *testing.T) {
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	secret[1], secret[31] = 42, 19
	agreement := &fixedStandaloneAgreement{secret: secret}
	sig, err := standaloneECDH(agreement, peer.PublicKey())
	if err != nil || sig.Format != KeyAlgoECDH256 || len(sig.Blob) != 36 || binary.BigEndian.Uint32(sig.Blob[:4]) != 32 || !bytes.Equal(sig.Blob[4:], secret) {
		t.Fatalf("lost fixed-width P-256 secret: %v, %v", sig, err)
	}
	agreement.secret = make([]byte, 31)
	if _, err := standaloneECDH(agreement, peer.PublicKey()); err == nil {
		t.Fatal("accepted a short P-256 shared secret")
	}
	agreement.secret = make([]byte, 32)
	if _, err := standaloneECDH(agreement, peer.PublicKey()); err == nil {
		t.Fatal("accepted an all-zero P-256 shared secret")
	}
}

func TestLegacyP256CertificateSigningAndECDH(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sc := slotConfig{Slot: piv.SlotKeyManagement, Purpose: PurposeSignature, Provider: "legacy"}
	card := &standaloneTestToken{
		enrollmentTestToken: &enrollmentTestToken{serial: 963, version: piv.Version{Major: 4, Minor: 2},
			certs: map[piv.Slot]*x509.Certificate{sc.Slot: {PublicKey: key.Public()}}},
		key: key,
	}
	public, err := configuredPublicKey(card, sc)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{session: &ykSession{token: card, serial: card.serial, slots: []slotConfig{sc}}, slotConfig: sc}
	message := []byte("legacy P-256 signing")
	sig, err := a.SignWithFlags(public, message, 0)
	if err != nil || public.Verify(message, sig) != nil {
		t.Fatalf("legacy P-256 signature failed: %v", err)
	}
	peer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := key.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	want, err := peer.ECDH(private.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	a.slotConfig.Purpose = PurposeEncryption
	a.session.slots[0] = a.slotConfig
	sig, err = a.SignWithFlags(public, peer.PublicKey().Bytes(), SignatureFlagECDH)
	if err != nil || sig.Format != KeyAlgoECDH256 || len(sig.Blob) != 36 || !bytes.Equal(sig.Blob[4:], want) {
		t.Fatalf("legacy P-256 ECDH failed: %v", err)
	}
}

func TestClassicalP384SigningAndRejectsECDH(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := p256.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	sc := slotConfig{Slot: piv.SlotKeyManagement, Purpose: PurposeSignature, Provider: "legacy", SignatureAlgorithm: ssh.KeyAlgoECDSA384}
	card := &standaloneTestToken{
		enrollmentTestToken: &enrollmentTestToken{serial: 964, version: piv.Version{Major: 5, Minor: 4},
			infos: map[piv.Slot]piv.KeyInfo{sc.Slot: {Algorithm: piv.AlgorithmEC384, PublicKey: key.Public(), PINPolicy: piv.PINPolicyNever}}},
		key:           key,
		wantPINPolicy: piv.PINPolicyNever,
	}
	public, err := configuredPublicKey(card, sc)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{session: &ykSession{token: card, serial: card.serial, slots: []slotConfig{sc}}, slotConfig: sc}
	message := []byte("standalone P-384 signing")
	beforeInfo := card.infoCalls
	sig, err := a.SignWithFlags(public, message, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != ssh.KeyAlgoECDSA384 || public.Verify(message, sig) != nil {
		t.Fatal("invalid P-384 signature")
	}
	if card.infoCalls != beforeInfo+1 {
		t.Fatal("P-384 signing did not reuse the validated slot policy")
	}
	before := card.operations
	if _, err := a.SignWithFlags(public, peer.PublicKey().Bytes(), SignatureFlagECDH); err == nil || card.operations != before {
		t.Fatal("ECDH was accepted or reached the P-384 signing key")
	}
	if _, err := unpairedPublicKey(sc, p256.Public()); err == nil {
		t.Fatal("P-384 slot accepted a P-256 key")
	}
}

func TestPrintClassicalP384WithLegacyAttestation(t *testing.T) {
	device, slotCert := legacyAttestationFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attested := *slotCert
	attested.PublicKey = key.Public()
	token := &legacyAttestationToken{
		enrollmentTestToken: enrollmentTestToken{serial: 12345678, version: piv.Version{Major: 4, Minor: 3, Patch: 7}},
		deviceCert:          device,
		slotCert:            &attested,
	}
	sc := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "legacy", SignatureAlgorithm: ssh.KeyAlgoECDSA384}
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	token.serialErr = errors.New("dump re-read the serial")
	if err := printKeys(&out, token, []slotConfig{sc}, false, token.serial, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out.Bytes(), ssh.MarshalAuthorizedKey(public)) {
		t.Fatalf("dump did not use the attested key without a certificate: %s", &out)
	}
	stale, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token.certs = map[piv.Slot]*x509.Certificate{sc.Slot: {PublicKey: stale.Public()}}
	_, verifyErr := verifyClassicalP384Slot(token, token.serial, sc, nil)
	if verifyErr == nil {
		t.Fatal("runtime verifier accepted a stale certificate")
	}
	out.Reset()
	token.serialErr = nil
	if err := printKeys(&out, token, []slotConfig{sc}, false, 0, nil); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), ssh.MarshalAuthorizedKey(public)) || !bytes.Contains(out.Bytes(), []byte(verifyErr.Error())) {
		t.Fatalf("dump did not reject the stale certificate: %s", &out)
	}
}

func TestUnsupportedClassicalPublicKeys(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sc := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "legacy"}
	for _, pub := range []crypto.PublicKey{
		p384.Public(), ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public(),
		&rsa.PublicKey{}, x25519.PublicKey(), p256.PublicKey(),
	} {
		if _, err := unpairedPublicKey(sc, pub); err == nil {
			t.Errorf("accepted standalone %T", pub)
		}
	}
}
