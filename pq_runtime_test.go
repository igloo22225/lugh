package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type testPQToken struct {
	serial       uint32
	ed           ed25519.PrivateKey
	x            *ecdh.PrivateKey
	signEC       *ecdsa.PrivateKey
	version      piv.Version
	signDigest   []byte
	signHash     crypto.Hash
	ec           *ecdsa.PrivateKey
	deny         bool
	ops          int
	preparations int
	certs        map[piv.Slot]*x509.Certificate
}

func (f *testPQToken) Serial() (uint32, error) { return f.serial, nil }
func (f *testPQToken) Version() piv.Version {
	if f.version != (piv.Version{}) {
		return f.version
	}
	return piv.Version{Major: 5, Minor: 7}
}
func (f *testPQToken) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if cert := f.certs[slot]; cert != nil {
		return cert, nil
	}
	return nil, piv.ErrNotFound
}
func (f *testPQToken) SetCertificate(_ []byte, slot piv.Slot, cert *x509.Certificate) error {
	if f.certs == nil {
		f.certs = make(map[piv.Slot]*x509.Certificate)
	}
	f.certs[slot] = cert
	return nil
}
func (f *testPQToken) AttestationCertificate() (*x509.Certificate, error) {
	return &x509.Certificate{}, nil
}
func (*testPQToken) Retries() (int, error) { return 3, nil }
func (*testPQToken) Close() error          { return nil }
func (f *testPQToken) KeyInfo(slot piv.Slot) (piv.KeyInfo, error) {
	info := piv.KeyInfo{PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}
	switch slot {
	case piv.SlotAuthentication:
		if f.signEC != nil {
			info.Algorithm, info.PublicKey = piv.AlgorithmEC384, &f.signEC.PublicKey
		} else {
			info.Algorithm, info.PublicKey = piv.AlgorithmEd25519, f.ed.Public()
		}
	case piv.SlotKeyManagement:
		if f.ec != nil {
			info.PublicKey = &f.ec.PublicKey
			switch f.ec.Curve {
			case elliptic.P256():
				info.Algorithm = piv.AlgorithmEC256
			case elliptic.P384():
				info.Algorithm = piv.AlgorithmEC384
			}
		} else {
			info.Algorithm, info.PublicKey = piv.AlgorithmX25519, f.x.PublicKey()
		}
	default:
		return piv.KeyInfo{}, piv.ErrNotFound
	}
	return info, nil
}

type testTokenSigner struct{ f *testPQToken }

func (s testTokenSigner) Public() crypto.PublicKey {
	if s.f.signEC != nil {
		return &s.f.signEC.PublicKey
	}
	return s.f.ed.Public()
}
func (s testTokenSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.f.ops++
	if s.f.deny {
		return nil, errors.New("PIV operation denied")
	}
	if s.f.signEC != nil {
		if opts == nil {
			return nil, errors.New("P-384 signing requires hash options")
		}
		s.f.signHash, s.f.signDigest = opts.HashFunc(), bytes.Clone(msg)
		return s.f.signEC.Sign(r, msg, opts)
	}
	return s.f.ed.Sign(r, msg, opts)
}

type testTokenAgreement struct{ f *testPQToken }

func (s testTokenAgreement) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	s.f.ops++
	if s.f.deny {
		return nil, errors.New("PIV operation denied")
	}
	if s.f.ec != nil {
		key, err := s.f.ec.ECDH()
		if err != nil {
			return nil, err
		}
		return key.ECDH(peer)
	}
	return s.f.x.ECDH(peer)
}
func (f *testPQToken) PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	f.preparations++
	if auth.PINPrompt == nil || auth.PINPolicy != piv.PINPolicyOnce {
		return nil, errors.New("split PIV authorization required")
	}
	switch slot {
	case piv.SlotAuthentication:
		if f.signEC != nil {
			if _, ok := public.(*ecdsa.PublicKey); !ok || !f.signEC.PublicKey.Equal(public) {
				return nil, errors.New("P-384 private key lookup requires its ECDSA public key")
			}
		}
		return testTokenSigner{f}, nil
	case piv.SlotKeyManagement:
		if f.ec != nil {
			if _, ok := public.(*ecdsa.PublicKey); !ok || !f.ec.PublicKey.Equal(public) {
				return nil, errors.New("EC private key lookup requires its ECDSA public key")
			}
		} else if p, ok := public.(*ecdh.PublicKey); !ok || !f.x.PublicKey().Equal(p) {
			return nil, errors.New("X25519 private key lookup requires its ECDH public key")
		}
		return testTokenAgreement{f}, nil
	default:
		return nil, piv.ErrNotFound
	}
}

func testPQClient(t *testing.T, session *ykSession, slot slotConfig) agent.ExtendedAgent {
	t.Helper()
	s, c := net.Pipe()
	a := &Agent{yks: session, slotConfig: slot}
	go a.serveConn(s)
	t.Cleanup(func() { c.Close() })
	return agent.NewClient(c)
}

func TestSplitAgentCardEnrollment(t *testing.T) {
	enrollmentTestEnv(t)
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	card := &runtimeObjectTestToken{
		testPQToken: testPQToken{serial: 321, ed: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32)), x: x},
		objects:     make(map[uint32][]byte), verified: true,
	}
	dsaSeed, kemSeed := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 64)
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), dsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := newCompositePublicKey(dsa.PublicKey(), card.ed.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := newKEMPublicKey(kem.EncapsulationKey(), card.x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	publishTestEnrollment(t, card, card.serial, defaultSplitSlots(), []pqInput{
		{Slot: 0x9a, Pub: signing.Marshal(), Seed: dsaSeed},
		{Slot: 0x9d, Pub: hybrid.Marshal(), Seed: kemSeed},
	})
	before := make(map[uint32][]byte, len(card.objects))
	for id, data := range card.objects {
		before[id] = bytes.Clone(data)
	}
	resolved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || len(resolved) != 2 {
		t.Fatalf("configless card resolution: %+v, %v", resolved, err)
	}
	active := agentToken(card)
	s := &ykSession{slots: resolved, connect: func() (agentToken, error) { return active, nil }, notify: func() error { return nil }}
	signClient, kemClient := testPQClient(t, s, resolved[0]), testPQClient(t, s, resolved[1])
	listedSign, err := signClient.List()
	if err != nil || len(listedSign) != 1 || !bytes.Equal(listedSign[0].Marshal(), signing.Marshal()) {
		t.Fatalf("list signing: %v", err)
	}
	listedKEM, err := kemClient.List()
	if err != nil || len(listedKEM) != 1 || !bytes.Equal(listedKEM[0].Marshal(), hybrid.Marshal()) {
		t.Fatalf("list KEM: %v", err)
	}

	msg := []byte("agent signing challenge")
	sig, err := signClient.Sign(listedSign[0], msg)
	if err != nil || signing.Verify(msg, sig) != nil {
		t.Fatalf("hybrid signing: %v", err)
	}
	ss, ct := hybrid.pq.Encapsulate()
	peer, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	xss, err := peer.ECDH(card.x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	challenge := append(ct, peer.PublicKey().Bytes()...)
	reply, err := kemClient.SignWithFlags(listedKEM[0], challenge, SignatureFlagMLKEM768X25519)
	if err != nil {
		t.Fatal(err)
	}
	var secrets struct{ MLKEM, X25519 []byte }
	if err := ssh.Unmarshal(reply.Blob, &secrets); err != nil || reply.Format != KeyAlgoMLKEM768X25519 ||
		!bytes.Equal(secrets.MLKEM, ss) || !bytes.Equal(secrets.X25519, xss) {
		t.Fatalf("wrong decapsulation reply: %v", err)
	}

	other := *card
	other.serial++
	active = &other
	if err := signClient.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	if _, err := signClient.Sign(listedSign[0], msg); err == nil {
		t.Fatal("signed after token swap")
	}
	for id, data := range before {
		if !bytes.Equal(data, card.objects[id]) {
			t.Fatalf("runtime changed card object %x", id)
		}
	}
	if len(before) != len(card.objects) {
		t.Fatal("runtime created card objects")
	}
}

func TestOfflineStartAdoptsCardEnrollment(t *testing.T) {
	enrollmentTestEnv(t)
	x, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	card := &runtimeObjectTestToken{
		testPQToken: testPQToken{serial: 321, ed: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32)), x: x},
		objects:     make(map[uint32][]byte), verified: true,
	}
	dsaSeed, kemSeed := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 64)
	dsa, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), dsaSeed)
	if err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		t.Fatal(err)
	}
	signing, err := newCompositePublicKey(dsa.PublicKey(), card.ed.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := newKEMPublicKey(kem.EncapsulationKey(), card.x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	publishTestEnrollment(t, card, card.serial, defaultSplitSlots(), []pqInput{
		{Slot: 0x9a, Pub: signing.Marshal(), Seed: dsaSeed},
		{Slot: 0x9d, Pub: hybrid.Marshal(), Seed: kemSeed},
	})

	// Started without the card: only the default socket exists.
	base := filepath.Join(t.TempDir(), "agent")
	s := &ykSession{socketPath: base, offline: true, connect: func() (agentToken, error) { return card, nil }}
	s.slots, err = offlineRuntimeSlots(parsedConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.listen(s.slots[0]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, l := range s.listeners {
			l.Close()
		}
	})
	list := func(path string) []*agent.Key {
		t.Helper()
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		keys, err := agent.NewClient(c).List()
		if err != nil || len(keys) != 1 {
			t.Fatalf("list %s: %v", path, err)
		}
		return keys
	}
	if !bytes.Equal(list(base)[0].Marshal(), signing.Marshal()) {
		t.Fatal("default socket did not serve the saved signing identity")
	}
	if !bytes.Equal(list(base + "-kem")[0].Marshal(), hybrid.Marshal()) {
		t.Fatal("adopted layout did not open the saved KEM socket")
	}
}

func TestP256SplitAgent(t *testing.T) {
	testSplitCurveAgent(t, elliptic.P256(), ecdh.P256(), "mlkem768p256", KeyAlgoMLKEM768P256, SignatureFlagMLKEM768P256)
}

func TestP384SplitAgent(t *testing.T) {
	testSplitCurveAgent(t, elliptic.P384(), ecdh.P384(), "mlkem768p384", KeyAlgoMLKEM768P384, SignatureFlagMLKEM768P384)
}

func testSplitCurveAgent(t *testing.T, curve elliptic.Curve, ecdhCurve ecdh.Curve, algorithm, keyType string, flag agent.SignatureFlags) {
	t.Helper()
	cfg := loadPlacementConfig(t, "identities:\n  - name: kem\n    algorithm: "+algorithm+"\n    piv-slot: \"9d\"\n")
	slots := cfg.Slots
	private, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card := &runtimeObjectTestToken{testPQToken: testPQToken{serial: 322, ec: private}, objects: make(map[uint32][]byte), verified: true}
	seed := bytes.Repeat([]byte{0x65}, mlkem.SeedSize)
	pq, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := private.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := newKEMPublicKey(pq.EncapsulationKey(), classical)
	if err != nil {
		t.Fatal(err)
	}
	publishTestEnrollment(t, card, card.serial, slots, []pqInput{{Slot: byte(piv.SlotKeyManagement.Key), Pub: kem.Marshal(), Seed: seed}})
	resolved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || len(resolved) != 1 || resolved[0].KEMCurve != slots[0].KEMCurve {
		t.Fatalf("curve profile not recovered from card: %+v, %v", resolved, err)
	}
	peer, err := ecdhCurve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expectedClassical, err := peer.ECDH(kem.classical)
	if err != nil {
		t.Fatal(err)
	}
	expectedPQ, ciphertext := kem.pq.Encapsulate()
	challenge := append(bytes.Clone(ciphertext), peer.PublicKey().Bytes()...)
	session := &ykSession{cfg: cfg, slots: resolved, connect: func() (agentToken, error) { return card, nil }, notify: func() error { return nil }}
	client := testPQClient(t, session, resolved[0])
	listed, err := client.List()
	if err != nil || len(listed) != 1 || listed[0].Type() != keyType || !bytes.Equal(listed[0].Marshal(), kem.Marshal()) {
		t.Fatalf("agent identity: %v", err)
	}
	invalidPoint := append(bytes.Clone(ciphertext), make([]byte, len(peer.PublicKey().Bytes()))...)
	invalidPoint[len(ciphertext)] = 4
	for _, tc := range []struct {
		name  string
		data  []byte
		flags agent.SignatureFlags
	}{
		{"X25519 flag", challenge, SignatureFlagMLKEM768X25519},
		{"short peer", challenge[:len(challenge)-1], flag},
		{"off-curve point", invalidPoint, flag},
	} {
		if sig, err := client.SignWithFlags(listed[0], tc.data, tc.flags); err == nil || sig != nil {
			t.Errorf("accepted %s", tc.name)
		}
	}
	other, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card.ec = other
	if sig, err := client.SignWithFlags(listed[0], challenge, flag); err == nil || sig != nil {
		t.Fatal("accepted a different card public key")
	}
	card.ec = private
	if card.preparations != 0 || card.ops != 0 {
		t.Fatal("invalid requests reached private work")
	}
	objectID := cardPQDataBase | uint32(piv.SlotKeyManagement.Key)
	original := bytes.Clone(card.objects[objectID])
	card.objects[objectID][len(original)-1] ^= 1
	if sig, err := client.SignWithFlags(listed[0], challenge, flag); err == nil || sig != nil {
		t.Fatal("returned a secret with a corrupted card seed")
	}
	card.objects[objectID] = original
	sig, err := client.SignWithFlags(listed[0], challenge, flag)
	if err != nil {
		t.Fatal(err)
	}
	var secrets struct{ MLKEM, Classical []byte }
	if err := ssh.Unmarshal(sig.Blob, &secrets); err != nil || sig.Format != keyType ||
		!bytes.Equal(secrets.MLKEM, expectedPQ) || !bytes.Equal(secrets.Classical, expectedClassical) {
		t.Fatalf("incorrect hybrid reply: %v", err)
	}
}

func TestSplitP384SignatureAgent(t *testing.T) {
	enrollmentTestEnv(t)
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card := &runtimeObjectTestToken{testPQToken: testPQToken{serial: 405, version: piv.Version{Major: 5, Minor: 4}, signEC: private}, objects: make(map[uint32][]byte), verified: true}
	sc := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: KeyAlgoMLDSA87P384}
	inputs, err := makeSetupPQInputs([]slotConfig{sc}, map[piv.Slot]crypto.PublicKey{sc.Slot: &private.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	defer clearSetupPQInputs(inputs)
	f := publishTestEnrollment(t, card, card.serial, []slotConfig{sc}, inputs)
	pub, err := f.Keys[0].publicKey()
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil || len(resolved) != 1 || resolved[0] != sc {
		t.Fatalf("enrolled P-384 signing profile was not recovered: %+v, %v", resolved, err)
	}
	session := &ykSession{slots: resolved, connect: func() (agentToken, error) { return card, nil }, notify: func() error { return nil }}
	client := testPQClient(t, session, sc)
	listed, err := client.List()
	if err != nil || len(listed) != 1 || listed[0].Type() != KeyAlgoMLDSA87P384 || !bytes.Equal(listed[0].Marshal(), pub.Marshal()) {
		t.Fatalf("incorrect P-384 signing identity: %v", err)
	}
	msg := []byte("P-384 composite agent challenge")
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card.signEC = other
	if sig, err := client.Sign(listed[0], msg); err == nil || sig != nil {
		t.Fatal("signed with a different card key")
	}
	card.signEC = private
	sig, err := client.Sign(listed[0], msg)
	if err != nil || sig.Format != KeyAlgoMLDSA87P384 {
		t.Fatalf("composite signing failed: %v", err)
	}
	if err := pub.Verify(msg, sig); err != nil {
		t.Fatalf("agent signature failed verification: %v", err)
	}
	messageHash := sha512.Sum512(msg)
	representative := append([]byte("CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512\x00"), messageHash[:]...)
	digest := sha512.Sum384(representative)
	if card.signHash != crypto.SHA384 || !bytes.Equal(card.signDigest, digest[:]) {
		t.Fatal("card did not sign SHA-384 of the composite representative")
	}
}
