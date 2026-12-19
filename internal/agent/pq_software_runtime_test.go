package agent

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
	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh/agent"
)

type testPQToken struct {
	serial       uint32
	signEd25519  ed25519.PrivateKey
	agreeX25519  *ecdh.PrivateKey
	signEC       *ecdsa.PrivateKey
	version      piv.Version
	pinPolicy    piv.PINPolicy
	touchPolicy  piv.TouchPolicy
	signDigest   []byte
	signHash     crypto.Hash
	agreeEC      *ecdsa.PrivateKey
	deny         bool
	ops          int
	preparations int
	infoReads    int
	certs        map[piv.Slot]*x509.Certificate
}

func (token *testPQToken) Serial() (uint32, error) { return token.serial, nil }
func (token *testPQToken) Version() piv.Version {
	if token.version != (piv.Version{}) {
		return token.version
	}
	return piv.Version{Major: 5, Minor: 7}
}
func (token *testPQToken) Certificate(slot piv.Slot) (*x509.Certificate, error) {
	if cert := token.certs[slot]; cert != nil {
		return cert, nil
	}
	return nil, piv.ErrNotFound
}
func (token *testPQToken) SetCertificate(_ []byte, slot piv.Slot, cert *x509.Certificate) error {
	if token.certs == nil {
		token.certs = make(map[piv.Slot]*x509.Certificate)
	}
	token.certs[slot] = cert
	return nil
}
func (token *testPQToken) AttestationCertificate() (*x509.Certificate, error) {
	return &x509.Certificate{}, nil
}
func (*testPQToken) Retries() (int, error) { return 3, nil }
func (*testPQToken) Close() error          { return nil }
func (token *testPQToken) KeyInfo(slot piv.Slot) (piv.KeyInfo, error) {
	token.infoReads++
	return token.slotInfo(slot)
}
func (token *testPQToken) slotInfo(slot piv.Slot) (piv.KeyInfo, error) {
	info := piv.KeyInfo{PINPolicy: piv.PINPolicyOnce, TouchPolicy: piv.TouchPolicyAlways}
	if token.pinPolicy != 0 {
		info.PINPolicy = token.pinPolicy
	}
	if token.touchPolicy != 0 {
		info.TouchPolicy = token.touchPolicy
	}
	switch slot {
	case piv.SlotAuthentication:
		if token.signEC != nil {
			info.Algorithm, info.PublicKey = piv.AlgorithmEC384, &token.signEC.PublicKey
		} else if token.signEd25519 != nil {
			info.Algorithm, info.PublicKey = piv.AlgorithmEd25519, token.signEd25519.Public()
		} else {
			return piv.KeyInfo{}, piv.ErrNotFound
		}
	case piv.SlotKeyManagement:
		if token.agreeEC != nil {
			info.PublicKey = &token.agreeEC.PublicKey
			switch token.agreeEC.Curve {
			case elliptic.P256():
				info.Algorithm = piv.AlgorithmEC256
			case elliptic.P384():
				info.Algorithm = piv.AlgorithmEC384
			}
		} else if token.agreeX25519 != nil {
			info.Algorithm, info.PublicKey = piv.AlgorithmX25519, token.agreeX25519.PublicKey()
		} else {
			return piv.KeyInfo{}, piv.ErrNotFound
		}
	default:
		return piv.KeyInfo{}, piv.ErrNotFound
	}
	return info, nil
}

type testTokenSigner struct{ token *testPQToken }

func (s testTokenSigner) Public() crypto.PublicKey {
	if s.token.signEC != nil {
		return &s.token.signEC.PublicKey
	}
	return s.token.signEd25519.Public()
}
func (s testTokenSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.token.ops++
	if s.token.deny {
		return nil, errors.New("PIV operation denied")
	}
	if s.token.signEC != nil {
		if opts == nil {
			return nil, errors.New("P-384 signing requires hash options")
		}
		s.token.signHash, s.token.signDigest = opts.HashFunc(), bytes.Clone(msg)
		return s.token.signEC.Sign(r, msg, opts)
	}
	return s.token.signEd25519.Sign(r, msg, opts)
}

type testTokenAgreement struct{ token *testPQToken }

func (s testTokenAgreement) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	s.token.ops++
	if s.token.deny {
		return nil, errors.New("PIV operation denied")
	}
	if s.token.agreeEC != nil {
		key, err := s.token.agreeEC.ECDH()
		if err != nil {
			return nil, err
		}
		return key.ECDH(peer)
	}
	return s.token.agreeX25519.ECDH(peer)
}
func (token *testPQToken) PrivateKey(slot piv.Slot, public crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	token.preparations++
	info, err := token.slotInfo(slot)
	if err != nil {
		return nil, err
	}
	if auth.PINPolicy != info.PINPolicy || (auth.PINPrompt == nil) != (info.PINPolicy == piv.PINPolicyNever) {
		return nil, errors.New("split PIV authorization required")
	}
	switch slot {
	case piv.SlotAuthentication:
		if token.signEC != nil {
			if _, ok := public.(*ecdsa.PublicKey); !ok || !token.signEC.PublicKey.Equal(public) {
				return nil, errors.New("P-384 private key lookup requires its ECDSA public key")
			}
		}
		return testTokenSigner{token}, nil
	case piv.SlotKeyManagement:
		if token.agreeEC != nil {
			if _, ok := public.(*ecdsa.PublicKey); !ok || !token.agreeEC.PublicKey.Equal(public) {
				return nil, errors.New("EC private key lookup requires its ECDSA public key")
			}
		} else if p, ok := public.(*ecdh.PublicKey); !ok || !token.agreeX25519.PublicKey().Equal(p) {
			return nil, errors.New("X25519 private key lookup requires its ECDH public key")
		}
		return testTokenAgreement{token}, nil
	default:
		return nil, piv.ErrNotFound
	}
}

func testPQClient(t *testing.T, session *ykSession, slot slotConfig) agent.ExtendedAgent {
	t.Helper()
	s, c := net.Pipe()
	a := &Agent{session: session, slotConfig: slot}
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
		testPQToken: testPQToken{serial: 321, signEd25519: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32)), agreeX25519: x},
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
	signing, err := pqwire.NewCompositePublicKey(dsa.PublicKey(), card.signEd25519.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), card.agreeX25519.PublicKey())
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
	s := &ykSession{slots: resolved, connect: func() (agentToken, error) { return active, nil }, notify: func(slotConfig) error { return nil }}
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
	beforeInfo := card.infoReads
	sig, err := signClient.Sign(listedSign[0], msg)
	if err != nil || signing.Verify(msg, sig) != nil {
		t.Fatalf("hybrid signing: %v", err)
	}
	if reads := card.infoReads - beforeInfo; reads != 2 {
		t.Fatalf("signing read metadata %d times; want once per enrolled record", reads)
	}
	ss, ct := hybrid.PQ().Encapsulate()
	peer, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	xss, err := peer.ECDH(card.agreeX25519.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	challenge := append(ct, peer.PublicKey().Bytes()...)
	beforeInfo = card.infoReads
	reply, err := kemClient.SignWithFlags(listedKEM[0], challenge, pqwire.SignatureFlagMLKEM768X25519)
	if err != nil {
		t.Fatal(err)
	}
	if reads := card.infoReads - beforeInfo; reads != 2 {
		t.Fatalf("decapsulation read metadata %d times; want once per enrolled record", reads)
	}
	wantSecret := hybrid.CombineSecrets(ss, xss, peer.PublicKey())
	if reply.Format != pqwire.KeyAlgoMLKEM768X25519 || !bytes.Equal(reply.Blob, wantSecret) {
		t.Fatalf("wrong decapsulation reply: %v", reply)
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
	if s.serial != card.serial || s.token != nil {
		t.Fatal("failed reconnect published the replacement token or serial")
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
		testPQToken: testPQToken{serial: 321, signEd25519: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32)), agreeX25519: x},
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
	signing, err := pqwire.NewCompositePublicKey(dsa.PublicKey(), card.signEd25519.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := pqwire.NewKEMPublicKey(kem.EncapsulationKey(), card.agreeX25519.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	publishTestEnrollment(t, card, card.serial, defaultSplitSlots(), []pqInput{
		{Slot: 0x9a, Pub: signing.Marshal(), Seed: dsaSeed},
		{Slot: 0x9d, Pub: hybrid.Marshal(), Seed: kemSeed},
	})

	// Started without the card: only the default socket exists.
	base := filepath.Join(shortSocketDir(t), "agent")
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
	testSplitCurveAgent(t, elliptic.P256(), ecdh.P256(), "mlkem768p256", pqwire.KeyAlgoMLKEM768P256, pqwire.SignatureFlagMLKEM768P256)
}

func TestP384SplitAgent(t *testing.T) {
	testSplitCurveAgent(t, elliptic.P384(), ecdh.P384(), "mlkem768p384", pqwire.KeyAlgoMLKEM768P384, pqwire.SignatureFlagMLKEM768P384)
}

func testSplitCurveAgent(t *testing.T, curve elliptic.Curve, ecdhCurve ecdh.Curve, algorithm, keyType string, flag agent.SignatureFlags) {
	t.Helper()
	cfg := loadPlacementConfig(t, "identities:\n  - name: kem\n    algorithm: "+algorithm+"\n    piv-slot: \"9d\"\n")
	slots := cfg.Slots
	private, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card := &runtimeObjectTestToken{testPQToken: testPQToken{serial: 322, agreeEC: private}, objects: make(map[uint32][]byte), verified: true}
	seed := bytes.Repeat([]byte{0x65}, mlkem.SeedSize)
	pq, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := private.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := pqwire.NewKEMPublicKey(pq.EncapsulationKey(), classical)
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
	expectedClassical, err := peer.ECDH(kem.Classical())
	if err != nil {
		t.Fatal(err)
	}
	expectedPQ, ciphertext := kem.PQ().Encapsulate()
	challenge := append(bytes.Clone(ciphertext), peer.PublicKey().Bytes()...)
	session := &ykSession{cfg: cfg, slots: resolved, connect: func() (agentToken, error) { return card, nil }, notify: func(slotConfig) error { return nil }}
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
		{"X25519 flag", challenge, pqwire.SignatureFlagMLKEM768X25519},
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
	card.agreeEC = other
	if sig, err := client.SignWithFlags(listed[0], challenge, flag); err == nil || sig != nil {
		t.Fatal("accepted a different card public key")
	}
	card.agreeEC = private
	if card.preparations != 0 || card.ops != 0 {
		t.Fatal("invalid requests reached private work")
	}
	objectID := cardPQDataTag(byte(piv.SlotKeyManagement.Key))
	original := bytes.Clone(card.objects[objectID])
	card.objects[objectID][len(original)-1]++
	if sig, err := client.SignWithFlags(listed[0], challenge, flag); err == nil || sig != nil {
		t.Fatal("returned a secret with a corrupted card seed")
	}
	card.objects[objectID] = original
	sig, err := client.SignWithFlags(listed[0], challenge, flag)
	if err != nil {
		t.Fatal(err)
	}
	wantSecret := kem.CombineSecrets(expectedPQ, expectedClassical, peer.PublicKey())
	if sig.Format != keyType || !bytes.Equal(sig.Blob, wantSecret) {
		t.Fatalf("incorrect hybrid reply: %v", sig)
	}
}

func TestSplitP384SignatureAgent(t *testing.T) {
	enrollmentTestEnv(t)
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	card := &runtimeObjectTestToken{testPQToken: testPQToken{serial: 405, version: piv.Version{Major: 5, Minor: 4}, signEC: private}, objects: make(map[uint32][]byte), verified: true}
	sc := slotConfig{Slot: piv.SlotAuthentication, Purpose: PurposeSignature, Provider: "split", SignatureAlgorithm: pqwire.KeyAlgoMLDSA87P384}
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
	session := &ykSession{slots: resolved, connect: func() (agentToken, error) { return card, nil }, notify: func(slotConfig) error { return nil }}
	client := testPQClient(t, session, sc)
	listed, err := client.List()
	if err != nil || len(listed) != 1 || listed[0].Type() != pqwire.KeyAlgoMLDSA87P384 || !bytes.Equal(listed[0].Marshal(), pub.Marshal()) {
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
	if err != nil || sig.Format != pqwire.KeyAlgoMLDSA87P384 {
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
