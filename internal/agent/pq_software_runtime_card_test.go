package agent

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"io"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
)

type runtimeObjectTestToken struct {
	testPQToken
	objects                map[uint32][]byte
	verified               bool
	irisReads, serialReads int
}

type testIrisLocked struct{}

func (testIrisLocked) Error() string  { return "PIN verification required" }
func (testIrisLocked) Status() uint16 { return 0x6982 }

func (c *runtimeObjectTestToken) Serial() (uint32, error) {
	c.serialReads++
	c.verified = false // Model the older applet selection behavior.
	return c.serial, nil
}

func (c *runtimeObjectTestToken) ReadObject(id uint32) ([]byte, error) {
	if id == 0x5fc121 {
		c.irisReads++
		if !c.verified {
			return nil, testIrisLocked{}
		}
	}
	if b, found := c.objects[id]; found {
		return bytes.Clone(b), nil
	}
	return nil, piv.ErrNotFound
}

func (c *runtimeObjectTestToken) WriteObject(_ []byte, id uint32, data []byte) error {
	c.objects[id] = bytes.Clone(data)
	return nil
}

func (c *runtimeObjectTestToken) PrivateKey(slot piv.Slot, pub crypto.PublicKey, auth piv.KeyAuth) (crypto.PrivateKey, error) {
	key, err := c.testPQToken.PrivateKey(slot, pub, auth)
	if err != nil {
		return nil, err
	}
	if signer, ok := key.(crypto.Signer); ok {
		return objectTestSigner{Signer: signer, card: c}, nil
	}
	if agreement, ok := key.(ecdhKeyAgreement); ok {
		return objectTestAgreement{ecdhKeyAgreement: agreement, card: c}, nil
	}
	return key, nil
}

type objectTestSigner struct {
	crypto.Signer
	card *runtimeObjectTestToken
}

func (s objectTestSigner) Sign(rand io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, err := s.Signer.Sign(rand, message, opts)
	if err == nil {
		s.card.verified = true
	}
	return sig, err
}

type objectTestAgreement struct {
	ecdhKeyAgreement
	card *runtimeObjectTestToken
}

func (a objectTestAgreement) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	secret, err := a.ecdhKeyAgreement.ECDH(peer)
	if err == nil {
		a.card.verified = true
	}
	return secret, err
}

func TestCardPQUsesSingleClassicalOperation(t *testing.T) {
	t.Run("pin-once", func(t *testing.T) { testCardPQPolicy(t, piv.PINPolicyOnce, piv.TouchPolicyAlways) })
	t.Run("pin-always", func(t *testing.T) { testCardPQPolicy(t, piv.PINPolicyAlways, piv.TouchPolicyCached) })
	t.Run("pin-never", func(t *testing.T) { testCardPQPolicy(t, piv.PINPolicyNever, piv.TouchPolicyNever) })
}

func testCardPQPolicy(t *testing.T, pin piv.PINPolicy, touch piv.TouchPolicy) {
	t.Helper()
	enrollmentTestEnv(t)
	card := &runtimeObjectTestToken{
		testPQToken: testPQToken{serial: 6050, signEd25519: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), pinPolicy: pin, touchPolicy: touch},
		objects:     map[uint32][]byte{}, verified: true,
	}
	slots := defaultSplitSigningSlots()
	inputs, err := makeSetupPQInputs(slots, map[piv.Slot]crypto.PublicKey{piv.SlotAuthentication: card.signEd25519.Public()})
	if err != nil {
		t.Fatal(err)
	}
	defer clearSetupPQInputs(inputs)
	sealed := pin != piv.PINPolicyNever
	var key []byte
	if sealed {
		key, err = ensureCardPQKey(card, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(key)
	}
	f := &pqIndex{Serial: card.serial}
	for _, in := range inputs {
		r := fixturePQRecord(t, in)
		if err := writeCardPQRecord(card, nil, key, &r, in.Seed, nil, sealed, false, nil); err != nil {
			t.Fatal(err)
		}
		if err := writeHybridCertificate(card, nil, &r, nil); err != nil {
			t.Fatal(err)
		}
		f.Keys = append(f.Keys, r)
	}
	tag := cardPQDataTag(f.Keys[0].Slot)
	original := card.objects[tag]
	stale := append(bytes.Clone(original), 0) // The stale entry is malformed after the binding.
	stale[len(cardPQDataMagic)]++
	card.objects[tag] = stale
	if found, err := hasUntrackedCardPQSeed(card); err != nil || found {
		t.Fatalf("stale malformed object affected runtime probing: %v", err)
	}
	card.objects[tag] = original

	pins, err := makeEnrollmentPins(card, card.serial, slots, f)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentPins(card, nil, pins, false); err != nil {
		t.Fatal(err)
	}
	saved, err := resolveRuntimeSlots(card, parsedConfig{})
	if err != nil {
		t.Fatal(err)
	}
	s := &ykSession{slots: saved, connect: func() (agentToken, error) { return card, nil },
		notify: func(slotConfig) error { return nil },
	}
	pinPrompts := 0
	s.pinPrompt = func(uint32, int) (string, error) { pinPrompts++; return "123456", nil }
	sshAgent := &Agent{session: s, slotConfig: slots[0]}
	pub, err := f.Keys[0].publicKey()
	if err != nil {
		t.Fatal(err)
	}
	irisBefore := card.irisReads
	if _, err := sshAgent.List(); err != nil {
		t.Fatal(err)
	}
	serialReads := card.serialReads
	card.deny = true
	if _, err := sshAgent.Sign(pub, []byte("challenge")); err == nil || card.irisReads != irisBefore {
		t.Fatal("failed classical operation reached Iris")
	}
	card.deny = false
	touchBefore := card.ops
	msg := []byte("valid challenge")
	sig, err := sshAgent.Sign(pub, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(msg, sig); err != nil {
		t.Fatal(err)
	}
	if card.ops != touchBefore+1 || pinPrompts != 0 || card.serialReads != serialReads ||
		(card.irisReads > irisBefore) != sealed {
		t.Fatal("hybrid signing used unexpected PIN, Iris, serial, or private-key calls")
	}
}
