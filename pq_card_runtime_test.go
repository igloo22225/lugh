package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"io"
	"testing"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

type runtimeObjectTestToken struct {
	testPQToken
	objects                               map[uint32][]byte
	verified                              bool
	irisReads, verifications, serialReads int
}

type testIrisLocked struct{}

func (testIrisLocked) Error() string  { return "PIN verification required" }
func (testIrisLocked) Status() uint16 { return 0x6982 }

func (c *runtimeObjectTestToken) Serial() (uint32, error) {
	c.serialReads++
	c.verified = false // Model the older applet selection behavior.
	return c.serial, nil
}

func (c *runtimeObjectTestToken) VerifyPIN(string) error {
	c.verifications++
	c.verified = true
	return nil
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

func TestCardPQUsesSingleClassicalOperationAndPINOnlyForPureKEM(t *testing.T) {
	enrollmentTestEnv(t)
	card := &runtimeObjectTestToken{
		testPQToken: testPQToken{serial: 6050, ed: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))},
		objects:     map[uint32][]byte{}, verified: true,
	}
	slots := append(defaultSplitSigningSlots(), slotConfig{Name: "pure", Purpose: PurposeEncryption, Provider: "split", PostQuantum: PostQuantumPQ})
	inputs, err := makeSetupPQInputs(slots, map[piv.Slot]crypto.PublicKey{piv.SlotAuthentication: card.ed.Public()})
	if err != nil {
		t.Fatal(err)
	}
	defer clearSetupPQInputs(inputs)
	key, err := ensureCardPQKey(card, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	f := &pqIndex{Serial: card.serial}
	for _, in := range inputs {
		r := fixturePQRecord(t, in)
		if err := writeCardPQRecord(card, nil, key, card.serial, &r, in.Seed, nil); err != nil {
			t.Fatal(err)
		}
		if r.Certificate {
			if err := writeHybridCertificate(card, nil, &r, nil); err != nil {
				t.Fatal(err)
			}
		}
		f.Keys = append(f.Keys, r)
	}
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
		notify: func() error { return nil },
	}
	pinPrompts := 0
	s.pinPrompt = func(uint32, int) (string, error) { pinPrompts++; return "123456", nil }
	sshAgent := &Agent{yks: s, slotConfig: slots[0]}
	pureAgent := &Agent{yks: s, slotConfig: slots[1]}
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
	if card.ops != touchBefore+1 || pinPrompts != 0 || card.serialReads != serialReads {
		t.Fatal("hybrid signing made an extra PIN, serial, or private-key call")
	}
	card.verified = false
	pure, err := f.Keys[1].publicKey()
	if err != nil {
		t.Fatal(err)
	}
	shared, ciphertext := pure.(*kemPublicKey).pq.Encapsulate()
	defer clear(shared)
	touchBefore = card.ops
	for range 2 {
		reply, err := pureAgent.SignWithFlags(pure, ciphertext, SignatureFlagMLKEM768)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct{ Shared []byte }
		if err := ssh.Unmarshal(reply.Blob, &decoded); err != nil || !bytes.Equal(shared, decoded.Shared) {
			t.Fatal("standalone decapsulation returned the wrong shared secret")
		}
		clear(decoded.Shared)
	}
	if pinPrompts != 1 || card.verifications != 1 || card.ops != touchBefore || card.serialReads != serialReads {
		t.Fatal("standalone decapsulation did not use one session PIN and zero classical operations")
	}
}
