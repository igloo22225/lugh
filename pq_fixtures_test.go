package main

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// All of these seeds, including the native age identity, are public test data.
// Deterministic ML-DSA is used only for a stable vector, not by the agent.
type fixtureDeterministicSigner struct{ *mldsa.PrivateKey }

func (s fixtureDeterministicSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.SignDeterministic(msg, opts)
}

// pqH1Fixture decodes the wire and age sections of testdata/pq-h1/vectors.json.
type pqH1Fixture struct {
	Seeds   pqH1Seeds   `json:"seeds"`
	Signing pqH1Signing `json:"signing"`
	Hybrid  pqH1KEM     `json:"hybrid_kem"`
	Pure    pqH1KEM     `json:"pure_kem"`
	Age     pqH1Age     `json:"age"`
}

type pqH1Seeds struct {
	MLDSA44  []byte `json:"mldsa44"`
	Ed25519  []byte `json:"ed25519"`
	MLKEM768 []byte `json:"mlkem768_d_z"`
	X25519   []byte `json:"x25519"`
}

type pqH1Signing struct {
	Type       string `json:"type"`
	PublicBlob []byte `json:"public_blob"`
	Message    []byte `json:"message"`
	Flags      uint32 `json:"flags"`
	Signature  []byte `json:"signature_blob"`
	Request    []byte `json:"agent_request"`
	Reply      []byte `json:"agent_reply"`
}

type pqH1KEM struct {
	Type        string `json:"type"`
	PublicBlob  []byte `json:"public_blob"`
	Flags       uint32 `json:"flags"`
	Ciphertext  []byte `json:"ciphertext"`
	XWingSecret []byte `json:"xwing_secret,omitempty"`
	Request     []byte `json:"agent_request"`
	Reply       []byte `json:"agent_reply"`
}

type pqH1Age struct {
	Recipient string `json:"recipient"`
	Identity  string `json:"test_identity"`
	FileKey   []byte `json:"file_key"`
	Argument  string `json:"argument"`
	Body      []byte `json:"body"`
}

func fixtureString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func fixturePacket(payload []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...)
}

func fixtureRequest(blob, data []byte, flags uint32) []byte {
	p := []byte{13} // SSH2_AGENTC_SIGN_REQUEST
	p = append(p, fixtureString(blob)...)
	p = append(p, fixtureString(data)...)
	p = binary.BigEndian.AppendUint32(p, flags)
	return fixturePacket(p)
}

func fixtureReply(typ string, blob []byte) []byte {
	inner := append(fixtureString([]byte(typ)), fixtureString(blob)...)
	return fixturePacket(append([]byte{14}, fixtureString(inner)...)) // SSH2_AGENT_SIGN_RESPONSE
}

// Exercise the actual SSH agent client against the frozen framed exchange.
func fixtureAgentExchange(t *testing.T, key ssh.PublicKey, data []byte, flags uint32, request, reply []byte, format string, blob []byte) {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	_ = server.SetDeadline(time.Now().Add(10 * time.Second))
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		got := make([]byte, len(request))
		if _, err := io.ReadFull(server, got); err != nil {
			done <- err
			return
		}
		if !bytes.Equal(got, request) {
			done <- fmt.Errorf("agent request differs from published packet")
			return
		}
		_, err := server.Write(reply)
		done <- err
	}()
	sig, err := agent.NewClient(client).SignWithFlags(key, data, agent.SignatureFlags(flags))
	if exchangeErr := <-done; exchangeErr != nil {
		t.Fatal(exchangeErr)
	}
	if err != nil || sig.Format != format || !bytes.Equal(sig.Blob, blob) || len(sig.Rest) != 0 {
		t.Fatalf("agent reply differs from published packet: %v", err)
	}
}

// RFC 9180 base-mode key schedule for an already-combined X-Wing secret, as
// used by age's mlkem768x25519 stanza.
func fixtureAgeBody(t *testing.T, sharedSecret, fileKey []byte) []byte {
	t.Helper()
	suite := []byte{'H', 'P', 'K', 'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03}
	extract := func(salt []byte, label string, input []byte) []byte {
		ikm := append(append(append([]byte("HPKE-v1"), suite...), label...), input...)
		prk, err := hkdf.Extract(sha256.New, ikm, salt)
		if err != nil {
			t.Fatal(err)
		}
		return prk
	}
	expand := func(prk []byte, label string, context []byte, size int) []byte {
		info := binary.BigEndian.AppendUint16(nil, uint16(size))
		info = append(info, "HPKE-v1"...)
		info = append(info, suite...)
		info = append(info, label...)
		info = append(info, context...)
		out, err := hkdf.Expand(sha256.New, prk, string(info), size)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	ctx := append([]byte{0}, extract(nil, "psk_id_hash", nil)...)
	ctx = append(ctx, extract(nil, "info_hash", []byte("age-encryption.org/mlkem768x25519"))...)
	secret := extract(sharedSecret, "secret", nil)
	key := expand(secret, "key", ctx, chacha20poly1305.KeySize)
	nonce := expand(secret, "base_nonce", ctx, chacha20poly1305.NonceSize)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead.Seal(nil, nonce, fileKey, nil)
}

// testdata/pq-h1/vectors.json freezes full agent request/reply packets for
// signing and both KEMs, plus derived login and age vectors. Byte strings are
// padded standard Base64. Every key and secret in it is public synthetic test
// data; never use them for real.
func loadPQH1Fixture(t *testing.T) pqH1Fixture {
	t.Helper()
	vector, err := os.ReadFile("testdata/pq-h1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f pqH1Fixture
	if err := json.Unmarshal(vector, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPQH1Fixtures(t *testing.T) {
	f := loadPQH1Fixture(t)
	mldsaKey, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), f.Seeds.MLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	ed := ed25519.NewKeyFromSeed(f.Seeds.Ed25519)
	signPub, err := newCompositePublicKey(mldsaKey.PublicKey(), ed.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signPub.Marshal(), f.Signing.PublicBlob) || !bytes.Equal(fixtureRequest(f.Signing.PublicBlob, f.Signing.Message, f.Signing.Flags), f.Signing.Request) || !bytes.Equal(fixtureReply(f.Signing.Type, f.Signing.Signature), f.Signing.Reply) {
		t.Fatal("signing wire vector mismatch")
	}
	if err := signPub.Verify(f.Signing.Message, &ssh.Signature{Format: f.Signing.Type, Blob: f.Signing.Signature}); err != nil {
		t.Fatal(err)
	}
	fixtureAgentExchange(t, signPub, f.Signing.Message, f.Signing.Flags, f.Signing.Request, f.Signing.Reply, f.Signing.Type, f.Signing.Signature)

	kemKey, err := mlkem.NewDecapsulationKey768(f.Seeds.MLKEM768)
	if err != nil {
		t.Fatal(err)
	}
	x, err := ecdh.X25519().NewPrivateKey(f.Seeds.X25519)
	if err != nil {
		t.Fatal(err)
	}
	var hybridSecrets struct{ MLKEM, X25519 []byte }
	for _, tc := range []struct {
		v      pqH1KEM
		hybrid bool
	}{{f.Hybrid, true}, {f.Pure, false}} {
		var classical *ecdh.PublicKey
		var agreement ecdhKeyAgreement
		if tc.hybrid {
			classical, agreement = x.PublicKey(), x
		}
		pub, err := newKEMPublicKey(kemKey.EncapsulationKey(), classical)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pub.Marshal(), tc.v.PublicBlob) || !bytes.Equal(fixtureRequest(tc.v.PublicBlob, tc.v.Ciphertext, tc.v.Flags), tc.v.Request) {
			t.Fatalf("%s public key or request mismatch", tc.v.Type)
		}
		req, err := parseKEMRequest(pub, tc.v.Ciphertext, agent.SignatureFlags(tc.v.Flags))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := decapsulateKEM(pub, kemKey, agreement, req)
		if err != nil || !bytes.Equal(fixtureReply(sig.Format, sig.Blob), tc.v.Reply) {
			t.Fatalf("%s reply mismatch: %v", tc.v.Type, err)
		}
		fixtureAgentExchange(t, pub, tc.v.Ciphertext, tc.v.Flags, tc.v.Request, tc.v.Reply, tc.v.Type, sig.Blob)
		if tc.hybrid {
			if err := ssh.Unmarshal(sig.Blob, &hybridSecrets); err != nil {
				t.Fatal(err)
			}
		}
	}

	// An age plugin combines the hybrid reply into X-Wing; the native age
	// identity for the same seed must accept the resulting stanza.
	peer := f.Hybrid.Ciphertext[mlkem.CiphertextSize768:]
	xwingInput := append(bytes.Clone(hybridSecrets.MLKEM), hybridSecrets.X25519...)
	xwingInput = append(xwingInput, peer...)
	xwingInput = append(xwingInput, x.PublicKey().Bytes()...)
	xwingInput = append(xwingInput, 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c)
	xwing := sha3.Sum256(xwingInput)
	if !bytes.Equal(xwing[:], f.Hybrid.XWingSecret) || !bytes.Equal(fixtureAgeBody(t, xwing[:], f.Age.FileKey), f.Age.Body) {
		t.Fatal("agent reply does not combine into the frozen X-Wing secret and age body")
	}
	recipient, err := plugin.EncodeHybridRecipient(kemKey.EncapsulationKey(), x.PublicKey())
	if err != nil || recipient != f.Age.Recipient {
		t.Fatalf("agent KEM key is not the frozen age recipient: %v", err)
	}
	identity, err := age.ParseHybridIdentity(f.Age.Identity)
	if err != nil || identity.Recipient().String() != f.Age.Recipient {
		t.Fatalf("native age identity and public recipient mismatch: %v", err)
	}
	if f.Age.Argument != base64.RawStdEncoding.EncodeToString(f.Hybrid.Ciphertext) {
		t.Fatal("age stanza argument is not the agent ciphertext")
	}
	fileKey, err := identity.Unwrap([]*age.Stanza{{Type: "mlkem768x25519", Args: []string{f.Age.Argument}, Body: f.Age.Body}})
	if err != nil || !bytes.Equal(fileKey, f.Age.FileKey) {
		t.Fatalf("native age stanza unwrap failed: %v", err)
	}
}
