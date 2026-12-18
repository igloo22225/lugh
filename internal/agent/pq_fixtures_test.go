package agent

import (
	"bytes"
	"crypto"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/igloo22225/lugh/internal/pqwire"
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

// RFC 9180 base-mode key schedule for an already-combined agent secret,
// using age's HKDF-SHA256 and ChaCha20-Poly1305 suite.
func fixtureAgeAEAD(t *testing.T, sharedSecret []byte, kemID uint16, info string) (cipher.AEAD, []byte) {
	t.Helper()
	suite := []byte{'H', 'P', 'K', 'E', byte(kemID >> 8), byte(kemID), 0x00, 0x01, 0x00, 0x03}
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
	ctx = append(ctx, extract(nil, "info_hash", []byte(info))...)
	secret := extract(sharedSecret, "secret", nil)
	key := expand(secret, "key", ctx, chacha20poly1305.KeySize)
	nonce := expand(secret, "base_nonce", ctx, chacha20poly1305.NonceSize)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	return aead, nonce
}

// testdata/pq-h1/vectors.json freezes full agent request/reply packets for
// signing and hybrid KEM, plus derived login and age vectors. Byte strings are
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
	signPub, err := pqwire.NewCompositePublicKey(mldsaKey.PublicKey(), ed.Public().(ed25519.PublicKey))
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
	pub, err := pqwire.NewKEMPublicKey(kemKey.EncapsulationKey(), x.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	v := f.Hybrid
	if !bytes.Equal(pub.Marshal(), v.PublicBlob) || !bytes.Equal(fixtureRequest(v.PublicBlob, v.Ciphertext, v.Flags), v.Request) {
		t.Fatalf("%s public key or request mismatch", v.Type)
	}
	req, err := pqwire.ParseKEMRequest(pub, v.Ciphertext, agent.SignatureFlags(v.Flags))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pqwire.DecapsulateKEM(pub, kemKey, x, req)
	if err != nil || !bytes.Equal(fixtureReply(sig.Format, sig.Blob), v.Reply) {
		t.Fatalf("%s reply mismatch: %v", v.Type, err)
	}
	fixtureAgentExchange(t, pub, v.Ciphertext, v.Flags, v.Request, v.Reply, v.Type, sig.Blob)
	// The agent reply is the combined X-Wing secret; feed it straight into
	// age's HPKE schedule and confirm the native age identity unwraps it.
	aead, nonce := fixtureAgeAEAD(t, sig.Blob, 0x647a, "age-encryption.org/mlkem768x25519")
	if !bytes.Equal(sig.Blob, f.Hybrid.XWingSecret) || !bytes.Equal(aead.Seal(nil, nonce, f.Age.FileKey, nil), f.Age.Body) {
		t.Fatal("agent reply does not match the frozen X-Wing secret and age body")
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

func TestMLKEM768P256AgeTagInterop(t *testing.T) {
	// Frozen mlkem768p256tag stanza from filippo.io/age/tag.NewHybridRecipient(...).WrapWithLabels.
	pqSeed := bytes.Repeat([]byte{0x42}, mlkem.SeedSize)
	p256Scalar := bytes.Repeat([]byte{0x51}, 32)
	fileKey := []byte("age-tag-file-key")
	const encB64 = "XkPg/1KAdXOs4kAyAhO3kE6WNfYUAkMGe+9V3b0A2O/yrOgfL51QsrWjc/XW9+xhacJdzB0wqOGzwCIG16bLS6gBqFDRVV8IjM6LPyIWdC/UA0j5ByXctLv2vqbytAiinvU2j2zG4X9dW3xrrY0JmV1gMUjHIkSerZisgPqxd3fwr28fgGlbe+RNsX22GB9e+Q+khXwzAaWF3C2TzFiDa2sOl4NrGsx355hQ9Dh9LgC4S/K/kXw0mnCeN51uJJQP6arJkEK+jqCd3vN4Zs8horguT/KRX1arM3YNizSnuOBFXEoDT0Dd5DfuHPuyKfBQIsVGzTU8Y73OPxFYP2ElcysEA018op5QhH9lEHGT95CUiJBJE3d6AltsFEP3ZMIsoeP9VvtLDWI23T649YNTCrGwEK60ZgT0fU1hVJYFTEhAKMNaFwlnkuEckptJ6RweRzh/0ndxV+ph3rn5aLNqEx4igFbQb3SMMWfilwBWJBrpZWx92fNCUxpsfT0ZRjj1AQSDbyoO2cvvXaZtlKKFgFNWVhGSvYPu8MsEOt6KyZOv313bMeJZ8hpDEzwYXP3lNFNtuM9RSQQN9ApS/m7OaqihzyLY7Sdw4IVolXWiw3ZUFKABrJLb9HT0XSEfqwIOpXmQuFmPRtys8SiCKURGnL4su1JD17dKJbpcoDHRME1Vlgc/2y6Ldex71idsnfzB28Ovp7ppPCd0/m0RJlyatOKN1JiJbYvIDEPMOzTagCL8NONoVLlrEGJSJxNI55FyvNM/5N40tZUbg8yPAxjlFfz51G3WfN2uiEDdnM+OEwB4wcAwi+Z+Cg18clBELyZ6EOfWykAzBaXhjf+bpkxqzsWv9Jxe5DKn+HDNWZubPco7o/DeJt/nTHuZqnv3dc0UXcSS5UP0jYIqlquXBBN8hgpvj0poVxNfzapUfHSatXZU2Nxu2ogBrc8mSLcPH19Hpjld39Rpzbar630/HAy9khDnG4QZwjNK2aUwuOCOE0Gr61TgSYZbuZ8++vaA4LrsUEjjq1FVQCKIFXt9YngZao5enVaW8Vpf1YDrLSSyt6kFpNEogXMIDg4XW/9ZIZIba1/eAWAgkgsXPnKLBgr+quPkeF2WqMzffWT9WbjpDRsWo0MK6lLu2/oDrVav6kBJTR7RE4VhJOfhGefNwCYrkCIU7tfUegEnHnKqCxJz0jovJPOzk4p2WRi+78AyigtHD9nximMVMi0KF1tasPlg3pXqq5J3MLT7Q6tbMP4o2cvYegMHJ3gTHA05L25ztkqRroLDD5ImL16bC70VO7dsEQTCtU7KPuCV9jBqBhkOHB2wwfmDWPLLQNemYvOyRRDJEKAAj+VQGMQYeXJ1rNTW6ukWLnWEroq2dGy42wVRIxCAtlNIXNHTKEvKT5kwxWlFzjWGdrGqwfeb9KYdOS9yjCMAr6pxJz7vWH6RMkF9me4E6rv1J61LUavYPINyU/ykPzME+3zgZKP0tUymwZuzhV98n0xMlKwal3RqEg/TXVlWfsp8Mjbx5VIGjlvX3D5TtQ"
	const bodyHex = "6f1306d00fc9bdc95d86176e113d8d40ec1a56131e88678402a9048fa517c0ce"

	pq, err := mlkem.NewDecapsulationKey768(pqSeed)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := ecdh.P256().NewPrivateKey(p256Scalar)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pqwire.NewKEMPublicKey(pq.EncapsulationKey(), classical.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	enc, err := base64.RawStdEncoding.DecodeString(encB64)
	if err != nil {
		t.Fatal(err)
	}
	body, err := hex.DecodeString(bodyHex)
	if err != nil {
		t.Fatal(err)
	}
	req, err := pqwire.ParseKEMRequest(pub, enc, pqwire.SignatureFlagMLKEM768P256)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pqwire.DecapsulateKEM(pub, pq, classical, req)
	if err != nil {
		t.Fatal(err)
	}
	aead, nonce := fixtureAgeAEAD(t, sig.Blob, 0x0050, "age-encryption.org/mlkem768p256tag")
	opened, err := aead.Open(nil, nonce, body, nil)
	if err != nil || !bytes.Equal(opened, fileKey) {
		t.Fatalf("agent secret failed to unwrap age stanza: %v", err)
	}
}

// draft-ietf-lamps-pq-composite-kem-24, Appendix G: id-MLKEM768-ECDH-P384-SHA3-256.
// The fixture splits dk into its ML-KEM seed and P-384 scalar; ciphertext and secret are c and k.
func TestLAMPSP384Decapsulation(t *testing.T) {
	data, err := os.ReadFile("testdata/lamps-mlkem768-p384.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ MLKEMSeed, P384Scalar, Ciphertext, Secret []byte }
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	pq, err := mlkem.NewDecapsulationKey768(v.MLKEMSeed)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := ecdh.P384().NewPrivateKey(v.P384Scalar)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pqwire.NewKEMPublicKey(pq.EncapsulationKey(), classical.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	req, err := pqwire.ParseKEMRequest(pub, v.Ciphertext, pqwire.SignatureFlagMLKEM768P384)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pqwire.DecapsulateKEM(pub, pq, classical, req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig.Blob, v.Secret) {
		t.Fatalf("P-384 decapsulation: got %x, want %x", sig.Blob, v.Secret)
	}
}
