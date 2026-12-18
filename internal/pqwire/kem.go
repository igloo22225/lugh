package pqwire

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha3"
	"crypto/subtle"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	// SignatureFlagMLKEM768X25519 requests paired ML-KEM-768 and X25519 decapsulation.
	SignatureFlagMLKEM768X25519 agent.SignatureFlags = 0x20000000
	// SignatureFlagMLKEM768P384 requests paired ML-KEM-768 and P-384 decapsulation.
	SignatureFlagMLKEM768P384 agent.SignatureFlags = 0x10000000
	// SignatureFlagMLKEM768P256 requests paired ML-KEM-768 and P-256 decapsulation.
	SignatureFlagMLKEM768P256 agent.SignatureFlags = 0x08000000
)

const (
	KeyAlgoMLKEM768X25519 = "mlkem768x25519"
	KeyAlgoMLKEM768P256   = "mlkem768p256"
	KeyAlgoMLKEM768P384   = "mlkem768p384"
	x25519Size            = 32
	p256PublicKeySize     = 65
	p256SharedSecretSize  = 32
	p384PublicKeySize     = 97
	p384SharedSecretSize  = 48
)

// KEMPublicKey is a private agent identity for encryption, not SSH signing.
type KEMPublicKey struct {
	pq        *mlkem.EncapsulationKey768
	classical *ecdh.PublicKey
}

// NewKEMPublicKey binds a validated ML-KEM key to its classical peer.
func NewKEMPublicKey(pq *mlkem.EncapsulationKey768, classical *ecdh.PublicKey) (*KEMPublicKey, error) {
	if pq == nil || *pq == (mlkem.EncapsulationKey768{}) {
		return nil, errors.New("missing ML-KEM-768 public key")
	}
	if classical == nil {
		return nil, errors.New("missing hybrid KEM classical public key")
	}
	switch classical.Curve() {
	case ecdh.X25519():
		var zero [x25519Size]byte
		if subtle.ConstantTimeCompare(classical.Bytes(), zero[:]) == 1 {
			return nil, errors.New("invalid all-zero X25519 public key")
		}
	case ecdh.P256(), ecdh.P384():
	default:
		return nil, errors.New("hybrid KEM requires an X25519, P-256, or P-384 public key")
	}
	return &KEMPublicKey{pq: pq, classical: classical}, nil
}

func (k *KEMPublicKey) Type() string {
	switch k.classical.Curve() {
	case ecdh.P256():
		return KeyAlgoMLKEM768P256
	case ecdh.P384():
		return KeyAlgoMLKEM768P384
	default:
		return KeyAlgoMLKEM768X25519
	}
}

func (k *KEMPublicKey) Marshal() []byte {
	return marshalPQPublicKey(k.Type(), k.pq.Bytes(), k.classical.Bytes())
}

func (k *KEMPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	return errors.New("KEM keys do not support signature verification")
}

func (k *KEMPublicKey) PQ() *mlkem.EncapsulationKey768 { return k.pq }

func (k *KEMPublicKey) Classical() *ecdh.PublicKey { return k.classical }

// CombineSecrets binds the ML-KEM and ECDH shared secrets to the sender's
// ephemeral public key and the recipient's classical public key. MLKEM768-P256
// follows draft-ietf-hpke-pq and draft-ietf-lamps-pq-composite-kem-24.
func (k *KEMPublicKey) CombineSecrets(pqSecret, classicalSecret []byte, ephemeral *ecdh.PublicKey) []byte {
	const xwingLabel = `\.//^\`
	label := xwingLabel
	switch k.classical.Curve() {
	case ecdh.P256():
		label = "MLKEM768-P256"
	case ecdh.P384():
		label = "MLKEM768-P384" // draft-ietf-lamps-pq-composite-kem
	}
	h := sha3.New256()
	defer h.Reset()
	h.Write(pqSecret)
	h.Write(classicalSecret)
	h.Write(ephemeral.Bytes())
	h.Write(k.classical.Bytes())
	h.Write([]byte(label))
	return h.Sum(nil)
}

type ecdhKeyAgreement interface {
	ECDH(*ecdh.PublicKey) ([]byte, error)
}

// KEMRequest holds a validated hybrid decapsulation request.
type KEMRequest struct {
	ciphertext []byte
	peer       *ecdh.PublicKey
}

// ParseKEMRequest binds an exact flag and point format to the listed identity
// and validates the request before any private operation.
func ParseKEMRequest(pub *KEMPublicKey, data []byte, flags agent.SignatureFlags) (KEMRequest, error) {
	if pub == nil || pub.classical == nil {
		return KEMRequest{}, errors.New("missing hybrid KEM classical public key")
	}
	curve := pub.classical.Curve()
	var want agent.SignatureFlags
	var peerSize int
	switch curve {
	case ecdh.P256():
		want, peerSize = SignatureFlagMLKEM768P256, p256PublicKeySize
	case ecdh.P384():
		want, peerSize = SignatureFlagMLKEM768P384, p384PublicKeySize
	case ecdh.X25519():
		want, peerSize = SignatureFlagMLKEM768X25519, x25519Size
	default:
		return KEMRequest{}, errors.New("unsupported hybrid KEM curve")
	}
	if flags != want {
		return KEMRequest{}, fmt.Errorf("decapsulation flag does not match %s", pub.Type())
	}
	if len(data) != mlkem.CiphertextSize768+peerSize {
		return KEMRequest{}, fmt.Errorf("invalid %s ciphertext length %d", pub.Type(), len(data))
	}
	req := KEMRequest{ciphertext: data[:mlkem.CiphertextSize768]}
	peer, err := ParseECDHPeer(curve, data[mlkem.CiphertextSize768:])
	if err != nil {
		return KEMRequest{}, err
	}
	req.peer = peer
	return req, nil
}

// DecapsulateKEM returns the 32-byte QSF/SHA3-256 combined shared secret.
// The request must come from ParseKEMRequest; classical ECDH runs first so
// hardware touch/PIN gates software PQ seed unlock.
func DecapsulateKEM(pub *KEMPublicKey, pq interface{ Decapsulate([]byte) ([]byte, error) }, classical ecdhKeyAgreement, req KEMRequest) (*ssh.Signature, error) {
	if pq == nil {
		return nil, errors.New("missing ML-KEM-768 private key")
	}
	if pub == nil || pub.classical == nil {
		return nil, errors.New("missing hybrid KEM classical public key")
	}
	if req.peer == nil {
		return nil, errors.New("missing hybrid KEM ECDH peer")
	}
	curve := pub.classical.Curve()
	name, secretSize := "X25519", x25519Size
	switch curve {
	case ecdh.P256():
		name, secretSize = "P-256", p256SharedSecretSize
	case ecdh.P384():
		name, secretSize = "P-384", p384SharedSecretSize
	case ecdh.X25519():
	default:
		return nil, errors.New("unsupported hybrid KEM curve")
	}
	if classical == nil {
		return nil, fmt.Errorf("missing %s private key", name)
	}
	classicalSecret, err := classical.ECDH(req.peer)
	if err != nil {
		return nil, fmt.Errorf("%s agreement failed: %w", name, err)
	}
	defer clear(classicalSecret)
	if len(classicalSecret) != secretSize {
		return nil, fmt.Errorf("invalid %s shared secret length %d", name, len(classicalSecret))
	}
	var zero [p384SharedSecretSize]byte
	if subtle.ConstantTimeCompare(classicalSecret, zero[:secretSize]) == 1 {
		return nil, fmt.Errorf("invalid all-zero %s shared secret", name)
	}

	pqSecret, err := pq.Decapsulate(req.ciphertext)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 decapsulation failed: %w", err)
	}
	defer clear(pqSecret)
	if len(pqSecret) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("invalid ML-KEM-768 shared secret length %d", len(pqSecret))
	}

	return &ssh.Signature{Format: pub.Type(), Blob: pub.CombineSecrets(pqSecret, classicalSecret, req.peer)}, nil
}
