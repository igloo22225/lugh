package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/ssh"
)

const (
	KeyAlgoMLDSA44ED25519 = "ssh-mldsa44-ed25519"
	KeyAlgoMLDSA87P384    = "ssh-mldsa87-p384"
)

// The SSH composite encodings and message representatives are specified in
// draft-ietf-sshm-composite-sigs-01, sections 4.1 and 4.2.
const (
	compositePrefix       = "CompositeAlgorithmSignatures2025"
	compositeContext      = "COMPSIG-MLDSA44-Ed25519-SHA512"
	compositeP384Context  = "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
	compositeMessageSize  = len(compositePrefix) + len(compositeP384Context) + 1 + sha512.Size
	compositeSigSize      = mldsa.MLDSA44SignatureSize + ed25519.SignatureSize
	compositeP384MPIntMax = 49
)

type compositePublicKey struct {
	pq        *mldsa.PublicKey
	classical crypto.PublicKey
}

var _ ssh.PublicKey = (*compositePublicKey)(nil)

func newCompositePublicKey(pq *mldsa.PublicKey, classical crypto.PublicKey) (*compositePublicKey, error) {
	// Parameters panics for a zero public key.
	if pq == nil || *pq == (mldsa.PublicKey{}) {
		return nil, errors.New("missing composite ML-DSA public key")
	}
	switch p := classical.(type) {
	case ed25519.PublicKey:
		if pq.Parameters() != mldsa.MLDSA44() || len(p) != ed25519.PublicKeySize {
			return nil, errors.New("composite Ed25519 key requires ML-DSA-44 and a valid Ed25519 public key")
		}
		classical = append(ed25519.PublicKey(nil), p...)
	case *ecdsa.PublicKey:
		if pq.Parameters() != mldsa.MLDSA87() || p == nil || p.Curve != elliptic.P384() ||
			p.X == nil || p.Y == nil || !p.Curve.IsOnCurve(p.X, p.Y) {
			return nil, errors.New("composite P-384 key requires ML-DSA-87 and a valid P-384 public key")
		}
		classical = &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).Set(p.X), Y: new(big.Int).Set(p.Y)}
	default:
		return nil, fmt.Errorf("unsupported composite classical public key %T", classical)
	}
	return &compositePublicKey{pq: pq, classical: classical}, nil
}

// parseCompositePublicKey parses the contents of the composite_public_key
// string; the enclosing key type and SSH string are parsed by the caller.
func parseCompositePublicKey(typ string, packed []byte) (*compositePublicKey, error) {
	switch typ {
	case KeyAlgoMLDSA44ED25519:
		if len(packed) != mldsa.MLDSA44PublicKeySize+ed25519.PublicKeySize {
			return nil, errors.New("invalid composite Ed25519 public key length")
		}
		pq, err := mldsa.NewPublicKey(mldsa.MLDSA44(), packed[:mldsa.MLDSA44PublicKeySize])
		if err != nil {
			return nil, fmt.Errorf("invalid ML-DSA-44 public key: %w", err)
		}
		return newCompositePublicKey(pq, ed25519.PublicKey(packed[mldsa.MLDSA44PublicKeySize:]))
	case KeyAlgoMLDSA87P384:
		if len(packed) != mldsa.MLDSA87PublicKeySize+4+p384PublicKeySize ||
			binary.BigEndian.Uint32(packed[mldsa.MLDSA87PublicKeySize:]) != p384PublicKeySize {
			return nil, errors.New("invalid composite P-384 public key length")
		}
		pq, err := mldsa.NewPublicKey(mldsa.MLDSA87(), packed[:mldsa.MLDSA87PublicKeySize])
		if err != nil {
			return nil, fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
		}
		classical, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), packed[mldsa.MLDSA87PublicKeySize+4:])
		if err != nil {
			return nil, fmt.Errorf("invalid composite P-384 public point: %w", err)
		}
		return &compositePublicKey{pq: pq, classical: classical}, nil
	default:
		return nil, fmt.Errorf("unsupported composite SSH public key algorithm %q", typ)
	}
}

func (k *compositePublicKey) Type() string {
	if k.pq.Parameters() == mldsa.MLDSA87() {
		return KeyAlgoMLDSA87P384
	}
	return KeyAlgoMLDSA44ED25519
}

func (k *compositePublicKey) Marshal() []byte {
	switch p := k.classical.(type) {
	case ed25519.PublicKey:
		return marshalPQPublicKey(k.Type(), k.pq.Bytes(), p)
	case *ecdsa.PublicKey:
		var classical [4 + p384PublicKeySize]byte
		binary.BigEndian.PutUint32(classical[:4], p384PublicKeySize)
		classical[4] = 4
		p.X.FillBytes(classical[5:53])
		p.Y.FillBytes(classical[53:])
		return marshalPQPublicKey(k.Type(), k.pq.Bytes(), classical[:])
	default:
		panic("invalid composite public key")
	}
}

func compositeMessage(data []byte, context string) (message [compositeMessageSize]byte, length int) {
	length = copy(message[:], compositePrefix)
	length += copy(message[length:], context)
	message[length] = 0
	length++
	digest := sha512.Sum512(data)
	length += copy(message[length:], digest[:])
	return message, length
}

// parseCompositeMPInt accepts only the canonical positive SSH mpint encoding
// of a P-384 scalar in [1, N-1].
func parseCompositeMPInt(b []byte) (*big.Int, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("truncated composite ECDSA mpint")
	}
	size := binary.BigEndian.Uint32(b[:4])
	if size == 0 || size > compositeP384MPIntMax || uint64(size) > uint64(len(b)-4) {
		return nil, nil, errors.New("invalid composite ECDSA mpint length")
	}
	encoded := b[4 : 4+int(size)]
	if encoded[0]&0x80 != 0 || (encoded[0] == 0 && (len(encoded) == 1 || encoded[1]&0x80 == 0)) {
		return nil, nil, errors.New("non-canonical composite ECDSA mpint")
	}
	n := new(big.Int).SetBytes(encoded)
	if n.Sign() <= 0 || n.Cmp(elliptic.P384().Params().N) >= 0 {
		return nil, nil, errors.New("composite ECDSA scalar out of range")
	}
	return n, b[4+int(size):], nil
}

func appendCompositeMPInt(b []byte, n *big.Int) []byte {
	size := (n.BitLen() + 7) / 8
	if n.BitLen()%8 == 0 {
		size++
	}
	b = binary.BigEndian.AppendUint32(b, uint32(size))
	var encoded [compositeP384MPIntMax]byte
	n.FillBytes(encoded[:size])
	return append(b, encoded[:size]...)
}

// parseCompositeECDSADER requires an exact DER sequence of positive, in-range
// ECDSA integers, as returned by a PIV crypto.Signer.
func parseCompositeECDSADER(der []byte) (*big.Int, *big.Int, error) {
	input := cryptobyte.String(der)
	var sequence cryptobyte.String
	var rBytes, sBytes []byte
	if !input.ReadASN1(&sequence, cryptobyte_asn1.SEQUENCE) || !input.Empty() ||
		!sequence.ReadASN1Integer(&rBytes) || !sequence.ReadASN1Integer(&sBytes) || !sequence.Empty() ||
		len(rBytes) > 48 || len(sBytes) > 48 {
		return nil, nil, errors.New("invalid P-384 ECDSA DER signature")
	}
	r, s := new(big.Int).SetBytes(rBytes), new(big.Int).SetBytes(sBytes)
	order := elliptic.P384().Params().N
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(order) >= 0 || s.Cmp(order) >= 0 {
		return nil, nil, errors.New("P-384 ECDSA signature scalar out of range")
	}
	return r, s, nil
}

func (k *compositePublicKey) Verify(data []byte, sig *ssh.Signature) error {
	if sig == nil || sig.Format != k.Type() || len(sig.Rest) != 0 {
		return errors.New("invalid composite SSH signature format")
	}
	switch k.Type() {
	case KeyAlgoMLDSA44ED25519:
		if len(sig.Blob) != compositeSigSize {
			return errors.New("invalid composite SSH signature format")
		}
		message, length := compositeMessage(data, compositeContext)
		if err := mldsa.Verify(k.pq, message[:length], sig.Blob[:mldsa.MLDSA44SignatureSize], &mldsa.Options{Context: compositeContext}); err != nil {
			return fmt.Errorf("invalid composite ML-DSA signature: %w", err)
		}
		if !ed25519.Verify(k.classical.(ed25519.PublicKey), message[:length], sig.Blob[mldsa.MLDSA44SignatureSize:]) {
			return errors.New("invalid composite Ed25519 signature")
		}
		return nil
	case KeyAlgoMLDSA87P384:
		if len(sig.Blob) < mldsa.MLDSA87SignatureSize {
			return errors.New("invalid composite SSH signature format")
		}
		r, rest, err := parseCompositeMPInt(sig.Blob[mldsa.MLDSA87SignatureSize:])
		if err != nil {
			return err
		}
		s, rest, err := parseCompositeMPInt(rest)
		if err != nil {
			return err
		}
		if len(rest) != 0 {
			return errors.New("trailing composite ECDSA signature data")
		}
		message, length := compositeMessage(data, compositeP384Context)
		if err := mldsa.Verify(k.pq, message[:length], sig.Blob[:mldsa.MLDSA87SignatureSize], &mldsa.Options{Context: compositeP384Context}); err != nil {
			return fmt.Errorf("invalid composite ML-DSA signature: %w", err)
		}
		digest := sha512.Sum384(message[:length])
		if !ecdsa.Verify(k.classical.(*ecdsa.PublicKey), digest[:], r, s) {
			return errors.New("invalid composite P-384 ECDSA signature")
		}
		return nil
	default:
		return errors.New("unsupported composite SSH public key algorithm")
	}
}

type compositeSigner struct {
	pub       *compositePublicKey
	pq        crypto.Signer
	classical crypto.Signer
}

var _ ssh.AlgorithmSigner = (*compositeSigner)(nil)

func newCompositeSigner(pub *compositePublicKey, pq, classical crypto.PrivateKey) (*compositeSigner, error) {
	if pub == nil {
		return nil, errors.New("missing composite SSH public key")
	}
	pqSigner, ok := pq.(crypto.Signer)
	if !ok {
		return nil, errors.New("ML-DSA private key does not support signing")
	}
	classicalSigner, ok := classical.(crypto.Signer)
	if !ok {
		if pub.Type() == KeyAlgoMLDSA44ED25519 {
			return nil, errors.New("Ed25519 private key does not support signing")
		}
		return nil, errors.New("P-384 private key does not support signing")
	}
	return &compositeSigner{pub: pub, pq: pqSigner, classical: classicalSigner}, nil
}

func (s *compositeSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *compositeSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(rand, data, s.pub.Type())
}

func (s *compositeSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if algorithm != "" && algorithm != s.pub.Type() {
		return nil, fmt.Errorf("unsupported composite SSH signature algorithm %q", algorithm)
	}
	switch s.pub.Type() {
	case KeyAlgoMLDSA44ED25519:
		message, length := compositeMessage(data, compositeContext)
		// A classical failure must not trigger a PQ touch or software unlock.
		edSig, err := s.classical.Sign(rand, message[:length], crypto.Hash(0))
		if err != nil {
			return nil, fmt.Errorf("Ed25519 signing: %w", err)
		}
		if len(edSig) != ed25519.SignatureSize {
			return nil, fmt.Errorf("invalid Ed25519 signature length %d", len(edSig))
		}
		pqSig, err := s.pq.Sign(rand, message[:length], &mldsa.Options{Context: compositeContext})
		if err != nil {
			return nil, fmt.Errorf("ML-DSA signing: %w", err)
		}
		if len(pqSig) != mldsa.MLDSA44SignatureSize {
			return nil, fmt.Errorf("invalid ML-DSA signature length %d", len(pqSig))
		}
		blob := make([]byte, compositeSigSize)
		copy(blob, pqSig)
		copy(blob[mldsa.MLDSA44SignatureSize:], edSig)
		return &ssh.Signature{Format: KeyAlgoMLDSA44ED25519, Blob: blob}, nil
	case KeyAlgoMLDSA87P384:
		message, length := compositeMessage(data, compositeP384Context)
		digest := sha512.Sum384(message[:length])
		// A card failure or malformed card signature must not unlock the PQ seed.
		der, err := s.classical.Sign(rand, digest[:], crypto.SHA384)
		if err != nil {
			return nil, fmt.Errorf("P-384 ECDSA signing: %w", err)
		}
		r, ecdsaS, err := parseCompositeECDSADER(der)
		if err != nil {
			return nil, err
		}
		if !ecdsa.Verify(s.pub.classical.(*ecdsa.PublicKey), digest[:], r, ecdsaS) {
			return nil, errors.New("invalid P-384 ECDSA signature from signer")
		}
		pqSig, err := s.pq.Sign(rand, message[:length], &mldsa.Options{Context: compositeP384Context})
		if err != nil {
			return nil, fmt.Errorf("ML-DSA signing: %w", err)
		}
		if len(pqSig) != mldsa.MLDSA87SignatureSize {
			return nil, fmt.Errorf("invalid ML-DSA signature length %d", len(pqSig))
		}
		blob := make([]byte, 0, mldsa.MLDSA87SignatureSize+2*(4+compositeP384MPIntMax))
		blob = append(blob, pqSig...)
		blob = appendCompositeMPInt(blob, r)
		blob = appendCompositeMPInt(blob, ecdsaS)
		return &ssh.Signature{Format: KeyAlgoMLDSA87P384, Blob: blob}, nil
	default:
		return nil, errors.New("unsupported composite SSH public key algorithm")
	}
}
