package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	// SignatureFlagECDH requests ECDH using a P-256 key.
	SignatureFlagECDH agent.SignatureFlags = 0x40000000
	// SignatureFlagX25519ECDH requests ECDH using an X25519 key.
	SignatureFlagX25519ECDH agent.SignatureFlags = 0x20000000
	// SignatureFlagECDHP384 requests ECDH using a P-384 key.
	SignatureFlagECDHP384 agent.SignatureFlags = 0x01000000
)

const (
	KeyAlgoECDH256    = "ecdh-sha2-nistp256"
	KeyAlgoECDH384    = "ecdh-sha2-nistp384"
	KeyAlgoECDHX25519 = "ecdh-x25519"
)

// Both PQ wire formats pack the component public keys into a single SSH string.
func marshalPQPublicKey(typ string, pq, classical []byte) []byte {
	blob := make([]byte, 0, 4+len(typ)+4+len(pq)+len(classical))
	blob = binary.BigEndian.AppendUint32(blob, uint32(len(typ)))
	blob = append(blob, typ...)
	blob = binary.BigEndian.AppendUint32(blob, uint32(len(pq)+len(classical)))
	blob = append(blob, pq...)
	return append(blob, classical...)
}

// agentSigner routes in-process signers through the same locked request path
// as socket clients, keeping both operations of a pair on one session.
type agentSigner struct {
	agent  *Agent
	public ssh.PublicKey
}

func (s *agentSigner) PublicKey() ssh.PublicKey { return s.public }

func (s *agentSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	return s.agent.Sign(s.public, data)
}

func (s *agentSigner) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	var flags agent.SignatureFlags
	switch {
	case algorithm == "" || algorithm == s.public.Type():
	case s.public.Type() == ssh.KeyAlgoRSA && algorithm == ssh.SigAlgoRSASHA2256:
		flags = agent.SignatureFlagRsaSha256
	case s.public.Type() == ssh.KeyAlgoRSA && algorithm == ssh.SigAlgoRSASHA2512:
		flags = agent.SignatureFlagRsaSha512
	case s.public.Type() == ssh.KeyAlgoECDSA256 && algorithm == KeyAlgoECDH256:
		flags = SignatureFlagECDH
	case s.public.Type() == ssh.KeyAlgoECDSA384 && algorithm == KeyAlgoECDH384:
		flags = SignatureFlagECDHP384
	case s.public.Type() == "x25519" && algorithm == KeyAlgoECDHX25519:
		flags = SignatureFlagX25519ECDH
	default:
		return nil, fmt.Errorf("unsupported algorithm %q for %s", algorithm, s.public.Type())
	}
	return s.agent.SignWithFlags(s.public, data, flags)
}

// ssh.Signer interface
type yubiKeySigner struct {
	ssh.AlgorithmSigner
	crypto.PrivateKey
}

func (s *yubiKeySigner) PublicKey() ssh.PublicKey {
	return s.AlgorithmSigner.PublicKey()
}

func (s *yubiKeySigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.AlgorithmSigner.Sign(rand, data)
}

func parseECDHPeer(curve ecdh.Curve, data []byte) (*ecdh.PublicKey, error) {
	peer, err := curve.NewPublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("invalid ECDH peer: %w", err)
	}
	if curve == ecdh.X25519() {
		var zero [32]byte
		if subtle.ConstantTimeCompare(data, zero[:]) == 1 {
			return nil, errors.New("invalid all-zero X25519 peer")
		}
	}
	return peer, nil
}

func standaloneECDH(agreement ecdhKeyAgreement, peer *ecdh.PublicKey) (*ssh.Signature, error) {
	curve := peer.Curve()
	var format string
	var secretSize int
	switch curve {
	case ecdh.P256():
		format, secretSize = KeyAlgoECDH256, 32
	case ecdh.P384():
		format, secretSize = KeyAlgoECDH384, 48
	case ecdh.X25519():
		format, secretSize = KeyAlgoECDHX25519, 32
	default:
		return nil, errors.New("unsupported ECDH curve")
	}
	secret, err := agreement.ECDH(peer)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	if len(secret) != secretSize {
		return nil, fmt.Errorf("invalid %s shared secret length %d", format, len(secret))
	}
	if curve == ecdh.X25519() {
		var zero [32]byte
		if subtle.ConstantTimeCompare(secret, zero[:]) == 1 {
			return nil, errors.New("invalid all-zero X25519 shared secret")
		}
	}
	blob := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(secret)), uint32(len(secret)))
	blob = append(blob, secret...)
	return &ssh.Signature{Format: format, Blob: blob}, nil
}

func (s *yubiKeySigner) ecdh(data []byte, curve ecdh.Curve, keyType string) (*ssh.Signature, error) {
	if s.PublicKey().Type() != keyType {
		return nil, fmt.Errorf("ECDH requested for %s key but private key uses %s", keyType, s.PublicKey().Type())
	}
	peer, err := parseECDHPeer(curve, data)
	if err != nil {
		return nil, err
	}
	return s.ecdhPeer(peer)
}

func (s *yubiKeySigner) ecdhPeer(peer *ecdh.PublicKey) (*ssh.Signature, error) {
	agreement, ok := s.PrivateKey.(ecdhKeyAgreement)
	if !ok {
		return nil, fmt.Errorf("private key %T does not support ECDH", s.PrivateKey)
	}
	return standaloneECDH(agreement, peer)
}

func (s *yubiKeySigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	switch algorithm {
	case KeyAlgoECDH256:
		return s.ecdh(data, ecdh.P256(), ssh.KeyAlgoECDSA256)
	case KeyAlgoECDH384:
		return s.ecdh(data, ecdh.P384(), ssh.KeyAlgoECDSA384)
	case KeyAlgoECDHX25519:
		return s.ecdh(data, ecdh.X25519(), "x25519")
	}
	return s.AlgorithmSigner.SignWithAlgorithm(rand, data, algorithm)
}

func NewSignerFromKey(k crypto.PrivateKey) (*yubiKeySigner, error) {
	if x25519Key, ok := k.(*piv.X25519PrivateKey); ok {
		ecdhPub, ok := x25519Key.Public().(*ecdh.PublicKey)
		if !ok {
			return nil, fmt.Errorf("unexpected public key type %T from X25519 private key", x25519Key.Public())
		}
		stub := &x25519StubSigner{pub: newX25519SSHPublicKey(ecdhPub)}
		return &yubiKeySigner{stub, k}, nil
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, err
	}
	as, ok := s.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("signer for %T does not implement AlgorithmSigner", k)
	}
	return &yubiKeySigner{as, k}, nil
}

type x25519StubSigner struct {
	pub ssh.PublicKey
}

func (s *x25519StubSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *x25519StubSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return nil, errors.New("x25519 keys do not support signing")
}

func (s *x25519StubSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	return nil, fmt.Errorf("x25519 keys do not support signing (algorithm %q)", algorithm)
}

type x25519SSHPublicKey struct {
	pub *ecdh.PublicKey
}

func newX25519SSHPublicKey(pub *ecdh.PublicKey) *x25519SSHPublicKey {
	return &x25519SSHPublicKey{pub: pub}
}

func (k *x25519SSHPublicKey) Type() string { return "x25519" }

func (k *x25519SSHPublicKey) Marshal() []byte {
	keyBytes := k.pub.Bytes()
	typStr := "x25519"
	buf := make([]byte, 4+len(typStr)+4+len(keyBytes))
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(typStr)))
	copy(buf[4:4+len(typStr)], typStr)
	binary.BigEndian.PutUint32(buf[4+len(typStr):], uint32(len(keyBytes)))
	copy(buf[4+len(typStr)+4:], keyBytes)
	return buf
}

func (k *x25519SSHPublicKey) Verify(data []byte, sig *ssh.Signature) error {
	return errors.New("x25519 keys do not support signature verification")
}
