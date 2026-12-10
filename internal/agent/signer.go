package agent

import (
	"crypto"
	"crypto/ecdh"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	// SignatureFlagECDH requests ECDH using a P-256 key.
	SignatureFlagECDH agent.SignatureFlags = 0x40000000
)

const (
	KeyAlgoECDH256 = "ecdh-sha2-nistp256"
)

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
	case s.public.Type() == ssh.KeyAlgoECDSA256 && algorithm == KeyAlgoECDH256:
		flags = SignatureFlagECDH
	default:
		return nil, fmt.Errorf(signerUnsupportedAlgorithm, algorithm, s.public.Type())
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

type ecdhKeyAgreement interface {
	ECDH(*ecdh.PublicKey) ([]byte, error)
}

func standaloneECDH(agreement ecdhKeyAgreement, peer *ecdh.PublicKey) (*ssh.Signature, error) {
	secret, err := agreement.ECDH(peer)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	if len(secret) != 32 {
		return nil, fmt.Errorf(signerInvalidSecretLength, KeyAlgoECDH256, len(secret))
	}
	var zero [32]byte
	if subtle.ConstantTimeCompare(secret, zero[:]) == 1 {
		return nil, fmt.Errorf(signerAllZeroSecret, KeyAlgoECDH256)
	}
	blob := ssh.Marshal(struct{ Secret []byte }{secret})
	return &ssh.Signature{Format: KeyAlgoECDH256, Blob: blob}, nil
}

func (s *yubiKeySigner) ecdh(data []byte, curve ecdh.Curve, keyType string) (*ssh.Signature, error) {
	if s.PublicKey().Type() != keyType {
		return nil, fmt.Errorf(signerECDHKeyTypeMismatch, keyType, s.PublicKey().Type())
	}
	peer, err := pqwire.ParseECDHPeer(curve, data)
	if err != nil {
		return nil, err
	}
	return s.ecdhPeer(peer)
}

func (s *yubiKeySigner) ecdhPeer(peer *ecdh.PublicKey) (*ssh.Signature, error) {
	agreement, ok := s.PrivateKey.(ecdhKeyAgreement)
	if !ok {
		return nil, fmt.Errorf(signerPrivateKeyNoECDH, s.PrivateKey)
	}
	return standaloneECDH(agreement, peer)
}

func (s *yubiKeySigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	switch algorithm {
	case KeyAlgoECDH256:
		return s.ecdh(data, ecdh.P256(), ssh.KeyAlgoECDSA256)
	}
	return s.AlgorithmSigner.SignWithAlgorithm(rand, data, algorithm)
}

func NewSignerFromKey(k crypto.PrivateKey) (*yubiKeySigner, error) {
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, err
	}
	as, ok := s.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf(signerNotAlgorithmSigner, k)
	}
	return &yubiKeySigner{as, k}, nil
}
