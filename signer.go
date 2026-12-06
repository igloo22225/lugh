package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"slices"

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

// sshPublicKeyWire is a key type followed by a single SSH string of key data.
type sshPublicKeyWire struct {
	Type string
	Key  []byte
}

// Both PQ wire formats pack the component public keys into a single SSH string.
func marshalPQPublicKey(typ string, pq, classical []byte) []byte {
	return ssh.Marshal(sshPublicKeyWire{typ, slices.Concat(pq, classical)})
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
	case s.public.Type() == ssh.KeyAlgoECDSA256 && algorithm == KeyAlgoECDH256:
		flags = SignatureFlagECDH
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
	secret, err := agreement.ECDH(peer)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	if len(secret) != 32 {
		return nil, fmt.Errorf("invalid %s shared secret length %d", KeyAlgoECDH256, len(secret))
	}
	blob := ssh.Marshal(struct{ Secret []byte }{secret})
	return &ssh.Signature{Format: KeyAlgoECDH256, Blob: blob}, nil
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
		return nil, fmt.Errorf("signer for %T does not implement AlgorithmSigner", k)
	}
	return &yubiKeySigner{as, k}, nil
}

