package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Only the two private-operation methods are used here; no card APIs or sockets.
type testAgent struct {
	agent.ExtendedAgent
	sign func(ssh.PublicKey, []byte, agent.SignatureFlags) (*ssh.Signature, error)
}

func (a testAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.sign(key, data, 0)
}

func (a testAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	return a.sign(key, data, flags)
}

func TestKEMRequiresBothSecrets(t *testing.T) {
	for _, curve := range []ecdh.Curve{ecdh.X25519(), ecdh.P384()} {
		classical, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pq, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		key, err := pqwire.NewKEMPublicKey(pq.EncapsulationKey(), classical.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		for _, corrupt := range []string{"none", "pq", "classical", "format", "trailing", "nil"} {
			t.Run(key.Type()+"/"+corrupt, func(t *testing.T) {
				client := testAgent{sign: func(_ ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
					if corrupt == "nil" {
						return nil, nil
					}
					wantFlag := pqwire.SignatureFlagMLKEM768X25519
					if curve == ecdh.P384() {
						wantFlag = pqwire.SignatureFlagMLKEM768P384
					}
					if flags != wantFlag {
						t.Fatalf("wrong request flags: %x", flags)
					}
					pqSecret, err := pq.Decapsulate(data[:mlkem.CiphertextSize768])
					if err != nil {
						t.Fatal(err)
					}
					defer clear(pqSecret)
					peer, err := curve.NewPublicKey(data[mlkem.CiphertextSize768:])
					if err != nil {
						t.Fatal(err)
					}
					classicalSecret, err := classical.ECDH(peer)
					if err != nil {
						t.Fatal(err)
					}
					defer clear(classicalSecret)
					if corrupt == "pq" {
						pqSecret[0] ^= 1
					}
					if corrupt == "classical" {
						classicalSecret[0] ^= 1
					}
					sig := &ssh.Signature{Format: key.Type(), Blob: ssh.Marshal(struct{ PQ, Classical []byte }{pqSecret, classicalSecret})}
					if corrupt == "format" {
						sig.Format = "wrong-format"
					}
					if corrupt == "trailing" {
						sig.Rest = []byte{1}
					}
					return sig, nil
				}}
				if err := verifyKEM(client, key); (err == nil) != (corrupt == "none") {
					t.Fatalf("unexpected verification result: %v", err)
				}
			})
		}
	}
}

func TestSigningRequiresBothComponents(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		pq, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		var classical crypto.Signer
		if params == mldsa.MLDSA44() {
			_, classical, err = ed25519.GenerateKey(rand.Reader)
		} else {
			classical, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		}
		if err != nil {
			t.Fatal(err)
		}
		key, err := pqwire.NewCompositePublicKey(pq.Public().(*mldsa.PublicKey), classical.Public())
		if err != nil {
			t.Fatal(err)
		}
		signer, err := pqwire.NewCompositeSigner(key, pq, classical)
		if err != nil {
			t.Fatal(err)
		}
		for _, corrupt := range []string{"none", "pq", "classical", "nil"} {
			t.Run(key.Type()+"/"+corrupt, func(t *testing.T) {
				client := testAgent{sign: func(_ ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
					if corrupt == "nil" {
						return nil, nil
					}
					sig, err := signer.Sign(rand.Reader, data)
					if err != nil {
						return nil, err
					}
					if corrupt == "pq" {
						sig.Blob[0] ^= 1
					}
					if corrupt == "classical" {
						sig.Blob[len(sig.Blob)-1] ^= 1
					}
					return sig, nil
				}}
				if err := verifySigning(client, key); (err == nil) != (corrupt == "none") {
					t.Fatalf("unexpected verification result: %v", err)
				}
			})
		}
	}
}

func TestVerifyRejectsPlainEd25519BeforeConnecting(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "plain.pub")
	if err := os.WriteFile(path, ssh.MarshalAuthorizedKey(key), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify("unused-socket", path, time.Second); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected unsupported-key rejection before dialing: %v", err)
	}
}
