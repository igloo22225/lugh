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
	"net"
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
	for _, tc := range []struct {
		curve ecdh.Curve
		flag  agent.SignatureFlags
	}{
		{ecdh.X25519(), pqwire.SignatureFlagMLKEM768X25519},
		{ecdh.P256(), pqwire.SignatureFlagMLKEM768P256},
		{ecdh.P384(), pqwire.SignatureFlagMLKEM768P384},
	} {
		classical, err := tc.curve.GenerateKey(rand.Reader)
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
					if flags != tc.flag {
						t.Fatalf("wrong request flags: %x", flags)
					}
					pqSecret, err := pq.Decapsulate(data[:mlkem.CiphertextSize768])
					if err != nil {
						t.Fatal(err)
					}
					defer clear(pqSecret)
					peer, err := tc.curve.NewPublicKey(data[mlkem.CiphertextSize768:])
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
					blob := key.CombineSecrets(pqSecret, classicalSecret, peer)
					sig := &ssh.Signature{Format: key.Type(), Blob: blob}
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

func TestVerifyClassicalP384EndToEnd(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: private}); err != nil {
		t.Fatal(err)
	}
	dir := shortSocketDir(t)
	socket := filepath.Join(dir, "p384.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = agent.ServeAgent(keyring, c)
			}(conn)
		}
	}()
	pubPath := filepath.Join(dir, "p384.pub")
	if err := os.WriteFile(pubPath, ssh.MarshalAuthorizedKey(key), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify(socket, pubPath, 5*time.Second); err != nil {
		t.Fatalf("expected classical P-384 verification to pass: %v", err)
	}
}

// shortSocketDir returns a temporary directory short enough to hold UNIX
// sockets. t.TempDir() is too long on macOS, where socket paths are limited
// to 103 bytes and $TMPDIR alone is ~49.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lugh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestVerifySigningClassicalP384RejectsCorruptionAndBadFormat(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	key := signer.PublicKey()
	for _, tc := range []string{"none", "corrupt", "bad-format", "nil"} {
		t.Run(tc, func(t *testing.T) {
			client := testAgent{sign: func(_ ssh.PublicKey, data []byte, _ agent.SignatureFlags) (*ssh.Signature, error) {
				if tc == "nil" {
					return nil, nil
				}
				sig, err := signer.Sign(rand.Reader, data)
				if err != nil {
					return nil, err
				}
				switch tc {
				case "corrupt":
					sig.Blob[len(sig.Blob)-1] ^= 1
				case "bad-format":
					sig.Format = "ssh-ed25519"
				}
				return sig, nil
			}}
			if err := verifySigning(client, key); (err == nil) != (tc == "none") {
				t.Fatalf("unexpected verification result for %s: %v", tc, err)
			}
		})
	}
}

func TestVerifyRejectsECDSA256AndMismatchedP384BeforeConnecting(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := ssh.NewPublicKey(p256.Public())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p256Path := filepath.Join(dir, "p256.pub")
	if err := os.WriteFile(p256Path, ssh.MarshalAuthorizedKey(p256Key), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify("unused-socket", p256Path, time.Second); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("expected P-256 rejection before dialing: %v", err)
	}
	// Mismatched prefix claiming ecdsa-sha2-nistp384 with a P-256 key blob.
	parts := strings.Fields(string(ssh.MarshalAuthorizedKey(p256Key)))
	mismatchPath := filepath.Join(dir, "mismatch.pub")
	if err := os.WriteFile(mismatchPath, []byte(ssh.KeyAlgoECDSA384+" "+parts[1]+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verify("unused-socket", mismatchPath, time.Second); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("expected key-type mismatch rejection before dialing: %v", err)
	}
}
