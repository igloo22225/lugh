// yubikeyverify checks one release-test agent socket against a saved public key.
// It uses no PIV APIs and works with software, native hybrid, and classical P-384 identities.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/igloo22225/lugh/internal/pqwire"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func verifySigning(client agent.ExtendedAgent, key ssh.PublicKey) error {
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return err
	}
	sig, err := client.Sign(key, challenge)
	if err != nil {
		return err
	}
	if sig == nil {
		return errors.New("missing signature response")
	}
	if sig.Format != key.Type() {
		return fmt.Errorf("unexpected signature format %q, want %q", sig.Format, key.Type())
	}
	// For composite keys, pqwire verifies both the classical and ML-DSA components.
	return key.Verify(challenge, sig)
}

func verifyKEM(client agent.ExtendedAgent, key *pqwire.KEMPublicKey) error {
	pqSecret, ciphertext := key.PQ().Encapsulate()
	defer clear(pqSecret)
	curve := key.Classical().Curve()
	ephemeral, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	classicalSecret, err := ephemeral.ECDH(key.Classical())
	if err != nil {
		return err
	}
	defer clear(classicalSecret)
	flags := pqwire.SignatureFlagMLKEM768X25519
	switch curve {
	case ecdh.P256():
		flags = pqwire.SignatureFlagMLKEM768P256
	case ecdh.P384():
		flags = pqwire.SignatureFlagMLKEM768P384
	}
	response, err := client.SignWithFlags(key, append(ciphertext, ephemeral.PublicKey().Bytes()...), flags)
	if err != nil {
		return err
	}
	if response == nil {
		return errors.New("missing KEM response")
	}
	defer clear(response.Blob)
	defer clear(response.Rest)
	want := key.CombineSecrets(pqSecret, classicalSecret, ephemeral.PublicKey())
	defer clear(want)
	if response.Format != key.Type() || len(response.Rest) != 0 || subtle.ConstantTimeCompare(response.Blob, want) != 1 {
		return errors.New("KEM response did not match expected combined shared secret")
	}
	return nil
}

func parsePublicKey(keyType string, blob []byte) (ssh.PublicKey, error) {
	switch keyType {
	case ssh.KeyAlgoECDSA384:
		key, err := ssh.ParsePublicKey(blob)
		if err != nil {
			return nil, err
		}
		if key.Type() != ssh.KeyAlgoECDSA384 || !bytes.Equal(key.Marshal(), blob) {
			return nil, errors.New("public key type does not match its encoding")
		}
		return key, nil
	case pqwire.KeyAlgoMLDSA44ED25519, pqwire.KeyAlgoMLDSA87P384,
		pqwire.KeyAlgoMLKEM768X25519, pqwire.KeyAlgoMLKEM768P256, pqwire.KeyAlgoMLKEM768P384:
		key, err := pqwire.ParsePublicKey(blob)
		if err != nil {
			return nil, err
		}
		if key.Type() != keyType {
			return nil, errors.New("public key type does not match its encoding")
		}
		return key, nil
	default:
		return nil, fmt.Errorf("unsupported public key type %q", keyType)
	}
}

func verify(socket, publicFile string, timeout time.Duration) error {
	data, err := os.ReadFile(publicFile)
	if err != nil {
		return err
	}
	// The script writes exactly "type base64" from -dump, without a comment.
	fields := strings.Fields(string(data))
	if len(fields) != 2 {
		return errors.New("expected one public key in type/base64 form")
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return errors.New("invalid public key base64")
	}
	key, err := parsePublicKey(fields[0], blob)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Includes listing and the operation, with time for interactive PIN/touch.
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	client := agent.NewClient(conn)
	keys, err := client.List()
	if err != nil {
		return err
	}
	if len(keys) != 1 {
		return fmt.Errorf("expected exactly one identity, got %d", len(keys))
	}
	if !bytes.Equal(keys[0].Blob, key.Marshal()) {
		return errors.New("socket identity differs from saved public key")
	}
	var operation string
	switch key := key.(type) {
	case *pqwire.KEMPublicKey:
		operation = "hybrid KEM (combined shared secret)"
		err = verifyKEM(client, key)
	case *pqwire.CompositePublicKey:
		operation = "hybrid signature (both components)"
		err = verifySigning(client, key)
	default:
		if key.Type() != ssh.KeyAlgoECDSA384 {
			return errors.New("unsupported public key")
		}
		operation = "classical P-384 signature"
		err = verifySigning(client, key)
	}
	if err != nil {
		return err
	}
	fmt.Printf("PASS %s: %s %s %s\n", socket, key.Type(), ssh.FingerprintSHA256(key), operation)
	return nil
}

func main() {
	timeout := flag.Duration("timeout", 3*time.Minute, "per-socket deadline including PIN entry and touch")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: yubikeyverify [-timeout 3m] SOCKET EXPECTED_PUBLIC_KEY")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 2 || *timeout <= 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := verify(flag.Arg(0), flag.Arg(1), *timeout); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL %s: %v\n", flag.Arg(0), err)
		os.Exit(1)
	}
}
