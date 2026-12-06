package agent

import (
	"bufio"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/go-piv/piv-go/v2/piv"
	"golang.org/x/crypto/ssh"
)

func verifyAttestations(attestationsPath, keysPath string, out io.Writer) error {
	// Consume one key line per attestation. Matching by the marshaled key
	// ignores comments and ordering without letting one line satisfy two pairs.
	keyLines := make(map[string][]int)
	if err := scanAttestationFile(keysPath, func(line int, text string) error {
		key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
		if err != nil {
			return fmt.Errorf("invalid OpenSSH public key: %w", err)
		}
		wireKey := string(key.Marshal())
		keyLines[wireKey] = append(keyLines[wireKey], line)
		return nil
	}); err != nil {
		return err
	}
	if len(keyLines) == 0 {
		return fmt.Errorf("%s: no public keys found", keysPath)
	}

	matched := 0
	if err := scanAttestationFile(attestationsPath, func(line int, text string) error {
		leaf, err := verifyAttestationPair(text)
		if err != nil {
			return err
		}
		key, err := ssh.NewPublicKey(leaf.PublicKey)
		if err != nil {
			return fmt.Errorf("unsupported OpenSSH key in attestation: %w", err)
		}
		wireKey := string(key.Marshal())
		lines := keyLines[wireKey]
		if len(lines) == 0 {
			return fmt.Errorf("no unmatched public key in %s matches this attestation", keysPath)
		}
		keyLines[wireKey] = lines[1:]
		matched++
		_, err = fmt.Fprintf(out, "Attestation line %d matches public key line %d (%s)\n", line, lines[0], describeAttestationLeaf(leaf))
		return err
	}); err != nil {
		return err
	}
	if matched == 0 {
		return fmt.Errorf("%s: no attestations found", attestationsPath)
	}
	firstUnmatched := 0
	for _, lines := range keyLines {
		if len(lines) > 0 && (firstUnmatched == 0 || lines[0] < firstUnmatched) {
			firstUnmatched = lines[0]
		}
	}
	if firstUnmatched != 0 {
		return fmt.Errorf("%s:%d: no matching attestation", keysPath, firstUnmatched)
	}
	_, err := fmt.Fprintln(out, "Consistency checks passed. The supplied intermediates were not verified against a trusted root.")
	return err
}

func scanAttestationFile(path string, visit func(line int, text string) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if err := visit(line, text); err != nil {
			return fmt.Errorf("%s:%d: %w", path, line, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

func verifyAttestationPair(text string) (*x509.Certificate, error) {
	leafText, intermediateText, ok := strings.Cut(text, "|")
	if !ok {
		return nil, fmt.Errorf("expected base64(leaf)|base64(intermediate)")
	}
	leaf, err := decodeAttestationCertificate(leafText)
	if err != nil {
		return nil, fmt.Errorf("invalid leaf certificate: %w", err)
	}
	intermediate, err := decodeAttestationCertificate(intermediateText)
	if err != nil {
		return nil, fmt.Errorf("invalid intermediate certificate: %w", err)
	}
	if leaf.Equal(intermediate) {
		return nil, fmt.Errorf("leaf and intermediate certificates are identical")
	}
	roots := x509.NewCertPool()
	if !intermediate.BasicConstraintsValid {
		// Some YubiKey 4 device certificates omit Basic Constraints (see piv-go Verifier.Verify).
		intermediate.BasicConstraintsValid = true
		intermediate.IsCA = true
	}
	roots.AddCert(intermediate)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return nil, fmt.Errorf("leaf does not verify against the supplied intermediate: %w", err)
	}
	return leaf, nil
}

func decodeAttestationCertificate(text string) (*x509.Certificate, error) {
	text = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text)
	der, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func describeAttestationLeaf(leaf *x509.Certificate) string {
	const prefix = "YubiKey PIV Attestation "
	slot := "unknown"
	if suffix, ok := strings.CutPrefix(leaf.Subject.CommonName, prefix); ok && len(suffix) == 2 {
		if id, err := strconv.ParseUint(suffix, 16, 8); err == nil {
			slot = fmt.Sprintf("%02x", id)
		}
	}
	serial, model := "unknown", "unknown model"
	for _, ext := range leaf.Extensions {
		switch ext.Id.String() {
		case "1.3.6.1.4.1.41482.3.7": // Yubico serial number
			var decoded int64
			if rest, err := asn1.Unmarshal(ext.Value, &decoded); err == nil && len(rest) == 0 && decoded >= 0 && decoded <= math.MaxUint32 {
				serial = strconv.FormatInt(decoded, 10)
			}
		case "1.3.6.1.4.1.41482.3.9": // Yubico form factor
			if len(ext.Value) == 1 {
				model = piv.Formfactor(ext.Value[0]).String()
			}
		}
	}
	return fmt.Sprintf("slot %s, serial %s, %s", slot, serial, model)
}
