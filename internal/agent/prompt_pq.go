// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package agent

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

const experimentalHardwarePQ = "On-token PQ requires compatible firmware 6+ development YubiKeys, which are not generally available."

func confirmSetupReplacement() error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("replacing keys requires an interactive terminal: %w", err)
	}
	defer tty.Close()
	return readSetupReplacementConfirmation(tty, tty)
}

func printDestructiveWarning(out io.Writer, lines ...string) error {
	const border = "⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  " +
		"⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  ⚠️  " +
		"⚠️"
	if _, err := fmt.Fprintf(out, "\n%s\n", border); err != nil {
		return err
	}
	for _, line := range lines {
		if _, err := fmt.Fprintf(out, "⚠️  %-58s  ⚠️\n", line); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(out, "%s\n\n", border)
	return err
}

func readSetupReplacementConfirmation(input io.Reader, output io.Writer) error {
	if err := printDestructiveWarning(output,
		"DANGER: KEY REPLACEMENT",
		"Only keys listed as “Replace” above may be wiped.",
		"All other existing keys will be kept.",
		"Replacing keys can break SSH access or make existing",
		"ciphertext undecryptable."); err != nil {
		return err
	}
	if _, err := fmt.Fprint(output,
		"To approve the listed replacements, type “yes im sure i want to wipe keys” in ALL CAPS, without spaces: "); err != nil {
		return err
	}
	answer, err := bufio.NewReaderSize(input, 64).ReadSlice('\n')
	if err != nil || !bytes.Equal(answer, []byte("YESIMSUREIWANTTOWIPEKEYS\n")) {
		return errors.New("key replacement not confirmed; no keys were changed")
	}
	return nil
}
