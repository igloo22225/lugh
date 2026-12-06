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
	"strings"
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

func confirmUnverifiedPre53Slots(slots []slotConfig, hasConfigFile bool) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("confirming unverified slots requires an interactive terminal: %w", err)
	}
	defer tty.Close()
	return readUnverifiedPre53Confirmation(tty, tty, slots, hasConfigFile)
}

func confirmUpstreamUpgrade() error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errUpstreamUpgradeDeclined
	}
	defer tty.Close()
	return readUpstreamUpgradeConfirmation(tty, tty)
}

var errUpstreamUpgradeDeclined = errors.New("post-quantum key not added; no keys were changed")

func readUpstreamUpgradeConfirmation(input io.Reader, output io.Writer) error {
	if _, err := fmt.Fprint(output, "\nYour existing key keeps its socket. Add the post-quantum key above on the same socket path with -pq appended? [y/N]: "); err != nil {
		return err
	}
	answer, err := bufio.NewReaderSize(input, 64).ReadString('\n')
	if err != nil {
		return errUpstreamUpgradeDeclined
	}
	switch strings.TrimSpace(answer) {
	case "y", "Y", "yes":
		return nil
	}
	return errUpstreamUpgradeDeclined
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

func readUnverifiedPre53Confirmation(input io.Reader, output io.Writer, slots []slotConfig, hasConfigFile bool) error {
	names := make([]string, len(slots))
	for i, sc := range slots {
		names[i] = slotDisplayName(sc)
	}
	slotNames := strings.Join(names, ", ")

	if _, err := fmt.Fprint(output, "💥 You've got a YubiKey with firmware below 5.3 that has a management key set. We suspect you've previously used PIV for something other than yubikey-agent!\n"+
		"If you've previously generated keys and imported them into your YubiKey, it's impossible for us to identify them automatically.\n"+
		"If you have done so, we may interpret the slot as 'empty' when in fact it contains key material. Keys generated on-YubiKey are identifiable automatically and will be flagged correctly.\n\n"); err != nil {
		return err
	}
	var err error
	if hasConfigFile {
		_, err = fmt.Fprintf(output, "You've given us a config, which will have us generating keys in slots %s. Are you certain these slots are safe? Type yes im sure in all caps with no spaces to confirm: ", slotNames)
	} else {
		_, err = fmt.Fprintf(output, "We're running without a config. Slot %s looks like it's free - are you certain there is no imported key present in the slot? Type yes im sure in all caps with no spaces to confirm: ", slotNames)
	}
	if err != nil {
		return err
	}
	answer, err := bufio.NewReaderSize(input, 64).ReadSlice('\n')
	if err != nil || !bytes.Equal(answer, []byte("YESIMSURE\n")) {
		return errors.New("setup not confirmed; no keys were changed")
	}
	return nil
}
