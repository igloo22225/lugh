// Copyright 2026 lugh contributors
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

func confirmSetupReplacement() error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf(promptReplacementTerminalError, err)
	}
	defer tty.Close()
	return readSetupReplacementConfirmation(tty, tty)
}

func confirmNonPQGeneration(slots []slotConfig) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf(promptNonPQTerminalError, err)
	}
	defer tty.Close()
	return readNonPQConfirmation(tty, tty, slots)
}

func confirmUnverifiedPre53Slots(slots []slotConfig, hasConfigFile bool) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf(promptUnverifiedTerminalError, err)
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

var errUpstreamUpgradeDeclined = errors.New(promptUpstreamUpgradeDeclined)

func readUpstreamUpgradeConfirmation(input io.Reader, output io.Writer) error {
	if _, err := fmt.Fprint(output, promptUpstreamUpgradeQuestion); err != nil {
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
	if _, err := fmt.Fprintf(out, "\n%s\n", promptDestructiveWarningBorder); err != nil {
		return err
	}
	for _, line := range lines {
		if _, err := fmt.Fprintf(out, promptDestructiveWarningLine, line); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(out, "%s\n\n", promptDestructiveWarningBorder)
	return err
}

func readSetupReplacementConfirmation(input io.Reader, output io.Writer) error {
	if err := printDestructiveWarning(output,
		promptReplacementWarningTitle,
		promptReplacementWarningListed,
		promptReplacementWarningKept,
		promptReplacementWarningAccess,
		promptReplacementWarningCiphertext); err != nil {
		return err
	}
	if _, err := fmt.Fprint(output,
		promptReplacementQuestion); err != nil {
		return err
	}
	answer, err := bufio.NewReaderSize(input, 64).ReadSlice('\n')
	if err != nil || !bytes.Equal(answer, []byte("YESIMSUREIWANTTOWIPEKEYS\n")) {
		return errors.New(promptReplacementNotConfirmed)
	}
	return nil
}

func readNonPQConfirmation(input io.Reader, output io.Writer, slots []slotConfig) error {
	if err := printDestructiveWarning(output,
		promptNonPQWarningTitle,
		promptNonPQWarningNoPQ,
		promptNonPQWarningCompat,
		promptNonPQWarningCompat2); err != nil {
		return err
	}
	names := make([]string, len(slots))
	for i, sc := range slots {
		names[i] = slotDisplayName(sc)
	}
	slotNames := strings.Join(names, ", ")
	if _, err := fmt.Fprintf(output, promptNonPQQuestion, slotNames); err != nil {
		return err
	}
	answer, err := bufio.NewReaderSize(input, 64).ReadSlice('\n')
	if err != nil || !bytes.Equal(answer, []byte("YESNONPQ\n")) {
		return errors.New(promptNonPQNotConfirmed)
	}
	return nil
}

func readUnverifiedPre53Confirmation(input io.Reader, output io.Writer, slots []slotConfig, hasConfigFile bool) error {
	names := make([]string, len(slots))
	for i, sc := range slots {
		names[i] = slotDisplayName(sc)
	}
	slotNames := strings.Join(names, ", ")

	if _, err := fmt.Fprint(output, promptUnverifiedWarning); err != nil {
		return err
	}
	var err error
	if hasConfigFile {
		_, err = fmt.Fprintf(output, promptUnverifiedWithConfigQuestion, slotNames)
	} else {
		_, err = fmt.Fprintf(output, promptUnverifiedWithoutConfigQuestion, slotNames)
	}
	if err != nil {
		return err
	}
	answer, err := bufio.NewReaderSize(input, 64).ReadSlice('\n')
	if err != nil || !bytes.Equal(answer, []byte("YESIMSURE\n")) {
		return errors.New(promptUnverifiedNotConfirmed)
	}
	return nil
}
