// Copyright 2020 Google LLC
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file or at
// https://developers.google.com/open-source/licenses/bsd

package agent

import (
	"errors"
	"fmt"
	"io"
	"log"

	"github.com/go-piv/piv-go/v2/piv"
)

func isPINBlocked(err error) bool {
	var authErr piv.AuthErr
	return errors.As(err, &authErr) && authErr.Retries == 0
}

func isYKPINBlocked(yk interface{ Retries() (int, error) }) bool {
	retries, err := yk.Retries()
	return err == nil && retries == 0
}

func pinLockoutInstructions() string {
	return `The YubiKey PIV PIN is blocked (0 retries remaining).

If yubikey-agent is running, release its card lock first with:
  killall -HUP yubikey-agent
or:
  ssh-add -D
Then unblock the PIN using the PUK:
  ykman piv access unblock-pin
The command yubikey-agent -setup initially sets the PUK to the same value as the PIN.

If all PUK attempts are also exhausted, the keys on the YubiKey are
permanently irrecoverable. Reset the PIV applet (this erases all PIV keys):
  yubikey-agent -setup -really-delete-all-piv-keys
Then provision new keys:
  yubikey-agent -setup`
}

func logPINLockout() {
	log.Print(pinLockoutInstructions())
}

func printPINLockout(w io.Writer) {
	fmt.Fprintln(w, pinLockoutInstructions())
}
