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

func logPINLockout() {
	log.Print(promptPINLockoutInstructions)
}

func printPINLockout(w io.Writer) {
	fmt.Fprintln(w, promptPINLockoutInstructions)
}
