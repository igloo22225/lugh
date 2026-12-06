// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build unix && !linux && !darwin

package agent

import "golang.org/x/sys/unix"

// protectPQMemory is best-effort on other Unix systems: setting the core limit
// may be unavailable. Do this before reading or generating PQ secrets.
func protectPQMemory() error {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	return nil
}
