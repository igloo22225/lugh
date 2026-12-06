// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package agent

import "golang.org/x/sys/unix"

// protectPQMemory is best-effort. PT_DENY_ATTACH stops ptrace-based debuggers
// from attaching (and exits the process if one already is); it does not stop
// task_for_pid, which the hardened-runtime signature from make blocks. macOS
// encrypts swap, so there is nothing to report.
// Do this before reading or generating PQ secrets.
func protectPQMemory() error {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	_ = unix.PtraceDenyAttach()
	return nil
}
