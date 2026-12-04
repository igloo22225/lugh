// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import "golang.org/x/sys/unix"

// protectPQMemory is best-effort: either control may be unavailable in a
// restricted environment. Do this before reading or generating PQ secrets.
func protectPQMemory() {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
