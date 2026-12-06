// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package agent

import (
	"bytes"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var errPQSwap = errors.New("swap is active and this process may be swapped out")

// protectPQMemory is best-effort: either control may be unavailable in a
// restricted environment. Do this before reading or generating PQ secrets.
// It reports when PQ secrets may be written to swap.
func protectPQMemory() error {
	_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	if swapReachable("/") {
		return errPQSwap
	}
	return nil
}

// swapReachable reports whether this process may be swapped out, treating
// unreadable files conservatively. root is "/" except in tests.
func swapReachable(root string) bool {
	if swaps, err := os.ReadFile(filepath.Join(root, "proc/swaps")); err == nil {
		_, devices, _ := bytes.Cut(swaps, []byte("\n"))
		if len(bytes.TrimSpace(devices)) == 0 {
			return false
		}
	}

	cgroups, err := os.ReadFile(filepath.Join(root, "proc/self/cgroup"))
	if err != nil {
		return true
	}
	for line := range strings.Lines(string(cgroups)) {
		rel, ok := strings.CutPrefix(strings.TrimSpace(line), "0::")
		if !ok {
			continue
		}
		for dir := path.Clean("/" + rel); ; dir = path.Dir(dir) {
			limit, err := os.ReadFile(filepath.Join(root, "sys/fs/cgroup", strings.TrimPrefix(dir, "/"), "memory.swap.max"))
			if err == nil && strings.TrimSpace(string(limit)) == "0" {
				return false
			}
			if dir == "/" {
				break
			}
		}
		break
	}
	return true
}
