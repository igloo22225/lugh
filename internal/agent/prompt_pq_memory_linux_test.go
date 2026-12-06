// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwapReachable(t *testing.T) {
	const header = "Filename Type Size Used Priority\n"
	const active = header + "/swapfile file 1024 0 -2\n"
	const leaf = "0::/user/session\n"

	tests := []struct {
		name   string
		swaps  string
		cgroup string
		limits map[string]string
		dirs   []string
		want   bool
	}{
		{name: "no swap", swaps: header},
		{name: "header without newline", swaps: strings.TrimSuffix(header, "\n")},
		{name: "active without limit", swaps: active, cgroup: leaf, want: true},
		{name: "active without final newline", swaps: strings.TrimSuffix(active, "\n"), cgroup: leaf, want: true},
		{name: "leaf limit", swaps: active, cgroup: leaf, limits: map[string]string{"user/session": "0\n"}},
		{name: "ancestor limit", swaps: active, cgroup: leaf, limits: map[string]string{"user/session": "max\n", "user": "0\n"}},
		{name: "root cgroup limit", swaps: active, cgroup: "0::/\n", limits: map[string]string{"": "0\n"}},
		{name: "root ancestor limit", swaps: active, cgroup: leaf, limits: map[string]string{"user/session": "max\n", "user": "max\n", "": "0\n"}},
		{name: "all unlimited", swaps: active, cgroup: leaf, limits: map[string]string{"user/session": "max\n", "user": "max\n", "": "max\n"}, want: true},
		{name: "nonzero limit", swaps: active, cgroup: leaf, limits: map[string]string{"user/session": "4096\n"}, want: true},
		{name: "cgroup v1 only", swaps: active, cgroup: "2:memory:/user/session\n", limits: map[string]string{"": "0\n"}, want: true},
		{name: "hybrid cgroups", swaps: active, cgroup: "2:memory:/other\n" + leaf, limits: map[string]string{"user/session": "0\n"}},
		{name: "missing cgroup file", swaps: active, want: true},
		{name: "unreadable cgroup file", swaps: active, dirs: []string{"proc/self/cgroup"}, want: true},
		{name: "missing leaf limit with protected ancestor", swaps: active, cgroup: leaf, limits: map[string]string{"user": "0\n"}},
		{name: "unreadable leaf limit", swaps: active, cgroup: leaf, dirs: []string{"sys/fs/cgroup/user/session/memory.swap.max"}, want: true},
		{name: "unreadable leaf with protected ancestor", swaps: active, cgroup: leaf, dirs: []string{"sys/fs/cgroup/user/session/memory.swap.max"}, limits: map[string]string{"user": "0\n"}},
		{name: "missing swaps file", cgroup: leaf, want: true},
		{name: "unreadable swaps file", cgroup: leaf, dirs: []string{"proc/swaps"}, want: true},
		{name: "unreadable swaps with protected cgroup", cgroup: leaf, dirs: []string{"proc/swaps"}, limits: map[string]string{"user/session": "0\n"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for _, dir := range tt.dirs {
				if err := os.MkdirAll(filepath.Join(root, dir), 0755); err != nil {
					t.Fatal(err)
				}
			}
			writeFile := func(name, content string) {
				t.Helper()
				if content == "" {
					return
				}
				name = filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, []byte(content), 0644); err != nil {
					t.Fatal(err)
				}
			}
			writeFile("proc/swaps", tt.swaps)
			writeFile("proc/self/cgroup", tt.cgroup)
			for dir, limit := range tt.limits {
				writeFile(filepath.Join("sys/fs/cgroup", dir, "memory.swap.max"), limit)
			}
			if got := swapReachable(root); got != tt.want {
				t.Errorf("swapReachable() = %v, want %v", got, tt.want)
			}
		})
	}
}
