// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !unix

package main

// There is no portable core dump protection on non-Unix systems.
func protectPQMemory() error { return nil }
