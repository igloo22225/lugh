// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !linux

package main

// There is no portable equivalent of Linux's dump protection.
func protectPQMemory() {}
