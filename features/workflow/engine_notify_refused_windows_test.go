// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package workflow

import (
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/windows"
)

// A refused connection on Windows carries WSAECONNREFUSED, not syscall.ECONNREFUSED.
func TestClassifyNotifyCause_WinsockRefused(t *testing.T) {
	err := &net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connectex", Err: windows.WSAECONNREFUSED}}
	assert.Equal(t, "connection refused", classifyNotifyCause(err))
}
