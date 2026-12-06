// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package workflow

import (
	"errors"
	"syscall"

	"golang.org/x/sys/windows"
)

// isConnectionRefused reports a connection the destination host actively refused.
// Winsock reports it as WSAECONNREFUSED, which on Windows is a different number from
// syscall.ECONNREFUSED (an invented value there that no system call returns).
func isConnectionRefused(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED) || errors.Is(err, syscall.ECONNREFUSED)
}
