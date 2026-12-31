// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// Socket errors of a failed attempt, by reason. A Windows socket returns the
// Winsock number, which is not the syscall.E* value of the same name.
var (
	refusedErrnos     = []error{syscall.ECONNREFUSED, windows.WSAECONNREFUSED}
	unreachableErrnos = []error{
		syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.EADDRNOTAVAIL,
		windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.WSAEADDRNOTAVAIL,
	}
	blockedErrnos = []error{syscall.EPERM, syscall.EACCES, windows.WSAEACCES}
)
