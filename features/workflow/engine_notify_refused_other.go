// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build !windows

package workflow

import (
	"errors"
	"syscall"
)

// isConnectionRefused reports a connection the destination host actively refused.
func isConnectionRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}
