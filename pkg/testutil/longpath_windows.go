// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package testutil

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// LongTempDir is t.TempDir with 8.3 short names (RUNNER~1) expanded, so that a
// check of the path's text accepts what is below it.
func LongTempDir(t *testing.T) string {
	t.Helper()
	short, err := windows.UTF16FromString(t.TempDir())
	require.NoError(t, err)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(&short[0], &buf[0], uint32(len(buf)))
	require.NoError(t, err)
	return windows.UTF16ToString(buf[:n])
}
