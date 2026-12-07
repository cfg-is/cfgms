// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package scriptrelay

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRelayPipeName verifies the pipe name carries the sanitized execution ID and
// an unpredictable 16-hex-character suffix.
func TestRelayPipeName(t *testing.T) {
	re := regexp.MustCompile(`^\\\\\.\\pipe\\cfgms-exec_1_x-[0-9a-f]{16}$`)
	a, err := relayPipeName(`exec\1/x`)
	require.NoError(t, err)
	b, err := relayPipeName(`exec\1/x`)
	require.NoError(t, err)
	assert.Regexp(t, re, a)
	assert.Regexp(t, re, b)
	assert.NotEqual(t, a, b, "two pipes for the same execution must not share a name")
}
