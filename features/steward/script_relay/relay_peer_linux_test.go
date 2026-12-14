// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build linux

package scriptrelay

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseProcStat reads the parent id and start time from /proc/<pid>/stat
// text whose command name contains spaces and parentheses, and refuses
// truncated or malformed text.
func TestParseProcStat(t *testing.T) {
	line := "4242 (a) (b c)) S 77 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 200 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0\n"
	info, err := parseProcStat([]byte(line))
	require.NoError(t, err)
	assert.Equal(t, 77, info.ppid)
	assert.Equal(t, uint64(987654), info.start)

	for _, bad := range []string{
		"",
		"4242 no-parens S 77",
		"4242 (x) S 77 1 2 3",
		"4242 (x) S notanumber 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000",
		"4242 (x) S 77 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 -5 1000",
	} {
		_, err := parseProcStat([]byte(bad))
		assert.Error(t, err, "%q", bad)
	}
}
