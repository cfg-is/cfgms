// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMark(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "mark")
	m, err := OpenMark(dir)
	require.NoError(t, err)
	assert.True(t, m.Time().IsZero())
	require.NoError(t, m.Clear(), "nothing to clear")

	at := time.Now().Add(-time.Hour).UTC()
	require.NoError(t, m.Set(at.Add(-time.Hour)))
	require.NoError(t, m.Set(at))
	m, err = OpenMark(dir)
	require.NoError(t, err)
	assert.True(t, at.Equal(m.Time()))

	require.NoError(t, m.Clear())
	assert.True(t, m.Time().IsZero())
}

// A mark that is damaged, or was planted, still says that there was one.
func TestMark_UnusableIsNow(t *testing.T) {
	for name, content := range map[string]string{
		"empty":     "",
		"no time":   "{}",
		"in future": `{"time":"2999-01-01T00:00:00Z"}`,
		"too large": `{"time":"2026-01-01T00:00:00Z","x":"` + string(make([]byte, maxSmallBytes)) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			m, err := OpenMark(filepath.Join(t.TempDir(), "mark"))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(m.dir, markName), []byte(content), 0o600))
			before := time.Now()
			assert.False(t, m.Time().Before(before.Add(-time.Second)))
			assert.False(t, m.Time().After(time.Now()))
		})
	}
}

func TestOpenMark_RefusesAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mark")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	_, err := OpenMark(path)
	require.Error(t, err)
}
