// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMark(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "mark")
	m, err := OpenMark(dir)
	require.NoError(t, err)
	_, known := m.Loss()
	assert.False(t, known)

	from := time.Now().Add(-time.Hour).UTC()
	for _, want := range []Loss{
		{From: from, Owner: "steward-a"},
		{From: from, Until: from.Add(time.Minute), Owner: "steward-a"},
		{},
	} {
		require.NoError(t, m.Set(want))
		m, err = OpenMark(dir)
		require.NoError(t, err)
		got, known := m.Loss()
		assert.True(t, known)
		assert.Equal(t, want, got)
	}

	require.Error(t, m.Set(Loss{Owner: strings.Repeat("x", dropsBytes)}))
	_, known = m.Loss()
	assert.False(t, known, "a mark that is no longer true is removed")
}

// A mark that is damaged, or was planted, still says that there was one, and names no
// time that is still to come.
func TestMark_Unusable(t *testing.T) {
	future, err := encodeFixed(Loss{From: time.Now().Add(time.Hour), Until: time.Now().Add(2 * time.Hour)})
	require.NoError(t, err)
	for name, content := range map[string]string{
		"empty":     "",
		"in future": string(future),
		"torn":      strings.Replace(string(future), "from", "form", 1),
		"too large": string(future) + strings.Repeat("x", maxSmallBytes),
	} {
		t.Run(name, func(t *testing.T) {
			m, err := OpenMark(filepath.Join(t.TempDir(), "mark"))
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(filepath.Join(m.dir, markName), []byte(content), 0o600))
			before := time.Now()
			got, known := m.Loss()
			assert.True(t, known)
			assert.False(t, got.From.Before(before))
			assert.False(t, got.From.After(time.Now()))
			assert.True(t, got.Until.IsZero())
		})
	}
}

func TestOpenMark_RefusesAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mark")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	_, err := OpenMark(path)
	require.Error(t, err)
}
