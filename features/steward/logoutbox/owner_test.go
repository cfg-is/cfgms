// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The log of one owner is never given to another one.
func TestAnotherOwnerStartsAnew(t *testing.T) {
	dir := t.TempDir()
	w, r := openW(t, dir, small), openR(t, dir)
	appendRange(t, w, 1, 3)
	require.NoError(t, r.Bind("a"), "a store without an owner is taken as it is")
	require.NoError(t, r.Bind("a"))
	items, err := next(r, 1)
	require.NoError(t, err)
	require.NoError(t, r.Commit(items[0]))

	r = openR(t, dir)
	require.NoError(t, r.Bind("a"))
	items, err = next(r, 1)
	require.NoError(t, err)
	assert.Equal(t, "m2", label(items[0]), "the same owner goes on")

	w.Skip(2)
	r = openR(t, dir)
	require.ErrorIs(t, r.Bind("b"), ErrDiscarded)
	require.NoError(t, r.Bind("b"))
	assert.Empty(t, drain(t, r), "neither entries nor gaps of the earlier owner")
	appendRange(t, w, 6, 6)
	r = openR(t, dir)
	require.NoError(t, r.Bind("b"))
	assert.Equal(t, []string{"m6"}, drain(t, r))
	require.NoError(t, r.Bind("a"), "nothing was left to discard")
	assert.Error(t, r.Bind(""))
}

func TestBindTakesEffectWhenItCannotBeStored(t *testing.T) {
	dir := t.TempDir()
	w, r := openW(t, dir, small), openR(t, dir)
	appendRange(t, w, 1, 2)
	require.NoError(t, r.Bind("a"))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, tempName, "held"), 0o700))

	r = openR(t, dir)
	err := r.Bind("b")
	require.ErrorIs(t, err, ErrDiscarded)
	require.NotErrorIs(t, r.Bind("b"), ErrDiscarded)
	require.Error(t, r.Bind("b"), "it is still not stored")
	appendRange(t, w, 3, 3)
	items, err := next(r, 5)
	require.NoError(t, err)
	require.Len(t, items, 1)
	assert.Equal(t, "m3", label(items[0]))

	require.NoError(t, os.RemoveAll(filepath.Join(dir, tempName)))
	require.NoError(t, r.Bind("b"))
	r = openR(t, dir)
	require.NoError(t, r.Bind("b"))
	assert.Equal(t, []string{"m3"}, drain(t, r))
}

func TestBindReadOnlyWritesNothing(t *testing.T) {
	dir := t.TempDir()
	w := openW(t, dir, small)
	appendRange(t, w, 1, 1)
	require.NoError(t, openR(t, dir).Bind("a"))
	names := func() (out []string) {
		list, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, e := range list {
			data, err := os.ReadFile(filepath.Join(dir, e.Name()))
			require.NoError(t, err)
			out = append(out, e.Name()+string(data))
		}
		return out
	}
	before := names()
	r, err := OpenReader(dir, ReaderOptions{ReadOnly: true})
	require.NoError(t, err)
	require.ErrorIs(t, r.Bind("b"), ErrDiscarded)
	require.NoError(t, r.Bind("b"))
	assert.Empty(t, drain(t, r))
	assert.Equal(t, before, names())
}

// An owner file that says nothing may stand for anyone.
func TestUnreadableOwnerIsAnotherOwner(t *testing.T) {
	for _, content := range []string{"", "{{", `{"owner":""}`} {
		dir := t.TempDir()
		appendRange(t, openW(t, dir, small), 1, 1)
		require.NoError(t, os.WriteFile(filepath.Join(dir, ownerName), []byte(content), 0o600))
		r := openR(t, dir)
		require.ErrorIs(t, r.Bind("a"), ErrDiscarded)
		assert.Empty(t, drain(t, r))
	}
}

func TestMemoryBind(t *testing.T) {
	m := NewMemory(0)
	appendRange(t, m, 1, 2)
	require.NoError(t, m.Bind("a"))
	items, err := next(m, 1)
	require.NoError(t, err)
	assert.Equal(t, "m1", label(items[0]))
	require.ErrorIs(t, m.Bind("b"), ErrDiscarded)
	require.NoError(t, m.Bind("b"))
	assert.False(t, m.Pending())
	appendRange(t, m, 3, 3)
	assert.Equal(t, []string{"m3"}, drain(t, m))
	assert.Error(t, m.Bind(""))
}
