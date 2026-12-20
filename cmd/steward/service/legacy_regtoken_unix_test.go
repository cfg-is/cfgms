// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeDefinition writes content to name in a new temp directory with mode.
func writeDefinition(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), mode))
	require.NoError(t, os.Chmod(path, mode))
	return path
}

// dirNames lists the entries of dir.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestRewriteDefinitionFile_ReplacesTokenKeepingModeAndOwner(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o644} {
		path := writeDefinition(t, "cfgms-steward.service",
			floorSystemdUnit("--regtoken "+legacyTestToken+" --controller-url https://ctrl.example.com:8443"), mode)
		before, err := os.Stat(path)
		require.NoError(t, err)

		outcome, err := rewriteDefinitionFile(path, rewriteSystemdUnitLegacyToken)
		require.NoError(t, err)
		assert.Equal(t, LegacyTokenRemoved, outcome)

		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, floorSystemdUnit("--regtoken "+LegacyTokenPlaceholder+" --controller-url https://ctrl.example.com:8443"), string(data))
		after, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, mode, after.Mode().Perm(), "the mode is kept")
		assert.False(t, os.SameFile(before, after), "the file is replaced by rename, not rewritten in place")
		assert.Equal(t, []string{"cfgms-steward.service"}, dirNames(t, filepath.Dir(path)), "no temp file is left")
	}
}

func TestRewriteDefinitionFile_IdempotentAndUntouched(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		want    LegacyTokenOutcome
	}{
		"already placeholder": {floorSystemdUnit("--regtoken " + LegacyTokenPlaceholder), LegacyTokenAlreadyRemoved},
		"no pair":             {floorSystemdUnit("--regtoken-file /etc/cfgms/registration-token"), LegacyTokenNone},
		"unrecognized":        {floorSystemdUnit("--controller-url https://a --regtoken"), LegacyTokenUnrecognized},
	} {
		t.Run(name, func(t *testing.T) {
			path := writeDefinition(t, "unit", tc.content, 0o600)
			before, err := os.Stat(path)
			require.NoError(t, err)

			outcome, err := rewriteDefinitionFile(path, rewriteSystemdUnitLegacyToken)
			require.NoError(t, err)
			assert.Equal(t, tc.want, outcome)

			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after), "the file is not written")
			assert.Equal(t, before.ModTime(), after.ModTime())
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, tc.content, string(data))
		})
	}
}

func TestRewriteDefinitionFile_SecondRunWritesNothing(t *testing.T) {
	path := writeDefinition(t, "com.cfgms.steward.plist", floorLaunchdPlist("--regtoken "+legacyTestToken), 0o644)
	outcome, err := rewriteDefinitionFile(path, rewriteLaunchdPlistLegacyToken)
	require.NoError(t, err)
	require.Equal(t, LegacyTokenRemoved, outcome)
	first, err := os.Stat(path)
	require.NoError(t, err)

	outcome, err = rewriteDefinitionFile(path, rewriteLaunchdPlistLegacyToken)
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenAlreadyRemoved, outcome)
	second, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, os.SameFile(first, second))
	assert.Equal(t, os.FileMode(0o644), second.Mode().Perm())
}

func TestRewriteDefinitionFile_Missing(t *testing.T) {
	outcome, err := rewriteDefinitionFile(filepath.Join(t.TempDir(), "absent"), rewriteSystemdUnitLegacyToken)
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenNoDefinition, outcome)
}

func TestRewriteDefinitionFile_RefusesSymlink(t *testing.T) {
	target := writeDefinition(t, "target", floorSystemdUnit("--regtoken "+legacyTestToken), 0o600)
	link := filepath.Join(t.TempDir(), "unit")
	require.NoError(t, os.Symlink(target, link))

	_, err := rewriteDefinitionFile(link, rewriteSystemdUnitLegacyToken)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), legacyTestToken)
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Contains(t, string(data), legacyTestToken, "the symlink target is not rewritten")
}

// TestRewriteDefinitionFile_DefinitionReplacedDuringRewrite: a definition
// replaced between the read and the rename is not overwritten.
func TestRewriteDefinitionFile_DefinitionReplacedDuringRewrite(t *testing.T) {
	path := writeDefinition(t, "unit", floorSystemdUnit("--regtoken "+legacyTestToken), 0o600)
	replacement := floorSystemdUnit("--regtoken-file /etc/cfgms/registration-token")
	swap := func(content string) (string, LegacyTokenOutcome) {
		other := path + ".new"
		require.NoError(t, os.WriteFile(other, []byte(replacement), 0o600))
		require.NoError(t, os.Rename(other, path))
		return rewriteSystemdUnitLegacyToken(content)
	}

	_, err := rewriteDefinitionFile(path, swap)
	require.ErrorIs(t, err, errDefinitionChanged)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, replacement, string(data), "the replacement is kept")
	assert.Equal(t, []string{"unit"}, dirNames(t, filepath.Dir(path)), "no temp file is left")
}

// TestRewriteDefinitionFile_RemovesLeftoverTempFiles: temp files an earlier,
// interrupted rewrite left beside the definition are removed before the
// rewrite. Only regular files named exactly .<base>.*.tmp go; a symlink or
// directory with that name, and every other name, stays.
func TestRewriteDefinitionFile_RemovesLeftoverTempFiles(t *testing.T) {
	path := writeDefinition(t, "unit", floorSystemdUnit("--regtoken "+legacyTestToken), 0o600)
	dir := filepath.Dir(path)
	for _, name := range []string{".unit.123.tmp", ".unit.tmp", ".unit..tmp", ".other.1.tmp", "x.unit.1.tmp", ".unit.1.tmp.bak"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte("leftover"), 0o600))
	}
	target := writeDefinition(t, "target", "kept", 0o600)
	require.NoError(t, os.Symlink(target, filepath.Join(dir, ".unit.456.tmp")))
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".unit.789.tmp"), 0o700))

	outcome, err := rewriteDefinitionFile(path, rewriteSystemdUnitLegacyToken)
	require.NoError(t, err)
	assert.Equal(t, LegacyTokenRemoved, outcome)

	assert.ElementsMatch(t, []string{"unit", ".unit.tmp", ".other.1.tmp", "x.unit.1.tmp", ".unit.1.tmp.bak",
		".unit.456.tmp", ".unit.789.tmp"}, dirNames(t, dir))
	data, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "kept", string(data), "a symlink is never followed")
}
