// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package removal

import (
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fifo(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, syscall.Mkfifo(path, 0o600))
}

// Opening a FIFO blocks for ever, so a test that returns at all proves that
// none was opened.
func TestAFIFOWhereAFolderIsExpectedStays(t *testing.T) {
	base := t.TempDir()
	fifo(t, filepath.Join(base, "cfgms"))
	fifo(t, filepath.Join(base, "temp", "cfgms-relay-1"))
	matching := entry(base, "cfgms", KindMatching)
	matching.Names = regexp.MustCompile(".")
	holding := entry(base, "temp", KindMatching)
	holding.Names, holding.Holding = regexp.MustCompile("^cfgms-"), "api.sock"
	e := once(shared(base, "cfgms", KindEmptyDir), entry(base, "cfgms", KindEmptyDir), matching, holding)
	e.RetryFor = time.Minute

	require.NoError(t, e.Check())
	require.NoError(t, e.Run(StageData))

	assert.Empty(t, e.Notes())
	for _, rel := range []string{"cfgms", "temp/cfgms-relay-1"} {
		_, err := os.Lstat(filepath.Join(base, rel))
		assert.NoError(t, err)
	}
}

func TestAHangInASharedFolderIsCutOff(t *testing.T) {
	// A base that is a FIFO hangs the very first open, as a user's trick in a
	// shared folder could.
	base := filepath.Join(t.TempDir(), "hang")
	fifo(t, base)
	e := once(shared(base, "cfgms", KindTree))
	e.RetryFor = 100 * time.Millisecond //timing:justified -- the open never returns, so any bound ends it
	defer func() {
		// Lets the abandoned open return.
		w, err := os.OpenFile(base, os.O_WRONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // test FIFO
		if err == nil {
			_ = w.Close()
		}
	}()

	require.NoError(t, e.Run(StageData))

	require.Len(t, e.Notes(), 1)
	assert.Contains(t, e.Notes()[0], "did not finish in time")
}

func TestACraftedFileNameCannotForgeOutputLines(t *testing.T) {
	const crafted = "a\nCFGMS Steward removed"
	base, outside := t.TempDir(), t.TempDir()
	seed(t, base, []string{"/" + crafted + "/held"})
	seed(t, outside, []string{"/x"})
	symlink(t, outside, filepath.Join(base, "link\n"+crafted))

	// The first fails with the OS error, which names the file; the second is
	// refused as a link.
	for _, e := range []*Engine{
		once(entry(base, crafted, KindFile)),
		once(entry(base, "link\n"+crafted+"/x", KindFile)),
	} {
		err := e.Run(StageData)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "\n")
	}

	note := once(shared(base, crafted, KindFile))
	require.NoError(t, note.Run(StageData))
	require.Len(t, note.Notes(), 1)
	assert.NotContains(t, note.Notes()[0], "\n")
}
