// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Not built on Windows yet: the Windows launcher-guard mechanism (rename-aside
// move, guard start and log, trusted-directory check) lands in its own slice,
// which enables these tests there.

//go:build !windows

package launcherupdate

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenGuardLog_AppendsAndNeverCreatesLaunchersDir(t *testing.T) {
	p := Paths{Root: filepath.Join(t.TempDir(), "root")}
	_, err := OpenGuardLog(p)
	require.Error(t, err, "no launchers directory: nothing to log")
	assert.NoDirExists(t, p.Dir())

	require.NoError(t, os.MkdirAll(p.Dir(), 0o755))
	require.NoError(t, os.WriteFile(GuardLogPath(p), []byte("last run\n"), 0o600))
	f, err := OpenGuardLog(p)
	require.NoError(t, err)
	_, err = io.WriteString(f, "this run\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	got, err := os.ReadFile(GuardLogPath(p))
	require.NoError(t, err)
	assert.Equal(t, "last run\nthis run\n", string(got), "each run appends")
	info, err := os.Stat(GuardLogPath(p))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// TestGuard_OpensLogFileAfterLockAndTrustCheck: the guard opens its log file
// only once it holds guard.lock and the launcher directories passed the trust
// check, writes a run header and then its log lines to it as well as to Log.
func TestGuard_OpensLogFileAfterLockAndTrustCheck(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	svc := &testService{}
	svc.onRestart = func(int) error {
		return WriteCommit(f.p, Commit{SHA256: f.pending.SHA256, Version: "v1.1.0", CommittedAt: time.Now()})
	}
	stderr := &lockedBuffer{}
	g := f.guard(svc, 10*time.Second, stderr)
	opened := 0
	g.OpenLog = func() (io.WriteCloser, error) {
		opened++
		held, err := guardLockHeld(context.Background(), f.p)
		require.NoError(t, err)
		assert.True(t, held, "the log is opened while the guard holds guard.lock")
		return OpenGuardLog(f.p)
	}
	state, err := g.Run(context.Background())
	require.NoError(t, err)
	require.Equal(t, StateCommitted, state)
	assert.Equal(t, 1, opened)

	got, err := os.ReadFile(GuardLogPath(f.p))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(got), "launcher-guard: run started "), string(got))
	assert.Contains(t, string(got), `launcher-guard: launcher "1.1.0" committed`)
	assert.Contains(t, stderr.String(), `launcher-guard: launcher "1.1.0" committed`, "stderr keeps the log")
}

func TestGuard_UntrustedDirOpensNoLogFile(t *testing.T) {
	f := newChangeFixture(t, time.Time{})
	require.NoError(t, os.RemoveAll(filepath.Join(f.p.Root, "versions")))
	g := f.guard(&testService{}, time.Second, &lockedBuffer{})
	g.OpenLog = func() (io.WriteCloser, error) {
		t.Error("the log file must not be opened before the trust check passed")
		return OpenGuardLog(f.p)
	}
	_, err := g.Run(context.Background())
	require.ErrorIs(t, err, ErrUntrustedDir)
}
