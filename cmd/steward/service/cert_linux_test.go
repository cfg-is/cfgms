// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package service

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// limitedWriteEnv holds the target path in the child process of
// TestWriteCACertKeepsTheFileWhenTheWriteFails.
const limitedWriteEnv = "CFGMS_TEST_LIMITED_CA_WRITE"

// TestWriteCACertKeepsTheFileWhenTheWriteFails breaks the write off in the middle:
// the kernel lets a child process write 100 bytes to a file. The limit counts for a
// whole process, so the test process itself does not take it.
func TestWriteCACertKeepsTheFileWhenTheWriteFails(t *testing.T) {
	next, _ := generateTestCACert(t)
	require.Greater(t, len(next), 100)
	if destPath := os.Getenv(limitedWriteEnv); destPath != "" {
		signal.Ignore(unix.SIGXFSZ)
		require.NoError(t, unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 100, Max: 100}))
		require.ErrorIs(t, writeCACert(next, destPath), unix.EFBIG)
		return
	}

	destPath := filepath.Join(t.TempDir(), "controller-ca.crt")
	present, _ := generateTestCACert(t)
	require.NoError(t, writeCACert(present, destPath))

	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	child.Env = append(os.Environ(), limitedWriteEnv+"="+destPath)
	out, err := child.CombinedOutput()
	require.NoError(t, err, "%s", out)
	require.Contains(t, string(out), "--- PASS: "+t.Name())

	requireOnlyCACert(t, destPath, present)
	require.NoError(t, writeCACert(next, destPath))
	requireOnlyCACert(t, destPath, next)
}

func TestWriteCACertModeDoesNotDependOnTheUmask(t *testing.T) {
	old := unix.Umask(0o077)
	defer unix.Umask(old)
	destPath := filepath.Join(t.TempDir(), "controller-ca.crt")
	certPEM, _ := generateTestCACert(t)
	require.NoError(t, writeCACert(certPEM, destPath))
	info, err := os.Stat(destPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o444), info.Mode().Perm())
}
