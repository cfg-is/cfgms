// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package main

import (
	"os"
	"os/signal"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestBundle_PartOfADownloadIsNotCached breaks the write of the cache file off
// in the middle: the kernel lets this process write 100 bytes to a file.
func TestBundle_PartOfADownloadIsNotCached(t *testing.T) {
	r := newRelease(t)
	opts := r.options(t, "linux-amd64")
	require.Greater(t, len(r.files["osquery.deb"]), 100)

	signal.Ignore(unix.SIGXFSZ)
	defer signal.Reset(unix.SIGXFSZ)
	var old unix.Rlimit
	require.NoError(t, unix.Getrlimit(unix.RLIMIT_FSIZE, &old))
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 100, Max: old.Max}))
	err := r.build(opts)
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_FSIZE, &old))
	require.ErrorIs(t, err, unix.EFBIG)

	left, err := os.ReadDir(opts.cache)
	require.NoError(t, err)
	assert.Empty(t, left)
	r.stdin = newRelease(t).stdin
	assert.NoError(t, r.build(opts), "the next run must work")
}
