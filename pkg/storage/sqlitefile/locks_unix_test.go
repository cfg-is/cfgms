//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import (
	"database/sql"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readerDBEnv names the database file that TestReaderProcess reads.
const readerDBEnv = "SQLITEFILE_TEST_READER_DB"

// TestReaderProcess is the second process of the tests below. It reads the file with the
// plain driver, as a program that is not part of CFGMS does, and then once more in exclusive
// locking mode. The second read is the one that shows a missing lock. A SQLite before
// version 3.51 deletes the log when it closes the file and finds no lock of another process
// on it. Later versions, such as the one in the driver, also look for a lock on the -shm
// file and keep the log if there is one. A connection in exclusive locking mode has no -shm
// file, so there the driver does what the older versions do.
func TestReaderProcess(t *testing.T) {
	path := os.Getenv(readerDBEnv)
	if path == "" {
		return // an ordinary test run; readInOtherProcess starts it with the variable set
	}
	var n int
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	require.NoError(t, db.QueryRow("SELECT count(*) FROM t").Scan(&n))
	require.Positive(t, n)
	require.NoError(t, db.Close())

	db, err = sql.Open("sqlite", path+"?_pragma=locking_mode(EXCLUSIVE)")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	var mode string
	require.NoError(t, db.QueryRow("PRAGMA locking_mode").Scan(&mode))
	require.Equal(t, "exclusive", mode)
	// With the locks in place this read is refused. Without them it succeeds, and what it
	// does to the log is for the first process to see.
	if err := db.QueryRow("SELECT count(*) FROM t").Scan(&n); err != nil {
		require.ErrorContains(t, err, "SQLITE_BUSY")
	}
	require.NoError(t, db.Close())
	t.Log(readerDone + path)
}

// readerDone is what TestReaderProcess prints, with the path, after both reads.
const readerDone = "both reads done: "

// readInOtherProcess runs TestReaderProcess on path in a new process and waits for its end.
func readInOtherProcess(t *testing.T, path string) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(testCtx(t), exe, "-test.run=^TestReaderProcess$", "-test.v") // #nosec G204 -- this test binary
	cmd.Env = append(os.Environ(), readerDBEnv+"="+path)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	require.Contains(t, string(out), readerDone+path)
}

// openWAL opens path as the controller's stores do, in WAL mode.
func openWAL(t *testing.T, path string) *sql.DB {
	t.Helper()
	return openForTest(t, path+"?_pragma=journal_mode(WAL)")
}

func countRows(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	require.NoError(t, db.QueryRowContext(testCtx(t), "SELECT count(*) FROM t").Scan(&n))
	return n
}

func TestOpen_TwoPoolsKeepTheLogWhenAnotherProcessReads(t *testing.T) {
	ctx := testCtx(t)
	path := filepath.Join(t.TempDir(), "two.db")
	first := openWAL(t, path)
	_, err := first.ExecContext(ctx, "CREATE TABLE t (id INTEGER); INSERT INTO t VALUES (1)")
	require.NoError(t, err)
	second := openWAL(t, path)
	require.Equal(t, 1, countRows(t, second))
	before, err := os.Stat(path + "-wal")
	require.NoError(t, err)

	readInOtherProcess(t, path)

	after, err := os.Stat(path + "-wal")
	require.NoError(t, err, "the other process deleted the log of the open pools")
	assert.True(t, os.SameFile(before, after), "the log is no longer the file the pools write to")
	_, err = first.ExecContext(ctx, "INSERT INTO t VALUES (2)")
	require.NoError(t, err)
	require.NoError(t, first.Close())
	require.NoError(t, second.Close())
	assert.Equal(t, 2, countRows(t, openWAL(t, path)), "a write that was reported as done is lost")
}

func TestPrepare_KeepsTheLocksOfAnOpenPool(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "open.db")
	link := filepath.Join(dir, "link.db")
	require.NoError(t, os.Symlink(path, link))
	db := openWAL(t, path)
	_, err := db.ExecContext(testCtx(t), "CREATE TABLE t (id INTEGER); INSERT INTO t VALUES (1)")
	require.NoError(t, err)

	for _, name := range []string{path, "file:" + path, link} {
		require.NoError(t, Prepare(name))
		readInOtherProcess(t, path)
		require.FileExists(t, path+"-wal", "Prepare(%s) dropped the locks of the pool", name)
	}
}

// A caller opens its pool as soon as Prepare returns, so Prepare must not return, nor create
// the file, while another caller may still have to close the handle that created it.
func TestPrepare_WaitsForAnotherCallerThatCreates(t *testing.T) {
	dir := t.TempDir()
	existing, missing := filepath.Join(dir, "existing.db"), filepath.Join(dir, "missing.db")
	require.NoError(t, Prepare(existing))
	for _, path := range []string{existing, missing} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			done := make(chan error, 1)
			createMu.Lock()
			go func() { done <- Prepare(path) }()
			select {
			case err := <-done:
				t.Errorf("Prepare did not wait; it returned %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			assert.NoFileExists(t, missing)
			createMu.Unlock()
			if !t.Failed() {
				require.NoError(t, <-done)
			}
			assert.FileExists(t, path)
		})
	}
}

func TestPrepare_ConcurrentCallersCreateOwnerOnly(t *testing.T) {
	setUmask022(t)
	path := filepath.Join(t.TempDir(), "new.db")
	var errs [2]error
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			<-start
			errs[i] = Prepare(path)
		})
	}
	close(start)
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	requireMode0600(t, path)
}

func TestPrepare_LinkToNoFileCreatesItsTargetOwnerOnly(t *testing.T) {
	setUmask022(t)
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "data"), 0o700))
	link := filepath.Join(dir, "link.db")
	require.NoError(t, os.Symlink("hop.db", link))
	require.NoError(t, os.Symlink(filepath.Join("data", "real.db"), filepath.Join(dir, "hop.db")))

	require.NoError(t, Prepare(link))
	requireMode0600(t, filepath.Join(dir, "data", "real.db"))

	db := openForTest(t, link)
	_, err := db.ExecContext(testCtx(t), "CREATE TABLE t (id INTEGER)")
	require.NoError(t, err)
	requireMode0600(t, filepath.Join(dir, "data", "real.db"))
}

func TestOpen_DirectoryInPlaceOfTheFileIsAnError(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	require.Error(t, err)
	assert.Nil(t, db)
	// A caller that opens its pool itself gets the error before that.
	require.ErrorIs(t, Prepare(dir), syscall.EISDIR)
}

// SQLite opens a file it may not write read-only and reports no error, so the refusal has
// to come from Prepare.
func TestOpen_FileWithoutPermissionIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may read and write every file")
	}
	for _, mode := range []fs.FileMode{0o000, 0o200, 0o400} {
		t.Run(mode.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "denied.db")
			db := openForTest(t, path)
			_, err := db.ExecContext(testCtx(t), "CREATE TABLE t (id INTEGER)")
			require.NoError(t, err)
			require.NoError(t, db.Close())
			require.NoError(t, os.Chmod(path, mode))

			db, err = Open(path)
			if db != nil {
				_ = db.Close()
			}
			require.ErrorIs(t, err, fs.ErrPermission)
		})
	}
}
