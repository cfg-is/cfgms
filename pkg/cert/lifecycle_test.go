// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cert

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestManager creates a Manager backed by a temp directory.
func newTestManager(t *testing.T) *Manager {
	t.Helper()
	m, err := NewManager(&ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig: &CAConfig{
			Organization: "Test",
			Country:      "US",
			ValidityDays: 365,
		},
	})
	require.NoError(t, err)
	return m
}

// TestSigningCursorPersistence verifies that a cursor written with saveSigningCursor
// can be read back via loadSigningCursor with byte-identical field values.
func TestSigningCursorPersistence(t *testing.T) {
	dir := t.TempDir()

	retiredAt := time.Now().UTC().Truncate(time.Second).Add(-48 * time.Hour)
	cursor := &SigningCertCursor{
		CurrentSerial:     "current-serial-abc123",
		RotatingSerial:    "rotating-serial-def456",
		OverlapWindowDays: 30,
		RotatedAt:         time.Now().UTC().Truncate(time.Second).Add(-24 * time.Hour),
		RetiredAt:         &retiredAt,
	}

	require.NoError(t, saveSigningCursor(dir, cursor))

	loaded, err := loadSigningCursor(dir)
	require.NoError(t, err)
	require.NotNil(t, loaded)

	assert.Equal(t, cursor.CurrentSerial, loaded.CurrentSerial)
	assert.Equal(t, cursor.RotatingSerial, loaded.RotatingSerial)
	assert.Equal(t, cursor.OverlapWindowDays, loaded.OverlapWindowDays)
	assert.True(t, cursor.RotatedAt.Equal(loaded.RotatedAt), "RotatedAt mismatch: %v vs %v", cursor.RotatedAt, loaded.RotatedAt)
	require.NotNil(t, loaded.RetiredAt)
	assert.True(t, cursor.RetiredAt.Equal(*loaded.RetiredAt), "RetiredAt mismatch: %v vs %v", *cursor.RetiredAt, *loaded.RetiredAt)
}

// TestSigningCursorPersistence_NilRetiredAt verifies cursor round-trip when RetiredAt is nil.
func TestSigningCursorPersistence_NilRetiredAt(t *testing.T) {
	dir := t.TempDir()

	cursor := &SigningCertCursor{
		CurrentSerial:     "current-serial-xyz",
		OverlapWindowDays: 30,
		RotatedAt:         time.Now().UTC().Truncate(time.Second),
	}

	require.NoError(t, saveSigningCursor(dir, cursor))

	loaded, err := loadSigningCursor(dir)
	require.NoError(t, err)
	require.NotNil(t, loaded)

	assert.Equal(t, cursor.CurrentSerial, loaded.CurrentSerial)
	assert.Empty(t, loaded.RotatingSerial)
	assert.Nil(t, loaded.RetiredAt)
}

// TestLoadSigningCursor_MissingFile verifies that a missing cursor file returns nil, nil.
func TestLoadSigningCursor_MissingFile(t *testing.T) {
	dir := t.TempDir()

	cursor, err := loadSigningCursor(dir)
	require.NoError(t, err)
	assert.Nil(t, cursor)
}

// TestLoadSigningCursor_CorruptFile verifies that a malformed cursor file returns an error.
func TestLoadSigningCursor_CorruptFile(t *testing.T) {
	dir := t.TempDir()

	// Write unparseable JSON to the cursor file
	cursorPath := dir + "/signing-cursor.json"
	require.NoError(t, os.WriteFile(cursorPath, []byte("{not valid json"), 0600))

	cursor, err := loadSigningCursor(dir)
	require.Error(t, err)
	assert.Nil(t, cursor)
	assert.Contains(t, err.Error(), "failed to parse signing cursor")
}

// TestSaveSigningCursor_RemovesStagingFileWhenReplaceFails verifies that a
// failed replace returns an error, leaves no staging file behind and does not
// touch what is at the cursor path. A non-empty directory at the cursor path
// makes the replace fail on every platform.
func TestSaveSigningCursor_RemovesStagingFileWhenReplaceFails(t *testing.T) {
	dir := t.TempDir()
	cursorPath := filepath.Join(dir, signingCursorFileName)
	require.NoError(t, os.Mkdir(cursorPath, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(cursorPath, "keep"), []byte("x"), 0600))

	err := saveSigningCursor(dir, &SigningCertCursor{CurrentSerial: "serial-1", OverlapWindowDays: 1})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to finalize signing cursor")

	_, statErr := os.Stat(cursorPath + ".tmp")
	assert.True(t, errors.Is(statErr, os.ErrNotExist), "staging file must be removed, stat err: %v", statErr)
	info, statErr := os.Stat(cursorPath)
	require.NoError(t, statErr)
	assert.True(t, info.IsDir(), "the existing entry at the cursor path must be left as it was")
}

// TestSigningCursor_ReadWhileReplaced runs readers of the cursor against a
// writer that keeps replacing it, in one directory. Every read must succeed
// and return a whole cursor that the writer wrote. This is the
// read-without-lock / replace pair that LoadCursor and the store's write paths
// form; on Windows a plain read and rename of the same file fail with a
// sharing violation.
//
// The first cursor is written before the readers start, so no read can be
// spent on a missing file, and the writer keeps replacing until every reader
// has made all of its reads: every read overlaps the replace loop.
func TestSigningCursor_ReadWhileReplaced(t *testing.T) {
	const (
		readers    = 4
		iterations = 500
	)
	dir := t.TempDir()
	rotatedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	// cursorFor builds write i. Every field is derived from i, so a reader
	// can check that all fields of what it read belong to one write.
	cursorFor := func(i int64) *SigningCertCursor {
		return &SigningCertCursor{
			CurrentSerial:     fmt.Sprintf("serial-%d", i),
			RotatingSerial:    fmt.Sprintf("rotating-%d", i),
			OverlapWindowDays: int(i) + 1,
			RotatedAt:         rotatedAt.Add(time.Duration(i) * time.Second),
		}
	}

	require.NoError(t, saveSigningCursor(dir, cursorFor(0)))

	// lastStarted is the highest write index the writer has begun; a reader
	// may only see indexes up to it.
	var lastStarted atomic.Int64
	var readersLeft atomic.Int32
	readersLeft.Store(readers)
	start := make(chan struct{})
	writerErr := make(chan error, 1)
	readerErrs := make(chan error, readers)
	var wg sync.WaitGroup
	var writes int64

	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for i := int64(1); i <= iterations || readersLeft.Load() > 0; i++ {
			lastStarted.Store(i)
			if err := saveSigningCursor(dir, cursorFor(i)); err != nil {
				writerErr <- fmt.Errorf("write %d: %w", i, err)
				return
			}
			writes = i
		}
	}()

	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			defer readersLeft.Add(-1)
			<-start
			for n := 0; n < iterations; n++ {
				got, err := loadSigningCursor(dir)
				if err != nil {
					readerErrs <- fmt.Errorf("reader %d read %d: %w", r, n, err)
					return
				}
				if got == nil {
					readerErrs <- fmt.Errorf("reader %d read %d: nil cursor after the first write", r, n)
					return
				}
				var i int64
				if _, err := fmt.Sscanf(got.CurrentSerial, "serial-%d", &i); err != nil || i < 0 || i > lastStarted.Load() {
					readerErrs <- fmt.Errorf("reader %d read %d: CurrentSerial %q was never written", r, n, got.CurrentSerial)
					return
				}
				want := cursorFor(i)
				if got.RotatingSerial != want.RotatingSerial || got.OverlapWindowDays != want.OverlapWindowDays ||
					!got.RotatedAt.Equal(want.RotatedAt) || got.RetiredAt != nil {
					readerErrs <- fmt.Errorf("reader %d read %d: cursor mixes writes: %+v", r, n, *got)
					return
				}
			}
		}(r)
	}

	close(start)
	wg.Wait()
	close(writerErr)
	close(readerErrs)

	for err := range writerErr {
		t.Error(err)
	}
	for err := range readerErrs {
		t.Error(err)
	}
	require.False(t, t.Failed())
	require.GreaterOrEqual(t, writes, int64(iterations), "the writer must replace the cursor at least %d times", iterations)

	final, err := loadSigningCursor(dir)
	require.NoError(t, err)
	require.NotNil(t, final)
	assert.Equal(t, cursorFor(writes).CurrentSerial, final.CurrentSerial)
}

// TestTransitionSigningCursor_FirstTransition verifies that the first transition (no existing
// cursor) sets CurrentSerial and leaves RotatingSerial empty.
func TestTransitionSigningCursor_FirstTransition(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	require.NoError(t, transitionSigningCursor(store, dir, "serial-v1", 30))

	cursor, err := loadSigningCursor(dir)
	require.NoError(t, err)
	require.NotNil(t, cursor)

	assert.Equal(t, "serial-v1", cursor.CurrentSerial)
	assert.Empty(t, cursor.RotatingSerial)
	assert.Equal(t, 30, cursor.OverlapWindowDays)
	assert.False(t, cursor.RotatedAt.IsZero())
}

// TestTransitionSigningCursor_SecondTransition verifies that a second transition
// promotes the new serial to CurrentSerial and moves the old one to RotatingSerial.
func TestTransitionSigningCursor_SecondTransition(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	// First transition: establish initial signer
	require.NoError(t, transitionSigningCursor(store, dir, "serial-v1", 30))

	// Advance the RotatedAt time so the overlap window is considered expired
	cursor, err := loadSigningCursor(dir)
	require.NoError(t, err)
	// Manually backdate RotatedAt so the overlap window has expired
	cursor.RotatedAt = time.Now().UTC().Add(-31 * 24 * time.Hour)
	require.NoError(t, saveSigningCursor(dir, cursor))

	// Second transition: promote serial-v2, move serial-v1 to rotating
	require.NoError(t, transitionSigningCursor(store, dir, "serial-v2", 30))

	loaded, err := loadSigningCursor(dir)
	require.NoError(t, err)
	require.NotNil(t, loaded)

	assert.Equal(t, "serial-v2", loaded.CurrentSerial)
	assert.Equal(t, "serial-v1", loaded.RotatingSerial)
}

// TestTransitionSigningCursor_BlockedByActiveRotation verifies that a transition
// fails when RotatingSerial is set and the overlap window has not expired.
func TestTransitionSigningCursor_BlockedByActiveRotation(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	// Set up a cursor with an active rotation (RotatedAt within overlap window)
	cursor := &SigningCertCursor{
		CurrentSerial:     "serial-v2",
		RotatingSerial:    "serial-v1",
		OverlapWindowDays: 30,
		RotatedAt:         time.Now().UTC(), // just happened
	}
	require.NoError(t, saveSigningCursor(dir, cursor))

	// Trying another transition should fail
	err = transitionSigningCursor(store, dir, "serial-v3", 30)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rotation already in progress")

	// Cursor should be unchanged
	loaded, err := loadSigningCursor(dir)
	require.NoError(t, err)
	assert.Equal(t, "serial-v2", loaded.CurrentSerial)
	assert.Equal(t, "serial-v1", loaded.RotatingSerial)
}

// TestTransitionSigningCursor_AllowedAfterWindowExpired verifies that a transition
// succeeds once the overlap window has expired.
func TestTransitionSigningCursor_AllowedAfterWindowExpired(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	// Set up a cursor with an expired rotation window
	cursor := &SigningCertCursor{
		CurrentSerial:     "serial-v2",
		RotatingSerial:    "serial-v1",
		OverlapWindowDays: 30,
		RotatedAt:         time.Now().UTC().Add(-31 * 24 * time.Hour),
	}
	require.NoError(t, saveSigningCursor(dir, cursor))

	// Transition should succeed
	require.NoError(t, transitionSigningCursor(store, dir, "serial-v3", 30))

	loaded, err := loadSigningCursor(dir)
	require.NoError(t, err)
	assert.Equal(t, "serial-v3", loaded.CurrentSerial)
	assert.Equal(t, "serial-v2", loaded.RotatingSerial)
}

// TestTransitionSigningCursorConcurrency verifies that concurrent calls do not
// both succeed when RotatingSerial would be set. Exactly one goroutine's transition
// wins; all others are rejected with "rotation already in progress".
// Run with: go test -race ./pkg/cert/...
func TestTransitionSigningCursorConcurrency(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFileStore(dir)
	require.NoError(t, err)

	// Establish an initial cursor (CurrentSerial only, no rotation in progress)
	initialCursor := &SigningCertCursor{
		CurrentSerial:     "old-serial",
		OverlapWindowDays: 30,
		RotatedAt:         time.Now().UTC().Add(-40 * 24 * time.Hour), // expired window
	}
	require.NoError(t, saveSigningCursor(dir, initialCursor))

	const goroutines = 20
	results := make(chan error, goroutines)

	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results <- transitionSigningCursor(store, dir, fmt.Sprintf("new-serial-%d", i), 30)
		}(i)
	}

	wg.Wait()
	close(results)

	var successes int
	for err := range results {
		if err == nil {
			successes++
		}
	}

	assert.Equal(t, 1, successes, "exactly one concurrent transition must succeed")
}

// TestGetSigningCursorState_NoCursor verifies that GetSigningCursorState returns nil when
// no cursor file has been written.
func TestGetSigningCursorState_NoCursor(t *testing.T) {
	m := newTestManager(t)

	cursor, err := m.GetSigningCursorState()
	require.NoError(t, err)
	assert.Nil(t, cursor)
}

// TestGetSigningCursorState_WithCursor verifies that GetSigningCursorState returns the
// cursor that was written via transitionSigningCursor.
func TestGetSigningCursorState_WithCursor(t *testing.T) {
	m := newTestManager(t)

	require.NoError(t, transitionSigningCursor(m.store, m.store.basePath, "serial-v1", 30))

	cursor, err := m.GetSigningCursorState()
	require.NoError(t, err)
	require.NotNil(t, cursor)
	assert.Equal(t, "serial-v1", cursor.CurrentSerial)
}

// TestGetAllValidSigningCertificates_NoCursor verifies that when no cursor exists all
// valid signing certs are returned.
func TestGetAllValidSigningCertificates_NoCursor(t *testing.T) {
	m := newTestManager(t)

	// Generate a signing cert (no cursor written)
	sigCert, err := m.GenerateSigningCertificate(&SigningCertConfig{
		CommonName:   "cfgms-config-signer",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	certs, err := m.GetAllValidSigningCertificates()
	require.NoError(t, err)
	require.Len(t, certs, 1)
	assert.Equal(t, sigCert.SerialNumber, certs[0].SerialNumber)
}

// TestGetAllValidSigningCertificates_CurrentOnly verifies that when the cursor has only a
// CurrentSerial, that certificate is returned.
func TestGetAllValidSigningCertificates_CurrentOnly(t *testing.T) {
	m := newTestManager(t)

	sigCert, err := m.GenerateSigningCertificate(&SigningCertConfig{
		CommonName:   "cfgms-config-signer",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	// Establish cursor pointing at the cert
	require.NoError(t, transitionSigningCursor(m.store, m.store.basePath, sigCert.SerialNumber, 30))

	certs, err := m.GetAllValidSigningCertificates()
	require.NoError(t, err)
	require.Len(t, certs, 1)
	assert.Equal(t, sigCert.SerialNumber, certs[0].SerialNumber)
}

// TestGetAllValidSigningCertificates_IncludesRotatingWithinWindow verifies that
// RotatingSerial is included when the overlap window has not expired.
func TestGetAllValidSigningCertificates_IncludesRotatingWithinWindow(t *testing.T) {
	m := newTestManager(t)

	oldCert, err := m.GenerateSigningCertificate(&SigningCertConfig{
		CommonName:   "cfgms-config-signer-old",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	newCert, err := m.GenerateSigningCertificate(&SigningCertConfig{
		CommonName:   "cfgms-config-signer-new",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	// Set up cursor: new is current, old is rotating, overlap window active
	cursor := &SigningCertCursor{
		CurrentSerial:     newCert.SerialNumber,
		RotatingSerial:    oldCert.SerialNumber,
		OverlapWindowDays: 30,
		RotatedAt:         time.Now().UTC(), // just rotated, window is open
	}
	require.NoError(t, saveSigningCursor(m.store.basePath, cursor))

	certs, err := m.GetAllValidSigningCertificates()
	require.NoError(t, err)
	require.Len(t, certs, 2, "both current and rotating certs must be returned within overlap window")

	serials := make(map[string]bool, 2)
	for _, c := range certs {
		serials[c.SerialNumber] = true
	}
	assert.True(t, serials[newCert.SerialNumber], "current cert must be included")
	assert.True(t, serials[oldCert.SerialNumber], "rotating cert must be included within window")
}

// TestGetAllValidSigningCertificates_ExcludesRotatingAfterWindow verifies that
// RotatingSerial is excluded once the overlap window has expired.
func TestGetAllValidSigningCertificates_ExcludesRotatingAfterWindow(t *testing.T) {
	m := newTestManager(t)

	oldCert, err := m.GenerateSigningCertificate(&SigningCertConfig{
		CommonName:   "cfgms-config-signer-old",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	newCert, err := m.GenerateSigningCertificate(&SigningCertConfig{
		CommonName:   "cfgms-config-signer-new",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	// Set up cursor with an expired overlap window
	cursor := &SigningCertCursor{
		CurrentSerial:     newCert.SerialNumber,
		RotatingSerial:    oldCert.SerialNumber,
		OverlapWindowDays: 30,
		RotatedAt:         time.Now().UTC().Add(-31 * 24 * time.Hour), // window expired
	}
	require.NoError(t, saveSigningCursor(m.store.basePath, cursor))

	certs, err := m.GetAllValidSigningCertificates()
	require.NoError(t, err)
	require.Len(t, certs, 1, "only current cert must be returned after overlap window expires")
	assert.Equal(t, newCert.SerialNumber, certs[0].SerialNumber)
}
