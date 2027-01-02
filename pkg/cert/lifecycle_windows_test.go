// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package cert

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSaveSigningCursor_SucceedsWhileReaderHoldsFile holds the cursor open the
// way atomicfile.ReadFile opens it (full share flags) and replaces the cursor
// underneath. The replace must succeed, the open handle must still read the
// whole old cursor, and a new read must return the new cursor. A plain
// os.Rename (MoveFileEx) fails here with access denied, because another handle
// to the destination is open.
func TestSaveSigningCursor_SucceedsWhileReaderHoldsFile(t *testing.T) {
	dir := t.TempDir()
	rotatedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	oldCursor := &SigningCertCursor{CurrentSerial: "serial-old", OverlapWindowDays: 1, RotatedAt: rotatedAt}
	newCursor := &SigningCertCursor{
		CurrentSerial:     "serial-new",
		RotatingSerial:    "serial-old",
		OverlapWindowDays: 2,
		RotatedAt:         rotatedAt.Add(time.Hour),
	}
	require.NoError(t, saveSigningCursor(dir, oldCursor))

	cursorPath := filepath.Join(dir, signingCursorFileName)
	pathW, err := syscall.UTF16PtrFromString(cursorPath)
	require.NoError(t, err)
	handle, err := syscall.CreateFile(
		pathW,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	require.NoError(t, err)
	held := os.NewFile(uintptr(handle), cursorPath)
	defer func() { _ = held.Close() }()

	require.NoError(t, saveSigningCursor(dir, newCursor), "replace must succeed while a reader holds the cursor open")

	// The held handle keeps its view of the file it opened: the whole old cursor.
	heldData, err := io.ReadAll(held)
	require.NoError(t, err)
	var heldCursor SigningCertCursor
	require.NoError(t, json.Unmarshal(heldData, &heldCursor))
	assert.Equal(t, oldCursor.CurrentSerial, heldCursor.CurrentSerial)
	assert.Empty(t, heldCursor.RotatingSerial)
	assert.Equal(t, oldCursor.OverlapWindowDays, heldCursor.OverlapWindowDays)
	assert.True(t, oldCursor.RotatedAt.Equal(heldCursor.RotatedAt))

	// A new read, with the old handle still open, sees the whole new cursor.
	loaded, err := loadSigningCursor(dir)
	require.NoError(t, err)
	require.NotNil(t, loaded)
	assert.Equal(t, newCursor.CurrentSerial, loaded.CurrentSerial)
	assert.Equal(t, newCursor.RotatingSerial, loaded.RotatingSerial)
	assert.Equal(t, newCursor.OverlapWindowDays, loaded.OverlapWindowDays)
	assert.True(t, newCursor.RotatedAt.Equal(loaded.RotatedAt))

	_, statErr := os.Stat(cursorPath + ".tmp")
	assert.True(t, os.IsNotExist(statErr), "no staging file left behind, stat err: %v", statErr)
}
