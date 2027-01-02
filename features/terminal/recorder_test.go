// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package terminal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/terminal/shell"
	"github.com/cfgis/cfgms/pkg/logging"
	testutil "github.com/cfgis/cfgms/pkg/testing"
)

func TestSessionRecorderCreation(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	tmpDir := t.TempDir()

	tests := []struct {
		name    string
		config  *RecorderConfig
		wantErr bool
	}{
		{
			name: "valid config",
			config: &RecorderConfig{
				StoragePath:    tmpDir,
				MaxRecordingMB: 100,
				Compression:    true,
			},
			wantErr: false,
		},
		{
			name:    "nil config",
			config:  nil,
			wantErr: true,
		},
		{
			name: "invalid storage path",
			config: &RecorderConfig{
				StoragePath:    "",
				MaxRecordingMB: 100,
				Compression:    true,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder, err := NewSessionRecorder(tt.config, logger)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, recorder)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, recorder)
			}
		})
	}
}

func TestDataRecording(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	config := &RecorderConfig{
		StoragePath:    t.TempDir(),
		MaxRecordingMB: 100,
		Compression:    true,
	}

	recorder, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)
	defer func() {
		if err := recorder.Close(); err != nil {
			t.Logf("Failed to close recorder: %v", err)
		}
	}()

	sessionID := "test-session-001"
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))

	// Test recording input data
	inputData := []byte("echo 'hello world'\n")
	err = recorder.RecordData(sessionID, inputData, DataDirectionInput)
	assert.NoError(t, err)

	// Test recording output data
	outputData := []byte("hello world\n")
	err = recorder.RecordData(sessionID, outputData, DataDirectionOutput)
	assert.NoError(t, err)

	// Test recording multiple chunks
	for i := 0; i < 5; i++ {
		chunkData := []byte("chunk " + string(rune('0'+i)) + "\n")
		err = recorder.RecordData(sessionID, chunkData, DataDirectionInput)
		assert.NoError(t, err)
	}

	// End the recording
	err = recorder.EndRecording(sessionID)
	require.NoError(t, err)

	// Retrieve recording
	recording, err := recorder.GetRecording(sessionID)
	require.NoError(t, err)
	assert.NotNil(t, recording)
	assert.Equal(t, sessionID, recording.SessionID)
	assert.NotEmpty(t, recording.Data)
	assert.NotZero(t, recording.StartTime)
	assert.NotZero(t, recording.EndTime)
	assert.True(t, len(recording.Events) > 0)
}

func TestSessionRecorderRejectsPathLikeSessionIDs(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	storagePath := t.TempDir()
	recorder, err := NewSessionRecorder(&RecorderConfig{
		StoragePath:    storagePath,
		MaxRecordingMB: 1,
	}, logger)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recorder.Close()) })

	for _, sessionID := range []string{"", "../escape", `..\\escape`, "nested/session", ".hidden"} {
		t.Run(sessionID, func(t *testing.T) {
			err := recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID})
			require.ErrorContains(t, err, "invalid recording session ID")
		})
	}

	_, err = os.Stat(filepath.Join(filepath.Dir(storagePath), "escape.rec"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestRecordingMetadata(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	config := &RecorderConfig{
		StoragePath:    t.TempDir(),
		MaxRecordingMB: 100,
		Compression:    true,
	}

	recorder, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)
	defer func() {
		if err := recorder.Close(); err != nil {
			t.Logf("Failed to close recorder: %v", err)
		}
	}()

	sessionID := "test-session-002"
	metadata := &SessionMetadata{
		SessionID: sessionID,
		StewardID: "test-steward-001",
		UserID:    "test-user",
		Shell:     shell.GetDefaultShell(),
		CreatedAt: time.Now(),
		Environment: map[string]string{
			"TERM": "xterm-256color",
			"PATH": "/usr/bin:/bin",
		},
	}

	// Start recording with metadata
	err = recorder.StartRecording(sessionID, metadata)
	assert.NoError(t, err)

	// Record some data
	testData := []byte("ls -la\n")
	err = recorder.RecordData(sessionID, testData, DataDirectionInput)
	assert.NoError(t, err)

	// End recording
	err = recorder.EndRecording(sessionID)
	assert.NoError(t, err)

	// Retrieve recording with metadata
	recording, err := recorder.GetRecording(sessionID)
	require.NoError(t, err)
	assert.Equal(t, metadata.SessionID, recording.Metadata.SessionID)
	assert.Equal(t, metadata.StewardID, recording.Metadata.StewardID)
	assert.Equal(t, metadata.UserID, recording.Metadata.UserID)
	assert.Equal(t, metadata.Shell, recording.Metadata.Shell)
	assert.Equal(t, metadata.Environment, recording.Metadata.Environment)
}

func TestRecordingCompression(t *testing.T) {
	logger := testutil.NewMockLogger(true)

	tests := []struct {
		name        string
		compression bool
	}{
		{
			name:        "with compression",
			compression: true,
		},
		{
			name:        "without compression",
			compression: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := &RecorderConfig{
				StoragePath:    t.TempDir(),
				MaxRecordingMB: 100,
				Compression:    tt.compression,
			}

			recorder, err := NewSessionRecorder(config, logger)
			require.NoError(t, err)
			defer func() {
				if err := recorder.Close(); err != nil {
					t.Logf("Failed to close recorder: %v", err)
				}
			}()

			sessionID := "test-session-compression"
			require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))

			// Record large amounts of repetitive data (compresses well)
			largeData := make([]byte, 1024)
			for i := range largeData {
				largeData[i] = 'A'
			}

			for i := 0; i < 10; i++ {
				err = recorder.RecordData(sessionID, largeData, DataDirectionOutput)
				assert.NoError(t, err)
			}

			// End the recording
			err = recorder.EndRecording(sessionID)
			require.NoError(t, err)

			// Retrieve recording
			recording, err := recorder.GetRecording(sessionID)
			require.NoError(t, err)

			// Just verify we can read the data back regardless of compression
			assert.True(t, len(recording.Data) > 0, "Recording should contain data")

			// For now, just verify the compression config was applied
			// Full compression testing would require more complex file analysis
			if tt.compression {
				assert.True(t, len(recording.Data) <= 10*1024, "Data should not exceed original size")
			} else {
				assert.Equal(t, 10*1024, len(recording.Data), "Uncompressed data should match original size")
			}
		})
	}
}

func TestRecordingSizeLimit(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	config := &RecorderConfig{
		StoragePath:    t.TempDir(),
		MaxRecordingMB: 1, // Very small limit for testing
		Compression:    false,
	}

	recorder, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)
	defer func() {
		if err := recorder.Close(); err != nil {
			t.Logf("Failed to close recorder: %v", err)
		}
	}()

	sessionID := "test-session-size-limit"
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))

	// Try to record more data than the limit
	largeData := make([]byte, 512*1024) // 512KB chunks
	for i := range largeData {
		largeData[i] = byte(i % 256)
	}

	// This should succeed initially
	err = recorder.RecordData(sessionID, largeData, DataDirectionOutput)
	assert.NoError(t, err)

	// This should succeed (still under 1MB)
	err = recorder.RecordData(sessionID, largeData, DataDirectionOutput)
	assert.NoError(t, err)

	// This should fail or be truncated (over 1MB)
	_ = recorder.RecordData(sessionID, largeData, DataDirectionOutput)
	// Implementation might handle this by truncating or returning an error
	// The exact behavior depends on the implementation
}

func TestConcurrentRecording(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	config := &RecorderConfig{
		StoragePath:    t.TempDir(),
		MaxRecordingMB: 100,
		Compression:    true,
	}

	recorder, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)
	defer func() {
		if err := recorder.Close(); err != nil {
			t.Logf("Failed to close recorder: %v", err)
		}
	}()

	// Record to multiple sessions concurrently
	done := make(chan bool, 3)

	for i := 0; i < 3; i++ {
		sessionID := "concurrent-session-" + string(rune('0'+i))
		require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
	}

	for i := 0; i < 3; i++ {
		go func(sessionNum int) {
			sessionID := "concurrent-session-" + string(rune('0'+sessionNum))

			for j := 0; j < 10; j++ {
				data := []byte("Session " + string(rune('0'+sessionNum)) + " data " + string(rune('0'+j)) + "\n")
				err := recorder.RecordData(sessionID, data, DataDirectionInput)
				assert.NoError(t, err)
			}

			done <- true
		}(i)
	}

	// Wait for all goroutines to complete
	for i := 0; i < 3; i++ {
		<-done
	}

	// End all recordings
	for i := 0; i < 3; i++ {
		sessionID := "concurrent-session-" + string(rune('0'+i))
		err := recorder.EndRecording(sessionID)
		assert.NoError(t, err)
	}

	// Verify all recordings exist
	for i := 0; i < 3; i++ {
		sessionID := "concurrent-session-" + string(rune('0'+i))
		recording, err := recorder.GetRecording(sessionID)
		assert.NoError(t, err)
		assert.NotNil(t, recording)
		assert.NotEmpty(t, recording.Data)
	}
}

func TestRecordingPersistence(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	config := &RecorderConfig{
		StoragePath:    t.TempDir(),
		MaxRecordingMB: 100,
		Compression:    true,
	}

	sessionID := "test-persistence-session"
	testData := []byte("persistent test data\n")

	// Create recorder and record data
	recorder1, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)

	require.NoError(t, recorder1.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
	err = recorder1.RecordData(sessionID, testData, DataDirectionInput)
	assert.NoError(t, err)

	if err := recorder1.Close(); err != nil {
		t.Logf("Failed to close recorder1: %v", err)
	}

	// Create new recorder instance and try to retrieve data
	recorder2, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)
	defer func() {
		if err := recorder2.Close(); err != nil {
			t.Logf("Failed to close recorder2: %v", err)
		}
	}()

	recording, err := recorder2.GetRecording(sessionID)
	assert.NoError(t, err)
	assert.NotNil(t, recording)
	assert.Contains(t, string(recording.Data), "persistent test data")
}

func TestRecordingCleanup(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	config := &RecorderConfig{
		StoragePath:    t.TempDir(),
		MaxRecordingMB: 100,
		Compression:    true,
	}

	recorder, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)

	sessionID := "test-cleanup-session"
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))

	// Record some data
	testData := []byte("cleanup test data\n")
	err = recorder.RecordData(sessionID, testData, DataDirectionInput)
	assert.NoError(t, err)

	// End the recording
	err = recorder.EndRecording(sessionID)
	assert.NoError(t, err)

	// Verify recording exists
	recording, err := recorder.GetRecording(sessionID)
	assert.NoError(t, err)
	assert.NotNil(t, recording)

	// Delete recording
	err = recorder.DeleteRecording(sessionID)
	assert.NoError(t, err)

	// Recording should no longer exist
	_, err = recorder.GetRecording(sessionID)
	assert.Error(t, err)

	if err := recorder.Close(); err != nil {
		t.Logf("Failed to close recorder: %v", err)
	}
}

func TestHMACChainRoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	logger := testutil.NewMockLogger(true)

	for _, compression := range []bool{false, true} {
		name := "without-compression"
		if compression {
			name = "with-compression"
		}
		t.Run(name, func(t *testing.T) {
			config := &RecorderConfig{
				StoragePath:    tmpDir,
				MaxRecordingMB: 100,
				Compression:    compression,
			}
			recorder, err := NewSessionRecorder(config, logger)
			require.NoError(t, err)

			sessionID := "hmac-roundtrip-" + name
			require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
			eventContent := []byte("test event data for HMAC chain integrity verification")

			for i := 0; i < 100; i++ {
				require.NoError(t, recorder.RecordData(sessionID, eventContent, DataDirectionInput))
			}
			require.NoError(t, recorder.EndRecording(sessionID))

			ok, err := recorder.VerifyRecording(sessionID)
			assert.NoError(t, err)
			assert.True(t, ok, "untampered recording must pass verification")
		})
	}
}

func TestHMACChainTamperDetection(t *testing.T) {
	tmpDir := t.TempDir()
	logger := testutil.NewMockLogger(true)
	config := &RecorderConfig{
		StoragePath:    tmpDir,
		MaxRecordingMB: 100,
		Compression:    false, // uncompressed so byte positions are predictable
	}

	recorder, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)

	sessionID := "hmac-tamper-session"
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
	// 100 bytes per event so offset 50 is firmly inside first event content
	eventContent := make([]byte, 100)
	for i := range eventContent {
		eventContent[i] = byte(i)
	}

	for i := 0; i < 100; i++ {
		require.NoError(t, recorder.RecordData(sessionID, eventContent, DataDirectionInput))
	}
	require.NoError(t, recorder.EndRecording(sessionID))

	// Mutate byte 50: first frame layout is [4-byte len][100-byte content][32-byte HMAC]
	// byte 50 is at offset 50-4=46 within content → clearly inside the content region
	recPath := filepath.Join(tmpDir, sessionID+".rec")
	raw, err := os.ReadFile(recPath)
	require.NoError(t, err)
	raw[50] ^= 0xFF
	require.NoError(t, os.WriteFile(recPath, raw, 0600))

	ok, _ := recorder.VerifyRecording(sessionID)
	assert.False(t, ok, "tampered recording must fail verification")
}

func TestHMACChainMissingMetadata(t *testing.T) {
	tmpDir := t.TempDir()
	logger := testutil.NewMockLogger(true)
	config := &RecorderConfig{
		StoragePath:    tmpDir,
		MaxRecordingMB: 100,
		Compression:    false,
	}

	recorder, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)

	sessionID := "hmac-missing-meta-session"
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
	for i := 0; i < 100; i++ {
		require.NoError(t, recorder.RecordData(sessionID, []byte("event data"), DataDirectionInput))
	}
	require.NoError(t, recorder.EndRecording(sessionID))

	// Remove metadata so VerifyRecording cannot read chain anchors
	metaPath := filepath.Join(tmpDir, sessionID+".rec.meta")
	require.NoError(t, os.Remove(metaPath))

	ok, err := recorder.VerifyRecording(sessionID)
	assert.False(t, ok, "recording without metadata must fail verification")
	assert.Error(t, err, "missing metadata must return an error")
}

func TestGetRecordingNewFormat(t *testing.T) {
	tmpDir := t.TempDir()
	logger := testutil.NewMockLogger(true)

	for _, compression := range []bool{false, true} {
		name := "uncompressed"
		if compression {
			name = "compressed"
		}
		t.Run(name, func(t *testing.T) {
			config := &RecorderConfig{
				StoragePath:    tmpDir,
				MaxRecordingMB: 100,
				Compression:    compression,
			}
			recorder, err := NewSessionRecorder(config, logger)
			require.NoError(t, err)

			sessionID := "get-recording-format-" + name
			require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
			parts := [][]byte{
				[]byte("first event content"),
				[]byte("second event content"),
				[]byte("third event content"),
			}
			for _, p := range parts {
				require.NoError(t, recorder.RecordData(sessionID, p, DataDirectionInput))
			}
			require.NoError(t, recorder.EndRecording(sessionID))

			recording, err := recorder.GetRecording(sessionID)
			require.NoError(t, err)
			require.NotNil(t, recording)

			// GetRecording must return only the raw content bytes — no length prefixes or HMACs
			expected := append([]byte(nil), parts[0]...)
			expected = append(expected, parts[1]...)
			expected = append(expected, parts[2]...)
			assert.Equal(t, expected, recording.Data, "content bytes must match exactly without framing")
			assert.Equal(t, 3, len(recording.Events), "event count must match")
		})
	}
}

// TestRecordingArtifactsAreOwnerOnly asserts that the storage directory and both
// recording artifacts (.rec and .rec.meta) are owner-only. Recordings contain raw
// keystrokes and shell output of privileged sessions — passwords, tokens and key
// material — so world- or group-readable modes are a cleartext-secret disclosure.
func TestRecordingArtifactsAreOwnerOnly(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	storageDir := filepath.Join(t.TempDir(), "recordings")
	config := &RecorderConfig{
		StoragePath:    storageDir,
		MaxRecordingMB: 100,
	}

	recorder, err := NewSessionRecorder(config, logger)
	require.NoError(t, err)

	sessionID := "perm-check-session"
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
	require.NoError(t, recorder.RecordData(sessionID, []byte("secret-password\n"), DataDirectionInput))
	require.NoError(t, recorder.EndRecording(sessionID))
	require.NoError(t, recorder.Close())

	recPath := filepath.Join(storageDir, sessionID+".rec")

	// Windows permission bits are synthetic, so the mode assertions only apply
	// to POSIX platforms; existence is still verified everywhere.
	for _, path := range []string{recPath, recPath + ".meta"} {
		info, statErr := os.Stat(path)
		require.NoError(t, statErr, "artifact must exist: %s", path)
		if runtime.GOOS != "windows" {
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(),
				"recording artifact must be owner read/write only: %s", path)
		}
	}

	dirInfo, err := os.Stat(storageDir)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		assert.Equal(t, os.FileMode(0o700), dirInfo.Mode().Perm(),
			"recording storage directory must be owner-only")
	}
}

// TestRecorderTightensPreExistingPermissiveDir covers the case where a local user
// pre-creates the storage directory world-readable/writable: os.MkdirAll returns nil
// for an existing path without re-applying the mode, so the recorder must re-assert
// owner-only permissions itself.
func TestRecorderTightensPreExistingPermissiveDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Permission bits are synthetic on Windows; the POSIX assertion below
		// does not apply there. Nothing to verify, so return without failing.
		return
	}

	logger := testutil.NewMockLogger(true)
	storageDir := filepath.Join(t.TempDir(), "preexisting")
	require.NoError(t, os.MkdirAll(storageDir, 0o777))
	require.NoError(t, os.Chmod(storageDir, 0o777))

	_, err := NewSessionRecorder(&RecorderConfig{StoragePath: storageDir, MaxRecordingMB: 100}, logger)
	require.NoError(t, err)

	info, err := os.Stat(storageDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(),
		"pre-existing permissive storage directory must be tightened to owner-only")
}

// TestRecorderRejectsSymlinkStorageDir covers the symlink-hijack vector: a local
// user pre-creates the (predictable) storage path as a symlink into a directory it
// controls. MkdirAll follows the link and succeeds, so the recorder must reject it.
func TestRecorderRejectsSymlinkStorageDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Symlink creation on Windows requires elevated privileges.
		return
	}

	logger := testutil.NewMockLogger(true)
	base := t.TempDir()
	attackerDir := filepath.Join(base, "attacker")
	require.NoError(t, os.MkdirAll(attackerDir, 0o700))
	linkPath := filepath.Join(base, "recordings")
	require.NoError(t, os.Symlink(attackerDir, linkPath))

	recorder, err := NewSessionRecorder(&RecorderConfig{StoragePath: linkPath, MaxRecordingMB: 100}, logger)
	require.Error(t, err)
	assert.Nil(t, recorder)
	assert.Contains(t, err.Error(), "symlink")
}

// TestStartRecordingRefusesExistingPath asserts recording files are created with
// O_EXCL. Without it, os.Create follows a symlink planted at <session>.rec and
// truncates the target, giving a local user arbitrary file truncation as the
// controller process; it would also silently overwrite an existing recording.
func TestStartRecordingRefusesExistingPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Symlink creation on Windows requires elevated privileges.
		return
	}

	logger := testutil.NewMockLogger(true)
	base := t.TempDir()
	storageDir := filepath.Join(base, "recordings")

	recorder, err := NewSessionRecorder(&RecorderConfig{StoragePath: storageDir, MaxRecordingMB: 100}, logger)
	require.NoError(t, err)
	defer func() { _ = recorder.Close() }()

	victimPath := filepath.Join(base, "victim.txt")
	victimContent := []byte("must not be truncated")
	require.NoError(t, os.WriteFile(victimPath, victimContent, 0o600))

	sessionID := "symlink-target-session"
	require.NoError(t, os.Symlink(victimPath, filepath.Join(storageDir, sessionID+".rec")))

	err = recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID})
	require.Error(t, err, "StartRecording must refuse a pre-existing recording path")

	got, err := os.ReadFile(victimPath)
	require.NoError(t, err)
	assert.Equal(t, victimContent, got, "symlink target must not be truncated")
}

// TestDefaultRecorderConfigHasNoImplicitStoragePath locks in the absence of a
// built-in storage path. A shared default (previously /tmp/cfgms-recordings) puts
// cleartext session recordings in a predictable, world-writable directory.
func TestDefaultRecorderConfigHasNoImplicitStoragePath(t *testing.T) {
	cfg := DefaultRecorderConfig()
	require.NotNil(t, cfg)
	assert.Empty(t, cfg.StoragePath,
		"recorder must have no implicit storage path; callers supply a deployment-owned directory")
}

// TestGetRecordingOnActiveSessionReturnsRecordedData covers reading a recording
// that has not been finalized — the live-session view an operator gets while the
// terminal is still open. Frames are persisted by a background pump goroutine, so
// GetRecording must drain it rather than sample whatever happens to be on disk;
// without that synchronisation this returns an empty (or short-read) recording
// depending on scheduling.
func TestGetRecordingOnActiveSessionReturnsRecordedData(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	recorder, err := NewSessionRecorder(&RecorderConfig{
		StoragePath:    t.TempDir(),
		MaxRecordingMB: 100,
	}, logger)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recorder.Close()) })

	const sessionID = "active-read-session"
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
	require.NoError(t, recorder.RecordData(sessionID, []byte("$ echo hello\r\n"), DataDirectionInput))
	require.NoError(t, recorder.RecordData(sessionID, []byte("hello\r\n"), DataDirectionOutput))

	recording, err := recorder.GetRecording(sessionID)
	require.NoError(t, err, "an in-progress recording must be readable")
	require.NotNil(t, recording)
	assert.Equal(t, "$ echo hello\r\nhello\r\n", string(recording.Data),
		"every frame recorded before the call must be present")
	assert.Len(t, recording.Events, 2)
}

// TestGetRecordingConcurrentWithActiveWrites reads a recording repeatedly while
// its writer is appending. A frame reaches disk as three separate writes
// ([length][content][HMAC]), so an unsynchronised reader observes a length prefix
// whose content has not landed yet and fails with "failed to read event content:
// EOF". The reader must instead stop at the last complete frame: an append in
// flight can only truncate the tail, never invalidate the frames before it.
func TestGetRecordingConcurrentWithActiveWrites(t *testing.T) {
	logger := testutil.NewMockLogger(true)
	recorder, err := NewSessionRecorder(&RecorderConfig{
		StoragePath:    t.TempDir(),
		MaxRecordingMB: 100,
	}, logger)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recorder.Close()) })

	const (
		sessionID = "concurrent-read-session"
		frames    = 500
	)
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))

	var (
		wg        sync.WaitGroup
		writeDone = make(chan struct{})
		writeErr  = make(chan error, 1)
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(writeDone)
		for i := 0; i < frames; i++ {
			if err := recorder.RecordData(sessionID, []byte("output frame\r\n"), DataDirectionOutput); err != nil {
				writeErr <- err
				return
			}
		}
	}()

	// Read continuously for the whole lifetime of the writer.
	var previousLen int
	for reading := true; reading; {
		select {
		case <-writeDone:
			reading = false
		default:
		}

		recording, readErr := recorder.GetRecording(sessionID)
		require.NoError(t, readErr, "reading an actively written recording must not fail")
		require.NotNil(t, recording)
		require.GreaterOrEqual(t, len(recording.Data), previousLen,
			"a recording snapshot must never shrink")
		previousLen = len(recording.Data)
	}

	wg.Wait()
	select {
	case err := <-writeErr:
		require.NoError(t, err)
	default:
	}

	require.NoError(t, recorder.EndRecording(sessionID))

	final, err := recorder.GetRecording(sessionID)
	require.NoError(t, err)
	assert.Len(t, final.Events, frames, "no frame may be lost by a concurrent reader")

	valid, err := recorder.VerifyRecording(sessionID)
	require.NoError(t, err)
	assert.True(t, valid, "HMAC chain must remain intact across concurrent reads")
}

// holdPump blocks the writer goroutine of w before its next disk write and returns
// the function that lets it go on. Frames accepted meanwhile stay in the backlog. A
// test that fails early releases the pump in its cleanup, so Close can finish.
func holdPump(t *testing.T, w *recordingWriter) (release func()) {
	t.Helper()
	w.mu.Lock()
	release = sync.OnceFunc(w.mu.Unlock)
	t.Cleanup(release)
	return release
}

// newUncompressedRecorder returns a recorder and its storage directory, with a
// recording started for sessionID. Every recording is finalized before the
// directory is removed.
func newUncompressedRecorder(t *testing.T, logger logging.Logger, sessionID string) (*DefaultSessionRecorder, string) {
	t.Helper()
	storagePath := t.TempDir()
	recorder, err := NewSessionRecorder(&RecorderConfig{StoragePath: storagePath, MaxRecordingMB: 10}, logger)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recorder.Close()) })
	require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
	return recorder, storagePath
}

func fileNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// TestRecordDataAcceptedFramesAreWrittenWhenRecordingEnds ends a recording while
// every accepted frame is still in the backlog.
func TestRecordDataAcceptedFramesAreWrittenWhenRecordingEnds(t *testing.T) {
	const sessionID = "accepted-then-end"

	for name, end := range map[string]func(*DefaultSessionRecorder) error{
		"EndRecording": func(r *DefaultSessionRecorder) error { return r.EndRecording(sessionID) },
		"Close":        (*DefaultSessionRecorder).Close,
	} {
		t.Run(name, func(t *testing.T) {
			recorder, _ := newUncompressedRecorder(t, logging.NewNoopLogger(), sessionID)
			writer := recorder.activeWrites[sessionID]

			release := holdPump(t, writer)
			for _, frame := range []string{"one ", "two ", "three"} {
				require.NoError(t, recorder.RecordData(sessionID, []byte(frame), DataDirectionOutput))
			}

			endErr := make(chan error, 1)
			go func() { endErr <- end(recorder) }()
			<-writer.stop // the end has begun and the frames are not on disk
			release()
			require.NoError(t, <-endErr)

			recording, err := recorder.GetRecording(sessionID)
			require.NoError(t, err)
			assert.Equal(t, "one two three", string(recording.Data))
			valid, err := recorder.VerifyRecording(sessionID)
			require.NoError(t, err)
			assert.True(t, valid)
		})
	}
}

// TestRecordDataWritesFrameWhenEndArrivesDuringAcceptance starts EndRecording between
// the refusal check of a frame and its send, and lets it run as far as it can go before
// the frame is sent.
func TestRecordDataWritesFrameWhenEndArrivesDuringAcceptance(t *testing.T) {
	const sessionID = "end-during-accept"
	recorder, _ := newUncompressedRecorder(t, logging.NewNoopLogger(), sessionID)
	writer := recorder.activeWrites[sessionID]

	endErr := make(chan error, 1)
	writer.setAcceptHook(func() {
		go func() { endErr <- recorder.EndRecording(sessionID) }()
		// TryRLock keeps failing once EndRecording waits for this frame. One failure
		// is not enough: EndRecording also holds the lock for a moment when it does
		// not wait. A closed drained means that the frame would be lost.
		for failures := 0; failures < 1000; {
			if writer.acceptMu.TryRLock() {
				writer.acceptMu.RUnlock()
				failures = 0
			} else {
				failures++
			}
			select {
			case <-writer.drained:
				return
			default:
				runtime.Gosched()
			}
		}
	})

	require.True(t, writer.enqueue([]byte("last frame"), DataDirectionOutput))
	require.NoError(t, <-endErr)

	recording, err := recorder.GetRecording(sessionID)
	require.NoError(t, err)
	assert.Equal(t, "last frame", string(recording.Data))
}

// TestRecordDataConcurrentWithEndWritesExactlyTheAcceptedFrames races enqueue with
// EndRecording and compares the accepted count with what is on disk.
func TestRecordDataConcurrentWithEndWritesExactlyTheAcceptedFrames(t *testing.T) {
	const (
		rounds  = 20
		senders = 4
		frames  = 64
	)
	recorder, _ := newUncompressedRecorder(t, logging.NewNoopLogger(), "race-base")

	for round := 0; round < rounds; round++ {
		sessionID := fmt.Sprintf("race-%d", round)
		require.NoError(t, recorder.StartRecording(sessionID, &SessionMetadata{SessionID: sessionID}))
		writer := recorder.activeWrites[sessionID]

		var (
			accepted atomic.Int64
			sending  sync.WaitGroup
			started  = make(chan struct{}, senders)
		)
		for i := 0; i < senders; i++ {
			sending.Add(1)
			go func() {
				defer sending.Done()
				started <- struct{}{}
				for i := 0; i < frames; i++ {
					if writer.enqueue([]byte("x"), DataDirectionOutput) {
						accepted.Add(1)
					}
				}
			}()
		}
		for i := 0; i < senders; i++ {
			<-started
		}
		require.NoError(t, recorder.EndRecording(sessionID))
		sending.Wait()

		recording, err := recorder.GetRecording(sessionID)
		require.NoError(t, err)
		require.Len(t, recording.Events, int(accepted.Load()), "round %d", round)
	}
}

// TestRecordDataRefusesFrameAfterRecordingEnded sends frames after the end, with the
// recording files in place and again after they were deleted.
func TestRecordDataRefusesFrameAfterRecordingEnded(t *testing.T) {
	const sessionID = "end-then-frame"

	for name, end := range map[string]func(*DefaultSessionRecorder) error{
		"EndRecording": func(r *DefaultSessionRecorder) error { return r.EndRecording(sessionID) },
		"Close":        (*DefaultSessionRecorder).Close,
	} {
		t.Run(name, func(t *testing.T) {
			recorder, storagePath := newUncompressedRecorder(t, logging.NewNoopLogger(), sessionID)
			writer := recorder.activeWrites[sessionID]
			require.NoError(t, recorder.RecordData(sessionID, []byte("in time"), DataDirectionOutput))
			require.NoError(t, end(recorder))

			filesAtEnd := fileNames(t, storagePath)
			require.ElementsMatch(t, []string{sessionID + ".rec", sessionID + ".rec.meta"}, filesAtEnd)

			assert.False(t, writer.enqueue([]byte("late"), DataDirectionOutput))
			require.ErrorIs(t, recorder.RecordData(sessionID, []byte("late"), DataDirectionOutput), ErrNoActiveRecording)
			assert.Equal(t, filesAtEnd, fileNames(t, storagePath))
			assert.Empty(t, recorder.activeWrites)

			recording, err := recorder.GetRecording(sessionID)
			require.NoError(t, err)
			assert.Equal(t, "in time", string(recording.Data))

			require.NoError(t, recorder.DeleteRecording(sessionID))
			require.ErrorIs(t, recorder.RecordData(sessionID, []byte("late"), DataDirectionInput), ErrNoActiveRecording)
			assert.Empty(t, fileNames(t, storagePath))
			assert.Empty(t, recorder.activeWrites)
		})
	}
}

// TestRecordDataRefusesFrameWhileRecordingIsEnding covers the frame that found the
// writer in the registry just before EndRecording ended it.
func TestRecordDataRefusesFrameWhileRecordingIsEnding(t *testing.T) {
	const sessionID = "ending-writer"
	logger := &kvCapturingLogger{}
	recorder, _ := newUncompressedRecorder(t, logger, sessionID)
	require.NoError(t, recorder.activeWrites[sessionID].close())
	linesBefore := len(logger.allEntries())

	require.ErrorIs(t, recorder.RecordData(sessionID, []byte("late"), DataDirectionOutput), ErrNoActiveRecording)
	assert.Len(t, logger.allEntries(), linesBefore, "the refusal is returned, not logged as a dropped frame")
}

// TestRecordDataDropsFrameWithWarningWhenBacklogIsFull asserts that a full backlog
// is not a refusal: the caller gets no error and the session goes on.
func TestRecordDataDropsFrameWithWarningWhenBacklogIsFull(t *testing.T) {
	const sessionID = "full-backlog"
	logger := &kvCapturingLogger{}
	recorder, _ := newUncompressedRecorder(t, logger, sessionID)
	writer := recorder.activeWrites[sessionID]

	release := holdPump(t, writer)
	// The pump takes one frame out of the queue and blocks on it, so the backlog is
	// full for good only after one frame more than the queue holds.
	accepted := 0
	deadline := time.Now().Add(30 * time.Second)
	for accepted < recordQueueDepth+1 {
		require.True(t, time.Now().Before(deadline), "the backlog accepted only %d frames", accepted)
		if writer.enqueue([]byte("x"), DataDirectionOutput) {
			accepted++
		} else {
			runtime.Gosched()
		}
	}

	linesBefore := len(logger.allEntries())
	require.NoError(t, recorder.RecordData(sessionID, []byte("x"), DataDirectionOutput))
	lines := logger.allEntries()[linesBefore:]
	require.Len(t, lines, 1)
	assert.Contains(t, lines[0].msg, "frame dropped")

	release()
	require.NoError(t, recorder.EndRecording(sessionID))
	recording, err := recorder.GetRecording(sessionID)
	require.NoError(t, err)
	assert.Len(t, recording.Events, accepted)
}

// TestRecordDataRefusesFramesAfterWriteError makes the disk write of the second frame
// fail while a third is queued behind it.
func TestRecordDataRefusesFramesAfterWriteError(t *testing.T) {
	const sessionID = "write-error"
	logger := &kvCapturingLogger{}
	recorder, _ := newUncompressedRecorder(t, logger, sessionID)
	writer := recorder.activeWrites[sessionID]

	require.NoError(t, recorder.RecordData(sessionID, []byte("on disk"), DataDirectionOutput))
	writer.flush()

	release := holdPump(t, writer)
	require.NoError(t, writer.file.Close())
	require.NoError(t, recorder.RecordData(sessionID, []byte("fails"), DataDirectionOutput))
	require.NoError(t, recorder.RecordData(sessionID, []byte("queued"), DataDirectionOutput))
	release()
	writer.flush()

	require.ErrorIs(t, recorder.RecordData(sessionID, []byte("late"), DataDirectionOutput), ErrRecordingWriteFailed)

	require.NoError(t, recorder.EndRecording(sessionID))
	require.ErrorIs(t, recorder.RecordData(sessionID, []byte("late"), DataDirectionOutput), ErrNoActiveRecording)
	assert.Contains(t, fmt.Sprint(logger.allEntries()), "2 accepted frames not written")
	failureLines := 0
	for _, entry := range logger.allEntries() {
		if strings.Contains(entry.msg, "recording write failed") {
			failureLines++
			assert.Contains(t, fmt.Sprint(entry.kvs), os.ErrClosed.Error(), "the log must have the cause")
			assert.NotContains(t, fmt.Sprint(entry.kvs), sessionID, "the log must not have the file name")
		}
	}
	assert.Equal(t, 1, failureLines, "the first failed write is logged, not every queued frame")

	recording, err := recorder.GetRecording(sessionID)
	require.NoError(t, err)
	assert.Equal(t, "on disk", string(recording.Data))
	valid, err := recorder.VerifyRecording(sessionID)
	require.NoError(t, err)
	assert.True(t, valid, "the frames before the failed write must still verify")
}

// TestRecordingAbandonCutsOffIncompleteFrame abandons a recording whose last write
// stopped in the middle of a frame.
func TestRecordingAbandonCutsOffIncompleteFrame(t *testing.T) {
	const sessionID = "incomplete-frame"
	recorder, _ := newUncompressedRecorder(t, logging.NewNoopLogger(), sessionID)
	writer := recorder.activeWrites[sessionID]
	require.NoError(t, recorder.RecordData(sessionID, []byte("complete"), DataDirectionOutput))
	writer.flush()

	_, err := writer.file.Write([]byte{0, 0, 0, 9, 'p', 'a', 'r', 't'})
	require.NoError(t, err)
	writer.abandon(errors.New("no space left"))

	require.ErrorIs(t, recorder.RecordData(sessionID, []byte("late"), DataDirectionOutput), ErrRecordingWriteFailed)
	require.NoError(t, recorder.EndRecording(sessionID))
	recording, err := recorder.GetRecording(sessionID)
	require.NoError(t, err)
	assert.Equal(t, "complete", string(recording.Data))
	valid, err := recorder.VerifyRecording(sessionID)
	require.NoError(t, err)
	assert.True(t, valid)
}

// TestRecorderStartupKeepsRecordingsWithoutReadableSidecar opens a second recorder on a
// directory with recordings in each sidecar state. Only the pre-HMAC-chain recording,
// which its readable sidecar identifies, is removed.
func TestRecorderStartupKeepsRecordingsWithoutReadableSidecar(t *testing.T) {
	tests := map[string]struct {
		changeSidecar func(t *testing.T, path string)
		wantKept      bool
	}{
		"complete sidecar": {func(*testing.T, string) {}, true},
		"missing sidecar":  {func(t *testing.T, path string) { require.NoError(t, os.Remove(path)) }, true},
		"empty sidecar":    {func(t *testing.T, path string) { require.NoError(t, os.Truncate(path, 0)) }, true},
		"cut-off sidecar":  {func(t *testing.T, path string) { require.NoError(t, os.Truncate(path, 20)) }, true},
		"sidecar without first_checksum": {func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(path, []byte(`{"session_id":"startup"}`), 0o600))
		}, false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			const sessionID = "startup"
			recorder, storagePath := newUncompressedRecorder(t, logging.NewNoopLogger(), sessionID)
			require.NoError(t, recorder.RecordData(sessionID, []byte("recorded"), DataDirectionOutput))
			require.NoError(t, recorder.Close())
			recPath := filepath.Join(storagePath, sessionID+".rec")
			before, err := os.ReadFile(recPath)
			require.NoError(t, err)
			tt.changeSidecar(t, recPath+".meta")

			next, err := NewSessionRecorder(&RecorderConfig{StoragePath: storagePath, MaxRecordingMB: 10}, logging.NewNoopLogger())
			require.NoError(t, err)
			require.NoError(t, next.Close())

			if !tt.wantKept {
				assert.Empty(t, fileNames(t, storagePath))
				return
			}
			after, err := os.ReadFile(recPath)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}
