// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// The log file is /dev/full, so the write is buffered and the flush fails as on
// a full disk. A frame that is not on disk must not be acknowledged.
func TestLogStreamHandler_FailedFlushNotCounted(t *testing.T) {
	dir := t.TempDir()
	// The provider names its file by the second it opens it.
	for offset := -2; offset <= 60; offset++ {
		name := "full-" + time.Now().Add(time.Duration(offset)*time.Second).Format("2006-01-02-15-04-05") + ".log"
		require.NoError(t, os.Symlink("/dev/full", filepath.Join(dir, name)))
	}
	mgr, err := logging.NewLoggingManager(&logging.LoggingConfig{
		Provider: "file",
		Config: map[string]interface{}{
			"directory": dir, "file_prefix": "full", "compress_rotated": false, "flush_interval": "1h",
		},
		Level: "DEBUG",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Close() })
	h := NewLogStreamHandler(mgr, nil, logging.NewNoopLogger(), DefaultLogStreamConfig())

	assert.Zero(t, streamFrames(t, h, "s1", logFrame("s1", "lost", entryFields(1))))
}
