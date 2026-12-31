// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package testing

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	_ "github.com/cfgis/cfgms/pkg/logging/providers/file" // registers the "file" provider that LogToFile uses
)

// LogToFile makes the process log to a file in the directory that it returns, until the
// end of the test.
func LogToFile(t *testing.T) string {
	t.Helper()
	if manager := logging.GetGlobalLoggingManager(); manager != nil {
		_ = manager.Close()
	}
	logging.InitializeGlobalLoggerFactory("", "")
	logDir := t.TempDir()
	require.NoError(t, logging.InitializeGlobalLogging(&logging.LoggingConfig{
		Provider:      "file",
		Level:         "DEBUG",
		ServiceName:   "test-service",
		Component:     "workflow",
		AsyncWrites:   false,
		BatchSize:     1,
		FlushInterval: time.Second,
		Config: map[string]interface{}{
			"directory": logDir, "file_prefix": "test", "max_file_size": 1024 * 1024,
			"max_files": 5, "compress_rotated": false,
		},
	}))
	logging.InitializeGlobalLoggerFactory("test-service", "workflow")
	t.Cleanup(func() {
		if manager := logging.GetGlobalLoggingManager(); manager != nil {
			_ = manager.Close()
		}
		logging.InitializeGlobalLoggerFactory("", "")
	})
	return logDir
}

// ReadLogEntries reads every JSON-lines log file under dir and decodes each
// line into a generic map for field-level assertions.
func ReadLogEntries(t *testing.T, dir string) []map[string]interface{} {
	t.Helper()
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer func() { _ = root.Close() }()

	var entries []map[string]interface{}
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		file, err := root.Open(f.Name())
		require.NoError(t, err)
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := scanner.Bytes()
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var entry map[string]interface{}
			require.NoError(t, json.Unmarshal(line, &entry))
			entries = append(entries, entry)
		}
		require.NoError(t, scanner.Err())
		require.NoError(t, file.Close())
	}
	return entries
}
