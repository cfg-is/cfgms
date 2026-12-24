// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package logcapture lets a test read back what the code under test wrote
// through the global logging provider.
package logcapture

import (
	"context"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	logif "github.com/cfgis/cfgms/pkg/logging/interfaces"
	_ "github.com/cfgis/cfgms/pkg/logging/providers/file" // registers the "file" provider used to capture log entries
)

// Start routes the global logging manager to a real file provider in a
// temporary directory and returns a function that flushes and reads back every
// entry written since. Global logging state is process-wide: callers must not
// run in parallel. On cleanup the manager is closed and the logger factory is
// replaced, so later log calls fall back to the plain logger.
func Start(t *testing.T, component string) func() []logif.LogEntry {
	t.Helper()
	if manager := logging.GetGlobalLoggingManager(); manager != nil {
		_ = manager.Close()
	}
	start := time.Now().Add(-time.Second)
	err := logging.InitializeGlobalLogging(&logging.LoggingConfig{
		Provider:      "file",
		Level:         "DEBUG",
		ServiceName:   "test-service",
		Component:     component,
		AsyncWrites:   false,
		BatchSize:     1,
		FlushInterval: time.Second,
		Config: map[string]interface{}{
			"directory": t.TempDir(), "file_prefix": "capture", "max_file_size": 1024 * 1024,
			"max_files": 5, "compress_rotated": false,
		},
	})
	if err != nil {
		t.Fatalf("initialize global logging: %v", err)
	}
	logging.InitializeGlobalLoggerFactory("test-service", component)
	t.Cleanup(func() {
		if manager := logging.GetGlobalLoggingManager(); manager != nil {
			_ = manager.Close()
		}
		logging.InitializeGlobalLoggerFactory("", "")
	})

	return func() []logif.LogEntry {
		t.Helper()
		manager := logging.GetGlobalLoggingManager()
		ctx := context.Background()
		if err := manager.Flush(ctx); err != nil {
			t.Fatalf("flush logs: %v", err)
		}
		entries, err := manager.QueryTimeRange(ctx, logif.TimeRangeQuery{StartTime: start, EndTime: time.Now().Add(time.Second)})
		if err != nil {
			t.Fatalf("query logs: %v", err)
		}
		return entries
	}
}

// With returns the captured entries at level whose message is msg.
func With(entries []logif.LogEntry, level, msg string) []logif.LogEntry {
	var out []logif.LogEntry
	for _, e := range entries {
		if e.Level == level && e.Message == msg {
			out = append(out, e)
		}
	}
	return out
}
