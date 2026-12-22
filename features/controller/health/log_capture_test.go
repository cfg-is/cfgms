// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package health

import (
	"context"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	logif "github.com/cfgis/cfgms/pkg/logging/interfaces"
	_ "github.com/cfgis/cfgms/pkg/logging/providers/file" // registers the "file" provider used to capture log entries
)

// captureHealthLogs routes the global logging manager to a real file provider
// in a temporary directory and returns a function that flushes and reads back
// every entry written since. Global logging state is process-wide: callers must
// not run in parallel, and the state is reset on cleanup.
func captureHealthLogs(t *testing.T) func() []logif.LogEntry {
	t.Helper()
	if manager := logging.GetGlobalLoggingManager(); manager != nil {
		_ = manager.Close()
	}
	start := time.Now().Add(-time.Second)
	err := logging.InitializeGlobalLogging(&logging.LoggingConfig{
		Provider:      "file",
		Level:         "DEBUG",
		ServiceName:   "test-service",
		Component:     "controller.health",
		AsyncWrites:   false,
		BatchSize:     1,
		FlushInterval: time.Second,
		Config: map[string]interface{}{
			"directory": t.TempDir(), "file_prefix": "health", "max_file_size": 1024 * 1024,
			"max_files": 5, "compress_rotated": false,
		},
	})
	if err != nil {
		t.Fatalf("initialize global logging: %v", err)
	}
	logging.InitializeGlobalLoggerFactory("test-service", "controller.health")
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

// entriesWith returns the captured entries at level whose message is msg.
func entriesWith(entries []logif.LogEntry, level, msg string) []logif.LogEntry {
	var out []logif.LogEntry
	for _, e := range entries {
		if e.Level == level && e.Message == msg {
			out = append(out, e)
		}
	}
	return out
}
