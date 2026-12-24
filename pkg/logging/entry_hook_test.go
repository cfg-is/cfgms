// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package logging_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/interfaces"
	_ "github.com/cfgis/cfgms/pkg/logging/providers/file"
)

// The hook sees every entry that passes the level filter, before it is stored,
// and what it changes is what the provider stores.
func TestLoggingManager_EntryHook_ChangesWhatIsStored(t *testing.T) {
	dir := t.TempDir()
	var seen []interfaces.LogEntry
	mgr, err := logging.NewLoggingManager(&logging.LoggingConfig{
		Provider: "file", Level: "INFO", ServiceName: "steward", Component: "main",
		Config: map[string]interface{}{"directory": dir},
		EntryHook: func(e *interfaces.LogEntry) {
			e.Message = strings.ReplaceAll(e.Message, "hunter2", "[REDACTED]")
			seen = append(seen, *e)
		},
	})
	require.NoError(t, err)

	ctx := context.Background()
	require.NoError(t, mgr.WriteEntry(ctx, interfaces.LogEntry{Level: "INFO", Message: "one hunter2"}))
	require.NoError(t, mgr.WriteEntry(ctx, interfaces.LogEntry{Level: "DEBUG", Message: "below the level"}))
	require.NoError(t, mgr.WriteBatch(ctx, []interfaces.LogEntry{{Level: "WARN", Message: "two hunter2", Component: "file"}}))
	require.NoError(t, mgr.Close())

	require.Len(t, seen, 2)
	assert.Equal(t, "main", seen[0].Component, "defaults are set before the hook runs")
	assert.False(t, seen[0].Timestamp.IsZero())
	assert.Equal(t, "file", seen[1].Component)

	stored := readAll(t, dir)
	assert.Contains(t, stored, "one [REDACTED]")
	assert.Contains(t, stored, "two [REDACTED]")
	assert.NotContains(t, stored, "hunter2")
}

func readAll(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.log"))
	require.NoError(t, err)
	var b strings.Builder
	for _, f := range files {
		data, err := os.ReadFile(f)
		require.NoError(t, err)
		b.Write(data)
	}
	return b.String()
}

// A logger that writes to the console, because no provider runs, feeds the hook too.
func TestLogger_EntryHook_ConsoleLogger(t *testing.T) {
	var seen []interfaces.LogEntry
	logger := logging.NewLoggerWithConfig(&logging.Config{
		Level: logging.InfoLevel, ServiceName: "steward", Component: "main",
		EntryHook: func(e *interfaces.LogEntry) { seen = append(seen, *e) },
	})
	logger.Debug("below the level")
	logger.Warn("data directory refused", "path", "/x", "line", "a\nb")

	require.Len(t, seen, 1)
	assert.Equal(t, "WARN", seen[0].Level)
	assert.Equal(t, "data directory refused", seen[0].Message)
	assert.Equal(t, "a_b", seen[0].Fields["line"])
	assert.False(t, seen[0].Timestamp.IsZero())
}
