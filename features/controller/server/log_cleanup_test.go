// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	loginterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
	"github.com/cfgis/cfgms/pkg/logging/providers/file"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

func logCleanupEntries(t *testing.T, manager *audit.Manager) []*business.AuditEntry {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, manager.Flush(ctx))
	entries, err := manager.QueryEntries(ctx, &business.AuditFilter{TenantID: audit.SystemTenantID, Limit: 100,
		Actions: []string{auditActionLogEntriesCleaned}})
	require.NoError(t, err)
	return entries
}

// useFileLog makes a file log in dir the log of this process, and defaultDir the default
// directory of log files.
func useFileLog(t *testing.T, dir, defaultDir string) {
	t.Helper()
	before := defaultLogFiles
	t.Cleanup(func() { defaultLogFiles = before })
	defaultLogFiles = func() *file.FileConfig {
		config := file.DefaultFileConfig()
		config.Directory = defaultDir
		return config
	}
	require.NoError(t, logging.InitializeGlobalLogging(&logging.LoggingConfig{
		Provider: "file", Level: "INFO", ServiceName: "controller", Component: "test",
		FlushInterval: time.Second, BatchSize: 1,
		Config: map[string]interface{}{"directory": dir, "file_prefix": "test", "compress_rotated": false},
	}))
	t.Cleanup(func() { _ = logging.GetGlobalLoggingManager().Close() })
}

// A started controller brings the older entries of its own log to the present form, writes
// one audit entry with the number of them, and ends that when it stops.
func TestServer_CleansItsStoredLogEntries(t *testing.T) {
	const value = "log-cleanup-wiring-value"
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	dir, defaultDir := t.TempDir(), t.TempDir()
	useFileLog(t, dir, defaultDir)
	paths := []string{filepath.Join(dir, "test-2026-11-02-10-00-00.log"), filepath.Join(defaultDir, "cfgms-2026-11-01-10-00-00.log")}
	past := time.Now().Add(-2 * time.Hour)
	for _, path := range paths {
		require.NoError(t, os.WriteFile(path, []byte(
			`{"timestamp":"2026-11-02T10:00:00Z","level":"DEBUG","message":"Mapped output variable","fields":{"module":"workflow","current_var":"zone","value":"`+value+`"}}`+"\n"), 0o600))
		require.NoError(t, os.Chtimes(path, past, past))
	}
	loops := steadyConversionLoops()

	srv, stop := relayWiringStart(t, relayWiringConfig(t))
	for _, path := range paths {
		require.Eventually(t, func() bool {
			content, err := atomicfile.ReadFile(path)
			return err == nil && !strings.Contains(string(content), value)
		}, 30*time.Second, 20*time.Millisecond)
		content, err := atomicfile.ReadFile(path)
		require.NoError(t, err)
		assert.JSONEq(t, `{"timestamp":"2026-11-02T10:00:00Z","level":"DEBUG","message":"Mapped output variable",`+
			`"fields":{"module":"workflow","current_var":"zone","value":"[removed]"}}`, string(content))
	}

	var entries []*business.AuditEntry
	require.Eventually(t, func() bool {
		entries = logCleanupEntries(t, srv.auditManager)
		return len(entries) == 1
	}, 30*time.Second, 20*time.Millisecond)
	assert.EqualValues(t, 2, entries[0].Details["entries_changed"])
	assert.Equal(t, business.AuditResultSuccess, entries[0].Result)

	stop()
	assert.Eventually(t, func() bool { return conversionLoops() == loops }, 5*time.Second, time.Millisecond,
		"no cleanup outlives the controller")
}

func TestLogCleanupAudit_Unfinished(t *testing.T) {
	manager, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Stop(context.Background()) })
	logCleanupAudit(manager, logging.NewNoopLogger())(3, false)
	entries := logCleanupEntries(t, manager)
	require.Len(t, entries, 1)
	assert.Equal(t, business.AuditResultFailure, entries[0].Result)
	assert.EqualValues(t, 3, entries[0].Details["entries_changed"])
	assert.Nil(t, logCleanupAudit(nil, logging.NewNoopLogger()))
}

// The files in the default directory count when the controller writes its log elsewhere.
func TestStoredLogs(t *testing.T) {
	provider := &file.FileProvider{}
	dir := t.TempDir()
	require.NoError(t, provider.Initialize(map[string]interface{}{"directory": dir}))
	t.Cleanup(func() { _ = provider.Close() })
	assert.Len(t, storedLogs(provider), 2, "its own files and the default directory")
	assert.Len(t, storedLogs(nil), 1, "a provider that cannot change entries")

	before := defaultLogFiles
	t.Cleanup(func() { defaultLogFiles = before })
	defaultLogFiles = func() *file.FileConfig { return &file.FileConfig{Directory: dir, FilePrefix: "cfgms"} }
	assert.Equal(t, []loginterfaces.StoredEntryEditor{provider}, storedLogs(provider),
		"its own files are the default ones, and only it knows which one is open")
}
