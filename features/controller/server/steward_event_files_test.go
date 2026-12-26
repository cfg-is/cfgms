// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	loginterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
)

// logFilesSteward is the steward whose entries these tests write and read.
const logFilesSteward = "steward-log-files"

// logFilesConfig loads a configuration file, as the controller does, that puts
// the logs in dir and has the given lines in its provider settings.
func logFilesConfig(t *testing.T, dir string, settings ...string) *config.Config {
	t.Helper()
	lines := append([]string{
		"directory: " + strconv.Quote(filepath.ToSlash(dir)),
		`flush_interval: "20ms"`,
	}, settings...)
	path := filepath.Join(t.TempDir(), "controller.cfg")
	require.NoError(t, os.WriteFile(path, []byte("metrics_listen_addr: \"127.0.0.1:0\"\n"+
		"logging:\n  provider: file\n  config:\n    "+strings.Join(lines, "\n    ")+"\n"), 0o600))
	cfg, err := config.LoadWithPath(path)
	require.NoError(t, err)
	return cfg
}

// openControllerLog opens the controller's own log, as cmd/controller does.
func openControllerLog(t *testing.T, cfg *config.Config) *logging.LoggingManager {
	t.Helper()
	settings, err := LogProviderConfig(cfg, nil)
	require.NoError(t, err)
	manager, err := logging.NewLoggingManager(&logging.LoggingConfig{
		Provider: LogProvider(cfg), Level: "INFO", ServiceName: "controller", Component: "main",
		FlushInterval: time.Second, BatchSize: 1, Config: settings,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })
	return manager
}

func openStewardLog(t *testing.T, cfg *config.Config) *logging.LoggingManager {
	t.Helper()
	manager, err := newStewardEventManager(cfg, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })
	return manager
}

// openLogs opens both logs as a start of the controller does: in different
// seconds, because a log file is named after the second in which it is opened.
func openLogs(t *testing.T, cfg *config.Config) (controller, steward *logging.LoggingManager) {
	t.Helper()
	controller = openControllerLog(t, cfg)
	waitForNextSecond()
	return controller, openStewardLog(t, cfg)
}

// writeLog writes one entry and brings it to disk.
func writeLog(t *testing.T, manager *logging.LoggingManager, message string, fields map[string]interface{}) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, manager.WriteEntry(ctx, loginterfaces.LogEntry{
		Timestamp: time.Now(), Level: "INFO", Message: message, Fields: fields}))
	require.NoError(t, manager.Flush(ctx))
}

func writeStewardLog(t *testing.T, manager *logging.LoggingManager, message string) {
	t.Helper()
	writeLog(t, manager, message, map[string]interface{}{"steward_id": logFilesSteward})
}

// stewardLogMessages reads the entries of the steward with the filter of the
// steward log route, oldest first.
func stewardLogMessages(t *testing.T, manager *logging.LoggingManager) []string {
	t.Helper()
	entries, err := manager.QueryTimeRange(context.Background(), loginterfaces.TimeRangeQuery{
		StartTime: time.Now().Add(-24 * time.Hour), EndTime: time.Now(), Limit: 100,
		Filters: map[string]interface{}{"steward_id": logFilesSteward},
	})
	require.NoError(t, err)
	messages := []string{}
	for _, entry := range entries {
		messages = append(messages, entry.Message)
	}
	return messages
}

// fileHolding returns the one log file in dir that has text in it.
func fileHolding(t *testing.T, dir, text string) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.log"))
	require.NoError(t, err)
	var found []string
	for _, path := range paths {
		content, err := os.ReadFile(path) // #nosec G304 -- test-owned temp dir
		require.NoError(t, err)
		if strings.Contains(string(content), text) {
			found = append(found, path)
		}
	}
	require.Len(t, found, 1)
	return found[0]
}

func setFileAge(t *testing.T, path string, age time.Duration) {
	t.Helper()
	at := time.Now().Add(-age)
	require.NoError(t, os.Chtimes(path, at, at))
}

// requireKept checks for many maintenance ticks (20 ms) that path stays.
func requireKept(t *testing.T, path string) {
	t.Helper()
	require.Never(t, func() bool {
		_, err := os.Stat(path)
		return err != nil
	}, 500*time.Millisecond, 10*time.Millisecond, "%s must stay", filepath.Base(path))
}

// waitForNextSecond returns in a later second than the call.
func waitForNextSecond() {
	now := time.Now()
	time.Sleep(now.Truncate(time.Second).Add(time.Second + 10*time.Millisecond).Sub(now))
}

// A steward log that nothing was written to for over an hour keeps its open file
// while the controller's own log is maintained, whatever prefix that log has.
func TestStewardLogFiles_QuietForOverAnHour(t *testing.T) {
	t.Parallel()
	for name, settings := range map[string][]string{
		"default prefix":                   nil,
		"own prefix":                       {`file_prefix: "acme"`},
		"prefix that the steward's begins": {`file_prefix: "steward"`},
		"the steward's prefix":             {`file_prefix: "steward-events"`},
		"the steward's in other letters":   {`file_prefix: "Steward-Events"`},
		"the steward's as a path":          {`file_prefix: "x/../steward-events"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			cfg := logFilesConfig(t, dir, settings...)
			controller, steward := openLogs(t, cfg)
			writeLog(t, controller, "the controller's own", nil)
			writeStewardLog(t, steward, "before the quiet time")
			own := fileHolding(t, dir, "the controller's own")
			path := fileHolding(t, dir, "before the quiet time")
			setFileAge(t, own, 2*time.Hour)
			setFileAge(t, path, 2*time.Hour)

			requireKept(t, path)
			assert.FileExists(t, own)
			writeStewardLog(t, steward, "after the quiet time")
			assert.Equal(t, []string{"before the quiet time", "after the quiet time"}, stewardLogMessages(t, steward))
			assert.Equal(t, path, fileHolding(t, dir, "after the quiet time"))
		})
	}
}

// The controller's own log begins new files at the size that the YAML file sets,
// and max_files counts only its own ones.
func TestStewardLogFiles_ManyRotationsOfTheControllerLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := logFilesConfig(t, dir, "max_file_size: 4096", "max_files: 2")
	controller, steward := openLogs(t, cfg)
	writeStewardLog(t, steward, "before the rotations")
	path := fileHolding(t, dir, "before the rotations")
	setFileAge(t, path, 30*time.Minute)

	var rotated string
	for _, message := range []string{"first", "second", "third", "fourth"} {
		writeLog(t, controller, message+strings.Repeat(".", 5000), nil)
		if message == "first" {
			rotated = fileHolding(t, dir, "first.")
		}
		waitForNextSecond()
	}
	require.Eventually(t, func() bool {
		_, err := os.Stat(rotated)
		return os.IsNotExist(err)
	}, 10*time.Second, 10*time.Millisecond, "the first of four files is over max_files")

	requireKept(t, path)
	writeStewardLog(t, steward, "after the rotations")
	assert.Equal(t, []string{"before the rotations", "after the rotations"}, stewardLogMessages(t, steward))
}

// Each start uses one file of each log, so max_files starts keep the log of the first.
func TestStewardLogFiles_SeriesOfRestarts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := logFilesConfig(t, dir, "max_files: 3")
	var first, firstOfSteward string
	for start := range 3 {
		controller, steward := openLogs(t, cfg)
		message := "start " + strconv.Itoa(start)
		writeLog(t, controller, message, nil)
		writeStewardLog(t, steward, message+" of the steward log")
		if start == 0 {
			first = fileHolding(t, dir, `"start 0"`)
			firstOfSteward = fileHolding(t, dir, "start 0 of the steward log")
		}
		if start == 2 {
			requireKept(t, first)
			requireKept(t, firstOfSteward)
			assert.Equal(t, []string{"start 0 of the steward log", "start 1 of the steward log",
				"start 2 of the steward log"}, stewardLogMessages(t, steward))
		}
		require.NoError(t, steward.Close())
		require.NoError(t, controller.Close())
		waitForNextSecond()
	}
}

// The cleanup of the controller's own log entries does not replace the open file
// of the steward log.
func TestStewardLogFiles_CleanupOfTheControllerLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := logFilesConfig(t, dir, "compress_rotated: false")
	controller, steward := openLogs(t, cfg)
	writeLog(t, steward, "Mapped output variable", map[string]interface{}{"steward_id": logFilesSteward,
		"module": "workflow", "current_var": "zone", "value": "text that the cleanup looks for"})
	path := fileHolding(t, dir, "text that the cleanup looks for")
	setFileAge(t, path, 2*time.Hour)

	editor, ok := controller.GetProvider().(loginterfaces.StoredEntryEditor)
	require.True(t, ok)
	changed, err := editor.EditStored(workflow.PresentLogForm())(context.Background())
	require.NoError(t, err)
	assert.Zero(t, changed)

	writeStewardLog(t, steward, "after the cleanup")
	assert.Equal(t, path, fileHolding(t, dir, "after the cleanup"))
	assert.Equal(t, []string{"Mapped output variable", "after the cleanup"}, stewardLogMessages(t, steward))
}

// Steward entries in files with the prefix of the controller's own log are read
// together with those in the steward log's files, and stay where they are. A
// prefix that is no text leaves the default one.
func TestStewardLogFiles_ReadsEntriesUnderTheControllerPrefix(t *testing.T) {
	t.Parallel()
	for name, settings := range map[string][]string{
		"no prefix set":  nil,
		"prefix no text": {"file_prefix: 2026"},
		"empty setting":  {"file_prefix:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testReadsControllerPrefix(t, settings)
		})
	}
}

func testReadsControllerPrefix(t *testing.T, settings []string) {
	dir := t.TempDir()
	cfg := logFilesConfig(t, dir, settings...)
	older := filepath.Join(dir, "cfgms-"+time.Now().Add(-3*time.Hour).Format("2006-01-02-15-04-05")+".log")
	content := `{"timestamp":"` + time.Now().Add(-3*time.Hour).UTC().Format(time.RFC3339) +
		`","level":"INFO","message":"older entry","fields":{"steward_id":"` + logFilesSteward + `"}}` + "\n"
	require.NoError(t, os.WriteFile(older, []byte(content), 0o600))
	setFileAge(t, older, 3*time.Hour)

	steward := openStewardLog(t, cfg)
	writeStewardLog(t, steward, "new entry")
	requireKept(t, older)
	assert.Equal(t, []string{"older entry", "new entry"}, stewardLogMessages(t, steward))
	assert.Regexp(t, `^steward-events-\d{4}`, filepath.Base(fileHolding(t, dir, "new entry")))

	// The controller's own log compresses the file; it is read from there too.
	openControllerLog(t, cfg)
	require.Eventually(t, func() bool {
		_, err := os.Stat(older)
		return os.IsNotExist(err)
	}, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"older entry", "new entry"}, stewardLogMessages(t, steward))
}
