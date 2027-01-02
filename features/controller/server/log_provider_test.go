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

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/pkg/logging"
	loginterfaces "github.com/cfgis/cfgms/pkg/logging/interfaces"
	_ "github.com/cfgis/cfgms/pkg/logging/providers/file"
)

// The controller's own log begins a new file at the max_file_size that its YAML file
// sets, and keeps max_files of them.
func TestLogProviderConfig_FileLimitsFromYAML(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "controller.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`metrics_listen_addr: "127.0.0.1:0"
logging:
  provider: file
  config:
    directory: `+strconv.Quote(filepath.ToSlash(dir))+`
    flush_interval: "20ms"
    max_file_size: 4096
    max_files: 2
`), 0o600))
	cfg, err := config.LoadWithPath(path)
	require.NoError(t, err)
	settings, err := LogProviderConfig(cfg, nil)
	require.NoError(t, err)
	log, err := logging.NewLoggingManager(&logging.LoggingConfig{
		Provider: LogProvider(cfg), Level: "INFO", ServiceName: "controller", Component: "main", BatchSize: 1, Config: settings,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = log.Close() })

	files := func() []string {
		found, err := filepath.Glob(filepath.Join(dir, "cfgms-*"))
		require.NoError(t, err)
		return found
	}
	first := files()
	require.Len(t, first, 1)
	for range 3 {
		require.NoError(t, log.WriteEntry(context.Background(), loginterfaces.LogEntry{
			Timestamp: time.Now(), Level: "INFO", Message: strings.Repeat(".", 5000)}))
		require.NoError(t, log.Flush(context.Background()))
		// A log file is named after the second in which it is opened.
		now := time.Now()
		time.Sleep(now.Truncate(time.Second).Add(time.Second + 10*time.Millisecond).Sub(now))
	}
	require.Eventually(t, func() bool {
		_, err := os.Stat(first[0])
		return os.IsNotExist(err) && len(files()) == 2
	}, time.Minute, 10*time.Millisecond, "the first file is over max_files")
}
