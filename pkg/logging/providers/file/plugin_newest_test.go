// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package file

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

func openTestProvider(t *testing.T, dir string) *FileProvider {
	t.Helper()
	p := &FileProvider{}
	require.NoError(t, p.Initialize(map[string]interface{}{
		"directory": dir, "file_prefix": "q", "compress_rotated": false, "flush_interval": "1h",
	}))
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// severalFiles writes three files of four entries each, one second apart.
func severalFiles(t *testing.T, base time.Time) *FileProvider {
	t.Helper()
	dir := t.TempDir()
	for file := 0; file < 3; file++ {
		p := openTestProvider(t, dir)
		for i := 0; i < 4; i++ {
			n := file*4 + i
			level := "INFO"
			if n%2 == 1 {
				level = "ERROR"
			}
			fields := map[string]interface{}{"log_kind": "entry", "log_source": []string{"steward", "launcher"}[n%2]}
			if n%4 == 0 {
				fields = map[string]interface{}{}
			}
			require.NoError(t, p.WriteEntry(context.Background(), interfaces.LogEntry{
				Timestamp: base.Add(time.Duration(n) * time.Second), Level: level, Message: fmt.Sprint(n), Fields: fields,
			}))
		}
		current := p.currentFile.Name()
		require.NoError(t, p.Close())
		require.NoError(t, os.Rename(current, filepath.Join(dir, fmt.Sprintf("q-part-%d.log", file))))
	}
	return openTestProvider(t, dir)
}

func messages(entries []interfaces.LogEntry) []string {
	out := []string{}
	for _, e := range entries {
		out = append(out, e.Message)
	}
	return out
}

func TestQueryTimeRange_NewestLimitOverAllFiles(t *testing.T) {
	base := time.Now().Add(-time.Hour)
	p := severalFiles(t, base)
	query := func(limit int, desc bool, filters map[string]interface{}) []string {
		entries, err := p.QueryTimeRange(context.Background(), interfaces.TimeRangeQuery{
			StartTime: base.Add(-time.Minute), EndTime: time.Now(), Limit: limit, SortDesc: desc, Filters: filters,
		})
		require.NoError(t, err)
		return messages(entries)
	}

	assert.Equal(t, []string{"11", "10", "9"}, query(3, true, nil))
	assert.Equal(t, []string{"11"}, query(1, true, nil))
	assert.Len(t, query(100, true, nil), 12)
	assert.Len(t, query(3, false, nil), 3, "an ascending limit is unchanged")

	assert.Equal(t, []string{"10", "6"}, query(2, true, map[string]interface{}{"log_kind": "entry", "log_source": "steward"}))
	assert.Equal(t, []string{"11", "10"}, query(2, true, map[string]interface{}{"log_source": []string{"steward", "launcher"}}))
	assert.Equal(t, []string{"11", "9"}, query(2, true, map[string]interface{}{"level": []string{"ERROR", "FATAL"}}))
	assert.Equal(t, []string{"8", "4", "0"}, query(5, true, map[string]interface{}{"log_kind": nil}),
		"a nil filter value selects entries without the field")
}

func TestQueryTimeRange_StopsForACallerThatIsGone(t *testing.T) {
	base := time.Now().Add(-time.Hour)
	p := severalFiles(t, base)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := p.QueryTimeRange(ctx, interfaces.TimeRangeQuery{StartTime: base.Add(-time.Minute), EndTime: time.Now()})
	assert.ErrorIs(t, err, context.Canceled)
}

// A failed flush is counted, also one of a rotation that no caller sees.
func TestFlushFailures_CountsAFailedRotation(t *testing.T) {
	ctx := context.Background()
	p := openTestProvider(t, t.TempDir())
	require.NoError(t, p.WriteEntry(ctx, interfaces.LogEntry{Timestamp: time.Now(), Message: "buffered"}))
	before := p.FlushFailures()

	p.mutex.Lock()
	require.NoError(t, p.currentFile.Close()) // the buffered entry can no longer reach the file
	err := p.rotateLogFile()
	p.mutex.Unlock()
	require.NoError(t, err)

	assert.NoError(t, p.Flush(ctx), "the new file is fine")
	assert.Equal(t, before+1, p.FlushFailures())
}

// A file is read exactly once while it is being compressed and after.
func TestQueryTimeRange_ReadsAFileBeingCompressedOnce(t *testing.T) {
	base := time.Now().Add(-time.Hour)
	p := severalFiles(t, base)
	original := filepath.Join(p.config.Directory, "q-part-0.log")
	info, err := os.Stat(original)
	require.NoError(t, err)
	content, err := os.ReadFile(original) // #nosec G304 -- test-owned temp directory
	require.NoError(t, err)
	query := interfaces.TimeRangeQuery{StartTime: base.Add(-time.Minute), EndTime: time.Now(), Limit: 100, SortDesc: true}

	require.NoError(t, p.compressFile(original))
	entries, err := p.QueryTimeRange(context.Background(), query)
	require.NoError(t, err)
	assert.Len(t, entries, 12)
	compressed, err := os.Stat(original + ".gz")
	require.NoError(t, err)
	assert.WithinDuration(t, info.ModTime(), compressed.ModTime(), time.Second, "the cleanup deletes the oldest log, not the oldest compression")

	require.NoError(t, os.WriteFile(original, content, 0o600)) // both forms exist
	entries, err = p.QueryTimeRange(context.Background(), query)
	require.NoError(t, err)
	assert.Len(t, entries, 12)

	// Listed before, compressed since.
	require.NoError(t, os.Remove(original))
	entries, err = p.parseLogFile(original, query)
	require.NoError(t, err)
	assert.Len(t, entries, 4)
	modTime, err := logFileModTime(original)
	require.NoError(t, err)
	assert.True(t, modTime.Equal(compressed.ModTime()))
}

func TestHeldSince_IsTheStartOfTheOldestFile(t *testing.T) {
	dir := t.TempDir()
	p := openTestProvider(t, dir)
	since, err := p.HeldSince()
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), since, time.Minute)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "q-2026-01-02-03-04-05.log.gz"), nil, 0o600))
	since, err = p.HeldSince()
	require.NoError(t, err)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.Local), since)
}
