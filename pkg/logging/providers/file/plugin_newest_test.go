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

// A rotation that cannot put the old file on disk is reported by the next Flush.
func TestFlush_ReportsFailedRotationOnce(t *testing.T) {
	ctx := context.Background()
	p := openTestProvider(t, t.TempDir())
	require.NoError(t, p.WriteEntry(ctx, interfaces.LogEntry{Timestamp: time.Now(), Message: "buffered"}))

	p.mutex.Lock()
	require.NoError(t, p.currentFile.Close()) // the buffered entry can no longer reach the file
	err := p.rotateLogFile()
	p.mutex.Unlock()
	require.NoError(t, err)

	assert.ErrorContains(t, p.Flush(ctx), "rotated log file may be incomplete")
	assert.NoError(t, p.Flush(ctx))
}
