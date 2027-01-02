// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/logging/providers/file"
)

// storedLogFile writes a log file of the given minute with one older entry and one of
// another kind, last changed two hours ago.
func storedLogFile(t *testing.T, dir string, minute int, value string) string {
	t.Helper()
	path := filepath.Join(dir, fmt.Sprintf("cfgms-2026-11-02-10-%02d-00.log", minute))
	lines := `{"timestamp":"2026-11-02T10:00:00Z","level":"DEBUG","message":"Switch expression evaluated","fields":{"module":"workflow","expression":"${zone}","value":"` + value + `"}}` +
		"\n" + `{"timestamp":"2026-11-02T10:00:01Z","level":"INFO","message":"other","fields":{"value":"kept"}}` + "\n"
	require.NoError(t, os.WriteFile(path, []byte(lines), 0o600))
	past := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(path, past, past))
	return path
}

type logPass struct {
	changed  int
	finished bool
}

// Each editor's files are cleaned, one that fails does not hold back the others, a file
// that appears later is found by a later pass, and only the passes that changed an entry
// are given to the observer after the first one.
func TestLogCleanup(t *testing.T) {
	value := randomValue(t)
	first, second := t.TempDir(), t.TempDir()
	editor := func(dir string) *file.FileConfig {
		config := file.DefaultFileConfig()
		config.Directory = dir
		return config
	}
	path := storedLogFile(t, first, 1, value)
	other := storedLogFile(t, second, 1, value)
	broken := filepath.Join(first, "cfgms-2026-11-02-09-00-00.log.gz")
	require.NoError(t, os.WriteFile(broken, []byte("no gzip"), 0o600))
	past := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(broken, past, past))

	passes := make(chan logPass, 100)
	stop := startLogCleanup(workflow.PresentLogForm(), logging.NewNoopLogger(), quickPace,
		func(changed int, finished bool) { passes <- logPass{changed, finished} },
		file.NewStoredFiles(editor(first)), file.NewStoredFiles(editor(second)))
	t.Cleanup(stop)
	next := func() logPass {
		t.Helper()
		select {
		case p := <-passes:
			return p
		case <-time.After(30 * time.Second):
			require.Fail(t, "no pass was observed")
			return logPass{}
		}
	}
	assert.Equal(t, logPass{changed: 2}, next())
	for _, cleaned := range []string{path, other} {
		content, err := atomicfile.ReadFile(cleaned)
		require.NoError(t, err)
		assert.NotContains(t, string(content), value)
		assert.Contains(t, string(content), `"expression":"${zone}"`)
		assert.Contains(t, string(content), `"value":"kept"`)
	}

	require.Eventually(t, func() bool { return os.Remove(broken) == nil }, 10*time.Second, time.Millisecond,
		"a pass can have the file open, which prevents it on Windows")
	later := storedLogFile(t, first, 2, value)
	assert.Equal(t, 1, next().changed)
	content, err := atomicfile.ReadFile(later)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(content), value))

	stop()
	stop()
	assert.Empty(t, passes, "a pass that changes nothing is not observed")
}

// The first pass is observed when it changes nothing too, and no editor is no cleanup.
func TestLogCleanup_NothingStored(t *testing.T) {
	config := file.DefaultFileConfig()
	config.Directory = filepath.Join(t.TempDir(), "none")
	passes := make(chan logPass, 100)
	stop := startLogCleanup(workflow.PresentLogForm(), nil, quickPace,
		func(changed int, finished bool) { passes <- logPass{changed, finished} }, file.NewStoredFiles(config))
	select {
	case p := <-passes:
		assert.Equal(t, logPass{finished: true}, p)
	case <-time.After(30 * time.Second):
		assert.Fail(t, "no pass was observed")
	}
	stop()
	assert.Empty(t, passes)

	StartLogCleanup(workflow.PresentLogForm(), nil, nil)()
}

// A failure that stays is returned once, so it is logged once and the next pass waits for
// the hour. A different one, and the same one after a pass without it, is returned again.
func TestLogCleanup_LastingFailureIsReportedOnce(t *testing.T) {
	config := file.DefaultFileConfig()
	config.Directory = t.TempDir()
	damaged := func(hour int) string {
		path := filepath.Join(config.Directory, fmt.Sprintf("cfgms-2026-11-02-%02d-00-00.log.gz", hour))
		require.NoError(t, os.WriteFile(path, []byte("no gzip"), 0o600))
		past := time.Now().Add(-2 * time.Hour)
		require.NoError(t, os.Chtimes(path, past, past))
		return path
	}
	var observed []logPass
	c := &logCleanup{logger: logging.NewNoopLogger(), first: true,
		observe: func(changed int, finished bool) { observed = append(observed, logPass{changed, finished}) },
		passes:  []func(context.Context) (int, error){file.NewStoredFiles(config).EditStored(workflow.PresentLogForm())}}
	first := damaged(1)
	require.Error(t, c.run(t.Context()))
	require.NoError(t, c.run(t.Context()), "the same failure")

	value := randomValue(t)
	cleaned := storedLogFile(t, config.Directory, 1, value)
	require.NoError(t, c.run(t.Context()))
	content, err := os.ReadFile(cleaned) // #nosec G304 - a file of this test
	require.NoError(t, err)
	assert.NotContains(t, string(content), value, "the other files are cleaned all the same")
	assert.Equal(t, []logPass{{}, {changed: 1}}, observed)

	second := damaged(2)
	require.Error(t, c.run(t.Context()), "another file fails too")
	require.NoError(t, os.Remove(first))
	require.NoError(t, os.Remove(second))
	require.NoError(t, c.run(t.Context()))
	damaged(1)
	require.Error(t, c.run(t.Context()), "it failed, was well, and fails again")
}
