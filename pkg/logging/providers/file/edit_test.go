// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

var (
	_ interfaces.StoredEntryEditor = (*FileProvider)(nil)
	_ interfaces.LoggingProvider   = (*FileProvider)(nil)
)

const (
	storedName = "test-2026-01-02-03-04-05.log"
	keptLine   = `{"timestamp":"2026-01-02T03:04:05Z","level":"INFO","message":"keep <&> me","fields":{"b":1,"a":1.50}}`
	oldLine    = `{"timestamp":"2026-01-02T03:04:05Z","later":{"message":"old text","x":[1, 2]},"level":"INFO","message":"old text","new_field":{"n":9007199254740993},"fields":{"big":9007199254740993,"word":"old"},"tail":"\"message\":\"old text\""}`
	newLine    = `{"timestamp":"2026-01-02T03:04:05Z","later":{"message":"old text","x":[1, 2]},"level":"INFO","message":"new text","new_field":{"n":9007199254740993},"fields":{"big":9007199254740993,"word":"new"},"tail":"\"message\":\"old text\""}`
)

// wordEdit replaces "old" by "new" and counts the calls of its functions.
type wordEdit struct {
	entries, damaged atomic.Int64
}

func (w *wordEdit) edit() interfaces.StoredEntryEdit {
	return interfaces.StoredEntryEdit{
		Entry: func(entry *interfaces.LogEntry) bool {
			w.entries.Add(1)
			before := entry.Message
			entry.Message = strings.ReplaceAll(before, "old", "new")
			changed := entry.Message != before
			if entry.Fields["word"] == "old" {
				entry.Fields["word"] = "new"
				changed = true
			}
			return changed
		},
		Damaged: func(line string) (string, bool) {
			w.damaged.Add(1)
			return strings.ReplaceAll(line, "old", "new"), strings.Contains(line, "old")
		},
	}
}

func openProvider(t *testing.T, dir string, extra map[string]interface{}) *FileProvider {
	t.Helper()
	config := map[string]interface{}{
		"directory":        dir,
		"file_prefix":      "test",
		"max_files":        1000,
		"compress_rotated": false,
		"flush_interval":   "1h",
	}
	for k, v := range extra {
		config[k] = v
	}
	p := &FileProvider{}
	require.NoError(t, p.Initialize(config))
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func gzipped(t *testing.T, content string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, err := io.WriteString(gz, content)
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	return buf.String()
}

// putFile writes a file that was last changed two hours ago.
func putFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
	setAge(t, path, 2*time.Hour)
	return path
}

func setAge(t *testing.T, path string, age time.Duration) {
	t.Helper()
	at := time.Now().Add(-age)
	require.NoError(t, os.Chtimes(path, at, at))
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	if !isCompressed(path) {
		return string(content)
	}
	gz, err := gzip.NewReader(bytes.NewReader(content))
	require.NoError(t, err)
	content, err = io.ReadAll(gz)
	require.NoError(t, err)
	return string(content)
}

func fileInfo(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	os.SameFile(info, info) // Windows reads the file's identity here
	return info
}

func requireUntouched(t *testing.T, path string, before os.FileInfo) {
	t.Helper()
	require.True(t, sameContent(before, fileInfo(t, path)), "%s was touched", filepath.Base(path))
}

func requireNoTemp(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		require.False(t, strings.HasSuffix(entry.Name(), ".tmp"), "temporary file %s left", entry.Name())
	}
}

func TestEditStored_ClosedFiles(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	before := keptLine + "\n\n  \n" + oldLine + "\r\n" + keptLine + "\n" + oldLine
	after := keptLine + "\n\n  \n" + newLine + "\r\n" + keptLine + "\n" + newLine
	plain := putFile(t, dir, storedName, before)
	compressed := putFile(t, dir, "test-2026-01-02-03-04-06.log.gz", gzipped(t, before))
	same := putFile(t, dir, "test-2026-01-02-03-04-07.log", keptLine+"\n")
	require.NoError(t, os.Chmod(plain, 0640))
	plainInfo, compressedInfo, sameInfo := fileInfo(t, plain), fileInfo(t, compressed), fileInfo(t, same)

	words := &wordEdit{}
	pass := p.EditStored(words.edit())
	changed, err := pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 4, changed)

	assert.Equal(t, after, readFile(t, plain))
	assert.Equal(t, after, readFile(t, compressed))
	requireUntouched(t, same, sameInfo)
	requireNoTemp(t, dir)
	for path, old := range map[string]os.FileInfo{plain: plainInfo, compressed: compressedInfo} {
		now := fileInfo(t, path)
		assert.False(t, os.SameFile(old, now), "the file is replaced, not written in place")
		assert.True(t, old.ModTime().Equal(now.ModTime()), "mod time stays")
		assert.Equal(t, old.Mode(), now.Mode(), "mode stays")
	}

	calls := words.entries.Load()
	changed, err = pass(context.Background())
	require.NoError(t, err)
	assert.Zero(t, changed)
	assert.Equal(t, calls, words.entries.Load(), "a completed file is not read again")

	// A file that changes after it was completed is read again.
	putFile(t, dir, filepath.Base(same), keptLine+"\n"+oldLine+"\n")
	changed, err = pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, changed)
}

func TestEditStored_ForgetsRemovedFiles(t *testing.T) {
	dir := t.TempDir()
	path := putFile(t, dir, storedName, keptLine+"\n")
	e := newEntryEditor(nil, FileConfig{Directory: dir, FilePrefix: "test"}, &sync.Mutex{}, (&wordEdit{}).edit())
	_, err := e.run(context.Background())
	require.NoError(t, err)
	require.Contains(t, e.done, path)
	require.NoError(t, os.Remove(path))
	_, err = e.run(context.Background())
	require.NoError(t, err)
	assert.Empty(t, e.done)
}

func TestEditStored_LeavesOtherFilesAlone(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	outside := putFile(t, t.TempDir(), "outside.log", oldLine+"\n")
	link := filepath.Join(dir, "test-2026-01-02-03-04-09.log")
	if err := os.Symlink(outside, link); err != nil {
		link = "" // Windows without the right to create links
	}
	infos := map[string]os.FileInfo{outside: fileInfo(t, outside)}
	for _, name := range []string{
		"test-events-2026-01-02-03-04-05.log",
		"mytest-2026-01-02-03-04-05.log",
		"test-2026-01-02-03-04-05.log.bak",
		"test-2026-01-02.log",
		"test.log",
	} {
		path := putFile(t, dir, name, oldLine+"\n")
		infos[path] = fileInfo(t, path)
	}
	recent := putFile(t, dir, storedName, oldLine+"\n")
	setAge(t, recent, 50*time.Minute)
	infos[recent] = fileInfo(t, recent)

	pass := p.EditStored((&wordEdit{}).edit())
	changed, err := pass(context.Background())
	require.NoError(t, err)
	assert.Zero(t, changed)
	for path, info := range infos {
		requireUntouched(t, path, info)
	}
	if link != "" {
		assert.NotZero(t, fileInfo(t, link).Mode()&os.ModeSymlink)
	}

	setAge(t, recent, 61*time.Minute)
	changed, err = pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, changed)
	assert.Equal(t, newLine+"\n", readFile(t, recent))
}

func writeMessage(t *testing.T, p *FileProvider, message string) {
	t.Helper()
	require.NoError(t, p.WriteEntry(context.Background(), interfaces.LogEntry{Timestamp: time.Now(), Level: "INFO", Message: message}))
}

// openProviderOver opens a provider whose file existed with content. A file name
// has a resolution of one second, so there is a file for each of the next ones.
func openProviderOver(t *testing.T, dir, content string, extra map[string]interface{}) *FileProvider {
	t.Helper()
	now := time.Now()
	var paths []string
	for i := range 10 {
		paths = append(paths, putFile(t, dir, logFileName("test", now.Add(time.Duration(i)*time.Second)), content))
		require.NoError(t, os.Chtimes(paths[i], now, now), "a recent file is not compressed")
	}
	p := openProvider(t, dir, extra)
	require.Contains(t, paths, p.currentFileName())
	for _, path := range paths {
		if path != p.currentFileName() {
			require.NoError(t, os.Remove(path))
		}
	}
	return p
}

// What the provider writes itself never rotates the file, whatever is in it.
func TestEditStored_OwnEntriesDoNotRotateTheOpenFile(t *testing.T) {
	p := openProvider(t, t.TempDir(), nil)
	writeMessage(t, p, "old")
	require.NoError(t, p.Flush(context.Background()))
	current := p.currentFileName()
	words := &wordEdit{}
	pass := p.EditStored(words.edit())
	for range 3 {
		changed, err := pass(context.Background())
		require.NoError(t, err)
		assert.Zero(t, changed)
	}
	assert.Equal(t, current, p.currentFileName())
	assert.Zero(t, words.entries.Load())
	assert.Contains(t, readFile(t, current), `"old"`)
}

func TestEditStored_OpenFileWithoutChangeIsNotRotated(t *testing.T) {
	p := openProviderOver(t, t.TempDir(), keptLine+"\n"+oldLine, nil)
	writeMessage(t, p, "old")
	require.NoError(t, p.Flush(context.Background()))
	current := p.currentFileName()
	words := &wordEdit{}
	changed, err := p.EditStored(words.edit())(context.Background())
	require.NoError(t, err)
	assert.Zero(t, changed)
	assert.EqualValues(t, 1, words.entries.Load(), "only the complete lines from before")
	assert.Equal(t, current, p.currentFileName())
}

func TestEditStored_OpenFileIsRotatedAndNoLineIsLost(t *testing.T) {
	const writers = 4
	dir := t.TempDir()
	first := `{"timestamp":"2026-01-02T03:04:05Z","level":"INFO","message":"old first"}` + "\n"
	p := openProviderOver(t, dir, first, map[string]interface{}{"compress_rotated": true})
	opened := p.currentFileName()

	done := make(chan struct{})
	counts := make([]int, writers)
	errs := make([]error, writers)
	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for errs[w] == nil {
				select {
				case <-done:
					return
				default:
				}
				entry := interfaces.LogEntry{Timestamp: time.Now(), Level: "INFO", Message: fmt.Sprintf("line %d/%d", w, counts[w])}
				if errs[w] = p.WriteEntry(context.Background(), entry); errs[w] == nil {
					counts[w]++
				}
				time.Sleep(100 * time.Microsecond)
			}
		}()
	}
	changed, err := p.EditStored((&wordEdit{}).edit())(context.Background())
	close(done)
	wg.Wait()
	require.NoError(t, err)
	assert.Equal(t, 1, changed)
	assert.NotEqual(t, opened, p.currentFileName())
	assert.True(t, strings.Contains(readFile(t, opened), `"new first"`))
	require.NoError(t, p.Close())

	seen := map[string]int{}
	files, err := filepath.Glob(filepath.Join(dir, "test-*"))
	require.NoError(t, err)
	assert.Len(t, files, 2, "one rotation")
	for _, path := range files {
		for _, line := range strings.Split(strings.TrimSpace(readFile(t, path)), "\n") {
			var entry interfaces.LogEntry
			require.NoError(t, json.Unmarshal([]byte(line), &entry))
			seen[entry.Message]++
		}
	}
	want := map[string]int{"new first": 1}
	for w := range writers {
		require.NoError(t, errs[w])
		for i := range counts[w] {
			want[fmt.Sprintf("line %d/%d", w, i)] = 1
		}
	}
	assert.Equal(t, want, seen)
}

func TestEditStored_DamagedLines(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	cut := `{"timestamp":"2026-01-02T03:04:05Z","message":"old te`
	path := putFile(t, dir, storedName, "null\n"+keptLine+"old\n"+keptLine+"\n"+cut)
	words := &wordEdit{}
	edit := words.edit()
	damaged := edit.Damaged
	edit.Damaged = func(line string) (string, bool) {
		text, changed := damaged(line)
		return text + "\r\n", changed
	}
	changed, err := p.EditStored(edit)(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, changed)
	assert.Equal(t, "null\n"+keptLine+"new\n"+keptLine+"\n"+strings.ReplaceAll(cut, "old", "new"), readFile(t, path))
}

func TestEditStored_FailingFilesDoNotStopOthers(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	whole := gzipped(t, strings.Repeat(oldLine+"\n", 50))
	broken := map[string]string{
		"test-2026-01-02-03-04-01.log.gz": whole[:len(whole)-6],
		"test-2026-01-02-03-04-02.log.gz": oldLine + "\n",
		"test-2026-01-02-03-04-03.log":    oldLine + "\n" + strings.Repeat("old", maxStoredLine/3+1) + "\n",
	}
	infos := map[string]os.FileInfo{}
	for name, content := range broken {
		infos[putFile(t, dir, name, content)] = fileInfo(t, filepath.Join(dir, name))
	}
	good := putFile(t, dir, storedName, oldLine+"\n")

	changed, err := p.EditStored((&wordEdit{}).edit())(context.Background())
	require.Error(t, err)
	assert.Equal(t, 1, changed)
	assert.Equal(t, newLine+"\n", readFile(t, good))
	for path, info := range infos {
		requireUntouched(t, path, info)
		assert.Contains(t, err.Error(), filepath.Base(path))
	}
	assert.NotContains(t, err.Error(), "old")
	requireNoTemp(t, dir)
}

func TestEditStored_LongestLine(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("x", maxStoredLine-3) + "old"
	path := putFile(t, dir, storedName, long+"\n"+long)
	files := NewStoredFiles(&FileConfig{Directory: dir, FilePrefix: "test"})
	changed, err := files.EditStored((&wordEdit{}).edit())(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, changed)
	want := strings.TrimSuffix(long, "old") + "new"
	assert.True(t, want+"\n"+want == readFile(t, path))
}

func TestEditStored_EntryThatCannotBeEncoded(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	path := putFile(t, dir, storedName, oldLine+"\n")
	info := fileInfo(t, path)
	_, err := p.EditStored(interfaces.StoredEntryEdit{Entry: func(entry *interfaces.LogEntry) bool {
		entry.Fields["big"] = json.Number("old text")
		return true
	}})(context.Background())
	require.ErrorIs(t, err, errNotEncodable)
	assert.NotContains(t, err.Error(), "old text")
	requireUntouched(t, path, info)
	requireNoTemp(t, dir)
}

func TestEditStored_FileChangedDuringEditIsLeft(t *testing.T) {
	dir := t.TempDir()
	path := putFile(t, dir, storedName, oldLine+"\n")
	words := &wordEdit{}
	edit := words.edit()
	entry := edit.Entry
	edit.Entry = func(e *interfaces.LogEntry) bool {
		if words.entries.Load() == 1 { // the scan is done, the file is being rewritten
			assert.NoError(t, os.WriteFile(path, []byte(keptLine+"\n"+oldLine+"\n"), 0600))
		}
		return entry(e)
	}
	files := NewStoredFiles(&FileConfig{Directory: dir, FilePrefix: "test"})
	changed, err := files.EditStored(edit)(context.Background())
	require.NoError(t, err)
	assert.Zero(t, changed)
	assert.Equal(t, keptLine+"\n"+oldLine+"\n", readFile(t, path))
	requireNoTemp(t, dir)
}

func TestEditStored_RemovesLeftoverTempFiles(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	leftover := putFile(t, dir, ".test-edit-123.tmp", "x")
	recent := putFile(t, dir, ".test-edit-124.tmp", "x")
	setAge(t, recent, time.Minute)
	other := putFile(t, dir, ".test-events-edit-125.tmp", "x")
	_, err := p.EditStored(interfaces.StoredEntryEdit{})(context.Background())
	require.NoError(t, err)
	assert.NoFileExists(t, leftover)
	assert.FileExists(t, recent)
	assert.FileExists(t, other)
}

// pausedPass starts a pass that is rewriting its first file when it returns.
// The pass goes on when resume is closed.
func pausedPass(t *testing.T, ctx context.Context, p *FileProvider, dir string) (paths []string, resume chan struct{}, result chan error) {
	t.Helper()
	for i := range 3 {
		paths = append(paths, putFile(t, dir, fmt.Sprintf("test-2026-01-02-03-04-0%d.log", i), strings.Repeat(oldLine+"\n", 3)))
	}
	words := &wordEdit{}
	edit := words.edit()
	entry := edit.Entry
	started := make(chan struct{})
	resume, result = make(chan struct{}), make(chan error, 1)
	edit.Entry = func(e *interfaces.LogEntry) bool {
		if words.entries.Load() == 2 { // one call in the scan, one in the rewrite
			close(started)
			<-resume
		}
		return entry(e)
	}
	go func() {
		_, err := p.EditStored(edit)(ctx)
		result <- err
	}()
	<-started
	return paths, resume, result
}

func requireOriginals(t *testing.T, dir string, paths []string) {
	t.Helper()
	requireNoTemp(t, dir)
	for _, path := range paths {
		require.Equal(t, strings.Repeat(oldLine+"\n", 3), readFile(t, path))
	}
}

func TestEditStored_CancelEndsPass(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	ctx, cancel := context.WithCancel(context.Background())
	paths, resume, result := pausedPass(t, ctx, p, dir)
	cancel()
	close(resume)
	require.ErrorIs(t, <-result, context.Canceled)
	requireOriginals(t, dir, paths)

	_, err := p.EditStored(interfaces.StoredEntryEdit{})(ctx)
	require.ErrorIs(t, err, context.Canceled)
}

func TestEditStored_CloseEndsPass(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	p.mutex.RLock()
	stop := p.stopRotation
	p.mutex.RUnlock()
	paths, resume, result := pausedPass(t, context.Background(), p, dir)
	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	<-stop
	select {
	case err := <-closed:
		t.Fatalf("Close returned while a pass was running: %v", err)
	default:
	}
	close(resume)
	require.NoError(t, <-closed)
	requireOriginals(t, dir, paths)
	require.ErrorIs(t, <-result, errProviderClosed)

	_, err := p.EditStored(interfaces.StoredEntryEdit{})(context.Background())
	require.ErrorIs(t, err, errProviderClosed)
}

func TestEditStored_BeforeInitialize(t *testing.T) {
	_, err := (&FileProvider{}).EditStored(interfaces.StoredEntryEdit{})(context.Background())
	require.ErrorIs(t, err, errProviderClosed)
}

func TestEditLine_Values(t *testing.T) {
	set := func(message string, fields map[string]interface{}) interfaces.StoredEntryEdit {
		return interfaces.StoredEntryEdit{Entry: func(entry *interfaces.LogEntry) bool {
			entry.Message, entry.Fields = message, fields
			return true
		}}
	}
	one := map[string]interface{}{"k": 1}
	for name, tc := range map[string]struct {
		edit       interfaces.StoredEntryEdit
		line, want string
	}{
		"fields become empty":   {set("m", nil), `{"message":"m","fields":{"a":1}}`, `{"message":"m","fields":{}}`},
		"no fields before":      {set("n", nil), `{"message":"m"}`, `{"message":"n"}`},
		"fields added":          {set("m", one), `{"message":"m","level":"INFO"} `, `{"message":"m","level":"INFO","fields":{"k":1}} `},
		"both added":            {set("n", one), `{}`, `{"message":"n","fields":{"k":1}}`},
		"white space":           {set("n", one), `{ "message" : "m" , "fields" : { "a": 2 } }`, `{ "message" : "n" , "fields" : {"k":1} }`},
		"other case":            {set("n", nil), `{"Message":"m"}`, `{"Message":"n"}`},
		"escaped key in string": {set("n", nil), `{"level":"\"message\":\"m\"","message":"m"}`, `{"level":"\"message\":\"m\"","message":"n"}`},
		"same after the edit":   {set("m", nil), `{"message":"m"}`, `{"message":"m"}`},
	} {
		t.Run(name, func(t *testing.T) {
			tc.edit.Damaged = func(line string) (string, bool) { return line, false }
			got, changed, err := editLine(tc.edit, []byte(tc.line+"\n"))
			require.NoError(t, err)
			assert.Equal(t, tc.want+"\n", string(got))
			assert.Equal(t, tc.want != tc.line, changed)
		})
	}
}

func TestNewStoredFiles(t *testing.T) {
	dir := t.TempDir()
	config := DefaultFileConfig()
	config.Directory, config.FilePrefix = dir, "test"
	path := putFile(t, dir, storedName, oldLine+"\n")
	compressed := putFile(t, dir, "test-2026-01-02-03-04-06.log.gz", gzipped(t, oldLine+"\n"))
	recent := putFile(t, dir, "test-2026-01-02-03-04-07.log", oldLine+"\n")
	setAge(t, recent, time.Minute)
	info := fileInfo(t, recent)

	words := &wordEdit{}
	pass := NewStoredFiles(config).EditStored(words.edit())
	assert.Zero(t, words.entries.Load(), "nothing is read before a pass")
	changed, err := pass(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, changed)
	assert.Equal(t, newLine+"\n", readFile(t, path))
	assert.Equal(t, newLine+"\n", readFile(t, compressed))
	requireUntouched(t, recent, info)

	calls := words.entries.Load()
	changed, err = pass(context.Background())
	require.NoError(t, err)
	assert.Zero(t, changed)
	assert.Equal(t, calls, words.entries.Load())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 3, "no file is added")
}

// Passes of one function run one after another: each entry is changed once.
func TestEditStored_ConcurrentPasses(t *testing.T) {
	dir := t.TempDir()
	for i := range 5 {
		putFile(t, dir, fmt.Sprintf("test-2026-01-02-03-04-0%d.log", i), oldLine+"\n")
	}
	pass := NewStoredFiles(&FileConfig{Directory: dir, FilePrefix: "test"}).EditStored((&wordEdit{}).edit())
	var total atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			changed, err := pass(context.Background())
			assert.NoError(t, err)
			total.Add(int64(changed))
		}()
	}
	wg.Wait()
	assert.EqualValues(t, 5, total.Load())
}

func TestNewStoredFiles_MissingDirectory(t *testing.T) {
	config := DefaultFileConfig()
	config.Directory = filepath.Join(t.TempDir(), "missing")
	changed, err := NewStoredFiles(config).EditStored((&wordEdit{}).edit())(context.Background())
	require.NoError(t, err)
	assert.Zero(t, changed)
	assert.NoDirExists(t, config.Directory)
}

func TestFileProvider_WritesTo(t *testing.T) {
	dir := t.TempDir()
	p := openProvider(t, dir, nil)
	sep := string(filepath.Separator)
	assert.True(t, p.WritesTo(&FileConfig{Directory: dir, FilePrefix: "test"}))
	assert.True(t, p.WritesTo(&FileConfig{Directory: dir + sep + "x" + sep + ".." + sep, FilePrefix: "test"}))
	assert.False(t, p.WritesTo(&FileConfig{Directory: dir, FilePrefix: "test-events"}))
	assert.False(t, p.WritesTo(&FileConfig{Directory: filepath.Dir(dir), FilePrefix: "test"}))
	assert.False(t, p.WritesTo(nil))
	assert.False(t, (&FileProvider{}).WritesTo(DefaultFileConfig()))
}
