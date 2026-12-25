// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package file

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/logging/interfaces"
)

// maxStoredLine is the longest line, without its newline, that a pass reads.
const maxStoredLine = 16 * 1024 * 1024

var (
	errProviderClosed = errors.New("log provider is closed")
	// errFileChanged ends the edit of a file that something else changed,
	// replaced or removed. The file is left for a later pass.
	errFileChanged = errors.New("log file changed during the edit")
)

// EditStored implements interfaces.StoredEntryEditor for the files in the
// provider's directory that have the provider's prefix.
//
// The file that the provider writes to is rotated when an entry changes that it
// had when the provider opened it, and only then. Any other file is left for a later pass until it has been
// unchanged for closedFileAge.
func (p *FileProvider) EditStored(edit interfaces.StoredEntryEdit) func(context.Context) (int, error) {
	return newEntryEditor(p, FileConfig{}, &p.compressMu, edit).run
}

// WritesTo reports whether the provider's directory and file prefix are those
// of config.
func (p *FileProvider) WritesTo(config *FileConfig) bool {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	return p.config != nil && config != nil && p.config.FilePrefix == config.FilePrefix &&
		sameDirectory(p.config.Directory, config.Directory)
}

// sameDirectory reports whether a and b name one directory, also through a link
// or in another spelling.
func sameDirectory(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

// storedFiles edits the log files of a directory that no provider of this
// process writes to.
type storedFiles struct {
	config  FileConfig
	filesMu sync.Mutex
}

// NewStoredFiles returns an editor for the log files that config's directory
// and prefix name, for a directory that no provider of this process writes to.
// Every file is left for a later pass until it has been unchanged for
// closedFileAge. Nothing is opened before a pass runs. The directory is never
// created; when it does not exist, a pass changes nothing and returns no error.
// config is used as it is: start from DefaultFileConfig to get valid values.
func NewStoredFiles(config *FileConfig) interfaces.StoredEntryEditor {
	return &storedFiles{config: *config}
}

// EditStored implements interfaces.StoredEntryEditor.
func (s *storedFiles) EditStored(edit interfaces.StoredEntryEdit) func(context.Context) (int, error) {
	return newEntryEditor(nil, s.config, &s.filesMu, edit).run
}

// fileState identifies the content of a log file.
type fileState struct {
	modTime time.Time
	size    int64
}

func stateOf(info fs.FileInfo) fileState {
	return fileState{modTime: info.ModTime(), size: info.Size()}
}

func (s fileState) equal(other fileState) bool {
	return s.size == other.size && s.modTime.Equal(other.modTime)
}

// entryEditor is the state that the passes of one EditStored call share.
type entryEditor struct {
	provider *FileProvider // nil when no provider writes to the files
	config   FileConfig    // used when provider is nil
	filesMu  *sync.Mutex   // held while a file is edited; a provider's compressMu
	edit     interfaces.StoredEntryEdit

	running chan struct{}        // holds one value while a pass runs
	done    map[string]fileState // completed files by path; used by the running pass
}

func newEntryEditor(p *FileProvider, config FileConfig, filesMu *sync.Mutex, edit interfaces.StoredEntryEdit) *entryEditor {
	if edit.Entry == nil {
		edit.Entry = func(*interfaces.LogEntry) bool { return false }
	}
	if edit.Damaged == nil {
		edit.Damaged = func(line string) (string, bool) { return line, false }
	}
	return &entryEditor{
		provider: p,
		config:   config,
		filesMu:  filesMu,
		edit:     edit,
		running:  make(chan struct{}, 1),
		done:     make(map[string]fileState),
	}
}

// editPass is one pass over the stored files.
type editPass struct {
	*entryEditor
	config FileConfig      // the configuration when the pass began
	stop   <-chan struct{} // closed when the provider closes; nil without a provider
}

// run makes one pass over the stored files.
func (e *entryEditor) run(ctx context.Context) (int, error) {
	pass := &editPass{entryEditor: e, config: e.config}
	if e.provider != nil {
		config, stop, err := e.provider.beginPass()
		if err != nil {
			return 0, err
		}
		defer e.provider.bgWg.Done()
		pass.config, pass.stop = config, stop
	}

	select {
	case e.running <- struct{}{}:
		defer func() { <-e.running }()
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-pass.stop:
		return 0, errProviderClosed
	}
	return pass.editFiles(ctx)
}

// beginPass registers a pass in p.bgWg, so that Close waits for it. As in
// rotateLogFile, p.initialized is checked under p.mutex, so Close's Wait sees
// every pass that was added.
func (p *FileProvider) beginPass() (FileConfig, <-chan struct{}, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if !p.initialized {
		return FileConfig{}, nil, errProviderClosed
	}
	p.bgWg.Add(1)
	return *p.config, p.stopRotation, nil
}

// ended returns an error when the pass has to end.
func (e *editPass) ended(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-e.stop:
		return errProviderClosed
	default:
		return nil
	}
}

// editFiles edits every stored file. A file that fails does not stop the others.
func (e *editPass) editFiles(ctx context.Context) (int, error) {
	if err := e.ended(ctx); err != nil {
		return 0, err
	}
	names, listErr := e.listFiles()
	errs := []error{listErr}
	total := 0
	for _, name := range names {
		if err := e.ended(ctx); err != nil {
			errs = append(errs, err)
			break
		}
		changed, err := e.editFile(ctx, filepath.Join(e.config.Directory, name))
		total += changed
		if err != nil {
			errs = append(errs, &editError{name: name, err: err})
		}
	}
	return total, errors.Join(errs...)
}

// tempNumber is what differs in the names of the temporary files of rewrite.
var tempNumber = regexp.MustCompile(`-edit-\d+\.tmp`)

// editError is the failure to edit one file. It has the same text each time the same thing
// goes wrong, so that a caller can tell a failure that stays from a new one.
type editError struct {
	name string
	err  error
}

func (e *editError) Error() string {
	return "failed to edit log file " + e.name + ": " + tempNumber.ReplaceAllString(e.err.Error(), "-edit-*.tmp")
}

func (e *editError) Unwrap() error { return e.err }

// listFiles returns the names of the stored files in order. It also removes
// temporary files that an interrupted pass left behind, and forgets the state of
// files that no longer exist.
func (e *editPass) listFiles() ([]string, error) {
	prefix := regexp.QuoteMeta(e.config.FilePrefix)
	stored, err := regexp.Compile(`^` + prefix + `-\d{4}(-\d{2}){5}\.log(\.gz)?$`)
	if err != nil {
		return nil, errors.New("the log file prefix is not valid text")
	}
	leftover, err := regexp.Compile(`^\.` + prefix + `-edit-\d+\.tmp$`)
	if err != nil {
		return nil, errors.New("the log file prefix is not valid text")
	}
	entries, err := os.ReadDir(e.config.Directory) // sorted by name
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("failed to list log files: %w", err)
	}

	var names []string
	var errs []error
	present := make(map[string]bool)
	for _, entry := range entries {
		switch name := entry.Name(); {
		case !entry.Type().IsRegular():
		case stored.MatchString(name):
			names = append(names, name)
			present[filepath.Join(e.config.Directory, name)] = true
		case leftover.MatchString(name):
			errs = append(errs, e.removeLeftover(name))
		}
	}
	maps.DeleteFunc(e.done, func(path string, _ fileState) bool { return !present[path] })
	return names, errors.Join(errs...)
}

// removeLeftover removes a temporary file unless it may still be in use. It
// holds filesMu because a temporary file has the old mod time of the original
// for the moment before it replaces it.
func (e *editPass) removeLeftover(name string) error {
	e.filesMu.Lock()
	defer e.filesMu.Unlock()
	path := filepath.Join(e.config.Directory, name)
	info, err := os.Lstat(path)
	if err == nil && !changedRecently(info) {
		err = os.Remove(path)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to remove temporary file %s: %w", name, err)
	}
	return nil
}

// editFile edits one stored file and returns how many entries it changed.
func (e *editPass) editFile(ctx context.Context, path string) (int, error) {
	if e.provider != nil {
		size, open, err := e.provider.openedSize(path)
		if err != nil {
			return 0, err
		}
		if open {
			return e.editOpenFile(ctx, path, size)
		}
	}
	e.filesMu.Lock()
	defer e.filesMu.Unlock()
	return e.editClosedFile(ctx, path, false)
}

// openedSize reports whether the provider writes to path, and which size the
// file had when the provider opened it.
func (p *FileProvider) openedSize(path string) (size int64, open bool, err error) {
	p.mutex.RLock()
	defer p.mutex.RUnlock()
	if !p.initialized {
		return 0, false, errProviderClosed
	}
	if !p.isOpenLocked(path) {
		return 0, false, nil
	}
	return p.sizeAtOpen, true, nil
}

// isOpenLocked reports whether the provider writes to path. The caller holds
// p.mutex.
func (p *FileProvider) isOpenLocked(path string) bool {
	return p.currentFile != nil && p.currentFile.Name() == path
}

// editOpenFile edits the file that the provider writes to, which had size bytes
// when the provider opened it. It rotates the file first, and only when an entry
// in those bytes changes: every rotation moves the oldest file closer to its
// removal through MaxFiles, so what is logged now must not cause one.
func (e *editPass) editOpenFile(ctx context.Context, path string, size int64) (int, error) {
	if size == 0 {
		return 0, nil
	}
	found, err := e.scanOpenFile(ctx, path, size)
	if err != nil || !found {
		return 0, err
	}
	return e.editRotated(ctx, path)
}

// editRotated edits path after the provider has begun a new file.
func (e *editPass) editRotated(ctx context.Context, path string) (int, error) {
	for {
		changed, wait, err := e.rotateAndEdit(ctx, path)
		if err != nil || wait == 0 {
			return changed, err
		}
		if err := e.sleep(ctx, wait); err != nil {
			return 0, err
		}
	}
}

// scanOpenFile reports whether an entry in the first size bytes of path would
// change. An incomplete last line is not looked at.
func (e *editPass) scanOpenFile(ctx context.Context, path string, size int64) (found bool, err error) {
	f, err := os.Open(path) // #nosec G304 - the provider's own log file
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	err = e.eachLine(ctx, io.LimitReader(f, size), func(line []byte) (bool, error) {
		if line[len(line)-1] != '\n' {
			return false, nil
		}
		var lineErr error
		_, found, lineErr = editLine(e.edit, line)
		return !found, lineErr
	})
	return found, err
}

// rotateAndEdit makes the provider write to a new file and edits path. A wait
// above zero means that nothing was done and the caller has to call again after
// that time. filesMu is held from before the rotation, so that the compression
// that a rotation starts cannot take the file first.
func (e *editPass) rotateAndEdit(ctx context.Context, path string) (changed int, wait time.Duration, err error) {
	e.filesMu.Lock()
	defer e.filesMu.Unlock()
	wait, err = e.provider.rotateFrom(path)
	if err != nil || wait > 0 {
		return 0, wait, err
	}
	changed, err = e.editClosedFile(ctx, path, true)
	return changed, 0, err
}

// rotateFrom rotates the log file if the provider still writes to path. A file
// name has a resolution of one second, so a rotation in the second in which path
// was opened would open path again. rotateFrom then does nothing and returns the
// time until the next second.
func (p *FileProvider) rotateFrom(path string) (time.Duration, error) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if !p.initialized {
		return 0, errProviderClosed
	}
	if !p.isOpenLocked(path) {
		return 0, nil
	}
	now := time.Now()
	if logFileName(p.config.FilePrefix, now) == filepath.Base(path) {
		return now.Truncate(time.Second).Add(time.Second).Sub(now), nil
	}
	// rotateLogFile ignores a failed flush, so flush here: after a failure the
	// provider keeps its file.
	if err := p.writer.Flush(); err != nil {
		return 0, fmt.Errorf("failed to flush buffer: %w", err)
	}
	return 0, p.rotateLogFile()
}

// sleep waits for d or until the pass has to end.
func (e *editPass) sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-e.stop:
		return errProviderClosed
	}
}

// editClosedFile edits a file that the provider does not write to. rotated means
// that the provider has just closed it; any other file that changed recently is
// left for a later pass. The caller holds filesMu.
func (e *editPass) editClosedFile(ctx context.Context, path string, rotated bool) (int, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil // compressed or removed since the files were listed
	}
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() || e.done[path].equal(stateOf(info)) {
		return 0, nil
	}
	if !rotated && changedRecently(info) {
		return 0, nil
	}

	changed, state, err := e.editContent(ctx, path, info)
	if errors.Is(err, errFileChanged) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	e.done[path] = state
	return changed, nil
}

// editContent rewrites the file if an entry in it changes. It returns the number
// of changed entries and the state of the file after the edit.
func (e *editPass) editContent(ctx context.Context, path string, info fs.FileInfo) (int, fileState, error) {
	found, err := e.scanClosedFile(ctx, path, info)
	if err != nil || !found {
		return 0, stateOf(info), err
	}
	return e.rewrite(ctx, path, info)
}

// scanClosedFile reports whether an entry in the file would change.
func (e *editPass) scanClosedFile(ctx context.Context, path string, info fs.FileInfo) (found bool, err error) {
	err = e.readStored(ctx, path, info, func(line []byte) (bool, error) {
		var lineErr error
		_, found, lineErr = editLine(e.edit, line)
		return !found, lineErr
	})
	return found, err
}

// rewrite replaces the file with one in which the entries are changed and every
// other line is the same. On an error the file stays as it is.
func (e *editPass) rewrite(ctx context.Context, path string, info fs.FileInfo) (int, fileState, error) {
	// The name does not begin with the prefix, so retention, queries and
	// compression do not take the temporary file for a log file.
	tmp, err := os.CreateTemp(e.config.Directory, "."+e.config.FilePrefix+"-edit-*.tmp")
	if err != nil {
		return 0, fileState{}, err
	}
	replaced := false
	defer func() {
		_ = tmp.Close() // already closed unless a step failed
		if !replaced {
			_ = os.Remove(tmp.Name())
		}
	}()

	changed, err := e.writeEdited(ctx, tmp, path, info)
	if err != nil {
		return 0, fileState{}, err
	}
	state, err := finishTemp(tmp, info)
	if err != nil {
		return 0, fileState{}, err
	}
	if err := e.ended(ctx); err != nil {
		return 0, fileState{}, err
	}
	if err := e.replace(tmp.Name(), path, info); err != nil {
		return 0, fileState{}, err
	}
	replaced = true
	syncDirectory(e.config.Directory)
	return changed, state, nil
}

// writeEdited writes the edited content of the file at path to tmp, compressed
// if that file is. It returns the number of changed entries.
func (e *editPass) writeEdited(ctx context.Context, tmp *os.File, path string, info fs.FileInfo) (int, error) {
	buffered := bufio.NewWriterSize(tmp, 64*1024)
	var out io.Writer = buffered
	finish := buffered.Flush
	if isCompressed(path) {
		gz, err := gzip.NewWriterLevel(buffered, e.config.CompressionLevel)
		if err != nil {
			return 0, err
		}
		out = gz
		finish = func() error { return errors.Join(gz.Close(), buffered.Flush()) }
	}

	count := 0
	err := e.readStored(ctx, path, info, func(line []byte) (bool, error) {
		edited, changed, err := editLine(e.edit, line)
		if err != nil {
			return false, err
		}
		if changed {
			count++
		}
		_, err = out.Write(edited)
		return true, err
	})
	if err != nil {
		return 0, err
	}
	return count, finish()
}

// finishTemp gives tmp the owner, mode and mod time of the original, writes it
// to disk and closes it. The mod time stays because retention, MaxFiles and
// queries go by it. The owner comes before the mode: a change of the owner can
// clear mode bits.
func finishTemp(tmp *os.File, original fs.FileInfo) (fileState, error) {
	if err := keepOwner(tmp, original); err != nil {
		return fileState{}, err
	}
	if err := tmp.Chmod(original.Mode()); err != nil {
		return fileState{}, err
	}
	if err := tmp.Sync(); err != nil {
		return fileState{}, err
	}
	if err := tmp.Close(); err != nil {
		return fileState{}, err
	}
	if err := os.Chtimes(tmp.Name(), time.Time{}, original.ModTime()); err != nil {
		return fileState{}, err
	}
	info, err := os.Lstat(tmp.Name())
	if err != nil {
		return fileState{}, err
	}
	return stateOf(info), nil
}

// replace puts tmp in the place of path if path is still the file that was read.
// It holds the provider's mutex for the check and the rename: after the system
// clock was set back, the provider could otherwise open path again in between.
func (e *editPass) replace(tmp, path string, original fs.FileInfo) error {
	if p := e.provider; p != nil {
		p.mutex.Lock()
		defer p.mutex.Unlock()
		if p.isOpenLocked(path) {
			return errFileChanged
		}
	}
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return errFileChanged
	}
	if err != nil {
		return err
	}
	if !sameContent(info, original) {
		return errFileChanged
	}
	return atomicfile.AtomicReplace(tmp, path)
}

// sameContent reports whether a and b are the same file with the same state.
func sameContent(a, b fs.FileInfo) bool {
	return os.SameFile(a, b) && stateOf(a).equal(stateOf(b))
}

func isCompressed(path string) bool {
	return strings.HasSuffix(path, ".gz")
}

// readStored calls fn for each line of the file at path, which info describes.
// The file is closed when readStored returns.
func (e *editPass) readStored(ctx context.Context, path string, info fs.FileInfo, fn func(line []byte) (bool, error)) error {
	f, err := os.Open(path) // #nosec G304 - a regular file from the listing of the log directory
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !sameContent(info, opened) {
		return errFileChanged
	}
	if !isCompressed(path) {
		return e.eachLine(ctx, f, fn)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	return e.eachLine(ctx, gz, fn)
}

// eachLine calls fn for each line of r, with the line's newline if it has one,
// until fn returns false or an error. The line is only valid during the call.
func (e *editPass) eachLine(ctx context.Context, r io.Reader, fn func(line []byte) (more bool, err error)) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxStoredLine+1)
	scanner.Split(splitAfterNewline)
	for scanner.Scan() {
		if err := e.ended(ctx); err != nil {
			return err
		}
		if more, err := fn(scanner.Bytes()); err != nil || !more {
			return err
		}
	}
	return scanner.Err()
}
