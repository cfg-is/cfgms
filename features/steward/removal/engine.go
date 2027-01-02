// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
)

// The retry bounds: a file a stopping process still holds open (Windows) is
// released within seconds.
const (
	defaultRetryFor   = 15 * time.Second
	defaultRetryEvery = 500 * time.Millisecond
)

// Thing is how a ThingRef is checked and removed on this host.
type Thing struct {
	// Present reports whether it is there. nil means it cannot be queried: then
	// Remove must be idempotent and its result is the check.
	Present func() (bool, error)
	Remove  func() error
}

// Engine removes a footprint.
type Engine struct {
	Footprint Footprint
	Things    map[ThingID]Thing
	// RetryFor and RetryEvery bound the retries of a failing item; zero means
	// the defaults, a negative RetryFor means one attempt. RetryFor also
	// bounds the work on a Shared entry, which is given up soon after it.
	RetryFor, RetryEvery time.Duration
	// DeleteAtRestart schedules one file or empty folder for deletion at the
	// next restart of the device; nil where the OS has no such thing.
	DeleteAtRestart func(path string) error

	notes []string
}

// item is one thing or entry of a run.
type item struct {
	name   string
	remove func() error
	entry  Entry // zero for a thing
}

// Notes names what stayed on the device without being an error.
func (e *Engine) Notes() []string { return e.notes }

// Check reports every entry and identity folder that would be refused because
// of a link, and every folder with issued certificates the removal would delete. It changes
// nothing, so it runs before anything is stopped. Shared entries are left out: a
// user's link must not stop the removal.
func (e *Engine) Check() error {
	var errs []error
	seen := map[string]bool{}
	for _, entry := range slices.Concat(e.Footprint.Entries, e.Footprint.IdentityDirs) {
		if entry.Shared {
			continue
		}
		if err := refused(entry); err != nil && !seen[err.Error()] {
			seen[err.Error()] = true
			errs = append(errs, clean(err))
		}
	}
	for _, dir := range e.Footprint.IssuedCerts {
		if err := checkIssuedCerts(dir); err != nil {
			errs = append(errs, clean(err))
		}
	}
	return errors.Join(errs...)
}

// Run removes one stage: things, then paths, then folders that must be empty.
// It tries every item and returns an error naming each one that is left. What
// is left of a Shared entry is only a note, so that no user can stop the removal.
func (e *Engine) Run(stage Stage) error {
	var errs []error
	for _, it := range e.items(stage) {
		if err := e.attempt(it.remove, it.entry.Shared); err != nil {
			errs = append(errs, e.left(stage, it, err))
		}
	}
	return errors.Join(errs...)
}

// left deals with an item that could not be removed: it goes at the next
// restart, or is a note, or is the returned error.
func (e *Engine) left(stage Stage, it item, cause error) error {
	if e.restartCanRemove(stage, it.entry, cause) {
		err := e.scheduleDeletion(it.entry)
		if err == nil {
			e.notes = append(e.notes, it.name+": in use, goes at the next restart of the device; restart before you install CFGMS again")
			return nil
		}
		cause = fmt.Errorf("%w; scheduling it for the next restart failed: %w", cause, err)
	}
	if it.entry.Shared {
		e.notes = append(e.notes, fmt.Sprintf("%s: %v", it.name, clean(cause)))
		return nil
	}
	return fmt.Errorf("left on the device: %s: %w", it.name, clean(cause))
}

// restartCanRemove reports whether entry, the zero Entry for a thing, is a part
// of the program that the next restart can delete: not a refused link.
func (e *Engine) restartCanRemove(stage Stage, entry Entry, cause error) bool {
	return e.DeleteAtRestart != nil && stage == StageProgram && entry.Kind != 0 &&
		!entry.Shared && !errors.Is(cause, errPermanent)
}

// RemoveMSI removes the installed MSI product, when this host can have one.
func (e *Engine) RemoveMSI() error {
	thing, ok := e.Things[ThingMSI]
	if !ok {
		return nil
	}
	if err := e.attempt(func() error { return removeThing(thing) }, false); err != nil {
		return fmt.Errorf("left on the device: installer product: %w", clean(err))
	}
	return nil
}

func (e *Engine) items(stage Stage) []item {
	var items []item
	for _, ref := range e.Footprint.Things {
		if ref.Stage != stage {
			continue
		}
		thing := e.Things[ref.ID]
		items = append(items, item{name: ref.Name, remove: func() error { return removeThing(thing) }})
	}
	for _, entry := range orderedEntries(e.Footprint.Entries, stage) {
		items = append(items, item{
			name:   fmt.Sprintf("%q", entry.Path()),
			remove: func() error { return removeEntry(entry) },
			entry:  entry,
		})
	}
	return items
}

// orderedEntries returns the entries of stage with the folders that must be
// empty last, the deepest first.
func orderedEntries(all []Entry, stage Stage) []Entry {
	var entries []Entry
	for _, entry := range all {
		if entry.Stage == stage {
			entries = append(entries, entry)
		}
	}
	depth := func(entry Entry) int {
		if entry.Kind != KindEmptyDir {
			return int(^uint(0) >> 1)
		}
		return strings.Count(entry.Path(), string(filepath.Separator))
	}
	slices.SortStableFunc(entries, func(a, b Entry) int { return depth(b) - depth(a) })
	return entries
}

// attempt calls remove until it succeeds or the retry bound is over. With
// limited set, a call that does not return by then is abandoned: it works in a
// folder where any local user can make it hang.
func (e *Engine) attempt(remove func() error, limited bool) error {
	retryFor, every := e.RetryFor, e.RetryEvery
	if retryFor == 0 {
		retryFor = defaultRetryFor
	}
	if every == 0 {
		every = defaultRetryEvery
	}
	deadline := time.Now().Add(retryFor)
	limit := deadline
	if retryFor < 0 {
		limit = time.Now().Add(defaultRetryFor)
	}
	for {
		var err error
		if limited {
			err = within(time.Until(limit)+every, remove)
		} else {
			err = remove()
		}
		if err == nil || errors.Is(err, errPermanent) || !time.Now().Before(deadline) {
			return err
		}
		time.Sleep(every)
	}
}

// within returns the result of fn, or errTimedOut when it takes longer than d.
// The channel is buffered, so an abandoned fn can still end.
func within(d time.Duration, fn func() error) error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return errTimedOut
	}
}

var (
	errStillPresent = errors.New("still present after removal")
	// errPermanent marks a failure that another attempt cannot change.
	errPermanent = errors.New("will not be removed")
	errTimedOut  = fmt.Errorf("%w: the removal did not finish in time", errPermanent)
)

// linkError refuses to go through or into a link.
type linkError struct{ path string }

func (l linkError) Error() string {
	return fmt.Sprintf("%q is a link: CFGMS removes nothing behind a link; "+
		"remove the steward's files there by hand, then the link, then run again", l.path)
}

func (l linkError) Is(target error) bool { return target == errPermanent }

// cleanError keeps a crafted file name or tool output from forging output lines.
type cleanError struct{ err error }

func (c cleanError) Error() string { return logging.SanitizeLogValue(c.err.Error()) }
func (c cleanError) Unwrap() error { return c.err }

func clean(err error) error { return cleanError{err} }

// removeThing removes thing when it is there and checks that it is gone.
func removeThing(thing Thing) error {
	if thing.Remove == nil {
		return fmt.Errorf("%w: no way to remove it on this host", errPermanent)
	}
	if thing.Present == nil {
		return thing.Remove()
	}
	present, err := thing.Present()
	if err != nil || !present {
		return err
	}
	if err := thing.Remove(); err != nil {
		return err
	}
	present, err = thing.Present()
	if err == nil && present {
		return errStillPresent
	}
	return err
}

// isLink also covers Windows junctions, which Go reports as irregular files.
func isLink(info fs.FileInfo) bool { return info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 }

// absent reports whether err says that nothing is at a path, also because a
// part of the path is a file.
func absent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// look opens the base of entry and looks at the entry without following a link
// below it. info is nil when nothing is there, and only then may root be nil;
// a non-nil root is the caller's to close. A link in the way is a linkError. A
// link at the entry itself is returned when removing it is all there is to do:
// for a file, and in a folder every local user can write to.
func look(entry Entry) (root *os.Root, info fs.FileInfo, err error) {
	root, err = os.OpenRoot(entry.Base)
	if absent(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	info, err = lookBelow(root, entry)
	if err != nil || info == nil {
		_ = root.Close()
		return nil, nil, err
	}
	return root, info, nil
}

func lookBelow(root *os.Root, entry Entry) (fs.FileInfo, error) {
	parts := strings.Split(entry.Rel, string(filepath.Separator))
	for i := range parts {
		rel := filepath.Join(parts[:i+1]...)
		info, err := root.Lstat(rel)
		if absent(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		last := i == len(parts)-1
		switch {
		case isLink(info):
			return atLink(entry, rel, info, last)
		case last:
			return info, nil
		}
	}
	return nil, nil
}

// atLink decides about the link at rel, the last component of the entry or one
// before it.
func atLink(entry Entry, rel string, info fs.FileInfo, last bool) (fs.FileInfo, error) {
	if last && (entry.Kind == KindFile || entry.Shared) {
		return info, nil
	}
	if last && entry.Kind == KindEmptyDir {
		return nil, nil // nothing of the steward is there by itself
	}
	// A link with nothing behind it hides nothing: the entry is absent.
	behind := os.Lstat
	if last {
		behind = os.Stat
	}
	if _, err := behind(entry.Path()); absent(err) {
		return nil, nil
	}
	return nil, linkError{filepath.Join(entry.Base, rel)}
}

// issuedKey is the private key of a certificate below a store of the acme module,
// one folder for each domain (features/modules/extended/acme).
var issuedKey = regexp.MustCompile(`(^|/)acme/certificates/[^/]+/key\.pem$`)

// checkIssuedCerts refuses the removal while dir holds the key of a certificate
// that the acme module issued: a service of the device may use it. The store can
// be any folder of dir, so it looks in all of them but dir.Keep. It follows no link.
func checkIssuedCerts(dir Entry) error {
	root, _, err := look(dir)
	if root == nil {
		return err
	}
	defer func() { _ = root.Close() }()
	rel := filepath.ToSlash(dir.Rel)
	return fs.WalkDir(root.FS(), rel, func(path string, d fs.DirEntry, err error) error {
		if absent(err) {
			return nil // it went while the steward still runs
		}
		if child, ok := strings.CutPrefix(path, rel+"/"); ok && d.IsDir() && slices.Contains(dir.Keep, child) {
			return fs.SkipDir
		}
		if err != nil || !issuedKey.MatchString(path) {
			return err
		}
		store := filepath.Join(dir.Base, filepath.FromSlash(path), "..", "..")
		return fmt.Errorf("%q holds certificates that the acme module issued for services of this device: "+
			"move the ones in use to another folder, delete that folder, then run again", store)
	})
}

// refused reports why entry would not be removed because of a link.
func refused(entry Entry) error {
	root, _, err := look(entry)
	if root != nil {
		_ = root.Close()
	}
	return err
}

// removeEntry removes one entry and checks that it is gone.
func removeEntry(entry Entry) error {
	root, info, err := look(entry)
	if root == nil {
		return err
	}
	defer func() { _ = root.Close() }()

	switch {
	case isLink(info), entry.Kind == KindFile:
		return removeGone(root, entry.Rel, root.Remove)
	case entry.Kind == KindTree && (len(entry.Keep) == 0 || !info.IsDir()):
		return removeGone(root, entry.Rel, root.RemoveAll)
	case !info.IsDir():
		// Not the folder the entry is about. It is not opened either: opening a
		// FIFO blocks.
		return nil
	case entry.Kind == KindTree:
		kept := func(name string) bool {
			return slices.ContainsFunc(entry.Keep, func(k string) bool { return strings.EqualFold(k, name) })
		}
		if err := removeChildren(root, entry.Rel, func(name string) bool { return !kept(name) }); err != nil {
			return err
		}
		return removeIfEmpty(root, entry.Rel)
	case entry.Kind == KindMatching:
		return removeChildren(root, entry.Rel, func(name string) bool { return entry.matches(root, name) })
	default:
		return removeIfEmpty(root, entry.Rel)
	}
}

// removeGone removes rel and checks that nothing is there any more.
func removeGone(root *os.Root, rel string, remove func(string) error) error {
	if err := remove(rel); err != nil && !absent(err) {
		return err
	}
	_, err := root.Lstat(rel)
	switch {
	case absent(err):
		return nil
	case err != nil:
		return err
	}
	return errStillPresent
}

// list returns what is in the folder rel, sorted by name: a folder of the OS has
// no fixed order. The caller has checked that rel is one.
func list(root *os.Root, rel string) ([]os.DirEntry, error) {
	dir, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	children, err := dir.ReadDir(-1)
	slices.SortFunc(children, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return children, err
}

// removeChildren removes the matching children of the folder rel. It tries all
// of them and returns the first failure.
func removeChildren(root *os.Root, rel string, match func(string) bool) error {
	children, err := list(root, rel)
	if absent(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var first error
	for _, child := range children {
		if !match(child.Name()) {
			continue
		}
		if err := removeGone(root, filepath.Join(rel, child.Name()), root.RemoveAll); first == nil {
			first = err
		}
	}
	return first
}

func removeIfEmpty(root *os.Root, rel string) error {
	children, err := list(root, rel)
	if absent(err) {
		return nil
	}
	if err != nil || len(children) > 0 {
		return err
	}
	return removeGone(root, rel, root.Remove)
}

// scheduleDeletion schedules what is left of entry for the next restart, every
// folder after what is in it. No link is followed.
func (e *Engine) scheduleDeletion(entry Entry) error {
	root, info, err := look(entry)
	if root == nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if entry.Kind != KindMatching || !info.IsDir() {
		return e.schedule(root, entry, entry.Rel)
	}
	children, err := list(root, entry.Rel)
	if err != nil {
		return err
	}
	for _, child := range children {
		if !entry.matches(root, child.Name()) {
			continue
		}
		if err := e.schedule(root, entry, filepath.Join(entry.Rel, child.Name())); err != nil {
			return err
		}
	}
	return nil
}

// schedule schedules rel and, before it, everything in it. A folder that had to
// be empty is scheduled alone: what is in it is not the steward's.
func (e *Engine) schedule(root *os.Root, entry Entry, rel string) error {
	info, err := root.Lstat(rel)
	if absent(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsDir() && entry.Kind != KindEmptyDir {
		children, err := list(root, rel)
		if err != nil {
			return err
		}
		for _, child := range children {
			if err := e.schedule(root, entry, filepath.Join(rel, child.Name())); err != nil {
				return err
			}
		}
	}
	return e.DeleteAtRestart(filepath.Join(entry.Base, rel))
}
