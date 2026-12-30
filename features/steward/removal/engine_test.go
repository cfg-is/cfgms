// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func symlink(t *testing.T, target, link string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(link), 0o750))
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("creating a symlink needs a privilege this account lacks: %v", err)
		}
		t.Fatal(err)
	}
}

// entry is a StageData entry at rel below base.
func entry(base, rel string, kind Kind) Entry {
	return Entry{Base: base, Rel: filepath.FromSlash(rel), Kind: kind, Stage: StageData}
}

// once is an engine over entries that tries everything one time.
func once(entries ...Entry) *Engine {
	return &Engine{Footprint: Footprint{Entries: entries}, RetryFor: -1}
}

func TestAParentLinkIsRefused(t *testing.T) {
	for _, kind := range []Kind{KindFile, KindTree, KindEmptyDir, KindMatching} {
		base, outside := t.TempDir(), t.TempDir()
		link := filepath.Join(base, "Library")
		symlink(t, outside, link)
		e := once(entry(base, "Library/cfgms", kind))

		require.NoError(t, e.Check(), "nothing is behind the link: the entry is absent")
		require.NoError(t, e.Run(StageData))

		seed(t, outside, []string{"/cfgms/keep"})
		for _, err := range []error{e.Check(), e.Run(StageData)} {
			require.ErrorIs(t, err, errPermanent)
			assert.ErrorContains(t, err, "is a link: CFGMS removes nothing behind a link")
			assert.ErrorContains(t, err, filepath.Base(link))
		}
		assert.FileExists(t, filepath.Join(outside, "cfgms", "keep"))
		assert.FileExists(t, filepath.Join(link, "cfgms", "keep"), "the link stays too")
	}
}

func TestALinkToAFolderEntryIsRefused(t *testing.T) {
	for _, kind := range []Kind{KindTree, KindMatching} {
		base, outside := t.TempDir(), t.TempDir()
		link := filepath.Join(base, "cfgms")
		symlink(t, filepath.Join(outside, "gone"), link)
		e := once(entry(base, "cfgms", kind))

		require.NoError(t, e.Check(), "a dangling link hides nothing")
		require.NoError(t, e.Run(StageData))

		seed(t, outside, []string{"/gone/keep"})
		require.ErrorIs(t, e.Check(), errPermanent)
		require.ErrorIs(t, e.Run(StageData), errPermanent)
		assert.FileExists(t, filepath.Join(outside, "gone", "keep"))
	}
}

// A folder that only had to be empty holds nothing of the steward's by itself: a
// link in its place, for example to the cfg CLI's files, stops nothing.
func TestALinkWhereAnEmptyFolderIsExpectedStays(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	seed(t, outside, []string{"/credentials/keep"})
	symlink(t, outside, filepath.Join(base, "cfgms"))
	e := once(entry(base, "cfgms", KindEmptyDir))

	require.NoError(t, e.Check())
	require.NoError(t, e.Run(StageData))
	assert.FileExists(t, filepath.Join(base, "cfgms", "credentials", "keep"))
}

func TestIssuedCertificatesStopTheRemovalBeforeItStarts(t *testing.T) {
	base := t.TempDir()
	seed(t, base, []string{"/state/own/acme/certificates/www.example.com/metadata.json", "/state/key.pem"})
	e := once(entry(base, "state", KindTree))
	e.Footprint.IssuedCerts = []Entry{entry(base, "state", KindEmptyDir), entry(base, "missing", KindEmptyDir)}
	require.NoError(t, e.Check(), "a folder without a key is no certificate in use")

	seed(t, base, []string{"/state/own/acme/certificates/www.example.com/key.pem"})
	require.ErrorContains(t, e.Check(), "certificates that the acme module issued")
	assert.ErrorContains(t, e.Check(), filepath.Base(base))
	assert.FileExists(t, filepath.Join(base, "state", "own", "acme", "certificates", "www.example.com", "key.pem"))
}

func TestCopiesOfIssuedCertificatesDoNotStopTheRemoval(t *testing.T) {
	base := t.TempDir()
	seed(t, base, []string{"/state/certs/acme/certificates/www.example.com/key.pem"})
	e := once(entry(base, "state", KindTree))
	state := entry(base, "state", KindEmptyDir)
	state.Keep = []string{"certs"}
	e.Footprint.IssuedCerts = []Entry{state}
	require.NoError(t, e.Check())

	seed(t, base, []string{"/state/own/certs/acme/certificates/www.example.com/key.pem"})
	assert.ErrorContains(t, e.Check(), "certificates that the acme module issued")
}

func TestALinkToAFileEntryIsDeletedNotFollowed(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	seed(t, outside, []string{"/keep"})
	link := filepath.Join(base, "cfgms")
	symlink(t, filepath.Join(outside, "keep"), link)
	e := once(entry(base, "cfgms", KindFile))

	require.NoError(t, e.Check())
	require.NoError(t, e.Run(StageData))

	_, err := os.Lstat(link)
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.FileExists(t, filepath.Join(outside, "keep"))
}

func TestLinkInsideAFolderIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir, []string{"/outside/keep", "/cfgms/a"})
	symlink(t, filepath.Join(dir, "outside"), filepath.Join(dir, "cfgms", "inner"))

	require.NoError(t, once(entry(dir, "cfgms", KindTree)).Run(StageData))

	assert.NoDirExists(t, filepath.Join(dir, "cfgms"))
	assert.FileExists(t, filepath.Join(dir, "outside", "keep"))
}

// shared is an entry of a folder every local user can write to.
func shared(base, rel string, kind Kind) Entry {
	e := entry(base, rel, kind)
	e.Shared = true
	return e
}

func TestASharedEntryThatIsALinkLosesOnlyTheLink(t *testing.T) {
	for _, kind := range []Kind{KindTree, KindEmptyDir, KindMatching} {
		base, outside := t.TempDir(), t.TempDir()
		seed(t, outside, []string{"/keep"})
		symlink(t, outside, filepath.Join(base, "cfgms"))
		e := once(shared(base, "cfgms", kind))

		require.NoError(t, e.Check())
		require.NoError(t, e.Run(StageData))

		_, err := os.Lstat(filepath.Join(base, "cfgms"))
		assert.ErrorIs(t, err, os.ErrNotExist)
		assert.FileExists(t, filepath.Join(outside, "keep"))
		assert.Empty(t, e.Notes())
	}
}

func TestASharedFailureIsANoteAndTheOtherStagesRun(t *testing.T) {
	base, outside, own := t.TempDir(), t.TempDir(), t.TempDir()
	symlink(t, outside, filepath.Join(base, "Library"))
	seed(t, outside, []string{"/cfgms/keep"})
	seed(t, own, []string{"/data", "/program", "/identity"})
	program, identity := entry(own, "program", KindFile), entry(own, "identity", KindFile)
	program.Stage, identity.Stage = StageProgram, StageIdentity
	sharedIdentity := shared(base, "Library/cfgms", KindTree)
	sharedIdentity.Stage = StageIdentity
	e := once(shared(base, "Library/cfgms", KindTree), entry(own, "data", KindFile), program, sharedIdentity, identity)

	require.NoError(t, e.Check(), "a user's link must not stop the removal")
	require.NoError(t, e.Run(StageData))
	require.NoError(t, e.Run(StageProgram))
	assert.NoFileExists(t, filepath.Join(own, "data"))
	assert.NoFileExists(t, filepath.Join(own, "program"))

	require.NoError(t, e.Run(StageIdentity))
	require.Len(t, e.Notes(), 2, "one for each stage")
	assert.Contains(t, e.Notes()[1], "is a link")
	assert.NoFileExists(t, filepath.Join(own, "identity"), "the other items still run")
	assert.FileExists(t, filepath.Join(outside, "cfgms", "keep"))
}

func TestASharedEmptyFolderGoesAndAFullOneStays(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "Library", "cfgms")
	seed(t, base, []string{"/Library/cfgms/keep"})
	e := once(shared(base, "Library/cfgms", KindEmptyDir))

	require.NoError(t, e.Run(StageData))
	assert.FileExists(t, filepath.Join(dir, "keep"))

	require.NoError(t, os.Remove(filepath.Join(dir, "keep")))
	require.NoError(t, e.Run(StageData))
	assert.NoDirExists(t, dir)
}

func TestNothingThereIsSuccess(t *testing.T) {
	base := t.TempDir()
	seed(t, base, []string{"/file"})
	e := once(entry(filepath.Join(base, "missing"), "cfgms", KindTree), entry(base, "file/cfgms", KindTree),
		entry(base, "missing/cfgms", KindFile), entry(base, "file", KindEmptyDir), entry(base, "file", KindMatching))

	require.NoError(t, e.Check())
	require.NoError(t, e.Run(StageData))
	assert.FileExists(t, filepath.Join(base, "file"))
}

func TestCheckNamesEveryLinkOnceAndChangesNothing(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	seed(t, outside, []string{"/x/keep", "/y/keep"})
	seed(t, base, []string{"/plain"})
	symlink(t, filepath.Join(outside, "x"), filepath.Join(base, "first"))
	symlink(t, filepath.Join(outside, "y"), filepath.Join(base, "second"))
	e := once(entry(base, "plain", KindFile), entry(base, "first/keep", KindFile), entry(base, "first/other", KindFile))
	e.Footprint.Entries = append(e.Footprint.Entries, Entry{Base: base, Rel: filepath.Join("first", "keep"), Kind: KindFile, Stage: StageIdentity})
	e.Footprint.IdentityDirs = []Entry{entry(base, "second", KindTree)}

	err := e.Check()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "first")
	assert.Contains(t, err.Error(), "second", "identity folders are checked")
	assert.Len(t, err.(interface{ Unwrap() []error }).Unwrap(), 2)
	assert.FileExists(t, filepath.Join(base, "plain"))
	assert.FileExists(t, filepath.Join(outside, "x", "keep"))
	assert.FileExists(t, filepath.Join(outside, "y", "keep"))
}

func TestDeviceKeysAreNotRemovedThroughALink(t *testing.T) {
	for _, isShared := range []bool{false, true} {
		base, outside := t.TempDir(), t.TempDir()
		seed(t, outside, []string{"/device_identity.enc"})
		symlink(t, outside, filepath.Join(base, "certs"))
		dir := entry(base, "certs", KindTree)
		dir.Shared = isShared

		err := deviceKeysThing([]Entry{dir}).Remove()

		require.ErrorIs(t, err, errPermanent)
		assert.FileExists(t, filepath.Join(outside, "device_identity.enc"))
	}
}

func TestKeptChildrenStayAndAnEmptyFolderGoes(t *testing.T) {
	base := t.TempDir()
	seed(t, base, []string{"/cfgms/Admin.Bundle.yaml", "/cfgms/a", "/cfgms/sub/b"})
	tree := entry(base, "cfgms", KindTree)
	tree.Keep = []string{"admin.bundle.yaml"}
	e := once(tree)

	require.NoError(t, e.Run(StageData))
	assert.FileExists(t, filepath.Join(base, "cfgms", "Admin.Bundle.yaml"))
	assert.NoFileExists(t, filepath.Join(base, "cfgms", "a"))
	assert.NoDirExists(t, filepath.Join(base, "cfgms", "sub"))

	require.NoError(t, os.Remove(filepath.Join(base, "cfgms", "Admin.Bundle.yaml")))
	require.NoError(t, e.Run(StageData))
	assert.NoDirExists(t, filepath.Join(base, "cfgms"))
}

// stuck is a StageProgram file entry that cannot be removed: it is a folder
// with something in it.
func stuck(t *testing.T) (string, *Engine) {
	t.Helper()
	base := t.TempDir()
	seed(t, base, []string{"/cfgms/sub/held"})
	e := entry(base, "cfgms", KindFile)
	e.Stage = StageProgram
	return base, once(e)
}

func TestWhatIsStillThereGoesAtTheNextRestart(t *testing.T) {
	base, e := stuck(t)
	outside := t.TempDir()
	seed(t, outside, []string{"/keep"})
	symlink(t, outside, filepath.Join(base, "cfgms", "sub", "link"))
	var scheduled []string
	e.DeleteAtRestart = func(path string) error {
		scheduled = append(scheduled, path)
		return nil
	}

	require.NoError(t, e.Run(StageProgram))

	root := filepath.Join(base, "cfgms")
	assert.Equal(t, []string{
		filepath.Join(root, "sub", "held"), filepath.Join(root, "sub", "link"),
		filepath.Join(root, "sub"), root,
	}, scheduled, "children first, no link followed")
	require.Len(t, e.Notes(), 1)
	assert.Contains(t, e.Notes()[0], "goes at the next restart of the device")
}

func TestARefusedLinkIsNotScheduled(t *testing.T) {
	base := t.TempDir()
	seed(t, base, []string{"/bin/other"})
	// A link in the way of the entry is permanent and must not be scheduled.
	symlink(t, filepath.Join(base, "bin"), filepath.Join(base, "link"))
	refusedEntry := entry(base, "link", KindMatching)
	refusedEntry.Stage = StageProgram
	e := once(refusedEntry)
	e.DeleteAtRestart = func(string) error {
		t.Error("a refused link is not scheduled")
		return nil
	}
	require.ErrorIs(t, e.Run(StageProgram), errPermanent)
}

func TestAFailedSchedulingIsAnError(t *testing.T) {
	_, e := stuck(t)
	e.DeleteAtRestart = func(string) error { return errors.New("registry full") }

	err := e.Run(StageProgram)

	require.ErrorContains(t, err, "registry full")
	assert.ErrorContains(t, err, "left on the device")
	assert.Empty(t, e.Notes())
}

func TestOnlyTheProgramStageIsScheduled(t *testing.T) {
	_, e := stuck(t)
	e.Footprint.Entries[0].Stage = StageIdentity
	e.DeleteAtRestart = func(string) error {
		t.Error("identity must be gone now or be reported")
		return nil
	}
	assert.Error(t, e.Run(StageIdentity))
}

func TestLeftoverIsNamedAndTheOthersStillGo(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir, []string{"/a", "/b"})
	e := &Engine{
		Footprint: Footprint{
			Things:  []ThingRef{{ID: "stuck", Name: "stuck thing", Stage: StageData}},
			Entries: []Entry{entry(dir, "a", KindFile), entry(dir, "b", KindFile)},
		},
		Things: map[ThingID]Thing{"stuck": {
			Present: func() (bool, error) { return true, nil },
			Remove:  func() error { return errors.New("held open") },
		}},
		RetryFor:   20 * time.Millisecond, //timing:justified -- the failure never ends, so the bound only ends the retries
		RetryEvery: time.Millisecond,
	}

	err := e.Run(StageData)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "stuck thing")
	assert.Contains(t, err.Error(), "held open")
	assert.NoFileExists(t, filepath.Join(dir, "a"))
	assert.NoFileExists(t, filepath.Join(dir, "b"))
}

func TestAThingThatStaysAfterRemoveIsALeftover(t *testing.T) {
	e := &Engine{
		Footprint: Footprint{Things: []ThingRef{{ID: "x", Name: "x", Stage: StageData}}},
		Things: map[ThingID]Thing{"x": {
			Present: func() (bool, error) { return true, nil },
			Remove:  func() error { return nil },
		}},
		RetryFor: -1,
	}
	assert.ErrorContains(t, e.Run(StageData), "still present")
}

func TestAFailureIsRetried(t *testing.T) {
	calls := 0
	e := &Engine{
		Footprint: Footprint{Things: []ThingRef{{ID: "x", Name: "x", Stage: StageData}}},
		Things: map[ThingID]Thing{"x": {Remove: func() error {
			calls++
			if calls < 3 {
				return errors.New("locked")
			}
			return nil
		}}},
		RetryFor:   time.Minute,
		RetryEvery: time.Millisecond,
	}
	require.NoError(t, e.Run(StageData))
	assert.Equal(t, 3, calls)
}

func TestACallThatDoesNotReturnIsAbandoned(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	e := &Engine{RetryFor: 50 * time.Millisecond, RetryEvery: time.Millisecond} //timing:justified -- the call never returns, so any bound ends it

	err := e.attempt(func() error { <-release; return nil }, true)

	assert.ErrorIs(t, err, errTimedOut)
}

func TestARefWithoutAnImplementationIsALeftover(t *testing.T) {
	e := &Engine{Footprint: Footprint{Things: []ThingRef{{ID: "x", Name: "the x", Stage: StageData}}}}
	assert.ErrorContains(t, e.Run(StageData), "the x")
}

func TestRemoveMSI(t *testing.T) {
	require.NoError(t, (&Engine{}).RemoveMSI(), "a host with no MSI support has nothing to remove")
	installed := true
	e := &Engine{Things: map[ThingID]Thing{ThingMSI: {
		Present: func() (bool, error) { return installed, nil },
		Remove:  func() error { installed = false; return nil },
	}}}
	require.NoError(t, e.RemoveMSI())
	assert.False(t, installed)
}
