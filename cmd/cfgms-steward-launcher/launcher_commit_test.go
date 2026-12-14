// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/version"
)

// commitFixture is a layout with fake steward v1 as current, a child that
// runs until the test ends, and a launcher change pending or not.
type commitFixture struct {
	l            Layout
	p            launcherupdate.Paths
	certStoreDir string
	started      string
}

func newCommitFixture(t *testing.T, pending bool) *commitFixture {
	t.Helper()
	f := &commitFixture{l: newLayout(t), certStoreDir: t.TempDir()}
	f.p = launcherupdate.Paths{Root: f.l.Root}
	installFakeSteward(t, f.l, "v1")
	if err := f.l.WriteCurrent("v1"); err != nil {
		t.Fatal(err)
	}
	f.started = filepath.Join(t.TempDir(), "started")
	envForChild(t, map[string]string{
		"FAKE_STEWARD_SLEEP_MS":    "60000",
		"FAKE_STEWARD_MARKER_FILE": f.started,
	})
	if pending {
		if err := launcherupdate.WritePending(f.p, launcherupdate.Pending{
			Version: "1.1.0", SHA256: "abc", PreviousSHA256: "def", PlacedAt: time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *commitFixture) supervisor(clk clock, stderr *hookWriter) *Supervisor {
	return &Supervisor{
		Layout:        f.l,
		StartupWindow: 50 * time.Millisecond,
		CertStoreDir:  f.certStoreDir,
		Stdout:        &bytes.Buffer{},
		Stderr:        stderr,
		ExtraArgs:     []string{"-test.run=TestHelperProcess"},
		clock:         clk,
	}
}

// waitCommitted waits for the version commit (the upgrade-committed flag).
func (f *commitFixture) waitCommitted(t *testing.T) {
	t.Helper()
	if !waitForFlag(filepath.Join(f.certStoreDir, "upgrade-committed"), "v1", 15*time.Second) {
		t.Fatal("version v1 was never committed")
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func readLauncherCommit(t *testing.T, p launcherupdate.Paths) *launcherupdate.Commit {
	t.Helper()
	c, err := launcherupdate.ReadCommit(p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSupervise_PendingLauncherChange_CommitWritesLauncherMarker: with a
// launcher change pending, the version commit writes the launcher commit
// marker with the hash of the launcher's own executable and its version.
func TestSupervise_PendingLauncherChange_CommitWritesLauncherMarker(t *testing.T) {
	f := newCommitFixture(t, true)
	before := time.Now()
	b := newBGSupervise(t)
	b.start(f.supervisor(realClock{}, &hookWriter{}))
	f.waitCommitted(t)

	c := readLauncherCommit(t, f.p)
	if c == nil {
		t.Fatal("no launcher commit marker after the version commit")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want, err := computeBinaryHash(self)
	if err != nil {
		t.Fatal(err)
	}
	if c.SHA256 != want || c.Version != version.Short() {
		t.Fatalf("marker = %+v, want sha256 %s version %s", *c, want, version.Short())
	}
	if c.CommittedAt.Before(before) || c.CommittedAt.After(time.Now()) {
		t.Fatalf("CommittedAt %s is not the wall-clock time of the commit", c.CommittedAt)
	}
	if err := b.stop(); err != nil {
		t.Fatalf("Supervise = %v", err)
	}
}

// TestSupervise_NoPendingLauncherChange_WritesNoMarker: without pending.json
// the commit writes nothing under launchers/.
func TestSupervise_NoPendingLauncherChange_WritesNoMarker(t *testing.T) {
	f := newCommitFixture(t, false)
	b := newBGSupervise(t)
	b.start(f.supervisor(realClock{}, &hookWriter{}))
	f.waitCommitted(t)
	if err := b.stop(); err != nil {
		t.Fatalf("Supervise = %v", err)
	}
	if c := readLauncherCommit(t, f.p); c != nil {
		t.Fatalf("marker written without a pending change: %+v", *c)
	}
	assertAbsent(t, f.p.Dir(), "no launcher change was pending")
}

// TestSupervise_LauncherHashTakenAtStart: the hash is of the executable as it
// was when Supervise started, even when the file at that path is replaced
// before the commit (as placing a new launcher does).
func TestSupervise_LauncherHashTakenAtStart(t *testing.T) {
	f := newCommitFixture(t, true)
	launcher := filepath.Join(t.TempDir(), "cfgms-launcher")
	original := []byte("launcher that is running")
	if err := os.WriteFile(launcher, original, 0o600); err != nil {
		t.Fatal(err)
	}
	commitNow := make(chan time.Time)
	clk := &scriptedClock{since: func() time.Duration { return time.Minute }, after: commitNow}
	s := f.supervisor(clk, &hookWriter{})
	s.executable = func() (string, error) { return launcher, nil }
	b := newBGSupervise(t)
	b.start(s)

	if !waitForFile(f.started, 15*time.Second) {
		t.Fatal("child never started")
	}
	// A new launcher lands at the same path while the old one runs.
	replacement := launcher + ".new"
	if err := os.WriteFile(replacement, []byte("a different launcher"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, launcher); err != nil {
		t.Fatal(err)
	}
	commitNow <- time.Now()
	f.waitCommitted(t)

	c := readLauncherCommit(t, f.p)
	if c == nil {
		t.Fatal("no launcher commit marker")
	}
	if want := sha256Hex(original); c.SHA256 != want {
		t.Fatalf("marker sha256 = %s, want the hash at start %s", c.SHA256, want)
	}
	if err := b.stop(); err != nil {
		t.Fatalf("Supervise = %v", err)
	}
}

// TestSupervise_LauncherMarkerErrors_DoNotStopSupervision: an unhashable own
// executable or an unreadable pending.json is logged, no marker is written,
// and the version commit and supervision go on.
func TestSupervise_LauncherMarkerErrors_DoNotStopSupervision(t *testing.T) {
	cases := map[string]struct {
		setup   func(t *testing.T, f *commitFixture, s *Supervisor)
		wantLog string
	}{
		"own executable not found": {
			setup: func(t *testing.T, f *commitFixture, s *Supervisor) {
				s.executable = func() (string, error) { return "", errors.New("no executable path") }
			},
			wantLog: "launcher: write launcher commit marker: hash own executable: no executable path",
		},
		"pending.json unreadable": {
			setup: func(t *testing.T, f *commitFixture, s *Supervisor) {
				if err := os.WriteFile(f.p.PendingPath(), []byte("{not json"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantLog: "launcher: read pending launcher change:",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newCommitFixture(t, true)
			stderr := &hookWriter{}
			s := f.supervisor(realClock{}, stderr)
			tc.setup(t, f, s)
			b := newBGSupervise(t)
			b.start(s)
			f.waitCommitted(t)
			if !strings.Contains(stderr.String(), tc.wantLog) {
				t.Fatalf("stderr has no %q:\n%s", tc.wantLog, stderr)
			}
			if c := readLauncherCommit(t, f.p); c != nil {
				t.Fatalf("marker written despite the error: %+v", *c)
			}
			select {
			case <-b.done:
				t.Fatal("Supervise returned; supervision must go on")
			default:
			}
			if err := b.stop(); err != nil {
				t.Fatalf("Supervise = %v", err)
			}
		})
	}
}

// TestSupervise_StewardCommitSkipped_LauncherMarkerStillWritten: the launcher
// stayed up past the startup window, so it writes its marker even when the
// steward version commit is skipped because a concurrent swap moved current.
// A healthy launcher must not be rolled back over a steward-version race.
func TestSupervise_StewardCommitSkipped_LauncherMarkerStillWritten(t *testing.T) {
	f := newCommitFixture(t, true)
	installFakeSteward(t, f.l, "v2")
	envForChild(t, map[string]string{
		"FAKE_STEWARD_STAGE_ROOT":    f.l.Root,
		"FAKE_STEWARD_STAGE_VERSION": "v2",
		"FAKE_STEWARD_STAGE_BINARY":  f.l.StewardBinaryName,
	})
	tick := make(chan time.Time, 1)
	skipped := make(chan struct{})
	var once sync.Once
	stderr := &hookWriter{needle: "not committing", hook: func() { once.Do(func() { close(skipped) }) }}
	s := f.supervisor(&scriptedClock{since: func() time.Duration { return time.Minute }, after: tick}, stderr)
	b := newBGSupervise(t)
	b.start(s)

	expire := time.Now().Add(15 * time.Second)
	for readStateShared(f.l).Current != "v2" {
		if time.Now().After(expire) {
			t.Fatal("the child's swap to v2 never landed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	tick <- time.Now()
	select {
	case <-skipped:
	case <-time.After(15 * time.Second):
		t.Fatal("the steward version commit was not skipped")
	}
	deadline := time.Now().Add(15 * time.Second)
	var c *launcherupdate.Commit
	for c == nil && time.Now().Before(deadline) {
		c = readLauncherCommit(t, f.p)
		time.Sleep(10 * time.Millisecond)
	}
	if c == nil {
		t.Fatal("no launcher commit marker after a skipped steward commit")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := computeBinaryHash(self); c.SHA256 != want {
		t.Fatalf("marker sha256 = %s, want %s", c.SHA256, want)
	}
	assertAbsent(t, filepath.Join(f.certStoreDir, "upgrade-committed"), "the steward commit was skipped")
	if err := b.stop(); err != nil {
		t.Fatalf("Supervise = %v", err)
	}
}
