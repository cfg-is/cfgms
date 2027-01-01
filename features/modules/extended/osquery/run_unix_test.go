// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package osquery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestRun_KillsChildProcesses covers a process that starts another one and ends,
// while the other one holds stdout and so keeps the run going. The cancel must
// end that one too: it is in the same group.
func TestRun_KillsChildProcesses(t *testing.T) {
	r := standinRunner(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(ctx, standinQuery("child"))
		done <- err
	}()
	parent, child := waitForChild(t, r)
	waitUntilGone(t, parent)
	if !processRuns(child) {
		t.Fatal("the child ended by itself; this test proves nothing")
	}
	select {
	case err := <-done:
		t.Fatalf("Run = %v before the cancel, but the answer has not ended", err)
	default:
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want context.Canceled", err)
	}
	waitUntilGone(t, child)
	assertNothingLeft(t, r)
}

// TestRun_KillsChildAfterSuccess covers a child that does not hold stdout. The
// run ends with success, and the child must not outlive it.
func TestRun_KillsChildAfterSuccess(t *testing.T) {
	r := standinRunner(t)
	if _, err := r.Run(context.Background(), standinQuery("quietchild")); err != nil {
		t.Fatalf("Run: %v", err)
	}
	_, child := waitForChild(t, r)
	waitUntilGone(t, child)
	assertNothingLeft(t, r)
}

// openFolder returns the path of a folder of its own in one that everyone can
// write to, with a sticky bit as /tmp has.
func openFolder(t *testing.T) string {
	t.Helper()
	parent := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o777|os.ModeSticky); err != nil { // #nosec G302 -- the defect under test
		t.Fatal(err)
	}
	folder := filepath.Join(parent, "work")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	return folder
}

func TestCheckParents(t *testing.T) {
	if err := CheckParents("/usr/lib/osquery"); err != nil {
		t.Errorf("a folder of the system = %v, want no error", err)
	}
	folder := openFolder(t)
	if err := CheckParents(folder); !errors.Is(err, errParentNotProtected) {
		t.Errorf("a folder in a folder of everyone = %v, want errParentNotProtected", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(folder, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckParents(filepath.Join(link, "work")); !errors.Is(err, errParentNotProtected) {
		t.Errorf("behind a link = %v, want errParentNotProtected", err)
	}
	if err := CheckParents("/no/such/folder/work"); err == nil {
		t.Error("a folder that is missing was accepted")
	}
}

func TestOnlyOwnerWrites(t *testing.T) {
	self := os.Geteuid()
	for _, tt := range []struct {
		mode  os.FileMode
		owner int
		want  bool
	}{
		{0o755, 0, true}, {0o700, self, true},
		{0o775, 0, false}, {0o757, self, false}, {0o777 | os.ModeSticky, 0, false},
		{0o700, self + 1, false},
	} {
		if got := onlyOwnerWrites(tt.mode, tt.owner); got != tt.want {
			t.Errorf("onlyOwnerWrites(%v, %d) = %t, want %t", tt.mode, tt.owner, got, tt.want)
		}
	}
}

// TestRun_RefusesWorkFolderBelowOthers has a work folder that is protected itself.
func TestRun_RefusesWorkFolderBelowOthers(t *testing.T) {
	r := standinRunner(t)
	r.install.WorkRoot = openFolder(t)
	if _, err := r.Run(context.Background(), standinQuery("rows3")); err != nil {
		t.Fatalf("without the check of the parents = %v; this test proves nothing", err)
	}
	r.install.CheckParents = CheckParents
	_, err := r.Run(context.Background(), standinQuery("rows3"))
	if !errors.Is(err, ErrWorkFolder) {
		t.Fatalf("Run = %v, want ErrWorkFolder", err)
	}
	// The log of the steward has this text: it names the folder to repair, once.
	want := ErrWorkFolder.Error() + ": " + errParentNotProtected.Error() + ": " + filepath.Dir(r.install.WorkRoot)
	if err.Error() != want {
		t.Errorf("Run = %q, want %q", err, want)
	}
}

func TestRemoveLeftRuns(t *testing.T) {
	workRoot, outside := t.TempDir(), t.TempDir()
	inst := Installation{WorkRoot: workRoot, CheckParents: anyParents}
	in := func(name string) string { return filepath.Join(workRoot, name) }
	for _, dir := range []string{"run-123", "run-ABC234", "run-", "run-1.old", "other"} {
		if err := os.MkdirAll(filepath.Join(in(dir), "home"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The kind of file that the check of a whole tree refuses.
	if err := unix.Mkfifo(filepath.Join(in("run-123"), "osquery.em"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{in("run-5"), filepath.Join(outside, "keep")} {
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, in("run-9")); err != nil {
		t.Fatal(err)
	}

	unsafe := inst
	unsafe.CheckParents = func(string) error { return errParentNotProtected }
	if err := RemoveLeftRuns(unsafe); !errors.Is(err, ErrWorkFolder) {
		t.Errorf("in a folder of others = %v, want ErrWorkFolder", err)
	}
	if _, err := os.Lstat(in("run-123")); err != nil {
		t.Errorf("a folder was removed in a work folder that was refused: %v", err)
	}

	if err := RemoveLeftRuns(inst); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(workRoot)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	if want := []string{"other", "run-", "run-1.old", "run-5", "run-9"}; !slices.Equal(left, want) {
		t.Errorf("left = %v, want %v", left, want)
	}
	if _, err := os.Lstat(filepath.Join(outside, "keep")); err != nil {
		t.Errorf("a file behind a link was removed: %v", err)
	}

	missing := Installation{WorkRoot: in("missing"), CheckParents: anyParents}
	if err := RemoveLeftRuns(missing); err != nil {
		t.Errorf("without a work folder = %v", err)
	}
	if _, err := os.Lstat(missing.WorkRoot); err == nil {
		t.Error("the work folder was created")
	}
}

// waitForChild returns the ids that the stand-in writes when it leaves a child.
func waitForChild(t *testing.T, r *Runner) (parent, child int) {
	t.Helper()
	path := filepath.Join(r.install.WorkRoot, "child.pid")
	deadline := time.Now().Add(50 * time.Second)
	for time.Now().Before(deadline) {
		data, _ := os.ReadFile(path) // #nosec G304 -- folder of this test
		if strings.HasSuffix(string(data), "\n") {
			if _, err := fmt.Sscanf(string(data), "%d %d\n", &parent, &child); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if t.Failed() {
					_ = unix.Kill(child, unix.SIGKILL)
				}
			})
			return parent, child
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the stand-in started no child")
	return 0, 0
}

func waitUntilGone(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for processRuns(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d still runs", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestGuardProcess_FailsClosed covers limits that cannot be applied or checked,
// with a process that is gone.
func TestGuardProcess_FailsClosed(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := guardProcess(cmd.Process, DefaultLimits()); err == nil {
		t.Error("guardProcess succeeded for a process that is gone")
	}
	if err := checkUsage(context.Background(), &processGuard{pid: cmd.Process.Pid}, DefaultLimits()); !errors.Is(err, ErrLimitNotApplied) {
		t.Errorf("checkUsage = %v, want ErrLimitNotApplied", err)
	}
}

// processRuns reports whether pid runs. A zombie that no parent collects in this
// environment does not count.
func processRuns(pid int) bool {
	if errors.Is(unix.Kill(pid, 0), unix.ESRCH) {
		return false
	}
	return !isZombie(pid)
}
