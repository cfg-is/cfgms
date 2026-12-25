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
	if err := checkUsage(&processGuard{pid: cmd.Process.Pid}, DefaultLimits()); !errors.Is(err, ErrLimitNotApplied) {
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
