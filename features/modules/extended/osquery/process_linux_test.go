// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package osquery

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestRun_KernelLimits lets the process report its own limits after it read the
// query. The numbers are written out, so a changed default shows up here.
func TestRun_KernelLimits(t *testing.T) {
	r := standinRunner(t) // one minute
	res, err := r.Run(context.Background(), standinQuery("limits"))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var got []string
	for line := range strings.Lines(res.Rows[0]["limits"]) {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}
	for _, want := range []string{ // name, soft limit, hard limit, unit
		"Max data size 536870912 536870912 bytes",
		"Max file size 67108864 67108864 bytes",
		"Max core file size 1 1 bytes",
		"Max cpu time 62 63 seconds",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("no limit %q in:\n%s", want, strings.Join(got, "\n"))
		}
	}
}

// TestRun_LimitThatCannotBeApplied uses a time limit whose processor time the
// kernel refuses: the soft limit is above the hard one. The process runs by then.
func TestRun_LimitThatCannotBeApplied(t *testing.T) {
	r := standinRunner(t)
	r.limits.Timeout = -4 * time.Second
	before := childProcesses(t)
	done := make(chan error, 1)
	go func() {
		_, err := r.Run(context.Background(), standinQuery("sleep"))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLimitNotApplied) {
			t.Errorf("Run = %v, want ErrLimitNotApplied", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("Run did not return")
	}
	for _, pid := range childProcesses(t) {
		if !slices.Contains(before, pid) {
			t.Errorf("process %s was not killed and reaped", pid)
		}
	}
	assertNothingLeft(t, r)
}

// TestRun_EndingProcessNamesItsLimit has a process that cannot be measured any
// more for some time before the file limit ends it. The error must name the limit, not
// the failed measurement. A user that canMeasureEveryProcess gets here another way.
func TestRun_EndingProcessNamesItsLimit(t *testing.T) {
	r := standinRunner(t)
	if _, err := r.Run(context.Background(), standinQuery("ending")); !errors.Is(err, ErrTempLimit) {
		t.Errorf("Run = %v, want ErrTempLimit", err)
	}
	assertNothingLeft(t, r)
}

// TestRun_StopsProcessThatCannotBeMeasured has a process that runs on and cannot
// be measured any more. For a user that canMeasureEveryProcess it is the time limit.
func TestRun_StopsProcessThatCannotBeMeasured(t *testing.T) {
	r := standinRunner(t)
	want := ErrLimitNotApplied
	if canMeasureEveryProcess(t) {
		r.limits.Timeout, want = 5*time.Second, ErrTimeLimit
	}
	before := childProcesses(t)
	if _, err := r.Run(context.Background(), standinQuery("unmeasured")); !errors.Is(err, want) {
		t.Errorf("Run = %v, want %v", err, want)
	}
	for _, pid := range childProcesses(t) {
		if !slices.Contains(before, pid) {
			t.Errorf("process %s was not killed and reaped", pid)
		}
	}
	assertNothingLeft(t, r)
}

// canMeasureEveryProcess reports whether this user can read /proc/<pid>/io of a
// process that is not dumpable. The file belongs to root, and the kernel wants
// CAP_SYS_PTRACE too, which root has not in many containers.
func canMeasureEveryProcess(t *testing.T) bool {
	t.Helper()
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData // capabilities 0 to 31 and 32 to 63
	if err := unix.Capget(&header, &sets[0]); err != nil {
		t.Fatalf("read the capabilities: %v", err)
	}
	return os.Geteuid() == 0 && sets[0].Effective&(1<<unix.CAP_SYS_PTRACE) != 0
}

// childProcesses returns the children of this process, ended ones that nobody
// waited for included.
func childProcesses(t *testing.T) []string {
	t.Helper()
	lists, err := filepath.Glob("/proc/self/task/*/children")
	if err != nil || len(lists) == 0 {
		t.Fatalf("this kernel does not list child processes: %v", err)
	}
	var pids []string
	for _, list := range lists {
		data, _ := os.ReadFile(list) // #nosec G304 -- procfs; a thread may have ended
		pids = append(pids, strings.Fields(string(data))...)
	}
	return pids
}
