// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package health

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"testing"
)

// collectSystemMetrics runs one collection and returns the snapshot.
func collectSystemMetrics(t *testing.T, c *DefaultSystemCollector) *SystemMetrics {
	t.Helper()
	if err := c.CollectMetrics(context.Background()); err != nil {
		t.Fatalf("CollectMetrics() error = %v", err)
	}
	return c.GetMetrics()
}

// settledSystemMetrics returns a snapshot taken once the process's descriptor
// count has stopped changing. os.FindProcess (called by gopsutil's NewProcess)
// holds a pidfd that is closed only when the garbage collector cleans it up,
// so earlier tests leave descriptors that can close at any time. The caller
// disables the garbage collector first so none can close after the count settles.
func settledSystemMetrics(t *testing.T, c *DefaultSystemCollector) *SystemMetrics {
	t.Helper()
	prev := collectSystemMetrics(t, c)
	for i := 0; i < 50; i++ {
		runtime.GC()
		runtime.Gosched()
		cur := collectSystemMetrics(t, c)
		if cur.OpenFileDescriptors == prev.OpenFileDescriptors {
			return cur
		}
		prev = cur
	}
	t.Fatalf("open descriptor count did not settle; last %d", prev.OpenFileDescriptors)
	return nil
}

// The collector counts the descriptors of its own process: opening N files in
// this process raises the reported count by at least N.
func TestCollectMetricsCountsOwnFileDescriptors(t *testing.T) {
	c, err := NewDefaultSystemCollector()
	if err != nil {
		t.Fatalf("NewDefaultSystemCollector() error = %v", err)
	}

	// No garbage collection between the two readings: a pidfd cleanup in
	// between would lower the second count.
	gcPercent := debug.SetGCPercent(-1)
	t.Cleanup(func() { debug.SetGCPercent(gcPercent) })

	before := settledSystemMetrics(t, c)
	if before.OpenFileDescriptorsUnavailable {
		t.Fatalf("OpenFileDescriptorsUnavailable = true before opening files, want false")
	}
	if before.OpenFileDescriptors == 0 {
		t.Fatalf("OpenFileDescriptors = 0, want the test process's own count")
	}

	const n = 16
	dir := t.TempDir()
	for i := 0; i < n; i++ {
		f, err := os.Create(filepath.Join(dir, "fd-"+strconv.Itoa(i)))
		if err != nil {
			t.Fatalf("create file %d: %v", i, err)
		}
		t.Cleanup(func() { _ = f.Close() })
	}

	after := collectSystemMetrics(t, c)
	if after.OpenFileDescriptorsUnavailable {
		t.Fatalf("OpenFileDescriptorsUnavailable = true after opening files, want false")
	}
	if got := after.OpenFileDescriptors - before.OpenFileDescriptors; got < n {
		t.Fatalf("OpenFileDescriptors rose by %d (from %d to %d), want at least %d",
			got, before.OpenFileDescriptors, after.OpenFileDescriptors, n)
	}
}

// With HOST_PROC pointing at an empty directory the real library cannot read
// the descriptor list: the count is 0 and is marked unavailable.
func TestCollectMetricsUnreadableFileDescriptorsAreUnavailable(t *testing.T) {
	t.Setenv("HOST_PROC", t.TempDir())

	// /proc/stat is unreadable too; return an empty CPU sample as the
	// empty-sample tests do so the collection itself succeeds.
	c, _ := newEmptyCPUCollector(t)
	if c.process == nil {
		t.Fatal("process handle is nil; this test must reach the NumFDs read error")
	}

	m := collectSystemMetrics(t, c)
	if m.OpenFileDescriptors != 0 {
		t.Fatalf("OpenFileDescriptors = %d, want 0", m.OpenFileDescriptors)
	}
	if !m.OpenFileDescriptorsUnavailable {
		t.Fatalf("OpenFileDescriptorsUnavailable = false, want true")
	}
}

// Without a process handle the count is 0 and marked unavailable.
func TestCollectMetricsNoProcessHandleFileDescriptorsAreUnavailable(t *testing.T) {
	c, _ := newEmptyCPUCollector(t)
	c.process = nil

	m := collectSystemMetrics(t, c)
	if m.OpenFileDescriptors != 0 || !m.OpenFileDescriptorsUnavailable {
		t.Fatalf("OpenFileDescriptors = %d, unavailable = %v; want 0, true",
			m.OpenFileDescriptors, m.OpenFileDescriptorsUnavailable)
	}
}
