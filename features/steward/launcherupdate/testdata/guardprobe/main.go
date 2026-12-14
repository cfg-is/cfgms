// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// guardprobe stands in for the steward binary in the real systemd-run tests.
// Started as `<exe> launcher-guard`, it records its parent PID and cgroup in
// probe.txt next to itself. When a file named hold exists next to it, it then
// waits (at most a minute) until a file named release appears. It exits 1, so
// the test also shows that a failed guard unit does not stay loaded.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

func main() {
	exe, err := os.Executable()
	if err != nil || len(os.Args) != 2 || os.Args[1] != "launcher-guard" {
		os.Exit(2)
	}
	dir := filepath.Dir(exe)
	cgroup, _ := os.ReadFile("/proc/self/cgroup")
	record := fmt.Sprintf("ppid=%d\ncgroup=%s", os.Getppid(), cgroup)
	if err := writeRecord(dir, record); err != nil {
		os.Exit(3)
	}
	if _, err := os.Stat(filepath.Join(dir, "hold")); err == nil {
		deadline := time.Now().Add(time.Minute)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(dir, "release")); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	os.Exit(1)
}

// writeRecord writes probe.txt through a temp file and a rename, so the test
// never reads a half-written record.
func writeRecord(dir, record string) error {
	// #nosec G703 -- test program: dir is the directory of its own executable
	// (os.Executable), which the test created under t.TempDir().
	tmp, err := os.CreateTemp(dir, ".probe-*.tmp")
	if err != nil {
		return err
	}
	if _, err := tmp.WriteString(record); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// #nosec G703 -- same directory as above; the name is fixed.
	return os.Rename(tmp.Name(), filepath.Join(dir, "probe.txt"))
}
