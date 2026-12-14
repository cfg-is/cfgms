// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// fakeproc is a test program for the launcher guard tests. Run with no
// argument (as the launcher runs a steward) it stays up, like a healthy
// steward, until its parent is gone (it is re-parented) or two minutes have
// passed, so a lost test cannot leave it behind. Run with any argument (as the
// service runs a launcher with `run ...`) it exits 1 at once, like a launcher
// that cannot start.
package main

import (
	"os"
	"time"
)

func main() {
	if len(os.Args) > 1 {
		os.Exit(1)
	}
	parent := os.Getppid()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) && os.Getppid() == parent {
		time.Sleep(200 * time.Millisecond)
	}
}
