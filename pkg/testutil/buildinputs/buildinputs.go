// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package buildinputs makes go test's result cache see the sources of a helper
// program that a test builds with a `go build` subprocess.
//
// go test reuses a cached result only while the test binary and the files and
// environment variables the test process itself opened or read are unchanged.
// A `go build ./testdata/x` subprocess reads its sources in another process,
// so they are not recorded, and testdata/ is never part of the package's build
// inputs. Without this package, a change to a testdata helper alone (or to a
// package only that helper imports) can be answered with a cached pass.
//
// The reads must happen while a test runs. go test records the files a test
// binary opens only once testing.M.Run has started, so a read in TestMain
// before m.Run (where these helpers are usually built) is not recorded. Use a
// Tracker: TestMain builds the helper as before, and every test that uses the
// built binary calls Tracker.Track(t) first. The first call reads the inputs;
// any test that uses the binary therefore keys the cached result on them, and
// a -run filter that selects such a test keeps that property.
package buildinputs

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Tracker reads the build inputs of a fixed set of packages once per test
// process, from inside a test.
type Tracker struct {
	pkgs []string
	once sync.Once
	err  error
}

// NewTracker returns a Tracker for pkgs, package patterns as given to
// `go build` and resolved from the package directory under go test.
func NewTracker(pkgs ...string) *Tracker {
	return &Tracker{pkgs: pkgs}
}

// Track reads the inputs on its first call and fails t if they could not be
// listed or read. Call it from a test (not TestMain) before using the binary
// built from the tracked packages.
func (k *Tracker) Track(t testing.TB) {
	t.Helper()
	k.once.Do(func() { k.err = Track(k.pkgs...) })
	if k.err != nil {
		t.Fatalf("%v", k.err)
	}
}

// Track lists, with `go list -deps`, every non-standard-library package the
// build of pkgs depends on (pkgs included) and reads every regular file in each
// package directory, plus the directory listing itself, so an added, removed
// or edited file invalidates the test cache. pkgs are package patterns as given
// to `go build`, resolved from the current working directory (the package
// directory under go test). The reads are recorded only while a test runs
// (see the package comment); prefer a Tracker. An error means the inputs could
// not be listed or read and the caller must fail.
func Track(pkgs ...string) error {
	if len(pkgs) == 0 {
		return fmt.Errorf("buildinputs.Track: no packages given")
	}
	args := append([]string{"list", "-deps", "-f", "{{if not .Standard}}{{.Dir}}{{end}}", "--"}, pkgs...)
	var stderr bytes.Buffer
	// #nosec G204 -- fixed go binary and fixed flags; the package patterns come from test code, after "--".
	cmd := exec.Command("go", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("buildinputs.Track: go list %s: %w: %s", strings.Join(pkgs, " "), err, strings.TrimSpace(stderr.String()))
	}
	dirs := 0
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		dir := strings.TrimSpace(sc.Text())
		if dir == "" {
			continue
		}
		if err := readDir(dir); err != nil {
			return err
		}
		dirs++
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("buildinputs.Track: reading go list output: %w", err)
	}
	if dirs == 0 {
		return fmt.Errorf("buildinputs.Track: go list %s reported no package directories", strings.Join(pkgs, " "))
	}
	return nil
}

// readDir reads the listing of dir and the content of every regular file in it
// (not recursing: a subdirectory is a separate package and is listed by go list
// when the build uses it).
func readDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("buildinputs.Track: %w", err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		// #nosec G304 -- dir is a package directory reported by go list for test code; the read only records it as a test-cache input.
		if _, err := os.ReadFile(filepath.Join(dir, e.Name())); err != nil {
			return fmt.Errorf("buildinputs.Track: %w", err)
		}
	}
	return nil
}
