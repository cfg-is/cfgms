// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
)

// launcherPkg is the real launcher, built by the end-to-end tests.
const launcherPkg = "../../../cmd/cfgms-steward-launcher"

// testBinDir holds the programs the tests build, once per test binary.
var testBinDir string

// runWithBinDir runs the tests with a fresh testBinDir and removes it after;
// each OS's TestMain calls it (build_helpers_test.go, helper_windows_test.go).
func runWithBinDir(m *testing.M) int {
	dir, err := os.MkdirTemp("", "launcherupdate-bins-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	testBinDir = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	return code
}

type builtBinary struct {
	once sync.Once
	path string
	out  []byte
	err  error
}

var builtBinaries sync.Map // name -> *builtBinary

var buildTrackers sync.Map // package pattern -> *buildinputs.Tracker

// buildTimeout bounds one go build, so a hung build fails the test with its
// output instead of running into the test binary's timeout.
const buildTimeout = 4 * time.Minute

// binarySpec names a program the tests build: pkg relative to this package,
// stamped with stampVersion when it is set.
type binarySpec struct {
	name, pkg, stampVersion string
}

// startBuild builds spec once per test binary (later and concurrent callers
// wait for the first build) as name (name.exe on Windows) and returns the
// result. It never calls t, so it may run on any goroutine.
func startBuild(spec binarySpec) *builtBinary {
	v, _ := builtBinaries.LoadOrStore(spec.name, &builtBinary{})
	b := v.(*builtBinary)
	b.once.Do(func() {
		b.path = filepath.Join(testBinDir, spec.name)
		if runtime.GOOS == "windows" {
			b.path += ".exe"
		}
		args := []string{"build", "-o", b.path}
		if spec.stampVersion != "" {
			args = append(args, "-ldflags", "-X github.com/cfgis/cfgms/pkg/version.Version="+spec.stampVersion)
		}
		args = append(args, spec.pkg)
		ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
		defer cancel()
		// #nosec G204 -- the go tool with fixed in-repo package paths.
		b.out, b.err = exec.CommandContext(ctx, "go", args...).CombinedOutput()
		if ctx.Err() != nil {
			b.err = fmt.Errorf("%w (bound %s): %w", ctx.Err(), buildTimeout, b.err)
		}
	})
	return b
}

// buildBinary builds pkg (relative to this package) once per test binary as
// name (name.exe on Windows), with the version stamped when stampVersion is
// set.
func buildBinary(t *testing.T, name, pkg, stampVersion string) string {
	t.Helper()
	// go test's result cache does not see the sources a go build subprocess
	// reads; tracking them keys this test's cached result on them.
	tr, _ := buildTrackers.LoadOrStore(pkg, buildinputs.NewTracker(pkg))
	tr.(*buildinputs.Tracker).Track(t)
	b := startBuild(binarySpec{name: name, pkg: pkg, stampVersion: stampVersion})
	if b.err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, b.err, b.out)
	}
	return b.path
}

// buildBinaries builds specs in parallel, each once per test binary, and
// returns their paths in the order given.
func buildBinaries(t *testing.T, specs ...binarySpec) []string {
	t.Helper()
	var wg sync.WaitGroup
	for _, spec := range specs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			startBuild(spec)
		}()
	}
	wg.Wait()
	paths := make([]string, len(specs))
	for i, spec := range specs {
		paths[i] = buildBinary(t, spec.name, spec.pkg, spec.stampVersion)
	}
	return paths
}
