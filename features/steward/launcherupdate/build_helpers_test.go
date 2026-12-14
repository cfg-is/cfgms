// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// The programs built here serve the end-to-end and real-systemd tests, which
// do not build on Windows yet (see guard_e2e_test.go).

//go:build !windows

package launcherupdate

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
)

// testBinDir holds the programs the tests build, once per test binary.
var testBinDir string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "launcherupdate-bins-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testBinDir = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type builtBinary struct {
	once sync.Once
	path string
	out  []byte
	err  error
}

var builtBinaries sync.Map // name -> *builtBinary

var buildTrackers sync.Map // package pattern -> *buildinputs.Tracker

// buildBinary builds pkg (relative to this package) once per test binary as
// name, with the version stamped when stampVersion is set.
func buildBinary(t *testing.T, name, pkg, stampVersion string) string {
	t.Helper()
	// go test's result cache does not see the sources a go build subprocess
	// reads; tracking them keys this test's cached result on them.
	tr, _ := buildTrackers.LoadOrStore(pkg, buildinputs.NewTracker(pkg))
	tr.(*buildinputs.Tracker).Track(t)
	v, _ := builtBinaries.LoadOrStore(name, &builtBinary{})
	b := v.(*builtBinary)
	b.once.Do(func() {
		b.path = filepath.Join(testBinDir, name)
		args := []string{"build", "-o", b.path}
		if stampVersion != "" {
			args = append(args, "-ldflags", "-X github.com/cfgis/cfgms/pkg/version.Version="+stampVersion)
		}
		args = append(args, pkg)
		// #nosec G204 -- the go tool with fixed in-repo package paths.
		b.out, b.err = exec.Command("go", args...).CombinedOutput()
	})
	if b.err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, b.err, b.out)
	}
	return b.path
}
