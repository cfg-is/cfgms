// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

// Package osquerylive runs the live osquery tests in the fleet suite. It is a
// package of its own so that it has its own time limit: it needs no container, and
// its minutes would count against those of the fleet tests.
package osquerylive

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// envOsqueryLinuxBin names the variable that the live osquery tests read.
	envOsqueryLinuxBin = "CFGMS_E2E_OSQUERY_LINUX_BIN"

	osqueryFetchAttempts = 3
	// osqueryFetchTimeout bounds one attempt; the release file has 30 MB.
	osqueryFetchTimeout = 90 * time.Second
	// osqueryLiveTimeout bounds the whole test, the compile time included.
	osqueryLiveTimeout = 7 * time.Minute
)

// osqueryLivePackages hold the tests that need the real osquery binary. The name
// of each such test starts with TestLiveLinux_.
var osqueryLivePackages = []string{
	"github.com/cfgis/cfgms/features/modules/extended/osquery",
	"github.com/cfgis/cfgms/features/steward/client",
}

// TestFleetOsqueryLiveTests runs the live osquery tests with the binary of the
// pinned release. They skip without it, so no other automated run covers them.
// This test needs no container.
func TestFleetOsqueryLiveTests(t *testing.T) {
	if os.Getenv("CFGMS_FLEET_TEST") != "1" {
		t.Skip("Fleet E2E tests require CFGMS_FLEET_TEST=1 (run via: make test-e2e-fleet)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), osqueryLiveTimeout)
	defer cancel()

	binary := os.Getenv(envOsqueryLinuxBin)
	if binary == "" {
		binary = fetchPinnedOsquery(ctx, t)
	}
	// One package at a time: the fleet tests run on this machine at the same time.
	args := append([]string{"test", "-p=1", "-count=1", "-v", "-run", "^TestLiveLinux_"}, osqueryLivePackages...)
	cmd := repoCommand(ctx, t, "go", args...)
	cmd.Env = append(os.Environ(), envOsqueryLinuxBin+"="+binary)
	start := time.Now()
	out, err := cmd.CombinedOutput()
	t.Logf("the live osquery tests ended after %s", time.Since(start).Round(time.Second))
	if err := errors.Join(err, context.Cause(ctx), checkOsqueryLiveOutput(string(out))); err != nil {
		t.Fatalf("live osquery tests: %v\n%s", err, out)
	}
}

// fetchPinnedOsquery returns the path of the osquery binary of the pinned
// release. The release tool downloads the file and checks the pinned SHA-256 of
// the archive and of the binary in it. The key that signs the bundle around the
// binary is used only here.
func fetchPinnedOsquery(ctx context.Context, t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	tool := filepath.Join(dir, "osquery-release")
	out, err := repoCommand(ctx, t, "go", "build", "-o", tool, "./scripts/osquery-release").CombinedOutput()
	require.NoError(t, err, "build the release tool: %s", out)

	seed := make([]byte, 32)
	_, err = rand.Read(seed)
	require.NoError(t, err)
	platform, root := "linux-"+runtime.GOARCH, filepath.Join(dir, "bundle")
	fetch := func() error {
		attempt, cancel := context.WithTimeout(ctx, osqueryFetchTimeout)
		defer cancel()
		cmd := repoCommand(attempt, t, tool, "bundle", "--cache", filepath.Join(dir, "cache"),
			"--out", root, "--platform", platform, "--seed-stdin")
		cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString(seed))
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", errors.Join(err, context.Cause(attempt)), bytes.TrimSpace(out))
		}
		return nil
	}
	for attempt := 1; ; attempt++ {
		if err = fetch(); err == nil {
			return filepath.Join(root, "cfgms-module-osquery-"+platform)
		}
		t.Logf("attempt %d of %d: %v", attempt, osqueryFetchAttempts, err)
		if attempt == osqueryFetchAttempts {
			t.Fatalf("the pinned osquery release could not be fetched and verified: %v", err)
		}
		time.Sleep(time.Duration(attempt) * 5 * time.Second)
	}
}

// repoCommand returns a command that runs in the root of the repository. When ctx
// ends, the whole process group of the command is killed, so that no test binary
// stays behind.
func repoCommand(ctx context.Context, t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	root, err := filepath.Abs("../../../..")
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed arguments of this test
	cmd.Dir = root
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

// skippedLiveTest matches a whole test that was skipped. A skipped subtest is
// indented; those skip when the machine shows no hardware data.
var skippedLiveTest = regexp.MustCompile(`(?m)^--- SKIP: \S+`)

// checkOsqueryLiveOutput returns an error when the output of "go test -v" does
// not show that each package ran its live tests with the binary.
func checkOsqueryLiveOutput(out string) error {
	var errs []error
	for _, pkg := range osqueryLivePackages {
		// A package where no test ran has "[no tests to run]" after the time.
		if !regexp.MustCompile(`(?m)^ok\s+` + regexp.QuoteMeta(pkg) + `\s+[0-9.]+s$`).MatchString(out) {
			errs = append(errs, fmt.Errorf("%s did not run and pass a live test", pkg))
		}
	}
	for _, line := range skippedLiveTest.FindAllString(out, -1) {
		errs = append(errs, fmt.Errorf("a live test did not run: %s", line))
	}
	if strings.Contains(out, envOsqueryLinuxBin+" not set") {
		errs = append(errs, errors.New("a live test did not get the osquery binary"))
	}
	return errors.Join(errs...)
}

func TestCheckOsqueryLiveOutput(t *testing.T) {
	passed := "=== RUN   TestLiveLinux_A\n--- PASS: TestLiveLinux_A (0.10s)\n    --- SKIP: TestLiveLinux_A/host:bios (0.00s)\nPASS\n"
	first := passed + "ok  \t" + osqueryLivePackages[0] + "\t1.234s\n"
	second := passed + "ok  \t" + osqueryLivePackages[1] + "\t0.5s\n"
	require.NoError(t, checkOsqueryLiveOutput(first+second))

	for name, out := range map[string]string{
		"nothing ran":            "",
		"one package is missing": first,
		"a package has no live test": first + "testing: warning: no tests to run\nPASS\nok  \t" +
			osqueryLivePackages[1] + "\t0.5s [no tests to run]\n",
		"a test was skipped":    first + "--- SKIP: TestLiveLinux_B (0.00s)\n" + second,
		"the binary is missing": first + "    x_test.go:1: " + envOsqueryLinuxBin + " not set\n" + second,
		"a package failed":      first + "FAIL\t" + osqueryLivePackages[1] + "\t0.5s\n",
	} {
		assert.Error(t, checkOsqueryLiveOutput(out), name)
	}
}
