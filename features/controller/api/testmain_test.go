// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #2993: argon2id removed — passkey-only login. TestMain no longer needs
// to override cost parameters; it now provisions only the durable secret-store
// contract the API server requires at construction.
package api

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/security"
	pkgtestutil "github.com/cfgis/cfgms/pkg/testutil"
)

// testDataDirName is the default data directory of the controller configuration,
// relative to the package directory. It exists after the run when a test built a
// server without a data directory of its own.
const testDataDirName = "data"

// machineProgramData is ProgramData as the test process started with it.
var machineProgramData, machineHasProgramData = os.LookupEnv("ProgramData")

// MachineProgramData returns ProgramData as the test process started with it, and
// whether it was set.
func MachineProgramData() (string, bool) { return machineProgramData, machineHasProgramData }

func TestMain(m *testing.M) {
	// Most tests build and drop a whole server, so the collector has much to do. A higher
	// rate lets the heap grow further between two collections and saves CPU time.
	debug.SetGCPercent(400)

	os.Exit(runTests(m))
}

// runTests sets the process up, runs the tests and returns the exit code.
func runTests(m *testing.M) int {
	fail := func(what string, err error) int {
		fmt.Fprintf(os.Stderr, "%s: %v\n", what, err)
		return 1
	}
	if _, err := os.Lstat(testDataDirName); !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "the directory %q exists in the package directory (%v): remove it and run the tests again\n", testDataDirName, err)
		return 1
	}

	defer useRunnerTemp()()

	cleanup, err := pkgtestutil.ProvisionSecretsEnv("cfgms-api-test-secrets-")
	if err != nil {
		return fail("provision api test secrets", err)
	}
	defer cleanup()

	// Each server keeps its secrets below its own data directory.
	if err := os.Unsetenv("CFGMS_SECRETS_REPO_PATH"); err != nil {
		return fail("unset test secrets path", err)
	}

	// The controller base directory is %ProgramData%\cfgms (initialization.ControllerBaseDir).
	programData, err := os.MkdirTemp("", "cfgms-api-test-programdata-")
	if err != nil {
		return fail("provision api test ProgramData", err)
	}
	defer func() { _ = os.RemoveAll(programData) }()
	if err := os.Setenv("ProgramData", programData); err != nil {
		return fail("provision api test ProgramData", err)
	}

	// A synthetic frontend build: without one setupRouter does not route "/" and logs
	// the refusal as an "error" value, which log assertions would read first.
	spaAssets = testEmbeddedAssetsWithBuild()

	caCleanup, err := buildSharedTestCA()
	if err != nil {
		return fail("build shared test CA", err)
	}
	defer caCleanup()

	code := m.Run()

	if _, err := os.Lstat(testDataDirName); !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "a test built a server with the default data directory %q, which is relative to the package directory. "+
			"Give its configuration a data directory of its own (testConfig(t), or DataDir = t.TempDir()).\n", testDataDirName)
		if err := os.RemoveAll(testDataDirName); err != nil {
			fmt.Fprintf(os.Stderr, "remove %q: %v\n", testDataDirName, err)
		}
		if code == 0 {
			code = 1
		}
	}
	return code
}

// useRunnerTemp makes a directory below RUNNER_TEMP the temp directory of this process
// on a GitHub Actions Windows runner, and returns the function that removes it. There
// the default temp directory is on the system drive, which is slow for the many small
// synchronous writes of a test server (actions/runner-images issue 8755), and
// RUNNER_TEMP is on the drive of the workspace. The directory has the access rights of a
// controller data directory (SYSTEM and Administrators), whatever the drive grants.
// Elsewhere, and in a process that may not make such a directory, nothing changes.
func useRunnerTemp() func() {
	unchanged := func() {}
	base := os.Getenv("RUNNER_TEMP")
	if runtime.GOOS != "windows" || base == "" {
		return unchanged
	}
	dir := filepath.Join(base, fmt.Sprintf("cfgms-api-test-%d-%d", os.Getpid(), time.Now().UnixNano()))
	remove := func() { _ = os.RemoveAll(dir) }
	err := security.EnsureAdminOnlyDir(dir)
	for _, name := range []string{"TMP", "TEMP"} {
		if err == nil {
			err = os.Setenv(name, dir)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "the tests keep the default temp directory: %v\n", err)
		remove()
		return unchanged
	}
	return remove
}
