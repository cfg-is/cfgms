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
	"runtime/debug"
	"testing"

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
	// Each test builds and drops a whole server. At the default rate 14 % of the CPU time
	// of a run went to the collector (profile in Issue #7714).
	debug.SetGCPercent(400)

	if _, err := os.Lstat(testDataDirName); !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "the directory %q exists in the package directory (%v): remove it and run the tests again\n", testDataDirName, err)
		os.Exit(1)
	}

	cleanup, err := pkgtestutil.ProvisionSecretsEnv("cfgms-api-test-secrets-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "provision api test secrets: %v\n", err)
		os.Exit(1)
	}

	// Each server keeps its secrets below its own data directory.
	if err := os.Unsetenv("CFGMS_SECRETS_REPO_PATH"); err != nil {
		fmt.Fprintf(os.Stderr, "unset test secrets path: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	// The controller base directory is %ProgramData%\cfgms (initialization.ControllerBaseDir).
	programData, err := os.MkdirTemp("", "cfgms-api-test-programdata-")
	if err == nil {
		err = os.Setenv("ProgramData", programData)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "provision api test ProgramData: %v\n", err)
		cleanup()
		os.Exit(1)
	}

	// A synthetic frontend build: without one setupRouter does not route "/" and logs
	// the refusal as an "error" value, which log assertions would read first.
	spaAssets = testEmbeddedAssetsWithBuild()

	caCleanup, err := buildSharedTestCA()
	if err != nil {
		fmt.Fprintf(os.Stderr, "build shared test CA: %v\n", err)
		_ = os.RemoveAll(programData)
		cleanup()
		os.Exit(1)
	}

	code := m.Run()
	caCleanup()
	_ = os.RemoveAll(programData)
	cleanup()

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
	os.Exit(code)
}
