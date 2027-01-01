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
	"github.com/cfgis/cfgms/pkg/version"
)

// testDataDirName is the default data directory of the controller configuration,
// relative to the package directory. It exists after the run when a test built a
// server without a data directory of its own.
const testDataDirName = "data"

// TestLauncherVersion is the version of the launcher that every steward client in
// the test process runs below.
const TestLauncherVersion = "v1.0.0"

// machineProgramData is ProgramData as the test process started with it.
var machineProgramData, machineHasProgramData = os.LookupEnv("ProgramData")

// MachineProgramData returns ProgramData as the test process started with it, and
// whether it was set.
func MachineProgramData() (string, bool) { return machineProgramData, machineHasProgramData }

func TestMain(m *testing.M) {
	// Each test builds and drops a whole server over a live heap of a few ten megabytes,
	// so at the default rate the collector runs many times a second.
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

	// A steward client reads its launcher's version from the environment. The launcher
	// rollout flows run their stewards below a launcher of this version.
	for name, value := range map[string]string{
		version.EnvStewardLauncherManaged: "1",
		version.EnvLauncherVersion:        TestLauncherVersion,
	} {
		if err := os.Setenv(name, value); err != nil {
			fmt.Fprintf(os.Stderr, "set %s: %v\n", name, err)
			_ = os.RemoveAll(programData)
			cleanup()
			os.Exit(1)
		}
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
