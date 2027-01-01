// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"errors"
	"fmt"
	"os"
	"testing"

	pkgtestutil "github.com/cfgis/cfgms/pkg/testutil"
)

// TestMain provisions the external key production requires. It leaves
// CFGMS_SECRETS_REPO_PATH unset, so a controller keeps its secrets below its own
// data_dir and tests with different data directories can run in parallel. A test
// that sets the variable itself does not run in parallel.
// ProgramData, which holds the controller base directory on Windows, is one
// directory for the whole binary (controllerDataRootForTest).
func TestMain(m *testing.M) {
	cleanup, err := pkgtestutil.ProvisionSecretsEnv("cfgms-server-secrets-test-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "provision server test secrets: %v\n", err)
		os.Exit(1)
	}
	err = errors.Join(os.Unsetenv("CFGMS_SECRETS_REPO_PATH"), provisionControllerBaseDir())
	if err == nil {
		err = buildPreinitTemplate()
	}
	if err == nil {
		err = buildDatabaseTemplate()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "build controller test template: %v\n", err)
		removeControllerTemplates()
		cleanup()
		os.Exit(1)
	}

	exitCode := m.Run()
	if err := stopSharedServers(); err != nil {
		fmt.Fprintf(os.Stderr, "stop shared test controllers: %v\n", err)
		exitCode = max(exitCode, 1)
	}
	removeControllerTemplates()
	cleanup()
	os.Exit(exitCode)
}
