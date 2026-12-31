// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/features/steward/modules/install"
)

// envOsqueryLinuxBin names the variable that the runner tests of the osquery
// module read too.
const envOsqueryLinuxBin = "CFGMS_E2E_OSQUERY_LINUX_BIN"

// TestLiveLinux_CatalogOverTheStream sends each catalog query to a steward that
// has the real osquery installed and reads the rows of this machine. The fleet suite
// in the merge queue runs it (test/e2e/fleet/osquerylive).
func TestLiveLinux_CatalogOverTheStream(t *testing.T) {
	path := os.Getenv(envOsqueryLinuxBin)
	if path == "" {
		t.Skipf("the live test needs the osqueryd binary of the pinned release: set %s to its path", envOsqueryLinuxBin)
	}
	binary, err := os.ReadFile(path)
	require.NoError(t, err)
	modules := privateDir(t)
	t.Setenv(install.BundleDirEnvVar, modules)
	installOsquery(t, modules, binary)
	ctl := newLiveController(t)
	ctl.connect(t, "steward-1", nil)

	params := map[string]map[string]string{
		"listening_ports": {"protocol_num": "17"},   // the test controller listens on UDP
		"process_list":    {"name_prefix": "cfgms"}, // osquery runs as cfgms-module-osquery
	}
	columns := map[string]string{
		"host_info": "os_name", "installed_packages": "name", "listening_ports": "port", "process_list": "pid",
	}
	for _, summary := range osquerymodule.ListCatalog() {
		t.Run(summary.ID, func(t *testing.T) {
			entry, err := osquerymodule.LookupCatalogEntry(summary.ID)
			require.NoError(t, err)
			require.NoError(t, osquerymodule.ValidateParams(entry, params[summary.ID]))
			q, err := entry.Check("linux", params[summary.ID])
			require.NoError(t, err)

			answer, err := ctl.askUntilAnswered("steward-1", q)
			require.NoError(t, err)
			require.NotEmpty(t, answer.Rows)
			require.Contains(t, columns, summary.ID, "name a column of a new catalog entry here")
			column := slices.Index(answer.Columns, columns[summary.ID])
			require.GreaterOrEqual(t, column, 0, "columns: %v", answer.Columns)
			assert.NotEmpty(t, answer.Rows[0][column])
			t.Logf("%d rows, first: %v", len(answer.Rows), answer.Rows[0])
		})
	}
}

// TestLiveQuery_LeftFoldersAreRemovedAtTheStart has the folder of a run that a
// steward left when it crashed.
func TestLiveQuery_LeftFoldersAreRemovedAtTheStart(t *testing.T) {
	ctl := newLiveController(t)
	client := ctl.newClient(t, "steward-1", nil)
	left := filepath.Join(client.osqueryWorkFolder().WorkRoot, "run-123")
	require.NoError(t, os.MkdirAll(left, 0o700))
	require.NoError(t, client.Connect(context.Background()))
	require.Eventually(t, func() bool {
		_, err := os.Lstat(left)
		return os.IsNotExist(err)
	}, liveWait, 10*time.Millisecond)
}

// TestOsqueryWorkFolder_ProductionChecksTheParents has a data folder below one that
// everyone can write to, and a client without the change that the tests make.
func TestOsqueryWorkFolder_ProductionChecksTheParents(t *testing.T) {
	open := filepath.Join(t.TempDir(), "open")
	require.NoError(t, os.Mkdir(open, 0o700))
	require.NoError(t, os.Chmod(open, 0o777)) // #nosec G302 -- the defect under test
	client := &TransportClient{certStoreDir: open}
	folder := client.osqueryWorkFolder()
	assert.Error(t, folder.CheckParents(folder.WorkRoot))
}
