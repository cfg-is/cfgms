// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
)

var (
	storedKindNames = []string{"os", "hardware", "cpu", "memory", "custom_properties"}
	liveKindNames   = []string{
		"disks", "disk_encryption", "network_interfaces", "dns", "routes", "patches", "services",
		"processes", "process_command_lines", "listening_ports", "open_connections", "logged_in_users", "local_users", "local_groups",
		"startup_items", "scheduled_tasks", "drivers", "certificates", "security_products", "firewall_state",
		"uptime", "battery",
	}
	// mixedKindNames are asked live on some platforms and read from stored DNA on others.
	mixedKindNames = []string{"software"}
)

// queryColumns are the columns of the rows a device returns.
func queryColumns(kind FactKind, live LiveQuery) []string {
	if live.Unable == "" {
		return columnNames(kind)
	}
	return append([]string{unableColumn}, columnNames(kind)...)
}

func TestFactKinds_Registry(t *testing.T) {
	var stored, live, mixed []string
	for _, kind := range FactKinds() {
		assert.NotEmpty(t, kind.Description, kind.Name)
		require.NotEmpty(t, kind.Columns, kind.Name)
		for _, column := range kind.Columns {
			assert.NotEmpty(t, column.Name, kind.Name)
			assert.NotEmpty(t, column.Description, "%s.%s", kind.Name, column.Name)
		}
		names := columnNames(kind)
		slices.Sort(names)
		assert.Len(t, slices.Compact(names), len(kind.Columns), "%s has a repeated column", kind.Name)
		switch kind.Source {
		case FactStored:
			stored = append(stored, kind.Name)
			assert.Nil(t, kind.Live, kind.Name)
			assert.Nil(t, kind.StoredOn, kind.Name)
		case FactLive:
			live = append(live, kind.Name)
			assert.NotEmpty(t, kind.Live, kind.Name)
			assert.Nil(t, kind.StoredOn, kind.Name)
		case FactMixed:
			mixed = append(mixed, kind.Name)
			assert.NotEmpty(t, kind.Live, kind.Name)
			assert.NotEmpty(t, kind.StoredOn, kind.Name)
			for _, platform := range kind.StoredOn {
				assert.NotContains(t, kind.Live, platform, "%s has one source on %s", kind.Name, platform)
			}
		default:
			t.Errorf("%s has no source", kind.Name)
		}
	}
	assert.ElementsMatch(t, storedKindNames, stored)
	assert.ElementsMatch(t, liveKindNames, live)
	assert.ElementsMatch(t, mixedKindNames, mixed)
}

func TestFactKind_SourceOn(t *testing.T) {
	software, err := LookupFactKind("software")
	require.NoError(t, err)
	assert.Equal(t, FactMixed, software.Source)
	assert.Equal(t, []string{"windows"}, software.StoredOn)
	assert.Contains(t, software.Description, "installed for the whole machine")
	for platform, source := range map[string]FactSource{
		"windows": FactStored, "linux": FactLive, "darwin": FactLive, "freebsd": FactLive, "": FactLive,
	} {
		assert.Equal(t, source, software.SourceOn(platform), "software on %q", platform)
	}
	for name, source := range map[string]FactSource{"os": FactStored, "uptime": FactLive} {
		kind, err := LookupFactKind(name)
		require.NoError(t, err)
		for _, platform := range []string{"windows", "linux", ""} {
			assert.Equal(t, source, kind.SourceOn(platform), "%s on %q", name, platform)
		}
	}
}

func TestFactKinds_EveryLiveQueryPassesTheCheck(t *testing.T) {
	for _, kind := range FactKinds() {
		for platform, live := range kind.Live {
			t.Run(kind.Name+"/"+platform, func(t *testing.T) {
				assert.Contains(t, []string{"linux", "darwin", "windows"}, platform)
				checked, err := osquerymodule.CheckQuery(platform, live.Tables, questionSQL(kind, live, nil))
				require.NoError(t, err)
				assert.ElementsMatch(t, live.Tables, checked.Tables(), "the declared tables are the tables read")
				got, err := osquerymodule.ResultColumns(platform, checked)
				require.NoError(t, err)
				assert.Equal(t, queryColumns(kind, live), got)
			})
		}
	}
}

func TestLookupFactKind(t *testing.T) {
	kind, err := LookupFactKind("processes")
	require.NoError(t, err)
	assert.Equal(t, FactLive, kind.Source)

	_, err = LookupFactKind("registry")
	var unknown *UnknownFactKindError
	require.ErrorAs(t, err, &unknown)
	assert.Equal(t, "registry", unknown.Name)
}

func TestFactKinds_ReturnsCopies(t *testing.T) {
	first, err := LookupFactKind("processes")
	require.NoError(t, err)
	first.Columns[0].Name = "changed"
	first.Live["linux"].Tables[0] = "shadow"
	delete(first.Live, "darwin")

	second, err := LookupFactKind("processes")
	require.NoError(t, err)
	assert.Equal(t, "pid", second.Columns[0].Name)
	assert.Equal(t, []string{"processes"}, second.Live["linux"].Tables)
	assert.Contains(t, second.Live, "darwin")

	software, err := LookupFactKind("software")
	require.NoError(t, err)
	software.StoredOn[0] = "linux"
	software, err = LookupFactKind("software")
	require.NoError(t, err)
	assert.NotContains(t, software.StoredOn, "linux")
}
