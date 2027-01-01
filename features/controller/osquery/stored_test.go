// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package osquery_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/osquery"
	stewarddna "github.com/cfgis/cfgms/features/steward/dna"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
)

func storedKind(t *testing.T, name string) osquery.FactKind {
	t.Helper()
	kind, err := osquery.LookupFactKind(name)
	require.NoError(t, err)
	return kind
}

// gathered builds DNA with the steward's own partition of gathered attributes,
// so that a name the steward no longer puts into a fragment is lost here too.
func gathered(t *testing.T, attrs map[string]string) *common.DNA {
	t.Helper()
	fragments, envelopes, err := stewarddna.PartitionHostFacts(attrs, entitygraphtypes.DefaultTaxonomy(), nil)
	require.NoError(t, err)
	return &common.DNA{Fragments: fragments, Envelopes: envelopes}
}

// queried builds a fragment as the steward's osquery source does.
func queried(t *testing.T, id string, state map[string]interface{}) *common.DNA {
	t.Helper()
	fragment, err := pkgdna.NewFragment(id, "osquery", pkgdna.MapState(state))
	require.NoError(t, err)
	return &common.DNA{Fragments: []*common.Fragment{fragment}}
}

// oneRow returns the row of the kind and checks that it has exactly the columns
// of the kind.
func oneRow(t *testing.T, name string, dna *common.DNA) map[string]string {
	t.Helper()
	kind := storedKind(t, name)
	rows, _, err := osquery.StoredFacts(kind, osquery.StoredSource{DNA: dna})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	want := make([]string, len(kind.Columns))
	for i, column := range kind.Columns {
		want[i] = column.Name
	}
	assert.ElementsMatch(t, want, slices.Collect(maps.Keys(rows[0])))
	return rows[0]
}

func TestStoredFacts_OneNameForAVirtualizationPlatform(t *testing.T) {
	for reported, want := range map[string]string{
		"microsoft": "hyperv", "hyperv": "hyperv", "oracle": "virtualbox", "virtualbox": "virtualbox",
		"kvm": "kvm", "none": "none", "": "",
	} {
		row := oneRow(t, "hardware", gathered(t, map[string]string{"system_manufacturer": "acme-corp", "virtualization_type": reported}))
		assert.Equal(t, want, row["virtualization_type"], reported)
	}
}

func TestStoredFactsGathered(t *testing.T) {
	linux := gathered(t, map[string]string{
		"os": "linux", "hostname": "host-1", "os_name": "Distro", "os_version": "22.04 LTS",
		"os_version_id": "22.04", "kernel_version": "6.8.0", "domain_joined": "true", "domain_name": "corp.example",
		"system_manufacturer": "acme-corp", "system_product_name": "Box 1", "system_serial_number": "SN1",
		"bios_vendor": "vendor-a", "bios_version": "1.2", "virtualization_type": "kvm",
		"cpu_model": "CPU X", "cpu_vendor": "VendorX", "cpu_arch": "amd64", "cpu_cores_per_socket": "8",
		"cpu_sockets": "2", "cpu_logical_count": "32", "cpu_count": "4", "memory_total_kb": "16384",
		"memory_slot_count": "4",
	})
	darwin := gathered(t, map[string]string{
		"os": "darwin", "hostname": "host-2", "os_name": "DesktopOS", "os_version": "15.1", "os_build": "24B83",
		"kernel_version": "24.1.0", "hardware_model": "Model9,1",
		"cpu_model": "Chip", "cpu_arch": "arm64", "cpu_physical_cores": "10", "cpu_logical_cores": "10",
		"memory_total_bytes": "17179869184",
	})
	windows := gathered(t, map[string]string{
		"os": "windows", "hostname": "HOST3", "windows_caption": "Windows Server 2025 Standard", "windows_version": "10.0.26100.32684",
		"windows_build_number": "26100", "domain_name": "corp.example",
		"system_manufacturer": "acme-corp", "system_model": "Box 3", "bios_manufacturer": "vendor-a",
		"bios_version": "2.0", "virtualization_type": "hyperv",
		"cpu_name": "CPU W", "cpu_manufacturer": "VendorW", "cpu_arch": "amd64", "cpu_cores": "6",
		"cpu_logical_processors": "012", "memory_total_bytes": "8589934592", "memory_module_count": "2",
	})

	cases := []struct {
		kind string
		dna  *common.DNA
		want map[string]string
	}{
		{"os", linux, map[string]string{"os": "linux", "name": "Distro", "version": "22.04 LTS",
			"kernel_version": "6.8.0", "build": "", "hostname": "host-1", "domain_name": "corp.example"}},
		{"os", darwin, map[string]string{"os": "darwin", "name": "DesktopOS", "version": "15.1",
			"kernel_version": "24.1.0", "build": "24B83", "hostname": "host-2", "domain_name": ""}},
		{"os", windows, map[string]string{"os": "windows", "name": "Windows Server 2025 Standard", "version": "10.0.26100.32684",
			"kernel_version": "", "build": "26100", "hostname": "HOST3", "domain_name": "corp.example"}},
		{"hardware", linux, map[string]string{"manufacturer": "acme-corp", "model": "Box 1", "serial_number": "SN1",
			"bios_vendor": "vendor-a", "bios_version": "1.2", "virtualization_type": "kvm"}},
		{"hardware", darwin, map[string]string{"manufacturer": "", "model": "Model9,1", "serial_number": "",
			"bios_vendor": "", "bios_version": "", "virtualization_type": ""}},
		{"hardware", windows, map[string]string{"manufacturer": "acme-corp", "model": "Box 3", "serial_number": "",
			"bios_vendor": "vendor-a", "bios_version": "2.0", "virtualization_type": "hyperv"}},
		{"cpu", linux, map[string]string{"model": "CPU X", "vendor": "VendorX", "arch": "amd64",
			"physical_cores": "16", "logical_cores": "32"}},
		{"cpu", darwin, map[string]string{"model": "Chip", "vendor": "", "arch": "arm64",
			"physical_cores": "10", "logical_cores": "10"}},
		{"cpu", windows, map[string]string{"model": "CPU W", "vendor": "VendorW", "arch": "amd64",
			"physical_cores": "6", "logical_cores": "12"}},
		{"memory", linux, map[string]string{"total_bytes": "16777216", "module_count": ""}},
		{"memory", darwin, map[string]string{"total_bytes": "17179869184", "module_count": ""}},
		{"memory", windows, map[string]string{"total_bytes": "8589934592", "module_count": "2"}},
	}
	for _, c := range cases {
		assert.Equal(t, c.want, oneRow(t, c.kind, c.dna), "%s %s", c.kind, c.want)
	}
}

// Both sources of the DNA give a Windows device the same row.
func TestStoredFacts_OneNameAndVersionOfWindows(t *testing.T) {
	fromGatherer := gathered(t, map[string]string{"os": "windows", "hostname": "HOST3",
		"windows_caption": "Windows 11 Pro", "windows_version": "10.0.26200.6584", "windows_build_number": "26200"})
	table := map[string]interface{}{"os": "Microsoft Windows 11 Pro", "platform": "windows",
		"version": "10.0.26200", "build": "26200", "revision": "6584", "hostname": "HOST3"}
	want := map[string]string{"os": "windows", "name": "Windows 11 Pro", "version": "10.0.26200.6584",
		"kernel_version": "", "build": "26200", "hostname": "HOST3", "domain_name": ""}
	assert.Equal(t, want, oneRow(t, "os", fromGatherer))
	assert.Equal(t, want, oneRow(t, "os", queried(t, "host:os", table)))

	delete(table, "revision")
	assert.Equal(t, "10.0.26200", oneRow(t, "os", queried(t, "host:os", table))["version"])
	delete(table, "version")
	table["revision"] = "6584"
	assert.Empty(t, oneRow(t, "os", queried(t, "host:os", table))["version"])
}

// A device whose update revision is not known is not one that lacks an update: it counts as
// not compared when the build does not decide.
func TestSetStored_WindowsWithoutARevision(t *testing.T) {
	table := map[string]interface{}{"os": "Microsoft Windows 11 Pro", "platform": "windows", "version": "10.0.26200"}
	sources := map[string]func(revision string) *common.DNA{
		"gatherer": func(revision string) *common.DNA {
			return gathered(t, map[string]string{"os": "windows", "windows_version": "10.0.26200" + revision})
		},
		"osquery": func(revision string) *common.DNA {
			row := maps.Clone(table)
			if revision != "" {
				row["revision"] = strings.TrimPrefix(revision, ".")
			}
			return queried(t, "host:os", row)
		},
	}
	for name, dna := range sources {
		for _, tc := range []struct {
			revision          string
			op                osquery.Operator
			value             string
			rows, notCompared int
		}{
			{"", osquery.OpLess, "10.0.26200.6584", 0, 1},
			{"", osquery.OpGreater, "10.0.26200.6584", 0, 1},
			{"", osquery.OpLess, "10.0.26300.1", 1, 0},
			{"", osquery.OpGreater, "10.0.26100.6584", 1, 0},
			{".6000", osquery.OpLess, "10.0.26200.6584", 1, 0},
			{".6584", osquery.OpLess, "10.0.26200.6584", 0, 0},
			{".6901", osquery.OpGreater, "10.0.26200.6584", 1, 0},
		} {
			question, err := osquery.NewQuestion("os", []osquery.Filter{{"version", tc.op, tc.value}})
			require.NoError(t, err)
			var device osquery.DeviceAnswer
			device.SetStored(question, &osquery.StoredSource{DNA: dna(tc.revision)}, question.NewBudget())
			what := fmt.Sprint(name, " ", tc)
			require.Equal(t, osquery.DeviceAnswered, device.Outcome, what)
			assert.Len(t, device.Rows.Rows, tc.rows, what)
			assert.Equal(t, tc.notCompared, device.NotCompared, what)
		}
	}
}

func TestStoredFactsFromOsquery(t *testing.T) {
	osDNA := queried(t, "host:os", map[string]interface{}{"os": "Distro", "platform": "ubuntu",
		"version": "22.04", "build": "b1", "hostname": "host-4"})
	assert.Equal(t, map[string]string{"os": "linux", "name": "Distro", "version": "22.04", "kernel_version": "",
		"build": "b1", "hostname": "host-4", "domain_name": ""}, oneRow(t, "os", osDNA))

	bios := queried(t, "host:bios", map[string]interface{}{"hardware_vendor": "acme-corp",
		"hardware_model": "Box", "hardware_serial": "SN4", "hardware_version": "rev2"})
	assert.Equal(t, map[string]string{"manufacturer": "acme-corp", "model": "Box", "serial_number": "SN4",
		"bios_vendor": "", "bios_version": "", "virtualization_type": ""}, oneRow(t, "hardware", bios))

	cpu := queried(t, "host:cpu", map[string]interface{}{"cpu_brand": "CPU Q", "manufacturer": "VendorQ",
		"cpu_physical_cores": "4", "cpu_logical_cores": "8"})
	assert.Equal(t, map[string]string{"model": "CPU Q", "vendor": "VendorQ", "arch": "",
		"physical_cores": "4", "logical_cores": "8"}, oneRow(t, "cpu", cpu))

	memory := queried(t, "host:memory", map[string]interface{}{"physical_memory": "4294967296"})
	assert.Equal(t, "4294967296", oneRow(t, "memory", memory)["total_bytes"])
}

func TestStoredFactsNumbers(t *testing.T) {
	modules := gathered(t, map[string]string{"memory_modules_total_capacity": "2048", "memory_module_count": "1"})
	assert.Equal(t, "2048", oneRow(t, "memory", modules)["total_bytes"])

	bad := gathered(t, map[string]string{"memory_total_kb": "18446744073709551615", "memory_module_count": "two"})
	assert.Equal(t, map[string]string{"total_bytes": "", "module_count": ""}, oneRow(t, "memory", bad))
}

func TestStoredFactsNothingStored(t *testing.T) {
	cpuOnly := gathered(t, map[string]string{"cpu_arch": "amd64"})
	for _, name := range []string{"os", "hardware", "cpu", "memory"} {
		dnas := []*common.DNA{nil, {}}
		if name != "cpu" {
			dnas = append(dnas, cpuOnly)
		}
		for _, dna := range dnas {
			rows, observed, err := osquery.StoredFacts(storedKind(t, name),
				osquery.StoredSource{DNA: dna, StoredAt: time.Now(), Tags: []string{"a"}, TagsChangedAt: time.Now()})
			assert.ErrorIs(t, err, osquery.ErrNoStoredFact, name)
			assert.Nil(t, rows)
			assert.True(t, observed.IsZero())
		}
	}
}

func TestStoredFactsBrokenFragment(t *testing.T) {
	whole := gathered(t, map[string]string{"cpu_arch": "amd64", "cpu_model": "CPU X"}).Fragments[0].CanonicalBytes
	notText, err := pkgdna.NewFragment("host:cpu", "gatherer", pkgdna.MapState{"cpu_arch": "amd64", "cpu_count": 4})
	require.NoError(t, err)

	for label, encoded := range map[string][]byte{
		"empty": nil, "truncated": whole[:len(whole)-1], "not text": notText.CanonicalBytes,
	} {
		dna := &common.DNA{Fragments: []*common.Fragment{{FragmentId: "host:cpu", CanonicalBytes: encoded}}}
		rows, _, err := osquery.StoredFacts(storedKind(t, "cpu"), osquery.StoredSource{DNA: dna})
		require.Error(t, err, label)
		assert.NotErrorIs(t, err, osquery.ErrNoStoredFact, label)
		assert.Nil(t, rows, label)
	}
}

func TestStoredFactsTime(t *testing.T) {
	envelope := time.Date(2026, 3, 4, 5, 6, 7, 8, time.UTC)
	updated := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	storedAt := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	dna := gathered(t, map[string]string{"cpu_arch": "amd64"})
	dna.LastUpdated = timestamppb.New(updated)
	dna.Envelopes["host:cpu"].ObservedAt = timestamppb.New(envelope)
	observed := func() time.Time {
		_, at, err := osquery.StoredFacts(storedKind(t, "cpu"),
			osquery.StoredSource{DNA: dna, StoredAt: storedAt, TagsChangedAt: time.Now()})
		require.NoError(t, err)
		return at
	}

	assert.Equal(t, envelope, observed())
	dna.Envelopes["host:cpu"].ObservedAt = nil
	assert.Equal(t, updated, observed())
	dna.Envelopes = nil
	assert.Equal(t, updated, observed())
	dna.LastUpdated = &timestamppb.Timestamp{}
	assert.Equal(t, storedAt, observed())
	dna.LastUpdated = nil
	assert.Equal(t, storedAt, observed())
	storedAt = time.Time{}
	assert.True(t, observed().IsZero())
}

func TestStoredFactsTags(t *testing.T) {
	kind := storedKind(t, "custom_properties")
	tags := []string{"site-north", "kiosk"}
	changed := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	rows, observed, err := osquery.StoredFacts(kind, osquery.StoredSource{
		DNA: &common.DNA{LastUpdated: timestamppb.Now()}, StoredAt: time.Now(), Tags: tags, TagsChangedAt: changed,
	})
	require.NoError(t, err)
	assert.Equal(t, changed, observed)
	assert.Equal(t, []map[string]string{{"name": "kiosk"}, {"name": "site-north"}}, rows)
	assert.Equal(t, []string{"site-north", "kiosk"}, tags, "the tags are not reordered")

	rows, observed, err = osquery.StoredFacts(kind, osquery.StoredSource{StoredAt: time.Now()})
	require.NoError(t, err)
	assert.Empty(t, rows)
	assert.True(t, observed.IsZero())
}

func TestStoredFactsRefusesOtherKinds(t *testing.T) {
	var liveKinds int
	for _, kind := range osquery.FactKinds() {
		// A mixed kind is read from stored DNA on some platforms.
		if kind.Source != osquery.FactLive {
			continue
		}
		liveKinds++
		_, _, err := osquery.StoredFacts(kind, osquery.StoredSource{DNA: &common.DNA{}})
		require.Error(t, err, kind.Name)
		assert.NotErrorIs(t, err, osquery.ErrNoStoredFact, kind.Name)
	}
	assert.Positive(t, liveKinds)

	_, _, err := osquery.StoredFacts(osquery.FactKind{Name: "nothing"}, osquery.StoredSource{})
	var unknown *osquery.UnknownFactKindError
	assert.ErrorAs(t, err, &unknown)
}

func TestStoredFactsWithQuestion(t *testing.T) {
	question, err := osquery.NewQuestion("memory", []osquery.Filter{
		{Column: "total_bytes", Op: osquery.OpGreater, Value: "8000000000"},
	})
	require.NoError(t, err)
	large := gathered(t, map[string]string{"memory_total_kb": "16777216"})
	small := gathered(t, map[string]string{"memory_total_kb": "4194304"})
	for dna, want := range map[*common.DNA]int{large: 1, small: 0} {
		var entry osquery.DeviceAnswer
		entry.SetStored(question, &osquery.StoredSource{DNA: dna}, question.NewBudget())
		assert.Equal(t, osquery.DeviceAnswered, entry.Outcome, entry.Reason)
		assert.Len(t, entry.Rows.Rows, want)
	}
}
