// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
)

// Sample texts follow the shape of the real tools: `wmic /format:csv` prints a
// blank line first, ends lines with CR CR LF, sorts columns by name and quotes
// nothing; ConvertTo-Csv quotes every field and keeps the Select-Object order.
const (
	wmicCPUTwoSockets = "\r\r\nNode,Architecture,Manufacturer,MaxClockSpeed,Name,NumberOfCores,NumberOfLogicalProcessors\r\r\n" +
		"HOST1,9,GenuineIntel,2600,Intel(R) Xeon(R) CPU E5-2670 0 @ 2.60GHz,8,16\r\r\n" +
		"HOST1,9,GenuineIntel,2600,Intel(R) Xeon(R) CPU E5-2670 0 @ 2.60GHz,8,16\r\r\n\r\r\n"

	cimCPUTwoSockets = "\"Name\",\"Manufacturer\",\"MaxClockSpeed\",\"NumberOfCores\",\"NumberOfLogicalProcessors\",\"Architecture\"\r\n" +
		"\"Example CPU, 8-Core @ 2.60GHz\",\"GenuineIntel\",\"2600\",\"8\",\"16\",\"9\"\r\n" +
		"\"Second CPU\",\"GenuineIntel\",\"2600\",\"8\",\"16\",\"9\"\r\n\r\n"

	wmicBIOS = "\r\r\nNode,Manufacturer,ReleaseDate,SerialNumber,SMBIOSBIOSVersion\r\r\n" +
		"HOST1,Phoenix Technologies, Ltd.,20240111000000.000000+000,ABC1234,R07\r\r\n"

	cimBIOS = "\"Manufacturer\",\"ReleaseDate\",\"SMBIOSBIOSVersion\",\"SerialNumber\"\r\n" +
		"\"HP\",\"1/11/2026 7:00:00 PM\",\"R07\",\"ABC1234\"\r\n"

	ioregPlatform = `+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000256, registered, matched, active>
    {
      "manufacturer" = <"Apple Inc.">
      "model" = <"MacBookPro18,3">
      "IOPlatformSerialNumber" = "C02XY1234ABC"
      "IOPlatformUUID" = "00000000-1111-2222-3333-444444444444"
    }
`
)

func TestParseCPUTables(t *testing.T) {
	cases := []struct {
		name  string
		parse func(string, map[string]string)
		in    string
		want  map[string]string
	}{
		{"wmic two sockets", parseWMICCPU, wmicCPUTwoSockets, map[string]string{
			"cpu_architecture": "9", "cpu_manufacturer": "GenuineIntel", "cpu_max_clock_speed": "2600MHz",
			"cpu_name": "Intel(R) Xeon(R) CPU E5-2670 0 @ 2.60GHz", "cpu_cores": "16", "cpu_logical_processors": "32",
		}},
		{"wmic unquoted comma in name", parseWMICCPU,
			"Node,Architecture,Manufacturer,MaxClockSpeed,Name,NumberOfCores,NumberOfLogicalProcessors\r\n" +
				"HOST1,9,GenuineIntel,2600,Example CPU, 8-Core,8,16\r\n",
			map[string]string{
				"cpu_architecture": "9", "cpu_manufacturer": "GenuineIntel", "cpu_max_clock_speed": "2600MHz",
				"cpu_name": "Example CPU, 8-Core", "cpu_cores": "8", "cpu_logical_processors": "16",
			}},
		{"cim two sockets", parseCIMCPU, cimCPUTwoSockets, map[string]string{
			"cpu_architecture": "9", "cpu_manufacturer": "GenuineIntel", "cpu_max_clock_speed": "2600MHz",
			"cpu_name": "Example CPU, 8-Core @ 2.60GHz", "cpu_cores": "16", "cpu_logical_processors": "32",
		}},
		{"one unreadable count omits the sum", parseCIMCPU,
			"\"Name\",\"NumberOfCores\",\"NumberOfLogicalProcessors\"\r\n\"A\",\"8\",\"16\"\r\n\"A\",\"\",\"16\"\r\n",
			map[string]string{"cpu_name": "A", "cpu_logical_processors": "32"}},
		{"header only", parseCIMCPU, "\"Name\",\"NumberOfCores\"\r\n", map[string]string{}},
		{"empty", parseWMICCPU, "", map[string]string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := map[string]string{}
			c.parse(c.in, got)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestParseTotalMemory(t *testing.T) {
	cases := []struct {
		name  string
		parse func(string, map[string]string)
		in    string
		want  map[string]string
	}{
		{"cim one column", parseCIMTotalMemory, "\"TotalPhysicalMemory\"\r\n\"17179869184\"\r\n",
			map[string]string{"memory_total_bytes": "17179869184", "memory_total_gb": "16.00"}},
		{"wmic with node", parseWMICTotalMemory, "\r\r\nNode,TotalPhysicalMemory\r\r\nHOST1,17179869184\r\r\n\r\r\n",
			map[string]string{"memory_total_bytes": "17179869184", "memory_total_gb": "16.00"}},
		{"not a number", parseCIMTotalMemory, "\"TotalPhysicalMemory\"\r\n\"n/a\"\r\n", map[string]string{}},
		{"empty", parseCIMTotalMemory, "", map[string]string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := map[string]string{}
			c.parse(c.in, got)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestParseBIOSSerial(t *testing.T) {
	wmic := map[string]string{}
	parseWMICBIOS(wmicBIOS, wmic)
	assert.Equal(t, map[string]string{
		"bios_manufacturer": "Phoenix Technologies, Ltd.", "bios_release_date": "20240111000000.000000+000",
		"bios_version": "R07", "system_serial_number": "ABC1234",
	}, wmic)

	cim := map[string]string{}
	parseCIMBIOS(cimBIOS, cim)
	assert.Equal(t, "ABC1234", cim["system_serial_number"])
	assert.Equal(t, "R07", cim["bios_version"])
}

func TestSetSystemSerialNumber(t *testing.T) {
	for _, placeholder := range []string{
		"", "   ", "To Be Filled By O.E.M.", "to be filled by o.e.m.", "Default string",
		"System Serial Number", "None", "0", "00000000", "Not Specified", "Not Applicable", "N/A", "0123456789",
	} {
		a := map[string]string{}
		setSystemSerialNumber(placeholder, a)
		assert.NotContains(t, a, "system_serial_number", "placeholder %q", placeholder)
	}
	a := map[string]string{}
	setSystemSerialNumber("  C02XY1234ABC ", a)
	assert.Equal(t, "C02XY1234ABC", a["system_serial_number"])
}

func TestSetDMIValue(t *testing.T) {
	a := map[string]string{}
	setDMIValue("system_serial_number", "To Be Filled By O.E.M.\n", a)
	setDMIValue("system_manufacturer", "Example Corp\n", a)
	assert.Equal(t, map[string]string{"system_manufacturer": "Example Corp"}, a)
	setDMIValue("system_serial_number", "SN-1\n", a)
	assert.Equal(t, "SN-1", a["system_serial_number"])
}

func TestParseIORegPlatform(t *testing.T) {
	a := map[string]string{}
	parseIORegPlatform(ioregPlatform, a)
	assert.Equal(t, map[string]string{
		"system_manufacturer": "Apple Inc.", "system_serial_number": "C02XY1234ABC",
	}, a)

	for _, bad := range []string{"", "{\n}\n", `"IOPlatformSerialNumber" = `, `"manufacturer" = <>`} {
		m := map[string]string{}
		parseIORegPlatform(bad, m)
		assert.Empty(t, m, "input %q", bad)
	}
}

// An attribute that no fragment lists never reaches the controller.
func TestHardwareFactsReachFragments(t *testing.T) {
	cases := []struct {
		parse func(string, map[string]string)
		in    string
		kinds map[string]string // attribute name -> fragment kind
	}{
		{parseCIMCPU, cimCPUTwoSockets, map[string]string{
			"cpu_architecture": "host:cpu", "cpu_manufacturer": "host:cpu", "cpu_max_clock_speed": "host:cpu",
			"cpu_name": "host:cpu", "cpu_cores": "host:cpu", "cpu_logical_processors": "host:cpu",
		}},
		{parseCIMTotalMemory, "\"TotalPhysicalMemory\"\r\n\"17179869184\"\r\n", map[string]string{
			"memory_total_bytes": "host:memory", "memory_total_gb": "host:memory",
		}},
		{parseCIMBIOS, cimBIOS, map[string]string{"system_serial_number": "host:bios"}},
		{parseIORegPlatform, ioregPlatform, map[string]string{
			"system_serial_number": "host:bios", "system_manufacturer": "host:bios",
		}},
	}
	for _, c := range cases {
		attrs := map[string]string{}
		c.parse(c.in, attrs)

		fragments, _, err := PartitionHostFacts(attrs, entitygraphtypes.DefaultTaxonomy(), nil)
		require.NoError(t, err)

		byKind := map[string]map[string]interface{}{}
		for _, f := range fragments {
			decoded, err := pkgdna.DecodeCanonicalFragment(f.CanonicalBytes)
			require.NoError(t, err)
			byKind[f.FragmentId] = decoded
		}
		for name, kind := range c.kinds {
			assert.Equal(t, attrs[name], byKind[kind][name], "%s in %s", name, kind)
			assert.NotEmpty(t, attrs[name], name)
		}
	}
}
