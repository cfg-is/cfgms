// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"errors"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
)

// Sample texts follow the shape of the real tools: `wmic /value` prints one
// Name=value line for each property, sorted by name, ends lines with CR CR LF and
// puts blank lines around each record; ConvertTo-Csv quotes every field and keeps the Select-Object order.
const (
	wmicCPUOneSocket = "\r\r\n\r\r\nArchitecture=9\r\r\nManufacturer=GenuineIntel\r\r\nMaxClockSpeed=2600\r\r\n" +
		"Name=Example CPU, 8-Core @ 2.60GHz\r\r\nNumberOfCores=8\r\r\nNumberOfLogicalProcessors=16\r\r\n\r\r\n"
	wmicCPUTwoSockets = wmicCPUOneSocket + wmicCPUOneSocket + "\r\r\n\r\r\n"

	cimCPUTwoSockets = "\"Name\",\"Manufacturer\",\"MaxClockSpeed\",\"NumberOfCores\",\"NumberOfLogicalProcessors\",\"Architecture\"\r\n" +
		"\"Example CPU, 8-Core @ 2.60GHz\",\"GenuineIntel\",\"2600\",\"8\",\"16\",\"9\"\r\n" +
		"\"Second CPU\",\"GenuineIntel\",\"2600\",\"8\",\"16\",\"9\"\r\n\r\n"

	wmicBIOS = "\r\r\n\r\r\nManufacturer=Phoenix Technologies, Ltd.\r\r\nReleaseDate=20240111000000.000000+000\r\r\n" +
		"SerialNumber=ABC,1234=5\r\r\nSMBIOSBIOSVersion=1916.80.2.0.0 (Example: 20.16.2059.0.0,0)\r\r\n\r\r\n\r\r\n"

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
		name string
		read func(string) []map[string]string
		in   string
		want map[string]string
	}{
		{"wmic two sockets", wmicRecords, wmicCPUTwoSockets, map[string]string{
			"cpu_architecture": "9", "cpu_manufacturer": "GenuineIntel", "cpu_max_clock_speed": "2600MHz",
			"cpu_name": "Example CPU, 8-Core @ 2.60GHz", "cpu_cores": "16", "cpu_logical_processors": "32",
		}},
		{"cim two sockets", cimRecords, cimCPUTwoSockets, map[string]string{
			"cpu_architecture": "9", "cpu_manufacturer": "GenuineIntel", "cpu_max_clock_speed": "2600MHz",
			"cpu_name": "Example CPU, 8-Core @ 2.60GHz", "cpu_cores": "16", "cpu_logical_processors": "32",
		}},
		{"one unreadable count omits the sum", cimRecords,
			"\"Name\",\"NumberOfCores\",\"NumberOfLogicalProcessors\"\r\n\"A\",\"8\",\"16\"\r\n\"A\",\"\",\"16\"\r\n",
			map[string]string{"cpu_name": "A", "cpu_logical_processors": "32"}},
		{"header only", cimRecords, "\"Name\",\"NumberOfCores\"\r\n", map[string]string{}},
		{"empty", wmicRecords, "", map[string]string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := map[string]string{}
			setCPUAttributes(c.read(c.in), got)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestParseTotalMemory(t *testing.T) {
	cases := []struct {
		name string
		read func(string) []map[string]string
		in   string
		want map[string]string
	}{
		{"cim one column", cimRecords, "\"TotalPhysicalMemory\"\r\n\"17179869184\"\r\n",
			map[string]string{"memory_total_bytes": "17179869184", "memory_total_gb": "16.00"}},
		{"wmic", wmicRecords, "\r\r\n\r\r\nTotalPhysicalMemory=17179869184\r\r\n\r\r\n",
			map[string]string{"memory_total_bytes": "17179869184", "memory_total_gb": "16.00"}},
		{"not a number", cimRecords, "\"TotalPhysicalMemory\"\r\n\"n/a\"\r\n", map[string]string{}},
		{"empty", cimRecords, "", map[string]string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := map[string]string{}
			setTotalMemory(c.read(c.in), got)
			assert.Equal(t, c.want, got)
		})
	}
}

func TestSetBIOSAttributes(t *testing.T) {
	wmic := map[string]string{}
	setBIOSAttributes(wmicRecords(wmicBIOS), wmic)
	assert.Equal(t, map[string]string{
		"bios_manufacturer": "Phoenix Technologies, Ltd.", "bios_release_date": "20240111000000.000000+000",
		"bios_version": "1916.80.2.0.0 (Example: 20.16.2059.0.0,0)", "system_serial_number": "ABC,1234=5",
	}, wmic)

	cim := map[string]string{}
	setBIOSAttributes(cimRecords(cimBIOS), cim)
	assert.Equal(t, "ABC1234", cim["system_serial_number"])
	assert.Equal(t, "R07", cim["bios_version"])
}

func TestSetComputerSystemAttributes_CommaInManufacturer(t *testing.T) {
	got := map[string]string{}
	setComputerSystemAttributes(wmicRecords("\r\r\nManufacturer=Acme Corp., Inc.\r\r\nModel=Model A, rev 2\r\r\nTotalPhysicalMemory=17179869184\r\r\n"), got)
	assert.Equal(t, map[string]string{
		"system_manufacturer": "Acme Corp., Inc.", "system_model": "Model A, rev 2", "system_total_memory": "16.00 GB",
	}, got)
}

func TestSetBaseboardAttributes_CommaInManufacturer(t *testing.T) {
	got := map[string]string{}
	setBaseboardAttributes(wmicRecords("\r\r\nManufacturer=Acme Corp., Inc.\r\r\nProduct=Board 1\r\r\nSerialNumber=B-1\r\r\nVersion=\r\r\n"), got)
	assert.Equal(t, map[string]string{
		"motherboard_manufacturer": "Acme Corp., Inc.", "motherboard_product": "Board 1", "motherboard_serial": "B-1",
	}, got)
}

func TestReadRecords_AsksCIMWhenWMICGivesNoRecord(t *testing.T) {
	type output struct {
		text string
		err  error
	}
	failed := errors.New("exit status 1")
	fromWMIC, fromCIM := []map[string]string{{"Model": "from wmic"}}, []map[string]string{{"Model": "from cim"}}
	cim := output{text: "\"Model\"\r\n\"from cim\"\r\n"}
	for name, c := range map[string]struct {
		wmic, cim output
		commands  []string
		want      []map[string]string
	}{
		"wmic has a record":      {output{text: "\r\r\nModel=from wmic\r\r\n"}, cim, []string{"wmic"}, fromWMIC},
		"wmic is absent":         {output{err: exec.ErrNotFound}, cim, []string{"wmic", "powershell"}, fromCIM},
		"wmic fails with output": {output{"Model=from wmic\r\n", failed}, cim, []string{"wmic", "powershell"}, fromCIM},
		"wmic prints no record":  {output{text: "No Instance(s) Available.\r\n"}, cim, []string{"wmic", "powershell"}, fromCIM},
		"both fail":              {output{err: failed}, output{err: failed}, []string{"wmic", "powershell"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			var commands []string
			got := readRecords(func(command string, args ...string) (string, error) {
				commands = append(commands, command)
				if command == "wmic" {
					assert.Equal(t, []string{"computersystem", "get", "Model", "/value"}, args)
					return c.wmic.text, c.wmic.err
				}
				assert.Equal(t, "the CIM command", args[len(args)-1])
				return c.cim.text, c.cim.err
			}, []string{"computersystem", "get", "Model"}, "the CIM command")
			assert.Equal(t, c.want, got)
			assert.Equal(t, c.commands, commands)
		})
	}
}

func TestWMICRecords_NoRecord(t *testing.T) {
	for _, output := range []string{"", "\r\r\n\r\r\n", "No Instance(s) Available.\r\n"} {
		assert.Empty(t, wmicRecords(output), "%q", output)
	}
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

// An attribute that no fragment lists is stored in no fact on the controller.
func TestHardwareFactsReachFragments(t *testing.T) {
	cases := []struct {
		write func(attributes map[string]string)
		kinds map[string]string // attribute name -> fragment kind
	}{
		{func(a map[string]string) { setCPUAttributes(cimRecords(cimCPUTwoSockets), a) }, map[string]string{
			"cpu_architecture": "host:cpu", "cpu_manufacturer": "host:cpu", "cpu_max_clock_speed": "host:cpu",
			"cpu_name": "host:cpu", "cpu_cores": "host:cpu", "cpu_logical_processors": "host:cpu",
		}},
		{func(a map[string]string) {
			setTotalMemory(cimRecords("\"TotalPhysicalMemory\"\r\n\"17179869184\"\r\n"), a)
		}, map[string]string{
			"memory_total_bytes": "host:memory", "memory_total_gb": "host:memory",
		}},
		{func(a map[string]string) { setBIOSAttributes(cimRecords(cimBIOS), a) }, map[string]string{"system_serial_number": "host:bios"}},
		{func(a map[string]string) { parseIORegPlatform(ioregPlatform, a) }, map[string]string{
			"system_serial_number": "host:bios", "system_manufacturer": "host:bios",
		}},
	}
	for _, c := range cases {
		attrs := map[string]string{}
		c.write(attrs)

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
