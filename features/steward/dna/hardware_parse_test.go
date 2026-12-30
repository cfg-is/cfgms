// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests run on every platform (no build tag), so the CIM-fallback parse
// logic for the wmic-less Windows path (#2147) is covered by Linux CI even
// though WindowsHardwareCollector is //go:build windows. The sample inputs are
// real `Get-CimInstance ... | ConvertTo-Csv -NoTypeInformation` output captured
// on a Windows Server 2025 host.

func TestSplitCSVLine(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{`"a","b","c"`, []string{"a", "b", "c"}},
		{`"HP","HP ProDesk 600 G5 SFF","34123063296"`, []string{"HP", "HP ProDesk 600 G5 SFF", "34123063296"}},
		{`"with, comma","plain"`, []string{"with, comma", "plain"}}, // embedded comma inside quotes
		{`"he said ""hi""","x"`, []string{`he said "hi"`, "x"}},     // escaped quotes
		{`a,b,c`, []string{"a", "b", "c"}},                          // unquoted
		{``, []string{""}},                                          // empty
	}
	for _, c := range cases {
		assert.Equal(t, c.want, splitCSVLine(c.in), "splitCSVLine(%q)", c.in)
	}
}

func TestParseComputerSystem(t *testing.T) {
	csv := "\"Manufacturer\",\"Model\",\"TotalPhysicalMemory\"\r\n\"HP\",\"HP ProDesk 600 G5 SFF\",\"34123063296\"\r\n"
	a := map[string]string{}
	parseComputerSystem(csv, a)
	assert.Equal(t, "HP", a["system_manufacturer"])
	assert.Equal(t, "HP ProDesk 600 G5 SFF", a["system_model"])
	assert.Equal(t, "31.78 GB", a["system_total_memory"])

	// Header-only / empty / malformed → no attributes, no panic.
	for _, bad := range []string{"", "\"Manufacturer\",\"Model\",\"TotalPhysicalMemory\"\r\n", "\"x\",\"y\"\r\n\"a\",\"b\"\r\n"} {
		m := map[string]string{}
		require.NotPanics(t, func() { parseComputerSystem(bad, m) })
		assert.Empty(t, m)
	}
}

func TestParseBIOS(t *testing.T) {
	csv := "\"Manufacturer\",\"ReleaseDate\",\"SMBIOSBIOSVersion\"\r\n\"HP\",\"1/11/2026 7:00:00 PM\",\"R07 Ver. 02.25.00\"\r\n"
	a := map[string]string{}
	parseBIOS(csv, a)
	assert.Equal(t, "HP", a["bios_manufacturer"])
	assert.Equal(t, "1/11/2026 7:00:00 PM", a["bios_release_date"])
	assert.Equal(t, "R07 Ver. 02.25.00", a["bios_version"])
}

func TestParseBaseboard(t *testing.T) {
	csv := "\"Manufacturer\",\"Product\",\"SerialNumber\",\"Version\"\r\n\"HP\",\"8597\",\"PJEAP0DMVDH6K9\",\"KBC Version 08.09.22\"\r\n"
	a := map[string]string{}
	parseBaseboard(csv, a)
	assert.Equal(t, "HP", a["motherboard_manufacturer"])
	assert.Equal(t, "8597", a["motherboard_product"])
	assert.Equal(t, "PJEAP0DMVDH6K9", a["motherboard_serial"])
	assert.Equal(t, "KBC Version 08.09.22", a["motherboard_version"])
}

func TestParseCIMSystemUUID(t *testing.T) {
	csv := "\"UUID\"\r\n\"3B4602D8-1C05-7372-352B-45BF6B1453FD\"\r\n"
	a := map[string]string{}
	parseCIMSystemUUID(csv, a)
	assert.Equal(t, "3B4602D8-1C05-7372-352B-45BF6B1453FD", a["system_uuid"])
}

func TestParseCIMMemoryModules(t *testing.T) {
	// Two DIFFERENT modules: the FIRST module is the representative sample,
	// count is all modules, and total_capacity is the sum (mirrors the wmic
	// parser exactly).
	csv := "\"Capacity\",\"FormFactor\",\"MemoryType\",\"Speed\"\r\n" +
		"\"17179869184\",\"8\",\"0\",\"2667\"\r\n" +
		"\"8589934592\",\"8\",\"0\",\"3200\"\r\n"
	a := map[string]string{}
	parseCIMMemoryModules(csv, a)
	assert.Equal(t, "17179869184", a["memory_module_capacity"], "first module wins")
	assert.Equal(t, "8", a["memory_module_form_factor"])
	assert.Equal(t, "0", a["memory_module_type"])
	assert.Equal(t, "2667MHz", a["memory_module_speed"], "first module's speed")
	assert.Equal(t, "2", a["memory_module_count"])
	assert.Equal(t, "25769803776", a["memory_modules_total_capacity"], "17179869184 + 8589934592")

	// A row whose Capacity is non-integer is still counted (mirrors wmic: the
	// raw value is stored, but it does not contribute to total_capacity).
	m := map[string]string{}
	parseCIMMemoryModules("\"Capacity\",\"FormFactor\",\"MemoryType\",\"Speed\"\r\n\"n/a\",\"8\",\"0\",\"2667\"\r\n", m)
	assert.Equal(t, "n/a", m["memory_module_capacity"])
	assert.Equal(t, "1", m["memory_module_count"])
	assert.Equal(t, "0", m["memory_modules_total_capacity"])

	// Empty / header-only → no attributes, no panic.
	for _, bad := range []string{"", "\"Capacity\",\"FormFactor\",\"MemoryType\",\"Speed\"\r\n"} {
		e := map[string]string{}
		require.NotPanics(t, func() { parseCIMMemoryModules(bad, e) })
		assert.Empty(t, e)
	}
}

func TestParsePhysicalDisks(t *testing.T) {
	csv := "\"InterfaceType\",\"MediaType\",\"Model\",\"Size\"\r\n" +
		"\"SCSI\",\"Fixed hard disk media\",\"Microsoft Storage Space Device\",\"322101964800\"\r\n" +
		"\"SCSI\",\"Fixed hard disk media\",\"SAMSUNG MZVLB1T0HBLR-000L7\",\"1024203640320\"\r\n"
	a := map[string]string{}
	parsePhysicalDisks(csv, a)
	assert.Equal(t, "2", a["physical_disk_count"])
	assert.Equal(t, "SCSI", a["physical_disk_1_interface"])
	assert.Equal(t, "Fixed hard disk media", a["physical_disk_1_media_type"])
	assert.Equal(t, "Microsoft Storage Space Device", a["physical_disk_1_model"])
	assert.Equal(t, "322101964800", a["physical_disk_1_size_bytes"])
	assert.NotEmpty(t, a["physical_disk_1_size_gb"])
	assert.Equal(t, "SCSI", a["physical_disk_2_interface"])
	assert.Equal(t, "Fixed hard disk media", a["physical_disk_2_media_type"])
	assert.Equal(t, "SAMSUNG MZVLB1T0HBLR-000L7", a["physical_disk_2_model"])
	assert.Equal(t, "1024203640320", a["physical_disk_2_size_bytes"])
	assert.NotEmpty(t, a["physical_disk_2_size_gb"])

	// Empty / header-only → no disks, no panic.
	for _, bad := range []string{"", "\"InterfaceType\",\"MediaType\",\"Model\",\"Size\"\r\n"} {
		e := map[string]string{}
		require.NotPanics(t, func() { parsePhysicalDisks(bad, e) })
		assert.Empty(t, e)
	}
}

func TestParseCPU(t *testing.T) {
	want := map[string]string{
		"cpu_name":               "Intel(R) Xeon(R) CPU, E5-2673 v4 @ 2.30GHz",
		"cpu_manufacturer":       "GenuineIntel",
		"cpu_max_clock_speed":    "2295MHz",
		"cpu_cores":              "8",
		"cpu_logical_processors": "16",
		"cpu_architecture":       "9",
	}
	wantNoComma := map[string]string{}
	for k, v := range want {
		wantNoComma[k] = v
	}
	wantNoComma["cpu_name"] = "Intel(R) Xeon(R) CPU E5-2673 v4 @ 2.30GHz"

	cases := []struct {
		name   string
		output string
		want   map[string]string
	}{
		{
			name: "CIM output, first of two processors",
			output: "\"Name\",\"Manufacturer\",\"MaxClockSpeed\",\"NumberOfCores\",\"NumberOfLogicalProcessors\",\"Architecture\"\r\n" +
				"\"Intel(R) Xeon(R) CPU, E5-2673 v4 @ 2.30GHz   \",\"GenuineIntel\",\"2295\",\"8\",\"16\",\"9\"\r\n" +
				"\"Second processor\",\"Other\",\"1000\",\"1\",\"1\",\"0\"\r\n",
			want: want,
		},
		{
			name: "CIM output with its columns in another order",
			output: "\"Architecture\",\"NumberOfLogicalProcessors\",\"Name\",\"MaxClockSpeed\",\"NumberOfCores\",\"Manufacturer\"\r\n" +
				"\"9\",\"16\",\"Intel(R) Xeon(R) CPU, E5-2673 v4 @ 2.30GHz\",\"2295\",\"8\",\"GenuineIntel\"\r\n",
			want: want,
		},
		{
			name: "wmic output, first of two processors",
			output: "\r\r\nNode,Architecture,Manufacturer,MaxClockSpeed,Name,NumberOfCores,NumberOfLogicalProcessors\r\r\n" +
				"HOST1,9,GenuineIntel,2295,Intel(R) Xeon(R) CPU E5-2673 v4 @ 2.30GHz,8,16\r\r\n" +
				"HOST1,0,Other,1000,Second processor,1,1\r\r\n",
			want: wantNoComma,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := map[string]string{}
			assert.True(t, parseCPU(c.output, got))
			assert.Equal(t, c.want, got)
		})
	}
}

func TestParseMemoryTotal(t *testing.T) {
	want := map[string]string{"memory_total_bytes": "34123063296", "memory_total_gb": "31.78"}
	for name, output := range map[string]string{
		"one-column CIM output": "\"TotalPhysicalMemory\"\r\n\"34123063296\"\r\n",
		"wmic output":           "\r\r\nNode,TotalPhysicalMemory\r\r\nHOST1,34123063296\r\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]string{}
			assert.True(t, parseMemoryTotal(output, got))
			assert.Equal(t, want, got)
		})
	}

	got := map[string]string{}
	assert.False(t, parseMemoryTotal("\"TotalPhysicalMemory\"\r\n\"n/a\"\r\n", got))
	assert.Empty(t, got, "a value that is not a number gives no fact")
}

func TestParseLogicalDrives(t *testing.T) {
	want := map[string]string{
		"logical_drive_C_device":        "C:",
		"logical_drive_C_drive_type":    "3",
		"logical_drive_C_filesystem":    "NTFS",
		"logical_drive_C_free_space_gb": "100.00",
		"logical_drive_C_total_size_gb": "237.50",
		"logical_drive_D_device":        "D:",
		"logical_drive_D_drive_type":    "2",
		"logical_drive_D_filesystem":    "FAT32",
		"logical_drive_D_free_space_gb": "1.00",
		"logical_drive_D_total_size_gb": "4.00",
		"logical_drive_count":           "2",
	}
	for name, output := range map[string]string{
		"CIM output": "\"DeviceID\",\"DriveType\",\"Size\",\"FreeSpace\",\"FileSystem\"\r\n" +
			"\"C:\",\"3\",\"255013683200\",\"107374182400\",\"NTFS\"\r\n" +
			"\"D:\",\"2\",\"4294967296\",\"1073741824\",\"FAT32\"\r\n",
		"wmic output": "\r\r\nNode,DeviceID,DriveType,FileSystem,FreeSpace,Size\r\r\n" +
			"HOST1,C:,3,NTFS,107374182400,255013683200\r\r\n" +
			"HOST1,D:,2,FAT32,1073741824,4294967296\r\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]string{}
			assert.True(t, parseLogicalDrives(output, got))
			assert.Equal(t, want, got)
		})
	}

	// An empty optical drive has a letter and a type only.
	got := map[string]string{}
	assert.True(t, parseLogicalDrives("Node,DeviceID,DriveType,FileSystem,FreeSpace,Size\r\nHOST1,E:,5,,,\r\n", got))
	assert.Equal(t, map[string]string{
		"logical_drive_E_device":     "E:",
		"logical_drive_E_drive_type": "5",
		"logical_drive_count":        "1",
	}, got)
}

// These parsers must return false for output without a processor name, a total or
// a drive: the collector then reads the same facts through CIM.
func TestHeaderKeyedParsers_UnusableOutput(t *testing.T) {
	const (
		cpuHeader    = "Node,Architecture,Manufacturer,MaxClockSpeed,Name,NumberOfCores,NumberOfLogicalProcessors"
		memoryHeader = "Node,TotalPhysicalMemory"
		driveHeader  = "Node,DeviceID,DriveType,FileSystem,FreeSpace,Size"
	)
	parsers := []struct {
		name   string
		parse  func(string, map[string]string) bool
		header string
	}{
		{"cpu", parseCPU, cpuHeader},
		{"memory", parseMemoryTotal, memoryHeader},
		{"drives", parseLogicalDrives, driveHeader},
	}
	for _, p := range parsers {
		for name, output := range map[string]string{
			"empty":               "",
			"blank lines":         "\r\r\n\r\r\n",
			"header without rows": "\r\r\n" + p.header + "\r\r\n",
			"row without values":  p.header + "\r\nHOST1" + strings.Repeat(",", strings.Count(p.header, ",")) + "\r\n",
			"row too short":       p.header + "\r\nHOST1\r\n",
			"row too long":        p.header + "\r\nHOST1" + strings.Repeat(",1", strings.Count(p.header, ",")+1) + "\r\n",
		} {
			t.Run(p.name+"/"+name, func(t *testing.T) {
				got := map[string]string{}
				assert.False(t, p.parse(output, got))
				assert.Empty(t, got)
			})
		}
	}
}

// wmic does not quote, so a vendor text with a comma has one field too many. The
// same text in the quoted CIM output is read whole.
func TestHeaderKeyedParsers_CommaInValue(t *testing.T) {
	cases := []struct {
		name      string
		parse     func(string, map[string]string) bool
		wmic, cim string
		want      map[string]string
	}{
		{
			name:  "computer system",
			parse: parseComputerSystem,
			wmic:  "Node,Manufacturer,Model,TotalPhysicalMemory\r\nHOST1,Example, Inc.,Model 1,34123063296\r\n",
			cim:   "\"Manufacturer\",\"Model\",\"TotalPhysicalMemory\"\r\n\"Example, Inc.\",\"Model 1\",\"34123063296\"\r\n",
			want: map[string]string{
				"system_manufacturer": "Example, Inc.", "system_model": "Model 1", "system_total_memory": "31.78 GB",
			},
		},
		{
			name:  "BIOS",
			parse: parseBIOS,
			wmic:  "Node,Manufacturer,ReleaseDate,SMBIOSBIOSVersion\r\nHOST1,Example,20240111000000.000000+000,1916.80 (Part: 20.16,0)\r\n",
			cim:   "\"Manufacturer\",\"ReleaseDate\",\"SMBIOSBIOSVersion\"\r\n\"Example\",\"1/11/2024 12:00:00 AM\",\"1916.80 (Part: 20.16,0)\"\r\n",
			want: map[string]string{
				"bios_manufacturer": "Example", "bios_release_date": "1/11/2024 12:00:00 AM", "bios_version": "1916.80 (Part: 20.16,0)",
			},
		},
		{
			name:  "baseboard",
			parse: parseBaseboard,
			wmic:  "Node,Manufacturer,Product,SerialNumber,Version\r\nHOST1,Example Co., Ltd.,B1,SER1,1.0\r\n",
			cim:   "\"Manufacturer\",\"Product\",\"SerialNumber\",\"Version\"\r\n\"Example Co., Ltd.\",\"B1\",\"SER1\",\"1.0\"\r\n",
			want: map[string]string{
				"motherboard_manufacturer": "Example Co., Ltd.", "motherboard_product": "B1", "motherboard_serial": "SER1", "motherboard_version": "1.0",
			},
		},
		{
			name:  "physical disk",
			parse: parsePhysicalDisks,
			wmic:  "Node,InterfaceType,MediaType,Model,Size\r\nHOST1,SCSI,Fixed hard disk media,Disk, 1 TB,4294967296\r\n",
			cim:   "\"InterfaceType\",\"MediaType\",\"Model\",\"Size\"\r\n\"SCSI\",\"Fixed hard disk media\",\"Disk, 1 TB\",\"4294967296\"\r\n",
			want: map[string]string{
				"physical_disk_1_interface": "SCSI", "physical_disk_1_media_type": "Fixed hard disk media", "physical_disk_1_model": "Disk, 1 TB",
				"physical_disk_1_size_bytes": "4294967296", "physical_disk_1_size_gb": "4.00", "physical_disk_count": "1",
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := map[string]string{}
			assert.False(t, c.parse(c.wmic, got))
			assert.Empty(t, got)
			assert.True(t, c.parse(c.cim, got))
			assert.Equal(t, c.want, got)
		})
	}
}

// The columns of wmic are in alphabetical order after Node.
func TestHeaderKeyedParsers_WmicOutput(t *testing.T) {
	got := map[string]string{}
	assert.True(t, parseComputerSystem("\r\r\nNode,Manufacturer,Model,TotalPhysicalMemory\r\r\nHOST1,Example,Model 1,34123063296\r\r\n", got))
	assert.True(t, parseBIOS("\r\r\nNode,Manufacturer,ReleaseDate,SMBIOSBIOSVersion\r\r\nHOST1,Example,20240111000000.000000+000,R07\r\r\n", got))
	assert.True(t, parseBaseboard("\r\r\nNode,Manufacturer,Product,SerialNumber,Version\r\r\nHOST1,Example,B1,SER1,1.0\r\r\n", got))
	assert.True(t, parsePhysicalDisks("\r\r\nNode,InterfaceType,MediaType,Model,Size\r\r\nHOST1,SCSI,Fixed hard disk media,Disk 1,4294967296\r\r\n", got))
	assert.Equal(t, map[string]string{
		"system_manufacturer": "Example", "system_model": "Model 1", "system_total_memory": "31.78 GB",
		"bios_manufacturer": "Example", "bios_release_date": "20240111000000.000000+000", "bios_version": "R07",
		"motherboard_manufacturer": "Example", "motherboard_product": "B1", "motherboard_serial": "SER1", "motherboard_version": "1.0",
		"physical_disk_1_interface": "SCSI", "physical_disk_1_media_type": "Fixed hard disk media", "physical_disk_1_model": "Disk 1",
		"physical_disk_1_size_bytes": "4294967296", "physical_disk_1_size_gb": "4.00", "physical_disk_count": "1",
	}, got)
}

func TestHeaderKeyedParsers_QuoteInValue(t *testing.T) {
	for name, output := range map[string]string{
		"wmic output": "Node,Manufacturer,Product,SerialNumber,Version\r\nHOST1,Example,15\" board,SER1,Rev \"A\"\r\n",
		"CIM output":  "\"Manufacturer\",\"Product\",\"SerialNumber\",\"Version\"\r\n\"Example\",\"15\"\" board\",\"SER1\",\"Rev \"\"A\"\"\"\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]string{}
			assert.True(t, parseBaseboard(output, got))
			assert.Equal(t, map[string]string{
				"motherboard_manufacturer": "Example", "motherboard_product": `15" board`,
				"motherboard_serial": "SER1", "motherboard_version": `Rev "A"`,
			}, got)
		})
	}
}

// One row that cannot be read makes the whole output unusable: a drive count
// without that drive would be wrong.
func TestParseLogicalDrives_OneBadRowRejectsAll(t *testing.T) {
	got := map[string]string{}
	assert.False(t, parseLogicalDrives("Node,DeviceID,DriveType,FileSystem,FreeSpace,Size\r\n"+
		"HOST1,C:,3,NTFS,107374182400,255013683200\r\n"+
		"HOST1,D:,3,Example, FS,1073741824,4294967296\r\n", got))
	assert.Empty(t, got)
}

func TestHeaderKeyedParsers_MissingColumn(t *testing.T) {
	cpu := map[string]string{}
	parseCPU("\"Name\",\"NumberOfCores\"\r\n\"Example CPU\",\"4\"\r\n", cpu)
	assert.Equal(t, map[string]string{"cpu_name": "Example CPU", "cpu_cores": "4"}, cpu)

	noName := map[string]string{}
	assert.False(t, parseCPU("\"NumberOfCores\"\r\n\"4\"\r\n", noName))
	assert.Equal(t, map[string]string{"cpu_cores": "4"}, noName)

	memory := map[string]string{}
	assert.False(t, parseMemoryTotal("\"Model\"\r\n\"34123063296\"\r\n", memory))
	assert.Empty(t, memory)

	drives := map[string]string{}
	parseLogicalDrives("\"DeviceID\",\"Size\"\r\n\"C:\",\"4294967296\"\r\n", drives)
	assert.Equal(t, map[string]string{
		"logical_drive_C_device":        "C:",
		"logical_drive_C_total_size_gb": "4.00",
		"logical_drive_count":           "1",
	}, drives)

	noDevice := map[string]string{}
	assert.False(t, parseLogicalDrives("\"Size\",\"FreeSpace\"\r\n\"4294967296\",\"1073741824\"\r\n", noDevice))
	assert.Empty(t, noDevice)
}
