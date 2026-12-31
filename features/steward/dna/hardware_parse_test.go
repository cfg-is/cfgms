// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests run on every platform (no build tag), so the CIM-fallback parse
// logic for the wmic-less Windows path (#2147) is covered by Linux CI even
// though WindowsHardwareCollector is //go:build windows. The sample inputs of the
// TestParseCIM* tests are real `Get-CimInstance ... | ConvertTo-Csv
// -NoTypeInformation` output captured on a Windows Server 2025 host; the others are
// written by hand in the shape of the tools.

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

func TestParseCIMComputerSystem(t *testing.T) {
	csv := "\"Manufacturer\",\"Model\",\"TotalPhysicalMemory\"\r\n\"HP\",\"HP ProDesk 600 G5 SFF\",\"34123063296\"\r\n"
	a := map[string]string{}
	setComputerSystemAttributes(csvRecords(csv), a)
	assert.Equal(t, "HP", a["system_manufacturer"])
	assert.Equal(t, "HP ProDesk 600 G5 SFF", a["system_model"])
	assert.Equal(t, "31.78 GB", a["system_total_memory"])

	// Header-only / empty / malformed → no attributes, no panic.
	for _, bad := range []string{"", "\"Manufacturer\",\"Model\",\"TotalPhysicalMemory\"\r\n", "\"x\",\"y\"\r\n\"a\",\"b\"\r\n"} {
		m := map[string]string{}
		require.NotPanics(t, func() { setComputerSystemAttributes(csvRecords(bad), m) })
		assert.Empty(t, m)
	}
}

func TestParseCIMBIOS(t *testing.T) {
	csv := "\"Manufacturer\",\"ReleaseDate\",\"SMBIOSBIOSVersion\"\r\n\"HP\",\"1/11/2026 7:00:00 PM\",\"R07 Ver. 02.25.00\"\r\n"
	a := map[string]string{}
	setBIOSAttributes(csvRecords(csv), a)
	assert.Equal(t, "HP", a["bios_manufacturer"])
	assert.Equal(t, "1/11/2026 7:00:00 PM", a["bios_release_date"])
	assert.Equal(t, "R07 Ver. 02.25.00", a["bios_version"])
}

func TestParseCIMBaseboard(t *testing.T) {
	csv := "\"Manufacturer\",\"Product\",\"SerialNumber\",\"Version\"\r\n\"HP\",\"8597\",\"PJEAP0DMVDH6K9\",\"KBC Version 08.09.22\"\r\n"
	a := map[string]string{}
	setBaseboardAttributes(csvRecords(csv), a)
	assert.Equal(t, "HP", a["motherboard_manufacturer"])
	assert.Equal(t, "8597", a["motherboard_product"])
	assert.Equal(t, "PJEAP0DMVDH6K9", a["motherboard_serial"])
	assert.Equal(t, "KBC Version 08.09.22", a["motherboard_version"])
}

func TestParseCIMSystemUUID(t *testing.T) {
	csv := "\"UUID\"\r\n\"3B4602D8-1C05-7372-352B-45BF6B1453FD\"\r\n"
	a := map[string]string{}
	setSystemUUID(csvRecords(csv), a)
	assert.Equal(t, "3B4602D8-1C05-7372-352B-45BF6B1453FD", a["system_uuid"])
}

func TestParseCIMMemoryModules(t *testing.T) {
	// Two DIFFERENT modules: the FIRST module is the representative sample,
	// count is all modules, and total_capacity is the sum.
	csv := "\"Capacity\",\"FormFactor\",\"MemoryType\",\"Speed\"\r\n" +
		"\"17179869184\",\"8\",\"0\",\"2667\"\r\n" +
		"\"8589934592\",\"8\",\"0\",\"3200\"\r\n"
	a := map[string]string{}
	setMemoryModuleAttributes(csvRecords(csv), a)
	assert.Equal(t, "17179869184", a["memory_module_capacity"], "first module wins")
	assert.Equal(t, "8", a["memory_module_form_factor"])
	assert.Equal(t, "0", a["memory_module_type"])
	assert.Equal(t, "2667MHz", a["memory_module_speed"], "first module's speed")
	assert.Equal(t, "2", a["memory_module_count"])
	assert.Equal(t, "25769803776", a["memory_modules_total_capacity"], "17179869184 + 8589934592")

	// A row whose Capacity is non-integer is still counted: the raw
	// value is stored, but it does not contribute to total_capacity.
	m := map[string]string{}
	setMemoryModuleAttributes(csvRecords("\"Capacity\",\"FormFactor\",\"MemoryType\",\"Speed\"\r\n\"n/a\",\"8\",\"0\",\"2667\"\r\n"), m)
	assert.Equal(t, "n/a", m["memory_module_capacity"])
	assert.Equal(t, "1", m["memory_module_count"])
	assert.Equal(t, "0", m["memory_modules_total_capacity"])

	// Empty / header-only → no attributes, no panic.
	for _, bad := range []string{"", "\"Capacity\",\"FormFactor\",\"MemoryType\",\"Speed\"\r\n"} {
		e := map[string]string{}
		require.NotPanics(t, func() { setMemoryModuleAttributes(csvRecords(bad), e) })
		assert.Empty(t, e)
	}
}

func TestParseCIMPhysicalDisks(t *testing.T) {
	csv := "\"InterfaceType\",\"MediaType\",\"Model\",\"Size\"\r\n" +
		"\"SCSI\",\"Fixed hard disk media\",\"Microsoft Storage Space Device\",\"322101964800\"\r\n" +
		"\"SCSI\",\"Fixed hard disk media\",\"SAMSUNG MZVLB1T0HBLR-000L7\",\"1024203640320\"\r\n"
	a := map[string]string{}
	setPhysicalDiskAttributes(csvRecords(csv), a)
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
		require.NotPanics(t, func() { setPhysicalDiskAttributes(csvRecords(bad), e) })
		assert.Empty(t, e)
	}
}

func TestSetCPUAttributes_ColumnsByName(t *testing.T) {
	want := map[string]string{
		"cpu_name":               "Example CPU E5-2673 v4 @ 2.30GHz",
		"cpu_manufacturer":       "GenuineIntel",
		"cpu_max_clock_speed":    "2295MHz",
		"cpu_cores":              "8",
		"cpu_logical_processors": "16",
		"cpu_architecture":       "9",
	}
	for name, output := range map[string]string{
		"CIM output": "\"Name\",\"Manufacturer\",\"MaxClockSpeed\",\"NumberOfCores\",\"NumberOfLogicalProcessors\",\"Architecture\"\r\n" +
			"\"Example CPU E5-2673 v4 @ 2.30GHz   \",\"GenuineIntel\",\"2295\",\"8\",\"16\",\"9\"\r\n",
		"CIM output with its columns in another order": "\"Architecture\",\"NumberOfLogicalProcessors\",\"Name\",\"MaxClockSpeed\",\"NumberOfCores\",\"Manufacturer\"\r\n" +
			"\"9\",\"16\",\"Example CPU E5-2673 v4 @ 2.30GHz\",\"2295\",\"8\",\"GenuineIntel\"\r\n",
		"wmic output with a Node column": "\r\r\nNode,Architecture,Manufacturer,MaxClockSpeed,Name,NumberOfCores,NumberOfLogicalProcessors\r\r\n" +
			"HOST1,9,GenuineIntel,2295,Example CPU E5-2673 v4 @ 2.30GHz,8,16\r\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]string{}
			setCPUAttributes(csvRecords(output), got)
			assert.Equal(t, want, got) // also: no key with another name, such as one ending in _ps
		})
	}
}

func TestSetTotalMemory_OneColumnCIMOutput(t *testing.T) {
	got := map[string]string{}
	setTotalMemory(csvRecords("\"TotalPhysicalMemory\"\r\n\"34123063296\"\r\n"), got)
	assert.Equal(t, map[string]string{"memory_total_bytes": "34123063296", "memory_total_gb": "31.78"}, got)
}

func TestSetLogicalDriveAttributes(t *testing.T) {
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
			setLogicalDriveAttributes(csvRecords(output), got)
			assert.Equal(t, want, got)
		})
	}

	// An empty optical drive has a letter and a type only.
	got := map[string]string{}
	setLogicalDriveAttributes(csvRecords("Node,DeviceID,DriveType,FileSystem,FreeSpace,Size\r\nHOST1,E:,5,,,\r\n"), got)
	assert.Equal(t, map[string]string{
		"logical_drive_E_device":     "E:",
		"logical_drive_E_drive_type": "5",
		"logical_drive_count":        "1",
	}, got)
}

var hardwareFactSetters = map[string]func([]map[string]string, map[string]string){
	"processor":       setCPUAttributes,
	"memory total":    setTotalMemory,
	"memory modules":  setMemoryModuleAttributes,
	"physical disks":  setPhysicalDiskAttributes,
	"logical drives":  setLogicalDriveAttributes,
	"computer system": setComputerSystemAttributes,
	"BIOS":            setBIOSAttributes,
	"baseboard":       setBaseboardAttributes,
	"system UUID":     setSystemUUID,
}

// Output that gives no record makes the collector read the same facts through CIM.
func TestCSVRecords_UnusableOutputGivesNoRecord(t *testing.T) {
	const header = "Node,DeviceID,DriveType,FileSystem,FreeSpace,Size\r\n"
	for name, output := range map[string]string{
		"empty":               "",
		"blank lines":         "\r\r\n\r\r\n",
		"header without rows": "\r\r\n" + header,
		"row too short":       header + "HOST1\r\n",
		"row too long":        header + "HOST1,D:,3,Example, FS,1073741824,4294967296\r\n",
		"one bad row of two":  header + "HOST1,C:,3,NTFS,107374182400,255013683200\r\nHOST1,D:,3,Example, FS,1073741824,4294967296\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			records := csvRecords(output)
			assert.Empty(t, records)
			for _, set := range hardwareFactSetters {
				got := map[string]string{}
				set(records, got)
				assert.Empty(t, got)
			}
		})
	}
}

func TestHardwareFacts_MissingColumn(t *testing.T) {
	cpu := map[string]string{}
	setCPUAttributes(csvRecords("\"Name\",\"MaxClockSpeed\"\r\n\"Example CPU\",\"2295\"\r\n"), cpu)
	assert.Equal(t, map[string]string{"cpu_name": "Example CPU", "cpu_max_clock_speed": "2295MHz"}, cpu)

	memory := map[string]string{}
	setTotalMemory(csvRecords("\"Model\"\r\n\"34123063296\"\r\n"), memory)
	assert.Empty(t, memory)

	drives := map[string]string{}
	setLogicalDriveAttributes(csvRecords("\"DeviceID\",\"Size\"\r\n\"C:\",\"4294967296\"\r\n"), drives)
	assert.Equal(t, map[string]string{
		"logical_drive_C_device":        "C:",
		"logical_drive_C_total_size_gb": "4.00",
		"logical_drive_count":           "1",
	}, drives)

	modules := map[string]string{}
	setMemoryModuleAttributes(csvRecords("\"Speed\"\r\n\"2667\"\r\n"), modules)
	assert.Equal(t, map[string]string{"memory_module_count": "1", "memory_module_speed": "2667MHz"}, modules)

	noDevice := map[string]string{}
	setLogicalDriveAttributes(csvRecords("\"Size\",\"FreeSpace\"\r\n\"4294967296\",\"1073741824\"\r\n"), noDevice)
	assert.Empty(t, noDevice)
}

// wmic does not quote its CSV output, so a text with a comma has one field too
// many. The same text in the quoted CIM output is read whole.
func TestBaseboardAndDiskFacts_CommaInValue(t *testing.T) {
	assert.Empty(t, csvRecords("Node,Manufacturer,Product,SerialNumber,Version\r\nHOST1,Example Co., Ltd.,B1,SER1,1.0\r\n"))
	assert.Empty(t, csvRecords("Node,InterfaceType,MediaType,Model,Size\r\nHOST1,SCSI,Fixed hard disk media,Disk, 1 TB,4294967296\r\n"))

	got := map[string]string{}
	setBaseboardAttributes(csvRecords("\"Manufacturer\",\"Product\",\"SerialNumber\",\"Version\"\r\n\"Example Co., Ltd.\",\"B1\",\"SER1\",\"1.0\"\r\n"), got)
	setPhysicalDiskAttributes(csvRecords("\"InterfaceType\",\"MediaType\",\"Model\",\"Size\"\r\n\"SCSI\",\"Fixed hard disk media\",\"Disk, 1 TB\",\"4294967296\"\r\n"), got)
	assert.Equal(t, map[string]string{
		"motherboard_manufacturer": "Example Co., Ltd.", "motherboard_product": "B1", "motherboard_serial": "SER1", "motherboard_version": "1.0",
		"physical_disk_1_interface": "SCSI", "physical_disk_1_media_type": "Fixed hard disk media", "physical_disk_1_model": "Disk, 1 TB",
		"physical_disk_1_size_bytes": "4294967296", "physical_disk_1_size_gb": "4.00", "physical_disk_count": "1",
	}, got)
}

func TestCSVRecords_QuoteInValue(t *testing.T) {
	for name, output := range map[string]string{
		"wmic output": "Node,Product,Version\r\nHOST1,15\" board,Rev \"A\"\r\n",
		"CIM output":  "\"Product\",\"Version\"\r\n\"15\"\" board\",\"Rev \"\"A\"\"\"\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			got := map[string]string{}
			setBaseboardAttributes(csvRecords(output), got)
			assert.Equal(t, map[string]string{"motherboard_product": `15" board`, "motherboard_version": `Rev "A"`}, got)
		})
	}
}

// The same values in the CSV output of wmic, whose columns are in alphabetical
// order after Node, give the same facts as the CIM output.
func TestBaseboardModuleDiskAndUUIDFacts_WmicOutput(t *testing.T) {
	fromWMIC, fromCIM := map[string]string{}, map[string]string{}
	setBaseboardAttributes(csvRecords("\r\r\nNode,Manufacturer,Product,SerialNumber,Version\r\r\nHOST1,Example,B1,SER1,1.0\r\r\n"), fromWMIC)
	setBaseboardAttributes(csvRecords("\"Manufacturer\",\"Product\",\"SerialNumber\",\"Version\"\r\n\"Example\",\"B1\",\"SER1\",\"1.0\"\r\n"), fromCIM)
	setMemoryModuleAttributes(csvRecords("\r\r\nNode,Capacity,FormFactor,MemoryType,Speed\r\r\nHOST1,17179869184,8,0,2667\r\r\nHOST1,8589934592,8,0,3200\r\r\n"), fromWMIC)
	setMemoryModuleAttributes(csvRecords("\"Capacity\",\"FormFactor\",\"MemoryType\",\"Speed\"\r\n\"17179869184\",\"8\",\"0\",\"2667\"\r\n\"8589934592\",\"8\",\"0\",\"3200\"\r\n"), fromCIM)
	setPhysicalDiskAttributes(csvRecords("\r\r\nNode,InterfaceType,MediaType,Model,Size\r\r\nHOST1,SCSI,Fixed hard disk media,Disk 1,4294967296\r\r\n"), fromWMIC)
	setPhysicalDiskAttributes(csvRecords("\"InterfaceType\",\"MediaType\",\"Model\",\"Size\"\r\n\"SCSI\",\"Fixed hard disk media\",\"Disk 1\",\"4294967296\"\r\n"), fromCIM)
	setSystemUUID(csvRecords("\r\r\nNode,UUID\r\r\nHOST1,00000000-1111-2222-3333-444444444444\r\r\n"), fromWMIC)
	setSystemUUID(csvRecords("\"UUID\"\r\n\"00000000-1111-2222-3333-444444444444\"\r\n"), fromCIM)

	assert.Equal(t, fromCIM, fromWMIC)
	assert.Equal(t, map[string]string{
		"motherboard_manufacturer": "Example", "motherboard_product": "B1", "motherboard_serial": "SER1", "motherboard_version": "1.0",
		"memory_module_capacity": "17179869184", "memory_module_form_factor": "8", "memory_module_type": "0", "memory_module_speed": "2667MHz",
		"memory_module_count": "2", "memory_modules_total_capacity": "25769803776",
		"physical_disk_1_interface": "SCSI", "physical_disk_1_media_type": "Fixed hard disk media", "physical_disk_1_model": "Disk 1",
		"physical_disk_1_size_bytes": "4294967296", "physical_disk_1_size_gb": "4.00", "physical_disk_count": "1",
		"system_uuid": "00000000-1111-2222-3333-444444444444",
	}, fromWMIC)
}
