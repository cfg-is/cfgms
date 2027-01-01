// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"fmt"
	"strconv"
	"strings"
)

// Readers for the output of `wmic` and of its replacement `Get-CimInstance ... |
// ConvertTo-Csv -NoTypeInformation`, which the collector uses where wmic is absent
// (Windows Server 2025 / Windows 11 24H2+). They live in this NON build-tagged file
// (and are tested in hardware_parse_test.go and hardware_facts_test.go) so the parse
// logic is covered by Linux CI even though the WindowsHardwareCollector that calls
// them is //go:build windows.
//
// Each hardwareRead gives records keyed by property name: csvRecords reads ConvertTo-Csv and
// `wmic ... /format:csv` output, wmicRecords reads `wmic ... /value` output. The set*
// functions write the facts from these records, so a fact has one name and one meaning
// whatever tool gave it.

// commandRunner runs a command and returns its output.
type commandRunner func(name string, args ...string) (string, error)

// hardwareRead is one read of a WMI class with both tools that can make it. Its
// commands are constants: no value may be put into them at run time.
type hardwareRead struct {
	wmicArgs []string
	// parseWMIC reads the output format that the last of wmicArgs selects.
	parseWMIC  func(output string) []map[string]string
	cimCommand string
	store      func(records []map[string]string, attributes map[string]string)
}

// collect stores the facts of the read from wmic, or from CIM when wmic is absent
// (Windows Server 2025 / 11 24H2+), fails or gives no record.
func (r hardwareRead) collect(run commandRunner, attributes map[string]string) {
	if output, err := run("wmic", r.wmicArgs...); err == nil {
		if records := r.parseWMIC(output); len(records) > 0 {
			r.store(records, attributes)
			return
		}
	}
	r.collectFromCIM(run, attributes)
}

// collectFromCIM stores the facts of the read from Get-CimInstance.
func (r hardwareRead) collectFromCIM(run commandRunner, attributes map[string]string) {
	output, err := run("powershell", "-NoProfile", "-NonInteractive", "-Command", r.cimCommand)
	if err == nil {
		r.store(csvRecords(output), attributes)
	}
}

// splitCSVLine splits one ConvertTo-Csv line into unquoted fields, honoring
// double-quoted fields, embedded commas, and "" escaped quotes (RFC 4180).
func splitCSVLine(line string) []string {
	var fields []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			if inQuotes && i+1 < len(line) && line[i+1] == '"' {
				cur.WriteByte('"')
				i++
			} else {
				inQuotes = !inQuotes
			}
		case c == ',' && !inQuotes:
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	fields = append(fields, cur.String())
	return fields
}

// csvRows returns the non-blank lines of CSV output, header first, each split
// into fields. ConvertTo-Csv quotes the header too; wmic quotes nothing, so in
// its output a quote is part of the value.
func csvRows(output string) [][]string {
	var rows [][]string
	quoted := strings.HasPrefix(strings.TrimSpace(output), `"`)
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
		case quoted:
			rows = append(rows, splitCSVLine(line))
		default:
			rows = append(rows, strings.Split(line, ","))
		}
	}
	return rows
}

// csvRecords returns each data row of ConvertTo-Csv or `wmic ... /format:csv` output
// keyed by the header names. wmic quotes nothing, so a comma inside a value moves the
// fields after it to the wrong column. When the field count of a row differs from the
// header's, csvRecords returns no record at all rather than a wrong or partial set.
func csvRecords(output string) []map[string]string {
	rows := csvRows(output)
	if len(rows) < 2 {
		return nil
	}
	header := rows[0]
	records := make([]map[string]string, 0, len(rows)-1)
	for _, row := range rows[1:] {
		if len(row) != len(header) {
			return nil
		}
		record := make(map[string]string, len(header))
		for i, name := range header {
			record[name] = strings.TrimSpace(row[i])
		}
		records = append(records, record)
	}
	return records
}

// setComputerSystemAttributes writes manufacturer, model and total memory from
// Win32_ComputerSystem.
func setComputerSystemAttributes(records []map[string]string, attributes map[string]string) {
	if len(records) == 0 {
		return
	}
	first := records[0]
	setIfPresent(attributes, "system_manufacturer", first["Manufacturer"])
	setIfPresent(attributes, "system_model", first["Model"])
	if total, err := strconv.ParseInt(first["TotalPhysicalMemory"], 10, 64); err == nil {
		attributes["system_total_memory"] = formatGigabytes(total) + " GB"
	}
}

// wmicRecords returns the records of `wmic ... /value` output, one `Name=value` line for
// each property. A comma in a value is part of the value. A name that comes again starts
// the next record.
func wmicRecords(output string) []map[string]string {
	var records []map[string]string
	var current map[string]string
	for _, line := range strings.Split(output, "\n") {
		name, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		if _, again := current[name]; again || current == nil {
			current = map[string]string{}
			records = append(records, current)
		}
		current[name] = strings.TrimSpace(value)
	}
	return records
}

// setIfPresent writes value under key unless value is empty.
func setIfPresent(attributes map[string]string, key, value string) {
	if value != "" {
		attributes[key] = value
	}
}

// formatGigabytes returns a byte count in GiB with two decimals.
func formatGigabytes(byteCount int64) string {
	return fmt.Sprintf("%.2f", float64(byteCount)/1024/1024/1024)
}

// setCPUAttributes writes the CPU facts. Win32_Processor has one row per socket:
// the descriptive values come from the first row and the core counts are summed
// over all rows.
func setCPUAttributes(records []map[string]string, attributes map[string]string) {
	if len(records) == 0 {
		return
	}
	first := records[0]
	setIfPresent(attributes, "cpu_architecture", first["Architecture"])
	setIfPresent(attributes, "cpu_manufacturer", first["Manufacturer"])
	setIfPresent(attributes, "cpu_name", first["Name"])
	if speed := first["MaxClockSpeed"]; speed != "" {
		attributes["cpu_max_clock_speed"] = speed + "MHz"
	}
	setIfPresent(attributes, "cpu_cores", sumColumn(records, "NumberOfCores"))
	setIfPresent(attributes, "cpu_logical_processors", sumColumn(records, "NumberOfLogicalProcessors"))
}

// sumColumn adds up an integer column. It returns "" if any row has no readable
// value, so that a partial total is never reported.
func sumColumn(records []map[string]string, column string) string {
	var total uint64
	for _, record := range records {
		n, err := strconv.ParseUint(record[column], 10, 32)
		if err != nil {
			return ""
		}
		total += n
	}
	return strconv.FormatUint(total, 10)
}

// setTotalMemory writes the total memory from Win32_ComputerSystem.
func setTotalMemory(records []map[string]string, attributes map[string]string) {
	if len(records) == 0 {
		return
	}
	total, err := strconv.ParseInt(records[0]["TotalPhysicalMemory"], 10, 64)
	if err != nil {
		return
	}
	attributes["memory_total_bytes"] = strconv.FormatInt(total, 10)
	attributes["memory_total_gb"] = formatGigabytes(total)
}

// setBIOSAttributes writes the BIOS facts and the serial number from Win32_BIOS.
func setBIOSAttributes(records []map[string]string, attributes map[string]string) {
	if len(records) == 0 {
		return
	}
	first := records[0]
	setIfPresent(attributes, "bios_manufacturer", first["Manufacturer"])
	setIfPresent(attributes, "bios_release_date", first["ReleaseDate"])
	setIfPresent(attributes, "bios_version", first["SMBIOSBIOSVersion"])
	setSystemSerialNumber(first["SerialNumber"], attributes)
}

// placeholderSerials are texts that firmware reports when the vendor never
// stored a serial number (compared in lower case).
var placeholderSerials = map[string]bool{
	"to be filled by o.e.m.": true,
	"default string":         true,
	"system serial number":   true,
	"none":                   true,
	"not specified":          true,
	"not applicable":         true,
	"n/a":                    true,
	"0123456789":             true,
}

// setDMIValue writes one trimmed value of the firmware tables, and the serial number of the
// machine only when setSystemSerialNumber takes it.
func setDMIValue(name, value string, attributes map[string]string) {
	if name == "system_serial_number" {
		setSystemSerialNumber(value, attributes)
		return
	}
	attributes[name] = strings.TrimSpace(value)
}

// setSystemSerialNumber writes system_serial_number unless serial is empty, all
// zeros or a firmware placeholder.
func setSystemSerialNumber(serial string, attributes map[string]string) {
	serial = strings.TrimSpace(serial)
	if strings.Trim(serial, "0") == "" || placeholderSerials[strings.ToLower(serial)] {
		return
	}
	attributes["system_serial_number"] = serial
}

// parseIORegPlatform parses `ioreg -rd1 -c IOPlatformExpertDevice` output, whose
// property lines read `"name" = "text"` or `"name" = <"text">`.
func parseIORegPlatform(output string, attributes map[string]string) {
	for _, line := range strings.Split(output, "\n") {
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		value = strings.TrimSuffix(strings.TrimPrefix(value, "<"), ">")
		value = strings.Trim(value, `"`)
		switch strings.Trim(strings.TrimSpace(key), `"`) {
		case "IOPlatformSerialNumber":
			setSystemSerialNumber(value, attributes)
		case "manufacturer":
			setIfPresent(attributes, "system_manufacturer", value)
		}
	}
}

// setBaseboardAttributes writes the motherboard facts from Win32_BaseBoard.
func setBaseboardAttributes(records []map[string]string, attributes map[string]string) {
	if len(records) == 0 {
		return
	}
	first := records[0]
	setIfPresent(attributes, "motherboard_manufacturer", first["Manufacturer"])
	setIfPresent(attributes, "motherboard_product", first["Product"])
	setIfPresent(attributes, "motherboard_serial", first["SerialNumber"])
	setIfPresent(attributes, "motherboard_version", first["Version"])
}

// setSystemUUID writes the system UUID from Win32_ComputerSystemProduct.
func setSystemUUID(records []map[string]string, attributes map[string]string) {
	if len(records) > 0 {
		setIfPresent(attributes, "system_uuid", records[0]["UUID"])
	}
}

// setMemoryModuleAttributes writes the memory module facts from Win32_PhysicalMemory:
// the number of modules, the sum of the capacities that are integers, and the details
// of the first module as the representative sample.
func setMemoryModuleAttributes(records []map[string]string, attributes map[string]string) {
	if len(records) == 0 {
		return
	}
	var totalCapacity int64
	for _, module := range records {
		if capacity, err := strconv.ParseInt(module["Capacity"], 10, 64); err == nil {
			totalCapacity += capacity
		}
	}
	attributes["memory_module_count"] = strconv.Itoa(len(records))
	first := records[0]
	if _, found := first["Capacity"]; found {
		attributes["memory_modules_total_capacity"] = strconv.FormatInt(totalCapacity, 10)
	}
	setIfPresent(attributes, "memory_module_capacity", first["Capacity"])
	setIfPresent(attributes, "memory_module_form_factor", first["FormFactor"])
	setIfPresent(attributes, "memory_module_type", first["MemoryType"])
	if speed := first["Speed"]; speed != "" {
		attributes["memory_module_speed"] = speed + "MHz"
	}
}

// setPhysicalDiskAttributes writes the facts of every disk from Win32_DiskDrive,
// numbered from 1 in output order.
func setPhysicalDiskAttributes(records []map[string]string, attributes map[string]string) {
	for i, disk := range records {
		prefix := fmt.Sprintf("physical_disk_%d", i+1)
		setIfPresent(attributes, prefix+"_interface", disk["InterfaceType"])
		setIfPresent(attributes, prefix+"_media_type", disk["MediaType"])
		setIfPresent(attributes, prefix+"_model", disk["Model"])
		if size, err := strconv.ParseInt(disk["Size"], 10, 64); err == nil {
			attributes[prefix+"_size_bytes"] = strconv.FormatInt(size, 10)
			attributes[prefix+"_size_gb"] = formatGigabytes(size)
		}
	}
	if len(records) > 0 {
		attributes["physical_disk_count"] = strconv.Itoa(len(records))
	}
}

// setLogicalDriveAttributes writes the facts of every drive from Win32_LogicalDisk.
func setLogicalDriveAttributes(records []map[string]string, attributes map[string]string) {
	driveCount := 0
	for _, drive := range records {
		device := drive["DeviceID"]
		if device == "" {
			continue
		}
		driveCount++
		prefix := "logical_drive_" + strings.ReplaceAll(device, ":", "")
		attributes[prefix+"_device"] = device
		setIfPresent(attributes, prefix+"_drive_type", drive["DriveType"])
		setIfPresent(attributes, prefix+"_filesystem", drive["FileSystem"])
		if free, err := strconv.ParseInt(drive["FreeSpace"], 10, 64); err == nil {
			attributes[prefix+"_free_space_gb"] = formatGigabytes(free)
		}
		if size, err := strconv.ParseInt(drive["Size"], 10, 64); err == nil {
			attributes[prefix+"_total_size_gb"] = formatGigabytes(size)
		}
	}
	if driveCount > 0 {
		attributes["logical_drive_count"] = strconv.Itoa(driveCount)
	}
}
