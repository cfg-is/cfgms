// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"fmt"
	"strconv"
	"strings"
)

// Parsers for `Get-CimInstance ... | ConvertTo-Csv -NoTypeInformation` output,
// used as the fallback when `wmic` is absent (deprecated/removed on Windows
// Server 2025 / Windows 11 24H2+; #2147). They live in this NON build-tagged
// file (and are tested in hardware_parse_test.go) so the parse logic is covered
// by Linux CI even though the WindowsHardwareCollector that calls them is
// //go:build windows.
//
// CIM CSV differs from `wmic /format:csv`: fields are double-quoted, there is no
// leading "Node" (hostname) column, and the column order is the Select-Object
// order rather than alphabetical. The computer-system, CPU, total-memory, BIOS and
// baseboard facts are written from records keyed by property name, which cimRecords reads from
// this output and wmicRecords from `wmic ... /value`. The other CIM parsers expect a
// specific Select-Object order (documented per function) and populate the same
// attribute keys as their wmic primary parser.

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

// cimDataRows returns the data rows of ConvertTo-Csv -NoTypeInformation output,
// skipping the single header row and any blank lines. Each row is split into
// unquoted fields.
func cimDataRows(csv string) [][]string {
	var rows [][]string
	seenHeader := false
	for _, raw := range strings.Split(csv, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if !seenHeader {
			seenHeader = true // first non-empty line is the header
			continue
		}
		rows = append(rows, splitCSVLine(line))
	}
	return rows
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
		attributes["system_total_memory"] = fmt.Sprintf("%.2f GB", float64(total)/1024/1024/1024)
	}
}

// cimRecords returns each data row of ConvertTo-Csv output keyed by the header
// names.
func cimRecords(csv string) []map[string]string {
	var header []string
	for _, raw := range strings.Split(csv, "\n") {
		if line := strings.TrimSpace(raw); line != "" {
			header = splitCSVLine(line)
			break
		}
	}
	var records []map[string]string
	for _, row := range cimDataRows(csv) {
		records = append(records, csvRecord(header, row))
	}
	return records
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

// readRecords returns the records of a WMI class: from wmic with the given arguments, or,
// when wmic is absent (Windows Server 2025 / 11 24H2+), fails or prints no record, from the
// Get-CimInstance command, whose output is ConvertTo-Csv. run runs a command and returns
// its output.
func readRecords(run func(name string, args ...string) (string, error), wmicArgs []string, cimCommand string) []map[string]string {
	if output, err := run("wmic", append(wmicArgs, "/value")...); err == nil {
		if records := wmicRecords(output); len(records) > 0 {
			return records
		}
	}
	output, err := run("powershell", "-NoProfile", "-NonInteractive", "-Command", cimCommand)
	if err != nil {
		return nil
	}
	return cimRecords(output)
}

// csvRecord pairs header names with the trimmed fields of one row.
func csvRecord(header, row []string) map[string]string {
	record := make(map[string]string, len(header))
	for i, name := range header {
		if i < len(row) {
			record[name] = strings.TrimSpace(row[i])
		}
	}
	return record
}

// setIfPresent writes value under key unless value is empty.
func setIfPresent(attributes map[string]string, key, value string) {
	if value != "" {
		attributes[key] = value
	}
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
	attributes["memory_total_gb"] = fmt.Sprintf("%.2f", float64(total)/1024/1024/1024)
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

// setBaseboardAttributes writes the baseboard facts from Win32_BaseBoard.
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

// parseCIMSystemUUID parses Win32_ComputerSystemProduct selected as UUID.
// Mirrors parseWMIUUIDOutput.
func parseCIMSystemUUID(csv string, attributes map[string]string) {
	rows := cimDataRows(csv)
	if len(rows) == 0 {
		return
	}
	if f := rows[0]; len(f) >= 1 && f[0] != "" {
		attributes["system_uuid"] = f[0]
	}
}

// parseCIMMemoryModules parses Win32_PhysicalMemory selected as
// Capacity,FormFactor,MemoryType,Speed. Mirrors parseWMIMemoryModulesOutput
// exactly: it counts every module, sums the parseable capacities into
// memory_modules_total_capacity, emits memory_module_count, and stores the
// FIRST module's details as the representative sample.
func parseCIMMemoryModules(csv string, attributes map[string]string) {
	var moduleCount int
	var totalCapacity int64
	for _, f := range cimDataRows(csv) {
		if len(f) < 4 {
			continue
		}
		moduleCount++
		if capacity, err := strconv.ParseInt(f[0], 10, 64); err == nil {
			totalCapacity += capacity
		}
		// First module's details as the representative sample.
		if moduleCount == 1 {
			if f[0] != "" {
				attributes["memory_module_capacity"] = f[0]
			}
			if f[1] != "" {
				attributes["memory_module_form_factor"] = f[1]
			}
			if f[2] != "" {
				attributes["memory_module_type"] = f[2]
			}
			if f[3] != "" {
				attributes["memory_module_speed"] = f[3] + "MHz"
			}
		}
	}
	if moduleCount > 0 {
		attributes["memory_module_count"] = fmt.Sprintf("%d", moduleCount)
		attributes["memory_modules_total_capacity"] = fmt.Sprintf("%d", totalCapacity)
	}
}

// parseCIMPhysicalDisks parses Win32_DiskDrive selected as
// InterfaceType,MediaType,Model,Size. Mirrors parseWMIDiskOutput, including the
// 1-based physical_disk_<n>_* indexing and physical_disk_count.
func parseCIMPhysicalDisks(csv string, attributes map[string]string) {
	var diskCount int
	for _, f := range cimDataRows(csv) {
		if len(f) < 4 {
			continue
		}
		diskCount++
		prefix := fmt.Sprintf("physical_disk_%d", diskCount)
		if f[0] != "" {
			attributes[prefix+"_interface"] = f[0]
		}
		if f[1] != "" {
			attributes[prefix+"_media_type"] = f[1]
		}
		if f[2] != "" {
			attributes[prefix+"_model"] = f[2]
		}
		if f[3] != "" {
			if size, err := strconv.ParseInt(f[3], 10, 64); err == nil {
				attributes[prefix+"_size_bytes"] = fmt.Sprintf("%d", size)
				attributes[prefix+"_size_gb"] = fmt.Sprintf("%.2f", float64(size)/1024/1024/1024)
			}
		}
	}
	if diskCount > 0 {
		attributes["physical_disk_count"] = fmt.Sprintf("%d", diskCount)
	}
}
