// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"fmt"
	"strconv"
	"strings"
)

// Parsers for the CSV output of `wmic ... /format:csv` and of its replacement
// `Get-CimInstance ... | ConvertTo-Csv -NoTypeInformation`, which the collector
// uses where wmic is absent (Windows Server 2025 / Windows 11 24H2+). They live in
// this NON build-tagged file (and are tested in hardware_parse_test.go) so the
// parse logic is covered by Linux CI even though the WindowsHardwareCollector that
// calls them is //go:build windows.
//
// CIM CSV differs from `wmic /format:csv`: fields are double-quoted, there is no
// leading "Node" (hostname) column, and the column order is the Select-Object
// order rather than alphabetical. The parsers built on csvRecords find their
// columns by header name and serve both formats. parseCIMSystemUUID and
// parseCIMMemoryModules read CIM output only, expect the Select-Object order that
// each one documents, and store the same attribute keys as the wmic parser in
// hardware_windows.go that they mirror.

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

// cimDataRows returns the data rows of ConvertTo-Csv -NoTypeInformation output,
// without the header row.
func cimDataRows(csv string) [][]string {
	rows := csvRows(csv)
	if len(rows) == 0 {
		return nil
	}
	return rows[1:]
}

// csvRecords returns each data row of wmic or ConvertTo-Csv output keyed by
// column name. wmic quotes nothing, so a comma inside a value moves the fields
// after it to the wrong column. When the field count of a row differs from the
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
		for i, column := range header {
			record[column] = strings.TrimSpace(row[i])
		}
		records = append(records, record)
	}
	return records
}

// setAttribute stores value+suffix under key, or nothing when value is empty.
func setAttribute(attributes map[string]string, key, value, suffix string) {
	if value != "" {
		attributes[key] = value + suffix
	}
}

// formatGigabytes returns a byte count in GiB with two decimals.
func formatGigabytes(byteCount int64) string {
	return fmt.Sprintf("%.2f", float64(byteCount)/1024/1024/1024)
}

// setGigabytes stores byteCount under key in GiB, or nothing when it is not an
// integer.
func setGigabytes(attributes map[string]string, key, byteCount string) {
	if n, err := strconv.ParseInt(byteCount, 10, 64); err == nil {
		attributes[key] = formatGigabytes(n)
	}
}

// parseCPU stores the processor facts of the first processor in Win32_Processor
// output of wmic or CIM. It returns false when it read no processor name.
func parseCPU(output string, attributes map[string]string) bool {
	records := csvRecords(output)
	if len(records) == 0 {
		return false
	}
	cpu := records[0]
	setAttribute(attributes, "cpu_name", cpu["Name"], "")
	setAttribute(attributes, "cpu_manufacturer", cpu["Manufacturer"], "")
	setAttribute(attributes, "cpu_max_clock_speed", cpu["MaxClockSpeed"], "MHz")
	setAttribute(attributes, "cpu_cores", cpu["NumberOfCores"], "")
	setAttribute(attributes, "cpu_logical_processors", cpu["NumberOfLogicalProcessors"], "")
	setAttribute(attributes, "cpu_architecture", cpu["Architecture"], "")
	return cpu["Name"] != ""
}

// parseMemoryTotal stores the physical memory total of Win32_ComputerSystem
// output of wmic or CIM. It returns false when it read no total.
func parseMemoryTotal(output string, attributes map[string]string) bool {
	records := csvRecords(output)
	if len(records) == 0 {
		return false
	}
	total, err := strconv.ParseInt(records[0]["TotalPhysicalMemory"], 10, 64)
	if err != nil {
		return false
	}
	attributes["memory_total_bytes"] = strconv.FormatInt(total, 10)
	attributes["memory_total_gb"] = formatGigabytes(total)
	return true
}

// parseLogicalDrives stores the facts of every drive in Win32_LogicalDisk output
// of wmic or CIM. It returns false when it read no drive.
func parseLogicalDrives(output string, attributes map[string]string) bool {
	driveCount := 0
	for _, drive := range csvRecords(output) {
		device := drive["DeviceID"]
		if device == "" {
			continue
		}
		driveCount++
		prefix := "logical_drive_" + strings.ReplaceAll(device, ":", "")
		attributes[prefix+"_device"] = device
		setAttribute(attributes, prefix+"_drive_type", drive["DriveType"], "")
		setAttribute(attributes, prefix+"_filesystem", drive["FileSystem"], "")
		setGigabytes(attributes, prefix+"_free_space_gb", drive["FreeSpace"])
		setGigabytes(attributes, prefix+"_total_size_gb", drive["Size"])
	}
	if driveCount > 0 {
		attributes["logical_drive_count"] = strconv.Itoa(driveCount)
	}
	return driveCount > 0
}

// parseComputerSystem stores the facts of Win32_ComputerSystem output of wmic or
// CIM. It returns false when the output has no usable row.
func parseComputerSystem(output string, attributes map[string]string) bool {
	records := csvRecords(output)
	if len(records) == 0 {
		return false
	}
	system := records[0]
	setAttribute(attributes, "system_manufacturer", system["Manufacturer"], "")
	setAttribute(attributes, "system_model", system["Model"], "")
	if total, err := strconv.ParseInt(system["TotalPhysicalMemory"], 10, 64); err == nil {
		attributes["system_total_memory"] = formatGigabytes(total) + " GB"
	}
	return true
}

// parseBIOS stores the facts of Win32_BIOS output of wmic or CIM. It returns
// false when the output has no usable row.
func parseBIOS(output string, attributes map[string]string) bool {
	records := csvRecords(output)
	if len(records) == 0 {
		return false
	}
	setAttribute(attributes, "bios_manufacturer", records[0]["Manufacturer"], "")
	setAttribute(attributes, "bios_release_date", records[0]["ReleaseDate"], "")
	setAttribute(attributes, "bios_version", records[0]["SMBIOSBIOSVersion"], "")
	return true
}

// parseBaseboard stores the facts of Win32_BaseBoard output of wmic or CIM. It
// returns false when the output has no usable row.
func parseBaseboard(output string, attributes map[string]string) bool {
	records := csvRecords(output)
	if len(records) == 0 {
		return false
	}
	setAttribute(attributes, "motherboard_manufacturer", records[0]["Manufacturer"], "")
	setAttribute(attributes, "motherboard_product", records[0]["Product"], "")
	setAttribute(attributes, "motherboard_serial", records[0]["SerialNumber"], "")
	setAttribute(attributes, "motherboard_version", records[0]["Version"], "")
	return true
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

// parsePhysicalDisks stores the facts of every disk in Win32_DiskDrive output of
// wmic or CIM, numbered from 1 in output order. It returns false when the output
// has no usable row.
func parsePhysicalDisks(output string, attributes map[string]string) bool {
	records := csvRecords(output)
	if len(records) == 0 {
		return false
	}
	for i, disk := range records {
		prefix := fmt.Sprintf("physical_disk_%d", i+1)
		setAttribute(attributes, prefix+"_interface", disk["InterfaceType"], "")
		setAttribute(attributes, prefix+"_media_type", disk["MediaType"], "")
		setAttribute(attributes, prefix+"_model", disk["Model"], "")
		if size, err := strconv.ParseInt(disk["Size"], 10, 64); err == nil {
			attributes[prefix+"_size_bytes"] = strconv.FormatInt(size, 10)
			attributes[prefix+"_size_gb"] = formatGigabytes(size)
		}
	}
	attributes["physical_disk_count"] = strconv.Itoa(len(records))
	return true
}
