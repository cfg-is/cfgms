// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

var diskColumns = columns(
	"name", "device name",
	"model", "disk model",
	"serial", "serial number",
	"size_bytes", "size in bytes",
	"type", "disk type",
)

var diskUnix = query("SELECT name, model, serial, size * block_size AS size_bytes, type FROM block_devices", "block_devices")

var encryptionColumns = columns(
	"name", "volume name",
	"encrypted", "1 when the volume is encrypted, empty when macOS cannot tell",
	"method", "encryption method",
	"status", "encryption or protection status as the platform reports it",
)

var encryptionLinux = query("SELECT name, encrypted, type AS method, encryption_status AS status FROM disk_encryption", "disk_encryption")

// On macOS osquery writes 0 into encrypted also when it could not find out. The status is then undefined.
var encryptionDarwin = query("SELECT name, CASE encryption_status WHEN 'encrypted' THEN 1 WHEN 'not encrypted' THEN 0 ELSE '' END AS encrypted, "+
	"type AS method, encryption_status AS status FROM disk_encryption", "disk_encryption")

var hardwareFactKinds = []FactKind{
	live("disks", "Disks and block devices.", diskColumns, map[string]LiveQuery{
		"linux":  diskUnix,
		"darwin": diskUnix,
		"windows": query("SELECT name, hardware_model AS model, serial, disk_size AS size_bytes, type FROM disk_info",
			"disk_info"),
	}),
	live("disk_encryption", "Encryption state of each volume.", encryptionColumns, map[string]LiveQuery{
		"linux":  encryptionLinux,
		"darwin": encryptionDarwin,
		"windows": orUnable("conversion_status IS NOT NULL", "Windows names no volume for BitLocker on this device, so the encryption of its volumes is not known",
			query("SELECT drive_letter AS name, CASE WHEN conversion_status = 0 THEN 0 ELSE 1 END AS encrypted, "+
				"encryption_method AS method, CASE protection_status WHEN 1 THEN 'on' WHEN 0 THEN 'off' ELSE 'unknown' END AS status "+
				fromOrNull+"bitlocker_info ON one = 1", "bitlocker_info")),
	}),
	live("uptime", "Time since the device started.", columns(
		"days", "whole days",
		"hours", "hours of the last day",
		"minutes", "minutes of the last hour",
		"total_seconds", "uptime in seconds",
	), onAll(query("SELECT days, hours, minutes, total_seconds FROM uptime", "uptime"))),
	live("battery", "Battery of the device.", columns(
		"manufacturer", "battery manufacturer",
		"model", "battery model",
		"state", "power state",
		"percent_remaining", "charge left in percent",
		"cycle_count", "number of charge cycles",
	), map[string]LiveQuery{
		"darwin":  batteryQuery,
		"windows": batteryQuery,
	}),
}

var batteryQuery = query("SELECT manufacturer, model, state, percent_remaining, cycle_count FROM battery", "battery")
