// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

const softwareKind = "software"

var softwareFactKinds = []FactKind{
	storedOn(live(softwareKind, "Installed software. On Windows it is read from stored facts and holds the "+
		"programs installed for the whole machine only.", versions(columns(
		"name", "package or application name",
		"version", "installed version",
		"publisher", "publisher or maintainer, empty when the platform does not report one",
	), "version"), map[string]LiveQuery{
		"linux": orUnable("name IS NOT NULL", "this device has no package of dpkg or rpm, so its software is not known",
			query("SELECT name, version, publisher "+fromOrNull+
				"(SELECT name, version, maintainer AS publisher FROM deb_packages "+
				"UNION ALL SELECT name, version, vendor AS publisher FROM rpm_packages) ON one = 1", "deb_packages", "rpm_packages")),
		"darwin": query("SELECT name, bundle_short_version AS version, '' AS publisher FROM apps "+
			"UNION ALL SELECT name, version, '' AS publisher FROM homebrew_packages", "apps", "homebrew_packages"),
		// The programs table is closed on windows.
	}), "windows"),
	live("patches", "Installed operating system updates.", columns(
		"id", "update identifier",
		"description", "kind of update",
		"installed_on", "installation date",
	), map[string]LiveQuery{
		"windows": query("SELECT hotfix_id AS id, description, installed_on FROM patches", "patches"),
	}),
	live("services", "Services of the service manager.", columns(
		"name", "service name",
		"display_name", "display name or description",
		"status", "running state, empty when the platform does not report one",
		"start_type", "how the service starts",
	), map[string]LiveQuery{
		"linux": orUnable("id IS NOT NULL", "systemd names no service on this device, so its services are not known",
			query("SELECT id AS name, description AS display_name, active_state AS status, "+
				"unit_file_state AS start_type "+fromOrNull+
				"systemd_units ON one = 1 AND id LIKE '%.service'", "systemd_units")),
		"darwin": query("SELECT label AS name, name AS display_name, '' AS status, "+
			"CASE run_at_load WHEN '1' THEN 'auto' ELSE 'manual' END AS start_type FROM launchd", "launchd"),
		"windows": query("SELECT name, display_name, status, start_type FROM services", "services"),
	}),
	live("drivers", "Drivers and kernel modules.", versions(columns(
		"name", "driver or module name",
		"version", "version, empty when the platform does not report one",
		"vendor", "provider, empty when the platform does not report one",
		"status", "load status, empty when the platform does not report one",
	), "version"), map[string]LiveQuery{
		"linux":  query("SELECT name, '' AS version, '' AS vendor, status FROM kernel_modules", "kernel_modules"),
		"darwin": query("SELECT name, version, '' AS vendor, '' AS status FROM kernel_extensions", "kernel_extensions"),
		"windows": query("SELECT device_name AS name, version, provider AS vendor, '' AS status FROM drivers",
			"drivers"),
	}),
}
