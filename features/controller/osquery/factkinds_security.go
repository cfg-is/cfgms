// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

var securityFactKinds = []FactKind{
	live("certificates", "Certificates in the certificate stores.", columns(
		"common_name", "subject common name",
		"issuer", "issuer",
		"not_valid_before", "start of validity, in Unix seconds",
		"not_valid_after", "end of validity, in Unix seconds",
		"sha1", "SHA-1 fingerprint",
		"self_signed", "1 when the certificate signed itself",
	), onUnix(query("SELECT common_name, issuer, not_valid_before, not_valid_after, sha1, self_signed FROM certificates",
		"certificates"))),
	live("security_products", "Security products the platform reports.", columns(
		"type", "kind of product",
		"name", "product name",
		"state", "state of the product",
		"signatures_up_to_date", "1 when signatures are current, empty when not reported",
	), map[string]LiveQuery{
		"darwin": query("SELECT 'application_control' AS type, 'gatekeeper' AS name, "+
			"CASE assessments_enabled WHEN 1 THEN 'on' ELSE 'off' END AS state, '' AS signatures_up_to_date FROM gatekeeper",
			"gatekeeper"),
		"windows": query("SELECT type, name, state, signatures_up_to_date FROM windows_security_products",
			"windows_security_products"),
	}),
	live("firewall_state", "State of the host firewall.", columns(
		"name", "firewall the state is from",
		"state", "state as the platform reports it",
	), map[string]LiveQuery{
		"darwin": query("SELECT 'application_firewall' AS name, CASE global_state WHEN 0 THEN 'off' ELSE 'on' END AS state FROM alf",
			"alf"),
		"windows": query("SELECT 'windows_security_center' AS name, firewall AS state FROM windows_security_center",
			"windows_security_center"),
	}),
}
