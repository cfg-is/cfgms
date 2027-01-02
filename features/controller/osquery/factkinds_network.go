// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

var dnsUnix = query("SELECT type, address FROM dns_resolvers", "dns_resolvers")

var routesUnix = query("SELECT destination, netmask, gateway, interface, metric FROM routes", "routes")

const (
	interfaceRows = " AS name, d.mac, a.address, a.mask AS netmask, d.mtu " +
		"FROM interface_details d LEFT JOIN interface_addresses a ON a.interface = d.interface"
	// On Windows the interface column holds the index of the adapter. An adapter
	// without an address has its name only in connection_id, a tunnel only in description.
	interfaceNameWindows = "coalesce(nullif(a.friendly_name, ''), nullif(d.connection_id, ''), nullif(d.description, ''), d.interface)"
	// The pinned osquery puts the DNS suffixes of an adapter in front of its servers.
	dnsServersWindows = "CASE WHEN dns_domain_suffix_search_order <> '' " +
		"AND instr(dns_server_search_order, dns_domain_suffix_search_order) = 1 " +
		"THEN ltrim(substr(dns_server_search_order, length(dns_domain_suffix_search_order) + 1), ', ') " +
		"ELSE dns_server_search_order END"
)

var interfacesUnix = query("SELECT d.interface"+interfaceRows, "interface_details", "interface_addresses")

var networkFactKinds = []FactKind{
	live("network_interfaces", "Network adapters and their addresses.", columns(
		"name", "interface name",
		"mac", "hardware address",
		"address", "IP address",
		"netmask", "network mask",
		"mtu", "maximum transmission unit",
	), map[string]LiveQuery{
		"linux":   interfacesUnix,
		"darwin":  interfacesUnix,
		"windows": query("SELECT "+interfaceNameWindows+interfaceRows, "interface_details", "interface_addresses"),
	}),
	live("dns", "DNS resolver settings.", columns(
		"type", "kind of entry",
		"address", "server or search domain; on Windows the server list of one adapter",
	), map[string]LiveQuery{
		"linux":  dnsUnix,
		"darwin": dnsUnix,
		"windows": query("SELECT 'nameserver' AS type, servers AS address FROM (SELECT "+dnsServersWindows+
			" AS servers FROM interface_details) WHERE servers <> ''", "interface_details"),
	}),
	live("routes", "Routing table.", ordered("netmask", OrderNumber, columns(
		"destination", "destination address",
		"netmask", "prefix length",
		"gateway", "gateway address, empty on Windows for an IPv4 route that is not a default route",
		"interface", "outgoing interface",
		"metric", "route metric",
	)), map[string]LiveQuery{
		"linux":  routesUnix,
		"darwin": routesUnix,
		// There osquery gives an IPv4 route the gateway of its adapter, except on the loopback interface.
		"windows": query("SELECT destination, netmask, gateway, interface, metric FROM routes "+
			"WHERE netmask = 0 OR instr(destination, ':') > 0 "+
			"UNION ALL SELECT destination, netmask, '' AS gateway, interface, metric FROM routes "+
			"WHERE netmask <> 0 AND instr(destination, ':') = 0", "routes"),
	}),
	live("listening_ports", "Ports that accept connections.", columns(
		"port", "port number",
		"protocol", "IANA protocol number",
		"address", "address the socket is bound to",
		"pid", "process ID",
		"process_name", "name of the process",
	), onAll(query("SELECT l.port, l.protocol, l.address, l.pid, p.name AS process_name "+
		"FROM listening_ports l LEFT JOIN processes p ON p.pid = l.pid WHERE l.port <> 0",
		"listening_ports", "processes"))),
	live("open_connections", "Network connections to another host.", columns(
		"pid", "process ID",
		"protocol", "IANA protocol number",
		"local_address", "local address",
		"local_port", "local port",
		"remote_address", "remote address",
		"remote_port", "remote port",
		"state", "connection state",
	), onAll(query("SELECT pid, protocol, local_address, local_port, remote_address, remote_port, state "+
		"FROM process_open_sockets WHERE remote_port <> 0", "process_open_sockets"))),
}
