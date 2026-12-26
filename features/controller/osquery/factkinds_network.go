// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

var dnsUnix = query("SELECT type, address FROM dns_resolvers", "dns_resolvers")

var networkFactKinds = []FactKind{
	live("network_interfaces", "Network adapters and their addresses.", columns(
		"name", "interface name",
		"mac", "hardware address",
		"address", "IP address",
		"netmask", "network mask",
		"mtu", "maximum transmission unit",
	), onAll(query("SELECT d.interface AS name, d.mac, a.address, a.mask AS netmask, d.mtu "+
		"FROM interface_details d LEFT JOIN interface_addresses a ON a.interface = d.interface",
		"interface_details", "interface_addresses"))),
	live("dns", "DNS resolver settings.", columns(
		"type", "kind of entry",
		"address", "server or search domain; on Windows the server list of one adapter",
	), map[string]LiveQuery{
		"linux":  dnsUnix,
		"darwin": dnsUnix,
		"windows": query("SELECT 'nameserver' AS type, dns_server_search_order AS address FROM interface_details "+
			"WHERE dns_server_search_order <> ''", "interface_details"),
	}),
	live("routes", "Routing table.", columns(
		"destination", "destination address",
		"netmask", "prefix length",
		"gateway", "gateway address",
		"interface", "outgoing interface",
		"metric", "route metric",
	), onAll(query("SELECT destination, netmask, gateway, interface, metric FROM routes", "routes"))),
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
