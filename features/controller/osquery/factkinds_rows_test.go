// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// askTables runs the question over a kind in SQLite, on tables that setup makes with the
// columns and values osquery has on the platform.
func askTables(t *testing.T, platform, kind string, filters []Filter, setup ...string) DeviceAnswer {
	t.Helper()
	db, err := sqlitefile.Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	db.SetMaxOpenConns(1)
	for _, statement := range setup {
		_, err = db.Exec(statement)
		require.NoError(t, err)
	}
	q, err := NewQuestion(kind, filters)
	require.NoError(t, err)
	checked, err := q.LiveQuery(platform)
	require.NoError(t, err)
	rows, err := db.Query(checked.SQL())
	require.NoError(t, err)
	defer func() { assert.NoError(t, rows.Close()) }()
	answer := &Answer{}
	answer.Columns, err = rows.Columns()
	require.NoError(t, err)
	for rows.Next() {
		cells := make([]sql.NullString, len(answer.Columns))
		targets := make([]any, len(cells))
		for i := range cells {
			targets[i] = &cells[i]
		}
		require.NoError(t, rows.Scan(targets...))
		row := make([]string, len(cells))
		for i, cell := range cells {
			row[i] = cell.String
		}
		answer.Rows = append(answer.Rows, row)
	}
	require.NoError(t, rows.Err())
	var device DeviceAnswer
	device.SetLive(answer, nil, time.Now())
	return device
}

const (
	center   = `CREATE TABLE windows_security_center (firewall TEXT)`
	products = `CREATE TABLE windows_security_products (type TEXT, name TEXT, state TEXT, signatures_up_to_date INTEGER)`
)

func TestSecurityKinds_AnswerOnlyWhatTheDeviceCanTell(t *testing.T) {
	noAnswer := `INSERT INTO windows_security_center VALUES ('Error')`
	cases := map[string]struct {
		platform, kind string
		filters        []Filter
		setup          []string
		want           [][]string
		reason         string
	}{
		"windows firewall": {platform: "windows", kind: "firewall_state",
			setup: []string{center, `INSERT INTO windows_security_center VALUES ('Good')`},
			want:  [][]string{{"windows_security_center", "Good"}}},
		"windows firewall, not the asked state": {platform: "windows", kind: "firewall_state",
			filters: []Filter{{"state", OpEquals, "Poor"}},
			setup:   []string{center, `INSERT INTO windows_security_center VALUES ('Good')`}},
		"windows firewall without the service": {platform: "windows", kind: "firewall_state",
			setup: []string{center, noAnswer}, reason: "Windows Security Center gives no answer"},
		"windows firewall without the service, filtered": {platform: "windows", kind: "firewall_state",
			filters: []Filter{{"state", OpEquals, "Poor"}},
			setup:   []string{center, noAnswer}, reason: "Windows Security Center gives no answer"},
		"windows products": {platform: "windows", kind: "security_products",
			setup: []string{products,
				`INSERT INTO windows_security_products VALUES ('Antivirus', 'product-a', 'On', 1)`},
			want: [][]string{{"Antivirus", "product-a", "On", "1"}}},
		"windows products, not the asked state": {platform: "windows", kind: "security_products",
			filters: []Filter{{"state", OpEquals, "Off"}, {"type", OpEquals, "Antivirus"}},
			setup:   []string{products, `INSERT INTO windows_security_products VALUES ('Antivirus', 'product-a', 'On', 1)`}},
		"windows products without the service": {platform: "windows", kind: "security_products",
			filters: []Filter{{"state", OpEquals, "Off"}, {"type", OpEquals, "Antivirus"}},
			setup:   []string{products}, reason: "names no security product"},
		"bitlocker": {platform: "windows", kind: "disk_encryption",
			setup: []string{bitlocker, `INSERT INTO bitlocker_info VALUES ('C:', 1, 1, 'XTS-AES-128')`},
			want:  [][]string{{"C:", "1", "XTS-AES-128", "on"}}},
		"no bitlocker": {platform: "windows", kind: "disk_encryption", setup: []string{bitlocker},
			reason: "Windows names no volume"},
		"macos volumes": {platform: "darwin", kind: "disk_encryption",
			setup: []string{`CREATE TABLE disk_encryption (name TEXT, encrypted INTEGER, type TEXT, encryption_status TEXT)`,
				`INSERT INTO disk_encryption VALUES ('/dev/disk1s1', 1, 'APFS Encryption', 'encrypted'),
					('/dev/disk2s1', 0, '', 'not encrypted'), ('/dev/disk3s1', 0, '', 'undefined')`},
			want: [][]string{{"/dev/disk1s1", "1", "APFS Encryption", "encrypted"},
				{"/dev/disk2s1", "0", "", "not encrypted"}, {"/dev/disk3s1", "", "", "undefined"}}},
		"linux packages": {platform: "linux", kind: "software",
			setup: []string{deb, rpm, `INSERT INTO rpm_packages VALUES ('tool', '1.2', 'vendor-a')`},
			want:  [][]string{{"tool", "1.2", "vendor-a"}}},
		"linux with another package manager": {platform: "linux", kind: "software",
			filters: []Filter{{"name", OpContains, "tool"}}, setup: []string{deb, rpm}, reason: "no package of dpkg or rpm"},
		"linux services": {platform: "linux", kind: "services",
			setup: []string{units, `INSERT INTO systemd_units VALUES ('a.service', 'A', 'active', 'enabled'), ('b.socket', 'B', 'active', 'enabled')`},
			want:  [][]string{{"a.service", "A", "active", "enabled"}}},
		"linux without systemd": {platform: "linux", kind: "services", setup: []string{units}, reason: "systemd names no service"},
		"macos firewall off": {platform: "darwin", kind: "firewall_state",
			setup: []string{alf, `INSERT INTO alf VALUES (0)`}, want: [][]string{{"application_firewall", "off"}}},
		"macos firewall on": {platform: "darwin", kind: "firewall_state",
			setup: []string{alf, `INSERT INTO alf VALUES (2)`}, want: [][]string{{"application_firewall", "on"}}},
		"macos firewall not reported": {platform: "darwin", kind: "firewall_state",
			setup: []string{alf, `INSERT INTO alf VALUES (NULL)`}, reason: "macOS gives no state"},
		"macos firewall of an unreadable setting": {platform: "darwin", kind: "firewall_state",
			setup: []string{alf, `INSERT INTO alf VALUES (-1)`}, reason: "macOS gives no state"},
		"macos firewall table empty": {platform: "darwin", kind: "firewall_state",
			setup: []string{alf}, reason: "macOS gives no state"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			device := askTables(t, tc.platform, tc.kind, tc.filters, tc.setup...)
			if tc.reason != "" {
				assert.Equal(t, DeviceNotAvailable, device.Outcome)
				assert.Contains(t, device.Reason, tc.reason)
				assert.Empty(t, device.Rows.Rows, "the reason is no row")
				return
			}
			assert.Equal(t, DeviceAnswered, device.Outcome)
			assert.Equal(t, tc.want, device.Rows.Rows)
		})
	}
}

const (
	bitlocker = `CREATE TABLE bitlocker_info (drive_letter TEXT, conversion_status INTEGER, protection_status INTEGER, encryption_method TEXT)`
	alf       = `CREATE TABLE alf (global_state INTEGER)`
	deb       = `CREATE TABLE deb_packages (name TEXT, version TEXT, maintainer TEXT)`
	rpm       = `CREATE TABLE rpm_packages (name TEXT, version TEXT, vendor TEXT)`
	units     = `CREATE TABLE systemd_units (id TEXT, description TEXT, active_state TEXT, unit_file_state TEXT)`
)

func TestNetworkInterfaces_WindowsNames(t *testing.T) {
	device := askTables(t, "windows", "network_interfaces", nil,
		`CREATE TABLE interface_details (interface TEXT, mac TEXT, mtu INTEGER, connection_id TEXT, description TEXT)`,
		`CREATE TABLE interface_addresses (interface TEXT, address TEXT, mask TEXT, friendly_name TEXT)`,
		`INSERT INTO interface_details VALUES
			('4', '02:00:00:00:00:01', 1500, 'Ethernet', 'Adapter A'),
			('7', '02:00:00:00:00:02', 1500, 'Wi-Fi', 'Adapter B'),
			('9', '', 1480, '', 'Tunnel Adapter'),
			('1', '', -1, NULL, NULL)`,
		`INSERT INTO interface_addresses VALUES
			('4', '192.0.2.10', '255.255.255.0', 'Ethernet'), ('4', '2001:db8::10', 'ffff::', 'Ethernet')`)
	var names []string
	for _, row := range device.Rows.Rows {
		names = append(names, row[0])
	}
	assert.ElementsMatch(t, []string{"Ethernet", "Ethernet", "Wi-Fi", "Tunnel Adapter", "1"}, names)
}

func TestDNS_WindowsServersWithoutSuffixes(t *testing.T) {
	device := askTables(t, "windows", "dns", nil,
		`CREATE TABLE interface_details (dns_domain_suffix_search_order TEXT, dns_server_search_order TEXT)`,
		`INSERT INTO interface_details VALUES
			('example.com', 'example.com, 192.0.2.1, 192.0.2.2'),
			('a.example.com, b.example.com', 'a.example.com, b.example.com, 192.0.2.3'),
			('example.com', 'example.com'),
			('example.com', '192.0.2.4'),
			('', '192.0.2.5'),
			(NULL, '192.0.2.6'),
			(NULL, NULL)`)
	assert.Equal(t, [][]string{
		{"nameserver", "192.0.2.1, 192.0.2.2"}, {"nameserver", "192.0.2.3"}, {"nameserver", "192.0.2.4"},
		{"nameserver", "192.0.2.5"}, {"nameserver", "192.0.2.6"},
	}, device.Rows.Rows)
}

func TestTakeUnable(t *testing.T) {
	require.NotEmpty(t, unableReasons)
	for reason := range unableReasons {
		table := Table{Columns: []string{unableColumn, "name"}, Rows: [][]string{{"", "a"}, {reason, "b"}}}
		assert.Equal(t, reason, takeUnable(&table))
	}
	// A reason that a device made up is not shown, and the column never is.
	table := Table{Columns: []string{"a", unableColumn, "z"}, Rows: [][]string{{"1", "my own reason", "2"}, {"3", "", "4"}}}
	assert.Empty(t, takeUnable(&table))
	assert.Equal(t, Table{Columns: []string{"a", "z"}, Rows: [][]string{{"1", "2"}, {"3", "4"}}}, table)
	assert.Empty(t, takeUnable(&Table{Columns: []string{}}))

	for _, kind := range FactKinds() {
		assert.NotContains(t, columnNames(kind), unableColumn)
	}
}

func TestRoutes_WindowsGateways(t *testing.T) {
	device := askTables(t, "windows", "routes", nil,
		`CREATE TABLE routes (destination TEXT, netmask INTEGER, gateway TEXT, interface TEXT, metric INTEGER)`,
		`INSERT INTO routes VALUES ('0.0.0.0', 0, '192.0.2.1', '192.0.2.10', 25), ('192.0.2.0', 24, '192.0.2.1', '192.0.2.10', 281),
			('::', 0, 'fe80::1', '', 25), ('2001:db8::', 64, '::', '', 281)`)
	gateways := map[string]string{}
	for _, row := range device.Rows.Rows {
		gateways[row[0]] = row[2]
	}
	assert.Equal(t, map[string]string{"0.0.0.0": "192.0.2.1", "192.0.2.0": "", "::": "fe80::1", "2001:db8::": "::"}, gateways)
}
