// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

var testPlatforms = []string{"darwin", "linux", "windows"}

// requireRefused checks a refusal and returns its text.
func requireRefused(t *testing.T, platform string, allowed []string, query string) string {
	t.Helper()
	checked, err := CheckQuery(platform, allowed, query)
	require.ErrorIs(t, err, ErrQueryRefused, "query: %s", query)
	require.Nil(t, checked)
	return err.Error()
}

// ordinaryQueries are queries of daily work. The live test runs the Linux ones
// on the real binary.
var ordinaryQueries = []struct {
	platform, query string
	tables          []string
}{
	{"linux", "SELECT name, pid, resident_size FROM processes ORDER BY resident_size DESC LIMIT 10", []string{"processes"}},
	{"linux", "select count(*) as total from users", []string{"users"}},
	{"linux", "SELECT p.name, l.port, l.address FROM listening_ports l JOIN processes p ON p.pid = l.pid WHERE l.port < 1024 AND l.port <> 0", []string{"listening_ports", "processes"}},
	{"linux", "SELECT u.username, count(*) AS n FROM processes p LEFT JOIN users AS u USING (uid) GROUP BY u.username HAVING n > 5 ORDER BY n DESC, u.username ASC NULLS LAST", []string{"processes", "users"}},
	{"linux", "SELECT name, version FROM deb_packages WHERE name LIKE 'lib%ssl%' OR name GLOB 'openssl*'", []string{"deb_packages"}},
	{"linux", "SELECT name FROM processes WHERE name LIKE '%50\\%%' ESCAPE '\\'", []string{"processes"}},
	{"linux", "SELECT CASE WHEN on_disk = 0 THEN 'deleted' WHEN on_disk = 1 THEN 'ok' ELSE 'unknown' END AS state_text, count(*) FROM processes GROUP BY 1", []string{"processes"}},
	{"linux", "SELECT name FROM deb_packages UNION SELECT name FROM rpm_packages ORDER BY name", []string{"deb_packages", "rpm_packages"}},
	{"linux", "SELECT name FROM deb_packages EXCEPT SELECT name FROM snap_packages", []string{"deb_packages", "snap_packages"}},
	{"linux", "SELECT datetime(time, 'unixepoch') AS login, username FROM last WHERE time > unixepoch('now', '-7 days')", []string{"last"}},
	{"linux", "SELECT username FROM users WHERE uid IN (SELECT uid FROM processes WHERE name = 'sshd') AND shell NOT LIKE '%nologin'", []string{"processes", "users"}},
	{"linux", "SELECT u.username FROM users u WHERE EXISTS (SELECT 1 FROM last l WHERE l.username = u.username)", []string{"last", "users"}},
	{"linux", "SELECT u.username, group_concat(p.name, ', ') FROM process_open_files f, users u, processes p WHERE f.pid = p.pid AND p.uid = u.uid GROUP BY u.uid", []string{"process_open_files", "processes", "users"}},
	{"linux", "SELECT round(100.0 * sum(blocks_available) / sum(blocks), 1) || ' %' AS free FROM mounts WHERE blocks > 0", []string{"mounts"}},
	{"linux", "SELECT DISTINCT cast(major AS text) || '.' || coalesce(minor, 0) FROM os_version", []string{"os_version"}},
	{"linux", "SELECT a.pid, b.pid FROM processes a JOIN processes b ON CAST(a.pid AS INTEGER) = b.parent WHERE a.pid IS NOT NULL LIMIT 5 OFFSET 10", []string{"processes"}},
	{"linux", "SELECT n FROM (SELECT name AS n, count(*) AS c FROM processes GROUP BY name) AS t WHERE t.c BETWEEN 2 AND 9", []string{"processes"}},
	{"linux", "SELECT name FROM processes WHERE cmdline = 'it''s; -- not /* a \"comment\" ?'", []string{"processes"}},
	{"linux", "SELECT name FROM processes WHERE name = 'Prüfung'", []string{"processes"}},
	{"linux", "SELECT start, end, offset FROM process_memory_map WHERE offset > 0", []string{"process_memory_map"}},
	{"linux", "SELECT following FROM systemd_units", []string{"systemd_units"}},
	{"linux", "SELECT pid FROM processes WHERE parent IS NOT DISTINCT FROM 1", []string{"processes"}},
	{"linux", "SELECT p.pid FROM processes p, (users u JOIN last l USING (username)) WHERE u.uid = p.uid", []string{"last", "processes", "users"}},
	{"windows", "SELECT name, status FROM services WHERE start_type = 'AUTO_START' AND status != 'RUNNING'", []string{"services"}},
	{"windows", "SELECT hotfix_id, installed_on FROM patches ORDER BY installed_on DESC LIMIT 20", []string{"patches"}},
	{"darwin", "SELECT name, bundle_short_version FROM apps WHERE bundle_identifier LIKE 'com.%' COLLATE NOCASE", []string{"apps"}},
	{"darwin", "SELECT rowid FROM quicklook_cache", []string{"quicklook_cache"}},
	{"darwin", "SELECT username, directory FROM users WHERE username = 'x'", []string{"users"}},
	{"darwin", "SELECT u.username, k.path, k.encrypted FROM users u JOIN user_ssh_keys k USING (uid)", []string{"user_ssh_keys", "users"}},
	{"windows", "SELECT groupname FROM groups WHERE gid = 544", []string{"groups"}},
	{"windows", "SELECT g.groupname FROM user_groups m JOIN groups g USING (gid) WHERE m.uid = 500", []string{"groups", "user_groups"}},
}

func TestCheckQuery_OrdinaryQueries(t *testing.T) {
	for _, tt := range ordinaryQueries {
		t.Run(tt.query, func(t *testing.T) {
			checked, err := CheckQuery(tt.platform, SafeTables(), tt.query)
			require.NoError(t, err)
			assert.Equal(t, tt.tables, checked.Tables())
			again, err := CheckQuery(tt.platform, checked.Tables(), checked.SQL())
			require.NoError(t, err, "the text of a checked query passes the check again")
			assert.Equal(t, checked, again)
		})
	}
}

func TestCheckQuery_HostFactQueries(t *testing.T) {
	for _, platform := range testPlatforms {
		for kind := range kindToQuery {
			query, _ := factQuery(platform, kind)
			checked, err := CheckQuery(platform, SafeTables(), query)
			require.NoError(t, err, "%s on %s", kind, platform)
			assert.NotContains(t, checked.SQL(), "\n")
		}
	}
}

func TestCheckQuery_ResultText(t *testing.T) {
	checked, err := CheckQuery("linux", []string{"PROCESSES"}, "Select\r\n\tcount(*),'a''b'\nFROM Processes\n WHERE parent>=1.50")
	require.NoError(t, err)
	assert.Equal(t, "Select count ( * ) , 'a''b' FROM Processes WHERE parent >= 1.50", checked.SQL())
	assert.Equal(t, []string{"processes"}, checked.Tables())
}

func TestCheckQuery_HostileQueries(t *testing.T) {
	long := strings.Repeat("a", 200)
	tests := []struct{ query, want string }{
		// Size and encoding.
		{"", "1 to 8192 bytes"},
		{" \n ", "must start with SELECT"},
		{"SELECT '" + strings.Repeat("a", maxQuerySize) + "' FROM uptime", "1 to 8192 bytes"},
		{"SELECT 1" + strings.Repeat(",1", 4000) + " FROM uptime", "more than 600 words"},
		{"SELECT " + strings.Repeat("-(", 28) + strings.Repeat("+", 4080) + "1" + strings.Repeat(")", 28) + " FROM uptime", "longer than 8192 bytes"},
		{"SELECT '\xff' FROM uptime", "not valid UTF-8"},
		// Signs and tokens.
		{"SELECT 1 FROM uptime;", "semicolon"},
		{"SELECT 1 FROM uptime; DROP TABLE x", "semicolon"},
		{"SELECT 1 FROM uptime -- x", "comments"},
		{"SELECT 1 /* x */ FROM uptime", "comments"},
		{`SELECT "days" FROM uptime`, "double quotes"},
		{"SELECT `days` FROM uptime", "backticks"},
		{"SELECT [days] FROM uptime", "square brackets"},
		{"SELECT days -> 'a' FROM uptime", "JSON operators"},
		{"SELECT days ->> 'a' FROM uptime", "JSON operators"},
		{"SELECT ? FROM uptime", "parameters"},
		{"SELECT :a FROM uptime", "parameters"},
		{"SELECT @a FROM uptime", "parameters"},
		{"SELECT $a FROM uptime", "parameters"},
		{"SELECT #1 FROM uptime", "character that is not allowed"},
		{"SELECT days & 1 FROM uptime", "character that is not allowed"},
		{"SELECT days | 1 FROM uptime", "character that is not allowed"},
		{"SELECT ~days FROM uptime", "character that is not allowed"},
		{"SELECT !days FROM uptime", "character that is not allowed"},
		{"SELECT 1 \\ 2 FROM uptime", "character that is not allowed"},
		{"SELECT 1 FROM uptime\x00", "character that is not allowed"},
		{"SELECT 1\x0b FROM uptime", "character that is not allowed"},
		{"SELECT 1\u00a0FROM uptime", "character that is not allowed"},
		{"SELECT ｄays FROM uptime", "character that is not allowed"},
		{"SELECT 1 << 20 FROM uptime", "cannot compile"},
		{"SELECT x'41' FROM uptime", "quote directly after a word"},
		{"SELECT 'a\n.shell id' FROM uptime", "control characters"},
		{"SELECT 'a\x00b' FROM uptime", "control characters"},
		{"SELECT 'a\u2028b' FROM uptime", "invisible characters"},
		{"SELECT 'a\u202eb' FROM uptime", "invisible characters"},
		{"SELECT 'a FROM uptime", "has no end"},
		{"SELECT 'a'' FROM uptime", "has no end"},
		{"SELECT 0x41 FROM uptime", "plain decimal numbers"},
		{"SELECT 1e9 FROM uptime", "plain decimal numbers"},
		{"SELECT 1.5e9 FROM uptime", "plain decimal numbers"},
		{"SELECT 1_000 FROM uptime", "plain decimal numbers"},
		{"SELECT 1.2.3 FROM uptime", "plain decimal numbers"},
		{"SELECT 1. FROM uptime", "digits after its decimal point"},
		{"SELECT .5 FROM uptime", "only a name without quotes may follow a dot"},
		{"SELECT uptime.'days' FROM uptime", "only a name without quotes may follow a dot"},
		// Statements and keywords.
		{"PRAGMA table_info(uptime)", "must start with SELECT"},
		{"EXPLAIN SELECT 1 FROM uptime", "must start with SELECT"},
		{"VALUES (1)", "must start with SELECT"},
		{".schema", "must start with SELECT"},
		{"(SELECT 1 FROM uptime)", "must start with SELECT"},
		{"'SELECT' FROM uptime", "must start with SELECT"},
		{"WITH a(x) AS (SELECT 1) SELECT * FROM uptime", "must start with SELECT"},
		{"SELECT * FROM (WITH RECURSIVE a(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM a) SELECT * FROM a), uptime", "word WITH is not allowed"},
		{"SELECT * FROM uptime NATURAL JOIN time", "word NATURAL is not allowed"},
		{"SELECT * FROM (VALUES (1)), uptime", "word VALUES is not allowed"},
		{"SELECT sum(days) OVER () FROM uptime", "word OVER is not allowed"},
		{"SELECT days FROM uptime WINDOW w AS ()", "word WINDOW is not allowed"},
		{"SELECT name FROM processes WHERE name REGEXP '(a+)+'", "word REGEXP is not allowed"},
		{"SELECT match FROM iptables", "word match is not allowed"},
		{"SELECT attach FROM apparmor_profiles", "word attach is not allowed"},
		{"SELECT current_timestamp FROM uptime", "word current_timestamp is not allowed"},
		{"SELECT days FROM uptime INDEXED BY x", "word INDEXED is not allowed"},
		{"SELECT days ISNULL FROM uptime", "word ISNULL is not allowed"},
		{"SELECT * FROM uptime RIGHT JOIN time", "word RIGHT is not allowed"},
		{"SELECT key FROM uptime", "word key is not allowed"},
		{"SELECT count(*) FILTER (WHERE days > 1) FROM uptime", "word FILTER is not allowed"},
		{"SELECT days AS like FROM uptime", "not allowed at this place"},
		{"SELECT days desc FROM uptime", "not allowed at this place"},
		{"SELECT days first FROM uptime", "not allowed at this place"},
		{"SELECT days end FROM uptime", "END has no CASE"},
		// Functions.
		{"SELECT printf('%1000000d', 1) FROM uptime", "function printf is not allowed"},
		{"SELECT hex(zeroblob(1000000)) FROM uptime", "function hex is not allowed"},
		{"SELECT Load_Extension('x') FROM uptime", "function Load_Extension is not allowed"},
		{"SELECT readfile ('/etc/shadow') FROM uptime", "function readfile is not allowed"},
		{"SELECT uptime(1) FROM uptime", "function uptime is not allowed"},
		{"SELECT like('a', 'b') FROM uptime", "word like is not allowed at this place"},
		{"SELECT left('abc', 1) FROM uptime", "bracket is not allowed after the word left"},
		// Tables that are not ours.
		{"SELECT 1", "at least one table"},
		{"SELECT 1 FROM (SELECT 2)", "at least one table"},
		{"SELECT * FROM sqlite_schema", "does not exist or was not reviewed"},
		{"SELECT * FROM uptime, sqlite_temp_master", "does not exist or was not reviewed"},
		{"SELECT sqlite_version() FROM uptime", "belongs to SQLite"},
		{"SELECT pragma_x FROM uptime", "belongs to SQLite"},
		{"SELECT * FROM pragma_table_info('uptime')", "table functions are not allowed"},
		{"SELECT * FROM pragma_database_list", "does not exist or was not reviewed"},
		{"SELECT * FROM uptime, json_each('[1,2]')", "table functions are not allowed"},
		{"SELECT * FROM uptime, json_tree", "does not exist or was not reviewed"},
		{"SELECT * FROM uptime, generate_series(1, 100)", "table functions are not allowed"},
		{"SELECT * FROM time(1)", "table functions are not allowed"},
		{"SELECT * FROM main.uptime", "database name before a table name"},
		{"SELECT * FROM temp.uptime", "database name before a table name"},
		{"SELECT main.uptime.days FROM uptime", "at most one dot"},
		{"SELECT * FROM 'uptime'", "table name in quotes"},
		{"SELECT * FROM time, 'file'", "table name in quotes"},
		{"SELECT * FROM time JOIN ('file')", "table name in quotes"},
		{"SELECT days FROM uptime WHERE days IN uptime", "IN must be followed by"},
		{"SELECT days FROM uptime WHERE 'a' IN file", "IN must be followed by"},
		{"SELECT days FROM uptime WHERE 'a' NOT IN 'file'", "IN must be followed by"},
		{"SELECT * FROM uptime,", "table name is missing"},
		{"SELECT * FROM 1", "table name is missing"},
		// Strings as names.
		{"SELECT days AS 'x' FROM uptime", "not allowed as a name or an alias"},
		{"SELECT days 'x' FROM uptime", "not allowed as a name or an alias"},
		{"SELECT uptime.days FROM uptime 'x'", "not allowed as a name or an alias"},
		{"SELECT 'uptime'.days FROM uptime", "not allowed as a name or an alias"},
		{"SELECT 'abs'(1) FROM uptime", "not allowed as a name or an alias"},
		{"SELECT days FROM uptime ORDER BY days COLLATE 'nocase'", "not allowed as a name or an alias"},
		{"SELECT 1 FROM uptime JOIN time USING ('days')", "not allowed as a column name"},
		{"SELECT 1 FROM uptime JOIN time USING (days, 'x')", "not allowed as a column name"},
		// SQLite calls the second path of a subquery "path:1".
		{"SELECT 1 FROM (SELECT * FROM npm_packages a, npm_packages b) JOIN (SELECT '/tmp' 'path:1') USING ('path:1')", "not allowed as a column name"},
		// Renaming a column that has no name in the query.
		{"SELECT * FROM (SELECT 1 AS a, 2 AS b, 3 AS c, 4 AS d, 5 AS e, 6 AS f, 7 AS g, 8 AS h UNION ALL SELECT * FROM npm_packages) WHERE g = '/tmp'", "SELECT * is not allowed together with UNION"},
		{"SELECT * FROM (SELECT 1 AS a UNION SELECT p.* FROM npm_packages p) WHERE a = '/tmp'", "SELECT * is not allowed together with UNION"},
		{"SELECT * FROM (SELECT 1 AS a INTERSECT SELECT ALL * FROM npm_packages) WHERE a = '/tmp'", "SELECT * is not allowed together with UNION"},
		{"SELECT * FROM (SELECT 1 AS a EXCEPT SELECT 1, * FROM npm_packages) WHERE a = '/tmp'", "SELECT * is not allowed together with UNION"},
		// Size of the work.
		{"SELECT 1 FROM time, time, time, time, time", "more than 4 tables"},
		{"SELECT 1 FROM time a WHERE 1 IN (SELECT 1 FROM time b, time c) AND 2 IN (SELECT 2 FROM time d, time e)", "more than 4 tables"},
		{"SELECT " + strings.Repeat("(", 40) + "1" + strings.Repeat(")", 40) + " FROM uptime", "more than 30 nested brackets"},
		{"SELECT days FROM uptime WHERE days IN (0" + strings.Repeat(",1", 700) + ")", "more than 600 words"},
		{"SELECT (1 FROM uptime", "bracket is not closed"},
		{"SELECT 1) FROM uptime", "no opening bracket"},
		{"SELECT c+c+c+c+c+c+c+c+c+c FROM (SELECT b+b+b+b+b+b+b+b+b+b AS c FROM (SELECT a+a+a+a+a+a+a+a+a+a AS b FROM (SELECT days+days+days+days+days+days AS a FROM uptime)))", "repeats too many expressions"},
		{"SELECT " + strings.Repeat("days+", 99) + "1 AS x FROM uptime ORDER BY " + strings.Repeat("x,", 99) + "1", "repeats too many expressions"},
		{"SELECT days IS DISTINCT FROM " + strings.Repeat("days+", 99) + "1 x FROM uptime ORDER BY " + strings.Repeat("x,", 99) + "1", "repeats too many expressions"},
		{"SELECT x." + strings.Join(slices.Repeat([]string{"y"}, 99), "+x.") + " FROM (SELECT " + strings.Repeat("days+", 99) + "1 AS y FROM uptime) x", "repeats too many expressions"},
		{"SELECT " + strings.Repeat("*,", 99) + "1 FROM (SELECT " + strings.Repeat("days+", 99) + "1 FROM uptime)", "repeats too many expressions"},
		{"SELECT *, *, *, *, * FROM (time JOIN (SELECT *, *, *, *, * FROM (SELECT " + strings.Repeat("days+", 99) + "1 FROM uptime)))", "repeats too many expressions"},
		// Errors of the compiler.
		{"SELECT nothing_here FROM uptime", "no column nothing_here"},
		{"SELECT rowid FROM uptime", "no column rowid"},
		{"SELECT oid FROM processes", "no column oid"},
		{"SELECT pid FROM processes a, processes b", "more than one table has a column pid"},
		{"SELECT days FROM uptime ORDER BY days COLLATE version", "no collation version"},
		{"SELECT days FROM uptime WHERE", "cannot compile"},
		{"SELECT FROM uptime", "syntax error near FROM"},
		{"SELECT " + long + " FROM uptime", "no column " + long[:maxShown] + " on"},
	}
	for _, tt := range tests {
		t.Run(tt.query[:min(len(tt.query), 60)], func(t *testing.T) {
			text := requireRefused(t, "linux", SafeTables(), tt.query)
			assert.Contains(t, text, tt.want)
			assert.NotContains(t, text, long[:maxShown+1], "a word in an error is cut")
			assert.NotContains(t, text, "\n")
			if len(tt.query) > 20 {
				assert.NotContains(t, text, tt.query, "the error must not repeat the query")
			}
		})
	}
}

func TestCheckQuery_ErrorsDoNotRepeatText(t *testing.T) {
	for _, query := range []string{
		"SELECT days FROM uptime 'topsecret'",
		"SELECT days FROM uptime WHERE days = 'topsecret' 5",
		"SELECT days FROM uptime WHERE days = 'topsecret' AND",
		"SELECT nope FROM uptime WHERE days = 'topsecret'",
		"SELECT days || 'topsecret' FROM uptime GROUP HAVING",
	} {
		assert.NotContains(t, requireRefused(t, "linux", SafeTables(), query), "topsecret")
	}
}

func TestCheckQuery_Platforms(t *testing.T) {
	assert.Contains(t, requireRefused(t, "plan9", SafeTables(), "SELECT 1 FROM uptime"), "not supported on this platform")
	assert.Contains(t, requireRefused(t, "", SafeTables(), "SELECT 1 FROM uptime"), "not supported on this platform")
	assert.Contains(t, requireRefused(t, "linux", SafeTables(), "SELECT 1 FROM services"), "services does not exist on linux")
	assert.Contains(t, requireRefused(t, "linux", SafeTables(), "SELECT elevated_token FROM processes"), "no column elevated_token on this platform")
	_, err := CheckQuery("windows", SafeTables(), "SELECT elevated_token FROM processes")
	assert.NoError(t, err)
}

func TestCheckQuery_KeepsThePlatform(t *testing.T) {
	q, err := CheckQuery("windows", SafeTables(), "SELECT elevated_token FROM processes")
	require.NoError(t, err)
	assert.Equal(t, "windows", q.Platform())
}

// eachSafeTable runs f for each safe table on each platform it exists on.
func eachSafeTable(t *testing.T, f func(t *testing.T, platform, table string)) {
	t.Helper()
	for _, platform := range testPlatforms {
		tables := TablesForPlatform(platform)
		require.NotEmpty(t, tables)
		for _, table := range tables {
			f(t, platform, table)
		}
	}
}

func TestCheckQuery_EverySafeTablePasses(t *testing.T) {
	safe := SafeTables()
	eachSafeTable(t, func(t *testing.T, platform, table string) {
		columns := "*"
		if review, _ := ReviewOf(platform, table); len(review.NoRead) > 0 {
			columns = "count(*)"
		}
		checked, err := CheckQuery(platform, safe, "SELECT "+columns+" FROM "+table)
		require.NoError(t, err, "%s on %s", table, platform)
		assert.Equal(t, []string{table}, checked.Tables())
	})
}

// acceptedSteering pins the steering columns that a query may name. It is a
// second copy of the Accepted lists in tables.go on purpose: whoever accepts a
// column has to say so twice. Each one must only pick rows of what the table
// reads anyway, never name a file, a folder, a host or a namespace to read.
var acceptedSteering = []string{
	"asl.time", "asl.time_nano_sec", "asl.host", "asl.sender", "asl.facility", "asl.pid", "asl.gid", "asl.uid",
	"asl.level", "asl.message", "asl.ref_pid", "asl.ref_proc",
	"docker_container_fs_changes.id", "docker_container_ports.id", "docker_container_processes.id",
	"docker_container_stats.id", "firefox_addons.uid",
	"process_open_handles.pid", "process_open_sockets.pid",
	"routes.type", "user_ssh_keys.uid", "vscode_extensions.uid",
	"running_apps.is_active",
	"smc_keys.key",
	"unified_log.timestamp", "unified_log.storage", "unified_log.message", "unified_log.activity",
	"unified_log.process", "unified_log.pid", "unified_log.sender", "unified_log.tid", "unified_log.category",
	"unified_log.subsystem", "unified_log.level",
	"users.username",
	"wifi_networks.last_connected", "wifi_networks.passpoint", "wifi_networks.roaming", "wifi_networks.auto_login",
	"wifi_networks.disabled",
	"windows_security_center.antispyware",
	// Risky tables: the reason of the table covers what these columns do.
	"augeas.path", "augeas.node", "authorized_keys.uid",
	"chrome_extensions.key", "chrome_extensions.manifest_json", "chrome_extensions.optional_permissions_json",
	"chrome_extensions.permissions_json",
	"device_file.device", "device_file.partition", "device_file.path",
	"device_hash.device", "device_hash.partition", "device_hash.inode", "device_partitions.device",
	"extended_attributes.path", "extended_attributes.directory", "file.path", "file.directory",
	"hash.path", "hash.directory", "keychain_items.path",
	"magic.path", "magic.magic_db_files",
	"mdls.path", "mdls.valuetype", "nvram.name", "package_bom.path", "plist.path",
	"registry.key", "shell_history.uid", "signature.path", "signature.hash_resources", "signature.hash_executable",
	"ssh_configs.uid", "system_controls.oid", "system_controls.subsystem", "system_profiler.data_type",
	"yara_file.path", "yara_file.sig_group", "yara_file.sigrule",
	"yara_process.pid", "yara_process.sig_group", "yara_process.sigrule",
}

// unmarkedSteering pins the NoName columns that the schema does not mark as
// steering, so that none of them gets lost.
var unmarkedSteering = []string{
	"ai_agent_skills.directory", "apps.path", "deb_package_files.package",
	"lxd_images.id", "lxd_instances.name", "ycloud_instance_metadata.metadata_endpoint",
	"homebrew_packages.path", "launchd.path", "npm_packages.directory", "npm_packages.path", "python_packages.directory",
	"preferences.domain",
}

func TestReviewedColumnsArePinned(t *testing.T) {
	schema := testSchema(t)
	var accepted, unmarked []string
	for table, review := range tableReviews {
		for _, c := range review.Accepted {
			accepted = append(accepted, table+"."+c)
		}
		for _, c := range schema[table].Columns {
			if !c.Steering && slices.Contains(review.NoName, c.Name) {
				unmarked = append(unmarked, table+"."+c.Name)
			}
		}
	}
	assert.ElementsMatch(t, acceptedSteering, accepted)
	assert.ElementsMatch(t, unmarkedSteering, unmarked)
	var stricter []string
	for platform, reviews := range platformReviews {
		for table, review := range reviews {
			if review.Verdict != VerdictSafe {
				stricter = append(stricter, platform+"."+table+" "+verdictNames[review.Verdict])
				continue
			}
			for _, c := range review.NoRead {
				stricter = append(stricter, platform+"."+table+"."+c)
			}
		}
	}
	assert.ElementsMatch(t, []string{
		"linux.groups risky", "linux.user_groups risky",
		"windows.ai_agent_skills risky", "windows.certificates risky", "windows.firefox_addons risky",
		"windows.jetbrains_plugins risky", "windows.npm_packages risky",
		"windows.processes.path", "windows.processes.on_disk",
		"windows.python_packages risky", "windows.ssh_configs risky", "windows.startup_items risky", "windows.user_ssh_keys risky", "windows.vscode_extensions risky",
		"windows.device_file closed", "windows.device_hash closed", "windows.device_partitions closed", "windows.file closed",
		"windows.hash closed", "windows.yara_file closed", "windows.yara_process closed",
	}, stricter)
	// A user name of the query reaches the directory server only through these two.
	assert.Contains(t, tableReviews["users"].NoName, "include_remote")
	assert.Equal(t, VerdictClosed, tableReviews["shadow"].Verdict)
}

// refusedColumns returns the columns of a table that no query may name, from
// the schema and the pinned lists and not from the review.
func refusedColumns(table string, schema schemaTable) []string {
	columns := []string{"pid_with_namespace", "mount_namespace_id"}
	for _, c := range schema.Columns {
		name := table + "." + c.Name
		if (c.Steering && !slices.Contains(acceptedSteering, name)) || slices.Contains(unmarkedSteering, name) {
			columns = append(append(columns, c.Name), c.Aliases...)
		}
	}
	slices.Sort(columns)
	return slices.Compact(columns)
}

func TestCheckQuery_SteeringColumnsCannotBeNamed(t *testing.T) {
	schema, safe := testSchema(t), SafeTables()
	eachSafeTable(t, func(t *testing.T, platform, table string) {
		columns := refusedColumns(table, schema[table])
		for _, c := range columns {
			for _, query := range []string{
				fmt.Sprintf("SELECT %s FROM %s", c, table),
				fmt.Sprintf("SELECT * FROM %s WHERE %s = 1", table, strings.ToUpper(c)),
				fmt.Sprintf("SELECT * FROM %s AS t WHERE t.%s LIKE 'x%%'", table, c),
				fmt.Sprintf("SELECT 1 AS %s FROM %s", c, table),
				fmt.Sprintf("SELECT 1 %s FROM %s", c, table),
				fmt.Sprintf("SELECT 1 FROM %s AS %s", table, c),
				fmt.Sprintf("SELECT '%s' FROM %s", c, table),
				fmt.Sprintf("SELECT 1 '%s' FROM %s", strings.ToUpper(c), table),
				fmt.Sprintf("SELECT 1 FROM %s JOIN (SELECT 1 AS %s) USING (%s)", table, c, c),
				fmt.Sprintf("SELECT 1 FROM (SELECT * FROM %s) WHERE %s = 1", table, c),
				fmt.Sprintf("SELECT 1 FROM time WHERE EXISTS (SELECT %s FROM %s)", c, table),
				fmt.Sprintf("SELECT 1 FROM %s ORDER BY %s", table, c),
			} {
				text := requireRefused(t, platform, safe, query)
				assert.Contains(t, text, "changes what the table reads", query)
			}
		}
	})
}

// On Windows osquery opens the program file of a process, which can lie on another
// machine, when a query reads one of these columns. No way to read them may pass.
func TestCheckQuery_NoReadColumns(t *testing.T) {
	safe := SafeTables()
	for _, c := range []string{"path", "on_disk"} {
		for _, query := range []string{
			"SELECT " + c + " FROM processes",
			"SELECT p." + strings.ToUpper(c) + " FROM processes AS p",
			"SELECT " + c + " AS x FROM processes",
			"SELECT 1 AS " + c + " FROM processes",
			"SELECT name FROM processes WHERE " + c + " IS NOT NULL",
			"SELECT name FROM processes ORDER BY " + c,
			"SELECT count(" + c + ") FROM processes",
			"SELECT max(length(" + c + ")) FROM processes GROUP BY name",
			"SELECT name FROM processes JOIN services USING (" + c + ")",
		} {
			assert.Contains(t, requireRefused(t, "windows", safe, query), "changes what the table reads", query)
		}
	}
	for _, query := range []string{
		"SELECT * FROM processes",
		"SELECT p.* FROM processes p",
		"SELECT DISTINCT * FROM processes",
		"SELECT ALL * FROM processes",
		"SELECT pid, * FROM processes",
		"SELECT u.* FROM users u JOIN processes p USING (uid)",
		"SELECT pid FROM (SELECT * FROM processes)",
		"SELECT count(*) FROM (SELECT * FROM processes)",
		"SELECT 1 FROM uptime WHERE EXISTS (SELECT * FROM processes)",
		"SELECT 1 AS a, * FROM uptime, processes",
	} {
		assert.Contains(t, requireRefused(t, "windows", safe, query), "SELECT * is not allowed", query)
	}
	requireRefused(t, "windows", safe, "SELECT name FROM processes NATURAL JOIN services")
	for _, query := range []string{
		"SELECT count(*) FROM processes",
		"SELECT pid, name, cmdline, uid, resident_size FROM processes",
		"SELECT * FROM services",
	} {
		_, err := CheckQuery("windows", safe, query)
		assert.NoError(t, err, query)
	}
	_, err := CheckQuery("linux", safe, "SELECT * FROM processes WHERE on_disk = 0")
	assert.NoError(t, err)
}

// The two global bans must hold when the table review says nothing about them.
func TestGlobalBansDoNotDependOnTheReview(t *testing.T) {
	for table, review := range tableReviews {
		for column := range bannedColumns {
			assert.NotContains(t, review.NoName, column, table)
		}
	}
	assert.Equal(t, map[string]bool{"pid_with_namespace": true, "mount_namespace_id": true}, bannedColumns)
}

// The NoName columns of one table stay free in a query over other tables.
func TestCheckQuery_NoNameIsPerTable(t *testing.T) {
	_, err := CheckQuery("linux", SafeTables(), "SELECT directory FROM users")
	assert.NoError(t, err)
	requireRefused(t, "linux", SafeTables(), "SELECT u.directory FROM users u, npm_packages")
}

func TestNoNameColumnsIncludesAliases(t *testing.T) {
	table := schemaTable{Columns: []schemaColumn{{Name: "Path", Aliases: []string{"Old_Path"}}, {Name: "x", Aliases: []string{"y"}}}}
	assert.Equal(t, []string{"path", "old_path"}, withAliases(table, []string{"Path"}))
}

// No safe table has a NoName column with an alias today, so CheckQuery itself
// cannot show this. The test runs the same steps over a table that has one.
func TestCheckRules_RefusesTheAliasOfANoNameColumn(t *testing.T) {
	tables := map[string]schemaTable{"certificates": {Columns: []schemaColumn{
		{Name: "path", Aliases: []string{"Old_Path"}}, {Name: "sha1", Aliases: []string{"fingerprint"}},
	}}}
	rules := func(query string) error {
		tokens, err := readQuery(query)
		require.NoError(t, err)
		shape, err := readShape(tokens)
		require.NoError(t, err)
		return checkRules(tokens, shape, namesOf(tables, "linux"))
	}
	for _, query := range []string{
		"SELECT old_path FROM certificates",
		"SELECT 1 AS old_path FROM certificates",
		"SELECT 1 FROM certificates AS c WHERE c.OLD_PATH = '/x'",
		"SELECT 1 FROM certificates WHERE 'old_path' = '/x'",
	} {
		err := rules(query)
		require.ErrorIs(t, err, ErrQueryRefused, query)
		assert.Contains(t, err.Error(), "changes what the table reads", query)
	}
	assert.NoError(t, rules("SELECT fingerprint FROM certificates"))
}

// hiddenPlaces puts a table at each place where a query can read one.
var hiddenPlaces = []string{
	"SELECT * FROM %s",
	"SELECT * FROM uptime, %s",
	"SELECT 1 FROM uptime JOIN %s ON 1",
	"SELECT 1 FROM uptime LEFT JOIN %s AS time ON 1",
	"SELECT 1 FROM uptime JOIN (time CROSS JOIN %s)",
	"SELECT (SELECT count(*) FROM %s) FROM uptime",
	"SELECT 1 FROM (SELECT * FROM %s), uptime",
	"SELECT 1 FROM uptime WHERE EXISTS (SELECT 1 FROM %s)",
	"SELECT 1 FROM uptime WHERE days IN (SELECT 1 FROM %s)",
	"SELECT 1 FROM uptime UNION ALL SELECT 1 FROM %s",
	"SELECT 1 FROM uptime EXCEPT SELECT 1 FROM %s",
	"SELECT 1 FROM uptime ORDER BY (SELECT 1 FROM %s)",
	"SELECT 1 FROM uptime LIMIT (SELECT 1 FROM %s)",
	"SELECT CASE WHEN days THEN (SELECT 1 FROM %s) END FROM uptime",
}

func requireHiddenRefused(t *testing.T, platform string, allowed []string, table, want string) {
	t.Helper()
	for _, place := range hiddenPlaces {
		for _, name := range []string{table, strings.ToUpper(table)} {
			text := requireRefused(t, platform, allowed, fmt.Sprintf(place, name))
			assert.Contains(t, text, want)
		}
		text := requireRefused(t, platform, allowed, fmt.Sprintf(place, "'"+table+"'"))
		assert.Contains(t, text, "table name in quotes")
	}
}

// closedTables pins by name which tables the general list closes.
var closedTables = strings.Fields(`
	apparmor_events authenticode bpf_process_events bpf_socket_events carves chocolatey_packages curl
	curl_certificate disk_events dns_lookup_events es_process_events es_process_file_events example file_events
	hardware_events lxd_instance_config lxd_instance_devices mdfind ntfs_acl_permissions ntfs_journal_events osquery_events osquery_extensions osquery_flags
	osquery_packs osquery_registry osquery_schedule powershell_events process_etw_events process_events
	process_file_events prometheus_metrics seccomp_events selinux_events shadow socket_events
	syslog_events user_events user_interaction_events windows_crashes windows_eventlog windows_events windows_search yara_events`)

// Every table that is not safe is refused to a caller who allows everything,
// with its verdict and reason. A closed one stays refused when it is opened.
func TestCheckQuery_ClosedAndRiskyTables(t *testing.T) {
	schema := testSchema(t)
	allowed := slices.Sorted(maps.Keys(schema))
	var closed []string
	for table, general := range tableReviews {
		if general.Verdict == VerdictClosed {
			closed = append(closed, table)
		}
		for _, platform := range schema[table].Platforms {
			review, ok := ReviewOf(platform, table)
			require.True(t, ok)
			switch review.Verdict {
			case VerdictSafe:
				continue
			case VerdictClosed:
				requireHiddenRefused(t, platform, allowed, table, "the table "+table+" is closed: "+review.Reason)
				_, err := CheckQuery(platform, allowed, "SELECT count(*) FROM "+table, allowed...)
				require.ErrorIs(t, err, ErrQueryRefused, "%s on %s", table, platform)
				assert.Contains(t, err.Error(), "is closed")
			case VerdictRisky:
				requireHiddenRefused(t, platform, allowed, table,
					"the table "+table+" is risky and was not opened for your query set: "+review.Reason)
				checked, err := CheckQuery(platform, allowed, "SELECT count(*) FROM "+table, strings.ToUpper(table))
				require.NoError(t, err, "%s on %s", table, platform)
				assert.Equal(t, []string{table}, checked.RiskyTables())
				_, err = CheckQuery(platform, nil, "SELECT count(*) FROM "+table, table)
				require.ErrorIs(t, err, ErrQueryRefused, "opened but not in the set: %s", table)
				assert.Contains(t, err.Error(), "not in your set of tables")
			}
			assert.NotContains(t, TablesForPlatform(platform), table)
		}
	}
	assert.ElementsMatch(t, closedTables, closed)
}

func TestCheckQuery_RiskyTablesOfAQuery(t *testing.T) {
	allowed := []string{"uptime", "file", "hash", "startup_items"}
	checked, err := CheckQuery("linux", allowed, "SELECT 1 FROM uptime, hash, file, startup_items", "hash", "file")
	require.NoError(t, err)
	assert.Equal(t, []string{"file", "hash"}, checked.RiskyTables())
	_, err = CheckQuery("linux", allowed, "SELECT 1 FROM uptime, hash, file", "file")
	require.ErrorIs(t, err, ErrQueryRefused, "one of two is not opened")
	assert.Contains(t, err.Error(), "the table hash is risky and was not opened")
	_, err = CheckQuery("linux", []string{"uptime"}, "SELECT 1 FROM file")
	require.ErrorIs(t, err, ErrQueryRefused)
	assert.Contains(t, err.Error(), tableReviews["file"].Reason, "the reason comes before the set")
	checked, err = CheckQuery("linux", allowed, "SELECT 1 FROM uptime, startup_items", "startup_items")
	require.NoError(t, err)
	assert.Nil(t, checked.RiskyTables(), "startup_items is safe on linux")
}

// The columns that steer what a table reads stay out of reach when a person opened it.
func TestCheckQuery_RiskyTablesKeepTheirColumnRules(t *testing.T) {
	for _, tt := range []struct{ platform, table, column string }{
		{"linux", "yara_file", "sigurl"}, {"linux", "yara_process", "sigurl"}, {"darwin", "yara_process", "sigfile"},
		{"darwin", "yara_file", "sigfile"}, {"linux", "lxd_instances", "name"}, {"linux", "lxd_images", "id"},
		{"linux", "ycloud_instance_metadata", "metadata_endpoint"}, {"windows", "ycloud_instance_metadata", "metadata_endpoint"},
		{"darwin", "preferences", "username"}, {"darwin", "preferences", "domain"},
		{"windows", "certificates", "path"}, {"windows", "npm_packages", "directory"},
		{"windows", "python_packages", "directory"}, {"windows", "ai_agent_skills", "directory"},
	} {
		query := fmt.Sprintf("SELECT 1 FROM %s WHERE %s = 'x'", tt.table, tt.column)
		_, err := CheckQuery(tt.platform, []string{tt.table}, query, tt.table)
		require.ErrorIs(t, err, ErrQueryRefused, query)
		assert.Contains(t, err.Error(), "changes what the table reads", query)
	}
}

// osquery puts the pid of this table into a path, as it does for processes.
func TestCheckQuery_ProcessEnvsTakesOnlyNumbers(t *testing.T) {
	allowed := []string{"process_envs", "processes"}
	for _, platform := range []string{"darwin", "linux"} {
		for _, query := range []string{
			"SELECT key FROM process_envs WHERE pid = '../../net/x'",
			"SELECT key FROM process_envs WHERE pid IN ('../../net/x')",
			"SELECT e.key FROM processes p JOIN process_envs e ON e.pid = p.cmdline",
		} {
			_, err := CheckQuery(platform, allowed, query, "process_envs")
			require.ErrorIs(t, err, ErrQueryRefused, query)
			assert.Contains(t, err.Error(), "the column pid may only stand alone", query)
		}
		for _, query := range []string{
			"SELECT key, value FROM process_envs WHERE pid = 1",
			"SELECT p.name, e.key FROM processes p JOIN process_envs e ON e.pid = p.pid",
		} {
			_, err := CheckQuery(platform, allowed, query, "process_envs")
			assert.NoError(t, err, query)
		}
	}
}

func TestCheckQuery_RiskyOnOnePlatformOnly(t *testing.T) {
	allowed := []string{"startup_items"}
	_, err := CheckQuery("linux", allowed, "SELECT 1 FROM startup_items")
	require.NoError(t, err)
	_, err = CheckQuery("windows", allowed, "SELECT 1 FROM startup_items")
	require.ErrorIs(t, err, ErrQueryRefused)
	assert.Contains(t, err.Error(), "the table startup_items is risky and was not opened for your query set: "+reasonUserPath)
}

func TestCheckQuery_RemovedEntryIsRefused(t *testing.T) {
	review := tableReviews["uptime"]
	delete(tableReviews, "uptime")
	defer func() { tableReviews["uptime"] = review }()
	_, err := CheckQuery("linux", []string{"uptime"}, "SELECT days FROM uptime", "uptime")
	require.ErrorIs(t, err, ErrQueryRefused)
	assert.Contains(t, err.Error(), "does not exist or was not reviewed")
}

// A subquery can be compiled twice for each level around it, so this shape once
// needed 2.4 GB with 20 levels. The refusal must come from the tokens alone:
// nothing can stop SQLite when it has started.
func TestReadShape_BoundsTheSelects(t *testing.T) {
	const deep, many = "more than 4 SELECTs inside each other", "more than 8 SELECTs"
	refused := func(query, want string) {
		t.Helper()
		tokens, err := readQuery(query)
		require.NoError(t, err)
		_, err = readShape(tokens)
		require.ErrorIs(t, err, ErrQueryRefused)
		require.Contains(t, err.Error(), want)
		require.Contains(t, requireRefused(t, "linux", SafeTables(), query), want)
	}
	for _, wrap := range []string{
		"SELECT 1 FROM (SELECT 1) WHERE (%s)",
		"SELECT 1 FROM (SELECT 1) WHERE 1 IN (%s)",
		"SELECT 1 FROM (SELECT 1) WHERE EXISTS (%s)",
		"SELECT 1 FROM (SELECT 1), (SELECT 1) WHERE (%s)",
		"SELECT 1 FROM (SELECT 1) WHERE (%s) BETWEEN 0 AND 2",
		"SELECT (%s) FROM (SELECT 1)",
		"SELECT * FROM (%s)",
	} {
		query := "SELECT 1 FROM uptime"
		for level := 2; level <= 22; level++ {
			query = fmt.Sprintf(wrap, query)
			if level > maxSelectDepth {
				refused(query, "SELECTs")
			}
		}
	}
	refused("SELECT 1 FROM (SELECT 1 FROM (SELECT 1 FROM (SELECT 1 FROM (SELECT 1 FROM uptime))))", deep)
	refused("SELECT 1 FROM uptime"+strings.Repeat(" UNION ALL SELECT 1", 8), many)
	refused("SELECT 1 FROM uptime"+strings.Repeat(", (SELECT 1)", 8), many)
	for _, query := range []string{
		"SELECT 1 FROM (SELECT 1 FROM (SELECT 1 FROM (SELECT 1 FROM uptime)))",
		"SELECT 1 FROM uptime" + strings.Repeat(" UNION ALL SELECT 1", 7),
	} {
		_, err := CheckQuery("linux", SafeTables(), query)
		assert.NoError(t, err)
	}
	// Other ways to repeat a SELECT are closed as a whole.
	for _, query := range []string{
		"WITH a AS (SELECT 1 FROM uptime) SELECT 1 FROM a, a",
		"SELECT 1 FROM uptime WHERE 1 IN (VALUES (1))",
	} {
		requireRefused(t, "linux", SafeTables(), query)
	}
}

func TestCheckQuery_UnreviewedTable(t *testing.T) {
	allowed := append(SafeTables(), "ghost")
	requireHiddenRefused(t, "linux", allowed, "ghost", "the table ghost does not exist or was not reviewed")
	// Aliases that osquery accepts for reviewed tables are not reviewed names.
	requireHiddenRefused(t, "linux", append(allowed, "hosts"), "hosts", "does not exist or was not reviewed")
}

func TestCheckQuery_TableOutsideTheSet(t *testing.T) {
	requireHiddenRefused(t, "linux", []string{"uptime", "time"}, "processes", "the table processes is not in your set of tables")
	for _, allowed := range [][]string{nil, {}} {
		text := requireRefused(t, "linux", allowed, "SELECT days FROM uptime")
		assert.Contains(t, text, "the table uptime is not in your set of tables")
	}
}

// openedTables is the last wall. These programs pass no earlier rule, so the
// test compiles them directly.
func TestCompileQuery_RefusesOtherSources(t *testing.T) {
	tables := map[string]schemaTable{"uptime": testSchema(t)["uptime"]}
	for query, want := range map[string]string{
		"SELECT * FROM sqlite_schema":                                    "not an allowed table",
		"SELECT * FROM sqlite_temp_schema":                               "", // either wall may refuse it
		"SELECT * FROM uptime, json_each('[1]')":                         "virtual table",
		"SELECT * FROM pragma_table_info('uptime')":                      "virtual table",
		"SELECT ? FROM uptime":                                           "",
		"SELECT 1":                                                       "at least one table",
		"DELETE FROM uptime":                                             "",
		"SELECT 1 FROM uptime a, uptime b, uptime c, uptime d, uptime e": "more than 4 tables",
	} {
		_, err := compileQuery(context.Background(), "linux", query, tables)
		require.Error(t, err, query)
		assert.Contains(t, err.Error(), want, query)
	}
	opened, err := compileQuery(context.Background(), "linux", "SELECT * FROM uptime a, uptime b", tables)
	require.NoError(t, err)
	assert.Equal(t, []string{"uptime", "uptime"}, opened)
}

func TestOpenedTables_RefusesUnknownPrograms(t *testing.T) {
	roots := map[int64]string{2: "uptime"}
	good := instruction{opcode: "OpenRead", p2: 2}
	for name, in := range map[string]instruction{
		"schema table":      {opcode: "OpenRead", p2: 1},
		"temp database":     {opcode: "OpenRead", p2: 2, p3: 1},
		"page in register":  {opcode: "OpenRead", p2: 2, p5: p2IsRegister},
		"write cursor":      {opcode: "OpenWrite", p2: 2},
		"index":             {opcode: "ReopenIdx", p2: 2},
		"virtual table":     {opcode: "VOpen"},
		"write transaction": {opcode: "Transaction", p2: 1},
		"other database":    {opcode: "Transaction", p1: 1},
	} {
		_, err := openedTables([]instruction{good, in}, roots)
		require.ErrorIs(t, err, ErrQueryRefused, name)
	}
}

// The keyword list must be the one of the linked SQLite, or a new keyword would
// pass as a plain name. SQLite stores the columns of CREATE TABLE AS in quotes
// only when the name is a keyword, so each word is checked by SQLite itself.
// With the right number of words the list is then complete.
func TestSQLiteKeywordsAreComplete(t *testing.T) {
	db, err := sqlitefile.Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	isKeyword := func(word string) bool {
		_, err := db.Exec(`CREATE TABLE probe AS SELECT 1 AS "` + word + `"`)
		require.NoError(t, err, word)
		var schema string
		require.NoError(t, db.QueryRow(`SELECT sql FROM sqlite_schema WHERE name = 'probe'`).Scan(&schema))
		_, err = db.Exec(`DROP TABLE probe`)
		require.NoError(t, err)
		return strings.Contains(schema, `"`+word+`"`)
	}
	require.False(t, isKeyword("processes"), "the probe must tell a plain name from a keyword")
	for word := range sqliteKeywords {
		assert.True(t, isKeyword(word), word)
	}
	assert.EqualValues(t, sqlite3.Xsqlite3_keyword_count(nil), len(sqliteKeywords))

	for _, words := range []map[string]bool{allowedKeywords, neverKeywords, parenKeywords, textAfter} {
		for word := range words {
			assert.True(t, sqliteKeywords[word], word)
		}
	}
	for word := range neverKeywords {
		assert.False(t, allowedKeywords[word], word)
	}
}

// Each allowed keyword that SQLite also accepts as an alias must have a rule in
// keywordPlaces. Without one, checkCost could miss an alias.
func TestKeywordPlacesAreComplete(t *testing.T) {
	db, err := sqlitefile.Open(":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	for word := range allowedKeywords {
		for _, query := range []string{"SELECT 1 AS " + word, "SELECT 1 " + word, "SELECT " + word + " FROM (SELECT 1 AS " + word + ")"} {
			rows, err := db.Query(query)
			if err != nil || word == "null" {
				continue
			}
			require.NoError(t, rows.Close())
			_, limited := keywordPlaces[word]
			assert.True(t, limited || word == "end", "SQLite reads the keyword %s as a name: %s", word, query)
		}
	}
}

func TestCheckQuery_LongOrdinaryQueries(t *testing.T) {
	for _, query := range []string{
		"SELECT 1 FROM uptime WHERE days IN (0" + strings.Repeat(", 1", 500) + ")",
		"SELECT name FROM processes WHERE " + strings.Repeat("name LIKE '%a%' OR ", 100) + "name LIKE 'b'",
		"SELECT * FROM (SELECT * FROM (SELECT * FROM (SELECT * FROM processes)))",
		"SELECT lower(name) AS name FROM (SELECT trim(name) AS name FROM (SELECT upper(name) AS name FROM processes)) WHERE name <> '' ORDER BY name",
	} {
		_, err := CheckQuery("linux", SafeTables(), query)
		assert.NoError(t, err, query)
	}
}

func BenchmarkCheckQuery(b *testing.B) {
	safe := SafeTables()
	for name, query := range map[string]string{
		"one table":  "SELECT name FROM processes LIMIT 10",
		"join":       "SELECT p.name, l.port FROM listening_ports l JOIN processes p ON p.pid = l.pid WHERE l.port < 1024",
		"four joins": "SELECT count(*) FROM processes p, users u, groups g, listening_ports l WHERE p.uid = u.uid AND u.gid = g.gid AND l.pid = p.pid",
		"refused":    "SELECT * FROM file",
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				_, _ = CheckQuery("linux", safe, query) // both outcomes are timed
			}
		})
	}
}

// A check whose time ends says nothing about the query, whether the query is good or not.
func TestCompileQuery_WithoutTimeIsNoRefusal(t *testing.T) {
	tables := map[string]schemaTable{"uptime": testSchema(t)["uptime"]}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, query := range []string{"SELECT days FROM uptime", "SELECT nothing FROM uptime"} {
		_, err := compileQuery(ctx, "linux", query, tables)
		require.ErrorIs(t, err, ErrCheckFailed, query)
		require.NotErrorIs(t, err, ErrQueryRefused, query)
	}
	db, err := openEmptyTables(context.Background(), "linux", tables)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	_, err = explainInTime(ctx, db, "SELECT days FROM uptime")
	require.ErrorIs(t, err, ErrCheckFailed)
}
