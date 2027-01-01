// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"database/sql"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"modernc.org/sqlite/vtab"

	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// probe is a virtual table with the columns of an osquery table. It takes every
// equality that SQLite offers, as osquery does, and keeps the values it gets for pid.
type probe struct {
	columns []schemaColumn
	handed  *[]any
}

func (p *probe) Create(ctx vtab.Context, _ []string) (vtab.Table, error) {
	return p, ctx.Declare(createStatement("x", p.columns))
}
func (p *probe) Connect(ctx vtab.Context, args []string) (vtab.Table, error) {
	return p.Create(ctx, args)
}
func (p *probe) Disconnect() error          { return nil }
func (p *probe) Destroy() error             { return nil }
func (p *probe) Open() (vtab.Cursor, error) { return &probeCursor{probe: p}, nil }
func (p *probe) isPID(column int) bool      { return column >= 0 && p.columns[column].Name == "pid" }
func (p *probe) BestIndex(info *vtab.IndexInfo) error {
	next := 0
	for i := range info.Constraints {
		c := &info.Constraints[i]
		c.ArgIndex = -1
		if c.Usable && p.isPID(c.Column) && (c.Op == vtab.OpEQ || c.Op == vtab.OpIS) {
			c.ArgIndex = next
			next++
		}
	}
	info.EstimatedCost = 1000 / float64(1+next)
	return nil
}

// probeCursor has two rows. A text column holds a path.
type probeCursor struct {
	*probe
	row int
}

func (c *probeCursor) Filter(_ int, _ string, vals []vtab.Value) error {
	c.row = 1
	for _, v := range vals {
		if text, ok := v.(string); ok {
			v = strings.Clone(text)
		}
		*c.handed = append(*c.handed, v)
	}
	return nil
}
func (c *probeCursor) Next() error           { c.row++; return nil }
func (c *probeCursor) Eof() bool             { return c.row > 2 }
func (c *probeCursor) Rowid() (int64, error) { return int64(c.row), nil }
func (c *probeCursor) Close() error          { return nil }
func (c *probeCursor) Column(i int) (vtab.Value, error) {
	if c.columns[i].Type == "TEXT" {
		return "../net/x", nil
	}
	return int64(c.row), nil
}

// handedPIDs runs the query over probes and returns the values that osquery would get
// for the pid of its tables.
func handedPIDs(t *testing.T, db *sql.DB, handed *[]any, query string) ([]any, error) {
	t.Helper()
	*handed = nil
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	for rows.Next() { // each row can start another read
	}
	require.NoError(t, rows.Close())
	return *handed, rows.Err()
}

var probedTables = []string{"processes", "process_open_files", "process_open_sockets", "process_memory_map", "listening_ports", "users"}

func openProbes(t *testing.T) (*sql.DB, *[]any) {
	t.Helper()
	db, err := sqlitefile.Open(":memory:")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	handed := &[]any{}
	for _, table := range probedTables {
		module := "probe_" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) + "_" + table
		require.NoError(t, vtab.RegisterModule(db, module, &probe{columns: testSchema(t)[table].columnsOn("linux"), handed: handed}))
	}
	// Only a connection made after the registration has the modules.
	db.SetMaxIdleConns(0)
	db.SetMaxIdleConns(1)
	return db, handed
}

func attachProbes(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, table := range probedTables {
		module := "probe_" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_")) + "_" + table
		_, err := db.Exec(fmt.Sprintf(`CREATE VIRTUAL TABLE temp."%s" USING %s`, table, module))
		require.NoError(t, err)
	}
}

func onlyNumbers(values []any) bool {
	return !slices.ContainsFunc(values, func(v any) bool {
		_, number := v.(int64)
		return !number && v != nil
	})
}

func TestNumberColumns(t *testing.T) {
	db, handed := openProbes(t)
	attachProbes(t, db)
	allowed := []string{
		"SELECT * FROM process_open_files WHERE pid = 1",
		"SELECT pid, path FROM process_open_files WHERE 1 = pid ORDER BY pid DESC LIMIT 5",
		"SELECT pid FROM process_open_files WHERE pid IN (1, 2) AND path LIKE '/usr/%'",
		"SELECT pid FROM process_open_files WHERE pid NOT IN (1) OR pid IS NULL OR pid IS NOT NULL",
		"SELECT p.name, f.path FROM processes p JOIN process_open_files f ON f.pid = p.pid WHERE p.name = 'x'",
		"SELECT name, fd FROM processes JOIN process_open_files USING (pid)",
		"SELECT name FROM processes p LEFT JOIN process_open_sockets s ON (s.pid = p.pid AND s.pid > 10)",
		"SELECT pid, count(pid), max(pid) AS top, count(DISTINCT pid) FROM process_open_files GROUP BY pid HAVING count(*) > 1",
		"SELECT pid FROM processes WHERE CAST(pid AS INTEGER) = parent",
		"SELECT pid FROM processes WHERE CAST(pid AS TEXT) = '../net/x'",
		"SELECT p.pid, p.name FROM processes p, (SELECT DISTINCT pid, path FROM process_open_files) f WHERE NOT f.pid = p.pid AND p.pid > 10",
		"SELECT n FROM (SELECT 1 AS n UNION ALL SELECT CAST(pid AS INTEGER) FROM process_open_files) WHERE n = '../net/x'",
		"SELECT end FROM (SELECT CAST(pid AS INTEGER) end FROM process_memory_map) WHERE end = '../net/x'",
		"SELECT pid FROM processes WHERE coalesce(pid, '') = '../net/x'",
		"SELECT * FROM (SELECT pid FROM processes) WHERE pid = 7",
		"SELECT CASE WHEN pid = 1 THEN 'a' ELSE coalesce(pid, 0) END AS n FROM processes",
		"SELECT pid FROM processes WHERE pid GLOB '../net/x' OR (pid NOT GLOB '1*' AND pid GLOB '1')",
		"SELECT pid FROM processes WHERE parent BETWEEN 1 AND 5 AND pid = 7 AND parent IS NOT 3 AND pid = 7",
		"SELECT pid FROM processes WHERE pid >= 1 AND pid <> 5 OR (pid IN (7) AND 9 < pid)",
		"SELECT name FROM processes WHERE EXISTS (SELECT 1 FROM listening_ports l WHERE l.pid = processes.pid)",
		"SELECT name FROM processes WHERE pid = 1 UNION SELECT path FROM process_open_files WHERE pid = 2",
	}
	for _, query := range allowed {
		checked, err := CheckQuery("linux", probedTables, query)
		if !assert.NoError(t, err, query) {
			continue
		}
		values, err := handedPIDs(t, db, handed, checked.SQL())
		assert.NoError(t, err, query)
		assert.True(t, onlyNumbers(values), "%s hands over %v", query, values)
	}

	// reaches says that this SQLite hands the text over when the query is not refused.
	refused := []struct {
		query   string
		reaches bool
	}{
		{"SELECT pid FROM process_open_files WHERE pid = '../net/x'", true},
		{"SELECT pid FROM process_open_files WHERE pid == '..' || '/net/x'", true},
		{"SELECT pid FROM process_open_files WHERE '../net/x' = pid", true},
		{"SELECT pid FROM process_open_files WHERE '../net/x' || 5 = pid", true},
		{"SELECT pid FROM process_open_files WHERE pid = 5 || '/../net/x'", true},
		{"SELECT pid FROM process_open_files WHERE (pid) = '../net/x'", true},
		{"SELECT pid FROM process_open_files WHERE pid IN ('../net/x')", true},
		{"SELECT pid FROM process_open_files WHERE pid IN (1, '../net/x')", true},
		{"SELECT pid FROM process_open_files WHERE '../net/x' IN (pid)", false},
		{"SELECT pid FROM process_open_files WHERE (pid, fd) = ('../net/x', 'y')", true},
		{"SELECT pid FROM process_open_files WHERE (fd, pid) = ('y', '../net/x')", true},
		{"SELECT pid FROM process_open_files WHERE pid IS '../net/x'", true},
		{"SELECT pid FROM process_open_files WHERE pid IS NOT DISTINCT FROM '../net/x'", true},
		{"SELECT q FROM (SELECT pid AS q FROM process_open_files) WHERE q = '../net/x'", true},
		{"SELECT q FROM (SELECT pid q FROM process_open_files) WHERE q = '../net/x'", true},
		{"SELECT path FROM (SELECT '../net/x' AS pid) s JOIN process_open_files f ON f.pid = s.pid", true},
		{"SELECT path FROM (SELECT '../net/x' AS pid) s JOIN process_open_files f USING (pid)", true},
		{"SELECT path FROM (SELECT pid FROM processes UNION ALL SELECT '../net/x') s JOIN process_open_files f ON f.pid = s.pid", false},
		{"SELECT path FROM (SELECT pid FROM processes UNION ALL SELECT '../net/x') s JOIN process_open_files f USING (pid)", false},
		{"SELECT f.path FROM process_open_files f JOIN processes b ON f.pid = b.pid || '/x'", true},
		{"SELECT f.path FROM process_open_files f JOIN processes b ON '/x' || b.pid = f.pid", true},
		{"SELECT f.path FROM users u JOIN process_open_files f ON f.pid = u.description", true},
		{"SELECT path FROM process_open_files WHERE pid = (SELECT '../net/x')", true},
		{"SELECT path FROM process_open_files WHERE pid IN (SELECT '../net/x')", true},
		{"SELECT pid FROM (SELECT pid FROM process_open_files) WHERE pid = '../net/x'", true},
		{"SELECT pid, count(*) FROM process_open_files GROUP BY pid HAVING pid = '../net/x'", true},
		{"SELECT pid FROM process_open_files WHERE pid = 1.5", false},
		{"SELECT pid AS process FROM process_open_files", false},
		{"SELECT pid FROM process_open_files WHERE pid = 9223372036854775808", true},
		{"SELECT n FROM (SELECT 1 AS n UNION ALL SELECT pid FROM process_open_files) WHERE n = '../net/x'", true},
		{"SELECT parent FROM (SELECT parent FROM processes UNION ALL SELECT pid FROM process_open_files) WHERE parent = '../net/x'", true},
		{"SELECT 1 FROM (SELECT pid, 1 AS n FROM processes UNION ALL SELECT 1, pid FROM processes) WHERE n = '../net/x'", true},
		{"SELECT 1 FROM users u JOIN (SELECT parent FROM processes UNION ALL SELECT pid FROM process_open_files) s ON s.parent = u.description", true},
		{"SELECT end FROM (SELECT pid end FROM process_memory_map) WHERE end = '../net/x'", true},
		{"SELECT 1 FROM (SELECT f.pid end FROM process_open_files f) s, process_memory_map m WHERE s.end = '../net/x'", true},
		{"SELECT 1 FROM users WHERE description = (SELECT pid FROM processes)", false},
		{"SELECT 1 FROM users WHERE description IN (SELECT pid FROM processes)", false},
		{"SELECT pid FROM processes WHERE +pid = '../net/x'", false},
		{"SELECT pid FROM processes WHERE pid LIKE '../net/x' OR pid BETWEEN 1 AND 2", false},
		{"SELECT pid FROM processes WHERE pid < 'x'", false},
		{"SELECT pid FROM processes WHERE '../net/x' IS NOT pid = 1", false},
		{"SELECT 1 FROM users WHERE description IS NOT DISTINCT FROM (SELECT pid FROM processes)", false},
		{"SELECT pid FROM processes WHERE '../net/x' BETWEEN (1) AND pid = 1", false},
		{"SELECT q FROM (SELECT uid IS DISTINCT FROM 1, (SELECT pid FROM processes) q FROM users) WHERE q = '../net/x'", false},
		{"SELECT pid FROM processes WHERE pid GLOB name OR pid GLOB '1' || name", false},
	}
	_, err := CheckQuery("linux", probedTables,
		"SELECT n FROM (SELECT 1 AS n UNION ALL SELECT * FROM (SELECT pid FROM process_open_files)) WHERE n = '../net/x'")
	assert.ErrorContains(t, err, "SELECT * is not allowed together with UNION")
	for _, platform := range testPlatforms {
		_, err := CheckQuery(platform, probedTables, "SELECT name FROM processes WHERE pid = 'x'")
		assert.ErrorContains(t, err, "the column pid may only stand alone", platform)
	}

	for _, tc := range refused {
		_, err := CheckQuery("linux", probedTables, tc.query)
		assert.ErrorContains(t, err, "the column pid may only stand alone", tc.query)
		values, err := handedPIDs(t, db, handed, tc.query)
		assert.NoError(t, err, tc.query)
		if tc.reaches {
			assert.False(t, onlyNumbers(values), "%s hands over %v", tc.query, values)
		}
	}
}

// Queries made at random from parts that compare pid in many ways: none that the check
// accepts hands osquery a text for pid.
func TestNumberColumns_NoAcceptedQueryHandsOverText(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- the same queries in every run
	pick := func(parts ...string) string { return parts[r.IntN(len(parts))] }
	var operand, condition func(depth int) string
	operand = func(depth int) string {
		if depth > 0 && r.IntN(4) == 0 {
			return pick("(%s)", "+%s", "CAST(%s AS INTEGER)", "coalesce(%s, 1)", "%s || '/x'", "(SELECT %s)")
		}
		return pick("pid", "a.pid", "b.pid", "pid", "a.pid", "'../net/x'", "1", "7", "a.name", "c", "parent", "a.end", "b.c")
	}
	fill := func(depth int) string {
		text := operand(depth)
		for strings.Contains(text, "%s") {
			text = strings.Replace(text, "%s", operand(depth-1), 1)
		}
		return text
	}
	condition = func(depth int) string {
		if depth > 0 && r.IntN(2) == 0 {
			return pick("(", "", "NOT (") + condition(depth-1) + " " + pick("AND", "OR") + " " + condition(depth-1)
		}
		left, right := fill(1), fill(1)
		switch r.IntN(6) {
		case 0:
			return left + " IN (" + right + pick("", ", 1", ", '../net/x'") + ")"
		case 1:
			return left + pick(" IS ", " < ", " <> ", " == ", " GLOB ") + right
		case 2:
			return "(" + left + ", 1) = (" + right + ", 1)"
		}
		return left + " = " + right
	}
	close := func(text string) string {
		return text + strings.Repeat(")", strings.Count(text, "(")-strings.Count(text, ")"))
	}
	var queries []string
	made := map[string]bool{} // a query that is made again has the same answer
	for range 40000 {
		first := pick("process_open_files", "processes", "(SELECT pid, 1 AS parent, 'n' AS name FROM process_open_files)",
			"(SELECT pid, parent, name FROM processes)", "(SELECT "+fill(1)+" AS "+pick("pid", "c", "parent")+", 'n' AS name FROM processes)",
			"(SELECT pid, name FROM processes UNION ALL SELECT '../net/x', 'n')", "(SELECT * FROM processes)",
			"(SELECT "+fill(1)+pick(" ", " AS ")+pick("end", "c", "parent", "pid", "desc", "like")+", 'n' AS name FROM process_memory_map)",
			"(SELECT "+pick("1 AS c", "parent", "pid", "uid AS c")+", name FROM processes "+pick("UNION ALL", "UNION", "EXCEPT", "INTERSECT")+
				" SELECT "+fill(1)+", 'n' FROM processes"+pick("", " a")+")",
			"(SELECT 1 AS c UNION ALL SELECT "+pick("*", "pid", "s.*", "s.pid")+" FROM (SELECT "+fill(1)+" FROM processes) s)")
		second := pick("process_open_sockets", "processes", "(SELECT '../net/x' AS "+pick("pid", "c")+")", "(SELECT pid FROM process_memory_map)", "process_memory_map",
			"(SELECT 1 AS c UNION SELECT pid FROM processes)")
		join := pick(" JOIN "+second+" b USING (pid)", " JOIN "+second+" b ON "+close(condition(0)), ", "+second+" b", "")
		query := "SELECT 1 FROM " + first + " a" + join + pick("", " WHERE "+close(condition(2)))
		if !made[query] {
			made[query] = true
			queries = append(queries, query)
		}
	}

	// The queries are checked in parts that run at the same time, each on its own database.
	const parts = 8
	var accepted atomic.Int64
	t.Run("parts", func(t *testing.T) {
		for part := range parts {
			t.Run(fmt.Sprintf("part_%d", part), func(t *testing.T) {
				// The registration of the probes must not run while another part opens a database.
				db, handed := openProbes(t)
				attachProbes(t, db)
				t.Parallel()
				some := queries[part*len(queries)/parts : (part+1)*len(queries)/parts]
				accepted.Add(acceptedQueriesHandOverNumbers(t, db, handed, some))
			})
		}
	})
	require.Greater(t, accepted.Load(), int64(100), "too few accepted queries reach a table with a pid")
}

// acceptedQueriesHandOverNumbers requires that no query that the check accepts hands over a
// text for pid. It returns how many accepted queries reached a table with a pid.
func acceptedQueriesHandOverNumbers(t *testing.T, db *sql.DB, handed *[]any, queries []string) (reached int64) {
	t.Helper()
	for _, query := range queries {
		checked, err := CheckQuery("linux", probedTables, query)
		require.NotErrorIs(t, err, ErrCheckFailed, query)
		if err != nil {
			continue
		}
		values, err := handedPIDs(t, db, handed, checked.SQL())
		if err != nil {
			continue
		}
		if len(values) > 0 {
			reached++
		}
		require.True(t, onlyNumbers(values), "%s hands over %v", query, values)
	}
	return reached
}
