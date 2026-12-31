// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// compileTimeout stops a compile check that takes far longer than any query of
// the allowed size needs.
const compileTimeout = 5 * time.Second

// compileQuery compiles the query against empty tables with the real columns of
// the given tables. It runs nothing. It returns the tables that the compiled
// program opens. The database is private, in memory, and gone after the check. An error
// that is not about the query wraps ErrCheckFailed.
func compileQuery(ctx context.Context, platform, query string, tables map[string]schemaTable) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, compileTimeout)
	defer cancel()
	db, err := openEmptyTables(ctx, platform, tables)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCheckFailed, err)
	}
	defer func() { _ = db.Close() }() // in memory, nothing to lose

	roots, err := rootPages(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCheckFailed, err)
	}
	program, err := explainInTime(ctx, db, query)
	if err != nil {
		return nil, err
	}
	return openedTables(program, roots)
}

// openEmptyTables opens a private in-memory database that holds the given
// tables, empty. The caller closes it.
func openEmptyTables(ctx context.Context, platform string, tables map[string]schemaTable) (*sql.DB, error) {
	db, err := sqlitefile.Open(":memory:")
	if err != nil {
		return nil, err
	}
	for name, table := range tables {
		if _, err := db.ExecContext(ctx, createStatement(name, table.columnsOn(platform))); err != nil {
			_ = db.Close() // in memory, nothing to lose
			return nil, err
		}
	}
	return db, nil
}

// createStatement builds a table from the embedded schema. The tool that writes
// the schema accepts only plain names, so quoting them is enough.
func createStatement(name string, columns []schemaColumn) string {
	parts := make([]string, len(columns))
	for i, c := range columns {
		parts[i] = fmt.Sprintf(`"%s" %s`, c.Name, c.Type)
	}
	return fmt.Sprintf(`CREATE TABLE "%s" (%s)`, name, strings.Join(parts, ", "))
}

// rootPages maps the root page of each table to its name.
func rootPages(ctx context.Context, db *sql.DB) (map[int64]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT rootpage, name FROM sqlite_schema WHERE type = 'table'`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }() // rows.Err below reports a read error
	roots := map[int64]string{}
	for rows.Next() {
		var page int64
		var name string
		if err := rows.Scan(&page, &name); err != nil {
			return nil, err
		}
		roots[page] = name
	}
	return roots, rows.Err()
}

// instruction is one row of EXPLAIN.
type instruction struct {
	opcode         string
	p1, p2, p3, p5 int64
}

// explainInTime is explain. When ctx ended, what SQLite says is not about the query.
func explainInTime(ctx context.Context, db *sql.DB, query string) ([]instruction, error) {
	program, err := explain(ctx, db, query)
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%w: %w", ErrCheckFailed, ctx.Err())
	}
	return program, err
}

func explain(ctx context.Context, db *sql.DB, query string) ([]instruction, error) {
	rows, err := db.QueryContext(ctx, "EXPLAIN "+query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }() // rows.Err below reports a read error
	var program []instruction
	for rows.Next() {
		var in instruction
		var addr, p4, comment any
		if err := rows.Scan(&addr, &in.opcode, &in.p1, &in.p2, &in.p3, &p4, &in.p5, &comment); err != nil {
			return nil, err
		}
		program = append(program, in)
	}
	return program, rows.Err()
}

// workTables are the opcodes that open a work table of the query itself.
var workTables = []string{"OpenEphemeral", "OpenAutoindex", "OpenPseudo", "OpenDup"}

// p2IsRegister is the flag of OpenRead that says p2 is not a page number.
const p2IsRegister = 0x10

// openedTables returns the table of every OpenRead. It refuses each opcode that
// opens anything else.
func openedTables(program []instruction, roots map[int64]string) ([]string, error) {
	var opened []string
	for _, in := range program {
		if in.opcode != "OpenRead" {
			if err := checkOpcode(in); err != nil {
				return nil, err
			}
			continue
		}
		name, ok := roots[in.p2]
		if !ok || in.p3 != 0 || in.p5&p2IsRegister != 0 {
			return nil, refuse("the query reads something that is not an allowed table")
		}
		opened = append(opened, name)
	}
	if len(opened) == 0 {
		return nil, refuse("the query must read at least one table")
	}
	if len(opened) > maxTables {
		return nil, refuse("the query reads more than %d tables, counted after SQLite expands it", maxTables)
	}
	return opened, nil
}

func checkOpcode(in instruction) error {
	switch {
	case strings.HasPrefix(in.opcode, "V"): // VOpen and the other virtual table opcodes, Vacuum, Variable
		return refuse("the query uses a virtual table or a parameter, which is not allowed")
	case strings.Contains(strings.ToLower(in.opcode), "open") && !slices.Contains(workTables, in.opcode) && in.opcode != "SorterOpen":
		return refuse("the query opens something that is not an allowed table")
	case in.opcode == "Transaction" && (in.p1 != 0 || in.p2 != 0):
		return refuse("the query would write or use another database")
	}
	return nil
}

// compileErrors gives the sentence for each SQLite error that names a word.
var compileErrors = []struct {
	pattern  *regexp.Regexp
	sentence string
}{
	{regexp.MustCompile(`no such table: ([A-Za-z0-9_.]+)`), "there is no usable table %s"},
	{regexp.MustCompile(`no such column: ([A-Za-z0-9_.]+)`), "the tables of the query have no column %s on this platform"},
	{regexp.MustCompile(`ambiguous column name: ([A-Za-z0-9_.]+)`), "more than one table has a column %s; write table.column"},
	{regexp.MustCompile(`no such function: ([A-Za-z0-9_]+)`), "there is no function %s"},
	{regexp.MustCompile(`no such collation sequence: ([A-Za-z0-9_]+)`), "there is no collation %s"},
	{regexp.MustCompile(`near "([A-Za-z0-9_]+)": syntax error`), "the query has a syntax error near %s"},
}

// compileRefusal turns an SQLite error into a refusal. It repeats a word of the
// error only when the query holds that word outside quotes.
func compileRefusal(err error, tokens []token) error {
	text := err.Error()
	for _, e := range compileErrors {
		if m := e.pattern.FindStringSubmatch(text); m != nil && allWords(m[1], tokens) {
			return refuse(e.sentence, show(m[1]))
		}
	}
	return refuse("SQLite cannot compile the query")
}

// allWords reports whether each part of a dotted name is a word of the query.
func allWords(name string, tokens []token) bool {
	for part := range strings.SplitSeq(strings.ToLower(name), ".") {
		if !slices.ContainsFunc(tokens, func(t token) bool { return t.isWord(part) }) {
			return false
		}
	}
	return true
}
