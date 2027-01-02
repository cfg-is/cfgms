// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// maxQuerySize bounds a query in bytes, before and after the check rewrites it.
const maxQuerySize = 8192

// maxShown bounds a word of the query inside an error text.
const maxShown = 64

// refuse returns a refusal with one plain sentence. Its arguments may hold only
// words that passed the tokenizer; use show for them.
func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrQueryRefused, fmt.Sprintf(format, args...))
}

// show cuts a word for an error text. Words are ASCII, so a cut is safe.
func show(word string) string {
	return word[:min(len(word), maxShown)]
}

// CheckQuery decides whether a query may run on a device with the given
// platform (a GOOS value). allowedTables is the set of the caller; without it no
// table may be used. The controller calls it before it sends a query, and the
// steward calls it again before it runs one, so it uses only its arguments and
// what is compiled in, and trusts nothing else the controller says.
//
// The rules, each closed by default:
//
//   - The text has 1 to 8192 bytes and holds only plain words, decimal numbers,
//     strings in single quotes and a fixed list of signs.
//   - It is one SELECT, with at most 8 SELECTs in all and 4 inside each other.
//     Keywords and functions come from fixed lists.
//   - Each table is reviewed as safe or risky, exists on the platform and is in
//     allowedTables. A risky one is also in opened, the tables that a person
//     opened for the caller. A closed table is refused in every case.
//   - Columns that steer what a table reads (NoName in the review) are not named,
//     as a column, an alias or a string, and get no other name.
//   - Columns that hold a number but are text for osquery (Number) stand
//     only at the places that check_numbers.go lists.
//   - Columns that no query may read (NoRead) are not named either, and a query over
//     their table has no *.
//   - In a query over a table with the Paths mark, each LIKE and GLOB is
//     followed by one text in single quotes that holds no ~ and no {, and the
//     expression does not continue after it. This holds for every LIKE and GLOB
//     of the query. = and IN are free.
//   - A query over a table with the Opens mark uses that table once and no other,
//     builds no text, and names no file in a folder dev or proc, except a disk in
//     the tables that read disks (check_opens.go).
//   - SQLite compiles the query against empty tables with the real columns, and
//     the program opens at most four of these tables and nothing else.
//
// Every refusal wraps ErrQueryRefused and holds no text of the query except
// single words. A check that could not be made is ErrCheckFailed and no refusal.
func CheckQuery(platform string, allowedTables []string, query string, opened ...string) (*CheckedQuery, error) {
	tokens, err := readQuery(query)
	if err != nil {
		return nil, err
	}
	shape, err := readShape(tokens)
	if err != nil {
		return nil, err
	}
	tables, err := resolveTables(platform, allowedTables, opened, shape.tables)
	if err != nil {
		return nil, err
	}
	if err := checkRules(tokens, shape, namesOf(tables, platform)); err != nil {
		return nil, err
	}
	text := joinTokens(tokens)
	if len(text) > maxQuerySize {
		return nil, refuse("the query is longer than %d bytes with one space between its parts", maxQuerySize)
	}
	compiled, err := compileQuery(context.Background(), platform, text, tables)
	if errors.Is(err, ErrCheckFailed) {
		return nil, ErrCheckFailed // without what SQLite says
	}
	if errors.Is(err, ErrQueryRefused) {
		return nil, err
	}
	if err != nil {
		return nil, compileRefusal(err, tokens)
	}
	names := slices.Concat(compiled, slices.Collect(maps.Keys(tables)))
	slices.Sort(names)
	names = slices.Compact(names)
	return &CheckedQuery{platform: platform, sql: text, tables: names, risky: riskyOf(platform, names)}, nil
}

// riskyOf returns the names of the tables that are risky on the platform.
func riskyOf(platform string, names []string) []string {
	var risky []string
	for _, name := range names {
		if review, _ := reviewFor(platform, name); review.Verdict == VerdictRisky {
			risky = append(risky, name)
		}
	}
	return risky
}

// readQuery checks the size and the encoding, splits the query into tokens and
// checks its first word.
func readQuery(query string) ([]token, error) {
	if len(query) == 0 || len(query) > maxQuerySize {
		return nil, refuse("the query must have 1 to %d bytes", maxQuerySize)
	}
	if !utf8.ValidString(query) {
		return nil, refuse("the query is not valid UTF-8")
	}
	tokens, err := tokenize(query)
	if err != nil {
		return nil, err
	}
	return tokens, checkFirstWord(tokens)
}

// resolveTables returns the schema of each table of the query, or refuses the
// first one that may not be used.
func resolveTables(platform string, allowed, opened, names []string) (map[string]schemaTable, error) {
	schema, err := pinnedSchema()
	if err != nil {
		return nil, refuse("the table schema of this build cannot be read")
	}
	if !slices.Contains(schemaPlatforms(schema), platform) {
		return nil, refuse("queries are not supported on this platform")
	}
	tables := map[string]schemaTable{}
	for _, name := range names {
		table, ok := schema[name]
		if err := checkTable(name, ok && slices.Contains(table.Platforms, platform), platform, allowed, opened); err != nil {
			return nil, err
		}
		tables[name] = table
	}
	return tables, nil
}

func checkTable(name string, exists bool, platform string, allowed, opened []string) error {
	review, reviewed := reviewFor(platform, name)
	named := func(a string) bool { return strings.EqualFold(a, name) }
	switch {
	case !reviewed:
		return refuse("the table %s does not exist or was not reviewed", show(name))
	case review.Verdict != VerdictSafe && review.Verdict != VerdictRisky:
		return refuse("the table %s is closed: %s", show(name), review.Reason)
	case review.Verdict == VerdictRisky && !slices.ContainsFunc(opened, named):
		return refuse("the table %s is risky and was not opened for your query set: %s", show(name), review.Reason)
	case !exists:
		return refuse("the table %s does not exist on %s", show(name), platform)
	case !slices.ContainsFunc(allowed, named):
		return refuse("the table %s is not in your set of tables", show(name))
	}
	return nil
}

// tableNames holds the names that the tables of a query bring with them, in
// lower case.
type tableNames struct {
	known  map[string]bool // the tables and their columns on the platform
	banned map[string]bool // columns that may not be named
	noName bool            // a table has a NoName column
	noRead string          // a table with a NoRead column, or empty
	number map[string]bool // Number columns, see check_numbers.go
	paths  string          // a table with the Paths mark, or empty
	opens  string          // a table with the Opens mark, or empty
	kind   openedFile      // the Opens mark of that table
}

func namesOf(tables map[string]schemaTable, platform string) tableNames {
	names := tableNames{known: map[string]bool{}, banned: maps.Clone(bannedColumns), number: map[string]bool{}}
	for name, table := range tables {
		review, _ := reviewFor(platform, name)
		names.known[name] = true
		for _, column := range table.columnsOn(platform) {
			names.known[strings.ToLower(column.Name)] = true
		}
		for _, column := range withAliases(table, slices.Concat(review.NoName, review.NoRead)) {
			names.banned[column] = true
			names.noName = true
		}
		for _, column := range withAliases(table, review.Number) {
			names.number[column] = true
		}
		if review.Paths {
			names.paths = name
		}
		if review.Opens != opensNothing {
			names.opens, names.kind = name, review.Opens
		}
		if len(review.NoRead) > 0 {
			names.noRead = name
		}
	}
	return names
}

// checkRules runs the word rules that depend on the tables of the query.
func checkRules(tokens []token, shape shape, names tableNames) error {
	if err := checkWords(tokens, names.known); err != nil {
		return err
	}
	if err := checkBanned(tokens, names.banned); err != nil {
		return err
	}
	if err := checkNumberColumns(tokens, shape, names); err != nil {
		return err
	}
	if err := checkStar(shape, names); err != nil {
		return err
	}
	if err := checkTexts(tokens, names.paths); err != nil {
		return err
	}
	if err := checkOpens(tokens, shape, names); err != nil {
		return err
	}
	return checkCost(tokens, names.known)
}

// checkStar refuses a * that would read or rename a column with a rule of its own.
func checkStar(shape shape, names tableNames) error {
	if names.noRead != "" && shape.star {
		return refuse("SELECT * is not allowed with the table %s on this platform; name the columns", names.noRead)
	}
	// In a compound SELECT the first part names the columns of all parts:
	// SELECT 1 AS a UNION ALL SELECT * FROM t gives the first column of t the
	// name a, and SQLite hands a condition on a down to t.
	if names.noName && shape.compound && shape.star {
		return refuse("SELECT * is not allowed together with UNION, EXCEPT or INTERSECT for these tables; name the columns")
	}
	return nil
}

// withAliases returns the columns of a table and the aliases that osquery accepts
// for them, in lower case.
func withAliases(table schemaTable, columns []string) []string {
	names := slices.Clone(columns)
	for _, column := range table.Columns {
		if slices.Contains(columns, column.Name) {
			names = append(names, column.Aliases...)
		}
	}
	for i := range names {
		names[i] = strings.ToLower(names[i])
	}
	return names
}
