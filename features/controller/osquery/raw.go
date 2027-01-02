// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
	"unique"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
)

// This file is a raw query about many devices: its check for each device, the tables
// a caller may name in one, and its text in an audit record.

// RawKind is the kind in the answer to a raw query. It is no fact kind.
const RawKind = "raw"

const (
	// auditPartBytes bounds one part of the text of a raw query in an audit record. The
	// audit store cuts a longer value.
	auditPartBytes = 1000
	// redactedMark is what the audit store writes in place of a secret.
	redactedMark = "[REDACTED]"
)

// RawTableList is the tables that an asker may read with a raw query in one tenant, with
// the openings of the risky ones: the RawTables and Openings of its Grant. It is made once
// for a tenant and shared by its devices, so that two lists are compared without their
// names. The zero value has no table.
type RawTableList struct {
	names    []string
	openings []GrantedOpening
	// key names the tables and each opening, so that tenants with the same tables and
	// other openings are not taken for one.
	key unique.Handle[string]
}

// NewRawTableList returns the list of the names, which are sorted, with the openings,
// which are sorted and have one for a table.
func NewRawTableList(names []string, openings []GrantedOpening) RawTableList {
	key := strings.Join(names, ",")
	for _, o := range openings {
		key += fmt.Sprintf(";%q,%q,%q,%q", o.Table, o.TenantID, o.QuerySetID, o.Nonce)
	}
	return RawTableList{names: names, openings: openings, key: unique.Make(key)}
}

// opened returns the names of the opened tables.
func (l RawTableList) opened() []string {
	var names []string
	for _, o := range l.openings {
		names = append(names, o.Table)
	}
	return names
}

// RawTarget is what the check of a raw query needs to know about one device.
type RawTarget struct {
	// Platform is a GOOS value, empty when it is not known.
	Platform string
	// Tables are those of the tenant of the device.
	Tables RawTableList
}

var errNoRawTarget = errors.New("osquery: a raw query without a target cannot be checked")

// QueryCheck is the outcome of the check of a query for one device: the query, or the
// error that says why the device gets none.
type QueryCheck struct {
	Query *osquerymodule.CheckedQuery
	// Openings has one for each table of the query that is risky on the platform of the
	// device. It is nil when there is no such table.
	Openings *Openings
	Err      error
}

// queryCheckFunc has the form of osquerymodule.CheckQuery. opened are the risky tables
// that the query may read.
type queryCheckFunc func(platform string, tables []string, sql string, opened ...string) (*osquerymodule.CheckedQuery, error)

// rawChecker checks one query once for each distinct pair of a platform and a table
// list, because a check compiles it.
type rawChecker struct {
	sql        string
	checkQuery queryCheckFunc
	done       map[rawPair]QueryCheck
	passed     *osquerymodule.CheckedQuery // the first one
	// refusal is the first refusal. A check that could not be made takes its place: then
	// it is not known that the query passes nowhere.
	refusal error
}

type rawPair struct {
	platform string
	tables   unique.Handle[string]
}

func (c *rawChecker) check(target RawTarget) QueryCheck {
	if target.Platform == "" {
		return QueryCheck{Err: ErrPlatformUnknown}
	}
	pair := rawPair{target.Platform, target.Tables.key}
	if result, known := c.done[pair]; known {
		return result
	}
	query, err := c.checkQuery(target.Platform, target.Tables.names, c.sql, target.Tables.opened()...)
	result := QueryCheck{Query: query, Err: err}
	if err == nil {
		result.Openings = newOpenings(target.Tables.openings, query.RiskyTables())
	}
	c.done[pair] = result
	switch {
	case err != nil && (c.refusal == nil || !errors.Is(err, osquerymodule.ErrQueryRefused)):
		c.refusal = err
	case err == nil && c.passed == nil:
		c.passed = query
	}
	return c.done[pair]
}

// checkAnywhere checks the query for targets whose platform is unknown, on each platform
// that osquery runs on, until it passes.
func (c *rawChecker) checkAnywhere(targets []RawTarget) {
	for _, target := range targets {
		for _, platform := range queryPlatforms {
			c.check(RawTarget{Platform: platform, Tables: target.Tables})
			if c.passed != nil {
				return
			}
		}
	}
}

// CheckRaw checks a raw query for each target with the tables and openings of that target
// only. The
// checks are in the order of the targets. passed is the query as it is sent to a device:
// its text and tables are the same for every target for which it passes.
//
// The error is errNoRawTarget, or the query passes for no target. Then it is a refusal, which
// wraps the ErrQueryRefused of the osquery module, or the ErrCheckFailed of that module when
// a check could not be made. When the platform of every target is unknown, the query must
// pass on one of the platforms that osquery runs on.
func CheckRaw(sql string, targets []RawTarget) (checks []QueryCheck, passed *osquerymodule.CheckedQuery, _ error) {
	if len(targets) == 0 {
		return nil, nil, errNoRawTarget
	}
	checker := rawChecker{sql: sql, checkQuery: osquerymodule.CheckQuery, done: map[rawPair]QueryCheck{}}
	return checker.checkTargets(targets)
}

// checkTargets is CheckRaw for at least one target.
func (c *rawChecker) checkTargets(targets []RawTarget) (checks []QueryCheck, passed *osquerymodule.CheckedQuery, _ error) {
	checks = make([]QueryCheck, len(targets))
	for i, target := range targets {
		checks[i] = c.check(target)
	}
	if len(c.done) == 0 {
		c.checkAnywhere(targets)
	}
	if c.passed == nil {
		return nil, nil, c.refusal
	}
	return checks, c.passed, nil
}

// RawTable is a table that a caller may name in a raw query.
type RawTable struct {
	Name string `json:"name"`
	// Platforms are those on which the caller can read the table: where it is safe, and
	// where it is risky and was opened for the caller.
	Platforms []string `json:"platforms"`
	// Columns are those that a query may name on at least one of the platforms.
	Columns []string `json:"columns"`
}

// RawTables describes the named tables with their openings, sorted by name. It is never nil.
func RawTables(names []string, openings []GrantedOpening) []RawTable {
	opened := NewRawTableList(names, openings).opened()
	tables := []RawTable{}
	for _, name := range sortedSet(names) {
		table := RawTable{Name: name, Platforms: []string{}, Columns: []string{}}
		for _, platform := range queryPlatforms {
			columns := osquerymodule.QueryColumns(platform, name)
			if len(columns) == 0 && slices.Contains(opened, name) {
				columns = osquerymodule.OpenedColumns(platform, name)
			}
			table.add(platform, columns)
		}
		if len(table.Platforms) > 0 {
			tables = append(tables, table)
		}
	}
	return tables
}

// add adds a platform with the columns that a query may name there, if there are any.
func (t *RawTable) add(platform string, columns []string) {
	if len(columns) == 0 {
		return
	}
	t.Platforms = append(t.Platforms, platform)
	for _, column := range columns {
		if !slices.Contains(t.Columns, column) {
			t.Columns = append(t.Columns, column)
		}
	}
}

// ColumnsOf returns the columns of all entries that have rows, each once, in the order
// of the entries. It is never nil. An entry without rows adds nothing: its columns
// are not counted against the Budget.
func ColumnsOf(devices []DeviceAnswer) []string {
	columns := []string{}
	known := map[string]bool{}
	for _, device := range devices {
		if device.Rows.IsZero() {
			continue
		}
		for _, column := range device.Rows.Columns {
			if !known[column] {
				known[column] = true
				columns = append(columns, column)
			}
		}
	}
	return columns
}

// QueryText is the text of a raw query as an audit record keeps it.
type QueryText struct {
	// Parts together are the text, without what was redacted.
	Parts []string
	// Redacted says that a value that looks like a secret was taken out of the text.
	Redacted bool
}

// AuditText returns the whole text of a checked query for an audit record, in parts. The
// audit store looks for secrets in each part by itself: from a word like token and an =
// or a : it takes out all up to the next comma. So a part ends where a string literal
// starts or ends, and after each = and : outside of one. The store can then take out
// something of one literal, and never the condition after it.
func AuditText(sql string) QueryText {
	text := QueryText{Parts: []string{}}
	for sql != "" {
		outside, rest, quoted := strings.Cut(sql, "'")
		if quoted {
			outside += "'"
		}
		for _, piece := range strings.SplitAfter(outside, "=") {
			for _, part := range strings.SplitAfter(piece, ":") {
				text.add(part)
			}
		}
		size := literalSize(rest)
		text.addLiteral(rest[:size])
		sql = rest[size:]
		if sql != "" { // the quote that ends the literal
			text.add("'")
			sql = sql[1:]
		}
	}
	return text
}

// literalSize returns the size of the string literal that text starts in, without the
// quote that ends it. Two quotes together are one of the literal.
func literalSize(text string) int {
	for i := 0; i < len(text); i++ {
		if text[i] != '\'' {
			continue
		}
		if i+1 == len(text) || text[i+1] != '\'' {
			return i
		}
		i++
	}
	return len(text)
}

// addLiteral adds the inside of a string literal. It is redacted here, before it is
// parted, because the store cannot see a secret that lies in two parts. It is redacted
// until nothing changes, so that the store finds nothing more to take out of a part.
func (t *QueryText) addLiteral(literal string) {
	for {
		redacted := audit.RedactString(literal)
		if redacted == literal {
			break
		}
		literal, t.Redacted = redacted, true
	}
	t.add(literal)
}

// add adds text in parts that the store keeps whole.
func (t *QueryText) add(text string) {
	for text != "" {
		part := headOf(text, auditPartBytes)
		text = text[len(part):]
		t.Redacted = t.Redacted || audit.RedactString(part) != part
		t.Parts = append(t.Parts, logging.SanitizeLogValue(part))
	}
}

// headOf returns the start of text with at most size bytes, only whole runes and no part
// of a redactedMark. The text is valid UTF-8 and size is above the length of the mark.
func headOf(text string, size int) string {
	if len(text) <= size {
		return text
	}
	near := size - len(redactedMark) + 1
	if i := strings.Index(text[near:min(len(text), size+len(redactedMark)-1)], redactedMark); i >= 0 {
		return text[:near+i]
	}
	for !utf8.RuneStart(text[size]) {
		size--
	}
	return text[:size]
}
