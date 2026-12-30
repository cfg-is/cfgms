// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"errors"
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
	// maxAuditQueryBytes bounds the text of a raw query in an audit record.
	maxAuditQueryBytes = 2000
	// auditPartBytes bounds one part of it. The audit store cuts a longer value.
	auditPartBytes = 1000
)

// RawTableList is the tables that an asker may read with a raw query in one tenant: the
// RawTables of its Grant. It is made once for a tenant and shared by its devices, so that
// two lists are compared without their names. The zero value has no table.
type RawTableList struct {
	names []string
	key   unique.Handle[string]
}

// NewRawTableList returns the list of the names, which are sorted.
func NewRawTableList(names []string) RawTableList {
	return RawTableList{names: names, key: unique.Make(strings.Join(names, ","))}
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
	Err   error
}

// rawChecker checks one query once for each distinct pair of a platform and a table
// list, because a check compiles it.
type rawChecker struct {
	sql     string
	done    map[rawPair]QueryCheck
	passed  *osquerymodule.CheckedQuery // the first one
	refusal error                       // the first one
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
	query, err := osquerymodule.CheckQuery(target.Platform, target.Tables.names, c.sql)
	c.done[pair] = QueryCheck{Query: query, Err: err}
	switch {
	case err != nil && c.refusal == nil:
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

// CheckRaw checks a raw query for each target with the tables of that target only. The
// checks are in the order of the targets. passed is the query as it is sent to a device:
// its text and tables are the same for every target for which it passes.
//
// The error is errNoRawTarget, or a refusal, which wraps the ErrQueryRefused of the osquery
// module: the query passes for no target. When the platform of every target is unknown, the
// query must pass on one of the platforms that osquery runs on.
func CheckRaw(sql string, targets []RawTarget) (checks []QueryCheck, passed *osquerymodule.CheckedQuery, _ error) {
	if len(targets) == 0 {
		return nil, nil, errNoRawTarget
	}
	checker := rawChecker{sql: sql, done: map[rawPair]QueryCheck{}}
	checks = make([]QueryCheck, len(targets))
	for i, target := range targets {
		checks[i] = checker.check(target)
	}
	if len(checker.done) == 0 {
		checker.checkAnywhere(targets)
	}
	if checker.passed == nil {
		return nil, nil, checker.refusal
	}
	return checks, checker.passed, nil
}

// RawTable is a table that a caller may name in a raw query.
type RawTable struct {
	Name string `json:"name"`
	// Platforms are those on which the table is safe.
	Platforms []string `json:"platforms"`
	// Columns are those that a query may name on at least one of the platforms.
	Columns []string `json:"columns"`
}

// RawTables describes the named tables, sorted by name. It is never nil.
func RawTables(names []string) []RawTable {
	tables := []RawTable{}
	for _, table := range SafeTables() {
		if !slices.Contains(names, table.Name) {
			continue
		}
		columns := []string{}
		for _, platform := range table.Platforms {
			for _, column := range osquerymodule.QueryColumns(platform, table.Name) {
				if !slices.Contains(columns, column) {
					columns = append(columns, column)
				}
			}
		}
		tables = append(tables, RawTable{Name: table.Name, Platforms: table.Platforms, Columns: columns})
	}
	return tables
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
	Parts []string
	// Cut says that the text was longer than maxAuditQueryBytes.
	Cut bool
	// Redacted says that a value that looks like a secret was taken out of the text.
	Redacted bool
}

// AuditText returns the text of a checked query for an audit record. The parts together are the text; a part is short enough that
// the audit store keeps all of it. Values that look like secrets are redacted before the
// text is parted, because the store cannot see one that lies in two parts.
func AuditText(sql string) QueryText {
	text := audit.RedactString(sql)
	record := QueryText{Parts: []string{}, Redacted: text != sql}
	if len(text) > maxAuditQueryBytes {
		text, record.Cut = headOf(text, maxAuditQueryBytes), true
	}
	for text != "" {
		part := headOf(text, auditPartBytes)
		text = text[len(part):]
		record.Parts = append(record.Parts, logging.SanitizeLogValue(part))
	}
	return record
}

// headOf returns the start of text with at most size bytes and only whole runes. The
// text is valid UTF-8 and size is at least the length of a rune.
func headOf(text string, size int) string {
	if len(text) <= size {
		return text
	}
	for !utf8.RuneStart(text[size]) {
		size--
	}
	return text[:size]
}
