// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// This file is the fact-kind registry: the fixed list of facts that a query set
// can name. Query sets are checked and shown with it, the catalog of the API
// lists it, and POST /api/v1/query answers a question over one of its kinds. It is
// not a query language. A stored kind
// is read from what the controller already holds; a live kind is asked of the
// device with one SELECT per platform over tables of the safe-table review. A
// mixed kind is a live kind that is read from stored DNA on some platforms.
// The column names of a kind are the same on every platform.

// FactSource says where the values of a fact kind come from.
type FactSource string

const (
	// FactStored is a kind read from data the controller holds.
	FactStored FactSource = "stored"
	// FactLive is a kind asked of the device.
	FactLive FactSource = "live"
	// FactMixed is a kind asked of the device on some platforms and read from
	// stored DNA on others. SourceOn says which of the two a platform has.
	FactMixed FactSource = "mixed"
)

// ColumnOrder is the order of the values of a column.
type ColumnOrder string

const (
	// OrderNumber compares two numbers.
	OrderNumber ColumnOrder = "number"
	// OrderVersion compares two versions part by part (versions.go).
	OrderVersion ColumnOrder = "version"
	// OrderRelease is OrderVersion for versions that can have text after them (versions.go).
	// Only a stored column has it: conditionSQL does not know it.
	OrderRelease ColumnOrder = "release"
)

// columnOrders holds the columns with an order, by the name they have in every kind. A
// column whose order differs between kinds is not here: see ordered.
var columnOrders = func() map[string]ColumnOrder {
	orders := map[string]ColumnOrder{}
	for _, name := range []string{
		"physical_cores", "logical_cores", "total_bytes", "module_count", "size_bytes", "memory_bytes",
		"days", "hours", "minutes", "total_seconds", "percent_remaining", "cycle_count",
		"pid", "parent_pid", "user_id", "group_id", "port", "local_port", "remote_port", "protocol", "mtu", "metric",
		"login_time", "not_valid_before", "not_valid_after",
		"encrypted", "enabled", "self_signed", "signatures_up_to_date", // 1 or 0
	} {
		orders[name] = OrderNumber
	}
	for _, name := range []string{"version", "build", "bios_version"} {
		orders[name] = OrderVersion
	}
	orders["kernel_version"] = OrderRelease
	return orders
}()

// FactColumn is one column of a fact kind.
type FactColumn struct {
	Name        string
	Description string
	// Order says how greater and less compare the values of the column. Empty for a
	// column of texts, which takes neither.
	Order ColumnOrder
}

// LiveQuery is the SELECT of a live kind on one platform, with the tables it
// reads.
type LiveQuery struct {
	SQL    string
	Tables []string
	// Unable is the reason a caller sees for a device that cannot tell the fact.
	// Empty when the query does not look for that.
	Unable string
}

// FactKind is one entry of the registry.
type FactKind struct {
	Name        string
	Description string
	Source      FactSource
	Columns     []FactColumn
	// Live holds the query of a live kind per platform (a GOOS value). A
	// platform without a safe table for the kind is absent. Nil for a stored
	// kind.
	Live map[string]LiveQuery
	// StoredOn are the platforms (GOOS values) on which a mixed kind is read from
	// stored DNA. Nil for every other kind.
	StoredOn []string
	// Private marks a kind that returns a command line, arguments or script
	// text, where a person may have typed a secret. A private kind is in
	// neither shipped set without raw queries, whatever its tables are.
	Private bool
}

// SourceOn says where the values of the kind come from for a device with the
// platform (a GOOS value). A mixed kind is live on every platform that StoredOn does
// not name, an unknown one too.
func (k FactKind) SourceOn(platform string) FactSource {
	if k.Source != FactMixed {
		return k.Source
	}
	if slices.Contains(k.StoredOn, platform) {
		return FactStored
	}
	return FactLive
}

// Tables returns the tables the kind reads on any platform, sorted. A stored
// kind reads none.
func (k FactKind) Tables() []string {
	var tables []string
	for _, query := range k.Live {
		tables = append(tables, query.Tables...)
	}
	slices.Sort(tables)
	return slices.Compact(tables)
}

// UnknownFactKindError says that no fact kind has the name.
type UnknownFactKindError struct{ Name string }

func (e *UnknownFactKindError) Error() string {
	return fmt.Sprintf("unknown fact kind %q", e.Name)
}

// FactKinds returns a copy of the registry.
func FactKinds() []FactKind {
	kinds := make([]FactKind, len(factKinds))
	for i, kind := range factKinds {
		kinds[i] = kind.clone()
	}
	return kinds
}

// LookupFactKind returns a copy of the named kind, or an
// *UnknownFactKindError.
func LookupFactKind(name string) (FactKind, error) {
	for _, kind := range factKinds {
		if kind.Name == name {
			return kind.clone(), nil
		}
	}
	return FactKind{}, &UnknownFactKindError{Name: name}
}

func (k FactKind) clone() FactKind {
	k.Columns = slices.Clone(k.Columns)
	k.Live = maps.Clone(k.Live)
	k.StoredOn = slices.Clone(k.StoredOn)
	for platform, query := range k.Live {
		query.Tables = slices.Clone(query.Tables)
		k.Live[platform] = query
	}
	return k
}

// ordered gives one column of the list the order, for a name that has another order, or
// none, in another kind.
func ordered(name string, order ColumnOrder, list []FactColumn) []FactColumn {
	for i := range list {
		if list[i].Name == name {
			list[i].Order = order
		}
	}
	return list
}

// columns builds a column list from name and description pairs.
func columns(pairs ...string) []FactColumn {
	list := make([]FactColumn, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		list = append(list, FactColumn{Name: pairs[i], Description: pairs[i+1], Order: columnOrders[pairs[i]]})
	}
	return list
}

func stored(name, description string, cols []FactColumn) FactKind {
	return FactKind{Name: name, Description: description, Source: FactStored, Columns: cols}
}

func live(name, description string, cols []FactColumn, queries map[string]LiveQuery) FactKind {
	return FactKind{Name: name, Description: description, Source: FactLive, Columns: cols, Live: queries}
}

func query(sql string, tables ...string) LiveQuery {
	return LiveQuery{SQL: sql, Tables: tables}
}

// storedOn makes a live kind mixed: on the platforms it is read from stored DNA, not
// asked of the device. StoredFacts knows the fragment.
func storedOn(kind FactKind, platforms ...string) FactKind {
	kind.Source = FactMixed
	kind.StoredOn = platforms
	return kind
}

// unableColumn is a column beside the ones of the kind: empty in a row of the fact, and
// the reason in a row that says the device cannot tell it. SetLive takes it out.
const unableColumn = "cfgms_cannot_tell"

// orUnable makes a query that starts with SELECT return its rows where the condition able
// holds, and the reason unable in unableColumn where it does not. able is never NULL.
func orUnable(able, unable string, q LiveQuery) LiveQuery {
	q.Unable = unable
	q.SQL = "SELECT CASE WHEN " + able + " THEN '' ELSE " + quoted(unable) + " END AS " + unableColumn + ", " +
		strings.TrimPrefix(q.SQL, "SELECT ")
	return q
}

// fromOrNull starts the FROM of a query that needs a row also when its table is empty:
// all columns of the table are NULL there. The table and "ON one = 1" follow it.
const fromOrNull = "FROM (SELECT 1 AS one) LEFT JOIN "

// private marks the kind as private.
func private(kind FactKind) FactKind {
	kind.Private = true
	return kind
}

// onAll is one query that runs on linux, darwin and windows.
func onAll(q LiveQuery) map[string]LiveQuery {
	return map[string]LiveQuery{"linux": q, "darwin": q, "windows": q}
}

// onUnix is one query for linux and darwin, over a table that a query on
// windows may not use.
func onUnix(q LiveQuery) map[string]LiveQuery {
	return map[string]LiveQuery{"linux": q, "darwin": q}
}

var factKinds = slices.Concat(storedFactKinds, hardwareFactKinds, networkFactKinds,
	softwareFactKinds, activityFactKinds, securityFactKinds)

var storedFactKinds = []FactKind{
	stored("os", "Operating system of the device (fragment host:os).", ordered("version", OrderRelease, columns(
		"os", "operating system family",
		"name", "operating system name",
		"version", "operating system version",
		"kernel_version", "kernel version",
		"build", "operating system build",
		"hostname", "observed hostname",
		"domain_name", "directory domain the device is joined to",
	))),
	stored("hardware", "System, board and firmware identity (fragment host:bios).", columns(
		"manufacturer", "system manufacturer",
		"model", "system model",
		"serial_number", "system serial number",
		"bios_vendor", "firmware vendor",
		"bios_version", "firmware version",
		"virtualization_type", "virtualization platform, if any",
	)),
	stored("cpu", "Processor of the device (fragment host:cpu).", columns(
		"model", "processor model",
		"vendor", "processor vendor",
		"arch", "processor architecture",
		"physical_cores", "number of physical cores",
		"logical_cores", "number of logical processors",
	)),
	stored("memory", "Physical memory of the device (fragment host:memory).", columns(
		"total_bytes", "total physical memory in bytes",
		"module_count", "number of memory modules",
	)),
	stored("custom_properties", "Tags an operator assigned to the device, one row per tag.", columns(
		"name", "the tag",
	)),
}
