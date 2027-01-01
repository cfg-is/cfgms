// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package osquery: catalog.go defines the named queries of the REST route
// POST /api/v1/osquery/query.
//
// # Governance
//
// The catalog is compiled into the controller and is not runtime-configurable:
// adding a query is a code change. A steward does not know the catalog. It gets
// the query text and checks it again with CheckQuery.
//
// # Parameters
//
// The value of a parameter must be one of a closed list (ParamTypeEnum). So no text
// that a caller writes becomes part of a query.
package osquery

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ParamType names how the value of a catalog parameter is validated.
type ParamType int

// ParamTypeEnum requires the value to be exactly one of a closed list.
const ParamTypeEnum ParamType = iota

// ParamSchema describes the validation rule for one catalog query parameter.
type ParamSchema struct {
	Type ParamType

	// AllowedValues is the closed list of accepted values.
	AllowedValues []string
}

// CatalogEntry is one named entry in the catalog registry.
// A caller of the REST API names an entry and never sends SQL. The SQL that the
// controller builds from the entry goes to the steward, which checks it again.
type CatalogEntry struct {
	// ID is the stable, human-readable name a caller of the REST API gives.
	ID string

	// query is the SQL template that BuildQuery fills with the
	// parameters. It is not exported: callers obtain the final query text only
	// after admission validation succeeds, via CatalogEntry.BuildQuery.
	// Parameter placeholders use the form {{param_name}}.
	query string

	// Params maps each parameter name to its validation schema.
	Params map[string]ParamSchema

	// Platforms names the platforms (GOOS values) the entry exists for. Empty
	// means every steward platform.
	Platforms []string
}

// allPlatforms are the platforms of an entry that names none.
var allPlatforms = []string{"darwin", "linux", "windows"}

// platforms returns the platforms the entry exists for, sorted.
func (e *CatalogEntry) platforms() []string {
	if len(e.Platforms) == 0 {
		return slices.Clone(allPlatforms)
	}
	return slices.Clone(e.Platforms)
}

// Check fills the entry with params and returns the checked query for a platform
// (a GOOS value). Like BuildQuery it expects params that passed ValidateParams.
func (e *CatalogEntry) Check(platform string, params map[string]string) (*CheckedQuery, error) {
	if !slices.Contains(allPlatforms, platform) {
		return nil, refuse("queries are not supported on this platform")
	}
	if platforms := e.platforms(); !slices.Contains(platforms, platform) {
		return nil, refuse("the catalog query %s exists only for %s", e.ID, strings.Join(platforms, ", "))
	}
	return CheckQuery(platform, TablesForPlatform(platform), e.BuildQuery(params))
}

// Validate checks that value satisfies the schema for the named parameter.
// Returns a non-nil error if the value is rejected; the error message is safe
// to include in a log entry after wrapping with logging.SanitizeLogValue.
func (s ParamSchema) Validate(name, value string) error {
	if s.Type != ParamTypeEnum {
		return fmt.Errorf("parameter %q: unknown param type %d", name, s.Type)
	}
	if !slices.Contains(s.AllowedValues, value) {
		return fmt.Errorf("parameter %q: value is not in the allowed set", name)
	}
	return nil
}

// BuildQuery substitutes validated parameters into the query template and
// returns the final SQL string. That text still has to pass CheckQuery before a
// Runner accepts it.
//
// BuildQuery must only be called after all parameters have been validated with
// ValidateParams: it performs no validation itself. The REST handler of the
// controller does that before it uses an entry.
func (e *CatalogEntry) BuildQuery(params map[string]string) string {
	q := e.query
	for k, v := range params {
		q = strings.ReplaceAll(q, "{{"+k+"}}", v)
	}
	return q
}

// catalogRegistry is the fixed set of named queries. Every entry must pass
// CheckQuery on each platform it names; a test runs them all against the schema of
// the pinned release. The entries have no LIMIT on lists: the runner cuts a long
// answer and marks it partial, a LIMIT would cut it silently.
var catalogRegistry = map[string]*CatalogEntry{
	// host_info: point-in-time OS and hardware identity facts. No parameters. The
	// kernel version is a subquery, because a device without a readable kernel
	// image has no row in kernel_info and would lose its whole answer in a join.
	"host_info": {
		ID: "host_info",
		query: "SELECT system_info.hostname, os_version.name AS os_name, os_version.platform, " +
			"os_version.platform_like, os_version.version, os_version.build, os_version.arch, " +
			"(SELECT kernel_info.version FROM kernel_info) AS kernel_version " +
			"FROM os_version, system_info LIMIT 1",
	},

	// process_list: running processes visible to osquery. Requires a name_prefix
	// enum parameter to limit output to a declared set of process name prefixes.
	// The caller must always supply name_prefix; callers that need all processes
	// should use separate catalog entries per prefix. It has no path column:
	// no query may read it on Windows (tables.go).
	"process_list": {
		ID: "process_list",
		query: "SELECT pid, name, cmdline, uid, state, resident_size " +
			"FROM processes WHERE name LIKE '{{name_prefix}}%' ORDER BY name",
		Params: map[string]ParamSchema{
			"name_prefix": {
				Type: ParamTypeEnum,
				AllowedValues: []string{
					"cfgms",
					"osquery",
					"steward",
					"controller",
				},
			},
		},
	},

	// listening_ports: network ports currently open for inbound connections.
	// Requires a protocol_num enum parameter: "6" for TCP, "17" for UDP.
	// The caller must always supply protocol_num; osquery stores protocol as an
	// IANA protocol number (RFC 790), not a name string.
	"listening_ports": {
		ID: "listening_ports",
		query: "SELECT pid, port, protocol, family, address " +
			"FROM listening_ports WHERE protocol = {{protocol_num}} ORDER BY port",
		Params: map[string]ParamSchema{
			// osquery listening_ports.protocol is numeric: 6=TCP, 17=UDP (RFC 790).
			"protocol_num": {
				Type:          ParamTypeEnum,
				AllowedValues: []string{"6", "17"},
			},
		},
	},

	// installed_packages: the packages of the system package manager. No
	// parameters.
	"installed_packages": {
		ID:        "installed_packages",
		Platforms: []string{"linux"},
		query:     "SELECT name, version, source, arch FROM deb_packages UNION SELECT name, version, source, arch FROM rpm_packages ORDER BY name",
	},
}

// LookupCatalogEntry returns the CatalogEntry for the given id, or an error
// if the id is not registered. This is the first gate in the front-door
// admission check — it must be called before any parameter validation.
func LookupCatalogEntry(id string) (*CatalogEntry, error) {
	entry, ok := catalogRegistry[id]
	if !ok {
		return nil, fmt.Errorf("catalog: unknown query id %q", id)
	}
	return entry, nil
}

// ValidateParams checks that every key in params is declared in entry.Params
// and that every value satisfies its declared schema. It also rejects params
// that are present in the request but not declared in the catalog entry (no
// silent extra parameters). Returns on the first validation failure.
//
// ValidateParams must be called as part of the same admission step as
// LookupCatalogEntry — never after the entry's query text has been accessed.
func ValidateParams(entry *CatalogEntry, params map[string]string) error {
	// Reject undeclared parameters — defense in depth against parameter injection
	// via names not in the schema.
	for name := range params {
		if _, ok := entry.Params[name]; !ok {
			return fmt.Errorf("catalog: parameter %q is not declared for query %q", name, entry.ID)
		}
	}
	// Validate each declared parameter that has a provided value.
	for name, schema := range entry.Params {
		value, provided := params[name]
		if !provided {
			// Missing declared parameter — the template will contain an unreplaced
			// placeholder. Reject to prevent partial substitution.
			return fmt.Errorf("catalog: required parameter %q not provided for query %q", name, entry.ID)
		}
		if err := schema.Validate(name, value); err != nil {
			return err
		}
	}
	return nil
}

// CatalogSummary is the admin-facing description of one catalog entry: its id
// and parameter schema. The SQL text is never exposed.
type CatalogSummary struct {
	ID     string         `json:"id"`
	Params []ParamSummary `json:"params"`
	// Platforms names the platforms (GOOS values) the entry exists for.
	Platforms []string `json:"platforms"`
}

// ParamSummary describes one catalog parameter. Type is always "enum".
type ParamSummary struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	AllowedValues []string `json:"allowed_values,omitempty"`
}

// ListCatalog returns a summary of every registered catalog entry, sorted by
// ID, with each entry's params sorted by name.
func ListCatalog() []CatalogSummary {
	out := make([]CatalogSummary, 0, len(catalogRegistry))
	for _, entry := range catalogRegistry {
		sum := CatalogSummary{ID: entry.ID, Params: make([]ParamSummary, 0, len(entry.Params)), Platforms: entry.platforms()}
		for name, schema := range entry.Params {
			sum.Params = append(sum.Params, ParamSummary{Name: name, Type: "enum", AllowedValues: slices.Clone(schema.AllowedValues)})
		}
		sort.Slice(sum.Params, func(i, j int) bool { return sum.Params[i].Name < sum.Params[j].Name })
		out = append(out, sum)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
