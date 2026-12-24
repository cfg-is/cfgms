// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

// TestCatalogRegistry_AllEntriesHaveIDs verifies that every catalog entry's
// registered key matches its declared ID field. A mismatch would cause lookups
// to find the wrong entry or BuildQuery to log the wrong ID.
func TestCatalogRegistry_AllEntriesHaveIDs(t *testing.T) {
	for key, entry := range catalogRegistry {
		if entry.ID != key {
			t.Errorf("catalog entry %q has mismatched ID field %q", key, entry.ID)
		}
	}
}

// TestCatalogRegistry_QueriesNonEmpty verifies that no catalog entry has an
// empty query template (which would silently execute a no-op against osquery).
func TestCatalogRegistry_QueriesNonEmpty(t *testing.T) {
	for key, entry := range catalogRegistry {
		if strings.TrimSpace(entry.query) == "" {
			t.Errorf("catalog entry %q has an empty query template", key)
		}
	}
}

// TestLookupCatalogEntry_KnownID returns the entry for a known catalog ID.
func TestLookupCatalogEntry_KnownID(t *testing.T) {
	entry, err := LookupCatalogEntry("host_info")
	if err != nil {
		t.Fatalf("LookupCatalogEntry(\"host_info\") returned error: %v", err)
	}
	if entry == nil {
		t.Fatal("LookupCatalogEntry returned nil entry for known ID")
	}
	if entry.ID != "host_info" {
		t.Errorf("entry.ID = %q, want %q", entry.ID, "host_info")
	}
}

// TestLookupCatalogEntry_UnknownID returns an error for an unrecognised catalog ID.
func TestLookupCatalogEntry_UnknownID(t *testing.T) {
	_, err := LookupCatalogEntry("not-a-real-catalog-id")
	if err == nil {
		t.Fatal("LookupCatalogEntry must return an error for an unrecognised catalog ID")
	}
	if !strings.Contains(err.Error(), "unknown query id") {
		t.Errorf("error %q does not identify the unknown-ID rejection", err.Error())
	}
}

// TestValidateParams_ValidEnum verifies that a declared enum parameter with an
// allowed value passes validation.
func TestValidateParams_ValidEnum(t *testing.T) {
	entry, err := LookupCatalogEntry("process_list")
	if err != nil {
		t.Fatalf("LookupCatalogEntry: %v", err)
	}
	if err := ValidateParams(entry, map[string]string{"name_prefix": "cfgms"}); err != nil {
		t.Errorf("valid enum value must pass: %v", err)
	}
}

// TestValidateParams_InvalidEnum rejects a value not in the enum's allowed set.
func TestValidateParams_InvalidEnum(t *testing.T) {
	entry, err := LookupCatalogEntry("process_list")
	if err != nil {
		t.Fatalf("LookupCatalogEntry: %v", err)
	}
	err = ValidateParams(entry, map[string]string{"name_prefix": "bash"})
	if err == nil {
		t.Fatal("invalid enum value must be rejected")
	}
	if !strings.Contains(err.Error(), "not in the allowed set") {
		t.Errorf("error %q does not identify the enum-rejection branch", err.Error())
	}
}

// TestValidateParams_MissingRequired rejects a request that omits a parameter
// declared as required in the catalog entry's schema.
func TestValidateParams_MissingRequired(t *testing.T) {
	entry, err := LookupCatalogEntry("process_list")
	if err != nil {
		t.Fatalf("LookupCatalogEntry: %v", err)
	}
	err = ValidateParams(entry, map[string]string{}) // "name_prefix" is required
	if err == nil {
		t.Fatal("missing required parameter must be rejected")
	}
	if !strings.Contains(err.Error(), "required parameter") {
		t.Errorf("error %q does not identify the missing-parameter rejection", err.Error())
	}
}

// TestValidateParams_UndeclaredParam rejects a parameter name not in the
// catalog entry's schema.
func TestValidateParams_UndeclaredParam(t *testing.T) {
	entry, err := LookupCatalogEntry("host_info")
	if err != nil {
		t.Fatalf("LookupCatalogEntry: %v", err)
	}
	err = ValidateParams(entry, map[string]string{"injected": "value"})
	if err == nil {
		t.Fatal("undeclared parameter must be rejected")
	}
	if !strings.Contains(err.Error(), "not declared") {
		t.Errorf("error %q does not identify the undeclared-param rejection", err.Error())
	}
}

// TestBuildQuery_SubstitutesParams verifies that BuildQuery replaces
// {{param_name}} placeholders with provided values.
func TestBuildQuery_SubstitutesParams(t *testing.T) {
	entry := &CatalogEntry{
		ID:    "test",
		query: "SELECT * FROM t WHERE name = '{{name}}' AND x = '{{x}}'",
	}
	got := entry.BuildQuery(map[string]string{"name": "foo", "x": "bar"})
	want := "SELECT * FROM t WHERE name = 'foo' AND x = 'bar'"
	if got != want {
		t.Errorf("BuildQuery = %q, want %q", got, want)
	}
}

// TestBuildQuery_NoParams verifies that BuildQuery handles entries with no
// parameters by returning the query template unchanged.
func TestBuildQuery_NoParams(t *testing.T) {
	entry, err := LookupCatalogEntry("host_info")
	if err != nil {
		t.Fatalf("LookupCatalogEntry: %v", err)
	}
	q := entry.BuildQuery(nil)
	if q == "" {
		t.Error("BuildQuery must return a non-empty query for host_info (no params)")
	}
	if strings.Contains(q, "{{") {
		t.Error("BuildQuery must not leave unreplaced placeholders for a no-param entry")
	}
}

// TestParamSchema_Enum_ValidValue passes for an allowed literal.
func TestParamSchema_Enum_ValidValue(t *testing.T) {
	s := ParamSchema{
		Type:          ParamTypeEnum,
		AllowedValues: []string{"a", "b", "c"},
	}
	if err := s.Validate("p", "b"); err != nil {
		t.Errorf("Validate allowed enum value: %v", err)
	}
}

// TestParamSchema_Enum_InvalidValue rejects a value not in the allowed set.
func TestParamSchema_Enum_InvalidValue(t *testing.T) {
	s := ParamSchema{
		Type:          ParamTypeEnum,
		AllowedValues: []string{"a", "b"},
	}
	if err := s.Validate("p", "c"); err == nil {
		t.Error("Validate must reject a value not in the allowed enum set")
	}
}

// TestParamSchema_UnknownType proves that a new type without a rule accepts nothing.
func TestParamSchema_UnknownType(t *testing.T) {
	s := ParamSchema{Type: ParamTypeEnum + 1, AllowedValues: []string{"a"}}
	if err := s.Validate("p", "a"); err == nil {
		t.Error("Validate accepted a value of an unknown type")
	}
}

func TestListCatalog_Sorted(t *testing.T) {
	list := ListCatalog()
	if len(list) != len(catalogRegistry) {
		t.Fatalf("got %d entries, want %d", len(list), len(catalogRegistry))
	}
	for i := 1; i < len(list); i++ {
		if list[i-1].ID >= list[i].ID {
			t.Errorf("entries not sorted: %q before %q", list[i-1].ID, list[i].ID)
		}
	}
	for _, e := range list {
		for i := 1; i < len(e.Params); i++ {
			if e.Params[i-1].Name >= e.Params[i].Name {
				t.Errorf("%s params not sorted", e.ID)
			}
		}
	}
}

func TestListCatalog_OmitsQueryText(t *testing.T) {
	raw, err := json.Marshal(ListCatalog())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range catalogRegistry {
		if strings.Contains(string(raw), entry.query) {
			t.Errorf("JSON contains query text of %q", entry.ID)
		}
	}
	if strings.Contains(strings.ToUpper(string(raw)), "SELECT") {
		t.Error("JSON contains SQL")
	}
}

// paramSets returns every combination of the allowed values of an entry.
func paramSets(t *testing.T, entry *CatalogEntry) []map[string]string {
	t.Helper()
	sets := []map[string]string{{}}
	for name, schema := range entry.Params {
		if schema.Type != ParamTypeEnum {
			t.Fatalf("%s: extend paramSets for the type of %s", entry.ID, name)
		}
		var next []map[string]string
		for _, set := range sets {
			for _, value := range schema.AllowedValues {
				grown := maps.Clone(set)
				grown[name] = value
				next = append(next, grown)
			}
		}
		sets = next
	}
	return sets
}

// TestCatalog_EveryEntryPassesTheCheck runs each entry with all its values on
// each platform. An entry that a platform does not have is refused there with a
// text that names its platforms.
func TestCatalog_EveryEntryPassesTheCheck(t *testing.T) {
	for id, entry := range catalogRegistry {
		for _, platform := range []string{"linux", "darwin", "windows"} {
			for _, params := range paramSets(t, entry) {
				if err := ValidateParams(entry, params); err != nil {
					t.Fatalf("%s: %v", id, err)
				}
				q, err := entry.Check(platform, params)
				if !slices.Contains(entry.platforms(), platform) {
					if !errors.Is(err, ErrQueryRefused) || !strings.Contains(err.Error(), "exists only for "+strings.Join(entry.platforms(), ", ")) {
						t.Errorf("%s on %s = %v, want a refusal that names its platforms", id, platform, err)
					}
					continue
				}
				if err != nil {
					t.Errorf("%s %v on %s: %v", id, params, platform, err)
					continue
				}
				// The steward gets the checked text and the names, and checks again.
				if _, err := CheckQuery(platform, q.Tables(), q.SQL()); err != nil {
					t.Errorf("%s on %s: the second check: %v", id, platform, err)
				}
			}
		}
	}
}

func TestCatalog_CheckRefusesUnknownPlatform(t *testing.T) {
	entry, err := LookupCatalogEntry("host_info")
	if err != nil {
		t.Fatal(err)
	}
	for _, platform := range []string{"", "freebsd"} {
		if _, err := entry.Check(platform, nil); !errors.Is(err, ErrQueryRefused) {
			t.Errorf("Check(%q) = %v, want a refusal", platform, err)
		}
	}
}

// TestCatalog_Entries is the fixed list of entries. file_info is gone: it read
// the table file, which the review blocks.
func TestCatalog_Entries(t *testing.T) {
	got := map[string][]string{}
	for _, e := range ListCatalog() {
		got[e.ID] = e.Platforms
	}
	all := []string{"darwin", "linux", "windows"}
	want := map[string][]string{
		"host_info": all, "process_list": all, "listening_ports": all, "installed_packages": {"linux"},
	}
	if !maps.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("catalog = %v, want %v", got, want)
	}
}
