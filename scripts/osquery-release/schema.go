// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
)

// maxSpecSize bounds one .table file. The largest of 5.24.1 has about 6 kB.
const maxSpecSize = 1 << 20

// allPlatforms holds the GOOS values of the schema, sorted.
var allPlatforms = []string{"darwin", "linux", "windows"}

// dirPlatforms gives the platforms of the tables in one directory of the specs.
var dirPlatforms = map[string][]string{
	".":       allPlatforms,
	"utility": allPlatforms,
	"posix":   {"darwin", "linux"},
	"linwin":  {"linux", "windows"},
	"macwin":  {"darwin", "windows"},
	"darwin":  {"darwin"},
	"linux":   {"linux"},
	"windows": {"windows"},
}

// ignoredFiles are the files of the specs directory that hold no table.
var ignoredFiles = []string{"CMakeLists.txt", "denylist"}

// platformNames maps the platform names of extended_schema to GOOS values.
var platformNames = map[string][]string{
	"LINUX":   {"linux"},
	"DARWIN":  {"darwin"},
	"WINDOWS": {"windows"},
	"POSIX":   {"darwin", "linux"},
}

// columnTypes maps the type names of the specs to the SQL types that osquery
// declares for them.
var columnTypes = map[string]string{
	"TEXT":            "TEXT",
	"DATE":            "TEXT",
	"DATETIME":        "TEXT",
	"INTEGER":         "INTEGER",
	"BIGINT":          "BIGINT",
	"UNSIGNED_BIGINT": "UNSIGNED BIGINT",
	"DOUBLE":          "DOUBLE",
	"BLOB":            "BLOB",
}

// steeringOptions are the column options of a column that steers what the table
// reads, or that SELECT * does not show.
var steeringOptions = []string{"additional", "required", "hidden"}

var knownAttributes = []string{
	"cacheable", "event_subscriber", "generator", "no_pkey", "strongly_typed_rows", "user_data", "utility",
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// schemaColumn is one column. Platforms is set when the column exists only on
// some platforms of the table. Aliases are other names osquery accepts for it.
type schemaColumn struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Platforms []string `json:"platforms,omitempty"`
	Steering  bool     `json:"steering,omitempty"`
	Aliases   []string `json:"aliases,omitempty"`
}

type schemaTable struct {
	Platforms []string       `json:"platforms"`
	Columns   []schemaColumn `json:"columns"`
}

func runSchema(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("schema", flag.ContinueOnError)
	specs := flags.String("specs", "", "the specs directory of the osquery source archive")
	out := flags.String("out", "", "the schema file to write")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *specs == "" || *out == "" || flags.NArg() > 0 {
		return errors.New("usage: osquery-release schema --specs <dir> --out <file>")
	}
	root, err := os.OpenRoot(*specs)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }() // read only, nothing to lose

	tables, err := readSpecs(root.FS())
	if err != nil {
		return err
	}
	data, err := encodeSchema(tables)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil { // #nosec G306 -- a tracked source file
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote %d tables to %s\n", len(tables), *out)
	return err
}

// readSpecs parses every .table file below dir. A file or directory it does
// not know is an error, so a new release cannot lose a table without notice.
func readSpecs(dir fs.FS) (map[string]schemaTable, error) {
	tables := map[string]schemaTable{}
	err := fs.WalkDir(dir, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if _, ok := dirPlatforms[name]; !ok {
				return fmt.Errorf("%s: unknown directory", name)
			}
			return nil
		}
		if slices.Contains(ignoredFiles, name) {
			return nil
		}
		return readSpec(dir, name, entry, tables)
	})
	if err == nil && len(tables) == 0 {
		err = errors.New("no .table files found")
	}
	return tables, err
}

func readSpec(dir fs.FS, name string, entry fs.DirEntry, tables map[string]schemaTable) error {
	if path.Ext(name) != ".table" || !entry.Type().IsRegular() {
		return fmt.Errorf("%s: unknown file", name)
	}
	info, err := entry.Info()
	if err != nil {
		return err
	}
	if info.Size() > maxSpecSize {
		return fmt.Errorf("%s: file is too large", name)
	}
	src, err := fs.ReadFile(dir, name)
	if err != nil {
		return err
	}
	tableName, table, err := parseTable(string(src), dirPlatforms[path.Dir(name)])
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if _, dup := tables[tableName]; dup {
		return fmt.Errorf("%s: table %s is defined twice", name, tableName)
	}
	tables[tableName] = table
	return nil
}

// encodeSchema writes one line per table, so that a new release gives a
// readable diff.
func encodeSchema(tables map[string]schemaTable) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString("{\n")
	for i, name := range slices.Sorted(maps.Keys(tables)) {
		if i > 0 {
			b.WriteString(",\n")
		}
		line, err := json.Marshal(tables[name])
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "%q: %s", name, line)
	}
	b.WriteString("\n}\n")
	return b.Bytes(), nil
}

// tableSpec collects what the calls of one .table file define.
type tableSpec struct {
	name  string
	table schemaTable
	seen  map[string]bool
}

// specCalls maps each call of the language to its handler.
var specCalls = map[string]func(*tableSpec, *specCall) error{
	"table_name":      (*tableSpec).tableName,
	"schema":          (*tableSpec).schema,
	"extended_schema": (*tableSpec).extendedSchema,
	"attributes":      (*tableSpec).attributes,
	"description":     (*tableSpec).ignoreText,
	"notes":           (*tableSpec).ignoreText,
	"examples":        (*tableSpec).ignoreTexts,
	"fuzz_paths":      (*tableSpec).ignoreTexts,
	"implementation":  (*tableSpec).implementation,
}

func parseTable(src string, platforms []string) (string, schemaTable, error) {
	calls, err := parseSpec(src)
	if err != nil {
		return "", schemaTable{}, err
	}
	spec := &tableSpec{table: schemaTable{Platforms: platforms}, seen: map[string]bool{}}
	for i := range calls {
		if err := spec.apply(&calls[i]); err != nil {
			return "", schemaTable{}, fmt.Errorf("line %d: %s: %w", calls[i].line, calls[i].fn, err)
		}
	}
	for _, need := range []string{"table_name", "schema", "implementation"} {
		if !spec.seen[need] {
			return "", schemaTable{}, fmt.Errorf("the file has no %s", need)
		}
	}
	return spec.name, spec.table, nil
}

func (s *tableSpec) apply(call *specCall) error {
	handler, ok := specCalls[call.fn]
	if !ok {
		return errors.New("unknown call")
	}
	if s.seen[call.fn] && call.fn != "extended_schema" {
		return errors.New("used twice in one file")
	}
	if call.fn == "extended_schema" && !s.seen["schema"] {
		return errors.New("used before schema")
	}
	s.seen[call.fn] = true
	return handler(s, call)
}

// check fails unless the call has count plain arguments and only the named
// arguments that are listed.
func (c *specCall) check(count int, named ...string) error {
	if len(c.args) != count {
		return fmt.Errorf("has %d plain arguments, expected %d", len(c.args), count)
	}
	for name := range c.kwargs {
		if !slices.Contains(named, name) {
			return fmt.Errorf("unknown argument %q", name)
		}
	}
	return nil
}

func (s *tableSpec) tableName(call *specCall) error {
	if err := call.check(1, "aliases"); err != nil {
		return err
	}
	name, err := identifierOf(call.args[0])
	if err != nil {
		return err
	}
	if _, err := textsOf(call.kwargs, "aliases"); err != nil {
		return err
	}
	s.name = name
	return nil
}

func (s *tableSpec) schema(call *specCall) error {
	if err := call.check(1); err != nil {
		return err
	}
	return s.addColumns(call.args[0], nil)
}

func (s *tableSpec) extendedSchema(call *specCall) error {
	if err := call.check(2); err != nil {
		return err
	}
	platforms, err := platformsOf(call.args[0])
	if err != nil {
		return err
	}
	for _, platform := range platforms {
		if !slices.Contains(s.table.Platforms, platform) {
			return fmt.Errorf("the table does not exist on %s", platform)
		}
	}
	return s.addColumns(call.args[1], platforms)
}

func (s *tableSpec) attributes(call *specCall) error {
	if err := call.check(0, knownAttributes...); err != nil {
		return err
	}
	for name := range call.kwargs {
		if _, err := boolOf(call.kwargs, name); err != nil {
			return err
		}
	}
	return nil
}

func (s *tableSpec) implementation(call *specCall) error {
	if err := call.check(1, "generator"); err != nil {
		return err
	}
	if _, err := boolOf(call.kwargs, "generator"); err != nil {
		return err
	}
	return expectText(call.args[0])
}

// ignoreText and ignoreTexts check calls that say nothing about the schema.
func (s *tableSpec) ignoreText(call *specCall) error {
	if err := call.check(1); err != nil {
		return err
	}
	return expectText(call.args[0])
}

func (s *tableSpec) ignoreTexts(call *specCall) error {
	if err := call.check(1); err != nil {
		return err
	}
	_, err := textList(call.args[0])
	return err
}

func (s *tableSpec) addColumns(list specValue, platforms []string) error {
	if list.kind != valueList {
		return errors.New("expected a list of columns")
	}
	for _, item := range list.list {
		if item.kind != valueCall {
			return errors.New("expected Column or ForeignKey")
		}
		if err := s.addColumn(item.call, platforms); err != nil {
			return fmt.Errorf("line %d: %s: %w", item.call.line, item.call.fn, err)
		}
	}
	return nil
}

func (s *tableSpec) addColumn(call *specCall, platforms []string) error {
	switch call.fn {
	case "ForeignKey":
		return checkForeignKey(call)
	case "Column":
	default:
		return errors.New("unknown call, expected Column or ForeignKey")
	}
	column, err := parseColumn(call)
	if err != nil {
		return err
	}
	for _, other := range s.table.Columns {
		if other.Name == column.Name {
			return fmt.Errorf("column %s is defined twice", column.Name)
		}
	}
	column.Platforms = platforms
	s.table.Columns = append(s.table.Columns, column)
	return nil
}

func checkForeignKey(call *specCall) error {
	if err := call.check(0, "column", "table"); err != nil {
		return err
	}
	for name, value := range call.kwargs {
		if err := expectText(value); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	return nil
}

func parseColumn(call *specCall) (schemaColumn, error) {
	var column schemaColumn
	// The description, the third argument, is optional.
	count := min(max(len(call.args), 2), 3)
	err := call.check(count, "additional", "required", "hidden", "index", "optimized", "collate", "aliases")
	if err != nil {
		return column, err
	}
	if column.Name, err = identifierOf(call.args[0]); err != nil {
		return column, err
	}
	sqlType, ok := columnTypes[call.args[1].name]
	if !ok || call.args[1].kind != valueName {
		return column, fmt.Errorf("column %s has an unknown type", column.Name)
	}
	column.Type = sqlType
	if count == 3 {
		if err := expectText(call.args[2]); err != nil {
			return column, err
		}
	}
	return column, column.readOptions(call.kwargs)
}

func (c *schemaColumn) readOptions(options map[string]specValue) error {
	for _, name := range slices.Concat(steeringOptions, []string{"index", "optimized"}) {
		set, err := boolOf(options, name)
		if err != nil {
			return err
		}
		c.Steering = c.Steering || (set && slices.Contains(steeringOptions, name))
	}
	if collate, ok := options["collate"]; ok {
		if err := expectText(collate); err != nil {
			return err
		}
	}
	aliases, err := textsOf(options, "aliases")
	if err != nil {
		return err
	}
	for _, alias := range aliases {
		if !identifier.MatchString(alias) {
			return fmt.Errorf("alias %q is not a plain name", alias)
		}
	}
	c.Aliases = aliases
	return nil
}

func expectText(v specValue) error {
	if v.kind != valueString {
		return errors.New("expected a string")
	}
	return nil
}

func identifierOf(v specValue) (string, error) {
	if err := expectText(v); err != nil {
		return "", err
	}
	if !identifier.MatchString(v.str) {
		return "", fmt.Errorf("%q is not a plain name", v.str)
	}
	return v.str, nil
}

func boolOf(options map[string]specValue, name string) (bool, error) {
	v, ok := options[name]
	if !ok {
		return false, nil
	}
	if v.kind != valueName || (v.name != "True" && v.name != "False") {
		return false, fmt.Errorf("%s: expected True or False", name)
	}
	return v.name == "True", nil
}

func textsOf(options map[string]specValue, name string) ([]string, error) {
	v, ok := options[name]
	if !ok {
		return nil, nil
	}
	return textList(v)
}

func textList(v specValue) ([]string, error) {
	if v.kind != valueList {
		return nil, errors.New("expected a list of strings")
	}
	texts := make([]string, 0, len(v.list))
	for _, item := range v.list {
		if err := expectText(item); err != nil {
			return nil, err
		}
		texts = append(texts, item.str)
	}
	return texts, nil
}

// platformsOf reads LINUX, DARWIN, WINDOWS, POSIX or a sum of them.
func platformsOf(v specValue) ([]string, error) {
	parts := []specValue{v}
	if v.kind == valueSum {
		parts = v.list
	}
	var platforms []string
	for _, part := range parts {
		known, ok := platformNames[part.name]
		if !ok || part.kind != valueName {
			return nil, errors.New("unknown platform")
		}
		platforms = append(platforms, known...)
	}
	slices.Sort(platforms)
	return slices.Compact(platforms), nil
}
