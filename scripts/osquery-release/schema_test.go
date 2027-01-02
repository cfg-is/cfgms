// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const minimalSpec = `table_name("t")
schema([Column("a", TEXT, "A")])
implementation("t@genT")
`

// writeSpecs writes a specs directory from path to content.
func writeSpecs(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
	}
	return dir
}

func TestRunSchema_ReadsTheWholeLanguage(t *testing.T) {
	specs := writeSpecs(t, map[string]string{
		"CMakeLists.txt": "not a table",
		"denylist":       "example",
		"full.table": `# A comment with "quotes" and (brackets
table_name("full", aliases=["old_name"])
description("Two " 'literals'
            " and an \"escape\".") # trailing comment
schema([
    Column("path", TEXT, "It's, a [path] (really)", required=True,
        index=True, aliases=["file", "name"]),
    Column("plain", UNSIGNED_BIGINT),
    Column("off", DOUBLE, "x", hidden=False, collate="nocase", optimized=True),
    ForeignKey(column="path", table="other"),
])
extended_schema(LINUX + DARWIN,[
    Column("both", BLOB, "x", hidden=True),
])
extended_schema(POSIX, [Column("posix", DATE, "x", additional=True)])
extended_schema(WINDOWS, [Column("win", DATETIME, "x")])
attributes(cacheable=True, utility=False)
implementation("a/b@C::genFull", generator=True)
fuzz_paths([])
notes("x")
examples([
  '''select *
     from full''',
  ("select "
   "1"),
])
`,
		"posix/p.table":  minimalSpec,
		"linwin/l.table": `table_name("l")` + "\n" + `schema([Column("a", INTEGER, "A")])` + "\n" + `implementation("t@genT")`,
	})
	out := filepath.Join(t.TempDir(), "schema.json")
	var stdout bytes.Buffer
	require.NoError(t, run([]string{"schema", "--specs", specs, "--out", out}, &stdout))
	assert.Contains(t, stdout.String(), "wrote 3 tables")

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	var got map[string]schemaTable
	require.NoError(t, json.Unmarshal(data, &got))
	posix := []string{"darwin", "linux"}
	assert.Equal(t, map[string]schemaTable{
		"full": {Platforms: allPlatforms, Columns: []schemaColumn{
			{Name: "path", Type: "TEXT", Steering: true, Aliases: []string{"file", "name"}},
			{Name: "plain", Type: "UNSIGNED BIGINT"},
			{Name: "off", Type: "DOUBLE"},
			{Name: "both", Type: "BLOB", Platforms: posix, Steering: true},
			{Name: "posix", Type: "TEXT", Platforms: posix, Steering: true},
			{Name: "win", Type: "TEXT", Platforms: []string{"windows"}},
		}},
		"t": {Platforms: posix, Columns: []schemaColumn{{Name: "a", Type: "TEXT"}}},
		"l": {Platforms: []string{"linux", "windows"}, Columns: []schemaColumn{{Name: "a", Type: "INTEGER"}}},
	}, got)
}

func TestParseTable_RefusesWhatItDoesNotKnow(t *testing.T) {
	column := func(text string) string {
		return "table_name(\"t\")\nschema([" + text + "])\nimplementation(\"t@genT\")\n"
	}
	tests := map[string]struct{ spec, want string }{
		"unknown call":             {minimalSpec + `surprise("x")`, "unknown call"},
		"unknown column option":    {column(`Column("a", TEXT, "A", secret=True)`), `unknown argument "secret"`},
		"unknown type":             {column(`Column("a", JSON, "A")`), "unknown type"},
		"type as a string":         {column(`Column("a", "TEXT", "A")`), "unknown type"},
		"option is not a boolean":  {column(`Column("a", TEXT, "A", hidden=1)`), "expected True or False"},
		"option is an expression":  {column(`Column("a", TEXT, "A", hidden=not False)`), `expected "," or ")"`},
		"bad column name":          {column(`Column("a\"", TEXT, "A")`), "not a plain name"},
		"bad alias":                {column(`Column("a", TEXT, "A", aliases=["b c"])`), "not a plain name"},
		"column twice":             {column(`Column("a", TEXT, "A"), Column("a", TEXT, "A")`), "defined twice"},
		"too many arguments":       {column(`Column("a", TEXT, "A", [], [])`), "plain arguments"},
		"other object":             {column(`Index("a")`), "expected Column or ForeignKey"},
		"bare name in the list":    {column(`columns`), "expected Column or ForeignKey"},
		"bad foreign key":          {column(`ForeignKey(column=1)`), "expected a string"},
		"unknown foreign key part": {column(`ForeignKey(on="a")`), "unknown argument"},
		"unknown attribute":        {minimalSpec + `attributes(magic=True)`, "unknown argument"},
		"unknown platform":         {minimalSpec + `extended_schema(FREEBSD, [])`, "unknown platform"},
		"platform of other table":  {minimalSpec + `extended_schema(WINDOWS, [])`, "does not exist on windows"},
		"schema twice":             {minimalSpec + `schema([])`, "used twice"},
		"extended before schema":   {`extended_schema(LINUX, [])`, "used before schema"},
		"no implementation":        {"table_name(\"t\")\nschema([])\n", "no implementation"},
		"no schema":                {"table_name(\"t\")\nimplementation(\"a@b\")\n", "no schema"},
		"empty file":               {"", "no table_name"},
		"assignment":               {`x = 1`, `expected "("`},
		"import":                   {`import os`, `expected "("`},
		"two calls on one line":    {`table_name("t") schema([])`, "expected the end of the line"},
		"attribute access":         {`os.system("x")`, "unexpected character"},
		"statement separator":      {`table_name("t"); schema([])`, "unexpected character"},
		"string without end":       {"table_name(\"t\nschema([])", "string without an end"},
		"triple string no end":     {`notes("""x")`, "string without an end"},
		"hex escape":               {`table_name("\x41")`, "not supported"},
		"tuple":                    {`description(("a", "b"))`, `expected ")"`},
		"open bracket":             {`table_name("t"`, `expected "," or ")"`},
		"extra bracket":            {`)`, "without an opening one"},
		"plain after named":        {`implementation(generator=True, "a@b")`, "plain argument after a named one"},
		"argument twice":           {`attributes(utility=True, utility=True)`, "given twice"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, _, err := parseTable(tt.spec, []string{"darwin", "linux"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestRunSchema_RefusesUnknownFiles(t *testing.T) {
	tests := map[string]struct {
		files map[string]string
		want  string
	}{
		"unknown directory": {map[string]string{"freebsd/t.table": minimalSpec}, "unknown directory"},
		"unknown file":      {map[string]string{"t.table": minimalSpec, "extra.txt": ""}, "unknown file"},
		"same table twice":  {map[string]string{"linux/t.table": minimalSpec, "darwin/t.table": minimalSpec}, "defined twice"},
		"no tables":         {map[string]string{"denylist": ""}, "no .table files"},
		"broken table":      {map[string]string{"linux/t.table": "table_name("}, "linux/t.table: line 1"},
		"huge file":         {map[string]string{"t.table": string(make([]byte, maxSpecSize+1))}, "too large"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "schema.json")
			err := run([]string{"schema", "--specs", writeSpecs(t, tt.files), "--out", out}, &bytes.Buffer{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
			assert.NoFileExists(t, out)
		})
	}
}

func TestRun_Arguments(t *testing.T) {
	for name, tt := range map[string]struct {
		args []string
		want string
	}{
		"no subcommand":      {nil, "missing subcommand"},
		"unknown subcommand": {[]string{"nope"}, `unknown subcommand "nope"`},
		"no flags":           {[]string{"schema"}, "usage:"},
		"extra argument":     {[]string{"schema", "--specs", "a", "--out", "b", "c"}, "usage:"},
	} {
		t.Run(name, func(t *testing.T) {
			err := run(tt.args, &bytes.Buffer{})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}
