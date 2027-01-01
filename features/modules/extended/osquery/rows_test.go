// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func keepAll(_, _ []string) bool { return true }

func rowsOf(n int, value string) []map[string]string {
	rows := make([]map[string]string, n)
	for i := range rows {
		rows[i] = map[string]string{"c": value}
	}
	return rows
}

func TestTable_RoundTrip(t *testing.T) {
	rows := []map[string]string{{"b": "<\"2\n", "a": "1"}, {"a": "é"}, {}}
	enc, err := EncodeTable(rows)
	require.NoError(t, err)
	assert.Empty(t, enc.Cut)
	table, err := DecodeTable(enc.JSON, keepAll)
	require.NoError(t, err)
	assert.Equal(t, &Table{Columns: []string{"a", "b"}, Rows: [][]string{{"1", "<\"2\n"}, {"é", ""}, {"", ""}}}, table,
		"a value that osquery did not give is an empty string")

	enc, err = EncodeTable(nil)
	require.NoError(t, err)
	assert.Empty(t, enc.Cut)
	table, err = DecodeTable(enc.JSON, keepAll)
	require.NoError(t, err)
	assert.Empty(t, table.Rows)
}

func TestEncodeTable_Limits(t *testing.T) {
	enc, err := EncodeTable(rowsOf(MaxAnswerRows, "v"))
	require.NoError(t, err)
	assert.Empty(t, enc.Cut)
	table, err := DecodeTable(enc.JSON, keepAll)
	require.NoError(t, err)
	assert.Len(t, table.Rows, MaxAnswerRows)

	enc, err = EncodeTable(rowsOf(MaxAnswerRows+1, "v"))
	require.NoError(t, err)
	assert.Contains(t, enc.Cut, "row limit of 5000")
	table, err = DecodeTable(enc.JSON, keepAll)
	require.NoError(t, err)
	assert.Len(t, table.Rows, MaxAnswerRows)

	enc, err = EncodeTable(rowsOf(100, strings.Repeat("x", 64<<10)))
	require.NoError(t, err)
	assert.Contains(t, enc.Cut, "size limit")
	assert.LessOrEqual(t, len(enc.JSON), MaxAnswerBytes)
	assert.Greater(t, len(enc.JSON), MaxAnswerBytes-(65<<10))
	table, err = DecodeTable(enc.JSON, keepAll)
	require.NoError(t, err)
	assert.Len(t, table.Rows, 63)
	assert.Equal(t, 63, enc.Rows)

	// One value that is too big leaves nothing.
	enc, err = EncodeTable(rowsOf(1, strings.Repeat("x", MaxAnswerBytes)))
	require.NoError(t, err)
	assert.NotEmpty(t, enc.Cut)
	table, err = DecodeTable(enc.JSON, keepAll)
	require.NoError(t, err)
	assert.Empty(t, table.Rows)
}

func TestEncodeTable_RefusesColumnsNobodyDecodes(t *testing.T) {
	wide := map[string]string{}
	for i := range maxColumns + 1 {
		wide[fmt.Sprintf("c%d", i)] = ""
	}
	for name, row := range map[string]map[string]string{
		"no name": {"": "1"}, "long name": {strings.Repeat("x", maxColumnNameBytes+1): "1"}, "too many": wide,
	} {
		_, err := EncodeTable([]map[string]string{row})
		assert.ErrorIs(t, err, ErrColumns, name)
	}
	delete(wide, "c0")
	enc, err := EncodeTable([]map[string]string{wide, {strings.Repeat("x", maxColumnNameBytes): "1"}})
	assert.ErrorIs(t, err, ErrColumns, "257 columns over two rows")
	assert.Empty(t, enc)
}

func TestDecodeTable_RefusesWhatNobodyEncodes(t *testing.T) {
	names := make([]string, maxColumns+1)
	for i := range names {
		names[i] = fmt.Sprintf(`"c%d"`, i)
	}
	tests := map[string]string{
		"nothing":           ``,
		"no object":         `[]`,
		"rows first":        `{"rows":[],"columns":[]}`,
		"no rows":           `{"columns":["a"]}`,
		"another key":       `{"columns":["a"],"data":[]}`,
		"more keys":         `{"columns":["a"],"rows":[],"rows":[]}`,
		"data after it":     `{"columns":["a"],"rows":[]}{}`,
		"cut off":           `{"columns":["a"],"rows":[["1"]`,
		"column number":     `{"columns":[1],"rows":[]}`,
		"column twice":      `{"columns":["a","a"],"rows":[]}`,
		"column empty":      `{"columns":[""],"rows":[]}`,
		"column long":       `{"columns":["` + strings.Repeat("x", maxColumnNameBytes+1) + `"],"rows":[]}`,
		"too many columns":  `{"columns":[` + strings.Join(names, ",") + `],"rows":[]}`,
		"short row":         `{"columns":["a","b"],"rows":[["1"]]}`,
		"long row":          `{"columns":["a","b"],"rows":[["1","2","3"]]}`,
		"row is an object":  `{"columns":["a"],"rows":[{"a":"1"}]}`,
		"value is null":     `{"columns":["a"],"rows":[[null]]}`,
		"value is a number": `{"columns":["a"],"rows":[[1]]}`,
		"value is a list":   `{"columns":["a"],"rows":[[["1"]]]}`,
		"too many rows":     `{"columns":["a"],"rows":[["1"]` + strings.Repeat(`,["1"]`, MaxAnswerRows) + `]}`,
		"too many bytes":    `{"columns":["a"],"rows":[]}` + strings.Repeat(" ", MaxAnswerBytes),
	}
	for name, data := range tests {
		table, err := DecodeTable([]byte(data), keepAll)
		assert.ErrorIs(t, err, ErrMalformedTable, name)
		assert.Nil(t, table, name)
	}
}

// TestDecodeTable_StopsWhenTold proves that nothing after the first refused row is
// read.
func TestDecodeTable_StopsWhenTold(t *testing.T) {
	asked := 0
	table, err := DecodeTable([]byte(`{"columns":["a"],"rows":[["1"],["2"],["3"],[broken`), func(columns, row []string) bool {
		asked++
		assert.Equal(t, []string{"a"}, columns)
		return row[0] != "2"
	})
	require.NoError(t, err)
	assert.Equal(t, &Table{Columns: []string{"a"}, Rows: [][]string{{"1"}}}, table)
	assert.Equal(t, 2, asked)
}
