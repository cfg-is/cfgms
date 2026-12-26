// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// This file is the form in which the rows of an answer travel from a steward to
// the controller: {"columns":["a","b"],"rows":[["1","2"],["3",""]]}.

const (
	// MaxAnswerRows bounds the rows of one answer.
	MaxAnswerRows = 5000
	// MaxAnswerBytes bounds the encoded rows of one answer. The controller refuses
	// a message over 8 MiB.
	MaxAnswerBytes = 4 << 20

	maxColumns         = 256
	maxColumnNameBytes = 128
)

var (
	// ErrColumns means the rows have columns that no answer may have.
	ErrColumns = errors.New("osquery: columns that cannot be sent")
	// ErrMalformedTable means encoded rows break a rule of the format.
	ErrMalformedTable = errors.New("osquery: malformed answer")
)

// Table holds rows that all have the same columns.
type Table struct {
	Columns []string
	Rows    [][]string
}

// EncodedTable is the encoded form of the first rows of an answer.
type EncodedTable struct {
	JSON []byte
	Rows int
	// Cut names the limit that left the other rows out. Empty when all are in.
	Cut string
}

// EncodeTable encodes rows, with the columns sorted by name. A value that a row does
// not have becomes an empty string. It stops at the first row over a limit.
func EncodeTable(rows []map[string]string) (EncodedTable, error) {
	var out EncodedTable
	if len(rows) > MaxAnswerRows {
		rows = rows[:MaxAnswerRows]
		out.Cut = fmt.Sprintf("row limit of %d rows reached", MaxAnswerRows)
	}
	columns := columnsOf(rows)
	if err := checkColumns(columns); err != nil {
		return EncodedTable{}, fmt.Errorf("%w: %w", ErrColumns, err)
	}
	const start, middle, end = `{"columns":`, `,"rows":[`, `]}`
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	buf.WriteString(start)
	if err := enc.Encode(columns); err != nil {
		return EncodedTable{}, err
	}
	buf.WriteString(middle)
	values := make([]string, len(columns))
	for _, row := range rows {
		for j, name := range columns {
			values[j] = row[name]
		}
		size := buf.Len()
		if out.Rows > 0 {
			buf.WriteByte(',')
		}
		if err := enc.Encode(values); err != nil {
			return EncodedTable{}, err
		}
		if buf.Len()+len(end) > MaxAnswerBytes {
			buf.Truncate(size)
			out.Cut = fmt.Sprintf("size limit of %d bytes reached", MaxAnswerBytes)
			break
		}
		out.Rows++
	}
	buf.WriteString(end)
	out.JSON = buf.Bytes()
	return out, nil
}

// columnsOf returns the names of all columns, sorted. It is never nil.
func columnsOf(rows []map[string]string) []string {
	names := map[string]bool{}
	for _, row := range rows {
		for name := range row {
			names[name] = true
		}
	}
	columns := slices.AppendSeq([]string{}, maps.Keys(names))
	slices.Sort(columns)
	return columns
}

func checkColumns(columns []string) error {
	if len(columns) > maxColumns {
		return fmt.Errorf("more than %d columns", maxColumns)
	}
	seen := make(map[string]bool, len(columns))
	for _, name := range columns {
		switch {
		case name == "":
			return errors.New("a column has no name")
		case len(name) > maxColumnNameBytes:
			return fmt.Errorf("a column name has more than %d bytes", maxColumnNameBytes)
		case seen[name]:
			return errors.New("two columns have the same name")
		}
		seen[name] = true
	}
	return nil
}

// DecodeTable decodes rows that a steward sent. It trusts nothing: whatever
// EncodeTable does not make is ErrMalformedTable. keep is asked for every row
// before it is kept. When it returns false the decoding ends, and the table holds
// the rows before that one.
func DecodeTable(data []byte, keep func(columns, row []string) bool) (*Table, error) {
	if len(data) > MaxAnswerBytes {
		return nil, fmt.Errorf("%w: more than %d bytes", ErrMalformedTable, MaxAnswerBytes)
	}
	table, err := decodeTable(json.NewDecoder(bytes.NewReader(data)), keep)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedTable, err)
	}
	return table, nil
}

func decodeTable(dec *json.Decoder, keep func(columns, row []string) bool) (*Table, error) {
	columns, err := decodeColumns(dec)
	if err != nil {
		return nil, err
	}
	table := &Table{Columns: columns}
	for dec.More() {
		if len(table.Rows) == MaxAnswerRows {
			return nil, fmt.Errorf("more than %d rows", MaxAnswerRows)
		}
		row, err := decodeStrings(dec, len(columns))
		if err != nil {
			return nil, err
		}
		if len(row) != len(columns) {
			return nil, errors.New("a row has too few values")
		}
		if !keep(columns, row) {
			return table, nil
		}
		table.Rows = append(table.Rows, row)
	}
	for _, end := range []json.Delim{']', '}'} {
		if err := expectDelim(dec, end); err != nil {
			return nil, err
		}
	}
	return table, expectEnd(dec)
}

// decodeColumns reads everything before the first row.
func decodeColumns(dec *json.Decoder) ([]string, error) {
	if err := errors.Join(expectDelim(dec, '{'), expectKey(dec, "columns")); err != nil {
		return nil, err
	}
	columns, err := decodeStrings(dec, maxColumns)
	if err != nil {
		return nil, err
	}
	if err := checkColumns(columns); err != nil {
		return nil, err
	}
	return columns, errors.Join(expectKey(dec, "rows"), expectDelim(dec, '['))
}

// decodeStrings reads a list of at most most strings.
func decodeStrings(dec *json.Decoder, most int) ([]string, error) {
	if err := expectDelim(dec, '['); err != nil {
		return nil, err
	}
	list := make([]string, 0, most)
	for dec.More() {
		if len(list) == most {
			return nil, fmt.Errorf("a list has more than %d values", most)
		}
		value, err := decodeString(dec)
		if err != nil {
			return nil, err
		}
		list = append(list, value)
	}
	return list, expectDelim(dec, ']')
}

func decodeString(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	value, ok := tok.(string)
	if !ok {
		return "", errors.New("a value is not a string")
	}
	return value, nil
}

func expectKey(dec *json.Decoder, want string) error {
	key, err := decodeString(dec)
	if err == nil && key != want {
		err = fmt.Errorf("expected the key %q", want)
	}
	return err
}
