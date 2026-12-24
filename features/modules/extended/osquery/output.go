// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
)

var (
	// errAnswerCut means the answer ended too early: the process stopped before
	// it printed everything. The reason is in its exit state.
	errAnswerCut = errors.New("the answer ended too early")
	// errOutputLimit is returned by limitedReader at its limit.
	errOutputLimit = errors.New("output limit reached")
)

// limitedReader fails with errOutputLimit when more than left bytes are read.
type limitedReader struct {
	r    io.Reader
	left int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		// The limit is passed only if there is one more byte.
		var one [1]byte
		n, err := l.r.Read(one[:])
		if n > 0 {
			return 0, errOutputLimit
		}
		return 0, err
	}
	n, err := l.r.Read(p[:min(int64(len(p)), l.left)])
	l.left -= int64(n)
	return n, err
}

// readRows reads the JSON array that osquery prints, row by row. It stops at the
// row or output limit and returns the rows so far as a partial result.
func readRows(r io.Reader, limits Limits) (*Result, error) {
	res := &Result{Rows: []map[string]string{}}
	dec := json.NewDecoder(&limitedReader{r: r, left: limits.OutputBytes})
	err := decodeRows(dec, limits.Rows, res)
	switch {
	case err == nil:
		return res, nil
	case errors.Is(err, errOutputLimit):
		res.Partial = true
		res.PartialReason = fmt.Sprintf("output limit of %d bytes reached", limits.OutputBytes)
		return res, nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, fs.ErrClosed):
		return res, errAnswerCut
	}
	return res, fmt.Errorf("answer is not valid: %w", err)
}

func decodeRows(dec *json.Decoder, maxRows int, res *Result) error {
	if err := expectDelim(dec, '['); err != nil {
		return err
	}
	for dec.More() {
		if len(res.Rows) >= maxRows {
			res.Partial = true
			res.PartialReason = fmt.Sprintf("row limit of %d rows reached", maxRows)
			return nil
		}
		var row map[string]string
		if err := dec.Decode(&row); err != nil {
			return err
		}
		res.Rows = append(res.Rows, row)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return err
	}
	return expectEnd(dec) // one query gives one array
}

// expectEnd returns nil when nothing but white space is left.
func expectEnd(dec *json.Decoder) error {
	switch _, err := dec.Token(); {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return err
	}
	return errors.New("data after the answer")
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != want {
		return fmt.Errorf("expected %q", want.String())
	}
	return nil
}
