// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const (
	segmentSuffix  = ".log"
	segmentDigits  = 16
	cursorName     = "cursor.json"
	cursorTempName = "cursor.tmp"
	maxCursorBytes = 512
	// cursorReserve is the part of MaxBytes kept for cursor.json and its
	// temporary file.
	cursorReserve   = 2 * maxCursorBytes
	maxSegmentBytes = 16 << 20
	maxDirEntries   = 1 << 17
)

// errUnsafeFile marks a name that is not a plain file: a link, a reparse point,
// a directory or a device.
var errUnsafeFile = errors.New("logoutbox: not a regular file")

func segmentPath(dir string, n uint64) string {
	return filepath.Join(dir, fmt.Sprintf("%0*d%s", segmentDigits, n, segmentSuffix))
}

// listSegments returns the numbers of all names in dir shaped like a segment, in
// rising order. It says nothing about what the names are.
func listSegments(dir string) ([]uint64, error) {
	d, err := os.Open(dir) // #nosec G304 -- the caller's own store directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	var out []uint64
	for seen := 0; seen < maxDirEntries; {
		names, err := d.Readdirnames(256)
		for _, name := range names {
			digits, ok := strings.CutSuffix(name, segmentSuffix)
			if !ok || len(digits) != segmentDigits {
				continue
			}
			if n, perr := strconv.ParseUint(digits, 10, 64); perr == nil && n > 0 {
				out = append(out, n)
			}
		}
		seen += len(names)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	slices.Sort(out)
	return out, nil
}

// lineReader reads bounded lines from at most maxSegmentBytes of a segment.
type lineReader struct{ r *bufio.Reader }

func newLineReader(f *os.File, offset int64) lineReader {
	section := io.NewSectionReader(f, offset, max(0, maxSegmentBytes-offset))
	return lineReader{bufio.NewReader(section)}
}

// next returns the next line without its newline and the bytes it took. A line
// over maxLineBytes comes back as nil. complete is false when the data ends
// without a newline.
func (l lineReader) next() (line []byte, n int64, complete bool, err error) {
	for {
		chunk, rerr := l.r.ReadSlice('\n')
		n += int64(len(chunk))
		if n <= maxLineBytes {
			line = append(line, chunk...)
		} else {
			line = nil
		}
		switch {
		case rerr == nil:
			if line != nil {
				line = line[:len(line)-1]
			}
			return line, n, true, nil
		case errors.Is(rerr, bufio.ErrBufferFull):
		case errors.Is(rerr, io.EOF):
			return line, n, false, nil
		default:
			return nil, n, false, rerr
		}
	}
}

// readCursor returns the stored cursor. A missing file is the start of the
// store; an unreadable one is the start with an unknown sequence number.
func readCursor(dir string) cursor {
	f, info, err := openFile(filepath.Join(dir, cursorName), openRead)
	if errors.Is(err, os.ErrNotExist) {
		return cursor{}
	}
	if err != nil {
		return cursor{unknown: true}
	}
	defer func() { _ = f.Close() }()
	if info.Size() > maxCursorBytes {
		return cursor{unknown: true}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCursorBytes))
	if err != nil {
		return cursor{unknown: true}
	}
	c, ok := decodeCursor(data)
	if !ok {
		return cursor{unknown: true}
	}
	return c
}
