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

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// DirName is the directory below the log directory that holds the stores of this
// host, one directory for each program.
const DirName = "outbox"

const (
	segmentSuffix = ".log"
	segmentDigits = 16
	cursorName    = "cursor.json"
	ownerName     = "owner"
	dropsName     = "drops"
	tempName      = "cursor.tmp" // of the cursor and of the owner
	maxSmallBytes = 512
	// fixedReserve is the part of MaxBytes kept for the cursor, the owner, their
	// temporary file and the drops file.
	fixedReserve    = 3*maxSmallBytes + dropsBytes
	maxSegmentBytes = 16 << 20
	maxDirEntries   = 1 << 17
)

// errUnsafeFile marks a name that is not a plain file of this process: a link, a
// reparse point, a directory, a device or the file of another user.
var errUnsafeFile = errors.New("logoutbox: not a regular file of this process")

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
			if n := segmentNumber(name); n > 0 {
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

// segmentNumber is the number in a name shaped like a segment, else zero.
func segmentNumber(name string) uint64 {
	digits, ok := strings.CutSuffix(name, segmentSuffix)
	if !ok || len(digits) != segmentDigits {
		return 0
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil || n > maxCounter {
		return 0
	}
	return n
}

// lineReader reads bounded lines from at most maxSegmentBytes of a segment.
type lineReader struct{ r *bufio.Reader }

// newLineReader reads at most limit bytes from offset.
func newLineReader(f *os.File, offset, limit int64) lineReader {
	section := io.NewSectionReader(f, offset, min(limit, max(0, maxSegmentBytes-offset)))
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

// readSmall returns the content of the file name in dir, which may have at most
// maxSmallBytes.
func readSmall(dir, name string) ([]byte, error) {
	f, info, err := openFile(filepath.Join(dir, name), openRead)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if info.Size() > maxSmallBytes {
		return nil, fmt.Errorf("%w: %s is too large", errUnsafeFile, name)
	}
	return io.ReadAll(io.LimitReader(f, maxSmallBytes))
}

// replaceSmall writes v as JSON to the file name in dir. A reader sees the old
// content or the new one.
func replaceSmall(dir, name string, v any) error {
	data, err := marshalLine(v)
	if err != nil {
		return err
	}
	if len(data) > maxSmallBytes {
		return fmt.Errorf("%s is too large", name)
	}
	tmp := filepath.Join(dir, tempName)
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, _, err := openFile(tmp, openCreate)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := atomicfile.AtomicReplace(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// readCursor returns the stored cursor. A missing file is the start of the
// store; an unreadable one is the start with an unknown sequence number.
func readCursor(dir string) cursor {
	data, err := readSmall(dir, cursorName)
	if errors.Is(err, os.ErrNotExist) {
		return cursor{}
	}
	if err != nil {
		return cursor{unknown: true}
	}
	c, ok := decodeCursor(data)
	if !ok {
		return cursor{unknown: true}
	}
	return c
}
