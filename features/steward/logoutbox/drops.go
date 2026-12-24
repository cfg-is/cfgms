// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const (
	// dropsBytes is the size of the drops file: a checksum of 8 hex digits, a
	// space, one JSON object, and spaces up to the end.
	dropsBytes    = 256
	dropsSumBytes = 8
)

// drops names the last entry that the writer lost. The hole in the numbering
// says the same, but only once another entry follows, and not after a restart.
type drops struct {
	Epoch string    `json:"epoch"`
	Seq   uint64    `json:"seq"` // 0: nothing was lost yet
	Time  time.Time `json:"time"`
	// Since is when the store was created: a loss before the first entry that was
	// read lies after it.
	Since time.Time `json:"since"`
}

func encodeDrops(d drops) ([]byte, error) {
	object, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	room := dropsBytes - dropsSumBytes - 1
	if len(object) > room {
		return nil, errors.New("the loss record is too large")
	}
	body := append(object, bytes.Repeat([]byte{' '}, room-len(object))...)
	return fmt.Appendf(nil, "%0*x %s", dropsSumBytes, crc32.ChecksumIEEE(body), body), nil
}

// decodeDrops parses the drops file. The checksum shows a torn write.
func decodeDrops(data []byte) (drops, bool) {
	if len(data) != dropsBytes || data[dropsSumBytes] != ' ' {
		return drops{}, false
	}
	body := data[dropsSumBytes+1:]
	sum, err := strconv.ParseUint(string(data[:dropsSumBytes]), 16, 32)
	if err != nil || uint32(sum) != crc32.ChecksumIEEE(body) {
		return drops{}, false
	}
	var d drops
	if json.Unmarshal(body, &d) != nil || !d.valid() {
		return drops{}, false
	}
	return d, true
}

func (d drops) valid() bool {
	if d.Seq == 0 {
		return true
	}
	return d.Seq <= maxStored && d.Epoch != "" && len(d.Epoch) <= maxEpochBytes && !d.Time.IsZero()
}

// readDrops returns the last loss. ok is false when there is no valid record. It
// looks again a few times, because the writer may be writing it.
func readDrops(dir string) (d drops, ok bool) {
	for range 3 {
		data, err := readSmall(dir, dropsName)
		if err != nil {
			return drops{}, false
		}
		if d, ok = decodeDrops(data); ok {
			return d, true
		}
	}
	return drops{}, false
}

// createDrops writes a drops file that takes its full size at once, so that it
// can be overwritten later when the disk is full.
func createDrops(dir string, d drops) error {
	data, err := encodeDrops(d)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, dropsName)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, _, err := openFile(path, openCreate)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// updateDrops overwrites the drops file in place.
func updateDrops(dir string, d drops) error {
	data, err := encodeDrops(d)
	if err != nil {
		return err
	}
	f, info, err := openFile(filepath.Join(dir, dropsName), openUpdate)
	if err != nil {
		return err
	}
	if info.Size() != dropsBytes {
		return errors.Join(errors.New("the drops file has a wrong size"), f.Close())
	}
	_, err = f.WriteAt(data, 0)
	return errors.Join(err, f.Close())
}

// saveDrops records that the entry numbered w.seq was lost at the given time. It
// makes the file when it is missing or not usable.
func (w *Writer) saveDrops(at time.Time) error {
	at = storable(at.UTC())
	if at.IsZero() {
		at = time.Now().UTC()
	}
	w.lost = drops{Epoch: w.epoch, Seq: w.seq, Time: at, Since: w.lost.Since}
	return w.writeDrops()
}

func (w *Writer) writeDrops() error {
	if err := updateDrops(w.dir, w.lost); err != nil {
		return createDrops(w.dir, w.lost)
	}
	return nil
}
