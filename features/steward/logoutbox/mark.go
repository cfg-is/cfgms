// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const markName = "mark"

// Mark is a time in a directory of its own. A program whose log is in memory only
// keeps there from when on its log is not sent: a later run that finds the mark
// knows that the entries since then are lost.
//
// A Mark is not safe for concurrent use.
type Mark struct{ dir string }

type markFile struct {
	Time time.Time `json:"time"`
}

// OpenMark opens the mark in dir, creating the directory when missing.
func OpenMark(dir string) (*Mark, error) {
	if err := prepareDir(dir); err != nil {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	return &Mark{dir: dir}, nil
}

// Time returns the stored time. It is zero when there is no mark, and at most now,
// also when the mark cannot be read: that an earlier run left one is known then.
func (m *Mark) Time() time.Time {
	data, err := readSmall(m.dir, markName)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}
	}
	now := time.Now().UTC()
	var f markFile
	if err != nil || json.Unmarshal(data, &f) != nil || f.Time.IsZero() || f.Time.After(now) {
		return now
	}
	return f.Time.UTC()
}

// Set stores t.
func (m *Mark) Set(t time.Time) error {
	if err := replaceSmall(m.dir, markName, markFile{Time: storable(t.UTC())}); err != nil {
		return fmt.Errorf("logoutbox: %w", err)
	}
	return nil
}

// Clear removes the mark.
func (m *Mark) Clear() error {
	if err := os.Remove(filepath.Join(m.dir, markName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("logoutbox: %w", err)
	}
	return syncDir(m.dir)
}
