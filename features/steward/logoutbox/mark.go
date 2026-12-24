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

// Mark is a file in a directory of its own that outlives a run whose log is in memory
// only. A later run reads there which entries are lost.
//
// A Mark is not safe for concurrent use.
type Mark struct{ dir string }

// Loss is what a Mark says.
type Loss struct {
	// From is the time from which on entries were not sent. Zero: none were lost.
	From time.Time `json:"from"`
	// Until is when the entries went to a store again, zero when they did not.
	Until time.Time `json:"until"`
	// Owner is the steward that wrote the entries, "" when it had no identity yet.
	Owner string `json:"owner"`
}

// OpenMark opens the mark in dir, creating the directory when missing.
func OpenMark(dir string) (*Mark, error) {
	if err := prepareDir(dir); err != nil {
		return nil, fmt.Errorf("logoutbox: %w", err)
	}
	return &Mark{dir: dir}, nil
}

// Loss returns what is stored. known is false when nothing is: an earlier run may then
// have lost entries without a trace. A mark that cannot be read is a loss up to now.
func (m *Mark) Loss() (loss Loss, known bool) {
	data, err := readSmall(m.dir, markName)
	if errors.Is(err, os.ErrNotExist) {
		return Loss{}, false
	}
	now := time.Now().UTC()
	if err != nil || json.Unmarshal(data, &loss) != nil {
		return Loss{From: now}, true
	}
	// A planted time must not reach into the future.
	if loss.From.After(now) {
		loss.From = now
	}
	if loss.Until.After(now) || loss.Until.Before(loss.From) {
		loss.Until = time.Time{}
	}
	return loss, true
}

// Set stores loss. When it fails the mark is as before.
func (m *Mark) Set(loss Loss) error {
	loss.From, loss.Until = storable(loss.From.UTC()), storable(loss.Until.UTC())
	if err := replaceSmall(m.dir, markName, loss); err != nil {
		return fmt.Errorf("logoutbox: %w", err)
	}
	return nil
}

// Forget removes the mark, so that nothing is known. It works when the disk is full.
func (m *Mark) Forget() error {
	if err := os.Remove(filepath.Join(m.dir, markName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("logoutbox: %w", err)
	}
	return syncDir(m.dir)
}
