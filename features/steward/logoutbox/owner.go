// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logoutbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// unknownOwner stands for an owner file that cannot be understood. What is stored
// may be somebody else's.
const unknownOwner = "\x00"

// errNotCleared is returned by Next while entries of another owner are stored.
var errNotCleared = errors.New("logoutbox: the entries of another owner are not discarded yet")

type ownerFile struct {
	Owner string `json:"owner"`
}

// storedOwner returns the owner that an earlier process wrote, or "".
func storedOwner(dir string) (string, error) {
	data, err := readSmall(dir, ownerName)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", nil
	case errors.Is(err, errUnsafeFile):
		return unknownOwner, nil
	case err != nil:
		return "", err
	}
	var f ownerFile
	if json.Unmarshal(data, &f) != nil || f.Owner == "" {
		return unknownOwner, nil
	}
	return f.Owner, nil
}

// Bind says whose log this is; see Source.
func (r *Reader) Bind(owner string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if owner == "" {
		return errors.New("logoutbox: an owner is required")
	}
	if r.owner == owner && r.ownerSaved {
		return nil
	}
	if err := r.setOwner(owner); err != nil {
		return fmt.Errorf("logoutbox: %w", err)
	}
	discarded := false
	if r.stale {
		var err error
		if discarded, err = r.discard(); err != nil {
			return fmt.Errorf("logoutbox: %w", err)
		}
		r.stale = false
	}
	var result error
	if discarded {
		result = ErrDiscarded
	}
	if err := r.saveOwner(); err != nil {
		return errors.Join(result, fmt.Errorf("logoutbox: %w", err))
	}
	r.ownerSaved = true
	return result
}

// setOwner makes owner the one this reader reads for, and finds out whether what
// is stored belongs to another one. Until it knows, nothing is read.
func (r *Reader) setOwner(owner string) error {
	if r.owner == owner {
		return nil
	}
	previous := r.owner
	if previous == "" {
		var err error
		if previous, err = storedOwner(r.dir); err != nil {
			r.stale = true
			return err
		}
	}
	// What an earlier Bind could not discard still has to go.
	r.stale = (r.stale && r.owner != "") || (previous != "" && previous != owner)
	r.ownerSaved = previous == owner
	r.owner = owner
	return nil
}

// discard moves the cursor to the end of what is stored. found reports whether
// there was something.
func (r *Reader) discard() (found bool, err error) {
	for {
		items, err := r.next(256)
		if n := len(items); n > 0 {
			found = true
			r.cur, r.curUnsaved = items[n-1].pos, true
			// The next gap starts for a new owner, who must not learn when the
			// log of the earlier one ended.
			r.cur.Time = time.Time{}
		}
		if err != nil {
			return found, err
		}
		if len(items) == 0 {
			return found, nil
		}
	}
}

// saveOwner writes the owner. The cursor goes first: with the new owner beside an
// old cursor, the next process would send what is not his.
func (r *Reader) saveOwner() error {
	if r.opts.ReadOnly {
		return nil
	}
	if r.curUnsaved {
		if err := r.saveCursor(); err != nil {
			return err
		}
	}
	return replaceSmall(r.dir, ownerName, ownerFile{Owner: r.owner})
}
