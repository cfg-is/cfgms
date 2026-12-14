// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import "time"

// State is the state of a launcher change as the steward reports it
// (ADR-013 Amendment 1, point 7).
type State string

const (
	StatePending    State = "pending"
	StateCommitted  State = "committed"
	StateRolledBack State = "rolled_back"
)

// Pending describes the launcher change in progress. It exists from the moment
// the new launcher is at the fixed path until the guard commits or rolls back.
type Pending struct {
	Version         string    `json:"version"`
	SHA256          string    `json:"sha256"`
	PreviousVersion string    `json:"previous_version,omitempty"`
	PreviousSHA256  string    `json:"previous_sha256"`
	PlacedAt        time.Time `json:"placed_at"`
	// RestartedAt is set by the first guard right before it restarts the
	// service. A guard that finds it set was re-spawned and does not restart.
	RestartedAt time.Time `json:"restarted_at,omitempty"`
}

// Commit is written by a launcher once the steward under it has stayed up past
// the startup window, but only while pending.json exists. SHA256 is the hash
// of the launcher's own executable.
type Commit struct {
	SHA256      string    `json:"sha256"`
	Version     string    `json:"version,omitempty"`
	CommittedAt time.Time `json:"committed_at"`
}

// Result records how the last launcher change ended.
type Result struct {
	Version string    `json:"version"`
	SHA256  string    `json:"sha256"`
	State   State     `json:"state"`
	At      time.Time `json:"at"`
	Reason  string    `json:"reason,omitempty"`
}

// ChangeStatus is what the steward reports about launcher changes: the state
// and the target version of the current or last change. The zero value means
// no change was ever made on this steward.
type ChangeStatus struct {
	State   State
	Version string
}

// ReadPending returns the change in progress, or nil when there is none.
func ReadPending(p Paths) (*Pending, error) {
	var v Pending
	ok, err := readJSON(p.PendingPath(), &v)
	if err != nil || !ok {
		return nil, err
	}
	return &v, nil
}

// WritePending records the change in progress.
func WritePending(p Paths, v Pending) error { return writeJSON(p.PendingPath(), v) }

// RemovePending ends the change in progress. A missing file is not an error.
func RemovePending(p Paths) error { return removeIfExists(p.PendingPath()) }

// ReadCommit returns the last commit marker, or nil when there is none.
func ReadCommit(p Paths) (*Commit, error) {
	var v Commit
	ok, err := readJSON(p.CommitPath(), &v)
	if err != nil || !ok {
		return nil, err
	}
	return &v, nil
}

// WriteCommit writes the commit marker.
func WriteCommit(p Paths, v Commit) error { return writeJSON(p.CommitPath(), v) }

// RemoveCommit deletes the commit marker. A missing file is not an error.
func RemoveCommit(p Paths) error { return removeIfExists(p.CommitPath()) }

// ReadResult returns how the last change ended, or nil when none ended yet.
func ReadResult(p Paths) (*Result, error) {
	var v Result
	ok, err := readJSON(p.ResultPath(), &v)
	if err != nil || !ok {
		return nil, err
	}
	return &v, nil
}

// WriteResult records how a change ended.
func WriteResult(p Paths, v Result) error { return writeJSON(p.ResultPath(), v) }

// ReadChangeStatus returns the state the steward reports: pending while
// pending.json exists, otherwise the state of the last result, otherwise the
// zero value.
func ReadChangeStatus(p Paths) (ChangeStatus, error) {
	pending, err := ReadPending(p)
	if err != nil {
		return ChangeStatus{}, err
	}
	if pending != nil {
		return ChangeStatus{State: StatePending, Version: pending.Version}, nil
	}
	result, err := ReadResult(p)
	if err != nil || result == nil {
		return ChangeStatus{}, err
	}
	return ChangeStatus{State: result.State, Version: result.Version}, nil
}
