// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
)

// This file is the answer to a question about many devices: one entry for each
// device with its outcome, and the counts over them.

// The outcomes of a device in a FleetAnswer.
const (
	DeviceAnswered     = "answered"      // the whole result (rows may be none)
	DevicePartial      = "partial"       // rows, but not all of them
	DeviceNotReached   = "not_reached"   // a live question, and the device is not connected
	DeviceNotAvailable = "not_available" // its platform has no query for the kind or is not known, or the device cannot tell the fact
	DeviceNoData       = "no_data"       // the controller has stored no such fact
	DeviceFailed       = "failed"        // any other end without rows
	DeviceRefused      = "refused"       // the asker may not ask this of the device, or the query check refuses the raw query for it
)

var (
	// ErrPlatformUnknown is the error of a device whose operating system is not
	// known. The tables differ per platform, so no query can be checked for it.
	ErrPlatformUnknown = errors.New("the operating system of the steward is not known yet")
	// ErrStoredUnreadable says that what the controller has stored for a device could
	// not be read.
	ErrStoredUnreadable = errors.New("the stored data of this device cannot be read")
	// ErrQuestionTimeLimit is the cause of a context that ended because the
	// work of a question reached its time limit.
	ErrQuestionTimeLimit = errors.New("the time limit of the question was reached before there was an answer for the device")
)

// Table holds the rows of one device. In JSON it is a list with one object for
// each row, and every object has every column. The names are kept once and
// written for each row: a map for each row would need many times the memory.
type Table struct {
	Columns []string
	Rows    [][]string
}

// IsZero makes omitzero leave out a table without rows.
func (t Table) IsZero() bool { return len(t.Rows) == 0 }

// MarshalJSON writes the list of row objects.
func (t Table) MarshalJSON() ([]byte, error) {
	names := make([]json.RawMessage, len(t.Columns))
	for i, name := range t.Columns {
		encoded, err := json.Marshal(name)
		if err != nil {
			return nil, err
		}
		names[i] = encoded
	}
	var buf bytes.Buffer
	values := json.NewEncoder(&buf)
	comma := func(i int) {
		if i > 0 {
			buf.WriteByte(',')
		}
	}
	buf.WriteByte('[')
	for i, row := range t.Rows {
		comma(i)
		buf.WriteByte('{')
		for j, value := range row {
			comma(j)
			buf.Write(names[j])
			buf.WriteByte(':')
			if err := values.Encode(value); err != nil {
				return nil, err
			}
		}
		buf.WriteByte('}')
	}
	buf.WriteByte(']')
	return buf.Bytes(), nil
}

// DeviceAnswer is the entry of one device.
type DeviceAnswer struct {
	DeviceID   string     `json:"device_id"`
	Hostname   string     `json:"hostname"`
	TenantID   string     `json:"tenant_id"`
	Outcome    string     `json:"outcome"`
	Source     FactSource `json:"source"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	Reason     string     `json:"reason,omitempty"`
	Rows       Table      `json:"rows,omitzero"`
	// NotCompared is the number of rows that no filter of the question fails and that
	// greater or less could not decide, because their value is not in an order. They are
	// not in Rows.
	NotCompared int `json:"not_compared,omitempty"`
}

// FleetSummary counts the entries of a FleetAnswer. Devices is the sum of the
// seven outcome counts. UnknownIDs counts the device ids of the request that
// named no device of the asker; they have no entry.
type FleetSummary struct {
	Devices      int `json:"devices"`
	WithRows     int `json:"with_rows"`
	Answered     int `json:"answered"`
	Partial      int `json:"partial"`
	NotReached   int `json:"not_reached"`
	NotAvailable int `json:"not_available"`
	NoData       int `json:"no_data"`
	Failed       int `json:"failed"`
	Refused      int `json:"refused"`
	UnknownIDs   int `json:"unknown_ids"`
	// NotCompared is the sum of the entries.
	NotCompared int `json:"not_compared"`
}

// FleetAnswer is the answer to a question about the fleet.
type FleetAnswer struct {
	Kind    string         `json:"kind"`
	Source  FactSource     `json:"source"`
	Columns []string       `json:"columns"`
	AskedAt time.Time      `json:"asked_at"`
	Summary FleetSummary   `json:"summary"`
	Devices []DeviceAnswer `json:"devices"`
	// Notes say what the rows of the answer do not hold.
	Notes []string `json:"notes,omitempty"`
}

// windowsSoftwareNote goes with rows that come from the host:software fragment.
const windowsSoftwareNote = "Windows: the list holds the programs installed for the whole machine. " +
	"Store apps and programs installed for one user only are not included."

// UndecidedNotes returns the notes of an answer whose selector could not decide withoutDNA
// devices for their stored DNA and withoutTags devices for their tags.
func UndecidedNotes(withoutDNA, withoutTags int) []string {
	const text = "Devices left out because the controller cannot read their %s, " +
		"so it cannot tell whether the selector matches them: %d."
	var notes []string
	if withoutDNA > 0 {
		notes = append(notes, fmt.Sprintf(text, "stored DNA", withoutDNA))
	}
	if withoutTags > 0 {
		notes = append(notes, fmt.Sprintf(text, "tags", withoutTags))
	}
	return notes
}

// Notes returns the notes of an answer over kind with these entries.
func Notes(kind FactKind, devices []DeviceAnswer) []string {
	if kind.Name != softwareKind {
		return nil
	}
	read := func(d DeviceAnswer) bool {
		return d.Source == FactStored && (d.Outcome == DeviceAnswered || d.Outcome == DevicePartial)
	}
	if !slices.ContainsFunc(devices, read) {
		return nil
	}
	return []string{windowsSoftwareNote}
}

// SortDevices puts the entries in their order: by hostname, then by device id.
func SortDevices(devices []DeviceAnswer) {
	slices.SortFunc(devices, func(a, b DeviceAnswer) int {
		return cmp.Or(cmp.Compare(a.Hostname, b.Hostname), cmp.Compare(a.DeviceID, b.DeviceID))
	})
}

// Summarize counts the entries. An outcome it does not know counts as failed.
func Summarize(devices []DeviceAnswer, unknownIDs int) FleetSummary {
	sum := FleetSummary{Devices: len(devices), UnknownIDs: unknownIDs}
	counts := map[string]*int{
		DeviceAnswered: &sum.Answered, DevicePartial: &sum.Partial, DeviceNotReached: &sum.NotReached,
		DeviceNotAvailable: &sum.NotAvailable, DeviceNoData: &sum.NoData, DeviceRefused: &sum.Refused,
	}
	for _, device := range devices {
		sum.NotCompared += device.NotCompared
		if count, known := counts[device.Outcome]; known {
			*count++
		} else {
			sum.Failed++
		}
		if len(device.Rows.Rows) > 0 {
			sum.WithRows++
		}
	}
	return sum
}

// SetStored fills the entry with what the stored facts of the device give to a
// question over a kind that is stored for the device. A nil source means that the controller holds
// nothing for the device. The rows count against the budget of the question.
func (d *DeviceAnswer) SetStored(q Question, stored *StoredSource, budget *Budget) {
	if stored == nil {
		d.Outcome = DeviceNoData
		return
	}
	kind, err := q.validate()
	var rows []map[string]string
	var observed time.Time
	var notAll string
	if err == nil {
		rows, observed, notAll, err = storedFacts(kind, *stored)
	}
	switch {
	case errors.Is(err, ErrNoStoredFact):
		d.Outcome = DeviceNoData
		return
	case err != nil:
		d.SetFailed(ErrStoredUnreadable)
		return
	}
	d.Outcome = DeviceAnswered
	if !observed.IsZero() {
		observed = observed.UTC()
		d.ObservedAt = &observed
	}
	table, notCompared := matching(q, kind, rows)
	d.NotCompared = notCompared
	var full string
	table.Rows, full = budget.Fit(table.Columns, table.Rows)
	if full != "" {
		full = "the controller cut the answer: " + full
	}
	if reasons := slices.DeleteFunc([]string{notAll, full}, func(r string) bool { return r == "" }); len(reasons) > 0 {
		d.Outcome, d.Reason = DevicePartial, strings.Join(reasons, "; ")
	}
	d.Rows = table
}

// matching returns the rows that pass the filters of q, in the columns of the kind, and
// the number of those that were not compared.
func matching(q Question, kind FactKind, rows []map[string]string) (table Table, notCompared int) {
	table.Columns = columnNames(kind)
	for _, row := range rows {
		switch q.judge(kind, row) {
		case undecided:
			notCompared++
			continue
		case fails:
			continue
		}
		values := make([]string, len(table.Columns))
		for i, column := range table.Columns {
			values[i] = row[column]
		}
		table.Rows = append(table.Rows, values)
	}
	return table, notCompared
}

// SetFailed marks an entry without an answer because of err. Its text goes to the caller.
func (d *DeviceAnswer) SetFailed(err error) {
	d.Outcome, d.Reason = DeviceFailed, logging.SanitizeLogValue(err.Error())
}

// SetLive fills the entry with the end of the live query of the device for q: the answer
// and the time it came, or the error. A raw query has an empty question.
func (d *DeviceAnswer) SetLive(q Question, answer *Answer, err error, at time.Time) {
	var noPlatform *NoPlatformQueryError
	switch {
	case err == nil:
		table := Table{Columns: answer.Columns, Rows: answer.Rows}
		if reason := takeUnable(&table); reason != "" {
			d.Outcome, d.Reason = DeviceNotAvailable, reason
			return
		}
		d.NotCompared = keepPassing(q, &table)
		at = at.UTC()
		d.ObservedAt = &at
		d.Rows = table
		d.Outcome = DeviceAnswered
		if answer.Partial {
			d.Outcome, d.Reason = DevicePartial, logging.SanitizeLogValue(answer.Reason)
		}
		return
	case errors.Is(err, ErrStewardNotConnected):
		d.Outcome, d.Reason = DeviceNotReached, "no connection of the device for live questions was found"
		return
	case errors.Is(err, ErrPlatformUnknown), errors.As(err, &noPlatform):
		d.Outcome = DeviceNotAvailable
	default:
		d.Outcome = DeviceFailed
	}
	d.Reason = logging.SanitizeLogValue(err.Error())
}
