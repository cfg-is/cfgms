// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package timeseries

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxLogIDLength is the most bytes a steward id or an epoch may have. Both are part
// of index keys, whose size a database bounds.
const MaxLogIDLength = 512

// textReplacement stands for text that not every database can hold.
const textReplacement = "\uFFFD"

// StorableLogText returns s with every NUL byte and every run of invalid UTF-8
// replaced by U+FFFD. PostgreSQL holds neither, so every provider stores, and
// compares a query's levels and components with, this form of the text of an entry.
// One such byte in a message must not make a whole batch impossible to store.
func StorableLogText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, textReplacement), "\x00", textReplacement)
}

// LogLimitsFromConfig returns the limits that config carries under
// LogLimitsConfigKey, or DefaultLogLimits when it carries none. A value of another
// type and a limit that is not positive are errors.
func LogLimitsFromConfig(config map[string]interface{}) (LogLimits, error) {
	value, ok := config[LogLimitsConfigKey]
	if !ok {
		return DefaultLogLimits(), nil
	}
	limits, ok := value.(LogLimits)
	if !ok {
		return LogLimits{}, fmt.Errorf("%s must be a timeseries.LogLimits, not %T", LogLimitsConfigKey, value)
	}
	if limits.MaxEntries <= 0 || limits.MaxBytes <= 0 || limits.MaxAge <= 0 {
		return LogLimits{}, fmt.Errorf("%s: every limit must be positive", LogLimitsConfigKey)
	}
	return limits, nil
}

// Validate returns an error that wraps ErrInvalidLogEntry when no provider may store
// the batch. The error names the entry by its position and the field, never a value:
// the values are what an endpoint sent.
func (b LogBatch) Validate() error {
	if err := validateLogID(b.StewardID); err != nil {
		return fmt.Errorf("%w: steward id %w", ErrInvalidLogEntry, err)
	}
	for source, through := range b.Through {
		if !source.known() {
			return fmt.Errorf("%w: through names an unknown source", ErrInvalidLogEntry)
		}
		if !through.IsZero() && !storableLogTime(through) {
			return fmt.Errorf("%w: through is out of range", ErrInvalidLogEntry)
		}
	}
	for i, entry := range b.Entries {
		if err := entry.validate(); err != nil {
			return fmt.Errorf("%w: entry %d: %w", ErrInvalidLogEntry, i, err)
		}
	}
	return nil
}

func (e LogEntry) validate() error {
	if err := validateLogName(e.TenantID); err != nil {
		return fmt.Errorf("tenant id %w", err)
	}
	if e.Epoch != "" {
		if err := validateLogID(e.Epoch); err != nil {
			return fmt.Errorf("epoch %w", err)
		}
	}
	if !e.Source.known() {
		return errors.New("unknown source")
	}
	if e.Kind != LogKindEntry && e.Kind != LogKindGap {
		return errors.New("unknown kind")
	}
	if !storableLogTime(e.Time) {
		return errors.New("time is missing or out of range")
	}
	if !storableLogTime(e.Received) {
		return errors.New("received is missing or out of range")
	}
	return nil
}

// Validate returns an error that wraps ErrInvalidLogQuery when the query names no
// steward or its limit is out of range.
func (q LogQuery) Validate() error {
	if err := ValidateLogStewardID(q.StewardID); err != nil {
		return err
	}
	for _, tenantID := range q.TenantIDs {
		if err := validateLogName(tenantID); err != nil {
			return fmt.Errorf("%w: tenant id %w", ErrInvalidLogQuery, err)
		}
	}
	if q.Limit < 1 || q.Limit > MaxLogQueryLimit {
		return fmt.Errorf("%w: limit must be 1 to %d", ErrInvalidLogQuery, MaxLogQueryLimit)
	}
	return nil
}

// ValidateLogStewardID returns an error that wraps ErrInvalidLogQuery when no steward
// can have the id.
func ValidateLogStewardID(id string) error {
	if err := validateLogID(id); err != nil {
		return fmt.Errorf("%w: steward id %w", ErrInvalidLogQuery, err)
	}
	return nil
}

func (s LogSource) known() bool {
	return s == LogSourceSteward || s == LogSourceLauncher || s == LogSourceEvent
}

// validateLogName refuses a name that is empty or that not every database can hold.
// A name is never replaced as text is: two names must not become one.
func validateLogName(name string) error {
	if name == "" {
		return errors.New("is empty")
	}
	if !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return errors.New("is not valid text")
	}
	return nil
}

func validateLogID(id string) error {
	if len(id) > MaxLogIDLength {
		return fmt.Errorf("is longer than %d bytes", MaxLogIDLength)
	}
	return validateLogName(id)
}

// storableLogTime reports whether t, at the stored precision, is a time of the years
// 1 to 9999 and not the zero time. An endpoint chooses the time of its entries;
// outside these years a time has no RFC 3339 form and cannot be encoded as JSON.
func storableLogTime(t time.Time) bool {
	t = t.UTC().Truncate(time.Microsecond)
	return !t.IsZero() && t.Year() >= 1 && t.Year() <= 9999
}
