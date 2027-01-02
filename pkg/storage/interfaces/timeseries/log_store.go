// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package timeseries defines storage for append-only data that is kept for a
// limited time (ADR-003).
package timeseries

import (
	"context"
	"errors"
	"time"
)

// LogSource names who wrote an entry of a steward's log. Each source of each
// steward is stored, limited and read on its own.
type LogSource string

const (
	// LogSourceSteward is the steward's own log.
	LogSourceSteward LogSource = "steward"
	// LogSourceLauncher is the log of the steward's launcher.
	LogSourceLauncher LogSource = "launcher"
	// LogSourceEvent is the events the steward reports (ADR-012).
	LogSourceEvent LogSource = "event"
)

// LogKind says what a record is.
type LogKind string

const (
	// LogKindEntry is one entry of the log.
	LogKindEntry LogKind = "entry"
	// LogKindGap records entries that the endpoint dropped before it could send
	// them. Its Time is the end of the gap.
	LogKindGap LogKind = "gap"
)

// ErrInvalidLogEntry is wrapped by the error Append returns for a batch that no
// provider may store. Nothing of the batch is stored.
var ErrInvalidLogEntry = errors.New("invalid log entry")

// ErrInvalidLogQuery is wrapped by the error Query returns for a query without a
// steward or with a limit out of range.
var ErrInvalidLogQuery = errors.New("invalid log query")

// MaxLogQueryLimit is the most entries one Query returns.
const MaxLogQueryLimit = 5000

// LogEntry is one record of a steward's log.
type LogEntry struct {
	// TenantID is the tenant the entry belongs to. It is set by the controller,
	// never by the steward. Required.
	TenantID string
	Source   LogSource
	Kind     LogKind

	// Epoch and Seq identify a record that the steward may send twice: of the
	// records that share steward, source, kind, epoch and seq only the first is
	// stored. A record with an empty Epoch has no identity and is always stored.
	Epoch string
	Seq   uint64

	// Time is when the entry was written on the endpoint, Received when the
	// controller took it. Both are stored in UTC with microsecond precision.
	Time     time.Time
	Received time.Time

	Level         string
	Component     string
	Message       string
	CorrelationID string
	Fields        map[string]string
}

// LogBatch is what one Append stores.
type LogBatch struct {
	StewardID string
	Entries   []LogEntry
	// Through advances, for each source, the time up to which the controller has
	// the log. It never moves back.
	Through map[LogSource]time.Time
}

// LogQuery selects entries of one steward. An empty filter selects everything.
type LogQuery struct {
	StewardID  string // required
	TenantIDs  []string
	Sources    []LogSource
	Kinds      []LogKind
	Levels     []string
	Components []string
	Since      time.Time // inclusive; zero is no bound
	Until      time.Time // inclusive; zero is no bound
	Limit      int       // 1 to MaxLogQueryLimit
}

// LogSourceStatus says how much of one source of a steward's log is held.
type LogSourceStatus struct {
	// Through is the time up to which the controller has the log, zero when no
	// batch gave one.
	Through time.Time
	// RemovedThrough is the Time of the newest record that a limit removed, zero
	// when none was. What is older may be incomplete.
	RemovedThrough time.Time
	Entries        int64
	Bytes          int64
}

// LogLimits bound what is held of each source of each steward, so that one
// steward cannot crowd out another and one source cannot crowd out the others.
type LogLimits struct {
	MaxEntries int64
	// MaxBytes bounds the sum of LogEntrySize.
	MaxBytes int64
	// MaxAge bounds the time since Received.
	MaxAge time.Duration
}

// DefaultLogLimits are the limits every provider uses unless its configuration
// carries others under LogLimitsConfigKey.
func DefaultLogLimits() LogLimits {
	return LogLimits{MaxEntries: 50_000, MaxBytes: 32 << 20, MaxAge: 90 * 24 * time.Hour}
}

// LogLimitsConfigKey is the key of a LogLimits value in the configuration that a
// provider's CreateLogStore takes.
const LogLimitsConfigKey = "log_limits"

// LogStore stores the logs that stewards send (ADR-003, ADR-012). Every provider
// keeps the contract that LogStoreContract tests.
type LogStore interface {
	// Append stores a batch in one transaction and returns nil only when it is
	// durable. When it returns, every source of the steward is within the limits:
	// the oldest records by Time are removed first, and RemovedThrough tells.
	Append(ctx context.Context, batch LogBatch) error

	// Query returns the newest matches, newest first by Time, then Seq. A record
	// older than the age limit is never returned, also before it is removed.
	Query(ctx context.Context, query LogQuery) ([]LogEntry, error)

	// Status returns the status of each source that the store knows of a steward.
	Status(ctx context.Context, stewardID string) (map[LogSource]LogSourceStatus, error)

	Close() error
}

// logEntryOverhead is counted for each entry on top of its text.
const logEntryOverhead = 128

// LogEntrySize is the size of an entry that LogLimits.MaxBytes counts.
func LogEntrySize(e LogEntry) int64 {
	size := logEntryOverhead + len(e.TenantID) + len(e.Epoch) + len(e.Level) +
		len(e.Component) + len(e.Message) + len(e.CorrelationID)
	for name, value := range e.Fields {
		size += len(name) + len(value)
	}
	return int64(size)
}
