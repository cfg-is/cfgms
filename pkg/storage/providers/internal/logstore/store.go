// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package logstore implements timeseries.LogStore on database/sql for the SQL
// storage providers. The tables, the SQL and the limits are the same in every
// provider; a Dialect carries what differs.
//
// Two tables hold the logs. EntriesTable has one row per record. StateTable has one
// row per steward and source with the times and the counters of what is held. Every
// write locks the state rows of its steward first, so writes to one steward run one
// after the other and the counters always equal the rows.
//
// Times are integers, microseconds since 1970: an endpoint chooses the time of its
// entries, and an integer has neither the range nor the rounding of a database's own
// time type.
package logstore

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/sqlstore"
)

// The tables, which the provider creates.
const (
	EntriesTable = "cfgms_steward_logs"
	StateTable   = "cfgms_steward_log_state"
)

const (
	// purgeInterval is the least time between two purges of the expired records of
	// all stewards. A steward that still sends removes its own with each Append.
	purgeInterval = time.Hour
	// purgeRetry is the time to the next purge after one that left work behind.
	purgeRetry = time.Minute
	// purgeTimeout bounds how long a purge holds up the Append that runs it.
	purgeTimeout = 5 * time.Second
	// cutPage is how many records the search for the oldest ones reads at a time.
	cutPage = 5000
)

// purgeBounds bound one purge: chunk the records that one transaction removes (records
// that were received at one time are removed together), records those of the whole
// purge, and stewards the stewards it visits. A transaction that purgeTimeout stops
// has removed nothing, so chunk is small enough for a slow disk.
type purgeBounds struct {
	chunk    int
	records  int64
	stewards int
}

func defaultPurgeBounds() purgeBounds {
	return purgeBounds{chunk: 1000, records: 50_000, stewards: 1000}
}

// Row is a record as it is stored.
type Row struct {
	Source, Kind, Epoch                      string
	Seq                                      int64 // see encodeSeq
	Time, Received                           int64 // microseconds
	Level, Component, Message, CorrelationID string
	Fields                                   string // a JSON object, empty for no fields
	Size                                     int64
}

// Added counts the records of one source that an insert really stored.
type Added struct {
	Source         string
	Entries, Bytes int64
}

// Dialect is what differs between the databases. Statements use $1, $2, ... for
// their parameters, which both drivers take.
type Dialect struct {
	// Name starts the text of every error.
	Name string
	// ForUpdate is appended to a SELECT that must lock its rows; empty where a
	// transaction that has written excludes every other writer.
	ForUpdate string
	// Strings is a parameter that carries a list of strings, Listed the FROM item
	// that yields such a list as the column "value", and In the condition that a
	// column is in it.
	Strings func(values []string) any
	Listed  func(placeholder string) string
	In      func(column, placeholder string) string
	// SetTenant makes tenantID the tenant that the following statements of the
	// transaction may write; with the empty tenant they read every tenant and write
	// none. Nil where the database does not isolate tenants.
	SetTenant func(ctx context.Context, tx *sql.Tx, tenantID string) error
	// Insert stores the rows that are not duplicates of stored ones and returns what
	// it stored. Its errors must not contain what a row holds.
	Insert func(ctx context.Context, tx *sql.Tx, stewardID, tenantID string, rows []Row) ([]Added, error)
	// Retry runs a transaction again that failed only because the database was busy.
	// Nil runs it once.
	Retry func(ctx context.Context, transaction func() error) error
}

// Store implements timeseries.LogStore on db, whose tables must exist.
type Store struct {
	db        *sql.DB
	dialect   Dialect
	limits    timeseries.LogLimits
	bounds    purgeBounds
	lastPurge atomic.Int64
}

// New returns a store on db. The caller keeps the ownership of db.
func New(db *sql.DB, dialect Dialect, limits timeseries.LogLimits) *Store {
	return &Store{db: db, dialect: dialect, limits: limits, bounds: defaultPurgeBounds()}
}

// Append implements timeseries.LogStore.
func (s *Store) Append(ctx context.Context, batch timeseries.LogBatch) error {
	if err := batch.Validate(); err != nil {
		return err
	}
	w, err := newWrite(batch)
	if err != nil {
		return s.fail("encode steward log fields", err)
	}
	if _, err := s.write(ctx, w); err != nil {
		return err
	}
	s.maybePurge(ctx)
	return nil
}

// Status implements timeseries.LogStore. Expired records that are still stored count as
// removed, as they do for Query. One statement reads both tables, so that no write can
// come between the counters and the records that are taken off them.
func (s *Store) Status(ctx context.Context, stewardID string) (map[timeseries.LogSource]timeseries.LogSourceStatus, error) {
	if err := timeseries.ValidateLogStewardID(stewardID); err != nil {
		return nil, err
	}
	status := map[timeseries.LogSource]timeseries.LogSourceStatus{}
	err := queryRows(ctx, s.db, func(scan scanFunc) error {
		var source string
		var st state
		var expired sql.NullInt64
		if err := scan(&source, &st.through, &st.removed, &st.entries, &st.bytes, &expired); err != nil {
			return err
		}
		if expired.Valid {
			advance(&st.removed, expired.Int64)
		}
		status[timeseries.LogSource(source)] = timeseries.LogSourceStatus{
			Through:        decodeTime(st.through),
			RemovedThrough: decodeTime(st.removed),
			Entries:        st.entries,
			Bytes:          st.bytes,
		}
		return nil
	}, `
		SELECT s.source, s.through_us, s.removed_through_us,
			s.entries - COALESCE(x.entries, 0), s.bytes - COALESCE(x.bytes, 0), x.newest_us
		FROM `+StateTable+` AS s LEFT JOIN (
			SELECT source, COUNT(*) AS entries, CAST(SUM(size) AS BIGINT) AS bytes, MAX(time_us) AS newest_us
			FROM `+EntriesTable+` WHERE steward_id = $1 AND received_us < $2 GROUP BY source
		) AS x ON x.source = s.source
		WHERE s.steward_id = $1`, stewardID, s.cutoff())
	if err != nil {
		return nil, s.fail("read steward log status", err)
	}
	return status, nil
}

// fail names the provider and what it was doing. The errors of both drivers name
// tables, columns and codes, not values.
func (s *Store) fail(action string, err error) error {
	return fmt.Errorf("%s: failed to %s: %w", s.dialect.Name, action, err)
}

// cutoff is the oldest Received that is within the age limit.
func (s *Store) cutoff() int64 {
	return time.Now().Add(-s.limits.MaxAge).UnixMicro()
}

// maybePurge removes expired records of all stewards when a purge is due. The batch of
// the Append that runs it is already durable, so the purge has a time of its own and
// no failure of it reaches the caller. Query never returns an expired record, so what
// a purge leaves behind can wait for the next one.
func (s *Store) maybePurge(ctx context.Context) {
	if !sqlstore.PurgeDue(&s.lastPurge, purgeInterval, purgeInterval, time.Now().Unix()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), purgeTimeout)
	defer cancel()
	finished, err := s.purge(ctx)
	if err != nil {
		logging.ForComponent("storage_"+s.dialect.Name).Warn("Failed to purge some expired steward logs",
			"error", logging.SanitizeLogValue(err.Error()))
	}
	if !finished {
		s.lastPurge.Store(time.Now().Add(purgeRetry - purgeInterval).Unix())
	}
}

// purge removes expired records of any steward, in transactions of a bounded size, and
// reports whether it removed them all. A steward that fails does not keep the others
// from their turn; the error is the first one.
func (s *Store) purge(ctx context.Context) (finished bool, err error) {
	stewardIDs, err := s.stewardsWithExpired(ctx)
	if err != nil {
		return false, s.fail("find expired steward logs", err)
	}
	finished = len(stewardIDs) < s.bounds.stewards
	budget := s.bounds.records
	for _, stewardID := range stewardIDs {
		if budget <= 0 || ctx.Err() != nil {
			return false, err
		}
		done, failure := s.purgeSteward(ctx, stewardID, &budget)
		finished = finished && done
		if err == nil {
			err = failure
		}
	}
	return finished, err
}

// purgeSteward removes the expired records of one steward while budget lasts, and
// reports whether it removed them all.
func (s *Store) purgeSteward(ctx context.Context, stewardID string, budget *int64) (bool, error) {
	for *budget > 0 {
		removed, err := s.write(ctx, write{stewardID: stewardID, maxExpired: s.bounds.chunk})
		if err != nil {
			return false, err
		}
		*budget -= removed
		if removed <= int64(s.bounds.chunk) {
			return true, nil
		}
	}
	return false, nil
}

// stewardsWithExpired probes the age index once for each steward. The subquery is a
// scalar one so that no planner turns it into a join that reads all entries.
func (s *Store) stewardsWithExpired(ctx context.Context) ([]string, error) {
	var stewardIDs []string
	err := queryRows(ctx, s.db, func(scan scanFunc) error {
		var stewardID string
		err := scan(&stewardID)
		stewardIDs = append(stewardIDs, stewardID)
		return err
	}, `
		SELECT DISTINCT s.steward_id FROM `+StateTable+` AS s
		WHERE s.entries > 0 AND (
			SELECT e.received_us FROM `+EntriesTable+` AS e
			WHERE e.steward_id = s.steward_id ORDER BY e.received_us LIMIT 1) < $1
		LIMIT $2`, s.cutoff(), s.bounds.stewards)
	return stewardIDs, err
}

type scanFunc func(dest ...any) error

type queryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// queryRows calls each for every row and closes the rows before it returns: a
// transaction, and an in-memory database, has one connection.
func queryRows(ctx context.Context, q queryer, each func(scan scanFunc) error, query string, args ...any) error {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := each(rows.Scan); err != nil {
			return err
		}
	}
	return rows.Err()
}

// state is a row of StateTable.
type state struct {
	through, removed sql.NullInt64
	entries, bytes   int64
}

func readStates(ctx context.Context, q queryer, stewardID, forUpdate string) (map[string]*state, error) {
	states := map[string]*state{}
	err := queryRows(ctx, q, func(scan scanFunc) error {
		var source string
		st := &state{}
		err := scan(&source, &st.through, &st.removed, &st.entries, &st.bytes)
		states[source] = st
		return err
	}, `
		SELECT source, through_us, removed_through_us, entries, bytes FROM `+StateTable+`
		WHERE steward_id = $1 ORDER BY source`+forUpdate, stewardID)
	return states, err
}

// advance moves a stored time forward, never back.
func advance(at *sql.NullInt64, to int64) {
	if !at.Valid || at.Int64 < to {
		*at = sql.NullInt64{Int64: to, Valid: true}
	}
}

func decodeTime(us sql.NullInt64) time.Time {
	if !us.Valid {
		return time.Time{}
	}
	return time.UnixMicro(us.Int64).UTC()
}

// encodeSeq maps the unsigned sequence onto the signed integers of a database and
// keeps its order.
func encodeSeq(seq uint64) int64 { return int64(seq ^ (1 << 63)) } // #nosec G115 -- the bits are kept; decodeSeq reverses it

func decodeSeq(seq int64) uint64 { return uint64(seq) ^ (1 << 63) } // #nosec G115 -- reverses encodeSeq

// Query implements timeseries.LogStore.
func (s *Store) Query(ctx context.Context, query timeseries.LogQuery) ([]timeseries.LogEntry, error) {
	if err := query.Validate(); err != nil {
		return nil, err
	}
	statement, args := s.QuerySQL(query)
	if statement == "" {
		return nil, nil
	}
	var entries []timeseries.LogEntry
	err := queryRows(ctx, s.db, func(scan scanFunc) error {
		entry, err := scanEntry(scan)
		entries = append(entries, entry)
		return err
	}, statement, args...)
	if err != nil {
		return nil, s.fail("query steward logs", err)
	}
	return entries, nil
}

const newestFirst = ` ORDER BY time_us DESC, seq DESC, id DESC LIMIT `

// QuerySQL returns the statement of a valid query and its parameters. It reads each
// source on its own and merges the results, so that every part reads the index of the
// steward's source from its newest record and stops at the limit. The plus sign keeps
// received_us from the planners, which would otherwise read the age index: almost all
// records are within the age limit, so all of the steward's records would be read and
// sorted. The statement is empty when the query names no source that exists.
func (s *Store) QuerySQL(q timeseries.LogQuery) (string, []any) {
	var args []any
	bind := func(value any) string {
		args = append(args, value)
		return "$" + strconv.Itoa(len(args))
	}
	conditions := []string{"steward_id = " + bind(q.StewardID), "+received_us >= " + bind(s.cutoff())}
	if !q.Since.IsZero() {
		conditions = append(conditions, "time_us >= "+bind(encodeBound(q.Since)))
	}
	if !q.Until.IsZero() {
		conditions = append(conditions, "time_us <= "+bind(encodeBound(q.Until)))
	}
	for _, filter := range []struct {
		column string
		values []string
	}{
		{"tenant_id", q.TenantIDs},
		{"kind", toStrings(q.Kinds)},
		{"level", storable(q.Levels)},
		{"component", storable(q.Components)},
	} {
		if len(filter.values) > 0 {
			conditions = append(conditions, s.dialect.In(filter.column, bind(s.dialect.Strings(filter.values))))
		}
	}
	limit := bind(q.Limit)

	var parts []string
	for i, source := range querySources(q.Sources) {
		// #nosec G202 -- only constants and generated placeholders are joined; every value is a parameter.
		parts = append(parts, `SELECT * FROM (
			SELECT id, tenant_id, source, kind, COALESCE(epoch, '') AS epoch, seq, time_us, received_us,
				level, component, message, correlation_id, fields
			FROM `+EntriesTable+`
			WHERE source = `+bind(source)+` AND `+strings.Join(conditions, " AND ")+
			newestFirst+limit+`) AS part`+strconv.Itoa(i))
	}
	if len(parts) == 0 {
		return "", nil
	}
	return strings.Join(parts, " UNION ALL ") + newestFirst + limit, args
}

// querySources returns the known sources that the filter selects, each once.
func querySources(filter []timeseries.LogSource) []string {
	var sources []string
	for _, source := range []timeseries.LogSource{timeseries.LogSourceSteward, timeseries.LogSourceLauncher, timeseries.LogSourceEvent} {
		if len(filter) == 0 || slices.Contains(filter, source) {
			sources = append(sources, string(source))
		}
	}
	return sources
}

func toStrings[T ~string](values []T) []string {
	var out []string
	for _, value := range values {
		out = append(out, string(value))
	}
	return out
}

func storable(values []string) []string {
	var out []string
	for _, value := range values {
		out = append(out, timeseries.StorableLogText(value))
	}
	return out
}

// encodeBound returns the microseconds of a bound of a query. Stored times are of the
// years 1 to 9999, so a bound outside them is before or after all of them.
func encodeBound(t time.Time) int64 {
	switch year := t.UTC().Year(); {
	case year < 1:
		return math.MinInt64
	case year > 9999:
		return math.MaxInt64
	}
	return t.UnixMicro()
}

func scanEntry(scan scanFunc) (timeseries.LogEntry, error) {
	var (
		e                      timeseries.LogEntry
		id, seq, at, received  int64
		source, kind, fieldSet string
	)
	if err := scan(&id, &e.TenantID, &source, &kind, &e.Epoch, &seq, &at, &received,
		&e.Level, &e.Component, &e.Message, &e.CorrelationID, &fieldSet); err != nil {
		return e, err
	}
	e.Source, e.Kind, e.Seq = timeseries.LogSource(source), timeseries.LogKind(kind), decodeSeq(seq)
	e.Time, e.Received = time.UnixMicro(at).UTC(), time.UnixMicro(received).UTC()
	if fieldSet == "" {
		return e, nil
	}
	return e, json.Unmarshal([]byte(fieldSet), &e.Fields)
}

// sortedKeys returns the keys of m in order: rows are locked and written in it.
func sortedKeys[K cmp.Ordered, V any](m map[K]V) []K {
	keys := make([]K, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
