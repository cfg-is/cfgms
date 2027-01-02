// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package logstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/timeseries"
)

// write is what one transaction stores for one steward. The zero value of everything
// but the steward only enforces the limits.
type write struct {
	stewardID string
	groups    []group
	through   map[string]int64
	// sources are the sources that groups and through name, sorted.
	sources []string
	// maxExpired bounds the expired records that are removed; 0 is no bound.
	maxExpired int
}

// group is the rows of one tenant, whose rows are written together.
type group struct {
	tenantID string
	rows     []Row
}

// identity is what two records share when the second is a duplicate.
type identity struct {
	source timeseries.LogSource
	kind   timeseries.LogKind
	epoch  string
	seq    uint64
}

// newWrite encodes a valid batch. Of the duplicates in the batch it keeps the first,
// also when they belong to different tenants.
func newWrite(batch timeseries.LogBatch) (write, error) {
	w := write{stewardID: batch.StewardID, through: map[string]int64{}}
	sources := map[string]bool{}
	for source, through := range batch.Through {
		if !through.IsZero() {
			sources[string(source)] = true
			w.through[string(source)] = through.UnixMicro()
		}
	}
	seen := map[identity]bool{}
	index := map[string]int{}
	for _, entry := range batch.Entries {
		key := identity{entry.Source, entry.Kind, entry.Epoch, entry.Seq}
		if entry.Epoch != "" && seen[key] {
			continue
		}
		seen[key] = true
		row, err := encodeEntry(entry)
		if err != nil {
			return write{}, err
		}
		i, ok := index[entry.TenantID]
		if !ok {
			i = len(w.groups)
			index[entry.TenantID] = i
			w.groups = append(w.groups, group{tenantID: entry.TenantID})
		}
		w.groups[i].rows = append(w.groups[i].rows, row)
		sources[row.Source] = true
	}
	w.sources = sortedKeys(sources)
	return w, nil
}

func encodeEntry(e timeseries.LogEntry) (Row, error) {
	e.Level = timeseries.StorableLogText(e.Level)
	e.Component = timeseries.StorableLogText(e.Component)
	e.Message = timeseries.StorableLogText(e.Message)
	e.CorrelationID = timeseries.StorableLogText(e.CorrelationID)
	fields := make(map[string]string, len(e.Fields))
	for _, name := range sortedKeys(e.Fields) {
		fields[timeseries.StorableLogText(name)] = timeseries.StorableLogText(e.Fields[name])
	}
	e.Fields = fields
	row := Row{
		Source: string(e.Source), Kind: string(e.Kind), Epoch: e.Epoch, Seq: encodeSeq(e.Seq),
		Time: e.Time.UnixMicro(), Received: e.Received.UnixMicro(),
		Level: e.Level, Component: e.Component, Message: e.Message, CorrelationID: e.CorrelationID,
		Size: timeseries.LogEntrySize(e),
	}
	var err error
	row.Fields, err = encodeFields(fields)
	return row, err
}

// encodeFields returns fields as a JSON object, and the empty string for none.
func encodeFields(fields map[string]string) (string, error) {
	if len(fields) == 0 {
		return "", nil
	}
	var encoded strings.Builder
	encoder := json.NewEncoder(&encoded)
	// Escaped for HTML, "<", ">" and "&" would take six times what the size counts.
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(fields)
	return strings.TrimSuffix(encoded.String(), "\n"), err
}

// write runs w in one transaction and returns how many expired records it removed.
func (s *Store) write(ctx context.Context, w write) (int64, error) {
	var expired int64
	transaction := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return s.fail("begin steward log write", err)
		}
		defer func() { _ = tx.Rollback() }()
		if expired, err = s.writeTx(ctx, tx, w); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return s.fail("commit steward log write", err)
		}
		return nil
	}
	if s.dialect.Retry == nil {
		return expired, transaction()
	}
	err := s.dialect.Retry(ctx, transaction)
	return expired, err
}

func (s *Store) writeTx(ctx context.Context, tx *sql.Tx, w write) (int64, error) {
	states, err := s.lockStates(ctx, tx, w)
	if err != nil {
		return 0, s.fail("lock steward log state", err)
	}
	before := make(map[string]state, len(states))
	for source, st := range states {
		before[source] = *st
	}
	if err := s.insert(ctx, tx, w, states); err != nil {
		return 0, s.fail("insert steward logs", err)
	}
	for source, through := range w.through {
		advance(&states[source].through, through)
	}
	expired, err := s.removeExpired(ctx, tx, w, states)
	if err != nil {
		return 0, s.fail("remove expired steward logs", err)
	}
	for _, source := range sortedKeys(states) {
		if err := s.removeOldest(ctx, tx, w.stewardID, source, states[source]); err != nil {
			return 0, s.fail("remove the oldest steward logs", err)
		}
		if *states[source] == before[source] {
			continue
		}
		if err := saveState(ctx, tx, w.stewardID, source, states[source]); err != nil {
			return 0, s.fail("save steward log state", err)
		}
	}
	return expired, nil
}

// lockStates creates the missing state rows of the sources that w names and locks all
// state rows of the steward, both ordered by source. The insert comes first: it takes
// SQLite's write lock before anything is read, and with it before the locks no two
// transactions can wait for each other in PostgreSQL.
func (s *Store) lockStates(ctx context.Context, tx *sql.Tx, w write) (map[string]*state, error) {
	// "WHERE true" keeps SQLite from reading ON as the start of a join condition.
	// #nosec G202 -- only constants of the package and the dialect are joined; every value is a parameter.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO `+StateTable+` (steward_id, source)
		SELECT CAST($1 AS TEXT), listed.value FROM `+s.dialect.Listed("$2")+` WHERE true
		ON CONFLICT DO NOTHING`, w.stewardID, s.dialect.Strings(w.sources)); err != nil {
		return nil, err
	}
	states, err := readStates(ctx, tx, w.stewardID, s.dialect.ForUpdate)
	if err != nil {
		return nil, err
	}
	for _, source := range w.sources {
		if states[source] == nil {
			return nil, errors.New("a state row is missing")
		}
	}
	return states, nil
}

func (s *Store) setTenant(ctx context.Context, tx *sql.Tx, tenantID string) error {
	if s.dialect.SetTenant == nil {
		return nil
	}
	return s.dialect.SetTenant(ctx, tx, tenantID)
}

// insert stores the rows of w and counts what was stored. It leaves the transaction
// without a tenant.
func (s *Store) insert(ctx context.Context, tx *sql.Tx, w write, states map[string]*state) error {
	if len(w.groups) == 0 {
		return nil
	}
	for _, g := range w.groups {
		if err := s.setTenant(ctx, tx, g.tenantID); err != nil {
			return err
		}
		added, err := s.dialect.Insert(ctx, tx, w.stewardID, g.tenantID, g.rows)
		if err != nil {
			return err
		}
		for _, a := range added {
			states[a.Source].entries += a.Entries
			states[a.Source].bytes += a.Bytes
		}
	}
	return s.setTenant(ctx, tx, "")
}

func saveState(ctx context.Context, tx *sql.Tx, stewardID, source string, st *state) error {
	_, err := tx.ExecContext(ctx, `
		UPDATE `+StateTable+` SET through_us = $1, removed_through_us = $2, entries = $3, bytes = $4
		WHERE steward_id = $5 AND source = $6`,
		st.through, st.removed, st.entries, st.bytes, stewardID, source)
	return err
}

// removal is a set of records to remove and what it holds.
type removal struct {
	entries, bytes int64
	newest         int64 // the time of the newest one
}

// remove takes r off the counters of st and marks the source as incomplete.
func (st *state) remove(r removal) {
	if r.entries == 0 {
		return
	}
	st.entries -= r.entries
	st.bytes -= r.bytes
	advance(&st.removed, r.newest)
}

// delete runs a DELETE of the rows of one tenant and returns how many it removed.
func (s *Store) delete(ctx context.Context, tx *sql.Tx, tenantID, query string, args ...any) (int64, error) {
	if err := s.setTenant(ctx, tx, tenantID); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// requireRemoved fails the transaction when not exactly the counted rows were
// removed: the counters would no longer equal the rows.
func requireRemoved(removed, counted int64) error {
	if removed != counted {
		return fmt.Errorf("%d records were removed, %d were counted", removed, counted)
	}
	return nil
}

// removeExpired removes the records of the steward that were received before the age
// limit and returns how many.
func (s *Store) removeExpired(ctx context.Context, tx *sql.Tx, w write, states map[string]*state) (int64, error) {
	cutoff, err := s.expiryCutoff(ctx, tx, w)
	if err != nil {
		return 0, err
	}
	parts, err := findExpired(ctx, tx, w.stewardID, cutoff, states)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, p := range parts {
		removed, err := s.delete(ctx, tx, p.tenantID, `
			DELETE FROM `+EntriesTable+` WHERE steward_id = $1 AND received_us < $2 AND tenant_id = $3 AND source = $4`,
			w.stewardID, cutoff, p.tenantID, p.source)
		if err != nil {
			return 0, err
		}
		if err := requireRemoved(removed, p.entries); err != nil {
			return 0, err
		}
		states[p.source].remove(p.removal)
		total += removed
	}
	if total == 0 {
		return 0, nil
	}
	return total, s.setTenant(ctx, tx, "")
}

// expiredPart is the expired records of one source that belong to one tenant.
type expiredPart struct {
	tenantID, source string
	removal
}

// findExpired counts the records received before cutoff, for each tenant and source.
// Another transaction may commit the first records of a source after this one locked
// the states; that source is not this transaction's to change and is left out.
func findExpired(ctx context.Context, tx *sql.Tx, stewardID string, cutoff int64, states map[string]*state) ([]expiredPart, error) {
	var parts []expiredPart
	err := queryRows(ctx, tx, func(scan scanFunc) error {
		var p expiredPart
		err := scan(&p.tenantID, &p.source, &p.entries, &p.bytes, &p.newest)
		if states[p.source] != nil {
			parts = append(parts, p)
		}
		return err
	}, `
		SELECT tenant_id, source, COUNT(*), CAST(SUM(size) AS BIGINT), MAX(time_us) FROM `+EntriesTable+`
		WHERE steward_id = $1 AND received_us < $2 GROUP BY tenant_id, source`, stewardID, cutoff)
	return parts, err
}

// expiryCutoff returns the Received before which records are removed. When w bounds
// their number and there are more, it is just after the Received of the first one
// beyond the bound, so that every pass removes something.
func (s *Store) expiryCutoff(ctx context.Context, tx *sql.Tx, w write) (int64, error) {
	cutoff := s.cutoff()
	if w.maxExpired == 0 {
		return cutoff, nil
	}
	err := queryRows(ctx, tx, func(scan scanFunc) error {
		var received int64
		err := scan(&received)
		cutoff = received + 1
		return err
	}, `
		SELECT received_us FROM `+EntriesTable+` WHERE steward_id = $1 AND received_us < $2
		ORDER BY received_us LIMIT 1 OFFSET $3`, w.stewardID, cutoff, w.maxExpired)
	return cutoff, err
}

// excess returns how much to remove of what is held: nothing within the limit, and
// beyond it down to 90% of the limit, so that not every write has to remove records.
func excess(held, limit int64) int64 {
	if held <= limit {
		return 0
	}
	return held - (limit - limit/10)
}

// cut is the last of the oldest records of a source that are removed, and what they
// hold together.
type cut struct {
	removal
	seq, id int64
	tenants []string
}

// removeOldest removes the oldest records by time until the source is within the
// limits on number and size.
func (s *Store) removeOldest(ctx context.Context, tx *sql.Tx, stewardID, source string, st *state) error {
	entries, bytes := excess(st.entries, s.limits.MaxEntries), excess(st.bytes, s.limits.MaxBytes)
	if entries == 0 && bytes == 0 {
		return nil
	}
	c, err := s.findCut(ctx, tx, stewardID, source, func(c *cut, size int64) bool {
		if c.entries >= entries && c.bytes >= bytes {
			return true
		}
		// The newest record stays when it is within the limit by itself, also when it
		// is over 90% of it.
		return st.entries-c.entries == 1 && size <= s.limits.MaxBytes
	})
	if err != nil {
		return err
	}
	var removed int64
	for _, tenantID := range c.tenants {
		n, err := s.delete(ctx, tx, tenantID, `
			DELETE FROM `+EntriesTable+` WHERE steward_id = $1 AND source = $2 AND tenant_id = $3
				AND (time_us, seq, id) <= ($4, $5, $6)`,
			stewardID, source, tenantID, c.newest, c.seq, c.id)
		if err != nil {
			return err
		}
		removed += n
	}
	if err := requireRemoved(removed, c.entries); err != nil {
		return err
	}
	st.remove(c.removal)
	return s.setTenant(ctx, tx, "")
}

// findCut walks the records of a source from the oldest until done says, with the size
// of the next record, that the ones before it are enough.
func (s *Store) findCut(ctx context.Context, tx *sql.Tx, stewardID, source string, done func(c *cut, size int64) bool) (*cut, error) {
	c := &cut{removal: removal{newest: math.MinInt64}, seq: math.MinInt64, id: math.MinInt64}
	for {
		read, finished := 0, false
		err := queryRows(ctx, tx, func(scan scanFunc) error {
			var tenantID string
			var at, seq, id, size int64
			if err := scan(&tenantID, &at, &seq, &id, &size); err != nil {
				return err
			}
			read++
			if finished = finished || done(c, size); !finished {
				c.take(tenantID, at, seq, id, size)
			}
			return nil
		}, `
			SELECT tenant_id, time_us, seq, id, size FROM `+EntriesTable+`
			WHERE steward_id = $1 AND source = $2 AND (time_us, seq, id) > ($3, $4, $5)
			ORDER BY time_us, seq, id LIMIT $6`, stewardID, source, c.newest, c.seq, c.id, cutPage)
		if err != nil || finished || read < cutPage {
			return c, err
		}
	}
}

func (c *cut) take(tenantID string, at, seq, id, size int64) {
	c.entries++
	c.bytes += size
	c.newest, c.seq, c.id = at, seq, id
	if !slices.Contains(c.tenants, tenantID) {
		c.tenants = append(c.tenants, tenantID)
	}
}
