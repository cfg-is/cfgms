// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import (
	"context"
	"sync/atomic"
	"time"

	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/logging"
)

// SetAnswerTimeout shortens the time limit of a query for a test.
func (h *OsqueryHandler) SetAnswerTimeout(d time.Duration) { h.answerTimeout = d }

// PeerAnswerLimit is peerAnswerLimit.
func (h *OsqueryHandler) PeerAnswerLimit(ctx context.Context) time.Duration {
	return h.peerAnswerLimit(ctx)
}

// PendingQueries returns how many queries wait for an answer of a steward.
func (h *OsqueryHandler) PendingQueries(stewardID string) int {
	h.streamsMu.RLock()
	s := h.streams[stewardID]
	h.streamsMu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}

// Connected says whether the handler holds a query stream of the steward.
func (h *OsqueryHandler) Connected(stewardID string) bool { return h.stream(stewardID) != nil }

// SpentBudget returns a budget with left bytes.
func SpentBudget(left int64) *Budget { return &Budget{left: left} }

// Left returns the bytes that are left.
func (b *Budget) Left() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.left
}

// RowBytes is rowBytes.
var RowBytes = rowBytes

// The limits of a question.
const (
	QuestionBytes = questionBytes
	StewardBytes  = stewardBytes
)

// CountPeerChecks returns the number of checks that the handler makes from now on for
// the queries of other nodes.
func (h *OsqueryHandler) CountPeerChecks() *atomic.Int32 {
	var checks atomic.Int32
	h.peerChecks.check = func(platform string, tables []string, sql string, opened ...string) (*osquerymodule.CheckedQuery, error) {
		checks.Add(1)
		return osquerymodule.CheckQuery(platform, tables, sql, opened...)
	}
	return &checks
}

// SetPeerCheck replaces the check of the queries of other nodes.
func (h *OsqueryHandler) SetPeerCheck(check func(platform string, tables []string, sql string, opened ...string) (*osquerymodule.CheckedQuery, error)) {
	h.peerChecks.check = check
}

// CheckRawWith is CheckRaw with another check of one query, for at least one target.
func CheckRawWith(check func(platform string, tables []string, sql string, opened ...string) (*osquerymodule.CheckedQuery, error),
	sql string, targets []RawTarget) ([]QueryCheck, *osquerymodule.CheckedQuery, error) {
	checker := rawChecker{sql: sql, checkQuery: check, done: map[rawPair]QueryCheck{}}
	return checker.checkTargets(targets)
}

// SetLogger replaces the logger of the handler.
func (h *OsqueryHandler) SetLogger(logger logging.Logger) { h.logger = logger }
