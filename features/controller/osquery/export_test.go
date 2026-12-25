// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery

import "time"

// SetAnswerTimeout shortens the time limit of a query for a test.
func (h *OsqueryHandler) SetAnswerTimeout(d time.Duration) { h.answerTimeout = d }

// PendingQueries returns how many queries wait for an answer of a steward.
func (h *OsqueryHandler) PendingQueries(stewardID string) int {
	h.streamsMu.RLock()
	s := h.streams[stewardID]
	h.streamsMu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}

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
