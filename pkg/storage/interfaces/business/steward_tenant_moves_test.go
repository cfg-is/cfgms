// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package business

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStewardRecord_TenantAt(t *testing.T) {
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	second := first.Add(time.Hour)

	never := &StewardRecord{TenantID: "a"}
	assert.Equal(t, "a", never.TenantAt(first))

	moved := &StewardRecord{TenantID: "c", TenantMoves: []StewardTenantMove{
		{FromTenantID: "a", At: first}, {FromTenantID: "b", At: second},
	}}
	assert.Equal(t, "a", moved.TenantAt(first.Add(-time.Nanosecond)))
	assert.Equal(t, "b", moved.TenantAt(first), "a move counts from its own time on")
	assert.Equal(t, "b", moved.TenantAt(second.Add(-time.Nanosecond)))
	assert.Equal(t, "c", moved.TenantAt(second))
	assert.Equal(t, "c", moved.TenantAt(second.Add(time.Hour)))
}

func TestAppendStewardTenantMove_SameTenantAddsNothing(t *testing.T) {
	assert.Empty(t, AppendStewardTenantMove(nil, "a", "a", time.Now()))
}

// A clock that goes back must not put a move before the one that came first:
// TenantAt would then name a tenant that the steward had already left.
func TestAppendStewardTenantMove_ClockGoesBack(t *testing.T) {
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	moves := AppendStewardTenantMove(nil, "a", "b", first)
	moves = AppendStewardTenantMove(moves, "b", "c", first.Add(-time.Hour))
	require.Len(t, moves, 2)
	assert.Equal(t, StewardTenantMove{FromTenantID: "b", At: first}, moves[1])

	rec := &StewardRecord{TenantID: "c", TenantMoves: moves}
	assert.Equal(t, "a", rec.TenantAt(first.Add(-time.Minute)))
	assert.Equal(t, "c", rec.TenantAt(first))
}

func TestAppendStewardTenantMove_KeepsNewest100(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var moves []StewardTenantMove
	for i := 0; i < 105; i++ {
		moves = AppendStewardTenantMove(moves, fmt.Sprintf("t%d", i), fmt.Sprintf("t%d", i+1), start.Add(time.Duration(i)*time.Minute))
	}
	require.Len(t, moves, 100)
	assert.Empty(t, moves[0].FromTenantID, "time before the first move that is kept belonged to more than one tenant")
	assert.Equal(t, "t6", moves[1].FromTenantID)
	assert.Equal(t, "t104", moves[99].FromTenantID)
}

func TestStewardTenantMoves_EncodeDecode(t *testing.T) {
	enc, err := EncodeStewardTenantMoves(nil)
	require.NoError(t, err)
	assert.Equal(t, "", enc)
	none, err := DecodeStewardTenantMoves("")
	require.NoError(t, err)
	assert.Empty(t, none)

	in := []StewardTenantMove{{FromTenantID: "a", At: time.Date(2026, 12, 1, 1, 2, 3, 456789, time.UTC)}}
	enc, err = EncodeStewardTenantMoves(in)
	require.NoError(t, err)
	out, err := DecodeStewardTenantMoves(enc)
	require.NoError(t, err)
	assert.Equal(t, in, out)
}

func TestStewardTenantMoves_UnreadableIsAnError(t *testing.T) {
	for _, bad := range []string{"{not json", `{"from_tenant_id":"a"}`, `[{"from_tenant_id":"a","at":"yesterday"}]`, "null", "[]"} {
		_, err := DecodeStewardTenantMoves(bad)
		assert.Error(t, err, bad)
		_, err = AppendStewardTenantMoveJSON(bad, "a", "b", time.Now())
		assert.Error(t, err, bad)
	}
}
