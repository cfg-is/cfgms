// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// A steward whose record had no tenant before a move: what it wrote then belongs to no
// tenant that anybody has, not to the new one.
func TestStewardTenancy_MoveFromNoKnownTenant(t *testing.T) {
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	movedAt := time.Now().Add(-time.Hour).UTC()
	require.NoError(t, store.RegisterSteward(t.Context(), &business.StewardRecord{
		ID: "s1", TenantID: "tenant-b", Status: business.StewardStatusRegistered,
		TenantMoves: []business.StewardTenantMove{{At: movedAt}},
	}))
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(store)

	tenancy, err := svc.StewardTenancy(t.Context(), "s1")

	require.NoError(t, err)
	assert.Equal(t, "tenant-b", tenancy.Current)
	assert.Equal(t, UnknownStewardTenant, tenancy.At(movedAt.Add(-time.Hour)))
	assert.Equal(t, UnknownStewardTenant, tenancy.AtUnknownTime())
	assert.Equal(t, "tenant-b", tenancy.At(movedAt.Add(StewardMoveMargin+time.Second)))
}

func TestStewardTenancy_Between(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(hours int) time.Time { return start.Add(time.Duration(hours) * time.Hour) }
	moved := StewardTenancy{Current: "c", Moves: []business.StewardTenantMove{{FromTenantID: "a", At: at(10)}, {FromTenantID: "b", At: at(20)}}}
	for name, tc := range map[string]struct {
		tenancy  StewardTenancy
		from, to int
		want     []StewardTenure
	}{
		"never moved":        {tenancy: StewardTenancy{Current: "c"}, from: 1, to: 2, want: []StewardTenure{{"c", at(1), at(2)}}},
		"before the moves":   {tenancy: moved, from: 1, to: 9, want: []StewardTenure{{"a", at(1), at(9)}}},
		"between the moves":  {tenancy: moved, from: 10, to: 19, want: []StewardTenure{{"b", at(10), at(19)}}},
		"after the moves":    {tenancy: moved, from: 20, to: 30, want: []StewardTenure{{"c", at(20), at(30)}}},
		"over one move":      {tenancy: moved, from: 15, to: 25, want: []StewardTenure{{"b", at(15), at(20)}, {"c", at(20), at(25)}}},
		"up to a move":       {tenancy: moved, from: 5, to: 10, want: []StewardTenure{{"a", at(5), at(10)}, {"b", at(10), at(10)}}},
		"no length":          {tenancy: moved, from: 10, to: 10, want: []StewardTenure{{"b", at(10), at(10)}}},
		"over all the moves": {tenancy: moved, from: 0, to: 30, want: []StewardTenure{{"a", at(0), at(10)}, {"b", at(10), at(20)}, {"c", at(20), at(30)}}},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, tc.tenancy.Between(at(tc.from), at(tc.to)))
		})
	}
}
