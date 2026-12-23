// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package fleet_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/features/controller/fleet"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestReachable_OnlyDeregisteredAndRevokedAreNot(t *testing.T) {
	for status, want := range map[business.StewardStatus]bool{
		business.StewardStatusRegistered:   true,
		business.StewardStatusActive:       true,
		business.StewardStatusLost:         true,
		business.StewardStatusDeregistered: false,
		business.StewardStatusDormant:      true,
		business.StewardStatusRevoked:      false,
		business.StewardStatusArchived:     true,
		business.StewardStatusTampered:     true,
	} {
		assert.Equal(t, want, fleet.Reachable(string(status)), status)
	}
}

func TestOnlyReachable_KeepsOrderAndLeavesInput(t *testing.T) {
	in := []fleet.StewardResult{
		{ID: "a", Status: string(business.StewardStatusActive)},
		{ID: "b", Status: string(business.StewardStatusRevoked)},
		{ID: "c", Status: string(business.StewardStatusLost)},
		{ID: "d", Status: string(business.StewardStatusDeregistered)},
		{ID: "e", Status: string(business.StewardStatusDormant)},
	}
	before := append([]fleet.StewardResult(nil), in...)

	got := fleet.OnlyReachable(in)

	ids := make([]string, 0, len(got))
	for _, st := range got {
		ids = append(ids, st.ID)
	}
	assert.Equal(t, []string{"a", "c", "e"}, ids)
	assert.Equal(t, before, in)
}
