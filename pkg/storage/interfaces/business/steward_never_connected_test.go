// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestStewardRecordNeverConnected(t *testing.T) {
	var absent *business.StewardRecord
	assert.False(t, absent.NeverConnected())

	assert.True(t, (&business.StewardRecord{Status: business.StewardStatusRegistered}).NeverConnected())
	assert.False(t, (&business.StewardRecord{
		Status: business.StewardStatusRegistered, LastHeartbeatAt: time.Now(),
	}).NeverConnected(), "a steward that connected before keeps its heartbeat time")

	for _, status := range []business.StewardStatus{
		"",
		business.StewardStatusActive,
		business.StewardStatusLost,
		business.StewardStatusDeregistered,
		business.StewardStatusArchived,
		business.StewardStatusDormant,
		business.StewardStatusRevoked,
		business.StewardStatusTampered,
	} {
		assert.False(t, (&business.StewardRecord{Status: status}).NeverConnected(), "status %q", status)
	}
}
