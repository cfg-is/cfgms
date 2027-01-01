// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestStewardStatus_MayConnect(t *testing.T) {
	for status, want := range map[business.StewardStatus]bool{
		business.StewardStatusRegistered:   true,
		business.StewardStatusActive:       true,
		business.StewardStatusLost:         true,
		business.StewardStatusTampered:     true,
		business.StewardStatusDeregistered: false,
		business.StewardStatusArchived:     false,
		business.StewardStatusDormant:      false,
		business.StewardStatusRevoked:      false,
		"":                                 false,
		"unknown":                          false,
	} {
		assert.Equal(t, want, status.MayConnect(), "status %q", status)
	}
}
