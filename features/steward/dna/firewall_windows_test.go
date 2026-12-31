//go:build windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

// The real read of this machine gives all three profiles a known state.
func TestReadFirewallRows_RealMachine(t *testing.T) {
	rows, err := readFirewallRows()
	require.NoError(t, err, "raw rows: %#v", rows)
	for _, p := range firewallProfilesFromRows(rows) {
		assert.Contains(t, []string{pkgdna.FirewallOn, pkgdna.FirewallOff}, p.State,
			"profile %s; raw rows: %#v", p.Name, rows)
	}
}
