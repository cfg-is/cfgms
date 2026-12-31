// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package removal

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The checks below only read: they ask for names that no host has.

func TestAbsentWindowsThings(t *testing.T) {
	for name, thing := range map[string]Thing{
		"event source": eventSourceThing("cfgms-removal-test-absent"),
		"task folder":  taskFolderThing("cfgms-removal-test-absent"),
		"msi product":  msiThing("{00000000-0000-4000-8000-000000000001}"),
	} {
		present, err := thing.Present()
		require.NoError(t, err, name)
		assert.False(t, present, name)
		require.NoError(t, removeThing(thing), name)
	}
}

func TestSystemThingsCoverTheFootprint(t *testing.T) {
	f := Compute(DefaultInput())
	things := SystemThings(f)
	for _, ref := range f.Things {
		assert.Contains(t, things, ref.ID)
	}
	assert.Contains(t, things, ThingMSI)
}
