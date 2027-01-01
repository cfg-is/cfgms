// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package removal

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAbsentPkgReceipt(t *testing.T) {
	present, err := receiptThing("/usr/sbin/pkgutil", "com.cfgms.removal-test-absent").Present()
	require.NoError(t, err)
	assert.False(t, present)
}

func TestSystemThingsCoverTheFootprint(t *testing.T) {
	f := Compute(DefaultInput())
	things := SystemThings(f)
	for _, ref := range f.Things {
		assert.Contains(t, things, ref.ID)
	}
}
