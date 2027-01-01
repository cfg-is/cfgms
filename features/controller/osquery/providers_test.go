// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/flatfile"
)

// newRoutingStore returns a real flat-file routing store in a t.TempDir().
func newRoutingStore(t *testing.T) business.RoutingStore {
	t.Helper()
	st, err := flatfile.NewFlatFileRoutingStore(t.TempDir())
	require.NoError(t, err)
	return st
}
