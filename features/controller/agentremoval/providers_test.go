// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

// newStewardStore returns a real SQLite steward store. The concrete import is
// confined to this */providers_test.go path (scripts/check-providers.sh).
func newStewardStore(t *testing.T) business.StewardStore {
	t.Helper()
	store, err := (&sqlite.SQLiteProvider{}).CreateStewardStore(map[string]interface{}{
		"path": filepath.Join(t.TempDir(), "stewards.db"),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}
