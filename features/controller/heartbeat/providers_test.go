// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// The concrete sqlite import is confined to this allowlisted */providers_test.go path
// (see scripts/check-providers.sh).
package heartbeat

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	sqliteprovider "github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

// newStewardDB returns the path of a new steward database for openStewardStore.
func newStewardDB(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "stewards.db")
}

// openStewardStore opens a real SQLite steward store on the file at path. Two stores on
// one path are two controller nodes on one shared store.
func openStewardStore(t *testing.T, path string) business.StewardStore {
	t.Helper()
	st, err := sqliteprovider.NewSQLiteProvider("").CreateStewardStore(map[string]interface{}{"path": path})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	return st
}

// setHeartbeatTime sets the last heartbeat and last seen of a record in the database at
// path. The store stamps both itself, so an old value can only be made there.
func setHeartbeatTime(t *testing.T, path, stewardID string, at time.Time) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	stamp := at.UTC().Format(time.RFC3339Nano)
	res, err := db.Exec("UPDATE stewards SET last_heartbeat_at = ?, last_seen = ? WHERE id = ?", stamp, stamp, stewardID)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
}
