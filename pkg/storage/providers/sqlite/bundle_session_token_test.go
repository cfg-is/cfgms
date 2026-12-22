// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite_test

import (
	"context"
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

// closeBundleDB closes the bundle's shared handle (every store in the bundle
// wraps the same *sql.DB, so one Close releases it).
func closeBundleDB(t *testing.T, c io.Closer) {
	t.Helper()
	require.NoError(t, c.Close())
}

// TestOpenBusinessStores_SessionTokenStoreSharesDatabase proves the bundle's
// SessionToken store works and lives on the same database as the other bundle
// stores (Issue #6672): data written through it and through the tenant store
// is visible after the bundle is closed and the same file is reopened.
func TestOpenBusinessStores_SessionTokenStoreSharesDatabase(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	hash := session.HashToken("bundle-token")

	for _, tc := range []struct {
		name     string
		existing bool
	}{
		{name: "fresh file"},
		{name: "existing file", existing: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bundle.db")
			p := &sqlite.SQLiteProvider{}
			if tc.existing {
				pre, err := p.OpenBusinessStores(path)
				require.NoError(t, err)
				closeBundleDB(t, pre.Lease.(io.Closer))
			}

			bundle, err := p.OpenBusinessStores(path)
			require.NoError(t, err)
			require.NotNil(t, bundle.SessionToken)

			sess := &session.Session{
				ID:                "sess-bundle-1",
				PrincipalID:       "principal-1",
				TenantID:          "tenant-1",
				IssuedAt:          now,
				LastActivity:      now,
				AbsoluteExpiresAt: now.Add(time.Hour),
				Assurance:         session.AssuranceBasic,
			}
			require.NoError(t, bundle.SessionToken.Set(ctx, hash, sess))
			got, err := bundle.SessionToken.Get(ctx, hash)
			require.NoError(t, err)
			require.Equal(t, "sess-bundle-1", got.ID)

			require.NoError(t, bundle.Tenant.CreateTenant(ctx, &business.TenantData{
				ID: "shared-db-tenant", Name: "Shared DB", Status: business.TenantStatusActive,
			}))
			closeBundleDB(t, bundle.Lease.(io.Closer))

			reopened, err := p.OpenBusinessStores(path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = reopened.Lease.(io.Closer).Close() })
			again, err := reopened.SessionToken.Get(ctx, hash)
			require.NoError(t, err)
			require.Equal(t, "sess-bundle-1", again.ID)
			tenant, err := reopened.Tenant.GetTenant(ctx, "shared-db-tenant")
			require.NoError(t, err)
			require.Equal(t, "Shared DB", tenant.Name)
		})
	}
}
