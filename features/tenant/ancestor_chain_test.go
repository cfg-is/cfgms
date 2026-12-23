// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package tenant

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixedPath is a hierarchy that answers every lookup with the same path.
type fixedPath []string

func (p fixedPath) GetTenantPath(context.Context, string) ([]string, error) { return p, nil }

func TestAncestorChain_LeafFirstUpToRoot(t *testing.T) {
	m := makeLibraryHierarchy(t)
	ctx := context.Background()

	chain, err := AncestorChain(ctx, m, "site-a")
	require.NoError(t, err)
	assert.Equal(t, []string{"site-a", "client-1", "msp", testRootTenantID}, chain)

	chain, err = AncestorChain(ctx, m, testRootTenantID)
	require.NoError(t, err)
	assert.Equal(t, []string{testRootTenantID}, chain)
}

func TestAncestorChain_NeverDegradesToTheTenantAlone(t *testing.T) {
	m := makeLibraryHierarchy(t)
	for name, tc := range map[string]struct {
		tenants  TenantPathGetter
		tenantID string
	}{
		"no hierarchy":              {nil, "client-1"},
		"unknown tenant":            {m, "no-such-tenant"},
		"empty tenant":              {m, ""},
		"empty path":                {fixedPath{}, "client-1"},
		"path of another tenant":    {fixedPath{"root", "msp"}, "client-1"},
		"path not ending in the ID": {fixedPath{"client-1", "msp"}, "client-1"},
	} {
		t.Run(name, func(t *testing.T) {
			chain, err := AncestorChain(context.Background(), tc.tenants, tc.tenantID)
			assert.Error(t, err)
			assert.Nil(t, chain)
		})
	}
}
