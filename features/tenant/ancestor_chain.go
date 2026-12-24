// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package tenant

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// AncestorChain returns tenantID followed by each of its ancestors up to the root,
// leaf first, as the tenant hierarchy records them. A hierarchy that cannot be read
// is an error; the call never degrades to a chain of tenantID alone.
func AncestorChain(ctx context.Context, tenants TenantPathGetter, tenantID string) ([]string, error) {
	if tenants == nil {
		return nil, errors.New("tenant hierarchy is not available")
	}
	path, err := tenants.GetTenantPath(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant path: %w", err)
	}
	// The path is root-first and must end with the tenant itself.
	if len(path) == 0 || path[len(path)-1] != tenantID {
		return nil, errors.New("tenant path is malformed")
	}
	chain := slices.Clone(path)
	slices.Reverse(chain)
	return chain, nil
}
