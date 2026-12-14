// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
)

// A run's relay serves exactly its grant's scope (Epic #6900): every known
// permission is kept, whatever its assurance floor, presence requirement or kind of
// action, and only an unknown ID is dropped. Nothing is read, so a policy store
// that fails does not matter.
func TestRunGrantablePermissions_KeepsEveryKnownPermission(t *testing.T) {
	srv := &Server{assurancePolicyStore: errorAssurancePolicyStore{}, logger: logging.NewNoopLogger()}
	all := make([]string, 0, len(knownPermissions))
	for p := range knownPermissions {
		all = append(all, p)
	}
	sort.Strings(all)
	perms, err := srv.RunGrantablePermissions(context.Background(), "msp-a", all)
	require.NoError(t, err)
	assert.Equal(t, all, perms)

	for _, id := range append(append([]string{}, reviewedNeverList...), reviewedHeldForDecision...) {
		assert.Contains(t, perms, id, "a never- or held-list permission on a list is served")
	}
	assert.Contains(t, perms, "rbac:create-role", "a presence-gated permission on a list is served")
}

func TestRunGrantablePermissions_NeverNil(t *testing.T) {
	srv := &Server{logger: logging.NewNoopLogger()}
	for _, scope := range [][]string{nil, {}, {"nonexistent:perm", "*", ""}} {
		perms, err := srv.RunGrantablePermissions(context.Background(), "msp-a", scope)
		require.NoError(t, err)
		require.NotNil(t, perms, "an empty result must be an empty non-nil slice")
		assert.Empty(t, perms)
	}
	perms, err := srv.RunGrantablePermissions(context.Background(), "msp-a",
		[]string{"config:push", "nonexistent:perm", "steward:list", "workflow:execute", "*", "steward:read"})
	require.NoError(t, err)
	assert.Equal(t, []string{"config:push", "steward:list", "workflow:execute", "steward:read"}, perms)
}
