// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package ctxkeys_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
)

func TestExactTenantLock(t *testing.T) {
	open := context.Background()
	_, locked := ctxkeys.ExactTenantLock(open)
	assert.False(t, locked)
	assert.False(t, ctxkeys.ExactTenantLockExcludes(open, "any"), "no lock excludes nothing")

	ctx := ctxkeys.WithExactTenantLock(open, "msp-a")
	got, locked := ctxkeys.ExactTenantLock(ctx)
	assert.True(t, locked)
	assert.Equal(t, "msp-a", got)
	assert.False(t, ctxkeys.ExactTenantLockExcludes(ctx, "msp-a"))
	assert.True(t, ctxkeys.ExactTenantLockExcludes(ctx, "client-1"))
	assert.True(t, ctxkeys.ExactTenantLockExcludes(ctx, ""))

	empty := ctxkeys.WithExactTenantLock(open, "")
	_, locked = ctxkeys.ExactTenantLock(empty)
	assert.True(t, locked, "a lock with an empty tenant is still a lock")
	assert.True(t, ctxkeys.ExactTenantLockExcludes(empty, ""), "an empty lock reaches nothing")
	assert.True(t, ctxkeys.ExactTenantLockExcludes(empty, "msp-a"))
}
