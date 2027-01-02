// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Tests of who reads the name of the person who opened a risky table, and why an opening
// does not count.
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const openerMayNot = "the person who opened the table may no longer open it"

// openingSeenBy is the one opening of the set as a root operator reads it.
func (f *openingFixture) openingSeenBy(t *testing.T, root *Principal) QuerySetOpeningInfo {
	t.Helper()
	req := asRootOperator(httptest.NewRequest(http.MethodGet, "/api/v1/rbac/query-sets/"+f.setID, nil), root, map[string]string{"id": f.setID})
	return openingOf(t, serve(f.server.handleGetQuerySet, req))
}

func openingOf(t *testing.T, rec *httptest.ResponseRecorder) QuerySetOpeningInfo {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	info := decodeQuerySetInfo(t, rec)
	require.Len(t, info.Openings, 1)
	return info.Openings[0]
}

func TestQuerySetOpening_WhoReadsThePerson(t *testing.T) {
	f := newOpeningFixture(t)
	wireCrossingStore(t, f.server)
	f.setID = createQuerySetFor(t, f.server, "client-1", "of the client")
	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	opener := accountIDOf(t, f.server, "opener") // of msp-a, above the tenant of the set

	// A crossing into the client is none into the tenant of the person.
	inClient, inMSP := boundRootOperator("root-in-client"), boundRootOperator("root-in-msp")
	seedCrossing(t, f.server, "x-client", "client-1", inClient.ID, inClient.ID, business.TenantCrossingKindBreakGlass)
	seedCrossing(t, f.server, "x-msp", "msp-a", inMSP.ID, inMSP.ID, business.TenantCrossingKindBreakGlass)
	ofClient := func() QuerySetOpeningInfo {
		info := f.read(t, "client-1")
		require.Len(t, info.Openings, 1)
		return info.Openings[0]
	}
	check := func(seen QuerySetOpeningInfo, name string, named bool) {
		t.Helper()
		if named {
			assert.Equal(t, opener, seen.OpenedBy, name)
			assert.Equal(t, "opener", seen.OpenedByName, name)
			return
		}
		assert.Empty(t, seen.OpenedBy, name)
		assert.Empty(t, seen.OpenedByName, name)
	}
	check(f.openingSeenBy(t, inClient), "crossing into the client", false)
	check(f.openingSeenBy(t, inMSP), "crossing into the MSP", true)
	check(ofClient(), "the client", false)
	assert.True(t, ofClient().Usable)
	assert.Empty(t, ofClient().Reason)

	// Only who may read the person learns what became of the account.
	f.mutateAccount(t, func(a *account) { a.Disabled = true })
	for name, seen := range map[string]QuerySetOpeningInfo{"crossing into the client": f.openingSeenBy(t, inClient), "the client": ofClient()} {
		check(seen, name, false)
		assert.False(t, seen.Usable, name)
		assert.Equal(t, openerMayNot, seen.Reason, name)
	}
	assert.Contains(t, f.openingSeenBy(t, inMSP).Reason, "disabled")

	// The tenant of a deleted account is not known, so a crossing shows nothing of it.
	set := *f.stored(t)
	set.Openings[0].OpenedBy = "deleted-account"
	set.Version++
	require.NoError(t, f.server.rbacManager.GetRBACStore().StoreQuerySet(context.Background(), &set))
	seen := f.openingSeenBy(t, inMSP)
	check(seen, "deleted", false)
	assert.Equal(t, openerMayNot, seen.Reason)
	everywhere := f.read(t, "").Openings[0] // no crossing binds this caller
	assert.Equal(t, "deleted-account", everywhere.OpenedBy)
	assert.Contains(t, everywhere.Reason, "deleted")
}

// The answer to a write is a read of the set too.
func TestQuerySetOpening_AnUpdateAnswersByTheSameRule(t *testing.T) {
	f := newOpeningFixture(t)
	f.setID = createQuerySetFor(t, f.server, "client-1", "of the client")
	require.Equal(t, http.StatusOK, f.open(t, "file").Code)
	f.mutateAccount(t, func(a *account) { a.Permissions = nil })
	body := map[string]any{"name": "renamed", "tables": []string{"file", "uptime"}, "version": f.stored(t).Version}
	seen := openingOf(t, serve(f.server.handleUpdateQuerySet, querySetRequestAs(http.MethodPut, f.setID, "client-1", roleBody(t, body))))
	assert.Empty(t, seen.OpenedBy)
	assert.Equal(t, openerMayNot, seen.Reason)
}
