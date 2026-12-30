// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/osquery"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// reachParents is the tenant tree of these tests: each tenant with the one above it.
var reachParents = map[string]string{"msp": "root", "client": "msp", "sibling": "msp"}

func reachCovers(owner, tenantID string) (bool, error) {
	for at := tenantID; at != ""; at = reachParents[at] {
		if at == owner {
			return true, nil
		}
	}
	return false, nil
}

func grantFor(t *testing.T, reach osquery.Reach, tenantID string) osquery.Grant {
	t.Helper()
	grant, err := reach.For(tenantID, reachCovers)
	require.NoError(t, err)
	return grant
}

func uptimeSet(raw bool) *business.QuerySet {
	return &business.QuerySet{FactKinds: []string{"uptime"}, Tables: []string{"uptime"}, AllowRaw: raw}
}

func usersSet(raw bool) *business.QuerySet {
	return &business.QuerySet{Tables: []string{"users", "uptime"}, AllowRaw: raw}
}

func TestReach_SetsAddUpAndRawKeepsToItsOwnTables(t *testing.T) {
	reach := osquery.NewReach("msp", []osquery.RoleReach{
		{TenantID: "msp", Set: uptimeSet(true), QueryLimit: 5},
		{TenantID: "msp", Set: usersSet(false), QueryLimit: 90},
	})
	grant := grantFor(t, reach, "client")
	assert.Equal(t, []string{"uptime"}, grant.FactKinds)
	assert.Equal(t, []string{"uptime", "users"}, grant.Tables)
	assert.Equal(t, []string{"uptime"}, grant.RawTables)
	assert.EqualValues(t, 90, reach.QueryLimit())
}

func TestReach_TheTenantOfARoleDecides(t *testing.T) {
	reach := osquery.NewReach("msp", []osquery.RoleReach{
		{TenantID: "client", Set: usersSet(true)},
		{TenantID: "msp", Set: uptimeSet(false)},
	})
	assert.Equal(t, []string{"uptime", "users"}, grantFor(t, reach, "client").RawTables)
	for _, tenantID := range []string{"msp", "sibling"} {
		grant := grantFor(t, reach, tenantID)
		assert.Equal(t, []string{"uptime"}, grant.Tables, tenantID)
		assert.Empty(t, grant.RawTables, tenantID)
	}
	assert.Empty(t, grantFor(t, reach, "root"))
	assert.Empty(t, grantFor(t, reach, ""))
}

func TestReach_NeverLeavesTheTenantOfTheAccount(t *testing.T) {
	for name, role := range map[string]osquery.RoleReach{
		"role of a tenant above": {TenantID: "msp", Set: uptimeSet(true)},
		"system role":            {System: true, Set: uptimeSet(true)},
	} {
		reach := osquery.NewReach("client", []osquery.RoleReach{role})
		assert.Equal(t, []string{"uptime"}, grantFor(t, reach, "client").RawTables, name)
		assert.Empty(t, grantFor(t, reach, "msp"), name)
		assert.Empty(t, grantFor(t, reach, "sibling"), name)
	}
}

func TestReach_GrantsNothingWithoutASet(t *testing.T) {
	assert.Empty(t, grantFor(t, osquery.Reach{}, "client"))
	assert.Zero(t, osquery.Reach{}.QueryLimit())
	reach := osquery.NewReach("msp", []osquery.RoleReach{
		{TenantID: "msp", QueryLimit: 7},
		{Set: uptimeSet(true)}, // no owner, and not a system role
	})
	assert.Empty(t, grantFor(t, reach, "msp"))
	assert.EqualValues(t, 7, reach.QueryLimit())
}

func TestReach_CutsASetToWhatItGrantsNow(t *testing.T) {
	stored := &business.QuerySet{FactKinds: []string{"uptime", "gone_kind"}, Tables: []string{"curl", "gone_table"}, AllowRaw: true}
	reach := osquery.NewReach("msp", []osquery.RoleReach{{TenantID: "msp", Set: stored}})
	assert.Empty(t, grantFor(t, reach, "msp"))
	assert.Len(t, stored.Tables, 2, "the stored set is not changed")
}

func TestReach_AFailedTenantCheckGrantsNothing(t *testing.T) {
	failed := errors.New("no tenant store")
	reach := osquery.NewReach("msp", []osquery.RoleReach{
		{TenantID: "msp", Set: uptimeSet(true)}, {TenantID: "client", Set: usersSet(true)},
	})
	for _, failing := range []string{"msp", "client"} {
		grant, err := reach.For("client", func(owner, tenantID string) (bool, error) {
			if owner == failing {
				return false, failed
			}
			return reachCovers(owner, tenantID)
		})
		require.ErrorIs(t, err, failed)
		assert.Empty(t, grant)
	}
}
