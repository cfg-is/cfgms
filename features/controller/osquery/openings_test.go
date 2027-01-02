// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// openedSet is a raw set of tenantID with the tables, of which opened are opened.
func openedSet(id, tenantID string, tables []string, opened ...string) *business.QuerySet {
	set := &business.QuerySet{ID: id, TenantID: tenantID, Tables: tables, AllowRaw: true}
	for _, table := range opened {
		set.Openings = append(set.Openings, business.QuerySetOpening{Table: table, Nonce: id + "-" + table, Signature: []byte{1}})
	}
	return set
}

// The person and the passkey of an opening stay in the controller, in the order of the
// openings. They are what the roster is built from.
func TestCheckRaw_NamesTheSignersBesideTheOpenings(t *testing.T) {
	tables := []string{"process_envs", "shell_history"}
	var granted []osquery.GrantedOpening
	for _, table := range tables {
		opening := grantedOpening(table, "msp", "set-1")
		opening.OpenedBy, opening.CredentialID = "person of "+table, []byte("passkey of "+table)
		granted = append(granted, opening)
	}
	checks, _, err := osquery.CheckRaw("SELECT 1 FROM shell_history CROSS JOIN process_envs",
		[]osquery.RawTarget{{Platform: "linux", Tables: osquery.NewRawTableList(tables, granted)}})
	require.NoError(t, err)
	openings := checks[0].Openings.WithManifest("roster")
	require.Len(t, openings.Signers, 2)
	for i, opening := range openings.Tables {
		assert.Equal(t, osquery.OpeningSigner{AccountID: "person of " + opening.GetTable(),
			CredentialID: []byte("passkey of " + opening.GetTable())}, openings.Signers[i])
		assert.NotContains(t, opening.String(), "person of", "a device does not learn the account")
	}
}

func grantedOpening(table, tenantID, setID string) osquery.GrantedOpening {
	return osquery.GrantedOpening{QuerySetID: setID, TenantID: tenantID,
		QuerySetOpening: business.QuerySetOpening{Table: table, Nonce: setID + "-" + table, Signature: []byte{1}}}
}

func TestReach_OpeningsOfTheSetsThatCount(t *testing.T) {
	tables := []string{"shell_history", "startup_items", "uptime"}
	first := openedSet("set-1", "msp", tables, "shell_history")
	second := openedSet("set-2", "msp", tables, "shell_history", "startup_items")
	notRaw := openedSet("set-0", "msp", []string{"file"}, "file")
	notRaw.AllowRaw = false
	role := func(set *business.QuerySet) osquery.RoleReach { return osquery.RoleReach{TenantID: "msp", Set: set} }

	// Two sets open one table: one opening is enough, and it is always the same.
	for _, roles := range [][]osquery.RoleReach{{role(first), role(second), role(notRaw)}, {role(second), role(notRaw), role(first)}} {
		grant := grantFor(t, osquery.NewReach("msp", roles, nil), "client")
		assert.Equal(t, tables, grant.RawTables, "a set without raw queries adds none")
		assert.Equal(t, []osquery.GrantedOpening{
			grantedOpening("shell_history", "msp", "set-1"), grantedOpening("startup_items", "msp", "set-2"),
		}, grant.Openings)
	}

	// A table that is risky everywhere is not there without an opening. One that is safe on
	// a platform is, without an opening for the others.
	closed := grantFor(t, osquery.NewReach("msp", []osquery.RoleReach{role(openedSet("set-3", "msp", tables))}, nil), "client")
	assert.Equal(t, []string{"startup_items", "uptime"}, closed.RawTables)
	assert.Empty(t, closed.Openings)

	// The own set of an account stands in place of the sets of its roles.
	own := grantFor(t, osquery.NewReach("msp", []osquery.RoleReach{role(first)},
		&osquery.OwnSet{Set: openedSet("own", "msp", tables)}), "client")
	assert.Equal(t, []string{"startup_items", "uptime"}, own.RawTables)
	assert.Empty(t, own.Openings)
	own = grantFor(t, osquery.NewReach("msp", []osquery.RoleReach{role(openedSet("set-3", "msp", tables))},
		&osquery.OwnSet{Set: openedSet("own", "msp", tables, "shell_history")}), "client")
	assert.Equal(t, []osquery.GrantedOpening{grantedOpening("shell_history", "msp", "own")}, own.Openings)
}

// An opening is for the tenant of its set and the tenants below it. A steward cannot tell.
func TestReach_AnOpeningKeepsToTheTenantOfItsSet(t *testing.T) {
	tables := []string{"shell_history", "startup_items", "uptime"}
	for name, c := range map[string]struct {
		setTenant, deviceTenant string
		opened                  bool
	}{
		"own tenant":     {"client", "client", true},
		"tenant above":   {"msp", "client", true},
		"root":           {"root", "client", true},
		"sibling tenant": {"sibling", "client", false},
		"tenant below":   {"client", "msp", false},
		"no tenant":      {"", "client", false},
	} {
		// A system role of a root account reaches every tenant.
		reach := osquery.NewReach("root", []osquery.RoleReach{{System: true, Set: openedSet("set-1", c.setTenant, tables, "shell_history", "startup_items")}}, nil)
		grant := grantFor(t, reach, c.deviceTenant)
		if c.opened {
			assert.Equal(t, tables, grant.RawTables, name)
			assert.Len(t, grant.Openings, 2, name)
			continue
		}
		assert.Equal(t, []string{"startup_items", "uptime"}, grant.RawTables, name)
		assert.Empty(t, grant.Openings, name)
	}

	failed := errors.New("no tenant store")
	reach := osquery.NewReach("root", []osquery.RoleReach{{System: true, Set: openedSet("set-1", "msp", tables, "shell_history")}}, nil)
	grant, err := reach.For("client", func(owner, tenantID string) (bool, error) {
		if owner == "msp" {
			return false, failed
		}
		return reachCovers(owner, tenantID)
	})
	require.ErrorIs(t, err, failed)
	assert.Empty(t, grant)
}

// Two tenants with the same tables and other openings are checked apart.
func TestCheckRaw_EachTenantHasItsOpenings(t *testing.T) {
	const sql = "SELECT command FROM shell_history"
	names := []string{"shell_history", "uptime"}
	targets := []osquery.RawTarget{
		{Platform: "linux", Tables: osquery.NewRawTableList(names, []osquery.GrantedOpening{grantedOpening("shell_history", "msp-a", "set-a")})},
		{Platform: "linux", Tables: osquery.NewRawTableList(names, nil)},
		{Platform: "linux", Tables: osquery.NewRawTableList(names, []osquery.GrantedOpening{grantedOpening("shell_history", "msp-b", "set-b")})},
	}
	checks, passed, err := osquery.CheckRaw(sql, targets)
	require.NoError(t, err)
	assert.Equal(t, []string{"shell_history"}, passed.RiskyTables())
	assert.Equal(t, "set-a", checks[0].Openings.Tables[0].GetQuerySetId())
	require.ErrorIs(t, checks[1].Err, osquerymodule.ErrQueryRefused)
	assert.Nil(t, checks[1].Openings)
	assert.Equal(t, "set-b", checks[2].Openings.Tables[0].GetQuerySetId())
	assert.Equal(t, "msp-b", checks[2].Openings.Tables[0].GetTenantId())
}

// A device gets the openings of the tables that are risky on its platform, and no other.
func TestCheckRaw_OpeningsFollowThePlatform(t *testing.T) {
	tables := osquery.NewRawTableList([]string{"shell_history", "startup_items", "uptime"}, []osquery.GrantedOpening{
		grantedOpening("shell_history", "msp", "set-1"), grantedOpening("startup_items", "msp", "set-1")})
	checks, _, err := osquery.CheckRaw("SELECT name FROM startup_items", []osquery.RawTarget{
		{Platform: "windows", Tables: tables}, {Platform: "linux", Tables: tables}, {Platform: "darwin", Tables: tables}})
	require.NoError(t, err)
	require.NotNil(t, checks[0].Openings)
	require.Len(t, checks[0].Openings.Tables, 1)
	assert.Equal(t, "startup_items", checks[0].Openings.Tables[0].GetTable())
	assert.Nil(t, checks[1].Openings, "safe on linux")
	assert.Nil(t, checks[2].Openings, "safe on macOS")
}

func TestRawTables_ListsOpenedTables(t *testing.T) {
	opened := []osquery.GrantedOpening{grantedOpening("shell_history", "msp", "set-1"), grantedOpening("startup_items", "msp", "set-1")}
	tables := osquery.RawTables([]string{"shell_history", "startup_items"}, opened)
	require.Len(t, tables, 2)
	assert.Equal(t, "shell_history", tables[0].Name)
	assert.Equal(t, osquerymodule.RiskyOn("shell_history"), tables[0].Platforms)
	assert.Contains(t, tables[0].Columns, "command")
	assert.Equal(t, []string{"darwin", "linux", "windows"}, tables[1].Platforms)

	tables = osquery.RawTables([]string{"shell_history", "startup_items"}, opened[:1])
	assert.Equal(t, []string{"darwin", "linux"}, tables[1].Platforms, "risky on windows, and not opened")
}

// riskyCheck is a checked query over an opened table, with its openings.
func riskyCheck(t *testing.T) osquery.QueryCheck {
	t.Helper()
	tables := osquery.NewRawTableList([]string{"shell_history"}, []osquery.GrantedOpening{grantedOpening("shell_history", "msp", "set-1")})
	checks, _, err := osquery.CheckRaw("SELECT command FROM shell_history", []osquery.RawTarget{{Platform: "linux", Tables: tables}})
	require.NoError(t, err)
	checks[0].Openings = checks[0].Openings.WithManifest("signed roster")
	return checks[0]
}

func TestCluster_OpeningsReachTheStewardOfAnotherNode(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")
	check := riskyCheck(t)

	_, err := c.a.handler.QuerySteward(clusterContext(t), "steward-1", check.Query, nil, nil)
	require.ErrorIs(t, err, osquery.ErrTableNotOpened)

	done := make(chan queryResult, 1)
	go func() {
		answer, err := c.a.handler.QuerySteward(clusterContext(t), "steward-1", check.Query, check.Openings, nil)
		done <- queryResult{answer, err}
	}()
	req := steward.next(t)
	assert.Equal(t, "signed roster", req.GetSignerManifest())
	require.Len(t, req.GetOpenings(), 1)
	assert.True(t, proto.Equal(check.Openings.Tables[0], req.GetOpenings()[0]))
	steward.answer(t, complete(req, "a"))
	require.NoError(t, result(t, done).err)
}

func TestCluster_TheHoldingNodeBoundsTheOpenings(t *testing.T) {
	c := newCluster(t)
	steward := c.connect(t, c.b, "node-b")
	checks := c.b.handler.CountPeerChecks()
	good := riskyCheck(t)
	request := func(manifest string, openings ...*transportpb.OsqueryTableOpening) *deliverypb.RunLiveQueryRequest {
		req := liveRequestOf(good.Query)
		req.Openings, req.SignerManifest = openings, manifest
		return req
	}
	opening := good.Openings.Tables[0]
	long := &transportpb.OsqueryTableOpening{Table: "shell_history", ClientDataJson: make([]byte, 16<<10)}
	for name, req := range map[string]*deliverypb.RunLiveQueryRequest{
		"too many":        request("roster", opening, opening, opening, opening, opening),
		"too long":        request("roster", long),
		"too long roster": request(string(make([]byte, 1<<20+1)), opening),
	} {
		_, err := c.b.handler.RunLocalLiveQuery(clusterContext(t), req)
		require.ErrorIs(t, err, internaldelivery.ErrQueryRefusedByNode, name)
	}
	assert.Zero(t, checks.Load(), "refused before the check")

	// The outcome of the check depends on the opened tables.
	go func() { _, _ = c.b.handler.RunLocalLiveQuery(clusterContext(t), request("roster", opening)) }()
	steward.answer(t, complete(steward.next(t), "a"))
	for name, req := range map[string]*deliverypb.RunLiveQueryRequest{
		"no opening":               request("roster"),
		"opening of another table": request("roster", &transportpb.OsqueryTableOpening{Table: "file"}),
		"another spelling":         request("roster", &transportpb.OsqueryTableOpening{Table: "Shell_History"}),
	} {
		_, err := c.b.handler.RunLocalLiveQuery(clusterContext(t), req)
		require.ErrorIs(t, err, internaldelivery.ErrQueryRefusedByNode, name)
	}
	assert.EqualValues(t, 4, checks.Load())
	assert.Empty(t, steward.requests)
}

// An opening serves raw queries only: no fact kind reads a table on a platform where it
// is risky.
func TestFactKinds_ReadNoRiskyTable(t *testing.T) {
	live := 0
	for _, kind := range osquery.FactKinds() {
		question, err := osquery.NewQuestion(kind.Name, nil)
		require.NoError(t, err, kind.Name)
		for platform := range kind.Live {
			query, err := question.LiveQuery(platform)
			require.NoError(t, err, "%s on %s", kind.Name, platform)
			assert.Empty(t, query.RiskyTables(), "%s on %s", kind.Name, platform)
			for _, table := range kind.Live[platform].Tables {
				assert.NotContains(t, osquerymodule.RiskyOn(table), platform, "%s", kind.Name)
			}
			live++
		}
	}
	assert.NotZero(t, live)
}
