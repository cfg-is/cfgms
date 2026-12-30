// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package cmd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/rbac"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func TestQuerySetJourney(t *testing.T) {
	c := startJourneyController(t)
	c.setupJourney(t)
	t.Cleanup(resetQuerySetFlags)
	ctx := rbac.WithSensitiveOperationJustification(context.Background(), "journey test creates a tenant role")
	const roleID = "query-set-journey-role"
	require.NoError(t, c.ctrl.GetRBACManager().CreateRole(ctx, &common.Role{
		Id: roleID, Name: "Desk", Description: "desk", PermissionIds: []string{"workflow:list"}, TenantId: journeyTenant,
	}))
	run := func(args ...string) (string, error) {
		t.Helper()
		resetQuerySetFlags()
		stdout, _, err := c.runAdmin(t, args...)
		return stdout, err
	}
	mustRun := func(args ...string) string {
		t.Helper()
		stdout, err := run(args...)
		require.NoError(t, err, "cfg %v", args)
		return stdout
	}
	setOf := func(raw string) apiQuerySet {
		t.Helper()
		var envelope struct {
			Data apiQuerySet `json:"data"`
		}
		require.NoError(t, json.Unmarshal([]byte(raw), &envelope), raw)
		return envelope.Data
	}

	file := filepath.Join(t.TempDir(), "set.yaml")
	require.NoError(t, os.WriteFile(file, []byte("name: helpdesk\nfact_kinds: [os, uptime]\ntables: [uptime]\n"), 0o600))
	created := setOf(mustRun("query-set", "create", "--file", file, "--tenant", journeyTenant, "--output", "json"))
	require.NotEmpty(t, created.ID)
	assert.Equal(t, []string{"os", "uptime"}, created.FactKinds)

	updated := setOf(mustRun("query-set", "update", created.ID, "--table", "uptime,processes",
		"--fact-kind", "processes", "--output", "json"))
	assert.Equal(t, "helpdesk", updated.Name, "an update keeps what was not given")
	assert.Equal(t, []string{"processes"}, updated.FactKinds)
	assert.Equal(t, int64(2), updated.Version)

	assert.Contains(t, mustRun("query-set", "show", created.ID), "helpdesk")
	assert.Contains(t, mustRun("query-set", "show", "agent-default"), "agent-default")
	kinds := mustRun("query-set", "kinds")
	assert.Contains(t, kinds, "listening_ports")
	assert.Regexp(t, `(?m)^processes +false +false +true +`, kinds, "command lines are marked")
	assert.Regexp(t, `(?m)^uptime +true +false +false +`, kinds)

	_, err := run("role", "set-query-set", roleID, "--query-set", created.ID)
	require.ErrorContains(t, err, "--justification is required")
	assert.Contains(t, mustRun("role", "set-query-set", roleID, "--query-set", created.ID,
		"--justification", "journey test gives the role its set"), created.ID)
	role, err := c.ctrl.GetRBACManager().GetRole(context.Background(), roleID)
	require.NoError(t, err)
	assert.Equal(t, created.ID, role.QuerySetId)
	assert.Equal(t, []string{"workflow:list"}, role.PermissionIds)

	// A person with a software authenticator opens a risky table over a real session.
	const opener = "query-set-opener"
	c.tenantAgent(t, opener, []string{"rbac:open-risky-table", "rbac:read-query-set"})
	resetQuerySetFlags()
	ran, err := runWithAuthenticator(t, opener, "query-set", "open-table", created.ID, "file", "--yes")
	require.NoError(t, err, ran.all())
	assert.Contains(t, ran.stdout, "file by "+opener)
	assert.Contains(t, ran.all(), "Risk on ")
	shownSet := mustRun("query-set", "show", created.ID)
	assert.Regexp(t, `(?m)^Opened table: +file by `+opener+` \(.+\) at .+, usable$`, shownSet)
	kept := setOf(mustRun("query-set", "update", created.ID, "--description", "kept", "--output", "json"))
	require.Len(t, kept.Openings, 1, "an update that keeps the table keeps the opening")
	assert.True(t, kept.Openings[0].Usable)
	assert.Regexp(t, `(?m)^file +\S+ +windows +`, mustRun("query-set", "kinds"))
	assert.NotEmpty(t, c.auditEntries(t, "query_set.open_table", func(*business.AuditEntry) bool { return true }))

	_, err = run("query-set", "delete", created.ID)
	require.ErrorContains(t, err, "QUERY_SET_IN_USE")
	mustRun("role", "set-query-set", roleID, "--query-set", "all", "--justification", "journey test frees the custom set")
	assert.Equal(t, "Deleted query set "+created.ID+"\n", mustRun("query-set", "delete", created.ID))

	var taps []string
	for _, tap := range c.tapped() {
		taps = append(taps, tap.Permission)
	}
	assert.Subset(t, taps, []string{"rbac:create-query-set", "rbac:update-query-set", "rbac:delete-query-set", "rbac:update-role"})
	for _, action := range []string{"query_set.create", "query_set.update", "query_set.delete", "role.query_set_change"} {
		assert.NotEmpty(t, c.auditEntries(t, action, func(*business.AuditEntry) bool { return true }), action)
	}
	assert.NotContains(t, mustRun("query-set", "list"), "helpdesk")
}
