// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// newRunRuleServer is a Server whose run permission rule reads a real in-memory
// assurance policy store over the tree root > {msp-a > client-1, msp-b}.
func newRunRuleServer(policies *testAssurancePolicyStore) *Server {
	return &Server{
		assurancePolicyStore: policies,
		tenantStore: newTestTenantStoreWithPath(map[string][]string{
			"root":     {"root"},
			"msp-a":    {"root", "msp-a"},
			"client-1": {"root", "msp-a", "client-1"},
			"msp-b":    {"root", "msp-b"},
		}),
		logger: logging.NewNoopLogger(),
	}
}

func TestRunPermissionRule_Table(t *testing.T) {
	// Preconditions on the registry, so a registry edit that changes what a row
	// means fails here rather than silently testing something else.
	require.True(t, permissionAssurance["rbac:create-role"].RequireUserPresence)
	require.False(t, permissionAssurance["rbac:create-role"].AllowMachine)
	require.True(t, permissionAssurance["workflow:execute"].RequireUserPresence)
	require.True(t, permissionAssurance["workflow:execute"].AllowMachine)
	require.Equal(t, session.AssuranceStrong, permissionAssurance["steward:move"].Min)
	require.False(t, permissionAssurance["steward:move"].RequireUserPresence)
	_, listed := permissionAssurance["steward:list"]
	require.False(t, listed)

	srv := newRunRuleServer(newTestAssurancePolicyStore())
	cases := []struct {
		perm string
		want RunPermissionRefusal
	}{
		{"nonexistent:perm", RunPermissionUnknown},
		{"*", RunPermissionUnknown},
		{"rbac:create-role", RunPermissionNeedsPresence},
		{"workflow:execute", RunPermissionNeedsPresence},
		{"steward:list", ""},
		{"steward:move", ""},
	}
	add := func(want RunPermissionRefusal, ids ...string) {
		for _, id := range ids {
			cases = append(cases, struct {
				perm string
				want RunPermissionRefusal
			}{id, want})
		}
	}
	add(RunPermissionNeverList, reviewedNeverList...)
	add(RunPermissionHeldForDecision, reviewedHeldForDecision...)
	for id := range runNeverListPermissions {
		add(RunPermissionNeverList, id)
	}
	for id := range runHeldForDecisionPermissions {
		add(RunPermissionHeldForDecision, id)
	}
	for _, tc := range cases {
		t.Run(tc.perm, func(t *testing.T) {
			got, err := srv.runPermissionRefusal(context.Background(), "msp-a", tc.perm)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestRunPermissionRule_TenantOverrideAddsTapInTenantAndDescendantsOnly(t *testing.T) {
	policies := newTestAssurancePolicyStore()
	require.NoError(t, policies.SetPolicy(context.Background(), &business.AssurancePolicy{
		TenantID:  "msp-a",
		Overrides: []business.AssurancePolicyOverride{{PermissionID: "steward:list", RequireUserPresence: true}},
	}))
	srv := newRunRuleServer(policies)

	for tenantID, want := range map[string]RunPermissionRefusal{
		"msp-a":    RunPermissionNeedsPresence,
		"client-1": RunPermissionNeedsPresence,
		"msp-b":    "",
		"root":     "",
	} {
		got, err := srv.runPermissionRefusal(context.Background(), tenantID, "steward:list")
		require.NoError(t, err)
		assert.Equal(t, want, got, "tenant %s", tenantID)
	}
}

func TestRunPermissionRule_PolicyReadErrorIsReturned(t *testing.T) {
	srv := newRunRuleServer(newTestAssurancePolicyStore())
	srv.assurancePolicyStore = errorAssurancePolicyStore{}

	_, err := srv.runPermissionRefusal(context.Background(), "msp-a", "steward:list")
	require.Error(t, err)

	perms, err := srv.RunGrantablePermissions(context.Background(), "msp-a", []string{"steward:list"})
	require.Error(t, err)
	assert.Empty(t, perms)

	// An unknown tenant cannot be resolved either: the rule does not fall back to
	// the registry floor.
	srv.assurancePolicyStore = newTestAssurancePolicyStore()
	_, err = srv.runPermissionRefusal(context.Background(), "no-such-tenant", "steward:list")
	require.Error(t, err)
}

// reviewedNeverList and reviewedHeldForDecision pin the ids a review placed on each
// list, so an id cannot leave a list unnoticed. Adding an id is one line here and
// one line in run_permission_rule.go.
var reviewedNeverList = []string{
	"config:push", "config:rollback", "steward:write-config", "steward:delete-config", "jobs:write", "reboot_window:override",
	"steward:service-control",
	"terminal:create",
	"api-key:create", "automation-grant:create", "trigger:create", "trigger:update", "tenant:crossing-grant",
}

var reviewedHeldForDecision = []string{
	"session:create", "enrolment-token:mint", "registration:create-token", "registration:rotate-token",
	"certificate:provision", "certificate:rotate", "steward:rotate-credentials",
	"registration:approve", "registration:manage-ip-trust", "refresh:approve", "steward:move-identity",
	"cli-login:approve", "operator-payload:sign", "workflow:approve", "steward:tamper-restore",
	"steward:process-control", "steward:tamper-repair",
	"tenant:manage", "notification:configure", "notification:configure-msp",
	"steward:tag:write",
}

// A renamed or removed permission must not silently leave a refusal list: every
// entry has to stay a known permission ID, and no id sits on both lists.
func TestRunNeverList_EveryEntryIsAKnownPermission(t *testing.T) {
	require.NotEmpty(t, runNeverListPermissions)
	require.NotEmpty(t, runHeldForDecisionPermissions)
	for _, list := range []map[string]string{runNeverListPermissions, runHeldForDecisionPermissions} {
		for id, word := range list {
			assert.True(t, isKnownPermission(id), "refusal-list entry %q (%s) is not a known permission", id, word)
			assert.NotEmpty(t, word, "refusal-list entry %q names no reason word", id)
		}
	}
	for id := range runNeverListPermissions {
		_, both := runHeldForDecisionPermissions[id]
		assert.False(t, both, "%q is on both lists", id)
	}
	for _, id := range reviewedNeverList {
		assert.Contains(t, runNeverListPermissions, id)
	}
	for _, id := range reviewedHeldForDecision {
		assert.Contains(t, runHeldForDecisionPermissions, id)
	}
}

func TestRunGrantablePermissions_NeverNil(t *testing.T) {
	srv := newRunRuleServer(newTestAssurancePolicyStore())
	for _, scope := range [][]string{nil, {}, {"config:push", "api-key:create", "nonexistent:perm"}} {
		perms, err := srv.RunGrantablePermissions(context.Background(), "msp-a", scope)
		require.NoError(t, err)
		require.NotNil(t, perms, "an empty result must be an empty non-nil slice")
		assert.Empty(t, perms)
	}
	perms, err := srv.RunGrantablePermissions(context.Background(), "msp-a",
		[]string{"config:push", "steward:list", "workflow:execute", "steward:read"})
	require.NoError(t, err)
	assert.Equal(t, []string{"steward:list", "steward:read"}, perms)
}
