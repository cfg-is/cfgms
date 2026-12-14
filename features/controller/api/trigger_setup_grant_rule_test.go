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

// newSetupGrantRuleServer is a Server whose set-up grant rule reads a real in-memory
// assurance policy store over the tree root > {msp-a > client-1, msp-b}.
func newSetupGrantRuleServer(policies *testAssurancePolicyStore) *Server {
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

func TestSetupGrantRule_Table(t *testing.T) {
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

	srv := newSetupGrantRuleServer(newTestAssurancePolicyStore())
	cases := []struct {
		perm string
		want SetupGrantRefusal
	}{
		{"nonexistent:perm", SetupGrantUnknown},
		{"*", SetupGrantUnknown},
		{"rbac:create-role", SetupGrantNeedsPresence},
		{"workflow:execute", SetupGrantNeedsPresence},
		{"steward:list", ""},
		{"steward:move", ""},
	}
	add := func(want SetupGrantRefusal, ids ...string) {
		for _, id := range ids {
			cases = append(cases, struct {
				perm string
				want SetupGrantRefusal
			}{id, want})
		}
	}
	add(SetupGrantNeverList, reviewedNeverList...)
	add(SetupGrantHeldForDecision, reviewedHeldForDecision...)
	for id := range setupGrantNeverListPermissions {
		add(SetupGrantNeverList, id)
	}
	for id := range setupGrantHeldForDecisionPermissions {
		add(SetupGrantHeldForDecision, id)
	}
	for _, tc := range cases {
		t.Run(tc.perm, func(t *testing.T) {
			got, err := srv.setupGrantRuleRefusal(context.Background(), "msp-a", tc.perm)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestSetupGrantRule_TenantOverrideAddsTapInTenantAndDescendantsOnly(t *testing.T) {
	policies := newTestAssurancePolicyStore()
	require.NoError(t, policies.SetPolicy(context.Background(), &business.AssurancePolicy{
		TenantID:  "msp-a",
		Overrides: []business.AssurancePolicyOverride{{PermissionID: "steward:list", RequireUserPresence: true}},
	}))
	srv := newSetupGrantRuleServer(policies)

	for tenantID, want := range map[string]SetupGrantRefusal{
		"msp-a":    SetupGrantNeedsPresence,
		"client-1": SetupGrantNeedsPresence,
		"msp-b":    "",
		"root":     "",
	} {
		got, err := srv.setupGrantRuleRefusal(context.Background(), tenantID, "steward:list")
		require.NoError(t, err)
		assert.Equal(t, want, got, "tenant %s", tenantID)
	}
}

func TestSetupGrantRule_PolicyReadErrorIsReturned(t *testing.T) {
	srv := newSetupGrantRuleServer(newTestAssurancePolicyStore())
	srv.assurancePolicyStore = errorAssurancePolicyStore{}

	_, err := srv.setupGrantRuleRefusal(context.Background(), "msp-a", "steward:list")
	require.Error(t, err)

	// An unknown tenant cannot be resolved either: the rule does not fall back to
	// the registry floor.
	srv.assurancePolicyStore = newTestAssurancePolicyStore()
	_, err = srv.setupGrantRuleRefusal(context.Background(), "no-such-tenant", "steward:list")
	require.Error(t, err)
}

// reviewedNeverList and reviewedHeldForDecision pin the ids a review placed on each
// list, so an id cannot leave a list unnoticed. Adding an id is one line here and
// one line in trigger_setup_grant.go.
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
func TestSetupGrantNeverList_EveryEntryIsAKnownPermission(t *testing.T) {
	require.NotEmpty(t, setupGrantNeverListPermissions)
	require.NotEmpty(t, setupGrantHeldForDecisionPermissions)
	for _, list := range []map[string]string{setupGrantNeverListPermissions, setupGrantHeldForDecisionPermissions} {
		for id, word := range list {
			assert.True(t, isKnownPermission(id), "refusal-list entry %q (%s) is not a known permission", id, word)
			assert.NotEmpty(t, word, "refusal-list entry %q names no reason word", id)
		}
	}
	for id := range setupGrantNeverListPermissions {
		_, both := setupGrantHeldForDecisionPermissions[id]
		assert.False(t, both, "%q is on both lists", id)
	}
	for _, id := range reviewedNeverList {
		assert.Contains(t, setupGrantNeverListPermissions, id)
	}
	for _, id := range reviewedHeldForDecision {
		assert.Contains(t, setupGrantHeldForDecisionPermissions, id)
	}
}
