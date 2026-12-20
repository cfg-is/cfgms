// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// TestRoleSubjectJourney drives cfg role assign, assigned and revoke against a real
// running controller (the controller start, presence relay browser and admin bundle of the
// approved-key journey, approved_key_journey_linux_test.go): the assign is approved with a
// real presence tap, the revoke reaches the controller's real RBAC manager, and the
// revoke-set-up choice is answered by the controller's real account set-up revocation.
//
// Linux only (file suffix), for the reason the approved-key journey gives.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	roleJourneyPerson        = "role-person"
	roleJourneyRole          = "journey-role-1"
	roleJourneyJustification = "journey test changes the person's role"
)

// roleJourney is the journey controller with one person account in journeyTenant and one
// role of that tenant.
type roleJourney struct {
	*journeyController
	subjectID string
}

func startRoleJourney(t *testing.T) *roleJourney {
	t.Helper()
	c := startJourneyController(t)
	c.setupJourney(t)
	t.Cleanup(resetRoleSubjectFlags)

	_, stderr, err := c.runAdmin(t, "account", "create", "--username", roleJourneyPerson, "--tenant-id", journeyTenant,
		"--permission", "workflow:list")
	require.NoError(t, err, "account create: %s", stderr)
	id, _ := c.accountGet(t, roleJourneyPerson)["id"].(string)
	require.NotEmpty(t, id, "the account has an ID")

	// Account creation does not create the account's RBAC subject, so the subject role
	// routes answer SUBJECT_NOT_FOUND for every account created through the API. That is a
	// controller defect, tracked as a separate fix; until it lands the test creates the
	// subject by hand with the controller's RBAC manager.
	ctx := rbac.WithSensitiveOperationJustification(context.Background(), "journey test creates a tenant role")
	require.NoError(t, c.ctrl.GetRBACManager().CreateSubject(ctx, &common.Subject{
		Id: id, Type: common.SubjectType_SUBJECT_TYPE_USER, DisplayName: roleJourneyPerson, TenantId: journeyTenant, IsActive: true,
	}))
	require.NoError(t, c.ctrl.GetRBACManager().CreateRole(ctx, &common.Role{
		Id: roleJourneyRole, Name: "Journey readers", Description: "reads workflows",
		PermissionIds: []string{"workflow:list"}, TenantId: journeyTenant,
	}))
	return &roleJourney{journeyController: c, subjectID: id}
}

// runRole runs `cfg --bundle <admin bundle> role <args...> --url <controller>` with the role
// flags reset first.
func (c *roleJourney) runRole(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	resetRoleSubjectFlags()
	return c.runAdmin(t, append([]string{"role"}, args...)...)
}

// assignedIDs is the role IDs the controller holds for the person now.
func (c *roleJourney) assignedIDs(t *testing.T) []string {
	t.Helper()
	raw := c.adminCall(http.MethodGet, "/api/v1/rbac/subjects/"+url.PathEscape(c.subjectID)+"/roles", nil, http.StatusOK)
	var env struct {
		Data []apiSubjectRole `json:"data"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	var ids []string
	for _, r := range env.Data {
		ids = append(ids, r.ID)
	}
	return ids
}

// roleRevokedAudit returns the account.role_revoked entries for the person and the journey
// role, oldest first.
func (c *roleJourney) roleRevokedAudit(t *testing.T) []*business.AuditEntry {
	t.Helper()
	return c.auditEntries(t, "account.role_revoked", func(en *business.AuditEntry) bool {
		return en.ResourceType == "account" && en.ResourceID == roleJourneyPerson && en.Details["role_id"] == roleJourneyRole
	})
}

// rbacRevokeAudit returns the RBAC manager's revoke_role entries for the person's subject
// and the journey role.
func (c *roleJourney) rbacRevokeAudit(t *testing.T) []*business.AuditEntry {
	t.Helper()
	return c.auditEntries(t, "revoke_role", func(en *business.AuditEntry) bool {
		return en.Details["subject_id"] == c.subjectID && en.ResourceID == roleJourneyRole
	})
}

// assign assigns the journey role to the person through cfg.
func (c *roleJourney) assign(t *testing.T) {
	t.Helper()
	stdout, stderr, err := c.runRole(t, "assign", roleJourneyRole, "--account", roleJourneyPerson,
		"--justification", roleJourneyJustification)
	require.NoError(t, err, "role assign: %s", stderr)
	assert.Equal(t, "Assigned role "+roleJourneyRole+" to account "+roleJourneyPerson+"\n", stdout)
	require.Contains(t, c.assignedIDs(t), roleJourneyRole)
}

func TestRoleSubjectJourney_AssignListRevokeKeepsSetUp(t *testing.T) {
	c := startRoleJourney(t)

	tapsBefore := len(c.tapped())
	c.assign(t)
	taps := c.tapped()
	require.Len(t, taps, tapsBefore+1, "the assign took one presence tap")
	assert.Equal(t, journeyTap{Permission: "rbac:assign-role", Method: http.MethodPost,
		Path: "/api/v1/rbac/subjects/" + c.subjectID + "/roles"}, taps[len(taps)-1])

	stdout, stderr, err := c.runRole(t, "assigned", "--account", roleJourneyPerson)
	require.NoError(t, err, "role assigned: %s", stderr)
	assert.Contains(t, stdout, "ID")
	assert.Contains(t, stdout, roleJourneyRole)
	assert.Contains(t, stdout, "Journey readers")
	assert.Contains(t, stdout, journeyTenant)

	t.Run("a role the account already holds is refused with nothing assigned", func(t *testing.T) {
		tapsBefore := len(c.tapped())
		stdout, _, err := c.runRole(t, "assign", roleJourneyRole, "--account", roleJourneyPerson,
			"--justification", roleJourneyJustification)
		require.Error(t, err)
		assert.Equal(t, "role "+roleJourneyRole+" is already assigned to account "+roleJourneyPerson+"; nothing was assigned",
			err.Error())
		assert.Empty(t, stdout)
		assert.Len(t, c.tapped(), tapsBefore, "no assign was sent, so no tap was asked for")
		assert.Equal(t, []string{roleJourneyRole}, c.assignedIDs(t), "the account holds the role once")
	})

	t.Run("--output json passes the controller's body through", func(t *testing.T) {
		stdout, stderr, err := c.runRole(t, "assigned", "--account", roleJourneyPerson, "--output", "json")
		require.NoError(t, err, stderr)
		var got, want map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
		raw := c.adminCall(http.MethodGet, "/api/v1/rbac/subjects/"+url.PathEscape(c.subjectID)+"/roles", nil, http.StatusOK)
		require.NoError(t, json.Unmarshal(raw, &want))
		delete(got, "timestamp")
		delete(want, "timestamp")
		assert.Equal(t, want, got)
	})

	// Revoke without --revoke-set-up: the role goes, what the person set up stays.
	stdout, stderr, err = c.runRole(t, "revoke", roleJourneyRole, "--account", roleJourneyPerson,
		"--justification", roleJourneyJustification)
	require.NoError(t, err, "role revoke: %s", stderr)
	assert.Equal(t, "Revoked role "+roleJourneyRole+" from account "+roleJourneyPerson+"\n"+
		"The schedules and triggers this person set up keep running under them and the workflow versions they "+
		"published keep verifying; to revoke them: cfg account revoke-set-up "+roleJourneyPerson+"\n", stdout)
	assert.NotContains(t, c.assignedIDs(t), roleJourneyRole)
	assert.Len(t, c.tapped(), tapsBefore+1, "a revoke takes no presence tap")
	revoked := c.roleRevokedAudit(t)
	require.Len(t, revoked, 1, "the controller recorded the role revoke for the person")
	assert.Equal(t, false, revoked[0].Details["revoke_set_up"], "the administrator chose to keep the set-up")
	assert.Len(t, c.rbacRevokeAudit(t), 1, "the RBAC manager recorded the revoke for the person's subject")

	t.Run("a role that is not assigned is refused with nothing revoked", func(t *testing.T) {
		_, _, err := c.runRole(t, "revoke", roleJourneyRole, "--account", roleJourneyPerson,
			"--justification", roleJourneyJustification)
		require.Error(t, err)
		assert.Equal(t, "role "+roleJourneyRole+" is not assigned to account "+roleJourneyPerson+
			"; nothing was revoked (see 'cfg role assigned --account "+roleJourneyPerson+"')", err.Error())
	})

	t.Run("an account with no roles lists none", func(t *testing.T) {
		stdout, _, err := c.runRole(t, "assigned", "--account", roleJourneyPerson)
		require.NoError(t, err)
		assert.Equal(t, "Account "+roleJourneyPerson+" has no roles assigned.\n", stdout)
	})
}

func TestRoleSubjectJourney_RevokeWithRevokeSetUp(t *testing.T) {
	c := startRoleJourney(t)
	c.assign(t)

	stdout, stderr, err := c.runRole(t, "revoke", roleJourneyRole, "--account", roleJourneyPerson,
		"--justification", roleJourneyJustification, "--revoke-set-up")
	require.NoError(t, err, "role revoke --revoke-set-up: %s", stderr)
	assert.Equal(t, "Revoked role "+roleJourneyRole+" from account "+roleJourneyPerson+"\n"+
		"Revoked 0 schedules and triggers\n"+
		"Revoked the workflow versions this person published\n", stdout)
	assert.NotContains(t, stdout, "keep running")
	assert.NotContains(t, c.assignedIDs(t), roleJourneyRole)
	revoked := c.roleRevokedAudit(t)
	require.Len(t, revoked, 1, "the controller recorded the role revoke for the person")
	assert.Equal(t, true, revoked[0].Details["revoke_set_up"], "the administrator chose to revoke the set-up")
	assert.Equal(t, true, revoked[0].Details["publications_revoked"])

	t.Run("--output json passes the revoke answer through", func(t *testing.T) {
		c.assign(t)
		stdout, stderr, err := c.runRole(t, "revoke", roleJourneyRole, "--account", roleJourneyPerson,
			"--justification", roleJourneyJustification, "--revoke-set-up", "--output", "json")
		require.NoError(t, err, stderr)
		var got struct {
			Data map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal([]byte(stdout), &got), "stdout is the controller's JSON only: %s", stdout)
		assert.Equal(t, c.subjectID, got.Data["subject_id"])
		assert.Equal(t, roleJourneyRole, got.Data["role_id"])
		assert.Equal(t, true, got.Data["revoked"])
		assert.Equal(t, []any{}, got.Data["revoked_set_up"])
		assert.Equal(t, true, got.Data["publications_revoked"])
	})
}

func TestRoleSubjectJourney_Refusals(t *testing.T) {
	c := startRoleJourney(t)

	t.Run("unknown account", func(t *testing.T) {
		for _, verb := range [][]string{
			{"assign", roleJourneyRole, "--justification", roleJourneyJustification},
			{"revoke", roleJourneyRole, "--justification", roleJourneyJustification},
			{"assigned"},
		} {
			_, _, err := c.runRole(t, append(verb, "--account", "nobody-here")...)
			require.Error(t, err, verb[0])
			assert.Equal(t, `account "nobody-here" not found`, err.Error(), verb[0])
		}
	})

	t.Run("an account the controller holds no RBAC subject for", func(t *testing.T) {
		_, _, err := c.runRole(t, "assigned", "--account", journeyAdmin)
		require.Error(t, err)
		assert.Equal(t, "failed to list the account's roles: the controller holds no RBAC subject for this account "+
			"in a tenant you can reach", err.Error())
	})

	t.Run("a role outside the tenants the caller reaches", func(t *testing.T) {
		tapsBefore := len(c.tapped())
		_, _, err := c.runRole(t, "assign", "no-such-role", "--account", roleJourneyPerson,
			"--justification", roleJourneyJustification)
		require.Error(t, err)
		assert.Equal(t, `failed to assign the role: role "no-such-role" not found in a tenant you can reach`, err.Error())
		assert.Len(t, c.tapped(), tapsBefore+1, "the controller decides after the tap")
		assert.Empty(t, c.assignedIDs(t))
	})

	t.Run("a system role", func(t *testing.T) {
		_, _, err := c.runRole(t, "assign", "system.admin", "--account", roleJourneyPerson,
			"--justification", roleJourneyJustification)
		require.Error(t, err)
		assert.Equal(t, `failed to assign the role: role "system.admin" is a system role, which cannot be assigned to an account this way`,
			err.Error())
		assert.Empty(t, c.assignedIDs(t))
	})

	t.Run("missing justification is refused before anything is sent", func(t *testing.T) {
		tapsBefore := len(c.tapped())
		_, _, err := c.runRole(t, "assign", roleJourneyRole, "--account", roleJourneyPerson)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--justification is required")
		assert.Contains(t, err.Error(), "nothing was sent")
		assert.Len(t, c.tapped(), tapsBefore, "no tap was asked for")
		assert.Empty(t, c.assignedIDs(t))
	})
}
