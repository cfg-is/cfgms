// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package cmd

// TestTenantAccountTap_CfgAuthenticatorJourney proves, against a real running controller
// and through cfg's own command code, that a tenant-scoped account that signs in with a
// passkey completes the presence tap itself for the actions its own permissions allow, in
// its own tenant. The tenant agent signs in with `cfg --authenticator <name>` and runs
// `cfg account create`; the administrator's browser relay (the harness in
// approved_key_journey_linux_test.go) approves nothing for those runs. The
// software-authenticator policy is unchanged: the tenant is listed in controller.cfg and
// the account flag is set, and each use is marked as software use in the audit.
//
// cfg's create flow needs only account:create: it posts to /api/v1/accounts and reads
// nothing else, so the agent holds account:create plus the one permission it may hand on.

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	tapTenantAgent   = "tenant-admin-agent"
	tapPlainAgent    = "tenant-plain-agent"
	tapOtherTenant   = "msp-other"
	tapHandOnPerm    = "workflow:read"
	tapCreatedPerson = "tap-created-user"
)

// tenantAgent creates a tenant agent account in journeyTenant holding perms, sets its
// software-authenticator flag with the administrator's tap and enrolls its authenticator.
// It returns the authenticator's credential ID.
func (c *journeyController) tenantAgent(t *testing.T, name string, perms []string) []byte {
	t.Helper()
	c.createAgentAuthenticator(t, name)
	req := strings.TrimSpace(strings.SplitN(runAgent(t, "request", name, "--account", name, "--tenant-id", journeyTenant), "\n", 2)[0])
	args := []string{"account", "create", "--username", name, "--tenant-id", journeyTenant, "--enrollment-request", req}
	for _, p := range perms {
		args = append(args, "--permission", p)
	}
	_, stderr, err := c.runAdmin(t, args...)
	require.NoError(t, err, "account create %s: %s", name, stderr)
	_, stderr, err = c.runAdmin(t, "account", "software-authenticator", name, "--enabled=true")
	require.NoError(t, err, "account software-authenticator %s: %s", name, stderr)
	runAgent(t, "enroll", name)
	store, err := newCredentialStore()
	require.NoError(t, err)
	rec, err := loadAuthenticatorRecord(context.Background(), store, name)
	require.NoError(t, err)
	require.True(t, rec.Registered)
	return rec.CredentialID
}

// agentAccountCreate runs `cfg --authenticator <name> account create --username <user>
// <extra...>` on the agent host: no --bundle, no --url (the authenticator carries the
// controller URL), every account flag variable reset first.
func (c *journeyController) agentAccountCreate(t *testing.T, name, user string, extra ...string) (captured, error) {
	t.Helper()
	resetJourneyAccountFlags()
	bundlePath, noBundle = "", false
	t.Setenv("CFGMS_API_URL", "")
	args := append([]string{"--authenticator", name, "account", "create", "--username", user}, extra...)
	ran, err := runRoot(t, args...)
	authenticatorSelection = ""
	resetJourneyAccountFlags()
	return ran, err
}

func TestTenantAccountTap_CfgAuthenticatorJourney(t *testing.T) {
	c := startJourneyController(t)
	c.setupJourney(t)
	c.adminCall(http.MethodPost, "/api/v1/tenants",
		map[string]string{"id": tapOtherTenant, "name": tapOtherTenant, "parent_id": journeyRootTenant}, http.StatusCreated)

	credID := c.tenantAgent(t, tapTenantAgent, []string{"account:create", tapHandOnPerm})
	plainCred := c.tenantAgent(t, tapPlainAgent, []string{tapHandOnPerm})
	require.NotEqual(t, credID, plainCred)

	accountExists := func(user string) bool {
		_, _, err := c.runAdmin(t, "account", "get", user, "--json")
		return err == nil
	}

	t.Run("the tenant agent creates an account with its own tap", func(t *testing.T) {
		tapsBefore := len(c.tapped())
		ran, err := c.agentAccountCreate(t, tapTenantAgent, tapCreatedPerson, "--tenant-id", journeyTenant, "--permission", tapHandOnPerm)
		require.NoError(t, err, "cfg --authenticator account create: %s", ran.all())

		got := c.accountGet(t, tapCreatedPerson)
		assert.Equal(t, tapCreatedPerson, got["username"])
		assert.Equal(t, journeyTenant, got["tenant_id"], "the account is in the agent's tenant")
		assert.Len(t, c.tapped(), tapsBefore, "the administrator's browser approved nothing: the agent's tap was direct")

		presence := c.credentialAudit(t, "web.presence.success", credID)
		require.NotEmpty(t, presence, "a presence success is audited for the agent's software credential")
		assert.Equal(t, base64.RawURLEncoding.EncodeToString(credID), presence[0].Details["credential_id"])
		assert.Equal(t, true, presence[0].Details["software_authenticator"], "the use is marked as software use")
		created := c.accountCreatedAudit(t, tapCreatedPerson)
		require.Len(t, created, 1)
	})

	t.Run("another tenant is refused and nothing is created", func(t *testing.T) {
		tapsBefore := len(c.tapped())
		ran, err := c.agentAccountCreate(t, tapTenantAgent, "tap-other-tenant-user", "--tenant-id", tapOtherTenant, "--permission", tapHandOnPerm)
		require.Error(t, err, ran.all())
		assert.Contains(t, err.Error(), "API error (status 403): Access to this account is not permitted (FORBIDDEN)")
		assert.Len(t, c.tapped(), tapsBefore)
		assert.False(t, accountExists("tap-other-tenant-user"))
		assert.Empty(t, c.accountCreatedAudit(t, "tap-other-tenant-user"))
	})

	t.Run("a permission the agent does not hold is refused as an escalation", func(t *testing.T) {
		ran, err := c.agentAccountCreate(t, tapTenantAgent, "tap-escalation-user", "--tenant-id", journeyTenant, "--permission", "account:delete")
		require.Error(t, err, ran.all())
		assert.Contains(t, err.Error()+ran.all(), "PERMISSION_ESCALATION")
		assert.Contains(t, err.Error(), "Cannot grant a permission you do not hold: account:delete")
		assert.False(t, accountExists("tap-escalation-user"))
		assert.Empty(t, c.accountCreatedAudit(t, "tap-escalation-user"))
	})

	t.Run("an agent without account:create is refused: the tap adds no permission", func(t *testing.T) {
		ran, err := c.agentAccountCreate(t, tapPlainAgent, "tap-plain-user", "--tenant-id", journeyTenant, "--permission", tapHandOnPerm)
		require.Error(t, err, ran.all())
		assert.Contains(t, err.Error()+ran.all(), "INSUFFICIENT_PERMISSIONS")
		assert.Contains(t, err.Error(), "API error (status 403)", "the controller's refusal names no permission")
		assert.False(t, accountExists("tap-plain-user"))
		assert.Empty(t, c.accountCreatedAudit(t, "tap-plain-user"))
	})
}
