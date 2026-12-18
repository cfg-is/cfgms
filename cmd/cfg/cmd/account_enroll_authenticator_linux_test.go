// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package cmd

// TestAccountCreate_EnrollAuthenticatorOneCommand drives the same-host agent enrollment
// (Epic #6825) against the real running controller of the approved-key journey
// (approved_key_journey_linux_test.go): one `cfg account create --enroll-authenticator`
// run creates the account with the local key approved, sets its software-authenticator
// flag and registers the authenticator. The refusals each leave no account and request
// no tap. Linux only, for the reason the journey is.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	sameHostAgent      = "agent-03"
	sameHostAgentJSON  = "agent-04"
	sameHostAgentOther = "agent-elsewhere"
)

// sameHostTaps returns the presence requests approved since before, as
// "<permission> <method> <path>". A tap list shorter than before fails the test.
func (c *journeyController) sameHostTaps(t testing.TB, before int) []string {
	t.Helper()
	taps := c.tapped()
	if len(taps) < before {
		t.Fatalf("the approved presence requests went from %d to %d", before, len(taps))
		return nil
	}
	var out []string
	for _, tap := range taps[before:] {
		out = append(out, tap.Permission+" "+tap.Method+" "+tap.Path)
	}
	return out
}

// accountCredentialIDs returns the IDs of the passkeys username holds.
func (c *journeyController) accountCredentialIDs(t *testing.T, username string) []string {
	t.Helper()
	raw := c.adminCall(http.MethodGet, "/api/v1/accounts/"+username+"/webauthn/credentials", nil, http.StatusOK)
	var env struct {
		Data struct {
			Credentials []struct {
				ID string `json:"id"`
			} `json:"credentials"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	var ids []string
	for _, cr := range env.Data.Credentials {
		ids = append(ids, cr.ID)
	}
	return ids
}

// fingerprintLine returns the fingerprint the run printed before the create, which the
// line follows with the account and its tenant.
func fingerprintLine(t *testing.T, name, out string) string {
	t.Helper()
	prefix := fmt.Sprintf("Authenticator %q key fingerprint: ", name)
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			fp, _, _ := strings.Cut(rest, ",")
			return strings.TrimSpace(fp)
		}
	}
	t.Fatalf("no fingerprint line in: %s", out)
	return ""
}

// assertSameHostEnrolled checks the outcome of a completed run for name on username:
// the record is registered for the account, the account holds exactly the record's
// credential and no pending approval, and the create, the flag and the registration
// are each audited once.
func (c *journeyController) assertSameHostEnrolled(t *testing.T, name, username, fingerprint string) {
	t.Helper()
	store, err := newCredentialStore()
	require.NoError(t, err)
	rec, err := loadAuthenticatorRecord(context.Background(), store, name)
	require.NoError(t, err)
	assert.True(t, rec.Registered, "the local record is registered")
	assert.Equal(t, username, rec.EnrollAccount)
	assert.Equal(t, []string{base64.RawURLEncoding.EncodeToString(rec.CredentialID)}, c.accountCredentialIDs(t, username),
		"the account holds one credential, the record's")
	got := c.accountGet(t, username)
	assert.NotContains(t, got, "enrollment_key", "the approval was consumed by the registration")
	assert.Equal(t, false, got["has_outstanding_enrollment_link"])

	created := c.accountCreatedAudit(t, username)
	require.Len(t, created, 1, "one account.created event")
	assert.Equal(t, true, created[0].Details["enrollment_key_approved"])
	assert.Equal(t, fingerprint, created[0].Details["key_fingerprint"])
	raw, err := json.Marshal(created[0])
	require.NoError(t, err)
	noLinkOrToken(t, "audit entry of "+username, string(raw))
	flag := c.auditEntries(t, "account.software_authenticator_flag_changed", func(en *business.AuditEntry) bool {
		return en.ResourceID == username && en.Result == business.AuditResultSuccess
	})
	require.Len(t, flag, 1, "one flag change event")
	assert.Equal(t, true, flag[0].Details["new"])
	assert.Len(t, c.credentialAudit(t, "account.passkey_enrolled", rec.CredentialID), 1, "the registration is audited")
}

// assertRefusedBeforeCreate checks a refused run: an error that says nothing was
// created, no presence tap requested, and no reminder about the session (the run did not
// complete).
func (c *journeyController) assertRefusedBeforeCreate(t *testing.T, tapsBefore int, stderr string, err error, want ...string) {
	t.Helper()
	require.Error(t, err)
	for _, w := range want {
		assert.Contains(t, err.Error(), w)
	}
	assert.Contains(t, err.Error(), "nothing was created")
	assert.Empty(t, c.sameHostTaps(t, tapsBefore), "no tap was requested")
	assert.NotContains(t, stderr, "/cli/presence", "the presence relay did not run")
	assert.NotContains(t, stderr, "cfg disconnect")
}

// assertNothingCreated is assertRefusedBeforeCreate for a username that has no account
// on the controller afterwards either.
func (c *journeyController) assertNothingCreated(t *testing.T, tapsBefore int, username, stderr string, err error, want ...string) {
	t.Helper()
	c.assertRefusedBeforeCreate(t, tapsBefore, stderr, err, want...)
	c.adminCall(http.MethodGet, "/api/v1/accounts/"+username, nil, http.StatusNotFound)
}

// assertRecordUnchanged checks that the local record name is neither registered nor
// holds an account name: a refused run wrote nothing to it.
func assertRecordUnchanged(t *testing.T, name string) {
	t.Helper()
	store, err := newCredentialStore()
	require.NoError(t, err)
	rec, err := loadAuthenticatorRecord(context.Background(), store, name)
	require.NoError(t, err)
	assert.False(t, rec.Registered)
	assert.Empty(t, rec.EnrollAccount, "the local record was not changed")
}

func TestAccountCreate_EnrollAuthenticatorOneCommand(t *testing.T) {
	c := startJourneyController(t)
	c.setupJourney(t)

	// One run, as the root-scope administrator: create, flag, register.
	c.createAgentAuthenticator(t, sameHostAgent)
	before := len(c.tapped())
	stdout, stderr, err := c.runAdmin(t, "account", "create", "--username", sameHostAgent, "--tenant-id", journeyTenant,
		"--permission", "workflow:list", "--permission", "account:list", "--enroll-authenticator", sameHostAgent)
	require.NoError(t, err, "account create --enroll-authenticator: %s", stderr)
	fp := fingerprintLine(t, sameHostAgent, stdout)
	assert.Contains(t, stdout, fp+", for account "+sameHostAgent+" in tenant "+journeyTenant,
		"the tenant the request names is shown beside the fingerprint")
	assert.Contains(t, stdout, fmt.Sprintf("Registering authenticator %q as account %s in tenant %s", sameHostAgent,
		sameHostAgent, journeyTenant), "the tenant the controller reports is shown before the registration")
	assert.Contains(t, stdout, "Account created: "+sameHostAgent)
	assert.Contains(t, stdout, "Software-authenticator flag set")
	assert.Contains(t, stdout, fmt.Sprintf("Authenticator %q registered as the first passkey of account %s", sameHostAgent, sameHostAgent))
	noLinkOrToken(t, "stdout", stdout)
	assert.NotContains(t, stderr, "/enroll/", "stderr")
	assert.Contains(t, stderr, "this profile still holds your cfg session: run 'cfg disconnect' before the agent runs",
		"the operator is reminded to end the session the agent's user would hold")
	assert.Equal(t, []string{
		"account:create POST /api/v1/accounts",
		"account:set-software-authenticator PUT /api/v1/accounts/" + sameHostAgent + "/software-authenticator",
	}, c.sameHostTaps(t, before), "exactly the two taps: the create and the flag")
	c.assertSameHostEnrolled(t, sameHostAgent, sameHostAgent, fp)

	c.createAgentAuthenticator(t, sameHostAgentJSON)

	t.Run("refused: the tenant is not listed in controller.cfg", func(t *testing.T) {
		c.api.SetSoftwareAuthenticatorTenants(nil)
		defer c.api.SetSoftwareAuthenticatorTenants([]string{journeyTenant})
		before := len(c.tapped())
		_, stderr, err := c.runAdmin(t, "account", "create", "--username", sameHostAgentJSON, "--tenant-id", journeyTenant,
			"--enroll-authenticator", sameHostAgentJSON)
		c.assertNothingCreated(t, before, sameHostAgentJSON, stderr, err,
			"does not allow software authenticators in tenant "+journeyTenant, "webauthn.allow_software_authenticators.tenants")
		assertRecordUnchanged(t, sameHostAgentJSON)
	})

	t.Run("refused: the account already exists", func(t *testing.T) {
		// A person account waiting for its passkey: zero credentials, as an agent account
		// would be. The upsert would approve the agent's key on it.
		_, stderr, err := c.runAdmin(t, "account", "create", "--username", "pending-admin", "--tenant-id", journeyTenant)
		require.NoError(t, err, stderr)
		existing := c.accountGet(t, "pending-admin")
		before := len(c.tapped())
		_, stderr, err = c.runAdmin(t, "account", "create", "--username", "pending-admin", "--tenant-id", journeyTenant,
			"--enroll-authenticator", sameHostAgentJSON)
		c.assertRefusedBeforeCreate(t, before, stderr, err, "account pending-admin already exists",
			"--enroll-authenticator only creates a new account", "cfg authenticator request",
			"--enrollment-request-file <file> --reset-credentials")
		assert.Equal(t, existing, c.accountGet(t, "pending-admin"), "the existing account was not changed")
		assert.NotContains(t, existing, "enrollment_key")
		assert.Len(t, c.accountCreatedAudit(t, "pending-admin"), 1, "no second create")
		assert.Empty(t, c.auditEntries(t, "account.reset", func(en *business.AuditEntry) bool {
			return en.ResourceID == "pending-admin"
		}), "no reset either")
		assertRecordUnchanged(t, sameHostAgentJSON)
	})

	t.Run("refused: a root agent account needs a TPM-held key", func(t *testing.T) {
		// The record check refuses this store record before the pre-check is asked, so
		// the root agent setting (off here) is not reached; a TPM-held record reaching it
		// is in account_enroll_authenticator_tpm_linux_test.go.
		before := len(c.tapped())
		_, stderr, err := c.runAdmin(t, "account", "create", "--username", "root-agent-1", "--root-scope",
			"--enroll-authenticator", sameHostAgentJSON)
		c.assertNothingCreated(t, before, "root-agent-1", stderr, err,
			"a root agent account registers only a TPM-held key", "--key-provider tpm")
		assertRecordUnchanged(t, sameHostAgentJSON)
	})

	t.Run("refused: a tenant-scoped caller cannot set the flag", func(t *testing.T) {
		// The caller is the tenant-scoped agent account enrolled above, signed in with its
		// software authenticator; it holds account:list, the pre-check's permission.
		resetJourneyAccountFlags()
		bundlePath, noBundle = "", false
		before := len(c.tapped())
		ran, err := runRoot(t, "--authenticator", sameHostAgent, "account", "create", "--username", sameHostAgentJSON,
			"--tenant-id", journeyTenant, "--enroll-authenticator", sameHostAgentJSON, "--url", c.base)
		authenticatorSelection = ""
		c.assertNothingCreated(t, before, sameHostAgentJSON, ran.stderr, err,
			"needs the software-authenticator flag", "account:set-software-authenticator",
			"cfg account software-authenticator "+sameHostAgentJSON+" --enabled=true",
			"cfg authenticator enroll "+sameHostAgentJSON)
		assertRecordUnchanged(t, sameHostAgentJSON)
	})

	t.Run("refused: no such authenticator", func(t *testing.T) {
		before := len(c.tapped())
		_, stderr, err := c.runAdmin(t, "account", "create", "--username", "agent-missing", "--tenant-id", journeyTenant,
			"--enroll-authenticator", "agent-missing")
		c.assertNothingCreated(t, before, "agent-missing", stderr, err, `authenticator not found: "agent-missing"`,
			"cfg authenticator create agent-missing")
	})

	t.Run("refused: the authenticator is already registered", func(t *testing.T) {
		before := len(c.tapped())
		_, stderr, err := c.runAdmin(t, "account", "create", "--username", "agent-05", "--tenant-id", journeyTenant,
			"--enroll-authenticator", sameHostAgent)
		c.assertNothingCreated(t, before, "agent-05", stderr, err, "already registered")
	})

	t.Run("refused: the authenticator is bound to another controller", func(t *testing.T) {
		elsewhere := "https://127.0.0.1:1"
		runAgent(t, "create", sameHostAgentOther, "--key-provider", "store", "--url", elsewhere,
			"--rp-id", journeyRPID, "--origin", "https://localhost:1", "--ca-cert", c.caPath)
		before := len(c.tapped())
		_, stderr, err := c.runAdmin(t, "account", "create", "--username", sameHostAgentOther, "--tenant-id", journeyTenant,
			"--enroll-authenticator", sameHostAgentOther)
		c.assertNothingCreated(t, before, sameHostAgentOther, stderr, err,
			"is bound to the controller at "+elsewhere+", but this command is calling "+c.base)
	})

	t.Run("--json", func(t *testing.T) {
		before := len(c.tapped())
		stdout, stderr, err := c.runAdmin(t, "account", "create", "--username", sameHostAgentJSON, "--tenant-id", journeyTenant,
			"--permission", "workflow:list", "--enroll-authenticator", sameHostAgentJSON, "--json")
		require.NoError(t, err, "account create --enroll-authenticator --json: %s", stderr)
		var got struct {
			Account       map[string]any `json:"account"`
			Authenticator string         `json:"authenticator"`
			Fingerprint   string         `json:"fingerprint"`
			FlagSet       bool           `json:"flag_set"`
			Registered    bool           `json:"registered"`
		}
		require.NoError(t, json.Unmarshal([]byte(stdout), &got), "stdout is one JSON document: %s", stdout)
		assert.Equal(t, sameHostAgentJSON, got.Account["username"])
		assert.NotContains(t, got.Account, "enrollment_key", "the account is read back after the registration")
		assert.Equal(t, sameHostAgentJSON, got.Authenticator)
		assert.True(t, got.FlagSet)
		assert.True(t, got.Registered)
		assert.Equal(t, fingerprintLine(t, sameHostAgentJSON, stderr), got.Fingerprint, "the fingerprint shown before the create")
		noLinkOrToken(t, "--json stdout", stdout)
		assert.Len(t, c.sameHostTaps(t, before), 2, "the create and the flag")
		c.assertSameHostEnrolled(t, sameHostAgentJSON, sameHostAgentJSON, got.Fingerprint)
	})
}
