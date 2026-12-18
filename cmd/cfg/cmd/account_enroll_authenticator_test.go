// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

// Epic #6825: the refusals of cfg account create --enroll-authenticator that need no
// controller. The run against a real controller is in
// account_enroll_authenticator_linux_test.go.

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/softauthn"
)

func validEnrollAuthenticatorOptions() enrollAuthenticatorOptions {
	return enrollAuthenticatorOptions{name: "agent-1", username: "agent-1-acme", tenantID: "acme-corp"}
}

func TestEnrollAuthenticatorOptions_Validate(t *testing.T) {
	require.NoError(t, validEnrollAuthenticatorOptions().validate())
	root := validEnrollAuthenticatorOptions()
	root.tenantID, root.rootScope = "", true
	require.NoError(t, root.validate(), "--root-scope instead of --tenant-id")

	cases := map[string]struct {
		mutate func(*enrollAuthenticatorOptions)
		want   string
	}{
		"invalid authenticator name": {func(o *enrollAuthenticatorOptions) { o.name = "../x" }, "--enroll-authenticator"},
		"with an enrollment request": {func(o *enrollAuthenticatorOptions) { o.hasRequest = true },
			"cannot be combined with --enrollment-request or --enrollment-request-file"},
		"with reset-credentials": {func(o *enrollAuthenticatorOptions) { o.resetCredentials = true },
			"cannot be combined with --reset-credentials"},
		"no username":      {func(o *enrollAuthenticatorOptions) { o.username = "" }, "--username is required with --enroll-authenticator"},
		"invalid username": {func(o *enrollAuthenticatorOptions) { o.username = "a" }, "--username must be an account username"},
		"both scopes": {func(o *enrollAuthenticatorOptions) { o.rootScope = true },
			"--root-scope and --tenant-id are mutually exclusive"},
		"no scope": {func(o *enrollAuthenticatorOptions) { o.tenantID = "" },
			"needs --tenant-id <tenant> (or --root-scope for a root agent account)"},
		"empty authenticator name": {func(o *enrollAuthenticatorOptions) { o.name = "" },
			"--enroll-authenticator needs the name of a local authenticator"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			o := validEnrollAuthenticatorOptions()
			tc.mutate(&o)
			err := o.validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// Through the real command: a refused flag combination returns before any client is
// resolved, so nothing is sent (no controller is configured here at all).
func TestAccountCreate_EnrollAuthenticatorFlagRefusalsSendNothing(t *testing.T) {
	restore := saveAccountFlags(t)
	t.Cleanup(restore)
	t.Setenv("CFGMS_API_URL", "")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"with --enrollment-request": {
			[]string{"--enroll-authenticator", "agent-1", "--username", "agent-1-acme", "--tenant-id", "acme-corp",
				"--enrollment-request", "CFGMS-ENROLL-1.x"},
			"cannot be combined with --enrollment-request"},
		"with --enrollment-request-file": {
			[]string{"--enroll-authenticator", "agent-1", "--username", "agent-1-acme", "--tenant-id", "acme-corp",
				"--enrollment-request-file", "-"},
			"cannot be combined with --enrollment-request"},
		"no --username": {[]string{"--enroll-authenticator", "agent-1", "--tenant-id", "acme-corp"},
			"--username is required with --enroll-authenticator"},
		"no scope": {[]string{"--enroll-authenticator", "agent-1", "--username", "agent-1-acme"}, "needs --tenant-id"},
		// An explicitly empty name is refused, not taken as a plain create (which would mint
		// an enrollment link).
		"empty --enroll-authenticator": {[]string{"--enroll-authenticator", "", "--username", "agent-1-acme",
			"--tenant-id", "acme-corp"}, "--enroll-authenticator needs the name of a local authenticator"},
		"empty --enroll-authenticator=": {[]string{"--enroll-authenticator=", "--username", "agent-1-acme"},
			"--enroll-authenticator needs the name of a local authenticator"},
	} {
		t.Run(name, func(t *testing.T) {
			accountUsername, accountTenantID, accountRootScope = "", "", false
			accountEnrollmentRequest, accountEnrollmentRequestFile, accountEnrollAuthenticator = "", "", ""
			args := append([]string{"account", "create"}, tc.args...)
			_, err := executeAccountCommand(t, "", args...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func sameHostRecord() *authenticatorRecord {
	return &authenticatorRecord{
		Name: "agent-1", ControllerURL: "https://controller.example.com:8443", RPID: "controller.example.com",
		Origin: "https://controller.example.com:8443", Protection: authenticatorProtectionStore,
	}
}

func TestCheckSameHostRecord(t *testing.T) {
	const calling = "https://controller.example.com:8443"
	require.NoError(t, checkSameHostRecord(sameHostRecord(), calling, false))
	require.NoError(t, checkSameHostRecord(sameHostRecord(), calling+"/", false), "a trailing slash is the same URL")

	registered := sameHostRecord()
	registered.Registered = true
	err := checkSameHostRecord(registered, calling, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already registered")

	err = checkSameHostRecord(sameHostRecord(), "https://other.example.com:8443", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is bound to the controller at https://controller.example.com:8443, but this command is calling https://other.example.com:8443")

	plain := sameHostRecord()
	plain.ControllerURL = "http://controller.example.com:8443"
	err = checkSameHostRecord(plain, "http://controller.example.com:8443", false)
	require.Error(t, err, "a record whose stored URL is not https is refused")

	err = checkSameHostRecord(sameHostRecord(), calling, true)
	require.Error(t, err, "a root agent account needs a TPM-held key")
	assert.Contains(t, err.Error(), "--key-provider tpm")
	tpm := sameHostRecord()
	tpm.Protection = authenticatorProtectionTPM
	require.NoError(t, checkSameHostRecord(tpm, calling, true))
}

func TestEligibilityRefusal(t *testing.T) {
	tenantOpts := validEnrollAuthenticatorOptions()
	rootOpts := validEnrollAuthenticatorOptions()
	rootOpts.tenantID, rootOpts.rootScope = "", true
	rootTenantOpts := validEnrollAuthenticatorOptions()
	rootTenantOpts.tenantID = "root"
	tpm := sameHostRecord()
	tpm.Protection = authenticatorProtectionTPM
	ok := apiSoftwareAuthenticatorEligibility{TenantID: "acme-corp", SoftwareAuthenticatorAllowed: true, CallerMaySetFlag: true}
	require.NoError(t, eligibilityRefusal(&ok, tenantOpts, sameHostRecord()))
	rootOK := apiSoftwareAuthenticatorEligibility{TenantID: "root", RootScope: true, SoftwareAuthenticatorAllowed: true,
		CallerMaySetFlag: true, TPMRequired: true}
	require.NoError(t, eligibilityRefusal(&rootOK, rootOpts, tpm))

	cases := map[string]struct {
		e    apiSoftwareAuthenticatorEligibility
		o    enrollAuthenticatorOptions
		rec  *authenticatorRecord
		want []string
	}{
		"tenant not listed": {
			apiSoftwareAuthenticatorEligibility{TenantID: "acme-corp", CallerMaySetFlag: true}, tenantOpts, sameHostRecord(),
			[]string{"does not allow software authenticators in tenant acme-corp",
				"webauthn.allow_software_authenticators.tenants", "restart the controller"}},
		"root agent setting off": {
			apiSoftwareAuthenticatorEligibility{TenantID: "root", RootScope: true, CallerMaySetFlag: true,
				FlagRefusalCode: "SOFTWARE_AUTHENTICATOR_NOT_ALLOWED", TPMRequired: true}, rootOpts, tpm,
			[]string{"webauthn.allow_software_authenticators.root_agent_accounts", "restart the controller"}},
		// The controller's answer for the root tenant (TestSoftwareAuthenticatorEligibility_TenantList):
		// not allowed, and the code the flag route would refuse it with.
		"root tenant": {
			apiSoftwareAuthenticatorEligibility{TenantID: "root", CallerMaySetFlag: true,
				FlagRefusalCode: "SOFTWARE_AUTHENTICATOR_NOT_ALLOWED"}, rootTenantOpts, sameHostRecord(),
			[]string{"tenant root (SOFTWARE_AUTHENTICATOR_NOT_ALLOWED)", "it is the root tenant", "--tenant-id"}},
		"unknown refusal code": {
			apiSoftwareAuthenticatorEligibility{TenantID: "acme-corp", SoftwareAuthenticatorAllowed: true,
				CallerMaySetFlag: true, FlagRefusalCode: "SOME_FUTURE_CODE"}, tenantOpts, sameHostRecord(),
			[]string{"refuses the software-authenticator flag for an account in tenant acme-corp (SOME_FUTURE_CODE)"}},
		"caller cannot set the flag": {
			apiSoftwareAuthenticatorEligibility{TenantID: "acme-corp", SoftwareAuthenticatorAllowed: true}, tenantOpts, sameHostRecord(),
			[]string{"needs the software-authenticator flag", "account:set-software-authenticator",
				"'cfg authenticator request agent-1 --account agent-1-acme --tenant-id acme-corp --output <file>'",
				"'cfg account create --enrollment-request-file <file>'",
				"'cfg account software-authenticator agent-1-acme --enabled=true'",
				"'cfg authenticator enroll agent-1'"}},
		"tpm required, record not tpm": {
			apiSoftwareAuthenticatorEligibility{TenantID: "acme-corp", SoftwareAuthenticatorAllowed: true,
				CallerMaySetFlag: true, TPMRequired: true}, tenantOpts, sameHostRecord(),
			[]string{"requires a TPM-held key"}},
		"answer for another tenant": {
			apiSoftwareAuthenticatorEligibility{TenantID: "other", SoftwareAuthenticatorAllowed: true, CallerMaySetFlag: true},
			tenantOpts, sameHostRecord(), []string{"different scope"}},
		"answer for root scope": {
			apiSoftwareAuthenticatorEligibility{TenantID: "root", RootScope: true, SoftwareAuthenticatorAllowed: true,
				CallerMaySetFlag: true}, tenantOpts, sameHostRecord(), []string{"different scope"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := eligibilityRefusal(&tc.e, tc.o, tc.rec)
			require.Error(t, err)
			for _, want := range tc.want {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
	unknown := apiSoftwareAuthenticatorEligibility{TenantID: "acme-corp", SoftwareAuthenticatorAllowed: true,
		CallerMaySetFlag: true, FlagRefusalCode: "SOME_FUTURE_CODE"}
	assert.NotContains(t, eligibilityRefusal(&unknown, tenantOpts, sameHostRecord()).Error(), "root tenant",
		"an unknown code is not explained as the root tenant")
}

// A step after the create that fails names the step and the commands that finish the
// enrollment, and keeps the controller's error.
func TestSameHostStepFailed(t *testing.T) {
	cause := errors.New("software-authenticator flag not changed: forbidden (ROOT_SCOPE_REQUIRED)")
	err := sameHostStepFailed(validEnrollAuthenticatorOptions(), "setting its software-authenticator flag", cause,
		finishRemedy("cfg account software-authenticator agent-1-acme --enabled=true", "cfg authenticator enroll agent-1"))
	require.ErrorIs(t, err, cause)
	assert.Equal(t, `account agent-1-acme was created with authenticator "agent-1"'s key approved, but setting its `+
		`software-authenticator flag failed: software-authenticator flag not changed: forbidden (ROOT_SCOPE_REQUIRED). `+
		`The approval stays on the account; to finish, run 'cfg account software-authenticator agent-1-acme --enabled=true', `+
		`then 'cfg authenticator enroll agent-1'`, err.Error())

	err = sameHostStepFailed(validEnrollAuthenticatorOptions(), "registering the authenticator", cause,
		finishRemedy("cfg authenticator enroll agent-1"))
	assert.True(t, strings.HasSuffix(err.Error(), "to finish, run 'cfg authenticator enroll agent-1'"), err.Error())
}

// A create whose answer is not the local key approved says the account was created, does
// not claim the local key is approved, and names the command that removes the approval.
func TestSameHostStepFailed_ApprovalCheck(t *testing.T) {
	o := validEnrollAuthenticatorOptions()
	sent := &softauthn.EnrollmentRequest{Fingerprint: "SHA256:sent"}
	for name, result := range map[string]*apiAccountCreateResponse{
		"other key": {apiAccountInfo: apiAccountInfo{Username: o.username,
			EnrollmentKey: &apiEnrollmentKeyInfo{Fingerprint: "SHA256:other"}}},
		"no key": {apiAccountInfo: apiAccountInfo{Username: o.username}},
		"a link": {apiAccountInfo: apiAccountInfo{Username: o.username}, EnrollmentMagicLink: "never-printed"},
	} {
		t.Run(name, func(t *testing.T) {
			cause := checkApprovedAccount(sent, result)
			require.Error(t, cause)
			err := sameHostStepFailed(o, "checking the controller's approval", cause, revokeRemedy(o))
			require.ErrorIs(t, err, cause)
			msg := err.Error()
			assert.True(t, strings.HasPrefix(msg, "account agent-1-acme was created, but checking the controller's approval failed: "), msg)
			assert.NotContains(t, msg, "key approved, but", "the local key is not claimed to be the approved one")
			assert.True(t, strings.HasSuffix(msg, "remove the approval with 'cfg account revoke-enrollment-key agent-1-acme'"), msg)
			assert.NotContains(t, msg, "never-printed")
		})
	}
}

// A create that returned an error: an HTTP error status is a refusal that created
// nothing; no answer leaves the outcome open and names the command that settles it.
func TestAccountCreateFailed(t *testing.T) {
	o := validEnrollAuthenticatorOptions()
	cause := errors.New("API error: Access to this account is not permitted")
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusConflict} {
		err := accountCreateFailed(o, status, cause)
		require.ErrorIs(t, err, cause)
		assert.True(t, strings.HasSuffix(err.Error(), "; nothing was created"), "status %d: %s", status, err)
		assert.NotContains(t, err.Error(), "may or may not")
	}
	timeout := errors.New("context deadline exceeded")
	for _, status := range []int{0, http.StatusCreated, http.StatusInternalServerError, http.StatusBadGateway} { // no answer; an unreadable answer; a 5xx (a proxy, or a controller that failed after writing)
		err := accountCreateFailed(o, status, timeout)
		require.ErrorIs(t, err, timeout)
		assert.NotContains(t, err.Error(), "nothing was created")
		assert.Contains(t, err.Error(), "may or may not exist: check with 'cfg account get agent-1-acme'")
		assert.Contains(t, err.Error(), "'cfg account revoke-enrollment-key agent-1-acme'")
	}
}

// An upsert answer (200) is not a create: the run stops and names the revoke.
func TestExistingAccountUpdated(t *testing.T) {
	err := existingAccountUpdated(validEnrollAuthenticatorOptions(), http.StatusOK)
	assert.Contains(t, err.Error(), "account agent-1-acme already existed")
	assert.Contains(t, err.Error(), "HTTP 200, not 201 Created")
	assert.Contains(t, err.Error(), "the flag was not set and the authenticator was not registered")
	assert.True(t, strings.HasSuffix(err.Error(), "'cfg account revoke-enrollment-key agent-1-acme'"), err.Error())
	assert.NotContains(t, err.Error(), "nothing was created")
}

// A pre-check refused because the caller lacks account:list names the permission; any
// other refusal keeps the controller's message and code.
func TestEligibilityCallError(t *testing.T) {
	answer := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
	}
	err := eligibilityCallError(answer(http.StatusForbidden,
		`{"error":{"code":"INSUFFICIENT_PERMISSIONS","message":"Insufficient permissions","details":{"permission_id":"account:list"}}}`))
	assert.Contains(t, err.Error(), "this session does not hold account:list")
	assert.Contains(t, err.Error(), "root agent account does not hold it")

	err = eligibilityCallError(answer(http.StatusForbidden, `{"error":{"code":"FORBIDDEN","message":"Access to this scope is not permitted"}}`))
	assert.Equal(t, "the controller did not answer the software-authenticator pre-check: Access to this scope is not permitted (FORBIDDEN)", err.Error())
	err = eligibilityCallError(answer(http.StatusServiceUnavailable, `{"error":{"code":"SERVICE_UNAVAILABLE","message":"Tenant store not available"}}`))
	assert.Contains(t, err.Error(), "Tenant store not available (SERVICE_UNAVAILABLE)")
}
