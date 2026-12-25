// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resetRoleSubjectFlags returns the flags of cfg role assign, revoke and assigned, and the
// root --output, to their defaults, so one cfg run's flags never carry into the next.
func resetRoleSubjectFlags() {
	for _, c := range []*cobra.Command{roleAssignCmd, roleRevokeCmd, roleAssignedCmd} {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			_ = f.Value.Set(f.DefValue)
			f.Changed = false
		})
	}
	if f := rootCmd.PersistentFlags().Lookup("output"); f != nil {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	}
}

// countingController is the controller's real router behind a server that counts the
// requests it is sent.
func countingController(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	c := newRealController(t, "https://127.0.0.1:8080")
	var n atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		c.srv.GetRouter().ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts, &n
}

func TestRoleSubject_RefusedLocallyNothingSent(t *testing.T) {
	ts, sent := countingController(t)
	t.Cleanup(resetRoleSubjectFlags)
	long := string(bytes.Repeat([]byte("j"), 1001))

	cases := []struct {
		name string
		args []string
		want []string
	}{
		{"assign without justification", []string{"assign", "r1", "--account", "alice"},
			[]string{"--justification is required", "nothing was sent"}},
		{"revoke without justification", []string{"revoke", "r1", "--account", "alice", "--revoke-set-up"},
			[]string{"--justification is required", "nothing was sent"}},
		{"blank justification", []string{"revoke", "r1", "--account", "alice", "--justification", "   "},
			[]string{"--justification is required", "nothing was sent"}},
		{"short justification", []string{"assign", "r1", "--account", "alice", "--justification", "too short"},
			[]string{"justification must be 10-1000 characters (got 9)", "nothing was sent"}},
		{"long justification", []string{"assign", "r1", "--account", "alice", "--justification", long},
			[]string{"justification must be 10-1000 characters (got 1001)", "nothing was sent"}},
		{"justification that is not plain text", []string{"revoke", "r1", "--account", "alice", "--justification", "ticket \u202eOPS-1234"},
			[]string{"--justification must use plain text characters only", "nothing was sent"}},
		{"assign without account", []string{"assign", "r1", "--justification", "on-call rotation change"},
			[]string{"--account is required", "nothing was sent"}},
		{"assigned without account", []string{"assigned"},
			[]string{"--account is required", "nothing was sent"}},
		{"account that is no username", []string{"revoke", "r1", "--account", "a/b", "--justification", "on-call rotation change"},
			[]string{"--account must be an account username", "nothing was sent"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resetRoleSubjectFlags()
			_, _, err := executeAccountCommandSplit(t, append(append([]string{"role"}, tc.args...), "--url", ts.URL)...)
			require.Error(t, err)
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
			assert.Zero(t, sent.Load(), "nothing reached the controller")
		})
	}
}

// TestRoleSubject_UnknownAccount_RealController runs the verbs through the stored-session
// client path against the controller's real router: the account lookup is answered by the
// controller's account route.
func TestRoleSubject_UnknownAccount_RealController(t *testing.T) {
	useRealControllerStrongSession(t, "role-subject-test")
	origURL := roleURL
	t.Cleanup(func() { roleURL = origURL; resetRoleSubjectFlags() })
	roleURL = ""

	for _, verb := range [][]string{
		{"assign", "r1", "--justification", "on-call rotation change"},
		{"revoke", "r1", "--justification", "on-call rotation change", "--revoke-set-up"},
		{"assigned"},
	} {
		resetRoleSubjectFlags()
		stdout, _, err := executeAccountCommandSplit(t, append(append([]string{"role"}, verb...), "--account", "nobody-here")...)
		require.Error(t, err, verb[0])
		assert.Equal(t, `account "nobody-here" not found`, err.Error(), verb[0])
		assert.Empty(t, stdout, verb[0])
	}
}

func TestRoleSubjectError_Sentences(t *testing.T) {
	cases := []struct {
		code, want string
	}{
		{"INSUFFICIENT_PERMISSIONS", "act: you do not hold the permission this needs (rbac:assign-role to assign, " +
			"rbac:revoke-role to revoke, rbac:list-subject-roles to list)"},
		{"JUSTIFICATION_REQUIRED", "act: the controller requires a justification of 10 to 1000 characters (--justification)"},
		{"SUBJECT_NOT_FOUND", "act: no such account subject in a tenant you can reach"},
		{"ROLE_TENANT_MISMATCH", `act: role "r?1" belongs to another tenant than the account`},
		{"ROLE_NOT_FOUND", `act: role "r?1" not found in a tenant you can reach`},
		{"SYSTEM_ROLE_IMMUTABLE", `act: role "r?1" is a system role, which cannot be assigned to an account this way`},
		{"ESCALATION_BLOCKED", `act: the privilege escalation prevention of the controller refused role "r?1"; ` +
			"after many role changes in a short time, wait 10 minutes and try again"},
		{"REVOKE_SET_UP_NOT_PERMITTED", "act: revoking what this account set up needs account:update and an account of " +
			"the role's tenant within your scope; nothing was revoked, the role included"},
		{"SERVICE_UNAVAILABLE", "act: the controller's RBAC service is not available"},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			resp := &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{},
				Body: io.NopCloser(bytes.NewReader([]byte(`{"error":{"code":"` + tc.code + `","message":"refused"}}`)))}
			err := roleSubjectError(resp, "act", "r\x1b1")
			require.Error(t, err)
			// The role ID is made safe for the terminal: the escape byte is replaced.
			assert.Equal(t, tc.want, err.Error())
		})
	}

	t.Run("another code keeps the controller's text, made safe for the terminal", func(t *testing.T) {
		resp := &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{},
			Body: io.NopCloser(bytes.NewReader([]byte(`{"error":{"code":"INTERNAL_ERROR","message":"Failed\u001b[2J to revoke role"}}`)))}
		err := roleSubjectError(resp, "act", "r1")
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "\x1b")
		assert.Contains(t, err.Error(), "act: Failed")
		assert.Contains(t, err.Error(), "(INTERNAL_ERROR)")
	})
}

func TestWithRequestHeader_SetOnEverySend(t *testing.T) {
	client, err := NewAPIClient(&APIClientConfig{BaseURL: "https://controller.example", BearerToken: "tok"})
	require.NoError(t, err)
	ctx, err := withRequestHeader(context.Background(), "x-justification", "on-call rotation change")
	require.NoError(t, err, "the name is canonicalized before the allowlist check")

	for _, presence := range []string{"", "presence-token"} {
		req, err := client.buildRequest(ctx, apiRequest{method: http.MethodPost, path: "/api/v1/x", contentType: "application/json"}, presence)
		require.NoError(t, err)
		assert.Equal(t, "on-call rotation change", req.Header.Get(justificationHeader))
		assert.Equal(t, "Bearer tok", req.Header.Get("Authorization"), "the credential header is the client's")
		assert.Equal(t, presence, req.Header.Get("X-Presence-Token"))
	}

	plain, err := client.buildRequest(context.Background(), apiRequest{method: http.MethodGet, path: "/api/v1/x", contentType: "application/json"}, "")
	require.NoError(t, err)
	assert.Empty(t, plain.Header.Get(justificationHeader), "a call without the header sends none")
}

func TestWithRequestHeader_RefusesHeadersOutsideTheAllowlist(t *testing.T) {
	withBearer, err := NewAPIClient(&APIClientConfig{BaseURL: "https://controller.example", BearerToken: "tok"})
	require.NoError(t, err)
	noCredential, err := NewAPIClient(&APIClientConfig{BaseURL: "https://controller.example"})
	require.NoError(t, err)

	for _, name := range []string{"Authorization", "authorization", "Cookie", "X-CSRF-Token", "X-Presence-Token", "Content-Type", "X-Session-Token"} {
		t.Run(name, func(t *testing.T) {
			base := context.Background()
			ctx, err := withRequestHeader(base, name, "forged")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "may not be set on a request by a command")
			assert.Equal(t, base, ctx, "a refused header leaves the context as it was")

			for _, client := range []*APIClient{withBearer, noCredential} {
				req, err := client.buildRequest(ctx, apiRequest{method: http.MethodPost, path: "/api/v1/x", contentType: "application/json"}, "")
				require.NoError(t, err)
				assert.NotEqual(t, "forged", req.Header.Get(name))
			}
		})
	}
}

func TestAccountLookupError_Sentences(t *testing.T) {
	answer := func(status int, body string) *http.Response {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader([]byte(body)))}
	}
	err := accountLookupError(answer(http.StatusForbidden,
		`{"error":{"code":"INSUFFICIENT_PERMISSIONS","message":"Insufficient permissions"}}`), "alice")
	assert.Equal(t, `failed to look up account "alice": you do not hold account:get, which cfg needs to find the account's ID`, err.Error())

	err = accountLookupError(answer(http.StatusNotFound, `{"error":{"code":"ACCOUNT_NOT_FOUND","message":"Account not found"}}`), "alice")
	assert.Equal(t, `account "alice" not found`, err.Error())

	err = accountLookupError(answer(http.StatusInternalServerError, `{"error":{"code":"STORE_ERROR","message":"bad\u001b[2J store"}}`), "alice")
	assert.NotContains(t, err.Error(), "\x1b")
	assert.Contains(t, err.Error(), `failed to look up account "alice"`)
	assert.Contains(t, err.Error(), "(STORE_ERROR)")
}

func TestPrintRoleRevoked_IncompleteSaysTheRoleWasRevoked(t *testing.T) {
	origRevoke := roleSubjectRevokeSetUp
	t.Cleanup(func() { roleSubjectRevokeSetUp = origRevoke })
	roleSubjectRevokeSetUp = true

	for name, body := range map[string]string{
		"incomplete":    `{"data":{"revoked":true,"revoked_set_up":["trg-1"],"revoke_failed":["trg-2"],"publications_revoked":true,"revoke_incomplete":true}}`,
		"not confirmed": `{"data":{"revoked":true}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			cmd := &cobra.Command{}
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			err := printRoleRevoked(cmd, []byte(body), "r1", "alice")
			require.Error(t, err)
			assert.Contains(t, stdout.String(), "Revoked role r1 from account alice\n")
			assert.Contains(t, stderr.String(), "Warning: ")
			assert.Contains(t, stderr.String(), " The role itself was revoked.")
			assert.Contains(t, stderr.String(), "Retry with: cfg account revoke-set-up alice")
		})
	}
}
