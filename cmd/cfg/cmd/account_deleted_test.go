// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccountDeletedList(t *testing.T) {
	list := map[string]any{"skipped": 0, "deleted_accounts": []map[string]any{
		{"id": "id-1", "username": "alice", "tenant_id": "msp-a", "deleted_at": "2030-01-02T03:04:05Z"},
		{"id": "id-2", "username": "root-op", "tenant_id": "root", "root_scope": true, "deleted_at": "2030-01-01T00:00:00Z"},
	}}
	t.Run("table", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{deletedList: list})
		out, errOut, err := runSetUp(t, "", "deleted", "list", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/deleted-accounts", ""}}, s.requests())
		assert.Regexp(t, `(?m)^ID\s+USERNAME\s+TENANT\s+ROOT\s+DELETED$`, out)
		assert.Regexp(t, `(?m)^id-1\s+alice\s+msp-a\s+no\s+2030-01-02T03:04:05Z$`, out)
		assert.Regexp(t, `(?m)^id-2\s+root-op\s+root\s+yes\s+2030-01-01T00:00:00Z$`, out)
		assert.Empty(t, errOut)
	})
	t.Run("skipped records are counted on standard error", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{deletedList: map[string]any{"skipped": 2, "deleted_accounts": []map[string]any{}}})
		out, errOut, err := runSetUp(t, "", "deleted", "list", "--url", s.URL)
		require.NoError(t, err)
		assert.Contains(t, out, "No deleted accounts you can see.")
		assert.Contains(t, errOut, "2 stored deleted-account records could not be read")
	})
	t.Run("json", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{deletedList: list})
		out, _, err := runSetUp(t, "", "deleted", "list", "--json", "--url", s.URL)
		require.NoError(t, err)
		assert.Contains(t, out, `"id":"id-1"`)
		assert.Contains(t, out, `"root_scope":true`)
	})
	t.Run("a username that is not printable is made safe", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{deletedList: map[string]any{"deleted_accounts": []map[string]any{
			{"id": "id-1", "username": "evil\x1b[2Jname", "tenant_id": "msp-a", "deleted_at": "2030-01-02T03:04:05Z"}}}})
		out, _, err := runSetUp(t, "", "deleted", "list", "--url", s.URL)
		require.NoError(t, err)
		assert.NotContains(t, out, "\x1b")
	})
}

func TestAccountDeletedSetUp(t *testing.T) {
	t.Run("table", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{setUp: []map[string]any{
			{"id": "t-1", "name": "nightly", "type": "schedule", "tenant_id": "msp-a", "status": "active"}}})
		out, _, err := runSetUp(t, "", "deleted", "set-up", "id-1", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/deleted-accounts/id-1/set-up", ""}}, s.requests())
		assert.Regexp(t, `(?m)^t-1\s+nightly\s+schedule\s+msp-a\s+active\s+-$`, out)
	})
	t.Run("nothing owned", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		out, _, err := runSetUp(t, "", "deleted", "set-up", "id-1", "--url", s.URL)
		require.NoError(t, err)
		assert.Contains(t, out, "owns no schedules or triggers you can see")
	})
	t.Run("json", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{setUp: []map[string]any{
			{"id": "t-1", "name": "nightly", "type": "schedule", "tenant_id": "msp-a", "status": "active"}}})
		out, _, err := runSetUp(t, "", "deleted", "set-up", "id-1", "--json", "--url", s.URL)
		require.NoError(t, err)
		assert.Contains(t, out, `"id":"t-1"`)
	})
	t.Run("an id is escaped in the path", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		_, _, err := runSetUp(t, "", "deleted", "set-up", "a/b", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, "/api/v1/deleted-accounts/a%2Fb/set-up", s.requests()[0].path)
	})
	t.Run("not found", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{setUpStatus: http.StatusNotFound, errorCode: "ACCOUNT_NOT_FOUND"})
		_, _, err := runSetUp(t, "", "deleted", "set-up", "id-1", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "deleted account not found: id-1")
	})
	t.Run("account not deleted", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{setUpStatus: http.StatusNotFound, errorCode: "ACCOUNT_NOT_DELETED"})
		_, _, err := runSetUp(t, "", "deleted", "set-up", "id-1", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "account id-1 is not deleted")
	})
	t.Run("refused", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{setUpStatus: http.StatusForbidden, errorCode: "FORBIDDEN"})
		_, _, err := runSetUp(t, "", "deleted", "set-up", "id-1", "--url", s.URL)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "not found")
	})
}

func TestAccountDeletedRevokeSetUp(t *testing.T) {
	t.Run("declined prompt calls nothing", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		_, _, err := runSetUp(t, "n\n", "deleted", "revoke-set-up", "id-1", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "aborted")
		assert.Empty(t, s.requests())
	})
	t.Run("confirmed prompt revokes", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": []string{"t-1", "t-2"}, "publications_revoked": true}})
		out, _, err := runSetUp(t, "y\n", "deleted", "revoke-set-up", "id-1", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/deleted-accounts/id-1/revoke-set-up", ""}}, s.requests())
		assert.Contains(t, out, "deleted account \"id-1\"", "the prompt names the account")
		assert.Contains(t, out, "Revoked 2 schedules and triggers: t-1, t-2")
		assert.Contains(t, out, "Revoked the workflow versions this person published")
	})
	t.Run("an id is escaped in the path", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		_, _, err := runSetUp(t, "", "deleted", "revoke-set-up", "a/b", "--force", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, "/api/v1/deleted-accounts/a%2Fb/revoke-set-up", s.requests()[0].path)
	})
	t.Run("incomplete warns with the retry and exits non-zero", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{
			"revoked_set_up": []string{}, "revoke_failed": []string{"t-3"}, "publications_revoked": false, "revoke_incomplete": true}})
		_, errOut, err := runSetUp(t, "", "deleted", "revoke-set-up", "id-1", "--force", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, errOut, "t-3")
		assert.Contains(t, errOut, "workflow versions this person published were not revoked")
		assert.Contains(t, errOut, "Retry with: cfg account deleted revoke-set-up id-1")
	})
	t.Run("publications_revoked missing warns and exits non-zero", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": []string{}}})
		_, errOut, err := runSetUp(t, "", "deleted", "revoke-set-up", "id-1", "--force", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, errOut, "did not say whether the workflow versions this person published were revoked")
	})
	t.Run("not found", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revokeStatus: http.StatusNotFound})
		_, _, err := runSetUp(t, "", "deleted", "revoke-set-up", "id-1", "--force", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "deleted account not found: id-1")
	})
	t.Run("help says every tenant", func(t *testing.T) {
		assert.Contains(t, accountDeletedRevokeSetUpCmd.Long, "in every tenant (the response\nnames only those in tenants you can see)")
	})
	t.Run("account not deleted", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revokeStatus: http.StatusNotFound, errorCode: "ACCOUNT_NOT_DELETED"})
		_, _, err := runSetUp(t, "", "deleted", "revoke-set-up", "id-1", "--force", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "account id-1 is not deleted")
	})
	t.Run("json carries the revocation", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		out, _, err := runSetUp(t, "", "deleted", "revoke-set-up", "id-1", "--force", "--json", "--url", s.URL)
		require.NoError(t, err)
		assert.Contains(t, out, `"publications_revoked":true`)
	})
}
