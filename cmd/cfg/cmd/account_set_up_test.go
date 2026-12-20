// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setUpServer answers the account routes of the revoke-set-up feature and records each request.
type setUpServer struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []triggerRequest
	bodies []string

	// revocation is the revoke part answered by PUT, DELETE and POST .../revoke-set-up.
	revocation map[string]any
	// setUpStatus and setUp answer GET .../set-up.
	// deleteNoContent answers DELETE 204 with no body.
	deleteNoContent bool
	setUpStatus     int
	setUp           []map[string]any
	// deletedList answers GET /deleted-accounts; revokeStatus, when set, answers POST
	// .../revoke-set-up with that status and an error body.
	deletedList  map[string]any
	revokeStatus int
	// errorCode, when set, is the code of the error body setUpStatus and revokeStatus
	// answer with.
	errorCode string
}

// errorBody is the error body s answers a set status with: errorCode, else fallback.
func (s *setUpServer) errorBody(fallback string) []byte {
	code := s.errorCode
	if code == "" {
		code = fallback
	}
	return []byte(`{"error":{"code":"` + code + `","message":"refused"}}`)
}

func newSetUpServer(t *testing.T, s *setUpServer) *setUpServer {
	t.Helper()
	restore := saveAccountFlags(t)
	origUpd, origDel := accountUpdateRevokeSetUp, accountDeleteRevokeSetUp
	t.Cleanup(func() {
		restore()
		accountUpdateRevokeSetUp, accountDeleteRevokeSetUp = origUpd, origDel
		accountUpdateCmd.Flags().VisitAll(func(f *pflag.Flag) { f.Changed = false })
	})
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, triggerRequest{r.Method, r.URL.EscapedPath(), r.URL.RawQuery})
		s.bodies = append(s.bodies, string(body))
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		rev := s.revocation
		if rev == nil {
			rev = map[string]any{"revoked_set_up": []string{}, "publications_revoked": true}
		}
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/set-up"):
			if s.setUpStatus != 0 {
				w.WriteHeader(s.setUpStatus)
				_, _ = w.Write(s.errorBody("STORE_ERROR"))
				return
			}
			items := s.setUp
			if items == nil {
				items = []map[string]any{}
			}
			writeEnvelope(w, map[string]any{"username": "alice", "set_up": items})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/deleted-accounts":
			writeEnvelope(w, s.deletedList)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revoke-set-up") && s.revokeStatus != 0:
			w.WriteHeader(s.revokeStatus)
			_, _ = w.Write(s.errorBody("ACCOUNT_NOT_FOUND"))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revoke-set-up"):
			out := map[string]any{"username": "alice"}
			for k, v := range rev {
				out[k] = v
			}
			writeEnvelope(w, out)
		case r.Method == http.MethodDelete && s.deleteNoContent:
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete:
			out := map[string]any{"username": "alice", "deleted": true}
			for k, v := range rev {
				out[k] = v
			}
			writeEnvelope(w, out)
		case r.Method == http.MethodPut:
			out := map[string]any{"id": "id-1", "username": "alice", "permissions": []string{}}
			for k, v := range rev {
				out[k] = v
			}
			writeEnvelope(w, out)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	bundlePath = writeBundleFile(t, generateWebAuthnBundle(t), s.URL)
	return s
}

func (s *setUpServer) requests() []triggerRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]triggerRequest(nil), s.reqs...)
}

func (s *setUpServer) lastBody() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bodies[len(s.bodies)-1]
}

// runSetUp runs one account verb through the root command and returns standard output,
// standard error and the error.
func runSetUp(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetArgs(append([]string{"account"}, args...))
	t.Cleanup(func() { rootCmd.SetOut(nil); rootCmd.SetErr(nil); rootCmd.SetIn(nil); rootCmd.SetArgs(nil) })
	for _, c := range []*cobra.Command{accountUpdateCmd, accountDeleteCmd, accountSetUpCmd, accountRevokeSetUpCmd,
		accountDeletedListCmd, accountDeletedSetUpCmd, accountDeletedRevokeSetUpCmd} {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if sv, ok := f.Value.(pflag.SliceValue); ok {
				_ = sv.Replace(nil)
			} else {
				_ = f.Value.Set(f.DefValue)
			}
			f.Changed = false
		})
	}
	_ = accountUpdateCmd.Flags().Lookup("disabled").Value.Set("")
	accountUpdateRevokeSetUp, accountDeleteRevokeSetUp, accountForce, accountJSONOutput = false, false, false, false
	err := rootCmd.Execute()
	return out.String(), errOut.String(), err
}

func TestAccountUpdate_RevokeSetUpFlag(t *testing.T) {
	t.Run("not sent without the flag", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		out, _, err := runSetUp(t, "", "update", "alice", "--disabled=true", "--url", s.URL)
		require.NoError(t, err)
		assert.NotContains(t, s.lastBody(), "revoke_set_up")
		assert.NotContains(t, out, "Revoked")
	})
	t.Run("sent and reported with the flag", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": []string{"t-1", "t-2"}, "publications_revoked": true}})
		out, errOut, err := runSetUp(t, "", "update", "alice", "--disabled=true", "--revoke-set-up", "--url", s.URL)
		require.NoError(t, err)
		assert.Contains(t, s.lastBody(), `"revoke_set_up":true`)
		assert.Contains(t, out, "Revoked 2 schedules and triggers: t-1, t-2")
		assert.Contains(t, out, "Revoked the workflow versions this person published")
		assert.Empty(t, errOut)
	})
	t.Run("incomplete warns on stderr and exits non-zero", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{
			"revoked_set_up": []string{"t-1"}, "revoke_failed": []string{"t-2"}, "revoke_incomplete": true}})
		out, errOut, err := runSetUp(t, "", "update", "alice", "--disabled=true", "--revoke-set-up", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, out, "Revoked 1 schedules and triggers: t-1")
		assert.Contains(t, errOut, "t-2")
		assert.Contains(t, errOut, "cfg account revoke-set-up alice")
	})
	t.Run("publications not revoked warns and exits non-zero", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{
			"revoked_set_up": []string{"t-1"}, "publications_revoked": false, "revoke_incomplete": true}})
		out, errOut, err := runSetUp(t, "", "update", "alice", "--disabled=true", "--revoke-set-up", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, out, "Revoked 1 schedules and triggers: t-1")
		assert.NotContains(t, out, "Revoked the workflow versions")
		assert.Contains(t, errOut, "workflow versions this person published were not revoked")
		assert.Contains(t, errOut, "cfg account revoke-set-up alice")
	})
	t.Run("help names the default and the exit status", func(t *testing.T) {
		assert.Contains(t, accountUpdateCmd.Long, "Without --revoke-set-up the schedules and triggers the person set up keep running")
		assert.Contains(t, accountUpdateCmd.Long, "workflow versions they published keep verifying")
		assert.Contains(t, accountUpdateCmd.Flags().Lookup("revoke-set-up").Usage, "workflow versions they published")
		assert.Contains(t, accountUpdateCmd.Flags().Lookup("revoke-set-up").Usage, "non-zero")
	})
}

func TestAccountUpdate_RevokeSetUpGuardAndConfirmation(t *testing.T) {
	for _, args := range [][]string{
		{"--disabled=false"}, {"--reset-credentials"}, {},
	} {
		s := newSetUpServer(t, &setUpServer{})
		_, _, err := runSetUp(t, "", append([]string{"update", "alice", "--revoke-set-up", "--url", s.URL}, args...)...)
		require.Error(t, err, args)
		assert.Contains(t, err.Error(), "--revoke-set-up needs")
		assert.Empty(t, s.requests(), args)
	}
	s := newSetUpServer(t, &setUpServer{})
	_, _, err := runSetUp(t, "", "update", "alice", "--permission", "account:list", "--revoke-set-up", "--url", s.URL)
	require.NoError(t, err)
	assert.Contains(t, s.lastBody(), `"revoke_set_up":true`)
}

func TestAccountUpdate_RevokeSetUpNotConfirmed(t *testing.T) {
	// A body without revoked_set_up (an old controller) is not a revocation of zero.
	s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"username": "alice"}})
	out, errOut, err := runSetUp(t, "", "update", "alice", "--disabled=true", "--revoke-set-up", "--url", s.URL)
	require.Error(t, err)
	assert.NotContains(t, out, "Revoked 0")
	assert.Contains(t, errOut, "did not confirm")
	assert.Contains(t, errOut, "account change itself was written")
	assert.Contains(t, errOut, "cfg account revoke-set-up alice")
}

func TestAccountRevokeSetUp_NotConfirmed(t *testing.T) {
	s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": "not-a-list"}})
	out, errOut, err := runSetUp(t, "", "revoke-set-up", "alice", "--force", "--url", s.URL)
	require.Error(t, err)
	assert.NotContains(t, out, "Revoked")
	assert.Contains(t, errOut, "did not confirm")
}

func TestAccountDelete_RevokeSetUpFlag(t *testing.T) {
	t.Run("not sent without the flag", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		out, _, err := runSetUp(t, "", "delete", "alice", "--force", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodDelete, "/api/v1/accounts/alice", ""}}, s.requests())
		assert.Contains(t, out, "Account deleted: alice")
		assert.NotContains(t, out, "Revoked")
	})
	t.Run("sent and reported with the flag", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": []string{"t-1"}, "publications_revoked": true}})
		out, _, err := runSetUp(t, "", "delete", "alice", "--force", "--revoke-set-up", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodDelete, "/api/v1/accounts/alice", "revoke_set_up=true"}}, s.requests())
		assert.Contains(t, out, "Account deleted: alice")
		assert.Contains(t, out, "Revoked 1 schedules and triggers: t-1")
		assert.Contains(t, out, "Revoked the workflow versions this person published")
	})
	t.Run("incomplete warns and exits non-zero", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{
			"revoked_set_up": []string{}, "revoke_failed": []string{"t-9"}, "revoke_incomplete": true}})
		_, errOut, err := runSetUp(t, "", "delete", "alice", "--force", "--revoke-set-up", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, errOut, "t-9")
		assert.NotContains(t, errOut, "Retry with")
		assert.Contains(t, errOut, "those triggers keep running")
		assert.Contains(t, errOut, "root-bound (root-scope or in the root tenant): it is refused as owner_deleted")
		assert.Contains(t, errOut, "fire after fire and stopped once it has been refused for at least five minutes")
		assert.Contains(t, errOut, "retry with 'cfg account deleted revoke-set-up <id>'")
	})
	t.Run("204 without a body is not confirmed", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{deleteNoContent: true})
		out, errOut, err := runSetUp(t, "", "delete", "alice", "--force", "--revoke-set-up", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, out, "Account deleted: alice")
		assert.NotContains(t, out, "Revoked 0")
		assert.Contains(t, errOut, "did not confirm")
		assert.Contains(t, errOut, "account change itself was written")
	})
	t.Run("204 without the flag is fine", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{deleteNoContent: true})
		_, errOut, err := runSetUp(t, "", "delete", "alice", "--force", "--url", s.URL)
		require.NoError(t, err)
		assert.Empty(t, errOut)
	})
	t.Run("help names the default", func(t *testing.T) {
		assert.Contains(t, accountDeleteCmd.Long, "Without --revoke-set-up")
		assert.Contains(t, accountDeleteCmd.Flags().Lookup("revoke-set-up").Usage, "keep running")
	})
}

func TestAccountSetUp_Table(t *testing.T) {
	t.Run("lists what the account owns", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{setUp: []map[string]any{
			{"id": "t-1", "name": "nightly", "type": "schedule", "tenant_id": "acme-corp", "status": "active"},
			{"id": "t-2", "name": "on-event", "type": "event", "tenant_id": "acme-corp", "status": "inactive", "stopped_reason": "owner_access_revoked"},
		}})
		out, _, err := runSetUp(t, "", "set-up", "alice", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/accounts/alice/set-up", ""}}, s.requests())
		assert.Regexp(t, `(?m)^ID\s+NAME\s+TYPE\s+TENANT\s+STATUS\s+STOPPED$`, out)
		assert.Regexp(t, `(?m)^t-1\s+nightly\s+schedule\s+acme-corp\s+active\s+-$`, out)
		assert.Regexp(t, `(?m)^t-2\s+on-event\s+event\s+acme-corp\s+inactive\s+owner_access_revoked$`, out)
	})
	t.Run("empty", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		out, _, err := runSetUp(t, "", "set-up", "alice", "--url", s.URL)
		require.NoError(t, err)
		assert.Contains(t, out, "owns no schedules or triggers you can see")
	})
	t.Run("json prints the controller answer", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{setUp: []map[string]any{{"id": "t-1", "name": "n", "type": "schedule", "tenant_id": "x", "status": "active"}}})
		out, _, err := runSetUp(t, "", "set-up", "alice", "--json", "--url", s.URL)
		require.NoError(t, err)
		var got apiAccountSetUp
		require.NoError(t, json.Unmarshal([]byte(out), &got))
		require.Len(t, got.SetUp, 1)
		assert.Equal(t, "t-1", got.SetUp[0].ID)
	})
	t.Run("a refusal is an error", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{setUpStatus: http.StatusInternalServerError})
		_, _, err := runSetUp(t, "", "set-up", "alice", "--url", s.URL)
		require.Error(t, err)
	})
}

func TestAccountRevokeSetUp(t *testing.T) {
	t.Run("declined prompt calls nothing", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		_, _, err := runSetUp(t, "n\n", "revoke-set-up", "alice", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "aborted")
		assert.Empty(t, s.requests())
	})
	t.Run("confirmed prompt revokes", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": []string{"t-1", "t-2"}, "publications_revoked": true}})
		out, _, err := runSetUp(t, "y\n", "revoke-set-up", "alice", "--url", s.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/accounts/alice/revoke-set-up", ""}}, s.requests())
		assert.Contains(t, out, "Revoked 2 schedules and triggers: t-1, t-2")
		assert.Contains(t, out, "Revoked the workflow versions this person published")
		assert.Contains(t, out, "workflow publications", "the prompt names the publications")
	})
	t.Run("force skips the prompt", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{})
		out, _, err := runSetUp(t, "", "revoke-set-up", "alice", "--force", "--url", s.URL)
		require.NoError(t, err)
		assert.Len(t, s.requests(), 1)
		assert.Contains(t, out, "Revoked 0 schedules and triggers")
	})
	t.Run("incomplete warns and exits non-zero", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{
			"revoked_set_up": []string{}, "revoke_failed": []string{"t-3"}, "revoke_incomplete": true}})
		_, errOut, err := runSetUp(t, "", "revoke-set-up", "alice", "--force", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, errOut, "t-3")
		assert.Contains(t, errOut, "cfg account revoke-set-up alice")
		assert.NotContains(t, errOut, "were not revoked", "a controller that does not say is not reported as not revoked")
	})
	t.Run("a controller that does not say whether publications were revoked warns and exits non-zero", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": []string{"t-1"}}})
		out, errOut, err := runSetUp(t, "", "revoke-set-up", "alice", "--force", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, out, "Revoked 1 schedules and triggers: t-1")
		assert.NotContains(t, out, "Revoked the workflow versions")
		assert.Contains(t, errOut, "did not say whether the workflow versions this person published were revoked")
	})
	t.Run("publications not revoked warns and exits non-zero", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{
			"revoked_set_up": []string{"t-1"}, "publications_revoked": false, "revoke_incomplete": true}})
		out, errOut, err := runSetUp(t, "", "revoke-set-up", "alice", "--force", "--url", s.URL)
		require.Error(t, err)
		assert.Contains(t, out, "Revoked 1 schedules and triggers: t-1")
		assert.Contains(t, errOut, "workflow versions this person published were not revoked")
		assert.Contains(t, errOut, "cfg account revoke-set-up alice")
	})
	t.Run("json carries publications_revoked", func(t *testing.T) {
		s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": []string{}, "publications_revoked": true}})
		out, _, err := runSetUp(t, "", "revoke-set-up", "alice", "--force", "--json", "--url", s.URL)
		require.NoError(t, err)
		assert.Contains(t, out, `"publications_revoked":true`)
	})
	t.Run("help says the default and the exit status", func(t *testing.T) {
		assert.Contains(t, accountRevokeSetUpCmd.Long, "keep running under them")
		assert.Contains(t, accountRevokeSetUpCmd.Long, "every workflow version the account published")
		assert.Contains(t, accountRevokeSetUpCmd.Long, "in every tenant (the response names\nonly those in tenants you can see)")
		assert.Contains(t, accountRevokeSetUpCmd.Short, "workflow publications")
		assert.Contains(t, accountRevokeSetUpCmd.Long, "Exit status is non-zero")
	})
}

func TestWorkflowTrigger_RevokedSentences(t *testing.T) {
	ciReportOnFailure(t)
	t.Run("show names who revoked it and when", func(t *testing.T) {
		tr := ownedTrigger("trg-1")
		tr["stopped"] = map[string]any{"reason": "owner_access_revoked", "at": "2030-01-03T00:00:00Z", "by": "root-admin"}
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, tr))
		out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Regexp(t, `(?m)^stopped:\s+revoked with its owner's access by root-admin on 2030-01-03T00:00:00Z; a person must claim it to resume it`, out)
	})
	t.Run("show without by still gives the sentence", func(t *testing.T) {
		tr := ownedTrigger("trg-1")
		tr["stopped"] = map[string]any{"reason": "owner_access_revoked", "at": "2030-01-03T00:00:00Z"}
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, tr))
		out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Contains(t, out, "a person must claim it to resume it")
	})
	t.Run("enable refused 409 TRIGGER_REVOKED", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusConflict,
			map[string]any{"error": map[string]any{"code": "TRIGGER_REVOKED", "message": "x"}}))
		_, err := runTriggerCmd(t, "workflow", "trigger", "enable", "trg-1", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "revoked with its owner's access")
		assert.Contains(t, err.Error(), "a person must claim it")
	})
	t.Run("another 409 keeps the generic error", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusConflict,
			map[string]any{"error": map[string]any{"code": "OTHER", "message": "busy"}}))
		_, err := runTriggerCmd(t, "workflow", "trigger", "enable", "trg-1", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "409")
		assert.Contains(t, err.Error(), "busy")
	})
}

// A controller that answers a revoke-set-up request without publications_revoked (one
// that predates it) is not taken to have revoked the person's workflow publications:
// every verb warns and exits non-zero.
func TestAccountSetUp_PublicationsRevokedMissing(t *testing.T) {
	verbs := map[string][]string{
		"update":        {"update", "alice", "--disabled=true", "--revoke-set-up"},
		"delete":        {"delete", "alice", "--force", "--revoke-set-up"},
		"revoke-set-up": {"revoke-set-up", "alice", "--force"},
	}
	for name, args := range verbs {
		t.Run(name, func(t *testing.T) {
			s := newSetUpServer(t, &setUpServer{revocation: map[string]any{"revoked_set_up": []string{}}})
			_, errOut, err := runSetUp(t, "", append(args, "--url", s.URL)...)
			require.Error(t, err)
			assert.Contains(t, errOut, "did not say whether the workflow versions this person published were revoked")
		})
	}
}
