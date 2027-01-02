// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resetWorkflowStoredFlags puts every flag of the workflow verbs and the root flags the tests set back to
// its default with Changed cleared; the cobra commands are package singletons, and a repeated
// flag keeps appending across Execute calls unless it is replaced.
func resetWorkflowStoredFlags() {
	workflowURL, workflowTLSInsecure, workflowServerName = "", false, ""
	workflowStatusWorkflow, workflowCancelWorkflow = "", ""
	reset := func(f *pflag.Flag) {
		if f == nil {
			return
		}
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			_ = sv.Replace(nil)
		} else {
			_ = f.Value.Set(f.DefValue)
		}
		f.Changed = false
	}
	for _, sub := range workflowCmd.Commands() {
		sub.Flags().VisitAll(reset)
	}
	reset(workflowCmd.Flags().Lookup("help"))
	reset(rootCmd.Flags().Lookup("help"))
	for _, name := range []string{"output", "verbose", "authenticator", "bundle", "no-bundle"} {
		reset(rootCmd.PersistentFlags().Lookup(name))
	}
}

// runWorkflowStored runs cfg through the real root command and returns what it printed.
func runWorkflowStored(t *testing.T, args ...string) (string, error) {
	t.Helper()
	resetWorkflowStoredFlags()
	t.Cleanup(func() {
		resetWorkflowStoredFlags()
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	out, err := runTriggerCmd(t, args...)
	return out, err
}

// bodyServer records every request with its body and answers with handler.
type bodyServer struct {
	*triggerServer
	mu     sync.Mutex
	bodies []string
}

func newBodyServer(t *testing.T, handler http.HandlerFunc) *bodyServer {
	t.Helper()
	bs := &bodyServer{}
	bs.triggerServer = newTriggerServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bs.mu.Lock()
		bs.bodies = append(bs.bodies, string(b))
		bs.mu.Unlock()
		handler(w, r)
	})
	return bs
}

func (b *bodyServer) lastBody() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.bodies) == 0 {
		return ""
	}
	return b.bodies[len(b.bodies)-1]
}

func startedBody(tenant string, record map[string]any) map[string]any {
	return map[string]any{"execution_id": "exec_1_1", "workflow_name": "patch", "status": "running",
		"tenant_id": tenant, "run_record": record}
}

func TestWorkflowStoredCommandTree(t *testing.T) {
	want := map[string][]string{
		"list":    {"tenant", "url"},
		"execute": {"tenant", "origin", "input", "url", "tls-insecure", "server-name"},
		"status":  {"workflow", "tenant", "origin", "url"},
		"cancel":  {"workflow", "tenant", "origin", "url"},
		"share":   {"version", "url"},
		"unshare": {"url"},
	}
	for verb, flags := range want {
		sub, _, err := workflowCmd.Find([]string{verb})
		require.NoError(t, err, verb)
		require.Equal(t, verb, sub.Name())
		for _, f := range flags {
			assert.NotNil(t, sub.Flags().Lookup(f), "cfg workflow %s must have --%s", verb, f)
		}
	}
	assert.Nil(t, workflowShareCmd.Flags().Lookup("origin"), "share acts in the caller's own tenant only")
	assert.Nil(t, workflowUnshareCmd.Flags().Lookup("tenant"))
	_, required := workflowShareCmd.Flags().Lookup("version").Annotations["cobra_annotation_bash_completion_one_required_flag"]
	assert.True(t, required, "--version is required")
}

func TestWorkflowList_OwnInheritedAndSharedEntries(t *testing.T) {
	steps := []any{map[string]any{"name": "s1"}}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"count": 4, "workflows": []any{
		map[string]any{"name": "own-plain", "version": "1.0.0", "steps": steps},
		map[string]any{"name": "own-shared", "version": "2.0.0", "steps": steps,
			"shared": map[string]any{"version": "1.2.0", "shared_by": "acct", "shared_at": "2030-01-01T00:00:00Z"}},
		map[string]any{"name": "from-msp", "version": "1.2.0", "steps": steps, "origin_tenant": "msp-a",
			"inherited": true, "shared_version": "1.2.0", "read_only": true},
		map[string]any{"name": "target-own", "version": "3.0.0", "steps": steps, "origin_tenant": "client-1"},
	}}))

	out, err := runWorkflowStored(t, "workflow", "list", "--url", ts.URL)
	require.NoError(t, err)

	assert.Regexp(t, `^NAME\s+VERSION\s+STEPS\s+ORIGIN\s+NOTE\n`, out)
	assert.Regexp(t, `own-plain\s+1\.0\.0\s+1\s+-\s+-$`, rowWith(t, out, "own-plain"))
	assert.Regexp(t, `own-shared\s+2\.0\.0\s+1\s+-\s+shared: 1\.2\.0$`, rowWith(t, out, "own-shared"))
	assert.Regexp(t, `from-msp\s+1\.2\.0\s+1\s+msp-a\s+inherited, shared 1\.2\.0, read-only$`, rowWith(t, out, "from-msp"))
	assert.Regexp(t, `target-own\s+3\.0\.0\s+1\s+client-1\s+-$`, rowWith(t, out, "target-own"))
	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/workflows", ""}}, ts.requests())
}

func TestWorkflowList_TenantFlagAndJSONPassThrough(t *testing.T) {
	body := `{"workflows":[{"name":"w","version":"1.0.0","steps":[],"origin_tenant":"msp-a","inherited":true,"shared_version":"1.0.0","read_only":true}],"count":1}`
	ts := newTriggerServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})

	out, err := runWorkflowStored(t, "workflow", "list", "--tenant", "client 1&x=y", "--output", "json", "--url", ts.URL)
	require.NoError(t, err)

	require.Len(t, ts.requests(), 1)
	assert.Equal(t, "tenant=client+1%26x%3Dy", ts.requests()[0].query)
	var got, want map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	require.NoError(t, json.Unmarshal([]byte(body), &want))
	assert.Equal(t, want, got, "json output passes every field through")
}

func TestWorkflowList_RefusalsAndEmpty(t *testing.T) {
	notFound := map[string]any{"error": map[string]any{"code": "TENANT_NOT_FOUND", "message": "Tenant not found"}}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, notFound))
	_, err := runWorkflowStored(t, "workflow", "list", "--tenant", "elsewhere", "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenant not found")
	assert.Contains(t, err.Error(), "does not exist or is not inside your tenant subtree")

	empty := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"workflows": []any{}, "count": 0}))
	out, err := runWorkflowStored(t, "workflow", "list", "--url", empty.URL)
	require.NoError(t, err)
	assert.Equal(t, "No workflows registered.\n", out)

	_, err = runWorkflowStored(t, "workflow", "list", "--tenant", "", "--url", empty.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--tenant must not be empty")
	assert.Len(t, empty.requests(), 1, "an empty --tenant sends nothing")
}

func TestWorkflowExecute_RequestAndOutput(t *testing.T) {
	record := map[string]any{"started_by": map[string]any{"kind": "user", "id": "acct-1"}, "authority": "caller", "version": "1.2.0"}
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, startedBody("acme", record)))

	out, err := runWorkflowStored(t, "workflow", "execute", "patch", "--url", ts.URL)
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/workflows/patch/execute", ""}}, ts.requests())
	assert.JSONEq(t, `{}`, ts.lastBody())
	assert.Regexp(t, `Execution ID:\s+exec_1_1`, out)
	assert.Regexp(t, `Workflow:\s+patch`, out)
	assert.Regexp(t, `Tenant:\s+acme`, out)
	assert.Regexp(t, `Version:\s+1\.2\.0`, out)
	assert.NotContains(t, out, "Owner tenant")
	assert.NotContains(t, out, "Shared")
}

func TestWorkflowExecute_ClientTenantSharedRunShowsOwnerAndVersion(t *testing.T) {
	record := map[string]any{"started_by": map[string]any{"kind": "user", "id": "acct-1"}, "authority": "caller",
		"version": "1.2.0", "owner_tenant": "msp-a", "shared": true}
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, startedBody("client-1", record)))

	out, err := runWorkflowStored(t, "workflow", "execute", "patch", "--tenant", "client-1", "--origin", "msp-a", "--url", ts.URL)
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/workflows/patch/execute", "origin=msp-a&tenant=client-1"}}, ts.requests())
	assert.Regexp(t, `Tenant:\s+client-1`, out)
	assert.Regexp(t, `Version:\s+1\.2\.0`, out)
	assert.Regexp(t, `Owner tenant:\s+msp-a`, out)
	assert.Regexp(t, `Shared:\s+yes`, out)
}

func TestWorkflowExecute_TenantAndOriginAreEscaped(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, startedBody("t", nil)))
	_, err := runWorkflowStored(t, "workflow", "execute", "my wf", "--tenant", "a b/c?d#e", "--origin", "x&y=z", "--url", ts.URL)
	// "my wf" is not a valid name: nothing is sent.
	require.Error(t, err)
	assert.Empty(t, ts.requests())

	_, err = runWorkflowStored(t, "workflow", "execute", "wf", "--tenant", "a b/c?d#e", "--origin", "x&y=z", "--url", ts.URL)
	require.NoError(t, err)
	require.Len(t, ts.requests(), 1)
	q, perr := url.ParseQuery(ts.requests()[0].query)
	require.NoError(t, perr)
	assert.Equal(t, "a b/c?d#e", q.Get("tenant"))
	assert.Equal(t, "x&y=z", q.Get("origin"))
	assert.Len(t, q, 2, "no value leaks into another parameter")
	assert.Equal(t, "/api/v1/workflows/wf/execute", ts.requests()[0].path)
}

func TestWorkflowExecute_InputsAreTyped(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, startedBody("t", nil)))

	_, err := runWorkflowStored(t, "workflow", "execute", "wf", "--url", ts.URL,
		"--input", "region=east", "--input", "dry_run=true", "--input", "keep=false", "--input", "n=42",
		"--input", `quoted="true"`, "--input", "eq=a=b", "--input", "empty=", "--input", "nul=null")
	require.NoError(t, err)

	var body struct {
		Inputs map[string]any `json:"inputs"`
	}
	require.NoError(t, json.Unmarshal([]byte(ts.lastBody()), &body))
	assert.Equal(t, map[string]any{"region": "east", "dry_run": true, "keep": false, "n": "42",
		"quoted": "true", "eq": "a=b", "empty": "", "nul": "null"}, body.Inputs)
}

func TestWorkflowExecute_InputsArrayDoesNotLeakBetweenRuns(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, startedBody("t", nil)))
	_, err := runWorkflowStored(t, "workflow", "execute", "wf", "--url", ts.URL, "--input", "a=1")
	require.NoError(t, err)
	_, err = runWorkflowStored(t, "workflow", "execute", "wf", "--url", ts.URL)
	require.NoError(t, err)
	assert.JSONEq(t, `{}`, ts.lastBody())
}

func TestWorkflowExecute_InvalidInputsRefusedLocally(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, startedBody("t", nil)))
	for _, in := range [][]string{{"novalue"}, {"=v"}, {"a=1", "a=2"}} {
		args := []string{"workflow", "execute", "wf", "--url", ts.URL}
		for _, i := range in {
			args = append(args, "--input", i)
		}
		_, err := runWorkflowStored(t, args...)
		require.Error(t, err, "%v", in)
		assert.Contains(t, err.Error(), "--input", "%v", in)
	}
	assert.Empty(t, ts.requests())
}

func TestWorkflowExecute_RefusalMessages(t *testing.T) {
	legacy := func(code, msg string) map[string]any { return map[string]any{"error": msg, "code": code} }
	cases := []struct {
		name   string
		status int
		body   map[string]any
		want   []string
	}{
		{"tenant not found", 404, map[string]any{"error": map[string]any{"code": "TENANT_NOT_FOUND", "message": "Tenant not found"}},
			[]string{"tenant not found", "not inside your tenant subtree"}},
		{"not verified", 409, legacy("SHARED_VERSION_NOT_VERIFIED", "x"),
			[]string{"no longer published by its owner tenant", "nothing started", "SHARED_VERSION_NOT_VERIFIED"}},
		{"not shareable", 409, legacy("WORKFLOW_NOT_SHAREABLE", "x"),
			[]string{"does not bind", "publish it again", "to bind the workflows it calls", "WORKFLOW_NOT_SHAREABLE"}},
		{"start refused", 403, legacy("START_REFUSED", "workflow start refused"),
			[]string{"refused to start the workflow", "nothing ran", "START_REFUSED"}},
		{"not permitted", 403, legacy("START_NOT_PERMITTED", "x"),
			[]string{"may not start this workflow in this tenant", "nothing ran", "START_NOT_PERMITTED"}},
		{"check unavailable", 503, legacy("START_CHECK_UNAVAILABLE", "x"),
			[]string{"could not check", "nothing ran", "START_CHECK_UNAVAILABLE"}},
		{"approval pending", 409, legacy("APPROVAL_PENDING", "x"),
			[]string{"awaits an approval", "nothing ran", "APPROVAL_PENDING"}},
		{"not approved", 403, legacy("CONTENT_NOT_APPROVED", "x"),
			[]string{"approved for automation", "nothing ran", "CONTENT_NOT_APPROVED"}},
		{"pending without the opt-in", 409, legacy("APPROVAL_PENDING", "This workflow version is not approved for automation: "+notOptedInReason),
			[]string{"is not; nothing ran: " + notOptedInReason, "APPROVAL_PENDING"}},
		{"not approved without the opt-in", 403, legacy("CONTENT_NOT_APPROVED", "This workflow version is not approved for automation: "+notOptedInReason),
			[]string{"is not; nothing ran: " + notOptedInReason, "CONTENT_NOT_APPROVED"}},
		{"calls other workflows", 409, legacy("WORKFLOW_CALLS_OTHER_WORKFLOWS", "x"),
			[]string{"at the version its publication binds", "nothing ran", "to bind the workflows it calls", "WORKFLOW_CALLS_OTHER_WORKFLOWS"}},
		{"outside grant reach", 403, legacy("OUTSIDE_GRANT_REACH", "x"),
			[]string{"outside that grant's reach", "nothing ran", "OUTSIDE_GRANT_REACH"}},
		{"origin ended", 403, map[string]any{"error": "x", "code": "RUN_ORIGIN_ENDED", "reason": "grant_revoked"},
			[]string{"trigger or automation grant", "nothing ran", "RUN_ORIGIN_ENDED"}},
		{"unknown workflow", 404, map[string]any{"error": `workflow "wf" not found`},
			[]string{`controller returned status 404`, `workflow "wf" not found`}},
		{"input fields", 400, map[string]any{"error": "invalid workflow inputs",
			"fields": []any{map[string]any{"field": "region", "message": "must be one of the declared options"}}},
			[]string{"invalid workflow inputs: region: must be one of the declared options"}},
		{"server error", 500, map[string]any{"error": "failed to start workflow execution"},
			[]string{"controller returned status 500", "failed to start workflow execution"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := newBodyServer(t, respondTriggerJSON(t, tc.status, tc.body))
			out, err := runWorkflowStored(t, "workflow", "execute", "wf", "--url", ts.URL)
			require.Error(t, err)
			assert.Empty(t, out)
			assert.Contains(t, err.Error(), "run workflow:")
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
		})
	}
}

func TestWorkflowExecute_AmbiguousNamePrintsHoldersAndFlag(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{
		"error": "the workflow name does not resolve to the caller's own tenant alone", "code": "WORKFLOW_NAME_AMBIGUOUS",
		"holders": []string{"client-1", "msp-a"}}))

	out, err := runWorkflowStored(t, "workflow", "execute", "patch", "--url", ts.URL)

	require.Error(t, err)
	assert.Empty(t, out)
	msg := err.Error()
	assert.Contains(t, msg, `workflow "patch" is held by more than one tenant`)
	assert.Contains(t, msg, "Holders: client-1, msp-a")
	assert.Contains(t, msg, "\n  --origin client-1")
	assert.Contains(t, msg, "\n  --origin msp-a")
	assert.Len(t, ts.requests(), 1)
}

func TestWorkflowExecute_ControllerTextCannotReachTheTerminal(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{
		"error": "bad\x1b[31mred\u202e", "code": "WORKFLOW_NAME_AMBIGUOUS", "holders": []string{"t\x1b[2J1"}}))
	_, err := runWorkflowStored(t, "workflow", "execute", "wf", "--url", ts.URL)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b")
	assert.Contains(t, err.Error(), `t\x1b[2J1`)

	plain := newBodyServer(t, respondTriggerJSON(t, http.StatusInternalServerError, map[string]any{"error": "bad\x1b[31mred\u202e"}))
	_, err = runWorkflowStored(t, "workflow", "execute", "wf", "--url", plain.URL)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b")
	assert.NotContains(t, err.Error(), "\u202e")
	assert.Contains(t, err.Error(), "bad\\x1b[31mred\\u202e")

	raw := newBodyServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("gateway\x1b]0;x\x07 down"))
	})
	_, err = runWorkflowStored(t, "workflow", "execute", "wf", "--url", raw.URL)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b")
	assert.NotContains(t, err.Error(), "\x07")
}

func TestWorkflowVerbs_RefuseDotNamesAndBadNames(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{}))
	verbs := [][]string{
		{"workflow", "execute"}, {"workflow", "share", "--version", "1.0.0"}, {"workflow", "unshare"},
	}
	for _, v := range verbs {
		for _, name := range []string{".", "..", "a/b", "", "a b", "../x"} {
			args := append(append([]string{}, v[:2]...), name)
			args = append(append(args, v[2:]...), "--url", ts.URL)
			_, err := runWorkflowStored(t, args...)
			require.Error(t, err, "%v %q", v, name)
			assert.Empty(t, ts.requests(), "%v %q", v, name)
		}
	}
	for _, verb := range []string{"status", "cancel"} {
		for _, name := range []string{".", ".."} {
			_, err := runWorkflowStored(t, "workflow", verb, "exec_1_1", "--workflow", name, "--url", ts.URL)
			require.Error(t, err, "%s %q", verb, name)
			assert.Contains(t, err.Error(), "invalid")
		}
		_, err := runWorkflowStored(t, "workflow", verb, "..", "--workflow", "wf", "--url", ts.URL)
		require.Error(t, err)
	}
	assert.Empty(t, ts.requests())
}

func TestWorkflowStatus_ShowsRunRecordAndTarget(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"id": "exec_1_1", "workflow_name": "patch", "tenant_id": "client-1", "status": "completed",
		"start_time": "2030-01-02T03:04:05Z",
		"run_record": map[string]any{"started_by": map[string]any{"kind": "api_key", "id": "key-9"}, "authority": "caller",
			"version": "1.2.0", "owner_tenant": "msp-a", "shared": true}}))

	out, err := runWorkflowStored(t, "workflow", "status", "exec_1_1", "--workflow", "patch", "--tenant", "client-1", "--origin", "msp-a", "--url", ts.URL)
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/workflows/patch/executions/exec_1_1", "origin=msp-a&tenant=client-1"}}, ts.requests())
	for _, re := range []string{`tenant:\s+client-1`, `status:\s+completed`, `started_by:\s+api_key key-9`, `authority:\s+caller`,
		`version:\s+1\.2\.0`, `owner_tenant:\s+msp-a`, `shared:\s+yes`, `started_at:\s+2030-01-02T03:04:05Z`} {
		assert.Regexp(t, re, out)
	}
}

func TestWorkflowStatus_OwnRunHasNoOwnerOrSharedRow(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"id": "exec_1_1", "workflow_name": "patch", "tenant_id": "acme", "status": "running", "start_time": "2030-01-02T03:04:05Z",
		"run_record": map[string]any{"started_by": map[string]any{"kind": "user", "id": "acct"}, "authority": "caller", "version": "1.0.0"}}))
	out, err := runWorkflowStored(t, "workflow", "status", "exec_1_1", "--workflow", "patch", "--url", ts.URL)
	require.NoError(t, err)
	assert.Empty(t, ts.requests()[0].query)
	assert.NotContains(t, out, "owner_tenant")
	assert.NotContains(t, out, "shared:")

	legacy := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"id": "exec_0_1", "workflow_name": "patch", "status": "failed", "start_time": "2030-01-02T03:04:05Z"}))
	out, err = runWorkflowStored(t, "workflow", "status", "exec_0_1", "--workflow", "patch", "--url", legacy.URL)
	require.NoError(t, err)
	assert.Regexp(t, `started_by:\s+-`, out, "a run with no record prints a dash")
}

func TestWorkflowStatusAndCancel_Refusals(t *testing.T) {
	tenantGone := map[string]any{"error": map[string]any{"code": "TENANT_NOT_FOUND", "message": "Tenant not found"}}
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusNotFound, tenantGone))
	for _, verb := range []string{"status", "cancel"} {
		_, err := runWorkflowStored(t, "workflow", verb, "exec_1_1", "--workflow", "patch", "--tenant", "x", "--url", ts.URL)
		require.Error(t, err, verb)
		assert.Contains(t, err.Error(), "tenant not found", verb)
	}

	missing := newBodyServer(t, respondTriggerJSON(t, http.StatusNotFound, map[string]any{"error": "execution not found"}))
	for _, verb := range []string{"status", "cancel"} {
		_, err := runWorkflowStored(t, "workflow", verb, "exec_1_1", "--workflow", "patch", "--url", missing.URL)
		require.Error(t, err, verb)
		assert.Contains(t, err.Error(), `execution "exec_1_1" not found for workflow "patch"`, verb)
	}

	amb := newBodyServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{"code": "WORKFLOW_NAME_AMBIGUOUS", "error": "x", "holders": []string{"msp-a"}}))
	_, err := runWorkflowStored(t, "workflow", "cancel", "exec_1_1", "--workflow", "patch", "--url", amb.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--origin msp-a")
}

func TestWorkflowCancel_TargetQueryAndTerminal(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"cancelled": "exec_1_1"}))
	out, err := runWorkflowStored(t, "workflow", "cancel", "exec_1_1", "--workflow", "patch", "--tenant", "client-1", "--origin", "msp-a", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, "Cancelled execution exec_1_1\n", out)
	assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/workflows/patch/executions/exec_1_1/cancel", "origin=msp-a&tenant=client-1"}}, ts.requests())

	// The body handleCancelExecution sends for a run that has ended: a message and no code.
	done := newBodyServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{"error": "execution is already in a terminal state"}))
	_, err = runWorkflowStored(t, "workflow", "cancel", "exec_1_1", "--workflow", "patch", "--url", done.URL)
	require.Error(t, err)
	assert.EqualError(t, err, `execution "exec_1_1" is already in a terminal state`)

	// A 409 that carries a code is not the terminal case: the ambiguous name takes the generic path.
	amb := newBodyServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{
		"error": "the workflow name does not resolve", "code": "WORKFLOW_NAME_AMBIGUOUS", "holders": []string{"client-1", "msp-a"}}))
	_, err = runWorkflowStored(t, "workflow", "cancel", "exec_1_1", "--workflow", "patch", "--url", amb.URL)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "terminal")
	assert.Contains(t, err.Error(), "Holders: client-1, msp-a")
	assert.Contains(t, err.Error(), "--origin msp-a")

	// Nor is a run whose approval was decided in the meantime.
	decided := newBodyServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{
		"error": "the approval of the execution was decided or has expired; read the execution again", "code": "EXECUTION_NOT_WAITING"}))
	_, err = runWorkflowStored(t, "workflow", "cancel", "exec_1_1", "--workflow", "patch", "--url", decided.URL)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "terminal")
	assert.Contains(t, err.Error(), "read the execution again")
}

func shareRecord() map[string]any {
	return map[string]any{"owner_tenant": "msp-a", "name": "patch", "version": "1.2.0", "content_hash": "sha256:abc",
		"shared_by": "acct", "shared_at": "2030-01-02T03:04:05Z"}
}

func TestWorkflowShare_PutsVersionAndPrintsWhatWasShared(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, shareRecord()))

	out, err := runWorkflowStored(t, "workflow", "share", "patch", "--version", "1.2.0", "--url", ts.URL)
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{http.MethodPut, "/api/v1/workflows/patch/share", ""}}, ts.requests())
	assert.JSONEq(t, `{"version":"1.2.0"}`, ts.lastBody())
	assert.Contains(t, out, "Workflow shared")
	assert.Regexp(t, `Name:\s+patch`, out)
	assert.Regexp(t, `Version:\s+1\.2\.0`, out)
	assert.Regexp(t, `Owner tenant:\s+msp-a`, out)
	assert.Regexp(t, `Content hash:\s+sha256:abc`, out)
	assert.Contains(t, out, "Tenants below msp-a now run exactly version 1.2.0 of patch in their own tenant.")
}

func TestWorkflowShare_BadVersionRefusedLocally(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, shareRecord()))
	for _, v := range []string{"1.2", "latest", "v1", "", "1.2.3-rc1", "1.2.3+build5", "01.2.3", "1.02.3", "1.2.03", "1.2.3.4", " 1.2.3"} {
		_, err := runWorkflowStored(t, "workflow", "share", "patch", "--version", v, "--url", ts.URL)
		require.Error(t, err, "%q", v)
	}
	_, err := runWorkflowStored(t, "workflow", "share", "patch", "--url", ts.URL)
	require.Error(t, err, "--version is required")
	assert.Empty(t, ts.requests())
}

func TestWorkflowShare_EachRefusalCodeHasOneSentence(t *testing.T) {
	cases := []struct {
		status int
		code   string
		want   string
	}{
		{404, "WORKFLOW_VERSION_NOT_FOUND", "your tenant stores no such version of the workflow"},
		{409, "WORKFLOW_VERSION_NOT_PUBLISHED", "only a published version can be shared; publish it first"},
		{409, "WORKFLOW_PUBLICATION_NOT_VERIFIED", "or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all, so it was not shared or started"},
		{409, "WORKFLOW_NOT_SHAREABLE", "publish it again with 'cfg workflow publish <name> <version>' to bind the workflows it calls"},
		{409, "WORKFLOW_SHARE_UNAVAILABLE", "the root tenant cannot share workflows"},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			ts := newBodyServer(t, respondTriggerJSON(t, tc.status, map[string]any{"error": "controller wording", "code": tc.code}))
			out, err := runWorkflowStored(t, "workflow", "share", "patch", "--version", "1.2.0", "--url", ts.URL)
			require.Error(t, err)
			assert.Empty(t, out)
			assert.Contains(t, err.Error(), "share workflow: ")
			assert.Contains(t, err.Error(), tc.want)
			assert.Contains(t, err.Error(), tc.code)
			assert.NotContains(t, err.Error(), "controller wording")
		})
	}
}

func TestWorkflowUnshare_DeletesAndPrintsVersion(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"unshared": "patch", "version": "1.2.0"}))
	out, err := runWorkflowStored(t, "workflow", "unshare", "patch", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodDelete, "/api/v1/workflows/patch/share", ""}}, ts.requests())
	assert.Empty(t, ts.lastBody())
	assert.Equal(t, "Workflow patch is no longer shared (was version 1.2.0). Runs already started continue.\n", out)

	gone := newBodyServer(t, respondTriggerJSON(t, http.StatusNotFound, map[string]any{"error": `workflow "patch" is not shared`}))
	_, err = runWorkflowStored(t, "workflow", "unshare", "patch", "--url", gone.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `workflow "patch" is not shared`)
}

// presenceGuard records the presence tokens a guarded route was sent.
type presenceGuard struct {
	mu     sync.Mutex
	tokens []string
}

// guardPresenceRoute makes path of the presence controller demand a presence tap for permission: a request
// without a live token bound to its exact method, path, body hash and permission gets the step-up challenge;
// one with it gets status and reply. Every other route is served as before.
func guardPresenceRoute(t *testing.T, pc *presenceController, path, permission string, status int, reply any) *presenceGuard {
	t.Helper()
	challenge := `CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="` + permission + `"`
	g := &presenceGuard{}
	inner := pc.f.srv.Config.Handler
	pc.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != path {
			inner.ServeHTTP(w, r)
			return
		}
		session, ok := pc.session(w, r)
		if !ok {
			return
		}
		got, _ := io.ReadAll(r.Body)
		token := r.Header.Get("X-Presence-Token")
		pc.mu.Lock()
		rec, live := pc.tokens[token]
		delete(pc.tokens, token)
		pc.mu.Unlock()
		g.mu.Lock()
		g.tokens = append(g.tokens, token)
		g.mu.Unlock()
		want := PresenceActionBinding{Method: r.Method, Path: r.URL.EscapedPath(), BodyHash: sha256Hex(got), PermissionID: permission}
		if token == "" || !live || rec.principal != session || rec.action != want {
			w.Header().Set("WWW-Authenticate", challenge)
			pc.f.fail(w, http.StatusUnauthorized, "step_up_required")
			return
		}
		pc.f.reply(w, status, reply)
	})
	forbidPresenceRelay(t)
	t.Chdir(t.TempDir())
	return g
}

// assertAnswered checks that exactly one presence ceremony ran for permission and path over body, and
// that the route was sent once without a token and once with the minted one.
func (g *presenceGuard) assertAnswered(t *testing.T, pc *presenceController, permission, path string, body []byte) {
	t.Helper()
	begins, finishes, _, _, minted := pc.snapshot()
	require.Len(t, begins, 1)
	assert.Equal(t, 1, finishes)
	require.Len(t, minted, 1)
	g.mu.Lock()
	defer g.mu.Unlock()
	assert.Equal(t, []string{"", minted[0]}, g.tokens, "sent once without a token, then once with the minted token")
	assert.Equal(t, permission, begins[0].action.PermissionID)
	assert.Equal(t, path, begins[0].action.Path)
	assert.Equal(t, sha256Hex(body), begins[0].action.BodyHash, "the tap is bound to the exact body")
}

func TestWorkflowShare_AnswersPresenceChallenge(t *testing.T) {
	const path = "/api/v1/workflows/patch/share"
	pc := newPresenceController(t)
	g := guardPresenceRoute(t, pc, path, "workflow:share", http.StatusOK, shareRecord())

	out, err := runWorkflowStored(t, "workflow", "share", "patch", "--version", "1.2.0", "--authenticator", "agent-1")
	require.NoError(t, err)

	assert.Contains(t, out, "Workflow shared")
	g.assertAnswered(t, pc, "workflow:share", path, []byte(`{"version":"1.2.0"}`))
}

func TestWorkflowExecute_AnswersPresenceChallenge(t *testing.T) {
	const path = "/api/v1/workflows/patch/execute"
	pc := newPresenceController(t)
	g := guardPresenceRoute(t, pc, path, "workflow:execute", http.StatusAccepted, startedBody("acme", nil))

	out, err := runWorkflowStored(t, "workflow", "execute", "patch", "--authenticator", "agent-1")
	require.NoError(t, err)

	assert.Contains(t, out, "Workflow execution started")
	g.assertAnswered(t, pc, "workflow:execute", path, []byte(`{}`))
}

// TestWorkflowExecute_CrossingChallengeAfterTheTap: a route checks the tap before the
// tenant, so the request replayed with the presence token can get the tenant-crossing
// challenge. cfg names the crossing remedy for it, as for a first answer.
func TestWorkflowExecute_CrossingChallengeAfterTheTap(t *testing.T) {
	const path = "/api/v1/workflows/patch/execute"
	pc := newPresenceController(t)
	guardPresenceRoute(t, pc, path, "workflow:execute", http.StatusAccepted, startedBody("acme", nil))
	guarded := pc.f.srv.Config.Handler
	pc.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != path || r.Header.Get("X-Presence-Token") == "" {
			guarded.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `CFGMS-StepUp realm="cfgms", required="tenant-crossing"`)
		pc.f.reply(w, http.StatusUnauthorized, map[string]any{"error": "tenant_crossing_required",
			"required_assurance": "tenant-crossing", "break_glass_endpoint": "/api/v1/tenants/msp-b/break-glass"})
	})

	_, err := runWorkflowStored(t, "workflow", "execute", "patch", "--tenant", "client-b1", "--authenticator", "agent-1")
	require.Error(t, err)

	assert.Contains(t, err.Error(), "request refused: tenant_crossing_required; ask an administrator of the target tenant")
	assert.Contains(t, err.Error(), "(break-glass endpoint: /api/v1/tenants/msp-b/break-glass)")
	begins, finishes, _, _, _ := pc.snapshot()
	assert.Len(t, begins, 1, "one tap was asked")
	assert.Equal(t, 1, finishes)
}

func TestWorkflowStoredVerbs_JSONOutputPassesBodyThrough(t *testing.T) {
	cases := []struct {
		args   []string
		status int
		body   string
	}{
		{[]string{"execute", "wf"}, 202, `{"execution_id":"e1","tenant_id":"t","run_record":{"version":"1.0.0","shared":true}}`},
		{[]string{"share", "wf", "--version", "1.0.0"}, 200, `{"owner_tenant":"o","name":"wf","version":"1.0.0"}`},
		{[]string{"unshare", "wf"}, 200, `{"unshared":"wf","version":"1.0.0"}`},
		{[]string{"status", "exec_1_1", "--workflow", "wf"}, 200, `{"id":"exec_1_1","run_record":{"owner_tenant":"o"}}`},
		{[]string{"cancel", "exec_1_1", "--workflow", "wf"}, 200, `{"cancelled":"exec_1_1"}`},
	}
	for _, tc := range cases {
		t.Run(tc.args[0], func(t *testing.T) {
			ts := newBodyServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			args := append(append([]string{"workflow"}, tc.args...), "--output", "json", "--url", ts.URL)
			out, err := runWorkflowStored(t, args...)
			require.NoError(t, err)
			assert.JSONEq(t, tc.body, out)
		})
	}
}

func TestWorkflowInputValue(t *testing.T) {
	assert.Equal(t, true, workflowInputValue("true"))
	assert.Equal(t, false, workflowInputValue("false"))
	assert.Equal(t, "True", workflowInputValue("True"))
	assert.Equal(t, "7", workflowInputValue("7"))
	assert.Equal(t, "hello world", workflowInputValue(`"hello world"`))
	assert.Equal(t, `"unterminated`, workflowInputValue(`"unterminated`))
	assert.Equal(t, `{"a":1}`, workflowInputValue(`{"a":1}`))
	assert.True(t, strings.Contains(workflowExecuteCmd.Long, "sent as a boolean"), "the rule is documented in the help")
}

func TestWorkflowShare_VersionSentExactlyAsTyped(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, shareRecord()))
	_, err := runWorkflowStored(t, "workflow", "share", "patch", "--version", "0.10.20", "--url", ts.URL)
	require.NoError(t, err)
	assert.JSONEq(t, `{"version":"0.10.20"}`, ts.lastBody())

	_, err = runWorkflowStored(t, "workflow", "share", "patch", "--version", "1.2.3-rc1", "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no leading zeros, no pre-release or build suffix")
}

func TestWorkflowExecute_PrintsStatusAndRefusesAnswerWithoutExecutionID(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, startedBody("acme", nil)))
	out, err := runWorkflowStored(t, "workflow", "execute", "patch", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `Status:\s+running`, out)

	for _, extra := range [][]string{{}, {"--output", "json"}} {
		bad := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, map[string]any{"workflow_name": "patch", "status": "running", "tenant_id": "acme"}))
		out, err = runWorkflowStored(t, append([]string{"workflow", "execute", "patch", "--url", bad.URL}, extra...)...)
		require.Error(t, err)
		assert.Empty(t, out)
		assert.Contains(t, err.Error(), "no execution_id")
		assert.Contains(t, err.Error(), "may have started")
	}
}

func TestWorkflowErrorText_TruncatedOnARuneBoundary(t *testing.T) {
	long := strings.Repeat("\u00e9", 600) // 1200 bytes of two-byte runes
	for name, body := range map[string]string{
		"plain":     long,
		"json":      `{"error":"` + long + `"}`,
		"nested":    `{"error":{"code":"X","message":"` + long + `"}}`,
		"3-byte":    strings.Repeat("\u20ac", 300),
		"mixed cut": "a" + long,
	} {
		e := parseWorkflowAPIError(500, []byte(body))
		assert.LessOrEqual(t, len(e.message), maxWorkflowErrorText, name)
		assert.True(t, utf8.ValidString(e.message), "%s: no split sequence", name)
		assert.NotEmpty(t, e.message, name)
	}
}

func TestWorkflowOutput_ControlCharactersNeverReachTheTerminal(t *testing.T) {
	list := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"count": 1, "workflows": []any{
		map[string]any{"name": "w\x1b[31m", "version": "1\x1b[2J", "steps": []any{}, "origin_tenant": "o\x07", "inherited": true,
			"shared_version": "1\x1b[0m", "read_only": true, "shared": map[string]any{"version": "v\x1b[1m"}}}}))
	status := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"id": "e\x1b[1m", "workflow_name": "w\x1b[2J", "tenant_id": "t\x07", "status": "s\x1b[0m", "current_step": "c\x1b[0m",
		"start_time": "2030-01-02T03:04:05Z", "error": "boom\x1b[2J",
		"run_record": map[string]any{"started_by": map[string]any{"kind": "k\x1b[1m", "id": "i\x07"}, "authority": "a\x1b[1m",
			"version": "v\x1b[1m", "owner_tenant": "o\x1b[1m", "shared": true}}))
	share := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"owner_tenant": "o\x1b[1m", "name": "n\x1b[2J", "version": "v\x07", "content_hash": "h\x1b[0m"}))
	unshare := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"unshared": "n\x1b[2J", "version": "v\x07"}))

	for name, args := range map[string][]string{
		"list":    {"workflow", "list", "--url", list.URL},
		"status":  {"workflow", "status", "exec_1_1", "--workflow", "patch", "--url", status.URL},
		"share":   {"workflow", "share", "patch", "--version", "1.2.0", "--url", share.URL},
		"unshare": {"workflow", "unshare", "patch", "--url", unshare.URL},
	} {
		out, err := runWorkflowStored(t, args...)
		require.NoError(t, err, name)
		assert.NotEmpty(t, out, name)
		for _, bad := range []string{"\x1b", "\x07"} {
			assert.NotContains(t, out, bad, name)
		}
		assert.Contains(t, out, `\x1b`, "%s: escaped, not dropped", name)
	}
}

// The workflow list notes, in NOTE, what to publish for an entry whose publication does
// not verify, and nothing for one that verifies; a refused run prints the controller's
// sentence of why, with the code.
func TestWorkflowList_PublicationStateNote(t *testing.T) {
	steps := []any{map[string]any{"name": "s1"}}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"count": 5, "workflows": []any{
		map[string]any{"name": "report", "version": "1.0.0", "steps": steps, "publication_state": map[string]any{
			"verifies": false, "reason": "called_not_verified", "called": map[string]any{"name": "leaf", "version": "1.0.0"},
			"publish_first": []any{map[string]any{"name": "leaf", "version": "1.0.0"}, map[string]any{"name": "middle", "version": "2.0.0"}}}},
		map[string]any{"name": "fine", "version": "1.0.0", "steps": steps, "publication_state": map[string]any{"verifies": true}},
		map[string]any{"name": "revoked", "version": "1.0.0", "steps": steps, "publication_state": map[string]any{"verifies": false, "reason": "revoked"}},
		map[string]any{"name": "legacy", "version": "1.0.0", "steps": steps, "publication_state": map[string]any{"verifies": false, "reason": "calls_not_bound",
			"publish_first": []any{map[string]any{"name": "a"}, map[string]any{"name": "b"}}}},
		map[string]any{"name": "deep", "version": "1.0.0", "steps": steps, "publication_state": map[string]any{"verifies": false, "reason": "calls_over_limit"}},
	}}))
	out, err := runWorkflowStored(t, "workflow", "list", "--url", ts.URL)
	require.NoError(t, err)
	assert.Regexp(t, `report\s+1\.0\.0\s+1\s+-\s+publish again after: leaf 1\.0\.0, then middle 2\.0\.0 \(called_not_verified\)$`, rowWith(t, out, "report"))
	assert.Regexp(t, `fine\s+1\.0\.0\s+1\s+-\s+-$`, rowWith(t, out, "fine"))
	assert.Regexp(t, `revoked\s+1\.0\.0\s+1\s+-\s+publish again \(revoked\)$`, rowWith(t, out, "revoked"))
	assert.Regexp(t, `legacy\s+1\.0\.0\s+1\s+-\s+publish again after: a, b \(calls_not_bound\)$`, rowWith(t, out, "legacy"),
		"the workflows of calls_not_bound come in no order: not joined with then")
	assert.Regexp(t, `deep\s+1\.0\.0\s+1\s+-\s+change the calls \(calls_over_limit\)$`, rowWith(t, out, "deep"))

	refused := newBodyServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{"code": "WORKFLOW_PUBLICATION_NOT_VERIFIED",
		"error": "x", "publication": map[string]any{"verifies": false, "reason": "calls_not_bound", "message": "Publish middle\x1b[31m first."}}))
	_, err = runWorkflowStored(t, "workflow", "execute", "wf", "--url", refused.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "run workflow: nothing ran: Publish middle")
	assert.Contains(t, err.Error(), "(WORKFLOW_PUBLICATION_NOT_VERIFIED)")
	assert.NotContains(t, err.Error(), "\x1b", "controller text never reaches the terminal raw")

	grant := newBodyServer(t, respondTriggerJSON(t, http.StatusConflict, map[string]any{"error": map[string]any{
		"code": "WORKFLOW_CALLS_OTHER_WORKFLOWS", "message": "x",
		"details": map[string]any{"publication": map[string]any{"verifies": false, "reason": "calls_not_bound", "message": "Publish this version again."}}}}))
	_, err = runWorkflowStored(t, "workflow", "execute", "wf", "--url", grant.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nothing ran: Publish this version again. (WORKFLOW_CALLS_OTHER_WORKFLOWS)")
}
