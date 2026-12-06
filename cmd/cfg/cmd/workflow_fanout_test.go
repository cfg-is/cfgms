// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testFanoutID = "fo_0123456789abcdef0123456789abcdef"

func fanoutStartedBody(targets ...any) map[string]any {
	return map[string]any{"fanout_id": testFanoutID, "workflow_name": "patch", "version": "1.2.0",
		"origin_tenant": "msp-a", "started_at": "2030-01-02T03:04:05Z", "targets": targets}
}

func fanoutTarget(tenant, status, exec, reason string) map[string]any {
	m := map[string]any{"tenant_id": tenant, "status": status}
	if exec != "" {
		m["execution_id"] = exec
	}
	if reason != "" {
		m["reason"] = reason
	}
	return m
}

func TestWorkflowFanoutCommandTree(t *testing.T) {
	for verb, flags := range map[string][]string{
		"fanout":        {"tenants", "all-clients", "input", "url", "tls-insecure", "server-name"},
		"fanout-status": {"url"},
		"fanout-list":   {"url"},
	} {
		sub, _, err := workflowCmd.Find([]string{verb})
		require.NoError(t, err, verb)
		require.Equal(t, verb, sub.Name())
		for _, f := range flags {
			assert.NotNil(t, sub.Flags().Lookup(f), "cfg workflow %s must have --%s", verb, f)
		}
	}
	assert.Contains(t, workflowFanoutCmd.Long, "SOME RUNS DID START")
	assert.Contains(t, workflowFanoutCmd.Long, "suspended")
}

func TestWorkflowFanout_RequestBodies(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, fanoutStartedBody(fanoutTarget("c1", "started", "exec_1_1", ""))))

	out, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/workflows/patch/fanout", ""}}, ts.requests())
	assert.JSONEq(t, `{"all_clients":true}`, ts.lastBody())
	assert.Regexp(t, `Fan-out ID:\s+`+testFanoutID, out)
	assert.Regexp(t, `Version:\s+1\.2\.0`, out)
	assert.Contains(t, out, "1 started, 0 refused")

	_, err = runWorkflowStored(t, "workflow", "fanout", "patch", "--tenants", "c1,c2", "--tenants", "c3", "--input", "ring=canary", "--input", "dry=true", "--url", ts.URL)
	require.NoError(t, err)
	assert.JSONEq(t, `{"tenants":["c1","c2","c3"],"inputs":{"ring":"canary","dry":true}}`, ts.lastBody())
}

func TestWorkflowFanout_TargetFlagsRefusedLocally(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, fanoutStartedBody()))
	cases := [][]string{
		{"--all-clients", "--tenants", "c1"},
		{},
		{"--tenants", "c1,,c2"},
		{"--tenants", ""},
		{"--input", "bad"},
	}
	for _, extra := range cases {
		args := append([]string{"workflow", "fanout", "patch", "--url", ts.URL}, extra...)
		if len(extra) == 2 && extra[0] == "--input" {
			args = append(args, "--all-clients")
		}
		_, err := runWorkflowStored(t, args...)
		require.Error(t, err, "%v", extra)
	}
	_, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--tenants", "c1", "--url", ts.URL)
	assert.Contains(t, err.Error(), "not both")
	_, err = runWorkflowStored(t, "workflow", "fanout", "patch", "--url", ts.URL)
	assert.Contains(t, err.Error(), "exactly one of")
	_, err = runWorkflowStored(t, "workflow", "fanout", "..", "--all-clients", "--url", ts.URL)
	require.Error(t, err)
	assert.Empty(t, ts.requests())
}

func TestWorkflowFanout_MixedOutcomeExitsNonZeroAfterPrintingTable(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, fanoutStartedBody(
		fanoutTarget("c1", "started", "exec_1_1", ""),
		fanoutTarget("c2", "refused", "", "start_refused"),
		fanoutTarget("c3", "started", "exec_3_1", ""))))

	out, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--url", ts.URL)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "1 of 3 tenants were refused and 2 started")
	assert.Contains(t, err.Error(), "not undone")
	assert.Regexp(t, `^Fan-out ID:`, out)
	assert.Regexp(t, `TENANT\s+STATUS\s+EXECUTION\s+REASON`, out)
	assert.Regexp(t, `c1\s+started\s+exec_1_1\s+-$`, rowWith(t, out, "c1 "))
	assert.Regexp(t, `c2\s+refused\s+-\s+start_refused$`, rowWith(t, out, "c2 "))
	assert.Less(t, strings.Index(out, "c1 "), strings.Index(out, "c3 "), "order as returned")
	assert.Contains(t, out, "2 started, 1 refused")
}

func TestWorkflowFanout_RefusalMessages(t *testing.T) {
	legacy := func(code string) map[string]any { return map[string]any{"error": "controller wording", "code": code} }
	cases := []struct {
		name   string
		status int
		body   map[string]any
		want   []string
	}{
		{"tenant not found", 404, map[string]any{"error": map[string]any{"code": "TENANT_NOT_FOUND", "message": "Tenant not found"}},
			[]string{"at least one named tenant is not available to you", "nothing was started"}},
		{"unavailable", 409, legacy("FANOUT_UNAVAILABLE"), []string{"root tenant cannot fan out", "FANOUT_UNAVAILABLE"}},
		{"invalid targets", 400, legacy("INVALID_FANOUT_TARGETS"), []string{"between 1 and 200 target tenants", "name them with --tenants, or use --all-clients in a tenant that has client tenants"}},
		{"ambiguous", 409, map[string]any{"error": "x", "code": "WORKFLOW_NAME_AMBIGUOUS", "holders": []string{"msp-a", "root"}},
			[]string{"held by more than one tenant (msp-a, root)", "nothing started"}},
		{"fields", 400, map[string]any{"error": "invalid workflow inputs", "fields": []any{map[string]any{"field": "ring", "message": "is required"}}},
			[]string{"invalid workflow inputs: ring: is required"}},
		{"unavailable engine", 503, map[string]any{"error": "workflow engine not available"},
			[]string{"controller returned status 503", "workflow engine not available"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := newBodyServer(t, respondTriggerJSON(t, tc.status, tc.body))
			out, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--url", ts.URL)
			require.Error(t, err)
			assert.Empty(t, out)
			assert.NotContains(t, err.Error(), "controller wording")
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
			assert.NotContains(t, err.Error(), "--origin", "fanout has no --origin flag")
		})
	}
}

func fanoutRecordBody(state string, targets ...any) map[string]any {
	return map[string]any{"fanout_id": testFanoutID, "workflow_name": "patch", "version": "1.2.0", "origin_tenant": "msp-a",
		"started_by": map[string]any{"kind": "user", "id": "acct"}, "started_at": "2030-01-02T03:04:05Z", "state": state, "targets": targets}
}

func liveTarget(tenant, exec, status, errText string) map[string]any {
	ex := map[string]any{"status": status, "start_time": "2030-01-02T03:04:06Z"}
	if status != "running" {
		ex["end_time"] = "2030-01-02T03:05:00Z"
	}
	if errText != "" {
		ex["error"] = errText
	}
	t := fanoutTarget(tenant, "started", exec, "")
	t["execution"] = ex
	return t
}

func TestWorkflowFanoutStatus_RendersEachTargetKind(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, fanoutRecordBody("complete",
		liveTarget("c1", "exec_1_1", "completed", ""),
		liveTarget("c2", "exec_2_1", "running", ""),
		fanoutTarget("c3", "refused", "", "start_refused"))))

	out, err := runWorkflowStored(t, "workflow", "fanout-status", testFanoutID, "--url", ts.URL)

	require.Error(t, err, "a refused target exits non-zero")
	assert.Contains(t, err.Error(), "1 of 3 tenants")
	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/workflows/fanouts/" + testFanoutID, ""}}, ts.requests())
	assert.Regexp(t, `State:\s+complete`, out)
	assert.Regexp(t, `TENANT\s+STATUS\s+EXECUTION\s+RUN STATUS\s+ENDED\s+ERROR`, out)
	assert.Regexp(t, `c1\s+started\s+exec_1_1\s+completed\s+2030-01-02T03:05:00Z\s+-$`, rowWith(t, out, "c1 "))
	assert.Regexp(t, `c2\s+started\s+exec_2_1\s+running\s+-\s+-$`, rowWith(t, out, "c2 "))
	assert.Regexp(t, `c3\s+refused\s+-\s+-\s+-\s+-$`, rowWith(t, out, "c3 "))
	assert.NotContains(t, out, "not attempted")
}

func TestWorkflowFanoutStatus_ExitCodes(t *testing.T) {
	clean := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, fanoutRecordBody("complete",
		liveTarget("c1", "exec_1_1", "completed", ""), liveTarget("c2", "exec_2_1", "running", ""))))
	_, err := runWorkflowStored(t, "workflow", "fanout-status", testFanoutID, "--url", clean.URL)
	require.NoError(t, err)

	failed := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, fanoutRecordBody("complete",
		liveTarget("c1", "exec_1_1", "failed", "step boom\x1b[2J"))))
	out, err := runWorkflowStored(t, "workflow", "fanout-status", testFanoutID, "--url", failed.URL)
	require.Error(t, err)
	assert.Contains(t, out, `step boom\x1b[2J`)
	assert.NotContains(t, out, "\x1b")
}

func TestWorkflowFanoutStatus_PendingTargetsAreSaidNotResumed(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, fanoutRecordBody("starting",
		liveTarget("c1", "exec_1_1", "completed", ""), fanoutTarget("c2", "pending", "", ""), fanoutTarget("c3", "pending", "", ""))))
	out, err := runWorkflowStored(t, "workflow", "fanout-status", testFanoutID, "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, out, "2 tenant(s) are pending: they were not attempted and are not resumed.")
	assert.Regexp(t, `c2\s+pending`, out)
	assert.Regexp(t, `State:\s+starting`, out)
}

func TestWorkflowFanoutStatus_IDShapeAndNotFound(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusNotFound, map[string]any{"error": "not found"}))
	for _, id := range []string{".", "..", "fo_short", strings.ToUpper(testFanoutID), "x/" + testFanoutID, "", testFanoutID + "0"} {
		_, err := runWorkflowStored(t, "workflow", "fanout-status", id, "--url", ts.URL)
		require.Error(t, err, "%q", id)
		assert.Contains(t, err.Error(), "invalid", "%q", id)
	}
	assert.Empty(t, ts.requests())
	_, err := runWorkflowStored(t, "workflow", "fanout-status", testFanoutID, "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestWorkflowFanoutList_Renders(t *testing.T) {
	rec := fanoutRecordBody("complete", fanoutTarget("c1", "started", "e1", ""), fanoutTarget("c2", "refused", "", "x"))
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"fanouts": []any{rec}, "count": 1}))
	out, err := runWorkflowStored(t, "workflow", "fanout-list", "--url", ts.URL)
	require.NoError(t, err)
	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/workflows/fanouts", ""}}, ts.requests())
	assert.Regexp(t, `^ID\s+WORKFLOW\s+VERSION\s+STARTED\s+STATE\s+TARGETS\n`, out)
	assert.Regexp(t, testFanoutID+`\s+patch\s+1\.2\.0\s+2030-01-02T03:04:05Z\s+complete\s+2$`, rowWith(t, out, testFanoutID))

	empty := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"fanouts": []any{}, "count": 0}))
	out, err = runWorkflowStored(t, "workflow", "fanout-list", "--url", empty.URL)
	require.NoError(t, err)
	assert.Equal(t, "No fan-outs.\n", out)
}

func TestWorkflowFanoutVerbs_JSONOutputPassesBodyThrough(t *testing.T) {
	cases := []struct {
		args   []string
		status int
		body   map[string]any
	}{
		{[]string{"fanout", "patch", "--all-clients"}, 202, fanoutStartedBody(fanoutTarget("c1", "started", "e1", ""))},
		{[]string{"fanout-status", testFanoutID}, 200, fanoutRecordBody("complete", liveTarget("c1", "e1", "completed", ""))},
		{[]string{"fanout-list"}, 200, map[string]any{"fanouts": []any{}, "count": 0}},
	}
	for _, tc := range cases {
		t.Run(tc.args[0], func(t *testing.T) {
			ts := newBodyServer(t, respondTriggerJSON(t, tc.status, tc.body))
			args := append(append([]string{"workflow"}, tc.args...), "--output", "json", "--url", ts.URL)
			out, err := runWorkflowStored(t, args...)
			require.NoError(t, err)
			want, _ := json.Marshal(tc.body)
			assert.JSONEq(t, string(want), out)
		})
	}
}

func TestWorkflowFanout_AnswersPresenceChallenge(t *testing.T) {
	const path = "/api/v1/workflows/patch/fanout"
	pc := newPresenceController(t)
	g := guardPresenceRoute(t, pc, path, "workflow:execute", http.StatusAccepted,
		fanoutStartedBody(fanoutTarget("c1", "started", "exec_1_1", "")))

	out, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--authenticator", "agent-1")
	require.NoError(t, err)

	assert.Contains(t, out, "1 started, 0 refused")
	g.assertAnswered(t, pc, "workflow:execute", path, []byte(`{"all_clients":true}`))
}

func TestWorkflowFanout_TransportErrorAfterSendSaysRunsMayHaveStarted(t *testing.T) {
	ts := newBodyServer(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close() // the request was read; the answer never comes
		}
	})
	out, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--url", ts.URL)
	require.Error(t, err)
	assert.Empty(t, out)
	assert.Len(t, ts.requests(), 1, "a POST is not sent again")
	assert.Contains(t, err.Error(), "The runs may have started")
	assert.Contains(t, err.Error(), "would start them again")
	assert.Contains(t, err.Error(), "cfg workflow fanout-list")
}

func TestWorkflowFanout_TimeoutIsRaisedForTheStartRequest(t *testing.T) {
	old := workflowFanoutTimeout
	workflowFanoutTimeout = 150 * time.Millisecond
	t.Cleanup(func() { workflowFanoutTimeout = old })
	assert.Equal(t, 5*time.Minute, old, "the shipped timeout fits 200 starts and exceeds the client's 30 seconds")

	ts := newBodyServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	})
	start := time.Now()
	_, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--url", ts.URL)
	require.Error(t, err)
	assert.Less(t, time.Since(start), 4*time.Second)
	assert.Contains(t, err.Error(), "The runs may have started", "the override applies to this request, and a timeout after the send is the unknown-outcome case")
}

func TestWorkflowFanout_RefusalBeforeTheSendIsNotCalledUnknown(t *testing.T) {
	ts := newBodyServer(t, respondTriggerJSON(t, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "TENANT_NOT_FOUND"}}))
	_, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--url", ts.URL)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "may have started")
}

func TestWorkflowFanout_UnreadableAcceptedAnswerSaysRunsMayHaveStarted(t *testing.T) {
	for name, body := range map[string]string{"not json": "<html>", "no fanout_id": `{"id":"` + testFanoutID + `","targets":[]}`} {
		t.Run(name, func(t *testing.T) {
			ts := newBodyServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte(body))
			})
			out, err := runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--url", ts.URL)
			require.Error(t, err)
			assert.Empty(t, out)
			assert.Contains(t, err.Error(), "no fanout_id")
			assert.Contains(t, err.Error(), "The runs may have started")
			assert.Contains(t, err.Error(), "cfg workflow fanout-list")
		})
	}
}

func TestWorkflowFanoutReads_RecordWithoutFanoutIDIsAnError(t *testing.T) {
	noID := fanoutRecordBody("complete", liveTarget("c1", "e1", "completed", ""))
	delete(noID, "fanout_id")
	noID["id"] = testFanoutID

	one := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, noID))
	for _, extra := range [][]string{{}, {"--output", "json"}} {
		out, err := runWorkflowStored(t, append([]string{"workflow", "fanout-status", testFanoutID, "--url", one.URL}, extra...)...)
		require.Error(t, err)
		assert.Empty(t, out)
		assert.Contains(t, err.Error(), "no fanout_id")
	}

	list := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"fanouts": []any{fanoutRecordBody("complete"), noID}, "count": 2}))
	for _, extra := range [][]string{{}, {"--output", "json"}} {
		out, err := runWorkflowStored(t, append([]string{"workflow", "fanout-list", "--url", list.URL}, extra...)...)
		require.Error(t, err)
		assert.Empty(t, out)
		assert.Contains(t, err.Error(), "fan-out 2 of the controller's list carries no fanout_id")
	}
}

func TestWorkflowFanout_ControllerTextCannotReachTheTerminal(t *testing.T) {
	rec := fanoutRecordBody("comp\x1b[2Jlete", fanoutTarget("c\x1b[1m1", "refused", "", "r\u202eeason"))
	rec["workflow_name"] = "wf\x1b[31m"
	list := newBodyServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"fanouts": []any{rec}, "count": 1}))
	out, err := runWorkflowStored(t, "workflow", "fanout-list", "--url", list.URL)
	require.NoError(t, err)
	assert.NotContains(t, out, "\x1b")
	assert.Contains(t, out, `wf\x1b[31m`)

	started := newBodyServer(t, respondTriggerJSON(t, http.StatusAccepted, fanoutStartedBody(fanoutTarget("c\x1b[1m1", "started", "e\x07", ""))))
	out, err = runWorkflowStored(t, "workflow", "fanout", "patch", "--all-clients", "--url", started.URL)
	require.NoError(t, err)
	assert.NotContains(t, out, "\x1b")
	assert.NotContains(t, out, "\x07")
}
