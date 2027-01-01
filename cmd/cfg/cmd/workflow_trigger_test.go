// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var triggerVerbNames = []string{"list", "show", "executions", "disable", "enable"}

// triggerOwnershipVerbNames are the verbs that act on trigger ownership; they take flags and bodies the
// verbs above do not, so the shared error-status table leaves them out.
var triggerOwnershipVerbNames = []string{"create", "claim", "set", "run", "delete"}

// resetWorkflowTriggerFlags puts the trigger flags and the root flags the presence test sets
// back to their defaults with Changed cleared; the cobra commands are package singletons.
func resetWorkflowTriggerFlags() {
	workflowURL, workflowTLSInsecure, workflowServerName, workflowTriggerLimit = "", false, "", 50
	workflowTriggerAttention, workflowTriggerOwnVersion, workflowTriggerOwnScope, workflowTriggerOwnGrant = "", "", "", ""
	workflowTriggerOwnTenants, workflowTriggerOwnOwnerAuthority, workflowTriggerOwnScheduleOn = nil, false, false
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
	for _, sub := range workflowTriggerCmd.Commands() {
		sub.Flags().VisitAll(reset)
	}
	for _, c := range []*cobra.Command{workflowTriggerCmd, workflowCmd, rootCmd} {
		reset(c.Flags().Lookup("help"))
	}
	for _, name := range []string{"output", "verbose", "authenticator", "bundle", "no-bundle"} {
		reset(rootCmd.PersistentFlags().Lookup(name))
	}
}

// runTriggerCmd runs cfg with args through the real root command and returns what it printed.
func runTriggerCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	resetWorkflowTriggerFlags()
	t.Cleanup(func() {
		resetWorkflowTriggerFlags()
		rootCmd.SetArgs(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
	})
	var out, errOut bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs(args)
	err := rootCmd.Execute()
	return out.String(), err
}

type triggerRequest struct{ method, path, query string }

// triggerServer records every request and answers with handler.
type triggerServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []triggerRequest
}

func newTriggerServer(t *testing.T, handler http.HandlerFunc) *triggerServer {
	t.Helper()
	ts := &triggerServer{}
	ts.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.mu.Lock()
		ts.reqs = append(ts.reqs, triggerRequest{r.Method, r.URL.EscapedPath(), r.URL.RawQuery})
		ts.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts
}

func (ts *triggerServer) requests() []triggerRequest {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return append([]triggerRequest(nil), ts.reqs...)
}

func writeTriggerJSON(t *testing.T, w http.ResponseWriter, status int, body any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	assert.NoError(t, json.NewEncoder(w).Encode(body))
}

func respondTriggerJSON(t *testing.T, status int, body any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { writeTriggerJSON(t, w, status, body) }
}

// triggerNotFoundBody is the route's real 404 body.
func triggerNotFoundBody() map[string]any {
	return map[string]any{"error": "Trigger not found", "timestamp": "2030-01-02T03:04:05Z", "details": "trigger not found"}
}

func scheduleTrigger(id, name string, next *time.Time) map[string]any {
	sched := map[string]any{"cron_expression": "0 2 * * *", "enabled": true}
	if next != nil {
		sched["next_execution"] = next
	}
	return map[string]any{"id": id, "name": name, "type": "schedule", "status": "active",
		"tenant_id": "t1", "workflow_name": "backup-wf", "schedule": sched}
}

func rowWith(t *testing.T, out, needle string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, needle) {
			return line
		}
	}
	require.Failf(t, "row not found", "no line with %q in:\n%s", needle, out)
	return ""
}

func TestWorkflowTriggerList_PrintsStatusAndNextRun(t *testing.T) {
	ciReportOnFailure(t)
	next := time.Date(2030, 5, 6, 7, 8, 9, 0, time.FixedZone("x", 3600))
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"triggers": []any{
			scheduleTrigger("trg-sched", "nightly", &next),
			map[string]any{"id": "trg-hook", "name": "on-alert", "type": "webhook", "status": "inactive",
				"tenant_id": "t1", "workflow_name": "alert-wf"},
			scheduleTrigger("trg-nonext", "paused-sched", nil),
		},
		"count": 3,
	}))

	out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
	require.NoError(t, err)

	require.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers", ""}}, ts.requests())
	assert.Regexp(t, `^ID\s+NAME\s+TYPE\s+STATUS\s+WORKFLOW\s+NEXT RUN\s+VERSION\s+OWNER\s+RUNS IN\s+RUNS AS\s+ATTENTION\n`, out)
	// An old controller reports no ownership: each new column is "-".
	const noOwnership = `\s+-\s+-\s+-\s+-\s+-$`
	assert.Regexp(t, `trg-sched\s+nightly\s+schedule\s+active\s+backup-wf\s+2030-05-06T06:08:09Z`+noOwnership, rowWith(t, out, "trg-sched"))
	assert.Regexp(t, `trg-hook\s+on-alert\s+webhook\s+inactive\s+alert-wf\s+-`+noOwnership, rowWith(t, out, "trg-hook"))
	assert.Regexp(t, `trg-nonext\s+paused-sched\s+schedule\s+active\s+backup-wf\s+-`+noOwnership, rowWith(t, out, "trg-nonext"))

	t.Run("empty", func(t *testing.T) {
		empty := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{}, "count": 0}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", empty.URL)
		require.NoError(t, err)
		assert.Equal(t, "No triggers.\n", out)
	})
}

func TestWorkflowTriggerList_SortedByNameThenID(t *testing.T) {
	ciReportOnFailure(t)
	mk := func(id, name string) map[string]any {
		return map[string]any{"id": id, "name": name, "type": "webhook", "status": "active", "workflow_name": "w"}
	}
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
		"triggers": []any{mk("z1", "beta"), mk("b2", "alpha"), mk("a2", "beta"), mk("c1", "alpha")}, "count": 4,
	}))
	out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
	require.NoError(t, err)

	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n")[1:] {
		ids = append(ids, strings.Fields(line)[0])
	}
	assert.Equal(t, []string{"b2", "c1", "a2", "z1"}, ids)
}

func TestWorkflowTriggerDisable_PostsDisableAndPrintsStatus(t *testing.T) {
	ciReportOnFailure(t)
	t.Run("status from response", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK,
			map[string]string{"message": "Trigger disabled successfully", "trigger_id": "trg-1", "status": "inactive"}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "disable", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Equal(t, "Trigger trg-1 disabled (status: inactive)\n", out)
		assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/triggers/trg-1/disable", ""}}, ts.requests())
	})
	t.Run("status is not a fixed word", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]string{"status": "paused"}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "disable", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Equal(t, "Trigger trg-1 disabled (status: paused)\n", out)
	})
	t.Run("not found", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, triggerNotFoundBody()))
		_, err := runTriggerCmd(t, "workflow", "trigger", "disable", "trg-9", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "trg-9")
		assert.Contains(t, err.Error(), "not found")
	})
}

func TestWorkflowTriggerEnable_PostsEnableAndPrintsStatus(t *testing.T) {
	ciReportOnFailure(t)
	t.Run("status from response", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK,
			map[string]string{"message": "Trigger enabled successfully", "trigger_id": "trg-1", "status": "active"}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "enable", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Equal(t, "Trigger trg-1 enabled (status: active)\n", out)
		assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/triggers/trg-1/enable", ""}}, ts.requests())
	})
	t.Run("status is not a fixed word", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]string{"status": "paused"}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "enable", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Equal(t, "Trigger trg-1 enabled (status: paused)\n", out)
	})
	t.Run("not found", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, triggerNotFoundBody()))
		_, err := runTriggerCmd(t, "workflow", "trigger", "enable", "trg-9", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "trg-9")
		assert.Contains(t, err.Error(), "not found")
	})
}

func executionsBody(execs ...any) map[string]any {
	return map[string]any{"trigger_id": "trg-1", "executions": execs, "count": len(execs), "limit": 5}
}

func TestWorkflowTriggerExecutions_PrintsWorkflowExecutionID(t *testing.T) {
	ciReportOnFailure(t)
	start := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	end := start.Add(time.Minute)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, executionsBody(
		map[string]any{"id": "ex-run", "trigger_id": "trg-1", "status": "running", "start_time": start.Add(time.Hour)},
		map[string]any{"id": "ex-fail", "trigger_id": "trg-1", "status": "failed", "tenant_id": "client-1", "start_time": start, "end_time": end,
			"workflow_execution_id": "wfx-77", "error": "step two broke"},
	)))

	out, err := runTriggerCmd(t, "workflow", "trigger", "executions", "trg-1", "--limit", "5", "--url", ts.URL)
	require.NoError(t, err)

	assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers/trg-1/executions", "limit=5"}}, ts.requests())
	assert.Regexp(t, `^ID\s+STATUS\s+TENANT\s+STARTED\s+ENDED\s+WORKFLOW EXECUTION\s+ERROR\n`, out)
	assert.Regexp(t, `ex-fail\s+failed\s+client-1\s+2030-01-02T03:04:05Z\s+2030-01-02T03:05:05Z\s+wfx-77\s+step two broke$`, rowWith(t, out, "ex-fail"))
	assert.Regexp(t, `ex-run\s+running\s+-\s+2030-01-02T04:04:05Z\s+-\s+-\s+-$`, rowWith(t, out, "ex-run"))
	assert.Less(t, strings.Index(out, "ex-run"), strings.Index(out, "ex-fail"), "route order is kept")

	t.Run("empty", func(t *testing.T) {
		empty := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, executionsBody()))
		out, err := runTriggerCmd(t, "workflow", "trigger", "executions", "trg-1", "--url", empty.URL)
		require.NoError(t, err)
		assert.Equal(t, "No executions.\n", out)
	})
}

func TestWorkflowTriggerExecutions_LimitHandling(t *testing.T) {
	ciReportOnFailure(t)
	t.Run("default is 50", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, executionsBody()))
		_, err := runTriggerCmd(t, "workflow", "trigger", "executions", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers/trg-1/executions", "limit=50"}}, ts.requests())
	})
	for _, limit := range []string{"0", "-1"} {
		t.Run("refused "+limit, func(t *testing.T) {
			ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, executionsBody()))
			_, err := runTriggerCmd(t, "workflow", "trigger", "executions", "trg-1", "--limit", limit, "--url", ts.URL)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "--limit")
			assert.Empty(t, ts.requests())
		})
	}
}

func TestWorkflowTriggerShow_PrintsFields(t *testing.T) {
	ciReportOnFailure(t)
	next := time.Date(2030, 5, 6, 7, 8, 9, 0, time.UTC)
	last := next.Add(-24 * time.Hour)

	t.Run("schedule trigger", func(t *testing.T) {
		body := scheduleTrigger("trg-1", "nightly", &next)
		body["schedule"].(map[string]any)["last_execution"] = last
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, body))
		out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-1", "--url", ts.URL)
		require.NoError(t, err)

		assert.Equal(t, []triggerRequest{{http.MethodGet, "/api/v1/triggers/trg-1", ""}}, ts.requests())
		want := []string{`id:\s+trg-1`, `name:\s+nightly`, `type:\s+schedule`, `status:\s+active`, `workflow:\s+backup-wf`,
			`cron:\s+0 2 \* \* \*`, `schedule_enabled:\s+true`, `last_run:\s+2030-05-05T07:08:09Z`, `next_run:\s+2030-05-06T07:08:09Z`,
			// An old controller reports no ownership: each ownership row is "-".
			`owner:\s+-`, `version:\s+-`, `runs_in:\s+-`, `runs_as:\s+-`, `authorized_by:\s+-`, `authorized_at:\s+-`,
			`attention:\s+-`, `stopped:\s+-`, `last_fire:\s+-`}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		require.Len(t, lines, len(want))
		for i, w := range want {
			assert.Regexp(t, `^`+w+`$`, lines[i])
		}
		assert.NotContains(t, out, "ownerless")
	})

	t.Run("schedule without last or next execution", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, scheduleTrigger("trg-3", "idle", nil)))
		out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-3", "--url", ts.URL)
		require.NoError(t, err)
		assert.Regexp(t, `(?m)^last_run:\s+-$`, out)
		assert.Regexp(t, `(?m)^next_run:\s+-$`, out)
	})

	t.Run("ownerless, no schedule", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{
			"id": "trg-2", "name": "hook", "type": "webhook", "status": "inactive", "workflow_name": "w", "ownerless": true}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "show", "trg-2", "--url", ts.URL)
		require.NoError(t, err)
		assert.Regexp(t, `(?m)^ownerless:\s+true$`, out)
		assert.NotContains(t, out, "cron")
		assert.NotContains(t, out, "next_run")
	})
}

func TestWorkflowTriggerCmd_HelpListsVerbs(t *testing.T) {
	ciReportOnFailure(t)
	out, err := runTriggerCmd(t, "workflow", "trigger", "--help")
	require.NoError(t, err)
	_, after, found := strings.Cut(out, "Available Commands:\n")
	require.True(t, found, out)
	block, _, _ := strings.Cut(after, "\n\n")
	var listed []string
	for _, line := range strings.Split(block, "\n") {
		listed = append(listed, strings.Fields(line)[0])
	}
	assert.ElementsMatch(t, append(append([]string{}, triggerVerbNames...), triggerOwnershipVerbNames...), listed)

	for _, helpArgs := range [][]string{{"workflow", "trigger", "--help"}, {"workflow", "trigger", "list", "--help"}} {
		t.Run("a real run after "+strings.Join(helpArgs, " "), func(t *testing.T) {
			ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{}}))
			_, err := runTriggerCmd(t, helpArgs...)
			require.NoError(t, err)
			_, err = runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
			require.NoError(t, err)
			assert.Len(t, ts.requests(), 1)
		})
	}
}

func TestWorkflowTrigger_NotFoundNamesID(t *testing.T) {
	ciReportOnFailure(t)
	for _, verb := range []string{"show", "executions"} {
		t.Run(verb, func(t *testing.T) {
			ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, triggerNotFoundBody()))
			_, err := runTriggerCmd(t, "workflow", "trigger", verb, "trg-9", "--url", ts.URL)
			require.Error(t, err)
			assert.Contains(t, err.Error(), `trigger "trg-9" not found`)
		})
	}
}

func TestWorkflowTrigger_ErrorStatuses(t *testing.T) {
	ciReportOnFailure(t)
	cases := []struct {
		status int
		body   map[string]any
		text   string
	}{
		{http.StatusInternalServerError, map[string]any{"error": "Failed to list triggers", "timestamp": "2030-01-02T03:04:05Z"}, "Failed to list triggers"},
		{http.StatusForbidden, map[string]any{"error": "permission denied", "timestamp": "2030-01-02T03:04:05Z"}, "permission denied"},
	}
	for _, tc := range cases {
		for _, verb := range triggerVerbNames {
			t.Run(http.StatusText(tc.status)+" "+verb, func(t *testing.T) {
				ts := newTriggerServer(t, respondTriggerJSON(t, tc.status, tc.body))
				_, err := runTriggerCmd(t, triggerVerbArgs(verb, ts.URL)...)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "controller returned "+strconv.Itoa(tc.status)+" "+http.StatusText(tc.status))
				assert.Contains(t, err.Error(), tc.text)
			})
		}
	}

	t.Run("404 on list is not a missing trigger", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusNotFound, triggerNotFoundBody()))
		_, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "controller returned 404")
		assert.NotContains(t, err.Error(), `trigger "" not found`)
	})
}

// triggerVerbArgs is the command line of one verb against url, with a plain id where the verb takes one.
func triggerVerbArgs(verb, url string) []string {
	args := []string{"workflow", "trigger", verb}
	if verb != "list" {
		args = append(args, "trg-1")
	}
	return append(args, "--url", url)
}

func TestWorkflowTrigger_ReasonPhraseIsFiltered(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if !assert.NoError(t, err) {
			return
		}
		defer func() { assert.NoError(t, conn.Close()) }()
		_, err = buf.WriteString("HTTP/1.1 500 \x1b[31mBoom\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		assert.NoError(t, err)
		assert.NoError(t, buf.Flush())
	})
	_, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "\x1b")
	assert.Contains(t, err.Error(), "?[31mBoom")
}

func TestWorkflowTrigger_EmptyCollections(t *testing.T) {
	ciReportOnFailure(t)
	bodies := map[string]string{"null": `{"count":0,"TOKEN":null}`, "missing key": `{"count":0}`}
	for name, body := range bodies {
		for _, c := range []struct{ verb, key, want string }{
			{"list", "triggers", "No triggers.\n"}, {"executions", "executions", "No executions.\n"},
		} {
			t.Run(c.verb+" "+name, func(t *testing.T) {
				ts := newTriggerServer(t, func(w http.ResponseWriter, _ *http.Request) {
					_, err := io.WriteString(w, strings.ReplaceAll(body, "TOKEN", c.key))
					assert.NoError(t, err)
				})
				out, err := runTriggerCmd(t, triggerVerbArgs(c.verb, ts.URL)...)
				require.NoError(t, err)
				assert.Equal(t, c.want, out)
			})
		}
	}
	t.Run("empty body", func(t *testing.T) {
		ts := newTriggerServer(t, func(http.ResponseWriter, *http.Request) {})
		_, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse response")
	})
}

func TestWorkflowTrigger_SizeCaps(t *testing.T) {
	ciReportOnFailure(t)
	const limit = 16
	t.Run("a body of exactly the cap decodes", func(t *testing.T) {
		var out map[string]string
		require.NoError(t, readTriggerJSON(strings.NewReader(`{"a":"12345678"}`), limit, &out))
		assert.Equal(t, "12345678", out["a"])
	})
	t.Run("a body over the cap is refused, not cut", func(t *testing.T) {
		var out map[string]string
		err := readTriggerJSON(strings.NewReader(`{"a":"123456789"}`), limit, &out)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "controller response is larger than 16 bytes")
		assert.Nil(t, out)
	})
	t.Run("a malformed body is a parse error", func(t *testing.T) {
		var out map[string]string
		err := readTriggerJSON(strings.NewReader(`{"a":`), limit, &out)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse response")
	})
	t.Run("an error body is cut and marked only past the cap", func(t *testing.T) {
		assert.Equal(t, strings.Repeat("x", limit), readTriggerErrorBody(strings.NewReader(strings.Repeat("x", limit)), limit))
		assert.Equal(t, strings.Repeat("x", limit)+" [truncated]", readTriggerErrorBody(strings.NewReader(strings.Repeat("x", limit+1)), limit))
		assert.Equal(t, strings.Repeat("x", limit-1)+" [truncated]", readTriggerErrorBody(strings.NewReader(strings.Repeat("x", limit-1)+"é"), limit), "the cut splits no character")
	})
}

func TestWorkflowTriggerShow_RefusesAnotherObject(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK,
		map[string]string{"status": "healthy", "timestamp": "2030-01-02T03:04:05Z", "service": "workflow-trigger-api"}))
	out, err := runTriggerCmd(t, "workflow", "trigger", "show", "health", "--url", ts.URL)
	require.Error(t, err)
	assert.Equal(t, `controller did not return trigger "health" (got id "")`, err.Error())
	assert.Empty(t, out)
}

func TestWorkflowTrigger_BidiAndInvisibleCharactersAreReplaced(t *testing.T) {
	ciReportOnFailure(t)
	const bad = "\u202e"
	start := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	assertClean := func(t *testing.T, out string) {
		t.Helper()
		for _, r := range []string{"\u202e", "\u200b", "\u2028"} {
			assert.NotContains(t, out, r)
		}
	}
	t.Run("list", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"triggers": []any{
			map[string]any{"id": "trg-1", "name": "a" + bad + "b\u200bc", "type": "webhook", "status": "active", "workflow_name": "w"}}}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
		require.NoError(t, err)
		assertClean(t, out)
		assert.Contains(t, out, "a?b?c")
	})
	t.Run("executions", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, executionsBody(
			map[string]any{"id": "ex-1", "status": "failed", "start_time": start, "error": "x\u2028y"})))
		out, err := runTriggerCmd(t, "workflow", "trigger", "executions", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assertClean(t, out)
		assert.Contains(t, out, "x?y")
	})
	t.Run("enable", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]string{"status": bad + "evil"}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "enable", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assertClean(t, out)
		assert.Equal(t, "Trigger trg-1 enabled (status: ?evil)\n", out)
	})
}

func TestWorkflowTrigger_MalformedJSON(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, err := w.Write([]byte(`{"triggers": [`))
		assert.NoError(t, err)
	})
	_, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse response")
}

func TestWorkflowTrigger_ControlCharactersNeverReachTheTerminal(t *testing.T) {
	ciReportOnFailure(t)
	esc := "\x1b[31mred"
	start := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

	t.Run("list", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]any{"count": 1, "triggers": []any{
			map[string]any{"id": "trg-1", "name": esc, "type": "webhook", "status": "active", "workflow_name": "w"}}}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
		require.NoError(t, err)
		assert.NotContains(t, out, "\x1b")
		assert.Contains(t, out, "?[31mred")
	})
	t.Run("executions", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, executionsBody(
			map[string]any{"id": "ex-1", "status": "failed", "start_time": start, "error": esc})))
		out, err := runTriggerCmd(t, "workflow", "trigger", "executions", "trg-1", "--url", ts.URL)
		require.NoError(t, err)
		assert.NotContains(t, out, "\x1b")
		assert.Contains(t, out, "?[31mred")
	})
	t.Run("id and status echoed by enable", func(t *testing.T) {
		ts := newTriggerServer(t, respondTriggerJSON(t, http.StatusOK, map[string]string{"status": esc}))
		out, err := runTriggerCmd(t, "workflow", "trigger", "enable", "trg\x1b1", "--url", ts.URL)
		require.NoError(t, err)
		assert.Equal(t, "Trigger trg?1 enabled (status: ?[31mred)\n", out)
		assert.Equal(t, []triggerRequest{{http.MethodPost, "/api/v1/triggers/trg%1B1/enable", ""}}, ts.requests())
	})
	t.Run("error body", func(t *testing.T) {
		ts := newTriggerServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, err := w.Write([]byte("upstream " + esc))
			assert.NoError(t, err)
		})
		_, err := runTriggerCmd(t, "workflow", "trigger", "list", "--url", ts.URL)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "\x1b")
		assert.Contains(t, err.Error(), "upstream ?[31mred")
	})
}

// triggerAnswer is a body valid for every id-taking verb, chosen by route.
func triggerAnswer(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			writeTriggerJSON(t, w, http.StatusOK, map[string]string{"status": "active"})
		case strings.HasSuffix(r.URL.Path, "/executions"):
			writeTriggerJSON(t, w, http.StatusOK, executionsBody())
		default:
			writeTriggerJSON(t, w, http.StatusOK, map[string]any{"id": strings.TrimPrefix(r.URL.Path, "/api/v1/triggers/"), "name": "n", "type": "webhook", "status": "active", "workflow_name": "w"})
		}
	}
}

func TestWorkflowTrigger_IDEscapedInPath(t *testing.T) {
	ciReportOnFailure(t)
	verbs := []struct{ verb, suffix string }{{"show", ""}, {"executions", "/executions"}, {"disable", "/disable"}, {"enable", "/enable"}}

	for _, v := range verbs {
		t.Run(v.verb+" refused", func(t *testing.T) {
			for _, id := range []string{"a/b", "..", "../x", ".", `a\b`, ""} {
				ts := newTriggerServer(t, triggerAnswer(t))
				_, err := runTriggerCmd(t, "workflow", "trigger", v.verb, id, "--url", ts.URL)
				require.Error(t, err, "id %q", id)
				assert.Contains(t, err.Error(), "invalid", "id %q", id)
				assert.Empty(t, ts.requests(), "id %q", id)
			}
		})
		t.Run(v.verb+" escaped", func(t *testing.T) {
			plain := newTriggerServer(t, triggerAnswer(t))
			_, err := runTriggerCmd(t, "workflow", "trigger", v.verb, "plain", "--url", plain.URL)
			require.NoError(t, err)
			require.Len(t, plain.requests(), 1)
			segments := strings.Count(plain.requests()[0].path, "/")

			for _, id := range []string{"my trigger", "a?b", "a%2Fb", "a#b"} {
				ts := newTriggerServer(t, triggerAnswer(t))
				_, err := runTriggerCmd(t, "workflow", "trigger", v.verb, id, "--url", ts.URL)
				require.NoError(t, err, "id %q", id)
				reqs := ts.requests()
				require.Len(t, reqs, 1, "id %q", id)
				assert.Equal(t, "/api/v1/triggers/"+url.PathEscape(id)+v.suffix, reqs[0].path, "id %q", id)
				assert.Equal(t, segments, strings.Count(reqs[0].path, "/"), "id %q", id)
			}
		})
	}
}

func TestWorkflowTriggerList_RejectsArguments(t *testing.T) {
	ciReportOnFailure(t)
	ts := newTriggerServer(t, triggerAnswer(t))
	_, err := runTriggerCmd(t, "workflow", "trigger", "list", "extra", "--url", ts.URL)
	require.Error(t, err)
	assert.Empty(t, ts.requests())
}

func TestWorkflowTriggerEnable_AnswersPresenceChallenge(t *testing.T) {
	ciReportOnFailure(t)
	for _, tc := range []struct{ id, path string }{
		{"trg-1", "/api/v1/triggers/trg-1/enable"},
		{"my trigger", "/api/v1/triggers/my%20trigger/enable"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			testWorkflowTriggerEnableAnswersPresenceChallenge(t, tc.id, tc.path)
		})
	}
}

func testWorkflowTriggerEnableAnswersPresenceChallenge(t *testing.T, id, path string) {
	pc := newPresenceController(t)
	g := guardPresenceRoute(t, pc, path, "trigger:manage", http.StatusOK, map[string]string{"trigger_id": id, "status": "active"})

	out, err := runTriggerCmd(t, "workflow", "trigger", "enable", id, "--authenticator", "agent-1")
	require.NoError(t, err)

	assert.Equal(t, "Trigger "+id+" enabled (status: active)\n", out)
	g.assertAnswered(t, pc, "trigger:manage", path, nil)
}

func TestTriggerTime_NilAndZeroPrintDash(t *testing.T) {
	ciReportOnFailure(t)
	var zero time.Time
	assert.Equal(t, "-", triggerTime(nil))
	assert.Equal(t, "-", triggerTime(&zero))
}
