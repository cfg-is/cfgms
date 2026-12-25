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
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	wfpkg "github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// runWorkflowController answers the routes `cfg steward run-script` uses with the
// controller's shapes: the run-workflow state (envelope), the library-run envelope, the fleet resolve, the
// workflow execute (202, bare JSON), the execution read (bare JSON, variables.run_id
// set by the run step) and the run read. POST /api/v1/runs/script is never served:
// a request to it fails the test.
type runWorkflowController struct {
	t   *testing.T
	srv *httptest.Server

	mu      sync.Mutex
	state   string
	matches []map[string]any
	// pendingReads is how many execution reads answer "running" without a run_id.
	pendingReads int
	// execFailure, when set, ends the execution "failed" with this error and no run.
	execFailure string
	// executeStatus and executeBody, when set, refuse the execute.
	executeStatus int
	executeBody   map[string]any
	// holders, when set, are the libraries holding the script: a run-workflow read or
	// an execute without ?origin= naming one answers 409 WORKFLOW_NAME_AMBIGUOUS.
	holders []string
	// executeOnly models a principal that holds workflow:execute and nothing else: the
	// steward listing (steward:list), the execution read (workflow:read) and the run read
	// answer 403; the run-workflow read and the execute are served.
	executeOnly bool
	// envelopeMutate edits the library-run envelope before it is sent (nil: honest).
	envelopeMutate func(env *passkeySignedEnvelope)
	// runStatuses are the statuses GET /api/v1/runs/{id} answers, in order; the last repeats.
	runStatuses []string
	// ownTenant is the caller's own tenant, the run tenant of a request without ?tenant=;
	// empty models a caller whose run tenant the test does not set.
	ownTenant string
	// tenantIDs maps a ?tenant= value to the stored tenant ID the controller resolves it
	// to (a root-scoped caller's ?tenant=); a value not in it is its own ID.
	tenantIDs map[string]string
	// noRunTenant models a controller that does not send run_tenant on the run-workflow read.
	noRunTenant bool
	// jobs are the job records GET /api/v1/runs/{id}/jobs answers; nil answers one
	// completed job for each match.
	jobs []map[string]any
	// jobsStatus, when set, refuses the jobs read.
	jobsStatus int

	requests     []string // "METHOD path?query"
	executeQuery string
	gotExecute   map[string]any
	gotEnvelope  map[string]any
	envelope     passkeySignedEnvelope
	runReads     int
}

const (
	rwScript  = "patch-probe"
	rwVersion = "1.2.0"
	rwExecID  = "exec_rw_1"
	rwRunID   = "run-rw-1"
)

func newRunWorkflowController(t *testing.T) *runWorkflowController {
	t.Helper()
	c := &runWorkflowController{t: t, state: "published",
		matches: []map[string]any{{"id": "s1", "status": "online"}}, runStatuses: []string{"completed"}}
	c.srv = httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *runWorkflowController) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	line := r.Method + " " + r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		line += "?" + r.URL.RawQuery
	}
	c.requests = append(c.requests, line)
	wfID := wfpkg.ScriptRunWorkflowName(rwScript)
	path := r.URL.EscapedPath()
	if c.executeOnly && (path == "/api/v1/fleet/resolve" || strings.Contains(path, "/executions/") || strings.HasPrefix(path, "/api/v1/runs/")) {
		writeTriggerJSON(c.t, w, http.StatusForbidden, map[string]any{"error": "insufficient permissions", "code": "FORBIDDEN"})
		return
	}
	switch {
	case path == "/api/v1/runs/script":
		c.t.Errorf("cfg must not use POST /api/v1/runs/script")
		w.WriteHeader(http.StatusGone)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v1/scripts/") && strings.HasSuffix(path, "/run-workflow"):
		parts := strings.Split(path, "/")
		id, _ := url.PathUnescape(parts[4])
		if c.ambiguous(w, r) {
			return
		}
		version, _ := url.PathUnescape(parts[6])
		answer := map[string]any{"state": c.state, "workflow_id": wfpkg.ScriptRunWorkflowName(id),
			"workflow_version": version, "content_hash": "hash-1"}
		if runTenant := c.runTenant(r); runTenant != "" && !c.noRunTenant {
			answer["run_tenant"] = runTenant
		}
		writeRunAPIResponse(w, answer)
	case r.Method == http.MethodPost && path == "/api/v1/fleet/resolve":
		writeRunAPIResponse(w, c.matches)
	case r.Method == http.MethodPost && path == libraryRunEnvelopePath:
		c.serveEnvelope(w, r)
	case r.Method == http.MethodPost && path == "/api/v1/workflows/"+wfID+"/execute":
		raw, _ := io.ReadAll(r.Body)
		c.executeQuery = r.URL.RawQuery
		c.gotExecute = map[string]any{}
		_ = json.Unmarshal(raw, &c.gotExecute)
		if c.ambiguous(w, r) {
			return
		}
		if c.executeStatus != 0 {
			writeTriggerJSON(c.t, w, c.executeStatus, c.executeBody)
			return
		}
		writeTriggerJSON(c.t, w, http.StatusAccepted, map[string]any{"execution_id": rwExecID, "workflow_name": wfID, "status": "running"})
	case r.Method == http.MethodGet && path == "/api/v1/workflows/"+wfID+"/executions/"+rwExecID:
		switch {
		case c.execFailure != "":
			writeTriggerJSON(c.t, w, http.StatusOK, map[string]any{"id": rwExecID, "status": "failed", "error": c.execFailure, "variables": map[string]any{}})
		case c.pendingReads > 0:
			c.pendingReads--
			writeTriggerJSON(c.t, w, http.StatusOK, map[string]any{"id": rwExecID, "status": "running", "variables": map[string]any{"targets": "x"}})
		default:
			writeTriggerJSON(c.t, w, http.StatusOK, map[string]any{"id": rwExecID, "status": "completed", "variables": map[string]any{"run_id": rwRunID}})
		}
	case r.Method == http.MethodGet && path == "/api/v1/runs/"+rwRunID:
		status := c.runStatuses[min(c.runReads, len(c.runStatuses)-1)]
		c.runReads++
		writeRunAPIResponse(w, map[string]any{"run_id": rwRunID, "status": status, "job_count": 1,
			"completed_jobs": map[bool]int{true: 1}[status == "completed"], "failed_jobs": 0,
			"workflow_execution_id": rwExecID, "workflow_name": wfID})
	case r.Method == http.MethodGet && path == "/api/v1/runs/"+rwRunID+"/jobs":
		c.serveJobs(w)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// serveJobs answers the jobs read of the run.
func (c *runWorkflowController) serveJobs(w http.ResponseWriter) {
	if c.jobsStatus != 0 {
		writeTriggerJSON(c.t, w, c.jobsStatus, map[string]any{"error": "the store is busy"})
		return
	}
	jobs := c.jobs
	if jobs == nil {
		for _, m := range c.matches {
			jobs = append(jobs, map[string]any{"job_id": "job-" + m["id"].(string), "device_id": m["id"], "status": "completed"})
		}
	}
	writeRunAPIResponse(w, jobs)
}

// runTenant is the run tenant of r as the controller resolves it: the stored ID of the
// tenant ?tenant= names, else the caller's own tenant.
func (c *runWorkflowController) runTenant(r *http.Request) string {
	named := r.URL.Query().Get("tenant")
	if named == "" {
		return c.ownTenant
	}
	if id, ok := c.tenantIDs[named]; ok {
		return id
	}
	return named
}

// serveEnvelope builds the library-run envelope as the controller does: the canonical
// library run of the named script and values under the reserved shell, targeting the
// matched stewards of the run tenant only (runTenant, as the controller resolves a
// library run's selector), or every match when no run tenant is set. A selector that
// names by id a device that is not a matched device of the run tenant is refused with
// the controller's 400.
func (c *runWorkflowController) serveEnvelope(w http.ResponseWriter, r *http.Request) {
	raw := readAll(c.t, r)
	var req librarySignRequest
	require.NoError(c.t, json.Unmarshal(raw, &req))
	c.gotEnvelope = map[string]any{}
	require.NoError(c.t, json.Unmarshal(raw, &c.gotEnvelope))
	runTenant := c.runTenant(r)
	if runTenant != "" && c.namesOutOfTenantDevice(req.Selector, runTenant) {
		writeTriggerJSON(c.t, w, http.StatusBadRequest, map[string]any{
			"error": "the selector names a device that is not a device of the run tenant", "code": "NO_TARGETS_MATCHED"})
		return
	}
	targets := make([]string, 0, len(c.matches))
	for _, m := range c.matches {
		if tid, ok := m["tenant_id"].(string); runTenant != "" && ok && tid != runTenant {
			continue
		}
		targets = append(targets, m["id"].(string))
	}
	c.envelope = libraryRunTestEnvelope(c.t, req.LibraryRun, targets)
	env := c.envelope
	if c.envelopeMutate != nil {
		c.envelopeMutate(&env)
	}
	writeRunAPIResponse(w, map[string]any{"envelope": env})
}

// namesOutOfTenantDevice reports whether expr names by id a device that is not a match
// of runTenant, as the controller's library-run envelope route checks it.
func (c *runWorkflowController) namesOutOfTenantDevice(expr, runTenant string) bool {
	filter, _, err := selector.Parse(expr)
	require.NoError(c.t, err)
	inTenant := map[string]bool{}
	for _, m := range c.matches {
		if m["tenant_id"] == runTenant {
			inTenant[m["id"].(string)] = true
		}
	}
	for _, id := range filter.IDs {
		if !inTenant[id] {
			return true
		}
	}
	return false
}

// libraryRunTestEnvelope is an honest envelope of run for targets.
func libraryRunTestEnvelope(t *testing.T, run libraryRunName, targets []string) passkeySignedEnvelope {
	t.Helper()
	content, err := operatorpayload.LibraryRunContent(operatorpayload.LibraryRun{
		ScriptID: run.ScriptID, ScriptSHA256: strings.Repeat("a", 64), Shell: "bash", Parameters: run.Parameters,
	})
	require.NoError(t, err)
	return passkeySignedEnvelope{Content: content, Shell: operatorpayload.LibraryRunShell, Targets: targets,
		Nonce: "0123456789abcdef0123456789abcdef", ExpiresAt: time.Now().Add(5 * time.Minute).UTC()}
}

// ambiguous answers 409 WORKFLOW_NAME_AMBIGUOUS when the script has several holders and
// the request names none of them with ?origin=. It reports whether it answered.
func (c *runWorkflowController) ambiguous(w http.ResponseWriter, r *http.Request) bool {
	if len(c.holders) == 0 || slices.Contains(c.holders, r.URL.Query().Get("origin")) {
		return false
	}
	writeTriggerJSON(c.t, w, http.StatusConflict, map[string]any{"error": "the workflow name does not resolve to one library",
		"code": "WORKFLOW_NAME_AMBIGUOUS", "holders": c.holders})
	return true
}

func (c *runWorkflowController) snapshot() (requests []string, query string, body map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.requests...), c.executeQuery, c.gotExecute
}

func (c *runWorkflowController) executed() bool {
	reqs, _, _ := c.snapshot()
	for _, r := range reqs {
		if strings.HasPrefix(r, "POST /api/v1/workflows/") {
			return true
		}
	}
	return false
}

// useRunWorkflowController points run-script at c with a valid run.
func useRunWorkflowController(t *testing.T, c *runWorkflowController) {
	t.Helper()
	saveStewardRunGlobals(t)
	origPoll, origTimeout := runIDPollInterval, runIDWaitTimeout
	t.Cleanup(func() { runIDPollInterval, runIDWaitTimeout = origPoll, origTimeout })
	runIDPollInterval = time.Millisecond
	stewardURL = c.srv.URL
	stewardTLSInsecure = true
	stewardRunScript = rwScript
	stewardRunVersion = rwVersion
	stewardRunTarget = "os:linux"
}

func TestStewardRunScript_RunsThePublishedWorkflowAndPrintsTheRunID(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.pendingReads = 2
	useRunWorkflowController(t, c)
	stewardRunParams = []string{"env=prod", "region=us-east-1"}

	out := captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })

	assert.Equal(t, rwRunID+"\n", out)
	reqs, query, body := c.snapshot()
	wfID := wfpkg.ScriptRunWorkflowName(rwScript)
	assert.Equal(t, []string{
		"GET /api/v1/scripts/" + rwScript + "/versions/" + rwVersion + "/run-workflow",
		"POST /api/v1/fleet/resolve",
		"POST " + libraryRunEnvelopePath,
		"POST /api/v1/workflows/" + wfID + "/execute",
		"GET /api/v1/workflows/" + wfID + "/executions/" + rwExecID,
		"GET /api/v1/workflows/" + wfID + "/executions/" + rwExecID,
		"GET /api/v1/workflows/" + wfID + "/executions/" + rwExecID,
	}, reqs)
	assert.Empty(t, query)
	assertX509RunSignature(t, c, body)
	assert.Equal(t, map[string]any{
		"version":      rwVersion,
		"content_hash": "hash-1",
		"inputs":       map[string]any{"targets": "os:linux", "param_env": "prod", "param_region": "us-east-1"},
	}, body, "the exact version, the content hash read, the targets and each parameter as a run input")
	assert.Equal(t, map[string]any{"selector": "os:linux", "library_run": map[string]any{"script_id": rwScript,
		"version": rwVersion, "parameters": map[string]any{"env": "prod", "region": "us-east-1"}}}, c.gotEnvelope)
}

func TestStewardRunScript_TenantNamedOnEveryWorkflowRequest(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	useRunWorkflowController(t, c)
	stewardRunTenant = "msp a&x=1"
	c.matches = []map[string]any{{"id": "s1", "tenant_id": stewardRunTenant}}

	_ = captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })

	reqs, query, _ := c.snapshot()
	assert.Equal(t, "tenant=msp+a%26x%3D1", query)
	for _, r := range reqs {
		if strings.Contains(r, "/run-workflow") || strings.Contains(r, "/workflows/") || strings.Contains(r, "/library-run/") {
			assert.True(t, strings.HasSuffix(r, "?tenant=msp+a%26x%3D1"), "tenant query on %s", r)
		}
	}
	assert.Contains(t, reqs, "POST "+libraryRunEnvelopePath+"?tenant=msp+a%26x%3D1")
	assert.Equal(t, "os:linux", c.gotEnvelope["selector"], "the execute's targets input, in the tenant the query names")
}

func TestStewardRunScript_UnpublishedSaysWhatToDoAndRunsNothing(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.state = "unpublished"
	useRunWorkflowController(t, c)

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "has not been published or approved by a person with a tap")
	assert.Contains(t, err.Error(), "nothing was run")
	assert.Contains(t, err.Error(), "'cfg script publish <file> --id "+rwScript+" --version "+rwVersion+" --shell <shell> --platform <platform>'")
	assert.NotContains(t, err.Error(), "web script library")
	assert.False(t, c.executed(), "nothing is executed")
}

func TestStewardRunScript_UnknownStateIsRefused(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.state = "foreign"
	useRunWorkflowController(t, c)

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nothing was run")
	assert.False(t, c.executed())
}

func TestStewardRunScript_RefusedBeforeAnyRequest(t *testing.T) {
	ciReportOnFailure(t)
	cases := map[string]func(){
		"no version":      func() { stewardRunVersion = " " },
		"no script":       func() { stewardRunScript = "" },
		"no target":       func() { stewardRunTarget = "" },
		"target tenant":   func() { stewardRunTarget = "acme-corp/web-01" },
		"skip offline":    func() { stewardRunSkipOffline = true },
		"malformed param": func() { stewardRunParams = []string{"no-equals-sign"} },
	}
	for name, set := range cases {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			c := newRunWorkflowController(t)
			useRunWorkflowController(t, c)
			set()

			require.Error(t, runRunScript(stewardRunScriptCmd, nil))
			reqs, _, _ := c.snapshot()
			assert.Empty(t, reqs, "no request is made")
		})
	}
}

func TestStewardRunScript_TargetTenantErrorNamesTheFlag(t *testing.T) {
	ciReportOnFailure(t)
	saveStewardRunGlobals(t)
	stewardRunScript, stewardRunTarget = rwScript, "acme-corp/web-01"
	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--tenant")
}

func TestStewardRunScript_ConfirmGateResolvesInsideTheRunTenant(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.matches = []map[string]any{{"id": "s1", "tenant_id": "acme-corp"}, {"id": "s2", "tenant_id": "acme-corp"}}
	useRunWorkflowController(t, c)
	stewardYes = false

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "yes")
	assert.False(t, c.executed(), "a refused confirmation runs nothing")

	var resolved string
	c.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/fleet/resolve" {
			raw, _ := io.ReadAll(r.Body)
			var b struct {
				Selector string `json:"selector"`
			}
			_ = json.Unmarshal(raw, &b)
			resolved = b.Selector
		}
		c.serve(w, r)
	})
	stewardRunTenant, stewardYes = "acme-corp", true
	_ = captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })
	assert.Equal(t, "acme-corp/os:linux", resolved, "the confirm count is of the run tenant's devices")
}

// With --tenant the resolved selector also matches the tenants below the run tenant,
// which the run does not reach: only the run tenant's matches are counted for the
// confirmation. Without --tenant nothing is filtered.
func TestStewardRunScript_ConfirmCountsOnlyTheRunTenant(t *testing.T) {
	ciReportOnFailure(t)
	match := func(id, tenantID string) map[string]any { return map[string]any{"id": id, "tenant_id": tenantID} }
	cases := map[string]struct {
		tenant  string
		matches []map[string]any
		wantErr string // empty: the run is executed without --yes
	}{
		"one in the run tenant and one in a child needs no confirmation": {
			tenant:  "acme-corp",
			matches: []map[string]any{match("s1", "acme-corp"), match("s2", "acme-child")},
		},
		"two in the run tenant and one in a child counts two": {
			tenant:  "acme-corp",
			matches: []map[string]any{match("s1", "acme-corp"), match("s2", "acme-corp"), match("s3", "acme-child")},
			wantErr: "operation targets 2 stewards",
		},
		"matches only in a child match no steward": {
			tenant:  "acme-corp",
			matches: []map[string]any{match("s1", "acme-child"), match("s2", "acme-child")},
			wantErr: `selector "acme-corp/os:linux" matched no stewards of tenant acme-corp`,
		},
		"without --tenant and no run tenant named by the controller every match is counted": {
			matches: []map[string]any{match("s1", "acme-corp"), match("s2", "acme-child")},
			wantErr: "operation targets 2 stewards",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newRunWorkflowController(t)
			c.matches = tc.matches
			useRunWorkflowController(t, c)
			stewardRunTenant, stewardYes = tc.tenant, false

			var err error
			_ = captureStderr(t, func() {
				_ = captureStdout(t, func() { err = runRunScript(stewardRunScriptCmd, nil) })
			})

			if tc.wantErr == "" {
				require.NoError(t, err)
				assert.True(t, c.executed(), "the run is started")
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.False(t, c.executed(), "nothing is executed")
		})
	}
}

// runTenantMatch is a fleet match of steward id in tenantID.
func runTenantMatch(id, tenantID string) map[string]any {
	return map[string]any{"id": id, "tenant_id": tenantID}
}

// runScriptCapturingStderr runs run-script and returns its stdout, stderr and error.
func runScriptCapturingStderr(t *testing.T) (stdout, stderr string, err error) {
	t.Helper()
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() { err = runRunScript(stewardRunScriptCmd, nil) })
	})
	return stdout, stderr, err
}

// jsonEntryKeys is the keys of run-script's --json entries.
func jsonEntryKeys(t *testing.T, out string) []string {
	t.Helper()
	var entries []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &entries), out)
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		keys = append(keys, e["key"].(string))
	}
	slices.Sort(keys)
	return keys
}

// Without --tenant the run tenant is the caller's own, which the controller names on the
// run-workflow read (Epic #6900): the preview, the confirm count, the signed targets and
// the --json entries are its stewards only; a match of a child tenant is left out, and
// stderr says how many and that --tenant runs the script there.
func TestStewardRunScript_RunsOnTheCallersOwnTenantOnly(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.ownTenant = "msp-a"
	c.matches = []map[string]any{runTenantMatch("s1", "msp-a"), runTenantMatch("s2", "msp-a"), runTenantMatch("s3", "client-1")}
	useRunWorkflowController(t, c)
	stewardYes, stewardRunScriptJSONOutput = true, true

	stdout, stderr, err := runScriptCapturingStderr(t)

	require.NoError(t, err)
	assert.True(t, c.executed(), "the run is started")
	assert.Equal(t, []string{"s1", "s2"}, c.envelope.Targets, "the person signs for the run tenant's two stewards")
	assert.Equal(t, []string{"#s1", "#s2"}, jsonEntryKeys(t, stdout))
	assert.Contains(t, stderr, "matched 2 stewards across 1 tenant(s)", "the confirm counts the run tenant's stewards")
	assert.Contains(t, stderr, "1 matched steward of another tenant is left out: this run reaches only the stewards of tenant msp-a.")
	assert.Contains(t, stderr, "--tenant <tenant>")
	assert.NotContains(t, stderr, "s3")
}

// A selector that matches only stewards of other tenants than the run tenant is refused
// before anything runs, with the --tenant hint.
func TestStewardRunScript_OnlyOtherTenantsMatchedIsRefusedWithTheHint(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.ownTenant = "msp-a"
	c.matches = []map[string]any{runTenantMatch("s1", "client-1"), runTenantMatch("s2", "client-2")}
	useRunWorkflowController(t, c)
	stewardYes = true

	_, _, err := runScriptCapturingStderr(t)

	require.Error(t, err)
	assert.Contains(t, err.Error(), `selector "os:linux" matched no stewards of tenant msp-a; nothing was run.`)
	assert.Contains(t, err.Error(), "2 matched stewards of other tenants are left out")
	assert.Contains(t, err.Error(), "--tenant <tenant>")
	reqs, _, _ := c.snapshot()
	assert.NotContains(t, reqs, "POST "+libraryRunEnvelopePath, "nothing is signed")
	assert.False(t, c.executed(), "nothing is executed")
}

// With --tenant the run tenant is the tenant the controller resolves it to, which is the
// tenant compared, not the flag value: a root-scoped caller's --tenant names the stored ID
// it resolves to.
func TestStewardRunScript_TenantFlagFiltersToTheResolvedRunTenant(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.ownTenant = "msp-a"
	c.tenantIDs = map[string]string{"client one": "client-1"}
	c.matches = []map[string]any{runTenantMatch("s1", "client-1"), runTenantMatch("s2", "client-1"),
		runTenantMatch("s3", "client-1-site"), runTenantMatch("s4", "client-1-site")}
	useRunWorkflowController(t, c)
	stewardRunTenant, stewardYes, stewardRunScriptJSONOutput = "client one", true, true

	stdout, stderr, err := runScriptCapturingStderr(t)

	require.NoError(t, err)
	assert.Equal(t, []string{"s1", "s2"}, c.envelope.Targets)
	assert.Equal(t, []string{"#s1", "#s2"}, jsonEntryKeys(t, stdout))
	assert.Contains(t, stderr, "2 matched stewards of other tenants are left out: this run reaches only the stewards of tenant client-1.")
}

// A --target that names by id a device of another tenant than the run tenant is refused
// before the confirm and the envelope, as the controller refuses the whole run (Epic
// #6900): it is never left out. Another selector that matches the same device leaves
// it out.
func TestStewardRunScript_NamedDeviceOfAnotherTenantIsRefused(t *testing.T) {
	ciReportOnFailure(t)
	cases := map[string]struct {
		target  string
		matches []map[string]any
		wantErr string
	}{
		"one named device of a child tenant": {
			target:  "id:s1,s3",
			matches: []map[string]any{runTenantMatch("s1", "msp-a"), runTenantMatch("s3", "client-1")},
			wantErr: "--target names 1 device of another tenant by id, outside the run tenant msp-a; nothing was run.",
		},
		"two named devices of child tenants, none of the run tenant": {
			target:  "id:s3,s4",
			matches: []map[string]any{runTenantMatch("s3", "client-1"), runTenantMatch("s4", "client-2")},
			wantErr: "--target names 2 devices of other tenants by id, outside the run tenant msp-a; nothing was run.",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newRunWorkflowController(t)
			c.ownTenant = "msp-a"
			c.matches = tc.matches
			useRunWorkflowController(t, c)
			stewardRunTarget, stewardYes = tc.target, false

			_, stderr, err := runScriptCapturingStderr(t)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Contains(t, err.Error(), "To run the script there, use --tenant <tenant>; to run it in msp-a, leave")
			assert.NotContains(t, stderr, "matched ", "no confirm is shown")
			reqs, _, _ := c.snapshot()
			assert.NotContains(t, reqs, "POST "+libraryRunEnvelopePath, "nothing is signed")
			assert.False(t, c.executed(), "nothing is executed")
		})
	}

	t.Run("a selector that is not an id leaves the device out", func(t *testing.T) {
		c := newRunWorkflowController(t)
		c.ownTenant = "msp-a"
		c.matches = []map[string]any{runTenantMatch("s1", "msp-a"), runTenantMatch("s3", "client-1")}
		useRunWorkflowController(t, c)
		stewardYes = true

		_, stderr, err := runScriptCapturingStderr(t)

		require.NoError(t, err)
		assert.Equal(t, []string{"s1"}, c.envelope.Targets)
		assert.Contains(t, stderr, "1 matched steward of another tenant is left out")
	})
}

// A controller that does not send run_tenant leaves cfg the --tenant value as given to
// filter on: the preview keeps that tenant's matches, so the envelope (which the
// controller holds to the run tenant) equals it and the run goes ahead.
func TestStewardRunScript_ControllerWithoutRunTenantFiltersOnTheTenantFlag(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.noRunTenant = true
	c.matches = []map[string]any{runTenantMatch("s1", "client-1"), runTenantMatch("s2", "client-1-site")}
	useRunWorkflowController(t, c)
	stewardRunTenant, stewardYes = "client-1", true

	_, stderr, err := runScriptCapturingStderr(t)

	require.NoError(t, err)
	assert.True(t, c.executed(), "the run is started")
	assert.Equal(t, []string{"s1"}, c.envelope.Targets)
	assert.Contains(t, stderr, "1 matched steward of another tenant is left out: this run reaches only the stewards of tenant client-1.")
}

// A controller that does not send run_tenant leaves cfg nothing to filter on without
// --tenant: the preview keeps every match, and the envelope check stays strict, so a
// match the envelope leaves out refuses the run.
func TestStewardRunScript_ControllerWithoutRunTenantKeepsTheStrictEnvelopeCheck(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.ownTenant, c.noRunTenant = "msp-a", true
	c.matches = []map[string]any{runTenantMatch("s1", "msp-a"), runTenantMatch("s2", "client-1")}
	useRunWorkflowController(t, c)
	stewardYes = true

	_, stderr, err := runScriptCapturingStderr(t)

	require.Error(t, err)
	assert.Contains(t, err.Error(), `the controller's envelope leaves out steward "s2"`)
	assert.NotContains(t, stderr, "left out")
	assert.False(t, c.executed(), "nothing is executed")
}

func TestStewardRunScript_ExecuteRefusalIsReturned(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.executeStatus = http.StatusConflict
	c.executeBody = map[string]any{"error": "version is not published", "code": "VERSION_NOT_PUBLISHED"}
	useRunWorkflowController(t, c)

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "run script")
	assert.Contains(t, err.Error(), "version is not published")
}

func TestStewardRunScript_ExecutionThatEndsWithoutARunIsAnError(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.execFailure = "the targets matched no device in the run tenant; nothing was queued\x1b[2J"
	useRunWorkflowController(t, c)

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "without starting a run")
	assert.Contains(t, err.Error(), "matched no device")
	assert.NotContains(t, err.Error(), "\x1b", "controller text is escaped")
}

func TestStewardRunScript_WaitForTheRunIDIsBounded(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.pendingReads = 1 << 20
	useRunWorkflowController(t, c)
	runIDWaitTimeout = 20 * time.Millisecond

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "has not started its run")
	assert.Contains(t, err.Error(), "cfg workflow status "+rwExecID)
}

func TestStewardRunScript_WaitFollowsTheRun(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.runStatuses = []string{"running", "completed"}
	useRunWorkflowController(t, c)
	stewardRunWait = true
	stewardRunWaitTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond

	out := captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })

	assert.Contains(t, out, "Run ID: "+rwRunID)
	assert.Contains(t, out, "Execution ID: "+rwExecID)
	assert.Contains(t, out, "Status: completed")
}

func TestStewardRunScript_WaitTimesOut(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.runStatuses = []string{"running"}
	useRunWorkflowController(t, c)
	stewardRunWait = true
	stewardRunWaitTimeout = 10 * time.Millisecond
	runWaitPollInterval = time.Millisecond

	_ = captureStdout(t, func() {
		err := runRunScript(stewardRunScriptCmd, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "timed out")
	})
}

func TestStewardRunScript_JSONOutputKeyedBySteward(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.matches = []map[string]any{
		{"id": "s1", "dna": map[string]any{"hostname": "host-one"}},
		{"id": "s2", "dna": map[string]any{"hostname": "host-two"}},
	}
	useRunWorkflowController(t, c)
	stewardYes = true
	stewardRunScriptJSONOutput = true

	out := captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })

	var entries []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &entries))
	require.Len(t, entries, 2)
	keys := map[string]bool{}
	for _, e := range entries {
		keys[e["key"].(string)] = true
		payload := e["payload"].(map[string]any)
		assert.Equal(t, rwRunID, payload["run_id"])
		assert.Equal(t, rwExecID, payload["execution_id"])
	}
	assert.True(t, keys["host-one#s1"] && keys["host-two#s2"])
}

// run-status reads a run a workflow execution started exactly as any other run and
// names the execution.
func TestStewardRunStatus_NamesTheWorkflowExecution(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	useRunWorkflowController(t, c)

	out := captureStdout(t, func() { require.NoError(t, runRunStatus(stewardRunStatusCmd, []string{rwRunID})) })

	assert.Contains(t, out, "Status:    completed")
	assert.Contains(t, out, "Workflow:  script-run-"+rwScript+" (execution "+rwExecID+")")
}

func TestStewardRunScript_HelpAndFlags(t *testing.T) {
	ciReportOnFailure(t)
	assert.Contains(t, stewardRunScriptCmd.Long, "'cfg script publish'")
	assert.Contains(t, stewardRunScriptCmd.Long, "published it or approved it with a")
	assert.Contains(t, stewardRunScriptCmd.Long, "--tenant acme-corp --target web-01")
	for _, flag := range []string{"target", "script", "version", "param", "wait", "wait-timeout", "tenant", "json"} {
		assert.NotNil(t, stewardRunScriptCmd.Flags().Lookup(flag), "--%s", flag)
	}
	assert.True(t, stewardRunScriptCmd.Flags().Lookup("skip-offline").Hidden)
}

// Required: the execute of the run workflow takes its own presence tap (workflow:execute)
// bound to the exact request, and the run is read through the same session.
func TestStewardRunScript_ExecuteAnswersPresenceChallenge(t *testing.T) {
	ciReportOnFailure(t)
	wfID := wfpkg.ScriptRunWorkflowName(rwScript)
	path := "/api/v1/workflows/" + wfID + "/execute"
	saveStewardRunGlobals(t) // before the fixture: it replaces the credential and session stores
	pc := newPresenceController(t)
	c := newRunWorkflowController(t)
	g := guardPresenceRoute(t, pc, path, "workflow:execute", http.StatusAccepted,
		map[string]any{"execution_id": rwExecID, "workflow_name": wfID, "status": "running"})
	guarded := pc.f.srv.Config.Handler
	var sent []byte // the execute body as it arrived
	pc.f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.EscapedPath()
		if p == path {
			sent = readAll(t, r)
			r.Body = io.NopCloser(bytes.NewReader(sent))
		}
		if p != path && (p == libraryRunEnvelopePath || strings.HasPrefix(p, "/api/v1/scripts/") || strings.HasPrefix(p, "/api/v1/workflows/") ||
			strings.HasPrefix(p, "/api/v1/fleet/") || strings.HasPrefix(p, "/api/v1/runs/")) {
			c.serve(w, r)
			return
		}
		guarded.ServeHTTP(w, r)
	})
	origPoll := runIDPollInterval
	t.Cleanup(func() { runIDPollInterval = origPoll })
	runIDPollInterval = time.Millisecond
	storeTestSigningCredential(t, authenticatorSigningKeyPrefix+"agent-1")

	var out string
	var err error
	stdout := captureStdout(t, func() {
		out, err = runTriggerCmd(t, "steward", "run-script", "--script", rwScript, "--version", rwVersion,
			"--target", "os:linux", "--param", "env=prod", "--authenticator", "agent-1")
	})
	require.NoError(t, err, out)
	assert.Equal(t, rwRunID+"\n", stdout)

	// The presence challenge is bound to the exact request, its run signature included.
	var body map[string]any
	require.NoError(t, json.Unmarshal(sent, &body))
	assert.Contains(t, body, "run_signature")
	g.assertAnswered(t, pc, "workflow:execute", path, sent)
}

// A script held by two libraries is refused with the holders and the --origin hint, and
// nothing is run.
func TestStewardRunScript_AmbiguousScriptNamesTheHoldersAndOrigin(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.holders = []string{"acme-corp", "msp-a"}
	useRunWorkflowController(t, c)

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "acme-corp, msp-a")
	assert.Contains(t, err.Error(), "--origin acme-corp")
	assert.Contains(t, err.Error(), "--origin msp-a")
	assert.False(t, c.executed(), "an ambiguous script runs nothing")
}

// --origin is sent on the run-workflow read and on the execute.
func TestStewardRunScript_OriginSentOnReadAndExecute(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.holders = []string{"acme-corp", "msp-a"}
	c.matches = []map[string]any{{"id": "s1", "tenant_id": "acme-corp"}}
	useRunWorkflowController(t, c)
	stewardRunOrigin, stewardRunTenant = "msp-a", "acme-corp"
	t.Cleanup(func() { stewardRunOrigin = "" })

	_ = captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })

	reqs, query, _ := c.snapshot()
	assert.Equal(t, "origin=msp-a&tenant=acme-corp", query)
	assert.Equal(t, "GET /api/v1/scripts/"+rwScript+"/versions/"+rwVersion+"/run-workflow?origin=msp-a&tenant=acme-corp", reqs[0])
	assert.Contains(t, reqs, "POST "+libraryRunEnvelopePath+"?origin=msp-a&tenant=acme-corp")
}

// A refusal of the execute that names holders (the library set changed after the read)
// is explained the same way.
func TestStewardRunScript_ExecuteAmbiguousNamesTheHolders(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.executeStatus = http.StatusConflict
	c.executeBody = map[string]any{"error": "x", "code": "WORKFLOW_NAME_AMBIGUOUS", "holders": []string{"msp-a", "root"}}
	useRunWorkflowController(t, c)

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--origin msp-a")
	assert.Contains(t, err.Error(), "--origin root")
}

// A person who holds workflow:execute and nothing else runs a published script version now
// (Epic #6900): the run-workflow read and the execute need only that permission. The steward
// listing (steward:list) and the execution read (workflow:read) are refused for them.

func TestStewardRunScript_ExecuteOnlyWithYesRunsWithoutThePreview(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.executeOnly = true
	useRunWorkflowController(t, c)
	stewardYes = true

	var out string
	stderr := captureStderr(t, func() {
		out = captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })
	})

	assert.Contains(t, stderr, "could not be listed")
	assert.Contains(t, out, "The run started")
	assert.Contains(t, out, "Execution ID: "+rwExecID)
	assert.Contains(t, out, "workflow:read")
	assert.True(t, c.executed(), "the run was started")
}

func TestStewardRunScript_ExecuteOnlyWithoutYesRefusesBeforeAnythingRuns(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.executeOnly = true
	useRunWorkflowController(t, c)
	stewardYes = false

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--yes")
	assert.Contains(t, err.Error(), "steward:list")
	assert.Contains(t, err.Error(), "nothing was run")
	assert.False(t, c.executed())
}

func TestStewardRunScript_ExecuteOnlyJSONHasAnEmptyRunID(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.executeOnly = true
	useRunWorkflowController(t, c)
	stewardYes = true
	stewardRunScriptJSONOutput = true

	var out string
	_ = captureStderr(t, func() {
		out = captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })
	})

	// The same top-level shape as a caller whose stewards were listed: the keyed array, here
	// with one entry keyed by the --target selector as given.
	var entries []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &entries), "the output is the keyed array, not a bare object")
	require.Len(t, entries, 1)
	assert.Equal(t, map[string]any{
		"key":     stewardRunTarget,
		"success": true,
		"payload": map[string]any{"run_id": "", "execution_id": rwExecID},
	}, entries[0])
}

func TestStewardRunScript_ExecuteOnlyWaitSaysTheRunStarted(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.executeOnly = true
	useRunWorkflowController(t, c)
	stewardYes = true
	stewardRunWait = true

	var err error
	_ = captureStderr(t, func() {
		_ = captureStdout(t, func() { err = runRunScript(stewardRunScriptCmd, nil) })
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the run started")
	assert.Contains(t, err.Error(), rwExecID)
	// The run ID is learned only from the execution read, so workflow:read is what following
	// it needs; steward:read-scripts alone does not give the run ID.
	assert.Contains(t, err.Error(), "following it needs workflow:read")
	assert.NotContains(t, err.Error(), "steward:read-scripts")
	assert.True(t, c.executed())
}

// A principal that may list stewards but not read the execution still gets the keyed output
// with an empty run_id.
func TestStewardRunScript_ExecutionReadRefusedWithListedStewards(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.matches = []map[string]any{{"id": "s1", "dna": map[string]any{"hostname": "host-one"}}}
	useRunWorkflowController(t, c)
	stewardRunScriptJSONOutput = true
	c.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/executions/") {
			writeTriggerJSON(t, w, http.StatusForbidden, map[string]any{"error": "no"})
			return
		}
		c.serve(w, r)
	})

	out := captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })

	var entries []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &entries))
	require.Len(t, entries, 1)
	payload := entries[0]["payload"].(map[string]any)
	assert.Equal(t, "", payload["run_id"])
	assert.Equal(t, rwExecID, payload["execution_id"])
}

// A refused steward listing is only forgiven when it is a 403: any other failure stops the run.
func TestStewardRunScript_StewardListFailureOtherThanForbiddenStopsTheRun(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	useRunWorkflowController(t, c)
	stewardYes = true
	c.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/fleet/resolve" {
			writeTriggerJSON(t, w, http.StatusInternalServerError, map[string]any{"error": "boom"})
			return
		}
		c.serve(w, r)
	})

	require.Error(t, runRunScript(stewardRunScriptCmd, nil))
	assert.False(t, c.executed())
}

// The execution ID cfg prints when the run started but cannot be followed is escaped like
// every other controller-supplied string: a control character never reaches the terminal raw.
func TestStewardRunScript_UnfollowedRunEscapesTheExecutionID(t *testing.T) {
	saveStewardRunGlobals(t)
	const raw = "exec-\x1b[31m-1"
	const escaped = "exec-\\x1b[31m-1"

	stewardRunWait, stewardRunScriptJSONOutput = false, false
	out := captureStdout(t, func() { require.NoError(t, reportRunStartedUnfollowed(nil, raw)) })
	assert.Contains(t, out, "Execution ID: "+escaped)
	assert.NotContains(t, out, "\x1b")

	stewardRunWait = true
	err := reportRunStartedUnfollowed(nil, raw)
	require.Error(t, err)
	assert.Contains(t, err.Error(), escaped)
	assert.NotContains(t, err.Error(), "\x1b")

	refused := (&executionReadRefusedError{executionID: raw}).Error()
	assert.Contains(t, refused, escaped)
	assert.NotContains(t, refused, "\x1b")
}

// --script and --version are checked as a script id and an exact version before any
// request is made: a dot segment or a separator would otherwise reach the request path.
func TestStewardRunScript_BadScriptOrVersionRefusedBeforeAnyRequest(t *testing.T) {
	ciReportOnFailure(t)
	cases := []struct {
		name, script, version, what, rule, value string
	}{
		{"script escapes", "../x", rwVersion, "--script", "must be a script id", "../x"},
		{"script has a separator", "a/b", rwVersion, "--script", "must be a script id", "a/b"},
		{"script is a device name", "aux.ps1", rwVersion, "--script", "must be a script id", "aux.ps1"},
		{"version is a dot segment", rwScript, "..", "--version", "must be an exact script version", ".."},
		{"version has a leading v", rwScript, "v1.2.0", "--version", "must be an exact script version", "v1.2.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ciReportOnFailure(t)
			c := newRunWorkflowController(t)
			useRunWorkflowController(t, c)
			stewardRunScript, stewardRunVersion = tc.script, tc.version

			assertRefusedNothingSent(t, runRunScript(stewardRunScriptCmd, nil), tc.what, tc.rule, tc.value)
			reqs, _, _ := c.snapshot()
			assert.Empty(t, reqs, "no request is made")
		})
	}
}

// A script id and version that pass the check are the run-workflow request path.
func TestStewardRunScript_CheckedScriptAndVersionAreThePath(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	useRunWorkflowController(t, c)
	stewardRunScript, stewardRunVersion = "ok-id", "1.0.0"

	// The fake serves the execute only for rwScript; the run's outcome is not under
	// test here, only the first request it makes.
	var runErr error
	_ = captureStdout(t, func() { runErr = runRunScript(stewardRunScriptCmd, nil) })
	reqs, _, _ := c.snapshot()
	require.NotEmpty(t, reqs, "run-script reads the run-workflow state (run error: %v)", runErr)
	assert.Equal(t, "GET /api/v1/scripts/ok-id/versions/1.0.0/run-workflow", reqs[0])
}

// The checks run before the API client is made: with a named bundle that does not exist,
// client creation would fail, yet a bad --script or <id> is still refused by its rule.
func TestScriptRefChecks_RunBeforeTheClientIsMade(t *testing.T) {
	ciReportOnFailure(t)
	origBundle := bundlePath
	t.Cleanup(func() { bundlePath = origBundle })
	missing := filepath.Join(t.TempDir(), "missing.bundle.yaml")

	c := newRunWorkflowController(t)
	useRunWorkflowController(t, c)
	bundlePath = missing
	stewardRunScript = "../x"
	assertRefusedNothingSent(t, runRunScript(stewardRunScriptCmd, nil), "--script", "must be a script id", "../x")

	p := &permsServer{current: receivedPerms()}
	usePermsServer(t, p)
	bundlePath = missing
	assertRefusedNothingSent(t, runScriptPermissionsShow(scriptPermissionsShowCmd, []string{"../x"}),
		"<id>", "must be a script id", "../x")

	stewardRunScript = rwScript
	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to create API client", "a valid value reaches the client, which fails here")
	reqs, _, _ := c.snapshot()
	assert.Empty(t, reqs)
	assert.Empty(t, p.requests)
}
