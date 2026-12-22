// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// saveExecGlobals saves all run globals (via saveStewardRunGlobals) plus
// stewardYes, which is needed for multi-host confirm tests.
func saveExecGlobals(t *testing.T) {
	t.Helper()
	saveStewardRunGlobals(t)
	origYes := stewardYes
	t.Cleanup(func() {
		stewardYes = origYes
	})
}

// newExecTestServer builds a minimal fake controller that handles the full exec
// flow:
//
//   - POST /api/v1/fleet/resolve  → resolveMatches wrapped in {"data": [...]}
//   - POST /api/v1/runs/command   → {"data": {"run_id": runID}}
//   - GET  /api/v1/runs/<runID>   → completed run status
//   - GET  /api/v1/runs/<runID>/jobs → jobRecords wrapped in {"data": [...]}
//
// If capturedTarget is non-nil, the "target" field from the command POST body
// is written there so the caller can assert it.
func newExecTestServer(
	t *testing.T,
	runID string,
	resolveMatches []StewardInfo,
	jobRecords []map[string]interface{},
	capturedTarget *string,
) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"data": resolveMatches,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/runs/command":
			if capturedTarget != nil {
				b, _ := io.ReadAll(r.Body)
				var body map[string]interface{}
				_ = json.Unmarshal(b, &body)
				if target, ok := body["target"].(string); ok {
					*capturedTarget = target
				}
			}
			writeRunAPIResponse(w, map[string]string{"run_id": runID})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/runs/"+runID:
			writeRunAPIResponse(w, map[string]interface{}{
				"run_id":         runID,
				"status":         "completed",
				"job_count":      len(jobRecords),
				"completed_jobs": len(jobRecords),
				"failed_jobs":    0,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/runs/"+runID+"/jobs":
			writeRunAPIResponse(w, jobRecords)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// ---------------------------------------------------------------------------
// [REQUIRED TEST] regression: id: prepend bug (#2257)
// ---------------------------------------------------------------------------

// TestExec_NoPrepend_BareSelector_SendsRawTarget is a regression test for
// issue #2257: a bare hostname passed as the selector must not have "id:"
// prepended before dispatch. The target field in the POST body must be the
// raw selector string.
func TestExec_NoPrepend_BareSelector_SendsRawTarget(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	var capturedTarget string
	srv := newExecTestServer(t, "bare-run-id",
		[]StewardInfo{{ID: "host-abc", DNA: &StewardInfoDNA{Hostname: "host-abc"}}},
		[]map[string]interface{}{
			{"job_id": "j1", "device_id": "host-abc", "status": "completed", "output": "ok\n", "exit_code": 0},
		},
		&capturedTarget,
	)
	defer srv.Close()

	saveExecGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardExecCommand = "hostname"
	stewardExecShell = "bash"
	stewardExecTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond

	_ = captureStdout(t, func() {
		err := runRunCommandSingle(stewardExecCmd, []string{"host-abc"})
		require.NoError(t, err)
	})

	// "host-abc" must reach the server verbatim — not as "id:host-abc".
	assert.Equal(t, "host-abc", capturedTarget, "bare selector must not be prepended with id:")
}

// TestExec_NoPrepend_IDPrefixedArg_NoDoubleID is a regression test for #2257:
// when the caller already passes "id:steward-X", the CLI must not prepend
// another "id:" — the target must remain exactly "id:steward-X".
func TestExec_NoPrepend_IDPrefixedArg_NoDoubleID(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	var capturedTarget string
	srv := newExecTestServer(t, "id-run-id",
		[]StewardInfo{{ID: "steward-xyz", DNA: &StewardInfoDNA{Hostname: "steward-xyz"}}},
		[]map[string]interface{}{
			{"job_id": "j1", "device_id": "steward-xyz", "status": "completed", "output": "ok\n", "exit_code": 0},
		},
		&capturedTarget,
	)
	defer srv.Close()

	saveExecGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardExecCommand = "hostname"
	stewardExecShell = "bash"
	stewardExecTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond

	_ = captureStdout(t, func() {
		err := runRunCommandSingle(stewardExecCmd, []string{"id:steward-xyz"})
		require.NoError(t, err)
	})

	// "id:steward-xyz" must stay "id:steward-xyz", never "id:id:steward-xyz".
	assert.Equal(t, "id:steward-xyz", capturedTarget,
		"id:-prefixed selector must not gain a second id: prefix")
}

// ---------------------------------------------------------------------------
// [REQUIRED TEST] multi-match dispatch
// ---------------------------------------------------------------------------

// TestExec_MultiMatch_HumanOutput_HostPrefixed verifies that a selector
// matching 2 stewards produces one host-prefixed output block per steward
// in human (non-JSON) mode.
func TestExec_MultiMatch_HumanOutput_HostPrefixed(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	matches := []StewardInfo{
		{ID: "s1", DNA: &StewardInfoDNA{Hostname: "host-one"}},
		{ID: "s2", DNA: &StewardInfoDNA{Hostname: "host-two"}},
	}
	jobs := []map[string]interface{}{
		{"job_id": "j1", "device_id": "s1", "status": "completed", "output": "output from s1\n", "exit_code": 0},
		{"job_id": "j2", "device_id": "s2", "status": "completed", "output": "output from s2\n", "exit_code": 0},
	}
	srv := newExecTestServer(t, "multi-run-id", matches, jobs, nil)
	defer srv.Close()

	saveExecGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardExecCommand = "hostname"
	stewardExecShell = "bash"
	stewardExecTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond
	stewardYes = true // suppress multi-host confirm prompt

	output := captureStdout(t, func() {
		err := runRunCommandSingle(stewardExecCmd, []string{"glob:host-*"})
		require.NoError(t, err)
	})

	// Both stewards must appear with host-prefixed keys in the output.
	assert.Contains(t, output, "host-one#s1")
	assert.Contains(t, output, "host-two#s2")
	assert.Contains(t, output, "output from s1")
	assert.Contains(t, output, "output from s2")
}

// TestExec_MultiMatch_JSONOutput_KeyedBySteward verifies that --json output
// from a multi-match exec is a keyed-by-steward array (story 4 schema)
// rather than a raw []runJobRecord dump.
func TestExec_MultiMatch_JSONOutput_KeyedBySteward(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	matches := []StewardInfo{
		{ID: "s1", DNA: &StewardInfoDNA{Hostname: "host-one"}},
		{ID: "s2", DNA: &StewardInfoDNA{Hostname: "host-two"}},
	}
	jobs := []map[string]interface{}{
		{"job_id": "j1", "device_id": "s1", "status": "completed", "output": "s1-result\n", "exit_code": 0},
		{"job_id": "j2", "device_id": "s2", "status": "completed", "output": "s2-result\n", "exit_code": 0},
	}
	srv := newExecTestServer(t, "json-run-id", matches, jobs, nil)
	defer srv.Close()

	saveExecGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardExecCommand = "hostname"
	stewardExecShell = "bash"
	stewardExecTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond
	stewardExecJSONOutput = true
	stewardYes = true

	output := captureStdout(t, func() {
		err := runRunCommandSingle(stewardExecCmd, []string{"glob:host-*"})
		require.NoError(t, err)
	})

	// Output must be a JSON array with keyed entries.
	var entries []map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(output), &entries), "output must be valid JSON")
	require.Len(t, entries, 2, "must have one entry per matched steward")

	keys := make(map[string]bool)
	for _, e := range entries {
		key, ok := e["key"].(string)
		require.True(t, ok, "each entry must have a string 'key' field")
		keys[key] = true
		_, hasSuccess := e["success"]
		assert.True(t, hasSuccess, "each entry must have a 'success' field")
		// Must not be a raw job record (no job_id at the top level).
		assert.Nil(t, e["job_id"], "keyed output must not expose raw job_id fields")
	}
	assert.True(t, keys["host-one#s1"], "output must contain key 'host-one#s1'")
	assert.True(t, keys["host-two#s2"], "output must contain key 'host-two#s2'")
}

// ---------------------------------------------------------------------------
// Missing job-record branch coverage
// ---------------------------------------------------------------------------

// TestExec_MissingJobRecord_HumanMode verifies that when the API returns fewer
// job records than resolved stewards, the human-mode output path prints a
// warning to stderr and continues without panicking.
func TestExec_MissingJobRecord_HumanMode(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	// Two stewards resolved, but only one job record returned.
	matches := []StewardInfo{
		{ID: "s1", DNA: &StewardInfoDNA{Hostname: "host-one"}},
		{ID: "s2", DNA: &StewardInfoDNA{Hostname: "host-two"}},
	}
	jobs := []map[string]interface{}{
		{"job_id": "j1", "device_id": "s1", "status": "completed", "output": "output from s1\n", "exit_code": 0},
		// s2 intentionally omitted
	}
	srv := newExecTestServer(t, "missing-job-run-id", matches, jobs, nil)
	defer srv.Close()

	saveExecGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardExecCommand = "hostname"
	stewardExecShell = "bash"
	stewardExecTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond
	stewardYes = true

	output := captureStdout(t, func() {
		err := runRunCommandSingle(stewardExecCmd, []string{"glob:host-*"})
		require.NoError(t, err)
	})

	// s1 output must be present; s2 must not appear (no job record, only a stderr warning).
	assert.Contains(t, output, "host-one#s1")
	assert.Contains(t, output, "output from s1")
	assert.NotContains(t, output, "host-two#s2")
}

// TestExec_MissingJobRecord_JSONMode verifies that when the API returns fewer
// job records than resolved stewards, the --json output marks the missing
// steward with success=false and an error string.
func TestExec_MissingJobRecord_JSONMode(t *testing.T) {
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	matches := []StewardInfo{
		{ID: "s1", DNA: &StewardInfoDNA{Hostname: "host-one"}},
		{ID: "s2", DNA: &StewardInfoDNA{Hostname: "host-two"}},
	}
	jobs := []map[string]interface{}{
		{"job_id": "j1", "device_id": "s1", "status": "completed", "output": "s1-result\n", "exit_code": 0},
		// s2 intentionally omitted
	}
	srv := newExecTestServer(t, "missing-json-run-id", matches, jobs, nil)
	defer srv.Close()

	saveExecGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = bundleFile
	stewardExecCommand = "hostname"
	stewardExecShell = "bash"
	stewardExecTimeout = 30 * time.Second
	runWaitPollInterval = time.Millisecond
	stewardExecJSONOutput = true
	stewardYes = true

	output := captureStdout(t, func() {
		err := runRunCommandSingle(stewardExecCmd, []string{"glob:host-*"})
		require.NoError(t, err)
	})

	var entries []map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(output), &entries), "output must be valid JSON")
	require.Len(t, entries, 2)

	entryByKey := make(map[string]map[string]interface{})
	for _, e := range entries {
		if k, ok := e["key"].(string); ok {
			entryByKey[k] = e
		}
	}

	s1 := entryByKey["host-one#s1"]
	require.NotNil(t, s1, "s1 entry must be present")
	assert.Equal(t, true, s1["success"], "s1 with a job record must be success=true")

	s2 := entryByKey["host-two#s2"]
	require.NotNil(t, s2, "s2 entry must be present even with no job record")
	assert.Equal(t, false, s2["success"], "s2 missing a job record must be success=false")
	assert.NotEmpty(t, s2["error"], "s2 must carry an error message")
}

// TestExec_BareStewardID_SameResolutionAsIDForm verifies the CLI forwards a
// bare steward ID verbatim (as it does the id: form) and that the server-side
// selector parser resolves both to the same filter (#4515).
func TestExec_BareStewardID_SameResolutionAsIDForm(t *testing.T) {
	const id = "steward-1787449304425826730-0a1b2c3d4e5f6a7b"
	dir := t.TempDir()
	bundleFile := generateTestBundleWithRSA(t, dir)

	var filters []interface{}
	for _, arg := range []string{id, "id:" + id} {
		var capturedTarget string
		srv := newExecTestServer(t, "run-id",
			[]StewardInfo{{ID: id, DNA: &StewardInfoDNA{Hostname: "h1"}}},
			[]map[string]interface{}{
				{"job_id": "j1", "device_id": id, "status": "completed", "output": "ok\n", "exit_code": 0},
			},
			&capturedTarget,
		)

		saveExecGlobals(t)
		stewardURL = srv.URL
		stewardTLSInsecure = true
		bundlePath = bundleFile
		stewardExecCommand = "hostname"
		stewardExecShell = "bash"
		stewardExecTimeout = 30 * time.Second
		runWaitPollInterval = time.Millisecond

		_ = captureStdout(t, func() {
			require.NoError(t, runRunCommandSingle(stewardExecCmd, []string{arg}))
		})
		srv.Close()
		assert.Equal(t, arg, capturedTarget, "selector must reach the server unmodified")

		f, _, err := selector.Parse(capturedTarget)
		require.NoError(t, err)
		assert.Equal(t, []string{id}, f.IDs)
		filters = append(filters, f)
	}
	assert.Equal(t, filters[0], filters[1])
}

// TestExec_DefaultTimeout_IsExecutionTimeout asserts the --timeout default is 5m
// and that it is documented as the execution timeout (Issue #5393).
func TestExec_DefaultTimeout_IsExecutionTimeout(t *testing.T) {
	f := stewardExecCmd.Flags().Lookup("timeout")
	require.NotNil(t, f)
	assert.Equal(t, (5 * time.Minute).String(), f.DefValue)
	assert.Equal(t, 5*time.Minute, defaultStewardExecTimeout)
	assert.Contains(t, f.Usage, "Execution timeout")
	assert.Contains(t, stewardExecCmd.Long, "--timeout 10m")
	assert.GreaterOrEqual(t, stewardExecDispatchMargin, 50*time.Second,
		"dispatch margin must cover dispatcher poll plus steward heartbeat")
}

// TestExec_Timeout_SentInRequestBody asserts --timeout reaches the POST body as
// timeout_seconds, and the default (5m) is sent when the flag is unset.
func TestExec_Timeout_SentInRequestBody(t *testing.T) {
	cases := []struct {
		name    string
		timeout time.Duration
		want    float64
	}{
		{"explicit 170s", 170 * time.Second, 170},
		{"default 5m", defaultStewardExecTimeout, 300},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotBody map[string]interface{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/fleet/resolve":
					writeRunAPIResponse(w, []StewardInfo{{ID: "host-abc", DNA: &StewardInfoDNA{Hostname: "host-abc"}}})
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/runs/command":
					b, _ := io.ReadAll(r.Body)
					_ = json.Unmarshal(b, &gotBody)
					writeRunAPIResponse(w, map[string]string{"run_id": "r1"})
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/runs/r1":
					writeRunAPIResponse(w, map[string]interface{}{"run_id": "r1", "status": "completed", "job_count": 1, "completed_jobs": 1})
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/runs/r1/jobs":
					writeRunAPIResponse(w, []map[string]interface{}{{"job_id": "j1", "device_id": "host-abc", "status": "completed", "output": "ok\n", "exit_code": 0}})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			saveExecGlobals(t)
			stewardURL = srv.URL
			stewardTLSInsecure = true
			bundlePath = generateTestBundleWithRSA(t, t.TempDir())
			stewardExecCommand = "hostname"
			stewardExecShell = "bash"
			stewardExecTimeout = tc.timeout
			runWaitPollInterval = time.Millisecond

			_ = captureStdout(t, func() {
				require.NoError(t, runRunCommandSingle(stewardExecCmd, []string{"host-abc"}))
			})
			require.NotNil(t, gotBody)
			assert.Equal(t, tc.want, gotBody["timeout_seconds"])
		})
	}
}

// TestWaitForRun_Timeout_ReportsRunStillInProgress asserts the timeout error
// names the run ID and says the run is still in progress on the controller.
func TestWaitForRun_Timeout_ReportsRunStillInProgress(t *testing.T) {
	const runID = "run-timeout-1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/runs/"+runID {
			writeRunAPIResponse(w, map[string]interface{}{
				"run_id": runID, "status": "running", "job_count": 1, "completed_jobs": 0,
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	saveExecGlobals(t)
	stewardURL = srv.URL
	stewardTLSInsecure = true
	bundlePath = generateTestBundleWithRSA(t, t.TempDir())
	runWaitPollInterval = time.Millisecond

	client, err := getStewardClient()
	require.NoError(t, err)

	err = waitForRun(context.Background(), client, runID, 20*time.Millisecond, io.Discard)
	require.Error(t, err)
	assert.Contains(t, err.Error(), runID)
	assert.Contains(t, err.Error(), "still in progress")
}

// TestExec_DeduplicatedJobSaysWhy verifies that a host whose inline command the
// controller ended itself (here de-duplicated) prints the controller's sentence,
// as run-result does, in place of an exit code it never had, and that --json
// carries its result_code and result_detail. A host that ran keeps its exit code.
func TestExec_DeduplicatedJobSaysWhy(t *testing.T) {
	const detail = "not run: the same script run was already queued for this device"
	matches := []StewardInfo{
		{ID: "s1", DNA: &StewardInfoDNA{Hostname: "host-one"}},
		{ID: "s2", DNA: &StewardInfoDNA{Hostname: "host-two"}},
		{ID: "s3", DNA: &StewardInfoDNA{Hostname: "host-three"}},
	}
	jobs := []map[string]interface{}{
		{"job_id": "j1", "device_id": "s1", "status": "completed", "output": "ran\n", "exit_code": 0},
		{"job_id": "j2", "device_id": "s2", "status": "cancelled", "result_code": "deduplicated", "result_detail": detail + "\x1b[2J"},
		{"job_id": "j3", "device_id": "s3", "status": "failed", "result_code": "refused", "exit_code": 1},
	}

	run := func(t *testing.T, jsonOut bool) string {
		bundleFile := generateTestBundleWithRSA(t, t.TempDir())
		srv := newExecTestServer(t, "dedup-run-id", matches, jobs, nil)
		t.Cleanup(srv.Close)
		saveExecGlobals(t)
		stewardURL = srv.URL
		stewardTLSInsecure = true
		bundlePath = bundleFile
		stewardExecCommand = "hostname"
		stewardExecShell = "bash"
		stewardExecTimeout = 30 * time.Second
		runWaitPollInterval = time.Millisecond
		stewardExecJSONOutput = jsonOut
		stewardYes = true
		return captureStdout(t, func() {
			require.NoError(t, runRunCommandSingle(stewardExecCmd, []string{"glob:host-*"}))
		})
	}

	t.Run("human", func(t *testing.T) {
		output := run(t, false)
		blocks := strings.SplitN(output, "=== host-two#s2 ===", 2)
		require.Len(t, blocks, 2, "host-two must have its own block")
		assert.Contains(t, blocks[0], "Exit code: 0", "a host that ran keeps its exit code")
		assert.Contains(t, blocks[1], "Result: "+detail)
		assert.NotContains(t, blocks[1], "Exit code", "a job that never ran has no exit code")
		assert.Contains(t, blocks[1], "=== host-three#s3 ===\nResult: refused: locked down\n",
			"a code without a detail is worded as run-result words it")
		assert.NotContains(t, output, "\x1b", "the controller's text reaches the terminal sanitized")
	})

	t.Run("json", func(t *testing.T) {
		var entries []KeyedOutputEntry
		require.NoError(t, json.Unmarshal([]byte(run(t, true)), &entries))
		payloads := map[string]map[string]interface{}{}
		for _, e := range entries {
			var p map[string]interface{}
			require.NoError(t, json.Unmarshal(e.Payload, &p))
			payloads[e.Key] = p
		}
		assert.Equal(t, "deduplicated", payloads["host-two#s2"]["result_code"])
		assert.Contains(t, payloads["host-two#s2"]["result_detail"], detail)
		assert.NotContains(t, payloads["host-one#s1"], "result_code", "a job that ran carries no result code")
	})
}
