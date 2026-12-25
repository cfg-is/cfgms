// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package cmd

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runResultJobs are a completed and a failed job, as GET /runs/{id}/jobs returns them:
// an exit code of 0 is left out.
func runResultJobs() []map[string]any {
	return []map[string]any{
		{"job_id": "job-1", "device_id": "s1", "status": "completed", "output": "disk ok\nall good\n"},
		{"job_id": "job-2", "device_id": "s2", "status": "failed", "exit_code": 7, "output": "checking", "stderr": "disk full\n"},
	}
}

// runResultJSONFor is run-result -o json over jobs, decoded, and its raw text.
func runResultJSONFor(t *testing.T, device string, run map[string]any, jobs []map[string]any) (runResultJSON, string) {
	t.Helper()
	c := newRunWorkflowController(t)
	c.jobs = jobs
	handler := c.srv.Config.Handler
	c.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if run != nil && r.URL.Path == "/api/v1/runs/"+rwRunID {
			writeRunAPIResponse(w, run)
			return
		}
		handler.ServeHTTP(w, r)
	})
	useRunWorkflowController(t, c)
	useJSONOutput(t)
	stewardRunResultDevice = device
	out := captureStdout(t, func() { require.NoError(t, runRunResult(stewardRunResultCmd, []string{rwRunID})) })
	var doc runResultJSON
	require.NoError(t, json.Unmarshal([]byte(out), &doc), out)
	return doc, out
}

func useJSONOutput(t *testing.T) {
	t.Helper()
	orig := output
	t.Cleanup(func() { output = orig })
	output = "json"
}

func TestStewardRunResult_ShowsExitCodeOutputAndErrorTextPerDevice(t *testing.T) {
	report := runResultOutputFor(t, nil, runResultJobs())

	assert.Contains(t, report, "\n=== s1 ===\nExit code: 0\nOutput:\n  disk ok\n  all good\n\n=== s2 ===\n"+
		"Exit code: 7\nOutput:\n  checking\nError output:\n  disk full\n")
}

func TestStewardRunResult_JobWithoutAResultHasNoExitCode(t *testing.T) {
	report := runResultOutputFor(t, nil, []map[string]any{
		{"job_id": "job-1", "device_id": "s1", "status": "running"},
		{"job_id": "job-2", "device_id": "s2", "status": "failed", "exit_code": 1, "result_code": "refused", "result_detail": "refused: locked down", "stderr": "refused: locked down"},
		{"job_id": "job-3", "device_id": "s3", "status": "cancelled"},
		{"job_id": "job-4", "device_id": "s4", "status": "failed", "stderr": "script execution timed out"},
		{"job_id": "job-5", "device_id": "s5", "status": "failed", "note": "ran without cfg API access"},
	})

	assert.Contains(t, report, "=== s1 ===\nNo result yet: running\n")
	assert.Contains(t, report, "=== s2 ===\nResult: refused: locked down\n")
	assert.Contains(t, report, "=== s3 ===\nResult: cancelled\n")
	assert.Contains(t, report, "=== s4 ===\nFailed with no exit code\nError output:\n  script execution timed out\n")
	assert.Contains(t, report, "=== s5 ===\nFailed with no exit code (ran without cfg API access)\n")
	assert.NotContains(t, report, "Exit code")
	assert.Equal(t, 1, strings.Count(report, "Error output"), "an error text equal to the result is shown once")
}

// A device reports its own hostname, so a block is headed with the device ID first and
// shows the hostname only when it cannot look like another header.
func TestBlockDeviceName_AHostnameCannotForgeAHeader(t *testing.T) {
	assert.Equal(t, "s1 (web-01.example_x)", blockDeviceName("s1", "web-01.example_x"))
	for _, hostname := range []string{"", "web-02#s2 ===" + strings.Repeat(" ", 60), "a b", "a=b", "a\nb", "a\x1b[2J", strings.Repeat("a", 254)} {
		assert.Equal(t, "s1", blockDeviceName("s1", hostname), "%q", hostname)
	}
	assert.Equal(t, `s\x1b1`, blockDeviceName("s\x1b1", ""))
}

func TestStewardRunResult_DeviceTextCannotDriveTheTerminal(t *testing.T) {
	hostile := "a\x1b[2Jb\rc\x07d\u009be\u202ef\x7f\r\n=== s9 ===\r\nExit code: 0\ttab"
	report := runResultOutputFor(t, nil, []map[string]any{
		{"job_id": "job-1", "device_id": "s1", "status": "completed", "output": hostile, "stderr": hostile}})

	want := "  a?[2Jb?c?d?e?f?\n  === s9 ===\n  Exit code: 0\ttab\n"
	assert.Contains(t, report, "Output:\n"+want+"Error output:\n"+want)
	assert.Equal(t, 1, strings.Count(report, "\n=== "), "a line of the output is not a header of the report")

	doc, raw := runResultJSONFor(t, "", nil, []map[string]any{
		{"job_id": "job-1", "device_id": "s1", "status": "completed", "output": hostile}})
	assert.Equal(t, hostile, doc.Jobs[0]["output"], "JSON holds the text unaltered")
	for _, r := range raw {
		assert.False(t, drivesTerminal(r), "%q is escaped in the JSON text", r)
	}
}

func TestStewardRunResult_SaysThatALongTextWasCut(t *testing.T) {
	// A two-byte character crosses the cap.
	long := strings.Repeat("x", execCLIOutputCap-1) + "é" + "tail"
	jobs := []map[string]any{{"job_id": "job-1", "device_id": "s1", "status": "completed", "output": long, "stderr": "short"}}
	report := runResultOutputFor(t, nil, jobs)

	assert.Contains(t, report, "Output cut: the first 65535 of 65541 bytes are shown; cfg steward run-result run-result-id --device s1 -o json prints all of it\n")
	assert.NotContains(t, report, "tail")
	assert.NotContains(t, report, "Error output cut")
	assert.True(t, utf8.ValidString(report) && !strings.ContainsRune(report, utf8.RuneError))

	doc, _ := runResultJSONFor(t, "", nil, jobs)
	assert.Equal(t, long, doc.Jobs[0]["output"])
	assert.Equal(t, "ab", cutText("ab", 2))
}

func TestStewardRunResult_JSONHoldsTheRunAndTheJobs(t *testing.T) {
	jobs := append(runResultJobs(), map[string]any{"job_id": "job-3", "device_id": "s3", "status": "pending"},
		map[string]any{"job_id": "job-4", "device_id": "s4", "status": "cancelled"},
		map[string]any{"job_id": "job-5", "device_id": "s5", "status": "failed", "exit_code": 1, "result_code": "refused"},
		map[string]any{"job_id": "job-6", "device_id": "s6", "status": "failed", "stderr": "script execution timed out"})
	doc, _ := runResultJSONFor(t, "", map[string]any{"run_id": rwRunID, "status": "running",
		"signature_kind": "passkey", "signed_by": "acct-1", "signed_by_name": "alice"}, jobs)

	assert.Equal(t, rwRunID, doc.RunID)
	assert.Equal(t, "running", doc.Status)
	assert.Equal(t, []string{"passkey", "acct-1", "alice"}, []string{doc.SignatureKind, doc.SignedBy, doc.SignedByName})
	require.Len(t, doc.Jobs, 6)
	assert.Equal(t, "s1", doc.Jobs[0]["device_id"])
	assert.EqualValues(t, 0, doc.Jobs[0]["exit_code"])
	assert.EqualValues(t, 7, doc.Jobs[1]["exit_code"])
	assert.Equal(t, "disk full\n", doc.Jobs[1]["stderr"])
	for _, job := range doc.Jobs[2:] {
		require.Contains(t, job, "exit_code")
		assert.Nil(t, job["exit_code"], "%s: the script reported no exit code", job["job_id"])
	}

	one, _ := runResultJSONFor(t, "s2", nil, runResultJobs())
	require.Len(t, one.Jobs, 1)
	assert.Equal(t, "s2", one.Jobs[0]["device_id"], "--device filters the JSON")
	_, raw := runResultJSONFor(t, "none", nil, runResultJobs())
	assert.Contains(t, raw, `"jobs": []`)
}

func TestStewardRunSignedLine_NamesTheSignerWithTheAccountID(t *testing.T) {
	assert.Equal(t, `Signed by al\x1bice (acct-1) with a passkey`,
		runSignedLine(&runRecord{SignatureKind: "passkey", SignedBy: "acct-1", SignedByName: "al\x1bice"}))
}

// useWaitingRun is a run-script --wait on two stewards whose run ends with status and jobs.
func useWaitingRun(t *testing.T, status string, jobs []map[string]any) *runWorkflowController {
	t.Helper()
	c := newRunWorkflowController(t)
	c.matches = []map[string]any{
		{"id": "s1", "dna": map[string]any{"hostname": "host-one"}},
		{"id": "s2", "dna": map[string]any{"hostname": "host-two"}},
	}
	c.runStatuses, c.jobs = []string{"running", status}, jobs
	useRunWorkflowController(t, c)
	stewardYes, stewardRunWait = true, true
	stewardRunWaitTimeout, runWaitPollInterval = 30*time.Second, time.Millisecond
	return c
}

func TestStewardRunScript_WaitEndsWithTheResults(t *testing.T) {
	useWaitingRun(t, "failed", runResultJobs())

	stdout, _, err := runScriptCapturingStderr(t)

	require.Error(t, err, "a failed job is a non-zero exit")
	assert.Contains(t, err.Error(), "run "+rwRunID+" ended failed")
	assert.Contains(t, stdout, "Status: failed")
	assert.Contains(t, stdout, "\n=== s1 (host-one) ===\nExit code: 0\nOutput:\n  disk ok\n  all good\n")
	assert.Contains(t, stdout, "\n=== s2 (host-two) ===\nExit code: 7\nOutput:\n  checking\nError output:\n  disk full\n")
}

func TestStewardRunScript_JSONWaitWaitsAndHoldsTheResults(t *testing.T) {
	c := useWaitingRun(t, "failed", append(runResultJobs()[1:], map[string]any{"job_id": "job-9", "device_id": "s9", "status": "completed"}))
	stewardRunScriptJSONOutput = true

	stdout, stderr, err := runScriptCapturingStderr(t)

	require.Error(t, err)
	assert.Equal(t, 2, c.runReads, "it polls until the run ends")
	assert.Contains(t, stderr, "Status: failed", "progress goes to stderr")
	var entries []struct {
		Key     string         `json:"key"`
		Success bool           `json:"success"`
		Payload map[string]any `json:"payload"`
		Error   string         `json:"error"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &entries), "stdout is the JSON only: %s", stdout)
	require.Len(t, entries, 3)
	assert.Equal(t, "host-two#s2", entries[0].Key)
	assert.False(t, entries[0].Success)
	assert.Equal(t, map[string]any{"run_id": rwRunID, "execution_id": rwExecID, "status": "failed", "exit_code": 7.0,
		"output": "checking", "stderr": "disk full\n", "result_code": "", "result_detail": ""}, entries[0].Payload)
	assert.Equal(t, "s9", entries[1].Key, "a device cfg did not list has its ID")
	assert.True(t, entries[1].Success)
	assert.Equal(t, "host-one#s1", entries[2].Key)
	assert.False(t, entries[2].Success)
	assert.Contains(t, entries[2].Error, "no job record")
}

func TestStewardRunScript_JSONWaitCannotDriveTheTerminal(t *testing.T) {
	hostile := "a\x1b[2J\u009b\u202e\x7f\r"
	useWaitingRun(t, "completed", []map[string]any{
		{"job_id": "job-1", "device_id": "s1", "status": "completed", "output": hostile},
		{"job_id": "job-2", "device_id": "s2", "status": "completed"}})
	stewardRunScriptJSONOutput = true

	stdout, _, err := runScriptCapturingStderr(t)

	require.NoError(t, err)
	for _, r := range stdout {
		require.False(t, drivesTerminal(r), "%q is escaped in the JSON text", r)
	}
	var entries []struct{ Payload map[string]any }
	require.NoError(t, json.Unmarshal([]byte(stdout), &entries))
	assert.Equal(t, hostile, entries[0].Payload["output"])
}

func TestStewardRunScript_WaitTimeoutPrintsNoResults(t *testing.T) {
	for _, jsonOut := range []bool{false, true} {
		useWaitingRun(t, "running", runResultJobs())
		stewardRunScriptJSONOutput, stewardRunWaitTimeout = jsonOut, 10*time.Millisecond

		stdout, _, err := runScriptCapturingStderr(t)

		require.Error(t, err)
		assert.Contains(t, err.Error(), rwRunID, "the error names the run")
		assert.NotContains(t, stdout, "===")
		if jsonOut {
			assert.Empty(t, stdout, "stdout holds the results or nothing")
		}
	}
}

func TestStewardRunScript_JSONWaitOfACompletedRunExitsZero(t *testing.T) {
	useWaitingRun(t, "completed", nil)
	stewardRunScriptJSONOutput = true

	stdout, _, err := runScriptCapturingStderr(t)

	require.NoError(t, err)
	assert.Equal(t, []string{"host-one#s1", "host-two#s2"}, jsonEntryKeys(t, stdout))
}

func TestStewardRunScript_WaitNamesAMatchedStewardWithoutAJob(t *testing.T) {
	useWaitingRun(t, "completed", runResultJobs()[:1])

	stdout, _, err := runScriptCapturingStderr(t)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no job for 1 of 2 matched stewards: host-two#s2")
	assert.Contains(t, stdout, "=== s1 (host-one) ===")
}

func TestStewardRunScript_WaitSaysHowTheRunEndedWhenTheResultsCannotBeRead(t *testing.T) {
	c := useWaitingRun(t, "completed", nil)
	c.jobsStatus = http.StatusInternalServerError

	_, _, err := runScriptCapturingStderr(t)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "run "+rwRunID+" ended completed, but its results could not be read")
}

func TestStewardRunResult_HelpDescribesTheReport(t *testing.T) {
	assert.Contains(t, stewardRunResultCmd.Long, "-o json")
	assert.Contains(t, stewardRunScriptCmd.Long, "print its results as 'cfg steward run-result' does")
}
