// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"text/tabwriter"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	runmanager "github.com/cfgis/cfgms/features/controller/run"
)

// writeRunResultAPI answers the two reads of run-result: GET /api/v1/runs/{id}/jobs
// with jobs, and GET /api/v1/runs/{id} with run, or with a completed run that
// records no signature when run is nil.
func writeRunResultAPI(w http.ResponseWriter, r *http.Request, run map[string]interface{}, jobs interface{}) {
	if strings.HasSuffix(r.URL.Path, "/jobs") {
		writeRunAPIResponse(w, jobs)
		return
	}
	if run == nil {
		run = map[string]interface{}{"run_id": strings.TrimPrefix(r.URL.Path, "/api/v1/runs/"), "status": "completed"}
	}
	writeRunAPIResponse(w, run)
}

// runResultOutput is the job table of run-result: its stdout up to the first device block.
func runResultOutput(t *testing.T, jobs []map[string]interface{}) string {
	t.Helper()
	return runResultTable(t, runResultOutputFor(t, nil, jobs))
}

// runResultTable is the part of a run-result report above its device blocks.
func runResultTable(t *testing.T, report string) string {
	t.Helper()
	table, _, found := strings.Cut(report, "\n=== ")
	require.True(t, found, "the report has a device block: %s", report)
	return table
}

// runResultOutputFor is the stdout of run-result for a run the API answers with run
// (see writeRunResultAPI) and jobs.
func runResultOutputFor(t *testing.T, run map[string]interface{}, jobs []map[string]interface{}) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRunResultAPI(w, r, run, jobs)
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true
	stewardRunResultDevice = ""

	return captureStdout(t, func() {
		require.NoError(t, runRunResult(stewardRunResultCmd, []string{"run-result-id"}))
	})
}

func TestStewardRunResult_PrintsResultColumnForNotDeliveredJob(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "status": "failed", "result_code": "not_delivered", "stderr": "not delivered: x"},
		{"job_id": "job-002", "device_id": "device-beta", "status": "completed"},
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 4)
	assert.Equal(t, []string{"DEVICE", "STATUS", "JOB", "ID", "EXECUTION", "ID", "RESULT"}, strings.Fields(lines[0]))
	assert.True(t, strings.HasSuffix(lines[2], "not delivered"), lines[2])
	assert.True(t, strings.HasSuffix(lines[3], "-"), lines[3])
	assert.NotContains(t, output, "not delivered: x", "stderr text is not echoed into the table")
}

func TestStewardRunResult_WithoutResultCodesPrintsNoResultColumn(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "execution_id": "exec-111", "status": "completed"},
	})

	var legacy bytes.Buffer
	w := tabwriter.NewWriter(&legacy, 0, 0, 2, ' ', 0)
	_, _ = w.Write([]byte("DEVICE\tSTATUS\tJOB ID\tEXECUTION ID\n------\t------\t------\t------------\ndevice-alpha\tcompleted\tjob-001\texec-111\n"))
	require.NoError(t, w.Flush())
	assert.Equal(t, legacy.String(), output)
	assert.NotContains(t, output, "RESULT")
}

func TestStewardRunResult_UnknownResultCodeIsQuoted(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "status": "failed", "result_code": "<b>x\n</b>"},
		{"job_id": "job-002", "device_id": "device-beta", "status": "failed", "result_code": "refused"},
	})

	assert.Contains(t, output, `failed (unrecognised result "<b>x\n</b>")`)
	assert.Contains(t, output, "refused: locked down")
}

func TestStewardRunResult_PrintsResultColumnForRejectedJob(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "status": "failed", "result_code": "rejected", "stderr": "rejected by steward: unauthenticated"},
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 3)
	assert.Equal(t, []string{"device-alpha", "failed", "job-001", "rejected", "by", "steward"}, strings.Fields(lines[2]))
	assert.NotContains(t, output, "unrecognised")
}

func TestStewardRunResult_PrintsDeduplicatedJob(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "status": "cancelled", "result_code": "deduplicated"},
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 3)
	assert.True(t, strings.HasSuffix(lines[2], "not run: already queued"), lines[2])
	assert.NotContains(t, output, "unrecognised result")
}

// A steward too old to run a library script while locked is named per device, with
// the controller's detail when it sends one and the same sentence without it.
func TestStewardRunResult_NamesStewardTooOldForLockedLibraryRun(t *testing.T) {
	const sentence = "this steward's version cannot run a library script while it is locked down; update the steward"
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "status": "failed", "result_code": "locked_run_unsupported", "result_detail": sentence},
		{"job_id": "job-002", "device_id": "device-beta", "status": "failed", "result_code": "locked_run_unsupported"},
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 4)
	for i, device := range map[int]string{2: "device-alpha", 3: "device-beta"} {
		assert.True(t, strings.HasPrefix(lines[i], device), lines[i])
		assert.True(t, strings.HasSuffix(lines[i], sentence), lines[i])
	}
	assert.NotContains(t, output, "unrecognised")
}

// A library script not sent to a locked steward because the run is unsigned, or
// because the script declares a DNA-bound parameter, is named per device with the
// controller's sentence, with or without the detail the controller sends.
func TestStewardRunResult_NamesLockedRunRefusals(t *testing.T) {
	for code, sentence := range map[string]string{
		"locked_run_unsigned":      "a locked steward runs a library script only when the person who runs it signs that run",
		"locked_run_dna_parameter": "a DNA-bound parameter cannot be signed for a locked steward",
	} {
		t.Run(code, func(t *testing.T) {
			output := runResultOutput(t, []map[string]interface{}{
				{"job_id": "job-001", "device_id": "device-alpha", "status": "failed", "result_code": code, "result_detail": sentence},
				{"job_id": "job-002", "device_id": "device-beta", "status": "failed", "result_code": code},
			})
			lines := strings.Split(strings.TrimSpace(output), "\n")
			require.Len(t, lines, 4)
			for i, device := range map[int]string{2: "device-alpha", 3: "device-beta"} {
				assert.True(t, strings.HasPrefix(lines[i], device), lines[i])
				assert.True(t, strings.HasSuffix(lines[i], sentence), lines[i])
			}
			assert.NotContains(t, output, "unrecognised")
		})
	}
}

// controllerResultCodes are the values of the ResultCode constants run.go declares.
func controllerResultCodes(t *testing.T) []string {
	t.Helper()
	path := filepath.Join("..", "..", "..", "features", "controller", "run", "run.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	require.NoError(t, err)
	var codes []string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if strings.HasPrefix(name.Name, "ResultCode") && i < len(spec.Values) {
				if lit, ok := spec.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					code, err := strconv.Unquote(lit.Value)
					require.NoError(t, err)
					codes = append(codes, code)
				}
			}
		}
		return true
	})
	return codes
}

// Every result code the controller records has words in cfg, and the sentences that name
// why a library script was not sent are the controller's own.
func TestStewardResultTexts_CoverEveryControllerResultCode(t *testing.T) {
	codes := controllerResultCodes(t)
	require.Contains(t, codes, runmanager.ResultCodeRunUnsupported)
	for _, code := range codes {
		assert.Contains(t, stewardActionResultTexts, code, "result code %q has no text", code)
	}
	for _, code := range []string{runmanager.ResultCodeLockedRunUnsupported, runmanager.ResultCodeLockedRunUnsigned,
		runmanager.ResultCodeLockedRunDNAParameter, runmanager.ResultCodeRunUnsupported} {
		assert.Equal(t, runmanager.ResultCodeDetail(code), stewardActionResultTexts[code], code)
	}
}

func TestStewardRunResult_ShowsTheNoteOfAJobThatRanWithoutAPIAccess(t *testing.T) {
	output := runResultOutput(t, []map[string]interface{}{
		{"job_id": "job-001", "device_id": "device-alpha", "status": "completed", "note": runmanager.APIAccessWithheldNote},
		{"job_id": "job-002", "device_id": "device-beta", "status": "completed"},
	})

	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 4)
	assert.Contains(t, lines[0], "RESULT")
	assert.True(t, strings.HasSuffix(lines[2], "ran without cfg API access (steward locked)"), lines[2])
	assert.True(t, strings.HasSuffix(lines[3], "-"), lines[3])
}

// signedRun is a run as GET /api/v1/runs/{id} answers it for a person's signed run.
func signedRun(kind, signer string) map[string]interface{} {
	return map[string]interface{}{"run_id": "run-signed", "status": "completed", "job_count": 1, "completed_jobs": 1,
		"created_by": signer, "signature_kind": kind, "signed_by": signer}
}

func runStatusOutputFor(t *testing.T, run map[string]interface{}) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRunAPIResponse(w, run)
	}))
	defer server.Close()

	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	return captureStdout(t, func() {
		require.NoError(t, runRunStatus(stewardRunStatusCmd, []string{"run-signed"}))
	})
}

// run-status says who signed a person's run and with which kind of signature.
func TestStewardRunStatus_NamesTheSignerAndTheKind(t *testing.T) {
	assert.Equal(t, "Run ID:    run-signed\nStatus:    completed\nJobs:      1 total, 1 completed, 0 failed\n"+
		"Signed by alice with a passkey\n", runStatusOutputFor(t, signedRun("passkey", "alice")))
	assert.Contains(t, runStatusOutputFor(t, signedRun("certificate", "bob")), "Signed by bob with a certificate\n")
}

// run-result prints the same line above the job table; an unsigned run prints none.
func TestStewardRunResult_NamesTheSignerAndTheKind(t *testing.T) {
	jobs := []map[string]interface{}{{"job_id": "job-001", "device_id": "device-alpha", "execution_id": "exec-111", "status": "completed"}}
	for kind, want := range map[string]string{
		"passkey":     "Signed by alice with a passkey",
		"certificate": "Signed by alice with a certificate",
	} {
		lines := strings.Split(strings.TrimSpace(runResultTable(t, runResultOutputFor(t, signedRun(kind, "alice"), jobs))), "\n")
		require.Len(t, lines, 4, kind)
		assert.Equal(t, want, lines[0], kind)
		assert.Equal(t, []string{"DEVICE", "STATUS", "JOB", "ID", "EXECUTION", "ID"}, strings.Fields(lines[1]), kind)
	}

	unsigned := runResultOutputFor(t, map[string]interface{}{"run_id": "run-signed", "status": "completed", "created_by": "alice"}, jobs)
	assert.NotContains(t, unsigned, "Signed by")
	assert.True(t, strings.HasPrefix(unsigned, "DEVICE"), unsigned)
}

// The signer's account is printed with its control characters escaped, and a kind
// this CLI does not know is printed quoted.
func TestStewardRunStatus_SignedLineEscapesTheSignerAndQuotesAnUnknownKind(t *testing.T) {
	assert.Equal(t, `Signed by ev\x1b[2Jil with a passkey`, runSignedLine(&runRecord{SignatureKind: "passkey", SignedBy: "ev\x1b[2Jil"}))
	assert.Equal(t, `Signed by alice with a signature of kind "future\n"`, runSignedLine(&runRecord{SignatureKind: "future\n", SignedBy: "alice"}))
	assert.Empty(t, runSignedLine(&runRecord{SignatureKind: "passkey"}), "no signer, no line")
	assert.Empty(t, runSignedLine(&runRecord{SignedBy: "alice"}), "no kind, no line")
}
