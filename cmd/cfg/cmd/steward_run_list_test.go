// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runListOf runs `cfg steward run-list` with args against a controller that answers the
// run list with status and runs. It returns the query of the request, stdout, stderr and
// the error of the command.
func runListOf(t *testing.T, status int, runs []map[string]any, args ...string) (query, stdout, stderr string, err error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/runs", r.URL.Path)
		query = r.URL.RawQuery
		if status != http.StatusOK {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":{"code":"TENANT_NOT_FOUND","message":"Tenant not found"}}`))
			return
		}
		writeRunAPIResponse(w, runs)
	}))
	defer server.Close()
	saveStewardRunGlobals(t)
	stewardURL = server.URL
	stewardTLSInsecure = true

	cmd := &cobra.Command{Use: "run-list"}
	cmd.Flags().StringVar(&stewardRunListTenant, "tenant", "", "")
	cmd.Flags().IntVar(&stewardRunListLimit, "limit", 50, "")
	cmd.Flags().IntVar(&stewardRunListOffset, "offset", 0, "")
	require.NoError(t, cmd.ParseFlags(args))
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() { err = runRunList(cmd, nil) })
	})
	return query, stdout, stderr, err
}

func listedRuns() []map[string]any {
	return []map[string]any{
		{"run_id": "run-2", "status": "running", "job_count": 3, "completed_jobs": 1, "failed_jobs": 1,
			"script_ref": "patch\u202e", "script_version": "1.2.0", "created_at": "2026-01-02T03:04:05.678Z", "tenant_id": "client-1"},
		{"run_id": "run-1", "status": "completed", "job_count": 1, "completed_jobs": 1, "created_at": "2026-01-01T00:00:00Z"},
	}
}

func TestStewardRunList_ShowsTheRunsOfATenant(t *testing.T) {
	query, stdout, stderr, err := runListOf(t, http.StatusOK, listedRuns(), "--tenant", "client-1")
	require.NoError(t, err)
	assert.Equal(t, "limit=50&offset=0&tenant=client-1", query)
	assert.Equal(t, "RUN ID  STATUS     JOBS  FAILED  SCRIPT  VERSION  CREATED\n"+
		"run-2   running    1/3   1       patch?  1.2.0    2026-01-02T03:04:05Z\n"+
		"run-1   completed  1/1   0       -       -        2026-01-01T00:00:00Z\n", stdout)
	assert.Empty(t, stderr)
}

func TestStewardRunList_WithoutATenantSendsNone(t *testing.T) {
	query, stdout, _, err := runListOf(t, http.StatusOK, []map[string]any{})
	require.NoError(t, err)
	assert.Equal(t, "limit=50&offset=0", query)
	assert.Equal(t, "No runs found.\n", stdout)
}

func TestStewardRunList_AFullPageNamesTheNext(t *testing.T) {
	query, _, stderr, err := runListOf(t, http.StatusOK, listedRuns(), "--limit", "2", "--offset", "4")
	require.NoError(t, err)
	assert.Equal(t, "limit=2&offset=4", query)
	assert.Contains(t, stderr, "--offset 6")
}

func TestStewardRunList_JSONHoldsWhatTheControllerSent(t *testing.T) {
	useJSONOutput(t)
	_, stdout, _, err := runListOf(t, http.StatusOK, listedRuns())
	require.NoError(t, err)
	assert.NotContains(t, stdout, "\u202e", "a bidirectional control is written as an escape")
	var runs []map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &runs))
	require.Len(t, runs, 2)
	assert.Equal(t, "client-1", runs[0]["tenant_id"])
	assert.Equal(t, "patch\u202e", runs[0]["script_ref"])
}

func TestStewardRunList_NamesATenantTheCallerCannotList(t *testing.T) {
	_, stdout, _, err := runListOf(t, http.StatusNotFound, nil, "--tenant", "sibling")
	require.ErrorContains(t, err, `tenant "sibling" not found`)
	assert.Empty(t, stdout)
}

func TestStewardRunList_RefusesBadFlagsBeforeARequest(t *testing.T) {
	for _, args := range [][]string{{"--limit", "0"}, {"--limit", "501"}, {"--offset", "-1"}, {"--tenant", ""}} {
		query, _, _, err := runListOf(t, http.StatusOK, nil, args...)
		require.ErrorContains(t, err, args[0])
		assert.Empty(t, query)
	}
}

func TestStewardRunResult_ADeviceWithoutAJobIsAnError(t *testing.T) {
	for _, json := range []bool{false, true} {
		if json {
			useJSONOutput(t)
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeRunResultAPI(w, r, nil, []map[string]any{{"job_id": "j1", "device_id": "s1", "status": "completed"}})
		}))
		saveStewardRunGlobals(t)
		stewardURL = server.URL
		stewardTLSInsecure = true
		stewardRunResultDevice = "s2"
		stdout := captureStdout(t, func() {
			require.ErrorContains(t, runRunResult(stewardRunResultCmd, []string{"run-1"}), `run run-1 has no job for device "s2"`)
		})
		assert.Empty(t, stdout)
		server.Close()
	}
}
