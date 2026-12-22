// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/audit"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// setupAuditTestServer creates a test server and wires the controller URL to it,
// authenticated via a generated admin mTLS bundle (Issue #3688: API-key auth was
// removed from the cfg CLI, so tests must use a bundle or session credential).
func setupAuditTestServer(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	bundleFilePath := filepath.Join(t.TempDir(), "admin.bundle.yaml")
	generateTestBundleFile(t, bundleFilePath, srv.URL)

	origURL := healthURL
	origInsecure := controllerTLSInsecure
	origBundlePath := bundlePath
	origNoBundle := noBundle
	t.Cleanup(func() {
		healthURL = origURL
		controllerTLSInsecure = origInsecure
		bundlePath = origBundlePath
		noBundle = origNoBundle
	})
	healthURL = srv.URL
	controllerTLSInsecure = true
	bundlePath = bundleFilePath
	noBundle = false
}

// writeAuditPage answers the way GET /api/v1/audit/entries does:
// {"data": {"entries": [...], "has_more": bool}}.
func writeAuditPage(w http.ResponseWriter, entries []auditEntry, hasMore bool) {
	if entries == nil {
		entries = []auditEntry{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"data": map[string]interface{}{"entries": entries, "has_more": hasMore},
	})
}

// runAuditListSplit runs the audit list command and returns what it wrote to stdout
// and to stderr.
func runAuditListSplit(t *testing.T) (stdout, stderr string) {
	t.Helper()
	stderr = captureStderr(t, func() {
		stdout = captureStdout(t, func() {
			require.NoError(t, runControllerAuditList(controllerAuditListCmd, []string{}))
		})
	})
	return stdout, stderr
}

// resetAuditFlags restores default values for audit list command flags.
func resetAuditFlags(t *testing.T) {
	t.Helper()
	origSince := auditSince
	origUntil := auditUntil
	origLimit := auditLimit
	origOffset := auditOffset
	origSeverity := auditSeverity
	origAction := auditAction
	origEventType := auditEventType
	origUserID := auditUserID
	origResult := auditResult
	origModule := auditModule
	origFormat := healthFormat
	t.Cleanup(func() {
		auditSince = origSince
		auditUntil = origUntil
		auditLimit = origLimit
		auditOffset = origOffset
		auditSeverity = origSeverity
		auditAction = origAction
		auditEventType = origEventType
		auditUserID = origUserID
		auditResult = origResult
		auditModule = origModule
		healthFormat = origFormat
	})
	auditSince = ""
	auditUntil = ""
	auditLimit = 50
	auditOffset = 0
	auditSeverity = ""
	auditAction = ""
	auditEventType = ""
	auditUserID = ""
	auditResult = ""
	auditModule = ""
	healthFormat = "text"
}

func TestControllerAuditList_TabularOutput(t *testing.T) {
	resetAuditFlags(t)

	ts := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	entries := []auditEntry{
		{
			ID:        "entry-1",
			TenantID:  "tenant-a",
			Timestamp: ts,
			Action:    "create",
			UserID:    "alice",
			Severity:  "low",
			Result:    "success",
		},
	}

	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAuditPage(w, entries, false)
	})

	output := captureStdout(t, func() {
		err := runControllerAuditList(controllerAuditListCmd, []string{})
		require.NoError(t, err)
	})

	assert.Contains(t, output, "TIMESTAMP", "tabular header must include TIMESTAMP")
	assert.Contains(t, output, "SEVERITY", "tabular header must include SEVERITY")
	assert.Contains(t, output, "ACTION", "tabular header must include ACTION")
	assert.Contains(t, output, "USER", "tabular header must include USER")
	assert.Contains(t, output, "RESULT", "tabular header must include RESULT")
	assert.Contains(t, output, "alice")
	assert.Contains(t, output, "create")
	assert.Contains(t, output, "success")
}

func TestControllerAuditList_JSONFormat(t *testing.T) {
	resetAuditFlags(t)
	healthFormat = "json"

	ts := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	entries := []auditEntry{
		{
			ID:        "entry-json",
			TenantID:  "tenant-a",
			Timestamp: ts,
			Action:    "delete",
			UserID:    "bob",
			Severity:  "high",
			Result:    "success",
		},
	}

	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAuditPage(w, entries, false)
	})

	output, stderr := runAuditListSplit(t)
	assert.Empty(t, stderr, "a last page writes no notice")

	var parsed []auditEntry
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(output)), &parsed),
		"--format=json output must be a valid JSON array; got: %s", output)
	require.Len(t, parsed, 1)
	assert.Equal(t, "entry-json", parsed[0].ID)
	assert.Equal(t, "bob", parsed[0].UserID)
}

func TestControllerAuditList_EmptyResultMessage(t *testing.T) {
	resetAuditFlags(t)

	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAuditPage(w, nil, false)
	})

	output := captureStdout(t, func() {
		err := runControllerAuditList(controllerAuditListCmd, []string{})
		require.NoError(t, err)
	})

	assert.Equal(t, "No audit entries found\n", output, "a last empty page prints no more-entries notice")
}

func TestControllerAuditList_OffsetAndLimitForwardedAsQueryParams(t *testing.T) {
	resetAuditFlags(t)
	auditLimit = 25
	auditOffset = 100

	var capturedQuery string
	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		capturedQuery = r.URL.RawQuery
		writeAuditPage(w, nil, false)
	})

	output := captureStdout(t, func() {
		err := runControllerAuditList(controllerAuditListCmd, []string{})
		require.NoError(t, err)
	})

	assert.Contains(t, capturedQuery, "limit=25", "limit must be forwarded as query param")
	assert.Contains(t, capturedQuery, "offset=100", "offset must be forwarded as query param")
	assert.Contains(t, output, "No audit entries found")
}

func TestControllerAuditList_HTTPErrorPropagates(t *testing.T) {
	resetAuditFlags(t)

	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"code":"AUDIT_NOT_AVAILABLE"}}`))
	})

	err := runControllerAuditList(controllerAuditListCmd, []string{})
	require.Error(t, err, "non-OK HTTP response must propagate as an error")
	assert.Contains(t, err.Error(), "503")
}

func TestControllerAuditList_HasMoreTextNamesOffsetAndLimit(t *testing.T) {
	resetAuditFlags(t)
	auditLimit = 1
	auditOffset = 10

	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAuditPage(w, []auditEntry{{ID: "e1", Action: "update", UserID: "carol", Result: "success"}}, true)
	})

	output, stderr := runAuditListSplit(t)
	assert.Empty(t, stderr)
	lines := strings.Split(strings.TrimSpace(output), "\n")
	require.Len(t, lines, 3, "header, one entry, notice; got: %s", output)
	assert.Contains(t, lines[1], "carol")
	assert.Contains(t, lines[2], "More audit entries exist")
	assert.Contains(t, lines[2], "--offset 11", "the notice names the next offset")
	assert.Contains(t, lines[2], "--limit")
}

func TestControllerAuditList_HasMoreJSONNoticeOnStderr(t *testing.T) {
	resetAuditFlags(t)
	healthFormat = "json"

	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAuditPage(w, []auditEntry{{ID: "e1", Action: "update", UserID: "carol"}}, true)
	})

	output, stderr := runAuditListSplit(t)
	var parsed []auditEntry
	require.NoError(t, json.Unmarshal([]byte(output), &parsed),
		"stdout must stay a valid JSON array; got: %s", output)
	require.Len(t, parsed, 1)
	assert.Equal(t, "e1", parsed[0].ID)
	assert.NotContains(t, output, "More audit entries exist")
	assert.Contains(t, stderr, "More audit entries exist")
	assert.Contains(t, stderr, "--offset 50")
	assert.Contains(t, stderr, "--limit")
}

func TestControllerAuditList_EmptyJSONIsAnEmptyArray(t *testing.T) {
	resetAuditFlags(t)
	healthFormat = "json"

	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAuditPage(w, nil, false)
	})

	output, stderr := runAuditListSplit(t)
	assert.JSONEq(t, "[]", output)
	assert.Empty(t, stderr)
}

// An empty page can still have more entries: --module filters after paging.
func TestControllerAuditList_EmptyPageWithHasMorePrintsNotice(t *testing.T) {
	resetAuditFlags(t)
	auditModule = "hyperv"

	setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		writeAuditPage(w, nil, true)
	})

	output, stderr := runAuditListSplit(t)
	assert.Empty(t, stderr)
	assert.Contains(t, output, "No audit entries found")
	assert.Contains(t, output, "More audit entries exist")
	assert.Contains(t, output, "--offset 50")
}

func TestAuditMoreNotice_ClampsLimitLikeTheController(t *testing.T) {
	assert.Contains(t, auditMoreNotice(0, 1000), "--offset 500")
	assert.Contains(t, auditMoreNotice(5, 0), "--offset 6")
	assert.Contains(t, auditMoreNotice(-100, 50), "--offset 50", "a negative offset reads as 0")
}

// An answer without data.entries is refused, never shown as an empty audit log.
func TestControllerAuditList_AnswerWithoutEntriesFails(t *testing.T) {
	for name, body := range map[string]string{
		"array data":   `{"data":[]}`,
		"empty data":   `{"data":{}}`,
		"null data":    `{"data":null}`,
		"null entries": `{"data":{"entries":null,"has_more":false}}`,
	} {
		t.Run(name, func(t *testing.T) {
			resetAuditFlags(t)
			setupAuditTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			})
			var err error
			output := captureStdout(t, func() {
				err = runControllerAuditList(controllerAuditListCmd, []string{})
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "failed to parse response")
			assert.NotContains(t, output, "No audit entries found")
		})
	}
}

// useRealAuditController points the audit command at the controller's real router and
// audit handler through a stored, root-scoped session, and records entries in the root
// tenant's audit log.
func useRealAuditController(t *testing.T, actions ...string) {
	t.Helper()
	resetAuditFlags(t)
	origURL, origInsecure := healthURL, controllerTLSInsecure
	t.Cleanup(func() { healthURL, controllerTLSInsecure = origURL, origInsecure })
	healthURL, controllerTLSInsecure = "", false

	c := useRealControllerStrongSession(t, "audit-list-test")
	for _, action := range actions {
		require.NoError(t, c.audit.RecordEventDurable(context.Background(),
			audit.SecurityEvent(dirTestTenant, "audit-list-test", action, "recorded by the test", business.AuditSeverityHigh)))
	}
}

// TestControllerAuditList_RealHandlerPrintsRecordedEntry runs the command against the
// controller's real GET /api/v1/audit/entries handler, so a change to the answer's
// envelope fails here.
func TestControllerAuditList_RealHandlerPrintsRecordedEntry(t *testing.T) {
	useRealAuditController(t, "audit.cli.recorded")

	output, stderr := runAuditListSplit(t)
	assert.Empty(t, stderr)
	assert.Contains(t, output, "TIMESTAMP")
	assert.Contains(t, output, "audit.cli.recorded")
	assert.Contains(t, output, "high")
	assert.NotContains(t, output, "More audit entries exist")

	healthFormat = "json"
	output, stderr = runAuditListSplit(t)
	assert.Empty(t, stderr)
	var parsed []auditEntry
	require.NoError(t, json.Unmarshal([]byte(output), &parsed), "stdout must be a JSON array; got: %s", output)
	var found bool
	for _, e := range parsed {
		if e.Action == "audit.cli.recorded" {
			found = true
			assert.Equal(t, dirTestTenant, e.TenantID)
			assert.Equal(t, "audit-list-test", e.UserID)
		}
	}
	assert.True(t, found, "the recorded entry is in the JSON output: %s", output)
}

// TestControllerAuditList_RealHandlerHasMore pages the real handler with --limit 1 over
// two recorded entries, so has_more comes from the controller itself.
func TestControllerAuditList_RealHandlerHasMore(t *testing.T) {
	useRealAuditController(t, "audit.cli.first", "audit.cli.second")
	auditLimit = 1

	output, _ := runAuditListSplit(t)
	assert.Contains(t, output, "More audit entries exist")
	assert.Contains(t, output, "--offset 1")

	healthFormat = "json"
	output, stderr := runAuditListSplit(t)
	var parsed []auditEntry
	require.NoError(t, json.Unmarshal([]byte(output), &parsed), "stdout must be a JSON array; got: %s", output)
	assert.Len(t, parsed, 1)
	assert.Contains(t, stderr, "More audit entries exist")

	// --module filters after paging: a page with no match can still have more entries.
	healthFormat = "text"
	auditModule = "no-such-module"
	output, _ = runAuditListSplit(t)
	assert.Contains(t, output, "No audit entries found")
	assert.Contains(t, output, "More audit entries exist")
}

// TestControllerAuditList_RealHandlerRefusesDateWithoutTime runs the command with a
// --since that is a date without a time: the controller refuses it, so the command
// fails naming the parameter and the format and prints no entries, instead of
// listing entries from outside the period asked for.
func TestControllerAuditList_RealHandlerRefusesDateWithoutTime(t *testing.T) {
	useRealAuditController(t, "audit.cli.recorded")
	auditSince = "2026-12-22"

	var err error
	stderr := captureStderr(t, func() {
		output := captureStdout(t, func() {
			err = runControllerAuditList(controllerAuditListCmd, []string{})
		})
		assert.Empty(t, output, "no entries are printed")
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "400")
	assert.Contains(t, err.Error(), "VALIDATION_ERROR")
	assert.Contains(t, err.Error(), "since must be a single RFC 3339 timestamp")
	assert.NotContains(t, err.Error(), "audit.cli.recorded")
	assert.NotContains(t, stderr, "audit.cli.recorded")
}
