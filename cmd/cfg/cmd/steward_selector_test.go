// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// newResolveSelectorServer creates a test HTTP server that responds to
// POST /api/v1/fleet/resolve with the given steward list wrapped in the
// standard {"data": [...]} envelope.
func newResolveSelectorServer(t *testing.T, stewards []StewardInfo) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/fleet/resolve" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		envelope := struct {
			Data []StewardInfo `json:"data"`
		}{Data: stewards}
		if err := json.NewEncoder(w).Encode(envelope); err != nil {
			t.Errorf("failed to encode response: %v", err)
		}
	}))
}

// ---- resolveOrFailFast -------------------------------------------------------

func TestResolveOrFailFast_ZeroMatch_FailsWithClearError(t *testing.T) {
	srv := newResolveSelectorServer(t, []StewardInfo{})
	t.Cleanup(srv.Close)

	client, err := newClientFromFlags(srv.URL, "", false)
	require.NoError(t, err)

	_, err = resolveOrFailFast(context.Background(), client, "name:nonexistent")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "matched no stewards")
	assert.Contains(t, err.Error(), `"name:nonexistent"`)
}

func TestResolveOrFailFast_NonZeroMatch_ReturnsMatches(t *testing.T) {
	fixtures := []StewardInfo{
		{ID: "s1", Status: "online"},
		{ID: "s2", Status: "online"},
	}
	srv := newResolveSelectorServer(t, fixtures)
	t.Cleanup(srv.Close)

	client, err := newClientFromFlags(srv.URL, "", false)
	require.NoError(t, err)

	matches, err := resolveOrFailFast(context.Background(), client, "all")
	require.NoError(t, err)
	require.Len(t, matches, 2)
	assert.Equal(t, "s1", matches[0].ID)
}

func TestResolveOrFailFast_ServerError_PropagatesError(t *testing.T) {
	// Verify that non-200 responses from the resolve endpoint surface as errors.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"internal server error"}`, http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	client, err := newClientFromFlags(srv.URL, "", false)
	require.NoError(t, err)

	_, err = resolveOrFailFast(context.Background(), client, "all")
	require.Error(t, err)
	// The error must not be silently swallowed.
	assert.NotEmpty(t, err.Error())
}

// ---- runStewardList selector path -------------------------------------------

// setStewardListFlags points the steward CLI globals at the given fixture URL
// for the duration of the test and restores them afterward.
func setStewardListFlags(t *testing.T, url string) {
	t.Helper()
	origURL := stewardURL
	origInsecure := stewardTLSInsecure
	t.Cleanup(func() {
		stewardURL = origURL
		stewardTLSInsecure = origInsecure
	})
	stewardURL = url
	stewardTLSInsecure = true
}

func TestRunStewardList_SelectorPath_RendersResolvedMatches(t *testing.T) {
	// Exercises the len(args) > 0 selector branch end-to-end: resolveOrFailFast
	// against the fleet/resolve endpoint, hostname extraction from DNA, lastSeen
	// formatting, and tabwriter column layout + flush.
	lastSeen := time.Date(2026, 7, 9, 13, 30, 15, 0, time.UTC)
	fixtures := []StewardInfo{
		{
			ID:       "s1",
			Status:   "online",
			Version:  "1.2.3",
			LastSeen: lastSeen,
			DNA:      &StewardInfoDNA{Hostname: "web-01"},
		},
		{
			// No DNA and zero LastSeen: hostname and last-seen columns stay blank.
			ID:      "s2",
			Status:  "offline",
			Version: "1.2.0",
		},
	}
	srv := newResolveSelectorServer(t, fixtures)
	t.Cleanup(srv.Close)
	setStewardListFlags(t, srv.URL)

	output := captureStdout(t, func() {
		err := runStewardList(stewardListCmd, []string{"all"})
		require.NoError(t, err)
	})

	// Header and both resolved stewards are present.
	assert.Contains(t, output, "ID")
	assert.Contains(t, output, "HOSTNAME")
	assert.Contains(t, output, "s1")
	assert.Contains(t, output, "online")
	assert.Contains(t, output, "1.2.3")
	assert.Contains(t, output, "web-01")
	// LastSeen is formatted, not rendered as the raw zero-value time.
	assert.Contains(t, output, "2026-07-09 13:30:15")
	assert.Contains(t, output, "s2")
	assert.Contains(t, output, "offline")
}

func TestRunStewardList_SelectorPath_ZeroMatch_ReturnsError(t *testing.T) {
	// The error path: resolveOrFailFast returns a clear error when the selector
	// matches no stewards, and runStewardList propagates it.
	srv := newResolveSelectorServer(t, []StewardInfo{})
	t.Cleanup(srv.Close)
	setStewardListFlags(t, srv.URL)

	err := runStewardList(stewardListCmd, []string{"name:ghost"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "matched no stewards")
	assert.Contains(t, err.Error(), `"name:ghost"`)
}

// ---- confirmMultiHost --------------------------------------------------------

func TestConfirmMultiHost(t *testing.T) {
	// Tests run in non-interactive environments (stdin is never a TTY),
	// so the non-TTY path is always exercised for multi-match cases.
	cases := []struct {
		name        string
		matches     []StewardInfo
		yes         bool
		wantErr     bool
		errContains []string
	}{
		{
			name:    "single match no-prompt",
			matches: []StewardInfo{{ID: "s1"}},
			yes:     false,
			wantErr: false,
		},
		{
			name:    "single match with yes no-prompt",
			matches: []StewardInfo{{ID: "s1"}},
			yes:     true,
			wantErr: false,
		},
		{
			name:    "zero matches no-op",
			matches: nil,
			yes:     false,
			wantErr: false,
		},
		{
			// AC4: --yes suppresses confirmation, never the 0-match error.
			// The 0-match error is owned by resolveOrFailFast; confirmMultiHost
			// with zero matches and yes=true is simply a no-op here.
			name:    "zero matches with yes no-op",
			matches: nil,
			yes:     true,
			wantErr: false,
		},
		{
			name:    "multi-match with yes flag proceeds on non-TTY",
			matches: []StewardInfo{{ID: "s1", TenantID: "acme"}, {ID: "s2", TenantID: "acme"}},
			yes:     true,
			wantErr: false,
		},
		{
			// A4: fails closed in non-interactive contexts without --yes.
			name:        "multi-match no-yes on non-TTY fails closed",
			matches:     []StewardInfo{{ID: "s1", TenantID: "acme"}, {ID: "s2", TenantID: "beta"}},
			yes:         false,
			wantErr:     true,
			errContains: []string{"2", "--yes"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := confirmMultiHost(tc.matches, tc.yes)
			if tc.wantErr {
				require.Error(t, err)
				for _, substr := range tc.errContains {
					assert.Contains(t, err.Error(), substr)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// ---- keyedOutput -------------------------------------------------------------

func TestKeyedOutput_MultiSteward_SuccessAndFailure(t *testing.T) {
	matches := []StewardInfo{
		{ID: "s1", DNA: &StewardInfoDNA{Hostname: "host-a"}},
		{ID: "s2", DNA: &StewardInfoDNA{Hostname: "host-b"}},
	}
	payload := json.RawMessage(`{"detail":"ok"}`)
	results := map[string]fanOutResult{
		"host-a#s1": {Success: true, Payload: payload},
		"host-b#s2": {Success: false, Err: errors.New("connection refused")},
	}

	entries := keyedOutput(matches, results)
	require.Len(t, entries, 2)

	// Entries follow the same order as matches.
	assert.Equal(t, "host-a#s1", entries[0].Key)
	assert.True(t, entries[0].Success)
	assert.JSONEq(t, `{"detail":"ok"}`, string(entries[0].Payload))
	assert.Empty(t, entries[0].Error)

	assert.Equal(t, "host-b#s2", entries[1].Key)
	assert.False(t, entries[1].Success)
	assert.Equal(t, "connection refused", entries[1].Error)
}

func TestKeyedOutput_PartialFailure_AllRepresented(t *testing.T) {
	// Verify every steward entry appears in the output, success and failure alike.
	matches := []StewardInfo{{ID: "s1"}, {ID: "s2"}, {ID: "s3"}}
	results := map[string]fanOutResult{
		"#s1": {Success: true, Payload: json.RawMessage(`"done"`)},
		"#s2": {Success: false, Err: errors.New("timeout")},
		"#s3": {Success: true, Payload: json.RawMessage(`"done"`)},
	}

	entries := keyedOutput(matches, results)
	require.Len(t, entries, 3)

	var failures int
	for _, e := range entries {
		if !e.Success {
			failures++
		}
	}
	assert.Equal(t, 1, failures)
}

// ---- fanOutConcurrent --------------------------------------------------------

func TestFanOutConcurrent_ConcurrencyBound(t *testing.T) {
	// Verify that no more than fanOutConcurrencyBound goroutines execute the
	// action simultaneously. Synchronisation is deterministic: every goroutine
	// that enters the action body (i.e. has acquired a semaphore slot) sends one
	// signal on `started`, then blocks on `unblock`. The test reads exactly
	// fanOutConcurrencyBound signals — a barrier that provably means that many
	// goroutines are simultaneously in-flight and any further ones are still
	// parked at the semaphore — before releasing them. No sleeps, no busy-waits.
	const total = 50
	matches := make([]StewardInfo, total)
	for i := range matches {
		matches[i] = StewardInfo{ID: fmt.Sprintf("s%d", i)}
	}

	var inflight atomic.Int64
	var maxInflight atomic.Int64
	// started is buffered to total so no action goroutine ever blocks on send,
	// even the ones that pile up behind the semaphore once released.
	started := make(chan struct{}, total)
	// unblock is closed once peak measurement is done so goroutines can finish.
	unblock := make(chan struct{})

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Return values intentionally discarded: this test measures peak
		// concurrency via atomic counters, not the fan-out results or error.
		_, _ = fanOutConcurrent(context.Background(), matches,
			func(ctx context.Context, s StewardInfo) (json.RawMessage, error) {
				current := inflight.Add(1)
				for {
					prev := maxInflight.Load()
					if current <= prev || maxInflight.CompareAndSwap(prev, current) {
						break
					}
				}
				// Signal that this goroutine holds a semaphore slot, then block
				// until the test releases it — allowing other goroutines to pile
				// up at the semaphore while peak concurrency is measured.
				started <- struct{}{}
				select {
				case <-unblock:
				case <-ctx.Done():
				}
				inflight.Add(-1)
				return json.RawMessage(`"ok"`), nil
			})
	}()

	// Deterministic barrier: the semaphore admits exactly fanOutConcurrencyBound
	// goroutines at once, so this many started signals arrive before any slot is
	// freed. Once received, peak in-flight is measured at its true maximum.
	for i := 0; i < fanOutConcurrencyBound; i++ {
		<-started
	}

	// Unblock all goroutines so the test completes.
	close(unblock)
	<-done

	assert.LessOrEqual(t, maxInflight.Load(), int64(fanOutConcurrencyBound),
		"peak concurrency %d exceeded bound %d", maxInflight.Load(), fanOutConcurrencyBound)
}

func TestFanOutConcurrent_MixedResults_OverallErrNonNil(t *testing.T) {
	// One failing steward must produce a non-nil overallErr while still returning
	// all per-steward results.
	matches := []StewardInfo{
		{ID: "ok1"},
		{ID: "fail"},
		{ID: "ok2"},
	}

	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(_ context.Context, s StewardInfo) (json.RawMessage, error) {
			if s.ID == "fail" {
				return nil, errors.New("deliberate failure")
			}
			return json.RawMessage(`"success"`), nil
		})

	require.Error(t, overallErr, "overallErr must be non-nil when any steward action fails")
	assert.Len(t, results, 3)

	assert.True(t, results["#ok1"].Success)
	assert.True(t, results["#ok2"].Success)
	assert.False(t, results["#fail"].Success)
	assert.ErrorContains(t, results["#fail"].Err, "deliberate failure")
}

func TestFanOutConcurrent_AllSuccess_NilOverallErr(t *testing.T) {
	matches := []StewardInfo{{ID: "a"}, {ID: "b"}}
	results, overallErr := fanOutConcurrent(context.Background(), matches,
		func(_ context.Context, _ StewardInfo) (json.RawMessage, error) {
			return json.RawMessage(`"ok"`), nil
		})
	require.NoError(t, overallErr)
	assert.True(t, results["#a"].Success)
	assert.True(t, results["#b"].Success)
}

// ---- stewardKey --------------------------------------------------------------

func TestStewardKey_WithHostname(t *testing.T) {
	s := StewardInfo{ID: "abc123", DNA: &StewardInfoDNA{Hostname: "webserver-01"}}
	assert.Equal(t, "webserver-01#abc123", stewardKey(s))
}

func TestStewardKey_WithoutDNA(t *testing.T) {
	s := StewardInfo{ID: "abc123"}
	assert.Equal(t, "#abc123", stewardKey(s))
}

// ---- retired stewards are never action targets --------------------------------

const resolveRequest = "POST /api/v1/fleet/resolve"

// fleetRecorder is a TLS controller whose fleet/resolve answers fleet; every other
// request goes to next. It records each request and its last body by path.
type fleetRecorder struct {
	url string

	mu       sync.Mutex
	requests []string
	bodies   map[string][]byte
}

func newFleetRecorder(t *testing.T, fleet []StewardInfo, next http.Handler) *fleetRecorder {
	t.Helper()
	f := &fleetRecorder{bodies: map[string][]byte{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		line := r.Method + " " + r.URL.Path
		f.mu.Lock()
		f.requests = append(f.requests, line)
		f.bodies[r.URL.Path] = raw
		f.mu.Unlock()
		if line == resolveRequest {
			writeRunAPIResponse(w, fleet)
			return
		}
		next.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

func (f *fleetRecorder) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func (f *fleetRecorder) body(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(f.bodies[path], &body), "no JSON body sent to %s", path)
	return body
}

func TestActionVerbs_NeverTargetDeregisteredOrRevokedStewards(t *testing.T) {
	steward := func(id string, status business.StewardStatus) StewardInfo {
		return StewardInfo{ID: id, Status: string(status), DNA: &StewardInfoDNA{
			Fragments: []*commonpb.Fragment{{FragmentId: "cluster:fc-prod"}},
		}}
	}
	active := steward("st-active", business.StewardStatusActive)
	lost := steward("st-lost", business.StewardStatusLost)
	dereg := steward("st-dereg", business.StewardStatusDeregistered)
	revoked := steward("st-revoked", business.StewardStatusRevoked)
	fleet := []StewardInfo{active, dereg, lost, revoked}
	retired := []StewardInfo{dereg, revoked}
	reachable := []StewardInfo{active, lost}
	reachableIDs := []string{active.ID, lost.ID}
	wantTargets := []interface{}{active.ID, lost.ID}

	noRetired := func(t *testing.T, text string) {
		t.Helper()
		assert.NotContains(t, text, dereg.ID)
		assert.NotContains(t, text, revoked.ID)
	}
	// confirmsTwo checks what the multi-host gate showed the operator.
	confirmsTwo := func(t *testing.T, stderr string) {
		t.Helper()
		assert.Contains(t, stderr, "matched 2 stewards")
		assert.Contains(t, stderr, "#"+active.ID)
		assert.Contains(t, stderr, "#"+lost.ID)
		noRetired(t, stderr)
	}
	keyedForTwo := func(t *testing.T, stdout string) {
		t.Helper()
		var entries []KeyedOutputEntry
		require.NoError(t, json.Unmarshal([]byte(stdout), &entries), "stdout: %q", stdout)
		require.Len(t, entries, 2)
		assert.Equal(t, "#"+active.ID, entries[0].Key)
		assert.Equal(t, "#"+lost.ID, entries[1].Key)
	}
	signedForTwo := func(t *testing.T, f *fleetRecorder, content, shell string) {
		t.Helper()
		body := f.body(t, "/api/v1/runs/command")
		assert.Equal(t, wantTargets, body["targets"])
		verifyOperatorSignature(t, body, []byte(content), shell, reachableIDs)
	}
	completedJobs := func() []map[string]interface{} {
		jobs := []map[string]interface{}{}
		for _, id := range reachableIDs {
			jobs = append(jobs, map[string]interface{}{"job_id": "j-" + id, "device_id": id, "status": "completed"})
		}
		return jobs
	}

	// Each setup points one verb's globals at a recorder answering answer.
	execVerb := func(t *testing.T, answer []StewardInfo) (*fleetRecorder, func() error) {
		srv := newExecTestServer(t, "run-exec", nil, completedJobs(), nil)
		t.Cleanup(srv.Close)
		f := newFleetRecorder(t, answer, srv.Config.Handler)
		saveExecGlobals(t)
		stewardURL, stewardTLSInsecure, stewardYes = f.url, true, true
		bundlePath = generateTestBundleWithRSA(t, t.TempDir())
		stewardExecCommand, stewardExecShell, stewardExecTimeout = "hostname", "bash", 30*time.Second
		runWaitPollInterval = time.Millisecond
		return f, func() error { return runRunCommandSingle(stewardExecCmd, []string{"all"}) }
	}
	runCommandVerb := func(target string) func(*testing.T, []StewardInfo) (*fleetRecorder, func() error) {
		return func(t *testing.T, answer []StewardInfo) (*fleetRecorder, func() error) {
			srv := newExecTestServer(t, "run-cmd", nil, completedJobs(), nil)
			t.Cleanup(srv.Close)
			f := newFleetRecorder(t, answer, srv.Config.Handler)
			saveExecGlobals(t)
			stewardURL, stewardTLSInsecure, stewardYes = f.url, true, true
			bundlePath = generateTestBundleWithRSA(t, t.TempDir())
			stewardRunTarget, stewardRunShell, stewardRunWait = target, "bash", false
			stewardRunParams, stewardRunCommandJSONOutput = nil, false
			return f, func() error { return runRunCommand(stewardRunCommandCmd, []string{"echo hi"}) }
		}
	}
	runScriptVerb := func(t *testing.T, answer []StewardInfo) (*fleetRecorder, func() error) {
		c := newRunWorkflowController(t)
		// The controller's envelope names the stewards its sign route resolves, and that
		// route leaves out retired stewards as cfg does: here the two reachable ones.
		c.matches = []map[string]any{{"id": active.ID}, {"id": lost.ID}}
		f := newFleetRecorder(t, answer, http.HandlerFunc(c.serve))
		useRunWorkflowController(t, c)
		saveExecGlobals(t)
		stewardURL, stewardYes, stewardRunScriptJSONOutput = f.url, true, true
		return f, func() error { return runRunScript(stewardRunScriptCmd, nil) }
	}
	upgradeVerb := func(t *testing.T, answer []StewardInfo) (*fleetRecorder, func() error) {
		srv := newUpgradeResolveDispatchServer(t, nil, "upgrade-1", len(reachable))
		t.Cleanup(srv.Close)
		f := newFleetRecorder(t, answer, srv.Config.Handler)
		saveStewardUpgradeGlobals(t)
		stewardURL, stewardTLSInsecure, stewardYes = f.url, true, true
		stewardUpgradeVersion, stewardUpgradeWait, stewardUpgradeJSONOutput = "v0.5.12", false, true
		return f, func() error { return runStewardUpgrade(stewardUpgradeCmd, []string{"all"}) }
	}
	actionVerb := func(command *cobra.Command, word string) func(*testing.T, []StewardInfo) (*fleetRecorder, func() error) {
		return func(t *testing.T, answer []StewardInfo) (*fleetRecorder, func() error) {
			ctl := &fakeActionController{t: t, results: map[string]string{active.ID: "ok", lost.ID: "ok"}}
			f := newFleetRecorder(t, answer, http.HandlerFunc(ctl.handler))
			saveExecGlobals(t)
			origName, origPID, origImage := stewardActionName, stewardActionPID, stewardActionImage
			origWhy, origJSON, origWait := stewardActionJustification, stewardActionJSON, stewardActionWaitTimeout
			t.Cleanup(func() {
				stewardActionName, stewardActionPID, stewardActionImage = origName, origPID, origImage
				stewardActionJustification, stewardActionJSON, stewardActionWaitTimeout = origWhy, origJSON, origWait
			})
			stewardURL, stewardTLSInsecure, stewardYes = f.url, true, true
			bundlePath = generateTestBundleWithRSA(t, t.TempDir())
			stewardActionName, stewardActionPID, stewardActionImage = "spooler", 4120, "notepad.exe"
			stewardActionJustification, stewardActionJSON, stewardActionWaitTimeout = "test", false, 5*time.Second
			runWaitPollInterval = time.Millisecond
			return f, func() error { return command.RunE(command, []string{"all", word}) }
		}
	}
	// signedPerSteward checks one signed envelope and one submit per reachable steward.
	signedPerSteward := func(spec stewardActionSpec) func(*testing.T, *fleetRecorder, string, string) {
		return func(t *testing.T, f *fleetRecorder, _, stderr string) {
			confirmsTwo(t, stderr)
			var submits, want []string
			for _, line := range f.sent() {
				noRetired(t, line)
				if strings.HasSuffix(line, "/actions") {
					submits = append(submits, line)
				}
			}
			for _, id := range reachableIDs {
				want = append(want, "POST "+spec.path(id))
				body := f.body(t, spec.path(id))
				assert.Equal(t, []interface{}{id}, body["targets"])
				verifyActionSignature(t, actionCall{Body: body}, spec.action(), id)
			}
			assert.Equal(t, want, submits)
		}
	}
	promoteVerb := func(t *testing.T, answer []StewardInfo) (*fleetRecorder, func() error) {
		f := newFleetRecorder(t, answer, promoteHandler(t, &promoteTestCapture{}, nil))
		origURL, origInsecure, origCluster := workflowURL, workflowTLSInsecure, workflowPromoteHVRoleCluster
		t.Cleanup(func() {
			workflowURL, workflowTLSInsecure, workflowPromoteHVRoleCluster = origURL, origInsecure, origCluster
		})
		workflowURL, workflowTLSInsecure, workflowPromoteHVRoleCluster = f.url, true, ""
		return f, func() error { return runWorkflowPromoteHVRole(workflowPromoteHVRoleCmd, []string{"MyVM", "all"}) }
	}
	promotes := func(id string) func(*testing.T, *fleetRecorder, string, string) {
		return func(t *testing.T, f *fleetRecorder, _, _ string) {
			body := f.body(t, "/api/v1/workflows/promote-hv-role/execute")
			variables, ok := body["variables"].(map[string]interface{})
			require.True(t, ok, "execute body must have variables")
			assert.Equal(t, id, variables["steward_id"])
		}
	}

	verbs := []struct {
		name     string
		selector string // as the zero-match error names it
		answer   []StewardInfo
		setup    func(*testing.T, []StewardInfo) (*fleetRecorder, func() error)
		check    func(t *testing.T, f *fleetRecorder, stdout, stderr string)
	}{
		{"exec", "all", fleet, execVerb, func(t *testing.T, f *fleetRecorder, _, stderr string) {
			confirmsTwo(t, stderr)
			signedForTwo(t, f, "hostname", "bash")
		}},
		{"run-command with target", "all", fleet, runCommandVerb("all"), func(t *testing.T, f *fleetRecorder, _, stderr string) {
			confirmsTwo(t, stderr)
			signedForTwo(t, f, "echo hi", "bash")
		}},
		{"run-command without target", "all", fleet, runCommandVerb(""), func(t *testing.T, f *fleetRecorder, _, _ string) {
			signedForTwo(t, f, "echo hi", "bash")
		}},
		{"run-script", "os:linux", fleet, runScriptVerb, func(t *testing.T, _ *fleetRecorder, stdout, stderr string) {
			confirmsTwo(t, stderr)
			keyedForTwo(t, stdout)
		}},
		{"upgrade", "all", fleet, upgradeVerb, func(t *testing.T, _ *fleetRecorder, stdout, stderr string) {
			confirmsTwo(t, stderr)
			keyedForTwo(t, stdout)
		}},
		{"service", "all", fleet, actionVerb(stewardServiceCmd, "restart"), signedPerSteward(
			stewardActionSpec{Kind: stewardActionKindService, Word: "restart", Name: "spooler"})},
		{"process", "all", fleet, actionVerb(stewardProcessCmd, "suspend"), signedPerSteward(
			stewardActionSpec{Kind: stewardActionKindProcess, Word: "suspend", Name: "4120", Image: "notepad.exe"})},
		{"promote-hv-role active", "all", []StewardInfo{dereg, active, revoked}, promoteVerb, promotes(active.ID)},
		{"promote-hv-role lost", "all", []StewardInfo{dereg, lost, revoked}, promoteVerb, promotes(lost.ID)},
	}

	for _, v := range verbs {
		t.Run(v.name, func(t *testing.T) {
			f, run := v.setup(t, v.answer)
			var stdout string
			var err error
			stderr := captureStderr(t, func() { stdout = captureStdout(t, func() { err = run() }) })
			require.NoError(t, err)
			noRetired(t, stdout+stderr)
			v.check(t, f, stdout, stderr)
		})
		t.Run(v.name+" with only retired stewards", func(t *testing.T) {
			f, run := v.setup(t, retired)
			var err error
			captureStderr(t, func() { captureStdout(t, func() { err = run() }) })
			require.Error(t, err)
			assert.Contains(t, err.Error(), fmt.Sprintf("selector %q matched no stewards", v.selector))
			sent := f.sent()
			require.NotEmpty(t, sent)
			assert.Equal(t, resolveRequest, sent[len(sent)-1], "nothing is sent after the resolve: %v", sent)
		})
	}

	t.Run("exec with passkey", func(t *testing.T) {
		ctl := newPasskeyExecEnv(t, reachable)
		ctl.resolved = fleet
		stewardYes = true

		var err error
		stderr := captureStderr(t, func() {
			captureStdout(t, func() { err = runRunCommandSingle(stewardExecCmd, []string{"all"}) })
		})
		require.NoError(t, err)
		confirmsTwo(t, stderr)
		var body struct {
			Targets []string `json:"targets"`
			Content string   `json:"content"`
		}
		require.NoError(t, json.Unmarshal(ctl.dispatchBody, &body))
		assert.Equal(t, reachableIDs, body.Targets)
		assert.Equal(t, base64.StdEncoding.EncodeToString([]byte(passkeyExecCommand)), body.Content)
	})

	t.Run("promote-hv-role with two reachable stewards lists only those", func(t *testing.T) {
		f, run := promoteVerb(t, fleet)
		err := run()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "matched 2 stewards")
		assert.Contains(t, err.Error(), "#"+active.ID)
		assert.Contains(t, err.Error(), "#"+lost.ID)
		noRetired(t, err.Error())
		assert.Equal(t, []string{resolveRequest}, f.sent())
	})

	t.Run("steward list still shows every steward", func(t *testing.T) {
		f := newFleetRecorder(t, fleet, http.NotFoundHandler())
		setStewardListFlags(t, f.url)
		out := captureStdout(t, func() { require.NoError(t, runStewardList(stewardListCmd, []string{"all"})) })
		for _, m := range fleet {
			assert.Contains(t, out, m.ID)
		}
	})

	t.Run("move still reaches a deregistered steward", func(t *testing.T) {
		srv := newMoveMultiServer(t, nil, func(id string) (int, interface{}) {
			return http.StatusOK, successMoveBody(id, "src-tenant", "dest-tenant")
		})
		t.Cleanup(srv.Close)
		f := newFleetRecorder(t, []StewardInfo{dereg}, srv.Config.Handler)
		setStewardMoveFlags(t, f.url, "dest-tenant", true, false)

		captureStdout(t, func() { require.NoError(t, runStewardMove(stewardMoveCmd, []string{"all"})) })
		assert.True(t, slices.Contains(f.sent(), "POST /api/v1/stewards/"+dereg.ID+"/move"), "sent: %v", f.sent())
	})
}
