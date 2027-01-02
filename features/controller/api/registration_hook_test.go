// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	_ "github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/lease"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil"
)

// testIPTrustStore is a minimal in-memory IPTrustStore for hook unit tests.
type testIPTrustStore struct {
	mu      sync.RWMutex
	trusted map[string]bool // key: tenantID+"\x00"+ip
	err     error           // when non-nil, IsTrusted and ListTrustedRanges return this error
	entries []*business.IPTrustEntry
}

func newTestIPTrustStore() *testIPTrustStore {
	return &testIPTrustStore{trusted: make(map[string]bool)}
}

func (s *testIPTrustStore) key(tenantID, ip string) string { return tenantID + "\x00" + ip }

func (s *testIPTrustStore) AddTrustedRange(_ context.Context, tenantID, cidr string, preSeeded bool) error {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	// For testing simplicity, record the network address as "trusted".
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, &business.IPTrustEntry{TenantID: tenantID, CIDR: ipNet.String(), PreSeeded: preSeeded})
	s.trusted[s.key(tenantID, ipNet.IP.String())] = true
	return nil
}

func (s *testIPTrustStore) IsTrusted(_ context.Context, tenantID, ip string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.err != nil {
		return false, s.err
	}
	return s.trusted[s.key(tenantID, ip)], nil
}

func (s *testIPTrustStore) ListTrustedRanges(_ context.Context, tenantID string) ([]*business.IPTrustEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.err != nil {
		return nil, s.err
	}
	var out []*business.IPTrustEntry
	for _, e := range s.entries {
		if e.TenantID == tenantID {
			out = append(out, e)
		}
	}
	return out, nil
}
func (s *testIPTrustStore) RevokeTrustedRange(_ context.Context, _, _ string) error { return nil }
func (s *testIPTrustStore) RecordHealthySteward(_ context.Context, _, _ string, _ time.Time) error {
	return nil
}
func (s *testIPTrustStore) GetLastActivity(_ context.Context, _, _ string) (*business.IPTrustActivity, error) {
	return nil, nil
}

// setTrusted marks an IP as trusted for a tenant.
func (s *testIPTrustStore) setTrusted(tenantID, ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trusted[s.key(tenantID, ip)] = true
	if addr, err := netip.ParseAddr(ip); err == nil {
		s.entries = append(s.entries, &business.IPTrustEntry{
			TenantID: tenantID, CIDR: netip.PrefixFrom(addr, addr.BitLen()).String(), PreSeeded: true,
		})
	}
}

// setError makes IsTrusted return the given error.
func (s *testIPTrustStore) setError(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
}

// newTestApprovalHook builds a WorkflowApprovalHook backed by real git storage and workflow engine.
func newTestApprovalHook(t *testing.T) (*WorkflowApprovalHook, cfgconfig.ConfigStore) {
	t.Helper()

	storageManager := pkgtesting.SetupTestStorage(t)
	configStore := storageManager.GetConfigStore()

	logger := logging.NewNoopLogger()
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logger, nil, nil, nil, nil, nil)

	hook := NewWorkflowApprovalHook(engine, configStore, logger)
	return hook, configStore
}

// sampleInput returns a RegistrationInput with typical test values.
func sampleInput() RegistrationInput {
	return RegistrationInput{
		Token: &registration.Token{
			Token:    "testtoken12345",
			TenantID: "test-tenant",
			Group:    "prod",
		},
		SourceIP: "192.168.1.100",
	}
}

// storeApprovalWorkflow stores a workflow with the given variables under the well-known name,
// scoped to the test tenant ID used by sampleInput().
func storeApprovalWorkflow(t *testing.T, configStore cfgconfig.ConfigStore, variables map[string]interface{}) {
	t.Helper()

	// Minimal steps list — always include a noop sequential so the engine has something to run.
	storeApprovalWorkflowWithStep(t, configStore, variables, workflow.Step{
		Name:  "noop",
		Type:  workflow.StepTypeSequential,
		Steps: []workflow.Step{},
	})
}

// storeApprovalWorkflowWithStep is storeApprovalWorkflow for a workflow that runs step.
func storeApprovalWorkflowWithStep(t *testing.T, configStore cfgconfig.ConfigStore, variables map[string]interface{}, step workflow.Step) {
	t.Helper()

	wf := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{
			Name:      registrationWorkflowName,
			Variables: variables,
			Steps:     []workflow.Step{step},
		},
		SemanticVersion: workflow.SemanticVersion{Major: 1, Minor: 0, Patch: 0},
	}

	// Use the same tenant ID as sampleInput() so the hook finds the workflow.
	store := workflow.NewWorkflowStore(configStore, "test-tenant")
	err := store.StoreWorkflow(context.Background(), wf)
	require.NoError(t, err)
}

// rejectHook is a test-only RegistrationApprovalHook that always rejects.
type rejectHook struct{}

func (*rejectHook) Evaluate(_ context.Context, _ RegistrationInput) (ApprovalDecision, string, error) {
	return DecisionReject, "automated rejection for test", nil
}

// errorHook is a test-only RegistrationApprovalHook that always returns an error.
type errorHook struct{}

func (*errorHook) Evaluate(_ context.Context, _ RegistrationInput) (ApprovalDecision, string, error) {
	return DecisionApprove, "", fmt.Errorf("hook failure injected by test")
}

// --- AlwaysApproveHook (replaces removed DefaultApprovalHook) ---

func TestAlwaysApproveHook_AlwaysApproves(t *testing.T) {
	hook := &AlwaysApproveHook{}
	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionApprove, decision)
	assert.Empty(t, reason)
}

func TestAlwaysApproveHook_ApprovesWithExpiredToken(t *testing.T) {
	hook := &AlwaysApproveHook{}
	exp := time.Now().Add(-1 * time.Hour) // expired
	input := sampleInput()
	input.Token.ExpiresAt = &exp
	decision, _, err := hook.Evaluate(context.Background(), input)
	require.NoError(t, err)
	assert.Equal(t, DecisionApprove, decision)
}

// --- IPTrustApprovalHook ---

func TestIPTrustApprovalHook_TrustedIP_ReturnsApprove(t *testing.T) {
	store := newTestIPTrustStore()
	store.setTrusted("test-tenant", "192.168.1.100")

	hook := NewIPTrustApprovalHook(store, logging.NewNoopLogger())
	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())

	require.NoError(t, err, "Evaluate must not return an error for trusted IP")
	assert.Equal(t, DecisionApprove, decision, "trusted IP must get DecisionApprove")
	assert.Empty(t, reason)
}

func TestIPTrustApprovalHook_UntrustedIP_ReturnsQuarantine(t *testing.T) {
	store := newTestIPTrustStore()
	// "192.168.1.100" is NOT added as trusted.

	hook := NewIPTrustApprovalHook(store, logging.NewNoopLogger())
	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())

	require.NoError(t, err, "Evaluate must not return an error for untrusted IP")
	assert.Equal(t, DecisionQuarantine, decision, "untrusted IP must get DecisionQuarantine")
	assert.Empty(t, reason)
}

func TestIPTrustApprovalHook_StoreError_ReturnsQuarantine(t *testing.T) {
	store := newTestIPTrustStore()
	store.setError(fmt.Errorf("store unavailable"))

	hook := NewIPTrustApprovalHook(store, logging.NewNoopLogger())
	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())

	// Fail-closed: store error must produce quarantine with nil error so the
	// registration handler honours the quarantine decision instead of defaulting to approve.
	require.NoError(t, err, "Evaluate must return nil error on store failure (fail-closed)")
	assert.Equal(t, DecisionQuarantine, decision, "store error must fail closed (quarantine)")
	assert.Empty(t, reason)
}

// TestIPTrustApprovalHook_StoreError_SanitizesLogValue verifies the store-error
// Warn log sanitizes the error string. The trust store echoes the request-derived
// source IP back in its error; an attacker-injected CR/LF must not reach the log
// verbatim (closes the CodeQL go/log-injection alert).
func TestIPTrustApprovalHook_StoreError_SanitizesLogValue(t *testing.T) {
	store := newTestIPTrustStore()
	store.setError(fmt.Errorf("invalid IP address: 10.0.0.1\nforged-log-line key=value"))

	logger := pkgtesting.NewMockLogger(true)
	hook := NewIPTrustApprovalHook(store, logger)
	decision, _, err := hook.Evaluate(context.Background(), sampleInput())

	require.NoError(t, err)
	assert.Equal(t, DecisionQuarantine, decision)

	warnLogs := logger.GetLogs("warn")
	require.Len(t, warnLogs, 1, "store error must emit exactly one Warn log")

	var errVal string
	var found bool
	data := warnLogs[0].Data
	for i := 0; i+1 < len(data); i += 2 {
		if key, ok := data[i].(string); ok && key == "error" {
			errVal, _ = data[i+1].(string)
			found = true
		}
	}
	require.True(t, found, "Warn log must carry an 'error' key")
	assert.NotContains(t, errVal, "\n", "logged error must not contain a raw newline (log-injection)")
	assert.NotContains(t, errVal, "\r", "logged error must not contain a raw carriage return")
}

func TestIPTrustApprovalHook_NilStore_ReturnsQuarantine(t *testing.T) {
	hook := NewIPTrustApprovalHook(nil, logging.NewNoopLogger())
	decision, _, err := hook.Evaluate(context.Background(), sampleInput())

	require.NoError(t, err)
	assert.Equal(t, DecisionQuarantine, decision, "nil store must fail closed (quarantine)")
}

func TestIPTrustApprovalHook_DifferentTenants_Isolated(t *testing.T) {
	store := newTestIPTrustStore()
	// Only trust the IP under "tenant-a", not "tenant-b".
	store.setTrusted("tenant-a", "10.0.0.1")

	hook := NewIPTrustApprovalHook(store, logging.NewNoopLogger())

	inputA := RegistrationInput{
		Token:    &registration.Token{Token: "tok", TenantID: "tenant-a"},
		SourceIP: "10.0.0.1",
	}
	inputB := RegistrationInput{
		Token:    &registration.Token{Token: "tok", TenantID: "tenant-b"},
		SourceIP: "10.0.0.1",
	}

	decA, _, err := hook.Evaluate(context.Background(), inputA)
	require.NoError(t, err)
	assert.Equal(t, DecisionApprove, decA, "tenant-a trusts this IP")

	decB, _, err := hook.Evaluate(context.Background(), inputB)
	require.NoError(t, err)
	assert.Equal(t, DecisionQuarantine, decB, "tenant-b does not trust this IP")
}

// --- WorkflowApprovalHook: no workflow configured ---

func TestWorkflowApprovalHook_NoWorkflowConfigured_Approves(t *testing.T) {
	hook, _ := newTestApprovalHook(t)
	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionApprove, decision)
	assert.Empty(t, reason)
}

// --- WorkflowApprovalHook: policy: accept shorthand ---

func TestWorkflowApprovalHook_PolicyAccept_ApprovesWithoutRunningEngine(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflow(t, configStore, map[string]interface{}{
		"policy": "accept",
	})

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionApprove, decision)
	assert.Empty(t, reason)
}

// --- WorkflowApprovalHook: explicit approve ---

func TestWorkflowApprovalHook_WorkflowSetsApprove_Approves(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflow(t, configStore, map[string]interface{}{
		registrationDecisionVar: "approve",
	})

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionApprove, decision)
	assert.Empty(t, reason)
}

// --- WorkflowApprovalHook: reject ---

func TestWorkflowApprovalHook_WorkflowRejects_ReturnsReject(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflow(t, configStore, map[string]interface{}{
		registrationDecisionVar:        "reject",
		registrationRejectionReasonVar: "automated rejection policy",
	})

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionReject, decision)
	assert.Equal(t, "automated rejection policy", reason)
}

func TestWorkflowApprovalHook_WorkflowRejectsNoReason_ReturnsReject(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflow(t, configStore, map[string]interface{}{
		registrationDecisionVar: "reject",
	})

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionReject, decision)
	assert.Empty(t, reason)
}

// --- WorkflowApprovalHook: quarantine ---

func TestWorkflowApprovalHook_WorkflowQuarantines_ReturnsQuarantine(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflow(t, configStore, map[string]interface{}{
		registrationDecisionVar: "quarantine",
	})

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionQuarantine, decision)
	assert.Empty(t, reason)
}

// --- WorkflowApprovalHook: a completed run without a valid decision ---

func TestWorkflowApprovalHook_CompletedWithoutValidDecision_Quarantines(t *testing.T) {
	cases := []struct {
		name      string
		variables map[string]interface{}
	}{
		{"no decision", map[string]interface{}{}},
		{"empty decision", map[string]interface{}{registrationDecisionVar: ""}},
		{"unknown decision", map[string]interface{}{registrationDecisionVar: "unknown-policy"}},
		{"approve in another case", map[string]interface{}{registrationDecisionVar: "Approve"}},
		{"decision is not a string", map[string]interface{}{registrationDecisionVar: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hook, configStore := newTestApprovalHook(t)
			storeApprovalWorkflow(t, configStore, tc.variables)

			decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
			require.NoError(t, err)
			assert.Equal(t, DecisionQuarantine, decision)
			assert.Empty(t, reason)
			assert.Equal(t, workflow.StatusCompleted, onlyApprovalRun(t, hook.engine).GetStatus())
		})
	}
}

// --- WorkflowApprovalHook: a run that does not complete ---

// onlyApprovalRun returns the one execution the engine holds. The hook runs its workflow
// without an authenticated tenant, so the execution is listed under the empty tenant.
func onlyApprovalRun(t *testing.T, engine *workflow.Engine) *workflow.WorkflowExecution {
	t.Helper()
	executions, err := engine.ListExecutions(context.Background(), "")
	require.NoError(t, err)
	require.Len(t, executions, 1)
	return executions[0]
}

// waitForApprovalStep waits until the one run of the engine has begun a step and returns
// the id of the run.
func waitForApprovalStep(t *testing.T, engine *workflow.Engine) string {
	t.Helper()
	var id string
	require.Eventually(t, func() bool {
		executions, err := engine.ListExecutions(context.Background(), "")
		if err != nil || len(executions) != 1 || executions[0].GetCurrentStep() == "" {
			return false
		}
		id = executions[0].ID
		return true
	}, 60*time.Second, 5*time.Millisecond, "the approval workflow must reach its step")
	return id
}

// longDelayStep is a step that is still running when a test cancels its run.
func longDelayStep() workflow.Step {
	return workflow.Step{
		Name:  "hold",
		Type:  workflow.StepTypeDelay,
		Delay: &workflow.DelayConfig{Duration: time.Hour},
	}
}

type hookResult struct {
	decision ApprovalDecision
	reason   string
	err      error
}

// evaluateInBackground runs Evaluate in a goroutine and returns the channel its result
// arrives on.
func evaluateInBackground(ctx context.Context, hook RegistrationApprovalHook) <-chan hookResult {
	results := make(chan hookResult, 1)
	go func() {
		decision, reason, err := hook.Evaluate(ctx, sampleInput())
		results <- hookResult{decision, reason, err}
	}()
	return results
}

func awaitHookResult(t *testing.T, results <-chan hookResult) hookResult {
	t.Helper()
	select {
	case result := <-results:
		return result
	case <-time.After(60 * time.Second):
		t.Fatal("Evaluate did not return after the cancel")
		return hookResult{}
	}
}

func TestWorkflowApprovalHook_FailedRun_Quarantines(t *testing.T) {
	for name, variables := range map[string]map[string]interface{}{
		"no decision":           {},
		"variables say approve": {registrationDecisionVar: "approve"},
		"variables say reject":  {registrationDecisionVar: "reject"},
		"policy is not accept":  {"policy": "deny", registrationDecisionVar: "approve"},
	} {
		t.Run(name, func(t *testing.T) {
			hook, configStore := newTestApprovalHook(t)
			storeApprovalWorkflowWithStep(t, configStore, variables, workflow.Step{
				Name: "fails", // a delay step without a delay configuration fails when it runs
				Type: workflow.StepTypeDelay,
			})

			decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
			require.Error(t, err)
			assert.Equal(t, DecisionQuarantine, decision)
			assert.Empty(t, reason)
			assert.Equal(t, workflow.StatusFailed, onlyApprovalRun(t, hook.engine).GetStatus())
		})
	}
}

func TestWorkflowApprovalHook_CancelledRun_Quarantines(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflowWithStep(t, configStore, map[string]interface{}{
		registrationDecisionVar: "approve",
	}, longDelayStep())

	results := evaluateInBackground(context.Background(), hook)
	require.NoError(t, hook.engine.CancelExecution(waitForApprovalStep(t, hook.engine)))

	result := awaitHookResult(t, results)
	require.Error(t, result.err)
	assert.Equal(t, DecisionQuarantine, result.decision)
	assert.Empty(t, result.reason)
	assert.Equal(t, workflow.StatusCancelled, onlyApprovalRun(t, hook.engine).GetStatus())
}

func TestWorkflowApprovalHook_EngineShutDown_Quarantines(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflow(t, configStore, map[string]interface{}{
		registrationDecisionVar: "approve",
	})
	hook.engine.Shutdown()

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.Error(t, err)
	assert.Equal(t, DecisionQuarantine, decision)
	assert.Empty(t, reason)
}

// The engine records a run as completed when a try step swallows the interruption of an
// engine shutdown or of the workflow's own timeout.
func TestWorkflowApprovalHook_SwallowedInterruption_Quarantines(t *testing.T) {
	swallow := workflow.Step{
		Name: "swallow",
		Type: workflow.StepTypeTry,
		Try: &workflow.TryConfig{
			Try:   []workflow.Step{longDelayStep()},
			Catch: []workflow.CatchBlock{{Steps: []workflow.Step{}}},
		},
	}
	for _, tc := range []struct {
		name      string
		timeout   time.Duration
		interrupt func(engine *workflow.Engine)
		want      error
	}{
		{"engine shutdown", 0, (*workflow.Engine).Shutdown, context.Canceled},
		{"workflow timeout", 200 * time.Millisecond, func(*workflow.Engine) {}, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook, configStore := newTestApprovalHook(t)
			store := workflow.NewWorkflowStore(configStore, "test-tenant")
			require.NoError(t, store.StoreWorkflow(context.Background(), &workflow.VersionedWorkflow{
				Workflow: workflow.Workflow{
					Name:      registrationWorkflowName,
					Timeout:   tc.timeout,
					Variables: map[string]interface{}{registrationDecisionVar: "approve"},
					Steps:     []workflow.Step{swallow},
				},
				SemanticVersion: workflow.SemanticVersion{Major: 1},
			}))

			results := evaluateInBackground(context.Background(), hook)
			waitForApprovalStep(t, hook.engine)
			tc.interrupt(hook.engine)

			result := awaitHookResult(t, results)
			require.ErrorIs(t, result.err, tc.want)
			assert.Equal(t, DecisionQuarantine, result.decision)
			assert.Equal(t, workflow.StatusCompleted, onlyApprovalRun(t, hook.engine).GetStatus(),
				"the engine must record this run as completed, or the test does not reach its case")
		})
	}
}

// --- WorkflowApprovalHook: the stored workflow cannot be read ---

func TestWorkflowApprovalHook_StoreReadFails_Quarantines(t *testing.T) {
	root := filepath.Join(t.TempDir(), "flatfile")
	storageManager, err := interfaces.CreateOSSStorageManager(root, "file:registration-hook-store-read-fails?mode=memory")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, storageManager.Close()) })

	logger := logging.NewNoopLogger()
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logger, nil, nil, nil, nil, nil)
	hook := NewWorkflowApprovalHook(engine, storageManager.GetConfigStore(), logger)
	require.NoError(t, os.RemoveAll(root))

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.Error(t, err)
	assert.Equal(t, DecisionQuarantine, decision)
	assert.Empty(t, reason)
}

// A version that is stored and cannot be parsed is not "no workflow stored".
func TestWorkflowApprovalHook_StoredVersionUnparseable_Quarantines(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	require.NoError(t, configStore.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{
			TenantID:  "test-tenant",
			Namespace: workflow.WorkflowNamespace,
			Name:      registrationWorkflowName,
			Scope:     "1.0.0",
		},
		Data:   []byte("workflow: not-a-workflow-definition\n"),
		Format: cfgconfig.ConfigFormatYAML,
	}))

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.Error(t, err)
	assert.Equal(t, DecisionQuarantine, decision)
	assert.Empty(t, reason)
}

// --- WorkflowApprovalHook: request context cancellation ---

func TestWorkflowApprovalHook_ContextCancelled_Quarantines(t *testing.T) {
	// Each of these approves while the request context is live.
	for name, variables := range map[string]map[string]interface{}{
		"no workflow stored":    nil,
		"policy accept":         {"policy": "accept"},
		"variables say approve": {registrationDecisionVar: "approve"},
	} {
		t.Run(name, func(t *testing.T) {
			hook, configStore := newTestApprovalHook(t)
			if variables != nil {
				storeApprovalWorkflow(t, configStore, variables)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			decision, reason, err := hook.Evaluate(ctx, sampleInput())
			require.ErrorIs(t, err, context.Canceled)
			assert.Equal(t, DecisionQuarantine, decision)
			assert.Empty(t, reason)
		})
	}
}

func TestWorkflowApprovalHook_ContextCancelledDuringRun_Quarantines(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflowWithStep(t, configStore, map[string]interface{}{
		registrationDecisionVar: "approve",
	}, longDelayStep())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := evaluateInBackground(ctx, hook)
	waitForApprovalStep(t, hook.engine)
	cancel()

	result := awaitHookResult(t, results)
	require.ErrorIs(t, result.err, context.Canceled)
	assert.Equal(t, DecisionQuarantine, result.decision)
	assert.Empty(t, result.reason)
}

// --- WorkflowApprovalHook: token metadata with expiry is handled ---

// TestWorkflowApprovalHook_TokenWithExpiry_WorkflowRuns verifies that a token with
// an expiry date is correctly marshalled into workflow input variables and the workflow
// runs to completion.  The reject outcome confirms the engine was invoked (not the
// no-workflow fallback path) and that the result is correctly interpreted.
func TestWorkflowApprovalHook_TokenWithExpiry_WorkflowRuns(t *testing.T) {
	hook, configStore := newTestApprovalHook(t)
	storeApprovalWorkflow(t, configStore, map[string]interface{}{
		registrationDecisionVar: "reject", // confirms workflow ran, not no-workflow fallback
	})

	exp := time.Now().Add(24 * time.Hour)
	input := RegistrationInput{
		Token: &registration.Token{
			Token:     "sometoken",
			TenantID:  "test-tenant", // must match stored workflow tenant
			Group:     "servers",
			ExpiresAt: &exp,
		},
		SourceIP: "10.0.0.1",
	}

	decision, _, err := hook.Evaluate(context.Background(), input)
	require.NoError(t, err)
	assert.Equal(t, DecisionReject, decision,
		"workflow ran and returned reject, confirming token metadata with expiry was accepted")
}

// --- WorkflowHandler.NewRegistrationApprovalHook ---

func TestWorkflowHandler_NewRegistrationApprovalHook_ReturnsHook(t *testing.T) {
	handler, _ := newTestWorkflowHandler(t)
	logger := logging.NewNoopLogger()
	hook := handler.NewRegistrationApprovalHook(logger)
	require.NotNil(t, hook)

	// The hook should work: no workflow configured → approve
	decision, _, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionApprove, decision)
}

func TestWorkflowHandler_NewRegistrationApprovalHook_MissingDependency_Quarantines(t *testing.T) {
	logger := logging.NewNoopLogger()
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logger, nil, nil, nil, nil, nil)
	// This stored policy approves when the hook has an engine.
	configStore := pkgtesting.SetupTestStorage(t).GetConfigStore()
	storeApprovalWorkflow(t, configStore, map[string]interface{}{"policy": "accept"})

	for name, handler := range map[string]*WorkflowHandler{
		"no engine":                 NewWorkflowHandler(nil, configStore, nil, logger),
		"no config store":           NewWorkflowHandler(engine, nil, nil, logger),
		"no engine or config store": NewWorkflowHandler(nil, nil, nil, logger),
	} {
		t.Run(name, func(t *testing.T) {
			hook := handler.NewRegistrationApprovalHook(logger)
			require.NotNil(t, hook)

			decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
			require.Error(t, err)
			assert.Equal(t, DecisionQuarantine, decision)
			assert.Empty(t, reason)
		})
	}
}

// --- Handler integration: hook decisions reach handleRegister ---

// TestHandleRegister_HookRejects_Returns403 verifies that when the approval hook returns
// DecisionReject, handleRegister returns HTTP 403 Forbidden.  This is the key handler-level
// test for the reject code path added by Issue #422.
func TestHandleRegister_HookRejects_Returns403(t *testing.T) {
	server, tokenStore := setupTestServerWithTokenStore(t)
	server.SetApprovalHook(&rejectHook{})

	// Create a valid token in the store.
	token := &registration.Token{
		Token:     "validtoken123456",
		TenantID:  "test-tenant",
		Group:     "prod",
		CreatedAt: time.Now(),
	}
	err := tokenStore.SaveToken(context.Background(), token)
	require.NoError(t, err)

	body, _ := json.Marshal(RegistrationRequest{
		Token:          token.Token,
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM:         testValidCSRPEM,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"reject decision must produce 403 Forbidden")

	// Verify audit entry for hook-rejected registration
	require.NotNil(t, server.auditManager, "audit manager must be wired by setupTestServerWithTokenStore")
	require.NoError(t, server.auditManager.Flush(context.Background()))
	entries, err := server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{TenantID: "test-tenant"})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "registration_rejected", entries[0].Action)
	assert.Equal(t, string(business.AuditResultDenied), string(entries[0].Result))
	assert.Equal(t, string(business.AuditEventSecurityEvent), string(entries[0].EventType))
}

// TestHandleRegister_HookError_Quarantines verifies that admission-service
// failures cannot grant a certificate or unrestricted fleet access.
func TestHandleRegister_HookError_Quarantines(t *testing.T) {
	server, tokenStore := setupTestServerWithTokenStore(t)
	server.SetApprovalHook(&errorHook{})
	server.SetPendingStore(pkgtesting.SetupTestStorage(t).GetPendingRegistrationStore())
	server.cfg.Transport.ExternalAddress = "controller.example.com"

	// Create a valid token in the store.
	token := &registration.Token{
		Token:     "validtoken789012",
		TenantID:  "test-tenant",
		Group:     "prod",
		CreatedAt: time.Now(),
	}
	err := tokenStore.SaveToken(context.Background(), token)
	require.NoError(t, err)

	body, _ := json.Marshal(RegistrationRequest{
		Token:          token.Token,
		DeviceID:       testValidDeviceID,
		IdentityKeyPub: testValidIdentityKeyPub,
		CSRPEM:         testValidCSRPEM,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusAccepted, rec.Code,
		"hook error must quarantine without issuing a certificate")
	var response RegistrationPendingResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &response))
	assert.Equal(t, business.PendingRegistrationStatusPending, response.Status)
	assert.NotEmpty(t, response.PendingID)
}

// --- ManualReviewApprovalHook ---

// newTestManualReviewHook builds a ManualReviewApprovalHook backed by a real SQLite store.
func newTestManualReviewHook(t *testing.T) (*ManualReviewApprovalHook, business.PendingRegistrationStore) {
	t.Helper()
	sm := pkgtesting.SetupTestStorage(t)
	pendingStore := sm.GetPendingRegistrationStore()
	require.NotNil(t, pendingStore, "OSS storage manager must provide a PendingRegistrationStore")
	hook := NewManualReviewApprovalHook(pendingStore, 24*time.Hour, logging.NewNoopLogger(), lease.SingletonJob{})
	t.Cleanup(func() { hook.Stop() })
	return hook, pendingStore
}

func TestManualReviewApprovalHook_ReturnsQuarantine(t *testing.T) {
	hook, _ := newTestManualReviewHook(t)

	decision, reason, err := hook.Evaluate(context.Background(), sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionQuarantine, decision, "manual-review hook must always return quarantine")
	assert.Empty(t, reason)
}

func TestManualReviewApprovalHook_ContextCancelled_FailsClosed(t *testing.T) {
	hook, _ := newTestManualReviewHook(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // pre-cancel

	decision, _, err := hook.Evaluate(ctx, sampleInput())
	require.NoError(t, err,
		"a nil error must be returned so the handler honours the quarantine decision")
	assert.Equal(t, DecisionQuarantine, decision,
		"cancelled context must fail closed (quarantine) — never admit without operator review")
}

func TestManualReviewApprovalHook_ClosedStore_EvaluateStillQuarantines(t *testing.T) {
	hook, pendingStore := newTestManualReviewHook(t)
	ctx := context.Background()

	// Close the underlying store.
	if closer, ok := pendingStore.(interface{ Close() error }); ok {
		require.NoError(t, closer.Close())
	}

	// Evaluate no longer calls the store, so a closed store must not affect the decision.
	decision, _, err := hook.Evaluate(ctx, sampleInput())
	require.NoError(t, err)
	assert.Equal(t, DecisionQuarantine, decision,
		"Evaluate must return quarantine regardless of store state")
}

func TestManualReviewApprovalHook_MultipleRegistrationsSameTenant(t *testing.T) {
	hook, _ := newTestManualReviewHook(t)
	ctx := context.Background()

	// Three stewards register — all must be quarantined.
	for i := 0; i < 3; i++ {
		decision, _, err := hook.Evaluate(ctx, sampleInput())
		require.NoError(t, err)
		assert.Equal(t, DecisionQuarantine, decision)
	}
}

func TestManualReviewApprovalHook_ExpireTimedOut(t *testing.T) {
	_, pendingStore := newTestManualReviewHook(t)
	ctx := context.Background()

	// Add a pending entry that has already expired.
	now := time.Now().UTC()
	entry := &business.PendingRegistrationEntry{
		PendingID:    "pending-expired-test",
		StewardID:    "steward-x",
		TenantID:     "test-tenant",
		TokenStr:     "tok-expired",
		SourceIP:     "10.0.0.1",
		RegisteredAt: now.Add(-25 * time.Hour),
		ExpiresAt:    now.Add(-1 * time.Hour),
		Status:       business.PendingRegistrationStatusPending,
	}
	require.NoError(t, pendingStore.AddPending(ctx, entry))

	// Use a fresh hook so the background goroutine is fresh.
	hook := NewManualReviewApprovalHook(pendingStore, 24*time.Hour, logging.NewNoopLogger(), lease.SingletonJob{})
	defer hook.Stop()

	// Manually invoke the expiry sweep.
	hook.expireTimedOut(ctx)

	// The expired record must now be marked "expired".
	got, err := pendingStore.GetPendingByID(ctx, "pending-expired-test")
	require.NoError(t, err)
	assert.Equal(t, business.PendingRegistrationStatusExpired, got.Status)
}

func TestBoundRejectionReason(t *testing.T) {
	t.Run("passes a normal operator-readable reason through", func(t *testing.T) {
		assert.Equal(t, "device not on the trusted subnet",
			boundRejectionReason("device not on the trusted subnet"))
	})

	t.Run("strips control characters that would forge log or record structure", func(t *testing.T) {
		got := boundRejectionReason("denied\n2026-01-01 ERROR forged entry\x00")
		assert.Equal(t, "denied2026-01-01 ERROR forged entry", got)
		assert.NotContains(t, got, "\n")
		assert.NotContains(t, got, "\x00")
	})

	t.Run("folds tabs to spaces and trims surrounding whitespace", func(t *testing.T) {
		assert.Equal(t, "denied by policy", boundRejectionReason("  denied\tby policy  "))
	})

	t.Run("caps an unbounded reason", func(t *testing.T) {
		got := boundRejectionReason(strings.Repeat("A", 5000))
		assert.LessOrEqual(t, len(got), maxRejectionReasonLength+len("…"))
		assert.True(t, strings.HasSuffix(got, "…"), "truncation must be visible: %q", got)
	})

	t.Run("truncates on a rune boundary", func(t *testing.T) {
		// Multi-byte runes straddling the cut must not leave invalid UTF-8.
		got := boundRejectionReason(strings.Repeat("é", 5000))
		assert.True(t, utf8.ValidString(got), "truncated reason must remain valid UTF-8")
		assert.True(t, strings.HasSuffix(got, "…"))
	})

	t.Run("empty stays empty", func(t *testing.T) {
		assert.Equal(t, "", boundRejectionReason(""))
	})
}

// --- ManualReviewApprovalHook: store requirements (#3491) ---

// buildRegistrationHookPostgresDSN constructs a Postgres DSN from the same env
// vars used by the cluster storage tests.
func buildRegistrationHookPostgresDSN() string {
	pw := testutil.GetTestDBPassword()
	port := 5432
	if p := os.Getenv("CFGMS_TEST_DB_PORT"); p != "" {
		if pi, err := strconv.Atoi(p); err == nil {
			port = pi
		}
	}
	dbName := "cfgms_test"
	if v := os.Getenv("CFGMS_TEST_DB_NAME"); v != "" {
		dbName = v
	}
	dbUser := "cfgms_test"
	if v := os.Getenv("CFGMS_TEST_DB_USER"); v != "" {
		dbUser = v
	}
	return fmt.Sprintf("host=localhost port=%d dbname=%s user=%s password=%s sslmode=disable",
		port, dbName, dbUser, pw)
}

// skipRegistrationHookTestIfNoPostgres skips the test when Postgres is unreachable.
func skipRegistrationHookTestIfNoPostgres(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping Postgres test in short mode")
	}
	dsn := buildRegistrationHookPostgresDSN()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Skip("Postgres not available:", err)
	}
	defer func() { _ = db.Close() }()
	if err := db.Ping(); err != nil {
		t.Skip("Postgres not reachable:", err)
	}
	return dsn
}

// TestManualReviewApprovalHookStoreRequirements_DeclarationShape verifies that
// ManualReviewApprovalHookStoreRequirements declares exactly one requirement:
// PendingRegistrationStore as required for the "registration" subsystem.
func TestManualReviewApprovalHookStoreRequirements_DeclarationShape(t *testing.T) {
	reqs := ManualReviewApprovalHookStoreRequirements
	require.Len(t, reqs, 1, "ManualReviewApprovalHook must declare exactly one required store")
	assert.Equal(t, "registration", reqs[0].Subsystem,
		"subsystem must be named 'registration' so startup errors are operator-readable")
	assert.Equal(t, interfaces.StoreNamePendingRegistration, reqs[0].Store,
		"declaration must reference PendingRegistrationStore")
	assert.Equal(t, interfaces.RequirementRequired, reqs[0].Severity,
		"registration admission cannot function without this store: severity must be Required")
}

// TestManualReviewApprovalHookStoreRequirements_OSSCompositionPassesValidation verifies
// that a controller composed with the OSS (flatfile+SQLite) storage manager satisfies
// ManualReviewApprovalHookStoreRequirements — the OSS clean-start acceptance criterion.
func TestManualReviewApprovalHookStoreRequirements_OSSCompositionPassesValidation(t *testing.T) {
	sm, err := interfaces.CreateOSSStorageManager(t.TempDir(), filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer func() { _ = sm.Close() }()

	err = interfaces.ValidateStorageRequirements(sm, ManualReviewApprovalHookStoreRequirements)
	require.NoError(t, err,
		"OSS composite storage manager must satisfy ManualReviewApprovalHook store requirements")
}

// TestManualReviewApprovalHookStoreRequirements_ClusterCompositionPassesValidation verifies
// that a controller composed with the database-provider storage manager satisfies
// ManualReviewApprovalHookStoreRequirements — the cluster clean-start acceptance criterion.
// Skipped when Postgres is unreachable.
func TestManualReviewApprovalHookStoreRequirements_ClusterCompositionPassesValidation(t *testing.T) {
	pgDSN := skipRegistrationHookTestIfNoPostgres(t)

	sm, err := interfaces.CreateClusterStorageManager(pgDSN, "test-hmac-key-32-bytes-padding--", nil)
	require.NoError(t, err)
	defer func() { _ = sm.Close() }()

	err = interfaces.ValidateStorageRequirements(sm, ManualReviewApprovalHookStoreRequirements)
	require.NoError(t, err,
		"cluster storage manager must satisfy ManualReviewApprovalHook store requirements")
}

// TestManualReviewApprovalHookStoreRequirements_DecliningProviderFailsStartup verifies
// that when the backing provider declines PendingRegistrationStore, ValidateStorageRequirements
// returns an error that names the "registration" subsystem. This guards against the #3400
// condition — a provider gap that previously surfaced as a 503 at request time rather than
// a startup failure.
//
// The test reproduces the condition against a real database provider implementation
// that overrides only CreatePendingRegistrationStore (via
// pkgtesting.SetupDecliningPendingRegistrationClusterStorage), composed through the
// real CreateClusterStorageManager path — not a hand-built store-less StorageManager.
// Skipped when Postgres is unreachable.
func TestManualReviewApprovalHookStoreRequirements_DecliningProviderFailsStartup(t *testing.T) {
	pgDSN := skipRegistrationHookTestIfNoPostgres(t)

	sm := pkgtesting.SetupDecliningPendingRegistrationClusterStorage(t, pgDSN)
	require.False(t, sm.HasStore(interfaces.StoreNamePendingRegistration),
		"a declining provider must leave PendingRegistrationStore absent from the composed manager")

	err := interfaces.ValidateStorageRequirements(sm, ManualReviewApprovalHookStoreRequirements)
	require.Error(t, err,
		"a real provider declining PendingRegistrationStore must block startup via ValidateStorageRequirements")
	assert.Contains(t, err.Error(), "registration",
		"startup error must name the registration subsystem so operators can diagnose the gap")
	assert.Contains(t, err.Error(), string(interfaces.StoreNamePendingRegistration),
		"startup error must name the missing store")
}

// TestIPTrustApprovalHook_LegacyPromotedIPv6Slash32_NotTrusted verifies a
// promoted <ipv6>/32 entry written by the pre-fix evaluator does not grant trust
// to other addresses in that block, while a promoted /128 still trusts its host.
func TestIPTrustApprovalHook_LegacyPromotedIPv6Slash32_NotTrusted(t *testing.T) {
	store := newTestIPTrustStore()
	require.NoError(t, store.AddTrustedRange(context.Background(), "test-tenant", "2001:db8:1:2::5/32", false))
	hook := NewIPTrustApprovalHook(store, logging.NewNoopLogger())

	in := sampleInput()
	in.SourceIP = "2001:db8:ffff::9"
	decision, _, err := hook.Evaluate(context.Background(), in)
	require.NoError(t, err)
	assert.Equal(t, DecisionQuarantine, decision, "legacy promoted IPv6 /32 must not trust the wider block")

	require.NoError(t, store.AddTrustedRange(context.Background(), "test-tenant", "2001:db8:ffff::9/128", false))
	decision, _, err = hook.Evaluate(context.Background(), in)
	require.NoError(t, err)
	assert.Equal(t, DecisionApprove, decision, "promoted /128 host entry must still trust its host")
}
