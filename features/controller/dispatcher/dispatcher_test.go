// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dispatcher

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	configsignature "github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/controller/service"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	stewardclient "github.com/cfgis/cfgms/features/steward/client"
	stewardcommands "github.com/cfgis/cfgms/features/steward/commands"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/transport/registry"

	_ "modernc.org/sqlite"
)

// ----------------------------------------------------------------------------
// Test infrastructure — real components, not mocks.
// ----------------------------------------------------------------------------

// testControlPlane is a minimal in-process ControlPlaneProvider used by
// dispatcher tests. It records sent commands and allows injecting completion
// events by exposing the registered event handler.
// It is NOT a mock — it implements the full ControlPlaneProvider contract.
var _ cpinterfaces.ControlPlaneProvider = (*testControlPlane)(nil)

type testControlPlane struct {
	mu           sync.Mutex
	sent         []*controlplaneTypes.SignedCommand
	eventHandler cpinterfaces.EventHandler
	sendErr      error // if set, SendCommand returns this error
}

type testCommandSigner struct{}

func (testCommandSigner) Sign([]byte) (*configsignature.ConfigSignature, error) {
	return &configsignature.ConfigSignature{
		Algorithm:      configsignature.AlgorithmRSASHA256,
		Signature:      "controller-envelope-signature",
		KeyFingerprint: "controller-key",
	}, nil
}
func (testCommandSigner) Algorithm() configsignature.Algorithm {
	return configsignature.AlgorithmRSASHA256
}
func (testCommandSigner) KeyFingerprint() string { return "controller-key" }

func (p *testControlPlane) Name() string      { return "test" }
func (p *testControlPlane) IsConnected() bool { return true }
func (p *testControlPlane) Initialize(_ context.Context, _ map[string]interface{}) error {
	return nil
}
func (p *testControlPlane) Start(_ context.Context) error     { return nil }
func (p *testControlPlane) Stop(_ context.Context) error      { return nil }
func (p *testControlPlane) Reconnect(_ context.Context) error { return nil }
func (p *testControlPlane) FanOutCommand(_ context.Context, cmd *controlplaneTypes.SignedCommand, ids []string) (*controlplaneTypes.FanOutResult, error) {
	return &controlplaneTypes.FanOutResult{Succeeded: ids, Failed: map[string]error{}}, nil
}
func (p *testControlPlane) SubscribeCommands(_ context.Context, _ string, _ cpinterfaces.CommandHandler) error {
	return nil
}
func (p *testControlPlane) PublishEvent(_ context.Context, _ *controlplaneTypes.Event) error {
	return nil
}
func (p *testControlPlane) SendHeartbeat(_ context.Context, _ *controlplaneTypes.Heartbeat) error {
	return nil
}
func (p *testControlPlane) SubscribeHeartbeats(_ context.Context, _ cpinterfaces.HeartbeatHandler) error {
	return nil
}
func (p *testControlPlane) GetStats(_ context.Context) (*controlplaneTypes.ControlPlaneStats, error) {
	return &controlplaneTypes.ControlPlaneStats{}, nil
}

func (p *testControlPlane) SendCommand(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sendErr != nil {
		return p.sendErr
	}
	p.sent = append(p.sent, cmd)
	return nil
}

func (p *testControlPlane) SubscribeEvents(_ context.Context, _ *controlplaneTypes.EventFilter, handler cpinterfaces.EventHandler) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.eventHandler = handler
	return nil
}

// injectCompletion simulates a steward publishing EventScriptCompleted.
func (p *testControlPlane) injectCompletion(ctx context.Context, deviceID, executionID string, exitCode int) error {
	p.mu.Lock()
	h := p.eventHandler
	p.mu.Unlock()

	if h == nil {
		return fmt.Errorf("no event handler registered")
	}
	event := &controlplaneTypes.Event{
		ID:        "evt-" + executionID,
		Type:      controlplaneTypes.EventScriptCompleted,
		StewardID: deviceID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": executionID,
			"exit_code":    float64(exitCode),
			"stdout":       "",
			"stderr":       "",
			"duration_ms":  float64(100),
		},
	}
	return h(ctx, event)
}

// injectCompletionWithOutput simulates a steward publishing EventScriptCompleted
// with the stdout/stderr keys current stewards emit (Issue #1978: steward now sends
// full capped output under "stdout"/"stderr"; controller prefers these over *_preview).
// Used to verify output capture (Issue #1995, root cause D).
func (p *testControlPlane) injectCompletionWithOutput(ctx context.Context, deviceID, executionID string, exitCode int, stdout, stderr string) error {
	p.mu.Lock()
	h := p.eventHandler
	p.mu.Unlock()

	if h == nil {
		return fmt.Errorf("no event handler registered")
	}
	event := &controlplaneTypes.Event{
		ID:        "evt-" + executionID,
		Type:      controlplaneTypes.EventScriptCompleted,
		StewardID: deviceID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id":   executionID,
			"exit_code":      float64(exitCode),
			"stdout":         stdout,
			"stderr":         stderr,
			"stdout_preview": stdout, // kept for compat; dispatcher prefers "stdout"
			"stderr_preview": stderr,
			"duration_ms":    float64(100),
		},
	}
	return h(ctx, event)
}

// injectEvent sends an arbitrary EventScriptCompleted event to the registered handler.
// Used for edge-case tests (e.g. oversized output) that need full control over event fields.
func (p *testControlPlane) injectEvent(ctx context.Context, event *controlplaneTypes.Event) error {
	p.mu.Lock()
	h := p.eventHandler
	p.mu.Unlock()
	if h == nil {
		return fmt.Errorf("no event handler registered")
	}
	return h(ctx, event)
}

// injectCommandFailed simulates a steward publishing EventCommandFailed, which it
// emits when the executor fails before producing a result (execute_script.go).
func (p *testControlPlane) injectCommandFailed(ctx context.Context, deviceID, executionID, errMsg string) error {
	p.mu.Lock()
	h := p.eventHandler
	p.mu.Unlock()

	if h == nil {
		return fmt.Errorf("no event handler registered")
	}
	event := &controlplaneTypes.Event{
		ID:        "evt-fail-" + executionID,
		Type:      controlplaneTypes.EventCommandFailed,
		StewardID: deviceID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": executionID,
			"error":        errMsg,
		},
	}
	return h(ctx, event)
}

// sentCount returns how many commands were recorded.
func (p *testControlPlane) sentCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sent)
}

// lastSent returns the most recently sent command, or nil.
func (p *testControlPlane) lastSent() *controlplaneTypes.SignedCommand {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.sent) == 0 {
		return nil
	}
	return p.sent[len(p.sent)-1]
}

// setSendErr arms/disarms the send-error injection. Thread-safe.
func (p *testControlPlane) setSendErr(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sendErr = err
}

// testScriptRepo implements script.ScriptRepository with in-memory storage.
// Used to supply script content for PrepareExecutionForDevice without mocking.
type testScriptRepo struct {
	mu      sync.Mutex
	scripts map[string]*script.VersionedScript
}

func newTestScriptRepo() *testScriptRepo {
	return &testScriptRepo{scripts: make(map[string]*script.VersionedScript)}
}

func (r *testScriptRepo) Create(s *script.VersionedScript) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scripts[s.Metadata.ID] = s
	return nil
}

func (r *testScriptRepo) Get(id, _ string) (*script.VersionedScript, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.scripts[id]
	if !ok {
		return nil, fmt.Errorf("script %q not found", id)
	}
	return s, nil
}

func (r *testScriptRepo) List(_ *script.ScriptFilter) ([]*script.ScriptMetadata, error) {
	return nil, nil
}

func (r *testScriptRepo) Update(s *script.VersionedScript) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scripts[s.Metadata.ID] = s
	return nil
}

func (r *testScriptRepo) Delete(id, _ string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.scripts, id)
	return nil
}

func (r *testScriptRepo) ListVersions(id string) ([]*script.Version, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.scripts[id]
	if !ok {
		return nil, fmt.Errorf("script %q not found", id)
	}
	return []*script.Version{s.Metadata.Version}, nil
}

func (r *testScriptRepo) GetLatestVersion(id string) (*script.Version, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.scripts[id]
	if !ok {
		return nil, fmt.Errorf("script %q not found", id)
	}
	return s.Metadata.Version, nil
}

func (r *testScriptRepo) Rollback(_ string, _ string) error { return nil }

// addScript registers a script in the repo.
func (r *testScriptRepo) addScript(id, content string) {
	_ = r.Create(&script.VersionedScript{
		Metadata: &script.ScriptMetadata{
			ID:      id,
			Name:    id,
			Version: &script.Version{Major: 1},
			Shell:   script.ShellBash,
		},
		Content: content,
	})
}

// newTestQueue creates an ExecutionQueue with an optional script repo.
// Passing nil for repo disables content resolution (script_content will be empty).
func newTestQueue(t *testing.T, repo script.ScriptRepository) *script.ExecutionQueue {
	t.Helper()
	monitor := script.NewExecutionMonitor()
	q := script.NewExecutionQueue(monitor, time.Hour, nil, repo, time.Hour)
	t.Cleanup(q.Stop)
	return q
}

// newTestDispatcher creates a Dispatcher wired to the provided control plane and queue.
// PollInterval is set to 24 h to prevent background polling from interfering with tests.
func newTestDispatcher(t *testing.T, q *script.ExecutionQueue, cp *testControlPlane) *Dispatcher {
	t.Helper()
	d, err := New(&Config{
		Queue:        q,
		ControlPlane: cp,
		PollInterval: 24 * time.Hour, // disable background poll in most tests
		Logger:       logging.NewLogger("debug"),
	})
	require.NoError(t, err)
	return d
}

// sendHoldingSlot calls the send step of a dispatch for an execution that holds the
// device's slot, as dispatchForDevice does. It takes the slot when it is free.
func sendHoldingSlot(ctx context.Context, d *Dispatcher, deviceID string, exec *script.QueuedExecution, prepared *script.PreparedExecution, locked bool) error {
	d.tryAcquireDevice(deviceID)
	d.setLockExecution(deviceID, exec.ExecutionID, exec.Timeout)
	return d.sendScriptCommand(ctx, deviceID, exec, prepared, locked)
}

// queuedExec returns a minimal QueuedExecution for tests.
func queuedExec(executionID, scriptRef string) *script.QueuedExecution {
	return &script.QueuedExecution{
		ExecutionID: executionID,
		ScriptID:    scriptRef,
		ScriptRef:   scriptRef,
		Shell:       script.ShellBash,
		Timeout:     5 * time.Minute,
	}
}

func TestDispatcherPublicBetaContractRejectsMissingSigner(t *testing.T) {
	queue := newTestQueue(t, nil)
	dispatcher, err := New(&Config{
		Queue:              queue,
		ControlPlane:       &testControlPlane{},
		RequireSignedAdhoc: true,
		Logger:             logging.NewNoopLogger(),
	})
	require.Nil(t, dispatcher)
	require.ErrorContains(t, err, "requires a command signer")
}

func TestDispatcherPublicBetaContractPreservesBothSignatureLayers(t *testing.T) {
	queue := newTestQueue(t, nil)
	controlPlane := &testControlPlane{}
	dispatcher, err := New(&Config{
		Queue:              queue,
		ControlPlane:       controlPlane,
		Signer:             testCommandSigner{},
		RequireSignedAdhoc: true,
		Logger:             logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	execution := &script.QueuedExecution{
		ExecutionID: "exec-public-beta",
		Shell:       script.ShellBash,
		Metadata: map[string]interface{}{
			"signature_algorithm":  "rsa-sha256",
			"signature_value":      "operator-content-signature",
			"signature_public_key": "operator-certificate",
		},
	}
	prepared := &script.PreparedExecution{ScriptContent: "hostname"}
	require.NoError(t, sendHoldingSlot(context.Background(), dispatcher, "steward-1", execution, prepared, false))

	require.Len(t, controlPlane.sent, 1)
	sent := controlPlane.sent[0]
	require.NotNil(t, sent.Signature, "controller command envelope must be signed")
	assert.Equal(t, "controller-envelope-signature", sent.Signature.Signature)
	assert.Equal(t, "rsa-sha256", sent.Command.Params["signature_algorithm"])
	assert.Equal(t, "operator-content-signature", sent.Command.Params["signature_value"])
	assert.Equal(t, "operator-certificate", sent.Command.Params["signature_public_key"])
}

func TestDispatcherSignedAdhocForwardsWebAuthnSet(t *testing.T) {
	queue := newTestQueue(t, nil)
	controlPlane := &testControlPlane{}
	dispatcher, err := New(&Config{
		Queue: queue, ControlPlane: controlPlane, Signer: testCommandSigner{},
		RequireSignedAdhoc: true, Logger: logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	full := map[string]interface{}{
		"webauthn_authenticator_data": "YXV0aA==",
		"webauthn_client_data_json":   "Y2xpZW50",
		"webauthn_signature":          "c2ln",
		"webauthn_credential_id":      "Y3JlZA==",
		"webauthn_manifest":           "bWFuaWZlc3Q=",
		"nonce":                       "n1",
		"expires_at":                  "2026-10-21T10:00:00Z",
	}
	execution := &script.QueuedExecution{ExecutionID: "exec-webauthn", Shell: script.ShellBash, Metadata: full}
	require.NoError(t, sendHoldingSlot(context.Background(), dispatcher, "steward-1", execution, &script.PreparedExecution{ScriptContent: "hostname"}, false))
	require.Len(t, controlPlane.sent, 1)
	for key, want := range full {
		assert.Equal(t, want, controlPlane.sent[0].Command.Params[key], key)
	}

	for _, missing := range []string{"webauthn_authenticator_data", "webauthn_client_data_json", "webauthn_signature", "webauthn_credential_id", "webauthn_manifest"} {
		partial := map[string]interface{}{}
		for k, v := range full {
			if k != missing {
				partial[k] = v
			}
		}
		exec := &script.QueuedExecution{ExecutionID: "exec-partial", Shell: script.ShellBash, Metadata: partial}
		err := sendHoldingSlot(context.Background(), dispatcher, "steward-1", exec, &script.PreparedExecution{ScriptContent: "hostname"}, false)
		require.Error(t, err, "set missing %s must be refused", missing)
	}
	assert.Len(t, controlPlane.sent, 1, "partial sets must not be sent")
}

// ----------------------------------------------------------------------------
// Acceptance-criteria tests
// ----------------------------------------------------------------------------

// TestDispatcher_HeartbeatTriggersDispatch verifies AC1:
// When a heartbeat arrives for a device with a pending QueuedExecution,
// the dispatcher sends CommandExecuteScript via the control plane within
// one heartbeat cycle.
func TestDispatcher_HeartbeatTriggersDispatch(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)

	err := d.Start(context.Background())
	require.NoError(t, err)
	t.Cleanup(d.Stop)

	// Queue an execution before triggering the heartbeat.
	err = q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-001", "script-abc"))
	require.NoError(t, err)

	// Simulate a heartbeat — should trigger dispatch within one cycle.
	d.OnHeartbeat("device-1")

	require.Eventually(t, func() bool {
		return cp.sentCount() >= 1
	}, 2*time.Second, 10*time.Millisecond, "expected execute_script command to be sent within one heartbeat cycle")

	cmd := cp.lastSent()
	require.NotNil(t, cmd)
	assert.Equal(t, controlplaneTypes.CommandExecuteScript, cmd.Command.Type)
	assert.Equal(t, "device-1", cmd.Command.StewardID)

	execID, _ := cmd.Command.Params["execution_id"].(string)
	assert.Equal(t, "exec-001", execID)
}

// TestDispatcher_SerializesPerDevice verifies AC2:
// A second execution queued for the same device remains in queued state
// while the device lock is held by the first execution; it is dispatched
// only after AcknowledgeCompletion releases the lock.
func TestDispatcher_SerializesPerDevice(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)

	err := d.Start(context.Background())
	require.NoError(t, err)
	t.Cleanup(d.Stop)

	// Queue exec1 and dispatch it via a heartbeat — lock is now held.
	err = q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-001", "script-abc"))
	require.NoError(t, err)

	d.OnHeartbeat("device-1")

	require.Eventually(t, func() bool {
		return cp.sentCount() >= 1
	}, 2*time.Second, 10*time.Millisecond, "exec-001 should be dispatched")

	assert.Equal(t, 1, cp.sentCount())

	// Queue exec2 WHILE the device lock is held (exec-001 still in-flight).
	err = q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-002", "script-def"))
	require.NoError(t, err)

	// Trigger another heartbeat — lock is held, exec-002 must remain queued.
	d.OnHeartbeat("device-1")

	// exec-002 must NOT be dispatched while exec-001 is in-flight. Use
	// require.Never to verify the invariant holds across multiple poll intervals.
	require.Never(t, func() bool {
		return cp.sentCount() > 1
	}, 100*time.Millisecond, 10*time.Millisecond,
		"exec-002 must remain queued while exec-001 is in-flight")

	// Peek to confirm exec-002 is still in the active queue (queued or dispatched).
	active := q.PeekForDevice("device-1")
	execIDs := make([]string, 0, len(active))
	for _, e := range active {
		execIDs = append(execIDs, e.ExecutionID)
	}
	assert.Contains(t, execIDs, "exec-002", "exec-002 should still be in the active queue")

	// Simulate exec-001 completion — releases lock and triggers next dispatch.
	err = cp.injectCompletion(context.Background(), "device-1", "exec-001", 0)
	require.NoError(t, err)

	// exec-002 must now be dispatched.
	require.Eventually(t, func() bool {
		return cp.sentCount() >= 2
	}, 2*time.Second, 10*time.Millisecond, "exec-002 should be dispatched after exec-001 completes")

	// Verify exec-002 was the next command sent.
	last := cp.lastSent()
	require.NotNil(t, last)
	execID, _ := last.Command.Params["execution_id"].(string)
	assert.Equal(t, "exec-002", execID)
}

// TestDispatcher_StopExitsWithoutDeadlock verifies AC5:
// Dispatcher.Stop exits the polling goroutine without deadlock.
func TestDispatcher_StopExitsWithoutDeadlock(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)

	d, err := New(&Config{
		Queue:        q,
		ControlPlane: cp,
		PollInterval: 50 * time.Millisecond, // short poll to exercise the ticker path
		Logger:       logging.NewLogger("debug"),
	})
	require.NoError(t, err)

	err = d.Start(context.Background())
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		d.Stop()
		close(done)
	}()

	select {
	case <-done:
		// Stop returned cleanly.
	case <-time.After(3 * time.Second):
		t.Fatal("Dispatcher.Stop deadlocked")
	}
}

// TestDispatcher_StartupPollFiringImmediate verifies AC3:
// The polling loop fires once on startup without waiting for the first tick.
func TestDispatcher_StartupPollFiringImmediate(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)

	// Queue an execution BEFORE starting the dispatcher.
	err := q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-001", "script-abc"))
	require.NoError(t, err)

	// Use a very long poll interval so background ticks cannot fire.
	d, err := New(&Config{
		Queue:        q,
		ControlPlane: cp,
		PollInterval: 24 * time.Hour,
		Logger:       logging.NewLogger("debug"),
	})
	require.NoError(t, err)

	err = d.Start(context.Background())
	require.NoError(t, err)
	t.Cleanup(d.Stop)

	// The dispatcher must fire immediately on startup without waiting 24 h.
	require.Eventually(t, func() bool {
		return cp.sentCount() >= 1
	}, 2*time.Second, 10*time.Millisecond, "startup poll should fire immediately")
}

// TestDispatcher_ScriptContentSizeCap verifies AC6:
// Decoded script_content exceeding 1 MB is rejected before dispatch with a
// clear error; the command is not sent.
func TestDispatcher_ScriptContentSizeCap(t *testing.T) {
	repo := newTestScriptRepo()
	// Create a script with content just over 1 MiB.
	largeContent := strings.Repeat("x", maxScriptContentBytes+1)
	repo.addScript("big-script", largeContent)

	cp := &testControlPlane{}
	q := newTestQueue(t, repo)
	d := newTestDispatcher(t, q, cp)

	err := d.Start(context.Background())
	require.NoError(t, err)
	t.Cleanup(d.Stop)

	err = q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-big", "big-script"))
	require.NoError(t, err)

	d.OnHeartbeat("device-1")

	// Oversized script must never produce a command — use require.Never to
	// verify the invariant holds rather than relying on a fixed sleep window.
	require.Never(t, func() bool {
		return cp.sentCount() > 0
	}, 200*time.Millisecond, 10*time.Millisecond, "oversized script must not produce a command")
}

// TestDispatcher_AcknowledgesCompletionWithCorrectState verifies AC4:
// ExecutionQueue.AcknowledgeCompletion is called with the correct state when
// the steward publishes EventScriptCompleted.
func TestDispatcher_AcknowledgesCompletionWithCorrectState(t *testing.T) {
	for _, tc := range []struct {
		name      string
		exitCode  int
		wantState script.QueueState
	}{
		{"success exit 0", 0, script.QueueStateCompleted},
		{"failure exit 1", 1, script.QueueStateFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := &testControlPlane{}
			q := newTestQueue(t, nil)
			d := newTestDispatcher(t, q, cp)

			err := d.Start(context.Background())
			require.NoError(t, err)
			t.Cleanup(d.Stop)

			err = q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-001", "script-abc"))
			require.NoError(t, err)

			d.OnHeartbeat("device-1")

			require.Eventually(t, func() bool {
				return cp.sentCount() >= 1
			}, 2*time.Second, 10*time.Millisecond)

			// Inject completion with the given exit code.
			err = cp.injectCompletion(context.Background(), "device-1", "exec-001", tc.exitCode)
			require.NoError(t, err)

			// After acknowledgement the entry must be out of the active queue.
			require.Eventually(t, func() bool {
				return q.GetQueueDepth("device-1") == 0
			}, 2*time.Second, 10*time.Millisecond,
				"execution should be removed from active queue after acknowledgement")
		})
	}
}

// TestDispatcher_MismatchedStewardIDIgnored verifies that a completion event
// carrying a deviceID that doesn't match the stored execution is not used to
// acknowledge the wrong device's execution.
func TestDispatcher_MismatchedStewardIDIgnored(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)

	err := d.Start(context.Background())
	require.NoError(t, err)
	t.Cleanup(d.Stop)

	err = q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-001", "script-abc"))
	require.NoError(t, err)

	d.OnHeartbeat("device-1")

	require.Eventually(t, func() bool {
		return cp.sentCount() >= 1
	}, 2*time.Second, 10*time.Millisecond)

	// Inject completion claiming to be from a DIFFERENT device.
	// AcknowledgeCompletion will fail because "device-2" has no dispatched entry
	// named "exec-001". handleCompletionEvent logs the error and returns nil.
	err = cp.injectCompletion(context.Background(), "device-2", "exec-001", 0)
	require.NoError(t, err) // handler returns nil regardless of AcknowledgeCompletion failure

	// exec-001 for device-1 must remain active (not acknowledged by device-2's event).
	// Use require.Eventually since injectCompletion triggers a background goroutine
	// (dispatchForDevice for device-2) that must settle before we assert.
	require.Eventually(t, func() bool {
		active := q.PeekForDevice("device-1")
		return len(active) == 1 && active[0].ExecutionID == "exec-001"
	}, 500*time.Millisecond, 10*time.Millisecond,
		"device-1 exec-001 must not be acknowledged by a device-2 event")
}

// TestDispatcher_SendCommandErrorReleasesLock verifies that when SendCommand
// fails, the per-device lock is released so subsequent dispatches can proceed.
func TestDispatcher_SendCommandErrorReleasesLock(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)

	err := d.Start(context.Background())
	require.NoError(t, err)
	t.Cleanup(d.Stop)

	// Arm the send error before queueing — exec-001 will fail to send.
	cp.setSendErr(errors.New("simulated network failure"))

	err = q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-001", "script-abc"))
	require.NoError(t, err)

	d.OnHeartbeat("device-1")

	// Wait until the device lock is released — that is the deterministic signal that
	// the error-path goroutine has completed and the lock is free for the next dispatch.
	require.Eventually(t, func() bool {
		if !d.tryAcquireDevice("device-1") {
			return false
		}
		d.releaseDevice("device-1")
		return true
	}, 500*time.Millisecond, 10*time.Millisecond, "device lock should be released after send error")

	// Sanity: the failed send must not have emitted a command.
	require.Equal(t, 0, cp.sentCount(), "no command should be sent when send fails")

	// Disarm the error and queue exec-002. The device lock must now be free.
	cp.setSendErr(nil)

	err = q.QueueStepExecution(script.NewStepCapability(), "device-1", queuedExec("exec-002", "script-def"))
	require.NoError(t, err)

	// Re-fire the heartbeat on every tick rather than once. A single
	// OnHeartbeat can lose the per-device lock race: the startup dispatchAll
	// sweep and the first OnHeartbeat both spawn a dispatchForDevice goroutine
	// for device-1, and a leftover one can still be in flight here. When it
	// holds the lock, this cycle's dispatchForDevice sees tryAcquireDevice
	// fail and returns without sending. Production stewards heartbeat
	// continuously, so the next heartbeat retries — model that here instead of
	// depending on one heartbeat winning the race.
	require.Eventually(t, func() bool {
		d.OnHeartbeat("device-1")
		return cp.sentCount() >= 1
	}, 2*time.Second, 20*time.Millisecond,
		"dispatch should succeed after send error cleared and lock released")
}

// runTrackedExec builds a QueuedExecution carrying the workflow_run_id / job_id
// metadata that the run synthesis layer threads through for dispatch tracking.
func runTrackedExec(executionID, scriptRef, runID, jobID string) *script.QueuedExecution {
	qe := queuedExec(executionID, scriptRef)
	qe.Metadata = map[string]interface{}{
		"workflow_run_id": runID,
		"job_id":          jobID,
	}
	return qe
}

// TestDispatcher_CompletionAdvancesRunStatus verifies AC3: when every job of a
// run reports completion, the dispatcher drives the run record to a terminal
// status via the wired RunCompletionSink.
func TestDispatcher_CompletionAdvancesRunStatus(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-disp-1"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID:     runID,
		TenantID:  "tenant-abc",
		CreatedAt: time.Now().UTC(),
		Status:    run.RunStatusRunning,
		JobCount:  2,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-1", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-001", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-2", RunID: runID, DeviceID: "device-2",
		ExecutionID: "exec-002", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-001", "script-abc", runID, "job-1")))
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-2", runTrackedExec("exec-002", "script-abc", runID, "job-2")))

	d.OnHeartbeat("device-1")
	d.OnHeartbeat("device-2")
	require.Eventually(t, func() bool {
		return cp.sentCount() >= 2
	}, 2*time.Second, 10*time.Millisecond, "both executions should be dispatched")

	// First job completes — run must remain running.
	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", "exec-001", 0))
	require.Eventually(t, func() bool {
		r, err := manager.GetRun(context.Background(), runID)
		return err == nil && r.CompletedJobs == 1
	}, 2*time.Second, 10*time.Millisecond, "first job completion should be recorded")

	r, err := manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, run.RunStatusRunning, r.Status, "run must stay running while a job is in flight")

	// Second (final) job completes — run must transition to completed.
	require.NoError(t, cp.injectCompletion(context.Background(), "device-2", "exec-002", 0))
	require.Eventually(t, func() bool {
		r, err := manager.GetRun(context.Background(), runID)
		return err == nil && r.Status == run.RunStatusCompleted
	}, 2*time.Second, 10*time.Millisecond, "run must reach completed once all jobs are terminal")

	r, err = manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, 2, r.CompletedJobs)
	assert.Equal(t, 0, r.FailedJobs)

	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	for _, j := range jobs {
		assert.Equal(t, run.JobStatusCompleted, j.Status, "job %s must be completed", j.JobID)
	}
}

// TestDispatcher_CompletionMarksRunFailed verifies that a non-zero exit code
// from a steward drives the run record to the failed terminal status.
func TestDispatcher_CompletionMarksRunFailed(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-disp-2"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-fail", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-fail", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-fail", "script-abc", runID, "job-fail")))
	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool {
		return cp.sentCount() >= 1
	}, 2*time.Second, 10*time.Millisecond)

	// Steward reports a non-zero exit code.
	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", "exec-fail", 1))
	require.Eventually(t, func() bool {
		r, err := manager.GetRun(context.Background(), runID)
		return err == nil && r.Status == run.RunStatusFailed
	}, 2*time.Second, 10*time.Millisecond, "run must reach failed when a job fails")

	r, err := manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, 1, r.FailedJobs)
	assert.Equal(t, 0, r.CompletedJobs)
}

// TestDispatcher_CompletionWithoutSinkIsSafe verifies that completion handling
// does not panic or error when no RunCompletionSink is wired.
func TestDispatcher_CompletionWithoutSinkIsSafe(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp) // no SetRunCompletionSink

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-001", "script-abc", "run-x", "job-x")))
	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool {
		return cp.sentCount() >= 1
	}, 2*time.Second, 10*time.Millisecond)

	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", "exec-001", 0))
	require.Eventually(t, func() bool {
		return q.GetQueueDepth("device-1") == 0
	}, 2*time.Second, 10*time.Millisecond, "completion must be acknowledged even without a run sink")
}

// idempotentTrackedExec builds a QueuedExecution that is flagged idempotent and
// carries the run-tracking metadata fields.
func idempotentTrackedExec(executionID, scriptRef, runID, jobID string) *script.QueuedExecution {
	qe := runTrackedExec(executionID, scriptRef, runID, jobID)
	qe.Metadata["idempotent"] = true
	return qe
}

// TestDispatcher_IdempotentScript_RequeuesOnFirstFailure verifies that an idempotent
// script is re-queued exactly once when it fails, and RecordJobCompletion is deferred
// until the retry resolves.
func TestDispatcher_IdempotentScript_RequeuesOnFirstFailure(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-idem-1"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc",
		CreatedAt: time.Now().UTC(), Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-idem-1", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-idem-1", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	repo := newTestScriptRepo()
	repo.addScript("script-idem", "#!/bin/bash\necho hi")
	q := newTestQueue(t, repo)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	// Queue an idempotent execution.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", idempotentTrackedExec("exec-idem-1", "script-idem", runID, "job-idem-1")))

	// Trigger dispatch and let it send.
	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond)

	// Inject a failure (exit code 1).
	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", "exec-idem-1", 1))

	// The dispatcher should re-queue a retry — queue depth goes back to 1.
	require.Eventually(t, func() bool {
		return q.GetQueueDepth("device-1") == 1
	}, 2*time.Second, 10*time.Millisecond, "idempotent failure must re-queue a retry execution")

	// The job must NOT be marked failed yet (retry is in-flight).
	jobs, err := store.ListRunJobs(runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.NotEqual(t, run.JobStatusFailed, jobs[0].Status,
		"job must not be marked failed while retry is pending")

	// The re-queued execution must carry retry_count=1.
	retryExecs := q.PeekForDevice("device-1")
	require.Len(t, retryExecs, 1)
	retryCount, _ := retryExecs[0].Metadata["retry_count"].(int)
	assert.Equal(t, 1, retryCount, "re-queued execution must carry retry_count=1")
	assert.Equal(t, runID, retryExecs[0].Metadata["workflow_run_id"],
		"re-queued execution must carry the original run ID")
	assert.Equal(t, "job-idem-1", retryExecs[0].Metadata["job_id"],
		"re-queued execution must carry the original job ID")
}

func pinnedLibraryScript(version *script.Version, content string) *script.VersionedScript {
	return &script.VersionedScript{
		Metadata: &script.ScriptMetadata{
			ID: "pinned-idem", Name: "pinned-idem", Version: version,
			Shell: script.ShellBash, Platform: []string{"linux"},
		},
		Content:   content,
		Signature: &script.ScriptSignature{Algorithm: "rsa-sha256", Signature: "c2ln", PublicKey: "pem"},
	}
}

// TestDispatcher_IdempotentPinnedScript_RetryKeepsPin verifies that the retry of
// a pinned idempotent execution is accepted by the queue and still delivers the
// pinned version after a higher version is published.
func TestDispatcher_IdempotentPinnedScript_RetryKeepsPin(t *testing.T) {
	sm := pkgtesting.SetupTestStorage(t)
	library, err := script.NewTenantScriptRepository(sm.GetConfigStore())
	require.NoError(t, err)
	tenantLib, err := library.ForTenant("msp")
	require.NoError(t, err)
	v1 := pinnedLibraryScript(&script.Version{Major: 1}, "echo v1\n")
	require.NoError(t, tenantLib.Create(v1))
	stored, err := tenantLib.Get("pinned-idem", "1.0.0")
	require.NoError(t, err)

	cp := &testControlPlane{}
	q := newTestQueue(t, library)
	d := newTestDispatcher(t, q, cp)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	qe := idempotentTrackedExec("exec-pin-1", "pinned-idem", "run-pin-1", "job-pin-1")
	qe.Metadata["tenant_id"] = "msp"
	qe.WithPin("msp", "1.0.0", script.ScriptApprovalHash("msp", stored))
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", qe))
	original := q.PeekForDevice("device-1")
	require.Len(t, original, 1)

	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond)
	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", "exec-pin-1", 1))

	var retry []*script.QueuedExecution
	require.Eventually(t, func() bool {
		retry = q.PeekForDevice("device-1")
		return len(retry) == 1 && retry[0].ExecutionID != "exec-pin-1"
	}, 2*time.Second, 10*time.Millisecond, "pinned idempotent failure must re-queue a retry")
	assert.Equal(t, 1, retry[0].Metadata["retry_count"])
	for _, k := range []string{script.MetaPinOwnerTenant, script.MetaPinVersion, script.MetaPinApprovalHash} {
		assert.NotEmpty(t, original[0].Metadata[k], k)
		assert.Equal(t, original[0].Metadata[k], retry[0].Metadata[k], k)
	}

	v2 := pinnedLibraryScript(&script.Version{Major: 2}, "echo v2\n")
	require.NoError(t, tenantLib.Update(v2))

	prep, err := q.PrepareExecutionForDevice(context.Background(), "device-1", "msp", retry[0])
	require.NoError(t, err)
	assert.Equal(t, "1.0.0", prep.ScriptVersion)
	assert.Equal(t, "echo v1\n", prep.ScriptContent)
}

// TestDispatcher_IdempotentScript_SecondFailureSetsJobFailed verifies that when
// a retry execution also fails, the job transitions to failed and no further
// re-queue occurs (retry_count >= 1).
func TestDispatcher_IdempotentScript_SecondFailureSetsJobFailed(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-idem-2"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc",
		CreatedAt: time.Now().UTC(), Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-idem-2", RunID: runID, DeviceID: "device-2",
		ExecutionID: "exec-idem-2", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	repo := newTestScriptRepo()
	repo.addScript("script-idem2", "#!/bin/bash\nexit 1")
	q := newTestQueue(t, repo)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	// Queue an idempotent execution.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-2", idempotentTrackedExec("exec-idem-2", "script-idem2", runID, "job-idem-2")))

	// First dispatch and failure → re-queue retry.
	d.OnHeartbeat("device-2")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond)
	require.NoError(t, cp.injectCompletion(context.Background(), "device-2", "exec-idem-2", 1))

	// Wait for re-queue.
	require.Eventually(t, func() bool {
		return q.GetQueueDepth("device-2") == 1
	}, 2*time.Second, 10*time.Millisecond)

	// Capture the retry execution ID.
	retryExecs := q.PeekForDevice("device-2")
	require.Len(t, retryExecs, 1)
	retryID := retryExecs[0].ExecutionID

	// Dispatch and fail the retry.
	d.OnHeartbeat("device-2")
	require.Eventually(t, func() bool { return cp.sentCount() >= 2 }, 2*time.Second, 10*time.Millisecond)
	require.NoError(t, cp.injectCompletion(context.Background(), "device-2", retryID, 1))

	// After second failure, the job must be marked failed.
	require.Eventually(t, func() bool {
		jobs, err := store.ListRunJobs(runID)
		return err == nil && len(jobs) == 1 && jobs[0].Status == run.JobStatusFailed
	}, 2*time.Second, 10*time.Millisecond, "job must be marked failed after second failure")

	// Queue must be empty — no further retry.
	assert.Eventually(t, func() bool {
		return q.GetQueueDepth("device-2") == 0
	}, 2*time.Second, 10*time.Millisecond, "queue must be empty after second failure (no further retry)")
}

// TestDispatcher_NonIdempotentScript_FailureImmediatelyMarksJobFailed verifies that
// a non-idempotent script failure transitions the job to failed without any retry.
func TestDispatcher_NonIdempotentScript_FailureImmediatelyMarksJobFailed(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-non-idem-1"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc",
		CreatedAt: time.Now().UTC(), Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-non-idem-1", RunID: runID, DeviceID: "device-3",
		ExecutionID: "exec-non-idem-1", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	repo := newTestScriptRepo()
	repo.addScript("script-non-idem", "#!/bin/bash\nexit 1")
	q := newTestQueue(t, repo)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	// Queue a non-idempotent execution (no idempotent flag).
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-3", runTrackedExec("exec-non-idem-1", "script-non-idem", runID, "job-non-idem-1")))

	d.OnHeartbeat("device-3")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond)

	// Inject failure.
	require.NoError(t, cp.injectCompletion(context.Background(), "device-3", "exec-non-idem-1", 1))

	// Job must transition to failed immediately with no re-queue.
	require.Eventually(t, func() bool {
		jobs, err := store.ListRunJobs(runID)
		return err == nil && len(jobs) == 1 && jobs[0].Status == run.JobStatusFailed
	}, 2*time.Second, 10*time.Millisecond, "non-idempotent failure must mark job failed immediately")

	// Confirm no re-queue occurred.
	assert.Equal(t, 1, cp.sentCount(), "non-idempotent failure must not re-queue")
}

// TestDispatcher_CommandFailedMarksRunFailedAndReleasesLock verifies Issue #1995
// root cause C: an EventCommandFailed (executor error before a result) is handled
// as a terminal FAILED completion — the run transitions to failed AND the per-device
// lock is released so a subsequent queued execution to the same device dispatches.
func TestDispatcher_CommandFailedMarksRunFailedAndReleasesLock(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-cmdfail-1"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-cmdfail", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-cmdfail", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	// Second execution has its OWN real run + job so its completion path UPDATEs a
	// real row — otherwise the lock-release-enables-next-dispatch claim would pass
	// against phantom data (Issue #1995 review B4).
	const runID2 = "run-cmdfail-2"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID2, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-second", RunID: runID2, DeviceID: "device-1",
		ExecutionID: "exec-second", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	repo := newTestScriptRepo()
	repo.addScript("script-cf-a", "#!/bin/bash\necho hi")
	repo.addScript("script-cf-b", "#!/bin/bash\necho bye")
	q := newTestQueue(t, repo)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	// Queue two distinct executions to the SAME device. Only the first can dispatch
	// while the per-device lock is held; the second proves the lock was released.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-cmdfail", "script-cf-a", runID, "job-cmdfail")))
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-second", "script-cf-b", runID2, "job-second")))

	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond,
		"first execution must dispatch")
	// While the lock is held, the second execution must NOT have dispatched yet.
	require.Equal(t, 1, cp.sentCount(), "second execution must wait for the device lock")

	// The queue does not order a device's entries, so either execution may be the
	// one sent first. Only a report for the execution holding the lock frees it,
	// so the failure is reported for the one that was actually sent.
	first, second := struct{ exec, run string }{"exec-cmdfail", runID}, struct{ exec, run string }{"exec-second", runID2}
	if cp.lastSent().Command.Params["execution_id"] == second.exec {
		first, second = second, first
	}

	// Steward reports the executor failed before producing a result.
	require.NoError(t, cp.injectCommandFailed(context.Background(), "device-1", first.exec,
		"unsupported shell on Windows: pwsh"))

	// The run transitions to failed (not stuck 0/1).
	require.Eventually(t, func() bool {
		r, err := manager.GetRun(context.Background(), first.run)
		return err == nil && r.Status == run.RunStatusFailed && r.FailedJobs == 1
	}, 2*time.Second, 10*time.Millisecond, "command_failed must drive the run to failed")

	// The device lock was released → the second execution dispatches automatically.
	require.Eventually(t, func() bool { return cp.sentCount() >= 2 }, 2*time.Second, 10*time.Millisecond,
		"device lock must be released so the next execution dispatches")

	// Complete the second execution and assert ITS run/job reaches a terminal state
	// end-to-end — proving the lock release genuinely enabled the next dispatch.
	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", second.exec, 0))
	require.Eventually(t, func() bool {
		r, err := manager.GetRun(context.Background(), second.run)
		return err == nil && r.Status == run.RunStatusCompleted && r.CompletedJobs == 1
	}, 2*time.Second, 10*time.Millisecond, "second run must reach completed after dispatch")

	secondJobs, err := store.ListRunJobs(second.run)
	require.NoError(t, err)
	require.Len(t, secondJobs, 1)
	assert.Equal(t, run.JobStatusCompleted, secondJobs[0].Status,
		"second job must reach a terminal state (not stuck pending)")

	// The failed job carries the error text as stderr for the CLI.
	jobs, err := store.ListRunJobs(first.run)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, run.JobStatusFailed, jobs[0].Status)
	assert.Contains(t, jobs[0].Stderr, "unsupported shell",
		"command_failed error text must be persisted as stderr")
}

// TestDispatcher_AcknowledgeFailureStillRecordsJob verifies Issue #1995 review B3:
// when AcknowledgeCompletion fails, the run/job tracking must STILL advance to a
// terminal state (not stuck pending) and the device lock must be released so the
// next execution dispatches. A completion event for an execution that was never
// dispatched (still in the queued state) makes the store's AcknowledgeCompletion
// fail with "expected dispatched", while the metadata remains discoverable via
// PeekForDevice — exactly the realistic stall this restructure guards against.
func TestDispatcher_AcknowledgeFailureStillRecordsJob(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-ackfail-1"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-ackfail", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-ackfail", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	// Second run/job to prove the lock was released and the next dispatch proceeds.
	const runID2 = "run-ackfail-2"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID2, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-ackfail-next", RunID: runID2, DeviceID: "device-1",
		ExecutionID: "exec-ackfail-next", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	// Queue the execution but do NOT dispatch it (no OnHeartbeat) — it stays in the
	// queued state, so AcknowledgeCompletion will reject the completion.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-ackfail", "script-a", runID, "job-ackfail")))
	require.Equal(t, 0, cp.sentCount(), "execution must not be dispatched yet")

	// Inject completion → store.AcknowledgeCompletion fails (state != dispatched),
	// but the job result must still be recorded.
	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", "exec-ackfail", 0))

	require.Eventually(t, func() bool {
		jobs, err := store.ListRunJobs(runID)
		return err == nil && len(jobs) == 1 && jobs[0].Status.IsTerminal()
	}, 2*time.Second, 10*time.Millisecond,
		"job must reach a terminal state even when AcknowledgeCompletion fails (not stuck pending)")

	jobs, err := store.ListRunJobs(runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, run.JobStatusCompleted, jobs[0].Status)

	// Lock was released: a freshly queued + heartbeat-triggered execution dispatches.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-ackfail-next", "script-b", runID2, "job-ackfail-next")))
	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond,
		"device lock must not be stuck after an AcknowledgeCompletion failure")
}

// TestDispatcher_ScriptCompletedSuccessPathStillWorks confirms the existing
// EventScriptCompleted success path still records success and releases the lock
// after adding EventCommandFailed handling (Issue #1995 regression guard).
func TestDispatcher_ScriptCompletedSuccessPathStillWorks(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-success-1"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-ok", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-ok", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	// The other execution has its own real run and job, so the completion path
	// updates a real row whichever execution is sent first.
	const runID2 = "run-next"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID2, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-next", RunID: runID2, DeviceID: "device-1",
		ExecutionID: "exec-next", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-ok", "script-ok-a", runID, "job-ok")))
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-next", "script-ok-b", runID2, "job-next")))

	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond,
		"first execution must dispatch")
	// While the lock is held, the second execution must NOT have dispatched yet.
	require.Equal(t, 1, cp.sentCount(), "second execution must wait for the device lock")

	// The queue does not order a device's entries, so either execution may be the
	// one sent first. Only a report for the execution holding the lock frees it,
	// so the success is reported for the one that was actually sent.
	first, second := struct{ exec, run string }{"exec-ok", runID}, struct{ exec, run string }{"exec-next", runID2}
	if cp.lastSent().Command.Params["execution_id"] == second.exec {
		first, second = second, first
	}

	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", first.exec, 0))
	require.Eventually(t, func() bool {
		r, err := manager.GetRun(context.Background(), first.run)
		return err == nil && r.Status == run.RunStatusCompleted && r.CompletedJobs == 1
	}, 2*time.Second, 10*time.Millisecond, "successful completion must drive the run to completed")

	// Lock released → the other execution dispatches.
	require.Eventually(t, func() bool { return cp.sentCount() >= 2 }, 2*time.Second, 10*time.Millisecond,
		"device lock must be released so the next execution dispatches")
	assert.Equal(t, second.exec, cp.lastSent().Command.Params["execution_id"],
		"the second send must carry the other execution")
}

// TestDispatcher_OutputThreadedToJobRecord verifies Issue #1995 root cause D:
// stdout/exit code from the steward's stdout_preview keys are persisted onto the
// job record and surfaced via the run/job read path.
func TestDispatcher_OutputThreadedToJobRecord(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-output-1"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-out", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-out", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-out", "script-abc", runID, "job-out")))
	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond)

	require.NoError(t, cp.injectCompletionWithOutput(context.Background(), "device-1", "exec-out", 0,
		"CFG-70-02\n", ""))

	require.Eventually(t, func() bool {
		jobs, err := manager.ListRunJobs(context.Background(), runID)
		return err == nil && len(jobs) == 1 && jobs[0].Status == run.JobStatusCompleted
	}, 2*time.Second, 10*time.Millisecond)

	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "CFG-70-02\n", jobs[0].Output, "stdout must be persisted as Output")
	assert.Equal(t, 0, jobs[0].ExitCode)
}

// TestDispatcher_OutputExceedsControllerCeiling verifies Issue #1978 AC:
// when a completion event carries combined stdout+stderr exceeding the 4 MB controller
// ceiling, the dispatcher drops the output before storage so the job record has empty
// output rather than unbounded data. This is defense-in-depth against a compromised
// steward bypassing the steward-side 1 MB cap.
func TestDispatcher_OutputExceedsControllerCeiling(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-ceiling-1"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-ceiling", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-ceiling", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-ceiling", "script-ceiling", runID, "job-ceiling")))
	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond)

	// Inject an event with 5 MB of stdout — exceeds the 4 MB controller ceiling.
	fiveMBOutput := strings.Repeat("X", 5*1024*1024)
	oversizedEvent := &controlplaneTypes.Event{
		ID:        "evt-ceiling",
		Type:      controlplaneTypes.EventScriptCompleted,
		StewardID: "device-1",
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"execution_id": "exec-ceiling",
			"exit_code":    float64(0),
			"stdout":       fiveMBOutput,
			"stderr":       "",
			"duration_ms":  float64(100),
		},
	}
	require.NoError(t, cp.injectEvent(context.Background(), oversizedEvent))

	require.Eventually(t, func() bool {
		jobs, err := manager.ListRunJobs(context.Background(), runID)
		return err == nil && len(jobs) == 1 && jobs[0].Status == run.JobStatusCompleted
	}, 2*time.Second, 10*time.Millisecond, "job must reach terminal state despite ceiling enforcement")

	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Empty(t, jobs[0].Output,
		"output exceeding the 4 MB ceiling must be dropped — job record must have empty output")
}

// TestDispatcher_TTLReleasesWedgedDeviceLock verifies AC1 (Story #2468):
// a device lock held beyond the per-execution lock TTL (Timeout * graceMultiplier)
// is automatically released by the periodic sweep, and a second execution for the
// same device can then be dispatched.
//
// The dispatcher is configured with a short PollInterval so the sweep fires quickly.
// The queued execution uses a short Timeout so the lock TTL expires within the test
// window — no fake clock injection is needed.
func TestDispatcher_TTLReleasesWedgedDeviceLock(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)

	// shortTimeout drives a short lock TTL: lockTTL = shortTimeout * graceMultiplier.
	// With the default multiplier of 2, lockTTL = 200 ms. The sweep fires every
	// pollInterval (50 ms), so the lock is released within ~250 ms of being acquired.
	const shortTimeout = 100 * time.Millisecond
	const pollInterval = 50 * time.Millisecond

	d, err := New(&Config{
		Queue:        q,
		ControlPlane: cp,
		PollInterval: pollInterval,
		Logger:       logging.NewLogger("debug"),
	})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	// Queue exec-wedged and dispatch it. No completion event will ever arrive,
	// simulating a steward that silently disconnects mid-execution.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-wedge", &script.QueuedExecution{
		ExecutionID: "exec-wedged",
		ScriptID:    "script-wedge",
		ScriptRef:   "script-wedge",
		Shell:       script.ShellBash,
		Timeout:     shortTimeout,
	}))
	d.OnHeartbeat("device-wedge")
	require.Eventually(t, func() bool {
		return cp.sentCount() >= 1
	}, 2*time.Second, 10*time.Millisecond, "exec-wedged must be dispatched")

	// Queue exec-after WHILE the device lock is held by exec-wedged.
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-wedge", &script.QueuedExecution{
		ExecutionID: "exec-after-ttl",
		ScriptID:    "script-after",
		ScriptRef:   "script-after",
		Shell:       script.ShellBash,
		Timeout:     5 * time.Minute,
	}))

	// The TTL sweep fires on each poll tick. Once the lock TTL elapses, the sweep
	// releases the lock and the following dispatchAll sends a second command.
	require.Eventually(t, func() bool {
		return cp.sentCount() >= 2
	}, 3*time.Second, 20*time.Millisecond,
		"TTL sweep must release the wedged lock so a second command can be sent")
}

// TestDispatcher_ReleaseForCancelledExecution verifies that
// ReleaseDeviceForCancelledExecution releases the lock when executionID matches
// and returns false when it does not (race-safety against stale cancels).
func TestDispatcher_ReleaseForCancelledExecution(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)

	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	// Dispatch exec-A, acquiring the device lock for "device-x".
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-x", queuedExec("exec-A", "script-abc")))
	d.OnHeartbeat("device-x")
	require.Eventually(t, func() bool {
		return cp.sentCount() >= 1
	}, 2*time.Second, 10*time.Millisecond, "exec-A must be dispatched")

	// A cancel for a DIFFERENT executionID must not release the lock.
	released := d.ReleaseDeviceForCancelledExecution("device-x", "exec-B-stale")
	assert.False(t, released, "stale cancel must not release the lock held by exec-A")

	// Verify the lock is still held — exec-A has not completed.
	require.Never(t, func() bool {
		if !d.tryAcquireDevice("device-x") {
			return false
		}
		d.releaseDevice("device-x")
		return true
	}, 50*time.Millisecond, 5*time.Millisecond,
		"lock must still be held after stale cancel")

	// Cancel for the CORRECT executionID releases the lock immediately.
	released = d.ReleaseDeviceForCancelledExecution("device-x", "exec-A")
	assert.True(t, released, "cancel with matching executionID must release the lock")

	// Lock is now free — a new dispatch can proceed.
	require.Eventually(t, func() bool {
		if !d.tryAcquireDevice("device-x") {
			return false
		}
		d.releaseDevice("device-x")
		return true
	}, 500*time.Millisecond, 10*time.Millisecond,
		"lock must be free after correct-ID cancel")
}

// mustOpenMemDB opens an in-memory SQLite database closed via t.Cleanup.
func mustOpenMemDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err, "open in-memory sqlite")
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// ----------------------------------------------------------------------------
// Dispatcher hardening tests — Issue #2781
// ----------------------------------------------------------------------------

// testGrantManager is a minimal in-process GrantManager for dispatcher hardening
// tests. It records all CreateGrant calls so tests can assert on them.
type testGrantManager struct {
	mu     sync.Mutex
	grants []grantRecord
}

type grantRecord struct {
	deviceID    string
	tenantID    string
	executionID string
	scope       []string
}

func (g *testGrantManager) CreateGrant(deviceID, tenantID, executionID string, scope []string, ttl time.Duration, _ business.RunOrigin) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.grants = append(g.grants, grantRecord{deviceID: deviceID, tenantID: tenantID, executionID: executionID, scope: scope})
	return nil
}

func (g *testGrantManager) EndGrant(_, _ string) error { return nil }

func (g *testGrantManager) EndGrantAfterFailedSend(_, _ string) error { return nil }

func (g *testGrantManager) createdGrants() []grantRecord {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]grantRecord, len(g.grants))
	copy(out, g.grants)
	return out
}

// minimalPrepared returns a PreparedExecution with empty content suitable for
// sendScriptCommand unit tests. Size and shell are valid; script content is a one-byte
// no-op so the content-size guard does not fire.
func minimalPrepared() *script.PreparedExecution {
	return &script.PreparedExecution{
		ExecutionID:   "exec-harden-1",
		ScriptContent: "#",
		Shell:         script.ShellBash,
	}
}

// scopedPrepared is minimalPrepared with the API scope prepare decided at this
// dispatch: only a decided scope becomes a relay grant.
func scopedPrepared(scope ...string) *script.PreparedExecution {
	p := minimalPrepared()
	p.APIScope, p.APIScopeDecided = scope, true
	return p
}

// newHardenDispatcher creates a Dispatcher wired to a real (non-nil) grant manager
// so the tenant_id validation path in sendScriptCommand is exercised.
func newHardenDispatcher(t *testing.T, gm GrantManager) *Dispatcher {
	t.Helper()
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d, err := New(&Config{
		Queue:        q,
		ControlPlane: cp,
		PollInterval: 24 * time.Hour,
		Logger:       logging.NewLogger("debug"),
	})
	require.NoError(t, err)
	d.SetGrantManager(gm)
	return d
}

// TestDispatcher_Harden_MissingTenantID_FailsClosed verifies Issue #2781's
// dispatcher hardening: when a script's Metadata has required_api_scope set but
// tenant_id is absent, sendScriptCommand must return an explicit error rather than
// silently calling CreateGrant with tenantID="".
func TestDispatcher_Harden_MissingTenantID_FailsClosed(t *testing.T) {
	gm := &testGrantManager{}
	d := newHardenDispatcher(t, gm)

	exec := &script.QueuedExecution{
		ExecutionID: "exec-harden-missing",
		ScriptID:    "s1",
		ScriptRef:   "s1",
		Shell:       script.ShellBash,
		Timeout:     5 * time.Minute,
		Metadata: map[string]interface{}{
			"required_api_scope": []interface{}{"steward:read-scripts"},
			// tenant_id intentionally absent
		},
	}

	err := sendHoldingSlot(context.Background(), d, "device-1", exec, scopedPrepared("steward:read-scripts"), false)
	require.Error(t, err, "sendScriptCommand must fail when tenant_id is missing from script metadata")
	assert.Contains(t, err.Error(), "missing or invalid tenant_id")
	assert.Empty(t, gm.createdGrants(), "CreateGrant must not be called when tenant_id is missing")
}

// TestDispatcher_Harden_WrongTypeTenantID_FailsClosed verifies that a non-string
// tenant_id in script metadata is treated identically to a missing one — fail
// closed, never silently create an unscoped grant.
func TestDispatcher_Harden_WrongTypeTenantID_FailsClosed(t *testing.T) {
	gm := &testGrantManager{}
	d := newHardenDispatcher(t, gm)

	exec := &script.QueuedExecution{
		ExecutionID: "exec-harden-wrongtype",
		ScriptID:    "s1",
		ScriptRef:   "s1",
		Shell:       script.ShellBash,
		Timeout:     5 * time.Minute,
		Metadata: map[string]interface{}{
			"required_api_scope": []interface{}{"steward:read-scripts"},
			"tenant_id":          42, // int, not string
		},
	}

	err := sendHoldingSlot(context.Background(), d, "device-1", exec, scopedPrepared("steward:read-scripts"), false)
	require.Error(t, err, "sendScriptCommand must fail when tenant_id has wrong type")
	assert.Contains(t, err.Error(), "missing or invalid tenant_id")
	assert.Empty(t, gm.createdGrants(), "CreateGrant must not be called for wrong-typed tenant_id")
}

// TestDispatcher_Harden_ValidTenantID_CreatesGrant verifies the positive path:
// when tenant_id is a valid non-empty string, CreateGrant is called with exactly
// that tenantID, and sendScriptCommand succeeds.
func TestDispatcher_Harden_ValidTenantID_CreatesGrant(t *testing.T) {
	gm := &testGrantManager{}
	d := newHardenDispatcher(t, gm)

	exec := &script.QueuedExecution{
		ExecutionID: "exec-harden-valid",
		ScriptID:    "s1",
		ScriptRef:   "s1",
		Shell:       script.ShellBash,
		Timeout:     5 * time.Minute,
		Metadata: map[string]interface{}{
			"required_api_scope": []interface{}{"steward:read-scripts"},
			"tenant_id":          "root/tenant-a",
		},
	}

	// sendScriptCommand sends only the device's dispatched entry.
	require.NoError(t, d.queue.QueueStepExecution(script.NewStepCapability(), "device-1", exec))
	_, err := d.queue.DequeueForDevice("device-1")
	require.NoError(t, err)

	err = sendHoldingSlot(context.Background(), d, "device-1", exec, scopedPrepared("steward:read-scripts"), false)
	require.NoError(t, err, "sendScriptCommand must succeed with a valid tenant_id")
	grants := gm.createdGrants()
	require.Len(t, grants, 1)
	assert.Equal(t, "root/tenant-a", grants[0].tenantID)
	assert.Equal(t, "device-1", grants[0].deviceID)
	assert.Equal(t, "exec-harden-valid", grants[0].executionID)
}

// TestDispatcher_New_ValidationErrors verifies that New rejects nil config fields.
func TestDispatcher_New_ValidationErrors(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	logger := logging.NewLogger("debug")

	tests := []struct {
		name string
		cfg  *Config
	}{
		{"nil queue", &Config{ControlPlane: cp, Logger: logger}},
		{"nil control plane", &Config{Queue: q, Logger: logger}},
		{"nil logger", &Config{Queue: q, ControlPlane: cp}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, err := New(tc.cfg)
			assert.Error(t, err, "New should reject %s", tc.name)
			assert.Nil(t, d)
		})
	}
}

// TestDispatcherSkipsStewardsNotConnectedLocally guards Issue #4528: with a
// cluster-shared queue every node sees every device's work, so a node must only
// dispatch to stewards whose session it holds — the node that also receives the
// result.
func TestDispatcherSkipsStewardsNotConnectedLocally(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d, err := New(&Config{
		Queue:              q,
		ControlPlane:       cp,
		PollInterval:       24 * time.Hour,
		IsLocallyConnected: func(stewardID string) bool { return stewardID == "local-steward" },
		Logger:             logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "remote-steward", queuedExec("exec-remote", "script-r")))
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "local-steward", queuedExec("exec-local", "script-l")))

	d.dispatchForDevice(context.Background(), "remote-steward")
	d.dispatchForDevice(context.Background(), "local-steward")

	cp.mu.Lock()
	defer cp.mu.Unlock()
	require.Len(t, cp.sent, 1, "only the locally connected steward is dispatched")
	assert.Equal(t, "local-steward", cp.sent[0].Command.StewardID)
	remaining := q.PeekForDevice("remote-steward")
	require.Len(t, remaining, 1)
	assert.Equal(t, script.QueueStateQueued, remaining[0].State, "the remote steward's work stays queued for the node that holds it")
}

// TestMetaIntReadsJSONRoundTrippedNumbers guards Issue #4528: a durable queue
// returns metadata through JSON, where numbers decode as float64. Reading only
// int would reset retry_count on every attempt.
func TestMetaIntReadsJSONRoundTrippedNumbers(t *testing.T) {
	assert.Equal(t, 2, metaInt(2))
	assert.Equal(t, 2, metaInt(float64(2)))
	assert.Equal(t, 2, metaInt(int64(2)))
	assert.Equal(t, 2, metaInt(json.Number("2")))
	assert.Equal(t, 0, metaInt(nil))
	assert.Equal(t, 0, metaInt("2"))
}

// staticTermSource returns a fixed fencing term (same shape as the command
// publisher's test term source).
type staticTermSource struct{ term uint64 }

func (s staticTermSource) GetTerm() uint64 { return s.term }

// TestDispatcherStampsFencingTerm guards Issue #4510: in cluster mode every
// steward has a fence ratchet set by the command publisher's stamped commands,
// and it rejects term 0. execute_script must carry the same fencing term, or no
// ad-hoc script can ever run in a cluster.
func TestDispatcherStampsFencingTerm(t *testing.T) {
	const term = uint64(1)<<32 + 7
	controlPlane := &testControlPlane{}
	dispatcher, err := New(&Config{
		Queue:        newTestQueue(t, nil),
		ControlPlane: controlPlane,
		Signer:       testCommandSigner{},
		TermSource:   staticTermSource{term: term},
		Logger:       logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	execution := &script.QueuedExecution{ExecutionID: "exec-term", Shell: script.ShellBash}
	prepared := &script.PreparedExecution{ScriptContent: "hostname"}
	require.NoError(t, sendHoldingSlot(context.Background(), dispatcher, "steward-1", execution, prepared, false))

	require.Len(t, controlPlane.sent, 1)
	assert.Equal(t, term, controlPlane.sent[0].Command.Term, "execute_script must carry the fencing term")
}

// TestDispatcherWithoutTermSourceSendsZero keeps single-server behaviour: with no
// term source the command carries term 0, which an unratcheted steward accepts.
func TestDispatcherWithoutTermSourceSendsZero(t *testing.T) {
	controlPlane := &testControlPlane{}
	dispatcher := newTestDispatcher(t, newTestQueue(t, nil), controlPlane)

	execution := &script.QueuedExecution{ExecutionID: "exec-noterm", Shell: script.ShellBash}
	prepared := &script.PreparedExecution{ScriptContent: "hostname"}
	require.NoError(t, sendHoldingSlot(context.Background(), dispatcher, "steward-1", execution, prepared, false))

	require.Len(t, controlPlane.sent, 1)
	assert.Zero(t, controlPlane.sent[0].Command.Term)
}

// ----------------------------------------------------------------------------
// Steward actions — Issue #4625
// ----------------------------------------------------------------------------

// recordingActionAudit is a real ActionAuditSink that keeps what it is given.
type recordingActionAudit struct {
	mu        sync.Mutex
	jobs      []ExpiredActionJob
	completed []ExpiredActionJob
	late      []LateResultIgnored
}

func (a *recordingActionAudit) RecordLateResultIgnored(_ context.Context, late LateResultIgnored) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.late = append(a.late, late)
}

func (a *recordingActionAudit) lateResults() []LateResultIgnored {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]LateResultIgnored(nil), a.late...)
}

func (a *recordingActionAudit) RecordActionExpired(_ context.Context, job ExpiredActionJob) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.jobs = append(a.jobs, job)
}

func (a *recordingActionAudit) recorded() []ExpiredActionJob {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]ExpiredActionJob(nil), a.jobs...)
}

type actionHarness struct {
	cp      *testControlPlane
	q       *script.ExecutionQueue
	store   *run.RunStoreSQL
	manager *run.Manager
	d       *Dispatcher
	audit   *recordingActionAudit
}

const testActionTerm = uint64(1)<<32 + 9

// newActionHarness wires a dispatcher, a run manager over a single-connection
// sqlite store, a real queue and a recording audit sink.
func newActionHarness(t *testing.T, opts ...func(*Config)) *actionHarness {
	t.Helper()
	db := mustOpenMemDB(t)
	db.SetMaxOpenConns(1) // an in-memory sqlite database is per connection
	store := run.NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))

	q := script.NewExecutionQueue(script.NewExecutionMonitor(), time.Hour, nil, nil, time.Hour)
	t.Cleanup(q.Stop)

	cp := &testControlPlane{}
	cfg := &Config{
		Queue:        q,
		ControlPlane: cp,
		Signer:       testCommandSigner{},
		TermSource:   staticTermSource{term: testActionTerm},
		PollInterval: 24 * time.Hour,
		Logger:       logging.NewNoopLogger(),
	}
	for _, opt := range opts {
		opt(cfg)
	}
	d, err := New(cfg)
	require.NoError(t, err)
	manager := run.NewManager(store, q)
	manager.SetDeviceLockReleaser(d)
	d.SetRunCompletionSink(manager)
	audit := &recordingActionAudit{}
	d.SetActionAuditSink(audit)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	return &actionHarness{cp: cp, q: q, store: store, manager: manager, d: d, audit: audit}
}

var (
	x509ActionProof = &run.CommandSignature{
		Algorithm: "ecdsa-sha256",
		Value:     "c2lnbmF0dXJlLXZhbHVl+/==",
		PublicKey: "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n",
	}
	webAuthnActionProof = &run.CommandSignature{
		WebAuthnAuthenticatorData: "YXV0aC1kYXRh",
		WebAuthnClientDataJSON:    "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0",
		WebAuthnSignature:         "d2ViYXV0aG4tc2ln",
		WebAuthnCredentialID:      "Y3JlZC1pZA",
		WebAuthnManifest:          `{"manifest":{"k":"v \u00e9 \"quoted\""},"signature":"x"}`,
	}
)

// enqueueAction creates a steward-action run for one device through the real
// constructor and returns the run and its only job.
func (h *actionHarness) enqueueAction(t *testing.T, device, verb string, proof *run.CommandSignature) (string, *run.JobRecord) {
	t.Helper()
	runID, err := run.SynthesizeActionRunForDevices(context.Background(), h.manager, h.q,
		[]fleet.StewardResult{{ID: device, TenantID: "tenant-a"}}, "tenant-a", "admin", fleet.Filter{},
		script.StewardActionSpec{Verb: verb, TargetKind: "service", TargetName: "spooler", Parameters: map[string]string{}},
		proof, []string{device, "steward-other"}, "nonce-"+verb+"-"+device, time.Now().Add(time.Minute))
	require.NoError(t, err)
	return runID, h.onlyJob(t, runID)
}

func (h *actionHarness) onlyJob(t *testing.T, runID string) *run.JobRecord {
	t.Helper()
	jobs, err := h.manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	return jobs[0]
}

func (h *actionHarness) lockHeld(device string) bool {
	h.d.lockMetaMu.Lock()
	defer h.d.lockMetaMu.Unlock()
	_, held := h.d.lockMetaMap[device]
	return held
}

// requireLockReleased waits for the device slot to be free. A completion event
// releases the slot and then starts an asynchronous dispatch for the device's next
// entry, which holds the slot briefly while it finds the queue empty, so a single
// immediate read can land inside that window.
func (h *actionHarness) requireLockReleased(t *testing.T, device, msg string) {
	t.Helper()
	require.Eventually(t, func() bool { return !h.lockHeld(device) }, 2*time.Second, 5*time.Millisecond, msg)
}

func (h *actionHarness) completeAction(t *testing.T, device, executionID string, details map[string]interface{}) {
	t.Helper()
	details["execution_id"] = executionID
	require.NoError(t, h.cp.injectEvent(context.Background(), &controlplaneTypes.Event{
		ID: "evt-" + executionID, Type: controlplaneTypes.EventScriptCompleted,
		StewardID: device, Timestamp: time.Now(), Details: details,
	}))
}

// TestDispatcher_StewardAction_SendsSignedStewardActionWithEnvelopeIntact covers
// the x509 and WebAuthn envelopes: the sent command is steward_action (not
// execute_script), carries the controller's signature and fencing term, forwards
// the stored operator envelope byte for byte, and never prepares a script.
func TestDispatcher_StewardAction_SendsSignedStewardActionWithEnvelopeIntact(t *testing.T) {
	for name, proof := range map[string]*run.CommandSignature{"x509": x509ActionProof, "webauthn": webAuthnActionProof} {
		t.Run(name, func(t *testing.T) {
			h := newActionHarness(t)
			const device = "steward-act-1"
			runID, job := h.enqueueAction(t, device, "service.restart", proof)

			// An action entry is never prepared as a script; the stored entry is the action.
			var stored *script.QueuedExecution
			for _, qe := range h.q.PeekForDevice(device) {
				stored = qe
			}
			require.NotNil(t, stored)
			require.Equal(t, script.QueueKindStewardAction, stored.Kind)

			h.d.OnHeartbeat(device)
			require.Eventually(t, func() bool { return h.cp.sentCount() == 1 }, 2*time.Second, 10*time.Millisecond)

			sent := h.cp.lastSent()
			require.NotNil(t, sent)
			assert.Equal(t, controlplaneTypes.CommandStewardAction, sent.Command.Type)
			assert.Equal(t, device, sent.Command.StewardID)
			assert.Equal(t, testActionTerm, sent.Command.Term, "the fencing term is stamped")
			require.NotNil(t, sent.Signature, "the outer command is signed by the controller signer")
			assert.Equal(t, "controller-envelope-signature", sent.Signature.Signature)

			p := sent.Command.Params
			assert.Equal(t, job.ExecutionID, p["execution_id"])
			assert.Equal(t, "service.restart", p["verb"])
			assert.Equal(t, map[string]string{"kind": "service", "name": "spooler"}, p["target"])
			assert.Equal(t, map[string]string{}, p["parameters"])
			assert.NotContains(t, p, "script_content")
			assert.NotContains(t, p, "shell")
			assert.NotContains(t, p, "environment")

			// The stored envelope equals the params the steward receives.
			for key, want := range stored.Metadata {
				switch key {
				case "workflow_run_id", "job_id", "tenant_id", "created_by", script.MetaOperatorPrincipal:
					assert.NotContains(t, p, key, "run linkage is not forwarded to the steward")
				case "targets":
					assert.Equal(t, []string{device, "steward-other"}, p["targets"])
				default:
					assert.Equal(t, want, p[key], "envelope field %s is forwarded byte for byte", key)
				}
			}
			if proof.WebAuthnManifest != "" {
				assert.Equal(t, proof.WebAuthnManifest, p["webauthn_manifest"])
				assert.NotContains(t, p, "signature_value")
			} else {
				assert.Equal(t, proof.Value, p["signature_value"])
				assert.Equal(t, proof.PublicKey, p["signature_public_key"])
				assert.NotContains(t, p, "webauthn_signature")
			}

			got := h.onlyJob(t, runID)
			assert.Equal(t, run.JobStatusDispatched, got.Status)
			require.NotNil(t, got.DispatchedAt)
			assert.True(t, h.lockHeld(device), "the device slot is held until the steward reports")
		})
	}
}

func TestDispatcher_StewardAction_PrepareExecutionIsNeverCalled(t *testing.T) {
	// The action entry carries a pin, and the harness queue has no script library:
	// PrepareExecutionForDevice on this entry fails with ErrPinMismatch (checked
	// first, on the same real queue). The action is still sent, so the dispatcher
	// never prepared it.
	h := newActionHarness(t)
	const device = "steward-noprepare"
	entry := (&script.QueuedExecution{
		ExecutionID: "exec-noprepare", Kind: script.QueueKindStewardAction,
		Action: &script.StewardActionSpec{Verb: "service.start", TargetKind: "service", TargetName: "x"},
		Metadata: map[string]interface{}{
			"signature_algorithm": "a", "signature_value": "v", "signature_public_key": "k",
		},
	}).WithPin("tenant-a", "1.0.0", "unresolvable-approval-hash")
	require.NoError(t, h.q.QueueStepExecution(script.NewStepCapability(), device, entry))
	stored := h.q.PeekForDevice(device)
	require.Len(t, stored, 1)
	_, prepErr := h.q.PrepareExecutionForDevice(context.Background(), device, "tenant-a", stored[0])
	require.ErrorIs(t, prepErr, script.ErrPinMismatch, "a prepare call on this entry fails")

	h.d.dispatchForDevice(context.Background(), device)
	require.Equal(t, 1, h.cp.sentCount(), "the action is sent: it was not prepared")
	assert.Equal(t, controlplaneTypes.CommandStewardAction, h.cp.lastSent().Command.Type)
}

func TestDispatcher_StewardAction_WithoutProofIsNeverSentAndJobFails(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-noproof"
	now := time.Now().UTC()
	require.NoError(t, h.store.CreateRun(&run.RunRecord{
		RunID: "run-noproof", TenantID: "tenant-a", CreatedAt: now, Status: run.RunStatusRunning, JobCount: 1,
		Kind: run.RunKindStewardAction, ActionJSON: []byte(`{"verb":"service.stop","target_kind":"service","target_name":"x"}`),
	}))
	require.NoError(t, h.store.CreateJob(&run.JobRecord{
		JobID: "job-noproof", RunID: "run-noproof", DeviceID: device, ExecutionID: "exec-noproof",
		Status: run.JobStatusPending, CreatedAt: now,
	}))
	// A partial credential (no public key) is not a proof either.
	require.NoError(t, h.q.QueueStepExecution(script.NewStepCapability(), device, &script.QueuedExecution{
		ExecutionID: "exec-noproof", Kind: script.QueueKindStewardAction,
		Action: &script.StewardActionSpec{Verb: "service.stop", TargetKind: "service", TargetName: "x"},
		Metadata: map[string]interface{}{
			"workflow_run_id": "run-noproof", "job_id": "job-noproof",
			"signature_algorithm": "ecdsa-sha256", "signature_value": "v",
			"nonce": "n", "expires_at": now.Add(time.Minute).Format(time.RFC3339), "targets": []string{device},
		},
	}))

	h.d.dispatchForDevice(context.Background(), device)

	assert.Zero(t, h.cp.sentCount(), "an action without an operator proof is never sent")
	job := h.onlyJob(t, "run-noproof")
	assert.Equal(t, run.JobStatusFailed, job.Status)
	assert.Equal(t, run.ResultCodeFailed, job.ResultCode)
	assert.Empty(t, h.q.PeekForDevice(device), "the queue entry is closed, not left to be re-dispatched")
	assert.False(t, h.lockHeld(device), "the device slot is released")
}

func TestDispatcher_StewardAction_SendFailureFailsJob(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-sendfail"
	runID, _ := h.enqueueAction(t, device, "service.stop", x509ActionProof)
	h.cp.setSendErr(errors.New("steward session dropped"))

	h.d.dispatchForDevice(context.Background(), device)

	job := h.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusFailed, job.Status, "an action that could not be delivered is not left dispatched")
	assert.Equal(t, run.ResultCodeFailed, job.ResultCode)
	assert.False(t, h.lockHeld(device))
}

func TestDispatcher_StewardAction_NeverResentOnceDispatched(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-resend"
	_, _ = h.enqueueAction(t, device, "service.stop", x509ActionProof)
	h.d.dispatchForDevice(context.Background(), device)
	require.Equal(t, 1, h.cp.sentCount())

	// The slot is freed (e.g. the controller restarted) and the entry comes back
	// from the queue as dispatched-but-unacknowledged.
	h.d.releaseDevice(device)
	h.d.dispatchForDevice(context.Background(), device)
	assert.Equal(t, 1, h.cp.sentCount(), "an action already sent is never sent twice")
	assert.False(t, h.lockHeld(device))
	assert.Len(t, h.q.PeekForDevice(device), 1, "the entry is kept so a late result can still be linked")
}

func TestDispatcher_StewardAction_ClosedJobIsNeverSent(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-closed"
	runID, job := h.enqueueAction(t, device, "service.stop", x509ActionProof)

	// The sweep closed the job but its queue entry was not cancelled (e.g. the
	// closing node crashed in between): the dispatcher's claim must still refuse.
	changed, err := h.store.ExpireJobIfStatus(job.JobID, run.JobStatusPending, run.ResultCodeExpired, "", time.Now())
	require.NoError(t, err)
	require.True(t, changed)

	h.d.dispatchForDevice(context.Background(), device)

	assert.Zero(t, h.cp.sentCount())
	assert.Equal(t, run.JobStatusExpired, h.onlyJob(t, runID).Status)
	assert.Empty(t, h.q.PeekForDevice(device))
}

func TestDispatcher_StewardAction_CompletionRecordsResultCode(t *testing.T) {
	cases := []struct {
		name       string
		details    map[string]interface{}
		wantCode   string
		wantStatus run.JobStatus
		wantRun    run.RunStatus
	}{
		{"ok", map[string]interface{}{"result_code": "ok", "exit_code": float64(0)}, "ok", run.JobStatusCompleted, run.RunStatusCompleted},
		{"self_protect", map[string]interface{}{"result_code": "self_protect", "exit_code": float64(1)}, "self_protect", run.JobStatusFailed, run.RunStatusFailed},
		{"process_changed", map[string]interface{}{"result_code": "process_changed", "exit_code": float64(1)}, "process_changed", run.JobStatusFailed, run.RunStatusFailed},
		{"unsupported", map[string]interface{}{"result_code": "unsupported", "exit_code": float64(1)}, "unsupported", run.JobStatusFailed, run.RunStatusFailed},
		{"no code, zero exit", map[string]interface{}{"exit_code": float64(0)}, "ok", run.JobStatusCompleted, run.RunStatusCompleted},
		{"no code, non-zero exit", map[string]interface{}{"exit_code": float64(1)}, "failed", run.JobStatusFailed, run.RunStatusFailed},
		{"unknown code is bounded", map[string]interface{}{"result_code": "<script>alert(1)</script>", "exit_code": float64(0)}, "failed", run.JobStatusFailed, run.RunStatusFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newActionHarness(t)
			const device = "steward-complete"
			runID, job := h.enqueueAction(t, device, "service.stop", x509ActionProof)
			h.d.dispatchForDevice(context.Background(), device)
			require.Equal(t, 1, h.cp.sentCount())

			h.completeAction(t, device, job.ExecutionID, tc.details)

			got := h.onlyJob(t, runID)
			assert.Equal(t, tc.wantCode, got.ResultCode)
			assert.Equal(t, tc.wantStatus, got.Status)
			r, err := h.manager.GetRun(context.Background(), runID)
			require.NoError(t, err)
			assert.Equal(t, tc.wantRun, r.Status)
			h.requireLockReleased(t, device, "completion releases the device slot")
			assert.Empty(t, h.q.PeekForDevice(device), "the queue entry is acknowledged")
		})
	}
}

func TestDispatcher_StewardAction_CommandFailedRecordsFailed(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-cmdfail"
	runID, job := h.enqueueAction(t, device, "service.stop", x509ActionProof)
	h.d.dispatchForDevice(context.Background(), device)

	require.NoError(t, h.cp.injectCommandFailed(context.Background(), device, job.ExecutionID, "envelope rejected"))

	got := h.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusFailed, got.Status)
	assert.Equal(t, run.ResultCodeFailed, got.ResultCode)
}

func TestDispatcher_StewardAction_PendingPastTTLIsExpiredNotRunAndAudited(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-expire"
	runID, job := h.enqueueAction(t, device, "service.stop", x509ActionProof)

	// Past the entry's TTL nothing has delivered it.
	h.d.sweepActionJobsAt(context.Background(), time.Now().Add(script.StewardActionTTL+time.Second))
	h.d.dispatchForDevice(context.Background(), device)

	assert.Zero(t, h.cp.sentCount(), "an action past its TTL is never dispatched")
	got := h.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusExpired, got.Status)
	assert.Equal(t, run.ResultCodeExpired, got.ResultCode)
	r, err := h.manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, run.RunStatusFailed, r.Status, "a run whose only job expired is not left running")

	audited := h.audit.recorded()
	require.Len(t, audited, 1)
	assert.Equal(t, "expired", audited[0].ResultCode)
	assert.Equal(t, "expired, not run", audited[0].Detail)
	assert.Equal(t, job.JobID, audited[0].JobID)
	assert.Equal(t, runID, audited[0].RunID)
	assert.Equal(t, device, audited[0].DeviceID)
	assert.Equal(t, "tenant-a", audited[0].TenantID)
	assert.Equal(t, "admin", audited[0].CreatedBy)
	assert.Equal(t, "service.stop", audited[0].Action.Verb)
	assert.Equal(t, "spooler", audited[0].Action.TargetName)

	h.d.sweepActionJobsAt(context.Background(), time.Now().Add(time.Hour))
	assert.Len(t, h.audit.recorded(), 1, "an already-closed job is not audited again")
}

func TestDispatcher_StewardAction_FreshActionIsNotExpired(t *testing.T) {
	h := newActionHarness(t)
	_, job := h.enqueueAction(t, "steward-fresh", "service.stop", x509ActionProof)
	h.d.sweepActionJobsAt(context.Background(), time.Now())
	assert.Empty(t, h.audit.recorded())
	assert.Equal(t, run.JobStatusPending, h.onlyJob(t, job.RunID).Status)
}

func TestDispatcher_StewardAction_DispatchedNeverReportedEndsNoResultAndReleasesLock(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-noresult"
	runID, job := h.enqueueAction(t, device, "service.restart", x509ActionProof)
	h.d.dispatchForDevice(context.Background(), device)
	require.Equal(t, 1, h.cp.sentCount())

	// The device slot lives exactly as long as the action's timeout.
	h.d.lockMetaMu.Lock()
	assert.Equal(t, script.StewardActionTimeout, h.d.lockMetaMap[device].lockTTL)
	h.d.lockMetaMu.Unlock()

	// Inside the bound nothing is closed.
	h.d.sweepActionJobsAt(context.Background(), time.Now().Add(script.StewardActionTimeout-10*time.Second))
	assert.Empty(t, h.audit.recorded())
	assert.Equal(t, run.JobStatusDispatched, h.onlyJob(t, runID).Status)

	// Past the bound it ends no_result and is audited.
	h.d.sweepActionJobsAt(context.Background(), time.Now().Add(script.StewardActionTimeout+time.Second))
	got := h.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusNoResult, got.Status)
	assert.Equal(t, run.ResultCodeNoResult, got.ResultCode)
	audited := h.audit.recorded()
	require.Len(t, audited, 1)
	assert.Equal(t, "no_result", audited[0].ResultCode)
	assert.Equal(t, "sent, no result reported", audited[0].Detail)
	assert.Equal(t, job.ExecutionID, audited[0].ExecutionID)
	assert.Empty(t, h.q.PeekForDevice(device), "the entry is cancelled so the action cannot be re-dispatched")
	assert.False(t, h.lockHeld(device), "the closing sweep frees the device slot on this node")
}

func TestDispatcher_StewardAction_LockSweepReleasesAfterTimeoutBound(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-lockbound"
	_, _ = h.enqueueAction(t, device, "service.stop", x509ActionProof)
	h.d.dispatchForDevice(context.Background(), device)
	require.True(t, h.lockHeld(device))

	h.d.sweepExpiredLocks()
	assert.True(t, h.lockHeld(device), "the slot is held inside the bound")

	h.d.lockMetaMu.Lock()
	meta := h.d.lockMetaMap[device]
	meta.acquiredAt = time.Now().Add(-script.StewardActionTimeout - time.Second)
	h.d.lockMetaMap[device] = meta
	h.d.lockMetaMu.Unlock()
	h.d.sweepExpiredLocks()
	assert.False(t, h.lockHeld(device), "the slot is released once the 60 s bound has passed — not the 2x script grace")

	// The unreported action ends no_result (and leaves the queue), then the
	// released device takes the next action.
	h.d.sweepActionJobsAt(context.Background(), time.Now().Add(script.StewardActionTimeout+time.Second))
	_, _ = h.enqueueAction(t, device, "service.start", x509ActionProof)
	h.d.dispatchForDevice(context.Background(), device)
	assert.Equal(t, 2, h.cp.sentCount())
}

func TestDispatcher_StewardAction_ConcurrentSweepsAuditOnce(t *testing.T) {
	h := newActionHarness(t)
	runID, _ := h.enqueueAction(t, "steward-race", "service.stop", x509ActionProof)
	at := time.Now().Add(script.StewardActionTTL + time.Second)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.d.sweepActionJobsAt(context.Background(), at)
		}()
	}
	wg.Wait()

	assert.Len(t, h.audit.recorded(), 1, "exactly one audit event")
	assert.Equal(t, run.JobStatusExpired, h.onlyJob(t, runID).Status, "exactly one terminal status")
}

// TestDispatcher_ScriptEntriesAreUntouchedByActionSweep guards script behaviour:
// an old pending script job is never closed by the action sweep.
func TestDispatcher_ScriptEntriesAreUntouchedByActionSweep(t *testing.T) {
	h := newActionHarness(t)
	now := time.Now().UTC().Add(-time.Hour)
	require.NoError(t, h.store.CreateRun(&run.RunRecord{RunID: "run-script-old", TenantID: "t", CreatedAt: now, Status: run.RunStatusRunning, JobCount: 1}))
	require.NoError(t, h.store.CreateJob(&run.JobRecord{JobID: "job-script-old", RunID: "run-script-old", DeviceID: "d", Status: run.JobStatusPending, CreatedAt: now}))

	h.d.sweepActionJobsAt(context.Background(), time.Now())

	assert.Empty(t, h.audit.recorded())
	jobs, err := h.manager.ListRunJobs(context.Background(), "run-script-old")
	require.NoError(t, err)
	assert.Equal(t, run.JobStatusPending, jobs[0].Status)
}

// RecordActionCompleted keeps what it is given.
func (a *recordingActionAudit) RecordActionCompleted(_ context.Context, job ExpiredActionJob) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.completed = append(a.completed, job)
}

func (a *recordingActionAudit) completions() []ExpiredActionJob {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]ExpiredActionJob(nil), a.completed...)
}

func TestDispatcher_StewardAction_CompletionIsAuditedWithOperatorAndBoundedCode(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-audit-complete"
	runID, job := h.enqueueAction(t, device, "service.stop", x509ActionProof)
	h.d.dispatchForDevice(context.Background(), device)

	h.completeAction(t, device, job.ExecutionID, map[string]interface{}{"result_code": "<script>x</script>", "exit_code": float64(1)})

	got := h.audit.completions()
	require.Len(t, got, 1)
	assert.Equal(t, runID, got[0].RunID)
	assert.Equal(t, job.JobID, got[0].JobID)
	assert.Equal(t, device, got[0].DeviceID)
	assert.Equal(t, "tenant-a", got[0].TenantID)
	assert.Equal(t, "admin", got[0].CreatedBy, "the operator who issued the action is the audited actor")
	assert.Equal(t, "service.stop", got[0].Action.Verb)
	assert.Equal(t, "failed", got[0].ResultCode, "a steward cannot write arbitrary text into the audit log")
	assert.Empty(t, h.audit.recorded(), "a reported result is not an expiry")
}

// verbatimLogger records each Error call as one record with message and
// key/value pairs written verbatim (no quoting), so a raw control character in
// a value splits the record across lines. Unrelated levels are discarded.
type verbatimLogger struct {
	logging.Logger
	mu      sync.Mutex
	records []string
}

func (l *verbatimLogger) Error(msg string, kv ...interface{}) {
	var sb strings.Builder
	sb.WriteString("msg=" + msg)
	for i := 0; i+1 < len(kv); i += 2 {
		fmt.Fprintf(&sb, " %v=%v", kv[i], kv[i+1])
	}
	l.mu.Lock()
	l.records = append(l.records, sb.String())
	l.mu.Unlock()
}

func (l *verbatimLogger) find(prefix string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.records {
		if strings.HasPrefix(r, "msg="+prefix) {
			return r, true
		}
	}
	return "", false
}

// TestDispatcher_AckFailureLogNeutralizesControlCharacters verifies that a
// steward-supplied execution_id containing a newline cannot split the
// "Failed to acknowledge completion" log record (Issue #5079).
func TestDispatcher_AckFailureLogNeutralizesControlCharacters(t *testing.T) {
	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	vl := &verbatimLogger{Logger: logging.NewNoopLogger()}
	d, err := New(&Config{
		Queue:        q,
		ControlPlane: cp,
		PollInterval: 24 * time.Hour,
		Logger:       vl,
	})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", "exec\nforged=1", 0))

	rec, ok := vl.find("Failed to acknowledge completion")
	require.True(t, ok, "ack failure must be logged")
	assert.NotContains(t, rec, "\n")
	assert.NotContains(t, rec, "\r")
	assert.Len(t, strings.Split(rec, "\n"), 1)
}

// bytesRecordingSigner captures the exact bytes it is asked to sign.
type bytesRecordingSigner struct {
	testCommandSigner
	signed *[][]byte
}

func (s bytesRecordingSigner) Sign(b []byte) (*configsignature.ConfigSignature, error) {
	*s.signed = append(*s.signed, append([]byte(nil), b...))
	return s.testCommandSigner.Sign(b)
}

// TestDispatcher_SignsEveryCommandOverV2 proves AC 4 for the
// dispatcher: every steward gets a command signed over the term-covering payload
// (#5285).
func TestDispatcher_SignsEveryCommandOverV2(t *testing.T) {
	var signed [][]byte
	controlPlane := &testControlPlane{}
	d, err := New(&Config{
		Queue:        newTestQueue(t, nil),
		ControlPlane: controlPlane,
		Signer:       bytesRecordingSigner{signed: &signed},
		TermSource:   fixedTermSource(11),
		Logger:       logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	prepared := &script.PreparedExecution{ScriptContent: "hostname"}
	for _, steward := range []string{"steward-a", "steward-b"} {
		exec := &script.QueuedExecution{ExecutionID: "exec-" + steward, Shell: script.ShellBash}
		require.NoError(t, sendHoldingSlot(context.Background(), d, steward, exec, prepared, false))
	}

	require.Len(t, controlPlane.sent, 2)
	require.Len(t, signed, 2)
	for i := range controlPlane.sent {
		cmd := controlPlane.sent[i].Command
		expected, err := controlplaneTypes.CommandSigningBytesVersion(&cmd,
			controlplaneTypes.InterfaceParamsToStringMap(cmd.Params), controlplaneTypes.SigningPayloadV2)
		require.NoError(t, err)
		assert.Equal(t, string(expected), string(signed[i]), "steward %s", cmd.StewardID)
	}
	assert.Equal(t, controlplaneTypes.SigningPayloadV2, controlPlane.sent[0].Command.SigningPayloadVersion)
	assert.Equal(t, controlplaneTypes.SigningPayloadV2, controlPlane.sent[1].Command.SigningPayloadVersion)
	assert.Equal(t, uint64(11), controlPlane.sent[0].Command.Term)
}

type fixedTermSource uint64

func (f fixedTermSource) GetTerm() uint64 { return uint64(f) }

// TestDispatcher_LateResultForCancelledJobIsIgnored: a script job cancelled while
// dispatched receives a completion afterwards. The job record is unchanged, the
// result is not treated as a dispatch failure, and the late result is audited
// exactly once with the recorded and reported outcome and no output.
func TestDispatcher_LateResultForCancelledJobIsIgnored(t *testing.T) {
	store := run.NewRunStoreSQL(mustOpenMemDB(t))
	require.NoError(t, store.Init(context.Background()))
	manager := run.NewManager(store, nil)

	const runID = "run-late-script"
	require.NoError(t, store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(&run.JobRecord{
		JobID: "job-late", RunID: runID, DeviceID: "device-1",
		ExecutionID: "exec-late", Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
	}))

	cp := &testControlPlane{}
	q := newTestQueue(t, nil)
	d := newTestDispatcher(t, q, cp)
	d.SetRunCompletionSink(manager)
	audit := &recordingActionAudit{}
	d.SetActionAuditSink(audit)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), "device-1", runTrackedExec("exec-late", "script-abc", runID, "job-late")))
	d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return cp.sentCount() >= 1 }, 2*time.Second, 10*time.Millisecond)

	// The job is cancelled while the script is already on the endpoint.
	require.NoError(t, store.UpdateJobStatus("job-late", run.JobStatusCancelled, ""))
	before, err := store.ListRunJobs(runID)
	require.NoError(t, err)
	require.Len(t, before, 1)

	require.NoError(t, cp.injectCompletion(context.Background(), "device-1", "exec-late", 3))
	require.Eventually(t, func() bool { return len(audit.lateResults()) == 1 },
		2*time.Second, 10*time.Millisecond, "the late result must be audited")

	after, err := store.ListRunJobs(runID)
	require.NoError(t, err)
	require.Len(t, after, 1)
	assert.Equal(t, before[0], after[0], "the cancelled job record must be unchanged")
	assert.Equal(t, run.JobStatusCancelled, after[0].Status)

	late := audit.lateResults()
	require.Len(t, late, 1, "exactly one audit record per late result")
	assert.Equal(t, "job-late", late[0].JobID)
	assert.Equal(t, "exec-late", late[0].ExecutionID)
	assert.Equal(t, runID, late[0].RunID)
	assert.Equal(t, "device-1", late[0].DeviceID)
	assert.Equal(t, "cancelled", late[0].RecordedStatus)
	assert.Equal(t, "failed", late[0].ReportedStatus)
	assert.Equal(t, 3, late[0].ReportedExitCode)
	assert.Equal(t, "script", late[0].Kind)
}

// TestDispatcher_LateResultForCancelledStewardActionIsAudited is the steward-action
// twin: the action was sent, the job is cancelled, then the steward reports ok.
func TestDispatcher_LateResultForCancelledStewardActionIsAudited(t *testing.T) {
	h := newActionHarness(t)
	const device = "steward-late"
	runID, job := h.enqueueAction(t, device, "service.stop", x509ActionProof)
	h.d.dispatchForDevice(context.Background(), device)
	require.Equal(t, 1, h.cp.sentCount())

	require.NoError(t, h.store.UpdateJobStatus(job.JobID, run.JobStatusCancelled, ""))
	before := h.onlyJob(t, runID)

	h.completeAction(t, device, job.ExecutionID, map[string]interface{}{"result_code": "ok", "exit_code": float64(0)})

	assert.Equal(t, before, h.onlyJob(t, runID), "the cancelled job record must be unchanged")
	assert.Empty(t, h.audit.completed, "a refused result is not audited as a completed action")
	late := h.audit.lateResults()
	require.Len(t, late, 1, "exactly one audit record per late result")
	assert.Equal(t, job.JobID, late[0].JobID)
	assert.Equal(t, job.ExecutionID, late[0].ExecutionID)
	assert.Equal(t, "cancelled", late[0].RecordedStatus)
	assert.Equal(t, "completed", late[0].ReportedStatus)
	assert.Equal(t, 0, late[0].ReportedExitCode)
	assert.Equal(t, "ok", late[0].ReportedResultCode)
	assert.Equal(t, "steward_action", late[0].Kind)
	h.requireLockReleased(t, device, "a late result still releases the device slot")
}

func TestDispatcherLibraryRunForwardsIdentityAndSignature(t *testing.T) {
	queue := newTestQueue(t, nil)
	controlPlane := &testControlPlane{}
	dispatcher := newTestDispatcher(t, queue, controlPlane)

	// Synthesis sets only ScriptRef; prepared.ScriptID is empty.
	execution := &script.QueuedExecution{ExecutionID: "exec-lib", ScriptRef: "lib-script", Shell: script.ShellBash}
	prepared := &script.PreparedExecution{
		ScriptContent:      "echo hi",
		SignatureAlgorithm: "rsa-sha256",
		SignatureValue:     "stored-signature",
		SignaturePublicKey: "stored-public-key",
	}
	require.NoError(t, sendHoldingSlot(context.Background(), dispatcher, "steward-1", execution, prepared, false))

	require.Len(t, controlPlane.sent, 1)
	params := controlPlane.sent[0].Command.Params
	assert.Equal(t, "lib-script", params["script_id"])
	assert.Equal(t, "rsa-sha256", params["signature_algorithm"])
	assert.Equal(t, "stored-signature", params["signature_value"])
	assert.Equal(t, "stored-public-key", params["signature_public_key"])
}

func TestBuildScriptCommandParams_InlineRunHasNoLibraryParams(t *testing.T) {
	execution := &script.QueuedExecution{ExecutionID: "exec-inline", Shell: script.ShellBash}
	params := BuildScriptCommandParams(execution, &script.PreparedExecution{ScriptContent: "hostname"})

	for _, key := range []string{"script_id", "signature_algorithm", "signature_value", "signature_public_key"} {
		assert.NotContains(t, params, key)
	}
	assert.Equal(t, "exec-inline", params["execution_id"])
}

func TestBuildScriptCommandParams_LibraryRunCarriesResolvedParameters(t *testing.T) {
	execution := &script.QueuedExecution{
		ExecutionID: "exec-lib", ScriptRef: "lib-script", Shell: script.ShellBash,
		Parameters: map[string]string{"site": "site-a", "mode": "fast"},
	}
	params := BuildScriptCommandParams(execution, &script.PreparedExecution{ScriptContent: "echo hi"})

	assert.Equal(t, map[string]string{"site": "site-a", "mode": "fast"}, params["parameters"])
	// The command owns its copy: changing the queue entry later does not change it.
	execution.Parameters["site"] = "changed"
	assert.Equal(t, "site-a", params["parameters"].(map[string]string)["site"])
}

func TestBuildScriptCommandParams_LibraryRunWithoutParametersHasNoKey(t *testing.T) {
	execution := &script.QueuedExecution{ExecutionID: "exec-lib", ScriptRef: "lib-script", Shell: script.ShellBash}
	params := BuildScriptCommandParams(execution, &script.PreparedExecution{ScriptContent: "echo hi"})
	assert.NotContains(t, params, "parameters")
}

func TestBuildScriptCommandParams_InlineRunNeverCarriesParameters(t *testing.T) {
	execution := &script.QueuedExecution{
		ExecutionID: "exec-inline", Shell: script.ShellBash,
		Parameters: map[string]string{"site": "site-a"},
	}
	params := BuildScriptCommandParams(execution, &script.PreparedExecution{ScriptContent: "hostname"})
	assert.NotContains(t, params, "parameters")
}

func TestBuildScriptCommandParams_LibraryRunIgnoresMetadataSignature(t *testing.T) {
	execution := &script.QueuedExecution{
		ExecutionID: "exec-lib", ScriptRef: "lib-script", Shell: script.ShellBash,
		Metadata: map[string]interface{}{"signature_value": "from-metadata"},
	}
	params := BuildScriptCommandParams(execution, &script.PreparedExecution{
		ScriptContent: "echo hi", SignatureValue: "stored",
	})
	assert.Equal(t, "stored", params["signature_value"])
}

// TestDispatcher_SignsPerStewardConnectionVersion proves a command to a steward whose
// connection resolves to the floor profile is signed over v1 (so a v0.10.5 steward
// verifies it) and every other steward stays on v2, for execute_script and for
// steward actions.
func TestDispatcher_SignsPerStewardConnectionVersion(t *testing.T) {
	reg := registry.NewRegistry()
	for id, state := range map[string]string{"steward-floor": registry.CapabilityFloor, "steward-current": registry.CapabilityDeclared} {
		conn := &registry.StewardConnection{StewardID: id, Sender: nopConnSender{}, ConnectionID: "conn-" + id, ConnectedAt: time.Now()}
		vers := []uint32{controlplaneTypes.SigningPayloadV1}
		if state == registry.CapabilityDeclared {
			vers = []uint32{controlplaneTypes.SigningPayloadV1, controlplaneTypes.SigningPayloadV2}
		}
		conn.SettleCapabilities(state, []int32{1}, vers)
		require.NoError(t, reg.Register(conn))
	}

	var signed [][]byte
	controlPlane := &testControlPlane{}
	d, err := New(&Config{
		Queue:           newTestQueue(t, nil),
		ControlPlane:    controlPlane,
		Signer:          bytesRecordingSigner{signed: &signed},
		TermSource:      fixedTermSource(11),
		SigningVersions: commands.NewCapabilityResolver(reg, nil, logging.NewNoopLogger()),
		Logger:          logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	prepared := &script.PreparedExecution{ScriptContent: "hostname"}
	for _, steward := range []string{"steward-floor", "steward-current"} {
		exec := &script.QueuedExecution{ExecutionID: "exec-" + steward, Shell: script.ShellBash}
		require.NoError(t, sendHoldingSlot(context.Background(), d, steward, exec, prepared, false))
	}

	require.Len(t, controlPlane.sent, 2)
	require.Len(t, signed, 2)

	floorCmd := controlPlane.sent[0].Command
	assert.Zero(t, floorCmd.SigningPayloadVersion, "a floor steward gets the pre-#5285 wire form")
	assert.Equal(t, uint64(11), floorCmd.Term, "the stamped term stays on v1")
	v1Bytes, err := controlplaneTypes.CommandSigningBytes(&floorCmd, controlplaneTypes.InterfaceParamsToStringMap(floorCmd.Params))
	require.NoError(t, err)
	assert.Equal(t, string(v1Bytes), string(signed[0]))

	currentCmd := controlPlane.sent[1].Command
	assert.Equal(t, controlplaneTypes.SigningPayloadV2, currentCmd.SigningPayloadVersion)
	v2Bytes, err := controlplaneTypes.CommandSigningBytesVersion(&currentCmd,
		controlplaneTypes.InterfaceParamsToStringMap(currentCmd.Params), controlplaneTypes.SigningPayloadV2)
	require.NoError(t, err)
	assert.Equal(t, string(v2Bytes), string(signed[1]))

	// A steward action takes the same path.
	signed = nil
	controlPlane.sent = nil
	d.setLockExecution("steward-floor", "exec-action", time.Minute)
	require.NoError(t, d.sendStewardAction(context.Background(), "steward-floor",
		&script.QueuedExecution{ExecutionID: "exec-action",
			Action: &script.StewardActionSpec{Verb: "service.start", TargetKind: "service", TargetName: "x"}}))
	require.Len(t, controlPlane.sent, 1)
	assert.Zero(t, controlPlane.sent[0].Command.SigningPayloadVersion)
}

type nopConnSender struct{}

func (nopConnSender) SendMsg(interface{}) error { return nil }

// A pinned execution whose version cannot be prepared ends its job as failed with a
// fixed reason, is removed from the queue and frees the device slot.
func TestDispatcher_PinnedVersionNotPreparable_JobFailsWithReason(t *testing.T) {
	breakers := map[string]func(t *testing.T, e *pinPrepareEnv){
		"version deleted": func(t *testing.T, e *pinPrepareEnv) {
			require.NoError(t, e.publisher.Delete("pinned-idem", "1.0.0"))
		},
		"content changed": func(t *testing.T, e *pinPrepareEnv) {
			require.NoError(t, e.publisher.Delete("pinned-idem", "1.0.0"))
			require.NoError(t, e.publisher.Create(pinnedLibraryScript(&script.Version{Major: 1}, "echo changed\n")))
		},
		"damaged stored object": func(t *testing.T, e *pinPrepareEnv) { e.damageStoredVersion(t) },
	}
	for name, breakIt := range breakers {
		t.Run(name, func(t *testing.T) {
			e := newPinPrepareEnv(t)
			pin := e.publish(t, "echo v1\n")
			runID := e.synthesize(t, "device-1", pin)
			require.Equal(t, 1, e.q.GetQueueDepth("device-1"))
			breakIt(t, e)

			e.d.dispatchForDevice(context.Background(), "device-1")

			e.requireEnded(t, runID, "device-1", script.ReasonPinMismatch, pin)

			e.requireNotStalled(t, "device-1")
		})
	}
}

// ----------------------------------------------------------------------------
// Steward rejection of an execute_script ends the execution.
// ----------------------------------------------------------------------------

// sendCountingLogger wraps a CapturingLogger and counts the dispatcher's
// "Sent execute_script command" entries per execution ID under its own lock
// (the capturing logger's entry slices are not safe to read while it logs).
type sendCountingLogger struct {
	*logging.CapturingLogger
	mu   sync.Mutex
	sent map[string]int
}

func (l *sendCountingLogger) Info(msg string, kv ...interface{}) {
	if msg == "Sent execute_script command" {
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i] == "execution_id" {
				l.mu.Lock()
				l.sent[fmt.Sprint(kv[i+1])]++
				l.mu.Unlock()
			}
		}
	}
	l.CapturingLogger.Info(msg, kv...)
}

// sentCount is how many times executionID's execute_script was sent.
func (l *sendCountingLogger) sentCount(executionID string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sent[executionID]
}

// rejectionEnv is a Dispatcher over a real memory control plane and a real
// SQLite run store, with the command rejection recorder subscribed on the same
// server and handing unclaimed refusals to the dispatcher.
type rejectionEnv struct {
	d        *Dispatcher
	mgr      *run.Manager
	store    *run.RunStoreSQL
	q        *script.ExecutionQueue
	bus      *memory.Bus
	server   *memory.Provider
	recorder *service.CommandRejectionRecorder
	dLog     *sendCountingLogger
	rLog     *logging.CapturingLogger
}

func newRejectionEnv(t *testing.T) *rejectionEnv {
	t.Helper()
	return newRejectionEnvOnQueue(t, newTestQueue(t, nil))
}

// newRejectionEnvOnQueue is newRejectionEnv over the given execution queue.
func newRejectionEnvOnQueue(t *testing.T, q *script.ExecutionQueue) *rejectionEnv {
	t.Helper()
	ctx := context.Background()

	db, err := sqlitefile.Open(filepath.Join(t.TempDir(), "runs.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := run.NewRunStoreSQL(db)
	require.NoError(t, store.Init(ctx))
	mgr := run.NewManager(store, q)

	bus := memory.NewBus()
	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	dLog := &sendCountingLogger{CapturingLogger: logging.NewCapturingLogger(), sent: make(map[string]int)}
	d, err := New(&Config{Queue: q, ControlPlane: server, PollInterval: 24 * time.Hour, Logger: dLog})
	require.NoError(t, err)
	d.SetRunCompletionSink(mgr)
	mgr.SetDeviceLockReleaser(d)
	require.NoError(t, d.Start(ctx))
	t.Cleanup(d.Stop)

	commandStore, err := interfaces.CreateCommandStoreFromConfig("sqlite",
		map[string]interface{}{"path": filepath.Join(t.TempDir(), "commands.db")})
	require.NoError(t, err)
	t.Cleanup(func() { _ = commandStore.Close() })
	rLog := logging.NewCapturingLogger()
	recorder := service.NewCommandRejectionRecorder(commandStore, rLog)
	recorder.SetUnrecordedRejectionHandler(d)
	require.NoError(t, recorder.Subscribe(ctx, server))

	return &rejectionEnv{d: d, mgr: mgr, store: store, q: q, bus: bus, server: server, recorder: recorder, dLog: dLog, rLog: rLog}
}

// clientProvider starts a client-mode provider whose authenticated identity is
// stewardID.
func (e *rejectionEnv) clientProvider(t *testing.T, stewardID string) *memory.Provider {
	t.Helper()
	ctx := context.Background()
	cp := memory.New(memory.ModeClient)
	require.NoError(t, cp.Initialize(ctx, map[string]interface{}{"bus": e.bus, "steward_id": stewardID}))
	require.NoError(t, cp.Start(ctx))
	t.Cleanup(func() { _ = cp.Stop(context.Background()) })
	return cp
}

// connectRealSteward connects stewardID through the real steward receive path
// and command handler. The handler has no trusted script keys, and the queue
// runs a library script (queuedExec sets a non-empty script_id, and the nil
// script repository yields no stored signature), so the handler's pre-flight
// refuses every dispatched execute_script with ErrUnauthenticatedCommand
// ("library script requires a script signature") and the receive path reports
// the refusal as reason "unauthenticated".
func (e *rejectionEnv) connectRealSteward(t *testing.T, stewardID string) {
	t.Helper()
	cp := e.clientProvider(t, stewardID)
	handler, err := stewardcommands.New(&stewardcommands.Config{
		StewardID: stewardID,
		Logger:    logging.NewNoopLogger(),
		OnStatus:  func(context.Context, *controlplaneTypes.Event) {},
	})
	require.NoError(t, err)
	t.Cleanup(handler.Wait)
	_, err = stewardclient.NewReceivePathClient(context.Background(), stewardID, cp, handler, logging.NewNoopLogger())
	require.NoError(t, err)
}

// receivedCommand is an execute_script a recording steward received.
type receivedCommand struct{ commandID, executionID string }

// connectRecordingSteward connects stewardID with a handler that only records
// the commands it receives; the test answers them itself.
func (e *rejectionEnv) connectRecordingSteward(t *testing.T, stewardID string) (*memory.Provider, <-chan receivedCommand) {
	t.Helper()
	cp := e.clientProvider(t, stewardID)
	received := make(chan receivedCommand, 8)
	require.NoError(t, cp.SubscribeCommands(context.Background(), stewardID,
		func(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
			execID, _ := cmd.Command.Params["execution_id"].(string)
			received <- receivedCommand{commandID: cmd.Command.ID, executionID: execID}
			return nil
		}))
	return cp, received
}

// addRunJob creates a run with one pending job per execution on stewardID and
// queues each execution, tracked by that run and job.
func (e *rejectionEnv) addRunJob(t *testing.T, runID, stewardID string, executionIDs ...string) {
	t.Helper()
	require.NoError(t, e.store.CreateRun(&run.RunRecord{
		RunID: runID, TenantID: "tenant-abc", CreatedAt: time.Now().UTC(),
		Status: run.RunStatusRunning, JobCount: len(executionIDs),
	}))
	for _, execID := range executionIDs {
		require.NoError(t, e.store.CreateJob(&run.JobRecord{
			JobID: "job-" + execID, RunID: runID, DeviceID: stewardID,
			ExecutionID: execID, Status: run.JobStatusPending, CreatedAt: time.Now().UTC(),
		}))
	}
}

func (e *rejectionEnv) queue(t *testing.T, runID, stewardID, executionID string) {
	t.Helper()
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), stewardID, runTrackedExec(executionID, "script-abc", runID, "job-"+executionID)))
}

// findJob returns executionID's job. It never fails the test, so it is safe in
// the condition of require.Eventually / require.Never, which run on another
// goroutine.
func (e *rejectionEnv) findJob(runID, executionID string) (*run.JobRecord, bool) {
	jobs, err := e.mgr.ListRunJobs(context.Background(), runID)
	if err != nil {
		return nil, false
	}
	for _, j := range jobs {
		if j.ExecutionID == executionID {
			return j, true
		}
	}
	return nil, false
}

func (e *rejectionEnv) job(t *testing.T, runID, executionID string) *run.JobRecord {
	t.Helper()
	j, ok := e.findJob(runID, executionID)
	require.True(t, ok, "no job for execution %s", executionID)
	return j
}

// jobRejected reports whether executionID's job is failed with result code rejected.
func (e *rejectionEnv) jobRejected(runID, executionID string) bool {
	j, ok := e.findJob(runID, executionID)
	return ok && j.Status == run.JobStatusFailed && j.ResultCode == run.ResultCodeRejected
}

// lockHolder returns the execution that holds stewardID's device slot.
func (e *rejectionEnv) lockHolder(stewardID string) (executionID string, held bool) {
	e.d.lockMetaMu.Lock()
	defer e.d.lockMetaMu.Unlock()
	entry, ok := e.d.lockMetaMap[stewardID]
	return entry.executionID, ok
}

// lockFree reports whether stewardID's slot has neither metadata nor a held channel.
func (e *rejectionEnv) lockFree(stewardID string) bool {
	if _, held := e.lockHolder(stewardID); held {
		return false
	}
	return len(e.d.lockForDevice(stewardID)) == 0
}

// TestDispatcher_StewardRejectionFailsJobAndReleasesLock verifies that a
// steward's receive-path refusal of an execute_script, reaching the controller
// through the command rejection recorder, fails the execution's job as
// rejected, frees the device slot, and never re-sends the execution.
func TestDispatcher_StewardRejectionFailsJobAndReleasesLock(t *testing.T) {
	const stewardID, runID, execID = "steward-rej-1", "run-rej-1", "exec-rej-1"
	env := newRejectionEnv(t)
	env.connectRealSteward(t, stewardID)
	env.addRunJob(t, runID, stewardID, execID)
	env.queue(t, runID, stewardID, execID)

	env.d.OnHeartbeat(stewardID)

	require.Eventually(t, func() bool { return env.jobRejected(runID, execID) },
		10*time.Second, 20*time.Millisecond, "the refused execution's job must end failed/rejected")
	job := env.job(t, runID, execID)
	assert.Equal(t, run.ResultCodeRejected, job.ResultCode)
	assert.Equal(t, 1, job.ExitCode)
	assert.Contains(t, job.Stderr, "unauthenticated")
	assert.Contains(t, run.JobResultDetail(job), "unauthenticated")

	require.Eventually(t, func() bool {
		r, err := env.mgr.GetRun(context.Background(), runID)
		return err == nil && r.Status == run.RunStatusFailed
	}, 10*time.Second, 20*time.Millisecond, "the run must fail with its only job")
	require.Eventually(t, func() bool { return env.lockFree(stewardID) },
		10*time.Second, 20*time.Millisecond, "the device slot must be released")

	// Another dispatch cycle must find nothing to send.
	env.d.OnHeartbeat(stewardID)
	env.d.dispatchAll(context.Background())
	require.Never(t, func() bool { return env.dLog.sentCount(execID) != 1 },
		300*time.Millisecond, 20*time.Millisecond, "the refused execution must not be sent again")
	assert.Equal(t, 1, env.dLog.sentCount(execID))
	assert.Equal(t, int64(1), env.recorder.RejectionCounts()["unauthenticated"])
	assert.True(t, env.lockFree(stewardID))
}

// TestDispatcher_StewardRejectionFreesDeviceForNextExecution verifies that the
// refusal of one execution releases the device slot, so the device's next
// queued execution is dispatched without waiting for the lock TTL.
func TestDispatcher_StewardRejectionFreesDeviceForNextExecution(t *testing.T) {
	const stewardID, runID, execA, execB = "steward-rej-2", "run-rej-2", "exec-rej-A", "exec-rej-B"
	env := newRejectionEnv(t)
	env.connectRealSteward(t, stewardID)
	env.addRunJob(t, runID, stewardID, execA, execB)

	// The in-memory queue returns entries in map order, so queue A alone
	// first and B only after A went out.
	env.queue(t, runID, stewardID, execA)
	env.d.OnHeartbeat(stewardID)
	require.Eventually(t, func() bool { return env.dLog.sentCount(execA) >= 1 },
		10*time.Second, 20*time.Millisecond, "A must be sent")
	env.queue(t, runID, stewardID, execB)

	require.Eventually(t, func() bool { return env.jobRejected(runID, execA) },
		10*time.Second, 20*time.Millisecond, "A's job must end rejected")

	env.d.OnHeartbeat(stewardID)
	require.Eventually(t, func() bool { return env.dLog.sentCount(execB) >= 1 },
		10*time.Second, 20*time.Millisecond, "B must be dispatched once A's refusal freed the device")
	require.Eventually(t, func() bool { return env.jobRejected(runID, execB) },
		10*time.Second, 20*time.Millisecond, "B is refused the same way")
	assert.Equal(t, 1, env.dLog.sentCount(execA), "A must never be sent again")
}

// TestDispatcher_RejectionThatMustNotEndTheExecution verifies the refusals the
// dispatcher must leave alone: a duplicate_id report (the steward holds the
// command) and a refusal that names another steward's command.
func TestDispatcher_RejectionThatMustNotEndTheExecution(t *testing.T) {
	refusal := func(commandID, stewardID, reason string) *controlplaneTypes.Response {
		return &controlplaneTypes.Response{
			CommandID: commandID, StewardID: stewardID, Success: false, Message: reason,
			Details:   map[string]interface{}{"reason": reason, "retryable": false},
			Timestamp: time.Now(),
		}
	}
	// stillHeld asserts, over a settling window, that execID's job stays
	// pending and its device slot stays held by it.
	stillHeld := func(t *testing.T, env *rejectionEnv, stewardID, runID, execID string) {
		t.Helper()
		require.Never(t, func() bool {
			holder, held := env.lockHolder(stewardID)
			j, ok := env.findJob(runID, execID)
			return !held || holder != execID || !ok || j.Status != run.JobStatusPending || j.ResultCode != ""
		}, 300*time.Millisecond, 20*time.Millisecond, "the execution must stay open and keep its slot")
		assert.Equal(t, 1, env.dLog.sentCount(execID), "the execution must not be sent again")
	}

	t.Run("duplicate_id", func(t *testing.T) {
		const stewardID, runID, execID = "steward-dup", "run-dup", "exec-dup"
		env := newRejectionEnv(t)
		cp, received := env.connectRecordingSteward(t, stewardID)
		env.addRunJob(t, runID, stewardID, execID)
		env.queue(t, runID, stewardID, execID)
		env.d.OnHeartbeat(stewardID)

		var cmd receivedCommand
		select {
		case cmd = <-received:
		case <-time.After(10 * time.Second):
			t.Fatal("steward never received the execute_script")
		}
		require.Equal(t, execID, cmd.executionID)
		require.NoError(t, cp.SendResponse(context.Background(), refusal(cmd.commandID, stewardID, "duplicate_id")))

		require.Eventually(t, func() bool { return env.recorder.RejectionCounts()["duplicate_id"] == 1 },
			10*time.Second, 20*time.Millisecond, "the recorder must see the report")
		stillHeld(t, env, stewardID, runID, execID)
	})

	t.Run("other_command_of_the_same_steward", func(t *testing.T) {
		const stewardID, runID, execID = "steward-stale", "run-stale", "exec-stale"
		env := newRejectionEnv(t)
		cp, received := env.connectRecordingSteward(t, stewardID)
		env.addRunJob(t, runID, stewardID, execID)
		env.queue(t, runID, stewardID, execID)
		env.d.OnHeartbeat(stewardID)

		var cmd receivedCommand
		select {
		case cmd = <-received:
		case <-time.After(10 * time.Second):
			t.Fatal("steward never received the execute_script")
		}
		require.Equal(t, execID, cmd.executionID)
		// The holding steward refuses a command it was not sent for this
		// execution, such as a late refusal of an earlier send.
		require.NotEqual(t, "cmd-earlier-send", cmd.commandID)
		require.NoError(t, cp.SendResponse(context.Background(), refusal("cmd-earlier-send", stewardID, "unauthenticated")))

		require.Eventually(t, func() bool {
			_, ok := env.rLog.FindWarn("Command rejection for a command with no delivery record")
			return ok
		}, 10*time.Second, 20*time.Millisecond, "the recorder must log the unclaimed refusal")
		stillHeld(t, env, stewardID, runID, execID)

		// Only one refusal of the command that was sent ends the execution.
		_, claimed := env.d.claimRejectedCommand(stewardID, cmd.commandID)
		require.True(t, claimed)
		_, claimedAgain := env.d.claimRejectedCommand(stewardID, cmd.commandID)
		assert.False(t, claimedAgain, "a command's refusal is claimed once")
	})

	t.Run("another_steward", func(t *testing.T) {
		const stewardA, stewardB, runID, execID = "steward-own", "steward-other", "run-own", "exec-own"
		env := newRejectionEnv(t)
		_, received := env.connectRecordingSteward(t, stewardA)
		cpB := env.clientProvider(t, stewardB)
		env.addRunJob(t, runID, stewardA, execID)
		env.queue(t, runID, stewardA, execID)
		env.d.OnHeartbeat(stewardA)

		var cmd receivedCommand
		select {
		case cmd = <-received:
		case <-time.After(10 * time.Second):
			t.Fatal("steward never received the execute_script")
		}
		require.Equal(t, execID, cmd.executionID)
		// B names A's command; the provider stamps B's authenticated identity.
		require.NoError(t, cpB.SendResponse(context.Background(), refusal(cmd.commandID, stewardB, "unauthenticated")))

		require.Eventually(t, func() bool {
			entry, ok := env.rLog.FindWarn("Command rejection for a command with no delivery record")
			return ok && fmt.Sprint(entry["steward_id"]) == stewardB
		}, 10*time.Second, 20*time.Millisecond, "the recorder must log the unclaimed refusal against steward B")
		assert.Equal(t, int64(1), env.recorder.RejectionCounts()["unauthenticated"])
		stillHeld(t, env, stewardA, runID, execID)
	})
}

// ackOrderingStore is the real in-memory queue store with one change: on the
// first AcknowledgeCompletion of a chosen execution it runs a hook, then
// delegates to the embedded store. Every store operation is the real in-memory
// store and the wrapper fakes no result; it only fixes the interleaving, so a
// test can make a steward refusal land after handleCompletionEvent captured the
// completion metadata and before it acknowledged the completion.
type ackOrderingStore struct {
	script.QueueStore
	mu          sync.Mutex
	executionID string
	hook        func()
}

// beforeFirstAck arms hook to run once, before executionID's first acknowledgement.
func (s *ackOrderingStore) beforeFirstAck(executionID string, hook func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.executionID, s.hook = executionID, hook
}

func (s *ackOrderingStore) AcknowledgeCompletion(executionID, deviceID string, state script.QueueState, result *script.ExecutionResult) error {
	s.mu.Lock()
	var hook func()
	if executionID == s.executionID {
		hook, s.hook = s.hook, nil
	}
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return s.QueueStore.AcknowledgeCompletion(executionID, deviceID, state, result)
}

// TestDispatcher_RefusalBeforeAckOfIdempotentFailureIsNotRetried verifies that a
// failure completion of an idempotent execution is not retried when the
// steward's refusal of the same execute_script cancelled the queue entry after
// the completion metadata was captured and before the acknowledgement: no retry
// copy is queued or sent, and the job stays failed with result code rejected.
func TestDispatcher_RefusalBeforeAckOfIdempotentFailureIsNotRetried(t *testing.T) {
	const stewardID, runID, execID = "steward-race", "run-race", "exec-race"
	ctx := context.Background()

	store := &ackOrderingStore{QueueStore: script.NewInMemoryQueueStore()}
	q := script.NewExecutionQueue(script.NewExecutionMonitor(), time.Hour, store, nil, time.Hour)
	t.Cleanup(q.Stop)
	env := newRejectionEnvOnQueue(t, q)
	_, received := env.connectRecordingSteward(t, stewardID)
	env.addRunJob(t, runID, stewardID, execID)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), stewardID, idempotentTrackedExec(execID, "script-abc", runID, "job-"+execID)))

	env.d.OnHeartbeat(stewardID)
	var cmd receivedCommand
	select {
	case cmd = <-received:
	case <-time.After(10 * time.Second):
		t.Fatal("steward never received the execute_script")
	}
	require.Equal(t, execID, cmd.executionID)
	require.Eventually(t, func() bool { return env.dLog.sentCount(execID) == 1 },
		10*time.Second, 20*time.Millisecond, "the dispatch must finish sending")

	var claimed bool
	store.beforeFirstAck(execID, func() {
		claimed = env.d.HandleUnrecordedRejection(ctx, stewardID, cmd.commandID, "unauthenticated")
	})

	// The steward reports the same command as failed, as the provider delivers
	// it (the steward ID is the authenticated identity).
	require.NoError(t, env.d.handleCompletionEvent(ctx, &controlplaneTypes.Event{
		ID: "evt-fail-" + execID, Type: controlplaneTypes.EventCommandFailed,
		StewardID: stewardID, Timestamp: time.Now(),
		Details: map[string]interface{}{"execution_id": execID, "error": "library script requires a script signature"},
	}))
	require.True(t, claimed, "the refusal must run before the acknowledgement and claim the command")

	assert.Empty(t, q.PeekForDevice(stewardID), "no retry copy may be queued or dispatched")
	require.Never(t, func() bool { return len(received) > 0 },
		300*time.Millisecond, 20*time.Millisecond, "the steward must not receive the execution again")

	job := env.job(t, runID, execID)
	assert.Equal(t, run.JobStatusFailed, job.Status)
	assert.Equal(t, run.ResultCodeRejected, job.ResultCode)
	assert.Equal(t, 1, env.dLog.sentCount(execID))
	require.Eventually(t, func() bool { return env.lockFree(stewardID) },
		10*time.Second, 20*time.Millisecond, "the device slot must be released")
}

// TestDispatcher_AckFailureOfStillActiveIdempotentEntryIsRetried verifies that a
// failed acknowledgement keeps the retry decision while the entry is still
// active: a dispatch-timeout requeue moves the dispatched entry back to queued
// before the acknowledgement, the acknowledgement fails, and the idempotent
// failure is still handled as retried, so its job is not recorded and the entry
// stays active. (The queue refuses the retry copy as a duplicate of the
// re-queued original, which is sent again instead.)
func TestDispatcher_AckFailureOfStillActiveIdempotentEntryIsRetried(t *testing.T) {
	const stewardID, runID, execID = "steward-stale-ack", "run-stale-ack", "exec-stale-ack"
	ctx := context.Background()

	store := &ackOrderingStore{QueueStore: script.NewInMemoryQueueStore()}
	q := script.NewExecutionQueue(script.NewExecutionMonitor(), time.Hour, store, nil, time.Hour)
	t.Cleanup(q.Stop)
	env := newRejectionEnvOnQueue(t, q)
	_, received := env.connectRecordingSteward(t, stewardID)
	env.addRunJob(t, runID, stewardID, execID)
	require.NoError(t, q.QueueStepExecution(script.NewStepCapability(), stewardID, idempotentTrackedExec(execID, "script-abc", runID, "job-"+execID)))

	env.d.OnHeartbeat(stewardID)
	select {
	case cmd := <-received:
		require.Equal(t, execID, cmd.executionID)
	case <-time.After(10 * time.Second):
		t.Fatal("steward never received the execute_script")
	}
	require.Eventually(t, func() bool { return env.dLog.sentCount(execID) == 1 },
		10*time.Second, 20*time.Millisecond, "the dispatch must finish sending")

	// RequeueStale(0) requeues an entry only once its dispatch time is strictly
	// in the past; the Windows clock ticks coarsely, so wait for that first.
	require.Eventually(t, func() bool {
		entries, err := store.List(stewardID)
		return err == nil && len(entries) == 1 && entries[0].DispatchedAt != nil &&
			time.Since(*entries[0].DispatchedAt) > 0
	}, 10*time.Second, 5*time.Millisecond, "the dispatch must be in the past")

	var requeued int
	store.beforeFirstAck(execID, func() {
		n, err := store.RequeueStale(0)
		require.NoError(t, err)
		requeued = n
	})
	require.NoError(t, env.d.handleCompletionEvent(ctx, &controlplaneTypes.Event{
		ID: "evt-fail-" + execID, Type: controlplaneTypes.EventCommandFailed,
		StewardID: stewardID, Timestamp: time.Now(),
		Details: map[string]interface{}{"execution_id": execID, "error": "executor failed"},
	}))
	require.Equal(t, 1, requeued, "the dispatched entry must be moved back to queued before the acknowledgement")

	state, err := q.ActiveEntryState(stewardID, execID)
	require.NoError(t, err)
	assert.NotEmpty(t, state, "the re-queued entry must stay active")
	job := env.job(t, runID, execID)
	assert.Equal(t, run.JobStatusPending, job.Status, "the job waits on the retry, as before")
	assert.Empty(t, job.ResultCode)
}
