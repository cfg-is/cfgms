// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package heartbeat tests the DNA-hash tracking added to the heartbeat service.
package heartbeat

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Ensure testControlPlane implements the full ControlPlaneProvider interface.
// If the interface gains new methods, the compiler will catch this assertion here.
var _ cpinterfaces.ControlPlaneProvider = (*testControlPlane)(nil)

// testControlPlane is a minimal in-process ControlPlaneProvider used exclusively
// by this test file to satisfy the Service constructor without requiring a real
// gRPC server.  It is NOT a mock — it records the heartbeat handler registered
// via SubscribeHeartbeats so tests can drive heartbeat processing directly.
type testControlPlane struct {
	heartbeatHandler func(context.Context, *controlplaneTypes.Heartbeat) error
}

func (p *testControlPlane) Name() string      { return "test" }
func (p *testControlPlane) IsConnected() bool { return true }
func (p *testControlPlane) Initialize(_ context.Context, _ map[string]interface{}) error {
	return nil
}
func (p *testControlPlane) Start(_ context.Context) error { return nil }
func (p *testControlPlane) Stop(_ context.Context) error  { return nil }
func (p *testControlPlane) SendCommand(_ context.Context, _ *controlplaneTypes.SignedCommand) error {
	return nil
}
func (p *testControlPlane) FanOutCommand(_ context.Context, _ *controlplaneTypes.SignedCommand, ids []string) (*controlplaneTypes.FanOutResult, error) {
	return &controlplaneTypes.FanOutResult{Succeeded: ids, Failed: map[string]error{}}, nil
}
func (p *testControlPlane) SubscribeCommands(_ context.Context, _ string, _ cpinterfaces.CommandHandler) error {
	return nil
}
func (p *testControlPlane) PublishEvent(_ context.Context, _ *controlplaneTypes.Event) error {
	return nil
}
func (p *testControlPlane) SubscribeEvents(_ context.Context, _ *controlplaneTypes.EventFilter, _ cpinterfaces.EventHandler) error {
	return nil
}
func (p *testControlPlane) SendHeartbeat(_ context.Context, _ *controlplaneTypes.Heartbeat) error {
	return nil
}
func (p *testControlPlane) SubscribeHeartbeats(_ context.Context, handler cpinterfaces.HeartbeatHandler) error {
	p.heartbeatHandler = handler
	return nil
}
func (p *testControlPlane) GetStats(_ context.Context) (*controlplaneTypes.ControlPlaneStats, error) {
	return &controlplaneTypes.ControlPlaneStats{}, nil
}
func (p *testControlPlane) Reconnect(_ context.Context) error { return nil }

// sendHeartbeat drives the registered handler directly, simulating a steward heartbeat.
func (p *testControlPlane) sendHeartbeat(ctx context.Context, hb *controlplaneTypes.Heartbeat) error {
	if p.heartbeatHandler == nil {
		return nil
	}
	return p.heartbeatHandler(ctx, hb)
}

// newTestService builds a heartbeat Service backed by the testControlPlane.
func newTestService(t *testing.T, opts ...func(*Config)) (*Service, *testControlPlane) {
	t.Helper()
	cp := &testControlPlane{}
	logger := logging.NewLogger("debug")
	cfg := &Config{
		ControlPlane:     cp,
		HeartbeatTimeout: 15 * time.Second,
		CheckInterval:    5 * time.Second,
		Logger:           logger,
	}
	for _, opt := range opts {
		opt(cfg)
	}
	svc, err := New(cfg)
	require.NoError(t, err)
	require.NoError(t, svc.Start(context.Background()))
	return svc, cp
}

// testRoot returns a well-formed aggregate root (64 lowercase hex) derived from seed.
func testRoot(seed string) string {
	return sdna.FragmentHash([]byte(seed))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestHeartbeatService_TracksDNAHash(t *testing.T) {
	svc, cp := newTestService(t)

	hb := &controlplaneTypes.Heartbeat{
		StewardID: "steward-1",
		TenantID:  "tenant-1",
		Status:    controlplaneTypes.StatusHealthy,
		Timestamp: time.Now(),
		DNAHash:   "deadbeef",
	}
	require.NoError(t, cp.sendHeartbeat(context.Background(), hb))

	status, ok := svc.GetStatus("steward-1")
	require.True(t, ok, "steward should be registered after heartbeat")
	assert.Equal(t, "deadbeef", status.DNAHash,
		"service must persist the DNA hash received in the heartbeat")
}

func TestHeartbeatService_UpdatesDNAHash(t *testing.T) {
	svc, cp := newTestService(t)
	ctx := context.Background()

	sendHB := func(hash string) {
		require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: "steward-2",
			Status:    controlplaneTypes.StatusHealthy,
			Timestamp: time.Now(),
			DNAHash:   hash,
		}))
	}

	sendHB("hash-v1")
	status, ok := svc.GetStatus("steward-2")
	require.True(t, ok)
	assert.Equal(t, "hash-v1", status.DNAHash)

	sendHB("hash-v2")
	status, ok = svc.GetStatus("steward-2")
	require.True(t, ok)
	assert.Equal(t, "hash-v2", status.DNAHash, "DNA hash must be updated on each heartbeat")
}

func TestHeartbeatService_HashMismatchCallback(t *testing.T) {
	mismatchCalled := false
	var mismatchStewardID string

	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.OnDNAHashMismatch = func(stewardID string) {
			mismatchCalled = true
			mismatchStewardID = stewardID
		}
	})
	ctx := context.Background()

	initial := testRoot("initial")

	// First heartbeat — no expected hash yet: the controller has never fully
	// synced this steward, so the callback fires once to request that sync.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-3",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: initial,
	}))
	assert.True(t, mismatchCalled, "callback must fire on the first heartbeat with no expected hash")
	assert.Equal(t, "steward-3", mismatchStewardID)
	mismatchCalled = false
	mismatchStewardID = ""

	// Simulate controller acknowledging a full sync by updating the expected hash.
	svc.SetExpectedDNAHash("steward-3", initial)

	// Second heartbeat with same root — no mismatch.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-3",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: initial,
	}))
	assert.False(t, mismatchCalled, "callback must not fire when root matches expected")

	// Third heartbeat with unexpected root change — mismatch.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-3",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: testRoot("unexpected"),
	}))
	assert.True(t, mismatchCalled, "callback must fire when heartbeat root differs from expected")
	assert.Equal(t, "steward-3", mismatchStewardID)
}

// TestHeartbeatService_NoExpectedRoot_ValidRootFiresCallback is the REQUIRED
// TEST for a steward the controller has never fully synced: with no expected
// hash set, a heartbeat with a well-formed root fires OnDNAHashMismatch once,
// and heartbeats with an empty or malformed root fire none.
func TestHeartbeatService_NoExpectedRoot_ValidRootFiresCallback(t *testing.T) {
	var calls []string
	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.OnDNAHashMismatch = func(stewardID string) { calls = append(calls, stewardID) }
	})
	ctx := context.Background()
	const id = "steward-unsynced"
	valid := testRoot("unsynced")

	for _, root := range []string{"", valid[:63], strings.ToUpper(valid)} {
		require.False(t, sdna.IsValidAggregateRoot(root), "fixture %q must not be a valid root", root)
		require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
			DNAAggregateRoot: root,
		}))
		assert.Empty(t, calls, "root %q with no expected hash must not fire the callback", root)
	}
	status, ok := svc.GetStatus(id)
	require.True(t, ok)
	require.Empty(t, status.expectedDNAHash, "the steward must still have no expected hash")

	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
		DNAAggregateRoot: valid,
	}))
	assert.Equal(t, []string{id}, calls,
		"a valid root with no expected hash must fire the callback exactly once")
}

// TestAggregateRootMismatch covers the comparison rule directly: no expected
// hash counts as a mismatch for a well-formed root only.
func TestAggregateRootMismatch(t *testing.T) {
	valid := testRoot("root")
	other := testRoot("other")
	cases := []struct {
		name     string
		expected string
		root     string
		want     bool
	}{
		{"no expected, valid root", "", valid, true},
		{"no expected, empty root", "", "", false},
		{"no expected, malformed root", "", valid[:63], false},
		{"no expected, uppercase root", "", strings.ToUpper(valid), false},
		{"expected equals root", valid, valid, false},
		{"expected differs from root", valid, other, true},
		{"expected set, empty root", valid, "", false},
		{"expected set, malformed root", valid, other + "0", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, aggregateRootMismatch(tc.expected, tc.root))
		})
	}
}

func TestHeartbeatService_NoCallbackOnEmptyHash(t *testing.T) {
	mismatchCalled := false
	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.OnDNAHashMismatch = func(_ string) { mismatchCalled = true }
	})

	// Steward sends heartbeat with neither a DNA hash nor a root (older steward version).
	svc.SetExpectedDNAHash("steward-4", testRoot("expected"))
	require.NoError(t, cp.sendHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID:        "steward-4",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAHash:          "",
		DNAAggregateRoot: "",
	}))
	assert.False(t, mismatchCalled,
		"callback must not fire when heartbeat carries no DNA hash or root (backward compat)")
}

// TestHeartbeatService_NoRootNeverMismatches verifies that only a well-formed
// DNAAggregateRoot is compared with the expected hash: an empty or malformed
// root never reports a mismatch, whatever DNAHash carries.
func TestHeartbeatService_NoRootNeverMismatches(t *testing.T) {
	var calls []string
	svc, cp := newTestService(t)
	svc.SetOnDNAHashMismatch(func(stewardID string) { calls = append(calls, stewardID) })
	ctx := context.Background()

	const id = "steward-noroot"
	expected := testRoot("expected")
	svc.SetExpectedDNAHash(id, expected)

	for i, flatHash := range []string{"flat-hash-1", "flat-hash-2", testRoot("flat")} {
		require.NotEqual(t, expected, flatHash)
		require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
			DNAHash: flatHash,
		}))
		assert.Empty(t, calls, "heartbeat %d with empty root must not mismatch", i)
		status, ok := svc.GetStatus(id)
		require.True(t, ok)
		assert.Equal(t, flatHash, status.DNAHash, "status.DNAHash must record the heartbeat's DNAHash")
	}

	valid := testRoot("other")
	malformed := []struct {
		name string
		root string
	}{
		{"too short", valid[:63]},
		{"uppercase hex", strings.ToUpper(valid)},
		{"non-hex char", valid[:63] + "g"},
		{"65 chars", valid + "0"},
		{"newline", valid[:32] + "\n" + valid[33:]},
	}
	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			require.False(t, sdna.IsValidAggregateRoot(tc.root), "fixture must be malformed")
			flatHash := "flat-" + tc.name
			require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
				StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
				DNAHash: flatHash, DNAAggregateRoot: tc.root,
			}))
			assert.Empty(t, calls, "malformed root must not mismatch")
			status, ok := svc.GetStatus(id)
			require.True(t, ok)
			assert.Equal(t, flatHash, status.DNAHash)
		})
	}

	// Positive control: a valid differing root does mismatch, exactly once.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
		DNAHash: "flat-final", DNAAggregateRoot: valid,
	}))
	assert.Equal(t, []string{id}, calls, "a valid differing root must call the mismatch callback exactly once")
}

func TestHeartbeatService_GetAllStatusesDNAHash(t *testing.T) {
	svc, cp := newTestService(t)
	ctx := context.Background()

	ids := []string{"s1", "s2", "s3"}
	for i, id := range ids {
		require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: id,
			Status:    controlplaneTypes.StatusHealthy,
			Timestamp: time.Now(),
			DNAHash:   []string{"h1", "h2", "h3"}[i],
		}))
	}

	all := svc.GetAllStatuses()
	require.Len(t, all, 3)
	assert.Equal(t, "h1", all["s1"].DNAHash)
	assert.Equal(t, "h2", all["s2"].DNAHash)
	assert.Equal(t, "h3", all["s3"].DNAHash)
}

func TestHeartbeatService_ActiveSessionsAndConnectionState(t *testing.T) {
	svc, cp := newTestService(t)
	ctx := context.Background()

	hb := &controlplaneTypes.Heartbeat{
		StewardID:       "steward-ac",
		TenantID:        "tenant-ac",
		Status:          controlplaneTypes.StatusHealthy,
		Timestamp:       time.Now(),
		ActiveSessions:  1,
		ConnectionState: "connected",
	}
	require.NoError(t, cp.sendHeartbeat(ctx, hb))

	status, ok := svc.GetStatus("steward-ac")
	require.True(t, ok, "steward must be registered after heartbeat")
	assert.Equal(t, 1, status.ActiveSessions,
		"StewardStatus.ActiveSessions must equal the heartbeat active_sessions value")
	assert.Equal(t, "connected", status.ConnectionState,
		"StewardStatus.ConnectionState must equal the heartbeat connection_state value")
}

func TestSetExpectedDNAHash_UnknownSteward(t *testing.T) {
	svc, _ := newTestService(t)

	// Call SetExpectedDNAHash for a steward that has never sent a heartbeat.
	// The service must create a pre-populated entry rather than silently dropping it
	// so that subsequent heartbeats from this steward can be validated.
	svc.SetExpectedDNAHash("steward-new", "expected-hash")

	status, ok := svc.GetStatus("steward-new")
	require.True(t, ok,
		"SetExpectedDNAHash must create a steward entry even when none exists yet")
	assert.Equal(t, "expected-hash", status.expectedDNAHash,
		"the expected hash must be persisted for a newly created entry")
}

// TestHeartbeatService_SetOnDNAHashMismatch_WorksAfterConstruction verifies that
// SetOnDNAHashMismatch can be called after construction (late-wiring) and that
// the registered callback fires on subsequent root mismatches (Issue #2524).
func TestHeartbeatService_SetOnDNAHashMismatch_WorksAfterConstruction(t *testing.T) {
	// Create service WITHOUT a mismatch callback in the Config.
	svc, cp := newTestService(t)
	ctx := context.Background()

	// Register the late-wired callback.
	var called []string
	svc.SetOnDNAHashMismatch(func(stewardID string) {
		called = append(called, stewardID)
	})

	// Prime the expected hash so mismatch detection is active.
	expected := testRoot("expected")
	svc.SetExpectedDNAHash("steward-latewire", expected)

	// Heartbeat with matching root — no trigger.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-latewire",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: expected,
	}))
	assert.Empty(t, called, "late-wired callback must not fire on matching root")

	// Heartbeat with different root — must trigger the late-wired callback.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-latewire",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: testRoot("diverged"),
	}))
	require.Len(t, called, 1, "late-wired callback must fire exactly once on mismatch")
	assert.Equal(t, "steward-latewire", called[0], "callback must receive the correct steward ID")
}

// TestHeartbeatService_SetOnDNAHashMismatch_ExactlyOnce is the REQUIRED TEST:
// a heartbeat carrying an aggregate root that differs from the expected hash
// triggers exactly one callback invocation for that steward ID; a heartbeat with
// a matching root triggers none (Issue #2524).
func TestHeartbeatService_SetOnDNAHashMismatch_ExactlyOnce(t *testing.T) {
	var callCount int
	var lastStewardID string

	svc, cp := newTestService(t)
	svc.SetOnDNAHashMismatch(func(stewardID string) {
		callCount++
		lastStewardID = stewardID
	})
	ctx := context.Background()

	good := testRoot("good")
	svc.SetExpectedDNAHash("steward-exact", good)

	// Matching heartbeat — zero callbacks.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-exact",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: good,
	}))
	assert.Equal(t, 0, callCount, "matching root must not trigger callback")

	// Mismatching heartbeat — exactly one callback with the right steward ID.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-exact",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: testRoot("diverged"),
	}))
	assert.Equal(t, 1, callCount, "mismatching root must trigger exactly one callback")
	assert.Equal(t, "steward-exact", lastStewardID, "callback must receive the correct steward ID")
}

// TestHeartbeatService_SetOnDNAHashMismatch_ReplacesConfigCallback verifies that
// SetOnDNAHashMismatch replaces (not appends to) any callback set at Config time,
// so server.go can override the default-nil with the real publisher callback.
func TestHeartbeatService_SetOnDNAHashMismatch_ReplacesConfigCallback(t *testing.T) {
	configCalls := 0
	laterCalls := 0

	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.OnDNAHashMismatch = func(_ string) { configCalls++ }
	})
	ctx := context.Background()

	// Replace the Config-time callback with a different one.
	svc.SetOnDNAHashMismatch(func(_ string) { laterCalls++ })

	svc.SetExpectedDNAHash("steward-replace", testRoot("A"))
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-replace",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: testRoot("B"), // mismatch
	}))

	assert.Equal(t, 0, configCalls, "Config-time callback must be replaced, not appended")
	assert.Equal(t, 1, laterCalls, "late-wired callback must fire on mismatch")
}

// TestHeartbeatService_FragmentRootCallback_FiresOnNonEmptyRoot verifies that
// onFragmentRoot fires with the correct steward ID and claimed root when a
// heartbeat carries a non-empty DNAAggregateRoot (ADR-017 §7 step 1).
//
// The heartbeat's TenantID is set here and must NOT be observable through the
// callback: the callback signature carries no tenant, so a steward-asserted tenant
// claim cannot be laundered into the controller-issued SYNC_DNA command.
func TestHeartbeatService_FragmentRootCallback_FiresOnNonEmptyRoot(t *testing.T) {
	type call struct {
		stewardID, root string
	}
	var mu sync.Mutex
	var calls []call

	_, cp := newTestService(t, func(cfg *Config) {
		cfg.OnFragmentRoot = func(_ context.Context, stewardID, claimedRoot string) {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, call{stewardID, claimedRoot})
		}
	})
	ctx := context.Background()

	// Heartbeat without DNAAggregateRoot — callback must NOT fire.
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: "steward-root",
		TenantID:  "tenant-root",
		Status:    controlplaneTypes.StatusHealthy,
		Timestamp: time.Now(),
	}))
	mu.Lock()
	gotCalls := len(calls)
	mu.Unlock()
	assert.Equal(t, 0, gotCalls, "callback must not fire when DNAAggregateRoot is empty")

	// Heartbeat with DNAAggregateRoot — callback must fire with correct args.
	const claimedRoot = "sha256:abc123def456"
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-root",
		TenantID:         "tenant-root",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: claimedRoot,
	}))

	mu.Lock()
	allCalls := make([]call, len(calls))
	copy(allCalls, calls)
	mu.Unlock()

	require.Len(t, allCalls, 1, "callback must fire exactly once for one heartbeat carrying a root")
	assert.Equal(t, "steward-root", allCalls[0].stewardID)
	assert.Equal(t, claimedRoot, allCalls[0].root)
}

// TestHeartbeatService_FragmentRootCallback_NilIsNoop verifies that no panic occurs
// and no callback fires when OnFragmentRoot is nil (default).
func TestHeartbeatService_FragmentRootCallback_NilIsNoop(t *testing.T) {
	// No OnFragmentRoot in config — default nil.
	_, cp := newTestService(t)

	require.NoError(t, cp.sendHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID:        "steward-noop",
		TenantID:         "tenant-noop",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: "some-root",
	}))
	// No assertion needed — the test passes by not panicking.
}

// TestHeartbeatService_SetOnFragmentRoot_WorksAfterConstruction verifies that
// SetOnFragmentRoot can be called after construction and fires on subsequent
// heartbeats carrying a non-empty DNAAggregateRoot.
func TestHeartbeatService_SetOnFragmentRoot_WorksAfterConstruction(t *testing.T) {
	svc, cp := newTestService(t)
	ctx := context.Background()

	var fired int
	svc.SetOnFragmentRoot(func(_ context.Context, _, _ string) {
		fired++
	})

	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID:        "steward-latewire",
		TenantID:         "t1",
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: "root-v1",
	}))

	assert.Equal(t, 1, fired, "late-wired callback must fire on heartbeat with aggregate root")
}

// debugCapturingLogger extends CapturingLogger with Debug recording, which the
// stock CapturingLogger discards.
type debugCapturingLogger struct {
	*logging.CapturingLogger
	mu           sync.Mutex
	debugEntries map[string][]logging.LogEntry
}

func newDebugCapturingLogger() *debugCapturingLogger {
	return &debugCapturingLogger{
		CapturingLogger: logging.NewCapturingLogger(),
		debugEntries:    map[string][]logging.LogEntry{},
	}
}

func (l *debugCapturingLogger) Debug(msg string, kv ...interface{}) {
	entry := logging.LogEntry{}
	for i := 0; i+1 < len(kv); i += 2 {
		if k, ok := kv[i].(string); ok {
			entry[k] = kv[i+1]
		}
	}
	l.mu.Lock()
	l.debugEntries[msg] = append(l.debugEntries[msg], entry)
	l.mu.Unlock()
}

func (l *debugCapturingLogger) findDebug(msg string) (logging.LogEntry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	entries := l.debugEntries[msg]
	if len(entries) == 0 {
		return nil, false
	}
	return entries[0], true
}

// errTrustEvaluator is a TrustEvaluator that always returns a fixed error.
type errTrustEvaluator struct{ err error }

func (e *errTrustEvaluator) RecordLiveness(_ context.Context, _ string, _ bool) error {
	return e.err
}

func requireNoNewline(t *testing.T, entry logging.LogEntry, keys ...string) {
	t.Helper()
	for _, k := range keys {
		v, ok := entry[k]
		require.True(t, ok, "missing key %q", k)
		str, isStr := v.(string)
		require.True(t, isStr, "key %q is not a string", k)
		assert.False(t, strings.ContainsAny(str, "\r\n"), "key %q contains raw newline: %q", k, str)
	}
}

func TestHeartbeatService_LogSanitization_HashMismatchWarn(t *testing.T) {
	logger := logging.NewCapturingLogger()
	mismatches := make(chan string, 1)
	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.Logger = logger
		cfg.OnDNAHashMismatch = func(id string) { mismatches <- id }
	})
	ctx := context.Background()
	id := "steward\nforged"

	// Set the expected root first so the first heartbeat matches and fires no
	// callback: a heartbeat root with no expected hash would count as a mismatch.
	svc.SetExpectedDNAHash(id, testRoot("a"))
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(), DNAAggregateRoot: testRoot("a"),
	}))
	require.Empty(t, mismatches, "a heartbeat matching the expected root must fire no callback")
	// SetExpectedDNAHash accepts any string; a newline here covers sanitization of expected_hash.
	svc.SetExpectedDNAHash(id, "expected\nhash")
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(), DNAAggregateRoot: testRoot("b"),
	}))

	entry, ok := logger.FindWarn("DNA hash mismatch detected — requesting full sync")
	require.True(t, ok)
	requireNoNewline(t, entry, "heartbeat_root", "steward_id", "expected_hash")
	assert.Equal(t, id, <-mismatches, "callback must receive the unsanitized steward ID")
}

func TestHeartbeatService_LogSanitization_HashUpdatedDebug(t *testing.T) {
	logger := newDebugCapturingLogger()
	_, cp := newTestService(t, func(cfg *Config) { cfg.Logger = logger })
	ctx := context.Background()
	id := "steward\nforged"

	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(), DNAHash: "old\nhash",
	}))
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(), DNAHash: "new\nhash",
	}))

	var entries []logging.LogEntry
	logger.mu.Lock()
	entries = append(entries, logger.debugEntries["Steward DNA hash updated"]...)
	logger.mu.Unlock()
	require.Len(t, entries, 2)
	for _, e := range entries {
		requireNoNewline(t, e, "old_hash", "new_hash", "steward_id")
	}
	_, ok := logger.findDebug("Steward DNA hash updated")
	assert.True(t, ok)
}

func TestHeartbeatService_LogSanitization_NewStewardInfo(t *testing.T) {
	logger := logging.NewCapturingLogger()
	_, cp := newTestService(t, func(cfg *Config) { cfg.Logger = logger })

	require.NoError(t, cp.sendHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID: "steward\nforged", Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
	}))

	entry, ok := logger.FindInfo("New steward registered")
	require.True(t, ok)
	requireNoNewline(t, entry, "steward_id")
}

func TestHeartbeatService_LogSanitization_TrustEvaluatorError(t *testing.T) {
	logger := logging.NewCapturingLogger()
	_, cp := newTestService(t, func(cfg *Config) {
		cfg.Logger = logger
		cfg.TrustEvaluator = &errTrustEvaluator{err: errors.New("boom\nforged line")}
	})

	require.NoError(t, cp.sendHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID: "steward\nforged", Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
	}))

	entry, ok := logger.FindWarn("Trust evaluator error on healthy heartbeat")
	require.True(t, ok)
	requireNoNewline(t, entry, "error", "steward_id")
}

// TestHeartbeatService_BulkRootCallback verifies that the bulk-root callback fires
// only for a heartbeat carrying a non-empty DNABulkRoot, independently of the
// host-lane DNAAggregateRoot callback, and can be late-wired with SetOnBulkRoot.
func TestHeartbeatService_BulkRootCallback(t *testing.T) {
	var mu sync.Mutex
	var roots []string
	hostCalls := 0

	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.OnFragmentRoot = func(context.Context, string, string) { mu.Lock(); hostCalls++; mu.Unlock() }
	})
	svc.SetOnBulkRoot(func(_ context.Context, stewardID, claimedRoot string) {
		mu.Lock()
		defer mu.Unlock()
		roots = append(roots, stewardID+"="+claimedRoot)
	})
	ctx := context.Background()

	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: "steward-bulk", Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
		DNAAggregateRoot: "host-root",
	}))
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: "steward-bulk", Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
		DNABulkRoot: "bulk-root",
	}))

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"steward-bulk=bulk-root"}, roots, "only the bulk-root heartbeat reaches the bulk callback")
	assert.Equal(t, 1, hostCalls, "the host callback fires only for the host root")
}

// TestHeartbeatService_SyncRequestHold is the REQUIRED TEST for the sync-request
// hold: a steward with no expected root is asked for a full sync once per
// heartbeat root within DNASyncRequestInterval, a different root or
// SetExpectedDNAHash ends the hold at once, and a held heartbeat logs no
// mismatch Warn.
func TestHeartbeatService_SyncRequestHold(t *testing.T) {
	const (
		mismatchWarn = "DNA hash mismatch detected — requesting full sync"
		heldDebug    = "DNA hash mismatch — full sync already requested for this root"
	)
	logger := logging.NewCapturingLogger()
	calls := 0
	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.Logger = logger
		cfg.OnDNAHashMismatch = func(string) { calls++ }
	})
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return clock }
	ctx := context.Background()
	const id = "steward-hold"
	rootA, rootB, rootC := testRoot("A"), testRoot("B"), testRoot("C")
	send := func(root string) {
		t.Helper()
		require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
			DNAAggregateRoot: root,
		}))
	}
	// (a) Repeated heartbeats with root A inside the interval: one request.
	for i := 0; i < 4; i++ {
		send(rootA)
		clock = clock.Add(10 * time.Second)
	}
	assert.Equal(t, 1, calls, "root A must be requested once within the interval")
	assert.Equal(t, 1, countMessages(logger.WarnMessages, mismatchWarn), "held heartbeats must log no mismatch Warn")
	assert.Equal(t, 3, countMessages(logger.DebugMessages, heldDebug), "each held heartbeat logs at Debug")

	// (b) A different root inside the interval requests at once.
	send(rootB)
	assert.Equal(t, 2, calls, "a different root must request a sync at once")
	send(rootB)
	assert.Equal(t, 2, calls, "root B repeated inside the interval must be held")

	// (c) SetExpectedDNAHash ends the hold: root B inside the interval requests at once.
	svc.SetExpectedDNAHash(id, rootC)
	send(rootB)
	assert.Equal(t, 3, calls, "after SetExpectedDNAHash a differing root must request at once")

	// (d) Past the interval root B is requested exactly once more.
	clock = clock.Add(svc.dnaSyncRequestInterval)
	send(rootB)
	assert.Equal(t, 4, calls, "root B must be requested again once the interval has passed")
	send(rootB)
	assert.Equal(t, 4, calls, "root B right after the new request must be held")
	assert.Equal(t, 4, countMessages(logger.WarnMessages, mismatchWarn), "only requests log the mismatch Warn")
}

// TestHeartbeatService_SyncRequestHold_MatchingRootClears verifies that a
// heartbeat with the expected root ends a held request, and that an empty or
// malformed root leaves it in place.
func TestHeartbeatService_SyncRequestHold_MatchingRootClears(t *testing.T) {
	calls := 0
	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.OnDNAHashMismatch = func(string) { calls++ }
	})
	ctx := context.Background()
	const id = "steward-hold-clear"
	expected, other := testRoot("expected"), testRoot("other")
	svc.SetExpectedDNAHash(id, expected)
	send := func(root string) {
		t.Helper()
		require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
			DNAAggregateRoot: root,
		}))
	}

	send(other)
	require.Equal(t, 1, calls)
	send("")
	send(other[:63])
	send(other)
	assert.Equal(t, 1, calls, "an empty or malformed root must not end the hold")

	send(expected)
	send(other)
	assert.Equal(t, 2, calls, "a heartbeat with the expected root must end the hold")
}

// TestHeartbeatService_SyncRequestHold_LateWiring verifies that mismatches seen
// before a callback is registered hold nothing: the first heartbeat after
// SetOnDNAHashMismatch with the same root requests a sync at once.
func TestHeartbeatService_SyncRequestHold_LateWiring(t *testing.T) {
	svc, cp := newTestService(t)
	ctx := context.Background()
	const id = "steward-hold-late-wiring"
	root := testRoot("late")
	send := func() {
		t.Helper()
		require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
			DNAAggregateRoot: root,
		}))
	}

	send()
	calls := 0
	svc.SetOnDNAHashMismatch(func(string) { calls++ })
	send()
	send()
	assert.Equal(t, 1, calls, "the first heartbeat after late wiring must request once, then hold")
}

// TestHeartbeatService_DefaultDNASyncRequestInterval is the REQUIRED TEST for
// the interval default: zero in the config means defaultDNASyncRequestInterval,
// which is two minutes, and a set value is kept.
func TestHeartbeatService_DefaultDNASyncRequestInterval(t *testing.T) {
	assert.Equal(t, 2*time.Minute, defaultDNASyncRequestInterval)

	svc, _ := newTestService(t)
	assert.Equal(t, defaultDNASyncRequestInterval, svc.dnaSyncRequestInterval)

	set, _ := newTestService(t, func(cfg *Config) { cfg.DNASyncRequestInterval = 7 * time.Second })
	assert.Equal(t, 7*time.Second, set.dnaSyncRequestInterval)
}

// countMessages returns how many entries of messages equal msg. The heartbeat
// handler logs on the test goroutine, so reading the logger's slices needs no lock.
func countMessages(messages []string, msg string) int {
	n := 0
	for _, m := range messages {
		if m == msg {
			n++
		}
	}
	return n
}

// TestHeartbeatService_ForgetExpectedDNAHash: after a full sync that could not be stored, the root
// that was expected before requests a sync too. A root that was already requested stays held for the
// rest of the sync-request interval, however often its sync fails.
func TestHeartbeatService_ForgetExpectedDNAHash(t *testing.T) {
	calls := 0
	svc, cp := newTestService(t, func(cfg *Config) {
		cfg.OnDNAHashMismatch = func(string) { calls++ }
	})
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return clock }
	const id = "steward-forget"
	rootA, rootB := testRoot("A"), testRoot("B")
	send := func(root string) {
		t.Helper()
		require.NoError(t, cp.sendHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
			StewardID: id, Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
			DNAAggregateRoot: root,
		}))
	}
	svc.SetExpectedDNAHash(id, rootA)
	send(rootA)
	require.Equal(t, 0, calls, "precondition: root A is expected")

	send(rootB)
	require.Equal(t, 1, calls, "root B requests a sync")
	for i := 0; i < 3; i++ {
		svc.ForgetExpectedDNAHash(id) // the sync ran and was not stored
		clock = clock.Add(10 * time.Second)
		send(rootB)
	}
	assert.Equal(t, 1, calls, "root B is requested once within the interval, however often its sync fails")
	clock = clock.Add(svc.dnaSyncRequestInterval)
	send(rootB)
	assert.Equal(t, 2, calls, "root B is requested again after the interval")
	svc.ForgetExpectedDNAHash(id)

	send(rootA)
	assert.Equal(t, 3, calls, "the root that was expected before requests a sync at once")
	svc.SetExpectedDNAHash(id, rootA)
	send(rootA)
	assert.Equal(t, 3, calls, "and nothing more once its sync is stored")

	svc.ForgetExpectedDNAHash("steward-unknown")
	_, known := svc.GetStatus("steward-unknown")
	assert.False(t, known, "forgetting adds no steward")
}
