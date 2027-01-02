// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerconfig "github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ha"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// --- Test-only in-memory RolloutStore ---

type testRolloutStore struct {
	mu      sync.RWMutex
	records map[string]*business.RolloutRecord

	// Lifecycle-signal channels fed by the server's rollout hooks (wired in
	// setupRolloutServer). They let tests synchronize on the background goroutine
	// deterministically instead of sleeping. Buffered so runRollout never blocks and no
	// signal is lost before a reader arrives.
	terminalC chan string // receives rolloutID when runRollout commits a terminal store update
	soakC     chan string // receives rolloutID when runRollout enters a ring soak
}

func newTestRolloutStore() *testRolloutStore {
	return &testRolloutStore{
		records:   make(map[string]*business.RolloutRecord),
		terminalC: make(chan string, 16),
		soakC:     make(chan string, 16),
	}
}

func (s *testRolloutStore) CreateRollout(_ context.Context, record *business.RolloutRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[record.ID]; exists {
		return fmt.Errorf("duplicate rollout ID: %s", record.ID)
	}
	cp := *record
	s.records[record.ID] = &cp
	return nil
}

func (s *testRolloutStore) GetRollout(_ context.Context, id string) (*business.RolloutRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.records[id]
	if !ok {
		return nil, business.ErrRolloutNotFound
	}
	cp := *r
	return &cp, nil
}

func (s *testRolloutStore) UpdateRolloutProgress(_ context.Context, id string, status business.RolloutStatus, currentRing string, ringsCompleted int, haltedAt *time.Time, errorMsg string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[id]
	if !ok {
		return business.ErrRolloutNotFound
	}
	r.Status = status
	r.CurrentRing = currentRing
	r.RingsCompleted = ringsCompleted
	r.HaltedAt = haltedAt
	r.Error = errorMsg
	return nil
}

func (s *testRolloutStore) AppendDeferredStewards(_ context.Context, rolloutID string, stewardIDs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[rolloutID]
	if !ok {
		return business.ErrRolloutNotFound
	}
	r.DeferredStewards = append(r.DeferredStewards, stewardIDs...)
	return nil
}

func (s *testRolloutStore) ListRolloutsByTenant(_ context.Context, tenantID string) ([]*business.RolloutRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*business.RolloutRecord
	for _, r := range s.records {
		if r.TenantID == tenantID {
			cp := *r
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (s *testRolloutStore) ListInProgressRollouts(_ context.Context) ([]*business.RolloutRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*business.RolloutRecord
	for _, r := range s.records {
		if r.Status == business.RolloutStatusInProgress {
			cp := *r
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (s *testRolloutStore) HealthCheck(_ context.Context) error { return nil }
func (s *testRolloutStore) Initialize(_ context.Context) error  { return nil }
func (s *testRolloutStore) Close() error                        { return nil }

var _ business.RolloutStore = (*testRolloutStore)(nil)

// --- Test helpers ---

// newMinimalServerForRollout creates a Server with only the fields needed for rollout
// handler tests. Rollout tests inject a Principal via withScopedPrincipal / withAdminPrincipal,
// so authRunAccess reads from the request context and the heavyweight auth/storage
// infrastructure created by setupTestServer (git-backed RBAC, auth defense caches, secret
// store) is not required. Omitting that infrastructure prevents cache cleanup goroutines from
// accumulating across the 16 rollout tests, which on Windows CI pushes the package test suite
// past its 5-minute limit.
func newMinimalServerForRollout(t *testing.T) *Server {
	t.Helper()
	// Pre-close cleanupDone: no startAPIKeyCleanup goroutine was started, so server.Close()
	// must not block waiting for it.
	cleanupDone := make(chan struct{})
	close(cleanupDone)

	cfg := controllerconfig.DefaultConfig()
	cfg.Certificate.EnableCertManagement = false

	s := &Server{
		logger:      logging.NewNoopLogger(),
		cfg:         cfg,
		stopCleanup: make(chan struct{}),
		cleanupDone: cleanupDone,
	}
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.Close(closeCtx); err != nil {
			t.Logf("newMinimalServerForRollout cleanup: Close: %v", err)
		}
	})
	return s
}

// withRealTenantManager wires a real tenant manager (storage-backed, with an RBAC
// manager) onto a minimal rollout server so tenant-subtree checks resolve through
// real ParentID ancestry. The minimal server carries none by default.
func withRealTenantManager(t *testing.T, server *Server) {
	t.Helper()
	storageManager := pkgtesting.SetupTestStorage(t)
	rbacManager := rbac.NewManagerWithStorage(
		storageManager.GetAuditStore(),
		storageManager.GetRBACStore(),
	)
	require.NoError(t, rbacManager.Initialize(context.Background()))
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rbacManager.Close(closeCtx)
	})
	server.tenantManager = tenant.NewManager(tenant.NewStorageAdapter(storageManager.GetTenantStore()), rbacManager)
}

// setupRolloutServer creates a server wired with a rollout store, upgrade store,
// and a fleet query backed by the given stewards.
func setupRolloutServer(t *testing.T, tenantID string, stewards []fleet.StewardData) (*Server, *testRolloutStore, *testUpgradeStore) {
	t.Helper()
	server := newMinimalServerForRollout(t)

	// Configure two-ring deployment_rings so tests run against a predictable ring set.
	server.cfg.DeploymentRings = &controllerconfig.DeploymentRingConfig{
		Rings: []controllerconfig.RingSpec{
			{Name: "pre-release", Soak: 0, HaltThreshold: 0.05},
			{Name: "stable", Soak: 0, HaltThreshold: 0.05},
		},
		FallbackRing: "pre-release",
	}

	rolloutStore := newTestRolloutStore()
	upgradeStore := newTestUpgradeStore()
	server.rolloutStore = rolloutStore
	server.upgradeStore = upgradeStore
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: stewards})

	// Wire the rollout lifecycle hooks so tests can synchronize on the background
	// goroutine via channels instead of time.Sleep polling. Hooks must be set before any
	// rollout is started so no signal is missed.
	server.onRolloutSoak = func(rolloutID string) { rolloutStore.soakC <- rolloutID }
	server.onRolloutTerminal = func(rolloutID string) { rolloutStore.terminalC <- rolloutID }

	return server, rolloutStore, upgradeStore
}

// ringMember returns one steward of the tenant in the first ring ("pre-release") of
// setupRolloutServer's ring set, so a rollout started for that tenant has a member.
func ringMember(tenantID string) []fleet.StewardData {
	return []fleet.StewardData{{
		ID: "ring-member-1", TenantID: tenantID, Status: "online",
		DNAAttributes: map[string]string{"deployment_ring": "pre-release"},
	}}
}

// mutableStewardProvider is a fleet steward source whose stewards a test can change
// while a rollout goroutine reads them.
type mutableStewardProvider struct {
	mu       sync.Mutex
	stewards []fleet.StewardData
}

func newMutableStewardProvider(stewards ...fleet.StewardData) *mutableStewardProvider {
	return &mutableStewardProvider{stewards: stewards}
}

// GetAllStewards returns a deep copy so readers never share the attribute maps.
func (p *mutableStewardProvider) GetAllStewards() []fleet.StewardData {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]fleet.StewardData, len(p.stewards))
	for i, st := range p.stewards {
		attrs := make(map[string]string, len(st.DNAAttributes))
		for k, v := range st.DNAAttributes {
			attrs[k] = v
		}
		st.DNAAttributes = attrs
		out[i] = st
	}
	return out
}

// clearRing removes the deployment_ring attribute of the steward with the given id.
func (p *mutableStewardProvider) clearRing(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, st := range p.stewards {
		if st.ID == id {
			delete(st.DNAAttributes, "deployment_ring")
		}
	}
}

// doStartRollout calls handleStartRollout with the given tenant and target version.
func doStartRollout(server *Server, tenantID, targetVersion string) *httptest.ResponseRecorder {
	body := startRolloutRequest{TargetVersion: targetVersion, TenantID: tenantID}
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout", bytes.NewReader(b))
	req = withScopedPrincipal(req, tenantID)
	rec := httptest.NewRecorder()
	server.handleStartRollout(rec, req)
	return rec
}

// parseStartRolloutID decodes the rollout_id from a handleStartRollout 202 response.
// The response is wrapped in an APIResponse envelope: {"data": {"rollout_id": "...", ...}}.
func parseStartRolloutID(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var wrapper struct {
		Data startRolloutResponse `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&wrapper), "failed to decode start rollout response")
	return wrapper.Data.RolloutID
}

// doGetRollout calls handleGetRollout for the given rollout ID.
func doGetRollout(server *Server, tenantID, rolloutID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rollout/"+rolloutID, nil)
	req = withScopedPrincipal(req, tenantID)
	req = mux.SetURLVars(req, map[string]string{"rollout_id": rolloutID})
	rec := httptest.NewRecorder()
	server.handleGetRollout(rec, req)
	return rec
}

// doHaltRollout calls handleHaltRollout for the given rollout ID.
func doHaltRollout(server *Server, tenantID, rolloutID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout/"+rolloutID+"/halt", nil)
	req = withScopedPrincipal(req, tenantID)
	req = mux.SetURLVars(req, map[string]string{"rollout_id": rolloutID})
	rec := httptest.NewRecorder()
	server.handleHaltRollout(rec, req)
	return rec
}

// waitForRolloutStatus blocks until runRollout signals that the given rollout reached a
// terminal (completed/halted) store update, then returns the final record. It synchronizes
// on the store's terminalC channel — fed by the server's onRolloutTerminal hook — rather
// than polling with sleeps, so the observed transition is deterministic. Fails the test if
// the goroutine does not reach a terminal state within timeout.
func waitForRolloutStatus(t *testing.T, store *testRolloutStore, rolloutID string, timeout time.Duration) *business.RolloutRecord {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case id := <-store.terminalC:
			if id != rolloutID {
				// Signal for a different rollout; keep waiting for ours.
				continue
			}
			rec, err := store.GetRollout(context.Background(), rolloutID)
			require.NoError(t, err)
			return rec
		case <-deadline:
			t.Fatalf("rollout %s did not reach a terminal state within %s", rolloutID, timeout)
			return nil
		}
	}
}

// seedFailedUpgradeRecords pre-populates the upgrade store with terminal-failure records
// for each steward ID, targeting desiredVersion. This seeds stewards that attempted
// but failed the upgrade before the ring health check runs.
func seedFailedUpgradeRecords(t *testing.T, store *testUpgradeStore, tenantID, desiredVersion string, stewardIDs ...string) {
	t.Helper()
	for i, id := range stewardIDs {
		rec := &business.UpgradeRecord{
			ID:              fmt.Sprintf("upgrade-%d", i),
			StewardID:       id,
			TenantID:        tenantID,
			Version:         desiredVersion,
			Platform:        "linux",
			Arch:            "amd64",
			Status:          business.UpgradeStatusFailed,
			BundleSignature: []byte{0x01}, // non-empty required by testUpgradeStore
			CreatedAt:       time.Now().UTC(),
		}
		require.NoError(t, store.CreateUpgrade(context.Background(), rec))
	}
}

// --- Required tests (AC) ---

// TestRollout_HaltsWhenFailureRateExceedsThreshold verifies that when failed_pct >
// halt_threshold, the rollout transitions to halted and no further ring promotion occurs.
// This is an explicitly required test per the story acceptance criteria.
func TestRollout_HaltsWhenFailureRateExceedsThreshold(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	// Two stewards in the pre-release ring, both on an older version.
	stewards := []fleet.StewardData{
		{
			ID:            "steward-1",
			TenantID:      tenantID,
			Status:        "online",
			DNAAttributes: map[string]string{"deployment_ring": "pre-release"},
		},
		{
			ID:            "steward-2",
			TenantID:      tenantID,
			Status:        "online",
			DNAAttributes: map[string]string{"deployment_ring": "pre-release"},
		},
	}
	server, rolloutStore, upgradeStore := setupRolloutServer(t, tenantID, stewards)

	// Pre-seed both stewards with terminal-failure upgrade records for targetVersion.
	// With failed=2, on_version=0: rate = 2/(0+2) = 1.0, which exceeds threshold 0.05.
	seedFailedUpgradeRecords(t, upgradeStore, tenantID, targetVersion, "steward-1", "steward-2")

	rec := doStartRollout(server, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code, "POST /api/v1/rollout must return 202: %s", rec.Body.String())

	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	// Wait for the goroutine to detect the failure and transition to halted.
	// Soak is 0, so the goroutine should reach the health check immediately.
	finalRecord := waitForRolloutStatus(t, rolloutStore, rolloutID, 500*time.Millisecond)

	assert.Equal(t, string(business.RolloutStatusHalted), string(finalRecord.Status),
		"rollout must be halted when failure rate exceeds threshold")
	assert.NotNil(t, finalRecord.HaltedAt, "halted_at must be set")
	assert.NotEmpty(t, finalRecord.Error, "error message must explain the halt reason")

	// No promotion: pre-release ring remains at index 0 (ringsCompleted must not exceed 0).
	assert.Equal(t, 0, finalRecord.RingsCompleted,
		"no ring may be counted as completed when the first ring fails")

	// Deferred stewards must be recorded.
	assert.ElementsMatch(t, []string{"steward-1", "steward-2"}, finalRecord.DeferredStewards,
		"failed stewards must be in the deferred-retry list")
}

// TestRollout_StatusReturnsRequiredFields verifies that GET /api/v1/rollout/{rollout_id}
// returns current_ring, on_version_pct, failed_count, pending_count, and status.
// This is an explicitly required test per the story acceptance criteria.
func TestRollout_StatusReturnsRequiredFields(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	// One steward in pre-release, already on the target version.
	stewards := []fleet.StewardData{
		{
			ID:       "steward-ok",
			TenantID: tenantID,
			Status:   "online",
			// steward.version is the DNA attribute that populates StewardResult.RunningVersion.
			DNAAttributes: map[string]string{
				"deployment_ring": "pre-release",
				"steward.version": targetVersion,
			},
		},
	}
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, stewards)

	// Start the rollout.
	rec := doStartRollout(server, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code)

	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	// Wait for goroutine to complete (soak=0, all stewards on target → completes fast).
	waitForRolloutStatus(t, rolloutStore, rolloutID, 500*time.Millisecond)

	// Query the status endpoint.
	statusRec := doGetRollout(server, tenantID, rolloutID)
	require.Equal(t, http.StatusOK, statusRec.Code, "GET rollout status must return 200: %s", statusRec.Body.String())

	var wrapper struct {
		Data rolloutStatusResponse `json:"data"`
	}
	require.NoError(t, json.NewDecoder(statusRec.Body).Decode(&wrapper))
	resp := wrapper.Data

	// Required fields per acceptance criteria.
	assert.NotEmpty(t, resp.RolloutID, "rollout_id must be set")
	assert.Equal(t, targetVersion, resp.TargetVersion, "target_version must be set")
	// current_ring is empty when completed (all rings done).
	assert.NotEmpty(t, resp.Status, "status must be set")
	// on_version_pct, failed_count, pending_count are returned (may be 0 for completed).
	assert.GreaterOrEqual(t, resp.OnVersionPct, float64(0), "on_version_pct must be a valid percentage")
	assert.GreaterOrEqual(t, resp.FailedCount, 0, "failed_count must be non-negative")
	assert.GreaterOrEqual(t, resp.PendingCount, 0, "pending_count must be non-negative")
	assert.Equal(t, 2, resp.RingsTotal, "rings_total must reflect the configured ring count")
}

// TestRollout_FailedStewardsRequeued verifies that stewards with terminal upgrade
// failures are added to the RolloutRecord.DeferredStewards list, not dropped.
func TestRollout_FailedStewardsRequeued(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	stewards := []fleet.StewardData{
		{
			ID:            "steward-fail",
			TenantID:      tenantID,
			Status:        "online",
			DNAAttributes: map[string]string{"deployment_ring": "pre-release"},
		},
	}
	server, rolloutStore, upgradeStore := setupRolloutServer(t, tenantID, stewards)
	seedFailedUpgradeRecords(t, upgradeStore, tenantID, targetVersion, "steward-fail")

	rec := doStartRollout(server, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code)

	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	finalRecord := waitForRolloutStatus(t, rolloutStore, rolloutID, 500*time.Millisecond)

	assert.Contains(t, finalRecord.DeferredStewards, "steward-fail",
		"failed steward must appear in DeferredStewards, not be silently dropped")
}

// TestRollout_OperatorHalt verifies that POST /api/v1/rollout/{rollout_id}/halt
// transitions an in-progress rollout to halted status.
func TestRollout_OperatorHalt(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	// No stewards so the goroutine has nothing to advance — gives us a window to halt.
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))

	// Use a long soak so the goroutine blocks inside the soak select, giving the test
	// time to issue the halt before the goroutine finishes.
	server.cfg.DeploymentRings.Rings[0].Soak = controllerconfig.Duration(30 * time.Second)
	server.cfg.DeploymentRings.Rings[1].Soak = controllerconfig.Duration(30 * time.Second)

	rec := doStartRollout(server, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code)

	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	// Wait for the goroutine to commit the ring's in-progress state and block on the soak
	// select before issuing the halt. Synchronizing on the soak signal (instead of a fixed
	// sleep) guarantees the goroutine's in-progress store write has already happened, so the
	// halt's terminal write cannot be clobbered by a late in-progress update.
	select {
	case id := <-rolloutStore.soakC:
		require.Equal(t, rolloutID, id, "unexpected rollout entered soak")
	case <-time.After(2 * time.Second):
		t.Fatal("rollout goroutine did not reach soak within 2s")
	}

	// Operator halt.
	haltRec := doHaltRollout(server, tenantID, rolloutID)
	require.Equal(t, http.StatusOK, haltRec.Code, "halt must return 200: %s", haltRec.Body.String())

	// Verify the store reflects halted status.
	stored, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, string(business.RolloutStatusHalted), string(stored.Status))
}

// TestRollout_HaltOnPeerNodeStopsTheOwningNodesGoroutine is the [REQUIRED TEST] for
// Issue #3761's rollout-halt durability fix: Server.rolloutHaltChans is per-process,
// so a halt served by a cluster node other than the one running the runRollout
// goroutine cannot rely on the in-process channel — it must be observed via the
// shared rolloutStore instead. Two Server instances share one testRolloutStore,
// modeling two cluster nodes behind the shared database; the owning node starts the
// rollout, a second "peer" node serves the halt, and the owning node's goroutine must
// notice via its next rolloutHaltPollInterval re-read and never promote ring 2.
func TestRollout_HaltOnPeerNodeStopsTheOwningNodesGoroutine(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	// No stewards in either ring: absent the halt, ring 1 would soak, clear its
	// (denominator-zero) health gate, and promote to ring 2 well within the sleep
	// below — so promotion happening at all is unambiguous evidence the fix didn't
	// take effect.
	owner, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
	owner.rolloutHaltPollInterval = 20 * time.Millisecond
	owner.cfg.DeploymentRings.Rings[0].Soak = controllerconfig.Duration(300 * time.Millisecond)
	owner.cfg.DeploymentRings.Rings[1].Soak = controllerconfig.Duration(0)

	// peer models a different cluster node: it shares owner's rolloutStore (the
	// cross-node serialization point) but has never seen owner's in-process haltCh.
	peer := newMinimalServerForRollout(t)
	peer.cfg = owner.cfg
	peer.rolloutStore = rolloutStore

	rec := doStartRollout(owner, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code)
	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	select {
	case id := <-rolloutStore.soakC:
		require.Equal(t, rolloutID, id, "unexpected rollout entered soak")
	case <-time.After(2 * time.Second):
		t.Fatal("owner's rollout goroutine did not reach soak within 2s")
	}

	haltRec := doHaltRollout(peer, tenantID, rolloutID)
	require.Equal(t, http.StatusOK, haltRec.Code, "halt served by the peer node must succeed: %s", haltRec.Body.String())

	// Give the owning node's goroutine time to notice the peer-persisted halt via its
	// next rolloutHaltPollInterval re-read, with margin past ring 1's full soak
	// duration — long enough that, absent the fix, the goroutine would have advanced
	// to ring 2.
	time.Sleep(500 * time.Millisecond)

	final, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, string(business.RolloutStatusHalted), string(final.Status))
	assert.Equal(t, "pre-release", final.CurrentRing,
		"the owning node's goroutine must never promote ring 2 after a peer-served halt")
	assert.Equal(t, 0, final.RingsCompleted,
		"no ring may be counted as completed after a peer-served halt")
}

// TestHaltRollout_StopsRingAdvancementFromPeerNode is the [REQUIRED TEST] named in
// Issue #3895's acceptance criteria for this exact scenario. It is a second
// instance of TestRollout_HaltOnPeerNodeStopsTheOwningNodesGoroutine's coverage,
// re-verified independently under the story's own test name: two *Server
// instances share one durable rolloutStore, runRollout is driven on node A, the
// halt request is served by node B, and ring advancement must stop with the
// durable status left halted — never overwritten back to in-progress by node A's
// goroutine. The underlying fix (Issue #3761: runRollout polls the shared store
// via rolloutShouldStop/waitOutSoak instead of relying solely on the per-process
// rolloutHaltChans channel) already landed on develop; this test locks that
// behavior in under the AC-mandated name so a regression here fails loudly.
func TestHaltRollout_StopsRingAdvancementFromPeerNode(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	// No stewards in either ring: absent the halt, ring 1 would soak, clear its
	// (denominator-zero) health gate, and promote to ring 2 well within the sleep
	// below — so promotion happening at all is unambiguous evidence the fix didn't
	// take effect.
	nodeA, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
	nodeA.rolloutHaltPollInterval = 20 * time.Millisecond
	nodeA.cfg.DeploymentRings.Rings[0].Soak = controllerconfig.Duration(300 * time.Millisecond)
	nodeA.cfg.DeploymentRings.Rings[1].Soak = controllerconfig.Duration(0)

	// nodeB models a different cluster node: it shares nodeA's rolloutStore (the
	// cross-node serialization point) but has never seen nodeA's in-process haltCh.
	nodeB := newMinimalServerForRollout(t)
	nodeB.cfg = nodeA.cfg
	nodeB.rolloutStore = rolloutStore

	rec := doStartRollout(nodeA, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code)
	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	select {
	case id := <-rolloutStore.soakC:
		require.Equal(t, rolloutID, id, "unexpected rollout entered soak")
	case <-time.After(2 * time.Second):
		t.Fatal("node A's rollout goroutine did not reach soak within 2s")
	}

	haltRec := doHaltRollout(nodeB, tenantID, rolloutID)
	require.Equal(t, http.StatusOK, haltRec.Code, "halt served by node B must succeed: %s", haltRec.Body.String())

	// Give node A's goroutine time to notice the peer-persisted halt via its next
	// rolloutHaltPollInterval re-read, with margin past ring 1's full soak
	// duration — long enough that, absent the fix, the goroutine would have
	// advanced to ring 2 and overwritten the halted status back to in-progress.
	time.Sleep(500 * time.Millisecond)

	final, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, string(business.RolloutStatusHalted), string(final.Status),
		"node A's goroutine must not overwrite the halted status back to in-progress")
	assert.Equal(t, "pre-release", final.CurrentRing,
		"node A's goroutine must never promote ring 2 after node B served the halt")
	assert.Equal(t, 0, final.RingsCompleted,
		"no ring may be counted as completed after a peer-served halt")
}

// haltPersistFailingStore wraps a *testRolloutStore and fails only the halt-status
// UpdateRolloutProgress call, letting every other write through unchanged. Simulates
// a durable-store outage landing exactly when an operator halts a rollout.
type haltPersistFailingStore struct {
	*testRolloutStore
}

func (s *haltPersistFailingStore) UpdateRolloutProgress(ctx context.Context, id string, status business.RolloutStatus, currentRing string, ringsCompleted int, haltedAt *time.Time, errorMsg string) error {
	if status == business.RolloutStatusHalted {
		return fmt.Errorf("simulated store outage")
	}
	return s.testRolloutStore.UpdateRolloutProgress(ctx, id, status, currentRing, ringsCompleted, haltedAt, errorMsg)
}

// TestRollout_Halt_ReportsFailureWhenTheHaltCannotBePersisted is the [REQUIRED TEST]
// for Issue #3761: a halt whose store write fails must answer 500 HALT_PERSIST_ERROR,
// not report success while the halt silently did not happen.
func TestRollout_Halt_ReportsFailureWhenTheHaltCannotBePersisted(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
	server.cfg.DeploymentRings.Rings[0].Soak = controllerconfig.Duration(30 * time.Second)
	server.cfg.DeploymentRings.Rings[1].Soak = controllerconfig.Duration(30 * time.Second)
	server.rolloutStore = &haltPersistFailingStore{testRolloutStore: rolloutStore}

	rec := doStartRollout(server, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code)
	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	select {
	case id := <-rolloutStore.soakC:
		require.Equal(t, rolloutID, id, "unexpected rollout entered soak")
	case <-time.After(2 * time.Second):
		t.Fatal("rollout goroutine did not reach soak within 2s")
	}

	haltRec := doHaltRollout(server, tenantID, rolloutID)
	require.Equal(t, http.StatusInternalServerError, haltRec.Code,
		"a halt that fails to persist must not report success: %s", haltRec.Body.String())

	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(haltRec.Body).Decode(&errResp))
	assert.Equal(t, "HALT_PERSIST_ERROR", errResp.Error.Code)

	stored, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, string(business.RolloutStatusInProgress), string(stored.Status),
		"a halt that fails to persist must not be reflected in the store")
}

// unreadableAfterNStore wraps a *testRolloutStore and fails every GetRollout call
// after the first N succeed, simulating a store outage that starts partway through
// an already-running rollout.
type unreadableAfterNStore struct {
	*testRolloutStore
	remaining int32
}

func (s *unreadableAfterNStore) GetRollout(ctx context.Context, id string) (*business.RolloutRecord, error) {
	if atomic.AddInt32(&s.remaining, -1) < 0 {
		return nil, fmt.Errorf("simulated store outage")
	}
	return s.testRolloutStore.GetRollout(ctx, id)
}

// TestRollout_UnreadableStatusStopsTheRollout is the [REQUIRED TEST] for Issue #3761:
// runRollout must fail closed when it cannot re-read the rollout record — treating an
// unreadable status the same as a peer-served halt — rather than plough ahead across
// rings it can no longer confirm are still authorized to run. With no stewards in
// either ring, both rings would clear their health gate trivially and the rollout
// would reach RolloutStatusCompleted well within the sleep below if the outage were
// ignored, so completion at all is unambiguous evidence the fail-closed check didn't
// fire.
func TestRollout_UnreadableStatusStopsTheRollout(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	owner, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
	owner.rolloutHaltPollInterval = 20 * time.Millisecond
	owner.cfg.DeploymentRings.Rings[0].Soak = controllerconfig.Duration(150 * time.Millisecond)
	owner.cfg.DeploymentRings.Rings[1].Soak = controllerconfig.Duration(0)
	// Exactly one successful GetRollout: the pre-ring-1 check. Every subsequent
	// re-read (the first soak poll tick onward) fails.
	owner.rolloutStore = &unreadableAfterNStore{testRolloutStore: rolloutStore, remaining: 1}

	rec := doStartRollout(owner, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code)
	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	select {
	case id := <-rolloutStore.soakC:
		require.Equal(t, rolloutID, id, "unexpected rollout entered soak")
	case <-time.After(2 * time.Second):
		t.Fatal("owner's rollout goroutine did not reach soak within 2s")
	}

	// Long enough for both rings to have completed normally (soak 150ms + 0, plus
	// health-query/store overhead) had the read failure not stopped the goroutine.
	time.Sleep(400 * time.Millisecond)

	final, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, string(business.RolloutStatusInProgress), string(final.Status),
		"an unreadable rollout record must stop the goroutine, not let it reach completed")
	assert.Equal(t, "pre-release", final.CurrentRing,
		"ring 2 must never start once the rollout record becomes unreadable")
	assert.Equal(t, 0, final.RingsCompleted)
}

// TestRollout_Halt_CrossTenantForbidden verifies that a scoped caller cannot halt a rollout
// owned by another tenant. Supplying a victim tenant's rollout ID to POST /halt must return
// the same 404 ROLLOUT_NOT_FOUND as a genuinely unknown rollout ID (Issue #4335) — not a
// distinguishable 403 — and must not modify the victim's record. This mirrors the GET
// cross-tenant guard (TestRollout_GetStatus_CrossTenant) for the halt path.
func TestRollout_Halt_CrossTenantForbidden(t *testing.T) {
	server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))

	// Seed an in-progress rollout owned by tenant-b.
	require.NoError(t, rolloutStore.CreateRollout(context.Background(), &business.RolloutRecord{
		ID:            "other-rollout",
		TenantID:      "tenant-b",
		TargetVersion: "v0.5.21",
		CurrentRing:   "pre-release",
		Status:        business.RolloutStatusInProgress,
		StartedAt:     time.Now().UTC(),
		RingsTotal:    2,
	}))

	// Caller is tenant-a — must be refused, indistinguishably from not-found.
	rec := doHaltRollout(server, "tenant-a", "other-rollout")
	assert.Equal(t, http.StatusNotFound, rec.Code, "cross-tenant halt must be refused: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "ROLLOUT_NOT_FOUND")

	// The victim's rollout must not have been halted.
	stored, err := rolloutStore.GetRollout(context.Background(), "other-rollout")
	require.NoError(t, err)
	assert.Equal(t, string(business.RolloutStatusInProgress), string(stored.Status),
		"cross-tenant halt must not modify the victim's rollout status")
	assert.Nil(t, stored.HaltedAt, "cross-tenant halt must not stamp halted_at on the victim's record")
}

// TestRollout_Halt_NotFound verifies that POST /api/v1/rollout/{rollout_id}/halt returns
// 404 ROLLOUT_NOT_FOUND for an unknown rollout ID. This mirrors TestRollout_GetStatus_NotFound
// for the halt path.
func TestRollout_Halt_NotFound(t *testing.T) {
	server, _, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))

	rec := doHaltRollout(server, "tenant-a", "nonexistent-rollout-id")
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Contains(t, rec.Body.String(), "ROLLOUT_NOT_FOUND")
}

// TestRollout_Halt_IdempotentOnTerminal verifies that halting a rollout that is already in a
// terminal state (halted or completed) returns 200 with the current status and does not modify
// the record. This covers the already-terminal short-circuit in handleHaltRollout.
func TestRollout_Halt_IdempotentOnTerminal(t *testing.T) {
	const tenantID = "tenant-a"

	cases := []struct {
		name   string
		status business.RolloutStatus
	}{
		{"already halted", business.RolloutStatusHalted},
		{"already completed", business.RolloutStatusCompleted},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))

			// Seed a rollout already in a terminal state with distinguishing fields that must
			// survive an idempotent halt untouched.
			haltedAt := time.Now().UTC().Add(-time.Hour)
			require.NoError(t, rolloutStore.CreateRollout(context.Background(), &business.RolloutRecord{
				ID:             "terminal-rollout",
				TenantID:       tenantID,
				TargetVersion:  "v0.5.21",
				CurrentRing:    "stable",
				RingsCompleted: 2,
				RingsTotal:     2,
				Status:         tc.status,
				StartedAt:      time.Now().UTC().Add(-2 * time.Hour),
				HaltedAt:       &haltedAt,
				Error:          "original terminal reason",
			}))

			rec := doHaltRollout(server, tenantID, "terminal-rollout")
			require.Equal(t, http.StatusOK, rec.Code, "idempotent halt must return 200: %s", rec.Body.String())

			// The response must echo the existing terminal status, not force it to halted.
			var wrapper struct {
				Data startRolloutResponse `json:"data"`
			}
			require.NoError(t, json.NewDecoder(rec.Body).Decode(&wrapper))
			assert.Equal(t, string(tc.status), wrapper.Data.Status,
				"idempotent halt must report the existing terminal status")

			// The stored record must be unmodified: status, halted_at, and error preserved.
			stored, err := rolloutStore.GetRollout(context.Background(), "terminal-rollout")
			require.NoError(t, err)
			assert.Equal(t, string(tc.status), string(stored.Status),
				"idempotent halt must not change a terminal rollout's status")
			require.NotNil(t, stored.HaltedAt)
			assert.Equal(t, haltedAt, *stored.HaltedAt, "idempotent halt must not overwrite halted_at")
			assert.Equal(t, "original terminal reason", stored.Error,
				"idempotent halt must not overwrite the original terminal reason")
			assert.Equal(t, 2, stored.RingsCompleted, "idempotent halt must not change rings_completed")
		})
	}
}

// TestRollout_RequiresRolloutStore verifies that POST /api/v1/rollout returns 503 when
// the rollout store is not configured.
func TestRollout_RequiresRolloutStore(t *testing.T) {
	server := newMinimalServerForRollout(t)
	// rolloutStore is nil — not configured.

	rec := doStartRollout(server, "tenant-a", "v0.5.21")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Contains(t, rec.Body.String(), "ROLLOUT_STORE_UNAVAILABLE")
}

// TestRollout_GetStatus_NotFound verifies that GET /api/v1/rollout/{rollout_id} returns
// 404 for an unknown rollout ID.
func TestRollout_GetStatus_NotFound(t *testing.T) {
	server, _, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))

	rec := doGetRollout(server, "tenant-a", "nonexistent-rollout-id")
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Contains(t, rec.Body.String(), "ROLLOUT_NOT_FOUND")
}

// TestRollout_GetStatus_CrossTenant verifies that a caller cannot read rollouts from
// another tenant. [REQUIRED TEST] Issue #4335: refused indistinguishably from
// not-found (404 ROLLOUT_NOT_FOUND), not a distinguishable 403.
func TestRollout_GetStatus_CrossTenant(t *testing.T) {
	server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))

	// Seed a rollout owned by tenant-b.
	require.NoError(t, rolloutStore.CreateRollout(context.Background(), &business.RolloutRecord{
		ID:            "other-rollout",
		TenantID:      "tenant-b",
		TargetVersion: "v0.5.21",
		Status:        business.RolloutStatusInProgress,
		StartedAt:     time.Now().UTC(),
		RingsTotal:    2,
	}))

	// Caller is tenant-a — must be refused, indistinguishably from not-found.
	rec := doGetRollout(server, "tenant-a", "other-rollout")
	assert.Equal(t, http.StatusNotFound, rec.Code)
	assert.Contains(t, rec.Body.String(), "ROLLOUT_NOT_FOUND")
}

// TestRollout_Start_CrossTenantRejected verifies that a scoped (non-admin) caller cannot
// start a rollout attributed to another tenant by supplying req.TenantID. The override must
// be rejected with 403 CROSS_TENANT so orchestration cannot be driven against a victim
// tenant's fleet.
func TestRollout_Start_CrossTenantRejected(t *testing.T) {
	server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))

	// tenant-a caller attempts to start a rollout for tenant-b.
	body := startRolloutRequest{TargetVersion: "v0.5.21", TenantID: "tenant-b"}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout", bytes.NewReader(b))
	req = withScopedPrincipal(req, "tenant-a")
	rec := httptest.NewRecorder()
	server.handleStartRollout(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code, "cross-tenant start must be forbidden: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "CROSS_TENANT")

	// No rollout may have been created for the victim tenant.
	rollouts, err := rolloutStore.ListRolloutsByTenant(context.Background(), "tenant-b")
	require.NoError(t, err)
	assert.Empty(t, rollouts, "no rollout record may be created for the victim tenant")
}

// TestRollout_Start_AdminCrossTenantAllowed verifies that an admin mTLS principal may start
// a rollout for an explicit tenant via req.TenantID (the legitimate admin path).
func TestRollout_Start_AdminCrossTenantAllowed(t *testing.T) {
	server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-b"))

	body := startRolloutRequest{TargetVersion: "v0.5.21", TenantID: "tenant-b"}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout", bytes.NewReader(b))
	req = withAdminPrincipal(req)
	rec := httptest.NewRecorder()
	server.handleStartRollout(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code, "admin cross-tenant start must be accepted: %s", rec.Body.String())

	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	// The rollout must be attributed to the requested tenant.
	finalRecord := waitForRolloutStatus(t, rolloutStore, rolloutID, 500*time.Millisecond)
	assert.Equal(t, "tenant-b", finalRecord.TenantID, "admin-supplied tenant_id must own the rollout")
}

// ── [REQUIRED TEST] Session-principal cross-tenant isolation (Issue #3143) ───────

// TestRollout_Start_SessionPrincipal_CrossTenantRejected is the required AC test for
// Issue #3143: a web-session caller scoped to tenant-a carries GlobalScope=true (the
// middleware hardcodes it) and must still be refused when it targets tenant-b via
// req.TenantID. Under the previous "!principal.GlobalScope" guard this request was
// accepted and drove orchestration against the victim tenant's fleet; the tenant-subtree
// guard makes the flag irrelevant. withScopedPrincipal (GlobalScope=false) cannot detect
// a reversion, so this test injects the session-shaped principal explicitly.
func TestRollout_Start_SessionPrincipal_CrossTenantRejected(t *testing.T) {
	server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))

	body := startRolloutRequest{TargetVersion: "v0.5.21", TenantID: "tenant-b"}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout", bytes.NewReader(b))
	req = withSessionPrincipal(req, "tenant-a")
	rec := httptest.NewRecorder()

	server.handleStartRollout(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"session principal scoped to tenant-a must not start a rollout for tenant-b: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "CROSS_TENANT")

	// No rollout may exist for the victim tenant, and none may have been misattributed
	// to the caller's own tenant either.
	victimRollouts, err := rolloutStore.ListRolloutsByTenant(context.Background(), "tenant-b")
	require.NoError(t, err)
	assert.Empty(t, victimRollouts, "no rollout record may be created for the victim tenant")
	callerRollouts, err := rolloutStore.ListRolloutsByTenant(context.Background(), "tenant-a")
	require.NoError(t, err)
	assert.Empty(t, callerRollouts, "a rejected cross-tenant start must not create any rollout")
}

// TestRollout_Start_SessionPrincipal_OwnSubtreeAllowed verifies the fix does not
// over-restrict: a session principal scoped to msp-a may start a rollout for a
// descendant tenant, which is inside its authorized subtree.
func TestRollout_Start_SessionPrincipal_OwnSubtreeAllowed(t *testing.T) {
	server, rolloutStore, _ := setupRolloutServer(t, "msp-a", ringMember("client-1"))
	withRealTenantManager(t, server)
	seedTenantTree(t, server)

	body := startRolloutRequest{TargetVersion: "v0.5.21", TenantID: "client-1"}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout", bytes.NewReader(b))
	req = withSessionPrincipal(req, "msp-a")
	rec := httptest.NewRecorder()

	server.handleStartRollout(rec, req)

	require.Equal(t, http.StatusAccepted, rec.Code,
		"session principal scoped to tenant-a must start a rollout for its descendant tenant: %s", rec.Body.String())

	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	finalRecord := waitForRolloutStatus(t, rolloutStore, rolloutID, 500*time.Millisecond)
	assert.Equal(t, "client-1", finalRecord.TenantID,
		"the rollout must be attributed to the requested descendant tenant")
}

// TestRollout_CompletesWhenAllRingsStewardsOnVersion verifies that when all stewards
// are already on the target version the rollout completes without halting.
func TestRollout_CompletesWhenAllRingsStewardsOnVersion(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	stewards := []fleet.StewardData{
		{
			ID:       "s1",
			TenantID: tenantID,
			Status:   "online",
			DNAAttributes: map[string]string{
				"deployment_ring": "pre-release",
				"steward.version": targetVersion,
			},
		},
		{
			ID:       "s2",
			TenantID: tenantID,
			Status:   "online",
			DNAAttributes: map[string]string{
				"deployment_ring": "stable",
				"steward.version": targetVersion,
			},
		},
	}
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, stewards)

	rec := doStartRollout(server, tenantID, targetVersion)
	require.Equal(t, http.StatusAccepted, rec.Code)

	rolloutID := parseStartRolloutID(t, rec)
	require.NotEmpty(t, rolloutID)

	finalRecord := waitForRolloutStatus(t, rolloutStore, rolloutID, 500*time.Millisecond)

	assert.Equal(t, string(business.RolloutStatusCompleted), string(finalRecord.Status),
		"rollout must complete when all ring stewards are already on the target version")
	assert.Equal(t, 2, finalRecord.RingsCompleted)
}

// TestRollout_GetStatus_FleetQueryFailure verifies that when the fleet health query fails
// for an in-progress rollout, handleGetRollout does NOT report deceptively healthy all-zero
// metrics. Instead it flags the health metrics as unavailable so operators cannot mistake a
// query failure for a healthy ring with no failures. The record itself is still returned 200.
func TestRollout_GetStatus_FleetQueryFailure(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))

	// Seed an in-progress rollout sitting on a current ring so the live-metrics branch runs.
	require.NoError(t, rolloutStore.CreateRollout(context.Background(), &business.RolloutRecord{
		ID:            "in-progress-rollout",
		TenantID:      tenantID,
		TargetVersion: targetVersion,
		CurrentRing:   "pre-release",
		Status:        business.RolloutStatusInProgress,
		StartedAt:     time.Now().UTC(),
		RingsTotal:    2,
	}))

	// Swap in a fleet query that always fails (real interface impl, not a mock).
	server.fleetQuery = &failingFleetQuery{}

	rec := doGetRollout(server, tenantID, "in-progress-rollout")
	require.Equal(t, http.StatusOK, rec.Code, "status must still return 200 with the record: %s", rec.Body.String())

	var wrapper struct {
		Data rolloutStatusResponse `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&wrapper))
	resp := wrapper.Data

	assert.False(t, resp.HealthMetricsAvailable,
		"health_metrics_available must be false when the fleet query fails")
	assert.NotEmpty(t, resp.HealthMetricsError,
		"health_metrics_error must explain that metrics are unavailable")
	// The zeroed metrics must not be presented as authoritative healthy values.
	assert.Zero(t, resp.OnVersionPct, "on_version_pct must not be fabricated on query failure")
	assert.Zero(t, resp.FailedCount, "failed_count must not be fabricated on query failure")
	assert.Zero(t, resp.PendingCount, "pending_count must not be fabricated on query failure")
}

// TestRollout_GetStatus_FleetQuerySuccessFlagsAvailable verifies the positive path: when the
// fleet query succeeds for an in-progress rollout, health_metrics_available is true.
func TestRollout_GetStatus_FleetQuerySuccessFlagsAvailable(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"

	stewards := []fleet.StewardData{
		{
			ID:       "steward-ok",
			TenantID: tenantID,
			Status:   "online",
			DNAAttributes: map[string]string{
				"deployment_ring": "pre-release",
				"steward.version": targetVersion,
			},
		},
	}
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, stewards)

	require.NoError(t, rolloutStore.CreateRollout(context.Background(), &business.RolloutRecord{
		ID:            "in-progress-ok",
		TenantID:      tenantID,
		TargetVersion: targetVersion,
		CurrentRing:   "pre-release",
		Status:        business.RolloutStatusInProgress,
		StartedAt:     time.Now().UTC(),
		RingsTotal:    2,
	}))

	rec := doGetRollout(server, tenantID, "in-progress-ok")
	require.Equal(t, http.StatusOK, rec.Code, "status must return 200: %s", rec.Body.String())

	var wrapper struct {
		Data rolloutStatusResponse `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&wrapper))
	resp := wrapper.Data

	assert.True(t, resp.HealthMetricsAvailable,
		"health_metrics_available must be true when the fleet query succeeds")
	assert.Empty(t, resp.HealthMetricsError, "no error message on a successful query")
	assert.Equal(t, float64(100), resp.OnVersionPct, "the single on-version steward yields 100%%")
}

// TestRollout_InvalidVersionRejected verifies that a malformed target_version returns 400.
func TestRollout_InvalidVersionRejected(t *testing.T) {
	server, _, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))

	rec := doStartRollout(server, "tenant-a", "not-a-semver")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "INVALID_VERSION")
}

// TestRollout_Start_InvalidBodyRejected verifies that POST /api/v1/rollout returns
// 400 INVALID_BODY when the request body is not decodable JSON. This exercises the
// json.NewDecoder decode-error branch in handleStartRollout, and asserts that no
// rollout record is created for a request that never got past body parsing.
func TestRollout_Start_InvalidBodyRejected(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))

	// Malformed JSON: unterminated object, missing quotes — Decode must fail.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout",
		bytes.NewReader([]byte("{not valid json")))
	req = withScopedPrincipal(req, tenantID)
	rec := httptest.NewRecorder()
	server.handleStartRollout(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code,
		"malformed body must return 400: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "INVALID_BODY")

	// A request rejected at body parsing must not have created any rollout record.
	rollouts, err := rolloutStore.ListRolloutsByTenant(context.Background(), tenantID)
	require.NoError(t, err)
	assert.Empty(t, rollouts, "no rollout record may be created for an undecodable body")
}

// TestRollout_Start_MissingTargetVersionRejected verifies that POST /api/v1/rollout
// returns 400 MISSING_FIELDS when the body decodes but target_version is empty. This
// exercises the required-field guard that sits between body decoding and version-format
// validation, and confirms an empty target_version is rejected as missing (not as an
// invalid version).
func TestRollout_Start_MissingTargetVersionRejected(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))

	// Well-formed JSON that omits target_version entirely.
	req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout",
		bytes.NewReader([]byte(`{"tenant_id":"tenant-a"}`)))
	req = withScopedPrincipal(req, tenantID)
	rec := httptest.NewRecorder()
	server.handleStartRollout(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code,
		"missing target_version must return 400: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "MISSING_FIELDS")

	rollouts, err := rolloutStore.ListRolloutsByTenant(context.Background(), tenantID)
	require.NoError(t, err)
	assert.Empty(t, rollouts, "no rollout record may be created when target_version is missing")
}

// TestRollout_Start_NoRingsConfigured verifies that POST /api/v1/rollout returns
// 500 NO_RINGS when the controller has an explicitly empty deployment ring set. A
// rollout is impossible without rings, and effectiveRings surfaces an operator-declared
// empty set rather than silently masking it with the four-ring default — so this branch
// covers a real operational misconfiguration, not dead code.
func TestRollout_Start_NoRingsConfigured(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))

	// Explicitly configure an empty ring set (non-nil, zero rings).
	server.cfg.DeploymentRings = &controllerconfig.DeploymentRingConfig{
		Rings: []controllerconfig.RingSpec{},
	}

	rec := doStartRollout(server, tenantID, "v0.5.21")
	assert.Equal(t, http.StatusInternalServerError, rec.Code,
		"a rollout with no rings configured must return 500: %s", rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NO_RINGS")

	// No rollout record may be created when there are no rings to advance through.
	rollouts, err := rolloutStore.ListRolloutsByTenant(context.Background(), tenantID)
	require.NoError(t, err)
	assert.Empty(t, rollouts, "no rollout record may be created when no rings are configured")
}

// --- Any-node service tests (Issue #3761, ADR-031 Decision 1) ---

// TestRolloutHandlers_SucceedOnNonAuthoritativeNode is the [REQUIRED TEST] for
// handlers_rollout.go. handleStartRollout and handleHaltRollout used to return 503
// and make no s.rolloutStore writes when the serving node held no lease-backed
// leadership (the former partition gate, Issue #3540). Any-node service means every
// cluster node accepts these writes — the shared rollout store is the serialization
// point, not leadership — so both handlers, driven against a real and deliberately
// non-authoritative *ha.Manager (ClusterMode, no lease ever acquired), must reach
// the existing logic and durably mutate the store.
func TestRolloutHandlers_SucceedOnNonAuthoritativeNode(t *testing.T) {
	t.Run("handleStartRollout creates the rollout record", func(t *testing.T) {
		server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))
		server.haManager = newNonAuthoritativeHAManager(t)

		rec := doStartRollout(server, "tenant-a", "v1.2.3")

		// 202 Accepted confirms the handler reached the existing start logic.
		require.Equal(t, http.StatusAccepted, rec.Code,
			"start must succeed regardless of leadership: %s", rec.Body.String())

		all, err := rolloutStore.ListRolloutsByTenant(context.Background(), "tenant-a")
		require.NoError(t, err)
		assert.Len(t, all, 1, "rolloutStore must be written from a non-authoritative node")
	})

	t.Run("handleHaltRollout halts the pre-seeded rollout", func(t *testing.T) {
		server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))

		// Pre-seed an in-progress rollout record so we can verify it IS mutated.
		const rolloutID = "pre-seeded-rollout"
		require.NoError(t, rolloutStore.CreateRollout(context.Background(), &business.RolloutRecord{
			ID:            rolloutID,
			TenantID:      "tenant-a",
			TargetVersion: "v1.2.3",
			CurrentRing:   "pre-release",
			Status:        business.RolloutStatusInProgress,
			StartedAt:     time.Now().UTC(),
		}))

		server.haManager = newNonAuthoritativeHAManager(t)

		rec := doHaltRollout(server, "tenant-a", rolloutID)

		require.Equal(t, http.StatusOK, rec.Code,
			"halt must succeed regardless of leadership: %s", rec.Body.String())

		record, err := rolloutStore.GetRollout(context.Background(), rolloutID)
		require.NoError(t, err)
		assert.Equal(t, business.RolloutStatusHalted, record.Status,
			"rolloutStore must record the halt from a non-authoritative node")
	})
}

// TestRolloutHandlers_SucceedOnAuthoritativeNode is the mirror case: a real,
// deliberately authoritative *ha.Manager (SingleServerMode) must also reach the
// existing start logic unchanged — removing the gate must not have broken the
// leader path either.
func TestRolloutHandlers_SucceedOnAuthoritativeNode(t *testing.T) {
	server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-a"))
	server.haManager = newAuthoritativeHAManager(t)

	rec := doStartRollout(server, "tenant-a", "v1.2.3")

	require.Equal(t, http.StatusAccepted, rec.Code,
		"start must succeed on an authoritative node: %s", rec.Body.String())

	all, err := rolloutStore.ListRolloutsByTenant(context.Background(), "tenant-a")
	require.NoError(t, err)
	assert.Len(t, all, 1, "an authoritative node must still create the rollout record")
}

// attachRolloutAuditManager wires a real audit manager over real test storage.
func attachRolloutAuditManager(t *testing.T, server *Server) *audit.Manager {
	t.Helper()
	mgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Stop(context.Background()) })
	server.auditManager = mgr
	return mgr
}

func queryRolloutAudit(t *testing.T, mgr *audit.Manager, tenantID, action string) []*business.AuditEntry {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, mgr.Flush(ctx))
	entries, err := mgr.QueryEntries(ctx, &business.AuditFilter{TenantID: tenantID, Actions: []string{action}})
	require.NoError(t, err)
	return entries
}

// TestRollout_StartIsAuditedAndRecordsInitiator verifies that starting a rollout records
// one audit entry naming the principal and stores the principal as InitiatedBy.
func TestRollout_StartIsAuditedAndRecordsInitiator(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
	mgr := attachRolloutAuditManager(t, server)

	rec := doStartRollout(server, tenantID, "v0.5.21")
	require.Equal(t, http.StatusAccepted, rec.Code)
	rolloutID := parseStartRolloutID(t, rec)

	stored, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, "api-key:"+tenantID, stored.InitiatedBy)

	entries := queryRolloutAudit(t, mgr, tenantID, "rollout_started")
	require.Len(t, entries, 1)
	assert.Equal(t, "api-key:"+tenantID, entries[0].UserID)
	assert.Equal(t, rolloutID, entries[0].ResourceID)
	assert.Equal(t, business.AuditEventConfiguration, entries[0].EventType)
	assert.Equal(t, business.AuditSeverityHigh, entries[0].Severity)
	assert.Equal(t, "v0.5.21", entries[0].Details["target_version"])
	assert.Equal(t, tenantID, entries[0].Details["tenant_id"])
}

// TestRollout_HaltIsAuditedOnce verifies that an operator halt records one entry and
// that halting an already-halted rollout records none.
func TestRollout_HaltIsAuditedOnce(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
	server.cfg.DeploymentRings.Rings[0].Soak = controllerconfig.Duration(30 * time.Second)
	server.cfg.DeploymentRings.Rings[1].Soak = controllerconfig.Duration(30 * time.Second)
	mgr := attachRolloutAuditManager(t, server)

	rec := doStartRollout(server, tenantID, "v0.5.21")
	require.Equal(t, http.StatusAccepted, rec.Code)
	rolloutID := parseStartRolloutID(t, rec)
	select {
	case <-rolloutStore.soakC:
	case <-time.After(2 * time.Second):
		t.Fatal("rollout goroutine did not reach soak within 2s")
	}

	require.Equal(t, http.StatusOK, doHaltRollout(server, tenantID, rolloutID).Code)
	entries := queryRolloutAudit(t, mgr, tenantID, "rollout_halted")
	require.Len(t, entries, 1)
	assert.Equal(t, "api-key:"+tenantID, entries[0].UserID)
	assert.Equal(t, rolloutID, entries[0].ResourceID)

	require.Equal(t, http.StatusOK, doHaltRollout(server, tenantID, rolloutID).Code)
	assert.Len(t, queryRolloutAudit(t, mgr, tenantID, "rollout_halted"), 1,
		"halting an already-halted rollout must not record a second event")
}

// --- Owner node and startup sweep (Issue #5976) ---

// newRolloutHAManager returns a real single-server ha.Manager whose local node ID is
// nodeID, which stands in for a controller node's stable CFGMS_NODE_ID.
func newRolloutHAManager(t *testing.T, nodeID string) *ha.Manager {
	t.Helper()
	cfg := ha.DefaultConfig()
	cfg.Mode = ha.SingleServerMode
	cfg.Node.ID = nodeID
	manager, err := ha.NewManager(cfg, logging.NewNoopLogger(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, manager.Stop(context.Background())) })
	return manager
}

func seedSweepRollout(t *testing.T, store business.RolloutStore, id, owner string, status business.RolloutStatus) {
	t.Helper()
	require.NoError(t, store.CreateRollout(context.Background(), &business.RolloutRecord{
		ID:             id,
		TenantID:       "tenant-" + id,
		TargetVersion:  "v9.9.9",
		CurrentRing:    "stable",
		RingsCompleted: 1,
		RingsTotal:     2,
		Status:         status,
		StartedAt:      time.Now().UTC().Add(-time.Minute),
		OwnerNodeID:    owner,
	}))
}

// TestStartRollout_RecordsOwnerNode proves the advancing node's ID is persisted on
// the record, which the startup sweep keys on.
func TestStartRollout_RecordsOwnerNode(t *testing.T) {
	const tenantID = "tenant-a"
	cases := []struct {
		name      string
		haManager func(t *testing.T) *ha.Manager
		wantOwner string
	}{
		{"with an HA manager the local node ID", func(t *testing.T) *ha.Manager { return newRolloutHAManager(t, "node-a-0001") }, "node-a-0001"},
		{"without an HA manager the owner is empty", func(*testing.T) *ha.Manager { return nil }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
			server.haManager = tc.haManager(t)

			rec := doStartRollout(server, tenantID, "v1.2.3")
			require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
			rolloutID := parseStartRolloutID(t, rec)
			waitForRolloutStatus(t, rolloutStore, rolloutID, 5*time.Second)

			got, err := rolloutStore.GetRollout(context.Background(), rolloutID)
			require.NoError(t, err)
			assert.Equal(t, tc.wantOwner, got.OwnerNodeID)
		})
	}
}

// TestHaltOrphanedRollouts_HaltsOnlyLocalNodeInProgress is the [REQUIRED TEST] for the
// sweep: node A halts its own in-progress rollout with the recorded reason and a
// HaltedAt, and leaves a peer's in-progress rollout and its own completed rollout alone.
func TestHaltOrphanedRollouts_HaltsOnlyLocalNodeInProgress(t *testing.T) {
	server := newMinimalServerForRollout(t)
	store := newTestRolloutStore()
	server.rolloutStore = store
	server.haManager = newRolloutHAManager(t, "node-a-0001")

	seedSweepRollout(t, store, "owned-active", "node-a-0001", business.RolloutStatusInProgress)
	seedSweepRollout(t, store, "owned-active-2", "node-a-0001", business.RolloutStatusInProgress)
	seedSweepRollout(t, store, "peer-active", "node-b-0002", business.RolloutStatusInProgress)
	seedSweepRollout(t, store, "owned-done", "node-a-0001", business.RolloutStatusCompleted)
	ctx := context.Background()
	peerBefore, err := store.GetRollout(ctx, "peer-active")
	require.NoError(t, err)
	doneBefore, err := store.GetRollout(ctx, "owned-done")
	require.NoError(t, err)

	halted, err := server.HaltOrphanedRollouts(ctx)
	require.NoError(t, err)
	assert.Equal(t, 2, halted)

	for _, id := range []string{"owned-active", "owned-active-2"} {
		got, err := store.GetRollout(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, business.RolloutStatusHalted, got.Status)
		assert.Equal(t, "advancing node stopped", got.Error)
		require.NotNil(t, got.HaltedAt)
		assert.Equal(t, "stable", got.CurrentRing, "ring progress is preserved")
		assert.Equal(t, 1, got.RingsCompleted, "ring progress is preserved")
	}
	peerAfter, err := store.GetRollout(ctx, "peer-active")
	require.NoError(t, err)
	assert.Equal(t, peerBefore, peerAfter, "a peer node's rollout is never touched")
	doneAfter, err := store.GetRollout(ctx, "owned-done")
	require.NoError(t, err)
	assert.Equal(t, doneBefore, doneAfter, "a completed rollout is never touched")

	again, err := server.HaltOrphanedRollouts(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, again, "the sweep is idempotent")
}

// TestHaltOrphanedRollouts_NoHAManagerSweepsEmptyOwner covers a single server without an
// HA manager: the owner is empty, so only empty-owner rollouts are halted.
func TestHaltOrphanedRollouts_NoHAManagerSweepsEmptyOwner(t *testing.T) {
	server := newMinimalServerForRollout(t)
	store := newTestRolloutStore()
	server.rolloutStore = store

	seedSweepRollout(t, store, "no-owner", "", business.RolloutStatusInProgress)
	seedSweepRollout(t, store, "other-owner", "node-b-0002", business.RolloutStatusInProgress)

	halted, err := server.HaltOrphanedRollouts(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, halted)

	got, err := store.GetRollout(context.Background(), "no-owner")
	require.NoError(t, err)
	assert.Equal(t, business.RolloutStatusHalted, got.Status)
	other, err := store.GetRollout(context.Background(), "other-owner")
	require.NoError(t, err)
	assert.Equal(t, business.RolloutStatusInProgress, other.Status)
}

func TestHaltOrphanedRollouts_NoStoreIsNoop(t *testing.T) {
	server := newMinimalServerForRollout(t)
	halted, err := server.HaltOrphanedRollouts(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, halted)
}

// failingRolloutStore fails the calls a store outage would fail, delegating the rest.
type failingRolloutStore struct {
	*testRolloutStore
	failList     bool
	failUpdateID string
}

func (f *failingRolloutStore) ListInProgressRollouts(ctx context.Context) ([]*business.RolloutRecord, error) {
	if f.failList {
		return nil, fmt.Errorf("store unavailable")
	}
	return f.testRolloutStore.ListInProgressRollouts(ctx)
}

func (f *failingRolloutStore) UpdateRolloutProgress(ctx context.Context, id string, status business.RolloutStatus, ring string, done int, haltedAt *time.Time, msg string) error {
	if id == f.failUpdateID {
		return fmt.Errorf("write failed")
	}
	return f.testRolloutStore.UpdateRolloutProgress(ctx, id, status, ring, done, haltedAt, msg)
}

func TestHaltOrphanedRollouts_StoreErrors(t *testing.T) {
	t.Run("a list failure is returned", func(t *testing.T) {
		server := newMinimalServerForRollout(t)
		server.rolloutStore = &failingRolloutStore{testRolloutStore: newTestRolloutStore(), failList: true}
		halted, err := server.HaltOrphanedRollouts(context.Background())
		require.Error(t, err)
		assert.Equal(t, 0, halted)
	})

	t.Run("one failed halt does not stop the others", func(t *testing.T) {
		server := newMinimalServerForRollout(t)
		inner := newTestRolloutStore()
		server.rolloutStore = &failingRolloutStore{testRolloutStore: inner, failUpdateID: "bad"}
		seedSweepRollout(t, inner, "bad", "", business.RolloutStatusInProgress)
		seedSweepRollout(t, inner, "good", "", business.RolloutStatusInProgress)

		halted, err := server.HaltOrphanedRollouts(context.Background())
		require.Error(t, err)
		assert.Equal(t, 1, halted)
		good, getErr := inner.GetRollout(context.Background(), "good")
		require.NoError(t, getErr)
		assert.Equal(t, business.RolloutStatusHalted, good.Status)
		bad, getErr := inner.GetRollout(context.Background(), "bad")
		require.NoError(t, getErr)
		assert.Equal(t, business.RolloutStatusInProgress, bad.Status)
	})
}

// ---- Rollout start approval check (Issue #6053) ----

const rolloutApprovalVersion = "v1.2.3"

// rolloutApprovalSteward is a steward in the pre-release ring that reports the
// platform and arch of the binary it runs.
func rolloutApprovalSteward(id, tenantID, platform, arch string) fleet.StewardData {
	return fleet.StewardData{
		ID: id, TenantID: tenantID, Status: "online",
		DNAAttributes: map[string]string{
			"deployment_ring": "pre-release", "runtime_os": platform, "runtime_arch": arch,
		},
	}
}

// setupRolloutApprovalServer is setupRolloutServer plus a real blob store and a
// durable approval store.
func setupRolloutApprovalServer(t *testing.T, tenantID string, stewards []fleet.StewardData) (*Server, *testRolloutStore) {
	t.Helper()
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, stewards)
	server.blobStore = newFSBlobStore(t)
	wireTestStewardBinaryApprovalStore(t, server)
	return server, rolloutStore
}

// rolloutRecords counts the rollout records a test store holds.
type rolloutRecords struct{ store *testRolloutStore }

func (f rolloutRecords) count() int {
	f.store.mu.RLock()
	defer f.store.mu.RUnlock()
	return len(f.store.records)
}

// putRolloutBinary stores a steward binary and, when approved, records an approval
// for the SHA-256 of its bytes.
func putRolloutBinary(t *testing.T, server *Server, blobTenant, platform, arch string, approved bool) {
	t.Helper()
	if approved {
		publishApprovedBinary(t, server, blobTenant, rolloutApprovalVersion, platform, arch)
		return
	}
	publishUnapprovedBinary(t, server, blobTenant, rolloutApprovalVersion, platform, arch)
}

func TestRolloutStartRefusesUnapprovedTargetVersion(t *testing.T) {
	const tenantID = "tenant-a"
	stewards := []fleet.StewardData{rolloutApprovalSteward("steward-1", tenantID, "linux", "amd64")}
	server, rolloutStore := setupRolloutApprovalServer(t, tenantID, stewards)
	putRolloutBinary(t, server, tenantID, "linux", "amd64", false)

	rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NOT_APPROVED")
	assert.Contains(t, rec.Body.String(), "linux/amd64")
	assert.Zero(t, rolloutRecords{rolloutStore}.count(), "no rollout record is created")

	// A version with no published binary at all is not approved either.
	rec = doStartRollout(server, tenantID, "v9.9.9")
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Zero(t, rolloutRecords{rolloutStore}.count())

	// After approval the same start goes through.
	sha, err := server.storedStewardBinarySHA256(context.Background(), stewardBinaryBlobKey(tenantID, rolloutApprovalVersion, "linux", "amd64"))
	require.NoError(t, err)
	_, err = server.approveStewardBinary(context.Background(), tenantID, rolloutApprovalVersion, "linux", "amd64", sha, "approver@example.com")
	require.NoError(t, err)
	rec = doStartRollout(server, tenantID, rolloutApprovalVersion)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	assert.Equal(t, 1, rolloutRecords{rolloutStore}.count())
	waitForRolloutStatus(t, rolloutStore, parseStartRolloutID(t, rec), 2*time.Second)
}

// TestRolloutStartChecksEveryPlatformAndArch: one approved platform does not cover
// a steward on another; each distinct (platform, arch) of the matched stewards needs
// an approved binary, and a steward's own tenant is tried before "default".
func TestRolloutStartChecksEveryPlatformAndArch(t *testing.T) {
	const tenantID = "tenant-a"
	stewards := []fleet.StewardData{
		rolloutApprovalSteward("steward-1", tenantID, "linux", "amd64"),
		rolloutApprovalSteward("steward-2", tenantID, "linux", "amd64"),
		rolloutApprovalSteward("steward-3", tenantID, "windows", "amd64"),
	}
	server, rolloutStore := setupRolloutApprovalServer(t, tenantID, stewards)
	putRolloutBinary(t, server, tenantID, "linux", "amd64", true)

	rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "windows/amd64")
	assert.NotContains(t, rec.Body.String(), "linux/amd64", "the approved pair is not named")
	assert.Zero(t, rolloutRecords{rolloutStore}.count())

	// The fleet-wide "default" binary covers a steward whose own tenant has none, and an
	// unapproved override in the steward's own tenant falls through to it, as the
	// steward's self-fetch does on a 404.
	putRolloutBinary(t, server, tenantID, "windows", "amd64", false)
	rec = doStartRollout(server, tenantID, rolloutApprovalVersion)
	require.Equal(t, http.StatusForbidden, rec.Code, "an unapproved binary in the steward's tenant is not approval")
	putRolloutBinary(t, server, "default", "windows", "amd64", true)
	rec = doStartRollout(server, tenantID, rolloutApprovalVersion)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	waitForRolloutStatus(t, rolloutStore, parseStartRolloutID(t, rec), 2*time.Second)
}

func TestRolloutStartRefusedWhenOwnAndDefaultBinariesUnapproved(t *testing.T) {
	const tenantID = "tenant-a"
	stewards := []fleet.StewardData{rolloutApprovalSteward("steward-1", tenantID, "linux", "amd64")}
	server, rolloutStore := setupRolloutApprovalServer(t, tenantID, stewards)
	putRolloutBinary(t, server, "default", "linux", "amd64", false)
	putRolloutBinary(t, server, tenantID, "linux", "amd64", false)

	rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Zero(t, rolloutRecords{rolloutStore}.count())
}

func TestRolloutStartNoStewardsNoCheck(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
	// No blob store and no approval store: with nothing to reach there is nothing to check.
	require.Nil(t, server.blobStore)
	require.Nil(t, server.StewardBinaryApprovalStore())

	rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	waitForRolloutStatus(t, rolloutStore, parseStartRolloutID(t, rec), 2*time.Second)

	// Stewards that have not reported a platform cannot be matched to a binary either.
	unreported := []fleet.StewardData{{ID: "steward-x", TenantID: tenantID, Status: "online", DNAAttributes: map[string]string{"deployment_ring": "pre-release"}}}
	server, rolloutStore = setupRolloutApprovalServer(t, tenantID, unreported)
	rec = doStartRollout(server, tenantID, rolloutApprovalVersion)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	waitForRolloutStatus(t, rolloutStore, parseStartRolloutID(t, rec), 2*time.Second)
}

func TestRolloutStartFailsClosedWhenFleetQueryUnavailable(t *testing.T) {
	const tenantID = "tenant-a"
	stewards := []fleet.StewardData{rolloutApprovalSteward("steward-1", tenantID, "linux", "amd64")}
	server, rolloutStore := setupRolloutApprovalServer(t, tenantID, stewards)
	putRolloutBinary(t, server, tenantID, "linux", "amd64", true)

	server.fleetQuery = nil
	rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "FLEET_QUERY_UNAVAILABLE")

	server.fleetQuery = &failingFleetQuery{}
	rec = doStartRollout(server, tenantID, rolloutApprovalVersion)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "forced fleet query failure", "the backend error is not disclosed")
	assert.Zero(t, rolloutRecords{rolloutStore}.count(), "nothing is created")
}

// readFailingConfigStore is a real flatfile config store whose reads fail.
type readFailingConfigStore struct{ cfgconfig.ConfigStore }

func (readFailingConfigStore) GetConfig(context.Context, *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	return nil, errors.New("config backend down")
}

func TestRolloutStartFailsClosedOnApprovalReadError(t *testing.T) {
	const tenantID = "tenant-a"
	stewards := []fleet.StewardData{rolloutApprovalSteward("steward-1", tenantID, "linux", "amd64")}
	server, rolloutStore := setupRolloutApprovalServer(t, tenantID, stewards)
	putRolloutBinary(t, server, tenantID, "linux", "amd64", true)

	_, cs := newTestStewardBinaryApprovalStore(t)
	broken, err := NewStewardBinaryApprovalStore(readFailingConfigStore{cs})
	require.NoError(t, err)
	server.SetStewardBinaryApprovalStore(broken)

	rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "APPROVAL_UNAVAILABLE")
	assert.NotContains(t, rec.Body.String(), "config backend down")
	assert.Zero(t, rolloutRecords{rolloutStore}.count())

	// No approval store at all fails closed the same way.
	server.SetStewardBinaryApprovalStore(nil)
	rec = doStartRollout(server, tenantID, rolloutApprovalVersion)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "APPROVAL_UNAVAILABLE")
	assert.Zero(t, rolloutRecords{rolloutStore}.count())
}

// TestRollout_Start_NoRingMembersRefused pins that a start whose tenant has stewards but
// none carrying a deployment_ring attribute is refused with 409 NO_RING_MEMBERS and
// leaves no rollout record, instead of running to a vacuous "completed".
func TestRollout_Start_NoRingMembersRefused(t *testing.T) {
	const tenantID = "tenant-a"
	unringed := []fleet.StewardData{
		{ID: "steward-1", TenantID: tenantID, Status: "online"},
		{ID: "steward-2", TenantID: tenantID, Status: "online", DNAAttributes: map[string]string{"os": "linux"}},
	}
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, unringed)

	rec := doStartRollout(server, tenantID, "v0.5.21")

	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NO_RING_MEMBERS")
	assert.Contains(t, rec.Body.String(), "No steward in the tenant is assigned to a deployment ring")
	assert.Zero(t, rolloutRecords{rolloutStore}.count(), "no rollout record is created")
}

// TestRollout_Start_RingMembersOfAnotherTenantNotCounted pins that the start-time count
// uses the rollout's tenant scope: another tenant's ring member does not satisfy it.
func TestRollout_Start_RingMembersOfAnotherTenantNotCounted(t *testing.T) {
	server, rolloutStore, _ := setupRolloutServer(t, "tenant-a", ringMember("tenant-b"))

	rec := doStartRollout(server, "tenant-a", "v0.5.21")

	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Zero(t, rolloutRecords{rolloutStore}.count())
}

// TestRollout_Start_RingMembershipQueryFailure pins that a failing start-time ring
// search answers 500 RING_QUERY_ERROR and creates no record.
func TestRollout_Start_RingMembershipQueryFailure(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID))
	server.fleetQuery = newRingHealthFailingFleet(server.fleetQuery, 0)

	rec := doStartRollout(server, tenantID, "v0.5.21")

	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "RING_QUERY_ERROR")
	assert.Zero(t, rolloutRecords{rolloutStore}.count())
}

// TestRollout_RuntimeZeroTotalHaltsInsteadOfCompleting pins that a rollout whose only
// ring member leaves its ring after start (here: during the first ring's soak) counts
// no steward in any ring, so it ends halted with an error rather than completed.
func TestRollout_RuntimeZeroTotalHaltsInsteadOfCompleting(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, nil)
	provider := newMutableStewardProvider(ringMember(tenantID)...)
	server.fleetQuery = fleet.NewMemoryQuery(provider)
	server.cfg.DeploymentRings.Rings[0].Soak = controllerconfig.Duration(time.Millisecond)
	// Runs synchronously inside the rollout goroutine, before the post-soak health query.
	server.onRolloutSoak = func(string) { provider.clearRing("ring-member-1") }

	rec := doStartRollout(server, tenantID, "v0.5.21")
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	rolloutID := parseStartRolloutID(t, rec)
	waitForRolloutStatus(t, rolloutStore, rolloutID, 2*time.Second)

	stored, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, business.RolloutStatusHalted, stored.Status)
	assert.Contains(t, stored.Error, "no steward was counted in any deployment ring")
	assert.NotNil(t, stored.HaltedAt)
}

// TestRollout_EmptyRingAmongPopulatedRingsStillCompletes pins that an individual empty
// ring is unchanged: with a member in one ring the rollout completes.
func TestRollout_EmptyRingAmongPopulatedRingsStillCompletes(t *testing.T) {
	const tenantID = "tenant-a"
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, ringMember(tenantID)) // "stable" has no member

	rec := doStartRollout(server, tenantID, "v0.5.21")
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	rolloutID := parseStartRolloutID(t, rec)
	waitForRolloutStatus(t, rolloutStore, rolloutID, 2*time.Second)

	stored, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, business.RolloutStatusCompleted, stored.Status)
	assert.Equal(t, 2, stored.RingsCompleted)
}

// TestHandleStartRollout_NoActor_Returns401: with no principal, or one with an empty ID, a
// rollout start is refused with 401 before any rollout record exists: the store holds no
// rollout and nothing is audited. The same request from a principal with an ID starts the
// rollout, records that principal as its initiator and audits it.
func TestHandleStartRollout_NoActor_Returns401(t *testing.T) {
	const tenantID = "tenant-a"
	const targetVersion = "v0.5.21"
	stewards := []fleet.StewardData{{
		ID: "steward-ok", TenantID: tenantID, Status: "online",
		DNAAttributes: map[string]string{"deployment_ring": "pre-release", "steward.version": targetVersion},
	}}
	server, rolloutStore, _ := setupRolloutServer(t, tenantID, stewards)
	auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr
	scope := tenantPrincipal(tenantID)

	start := func(actor *Principal) *httptest.ResponseRecorder {
		b, err := json.Marshal(startRolloutRequest{TargetVersion: targetVersion, TenantID: tenantID})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/rollout", bytes.NewReader(b))
		rec := httptest.NewRecorder()
		server.handleStartRollout(rec, withActorInScopeOf(req, scope, actor))
		return rec
	}

	for _, tc := range noActorCases(tenantID) {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticationRequired(t, start(tc.principal))
			records, err := rolloutStore.ListRolloutsByTenant(context.Background(), tenantID)
			require.NoError(t, err)
			assert.Empty(t, records, "no rollout may be created")
			assert.Empty(t, auditEntriesByAction(t, server, auditRolloutStarted))
		})
	}

	rec := start(scope)
	require.Equal(t, http.StatusAccepted, rec.Code, "the same request from an authenticated principal succeeds: %s", rec.Body.String())
	rolloutID := parseStartRolloutID(t, rec)
	waitForRolloutStatus(t, rolloutStore, rolloutID, 500*time.Millisecond)
	record, err := rolloutStore.GetRollout(context.Background(), rolloutID)
	require.NoError(t, err)
	assert.Equal(t, scope.ID, record.InitiatedBy)
	events := auditEntriesByAction(t, server, auditRolloutStarted)
	require.Len(t, events, 1)
	assert.Equal(t, scope.ID, events[0].UserID)
}

// Issue #7477: the ring of a steward with unread DNA is unknown. Its failed or rolled back
// upgrade still counts in a ring health gate; without one it is left out and named.

const (
	unreadRolloutTenant  = "tenant-a"
	unreadRolloutVersion = "v0.5.21"
	unreadFailed         = "steward-unread-failed"
	unreadOther          = "steward-unread-other"
)

func unreadSteward(id string) fleet.StewardData {
	return fleet.StewardData{ID: id, TenantID: unreadRolloutTenant, Status: "online", DNAUnread: true}
}

// setupUnreadRollout stores an in-progress rollout over the stewards, with a terminal
// upgrade record of the given status for unreadFailed.
func setupUnreadRollout(t *testing.T, status business.UpgradeStatus, stewards ...fleet.StewardData) (*Server, *testRolloutStore, *business.RolloutRecord) {
	t.Helper()
	server, rolloutStore, upgradeStore := setupRolloutServer(t, unreadRolloutTenant, stewards)
	seedFailedUpgradeRecords(t, upgradeStore, unreadRolloutTenant, unreadRolloutVersion, unreadFailed)
	require.NoError(t, upgradeStore.UpdateUpgradeStatus(context.Background(), "upgrade-0", status, ""))
	record := &business.RolloutRecord{
		ID: "rollout-unread", TenantID: unreadRolloutTenant, TargetVersion: unreadRolloutVersion,
		CurrentRing: "pre-release", RingsTotal: 2, Status: business.RolloutStatusInProgress,
		StartedAt: time.Now().UTC(),
	}
	require.NoError(t, rolloutStore.CreateRollout(context.Background(), record))
	return server, rolloutStore, record
}

func TestRollout_UnreadDNAWithAFailedUpgradeHaltsTheRing(t *testing.T) {
	for _, status := range []business.UpgradeStatus{business.UpgradeStatusFailed, business.UpgradeStatusRolledBack} {
		t.Run(string(status), func(t *testing.T) {
			server, rolloutStore, record := setupUnreadRollout(t, status,
				unreadSteward(unreadFailed), unreadSteward(unreadOther))

			server.runRollout(context.Background(), record, server.cfg.DeploymentRings.Rings, make(chan struct{}))

			stored, err := rolloutStore.GetRollout(context.Background(), record.ID)
			require.NoError(t, err)
			assert.Equal(t, business.RolloutStatusHalted, stored.Status)
			assert.Contains(t, stored.Error, "failed=1, on_version=0")
			assert.Equal(t, []string{unreadFailed}, stored.DeferredStewards)
		})
	}
}

func TestRollout_StatusCountsAndNamesStewardsWithUnreadDNA(t *testing.T) {
	server, _, record := setupUnreadRollout(t, business.UpgradeStatusFailed,
		unreadSteward(unreadFailed), unreadSteward(unreadOther))

	onVersion, failed, pending, uncounted, err := server.queryRingHealthCounts(context.Background(), record.CurrentRing, unreadRolloutVersion, unreadRolloutTenant)
	require.NoError(t, err)
	assert.Equal(t, []int{0, 1, 0}, []int{onVersion, failed, pending})
	require.Len(t, uncounted, 1)
	assert.Equal(t, unreadOther, uncounted[0].ID)

	rec := doGetRollout(server, unreadRolloutTenant, record.ID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var envelope struct {
		Data rolloutStatusResponse `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&envelope))
	assert.Equal(t, 1, envelope.Data.FailedCount)
	assert.Zero(t, envelope.Data.PendingCount)
	assert.JSONEq(t, `{"count":1,"reason":"dna_unreadable","steward_ids":["`+unreadOther+`"]}`,
		rec.Header().Get(stewardsUndecidedHeader))
}
