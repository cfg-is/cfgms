// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// relayStewardState is the real lockdown predicate (fleet.Lockdown) over a real
// steward store, as the controller wires the relay. A steward with no record in
// the store cannot have its state read.
type relayStewardState struct {
	store    business.StewardStore
	lockdown *fleet.Lockdown
}

// newRelayStewardState builds the steward store with an active steward for each of ids.
func newRelayStewardState(t *testing.T, ids ...string) *relayStewardState {
	t.Helper()
	return newRelayStewardStateOn(t, pkgtesting.SetupTestStorage(t).GetStewardStore(), ids...)
}

// newRelayStewardStateOn is newRelayStewardState with the records in store.
func newRelayStewardStateOn(t *testing.T, store business.StewardStore, ids ...string) *relayStewardState {
	t.Helper()
	require.NotNil(t, store)
	s := &relayStewardState{store: store, lockdown: fleet.NewLockdown(store, logging.NewNoopLogger())}
	for _, id := range ids {
		s.register(t, id)
	}
	return s
}

// register records id as an active steward, unless it already has a record.
func (s *relayStewardState) register(t *testing.T, id string) {
	t.Helper()
	ctx := context.Background()
	if rec, err := s.store.GetSteward(ctx, id); err == nil && rec != nil {
		return
	}
	require.NoError(t, s.store.RegisterSteward(ctx, &business.StewardRecord{
		ID: id, Hostname: id, Platform: "linux", Status: business.StewardStatusActive,
		RegisteredAt: time.Now(), LastSeen: time.Now(),
	}))
}

// setStatus sets the steward's status through the store; StewardStatusTampered
// locks it down.
func (s *relayStewardState) setStatus(t *testing.T, id string, status business.StewardStatus) {
	t.Helper()
	require.NoError(t, s.store.UpdateStewardStatus(context.Background(), id, status))
}

// relayStateEnv is a relay handler holding one live grant, whose API handler
// counts the requests that reach it.
type relayStateEnv struct {
	cp      *recordingControlPlane
	runs    *controllerrun.Manager
	handler *RelayHandler
	reached atomic.Int64
}

func newRelayStateEnv(t *testing.T) *relayStateEnv {
	t.Helper()
	live, origin := relayLiveOrigin(t, "tenant-a")
	e := &relayStateEnv{cp: &recordingControlPlane{}, runs: newRelayRunManager(t)}
	inner := newRelayTestHandler()
	counting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.reached.Add(1)
		inner.ServeHTTP(w, r)
	})
	e.handler = NewRelayHandler(e.cp, e.runs, counting, nil, logging.NewNoopLogger())
	e.handler.SetRunPermissionFilter(relayRuleServer())
	e.handler.SetRunOriginChecker(live)
	require.NoError(t, e.runs.CreateGrant("device-1", "tenant-a", "exec-1", []string{"runs:read"}, time.Minute, origin))
	require.NoError(t, e.handler.Start(context.Background()))
	return e
}

// call relays one request and returns the status of its relay_response.
func (e *relayStateEnv) call(t *testing.T) float64 {
	t.Helper()
	before := len(e.cp.SentCommands())
	require.NoError(t, e.cp.TriggerEvent(context.Background(), &cpTypes.Event{
		Type: cpTypes.EventRelayRequest, StewardID: "device-1", Timestamp: time.Now(),
		Details: map[string]interface{}{"execution_id": "exec-1", "sequence": float64(1), "method": "GET", "path": "/api/v1/runs"},
	}))
	cmds := e.cp.SentCommands()
	require.Len(t, cmds, before+1)
	status, ok := cmds[before].Command.Params["status"].(float64)
	require.True(t, ok)
	return status
}

func TestRelayHandler_LockedStewardIsRefusedAndTheGrantEnds(t *testing.T) {
	e := newRelayStateEnv(t)
	state := newRelayStewardState(t, "device-1")
	state.setStatus(t, "device-1", business.StewardStatusTampered)
	e.handler.SetLockdownChecker(state.lockdown)

	assert.Equal(t, float64(http.StatusForbidden), e.call(t))
	_, err := e.runs.LookupGrant("device-1", "exec-1")
	assert.ErrorIs(t, err, controllerrun.ErrGrantConsumed)

	state.setStatus(t, "device-1", business.StewardStatusActive)
	assert.Equal(t, float64(http.StatusForbidden), e.call(t), "the ended grant is not served after an unlock")
	assert.Zero(t, e.reached.Load())
}

func TestRelayHandler_StewardLockedBetweenCallsIsRefused(t *testing.T) {
	e := newRelayStateEnv(t)
	state := newRelayStewardState(t, "device-1")
	e.handler.SetLockdownChecker(state.lockdown)

	require.Equal(t, float64(http.StatusOK), e.call(t))
	require.Equal(t, int64(1), e.reached.Load())

	state.setStatus(t, "device-1", business.StewardStatusTampered)
	assert.Equal(t, float64(http.StatusForbidden), e.call(t))
	assert.Equal(t, int64(1), e.reached.Load())
}

// A steward with no record in the steward store cannot have its state read: a call
// on a valid grant is answered 503, never reaches the REST handler and keeps the
// grant, and is served once the steward is registered.
func TestRelayHandler_UnreadableStewardStateIsRefusedAndTheGrantKept(t *testing.T) {
	e := newRelayStateEnv(t)
	state := newRelayStewardState(t)
	e.handler.SetLockdownChecker(state.lockdown)

	assert.Equal(t, float64(http.StatusServiceUnavailable), e.call(t))
	assert.Zero(t, e.reached.Load())
	_, err := e.runs.LookupGrant("device-1", "exec-1")
	require.NoError(t, err)

	state.register(t, "device-1")
	assert.Equal(t, float64(http.StatusOK), e.call(t))
}

// A call on a valid grant from a steward that has no record is answered 503 and
// does not reach the REST handler, even while another steward is registered.
func TestRelayHandler_ValidGrantFromStewardWithNoRecordIsRefused(t *testing.T) {
	e := newRelayStateEnv(t)
	state := newRelayStewardState(t, "device-other")
	e.handler.SetLockdownChecker(state.lockdown)

	assert.Equal(t, float64(http.StatusServiceUnavailable), e.call(t))
	assert.Zero(t, e.reached.Load())
	_, err := e.runs.LookupGrant("device-1", "exec-1")
	assert.NoError(t, err, "a state that cannot be read does not end the grant")
}

// A steward store that cannot be read (closed) refuses the call with 503 and keeps
// the grant. The store is the SQLite steward store, whose Close ends its
// connection, so every read after it fails.
func TestRelayHandler_ClosedStewardStoreIsRefusedAndTheGrantKept(t *testing.T) {
	e := newRelayStateEnv(t)
	provider, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	store, err := provider.CreateStewardStore(map[string]interface{}{"path": filepath.Join(t.TempDir(), "stewards.db")})
	require.NoError(t, err)
	closer, ok := store.(io.Closer)
	require.True(t, ok, "the SQLite steward store can be closed")
	state := &relayStewardState{store: store, lockdown: fleet.NewLockdown(store, logging.NewNoopLogger())}
	state.register(t, "device-1")
	e.handler.SetLockdownChecker(state.lockdown)
	require.Equal(t, float64(http.StatusOK), e.call(t), "the open store is read")
	require.NoError(t, closer.Close())

	assert.Equal(t, float64(http.StatusServiceUnavailable), e.call(t))
	assert.Equal(t, int64(1), e.reached.Load(), "the call on the closed store does not reach the REST handler")
	_, err = e.runs.LookupGrant("device-1", "exec-1")
	assert.NoError(t, err)
}

func TestRelayHandler_UnwiredLockdownCheckerRefuses(t *testing.T) {
	e := newRelayStateEnv(t)

	assert.Equal(t, float64(http.StatusServiceUnavailable), e.call(t))
	assert.Zero(t, e.reached.Load())
}
