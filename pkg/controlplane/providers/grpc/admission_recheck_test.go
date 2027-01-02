// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// Repeated admission checks of an open ControlChannel. These tests run
// real providers over QUIC with a real steward store.

const recheckTestInterval = 25 * time.Millisecond

// recheckStore is the real steward store with a GetSteward that can be made to
// fail and that counts its reads, so a test can wait for a number of re-checks.
type recheckStore struct {
	business.StewardStore
	fail        atomic.Bool
	reads       atomic.Int64
	failedReads atomic.Int64
}

func (s *recheckStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	s.reads.Add(1)
	if s.fail.Load() {
		s.failedReads.Add(1)
		return nil, errors.New("steward store unavailable")
	}
	return s.StewardStore.GetSteward(ctx, id)
}

// newRecheckStore returns a real steward store holding an active record for stewardID.
func newRecheckStore(t *testing.T, stewardID string) business.StewardStore {
	t.Helper()
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	now := time.Now()
	require.NoError(t, store.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: stewardID, TenantID: "tenant-recheck", Status: business.StewardStatusRegistered,
		RegisteredAt: now, LastSeen: now,
	}))
	require.NoError(t, store.UpdateStewardStatus(context.Background(), stewardID, business.StewardStatusActive))
	return store
}

// openRecheckChannel connects a client for stewardID and returns once the server
// holds its ControlChannel. The returned channel receives the client's rejection.
func openRecheckChannel(t *testing.T, env *revocationEnv, server *Provider, reg registry.Registry, stewardID string) <-chan error {
	t.Helper()
	rejected := make(chan error, 1)
	startCallbackClient(t, env, server.ListenAddr(), stewardID, func(cause error) {
		select {
		case rejected <- cause:
		default:
		}
	})
	require.Eventually(t, func() bool { _, ok := reg.Get(stewardID); return ok },
		15*time.Second, 10*time.Millisecond)
	return rejected
}

func requireChannelClosed(t *testing.T, rejected <-chan error, reg registry.Registry, stewardID string) {
	t.Helper()
	select {
	case cause := <-rejected:
		assert.Equal(t, codes.PermissionDenied, status.Code(cause), "%v", cause)
	case <-time.After(30 * time.Second):
		t.Fatal("open ControlChannel was not closed")
	}
	require.Eventually(t, func() bool { _, ok := reg.Get(stewardID); return !ok },
		15*time.Second, 10*time.Millisecond)
}

// requireChannelStaysOpen waits until counter has grown by three, so that at least
// two whole re-checks have been decided, and requires the channel to be open still.
func requireChannelStaysOpen(t *testing.T, rejected <-chan error, reg registry.Registry, stewardID string, counter *atomic.Int64) {
	t.Helper()
	before, ok := reg.Get(stewardID)
	require.True(t, ok)
	from := counter.Load()
	require.Eventually(t, func() bool { return counter.Load() >= from+3 }, 30*time.Second, 5*time.Millisecond,
		"the open channel must be checked again")
	select {
	case cause := <-rejected:
		t.Fatalf("channel was closed: %v", cause)
	default:
	}
	after, ok := reg.Get(stewardID)
	require.True(t, ok)
	assert.Same(t, before, after, "the same channel is still open")
}

func TestAdmissionRecheck_StatusChange(t *testing.T) {
	t.Parallel()
	const stewardID = "steward-recheck-dereg"
	env := newRevocationEnv(t)
	store := newRecheckStore(t, stewardID)
	server, reg := env.startServer(t,
		WithApprovalChecker(NewStewardStoreApprovalChecker(store)),
		WithRevocationChecker(env.mgr), WithRevocationRecheckInterval(recheckTestInterval))
	rejected := openRecheckChannel(t, env, server, reg, stewardID)

	require.NoError(t, store.DeregisterSteward(context.Background(), stewardID))
	requireChannelClosed(t, rejected, reg, stewardID)
}

func TestAdmissionRecheck_WithoutRevocationChecker(t *testing.T) {
	t.Parallel()
	const stewardID = "steward-recheck-no-checker"
	env := newRevocationEnv(t)
	store := newRecheckStore(t, stewardID)
	server, reg := env.startServer(t,
		WithApprovalChecker(NewStewardStoreApprovalChecker(store)),
		WithRevocationRecheckInterval(recheckTestInterval))
	rejected := openRecheckChannel(t, env, server, reg, stewardID)

	require.NoError(t, store.DeregisterSteward(context.Background(), stewardID))
	requireChannelClosed(t, rejected, reg, stewardID)
}

// Two nodes share one steward store. The channel is open on node B, and the status
// changes in the store.
func TestAdmissionRecheck_StatusChangeOnAnotherNode(t *testing.T) {
	t.Parallel()
	const stewardID = "steward-recheck-two-nodes"
	env := newRevocationEnv(t)
	store := newRecheckStore(t, stewardID)
	node := func() (*Provider, registry.Registry) {
		return env.startServer(t,
			WithApprovalChecker(NewStewardStoreApprovalChecker(store)),
			WithRevocationChecker(env.mgr), WithRevocationRecheckInterval(recheckTestInterval))
	}
	_, regA := node()
	nodeB, regB := node()
	rejected := openRecheckChannel(t, env, nodeB, regB, stewardID)
	_, onA := regA.Get(stewardID)
	require.False(t, onA, "node A holds no channel of this steward")

	require.NoError(t, store.DeregisterSteward(context.Background(), stewardID))
	requireChannelClosed(t, rejected, regB, stewardID)
}

func TestAdmissionRecheck_AdmittedStatusChange(t *testing.T) {
	t.Parallel()
	const stewardID = "steward-recheck-admitted"
	env := newRevocationEnv(t)
	store := &recheckStore{StewardStore: newRecheckStore(t, stewardID)}
	server, reg := env.startServer(t,
		WithApprovalChecker(NewStewardStoreApprovalChecker(store)),
		WithRevocationRecheckInterval(recheckTestInterval))
	rejected := openRecheckChannel(t, env, server, reg, stewardID)

	require.NoError(t, store.UpdateStewardStatus(context.Background(), stewardID, business.StewardStatusTampered))
	requireChannelStaysOpen(t, rejected, reg, stewardID, &store.reads)
}

func TestAdmissionRecheck_StatusLookupError(t *testing.T) {
	t.Parallel()
	const stewardID = "steward-recheck-unreadable"
	env := newRevocationEnv(t)
	store := &recheckStore{StewardStore: newRecheckStore(t, stewardID)}
	server, reg := env.startServer(t,
		WithApprovalChecker(NewStewardStoreApprovalChecker(store)),
		WithRevocationRecheckInterval(recheckTestInterval))
	rejected := openRecheckChannel(t, env, server, reg, stewardID)

	store.fail.Store(true)
	require.NoError(t, store.DeregisterSteward(context.Background(), stewardID))
	requireChannelStaysOpen(t, rejected, reg, stewardID, &store.failedReads)

	store.fail.Store(false)
	requireChannelClosed(t, rejected, reg, stewardID)
}
