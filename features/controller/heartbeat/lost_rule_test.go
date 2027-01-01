// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package heartbeat

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// pastGrace is an uptime after which the sweep judges records.
const pastGrace = lostSweepGrace + time.Second

// addSteward registers a steward in status whose last heartbeat was silence ago.
func addSteward(t *testing.T, st business.StewardStore, path, id string, status business.StewardStatus, silence time.Duration) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
		ID: id, TenantID: "tenant-a", Status: business.StewardStatusActive,
	}))
	if status != business.StewardStatusActive {
		require.NoError(t, st.UpdateStewardStatus(ctx, id, status))
	}
	setHeartbeatTime(t, path, id, time.Now().Add(-silence))
}

func requireStatus(t *testing.T, st business.StewardStore, id string, want business.StewardStatus) {
	t.Helper()
	rec, err := st.GetSteward(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, want, rec.Status, id)
}

// sweepOnce runs one pass of a node that has been up for uptime.
func sweepOnce(t *testing.T, st business.StewardStore, uptime time.Duration, hasLeadership func() bool) int {
	t.Helper()
	marked, err := NewLostSweep(LostSweepConfig{
		Store: st, HasLeadership: hasLeadership, Logger: logging.NewNoopLogger(),
		StartedAt: time.Now().Add(-uptime),
	}).Sweep(context.Background())
	require.NoError(t, err)
	return marked
}

func TestRecordSilent(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(age time.Duration) time.Time { return now.Add(-age) }
	const limit = DefaultStewardOfflineTimeout

	for name, c := range map[string]struct {
		rec  *business.StewardRecord
		want bool
	}{
		"no record":                                {nil, false},
		"heartbeat past the threshold":             {&business.StewardRecord{Status: business.StewardStatusActive, LastHeartbeatAt: at(limit + 1)}, true},
		"heartbeat at the threshold":               {&business.StewardRecord{Status: business.StewardStatusActive, LastHeartbeatAt: at(limit)}, false},
		"registered, heartbeat past the threshold": {&business.StewardRecord{Status: business.StewardStatusRegistered, LastHeartbeatAt: at(limit + 1)}, true},
		"old heartbeat decides over a fresh seen":  {&business.StewardRecord{Status: business.StewardStatusActive, LastHeartbeatAt: at(time.Hour), LastSeen: at(0)}, true},
		"no heartbeat, seen past the threshold":    {&business.StewardRecord{Status: business.StewardStatusActive, LastSeen: at(limit + 1)}, true},
		"no heartbeat, seen inside the threshold":  {&business.StewardRecord{Status: business.StewardStatusActive, LastSeen: at(limit)}, false},
		"heartbeat ahead of this clock":            {&business.StewardRecord{Status: business.StewardStatusActive, LastHeartbeatAt: at(-time.Hour)}, false},
		"already lost":                             {&business.StewardRecord{Status: business.StewardStatusLost, LastHeartbeatAt: at(time.Hour)}, false},
		"operator status":                          {&business.StewardRecord{Status: business.StewardStatusRevoked, LastHeartbeatAt: at(time.Hour)}, false},
	} {
		assert.Equal(t, c.want, RecordSilent(c.rec, now), name)
	}
}

// A steward that went silent before this node started has no entry in the heartbeat
// service, which therefore never judges it. The sweep marks it lost from its record,
// and the next heartbeat makes it active again.
func TestLostSweep_StewardSilentBeforeTheNodeStarted(t *testing.T) {
	ctx := context.Background()
	path := newStewardDB(t)
	st := openStewardStore(t, path)
	addSteward(t, st, path, "silent", business.StewardStatusActive, 61*time.Second)

	svc, _ := newTestService(t)
	svc.checkStaleHeartbeats()
	_, known := svc.GetStatus("silent")
	require.False(t, known)
	requireStatus(t, st, "silent", business.StewardStatusActive)

	assert.Equal(t, 1, sweepOnce(t, st, pastGrace, nil))
	requireStatus(t, st, "silent", business.StewardStatusLost)

	require.NoError(t, st.UpdateHeartbeat(ctx, "silent", ""))
	requireStatus(t, st, "silent", business.StewardStatusActive)
	assert.Zero(t, sweepOnce(t, st, pastGrace, nil))
	requireStatus(t, st, "silent", business.StewardStatusActive)
}

func TestLostSweep_NothingWithinTheGrace(t *testing.T) {
	path := newStewardDB(t)
	st := openStewardStore(t, path)
	addSteward(t, st, path, "silent", business.StewardStatusActive, time.Hour)

	require.Equal(t, 6*time.Minute, lostSweepGrace)
	for _, uptime := range []time.Duration{0, time.Minute, lostSweepGrace - time.Second} {
		assert.Zero(t, sweepOnce(t, st, uptime, nil), "uptime %v", uptime)
		requireStatus(t, st, "silent", business.StewardStatusActive)
	}
	assert.Equal(t, 1, sweepOnce(t, st, pastGrace, nil))
}

func TestLostSweep_LeavesOtherRecordsAlone(t *testing.T) {
	path := newStewardDB(t)
	st := openStewardStore(t, path)
	addSteward(t, st, path, "fresh", business.StewardStatusActive, 0)
	addSteward(t, st, path, "just-under", business.StewardStatusActive, 40*time.Second)
	want := map[string]business.StewardStatus{
		"fresh": business.StewardStatusActive, "just-under": business.StewardStatusActive,
	}
	for _, status := range []business.StewardStatus{
		business.StewardStatusTampered, business.StewardStatusRevoked, business.StewardStatusDeregistered,
		business.StewardStatusDormant, business.StewardStatusArchived, business.StewardStatusRegistered,
	} {
		addSteward(t, st, path, string(status), status, time.Hour)
		want[string(status)] = status
	}

	for _, uptime := range []time.Duration{time.Minute, pastGrace} {
		assert.Zero(t, sweepOnce(t, st, uptime, nil))
		for id, status := range want {
			requireStatus(t, st, id, status)
		}
	}
}

// lostCountingStore counts the lost transitions that a real store applied.
type lostCountingStore struct {
	business.StewardStore
	applied *atomic.Int32
}

func (s lostCountingStore) TransitionStewardStatus(ctx context.Context, id string, to business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	moved, err := s.StewardStore.TransitionStewardStatus(ctx, id, to, from...)
	if moved && to == business.StewardStatusLost {
		s.applied.Add(1)
	}
	return moved, err
}

func TestLostSweep_OnlyTheLeaderWrites(t *testing.T) {
	path := newStewardDB(t)
	var applied atomic.Int32
	leader := lostCountingStore{openStewardStore(t, path), &applied}
	follower := lostCountingStore{openStewardStore(t, path), &applied}
	addSteward(t, leader, path, "silent", business.StewardStatusActive, time.Hour)
	isLeader := func() bool { return true }
	notLeader := func() bool { return false }

	assert.Zero(t, sweepOnce(t, follower, pastGrace, notLeader))
	requireStatus(t, follower, "silent", business.StewardStatusActive)

	for range 2 {
		sweepOnce(t, leader, pastGrace, isLeader)
		sweepOnce(t, follower, pastGrace, notLeader)
	}
	requireStatus(t, follower, "silent", business.StewardStatusLost)
	assert.EqualValues(t, 1, applied.Load())
}

func TestLostSweep_StopsWhenLeadershipIsLost(t *testing.T) {
	path := newStewardDB(t)
	st := openStewardStore(t, path)
	for _, id := range []string{"a", "b", "c"} {
		addSteward(t, st, path, id, business.StewardStatusActive, time.Hour)
	}
	checks := 0
	leadsForOneRecord := func() bool { checks++; return checks <= 2 } // the pass, then the first record

	assert.Equal(t, 1, sweepOnce(t, st, pastGrace, leadsForOneRecord))
	left, err := st.ListStewardsByStatus(context.Background(), business.StewardStatusActive)
	require.NoError(t, err)
	assert.Len(t, left, 2)
}

// After a restart every record is silent for longer than the threshold. The stewards
// that reconnect within the grace stay active; the one that does not becomes lost.
func TestLostSweep_RestartDoesNotLoseTheFleet(t *testing.T) {
	ctx := context.Background()
	path := newStewardDB(t)
	st := openStewardStore(t, path)
	back := []string{"back-1", "back-2", "back-3"}
	for _, id := range append([]string{"gone"}, back...) {
		addSteward(t, st, path, id, business.StewardStatusActive, 10*time.Minute)
	}

	// One node: its clock starts pastGrace ago and moves to the present.
	started := time.Now().Add(-pastGrace)
	clock := started.Add(time.Minute)
	node := NewLostSweep(LostSweepConfig{
		Store: st, Logger: logging.NewNoopLogger(), Now: func() time.Time { return clock }, StartedAt: started,
	})
	marked, err := node.Sweep(ctx)
	require.NoError(t, err)
	assert.Zero(t, marked)

	for _, id := range back {
		require.NoError(t, st.UpdateHeartbeat(ctx, id, ""))
	}
	clock = time.Now()
	marked, err = node.Sweep(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, marked)
	for _, id := range back {
		requireStatus(t, st, id, business.StewardStatusActive)
	}
	requireStatus(t, st, "gone", business.StewardStatusLost)
}

// lateHeartbeatStore is a real store on which a heartbeat lands just after the sweep
// listed the fleet.
type lateHeartbeatStore struct {
	business.StewardStore
	id string
}

func (s lateHeartbeatStore) ListStewardsByStatus(ctx context.Context, status business.StewardStatus) ([]*business.StewardRecord, error) {
	recs, err := s.StewardStore.ListStewardsByStatus(ctx, status)
	return recs, errors.Join(err, s.UpdateHeartbeat(ctx, s.id, ""))
}

func TestLostSweep_HeartbeatAfterTheListKeepsActive(t *testing.T) {
	path := newStewardDB(t)
	st := openStewardStore(t, path)
	addSteward(t, st, path, "late", business.StewardStatusActive, time.Hour)

	assert.Zero(t, sweepOnce(t, lateHeartbeatStore{st, "late"}, pastGrace, nil))
	requireStatus(t, st, "late", business.StewardStatusActive)
}

// failingStore is a real store that fails the list, or the read of one steward.
type failingStore struct {
	business.StewardStore
	listErr error
	badID   string
}

func (s failingStore) ListStewardsByStatus(ctx context.Context, status business.StewardStatus) ([]*business.StewardRecord, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.StewardStore.ListStewardsByStatus(ctx, status)
}

func (s failingStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	if id == s.badID {
		return nil, errors.New("read failed")
	}
	return s.StewardStore.GetSteward(ctx, id)
}

func TestLostSweep_StoreErrors(t *testing.T) {
	path := newStewardDB(t)
	st := openStewardStore(t, path)
	addSteward(t, st, path, "bad", business.StewardStatusActive, time.Hour)
	addSteward(t, st, path, "good", business.StewardStatusActive, time.Hour)

	listErr := errors.New("list failed")
	_, err := NewLostSweep(LostSweepConfig{
		Store: failingStore{StewardStore: st, listErr: listErr}, Logger: logging.NewNoopLogger(),
		StartedAt: time.Now().Add(-pastGrace),
	}).Sweep(context.Background())
	require.ErrorIs(t, err, listErr)

	// One unreadable record does not stop the pass, and the next pass marks it.
	assert.Equal(t, 1, sweepOnce(t, failingStore{StewardStore: st, badID: "bad"}, pastGrace, nil))
	requireStatus(t, st, "bad", business.StewardStatusActive)
	requireStatus(t, st, "good", business.StewardStatusLost)
	assert.Equal(t, 1, sweepOnce(t, st, pastGrace, nil))
	requireStatus(t, st, "bad", business.StewardStatusLost)
}

// blockingStore is a real store whose list waits for release after it reports that a pass
// is running.
type blockingStore struct {
	business.StewardStore
	running chan struct{}
	release chan struct{}
}

func (s blockingStore) ListStewardsByStatus(ctx context.Context, status business.StewardStatus) ([]*business.StewardRecord, error) {
	s.running <- struct{}{}
	<-s.release
	return s.StewardStore.ListStewardsByStatus(ctx, status)
}

// The loop runs passes, and Stop returns only when a running pass has ended.
func TestLostSweep_StartRunsPassesUntilStop(t *testing.T) {
	path := newStewardDB(t)
	st := openStewardStore(t, path)
	addSteward(t, st, path, "silent", business.StewardStatusActive, time.Hour)
	store := blockingStore{st, make(chan struct{}), make(chan struct{})}
	sweep := NewLostSweep(LostSweepConfig{
		Store: store, Logger: logging.NewNoopLogger(), StartedAt: time.Now().Add(-pastGrace), Interval: time.Millisecond,
	})
	require.NoError(t, sweep.Stop(context.Background()), "a sweep that never started")
	sweep.Start(context.Background())

	<-store.running
	store.release <- struct{}{}
	<-store.running // the second pass has begun, so the first has ended
	requireStatus(t, st, "silent", business.StewardStatusLost)

	expired, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, sweep.Stop(expired), context.Canceled, "Stop waits for the running pass")
	store.release <- struct{}{}
	require.NoError(t, sweep.Stop(context.Background()))
}

// The service of the node that a steward left still judges by its own receive time and
// reports the steward silent; only the record says that it is not.
func TestRecordSilent_StewardServedByAPeer(t *testing.T) {
	ctx := context.Background()
	st := openStewardStore(t, newStewardDB(t))
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{ID: "moved", TenantID: "tenant-a", Status: business.StewardStatusActive}))

	// Only this test runs the check, not the monitor's own tick.
	svc, cp := newTestService(t, func(c *Config) { c.CheckInterval = time.Hour })
	var reported []string
	svc.onStatusChange = func(id string, healthy bool, _ StewardStatus) {
		if !healthy {
			reported = append(reported, id)
		}
	}
	require.NoError(t, cp.sendHeartbeat(ctx, &controlplaneTypes.Heartbeat{StewardID: "moved", Status: controlplaneTypes.StatusHealthy}))
	svc.mu.Lock()
	svc.stewards["moved"].receivedAt = time.Now().Add(-2 * DefaultStewardOfflineTimeout)
	svc.mu.Unlock()
	require.NoError(t, st.UpdateHeartbeat(ctx, "moved", ""))

	svc.checkStaleHeartbeats()
	require.Equal(t, []string{"moved"}, reported)
	rec, err := st.GetSteward(ctx, "moved")
	require.NoError(t, err)
	assert.False(t, RecordSilent(rec, time.Now()))
}
