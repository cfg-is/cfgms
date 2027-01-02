// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	cpInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// manualTimers is the service's After under the test's control.
type manualTimers struct {
	mu      sync.Mutex
	delays  []time.Duration
	calls   []func()
	stopped []bool
}

func (m *manualTimers) after(d time.Duration, f func()) func() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := len(m.calls)
	m.delays, m.calls, m.stopped = append(m.delays, d), append(m.calls, f), append(m.stopped, false)
	return func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.stopped[i] = true
		return true
	}
}

// pending returns the functions of the timers that are not stopped.
func (m *manualTimers) pending() []func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []func()
	for i, f := range m.calls {
		if !m.stopped[i] {
			out = append(out, f)
		}
	}
	return out
}

// gatedPublisher holds each publish until release is closed and then returns fail,
// or publishes through next when fail is nil.
type gatedPublisher struct {
	next    agentremoval.Publisher
	entered chan struct{}
	release chan struct{}
	fail    error
}

func gate(next agentremoval.Publisher, fail error) *gatedPublisher {
	return &gatedPublisher{next: next, entered: make(chan struct{}, 1), release: make(chan struct{}), fail: fail}
}

func (p *gatedPublisher) PublishCommandWithID(ctx context.Context, commandID, id string, cmdType cpTypes.CommandType, params map[string]interface{}) error {
	p.entered <- struct{}{}
	<-p.release
	if p.fail != nil {
		return p.fail
	}
	return p.next.PublishCommandWithID(ctx, commandID, id, cmdType, params)
}

func wait(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		t.Fatal(what)
	}
}

func (f *fixture) declareDurably() {
	f.t.Helper()
	ctx := context.Background()
	require.NoError(f.t, f.store.ResetCapabilities(ctx, stewardID, "conn-0"))
	applied, err := f.store.DeclareCapabilities(ctx, stewardID, "conn-0", business.StewardCapabilityRecord{
		State: business.StewardCapabilityDeclared, Features: []string{cpTypes.FeatureRemoteRemoval},
	})
	require.NoError(f.t, err)
	require.True(f.t, applied)
}

// Node 1 claims a send, the steward connects to node 2, which finds nothing due,
// and node 1 takes the claim back: node 2 sends without a new connect.
func TestRecheck_ClaimTakenBackAfterAnotherNodeSawTheConnect(t *testing.T) {
	f := newFixture(t)
	f.declareDurably()
	held := gate(f.publisher, cpInterfaces.ErrStewardNotConnected)
	node1 := f.newService(held)
	record := f.record()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := node1.Request(context.Background(), record, agentremoval.Signature{Principal: "alice"})
		assert.NoError(t, err)
	}()
	wait(t, held.entered, "node 1 did not publish")

	f.ready()
	timers := &manualTimers{}
	f.service.After = timers.after
	t.Cleanup(f.service.Close)
	f.deliver()
	f.deliver()
	assert.Empty(t, f.plane.all(), "the claim is not due")
	require.Len(t, timers.pending(), 1, "one timer for each steward")
	assert.InDelta(t, time.Minute, timers.delays[0], float64(2*time.Second))

	close(held.release)
	wait(t, done, "node 1 did not return")
	require.Equal(t, pending, f.removal().State)

	timers.pending()[0]()
	assert.Equal(t, sentState, f.removal().State)
	assert.Len(t, f.plane.all(), 1)
	assert.Len(t, timers.calls, 2, "the later look sets no further one")
}

func TestRecheck_UnknownSupport(t *testing.T) {
	f := newFixture(t)
	f.request(agentremoval.Signature{})
	timers := &manualTimers{}
	f.service.After = timers.after
	t.Cleanup(f.service.Close)
	f.deliver()
	require.Len(t, timers.pending(), 1)

	f.ready()
	timers.pending()[0]()
	assert.Equal(t, sentState, f.removal().State)
}

// With the default timer the look happens by itself, once the answer is overdue.
func TestRecheck_DefaultTimer(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.request(agentremoval.Signature{})
	t.Cleanup(f.service.Close)
	f.clock.add(59500 * time.Millisecond)
	f.deliver()
	require.Len(t, f.plane.all(), 1)
	f.clock.add(time.Hour)
	require.Eventually(t, func() bool { return len(f.plane.all()) == 2 }, 30*time.Second, 20*time.Millisecond)
}

func TestClose_WaitsForARunningLookAndSetsNoMore(t *testing.T) {
	f := newFixture(t)
	f.ready()
	f.request(agentremoval.Signature{})
	held := gate(f.publisher, nil)
	service := f.newService(held)
	timers := &manualTimers{}
	service.After = timers.after
	require.NoError(t, service.Deliver(context.Background(), stewardID))
	require.Len(t, timers.pending(), 1)
	look := timers.pending()[0]

	f.clock.add(time.Hour)
	go look()
	wait(t, held.entered, "the look did not publish")
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		service.Close()
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a look was running")
	case <-time.After(200 * time.Millisecond):
	}
	close(held.release)
	wait(t, closed, "Close did not return")

	require.NoError(t, service.Deliver(context.Background(), stewardID))
	assert.Len(t, timers.calls, 1, "a closed service sets no timer")
}

func TestClose_StopsTheTimers(t *testing.T) {
	f := newFixture(t)
	f.request(agentremoval.Signature{})
	timers := &manualTimers{}
	f.service.After = timers.after
	f.deliver()
	look := timers.pending()[0]
	f.service.Close()
	assert.Empty(t, timers.pending())
	f.ready()
	look()
	assert.Empty(t, f.plane.all(), "a stopped timer that fires all the same does nothing")
}
