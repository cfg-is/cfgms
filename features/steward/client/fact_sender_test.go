// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

// slowFactsCollector is a DNACollector whose facts change when a background run
// ends: endRun switches to the given fragments and announces the end.
type slowFactsCollector struct {
	fast, complete, later []*commonpb.Fragment

	// onFragments, when set, runs in every CollectFragments after the facts were read.
	onFragments func()
	// slowRead makes StartBackgroundRun start a run that only endRun ends.
	slowRead bool

	mu      sync.Mutex
	facts   []*commonpb.Fragment
	ended   uint64
	running bool
	next    chan struct{}
}

func newSlowFactsCollector(t *testing.T) *slowFactsCollector {
	t.Helper()
	fragment := func(state pkgdna.MapState) []*commonpb.Fragment {
		f, err := pkgdna.NewFragment("host:os", "gatherer", state)
		require.NoError(t, err)
		return []*commonpb.Fragment{f}
	}
	s := &slowFactsCollector{
		fast:     fragment(pkgdna.MapState{"arch": "amd64"}),
		complete: fragment(pkgdna.MapState{"arch": "amd64", "os": "linux"}),
		later:    fragment(pkgdna.MapState{"arch": "amd64", "os": "linux", "os_version": "2"}),
		next:     make(chan struct{}),
	}
	s.facts = s.fast
	return s
}

func (s *slowFactsCollector) endRun(facts []*commonpb.Fragment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.facts = facts
	s.ended++
	s.running = false
	close(s.next)
	s.next = make(chan struct{})
}

func (s *slowFactsCollector) CollectAttributes(context.Context) (map[string]string, error) {
	return map[string]string{"hostname": "h"}, nil
}

func (s *slowFactsCollector) CollectFragments(context.Context) []*commonpb.Fragment {
	s.mu.Lock()
	facts, hook := s.facts, s.onFragments
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	return facts
}

func (s *slowFactsCollector) BackgroundRuns() (uint64, bool, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ended, s.running, s.next
}

func (s *slowFactsCollector) StartBackgroundRun(time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.running = s.running || s.slowRead
}

// set changes the facts without a background run.
func (s *slowFactsCollector) set(facts []*commonpb.Fragment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.facts = facts
}

var _ backgroundCollector = (*slowFactsCollector)(nil)

func rootOf(t *testing.T, fragments []*commonpb.Fragment) string {
	t.Helper()
	root, err := pkgdna.AggregateRoot(manifestOf(fragments))
	require.NoError(t, err)
	return root
}

func storedRoot(c *TransportClient) string {
	c.dnaMu.RLock()
	defer c.dnaMu.RUnlock()
	return c.currentDNAAggregateRoot
}

// startConvergeTicks starts the convergence loop of c inside a synctest bubble.
// Each call of the returned function lets one converge interval pass and returns
// when everything it started is blocked again. The test stands one second after
// the ticks, so no tick falls on the instant it looks.
func startConvergeTicks(t *testing.T, c *TransportClient) (tick func()) {
	t.Helper()
	c.mu.RLock()
	interval := c.convergeInterval
	c.mu.RUnlock()
	ctx, cancel := context.WithCancel(t.Context())
	c.StartConvergenceLoop(ctx)
	t.Cleanup(func() {
		cancel()
		synctest.Wait()
	})
	time.Sleep(time.Second)
	synctest.Wait()
	return func() {
		time.Sleep(interval)
		synctest.Wait()
	}
}

func TestFactSender_UnchangedFactsSendNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		frag := mustTestFragment(t, "host:os", map[string]interface{}{"os": "linux"})
		c.lastPublishedFragments = []*commonpb.Fragment{frag}
		c.dnaCollector = &inMemoryDNACollector{
			attrs: map[string]string{"os": "linux"},
			frags: []*commonpb.Fragment{frag},
		}

		tick := startConvergeTicks(t, c)
		for range 3 {
			tick()
		}

		assert.Equal(t, rootOf(t, []*commonpb.Fragment{frag}), storedRoot(c), "the runs read the facts")
		assert.Zero(t, q.Len())
	})
}

func TestFactSender_ChangedFragmentSendsOneEventWithTheWholeSet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		old := mustTestFragment(t, "host:os", map[string]interface{}{"hostname": "host-a"})
		changed := mustTestFragment(t, "host:os", map[string]interface{}{"hostname": "host-b"})
		c.lastPublishedFragments = []*commonpb.Fragment{old}
		c.dnaCollector = &inMemoryDNACollector{
			attrs: map[string]string{"hostname": "host-b"},
			frags: []*commonpb.Fragment{changed},
		}

		tick := startConvergeTicks(t, c)
		tick()
		tick()

		require.Equal(t, 1, q.Len())
		var event *cpTypes.Event
		q.Drain(func(e *cpTypes.Event) error {
			event = e
			return nil
		})
		require.NotNil(t, event)
		assert.Equal(t, cpTypes.EventDNAChanged, event.Type)
		sent := eventDNAFragments(t, event)
		require.Len(t, sent, 1)
		assert.Equal(t, "host:os", sent[0].GetFragmentId())
		assert.Equal(t, changed.GetFragmentHash(), sent[0].GetFragmentHash())
	})
}

func TestFactSender_SendsTheChangesOfEachBackgroundRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		collector := newSlowFactsCollector(t)
		c.dnaCollector = collector
		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		startConvergeTicks(t, c)

		collector.endRun(collector.complete)
		synctest.Wait()
		assert.Equal(t, 2, q.Len())

		collector.endRun(collector.complete)
		synctest.Wait()
		assert.Equal(t, 2, q.Len(), "a run that changed nothing sends nothing")

		collector.endRun(collector.later)
		synctest.Wait()
		assert.Equal(t, 3, q.Len(), "the changes of a later run are sent when it ends")
		assert.Equal(t, rootOf(t, collector.later), storedRoot(c))
	})
}

func TestFactSender_CollectorErrorSkipsThatRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		c.dnaCollector = &inMemoryDNACollector{err: errors.New("transient")}
		tick := startConvergeTicks(t, c)
		for range 3 {
			tick()
		}
		assert.Zero(t, q.Len())

		c.mu.Lock()
		c.dnaCollector = &inMemoryDNACollector{
			attrs: map[string]string{"os": "linux"},
			frags: []*commonpb.Fragment{mustTestFragment(t, "host:os", map[string]interface{}{"os": "linux"})},
		}
		c.mu.Unlock()
		tick()

		assert.Equal(t, 1, q.Len())
	})
}

// A hardware-facts-only steward has no attributes: nothing is sent, and each run
// still records the fragments for partial sync (Issue #3332).
func TestFactSender_FragmentsWithoutAttributesUpdateTheStateOfEachRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		first, firstRoot := makeClientFragments(t, 2)
		second, secondRoot := makeClientFragments(t, 4)
		collector := &mutableFragmentAttrCollector{fragments: first}
		c.dnaCollector = collector
		tick := startConvergeTicks(t, c)

		tick()
		assert.Equal(t, firstRoot, storedRoot(c))
		collector.setFragments(second)
		tick()
		assert.Equal(t, secondRoot, storedRoot(c))
		assert.Zero(t, q.Len())
	})
}

func TestFactSender_StopsWithItsConnection(t *testing.T) {
	for name, end := range map[string]func(*TransportClient, context.CancelFunc){
		"disconnect": func(c *TransportClient, _ context.CancelFunc) { _ = c.Disconnect(context.Background()) },
		"context":    func(_ *TransportClient, cancel context.CancelFunc) { cancel() },
	} {
		for _, waiting := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, waiting for the background read %t", name, waiting), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c, q := newClientWithOfflineQueue(t)
					collector := newSlowFactsCollector(t)
					collector.slowRead = waiting
					c.dnaCollector = collector
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					done := c.startFactSender(ctx)
					c.signalRunEnded(time.Now())
					synctest.Wait()
					sent := q.Len()

					start := time.Now()
					end(c, cancel)
					<-done
					assert.Zero(t, time.Since(start), "the sender must not wait out the background read")

					collector.set(collector.later)
					collector.endRun(collector.later)
					c.signalRunEnded(time.Now())
					synctest.Wait()
					assert.Equal(t, sent, q.Len())
				})
			})
		}
	}
}

func TestFactSender_NilCollectorWarns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		log := &kvCapturingLogger{}
		c.logger = log
		ctx, cancel := context.WithCancel(t.Context())
		done := c.startFactSender(ctx)
		c.signalRunEnded(time.Now())
		synctest.Wait()
		cancel()
		<-done

		var messages []string
		for _, e := range log.allEntries() {
			messages = append(messages, e.msg)
		}
		assert.Contains(t, messages, "No DNA collector is configured; the facts of this device are not sent")
		assert.Zero(t, q.Len())
	})
}

// eventDNAFragments returns the fragments a DNA change event carries.
func eventDNAFragments(t *testing.T, event *cpTypes.Event) []*commonpb.Fragment {
	t.Helper()
	payload, ok := event.Details["dna"].(string)
	require.True(t, ok, "the event carries the fragments as a JSON string")
	var elements []json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(payload), &elements))
	fragments := make([]*commonpb.Fragment, len(elements))
	for i, element := range elements {
		fragments[i] = &commonpb.Fragment{}
		require.NoError(t, protojson.Unmarshal(element, fragments[i]))
	}
	return fragments
}

// Time stands still inside a synctest bubble, so both publishes carry the same
// timestamp, as they can on a coarse clock. The offline queue must keep both.
func TestPublishCurrentDNA_KeepsTwoEventsOfOneClockTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		collector := newSlowFactsCollector(t)
		c.dnaCollector = collector

		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		collector.endRun(collector.complete)
		require.NoError(t, c.PublishCurrentDNA(t.Context()))

		assert.Equal(t, 2, q.Len())
	})
}

func TestFactSender_PublishesNothingAfterItsConnection(t *testing.T) {
	for name, end := range map[string]func(*TransportClient, *slowFactsCollector, context.CancelFunc){
		"disconnect": func(c *TransportClient, _ *slowFactsCollector, _ context.CancelFunc) {
			_ = c.Disconnect(context.Background())
		},
		"context": func(_ *TransportClient, _ *slowFactsCollector, cancel context.CancelFunc) { cancel() },
		"disconnect that also releases the collector": func(c *TransportClient, s *slowFactsCollector, _ context.CancelFunc) {
			c.SetOnDisconnect(func() { s.endRun(s.complete) })
			_ = c.Disconnect(context.Background())
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, q := newClientWithOfflineQueue(t)
			collector := newSlowFactsCollector(t)
			c.dnaCollector = collector
			require.NoError(t, c.PublishCurrentDNA(t.Context()))

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := c.startFactSender(ctx)
			end(c, collector, cancel)
			awaitClosed(t, done, "the end of the sender")

			assert.Equal(t, 1, q.Len())
			assert.Equal(t, rootOf(t, collector.fast), storedRoot(c))
		})
	}
}

// A connection that ends while its DNA is collected, for PublishCurrentDNA or
// after a configuration apply, stores and publishes nothing of that collection.
func TestDNAPublish_ConnectionEndsDuringCollection(t *testing.T) {
	publishes := map[string]func(*testing.T, *TransportClient, context.Context){
		"current": func(t *testing.T, c *TransportClient, ctx context.Context) {
			require.ErrorIs(t, c.PublishCurrentDNA(ctx), errDNAPublishEnded)
		},
		"after apply": func(_ *testing.T, c *TransportClient, ctx context.Context) {
			c.publishDNAAfterApply(ctx, "config-hash")
		},
	}
	ends := map[string]func(*TransportClient, context.CancelFunc){
		"disconnect": func(c *TransportClient, _ context.CancelFunc) { _ = c.Disconnect(context.Background()) },
		"context":    func(_ *TransportClient, cancel context.CancelFunc) { cancel() },
	}
	for publishName, publish := range publishes {
		for endName, end := range ends {
			t.Run(publishName+"/"+endName, func(t *testing.T) {
				c, q := newClientWithOfflineQueue(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				collector := newSlowFactsCollector(t)
				collector.onFragments = func() { end(c, cancel) }
				c.dnaCollector = collector

				publish(t, c, ctx)

				assert.Zero(t, q.Len())
				assert.Empty(t, storedRoot(c))
				assert.Empty(t, c.currentDNAAttrs)
			})
		}
	}
}

func TestDNAPublish_ReportOnlyDuringTheCollectionAfterAnApply(t *testing.T) {
	c, _ := newClientWithOfflineQueue(t)
	collector := newSlowFactsCollector(t)
	collector.onFragments = func() { c.EnterReportOnly(ReasonControllerLockedDown, "locked") }
	c.dnaCollector = collector

	c.publishDNAAfterApply(t.Context(), "config-hash")

	assert.Zero(t, c.offlineQueue.Len())
	assert.Empty(t, storedRoot(c))
	assert.Empty(t, c.currentDNAAttrs)
}

// A configuration apply that read the host before the slow facts were there ends
// after the slow collection did. The complete fragments stay the current ones.
func TestDNACollection_OlderFactsNeverReplaceNewer(t *testing.T) {
	c, _ := newClientWithOfflineQueue(t)
	collector := newSlowFactsCollector(t)
	reading, release := make(chan struct{}), make(chan struct{})
	collector.onFragments = func() { close(reading); <-release }
	c.dnaCollector = collector

	applied := make(chan struct{})
	go func() {
		defer close(applied)
		c.publishDNAAfterApply(t.Context(), "config-hash")
	}()
	awaitClosed(t, reading, "the apply's collection")
	collector.mu.Lock()
	collector.onFragments = nil
	collector.mu.Unlock()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	published := c.startFactSender(ctx)
	collector.endRun(collector.complete)
	complete := rootOf(t, collector.complete)
	require.Eventually(t, func() bool {
		return storedRoot(c) == complete || waitsForMutex("collectCurrentDNA")
	}, 30*time.Second, 5*time.Millisecond, "the sender neither stored the facts of the run nor waits for the apply")
	close(release)
	awaitClosed(t, applied, "the end of the apply")
	require.Eventually(t, func() bool { return storedRoot(c) == complete }, 30*time.Second, 5*time.Millisecond)
	cancel()
	awaitClosed(t, published, "the end of the sender")

	assert.Equal(t, complete, storedRoot(c))
}

// waitsForMutex reports whether a goroutine with fn on its stack waits for a mutex.
func waitsForMutex(fn string) bool {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	for _, stack := range bytes.Split(buf, []byte("\n\n")) {
		if bytes.Contains(stack, []byte(fn)) && bytes.Contains(stack, []byte("sync.(*Mutex).Lock")) {
			return true
		}
	}
	return false
}
