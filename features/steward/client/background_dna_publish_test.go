// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"bytes"
	"context"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

// slowFactsCollector is a DNACollector whose facts change when a background run
// ends: endRun switches to the given fragments and announces the end.
type slowFactsCollector struct {
	fast, complete, later []*commonpb.Fragment

	// onFragments, when set, runs in every CollectFragments after the facts were read.
	onFragments func()

	mu    sync.Mutex
	facts []*commonpb.Fragment
	ended uint64
	next  chan struct{}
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
	return s.ended, false, s.next
}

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

func TestStartBackgroundDNAPublish_PublishesTheChangesOfEachRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		collector := newSlowFactsCollector(t)
		c.dnaCollector = collector
		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		require.Equal(t, 1, q.Len())

		// This run ends before the start of the publish and still counts.
		collector.endRun(collector.complete)
		ctx, cancel := context.WithCancel(t.Context())
		done := c.StartBackgroundDNAPublish(ctx)
		synctest.Wait()
		assert.Equal(t, 2, q.Len())
		assert.Equal(t, rootOf(t, collector.complete), storedRoot(c))

		collector.endRun(collector.complete)
		synctest.Wait()
		assert.Equal(t, 2, q.Len(), "a run that changed nothing sends nothing")

		collector.endRun(collector.later)
		synctest.Wait()
		assert.Equal(t, 3, q.Len(), "the changes of a later run are sent when it ends")
		assert.Equal(t, rootOf(t, collector.later), storedRoot(c))

		cancel()
		<-done
	})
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

func TestStartBackgroundDNAPublish_PublishesNothingAfterItsConnection(t *testing.T) {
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
			done := c.StartBackgroundDNAPublish(ctx)
			end(c, collector, cancel)
			awaitClosed(t, done, "the end of the wait")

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
	published := c.StartBackgroundDNAPublish(ctx)
	collector.endRun(collector.complete)
	complete := rootOf(t, collector.complete)
	require.Eventually(t, func() bool {
		return storedRoot(c) == complete || waitsForMutex("collectCurrentDNA")
	}, 30*time.Second, 5*time.Millisecond, "the publish neither stored the facts of the run nor waits for the apply")
	close(release)
	awaitClosed(t, applied, "the end of the apply")
	require.Eventually(t, func() bool { return storedRoot(c) == complete }, 30*time.Second, 5*time.Millisecond)
	cancel()
	awaitClosed(t, published, "the end of the publish")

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
