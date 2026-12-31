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

// slowFactsCollector is a DNACollector whose facts change when its slow
// collection ends: finish switches from the fast to the complete fragments, and
// releases WaitForBackground with the given answer.
type slowFactsCollector struct {
	fast, complete []*commonpb.Fragment
	ended          chan struct{}
	kept           bool

	// onFragments, when set, runs in every CollectFragments after the facts were read.
	onFragments func()

	mu    sync.Mutex
	facts []*commonpb.Fragment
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
		ended:    make(chan struct{}),
	}
	s.facts = s.fast
	return s
}

func (s *slowFactsCollector) finish(kept bool) {
	s.mu.Lock()
	s.facts, s.kept = s.complete, kept
	s.mu.Unlock()
	close(s.ended)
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

func (s *slowFactsCollector) WaitForBackground(ctx context.Context) bool {
	select {
	case <-s.ended:
		return s.kept
	case <-ctx.Done():
		return false
	}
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

func TestStartCompleteDNAPublish_PublishesOnceWhenTheSlowFactsAreThere(t *testing.T) {
	c, q := newClientWithOfflineQueue(t)
	collector := newSlowFactsCollector(t)
	c.dnaCollector = collector
	require.NoError(t, c.PublishCurrentDNA(t.Context()))
	require.Equal(t, 1, q.Len())

	done := c.StartCompleteDNAPublish(t.Context())
	collector.finish(true)
	awaitClosed(t, done, "the end of the publish")

	assert.Equal(t, 2, q.Len())
	assert.Equal(t, rootOf(t, collector.complete), storedRoot(c))

	// A connection whose first publish already has every fact sends nothing more.
	awaitClosed(t, c.StartCompleteDNAPublish(t.Context()), "the end of the publish")
	assert.Equal(t, 2, q.Len())
}

// Time stands still inside a synctest bubble, so both publishes carry the same
// timestamp, as they can on a coarse clock. The offline queue must keep both.
func TestPublishCurrentDNA_KeepsTwoEventsOfOneClockTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, q := newClientWithOfflineQueue(t)
		collector := newSlowFactsCollector(t)
		c.dnaCollector = collector

		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		collector.finish(true)
		require.NoError(t, c.PublishCurrentDNA(t.Context()))

		assert.Equal(t, 2, q.Len())
	})
}

func TestStartCompleteDNAPublish_PublishesNothingWhenItsWaitEnds(t *testing.T) {
	for name, end := range map[string]func(*TransportClient, *slowFactsCollector, context.CancelFunc){
		"disconnect": func(c *TransportClient, _ *slowFactsCollector, _ context.CancelFunc) {
			_ = c.Disconnect(context.Background())
		},
		"context":           func(_ *TransportClient, _ *slowFactsCollector, cancel context.CancelFunc) { cancel() },
		"stopped collector": func(_ *TransportClient, s *slowFactsCollector, _ context.CancelFunc) { s.finish(false) },
		"disconnect that also releases the collector": func(c *TransportClient, s *slowFactsCollector, _ context.CancelFunc) {
			c.SetOnDisconnect(func() { s.finish(true) })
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
			done := c.StartCompleteDNAPublish(ctx)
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

	published := c.StartCompleteDNAPublish(t.Context())
	collector.finish(true)
	require.Eventually(t, func() bool {
		select {
		case <-published:
			return true
		default:
			return waitsForMutex("collectCurrentDNA")
		}
	}, 30*time.Second, 5*time.Millisecond, "the complete publish neither ended nor waits for the apply")
	close(release)
	awaitClosed(t, applied, "the end of the apply")
	awaitClosed(t, published, "the end of the publish")

	assert.Equal(t, rootOf(t, collector.complete), storedRoot(c))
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
