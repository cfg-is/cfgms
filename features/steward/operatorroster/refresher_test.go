// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package operatorroster

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
)

// refresherServer serves one signed manifest. Requests wait while hold is open, and
// are answered with an error while fail is set.
type refresherServer struct {
	*httptest.Server
	hold chan struct{}
	fail atomic.Bool
	hits atomic.Int64
}

func newRefresher(t *testing.T, ctx context.Context) (*ManifestRefresher, *refresherServer) {
	t.Helper()
	ca, caPool := revTestCA(t)
	raw := revTestSignManifest(t, revTestSigningCert(t, ca), 1, nil)
	s := &refresherServer{hold: make(chan struct{})}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		select {
		case <-s.hold:
		case <-r.Context().Done():
			return
		}
		if s.fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(raw)
	}))
	t.Cleanup(s.Close)
	ctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	return NewManifestRefresher(ctx, NewRevocationVerifier(caPool), s.Client(), s.URL, stewardtypes.ModuleTrustModeStrict, nil), s
}

func TestManifestRefresher_WaitersShareTheRunningFetch(t *testing.T) {
	r, s := newRefresher(t, t.Context())
	go r.Run(time.Hour)
	require.Eventually(t, func() bool { return s.hits.Load() == 1 }, 10*time.Second, time.Millisecond)

	var waiting sync.WaitGroup
	for range 5 {
		waiting.Go(func() {
			r.AwaitFresh(t.Context())
			assert.True(t, r.Fresh(), "the caller waited for the end of the fetch")
		})
	}
	assert.Never(t, r.Fresh, 50*time.Millisecond, 5*time.Millisecond)
	close(s.hold)
	waiting.Wait()
	r.AwaitFresh(t.Context())
	assert.Equal(t, int64(1), s.hits.Load(), "one fetch served every caller, and a fresh manifest needs none")
}

func TestManifestRefresher_AFailedFetchIsNotRepeatedAtOnceNorPutOff(t *testing.T) {
	r, s := newRefresher(t, t.Context())
	r.retryPause = time.Hour
	s.fail.Store(true)
	close(s.hold)

	r.AwaitFresh(t.Context())
	r.AwaitFresh(t.Context())
	assert.False(t, r.Fresh())
	assert.Equal(t, int64(1), s.hits.Load(), "the second caller does not repeat the fetch that has just failed")

	s.fail.Store(false)
	r.retryPause = 0
	r.AwaitFresh(t.Context())
	assert.True(t, r.Fresh(), "a later caller does not wait for the next periodic fetch")
}

func TestManifestRefresher_AHangingFetch(t *testing.T) {
	r, s := newRefresher(t, t.Context())
	r.waitLimit, r.fetchLimit, r.retryPause = 200*time.Millisecond, 3*time.Second, 0

	start := time.Now()
	r.AwaitFresh(t.Context())
	assert.GreaterOrEqual(t, time.Since(start), r.waitLimit)
	first := r.last
	r.AwaitFresh(t.Context())
	assert.Same(t, first, r.last, "callers in a row wait for the same fetch")
	select {
	case <-first.done:
		t.Fatal("the second caller must not have waited for the end of the fetch")
	default:
	}

	<-first.done
	close(s.hold)
	r.waitLimit = manifestWaitLimit
	r.AwaitFresh(t.Context())
	assert.True(t, r.Fresh(), "a fetch that hangs ends, and the next one can succeed")
}

func TestManifestRefresher_EndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	r, s := newRefresher(t, ctx)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		r.Run(time.Hour)
	}()
	require.Eventually(t, func() bool { return s.hits.Load() == 1 }, 10*time.Second, time.Millisecond)
	cancel()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end with its context")
	}
	r.AwaitFresh(t.Context())
	assert.False(t, r.Fresh())
}
