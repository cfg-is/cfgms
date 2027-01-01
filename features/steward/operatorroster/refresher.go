// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package operatorroster

import (
	"context"
	"net/http"
	"sync"
	"time"

	stewardtrust "github.com/cfgis/cfgms/pkg/modules/trust"
)

const (
	// manifestWaitLimit bounds how long after the start of a fetch AwaitFresh waits for
	// it. Callers that wait for the same fetch share the limit.
	manifestWaitLimit = 10 * time.Second

	// manifestRetryPause is how long after the end of a fetch AwaitFresh starts no other
	// one, so callers that queued up behind a failed fetch do not each make their own.
	manifestRetryPause = 2 * time.Second

	// manifestFetchLimit bounds one fetch, so one that hangs does not hold up the next.
	manifestFetchLimit = time.Minute
)

// ManifestRefresher keeps the manifest of a RevocationVerifier current for as long as
// one connection lives. It runs at most one fetch at a time. It decides only when a
// manifest is fetched, never what is accepted: that stays with the verifier.
type ManifestRefresher struct {
	ctx        context.Context
	verifier   *RevocationVerifier
	httpClient *http.Client
	url        string
	mode       stewardtrust.TrustMode
	logFn      func(err error)

	waitLimit, retryPause, fetchLimit time.Duration

	mu   sync.Mutex
	last *manifestFetch
}

// manifestFetch is one fetch. ended is zero while it runs and is guarded by the mu of
// its ManifestRefresher; done is closed when it has ended.
type manifestFetch struct {
	started, ended time.Time
	done           chan struct{}
}

// NewManifestRefresher returns a refresher that fetches url with httpClient into
// verifier under mode until ctx ends. logFn, when not nil, receives each fetch error.
func NewManifestRefresher(ctx context.Context, verifier *RevocationVerifier, httpClient *http.Client, url string, mode stewardtrust.TrustMode, logFn func(err error)) *ManifestRefresher {
	return &ManifestRefresher{
		ctx: ctx, verifier: verifier, httpClient: httpClient, url: url, mode: mode, logFn: logFn,
		waitLimit: manifestWaitLimit, retryPause: manifestRetryPause, fetchLimit: manifestFetchLimit,
	}
}

// Run fetches at once and then every interval until the refresher's context ends.
func (r *ManifestRefresher) Run(interval time.Duration) {
	defer r.httpClient.CloseIdleConnections()
	everyInterval(r.ctx, interval, func() { <-r.fetch(0).done })
}

// Fresh reports whether the verifier holds a manifest young enough for CheckRevocation
// to accept a certificate with it.
func (r *ManifestRefresher) Fresh() bool {
	issued, verified := r.verifier.NewestIssuedAt()
	return verified && time.Since(issued) <= ManifestMaxAge
}

// AwaitFresh returns at once when the verifier holds a fresh manifest. Otherwise it
// waits for a fetch, and starts one unless one is running or has just ended. It returns
// when that fetch ends, at manifestWaitLimit after the fetch started, or when ctx or the
// refresher's context ends. The caller's own check judges the result.
func (r *ManifestRefresher) AwaitFresh(ctx context.Context) {
	if r.Fresh() {
		return
	}
	f := r.fetch(r.retryPause)
	ctx, cancel := context.WithDeadline(ctx, f.started.Add(r.waitLimit))
	defer cancel()
	select {
	case <-f.done:
	case <-ctx.Done():
	case <-r.ctx.Done():
	}
}

// fetch returns the fetch that runs now, or the last one when it ended less than pause
// ago, and starts one otherwise.
func (r *ManifestRefresher) fetch(pause time.Duration) *manifestFetch {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.last; f != nil && (f.ended.IsZero() || time.Since(f.ended) < pause) {
		return f
	}
	f := &manifestFetch{started: time.Now(), done: make(chan struct{})}
	r.last = f
	go func() {
		defer func() {
			r.mu.Lock()
			f.ended = time.Now()
			r.mu.Unlock()
			close(f.done)
		}()
		ctx, cancel := context.WithTimeout(r.ctx, r.fetchLimit)
		defer cancel()
		err := r.verifier.FetchAndVerify(ctx, r.httpClient, r.url, r.mode)
		if err != nil && r.ctx.Err() == nil && r.logFn != nil {
			r.logFn(err)
		}
	}()
	return f
}
