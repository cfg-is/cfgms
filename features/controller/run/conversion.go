// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"errors"
	"time"
)

// errSealedFormNotAllowed means that the store may not hold the encrypted form yet: a
// node that does not read it still uses the store.
var errSealedFormNotAllowed = errors.New("the encrypted form is not allowed yet")

// conversionPace is how long a background conversion waits after a pass that left
// nothing to encrypt, and after one that did not finish, and how often it looks for
// other work meanwhile.
type conversionPace struct {
	rest, retry, look time.Duration
}

var defaultConversionPace = conversionPace{rest: time.Hour, retry: 5 * time.Minute, look: 5 * time.Minute}

// conversionLoop is a running background conversion.
type conversionLoop struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// startConversion runs pass now and then again at pace, until stop, and look, unless it
// is nil, between the passes. report gets the result of each call that stop did not cut
// short, on the goroutine of the loop.
func startConversion(pace conversionPace, pass, look func(context.Context) error, report func(error)) *conversionLoop {
	ctx, cancel := context.WithCancel(context.Background())
	l := &conversionLoop{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(l.done)
		for {
			err := pass(ctx)
			if ctx.Err() != nil {
				return
			}
			report(err)
			wait := pace.rest
			if err != nil {
				wait = pace.retry
			}
			if !pause(ctx, wait, pace.look, look, report) {
				return
			}
		}
	}()
	return l
}

// pause waits for d and calls look every interval of it. It returns false when ctx ended.
func pause(ctx context.Context, d, interval time.Duration, look func(context.Context) error, report func(error)) bool {
	for d > 0 {
		step := d
		if look != nil && interval > 0 {
			step = min(d, interval)
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(step):
		}
		if d -= step; d > 0 {
			err := look(ctx)
			if ctx.Err() != nil {
				return false
			}
			report(err)
		}
	}
	return true
}

// stop ends the loop and waits for it. It may be called more than once.
func (l *conversionLoop) stop() {
	l.cancel()
	<-l.done
}

const conversionPageSize = 100

// convertPages calls convert for every item that list returns, page by page. An item
// that cannot be converted now does not hold back the ones behind it: failure is the
// first such error. err is that of a page that could not be listed, which ends the pass.
func convertPages[T, K any](
	list func(after K, limit int) ([]T, error), id func(T) K, convert func(T) error,
) (failure, err error) {
	var after K // the zero key is before every item
	for more := true; more; {
		page, err := list(after, conversionPageSize)
		if err != nil {
			return failure, err
		}
		for _, item := range page {
			after = id(item)
			if err := convert(item); err != nil && failure == nil {
				failure = err
			}
		}
		more = len(page) == conversionPageSize
	}
	return failure, nil
}
