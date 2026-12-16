// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// scriptedLaunchctl answers each launchctl call with the next exit status of
// codes (0 is success; the last one repeats), taken from a real process
// (exitStatusErr), and records the argv of every call.
type scriptedLaunchctl struct {
	t     *testing.T
	codes []int
	mu    sync.Mutex
	calls [][]string
}

func (s *scriptedLaunchctl) run(_ context.Context, args ...string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := min(len(s.calls), len(s.codes)-1)
	s.calls = append(s.calls, args)
	if s.codes[i] == 0 {
		return nil, nil
	}
	return []byte("launchctl said no"), exitStatusErr(s.t, s.codes[i])
}

func (s *scriptedLaunchctl) requireCalls(t *testing.T, n int, argv ...string) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.calls) != n {
		t.Fatalf("launchctl ran %d times (%q), want %d", len(s.calls), s.calls, n)
	}
	for _, c := range s.calls {
		if !reflect.DeepEqual(c, argv) {
			t.Fatalf("launchctl argv = %q, want %q", c, argv)
		}
	}
}

// TestWaitJobGone_PollsPrintUntilNotLoaded: after a bootout the job may
// still be loaded for a moment; the wait polls `launchctl print` until it
// answers 113.
func TestWaitJobGone_PollsPrintUntilNotLoaded(t *testing.T) {
	l := &scriptedLaunchctl{t: t, codes: []int{0, 0, launchctlNotFound}}
	if err := waitJobGone(context.Background(), l.run, "system/x", time.Second, time.Millisecond); err != nil {
		t.Fatalf("waitJobGone: %v", err)
	}
	l.requireCalls(t, 3, "print", "system/x")
}

// TestWaitJobGone_BoundedByTimeout: a job that stays loaded is an error
// after the timeout.
func TestWaitJobGone_BoundedByTimeout(t *testing.T) {
	l := &scriptedLaunchctl{t: t, codes: []int{0}}
	start := time.Now()
	err := waitJobGone(context.Background(), l.run, "system/x", 100*time.Millisecond, 10*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "still loaded") {
		t.Fatalf("waitJobGone = %v, want a still-loaded error", err)
	}
	if waited := time.Since(start); waited < 100*time.Millisecond || waited > 10*time.Second {
		t.Fatalf("waited %s, want about the 100ms timeout", waited)
	}
}

// TestBootstrapRetrying_RetriesInputOutputError: launchd answers bootstrap
// with 5 (EIO) while a job of the same label is still going away; the
// bootstrap is retried with the same argv.
func TestBootstrapRetrying_RetriesInputOutputError(t *testing.T) {
	l := &scriptedLaunchctl{t: t, codes: []int{launchctlIOError, launchctlIOError, 0}}
	if err := bootstrapRetrying(context.Background(), l.run, "/L/x.plist", 4, time.Millisecond); err != nil {
		t.Fatalf("bootstrapRetrying: %v", err)
	}
	l.requireCalls(t, 3, "bootstrap", "system", "/L/x.plist")
}

// TestBootstrapRetrying_GivesUpAfterAttempts: exit 5 on every attempt is
// returned after the last one.
func TestBootstrapRetrying_GivesUpAfterAttempts(t *testing.T) {
	l := &scriptedLaunchctl{t: t, codes: []int{launchctlIOError}}
	err := bootstrapRetrying(context.Background(), l.run, "/L/x.plist", 3, time.Millisecond)
	if launchctlExitCode(err) != launchctlIOError {
		t.Fatalf("bootstrapRetrying = %v, want exit status 5", err)
	}
	l.requireCalls(t, 3, "bootstrap", "system", "/L/x.plist")
}

// TestBootstrapRetrying_OtherFailureIsNotRetried: any other failure returns
// at once.
func TestBootstrapRetrying_OtherFailureIsNotRetried(t *testing.T) {
	l := &scriptedLaunchctl{t: t, codes: []int{1}}
	if err := bootstrapRetrying(context.Background(), l.run, "/L/x.plist", 4, time.Millisecond); launchctlExitCode(err) != 1 {
		t.Fatalf("bootstrapRetrying = %v, want exit status 1", err)
	}
	l.requireCalls(t, 1, "bootstrap", "system", "/L/x.plist")
}
