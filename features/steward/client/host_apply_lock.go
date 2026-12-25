// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"path/filepath"
	"sync"
)

// hostApplyLocks holds one lock per identity directory of this process.
var hostApplyLocks sync.Map

// hostApplyLock is a mutex that every client of one steward in this process shares.
// An apply does not stop when its client is disconnected, so a client that replaces
// another one waits for it: two applies never change the host at the same time. The
// zero value, for a client without an identity directory, is a mutex of its own.
type hostApplyLock struct {
	own    sync.Mutex
	shared *sync.Mutex
}

// share makes the lock the one of the steward whose identity is in dir.
func (l *hostApplyLock) share(dir string) {
	if dir == "" {
		return
	}
	mu, _ := hostApplyLocks.LoadOrStore(filepath.Clean(dir), &sync.Mutex{})
	l.shared = mu.(*sync.Mutex)
}

func (l *hostApplyLock) mutex() *sync.Mutex {
	if l.shared != nil {
		return l.shared
	}
	return &l.own
}

func (l *hostApplyLock) Lock()         { l.mutex().Lock() }
func (l *hostApplyLock) TryLock() bool { return l.mutex().TryLock() }
func (l *hostApplyLock) Unlock()       { l.mutex().Unlock() }
