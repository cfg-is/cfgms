// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package internaldelivery

import (
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/cache"
)

// logPauseTime is the time between two log lines with the same key.
const logPauseTime = time.Minute

// LogPause says which of many log lines about the same thing are written: one a minute
// for each key. One question about many devices can fail once for each device.
type LogPause struct {
	// mu makes the look-up and the entry one step.
	mu     sync.Mutex
	logged *cache.Cache
}

// NewLogPause returns a LogPause. A nil clock is the time of the system.
func NewLogPause(clock cache.Clock) *LogPause {
	return &LogPause{logged: cache.NewCache(cache.CacheConfig{
		Name: "log-pause", MaxRuntimeItems: 1024, DefaultTTL: logPauseTime, Clock: clock,
	})}
}

// First reports whether there was no line for key in the last minute, and notes that
// there is one now.
func (p *LogPause) First(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, logged := p.logged.Get(key); logged {
		return false
	}
	return p.logged.Set(key, true, logPauseTime) == nil
}
