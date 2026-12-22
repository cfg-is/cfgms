// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package health

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// memoryWarnings returns the recorded warnings that concern host memory; the
// CPU-unavailable warning is counted separately.
func memoryWarnings(l *warnCountingLogger) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, w := range l.warns {
		if strings.Contains(strings.ToLower(w), "memory") {
			out = append(out, w)
		}
	}
	return out
}

// TestCollectMetricsUnreadableMeminfo reproduces a host whose /proc/meminfo
// cannot be read (as under the shipped service unit's ProcSubset=pid): the
// memory library then returns a zero total and a NaN percent with a nil error.
// The collector must report memory as unavailable with zero values, keep the
// snapshot JSON-encodable, and warn once over its life.
func TestCollectMetricsUnreadableMeminfo(t *testing.T) {
	t.Setenv("HOST_PROC", t.TempDir())
	c, l := newEmptyCPUCollector(t)

	for i := 0; i < 2; i++ {
		if err := c.CollectMetrics(context.Background()); err != nil {
			t.Fatalf("CollectMetrics() #%d error = %v, want nil", i, err)
		}
		m := c.GetMetrics()
		if math.IsNaN(m.MemoryPercent) || m.MemoryPercent != 0 {
			t.Fatalf("MemoryPercent = %v, want 0", m.MemoryPercent)
		}
		if m.MemoryUsedBytes != 0 {
			t.Fatalf("MemoryUsedBytes = %d, want 0", m.MemoryUsedBytes)
		}
		if !m.MemoryUnavailable {
			t.Fatal("MemoryUnavailable = false, want true")
		}
	}

	if got := memoryWarnings(l); len(got) != 1 {
		t.Fatalf("memory warnings = %d (%v), want exactly 1", len(got), got)
	}

	body, err := json.Marshal(c.GetMetrics())
	if err != nil {
		t.Fatalf("json.Marshal(metrics) error = %v", err)
	}
	if !strings.Contains(string(body), `"memory_unavailable":true`) {
		t.Fatalf("metrics JSON = %s, want memory_unavailable true", body)
	}
}
