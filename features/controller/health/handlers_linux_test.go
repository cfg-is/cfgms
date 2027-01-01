// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package health

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestHandlersOverUnreadableMeminfo runs the real collector against a host
// whose /proc/meminfo cannot be read and checks the JSON endpoints answer a
// complete body (not an empty 200) that reports memory as unavailable.
func TestHandlersOverUnreadableMeminfo(t *testing.T) {
	t.Setenv("HOST_PROC", t.TempDir())
	system, _ := newEmptyCPUCollector(t)
	c := NewCollector(nil, nil, nil, system)
	if err := c.Start(context.Background(), time.Hour); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() { _ = c.Stop() })

	deadline := time.Now().Add(5 * time.Second)
	for {
		if m, err := c.GetCurrentMetrics(); err == nil && m.System != nil && m.System.MemoryUnavailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("collector produced no snapshot with memory unavailable")
		}
		time.Sleep(10 * time.Millisecond)
	}
	h := NewHandler(c, NewAlertManager(DefaultThresholds(), SMTPConfig{}), NewTraceManager(time.Hour))

	detailed := serve(h.HandleDetailedHealth, "/api/v1/health/detailed")
	if detailed.Code != http.StatusOK {
		t.Fatalf("detailed status = %d, want 200; body = %s", detailed.Code, detailed.Body.String())
	}
	var status HealthStatus
	if err := json.Unmarshal(detailed.Body.Bytes(), &status); err != nil {
		t.Fatalf("detailed body is not valid JSON: %v; body = %q", err, detailed.Body.String())
	}
	details := status.Components["system"].Details
	if details["memory_unavailable"] != true {
		t.Fatalf("system details = %v, want memory_unavailable true", details)
	}
	if _, present := details["memory_percent"]; present {
		t.Fatalf("system details = %v, want no memory_percent", details)
	}

	metrics := serve(h.HandleMetrics, "/api/v1/health/metrics")
	if metrics.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200; body = %s", metrics.Code, metrics.Body.String())
	}
	if !strings.Contains(metrics.Body.String(), `"memory_unavailable":true`) {
		t.Fatalf("metrics body = %s, want memory_unavailable true", metrics.Body.String())
	}

	prom := serve(h.HandlePrometheusMetrics, "/api/v1/health/metrics/prometheus").Body.String()
	if strings.Contains(prom, "cfgms_memory_") {
		t.Fatalf("exposition carries memory series with memory unavailable:\n%s", prom)
	}
}
