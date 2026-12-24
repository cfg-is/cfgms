// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package health

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cfgis/cfgms/pkg/testutil/logcapture"
)

// newSnapshotHandler returns a real Handler over a real Collector whose current
// snapshot (and only history entry) carries sys.
func newSnapshotHandler(t *testing.T, sys *SystemMetrics) *Handler {
	t.Helper()
	c := NewCollector(nil, nil, nil, nil)
	m := &ControllerMetrics{Timestamp: time.Now().Add(-time.Minute), System: sys}
	c.mu.Lock()
	c.currentMetrics = m
	c.metricsHistory = append(c.metricsHistory, m)
	c.mu.Unlock()
	return NewHandler(c, NewAlertManager(DefaultThresholds(), SMTPConfig{}), NewTraceManager(time.Hour))
}

func unavailableMemorySystem() *SystemMetrics {
	return &SystemMetrics{
		CPUPercent:        12.5,
		MemoryUnavailable: true,
		HeapBytes:         1 << 20,
		RSSBytes:          2 << 20,
		GoroutineCount:    42,
		CollectedAt:       time.Now(),
	}
}

func availableMemorySystem() *SystemMetrics {
	return &SystemMetrics{
		CPUPercent:      12.5,
		MemoryUsedBytes: 3 << 30,
		MemoryPercent:   37.5,
		HeapBytes:       1 << 20,
		RSSBytes:        2 << 20,
		GoroutineCount:  42,
		CollectedAt:     time.Now(),
	}
}

func serve(handler http.HandlerFunc, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func decodeBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response body is not valid JSON: %v; body = %q", err, rec.Body.String())
	}
	return body
}

func TestWriteSuccessResponseEncodeFailure(t *testing.T) {
	readLogs := logcapture.Start(t, "controller.health")
	h := newSnapshotHandler(t, availableMemorySystem())
	rec := httptest.NewRecorder()

	h.writeSuccessResponse(rec, map[string]interface{}{"v": math.NaN()})

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if rec.Body.Len() == 0 {
		t.Fatal("body is empty, want a JSON error")
	}
	body := decodeBody(t, rec)
	if _, ok := body["error"]; !ok {
		t.Fatalf("body = %v, want an error key", body)
	}
	if status, _ := body["status"].(float64); status != http.StatusInternalServerError {
		t.Fatalf("body status = %v, want 500", body["status"])
	}

	logged := logcapture.With(readLogs(), "ERROR", "Failed to encode health response")
	if len(logged) != 1 {
		t.Fatalf("logged %d %q error entries, want 1", len(logged), "Failed to encode health response")
	}
	if errText, _ := logged[0].Fields["error"].(string); errText == "" {
		t.Fatalf("error entry fields = %v, want a non-empty error field", logged[0].Fields)
	}
}

func TestWriteErrorResponseEncodesBeforeHeader(t *testing.T) {
	h := newSnapshotHandler(t, availableMemorySystem())
	rec := httptest.NewRecorder()

	h.writeErrorResponse(rec, http.StatusBadRequest, "Invalid start time", "bad value")

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if !strings.HasSuffix(rec.Body.String(), "\n") {
		t.Fatalf("body = %q, want trailing newline", rec.Body.String())
	}
	body := decodeBody(t, rec)
	if body["error"] != "Invalid start time" || body["detail"] != "bad value" {
		t.Fatalf("body = %v, want error and detail", body)
	}
	if status, _ := body["status"].(float64); status != http.StatusBadRequest {
		t.Fatalf("body status = %v, want 400", body["status"])
	}
}

func TestWriteSuccessResponseSuccessPath(t *testing.T) {
	h := newSnapshotHandler(t, availableMemorySystem())

	rec := serve(h.HandleMetrics, "/api/v1/health/metrics")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if !strings.HasSuffix(rec.Body.String(), "\n") {
		t.Fatalf("body = %q, want trailing newline", rec.Body.String())
	}
	system, ok := decodeBody(t, rec)["system"].(map[string]interface{})
	if !ok {
		t.Fatal("body has no system section")
	}
	if system["memory_percent"] != 37.5 {
		t.Fatalf("system.memory_percent = %v, want 37.5", system["memory_percent"])
	}
	if _, present := system["memory_unavailable"]; present {
		t.Fatalf("system.memory_unavailable present with memory available: %v", system)
	}
}

func TestHandleDetailedHealthMemoryUnavailable(t *testing.T) {
	h := newSnapshotHandler(t, unavailableMemorySystem())

	rec := serve(h.HandleDetailedHealth, "/api/v1/health/detailed")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var status HealthStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("body is not a complete HealthStatus: %v; body = %q", err, rec.Body.String())
	}
	system, ok := status.Components["system"]
	if !ok {
		t.Fatalf("components = %v, want a system component", status.Components)
	}
	if system.Details["memory_unavailable"] != true {
		t.Fatalf("system details = %v, want memory_unavailable true", system.Details)
	}
	if _, present := system.Details["memory_percent"]; present {
		t.Fatalf("system details = %v, want no memory_percent", system.Details)
	}
	if strings.Contains(system.Message, "0.0%") {
		t.Fatalf("system message = %q, must not report a 0.0%% measurement", system.Message)
	}
	if system.Status != "healthy" || system.Message != "System resources healthy (host memory unavailable)" {
		t.Fatalf("system = %q / %q, want healthy with host memory unavailable", system.Status, system.Message)
	}
}

func TestSystemComponentHealth(t *testing.T) {
	tests := []struct {
		name          string
		sys           *SystemMetrics
		wantStatus    string
		wantMessage   string
		wantMemoryKey bool
	}{
		{
			name:          "available healthy",
			sys:           &SystemMetrics{CPUPercent: 10, MemoryPercent: 20},
			wantStatus:    "healthy",
			wantMessage:   "System resources healthy",
			wantMemoryKey: true,
		},
		{
			name:          "available degraded by memory",
			sys:           &SystemMetrics{CPUPercent: 10, MemoryPercent: 85},
			wantStatus:    "degraded",
			wantMessage:   "High resource utilization - CPU: 10.0%, Memory: 85.0%",
			wantMemoryKey: true,
		},
		{
			name:          "available unhealthy by memory",
			sys:           &SystemMetrics{CPUPercent: 10, MemoryPercent: 95},
			wantStatus:    "unhealthy",
			wantMessage:   "Critical resource utilization - CPU: 10.0%, Memory: 95.0%",
			wantMemoryKey: true,
		},
		{
			name:        "unavailable healthy",
			sys:         &SystemMetrics{CPUPercent: 10, MemoryUnavailable: true},
			wantStatus:  "healthy",
			wantMessage: "System resources healthy (host memory unavailable)",
		},
		{
			name:        "unavailable degraded by CPU",
			sys:         &SystemMetrics{CPUPercent: 85, MemoryUnavailable: true},
			wantStatus:  "degraded",
			wantMessage: "High resource utilization - CPU: 85.0%, Memory: unavailable",
		},
		{
			name:        "unavailable unhealthy by CPU",
			sys:         &SystemMetrics{CPUPercent: 95, MemoryUnavailable: true},
			wantStatus:  "unhealthy",
			wantMessage: "Critical resource utilization - CPU: 95.0%, Memory: unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := systemComponentHealth(tt.sys)
			if got.Status != tt.wantStatus {
				t.Fatalf("Status = %q, want %q", got.Status, tt.wantStatus)
			}
			if got.Message != tt.wantMessage {
				t.Fatalf("Message = %q, want %q", got.Message, tt.wantMessage)
			}
			_, hasMemory := got.Details["memory_percent"]
			if hasMemory != tt.wantMemoryKey {
				t.Fatalf("memory_percent present = %v, want %v (details %v)", hasMemory, tt.wantMemoryKey, got.Details)
			}
			_, hasUnavailable := got.Details["memory_unavailable"]
			if hasUnavailable == tt.wantMemoryKey {
				t.Fatalf("memory_unavailable present = %v, want %v (details %v)", hasUnavailable, !tt.wantMemoryKey, got.Details)
			}
			for _, key := range []string{"cpu_percent", "goroutines", "heap_bytes"} {
				if _, ok := got.Details[key]; !ok {
					t.Fatalf("details = %v, want %s", got.Details, key)
				}
			}
		})
	}
}

func TestHandleMetricsMemoryUnavailable(t *testing.T) {
	h := newSnapshotHandler(t, unavailableMemorySystem())

	rec := serve(h.HandleMetrics, "/api/v1/health/metrics")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var metrics ControllerMetrics
	if err := json.Unmarshal(rec.Body.Bytes(), &metrics); err != nil {
		t.Fatalf("body is not valid metrics JSON: %v; body = %q", err, rec.Body.String())
	}
	if metrics.System == nil || !metrics.System.MemoryUnavailable {
		t.Fatalf("system = %+v, want memory_unavailable true", metrics.System)
	}
}

func TestHandleMetricsHistoryMemoryUnavailable(t *testing.T) {
	h := newSnapshotHandler(t, unavailableMemorySystem())

	rec := serve(h.HandleMetricsHistory, "/api/v1/health/metrics/history")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var history struct {
		Count   int                  `json:"count"`
		Metrics []*ControllerMetrics `json:"metrics"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &history); err != nil {
		t.Fatalf("body is not valid history JSON: %v; body = %q", err, rec.Body.String())
	}
	if history.Count != 1 || len(history.Metrics) != 1 {
		t.Fatalf("history count = %d (%d entries), want 1", history.Count, len(history.Metrics))
	}
	for i, m := range history.Metrics {
		if m.System == nil || !m.System.MemoryUnavailable {
			t.Fatalf("history[%d].system = %+v, want memory_unavailable true", i, m.System)
		}
	}
}

func TestPrometheusOmitsUnavailableMemory(t *testing.T) {
	t.Run("unavailable", func(t *testing.T) {
		body := serve(newSnapshotHandler(t, unavailableMemorySystem()).HandlePrometheusMetrics,
			"/api/v1/health/metrics/prometheus").Body.String()
		if !strings.Contains(body, "cfgms_cpu_percent") {
			t.Fatalf("exposition lacks cfgms_cpu_percent:\n%s", body)
		}
		for _, name := range []string{"cfgms_memory_percent", "cfgms_memory_bytes"} {
			if strings.Contains(body, name) {
				t.Fatalf("exposition carries %s with memory unavailable:\n%s", name, body)
			}
		}
		for _, name := range []string{"cfgms_goroutines", "cfgms_heap_bytes"} {
			if !strings.Contains(body, name) {
				t.Fatalf("exposition lacks %s:\n%s", name, body)
			}
		}
	})

	t.Run("available", func(t *testing.T) {
		body := serve(newSnapshotHandler(t, availableMemorySystem()).HandlePrometheusMetrics,
			"/api/v1/health/metrics/prometheus").Body.String()
		for _, sample := range []string{"cfgms_cpu_percent 12.50\n", "cfgms_memory_percent 37.50\n", "cfgms_memory_bytes 3221225472\n"} {
			if !strings.Contains(body, sample) {
				t.Fatalf("exposition lacks %q:\n%s", sample, body)
			}
		}
	})
}
