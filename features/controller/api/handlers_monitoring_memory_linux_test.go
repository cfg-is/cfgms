// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/health"
)

// TestSystemMetricsOmitsUsedBytesWhenHostMemoryUnavailable runs the real system
// collector against a proc directory that has a CPU line but no meminfo, as a
// controller under the shipped service unit sees it, and checks that
// GET /api/v1/monitoring/metrics reports no used_bytes rather than a 0 reading
// while the process memory values stay.
func TestSystemMetricsOmitsUsedBytesWhenHostMemoryUnavailable(t *testing.T) {
	procDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(procDir, "stat"),
		[]byte("cpu  100 0 100 1000 0 0 0 0 0 0\n"), 0o600))
	t.Setenv("HOST_PROC", procDir)

	systemCollector, err := health.NewDefaultSystemCollector()
	require.NoError(t, err)
	collector := health.NewCollector(nil, nil, nil, systemCollector)
	require.NoError(t, collector.Start(context.Background(), time.Hour))
	t.Cleanup(func() { _ = collector.Stop() })
	require.Eventually(t, func() bool {
		m, metricsErr := collector.GetCurrentMetrics()
		return metricsErr == nil && m.System != nil
	}, 5*time.Second, 10*time.Millisecond)
	current, err := collector.GetCurrentMetrics()
	require.NoError(t, err)
	require.True(t, current.System.MemoryUnavailable, "the fake proc directory has no meminfo")

	server := setupTestServer(t)
	server.healthCollector = collector

	rec := httptest.NewRecorder()
	server.handleSystemMetrics(rec, httptest.NewRequest(http.MethodGet, "/api/v1/monitoring/metrics", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var body struct {
		Data struct {
			Memory map[string]int64 `json:"memory"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	memory := body.Data.Memory
	require.NotNil(t, memory, "response carries a memory section: %s", rec.Body.String())
	assert.NotContains(t, memory, "used_bytes")
	assert.Contains(t, memory, "heap_bytes")
	assert.Contains(t, memory, "rss_bytes")
}
