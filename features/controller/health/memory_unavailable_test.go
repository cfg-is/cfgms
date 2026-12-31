// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package health

import (
	"math"
	"strings"
	"testing"

	"github.com/shirou/gopsutil/v3/mem"
)

func TestHostMemory(t *testing.T) {
	tests := []struct {
		name        string
		vmem        *mem.VirtualMemoryStat
		wantOK      bool
		wantUsed    int64
		wantPercent float64
	}{
		{
			name:        "measured values pass through",
			vmem:        &mem.VirtualMemoryStat{Total: 8 << 30, Used: 2 << 30, UsedPercent: 25},
			wantOK:      true,
			wantUsed:    2 << 30,
			wantPercent: 25,
		},
		{
			name: "zero total is unavailable",
			vmem: &mem.VirtualMemoryStat{Total: 0, Used: 0, UsedPercent: math.NaN()},
		},
		{
			name: "NaN percent with a total is unavailable",
			vmem: &mem.VirtualMemoryStat{Total: 8 << 30, Used: 2 << 30, UsedPercent: math.NaN()},
		},
		{
			name: "infinite percent with a total is unavailable",
			vmem: &mem.VirtualMemoryStat{Total: 8 << 30, Used: 2 << 30, UsedPercent: math.Inf(1)},
		},
		{
			name: "negative infinite percent with a total is unavailable",
			vmem: &mem.VirtualMemoryStat{Total: 8 << 30, Used: 2 << 30, UsedPercent: math.Inf(-1)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			used, percent, ok := hostMemory(tt.vmem)
			if ok != tt.wantOK {
				t.Fatalf("hostMemory() ok = %v, want %v", ok, tt.wantOK)
			}
			if used != tt.wantUsed {
				t.Fatalf("hostMemory() used = %d, want %d", used, tt.wantUsed)
			}
			if math.IsNaN(percent) || math.IsInf(percent, 0) || percent != tt.wantPercent {
				t.Fatalf("hostMemory() percent = %v, want %v", percent, tt.wantPercent)
			}
		})
	}
}

func TestExtractMetricValueMemoryUnavailable(t *testing.T) {
	m := NewAlertManager(nil, SMTPConfig{})

	unavailable := &ControllerMetrics{System: &SystemMetrics{CPUPercent: 12, MemoryUnavailable: true}}
	if _, _, err := m.extractMetricValue(unavailable, "memory_percent"); err == nil {
		t.Fatal("extractMetricValue(memory_percent) error = nil with memory unavailable, want error")
	} else if !strings.Contains(err.Error(), "memory_percent") {
		t.Fatalf("extractMetricValue(memory_percent) error = %q, want metric name", err)
	}
	// The other system metrics are still measured.
	if v, _, err := m.extractMetricValue(unavailable, "cpu_percent"); err != nil || v != 12 {
		t.Fatalf("extractMetricValue(cpu_percent) = %v, %v; want 12, nil", v, err)
	}

	available := &ControllerMetrics{System: &SystemMetrics{MemoryPercent: 42}}
	if v, typ, err := m.extractMetricValue(available, "memory_percent"); err != nil || v != 42 || typ != MetricTypeSystem {
		t.Fatalf("extractMetricValue(memory_percent) = %v, %v, %v; want 42, system, nil", v, typ, err)
	}
}
