//go:build darwin

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDarwinCollectOSVersion(t *testing.T) {
	attrs := make(map[string]string)
	require.NoError(t, (&DarwinSoftwareCollector{}).CollectOSVersion(context.Background(), attrs))
	for _, key := range []string{"os_version", "os_build", "os_name", "kernel_version"} {
		assert.NotEmpty(t, attrs[key], key)
	}
	assert.Len(t, attrs, 4)
}

// The background read gives the same version facts, for when the light read fails.
func TestDarwinCollectOS_HasTheFactsOfTheLightRead(t *testing.T) {
	light, background := make(map[string]string), make(map[string]string)
	collector := &DarwinSoftwareCollector{}
	require.NoError(t, collector.CollectOSVersion(context.Background(), light))
	require.NoError(t, collector.CollectOS(context.Background(), background))
	for key, value := range light {
		assert.Equal(t, value, background[key], key)
	}
}

func TestDarwinCollectDomain_SetsNothing(t *testing.T) {
	attrs := make(map[string]string)
	require.NoError(t, (&DarwinSecurityCollector{}).CollectDomain(context.Background(), attrs))
	assert.Empty(t, attrs)
}

func TestDarwinHardwareRead_CPUCountAndNoRawBootTime(t *testing.T) {
	col := &DarwinHardwareCollector{}
	attrs := make(map[string]string)
	require.NoError(t, col.CollectCPU(context.Background(), attrs))
	assert.Equal(t, attrs["cpu_logical_cores"], attrs["cpu_count"])
	assert.NotEmpty(t, attrs["cpu_count"])

	require.NoError(t, col.CollectMotherboard(context.Background(), attrs))
	assert.NotContains(t, attrs, "boot_time")
	assert.NotContains(t, attrs, "os_version", "the light read is the one source")
}
