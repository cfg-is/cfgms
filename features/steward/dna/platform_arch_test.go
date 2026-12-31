// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dna

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
)

// TestPlatformArch_RealCollectorFragments proves that the platform and arch the
// controller derives from a steward's published DNA fragments are the Go runtime
// names of the host the steward runs on. It runs this platform's real hardware
// CPU and software OS collectors, partitions their output into host:* fragments
// as a steward publishes them, flattens the fragments as the controller does and
// applies pkgdna.WithPlatformArch. It carries no build tag, so the Linux,
// Windows and macOS CI legs each prove their own platform.
func TestPlatformArch_RealCollectorFragments(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	attrs := make(map[string]string)
	// The collectors set cpu_arch and os from the Go runtime before any optional
	// lookup; an error reports only that an optional detail could not be read.
	if err := NewHardwareCollector(ctx).CollectCPU(ctx, attrs); err != nil {
		t.Logf("CollectCPU reported an optional detail it could not read: %v", err)
	}
	if err := NewSoftwareCollector(ctx).CollectOS(ctx, attrs); err != nil {
		t.Logf("CollectOS reported an optional detail it could not read: %v", err)
	}

	frags, _, err := PartitionHostFacts(attrs, entitygraphtypes.DefaultTaxonomy(), nil)
	require.NoError(t, err)
	require.NotEmpty(t, frags)

	flat := pkgdna.FlattenFragments(frags)
	// The published fragments carry no platform/arch of their own (the allowlist
	// leaves out runtime_os/runtime_arch), so the derivation is what supplies them.
	_, hasPlatform := flat[pkgdna.PlatformAttr]
	_, hasArch := flat[pkgdna.ArchAttr]
	require.False(t, hasPlatform, "a published fragment carries no platform key")
	require.False(t, hasArch, "a published fragment carries no arch key")
	assert.NotContains(t, flat, "runtime_os")
	assert.NotContains(t, flat, "runtime_arch")

	resolved := pkgdna.WithPlatformArch(flat)
	assert.Equal(t, runtime.GOOS, resolved[pkgdna.PlatformAttr])
	assert.Equal(t, runtime.GOARCH, resolved[pkgdna.ArchAttr])
}
