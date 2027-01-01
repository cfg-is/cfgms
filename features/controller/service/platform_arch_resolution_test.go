// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
)

// osAndCPUArchDNA is the DNA a steward in the field publishes for its platform
// and arch: "os" in its host:os fragment and "cpu_arch" in its host:cpu
// fragment. It carries no "platform" or "arch" key.
func osAndCPUArchDNA(t *testing.T, stewardID, goos, goarch string) *common.DNA {
	t.Helper()
	dna := &common.DNA{Id: stewardID}
	if goos != "" {
		frag, err := sdna.NewFragment("host:os", "steward", sdna.MapState{"os": goos})
		require.NoError(t, err)
		dna.Fragments = append(dna.Fragments, frag)
	}
	if goarch != "" {
		frag, err := sdna.NewFragment("host:cpu", "steward", sdna.MapState{"cpu_arch": goarch})
		require.NoError(t, err)
		dna.Fragments = append(dna.Fragments, frag)
	}
	return dna
}

// TestPlatformArch_RoleConfigSelector proves role config selectors resolve arch:
// and platform: from the os and cpu_arch a steward reports in its DNA.
func TestPlatformArch_RoleConfigSelector(t *testing.T) {
	ctx := context.Background()
	svc := NewControllerService(logging.NewNoopLogger())
	require.NoError(t, svc.RegisterSteward("pa-linux", "tenant-pa", "addr-1", "active"))
	require.True(t, svc.SetStewardDNA("pa-linux", osAndCPUArchDNA(t, "pa-linux", "linux", "amd64")))
	require.NoError(t, svc.RegisterSteward("pa-no-arch", "tenant-pa", "addr-2", "active"))
	require.True(t, svc.SetStewardDNA("pa-no-arch", osAndCPUArchDNA(t, "pa-no-arch", "linux", "")))

	for _, tc := range []struct {
		steward, selector string
		want              bool
	}{
		{"pa-linux", "arch:amd64", true},
		{"pa-linux", "platform:linux", true},
		{"pa-linux", "platform:linux arch:amd64", true},
		{"pa-linux", "arch:arm64", false},
		{"pa-linux", "platform:windows", false},
		// A steward that reported no cpu_arch has no arch.
		{"pa-no-arch", "platform:linux", true},
		{"pa-no-arch", "arch:amd64", false},
	} {
		got, err := svc.StewardMatchesSelector(ctx, "tenant-pa", tc.steward, tc.selector)
		require.NoError(t, err, tc.selector)
		assert.Equal(t, tc.want, got, "%s matches %q", tc.steward, tc.selector)
	}

	// The fleet index view of the same steward carries the derived keys too.
	info, ok := svc.GetStewardInfo("pa-linux")
	require.True(t, ok)
	attrs := FleetDNAAttributes(info, nil)
	assert.Equal(t, "linux", attrs["platform"])
	assert.Equal(t, "amd64", attrs["arch"])
	noArch, ok := svc.GetStewardInfo("pa-no-arch")
	require.True(t, ok)
	_, hasArch := FleetDNAAttributes(noArch, nil)["arch"]
	assert.False(t, hasArch, "no cpu_arch reported, no arch")
}
