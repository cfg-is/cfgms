// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package main

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows/registry"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/steward/dna"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

// installTestProgram writes a machine-wide uninstall entry, removed on cleanup.
func installTestProgram(t *testing.T) pkgdna.SoftwareProgram {
	t.Helper()
	program := pkgdna.SoftwareProgram{
		Name:      "cfgms-dna-test-" + uuid.NewString(),
		Version:   "1.2.3",
		Publisher: "acme-corp",
	}
	path := `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\` + program.Name
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, registry.DeleteKey(registry.LOCAL_MACHINE, path)) })
	defer func() { _ = key.Close() }()
	require.NoError(t, key.SetStringValue("DisplayName", program.Name))
	require.NoError(t, key.SetStringValue("DisplayVersion", program.Version))
	require.NoError(t, key.SetStringValue("Publisher", program.Publisher))
	return program
}

// storedPrograms is the program list of the host:software fragment in record.
func storedPrograms(t *testing.T, record *commonpb.DNA) []pkgdna.SoftwareProgram {
	t.Helper()
	for _, fragment := range record.Fragments {
		if fragment.FragmentId == pkgdna.SoftwareFragmentKind {
			inventory, err := pkgdna.DecodeSoftwareInventory(fragment.CanonicalBytes)
			require.NoError(t, err)
			return inventory.Programs
		}
	}
	t.Fatalf("the record has no %s fragment", pkgdna.SoftwareFragmentKind)
	return nil
}

// TestFirstCompleteDNA_ProgramInstalledWhileStoppedIsStored: a program installed
// while the steward was stopped is in the stored software list after the first
// complete snapshot.
func TestFirstCompleteDNA_ProgramInstalledWhileStoppedIsStored(t *testing.T) {
	ciReportOnFailure(t)
	earlier := pkgdna.SoftwareInventory{
		Programs: []pkgdna.SoftwareProgram{{Name: "earlier-program", Version: "1.0", Publisher: "acme-corp"}},
		Total:    1,
		Complete: true,
	}
	software, err := pkgdna.NewFragment(pkgdna.SoftwareFragmentKind, "gatherer", earlier.State())
	require.NoError(t, err)

	g := installGatedHostDNACollector(t)
	// The installed programs are read from the real registry; the other software
	// facts stay the snapshot's, so no winget or PowerShell runs.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	reader, ok := dna.NewSoftwareCollector(ctx).(installedProgramsReader)
	require.True(t, ok, "the Windows software collector lists installed programs")
	g.programs = reader

	c := newDNAController(t, software)
	installed := installTestProgram(t)
	require.NotContains(t, storedPrograms(t, c.stored(t)), installed)

	startSteward(t, c, c.connectApproved)
	awaitRefusedFirstPublish(t, c, g, dnaMark{syncs: 1})
	g.open()
	require.Eventually(t, func() bool { return c.storedFacts(t)["os"] == g.software["os"] },
		dnaWait, 50*time.Millisecond, "the first complete snapshot is stored")
	assert.Contains(t, storedPrograms(t, c.stored(t)), installed)
}
