// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package osquery_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/osquery"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

var softwareReadAt = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

// softwareDNA is DNA that holds the host:software fragment a steward builds.
func softwareDNA(t *testing.T, inventory pkgdna.SoftwareInventory) *common.DNA {
	t.Helper()
	fragment, err := pkgdna.NewFragment(pkgdna.SoftwareFragmentKind, "gatherer", inventory.State())
	require.NoError(t, err)
	return &common.DNA{
		Fragments: []*common.Fragment{fragment},
		Envelopes: map[string]*common.FragmentEnvelope{
			pkgdna.SoftwareFragmentKind: {ObservedAt: timestamppb.New(softwareReadAt)},
		},
	}
}

func installed(names ...string) []pkgdna.SoftwareProgram {
	programs := make([]pkgdna.SoftwareProgram, len(names))
	for i, name := range names {
		programs[i] = pkgdna.SoftwareProgram{Name: name, Version: "1." + name, Publisher: "acme-corp"}
	}
	return programs
}

func askStoredSoftware(t *testing.T, dna *common.DNA, budget *osquery.Budget, filters ...osquery.Filter) osquery.DeviceAnswer {
	t.Helper()
	question, err := osquery.NewQuestion("software", filters)
	require.NoError(t, err)
	var entry osquery.DeviceAnswer
	entry.SetStored(question, &osquery.StoredSource{DNA: dna}, budget)
	return entry
}

func TestStoredSoftware(t *testing.T) {
	dna := softwareDNA(t, pkgdna.SoftwareInventory{Programs: installed("editor", "viewer"), Total: 2, Complete: true})
	rows, observed, err := osquery.StoredFacts(storedKind(t, "software"), osquery.StoredSource{DNA: dna})
	require.NoError(t, err)
	assert.Equal(t, softwareReadAt, observed)
	assert.Equal(t, []map[string]string{
		{"name": "editor", "version": "1.editor", "publisher": "acme-corp"},
		{"name": "viewer", "version": "1.viewer", "publisher": "acme-corp"},
	}, rows)

	entry := askStoredSoftware(t, dna, osquery.NewBudget())
	assert.Equal(t, osquery.DeviceAnswered, entry.Outcome)
	assert.Empty(t, entry.Reason)
	require.NotNil(t, entry.ObservedAt)
	assert.Equal(t, softwareReadAt, *entry.ObservedAt)
	assert.Equal(t, []string{"name", "version", "publisher"}, entry.Rows.Columns)
	assert.Len(t, entry.Rows.Rows, 2)

	entry = askStoredSoftware(t, dna, osquery.NewBudget(),
		osquery.Filter{Column: "name", Op: osquery.OpContains, Value: "VIEW"},
		osquery.Filter{Column: "publisher", Op: osquery.OpEquals, Value: "acme-corp"})
	assert.Equal(t, osquery.DeviceAnswered, entry.Outcome)
	assert.Equal(t, [][]string{{"viewer", "1.viewer", "acme-corp"}}, entry.Rows.Rows)
}

func TestStoredSoftware_ACutListIsPartial(t *testing.T) {
	cut := softwareDNA(t, pkgdna.SoftwareInventory{Programs: installed("editor", "viewer"), Total: 7})
	entry := askStoredSoftware(t, cut, osquery.NewBudget())
	assert.Equal(t, osquery.DevicePartial, entry.Outcome)
	assert.Equal(t, "the list is not complete: the device reported 2 of 7 programs", entry.Reason)
	assert.Len(t, entry.Rows.Rows, 2)

	// A filter that no row passes does not make the list whole.
	entry = askStoredSoftware(t, cut, osquery.NewBudget(),
		osquery.Filter{Column: "name", Op: osquery.OpEquals, Value: "absent"})
	assert.Equal(t, osquery.DevicePartial, entry.Outcome)
	assert.Empty(t, entry.Rows.Rows)

	unread := softwareDNA(t, pkgdna.SoftwareInventory{Programs: installed("editor"), Total: 1})
	entry = askStoredSoftware(t, unread, osquery.NewBudget())
	assert.Equal(t, osquery.DevicePartial, entry.Outcome)
	assert.Equal(t, "the list is not complete: some entries could not be read", entry.Reason)
}

func TestStoredSoftware_BothCutsAreNamed(t *testing.T) {
	programs := make([]pkgdna.SoftwareProgram, 100)
	for i := range programs {
		programs[i] = pkgdna.SoftwareProgram{Name: strings.Repeat("a", pkgdna.MaxSoftwareValueBytes)}
	}
	dna := softwareDNA(t, pkgdna.SoftwareInventory{Programs: programs, Total: 200})
	budget := osquery.NewBudget()
	var entry osquery.DeviceAnswer
	for range 1000 { // more than the budget of one question holds
		entry = askStoredSoftware(t, dna, budget)
		if len(entry.Rows.Rows) < len(programs) {
			break
		}
	}
	assert.Equal(t, osquery.DevicePartial, entry.Outcome)
	assert.Contains(t, entry.Reason, "the device reported 100 of 200 programs")
	assert.Contains(t, entry.Reason, "the controller cut the answer")
}

func TestStoredSoftware_EmptyMissingAndMalformed(t *testing.T) {
	entry := askStoredSoftware(t, softwareDNA(t, pkgdna.SoftwareInventory{Complete: true}), osquery.NewBudget())
	assert.Equal(t, osquery.DeviceAnswered, entry.Outcome)
	assert.Empty(t, entry.Rows.Rows)
	require.NotNil(t, entry.ObservedAt)

	entry = askStoredSoftware(t, gathered(t, map[string]string{"os": "windows"}), osquery.NewBudget())
	assert.Equal(t, osquery.DeviceNoData, entry.Outcome)

	broken := softwareDNA(t, pkgdna.SoftwareInventory{Programs: installed("editor"), Total: 1, Complete: true})
	broken.Fragments[0].CanonicalBytes = broken.Fragments[0].CanonicalBytes[1:]
	entry = askStoredSoftware(t, broken, osquery.NewBudget())
	assert.Equal(t, osquery.DeviceFailed, entry.Outcome)
	assert.Equal(t, osquery.ErrStoredUnreadable.Error(), entry.Reason)
	assert.Empty(t, entry.Rows.Rows)
}

func TestNotes(t *testing.T) {
	const windowsNote = "Windows: the list holds the programs installed for the whole machine. " +
		"Store apps and programs installed for one user only are not included."
	software := storedKind(t, "software")
	entry := func(source osquery.FactSource, outcome string) osquery.DeviceAnswer {
		return osquery.DeviceAnswer{Source: source, Outcome: outcome}
	}
	assert.Equal(t, []string{windowsNote}, osquery.Notes(software, []osquery.DeviceAnswer{
		entry(osquery.FactLive, osquery.DeviceAnswered),
		entry(osquery.FactStored, osquery.DeviceAnswered), entry(osquery.FactStored, osquery.DevicePartial),
	}))
	for name, devices := range map[string][]osquery.DeviceAnswer{
		"no device":           nil,
		"live only":           {entry(osquery.FactLive, osquery.DeviceAnswered)},
		"nothing was read":    {entry(osquery.FactStored, osquery.DeviceNoData), entry(osquery.FactStored, osquery.DeviceFailed)},
		"refused and no more": {entry(osquery.FactStored, osquery.DeviceRefused)},
	} {
		assert.Empty(t, osquery.Notes(software, devices), name)
	}
	assert.Empty(t, osquery.Notes(storedKind(t, "os"), []osquery.DeviceAnswer{
		entry(osquery.FactStored, osquery.DeviceAnswered)}))
}
