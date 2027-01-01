// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type programs = []pkgdna.SoftwareProgram

func TestBuildSoftwareInventory_CleansDeduplicatesAndSorts(t *testing.T) {
	inv, err := buildSoftwareInventory(programs{
		{Name: "b", Version: "2"},
		{Name: "a\x00\n", Publisher: "acme\xff-corp"},
		{Name: "b", Version: "2"},
		{Name: "b", Version: "1"},
		{Name: "", Version: "9"},
		{Name: "\t"},
	}, 0)
	require.NoError(t, err)
	assert.Equal(t, pkgdna.SoftwareInventory{
		Programs: programs{{Name: "a", Publisher: "acme-corp"}, {Name: "b", Version: "1"}, {Name: "b", Version: "2"}},
		Total:    3,
		Complete: true,
	}, inv)
}

func TestBuildSoftwareInventory_CutsValueAtRuneBorder(t *testing.T) {
	inv, err := buildSoftwareInventory(programs{{Name: "a" + strings.Repeat("é", pkgdna.MaxSoftwareValueBytes)}}, 0)
	require.NoError(t, err)
	name := inv.Programs[0].Name
	assert.True(t, utf8.ValidString(name))
	assert.Len(t, name, pkgdna.MaxSoftwareValueBytes-1)
}

func TestBuildSoftwareInventory_Bounds(t *testing.T) {
	for name, tc := range map[string]struct {
		count, width, kept int
	}{
		"entry bound": {count: pkgdna.MaxSoftwareEntries + 3, width: 1, kept: pkgdna.MaxSoftwareEntries},
		"byte bound":  {count: 2000, width: 500},
	} {
		t.Run(name, func(t *testing.T) {
			in := make(programs, tc.count)
			for i := range in {
				in[i] = pkgdna.SoftwareProgram{Name: fmt.Sprintf("%05d", i), Publisher: strings.Repeat("p", tc.width)}
			}
			inv, err := buildSoftwareInventory(in, 0)
			require.NoError(t, err)
			assert.False(t, inv.Complete)
			assert.Equal(t, tc.count, inv.Total)
			if tc.kept > 0 {
				assert.Len(t, inv.Programs, tc.kept)
			}
			frag, _, err := softwareFragment(installedSoftware{inventory: inv})
			require.NoError(t, err)
			assert.LessOrEqual(t, len(frag.GetCanonicalBytes()), pkgdna.MaxSoftwareCanonicalBytes)
			_, err = pkgdna.DecodeSoftwareInventory(frag.GetCanonicalBytes())
			require.NoError(t, err)

			// The cut is as late as the bounds allow.
			if tc.kept == 0 {
				longer := inv
				longer.Programs = in[:len(inv.Programs)+1]
				over, _, err := softwareFragment(installedSoftware{inventory: longer})
				require.NoError(t, err)
				assert.Greater(t, len(over.GetCanonicalBytes()), pkgdna.MaxSoftwareCanonicalBytes)
			}
		})
	}
}

// listedSoftware is a SoftwareCollector that replays a fixed program list.
type listedSoftware struct {
	list   programs
	unread int
	err    error
}

func (listedSoftware) CollectOSVersion(context.Context, map[string]string) error { return nil }
func (listedSoftware) CollectOS(context.Context, map[string]string) error        { return nil }
func (listedSoftware) CollectPackages(context.Context, map[string]string) error  { return nil }
func (listedSoftware) CollectServices(context.Context, map[string]string) error  { return nil }
func (listedSoftware) CollectProcesses(context.Context, map[string]string) error { return nil }
func (l listedSoftware) InstalledPrograms(context.Context) (programs, int, error) {
	return l.list, l.unread, l.err
}

func collectSoftwareFragment(t *testing.T, opts ...CollectorOption) (*commonpb.DNA, *commonpb.Fragment) {
	t.Helper()
	c := NewCollector(logging.NewNoopLogger(), opts...)
	t.Cleanup(c.Stop)
	_, err := c.Collect(t.Context())
	require.NoError(t, err)
	c.WaitForBackground(t.Context())
	dna, err := c.Collect(t.Context())
	require.NoError(t, err)
	for _, f := range dna.GetFragments() {
		if f.GetFragmentId() == pkgdna.SoftwareFragmentKind {
			return dna, f
		}
	}
	return dna, nil
}

func TestCollect_SoftwareFragment(t *testing.T) {
	t.Run("a good read is in the fragments and the manifest", func(t *testing.T) {
		dna, frag := collectSoftwareFragment(t, WithSoftwareCollector(listedSoftware{list: programs{{Name: "a"}}}))
		require.NotNil(t, frag)
		inv, err := pkgdna.DecodeSoftwareInventory(frag.GetCanonicalBytes())
		require.NoError(t, err)
		assert.Equal(t, programs{{Name: "a"}}, inv.Programs)
		assert.NotNil(t, dna.GetEnvelopes()[pkgdna.SoftwareFragmentKind])
		var listed bool
		for _, e := range dna.GetManifest() {
			listed = listed || e.GetFragmentId() == pkgdna.SoftwareFragmentKind
		}
		assert.True(t, listed)
	})
	t.Run("no programs is a fragment", func(t *testing.T) {
		_, frag := collectSoftwareFragment(t, WithSoftwareCollector(listedSoftware{}))
		assert.NotNil(t, frag)
	})
	t.Run("a failed read is no fragment", func(t *testing.T) {
		_, frag := collectSoftwareFragment(t,
			WithSoftwareCollector(listedSoftware{list: programs{{Name: "a"}}, err: errors.New("denied")}))
		assert.Nil(t, frag)
	})
	t.Run("present when osquery supplies the other host facts", func(t *testing.T) {
		_, frag := collectSoftwareFragment(t,
			WithSoftwareCollector(listedSoftware{list: programs{{Name: "a"}}}),
			WithOsquerySource(defaultOsquerySource()))
		require.NotNil(t, frag)
		assert.Equal(t, "gatherer", frag.GetAuthority())
	})
}

// The first Collect after a start has the list: no slow run has ended yet.
func TestCollect_SoftwareIsInTheFirstCollection(t *testing.T) {
	c := NewCollector(logging.NewNoopLogger(),
		WithSoftwareCollector(blockedSoftware{listedSoftware{list: programs{{Name: "a"}}}}))
	t.Cleanup(c.Stop)
	dna, err := c.Collect(t.Context())
	require.NoError(t, err)
	assert.NotNil(t, dna.GetEnvelopes()[pkgdna.SoftwareFragmentKind])
}

// blockedSoftware lists its programs at once and stays in the slow package
// collection until the collector stops.
type blockedSoftware struct{ listedSoftware }

func (blockedSoftware) CollectPackages(ctx context.Context, _ map[string]string) error {
	<-ctx.Done()
	return ctx.Err()
}

// A slow run that is dropped, because its other commands used up its time, still
// gives a new list.
func TestSlowRun_KeepsTheSoftwareOfADroppedRun(t *testing.T) {
	c := NewCollector(logging.NewNoopLogger(),
		WithSoftwareCollector(blockedSoftware{listedSoftware{list: programs{{Name: "new"}}}}))
	t.Cleanup(c.Stop)
	c.keepSoftware(&installedSoftware{readAt: time.Now().Add(-time.Hour)})

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	c.runBackgroundCollection(ctx, false)
	assert.Empty(t, c.slowAttrs, "the run is dropped")
	assert.Equal(t, programs{{Name: "new"}}, c.slowSoftware.inventory.Programs)

	c.keepSoftware(&installedSoftware{readAt: time.Now().Add(-time.Hour)})
	assert.Equal(t, programs{{Name: "new"}}, c.slowSoftware.inventory.Programs, "an older list does not replace it")
}

func TestCollect_SoftwareUnreadEntries(t *testing.T) {
	_, frag := collectSoftwareFragment(t,
		WithSoftwareCollector(listedSoftware{list: programs{{Name: "a"}}, unread: 2}))
	require.NotNil(t, frag)
	inv, err := pkgdna.DecodeSoftwareInventory(frag.GetCanonicalBytes())
	require.NoError(t, err)
	assert.Equal(t, pkgdna.SoftwareInventory{Programs: programs{{Name: "a"}}, Total: 3, Complete: false}, inv)
}

// failingAfterFirst reads the program list once and fails every later read.
type failingAfterFirst struct {
	listedSoftware
	reads *atomic.Int32
}

func (f failingAfterFirst) InstalledPrograms(context.Context) (programs, int, error) {
	if f.reads.Add(1) > 1 {
		return nil, 0, errors.New("denied")
	}
	return f.list, 0, nil
}

func TestCollect_SoftwareObservedAtAndLaterFailedRead(t *testing.T) {
	reads := &atomic.Int32{}
	source := failingAfterFirst{listedSoftware: listedSoftware{list: programs{{Name: "a"}}}, reads: reads}
	c := NewCollector(logging.NewNoopLogger(),
		WithSoftwareCollector(source), WithSlowCollectionInterval(time.Nanosecond))
	t.Cleanup(c.Stop)

	c.runBackgroundCollection(t.Context(), true)
	read := time.Now()
	first := c.appendSoftwareFragment
	envelopes := map[string]*commonpb.FragmentEnvelope{}
	require.Len(t, first(nil, &envelopes), 1)
	observed := envelopes[pkgdna.SoftwareFragmentKind].GetObservedAt().AsTime()
	assert.False(t, observed.After(read), "observed_at is the time of the read")

	c.runBackgroundCollection(t.Context(), false)
	require.Equal(t, int32(2), reads.Load())
	later := map[string]*commonpb.FragmentEnvelope{}
	require.Len(t, c.appendSoftwareFragment(nil, &later), 1, "the last good list is kept")
	assert.Equal(t, observed, later[pkgdna.SoftwareFragmentKind].GetObservedAt().AsTime())
}
