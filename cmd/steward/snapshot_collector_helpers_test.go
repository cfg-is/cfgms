// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/dna"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/testing/dnasnapshot"
)

// dnaSnapshotFixturePath is the captured DNA sub-collector fixture, relative
// to this package's directory (the working directory `go test` uses).
const dnaSnapshotFixturePath = "../../features/steward/dna/testdata/dna_snapshot.json"

// newSnapshotDNACollector builds a dna.Collector wired to snapshot-backed
// sub-collectors loaded from dnaSnapshotFixturePath — real components that
// implement dna's HardwareCollector/SoftwareCollector/NetworkCollector/
// SecurityCollector interfaces and replay data captured once from a real
// collector run, instead of probing the live host on every test. This is the
// multi-second-per-test cost Issue #4222 removes from tests that assert on
// the adapter's forwarding and fragment-assembly behaviour.
func newSnapshotDNACollector(t testing.TB, logger logging.Logger, opts ...dna.CollectorOption) *dna.Collector {
	t.Helper()
	snap, err := dnasnapshot.Load(dnaSnapshotFixturePath)
	require.NoError(t, err, "load DNA snapshot fixture")

	base := []dna.CollectorOption{
		dna.WithHardwareCollector(dnasnapshot.NewHardwareCollector(snap.Hardware)),
		dna.WithSoftwareCollector(dnasnapshot.NewSoftwareCollector(snap.Software)),
		dna.WithNetworkCollector(dnasnapshot.NewNetworkCollector(snap.Network)),
		dna.WithSecurityCollector(dnasnapshot.NewSecurityCollector(snap.Security)),
	}
	return dna.NewCollector(logger, append(base, opts...)...)
}

// newSnapshotDNACollectorAdapter builds a dnaCollectorAdapter whose collector
// is snapshot-backed instead of the platform default. modules may be nil,
// same as newDNACollectorAdapter.
func newSnapshotDNACollectorAdapter(t testing.TB, logger logging.Logger, modules moduleDNASource) *dnaCollectorAdapter {
	t.Helper()
	a := newDNACollectorAdapter(logger, modules)
	a.collector = newSnapshotDNACollector(t, logger)
	return a
}

// gatedHostCollectors replaces the host-fact collector every connect path builds
// (newHostDNACollector) with a snapshot-backed one whose software collector holds
// its slow run open until the test ends or calls open. While the gate is closed
// a run ends only when the collector is stopped (its context is cancelled). A run
// the gate releases writes the snapshot's software facts, `os` among them.
type gatedHostCollectors struct {
	gate     chan struct{} // closed by open
	openOnce sync.Once
	software map[string]string // the snapshot's software facts
	// programs, when set before a collector is built, is that collector's
	// installed-program list.
	programs installedProgramsReader
	started  chan struct{} // one value per CollectPackages call
	ended    chan struct{} // one value per CollectPackages return
	live     atomic.Int32
	maxLive  atomic.Int32
	opened   atomic.Int32 // times the gate released a run

	mu    sync.Mutex
	built []*dna.Collector
}

// installedProgramsReader is the method by which a software collector lists the
// installed programs.
type installedProgramsReader interface {
	InstalledPrograms(ctx context.Context) ([]pkgdna.SoftwareProgram, int, error)
}

// gatedProgramsCollector is a gatedSoftwareCollector that lists installed programs.
type gatedProgramsCollector struct {
	*gatedSoftwareCollector
	installedProgramsReader
}

// open releases every held run and every later one.
func (g *gatedHostCollectors) open() { g.openOnce.Do(func() { close(g.gate) }) }

// installGatedHostDNACollector swaps newHostDNACollector for the test and
// restores it on cleanup. cmd/steward tests do not use t.Parallel, and the swap
// happens before the test builds any adapter, so no goroutine reads the variable
// while it is written.
func installGatedHostDNACollector(t *testing.T) *gatedHostCollectors {
	t.Helper()
	g := &gatedHostCollectors{
		gate:    make(chan struct{}),
		started: make(chan struct{}, 64),
		ended:   make(chan struct{}, 64),
	}
	// Load the fixture here, on the test goroutine: the replacement constructor
	// may run on another goroutine, where a require failure cannot stop the test.
	snap, err := dnasnapshot.Load(dnaSnapshotFixturePath)
	require.NoError(t, err, "load DNA snapshot fixture")
	g.software = snap.Software
	prev := newHostDNACollector
	newHostDNACollector = func(logger logging.Logger) *dna.Collector {
		var software dna.SoftwareCollector = &gatedSoftwareCollector{g: g}
		if g.programs != nil {
			software = gatedProgramsCollector{&gatedSoftwareCollector{g: g}, g.programs}
		}
		c := dna.NewCollector(logger,
			dna.WithHardwareCollector(dnasnapshot.NewHardwareCollector(snap.Hardware)),
			dna.WithSoftwareCollector(software),
			dna.WithNetworkCollector(dnasnapshot.NewNetworkCollector(snap.Network)),
			dna.WithSecurityCollector(dnasnapshot.NewSecurityCollector(snap.Security)),
		)
		g.mu.Lock()
		g.built = append(g.built, c)
		g.mu.Unlock()
		return c
	}
	t.Cleanup(func() { newHostDNACollector = prev })
	return g
}

// collectors returns every collector built since the seam was installed, in order.
func (g *gatedHostCollectors) collectors() []*dna.Collector {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]*dna.Collector(nil), g.built...)
}

// gatedSoftwareCollector is a real dna.SoftwareCollector whose package
// collection signals started, then blocks until the gate or its context ends.
// Released by the gate, it writes the snapshot's software facts. CollectOSVersion
// replays the snapshot's version; the other collection methods write nothing.
type gatedSoftwareCollector struct{ g *gatedHostCollectors }

func (*gatedSoftwareCollector) CollectOS(context.Context, map[string]string) error { return nil }
func (c *gatedSoftwareCollector) CollectOSVersion(ctx context.Context, attributes map[string]string) error {
	return dnasnapshot.NewSoftwareCollector(c.g.software).CollectOSVersion(ctx, attributes)
}
func (*gatedSoftwareCollector) CollectServices(context.Context, map[string]string) error {
	return nil
}
func (*gatedSoftwareCollector) CollectProcesses(context.Context, map[string]string) error {
	return nil
}

func (s *gatedSoftwareCollector) CollectPackages(ctx context.Context, attributes map[string]string) error {
	g := s.g
	n := g.live.Add(1)
	for {
		m := g.maxLive.Load()
		if n <= m || g.maxLive.CompareAndSwap(m, n) {
			break
		}
	}
	defer func() {
		g.live.Add(-1)
		select {
		case g.ended <- struct{}{}:
		default:
		}
	}()
	select {
	case g.started <- struct{}{}:
	default:
	}
	select {
	case <-g.gate:
		g.opened.Add(1)
		for k, v := range g.software {
			attributes[k] = v
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
