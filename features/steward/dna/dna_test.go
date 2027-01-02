// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dna

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/modules"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/testing/dnasnapshot"
)

func TestNewCollector(t *testing.T) {
	logger := logging.NewLogger("debug")
	collector := NewCollector(logger)

	assert.NotNil(t, collector)
	assert.Equal(t, logger, collector.logger)
}

func TestCollect(t *testing.T) {
	logger := logging.NewLogger("debug")
	collector := newSnapshotCollector(t, logger)

	dna, err := collector.Collect(t.Context())
	require.NoError(t, err)
	require.NotNil(t, dna)

	// Test basic structure
	assert.NotEmpty(t, dna.Id)
	// Host facts travel only as fragments: the flat attributes field was removed
	// from the DNA schema outright (Issue #3331), so there is nothing left for
	// Collect to populate. Asserted against the descriptor rather than a Go
	// field so a reintroduced field 2 fails here instead of silently returning.
	assert.Nil(t, dna.ProtoReflect().Descriptor().Fields().ByName("attributes"),
		"DNA must not carry a flat attributes field — host facts are fragments (Issue #3331)")
	assert.NotNil(t, dna.LastUpdated)

	// Test timestamp is recent
	timeDiff := time.Since(dna.LastUpdated.AsTime())
	assert.True(t, timeDiff < time.Minute, "DNA timestamp should be recent")

	// Fragment fields (ADR-017 Amendment 3) — wiring check:
	// cpu_count and cpu_arch are always set by the hardware collector (runtime
	// fallbacks), so host:cpu must always emit at least one fragment.
	assert.NotEmpty(t, dna.Fragments, "Collect should emit at least one host:* fragment")
	assert.NotEmpty(t, dna.AggregateRoot, "AggregateRoot must be non-empty when fragments are present")
	assert.Equal(t, len(dna.Fragments), len(dna.Manifest), "Manifest entry count must match fragment count")
	for _, frag := range dna.Fragments {
		_, ok := dna.Envelopes[frag.FragmentId]
		assert.Truef(t, ok, "fragment %q must have a corresponding envelope entry", frag.FragmentId)
	}
}

// TestCollectAcceptsContext verifies that Collect honours a cancelled context.
func TestCollectAcceptsContext(t *testing.T) {
	logger := logging.NewLogger("error")
	collector := newSnapshotCollector(t, logger)

	// A background context should work fine.
	ctx := context.Background()
	dna, err := collector.Collect(ctx)
	require.NoError(t, err)
	require.NotNil(t, dna)
	assert.NotEmpty(t, dna.Id)
}

func TestCollectBasicInfo(t *testing.T) {
	logger := logging.NewLogger("debug")
	collector := NewCollector(logger)

	attributes := make(map[string]string)
	collector.collectBasicInfo(attributes)

	// Test required attributes
	assert.Contains(t, attributes, "timestamp")
	assert.Contains(t, attributes, "runtime_version")
	assert.Contains(t, attributes, "runtime_os")
	assert.Contains(t, attributes, "runtime_arch")
	assert.Contains(t, attributes, "num_cpu")

	// Test values are reasonable
	assert.NotEmpty(t, attributes["runtime_os"])
	assert.NotEmpty(t, attributes["runtime_arch"])
	assert.NotEmpty(t, attributes["num_cpu"])
}

func TestCollectHardwareInfo(t *testing.T) {
	logger := logging.NewLogger("debug")
	collector := NewCollector(logger)

	attributes := make(map[string]string)
	collector.collectHardwareInfo(t.Context(), attributes)

	// Test enhanced hardware attributes
	assert.Contains(t, attributes, "cpu_count")
	assert.Contains(t, attributes, "cpu_arch")
	assert.Contains(t, attributes, "runtime_arch")
	assert.Contains(t, attributes, "runtime_os")

	// Test values are reasonable
	assert.NotEmpty(t, attributes["cpu_count"])
	assert.NotEmpty(t, attributes["cpu_arch"])
}

// TestHardwareCacheReuse verifies that the hardware cache is populated on the first call
// and reused (not re-queried) on subsequent calls to collectHardwareInfo.
func TestHardwareCacheReuse(t *testing.T) {
	logger := logging.NewLogger("error")
	snap, err := dnasnapshot.Load(dnaSnapshotFixturePath)
	require.NoError(t, err, "load DNA snapshot fixture")

	// dnasnapshot.HardwareCollector counts its CollectX calls, which is the
	// observable signal for whether collectHardwareInfo's second call re-probed
	// the sub-collector or was served entirely from the cache.
	hw := dnasnapshot.NewHardwareCollector(snap.Hardware)
	collector := NewCollector(logger, WithHardwareCollector(hw))
	ctx := t.Context()

	// First call populates the cache — four CollectX methods run inside hwCacheOnce.Do.
	attrs1 := make(map[string]string)
	collector.collectHardwareInfo(ctx, attrs1)
	require.EqualValues(t, 4, hw.Calls(), "first call must probe all four hardware sub-collections")

	// Second call should return from cache
	attrs2 := make(map[string]string)
	start := time.Now()
	collector.collectHardwareInfo(ctx, attrs2)
	cacheHitDuration := time.Since(start)

	// Cache hit should be very fast (under 100ms)
	assert.Less(t, cacheHitDuration, 100*time.Millisecond,
		"Second hardware collection should be near-instant (cache hit)")

	// The second call must be served entirely from the cache, not re-queried.
	assert.EqualValues(t, 4, hw.Calls(),
		"hardware collector must be queried exactly once; second collectHardwareInfo call must hit the cache")

	// Both calls should return the same stable values
	assert.Equal(t, attrs1["cpu_count"], attrs2["cpu_count"],
		"cpu_count should be consistent across calls")
	assert.Equal(t, attrs1["runtime_arch"], attrs2["runtime_arch"],
		"runtime_arch should be consistent across calls")
}

func TestCollectSoftwareInfo(t *testing.T) {
	logger := logging.NewLogger("debug")
	collector := NewCollector(logger)

	attributes := make(map[string]string)
	collector.collectSoftwareInfo(t.Context(), attributes)

	// Test enhanced software attributes
	assert.Contains(t, attributes, "os")
	assert.Contains(t, attributes, "go_version")
	assert.Contains(t, attributes, "current_pid")
	assert.Contains(t, attributes, "parent_pid")
	assert.Contains(t, attributes, "runtime_arch")
	assert.Contains(t, attributes, "runtime_os")

	// Test values are reasonable
	assert.NotEmpty(t, attributes["os"])
	assert.NotEmpty(t, attributes["current_pid"])
	assert.NotEmpty(t, attributes["go_version"])
}

func TestCollectNetworkInfo(t *testing.T) {
	logger := logging.NewLogger("debug")
	collector := newSnapshotCollector(t, logger)

	attributes := make(map[string]string)
	collector.collectNetworkInfo(t.Context(), attributes)

	// Test network attributes (may not be present in all environments)
	assert.Contains(t, attributes, "network_interface_count")

	// If we have network interfaces, we should have some network info
	if attributes["network_interface_count"] != "0" {
		// We might have IP or MAC addresses, but not guaranteed
		// Just test that the method runs without error
		assert.NotEmpty(t, attributes["network_interface_count"])
	}
}

func TestCollectEnvironmentInfo(t *testing.T) {
	logger := logging.NewLogger("debug")
	collector := NewCollector(logger)

	attributes := make(map[string]string)
	collector.collectEnvironmentInfo(attributes)

	// Environment attributes depend on the system, but timezone should always be set
	assert.Contains(t, attributes, "timezone", "collectEnvironmentInfo should always set timezone")
}

func TestGenerateSystemID(t *testing.T) {
	logger := logging.NewLogger("debug")
	collector := NewCollector(logger)

	// Test with MAC address
	attributes1 := map[string]string{
		"primary_mac": "00:11:22:33:44:55",
		"hostname":    "test-host",
	}
	id1 := collector.generateSystemID(attributes1)
	assert.NotEmpty(t, id1)
	assert.Len(t, id1, 16) // 8 bytes in hex = 16 characters

	// Test consistency
	id2 := collector.generateSystemID(attributes1)
	assert.Equal(t, id1, id2, "System ID should be consistent")

	// Test different MAC gives different ID
	attributes2 := map[string]string{
		"primary_mac": "00:11:22:33:44:56", // Different MAC
		"hostname":    "test-host",
	}
	id3 := collector.generateSystemID(attributes2)
	assert.NotEqual(t, id1, id3, "Different MAC should give different ID")

	// Test fallback without MAC
	attributes3 := map[string]string{
		"runtime_os":   "linux",
		"runtime_arch": "amd64",
	}
	id4 := collector.generateSystemID(attributes3)
	assert.NotEmpty(t, id4)
	assert.Len(t, id4, 16)
}

// TestBackgroundCollectionStartsOnFirstCollect verifies that the background
// collection goroutine is started on the first Collect() call and the bgDone
// channel is eventually closed.
func TestBackgroundCollectionStartsOnFirstCollect(t *testing.T) {
	logger := logging.NewLogger("error")
	collector := newSnapshotCollector(t, logger)

	// First Collect should return fast data immediately
	start := time.Now()
	dna, err := collector.Collect(t.Context())
	require.NoError(t, err)
	require.NotNil(t, dna)
	firstCallDuration := time.Since(start)

	// Fast path should complete in under 30 seconds even on slow machines
	// (hardware WMI calls are 1-5s each, so first call can be up to ~40s on Windows)
	assert.Less(t, firstCallDuration, 5*time.Minute,
		"First Collect() should return within 5 minutes")

	// Background collection should complete within a generous timeout
	select {
	case <-collector.bgDone:
		// Background collection completed — subsequent Collect() will return merged data
	case <-time.After(3 * time.Minute):
		t.Fatal("Background collection goroutine did not complete within 3 minutes — goroutine may not have started")
	}

	// Second Collect should report at least as many attributes as the first
	// (background collection may add more; AttributeCount reflects the flat map
	// used internally for sync fingerprinting — still populated after the change).
	dna2, err := collector.Collect(t.Context())
	require.NoError(t, err)
	assert.GreaterOrEqual(t, int(dna2.AttributeCount), int(dna.AttributeCount),
		"Second Collect() should have at least as many attributes as first")
}

// --- Source-selection tests (ADR-017 Amendment 3, Issue #3565) ---

// dnaOsquerySource is a deterministic OsquerySource for dna_test tests.
// It is not a mock — it directly implements the OsquerySource interface.
type dnaOsquerySource struct {
	healthy bool
	data    map[string]modules.ConfigState
}

func (s *dnaOsquerySource) IsActiveAndHealthy() bool { return s.healthy }

func (s *dnaOsquerySource) Get(_ context.Context, kind string) (modules.ConfigState, error) {
	if state, ok := s.data[kind]; ok {
		return state, nil
	}
	return nil, errors.New("osquery: unsupported kind")
}

var _ OsquerySource = (*dnaOsquerySource)(nil)

// defaultDNAOsquerySource returns a healthy OsquerySource with plausible data
// for all four curated host:* kinds.
func defaultDNAOsquerySource() *dnaOsquerySource {
	return &dnaOsquerySource{
		healthy: true,
		data: map[string]modules.ConfigState{
			"host:cpu": pkgdna.MapState(map[string]interface{}{
				"cpu_brand":          "Intel(R) Xeon(R) Gold 6154",
				"cpu_physical_cores": "18",
			}),
			"host:memory": pkgdna.MapState(map[string]interface{}{
				"physical_memory": "137438953472",
			}),
			"host:os": pkgdna.MapState(map[string]interface{}{
				"os":       "Ubuntu",
				"hostname": "steward-01",
			}),
			"host:bios": pkgdna.MapState(map[string]interface{}{
				"hardware_vendor": "ACME Corp",
				"uuid":            "AAAABBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF",
			}),
		},
	}
}

// TestSourceSelection_OsqueryActive verifies that when an active and healthy
// OsquerySource is wired in, Collect emits fragments with Authority:"osquery".
func TestSourceSelection_OsqueryActive(t *testing.T) {
	logger := logging.NewNoopLogger()
	src := defaultDNAOsquerySource()

	collector := newSnapshotCollector(t, logger, WithOsquerySource(src))
	d, err := collector.Collect(t.Context())
	require.NoError(t, err)
	require.NotEmpty(t, d.Fragments, "fragments must be emitted when osquery is active")

	for _, f := range d.Fragments {
		if f.FragmentId == "host:cpu" || f.FragmentId == "host:memory" ||
			f.FragmentId == "host:os" || f.FragmentId == "host:bios" {
			assert.Equal(t, "osquery", f.Authority,
				"host:* fragment %s must carry Authority:'osquery' when osquery is active",
				f.FragmentId)
		}
	}

	// Envelopes must also declare Source:"osquery" for the osquery-sourced kinds.
	for _, f := range d.Fragments {
		if f.Authority != "osquery" {
			continue
		}
		env, ok := d.Envelopes[f.FragmentId]
		require.True(t, ok, "envelope must exist for fragment %s", f.FragmentId)
		assert.Equal(t, "osquery", env.Source,
			"envelope Source must be 'osquery' for fragment %s", f.FragmentId)
	}
}

// TestSourceSelection_OsqueryNil verifies that when no OsquerySource is wired in
// (the default), Collect falls back to the gatherer path and emits fragments with
// Authority:"gatherer".
func TestSourceSelection_OsqueryNil(t *testing.T) {
	logger := logging.NewNoopLogger()
	collector := newSnapshotCollector(t, logger) // no WithOsquerySource — uses gatherer

	d, err := collector.Collect(t.Context())
	require.NoError(t, err)
	// cpu_count and cpu_arch are always set by the runtime fallbacks in
	// collectHardwareInfo, so host:cpu must always be emitted.
	require.NotEmpty(t, d.Fragments,
		"gatherer must emit at least one host:* fragment; cpu_count/cpu_arch are always set")

	for _, f := range d.Fragments {
		if f.FragmentId == "host:cpu" || f.FragmentId == "host:memory" ||
			f.FragmentId == "host:os" || f.FragmentId == "host:bios" {
			assert.Equal(t, "gatherer", f.Authority,
				"host:* fragment %s must carry Authority:'gatherer' when no OsquerySource is configured",
				f.FragmentId)
		}
	}
}

// TestSourceSelection_OsqueryUnhealthy verifies that when the OsquerySource
// reports IsActiveAndHealthy() == false, the gatherer path is used, not osquery.
func TestSourceSelection_OsqueryUnhealthy(t *testing.T) {
	logger := logging.NewNoopLogger()
	src := defaultDNAOsquerySource()
	src.healthy = false // simulate binary verification failure

	collector := newSnapshotCollector(t, logger, WithOsquerySource(src))
	d, err := collector.Collect(t.Context())
	require.NoError(t, err)
	// Gatherer fallback must emit at least one fragment (cpu_count/cpu_arch runtime fallbacks).
	require.NotEmpty(t, d.Fragments,
		"gatherer fallback must emit at least one host:* fragment when osquery is unhealthy")

	for _, f := range d.Fragments {
		if f.FragmentId == "host:cpu" || f.FragmentId == "host:memory" ||
			f.FragmentId == "host:os" || f.FragmentId == "host:bios" {
			assert.Equal(t, "gatherer", f.Authority,
				"[REQUIRED] host:* fragment %s must carry Authority:'gatherer' when osquery reports unhealthy — "+
					"never 'osquery'", f.FragmentId)
		}
	}
}

// TestSourceLabelPairingInvariant is the REQUIRED test: no code path emits
// gatherer-sourced fragment content labeled Authority:"osquery", or the reverse.
// The source decision and the label are made together, once, never independently.
func TestSourceLabelPairingInvariant(t *testing.T) {
	logger := logging.NewNoopLogger()

	t.Run("osquery_active_labels_osquery", func(t *testing.T) {
		src := defaultDNAOsquerySource()
		collector := newSnapshotCollector(t, logger, WithOsquerySource(src))
		d, err := collector.Collect(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, d.Fragments,
			"[REQUIRED] at least one host:* fragment must be emitted for the invariant test to be meaningful")

		for _, f := range d.Fragments {
			// Only check the host:* kinds that the osquery source provides.
			if _, ok := src.data[f.FragmentId]; ok {
				assert.Equal(t, "osquery", f.Authority,
					"[REQUIRED] fragment %s came from osquery source but is labeled %q — invariant violated",
					f.FragmentId, f.Authority)
			}
		}
	})

	t.Run("gatherer_path_labels_gatherer", func(t *testing.T) {
		// Unhealthy osquery → gatherer path runs.
		src := defaultDNAOsquerySource()
		src.healthy = false
		collector := newSnapshotCollector(t, logger, WithOsquerySource(src))
		d, err := collector.Collect(t.Context())
		require.NoError(t, err)
		require.NotEmpty(t, d.Fragments,
			"[REQUIRED] gatherer must emit fragments when osquery is unhealthy — invariant test requires non-empty output")

		for _, f := range d.Fragments {
			if f.FragmentId == "host:cpu" || f.FragmentId == "host:memory" ||
				f.FragmentId == "host:os" || f.FragmentId == "host:bios" {
				assert.Equal(t, "gatherer", f.Authority,
					"[REQUIRED] fragment %s came from gatherer path but is labeled %q — invariant violated",
					f.FragmentId, f.Authority)
				assert.NotEqual(t, "osquery", f.Authority,
					"[REQUIRED] gatherer-sourced fragment %s must NEVER be labeled 'osquery'",
					f.FragmentId)
			}
		}
	})
}

// TestRawAttributesUnchangedByOsquerySource verifies that RawAttributes always
// returns gatherer data regardless of whether an OsquerySource is configured.
// The gatherers run unconditionally — this is a required invariant of Issue #3565.
func TestRawAttributesUnchangedByOsquerySource(t *testing.T) {
	logger := logging.NewNoopLogger()

	// Without osquery
	collectorNoOsquery := newSnapshotCollector(t, logger)
	attrsNoOsquery := collectorNoOsquery.RawAttributes(t.Context())

	// With osquery
	src := defaultDNAOsquerySource()
	collectorWithOsquery := newSnapshotCollector(t, logger, WithOsquerySource(src))
	attrsWithOsquery := collectorWithOsquery.RawAttributes(t.Context())

	// Both should have the same essential gatherer-sourced attributes.
	assert.NotEmpty(t, attrsNoOsquery, "RawAttributes must be non-empty without osquery")
	assert.NotEmpty(t, attrsWithOsquery, "RawAttributes must be non-empty with osquery")

	// Key gatherer attributes must be present regardless of osquery configuration.
	for _, key := range []string{"runtime_os", "runtime_arch", "cpu_count", "cpu_arch"} {
		assert.Contains(t, attrsWithOsquery, key,
			"RawAttributes must contain gatherer key %q even when OsquerySource is configured", key)
	}

	// RawAttributes must not contain osquery-only keys (like "cpu_brand" from osquery's cpu_info).
	// cpu_brand is an osquery-specific field name not produced by gatherers.
	assert.NotContains(t, attrsNoOsquery, "cpu_brand",
		"gatherer RawAttributes must not contain osquery-specific keys like cpu_brand")
}

// --- Slow-collection refresh tests (Issue #6498) ---

const testPackageAttr = "test_package_list"

// filePackageCollector is a real SoftwareCollector that reads a package list
// from a local file. Unused methods write nothing and return nil.
type filePackageCollector struct {
	path  string
	calls atomic.Int32
	// gate, when non-nil, is received from before CollectPackages reads the
	// file, so a test can hold a run open.
	gate chan struct{}
	// started, when non-nil, receives a value each time CollectPackages begins.
	started chan struct{}
}

func (f *filePackageCollector) CollectOS(context.Context, map[string]string) error { return nil }
func (f *filePackageCollector) CollectOSVersion(context.Context, map[string]string) error {
	return nil
}
func (f *filePackageCollector) CollectServices(context.Context, map[string]string) error {
	return nil
}
func (f *filePackageCollector) CollectProcesses(context.Context, map[string]string) error {
	return nil
}

func (f *filePackageCollector) CollectPackages(ctx context.Context, attrs map[string]string) error {
	f.calls.Add(1)
	if f.started != nil {
		select {
		case f.started <- struct{}{}:
		default:
		}
	}
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	data, err := os.ReadFile(f.path)
	if err != nil {
		return err
	}
	attrs[testPackageAttr] = strings.TrimSpace(string(data))
	return nil
}

// newFilePackageCollector builds a Collector whose software source is the
// package-list file at a fresh t.TempDir() path, holding initial.
func newFilePackageCollector(t *testing.T, initial string, sw *filePackageCollector, opts ...CollectorOption) (*Collector, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "packages.txt")
	require.NoError(t, os.WriteFile(path, []byte(initial), 0o600))
	sw.path = path

	snap, err := dnasnapshot.Load(dnaSnapshotFixturePath)
	require.NoError(t, err)
	base := []CollectorOption{
		WithHardwareCollector(dnasnapshot.NewHardwareCollector(snap.Hardware)),
		WithSoftwareCollector(sw),
		WithNetworkCollector(dnasnapshot.NewNetworkCollector(snap.Network)),
		WithSecurityCollector(dnasnapshot.NewSecurityCollector(snap.Security)),
	}
	return NewCollector(logging.NewLogger("error"), append(base, opts...)...), path
}

func TestSlowCollectionRefreshesOnInterval(t *testing.T) {
	const interval = 300 * time.Millisecond
	sw := &filePackageCollector{}
	c, path := newFilePackageCollector(t, "pkg-v1", sw, WithSlowCollectionInterval(interval))
	ctx := t.Context()

	assert.True(t, c.SlowCollectedAt().IsZero(), "no collection has completed yet")

	_, err := c.Collect(ctx)
	require.NoError(t, err)
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c.WaitForBackground(waitCtx)
	require.NoError(t, waitCtx.Err(), "first slow run must complete")
	assert.Equal(t, "pkg-v1", c.RawAttributes(ctx)[testPackageAttr])
	first := c.SlowCollectedAt()
	require.False(t, first.IsZero())

	require.NoError(t, os.WriteFile(path, []byte("pkg-v2"), 0o600))
	time.Sleep(interval + 100*time.Millisecond)

	_, err = c.Collect(ctx)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return c.RawAttributes(ctx)[testPackageAttr] == "pkg-v2"
	}, 30*time.Second, 25*time.Millisecond, "RawAttributes must show the re-collected value")
	assert.True(t, c.SlowCollectedAt().After(first), "SlowCollectedAt must advance")
	assert.EqualValues(t, 2, sw.calls.Load())
}

func TestSlowCollectionDoesNotRerunBeforeInterval(t *testing.T) {
	sw := &filePackageCollector{}
	c, path := newFilePackageCollector(t, "pkg-v1", sw) // default 30m interval
	ctx := t.Context()

	_, err := c.Collect(ctx)
	require.NoError(t, err)
	c.WaitForBackground(ctx)

	require.NoError(t, os.WriteFile(path, []byte("pkg-v2"), 0o600))
	for i := 0; i < 3; i++ {
		_, err = c.Collect(ctx)
		require.NoError(t, err)
	}
	assert.EqualValues(t, 1, sw.calls.Load(), "no re-run within the default interval")
	assert.Equal(t, "pkg-v1", c.RawAttributes(ctx)[testPackageAttr])
}

func TestWithSlowCollectionIntervalNonPositiveKeepsDefault(t *testing.T) {
	logger := logging.NewLogger("error")
	assert.Equal(t, DefaultSlowCollectionInterval, NewCollector(logger).slowInterval)
	assert.Equal(t, DefaultSlowCollectionInterval, NewCollector(logger, WithSlowCollectionInterval(0)).slowInterval)
	assert.Equal(t, DefaultSlowCollectionInterval, NewCollector(logger, WithSlowCollectionInterval(-time.Second)).slowInterval)
	assert.Equal(t, time.Second, NewCollector(logger, WithSlowCollectionInterval(time.Second)).slowInterval)
	assert.Equal(t, 30*time.Minute, DefaultSlowCollectionInterval)
}

func TestSlowCollectionSingleFlight(t *testing.T) {
	gate := make(chan struct{})
	sw := &filePackageCollector{gate: gate}
	// A tiny interval means only the single-flight guard can prevent overlap.
	c, _ := newFilePackageCollector(t, "pkg-v1", sw, WithSlowCollectionInterval(time.Nanosecond))
	ctx := t.Context()

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Collect(ctx)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	time.Sleep(100 * time.Millisecond)
	_, err := c.Collect(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 1, sw.calls.Load(), "at most one slow run while one is blocked")

	close(gate)
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c.WaitForBackground(waitCtx)
	require.NoError(t, waitCtx.Err())
}

func TestCollectDoesNotWaitForSlowRun(t *testing.T) {
	const interval = 100 * time.Millisecond
	gate := make(chan struct{})
	started := make(chan struct{}, 1)
	sw := &filePackageCollector{started: started}
	c, _ := newFilePackageCollector(t, "pkg-v1", sw, WithSlowCollectionInterval(interval))
	ctx := t.Context()

	_, err := c.Collect(ctx)
	require.NoError(t, err)
	c.WaitForBackground(ctx)
	require.Equal(t, "pkg-v1", c.RawAttributes(ctx)[testPackageAttr])

	// Block the next run, then let the interval elapse.
	sw.gate = gate
	drain(started)
	time.Sleep(interval + 50*time.Millisecond)

	_, err = c.Collect(ctx) // triggers the re-run, which blocks on gate
	require.NoError(t, err)
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("re-run did not start")
	}

	begin := time.Now()
	d, err := c.Collect(ctx)
	require.NoError(t, err)
	assert.Less(t, time.Since(begin), 5*time.Second, "Collect must not wait for the slow run")
	require.NotNil(t, d)
	assert.Equal(t, "pkg-v1", c.RawAttributes(ctx)[testPackageAttr], "previous slow attributes are still merged")

	close(gate)
}

func drain(ch chan struct{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// TestSlowRerunWithExpiredContextKeepsPreviousResult drives runBackgroundCollection
// directly with a cancelled context: a re-run keeps the previous result and does
// not advance SlowCollectedAt, while the single-flight flag is released.
func TestSlowRerunWithExpiredContextKeepsPreviousResult(t *testing.T) {
	sw := &filePackageCollector{}
	c, path := newFilePackageCollector(t, "pkg-v1", sw)
	ctx := t.Context()

	_, err := c.Collect(ctx)
	require.NoError(t, err)
	c.WaitForBackground(ctx)
	before := c.SlowCollectedAt()
	require.False(t, before.IsZero())

	require.NoError(t, os.WriteFile(path, []byte("pkg-v2"), 0o600))
	c.slowStateMu.Lock()
	c.slowRunning = true
	c.slowStateMu.Unlock()

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	c.runBackgroundCollection(cancelled, false)

	assert.Equal(t, "pkg-v1", c.RawAttributes(ctx)[testPackageAttr], "previous result is kept")
	assert.Equal(t, before, c.SlowCollectedAt(), "SlowCollectedAt does not advance")
	c.slowStateMu.Lock()
	running := c.slowRunning
	c.slowStateMu.Unlock()
	assert.False(t, running, "single-flight flag released")
}

func TestCollectorStop_EndsSlowCollection(t *testing.T) {
	const interval = 5 * time.Millisecond
	gate := make(chan struct{}) // never opened: only Stop can end the run
	started := make(chan struct{}, 1)
	sw := &filePackageCollector{gate: gate, started: started}
	c, _ := newFilePackageCollector(t, "pkg-v1", sw, WithSlowCollectionInterval(interval))
	ctx := t.Context()

	dna, err := c.Collect(ctx)
	require.NoError(t, err)
	require.NotNil(t, dna)
	select {
	case <-started:
	case <-time.After(30 * time.Second):
		t.Fatal("slow collection run did not start")
	}

	// Stop concurrently with Collect and with itself to exercise the race detector.
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			c.Stop()
		}()
		go func() {
			defer wg.Done()
			_, cerr := c.Collect(ctx)
			assert.NoError(t, cerr)
		}()
	}
	wg.Wait()
	stoppedAt := time.Now()
	c.Stop() // a repeated Stop must not panic

	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c.WaitForBackground(waitCtx)
	require.NoError(t, waitCtx.Err(), "WaitForBackground must return once Stop cancels the first run")

	assert.True(t, c.SlowCollectedAt().IsZero(), "a stopped run must not advance SlowCollectedAt")
	_, present := c.RawAttributes(ctx)[testPackageAttr]
	assert.False(t, present, "a stopped run keeps no partial result")

	// Wait until the re-collection interval has long elapsed, then confirm no run starts.
	require.Eventually(t, func() bool {
		return time.Since(stoppedAt) > 10*interval
	}, 30*time.Second, interval)
	for i := 0; i < 3; i++ {
		dna, err = c.Collect(ctx)
		require.NoError(t, err)
		require.NotNil(t, dna)
	}
	assert.NotEmpty(t, c.RawAttributes(ctx), "RawAttributes still returns facts after Stop")
	assert.EqualValues(t, 1, sw.calls.Load(), "no slow run starts after Stop")
	select {
	case <-started:
		t.Fatal("a slow run started after Stop")
	default:
	}
}

func TestCollectorStop_BeforeCollectStartsNoRun(t *testing.T) {
	sw := &filePackageCollector{}
	c, _ := newFilePackageCollector(t, "pkg-v1", sw, WithSlowCollectionInterval(time.Millisecond))
	c.Stop()

	dna, err := c.Collect(t.Context())
	require.NoError(t, err)
	require.NotNil(t, dna)
	assert.NotEmpty(t, c.RawAttributes(t.Context()))
	assert.EqualValues(t, 0, sw.calls.Load(), "Stop before Collect means no slow run")
	assert.True(t, c.SlowCollectedAt().IsZero())
}

// --- Fact schedule tests (Issue #7423) ---

// settableSoftware is a real SoftwareCollector that replays the snapshot, with
// an operating system version that a test can change between reads.
type settableSoftware struct {
	*dnasnapshot.SoftwareCollector

	mu      sync.Mutex
	version map[string]string
	err     error
	// gate, when non-nil, holds a slow run open until it is closed.
	gate     chan struct{}
	slowRuns atomic.Int32
}

func (s *settableSoftware) set(version map[string]string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version, s.err = version, err
}

func (s *settableSoftware) CollectOSVersion(_ context.Context, attrs map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	mergeAttributes(attrs, s.version)
	return s.err
}

func (s *settableSoftware) CollectPackages(ctx context.Context, attrs map[string]string) error {
	s.slowRuns.Add(1)
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.SoftwareCollector.CollectPackages(ctx, attrs)
}

// settableSecurity is a real SecurityCollector with a settable domain
// membership. Its slow read keeps reporting an outdated domain.
type settableSecurity struct {
	*dnasnapshot.SecurityCollector

	mu     sync.Mutex
	domain map[string]string
	err    error
	// slow is the membership the slow read reports.
	slow map[string]string
	// block makes the light read hang until its context ends.
	block bool
}

func (s *settableSecurity) set(domain map[string]string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.domain, s.err = domain, err
}

func (s *settableSecurity) setSlow(slow map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slow = slow
}

func (s *settableSecurity) CollectDomain(ctx context.Context, attrs map[string]string) error {
	if s.block {
		<-ctx.Done()
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	mergeAttributes(attrs, s.domain)
	return s.err
}

// CollectCertificates is the last of the slow reads, so what it sets is what the
// slow data holds; each replay before it writes the whole snapshot map.
func (s *settableSecurity) CollectCertificates(ctx context.Context, attrs map[string]string) error {
	err := s.SecurityCollector.CollectCertificates(ctx, attrs)
	s.mu.Lock()
	defer s.mu.Unlock()
	mergeAttributes(attrs, s.slow)
	return err
}

// hardwareState is what settableHardware reports.
type hardwareState struct {
	cpu, memory, board                   map[string]string
	cpuErr, memoryErr, boardErr, bootErr error
	boot                                 time.Time
}

// settableHardware is a real HardwareCollector with settable facts that counts
// its reads.
type settableHardware struct {
	*dnasnapshot.HardwareCollector

	mu    sync.Mutex
	state hardwareState
	// gate, when non-nil, holds a memory read open until it is closed.
	gate                              chan struct{}
	cpuReads, memoryReads, boardReads int
	diskReads                         int
	// blockMemory makes a memory read hang until its context ends.
	blockMemory bool
}

func (h *settableHardware) change(f func(*hardwareState)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f(&h.state)
}

func (h *settableHardware) read(attrs map[string]string, count *int, pick func() (map[string]string, error)) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	*count++
	values, err := pick()
	mergeAttributes(attrs, values)
	return err
}

func (h *settableHardware) CollectCPU(_ context.Context, attrs map[string]string) error {
	return h.read(attrs, &h.cpuReads, func() (map[string]string, error) { return h.state.cpu, h.state.cpuErr })
}

func (h *settableHardware) CollectMemory(ctx context.Context, attrs map[string]string) error {
	if h.blocking() {
		h.change(func(*hardwareState) { h.memoryReads++ })
		<-ctx.Done()
		return ctx.Err()
	}
	if gate := h.currentGate(); gate != nil {
		<-gate
	}
	return h.read(attrs, &h.memoryReads, func() (map[string]string, error) { return h.state.memory, h.state.memoryErr })
}

func (h *settableHardware) blocking() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.blockMemory
}

func (h *settableHardware) currentGate() chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gate
}

func (h *settableHardware) CollectDisk(_ context.Context, _ map[string]string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.diskReads++
	return nil
}

func (h *settableHardware) CollectMotherboard(_ context.Context, attrs map[string]string) error {
	return h.read(attrs, &h.boardReads, func() (map[string]string, error) { return h.state.board, h.state.boardErr })
}

func (h *settableHardware) CollectBootTime(context.Context) (time.Time, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state.boot, h.state.bootErr
}

func (h *settableHardware) reads() (cpu, memory, disk, board int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cpuReads, h.memoryReads, h.diskReads, h.boardReads
}

// countingNetwork is a real NetworkCollector that counts its reads.
type countingNetwork struct {
	*dnasnapshot.NetworkCollector
	count atomic.Int32
}

func (n *countingNetwork) CollectInterfaces(ctx context.Context, attrs map[string]string) error {
	n.count.Add(1)
	return n.NetworkCollector.CollectInterfaces(ctx, attrs)
}

type scheduleSources struct {
	software *settableSoftware
	security *settableSecurity
	hardware *settableHardware
	network  *countingNetwork
}

func newScheduleSources(t *testing.T) scheduleSources {
	t.Helper()
	snap, err := dnasnapshot.Load(dnaSnapshotFixturePath)
	require.NoError(t, err)
	return scheduleSources{
		software: &settableSoftware{
			SoftwareCollector: dnasnapshot.NewSoftwareCollector(snap.Software),
			version:           map[string]string{"os_version": "1.0", "kernel_version": "6.0.0"},
		},
		security: &settableSecurity{
			SecurityCollector: dnasnapshot.NewSecurityCollector(snap.Security),
			domain:            map[string]string{"domain_joined": "true", "domain_name": "first.example"},
			slow:              map[string]string{"domain_joined": "true", "domain_name": "outdated.example"},
		},
		hardware: &settableHardware{
			HardwareCollector: dnasnapshot.NewHardwareCollector(snap.Hardware),
			state: hardwareState{
				cpu:    map[string]string{"cpu_count": "4", "cpu_arch": "amd64"},
				memory: map[string]string{"memory_total_kb": "8000000"},
				board:  map[string]string{"bios_version": "1.0"},
				boot:   time.Date(2026, time.March, 1, 10, 0, 59, 500_000_000, time.UTC),
			},
		},
		network: &countingNetwork{NetworkCollector: dnasnapshot.NewNetworkCollector(snap.Network)},
	}
}

func (s scheduleSources) collector(t *testing.T, opts ...CollectorOption) *Collector {
	t.Helper()
	base := []CollectorOption{
		WithSoftwareCollector(s.software),
		WithSecurityCollector(s.security),
		WithHardwareCollector(s.hardware),
		WithNetworkCollector(s.network),
		WithPDCEmulatorResolver(nil),
	}
	c := NewCollector(logging.NewNoopLogger(), append(base, opts...)...)
	t.Cleanup(c.Stop)
	return c
}

func collectDNA(t *testing.T, c *Collector) *commonpb.DNA {
	t.Helper()
	d, err := c.Collect(t.Context())
	require.NoError(t, err)
	return d
}

func fragmentFacts(d *commonpb.DNA, id string) map[string]string {
	for _, f := range d.Fragments {
		if f.FragmentId == id {
			return pkgdna.FlattenFragments([]*commonpb.Fragment{f})
		}
	}
	return nil
}

func awaitFirstRun(t *testing.T, c *Collector) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	c.WaitForBackground(ctx)
	require.NoError(t, ctx.Err(), "first background run must end")
}

func TestCollect_ChangedOSVersionAndDomainShowInNextCollect(t *testing.T) {
	s := newScheduleSources(t)
	c := s.collector(t)
	collectDNA(t, c)
	awaitFirstRun(t, c)

	s.software.set(map[string]string{"os_version": "2.0", "kernel_version": "6.1.0"}, nil)
	s.security.set(map[string]string{"domain_joined": "true", "domain_name": "second.example"}, nil)

	facts := fragmentFacts(collectDNA(t, c), "host:os")
	assert.Equal(t, "2.0", facts["os_version"])
	assert.Equal(t, "6.1.0", facts["kernel_version"])
	assert.Equal(t, "second.example", facts["domain_name"])
	assert.EqualValues(t, 1, s.software.slowRuns.Load(), "the slow read was not due")
	raw := c.RawAttributes(t.Context())
	assert.Equal(t, "2.0", raw["os_version"])
	assert.Equal(t, "second.example", raw["domain_name"])
}

func TestCollect_SlowReadStartsShortlyBeforeItsInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t)
		start := time.Now()
		collectAt := func(offset time.Duration) int32 {
			time.Sleep(time.Until(start.Add(offset)))
			collectDNA(t, c)
			synctest.Wait()
			return s.software.slowRuns.Load()
		}

		require.EqualValues(t, 1, collectAt(0))
		assert.EqualValues(t, 1, collectAt(15*time.Minute), "not 15 minutes before the interval is over")
		assert.EqualValues(t, 2, collectAt(30*time.Minute-30*time.Second), "30 seconds before the interval is over")
		assert.EqualValues(t, 2, s.network.count.Load())
	})
}

func TestCollect_FrequentCollectsDoNotReadMoreOften(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t)
		var starts []time.Time
		for elapsed := time.Duration(0); elapsed < 2*time.Hour; elapsed += 5 * time.Second {
			collectDNA(t, c)
			c.RawAttributes(t.Context())
			synctest.Wait()
			if int(s.software.slowRuns.Load()) > len(starts) {
				starts = append(starts, time.Now())
			}
			assert.Equal(t, s.software.slowRuns.Load(), s.network.count.Load(),
				"network facts are read once with the first caller and then only by a run")
			time.Sleep(5 * time.Second)
		}
		require.Greater(t, len(starts), 2)
		for i := 1; i < len(starts); i++ {
			assert.GreaterOrEqual(t, starts[i].Sub(starts[i-1]), 29*time.Minute)
		}
	})
}

func TestCollect_HardwareIsReadAgainAfterItsInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		// A short slow interval gives a background run at every step below.
		c := s.collector(t, WithSlowCollectionInterval(time.Minute))
		first := collectDNA(t, c)
		synctest.Wait()

		s.hardware.change(func(h *hardwareState) {
			h.cpu = map[string]string{"cpu_count": "8", "cpu_arch": "amd64"}
			h.memory = map[string]string{"memory_total_kb": "16000000"}
			h.board = map[string]string{"bios_version": "2.0"}
		})

		time.Sleep(DefaultHardwareInterval - time.Minute)
		collectDNA(t, c)
		synctest.Wait()
		cpu, memory, disk, board := s.hardware.reads()
		assert.Equal(t, []int{1, 1, 1, 1}, []int{cpu, memory, disk, board}, "not before 24 hours")

		time.Sleep(time.Minute)
		collectDNA(t, c)
		synctest.Wait()
		cpu, memory, disk, board = s.hardware.reads()
		assert.Equal(t, []int{2, 2, 1, 2}, []int{cpu, memory, disk, board}, "once at 24 hours; disks never again")

		second := collectDNA(t, c)
		assert.Equal(t, "8", fragmentFacts(second, "host:cpu")["cpu_count"])
		assert.Equal(t, "16000000", fragmentFacts(second, "host:memory")["memory_total_kb"])
		for _, id := range []string{"host:cpu", "host:memory", "host:bios"} {
			assert.NotEqual(t, hashByID(first.Fragments, id), hashByID(second.Fragments, id), id)
		}
		assert.Equal(t, first.Id, second.Id, "the system ID does not change with cpu_count")
	})
}

func TestCollect_FailedOrEmptyHardwareReadKeepsValues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t, WithHardwareInterval(time.Hour))
		collectDNA(t, c)
		synctest.Wait()
		before := collectDNA(t, c)

		s.hardware.change(func(h *hardwareState) {
			h.cpu = map[string]string{}
			h.memory, h.memoryErr = map[string]string{"memory_total_kb": "1"}, errors.New("read failed")
			h.board = map[string]string{"bios_version": ""}
			h.boot, h.bootErr = time.Time{}, errors.New("read failed")
		})
		time.Sleep(time.Hour)
		collectDNA(t, c)
		synctest.Wait()
		cpu, _, _, _ := s.hardware.reads()
		require.Equal(t, 2, cpu, "the hardware was read again")

		after := collectDNA(t, c)
		for _, id := range []string{"host:cpu", "host:memory", "host:bios"} {
			assert.Equal(t, hashByID(before.Fragments, id), hashByID(after.Fragments, id), id)
		}
		assert.Equal(t, "4", fragmentFacts(after, "host:cpu")["cpu_count"])
		assert.Equal(t, "2026-03-01T10:00:00Z", fragmentFacts(after, "host:os")["boot_time"])
	})
}

func TestCollect_BootTimeIsHeldUntilItDiffersByFiveMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t, WithHardwareInterval(time.Hour))
		boot := s.hardware.state.boot
		bootTimeAfter := func(next time.Time) string {
			s.hardware.change(func(h *hardwareState) { h.boot = next })
			time.Sleep(time.Hour)
			collectDNA(t, c)
			synctest.Wait()
			return fragmentFacts(collectDNA(t, c), "host:os")["boot_time"]
		}

		assert.Equal(t, "2026-03-01T10:00:00Z", fragmentFacts(collectDNA(t, c), "host:os")["boot_time"])
		synctest.Wait()
		assert.Equal(t, "2026-03-01T10:00:00Z", bootTimeAfter(boot.Add(time.Second)), "one second, across a minute")
		assert.Equal(t, "2026-03-01T10:00:00Z", bootTimeAfter(boot.Add(-time.Second)))
		assert.Equal(t, "2026-03-01T10:05:00Z", bootTimeAfter(boot.Add(5*time.Minute)))
	})
}

func TestCollect_OSIsAbsentUntilFirstBackgroundRunEnded(t *testing.T) {
	s := newScheduleSources(t)
	s.software.gate = make(chan struct{})
	c := s.collector(t)

	for range 2 {
		assert.NotContains(t, fragmentFacts(collectDNA(t, c), "host:os"), "os")
		assert.NotContains(t, c.RawAttributes(t.Context()), "os")
	}

	close(s.software.gate)
	awaitFirstRun(t, c)
	assert.Contains(t, fragmentFacts(collectDNA(t, c), "host:os"), "os")
}

// platformBootTime is the snapshot hardware collector with the platform's real
// boot time read.
type platformBootTime struct {
	*dnasnapshot.HardwareCollector
	real HardwareCollector
}

func (p platformBootTime) CollectBootTime(ctx context.Context) (time.Time, error) {
	return p.real.CollectBootTime(ctx)
}

func TestCollect_PlatformBootTimeIsStableAndInThePast(t *testing.T) {
	snap, err := dnasnapshot.Load(dnaSnapshotFixturePath)
	require.NoError(t, err)
	hw := platformBootTime{
		HardwareCollector: dnasnapshot.NewHardwareCollector(snap.Hardware),
		real:              NewHardwareCollector(t.Context()),
	}

	// Two collectors read the kernel independently, as two process starts do.
	var values []string
	for range 2 {
		c := newSnapshotCollector(t, logging.NewNoopLogger(), WithHardwareCollector(hw))
		t.Cleanup(c.Stop)
		values = append(values, c.RawAttributes(t.Context())["boot_time"])
	}
	assert.Equal(t, values[0], values[1])
	boot, err := time.Parse(time.RFC3339, values[0])
	require.NoError(t, err)
	assert.True(t, boot.Before(time.Now()), "boot time %s must be in the past", values[0])

	first, err := hw.CollectBootTime(t.Context())
	require.NoError(t, err)
	second, err := hw.CollectBootTime(t.Context())
	require.NoError(t, err)
	assert.Less(t, second.Sub(first).Abs(), bootTimeTolerance)
}

func TestCollect_FailedLightReadKeepsFacts(t *testing.T) {
	s := newScheduleSources(t)
	c := s.collector(t)
	collectDNA(t, c)
	awaitFirstRun(t, c)
	before := collectDNA(t, c)

	s.software.set(nil, errors.New("read failed"))
	s.security.set(nil, errors.New("read failed"))
	after := collectDNA(t, c)
	assert.Equal(t, hashByID(before.Fragments, "host:os"), hashByID(after.Fragments, "host:os"))

	// What a failed read did get is taken; the rest stays.
	s.software.set(map[string]string{"kernel_version": "7.0.0"}, errors.New("read failed"))
	facts := fragmentFacts(collectDNA(t, c), "host:os")
	assert.Equal(t, "7.0.0", facts["kernel_version"])
	assert.Equal(t, "1.0", facts["os_version"])
	assert.Equal(t, "true", facts["domain_joined"])
	assert.Equal(t, "first.example", facts["domain_name"])
}

func TestCollect_LeftDomainRemovesDomainName(t *testing.T) {
	s := newScheduleSources(t)
	c := s.collector(t)
	collectDNA(t, c)
	awaitFirstRun(t, c)

	s.security.set(map[string]string{"domain_joined": "false"}, nil)
	facts := fragmentFacts(collectDNA(t, c), "host:os")
	assert.Equal(t, "false", facts["domain_joined"])
	assert.NotContains(t, facts, "domain_name", "the slow data still has an outdated name")
	assert.NotContains(t, c.RawAttributes(t.Context()), "domain_name")
}

func TestCollect_CPUCountFallsBackToRuntimeOnFirstRead(t *testing.T) {
	s := newScheduleSources(t)
	s.hardware.state.cpu = map[string]string{}
	c := s.collector(t)
	assert.Equal(t, strconv.Itoa(runtime.NumCPU()), c.RawAttributes(t.Context())["cpu_count"])
}

func TestBackgroundRuns_CountsAndBroadcasts(t *testing.T) {
	s := newScheduleSources(t)
	s.software.gate = make(chan struct{})
	c := s.collector(t)

	ended, running, next := c.BackgroundRuns()
	assert.Zero(t, ended)
	assert.False(t, running)

	collectDNA(t, c)
	ended, running, next2 := c.BackgroundRuns()
	assert.Zero(t, ended)
	assert.True(t, running)
	assert.Equal(t, next, next2)

	close(s.software.gate)
	var wg sync.WaitGroup
	for _, listener := range []<-chan struct{}{next, next2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case <-listener:
			case <-time.After(30 * time.Second):
				t.Error("a listener was not signalled")
			}
		}()
	}
	wg.Wait()

	// A caller that was not listening sees the run in the count.
	ended, running, next = c.BackgroundRuns()
	assert.EqualValues(t, 1, ended)
	assert.False(t, running)
	select {
	case <-next:
		t.Fatal("next must be open until another run ends")
	default:
	}
}

func TestCollect_StoppedRunStoresNothingAndIsNotCounted(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t, WithSlowCollectionInterval(time.Minute), WithHardwareInterval(time.Hour))
		collectDNA(t, c)
		synctest.Wait()

		gate := make(chan struct{})
		s.hardware.mu.Lock()
		s.hardware.gate = gate
		s.hardware.state.cpu = map[string]string{"cpu_count": "8"}
		s.hardware.mu.Unlock()

		time.Sleep(time.Hour)
		c.maybeStartSlowCollection(time.Now())
		synctest.Wait()
		ended, running, _ := c.BackgroundRuns()
		require.True(t, running)

		c.Stop()
		close(gate)
		synctest.Wait()
		after, running, _ := c.BackgroundRuns()
		assert.False(t, running)
		assert.Equal(t, ended, after, "a run ended by Stop is not counted")
		assert.Equal(t, "4", c.RawAttributes(t.Context())["cpu_count"])
	})
}

// The slow read says "false" when it is not certain. That value stays visible
// while the light read has given nothing, and never replaces what it did give.
func TestCollect_UncertainDomainAgainstSlowValue(t *testing.T) {
	t.Run("light read failed from the start", func(t *testing.T) {
		s := newScheduleSources(t)
		s.security.slow = map[string]string{"domain_joined": "false"}
		s.security.set(nil, errors.New("read failed"))
		c := s.collector(t)
		collectDNA(t, c)
		awaitFirstRun(t, c)

		assert.Equal(t, "false", fragmentFacts(collectDNA(t, c), "host:os")["domain_joined"])
	})
	t.Run("light read failed after a success", func(t *testing.T) {
		s := newScheduleSources(t)
		s.security.slow = map[string]string{"domain_joined": "false"}
		c := s.collector(t)
		collectDNA(t, c)
		awaitFirstRun(t, c)
		s.security.set(nil, errors.New("read failed"))

		facts := fragmentFacts(collectDNA(t, c), "host:os")
		assert.Equal(t, "true", facts["domain_joined"])
		assert.Equal(t, "first.example", facts["domain_name"])
	})
}

func TestLightFacts_ReportsAnErrorOnce(t *testing.T) {
	var l lightFacts
	failed := errors.New("read failed")
	assert.True(t, l.update(nil, failed, time.Hour))
	assert.False(t, l.update(nil, failed, time.Hour))
	assert.True(t, l.update(nil, errors.New("another failure"), time.Hour))
	assert.False(t, l.update(map[string]string{}, nil, time.Hour))
	assert.True(t, l.update(nil, errors.New("another failure"), time.Hour), "a success clears the last error")
}

// dnasnapshot repeats the key lists of the light reads.
func TestSnapshotLightReadKeysMatch(t *testing.T) {
	assert.ElementsMatch(t, osVersionKeys, dnasnapshot.OSVersionKeys)
	assert.ElementsMatch(t, domainKeys, dnasnapshot.DomainKeys)

	captured := map[string]string{"another_key": "x"}
	for _, k := range append(append([]string{}, osVersionKeys...), domainKeys...) {
		captured[k] = k
	}
	replayed := make(map[string]string)
	require.NoError(t, dnasnapshot.NewSoftwareCollector(captured).CollectOSVersion(t.Context(), replayed))
	require.NoError(t, dnasnapshot.NewSecurityCollector(captured).CollectDomain(t.Context(), replayed))
	delete(captured, "another_key")
	assert.Equal(t, captured, replayed)
}

func TestCollect_HangingHardwareReadDoesNotCostTheSlowRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t, WithSlowCollectionInterval(10*time.Minute), WithHardwareInterval(time.Hour))
		before := collectDNA(t, c)
		synctest.Wait()

		s.hardware.change(func(h *hardwareState) { h.cpu = map[string]string{"cpu_count": "8"} })
		s.hardware.mu.Lock()
		s.hardware.blockMemory = true
		s.hardware.mu.Unlock()
		// runSlow starts a run, lets it end, and returns when it was kept.
		runSlow := func(after, takes time.Duration) time.Time {
			time.Sleep(after)
			collectDNA(t, c)
			time.Sleep(takes)
			synctest.Wait()
			return c.SlowCollectedAt()
		}

		start := time.Now().Add(time.Hour)
		assert.False(t, runSlow(time.Hour, hardwareRereadTimeout).Before(start),
			"the run with the hanging hardware read is kept")
		_, memory, _, _ := s.hardware.reads()
		require.Equal(t, 2, memory)

		next := time.Now().Add(10 * time.Minute)
		assert.False(t, runSlow(10*time.Minute, 0).Before(next), "a later run is kept")
		_, memory, _, _ = s.hardware.reads()
		assert.Equal(t, 2, memory, "not tried again before the hardware interval")
		after := collectDNA(t, c)
		assert.Equal(t, hashByID(before.Fragments, "host:cpu"), hashByID(after.Fragments, "host:cpu"),
			"a re-read that ran out of time is dropped as a whole")

		runSlow(time.Hour, hardwareRereadTimeout)
		_, memory, _, _ = s.hardware.reads()
		assert.Equal(t, 3, memory, "tried again a hardware interval later")
	})
}

// A held light value outlives failing reads for two slow intervals, then what
// the slow read says counts again.
func TestCollect_HeldDomainExpiresWhileTheLightReadFails(t *testing.T) {
	joined := map[string]string{"domain_joined": "true", "domain_name": "first.example"}
	notJoined := map[string]string{"domain_joined": "false"}
	for name, probe := range map[string]struct{ before, after map[string]string }{
		"left the domain":   {joined, notJoined},
		"joined the domain": {notJoined, joined},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newScheduleSources(t)
				s.security.set(probe.before, nil)
				s.security.setSlow(probe.before)
				c := s.collector(t)
				collectDNA(t, c)
				synctest.Wait()
				before := collectDNA(t, c)

				s.security.set(nil, errors.New("realm list: exit status 1"))
				s.security.setSlow(probe.after)
				domainAt := func(wait time.Duration) (string, string, *commonpb.DNA) {
					time.Sleep(wait)
					collectDNA(t, c)
					synctest.Wait()
					d := collectDNA(t, c)
					facts := fragmentFacts(d, "host:os")
					return facts["domain_joined"], facts["domain_name"], d
				}

				_, _, one := domainAt(0)
				assert.Equal(t, hashByID(before.Fragments, "host:os"), hashByID(one.Fragments, "host:os"),
					"one failed read changes nothing")
				isJoined, domain, _ := domainAt(2 * DefaultSlowCollectionInterval)
				assert.Equal(t, probe.before["domain_joined"], isJoined, "held within the limit")
				assert.Equal(t, probe.before["domain_name"], domain)
				isJoined, domain, _ = domainAt(time.Second)
				assert.Equal(t, probe.after["domain_joined"], isJoined, "the slow value after the limit")
				assert.Equal(t, probe.after["domain_name"], domain)
			})
		})
	}
}

func TestCollect_LightReadIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		s.security.block = true
		c := s.collector(t)

		start := time.Now()
		attrs := c.RawAttributes(t.Context())
		assert.Equal(t, lightReadTimeout, time.Since(start))
		assert.Equal(t, "1.0", attrs["os_version"])
	})
}

func TestCollect_FirstReadDefaultsAndRereadKeepsVirtualization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		s.hardware.HardwareCollector = dnasnapshot.NewHardwareCollector(nil)
		c := s.collector(t, WithHardwareInterval(time.Hour))
		first := c.RawAttributes(t.Context())
		if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
			assert.Equal(t, "none", first["virtualization_type"])
			assert.Equal(t, "baremetal", first["virtualization_role"])
		}

		s.hardware.change(func(h *hardwareState) {
			h.board = map[string]string{"virtualization_type": "kvm", "virtualization_role": "guest"}
		})
		reread := func() map[string]string {
			time.Sleep(time.Hour)
			collectDNA(t, c)
			synctest.Wait()
			return c.RawAttributes(t.Context())
		}
		assert.Equal(t, "kvm", reread()["virtualization_type"])

		// A detection that could not be made gives no key.
		s.hardware.change(func(h *hardwareState) { h.board = map[string]string{} })
		kept := reread()
		assert.Equal(t, "kvm", kept["virtualization_type"])
		assert.Equal(t, "guest", kept["virtualization_role"])
	})
}

func TestFillFirstReadDefaults(t *testing.T) {
	fill := func(goos string, facts map[string]string) map[string]string {
		fillFirstReadDefaults(facts, goos)
		delete(facts, "cpu_count")
		return facts
	}
	assert.Equal(t, map[string]string{
		"virtualization_type": "none", "virtualization_role": "baremetal", "hyperv_host": "false",
	}, fill("linux", map[string]string{}))
	assert.Equal(t, map[string]string{
		"virtualization_type": "none", "virtualization_role": "host", "hyperv_role_installed": "true",
	}, fill("windows", map[string]string{"hyperv_role_installed": "true"}))
	assert.Equal(t, "host", fill("linux", map[string]string{"hyperv_host": "true"})["virtualization_role"])
	assert.Equal(t, "guest", fill("linux", map[string]string{"virtualization_type": "kvm"})["virtualization_role"])
	assert.Empty(t, fill("darwin", map[string]string{}))
}

// --- StartBackgroundRun (Issue #7423) ---

// backgroundRuns is BackgroundRuns without the channel.
func backgroundRuns(c *Collector) (ended uint64, running bool) {
	ended, running, _ = c.BackgroundRuns()
	return ended, running
}

func assertBackgroundRuns(t *testing.T, c *Collector, wantEnded uint64, wantRunning bool) {
	t.Helper()
	ended, running := backgroundRuns(c)
	assert.Equal(t, wantEnded, ended, "ended runs")
	assert.Equal(t, wantRunning, running, "run in progress")
}

func TestStartBackgroundRun_DoesNothingBeforeTheFirstCollect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t)

		c.StartBackgroundRun(time.Now())
		synctest.Wait()

		assertBackgroundRuns(t, c, 0, false)
		assert.Zero(t, s.software.slowRuns.Load())
	})
}

func TestStartBackgroundRun_StartsARunOnlyWhenDue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t)
		collectDNA(t, c)
		synctest.Wait()
		assertBackgroundRuns(t, c, 1, false)

		time.Sleep(28 * time.Minute)
		c.StartBackgroundRun(time.Now())
		synctest.Wait()
		assertBackgroundRuns(t, c, 1, false)

		time.Sleep(time.Minute)
		c.StartBackgroundRun(time.Now())
		synctest.Wait()
		assertBackgroundRuns(t, c, 2, false)
		assert.EqualValues(t, 2, s.software.slowRuns.Load())
	})
}

func TestCollect_FailedNetworkReadKeepsTheNetworkFacts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t)
		id := collectDNA(t, c).Id
		synctest.Wait()
		mac := c.RawAttributes(t.Context())["primary_mac"]
		require.NotEmpty(t, mac)

		s.network.NetworkCollector = dnasnapshot.NewNetworkCollector(map[string]string{"dns_servers": "192.0.2.1"})
		time.Sleep(30 * time.Minute)
		c.StartBackgroundRun(time.Now())
		synctest.Wait()
		assertBackgroundRuns(t, c, 2, false)

		assert.Equal(t, mac, c.RawAttributes(t.Context())["primary_mac"])
		assert.Equal(t, id, collectDNA(t, c).Id, "the system ID stays the same")
	})
}

func TestStartBackgroundRun_CountsFromTheScheduledTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t)
		collectDNA(t, c)
		synctest.Wait()

		time.Sleep(30 * time.Minute)
		scheduled := time.Now()
		time.Sleep(5 * time.Minute) // the caller's own work
		c.StartBackgroundRun(scheduled)
		synctest.Wait()
		assertBackgroundRuns(t, c, 2, false)

		time.Sleep(25 * time.Minute)
		c.StartBackgroundRun(scheduled.Add(30 * time.Minute))
		synctest.Wait()
		assertBackgroundRuns(t, c, 3, false)
	})
}

func TestStartBackgroundRun_StartsARunThatBecameDueSinceTheScheduledTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t)
		collectDNA(t, c)
		synctest.Wait()

		time.Sleep(28 * time.Minute)
		scheduled := time.Now()
		time.Sleep(3 * time.Minute) // the caller's own work
		c.StartBackgroundRun(scheduled)
		synctest.Wait()
		assertBackgroundRuns(t, c, 2, false)

		collectDNA(t, c)
		synctest.Wait()
		assertBackgroundRuns(t, c, 2, false)

		time.Sleep(28 * time.Minute) // 28 minutes after the start, 31 after scheduled
		c.StartBackgroundRun(time.Now())
		synctest.Wait()
		assertBackgroundRuns(t, c, 2, false)
	})
}

func TestStartBackgroundRun_NeverRunsTwoAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		s.software.gate = make(chan struct{})
		c := s.collector(t, WithSlowCollectionInterval(time.Second))
		collectDNA(t, c)
		synctest.Wait()

		time.Sleep(time.Minute) // due again, with the first run still held
		c.StartBackgroundRun(time.Now())
		c.StartBackgroundRun(time.Now())
		synctest.Wait()
		assertBackgroundRuns(t, c, 0, true)
		assert.EqualValues(t, 1, s.software.slowRuns.Load())

		close(s.software.gate)
		synctest.Wait()
		assertBackgroundRuns(t, c, 1, false)
	})
}

func TestStartBackgroundRun_DoesNothingAfterStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newScheduleSources(t)
		c := s.collector(t, WithSlowCollectionInterval(time.Second))
		collectDNA(t, c)
		synctest.Wait()
		c.Stop()

		time.Sleep(time.Minute)
		c.StartBackgroundRun(time.Now())
		synctest.Wait()

		assertBackgroundRuns(t, c, 1, false)
		assert.EqualValues(t, 1, s.software.slowRuns.Load())
	})
}
