// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package service

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// launcherCountingStewardStore is a counting decorator over the real
// StewardStore from SetupTestStorage, not a mock: every call, including
// SetLauncherIdentity, runs against the real store, and the wrapper only counts
// SetLauncherIdentity calls so the tests can assert how many durable writes a
// heartbeat sequence caused. Embedding the interface promotes every other method.
type launcherCountingStewardStore struct {
	business.StewardStore
	mu    sync.Mutex
	calls int
}

func (c *launcherCountingStewardStore) SetLauncherIdentity(ctx context.Context, id string, r business.LauncherReport) error {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.StewardStore.SetLauncherIdentity(ctx, id, r)
}

// GetSteward counts a failed read: the controller reads the durable record
// before it writes the launcher identity, so a read that fails (no record, a
// failing store) is the attempt a heartbeat caused and no write follows it.
func (c *launcherCountingStewardStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	rec, err := c.StewardStore.GetSteward(ctx, id)
	if err != nil {
		c.mu.Lock()
		c.calls++
		c.mu.Unlock()
	}
	return rec, err
}

func (c *launcherCountingStewardStore) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func newLauncherIdentityService(t *testing.T, ids ...string) (*ControllerService, *launcherCountingStewardStore) {
	t.Helper()
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	st := &launcherCountingStewardStore{StewardStore: sm.GetStewardStore()}
	svc := NewControllerService(logging.NewNoopLogger())
	svc.SetStewardStore(st)
	for _, id := range ids {
		require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
			ID: id, TenantID: "tenant-a", Status: business.StewardStatusActive,
		}))
		require.NoError(t, svc.RegisterSteward(id, "tenant-a", "addr", "active"))
	}
	return svc, st
}

// TestRecordLauncherIdentity_WritesOnlyOnChange verifies steady heartbeats
// cause one durable write, a changed launcher one more, and a heartbeat without
// launcher fields neither writes nor clears the last reported identity.
func TestRecordLauncherIdentity_WritesOnlyOnChange(t *testing.T) {
	ctx := context.Background()
	svc, st := newLauncherIdentityService(t, "dev-l")
	sum1 := strings.Repeat("ab", 32)
	sum2 := strings.Repeat("cd", 32)

	for i := 0; i < 10; i++ {
		svc.RecordLauncherIdentity("dev-l", business.LauncherReport{LauncherVersion: "v1.4.0", LauncherSHA256: sum1})
	}
	assert.Equal(t, 1, st.count(), "ten identical heartbeats must cause one write")
	rec, err := st.GetSteward(ctx, "dev-l")
	require.NoError(t, err)
	assert.Equal(t, "v1.4.0", rec.LauncherVersion)
	assert.Equal(t, sum1, rec.LauncherSHA256)
	info, ok := svc.GetStewardInfo("dev-l")
	require.True(t, ok)
	assert.Equal(t, "v1.4.0", info.LauncherVersion)
	assert.Equal(t, sum1, info.LauncherSHA256)

	svc.RecordLauncherIdentity("dev-l", business.LauncherReport{LauncherVersion: "v1.5.0", LauncherSHA256: sum2})
	svc.RecordLauncherIdentity("dev-l", business.LauncherReport{LauncherVersion: "v1.5.0", LauncherSHA256: sum2})
	assert.Equal(t, 2, st.count(), "a changed launcher causes exactly one more write")

	svc.RecordLauncherIdentity("dev-l", business.LauncherReport{LauncherVersion: "", LauncherSHA256: ""})
	assert.Equal(t, 2, st.count(), "a heartbeat without launcher fields writes nothing")
	rec, err = st.GetSteward(ctx, "dev-l")
	require.NoError(t, err)
	assert.Equal(t, "v1.5.0", rec.LauncherVersion)
	assert.Equal(t, sum2, rec.LauncherSHA256)
	info, _ = svc.GetStewardInfo("dev-l")
	assert.Equal(t, "v1.5.0", info.LauncherVersion, "the last reported identity stays")

	// A launcher too old to report a version: the pair is replaced as a unit.
	svc.RecordLauncherIdentity("dev-l", business.LauncherReport{LauncherVersion: "", LauncherSHA256: sum1})
	rec, err = st.GetSteward(ctx, "dev-l")
	require.NoError(t, err)
	assert.Empty(t, rec.LauncherVersion)
	assert.Equal(t, sum1, rec.LauncherSHA256)
}

// expireLauncherIdentityState moves the steward's next permitted write time
// into the past, standing in for the passage of the rewrite interval or the
// retry backoff.
func expireLauncherIdentityState(t *testing.T, svc *ControllerService, stewardID string) {
	t.Helper()
	svc.launcherIdentityMu.Lock()
	defer svc.launcherIdentityMu.Unlock()
	state, ok := svc.launcherIdentities[stewardID]
	require.True(t, ok, "no launcher identity state for %s", stewardID)
	state.nextAt = time.Now().Add(-time.Millisecond)
	svc.launcherIdentities[stewardID] = state
}

// TestRecordLauncherIdentity_RewritesAfterInterval verifies a node rewrites an
// unchanged identity once its last write is older than the rewrite interval,
// so a pair changed by another node cannot stay stale.
func TestRecordLauncherIdentity_RewritesAfterInterval(t *testing.T) {
	ctx := context.Background()
	svc, st := newLauncherIdentityService(t, "dev-r")
	sum := strings.Repeat("ab", 32)

	svc.RecordLauncherIdentity("dev-r", business.LauncherReport{LauncherVersion: "v1.4.0", LauncherSHA256: sum})
	// Another node records a different launcher for the same steward.
	require.NoError(t, st.StewardStore.SetLauncherIdentity(ctx, "dev-r", business.LauncherReport{LauncherVersion: "v9.9.9", LauncherSHA256: strings.Repeat("ef", 32)}))

	svc.RecordLauncherIdentity("dev-r", business.LauncherReport{LauncherVersion: "v1.4.0", LauncherSHA256: sum})
	assert.Equal(t, 1, st.count(), "within the interval the cached write stands")

	expireLauncherIdentityState(t, svc, "dev-r")

	svc.RecordLauncherIdentity("dev-r", business.LauncherReport{LauncherVersion: "v1.4.0", LauncherSHA256: sum})
	assert.Equal(t, 2, st.count())
	rec, err := st.GetSteward(ctx, "dev-r")
	require.NoError(t, err)
	assert.Equal(t, "v1.4.0", rec.LauncherVersion)
	assert.Equal(t, sum, rec.LauncherSHA256)
}

// TestRecordLauncherIdentity_ValidatesStewardInput verifies the untrusted
// values are bounded: a heartbeat with an over-long or non-printable version or
// a hash that is not 64 hex digits is dropped as a whole, and an upper-case
// hash is stored lowercase.
func TestRecordLauncherIdentity_ValidatesStewardInput(t *testing.T) {
	ctx := context.Background()
	sum := strings.Repeat("ab", 32)
	tests := []struct {
		name        string
		version     string
		sha         string
		wantVersion string
		wantSHA     string
		wantWrite   bool
	}{
		{"valid", "v1.4.0-rc.1+build.7", sum, "v1.4.0-rc.1+build.7", sum, true},
		{"uppercase hash", "v1", strings.ToUpper(sum), "v1", sum, true},
		{"hash only", "", sum, "", sum, true},
		{"version only", "v1", "", "v1", "", true},
		{"over-long version", strings.Repeat("v", maxVersionLen+1), sum, "", "", false},
		{"control character", "v1\n2", sum, "", "", false},
		{"space", "v1 2", sum, "", "", false},
		{"non-ascii", "v1é", sum, "", "", false},
		{"short hash", "v1", "abcd", "", "", false},
		{"non-hex hash", "v1", strings.Repeat("zz", 32), "", "", false},
		{"nothing valid", "\x00", "nothex", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, st := newLauncherIdentityService(t, "dev-v")
			svc.RecordLauncherIdentity("dev-v", business.LauncherReport{LauncherVersion: tt.version, LauncherSHA256: tt.sha})
			assert.Equal(t, tt.wantWrite, st.count() == 1)
			rec, err := st.GetSteward(ctx, "dev-v")
			require.NoError(t, err)
			assert.Equal(t, tt.wantVersion, rec.LauncherVersion)
			assert.Equal(t, tt.wantSHA, rec.LauncherSHA256)
			info, ok := svc.GetStewardInfo("dev-v")
			require.True(t, ok)
			assert.Equal(t, tt.wantVersion, info.LauncherVersion)
			assert.Equal(t, tt.wantSHA, info.LauncherSHA256)
		})
	}
}

// TestRecordLauncherIdentity_UnknownStewardAndNoStore verifies a steward with
// no durable record is not an error, is not retried on every heartbeat, and is
// retried once the backoff elapses; a service with no store only updates the
// registry entry.
func TestRecordLauncherIdentity_UnknownStewardAndNoStore(t *testing.T) {
	ctx := context.Background()
	svc, st := newLauncherIdentityService(t)
	before := time.Now()
	svc.RecordLauncherIdentity("ghost", business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: strings.Repeat("ab", 32)})
	assert.Equal(t, 1, st.count())
	svc.RecordLauncherIdentity("ghost", business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: strings.Repeat("ab", 32)})
	svc.RecordLauncherIdentity("ghost", business.LauncherReport{LauncherVersion: "v2", LauncherSHA256: strings.Repeat("cd", 32)})
	assert.Equal(t, 1, st.count(), "an unknown steward is not retried within the backoff, even with a changed pair")

	svc.launcherIdentityMu.Lock()
	state := svc.launcherIdentities["ghost"]
	svc.launcherIdentityMu.Unlock()
	assert.True(t, state.failed)
	assert.False(t, state.nextAt.Before(before.Add(launcherIdentityRetryBackoff)))
	assert.True(t, state.nextAt.Before(time.Now().Add(launcherIdentityRetryBackoff+time.Second)),
		"the retry backoff is short, not the rewrite interval")

	// Once the backoff elapses and the steward has a record, the write lands.
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
		ID: "ghost", TenantID: "tenant-a", Status: business.StewardStatusActive,
	}))
	expireLauncherIdentityState(t, svc, "ghost")
	svc.RecordLauncherIdentity("ghost", business.LauncherReport{LauncherVersion: "v2", LauncherSHA256: strings.Repeat("cd", 32)})
	assert.Equal(t, 2, st.count())
	rec, err := st.GetSteward(ctx, "ghost")
	require.NoError(t, err)
	assert.Equal(t, "v2", rec.LauncherVersion)
	svc.launcherIdentityMu.Lock()
	assert.False(t, svc.launcherIdentities["ghost"].failed)
	svc.launcherIdentityMu.Unlock()

	bare := NewControllerService(logging.NewNoopLogger())
	require.NoError(t, bare.RegisterSteward("dev-n", "tenant-a", "addr", "active"))
	bare.RecordLauncherIdentity("dev-n", business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: strings.Repeat("ab", 32)})
	info, ok := bare.GetStewardInfo("dev-n")
	require.True(t, ok)
	assert.Equal(t, "v1", info.LauncherVersion)
}

// TestFleetDNAAttributes_InjectsLauncherIdentity verifies the launcher identity
// joins the fleet attributes only when non-empty, and that the controller's
// validated value is authoritative: a fragment-supplied steward.launcher.* key
// never survives, whether or not the controller has a value for it.
func TestFleetDNAAttributes_InjectsLauncherIdentity(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	dna := makeTestDNA("dev-1", map[string]string{"os": "linux"})

	attrs := FleetDNAAttributes(&StewardInfo{ID: "dev-1", DNA: dna, Version: "v2", LauncherVersion: "v1.4.0", LauncherSHA256: sum}, nil)
	assert.Equal(t, "v1.4.0", attrs[FleetLauncherVersionAttr])
	assert.Equal(t, sum, attrs[FleetLauncherSHA256Attr])
	assert.Equal(t, "v2", attrs[FleetVersionAttr])
	assert.Equal(t, "linux", attrs["os"])

	attrs = FleetDNAAttributes(&StewardInfo{ID: "dev-1", DNA: dna, LauncherSHA256: sum}, nil)
	assert.NotContains(t, attrs, FleetLauncherVersionAttr)
	assert.Equal(t, sum, attrs[FleetLauncherSHA256Attr])

	withFrag := makeTestDNA("dev-1", map[string]string{
		FleetLauncherVersionAttr: "v-frag", FleetLauncherSHA256Attr: "frag-sha",
		"steward.launcher.extra": "x",
	})
	attrs = FleetDNAAttributes(&StewardInfo{ID: "dev-1", DNA: withFrag, LauncherVersion: "v1.4.0"}, nil)
	assert.Equal(t, "v1.4.0", attrs[FleetLauncherVersionAttr], "the validated value replaces the fragment's")
	assert.NotContains(t, attrs, FleetLauncherSHA256Attr, "a fragment key with no validated value is dropped")
	assert.NotContains(t, attrs, "steward.launcher.extra", "every steward.launcher.* fragment key is dropped")

	assert.Equal(t, map[string]string{FleetLauncherSHA256Attr: sum},
		FleetDNAAttributes(&StewardInfo{ID: "dev-1", LauncherSHA256: sum}, nil))
}

// TestFleetDNAAttributes_HostileFragmentCannotOverrideLauncherValues verifies a
// steward-published DNA fragment that carries every steward.launcher.* key,
// with an unknown placement state and a 5 KB error full of terminal escape
// sequences, cannot replace the values RecordLauncherIdentity validated from
// the heartbeat: the fleet attributes carry only those.
func TestFleetDNAAttributes_HostileFragmentCannotOverrideLauncherValues(t *testing.T) {
	svc := NewControllerService(logging.NewNoopLogger())
	require.NoError(t, svc.RegisterSteward("dev-h", "tenant-a", "addr", "active"))
	sum := strings.Repeat("ab", 32)
	svc.RecordLauncherIdentity("dev-h", business.LauncherReport{
		LauncherVersion: "v1.3.0", LauncherSHA256: sum,
		LauncherChangeState: "rolled_back", LauncherChangeVersion: "v1.4.0",
		LauncherDeclaredVersion: "v1.4.0", LauncherPlacementState: "failed",
		LauncherPlacementError: "no launcher guard can run on this host",
	})

	hostileErr := strings.Repeat("\x1b[31mPWNED\x1b[0m\x1b]0;title\x07", 220)
	require.GreaterOrEqual(t, len(hostileErr), 5*1024)
	svc.mu.Lock()
	svc.stewards["dev-h"].DNA = makeTestDNA("dev-h", map[string]string{
		"os":                             "linux",
		FleetLauncherVersionAttr:         "v9.9.9",
		FleetLauncherSHA256Attr:          strings.Repeat("cd", 32),
		FleetLauncherChangeStateAttr:     "committed",
		FleetLauncherChangeVersionAttr:   "v9.9.9",
		FleetLauncherDeclaredVersionAttr: "v9.9.9",
		FleetLauncherPlacementStateAttr:  "exploded",
		FleetLauncherPlacementErrorAttr:  hostileErr,
	})
	svc.mu.Unlock()

	info, ok := svc.GetStewardInfo("dev-h")
	require.True(t, ok)
	attrs := FleetDNAAttributes(info, nil)
	assert.Equal(t, "linux", attrs["os"])
	assert.Equal(t, "v1.3.0", attrs[FleetLauncherVersionAttr])
	assert.Equal(t, sum, attrs[FleetLauncherSHA256Attr])
	assert.Equal(t, "rolled_back", attrs[FleetLauncherChangeStateAttr])
	assert.Equal(t, "v1.4.0", attrs[FleetLauncherChangeVersionAttr])
	assert.Equal(t, "v1.4.0", attrs[FleetLauncherDeclaredVersionAttr])
	assert.Equal(t, "failed", attrs[FleetLauncherPlacementStateAttr])
	assert.Equal(t, "no launcher guard can run on this host", attrs[FleetLauncherPlacementErrorAttr])
	for k, v := range attrs {
		assert.NotContains(t, v, "\x1b", k)
	}

	// With no validated placement status, the fragment's keys are dropped,
	// not kept.
	bare := &StewardInfo{ID: "dev-b", DNA: info.DNA}
	attrs = FleetDNAAttributes(bare, nil)
	for k := range attrs {
		assert.False(t, strings.HasPrefix(k, FleetLauncherAttrPrefix), "fragment key %q survived", k)
	}
}

// TestLauncherIdentity_FromDurableRecord verifies the registry entries built
// from storage carry the record's version and launcher identity: warm-load on
// a restarted node, and ListFleetStewards for a steward with no live entry.
func TestLauncherIdentity_FromDurableRecord(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	st := sm.GetStewardStore()
	sum := strings.Repeat("ab", 32)
	require.NoError(t, st.RegisterSteward(ctx, &business.StewardRecord{
		ID: "dev-d", TenantID: "tenant-a", Status: business.StewardStatusActive, Version: "v2.0.1",
	}))
	require.NoError(t, st.SetLauncherIdentity(ctx, "dev-d", business.LauncherReport{LauncherVersion: "v1.4.0", LauncherSHA256: sum}))

	listed := NewControllerService(logging.NewNoopLogger())
	listed.SetStewardStore(st)
	var found *StewardInfo
	for _, e := range listed.ListFleetStewards(ctxkeys.WithSystem(ctx)) {
		if e.ID == "dev-d" {
			found = e
		}
	}
	require.NotNil(t, found, "durable-only steward must be listed")
	assert.Equal(t, "v2.0.1", found.Version)
	assert.Equal(t, "v1.4.0", found.LauncherVersion)
	assert.Equal(t, sum, found.LauncherSHA256)

	restarted := NewControllerService(logging.NewNoopLogger())
	restarted.SetStewardStore(st)
	require.NoError(t, restarted.LoadFromStorage(ctx))
	info, ok := restarted.GetStewardInfo("dev-d")
	require.True(t, ok)
	assert.Equal(t, "v2.0.1", info.Version)
	assert.Equal(t, "v1.4.0", info.LauncherVersion)
	assert.Equal(t, sum, info.LauncherSHA256)
}

// TestRecordLauncherIdentity_InvalidValueKeepsStoredPair verifies a heartbeat
// whose version or hash is non-empty but invalid leaves both the durable record
// and the registry entry with the last valid pair, even when the other value is
// valid.
func TestRecordLauncherIdentity_InvalidValueKeepsStoredPair(t *testing.T) {
	ctx := context.Background()
	svc, st := newLauncherIdentityService(t, "dev-i")
	sum := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)

	svc.RecordLauncherIdentity("dev-i", business.LauncherReport{LauncherVersion: "v1.4.0", LauncherSHA256: sum})
	require.Equal(t, 1, st.count())
	// Let the next heartbeat write, so only the validation can stop it.
	expireLauncherIdentityState(t, svc, "dev-i")

	svc.RecordLauncherIdentity("dev-i", business.LauncherReport{LauncherVersion: "v1 bad", LauncherSHA256: other})
	svc.RecordLauncherIdentity("dev-i", business.LauncherReport{LauncherVersion: "v1.5.0", LauncherSHA256: "not-a-hash"})
	assert.Equal(t, 1, st.count(), "an invalid heartbeat must not write")

	rec, err := st.GetSteward(ctx, "dev-i")
	require.NoError(t, err)
	assert.Equal(t, "v1.4.0", rec.LauncherVersion)
	assert.Equal(t, sum, rec.LauncherSHA256)
	info, ok := svc.GetStewardInfo("dev-i")
	require.True(t, ok)
	assert.Equal(t, "v1.4.0", info.LauncherVersion)
	assert.Equal(t, sum, info.LauncherSHA256)
}

// TestRecordLauncherIdentity_StoreFailureBacksOff verifies a store error is
// not retried on every heartbeat: the failing write is attempted once, and
// again only after the retry backoff.
func TestRecordLauncherIdentity_StoreFailureBacksOff(t *testing.T) {
	svc, st := newLauncherIdentityService(t)
	// The real store refuses an ID that escapes its directory with an error
	// other than ErrStewardNotFound, so every write for it fails.
	const badID = "../../dev-f"
	sum := strings.Repeat("ab", 32)
	err := st.StewardStore.SetLauncherIdentity(context.Background(), badID, business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: sum})
	require.Error(t, err)
	require.NotErrorIs(t, err, business.ErrStewardNotFound)

	for i := 0; i < 5; i++ {
		svc.RecordLauncherIdentity(badID, business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: sum})
	}
	assert.Equal(t, 1, st.count(), "a failing store is tried once per backoff, not per heartbeat")

	expireLauncherIdentityState(t, svc, badID)
	svc.RecordLauncherIdentity(badID, business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: sum})
	assert.Equal(t, 2, st.count(), "the write is retried after the backoff")
	svc.launcherIdentityMu.Lock()
	assert.True(t, svc.launcherIdentities[badID].failed)
	svc.launcherIdentityMu.Unlock()
}

// TestRecordLauncherIdentity_RewriteIntervalJittered verifies a successful
// write schedules the next rewrite at the interval plus the steward's jitter,
// and that the jitter stays within bounds and differs across stewards.
func TestRecordLauncherIdentity_RewriteIntervalJittered(t *testing.T) {
	svc, _ := newLauncherIdentityService(t, "dev-j")
	before := time.Now()
	svc.RecordLauncherIdentity("dev-j", business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: strings.Repeat("ab", 32)})
	after := time.Now()

	want := launcherIdentityRewriteInterval + launcherIdentityRewriteJitter("dev-j")
	svc.launcherIdentityMu.Lock()
	state := svc.launcherIdentities["dev-j"]
	svc.launcherIdentityMu.Unlock()
	assert.False(t, state.failed)
	assert.False(t, state.nextAt.Before(before.Add(want)))
	assert.False(t, state.nextAt.After(after.Add(want)))

	offsets := make(map[time.Duration]struct{})
	for i := 0; i < 200; i++ {
		id := fmt.Sprintf("steward-%03d", i)
		j := launcherIdentityRewriteJitter(id)
		assert.LessOrEqual(t, j, launcherIdentityRewriteJitterMax)
		assert.GreaterOrEqual(t, j, -launcherIdentityRewriteJitterMax)
		assert.Equal(t, j, launcherIdentityRewriteJitter(id), "the jitter is stable per steward")
		offsets[j.Truncate(time.Second)] = struct{}{}
	}
	assert.Greater(t, len(offsets), 30, "stewards attached together spread their rewrites across the jitter window")
}

// TestLauncherIdentity_EvictedOnDisconnectAndDeregister verifies the write
// cache entry is dropped when the steward's live connection on this node
// closes, is kept when an older connection closes, and is dropped when the
// steward is deregistered.
func TestLauncherIdentity_EvictedOnDisconnectAndDeregister(t *testing.T) {
	ctx := context.Background()
	svc, _ := newLauncherIdentityService(t, "dev-e", "dev-d")
	sum := strings.Repeat("ab", 32)
	cached := func(id string) bool {
		svc.launcherIdentityMu.Lock()
		defer svc.launcherIdentityMu.Unlock()
		_, ok := svc.launcherIdentities[id]
		return ok
	}

	older := &registry.StewardConnection{StewardID: "dev-e", ConnectionID: "c1"}
	newer := &registry.StewardConnection{StewardID: "dev-e", ConnectionID: "c2"}
	require.NoError(t, svc.ResetCapabilities(ctx, older))
	require.NoError(t, svc.ResetCapabilities(ctx, newer))
	svc.RecordLauncherIdentity("dev-e", business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: sum})
	require.True(t, cached("dev-e"))

	svc.CapabilityConnectionClosed(older)
	assert.True(t, cached("dev-e"), "closing a superseded connection keeps the entry")
	svc.CapabilityConnectionClosed(newer)
	assert.False(t, cached("dev-e"), "closing the live connection evicts the entry")

	svc.RecordLauncherIdentity("dev-d", business.LauncherReport{LauncherVersion: "v1", LauncherSHA256: sum})
	require.True(t, cached("dev-d"))
	require.NoError(t, svc.UpdateStewardStatus("dev-d", string(business.StewardStatusActive)))
	assert.True(t, cached("dev-d"), "a non-deregistering status change keeps the entry")
	require.NoError(t, svc.UpdateStewardStatus("dev-d", string(business.StewardStatusDeregistered)))
	assert.False(t, cached("dev-d"), "deregistering the steward evicts the entry")
}

// TestRecordLauncherIdentity_ChangeStatus verifies the launcher change status
// is independent of the version and hash: it is replaced only by a heartbeat
// carrying a non-empty state, kept when the state is empty (older steward,
// transient marker read error), bounded as untrusted input, and an invalid
// change drops only the change fields.
func TestRecordLauncherIdentity_ChangeStatus(t *testing.T) {
	ctx := context.Background()
	svc, st := newLauncherIdentityService(t, "dev-c")
	sum := strings.Repeat("ab", 32)
	get := func() *business.StewardRecord {
		rec, err := st.GetSteward(ctx, "dev-c")
		require.NoError(t, err)
		return rec
	}

	for i := 0; i < 5; i++ {
		svc.RecordLauncherIdentity("dev-c", business.LauncherReport{LauncherVersion: "v1.3.0", LauncherSHA256: sum, LauncherChangeState: "pending", LauncherChangeVersion: "v1.4.0"})
	}
	assert.Equal(t, 1, st.count(), "identical heartbeats cause one write")
	rec := get()
	assert.Equal(t, "pending", rec.LauncherChangeState)
	assert.Equal(t, "v1.4.0", rec.LauncherChangeVersion)
	info, ok := svc.GetStewardInfo("dev-c")
	require.True(t, ok)
	assert.Equal(t, "pending", info.LauncherChangeState)

	svc.RecordLauncherIdentity("dev-c", business.LauncherReport{LauncherVersion: "v1.4.0", LauncherSHA256: sum, LauncherChangeState: "committed", LauncherChangeVersion: "v1.4.0"})
	assert.Equal(t, 2, st.count(), "a state change causes exactly one more write")
	assert.Equal(t, "committed", get().LauncherChangeState)

	// An empty state keeps the stored change (identity still updates).
	svc.RecordLauncherIdentity("dev-c", business.LauncherReport{LauncherVersion: "v1.5.0", LauncherSHA256: sum})
	rec = get()
	assert.Equal(t, "v1.5.0", rec.LauncherVersion)
	assert.Equal(t, "committed", rec.LauncherChangeState)
	assert.Equal(t, "v1.4.0", rec.LauncherChangeVersion)
	info, _ = svc.GetStewardInfo("dev-c")
	assert.Equal(t, "committed", info.LauncherChangeState)
	assert.Equal(t, "v1.5.0", info.LauncherVersion)

	// A heartbeat with nothing at all writes nothing.
	n := st.count()
	svc.RecordLauncherIdentity("dev-c", business.LauncherReport{LauncherVersion: "", LauncherSHA256: ""})
	assert.Equal(t, n, st.count())

	// An invalid change drops only the change fields: the identity still lands.
	for _, bad := range [][2]string{
		{"applied", "v1.4.0"},   // unknown state
		{"committed", "v1 4"},   // not a semantic version
		{"committed", "latest"}, // printable but not semantic
		{"committed", "v1." + strings.Repeat("1", maxVersionLen)}, // over-long
		{"", "v1.4.0"}, // a version without a state
	} {
		svc.RecordLauncherIdentity("dev-c", business.LauncherReport{LauncherVersion: "v1.6.0", LauncherSHA256: sum, LauncherChangeState: bad[0], LauncherChangeVersion: bad[1]})
		rec = get()
		assert.Equal(t, "v1.6.0", rec.LauncherVersion, "%v", bad)
		assert.Equal(t, "committed", rec.LauncherChangeState, "%v", bad)
		assert.Equal(t, "v1.4.0", rec.LauncherChangeVersion, "%v", bad)
		svc.RecordLauncherIdentity("dev-c", business.LauncherReport{LauncherVersion: "v1.5.0", LauncherSHA256: sum})
	}

	// A change-only heartbeat leaves the identity alone.
	svc.RecordLauncherIdentity("dev-c", business.LauncherReport{LauncherVersion: "", LauncherSHA256: "", LauncherChangeState: "rolled_back", LauncherChangeVersion: "v1.7.0"})
	rec = get()
	assert.Equal(t, "v1.5.0", rec.LauncherVersion)
	assert.Equal(t, sum, rec.LauncherSHA256)
	assert.Equal(t, "rolled_back", rec.LauncherChangeState)
	assert.Equal(t, "v1.7.0", rec.LauncherChangeVersion)

	attrs := FleetDNAAttributes(func() *StewardInfo { i, _ := svc.GetStewardInfo("dev-c"); return i }(), nil)
	assert.Equal(t, "rolled_back", attrs[FleetLauncherChangeStateAttr])
	assert.Equal(t, "v1.7.0", attrs[FleetLauncherChangeVersionAttr])

	restarted := NewControllerService(logging.NewNoopLogger())
	restarted.SetStewardStore(st)
	require.NoError(t, restarted.LoadFromStorage(ctx))
	got, ok := restarted.GetStewardInfo("dev-c")
	require.True(t, ok)
	assert.Equal(t, "rolled_back", got.LauncherChangeState)
	assert.Equal(t, "v1.7.0", got.LauncherChangeVersion)

	// A node with no cache for the steward (restart, peer) must not wipe the
	// durable change when the heartbeat carries only the identity.
	peer := NewControllerService(logging.NewNoopLogger())
	peer.SetStewardStore(st)
	peer.RecordLauncherIdentity("dev-c", business.LauncherReport{LauncherVersion: "v1.8.0", LauncherSHA256: sum})
	rec = get()
	assert.Equal(t, "v1.8.0", rec.LauncherVersion)
	assert.Equal(t, "rolled_back", rec.LauncherChangeState)
	assert.Equal(t, "v1.7.0", rec.LauncherChangeVersion)
}

// TestValidLauncherPlacement is the validation table for the placement group a
// steward reports: an empty state is "not reported", an unknown state is
// dropped, "none" carries nothing else, an invalid declared version is blanked
// while the state is kept, the error is kept only for "failed", stripped of
// control and other non-printable characters and capped in length.
func TestValidLauncherPlacement(t *testing.T) {
	long := strings.Repeat("é", types.MaxLauncherPlacementErrorLen) // 2 bytes each
	tests := []struct {
		name                          string
		state, declared, reason       string
		wantState, wantDecl, wantText string
		wantOK                        bool
	}{
		{"not reported", "", "", "", "", "", "", true},
		{"not reported ignores the rest", "", "v1.4.0", "boom", "", "", "", true},
		{"unknown state", "broken", "v1.4.0", "boom", "", "", "", false},
		{"state case matters", "FAILED", "v1.4.0", "boom", "", "", "", false},
		{"none clears declared and error", "none", "v1.4.0", "boom", "none", "", "", true},
		{"ok", "ok", "v1.4.0", "", "ok", "v1.4.0", "", true},
		{"ok drops an error", "ok", "v1.4.0", "boom", "ok", "v1.4.0", "", true},
		{"ok with no declared", "ok", "", "", "ok", "", "", true},
		{"failed", "failed", "v1.4.0", "steward is not launcher-managed", "failed", "v1.4.0", "steward is not launcher-managed", true},
		{"invalid declared blanked", "failed", "latest", "boom", "failed", "", "boom", true},
		{"declared with a space blanked", "ok", "v1 4", "", "ok", "", "", true},
		{"over-long declared blanked", "failed", "v1." + strings.Repeat("1", maxVersionLen), "boom", "failed", "", "boom", true},
		{"control characters stripped", "failed", "v1.4.0", "a\x1b[31mb\r\nc\x00d\u202ee\u200bf", "failed", "v1.4.0", "a[31mbcdef", true},
		{"invalid utf-8 dropped", "failed", "v1.4.0", "a\xffb", "failed", "v1.4.0", "ab", true},
		{"length capped on a rune boundary", "failed", "v1.4.0", long, "failed", "v1.4.0", strings.Repeat("é", types.MaxLauncherPlacementErrorLen/2), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, decl, text, ok := validLauncherPlacement(tt.state, tt.declared, tt.reason)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantState, st)
			assert.Equal(t, tt.wantDecl, decl)
			assert.Equal(t, tt.wantText, text)
			assert.LessOrEqual(t, len(text), types.MaxLauncherPlacementErrorLen)
		})
	}
}

// TestRecordLauncherIdentity_PlacementStatus verifies the placement group is
// independent of the identity and the change status: it is replaced only by a
// heartbeat carrying a valid non-empty state, kept for an empty state (an older
// steward, or one that has not yet observed any config), an unknown state drops
// only the placement fields, and the group reaches the registry entry, the
// durable record, the fleet attributes, a restarted node and a peer node.
func TestRecordLauncherIdentity_PlacementStatus(t *testing.T) {
	ctx := context.Background()
	svc, st := newLauncherIdentityService(t, "dev-p")
	sum := strings.Repeat("ab", 32)
	get := func() *business.StewardRecord {
		rec, err := st.GetSteward(ctx, "dev-p")
		require.NoError(t, err)
		return rec
	}
	failed := business.LauncherReport{
		LauncherVersion: "v1.3.0", LauncherSHA256: sum,
		LauncherDeclaredVersion: "v1.4.0", LauncherPlacementState: "failed",
		LauncherPlacementError: "no launcher guard can run:\x1b[2J no systemd unit directory",
	}
	for i := 0; i < 5; i++ {
		svc.RecordLauncherIdentity("dev-p", failed)
	}
	assert.Equal(t, 1, st.count(), "identical heartbeats cause one write")
	rec := get()
	assert.Equal(t, "v1.4.0", rec.LauncherDeclaredVersion)
	assert.Equal(t, "failed", rec.LauncherPlacementState)
	assert.Equal(t, "no launcher guard can run:[2J no systemd unit directory", rec.LauncherPlacementError)
	info, ok := svc.GetStewardInfo("dev-p")
	require.True(t, ok)
	assert.Equal(t, "v1.4.0", info.LauncherDeclaredVersion)
	assert.Equal(t, "failed", info.LauncherPlacementState)
	assert.Equal(t, rec.LauncherPlacementError, info.LauncherPlacementError)

	attrs := FleetDNAAttributes(info, nil)
	assert.Equal(t, "v1.4.0", attrs[FleetLauncherDeclaredVersionAttr])
	assert.Equal(t, "failed", attrs[FleetLauncherPlacementStateAttr])
	assert.Equal(t, rec.LauncherPlacementError, attrs[FleetLauncherPlacementErrorAttr])

	// An empty state (older steward, nothing observed yet) keeps the group.
	svc.RecordLauncherIdentity("dev-p", business.LauncherReport{LauncherVersion: "v1.3.1", LauncherSHA256: sum})
	rec = get()
	assert.Equal(t, "v1.3.1", rec.LauncherVersion)
	assert.Equal(t, "failed", rec.LauncherPlacementState)
	assert.Equal(t, "v1.4.0", rec.LauncherDeclaredVersion)
	info, _ = svc.GetStewardInfo("dev-p")
	assert.Equal(t, "failed", info.LauncherPlacementState)

	// An unknown state drops only the placement fields: the identity lands.
	svc.RecordLauncherIdentity("dev-p", business.LauncherReport{
		LauncherVersion: "v1.3.2", LauncherSHA256: sum,
		LauncherDeclaredVersion: "v9.9.9", LauncherPlacementState: "exploded", LauncherPlacementError: "x",
	})
	rec = get()
	assert.Equal(t, "v1.3.2", rec.LauncherVersion)
	assert.Equal(t, "failed", rec.LauncherPlacementState)
	assert.Equal(t, "v1.4.0", rec.LauncherDeclaredVersion)

	// "ok" replaces the group and drops the error.
	svc.RecordLauncherIdentity("dev-p", business.LauncherReport{
		LauncherDeclaredVersion: "v1.5.0", LauncherPlacementState: "ok", LauncherPlacementError: "stale",
	})
	rec = get()
	assert.Equal(t, "v1.3.2", rec.LauncherVersion, "a placement-only heartbeat leaves the identity alone")
	assert.Equal(t, "v1.5.0", rec.LauncherDeclaredVersion)
	assert.Equal(t, "ok", rec.LauncherPlacementState)
	assert.Empty(t, rec.LauncherPlacementError)

	// An invalid declared version is blanked, the state kept.
	svc.RecordLauncherIdentity("dev-p", business.LauncherReport{
		LauncherDeclaredVersion: "v1.6.0; rm -rf /", LauncherPlacementState: "failed", LauncherPlacementError: "downgrade",
	})
	rec = get()
	assert.Empty(t, rec.LauncherDeclaredVersion)
	assert.Equal(t, "failed", rec.LauncherPlacementState)
	assert.Equal(t, "downgrade", rec.LauncherPlacementError)

	// "none" clears the declared version and the error.
	svc.RecordLauncherIdentity("dev-p", business.LauncherReport{
		LauncherDeclaredVersion: "v1.6.0", LauncherPlacementState: "none", LauncherPlacementError: "x",
	})
	rec = get()
	assert.Empty(t, rec.LauncherDeclaredVersion)
	assert.Equal(t, "none", rec.LauncherPlacementState)
	assert.Empty(t, rec.LauncherPlacementError)

	svc.RecordLauncherIdentity("dev-p", failed)
	restarted := NewControllerService(logging.NewNoopLogger())
	restarted.SetStewardStore(st)
	require.NoError(t, restarted.LoadFromStorage(ctx))
	got, ok := restarted.GetStewardInfo("dev-p")
	require.True(t, ok)
	assert.Equal(t, "v1.4.0", got.LauncherDeclaredVersion)
	assert.Equal(t, "failed", got.LauncherPlacementState)

	// A node with no cache for the steward must not wipe the durable group
	// when the heartbeat carries no placement state.
	peer := NewControllerService(logging.NewNoopLogger())
	peer.SetStewardStore(st)
	peer.RecordLauncherIdentity("dev-p", business.LauncherReport{LauncherVersion: "v1.8.0", LauncherSHA256: sum})
	rec = get()
	assert.Equal(t, "v1.8.0", rec.LauncherVersion)
	assert.Equal(t, "failed", rec.LauncherPlacementState)
	assert.Equal(t, "v1.4.0", rec.LauncherDeclaredVersion)
	assert.Equal(t, "no launcher guard can run:[2J no systemd unit directory", rec.LauncherPlacementError)
}

// TestRecordLauncherIdentity_CommittedVersionSettlesItsPlacementFailure: a
// placement failure stored for declared version V is stale once the merged
// change state is committed for V and V runs. It is shown and stored as "ok"
// without the error, on the registry entry, the durable record and the fleet
// attributes, whichever heartbeat brings the commit, once the reported
// running launcher is V. A failure for another version, a change of V that is
// pending or rolled back, or a committed V that no longer runs (a reinstall
// with an older launcher) keeps the failure.
func TestRecordLauncherIdentity_CommittedVersionSettlesItsPlacementFailure(t *testing.T) {
	ctx := context.Background()
	sum := strings.Repeat("cd", 32)
	failedV := business.LauncherReport{
		LauncherVersion: "v1.3.0", LauncherSHA256: sum,
		LauncherDeclaredVersion: "v1.4.0", LauncherPlacementState: "failed",
		LauncherPlacementError: "the launcher guard could not be started",
	}
	assertSettled := func(t *testing.T, svc *ControllerService, st *launcherCountingStewardStore, id string) {
		t.Helper()
		rec, err := st.GetSteward(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, "ok", rec.LauncherPlacementState, "the durable record")
		assert.Empty(t, rec.LauncherPlacementError)
		assert.Equal(t, "v1.4.0", rec.LauncherDeclaredVersion)
		assert.Equal(t, "committed", rec.LauncherChangeState)
		info, ok := svc.GetStewardInfo(id)
		require.True(t, ok)
		assert.Equal(t, "ok", info.LauncherPlacementState, "the registry entry")
		assert.Empty(t, info.LauncherPlacementError)
		attrs := FleetDNAAttributes(info, nil)
		assert.Equal(t, "ok", attrs[FleetLauncherPlacementStateAttr], "the fleet attributes")
		_, hasErr := attrs[FleetLauncherPlacementErrorAttr]
		assert.False(t, hasErr)
	}

	t.Run("commit after the failure", func(t *testing.T) {
		svc, st := newLauncherIdentityService(t, "dev-s1")
		svc.RecordLauncherIdentity("dev-s1", failedV)
		// A restarted steward with no config reports the committed change and
		// no placement state.
		svc.RecordLauncherIdentity("dev-s1", business.LauncherReport{
			LauncherVersion: "v1.4.0", LauncherSHA256: sum,
			LauncherChangeState: "committed", LauncherChangeVersion: "v1.4.0",
		})
		assertSettled(t, svc, st, "dev-s1")
	})
	t.Run("failure reported with the commit", func(t *testing.T) {
		svc, st := newLauncherIdentityService(t, "dev-s2")
		r := failedV
		r.LauncherVersion = "v1.4.0"
		r.LauncherChangeState, r.LauncherChangeVersion = "committed", "v1.4.0"
		svc.RecordLauncherIdentity("dev-s2", r)
		assertSettled(t, svc, st, "dev-s2")
	})
	t.Run("stale record read by a node with no cache", func(t *testing.T) {
		svc, st := newLauncherIdentityService(t, "dev-s3")
		r := failedV
		r.LauncherChangeState, r.LauncherChangeVersion = "pending", "v1.4.0"
		svc.RecordLauncherIdentity("dev-s3", r)
		peer := NewControllerService(logging.NewNoopLogger())
		peer.SetStewardStore(st)
		require.NoError(t, peer.LoadFromStorage(ctx))
		peer.RecordLauncherIdentity("dev-s3", business.LauncherReport{
			LauncherVersion: "v1.4.0", LauncherSHA256: sum,
			LauncherChangeState: "committed", LauncherChangeVersion: "v1.4.0",
		})
		assertSettled(t, peer, st, "dev-s3")
	})
	// Each case reports the running launcher, the change state and the
	// change version.
	for name, change := range map[string][3]string{
		"commit of another version":                {"v1.4.0", "committed", "v1.3.5"},
		"change pending":                           {"v1.4.0", "pending", "v1.4.0"},
		"change rolled back":                       {"v1.4.0", "rolled_back", "v1.4.0"},
		"reinstall with an older launcher":         {"v1.3.0", "committed", "v1.4.0"},
		"committed version with no launcher known": {"", "committed", "v1.4.0"},
	} {
		t.Run(name+" keeps the failure", func(t *testing.T) {
			svc, st := newLauncherIdentityService(t, "dev-k")
			r := failedV
			r.LauncherVersion = change[0]
			if change[0] == "" {
				r.LauncherSHA256 = ""
			}
			r.LauncherChangeState, r.LauncherChangeVersion = change[1], change[2]
			svc.RecordLauncherIdentity("dev-k", r)
			rec, err := st.GetSteward(ctx, "dev-k")
			require.NoError(t, err)
			assert.Equal(t, "failed", rec.LauncherPlacementState)
			assert.Equal(t, failedV.LauncherPlacementError, rec.LauncherPlacementError)
			info, _ := svc.GetStewardInfo("dev-k")
			assert.Equal(t, "failed", info.LauncherPlacementState)
			assert.Equal(t, "failed", FleetDNAAttributes(info, nil)[FleetLauncherPlacementStateAttr])
		})
	}
}
