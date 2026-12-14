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

func (c *launcherCountingStewardStore) SetLauncherIdentity(ctx context.Context, id, v, h, cs, cv string) error {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.StewardStore.SetLauncherIdentity(ctx, id, v, h, cs, cv)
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
		svc.RecordLauncherIdentity("dev-l", "v1.4.0", sum1, "", "")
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

	svc.RecordLauncherIdentity("dev-l", "v1.5.0", sum2, "", "")
	svc.RecordLauncherIdentity("dev-l", "v1.5.0", sum2, "", "")
	assert.Equal(t, 2, st.count(), "a changed launcher causes exactly one more write")

	svc.RecordLauncherIdentity("dev-l", "", "", "", "")
	assert.Equal(t, 2, st.count(), "a heartbeat without launcher fields writes nothing")
	rec, err = st.GetSteward(ctx, "dev-l")
	require.NoError(t, err)
	assert.Equal(t, "v1.5.0", rec.LauncherVersion)
	assert.Equal(t, sum2, rec.LauncherSHA256)
	info, _ = svc.GetStewardInfo("dev-l")
	assert.Equal(t, "v1.5.0", info.LauncherVersion, "the last reported identity stays")

	// A launcher too old to report a version: the pair is replaced as a unit.
	svc.RecordLauncherIdentity("dev-l", "", sum1, "", "")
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

	svc.RecordLauncherIdentity("dev-r", "v1.4.0", sum, "", "")
	// Another node records a different launcher for the same steward.
	require.NoError(t, st.StewardStore.SetLauncherIdentity(ctx, "dev-r", "v9.9.9", strings.Repeat("ef", 32), "", ""))

	svc.RecordLauncherIdentity("dev-r", "v1.4.0", sum, "", "")
	assert.Equal(t, 1, st.count(), "within the interval the cached write stands")

	expireLauncherIdentityState(t, svc, "dev-r")

	svc.RecordLauncherIdentity("dev-r", "v1.4.0", sum, "", "")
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
			svc.RecordLauncherIdentity("dev-v", tt.version, tt.sha, "", "")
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
	svc.RecordLauncherIdentity("ghost", "v1", strings.Repeat("ab", 32), "", "")
	assert.Equal(t, 1, st.count())
	svc.RecordLauncherIdentity("ghost", "v1", strings.Repeat("ab", 32), "", "")
	svc.RecordLauncherIdentity("ghost", "v2", strings.Repeat("cd", 32), "", "")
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
	svc.RecordLauncherIdentity("ghost", "v2", strings.Repeat("cd", 32), "", "")
	assert.Equal(t, 2, st.count())
	rec, err := st.GetSteward(ctx, "ghost")
	require.NoError(t, err)
	assert.Equal(t, "v2", rec.LauncherVersion)
	svc.launcherIdentityMu.Lock()
	assert.False(t, svc.launcherIdentities["ghost"].failed)
	svc.launcherIdentityMu.Unlock()

	bare := NewControllerService(logging.NewNoopLogger())
	require.NoError(t, bare.RegisterSteward("dev-n", "tenant-a", "addr", "active"))
	bare.RecordLauncherIdentity("dev-n", "v1", strings.Repeat("ab", 32), "", "")
	info, ok := bare.GetStewardInfo("dev-n")
	require.True(t, ok)
	assert.Equal(t, "v1", info.LauncherVersion)
}

// TestFleetDNAAttributes_InjectsLauncherIdentity verifies the launcher identity
// joins the fleet attributes like the version: only when non-empty, never over
// a fragment-supplied key.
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

	withFrag := makeTestDNA("dev-1", map[string]string{FleetLauncherVersionAttr: "v-frag"})
	attrs = FleetDNAAttributes(&StewardInfo{ID: "dev-1", DNA: withFrag, LauncherVersion: "v1.4.0"}, nil)
	assert.Equal(t, "v-frag", attrs[FleetLauncherVersionAttr])

	assert.Equal(t, map[string]string{FleetLauncherSHA256Attr: sum},
		FleetDNAAttributes(&StewardInfo{ID: "dev-1", LauncherSHA256: sum}, nil))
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
	require.NoError(t, st.SetLauncherIdentity(ctx, "dev-d", "v1.4.0", sum, "", ""))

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

	svc.RecordLauncherIdentity("dev-i", "v1.4.0", sum, "", "")
	require.Equal(t, 1, st.count())
	// Let the next heartbeat write, so only the validation can stop it.
	expireLauncherIdentityState(t, svc, "dev-i")

	svc.RecordLauncherIdentity("dev-i", "v1 bad", other, "", "")
	svc.RecordLauncherIdentity("dev-i", "v1.5.0", "not-a-hash", "", "")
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
	err := st.StewardStore.SetLauncherIdentity(context.Background(), badID, "v1", sum, "", "")
	require.Error(t, err)
	require.NotErrorIs(t, err, business.ErrStewardNotFound)

	for i := 0; i < 5; i++ {
		svc.RecordLauncherIdentity(badID, "v1", sum, "", "")
	}
	assert.Equal(t, 1, st.count(), "a failing store is tried once per backoff, not per heartbeat")

	expireLauncherIdentityState(t, svc, badID)
	svc.RecordLauncherIdentity(badID, "v1", sum, "", "")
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
	svc.RecordLauncherIdentity("dev-j", "v1", strings.Repeat("ab", 32), "", "")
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
	svc.RecordLauncherIdentity("dev-e", "v1", sum, "", "")
	require.True(t, cached("dev-e"))

	svc.CapabilityConnectionClosed(older)
	assert.True(t, cached("dev-e"), "closing a superseded connection keeps the entry")
	svc.CapabilityConnectionClosed(newer)
	assert.False(t, cached("dev-e"), "closing the live connection evicts the entry")

	svc.RecordLauncherIdentity("dev-d", "v1", sum, "", "")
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
		svc.RecordLauncherIdentity("dev-c", "v1.3.0", sum, "pending", "v1.4.0")
	}
	assert.Equal(t, 1, st.count(), "identical heartbeats cause one write")
	rec := get()
	assert.Equal(t, "pending", rec.LauncherChangeState)
	assert.Equal(t, "v1.4.0", rec.LauncherChangeVersion)
	info, ok := svc.GetStewardInfo("dev-c")
	require.True(t, ok)
	assert.Equal(t, "pending", info.LauncherChangeState)

	svc.RecordLauncherIdentity("dev-c", "v1.4.0", sum, "committed", "v1.4.0")
	assert.Equal(t, 2, st.count(), "a state change causes exactly one more write")
	assert.Equal(t, "committed", get().LauncherChangeState)

	// An empty state keeps the stored change (identity still updates).
	svc.RecordLauncherIdentity("dev-c", "v1.5.0", sum, "", "")
	rec = get()
	assert.Equal(t, "v1.5.0", rec.LauncherVersion)
	assert.Equal(t, "committed", rec.LauncherChangeState)
	assert.Equal(t, "v1.4.0", rec.LauncherChangeVersion)
	info, _ = svc.GetStewardInfo("dev-c")
	assert.Equal(t, "committed", info.LauncherChangeState)
	assert.Equal(t, "v1.5.0", info.LauncherVersion)

	// A heartbeat with nothing at all writes nothing.
	n := st.count()
	svc.RecordLauncherIdentity("dev-c", "", "", "", "")
	assert.Equal(t, n, st.count())

	// An invalid change drops only the change fields: the identity still lands.
	for _, bad := range [][2]string{
		{"applied", "v1.4.0"},   // unknown state
		{"committed", "v1 4"},   // not a semantic version
		{"committed", "latest"}, // printable but not semantic
		{"committed", "v1." + strings.Repeat("1", maxVersionLen)}, // over-long
		{"", "v1.4.0"}, // a version without a state
	} {
		svc.RecordLauncherIdentity("dev-c", "v1.6.0", sum, bad[0], bad[1])
		rec = get()
		assert.Equal(t, "v1.6.0", rec.LauncherVersion, "%v", bad)
		assert.Equal(t, "committed", rec.LauncherChangeState, "%v", bad)
		assert.Equal(t, "v1.4.0", rec.LauncherChangeVersion, "%v", bad)
		svc.RecordLauncherIdentity("dev-c", "v1.5.0", sum, "", "")
	}

	// A change-only heartbeat leaves the identity alone.
	svc.RecordLauncherIdentity("dev-c", "", "", "rolled_back", "v1.7.0")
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
	peer.RecordLauncherIdentity("dev-c", "v1.8.0", sum, "", "")
	rec = get()
	assert.Equal(t, "v1.8.0", rec.LauncherVersion)
	assert.Equal(t, "rolled_back", rec.LauncherChangeState)
	assert.Equal(t, "v1.7.0", rec.LauncherChangeVersion)
}
