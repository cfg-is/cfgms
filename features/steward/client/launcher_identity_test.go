// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	dna "github.com/cfgis/cfgms/features/steward/dna"
	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/version"
)

func newLauncherIdentityClient(t *testing.T, managed bool, launcherFile string) *TransportClient {
	t.Helper()
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL: "localhost:4433",
		Logger:        newTestLogger(t),
	})
	require.NoError(t, err)
	c.launcherManaged = managed
	c.launcherPathOverride = launcherFile
	return c
}

func TestEnrichDNAAttrs_LauncherVersionAndSHA256(t *testing.T) {
	body := []byte("fake launcher bytes")
	path := filepath.Join(t.TempDir(), "cfgms-launcher")
	require.NoError(t, os.WriteFile(path, body, 0o600))
	sum := sha256.Sum256(body)

	t.Setenv(version.EnvLauncherVersion, "v9.9.9")
	c := newLauncherIdentityClient(t, true, path)

	in := map[string]string{"hostname": "h"}
	out := c.enrichDNAAttrs(in)
	assert.Equal(t, "v9.9.9", out[DNAAttrLauncherVersion])
	assert.Equal(t, hex.EncodeToString(sum[:]), out[DNAAttrLauncherSHA256])
	assert.Equal(t, version.Short(), out[DNAAttrStewardVersion])
	assert.Equal(t, "h", out["hostname"])
	assert.NotContains(t, in, DNAAttrLauncherVersion, "caller's map must not be mutated")
}

func TestEnrichDNAAttrs_BareStewardReportsNoLauncherIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms-launcher")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	// A bare steward that inherited a stale launcher version from its
	// environment must not report it: the version is gated on launcherManaged
	// exactly like the sha256.
	t.Setenv(version.EnvLauncherVersion, "v0.0.1-stale")

	c := newLauncherIdentityClient(t, false, path)
	out := c.enrichDNAAttrs(nil)
	assert.NotContains(t, out, DNAAttrLauncherVersion)
	assert.NotContains(t, out, DNAAttrLauncherSHA256)
	assert.Equal(t, version.Short(), out[DNAAttrStewardVersion])
}

func TestEnrichDNAAttrs_ManagedWithoutVersionEnvOrFile(t *testing.T) {
	t.Setenv(version.EnvLauncherVersion, "")
	// Managed but the launcher predates the version env and its file is
	// unreadable: neither attribute is reported.
	c := newLauncherIdentityClient(t, true, filepath.Join(t.TempDir(), "missing"))
	out := c.enrichDNAAttrs(nil)
	assert.NotContains(t, out, DNAAttrLauncherVersion)
	assert.NotContains(t, out, DNAAttrLauncherSHA256)
}

func TestEnrichDNAAttrs_SHA256RetriedAfterFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms-launcher")
	c := newLauncherIdentityClient(t, true, path)

	// First enrichment: launcher file not readable yet, no hash reported.
	assert.NotContains(t, c.enrichDNAAttrs(nil), DNAAttrLauncherSHA256)

	// The file becomes readable: the failure was not latched, so the next
	// enrichment reports the hash.
	body := []byte("launcher now readable")
	require.NoError(t, os.WriteFile(path, body, 0o600))
	sum := sha256.Sum256(body)
	assert.Equal(t, hex.EncodeToString(sum[:]), c.enrichDNAAttrs(nil)[DNAAttrLauncherSHA256])
}

func TestEnrichDNAAttrs_SHA256ComputedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms-launcher")
	require.NoError(t, os.WriteFile(path, []byte("first"), 0o600))
	c := newLauncherIdentityClient(t, true, path)
	first := c.enrichDNAAttrs(nil)[DNAAttrLauncherSHA256]
	require.NotEmpty(t, first)

	require.NoError(t, os.WriteFile(path, []byte("second"), 0o600))
	assert.Equal(t, first, c.enrichDNAAttrs(nil)[DNAAttrLauncherSHA256], "hash must not be recomputed")
}

func TestSetCurrentDNAFromAttrs_IncludesLauncherAttrs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms-launcher")
	require.NoError(t, os.WriteFile(path, []byte("l"), 0o600))
	t.Setenv(version.EnvLauncherVersion, "v1.2.3")
	c := newLauncherIdentityClient(t, true, path)

	c.setCurrentDNAFromAttrs(map[string]string{"os": "linux"})
	c.dnaMu.Lock()
	attrs := c.currentDNAAttrs
	c.dnaMu.Unlock()
	assert.Equal(t, "v1.2.3", attrs[DNAAttrLauncherVersion])
	assert.NotEmpty(t, attrs[DNAAttrLauncherSHA256])
}

func TestEnrichDNAAttrs_StableDNAHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms-launcher")
	require.NoError(t, os.WriteFile(path, []byte("l"), 0o600))
	t.Setenv(version.EnvLauncherVersion, "v1.2.3")
	c := newLauncherIdentityClient(t, true, path)

	attrs := map[string]string{"os": "linux", "hostname": "h"}
	first := c.enrichDNAAttrs(attrs)
	second := c.enrichDNAAttrs(attrs)
	require.Contains(t, first, DNAAttrLauncherSHA256)
	assert.Equal(t, dna.ComputeHash(first), dna.ComputeHash(second),
		"enriching the same attributes twice must yield the same DNA hash")
}

// TestPublishDNAUpdate_LauncherAttrsDoNotForcePublish verifies that the
// launcher attributes injected on every enrichment do not by themselves cause
// a publish: with unchanged attributes and fragments, a second periodic
// PublishDNAUpdate is suppressed by the fragment delta.
func TestPublishDNAUpdate_LauncherAttrsDoNotForcePublish(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms-launcher")
	require.NoError(t, os.WriteFile(path, []byte("l"), 0o600))
	t.Setenv(version.EnvLauncherVersion, "v1.2.3")

	c, q := newClientWithOfflineQueue(t)
	c.launcherManaged = true
	c.launcherPathOverride = path

	frag := mustTestFragment(t, "host:os", map[string]interface{}{"os": "linux"})
	c.dnaMu.Lock()
	c.currentDNAFragments = []*commonpb.Fragment{frag}
	c.dnaMu.Unlock()

	attrs := map[string]string{"os": "linux"}
	require.NoError(t, c.PublishDNAUpdate(context.TODO(), attrs, "", ""))
	require.Equal(t, 1, q.Len(), "first publish after connect must be sent")
	c.dnaMu.RLock()
	firstHash := c.currentDNAHash
	require.Equal(t, "v1.2.3", c.currentDNAAttrs[DNAAttrLauncherVersion])
	require.NotEmpty(t, c.currentDNAAttrs[DNAAttrLauncherSHA256])
	c.dnaMu.RUnlock()

	require.NoError(t, c.PublishDNAUpdate(context.TODO(), attrs, "", ""))
	assert.Equal(t, 1, q.Len(), "unchanged attributes must not trigger a second publish")
	c.dnaMu.RLock()
	assert.Equal(t, firstHash, c.currentDNAHash, "DNA hash must be stable across enrichments")
	c.dnaMu.RUnlock()
}

// sendHeartbeatOverMemoryBus sends one heartbeat from a client with the given
// launcher state through a real in-memory control plane and returns what the
// server side received.
func sendHeartbeatOverMemoryBus(t *testing.T, managed bool, launcherFile string) *cpTypes.Heartbeat {
	t.Helper()
	return sendHeartbeatWithLauncherRoot(t, managed, launcherFile, "")
}

// sendHeartbeatWithLauncherRoot is sendHeartbeatOverMemoryBus with the launcher
// install root the change markers are read from.
func sendHeartbeatWithLauncherRoot(t *testing.T, managed bool, launcherFile, root string) *cpTypes.Heartbeat {
	t.Helper()
	return sendHeartbeatFromClient(t, func(c *TransportClient) {
		c.launcherManaged = managed
		c.launcherPathOverride = launcherFile
		c.launcherRootOverride = root
	})
}

// sendHeartbeatFromClient sends one heartbeat from a minimal client that
// configure prepares, through a real in-memory control plane, and returns what
// the server side received.
func sendHeartbeatFromClient(t *testing.T, configure func(c *TransportClient)) *cpTypes.Heartbeat {
	t.Helper()
	ctx := context.Background()
	bus := memory.NewBus()

	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	got := make(chan *cpTypes.Heartbeat, 1)
	require.NoError(t, server.SubscribeHeartbeats(ctx, func(_ context.Context, hb *cpTypes.Heartbeat) error {
		got <- hb
		return nil
	}))

	cp := memory.New(memory.ModeClient)
	require.NoError(t, cp.Initialize(ctx, map[string]interface{}{"bus": bus, "steward_id": "steward-l"}))
	require.NoError(t, cp.Start(ctx))
	t.Cleanup(func() { _ = cp.Stop(context.Background()) })

	c := newMinimalClientWithCP(t, nil, nil, cp, "steward-l", "tenant-1")
	configure(c)
	require.NoError(t, c.SendHeartbeat(ctx, c.heartbeatStatus(), nil))

	select {
	case hb := <-got:
		return hb
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat not received")
		return nil
	}
}

// TestSendHeartbeat_CarriesLauncherIdentity verifies the heartbeat carries the
// same launcher version and hash the DNA attributes report: both for a
// launcher-managed steward, neither for a bare one (even with a stale version
// in its environment), and only the hash under a launcher that predates the
// version variable.
func TestSendHeartbeat_CarriesLauncherIdentity(t *testing.T) {
	body := []byte("launcher binary for heartbeat")
	path := filepath.Join(t.TempDir(), "cfgms-launcher")
	require.NoError(t, os.WriteFile(path, body, 0o600))
	sum := sha256.Sum256(body)
	wantSum := hex.EncodeToString(sum[:])

	t.Run("managed", func(t *testing.T) {
		t.Setenv(version.EnvLauncherVersion, "v1.4.0")
		hb := sendHeartbeatOverMemoryBus(t, true, path)
		assert.Equal(t, "v1.4.0", hb.LauncherVersion)
		assert.Equal(t, wantSum, hb.LauncherSHA256)
		assert.Equal(t, version.Short(), hb.Version)
	})

	t.Run("bare steward with stale env", func(t *testing.T) {
		t.Setenv(version.EnvLauncherVersion, "v0.0.1-stale")
		hb := sendHeartbeatOverMemoryBus(t, false, path)
		assert.Empty(t, hb.LauncherVersion)
		assert.Empty(t, hb.LauncherSHA256)
	})

	t.Run("managed under a launcher without the version variable", func(t *testing.T) {
		t.Setenv(version.EnvLauncherVersion, "")
		hb := sendHeartbeatOverMemoryBus(t, true, path)
		assert.Empty(t, hb.LauncherVersion)
		assert.Equal(t, wantSum, hb.LauncherSHA256)
	})
}

// launcherChangePaths returns the launcher-change paths under a temp root.
func launcherChangePaths(t *testing.T) (root string, p launcherupdate.Paths) {
	t.Helper()
	root = t.TempDir()
	p = launcherupdate.DefaultPaths()
	p.Root = root
	require.NoError(t, os.MkdirAll(p.Dir(), 0o750))
	return root, p
}

// TestLauncherChange_ReportsMarkerState verifies a launcher-managed steward
// reports the state and target version from the change markers, and that the
// state is read on every call (not cached): pending, then committed, then
// rolled back are each reported the next time.
func TestLauncherChange_ReportsMarkerState(t *testing.T) {
	root, p := launcherChangePaths(t)
	c := newLauncherIdentityClient(t, true, "")
	c.launcherRootOverride = root

	state, ver := c.launcherChange()
	assert.Empty(t, state, "no change yet")
	assert.Empty(t, ver)

	require.NoError(t, launcherupdate.WritePending(p, launcherupdate.Pending{Version: "v1.4.0"}))
	state, ver = c.launcherChange()
	assert.Equal(t, "pending", state)
	assert.Equal(t, "v1.4.0", ver)

	require.NoError(t, launcherupdate.RemovePending(p))
	require.NoError(t, launcherupdate.WriteResult(p, launcherupdate.Result{Version: "v1.4.0", State: launcherupdate.StateCommitted}))
	state, ver = c.launcherChange()
	assert.Equal(t, "committed", state)
	assert.Equal(t, "v1.4.0", ver)

	require.NoError(t, launcherupdate.WriteResult(p, launcherupdate.Result{Version: "v1.5.0", State: launcherupdate.StateRolledBack}))
	state, ver = c.launcherChange()
	assert.Equal(t, "rolled_back", state)
	assert.Equal(t, "v1.5.0", ver)
}

// TestLauncherChange_BareStewardReportsNothing verifies a steward that is not
// launcher-managed reports no change even when markers exist.
func TestLauncherChange_BareStewardReportsNothing(t *testing.T) {
	root, p := launcherChangePaths(t)
	require.NoError(t, launcherupdate.WriteResult(p, launcherupdate.Result{Version: "v1.4.0", State: launcherupdate.StateCommitted}))
	c := newLauncherIdentityClient(t, false, "")
	c.launcherRootOverride = root

	state, ver := c.launcherChange()
	assert.Empty(t, state)
	assert.Empty(t, ver)
}

// TestLauncherChange_ReadErrorReportsEmpty verifies an unreadable marker reports
// empty and does not fail the heartbeat.
func TestLauncherChange_ReadErrorReportsEmpty(t *testing.T) {
	root, p := launcherChangePaths(t)
	require.NoError(t, os.WriteFile(p.PendingPath(), []byte("{not json"), 0o600))
	c := newLauncherIdentityClient(t, true, "")
	c.launcherRootOverride = root

	state, ver := c.launcherChange()
	assert.Empty(t, state)
	assert.Empty(t, ver)

	hb := sendHeartbeatWithLauncherRoot(t, true, "", root)
	assert.Empty(t, hb.LauncherChangeState)
}

// TestSendHeartbeat_CarriesLauncherChange verifies the heartbeat carries the
// change state and version through a real in-memory control plane.
func TestSendHeartbeat_CarriesLauncherChange(t *testing.T) {
	root, p := launcherChangePaths(t)
	require.NoError(t, launcherupdate.WriteResult(p, launcherupdate.Result{Version: "v1.4.0", State: launcherupdate.StateRolledBack}))

	hb := sendHeartbeatWithLauncherRoot(t, true, filepath.Join(t.TempDir(), "missing"), root)
	assert.Equal(t, "rolled_back", hb.LauncherChangeState)
	assert.Equal(t, "v1.4.0", hb.LauncherChangeVersion)

	bare := sendHeartbeatWithLauncherRoot(t, false, "", root)
	assert.Empty(t, bare.LauncherChangeState)
	assert.Empty(t, bare.LauncherChangeVersion)
}
