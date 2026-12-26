// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Tests for steward-side launcher placement (ADR-013 Amendment 1, points 2, 3, 5).
package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	dataplaneInterfaces "github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	dpgrpc "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	"github.com/cfgis/cfgms/pkg/version"
)

// recordingGuardSpawner stands in for the OS one-shot facility that starts
// the guard (systemd-run, a LaunchDaemon, a scheduled task).
type recordingGuardSpawner struct {
	mu           sync.Mutex
	calls        []string
	err          error
	preflightErr error
}

func (s *recordingGuardSpawner) Preflight(string) error { return s.preflightErr }

func (s *recordingGuardSpawner) Spawn(_ context.Context, stewardExe string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, stewardExe)
	return s.err
}

func (s *recordingGuardSpawner) spawned() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// launcherSigner holds one publisher key generated at test time and signs
// launcher and steward-binary messages with it.
type launcherSigner struct {
	store trust.TrustStore
	priv  ed25519.PrivateKey
}

func newLauncherSigner(t *testing.T) launcherSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ts := trust.NewInMemoryTrustStore()
	require.NoError(t, ts.AddPublisher(trust.PublisherIdentity{
		Name: trust.CFGMSPublisherIdentity().Name, PublicKey: []byte(pub), Algorithm: "ed25519",
	}))
	return launcherSigner{store: ts, priv: priv}
}

func (s launcherSigner) signLauncher(t *testing.T, sha, v, platform, arch string) []byte {
	t.Helper()
	msg, err := trust.LauncherMessage(sha, v, platform, arch)
	require.NoError(t, err)
	return ed25519.Sign(s.priv, []byte(msg))
}

func (s launcherSigner) signStewardBinary(t *testing.T, sha, v string) []byte {
	t.Helper()
	msg, err := trust.StewardBinaryMessage(sha, v, runtime.GOOS, runtime.GOARCH)
	require.NoError(t, err)
	return ed25519.Sign(s.priv, []byte(msg))
}

// launcherFixture is a TransportClient wired to a TLS test controller that
// serves the launcher download, with the launcher root and fixed path in a temp
// dir and a running launcher at the fixed path.
type launcherFixture struct {
	c        *TransportClient
	srv      *httptest.Server
	rec      *selfFetchRecorder
	paths    launcherupdate.Paths
	spawner  *recordingGuardSpawner
	oldBytes []byte
	newBytes []byte
}

const placeVersion = "v1.1.0"

func newLauncherFixture(t *testing.T, cfg selfFetchServerConfig, ts trust.TrustStore) launcherFixture {
	t.Helper()
	srv, rec := newRecordingSelfFetchServer(t, cfg)
	t.Cleanup(srv.Close)
	c, _ := selfFetchClient(t, srv, ts)

	dir := t.TempDir()
	f := launcherFixture{
		c: c, srv: srv, rec: rec,
		paths: launcherupdate.Paths{
			Root:         filepath.Join(dir, "root"),
			LauncherPath: filepath.Join(dir, "bin", "cfgms-launcher"),
			LauncherName: "cfgms-steward-launcher",
		},
		spawner:  &recordingGuardSpawner{},
		oldBytes: []byte("running launcher v1.0.0"),
		newBytes: cfg.content,
	}
	// The launcher root and versions/ exist on an installed steward and pass
	// the guard's trusted-directory check.
	trustedLauncherRoot(t, f.paths.Root)
	require.NoError(t, os.MkdirAll(filepath.Dir(f.paths.LauncherPath), 0o755))
	require.NoError(t, os.WriteFile(f.paths.LauncherPath, f.oldBytes, 0o755))
	c.mu.Lock()
	c.launcherUpdatePathsOverride = &f.paths
	c.launcherGuardSpawnerOverride = f.spawner
	c.mu.Unlock()
	t.Setenv(version.EnvLauncherVersion, "v1.0.0")
	// The fixture steward has run past the launcher's startup window, so it
	// places a declared launcher at once; startedAgo makes one that has not.
	f.startedAgo(LauncherPlacementSettle)
	return f
}

// validLauncherFixture serves newBytes signed as a launcher for placeVersion
// on the host's platform and arch.
func validLauncherFixture(t *testing.T) launcherFixture {
	t.Helper()
	s := newLauncherSigner(t)
	content := []byte("candidate launcher v1.1.0")
	sig := s.signLauncher(t, computeSHA256(content), placeVersion, runtime.GOOS, runtime.GOARCH)
	return newLauncherFixture(t, selfFetchServerConfig{content: content, signature: sig}, s.store)
}

// skipIfPlacementUnsupported skips once the placement reached the per-OS move
// into the fixed path on an OS whose mechanism is not built yet.
func skipIfPlacementUnsupported(t *testing.T, err error) {
	t.Helper()
	if errors.Is(err, launcherupdate.ErrUnsupported) {
		t.Skip("launcher move into the fixed path is not built for this OS yet (ADR-013 Amendment 1 point 6 mechanism pending)")
	}
}

// assertNoLauncherChange proves a refused placement left the running launcher,
// the launcher root, the guard and the download dir alone.
func (f launcherFixture) assertNoLauncherChange(t *testing.T) {
	t.Helper()
	got, err := os.ReadFile(f.paths.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.oldBytes, got, "fixed path must still hold the running launcher")
	_, err = os.Stat(f.paths.Dir())
	assert.True(t, errors.Is(err, os.ErrNotExist), "nothing may be written under the launcher root")
	assert.Empty(t, f.spawner.spawned(), "no guard may start")
	f.assertNoDownloadLeft(t)
}

func (f launcherFixture) assertNoDownloadLeft(t *testing.T) {
	t.Helper()
	left, _ := filepath.Glob(filepath.Join(f.c.certStoreDir, "upgrades", "*"))
	assert.Empty(t, left, "the downloaded launcher must not be left behind")
}

func TestPlaceLauncher_PlacesVerifiedLauncherAndStartsGuard(t *testing.T) {
	f := validLauncherFixture(t)

	err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
	skipIfPlacementUnsupported(t, err)
	require.NoError(t, err)

	seen := f.rec.seen()
	require.NotEmpty(t, seen)
	assert.Equal(t, "/api/v1/public/launchers-authenticated/"+placeVersion+"/"+runtime.GOOS+"/"+runtime.GOARCH, seen[0].path,
		"the launcher comes from the steward-authenticated route with the steward's own coordinates")
	assert.Equal(t, "test-tenant", seen[0].tenant)

	staged, err := f.paths.StagedPath(placeVersion)
	require.NoError(t, err)
	stagedBytes, err := os.ReadFile(staged)
	require.NoError(t, err)
	assert.Equal(t, f.newBytes, stagedBytes)
	prevBytes, err := os.ReadFile(f.paths.PreviousPath())
	require.NoError(t, err)
	assert.Equal(t, f.oldBytes, prevBytes)
	fixed, err := os.ReadFile(f.paths.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.newBytes, fixed)

	pending, err := launcherupdate.ReadPending(f.paths)
	require.NoError(t, err)
	require.NotNil(t, pending)
	assert.Equal(t, placeVersion, pending.Version)
	assert.Equal(t, computeSHA256(f.newBytes), pending.SHA256)
	assert.Equal(t, "v1.0.0", pending.PreviousVersion)
	assert.Equal(t, computeSHA256(f.oldBytes), pending.PreviousSHA256)
	assert.False(t, pending.PlacedAt.IsZero())

	exe, err := os.Executable()
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Clean(exe)}, f.spawner.spawned())
	f.assertNoDownloadLeft(t)
}

func TestPlaceLauncher_SignatureRefusals(t *testing.T) {
	content := []byte("candidate launcher v1.1.0")
	sha := computeSHA256(content)
	otherArch := "amd64"
	if runtime.GOARCH == "amd64" {
		otherArch = "arm64"
	}
	cases := []struct {
		name  string
		build func(t *testing.T) (selfFetchServerConfig, trust.TrustStore)
	}{
		{
			name: "steward-binary signature over the same bytes and coordinates",
			build: func(t *testing.T) (selfFetchServerConfig, trust.TrustStore) {
				s := newLauncherSigner(t)
				return selfFetchServerConfig{content: content, signature: s.signStewardBinary(t, sha, placeVersion)}, s.store
			},
		},
		{
			name: "launcher signature by a key the steward does not trust",
			build: func(t *testing.T) (selfFetchServerConfig, trust.TrustStore) {
				trusted, attacker := newLauncherSigner(t), newLauncherSigner(t)
				sig := attacker.signLauncher(t, sha, placeVersion, runtime.GOOS, runtime.GOARCH)
				return selfFetchServerConfig{content: content, signature: sig}, trusted.store
			},
		},
		{
			name: "signature over other bytes than the ones served, header claims the signed hash",
			build: func(t *testing.T) (selfFetchServerConfig, trust.TrustStore) {
				s := newLauncherSigner(t)
				signedSHA := computeSHA256([]byte("the bytes the publisher signed"))
				sig := s.signLauncher(t, signedSHA, placeVersion, runtime.GOOS, runtime.GOARCH)
				return selfFetchServerConfig{content: content, signature: sig, sha256Override: signedSHA}, s.store
			},
		},
		{
			name: "launcher signature for another version",
			build: func(t *testing.T) (selfFetchServerConfig, trust.TrustStore) {
				s := newLauncherSigner(t)
				return selfFetchServerConfig{content: content, signature: s.signLauncher(t, sha, "v1.0.9", runtime.GOOS, runtime.GOARCH)}, s.store
			},
		},
		{
			name: "launcher signature for another arch",
			build: func(t *testing.T) (selfFetchServerConfig, trust.TrustStore) {
				s := newLauncherSigner(t)
				return selfFetchServerConfig{content: content, signature: s.signLauncher(t, sha, placeVersion, runtime.GOOS, otherArch)}, s.store
			},
		},
		{
			name: "publisher header names another publisher",
			build: func(t *testing.T) (selfFetchServerConfig, trust.TrustStore) {
				s := newLauncherSigner(t)
				sig := s.signLauncher(t, sha, placeVersion, runtime.GOOS, runtime.GOARCH)
				return selfFetchServerConfig{content: content, signature: sig, publisher: "attacker"}, s.store
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, ts := tc.build(t)
			f := newLauncherFixture(t, cfg, ts)
			err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
			require.Error(t, err)
			f.assertNoLauncherChange(t)
		})
	}
}

func TestPlaceLauncher_DowngradeRule(t *testing.T) {
	t.Run("refused without authorization", func(t *testing.T) {
		f := validLauncherFixture(t)
		t.Setenv(version.EnvLauncherVersion, "v2.0.0")
		err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
		require.ErrorIs(t, err, launcherupdate.ErrDowngradeRefused)
		f.assertNoLauncherChange(t)
	})
	t.Run("placed with authorization", func(t *testing.T) {
		f := validLauncherFixture(t)
		t.Setenv(version.EnvLauncherVersion, "v2.0.0")
		err := f.c.PlaceLauncher(context.Background(), placeVersion, true)
		skipIfPlacementUnsupported(t, err)
		require.NoError(t, err)
		fixed, err := os.ReadFile(f.paths.LauncherPath)
		require.NoError(t, err)
		assert.Equal(t, f.newBytes, fixed)
		pending, err := launcherupdate.ReadPending(f.paths)
		require.NoError(t, err)
		require.NotNil(t, pending)
		assert.Equal(t, "v2.0.0", pending.PreviousVersion)
		assert.Len(t, f.spawner.spawned(), 1)
	})
}

func TestPlaceLauncher_RefusedWhileAChangeIsPending(t *testing.T) {
	f := validLauncherFixture(t)
	inFlight := launcherupdate.Pending{Version: "v1.0.5", SHA256: computeSHA256(f.oldBytes), PreviousSHA256: computeSHA256(f.oldBytes)}
	require.NoError(t, launcherupdate.WritePending(f.paths, inFlight))

	err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
	require.ErrorIs(t, err, launcherupdate.ErrChangePending)

	fixed, err := os.ReadFile(f.paths.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.oldBytes, fixed)
	assert.NoFileExists(t, f.paths.PreviousPath())
	assert.Empty(t, f.spawner.spawned())
	f.assertNoDownloadLeft(t)
}

func TestPlaceLauncher_SpawnFailureRestoresPreviousLauncher(t *testing.T) {
	f := validLauncherFixture(t)
	f.spawner.err = errors.New("one-shot facility refused")

	err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
	skipIfPlacementUnsupported(t, err)
	require.ErrorIs(t, err, f.spawner.err)

	fixed, err := os.ReadFile(f.paths.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.oldBytes, fixed, "the running launcher is back at the fixed path")
	assert.NoFileExists(t, f.paths.PendingPath())
	f.assertNoDownloadLeft(t)
}

func TestPlaceLauncher_AlreadyCurrentIsNoChange(t *testing.T) {
	f := validLauncherFixture(t)
	require.NoError(t, os.WriteFile(f.paths.LauncherPath, f.newBytes, 0o755))
	t.Setenv(version.EnvLauncherVersion, placeVersion)

	require.NoError(t, f.c.PlaceLauncher(context.Background(), placeVersion, false))
	_, err := os.Stat(f.paths.Dir())
	assert.True(t, errors.Is(err, os.ErrNotExist), "nothing may be written under the launcher root")
	assert.Empty(t, f.spawner.spawned())
	f.assertNoDownloadLeft(t)
}

func TestPlaceLauncher_RefusedBeforeAnyRequest(t *testing.T) {
	t.Run("steward is not launcher-managed", func(t *testing.T) {
		f := validLauncherFixture(t)
		f.c.mu.Lock()
		f.c.launcherManaged = false
		f.c.mu.Unlock()
		err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
		require.ErrorIs(t, err, ErrNotLauncherManaged)
		assert.Empty(t, f.rec.seen(), "no download for a steward without a launcher")
		f.assertNoLauncherChange(t)
	})
	for _, v := range []string{"", "latest", "1.1.0", "v1.1", "../v1.1.0", "v1.1.0/../../x"} {
		t.Run("version "+v, func(t *testing.T) {
			f := validLauncherFixture(t)
			err := f.c.PlaceLauncher(context.Background(), v, true)
			require.ErrorIs(t, err, launcherupdate.ErrInvalidVersion)
			assert.Empty(t, f.rec.seen(), "no request is built from an invalid version")
			f.assertNoLauncherChange(t)
		})
	}
}

func TestPlaceLauncher_NotPublishedUnderAnyTenant(t *testing.T) {
	s := newLauncherSigner(t)
	content := []byte("candidate launcher v1.1.0")
	sig := s.signLauncher(t, computeSHA256(content), placeVersion, runtime.GOOS, runtime.GOARCH)
	f := newLauncherFixture(t, selfFetchServerConfig{
		content: content, signature: sig, okTenants: map[string]bool{"other-tenant": true},
	}, s.store)

	err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
	require.Error(t, err)
	assert.Len(t, f.rec.seen(), 2, "own tenant, then default; there is no anonymous launcher route")
	f.assertNoLauncherChange(t)
}

func TestPlaceLauncher_DownloadFailureRefused(t *testing.T) {
	s := newLauncherSigner(t)
	f := newLauncherFixture(t, selfFetchServerConfig{
		routeStatus: map[string]int{"/api/v1/public/launchers-authenticated": http.StatusForbidden},
	}, s.store)
	err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
	require.Error(t, err)
	f.assertNoLauncherChange(t)
}

func TestEnsureLauncherGuard_NotLauncherManagedDoesNothing(t *testing.T) {
	t.Setenv(version.EnvStewardLauncherManaged, "")
	require.NoError(t, EnsureLauncherGuard(context.Background()))
}

func TestEnsureLauncherGuardAt(t *testing.T) {
	dir := t.TempDir()
	p := launcherupdate.Paths{Root: filepath.Join(dir, "root"), LauncherPath: filepath.Join(dir, "bin", "cfgms-launcher"), LauncherName: "cfgms-steward-launcher"}
	sp := &recordingGuardSpawner{}
	trustedLauncherRoot(t, p.Root)

	require.NoError(t, ensureLauncherGuardAt(context.Background(), p, sp))
	assert.Empty(t, sp.spawned(), "no pending change, no guard")

	require.NoError(t, launcherupdate.WritePending(p, launcherupdate.Pending{Version: placeVersion}))
	// A pending change always has launchers/previous/ beside it.
	trustedLauncherDirs(t, filepath.Dir(p.PreviousPath()))
	require.NoError(t, ensureLauncherGuardAt(context.Background(), p, sp))
	exe, err := os.Executable()
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Clean(exe)}, sp.spawned())
}

func TestPlaceLauncher_NoGuardMechanismRefusedBeforeDownload(t *testing.T) {
	f := validLauncherFixture(t)
	f.spawner.preflightErr = launcherupdate.ErrUnsupported

	err := f.c.PlaceLauncher(context.Background(), placeVersion, false)
	require.ErrorIs(t, err, launcherupdate.ErrUnsupported)
	assert.Empty(t, f.rec.seen(), "nothing is downloaded when no guard can run")
	f.assertNoLauncherChange(t)
}

// TestNewTransportClient_LauncherUpdateOverrides: the launcher paths and guard
// spawner a TransportConfig names replace the production ones; left unset, the
// production ones are used.
func TestNewTransportClient_LauncherUpdateOverrides(t *testing.T) {
	paths := launcherupdate.Paths{Root: t.TempDir(), LauncherPath: filepath.Join(t.TempDir(), "cfgms-launcher")}
	spawner := &recordingGuardSpawner{}
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL:        "localhost:4433",
		LauncherUpdatePaths:  &paths,
		LauncherGuardSpawner: spawner,
		Logger:               newTestLogger(t),
	})
	require.NoError(t, err)
	gotPaths, gotSpawner := c.launcherUpdateMechanism()
	assert.Equal(t, paths, gotPaths)
	assert.Same(t, spawner, gotSpawner)

	c, err = NewTransportClient(&TransportConfig{ControllerURL: "localhost:4433", Logger: newTestLogger(t)})
	require.NoError(t, err)
	gotPaths, _ = c.launcherUpdateMechanism()
	assert.Equal(t, launcherupdate.DefaultPaths(), gotPaths)
}

// A client uses the data plane provider its TransportConfig names. Left unset, it
// gets one that it shares with no other client and not with the process registry.
func TestNewTransportClient_DataPlaneProviderIsItsOwn(t *testing.T) {
	newClient := func(configured dataplaneInterfaces.DataPlaneProvider) *TransportClient {
		c, err := NewTransportClient(&TransportConfig{
			ControllerURL:     "localhost:4433",
			DataPlaneProvider: configured,
			Logger:            newTestLogger(t),
		})
		require.NoError(t, err)
		return c
	}
	own := dpgrpc.New()
	assert.Same(t, own, newClient(own).dataPlane)

	a, b := newClient(nil), newClient(nil)
	assert.NotSame(t, a.dataPlane, b.dataPlane)
	assert.NotSame(t, dataplaneInterfaces.GetProvider("grpc"), a.dataPlane)
}
