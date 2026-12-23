// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api_test

// TestLauncherRolloutFlow_DeclarationReachesPlacement runs a launcher rollout from the
// controller's declaration to the steward's placement (ADR-013 Amendment 1, points 4
// and 5) with no stand-in on either side: a whole controller (features/controller/server)
// with durable flatfile and SQLite storage and real certificates, and a steward
// TransportClient registered over HTTPS and connected over the gRPC-over-QUIC transport
// with mTLS. The launcher is published, approved and declared through the controller's
// real routes (the driver in export_test.go); the declaration reaches the steward as a
// sync_config delivery, the steward fetches the launcher from the real
// launchers-authenticated route with its client certificate, verifies the publisher
// signature and places it.
//
// Where it lives: package api_test, so that it can build the controller from
// features/controller/server (which imports package api) and still drive the launcher
// routes with the in-package test principals (export_test.go). It runs in the
// features/controller/api test binary (test-framework-api-sharded on Linux,
// test-go-group-windows-api on Windows); the controller does not ship for macOS and this
// package is not in the macOS unit legs (the macOS live launcher guard job runs only
// TestLiveStewardLauncherRollout from it).
//
// Steward seams (the only parts that are not production): the launcher root and fixed
// path are temp dirs, the guard spawner records the start instead of registering an OS
// guard (the real per-OS guard is covered in features/steward/launcherupdate), and the
// steward trusts the test publisher key the controller verified the publish with
// (TransportConfig.UpgradePublisherTrustStore) instead of the key built into it. The
// steward also gets its own gRPC data plane provider instance
// (TransportConfig.DataPlaneProvider): the process-wide registered one is the
// controller's here, while a steward process has its own.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	controllerConfig "github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/initialization"
	"github.com/cfgis/cfgms/features/controller/server"
	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	stewardregistration "github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/features/tenant"
	dpgrpc "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	"github.com/cfgis/cfgms/pkg/registration"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/version"
)

const (
	flowRunningLauncher    = "v1.0.0"
	flowDeclaredLauncher   = "v1.5.0"
	flowUnapprovedLauncher = "v1.6.0"
)

// flowPlacementFailed is the steward's warning for a launcher placement that failed.
const flowPlacementFailed = "Launcher convergence: placement failed; retrying on the next convergence tick"

// flowController is a running controller and its addresses.
type flowController struct {
	ctrl *server.Server
	// base is the HTTPS API base; its host is the transport host, which the steward
	// pins its launcher download to.
	base string
}

// flowAnyHTTPPort is the HTTPS listen address of a flow controller whose API port
// the operating system picks.
const flowAnyHTTPPort = "127.0.0.1:0"

// startFlowController starts a controller the way controller --init and the service do,
// with auto-approved registration and the transport on a loopback port, logging
// nowhere.
func startFlowController(t *testing.T) *flowController {
	t.Helper()
	return startFlowControllerLogged(t, logging.NewNoopLogger(), flowAnyHTTPPort)
}

// startFlowControllerLogged is startFlowController with the controller logging to
// logger and its HTTPS API listening on httpAddr (a loopback host:port). With a
// concrete port the controller's external URL carries it: the controller builds
// the steward binary download URL of a steward upgrade from its external URL,
// and the steward downloads from exactly that URL.
//
//duplication:justified cmd/cfg/cmd/approved_key_journey_linux_test.go -- startJourneyController is a _test.go helper of another package, which cannot be imported; this one adds the transport and registration settings a connected steward needs
func startFlowControllerLogged(t *testing.T, logger logging.Logger, httpAddr string) *flowController {
	t.Helper()
	externalURL := "https://127.0.0.1"
	if _, port, err := net.SplitHostPort(httpAddr); err == nil && port != "0" {
		externalURL = "https://" + httpAddr
	}
	testutil.SetupSecretsEnvForTest(t)
	// On Windows the controller keeps its CA, certificates and admin bundle inside
	// the fixed base directory %ProgramData%\cfgms and refuses any other location
	// (initialization.AdoptControllerDataTree), so the base directory is moved under
	// a temp dir, as TestBootstrapBundle_BoundCertAuthenticatesAfterRestart does.
	t.Setenv("ProgramData", t.TempDir())
	root := initialization.ControllerBaseDir()
	require.NoError(t, os.MkdirAll(root, 0o700))
	certPath := filepath.Join(root, "certs")
	require.NoError(t, os.MkdirAll(certPath, 0o700))
	cfg := &controllerConfig.Config{
		ListenAddr:      httpAddr,
		ExternalURL:     externalURL,
		CertPath:        certPath,
		DataDir:         filepath.Join(root, "data"),
		AdminBundlePath: filepath.Join(root, "admin.bundle.yaml"),
		Storage: &controllerConfig.StorageConfig{
			Provider:     "flatfile",
			FlatfileRoot: filepath.Join(root, "storage"),
			SQLitePath:   filepath.Join(root, "storage", "cfgms.db"),
		},
		Certificate: &controllerConfig.CertificateConfig{
			EnableCertManagement:   true,
			CAPath:                 filepath.Join(certPath, "ca"),
			RenewalThresholdDays:   1,
			ServerCertValidityDays: 1,
			ClientCertValidityDays: 1,
			Server: &controllerConfig.ServerCertificateConfig{
				CommonName:   "localhost",
				DNSNames:     []string{"localhost"},
				IPAddresses:  []string{"127.0.0.1"},
				Organization: "Test Organization",
			},
		},
		Transport: &controllerConfig.TransportConfig{
			ListenAddr:     freeLoopbackUDPAddr(t),
			UseCertManager: true,
			MaxConnections: 10,
		},
		Registration: &controllerConfig.RegistrationConfig{Workflow: "auto-approve"},
	}
	metrics, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = metrics.Close() })
	cfg.MetricsListenAddr = metrics.Addr().String()

	_, err = initialization.Run(cfg, logger)
	require.NoError(t, err, "controller --init")
	ctrl, err := server.New(cfg, logger)
	require.NoError(t, err, "controller server.New")
	ctrl.GetAPIServer().SetMetricsListener(metrics)
	started := make(chan error, 1)
	go func() { started <- ctrl.Start() }()
	select {
	case err := <-started:
		require.NoError(t, err, "controller Start")
	case <-time.After(30 * time.Second):
		t.Fatal("controller Start did not return within 30s")
	}
	t.Cleanup(func() { _ = ctrl.Stop() })

	_, httpPort, err := net.SplitHostPort(ctrl.GetHTTPListenAddr())
	require.NoError(t, err)
	return &flowController{ctrl: ctrl, base: "https://127.0.0.1:" + httpPort}
}

// freeLoopbackUDPAddr reserves a loopback UDP port for the QUIC transport. The
// transport address is advertised to the steward at registration, so it must be a
// concrete port.
func freeLoopbackUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := pc.LocalAddr().String()
	require.NoError(t, pc.Close())
	return addr
}

// createTenant creates tenantID as a top-level tenant.
func (c *flowController) createTenant(t *testing.T, tenantID string) {
	t.Helper()
	_, err := c.ctrl.GetTenantManager().CreateTenant(context.Background(), &tenant.TenantRequest{ID: tenantID, Name: tenantID})
	require.NoError(t, err, "create tenant")
}

// createRegistrationToken creates a registration token for tenantID and group, for
// this controller's HTTPS base, and stores it in the controller's token store.
func (c *flowController) createRegistrationToken(ctx context.Context, t *testing.T, tenantID, group string) *registration.Token {
	t.Helper()
	tok, err := registration.CreateToken(&registration.TokenCreateRequest{
		TenantID:      tenantID,
		ControllerURL: c.base,
		Group:         group,
	})
	require.NoError(t, err)
	require.NoError(t, c.ctrl.GetRegistrationTokenStore().SaveToken(ctx, tok))
	return tok
}

// caPEM returns the controller's CA certificate (PEM), the one a steward pins.
func (c *flowController) caPEM(t *testing.T) []byte {
	t.Helper()
	pem, err := c.ctrl.GetCertificateManager().GetCACertificate()
	require.NoError(t, err)
	return pem
}

// registerFlowSteward registers a steward in tenantID over HTTPS with the steward's own
// registration client: a fresh device identity and a locally generated mTLS key.
func (c *flowController) registerFlowSteward(t *testing.T, tenantID string) *stewardregistration.RegistrationResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	tok := c.createRegistrationToken(ctx, t, tenantID, "launcher-flow")
	regClient, err := stewardregistration.NewHTTPClient(&stewardregistration.HTTPConfig{
		ControllerURL: c.base,
		CAPEM:         string(c.caPEM(t)),
		Logger:        logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	identPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	deviceID := sha256.Sum256(identPub)
	reg, pending, err := regClient.Register(ctx, stewardregistration.RegistrationRequest{
		Token:          tok.Token,
		DeviceID:       hex.EncodeToString(deviceID[:]),
		IdentityKeyPub: base64.StdEncoding.EncodeToString(identPub),
	})
	require.NoError(t, err, "steward registration")
	require.Nil(t, pending, "auto-approve admits the steward at once")
	require.Equal(t, tenantID, reg.TenantID)
	return reg
}

// flowSpawner records the guard starts the steward requests.
type flowSpawner struct {
	mu    sync.Mutex
	calls []string
}

func (s *flowSpawner) Preflight(string) error { return nil }

func (s *flowSpawner) Spawn(_ context.Context, stewardExe string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, stewardExe)
	return nil
}

func (s *flowSpawner) spawned() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// flowSteward is a launcher-managed steward: a running launcher at the fixed path, the
// launcher root and its guard spawner.
type flowSteward struct {
	client     *client.TransportClient
	id         string
	paths      launcherupdate.Paths
	spawner    *flowSpawner
	runningSHA string
	// log is the steward's log; the test reads which config pulls it made.
	log *logging.CapturingLogger
	// stateDir is the steward's cert store dir; downloads land under upgrades/.
	stateDir string
}

// connectFlowSteward builds the steward's TransportClient from its registration the way
// cmd/steward does, as a launcher-managed steward running launcher flowRunningLauncher,
// and connects it.
func connectFlowSteward(t *testing.T, base string, reg *stewardregistration.RegistrationResponse, publisher trust.TrustStore) *flowSteward {
	t.Helper()
	return connectFlowStewardVia(t, base, reg.TransportAddress, reg, publisher)
}

// connectFlowStewardVia is connectFlowSteward with the steward dialling the
// controller's transport at transportAddr instead of the address its registration
// returned.
func connectFlowStewardVia(t *testing.T, base, transportAddr string, reg *stewardregistration.RegistrationResponse, publisher trust.TrustStore) *flowSteward {
	t.Helper()
	t.Setenv(version.EnvStewardLauncherManaged, "1")
	t.Setenv(version.EnvLauncherVersion, flowRunningLauncher)

	dir := t.TempDir()
	s := &flowSteward{
		id: reg.StewardID,
		paths: launcherupdate.Paths{
			Root:         filepath.Join(dir, "root"),
			LauncherPath: filepath.Join(dir, "bin", "cfgms-launcher"),
			LauncherName: "cfgms-steward-launcher",
		},
		spawner:  &flowSpawner{},
		log:      logging.NewCapturingLogger(),
		stateDir: t.TempDir(),
	}
	// The launcher root and versions/ exist on an installed steward and pass the
	// guard's trusted-directory check; the fixed path holds the running launcher.
	trustedFlowLauncherRoot(t, s.paths.Root)
	running := []byte("running launcher " + flowRunningLauncher)
	require.NoError(t, os.MkdirAll(filepath.Dir(s.paths.LauncherPath), 0o755))
	require.NoError(t, os.WriteFile(s.paths.LauncherPath, running, 0o755)) //nolint:gosec // test: the fixed path holds an executable
	s.runningSHA = sha256Hex(running)

	// The mTLS identity the registration returned, as the steward keeps it on disk.
	tlsDir := t.TempDir()
	for name, pem := range map[string]string{"ca.crt": reg.CACert, "client.crt": reg.ClientCert, "client.key": reg.ClientKeyPEM} {
		require.NoError(t, os.WriteFile(filepath.Join(tlsDir, name), []byte(pem), 0o600))
	}

	dataPlane := dpgrpc.New()
	c, err := client.NewTransportClient(&client.TransportConfig{
		ControllerURL:              transportAddr,
		ControllerHTTPSBaseURL:     base,
		TLSCertPath:                tlsDir,
		CACertPEM:                  reg.CACert,
		ClientCertPEM:              reg.ClientCert,
		ServerCertPEM:              reg.ServerCert,
		SigningCertPEM:             reg.SigningCert,
		CertStoreDir:               s.stateDir,
		UpgradePublisherTrustStore: publisher,
		LauncherUpdatePaths:        &s.paths,
		LauncherGuardSpawner:       s.spawner,
		// The controller in this process holds the registered gRPC data plane
		// provider; the steward has its own, as a steward process does.
		DataPlaneProvider: dataPlane,
		// Bounds the first dial; the controller is already up.
		InitialConnectTimeout: 30 * time.Second,
		Logger:                s.log,
	})
	require.NoError(t, err, "steward NewTransportClient")
	c.SetStewardID(reg.StewardID)
	c.SetTenantID(reg.TenantID)

	// Connect's context is the steward's run context: the control stream lives on it.
	runCtx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	require.NoError(t, c.Connect(runCtx), "steward Connect")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = c.Disconnect(ctx)
		_ = dataPlane.Stop(ctx)
	})
	require.NoError(t, c.InitializeConfigExecutor(reg.TenantID), "steward InitializeConfigExecutor")
	s.client = c

	// Connect pulls the steward's config once. Wait for that pull to end, so the
	// only later pull is the one a sync_config delivery triggers.
	s.waitFor(t, "the on-connect config pull", func() bool {
		_, synced := s.log.FindInfo("Configuration sync completed")
		_, none := s.log.FindInfo("No configuration assigned to this steward yet")
		return synced || none
	})
	return s
}

// waitFor polls cond, bounded, until it holds.
func (s *flowSteward) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	s.waitForWithin(t, 30*time.Second, what, cond)
}

// waitPlacement is waitFor for a launcher placement: the steward places a
// declared launcher only once its process has run client.LauncherPlacementSettle,
// and this test's steward runs in the test binary's process, which may have
// started less than that ago.
func (s *flowSteward) waitPlacement(t *testing.T, what string, cond func() bool) {
	t.Helper()
	s.waitForWithin(t, client.LauncherPlacementSettle+30*time.Second, what, cond)
}

// waitForWithin polls cond until it holds, for at most limit.
func (s *flowSteward) waitForWithin(t *testing.T, limit time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen within %s", what, limit)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test: path is under t.TempDir()
	require.NoError(t, err)
	return sha256Hex(b)
}

// assertNothingPlaced proves the steward placed no launcher: the fixed path holds the
// running launcher, nothing is under <root>/launchers and no guard was started.
func (s *flowSteward) assertNothingPlaced(t *testing.T) {
	t.Helper()
	assert.Equal(t, s.runningSHA, fileSHA256(t, s.paths.LauncherPath), "the fixed path still holds the running launcher")
	_, err := os.Stat(s.paths.Dir())
	assert.True(t, errors.Is(err, os.ErrNotExist), "nothing may be written under the launcher root")
	assert.Empty(t, s.spawner.spawned(), "no guard may start")
	left, err := filepath.Glob(filepath.Join(s.stateDir, "upgrades", "*"))
	require.NoError(t, err)
	assert.Empty(t, left, "no downloaded launcher may be left behind")
}

func TestLauncherRolloutFlow_DeclarationReachesPlacement(t *testing.T) {
	ctrl := startFlowController(t)
	ctrl.createTenant(t, controllerapi.LauncherFlowTenant)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	steward := connectFlowSteward(t, ctrl.base, ctrl.registerFlowSteward(t, controllerapi.LauncherFlowTenant), driver.PublisherTrustStore())
	// A second steward trusts another publisher key than the one the launcher is
	// published with.
	distrusting := connectFlowSteward(t, ctrl.base, ctrl.registerFlowSteward(t, controllerapi.LauncherFlowTenant), otherPublisher(t))
	platform, arch := runtime.GOOS, runtime.GOARCH

	// A launcher that is published but not approved cannot be declared: the
	// controller refuses and the steward places nothing.
	unapproved := []byte("cfgms launcher " + flowUnapprovedLauncher)
	rec := driver.PublishLauncher(flowUnapprovedLauncher, platform, arch, unapproved)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = driver.StartLauncherRollout(steward.id, flowUnapprovedLauncher)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NOT_APPROVED")
	assert.Empty(t, driver.ConfigUpdateDeliveries(steward.id), "a refused declaration delivers nothing")
	steward.assertNothingPlaced(t)

	// Publish, approve and declare a launcher for this steward.
	content := []byte("cfgms launcher " + flowDeclaredLauncher)
	want := sha256Hex(content)
	rec = driver.PublishLauncher(flowDeclaredLauncher, platform, arch, content)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = driver.ApproveLauncher(flowDeclaredLauncher, platform, arch, content)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	// The on-connect config pull has ended and nothing is declared yet: nothing
	// is placed until the declaration.
	steward.assertNothingPlaced(t)
	rec = driver.StartLauncherRollout(steward.id, flowDeclaredLauncher)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	steward.waitPlacement(t, "the placement of the declared launcher", func() bool { return len(steward.spawner.spawned()) > 0 })
	steward.assertDeliveredBySyncConfig(t, driver)

	staged, err := steward.paths.StagedPath(flowDeclaredLauncher)
	require.NoError(t, err)
	assert.Equal(t, want, fileSHA256(t, staged), "launchers/%s/ holds the published launcher", flowDeclaredLauncher)
	assert.Equal(t, want, fileSHA256(t, steward.paths.LauncherPath), "the fixed path holds the published launcher")
	assert.Equal(t, steward.runningSHA, fileSHA256(t, steward.paths.PreviousPath()), "launchers/previous/ keeps the running launcher")

	pending, err := launcherupdate.ReadPending(steward.paths)
	require.NoError(t, err)
	require.NotNil(t, pending, "the placement leaves the change pending for its guard")
	assert.Equal(t, flowDeclaredLauncher, pending.Version)
	assert.Equal(t, want, pending.SHA256)
	assert.Equal(t, flowRunningLauncher, pending.PreviousVersion)

	exe, err := os.Executable()
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Clean(exe)}, steward.spawner.spawned(), "one guard start, from the steward binary")

	// The refused version left nothing behind.
	refusedDir, err := steward.paths.VersionDir(flowUnapprovedLauncher)
	require.NoError(t, err)
	_, err = os.Stat(refusedDir)
	assert.True(t, errors.Is(err, os.ErrNotExist), "the unapproved launcher is never staged")

	// The steward verifies the publisher signature itself: the steward that trusts
	// another key receives the same declaration, downloads the launcher, refuses
	// its signature and places nothing.
	rec = driver.StartLauncherRollout(distrusting.id, flowDeclaredLauncher)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	distrusting.waitPlacement(t, "the refused placement", func() bool {
		_, ok := distrusting.log.FindWarn(flowPlacementFailed)
		return ok
	})
	distrusting.assertDeliveredBySyncConfig(t, driver)
	refusal, _ := distrusting.log.FindWarn(flowPlacementFailed)
	t.Logf("refused placement: %v", refusal["error"])
	assert.Contains(t, refusal["error"], "launcher signature", "the placement is refused for its signature")
	assert.Equal(t, flowDeclaredLauncher, refusal["desired_launcher_version"])
	distrusting.assertNothingPlaced(t)
}

// otherPublisher is a trust store holding a fresh key under the CFGMS publisher
// name: not the key the driver signs launchers with.
func otherPublisher(t *testing.T) trust.TrustStore {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ts := trust.NewInMemoryTrustStore()
	require.NoError(t, ts.AddPublisher(trust.PublisherIdentity{
		Name: trust.CFGMSPublisherIdentity().Name, PublicKey: []byte(pub), Algorithm: "ed25519",
	}))
	return ts
}

// assertDeliveredBySyncConfig proves the steward's one declaration reached it as a
// sync_config delivery: the controller holds one delivered record, and the steward
// pulled its config for that command.
func (s *flowSteward) assertDeliveredBySyncConfig(t *testing.T, driver *controllerapi.LauncherRolloutDriver) {
	t.Helper()
	deliveries := driver.ConfigUpdateDeliveries(s.id)
	require.Len(t, deliveries, 1)
	assert.Contains(t, []business.DeliveryStatus{business.DeliveryStatusDelivered, business.DeliveryStatusAcknowledged},
		deliveries[0].DeliveryStatus, "the sync_config was delivered")
	received, ok := s.log.FindInfo("Received sync_config command")
	require.True(t, ok, "the steward received the sync_config")
	assert.Equal(t, deliveries[0].ID, received["command_id"])
}
