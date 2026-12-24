// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package transport

// Tests of the question a scheduled convergence run asks the controller: is the
// configuration it would serve this steward the one the steward holds? Each runs a
// whole controller and a connected steward in this process, over the real transport
// with mTLS. Configuration changes are written straight to the controller's config
// store, so the controller sends no command and only the scheduled run can find them.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardregistration "github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/features/tenant"
	pkgconfig "github.com/cfgis/cfgms/pkg/config"
	dpgrpc "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtestutil "github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/test/integration/testutil"
)

const (
	scheduledTenant = "acme-corp"

	// scheduledInterval is the converge_interval of the delivered configuration.
	scheduledInterval = "1s"
	scheduledDeadline = 60 * time.Second

	// Command IDs a config pull is logged with.
	onConnectPull = "on-connect"
	scheduledPull = "scheduled-convergence"
)

// Info messages of the steward these tests read.
const (
	logConnecting     = "Connecting to controller via gRPC transport"
	logReconnecting   = "reconnecting to controller"
	logReconnected    = "reconnected to controller"
	logSyncCommand    = "Received sync_config command"
	logNoConfig       = "No configuration assigned to this steward yet"
	logConfigReceived = "Configuration received"
	// logSyncCompleted ends the application of a pulled configuration, the only
	// path that restarts the module monitors; it carries the pull's command_id.
	logSyncCompleted = "Configuration sync completed"
	logRunStarted    = "Scheduled convergence triggered"
	logUnchanged     = "The controller has no newer configuration"
	logHeldApplied   = "Running convergence against last-received cfg"
)

// stewardLog is a CapturingLogger whose Info record can be read in order while the
// steward is still logging.
type stewardLog struct {
	*logging.CapturingLogger
	mu sync.Mutex
}

func (l *stewardLog) Info(msg string, kv ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.CapturingLogger.Info(msg, kv...)
}

func (l *stewardLog) InfoCtx(_ context.Context, msg string, kv ...interface{}) { l.Info(msg, kv...) }

// messages returns the Info messages logged so far, oldest first.
func (l *stewardLog) messages() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.InfoMessages)
}

// values returns field of every Info entry with message msg, oldest first.
func (l *stewardLog) values(msg, field string) []interface{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	var found []interface{}
	for i, m := range l.InfoMessages {
		if m == msg {
			found = append(found, l.InfoEntries[i][field])
		}
	}
	return found
}

// endedRuns returns the messages of each scheduled run that ended: those from its
// start to the start of the next run.
func (l *stewardLog) endedRuns() [][]string {
	var runs [][]string
	start := -1
	messages := l.messages()
	for i, m := range messages {
		if m != logRunStarted {
			continue
		}
		if start >= 0 {
			runs = append(runs, messages[start:i])
		}
		start = i
	}
	return runs
}

func count(messages []string, msg string) int {
	n := 0
	for _, m := range messages {
		if m == msg {
			n++
		}
	}
	return n
}

// scheduledFlow is a running controller, the config store it serves from, and one
// steward registered in scheduledTenant.
type scheduledFlow struct {
	env       *testutil.TestEnv
	store     cfgconfig.ConfigStore
	identity  *stewardregistration.RegistrationResponse
	client    *client.TransportClient
	dataPlane *dpgrpc.Provider
	log       *stewardLog
}

func startScheduledFlow(t *testing.T) *scheduledFlow {
	t.Helper()
	pkgtestutil.SetupSecretsEnvForTest(t)
	env := testutil.NewTestEnvWithTimeout(t, 5*time.Minute)
	t.Cleanup(env.Cleanup)
	// What registration.workflow auto-approve wires; the default workflow holds an unknown address.
	env.Controller.GetAPIServer().SetApprovalHook(&controllerapi.AlwaysApproveHook{})
	require.NoError(t, env.Controller.Start(), "controller Start")
	t.Cleanup(env.Stop)

	_, err := env.Controller.GetTenantManager().CreateTenant(context.Background(),
		&tenant.TenantRequest{ID: scheduledTenant, Name: scheduledTenant})
	require.NoError(t, err, "create tenant")
	return &scheduledFlow{
		env:       env,
		store:     env.Controller.GetConfigStore(),
		identity:  registerScheduledSteward(t, env),
		dataPlane: dpgrpc.New(),
		log:       &stewardLog{CapturingLogger: logging.NewCapturingLogger()},
	}
}

// registerScheduledSteward registers a steward in scheduledTenant with the steward's
// own registration client, which leaves the durable fleet record a connect requires.
func registerScheduledSteward(t *testing.T, env *testutil.TestEnv) *stewardregistration.RegistrationResponse {
	t.Helper()
	ctx := context.Background()
	controllerURL := "https://" + env.Controller.GetHTTPListenAddr()
	token, err := registration.CreateToken(&registration.TokenCreateRequest{TenantID: scheduledTenant, ControllerURL: controllerURL})
	require.NoError(t, err)
	require.NoError(t, env.Controller.GetRegistrationTokenStore().SaveToken(ctx, token))
	ca, err := env.GetCertificateManager().GetCACertificate()
	require.NoError(t, err)

	registrar, err := stewardregistration.NewHTTPClient(&stewardregistration.HTTPConfig{
		ControllerURL: controllerURL, CAPEM: string(ca), Logger: logging.NewNoopLogger(),
	})
	require.NoError(t, err)
	deviceID, identityKey, err := generateTestDeviceIdentity()
	require.NoError(t, err)
	identity, pending, err := registrar.Register(ctx, stewardregistration.RegistrationRequest{
		Token: token.Token, DeviceID: deviceID, IdentityKeyPub: identityKey,
	})
	require.NoError(t, err, "steward registration")
	require.Nil(t, pending, "the registration is approved at once")
	return identity
}

// identityDir writes the steward's mTLS identity and the certificates it trusts to a
// directory, as an installed steward keeps them.
func (f *scheduledFlow) identityDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, pem string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(pem), 0o600))
	}
	write("ca.crt", f.identity.CACert)
	write("signing.crt", f.identity.SigningCert)
	write("client.crt", f.identity.ClientCert)
	write("client.key", f.identity.ClientKeyPEM)
	return dir
}

// connect connects the steward and waits until its one on-connect pull ended.
func (f *scheduledFlow) connect(t *testing.T) {
	t.Helper()
	c, err := client.NewTransportClient(&client.TransportConfig{
		ControllerURL: f.env.Controller.GetTransportListenAddr(),
		TLSCertPath:   f.identityDir(t),
		CACertPEM:     f.identity.CACert,
		CertStoreDir:  t.TempDir(),
		// The registered provider is the controller's in this process.
		DataPlaneProvider:     f.dataPlane,
		InitialConnectTimeout: scheduledDeadline,
		Logger:                f.log,
	})
	require.NoError(t, err)
	f.client = c
	c.SetStewardID(f.identity.StewardID)
	// With the tenant known, Connect creates the config executor before its pull.
	c.SetTenantID(scheduledTenant)

	// The control stream lives on Connect's context.
	runCtx, stop := context.WithCancel(context.Background())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		assert.NoError(t, c.Disconnect(ctx), "steward Disconnect")
		assert.NoError(t, f.dataPlane.Stop(ctx), "steward data plane Stop")
		stop()
	})
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("steward log: %q\nwarnings: %q %v", f.log.messages(), f.log.WarnMessages, f.log.WarnEntries)
		}
	})
	require.NoError(t, c.Connect(runCtx), "steward Connect")
	f.waitFor(t, "the on-connect pull to end", func() bool {
		messages := f.log.messages()
		return slices.Contains(messages, logSyncCompleted) || slices.Contains(messages, logNoConfig)
	})
}

// startLoop starts the steward's own scheduled loop.
func (f *scheduledFlow) startLoop(t *testing.T) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	f.client.StartConvergenceLoop(ctx)
}

func (f *scheduledFlow) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, scheduledDeadline, 20*time.Millisecond, "waiting for %s", what)
}

// write stores cfg under key straight in the controller's config store and returns
// the version stored.
func (f *scheduledFlow) write(t *testing.T, key *cfgconfig.ConfigKey, cfg stewardtypes.StewardConfig) int64 {
	t.Helper()
	data, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, f.store.StoreConfig(context.Background(),
		&cfgconfig.ConfigEntry{Key: key, Data: data, Format: cfgconfig.ConfigFormatYAML}))
	return f.version(t, key)
}

func (f *scheduledFlow) version(t *testing.T, key *cfgconfig.ConfigKey) int64 {
	t.Helper()
	entry, err := f.store.GetConfig(context.Background(), key)
	require.NoError(t, err)
	return entry.Version
}

// assertAppliedOnNextRun waits until path holds want and proves that the first
// scheduled run after the store write made it so, over the first connection and
// without a command. written is the number of messages logged when the write returned.
func (f *scheduledFlow) assertAppliedOnNextRun(t *testing.T, written int, path, want string) {
	t.Helper()
	f.waitFor(t, "a scheduled run to apply the new configuration", func() bool {
		return fileHolds(path, want) && len(f.log.values(logSyncCompleted, "command_id")) > 1
	})
	assert.Equal(t, []interface{}{onConnectPull, scheduledPull}, f.log.values(logSyncCompleted, "command_id"))

	messages := f.log.messages()
	pull := slices.Index(messages, logSyncCompleted) + 1
	applied := pull + slices.Index(messages[pull:], logSyncCompleted)
	// No run starts in between when one already under way at the write asked after it.
	runs := count(messages[min(written, applied):applied], logRunStarted)
	assert.LessOrEqual(t, runs, 1, "the change waits for no second run")
	f.assertUndisturbed(t)
}

// assertUndisturbed proves the controller sent the steward no sync_config and the
// steward never opened a second connection.
func (f *scheduledFlow) assertUndisturbed(t *testing.T) {
	t.Helper()
	messages := f.log.messages()
	assert.Zero(t, count(messages, logSyncCommand), "no sync_config was sent")
	assert.Equal(t, 1, count(messages, logConnecting), "the steward connected once")
	assert.Zero(t, count(messages, logReconnecting), "the steward did not reconnect")
}

// received returns the configurations and the bytes the steward's data plane received.
func (f *scheduledFlow) received(t *testing.T) (configs, bytes int64) {
	t.Helper()
	stats, err := f.dataPlane.GetStats(context.Background())
	require.NoError(t, err)
	return stats.ConfigTransfers.Received, stats.BytesReceived
}

// dropControlConnection ends the steward's control connection at the controller and
// waits until the steward is connected again.
func (f *scheduledFlow) dropControlConnection(t *testing.T) {
	t.Helper()
	conns := f.env.Controller.GetAPIServer().Registry()
	dropped, ok := conns.Get(f.identity.StewardID)
	require.True(t, ok, "the steward is connected")
	back := count(f.log.messages(), logReconnected) + 1
	dropped.Evict(status.Error(codes.Unavailable, "connection dropped by the test"))
	f.waitFor(t, "the control connection to come back", func() bool {
		conn, ok := conns.Get(f.identity.StewardID)
		return ok && conn != dropped && count(f.log.messages(), logReconnected) == back
	})
}

func (f *scheduledFlow) deviceKey() *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: scheduledTenant, Namespace: "stewards", Name: f.identity.StewardID}
}

func tenantKey(t *testing.T) *cfgconfig.ConfigKey {
	t.Helper()
	key, ok := pkgconfig.TenantLevelConfigKey(pkgconfig.TenantLevelForDepth(0), scheduledTenant)
	require.True(t, ok)
	return key
}

// deviceDocument is the steward's own configuration document.
func (f *scheduledFlow) deviceDocument(resources ...stewardtypes.ResourceConfig) stewardtypes.StewardConfig {
	return stewardtypes.StewardConfig{
		Steward:   stewardtypes.StewardSettings{ID: f.identity.StewardID, ConvergeInterval: scheduledInterval},
		Resources: resources,
	}
}

// tenantDocument is the configuration document every steward of the tenant inherits.
func tenantDocument(resources ...stewardtypes.ResourceConfig) stewardtypes.StewardConfig {
	return stewardtypes.StewardConfig{Resources: resources}
}

func fileResource(name, path, content string) stewardtypes.ResourceConfig {
	return stewardtypes.ResourceConfig{
		Name:   name,
		Module: "file",
		Config: map[string]interface{}{
			"path":              filepath.ToSlash(path),
			"content":           content,
			"allowed_base_path": filepath.ToSlash(filepath.Dir(path)),
		},
	}
}

func fileHolds(path, want string) bool {
	b, err := os.ReadFile(path) //nolint:gosec // test: path is under t.TempDir()
	return err == nil && string(b) == want
}

func TestScheduledConfigCheck_DeviceDocumentWrittenToStoreIsApplied(t *testing.T) {
	f := startScheduledFlow(t)
	path := filepath.Join(t.TempDir(), "device.txt")
	f.write(t, f.deviceKey(), f.deviceDocument(fileResource("device-file", path, "first")))
	f.connect(t)
	require.True(t, fileHolds(path, "first"), "the on-connect pull applied the first configuration")
	f.startLoop(t)

	f.write(t, f.deviceKey(), f.deviceDocument(fileResource("device-file", path, "second")))
	f.assertAppliedOnNextRun(t, len(f.log.messages()), path, "second")
}

func TestScheduledConfigCheck_InheritedDocumentWrittenToStoreIsApplied(t *testing.T) {
	f := startScheduledFlow(t)
	dir := t.TempDir()
	devicePath, inheritedPath := filepath.Join(dir, "device.txt"), filepath.Join(dir, "inherited.txt")
	deviceVersion := f.write(t, f.deviceKey(), f.deviceDocument(fileResource("device-file", devicePath, "device")))
	f.write(t, tenantKey(t), tenantDocument(fileResource("inherited-file", inheritedPath, "first")))
	f.connect(t)
	require.True(t, fileHolds(inheritedPath, "first"), "the on-connect pull applied the inherited resource")
	f.startLoop(t)

	f.write(t, tenantKey(t), tenantDocument(fileResource("inherited-file", inheritedPath, "second")))
	f.assertAppliedOnNextRun(t, len(f.log.messages()), inheritedPath, "second")

	assert.Equal(t, deviceVersion, f.version(t, f.deviceKey()), "the device document was not written")
	delivered := f.log.values(logSyncCompleted, "version")
	assert.Equal(t, delivered[0], delivered[1], "both configurations were delivered under the device document's version")
	assert.True(t, fileHolds(devicePath, "device"), "the device's own resource is still applied")
}

func TestScheduledConfigCheck_UnchangedConfigurationIsNotTransferred(t *testing.T) {
	f := startScheduledFlow(t)
	path := filepath.Join(t.TempDir(), "device.txt")
	f.write(t, f.deviceKey(), f.deviceDocument(fileResource("device-file", path, "managed")))
	f.connect(t)
	configs, bytes := f.received(t)
	require.Equal(t, int64(1), configs, "the on-connect pull transferred the configuration")
	f.startLoop(t)

	require.NoError(t, os.WriteFile(path, []byte("drifted"), 0o600))
	f.waitFor(t, "a scheduled run to restore the managed file", func() bool { return fileHolds(path, "managed") })
	f.waitFor(t, "three scheduled runs to end", func() bool { return len(f.log.endedRuns()) >= 3 })

	for i, run := range f.log.endedRuns() {
		assert.Equal(t, 1, count(run, logUnchanged), "run %d is told the configuration is unchanged", i)
		assert.Equal(t, 1, count(run, logHeldApplied), "run %d applies the held copy once", i)
	}
	configsAfter, bytesAfter := f.received(t)
	assert.Equal(t, configs, configsAfter, "no scheduled run received a configuration")
	assert.Equal(t, bytes, bytesAfter, "no scheduled run received configuration bytes")
	assert.Equal(t, 1, count(f.log.messages(), logConfigReceived), "only the on-connect pull received a configuration")
	assert.Equal(t, []interface{}{onConnectPull}, f.log.values(logSyncCompleted, "command_id"),
		"no scheduled run took the path that restarts the module monitors")
	f.assertUndisturbed(t)
}

func TestScheduledConfigCheck_FirstConfigurationIsApplied(t *testing.T) {
	f := startScheduledFlow(t)
	f.connect(t)
	require.Contains(t, f.log.messages(), logNoConfig, "the on-connect pull found no configuration")

	path := filepath.Join(t.TempDir(), "inherited.txt")
	f.write(t, tenantKey(t), tenantDocument(fileResource("inherited-file", path, "first")))
	// The loop calls TriggerConvergence; without a delivered interval it would do so only after 30 minutes.
	require.NoError(t, f.client.TriggerConvergence(context.Background()))

	assert.True(t, fileHolds(path, "first"), "the run applied the tenant's configuration")
	assert.Equal(t, []interface{}{scheduledPull}, f.log.values(logSyncCompleted, "command_id"))
	f.assertUndisturbed(t)
}

// The changed configuration makes every request visible: whoever asks receives it.
func TestScheduledConfigCheck_ReconnectAsksNothingBeforeTheNextRun(t *testing.T) {
	f := startScheduledFlow(t)
	path := filepath.Join(t.TempDir(), "device.txt")
	document := func(content string) stewardtypes.StewardConfig {
		cfg := f.deviceDocument(fileResource("device-file", path, content))
		cfg.Steward.ConvergeInterval = "1h" // the loop runs, and has no tick of its own in this test
		return cfg
	}
	f.write(t, f.deviceKey(), document("first"))
	f.connect(t)
	f.startLoop(t)
	f.write(t, f.deviceKey(), document("second"))

	f.dropControlConnection(t)
	require.Never(t, func() bool {
		messages := f.log.messages()
		return count(messages, logConfigReceived) > 1 || slices.Contains(messages, logRunStarted) || slices.Contains(messages, logUnchanged)
	}, 3*time.Second, 50*time.Millisecond, "the reconnect asked for the configuration")
	assert.True(t, fileHolds(path, "first"), "the held configuration stays in force")

	// What the loop calls on its next tick.
	require.NoError(t, f.client.TriggerConvergence(context.Background()))
	assert.True(t, fileHolds(path, "second"), "the next run applied the changed configuration")
	assert.Equal(t, []interface{}{onConnectPull, scheduledPull}, f.log.values(logSyncCompleted, "command_id"))
	assert.Zero(t, count(f.log.messages(), logSyncCommand), "no sync_config was sent")
}
