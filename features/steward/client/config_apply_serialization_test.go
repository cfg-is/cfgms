// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Config applications are serialized and a stale config sync result is
// discarded.
package client

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/steward/execution"
	dpTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// scriptedPull is one answer of a scriptedConfigSession: a config transfer or
// an error. When release is set the answer is held until it is closed;
// entered is closed when the pull asking for it started.
type scriptedPull struct {
	transfer *dpTypes.ConfigTransfer
	err      error
	entered  chan struct{}
	release  chan struct{}
}

// scriptedConfigSession is a real in-process data-plane session whose config
// pulls answer, in order, the scripted answers; the last one repeats. asked
// holds the content identifier each pull named, empty for a pull without one.
type scriptedConfigSession struct {
	testDataPlaneSession
	mu    sync.Mutex
	pulls []*scriptedPull
	next  int
	asked []string
}

func (s *scriptedConfigSession) ReceiveConfig(ctx context.Context) (*dpTypes.ConfigTransfer, error) {
	return s.ReceiveConfigIfChanged(ctx, "")
}

func (s *scriptedConfigSession) ReceiveConfigIfChanged(ctx context.Context, contentID string) (*dpTypes.ConfigTransfer, error) {
	s.mu.Lock()
	p := s.pulls[min(s.next, len(s.pulls)-1)]
	s.next++
	s.asked = append(s.asked, contentID)
	s.mu.Unlock()
	if p.entered != nil {
		close(p.entered)
	}
	if p.release != nil {
		select {
		case <-p.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return p.transfer, p.err
}

// heldPull returns an answer held until release is closed.
func heldPull(p *scriptedPull) *scriptedPull {
	p.entered, p.release = make(chan struct{}), make(chan struct{})
	return p
}

// noConfigurationPull is the controller's "no configuration" answer, wrapped
// as the gRPC data plane wraps a stream error.
func noConfigurationPull() *scriptedPull {
	return &scriptedPull{err: fmt.Errorf("failed to receive config chunk: %w",
		status.Error(codes.NotFound, "No configuration found for steward"))}
}

// gatedMonitorModule is a real Monitor-capable module whose state always
// differs from the declared one. While armed, the next Get is held until the
// gate is opened (its entered channel is closed when it starts); every Get,
// every Set, every monitor start and every running monitor is counted, and
// written names the resources in the order of their Sets. A new module is armed.
type gatedMonitorModule struct {
	mu       sync.Mutex
	armed    bool
	entered  chan struct{}
	release  chan struct{}
	gets     int
	sets     int
	monitors int
	started  int
	written  []string
}

func newGatedMonitorModule() *gatedMonitorModule {
	m := &gatedMonitorModule{}
	m.arm()
	return m
}

var _ modules.Monitor = (*gatedMonitorModule)(nil)

// arm holds the next Get and returns the channel closed when it starts.
func (m *gatedMonitorModule) arm() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.armed, m.entered, m.release = true, make(chan struct{}), make(chan struct{})
	return m.entered
}

// enteredCh returns the channel closed when the held Get starts.
func (m *gatedMonitorModule) enteredCh() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.entered
}

// open lets the held Get (and every later one) through. Idempotent.
func (m *gatedMonitorModule) open() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.armed = false
	select {
	case <-m.release:
	default:
		close(m.release)
	}
}

func (m *gatedMonitorModule) Get(ctx context.Context, _ string) (modules.ConfigState, error) {
	m.mu.Lock()
	m.gets++
	held := m.armed
	m.armed = false
	entered, release := m.entered, m.release
	m.mu.Unlock()
	if held {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return execution.NewConfigState(map[string]interface{}{"state": "drifted"}), nil
}

func (m *gatedMonitorModule) Set(_ context.Context, resourceID string, _ modules.ConfigState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sets++
	m.written = append(m.written, resourceID)
	return nil
}

func (m *gatedMonitorModule) Monitor(context.Context, string, modules.ConfigState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.monitors++
	m.started++
	return nil
}

// Changes returns a nil channel: the module reports no change, and its
// forwarding goroutine ends when the monitor engine stops.
func (m *gatedMonitorModule) Changes() <-chan modules.ChangeEvent { return nil }

func (m *gatedMonitorModule) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.monitors > 0 {
		m.monitors--
	}
	return nil
}

func (m *gatedMonitorModule) counts() (gets, sets, monitors int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gets, m.sets, m.monitors
}

// gatedResources declares two resources of the gated module.
func gatedResources(t *testing.T) []*controllerpb.ResourceConfig {
	t.Helper()
	return gatedResourcesOf(t, "gated")
}

// gatedResourcesOf declares two resources of the named gated module.
func gatedResourcesOf(t *testing.T, module string) []*controllerpb.ResourceConfig {
	t.Helper()
	return namedResources(t, module, "res-a", "res-b")
}

// namedResources declares one resource of module per name.
func namedResources(t *testing.T, module string, names ...string) []*controllerpb.ResourceConfig {
	t.Helper()
	desired, err := structpb.NewStruct(map[string]interface{}{"state": "present"})
	require.NoError(t, err)
	resources := make([]*controllerpb.ResourceConfig, 0, len(names))
	for _, name := range names {
		resources = append(resources, &controllerpb.ResourceConfig{Name: name, Module: module, Config: desired})
	}
	return resources
}

// serializationFixture is a launcher fixture whose controller answers config
// pulls from a script, with an executor holding the gated module.
type serializationFixture struct {
	launcherFixture
	signer signature.Signer
	sess   *scriptedConfigSession
	mod    *gatedMonitorModule
	log    *logging.CapturingLogger
}

func newSerializationFixture(t *testing.T) serializationFixture {
	t.Helper()
	return newSerializationFixtureOn(t, validLauncherFixture(t))
}

// newSerializationFixtureOn is newSerializationFixture on launcher fixture f.
func newSerializationFixtureOn(t *testing.T, f launcherFixture) serializationFixture {
	t.Helper()
	_, signer, certPEM := newSigningCA(t)
	mod := newGatedMonitorModule()
	t.Cleanup(mod.open)
	sess := &scriptedConfigSession{testDataPlaneSession: *newTestSession()}
	capLog := logging.NewCapturingLogger()
	f.c.logger = capLog
	f.c.mu.Lock()
	f.c.configExecutor = newExecutorWithModule(t, "gated", mod)
	f.c.controlPlane = newEventCapture()
	f.c.dataPlaneSession = sess
	f.c.signingCertPEMs = []string{certPEM}
	f.c.scheduledPullBound = defaultScheduledPullBound
	f.c.convergeIntervalCh = make(chan struct{}, 1)
	f.c.mu.Unlock()
	return serializationFixture{launcherFixture: f, signer: signer, sess: sess, mod: mod, log: capLog}
}

// configPull is an answer delivering a signed config with settings and
// resources as version.
func (f serializationFixture) configPull(t *testing.T, version string, settings *controllerpb.StewardSettings, resources []*controllerpb.ResourceConfig) *scriptedPull {
	t.Helper()
	data := marshalSignedConfig(t, f.signer, &controllerpb.StewardConfig{Steward: settings, Resources: resources})
	return &scriptedPull{transfer: buildSignedConfigTransfer(t, f.signer, data, version)}
}

func (f serializationFixture) script(pulls ...*scriptedPull) {
	f.sess.mu.Lock()
	f.sess.pulls, f.sess.next, f.sess.asked = pulls, 0, nil
	f.sess.mu.Unlock()
}

// syncAsync runs a config sync in a goroutine and returns its result channel.
func (f serializationFixture) syncAsync(commandID string) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f.c.syncConfigNow(context.Background(), commandID, nil) }()
	return done
}

func (f serializationFixture) storedConfig() (yaml []byte, version string) {
	f.c.lastConfigMu.RLock()
	defer f.c.lastConfigMu.RUnlock()
	return f.c.lastConfigYAML, f.c.lastConfigVersion
}

// awaitConfigApplyWait returns a channel closed when a config application
// first waits for the one in progress.
func (c *TransportClient) awaitConfigApplyWait() <-chan struct{} {
	queued := make(chan struct{})
	var once sync.Once
	c.configApplyWaitHook = func() { once.Do(func() { close(queued) }) }
	return queued
}

func awaitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		t.Fatalf("%s never happened", what)
	}
}

func awaitResult(t *testing.T, ch <-chan error, what string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(30 * time.Second):
		t.Fatalf("%s did not end", what)
		return nil
	}
}

// TestSyncConfigNow_RemovalDuringApplyWaitsForIt: a removal that arrives while
// a drift_mode: monitor config is being applied waits for that apply, which
// ends as the report-only apply it started as (no resource is written); the
// removal then stops the monitors the apply started, the heartbeat reports the
// placement state "none" and the placement the apply started never acts.
func TestSyncConfigNow_RemovalDuringApplyWaitsForIt(t *testing.T) {
	f := newSerializationFixture(t)
	waits, fire := f.holdSettleWait(t)
	f.script(
		f.configPull(t, "v-monitor", &controllerpb.StewardSettings{
			Id:                     f.c.stewardID,
			DriftMode:              "monitor",
			DesiredLauncherVersion: placeVersion,
		}, gatedResources(t)),
		noConfigurationPull(),
	)
	queued := f.c.awaitConfigApplyWait()

	applied := f.syncAsync("sync-monitor")
	awaitClosed(t, f.mod.enteredCh(), "the apply reaching the first resource")
	removed := f.syncAsync("sync-removal")
	awaitClosed(t, queued, "the removal waiting for the apply")

	f.mod.open()
	require.NoError(t, awaitResult(t, applied, "the monitor config apply"))
	require.NoError(t, awaitResult(t, removed, "the removal"))

	gets, sets, monitors := f.mod.counts()
	assert.Equal(t, 2, gets, "both resources were read by the report-only apply")
	assert.Zero(t, sets, "no resource is written from a report-only config")
	assert.Zero(t, monitors, "no monitor of the removed config is left running")
	cfg, version := f.storedConfig()
	assert.Empty(t, cfg, "the removed config is not kept")
	assert.Empty(t, version)
	_, warned := f.log.FindWarn(logConfigurationRemoved)
	assert.True(t, warned, "the removal of the config in force is a warning")
	assertPlacementNone(t, f.c)

	awaitSettleWait(t, waits)
	fire()
	f.waitLauncherConvergence(t)
	assert.Empty(t, f.launcherRequests(), "the removed declaration is never fetched")
	f.assertNoLauncherChange(t)
	assertPlacementNone(t, f.c)
}

// TestSyncConfigNow_StaleNoConfigurationKeepsNewerConfig: a "no
// configuration" answer to a pull that started before the pull of a config
// that was applied is stale: it is discarded and the config stays in force.
func TestSyncConfigNow_StaleNoConfigurationKeepsNewerConfig(t *testing.T) {
	f := newSerializationFixture(t)
	f.mod.open()
	stale := heldPull(noConfigurationPull())
	f.script(stale, f.configPull(t, "v-newer", &controllerpb.StewardSettings{Id: f.c.stewardID}, gatedResources(t)))

	older := f.syncAsync("sync-older")
	awaitClosed(t, stale.entered, "the older pull")
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-newer", nil))
	_, version := f.storedConfig()
	require.Equal(t, "v-newer", version)

	close(stale.release)
	require.NoError(t, awaitResult(t, older, "the older pull"))

	cfg, version := f.storedConfig()
	assert.NotEmpty(t, cfg, "the newer config stays in force")
	assert.Equal(t, "v-newer", version)
	_, removed := f.log.FindWarn(logConfigurationRemoved)
	assert.False(t, removed, "the stale answer removes nothing")
	_, discarded := f.log.FindDebug(logStaleConfigFetch)
	assert.True(t, discarded, "the stale answer is logged at debug level")

	applied, _, _ := f.mod.counts()
	require.NoError(t, f.c.TriggerConvergence(context.Background()))
	assert.Equal(t, 2, f.sess.pullCount(), "a tick does not pull as it does while no configuration is in force")
	gets, _, _ := f.mod.counts()
	assert.Greater(t, gets, applied, "a tick applies the newer config")
}

// TestSyncConfigNow_StaleConfigAfterRemovalIsNotEnforced: a config delivered
// to a pull that started before the pull answered "no configuration" is
// stale: it is discarded, nothing of it is applied and no configuration is in
// force.
func TestSyncConfigNow_StaleConfigAfterRemovalIsNotEnforced(t *testing.T) {
	f := newSerializationFixture(t)
	f.mod.open()
	stale := heldPull(f.configPull(t, "v-stale", &controllerpb.StewardSettings{
		Id: f.c.stewardID, DesiredLauncherVersion: placeVersion,
	}, gatedResources(t)))
	f.script(
		f.configPull(t, "v-first", &controllerpb.StewardSettings{Id: f.c.stewardID}, nil),
		stale,
		noConfigurationPull(),
	)
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-first", nil))

	older := f.syncAsync("sync-older")
	awaitClosed(t, stale.entered, "the older pull")
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-removal", nil))
	_, warned := f.log.FindWarn(logConfigurationRemoved)
	require.True(t, warned)

	close(stale.release)
	require.NoError(t, awaitResult(t, older, "the older pull"))

	cfg, version := f.storedConfig()
	assert.Empty(t, cfg, "the stale config is not in force")
	assert.Empty(t, version)
	gets, sets, monitors := f.mod.counts()
	assert.Zero(t, gets+sets+monitors, "nothing of the stale config is applied")
	_, discarded := f.log.FindDebug(logStaleConfigFetch)
	assert.True(t, discarded, "the stale config is logged at debug level")
	f.waitLauncherConvergence(t)
	assert.Empty(t, f.launcherRequests(), "the stale declaration is never fetched")
	assertPlacementNone(t, f.c)
}

// TestTriggerConvergence_RemovalDuringTheRunWaitsForIt: a removal that
// arrives while a convergence tick applies a drift_mode: monitor config waits
// for the tick, whose apply stays report-only; after the removal the next
// tick has no configuration to apply.
func TestTriggerConvergence_RemovalDuringTheRunWaitsForIt(t *testing.T) {
	f := newSerializationFixture(t)
	f.mod.open()
	f.script(
		f.configPull(t, "v-monitor", &controllerpb.StewardSettings{Id: f.c.stewardID, DriftMode: "monitor"}, gatedResources(t)),
		noConfigurationPull(),
	)
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-monitor", nil))
	_, _, monitors := f.mod.counts()
	require.Equal(t, 2, monitors, "the config apply started a monitor per resource")

	entered := f.mod.arm()
	queued := f.c.awaitConfigApplyWait()
	ticked := make(chan error, 1)
	go func() { ticked <- f.c.TriggerConvergence(context.Background()) }()
	awaitClosed(t, entered, "the tick reaching the first resource")
	removed := f.syncAsync("sync-removal")
	awaitClosed(t, queued, "the removal waiting for the tick")

	f.mod.open()
	require.NoError(t, awaitResult(t, ticked, "the convergence tick"))
	require.NoError(t, awaitResult(t, removed, "the removal"))

	_, sets, monitors := f.mod.counts()
	assert.Zero(t, sets, "no resource is written from a report-only config")
	assert.Zero(t, monitors, "the removal stopped the monitors")
	cfg, _ := f.storedConfig()
	assert.Empty(t, cfg)
	assertPlacementNone(t, f.c)
}

// pullCount returns how many config pulls the session answered.
func (s *scriptedConfigSession) pullCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next
}

// askedFor returns the content identifier each config pull named.
func (s *scriptedConfigSession) askedFor() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.asked...)
}

// TestTriggerConvergence_PullsAgainAfterARemoval: after the controller removed
// the configuration in force, each convergence tick pulls the configuration
// again while none is in force, so a removal that a transient controller fault
// caused ends within one interval; once a configuration is applied again a
// tick applies it and pulls nothing.
func TestTriggerConvergence_PullsAgainAfterARemoval(t *testing.T) {
	f := newSerializationFixture(t)
	f.mod.open()
	f.script(
		f.configPull(t, "v-first", &controllerpb.StewardSettings{Id: f.c.stewardID}, nil),
		noConfigurationPull(),
		noConfigurationPull(),
		f.configPull(t, "v-back", &controllerpb.StewardSettings{Id: f.c.stewardID}, gatedResources(t)),
	)
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-first", nil))
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-removal", nil))
	require.Equal(t, 2, f.sess.pullCount())

	require.NoError(t, f.c.TriggerConvergence(context.Background()))
	assert.Equal(t, 3, f.sess.pullCount(), "the tick pulled the configuration again")
	cfg, _ := f.storedConfig()
	assert.Empty(t, cfg, "the controller still answers no configuration")

	require.NoError(t, f.c.TriggerConvergence(context.Background()))
	assert.Equal(t, 4, f.sess.pullCount(), "the next tick pulled it again")
	_, version := f.storedConfig()
	assert.Equal(t, "v-back", version, "the configuration is in force again")
	applied, _, _ := f.mod.counts()
	assert.NotZero(t, applied, "the configuration pulled again was applied")

	require.NoError(t, f.c.TriggerConvergence(context.Background()))
	assert.Equal(t, 4, f.sess.pullCount(), "with a configuration in force a tick pulls nothing")
	gets, _, _ := f.mod.counts()
	assert.Greater(t, gets, applied, "the tick applied the configuration in force")
}

// TestTriggerConvergence_NeverAssignedPullsUntilAConfigurationArrives: a
// steward that never had a configuration in force pulls on each convergence
// tick, and the tick that receives one applies it.
func TestTriggerConvergence_NeverAssignedPullsUntilAConfigurationArrives(t *testing.T) {
	f := newSerializationFixture(t)
	f.mod.open()
	f.script(
		noConfigurationPull(),
		noConfigurationPull(),
		f.configPull(t, "v-assigned", &controllerpb.StewardSettings{Id: f.c.stewardID}, gatedResources(t)),
	)
	require.NoError(t, f.c.syncConfigNow(context.Background(), "on-connect", nil))
	_, never := f.log.FindInfo(logNoConfigurationAssigned)
	require.True(t, never)

	require.NoError(t, f.c.TriggerConvergence(context.Background()))
	assert.Equal(t, 2, f.sess.pullCount(), "the tick pulled the configuration")
	_, asked := f.log.FindInfo(logScheduledPullNoConfig)
	assert.True(t, asked)
	cfg, _ := f.storedConfig()
	assert.Empty(t, cfg, "the controller still answers no configuration")
	gets, sets, monitors := f.mod.counts()
	assert.Zero(t, gets+sets+monitors, "there is nothing to apply")

	require.NoError(t, f.c.TriggerConvergence(context.Background()))
	assert.Equal(t, []string{"", "", ""}, f.sess.askedFor(), "no pull names a configuration")
	_, version := f.storedConfig()
	assert.Equal(t, "v-assigned", version, "the configuration is in force")
	_, sets, monitors = f.mod.counts()
	assert.Equal(t, 2, sets, "the tick that received the configuration applied it, once")
	assert.Equal(t, 2, monitors, "its monitors are started as by a config sync")
	_, removed := f.log.FindWarn(logConfigurationRemoved)
	assert.False(t, removed, "no configuration was in force, so none was removed")
}

// TestSyncConfigNow_QueuedApplicationAfterStopIsSkipped: a config sync waiting
// for the application in progress when the client stops (Disconnect closes
// convergenceStop and stops the monitors) is not applied once it gets its
// turn: its config is not stored, none of its resources is written, and the sync
// fails, so the steward does not report the command completed.
func TestSyncConfigNow_QueuedApplicationAfterStopIsSkipped(t *testing.T) {
	f := newSerializationFixture(t)
	f.script(
		f.configPull(t, "v-first", &controllerpb.StewardSettings{Id: f.c.stewardID}, gatedResources(t)),
		f.configPull(t, "v-queued", &controllerpb.StewardSettings{Id: f.c.stewardID}, gatedResources(t)),
	)
	queued := f.c.awaitConfigApplyWait()

	first := f.syncAsync("sync-first")
	awaitClosed(t, f.mod.enteredCh(), "the first apply reaching its first resource")
	second := f.syncAsync("sync-queued")
	awaitClosed(t, queued, "the second sync waiting for the first apply")

	close(f.c.convergenceStop) // what Disconnect closes before it stops the monitors
	f.mod.open()
	require.NoError(t, awaitResult(t, first, "the first apply"))
	require.ErrorContains(t, awaitResult(t, second, "the queued sync"), "the client is stopping",
		"a config that was not applied is not reported as applied")

	_, version := f.storedConfig()
	assert.Equal(t, "v-first", version, "the queued config is not stored")
	_, sets, _ := f.mod.counts()
	assert.Equal(t, 2, sets, "only the first apply wrote the resources")
	_, skipped := f.log.FindDebug(logConfigApplyStopping)
	assert.True(t, skipped, "the skipped application is logged at debug level")
}

// TestSyncConfigNow_RemovalAfterStopFails: the controller's "no configuration" that
// arrives when the client stops removes nothing, and the sync fails.
func TestSyncConfigNow_RemovalAfterStopFails(t *testing.T) {
	f := newSerializationFixture(t)
	f.mod.open()
	f.script(f.configPull(t, "v-first", &controllerpb.StewardSettings{Id: f.c.stewardID}, gatedResources(t)), noConfigurationPull())
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-first", nil))

	close(f.c.convergenceStop)
	require.ErrorContains(t, f.c.syncConfigNow(context.Background(), "sync-removal", nil), "the client is stopping")
	_, version := f.storedConfig()
	assert.Equal(t, "v-first", version, "the config stays in force")
}

// TestStartOnConnectSync_StoppingIsNotAFailure: the on-connect pull of a client that stops
// is not logged as a failed pull.
func TestStartOnConnectSync_StoppingIsNotAFailure(t *testing.T) {
	f := newSerializationFixture(t)
	f.script(f.configPull(t, "v-late", &controllerpb.StewardSettings{Id: f.c.stewardID}, nil))
	close(f.c.convergenceStop)
	f.c.startOnConnectSync()
	require.Eventually(t, func() bool {
		_, ok := f.log.FindDebug("On-connect config sync skipped")
		return ok
	}, 10*time.Second, 10*time.Millisecond)
	_, info := f.log.FindInfo("On-connect config sync skipped")
	assert.False(t, info)
}
