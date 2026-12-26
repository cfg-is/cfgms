// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// A scheduled convergence run asks the controller whether the configuration in
// force changed, and what it applies after each answer.
package client

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	dataplaneInterfaces "github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	grpcDP "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
)

// deliveredConfig is a configuration the controller of a test serves: its
// version, its content identifier and the one resource it declares.
type deliveredConfig struct{ version, contentID, resource string }

var (
	heldConfig    = deliveredConfig{"v-held", "content-held", "res-held"}
	changedConfig = deliveredConfig{"v-changed", "content-changed", "res-changed"}
	newestConfig  = deliveredConfig{"v-newest", "content-newest", "res-newest"}
)

func (d deliveredConfig) withoutID() deliveredConfig {
	d.contentID = ""
	return d
}

// deliver is an answer transferring d.
func (f serializationFixture) deliver(t *testing.T, d deliveredConfig) *scriptedPull {
	t.Helper()
	p := f.configPull(t, d.version, &controllerpb.StewardSettings{Id: f.c.stewardID}, namedResources(t, "gated", d.resource))
	p.transfer.ContentID = d.contentID
	return p
}

func unchangedPull() *scriptedPull {
	return &scriptedPull{err: dataplaneInterfaces.ErrConfigUnchanged}
}

func failedPull(code codes.Code) *scriptedPull {
	return &scriptedPull{err: fmt.Errorf("failed to receive config chunk: %w", status.Error(code, "fault"))}
}

// newHoldingFixture is a serialization fixture whose steward synced d, with the
// module's gate open. The write of that sync is already taken.
func newHoldingFixture(t *testing.T, d deliveredConfig) serializationFixture {
	t.Helper()
	f := newSerializationFixture(t)
	f.mod.open()
	f.script(f.deliver(t, d))
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-held", nil))
	require.Equal(t, []string{d.resource}, f.mod.takeWritten())
	f.requireInForce(t, d)
	return f
}

// takeWritten returns the resources written since the last call. Each apply
// writes each of its resources once.
func (m *gatedMonitorModule) takeWritten() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	written := m.written
	m.written = nil
	return written
}

func (m *gatedMonitorModule) monitorStarts() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.started
}

func (f serializationFixture) requireInForce(t *testing.T, want deliveredConfig) {
	t.Helper()
	f.c.lastConfigMu.RLock()
	defer f.c.lastConfigMu.RUnlock()
	require.NotEmpty(t, f.c.lastConfigYAML)
	require.Contains(t, string(f.c.lastConfigYAML), want.resource)
	require.Equal(t, want.version, f.c.lastConfigVersion)
	require.Equal(t, want.contentID, f.c.lastConfigContentID)
}

func (f serializationFixture) runAsync() <-chan error {
	done := make(chan error, 1)
	go func() { done <- f.c.TriggerConvergence(context.Background()) }()
	return done
}

// requireRunApplies runs one scheduled convergence and requires that it applied
// exactly the configurations in want.
func (f serializationFixture) requireRunApplies(t *testing.T, want ...deliveredConfig) {
	t.Helper()
	require.NoError(t, awaitResult(t, f.runAsync(), "the scheduled run"))
	var resources []string
	for _, d := range want {
		resources = append(resources, d.resource)
	}
	require.Equal(t, resources, f.mod.takeWritten(), "the resources the run wrote")
}

// A check that fails changes nothing: the same run applies the configuration in
// force, and the next run asks with the same identifier.
func TestScheduledCheck_FailureKeepsTheConfigurationInForce(t *testing.T) {
	cases := map[string]func(t *testing.T, f serializationFixture) *scriptedPull{
		"controller unavailable": func(*testing.T, serializationFixture) *scriptedPull { return failedPull(codes.Unavailable) },
		"controller fault":       func(*testing.T, serializationFixture) *scriptedPull { return failedPull(codes.Internal) },
		"no answer": func(*testing.T, serializationFixture) *scriptedPull {
			return &scriptedPull{err: dataplaneInterfaces.ErrConfigNoAnswer}
		},
		"signed by an untrusted key": func(t *testing.T, f serializationFixture) *scriptedPull {
			_, f.signer, _ = newSigningCA(t)
			return f.deliver(t, changedConfig)
		},
		"not decodable": func(t *testing.T, f serializationFixture) *scriptedPull {
			p := &scriptedPull{transfer: buildSignedConfigTransfer(t, f.signer, []byte{0xff}, changedConfig.version)}
			p.transfer.ContentID = changedConfig.contentID
			return p
		},
	}
	for name, failure := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHoldingFixture(t, heldConfig)
			gen := f.c.configGen.Load()
			f.script(failure(t, f), unchangedPull())

			f.requireRunApplies(t, heldConfig)
			f.requireInForce(t, heldConfig)
			assert.Equal(t, gen, f.c.configGen.Load())
			_, warned := f.log.FindWarn(logScheduledPullFailed)
			assert.True(t, warned)

			f.requireRunApplies(t, heldConfig)
			assert.Equal(t, []string{heldConfig.contentID, heldConfig.contentID}, f.sess.askedFor())
		})
	}
}

// A check that gets no answer ends at the client's own bound.
func TestScheduledCheck_WithoutAnAnswerEndsAtTheBound(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	f.c.scheduledPullBound = 20 * time.Millisecond
	f.script(heldPull(unchangedPull()))

	f.requireRunApplies(t, heldConfig)
	f.requireInForce(t, heldConfig)
	assert.Equal(t, []string{heldConfig.contentID}, f.sess.askedFor())
}

func TestScheduledCheck_SilentControllerOverGRPCEndsAtTheBound(t *testing.T) {
	ctl := newReportOnlyController(t)
	session := ctl.dataPlaneSession(t)
	// Establishes the connection, so the bound below covers the answer only.
	_, err := session.ReceiveConfig(context.Background())
	require.Equal(t, codes.Unavailable, status.Code(err), "the test controller answered: %v", err)
	require.EqualValues(t, 1, ctl.syncConfigCalls.Load())

	f := newHoldingFixture(t, heldConfig)
	f.useSession(session)
	f.c.scheduledPullBound = 300 * time.Millisecond
	ctl.silentPulls.Store(true)

	start := time.Now()
	f.requireRunApplies(t, heldConfig)
	// The session's own bound for a silent stream is 15 seconds.
	assert.Less(t, time.Since(start), 10*time.Second, "the client's bound ended the check")
	assert.EqualValues(t, 2, ctl.syncConfigCalls.Load(), "the controller was asked")
	f.requireInForce(t, heldConfig)
}

// dataPlaneSession returns a session of the real gRPC data plane provider,
// connected as the report-only steward.
func (c *reportOnlyController) dataPlaneSession(t *testing.T) dataplaneInterfaces.DataPlaneSession {
	t.Helper()
	ctx := context.Background()
	p := grpcDP.New()
	require.NoError(t, p.Initialize(ctx, map[string]interface{}{
		"mode": "client", "server_addr": c.addr, "tls_config": c.clientTLS(t), "steward_id": reportOnlyStewardID,
	}))
	require.NoError(t, p.Start(ctx))
	t.Cleanup(func() { _ = p.Stop(context.Background()) })
	session, err := p.Connect(ctx, "")
	require.NoError(t, err)
	return session
}

func (f serializationFixture) useSession(s dataplaneInterfaces.DataPlaneSession) {
	f.c.mu.Lock()
	defer f.c.mu.Unlock()
	f.c.dataPlaneSession = s
}

// Without an identifier every answer would be the whole configuration, so a run
// does not ask.
func TestScheduledCheck_ConfigurationWithoutAnIdentifierIsNotChecked(t *testing.T) {
	f := newHoldingFixture(t, heldConfig.withoutID())
	f.script(f.deliver(t, changedConfig))

	f.requireRunApplies(t, heldConfig)
	f.requireRunApplies(t, heldConfig)
	assert.Empty(t, f.sess.askedFor(), "neither a check nor a pull")
	f.requireInForce(t, heldConfig.withoutID())
}

func TestScheduledCheck_UnchangedAppliesTheHeldCopyOnce(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	gen, starts := f.c.configGen.Load(), f.mod.monitorStarts()
	require.Equal(t, 1, starts)
	f.script(unchangedPull())

	f.requireRunApplies(t, heldConfig)
	assert.Equal(t, []string{heldConfig.contentID}, f.sess.askedFor())
	assert.Equal(t, gen, f.c.configGen.Load())
	assert.Equal(t, starts, f.mod.monitorStarts(), "the monitors keep running")
	f.requireInForce(t, heldConfig)
	_, unchanged := f.log.FindInfo(logScheduledPullUnchanged)
	assert.True(t, unchanged)
	assert.Zero(t, f.log.WarnCount())
}

func TestScheduledCheck_ChangedConfigurationReplacesTheHeldCopyInTheSameRun(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	gen := f.c.configGen.Load()
	f.script(f.deliver(t, changedConfig), unchangedPull())

	f.requireRunApplies(t, changedConfig)
	f.requireInForce(t, changedConfig)
	assert.Equal(t, gen+1, f.c.configGen.Load())
	assert.Equal(t, 2, f.mod.monitorStarts(), "the monitors restart for the new resources")

	f.requireRunApplies(t, changedConfig)
	assert.Equal(t, []string{heldConfig.contentID, changedConfig.contentID}, f.sess.askedFor())
}

func TestScheduledCheck_RemovedConfigurationIsDropped(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	f.script(noConfigurationPull())

	f.requireRunApplies(t)
	cfg, version := f.storedConfig()
	assert.Empty(t, cfg)
	assert.Empty(t, version)
	_, _, monitors := f.mod.counts()
	assert.Zero(t, monitors)
	_, warned := f.log.FindWarn(logConfigurationRemoved)
	assert.True(t, warned)

	f.requireRunApplies(t)
	assert.Equal(t, []string{heldConfig.contentID, ""}, f.sess.askedFor(), "the next run asks for any configuration")
}

func TestScheduledCheck_LockedDownRefusalEntersReportOnly(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	gets, _, _ := f.mod.counts()
	f.script(&scriptedPull{err: controlplaneInterfaces.NewLockedDownError()})

	for range 2 {
		f.requireRunApplies(t)
		assert.True(t, f.c.IsReportOnly())
	}
	after, _, monitors := f.mod.counts()
	assert.Equal(t, gets, after, "the module is not even read")
	assert.Zero(t, monitors)
	assert.Equal(t, []string{heldConfig.contentID}, f.sess.askedFor(), "the refusal is not asked for again")
}

// A steward that became report-only while the changed configuration of a run
// waited for the application in progress does not apply it.
func TestScheduledCheck_ReportOnlyBeforeTheApplyAppliesNothing(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	pushed, answer := heldPull(f.deliver(t, changedConfig)), heldPull(f.deliver(t, newestConfig))
	f.script(pushed, answer)

	sync := f.syncAsync("sync-changed")
	awaitClosed(t, pushed.entered, "the fetch of the sync")
	run := f.runAsync()
	awaitClosed(t, answer.entered, "the check")
	applying := f.mod.arm()
	close(pushed.release)
	awaitClosed(t, applying, "the sync reaching its resource")
	queued := f.c.awaitConfigApplyWait()
	close(answer.release)
	awaitClosed(t, queued, "the run waiting for the sync")

	f.c.EnterReportOnly(ReasonControllerLockedDown, "locked")
	f.mod.open()
	require.NoError(t, awaitResult(t, sync, "the sync"))
	require.ErrorIs(t, awaitResult(t, run, "the scheduled run"), errConfigApplyReportOnly)

	assert.NotContains(t, f.mod.takeWritten(), newestConfig.resource)
	f.requireInForce(t, changedConfig)
	_, _, monitors := f.mod.counts()
	assert.Zero(t, monitors, "the application in progress starts no monitor either")
	_, skipped := f.log.FindDebug(logConfigApplyReportOnly)
	assert.True(t, skipped)
	assert.False(t, f.c.configStillCurrent(f.c.configGen.Load()), "no version or launcher step follows")
}

// closedConfigSession is a scripted session that is closed.
type closedConfigSession struct{ *scriptedConfigSession }

func (closedConfigSession) IsClosed() bool { return true }

func TestScheduledCheck_IsNotMadeWithoutAConnection(t *testing.T) {
	cases := map[string]struct {
		prepare func(f serializationFixture)
		applied []deliveredConfig
	}{
		"report-only client": {prepare: func(f serializationFixture) { f.c.reportOnly.Store(true) }},
		"no data session": {
			prepare: func(f serializationFixture) { f.useSession(nil) },
			applied: []deliveredConfig{heldConfig},
		},
		"closed data session": {
			prepare: func(f serializationFixture) { f.useSession(closedConfigSession{f.sess}) },
			applied: []deliveredConfig{heldConfig},
		},
		"control stream down": {
			prepare: func(f serializationFixture) { f.useSwitchableCP() },
			applied: []deliveredConfig{heldConfig},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHoldingFixture(t, heldConfig)
			f.script(f.deliver(t, changedConfig))
			tc.prepare(f)

			f.requireRunApplies(t, tc.applied...)
			assert.Empty(t, f.sess.askedFor())
			f.requireInForce(t, heldConfig)
			assert.Zero(t, f.log.WarnCount())
		})
	}
}

// useSwitchableCP replaces the control plane with one whose connection is down.
func (f serializationFixture) useSwitchableCP() *switchableCP {
	cp := &switchableCP{eventCapture: newEventCapture()}
	f.c.mu.Lock()
	defer f.c.mu.Unlock()
	f.c.controlPlane = cp
	return cp
}

func TestScheduledCheck_ResultOlderThanASyncIsDiscarded(t *testing.T) {
	cases := map[string]func(t *testing.T, f serializationFixture) *scriptedPull{
		"another configuration": func(t *testing.T, f serializationFixture) *scriptedPull { return f.deliver(t, changedConfig) },
		"no configuration":      func(*testing.T, serializationFixture) *scriptedPull { return noConfigurationPull() },
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHoldingFixture(t, heldConfig)
			older := heldPull(answer(t, f))
			f.script(older, f.deliver(t, newestConfig), unchangedPull())

			run := f.runAsync()
			awaitClosed(t, older.entered, "the check")
			require.NoError(t, awaitResult(t, f.syncAsync("sync-newest"), "the sync during the check"))
			require.Equal(t, []string{newestConfig.resource}, f.mod.takeWritten())
			close(older.release)
			require.NoError(t, awaitResult(t, run, "the scheduled run"))

			assert.Empty(t, f.mod.takeWritten(), "nothing of the older result is applied")
			f.requireInForce(t, newestConfig)
			_, discarded := f.log.FindDebug(logStaleConfigFetch)
			assert.True(t, discarded)

			f.requireRunApplies(t, newestConfig)
			assert.Equal(t, []string{heldConfig.contentID, "", newestConfig.contentID}, f.sess.askedFor())
		})
	}
}

func TestScheduledCheck_EndsWithAConfigurationWithoutAnIdentifier(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	f.script(f.deliver(t, changedConfig.withoutID()))

	f.requireRunApplies(t, changedConfig)
	f.requireInForce(t, changedConfig.withoutID())
	f.requireRunApplies(t, changedConfig)
	f.requireRunApplies(t, changedConfig)
	assert.Equal(t, []string{heldConfig.contentID}, f.sess.askedFor())
}

// Only a tick of the loop makes a check. A new connection syncs the whole
// configuration, and a trust change alone asks nothing.
func TestScheduledCheck_IsMadeByTheConvergenceLoopOnly(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	cp := f.useSwitchableCP()
	third := heldPull(unchangedPull())
	t.Cleanup(func() { close(third.release) })
	f.script(f.deliver(t, heldConfig), unchangedPull(), unchangedPull(), third, unchangedPull())
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	f.c.StartConvergenceLoop(ctx)
	cp.up.Store(true)
	f.c.startOnConnectSync()
	select {
	case <-cp.events: // the sync has set the converge interval and applied
	case <-time.After(30 * time.Second):
		t.Fatal("the on-connect sync never reported")
	}
	ca, _, certPEM := newSigningCA(t)
	pinCA(t, f.c, ca)
	pushSigningCert(t, f.c, certPEM)
	require.Equal(t, []string{""}, f.sess.askedFor(), "only the on-connect sync, which names nothing")

	f.c.setConvergeInterval(5 * time.Millisecond)
	awaitClosed(t, third.entered, "the third check of the loop")
	id := heldConfig.contentID
	assert.Equal(t, []string{"", id, id, id}, f.sess.askedFor())
}

// Each run report carries the identifier of the configuration that the run applied,
// which tells the controller whose configuration that was.
func TestRunReport_NamesTheConfigurationTheRunApplied(t *testing.T) {
	f := newHoldingFixture(t, heldConfig)
	capture, ok := f.c.controlPlane.(*eventCapture)
	require.True(t, ok)
	requireReported := func(want string) {
		t.Helper()
		var reported []interface{}
		for _, e := range drainEvents(capture.events) {
			if e.Type == cpTypes.EventConfigApplied {
				reported = append(reported, e.Details["config_id"])
			}
		}
		require.Equal(t, []interface{}{want}, reported)
	}
	requireReported(heldConfig.contentID)

	f.script(unchangedPull())
	f.requireRunApplies(t, heldConfig)
	requireReported(heldConfig.contentID)

	f.script(f.deliver(t, changedConfig))
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-changed", nil))
	requireReported(changedConfig.contentID)
}
