// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// grantPerms are the permissions of a person who may bind a trigger to a grant.
var grantPerms = append(append([]string{}, setupPerms...), grantBindPermission)

func grantTrigger(id, version, grantID string, scope *trigger.TriggerScope) *trigger.Trigger {
	tr := setupTrigger(id, version, scope)
	tr.Authority = &trigger.TriggerAuthority{Kind: trigger.AuthorityGrant, GrantID: grantID}
	return tr
}

// newGrant creates a grant in tenantID through the real store and returns its id.
func (f *triggerSetupFixture) newGrant(t *testing.T, tenantID string, expires *time.Time) string {
	t.Helper()
	g, _, err := f.grants.Create(context.Background(), tenantID, "g-"+tenantID, "admin", expires)
	require.NoError(t, err)
	return g.ID
}

// TestTriggerGrant_SetupMatrix: who may bind a trigger to which grant; every unusable
// grant gets the same answer.
func TestTriggerGrant_SetupMatrix(t *testing.T) {
	t.Parallel()
	f := newTriggerSetupFixture(t)
	f.publish(t, "1.0.0", false)
	f.publish(t, "2.0.0", true)
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	ctx := ctxFor(alice, tsMSPA)

	usable := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctx, grantTrigger("bound", "2.0.0", usable, nil)))
	got, err := f.mgr.GetTrigger(ctx, "bound")
	require.NoError(t, err)
	assert.Equal(t, trigger.AuthorityGrant, got.Authority.Kind)
	assert.Equal(t, tsMSPA, got.Authority.GrantTenant, "the grant tenant is server-set")

	forged := grantTrigger("forged", "2.0.0", usable, nil)
	forged.Authority.GrantTenant = tsMSPB
	require.NoError(t, f.mgr.CreateTrigger(ctx, forged))
	got, err = f.mgr.GetTrigger(ctx, "forged")
	require.NoError(t, err)
	assert.Equal(t, tsMSPA, got.Authority.GrantTenant, "a grant tenant in the body is ignored")

	revoked := f.newGrant(t, tsMSPA, nil)
	_, err = f.grants.Revoke(context.Background(), tsMSPA, revoked, "admin")
	require.NoError(t, err)
	soon := time.Now().Add(time.Hour)
	expiring := f.newGrant(t, tsMSPA, &soon)
	otherMSP := f.newGrant(t, tsMSPB, nil)
	nobind := f.person(t, "ts-nobind", tsMSPA, false, setupPerms...)

	var bodies []string
	refuse := func(name string, p *Principal, tr *trigger.Trigger) {
		t.Helper()
		rec := f.doTrigger(t, p, http.MethodPost, "/api/v1/triggers", tr)
		require.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", name, rec.Body.String())
		bodies = append(bodies, withoutTimestamp(t, rec.Body.String()))
	}
	refuse("without automation-grant:create", nobind, grantTrigger("x", "2.0.0", usable, nil))
	refuse("grant of another MSP", alice, grantTrigger("x", "2.0.0", otherMSP, nil))
	refuse("unknown grant", alice, grantTrigger("x", "2.0.0", "no-such-grant", nil))
	refuse("revoked grant", alice, grantTrigger("x", "2.0.0", revoked, nil))
	// Expired: judged by a set-up clock past the grant's end date.
	late := newTriggerSetupAuthorizer(f.server, f.server.workflowHandler)
	late.now = func() time.Time { return soon.Add(time.Minute) }
	f.mgr.SetSetupAuthorizer(late)
	refuse("expired grant", alice, grantTrigger("x", "2.0.0", expiring, nil))
	f.server.installTriggerSetup(f.server.workflowHandler)
	for _, b := range bodies {
		assert.Equal(t, bodies[0], b, "every unusable grant answers byte-identically")
	}
	assert.Contains(t, bodies[0], `"code":"grant_unavailable"`)

	// A grant of client-1 cannot cover a scope naming client-2.
	atClient1 := f.newGrant(t, tsClient1, nil)
	err = f.mgr.CreateTrigger(ctx, grantTrigger("reach", "2.0.0", atClient1, tenantsScope(scClient2)))
	assert.Equal(t, "grant_unavailable", setupReasonOf(t, err))

	// A version not approved for automation.
	err = f.mgr.CreateTrigger(ctx, grantTrigger("na", "1.0.0", usable, nil))
	assert.Equal(t, "version_not_approved", setupReasonOf(t, err))
	assert.ErrorIs(t, err, trigger.ErrSetupInvalid)
}

// approvedVersion is a version of the fixture workflow with a delay step, pre-approved for
// automation.
func approvedVersion(version string) *workflow.VersionedWorkflow {
	vw := delayVersion(version, "v-step")
	vw.PreapprovedForAutomation = true
	return vw
}

// TestTriggerGrantFire_Checks: the fire-time check for a grant-bound trigger reads the
// grant fresh: revoked stops, no grant store refuses without a stop, a target outside the
// grant's reach is dropped, and the owner's workflow:execute is not what decides.
func TestTriggerGrantFire_Checks(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, approvedVersion("1.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("g", "1.0.0", grantID, tenantsScope(scClient1))))

	t.Run("owner without workflow:execute is not dropped under a grant", func(t *testing.T) {
		f.mutatePerson(t, "ts-alice", func(a *account) { a.Permissions = []string{grantBindPermission} })
		_, got := f.fireScoped(t, alice, "g", nil)
		assert.Empty(t, got.LastFire.Dropped, "the grant's reach takes the place of the owner's permission")
		assert.Nil(t, got.Stopped)
		f.mutatePerson(t, "ts-alice", func(a *account) { a.Permissions = grantPerms })
	})

	t.Run("target outside the grant's reach is dropped", func(t *testing.T) {
		atClient1 := f.newGrant(t, scClient1, nil)
		f.storeRaw(t, "reach", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q,"scope":{"mode":"tenants","tenants":[%q,%q]},"authority":{"kind":"grant","grant_id":%q,"grant_tenant":%q}`,
			alice.ID, f.pinnedHash(t, "1.0.0"), scClient1, scClient2, atClient1, scClient1))
		_, got := f.fireScoped(t, alice, "reach", nil)
		assert.Equal(t, map[string]string{scClient2: trigger.FireReasonOutsideGrantReach}, dropped(got.LastFire))
	})

	t.Run("no grant store refuses without a stop", func(t *testing.T) {
		saved := f.server.AutomationGrantStore()
		f.server.SetAutomationGrantStore(nil)
		reason, got := f.fireScoped(t, alice, "g", nil)
		f.server.SetAutomationGrantStore(saved)
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
		assert.Nil(t, got.Stopped)
	})

	t.Run("revoked grant stops the trigger", func(t *testing.T) {
		_, err := f.grants.Revoke(context.Background(), tsMSPA, grantID, "admin")
		require.NoError(t, err)
		reason, got := f.fireScoped(t, alice, "g", nil)
		assert.Equal(t, trigger.FireReasonGrantRevoked, reason)
		require.NotNil(t, got.Stopped)
		assert.Equal(t, trigger.FireReasonGrantRevoked, got.Stopped.Reason)
		assert.Equal(t, trigger.TriggerStatusInactive, got.Status)
	})
}

// openGrantRuns counts the open run bindings of grantID in grantTenant.
func (f *triggerFireFixture) openGrantRuns(t *testing.T, grantTenant, grantID string) int {
	t.Helper()
	runs, err := f.server.automationRunStore().listForGrant(context.Background(), grantTenant, grantID)
	require.NoError(t, err)
	n := 0
	for _, r := range runs {
		if r.Open(time.Now()) {
			n++
		}
	}
	return n
}

// TestTriggerGrantFire_RunsRestrictedGrantRuns: a grant-bound trigger with two targets
// opens two run bindings and starts two restricted runs recorded as trigger runs under
// the grant, in one fan-out; each binding is ended when its run finishes.
func TestTriggerGrantFire_RunsRestrictedGrantRuns(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	slow := approvedVersion("1.0.0")
	slow.Steps[0].Delay.Duration = 500 * time.Millisecond
	f.publishVersion(t, slow)
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("gr", "1.0.0", grantID, tenantsScope(scClient1, scClient2))))

	reason, got := f.fireScoped(t, alice, "gr", nil)
	require.Empty(t, reason)
	last := got.LastFire
	require.Len(t, last.Runs, 2)
	require.NotEmpty(t, last.FanoutID)
	for i, tenantID := range []string{scClient1, scClient2} {
		require.Empty(t, last.Runs[i].ErrorReason)
		exec := waitDoneIn(t, f.engine, tenantID, last.Runs[i].ExecutionID)
		assert.Equal(t, tenantID, exec.TenantID)
		require.NotNil(t, exec.Record)
		assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: "gr"}, exec.Record.StartedBy)
		assert.Equal(t, workflow.RunAuthorityGrant, exec.Record.Authority)
		assert.Equal(t, grantID, exec.Record.GrantID)
		assert.Equal(t, last.FanoutID, exec.Record.FanoutID)
	}
	require.Eventually(t, func() bool { return f.openGrantRuns(t, tsMSPA, grantID) == 0 }, 10*time.Second, 20*time.Millisecond,
		"the bindings of finished runs are ended")
	runs, err := f.server.automationRunStore().listForGrant(context.Background(), tsMSPA, grantID)
	require.NoError(t, err)
	require.Len(t, runs, 2, "one binding per target")
	byTenant := map[string]*RunBinding{}
	for _, r := range runs {
		byTenant[r.TenantID] = r
		assert.Equal(t, triggerEventSource, r.EventSource)
	}
	for _, run := range last.Runs {
		b := byTenant[run.Tenant]
		require.NotNil(t, b, run.Tenant)
		// Only the restricted grant start records the execution on its binding.
		has, err := f.server.automationRunStore().HasArtifact(context.Background(), b.ID, automationArtifactKindExecution, run.ExecutionID)
		require.NoError(t, err)
		assert.True(t, has, "the execution is a grant run of its binding")
	}
}

// TestTriggerGrantFire_RunEndsAfterGrantStoreCleared: a grant-bound trigger run whose
// grant store is cleared while it is still running ends its binding on the run store
// that opened it when the execution finishes, and does not panic on the cleared store.
func TestTriggerGrantFire_RunEndsAfterGrantStoreCleared(t *testing.T) {
	t.Parallel()
	slow := approvedVersion("1.0.0")
	// The run must still be in progress when the grant store is cleared: long enough for
	// a fire on a loaded runner (500ms was not, on a Windows runner), inside waitDoneIn's bound.
	slow.Steps[0].Delay.Duration = 5 * time.Second
	f, alice, grantID := newGrantFireFixture(t, slow)
	saved := f.server.AutomationGrantStore()
	t.Cleanup(func() { f.server.SetAutomationGrantStore(saved) })

	reason, got := f.fireScoped(t, alice, "g", nil)
	require.Empty(t, reason)
	require.Len(t, got.LastFire.Runs, 1)
	require.Empty(t, got.LastFire.Runs[0].ErrorReason)
	execID := got.LastFire.Runs[0].ExecutionID

	running, err := f.engine.GetExecution(context.Background(), scClient1, execID)
	require.NoError(t, err)
	require.False(t, running.GetStatus().IsTerminal(), "the run is still in progress when the grant store is cleared")
	rs := f.server.automationRunStore()
	require.NotNil(t, rs)
	f.server.SetAutomationGrantStore(nil)

	waitDoneIn(t, f.engine, scClient1, execID)
	require.Eventually(t, func() bool {
		runs, err := rs.listForGrant(context.Background(), tsMSPA, grantID)
		if err != nil || len(runs) != 1 {
			return false
		}
		return !runs[0].Open(time.Now())
	}, 10*time.Second, 20*time.Millisecond, "the binding is ended on the store that opened it")
}

// TestTriggerGrantFire_ServerCloseStopsRunEnd: a grant-bound trigger run still in
// progress when the server closes leaves no run-end goroutine behind. Close returns
// while the execution runs, and when the execution finishes afterwards nothing writes
// to the run store: the binding stays open (it expires after MaxAutomationRunLifetime,
// as when the process stops).
func TestTriggerGrantFire_ServerCloseStopsRunEnd(t *testing.T) {
	t.Parallel()
	slow := approvedVersion("1.0.0")
	// Longer than any plausible Close on a loaded runner, inside waitDoneIn's bound.
	slow.Steps[0].Delay.Duration = 5 * time.Second
	f, alice, grantID := newGrantFireFixture(t, slow)

	reason, got := f.fireScoped(t, alice, "g", nil)
	require.Empty(t, reason)
	require.Len(t, got.LastFire.Runs, 1)
	require.Empty(t, got.LastFire.Runs[0].ErrorReason)
	execID := got.LastFire.Runs[0].ExecutionID
	rs := f.server.automationRunStore()
	require.NotNil(t, rs)

	closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, f.server.Close(closeCtx))
	running, err := f.engine.GetExecution(context.Background(), scClient1, execID)
	require.NoError(t, err)
	require.False(t, running.GetStatus().IsTerminal(), "the run is still in progress when Close returns")

	waitDoneIn(t, f.engine, scClient1, execID)
	// The condition runs off the test goroutine: it only reports, and the read is
	// checked on the test goroutine below.
	assert.Never(t, func() bool {
		runs, err := rs.listForGrant(context.Background(), tsMSPA, grantID)
		return err == nil && len(runs) == 1 && runs[0].Ended
	}, 500*time.Millisecond, 20*time.Millisecond,
		"no run-end goroutine outlives Close: the binding is not ended after the run finishes")
	runs, err := rs.listForGrant(context.Background(), tsMSPA, grantID)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	assert.False(t, runs[0].Ended, "the binding of the fire stays open after Close")
}

// newGrantRunEndFixture opens a real run binding for a grant in ms-a on the fixture's
// run store and returns a starter for it, so a test can drive the run-end goroutine
// against Close in a chosen order. The binding is the only one of the grant.
func newGrantRunEndFixture(t *testing.T) (*triggerSetupFixture, *grantFireStarter, *AutomationRunStore, *RunBinding, string) {
	t.Helper()
	f := newTriggerSetupFixture(t)
	grantID := f.newGrant(t, tsMSPA, nil)
	grant, err := f.grants.Get(context.Background(), tsMSPA, grantID)
	require.NoError(t, err)
	store := f.server.automationRunStore()
	require.NotNil(t, store)
	run, err := store.Begin(context.Background(), grant, tsClient1, triggerEventSource, "run-end/"+t.Name())
	require.NoError(t, err)
	starter := &grantFireStarter{s: f.server, grant: grant, trig: &trigger.Trigger{ID: "g"}}
	return f, starter, store, run, grantID
}

// finishedExecution returns an execution that has reached a terminal state.
func finishedExecution() *workflow.WorkflowExecution {
	exec := &workflow.WorkflowExecution{Status: workflow.StatusCompleted, Done: make(chan struct{})}
	close(exec.Done)
	return exec
}

// grantRunEnded reads whether the grant's only run binding has ended.
func grantRunEnded(t *testing.T, store *AutomationRunStore, grantID string) bool {
	t.Helper()
	runs, err := store.listForGrant(context.Background(), tsMSPA, grantID)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	return runs[0].Ended
}

// assertGrantRunStaysOpen checks for a while, off the test goroutine, that the grant's
// only run binding is not ended, then reads it once more on the test goroutine.
func assertGrantRunStaysOpen(t *testing.T, store *AutomationRunStore, grantID, msg string) {
	t.Helper()
	assert.Never(t, func() bool {
		runs, err := store.listForGrant(context.Background(), tsMSPA, grantID)
		return err == nil && len(runs) == 1 && runs[0].Ended
	}, 300*time.Millisecond, 20*time.Millisecond, msg)
	assert.False(t, grantRunEnded(t, store, grantID), msg)
}

// TestTriggerGrantFire_RunEndNotStartedAfterClose: once Close has begun, no run-end
// goroutine is counted or started, so a run that finishes afterwards leaves its
// binding open (it expires after MaxAutomationRunLifetime).
func TestTriggerGrantFire_RunEndNotStartedAfterClose(t *testing.T) {
	t.Parallel()
	f, starter, store, run, grantID := newGrantRunEndFixture(t)
	closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, f.server.Close(closeCtx))

	assert.False(t, f.server.trackGrantRunEnd(), "no run-end goroutine is counted after Close")
	starter.endRunWhenDone(context.Background(), store, run, finishedExecution())
	assertGrantRunStaysOpen(t, store, grantID, "a run-end that would start after Close does not end the binding")
}

// TestTriggerGrantFire_RunEndAndShutdownTogether: when the run has finished and
// shutdown has begun by the time the run-end goroutine looks, select may pick either
// case; whichever it picks, the binding is not ended. The same call with no shutdown
// ends it.
func TestTriggerGrantFire_RunEndAndShutdownTogether(t *testing.T) {
	t.Parallel()
	_, starter, store, run, grantID := newGrantRunEndFixture(t)
	exec := finishedExecution()
	shutdown, cancel := context.WithCancel(context.Background())
	cancel()

	// Each pass is a fresh select over two ready cases: a missing shutdown check
	// before the write ends the binding on about half of them.
	for i := 0; i < 64; i++ {
		starter.awaitRunEnd(context.Background(), shutdown, store, run, exec)
	}
	assert.False(t, grantRunEnded(t, store, grantID), "a run that ends as shutdown begins is not ended")

	starter.awaitRunEnd(context.Background(), context.Background(), store, run, exec)
	assert.True(t, grantRunEnded(t, store, grantID), "without shutdown the finished run is ended")
}

// TestTriggerGrantFire_RunEndCheckedAgainstShutdown: a run-end whose start reaches
// the gate after shutdown has begun is not counted, even while Close has not yet
// closed the gate.
func TestTriggerGrantFire_RunEndCheckedAgainstShutdown(t *testing.T) {
	t.Parallel()
	f, _, _, _, _ := newGrantRunEndFixture(t)
	require.NotNil(t, f.server.shutdownCancel)
	f.server.shutdownCancel()
	assert.False(t, f.server.trackGrantRunEnd(), "no run-end is counted once the shutdown context is cancelled")
}

// TestTriggerGrantFire_RunEndStartRacingClose: run-end starts that are at the gate
// when Close begins either see shutdown and start nothing, or are counted before Close
// waits; neither is left to end the binding. The test holds the gate so that both
// starts and Close meet there in a known order: the starts block on it, Close cancels
// the shutdown context and blocks on it, then the gate opens.
func TestTriggerGrantFire_RunEndStartRacingClose(t *testing.T) {
	f, starter, store, run, grantID := newGrantRunEndFixture(t)

	f.server.grantRunEndMu.Lock()
	counted := make(chan bool, 1)
	go func() {
		ok := f.server.trackGrantRunEnd()
		if ok {
			f.server.grantRunEndWG.Done()
		}
		counted <- ok
	}()
	started := make(chan struct{})
	go func() {
		defer close(started)
		starter.endRunWhenDone(context.Background(), store, run, finishedExecution())
	}()
	assert.Never(t, func() bool { return len(counted) > 0 }, 100*time.Millisecond, 10*time.Millisecond,
		"the shutdown check and the count are made under the gate")

	closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	closed := make(chan error, 1)
	go func() { closed <- f.server.Close(closeCtx) }()
	require.Eventually(t, func() bool { return f.server.shutdownContext().Err() != nil },
		5*time.Second, 5*time.Millisecond, "Close cancels the shutdown context")
	f.server.grantRunEndMu.Unlock()

	assert.False(t, <-counted, "a start that waited at the gate while Close began is not counted")
	<-started
	require.NoError(t, <-closed)
	assertGrantRunStaysOpen(t, store, grantID, "a run-end that waited at the gate while Close began does not end the binding")
}

// grantFireFixture is a fire fixture with a grant-bound trigger over client-1.
func newGrantFireFixture(t *testing.T, version *workflow.VersionedWorkflow) (*triggerFireFixture, *Principal, string) {
	t.Helper()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, version)
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("g", version.SemanticVersion.String(), grantID, tenantsScope(scClient1))))
	return f, alice, grantID
}

// TestTriggerGrantFire_GrantStates: an expired grant stops; a missing grant record
// refuses and stops only after five minutes; an unreadable grant refuses without a
// stop; a withdrawn approval refuses; a disabled owner stops.
func TestTriggerGrantFire_GrantStates(t *testing.T) {
	t.Parallel()
	t.Run("expired grant stops", func(t *testing.T) {
		f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
		g, err := f.grants.Get(context.Background(), tsMSPA, grantID)
		require.NoError(t, err)
		past := time.Now().Add(-time.Minute)
		g.ExpiresAt = &past
		require.NoError(t, f.grants.writeGrant(context.Background(), g))
		reason, got := f.fireScoped(t, alice, "g", nil)
		assert.Equal(t, trigger.FireReasonGrantExpired, reason)
		require.NotNil(t, got.Stopped)
		assert.Equal(t, trigger.FireReasonGrantExpired, got.Stopped.Reason)
	})
	t.Run("missing grant record stops after five minutes", func(t *testing.T) {
		f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
		require.NoError(t, f.grants.configs.DeleteConfig(context.Background(), grantConfigKey(tsMSPA, grantID)))
		reason, got := f.fireScoped(t, alice, "g", nil)
		assert.Equal(t, trigger.FireReasonGrantUnavailable, reason)
		assert.Nil(t, got.Stopped, "one missing read does not stop")
		at := time.Now().UTC().Add(-6 * time.Minute)
		require.NoError(t, f.mgr.RecordTriggerFire(context.Background(), "g", trigger.FireRecord{At: at, Outcome: trigger.FireOutcomeFailed, Reason: trigger.FireReasonStartFailed}, nil))
		require.NoError(t, f.mgr.RecordTriggerFire(context.Background(), "g", trigger.FireRecord{At: at, Outcome: trigger.FireOutcomeRefused, Reason: trigger.FireReasonGrantUnavailable}, nil))
		reason, got = f.fireScoped(t, alice, "g", nil)
		assert.Equal(t, trigger.FireReasonGrantUnavailable, reason)
		require.NotNil(t, got.Stopped, "missing for more than five minutes: stopped")
	})
	t.Run("unreadable grant refuses without a stop", func(t *testing.T) {
		f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
		require.NoError(t, f.grants.configs.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
			Key: grantConfigKey(tsMSPA, grantID), Data: []byte("{not json"), Format: cfgconfig.ConfigFormatJSON,
		}))
		reason, got := f.fireScoped(t, alice, "g", nil)
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
		assert.Nil(t, got.Stopped)
	})
	t.Run("version not approved for automation refuses", func(t *testing.T) {
		// A published version is approved for automation only while it requests
		// pre-approval; a stored grant trigger pinned to one that does not is refused.
		f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
		f.publishVersion(t, delayVersion("2.0.0", "v2"))
		f.storeRaw(t, "na", fmt.Sprintf(`,"owner":%q,"workflow_version":"2.0.0","workflow_hash":%q,"scope":{"mode":"tenants","tenants":[%q]},"authority":{"kind":"grant","grant_id":%q,"grant_tenant":%q}`,
			alice.ID, f.pinnedHash(t, "2.0.0"), scClient1, grantID, tsMSPA))
		reason, got := f.fireScoped(t, alice, "na", nil)
		assert.Equal(t, trigger.FireReasonVersionNotApproved, reason)
		assert.Nil(t, got.Stopped)
	})
	t.Run("owner disabled keeps running under a grant", func(t *testing.T) {
		f, alice, _ := newGrantFireFixture(t, approvedVersion("1.0.0"))
		f.mutatePerson(t, "ts-alice", func(a *account) { a.Disabled = true })
		reason, got := f.fireScoped(t, alice, "g", nil)
		assert.Empty(t, reason, "a disabled owner is not a reason under a grant either")
		assert.Nil(t, got.Stopped)
		assert.Equal(t, trigger.TriggerStatusActive, got.Status)
		assert.Equal(t, alice.ID, got.Owner)
		require.NotNil(t, got.LastFire)
		assert.Equal(t, trigger.FireOutcomeStarted, got.LastFire.Outcome)
	})
}

// TestTriggerGrantFire_RevokedMidRunStopsAtTheNextStep: a grant revoked while a
// trigger-started grant run is running stops that run at its next step, as for a
// route-started grant run (revoke ends the grant's runs; the run guard refuses). The
// revoke and the end are issued from a hook that runs straight after the run guard's
// step-1 grant read returned a valid grant, so step 1 is admitted and the guard call for
// step 2 is the first to see the stop, with no dependence on timing.
//
// A trigger-started run carries no run binding in its context, so the hooks count every
// grant read. The fire reads the grant once before the run starts (the fire-time check,
// authorizeRunStart), synchronously and before the engine is started; that read is
// skipped, and the next one is the guard's for step 1.
func TestTriggerGrantFire_RevokedMidRunStopsAtTheNextStep(t *testing.T) {
	t.Parallel()
	two := approvedVersion("1.0.0")
	two.Steps = []workflow.Step{delayStep("first", time.Millisecond), delayStep("second", time.Millisecond)}
	f, alice, grantID := newGrantFireFixture(t, two)
	hooks := installRunGuardHooks(t, f.server, f.grants, grantRead)

	stopped := false
	hooks.armAfterSkipping(1, func() {
		stopped = true
		// The hook runs on the engine's goroutine: assert, not require.
		_, err := f.grants.Revoke(context.Background(), tsMSPA, grantID, "admin")
		assert.NoError(t, err)
		_, err = f.server.automationRunStore().EndRunsForGrant(context.Background(), grantID)
		assert.NoError(t, err)
	})
	reason, got := f.fireScoped(t, alice, "g", nil)
	require.Empty(t, reason)
	require.Len(t, got.LastFire.Runs, 1)
	require.Empty(t, got.LastFire.Runs[0].ErrorReason)

	exec := waitDoneIn(t, f.engine, scClient1, got.LastFire.Runs[0].ExecutionID)
	assert.True(t, stopped, "the revoke was issued after step 1's guard read")
	assert.Equal(t, workflow.StatusCancelled, exec.GetStatus())
	assert.Contains(t, exec.Error, "run guard")
	assert.Equal(t, []string{"first"}, ranSteps(exec), "the second step does not run after the grant is revoked")
}

// TestTriggerGrantFire_SurvivesRestart: a grant-bound trigger comes back after the
// manager is re-created over the same store and fires as a grant run; the binding of the
// finished run is ended.
func TestTriggerGrantFire_SurvivesRestart(t *testing.T) {
	t.Parallel()
	f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
	firer := &trigger.Firer{Authorizer: f.server, Engine: f.engine, Auditor: f.server, Fanouts: f.firer.Fanouts}
	f.mgr = f.newFiringManager(firer)
	f.firer = firer
	require.NoError(t, f.mgr.Start(context.Background()))
	t.Cleanup(func() { _ = f.mgr.Stop(context.Background()) })
	got := f.stored(t, alice, "g")
	assert.Equal(t, trigger.AuthorityGrant, got.Authority.Kind)
	assert.Equal(t, grantID, got.Authority.GrantID)
	assert.Equal(t, tsMSPA, got.Authority.GrantTenant)
	reason, got := f.fireScoped(t, alice, "g", nil)
	require.Empty(t, reason)
	exec := waitDoneIn(t, f.engine, scClient1, got.LastFire.Runs[0].ExecutionID)
	assert.Equal(t, grantID, exec.Record.GrantID)
	require.Eventually(t, func() bool { return f.openGrantRuns(t, tsMSPA, grantID) == 0 }, 10*time.Second, 20*time.Millisecond)
}

// fireWithEventTenant fires trigger id as trusted ingress would after mapping the event
// to eventTenant, and returns the refusal reason and the stored trigger.
func (f *triggerFireFixture) fireWithEventTenant(t *testing.T, caller *Principal, id, eventTenant string, data map[string]interface{}) (string, *trigger.Trigger) {
	t.Helper()
	_, err := f.firer.Fire(trigger.WithEventTenant(context.Background(), eventTenant), &trigger.Trigger{ID: id}, data)
	reason := trigger.FireRefusalReason(err)
	if reason == "" {
		require.NoError(t, err)
	}
	return reason, f.stored(t, caller, id)
}

// TestTriggerFire_EventTenant: an event mapped to a client runs only there, for owner and
// grant authority; a tenant outside the scope refuses and nothing runs; a payload
// tenant_id changes nothing.
func TestTriggerFire_EventTenant(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, approvedVersion("1.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("own", "1.0.0", clientsScope())))
	grantID := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("gr", "1.0.0", grantID, clientsScope())))

	for _, id := range []string{"own", "gr"} {
		reason, got := f.fireWithEventTenant(t, alice, id, scClient1, map[string]interface{}{"tenant_id": scClient2})
		require.Empty(t, reason, id)
		assert.Equal(t, []string{scClient1}, got.LastFire.Targets, "%s: only the event's tenant runs", id)
		require.Len(t, got.LastFire.Runs, 1)
		assert.Equal(t, scClient1, f.executionTenant(t, scClient1, got.LastFire.Runs[0].ExecutionID))

		for _, outside := range []string{scClient9, tsMSPA} {
			before := f.executionCount(t)
			reason, _ := f.fireWithEventTenant(t, alice, id, outside, nil)
			assert.Equal(t, trigger.FireReasonEventTenantOutsideScope, reason, "%s: %s", id, outside)
			assert.Equal(t, before, f.executionCount(t))
		}
	}
}

// TestTriggerGrantFire_AuditUserIsTheGrant: a grant-authority fire is audited as the
// grant, with grant_id, under the trigger's tenant and on the target's copy.
func TestTriggerGrantFire_AuditUserIsTheGrant(t *testing.T) {
	t.Parallel()
	f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
	reason, _ := f.fireScoped(t, alice, "g", nil)
	require.Empty(t, reason)
	am := f.server.auditManager
	require.NoError(t, am.Flush(context.Background()))
	for _, tenantID := range []string{tsMSPA, scClient1} {
		entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tenantID})
		require.NoError(t, err)
		found := false
		for _, e := range entries {
			if e.Action == "trigger.fire" {
				found = true
				assert.Equal(t, grantID, e.UserID, tenantID)
				assert.Equal(t, business.AuditUserTypeAPI, e.UserType)
				assert.Equal(t, grantID, e.Details["grant_id"], tenantID)
				if tenantID == e.Details["trigger_tenant"] {
					assert.Equal(t, "grant", e.Details["runs_as"], "the full event shows the fire ran under a grant")
				}
			}
		}
		assert.True(t, found, tenantID)
	}
}

// TestTriggerGrantFire_TriggerTimeoutApplies: a grant-bound trigger's shorter timeout
// bounds the restricted run, as for the owner start.
func TestTriggerGrantFire_TriggerTimeoutApplies(t *testing.T) {
	t.Parallel()
	long := approvedVersion("1.0.0")
	long.Steps[0].Delay.Duration = 5 * time.Second
	f := newTriggerFireFixture(t)
	f.publishVersion(t, long)
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)
	tr := grantTrigger("short", "1.0.0", grantID, tenantsScope(scClient1))
	tr.Timeout = 200 * time.Millisecond
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), tr))
	reason, got := f.fireScoped(t, alice, "short", nil)
	require.Empty(t, reason)
	// Without the trigger's 200ms timeout the 5s delay would complete.
	exec := waitDoneIn(t, f.engine, scClient1, got.LastFire.Runs[0].ExecutionID)
	assert.NotEqual(t, workflow.StatusCompleted, exec.GetStatus(), "the trigger's timeout ends the run")
}

// TestTriggerGrantFire_GrantTenantMismatchIsUnavailable: a stored binding whose grant
// tenant is not where the grant lives is refused with grant_unavailable, not stopped.
func TestTriggerGrantFire_GrantTenantMismatchIsUnavailable(t *testing.T) {
	t.Parallel()
	f, alice, grantID := newGrantFireFixture(t, approvedVersion("1.0.0"))
	f.storeRaw(t, "mm", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q,"scope":{"mode":"tenants","tenants":[%q]},"authority":{"kind":"grant","grant_id":%q,"grant_tenant":%q}`,
		alice.ID, f.pinnedHash(t, "1.0.0"), scClient1, grantID, tsMSPB))
	reason, got := f.fireScoped(t, alice, "mm", nil)
	assert.Equal(t, trigger.FireReasonGrantUnavailable, reason)
	assert.Nil(t, got.Stopped)
}

// withNotifyEngine rebuilds the fixture's engine the way the controller builds it for
// notify (a client trusting rcv's own certificate).
func (f *triggerFireFixture) withNotifyEngine(t *testing.T, rcv *notifyReceiver) {
	t.Helper()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rcv.Certificate().Raw})
	client := workflow.NewHTTPClient(workflow.HTTPClientConfig{AllowPrivateNetworks: true, RootCAPEM: caPEM})
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithHTTPClient(client),
		workflow.WithContentPermissionLookup(workflowStepPermissionsIn(f.server.workflowHandler.configStore)))
	t.Cleanup(engine.Shutdown)
	f.engine, f.firer.Engine, f.server.workflowHandler.engine = engine, engine, engine
}

// TestTriggerGrantFire_NotifyFollowsTheVersionList: a trigger-started grant run acts with
// its version's permission list like any other trigger: a version whose list holds
// workflow:notify delivers its notify step, whatever the tenant's channel registry holds.
func TestTriggerGrantFire_NotifyFollowsTheVersionList(t *testing.T) {
	t.Parallel()
	rcv := newNotifyReceiver(t)
	f := newTriggerFireFixture(t)
	f.withNotifyEngine(t, rcv)
	vw := approvedVersion("1.0.0")
	vw.Steps = []workflow.Step{notifyRunStep(rcv.URL)}
	f.publishVersion(t, vw)
	cs := f.server.workflowHandler.configStore
	setWorkflowPerms(t, cs, tsMSPA, storedWorkflow(t, cs, tsMSPA, vw.Name, "1.0.0"), "workflow:notify")
	alice := f.person(t, "ts-alice", tsMSPA, false, grantPerms...)
	grantID := f.newGrant(t, tsMSPA, nil)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), grantTrigger("n", "1.0.0", grantID, tenantsScope(scClient1))))

	reason, got := f.fireScoped(t, alice, "n", nil)
	require.Empty(t, reason)
	exec := waitDoneIn(t, f.engine, scClient1, got.LastFire.Runs[0].ExecutionID)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), "%v", exec.GetError())
	require.Len(t, rcv.received(), 1, "delivered: the list allows notify and no channel rule applies")
}

// scriptTriggerFixture is the grant route's workflow-run fixture (real script library,
// content approvals, the server's script approver on the engine's script executor, a
// recording execution queue and a client-1 steward) with a trigger manager whose Firer
// uses that engine, and a grant-bound trigger pinned to a published version of a
// workflow whose only step runs wfRunScript 1.0.0 on the client-1 steward.
type scriptTriggerFixture struct {
	*workflowRunFixture
	firer  *trigger.Firer
	script *script.VersionedScript
}

func newScriptTriggerFixture(t *testing.T) *scriptTriggerFixture {
	t.Helper()
	f := newWorkflowRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeApprove)
	vs := f.publish(t, runMSP, wfRunScript, requestedBody, nil)

	// A published, automation-requesting version of the workflow in msp-a.
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	f.srv.SetWebAuthn(wa)
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: "wf-publisher", TenantID: runMSP, Permissions: []string{workflow.PublishPermission}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	priv, pubKey := generateSyntheticCredential(t)
	injectSignCredential(t, f.srv, "wf-publisher", []byte("wf-publish-cred"), pubKey, 0)
	pub := &rootPublishFixture{tenant: runMSP, publishFixture: &publishFixture{server: f.srv, handler: f.srv.workflowHandler,
		username: "wf-publisher", priv: priv, credID: []byte("wf-publish-cred"), store: workflow.NewWorkflowStore(f.trip, runMSP)}}
	pub.publish(t, versionedWorkflow(t, "publish-wf", "1.0.0", nil, f.scriptStep("collect", wfRunScript, "1.0.0")))
	sv, err := workflow.ParseSemanticVersion("1.0.0")
	require.NoError(t, err)
	stored, err := pub.store.GetWorkflow(context.Background(), "publish-wf", *sv)
	require.NoError(t, err)
	require.NotNil(t, stored.Publication)
	hash, err := workflow.CanonicalWorkflowHash(stored)
	require.NoError(t, err)

	rec = postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: "trig-owner", TenantID: runMSP, Permissions: []string{"workflow:execute"}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	owner := testAccountID(t, f.srv, "trig-owner")

	ts := pkgtesting.SetupTestStorage(t).GetTriggerStore()
	firer := &trigger.Firer{Authorizer: f.srv, Engine: f.engine, Auditor: f.srv, Fanouts: workflow.NewRunFanoutStore(f.raw, nil)}
	mgr := trigger.NewControllerTriggerManager(nil, firerTrigger{f: firer})
	mgr.SetPersistence(ts, f.srv.secretStore)
	firer.Recorder = mgr
	// As in the composition root, the trigger manager that fires is the workflow
	// handler's: a running trigger run re-reads its trigger through it (Epic #6900).
	f.srv.workflowHandler.triggerManager = mgr
	now := time.Now().UTC()
	payload := fmt.Sprintf(`{"v":2,"trigger":{"id":"s","name":"s","type":"manual","workflow_name":"publish-wf","owner":%q,"workflow_version":"1.0.0","workflow_hash":%q,"scope":{"mode":"tenants","tenants":[%q]},"authority":{"kind":"grant","grant_id":%q,"grant_tenant":%q}}}`,
		owner, hash, runClient1, f.grant.ID, runMSP)
	require.NoError(t, ts.StoreTrigger(context.Background(), &business.TriggerRecord{ID: "s", TenantID: runMSP, Name: "s", Type: "manual",
		Status: "active", WorkflowName: "publish-wf", CreatedAt: now, UpdatedAt: now, ConfigPayload: []byte(payload)}))
	return &scriptTriggerFixture{workflowRunFixture: f, firer: firer, script: vs}
}

// fire fires the trigger and returns its finished execution in client-1.
func (f *scriptTriggerFixture) fire(t *testing.T) *workflow.WorkflowExecution {
	t.Helper()
	exec, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: "s"}, nil)
	require.NoError(t, err)
	require.NotNil(t, exec.Record)
	assert.Equal(t, workflow.RunAuthorityGrant, exec.Record.Authority)
	assert.Equal(t, f.grant.ID, exec.Record.GrantID)
	return f.waitStatus(t, exec.ID, finished)
}

// TestTriggerGrantFire_ScriptStepNeedsItsApproval: a grant-bound trigger's restricted run
// queues an approved script for the target's steward, pinned and guarded by its grant run;
// a script whose approval is missing is refused by the script approver at the step (the
// run starts, its script step fails) and nothing is queued.
func TestTriggerGrantFire_ScriptStepNeedsItsApproval(t *testing.T) {
	t.Parallel()
	t.Run("approved script is queued for the target", func(t *testing.T) {
		f := newScriptTriggerFixture(t)
		f.approve(t, runMSP, f.script)
		ex := f.fire(t)
		// The fixture has no steward answering, so the step ends at its result wait, as in
		// the grant route's tests; the recorded queue entry is the evidence it was queued.
		assert.Equal(t, workflow.StatusFailed, ex.Status)
		assert.Contains(t, ex.Error, "timed out waiting for script results")
		recorded := f.enqueued(f.c1Steward)
		require.Len(t, recorded, 1, "one command queued for the client-1 steward")
		meta := recorded[0].Metadata
		assert.Equal(t, runMSP, meta[script.MetaPinOwnerTenant])
		assert.Equal(t, "1.0.0", meta[script.MetaPinVersion])
		assert.Equal(t, script.ScriptApprovalHash(runMSP, f.script), meta[script.MetaPinApprovalHash])
		assert.NotEmpty(t, meta[script.MetaGuardRunID], "the queued command dies with the trigger's grant run")
	})
	t.Run("unapproved script is refused at the step", func(t *testing.T) {
		f := newScriptTriggerFixture(t)
		ex := f.fire(t)
		assert.Equal(t, workflow.StatusFailed, ex.Status, "the workflow is approved, the script is not")
		assert.Contains(t, ex.Error, "pending approval")
		assert.Zero(t, f.queue2.GetTotalQueueDepth(), "nothing was queued")
		assert.Empty(t, f.enqueued(f.c1Steward))
	})
}
