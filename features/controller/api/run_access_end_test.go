// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/dispatcher"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A run's access ends when it reports done, when its timeout passes, when the send to
// the steward fails, and on any revocation of its origin, also for a run that already
// fired; a relay call after that is refused (Epic #6900). These tests drive the real
// server (accounts, API keys, tenant tree, automation grants, triggers), a real SQLite
// run store, the real execution queue, dispatcher, relay handler and workflow engine.
// The origin check is the server's RunOriginLive, the liveness part of the one start
// check, wired into the dispatcher, the relay and the engine as production wires it.
// No wait here has a window of its own (see await): every commit of the file-backed
// stores is an fsync, whose cost on a loaded runner is unbounded in practice.

// accessFixture is the trigger fire fixture plus the run's dispatch and relay chain.
type accessFixture struct {
	*triggerFireFixture
	dbPath string
	qstore script.QueueStore
	store  *controllerrun.RunStoreSQL
	runs   *controllerrun.Manager
	queue  *script.ExecutionQueue
	cp     *sendSwitch
	d      *dispatcher.Dispatcher
	relay  *relayScopeEnv
	// state is the steward store behind the relay's real lockdown predicate; it
	// outlives a restart, as the durable steward store does.
	state *relayStewardState
	seq   int
	// library, vs and wf are the library script the runs' entries pin and the
	// workflow version whose list, with the script's, gives them steward:list.
	library *script.TenantScriptRepository
	vs      *script.VersionedScript
	wf      *script.ContentScopeWorkflow
	// hold, when armed, stops the engine right after its next origin check: the step
	// is admitted and has not finished until the test lets it go.
	hold atomic.Pointer[stepHold]
}

func newAccessFixture(t *testing.T) *accessFixture {
	t.Helper()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, approvedVersion("1.0.0"))
	a := &accessFixture{triggerFireFixture: f, dbPath: filepath.Join(t.TempDir(), "runs.db"), qstore: script.NewInMemoryQueueStore(),
		state: newRelayStewardState(t)}
	cs := f.server.PrivilegeStore()
	var err error
	a.library, err = script.NewTenantScriptRepository(cs)
	require.NoError(t, err)
	_, err = a.library.Publish(context.Background(), tsMSPA, script.PublishInput{
		Metadata: script.PublishMetadata{ID: "access-probe", Name: "access-probe", Version: "1.0.0",
			Platform: []string{"linux"}, Shell: script.ShellBash},
		Content: "#!/bin/bash\ncfgms_api GET /api/v1/stewards\n",
	}, script.PublishOptions{BeforeStore: func(*script.VersionedScript) error { return nil }})
	require.NoError(t, err)
	a.vs, err = a.library.GetForTenant(tsMSPA, "access-probe", "1.0.0")
	require.NoError(t, err)
	setScriptPerms(t, cs, tsMSPA, a.vs, "steward:list")
	sv, err := workflow.ParseSemanticVersion("1.0.0")
	require.NoError(t, err)
	vw := &workflow.VersionedWorkflow{Workflow: workflow.Workflow{Name: "access-wf"}, SemanticVersion: *sv}
	setWorkflowPerms(t, cs, tsMSPA, vw, "steward:list")
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	a.wf = &script.ContentScopeWorkflow{OwnerTenant: tsMSPA, ID: "access-wf", Version: "1.0.0", ContentHash: hash}
	// The real check; an armed hold keeps its answer back until the test releases it.
	f.engine.SetRunOriginCheck(func(ctx context.Context, origin business.RunOrigin, tenantID string) (string, error) {
		reason, err := f.server.RunOriginLive(ctx, origin, tenantID)
		if h := a.hold.Swap(nil); h != nil {
			close(h.admitted)
			<-h.release
		}
		return reason, err
	})
	a.start(t)
	return a
}

// start builds the run store, queue, dispatcher and relay handler over the fixture's
// run database file and queue store. Called again after stop it models a controller
// restart: nothing of the run survives but what those durable stores and the server's
// stores (accounts, keys, grants, triggers) hold.
func (a *accessFixture) start(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	store, err := controllerrun.NewRunStoreSQLFromDSN(a.dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, store.Init(ctx))
	a.store = store
	a.queue = script.NewExecutionQueue(script.NewExecutionMonitor(), time.Hour, a.qstore, a.library, time.Hour)
	a.queue.SetAPIScopeLookup(a.server.ContentAPIScope)
	t.Cleanup(a.queue.Stop)
	a.runs = controllerrun.NewManager(store, a.queue)

	a.cp = &sendSwitch{}
	a.d, err = dispatcher.New(&dispatcher.Config{Queue: a.queue, ControlPlane: a.cp, PollInterval: 24 * time.Hour,
		Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	a.d.SetGrantManager(a.runs)
	a.d.SetRunCompletionSink(a.runs)
	a.d.SetRunOriginChecker(a.server)
	a.runs.SetDeviceLockReleaser(a.d)
	require.NoError(t, a.d.Start(ctx))
	t.Cleanup(a.d.Stop)

	relayCP := &recordingControlPlane{}
	h := NewRelayHandler(relayCP, a.runs, a.server.GetRouter(), nil, logging.NewNoopLogger())
	h.SetLockdownChecker(a.state.lockdown)
	h.SetRunPermissionFilter(a.server)
	h.SetRunOriginChecker(a.server)
	a.relay = &relayScopeEnv{srv: a.server, cp: relayCP, runs: a.runs, handler: h, state: a.state}
}

// restart stops the dispatcher and starts the chain again over the same stores.
func (a *accessFixture) restart(t *testing.T) {
	t.Helper()
	a.d.Stop()
	a.queue.Stop()
	a.start(t)
}

// device registers a steward of tsMSPA. Each run gets its own: a device runs one
// execution at a time.
func (a *accessFixture) device(t *testing.T) string {
	t.Helper()
	a.seq++
	id := registerStewardInTenant(t, a.server.controllerService, tsMSPA,
		map[string]string{"hostname": fmt.Sprintf("access-%d", a.seq), "os": "linux"})
	a.state.register(t, id)
	return id
}

// accessRun is one queued execution of a run in tsMSPA, tracked as a run's job.
type accessRun struct {
	device, execID, jobID string
}

// queueRun queues, for origin, one execution on device that needs steward:list on the
// relay, as a run's script step does (the entry records the run's origin), and records
// its run and job.
func (a *accessFixture) queueRun(t *testing.T, device string, origin business.RunOrigin, timeout time.Duration) accessRun {
	t.Helper()
	a.seq++
	r := accessRun{device: device, execID: fmt.Sprintf("acc-exec-%d", a.seq), jobID: fmt.Sprintf("acc-job-%d", a.seq)}
	runID := fmt.Sprintf("acc-run-%d", a.seq)
	now := time.Now().UTC()
	require.NoError(t, a.store.CreateRun(&controllerrun.RunRecord{RunID: runID, TenantID: tsMSPA,
		Status: controllerrun.RunStatusRunning, JobCount: 1, CreatedAt: now}))
	require.NoError(t, a.store.CreateJob(&controllerrun.JobRecord{JobID: r.jobID, RunID: runID, DeviceID: device,
		ExecutionID: r.execID, Status: controllerrun.JobStatusPending, CreatedAt: now}))
	qe := (&script.QueuedExecution{
		ExecutionID: r.execID, ScriptID: "access-probe", ScriptRef: "access-probe", Shell: script.ShellBash, Timeout: timeout,
		Parameters: map[string]string{"n": r.execID},
		Metadata: map[string]interface{}{
			"tenant_id":       tsMSPA,
			"workflow_run_id": runID,
			"job_id":          r.jobID,
		},
	}).WithPinStepScope(tsMSPA, "1.0.0", script.ScriptApprovalHash(tsMSPA, a.vs), a.wf).WithOrigin(origin)
	require.NoError(t, a.queue.QueueStepExecution(script.NewStepCapability(), device, qe))
	return r
}

// dispatchRunning dispatches r and waits until its grant is live: the script runs on
// the steward and may call the relay.
func (a *accessFixture) dispatchRunning(t *testing.T, r accessRun) {
	t.Helper()
	a.d.OnHeartbeat(r.device)
	await(t, 10*time.Millisecond, func() bool {
		_, err := a.runs.LookupGrant(r.device, r.execID)
		return err == nil
	}, "the dispatcher created the run's grant")
	await(t, 10*time.Millisecond, func() bool { return len(a.sentTo(r.device)) > 0 }, "the dispatcher sent the run")
}

func (a *accessFixture) relayCall(t *testing.T, r accessRun) int {
	t.Helper()
	return a.relay.call(t, r.device, r.execID, http.MethodGet, "/api/v1/stewards", "").status
}

// sentTo lists the commands the dispatcher sent to device.
func (a *accessFixture) sentTo(device string) []*cpTypes.SignedCommand {
	var out []*cpTypes.SignedCommand
	for _, c := range a.cp.SentCommands() {
		if c.Command.StewardID == device {
			out = append(out, c)
		}
	}
	return out
}

func (a *accessFixture) job(t *testing.T, r accessRun) *controllerrun.JobRecord {
	t.Helper()
	jobs, err := a.store.ListRunJobs(strings.Replace(r.jobID, "acc-job-", "acc-run-", 1))
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	return jobs[0]
}

// accessOrigin is one origin kind of a run and the revocations that end it.
type accessOrigin struct {
	origin business.RunOrigin
	revoke func(t *testing.T)
	reason string
}

// origins builds, for each origin kind and each way it is revoked, a live origin of a
// run in tsMSPA and the act that revokes it. Each case has its own person, key,
// trigger or grant, so the cases share one fixture.
func (a *accessFixture) origins(t *testing.T) map[string]accessOrigin {
	t.Helper()
	ctx := context.Background()
	out := map[string]accessOrigin{}
	person := func(name string) (*Principal, business.RunOrigin) {
		p := a.person(t, "acc-"+name, tsMSPA, false, setupPerms...)
		return p, business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID, StartedAt: time.Now().UTC()}
	}
	_, o := person("disabled")
	out["person disabled"] = accessOrigin{o, func(t *testing.T) {
		a.mutatePerson(t, "acc-disabled", func(acct *account) { acct.Disabled = true })
	}, runReasonPersonDisabled}
	_, o = person("lost")
	out["person lost workflow:execute"] = accessOrigin{o, func(t *testing.T) {
		a.mutatePerson(t, "acc-lost", func(acct *account) { acct.Permissions = []string{"workflow:read"} })
	}, runStartReasonNotPermitted}

	key, err := a.server.generateEphemeralKey("acc-key", []string{"workflow:execute"}, time.Hour, tsMSPA)
	require.NoError(t, err)
	out["api key deleted"] = accessOrigin{business.RunOrigin{Kind: business.RunOriginAPIKey, ID: key.ID}, func(t *testing.T) {
		require.NoError(t, a.server.deleteAPIKeyRecord(ctx, tsMSPA, key.recordRef))
	}, runReasonKeyRevoked}

	trig := func(name string) (*Principal, business.RunOrigin) {
		owner, _ := person("owner-" + name)
		require.NoError(t, a.mgr.CreateTrigger(ctxFor(owner, tsMSPA), setupTrigger("acc-"+name, "1.0.0", nil)))
		stored := a.stored(t, owner, "acc-"+name)
		return owner, *trigger.RunOrigin(stored, nil, time.Now())
	}
	owner, o := trig("disable")
	out["trigger disabled"] = accessOrigin{o, func(t *testing.T) {
		require.NoError(t, a.mgr.DisableTrigger(ctxFor(owner, tsMSPA), "acc-disable"))
	}, trigger.FireReasonTriggerNotActive}
	delOwner, o := trig("delete")
	out["trigger deleted"] = accessOrigin{o, func(t *testing.T) {
		require.NoError(t, a.mgr.DeleteTrigger(ctxFor(delOwner, tsMSPA), "acc-delete"))
	}, runReasonTriggerDeleted}
	_, o = trig("claim")
	claimer, _ := person("claimer")
	out["trigger claimed by someone else"] = accessOrigin{o, func(t *testing.T) {
		_, err := a.mgr.ClaimTrigger(ctxFor(claimer, tsMSPA), "acc-claim", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
		require.NoError(t, err)
	}, runReasonTriggerReclaimed}
	revokedOwner, o := trig("ownerrev")
	out["trigger owner's set-up revoked"] = accessOrigin{o, func(t *testing.T) {
		// An owner's access change alone keeps the trigger's runs going; revoking what
		// the owner set up ends them (the trigger is made inactive).
		revokeSetUp(t, a.mgr, revokedOwner.ID)
	}, trigger.FireReasonTriggerNotActive}

	grantID := a.newGrant(t, tsMSPA, nil)
	out["grant revoked"] = accessOrigin{business.RunOrigin{Kind: business.RunOriginGrant, ID: grantID, Tenant: tsMSPA}, func(t *testing.T) {
		_, err := a.grants.Revoke(ctx, tsMSPA, grantID, "admin")
		require.NoError(t, err)
	}, trigger.FireReasonGrantRevoked}
	return out
}

// TestRunAccessEnds_WhenTheRunReportsDone: the steward's completion ends the grant; a
// relay call after it is refused.
func TestRunAccessEnds_WhenTheRunReportsDone(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	origin := a.origins(t)["person disabled"].origin
	r := a.queueRun(t, a.device(t), origin, 5*time.Minute)
	a.dispatchRunning(t, r)
	require.Equal(t, http.StatusOK, a.relayCall(t, r), "a running run is served")

	require.NoError(t, a.cp.TriggerEvent(context.Background(), &cpTypes.Event{
		Type: cpTypes.EventScriptCompleted, StewardID: r.device, Timestamp: time.Now(),
		Details: map[string]interface{}{"execution_id": r.execID, "exit_code": float64(0), "stdout": "done"},
	}))
	assert.Equal(t, http.StatusForbidden, a.relayCall(t, r), "a relay call after done is refused")
	_, err := a.runs.LookupGrant(r.device, r.execID)
	assert.ErrorIs(t, err, controllerrun.ErrGrantConsumed)
	assert.Equal(t, controllerrun.JobStatusCompleted, a.job(t, r).Status)
}

// TestRunAccessEnds_WhenItsTimeoutPasses: the grant lives exactly the execution's
// timeout; a relay call after it is refused. The device lock sweep, which ends the
// grant for good, then frees the device.
func TestRunAccessEnds_WhenItsTimeoutPasses(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	origin := a.origins(t)["person disabled"].origin
	r, grant := a.servedWithinTimeout(t, origin)

	await(t, 50*time.Millisecond, func() bool {
		_, err := a.runs.LookupGrant(r.device, r.execID)
		return errors.Is(err, controllerrun.ErrGrantNotFound)
	}, "the grant expires with the execution's timeout")
	assert.False(t, time.Now().Before(grant.ExpiresAt), "the grant was gone only once its timeout had passed")
	assert.Equal(t, http.StatusForbidden, a.relayCall(t, r), "a relay call after the timeout is refused")
}

// servedWithinTimeout dispatches a run with a short timeout and returns it once a
// relay call was served while its grant lived. The expiry is real wall-clock time,
// so a slow runner can use up the whole timeout before the call is answered; that
// attempt proves nothing either way, and it is repeated with twice the timeout. A
// refusal before the grant's expiry fails the test.
func (a *accessFixture) servedWithinTimeout(t *testing.T, origin business.RunOrigin) (accessRun, *controllerrun.ExecutionGrant) {
	t.Helper()
	for timeout := time.Second; timeout <= 5*time.Minute; timeout *= 2 {
		r := a.queueRun(t, a.device(t), origin, timeout)
		a.d.OnHeartbeat(r.device)
		// The send follows the grant's creation, and stays visible after it expired.
		await(t, 10*time.Millisecond, func() bool { return len(a.sentTo(r.device)) > 0 }, "the dispatcher sent the run")
		grant, err := a.runs.LookupGrant(r.device, r.execID)
		if errors.Is(err, controllerrun.ErrGrantNotFound) {
			continue
		}
		require.NoError(t, err)
		require.Equal(t, timeout, grant.ExpiresAt.Sub(grant.CreatedAt), "the grant lives exactly the execution's timeout")
		status := a.relayCall(t, r)
		if status != http.StatusOK && !time.Now().Before(grant.ExpiresAt) {
			continue
		}
		require.Equal(t, http.StatusOK, status, "served while the grant lives")
		return r, grant
	}
	require.FailNow(t, "no relay call was answered within the run's timeout")
	return accessRun{}, nil
}

// TestRunAccessEnds_WhenTheSendFails: a command that could not be sent leaves no usable
// grant; a relay call for it is refused.
func TestRunAccessEnds_WhenTheSendFails(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	origin := a.origins(t)["person disabled"].origin
	r := a.queueRun(t, a.device(t), origin, 5*time.Minute)
	a.cp.fail.Store(true)
	a.d.OnHeartbeat(r.device)
	await(t, 10*time.Millisecond, func() bool {
		_, err := a.runs.LookupGrant(r.device, r.execID)
		return errors.Is(err, controllerrun.ErrGrantConsumed)
	}, "the failed send ended the grant")
	assert.Equal(t, http.StatusForbidden, a.relayCall(t, r), "a relay call after a failed send is refused")
	assert.Empty(t, a.sentTo(r.device))
}

// TestRunAccessEnds_RevokedWhileQueued: for each origin kind and each revocation, a run
// whose origin is revoked while its command waits in the queue is never sent: the entry
// is cancelled, no grant is created, nothing reaches the steward, and the job records
// why. An entry of a live origin on the same fixture is sent.
func TestRunAccessEnds_RevokedWhileQueued(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	for name, c := range a.origins(t) {
		t.Run(name, func(t *testing.T) {
			r := a.queueRun(t, a.device(t), c.origin, 5*time.Minute)
			c.revoke(t)
			a.d.OnHeartbeat(r.device)
			await(t, 10*time.Millisecond, func() bool {
				state, err := a.queue.ActiveEntryState(r.device, r.execID)
				return err == nil && state == ""
			}, "the queued entry is cancelled")
			assert.Empty(t, a.sentTo(r.device), "nothing is sent to the steward")
			_, err := a.runs.LookupGrant(r.device, r.execID)
			assert.ErrorIs(t, err, controllerrun.ErrGrantNotFound, "no grant is created")
			assert.Equal(t, http.StatusForbidden, a.relayCall(t, r))
			// The entry is removed first, then its job is ended: wait for the job.
			await(t, 10*time.Millisecond, func() bool { return a.job(t, r).Status == controllerrun.JobStatusFailed }, "the job records that it was not delivered")
			job := a.job(t, r)
			assert.Equal(t, controllerrun.ResultCodeNotDelivered, job.ResultCode)
			assert.Equal(t, script.ReasonOriginRevoked, job.Stderr, "a reader sees the generic reason")
			reason, err := a.server.RunOriginLive(context.Background(), c.origin, tsMSPA)
			require.NoError(t, err)
			assert.Equal(t, c.reason, reason, "the check's reason, which is logged")
			assert.NotContains(t, job.Stderr, tsMSPA, "the reason names no tenant")
		})
	}
	t.Run("a live origin is sent", func(t *testing.T) {
		p := a.person(t, "acc-live", tsMSPA, false, setupPerms...)
		r := a.queueRun(t, a.device(t), business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID}, 5*time.Minute)
		a.dispatchRunning(t, r)
		await(t, 10*time.Millisecond, func() bool { return len(a.sentTo(r.device)) == 1 }, "the command is sent")
	})
}

// TestRunAccessEnds_RevokedWhileRunning: for each origin kind and each revocation, a run
// already sent to its steward loses its relay access at once: the next relay call is
// refused and ends the grant for good. The script on the endpoint is not killed: no
// command follows the one execute_script, its entry stays dispatched, and the steward's
// later report is still recorded.
func TestRunAccessEnds_RevokedWhileRunning(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	for name, c := range a.origins(t) {
		t.Run(name, func(t *testing.T) {
			r := a.queueRun(t, a.device(t), c.origin, 5*time.Minute)
			a.dispatchRunning(t, r)
			require.Equal(t, http.StatusOK, a.relayCall(t, r), "served while the origin is live")

			c.revoke(t)
			assert.Equal(t, http.StatusForbidden, a.relayCall(t, r), "refused once the origin is revoked")
			_, err := a.runs.LookupGrant(r.device, r.execID)
			assert.ErrorIs(t, err, controllerrun.ErrGrantConsumed, "the refusal ended the grant for good")

			sent := a.sentTo(r.device)
			require.Len(t, sent, 1, "nothing follows the execute_script: the running script is not killed")
			assert.Equal(t, cpTypes.CommandExecuteScript, sent[0].Command.Type)
			state, err := a.queue.ActiveEntryState(r.device, r.execID)
			require.NoError(t, err)
			assert.Equal(t, script.QueueStateDispatched, state, "the execution is still running on the steward")

			require.NoError(t, a.cp.TriggerEvent(context.Background(), &cpTypes.Event{
				Type: cpTypes.EventScriptCompleted, StewardID: r.device, Timestamp: time.Now(),
				Details: map[string]interface{}{"execution_id": r.execID, "exit_code": float64(0)},
			}))
			assert.Equal(t, controllerrun.JobStatusCompleted, a.job(t, r).Status, "the steward's report is recorded")
		})
	}
}

// TestRunAccessEnds_ControllerRestartDuringARun: the run store, the queue and the
// server's stores are durable; after a restart (a new run store, queue, dispatcher and
// relay handler over the same files) a revoked origin is still refused and a live one
// still served, for a running run's relay and for a queued run's dispatch.
func TestRunAccessEnds_ControllerRestartDuringARun(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	cases := a.origins(t)
	live := a.person(t, "acc-survivor", tsMSPA, false, setupPerms...)
	liveOrigin := business.RunOrigin{Kind: business.RunOriginPerson, ID: live.ID}
	revoked := cases["trigger disabled"]

	runningLive := a.queueRun(t, a.device(t), liveOrigin, 5*time.Minute)
	runningRevoked := a.queueRun(t, a.device(t), revoked.origin, 5*time.Minute)
	a.dispatchRunning(t, runningLive)
	a.dispatchRunning(t, runningRevoked)
	queuedLive := a.queueRun(t, a.device(t), liveOrigin, 5*time.Minute)
	queuedRevoked := a.queueRun(t, a.device(t), revoked.origin, 5*time.Minute)
	revoked.revoke(t)

	a.restart(t)

	assert.Equal(t, http.StatusOK, a.relayCall(t, runningLive), "a live origin is still served after the restart")
	assert.Equal(t, http.StatusForbidden, a.relayCall(t, runningRevoked), "a revoked origin is still refused after the restart")
	_, err := a.runs.LookupGrant(runningRevoked.device, runningRevoked.execID)
	assert.ErrorIs(t, err, controllerrun.ErrGrantConsumed)

	a.dispatchRunning(t, queuedLive)
	assert.Equal(t, http.StatusOK, a.relayCall(t, queuedLive))
	a.d.OnHeartbeat(queuedRevoked.device)
	await(t, 10*time.Millisecond, func() bool {
		state, err := a.queue.ActiveEntryState(queuedRevoked.device, queuedRevoked.execID)
		return err == nil && state == ""
	}, "the revoked run's queued entry is cancelled after the restart")
	assert.Empty(t, a.sentTo(queuedRevoked.device))
}

// TestRunAccessEnds_RelayFailsClosed: a grant with no known origin (stored before
// origins were recorded) is refused and ended; an origin check that cannot be made
// answers 503 and keeps the grant; an unwired check answers 503.
func TestRunAccessEnds_RelayFailsClosed(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	device := a.device(t)
	require.NoError(t, a.runs.CreateGrant(device, tsMSPA, "acc-no-origin", []string{"steward:list"}, time.Hour, business.RunOrigin{}))
	r := accessRun{device: device, execID: "acc-no-origin"}
	assert.Equal(t, http.StatusForbidden, a.relayCall(t, r))
	_, err := a.runs.LookupGrant(device, r.execID)
	assert.ErrorIs(t, err, controllerrun.ErrGrantConsumed, "a grant with no known origin is ended")

	p := a.person(t, "acc-outage", tsMSPA, false, setupPerms...)
	origin := business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID}
	require.NoError(t, a.runs.CreateGrant(device, tsMSPA, "acc-outage", []string{"steward:list"}, time.Hour, origin))
	r = accessRun{device: device, execID: "acc-outage"}
	store := a.server.secretStore
	a.server.secretStore = nil // the account store cannot be read
	assert.Equal(t, http.StatusServiceUnavailable, a.relayCall(t, r), "an origin that cannot be checked is not served")
	a.server.secretStore = store
	_, err = a.runs.LookupGrant(device, r.execID)
	assert.NoError(t, err, "an outage does not end the grant")
	assert.Equal(t, http.StatusOK, a.relayCall(t, r))

	a.relay.handler.SetRunOriginChecker(nil)
	assert.Equal(t, http.StatusServiceUnavailable, a.relayCall(t, r), "no origin check wired, nothing served")
}

// twoStepVersion is a version of the fixture workflow with two steps, each of which
// marks that it ran.
func twoStepVersion(version string) *workflow.VersionedWorkflow {
	vw := publishTestWorkflow(version)
	vw.Steps = []workflow.Step{
		{Name: "first", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Millisecond, Message: "first"}},
		{Name: "second", Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Millisecond, Message: "second"}},
	}
	return vw
}

// stepHold is one armed stop of the engine at a step's origin check.
type stepHold struct{ admitted, release chan struct{} }

// holdNextStep arms the hold before a run starts. wait returns once the run's first
// step is admitted; release lets it run, so whatever the test does in between
// happens before the next step's check, however long it takes.
func (a *accessFixture) holdNextStep(t *testing.T) (wait, release func()) {
	t.Helper()
	h := &stepHold{admitted: make(chan struct{}), release: make(chan struct{})}
	a.hold.Store(h)
	release = sync.OnceFunc(func() { close(h.release) })
	// Runs before the engine's shutdown, which waits for the held run.
	t.Cleanup(release)
	return func() {
		t.Helper()
		select {
		case <-h.admitted:
		case <-testContext(t).Done():
			require.FailNow(t, "the first step's origin check was never made")
		}
	}, release
}

// TestRunAccessEnds_RevokedRunStopsBeforeItsNextStep: a workflow run whose origin is
// revoked while a step runs does not run its next step, for a trigger's run (fired
// through the real fire path), a person's run and a grant's run. The run ends cancelled
// with the reason, which names no tenant.
func TestRunAccessEnds_RevokedRunStopsBeforeItsNextStep(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	a.publishVersion(t, twoStepVersion("2.0.0"))
	vw := a.loadVersion(t, "2.0.0")
	start := func(t *testing.T, origin business.RunOrigin) *workflow.WorkflowExecution {
		ctx := context.WithValue(context.Background(), ctxkeys.TenantID, tsMSPA)
		ctx = workflow.WithRunRecord(ctx, workflow.RunRecord{StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: origin.ID},
			Authority: workflow.RunAuthorityCaller, Version: "2.0.0", Origin: &origin})
		exec, err := a.engine.ExecuteWorkflow(workflow.WithExecutingVersion(ctx, vw), vw.Workflow, nil)
		require.NoError(t, err)
		return exec
	}
	check := func(t *testing.T, exec *workflow.WorkflowExecution, reason string) {
		done := waitDone(t, a.engine, exec.ID)
		assert.Equal(t, workflow.StatusCancelled, done.Status)
		assert.Equal(t, []string{"first"}, firedSteps(done), "the step running at the revocation finished; the next did not run")
		assert.Contains(t, done.Error, workflow.ErrRunOriginRevoked.Error(), "a reader sees the generic reason")
		assert.NotContains(t, done.Error, reason, "the code is logged, not shown")
		assert.NotContains(t, done.Error, tsMSPA)
		origin, named := exec.Record.RunOrigin()
		require.True(t, named)
		got, err := a.server.RunOriginLive(context.Background(), origin, tsMSPA)
		require.NoError(t, err)
		assert.Equal(t, reason, got, "the check's reason")
	}

	t.Run("trigger", func(t *testing.T) {
		owner := a.person(t, "acc-step-owner", tsMSPA, false, setupPerms...)
		require.NoError(t, a.mgr.CreateTrigger(ctxFor(owner, tsMSPA), setupTrigger("acc-step", "2.0.0", nil)))
		wait, release := a.holdNextStep(t)
		reason, exec := a.fire(t, owner, "acc-step", nil)
		require.Empty(t, reason)
		origin, named := exec.Record.RunOrigin()
		require.True(t, named, "a trigger's run records its origin")
		stored := a.stored(t, owner, "acc-step")
		assert.Equal(t, business.RunOrigin{Kind: business.RunOriginTrigger, ID: "acc-step", Tenant: tsMSPA, Owner: owner.ID,
			AuthorizedAt: stored.AuthorizedAt.UTC(), StartedAt: origin.StartedAt}, origin)
		assert.False(t, origin.StartedAt.IsZero())
		assert.False(t, origin.StartedAt.After(exec.StartTime), "the run starts when its fire-time check began, before the engine start")
		wait()
		require.NoError(t, a.mgr.DisableTrigger(ctxFor(owner, tsMSPA), "acc-step"))
		release()
		check(t, exec, trigger.FireReasonTriggerNotActive)
	})
	t.Run("person", func(t *testing.T) {
		p := a.person(t, "acc-step-person", tsMSPA, false, setupPerms...)
		wait, release := a.holdNextStep(t)
		exec := start(t, business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID, StartedAt: time.Now().UTC()})
		wait()
		a.mutatePerson(t, "acc-step-person", func(acct *account) { acct.Disabled = true })
		release()
		check(t, exec, runReasonPersonDisabled)
	})
	t.Run("grant", func(t *testing.T) {
		id := a.newGrant(t, tsMSPA, nil)
		wait, release := a.holdNextStep(t)
		exec := start(t, business.RunOrigin{Kind: business.RunOriginGrant, ID: id, Tenant: tsMSPA})
		wait()
		_, err := a.grants.Revoke(context.Background(), tsMSPA, id, "admin")
		require.NoError(t, err)
		release()
		check(t, exec, trigger.FireReasonGrantRevoked)
	})
	t.Run("live origin runs every step", func(t *testing.T) {
		p := a.person(t, "acc-step-live", tsMSPA, false, setupPerms...)
		done := waitDone(t, a.engine, start(t, business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID}).ID)
		assert.Equal(t, workflow.StatusCompleted, done.Status, done.Error)
		assert.ElementsMatch(t, []string{"first", "second"}, firedSteps(done))
	})
}

// TestRunAccessEnds_SetWorkflowHandlerWiresTheStepCheck: the server wires its origin
// check into the engine of the workflow handler it is given, as the composition root
// does: a run whose person no longer exists stops before its first step.
func TestRunAccessEnds_SetWorkflowHandlerWiresTheStepCheck(t *testing.T) {
	ciReportOnFailure(t)
	srv := setupTestServer(t)
	h, configStore := newTestWorkflowHandler(t)
	srv.SetWorkflowHandler(h)
	vw := delayVersion("1.0.0", "only")
	require.NoError(t, workflow.NewWorkflowStore(configStore, testRootTenantID).StoreWorkflow(context.Background(), vw))
	origin := business.RunOrigin{Kind: business.RunOriginPerson, ID: "no-such-account"}
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, testRootTenantID)
	ctx = workflow.WithRunRecord(ctx, workflow.RunRecord{StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: origin.ID},
		Authority: workflow.RunAuthorityCaller, Origin: &origin})
	exec, err := h.engine.ExecuteWorkflow(workflow.WithPermissionListOf(ctx, vw, testRootTenantID), vw.Workflow, nil)
	require.NoError(t, err)
	<-exec.Done
	assert.Equal(t, workflow.StatusCancelled, exec.GetStatus())
	assert.Contains(t, exec.GetError(), workflow.ErrRunOriginRevoked.Error())
	assert.Empty(t, firedSteps(exec))
}

// TestRunAccessEnds_RunNowOfAScriptRevoked: a person's run now of a published script
// version (its one-step script-run workflow) records the person as the origin of
// every command its script step queues (StartScriptStep). Once the person is disabled,
// the command already running on one steward is refused on the relay (its grant ends)
// and the command still queued for the other steward is cancelled and never sent.
func TestRunAccessEnds_RunNowOfAScriptRevoked(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	f := newRunWorkflowFixture(t)
	vs, err := f.f.library.GetForTenant(publishTenant, rwScriptID, "1.0.0")
	require.NoError(t, err)
	setScriptPerms(t, f.cs, publishTenant, vs, "steward:list")

	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	want := business.RunOrigin{Kind: business.RunOriginPerson, ID: f.tech.ID}
	entries := map[string]string{}
	for device := range rwDevices {
		queued := f.queue.PeekForDevice(device)
		require.Len(t, queued, 1, device)
		origin, recorded := queued[0].RunOrigin()
		require.True(t, recorded, "the run step's entry records the run's origin")
		assert.False(t, origin.StartedAt.IsZero())
		want.StartedAt = origin.StartedAt
		assert.Equal(t, want, origin)
		entries[device] = queued[0].ExecutionID
	}

	running, waiting := "rw-dev-a", "rw-dev-b"
	f.d.OnHeartbeat(running)
	var g *controllerrun.ExecutionGrant
	// The grant is created before the send: wait for both, so the send of the running
	// command is never counted against the revoked one below.
	await(t, 10*time.Millisecond, func() bool {
		var err error
		g, err = f.runs.LookupGrant(running, entries[running])
		return err == nil && len(f.cp.SentCommands()) == 1
	}, "the dispatcher sent the command and created its grant")
	assert.Equal(t, want, g.Origin, "the relay grant carries the origin")
	require.Equal(t, http.StatusOK, f.relay.call(t, running, entries[running], http.MethodGet, "/api/v1/stewards", "").status)

	tech, err := f.srv.getAccount(context.Background(), "chain-runner")
	require.NoError(t, err)
	tech.Disabled = true
	require.NoError(t, f.srv.persistAccount(context.Background(), tech, "test-mutator"))
	f.srv.cacheAccount(tech)

	assert.Equal(t, http.StatusForbidden, f.relay.call(t, running, entries[running], http.MethodGet, "/api/v1/stewards", "").status,
		"the running command's relay is refused once the person is disabled")
	_, err = f.runs.LookupGrant(running, entries[running])
	assert.ErrorIs(t, err, controllerrun.ErrGrantConsumed)

	sentBefore := len(f.cp.SentCommands())
	f.d.OnHeartbeat(waiting)
	await(t, 10*time.Millisecond, func() bool {
		state, err := f.queue.ActiveEntryState(waiting, entries[waiting])
		return err == nil && state == ""
	}, "the queued command is cancelled")
	assert.Len(t, f.cp.SentCommands(), sentBefore, "nothing is sent for the revoked run")
	_, err = f.runs.LookupGrant(waiting, entries[waiting])
	assert.ErrorIs(t, err, controllerrun.ErrGrantNotFound)
}

// TestRunAccessEnds_RevocationIsPermanent: a revocation ends a started run's access for
// good. Undoing it (enabling the trigger, its owner or the person again, creating the
// trigger again under the same id, its owner claiming it again) never revives the run:
// a command that was running stays refused on the relay, and one that was queued is
// cancelled when it is dispatched, even when no check ran while it was revoked.
func TestRunAccessEnds_RevocationIsPermanent(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	ctx := context.Background()
	trig := func(name string) (*Principal, business.RunOrigin) {
		owner := a.person(t, "acc-perm-"+name, tsMSPA, false, setupPerms...)
		require.NoError(t, a.mgr.CreateTrigger(ctxFor(owner, tsMSPA), setupTrigger("acc-perm-"+name, "1.0.0", nil)))
		return owner, *trigger.RunOrigin(a.stored(t, owner, "acc-perm-"+name), nil, time.Now())
	}
	cases := map[string]struct {
		origin       business.RunOrigin
		revokeUndone func(t *testing.T)
		reason       string
	}{}
	owner, o := trig("reenable")
	cases["trigger disabled, then enabled again"] = struct {
		origin       business.RunOrigin
		revokeUndone func(t *testing.T)
		reason       string
	}{o, func(t *testing.T) {
		require.NoError(t, a.mgr.DisableTrigger(ctxFor(owner, tsMSPA), "acc-perm-reenable"))
		require.NoError(t, a.mgr.EnableTrigger(ctxFor(owner, tsMSPA), "acc-perm-reenable"))
	}, trigger.FireReasonTriggerNotActive}
	recreator, o := trig("recreate")
	cases["trigger deleted, then created again under the same id"] = struct {
		origin       business.RunOrigin
		revokeUndone func(t *testing.T)
		reason       string
	}{o, func(t *testing.T) {
		require.NoError(t, a.mgr.DeleteTrigger(ctxFor(recreator, tsMSPA), "acc-perm-recreate"))
		require.NoError(t, a.mgr.CreateTrigger(ctxFor(recreator, tsMSPA), setupTrigger("acc-perm-recreate", "1.0.0", nil)))
	}, runReasonTriggerSetUpAgain}
	claimer, o := trig("reclaim")
	cases["trigger claimed again by its own owner"] = struct {
		origin       business.RunOrigin
		revokeUndone func(t *testing.T)
		reason       string
	}{o, func(t *testing.T) {
		_, err := a.mgr.ClaimTrigger(ctxFor(claimer, tsMSPA), "acc-perm-reclaim", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
		require.NoError(t, err)
	}, runReasonTriggerSetUpAgain}
	revokedOwner, o := trig("ownerback")
	cases["trigger owner's set-up revoked, then claimed again by the owner"] = struct {
		origin       business.RunOrigin
		revokeUndone func(t *testing.T)
		reason       string
	}{o, func(t *testing.T) {
		revokeSetUp(t, a.mgr, revokedOwner.ID)
		_, err := a.mgr.ClaimTrigger(ctxFor(revokedOwner, tsMSPA), "acc-perm-ownerback", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
		require.NoError(t, err)
	}, runReasonTriggerSetUpAgain}
	p := a.person(t, "acc-perm-person", tsMSPA, false, setupPerms...)
	cases["person disabled, then enabled again"] = struct {
		origin       business.RunOrigin
		revokeUndone func(t *testing.T)
		reason       string
	}{business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID, StartedAt: time.Now().UTC()}, func(t *testing.T) {
		a.mutatePerson(t, "acc-perm-person", func(acct *account) { acct.Disabled = true })
		a.mutatePerson(t, "acc-perm-person", func(acct *account) { acct.Disabled = false })
	}, runReasonPersonDisabled}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			running := a.queueRun(t, a.device(t), c.origin, 5*time.Minute)
			a.dispatchRunning(t, running)
			require.Equal(t, http.StatusOK, a.relayCall(t, running))
			queued := a.queueRun(t, a.device(t), c.origin, 5*time.Minute)

			c.revokeUndone(t)

			reason, err := a.server.RunOriginLive(ctx, c.origin, tsMSPA)
			require.NoError(t, err)
			assert.Equal(t, c.reason, reason, "undoing the revocation does not revive the run")
			assert.Equal(t, http.StatusForbidden, a.relayCall(t, running), "the running command stays refused")
			a.d.OnHeartbeat(queued.device)
			await(t, 10*time.Millisecond, func() bool {
				state, err := a.queue.ActiveEntryState(queued.device, queued.execID)
				return err == nil && state == ""
			}, "the queued command is cancelled")
			assert.Empty(t, a.sentTo(queued.device), "nothing is sent")
		})
	}

	t.Run("a run started after the revocation was undone is live", func(t *testing.T) {
		later := business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID, StartedAt: tickAfter(t, time.Now().UTC())}
		r := a.queueRun(t, a.device(t), later, 5*time.Minute)
		a.dispatchRunning(t, r)
		assert.Equal(t, http.StatusOK, a.relayCall(t, r))
	})
}

// TestRunAccessEnds_RunNowByAnotherPersonAndATenantlessKey: a trigger's run now by a
// person who is not its owner records that person in the origin, and the run stays
// live only while that person does; a key with no tenant of its own records the run
// tenant its start admitted and reaches only that tenant while the run is live.
func TestRunAccessEnds_RunNowByAnotherPersonAndATenantlessKey(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	ctx := context.Background()
	owner := a.person(t, "acc-rn-owner", tsMSPA, false, setupPerms...)
	caller := a.person(t, "acc-rn-caller", tsMSPA, false, setupPerms...)
	require.NoError(t, a.mgr.CreateTrigger(ctxFor(owner, tsMSPA), setupTrigger("acc-rn", "1.0.0", nil)))
	reason, exec := a.fire(t, caller, "acc-rn", nil)
	require.Empty(t, reason)
	origin, named := exec.Record.RunOrigin()
	require.True(t, named)
	require.NotNil(t, origin.By, "the run-now person is recorded")
	assert.Equal(t, caller.ID, origin.By.ID)
	live, err := a.server.RunOriginLive(ctx, origin, tsMSPA)
	require.NoError(t, err)
	assert.Empty(t, live)
	a.mutatePerson(t, "acc-rn-caller", func(acct *account) { acct.Disabled = true })
	live, err = a.server.RunOriginLive(ctx, origin, tsMSPA)
	require.NoError(t, err)
	assert.Equal(t, runReasonPersonDisabled, live, "the run-now person disabled ends the run")

	// A key with no tenant is a local-only key (no durable record): the only kind
	// that can have none.
	key := &APIKey{ID: "acc-tenantless", Key: "acc-tenantless-secret", Permissions: []string{"workflow:execute"}}
	a.server.mu.Lock()
	a.server.keyCache[key.Key] = key
	a.server.mu.Unlock()
	keyOrigin := manualRunOrigin(apiKeyPrincipal(key), tsClient1, time.Now())
	require.NotNil(t, keyOrigin)
	assert.Equal(t, tsClient1, keyOrigin.Tenant, "the admitted tenant is recorded")
	live, err = a.server.RunOriginLive(ctx, *keyOrigin, tsClient1)
	require.NoError(t, err)
	assert.Empty(t, live)
	live, err = a.server.RunOriginLive(ctx, *keyOrigin, tsMSPA)
	require.NoError(t, err)
	assert.Equal(t, runStartReasonNotPermitted, live, "outside the admitted tenant the key reaches nothing")
}

// TestRunAccessEnds_ReEnableIsStampedAndAnUnrecordedRunNowCallerFailsClosed: enabling a
// trigger or an account again records the time too, so a run that started at any
// time before the re-enable stays revoked (whatever the clocks of the nodes that
// disabled it); a run now by a caller with no account or key record names a run-now
// person that is not known, so the run is never live.
func TestRunAccessEnds_ReEnableIsStampedAndAnUnrecordedRunNowCallerFailsClosed(t *testing.T) {
	t.Parallel()
	ciReportOnFailure(t)
	a := newAccessFixture(t)
	ctx := context.Background()

	owner := a.person(t, "acc-stamp-owner", tsMSPA, false, setupPerms...)
	require.NoError(t, a.mgr.CreateTrigger(ctxFor(owner, tsMSPA), setupTrigger("acc-stamp", "1.0.0", nil)))
	require.NoError(t, a.mgr.DisableTrigger(ctxFor(owner, tsMSPA), "acc-stamp"))
	// A run that a node with a slow clock started after the disable, by its own time.
	// tickAfter keeps each instant strictly after the one before: Windows' clock
	// advances in coarse ticks, and an equal start time counts as revoked.
	between := tickAfter(t, time.Now().UTC())
	tickAfter(t, between)
	require.NoError(t, a.mgr.EnableTrigger(ctxFor(owner, tsMSPA), "acc-stamp"))
	stored := a.stored(t, owner, "acc-stamp")
	assert.True(t, stored.LastDisabledAt.After(between), "the re-enable is stamped")
	reason, err := a.server.RunOriginLive(ctx, *trigger.RunOrigin(stored, nil, between), tsMSPA)
	require.NoError(t, err)
	assert.Equal(t, trigger.FireReasonTriggerNotActive, reason, "a run started before the re-enable stays revoked")
	reason, err = a.server.RunOriginLive(ctx, *trigger.RunOrigin(stored, nil, tickAfter(t, stored.LastDisabledAt)), tsMSPA)
	require.NoError(t, err)
	assert.Empty(t, reason, "a run started after the re-enable is live")

	p := a.person(t, "acc-stamp-person", tsMSPA, false, setupPerms...)
	a.mutatePerson(t, "acc-stamp-person", func(acct *account) { acct.Disabled = true })
	between = tickAfter(t, time.Now().UTC())
	tickAfter(t, between)
	a.mutatePerson(t, "acc-stamp-person", func(acct *account) { acct.Disabled = false })
	acct, err := a.server.loadAccountByIDFresh(ctx, p.ID)
	require.NoError(t, err)
	assert.True(t, acct.LastDisabledAt.After(between), "the re-enable is stamped in the store")
	reason, err = a.server.RunOriginLive(ctx, business.RunOrigin{Kind: business.RunOriginPerson, ID: p.ID, StartedAt: between}, tsMSPA)
	require.NoError(t, err)
	assert.Equal(t, runReasonPersonDisabled, reason)

	// A run now by a principal with no account or key record.
	unrecorded := &Principal{ID: "acc-cookie-only", Name: "acc-cookie-only", Channel: AuthChannelWebCookie,
		TenantID: tsMSPA, Permissions: setupPerms}
	by := runNowByOrigin(unrecorded, stored)
	require.NotNil(t, by)
	assert.False(t, by.Known())
	origin := trigger.RunOrigin(stored, by, time.Now())
	reason, err = a.server.RunOriginLive(ctx, *origin, tsMSPA)
	require.NoError(t, err)
	assert.Equal(t, runReasonOriginUnknown, reason, "a run-now caller that cannot be re-checked fails closed")
	assert.Nil(t, runNowByOrigin(owner, stored), "the owner's own run now names no one else")
}

// tickAfter waits until the wall clock reads strictly after ts and returns that
// reading. Windows advances the clock in coarse ticks, so two readings taken in a
// row can be equal; the access rule treats a start time equal to a disable time as
// revoked.
func tickAfter(t *testing.T, ts time.Time) time.Time {
	t.Helper()
	var now time.Time
	await(t, time.Millisecond, func() bool {
		now = time.Now().UTC()
		return now.After(ts)
	}, "the clock advances")
	return now
}
