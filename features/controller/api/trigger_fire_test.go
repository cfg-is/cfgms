// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// firerTrigger puts trigger.Firer behind the WorkflowTrigger seam the trigger manager
// calls, as the controller's composition root does.
type firerTrigger struct{ f *trigger.Firer }

func (w firerTrigger) TriggerWorkflow(ctx context.Context, trig *trigger.Trigger, data map[string]interface{}) (*workflow.WorkflowExecution, error) {
	return w.f.Fire(ctx, trig, data)
}

func (firerTrigger) ValidateTrigger(context.Context, *trigger.Trigger) error { return nil }

// triggerFireFixture is the set-up fixture whose trigger manager fires through the real
// fire path: the server's AuthorizeTriggerFire, a real engine that audits finished runs,
// the manager as recorder and the server as auditor.
type triggerFireFixture struct {
	*triggerSetupFixture
	engine *workflow.Engine
	firer  *trigger.Firer
}

func newTriggerFireFixture(t *testing.T) *triggerFireFixture {
	t.Helper()
	f := newTriggerSetupFixture(t)
	logger := logging.NewNoopLogger()
	engine := workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logger, nil, nil, nil, nil, nil,
		workflow.WithExecutionStore(pkgtesting.SetupTestStorage(t).GetWorkflowExecutionStore()),
		workflow.WithRunFinishedHook(RunFinishedAuditHook(f.server.auditManager, logger)),
		workflow.WithContentPermissionLookup(workflowStepPermissionsIn(f.server.workflowHandler.configStore)),
		workflow.WithPublicationVerifier(engineVerifierOf(f.server)))
	t.Cleanup(engine.Shutdown)
	// One engine, as in the composition root: the trigger's default start and a grant
	// run start through the handler's engine.
	f.server.workflowHandler.engine = engine
	firer := &trigger.Firer{Authorizer: f.server, Engine: engine, Auditor: f.server,
		Fanouts: workflow.NewRunFanoutStore(f.server.workflowHandler.configStore, logger)}
	f.mgr = f.newFiringManager(firer)
	return &triggerFireFixture{triggerSetupFixture: f, engine: engine, firer: firer}
}

// newFiringManager builds a manager over the fixture's trigger store that fires through
// firer, installs it on the workflow handler and rebuilds the routes.
func (f *triggerSetupFixture) newFiringManager(firer *trigger.Firer) *trigger.TriggerManagerImpl {
	mgr := trigger.NewControllerTriggerManager(nil, firerTrigger{f: firer})
	mgr.SetPersistence(f.ts, f.server.secretStore)
	firer.Recorder = mgr
	h := f.server.workflowHandler
	h.triggerManager = mgr
	h.triggerAPI = trigger.NewAPIHandler(mgr)
	f.server.installTriggerSetup(h)
	f.router = mux.NewRouter()
	h.RegisterTriggerRoutes(f.router.PathPrefix("/api/v1/triggers").Subrouter(), allowAllPermFn)
	return mgr
}

// delayVersion is a version of the fixture workflow with one short delay step whose
// message (its output) is step, so a finished run shows which version ran.
func delayVersion(version, step string) *workflow.VersionedWorkflow {
	vw := publishTestWorkflow(version)
	vw.Steps = []workflow.Step{{Name: step, Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: time.Millisecond, Message: step}}}
	return vw
}

// firedSteps lists the delay messages of a finished run's steps in the order the steps
// started (ties by message), so a caller can compare the run order: the step results
// are a map, whose iteration order is random.
func firedSteps(exec *workflow.WorkflowExecution) []string {
	results := exec.GetStepResults()
	type fired struct {
		at  time.Time
		msg string
	}
	var steps []fired
	for _, r := range results {
		if m, ok := r.Output["message"].(string); ok {
			steps = append(steps, fired{at: r.StartTime, msg: m})
		}
	}
	sort.Slice(steps, func(i, j int) bool {
		if !steps[i].at.Equal(steps[j].at) {
			return steps[i].at.Before(steps[j].at)
		}
		return steps[i].msg < steps[j].msg
	})
	out := make([]string, 0, len(steps))
	for _, st := range steps {
		out = append(out, st.msg)
	}
	return out
}

// storeRaw writes a trigger record the way an earlier release or another node would,
// with extra JSON fields appended to the payload's trigger object.
func (f *triggerSetupFixture) storeRaw(t *testing.T, id, extra string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	payload := fmt.Sprintf(`{"v":2,"trigger":{"id":%q,"name":%q,"type":"manual","workflow_name":%q%s}}`, id, id, tsWF, extra)
	require.NoError(t, f.ts.StoreTrigger(context.Background(), &business.TriggerRecord{
		ID: id, TenantID: tsMSPA, Name: id, Type: "manual", Status: "active", WorkflowName: tsWF,
		CreatedAt: now, UpdatedAt: now, ConfigPayload: []byte(payload),
	}))
}

// pinnedHash is the current canonical content hash of version of the fixture workflow,
// the value a set-up check pins as workflow_hash.
func (f *triggerSetupFixture) pinnedHash(t *testing.T, version string) string {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	vw, err := f.pub.store.GetWorkflow(context.Background(), tsWF, *sv)
	require.NoError(t, err)
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	return hash
}

// backdateMissingOwner makes the stored last fire record the owner missing since ago,
// through the real recorder: a different outcome first, then an owner_deleted refusal
// dated ago, which starts a new since.
func (f *triggerSetupFixture) backdateMissingOwner(t *testing.T, id string, ago time.Duration) {
	t.Helper()
	at := time.Now().UTC().Add(-ago)
	ctx := context.Background()
	require.NoError(t, f.mgr.RecordTriggerFire(ctx, id, trigger.FireRecord{At: at, Outcome: trigger.FireOutcomeFailed, Reason: trigger.FireReasonStartFailed}, nil))
	require.NoError(t, f.mgr.RecordTriggerFire(ctx, id, trigger.FireRecord{At: at, Outcome: trigger.FireOutcomeRefused, Reason: trigger.FireReasonOwnerDeleted}, nil))
}

func (f *triggerSetupFixture) mutatePerson(t *testing.T, username string, fn func(*account)) {
	t.Helper()
	acct, err := f.server.getAccount(context.Background(), username)
	require.NoError(t, err)
	fn(acct)
	require.NoError(t, f.server.persistAccount(context.Background(), acct, "test-mutator"))
	f.server.cacheAccount(acct)
}

// fire runs the trigger now as caller and returns the refusal reason ("" when it started)
// and the started execution.
func (f *triggerFireFixture) fire(t *testing.T, caller *Principal, id string, data map[string]interface{}) (string, *workflow.WorkflowExecution) {
	t.Helper()
	te, err := f.mgr.ExecuteTrigger(ctxFor(caller, tsMSPA), id, data)
	if reason := trigger.FireRefusalReason(err); reason != "" {
		assert.Nil(t, te)
		return reason, nil
	}
	require.NoError(t, err)
	require.NotNil(t, te)
	exec, err := f.engine.GetExecution(context.Background(), tsMSPA, te.WorkflowExecutionID)
	require.NoError(t, err)
	return "", exec
}

func (f *triggerFireFixture) stored(t *testing.T, caller *Principal, id string) *trigger.Trigger {
	t.Helper()
	got, err := f.mgr.GetTrigger(ctxFor(caller, tsMSPA), id)
	require.NoError(t, err)
	return got
}

func waitDone(t *testing.T, engine *workflow.Engine, id string) *workflow.WorkflowExecution {
	t.Helper()
	var exec *workflow.WorkflowExecution
	await(t, 10*time.Millisecond, func() bool {
		var err error
		exec, err = engine.GetExecution(context.Background(), tsMSPA, id)
		require.NoError(t, err)
		s := exec.GetStatus()
		return s == workflow.StatusCompleted || s == workflow.StatusFailed || s == workflow.StatusCancelled
	}, "the execution is terminal")
	return exec
}

// TestTriggerFire_Matrix drives every outcome of the fire-time check through the real
// authorizer, accounts, tenant tree, workflow store, engine and trigger store.
func TestTriggerFire_Matrix(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	f.publishVersion(t, delayVersion("3.0.0", "v3-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	caller := f.person(t, "ts-caller", tsMSPA, false, setupPerms...)
	operator := f.person(t, "ts-operator", "", true, setupPerms...)
	ctxA := ctxFor(alice, tsMSPA)

	t.Run("active owner with the permission runs the pinned version on the owner's authority", func(t *testing.T) {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("ok", "1.0.0", nil)))
		reason, exec := f.fire(t, caller, "ok", map[string]interface{}{"tenant_id": tsClient2, "tenant": tsMSPB, "scope": "descendants"})
		require.Empty(t, reason)
		assert.Equal(t, tsMSPA, exec.TenantID, "the payload never moves the run")
		require.NotNil(t, exec.Record)
		assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: "ok"}, exec.Record.StartedBy, "not the caller")
		assert.Equal(t, workflow.RunAuthorityOwner, exec.Record.Authority)
		assert.Equal(t, "1.0.0", exec.Record.Version)
		done := waitDone(t, f.engine, exec.ID)
		assert.Equal(t, []string{"v1-step"}, firedSteps(done))
		last := f.stored(t, alice, "ok").LastFire
		require.NotNil(t, last)
		assert.Equal(t, trigger.FireOutcomeStarted, last.Outcome)
		assert.Equal(t, []string{tsMSPA}, last.Targets)
		assert.Equal(t, []string{exec.ID}, last.ExecutionIDs)
	})

	t.Run("no owner", func(t *testing.T) {
		f.storeRaw(t, "no-owner", `,"workflow_version":"1.0.0","created_by":"someone"`)
		reason, _ := f.fire(t, caller, "no-owner", nil)
		assert.Equal(t, trigger.FireReasonOwnerUnknown, reason)
	})

	t.Run("no pinned version", func(t *testing.T) {
		f.storeRaw(t, "no-pin", fmt.Sprintf(`,"owner":%q`, alice.ID))
		reason, _ := f.fire(t, caller, "no-pin", nil)
		assert.Equal(t, trigger.FireReasonNoPinnedVersion, reason)
	})

	t.Run("trigger disabled", func(t *testing.T) {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("off", "1.0.0", nil)))
		require.NoError(t, f.mgr.DisableTrigger(ctxA, "off"))
		reason, _ := f.fire(t, caller, "off", nil)
		assert.Equal(t, trigger.FireReasonTriggerNotActive, reason)
	})

	t.Run("pinned version deleted", func(t *testing.T) {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("gone-version", "3.0.0", nil)))
		sv, err := workflow.ParseSemanticVersion("3.0.0")
		require.NoError(t, err)
		require.NoError(t, f.pub.store.DeleteWorkflow(context.Background(), tsWF, *sv))
		reason, _ := f.fire(t, caller, "gone-version", nil)
		assert.Equal(t, trigger.FireReasonVersionNotFound, reason)
		assert.Nil(t, f.stored(t, alice, "gone-version").Stopped)
	})

	t.Run("root-scope owner in a tenant below root without a crossing", func(t *testing.T) {
		f.storeRaw(t, "root-owned", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q`, operator.ID, f.pinnedHash(t, "1.0.0")))
		reason, _ := f.fire(t, caller, "root-owned", nil)
		assert.Equal(t, trigger.FireReasonOwnerLostAccess, reason)
		assert.Nil(t, f.stored(t, alice, "root-owned").Stopped)
	})

	t.Run("owner lost workflow:execute keeps running", func(t *testing.T) {
		erin := f.person(t, "ts-erin", tsMSPA, false, setupPerms...)
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(erin, tsMSPA), setupTrigger("lost", "1.0.0", nil)))
		f.mutatePerson(t, "ts-erin", func(a *account) { a.Permissions = []string{"trigger:manage"} })
		reason, exec := f.fire(t, caller, "lost", nil)
		require.Empty(t, reason, "a lost permission is not a reason")
		assert.Equal(t, tsMSPA, exec.TenantID)
		got := f.stored(t, alice, "lost")
		assert.Nil(t, got.Stopped)
		assert.Equal(t, trigger.TriggerStatusActive, got.Status)
		assert.Equal(t, erin.ID, got.Owner, "the person stays the owner")
		require.NotNil(t, got.LastFire)
		assert.Empty(t, got.LastFire.Dropped)
	})

	t.Run("owner deleted keeps running and the run names the owner", func(t *testing.T) {
		ivy := f.person(t, "ts-ivy", tsMSPA, false, setupPerms...)
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(ivy, tsMSPA), setupTrigger("deleted-kept", "1.0.0", nil)))
		rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-ivy")
		require.Less(t, rec.Code, 300, rec.Body.String())
		reason, exec := f.fire(t, caller, "deleted-kept", nil)
		require.Empty(t, reason, "a deleted owner who was not root-bound is not a reason")
		require.NotNil(t, exec.Record)
		require.NotNil(t, exec.Record.Origin)
		assert.Equal(t, ivy.ID, exec.Record.Origin.Owner, "the run's origin names the deleted owner")
		assert.Equal(t, []string{"v1-step"}, firedSteps(waitDone(t, f.engine, exec.ID)))
		got := f.stored(t, alice, "deleted-kept")
		assert.Nil(t, got.Stopped)
		assert.Equal(t, ivy.ID, got.Owner)
	})

	t.Run("owner gone without a deleted-account record refuses at once and stops after five minutes missing", func(t *testing.T) {
		dan := f.person(t, "ts-dan", tsMSPA, false, setupPerms...)
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(dan, tsMSPA), setupTrigger("deleted", "1.0.0", nil)))
		f.removeAccountRecord(t, "ts-dan", tsMSPA)
		reason, _ := f.fire(t, caller, "deleted", nil)
		assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
		got := f.stored(t, alice, "deleted")
		assert.Nil(t, got.Stopped, "one missing read does not stop")
		f.backdateMissingOwner(t, "deleted", 6*time.Minute)
		reason, _ = f.fire(t, caller, "deleted", nil)
		assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
		got = f.stored(t, alice, "deleted")
		require.NotNil(t, got.Stopped)
		assert.Equal(t, trigger.FireReasonOwnerDeleted, got.Stopped.Reason)
		assert.Equal(t, trigger.TriggerStatusInactive, got.Status)
		assert.Contains(t, got.Attention, trigger.AttentionStopped)
	})

	t.Run("owner disabled keeps running and the run names the owner", func(t *testing.T) {
		gus := f.person(t, "ts-gus", tsMSPA, false, setupPerms...)
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(gus, tsMSPA), setupTrigger("disabled", "1.0.0", nil)))
		f.mutatePerson(t, "ts-gus", func(a *account) { a.Disabled = true })
		reason, exec := f.fire(t, caller, "disabled", nil)
		require.Empty(t, reason, "a disabled owner is not a reason")
		require.NotNil(t, exec.Record)
		assert.Equal(t, workflow.RunAuthorityOwner, exec.Record.Authority)
		require.NotNil(t, exec.Record.Origin)
		assert.Equal(t, gus.ID, exec.Record.Origin.Owner, "the run's origin names the owner")
		assert.Equal(t, []string{"v1-step"}, firedSteps(waitDone(t, f.engine, exec.ID)))
		got := f.stored(t, alice, "disabled")
		assert.Nil(t, got.Stopped)
		assert.Equal(t, trigger.TriggerStatusActive, got.Status)
		assert.Equal(t, gus.ID, got.Owner)
	})

	// Last: what the publisher set up is revoked, so no version verifies any more.
	t.Run("pinned version whose publication no longer verifies", func(t *testing.T) {
		revokeSetUpOf(t, f.server, f.pub.username)
		reason, _ := f.fire(t, caller, "ok", nil)
		assert.Equal(t, trigger.FireReasonVersionNotVerified, reason)
		got := f.stored(t, alice, "ok")
		assert.Nil(t, got.Stopped)
		assert.Equal(t, trigger.FireReasonVersionNotVerified, got.LastFire.Reason)
	})
}

// TestTriggerFire_PublisherDisabledVersionStillVerified: a disabled publisher's version
// still verifies, so a trigger pinned to it still fires.
func TestTriggerFire_PublisherDisabledVersionStillVerified(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("p", "1.0.0", nil)))
	f.pub.mutateAccount(t, func(a *account) { a.Disabled = true })
	reason, exec := f.fire(t, alice, "p", nil)
	assert.Empty(t, reason)
	require.NotNil(t, exec)
}

// TestTriggerFire_AccountLookupErrorIsUnavailable: when the owner's account cannot be
// read (an unreadable record in the account store), the fire is refused with
// authorization_unavailable and the trigger is not stopped.
func TestTriggerFire_AccountLookupErrorIsUnavailable(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("l", "1.0.0", nil)))

	// A malformed record in every directory of the account store makes every account
	// listing fail.
	root := filepath.Join(f.server.cfg.DataDir, "secrets")
	dirs := map[string]bool{}
	require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Ext(path) == ".json" {
			dirs[filepath.Dir(path)] = true
		}
		return err
	}))
	require.NotEmpty(t, dirs, "the account records are on disk")
	for dir := range dirs {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "unreadable.json"), []byte("{"), 0o600))
	}

	reason, _ := f.fire(t, alice, "l", nil)
	assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	for dir := range dirs {
		require.NoError(t, os.Remove(filepath.Join(dir, "unreadable.json")))
	}
	got := f.stored(t, alice, "l")
	assert.Nil(t, got.Stopped)
	assert.Equal(t, trigger.TriggerStatusActive, got.Status)
}

// TestTriggerFire_UnpublishedEditDoesNotChangeWhatRuns: pinned 1.0.0 keeps running
// 1.0.0's steps after a newer, unpublished 1.1.0 with other steps is stored.
func TestTriggerFire_UnpublishedEditDoesNotChangeWhatRuns(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "published-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("pin", "1.0.0", nil)))
	require.NoError(t, f.pub.store.StoreWorkflow(context.Background(), delayVersion("1.1.0", "unpublished-step")))

	reason, exec := f.fire(t, alice, "pin", nil)
	require.Empty(t, reason)
	done := waitDone(t, f.engine, exec.ID)
	assert.Equal(t, []string{"published-step"}, firedSteps(done), "1.0.0's steps ran, not 1.1.0's")
	assert.Equal(t, "1.0.0", done.Record.Version)
}

// TestTriggerFire_LegacyPayloadRestartClaimAndFire: a payload written before owners were
// recorded loads after a restart as owner unknown, is listed under
// ?attention=owner_unknown and is refused; after a claim by a person with the
// permission and a published version it fires.
func TestTriggerFire_LegacyPayloadRestartClaimAndFire(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	f.storeRaw(t, "legacy", `,"created_by":"old-creator","description":"from an earlier release"`)

	// Restart: a fresh manager over the same store.
	firer := &trigger.Firer{Authorizer: f.server, Engine: f.engine, Auditor: f.server}
	f.mgr = f.newFiringManager(firer)
	require.NoError(t, f.mgr.Start(context.Background()))
	t.Cleanup(func() { _ = f.mgr.Stop(context.Background()) })

	rec := f.doTrigger(t, alice, http.MethodGet, "/api/v1/triggers?attention=owner_unknown", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var listed struct {
		Triggers []trigger.Trigger `json:"triggers"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &listed))
	require.Len(t, listed.Triggers, 1)
	assert.Empty(t, listed.Triggers[0].Owner)

	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers/legacy/execute", map[string]interface{}{"tenant_id": tsClient2})
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	var refused map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &refused))
	assert.Equal(t, trigger.FireReasonOwnerUnknown, refused["code"])

	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers/legacy/claim", map[string]interface{}{"workflow_version": "1.0.0"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers/legacy/execute", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var started trigger.TriggerExecution
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &started))
	exec := waitDone(t, f.engine, started.WorkflowExecutionID)
	assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: "legacy"}, exec.Record.StartedBy)
}

// TestTriggerFire_RunNowOwnerlessIs409AndStartsNothing: the run-now route answers 409
// with the code for an ownerless trigger and starts no execution.
func TestTriggerFire_RunNowOwnerlessIs409AndStartsNothing(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	f.storeRaw(t, "orphan", `,"workflow_version":"1.0.0"`)
	before, err := f.engine.ListExecutions(context.Background(), tsMSPA)
	require.NoError(t, err)
	rec := f.doTrigger(t, alice, http.MethodPost, "/api/v1/triggers/orphan/execute", nil)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"code":"owner_unknown"`)
	after, err := f.engine.ListExecutions(context.Background(), tsMSPA)
	require.NoError(t, err)
	assert.Len(t, after, len(before), "nothing started")
}

// TestTriggerFire_Audit: every fire writes trigger.fire under the trigger's tenant, a
// success with the run's fields and a refusal as DENIED with the reason and stopped;
// a trigger-fired run is audited as workflow.run.finished.
func TestTriggerFire_Audit(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	hal := f.person(t, "ts-hal", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("a-ok", "1.0.0", nil)))
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(hal, tsMSPA), setupTrigger("a-stop", "1.0.0", nil)))
	f.removeAccountRecord(t, "ts-hal", tsMSPA)
	f.backdateMissingOwner(t, "a-stop", 6*time.Minute)

	reason, exec := f.fire(t, alice, "a-ok", nil)
	require.Empty(t, reason)
	waitDone(t, f.engine, exec.ID)
	reason, _ = f.fire(t, alice, "a-stop", nil)
	require.Equal(t, trigger.FireReasonOwnerDeleted, reason)

	am := f.server.auditManager
	var fires map[string]*business.AuditEntry
	var finished *business.AuditEntry
	require.Eventually(t, func() bool {
		require.NoError(t, am.Flush(context.Background()))
		entries, err := am.QueryEntries(context.Background(), &business.AuditFilter{TenantID: tsMSPA})
		require.NoError(t, err)
		fires, finished = map[string]*business.AuditEntry{}, nil
		for _, e := range entries {
			switch e.Action {
			case "trigger.fire":
				fires[e.ResourceID] = e
			case "workflow.run.finished":
				if e.Details["execution_id"] == exec.ID {
					finished = e
				}
			}
		}
		return len(fires) == 2 && finished != nil
	}, 10*time.Second, 20*time.Millisecond)

	ok := fires["a-ok"]
	assert.Equal(t, business.AuditResultSuccess, ok.Result)
	assert.Equal(t, alice.ID, ok.UserID)
	assert.Equal(t, business.AuditUserTypeAPI, ok.UserType)
	assert.Equal(t, "owner", ok.Details["runs_as"], "the stored event shows on whose authority the fire ran")
	assert.NotContains(t, ok.Details, "authority")
	for k, v := range map[string]interface{}{
		"trigger_id": "a-ok", "owner": alice.ID, "workflow_name": tsWF,
		"workflow_version": "1.0.0", "targets": tsMSPA, "dropped": "", "execution_ids": exec.ID,
	} {
		assert.Equal(t, v, ok.Details[k], k)
	}
	denied := fires["a-stop"]
	assert.Equal(t, business.AuditResultDenied, denied.Result)
	assert.Equal(t, "owner_deleted", denied.Details["reason"])
	assert.Equal(t, true, denied.Details["stopped"])
	assert.Equal(t, hal.ID, denied.UserID)

	assert.Equal(t, "trigger", finished.Details["started_by_kind"])
	assert.Equal(t, "owner", finished.Details["permissions_of"])
	assert.Equal(t, "a-ok", finished.UserID)
}
