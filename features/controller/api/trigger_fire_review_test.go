// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// secondNode is another controller node's trigger manager over the fixture's trigger
// store, with the controller's set-up check installed.
func (f *triggerFireFixture) secondNode(t *testing.T) *trigger.TriggerManagerImpl {
	t.Helper()
	firer := &trigger.Firer{Authorizer: f.server, Engine: f.engine, Auditor: f.server}
	mgr := trigger.NewControllerTriggerManager(nil, firerTrigger{f: firer})
	mgr.SetPersistence(f.ts, f.server.secretStore)
	firer.Recorder = mgr
	mgr.SetSetupAuthorizer(newTriggerSetupAuthorizer(f.server, f.server.workflowHandler))
	mgr.SetSetupAuditor(&triggerSetupAuditor{s: f.server})
	return mgr
}

// fireStale fires on this node with the copy it held before another node's change, as
// the scheduler, webhook and SIEM paths do with the pointer they registered.
func (f *triggerFireFixture) fireStale(t *testing.T, stale *trigger.Trigger) (string, *workflow.WorkflowExecution) {
	t.Helper()
	exec, err := f.firer.Fire(context.Background(), stale, nil)
	if reason := trigger.FireRefusalReason(err); reason != "" {
		return reason, nil
	}
	require.NoError(t, err)
	return "", exec
}

func (f *triggerFireFixture) executionCount(t *testing.T) int {
	t.Helper()
	execs, err := f.engine.ListExecutions(context.Background(), tsMSPA)
	require.NoError(t, err)
	return len(execs)
}

// TestTriggerFire_StaleNodeDecidesOnTheStoredTrigger: a node whose copy predates a
// delete, disable or claim made on another node fires the trigger as stored now.
func TestTriggerFire_StaleNodeDecidesOnTheStoredTrigger(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	f.publishVersion(t, delayVersion("2.0.0", "v2-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	ctxA, ctxB := ctxFor(alice, tsMSPA), ctxFor(bob, tsMSPA)
	nodeB := f.secondNode(t)

	staleCopy := func(id string) *trigger.Trigger {
		require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger(id, "1.0.0", nil)))
		got, err := f.mgr.GetTrigger(ctxA, id)
		require.NoError(t, err)
		_, err = nodeB.GetTrigger(ctxA, id)
		require.NoError(t, err)
		return got
	}

	t.Run("deleted on the other node", func(t *testing.T) {
		stale := staleCopy("x-del")
		require.NoError(t, nodeB.DeleteTrigger(ctxA, "x-del"))
		before := f.executionCount(t)
		reason, _ := f.fireStale(t, stale)
		assert.Equal(t, trigger.FireReasonTriggerNotActive, reason)
		assert.Equal(t, before, f.executionCount(t), "nothing started")
		_, err := f.ts.GetTrigger(context.Background(), "x-del")
		assert.ErrorIs(t, err, business.ErrTriggerNotFound, "no record was written back")
	})

	t.Run("disabled on the other node", func(t *testing.T) {
		stale := staleCopy("x-off")
		require.NoError(t, nodeB.DisableTrigger(ctxA, "x-off"))
		reason, _ := f.fireStale(t, stale)
		assert.Equal(t, trigger.FireReasonTriggerNotActive, reason)
		rec, err := f.ts.GetTrigger(context.Background(), "x-off")
		require.NoError(t, err)
		assert.Equal(t, string(trigger.TriggerStatusInactive), rec.Status)
	})

	t.Run("claimed on the other node", func(t *testing.T) {
		stale := staleCopy("x-claim")
		_, err := nodeB.ClaimTrigger(ctxB, "x-claim", &trigger.ClaimRequest{WorkflowVersion: "2.0.0"})
		require.NoError(t, err)
		reason, exec := f.fireStale(t, stale)
		require.Empty(t, reason)
		assert.Equal(t, "2.0.0", exec.Record.Version, "the claimant's pin runs, not the stale copy's")
		got, err := nodeB.GetTrigger(ctxB, "x-claim")
		require.NoError(t, err)
		assert.Equal(t, bob.ID, got.Owner, "the store keeps the claim")
		assert.Equal(t, "2.0.0", got.WorkflowVersion)
		// The fire record does not bump updated_at, so node B shows it after its next
		// reload; the firing node, which reloaded the claimed record, shows it now.
		here, err := f.mgr.GetTrigger(ctxB, "x-claim")
		require.NoError(t, err)
		assert.Equal(t, bob.ID, here.Owner)
		require.NotNil(t, here.LastFire)
		assert.Equal(t, trigger.FireOutcomeStarted, here.LastFire.Outcome)
	})
}

// TestTriggerFire_DeletedOwnerCachedOnFiringNode: the owner's account record is gone
// from the store while this node still caches it; the fire check reads the store.
func TestTriggerFire_DeletedOwnerCachedOnFiringNode(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("del", "1.0.0", nil)))
	reason, _ := f.fire(t, alice, "del", nil)
	require.Empty(t, reason)

	key := accountStorageTenant(tsMSPA) + "/" + accountStoreKey("ts-alice")
	require.NoError(t, f.server.secretStore.DeleteSecret(context.Background(), key))
	cached, err := f.server.getAccountByID(context.Background(), alice.ID)
	require.NoError(t, err)
	require.NotNil(t, cached, "precondition: this node still answers from its cache")

	reason, _ = f.fire(t, alice, "del", nil)
	assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
	got := f.stored(t, alice, "del")
	assert.Nil(t, got.Stopped, "the first missing read refuses without stopping")
	require.NotNil(t, got.LastFire)
	assert.False(t, got.LastFire.Since.IsZero())

	f.backdateMissingOwner(t, "del", 6*time.Minute)
	reason, _ = f.fire(t, alice, "del", nil)
	assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
	got = f.stored(t, alice, "del")
	require.NotNil(t, got.Stopped, "missing for more than five minutes: stopped")
	assert.Equal(t, trigger.TriggerStatusInactive, got.Status)
}

// TestTriggerFire_OwnerBackStartsANewAbsence: an owner missing, then present again, runs;
// the next absence starts a new since and does not stop at once.
func TestTriggerFire_OwnerBackStartsANewAbsence(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("back", "1.0.0", nil)))
	acct, err := f.server.getAccount(context.Background(), "ts-alice")
	require.NoError(t, err)
	key := accountStorageTenant(tsMSPA) + "/" + accountStoreKey("ts-alice")

	require.NoError(t, f.server.secretStore.DeleteSecret(context.Background(), key))
	f.backdateMissingOwner(t, "back", 4*time.Minute)
	reason, _ := f.fire(t, alice, "back", nil)
	require.Equal(t, trigger.FireReasonOwnerDeleted, reason)
	first := f.stored(t, alice, "back").LastFire.Since

	require.NoError(t, f.server.persistAccount(context.Background(), acct, "test-restore"))
	reason, _ = f.fire(t, alice, "back", nil)
	require.Empty(t, reason, "the owner is back: the trigger runs")

	require.NoError(t, f.server.secretStore.DeleteSecret(context.Background(), key))
	reason, _ = f.fire(t, alice, "back", nil)
	assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
	got := f.stored(t, alice, "back")
	assert.Nil(t, got.Stopped, "a new absence does not stop at once")
	assert.True(t, got.LastFire.Since.After(first), "a new absence starts a new since")
}

// TestTriggerFire_NoAccountStoreIsUnavailableNotDeleted: without a durable account store
// the owner cannot be read; that refuses without stopping.
func TestTriggerFire_NoAccountStoreIsUnavailableNotDeleted(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("ns", "1.0.0", nil)))

	saved := f.server.secretStore
	f.server.secretStore = nil
	reason, _ := f.fire(t, alice, "ns", nil)
	f.server.secretStore = saved
	assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
	got := f.stored(t, alice, "ns")
	assert.Nil(t, got.Stopped)
	assert.Equal(t, trigger.TriggerStatusActive, got.Status)
	_, err := f.server.loadAccountByIDFresh(context.Background(), alice.ID)
	require.NoError(t, err)
}

// TestTriggerFire_PinIsTheContent: a pinned version overwritten in place and published
// again does not run until its owner pins it again.
func TestTriggerFire_PinIsTheContent(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "original-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctxA := ctxFor(alice, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("pin", "1.0.0", nil)))
	assert.Equal(t, f.pinnedHash(t, "1.0.0"), f.stored(t, alice, "pin").WorkflowHash)

	f.publishVersion(t, delayVersion("1.0.0", "rewritten-step"))
	reason, _ := f.fire(t, alice, "pin", nil)
	assert.Equal(t, trigger.FireReasonVersionNotVerified, reason, "republished content is not the pinned content")
	assert.Nil(t, f.stored(t, alice, "pin").Stopped)

	repin := setupTrigger("pin", "1.0.0", nil)
	repin.Status = trigger.TriggerStatusActive
	require.NoError(t, f.mgr.UpdateTrigger(ctxA, repin))
	reason, exec := f.fire(t, alice, "pin", nil)
	require.Empty(t, reason)
	assert.Equal(t, []string{"rewritten-step"}, firedSteps(waitDone(t, f.engine, exec.ID)))
}

// TestTriggerFire_NoSetupAuthorizerMeansNoOwner: a trigger stored by a manager without
// the set-up check has no owner and the fire check refuses it.
func TestTriggerFire_NoSetupAuthorizerMeansNoOwner(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	firer := &trigger.Firer{Authorizer: f.server, Engine: f.engine, Auditor: f.server}
	bare := trigger.NewControllerTriggerManager(nil, firerTrigger{f: firer})
	bare.SetPersistence(f.ts, f.server.secretStore)
	firer.Recorder = bare
	require.NoError(t, bare.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("bare", "1.0.0", nil)))

	_, err := bare.ExecuteTrigger(ctxFor(alice, tsMSPA), "bare", nil)
	assert.Equal(t, trigger.FireReasonOwnerUnknown, trigger.FireRefusalReason(err))
}

// TestTriggerFire_RootTenantAccountHasNoStandingReach: an account of the root tenant
// that is not root-scope owns a trigger in an MSP tenant; without a crossing the tenant
// is dropped and the trigger is not stopped.
func TestTriggerFire_RootTenantAccountHasNoStandingReach(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	rooted := f.person(t, "ts-rooted", testRootTenantID, false, setupPerms...)
	f.storeRaw(t, "rooted", fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q`, rooted.ID, f.pinnedHash(t, "1.0.0")))

	reason, _ := f.fire(t, rooted, "rooted", nil)
	assert.Equal(t, trigger.FireReasonOwnerLostAccess, reason)
	got := f.stored(t, rooted, "rooted")
	assert.Nil(t, got.Stopped)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, []trigger.FireDroppedTenant{{Tenant: tsMSPA, Reason: trigger.FireReasonOwnerLostAccess}}, got.LastFire.Dropped)
}

// TestTriggerSetup_RootAgentOwnerRefused: set-up refuses an owner the fire check would
// refuse at once, here a root agent account in the root tenant.
func TestTriggerSetup_RootAgentOwnerRefused(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	rootPub := f.rootPublisher(t)
	rootPub.publish(t, delayVersion("1.0.0", "root-step"))
	agent := f.person(t, "ts-agent", "", true, setupPerms...)
	operator := f.person(t, "ts-operator", "", true, setupPerms...)
	f.mutatePerson(t, "ts-agent", func(a *account) { a.AllowSoftwareAuthenticator = true })

	require.NoError(t, f.mgr.CreateTrigger(ctxFor(operator, testRootTenantID), setupTrigger("op", "1.0.0", nil)),
		"a root-scope operator may own a trigger in the root tenant")
	err := f.mgr.CreateTrigger(ctxFor(agent, testRootTenantID), setupTrigger("agent", "1.0.0", nil))
	var se *trigger.SetupError
	require.ErrorAs(t, err, &se)
	assert.Equal(t, "permission_missing", se.Reason)
}

// rootPublisher is a publisher account in the root tenant with a passkey, publishing
// the fixture workflow into the root tenant's store.
func (f *triggerSetupFixture) rootPublisher(t *testing.T) *rootPublishFixture {
	t.Helper()
	const username = "ts-root-publisher"
	rec := postAccount(t, f.server, testAdminPrincipal(), AccountRequest{
		Username: username, TenantID: testRootTenantID, Permissions: []string{workflow.PublishPermission},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	priv, pubKey := generateSyntheticCredential(t)
	credID := []byte("ts-root-publish-cred")
	injectSignCredential(t, f.server, username, credID, pubKey, 0)
	return &rootPublishFixture{publishFixture: &publishFixture{server: f.server, handler: f.server.workflowHandler, username: username,
		priv: priv, credID: credID, store: workflow.NewWorkflowStore(f.server.workflowHandler.configStore, testRootTenantID)}}
}

// rootPublishFixture publishes versions of the fixture workflow into tenant (the root
// tenant unless set).
type rootPublishFixture struct {
	*publishFixture
	tenant string
}

func (p *rootPublishFixture) publishTenant() string {
	if p.tenant == "" {
		return testRootTenantID
	}
	return p.tenant
}

func (p *rootPublishFixture) publish(t *testing.T, vw *workflow.VersionedWorkflow) {
	t.Helper()
	version := vw.SemanticVersion.String()
	require.NoError(t, p.store.StoreWorkflow(context.Background(), vw))
	p.nextSess++
	sess := fmt.Sprintf("ts-root-sess-%d", p.nextSess)
	rec := p.call(t, "begin", version, sess, p.publishTenant(), nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var begun struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &begun))
	challenge := begun.Data.Assertion.Response.Challenge.String()
	rec = p.call(t, "finish", version, sess, p.publishTenant(), p.assertion(t, challenge, 0x05))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// TestTriggerFire_ConcurrentFiresAndChanges fires one trigger from several goroutines
// while another disables, enables and claims it. Every run that starts is a trigger run
// of the pinned version on the owner's authority; once the trigger is disabled and the
// changes are done, no fire starts.
func TestTriggerFire_ConcurrentFiresAndChanges(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	bob := f.person(t, "ts-bob", tsMSPA, false, setupPerms...)
	ctxA, ctxB := ctxFor(alice, tsMSPA), ctxFor(bob, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("race", "1.0.0", nil)))

	var wg sync.WaitGroup
	var mu sync.Mutex
	var started []*workflow.WorkflowExecution
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				exec, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: "race"}, nil)
				if err == nil {
					mu.Lock()
					started = append(started, exec)
					mu.Unlock()
				} else if trigger.FireRefusalReason(err) == "" {
					t.Errorf("unexpected fire error: %v", err)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			for _, step := range []func() error{
				func() error { return f.mgr.DisableTrigger(ctxA, "race") },
				func() error { return f.mgr.EnableTrigger(ctxA, "race") },
				func() error {
					_, err := f.mgr.ClaimTrigger(ctxB, "race", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
					return err
				},
				func() error {
					_, err := f.mgr.ClaimTrigger(ctxA, "race", &trigger.ClaimRequest{WorkflowVersion: "1.0.0"})
					return err
				},
			} {
				if err := step(); err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("change failed: %v", err)
				}
			}
		}
	}()
	wg.Wait()

	for _, exec := range started {
		require.NotNil(t, exec.Record)
		assert.Equal(t, workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: "race"}, exec.Record.StartedBy)
		assert.Equal(t, workflow.RunAuthorityOwner, exec.Record.Authority)
		assert.Equal(t, "1.0.0", exec.Record.Version)
	}
	require.NoError(t, f.mgr.DisableTrigger(ctxA, "race"))
	for i := 0; i < 3; i++ {
		_, err := f.firer.Fire(context.Background(), &trigger.Trigger{ID: "race"}, nil)
		assert.Equal(t, trigger.FireReasonTriggerNotActive, trigger.FireRefusalReason(err))
	}
	rec, err := f.ts.GetTrigger(context.Background(), "race")
	require.NoError(t, err)
	assert.Equal(t, string(trigger.TriggerStatusInactive), rec.Status)
}
