// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A deleted trigger owner (Epic #6490): the account delete keeps a deleted-account record
// that no account path reads; a deleted owner who was not root-bound keeps their triggers
// running, and an owner who cannot be shown not root-bound runs only in the root tenant.

// removeAccountRecord removes username's account record from the secret store directly
// and writes no deleted-account record: a delete by a release that kept none.
func (f *triggerSetupFixture) removeAccountRecord(t *testing.T, username, tenantID string) {
	t.Helper()
	key := accountStorageTenant(tenantID) + "/" + accountStoreKey(username)
	require.NoError(t, f.server.secretStore.DeleteSecret(context.Background(), key))
}

// deletedAccountWriteFailingStore wraps a real secret store and fails every write of a
// deleted-account record.
type deletedAccountWriteFailingStore struct {
	secretsif.SecretStore
}

func (s *deletedAccountWriteFailingStore) StoreSecret(ctx context.Context, req *secretsif.SecretRequest) error {
	if strings.HasPrefix(req.Key, deletedAccountKeyPrefix) {
		return errors.New("simulated write failure")
	}
	return s.SecretStore.StoreSecret(ctx, req)
}

// deletedAccountReadFailingStore wraps a real secret store and fails every read of a
// deleted-account record, by reference or by (tenant, key); account records still read.
type deletedAccountReadFailingStore struct {
	secretsif.SecretStore
}

var errSimulatedOutage = errors.New("simulated store outage")

func (s *deletedAccountReadFailingStore) GetSecret(ctx context.Context, key string) (*secretsif.Secret, error) {
	if strings.Contains(key, deletedAccountKeyPrefix) {
		return nil, errSimulatedOutage
	}
	return s.SecretStore.GetSecret(ctx, key)
}

func (s *deletedAccountReadFailingStore) GetTenantSecret(ctx context.Context, tenantID, key string) (*secretsif.Secret, error) {
	if strings.HasPrefix(key, deletedAccountKeyPrefix) {
		return nil, errSimulatedOutage
	}
	return s.SecretStore.(secretsif.TenantSecretAccessor).GetTenantSecret(ctx, tenantID, key)
}

func (s *deletedAccountReadFailingStore) DeleteTenantSecret(ctx context.Context, tenantID, key string) error {
	return s.SecretStore.(secretsif.TenantSecretAccessor).DeleteTenantSecret(ctx, tenantID, key)
}

// deleteEvent is when the hook of deleteBeforeSecondStep deleted the account and the
// delete route's status.
type deleteEvent struct {
	at   time.Time
	code int
}

// deleteBeforeSecondStep installs on f's engine the server's origin check, which deletes
// username through the DELETE route right before the check of the second step of the
// run of triggerID (that run's second origin check: one runs before each step), then
// sends the event on the returned channel. Other runs' checks pass straight through.
func (f *triggerFireFixture) deleteBeforeSecondStep(t *testing.T, triggerID, username string) <-chan deleteEvent {
	t.Helper()
	deleted := make(chan deleteEvent, 1)
	var checks atomic.Int64
	f.engine.SetRunOriginCheck(func(ctx context.Context, origin business.RunOrigin, tenantID string) (string, error) {
		if origin.Kind == business.RunOriginTrigger && origin.ID == triggerID && checks.Add(1) == 2 {
			rec := deleteAccount(t, f.server, testAdminPrincipal(), username)
			deleted <- deleteEvent{at: time.Now(), code: rec.Code}
		}
		return f.server.RunOriginLive(ctx, origin, tenantID)
	})
	return deleted
}

// TestDeletedAccount_DeleteKeepsARecordNoAccountPathReads: the DELETE route keeps a
// deleted-account record holding the account's identity, scope and credentials; no
// account list, lookup by username or ID, GET or passkey login sees it.
func TestDeletedAccount_DeleteKeepsARecordNoAccountPathReads(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)
	ctx := context.Background()
	mutateStoredAccount(t, srv, username, func(a *account) { a.RevokedCredentialIDs = [][]byte{[]byte("old-cred")} })
	before := storedAccount(t, srv, username)
	require.Len(t, before.Credentials, 1)
	require.Equal(t, http.StatusOK, doPasskeyLogin(t, srv, username, "").Code, "precondition: the passkey logs in")

	rec := deleteAccount(t, srv, testAdminPrincipal(), username)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	gone, err := srv.deletedAccountByID(ctx, before.ID)
	require.NoError(t, err)
	require.NotNil(t, gone)
	assert.Equal(t, before.ID, gone.ID)
	assert.Equal(t, username, gone.Username)
	assert.Equal(t, before.TenantID, gone.TenantID)
	assert.Equal(t, before.RootScope, gone.RootScope)
	assert.Equal(t, before.AllowSoftwareAuthenticator, gone.AllowSoftwareAuthenticator)
	assert.True(t, gone.Disabled, "a deleted person never logs in")
	assert.Empty(t, gone.Permissions)
	require.Len(t, gone.Credentials, 1)
	assert.Equal(t, before.Credentials[0].ID, gone.Credentials[0].ID)
	assert.Equal(t, before.Credentials[0].PublicKey, gone.Credentials[0].PublicKey)
	assert.Equal(t, [][]byte{[]byte("old-cred")}, gone.RevokedCredentialIDs)

	_, listed := listAccounts(t, srv, testAdminPrincipal())
	for _, a := range listed {
		assert.NotEqual(t, username, a.Username, "the account list does not show a deleted account")
		assert.NotEqual(t, before.ID, a.ID)
	}
	assert.Equal(t, http.StatusNotFound, getAccountHandler(t, srv, testAdminPrincipal(), username).Code)
	byName, err := srv.loadAccountFromStore(ctx, username, "")
	require.NoError(t, err)
	assert.Nil(t, byName)
	byID, err := srv.loadAccountByIDFresh(ctx, before.ID)
	require.NoError(t, err)
	assert.Nil(t, byID)
	cached, err := srv.getAccountByID(ctx, before.ID)
	require.NoError(t, err)
	assert.Nil(t, cached)

	login := doPasskeyLoginAs(t, srv, username, before.ID, "")
	assert.NotEqual(t, http.StatusOK, login.Code, login.Body.String())
	assert.Empty(t, login.Result().Cookies(), "no session is issued for a deleted account")

	none, err := srv.deletedAccountByID(ctx, "no-such-id")
	require.NoError(t, err)
	assert.Nil(t, none)
}

// TestDeletedAccount_RecordSurvivesRestart: a server built over the same durable store
// (another node, or this one restarted) finds the record; a recreated username gets a
// new ID and a record of its own.
func TestDeletedAccount_RecordSurvivesRestart(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)
	admin := testAdminPrincipal()
	ctx := context.Background()
	idOf := func(username string) string {
		acct, err := nodeA.loadAccountFromStore(ctx, username, "")
		require.NoError(t, err)
		require.NotNil(t, acct)
		return acct.ID
	}
	require.Equal(t, http.StatusCreated, postAccount(t, nodeA, admin, AccountRequest{Username: "gone-a", TenantID: "tenant-a", Permissions: []string{"steward:list"}}).Code)
	require.Equal(t, http.StatusCreated, postAccount(t, nodeA, admin, AccountRequest{Username: "gone-root", RootScope: true}).Code)
	first, rootID := idOf("gone-a"), idOf("gone-root")
	require.Equal(t, http.StatusOK, deleteAccount(t, nodeA, admin, "gone-a").Code)
	require.Equal(t, http.StatusOK, deleteAccount(t, nodeA, admin, "gone-root").Code)
	require.Equal(t, http.StatusCreated, postAccount(t, nodeA, admin, AccountRequest{Username: "gone-a", TenantID: "tenant-b"}).Code)
	second := idOf("gone-a")
	require.NotEqual(t, first, second)
	require.Equal(t, http.StatusOK, deleteAccount(t, nodeA, admin, "gone-a").Code)

	for id, want := range map[string]struct {
		tenant string
		root   bool
	}{first: {tenant: "tenant-a"}, second: {tenant: "tenant-b"}, rootID: {root: true}} {
		gone, err := nodeB.deletedAccountByID(ctx, id)
		require.NoError(t, err)
		require.NotNil(t, gone, id)
		assert.Equal(t, id, gone.ID)
		assert.Equal(t, want.tenant, gone.TenantID)
		assert.Equal(t, want.root, gone.RootScope)
	}
}

// TestDeletedAccount_RecordWriteFailureDeletesNothing: when the deleted-account record
// cannot be written the delete fails and the account record stays (disabled).
func TestDeletedAccount_RecordWriteFailureDeletesNothing(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	admin := testAdminPrincipal()
	ctx := context.Background()
	require.Equal(t, http.StatusCreated, postAccount(t, server, admin, AccountRequest{Username: "keep-me", TenantID: "tenant-a", Permissions: []string{"steward:list"}}).Code)
	acct, err := server.loadAccountFromStore(ctx, "keep-me", "")
	require.NoError(t, err)
	require.NotNil(t, acct)
	server.secretStore = &deletedAccountWriteFailingStore{SecretStore: server.secretStore}

	rec := deleteAccount(t, server, admin, "keep-me")
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "ACCOUNT_DELETE_FAILED", errorCode(t, rec))
	assert.NotContains(t, rec.Body.String(), "simulated", "no internal detail")
	still, err := server.loadAccountByIDFresh(ctx, acct.ID)
	require.NoError(t, err)
	require.NotNil(t, still, "the account record stays")
	assert.True(t, still.Disabled)
	gone, err := server.deletedAccountByID(ctx, acct.ID)
	require.NoError(t, err)
	assert.Nil(t, gone)
}

// TestDeletedOwner_NonRootOwnerKeepsRunning: a deleted owner who was not root-bound
// keeps their triggers firing in their own tenant and in a clients or tenants scope,
// with no stop however long they are gone; a run fired before the delete stays live and
// a run running through the delete completes.
func TestDeletedOwner_NonRootOwnerKeepsRunning(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	f.publishVersion(t, twoStepVersion("2.0.0"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	ctxA := ctxFor(alice, tsMSPA)
	require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("own", "1.0.0", nil)))
	require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("clients", "1.0.0", clientsScope())))
	require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("tenants", "1.0.0", tenantsScope(scClient1, scClient2))))
	require.NoError(t, f.mgr.CreateTrigger(ctxA, setupTrigger("through", "2.0.0", nil)))
	reason, firedBefore := f.scheduledFire(t, "clients")
	require.Empty(t, reason)
	before := *trigger.RunOrigin(firedBefore, nil, time.Now())
	for _, run := range firedBefore.LastFire.Runs {
		waitDoneIn(t, f.engine, run.Tenant, run.ExecutionID)
	}

	deleted := f.deleteBeforeSecondStep(t, "through", "ts-alice")
	reason, got := f.scheduledFire(t, "through")
	require.Empty(t, reason)
	var del deleteEvent
	select {
	case del = <-deleted:
	case <-time.After(10 * time.Second):
		t.Fatal("the account was not deleted between the run's steps")
	}
	require.Equal(t, http.StatusOK, del.code, "the delete between the steps")
	done := waitDoneIn(t, f.engine, tsMSPA, got.LastFire.Runs[0].ExecutionID)
	assert.Equal(t, workflow.StatusCompleted, done.Status, "a run running through the delete completes")
	assert.Equal(t, []string{"first", "second"}, firedSteps(done))
	var secondAt time.Time
	for _, r := range done.GetStepResults() {
		if r.Output["message"] == "second" {
			secondAt = r.StartTime
		}
	}
	require.False(t, secondAt.IsZero())
	assert.False(t, secondAt.Before(del.at), "the second step started after the delete")
	gone, err := f.server.loadAccountByIDFresh(context.Background(), alice.ID)
	require.NoError(t, err)
	require.Nil(t, gone, "precondition: the account is deleted")

	for _, tenantID := range []string{scClient1, scClient2} {
		live, err := f.server.RunOriginLive(context.Background(), before, tenantID)
		require.NoError(t, err)
		assert.Empty(t, live, "a run fired before the delete stays live in %s", tenantID)
	}
	for id, targets := range map[string][]string{
		"own": {tsMSPA}, "clients": {scClient1, scClient2}, "tenants": {scClient1, scClient2},
	} {
		f.backdateMissingOwner(t, id, 6*time.Minute)
		reason, got := f.scheduledFire(t, id)
		require.Empty(t, reason, id)
		assert.ElementsMatch(t, targets, got.LastFire.Targets, id)
		assert.Empty(t, got.LastFire.Dropped, id)
		assert.Nil(t, got.Stopped, id)
		assert.Equal(t, trigger.TriggerStatusActive, got.Status, id)
		assert.Equal(t, alice.ID, got.Owner, "the deleted person stays the owner")
		for _, run := range got.LastFire.Runs {
			exec := waitDoneIn(t, f.engine, run.Tenant, run.ExecutionID)
			assert.Equal(t, workflow.StatusCompleted, exec.Status, id)
			require.NotNil(t, exec.Record)
			require.NotNil(t, exec.Record.Origin)
			assert.Equal(t, alice.ID, exec.Record.Origin.Owner, "the run names the deleted owner")
		}
	}
}

// TestDeletedOwner_RevokeChoiceStillRevokes: a delete with the revoke choice revokes
// what the person set up; without it their trigger keeps running. The username revoke
// route answers 404 for a deleted username; the deleted-account route revokes it.
func TestDeletedOwner_RevokeChoiceStillRevokes(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	admin := testAdminPrincipal()
	rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-alice?revoke_set_up=true", nil,
		map[string]string{"username": "ts-alice"}, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	f.assertRevoked(t, "a-msp", admin.ID)
	reason, got := f.scheduledFire(t, "a-msp")
	assert.Equal(t, trigger.FireReasonTriggerNotActive, reason)
	assert.Equal(t, trigger.StopReasonOwnerAccessRevoked, got.Stopped.Reason)

	rec = accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-bob", nil,
		map[string]string{"username": "ts-bob"}, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	reason, _ = f.scheduledFire(t, "b-msp")
	assert.Empty(t, reason, "deleted without the revoke choice: the trigger keeps running")

	rec = accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/ts-bob/revoke-set-up", nil,
		map[string]string{"username": "ts-bob"}, admin)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "ACCOUNT_NOT_FOUND", errorCode(t, rec))
	f.assertRunning(t, "b-msp")

	rev := revokeDeletedSetUpOf(t, f.server, f.bob.ID)
	assert.Equal(t, []string{"b-msp"}, rev.RevokedSetUp, "the deleted-account route revokes it")
	f.assertRevoked(t, "b-msp", admin.ID)
}

// TestDeletedOwner_RootBoundOwnerFailsClosedOutsideRoot: a root-scope owner and an owner
// of the root tenant, deleted, are refused in an MSP tenant even while a crossing is
// active (owner_deleted, stopped after five minutes missing, and a running run there
// ends); their triggers in the root tenant keep running.
func TestDeletedOwner_RootBoundOwnerFailsClosedOutsideRoot(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	wireCrossingStore(t, f.server)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	f.rootPublisher(t).publish(t, delayVersion("1.0.0", "root-step"))
	now := time.Now()
	require.NoError(t, f.server.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "cross-msp-a", TenantID: tsMSPA, Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	operator := f.person(t, "ts-operator", "", true, setupPerms...)
	rooted := f.person(t, "ts-rooted", testRootTenantID, false, setupPerms...)

	for _, owner := range []*Principal{operator, rooted} {
		t.Run(owner.Name, func(t *testing.T) {
			mspID, rootID := owner.Name+"-msp", owner.Name+"-root"
			pinned := fmt.Sprintf(`,"owner":%q,"workflow_version":"1.0.0","workflow_hash":%q`, owner.ID, f.pinnedHash(t, "1.0.0"))
			f.storeRaw(t, mspID, pinned)
			// A root-bound owner's wide scope never runs; the stored records still name one.
			f.storeRaw(t, mspID+"-clients", pinned+`,"scope":{"mode":"clients"}`)
			f.storeRaw(t, mspID+"-tenants", pinned+fmt.Sprintf(`,"scope":{"mode":"tenants","tenants":[%q]}`, scClient1))
			require.NoError(t, f.mgr.CreateTrigger(ctxFor(owner, testRootTenantID), setupTrigger(rootID, "1.0.0", nil)))
			reason, got := f.scheduledFire(t, mspID)
			require.Empty(t, reason, "precondition: the crossing lets the live owner run in the MSP tenant")
			running := *trigger.RunOrigin(got, nil, time.Now())
			reason, got = f.scheduledFire(t, rootID)
			require.Empty(t, reason)
			runningInRoot := *trigger.RunOrigin(got, nil, time.Now())

			rec := deleteAccount(t, f.server, testAdminPrincipal(), owner.Name)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			live, err := f.server.RunOriginLive(context.Background(), running, tsMSPA)
			require.NoError(t, err)
			assert.Equal(t, trigger.FireReasonOwnerDeleted, live, "a running run below the root tenant ends")
			live, err = f.server.RunOriginLive(context.Background(), runningInRoot, testRootTenantID)
			require.NoError(t, err)
			assert.Empty(t, live, "a running run in the root tenant stays live")
			for _, wide := range []string{mspID + "-clients", mspID + "-tenants"} {
				reason, got = f.scheduledFire(t, wide)
				assert.Equal(t, trigger.FireReasonOwnerDeleted, reason, wide)
				assert.Empty(t, got.LastFire.Targets, wide)
			}
			reason, got = f.scheduledFire(t, mspID)
			assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
			assert.Nil(t, got.Stopped, "one missing read does not stop")
			f.backdateMissingOwner(t, mspID, 4*time.Minute)
			reason, got = f.scheduledFire(t, mspID)
			assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
			assert.Nil(t, got.Stopped, "refused for less than five minutes: not stopped")
			f.backdateMissingOwner(t, mspID, 6*time.Minute)
			reason, got = f.scheduledFire(t, mspID)
			assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
			require.NotNil(t, got.Stopped)
			assert.Equal(t, trigger.FireReasonOwnerDeleted, got.Stopped.Reason)

			reason, got = f.scheduledFire(t, rootID)
			require.Empty(t, reason, "a root-tenant trigger reaches nothing outside the root tenant: it runs")
			assert.Equal(t, []string{testRootTenantID}, got.LastFire.Targets)
			assert.Equal(t, owner.ID, got.Owner)
			assert.Nil(t, got.Stopped)
		})
	}
}

// TestDeletedOwner_NoRecordFailsClosedOutsideRoot: an owner whose account record is gone
// with no deleted-account record (a delete by a release that kept none) cannot be shown
// not root-bound: refused below the root tenant and stopped after five minutes missing;
// a trigger of the root tenant runs.
func TestDeletedOwner_NoRecordFailsClosedOutsideRoot(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	f.rootPublisher(t).publish(t, delayVersion("1.0.0", "root-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	operator := f.person(t, "ts-operator", "", true, setupPerms...)
	rooted := f.person(t, "ts-rooted", testRootTenantID, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("msp", "1.0.0", nil)))
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(operator, testRootTenantID), setupTrigger("op-root", "1.0.0", nil)))
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(rooted, testRootTenantID), setupTrigger("rt-root", "1.0.0", nil)))
	origins := map[string]business.RunOrigin{}
	for _, id := range []string{"msp", "op-root", "rt-root"} {
		reason, got := f.scheduledFire(t, id)
		require.Empty(t, reason, id)
		origins[id] = *trigger.RunOrigin(got, nil, time.Now())
	}
	f.removeAccountRecord(t, "ts-alice", tsMSPA)
	f.removeAccountRecord(t, "ts-operator", "")
	f.removeAccountRecord(t, "ts-rooted", testRootTenantID)

	live, err := f.server.RunOriginLive(context.Background(), origins["msp"], tsMSPA)
	require.NoError(t, err)
	assert.Equal(t, trigger.FireReasonOwnerDeleted, live, "a running run below the root tenant ends")
	for _, id := range []string{"op-root", "rt-root"} {
		live, err = f.server.RunOriginLive(context.Background(), origins[id], testRootTenantID)
		require.NoError(t, err)
		assert.Empty(t, live, "a running run in the root tenant stays live (%s)", id)
	}

	reason, got := f.scheduledFire(t, "msp")
	assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
	assert.Nil(t, got.Stopped)
	f.backdateMissingOwner(t, "msp", 4*time.Minute)
	reason, got = f.scheduledFire(t, "msp")
	assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
	assert.Nil(t, got.Stopped, "refused for less than five minutes: not stopped")
	f.backdateMissingOwner(t, "msp", 6*time.Minute)
	reason, got = f.scheduledFire(t, "msp")
	assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
	require.NotNil(t, got.Stopped)
	assert.Equal(t, trigger.FireReasonOwnerDeleted, got.Stopped.Reason)

	for _, id := range []string{"op-root", "rt-root"} {
		reason, got = f.scheduledFire(t, id)
		require.Empty(t, reason, id)
		assert.Equal(t, []string{testRootTenantID}, got.LastFire.Targets, id)
		assert.Nil(t, got.Stopped, id)
	}
}

// TestDeletedOwner_UndecidableRefusesWithoutStop: a deleted-account read that fails, or
// a root tenant that cannot be resolved, refuses with authorization_unavailable and
// never stops the trigger.
func TestDeletedOwner_UndecidableRefusesWithoutStop(t *testing.T) {
	t.Parallel()
	t.Run("deleted-account read fails", func(t *testing.T) {
		f := newTriggerFireFixture(t)
		f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
		alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("msp", "1.0.0", nil)))
		require.Equal(t, http.StatusOK, deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice").Code)
		f.server.secretStore = &deletedAccountReadFailingStore{SecretStore: f.server.secretStore}

		f.backdateMissingOwner(t, "msp", 6*time.Minute)
		reason, got := f.scheduledFire(t, "msp")
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
		assert.Nil(t, got.Stopped)
		_, err := f.server.deletedAccountByID(context.Background(), alice.ID)
		assert.Error(t, err)
	})
	t.Run("root tenant unresolved", func(t *testing.T) {
		server := setupTestServerWithoutRootTenant(t)
		admin := testAdminPrincipal()
		require.Equal(t, http.StatusCreated, postAccount(t, server, admin, AccountRequest{Username: "no-root", TenantID: "tenant-a", Permissions: setupPerms}).Code)
		acct, err := server.loadAccountFromStore(context.Background(), "no-root", "")
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, deleteAccount(t, server, admin, "no-root").Code)
		_, refusal := server.fireOwner(context.Background(), &trigger.Trigger{ID: "t", TenantID: "tenant-a", Owner: acct.ID,
			LastFire: &trigger.FireRecord{Outcome: trigger.FireOutcomeRefused, Reason: trigger.FireReasonOwnerDeleted, Since: time.Now().Add(-time.Hour)}})
		require.NotNil(t, refusal)
		assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, refusal.Reason)
		assert.False(t, refusal.Stop)
	})
	t.Run("no store", func(t *testing.T) {
		server := setupTestServer(t)
		server.secretStore = nil
		_, err := server.deletedAccountByID(context.Background(), "any")
		assert.Error(t, err)
	})
}

// deletedRecordCount is how many deleted-account records of id the store holds, in any
// tenant.
func deletedRecordCount(t *testing.T, server *Server, id string) int {
	t.Helper()
	metas, err := server.secretStore.ListSecrets(context.Background(), &secretsif.SecretFilter{
		Metadata: map[string]string{secretsif.MetadataKeySecretType: deletedAccountSecretType, "id": id},
	})
	require.NoError(t, err)
	return len(metas)
}

// TestDeletedAccount_ReDeleteAfterResetToRootReplacesTheRecord: a delete whose account
// removal fails leaves a record of the account as it was (in an MSP tenant); the account
// is then reset to root scope (same ID) and deleted again. One record of the ID remains,
// the root-bound one, so the owner's MSP trigger is refused.
func TestDeletedAccount_ReDeleteAfterResetToRootReplacesTheRecord(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("msp", "1.0.0", nil)))
	admin := testAdminPrincipal()
	durable := f.server.secretStore

	f.server.secretStore = &errDeleteSecretStore{SecretStore: durable}
	rec := deleteAccount(t, f.server, admin, "ts-alice")
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	f.server.secretStore = durable
	first, err := f.server.deletedAccountByID(context.Background(), alice.ID)
	require.NoError(t, err)
	require.NotNil(t, first, "precondition: the failed delete left a record")
	assert.Equal(t, tsMSPA, first.TenantID)

	rec = postAccount(t, f.server, admin, AccountRequest{Username: "ts-alice", RootScope: true, Permissions: setupPerms})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	moved, err := f.server.loadAccountByIDFresh(context.Background(), alice.ID)
	require.NoError(t, err)
	require.NotNil(t, moved)
	require.True(t, moved.RootScope, "precondition: the reset kept the ID and made the account root-scope")
	require.Equal(t, http.StatusOK, deleteAccount(t, f.server, admin, "ts-alice").Code)

	assert.Equal(t, 1, deletedRecordCount(t, f.server, alice.ID), "one record per account ID")
	gone, err := f.server.deletedAccountByID(context.Background(), alice.ID)
	require.NoError(t, err)
	require.NotNil(t, gone)
	assert.True(t, gone.RootScope)
	reason, got := f.scheduledFire(t, "msp")
	assert.Equal(t, trigger.FireReasonOwnerDeleted, reason)
	assert.Nil(t, got.Stopped)
}

// TestDeletedOwner_InvalidRecordRefusesWithoutStop: a stored deleted-account record that
// does not decode or is not a consistent record of the owner's ID refuses the fire with
// authorization_unavailable and never stops the trigger.
func TestDeletedOwner_InvalidRecordRefusesWithoutStop(t *testing.T) {
	t.Parallel()
	f := newTriggerFireFixture(t)
	f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
	alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
	require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("msp", "1.0.0", nil)))
	f.removeAccountRecord(t, "ts-alice", tsMSPA)
	id := alice.ID
	write := func(meta map[string]string) {
		require.NoError(t, f.server.secretStore.StoreSecret(context.Background(), &secretsif.SecretRequest{
			Key: deletedAccountKeyPrefix + id, TenantID: deletedAccountStorageTenant, Tags: []string{deletedAccountSecretType},
			Metadata: meta}))
	}
	record := func(body string) map[string]string {
		return map[string]string{secretsif.MetadataKeySecretType: deletedAccountSecretType, "id": id, "record": body}
	}
	for name, meta := range map[string]map[string]string{
		"undecodable":            record(`{"id":`),
		"another id":             record(`{"id":"someone-else","tenant_id":"ts-msp-a"}`),
		"root scope with tenant": record(fmt.Sprintf(`{"id":%q,"root_scope":true,"tenant_id":"ts-msp-a"}`, id)),
		"no scope, no tenant":    record(fmt.Sprintf(`{"id":%q}`, id)),
		"system sentinel tenant": record(fmt.Sprintf(`{"id":%q,"tenant_id":"system"}`, id)),
		"metadata id differs": {secretsif.MetadataKeySecretType: deletedAccountSecretType, "id": "someone-else",
			"record": fmt.Sprintf(`{"id":%q,"tenant_id":"ts-msp-a"}`, id)},
		"another record kind": {secretsif.MetadataKeySecretType: accountSecretType, "id": id,
			"record": fmt.Sprintf(`{"id":%q,"tenant_id":"ts-msp-a"}`, id)},
	} {
		t.Run(name, func(t *testing.T) {
			write(meta)
			_, err := f.server.deletedAccountByID(context.Background(), id)
			require.ErrorIs(t, err, errDeletedAccountInvalid)
			f.backdateMissingOwner(t, "msp", 6*time.Minute)
			reason, got := f.scheduledFire(t, "msp")
			assert.Equal(t, trigger.FireReasonAuthorizationUnavailable, reason)
			assert.Nil(t, got.Stopped)
		})
	}
	write(record(fmt.Sprintf(`{"id":%q,"tenant_id":%q}`, id, tsMSPA)))
	reason, _ := f.scheduledFire(t, "msp")
	assert.Empty(t, reason, "a valid record of a non-root owner runs")
}

// TestDeletedAccount_AccountWithoutIDDeletes: an account record stored with no ID (as
// before account IDs existed) still deletes, and no deleted-account record is written
// for it: no trigger can name an empty owner.
func TestDeletedAccount_AccountWithoutIDDeletes(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	legacy := &account{Username: "legacy-user", TenantID: "tenant-a", Permissions: []string{"steward:list"}, CreatedAt: time.Now()}
	require.NoError(t, server.persistAccount(context.Background(), legacy, "test-legacy"))
	rec := deleteAccount(t, server, testAdminPrincipal(), "legacy-user")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	gone, err := server.loadAccountFromStore(context.Background(), "legacy-user", "")
	require.NoError(t, err)
	assert.Nil(t, gone)
	assert.Equal(t, 0, deletedRecordCount(t, server, ""))
}
