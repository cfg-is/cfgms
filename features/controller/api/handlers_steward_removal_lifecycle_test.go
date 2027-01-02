// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/cert"
	certinterfaces "github.com/cfgis/cfgms/pkg/cert/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// putRemoval stores a removal of id in the given state, as sent when it is past
// waiting for its first send.
func putRemoval(t *testing.T, store business.StewardStore, id string, state business.StewardRemovalState) {
	t.Helper()
	now := time.Now().UTC()
	removal := business.StewardRemoval{ID: "exec-" + id, State: state, RequestedBy: "alice", RequestedAt: now}
	if state == business.StewardRemovalSent || state == business.StewardRemovalStarted {
		removal.SentAt, removal.Sends = &now, 1
	}
	_, applied, err := store.CompareAndSetRemoval(context.Background(), id, 0, removal)
	require.NoError(t, err)
	require.True(t, applied)
}

func removalOf(t *testing.T, store business.StewardStore, id string) *business.StewardRemoval {
	t.Helper()
	record, err := store.GetSteward(context.Background(), id)
	require.NoError(t, err)
	return record.Removal
}

// wireRemovalEnding wires a removal service over the env's store: ending a removal
// publishes nothing.
func wireRemovalEnding(env *cloneEnv) {
	env.server.SetAgentRemovals(&agentremoval.Service{Store: env.steward, Record: env.server.RecordAgentRemoval})
}

// requireRemovalAudit requires one audit event of action about stewardID, by actor.
func requireRemovalAudit(t *testing.T, entries []*business.AuditEntry, stewardID, actor string) *business.AuditEntry {
	t.Helper()
	var found []*business.AuditEntry
	for _, e := range entries {
		if e.ResourceID == stewardID {
			found = append(found, e)
		}
	}
	require.Len(t, found, 1)
	assert.Equal(t, actor, found[0].UserID)
	assert.Equal(t, "alice", found[0].Details["requested_by"])
	return found[0]
}

func TestStewardRemoval_SignatureWorksOnce(t *testing.T) {
	n := newRemovalX509Node(t)
	p := actionPrincipal(testSignerAccountID)
	body := n.removalBody(removalSteward, actionOpts{})
	require.Equal(t, http.StatusAccepted, n.postRemoval(p, removalSteward, body).Code)
	revision := n.record(removalSteward).Removal.Revision

	rec := n.postRemoval(p, removalSteward, body)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "REMOVAL_SIGNATURE_NONCE_USED", errorCode(t, rec))
	assert.Equal(t, revision, n.record(removalSteward).Removal.Revision)
}

// A run's nonce of the same value and a removal's nonce are two records.
func TestStewardRemoval_NonceIsApartFromRunNonces(t *testing.T) {
	n := newRemovalX509Node(t)
	body := n.removalBody(removalSteward, actionOpts{})
	nonce := body["nonce"].(string)
	store := n.server.rebootWindowConfigStore()
	now := time.Now()
	claimed, err := claimRunSignatureNonce(context.Background(), store, nonce, now.Add(time.Minute), now)
	require.NoError(t, err)
	require.True(t, claimed)

	rec := n.postRemoval(actionPrincipal(testSignerAccountID), removalSteward, body)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	claimed, err = claimRunSignatureNonce(context.Background(), store, nonce, now.Add(time.Minute), now)
	require.NoError(t, err)
	assert.False(t, claimed, "the run's record stays")
}

func TestStewardRemoval_PostErrors(t *testing.T) {
	cases := map[string]struct {
		prepare func(t *testing.T, n *removalNode)
		status  int
		code    string
	}{
		"nonce cannot be claimed": {func(_ *testing.T, n *removalNode) { n.server.configService = nil },
			http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE"},
		"write lost every time": {func(_ *testing.T, n *removalNode) { n.store.loseWrite = true },
			http.StatusConflict, "REMOVAL_CONFLICT"},
		"write fails": {func(_ *testing.T, n *removalNode) { n.store.failWrite = true },
			http.StatusInternalServerError, "INTERNAL_ERROR"},
		"budget used up": {func(t *testing.T, n *removalNode) {
			n.server.rateCounterStore = pkgtesting.SetupTestRateCounterStoreWithMaxKeys(1)
			_, _, err := n.server.rateCounterStore.Increment(context.Background(), "occupied", time.Minute)
			require.NoError(t, err)
		}, http.StatusTooManyRequests, "ACTION_BUDGET_EXCEEDED"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			n := newRemovalX509Node(t)
			tc.prepare(t, n)
			rec := n.postRemoval(actionPrincipal(testSignerAccountID), removalSteward, n.removalBody(removalSteward, actionOpts{}))
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Equal(t, tc.code, errorCode(t, rec))
			assert.NotContains(t, rec.Body.String(), errStoreUnavailable.Error())
			assert.Nil(t, n.record(removalSteward).Removal)
		})
	}
}

func TestStewardRemoval_ManifestUnavailable(t *testing.T) {
	n, p, body := webAuthnRemovalRequest(t, false)
	rec := n.postRemoval(p, removalSteward, body)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "MANIFEST_UNAVAILABLE", errorCode(t, rec))
	assert.Nil(t, n.record(removalSteward).Removal)
}

// unreadableRevocations is the file revocation list with its reads failing.
type unreadableRevocations struct{ certinterfaces.RevocationStore }

func (unreadableRevocations) IsRevoked(context.Context, string) (bool, error) {
	return false, errors.New("revocation list unreadable")
}

func TestStewardRemovalReport_UnreadableState(t *testing.T) {
	t.Run("record", func(t *testing.T) {
		n := newRemovalX509Node(t)
		id := n.request(removalSteward).ID
		certificate := n.stewardCert(removalSteward)
		n.store.failRead = true
		assert.Equal(t, http.StatusServiceUnavailable, n.report(certificate, finishedReport(id)).Code)
	})
	t.Run("revocation list", func(t *testing.T) {
		n := newRemovalX509Node(t)
		id := n.request(removalSteward).ID
		certificate := n.stewardCert(removalSteward)
		dir := t.TempDir()
		seedSharedTestCA(t, dir)
		list, err := cert.NewFileRevocationStore(dir)
		require.NoError(t, err)
		manager, err := cert.NewManager(&cert.ManagerConfig{StoragePath: dir, LoadExistingCA: true,
			RevocationStore: unreadableRevocations{list}})
		require.NoError(t, err)
		n.server.certManager = manager

		assert.Equal(t, http.StatusServiceUnavailable, n.report(certificate, finishedReport(id)).Code)
		assert.Equal(t, business.StewardStatusLost, n.record(removalSteward).Status)
	})
}

// A request on a finished removal of a steward that is still registered retires it.
func TestStewardRemoval_RequestCompletesAFailedRetirement(t *testing.T) {
	n := newRemovalX509Node(t)
	id := n.request(removalSteward).ID
	n.store.fail = true
	require.Equal(t, http.StatusServiceUnavailable, n.report(n.stewardCert(removalSteward), finishedReport(id)).Code)
	require.Equal(t, "finished", string(n.record(removalSteward).Removal.State))

	p := actionPrincipal(testSignerAccountID)
	rec := n.postRemoval(p, removalSteward, n.removalBody(removalSteward, actionOpts{}))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "REMOVAL_RETIRE_FAILED")
	assert.Equal(t, business.StewardStatusLost, n.record(removalSteward).Status)

	n.store.fail = false
	view := n.request(removalSteward)
	assert.Equal(t, "finished", view.State)
	assert.Equal(t, id, view.ID)
	assert.Equal(t, business.StewardStatusDeregistered, n.record(removalSteward).Status)
	assert.Len(t, n.auditEntries("steward.decommissioned"), 1)
}

func TestStewardRemovalReport_DoesNotOverwriteABan(t *testing.T) {
	n := newRemovalX509Node(t)
	id := n.request(removalSteward).ID
	require.NoError(t, n.store.UpdateStewardStatus(context.Background(), removalSteward, business.StewardStatusRevoked))

	// The ban arrived after the report's certificate was accepted.
	err := n.server.recordRemovalReport(context.Background(), n.server.agentRemovalService(), removalSteward, finishedReport(id))

	require.NoError(t, err)
	assert.Equal(t, business.StewardStatusRevoked, n.record(removalSteward).Status)
	assert.Empty(t, n.auditEntries("steward.decommissioned"))
}

func TestStewardRemoval_DecommissionEndsASentRemoval(t *testing.T) {
	n := newRemovalX509Node(t)
	putRemoval(t, n.store, removalSteward, business.StewardRemovalSent)

	require.Equal(t, http.StatusOK, deleteDecommissionSteward(n.server, removalSteward).Code)

	removal := n.record(removalSteward).Removal
	assert.Equal(t, business.StewardRemovalFailed, removal.State)
	assert.Contains(t, removal.Reason, "what happened on the device is not known")
	entry := n.auditEntries("steward.removal_failed")
	require.Len(t, entry, 1)
	assert.Equal(t, business.AuditUserTypeHuman, entry[0].UserType)
}

func TestStewardRemoval_DecommissionStandsWhenTheRemovalCannotBeEnded(t *testing.T) {
	n := newRemovalX509Node(t)
	putRemoval(t, n.store, removalSteward, business.StewardRemovalSent)
	n.store.failWrite = true

	require.Equal(t, http.StatusOK, deleteDecommissionSteward(n.server, removalSteward).Code)
	assert.Equal(t, business.StewardStatusDeregistered, n.record(removalSteward).Status)
}

func TestBanTamperedSteward_EndsTheRemoval(t *testing.T) {
	env := newTamperEnv(t)
	wireRemovalEnding(env.cloneEnv)
	env.addTampered(t, "s-rm-ban", cloneTenant, cloneDeviceA, time.Minute)
	env.issueClientCerts(t, "s-rm-ban", 1)
	putRemoval(t, env.steward, "s-rm-ban", business.StewardRemovalSigning)

	rec := env.post(env.server.handleBanTamperedSteward, "ban", "s-rm-ban", cloneTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	removal := removalOf(t, env.steward, "s-rm-ban")
	assert.Equal(t, business.StewardRemovalCancelled, removal.State)
	assert.Equal(t, "the steward was banned", removal.Reason)
	requireRemovalAudit(t, env.auditActions(t, "steward.removal_cancelled"), "s-rm-ban", "operator")
}

// A ban whose current certificate is not known is in force too.
func TestBanTamperedSteward_EndsTheRemovalWhenItsCertificateIsNotKnown(t *testing.T) {
	env := newTamperEnv(t)
	wireRemovalEnding(env.cloneEnv)
	env.addSteward(t, "s-rm-ban-u", cloneTenant, cloneDeviceA, business.StewardStatusTampered)
	putRemoval(t, env.steward, "s-rm-ban-u", business.StewardRemovalSigning)

	rec := env.post(env.server.handleBanTamperedSteward, "ban", "s-rm-ban-u", cloneTenant, nil)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), stewardCertificatesNotFoundCode)

	assert.Equal(t, business.StewardRemovalCancelled, removalOf(t, env.steward, "s-rm-ban-u").State)
	requireRemovalAudit(t, env.auditActions(t, "steward.removal_cancelled"), "s-rm-ban-u", "operator")
}

func TestRotateCredentials_EndsTheRemoval(t *testing.T) {
	env := newCloneEnv(t)
	wireRemovalEnding(env)
	env.addSteward(t, "steward-rm-rot", cloneTenant, cloneDeviceA, business.StewardStatusActive)
	env.issueClientCerts(t, "steward-rm-rot", 1)
	putRemoval(t, env.steward, "steward-rm-rot", business.StewardRemovalStarted)

	rec := callClone(env.server.handleRotateCredentials, http.MethodPost, "/", map[string]string{"id": "steward-rm-rot"}, cloneTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	removal := removalOf(t, env.steward, "steward-rm-rot")
	assert.Equal(t, business.StewardRemovalFailed, removal.State)
	assert.Contains(t, removal.Reason, "the steward's credentials were rotated")
	requireRemovalAudit(t, env.auditActions(t, "steward.removal_failed"), "steward-rm-rot", "operator")
}

// The certificates are revoked also when the record cannot be archived afterwards.
func TestRotateCredentials_EndsTheRemovalWhenTheArchiveIsRefused(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	serial := provisionedSerial(t, f.first, revSubject)
	env := f.env(f.second).cloneEnv
	wireRemovalEnding(env)
	putRemoval(t, env.steward, revSubject, business.StewardRemovalSent)
	store := f.second.failRecords()
	store.prefixes = []string{}
	store.beforeList = func() {
		require.NoError(t, env.steward.UpdateStewardStatus(context.Background(), revSubject, business.StewardStatusRevoked))
	}

	rec := rotateOn(f.second, cloneTenant, revSubject)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())

	f.requireRevocation(t, true, serial)
	assert.Equal(t, business.StewardRemovalFailed, removalOf(t, env.steward, revSubject).State)
	requireRemovalAudit(t, env.auditActions(t, "steward.removal_failed"), revSubject, "operator")
}

// A retirement that could not be checked is taken back, and the next report does all of it.
func TestStewardRemovalReport_RepeatedAfterTheRetirementWasNotRead(t *testing.T) {
	n := newRemovalX509Node(t)
	id := n.request(removalSteward).ID
	status := n.record(removalSteward).Status
	n.store.beforeRetire = func() { n.store.failRead = true }

	require.Equal(t, http.StatusServiceUnavailable, n.report(n.stewardCert(removalSteward), finishedReport(id)).Code)
	n.store.failRead = false
	assert.Equal(t, status, n.record(removalSteward).Status)
	assert.Empty(t, n.auditEntries("steward.decommissioned"))

	require.Equal(t, http.StatusNoContent, n.report(n.stewardCert(removalSteward), finishedReport(id)).Code)
	assert.Equal(t, business.StewardStatusDeregistered, n.record(removalSteward).Status)
	assert.Len(t, n.auditEntries("steward.decommissioned"), 1)
}

// An identity that moves to another device while a report retires the steward keeps
// its status: the agent of that device was not removed.
func TestStewardRemovalReport_IdentityMovedDuringTheRetirement(t *testing.T) {
	n := newRemovalX509Node(t)
	id := n.request(removalSteward).ID
	status := n.record(removalSteward).Status
	n.store.beforeRetire = func() {
		require.NoError(t, n.store.RebindStewardIdentity(context.Background(), removalSteward, "device-of-another", []byte("another-key"), "file", "ed25519"))
	}

	require.Equal(t, http.StatusNoContent, n.report(n.stewardCert(removalSteward), finishedReport(id)).Code)

	assert.Equal(t, status, n.record(removalSteward).Status)
	assert.Empty(t, n.auditEntries("steward.decommissioned"))
}

// A move ends a removal that a person opened again after the move had read the
// steward. It is audited, although the state is the one that was read.
func TestMoveSteward_AuditsARemovalOpenedAgainInBetween(t *testing.T) {
	env := newCloneEnv(t)
	ctx := context.Background()
	const id = "steward-rm-again"
	env.addSteward(t, id, cloneTenant, cloneDeviceA, business.StewardStatusActive)
	putRemoval(t, env.steward, id, business.StewardRemovalFailed)
	before, err := env.steward.GetSteward(ctx, id)
	require.NoError(t, err)
	again := before.Removal.Clone()
	now := time.Now().UTC()
	again.State, again.SentAt = business.StewardRemovalSent, &now
	_, applied, err := env.steward.CompareAndSetRemoval(ctx, id, again.Revision, *again)
	require.NoError(t, err)
	require.True(t, applied)
	require.NoError(t, env.steward.UpdateStewardTenant(ctx, id, cloneTenant, "tenant-after-the-move"))

	env.server.auditRemovalEndedByStore(ctx, before, agentremoval.Person("operator"))

	requireRemovalAudit(t, env.auditActions(t, "steward.removal_failed"), id, "operator")
}

func TestLinkLockedCopy_EndsBothRemovals(t *testing.T) {
	env := newCloneEnv(t)
	wireRemovalEnding(env)
	env.addSteward(t, "steward-rm-lk", cloneTenant, cloneDeviceA, business.StewardStatusTampered)
	env.issueClientCerts(t, "steward-rm-lk", 1)
	copyID, entry := env.admitLocked(t, "steward-rm-lk")
	putRemoval(t, env.steward, "steward-rm-lk", business.StewardRemovalSent)
	putRemoval(t, env.steward, copyID, business.StewardRemovalSent)

	require.Equal(t, http.StatusOK, env.link("steward-rm-lk", entry.PendingID, false).Code)

	assert.Equal(t, business.StewardRemovalFailed, removalOf(t, env.steward, copyID).State)
	requireRemovalAudit(t, env.auditActions(t, "steward.removal_failed"), copyID, "operator")
	assert.Equal(t, business.StewardRemovalCancelled, removalOf(t, env.steward, "steward-rm-lk").State)
	requireRemovalAudit(t, env.auditActions(t, "steward.removal_cancelled"), "steward-rm-lk", "operator")
}

func TestMoveIdentity_AuditsTheEndedRemoval(t *testing.T) {
	env := newCloneEnv(t)
	env.addSteward(t, "steward-rm-mv", cloneTenant, cloneDeviceA, business.StewardStatusActive)
	env.addPending(t, "pending-rm-mv", cloneTenant, "steward-rm-mv", cloneDeviceB)
	env.issueClientCerts(t, "steward-rm-mv", 1)
	putRemoval(t, env.steward, "steward-rm-mv", business.StewardRemovalStarted)

	rec := callClone(env.server.handleMoveIdentity, http.MethodPost, "/", map[string]string{"id": "steward-rm-mv"},
		cloneTenant, map[string]string{"pending_id": "pending-rm-mv"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	requireRemovalAudit(t, env.auditActions(t, "steward.removal_cancelled"), "steward-rm-mv", "operator")
}

// changingPendingStore fails every approval after it ran change.
type changingPendingStore struct {
	business.PendingRegistrationStore
	change func()
}

func (s changingPendingStore) UpdateStatus(context.Context, string, string) error {
	s.change()
	return errors.New("store unavailable")
}

// An identity move that is undone leaves the identity with its device, also when the
// caller hangs up in between. The removal that the move ended stays ended.
func TestMoveIdentity_UndoneAfterTheCallerHungUp(t *testing.T) {
	for _, state := range []business.StewardRemovalState{business.StewardRemovalPending,
		business.StewardRemovalStarted, business.StewardRemovalFailed} {
		t.Run(string(state), func(t *testing.T) {
			const id = "steward-rm-un"
			env := newCloneEnv(t)
			env.addSteward(t, id, cloneTenant, cloneDeviceA, business.StewardStatusActive)
			env.addPending(t, "pending-rm-un", cloneTenant, id, cloneDeviceB)
			putRemoval(t, env.steward, id, state)
			rec := callClone(func(w http.ResponseWriter, r *http.Request) {
				ctx, hangUp := context.WithCancel(r.Context())
				defer hangUp()
				env.server.pendingStore = changingPendingStore{env.server.pendingStore, hangUp}
				env.server.handleMoveIdentity(w, r.WithContext(ctx))
			}, http.MethodPost, "/", map[string]string{"id": id}, cloneTenant, map[string]string{"pending_id": "pending-rm-un"})

			require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			after, err := env.steward.GetSteward(context.Background(), id)
			require.NoError(t, err)
			assert.Equal(t, cloneDeviceA, after.DeviceID)
			assert.Equal(t, business.StewardRemovalCancelled, after.Removal.State)
			requireRemovalAudit(t, env.auditActions(t, "steward.removal_cancelled"), id, "operator")
		})
	}
}

func TestRepairComplete_AuditsTheEndedRemoval(t *testing.T) {
	env := newRepairEnv(t)
	rs := newRepairSteward(t, env, repairTestID, "file")
	putRemoval(t, env.steward, repairTestID, business.StewardRemovalSigning)

	rec := rs.complete(rs.request(t, rs.newKS, nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	assert.Equal(t, business.StewardRemovalCancelled, removalOf(t, env.steward, repairTestID).State)
	requireRemovalAudit(t, env.auditActions(t, "steward.removal_cancelled"), repairTestID, "system")
}

// The audit event of a removal that a move ended is in the tenant it was asked in.
func TestMoveSteward_AuditsTheEndedRemovalInTheSourceTenant(t *testing.T) {
	for state, action := range map[business.StewardRemovalState]string{
		business.StewardRemovalPending: "steward.removal_cancelled",
		business.StewardRemovalSent:    "steward.removal_failed",
		business.StewardRemovalFailed:  "",
	} {
		t.Run(fmt.Sprint(state), func(t *testing.T) {
			const destination = "tenant-after-the-move"
			f, _ := refreshableFixture(t, business.StewardStatusActive, "require_approval")
			ctx := context.Background()
			_, err := f.server.tenantManager.CreateTenant(ctx,
				&tenant.TenantRequest{ID: destination, Name: destination, ParentID: testRootTenantID})
			require.NoError(t, err)
			putRemoval(t, f.server.stewardStore, statusStewardID, state)

			rec := postMoveSteward(f.server, statusStewardID, destination)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			require.NoError(t, f.server.auditManager.Flush(ctx))
			entries, err := f.server.auditManager.QueryEntries(ctx, &business.AuditFilter{
				Actions: []string{"steward.removal_cancelled", "steward.removal_failed"}})
			require.NoError(t, err)
			if action == "" {
				assert.Empty(t, entries, "the move ended nothing")
				return
			}
			entry := requireRemovalAudit(t, entries, statusStewardID, "cfgms-admin")
			assert.Equal(t, action, entry.Action)
			assert.Equal(t, testTenantID, entry.TenantID)
		})
	}
}
