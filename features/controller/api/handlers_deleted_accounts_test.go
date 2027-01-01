// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The deleted accounts (Epic #6490): a deleted person's triggers keep running and their
// publications keep verifying until an administrator revokes what they set up, which the
// deleted-account routes keep possible after the delete. These tests drive the real
// handlers over the real durable secret store, trigger store and fire path.

// tenantAccountAdmin is an mTLS administrator bound to tenantID holding perms.
func tenantAccountAdmin(tenantID string, perms ...string) *Principal {
	return &Principal{ID: "admin-of-" + tenantID, Channel: AuthChannelMTLS, TenantID: tenantID, Permissions: perms}
}

// listDeleted serves GET /api/v1/deleted-accounts for caller and decodes the list.
func listDeleted(t *testing.T, srv *Server, caller *Principal) DeletedAccountList {
	t.Helper()
	rec := accountCall(t, srv.handleListDeletedAccounts, http.MethodGet, "/api/v1/deleted-accounts", nil, nil, caller)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var envelope struct {
		Data DeletedAccountList `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope), rec.Body.String())
	return envelope.Data
}

// deletedUsernames is the usernames of list, by username.
func deletedUsernames(list DeletedAccountList) map[string]DeletedAccountInfo {
	out := map[string]DeletedAccountInfo{}
	for _, d := range list.DeletedAccounts {
		out[d.Username] = d
	}
	return out
}

// revokeDeleted serves POST /api/v1/deleted-accounts/{id}/revoke-set-up for caller.
func revokeDeleted(t *testing.T, srv *Server, id string, caller *Principal) *httptest.ResponseRecorder {
	t.Helper()
	return accountCall(t, srv.handleRevokeDeletedAccountSetUp, http.MethodPost, "/api/v1/deleted-accounts/"+id+"/revoke-set-up", nil,
		map[string]string{"id": id}, caller)
}

// revokeDeletedSetUpOf revokes what the deleted account id set up as the test
// administrator and returns the response's revocation part.
func revokeDeletedSetUpOf(t *testing.T, srv *Server, id string) SetUpRevocation {
	t.Helper()
	rec := revokeDeleted(t, srv, id, testAdminPrincipal())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rev := decodeRevocation(t, rec)
	require.True(t, rev.PublicationsRevoked, rec.Body.String())
	return rev
}

// deletedSetUp serves GET /api/v1/deleted-accounts/{id}/set-up for caller.
func deletedSetUp(t *testing.T, srv *Server, id string, caller *Principal) *httptest.ResponseRecorder {
	t.Helper()
	return accountCall(t, srv.handleGetDeletedAccountSetUp, http.MethodGet, "/api/v1/deleted-accounts/"+id+"/set-up", nil,
		map[string]string{"id": id}, caller)
}

// createAndDelete creates username (root scope when tenantID is empty) and deletes it
// without the revoke choice, returning its account ID.
func createAndDelete(t *testing.T, srv *Server, username, tenantID string) string {
	t.Helper()
	req := AccountRequest{Username: username, TenantID: tenantID, RootScope: tenantID == "", Permissions: []string{"steward:list"}}
	rec := postAccount(t, srv, testAdminPrincipal(), req)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id := testAccountID(t, srv, username)
	rec = deleteAccount(t, srv, testAdminPrincipal(), username)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	return id
}

// storeUndecodableDeletedAccount stores, in the system storage tenant, a deleted-account
// record whose record field does not decode.
func storeUndecodableDeletedAccount(t *testing.T, srv *Server, id string) {
	t.Helper()
	require.NoError(t, srv.secretStore.StoreSecret(context.Background(), &secretsif.SecretRequest{
		Key: deletedAccountKeyPrefix + id, TenantID: deletedAccountStorageTenant, CreatedBy: "test",
		Tags: []string{deletedAccountSecretType},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: deletedAccountSecretType,
			"id":                            id,
			"record":                        "{not json",
		},
	}))
}

// TestDeletedAccounts_ListInCallerScope: a tenant administrator lists the deleted
// accounts of their own subtree only, never a root-scope one; a root administrator lists
// them all, most recently deleted first, the root-scope one under the root tenant; a
// record that does not decode is never named and is counted in skipped for a root
// caller only; a live account is never listed.
func TestDeletedAccounts_ListInCallerScope(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	ctx := context.Background()
	rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	clientID := createAndDelete(t, f.server, "dl-client", tsClient1)
	createAndDelete(t, f.server, "dl-mspb", tsMSPB)
	rootID := createAndDelete(t, f.server, "dl-root", "")
	storeUndecodableDeletedAccount(t, f.server, "broken-undecodable")

	mspA := listDeleted(t, f.server, tenantAccountAdmin(tsMSPA, "account:list"))
	got := deletedUsernames(mspA)
	assert.ElementsMatch(t, []string{"ts-alice", "dl-client"}, deletedNames(got))
	assert.Equal(t, f.alice.ID, got["ts-alice"].ID)
	assert.Equal(t, tsMSPA, got["ts-alice"].TenantID)
	assert.Equal(t, clientID, got["dl-client"].ID)
	assert.Equal(t, tsClient1, got["dl-client"].TenantID)
	assert.False(t, got["dl-client"].DeletedAt.IsZero())
	assert.Equal(t, 0, mspA.Skipped, "only a root caller is told of undecodable records")

	mspB := listDeleted(t, f.server, tenantAccountAdmin(tsMSPB, "account:list"))
	assert.ElementsMatch(t, []string{"dl-mspb"}, deletedNames(deletedUsernames(mspB)))

	client := listDeleted(t, f.server, tenantAccountAdmin(tsClient1, "account:list"))
	assert.ElementsMatch(t, []string{"dl-client"}, deletedNames(deletedUsernames(client)), "a client admin does not see the MSP's records")

	all := listDeleted(t, f.server, testAdminPrincipal())
	got = deletedUsernames(all)
	assert.ElementsMatch(t, []string{"ts-alice", "dl-client", "dl-mspb", "dl-root"}, deletedNames(got))
	assert.Equal(t, rootID, got["dl-root"].ID)
	assert.True(t, got["dl-root"].RootScope)
	assert.Equal(t, f.server.rootTenantID(ctx), got["dl-root"].TenantID, "a root-scope account belongs to the root tenant")
	assert.Equal(t, 1, all.Skipped, "the undecodable record is counted for a root caller")
	var order []string
	for _, d := range all.DeletedAccounts {
		order = append(order, d.Username)
	}
	assert.Equal(t, []string{"dl-root", "dl-mspb", "dl-client", "ts-alice"}, order, "most recently deleted first")

	raw := accountCall(t, f.server.handleListDeletedAccounts, http.MethodGet, "/api/v1/deleted-accounts", nil, nil, testAdminPrincipal())
	assert.NotContains(t, raw.Body.String(), "broken-undecodable", "an undecodable record is never named")
	assert.NotContains(t, raw.Body.String(), "ts-bob", "a live account is not a deleted one")
	assert.NotContains(t, raw.Body.String(), "credentials")
}

func deletedNames(m map[string]DeletedAccountInfo) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestDeletedAccounts_RevokeStopsWhatTheDeletedOwnerSetUp: a deleted owner's triggers
// keep running until a tenant administrator revokes what the deleted person set up; the
// revoke stops both, names the administrator, stores the set-up revocation record and
// audits account.set_up_revoked with deleted: true and the outcome under the person's
// tenant.
func TestDeletedAccounts_RevokeStopsWhatTheDeletedOwnerSetUp(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	reason, _ := f.scheduledFire(t, "a-msp")
	require.Empty(t, reason, "precondition: the deleted owner's trigger keeps running")

	admin := tenantAccountAdmin(tsMSPA, "account:update")
	rec = revokeDeleted(t, f.server, f.alice.ID, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"username":"ts-alice"`)
	assert.Contains(t, rec.Body.String(), `"id":"`+f.alice.ID+`"`)
	rev := decodeRevocation(t, rec)
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, rev.RevokedSetUp)
	assert.True(t, rev.PublicationsRevoked)
	assert.False(t, rev.RevokeIncomplete)
	f.assertRevoked(t, "a-msp", admin.ID)
	f.assertRevoked(t, "a-client", admin.ID)
	f.assertRunning(t, "b-msp")
	reason, _ = f.scheduledFire(t, "a-msp")
	assert.Equal(t, trigger.FireReasonTriggerNotActive, reason)
	_, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
	require.NoError(t, err)
	assert.True(t, found, "the set-up revocation record is stored")

	events := f.auditEntries(t, tsMSPA, "account.set_up_revoked")
	require.Len(t, events, 1)
	ev := events[0]
	assert.Equal(t, admin.ID, ev.UserID)
	assert.Equal(t, business.AuditResultSuccess, ev.Result, "the revocation fully happened")
	assert.Equal(t, "ts-alice", ev.ResourceID)
	assert.Equal(t, true, ev.Details["deleted"])
	assert.Equal(t, f.alice.ID, ev.Details["account_id"])
	assert.Equal(t, true, ev.Details["revoke_set_up"])
	assert.Equal(t, true, ev.Details["publications_revoked"])
	assert.EqualValues(t, 2, ev.Details["revoked_count"])
	assert.Equal(t, false, ev.Details["revoke_incomplete"])
}

// TestDeletedAccounts_RevokeRefusesTheDeletedSignersPublication: a deleted publisher's
// version keeps verifying at a trigger fire until the deleted publisher's set-up is
// revoked through the route; the trigger (another person's) is not stopped.
func TestDeletedAccounts_RevokeRefusesTheDeletedSignersPublication(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	publisherID := testAccountID(t, f.server, f.pub.username)
	rec := deleteAccount(t, f.server, testAdminPrincipal(), f.pub.username)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	reason, _ := f.scheduledFire(t, "b-msp")
	require.Empty(t, reason, "the deleted publisher's version still verifies")

	rec = revokeDeleted(t, f.server, publisherID, tenantAccountAdmin(tsMSPA, "account:update"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.True(t, decodeRevocation(t, rec).PublicationsRevoked)
	reason, got := f.scheduledFire(t, "b-msp")
	assert.Equal(t, trigger.FireReasonVersionNotVerified, reason)
	assert.Nil(t, got.Stopped)
	assert.Equal(t, trigger.TriggerStatusActive, got.Status)
}

// TestDeletedAccounts_UnknownAndOutOfScopeAnswerTheSame404: an unknown ID, an ID that
// cannot be an account ID, a deleted account of another tenant and a root-scope deleted
// account (for a tenant administrator) answer the same 404 on the revoke and the set-up
// list, and nothing is revoked, stored or audited.
func TestDeletedAccounts_UnknownAndOutOfScopeAnswerTheSame404(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rootID := createAndDelete(t, f.server, "dl-root", "")
	mspB := tenantAccountAdmin(tsMSPB, "account:update", "account:get", "trigger:manage")
	mspA := tenantAccountAdmin(tsMSPA, "account:update", "account:get", "trigger:manage")

	cases := map[string]struct {
		id     string
		caller *Principal
	}{
		"unknown id":                     {"no-such-id", mspA},
		"not an account id":              {"a..b/c", mspA},
		"another tenant's account":       {f.alice.ID, mspB},
		"root-scope account to a tenant": {rootID, mspA},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for route, rec := range map[string]*httptest.ResponseRecorder{
				"revoke": revokeDeleted(t, f.server, c.id, c.caller),
				"set-up": deletedSetUp(t, f.server, c.id, c.caller),
			} {
				assert.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", route, rec.Body.String())
				assert.Equal(t, "ACCOUNT_NOT_FOUND", errorCode(t, rec), route)
				assert.Contains(t, rec.Body.String(), `"Account not found"`, route)
			}
		})
	}
	f.assertRunning(t, "a-msp")
	f.assertRunning(t, "a-client")
	for _, id := range []string{f.alice.ID, rootID} {
		_, found, err := f.server.setUpRevokedAt(context.Background(), id)
		require.NoError(t, err)
		assert.False(t, found)
	}
	for _, tenantID := range []string{tsMSPA, tsMSPB} {
		assert.Empty(t, f.auditEntries(t, tenantID, "account.set_up_revoked"))
	}

	// The root administrator reaches the root-scope deleted account.
	rec = revokeDeleted(t, f.server, rootID, testAdminPrincipal())
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// TestDeletedAccounts_RevokeRecordWriteFailure: when the set-up revocation record cannot
// be stored the deleted owner's triggers are still revoked, publications_revoked is false
// and the revocation is incomplete, in the response and in the audit.
func TestDeletedAccounts_RevokeRecordWriteFailure(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	f.server.secretStore = &failSetUpRevocationWrites{SecretStore: f.server.secretStore}
	admin := testAdminPrincipal()

	rec = revokeDeleted(t, f.server, f.alice.ID, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"publications_revoked":false`)
	rev := decodeRevocation(t, rec)
	assert.True(t, rev.RevokeIncomplete)
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, rev.RevokedSetUp, "the triggers are still revoked")
	f.assertRevoked(t, "a-msp", admin.ID)
	_, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
	require.NoError(t, err)
	assert.False(t, found)

	events := f.auditEntries(t, tsMSPA, "account.set_up_revoked")
	require.Len(t, events, 1)
	assert.Equal(t, true, events[0].Details["deleted"])
	assert.Equal(t, business.AuditResultFailure, events[0].Result, "the publications were not revoked: not a success")
	assert.Equal(t, false, events[0].Details["publications_revoked"])
	assert.Equal(t, true, events[0].Details["revoke_incomplete"])
	assert.EqualValues(t, 2, events[0].Details["revoked_count"])

	// A retry once the store takes the record completes the revocation.
	f.server.secretStore = f.server.secretStore.(*failSetUpRevocationWrites).SecretStore
	retry := revokeDeletedSetUpOf(t, f.server, f.alice.ID)
	assert.False(t, retry.RevokeIncomplete)
	assert.Empty(t, retry.RevokedSetUp, "the triggers were revoked by the first call")
	_, found, err = f.server.setUpRevokedAt(context.Background(), f.alice.ID)
	require.NoError(t, err)
	assert.True(t, found)
}

// TestDeletedAccounts_SetUpList: GET /deleted-accounts/{id}/set-up lists the triggers the
// deleted person owns in tenants the caller may see, and needs account:get as well as
// the route's trigger:manage gate.
func TestDeletedAccounts_SetUpList(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = deletedSetUp(t, f.server, f.alice.ID, tenantAccountAdmin(tsMSPA, "trigger:manage", "account:get"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var envelope struct {
		Data AccountSetUpResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &envelope))
	assert.Equal(t, "ts-alice", envelope.Data.Username)
	var ids []string
	for _, item := range envelope.Data.SetUp {
		ids = append(ids, item.ID)
	}
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, ids)

	rec = deletedSetUp(t, f.server, f.alice.ID, tenantAccountAdmin(tsMSPA, "trigger:manage"))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
}

// TestDeletedAccounts_InvalidRecordAnswers404: a deleted-account record that is not valid
// is not acted on: the revoke answers the account 404 and stores nothing.
func TestDeletedAccounts_InvalidRecordAnswers404(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	storeUndecodableDeletedAccount(t, f.server, "broken-record")
	rec := revokeDeleted(t, f.server, "broken-record", testAdminPrincipal())
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	_, found, err := f.server.setUpRevokedAt(context.Background(), "broken-record")
	require.NoError(t, err)
	assert.False(t, found)
}

// TestDeletedAccounts_RouteGates: through the real gate, the list needs account:list,
// the revoke needs account:update with its Strong floor and presence tap (as POST
// /accounts/{username}/revoke-set-up) and refuses an API key, and the set-up list takes trigger:manage's Strong
// floor with no tap.
func TestDeletedAccounts_RouteGates(t *testing.T) {
	server, _, _ := triggerGateFixture(t)
	router := mux.NewRouter()
	registerAccountSetUpRoutes(server, router.PathPrefix("/api/v1").Subrouter())
	serve := func(method, url string, p *Principal) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, triggerGateRequest(method, url, "", p))
		return rec
	}
	const list, revoke = "/api/v1/deleted-accounts", "/api/v1/deleted-accounts/no-such-id/revoke-set-up"

	rec := serve(http.MethodGet, list, triggerGatePrincipal("no-perm", session.AssuranceStrong, "account:get"))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	rec = serve(http.MethodGet, list, triggerGatePrincipal("lister", session.AssuranceBasic, "account:list"))
	assert.Equal(t, http.StatusOK, rec.Code, "account:list is a read with no elevated floor: %s", rec.Body.String())

	rec = serve(http.MethodPost, revoke, triggerGatePrincipal("no-perm", session.AssuranceStrong, "account:list"))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	rec = serve(http.MethodPost, revoke, triggerGatePrincipal("basic", session.AssuranceBasic, "account:update"))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "CFGMS-StepUp")
	rec = serve(http.MethodPost, revoke, triggerGatePrincipal("strong", session.AssuranceStrong, "account:update"))
	assertPresenceChallenge(t, rec, "account:update")
	apiKey := triggerGatePrincipal("api-key", session.AssuranceMachine, "account:update", "account:list")
	apiKey.Channel = AuthChannelAPIKey
	rec = serve(http.MethodPost, revoke, apiKey)
	assert.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, rec.Code, "an API key may not revoke: %s", rec.Body.String())
	assert.NotContains(t, rec.Body.String(), "ACCOUNT_NOT_FOUND", "refused at the gate, before the handler")

	req, found := permissionAssurance["account:update"]
	require.True(t, found)
	assert.True(t, req.RequireUserPresence)
	assert.NotContains(t, req.PresenceExemptRoutes, "POST /api/v1/deleted-accounts/{id}/revoke-set-up")
}

// offboardingHookStore is the real secret store with two one-shot hooks, run after the
// write they follow has succeeded: afterAccountCAS after the first account-record
// compare-and-swap (the delete's disable), afterDeletedRecord after the first
// deleted-account record write. A hook models another administrator's write landing at
// that point of the delete.
type offboardingHookStore struct {
	secretsif.SecretStore
	mu                 sync.Mutex
	afterAccountCAS    func()
	afterDeletedRecord func()
	deletedRecordWrite int
}

func (s *offboardingHookStore) take(hook *func()) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	fire := *hook
	*hook = nil
	return fire
}

func (s *offboardingHookStore) CompareAndSwapSecret(ctx context.Context, key string, expected int, req *secretsif.SecretRequest) (int, bool, error) {
	v, ok, err := s.SecretStore.CompareAndSwapSecret(ctx, key, expected, req)
	if ok && err == nil && req.Metadata[secretsif.MetadataKeySecretType] == accountSecretType {
		if fire := s.take(&s.afterAccountCAS); fire != nil {
			fire()
		}
	}
	return v, ok, err
}

func (s *offboardingHookStore) StoreSecret(ctx context.Context, req *secretsif.SecretRequest) error {
	err := s.SecretStore.StoreSecret(ctx, req)
	if err == nil && strings.HasPrefix(req.Key, deletedAccountKeyPrefix) {
		s.mu.Lock()
		s.deletedRecordWrite++
		s.mu.Unlock()
		if fire := s.take(&s.afterDeletedRecord); fire != nil {
			fire()
		}
	}
	return err
}

// revokeSignCredential revokes the publish fixture's signing passkey on the stored
// account, as POST .../credentials/{id}/revoke does.
func revokeSignCredential(t *testing.T, f *publishFixture) {
	t.Helper()
	mutateStoredAccount(t, f.server, f.username, func(a *account) {
		a.Credentials = nil
		a.RevokedCredentialIDs = append(a.RevokedCredentialIDs, f.credID)
	})
}

// assertRecordWithoutSignCredential asserts the deleted-account record of id holds the
// fixture's signing passkey only as revoked.
func assertRecordWithoutSignCredential(t *testing.T, f *publishFixture, id string) {
	t.Helper()
	deleted, err := f.server.deletedAccountByID(context.Background(), id)
	require.NoError(t, err)
	require.NotNil(t, deleted)
	for _, c := range deleted.Credentials {
		assert.NotEqual(t, f.credID, c.ID, "a passkey revoked during the delete is not in the record")
	}
	assert.True(t, deleted.credentialIDRevoked(f.credID))
}

// TestDeleteAccount_RecordTakenFromTheStoredAccount: the deleted-account record is built
// from the account as stored when it is written, never from the copy taken at the
// disable. A passkey revoked on the live record after the disable, or after the record
// was first written, is not in the record, and a publication signed with it is refused.
func TestDeleteAccount_RecordTakenFromTheStoredAccount(t *testing.T) {
	t.Parallel()
	t.Run("revoked after the disable", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		id := testAccountID(t, f.server, f.username)
		hooks := &offboardingHookStore{SecretStore: f.server.secretStore}
		hooks.afterAccountCAS = func() { revokeSignCredential(t, f) }
		f.server.secretStore = hooks

		rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Nil(t, hooks.afterAccountCAS, "precondition: the revocation ran after the disable")
		assertRecordWithoutSignCredential(t, f, id)
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("revoked after the record was written", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		id := testAccountID(t, f.server, f.username)
		hooks := &offboardingHookStore{SecretStore: f.server.secretStore}
		hooks.afterDeletedRecord = func() { revokeSignCredential(t, f) }
		f.server.secretStore = hooks

		rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 2, hooks.deletedRecordWrite, "the fence lost, so the record was written again")
		assertRecordWithoutSignCredential(t, f, id)
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("certificate bound after the revocations: not deleted", func(t *testing.T) {
		f := newPublishFixture(t)
		id := testAccountID(t, f.server, f.username)
		hooks := &offboardingHookStore{SecretStore: f.server.secretStore}
		hooks.afterAccountCAS = func() {
			mutateStoredAccount(t, f.server, f.username, func(a *account) {
				a.CertBindings = append(a.CertBindings, CertBinding{Serial: "late-serial", Fingerprint: "late", BoundAt: time.Now().UTC()})
			})
		}
		f.server.secretStore = hooks

		rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		assert.Equal(t, "ACCOUNT_DELETE_FAILED", errorCode(t, rec))
		live, err := f.server.loadAccountByIDFresh(context.Background(), id)
		require.NoError(t, err)
		require.NotNil(t, live, "the account is not deleted")
		assert.True(t, live.Disabled)
		deleted, err := f.server.deletedAccountByID(context.Background(), id)
		require.NoError(t, err)
		assert.Nil(t, deleted, "no record is written for an account that changed")
	})
}

// TestDeletedAccount_RecordKeepsCertBindingsForThePolicy: the software-authenticator
// policy decides a deleted root agent account as it decided the live one: a bound
// certificate refuses its software credentials either way, and without one both are
// permitted.
func TestDeletedAccount_RecordKeepsCertBindingsForThePolicy(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, bindings := range map[string][]CertBinding{
		"with a bound certificate": {{Serial: "s-1", Fingerprint: "fp-1", BoundAt: time.Now().UTC()}},
		"with none":                nil,
	} {
		t.Run(name, func(t *testing.T) {
			srv := setupTestServer(t)
			srv.SetSoftwareAuthenticatorRootAgentAccounts(true)
			live := &account{ID: "root-agent-" + strings.ReplaceAll(name, " ", "-"), Username: "root-agent", RootScope: true,
				AllowSoftwareAuthenticator: true, CertBindings: bindings, Disabled: true}
			require.NoError(t, srv.persistDeletedAccount(ctx, live, "test"))
			deleted, err := srv.deletedAccountByID(ctx, live.ID)
			require.NoError(t, err)
			require.NotNil(t, deleted)
			assert.Equal(t, len(bindings), len(deleted.CertBindings))

			wantOK, wantReason, err := srv.softwareAuthenticatorDecision(ctx, live)
			require.NoError(t, err)
			gotOK, gotReason, err := srv.softwareAuthenticatorDecision(ctx, deleted)
			require.NoError(t, err)
			assert.Equal(t, wantOK, gotOK)
			assert.Equal(t, wantReason, gotReason)
			assert.Equal(t, len(bindings) == 0, gotOK)
		})
	}
}

// TestDeletedAccounts_LiveAccountIsNotDeleted: a deleted-account record left by a delete
// that did not complete (the account record is still there) is not listed, and the
// revoke and set-up routes answer 404 ACCOUNT_NOT_DELETED to a caller who may reach the
// live account (the plain account 404 to one who may not), acting on nothing; a store
// failure reading the live account answers 500.
func TestDeletedAccounts_LiveAccountIsNotDeleted(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	ctx := context.Background()
	live, err := f.server.loadAccountByIDFresh(ctx, f.alice.ID)
	require.NoError(t, err)
	require.NotNil(t, live)
	require.NoError(t, f.server.persistDeletedAccount(ctx, live, "test"))
	leftover, err := f.server.deletedAccountByID(ctx, f.alice.ID)
	require.NoError(t, err)
	require.NotNil(t, leftover, "precondition: the record is there")

	assert.NotContains(t, deletedNames(deletedUsernames(listDeleted(t, f.server, testAdminPrincipal()))), "ts-alice")
	assert.NotContains(t, deletedNames(deletedUsernames(listDeleted(t, f.server, tenantAccountAdmin(tsMSPA, "account:list")))), "ts-alice")

	mspA := tenantAccountAdmin(tsMSPA, "account:update", "account:get", "trigger:manage")
	for route, rec := range map[string]*httptest.ResponseRecorder{
		"revoke": revokeDeleted(t, f.server, f.alice.ID, mspA),
		"set-up": deletedSetUp(t, f.server, f.alice.ID, mspA),
	} {
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", route, rec.Body.String())
		assert.Equal(t, "ACCOUNT_NOT_DELETED", errorCode(t, rec), route)
		assert.Contains(t, rec.Body.String(), "/api/v1/accounts/{username}", route)
	}
	mspB := tenantAccountAdmin(tsMSPB, "account:update", "account:get", "trigger:manage")
	rec := revokeDeleted(t, f.server, f.alice.ID, mspB)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	assert.Equal(t, "ACCOUNT_NOT_FOUND", errorCode(t, rec), "out of the live account's scope: the plain 404")

	f.assertRunning(t, "a-msp")
	_, found, err := f.server.setUpRevokedAt(ctx, f.alice.ID)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Empty(t, f.auditEntries(t, tsMSPA, "account.set_up_revoked"))

	f.server.secretStore = &liveAccountListFailingStore{SecretStore: f.server.secretStore}
	_, err = f.server.loadAccountByIDFresh(ctx, f.alice.ID)
	require.Error(t, err, "precondition: the live account cannot be read")
	rec = revokeDeleted(t, f.server, f.alice.ID, testAdminPrincipal())
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "STORE_ERROR", errorCode(t, rec))
	rec = accountCall(t, f.server.handleListDeletedAccounts, http.MethodGet, "/api/v1/deleted-accounts", nil, nil, testAdminPrincipal())
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	_, found, err = f.server.setUpRevokedAt(ctx, f.alice.ID)
	require.NoError(t, err)
	assert.False(t, found)
}

// liveAccountListFailingStore is the real secret store failing every listing of live
// account records; deleted-account records still read.
type liveAccountListFailingStore struct {
	secretsif.SecretStore
}

func (s *liveAccountListFailingStore) ListSecrets(ctx context.Context, filter *secretsif.SecretFilter) ([]*secretsif.SecretMetadata, error) {
	if filter != nil && filter.Metadata[secretsif.MetadataKeySecretType] == accountSecretType {
		return nil, errSimulatedOutage
	}
	return s.SecretStore.ListSecrets(ctx, filter)
}

// TestDeletedAccounts_ScopeMatrix: on the revoke and the set-up list, a client
// administrator cannot reach their parent MSP's deleted account and a sibling client's
// administrator cannot reach the client's (both the plain 404), while the parent MSP's
// administrator reaches the client's (200).
func TestDeletedAccounts_ScopeMatrix(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	clientID := createAndDelete(t, f.server, "dl-client", tsClient1)
	perms := []string{"account:update", "account:get", "trigger:manage"}

	cases := []struct {
		name   string
		id     string
		caller *Principal
		want   int
	}{
		{"client admin on the parent MSP's record", f.alice.ID, tenantAccountAdmin(tsClient1, perms...), http.StatusNotFound},
		{"sibling client admin on the client's record", clientID, tenantAccountAdmin("ts-client-1b", perms...), http.StatusNotFound},
		{"parent MSP admin on the client's record", clientID, tenantAccountAdmin(tsMSPA, perms...), http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setUp := deletedSetUp(t, f.server, c.id, c.caller)
			assert.Equal(t, c.want, setUp.Code, setUp.Body.String())
			revoke := revokeDeleted(t, f.server, c.id, c.caller)
			assert.Equal(t, c.want, revoke.Code, revoke.Body.String())
			if c.want == http.StatusNotFound {
				assert.Equal(t, "ACCOUNT_NOT_FOUND", errorCode(t, setUp))
				assert.Equal(t, "ACCOUNT_NOT_FOUND", errorCode(t, revoke))
			}
		})
	}
	f.assertRunning(t, "a-msp")
	_, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
	require.NoError(t, err)
	assert.False(t, found, "no refused call revoked anything")
}

// TestDeletedAccounts_RevokeTwice: a second revoke of the same deleted account succeeds,
// names no trigger already revoked and moves the recorded revocation time to itself.
func TestDeletedAccounts_RevokeTwice(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	first := revokeDeletedSetUpOf(t, f.server, f.alice.ID)
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, first.RevokedSetUp)
	firstAt, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
	require.NoError(t, err)
	require.True(t, found)

	second := revokeDeletedSetUpOf(t, f.server, f.alice.ID)
	assert.Empty(t, second.RevokedSetUp)
	assert.False(t, second.RevokeIncomplete)
	secondAt, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
	require.NoError(t, err)
	require.True(t, found)
	assert.True(t, secondAt.After(firstAt), "the revocation time moves to the later call")
	f.assertRevoked(t, "a-msp", testAdminPrincipal().ID)
	f.assertRunning(t, "b-msp")
}

// accountRemovalHookStore is the real secret store that runs beforeRemoval once, just
// before the account record of username is deleted (after the delete's confirming
// rewrite), and fails every account-record deletion while failRemoval is set.
type accountRemovalHookStore struct {
	secretsif.SecretStore
	username      string
	beforeRemoval func()
	failRemoval   bool
}

func (s *accountRemovalHookStore) DeleteSecret(ctx context.Context, key string) error {
	if strings.HasSuffix(key, "/"+accountStoreKey(s.username)) {
		if s.failRemoval {
			return errSimulatedOutage
		}
		if fire := s.beforeRemoval; fire != nil {
			s.beforeRemoval = nil
			fire()
		}
	}
	return s.SecretStore.DeleteSecret(ctx, key)
}

// deletedRecordWriteFailingStore is the real secret store failing every compare-and-swap
// of a deleted-account record.
type deletedRecordWriteFailingStore struct {
	secretsif.SecretStore
}

func (s *deletedRecordWriteFailingStore) CompareAndSwapSecret(ctx context.Context, key string, expected int, req *secretsif.SecretRequest) (int, bool, error) {
	if strings.HasPrefix(req.Key, deletedAccountKeyPrefix) {
		return 0, false, errSimulatedOutage
	}
	return s.SecretStore.CompareAndSwapSecret(ctx, key, expected, req)
}

// failedDelete leaves the publish fixture's account in the state a delete that could not
// remove the account record leaves it: disabled, with its deleted-account record written.
func failedDelete(t *testing.T, f *publishFixture, id string) {
	t.Helper()
	store := f.server.secretStore
	f.server.secretStore = &accountRemovalHookStore{SecretStore: store, username: f.username, failRemoval: true}
	rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	require.Equal(t, "ACCOUNT_DELETE_FAILED", errorCode(t, rec))
	f.server.secretStore = store
	deleted, err := f.server.deletedAccountByID(context.Background(), id)
	require.NoError(t, err)
	require.NotNil(t, deleted)
	require.Len(t, deleted.Credentials, 1, "precondition: the record holds the passkey")
}

// TestDeletedAccount_PasskeyRevokeNarrowsTheRecord: a passkey revoked on an account that
// has a deleted-account record (a failed delete, or a revoke landing between the
// delete's confirming rewrite and its removal of the account record) is removed from
// the record too, so what it signed is refused once the account is gone. When the record
// cannot be updated the revoke answers 500, and a retry completes it.
func TestDeletedAccount_PasskeyRevokeNarrowsTheRecord(t *testing.T) {
	t.Parallel()
	credParam := func(f *publishFixture) string { return base64.RawURLEncoding.EncodeToString(f.credID) }
	t.Run("after a failed delete", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		id := testAccountID(t, f.server, f.username)
		failedDelete(t, f, id)

		rec := doRevokeCredential(t, f.server, f.username, credParam(f))
		require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
		assertRecordWithoutSignCredential(t, f, id)
		removeAccountSecret(t, f.server, f.username)
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("between the confirming rewrite and the removal", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		id := testAccountID(t, f.server, f.username)
		hooks := &accountRemovalHookStore{SecretStore: f.server.secretStore, username: f.username}
		hooks.beforeRemoval = func() {
			rec := doRevokeCredential(t, f.server, f.username, credParam(f))
			require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
		}
		f.server.secretStore = hooks

		rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Nil(t, hooks.beforeRemoval, "precondition: the revoke ran before the removal")
		assertRecordWithoutSignCredential(t, f, id)
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("record update fails, then the retry completes it", func(t *testing.T) {
		f := newPublishFixture(t)
		id := testAccountID(t, f.server, f.username)
		failedDelete(t, f, id)
		store := f.server.secretStore
		f.server.secretStore = &deletedRecordWriteFailingStore{SecretStore: store}
		rec := doRevokeCredential(t, f.server, f.username, credParam(f))
		assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())

		f.server.secretStore = store
		rec = doRevokeCredential(t, f.server, f.username, credParam(f))
		assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		assertRecordWithoutSignCredential(t, f, id)
	})
}

// TestDeleteAccount_ConcurrentDeleteCompletes: when another delete of the same account
// completes while this one runs, this delete finds the account record gone and the
// deleted-account record there, and answers a successful delete, running its revoke
// choice; with the account record gone and no record, it answers ACCOUNT_DELETE_FAILED.
func TestDeleteAccount_ConcurrentDeleteCompletes(t *testing.T) {
	t.Parallel()
	t.Run("the other delete completed", func(t *testing.T) {
		f := newSetUpFixture(t)
		hooks := &offboardingHookStore{SecretStore: f.server.secretStore}
		hooks.afterAccountCAS = func() {
			other := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
			require.Equal(t, http.StatusOK, other.Code, other.Body.String())
		}
		f.server.secretStore = hooks

		rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-alice?revoke_set_up=true", nil,
			map[string]string{"username": "ts-alice"}, testAdminPrincipal())
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Nil(t, hooks.afterAccountCAS, "precondition: the other delete ran")
		assert.Contains(t, rec.Body.String(), `"deleted":true`)
		rev := decodeRevocation(t, rec)
		assert.True(t, rev.PublicationsRevoked)
		assert.ElementsMatch(t, []string{"a-msp", "a-client"}, rev.RevokedSetUp)
		f.assertRevoked(t, "a-msp", testAdminPrincipal().ID)
		deleted, err := f.server.deletedAccountByID(context.Background(), f.alice.ID)
		require.NoError(t, err)
		assert.NotNil(t, deleted)
	})
	t.Run("gone with no deleted-account record", func(t *testing.T) {
		f := newSetUpFixture(t)
		hooks := &offboardingHookStore{SecretStore: f.server.secretStore}
		hooks.afterAccountCAS = func() { removeAccountSecret(t, f.server, "ts-alice") }
		f.server.secretStore = hooks

		rec := deleteAccount(t, f.server, testAdminPrincipal(), "ts-alice")
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		assert.Equal(t, "ACCOUNT_DELETE_FAILED", errorCode(t, rec))
		f.assertRunning(t, "a-msp")
	})
}
