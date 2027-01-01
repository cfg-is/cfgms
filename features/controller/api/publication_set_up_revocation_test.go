// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A workflow publication outlives its signer's access change (Epic #6490): the signer
// being disabled or losing workflow:publish leaves it verifying. Revoking what the
// signer set up revokes it, through the one set-up revocation record every run start
// reads (a manual run, a trigger fire and an automation grant run alike). These tests
// drive the real publish ceremony (a real software authenticator), the real account
// routes and the real run paths over the real durable secret store.

// revokeSetUpOf revokes what username set up through POST /accounts/{username}/revoke-set-up
// as the test administrator and returns the response's revocation part.
func revokeSetUpOf(t *testing.T, srv *Server, username string) SetUpRevocation {
	t.Helper()
	rec := accountCall(t, srv.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/"+username+"/revoke-set-up", nil,
		map[string]string{"username": username}, testAdminPrincipal())
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rev := decodeRevocation(t, rec)
	require.True(t, rev.PublicationsRevoked, rec.Body.String())
	return rev
}

// failSetUpRevocationWrites is the real secret store with every write of a set-up
// revocation record failing as a store failure does; every other call goes to the store.
type failSetUpRevocationWrites struct {
	secretsif.SecretStore
}

func (s *failSetUpRevocationWrites) CompareAndSwapSecret(ctx context.Context, key string, expectedVersion int, req *secretsif.SecretRequest) (int, bool, error) {
	if strings.HasPrefix(req.Key, setUpRevocationKeyPrefix) {
		return 0, false, errors.New("storage error")
	}
	return s.SecretStore.CompareAndSwapSecret(ctx, key, expectedVersion, req)
}

// recordRevocation stores a set-up revocation of id at at and returns the stored time.
func recordRevocation(t *testing.T, srv *Server, id, by string, at time.Time) time.Time {
	t.Helper()
	stored, err := srv.recordSetUpRevocation(context.Background(), id, by, at)
	require.NoError(t, err)
	return stored
}

// writeRawSetUpRevocation replaces id's set-up revocation record with one carrying
// metadata as given, bypassing recordSetUpRevocation (which only moves forward and
// writes well-formed records), as a damaged or older record would be stored.
func writeRawSetUpRevocation(t *testing.T, srv *Server, id string, metadata map[string]string) {
	t.Helper()
	ctx := context.Background()
	ref := audit.SystemTenantID + "/" + setUpRevocationKeyPrefix + id
	if err := srv.secretStore.DeleteSecret(ctx, ref); err != nil {
		require.ErrorIs(t, err, secretsif.ErrSecretNotFound)
	}
	_, ok, err := srv.secretStore.CompareAndSwapSecret(ctx, ref, 0, &secretsif.SecretRequest{
		Key: setUpRevocationKeyPrefix + id, TenantID: audit.SystemTenantID, CreatedBy: "test",
		Tags: []string{setUpRevocationSecretType}, Metadata: metadata,
	})
	require.NoError(t, err)
	require.True(t, ok)
}

// revocationMetadata is a well-formed record's metadata for id revoked at revokedAt.
func revocationMetadata(id, revokedAt string) map[string]string {
	return map[string]string{
		secretsif.MetadataKeySecretType: setUpRevocationSecretType,
		setUpRevocationAccountKey:       id,
		"revoked_at":                    revokedAt,
		"revoked_by":                    "admin",
	}
}

// unreadableSetUpRevocations is the real secret store with every stored set-up
// revocation record unreadable, as a record that no longer decrypts is: listings skip it
// silently (as the encrypted providers do), and a direct read of it fails. A record that
// does not exist still reads as not found.
type unreadableSetUpRevocations struct {
	secretsif.SecretStore
}

var errUndecryptable = errors.New("failed to decrypt secret")

func (s *unreadableSetUpRevocations) GetTenantSecret(ctx context.Context, tenantID, key string) (*secretsif.Secret, error) {
	sec, err := s.SecretStore.(secretsif.TenantSecretAccessor).GetTenantSecret(ctx, tenantID, key)
	if err == nil && strings.HasPrefix(key, setUpRevocationKeyPrefix) {
		return nil, errUndecryptable
	}
	return sec, err
}

func (s *unreadableSetUpRevocations) DeleteTenantSecret(ctx context.Context, tenantID, key string) error {
	return s.SecretStore.(secretsif.TenantSecretAccessor).DeleteTenantSecret(ctx, tenantID, key)
}

func (s *unreadableSetUpRevocations) GetSecret(ctx context.Context, ref string) (*secretsif.Secret, error) {
	sec, err := s.SecretStore.GetSecret(ctx, ref)
	if err == nil && strings.Contains(ref, setUpRevocationKeyPrefix) {
		return nil, errUndecryptable
	}
	return sec, err
}

func (s *unreadableSetUpRevocations) ListSecrets(ctx context.Context, filter *secretsif.SecretFilter) ([]*secretsif.SecretMetadata, error) {
	metas, err := s.SecretStore.ListSecrets(ctx, filter)
	kept := metas[:0]
	for _, m := range metas {
		if !strings.HasPrefix(m.Key, setUpRevocationKeyPrefix) {
			kept = append(kept, m)
		}
	}
	return kept, err
}

// watchSetUpRevocationWrites is the real secret store calling before before each write
// of a set-up revocation record, and counting them.
type watchSetUpRevocationWrites struct {
	secretsif.SecretStore
	before func()
	writes int
}

func (s *watchSetUpRevocationWrites) CompareAndSwapSecret(ctx context.Context, key string, expectedVersion int, req *secretsif.SecretRequest) (int, bool, error) {
	if strings.HasPrefix(req.Key, setUpRevocationKeyPrefix) {
		s.writes++
		if s.before != nil {
			s.before()
		}
	}
	return s.SecretStore.CompareAndSwapSecret(ctx, key, expectedVersion, req)
}

// contendedSetUpRevocationWrites is the real secret store losing every compare-and-swap
// of a set-up revocation record, as a writer that always races another one does.
type contendedSetUpRevocationWrites struct {
	secretsif.SecretStore
	attempts int
}

func (s *contendedSetUpRevocationWrites) CompareAndSwapSecret(ctx context.Context, key string, expectedVersion int, req *secretsif.SecretRequest) (int, bool, error) {
	if strings.HasPrefix(req.Key, setUpRevocationKeyPrefix) {
		s.attempts++
		return 0, false, nil
	}
	return s.SecretStore.CompareAndSwapSecret(ctx, key, expectedVersion, req)
}

// TestPublication_SignerAccessChangeKeepsVerifying: the signer disabled, without
// workflow:publish, or moved out of the workflow's tenant, all at once, leaves a
// published version verifying.
func TestPublication_SignerAccessChangeKeepsVerifying(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*account){
		"disabled":                func(a *account) { a.Disabled = true },
		"workflow:publish lost":   func(a *account) { a.Permissions = nil },
		"moved to another tenant": func(a *account) { a.TenantID = "tenant-z" },
		"all at once": func(a *account) {
			a.Disabled, a.Permissions = true, []string{"steward:list"}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPublishFixture(t)
			published := f.publishedVersion(t, "1.0.0")
			f.mutateAccount(t, change)
			assert.NoError(t, f.verify(t, published))
		})
	}
}

// TestPublication_RefusedAfterPasskeyRemovedOrSetUpRevoked: a passkey removed from the
// live signer and a revocation of what the signer set up each stop a publication. A
// revocation does not reach a publication whose ceremony began after it.
func TestPublication_RefusedAfterPasskeyRemovedOrSetUpRevoked(t *testing.T) {
	t.Parallel()
	t.Run("passkey removed", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		f.mutateAccount(t, func(a *account) { a.Credentials = nil })
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("set-up revoked", func(t *testing.T) {
		f := newPublishFixture(t)
		// An earlier revocation, made before this ceremony could begin, does not reach it.
		id := testAccountID(t, f.server, f.username)
		recordRevocation(t, f.server, id, "admin",
			time.Now().Add(-operatorpayload.WorkflowEnvelopeMaxTTL-workflow.PublicationRevocationSkew-time.Minute))
		published := f.publishedVersion(t, "1.0.0")
		require.NoError(t, f.verify(t, published))

		revokeSetUpOf(t, f.server, f.username)
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
}

// TestSetUpRevocationRecord_ForwardOnlyNeverAnAccountOutlivesTheAccount: the record only
// moves forward (an earlier revocation leaves the later one and who made it), is never
// listed or looked up as an account, and stays when the account is deleted.
func TestSetUpRevocationRecord_ForwardOnlyNeverAnAccountOutlivesTheAccount(t *testing.T) {
	t.Parallel()
	srv := setupTestServer(t)
	ctx := context.Background()
	rec := postAccount(t, srv, testAdminPrincipal(), AccountRequest{Username: "rev-user", TenantID: "tenant-a"})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id := testAccountID(t, srv, "rev-user")

	_, found, err := srv.setUpRevokedAt(ctx, id)
	require.NoError(t, err)
	assert.False(t, found, "no record before any revocation")

	t2 := time.Date(2026, 12, 20, 12, 0, 0, 123, time.UTC)
	assert.True(t, recordRevocation(t, srv, id, "admin-2", t2).Equal(t2))
	assert.True(t, recordRevocation(t, srv, id, "admin-1", t2.Add(-time.Hour)).Equal(t2), "the stored time is returned, not the request's")
	at, found, err := srv.setUpRevokedAt(ctx, id)
	require.NoError(t, err)
	require.True(t, found)
	assert.True(t, at.Equal(t2), "an earlier revocation does not move it back")
	m, err := srv.setUpRevocationRecord(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "admin-2", m.Metadata["revoked_by"], "who made the kept revocation stays with it")
	assert.Equal(t, id, m.Metadata["account_id"])
	assert.NotEmpty(t, m.Metadata["updated_at"])

	t3 := t2.Add(time.Minute)
	recordRevocation(t, srv, id, "admin-3", t3.In(time.FixedZone("UTC+2", 7200)))
	at, _, err = srv.setUpRevokedAt(ctx, id)
	require.NoError(t, err)
	assert.True(t, at.Equal(t3))
	assert.Equal(t, time.UTC, at.Location(), "stored and read in UTC")

	// Never an account: not listed, not found by its key as a username, not by id.
	metas, err := srv.listAccountSecrets(ctx)
	require.NoError(t, err)
	for _, meta := range metas {
		assert.False(t, strings.HasPrefix(meta.Key, setUpRevocationKeyPrefix), "listed as an account: %s", meta.Key)
	}
	acct, err := srv.getAccount(ctx, setUpRevocationKeyPrefix+id)
	require.NoError(t, err)
	assert.Nil(t, acct, "the record's key is no username that can log in")
	list := accountCall(t, srv.handleListAccounts, http.MethodGet, "/api/v1/accounts", nil, nil, testAdminPrincipal())
	require.Equal(t, http.StatusOK, list.Code, list.Body.String())
	assert.NotContains(t, list.Body.String(), setUpRevocationKeyPrefix)

	// It outlives the account.
	del := deleteAccount(t, srv, testAdminPrincipal(), "rev-user")
	require.Equal(t, http.StatusOK, del.Code, del.Body.String())
	gone, err := srv.loadAccountByIDFresh(ctx, id)
	require.NoError(t, err)
	assert.Nil(t, gone)
	at, found, err = srv.setUpRevokedAt(ctx, id)
	require.NoError(t, err)
	assert.True(t, found, "deleting the account leaves its set-up revocation")
	assert.True(t, at.Equal(t3))

	_, err = srv.recordSetUpRevocation(ctx, "../escape", "admin", t3)
	assert.Error(t, err, "an id that cannot name a record is refused")
	_, _, err = srv.setUpRevokedAt(ctx, "../escape")
	assert.Error(t, err, "an id that cannot name a record is never read as not revoked")
}

// TestSetUpRevocationRecord_ReadByAnotherControllerAfterTheFirstCloses: a revocation
// stored by one controller is read, from the shared durable store, by another controller
// after the first has closed.
func TestSetUpRevocationRecord_ReadByAnotherControllerAfterTheFirstCloses(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)
	rec := postAccount(t, nodeA, testAdminPrincipal(), AccountRequest{Username: "restart-user", TenantID: "tenant-a"})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	id := testAccountID(t, nodeA, "restart-user")
	rev := revokeSetUpOf(t, nodeA, "restart-user")
	assert.True(t, rev.RevokeIncomplete, "no trigger manager is wired on this node")

	closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, nodeA.Close(closeCtx))

	at, found, err := nodeB.setUpRevokedAt(context.Background(), id)
	require.NoError(t, err)
	require.True(t, found, "the new controller reads the stored revocation")
	assert.WithinDuration(t, time.Now(), at, time.Minute)
}

// TestRevokeSetUp_EveryRouteStoresTheRecordFirst: each revoke-set-up route stores the
// person's set-up revocation record once, before it revokes any of their triggers,
// answers publications_revoked and audits it with the stored time; a route without the
// revoke choice stores nothing.
func TestRevokeSetUp_EveryRouteStoresTheRecordFirst(t *testing.T) {
	t.Parallel()
	routes := []struct {
		name, action string
		auditTenant  string
		call         func(t *testing.T, f *setUpFixture) *httptest.ResponseRecorder
	}{
		{"PUT account", "account.disabled", tsMSPA, func(t *testing.T, f *setUpFixture) *httptest.ResponseRecorder {
			return accountCall(t, f.server.handleUpdateAccount, http.MethodPut, "/api/v1/accounts/ts-alice", disableBody(true),
				map[string]string{"username": "ts-alice"}, testAdminPrincipal())
		}},
		{"DELETE account", "account.deleted", tsMSPA, func(t *testing.T, f *setUpFixture) *httptest.ResponseRecorder {
			return accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-alice?revoke_set_up=true", nil,
				map[string]string{"username": "ts-alice"}, testAdminPrincipal())
		}},
		{"role revoke", "account.role_revoked", tsMSPA, func(t *testing.T, f *setUpFixture) *httptest.ResponseRecorder {
			return f.revokeRole(f.alice.ID, testAdminPrincipal())
		}},
		{"POST revoke-set-up", "account.set_up_revoked", tsMSPA, func(t *testing.T, f *setUpFixture) *httptest.ResponseRecorder {
			return accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/ts-alice/revoke-set-up", nil,
				map[string]string{"username": "ts-alice"}, testAdminPrincipal())
		}},
	}
	for _, r := range routes {
		t.Run(r.name, func(t *testing.T) {
			f := roleRevokeFixture(t)
			// The record is stored first: at its write every trigger the person owns is
			// still running.
			watch := &watchSetUpRevocationWrites{SecretStore: f.server.secretStore}
			checked := false
			watch.before = func() {
				f.assertRunning(t, "a-msp")
				f.assertRunning(t, "a-client")
				checked = true
			}
			f.server.secretStore = watch
			before := time.Now().UTC()
			rec := r.call(t, f)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.True(t, checked, "the record write was observed")
			assert.Equal(t, 1, watch.writes, "the record is stored once per request")
			assert.Contains(t, rec.Body.String(), `"publications_revoked":true`)
			rev := decodeRevocation(t, rec)
			assert.False(t, rev.RevokeIncomplete)
			assert.ElementsMatch(t, []string{"a-msp", "a-client"}, rev.RevokedSetUp)

			at, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
			require.NoError(t, err)
			require.True(t, found, "the route stored the record")
			assert.False(t, at.Before(before.Truncate(time.Microsecond)))
			_, bobFound, err := f.server.setUpRevokedAt(context.Background(), f.bob.ID)
			require.NoError(t, err)
			assert.False(t, bobFound, "only the person's own record")

			events := f.auditEntries(t, r.auditTenant, r.action)
			require.Len(t, events, 1)
			assert.Equal(t, true, events[0].Details["publications_revoked"])
			assert.Equal(t, at.Format(time.RFC3339Nano), events[0].Details["set_up_revoked_at"], "the audit carries the stored time")
		})
	}

	t.Run("without the revoke choice", func(t *testing.T) {
		f := newSetUpFixture(t)
		rec := accountCall(t, f.server.handleUpdateAccount, http.MethodPut, "/api/v1/accounts/ts-alice", disableBody(false),
			map[string]string{"username": "ts-alice"}, testAdminPrincipal())
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), `"publications_revoked":false`)
		_, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
		require.NoError(t, err)
		assert.False(t, found)
		events := f.auditEntries(t, tsMSPA, "account.disabled")
		require.Len(t, events, 1)
		assert.NotContains(t, events[0].Details, "publications_revoked")
	})
}

// TestRevokeSetUp_RecordWriteFailure: when the record cannot be stored the triggers are
// still revoked, publications_revoked is false and the revocation is incomplete, in the
// response and in the audit.
func TestRevokeSetUp_RecordWriteFailure(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	f.server.secretStore = &failSetUpRevocationWrites{SecretStore: f.server.secretStore}
	admin := testAdminPrincipal()
	rec := accountCall(t, f.server.handleRevokeAccountSetUp, http.MethodPost, "/api/v1/accounts/ts-alice/revoke-set-up", nil,
		map[string]string{"username": "ts-alice"}, admin)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"publications_revoked":false`)
	rev := decodeRevocation(t, rec)
	assert.True(t, rev.RevokeIncomplete)
	assert.ElementsMatch(t, []string{"a-msp", "a-client"}, rev.RevokedSetUp, "the triggers are still revoked")
	f.assertRevoked(t, "a-msp", admin.ID)
	f.assertRevoked(t, "a-client", admin.ID)
	_, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
	require.NoError(t, err)
	assert.False(t, found)

	events := f.auditEntries(t, tsMSPA, "account.set_up_revoked")
	require.Len(t, events, 1)
	assert.Equal(t, business.AuditResultFailure, events[0].Result)
	assert.Equal(t, false, events[0].Details["publications_revoked"])
	assert.Equal(t, true, events[0].Details["revoke_incomplete"])
	assert.EqualValues(t, 2, events[0].Details["revoked_count"])
}

// TestTriggerFire_PublisherAccessChangeKeepsTheVersionVerified: a trigger pinned to a
// version keeps firing while its publisher is disabled and without workflow:publish; a
// revocation of what the publisher set up refuses the next fire with
// version_not_verified, without stopping the trigger (it is not the publisher's).
func TestTriggerFire_PublisherAccessChangeKeepsTheVersionVerified(t *testing.T) {
	t.Parallel()
	routes := map[string]func(t *testing.T, f *triggerFireFixture){
		"POST revoke-set-up": func(t *testing.T, f *triggerFireFixture) { revokeSetUpOf(t, f.server, f.pub.username) },
		"PUT account": func(t *testing.T, f *triggerFireFixture) {
			rec := accountCall(t, f.server.handleUpdateAccount, http.MethodPut, "/api/v1/accounts/"+f.pub.username, disableBody(true),
				map[string]string{"username": f.pub.username}, testAdminPrincipal())
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.True(t, decodeRevocation(t, rec).PublicationsRevoked)
		},
		"DELETE account": func(t *testing.T, f *triggerFireFixture) {
			rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/"+f.pub.username+"?revoke_set_up=true", nil,
				map[string]string{"username": f.pub.username}, testAdminPrincipal())
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.True(t, decodeRevocation(t, rec).PublicationsRevoked)
		},
	}
	for name, revoke := range routes {
		t.Run(name, func(t *testing.T) {
			f := newTriggerFireFixture(t)
			f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
			alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
			require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("p", "1.0.0", nil)))
			f.pub.mutateAccount(t, func(a *account) { a.Disabled, a.Permissions = true, nil })

			reason, _ := f.scheduledFire(t, "p")
			require.Empty(t, reason, "the publisher's access change does not stop the version")

			revoke(t, f)
			reason, got := f.scheduledFire(t, "p")
			assert.Equal(t, trigger.FireReasonVersionNotVerified, reason)
			assert.Nil(t, got.Stopped, "alice's trigger is not stopped: the version is refused")
			assert.Equal(t, trigger.TriggerStatusActive, got.Status)
		})
	}
}

// TestScriptRunNow_PublisherAccessChangeKeepsTheVersionRunnable: run now of a script
// version a person published with a tap goes on while that publisher is disabled and
// holds no permission; a revocation of what they set up refuses the next run before
// any step, and so does a set-up revocation record that cannot be read. The same person
// publishing the version again after the skew allowance makes it runnable again.
func TestScriptRunNow_PublisherAccessChangeKeepsTheVersionRunnable(t *testing.T) {
	t.Parallel()
	f := newRunWorkflowFixture(t)
	ctx := context.Background()
	publisherID := testAccountID(t, f.srv, f.f.username)
	vw := mustBuild(t, f.libraryVersion(t, publishTenant, "1.0.0"))
	var kept []string
	f.f.mutateAccount(t, func(a *account) {
		kept = append([]string(nil), a.Permissions...)
		a.Disabled, a.Permissions = true, nil
	})

	exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, runWorkflowPublished, f.state(t, "1.0.0").State)
	_, err := f.srv.VerifyScriptRunWorkflow(ctx, publishTenant, vw)
	require.NoError(t, err, "the engine's verifier does not read the publisher's account state either")
	queued := f.queue.GetTotalQueueDepth()

	revokeSetUpOf(t, f.srv, f.f.username)
	refused := f.execute(t, f.tech, "1.0.0", rwInputs("all"))
	assert.Equal(t, http.StatusConflict, refused.Code, refused.Body.String())
	assert.Equal(t, "VERSION_NOT_PUBLISHED", rwCode(t, refused))
	assert.Equal(t, runWorkflowUnpublished, f.state(t, "1.0.0").State)
	_, err = f.srv.VerifyScriptRunWorkflow(ctx, publishTenant, vw)
	require.ErrorIs(t, err, errScriptRunUnpublished)
	assert.Equal(t, queued, f.queue.GetTotalQueueDepth(), "nothing more is queued")

	// The publisher, enabled with their permissions again, publishes the same version
	// again: within the allowance it stays refused.
	f.f.mutateAccount(t, func(a *account) { a.Disabled, a.Permissions = false, kept })
	f.publishScript(t, "1.0.0", "#!/bin/bash\necho probe\n")
	assert.Equal(t, http.StatusConflict, f.execute(t, f.tech, "1.0.0", rwInputs("all")).Code,
		"a publish within the skew allowance after the revocation is revoked too")

	// Move the revocation back past the allowance of the new publish (as the tests seed
	// it): the version runs again.
	vs := f.libraryVersion(t, publishTenant, "1.0.0")
	rec, err := f.approvals.GetScriptPublication(ctx, publishTenant, rwScriptID, "1.0.0", script.ScriptApprovalHash(publishTenant, vs))
	require.NoError(t, err)
	require.NotNil(t, rec)
	movedBack := rec.PublishedAt.Add(-workflow.PublicationRevocationSkew - time.Second)
	writeRawSetUpRevocation(t, f.srv, publisherID, revocationMetadata(publisherID, movedBack.Format(time.RFC3339Nano)))
	again := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("all")))
	require.Equal(t, workflow.StatusCompleted, again.GetStatus(), again.GetError())

	// A set-up revocation record that cannot be read refuses: never "not revoked".
	f.srv.secretStore = &unreadableSetUpRevocations{SecretStore: f.srv.secretStore}
	_, err = f.srv.scriptVersionPublished(ctx, publishTenant, vs)
	assert.Error(t, err)
	depth := f.queue.GetTotalQueueDepth()
	assert.NotEqual(t, http.StatusAccepted, f.execute(t, f.tech, "1.0.0", rwInputs("all")).Code)
	assert.Equal(t, depth, f.queue.GetTotalQueueDepth())
}

// TestAutomationWorkflowRun_PublisherAccessChangeKeepsThePublication: a grant run of a
// tap-published version approved for automation by its publication runs while the
// publisher is disabled and without workflow:publish, and is refused after a revocation
// of what the publisher set up; nothing more starts.
func TestAutomationWorkflowRun_PublisherAccessChangeKeepsThePublication(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	f.srv.SetWebAuthn(wa)
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: "wf-publisher", TenantID: runMSP,
		Permissions: []string{workflow.PublishPermission}})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	priv, pubKey := generateSyntheticCredential(t)
	injectSignCredential(t, f.srv, "wf-publisher", []byte("wf-publish-cred"), pubKey, 0)
	pub := &rootPublishFixture{tenant: runMSP, publishFixture: &publishFixture{server: f.srv, handler: f.srv.workflowHandler,
		username: "wf-publisher", priv: priv, credID: []byte("wf-publish-cred"), store: workflow.NewWorkflowStore(f.trip, runMSP)}}
	pub.publish(t, versionedWorkflow(t, "publish-wf", "1.0.0", nil, delayStep("published-step", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	pub.mutateAccount(t, func(a *account) { a.Disabled, a.Permissions = true, nil })
	resp := f.startOK(t, runID, "publish-wf", "1.0.0", nil)
	assert.Equal(t, workflow.StatusCompleted, f.waitStatus(t, resp.ExecutionID, finished).Status)

	revokeSetUpOf(t, f.srv, "wf-publisher")
	refused := f.start(runID, "publish-wf", map[string]any{"version": "1.0.0"})
	assert.NotEqual(t, http.StatusAccepted, refused.Code, refused.Body.String())
	assert.Len(t, f.executionsOfRunTenant(t), 1, "nothing more starts")
}

// TestSetUpRevocationRecord_UnreadableRecordRefusesThePublication: a record that exists
// but cannot be read (it no longer decrypts, so a listing skips it) is never read as "no
// revocation": the publication is refused, and the record is not overwritten. Only the
// store's not-found answer means there is no record.
func TestSetUpRevocationRecord_UnreadableRecordRefusesThePublication(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	published := f.publishedVersion(t, "1.0.0")
	id := testAccountID(t, f.server, f.username)
	real := f.server.secretStore
	f.server.secretStore = &unreadableSetUpRevocations{SecretStore: real}
	require.NoError(t, f.verify(t, published), "no record: the store answers not found")

	f.server.secretStore = real
	revokeSetUpOf(t, f.server, f.username)
	f.server.secretStore = &unreadableSetUpRevocations{SecretStore: real}

	assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	_, _, err := f.server.setUpRevokedAt(context.Background(), id)
	assert.Error(t, err)
	_, err = f.server.recordSetUpRevocation(context.Background(), id, "admin", time.Now())
	assert.Error(t, err, "an unreadable record is not overwritten")
}

// TestSetUpRevocationRecord_DamagedRecords: a record whose time does not parse, or
// that names another account or is not a set-up revocation, refuses the publication;
// a new revocation replaces a record whose time does not parse.
func TestSetUpRevocationRecord_DamagedRecords(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	published := f.publishedVersion(t, "1.0.0")
	id := testAccountID(t, f.server, f.username)
	ctx := context.Background()

	damaged := map[string]map[string]string{
		"unparseable revoked_at": revocationMetadata(id, "not-a-time"),
		"no revoked_at":          revocationMetadata(id, ""),
		"another account":        revocationMetadata("someone-else", time.Now().UTC().Format(time.RFC3339Nano)),
		"another record type": func() map[string]string {
			m := revocationMetadata(id, time.Now().UTC().Format(time.RFC3339Nano))
			m[secretsif.MetadataKeySecretType] = accountSecretType
			return m
		}(),
	}
	for name, meta := range damaged {
		t.Run(name, func(t *testing.T) {
			writeRawSetUpRevocation(t, f.server, id, meta)
			_, _, err := f.server.setUpRevokedAt(ctx, id)
			assert.Error(t, err)
			assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
		})
	}

	t.Run("a new revocation replaces an unparseable record", func(t *testing.T) {
		writeRawSetUpRevocation(t, f.server, id, revocationMetadata(id, "not-a-time"))
		at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		assert.True(t, recordRevocation(t, f.server, id, "admin-new", at).Equal(at))
		got, found, err := f.server.setUpRevokedAt(ctx, id)
		require.NoError(t, err)
		require.True(t, found)
		assert.True(t, got.Equal(at))
		rec, err := f.server.setUpRevocationRecord(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, "admin-new", rec.Metadata["revoked_by"])
		assert.NoError(t, f.verify(t, published), "an old revocation does not reach the publication")
	})
}

// TestSetUpRevocationRecord_ContendedAndUnwired: a write that keeps losing its
// compare-and-swap gives up with errSetUpRevocationContended after a bounded number of
// attempts; with no secret store wired neither a read nor a write answers "not revoked".
func TestSetUpRevocationRecord_ContendedAndUnwired(t *testing.T) {
	srv := setupTestServer(t)
	ctx := context.Background()
	contended := &contendedSetUpRevocationWrites{SecretStore: srv.secretStore}
	srv.secretStore = contended
	_, err := srv.recordSetUpRevocation(ctx, "acct-1", "admin", time.Now())
	assert.ErrorIs(t, err, errSetUpRevocationContended)
	assert.Equal(t, setUpRevocationWriteAttempts, contended.attempts)

	srv.secretStore = nil
	_, err = srv.recordSetUpRevocation(ctx, "acct-1", "admin", time.Now())
	assert.ErrorIs(t, err, errAccountStoreUnavailable)
	_, found, err := srv.setUpRevokedAt(ctx, "acct-1")
	assert.ErrorIs(t, err, errAccountStoreUnavailable)
	assert.False(t, found)
}

// TestPublication_PublishingAgainAfterTheRevocationVerifies: a revocation refuses the
// publications made before it and in the minute after it; once the revocation is
// further back than the ceremony TTL and the skew allowance (the stored time is moved
// back, as the tests seed it), the same person publishing again verifies while the older
// publication stays refused.
func TestPublication_PublishingAgainAfterTheRevocationVerifies(t *testing.T) {
	f := newPublishFixture(t)
	older := f.publishedVersion(t, "1.0.0")
	id := testAccountID(t, f.server, f.username)
	revokeSetUpOf(t, f.server, f.username)
	require.ErrorIs(t, f.verify(t, older), workflow.ErrPublicationInvalid)
	within := f.publishedVersion(t, "1.0.1")
	require.ErrorIs(t, f.verify(t, within), workflow.ErrPublicationInvalid, "a ceremony begun just after the revocation is revoked")

	// Move the revocation back so it reaches exactly as far as the later of the two.
	last := older.Publication.ExpiresAt
	if within.Publication.ExpiresAt.After(last) {
		last = within.Publication.ExpiresAt
	}
	movedBack := last.Add(-operatorpayload.WorkflowEnvelopeMaxTTL - workflow.PublicationRevocationSkew)
	writeRawSetUpRevocation(t, f.server, id, revocationMetadata(id, movedBack.Format(time.RFC3339Nano)))
	require.ErrorIs(t, f.verify(t, older), workflow.ErrPublicationInvalid)
	require.ErrorIs(t, f.verify(t, within), workflow.ErrPublicationInvalid)

	// A ceremony expiry is whole seconds: wait until a new ceremony's is past last.
	require.Eventually(t, func() bool {
		return time.Now().Add(operatorpayload.WorkflowEnvelopeMaxTTL).Truncate(time.Second).After(last)
	}, 3*time.Second, 50*time.Millisecond)
	again := f.publishedVersion(t, "2.0.0")
	assert.NoError(t, f.verify(t, again), "publishing again after the revocation verifies")
	assert.ErrorIs(t, f.verify(t, older), workflow.ErrPublicationInvalid, "the older publication stays refused")
}

// TestRevokeSetUp_AuditCarriesTheStoredTime: when a later revocation is already stored,
// a new one keeps it, and the response and audit carry the stored time.
func TestRevokeSetUp_AuditCarriesTheStoredTime(t *testing.T) {
	t.Parallel()
	f := newSetUpFixture(t)
	later := time.Now().UTC().Add(time.Hour).Truncate(time.Millisecond)
	recordRevocation(t, f.server, f.alice.ID, "admin-later", later)
	revokeSetUpOf(t, f.server, "ts-alice")
	events := f.auditEntries(t, tsMSPA, "account.set_up_revoked")
	require.Len(t, events, 1)
	assert.Equal(t, business.AuditResultSuccess, events[0].Result, "the revocation fully happened")
	assert.Equal(t, later.Format(time.RFC3339Nano), events[0].Details["set_up_revoked_at"])
}

// TestDeleteAccount_RevokeSetUpStoresTheRecordBeforeAnEarlyFailure: with the revoke
// choice, DELETE stores the person's set-up revocation record right after the account is
// disabled, so a later step failing (a session revocation, the delete itself) still
// leaves their publications revoked. The 500 says so (publications_revoked,
// revoke_incomplete), the triggers are not revoked (the account was not deleted), and
// the revocation is audited.
func TestDeleteAccount_RevokeSetUpStoresTheRecordBeforeAnEarlyFailure(t *testing.T) {
	t.Parallel()
	failures := map[string]struct {
		code string
		fail func(t *testing.T, f *setUpFixture)
	}{
		"session revocation fails": {"SESSION_REVOKE_FAILED", func(t *testing.T, f *setUpFixture) {
			cfg := session.Config{IdleTimeout: 5 * time.Minute, AbsoluteTimeout: time.Hour, GraceWindow: 30 * time.Second, Channel: "cli"}
			base := session.NewMemStore(cfg, time.Now)
			t.Cleanup(base.Close)
			f.server.SetSessionManager(session.NewManager(cfg, &failingListAllStore{MemStore: base, failErr: errors.New("store unavailable")}, time.Now))
		}},
		"the delete fails": {"ACCOUNT_DELETE_FAILED", func(t *testing.T, f *setUpFixture) {
			f.server.secretStore = &errDeleteSecretStore{SecretStore: f.server.secretStore}
		}},
	}
	for name, tc := range failures {
		t.Run(name, func(t *testing.T) {
			f := newSetUpFixture(t)
			tc.fail(t, f)
			rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-alice?revoke_set_up=true", nil,
				map[string]string{"username": "ts-alice"}, testAdminPrincipal())
			require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			var resp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			require.NotNil(t, resp.Error)
			assert.Equal(t, tc.code, resp.Error.Code)
			assert.Equal(t, true, resp.Error.Details["publications_revoked"], rec.Body.String())
			assert.Equal(t, true, resp.Error.Details["revoke_incomplete"], rec.Body.String())

			_, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
			require.NoError(t, err)
			assert.True(t, found, "the record was stored before the failing step")
			f.assertRunning(t, "a-msp")
			f.assertRunning(t, "a-client")
			events := f.auditEntries(t, tsMSPA, "account.set_up_revoked")
			require.Len(t, events, 1)
			assert.Equal(t, business.AuditResultFailure, events[0].Result, "the triggers were not revoked: not a success")
			assert.Equal(t, true, events[0].Details["publications_revoked"])
			assert.Equal(t, true, events[0].Details["revoke_incomplete"])
			assert.Empty(t, f.auditEntries(t, tsMSPA, "account.deleted"))
		})
	}

	t.Run("the record cannot be stored: the delete stops", func(t *testing.T) {
		f := newSetUpFixture(t)
		f.server.secretStore = &failSetUpRevocationWrites{SecretStore: f.server.secretStore}
		rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-alice?revoke_set_up=true", nil,
			map[string]string{"username": "ts-alice"}, testAdminPrincipal())
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		var resp ErrorResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		require.NotNil(t, resp.Error)
		assert.Equal(t, "SET_UP_REVOCATION_FAILED", resp.Error.Code)
		assert.Equal(t, false, resp.Error.Details["publications_revoked"])
		assert.Equal(t, true, resp.Error.Details["revoke_incomplete"])
		acct, err := f.server.loadAccountByIDFresh(context.Background(), f.alice.ID)
		require.NoError(t, err)
		require.NotNil(t, acct, "the account is not deleted: its publications could not be revoked")
		assert.True(t, acct.Disabled)
		f.assertRunning(t, "a-msp")
		f.assertRunning(t, "a-client")
		assert.Empty(t, f.auditEntries(t, tsMSPA, "account.deleted"))
		events := f.auditEntries(t, tsMSPA, "account.set_up_revoked")
		require.Len(t, events, 1)
		assert.Equal(t, business.AuditResultFailure, events[0].Result, "nothing was revoked")
		assert.Equal(t, false, events[0].Details["publications_revoked"])
		assert.NotContains(t, events[0].Details, "set_up_revoked_at", "no revocation time was stored")
	})

	t.Run("without the revoke choice the error says nothing of it", func(t *testing.T) {
		f := newSetUpFixture(t)
		f.server.secretStore = &errDeleteSecretStore{SecretStore: f.server.secretStore}
		rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/ts-alice", nil,
			map[string]string{"username": "ts-alice"}, testAdminPrincipal())
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), "publications_revoked")
		_, found, err := f.server.setUpRevokedAt(context.Background(), f.alice.ID)
		require.NoError(t, err)
		assert.False(t, found)
	})
}

// removeAccountSecret removes username's account record straight from the durable store,
// writing no deleted-account record, as an account deleted by an earlier release is.
func removeAccountSecret(t *testing.T, srv *Server, username string) {
	t.Helper()
	acct, err := srv.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, acct)
	srv.mu.Lock()
	delete(srv.accounts, username)
	srv.mu.Unlock()
	require.NoError(t, srv.secretStore.DeleteSecret(context.Background(),
		accountStorageTenant(acct.TenantID)+"/"+accountStoreKey(username)))
}

// unreadableDeletedAccounts is the real secret store with every stored deleted-account
// record failing to read, as one that no longer decrypts does; a record that does not
// exist still reads as not found.
type unreadableDeletedAccounts struct {
	secretsif.SecretStore
}

func (s *unreadableDeletedAccounts) GetTenantSecret(ctx context.Context, tenantID, key string) (*secretsif.Secret, error) {
	sec, err := s.SecretStore.(secretsif.TenantSecretAccessor).GetTenantSecret(ctx, tenantID, key)
	if err == nil && strings.HasPrefix(key, deletedAccountKeyPrefix) {
		return nil, errUndecryptable
	}
	return sec, err
}

func (s *unreadableDeletedAccounts) DeleteTenantSecret(ctx context.Context, tenantID, key string) error {
	return s.SecretStore.(secretsif.TenantSecretAccessor).DeleteTenantSecret(ctx, tenantID, key)
}

func (s *unreadableDeletedAccounts) GetSecret(ctx context.Context, ref string) (*secretsif.Secret, error) {
	sec, err := s.SecretStore.GetSecret(ctx, ref)
	if err == nil && strings.Contains(ref, deletedAccountKeyPrefix) {
		return nil, errUndecryptable
	}
	return sec, err
}

// TestPublication_DeletedSigner: a signer deleted through the account route leaves a
// deleted-account record that keeps their passkey public keys, so their publication keeps
// verifying while the passkey that signed it was still held at the delete; with that
// passkey revoked before the delete, with no such record (the account record removed as
// an earlier release did), with the delete's revoke choice, or with a record that cannot
// be read, it is refused.
func TestPublication_DeletedSigner(t *testing.T) {
	t.Parallel()
	t.Run("deleted: keeps verifying", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NoError(t, f.verify(t, published))
	})
	t.Run("deleted with no deleted-account record: refused", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		removeAccountSecret(t, f.server, f.username)
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("deleted with the revoke choice: refused", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/"+f.username+"?revoke_set_up=true", nil,
			map[string]string{"username": f.username}, testAdminPrincipal())
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.True(t, decodeRevocation(t, rec).PublicationsRevoked)
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("credential revoked before the delete: refused", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		require.NoError(t, f.verify(t, published), "precondition: it verifies while the passkey is held")
		f.mutateAccount(t, func(a *account) {
			a.Credentials = nil
			a.RevokedCredentialIDs = append(a.RevokedCredentialIDs, f.credID)
		})
		rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("deleted-account record unreadable: refused", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		id := testAccountID(t, f.server, f.username)
		rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		f.server.secretStore = &unreadableDeletedAccounts{SecretStore: f.server.secretStore}
		_, err := f.server.deletedAccountByID(context.Background(), id)
		require.Error(t, err, "precondition: the record really cannot be read")
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
	t.Run("deleted-account record not valid: refused", func(t *testing.T) {
		f := newPublishFixture(t)
		published := f.publishedVersion(t, "1.0.0")
		id := testAccountID(t, f.server, f.username)
		rec := deleteAccount(t, f.server, testAdminPrincipal(), f.username)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		ref := deletedAccountStorageTenant + "/" + deletedAccountKeyPrefix + id
		sec, err := f.server.secretStore.GetSecret(context.Background(), ref)
		require.NoError(t, err)
		meta := map[string]string{}
		for k, v := range sec.Metadata {
			meta[k] = v
		}
		meta["record"] = "{not json"
		_, ok, err := f.server.secretStore.CompareAndSwapSecret(context.Background(), ref, sec.Version, &secretsif.SecretRequest{
			Key: deletedAccountKeyPrefix + id, TenantID: deletedAccountStorageTenant, CreatedBy: "test", Tags: sec.Tags, Metadata: meta,
		})
		require.NoError(t, err)
		require.True(t, ok)
		assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
	})
}

// TestManualRunAndTriggerFire_DeletedPublisherKeepsThePublication: another person's
// run now of a published script version, and a trigger pinned to a published workflow
// version, keep running after the publisher is deleted; a revocation of what the
// deleted publisher set up, through POST /deleted-accounts/{id}/revoke-set-up, refuses
// both. A publisher deleted with no deleted-account record leaves nothing that stands.
func TestManualRunAndTriggerFire_DeletedPublisherKeepsThePublication(t *testing.T) {
	t.Parallel()
	t.Run("script run now", func(t *testing.T) {
		f := newRunWorkflowFixture(t)
		publisherID := testAccountID(t, f.srv, f.f.username)
		del := deleteAccount(t, f.srv, testAdminPrincipal(), f.f.username)
		require.Equal(t, http.StatusOK, del.Code, del.Body.String())

		assert.Equal(t, runWorkflowPublished, f.state(t, "1.0.0").State)
		exec := f.finished(t, f.execute(t, f.tech, "1.0.0", rwInputs("all")))
		require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
		queued := f.queue.GetTotalQueueDepth()
		require.Positive(t, queued, "the run queued its steps")

		revokeDeletedSetUpOf(t, f.srv, publisherID)
		assert.Equal(t, runWorkflowUnpublished, f.state(t, "1.0.0").State)
		refused := f.execute(t, f.tech, "1.0.0", rwInputs("all"))
		assert.Equal(t, http.StatusConflict, refused.Code, refused.Body.String())
		assert.Equal(t, queued, f.queue.GetTotalQueueDepth(), "nothing more is queued")
	})
	t.Run("script run now, deleted with no deleted-account record", func(t *testing.T) {
		f := newRunWorkflowFixture(t)
		require.Equal(t, runWorkflowPublished, f.state(t, "1.0.0").State, "precondition: it runs now")
		removeAccountSecret(t, f.srv, f.f.username)

		assert.Equal(t, runWorkflowUnpublished, f.state(t, "1.0.0").State)
		refused := f.execute(t, f.tech, "1.0.0", rwInputs("all"))
		assert.Equal(t, http.StatusConflict, refused.Code, refused.Body.String())
		f.assertNothingStarted(t)
	})
	t.Run("script run now, deleted-account record unreadable", func(t *testing.T) {
		f := newRunWorkflowFixture(t)
		del := deleteAccount(t, f.srv, testAdminPrincipal(), f.f.username)
		require.Equal(t, http.StatusOK, del.Code, del.Body.String())
		f.srv.secretStore = &unreadableDeletedAccounts{SecretStore: f.srv.secretStore}

		refused := f.execute(t, f.tech, "1.0.0", rwInputs("all"))
		assert.NotEqual(t, http.StatusAccepted, refused.Code, refused.Body.String())
		f.assertNothingStarted(t)
	})
	t.Run("trigger fire", func(t *testing.T) {
		f := newTriggerFireFixture(t)
		f.publishVersion(t, delayVersion("1.0.0", "v1-step"))
		alice := f.person(t, "ts-alice", tsMSPA, false, setupPerms...)
		require.NoError(t, f.mgr.CreateTrigger(ctxFor(alice, tsMSPA), setupTrigger("p", "1.0.0", nil)))
		publisherID := testAccountID(t, f.server, f.pub.username)

		del := deleteAccount(t, f.server, testAdminPrincipal(), f.pub.username)
		require.Equal(t, http.StatusOK, del.Code, del.Body.String())
		reason, _ := f.scheduledFire(t, "p")
		require.Empty(t, reason, "the deleted publisher's version still verifies")

		revokeDeletedSetUpOf(t, f.server, publisherID)
		reason, got := f.scheduledFire(t, "p")
		assert.Equal(t, trigger.FireReasonVersionNotVerified, reason)
		assert.Nil(t, got.Stopped)
	})
}
