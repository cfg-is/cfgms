// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Device-bound sessions on the cli-login channel (ADR-014 Amendment 1, A1.3;
// Issue #6648): the cfg process lodges its public key, the session the approver mints is
// bound to it, and collect needs a proof from the same key.
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

const sbLodgePath = "/api/v1/cli-login/lodge"

func sbCollectPath(id string) string { return "/api/v1/cli-login/" + id + "/collect" }

// sbLodge is lodgeCliLogin (handlers_cli_login_test.go) with an optional DPoP header.
func sbLodge(t *testing.T, srv *Server, verifierHash, proof string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(LodgeCliLoginRequestBody{VerifierHash: verifierHash})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, sbHost+sbLodgePath, bytes.NewReader(body))
	if proof != "" {
		req.Header.Set(dpop.HeaderName, proof)
	}
	rec := httptest.NewRecorder()
	srv.handleLodgeCliLoginRequest(rec, req)
	return rec
}

// sbCollect is collectCliLogin with an optional DPoP header.
func sbCollect(t *testing.T, srv *Server, id, verifier, proof string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, sbHost+sbCollectPath(id), nil)
	req.Header.Set("Authorization", "Bearer "+verifier)
	if proof != "" {
		req.Header.Set(dpop.HeaderName, proof)
	}
	req = withVars(req, map[string]string{"id": id})
	rec := httptest.NewRecorder()
	srv.handleCollectCliLoginRequest(rec, req)
	return rec
}

// sbLodgeKeyed lodges with a proof from key and approves from a passkey web session.
func sbLodgeKeyed(t *testing.T, srv *Server, principal *Principal, key *ecdsa.PrivateKey) (id, verifier string) {
	t.Helper()
	verifier, hash := newTestVerifier(t)
	lodge := sbLodge(t, srv, hash, sbProof(t, key, http.MethodPost, sbLodgePath, ""))
	require.Equal(t, http.StatusCreated, lodge.Code, lodge.Body.String())
	lodged := decodeLodgeCliLoginResponse(t, lodge)
	approve := approveCliLogin(t, srv, principal, lodged.RequestID, ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
	require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())
	return lodged.RequestID, verifier
}

func sbCollectWithKey(t *testing.T, srv *Server, id, verifier string, key *ecdsa.PrivateKey) *httptest.ResponseRecorder {
	t.Helper()
	return sbCollect(t, srv, id, verifier, sbProof(t, key, http.MethodPost, sbCollectPath(id), verifier))
}

func sbPendingRecordCount(t *testing.T, srv *Server) int {
	t.Helper()
	metas, err := srv.secretStore.ListSecrets(context.Background(), &secretsif.SecretFilter{
		Tags:           []string{cliLoginRequestSecretType},
		IncludeExpired: true,
	})
	require.NoError(t, err)
	return len(metas)
}

func TestCliLogin_SessionIsBoundToTheKeyThatLodged(t *testing.T) {
	srv, mgr := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("alice", false)
	key, other := sbNewKey(t), sbNewKey(t)
	id, verifier := sbLodgeKeyed(t, srv, principal, key)

	wrongVerifier := collectCliLogin(t, srv, id, "not-the-verifier")
	require.Equal(t, http.StatusNotFound, wrongVerifier.Code)

	// No proof, and a proof from another key, answer what a wrong verifier answers.
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"no proof":      sbCollect(t, srv, id, verifier, ""),
		"another key":   sbCollectWithKey(t, srv, id, verifier, other),
		"wrong token":   sbCollect(t, srv, id, verifier, sbProof(t, key, http.MethodPost, sbCollectPath(id), "other")),
		"wrong url":     sbCollect(t, srv, id, verifier, sbProof(t, key, http.MethodPost, sbCollectPath("x"), verifier)),
		"not a proof":   sbCollect(t, srv, id, verifier, "garbage"),
		"stale by 61 s": sbCollect(t, srv, id, verifier, sbProofAt(t, key, http.MethodPost, sbCollectPath(id), verifier, time.Now().Add(-61*time.Second))),
	} {
		assert.Equal(t, wrongVerifier.Code, rec.Code, name)
		assert.Equal(t, sbErrorBody(t, wrongVerifier), sbErrorBody(t, rec), name)
	}
	stored, err := srv.getCliLoginRequestByID(context.Background(), id)
	require.NoError(t, err)
	require.Equal(t, cliLoginRequestStatusApproved, stored.Status, "a refused collect changes nothing")
	require.NotEmpty(t, stored.SessionToken)

	rec := sbCollectWithKey(t, srv, id, verifier, key)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	collected := decodeCollectCliLoginResponse(t, rec)
	require.NotEmpty(t, collected.Token)

	sess, err := mgr.GetByID(context.Background(), collected.SessionID)
	require.NoError(t, err)
	assert.Equal(t, sbThumbprint(t, key), sess.KeyThumbprint)
	assert.Equal(t, cliApproverCred, sess.LoginCredentialID)
	assert.Equal(t, "cli-login", sess.ConnectionName)

	assert.Equal(t, http.StatusGone, sbCollectWithKey(t, srv, id, verifier, key).Code)

	// The session itself needs the key.
	_, err = mgr.Validate(context.Background(), collected.Token)
	assert.ErrorIs(t, err, session.ErrSessionProofInvalid)
}

func TestCliLogin_TokenIsUsedWithAProof(t *testing.T) {
	srv, mgr := setupCliLoginTestServer(t)
	principal := browserPrincipalAfterPasskeyLogin("alice", false)
	principal.TenantID = "tenant-a"
	key := sbNewKey(t)
	// A session bound to its approver's passkey lives only while the account holds it.
	ensureAccountHoldsCredential(srv, principal.ID, principal.TenantID, cliApproverCred)
	id, verifier := sbLodgeKeyed(t, srv, principal, key)
	collected := decodeCollectCliLoginResponse(t, sbCollectWithKey(t, srv, id, verifier, key))
	require.NotEmpty(t, collected.Token)

	// With a proof from the key, Validate accepts the session; without, it does not.
	req := httptest.NewRequest(http.MethodGet, sbHost+sbReadPath, nil)
	req.Header.Set("Authorization", "DPoP "+collected.Token)
	req.Header.Set(dpop.HeaderName, sbProof(t, key, http.MethodGet, sbReadPath, collected.Token))
	proof, err := srv.requestProof(req, collected.Token)
	require.NoError(t, err)
	require.NotNil(t, proof)
	_, err = mgr.Validate(session.WithProof(context.Background(), proof), collected.Token)
	assert.NoError(t, err)

	viaMiddleware := httptest.NewRequest(http.MethodGet, sbHost+sbReadPath, nil)
	viaMiddleware.Header.Set("Authorization", "DPoP "+collected.Token)
	viaMiddleware.Header.Set(dpop.HeaderName, sbProof(t, key, http.MethodGet, sbReadPath, collected.Token))
	got := sbAuthenticated(srv, viaMiddleware)
	assert.Equal(t, http.StatusOK, got.Code, got.Body.String())

	bare := httptest.NewRequest(http.MethodGet, sbHost+sbReadPath, nil)
	bare.Header.Set("Authorization", "DPoP "+collected.Token)
	assert.Equal(t, http.StatusUnauthorized, sbAuthenticated(srv, bare).Code, "no proof")
}

func TestCliLogin_LodgeRefusesAnInvalidProofAndPersistsNothing(t *testing.T) {
	t.Parallel()
	srv, _ := setupCliLoginTestServer(t)
	key := sbNewKey(t)
	_, hash := newTestVerifier(t)

	for name, proof := range map[string]string{
		"wrong url":   sbProof(t, key, http.MethodPost, "/api/v1/other", ""),
		"wrong token": sbProof(t, key, http.MethodPost, sbLodgePath, "token"),
		"stale":       sbProofAt(t, key, http.MethodPost, sbLodgePath, "", time.Now().Add(-61*time.Second)),
		"not a proof": "garbage",
	} {
		rec := sbLodge(t, srv, hash, proof)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, name)
		assert.Equal(t, codeInvalidProof, sbErrorCode(t, rec), name)
	}
	assert.Zero(t, sbPendingRecordCount(t, srv))

	replayed := sbProof(t, key, http.MethodPost, sbLodgePath, "")
	require.Equal(t, http.StatusCreated, sbLodge(t, srv, hash, replayed).Code)
	again := sbLodge(t, srv, hash, replayed)
	assert.Equal(t, http.StatusUnauthorized, again.Code)
	assert.Equal(t, codeInvalidProof, sbErrorCode(t, again))
	assert.Equal(t, 1, sbPendingRecordCount(t, srv))
}

func TestCliLogin_LodgeWithoutAProofWorksAsBefore(t *testing.T) {
	t.Parallel()
	srv, mgr := setupCliLoginTestServer(t)
	id, verifier := lodgeAndApproveCliLogin(t, srv, browserPrincipalAfterPasskeyLogin("alice", false))

	rec := collectCliLogin(t, srv, id, verifier)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	collected := decodeCollectCliLoginResponse(t, rec)
	sess, err := mgr.GetByID(context.Background(), collected.SessionID)
	require.NoError(t, err)
	assert.Empty(t, sess.KeyThumbprint)
	_, err = mgr.Validate(context.Background(), collected.Token)
	assert.NoError(t, err)
}

func TestCliLogin_KeyedRequestSurvivesTheStoreAndNodes(t *testing.T) {
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)
	cfg := session.DefaultConfig()
	store := session.NewMemStore(cfg, time.Now)
	t.Cleanup(store.Close)
	mgrB := session.NewManager(cfg, store, time.Now)
	nodeB.SetSessionManager(mgrB)
	// Node A lodges, so it needs a session manager to spend the lodge proof.
	storeA := session.NewMemStore(cfg, time.Now)
	t.Cleanup(storeA.Close)
	nodeA.SetSessionManager(session.NewManager(cfg, storeA, time.Now))

	key := sbNewKey(t)
	verifier, hash := newTestVerifier(t)
	lodge := sbLodge(t, nodeA, hash, sbProof(t, key, http.MethodPost, sbLodgePath, ""))
	require.Equal(t, http.StatusCreated, lodge.Code, lodge.Body.String())
	lodged := decodeLodgeCliLoginResponse(t, lodge)

	rec, err := nodeB.getCliLoginRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, sbThumbprint(t, key), rec.KeyThumbprint)
	assert.Equal(t, "ES256", rec.KeyAlgorithm)

	approve := approveCliLogin(t, nodeB, browserPrincipalAfterPasskeyLogin("alice", false), lodged.RequestID, ApproveCliLoginRequestBody{UserCode: lodged.UserCode})
	require.Equal(t, http.StatusOK, approve.Code, approve.Body.String())
	assert.Equal(t, http.StatusNotFound, sbCollect(t, nodeB, lodged.RequestID, verifier, "").Code)
	got := sbCollectWithKey(t, nodeB, lodged.RequestID, verifier, key)
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	sess, err := mgrB.GetByID(context.Background(), decodeCollectCliLoginResponse(t, got).SessionID)
	require.NoError(t, err)
	assert.Equal(t, sbThumbprint(t, key), sess.KeyThumbprint)
}

func TestCliLogin_RecordWithoutKeyFieldsDecodesEmpty(t *testing.T) {
	now := time.Now().UTC()
	req := &pendingCliLoginRequest{ID: "cli-login-x", Status: cliLoginRequestStatusPending, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	secretReq := buildCliLoginRequestSecretRequest(req)
	assert.NotContains(t, secretReq.Metadata, "key_thumbprint")
	decoded := cliLoginRequestFromMetadata(&secretsif.SecretMetadata{Metadata: secretReq.Metadata})
	assert.Empty(t, decoded.KeyThumbprint)
	assert.Empty(t, decoded.KeyAlgorithm)

	req.KeyThumbprint, req.KeyAlgorithm = "thumb", "ES256"
	decoded = cliLoginRequestFromMetadata(&secretsif.SecretMetadata{Metadata: buildCliLoginRequestSecretRequest(req).Metadata})
	assert.Equal(t, "thumb", decoded.KeyThumbprint)
	assert.Equal(t, "ES256", decoded.KeyAlgorithm)
}
