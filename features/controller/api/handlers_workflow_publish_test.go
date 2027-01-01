// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
//
// Tests for the workflow publish ceremony (ADR-036 section 4). They drive the real
// handlers with a synthetic ECDSA P-256 authenticator: a real keypair whose COSE public key
// is the only thing the account stores, and real signatures over the server's challenge.
package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

const publishTenant = "tenant-a"

type publishFixture struct {
	server   *Server
	handler  *WorkflowHandler
	store    *workflow.WorkflowStore
	username string
	priv     *ecdsa.PrivateKey
	credID   []byte
	counter  uint32
	nextSess int
	library  *script.TenantScriptRepository
}

func newPublishFixture(t *testing.T) *publishFixture {
	t.Helper()
	server, _ := setupWebAuthnServer(t, tvRPID, []string{tvOrigin})
	const username = "publisher"
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{
		Username:    username,
		TenantID:    publishTenant,
		Permissions: []string{workflow.PublishPermission},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	priv, pubKey := generateSyntheticCredential(t)
	credID := []byte("publish-cred")
	injectSignCredential(t, server, username, credID, pubKey, 0)

	h, configStore := newTestWorkflowHandler(t)
	server.workflowHandler = h
	h.SetRunStartCheck(server.authorizeRunStart)
	library, err := script.NewTenantScriptRepository(configStore)
	require.NoError(t, err)
	server.SetScriptRepository(library)
	return &publishFixture{
		server: server, handler: h, username: username, priv: priv, credID: credID,
		store: workflow.NewWorkflowStore(configStore, publishTenant), library: library,
	}
}

func publishTestWorkflow(version string) *workflow.VersionedWorkflow {
	sv, err := workflow.ParseSemanticVersion(version)
	if err != nil {
		panic(err)
	}
	return &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{
			Name:    "publish-wf",
			Version: version,
			Steps:   []workflow.Step{{Name: "step1", Type: workflow.StepTypeTask}},
		},
		SemanticVersion: *sv,
	}
}

func (f *publishFixture) seed(t *testing.T, version string) *workflow.VersionedWorkflow {
	t.Helper()
	vw := publishTestWorkflow(version)
	require.NoError(t, f.store.StoreWorkflow(context.Background(), vw))
	return vw
}

func (f *publishFixture) principal(t *testing.T, tenant string) *Principal {
	return &Principal{ID: testAccountID(t, f.server, f.username), TenantID: tenant}
}

// call invokes publish/begin or publish/finish as the fixture account.
func (f *publishFixture) call(t *testing.T, step, version, sessID, tenant string, body *bytes.Reader) *httptest.ResponseRecorder {
	t.Helper()
	return f.callNamed(t, "publish-wf", step, version, sessID, tenant, body)
}

// callNamed is call for the workflow named name.
func (f *publishFixture) callNamed(t *testing.T, name, step, version, sessID, tenant string, body *bytes.Reader) *httptest.ResponseRecorder {
	t.Helper()
	if body == nil {
		body = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/workflows/"+name+"/versions/"+version+"/publish/"+step, body)
	req = withPrincipal(req, f.principal(t, tenant))
	req = mux.SetURLVars(req, map[string]string{"id": name, "version": version})
	req = req.WithContext(context.WithValue(req.Context(), webSessionIDContextKey, sessID))
	rec := httptest.NewRecorder()
	if step == "begin" {
		f.server.handleWorkflowPublishBegin(rec, req)
	} else {
		f.server.handleWorkflowPublishFinish(rec, req)
	}
	return rec
}

func (f *publishFixture) begin(t *testing.T, version, sessID string) string {
	t.Helper()
	return f.beginNamed(t, "publish-wf", version, sessID)
}

func (f *publishFixture) beginNamed(t *testing.T, name, version, sessID string) string {
	t.Helper()
	rec := f.callNamed(t, name, "begin", version, sessID, publishTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data.Assertion.Response.Challenge.String()
}

func (f *publishFixture) assertion(t *testing.T, challenge string, flags byte) *bytes.Reader {
	f.counter++
	return webauthntest.Assert(t, f.priv, f.credID, tvRPID, tvOrigin, challenge,
		webauthntest.WithSignCount(f.counter), webauthntest.WithFlags(flags)).Reader()
}

// publish runs a full begin and finish and returns the finish response.
func (f *publishFixture) publish(t *testing.T, version string) *httptest.ResponseRecorder {
	t.Helper()
	return f.publishNamed(t, "publish-wf", version)
}

// publishNamed runs a full begin and finish of the workflow named name.
func (f *publishFixture) publishNamed(t *testing.T, name, version string) *httptest.ResponseRecorder {
	t.Helper()
	f.nextSess++
	sess := "publish-sess-" + string(rune('a'+f.nextSess))
	challenge := f.beginNamed(t, name, version, sess)
	return f.callNamed(t, name, "finish", version, sess, publishTenant, f.assertion(t, challenge, 0x05))
}

func (f *publishFixture) stored(t *testing.T, version string) *workflow.VersionedWorkflow {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	vw, err := f.store.GetWorkflow(context.Background(), "publish-wf", *sv)
	require.NoError(t, err)
	return vw
}

func (f *publishFixture) verify(t *testing.T, vw *workflow.VersionedWorkflow) error {
	return f.server.VerifyWorkflowPublication(context.Background(), publishTenant, vw)
}

func (f *publishFixture) publishedVersion(t *testing.T, version string) *workflow.VersionedWorkflow {
	t.Helper()
	f.seed(t, version)
	rec := f.publish(t, version)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	vw := f.stored(t, version)
	require.NotNil(t, vw.Publication)
	return vw
}

func (f *publishFixture) mutateAccount(t *testing.T, fn func(*account)) {
	t.Helper()
	acct, err := f.server.getAccount(context.Background(), f.username)
	require.NoError(t, err)
	fn(acct)
	require.NoError(t, f.server.persistAccount(context.Background(), acct, "test-mutator"))
	f.server.cacheAccount(acct)
}

func TestWorkflowPublish_BeginFinishStoresPublicationOnExactVersion(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")
	f.seed(t, "1.0.1")

	rec := f.publish(t, "1.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var raw struct {
		Data map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	for _, forbidden := range []string{"nonce", "challenge", "assertion", "session", "envelope", "expires_at", "signature"} {
		assert.NotContains(t, raw.Data, forbidden, "finish must not return ceremony state")
	}

	published := f.stored(t, "1.0.0")
	require.NotNil(t, published.Publication)
	acct, err := f.server.getAccount(context.Background(), f.username)
	require.NoError(t, err)
	assert.Equal(t, acct.ID, published.Publication.SignerAccountID)
	assert.NoError(t, f.verify(t, published))
	assert.Nil(t, f.stored(t, "1.0.1").Publication, "only the addressed version is published")
	assert.Equal(t, uint32(1), acct.Credentials[0].SignCount, "the sign count advances")
}

func TestWorkflowPublish_AssertionDoesNotVerifyForOtherVersionOrEditedDefinition(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	published := f.publishedVersion(t, "1.0.0")

	other := publishTestWorkflow("1.0.1")
	other.Publication = published.Publication
	assert.Error(t, f.verify(t, other), "an assertion for 1.0.0 must not verify for 1.0.1")

	edited := f.stored(t, "1.0.0")
	edited.Steps[0].Name = "edited"
	assert.Error(t, f.verify(t, edited), "an assertion must not verify for an edited definition")
}

func TestWorkflowPublish_FinishReplayFailsAndSignCountMustAdvance(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")

	challenge := f.begin(t, "1.0.0", "replay-sess")
	body := f.assertion(t, challenge, 0x05)
	raw := body.Size()
	buf := make([]byte, raw)
	_, _ = body.ReadAt(buf, 0)
	require.Equal(t, http.StatusOK, f.call(t, "finish", "1.0.0", "replay-sess", publishTenant, bytes.NewReader(buf)).Code)

	replay := f.call(t, "finish", "1.0.0", "replay-sess", publishTenant, bytes.NewReader(buf))
	assert.Equal(t, http.StatusBadRequest, replay.Code, "the ceremony is single use")

	// A fresh ceremony whose assertion reuses the stored sign count is a cloned authenticator.
	challenge = f.begin(t, "1.0.0", "clone-sess")
	f.counter--
	stale := f.call(t, "finish", "1.0.0", "clone-sess", publishTenant, f.assertion(t, challenge, 0x05))
	assert.Equal(t, http.StatusBadRequest, stale.Code, "a sign count that does not advance is refused")
}

func TestWorkflowPublish_UsesOnlyTheRegisteredPublicKey(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("handlers_workflow_publish.go")
	require.NoError(t, err)
	for _, banned := range []string{"PrivateKey", "GenerateKey", "ecdsa.Sign", "ed25519.Sign", "rsa.Sign"} {
		assert.NotContains(t, string(src), banned, "the publish path must not read or generate private key material")
	}

	f := newPublishFixture(t)
	published := f.publishedVersion(t, "1.0.0")
	acct, err := f.server.getAccount(context.Background(), f.username)
	require.NoError(t, err)
	require.Len(t, acct.Credentials, 1)
	assert.NoError(t, f.verify(t, published), "verification needs only the account's registered public key")

	stored, err := json.Marshal(published.Publication)
	require.NoError(t, err)
	assert.NotContains(t, strings.ToLower(string(stored)), "public_key", "no public key is stored as trust")
}

func TestWorkflowPublish_SelfGeneratedKeyNotRegisteredIsDenied(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")
	rogue, _ := generateSyntheticCredential(t)

	challenge := f.begin(t, "1.0.0", "rogue-sess")
	body := webauthntest.Assert(t, rogue, f.credID, tvRPID, tvOrigin, challenge, webauthntest.WithSignCount(1)).Reader()
	rec := f.call(t, "finish", "1.0.0", "rogue-sess", publishTenant, body)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "an assertion from an unregistered key is refused")
	assert.Nil(t, f.stored(t, "1.0.0").Publication)

	// A stored publication that verifies only against a self-generated key is denied.
	genuine := f.publishedVersion(t, "1.0.1")
	forged := *genuine
	pub := *genuine.Publication
	pub.Signature = signWithKey(t, rogue, f, genuine)
	forged.Publication = &pub
	assert.Error(t, f.verify(t, &forged))
}

// signWithKey re-signs the publication's own authenticator data and client data under key
// and returns the base64url signature.
func signWithKey(t *testing.T, key *ecdsa.PrivateKey, f *publishFixture, vw *workflow.VersionedWorkflow) string {
	t.Helper()
	a := webauthntest.Assert(t, key, f.credID, tvRPID, tvOrigin, "unused", webauthntest.WithSignCount(1))
	return base64.RawURLEncoding.EncodeToString(a.Signature)
}

// TestWorkflowPublish_DeniedAfterSignerLosesCredentialOrAccount: a publication stops
// verifying when its passkey is removed from the signer, when the controller holds no
// record of the signer account (neither the account nor its deleted-account record),
// and when what the signer set up is revoked, also with the delete. The signer being
// disabled, losing workflow:publish or being deleted does not stop it
// (TestPublication_SignerAccessChangeKeepsVerifying, TestPublication_DeletedSigner).
func TestWorkflowPublish_DeniedAfterSignerLosesCredentialOrAccount(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		revoke func(t *testing.T, f *publishFixture)
	}{
		{"passkey removed", func(t *testing.T, f *publishFixture) {
			f.mutateAccount(t, func(a *account) { a.Credentials = nil })
		}},
		{"account record gone with no deleted-account record", func(t *testing.T, f *publishFixture) {
			removeAccountSecret(t, f.server, f.username)
		}},
		{"account deleted with its set-up revoked", func(t *testing.T, f *publishFixture) {
			rec := accountCall(t, f.server.handleDeleteAccount, http.MethodDelete, "/api/v1/accounts/"+f.username+"?revoke_set_up=true", nil,
				map[string]string{"username": f.username}, testAdminPrincipal())
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		}},
		{"set-up revoked", func(t *testing.T, f *publishFixture) {
			revokeSetUpOf(t, f.server, f.username)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPublishFixture(t)
			published := f.publishedVersion(t, "1.0.0")
			require.NoError(t, f.verify(t, published))
			tc.revoke(t, f)
			assert.ErrorIs(t, f.verify(t, published), workflow.ErrPublicationInvalid)
		})
	}
}

func TestWorkflowPublish_RefusesUserVerificationUnsetAndWrongOrigin(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")

	challenge := f.begin(t, "1.0.0", "uv-sess")
	noUV := webauthntest.Assert(t, f.priv, f.credID, tvRPID, tvOrigin, challenge,
		webauthntest.WithSignCount(1), webauthntest.UserPresenceOnly()).Reader()
	assert.Equal(t, http.StatusBadRequest, f.call(t, "finish", "1.0.0", "uv-sess", publishTenant, noUV).Code)

	challenge = f.begin(t, "1.0.0", "origin-sess")
	wrongOrigin := webauthntest.Assert(t, f.priv, f.credID, tvRPID, tvOrigin, challenge,
		webauthntest.WithSignCount(1), webauthntest.WithOrigin("https://evil.example")).Reader()
	assert.Equal(t, http.StatusBadRequest, f.call(t, "finish", "1.0.0", "origin-sess", publishTenant, wrongOrigin).Code)

	assert.Nil(t, f.stored(t, "1.0.0").Publication)
}

func TestWorkflowPublish_EditBetweenBeginAndFinishIsRefused(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	vw := f.seed(t, "1.0.0")

	challenge := f.begin(t, "1.0.0", "edit-sess")
	vw.Steps[0].Name = "edited-after-begin"
	require.NoError(t, f.store.StoreWorkflow(context.Background(), vw))

	rec := f.call(t, "finish", "1.0.0", "edit-sess", publishTenant, f.assertion(t, challenge, 0x05))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Nil(t, f.stored(t, "1.0.0").Publication)
}

func TestWorkflowPublish_CreateAndUpdateNeverStoreAPublication(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	published := f.publishedVersion(t, "1.0.0")
	router := newWorkflowRouter(f.handler)
	caller := &Principal{ID: "wf-writer", TenantID: publishTenant, ImplicitAdmin: true}

	smuggled := map[string]any{
		"name": "smuggle-wf", "version": "1.0.0",
		"steps":       []workflow.Step{{Name: "s", Type: workflow.StepTypeTask}},
		"publication": published.Publication,
	}
	body, err := json.Marshal(smuggled)
	require.NoError(t, err)
	rec := serveWorkflowAs(router, requestAsPrincipal(t, http.MethodPost, "/workflows", "", caller, body))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	created, err := f.store.GetLatestWorkflow(context.Background(), "smuggle-wf")
	require.NoError(t, err)
	assert.Nil(t, created.Publication, "create must not store a supplied publication")

	smuggled["name"] = "publish-wf"
	body, err = json.Marshal(smuggled)
	require.NoError(t, err)
	rec = serveWorkflowAs(router, requestAsPrincipal(t, http.MethodPut, "/workflows/publish-wf", "publish-wf", caller, body))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Nil(t, f.stored(t, "1.0.0").Publication, "a PUT over a published version leaves it without a Publication")
}

func TestWorkflowPublish_CallerOutsideTenantGets404(t *testing.T) {
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")
	rec := f.call(t, "begin", "1.0.0", "other-sess", "tenant-b", nil)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
}

func TestWorkflowPublish_PublishedVersionCopiedToAnotherTenantIsDenied(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	published := f.publishedVersion(t, "1.0.0")
	require.NoError(t, f.verify(t, published))

	copied := *published
	err := f.server.VerifyWorkflowPublication(context.Background(), "tenant-b", &copied)
	assert.Error(t, err, "the rebuilt envelope includes the tenant, so a verbatim copy is denied")
}

func TestWorkflowPublish_AuditFailureFailsThePublish(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")
	f.server.auditManager = nil

	rec := f.publish(t, "1.0.0")
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Nil(t, f.stored(t, "1.0.0").Publication, "an unaudited publish must not stand")
}

func TestWorkflowPublish_SignerWithoutPermissionCannotBegin(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")
	f.mutateAccount(t, func(a *account) { a.Permissions = nil })
	rec := f.call(t, "begin", "1.0.0", "noperm-sess", publishTenant, nil)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// seedSteps stores a version whose steps are steps.
func (f *publishFixture) seedSteps(t *testing.T, version string, steps ...workflow.Step) {
	t.Helper()
	vw := publishTestWorkflow(version)
	vw.Steps = steps
	require.NoError(t, f.store.StoreWorkflow(context.Background(), vw))
}

func (f *publishFixture) libraryScript(t *testing.T, id, version, content string) {
	t.Helper()
	_, err := f.library.Publish(context.Background(), publishTenant, script.PublishInput{
		Metadata: script.PublishMetadata{ID: id, Name: "Script " + id, Version: version,
			Platform: []string{"linux"}, Shell: script.ShellBash},
		Content: content,
	}, script.PublishOptions{BeforeStore: func(*script.VersionedScript) error { return nil }})
	require.NoError(t, err)
}

func publishScriptStep(name, id, version string) workflow.Step {
	return workflow.Step{Name: name, Type: workflow.StepTypeScript,
		Config: map[string]interface{}{"script_id": id, "script_version": version}}
}

func publishErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Error.Code
}

func TestWorkflowPublish_UnresolvedScriptReferenceRefused(t *testing.T) {
	t.Parallel()
	cases := map[string]workflow.Step{
		"script version not in library": publishScriptStep("run", "ghost", "1.0.0"),
		"empty script version":          publishScriptStep("run", "ghost", ""),
		"nested unresolved": {Name: "wrap", Type: workflow.StepTypeSequential,
			Steps: []workflow.Step{publishScriptStep("run", "ghost", "latest")}},
	}
	for name, step := range cases {
		t.Run(name, func(t *testing.T) {
			f := newPublishFixture(t)
			f.seedSteps(t, "1.0.0", step)

			rec := f.call(t, "begin", "1.0.0", "unresolved-sess", publishTenant, nil)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "SCRIPT_REFERENCE_UNRESOLVED", publishErrorCode(t, rec))
			assert.NotContains(t, rec.Body.String(), "ghost", "the refusal does not echo the reference")

			// No ceremony was created: finish on the same web session finds none.
			fin := f.call(t, "finish", "1.0.0", "unresolved-sess", publishTenant, bytes.NewReader([]byte("{}")))
			assert.Equal(t, http.StatusBadRequest, fin.Code)
			assert.Equal(t, "NO_ACTIVE_PUBLISH_SESSION", publishErrorCode(t, fin))
			assert.Nil(t, f.stored(t, "1.0.0").Publication)
		})
	}
}

func TestWorkflowPublish_RecordsScriptBindings(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.libraryScript(t, "alpha", "1.0.0", "#!/bin/bash\necho alpha\n")
	f.libraryScript(t, "beta", "2.3.0", "#!/bin/bash\necho beta\n")
	f.seedSteps(t, "1.0.0", publishScriptStep("a", "alpha", "1.0.0"), publishScriptStep("b", "beta", "2.3.0"))

	f.nextSess++
	sess := "bindings-sess"
	rec := f.call(t, "begin", "1.0.0", sess, publishTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var begin struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &begin))
	fin := f.call(t, "finish", "1.0.0", sess, publishTenant,
		f.assertion(t, begin.Data.Assertion.Response.Challenge.String(), 0x05))
	require.Equal(t, http.StatusOK, fin.Code, fin.Body.String())

	want := make([]workflow.ScriptBinding, 0, 2)
	for _, ref := range [][2]string{{"alpha", "1.0.0"}, {"beta", "2.3.0"}} {
		vs, err := f.library.GetForTenant(publishTenant, ref[0], ref[1])
		require.NoError(t, err)
		want = append(want, workflow.ScriptBinding{ScriptID: ref[0], ScriptVersion: ref[1],
			ApprovalHash: script.ScriptApprovalHash(publishTenant, vs)})
	}
	published := f.stored(t, "1.0.0")
	require.NotNil(t, published.Publication)
	assert.ElementsMatch(t, want, published.Publication.ScriptBindings)
	assert.ElementsMatch(t, want, begin.Data.ScriptBindings)
	assert.NoError(t, f.verify(t, published))

	require.NoError(t, f.server.auditManager.Flush(context.Background()))
	entries, err := f.server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{})
	require.NoError(t, err)
	var audited []*business.AuditEntry
	for _, e := range entries {
		if e.Action == workflowPublishAuditAction {
			audited = append(audited, e)
		}
	}
	require.Len(t, audited, 1, "one workflow.publish event")
	rawDetails, err := json.Marshal(audited[0].Details["script_bindings"])
	require.NoError(t, err)
	var auditedBindings []workflow.ScriptBinding
	require.NoError(t, json.Unmarshal(rawDetails, &auditedBindings))
	assert.ElementsMatch(t, want, auditedBindings, "the audit event carries the signed bindings")

	tampered := f.stored(t, "1.0.0")
	tampered.Publication.ScriptBindings[0].ApprovalHash = strings.Repeat("0", 64)
	assert.Error(t, f.verify(t, tampered), "a changed binding no longer verifies")
}

func TestWorkflowPublish_BeginReturnsEmptyBindingsForNoScriptSteps(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.seed(t, "1.0.0")
	rec := f.call(t, "begin", "1.0.0", "plain-sess", publishTenant, nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), `"script_bindings":[]`)
}

func TestWorkflowPublish_LibraryChangeBetweenBeginAndFinishRefused(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.libraryScript(t, "alpha", "1.0.0", "#!/bin/bash\necho original\n")
	f.seedSteps(t, "1.0.0", publishScriptStep("a", "alpha", "1.0.0"))

	challenge := f.begin(t, "1.0.0", "swap-sess")

	repo, err := f.library.ForTenant(publishTenant)
	require.NoError(t, err)
	require.NoError(t, repo.Delete("alpha", "1.0.0"))
	f.libraryScript(t, "alpha", "1.0.0", "#!/bin/bash\necho swapped\n")

	fin := f.call(t, "finish", "1.0.0", "swap-sess", publishTenant, f.assertion(t, challenge, 0x05))
	require.Equal(t, http.StatusConflict, fin.Code, fin.Body.String())
	assert.Equal(t, "VERSION_CHANGED", publishErrorCode(t, fin))
	assert.Nil(t, f.stored(t, "1.0.0").Publication)
}

func TestWorkflowPublish_LibraryScriptRemovedBetweenBeginAndFinishRefused(t *testing.T) {
	t.Parallel()
	f := newPublishFixture(t)
	f.libraryScript(t, "alpha", "1.0.0", "#!/bin/bash\necho original\n")
	f.seedSteps(t, "1.0.0", publishScriptStep("a", "alpha", "1.0.0"))

	challenge := f.begin(t, "1.0.0", "gone-sess")

	repo, err := f.library.ForTenant(publishTenant)
	require.NoError(t, err)
	require.NoError(t, repo.Delete("alpha", "1.0.0"))

	fin := f.call(t, "finish", "1.0.0", "gone-sess", publishTenant, f.assertion(t, challenge, 0x05))
	require.Equal(t, http.StatusBadRequest, fin.Code, fin.Body.String())
	assert.Equal(t, "SCRIPT_REFERENCE_UNRESOLVED", publishErrorCode(t, fin))
	assert.Nil(t, f.stored(t, "1.0.0").Publication)
}

// templatedOutboundSteps are one stored outbound step of each kind whose URL builds its
// host or port from a template, nested so the check must walk the definition.
func templatedOutboundSteps() map[string]workflow.Step {
	wrap := func(inner workflow.Step) workflow.Step {
		return workflow.Step{Name: "wrap", Type: workflow.StepTypeSequential, Steps: []workflow.Step{inner}}
	}
	return map[string]workflow.Step{
		"http": wrap(workflow.Step{Name: "call", Type: workflow.StepTypeHTTP,
			HTTP: &workflow.HTTPConfig{URL: "https://{{ .host }}/x", Method: "GET"}}),
		"webhook": wrap(workflow.Step{Name: "hook", Type: workflow.StepTypeWebhook,
			Webhook: &workflow.WebhookConfig{URL: "{{ .url }}"}}),
		"notify": wrap(workflow.Step{Name: "tell", Type: workflow.StepTypeNotify,
			Notify: &workflow.NotifyConfig{URL: "https://h.example.com:{{ .port }}/x", Title: "t"}}),
	}
}

func TestWorkflowPublish_StoredVersionWithTemplatedOutboundHostRefused(t *testing.T) {
	t.Parallel()
	for kind, step := range templatedOutboundSteps() {
		t.Run(kind, func(t *testing.T) {
			f := newPublishFixture(t)
			f.seedSteps(t, "1.0.0", step)

			rec := f.call(t, "begin", "1.0.0", "outbound-sess", publishTenant, nil)

			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "OUTBOUND_DESTINATION_NOT_LITERAL", publishErrorCode(t, rec))
			assert.Nil(t, f.stored(t, "1.0.0").Publication)
		})
	}
}

// A version rewritten between begin and finish to template its destination is refused
// by the finish-time rebuild with the rule, and nothing is published.
func TestWorkflowPublish_TemplatedOutboundHostWrittenBetweenBeginAndFinishRefused(t *testing.T) {
	t.Parallel()
	for kind, step := range templatedOutboundSteps() {
		t.Run(kind, func(t *testing.T) {
			f := newPublishFixture(t)
			f.seedSteps(t, "1.0.0", workflow.Step{Name: "call", Type: workflow.StepTypeHTTP,
				HTTP: &workflow.HTTPConfig{URL: "https://h.example.com/x", Method: "GET"}})

			challenge := f.begin(t, "1.0.0", "outbound-fin-sess")
			f.seedSteps(t, "1.0.0", step)

			fin := f.call(t, "finish", "1.0.0", "outbound-fin-sess", publishTenant, f.assertion(t, challenge, 0x05))
			require.Equal(t, http.StatusBadRequest, fin.Code, fin.Body.String())
			assert.Equal(t, "OUTBOUND_DESTINATION_NOT_LITERAL", publishErrorCode(t, fin))
			assert.Nil(t, f.stored(t, "1.0.0").Publication)
		})
	}
}
