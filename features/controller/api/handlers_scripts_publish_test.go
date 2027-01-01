// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	publishPath     = "/api/v1/scripts"
	publishTemplate = "/api/v1/scripts/{id}/versions"
)

// scriptPublishFixture reuses the grant run fixture (real server, library, approval
// store, run queue) and adds the publish route.
type scriptPublishFixture struct{ *scriptRunFixture }

func newScriptPublishFixture(t *testing.T) *scriptPublishFixture {
	t.Helper()
	return &scriptPublishFixture{newScriptRunFixture(t)}
}

// operator is a human cfg-bearer principal in the tenant that holds the given permissions.
func (f *scriptPublishFixture) operator(tenant string, perms ...string) *Principal {
	if len(perms) == 0 {
		perms = []string{"script:publish"}
	}
	return &Principal{
		ID: "op-" + tenant, Channel: AuthChannelCfgBearer, Assurance: session.AssuranceStrong,
		Permissions: perms, TenantID: tenant, AccountBound: true,
	}
}

func publishInput(id, version, content string) script.PublishInput {
	return script.PublishInput{
		Metadata: script.PublishMetadata{
			ID: id, Name: "name-" + id, Version: version, Platform: []string{"linux"}, Shell: script.ShellBash,
		},
		Content: content,
	}
}

func signedPublishInput(t *testing.T, s evalSigner, id, version, content string) script.PublishInput {
	t.Helper()
	in := publishInput(id, version, content)
	sig := s.sign(t, content)
	in.Signature = &script.PublishSignature{Algorithm: sig.Algorithm, Signature: sig.Signature, PublicKey: sig.PublicKey}
	return in
}

func rawJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// sendPublish serves a publish through the permission gate of the real routes. tap
// presents a presence token bound to the body that is sent.
func (f *scriptPublishFixture) sendPublish(t *testing.T, p *Principal, target string, body []byte, tap bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = withPrincipal(req, p)
	if tap {
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, p.ID, req, "script:publish"))
	}
	template := publishPath
	if strings.HasSuffix(target, "/versions") {
		template = publishTemplate
	}
	return serveOnRoute(f.srv, http.MethodPost, template, "script", "publish", http.HandlerFunc(f.srv.handlePublishScript), req)
}

func (f *scriptPublishFixture) publishIn(t *testing.T, tenant string, in script.PublishInput) *httptest.ResponseRecorder {
	t.Helper()
	return f.sendPublish(t, f.operator(tenant), publishPath, rawJSON(t, in), true)
}

func (f *scriptPublishFixture) stored(t *testing.T, tenant, id, version string) *script.VersionedScript {
	t.Helper()
	repo, err := f.repo.ForTenant(tenant)
	require.NoError(t, err)
	vs, err := repo.Get(id, version)
	if err != nil {
		return nil
	}
	return vs
}

func (f *scriptPublishFixture) assertNothingStored(t *testing.T, tenant, id string) {
	t.Helper()
	assert.Nil(t, f.stored(t, tenant, id, "latest"), "latest must not exist")
	assert.Nil(t, f.stored(t, tenant, id, "1.0.0"), "1.0.0 must not exist")
}

func (f *scriptPublishFixture) publishAudit(t *testing.T, tenant string) []*business.AuditEntry {
	return f.auditEntries(t, tenant, auditActionScriptPublish)
}

func TestScriptPublish_CreatesScriptAndWritesOneAuditEvent(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	rec := f.publishIn(t, runMSP, publishInput("hello", "1.0.0", silentBody))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	resp := dataOf[ScriptPublishResponse](t, rec)

	vs := f.stored(t, runMSP, "hello", "1.0.0")
	require.NotNil(t, vs)
	assert.Equal(t, silentBody, vs.Content)
	assert.True(t, resp.Created)
	assert.Equal(t, "hello", resp.ScriptID)
	assert.Equal(t, "1.0.0", resp.Version)
	assert.Equal(t, vs.Hash, resp.ContentHash)
	assert.Equal(t, script.ScriptApprovalHash(runMSP, vs), resp.ApprovalHash)
	assert.NotNil(t, f.stored(t, runMSP, "hello", "latest"))

	events := f.publishAudit(t, runMSP)
	require.Len(t, events, 1)
	e := events[0]
	assert.Equal(t, business.AuditSeverityHigh, e.Severity)
	assert.Equal(t, "script", e.ResourceType)
	assert.Equal(t, business.AuditResultSuccess, e.Result)
	assert.Equal(t, "hello", e.Details["id"])
	assert.Equal(t, "1.0.0", e.Details["version"])
	assert.Equal(t, vs.Hash, e.Details["content_hash"])
	assert.Equal(t, false, e.Details["signed"])
	assert.Equal(t, "op-"+runMSP, e.Details["actor"])
	assert.NotContains(t, rawJSON(t, e.Details), "echo hello", "the audit event never carries content")
}

func TestScriptPublish_VersionsRouteIDRulesAndIdenticalRepublish(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	p := f.operator(runMSP)
	target := publishPath + "/hello/versions"

	// An empty metadata.id takes the path id.
	in := publishInput("", "1.0.0", silentBody)
	in.Metadata.Name = "name-hello"
	rec := f.sendPublish(t, p, target, rawJSON(t, in), true)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, "hello", dataOf[ScriptPublishResponse](t, rec).ScriptID)

	// A different metadata.id is refused and stores nothing.
	other := publishInput("other", "1.0.0", silentBody)
	rec = f.sendPublish(t, p, target, rawJSON(t, other), true)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "ID_MISMATCH", codeOf(t, rec))
	f.assertNothingStored(t, runMSP, "other")

	// The same id in the body is accepted; an identical re-publish is a 200 with no new event.
	same := publishInput("hello", "1.0.0", silentBody)
	rec = f.sendPublish(t, p, target, rawJSON(t, same), true)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	resp := dataOf[ScriptPublishResponse](t, rec)
	assert.False(t, resp.Created)
	assert.Equal(t, script.ScriptApprovalHash(runMSP, f.stored(t, runMSP, "hello", "1.0.0")), resp.ApprovalHash)
	assert.Len(t, f.publishAudit(t, runMSP), 1, "an identical re-publish writes no audit event")
}

func TestScriptPublish_LowerVersionAfterHigherKeepsLatest(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	require.Equal(t, http.StatusCreated, f.publishIn(t, runMSP, publishInput("hello", "1.1.0", silentBody)).Code)
	require.Equal(t, http.StatusCreated, f.publishIn(t, runMSP, publishInput("hello", "1.0.0", silentBody+"# older\n")).Code)

	assert.NotNil(t, f.stored(t, runMSP, "hello", "1.0.0"))
	assert.NotNil(t, f.stored(t, runMSP, "hello", "1.1.0"))
	assert.Equal(t, "1.1.0", f.stored(t, runMSP, "hello", "latest").Metadata.Version.String())
}

func TestScriptPublish_PermissionPresenceAndChannelRefusals(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	body := rawJSON(t, publishInput("hello", "1.0.0", silentBody))

	t.Run("no script:publish permission", func(t *testing.T) {
		rec := f.sendPublish(t, f.operator(runMSP, "script:admin"), publishPath, body, true)
		assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "INSUFFICIENT_PERMISSIONS", codeOf(t, rec))
	})
	t.Run("no presence token", func(t *testing.T) {
		rec := f.sendPublish(t, f.operator(runMSP), publishPath, body, false)
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "CFGMS-StepUp")
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `permission="script:publish"`)
	})
	t.Run("token bound to another body", func(t *testing.T) {
		p := f.operator(runMSP)
		bound := withPrincipal(httptest.NewRequest(http.MethodPost, publishPath,
			bytes.NewReader(rawJSON(t, publishInput("hello", "1.0.0", silentBody+"# other\n")))), p)
		req := withPrincipal(httptest.NewRequest(http.MethodPost, publishPath, bytes.NewReader(body)), p)
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(t, f.srv, p.ID, bound, "script:publish"))
		rec := serveOnRoute(f.srv, http.MethodPost, publishPath, "script", "publish", http.HandlerFunc(f.srv.handlePublishScript), req)
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "presence_token_action_mismatch")
	})
	t.Run("API key through the router", func(t *testing.T) {
		key := NewEphemeralTestKey(t, f.srv, []string{"script:publish"}, runMSP, 5*time.Minute)
		req := httptest.NewRequest(http.MethodPost, publishPath, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		f.srv.router.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "INSUFFICIENT_PERMISSIONS", codeOf(t, rec))
	})
	t.Run("non-human channels reach the handler and are refused", func(t *testing.T) {
		for _, ch := range []AuthChannel{AuthChannelAPIKey, AuthChannelRelay, AuthChannelUnknown} {
			p := f.operator(runMSP)
			p.Channel = ch
			req := withPrincipal(httptest.NewRequest(http.MethodPost, publishPath, bytes.NewReader(body)), p)
			rec := httptest.NewRecorder()
			f.srv.handlePublishScript(rec, req)
			assert.Equal(t, http.StatusForbidden, rec.Code, "channel %d", ch)
		}
	})
	f.assertNothingStored(t, runMSP, "hello")
	assert.Empty(t, f.publishAudit(t, runMSP))
}

func TestScriptPublish_TenantIsolationAndNoTenantArgument(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	in := publishInput("hello", "1.0.0", silentBody)

	rec := f.publishIn(t, runClient1, in)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.NotNil(t, f.stored(t, runClient1, "hello", "1.0.0"))
	f.assertNothingStored(t, runMSP, "hello")
	f.assertNothingStored(t, runClient2, "hello")

	p := f.operator(runClient1)
	withField := rawJSON(t, map[string]any{
		"tenant_id": runClient2,
		"metadata":  publishInput("x1", "1.0.0", silentBody).Metadata,
		"content":   silentBody,
	})
	rec = f.sendPublish(t, p, publishPath, withField, true)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "INVALID_REQUEST", codeOf(t, rec))

	for _, q := range []string{"?tenant_id=" + runClient2, "?tenant=" + runClient2} {
		rec = f.sendPublish(t, p, publishPath+q, rawJSON(t, publishInput("x2", "1.0.0", silentBody)), true)
		assert.Equal(t, http.StatusBadRequest, rec.Code, q)
		assert.Equal(t, "INVALID_REQUEST", codeOf(t, rec), q)
	}
	for _, id := range []string{"x1", "x2"} {
		f.assertNothingStored(t, runClient1, id)
		f.assertNothingStored(t, runClient2, id)
	}
}

func TestScriptPublish_NoTenantRefused(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	p := f.operator(runMSP)
	req := withPrincipal(httptest.NewRequest(http.MethodPost, publishPath,
		bytes.NewReader(rawJSON(t, publishInput("hello", "1.0.0", silentBody)))), p)
	req = req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantID, ""))
	rec := httptest.NewRecorder()
	f.srv.handlePublishScript(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "NO_TENANT_SCOPE", codeOf(t, rec))
}

func TestScriptPublish_DifferentContentForExistingVersionRefused(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	require.Equal(t, http.StatusCreated, f.publishIn(t, runMSP, publishInput("hello", "1.0.0", silentBody)).Code)

	rec := f.publishIn(t, runMSP, publishInput("hello", "1.0.0", silentBody+"echo changed\n"))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "VERSION_EXISTS", codeOf(t, rec))
	assert.Equal(t, silentBody, f.stored(t, runMSP, "hello", "1.0.0").Content)
	assert.Len(t, f.publishAudit(t, runMSP), 1, "the refused publish wrote no event")
}

func TestScriptPublish_WriterRefusalsStoreNothing(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	signer, other := newEvalSigner(t), newEvalSigner(t)

	tampered := signedPublishInput(t, signer, "tampered", "1.0.0", silentBody)
	tampered.Content += "echo injected\n"

	wrongKey := signedPublishInput(t, signer, "wrongkey", "1.0.0", silentBody)
	wrongKey.Signature.PublicKey = other.pemKey

	badAlg := signedPublishInput(t, signer, "badalg", "1.0.0", silentBody)
	badAlg.Signature.Algorithm = "rsa-md5"

	typo := publishInput("typo", "1.0.0", "#!/bin/bash\n# cfgms-preaproved: automation\necho hi\n")

	cases := []struct {
		in   script.PublishInput
		code string
	}{
		{tampered, "INVALID_SIGNATURE"},
		{wrongKey, "INVALID_SIGNATURE"},
		{badAlg, "INVALID_SIGNATURE"},
		{typo, "INVALID_SCRIPT"},
		{publishInput("bad.id", "1.0.0", silentBody), "INVALID_SCRIPT"},
		{publishInput("v", "1.0", silentBody), "INVALID_SCRIPT"},
	}
	for _, c := range cases {
		rec := f.publishIn(t, runMSP, c.in)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", c.in.Metadata.ID, rec.Body.String())
		assert.Equal(t, c.code, codeOf(t, rec), c.in.Metadata.ID)
		f.assertNothingStored(t, runMSP, c.in.Metadata.ID)
	}
	assert.Empty(t, f.publishAudit(t, runMSP), "a refused publish writes no pre-store event")
}

func TestScriptPublish_AuditFailureStoresNothing(t *testing.T) {
	t.Parallel()
	t.Run("stopped audit manager", func(t *testing.T) {
		f := newScriptPublishFixture(t)
		require.NoError(t, f.srv.auditManager.Stop(context.Background()))
		rec := f.publishIn(t, runMSP, publishInput("hello", "1.0.0", silentBody))
		assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
		f.assertNothingStored(t, runMSP, "hello")
	})
	t.Run("no audit manager", func(t *testing.T) {
		f := newScriptPublishFixture(t)
		f.srv.auditManager = nil
		rec := f.publishIn(t, runMSP, publishInput("hello", "1.0.0", silentBody))
		assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
		f.assertNothingStored(t, runMSP, "hello")
	})
}

// appendFailingAuditStore wraps a real audit store and fails every AppendChainedEntry,
// so a running audit manager over it cannot store any event.
type appendFailingAuditStore struct{ business.AuditStore }

func (appendFailingAuditStore) AppendChainedEntry(context.Context, string, *business.AuditEntry, func(*business.AuditEntry) string) error {
	return errors.New("audit store write refused")
}

// useAppendFailingAuditManager gives srv a running audit manager whose store refuses every write.
func useAppendFailingAuditManager(t *testing.T, srv *Server) {
	t.Helper()
	mgr, err := audit.NewManager(appendFailingAuditStore{pkgtesting.SetupTestStorage(t).GetAuditStore()}, "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Stop(context.Background()) })
	srv.auditManager = mgr
}

// A running audit manager whose store cannot write must still refuse the publish.
func TestScriptPublish_AuditStoreWriteFailureStoresNothing(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	useAppendFailingAuditManager(t, f.srv)
	rec := f.publishIn(t, runMSP, publishInput("hello", "1.0.0", silentBody))
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "AUDIT_UNAVAILABLE", codeOf(t, rec))
	f.assertNothingStored(t, runMSP, "hello")
}

func TestScriptPublish_BodyShapeAndSize(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	p := f.operator(runMSP)
	good := rawJSON(t, publishInput("hello", "1.0.0", silentBody))

	for name, body := range map[string][]byte{
		"unknown field":     []byte(`{"metadata":{"id":"hello","name":"n","version":"1.0.0","platform":["linux"],"shell":"bash"},"content":"x","hash":"abc"}`),
		"trailing data":     append(append([]byte{}, good...), []byte(` {"x":1}`)...),
		"not json":          []byte(`not json`),
		"empty body":        nil,
		"unknown meta key":  []byte(`{"metadata":{"id":"hello","tenant_id":"t"},"content":"x"}`),
		"trailing garbage":  append(append([]byte{}, good...), 'x'),
		"content not a str": []byte(`{"metadata":{"id":"hello"},"content":5}`),
	} {
		rec := f.sendPublish(t, p, publishPath, body, true)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "INVALID_REQUEST", codeOf(t, rec), name)
	}

	// 9 MiB of valid JSON (padding spaces) is over the 8 MiB limit.
	big := append(append([]byte{}, good...), bytes.Repeat([]byte(" "), 9<<20)...)
	rec := f.sendPublish(t, p, publishPath, big, true)
	assert.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	assert.Equal(t, "REQUEST_TOO_LARGE", codeOf(t, rec))
	f.assertNothingStored(t, runMSP, "hello")
}

func TestScriptPublish_UnwiredWriterAnswers503(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	f.srv.SetScriptRepository(nil)
	rec := f.publishIn(t, runMSP, publishInput("hello", "1.0.0", silentBody))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "SERVICE_UNAVAILABLE", codeOf(t, rec))
}

// A root admin publishes through the whole router (validation middleware included)
// into the root tenant's own library only, and a script well above the default JSON
// string cap passes.
func TestScriptPublish_RootAdminThroughRouterWritesRootLibraryOnly(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	cert := makeSelfSignedAdminCert(t, f.srv)
	content := "#!/bin/bash\n" + strings.Repeat("# padding line to make the script large\n", 6000) + "echo hi\n"
	require.Greater(t, len(content), 200<<10)
	body := string(rawJSON(t, publishInput("bigone", "1.0.0", content)))

	rec := f.rootPublishThroughRouter(t, cert, body, true)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	got := f.stored(t, testRootTenantID, "bigone", "1.0.0")
	require.NotNil(t, got)
	assert.Equal(t, content, got.Content)
	for _, tn := range []string{runMSP, runClient1, runClient2, runOther} {
		f.assertNothingStored(t, tn, "bigone")
	}
	assert.Len(t, f.publishAudit(t, testRootTenantID), 1)

	// Without the tap the same request is a step-up challenge.
	rec = f.rootPublishThroughRouter(t, cert, body, false)
	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
}

// rootPublishThroughRouter serves a root-admin (mTLS) publish of body through the
// whole router, validation middleware included; tap presents a presence token
// bound to the request.
func (f *scriptPublishFixture) rootPublishThroughRouter(t *testing.T, cert *x509.Certificate, body string, tap bool) *httptest.ResponseRecorder {
	t.Helper()
	mk := func() *http.Request {
		req := requestWithTLSCert(http.MethodPost, publishPath, cert)
		req.Body = ioNopCloser(body)
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/json")
		return req
	}
	req := mk()
	if tap {
		req.Header.Set(presenceTokenHeader, storeBoundTokenWithExpiry(t, f.srv, mk(), "script:publish", false, time.Now().Add(presenceTokenTTL)))
	}
	rec := httptest.NewRecorder()
	f.srv.router.ServeHTTP(rec, req)
	return rec
}

// scriptOfSize is a valid bash script of exactly n bytes, built from comment lines
// short enough for the header scanner.
func scriptOfSize(t *testing.T, n int) string {
	t.Helper()
	const head, tail = "#!/bin/bash\n", "echo hi\n"
	line := "#" + strings.Repeat("p", 4094) + "\n"
	var b strings.Builder
	b.WriteString(head)
	for b.Len()+len(line)+len(tail) <= n {
		b.WriteString(line)
	}
	rest := n - b.Len() - len(tail)
	require.GreaterOrEqual(t, rest, 2)
	b.WriteString("#" + strings.Repeat("p", rest-2) + "\n")
	b.WriteString(tail)
	require.Equal(t, n, b.Len())
	return b.String()
}

// Content of exactly the writer's 1 MiB limit passes the body cap and the per-path
// JSON string cap of the whole router and is stored; one byte more is the writer's
// INVALID_SCRIPT, not a middleware refusal.
func TestScriptPublish_ContentLimitThroughRouter(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	cert := makeSelfSignedAdminCert(t, f.srv)

	atLimit := scriptOfSize(t, 1<<20)
	rec := f.rootPublishThroughRouter(t, cert, string(rawJSON(t, publishInput("atlimit", "1.0.0", atLimit))), true)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	got := f.stored(t, testRootTenantID, "atlimit", "1.0.0")
	require.NotNil(t, got)
	assert.Equal(t, atLimit, got.Content)

	overLimit := scriptOfSize(t, 1<<20+1)
	rec = f.rootPublishThroughRouter(t, cert, string(rawJSON(t, publishInput("overlimit", "1.0.0", overLimit))), true)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Equal(t, "INVALID_SCRIPT", codeOf(t, rec))
	f.assertNothingStored(t, testRootTenantID, "overlimit")
}

// [REQUIRED TEST] A signed script with the automation header, published into the MSP
// tenant whose policy trusts the key (library mode signed), is approved for a grant
// run: its run's script list shows the published version approved.
func TestScriptPublish_SignedScriptApprovedForGrantRun(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	signer := newEvalSigner(t)
	f.trustKeys(t, runMSP, signer)
	f.setMode(t, runMSP, ApprovalModeSigned)

	in := signedPublishInput(t, signer, "s1", "1.0.0", requestedBody)
	in.Metadata.Parameters = []script.ScriptParameter{{Name: "mode", Type: "string", AllowedValues: []string{"a", "b"}}}
	rec := f.publishIn(t, runMSP, in)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	pub := dataOf[ScriptPublishResponse](t, rec)
	vs := f.stored(t, runMSP, "s1", "1.0.0")
	require.NotNil(t, vs)
	require.NotNil(t, vs.Signature)
	events := f.publishAudit(t, runMSP)
	require.Len(t, events, 1)
	assert.Equal(t, true, events[0].Details["signed"])

	// Listed in the script library, the approval list and the run's script list.
	admin := f.operator(runMSP, "script:admin", "automation-approval:read")
	library := listScripts(f.srv, admin)
	require.Equal(t, http.StatusOK, library.Code, library.Body.String())
	assert.Contains(t, scriptIDs(t, library), "s1")

	req := withPrincipal(httptest.NewRequest(http.MethodGet, approvalsPath, nil), admin)
	listRec := serveOnRoute(f.srv, http.MethodGet, approvalsPath, "automation-approval", "read", http.HandlerFunc(f.srv.handleListScriptApprovals), req)
	require.Equal(t, http.StatusOK, listRec.Code, listRec.Body.String())
	var found bool
	for _, e := range dataOf[ScriptApprovalListResponse](t, listRec).Scripts {
		if e.ScriptID == "s1" && e.Version == "1.0.0" {
			found = true
			assert.Equal(t, pub.ApprovalHash, e.ApprovalHash)
		}
	}
	assert.True(t, found, "the published version is in the content-approval list")

	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
	entry := f.runScriptEntry(t, runID, "s1")
	assert.Equal(t, ContentDecisionApproved, entry.State)
	assert.Equal(t, runMSP, entry.OwnerTenant)
	assert.Equal(t, "1.0.0", entry.Version)
	assert.Equal(t, pub.ApprovalHash, entry.ApprovalHash)
}

// Publishing approves nothing: in approve mode the run's script list shows the
// published version pending, and in signed mode with an untrusted key not approved.
func TestScriptPublish_ApprovesNothing(t *testing.T) {
	t.Parallel()
	t.Run("approve mode", func(t *testing.T) {
		f := newScriptPublishFixture(t)
		f.setMode(t, runMSP, ApprovalModeApprove)
		require.Equal(t, http.StatusCreated, f.publishIn(t, runMSP, publishInput("s1", "1.0.0", requestedBody)).Code)
		runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
		assert.Equal(t, ContentDecisionPending, f.runScriptEntry(t, runID, "s1").State)
	})
	t.Run("signed mode, untrusted key", func(t *testing.T) {
		f := newScriptPublishFixture(t)
		f.trustKeys(t, runMSP, newEvalSigner(t)) // some other key is trusted, not the publisher's
		f.setMode(t, runMSP, ApprovalModeSigned)
		require.Equal(t, http.StatusCreated, f.publishIn(t, runMSP, signedPublishInput(t, newEvalSigner(t), "s1", "1.0.0", requestedBody)).Code)
		runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
		assert.NotEqual(t, ContentDecisionApproved, f.runScriptEntry(t, runID, "s1").State)
	})
}

// runScriptEntry is the entry for scriptID in the script list of the grant run runID.
func (f *scriptPublishFixture) runScriptEntry(t *testing.T, runID, scriptID string) AutomationScriptEntry {
	t.Helper()
	rec := f.get(f.runPath(runID, "/scripts"), f.cred)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	for _, e := range dataOf[[]AutomationScriptEntry](t, rec) {
		if e.ScriptID == scriptID {
			return e
		}
	}
	t.Fatalf("script %q is not in the run's script list", scriptID)
	return AutomationScriptEntry{}
}

// writeFailStore is fault injection over the real flat-file config store: every
// call reaches the real store except a StoreConfig of one script's entry with the
// given scope ("1.0.0" is the version entry, "latest" the pointer). It is the only
// way to reach the store-failure paths of a publish and does not imitate any store
// behaviour. It passes AtomicLockRoot through, or CreateIfAbsent would fail earlier
// with ErrNoAtomicLockDir. When healed is set and true, the write passes. When
// landed is set, the failing write reaches the real store first, so the entry is
// stored although the caller sees the error; failReadAfterLanding then also fails
// every read of that entry once it has landed.
type writeFailStore struct {
	cfgconfig.ConfigStore
	name                 string
	scope                string
	healed               *atomic.Bool
	landed               *atomic.Bool
	failReadAfterLanding bool
}

func (c writeFailStore) AtomicLockRoot() string {
	return c.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

func (c writeFailStore) StoreConfig(ctx context.Context, e *cfgconfig.ConfigEntry) error {
	failing := c.healed == nil || !c.healed.Load()
	if failing && e.Key != nil && e.Key.Name == c.name && e.Key.Scope == c.scope {
		if c.landed != nil {
			if err := c.ConfigStore.StoreConfig(ctx, e); err != nil {
				return err
			}
			c.landed.Store(true)
		}
		return errors.New("backend unavailable")
	}
	return c.ConfigStore.StoreConfig(ctx, e)
}

func (c writeFailStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if c.failReadAfterLanding && c.landed != nil && c.landed.Load() && key != nil && key.Name == c.name && key.Scope == c.scope {
		return nil, errors.New("backend unavailable")
	}
	return c.ConfigStore.GetConfig(ctx, key)
}

// A failure to write the version entry after the pre-store event answers 500 and
// writes a failure event that carries the response code: this request stored
// nothing, so the log never ends on a success with nothing stored.
func TestScriptPublish_StoreFailureAfterAuditWritesFailureEvent(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	failing, err := script.NewTenantScriptRepository(writeFailStore{ConfigStore: f.cs, name: "boom", scope: "1.0.0"})
	require.NoError(t, err)
	f.srv.SetScriptRepository(failing)

	rec := f.publishIn(t, runMSP, publishInput("boom", "1.0.0", silentBody))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "INTERNAL_ERROR", codeOf(t, rec))
	assert.NotContains(t, rec.Body.String(), "backend unavailable", "the store error is not echoed")
	f.assertNothingStored(t, runMSP, "boom")

	events := f.publishAudit(t, runMSP)
	require.Len(t, events, 2)
	var failures int
	for _, e := range events {
		if e.Result == business.AuditResultFailure {
			failures++
			assert.Equal(t, strconv.Itoa(http.StatusInternalServerError), e.Details["outcome"])
		}
	}
	assert.Equal(t, 1, failures)
}

// A failure after the version entry is stored (here: moving latest) answers 500
// PUBLISH_INCOMPLETE and writes no failure event, because the pre-store success
// event is true. An identical re-publish then finishes the publish.
func TestScriptPublish_LatestFailureAnswersPublishIncomplete(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	healed := &atomic.Bool{}
	failing, err := script.NewTenantScriptRepository(writeFailStore{ConfigStore: f.cs, name: "boom", scope: "latest", healed: healed})
	require.NoError(t, err)
	f.srv.SetScriptRepository(failing)
	in := publishInput("boom", "1.0.0", silentBody)

	rec := f.publishIn(t, runMSP, in)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "PUBLISH_INCOMPLETE", codeOf(t, rec))
	assert.Contains(t, rec.Body.String(), "publish the same version again to finish")
	assert.NotContains(t, rec.Body.String(), "backend unavailable", "the store error is not echoed")
	vs := f.stored(t, runMSP, "boom", "1.0.0")
	require.NotNil(t, vs, "the version is in the library")
	assert.Equal(t, silentBody, vs.Content)
	assert.Nil(t, f.stored(t, runMSP, "boom", "latest"), "latest did not move")

	events := f.publishAudit(t, runMSP)
	require.Len(t, events, 1, "no failure event follows a stored version")
	assert.Equal(t, business.AuditResultSuccess, events[0].Result)
	assert.NotContains(t, events[0].Details, "outcome")

	healed.Store(true)
	rec = f.publishIn(t, runMSP, in)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.False(t, dataOf[ScriptPublishResponse](t, rec).Created)
	require.NotNil(t, f.stored(t, runMSP, "boom", "latest"))
	assert.Len(t, f.publishAudit(t, runMSP), 1, "a plain re-publish of an existing version writes no event")
}

// raceStore is fault injection over the real flat-file config store: it plants an
// identical version entry, prepared by a real publish into another tenant, just
// before this request's CreateIfAbsent reads the key (the second GetConfig of the
// version key; the first is the existence check before BeforeStore). It is the
// only deterministic way to reach a concurrent identical publish and does not
// imitate any store behaviour. It passes AtomicLockRoot through.
type raceStore struct {
	cfgconfig.ConfigStore
	plant *cfgconfig.ConfigEntry
	reads *atomic.Int32
}

func (c raceStore) AtomicLockRoot() string {
	return c.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

func (c raceStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if key != nil && *key == *c.plant.Key && c.reads.Add(1) == 2 {
		if err := c.StoreConfig(ctx, c.plant); err != nil {
			return nil, err
		}
	}
	return c.ConfigStore.GetConfig(ctx, key)
}

// When another request stores the identical version between this request's
// pre-store event and its write, the answer is 200 created:false and a follow-up
// success event with outcome already_stored says this request stored nothing.
func TestScriptPublish_ConcurrentIdenticalPublishWritesAlreadyStored(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	in := publishInput("race", "1.0.0", silentBody)
	require.Equal(t, http.StatusCreated, f.publishIn(t, runOther, in).Code)
	prepared, err := f.cs.GetConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: runOther, Namespace: "scripts", Name: "race", Scope: "1.0.0",
	})
	require.NoError(t, err)
	plant := *prepared
	plantKey := *prepared.Key
	plantKey.TenantID = runMSP
	plant.Key = &plantKey

	racing, err := script.NewTenantScriptRepository(raceStore{ConfigStore: f.cs, plant: &plant, reads: &atomic.Int32{}})
	require.NoError(t, err)
	f.srv.SetScriptRepository(racing)

	rec := f.publishIn(t, runMSP, in)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.False(t, dataOf[ScriptPublishResponse](t, rec).Created)
	require.NotNil(t, f.stored(t, runMSP, "race", "latest"))

	events := f.publishAudit(t, runMSP)
	require.Len(t, events, 2)
	var followUps int
	for _, e := range events {
		assert.Equal(t, business.AuditResultSuccess, e.Result)
		if e.Details["outcome"] != nil {
			followUps++
			assert.Equal(t, "already_stored", e.Details["outcome"])
		}
	}
	assert.Equal(t, 1, followUps)
}

// A version write that landed and then returned an error completes the publish:
// 201 created:true, and no failure event says nothing was stored.
func TestScriptPublish_StoreErrorAfterWriteCompletesPublish(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	failing, err := script.NewTenantScriptRepository(writeFailStore{ConfigStore: f.cs, name: "landed", scope: "1.0.0", landed: &atomic.Bool{}})
	require.NoError(t, err)
	f.srv.SetScriptRepository(failing)

	rec := f.publishIn(t, runMSP, publishInput("landed", "1.0.0", silentBody))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.True(t, dataOf[ScriptPublishResponse](t, rec).Created)
	assert.NotContains(t, rec.Body.String(), "backend unavailable")
	vs := f.stored(t, runMSP, "landed", "1.0.0")
	require.NotNil(t, vs, "the version is in the library")
	assert.Equal(t, silentBody, vs.Content)
	require.NotNil(t, f.stored(t, runMSP, "landed", "latest"))

	events := f.publishAudit(t, runMSP)
	require.Len(t, events, 1)
	assert.Equal(t, business.AuditResultSuccess, events[0].Result)
	assert.NotContains(t, events[0].Details, "outcome")
}

// When the version write errored and the entry cannot be read again, the answer is
// 500 PUBLISH_OUTCOME_UNKNOWN with no store text, and no follow-up event claims
// either outcome.
func TestScriptPublish_OutcomeUnknownWritesNoFailureEvent(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	failing, err := script.NewTenantScriptRepository(writeFailStore{
		ConfigStore: f.cs, name: "unknown", scope: "1.0.0", landed: &atomic.Bool{}, failReadAfterLanding: true,
	})
	require.NoError(t, err)
	f.srv.SetScriptRepository(failing)

	rec := f.publishIn(t, runMSP, publishInput("unknown", "1.0.0", silentBody))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "PUBLISH_OUTCOME_UNKNOWN", codeOf(t, rec))
	assert.NotContains(t, rec.Body.String(), "backend unavailable", "the store error is not echoed")

	events := f.publishAudit(t, runMSP)
	require.Len(t, events, 1)
	assert.Equal(t, business.AuditResultSuccess, events[0].Result)
	assert.NotContains(t, events[0].Details, "outcome")
}

// When another request stored the identical version before this request's write and
// the latest write then fails, the answer is 500 PUBLISH_INCOMPLETE and a follow-up
// success event with outcome already_stored says this request stored nothing.
func TestScriptPublish_ConcurrentIdenticalIncompleteWritesAlreadyStored(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	in := publishInput("race", "1.0.0", silentBody)
	require.Equal(t, http.StatusCreated, f.publishIn(t, runOther, in).Code)
	prepared, err := f.cs.GetConfig(context.Background(), &cfgconfig.ConfigKey{
		TenantID: runOther, Namespace: "scripts", Name: "race", Scope: "1.0.0",
	})
	require.NoError(t, err)
	plant := *prepared
	plantKey := *prepared.Key
	plantKey.TenantID = runMSP
	plant.Key = &plantKey

	racing, err := script.NewTenantScriptRepository(raceStore{
		ConfigStore: writeFailStore{ConfigStore: f.cs, name: "race", scope: "latest"},
		plant:       &plant,
		reads:       &atomic.Int32{},
	})
	require.NoError(t, err)
	f.srv.SetScriptRepository(racing)

	rec := f.publishIn(t, runMSP, in)
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, "PUBLISH_INCOMPLETE", codeOf(t, rec))
	assert.NotNil(t, f.stored(t, runMSP, "race", "1.0.0"), "the identical version is in the library")
	assert.Nil(t, f.stored(t, runMSP, "race", "latest"), "latest did not move")

	events := f.publishAudit(t, runMSP)
	require.Len(t, events, 2)
	var followUps int
	for _, e := range events {
		assert.Equal(t, business.AuditResultSuccess, e.Result)
		if e.Details["outcome"] != nil {
			followUps++
			assert.Equal(t, "already_stored", e.Details["outcome"])
		}
	}
	assert.Equal(t, 1, followUps)
}

// The publication record binds what the person submitted: a read-back that is not
// the submitted version (the store returned another record) answers
// PUBLISH_INCOMPLETE and writes no record; a matching one writes the record.
func TestScriptPublish_PublicationRecordBindsTheSubmittedVersion(t *testing.T) {
	t.Parallel()
	f := newScriptPublishFixture(t)
	ctx := context.Background()
	rec := f.publishIn(t, runMSP, publishInput("bound", "1.0.0", silentBody))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	stored := f.stored(t, runMSP, "bound", "1.0.0")
	require.NotNil(t, stored)
	pub, err := f.approvals.GetScriptPublication(ctx, runMSP, "bound", "1.0.0", script.ScriptApprovalHash(runMSP, stored))
	require.NoError(t, err)
	require.NotNil(t, pub, "a publish whose read-back is what was submitted is recorded")

	other := f.stored(t, runMSP, "bound", "1.0.0")
	v2, err := script.ParseVersion("2.0.0")
	require.NoError(t, err)
	other.Metadata.Version = v2
	submitted := *other
	submitted.Content = silentBody + "# other\n"
	submitted.Hash = "deadbeef"
	p := f.operator(runMSP)
	w := httptest.NewRecorder()
	req := withPrincipal(httptest.NewRequest(http.MethodPost, publishPath, nil), p)
	f.srv.answerPublish(w, req, runMSP, p, nil, script.PublishResult{Script: other, Submitted: &submitted, Created: true})
	require.Equal(t, http.StatusInternalServerError, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "PUBLISH_INCOMPLETE")
	pub, err = f.approvals.GetScriptPublication(ctx, runMSP, "bound", "2.0.0", script.ScriptApprovalHash(runMSP, other))
	require.NoError(t, err)
	assert.Nil(t, pub, "no record binds a version the person did not submit")

	w = httptest.NewRecorder()
	f.srv.answerPublish(w, req, runMSP, p, nil, script.PublishResult{Script: other, Created: true})
	require.Equal(t, http.StatusInternalServerError, w.Code, "a result without the submitted version is never recorded")
}
