// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/modules/trust"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

const launcherTestVersion = "v1.4.0"

// signLauncher signs the canonical launcher message (ADR-013 Amendment 1) with the
// fixture key and returns URL-safe base64 without padding.
func (f stewardBinaryTestFixture) signLauncher(content []byte, version, platform, arch string) string {
	msg, err := trust.LauncherMessage(hexSHA256(content), version, platform, arch)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.priv, []byte(msg)))
}

func launcherPath(version, platform, arch string) string {
	return "/api/v1/installer/launchers/" + version + "/" + platform + "/" + arch
}

// launcherFixture is the approve fixture with the launcher routes registered next to
// the steward binary routes on the same real router.
type launcherFixture struct {
	*approveFixture
}

func newLauncherFixture(t *testing.T) *launcherFixture {
	t.Helper()
	return launcherFixtureOn(newApproveFixture(t))
}

// launcherFixtureOn registers the launcher routes on f's router.
func launcherFixtureOn(f *approveFixture) *launcherFixture {
	registerLauncherRoutes(f.srv, f.router.PathPrefix("/api/v1").Subrouter())
	return &launcherFixture{approveFixture: f}
}

// publishKind posts content to handler as a tenant-scoped caller with sig and returns the response.
func publishKind(srv *Server, handler http.HandlerFunc, path, version, platform, arch, sig string, content []byte, force bool) *httptest.ResponseRecorder {
	q := url.Values{}
	if sig != "" {
		q.Set("signature", sig)
	}
	if force {
		q.Set("force", "true")
	}
	req := httptest.NewRequest(http.MethodPost, path+"?"+q.Encode(), bytes.NewReader(content))
	req = withScopedPrincipal(req, approveTestTenant)
	req = mux.SetURLVars(req, map[string]string{"version": version, "platform": platform, "arch": arch})
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func (f *launcherFixture) publishLauncher(version, platform, arch string, content []byte, sig string, force bool) *httptest.ResponseRecorder {
	return publishKind(f.srv, f.srv.handlePublishLauncher, launcherPath(version, platform, arch), version, platform, arch, sig, content, force)
}

func (f *launcherFixture) approveLauncher(p *Principal, version, platform, arch, sha string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodPost, launcherPath(version, platform, arch)+"/approve",
		strings.NewReader(`{"sha256":"`+sha+`"}`))
	req = withPrincipal(req, p)
	req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(f.t, f.srv, p.ID, req, "installer:approve:steward"))
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *launcherFixture) launcherApproved(version, platform, arch, sha string) bool {
	f.t.Helper()
	ok, err := f.srv.binaryApproved(context.Background(), launcherKind, approveTestTenant, version, platform, arch, sha)
	require.NoError(f.t, err)
	return ok
}

func TestLauncherPublish_StoresUnderLauncherNamespace(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("launcher bytes")
	sig := f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64")

	rec := f.publishLauncher(launcherTestVersion, "linux", "amd64", content, sig, false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	key := launcherKind.blobKey(approveTestTenant, launcherTestVersion, "linux", "amd64")
	assert.Equal(t, "launchers", key.Namespace)
	rc, meta, err := f.srv.blobStore.GetBlob(context.Background(), key)
	require.NoError(t, err)
	_ = rc.Close()
	assert.Equal(t, sig, meta.Labels["signature"])

	ok, err := f.srv.blobStore.BlobExists(context.Background(), stewardBinaryBlobKey(approveTestTenant, launcherTestVersion, "linux", "amd64"))
	require.NoError(t, err)
	assert.False(t, ok, "nothing is stored in the steward-binaries namespace")
}

func TestLauncherPublish_RefusesStewardBinarySignature(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("launcher bytes")
	sig := f.fix.signContent(content, launcherTestVersion, "linux", "amd64")

	rec := f.publishLauncher(launcherTestVersion, "linux", "amd64", content, sig, false)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "SIGNATURE_VERIFICATION_FAILED")
	ok, err := f.srv.blobStore.BlobExists(context.Background(), launcherKind.blobKey(approveTestTenant, launcherTestVersion, "linux", "amd64"))
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestStewardBinaryPublish_RefusesLauncherSignature(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("steward bytes")
	sig := f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64")

	rec := publishKind(f.srv, f.srv.handlePublishStewardBinary, "/api/v1/installer/steward-binaries/"+launcherTestVersion+"/linux/amd64",
		launcherTestVersion, "linux", "amd64", sig, content, false)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "SIGNATURE_VERIFICATION_FAILED")
	ok, err := f.srv.blobStore.BlobExists(context.Background(), stewardBinaryBlobKey(approveTestTenant, launcherTestVersion, "linux", "amd64"))
	require.NoError(t, err)
	assert.False(t, ok, "nothing is stored in the steward-binaries namespace")
}

func TestLauncherPublish_RefusesOtherCoordinates(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("launcher bytes")
	sig := f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64")
	rec := f.publishLauncher(launcherTestVersion, "linux", "arm64", content, sig, false)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "SIGNATURE_VERIFICATION_FAILED")

	rec = f.publishLauncher(launcherTestVersion, "linux", "amd64", content, "", false)
	assert.Contains(t, rec.Body.String(), "SIGNATURE_REQUIRED")
}

func TestLauncherPublish_DuplicateConflictAndForce(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("launcher bytes")
	sig := f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64")
	require.Equal(t, http.StatusOK, f.publishLauncher(launcherTestVersion, "linux", "amd64", content, sig, false).Code)

	rec := f.publishLauncher(launcherTestVersion, "linux", "amd64", content, sig, false)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, rec.Body.String(), "DUPLICATE_BINARY")
	assert.Equal(t, http.StatusOK, f.publishLauncher(launcherTestVersion, "linux", "amd64", content, sig, true).Code)
}

func TestLauncherApprove_BindsToSHA256(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("launcher to approve")
	sha := hexSHA256(content)
	require.Equal(t, http.StatusOK, f.publishLauncher(launcherTestVersion, "linux", "amd64", content,
		f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64"), false).Code)
	alice := approverPrincipal("alice")

	mismatch := f.approveLauncher(alice, launcherTestVersion, "linux", "amd64", hexSHA256([]byte("other")))
	assert.Equal(t, http.StatusConflict, mismatch.Code)
	assert.Contains(t, mismatch.Body.String(), "HASH_MISMATCH")
	assert.False(t, f.launcherApproved(launcherTestVersion, "linux", "amd64", sha))

	unknown := f.approveLauncher(alice, "v9.9.9", "linux", "amd64", sha)
	assert.Equal(t, http.StatusNotFound, unknown.Code)
	assert.Contains(t, unknown.Body.String(), "BINARY_NOT_FOUND")

	rec := f.approveLauncher(alice, launcherTestVersion, "linux", "amd64", sha)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.True(t, f.launcherApproved(launcherTestVersion, "linux", "amd64", sha))

	entries := auditEntriesByAction(t, f.srv, "launcher.approve")
	require.Len(t, entries, 1)
	assert.Equal(t, "launcher", entries[0].ResourceType)
	assert.Equal(t, "alice", entries[0].UserID)
	assert.Equal(t, business.AuditResultSuccess, entries[0].Result)
	assert.Equal(t, sha, entries[0].Details["sha256"])
	assert.Empty(t, auditEntriesByAction(t, f.srv, auditActionStewardBinaryApprove))
}

func TestLauncherApprove_RequiresApprovePermission(t *testing.T) {
	f := newLauncherFixture(t)
	p := &Principal{ID: "bob", Assurance: 0, TenantID: approveTestTenant, Permissions: []string{"installer:read"}}
	req := withPrincipal(httptest.NewRequest(http.MethodPost, launcherPath(launcherTestVersion, "linux", "amd64")+"/approve",
		strings.NewReader(`{"sha256":"`+hexSHA256([]byte("x"))+`"}`)), p)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestLauncherApprovalDoesNotApproveStewardBinary_AndReverse(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("same bytes for both kinds")
	sha := hexSHA256(content)
	v, p, a := launcherTestVersion, "linux", "amd64"

	// Route level: a launcher approval leaves the steward binary with the same
	// coordinates and bytes unapproved.
	require.Equal(t, http.StatusOK, f.publishLauncher(v, p, a, content, f.fix.signLauncher(content, v, p, a), false).Code)
	f.publish(v, p, a, content, false)
	require.Equal(t, http.StatusOK, f.approveLauncher(approverPrincipal("alice"), v, p, a, sha).Code)
	assert.True(t, f.launcherApproved(v, p, a, sha))
	assert.False(t, f.approved(v, p, a, sha), "a launcher approval never approves the steward binary")

	// And the reverse, on other coordinates.
	v2 := "v1.5.0"
	f.publish(v2, p, a, content, false)
	require.Equal(t, http.StatusOK, f.publishLauncher(v2, p, a, content, f.fix.signLauncher(content, v2, p, a), false).Code)
	require.Equal(t, http.StatusOK, f.approveHash(approverPrincipal("alice"), v2, p, a, sha).Code)
	assert.True(t, f.approved(v2, p, a, sha))
	assert.False(t, f.launcherApproved(v2, p, a, sha), "a steward binary approval never approves the launcher")
}

func TestLauncherGet_ServesStoredBytes(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("launcher read")
	require.Equal(t, http.StatusOK, f.publishLauncher(launcherTestVersion, "linux", "amd64", content,
		f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64"), false).Code)
	steward := []byte("steward read")
	f.publish(launcherTestVersion, "linux", "amd64", steward, false)

	req := withScopedPrincipal(httptest.NewRequest(http.MethodGet, launcherPath(launcherTestVersion, "linux", "amd64"), nil), approveTestTenant)
	req = mux.SetURLVars(req, map[string]string{"version": launcherTestVersion, "platform": "linux", "arch": "amd64"})
	rec := httptest.NewRecorder()
	f.srv.handleGetLauncher(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, content, rec.Body.Bytes())

	req = withScopedPrincipal(httptest.NewRequest(http.MethodGet, launcherPath("v7.7.7", "linux", "amd64"), nil), approveTestTenant)
	req = mux.SetURLVars(req, map[string]string{"version": "v7.7.7", "platform": "linux", "arch": "amd64"})
	rec = httptest.NewRecorder()
	f.srv.handleGetLauncher(rec, req)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestLauncherAuthenticatedDownload_ApprovedOnly(t *testing.T) {
	t.Parallel()
	server, fix := setupStewardBinaryDownloadServer(t, nil)
	st := newTestSteward(t, server, "steward-launcher-dl", "client-1")
	content := []byte("launcher download bytes")
	v := authDownloadVersion
	path := "/api/v1/public/launchers-authenticated/" + v + "/linux/amd64?tenant=" + url.QueryEscape(authDownloadTenant)

	req := httptest.NewRequest(http.MethodPost, launcherPath(v, "linux", "amd64")+"?"+url.Values{"signature": {fix.signLauncher(content, v, "linux", "amd64")}}.Encode(), bytes.NewReader(content))
	req = withScopedPrincipal(req, authDownloadTenant)
	req = mux.SetURLVars(req, map[string]string{"version": v, "platform": "linux", "arch": "amd64"})
	pub := httptest.NewRecorder()
	server.handlePublishLauncher(pub, req)
	require.Equal(t, http.StatusOK, pub.Code, pub.Body.String())

	unapproved := serveRequest(server, st.download(path))
	assert.Equal(t, http.StatusNotFound, unapproved.Code, unapproved.Body.String())

	// A steward-binary approval of the same bytes does not release the launcher.
	approveStewardBinaryBytes(t, server, authDownloadTenant, v, "linux", "amd64", content)
	assert.Equal(t, http.StatusNotFound, serveRequest(server, st.download(path)).Code)

	_, err := server.approveBinaryArtifact(context.Background(), launcherKind, authDownloadTenant, v, "linux", "amd64", hexSHA256(content), "alice")
	require.NoError(t, err)
	ok := serveRequest(server, st.download(path))
	require.Equal(t, http.StatusOK, ok.Code, ok.Body.String())
	assert.Equal(t, content, ok.Body.Bytes())
	assert.Equal(t, hexSHA256(content), ok.Header().Get("X-CFGMS-SHA256"))
	assert.Equal(t, fix.signLauncher(content, v, "linux", "amd64"), ok.Header().Get("X-CFGMS-Signature"))
	assert.Equal(t, "cfgms", ok.Header().Get("X-CFGMS-Publisher"))

	// The steward-binary download of the same coordinates is a different blob.
	stewardPath := authDownloadPath(v, authDownloadTenant)
	assert.Equal(t, http.StatusNotFound, serveRequest(server, st.download(stewardPath)).Code)

	// Certificate required, and no anonymous launcher route exists.
	assert.Equal(t, http.StatusForbidden, serveRequest(server, testSteward{}.download(path)).Code)
	anon := httptest.NewRequest(http.MethodGet, "/api/v1/public/launchers/"+v+"/linux/amd64?tenant="+authDownloadTenant, nil)
	assert.Equal(t, http.StatusNotFound, serveRequest(server, anon).Code)
}

func TestLauncherPublish_RolloutCredentialAutoApproves(t *testing.T) {
	t.Parallel()
	f := newAutoApproveFixture(t)
	key := f.rolloutKey()
	credentialID := f.principalFor(key).ID
	content := []byte("rollout credential launcher")
	sig := f.trust.signLauncher(content, autoApproveVersion, autoApprovePlatform, autoApproveArch)

	rec := f.publishLauncher(key, content, sig)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	approval, err := f.srv.binaryApproval(t.Context(), launcherKind, rolloutCredTestTenant, autoApproveVersion, autoApprovePlatform, autoApproveArch, hexSHA256(content))
	require.NoError(t, err)
	require.NotNil(t, approval)
	assert.Equal(t, "unattended:"+credentialID, approval.ApprovedBy)
	assert.Equal(t, approvalKindLauncher, approval.Kind)
	assert.Nil(t, f.approval(t, autoApproveVersion, content), "the steward binary of the same coordinates stays unapproved")

	entries := auditEntriesByAction(t, f.srv, "launcher_auto_approved")
	require.Len(t, entries, 1)
	assert.Equal(t, "launcher", entries[0].ResourceType)
	assert.Equal(t, hexSHA256(content), entries[0].Details["sha256"])
	assert.Empty(t, auditEntriesByAction(t, f.srv, auditActionStewardBinaryAutoApproved))
}

func (f *autoApproveFixture) publishLauncher(key string, content []byte, sig string) *httptest.ResponseRecorder {
	q := url.Values{}
	q.Set("signature", sig)
	req := httptest.NewRequest(http.MethodPost,
		launcherPath(autoApproveVersion, autoApprovePlatform, autoApproveArch)+"?"+q.Encode(), bytes.NewReader(content))
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	f.srv.router.ServeHTTP(rec, req)
	return rec
}

func TestLauncherPublish_UnattendedGateRefusesRolloutCredentialWhenOff(t *testing.T) {
	f := newGateFixture(t)
	key := f.rolloutKey()
	content := []byte("gate-test launcher")
	sig := f.trust.signLauncher(content, gateTestVersion, "linux", "amd64")
	post := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost,
			launcherPath(gateTestVersion, "linux", "amd64")+"?"+url.Values{"signature": {sig}}.Encode(), bytes.NewReader(content))
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		f.srv.router.ServeHTTP(rec, req)
		return rec
	}

	assertGateRefusal(t, post(), http.StatusForbidden, "UNATTENDED_ROLLOUTS_DISABLED")
	ok, err := f.srv.blobStore.BlobExists(t.Context(), launcherKind.blobKey(rolloutCredTestTenant, gateTestVersion, "linux", "amd64"))
	require.NoError(t, err)
	assert.False(t, ok, "no blob is written")

	entries := auditEntriesByAction(t, f.srv, unattendedRolloutRefusedAction)
	require.NotEmpty(t, entries)
	assert.Equal(t, gateRoutePublishLauncher, entries[len(entries)-1].Details["route"])

	f.setEnabled(t, true)
	assert.Equal(t, http.StatusOK, post().Code)
}

// TestLauncherPublishAndGet_RequirePermissions: the publish and read routes on the real
// router refuse a caller without installer:publish:steward and installer:read.
func TestLauncherPublishAndGet_RequirePermissions(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("launcher permission bytes")
	sig := f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64")

	reader := &Principal{ID: "reader", Assurance: 0, TenantID: approveTestTenant, Permissions: []string{"installer:read", "installer:approve:steward"}}
	req := withPrincipal(httptest.NewRequest(http.MethodPost,
		launcherPath(launcherTestVersion, "linux", "amd64")+"?"+url.Values{"signature": {sig}}.Encode(), bytes.NewReader(content)), reader)
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	ok, err := f.srv.blobStore.BlobExists(context.Background(), launcherKind.blobKey(approveTestTenant, launcherTestVersion, "linux", "amd64"))
	require.NoError(t, err)
	assert.False(t, ok, "a refused publish stores nothing")

	require.Equal(t, http.StatusOK, f.publishLauncher(launcherTestVersion, "linux", "amd64", content, sig, false).Code)
	publisher := &Principal{ID: "publisher", Assurance: 0, TenantID: approveTestTenant, Permissions: []string{"installer:publish:steward", "installer:approve:steward"}}
	req = withPrincipal(httptest.NewRequest(http.MethodGet, launcherPath(launcherTestVersion, "linux", "amd64"), nil), publisher)
	rec = httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.NotEqual(t, content, rec.Body.Bytes(), "a refused read serves no bytes")
}

// TestLauncherTestAutoApprove: the CFGMS_SEED_TEST_API_KEYS publish path approves a
// launcher as a launcher record and leaves the steward binary of the same coordinates
// and bytes unapproved.
func TestLauncherTestAutoApprove(t *testing.T) {
	f := newLauncherFixture(t)
	f.srv.testAutoApproveStewardBinaries = true
	content := []byte("auto approved launcher")
	sha := hexSHA256(content)
	require.Equal(t, http.StatusOK, f.publishLauncher(launcherTestVersion, "linux", "amd64", content,
		f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64"), false).Code)

	rec, err := f.srv.binaryApproval(context.Background(), launcherKind, approveTestTenant, launcherTestVersion, "linux", "amd64", sha)
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, approvalKindLauncher, rec.Kind)
	assert.Equal(t, stewardBinaryTestApprover, rec.ApprovedBy)
	assert.False(t, f.approved(launcherTestVersion, "linux", "amd64", sha), "the steward binary stays unapproved")
}

// TestLauncherApprove_ErrorPaths: a hash mismatch, an unavailable approval store and an
// unavailable audit trail each refuse and approve nothing; the approval outage names the
// launcher.
func TestLauncherApprove_ErrorPaths(t *testing.T) {
	f := newLauncherFixture(t)
	content := []byte("launcher error paths")
	sha := hexSHA256(content)
	require.Equal(t, http.StatusOK, f.publishLauncher(launcherTestVersion, "linux", "amd64", content,
		f.fix.signLauncher(content, launcherTestVersion, "linux", "amd64"), false).Code)
	alice := approverPrincipal("alice")

	rec := f.approveLauncher(alice, launcherTestVersion, "linux", "amd64", hexSHA256([]byte("not reviewed")))
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, rec.Body.String(), "HASH_MISMATCH")
	assert.False(t, f.launcherApproved(launcherTestVersion, "linux", "amd64", sha))

	f.srv.SetStewardBinaryApprovalStore(nil)
	rec = f.approveLauncher(alice, launcherTestVersion, "linux", "amd64", sha)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Contains(t, rec.Body.String(), "APPROVAL_UNAVAILABLE")
	assert.Contains(t, rec.Body.String(), "Launcher approval")
	assert.NotContains(t, rec.Body.String(), "Steward binary")

	wireTestStewardBinaryApprovalStore(t, f.srv)
	f.srv.auditManager = nil
	rec = f.approveLauncher(alice, launcherTestVersion, "linux", "amd64", sha)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, "no audit trail, no approval")
	assert.Contains(t, rec.Body.String(), "AUDIT_UNAVAILABLE")
	assert.False(t, f.launcherApproved(launcherTestVersion, "linux", "amd64", sha))
}

// TestLauncherDownload_ApprovalOutageNamesLauncher: a launcher download whose approval
// check cannot be made, because the store is unwired or its record is unreadable,
// answers 503 APPROVAL_UNAVAILABLE naming the launcher, not the steward binary.
func TestLauncherDownload_ApprovalOutageNamesLauncher(t *testing.T) {
	t.Parallel()
	server, fix := setupStewardBinaryDownloadServer(t, nil)
	st := newTestSteward(t, server, "steward-launcher-outage", "client-1")
	content := []byte("launcher outage bytes")
	v := authDownloadVersion
	path := "/api/v1/public/launchers-authenticated/" + v + "/linux/amd64?tenant=" + url.QueryEscape(authDownloadTenant)

	req := httptest.NewRequest(http.MethodPost, launcherPath(v, "linux", "amd64")+"?"+url.Values{"signature": {fix.signLauncher(content, v, "linux", "amd64")}}.Encode(), bytes.NewReader(content))
	req = withScopedPrincipal(req, authDownloadTenant)
	req = mux.SetURLVars(req, map[string]string{"version": v, "platform": "linux", "arch": "amd64"})
	pub := httptest.NewRecorder()
	server.handlePublishLauncher(pub, req)
	require.Equal(t, http.StatusOK, pub.Code, pub.Body.String())

	assertLauncherOutage := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "APPROVAL_UNAVAILABLE")
		assert.Contains(t, rec.Body.String(), "Launcher approval status unavailable")
		assert.NotContains(t, rec.Body.String(), "Steward binary")
	}

	approvals := server.StewardBinaryApprovalStore()
	require.NotNil(t, approvals)
	server.SetStewardBinaryApprovalStore(nil)
	assertLauncherOutage(serveRequest(server, st.download(path)))

	// An unreadable launcher approval record is an outage too, never approved.
	server.SetStewardBinaryApprovalStore(approvals)
	key, ok := stewardBinaryApprovalKey(stewardBinaryApprovalLookup{kind: approvalKindLauncher, tenant: authDownloadTenant,
		version: v, platform: "linux", arch: "amd64", sha256: hexSHA256(content)})
	require.True(t, ok)
	require.NoError(t, approvals.store.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key: key, Data: []byte("not json"), Format: cfgconfig.ConfigFormatJSON,
		Checksum: hexSHA256([]byte("not json")), UpdatedAt: time.Now().UTC(), UpdatedBy: "test", Source: "test",
	}))
	assertLauncherOutage(serveRequest(server, st.download(path)))
}
