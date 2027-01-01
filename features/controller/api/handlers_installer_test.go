// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/initialization"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	"github.com/cfgis/cfgms/pkg/session"
	blob "github.com/cfgis/cfgms/pkg/storage/interfaces/blob"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// newFSBlobStore creates a temporary filesystem BlobStore for tests.
// The filesystem provider is registered by providers_test.go (blank import).
func newFSBlobStore(t *testing.T) blob.BlobStore {
	t.Helper()
	store, err := blob.CreateBlobStoreFromConfig("filesystem", map[string]interface{}{"root": t.TempDir()})
	require.NoError(t, err)
	return store
}

// setupTestServerWithBlobStore creates a test server wired with a real filesystem BlobStore.
// setupTestServer (called internally) already isolates the data directory per test.
func setupTestServerWithBlobStore(t *testing.T) (*Server, blob.BlobStore) {
	t.Helper()
	store := newFSBlobStore(t)
	server := setupTestServer(t)
	server.blobStore = store
	server.stewardBinaryTrustStore = installerTestTrustStore(t)
	return server, store
}

// installerTestPriv is the publisher key installer uploads are signed with in tests;
// its public half is the "cfgms" publisher in installerTestTrustStore.
var installerTestPriv = func() ed25519.PrivateKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return priv
}()

// installerTestTrustStore returns a real trust store trusting installerTestPriv.
func installerTestTrustStore(t *testing.T) trust.TrustStore {
	t.Helper()
	store := trust.NewInMemoryTrustStore()
	require.NoError(t, store.AddPublisher(trust.PublisherIdentity{
		Name:      "cfgms",
		PublicKey: []byte(installerTestPriv.Public().(ed25519.PublicKey)),
		Algorithm: "ed25519",
	}))
	return store
}

// testInstallerVersion is the release version most installer tests sign and upload at.
const testInstallerVersion = "v1.0.0"

// signInstallerContent returns the URL-safe base64 (no padding) publisher signature
// over the installer message for content at platform/arch.
func signInstallerContent(t *testing.T, content []byte, version, platform, arch string) string {
	t.Helper()
	sum := sha256.Sum256(content)
	msg, err := trust.InstallerMessage(hex.EncodeToString(sum[:]), version, platform, arch)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(installerTestPriv, []byte(msg)))
}

// signedInstallerPath appends a valid ?signature= (or &signature= when path already
// has a query) for content to an installer upload path.
func signedInstallerPath(t *testing.T, path string, content []byte, version, platform, arch string) string {
	t.Helper()
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + "signature=" + signInstallerContent(t, content, version, platform, arch) + "&version=" + version
}

// signedInstallerMeta returns blob metadata carrying a valid publisher signature
// label for content, as the upload handler would have stored it.
func signedInstallerMeta(t *testing.T, content []byte, version, platform, arch string) blob.BlobMeta {
	t.Helper()
	return blob.BlobMeta{
		ContentType: "application/octet-stream",
		Labels:      map[string]string{"signature": signInstallerContent(t, content, version, platform, arch), "publisher": "cfgms", "version": version},
	}
}

// withTenantScope returns a copy of r with tenantID injected into the context and no
// principal.
//
// An empty tenantID means a root admin caller: the request carries an explicit
// root TenantScope, as the authentication middleware gives a root principal —
// an empty tenant alone grants nothing (Issue #4665).
func withTenantScope(r *http.Request, tenantID string) *http.Request {
	ctx := context.WithValue(r.Context(), ctxkeys.TenantID, tenantID)
	scope := ctxkeys.NewRootScope()
	if tenantID != "" {
		scope = ctxkeys.NewTenantScope(tenantID)
	}
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scope)
	return r.WithContext(ctx)
}

// withTenant is withTenantScope for a caller the middleware has authenticated: the
// request also carries a principal with an ID, which the handlers that record an actor
// require (requireActingPrincipal). A test that sets its own principal afterwards
// replaces it; a test that needs no principal uses withTenantScope.
func withTenant(r *http.Request, tenantID string) *http.Request {
	r = withTenantScope(r, tenantID)
	return r.WithContext(context.WithValue(r.Context(), principalContextKey,
		&Principal{ID: "test-operator", TenantID: tenantID, Assurance: session.AssuranceBasic}))
}

// withVars returns a copy of r with gorilla/mux route variables injected.
// Use this when calling handlers directly (not via the router).
func withVars(r *http.Request, vars map[string]string) *http.Request {
	return mux.SetURLVars(r, vars)
}

// --- Upload ---

// TestHandleUploadInstallerArtifact_ValidInput verifies a PUT with valid platform/arch
// stores the artifact and returns 200 with platform, arch, size, and checksum.
func TestHandleUploadInstallerArtifact_ValidInput(t *testing.T) {
	t.Parallel()
	server, _ := setupTestServerWithBlobStore(t)

	content := []byte("fake-installer-content")
	req := httptest.NewRequest(http.MethodPut,
		signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64", content, testInstallerVersion, "linux", "amd64"),
		bytes.NewReader(content))
	req = withTenant(req, testRootTenantID)
	req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleUploadInstallerArtifact(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	data, ok := resp.Data.(map[string]interface{})
	require.True(t, ok, "expected object in Data")
	assert.Equal(t, "linux", data["platform"])
	assert.Equal(t, "amd64", data["arch"])
	assert.NotEmpty(t, data["checksum"], "checksum must be populated by the provider")
	size, _ := data["size"].(float64)
	assert.Greater(t, size, float64(0), "size must be non-zero")
}

// TestHandleUploadInstallerArtifact_InvalidPlatform verifies that an unknown platform returns 400.
func TestHandleUploadInstallerArtifact_InvalidPlatform(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/installer/artifacts/solaris/amd64",
		bytes.NewBufferString("content"))
	req = withTenant(req, "test-tenant")
	req = withVars(req, map[string]string{"platform": "solaris", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleUploadInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleUploadInstallerArtifact_InvalidArch verifies that an unknown arch returns 400.
func TestHandleUploadInstallerArtifact_InvalidArch(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/installer/artifacts/linux/mips",
		bytes.NewBufferString("content"))
	req = withTenant(req, "test-tenant")
	req = withVars(req, map[string]string{"platform": "linux", "arch": "mips"})
	rec := httptest.NewRecorder()

	server.handleUploadInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleUploadInstallerArtifact_NoTenantScope verifies that a request reaching the handler with neither a tenant nor a
// root scope is refused with 403, never 401: unauthenticated requests are rejected
// by the auth middleware first, and the web console reads a 401 from an
// authenticated session as an expired login (Issue #4634).
func TestHandleUploadInstallerArtifact_NoTenantScope(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/installer/artifacts/linux/amd64",
		bytes.NewBufferString("content"))
	req = req.WithContext(withActor(req.Context(), &Principal{ID: "test-operator", Assurance: session.AssuranceBasic}))
	req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleUploadInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "TENANT_SCOPE_REQUIRED")
}

// TestHandleUploadInstallerArtifact_RootTenantOnly: the public download serves the root
// tenant's artifacts only, so an upload for any other tenant is refused before the
// handler reads its body, audited as a failure and stored nowhere. So is every upload
// while no root tenant resolves. The same signed upload for the root tenant is accepted
// and the public download serves it.
func TestHandleUploadInstallerArtifact_RootTenantOnly(t *testing.T) {
	t.Parallel()
	content := []byte("signed-installer-bytes")
	const path = "/api/v1/installer/artifacts/linux/amd64"
	setup := func(t *testing.T) (*Server, blob.BlobStore) {
		t.Helper()
		server, store := setupTestServerWithBlobStore(t)
		prepareSelectedTenantServer(t, server)
		auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
		require.NoError(t, err)
		t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
		server.auditManager = auditMgr
		return server, store
	}
	// upload returns the response and the number of body bytes the handler left unread.
	upload := func(t *testing.T, server *Server, target, callerTenant string) (*httptest.ResponseRecorder, int) {
		t.Helper()
		caller := certificateRootPrincipal()
		if callerTenant != "" {
			caller = &Principal{ID: "tenant-operator", TenantID: callerTenant, Assurance: session.AssuranceBasic}
		}
		body := bytes.NewReader(content)
		req := installerRequestAs(t, http.MethodPut,
			signedInstallerPath(t, target, content, testInstallerVersion, "linux", "amd64"), caller, nil, "linux", "amd64")
		req.Body = io.NopCloser(body)
		rec := httptest.NewRecorder()
		server.handleUploadInstallerArtifact(rec, req)
		return rec, body.Len()
	}

	for _, tc := range []struct{ name, target, callerTenant string }{
		{"account of a child tenant", path, "msp-sel"},
		{"root scope selects a child tenant", path + "?tenant=msp-sel", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, store := setup(t)

			rec, unread := upload(t, server, tc.target, tc.callerTenant)
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			var resp ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
			require.NotNil(t, resp.Error)
			assert.Equal(t, "INSTALLER_UPLOAD_ROOT_ONLY", resp.Error.Code)
			assert.Contains(t, resp.Error.Message, "root tenant")
			assert.Equal(t, len(content), unread, "the body must not be read")

			for _, tenantID := range []string{"msp-sel", testRootTenantID} {
				blobs, err := store.ListBlobs(context.Background(), blob.BlobKey{TenantID: tenantID})
				require.NoError(t, err)
				assert.Empty(t, blobs, "nothing may be stored under %s", tenantID)
			}
			entries := auditEntriesByAction(t, server, "installer.artifact.uploaded")
			require.Len(t, entries, 1)
			assert.Equal(t, business.AuditResultFailure, entries[0].Result)
			assert.Equal(t, "msp-sel", entries[0].TenantID)
		})
	}

	t.Run("no root tenant resolves", func(t *testing.T) {
		server, store := setup(t)
		server.tenantManager = nil // rootTenantID resolves "" without a tenant manager

		rec, unread := upload(t, server, path, testRootTenantID)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "ROOT_TENANT_UNAVAILABLE")
		assert.Equal(t, len(content), unread, "the body must not be read")
		blobs, err := store.ListBlobs(context.Background(), blob.BlobKey{TenantID: testRootTenantID})
		require.NoError(t, err)
		assert.Empty(t, blobs, "nothing may be stored")
		entries := auditEntriesByAction(t, server, "installer.artifact.uploaded")
		require.Len(t, entries, 1)
		assert.Equal(t, business.AuditResultFailure, entries[0].Result)
	})

	for _, tc := range []struct{ name, target, callerTenant string }{
		{"account of the root tenant", path, testRootTenantID},
		{"root scope", path, ""},
		{"root scope selects the root tenant", path + "?tenant=" + testRootTenantID, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := setup(t)

			rec, _ := upload(t, server, tc.target, tc.callerTenant)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			entries := auditEntriesByAction(t, server, "installer.artifact.uploaded")
			require.Len(t, entries, 1)
			assert.Equal(t, business.AuditResultSuccess, entries[0].Result)

			dl := downloadInstaller(server, "linux", "amd64")
			require.Equal(t, http.StatusOK, dl.Code, dl.Body.String())
			assert.Equal(t, content, extractTarGz(t, dl.Body.Bytes())["installer/linux-amd64/cfgms-steward-amd64"])
		})
	}
}

// --- List ---

// TestHandleListInstallerArtifacts_Empty verifies the list endpoint returns an empty array
// when no artifacts have been uploaded.
func TestHandleListInstallerArtifacts_Empty(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts", nil)
	req = withTenant(req, "test-tenant")
	rec := httptest.NewRecorder()

	server.handleListInstallerArtifacts(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	items, ok := resp.Data.([]interface{})
	require.True(t, ok, "expected array in Data")
	assert.Empty(t, items)
}

// TestHandleListInstallerArtifacts_NoTenantScope verifies that a request reaching the handler with neither a tenant nor a
// root scope is refused with 403, never 401: unauthenticated requests are rejected
// by the auth middleware first, and the web console reads a 401 from an
// authenticated session as an expired login (Issue #4634).
func TestHandleListInstallerArtifacts_NoTenantScope(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts", nil)
	rec := httptest.NewRecorder()

	server.handleListInstallerArtifacts(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// --- Get single ---

// TestHandleGetInstallerArtifact_NotFound verifies the single-artifact endpoint returns 404
// when the artifact does not exist.
func TestHandleGetInstallerArtifact_NotFound(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts/windows/amd64", nil)
	req = withTenant(req, "test-tenant")
	req = withVars(req, map[string]string{"platform": "windows", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleGetInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)
}

// TestHandleGetInstallerArtifact_InvalidPlatform verifies that an unknown platform returns 400.
func TestHandleGetInstallerArtifact_InvalidPlatform(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts/bsd/amd64", nil)
	req = withTenant(req, "test-tenant")
	req = withVars(req, map[string]string{"platform": "bsd", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleGetInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleGetInstallerArtifact_InvalidArch verifies that an unknown arch returns 400.
func TestHandleGetInstallerArtifact_InvalidArch(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts/linux/mips", nil)
	req = withTenant(req, "test-tenant")
	req = withVars(req, map[string]string{"platform": "linux", "arch": "mips"})
	rec := httptest.NewRecorder()

	server.handleGetInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleGetInstallerArtifact_NoTenantScope verifies that a request reaching the handler with neither a tenant nor a
// root scope is refused with 403, never 401: unauthenticated requests are rejected
// by the auth middleware first, and the web console reads a 401 from an
// authenticated session as an expired login (Issue #4634).
func TestHandleGetInstallerArtifact_NoTenantScope(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts/linux/amd64", nil)
	req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleGetInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// --- Delete ---

// TestHandleDeleteInstallerArtifact_InvalidPlatform verifies that an unknown platform returns 400.
func TestHandleDeleteInstallerArtifact_InvalidPlatform(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/installer/artifacts/bsd/amd64", nil)
	req = withTenant(req, "test-tenant")
	req = withVars(req, map[string]string{"platform": "bsd", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleDeleteInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleDeleteInstallerArtifact_InvalidArch verifies that an unknown arch returns 400.
func TestHandleDeleteInstallerArtifact_InvalidArch(t *testing.T) {
	t.Parallel()
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/installer/artifacts/linux/mips", nil)
	req = withTenant(req, "test-tenant")
	req = withVars(req, map[string]string{"platform": "linux", "arch": "mips"})
	rec := httptest.NewRecorder()

	server.handleDeleteInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleDeleteInstallerArtifact_NoTenantScope verifies that a request reaching the handler with neither a tenant nor a
// root scope is refused with 403, never 401: unauthenticated requests are rejected
// by the auth middleware first, and the web console reads a 401 from an
// authenticated session as an expired login (Issue #4634).
func TestHandleDeleteInstallerArtifact_NoTenantScope(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/installer/artifacts/linux/amd64", nil)
	req = req.WithContext(withActor(req.Context(), &Principal{ID: "test-operator", Assurance: session.AssuranceBasic}))
	req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleDeleteInstallerArtifact(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code)
}

// --- Round-trip ---

// TestInstallerArtifactRoundTrip is the REQUIRED round-trip test: upload → list → delete.
// Uses a real filesystem BlobStore to verify the full lifecycle with durable storage.
func TestInstallerArtifactRoundTrip(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	const tenantID = testRootTenantID
	const platform = "darwin"
	const arch = "arm64"
	artifactContent := []byte("fake-darwin-arm64-installer-binary")

	// Upload
	uploadReq := httptest.NewRequest(http.MethodPut,
		signedInstallerPath(t, "/api/v1/installer/artifacts/"+platform+"/"+arch, artifactContent, testInstallerVersion, platform, arch),
		bytes.NewBuffer(artifactContent))
	uploadReq = withTenant(uploadReq, tenantID)
	uploadReq = withVars(uploadReq, map[string]string{"platform": platform, "arch": arch})
	uploadRec := httptest.NewRecorder()

	server.handleUploadInstallerArtifact(uploadRec, uploadReq)
	require.Equal(t, http.StatusOK, uploadRec.Code, "upload should succeed")

	var uploadResp APIResponse
	require.NoError(t, json.Unmarshal(uploadRec.Body.Bytes(), &uploadResp))
	uploadData, ok := uploadResp.Data.(map[string]interface{})
	require.True(t, ok, "upload response should be an object")
	assert.Equal(t, platform, uploadData["platform"])
	assert.Equal(t, arch, uploadData["arch"])
	uploadChecksum, _ := uploadData["checksum"].(string)
	require.NotEmpty(t, uploadChecksum, "checksum must be populated")

	// List
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts", nil)
	listReq = withTenant(listReq, tenantID)
	listRec := httptest.NewRecorder()

	server.handleListInstallerArtifacts(listRec, listReq)
	require.Equal(t, http.StatusOK, listRec.Code, "list should succeed")

	var listResp APIResponse
	require.NoError(t, json.Unmarshal(listRec.Body.Bytes(), &listResp))
	items, ok := listResp.Data.([]interface{})
	require.True(t, ok, "list response should be an array")
	require.Len(t, items, 1, "expected exactly one artifact after upload")

	item, ok := items[0].(map[string]interface{})
	require.True(t, ok, "expected list element to be an object")
	assert.Equal(t, platform, item["platform"])
	assert.Equal(t, arch, item["arch"])
	assert.Equal(t, uploadChecksum, item["checksum"])

	// Get single
	getReq := httptest.NewRequest(http.MethodGet,
		"/api/v1/installer/artifacts/"+platform+"/"+arch, nil)
	getReq = withTenant(getReq, tenantID)
	getReq = withVars(getReq, map[string]string{"platform": platform, "arch": arch})
	getRec := httptest.NewRecorder()

	server.handleGetInstallerArtifact(getRec, getReq)
	require.Equal(t, http.StatusOK, getRec.Code, "get single should succeed")

	var getResp APIResponse
	require.NoError(t, json.Unmarshal(getRec.Body.Bytes(), &getResp))
	getItem, ok := getResp.Data.(map[string]interface{})
	require.True(t, ok, "get single response should be an object")
	assert.Equal(t, platform, getItem["platform"])
	assert.Equal(t, arch, getItem["arch"])
	assert.Equal(t, uploadChecksum, getItem["checksum"])

	// Delete
	delReq := httptest.NewRequest(http.MethodDelete,
		"/api/v1/installer/artifacts/"+platform+"/"+arch, nil)
	delReq = withTenant(delReq, tenantID)
	delReq = withVars(delReq, map[string]string{"platform": platform, "arch": arch})
	delRec := httptest.NewRecorder()

	server.handleDeleteInstallerArtifact(delRec, delReq)
	require.Equal(t, http.StatusNoContent, delRec.Code, "delete should return 204")

	// Verify list is empty after delete
	listAfterReq := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts", nil)
	listAfterReq = withTenant(listAfterReq, tenantID)
	listAfterRec := httptest.NewRecorder()

	server.handleListInstallerArtifacts(listAfterRec, listAfterReq)
	require.Equal(t, http.StatusOK, listAfterRec.Code)

	var listAfterResp APIResponse
	require.NoError(t, json.Unmarshal(listAfterRec.Body.Bytes(), &listAfterResp))
	afterItems, ok := listAfterResp.Data.([]interface{})
	require.True(t, ok)
	assert.Empty(t, afterItems, "list should be empty after delete")

	// Get after delete should return 404
	getAfterReq := httptest.NewRequest(http.MethodGet,
		"/api/v1/installer/artifacts/"+platform+"/"+arch, nil)
	getAfterReq = withTenant(getAfterReq, tenantID)
	getAfterReq = withVars(getAfterReq, map[string]string{"platform": platform, "arch": arch})
	getAfterRec := httptest.NewRecorder()

	server.handleGetInstallerArtifact(getAfterRec, getAfterReq)
	assert.Equal(t, http.StatusNotFound, getAfterRec.Code, "get after delete should return 404")
}

// TestInstallerArtifactTenantIsolation verifies that tenants cannot see each other's artifacts.
func TestInstallerArtifactTenantIsolation(t *testing.T) {
	server, store := setupTestServerWithBlobStore(t)
	putInstaller(t, store, "tenant-a", "linux-amd64", []byte("tenant-a-content"))

	// List as tenant-b — should see nothing
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts", nil)
	listReq = withTenant(listReq, "tenant-b")
	listRec := httptest.NewRecorder()
	server.handleListInstallerArtifacts(listRec, listReq)
	require.Equal(t, http.StatusOK, listRec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(listRec.Body.Bytes(), &resp))
	items, ok := resp.Data.([]interface{})
	require.True(t, ok, "expected array in Data")
	assert.Empty(t, items, "tenant-b must not see tenant-a's artifacts")
}

// TestInstallerArtifactRouterPermissions verifies that the installer routes enforce permissions
// via the full router + auth middleware.
func TestInstallerArtifactRouterPermissions(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	// Generate a key with installer:upload permission.
	uploadKey := NewEphemeralTestKey(t, server, []string{"installer:upload"}, testRootTenantID, 5*time.Minute)

	content := []byte("test content")
	req := httptest.NewRequest(http.MethodPut,
		signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64", content, testInstallerVersion, "linux", "amd64"),
		bytes.NewReader(content))
	req.Header.Set("X-API-Key", uploadKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code,
		"installer:upload key should be allowed to PUT an artifact")

	childKey := NewEphemeralTestKey(t, server, []string{"installer:upload"}, "test-tenant", 5*time.Minute)
	childReq := httptest.NewRequest(http.MethodPut, req.URL.String(), bytes.NewReader(content))
	childReq.Header.Set("X-API-Key", childKey)
	childRec := httptest.NewRecorder()
	server.router.ServeHTTP(childRec, childReq)
	require.Equal(t, http.StatusForbidden, childRec.Code, childRec.Body.String())
	assert.Contains(t, childRec.Body.String(), "INSTALLER_UPLOAD_ROOT_ONLY")
}

// TestInstallerArtifactRouterForbiddenWithoutPermission verifies that a key without
// installer:upload cannot upload an artifact.
func TestInstallerArtifactRouterForbiddenWithoutPermission(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	// Generate a key with read-only permission — no installer:upload.
	readKey := NewEphemeralTestKey(t, server, []string{"installer:read"}, testRootTenantID, 5*time.Minute)

	body := bytes.NewBufferString("test content")
	req := httptest.NewRequest(http.MethodPut, "/api/v1/installer/artifacts/linux/amd64", body)
	req.Header.Set("X-API-Key", readKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"installer:read key must not be allowed to PUT an artifact")
	assert.Contains(t, rec.Body.String(), "INSUFFICIENT_PERMISSIONS")
}

// TestInstallerArtifactRouterDeletePermission verifies that DELETE enforces installer:delete
// via the full router + auth middleware stack.
func TestInstallerArtifactRouterDeletePermission(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	// A key with only installer:read must not be allowed to DELETE.
	readKey := NewEphemeralTestKey(t, server, []string{"installer:read"}, "test-tenant", 5*time.Minute)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/installer/artifacts/linux/amd64", nil)
	req.Header.Set("X-API-Key", readKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code,
		"installer:read key must not be allowed to DELETE an artifact")

	// A key with installer:delete must be allowed to DELETE (returns 204 — artifact absent is fine).
	deleteKey := NewEphemeralTestKey(t, server, []string{"installer:delete"}, "test-tenant", 5*time.Minute)
	req2 := httptest.NewRequest(http.MethodDelete, "/api/v1/installer/artifacts/linux/amd64", nil)
	req2.Header.Set("X-API-Key", deleteKey)
	rec2 := httptest.NewRecorder()
	server.router.ServeHTTP(rec2, req2)
	assert.Equal(t, http.StatusNoContent, rec2.Code,
		"installer:delete key must be allowed to DELETE an artifact")
}

// --- Download ---

// extractTarGz parses a tar.gz byte slice and returns a map of path → content.
func extractTarGz(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	gzr, err := gzip.NewReader(bytes.NewReader(data))
	require.NoError(t, err, "response must be valid gzip")
	defer func() {
		if cerr := gzr.Close(); cerr != nil {
			t.Logf("failed to close gzip reader: %v", cerr)
		}
	}()
	tr := tar.NewReader(gzr)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err, "tar read error")
		content, err := io.ReadAll(tr)
		require.NoError(t, err, "tar entry read error")
		files[header.Name] = content
	}
	return files
}

// setupTestCertManager creates a cert.Manager backed by a self-signed CA for tests.
// It also writes an init marker with the computed CA fingerprint to caPath.
func setupTestCertManager(t *testing.T, caPath string) (*cert.Manager, string) {
	t.Helper()
	certMgr := newSharedTestCertManager(t)

	caCertPEM, err := certMgr.GetCACertificate()
	require.NoError(t, err)

	block, _ := pem.Decode(caCertPEM)
	require.NotNil(t, block, "CA cert PEM must be decodable")
	caCert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	hash := sha256.Sum256(caCert.Raw)
	fingerprint := fmt.Sprintf("%x", hash)

	marker := &initialization.InitMarker{
		Version:           1,
		InitializedAt:     time.Now().UTC(),
		ControllerVersion: "test",
		StorageProvider:   "test",
		CAFingerprint:     fingerprint,
	}
	require.NoError(t, initialization.WriteInitMarker(caPath, marker))

	return certMgr, fingerprint
}

// TestHandleDownloadInstallPackage_WithCA is the [REQUIRED TEST]:
// a Server with a filesystem BlobStore containing a dummy artifact and a cert.Manager
// with a self-signed CA; the archive must contain ca.crt and ca.fingerprint with
// correct content.
func TestHandleDownloadInstallPackage_WithCA(t *testing.T) {
	server, store := setupTestServerWithBlobStore(t)

	// Wire a self-signed cert manager and write an init marker.
	caPath := t.TempDir()
	certMgr, expectedFingerprint := setupTestCertManager(t, caPath)
	server.certManager = certMgr
	server.cfg.Certificate = &config.CertificateConfig{CAPath: caPath}

	// Get the CA cert PEM to verify the archive content later.
	expectedCACertPEM, err := certMgr.GetCACertificate()
	require.NoError(t, err)

	// Upload a dummy artifact under the root tenant.
	artifactContent := []byte("fake-linux-amd64-installer-binary")
	require.NoError(t, store.PutBlob(
		context.Background(),
		blob.BlobKey{TenantID: testRootTenantID, Namespace: "installers", Name: "linux-amd64"},
		bytes.NewReader(artifactContent),
		signedInstallerMeta(t, artifactContent, testInstallerVersion, "linux", "amd64"),
	))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/linux/amd64", nil)
	req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleDownloadInstallPackage(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/gzip", rec.Header().Get("Content-Type"))
	assert.Contains(t, rec.Header().Get("Content-Disposition"), "cfgms-steward-linux-amd64.tar.gz")

	files := extractTarGz(t, rec.Body.Bytes())

	// Installer artifact must be present with the correct content.
	require.Contains(t, files, "installer/linux-amd64/cfgms-steward-amd64", "artifact must be in archive")
	assert.Equal(t, artifactContent, files["installer/linux-amd64/cfgms-steward-amd64"])

	// CA files must be present and correct (private CA).
	require.Contains(t, files, "installer/ca.crt", "ca.crt must be in archive for private CA")
	assert.Equal(t, expectedCACertPEM, files["installer/ca.crt"])

	require.Contains(t, files, "installer/ca.fingerprint", "ca.fingerprint must be in archive for private CA")
	assert.Equal(t, expectedFingerprint, string(files["installer/ca.fingerprint"]))

	// README must be present.
	assert.Contains(t, files, "installer/README.txt")
}

// TestHandleDownloadInstallPackage_WithoutCA is the [REQUIRED TEST]:
// same setup but certManager is nil so caIsPrivate() returns false; ca.crt must be absent.
func TestHandleDownloadInstallPackage_WithoutCA(t *testing.T) {
	server, store := setupTestServerWithBlobStore(t)
	// certManager remains nil → caIsPrivate() returns false, no CA bundle included.

	artifactContent := []byte("fake-windows-amd64-installer-binary")
	require.NoError(t, store.PutBlob(
		context.Background(),
		blob.BlobKey{TenantID: testRootTenantID, Namespace: "installers", Name: "windows-amd64"},
		bytes.NewReader(artifactContent),
		signedInstallerMeta(t, artifactContent, testInstallerVersion, "windows", "amd64"),
	))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/windows/amd64", nil)
	req = withVars(req, map[string]string{"platform": "windows", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleDownloadInstallPackage(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/gzip", rec.Header().Get("Content-Type"))

	files := extractTarGz(t, rec.Body.Bytes())

	// Installer artifact must be present (Windows uses .exe extension).
	require.Contains(t, files, "installer/windows-amd64/cfgms-steward-amd64.exe", "artifact must be in archive")
	assert.Equal(t, artifactContent, files["installer/windows-amd64/cfgms-steward-amd64.exe"])

	// CA files must NOT be present (public/nil CA).
	assert.NotContains(t, files, "installer/ca.crt", "ca.crt must not be in archive when CA is not private")
	assert.NotContains(t, files, "installer/ca.fingerprint", "ca.fingerprint must not be in archive when CA is not private")

	// README must still be present.
	assert.Contains(t, files, "installer/README.txt")
}

// TestInstallPackageReadme_NamesWhatInstallNeeds downloads the package for each platform
// and checks that its README names what the package lacks and what an install needs.
func TestInstallPackageReadme_NamesWhatInstallNeeds(t *testing.T) {
	t.Parallel()
	download := func(t *testing.T, platform string, withCA bool) map[string][]byte {
		t.Helper()
		server, store := setupTestServerWithBlobStore(t)
		if withCA {
			caPath := t.TempDir()
			server.certManager, _ = setupTestCertManager(t, caPath)
			server.cfg.Certificate = &config.CertificateConfig{CAPath: caPath}
		}
		artifact := []byte("steward-binary-" + platform)
		require.NoError(t, store.PutBlob(
			context.Background(),
			blob.BlobKey{TenantID: testRootTenantID, Namespace: "installers", Name: platform + "-amd64"},
			bytes.NewReader(artifact),
			signedInstallerMeta(t, artifact, testInstallerVersion, platform, "amd64"),
		))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/"+platform+"/amd64", nil)
		req = withVars(req, map[string]string{"platform": platform, "arch": "amd64"})
		rec := httptest.NewRecorder()
		server.handleDownloadInstallPackage(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		return extractTarGz(t, rec.Body.Bytes())
	}

	// parts splits the README into what the package holds, what it lacks and the steps.
	parts := func(t *testing.T, readme string) (holds, lacks, steps string) {
		t.Helper()
		holds, rest, found := strings.Cut(readme, "This package does not hold:")
		require.True(t, found, "README must say what the package does not hold")
		lacks, steps, found = strings.Cut(rest, "To install:")
		require.True(t, found, "README must give the install steps")
		return holds, lacks, steps
	}

	for platform, want := range map[string]struct{ launcher, binary, ca, guard, fingerprint string }{
		"linux":   {"cfgms-steward-launcher", "sudo ./cfgms-steward-amd64 install", "--controller-ca ../ca.crt", "FP=$(grep . ../ca.fingerprint) && ", `--fingerprint "$FP"`},
		"darwin":  {"cfgms-steward-launcher", "sudo ./cfgms-steward-amd64 install", "--controller-ca ../ca.crt", "FP=$(grep . ../ca.fingerprint) && ", `--fingerprint "$FP"`},
		"windows": {"cfgms-steward-launcher.exe", `.\cfgms-steward-amd64.exe install`, `--controller-ca ..\ca.crt`, "$fp = Get-Content ..\\ca.fingerprint\n   if ($fp) {\n     ", `--fingerprint "$fp"`},
	} {
		t.Run(platform, func(t *testing.T) {
			files := download(t, platform, true)
			holds, lacks, steps := parts(t, string(files["installer/README.txt"]))

			assert.Contains(t, lacks, "the launcher, "+want.launcher+".")
			assert.NotContains(t, holds, "launcher")
			for name := range files {
				assert.NotContains(t, name, "launcher", "the README says that the package has no launcher")
			}
			assert.Contains(t, steps, "Put "+want.launcher+" into")
			assert.Contains(t, steps, "beside")
			assert.Contains(t, steps, want.binary)
			assert.Contains(t, steps, want.ca)
			assert.Contains(t, steps, want.guard+want.binary, "an empty ca.fingerprint must stop the install")
			assert.Contains(t, steps, want.fingerprint)
			for _, flag := range []string{"--regtoken-file", "--controller-url", "--controller-ca", "--fingerprint"} {
				assert.Contains(t, steps, flag)
			}
			assert.Equal(t, platform == "linux", strings.Contains(steps, "useradd"),
				"only the Linux install needs the cfgms OS user")
			assert.Equal(t, platform != "windows", strings.Contains(steps, "chmod +x"),
				"package files have mode 0644, so Linux and macOS need chmod")

			require.Contains(t, files, "installer/ca.crt")
			assert.Contains(t, holds, "ca.crt")
			assert.NotContains(t, lacks, "ca.crt")
		})
	}

	t.Run("package without CA files", func(t *testing.T) {
		files := download(t, "linux", false)
		require.NotContains(t, files, "installer/ca.crt")
		holds, lacks, _ := parts(t, string(files["installer/README.txt"]))
		assert.NotContains(t, holds, "ca.crt", "the package has no CA certificate")
		assert.Contains(t, lacks, "ca.crt")
	})
}

func TestHandleDownloadInstallPackage_CacheValidatorsAndRanges(t *testing.T) {
	server, store := setupTestServerWithBlobStore(t)
	require.NoError(t, store.PutBlob(
		context.Background(),
		blob.BlobKey{TenantID: testRootTenantID, Namespace: "installers", Name: "linux-amd64"},
		bytes.NewReader([]byte("range-test-installer-binary")),
		signedInstallerMeta(t, []byte("range-test-installer-binary"), testInstallerVersion, "linux", "amd64"),
	))

	request := func(rangeHeader, etag string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/linux/amd64", nil)
		req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		rec := httptest.NewRecorder()
		server.handleDownloadInstallPackage(rec, req)
		return rec
	}

	full := request("", "")
	require.Equal(t, http.StatusOK, full.Code)
	require.Greater(t, full.Body.Len(), 10)
	assert.Equal(t, "bytes", full.Header().Get("Accept-Ranges"))
	assert.Equal(t, "public, max-age=300, must-revalidate", full.Header().Get("Cache-Control"))
	etag := full.Header().Get("ETag")
	require.NotEmpty(t, etag)

	partial := request("bytes=0-9", "")
	require.Equal(t, http.StatusPartialContent, partial.Code)
	assert.Equal(t, full.Body.Bytes()[:10], partial.Body.Bytes())

	notModified := request("", etag)
	assert.Equal(t, http.StatusNotModified, notModified.Code)
	assert.Zero(t, notModified.Body.Len())

	multiple := request("bytes=0-1,8-9", "")
	assert.Equal(t, http.StatusRequestedRangeNotSatisfiable, multiple.Code)

	server.publicDownloadCache.invalidate(installerDownloadCacheKey("linux", "amd64"))
	rebuilt := request("", "")
	require.Equal(t, http.StatusOK, rebuilt.Code)
	assert.Equal(t, full.Body.Bytes(), rebuilt.Body.Bytes(), "generated package must be deterministic")
	assert.Equal(t, etag, rebuilt.Header().Get("ETag"))
}

// TestHandleDownloadInstallPackage_NotFound verifies that a missing artifact returns
// 404 with the writeErrorResponse JSON shape (not a raw http.Error string).
func TestHandleDownloadInstallPackage_NotFound(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/linux/amd64", nil)
	req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleDownloadInstallPackage(rec, req)

	assert.Equal(t, http.StatusNotFound, rec.Code)

	// Response must be JSON-shaped (writeErrorResponse), not a raw string.
	var errResp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp), "404 must use JSON error shape")
	require.NotNil(t, errResp.Error)
	assert.Equal(t, "ARTIFACT_NOT_FOUND", errResp.Error.Code)
}

// TestHandleDownloadInstallPackage_InvalidPlatform verifies that an unknown platform
// returns 400 with the JSON error shape.
func TestHandleDownloadInstallPackage_InvalidPlatform(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/solaris/amd64", nil)
	req = withVars(req, map[string]string{"platform": "solaris", "arch": "amd64"})
	rec := httptest.NewRecorder()

	server.handleDownloadInstallPackage(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, "INVALID_PLATFORM", errResp.Error.Code)
}

// TestHandleDownloadInstallPackage_InvalidArch verifies that an unknown arch
// returns 400 with the JSON error shape.
func TestHandleDownloadInstallPackage_InvalidArch(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/linux/mips", nil)
	req = withVars(req, map[string]string{"platform": "linux", "arch": "mips"})
	rec := httptest.NewRecorder()

	server.handleDownloadInstallPackage(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
	var errResp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, "INVALID_ARCH", errResp.Error.Code)
}

// --- Any-node service (Issue #3761) ---

// TestInstallerHandlers_SucceedOnNonAuthoritativeNode is the [REQUIRED TEST] for this
// file (Issue #3761, ADR-031 Decision 1): handleUploadInstallerArtifact and
// handleDeleteInstallerArtifact used to return 503 and leave s.blobStore untouched
// when the serving node held no lease-backed leadership. Any-node service means every
// cluster node accepts both writes — the shared blob store is the serialization point,
// not leadership — so against a real, deliberately non-authoritative *ha.Manager
// (ClusterMode, no lease ever acquired) the upload must land in the store and the
// delete must remove what is there.
func TestInstallerHandlers_SucceedOnNonAuthoritativeNode(t *testing.T) {
	newNonAuthoritativeServer := func(t *testing.T) (*Server, blob.BlobStore) {
		t.Helper()
		server, store := setupTestServerWithBlobStore(t)
		server.haManager = newNonAuthoritativeHAManager(t)
		return server, store
	}

	t.Run("upload succeeds and writes to blobStore", func(t *testing.T) {
		server, store := newNonAuthoritativeServer(t)

		content := []byte("fake-installer-content")
		req := httptest.NewRequest(http.MethodPut,
			signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64", content, testInstallerVersion, "linux", "amd64"),
			bytes.NewReader(content))
		req = withTenant(req, testRootTenantID)
		req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
		rec := httptest.NewRecorder()

		server.handleUploadInstallerArtifact(rec, req)

		require.Equal(t, http.StatusOK, rec.Code,
			"upload must succeed regardless of leadership: %s", rec.Body.String())

		blobs, err := store.ListBlobs(context.Background(), blob.BlobKey{
			TenantID:  testRootTenantID,
			Namespace: "installers",
		})
		require.NoError(t, err)
		assert.Len(t, blobs, 1, "the uploaded artifact must land in the blob store")
	})

	t.Run("delete succeeds and removes the artifact", func(t *testing.T) {
		server, store := newNonAuthoritativeServer(t)

		// Pre-store an artifact so the delete has something real to remove.
		require.NoError(t, store.PutBlob(
			context.Background(),
			blob.BlobKey{TenantID: "test-tenant", Namespace: "installers", Name: "linux-amd64"},
			bytes.NewBufferString("existing-artifact"),
			blob.BlobMeta{ContentType: "application/octet-stream"},
		))

		req := httptest.NewRequest(http.MethodDelete, "/api/v1/installer/artifacts/linux/amd64", nil)
		req = withTenant(req, "test-tenant")
		req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
		rec := httptest.NewRecorder()

		server.handleDeleteInstallerArtifact(rec, req)

		require.Equal(t, http.StatusNoContent, rec.Code)

		blobs, err := store.ListBlobs(context.Background(), blob.BlobKey{
			TenantID:  "test-tenant",
			Namespace: "installers",
		})
		require.NoError(t, err)
		assert.Empty(t, blobs, "the artifact must actually be deleted on a non-authoritative node")
	})
}

// TestInstallerHandlers_SucceedOnAuthoritativeNode is the mirror case: a real,
// deliberately authoritative *ha.Manager (SingleServerMode) must also reach the
// existing upload/delete logic unchanged — removing the gate must not have broken
// the leader path either.
func TestInstallerHandlers_SucceedOnAuthoritativeNode(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)
	server.haManager = newAuthoritativeHAManager(t)

	content := []byte("content")
	uploadReq := httptest.NewRequest(http.MethodPut,
		signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64", content, testInstallerVersion, "linux", "amd64"),
		bytes.NewReader(content))
	uploadReq = withTenant(uploadReq, testRootTenantID)
	uploadReq = withVars(uploadReq, map[string]string{"platform": "linux", "arch": "amd64"})
	uploadRec := httptest.NewRecorder()

	server.handleUploadInstallerArtifact(uploadRec, uploadReq)
	require.Equal(t, http.StatusOK, uploadRec.Code, uploadRec.Body.String())

	deleteReq := httptest.NewRequest(http.MethodDelete, "/api/v1/installer/artifacts/linux/amd64", nil)
	deleteReq = withTenant(deleteReq, testRootTenantID)
	deleteReq = withVars(deleteReq, map[string]string{"platform": "linux", "arch": "amd64"})
	deleteRec := httptest.NewRecorder()

	server.handleDeleteInstallerArtifact(deleteRec, deleteReq)
	assert.Equal(t, http.StatusNoContent, deleteRec.Code)
}

// TestHandleDownloadInstallPackage_RouterNoAuth verifies that the download route is
// accessible without an API key (no auth required).
func TestHandleDownloadInstallPackage_RouterNoAuth(t *testing.T) {
	server, store := setupTestServerWithBlobStore(t)

	require.NoError(t, store.PutBlob(
		context.Background(),
		blob.BlobKey{TenantID: testRootTenantID, Namespace: "installers", Name: "linux-amd64"},
		bytes.NewReader([]byte("dummy")),
		signedInstallerMeta(t, []byte("dummy"), testInstallerVersion, "linux", "amd64"),
	))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/linux/amd64", nil)
	// Deliberately no X-API-Key header.
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	// Must succeed — the download route is public.
	assert.Equal(t, http.StatusOK, rec.Code, "download endpoint must be accessible without auth")
	assert.Equal(t, "application/gzip", rec.Header().Get("Content-Type"))
}

// serverWithRootTenant returns a blob-backed test server whose root tenant — the
// single parentless tenant — is rootID instead of the conventional "root".
func serverWithRootTenant(t *testing.T, rootID string) (*Server, blob.BlobStore) {
	t.Helper()
	server, store := setupTestServerWithBlobStore(t)
	ctx := context.Background()
	// The manager refuses to delete the root tenant, so swap it in the store
	// behind the manager.
	v, ok := testTenantStores.Load(server.tenantManager)
	require.True(t, ok, "server was not built by a setupTestServer variant")
	ts := v.(tenant.Store)
	require.NoError(t, ts.DeleteTenant(ctx, testRootTenantID))
	now := time.Now()
	require.NoError(t, ts.CreateTenant(ctx, &business.TenantData{
		ID: rootID, Name: rootID, Status: business.TenantStatusActive, CreatedAt: now, UpdatedAt: now}))
	require.Equal(t, rootID, server.rootTenantID(ctx), "precondition: the root tenant resolves by position")
	return server, store
}

func putInstaller(t *testing.T, store blob.BlobStore, tenantID, name string, content []byte) {
	t.Helper()
	platform, arch, _ := strings.Cut(name, "-")
	require.NoError(t, store.PutBlob(context.Background(),
		blob.BlobKey{TenantID: tenantID, Namespace: "installers", Name: name},
		bytes.NewReader(content), signedInstallerMeta(t, content, testInstallerVersion, platform, arch)))
}

func downloadInstaller(server *Server, platform, arch string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/installer/download/"+platform+"/"+arch, nil)
	req = withVars(req, map[string]string{"platform": platform, "arch": arch})
	rec := httptest.NewRecorder()
	server.handleDownloadInstallPackage(rec, req)
	return rec
}

// TestHandleDownloadInstallPackage_NoLegacyRootNamespace guards Issue #4673: the
// public download serves only the positional root tenant's artifacts. An artifact
// stored under a different tenant that happens to be named "root" is never served.
func TestHandleDownloadInstallPackage_NoLegacyRootNamespace(t *testing.T) {
	t.Parallel()
	const linuxArtifact = "installer/linux-amd64/cfgms-steward-amd64"

	t.Run("root tenant's own artifact is served", func(t *testing.T) {
		server, store := serverWithRootTenant(t, "acme-root")
		putInstaller(t, store, "acme-root", "linux-amd64", []byte("own"))
		rec := downloadInstaller(server, "linux", "amd64")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []byte("own"), extractTarGz(t, rec.Body.Bytes())[linuxArtifact])
	})

	t.Run("artifact under a tenant named root is not served", func(t *testing.T) {
		server, store := serverWithRootTenant(t, "acme-root")
		putInstaller(t, store, "root", "linux-amd64", []byte("legacy"))
		rec := downloadInstaller(server, "linux", "amd64")
		assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	})

	t.Run("root tenant's own artifact wins over a tenant named root", func(t *testing.T) {
		server, store := serverWithRootTenant(t, "acme-root")
		putInstaller(t, store, "root", "linux-amd64", []byte("legacy"))
		putInstaller(t, store, "acme-root", "linux-amd64", []byte("own"))
		rec := downloadInstaller(server, "linux", "amd64")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []byte("own"), extractTarGz(t, rec.Body.Bytes())[linuxArtifact])
	})
}

// TestInstallerArtifact_UploadAndDeleteAreAudited verifies that an upload followed
// by a delete records two audit entries naming the caller, and that the upload
// entry carries the same checksum the response reports.
func TestInstallerArtifact_UploadAndDeleteAreAudited(t *testing.T) {
	server, _ := setupTestServerWithBlobStore(t)
	auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr

	principal := &Principal{ID: "admin-bob", Name: "bob", Assurance: session.AssuranceBasic}
	prep := func(req *http.Request) *http.Request {
		req = withTenant(req, testRootTenantID)
		req = req.WithContext(context.WithValue(req.Context(), principalContextKey, principal))
		return withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
	}

	up := httptest.NewRecorder()
	server.handleUploadInstallerArtifact(up, prep(httptest.NewRequest(http.MethodPut,
		signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64", []byte("installer-bytes"), testInstallerVersion, "linux", "amd64"),
		bytes.NewBufferString("installer-bytes"))))
	require.Equal(t, http.StatusOK, up.Code)
	var resp APIResponse
	require.NoError(t, json.Unmarshal(up.Body.Bytes(), &resp))
	checksum := resp.Data.(map[string]interface{})["checksum"].(string)
	require.NotEmpty(t, checksum)

	del := httptest.NewRecorder()
	server.handleDeleteInstallerArtifact(del, prep(httptest.NewRequest(http.MethodDelete,
		"/api/v1/installer/artifacts/linux/amd64", nil)))
	require.Equal(t, http.StatusNoContent, del.Code)

	ctx := context.Background()
	require.NoError(t, auditMgr.Flush(ctx))
	uploads, err := auditMgr.QueryEntries(ctx, &business.AuditFilter{Actions: []string{"installer.artifact.uploaded"}})
	require.NoError(t, err)
	require.Len(t, uploads, 1)
	assert.Equal(t, "admin-bob", uploads[0].UserID)
	assert.Equal(t, testRootTenantID, uploads[0].TenantID)
	assert.Equal(t, checksum, uploads[0].Details["checksum"])
	assert.Equal(t, "linux", uploads[0].Details["platform"])
	assert.Equal(t, "amd64", uploads[0].Details["arch"])

	deletes, err := auditMgr.QueryEntries(ctx, &business.AuditFilter{Actions: []string{"installer.artifact.deleted"}})
	require.NoError(t, err)
	require.Len(t, deletes, 1)
	assert.Equal(t, "admin-bob", deletes[0].UserID)
}

// failingReadBlobStore is a real BlobStore whose GetBlob always fails, used to
// prove the upload audit does not depend on the post-store metadata re-read.
type failingReadBlobStore struct {
	blob.BlobStore
}

func (failingReadBlobStore) GetBlob(context.Context, blob.BlobKey) (io.ReadCloser, blob.BlobMeta, error) {
	return nil, blob.BlobMeta{}, errors.New("injected read failure")
}

func TestInstallerArtifact_UploadAuditedWhenMetadataReReadFails(t *testing.T) {
	server, store := setupTestServerWithBlobStore(t)
	server.blobStore = failingReadBlobStore{BlobStore: store}
	auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr

	principal := &Principal{ID: "admin-bob", Name: "bob", Assurance: session.AssuranceBasic}
	payload := []byte("installer-bytes")
	req := withTenant(httptest.NewRequest(http.MethodPut,
		signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64", payload, testInstallerVersion, "linux", "amd64"),
		bytes.NewReader(payload)), testRootTenantID)
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, principal))
	req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})

	rec := httptest.NewRecorder()
	server.handleUploadInstallerArtifact(rec, req)
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	// The artifact is stored despite the failed re-read.
	rc, _, err := store.GetBlob(context.Background(), blob.BlobKey{TenantID: testRootTenantID, Namespace: "installers", Name: "linux-amd64"})
	require.NoError(t, err)
	_ = rc.Close()

	ctx := context.Background()
	require.NoError(t, auditMgr.Flush(ctx))
	uploads, err := auditMgr.QueryEntries(ctx, &business.AuditFilter{Actions: []string{"installer.artifact.uploaded"}})
	require.NoError(t, err)
	require.Len(t, uploads, 1)
	sum := sha256.Sum256(payload)
	assert.Equal(t, "admin-bob", uploads[0].UserID)
	assert.Equal(t, hex.EncodeToString(sum[:]), uploads[0].Details["checksum"])
}

// TestHandleUploadInstallerArtifact_RefusesUnverifiedSignatures proves an installer
// without a valid publisher signature is refused with 400, audited as one failure,
// and never stored.
func TestHandleUploadInstallerArtifact_RefusesUnverifiedSignatures(t *testing.T) {
	t.Parallel()
	content := []byte("installer-bytes")
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	sum := sha256.Sum256(content)
	untrustedMsg, err := trust.InstallerMessage(hex.EncodeToString(sum[:]), testInstallerVersion, "linux", "amd64")
	require.NoError(t, err)
	untrusted := base64.RawURLEncoding.EncodeToString(ed25519.Sign(otherPriv, []byte(untrustedMsg)))

	cases := []struct {
		name string
		sig  string
		code string
	}{
		{"unsigned", "", "SIGNATURE_REQUIRED"},
		{"untrusted key", untrusted, "SIGNATURE_VERIFICATION_FAILED"},
		{"malformed", "***not-base64***", "SIGNATURE_VERIFICATION_FAILED"},
		{"other platform", signInstallerContent(t, content, testInstallerVersion, "windows", "amd64"), "SIGNATURE_VERIFICATION_FAILED"},
		{"other arch", signInstallerContent(t, content, testInstallerVersion, "linux", "arm64"), "SIGNATURE_VERIFICATION_FAILED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, _ := setupTestServerWithBlobStore(t)
			auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
			require.NoError(t, err)
			t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
			server.auditManager = auditMgr

			path := "/api/v1/installer/artifacts/linux/amd64?version=" + testInstallerVersion
			if tc.sig != "" {
				path += "&signature=" + tc.sig
			}
			req := withTenant(httptest.NewRequest(http.MethodPut, path, bytes.NewReader(content)), testRootTenantID)
			req = req.WithContext(context.WithValue(req.Context(), principalContextKey,
				&Principal{ID: "admin-bob", Name: "bob", Assurance: session.AssuranceBasic}))
			req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
			rec := httptest.NewRecorder()
			server.handleUploadInstallerArtifact(rec, req)

			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.code)

			require.NoError(t, auditMgr.Flush(context.Background()))
			entries, err := auditMgr.QueryEntries(context.Background(),
				&business.AuditFilter{Actions: []string{"installer.artifact.uploaded"}})
			require.NoError(t, err)
			require.Len(t, entries, 1)
			assert.Equal(t, business.AuditResultFailure, entries[0].Result)

			getReq := withTenant(httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts/linux/amd64", nil), testRootTenantID)
			getReq = withVars(getReq, map[string]string{"platform": "linux", "arch": "amd64"})
			getRec := httptest.NewRecorder()
			server.handleGetInstallerArtifact(getRec, getReq)
			assert.Equal(t, http.StatusNotFound, getRec.Code, "a refused upload must store nothing")
		})
	}
}

// TestHandleUploadInstallerArtifact_SignedUploadRecordsPublisher proves a correctly
// signed upload is stored, listed with its publisher, and audited as one success
// whose checksum matches the response.
func TestHandleUploadInstallerArtifact_SignedUploadRecordsPublisher(t *testing.T) {
	server, store := setupTestServerWithBlobStore(t)
	auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr

	content := []byte("signed-installer-bytes")
	req := withTenant(httptest.NewRequest(http.MethodPut,
		signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64", content, testInstallerVersion, "linux", "amd64"),
		bytes.NewReader(content)), testRootTenantID)
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey,
		&Principal{ID: "admin-bob", Name: "bob", Assurance: session.AssuranceBasic}))
	req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
	rec := httptest.NewRecorder()
	server.handleUploadInstallerArtifact(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var up struct {
		Data installerUploadResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &up))

	rc, meta, err := store.GetBlob(context.Background(), blob.BlobKey{TenantID: testRootTenantID, Namespace: "installers", Name: "linux-amd64"})
	require.NoError(t, err)
	stored, err := io.ReadAll(rc)
	require.NoError(t, err)
	_ = rc.Close()
	assert.Equal(t, content, stored)
	assert.Equal(t, "cfgms", meta.Labels["publisher"])
	assert.NotEmpty(t, meta.Labels["signature"])
	assert.NotEmpty(t, meta.Labels["signature_digest"])

	listReq := withTenant(httptest.NewRequest(http.MethodGet, "/api/v1/installer/artifacts", nil), testRootTenantID)
	listRec := httptest.NewRecorder()
	server.handleListInstallerArtifacts(listRec, listReq)
	var list struct {
		Data []installerArtifactInfo `json:"data"`
	}
	require.NoError(t, json.Unmarshal(listRec.Body.Bytes(), &list))
	require.Len(t, list.Data, 1)
	assert.Equal(t, "cfgms", list.Data[0].Publisher)

	require.NoError(t, auditMgr.Flush(context.Background()))
	entries, err := auditMgr.QueryEntries(context.Background(),
		&business.AuditFilter{Actions: []string{"installer.artifact.uploaded"}})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, business.AuditResultSuccess, entries[0].Result)
	assert.Equal(t, entries[0].Details["checksum"], up.Data.Checksum)
}

// TestHandleUploadInstallerArtifact_NoActor_Returns401: with no principal, or one with an
// empty ID, an installer upload is refused with 401 before the body is read: no blob is
// stored and nothing is audited. The same signed request from a principal with an ID
// stores the artifact and audits it under that principal.
func TestHandleUploadInstallerArtifact_NoActor_Returns401(t *testing.T) {
	server, store := setupTestServerWithBlobStore(t)
	auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr

	content := []byte("installer-bytes")
	key := blob.BlobKey{TenantID: testRootTenantID, Namespace: "installers", Name: "linux-amd64"}
	upload := func(p *Principal) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut,
			signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64", content, testInstallerVersion, "linux", "amd64"),
			bytes.NewReader(content))
		req = withTenantScope(req, testRootTenantID)
		req = req.WithContext(withActor(req.Context(), p))
		req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
		rec := httptest.NewRecorder()
		server.handleUploadInstallerArtifact(rec, req)
		return rec
	}

	for _, tc := range noActorCases(testRootTenantID) {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticationRequired(t, upload(tc.principal))
			exists, err := store.BlobExists(context.Background(), key)
			require.NoError(t, err)
			assert.False(t, exists, "no installer blob may be stored")
			assert.Empty(t, auditEntriesByAction(t, server, "installer.artifact.uploaded"))
		})
	}

	admin := &Principal{ID: "admin-bob", Name: "bob", Assurance: session.AssuranceBasic}
	rec := upload(admin)
	require.Equal(t, http.StatusOK, rec.Code, "the same request from an authenticated principal succeeds: %s", rec.Body.String())
	exists, err := store.BlobExists(context.Background(), key)
	require.NoError(t, err)
	assert.True(t, exists)
	events := auditEntriesByAction(t, server, "installer.artifact.uploaded")
	require.Len(t, events, 1)
	assert.Equal(t, admin.ID, events[0].UserID)
}

// TestHandleDeleteInstallerArtifact_NoActor_Returns401: with no principal, or one with an
// empty ID, an installer delete is refused with 401: the stored blob stays and nothing
// is audited. The same request from a principal with an ID deletes it.
func TestHandleDeleteInstallerArtifact_NoActor_Returns401(t *testing.T) {
	t.Parallel()
	server, store := setupTestServerWithBlobStore(t)
	auditMgr, err := audit.NewManager(pkgtesting.SetupTestStorage(t).GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr

	putInstaller(t, store, "test-tenant", "linux-amd64", []byte("installer-bytes"))
	key := blob.BlobKey{TenantID: "test-tenant", Namespace: "installers", Name: "linux-amd64"}
	del := func(p *Principal) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/installer/artifacts/linux/amd64", nil)
		req = withTenantScope(req, "test-tenant")
		req = req.WithContext(withActor(req.Context(), p))
		req = withVars(req, map[string]string{"platform": "linux", "arch": "amd64"})
		rec := httptest.NewRecorder()
		server.handleDeleteInstallerArtifact(rec, req)
		return rec
	}

	for _, tc := range noActorCases("test-tenant") {
		t.Run(tc.name, func(t *testing.T) {
			assertAuthenticationRequired(t, del(tc.principal))
			exists, err := store.BlobExists(context.Background(), key)
			require.NoError(t, err)
			assert.True(t, exists, "the installer blob must not be deleted")
			assert.Empty(t, auditEntriesByAction(t, server, "installer.artifact.deleted"))
		})
	}

	admin := &Principal{ID: "admin-bob", Name: "bob", Assurance: session.AssuranceBasic}
	require.Equal(t, http.StatusNoContent, del(admin).Code, "the same request from an authenticated principal succeeds")
	exists, err := store.BlobExists(context.Background(), key)
	require.NoError(t, err)
	assert.False(t, exists)
	events := auditEntriesByAction(t, server, "installer.artifact.deleted")
	require.Len(t, events, 1)
	assert.Equal(t, admin.ID, events[0].UserID)
}
