// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// realController is the controller's real API handlers behind an httptest server with a
// real session manager. It is built the way newDirCLIFixture (directory_test.go) builds
// its controller, reduced to what a session route needs. The route used is
// GET /api/v1/sessions.
type realController struct {
	ts  *httptest.Server
	mgr session.Manager
	// srv is the controller API server behind ts, for tests that serve its router
	// another way (TLS) or configure it further.
	srv *controllerapi.Server
	// audit is the controller's audit manager, for tests that record entries the
	// controller then serves.
	audit *audit.Manager
}

func newRealController(t *testing.T, externalURL string) *realController {
	t.Helper()
	base := t.TempDir()
	secret := make([]byte, 32)
	_, err := rand.Read(secret)
	require.NoError(t, err)
	keyPath := filepath.Join(base, "controller-secrets.key")
	require.NoError(t, os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(secret)), 0o600))
	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(base, "data"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "true")

	logger := logging.NewNoopLogger()
	sm := pkgtesting.SetupTestStorage(t)
	rbacManager := rbac.NewManagerWithStorage(sm.GetAuditStore(), sm.GetRBACStore())
	require.NoError(t, rbacManager.Initialize(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = rbacManager.Close(ctx)
	})
	tenantManager := tenant.NewManager(tenant.NewStorageAdapter(sm.GetTenantStore()), rbacManager)
	_, err = tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: dirTestTenant})
	require.NoError(t, err)

	controllerService := service.NewControllerService(logger)
	configService := service.NewConfigurationServiceV2(logger, sm, controllerService)
	auditMgr, err := audit.NewManager(sm.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })

	cfg := config.DefaultConfig()
	cfg.ExternalURL = externalURL
	cfg.Certificate.EnableCertManagement = false
	srv, err := controllerapi.New(cfg, logger, controllerService, configService, nil, service.NewRBACService(rbacManager),
		nil, tenantManager, rbacManager, nil, nil, nil, "", nil, auditMgr, nil, nil, nil, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	})
	sessCfg := session.DefaultConfig()
	mgr := session.NewManager(sessCfg, session.NewMemStore(sessCfg, time.Now), time.Now)
	srv.SetSessionManager(mgr)
	ts := httptest.NewServer(srv.GetRouter())
	t.Cleanup(ts.Close)
	return &realController{ts: ts, mgr: mgr, srv: srv, audit: auditMgr}
}

// issue opens a root-scoped session bound to key and returns its token.
func (c *realController) issue(t *testing.T, key *deviceKey) string {
	t.Helper()
	_, token, err := c.mgr.IssueWith(context.Background(), session.IssueParams{
		PrincipalID: "interop-test", ConnectionName: "test", TenantID: dirTestTenant, RootScoped: true,
		Key: &session.KeyBinding{Thumbprint: key.thumbprint, Algorithm: key.algorithm},
	})
	require.NoError(t, err)
	return token
}

// refusal is what a controller answered a request with.
type refusal struct {
	status  int
	code    string
	message string
	body    string
}

// call sends GET /api/v1/sessions with client and returns the answer.
func realCall(t *testing.T, client *APIClient) refusal {
	t.Helper()
	resp, err := client.doRequest(context.Background(), http.MethodGet, "/api/v1/sessions", nil)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &env)
	return refusal{status: resp.StatusCode, code: env.Error.Code, message: env.Error.Message, body: string(raw)}
}

func sessionClient(t *testing.T, c *realController, token string, key *deviceKey, renewed func(string) error) *APIClient {
	t.Helper()
	client, err := NewAPIClient(&APIClientConfig{BaseURL: c.ts.URL, SessionToken: token, DeviceKey: key, OnTokenRenewed: renewed})
	require.NoError(t, err)
	return client
}

func TestRealController_BoundSessionWorksOnlyWithItsDeviceKey(t *testing.T) {
	c := newRealController(t, "https://127.0.0.1:8080")
	key := newTestDeviceKey(t)
	token := c.issue(t, key)

	// (a) the owner succeeds and the controller renews the token.
	var mu sync.Mutex
	var renewed string
	owner := sessionClient(t, c, token, key, func(tok string) error {
		mu.Lock()
		defer mu.Unlock()
		renewed = tok
		return nil
	})
	got := realCall(t, owner)
	require.Equal(t, http.StatusOK, got.status, got.body)
	mu.Lock()
	current := renewed
	mu.Unlock()
	require.NotEmpty(t, current, "the controller returned a renewed token")
	require.NotEqual(t, token, current)
	ownerRenewed := sessionClient(t, c, current, key, nil)
	assert.Equal(t, http.StatusOK, realCall(t, ownerRenewed).status, "the renewed token works with the same key")

	// (b) a copy of the current token with another key.
	copyOther := realCall(t, sessionClient(t, c, current, newTestDeviceKey(t), nil))
	assert.Equal(t, http.StatusUnauthorized, copyOther.status, copyOther.body)
	assert.Equal(t, "INVALID_SESSION_TOKEN", copyOther.code)

	// (c) the copy as a plain bearer value, no key.
	keyless, err := NewAPIClient(&APIClientConfig{BaseURL: c.ts.URL, BearerToken: current})
	require.NoError(t, err)
	plain := realCall(t, keyless)
	assert.Equal(t, http.StatusUnauthorized, plain.status, plain.body)
	assert.Equal(t, "INVALID_SESSION_TOKEN", plain.code)

	// (d) the same refusal as an unknown token.
	unknownBytes := make([]byte, 32)
	_, err = rand.Read(unknownBytes)
	require.NoError(t, err)
	unknownToken := base64.RawURLEncoding.EncodeToString(unknownBytes)[:43]
	unknown := realCall(t, sessionClient(t, c, unknownToken, newTestDeviceKey(t), nil))
	assert.Equal(t, http.StatusUnauthorized, unknown.status, unknown.body)
	for _, r := range []refusal{copyOther, plain} {
		assert.Equal(t, unknown.code, r.code)
		assert.Equal(t, unknown.message, r.message, "a bound token that fails looks like an unknown one")
	}

	// (e) the owner still works: the refused requests changed nothing.
	assert.Equal(t, http.StatusOK, realCall(t, ownerRenewed).status)
}

func TestRealController_RefusesAProofForAHostItDoesNotAnswerTo(t *testing.T) {
	c := newRealController(t, "https://controller.example:8080")
	key := newTestDeviceKey(t)
	token := c.issue(t, key)

	got := realCall(t, sessionClient(t, c, token, key, nil))

	assert.Equal(t, http.StatusUnauthorized, got.status, got.body)
	assert.Equal(t, "INVALID_SESSION_TOKEN", got.code)
}

func TestRealController_OneClientKeepsWorkingAcrossRotation(t *testing.T) {
	c := newRealController(t, "https://127.0.0.1:8080")
	key := newTestDeviceKey(t)
	owner := sessionClient(t, c, c.issue(t, key), key, nil)
	start := time.Now()
	for i := range 10 {
		got := realCall(t, owner)
		require.Equal(t, http.StatusOK, got.status, "call %d: %s", i, got.body)
	}
	// The client keeps sending the token it was built with; the controller accepts a
	// rotated-away token for its 30 s grace window. The calls only have to stay
	// inside that window, with room for a slow runner.
	assert.Less(t, time.Since(start), 25*time.Second)
}
