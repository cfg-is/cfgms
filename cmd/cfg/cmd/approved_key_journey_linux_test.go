// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package cmd

// TestSoftwareAuthenticator_ApprovedKeyJourney drives agent enrollment by an
// administrator-approved key, with no enrollment link at any point, against a real
// running controller: real flatfile storage, real certificates and HTTPS, the real audit
// manager. Every journey step is cfg's own command code.
//
// Where it lives: package cmd, not test/integration/controller. The cfg steps need the
// package's command constructors and rootCmd with its flag variables reset between runs
// (pflag keeps a value, and --bundle or --json left set from one run changes the next),
// the credential store pointed at a temporary directory (credentialsDirFn), and the
// presence relay's browser seam (presenceOpenBrowserFn) and poll interval. From another
// package only Execute() is reachable, which reads os.Args and keeps every flag between
// runs. The price is a small copy of the integration controller start
// (startHealthTestControllerWithConfig) and passkey seed (seedPasskeyOperator), which are
// _test.go helpers no other package can import.
//
// Linux only (file suffix): the journey starts a whole controller, which ships for Linux
// and Windows only and whose integration journeys run on the Linux legs, while this
// package also runs on the macOS legs.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	controllerConfig "github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/initialization"
	"github.com/cfgis/cfgms/features/controller/server"
	"github.com/cfgis/cfgms/features/tenant"
	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsinterfaces "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/softauthn"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

const (
	journeyRPID       = "localhost"
	journeyRootTenant = "root"
	journeyTenant     = "msp-a"
	journeyAdmin      = "journey-admin"
	journeyAgent      = "agent-01"
	journeyAgentJSON  = "agent-02"
	journeyWorkflow   = "agent-01-wf"
)

// journeyAgentPermissions are the agent account's permissions: it reads workflows.
var journeyAgentPermissions = []string{"workflow:list", "workflow:read"}

// journeyController is one running controller and the administrator that operates it:
// an admin bundle (the cfg credential) whose account holds a passkey (the browser's).
type journeyController struct {
	t          *testing.T
	ctrl       *server.Server
	api        *controllerapi.Server
	base       string // the URL cfg connects to (127.0.0.1)
	origin     string // the WebAuthn origin (localhost, same listener)
	caPath     string // the controller CA, as the agent operator is given it
	bundlePath string // the administrator's admin bundle

	// browser is the administrator's browser: it holds the bundle certificate and the
	// passkey, and approves the presence relay's requests on the controller's pages.
	browser   *http.Client
	passkey   *ecdsa.PrivateKey
	credID    []byte
	signCount uint32

	mu   sync.Mutex
	taps []journeyTap // every presence request the browser approved
	// tapBodies holds, for each of taps, the request body digest its page showed.
	tapBodies []string
	// running is the test (or subtest) whose cfg run the browser is answering.
	running testing.TB
}

// journeyTap is one approved presence request as the relay page showed it.
type journeyTap struct {
	Permission string `json:"permission"`
	Method     string `json:"method"`
	Path       string `json:"path"`
}

// startJourneyController starts a real controller the way controller --init and the
// service do, issues the administrator's admin bundle and seeds its passkey.
//
//duplication:justified test/integration/controller/health_routes_test.go -- the integration controller start lives in _test.go files of another package, which cannot be imported
func startJourneyController(t *testing.T, configure ...func(*controllerConfig.Config)) *journeyController {
	t.Helper()
	testutil.SetupSecretsEnvForTest(t)
	root := t.TempDir()
	certPath := filepath.Join(root, "certs")
	require.NoError(t, os.MkdirAll(certPath, 0o700))
	cfg := &controllerConfig.Config{
		ListenAddr:      "127.0.0.1:0",
		ExternalURL:     "https://127.0.0.1",
		CertPath:        certPath,
		DataDir:         filepath.Join(root, "data"),
		AdminBundlePath: filepath.Join(root, "admin.bundle.yaml"),
		Storage: &controllerConfig.StorageConfig{
			Provider:     "flatfile",
			FlatfileRoot: filepath.Join(root, "storage"),
			SQLitePath:   filepath.Join(root, "storage", "entity-graph.db"),
		},
		Certificate: &controllerConfig.CertificateConfig{
			EnableCertManagement:   true,
			CAPath:                 filepath.Join(certPath, "ca"),
			RenewalThresholdDays:   1,
			ServerCertValidityDays: 1,
			ClientCertValidityDays: 1,
			Server: &controllerConfig.ServerCertificateConfig{
				CommonName:   "localhost",
				DNSNames:     []string{"localhost", "127.0.0.1"},
				IPAddresses:  []string{"127.0.0.1", "::1"},
				Organization: "Test Organization",
			},
		},
	}
	metrics, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = metrics.Close() })
	cfg.MetricsListenAddr = metrics.Addr().String()

	for _, change := range configure {
		change(cfg)
	}

	logger := logging.NewNoopLogger()
	_, err = initialization.Run(cfg, logger)
	require.NoError(t, err, "controller --init")
	ctrl, err := server.New(cfg, logger)
	require.NoError(t, err)
	api := ctrl.GetAPIServer()
	require.NotNil(t, api)
	api.SetMetricsListener(metrics)
	started := make(chan error, 1)
	go func() { started <- ctrl.Start() }()
	select {
	case err := <-started:
		require.NoError(t, err, "controller Start")
	case <-time.After(30 * time.Second):
		t.Fatal("controller Start did not return within 30s")
	}
	t.Cleanup(func() { _ = ctrl.Stop() })

	c := &journeyController{t: t, running: t, ctrl: ctrl, api: api, base: "https://" + ctrl.GetHTTPListenAddr()}
	c.origin = strings.Replace(c.base, "127.0.0.1", "localhost", 1)
	wa, err := controllerapi.NewWebAuthnFromConfig(journeyRPID, journeyRPID, []string{c.origin})
	require.NoError(t, err)
	api.SetWebAuthn(wa)

	c.bundlePath = filepath.Join(t.TempDir(), "admin.bundle.yaml")
	require.NoError(t, initialization.IssueAdminBundle(cfg, logger, journeyAdmin, c.bundlePath, false))
	b, err := certbundle.Read(c.bundlePath)
	require.NoError(t, err)
	c.caPath = filepath.Join(t.TempDir(), "controller-ca.pem")
	require.NoError(t, os.WriteFile(c.caPath, []byte(b.CAPEM), 0o600))
	pair, err := tls.X509KeyPair([]byte(b.CertPEM), []byte(b.KeyPEM))
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM([]byte(b.CAPEM)))
	c.browser = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool, MinVersion: tls.VersionTLS12},
	}}

	c.waitReady()
	var pub []byte
	c.passkey, pub = webauthntest.NewKey(t)
	c.credID = []byte("journey-admin-passkey")
	seedJourneyPasskey(t, cfg, journeyAdmin, pub, c.credID)
	return c
}

func (c *journeyController) waitReady() {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := c.browser.Get(c.base + "/api/v1/health"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode < 500 {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	c.t.Fatalf("controller at %s not ready", c.base)
}

// seedJourneyPasskey adds one ordinary (zero-AAGUID) passkey to the bound admin account
// in the controller's account store. Through the API the passkey would need a presence
// tap, and the first administrator of a fresh controller has no passkey to tap with.
//
//duplication:justified test/integration/controller/software_authenticator_test.go -- seedPasskeyOperator is a _test.go helper of another package, which cannot be imported
func seedJourneyPasskey(t *testing.T, cfg *controllerConfig.Config, username string, pub, credID []byte) {
	t.Helper()
	ctx := context.Background()
	store, err := controllerapi.NewSecretStore(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	recs, err := store.ListSecrets(ctx, &secretsinterfaces.SecretFilter{
		Tags: []string{"account"},
		Metadata: map[string]string{
			secretsinterfaces.MetadataKeySecretType: "account",
			"username":                              username,
		},
	})
	require.NoError(t, err)
	require.Len(t, recs, 1, "the admin bundle's account must exist")
	rec := recs[0]
	creds, err := json.Marshal([]controllerapi.WebAuthnCredential{{
		ID: credID, PublicKey: pub, Label: "administrator passkey",
		RegisteredAt: time.Now().UTC(), AAGUID: make([]byte, 16),
	}})
	require.NoError(t, err)
	meta := map[string]string{}
	for k, v := range rec.Metadata {
		meta[k] = v
	}
	meta["credentials"] = string(creds)
	require.NoError(t, store.StoreSecret(ctx, &secretsinterfaces.SecretRequest{
		Key: rec.Key, Value: "", TenantID: rec.TenantID, CreatedBy: rec.CreatedBy,
		Description: rec.Description, Tags: rec.Tags, Metadata: meta,
	}))
}

// useBrowser makes the presence relay open the administrator's browser, which reads the
// lodged request on the controller's relay page and approves it with the passkey: the
// relay itself (lodge, collect, retry) is cfg's. The poll interval is shortened only.
func (c *journeyController) useBrowser(t *testing.T) {
	t.Helper()
	origTerminal, origOpen, origPoll, origNoBrowser := isTerminalFn, presenceOpenBrowserFn, presencePollInterval, presenceNoBrowser
	t.Cleanup(func() {
		isTerminalFn, presenceOpenBrowserFn, presencePollInterval, presenceNoBrowser = origTerminal, origOpen, origPoll, origNoBrowser
	})
	t.Setenv("CFGMS_NO_BROWSER", "")
	isTerminalFn = func() bool { return true }
	presenceNoBrowser = false
	presencePollInterval = 20 * time.Millisecond
	presenceOpenBrowserFn = c.approve
}

// approve is the browser at the relay's confirmation URL: read the request, then run the
// WebAuthn presence ceremony bound to it.
func (c *journeyController) approve(confirmURL string) error {
	u, err := url.Parse(confirmURL)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(confirmURL, c.base+"/cli/presence?") {
		return fmt.Errorf("the relay opened %q, not the controller's own relay page", confirmURL)
	}
	id := u.Query().Get("request_id")

	var shown struct {
		journeyTap
		BodySHA256 string `json:"body_sha256"`
	}
	if err := c.browserCall(http.MethodGet, "/api/v1/cli-presence/"+url.PathEscape(id), nil, &shown); err != nil {
		return err
	}
	var options struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	query := "?cli_presence_request_id=" + url.QueryEscape(id)
	if err := c.browserCall(http.MethodPost, "/api/v1/webauthn/presence/begin"+query, nil, &options); err != nil {
		return err
	}
	c.mu.Lock()
	c.signCount++
	count, running := c.signCount, c.running
	c.mu.Unlock()
	assertion := webauthntest.Assert(running, c.passkey, c.credID, journeyRPID, c.origin, options.PublicKey.Challenge,
		webauthntest.WithSignCount(count)).Body()
	if err := c.browserCall(http.MethodPost, "/api/v1/webauthn/presence/finish"+query, assertion, nil); err != nil {
		return err
	}
	c.mu.Lock()
	c.taps = append(c.taps, shown.journeyTap)
	c.tapBodies = append(c.tapBodies, shown.BodySHA256)
	c.mu.Unlock()
	return nil
}

// browserCall sends one request as the browser and decodes the envelope's data into out.
func (c *journeyController) browserCall(method, path string, body []byte, out any) error {
	req, err := http.NewRequest(method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.browser.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, raw)
	}
	if out == nil {
		return nil
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	return json.Unmarshal(env.Data, out)
}

// tapped returns the presence requests the browser approved so far.
func (c *journeyController) tapped() []journeyTap {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]journeyTap(nil), c.taps...)
}

// lastTapBody returns the request body digest the page of the last approved request showed.
func (c *journeyController) lastTapBody() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.tapBodies) == 0 {
		return ""
	}
	return c.tapBodies[len(c.tapBodies)-1]
}

// adminCall is a setup request on cfg's own admin-bundle client; a presence-gated route
// goes through the same relay the commands use.
func (c *journeyController) adminCall(method, path string, body any, want int) []byte {
	t := c.t
	t.Helper()
	client, err := newClientFromBundle(c.bundlePath, c.base, false, "")
	require.NoError(t, err)
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		rd = bytes.NewReader(raw)
	}
	resp, err := client.doRequest(context.Background(), method, path, rd)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, want, resp.StatusCode, "%s %s: %s", method, path, raw)
	return raw
}

// runAdmin runs `cfg --bundle <admin bundle> <args...> --url <controller>` with every
// account flag variable reset first, so one run's flags never carry into the next.
func (c *journeyController) runAdmin(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	resetJourneyAccountFlags()
	c.mu.Lock()
	c.running = t
	c.mu.Unlock()
	defer func() {
		bundlePath = ""
		c.mu.Lock()
		c.running = c.t
		c.mu.Unlock()
	}()
	argv := append([]string{"--bundle", c.bundlePath}, args...)
	return executeAccountCommandSplit(t, append(argv, "--url", c.base)...)
}

// resetJourneyAccountFlags resets every account flag variable, so one cfg run's flags
// never carry into the next.
func resetJourneyAccountFlags() {
	accountAPIURL, accountUsername, accountTenantID, accountRootScope, accountPermissions = "", "", "", false, nil
	accountEnrollmentRequest, accountEnrollmentRequestFile, accountEnrollAuthenticator = "", "", ""
	accountResetCredentials, accountJSONOutput = false, false
}

// runAgent runs `cfg authenticator <args...>` on the agent host.
func runAgent(t *testing.T, args ...string) string {
	t.Helper()
	out, err := runAuthenticatorWithEnrollment(t, args...)
	require.NoError(t, err, "cfg authenticator %v: %s", args, out)
	return out
}

// createAgentAuthenticator runs `cfg authenticator create` for an encrypted-file-store key
// bound to the controller, its RP ID and origin, and its CA.
func (c *journeyController) createAgentAuthenticator(t *testing.T, name string) {
	t.Helper()
	runAgent(t, "create", name, "--key-provider", "store", "--url", c.base,
		"--rp-id", journeyRPID, "--origin", c.origin, "--ca-cert", c.caPath)
}

// accountGet runs `cfg account get <username> --json` as the administrator.
func (c *journeyController) accountGet(t *testing.T, username string) map[string]any {
	t.Helper()
	stdout, stderr, err := c.runAdmin(t, "account", "get", username, "--json")
	require.NoError(t, err, stderr)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &got), stdout)
	return got
}

// auditEntries returns the controller's audit entries with the action that match keep.
func (c *journeyController) auditEntries(t *testing.T, action string, keep func(*business.AuditEntry) bool) []*business.AuditEntry {
	t.Helper()
	mgr := c.ctrl.GetAuditManager()
	require.NotNil(t, mgr)
	require.NoError(t, mgr.Flush(context.Background()))
	entries, err := mgr.QueryEntries(context.Background(), &business.AuditFilter{})
	require.NoError(t, err)
	var out []*business.AuditEntry
	for _, en := range entries {
		if en.Action == action && keep(en) {
			out = append(out, en)
		}
	}
	return out
}

// accountCreatedAudit returns the account.created audit entries for username.
func (c *journeyController) accountCreatedAudit(t *testing.T, username string) []*business.AuditEntry {
	t.Helper()
	return c.auditEntries(t, "account.created", func(en *business.AuditEntry) bool { return en.ResourceID == username })
}

// credentialAudit returns the successful action entries that name the software
// authenticator credential credID.
func (c *journeyController) credentialAudit(t *testing.T, action string, credID []byte) []*business.AuditEntry {
	t.Helper()
	id := base64.RawURLEncoding.EncodeToString(credID)
	return c.auditEntries(t, action, func(en *business.AuditEntry) bool {
		marked, _ := en.Details["software_authenticator"].(bool)
		return en.Result == business.AuditResultSuccess && marked && en.Details["credential_id"] == id
	})
}

// requestFingerprint returns the fingerprint `cfg authenticator request` printed.
func requestFingerprint(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if fp, ok := strings.CutPrefix(line, "Fingerprint: "); ok {
			return strings.TrimSpace(fp)
		}
	}
	t.Fatalf("no fingerprint in the request output: %s", out)
	return ""
}

// noLinkOrToken asserts that cfg output carries no enrollment link and no token.
func noLinkOrToken(t *testing.T, what, out string) {
	t.Helper()
	for _, banned := range []string{"enrollment_magic_link", "Enrollment link:", "/enroll/", "token"} {
		assert.NotContains(t, out, banned, "%s", what)
	}
}

// accountDetail returns the controller's GET /api/v1/accounts/{username} data, which
// carries the software-authenticator flag (allow_software_authenticator).
func (c *journeyController) accountDetail(t *testing.T, username string) map[string]any {
	t.Helper()
	raw := c.adminCall(http.MethodGet, "/api/v1/accounts/"+username, nil, http.StatusOK)
	var env struct {
		Data map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(raw, &env))
	return env.Data
}

// runWithAuthenticator runs `cfg --authenticator <name> <args...>` through the root
// command with no bundle and an empty CFGMS_API_URL (hostAuthenticatorGlobals).
func runWithAuthenticator(t *testing.T, name string, args ...string) (captured, error) {
	t.Helper()
	defer hostAuthenticatorGlobals(t)()
	return runRoot(t, append([]string{"--authenticator", name}, args...)...)
}

// hostAuthenticatorGlobals sets cfg's globals to those of the agent host: no bundle, no
// selection, no URL, an empty CFGMS_API_URL, flag variables reset. It saves every global
// it changes (bundlePath, noBundle, authenticatorSelection, workflowURL and the workflow
// verbs' flags) and returns the function that restores them, so a later bundle run in the
// same test does not carry the authenticator; the one t.Cleanup restores them should the
// caller never get there (a fatal assertion).
func hostAuthenticatorGlobals(t *testing.T) (restore func()) {
	t.Helper()
	origBundle, origNoBundle, origSelection, origURL := bundlePath, noBundle, authenticatorSelection, workflowURL
	restore = func() {
		resetWorkflowStoredFlags()
		bundlePath, noBundle, authenticatorSelection, workflowURL = origBundle, origNoBundle, origSelection, origURL
	}
	t.Cleanup(restore)
	t.Setenv("CFGMS_API_URL", "")
	resetWorkflowStoredFlags()
	resetJourneyAccountFlags()
	bundlePath, noBundle, authenticatorSelection, workflowURL = "", false, "", ""
	return restore
}

// agentWorkflowList runs `cfg --authenticator <name> workflow list` on the agent host:
// the agent signs in with its software authenticator and runs a permitted command. No
// --url: the controller comes from the authenticator the agent signs in with.
func (c *journeyController) agentWorkflowList(t *testing.T, name string) (captured, error) {
	t.Helper()
	return runWithAuthenticator(t, name, "workflow", "list")
}

// agentReadsWorkflows asserts that the agent, signed in with the authenticator name,
// lists its tenant's workflow.
func (c *journeyController) agentReadsWorkflows(t *testing.T, name string) {
	t.Helper()
	ran, err := c.agentWorkflowList(t, name)
	require.NoError(t, err, "cfg --authenticator %s workflow list: %s", name, ran.all())
	assert.Contains(t, ran.stdout, "NAME")
	assert.Contains(t, ran.stdout, journeyWorkflow, "the agent reads its tenant's workflow")
	assert.Contains(t, ran.stdout, "1.0.0")
}

// requestToFile runs `cfg authenticator request <name> --account <account> --tenant-id
// <journeyTenant> --output <file>` on the agent host and returns the file and the
// fingerprint it printed.
func requestToFile(t *testing.T, name, account string) (file, fingerprint string) {
	t.Helper()
	file = filepath.Join(t.TempDir(), name+".enroll-request")
	return file, requestFingerprint(t, runAgent(t, "request", name, "--account", account, "--tenant-id", journeyTenant,
		"--output", file))
}

// setupJourney prepares cfg and the controller for an agent enrollment journey: cfg's
// environment and flags restored after the test, the administrator's browser answering
// the presence relay, the agent host's credential store in a temporary directory, and
// on the controller the tenant tree (the root tenant the way deployment bootstrap makes
// it), the administrator's crossing into the agent's tenant, a workflow there for the
// agent to read, and the controller.cfg tenant list.
func (c *journeyController) setupJourney(t *testing.T) {
	t.Helper()
	restoreAccountFlags := saveAccountFlags(t)
	origSelection := authenticatorSelection
	t.Cleanup(func() { restoreAccountFlags(); authenticatorSelection = origSelection })
	authenticatorSelection = ""
	t.Setenv("CFGMS_API_URL", "")
	t.Setenv("CFGMS_TLS_INSECURE", "")
	t.Setenv(authenticatorEnvVar, "")
	// An empty CFGMS_ADMIN_BUNDLE opts out of bundles; the administrator names one.
	if v, set := os.LookupEnv("CFGMS_ADMIN_BUNDLE"); set {
		require.NoError(t, os.Unsetenv("CFGMS_ADMIN_BUNDLE"))
		t.Cleanup(func() { _ = os.Setenv("CFGMS_ADMIN_BUNDLE", v) })
	}
	c.useBrowser(t)
	authTestStore(t) // the agent host's credential store, in a temporary directory

	_, err := c.ctrl.GetTenantManager().CreateTenant(context.Background(),
		&tenant.TenantRequest{ID: journeyRootTenant, Name: "root"})
	require.NoError(t, err)
	c.adminCall(http.MethodPost, "/api/v1/tenants",
		map[string]string{"id": journeyTenant, "name": journeyTenant, "parent_id": journeyRootTenant}, http.StatusCreated)
	c.adminCall(http.MethodPost, "/api/v1/tenants/"+journeyTenant+"/break-glass", map[string]string{
		"reason_category": "account_recovery", "justification": "journey test creates the first agent account in the tenant",
	}, http.StatusCreated)
	c.adminCall(http.MethodPost, "/api/v1/workflows?tenant="+journeyTenant, map[string]any{
		"name": journeyWorkflow, "version": "1.0.0", "steps": []map[string]string{{"name": "step1", "type": "task"}},
	}, http.StatusCreated)
	c.api.SetSoftwareAuthenticatorTenants([]string{journeyTenant})
}

func TestSoftwareAuthenticator_ApprovedKeyJourney(t *testing.T) {
	c := startJourneyController(t)
	c.setupJourney(t)

	// 1-2. Agent host: a local key, and the public enrollment request.
	c.createAgentAuthenticator(t, journeyAgent)
	reqOut := runAgent(t, "request", journeyAgent, "--account", journeyAgent, "--tenant-id", journeyTenant)
	text := strings.TrimSpace(strings.SplitN(reqOut, "\n", 2)[0])
	agentFP := requestFingerprint(t, reqOut)
	assert.Contains(t, reqOut, "\nTenant: "+journeyTenant+"\n", "the agent sees the tenant it asks for")
	parsed, err := softauthn.ParseEnrollmentRequest(text)
	require.NoError(t, err, "the request cfg printed parses")
	assert.Equal(t, journeyAgent, parsed.Account)
	assert.Equal(t, journeyTenant, parsed.TenantID, "the request names the tenant")
	assert.Equal(t, agentFP, parsed.Fingerprint)
	store, err := newCredentialStore()
	require.NoError(t, err)
	rec, err := loadAuthenticatorRecord(context.Background(), store, journeyAgent)
	require.NoError(t, err)
	assert.Equal(t, rec.CredentialID, parsed.CredentialID, "the request names the authenticator's credential")

	// 3. Administrator: account create with the request, approved with a presence tap.
	stdout, stderr, err := c.runAdmin(t, "account", "create", "--username", journeyAgent, "--tenant-id", journeyTenant,
		"--permission", journeyAgentPermissions[0], "--permission", journeyAgentPermissions[1], "--enrollment-request", text)
	require.NoError(t, err, "account create: %s", stderr)
	assert.Contains(t, stdout, "in tenant "+journeyTenant+", key fingerprint: "+agentFP,
		"cfg shows the administrator the agent's fingerprint and the tenant the request names")
	assert.Contains(t, stdout, "Approved key fingerprint: "+agentFP, "the controller approved that key")
	assert.Contains(t, stdout, "No enrollment link was issued")
	noLinkOrToken(t, "account create stdout", stdout)
	assert.NotContains(t, stderr, "/enroll/", "account create stderr")
	assert.Contains(t, stderr, "Approve this action by visiting: "+c.base+"/cli/presence?request_id=", "the presence relay ran")
	got := c.accountGet(t, journeyAgent)
	key, ok := got["enrollment_key"].(map[string]any)
	require.True(t, ok, "the account holds the approved key: %v", got)
	assert.Equal(t, agentFP, key["fingerprint"], "the controller's fingerprint is the agent's")
	assert.Equal(t, false, got["has_outstanding_enrollment_link"])

	fingerprints := map[string]string{journeyAgent: agentFP}
	t.Run("account create --json, from a request file", func(t *testing.T) {
		c.createAgentAuthenticator(t, journeyAgentJSON)
		reqFile := filepath.Join(t.TempDir(), journeyAgentJSON+".request")
		fp := requestFingerprint(t, runAgent(t, "request", journeyAgentJSON, "--account", journeyAgentJSON,
			"--tenant-id", journeyTenant, "--output", reqFile))
		stdout, stderr, err := c.runAdmin(t, "account", "create", "--tenant-id", journeyTenant,
			"--permission", journeyAgentPermissions[0], "--enrollment-request-file", reqFile, "--json")
		require.NoError(t, err, "account create --json: %s", stderr)
		var resp map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &resp), "stdout is one JSON document: %s", stdout)
		assert.Equal(t, journeyAgentJSON, resp["username"])
		assert.NotContains(t, resp, "enrollment_magic_link")
		key, ok := resp["enrollment_key"].(map[string]any)
		require.True(t, ok, "the response carries enrollment_key: %s", stdout)
		assert.Equal(t, fp, key["fingerprint"], "the controller response names the agent's fingerprint")
		assert.Contains(t, stderr, "key fingerprint: "+fp)
		noLinkOrToken(t, "account create --json stdout", stdout)
		fingerprints[journeyAgentJSON] = fp
	})

	t.Run("the controller refuses a request for another tenant", func(t *testing.T) {
		// A second tenant, and an agent whose request names it. The administrator tries
		// to approve the request for an account of the same name in journeyTenant, as an
		// administrator of another tenant who saw the public request would.
		const otherTenant, capturedAgent = "msp-other", "agent-03"
		c.adminCall(http.MethodPost, "/api/v1/tenants",
			map[string]string{"id": otherTenant, "name": otherTenant, "parent_id": journeyRootTenant}, http.StatusCreated)
		c.createAgentAuthenticator(t, capturedAgent)
		reqOut := runAgent(t, "request", capturedAgent, "--account", capturedAgent, "--tenant-id", otherTenant)
		other := strings.TrimSpace(strings.SplitN(reqOut, "\n", 2)[0])
		tapsBefore := len(c.tapped())

		// cfg refuses the differing --tenant-id itself and sends nothing ...
		_, _, err := c.runAdmin(t, "account", "create", "--tenant-id", journeyTenant, "--enrollment-request", other)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not the tenant the enrollment request was made for")
		assert.Len(t, c.tapped(), tapsBefore, "nothing was sent")

		// ... and the controller, the gate, refuses it when cfg's check is bypassed by
		// calling the API directly (with the presence tap the route requires).
		raw := c.adminCall(http.MethodPost, "/api/v1/accounts", map[string]any{
			"username": capturedAgent, "tenant_id": journeyTenant, "permissions": journeyAgentPermissions[:1],
			"enrollment_request": other,
		}, http.StatusBadRequest)
		assert.Contains(t, string(raw), "ENROLLMENT_REQUEST_WRONG_TENANT")
		assert.NotContains(t, string(raw), otherTenant, "the refusal names neither tenant")
		assert.NotContains(t, string(raw), journeyTenant, "the refusal names neither tenant")
		c.adminCall(http.MethodGet, "/api/v1/accounts/"+capturedAgent, nil, http.StatusNotFound)
		assert.Empty(t, c.accountCreatedAudit(t, capturedAgent), "nothing was created or approved")
		out, err := runAuthenticatorWithEnrollment(t, "enroll", capturedAgent)
		require.Error(t, err, out)
		assert.Contains(t, err.Error(), "ENROLLMENT_KEY_NOT_APPROVED", "the agent finds no approval")
	})

	t.Run("audit of the creates holds no link or token", func(t *testing.T) {
		require.Len(t, fingerprints, 2, "both accounts were created")
		for username, fp := range fingerprints {
			created := c.accountCreatedAudit(t, username)
			require.Len(t, created, 1, "one account.created event for %s", username)
			d := created[0].Details
			assert.Equal(t, false, d["enrollment_link_minted"])
			assert.Equal(t, true, d["enrollment_key_approved"])
			assert.Equal(t, fp, d["key_fingerprint"])
			assert.Equal(t, journeyTenant, d["request_tenant_id"], "the audit records the tenant the request named")
			assert.NotContains(t, d, "delivery_method", "no link was delivered")
			raw, err := json.Marshal(created[0])
			require.NoError(t, err)
			noLinkOrToken(t, "audit entry of "+username, string(raw))
		}
	})

	// 4. The account's software-authenticator flag, through cfg with its own tap.
	stdout, stderr, err = c.runAdmin(t, "account", "software-authenticator", journeyAgent, "--enabled=true")
	require.NoError(t, err, "account software-authenticator: %s", stderr)
	assert.Contains(t, stdout, "Software authenticator enabled for account: "+journeyAgent)

	var taps []string
	for _, tap := range c.tapped() {
		taps = append(taps, tap.Permission+" "+tap.Method+" "+tap.Path)
	}
	assert.Contains(t, taps, "account:create POST /api/v1/accounts", "account create was approved with a tap")
	assert.Contains(t, taps, "account:set-software-authenticator PUT /api/v1/accounts/"+journeyAgent+"/software-authenticator")

	// 5. Agent host: enroll in a live ceremony, with no link.
	out := runAgent(t, "enroll", journeyAgent)
	assert.Contains(t, out, fmt.Sprintf("Registering authenticator %q as account %s in tenant %s\n", journeyAgent,
		journeyAgent, journeyTenant), "the agent shows the tenant the controller reports before it registers")
	assert.Contains(t, out, fmt.Sprintf("Authenticator %q enrolled", journeyAgent))
	rec, err = loadAuthenticatorRecord(context.Background(), store, journeyAgent)
	require.NoError(t, err)
	assert.True(t, rec.Registered, "the record is registered")
	assert.Equal(t, []string{base64.RawURLEncoding.EncodeToString(rec.CredentialID)}, c.accountCredentialIDs(t, journeyAgent),
		"the account holds the enrolled credential")

	t.Run("the approval is consumed", func(t *testing.T) {
		assert.NotContains(t, c.accountGet(t, journeyAgent), "enrollment_key", "no approved key is pending")
		// Another key that asks to enroll on the same account finds no approval.
		c.createAgentAuthenticator(t, "agent-01-spare")
		runAgent(t, "request", "agent-01-spare", "--account", journeyAgent, "--tenant-id", journeyTenant)
		out, err := runAuthenticatorWithEnrollment(t, "enroll", "agent-01-spare")
		require.Error(t, err, out)
		assert.Contains(t, err.Error(), "ENROLLMENT_KEY_NOT_APPROVED")
		spare, err := loadAuthenticatorRecord(context.Background(), store, "agent-01-spare")
		require.NoError(t, err)
		assert.False(t, spare.Registered)
	})

	// 6. Agent host: sign in with the software authenticator and run a permitted command.
	c.agentReadsWorkflows(t, journeyAgent)
	assert.Len(t, c.credentialAudit(t, "account.passkey_enrolled", rec.CredentialID), 1, "the enrollment is audited")
	assert.Len(t, c.credentialAudit(t, "web.passkey.login.success", rec.CredentialID), 1,
		"the command ran on a passkey login of the software authenticator")
}

// TestSoftwareAuthenticator_ApprovedKeyReKeyJourney re-keys an enrolled agent account
// exactly as docs/administration/agent-onboarding.md says (a lost key, a new host): a
// new authenticator and its request on the agent host, the administrator's
// `cfg account create --enrollment-request-file <file> --reset-credentials`, the flag set
// again by a root-scope operator (the reset cleared it), and `cfg authenticator enroll`.
// No step issues or prints an enrollment link. It also proves the order the docs give:
// enroll before the flag is set again is refused by the policy. And the person-account
// reset, `cfg account update --reset-credentials`, is refused for the agent account.
func TestSoftwareAuthenticator_ApprovedKeyReKeyJourney(t *testing.T) {
	const newAuth = journeyAgent + "-rekey"
	c := startJourneyController(t)
	c.setupJourney(t)
	store, err := newCredentialStore()
	require.NoError(t, err)

	// The agent is enrolled the documented way, and works.
	c.createAgentAuthenticator(t, journeyAgent)
	reqFile, _ := requestToFile(t, journeyAgent, journeyAgent)
	_, stderr, err := c.runAdmin(t, "account", "create", "--username", journeyAgent, "--tenant-id", journeyTenant,
		"--permission", journeyAgentPermissions[0], "--permission", journeyAgentPermissions[1], "--enrollment-request-file", reqFile)
	require.NoError(t, err, "account create: %s", stderr)
	_, stderr, err = c.runAdmin(t, "account", "software-authenticator", journeyAgent, "--enabled=true")
	require.NoError(t, err, "account software-authenticator: %s", stderr)
	runAgent(t, "enroll", journeyAgent)
	oldRec, err := loadAuthenticatorRecord(context.Background(), store, journeyAgent)
	require.NoError(t, err)
	oldID := base64.RawURLEncoding.EncodeToString(oldRec.CredentialID)
	require.Equal(t, []string{oldID}, c.accountCredentialIDs(t, journeyAgent))
	c.agentReadsWorkflows(t, journeyAgent)

	// 1. Agent host: a new authenticator and its enrollment request.
	c.createAgentAuthenticator(t, newAuth)
	reqFile, newFP := requestToFile(t, newAuth, journeyAgent)

	// 2. Administrator: approve the new key, removing the account's passkeys (tap).
	tapsBefore := len(c.tapped())
	stdout, stderr, err := c.runAdmin(t, "account", "create", "--username", journeyAgent,
		"--enrollment-request-file", reqFile, "--reset-credentials")
	require.NoError(t, err, "account create --reset-credentials: %s", stderr)
	assert.Contains(t, stdout, "key fingerprint: "+newFP, "cfg shows the administrator the new key's fingerprint")
	assert.Contains(t, stdout, "Approved key fingerprint: "+newFP, "the controller approved the new key")
	assert.Contains(t, stdout, "No enrollment link was issued")
	assert.Contains(t, stdout, "A credential reset clears the account's software-authenticator flag; if it was set,")
	assert.Contains(t, stdout, "cfg account software-authenticator "+journeyAgent+" --enabled=true")
	noLinkOrToken(t, "re-key account create stdout", stdout)
	noLinkOrToken(t, "re-key account create stderr", stderr)
	detail := c.accountDetail(t, journeyAgent)
	assert.Equal(t, false, detail["allow_software_authenticator"], "the reset cleared the flag")
	assert.Equal(t, false, detail["has_outstanding_enrollment_link"], "no link was minted")
	assert.Equal(t, journeyTenant, detail["tenant_id"], "the re-key keeps the account's tenant")
	assert.ElementsMatch(t, journeyAgentPermissions, detail["permissions"], "the re-key keeps the account's permissions")
	key, ok := detail["enrollment_key"].(map[string]any)
	require.True(t, ok, "the account holds the new approved key: %v", detail)
	assert.Equal(t, newFP, key["fingerprint"])
	assert.Empty(t, c.accountCredentialIDs(t, journeyAgent), "the reset removed the old passkey")

	// Enroll before the flag is set again: the policy refuses it, and the approval stays.
	out, err := runAuthenticatorWithEnrollment(t, "enroll", newAuth)
	require.Error(t, err, out)
	assert.Contains(t, err.Error(), "SOFTWARE_AUTHENTICATOR_NOT_ALLOWED", "the flag is part of the policy")
	newRec, err := loadAuthenticatorRecord(context.Background(), store, newAuth)
	require.NoError(t, err)
	assert.False(t, newRec.Registered, "a refused enroll registers nothing")
	assert.Contains(t, c.accountGet(t, journeyAgent), "enrollment_key", "a refused enroll does not use up the approval")

	// 3. Root-scope operator: the flag again (tap).
	stdout, stderr, err = c.runAdmin(t, "account", "software-authenticator", journeyAgent, "--enabled=true")
	require.NoError(t, err, "account software-authenticator: %s", stderr)
	assert.Contains(t, stdout, "Software authenticator enabled for account: "+journeyAgent)

	// 4. Agent host: enroll the new authenticator in a live ceremony, with no link.
	out = runAgent(t, "enroll", newAuth)
	assert.Contains(t, out, fmt.Sprintf("Authenticator %q enrolled", newAuth))
	noLinkOrToken(t, "enroll output", out)
	newRec, err = loadAuthenticatorRecord(context.Background(), store, newAuth)
	require.NoError(t, err)
	assert.True(t, newRec.Registered)
	newID := base64.RawURLEncoding.EncodeToString(newRec.CredentialID)
	assert.Equal(t, []string{newID}, c.accountCredentialIDs(t, journeyAgent), "only the new key is on the account")

	// The agent signs in with the new authenticator and runs a permitted command; the old
	// one no longer works.
	c.agentReadsWorkflows(t, newAuth)
	assert.Len(t, c.credentialAudit(t, "web.passkey.login.success", newRec.CredentialID), 1,
		"the command ran on a passkey login of the new authenticator")
	ran, err := c.agentWorkflowList(t, journeyAgent)
	require.Error(t, err, "the old authenticator is refused: %s", ran.all())
	assert.Contains(t, err.Error(), "authenticator login failed", "its session ended with the reset and its passkey is gone")
	assert.NotContains(t, ran.stdout, journeyWorkflow, "the old authenticator reads nothing")

	assert.Equal(t, []string{
		"account:create POST /api/v1/accounts",
		"account:set-software-authenticator PUT /api/v1/accounts/" + journeyAgent + "/software-authenticator",
	}, c.sameHostTaps(t, tapsBefore), "the re-key and the flag were each approved with a tap")

	// The person-account reset is refused for the agent account and changes nothing.
	t.Run("account update --reset-credentials is refused", func(t *testing.T) {
		stdout, stderr, err := c.runAdmin(t, "account", "update", journeyAgent, "--reset-credentials")
		require.Error(t, err, "update --reset-credentials on an agent account: %s", stdout)
		assert.Contains(t, err.Error(), "ENROLLMENT_REQUEST_REQUIRED")
		assert.Contains(t, err.Error(), "cfg account create --username "+journeyAgent+" --enrollment-request-file <file> --reset-credentials")
		noLinkOrToken(t, "refused update stdout", stdout)
		noLinkOrToken(t, "refused update stderr", stderr)
		assert.Equal(t, []string{newID}, c.accountCredentialIDs(t, journeyAgent), "the refusal removed nothing")
		detail := c.accountDetail(t, journeyAgent)
		assert.Equal(t, true, detail["allow_software_authenticator"], "the refusal left the flag set")
		assert.Equal(t, false, detail["has_outstanding_enrollment_link"], "the refusal minted no link")
		c.agentReadsWorkflows(t, newAuth)
	})
}
