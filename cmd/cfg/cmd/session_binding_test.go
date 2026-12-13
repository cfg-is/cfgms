// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/credential"
	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// bindTestSession stores rec as the person's session, bound to a new device key held in
// the test store, and returns the key.
func bindTestSession(t *testing.T, rec *sessionRecord) *deviceKey {
	t.Helper()
	key := newTestDeviceKey(t)
	require.NoError(t, storeBoundSession(sessionTokenKey, rec, key))
	return key
}

// lostKeyMessage is the refusal to use a stored session whose device key is gone.
func lostKeyMessage(connection string) string {
	return "the stored session for " + connection + " cannot be used on this device: its device key is missing or unusable. " +
		`Sign in again with "cfg connect", "cfg login" or "cfg credential enrol".`
}

// bindEnv is a controller stub for device-bound sessions, an admin bundle that points
// at it and the stores `cfg connect` writes to, all in temporary locations.
type bindEnv struct {
	stub        *sessionStub
	certs       *testCerts
	srv         *httptest.Server
	store       *testSessionStore
	bundleFile  string
	defaultPath string // where the usual bundle lookup looks first
	configDir   string
	credDir     string
}

func newBindEnv(t *testing.T) *bindEnv {
	t.Helper()
	defaultPath := isolateBundleLookup(t)
	origSelection := authenticatorSelection
	t.Cleanup(func() { authenticatorSelection = origSelection })
	authenticatorSelection = ""
	t.Setenv(authenticatorEnvVar, "")
	t.Setenv("CFGMS_TLS_INSECURE", "")

	certs := generateConnectTestCerts(t, "")
	stub := newSessionStub()
	srv := startSessionServer(t, certs, stub)
	certs.clientCert.ControllerURL = srv.URL
	bundleFile := filepath.Join(t.TempDir(), "admin.bundle.yaml")
	require.NoError(t, certbundle.Write(bundleFile, certs.clientCert))

	store := newTestSessionStore()
	overrideSessionStore(t, store)
	configDir, err := userConfigDirFn()
	require.NoError(t, err)

	credDir := t.TempDir()
	ownByCurrentUser(t, credDir)
	origCredDir := credentialsDirFn
	credentialsDirFn = func() (string, error) { return credDir, nil }
	t.Cleanup(func() { credentialsDirFn = origCredDir })
	origUnlocker := credentialStoreUnlockerFn
	credentialStoreUnlockerFn = func(dir string) (credential.CredentialUnlocker, error) {
		return credential.NewMachineUnlocker(dir)
	}
	t.Cleanup(func() { credentialStoreUnlockerFn = origUnlocker })
	overrideConnectFlags(t)

	return &bindEnv{stub: stub, certs: certs, srv: srv, store: store, bundleFile: bundleFile, defaultPath: defaultPath,
		configDir: configDir, credDir: credDir}
}

// connect runs `cfg connect --bundle <file> --url <stub> --name name`.
func (e *bindEnv) connect(name string) error {
	connectBundlePath, connectURL, connectName = e.bundleFile, e.srv.URL, name
	var err error
	_ = captureStdoutQuiet(func() { err = runConnect(connectCmd, nil) })
	return err
}

// reconnect runs `cfg connect <name>`.
func (e *bindEnv) reconnect(name string) error {
	connectBundlePath, connectURL, connectName = "", "", ""
	var err error
	_ = captureStdoutQuiet(func() { err = runConnect(connectCmd, []string{name}) })
	return err
}

// command runs what every session command starts with, as a fresh process would: it
// resolves the credential from the stores and sends one request. It returns the status.
func (e *bindEnv) command() (int, error) {
	client, err := requireSessionOrBundleClient("", false, "")
	if err != nil {
		return 0, err
	}
	resp, err := client.doRequestWithContentType(context.Background(), http.MethodGet, "/api/v1/status", nil, "")
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// keyItems returns the device key items in the store.
func (e *bindEnv) keyItems() []string {
	var items []string
	for k := range e.store.secrets {
		if strings.HasPrefix(k, deviceKeyItemPrefix) {
			items = append(items, k)
		}
	}
	return items
}

func (e *bindEnv) record(t *testing.T) *sessionRecord {
	t.Helper()
	rec, err := loadSessionToken()
	require.NoError(t, err)
	require.NotNil(t, rec)
	return rec
}

func captureStdoutQuiet(fn func()) string {
	r, w, err := os.Pipe()
	if err != nil {
		fn()
		return ""
	}
	orig := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		var sb strings.Builder
		buf := make([]byte, 4096)
		for {
			n, rerr := r.Read(buf)
			sb.Write(buf[:n])
			if rerr != nil {
				break
			}
		}
		done <- sb.String()
	}()
	fn()
	_ = w.Close()
	os.Stdout = orig
	return <-done
}

// ── connect, reconnect, enrol ─────────────────────────────────────────────────────

func TestConnectBindsSessionToDeviceKeyAndEveryProcessUsesIt(t *testing.T) {
	e := newBindEnv(t)
	require.NoError(t, e.connect("bound"))

	issued := e.stub.requestsTo(http.MethodPost, "/api/v1/sessions")
	require.Len(t, issued, 1)
	assert.True(t, issued[0].hasProof, "the session request carries a proof")
	assert.Empty(t, issued[0].scheme, "an mTLS sign-in carries no Authorization header")
	require.NotEmpty(t, issued[0].thumbprint)

	rec := e.record(t)
	assert.Equal(t, issued[0].thumbprint, rec.KeyThumbprint)
	assert.Equal(t, issued[0].algorithm, rec.KeyAlgorithm)
	assert.Equal(t, deviceKeyAlgorithms[0], rec.KeyAlgorithm, "the strongest algorithm is used when accepted")
	assert.Equal(t, []string{deviceKeyItem(rec.KeyThumbprint)}, e.keyItems(), "one key item beside the record")

	for i := range 2 { // two "processes": each resolves the credential from the stores
		status, err := e.command()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		log := e.stub.requestLog()
		last := log[len(log)-1]
		assert.Equal(t, "DPoP", last.scheme, "process %d", i)
		assert.True(t, last.hasProof)
		assert.Equal(t, issued[0].thumbprint, last.thumbprint, "process %d uses the one key of the session", i)
	}
}

func TestBundleClientNotOpeningASessionSendsNoProof(t *testing.T) {
	e := newBindEnv(t)
	client, err := newClientFromBundleData(e.certs.clientCert, e.srv.URL, false, "")
	require.NoError(t, err)
	resp, err := client.doRequestWithContentType(context.Background(), http.MethodGet, "/api/v1/status", nil, "")
	require.NoError(t, err)
	_ = resp.Body.Close()
	log := e.stub.requestLog()
	require.Len(t, log, 1)
	assert.False(t, log[0].hasProof, "a bundle client that opens no session sends no proof")
}

func TestReconnectBindsAndStoresANewKey(t *testing.T) {
	e := newBindEnv(t)
	require.NoError(t, e.connect("again"))
	first := e.record(t).KeyThumbprint

	require.NoError(t, e.reconnect("again"))
	issued := e.stub.requestsTo(http.MethodPost, "/api/v1/sessions")
	require.Len(t, issued, 2)
	rec := e.record(t)
	assert.Equal(t, issued[1].thumbprint, rec.KeyThumbprint)
	assert.NotEqual(t, first, rec.KeyThumbprint, "every sign-in makes a new key")
	assert.Equal(t, []string{deviceKeyItem(rec.KeyThumbprint)}, e.keyItems(), "the replaced session's key item is removed")

	status, err := e.command()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	log := e.stub.requestLog()
	assert.Equal(t, rec.KeyThumbprint, log[len(log)-1].thumbprint)
}

func TestCredentialEnrolBindsSessionToDeviceKey(t *testing.T) {
	setupEnrolCredentialDirs(t)
	setCredentialEnrolFlags(t)
	capt := &enrolCapture{}
	srv := newEnrolFlowServer(t, "cr-bind", "collect-secret", capt, []func(w http.ResponseWriter){
		collectSuccessForCapture(t, capt, "-----BEGIN CERTIFICATE-----\nZmFrZS1jYS1ib2R5\n-----END CERTIFICATE-----\n"),
	})
	credentialEnrolToken, credentialEnrolURL, credentialEnrolName = "tok", srv.URL, "enrolled"

	require.NoError(t, runCredentialEnrol(credentialEnrolCmd, nil))

	issued := capt.sessions.requestsTo(http.MethodPost, "/api/v1/sessions")
	require.Len(t, issued, 1)
	require.True(t, issued[0].hasProof)
	rec, err := loadSessionToken()
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, issued[0].thumbprint, rec.KeyThumbprint)
	assert.Equal(t, issued[0].algorithm, rec.KeyAlgorithm)
	_, err = sessionDeviceKey(rec)
	assert.NoError(t, err, "the key of the stored session can be loaded")
	// The enrolment token and the collect secret are one-time credentials: no proof.
	assert.Empty(t, capt.sessions.requestsTo(http.MethodPost, "/api/v1/credential-requests/lodge"))
}

// ── login ─────────────────────────────────────────────────────────────────────────

func TestLoginBindsSessionToOneKeyForLodgeAndEveryCollect(t *testing.T) {
	setLoginFlags(t)
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "req-bind", "AAAA-BBBB", capt, []func(w http.ResponseWriter){
		collectLoginPending, collectLoginPending, collectLoginSuccess("sess-login-bind", strings.Repeat("L", 43)),
	})
	loginURL, loginName = srv.URL, "login-bound"

	_ = captureStdoutQuiet(func() { require.NoError(t, runLogin(loginCmd, nil)) })

	lodge, collect := capt.lodgeSeen(), capt.collectSeen()
	require.Len(t, lodge, 1)
	require.Len(t, collect, 3, "every collect poll carries a valid proof over the verifier")
	for _, c := range collect {
		assert.Equal(t, lodge[0], c, "lodge and every collect use the same key")
	}
	rec, err := loadSessionToken()
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, lodge[0].thumbprint, rec.KeyThumbprint)
	assert.Equal(t, lodge[0].algorithm, rec.KeyAlgorithm)
	_, err = sessionDeviceKey(rec)
	assert.NoError(t, err)
}

func TestLoginFallsBackToAcceptedAlgorithmBeforeAnythingIsShown(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, newTestSessionStore())
	overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	capt.proofs().setAlgorithms(dpop.AlgES256)
	srv := newLoginFlowServer(t, "req-alg", "CCCC-DDDD", capt, []func(w http.ResponseWriter){
		collectLoginSuccess("sess-login-alg", strings.Repeat("M", 43)),
	})
	loginURL, loginName = srv.URL, "login-alg"

	out := captureStdoutQuiet(func() { require.NoError(t, runLogin(loginCmd, nil)) })

	assert.Equal(t, 1, capt.lodgeRefused, "the stronger algorithm was refused once")
	assert.Equal(t, 1, strings.Count(out, "Code:"), "the user is shown one code: nothing was shown before the restart")
	lodge := capt.lodgeSeen()
	require.Len(t, lodge, 1)
	assert.Equal(t, dpop.AlgES256, lodge[0].algorithm)
	rec, err := loadSessionToken()
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, dpop.AlgES256, rec.KeyAlgorithm)
}

func TestLoginWithUnusableStoredKeyGoesOnAndReplacesTheRecord(t *testing.T) {
	setLoginFlags(t)
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	overrideLoginBrowserOpener(t)

	var hits int64
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(old.Close)
	require.NoError(t, storeSessionRecord(sessionTokenKey, &sessionRecord{
		Token: "prior", SessionID: "sess-prior", ControllerURL: old.URL, ConnectionName: "prior",
		AbsoluteExpiry: time.Now().Add(time.Hour),
	}))

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "req-replace", "EEEE-FFFF", capt, []func(w http.ResponseWriter){
		collectLoginSuccess("sess-login-new", strings.Repeat("N", 43)),
	})
	loginURL, loginName = srv.URL, "login-replace"

	_ = captureStdoutQuiet(func() { require.NoError(t, runLogin(loginCmd, nil)) })

	assert.Zero(t, atomic.LoadInt64(&hits), "nothing is sent with the token of a session whose key is gone")
	rec, err := loadSessionToken()
	require.NoError(t, err)
	require.NotNil(t, rec)
	assert.Equal(t, "sess-login-new", rec.SessionID)
	assert.NotEmpty(t, rec.KeyThumbprint)
}

// ── a session that cannot be stored ends with the command ─────────────────────────

func TestConnectWithNoKeychainRevokesTheSessionItIssued(t *testing.T) {
	e := newBindEnv(t)
	overrideSessionStore(t, nil)

	err := e.connect("nochip")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "store session token")
	assert.ErrorIs(t, err, errSessionStoreUnavailable)

	issued := e.stub.requestsTo(http.MethodPost, "/api/v1/sessions")
	require.Len(t, issued, 1)
	revokes := e.stub.requestsTo(http.MethodDelete, "/api/v1/sessions/sess-test-id")
	require.Len(t, revokes, 1, "the session just issued is revoked")
	assert.Equal(t, "DPoP", revokes[0].scheme)
	assert.Equal(t, issued[0].thumbprint, revokes[0].thumbprint, "with a proof of the key it was issued for")
	assert.Equal(t, http.StatusOK, revokes[0].status)
	e.stub.mu.Lock()
	defer e.stub.mu.Unlock()
	assert.Empty(t, e.stub.sessions, "no session is left on the controller")
}

// failingRecordStore fails the write of the session record only.
type failingRecordStore struct{ *testSessionStore }

func (s failingRecordStore) StoreSecret(ctx context.Context, req *interfaces.SecretRequest) error {
	if req.Key == sessionTokenKey {
		return errors.New("disk full")
	}
	return s.testSessionStore.StoreSecret(ctx, req)
}

func TestConnectWithFailingRecordWriteRevokesAndLeavesNoKeyItem(t *testing.T) {
	e := newBindEnv(t)
	overrideSessionStore(t, failingRecordStore{e.store})

	err := e.connect("full")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "store session token")
	assert.Contains(t, err.Error(), "disk full")

	revokes := e.stub.requestsTo(http.MethodDelete, "/api/v1/sessions/sess-test-id")
	require.Len(t, revokes, 1)
	assert.NotEmpty(t, revokes[0].thumbprint)
	assert.Empty(t, e.keyItems(), "no key item is left")
	assert.NotContains(t, e.store.secrets, sessionTokenKey)
}

func TestConnectRevokeFailureIsAddedToTheStoreError(t *testing.T) {
	e := newBindEnv(t)
	overrideSessionStore(t, nil)
	e.stub.setFailRevoke(true)

	err := e.connect("norevoke")
	require.Error(t, err)
	assert.ErrorIs(t, err, errSessionStoreUnavailable, "the original error is not hidden")
	assert.Contains(t, err.Error(), "could not be revoked")
}

func TestLoginWithNoKeychainRevokesTheSessionItCollected(t *testing.T) {
	setLoginFlags(t)
	overrideSessionStore(t, nil)
	overrideLoginBrowserOpener(t)

	capt := &loginFlowCapture{}
	srv := newLoginFlowServer(t, "req-nochip", "GGGG-HHHH", capt, []func(w http.ResponseWriter){
		collectLoginSuccess("sess-login-nochip", strings.Repeat("P", 43)),
	})
	loginURL, loginName = srv.URL, "login-nochip"

	var err error
	_ = captureStdoutQuiet(func() { err = runLogin(loginCmd, nil) })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to store session token")

	capt.mu.Lock()
	defer capt.mu.Unlock()
	require.Equal(t, []string{"DELETE /api/v1/sessions/sess-login-nochip"}, capt.revokes)
	require.Len(t, capt.lodgeProofs, 1)
	assert.Equal(t, capt.lodgeProofs[0], capt.revokeProofs[0], "the revoke carries a proof of the session's key")
}

func TestCredentialEnrolWithNoKeychainRevokesTheSessionItIssued(t *testing.T) {
	setupEnrolCredentialDirs(t)
	setCredentialEnrolFlags(t)
	overrideSessionStore(t, nil)
	capt := &enrolCapture{}
	srv := newEnrolFlowServer(t, "cr-nochip", "collect-secret", capt, []func(w http.ResponseWriter){
		collectSuccessForCapture(t, capt, "-----BEGIN CERTIFICATE-----\nZmFrZS1jYS1ib2R5\n-----END CERTIFICATE-----\n"),
	})
	credentialEnrolToken, credentialEnrolURL, credentialEnrolName = "tok", srv.URL, "enrol-nochip"

	err := runCredentialEnrol(credentialEnrolCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to store session token")

	issued := capt.sessions.requestsTo(http.MethodPost, "/api/v1/sessions")
	revokes := capt.sessions.requestsTo(http.MethodDelete, "/api/v1/sessions/sess-test-id")
	require.Len(t, issued, 1)
	require.Len(t, revokes, 1)
	assert.Equal(t, issued[0].thumbprint, revokes[0].thumbprint)
	// What enrol stores before the session step stays as it is.
	credStore, err := newCredentialStore()
	require.NoError(t, err)
	_, err = credStore.Load(context.Background(), "enrol-nochip")
	assert.NoError(t, err)
}

// ── a lost key ────────────────────────────────────────────────────────────────────

func TestSessionWithLostKeyIsNotUsedAndSendsNothing(t *testing.T) {
	e := newBindEnv(t)
	require.NoError(t, e.connect("lost"))
	generateTestBundleFile(t, e.defaultPath, e.srv.URL) // an admin bundle the lookup would find
	delete(e.store.secrets, deviceKeyItem(e.record(t).KeyThumbprint))
	before := len(e.stub.requestLog())

	status, err := e.command()

	require.Error(t, err)
	assert.Zero(t, status)
	assert.ErrorIs(t, err, errDeviceKeyUnusable)
	assert.Equal(t, lostKeyMessage("lost"), err.Error(), "one line, no silent fallback to the bundle")
	assert.Len(t, e.stub.requestLog(), before, "nothing was sent to the controller")
}

func TestSessionRecordFromBeforeBindingIsNotUsed(t *testing.T) {
	e := newBindEnv(t)
	generateTestBundleFile(t, e.defaultPath, e.srv.URL)
	require.NoError(t, storeSessionRecord(sessionTokenKey, &sessionRecord{
		Token: strings.Repeat("O", 43), SessionID: "sess-old", ControllerURL: e.srv.URL,
		ConnectionName: "legacy", AbsoluteExpiry: time.Now().Add(time.Hour),
	}))

	_, err := e.command()

	require.Error(t, err)
	assert.ErrorIs(t, err, errDeviceKeyUnusable)
	assert.Equal(t, lostKeyMessage("legacy"), err.Error())
	assert.Empty(t, e.stub.requestLog())
}

func TestExpiredSessionWithLostKeyFallsThroughToTheBundle(t *testing.T) {
	e := newBindEnv(t)
	generateTestBundleFile(t, e.defaultPath, e.srv.URL)
	require.NoError(t, storeSessionRecord(sessionTokenKey, &sessionRecord{
		Token: strings.Repeat("O", 43), SessionID: "sess-old", ControllerURL: e.srv.URL,
		ConnectionName: "expired", AbsoluteExpiry: time.Now().Add(-time.Hour),
	}))

	client, err := requireSessionOrBundleClient("", false, "")

	require.NoError(t, err)
	assert.False(t, client.holdsBearerSession(), "an expired record is no session")
}

func TestNamedBundleBypassesSessionWithLostKey(t *testing.T) {
	e := newBindEnv(t)
	require.NoError(t, e.connect("bypass"))
	delete(e.store.secrets, deviceKeyItem(e.record(t).KeyThumbprint))
	bundlePath = e.bundleFile

	client, err := requireSessionOrBundleClient("", false, "")

	require.NoError(t, err)
	assert.False(t, client.holdsBearerSession())
}

func TestDescribeExistingCliSessionIgnoresSessionWithLostKey(t *testing.T) {
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	overrideSessionStore(t, newTestSessionStore())
	require.NoError(t, storeSessionRecord(sessionTokenKey, &sessionRecord{
		Token: "t", SessionID: "s", ControllerURL: srv.URL, ConnectionName: "x", AbsoluteExpiry: time.Now().Add(time.Hour),
	}))

	assert.Empty(t, describeExistingCliSession(context.Background(), true, ""))
	assert.Zero(t, atomic.LoadInt64(&hits))
}

// ── disconnect ────────────────────────────────────────────────────────────────────

func TestDisconnectRevokesWithProofAndRemovesRecordAndKey(t *testing.T) {
	e := newBindEnv(t)
	require.NoError(t, e.connect("bye"))
	thumb := e.record(t).KeyThumbprint

	out := captureStdoutQuiet(func() { require.NoError(t, runDisconnect(disconnectCmd, nil)) })

	assert.Contains(t, out, `Disconnected from "bye".`)
	revokes := e.stub.requestsTo(http.MethodDelete, "/api/v1/sessions/sess-test-id")
	require.Len(t, revokes, 1)
	assert.Equal(t, "DPoP", revokes[0].scheme)
	assert.Equal(t, thumb, revokes[0].thumbprint)
	assert.Equal(t, http.StatusOK, revokes[0].status)
	assert.NotContains(t, e.store.secrets, sessionTokenKey)
	assert.Empty(t, e.keyItems())
}

func TestDisconnectWithLostKeySendsNothingAndRemovesLocalState(t *testing.T) {
	e := newBindEnv(t)
	require.NoError(t, e.connect("gone"))
	delete(e.store.secrets, deviceKeyItem(e.record(t).KeyThumbprint))
	before := len(e.stub.requestLog())

	var err error
	out := captureStdoutQuiet(func() { err = runDisconnect(disconnectCmd, nil) })

	require.NoError(t, err)
	assert.Len(t, e.stub.requestLog(), before, "no request is sent")
	assert.NotContains(t, e.store.secrets, sessionTokenKey)
	assert.Empty(t, e.keyItems())
	assert.Equal(t, 1, strings.Count(strings.TrimSpace(out), "\n")+1, "one line")
	assert.Contains(t, out, `Disconnected from "gone" locally: its device key is missing or unusable, so the session cannot be revoked from this device `+
		`and ends on the controller at its expiry (`)
	assert.Contains(t, out, ") unless an administrator revokes it.")
}

func TestDisconnectFailedRevokeKeepsRecordAndKey(t *testing.T) {
	e := newBindEnv(t)
	require.NoError(t, e.connect("retry"))
	e.stub.setFailRevoke(true)

	err := runDisconnect(disconnectCmd, nil)

	require.Error(t, err)
	assert.Contains(t, e.store.secrets, sessionTokenKey)
	assert.Len(t, e.keyItems(), 1)
}

// ── algorithm and clock ───────────────────────────────────────────────────────────

func TestConnectFallsBackToTheAlgorithmTheControllerAccepts(t *testing.T) {
	e := newBindEnv(t)
	e.stub.proofs().setAlgorithms(dpop.AlgES256)

	require.NoError(t, e.connect("es256"))

	issued := e.stub.requestsTo(http.MethodPost, "/api/v1/sessions")
	require.Len(t, issued, 2)
	assert.Equal(t, http.StatusUnauthorized, issued[0].status)
	assert.Equal(t, http.StatusCreated, issued[1].status)
	rec := e.record(t)
	assert.Equal(t, dpop.AlgES256, rec.KeyAlgorithm)
	assert.Equal(t, issued[1].thumbprint, rec.KeyThumbprint)
	assert.Len(t, e.keyItems(), 1, "the refused key was never stored")
	status, err := e.command()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
}

func TestConnectLearnsControllerClockAndKeepsItInTheRecord(t *testing.T) {
	e := newBindEnv(t)
	e.stub.proofs().setSkew(10 * time.Minute)

	require.NoError(t, e.connect("skewed"))

	rec := e.record(t)
	assert.InDelta(t, 600000, rec.ClockOffsetMS, 3000, "the offset is stored in milliseconds")
	before := len(e.stub.requestLog())
	status, err := e.command()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
	assert.Len(t, e.stub.requestLog(), before+1, "the next command needs exactly one request")
}

func TestRenewalKeepsKeyFieldsAndOffsetOfTheRecord(t *testing.T) {
	e := newBindEnv(t)
	e.stub.proofs().setSkew(10 * time.Minute)
	require.NoError(t, e.connect("renew"))
	before := e.record(t)
	renewed := strings.Repeat("R", 43)
	e.stub.renewNext(renewed)

	status, err := e.command()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)

	after := e.record(t)
	assert.Equal(t, renewed, after.Token, "the new token is written back")
	assert.Equal(t, before.KeyThumbprint, after.KeyThumbprint)
	assert.Equal(t, before.KeyAlgorithm, after.KeyAlgorithm)
	assert.Equal(t, before.ClockOffsetMS, after.ClockOffsetMS)
	assert.Len(t, e.keyItems(), 1)
	status, err = e.command()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status, "the renewed token works with the same key")
}

// ── what is stored ────────────────────────────────────────────────────────────────

func TestStoredRecordHoldsNoKeyMaterialAndNoFileIsWritten(t *testing.T) {
	e := newBindEnv(t)
	require.NoError(t, e.connect("clean"))
	rec := e.record(t)
	keyItem := e.store.secrets[deviceKeyItem(rec.KeyThumbprint)]
	require.NotEmpty(t, keyItem)

	raw := e.store.secrets[sessionTokenKey]
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(raw), &fields))
	assert.NotContains(t, raw, keyItem, "the record never contains the private key")
	assert.NotContains(t, raw, "PRIVATE KEY")
	for name := range fields {
		assert.NotContains(t, strings.ToLower(name), "private")
	}

	// The only files a connect writes are the connection registry and the encrypted
	// credential (and its encryptor's housekeeping): the key goes to the keychain only.
	for _, dir := range []string{e.configDir, e.credDir} {
		require.NoError(t, filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			data, rerr := os.ReadFile(path)
			require.NoError(t, rerr)
			assert.NotContains(t, string(data), keyItem, "%s holds key material", path)
			assert.NotContains(t, string(data), rec.KeyThumbprint, "%s names the device key", path)
			assert.NotContains(t, filepath.Base(path), "session", path)
			assert.NotContains(t, filepath.Base(path), "key", path)
			return nil
		}))
	}
	entries, err := os.ReadDir(filepath.Join(e.configDir, "cfgms"))
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	assert.Equal(t, []string{"connections.json"}, names)
}

// ── write-backs go to the record of their own session only ────────────────────────

func TestRenewedTokenIsNeverWrittenIntoAnotherSessionsRecord(t *testing.T) {
	cases := []struct {
		name string
		// replacement is the record another process stores while the command runs.
		replacement sessionRecord
	}{
		{"another session", sessionRecord{Token: strings.Repeat("S", 43), SessionID: "sess-two"}},
		{"same session id, another key", sessionRecord{Token: strings.Repeat("T", 43), SessionID: "sess-test-id"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newBindEnv(t)
			e.stub.proofs().setSkew(10 * time.Minute)
			require.NoError(t, e.connect("one"))
			// Process A: a client built from the stored session S1.
			clientA, err := requireSessionOrBundleClient("", false, "")
			require.NoError(t, err)
			require.True(t, clientA.holdsBearerSession())

			// Process B signs in: S2 with another key replaces the record.
			s2 := tc.replacement
			s2.ControllerURL, s2.ConnectionName, s2.AbsoluteExpiry = e.srv.URL, "two", time.Now().Add(time.Hour)
			s2.ClockOffsetMS = 4242
			bindTestSession(t, &s2)
			before := e.store.secrets[sessionTokenKey]
			require.NotEmpty(t, before)

			// A's next response carries a renewed S1 token (and a clock correction).
			e.stub.renewNext(strings.Repeat("U", 43))
			resp, err := clientA.doRequestWithContentType(context.Background(), http.MethodGet, "/api/v1/status", nil, "")
			require.NoError(t, err)
			_ = resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.NotEmpty(t, resp.Header.Get("X-Session-Token"), "the response did carry a renewed token")

			assert.Equal(t, before, e.store.secrets[sessionTokenKey], "the record of S2 is exactly as process B stored it")
		})
	}
}
