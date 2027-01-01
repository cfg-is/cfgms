// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #6143: use-time enforcement of the software-authenticator policy (ADR-021
// Amendment 10). A registered CFGMS software-authenticator credential stops working
// everywhere the moment softwareAuthenticatorPermitted turns false, while a credential
// with any other AAGUID on the same account is unaffected.
//
// Every component is real: the account and session stores, the tenant tree, the
// WebAuthn relying party, the ceremony handlers and the authentication middleware. The
// credentials are real ECDSA keys generated at test time; the "software" label is the
// AAGUID recorded on the stored credential, as at registration.

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
	"github.com/cfgis/cfgms/pkg/softauthn"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

const enfTenant = "msp-a"

// enfFixture is a server with the tenant tree, the relying party, the controller.cfg
// list naming enfTenant, and one enfTenant account (flag set) that holds the
// operator-payload and workflow-publish grants. Its credentials are injected as stored
// records: a CFGMS-AAGUID "software" credential, a zero-AAGUID "hardware" one, or both.
type enfFixture struct {
	server    *Server
	username  string
	accountID string
	rawToken  string // the account's enrollment token

	softKey, hwKey *ecdsa.PrivateKey
	softID, hwID   []byte

	counter uint32
	sess    int
	wfStore *workflow.WorkflowStore

	// deviceKey is the device key of the cfg --authenticator process that holds the
	// software credential: a login with that credential must prove it (ADR-014
	// Amendment 1, A1.1), and so must every request with the session it opens.
	deviceKey *ecdsa.PrivateKey
	// boundCookies holds the session cookies this fixture opened with a proof (bound to
	// deviceKey); cookieRequest sends a proof only with one of them, as cfg does, and
	// none with a browser session's cookie, as a browser does.
	boundCookies map[string]bool
}

func newEnfFixture(t *testing.T, withSoft, withHardware bool) *enfFixture {
	t.Helper()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	server.SetWebAuthn(wa)
	server.SetSoftwareAuthenticatorTenants([]string{enfTenant})
	server.fleetQuery = seededFleetQuery(makeSeedSteward("steward-1", "es-hv01", "linux", "amd64", "prod"))

	webCfg := session.Config{IdleTimeout: 60 * time.Minute, AbsoluteTimeout: 12 * time.Hour, GraceWindow: 30 * time.Second}
	webStore := session.NewMemStore(webCfg, time.Now)
	t.Cleanup(webStore.Close)
	server.SetWebSessionManager(session.NewManager(webCfg, webStore, time.Now))
	cliCfg := session.DefaultConfig()
	cliStore := session.NewMemStore(cliCfg, time.Now)
	t.Cleanup(cliStore.Close)
	server.SetSessionManager(session.NewManager(cliCfg, cliStore, time.Now))

	h, configStore := newTestWorkflowHandler(t)
	server.workflowHandler = h

	const username = "enforce-user"
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{
		Username:    username,
		TenantID:    enfTenant,
		Permissions: []string{OperatorPayloadSignGrant, workflow.PublishPermission},
	})
	require.Equal(t, http.StatusCreated, rec.Code, "create account: %s", rec.Body.String())
	var outer APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &outer))
	rawToken, _ := outer.Data.(map[string]interface{})["enrollment_magic_link"].(string)
	require.NotEmpty(t, rawToken)

	f := &enfFixture{
		server: server, username: username, rawToken: rawToken,
		wfStore:      workflow.NewWorkflowStore(configStore, enfTenant),
		deviceKey:    sbNewKey(t),
		boundCookies: map[string]bool{},
	}
	f.edit(t, func(a *account) {
		f.accountID = a.ID
		a.AllowSoftwareAuthenticator = true
		if withSoft {
			var pub []byte
			f.softKey, pub = webauthntest.NewKey(t)
			f.softID = []byte("enforce-soft-cred")
			a.Credentials = append(a.Credentials, WebAuthnCredential{
				ID: f.softID, PublicKey: pub, Label: "soft", RegisteredAt: time.Now(),
				AAGUID: append([]byte(nil), softauthn.AAGUID[:]...),
			})
		}
		if withHardware {
			var pub []byte
			f.hwKey, pub = webauthntest.NewKey(t)
			f.hwID = []byte("enforce-hardware-cred")
			a.Credentials = append(a.Credentials, WebAuthnCredential{
				ID: f.hwID, PublicKey: pub, Label: "hardware", RegisteredAt: time.Now(),
				AAGUID: make([]byte, 16),
			})
		}
	})
	return f
}

// edit applies mutate to the stored account as an administrator's direct record edit
// would, moving the record when the change moves it to another storage tenant, and
// drops the account cache.
func (f *enfFixture) edit(t *testing.T, mutate func(a *account)) {
	t.Helper()
	ctx := context.Background()
	a, err := f.server.loadAccountFromStore(ctx, f.username, "")
	require.NoError(t, err)
	require.NotNil(t, a)
	before := accountStorageTenant(a.TenantID)
	mutate(a)
	if after := accountStorageTenant(a.TenantID); after != before {
		require.NoError(t, f.server.secretStore.DeleteSecret(ctx, before+"/"+accountStoreKey(f.username)))
	}
	require.NoError(t, f.server.persistAccount(ctx, a, "test"))
	dropAccountCache(f.server)
}

// credential returns the key and ID of the software or the hardware credential.
func (f *enfFixture) credential(soft bool) (*ecdsa.PrivateKey, []byte) {
	if soft {
		return f.softKey, f.softID
	}
	return f.hwKey, f.hwID
}

func (f *enfFixture) principal() *Principal {
	return &Principal{ID: f.accountID, TenantID: enfTenant, Assurance: session.AssuranceStrong}
}

// signPrincipal is the principal the payload-sign ceremony runs as: the seeded steward
// belongs to no tenant, so the caller carries none (as in the other sign tests).
func (f *enfFixture) signPrincipal() *Principal {
	return &Principal{ID: f.accountID}
}

// assertion signs challenge with the chosen credential; the sign count always advances.
func (f *enfFixture) assertion(t *testing.T, soft bool, challenge string, opts ...webauthntest.Option) *bytes.Reader {
	t.Helper()
	key, id := f.credential(soft)
	f.counter++
	opts = append([]webauthntest.Option{webauthntest.WithSignCount(f.counter)}, opts...)
	return webauthntest.Assert(t, key, id, tvRPID, tvOrigin, challenge, opts...).Reader()
}

// publicKeyChallenge reads the challenge out of a begin response whose data is the
// WebAuthn request options ({"publicKey":{"challenge":...}}).
func publicKeyChallenge(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	opts, ok := resp.Data.(map[string]interface{})
	require.True(t, ok)
	pk, ok := opts["publicKey"].(map[string]interface{})
	require.True(t, ok)
	challenge, _ := pk["challenge"].(string)
	require.NotEmpty(t, challenge)
	return challenge
}

// enfMode is one way the policy stops permitting the account's software credential.
// restore undoes it (nil when it cannot be undone from a test).
type enfMode struct {
	name    string
	off     func(t *testing.T, f *enfFixture)
	restore func(t *testing.T, f *enfFixture)
}

func enfRestoreShape(t *testing.T, f *enfFixture) {
	f.edit(t, func(a *account) { a.TenantID, a.RootScope = enfTenant, false })
}

var (
	enfTenantRemoved = enfMode{"tenant removed from the list",
		func(_ *testing.T, f *enfFixture) { f.server.SetSoftwareAuthenticatorTenants(nil) },
		func(_ *testing.T, f *enfFixture) { f.server.SetSoftwareAuthenticatorTenants([]string{enfTenant}) }}
	enfFlagCleared = enfMode{"account flag cleared",
		func(t *testing.T, f *enfFixture) {
			f.edit(t, func(a *account) { a.AllowSoftwareAuthenticator = false })
		},
		func(t *testing.T, f *enfFixture) { f.edit(t, func(a *account) { a.AllowSoftwareAuthenticator = true }) }}
	// A root-scope account carrying the flag is a root agent account, whose credentials
	// are usable only with a recorded TPM attestation (Issue #6227). The credential with
	// another AAGUID is recorded as attested here so the mode still isolates the software
	// policy; TestRootAgentTPMEnforcement_* covers the unattested credential.
	enfRootScope = enfMode{"account becomes root scope",
		func(t *testing.T, f *enfFixture) {
			f.edit(t, func(a *account) {
				a.TenantID, a.RootScope = "", true
				for i := range a.Credentials {
					if !a.Credentials[i].isSoftwareAuthenticator() {
						a.Credentials[i].TPMAttestation = testTPMAttestation()
					}
				}
			})
		},
		enfRestoreShape}
	enfEmptyTenant = enfMode{"account tenant emptied",
		func(t *testing.T, f *enfFixture) { f.edit(t, func(a *account) { a.TenantID = "" }) },
		enfRestoreShape}
	enfRootTenant = enfMode{"account moved into the root tenant",
		func(t *testing.T, f *enfFixture) { f.edit(t, func(a *account) { a.TenantID = testRootTenantID }) },
		enfRestoreShape}
	enfRootUnresolved = enfMode{"root tenant unresolved",
		func(t *testing.T, f *enfFixture) {
			seedLegacyTopLevelTenant(t, f.server, "legacy-top")
			require.Empty(t, f.server.rootTenantID(context.Background()))
		}, nil}
)

// enfCeremonyModes are the modes every ceremony is exercised under. (An emptied tenant
// also takes away the account's own authority over the publish tenant, so it is covered
// by the session tests, where only the credential is in question.)
//
// The unresolved-root case is separate (TestSoftwareAuthenticatorEnforcement_UnresolvedRoot*):
// the tenant manager caches the root it resolved, so a server whose policy was already
// evaluated cannot be turned into one with an unresolvable root.
var enfCeremonyModes = []enfMode{enfTenantRemoved, enfFlagCleared, enfRootScope, enfRootTenant}

var enfSessionModes = []enfMode{enfTenantRemoved, enfFlagCleared, enfRootScope, enfEmptyTenant, enfRootTenant}

// ceremony runs one use of a credential and reports whether it was accepted.
type ceremony struct {
	name string
	run  func(t *testing.T, f *enfFixture, soft bool) bool
}

// passkeyLogin runs a passkey login with the software or the hardware credential, as
// cfg --authenticator or a browser does: a login with a credential that is a software
// authenticator carries a proof of the fixture's device key, any other carries none.
func (f *enfFixture) passkeyLogin(t *testing.T, soft bool) *httptest.ResponseRecorder {
	t.Helper()
	return f.passkeyLoginWith(t, soft)
}

// passkeyLoginWith is passkeyLogin with assertion options (a corrupt signature).
func (f *enfFixture) passkeyLoginWith(t *testing.T, soft bool, opts ...webauthntest.Option) *httptest.ResponseRecorder {
	t.Helper()
	return f.passkeyLoginProved(t, soft, f.loginProof(t, soft), opts...)
}

// loginProof is the DPoP header a login with the chosen credential carries: a proof of
// the device key when the stored credential is a software authenticator, else "".
func (f *enfFixture) loginProof(t *testing.T, soft bool) string {
	t.Helper()
	_, id := f.credential(soft)
	if !softwareCredential(f.storedAccount(t), id) {
		return ""
	}
	return sbProof(t, f.deviceKey, http.MethodPost, sbLoginPath, "")
}

// passkeyLoginProved runs a passkey login whose finish request carries the DPoP header
// proof ("" for none).
func (f *enfFixture) passkeyLoginProved(t *testing.T, soft bool, proof string, opts ...webauthntest.Option) *httptest.ResponseRecorder {
	t.Helper()
	const csrf = "pre-session-csrf"
	beginReq := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
	beginReq.AddCookie(&http.Cookie{Name: cookieCSRFPre, Value: csrf})
	beginReq.Header.Set(headerCSRFToken, csrf)
	begin := httptest.NewRecorder()
	f.server.handlePasskeyLoginBegin(begin, beginReq)
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	var ceremonyCookie *http.Cookie
	for _, c := range begin.Result().Cookies() {
		if c.Name == cookiePasskeyCeremony {
			ceremonyCookie = c
		}
	}
	require.NotNil(t, ceremonyCookie)

	opts = append([]webauthntest.Option{webauthntest.WithUserHandle([]byte(f.accountID))}, opts...)
	body := f.assertion(t, soft, publicKeyChallenge(t, begin), opts...)
	req := httptest.NewRequest(http.MethodPost, sbHost+sbLoginPath, body)
	req.AddCookie(ceremonyCookie)
	if proof != "" {
		req.Header.Set(dpop.HeaderName, proof)
	}
	rec := httptest.NewRecorder()
	f.server.handlePasskeyLoginFinish(rec, req)
	if cookie := sbSessionCookie(rec); proof != "" && cookie != "" {
		f.boundCookies[cookie] = true
	}
	return rec
}

// webLogin is sessEndLogin for a session this fixture's login with the credential cred
// opens: bound to the device key when cred is a software authenticator.
func (f *enfFixture) webLogin(t *testing.T, acct *account, cred []byte) *http.Cookie {
	t.Helper()
	var key *ecdsa.PrivateKey
	if softwareCredential(acct, cred) {
		key = f.deviceKey
	}
	cookie := sessEndLoginBound(t, f.server.webSessionManager, acct, key, cred)
	if key != nil {
		f.boundCookies[cookie.Value] = true
	}
	return cookie
}

// boundWebSessionID returns the ID of the one web session bound to the fixture's device key.
func (f *enfFixture) boundWebSessionID(t *testing.T) string {
	t.Helper()
	list, err := f.server.webSessionManager.List(context.Background())
	require.NoError(t, err)
	thumb := sbThumbprint(t, f.deviceKey)
	var ids []string
	for _, sess := range list {
		if sess.KeyThumbprint == thumb {
			ids = append(ids, sess.ID)
		}
	}
	require.Len(t, ids, 1, "one web session is bound to the device key")
	return ids[0]
}

// cookieRequest is sessEndRequest for a session this fixture opened: a session opened
// with a proof (the software credential, cfg --authenticator) carries a proof of the
// device key for the cookie; a browser session's cookie is sent alone, with no DPoP
// header.
func (f *enfFixture) cookieRequest(t *testing.T, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	if !f.boundCookies[cookie.Value] {
		return sessEndRequest(t, f.server, cookie)
	}
	return sessEndRequestProved(t, f.server, cookie, f.deviceKey)
}

func (f *enfFixture) webSessionID(t *testing.T) string {
	t.Helper()
	sess, _, err := f.server.webSessionManager.Issue(context.Background(), f.accountID, "web-login", enfTenant)
	require.NoError(t, err)
	return sess.ID
}

func (f *enfFixture) nextSessionKey() string {
	f.sess++
	return fmt.Sprintf("enforce-sess-%d", f.sess)
}

func (f *enfFixture) publishCall(t *testing.T, step, version, sessID string, body *bytes.Reader) *httptest.ResponseRecorder {
	t.Helper()
	if body == nil {
		body = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/workflows/publish-wf/versions/"+version+"/publish/"+step, body)
	req = withPrincipal(req, f.principal())
	req = mux.SetURLVars(req, map[string]string{"id": "publish-wf", "version": version})
	req = req.WithContext(context.WithValue(req.Context(), webSessionIDContextKey, sessID))
	rec := httptest.NewRecorder()
	if step == "begin" {
		f.server.handleWorkflowPublishBegin(rec, req)
	} else {
		f.server.handleWorkflowPublishFinish(rec, req)
	}
	return rec
}

// publish seeds a fresh workflow version and runs a publish ceremony over it with the
// chosen credential. It returns the version and whether the publish was accepted.
func (f *enfFixture) publish(t *testing.T, soft bool, version string) (*workflow.VersionedWorkflow, bool) {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	vw := &workflow.VersionedWorkflow{
		Workflow: workflow.Workflow{
			Name: "publish-wf", Version: version,
			Steps: []workflow.Step{{Name: "step1", Type: workflow.StepTypeTask}},
		},
		SemanticVersion: *sv,
	}
	require.NoError(t, f.wfStore.StoreWorkflow(context.Background(), vw))

	sessKey := f.nextSessionKey()
	begin := f.publishCall(t, "begin", version, sessKey, nil)
	if begin.Code != http.StatusOK {
		return vw, false
	}
	var resp struct {
		Data WorkflowPublishBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(begin.Body.Bytes(), &resp))
	challenge := resp.Data.Assertion.Response.Challenge.String()
	finish := f.publishCall(t, "finish", version, sessKey, f.assertion(t, soft, challenge, webauthntest.WithFlags(0x05)))
	if finish.Code != http.StatusOK {
		return vw, false
	}
	stored, err := f.wfStore.GetWorkflow(context.Background(), "publish-wf", *sv)
	require.NoError(t, err)
	require.NotNil(t, stored.Publication)
	return stored, true
}

func enfCeremonies() []ceremony {
	return []ceremony{
		{"passkey login", func(t *testing.T, f *enfFixture, soft bool) bool {
			return f.passkeyLogin(t, soft).Code == http.StatusOK
		}},
		{"presence begin/finish", func(t *testing.T, f *enfFixture, soft bool) bool {
			action := presenceActionBinding{
				Method: http.MethodPost, Path: "/api/v1/modules/approvals/test-address/approve",
				BodyHash: emptyBodyHashHex, PermissionID: "module:approve",
			}
			begin := doPresenceBeginWithAction(t, f.server, f.principal(), action)
			if begin.Code != http.StatusOK {
				return false
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/presence/finish",
				f.assertion(t, soft, publicKeyChallenge(t, begin)))
			req = withPrincipal(req, f.principal())
			rec := httptest.NewRecorder()
			f.server.handlePresenceFinish(rec, req)
			return rec.Code == http.StatusOK
		}},
		{"step-up elevate", func(t *testing.T, f *enfFixture, soft bool) bool {
			sessID := f.webSessionID(t)
			begin := doStepUpBegin(t, f.server, f.principal(), sessID)
			if begin.Code != http.StatusOK {
				return false
			}
			return doStepUpFinish(t, f.server, f.principal(), sessID,
				f.assertion(t, soft, publicKeyChallenge(t, begin))).Code == http.StatusOK
		}},
		{"operator-payload sign", func(t *testing.T, f *enfFixture, soft bool) bool {
			sessKey := f.nextSessionKey()
			begin := doSignBegin(t, f.server, f.signPrincipal(), sessKey, validBeginBody())
			if begin.Code != http.StatusOK {
				return false
			}
			var resp struct {
				Data OperatorPayloadSignBeginResponse `json:"data"`
			}
			require.NoError(t, json.Unmarshal(begin.Body.Bytes(), &resp))
			challenge := resp.Data.Assertion.Response.Challenge.String()
			return doSignFinish(t, f.server, f.signPrincipal(), sessKey,
				f.assertion(t, soft, challenge)).Code == http.StatusOK
		}},
		{"workflow publish", func(t *testing.T, f *enfFixture, soft bool) bool {
			f.sess++
			_, ok := f.publish(t, soft, fmt.Sprintf("1.%d.0", f.sess))
			return ok
		}},
		{"run-command WebAuthn proof (VerifyAssertion)", func(t *testing.T, f *enfFixture, soft bool) bool {
			key, id := f.credential(soft)
			exp := time.Now().Add(3 * time.Minute)
			env := operatorpayload.Envelope{
				Content: []byte("echo hello"), Shell: "bash", Targets: []string{"steward-1"},
				Nonce: "enforce-nonce", ExpiresAt: exp,
			}
			hash, err := operatorpayload.ChallengeHash(env)
			require.NoError(t, err)
			proof := actionProof(t, key, id, hash)
			ctx := context.WithValue(context.Background(), principalContextKey, f.principal())
			_, err = f.server.verifyCommandWebAuthn(ctx, env.Content, env.Shell, env.Targets, env.Nonce, exp, proof)
			return err == nil
		}},
		{"steward roster manifest", func(t *testing.T, f *enfFixture, soft bool) bool {
			_, id := f.credential(soft)
			entries, err := f.server.buildAuthorizedWebAuthnCredentials(context.Background())
			require.NoError(t, err)
			for _, e := range entries {
				if bytes.Equal(e.CredentialID, id) {
					return true
				}
			}
			return false
		}},
	}
}

// [REQUIRED TEST] With the policy on a software credential works in every ceremony;
// after the policy turns off the same call is refused (or the credential is absent from
// the roster), and a credential with another AAGUID on the same account is unaffected.
func TestSoftwareAuthenticatorEnforcement_CeremoniesRefuseTheCredentialOnceThePolicyIsOff(t *testing.T) {
	t.Parallel()
	for _, c := range enfCeremonies() {
		for _, mode := range enfCeremonyModes {
			t.Run(c.name+"/"+mode.name, func(t *testing.T) {
				f := newEnfFixture(t, true, true)
				require.True(t, c.run(t, f, true), "precondition: the software credential works while the policy is on")
				require.True(t, c.run(t, f, false), "precondition: the other credential works while the policy is on")

				mode.off(t, f)

				assert.False(t, c.run(t, f, true), "the software credential must be refused")
				assert.True(t, c.run(t, f, false), "a credential with another AAGUID must keep working")
			})
		}
	}
}

// [REQUIRED TEST] Unresolved root tenant: the software credential is refused in every
// ceremony, other credentials are unaffected.
func TestSoftwareAuthenticatorEnforcement_UnresolvedRootFailsClosed(t *testing.T) {
	t.Parallel()
	for _, c := range enfCeremonies() {
		t.Run(c.name, func(t *testing.T) {
			f := newEnfFixture(t, true, true)
			enfRootUnresolved.off(t, f)

			assert.False(t, c.run(t, f, true), "the software credential must be refused")
			assert.True(t, c.run(t, f, false), "a credential with another AAGUID must keep working")
		})
	}
}

// [REQUIRED TEST] Unresolved root tenant, sessions: a web session and a CLI-login
// session that rest on the software credential end; sessions resting on another
// credential of the same account do not.
func TestSoftwareAuthenticatorEnforcement_UnresolvedRootEndsSoftwareSessions(t *testing.T) {
	t.Parallel()
	f := newEnfFixture(t, true, true)
	ctx := context.Background()
	acct := f.storedAccount(t)
	softCookie := f.webLogin(t, acct, f.softID)
	hwCookie := f.webLogin(t, acct, f.hwID)
	_, softCLI, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, enfTenant, false, f.softID, nil)
	require.NoError(t, err)
	_, hwCLI, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, enfTenant, false, f.hwID, nil)
	require.NoError(t, err)
	enfRootUnresolved.off(t, f)

	requireSessionRevoked(t, f.cookieRequest(t, softCookie))
	requireSessionRevoked(t, cliBindRequest(t, f.server, softCLI))
	assert.Equal(t, http.StatusOK, f.cookieRequest(t, hwCookie).Code)
	assert.Equal(t, http.StatusOK, cliBindRequest(t, f.server, hwCLI).Code)
}

// A software-only account is refused outright (not even a NO_CREDENTIALS bypass).
func TestSoftwareAuthenticatorEnforcement_SoftwareOnlyAccountRefusedAtBegin(t *testing.T) {
	f := newEnfFixture(t, true, false)
	enfFlagCleared.off(t, f)

	rec := doStepUpBegin(t, f.server, f.principal(), f.webSessionID(t))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "NO_CREDENTIALS", errCode(t, rec.Body.Bytes()))

	rec = doPresenceBeginWithAction(t, f.server, f.principal(), presenceActionBinding{
		Method: http.MethodPost, Path: "/api/v1/x", BodyHash: emptyBodyHashHex, PermissionID: "module:approve"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())

	rec = doSignBegin(t, f.server, f.signPrincipal(), f.nextSessionKey(), validBeginBody())
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
}

// [REQUIRED TEST] A web session created by a software-authenticator login, and a
// CLI-login Bearer session approved with one, each end on their next request after the
// policy turns false. A web session proved with another credential survives.
func TestSoftwareAuthenticatorEnforcement_SessionsEndWhenThePolicyTurnsOff(t *testing.T) {
	t.Parallel()
	for _, mode := range enfSessionModes {
		t.Run("web session/"+mode.name, func(t *testing.T) {
			f := newEnfFixture(t, true, true)
			login := f.passkeyLogin(t, true)
			require.Equal(t, http.StatusOK, login.Code, login.Body.String())
			var cookie *http.Cookie
			for _, c := range login.Result().Cookies() {
				if c.Name == cookieWebSession {
					cookie = c
				}
			}
			require.NotNil(t, cookie)
			acct, err := f.server.getAccountByID(context.Background(), f.accountID)
			require.NoError(t, err)
			hwCookie := f.webLogin(t, acct, f.hwID)
			require.Equal(t, http.StatusOK, f.cookieRequest(t, cookie).Code, "precondition: the session works")
			softSessionID := f.boundWebSessionID(t)

			mode.off(t, f)

			requireSessionRevoked(t, f.cookieRequest(t, cookie))
			// The session is device-bound, so Validate without a proof would fail anyway:
			// look the record up by ID instead.
			_, err = f.server.webSessionManager.GetByID(context.Background(), softSessionID)
			assert.Error(t, err, "the refused session must be revoked, not just refused once")
			assert.Equal(t, http.StatusOK, f.cookieRequest(t, hwCookie).Code,
				"a session proved with another credential keeps working")
		})

		t.Run("cli-login session/"+mode.name, func(t *testing.T) {
			f := newEnfFixture(t, true, true)
			ctx := context.Background()
			_, soft, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, enfTenant, false, f.softID, nil)
			require.NoError(t, err)
			_, hw, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, enfTenant, false, f.hwID, nil)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, cliBindRequest(t, f.server, soft).Code, "precondition: the session works")

			mode.off(t, f)

			requireSessionRevoked(t, cliBindRequest(t, f.server, soft))
			_, err = f.server.sessionManager.Validate(ctx, soft)
			assert.Error(t, err, "the refused CLI session must be revoked")
			assert.Equal(t, http.StatusOK, cliBindRequest(t, f.server, hw).Code,
				"a CLI session approved with another credential keeps working")
		})
	}
}

// [REQUIRED TEST] A software-only account whose policy is off cannot enroll a new
// credential through the zero-authenticator exemption and keeps an authenticator count
// of 0, which confines a cookie session to the routes the confinement exempts.
func TestSoftwareAuthenticatorEnforcement_SoftwareOnlyAccountDoesNotOpenTheZeroAuthenticatorPath(t *testing.T) {
	t.Parallel()
	f := newEnfFixture(t, true, false)
	enfFlagCleared.off(t, f)

	t.Run("enrollment-token route", func(t *testing.T) {
		begin := doEnrollBegin(t, f.server, f.rawToken)
		if begin.Code != http.StatusOK {
			return // refused before the ceremony: nothing was enrolled either
		}
		key, _ := webauthntest.NewKey(t)
		reg := webauthntest.Register(t, key, []byte("enforce-new-cred"), tvRPID, tvOrigin, publicKeyChallenge(t, begin))
		rec := doEnrollFinish(t, f.server, f.rawToken, reg.Reader())
		assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		assert.Equal(t, "ALREADY_ENROLLED", errCode(t, rec.Body.Bytes()))

		stored := f.storedAccount(t)
		assert.Len(t, stored.Credentials, 1, "no credential was added")
	})

	t.Run("authenticator count and confinement", func(t *testing.T) {
		acct, err := f.server.getAccountByID(context.Background(), f.accountID)
		require.NoError(t, err)
		require.Len(t, acct.Credentials, 1, "the stored credential is untouched")

		refreshed, ok := f.server.sessionPrincipalRefresh(&Principal{ID: f.accountID, AccountBound: true}, false)(context.Background())
		require.True(t, ok)
		assert.Zero(t, refreshed.AuthenticatorCount)

		req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil)
		ctx := context.WithValue(req.Context(), principalContextKey, refreshed)
		ctx = context.WithValue(ctx, cookieAuthContextKey, true)
		rec := httptest.NewRecorder()
		reached := false
		f.server.enrollmentConfinementMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			reached = true
		})).ServeHTTP(rec, req.WithContext(ctx))
		assert.False(t, reached)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Equal(t, "ENROLLMENT_REQUIRED", errCode(t, rec.Body.Bytes()))
	})

	t.Run("another credential on the account still counts", func(t *testing.T) {
		g := newEnfFixture(t, true, true)
		enfFlagCleared.off(t, g)
		refreshed, ok := g.server.sessionPrincipalRefresh(&Principal{ID: g.accountID, AccountBound: true}, false)(context.Background())
		require.True(t, ok)
		assert.Equal(t, 1, refreshed.AuthenticatorCount)
	})
}

func (f *enfFixture) storedAccount(t *testing.T) *account {
	t.Helper()
	a, err := f.server.loadAccountFromStore(context.Background(), f.username, "")
	require.NoError(t, err)
	require.NotNil(t, a)
	return a
}

// [REQUIRED TEST] A stored workflow publication signed by a software credential stops
// verifying when the policy is off, and verifies again when it is back on.
func TestSoftwareAuthenticatorEnforcement_StoredPublicationFollowsThePolicy(t *testing.T) {
	t.Parallel()
	for _, mode := range []enfMode{enfTenantRemoved, enfFlagCleared, enfRootScope, enfRootTenant} {
		t.Run(mode.name, func(t *testing.T) {
			f := newEnfFixture(t, true, true)
			soft, ok := f.publish(t, true, "1.0.0")
			require.True(t, ok)
			hw, ok := f.publish(t, false, "1.1.0")
			require.True(t, ok)
			verify := func(vw *workflow.VersionedWorkflow) error {
				return f.server.VerifyWorkflowPublication(context.Background(), enfTenant, vw)
			}
			require.NoError(t, verify(soft), "precondition: verifies while the policy is on")
			require.NoError(t, verify(hw))

			mode.off(t, f)
			assert.Error(t, verify(soft), "a publication signed by the software credential stops verifying")
			assert.NoError(t, verify(hw), "a publication signed by another credential keeps verifying")

			mode.restore(t, f)
			assert.NoError(t, verify(soft), "it verifies again when the policy is back on")
		})
	}
}

// While the root tenant cannot be resolved, a publication signed by a software credential
// could not be checked (workflow.ErrPublicationCheckUnavailable), which is not a finding
// against it; one signed by another credential of the same account keeps verifying. With
// the policy off the first one does not verify and nothing was unavailable.
func TestSoftwareAuthenticatorEnforcement_PublicationWhileTheRootIsUnresolved(t *testing.T) {
	t.Parallel()
	f := newEnfFixture(t, true, true)
	soft, ok := f.publish(t, true, "1.0.0")
	require.True(t, ok)
	hw, ok := f.publish(t, false, "1.1.0")
	require.True(t, ok)
	verify := func(vw *workflow.VersionedWorkflow) error {
		return f.server.VerifyWorkflowPublication(context.Background(), enfTenant, vw)
	}
	// The publishing resolved the root and the manager keeps it: a new manager over the same
	// tenants has not resolved it.
	tenants, ok := testTenantStores.Load(f.server.tenantManager)
	require.True(t, ok)
	f.server.tenantManager = tenant.NewManager(tenants.(tenant.Store), nil)
	testTenantStores.Store(f.server.tenantManager, tenants)
	enfRootUnresolved.off(t, f)
	err := verify(soft)
	assert.ErrorIs(t, err, workflow.ErrPublicationInvalid)
	assert.ErrorIs(t, err, workflow.ErrPublicationCheckUnavailable)
	_, err = f.server.publishedContentHash(context.Background(), enfTenant, soft)
	assert.ErrorIs(t, err, errPinnedVersionUnreadable, "which a trigger's fire refuses as authorization_unavailable")
	assert.NoError(t, verify(hw))
	changed := *hw.Publication
	changed.Signature = soft.Publication.Signature
	hw.Publication = &changed
	assert.NotErrorIs(t, verify(hw), workflow.ErrPublicationCheckUnavailable, "a wrong signature of another credential is a finding")
	assert.ErrorIs(t, verify(hw), workflow.ErrPublicationInvalid)
	enfFlagCleared.off(t, f)
	assert.NotErrorIs(t, verify(soft), workflow.ErrPublicationCheckUnavailable, "whatever the root is, the account may not use it")
	assert.ErrorIs(t, verify(soft), workflow.ErrPublicationInvalid)

	g := newEnfFixture(t, true, true)
	soft, ok = g.publish(t, true, "1.0.0")
	require.True(t, ok)
	enfFlagCleared.off(t, g)
	err = g.server.VerifyWorkflowPublication(context.Background(), enfTenant, soft)
	assert.ErrorIs(t, err, workflow.ErrPublicationInvalid)
	assert.NotErrorIs(t, err, workflow.ErrPublicationCheckUnavailable)
}

// [REQUIRED TEST] An account that registered a software credential while tenant-scoped
// and is then changed to a shape the policy never permits loses use of it at once and
// its sessions end.
func TestSoftwareAuthenticatorEnforcement_AccountShapeChangeEndsUse(t *testing.T) {
	t.Parallel()
	for _, mode := range []enfMode{enfRootScope, enfEmptyTenant, enfRootTenant} {
		t.Run(mode.name, func(t *testing.T) {
			f := newEnfFixture(t, true, false)
			login := f.passkeyLogin(t, true)
			require.Equal(t, http.StatusOK, login.Code, login.Body.String())
			var cookie *http.Cookie
			for _, c := range login.Result().Cookies() {
				if c.Name == cookieWebSession {
					cookie = c
				}
			}
			require.NotNil(t, cookie)

			mode.off(t, f)

			requireSessionRevoked(t, f.cookieRequest(t, cookie))
			assert.NotEqual(t, http.StatusOK, f.passkeyLogin(t, true).Code, "the credential cannot log in again")
		})
	}
}

// The credential is still listed and can still be revoked while the policy is off.
func TestSoftwareAuthenticatorEnforcement_StillListedAndRevocableWhilePolicyIsOff(t *testing.T) {
	f := newEnfFixture(t, true, true)
	enfTenantRemoved.off(t, f)

	rec := doListCredentials(t, f.server, f.username)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	b64 := base64.RawURLEncoding.EncodeToString
	assert.Contains(t, rec.Body.String(), b64(f.softID), "the software credential is still listed")
	assert.Contains(t, rec.Body.String(), b64(f.hwID))

	rec = doRevokeCredential(t, f.server, f.username, b64(f.softID))
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	stored := f.storedAccount(t)
	require.Len(t, stored.Credentials, 1)
	assert.Equal(t, f.hwID, stored.Credentials[0].ID)
}

// The stored credential is never deleted by a refusal: a use that is refused, and a use
// by another credential that persists the sign count, both leave it on the account.
func TestSoftwareAuthenticatorEnforcement_RefusalAndPersistKeepTheStoredCredential(t *testing.T) {
	t.Parallel()
	f := newEnfFixture(t, true, true)
	enfFlagCleared.off(t, f)

	require.NotEqual(t, http.StatusOK, f.passkeyLogin(t, true).Code)
	sessKey := f.nextSessionKey()
	begin := doSignBegin(t, f.server, f.signPrincipal(), sessKey, validBeginBody())
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	var resp struct {
		Data OperatorPayloadSignBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(begin.Body.Bytes(), &resp))
	finish := doSignFinish(t, f.server, f.signPrincipal(), sessKey,
		f.assertion(t, false, resp.Data.Assertion.Response.Challenge.String()))
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())

	stored := f.storedAccount(t)
	require.Len(t, stored.Credentials, 2, "the sign-count write kept the software credential")
	assert.True(t, stored.hasSoftwareCredential())
	assert.False(t, stored.AllowSoftwareAuthenticator, "the write did not touch the administrator's flag")

	enfFlagCleared.restore(t, f)
	// The refused login above counted against the throttles; clear them so only the
	// policy decides.
	f.server.passkeyLoginThrottle.Range(func(k, _ any) bool {
		f.server.passkeyLoginThrottle.Delete(k)
		return true
	})
	login := f.passkeyLogin(t, true)
	assert.Equal(t, http.StatusOK, login.Code, "the credential works again when the policy is back on: %s", login.Body.String())
}

func TestPermittedAccountView(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newEnfFixture(t, true, true)
	acct := f.storedAccount(t)

	t.Run("permitted: the account itself", func(t *testing.T) {
		view, err := f.server.permittedAccountView(ctx, acct)
		require.NoError(t, err)
		assert.Same(t, acct, view)
	})

	t.Run("not permitted: a copy without software credentials, original untouched", func(t *testing.T) {
		f.server.SetSoftwareAuthenticatorTenants(nil)
		view, err := f.server.permittedAccountView(ctx, acct)
		require.NoError(t, err)
		require.NotSame(t, acct, view)
		require.Len(t, view.Credentials, 1)
		assert.Equal(t, f.hwID, view.Credentials[0].ID)
		assert.Len(t, acct.Credentials, 2, "the original keeps both credentials")
	})

	t.Run("unresolved root: fails closed with the error", func(t *testing.T) {
		g := newEnfFixture(t, true, true)
		enfRootUnresolved.off(t, g)
		view, err := g.server.permittedAccountView(ctx, g.storedAccount(t))
		assert.ErrorIs(t, err, errRootTenantUnresolved)
		require.Len(t, view.Credentials, 1)
		assert.False(t, view.Credentials[0].isSoftwareAuthenticator())
	})

	t.Run("no software credential: no policy lookup, same account", func(t *testing.T) {
		g := newEnfFixture(t, false, true)
		enfRootUnresolved.off(t, g)
		a := g.storedAccount(t)
		view, err := g.server.permittedAccountView(ctx, a)
		require.NoError(t, err, "an account without a software credential never reaches the root lookup")
		assert.Same(t, a, view)
	})

	t.Run("nil account", func(t *testing.T) {
		view, err := f.server.permittedAccountView(ctx, nil)
		require.NoError(t, err)
		assert.Nil(t, view)
	})
}

// --- Issue #6225: a software authenticator on a dedicated root-scope agent account
// (ADR-021 Amendment 11) ---

// testTPMAttestation is the record the controller stores for a credential whose TPM
// attestation it verified at registration.
func testTPMAttestation() *TPMAttestationRecord {
	return &TPMAttestationRecord{
		EKManufacturer: "id:4D534654", EKModel: "id:00000000", EKFirmware: "id:20260101",
		EKIssuer: "CN=acme-corp ek ca", EKSerial: "1a2b3c", EKPublicSHA256: "00ff", VerifiedAt: time.Now().UTC(),
	}
}

// newAgentFixture is the enforcement fixture with its account turned into a root-scope
// agent account: root scope, the flag set, one TPM-attested CFGMS software credential,
// the root-agent setting on. A second, tenant-scoped software account is not part of it; see
// TestRootAgentEnforcement_TenantSoftwareAccountIsUnaffectedByTheSetting.
func newAgentFixture(t *testing.T) *enfFixture {
	t.Helper()
	f := newEnfFixture(t, true, false)
	f.edit(t, func(a *account) {
		a.TenantID, a.RootScope = "", true
		a.Permissions = nil
		for i := range a.Credentials {
			a.Credentials[i].TPMAttestation = testTPMAttestation()
		}
	})
	f.server.SetSoftwareAuthenticatorRootAgentAccounts(true)
	return f
}

// agentPrincipal is the principal the presence and step-up handlers see for the agent.
func (f *enfFixture) agentPrincipal() *Principal {
	return &Principal{ID: f.accountID, GlobalScope: true, RootScoped: true, AccountBound: true, RootAgent: true, Assurance: session.AssuranceStrong}
}

// presenceToken runs the presence ceremony for action with the agent's software
// credential and returns the response; the token is in the body of a 200.
func (f *enfFixture) presenceFinish(t *testing.T, action presenceActionBinding, soft bool) *httptest.ResponseRecorder {
	t.Helper()
	return f.presenceFinishAs(t, f.agentPrincipal(), action, soft)
}

// presenceFinishAs is presenceFinish for the principal p (a tenant account rather than
// the root agent).
func (f *enfFixture) presenceFinishAs(t *testing.T, p *Principal, action presenceActionBinding, soft bool) *httptest.ResponseRecorder {
	t.Helper()
	begin := doPresenceBeginWithAction(t, f.server, p, action)
	if begin.Code != http.StatusOK {
		return begin
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/presence/finish",
		f.assertion(t, soft, publicKeyChallenge(t, begin)))
	req = withPrincipal(req, p)
	rec := httptest.NewRecorder()
	f.server.handlePresenceFinish(rec, req)
	return rec
}

var agentModuleApproveAction = presenceActionBinding{
	Method: http.MethodPost, Path: "/api/v1/modules/approvals/test-address/approve",
	BodyHash: emptyBodyHashHex, PermissionID: "module:approve",
}

// agentBearer issues a CLI-login Bearer session bound to the agent's software credential
// and elevates it with that credential, so it carries phishing-resistant assurance.
func (f *enfFixture) agentBearer(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	sess, _, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, "", false, f.softID, nil)
	require.NoError(t, err)
	_, token, err := f.server.sessionManager.Elevate(ctx, sess.ID, f.softID, "")
	require.NoError(t, err)
	return token
}

// agentRequest sends one request through the real router as the agent.
func (f *enfFixture) agentRequest(t *testing.T, token, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)
	return rec
}

// tapAs runs the presence ceremony as p with the account's software credential for exactly
// this request (method, path, body, permission) and returns the presence token it mints,
// as `cfg --authenticator` does through the step-up handler.
func (f *enfFixture) tapAs(t *testing.T, p *Principal, method, path, body, permissionID string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	rec := f.presenceFinishAs(t, p, presenceActionBinding{
		Method: method, Path: path, BodyHash: hex.EncodeToString(sum[:]), PermissionID: permissionID,
	}, true)
	require.Equal(t, http.StatusOK, rec.Code, "presence ceremony: %s", rec.Body.String())
	var resp struct {
		Data map[string]interface{} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	token, _ := resp.Data["presence_token"].(string)
	require.NotEmpty(t, token, "the ceremony returns a presence token")
	return token
}

// tappedRequest is agentRequest with a presence token the software authenticator minted
// as p for exactly this request.
func (f *enfFixture) tappedRequest(t *testing.T, p *Principal, token, method, path, body, permissionID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(presenceTokenHeader, f.tapAs(t, p, method, path, body, permissionID))
	rec := httptest.NewRecorder()
	f.server.router.ServeHTTP(rec, req)
	return rec
}

// agentTappedRequest is tappedRequest as the root agent.
func (f *enfFixture) agentTappedRequest(t *testing.T, token, method, path, body, permissionID string) *httptest.ResponseRecorder {
	t.Helper()
	return f.tappedRequest(t, f.agentPrincipal(), token, method, path, body, permissionID)
}

// [REQUIRED TEST] The agent logs in by passkey, completes the presence ceremony and
// receives a presence token; a presence-gated request without the token gets the 401
// presence challenge.
func TestRootAgentEnforcement_LoginPresenceAndGatedRoute(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)

	login := f.passkeyLogin(t, true)
	require.Equal(t, http.StatusOK, login.Code, login.Body.String())

	rec := f.presenceFinish(t, agentModuleApproveAction, true)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data map[string]interface{} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	token, _ := resp.Data["presence_token"].(string)
	assert.NotEmpty(t, token, "a presence token is returned")

	bearer := f.agentBearer(t)
	gated := f.agentRequest(t, bearer, http.MethodPost, "/api/v1/modules/approvals/test-address/approve", "")
	require.Equal(t, http.StatusUnauthorized, gated.Code, gated.Body.String())
	assert.Contains(t, gated.Header().Get("WWW-Authenticate"), `presence="required"`)
	assert.Contains(t, gated.Header().Get("WWW-Authenticate"), `permission="module:approve"`)

	// With the token the request passes the presence gate: module:approve is in the
	// allowlist, so it is neither 401 nor 403. (The approval itself is proven by #6151.)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/modules/approvals/test-address/approve", nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set(presenceTokenHeader, token)
	out := httptest.NewRecorder()
	f.server.router.ServeHTTP(out, req)
	assert.NotEqual(t, http.StatusUnauthorized, out.Code, out.Body.String())
	assert.NotEqual(t, http.StatusForbidden, out.Code, out.Body.String())
}

// [REQUIRED TEST] Every way the policy can stop permitting the agent's credential
// refuses the next login and presence attempt, audited as denied with the policy
// reason; the stored credential stays.
func TestRootAgentEnforcement_RevocationRefusesNextUse(t *testing.T) {
	t.Parallel()
	modes := []enfMode{
		{"setting switched off",
			func(_ *testing.T, f *enfFixture) { f.server.SetSoftwareAuthenticatorRootAgentAccounts(false) },
			func(_ *testing.T, f *enfFixture) { f.server.SetSoftwareAuthenticatorRootAgentAccounts(true) }},
		enfFlagCleared,
		{"non-software credential added",
			func(t *testing.T, f *enfFixture) {
				f.edit(t, func(a *account) {
					_, pub := webauthntest.NewKey(t)
					a.Credentials = append(a.Credentials, WebAuthnCredential{
						ID: []byte("added-human"), PublicKey: pub, Label: "hardware", RegisteredAt: time.Now(), AAGUID: make([]byte, 16),
					})
				})
			}, nil},
		{"admin certificate bound",
			func(t *testing.T, f *enfFixture) {
				f.edit(t, func(a *account) { a.CertBindings = []CertBinding{{Serial: "77", Fingerprint: "fp"}} })
			}, nil},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			f := newAgentFixture(t)
			require.Equal(t, http.StatusOK, f.passkeyLogin(t, true).Code, "precondition: login works")
			require.Equal(t, http.StatusOK, f.presenceFinish(t, agentModuleApproveAction, true).Code, "precondition: presence works")

			mode.off(t, f)

			assert.NotEqual(t, http.StatusOK, f.passkeyLogin(t, true).Code, "the next login is refused")
			assert.NotEqual(t, http.StatusOK, f.presenceFinish(t, agentModuleApproveAction, true).Code, "the next presence attempt is refused")

			var denied int
			for _, e := range f.markedEvents(t) {
				if e.Result == business.AuditResultDenied && e.Details[auditKeyReason] == auditReasonSoftwareAuthenticatorPolicy {
					denied++
					assert.Equal(t, true, e.Details[auditKeyRootScope], "a root agent's refusal is told from tenant use")
				}
			}
			assert.GreaterOrEqual(t, denied, 1, "the refusal is audited as denied with the policy reason")

			stored := f.storedAccount(t)
			require.Len(t, stored.Credentials, map[bool]int{true: 2, false: 1}[mode.name == "non-software credential added"])
			assert.True(t, stored.hasSoftwareCredential(), "the stored software credential is not deleted")
		})
	}
}

// With the setting turned off and on again the same credential works again.
func TestRootAgentEnforcement_SettingBackOnRestoresUse(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.server.SetSoftwareAuthenticatorRootAgentAccounts(false)
	assert.NotEqual(t, http.StatusOK, f.passkeyLogin(t, true).Code)
	f.server.SetSoftwareAuthenticatorRootAgentAccounts(true)
	assert.Equal(t, http.StatusOK, f.passkeyLogin(t, true).Code)
}

// A tenant-scoped software account follows the tenant list and the flag only: the
// root-agent setting is not consulted in either direction.
func TestRootAgentEnforcement_TenantSoftwareAccountIsUnaffectedByTheSetting(t *testing.T) {
	t.Parallel()
	for _, setting := range []bool{true, false} {
		t.Run(fmt.Sprintf("root agent setting %v", setting), func(t *testing.T) {
			f := newEnfFixture(t, true, false)
			f.server.SetSoftwareAuthenticatorRootAgentAccounts(setting)
			assert.Equal(t, http.StatusOK, f.passkeyLogin(t, true).Code)
			begin := doPresenceBeginWithAction(t, f.server, f.principal(), agentModuleApproveAction)
			assert.Equal(t, http.StatusOK, begin.Code, begin.Body.String())

			enfTenantRemoved.off(t, f)
			f.server.SetSoftwareAuthenticatorRootAgentAccounts(!setting)
			assert.NotEqual(t, http.StatusOK, f.passkeyLogin(t, true).Code, "the tenant list still governs a tenant account")
		})
	}
}

// [REQUIRED TEST] Through the real router a flagged root agent session is refused
// (403, audited with the software-authenticator marker, root_scope and a reason) on the
// routes outside the allowlist and succeeds on an allowlisted one.
func TestRootAgentEnforcement_RouterRefusesOutsideTheAllowlist(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	bearer := f.agentBearer(t)

	refused := []struct {
		name, method, path, body string
	}{
		{"set the software-authenticator flag", http.MethodPut, "/api/v1/accounts/other-user/software-authenticator", `{"enabled":false}`},
		{"register a credential", http.MethodPost, "/api/v1/accounts/other-user/webauthn/register/begin", ""},
		{"approve a credential request with the root-scope marker", http.MethodPost, "/api/v1/credential-requests/req-1/approve", `{"grant_root_scope_marker":true}`},
		{"grant a tenant crossing", http.MethodPost, "/api/v1/tenants/msp-a/access-grants", `{}`},
		{"create an API key", http.MethodPost, "/api/v1/api-keys", `{"name":"k","permissions":["steward:list"]}`},
		{"create an RBAC role", http.MethodPost, "/api/v1/rbac/roles", `{"name":"r"}`},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			rec := f.agentRequest(t, bearer, tt.method, tt.path, tt.body)
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, rec.Body.Bytes()))
		})
	}

	// One audit event per refusal, each marked.
	var events []*business.AuditEntry
	require.NoError(t, f.server.auditManager.Flush(context.Background()))
	all, err := f.server.auditManager.QueryEntries(context.Background(), &business.AuditFilter{Actions: []string{"authorization.root_agent_denied"}})
	require.NoError(t, err)
	events = append(events, all...)
	require.Len(t, events, len(refused))
	for _, e := range events {
		assert.Equal(t, business.AuditResultDenied, e.Result)
		assert.Equal(t, true, e.Details[auditKeySoftwareAuthenticator], "the session was opened with a software credential")
		assert.Equal(t, true, e.Details[auditKeyRootScope])
		assert.Equal(t, reasonRootAgentPermissionNotAllowed, e.Details[auditKeyReason])
		assert.NotEmpty(t, e.Details["permission_id"])
	}

	t.Run("an allowlisted route succeeds", func(t *testing.T) {
		rec := f.agentRequest(t, bearer, http.MethodPost, "/api/v1/tenants",
			`{"id":"agent-tenant","name":"agent-tenant","parent_id":"`+testRootTenantID+`"}`)
		assert.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		list := f.agentRequest(t, bearer, http.MethodGet, "/api/v1/tenants", "")
		assert.Equal(t, http.StatusOK, list.Code, list.Body.String())
	})

	t.Run("the allowlist does not skip the tenant crossing boundary", func(t *testing.T) {
		rec := f.agentRequest(t, bearer, http.MethodPost, "/api/v1/tenants",
			`{"id":"agent-below","name":"agent-below","parent_id":"msp-a"}`)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "tenant_crossing_required", "creating below root needs a crossing")
	})
}

// A human root account (no flag) on the same router keeps full admin: the route that
// refuses the agent for lack of the permission is not refused for that reason here.
func TestRootAgentEnforcement_HumanRootAccountOnTheSameRoutesIsNotLimited(t *testing.T) {
	f := newEnfFixture(t, false, true)
	f.edit(t, func(a *account) {
		a.TenantID, a.RootScope, a.AllowSoftwareAuthenticator = "", true, false
		a.Permissions = nil
	})
	ctx := context.Background()
	sess, _, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, "", false, f.hwID, nil)
	require.NoError(t, err)
	_, token, err := f.server.sessionManager.Elevate(ctx, sess.ID, f.hwID, "")
	require.NoError(t, err)

	for _, path := range []string{"/api/v1/api-keys", "/api/v1/rbac/roles"} {
		rec := f.agentRequest(t, token, http.MethodPost, path, `{"name":"r","permissions":["steward:list"]}`)
		assert.NotEqual(t, http.StatusForbidden, rec.Code, "%s: %s", path, rec.Body.String())
	}
	list := f.agentRequest(t, token, http.MethodGet, "/api/v1/tenants", "")
	assert.Equal(t, http.StatusOK, list.Code, list.Body.String())
}

// [REQUIRED TEST] POST /accounts through the real router: a root agent creates a new
// tenant-scoped account where it needs no crossing, and a tenant below root still gets
// the tenant-crossing challenge (the allowlist does not skip crossing).
func TestRootAgentEnforcement_AccountCreateThroughTheRouter(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	bearer := f.agentBearer(t)

	// account:create needs a presence tap; the agent's software authenticator answers it.
	const create = "account:create"
	untapped := f.agentRequest(t, bearer, http.MethodPost, "/api/v1/accounts",
		`{"username":"agent-untapped","tenant_id":"`+testRootTenantID+`"}`)
	require.Equal(t, http.StatusUnauthorized, untapped.Code, untapped.Body.String())
	assert.Contains(t, untapped.Header().Get("WWW-Authenticate"), `permission="account:create"`)

	ok := f.agentTappedRequest(t, bearer, http.MethodPost, "/api/v1/accounts",
		`{"username":"agent-made","tenant_id":"`+testRootTenantID+`","permissions":["steward:list"]}`, create)
	require.Equal(t, http.StatusCreated, ok.Code, ok.Body.String())
	assert.Contains(t, ok.Body.String(), "enrollment_magic_link")

	below := f.agentTappedRequest(t, bearer, http.MethodPost, "/api/v1/accounts",
		`{"username":"agent-made-below","tenant_id":"client-1"}`, create)
	assert.Equal(t, http.StatusUnauthorized, below.Code, below.Body.String())
	assert.Contains(t, below.Body.String(), "tenant_crossing_required")

	minted := f.agentTappedRequest(t, bearer, http.MethodPost, "/api/v1/accounts", `{"username":"agent-root-2","root_scope":true}`, create)
	assert.Equal(t, http.StatusForbidden, minted.Code, minted.Body.String())
	assert.Equal(t, errCodeRootAgentLimited, errCode(t, minted.Body.Bytes()))
}

// A successful use of the agent's software credential is marked and carries
// root_scope: true, so root agent use is told from tenant use in the audit trail.
func TestRootAgentEnforcement_SuccessfulUseIsMarkedRootScope(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	require.Equal(t, http.StatusOK, f.passkeyLogin(t, true).Code)
	require.Equal(t, http.StatusOK, f.presenceFinish(t, agentModuleApproveAction, true).Code)

	var presence *business.AuditEntry
	for _, e := range f.markedEvents(t) {
		if e.Action == presenceAuditActionSuccess {
			presence = e
		}
	}
	require.NotNil(t, presence)
	assert.Equal(t, true, presence.Details[auditKeySoftwareAuthenticator])
	assert.Equal(t, true, presence.Details[auditKeyRootScope])

	// A tenant account's event carries no root_scope.
	tenantFixture := newEnfFixture(t, true, false)
	require.Equal(t, http.StatusOK, tenantFixture.passkeyLogin(t, true).Code)
	for _, e := range tenantFixture.markedEvents(t) {
		assert.NotContains(t, e.Details, auditKeyRootScope)
	}
}

// --- Issue #6227: a root agent account's credential is usable only with a recorded TPM
// attestation (ADR-021 Amendment 12) ---

// newAttestationFixture is a root agent account holding two credentials that both carry
// the CFGMS AAGUID: the "software" one (f.softID) with a recorded TPM attestation, and the
// "hardware" one (f.hwID) without, as a credential registered before the requirement or
// by a client that did not attest would be. The root-agent setting is on.
func newAttestationFixture(t *testing.T) *enfFixture {
	t.Helper()
	f := newEnfFixture(t, true, true)
	f.edit(t, func(a *account) {
		a.TenantID, a.RootScope = "", true
		a.Permissions = nil
		for i := range a.Credentials {
			a.Credentials[i].AAGUID = append([]byte(nil), softauthn.AAGUID[:]...)
			a.Credentials[i].TPMAttestation = nil
			if bytes.Equal(a.Credentials[i].ID, f.softID) {
				a.Credentials[i].TPMAttestation = testTPMAttestation()
			}
		}
	})
	f.server.SetSoftwareAuthenticatorRootAgentAccounts(true)
	return f
}

// [REQUIRED TEST] On a root agent account a credential without tpm_attestation cannot
// log in, give presence, step up or sign (nor publish, prove a run command or appear in
// the steward roster), whatever its AAGUID; a TPM-attested credential on the same account
// works in every one of them.
func TestRootAgentTPMEnforcement_UnattestedCredentialIsRefusedEverywhere(t *testing.T) {
	t.Parallel()
	for _, c := range enfCeremonies() {
		t.Run(c.name, func(t *testing.T) {
			f := newAttestationFixture(t)
			assert.True(t, c.run(t, f, true), "the TPM-attested credential works")
			assert.False(t, c.run(t, f, false), "the credential without a TPM attestation is refused")
		})
	}
}

// The trigger is the account, not the AAGUID: a credential that claims any other AAGUID is
// refused just the same on a root agent account.
func TestRootAgentTPMEnforcement_AAGUIDDoesNotMatter(t *testing.T) {
	t.Parallel()
	for _, c := range enfCeremonies() {
		t.Run(c.name, func(t *testing.T) {
			f := newEnfFixture(t, false, true) // one credential with the zero AAGUID
			f.edit(t, func(a *account) {
				a.TenantID, a.RootScope = "", true
				a.Permissions = nil
			})
			f.server.SetSoftwareAuthenticatorRootAgentAccounts(true)
			assert.False(t, c.run(t, f, false), "an unattested credential with another AAGUID is refused")

			f.edit(t, func(a *account) { a.Credentials[0].TPMAttestation = testTPMAttestation() })
			assert.True(t, c.run(t, f, false), "recording the attestation makes it usable")
		})
	}
}

// Turning the root-agent setting off must not relax the requirement: the account flag is
// the trigger, so an unattested credential stays refused (the policy refuses it too).
func TestRootAgentTPMEnforcement_SettingOffDoesNotRelaxIt(t *testing.T) {
	t.Parallel()
	f := newAttestationFixture(t)
	f.server.SetSoftwareAuthenticatorRootAgentAccounts(false)
	assert.NotEqual(t, http.StatusOK, f.passkeyLogin(t, false).Code)
	assert.NotEqual(t, http.StatusOK, f.passkeyLogin(t, true).Code)
	assert.True(t, rootAgentSession(f.storedAccount(t)), "the account is still a root agent account")
}

// Each refused use is audited as denied with the reason, marked root_scope, and the
// stored credential is still on the account.
func TestRootAgentTPMEnforcement_RefusalsAreAuditedAndTheCredentialStays(t *testing.T) {
	f := newAttestationFixture(t)
	require.NotEqual(t, http.StatusOK, f.passkeyLogin(t, false).Code)
	require.False(t, enfCeremonies()[1].run(t, f, false), "presence")
	require.False(t, enfCeremonies()[2].run(t, f, false), "step-up")

	denied := map[string]bool{}
	for _, e := range f.markedEvents(t) {
		if e.Result == business.AuditResultDenied && e.Details[auditKeyReason] == auditReasonTPMAttestationMissing {
			denied[e.Action] = true
			assert.Equal(t, true, e.Details[auditKeyRootScope])
			assert.Equal(t, base64URLID(f.hwID), e.Details[auditKeyCredentialID])
		}
	}
	assert.True(t, denied["web.passkey.login.failure"], "login refusal is audited")
	assert.True(t, denied[presenceAuditActionFailure], "presence refusal is audited")
	assert.True(t, denied[stepUpAuditActionFailure], "step-up refusal is audited")

	stored := f.storedAccount(t)
	require.Len(t, stored.Credentials, 2, "the unattested credential is not deleted")

	rec := doListCredentials(t, f.server, f.username)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), base64URLID(f.hwID), "it is still listed")
	assert.Contains(t, rec.Body.String(), `"tpm_attested":false`)
	assert.Contains(t, rec.Body.String(), `"tpm_attested":true`)
}

// A stale unattested credential makes the account "already enrolled" for the enrollment
// link, so a human root caller revokes it to re-register: it stays revocable.
func TestRootAgentTPMEnforcement_UnattestedCredentialIsStillRevocable(t *testing.T) {
	f := newAttestationFixture(t)

	rec := doRevokeCredential(t, f.server, f.username, base64URLID(f.hwID))
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	stored := f.storedAccount(t)
	require.Len(t, stored.Credentials, 1)
	assert.Equal(t, f.softID, stored.Credentials[0].ID, "the attested credential is untouched")
}

// A web session and a CLI-login session that rest on an unattested credential end; those
// resting on the attested credential do not.
func TestRootAgentTPMEnforcement_SessionsOnAnUnattestedCredentialEnd(t *testing.T) {
	f := newAttestationFixture(t)
	ctx := context.Background()
	acct := f.storedAccount(t)
	attestedWeb := f.webLogin(t, acct, f.softID)
	unattestedWeb := f.webLogin(t, acct, f.hwID)
	_, attestedCLI, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, "", false, f.softID, nil)
	require.NoError(t, err)
	_, unattestedCLI, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, "", false, f.hwID, nil)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, f.cookieRequest(t, attestedWeb).Code)
	assert.Equal(t, http.StatusOK, cliBindRequest(t, f.server, attestedCLI).Code)
	requireSessionRevoked(t, f.cookieRequest(t, unattestedWeb))
	requireSessionRevoked(t, cliBindRequest(t, f.server, unattestedCLI))
}

// Only usable credentials count toward the authenticator count.
func TestRootAgentTPMEnforcement_AuthenticatorCount(t *testing.T) {
	f := newAttestationFixture(t)
	refresh := func() int {
		p, ok := f.server.sessionPrincipalRefresh(&Principal{ID: f.accountID, AccountBound: true}, false)(context.Background())
		require.True(t, ok)
		return p.AuthenticatorCount
	}
	assert.Equal(t, 1, refresh(), "the unattested credential does not count")

	f.edit(t, func(a *account) {
		for i := range a.Credentials {
			a.Credentials[i].TPMAttestation = nil
		}
	})
	assert.Zero(t, refresh(), "no attested credential: the zero-authenticator confinement applies")
}

func TestRootAgentTPMEnforcement_PermittedAccountView(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAttestationFixture(t)
	acct := f.storedAccount(t)

	view, err := f.server.permittedAccountView(ctx, acct)
	require.NoError(t, err)
	require.NotSame(t, acct, view)
	require.Len(t, view.Credentials, 1)
	assert.Equal(t, f.softID, view.Credentials[0].ID)
	assert.Len(t, acct.Credentials, 2, "the stored record keeps both")

	t.Run("every credential attested: the account itself", func(t *testing.T) {
		g := newAgentFixture(t)
		a := g.storedAccount(t)
		v, err := g.server.permittedAccountView(ctx, a)
		require.NoError(t, err)
		assert.Same(t, a, v)
	})

	t.Run("a human root account with the same credentials is not subject to it", func(t *testing.T) {
		g := newEnfFixture(t, false, true)
		g.edit(t, func(a *account) {
			a.TenantID, a.RootScope, a.AllowSoftwareAuthenticator = "", true, false
		})
		a := g.storedAccount(t)
		v, err := g.server.permittedAccountView(ctx, a)
		require.NoError(t, err)
		assert.Same(t, a, v)
		assert.Equal(t, 1, a.usableCredentialCount(true))
	})
}

// [REQUIRED TEST] Human passkeys and tenant-scoped software authenticators are
// unchanged: they register with attestation none and log in, and their begin options do
// not request direct attestation and carry no cfgmsTpm member.
func TestRootAgentTPMEnforcement_OtherAccountsAreUnchanged(t *testing.T) {
	t.Parallel()
	notDirect := func(t *testing.T, begin *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
		var resp struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		require.NoError(t, json.Unmarshal(begin.Body.Bytes(), &resp))
		assert.NotContains(t, resp.Data, "cfgmsTpm", "no TPM challenge for this account")
		var opts struct {
			Attestation string `json:"attestation"`
		}
		require.NoError(t, json.Unmarshal(resp.Data["publicKey"], &opts))
		assert.NotEqual(t, "direct", opts.Attestation, "the attestation preference is the library default")
	}

	registerAndLogin := func(t *testing.T, f *enfFixture, soft bool) {
		t.Helper()
		begin := doBegin(t, f.server, f.username)
		notDirect(t, begin)
		key, _ := webauthntest.NewKey(t)
		credID := []byte("registered-in-test-0123456789ab")
		var reg *webauthntest.Registration
		if soft {
			reg = webauthntest.Register(t, key, credID, tvRPID, tvOrigin, publicKeyChallenge(t, begin), webauthntest.WithCFGMSAAGUID())
		} else {
			reg = webauthntest.Register(t, key, credID, tvRPID, tvOrigin, publicKeyChallenge(t, begin))
		}
		rec := doFinish(t, f.server, f.username, reg.Reader())
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

		stored := f.storedAccount(t)
		require.Len(t, stored.Credentials, 1)
		assert.False(t, stored.Credentials[0].tpmAttested(), "no TPM attestation is recorded or required")
		assert.Equal(t, soft, stored.Credentials[0].isSoftwareAuthenticator())

		f.softKey, f.softID, f.hwKey, f.hwID = key, credID, key, credID
		login := f.passkeyLogin(t, soft)
		assert.Equal(t, http.StatusOK, login.Code, login.Body.String())
	}

	t.Run("human passkey, human root account", func(t *testing.T) {
		f := newEnfFixture(t, false, false)
		f.edit(t, func(a *account) { a.TenantID, a.RootScope, a.AllowSoftwareAuthenticator = "", true, false })
		registerAndLogin(t, f, false)
	})
	t.Run("human passkey, tenant account", func(t *testing.T) {
		f := newEnfFixture(t, false, false)
		f.edit(t, func(a *account) { a.AllowSoftwareAuthenticator = false })
		registerAndLogin(t, f, false)
	})
	t.Run("tenant-scoped software authenticator with the encrypted store", func(t *testing.T) {
		f := newEnfFixture(t, false, false) // tenant listed, flag set
		registerAndLogin(t, f, true)
	})
}

// handlers' two begin handlers and two finish handlers share the helpers: the one
// per-ceremony direct-attestation option has a single non-test call site.
func TestPreferDirectAttestationHasOneCallSite(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	var sites []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		require.NoError(t, err)
		for i, line := range strings.Split(string(src), "\n") {
			if strings.Contains(line, "PreferDirectAttestation") && !strings.HasPrefix(strings.TrimSpace(line), "//") {
				sites = append(sites, fmt.Sprintf("%s:%d", name, i+1))
			}
		}
	}
	assert.Len(t, sites, 1, "PreferDirectAttestation call sites: %v", sites)
	assert.True(t, len(sites) == 1 && strings.HasPrefix(sites[0], "tpm_attestation.go:"), "it lives in tpm_attestation.go: %v", sites)
}
