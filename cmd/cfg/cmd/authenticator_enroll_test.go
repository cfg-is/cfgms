// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	legacytpm "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/legacy/tpm2/credactivation"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/pkg/softauthn"
)

// testEnrollAccount is the account the enrollment tests approve a key for.
const testEnrollAccount = "agent-1-acme"

// testEnrollTenant is the tenant the enrollment tests build their requests for.
const testEnrollTenant = "acme-corp"

// testEnrollScope is the tenant binding of a request for testEnrollTenant.
var testEnrollScope = softauthn.EnrollmentScope{TenantID: testEnrollTenant}

// enrollTestServer is a TLS test server for the approved-key enrollment routes. It runs
// the real go-webauthn registration verification and applies the checks of the
// controller's routes (features/controller/api/enroll_key.go): the three enrollment
// headers, an approval for exactly that account and credential, a ceremony keyed by the
// nonce header, proof of possession by "packed" self or "tpm" attestation, and the
// registered key being the approved key. The controller's own tests drive the real
// routes; this server lets the cfg client be driven end to end over TLS.
type enrollTestServer struct {
	srv *httptest.Server
	wa  *webauthn.WebAuthn
	// origin is the WebAuthn origin the records are bound to. The connection URL is the
	// test server's IP address, which is not a valid RP ID, so the RP ID and origin use a
	// name and the record's controller URL (srv.URL) is what the client connects to.
	origin string

	mu        sync.Mutex
	requests  int
	headers   []http.Header
	sessions  map[string]webauthn.SessionData
	finishRaw []byte
	finishURL string
	format    string // attestation format of the last finish body
	refuse    bool   // finish answers the software-authenticator policy refusal
	// rootAgent makes finish require a "tpm" attestation, as the controller does for a
	// root agent account (enrollKeyProofReason): any other format is refused with
	// ENROLLMENT_PROOF_REQUIRED.
	rootAgent  bool
	registered *webauthn.Credential
	// approval is the key an administrator approved; nil until approve is called.
	approval *testApproval
	// tpm, when set, makes the begin route behave as the controller does for a
	// TPM-aware begin (see tpmPolicy); nil leaves begin as it always was.
	tpm *tpmPolicy
	// reportScope, when set, is the tenant binding begin reports instead of the
	// approval's; omitScope makes begin report none.
	reportScope *softauthn.EnrollmentScope
	omitScope   bool
}

// testApproval is an approved enrollment key: the account, its tenant binding, the
// credential ID and the fingerprint of the public key.
type testApproval struct {
	account     string
	scope       softauthn.EnrollmentScope
	credID      []byte
	fingerprint string
}

func newEnrollTestServer(t *testing.T) *enrollTestServer {
	t.Helper()
	es := &enrollTestServer{sessions: map[string]webauthn.SessionData{}}
	es.srv = httptest.NewTLSServer(http.HandlerFunc(es.handle))
	t.Cleanup(es.srv.Close)

	u, err := url.Parse(es.srv.URL)
	require.NoError(t, err)
	es.origin = "https://" + testAuthRPID + ":" + u.Port()
	es.wa, err = webauthn.New(&webauthn.Config{
		RPID:          testAuthRPID,
		RPDisplayName: "CFGMS test",
		RPOrigins:     []string{es.origin},
	})
	require.NoError(t, err)
	return es
}

// approve records the approval an administrator's account create makes, for an account
// in testEnrollTenant.
func (es *enrollTestServer) approve(account string, credID []byte, fingerprint string) {
	es.approveIn(account, testEnrollScope, credID, fingerprint)
}

// approveIn is approve for an account in the tenant (or root scope) scope names.
func (es *enrollTestServer) approveIn(account string, scope softauthn.EnrollmentScope, credID []byte, fingerprint string) {
	es.mu.Lock()
	defer es.mu.Unlock()
	es.approval = &testApproval{account: account, scope: scope, credID: append([]byte(nil), credID...), fingerprint: fingerprint}
}

// approveRequest approves the key of the enrollment request text for an account in the
// tenant the request names, as the controller does on `POST /api/v1/accounts` with an
// enrollment_request.
func (es *enrollTestServer) approveRequest(t *testing.T, text string) *softauthn.EnrollmentRequest {
	t.Helper()
	req, err := softauthn.ParseEnrollmentRequest(text)
	require.NoError(t, err)
	es.approveIn(req.Account, req.Scope(), req.CredentialID, req.Fingerprint)
	return req
}

// beginScope adds the "cfgmsEnrollment" member the controller's begin carries: the
// tenant binding of the approved account (or reportScope), or none with omitScope.
func (es *enrollTestServer) beginScope(data any) any {
	if es.omitScope {
		return data
	}
	scope := es.approval.scope
	if es.reportScope != nil {
		scope = *es.reportScope
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return data
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return data
	}
	member := map[string]any{}
	if scope.RootScope {
		member["root_scope"] = true
	} else {
		member["tenant_id"] = scope.TenantID
	}
	m["cfgmsEnrollment"] = member
	return m
}

func (es *enrollTestServer) requestCount() int {
	es.mu.Lock()
	defer es.mu.Unlock()
	return es.requests
}

func writeTestAPIError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

// approved reports whether the request's headers name the approved account and credential.
func (es *enrollTestServer) approved(r *http.Request) bool {
	credID, err := base64.RawURLEncoding.DecodeString(r.Header.Get(enrollmentCredentialHeaderName))
	return es.approval != nil && err == nil &&
		r.Header.Get(enrollmentAccountHeaderName) == es.approval.account &&
		bytes.Equal(credID, es.approval.credID)
}

// coseFingerprint is the fingerprint of the P-256 key in a COSE public key.
func coseFingerprint(cose []byte) string {
	parsed, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return ""
	}
	ec, ok := parsed.(webauthncose.EC2PublicKeyData)
	if !ok {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{
		Curve: elliptic.P256(), X: new(big.Int).SetBytes(ec.XCoord), Y: new(big.Int).SetBytes(ec.YCoord),
	})
	if err != nil {
		return ""
	}
	return softauthn.KeyFingerprint(der)
}

func (es *enrollTestServer) handle(w http.ResponseWriter, r *http.Request) {
	es.mu.Lock()
	defer es.mu.Unlock()
	es.requests++
	es.headers = append(es.headers, r.Header.Clone())
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	nonceRaw, err := base64.RawURLEncoding.DecodeString(r.Header.Get(enrollmentCeremonyHeaderName))
	if err != nil || len(nonceRaw) < 16 || len(nonceRaw) > 64 {
		writeTestAPIError(w, http.StatusBadRequest, "INVALID_ENROLLMENT_CEREMONY", "X-Enrollment-Ceremony header is required")
		return
	}
	nonce := r.Header.Get(enrollmentCeremonyHeaderName)
	if r.Header.Get("X-Enrollment-Token") != "" || !es.approved(r) {
		writeTestAPIError(w, http.StatusUnauthorized, "ENROLLMENT_KEY_NOT_APPROVED", "Enrollment key is not approved")
		return
	}
	user := &authTestUser{}
	switch r.URL.Path {
	case enrollBeginPath:
		reqBody, _ := io.ReadAll(r.Body)
		var challenge map[string]any
		if es.tpm != nil {
			var refusal *tpmRefusal
			if challenge, refusal = es.tpm.begin(reqBody); refusal != nil {
				writeTestAPIError(w, refusal.status, refusal.code, refusal.message)
				return
			}
		}
		creation, session, err := es.wa.BeginRegistration(user,
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				UserVerification:   protocol.VerificationRequired,
				ResidentKey:        protocol.ResidentKeyRequirementRequired,
				RequireResidentKey: protocol.ResidentKeyRequired(),
			}))
		if err != nil {
			writeTestAPIError(w, http.StatusInternalServerError, "WEBAUTHN_BEGIN_ERROR", "begin failed")
			return
		}
		es.sessions[nonce] = *session
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": es.beginScope(withTPMChallenge(creation, challenge))})
	case enrollFinishPath:
		es.finish(w, r, user, nonce)
	default:
		http.NotFound(w, r)
	}
}

func (es *enrollTestServer) finish(w http.ResponseWriter, r *http.Request, user *authTestUser, nonce string) {
	session, ok := es.sessions[nonce]
	delete(es.sessions, nonce)
	if !ok {
		writeTestAPIError(w, http.StatusBadRequest, "NO_ACTIVE_ENROLLMENT", "No active enrollment session")
		return
	}
	raw := new(bytes.Buffer)
	_, _ = raw.ReadFrom(r.Body)
	es.finishRaw = raw.Bytes()
	es.finishURL = r.URL.String()
	if es.tpm != nil {
		es.tpm.finish(es.finishRaw)
	}
	if parsed, err := protocol.ParseCredentialCreationResponseBytes(es.finishRaw); err == nil {
		es.format = parsed.Response.AttestationObject.Format
	}
	r.Body = readCloser{bytes.NewReader(es.finishRaw)}
	cred, err := es.wa.FinishRegistration(user, session, r)
	if err != nil {
		writeTestAPIError(w, http.StatusBadRequest, "WEBAUTHN_VERIFY_ERROR", "WebAuthn verification failed")
		return
	}
	if es.rootAgent && es.format != "tpm" {
		writeTestAPIError(w, http.StatusForbidden, "ENROLLMENT_PROOF_REQUIRED",
			"The registration does not prove possession of the approved key")
		return
	}
	if es.format != "packed" && es.format != "tpm" {
		writeTestAPIError(w, http.StatusForbidden, "ENROLLMENT_PROOF_REQUIRED",
			"The registration does not prove possession of the approved key")
		return
	}
	if !bytes.Equal(cred.ID, es.approval.credID) || coseFingerprint(cred.PublicKey) != es.approval.fingerprint {
		writeTestAPIError(w, http.StatusForbidden, "ENROLLMENT_KEY_MISMATCH", "The registered authenticator is not the approved key")
		return
	}
	if es.refuse {
		writeTestAPIError(w, http.StatusForbidden, "SOFTWARE_AUTHENTICATOR_NOT_ALLOWED",
			"A software authenticator is not permitted for this account")
		return
	}
	es.registered = cred
	es.approval = nil // a successful registration consumes the approval
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"credential_id": cred.ID}})
}

type readCloser struct{ *bytes.Reader }

func (readCloser) Close() error { return nil }

// enrollTestRecord creates authenticator name bound to es (connection URL, origin and
// RP ID of the test server, its certificate pinned as the CA).
func enrollTestRecord(t *testing.T, es *enrollTestServer, name string) *CredentialStore {
	t.Helper()
	_, store := authTestStore(t)
	createEnrollTestAuthenticator(t, es, name)
	return store
}

// createEnrollTestAuthenticator creates a file-store authenticator bound to es in the
// current credential store.
func createEnrollTestAuthenticator(t *testing.T, es *enrollTestServer, name string, extra ...string) {
	t.Helper()
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: es.srv.Certificate().Raw})
	require.NoError(t, os.WriteFile(caPath, caPEM, 0o600))
	args := append([]string{"create", "--key-provider", "store", name, "--url", es.srv.URL,
		"--rp-id", testAuthRPID, "--origin", es.origin, "--ca-cert", caPath}, extra...)
	out, err := runAuthenticator(t, "", args...)
	require.NoError(t, err, out)
}

// runEnroll executes `authenticator enroll <args...>` on a fresh tree that includes
// the enroll subcommand.
func runEnroll(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return runAuthenticatorWithEnrollment(t, append([]string{"enroll"}, args...)...)
}

// runRequest executes `authenticator request <args...>`.
func runRequest(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return runAuthenticatorWithEnrollment(t, append([]string{"request"}, args...)...)
}

func runAuthenticatorWithEnrollment(t *testing.T, args ...string) (string, error) {
	t.Helper()
	root := newAuthenticatorCmd()
	root.AddCommand(newAuthenticatorEnrollCmd(), newAuthenticatorRequestCmd())
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(""))
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

// requestText returns the enrollment request text from `request --json` output.
func requestTextFor(t *testing.T, name, account string) string {
	t.Helper()
	out, err := runRequest(t, name, "--account", account, "--tenant-id", testEnrollTenant, "--json")
	require.NoError(t, err, out)
	var got authenticatorRequestOutput
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	return got.EnrollmentRequest
}

// requestAndApprove builds the request for name, approves it on es and returns it.
func requestAndApprove(t *testing.T, es *enrollTestServer, name, account string) *softauthn.EnrollmentRequest {
	t.Helper()
	return es.approveRequest(t, requestTextFor(t, name, account))
}

func TestAuthenticatorEnroll_RegisteredOnRootCommand(t *testing.T) {
	verbs := map[string]bool{}
	for _, c := range authenticatorCmd.Commands() {
		verbs[c.Name()] = true
	}
	assert.True(t, verbs["enroll"], "enroll must be registered on authenticatorCmd by its init")
	assert.True(t, verbs["request"], "request must be registered on authenticatorCmd by its init")
}

// Required: against real go-webauthn registration verification, enroll by the approved
// key succeeds and the record becomes registered with a user handle. Both calls carry
// the three enrollment headers, the same ceremony nonce, and no token.
func TestAuthenticatorEnroll_SucceedsAndRecordsRegistered(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)

	out, err := runEnroll(t, "agent-1")
	require.NoError(t, err, out)
	assert.Equal(t, "Registering authenticator \"agent-1\" as account "+testEnrollAccount+" in tenant "+testEnrollTenant+"\n"+
		"Authenticator \"agent-1\" enrolled and registered with "+es.origin+" as account "+testEnrollAccount+".\n", out)

	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.True(t, rec.Registered)
	assert.Equal(t, (&authTestUser{}).WebAuthnID(), rec.UserHandle)

	es.mu.Lock()
	defer es.mu.Unlock()
	require.NotNil(t, es.registered, "the server's real verification accepted the registration")
	assert.Equal(t, rec.CredentialID, es.registered.ID)
	assert.Equal(t, softauthn.AAGUID[:], es.registered.Authenticator.AAGUID)
	assert.Equal(t, "packed", es.format, "the approved-key route needs self attestation from a non-TPM key")

	require.Len(t, es.headers, 2)
	nonce := es.headers[0].Get(enrollmentCeremonyHeaderName)
	raw, err := base64.RawURLEncoding.DecodeString(nonce)
	require.NoError(t, err)
	assert.Len(t, raw, 32, "the nonce is 32 random bytes, base64url without padding")
	for i, h := range es.headers {
		assert.Equal(t, testEnrollAccount, h.Get(enrollmentAccountHeaderName), "request %d", i)
		assert.Equal(t, base64.RawURLEncoding.EncodeToString(rec.CredentialID), h.Get(enrollmentCredentialHeaderName), "request %d", i)
		assert.Equal(t, nonce, h.Get(enrollmentCeremonyHeaderName), "begin and finish carry the same nonce")
		assert.Empty(t, h.Get("X-Enrollment-Token"), "there is no token")
	}

	// The stored record can sign a later assertion with the recorded handle.
	a, err := rec.authenticator()
	require.NoError(t, err)
	assert.NotNil(t, a)
}

// A new nonce is generated per run: a failed run followed by a retry never reuses it.
func TestAuthenticatorEnroll_NonceIsFreshPerRun(t *testing.T) {
	es := newEnrollTestServer(t)
	enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)
	es.refuse = true

	for i := 0; i < 2; i++ {
		_, err := runEnroll(t, "agent-1")
		require.Error(t, err)
	}
	es.mu.Lock()
	defer es.mu.Unlock()
	require.Len(t, es.headers, 4)
	assert.NotEqual(t, es.headers[0].Get(enrollmentCeremonyHeaderName), es.headers[2].Get(enrollmentCeremonyHeaderName))
}

func TestAuthenticatorEnroll_PassesRecordLabelToFinish(t *testing.T) {
	es := newEnrollTestServer(t)
	authTestStore(t)
	createEnrollTestAuthenticator(t, es, "labelled", "--label", "agent one")
	requestAndApprove(t, es, "labelled", testEnrollAccount)

	out, err := runEnroll(t, "labelled")
	require.NoError(t, err, out)
	es.mu.Lock()
	defer es.mu.Unlock()
	assert.Contains(t, es.finishURL, "label=agent+one")
}

// Required: a record with no stored enrollment account is refused with a message that
// names the request command, before any network call.
func TestAuthenticatorEnroll_NoStoredAccountRefusedBeforeNetwork(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")

	out, err := runEnroll(t, "agent-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cfg authenticator request agent-1 --account <username>")
	assert.Zero(t, es.requestCount(), "no request may reach the server")
	assert.NotContains(t, out, "enrolled")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
}

// Required: with no usable approval the controller answers its uniform 401; enroll
// says so in its own words, names the remedy, and leaves the record unregistered.
func TestAuthenticatorEnroll_NotApprovedRefusedWithRemedy(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")
	textOnly := requestTextFor(t, "agent-1", testEnrollAccount) // built, never approved
	require.NotEmpty(t, textOnly)

	_, err := runEnroll(t, "agent-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "401")
	assert.Contains(t, err.Error(), "ENROLLMENT_KEY_NOT_APPROVED")
	assert.Contains(t, err.Error(), "ask an administrator to approve")
	assert.Contains(t, err.Error(), "cfg authenticator request")
	assert.NotContains(t, err.Error(), textOnly)
	assert.Equal(t, 1, es.requestCount(), "begin is refused, finish is never sent")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
}

// An approval for a different account or credential is refused the same way.
func TestAuthenticatorEnroll_ApprovalForAnotherAccountRefused(t *testing.T) {
	es := newEnrollTestServer(t)
	enrollTestRecord(t, es, "agent-1")
	req := requestAndApprove(t, es, "agent-1", testEnrollAccount)
	es.approve("someone-else", req.CredentialID, req.Fingerprint)

	_, err := runEnroll(t, "agent-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ENROLLMENT_KEY_NOT_APPROVED")
}

// The approval names a key: a registration by another key that holds the credential ID
// is refused by the controller and the record stays unregistered.
func TestAuthenticatorEnroll_ApprovedForAnotherKeyRefused(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")
	req := requestAndApprove(t, es, "agent-1", testEnrollAccount)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
	require.NoError(t, err)
	es.approve(req.Account, req.CredentialID, softauthn.KeyFingerprint(der))

	_, err = runEnroll(t, "agent-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ENROLLMENT_KEY_MISMATCH")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
}

func TestAuthenticatorEnroll_UnknownAuthenticatorRefused(t *testing.T) {
	es := newEnrollTestServer(t)
	enrollTestRecord(t, es, "agent-1")
	_, err := runEnroll(t, "missing")
	require.Error(t, err)
	assert.ErrorIs(t, err, errAuthenticatorNotFound)
	assert.NotContains(t, err.Error(), "credential enrol")
	assert.NotContains(t, err.Error(), "locked")
	assert.Zero(t, es.requestCount())
}

// Required: a 403 policy refusal leaves the record unregistered and exits non-zero,
// and the server code is shown.
func TestAuthenticatorEnroll_PolicyRefusalLeavesRecordUnregistered(t *testing.T) {
	es := newEnrollTestServer(t)
	es.refuse = true
	store := enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)

	out, err := runEnroll(t, "agent-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "403")
	assert.Contains(t, err.Error(), "SOFTWARE_AUTHENTICATOR_NOT_ALLOWED")
	assert.NotContains(t, out, "enrolled")

	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
	assert.Empty(t, rec.UserHandle)
}

// The controller's TLS certificate is always verified: without the pinned CA the
// enrollment fails before any request is served.
func TestAuthenticatorEnroll_UntrustedControllerCertificateRefused(t *testing.T) {
	es := newEnrollTestServer(t)
	_, store := authTestStore(t)
	out, err := runAuthenticator(t, "", "create", "--key-provider", "store", "no-ca", "--url", es.srv.URL,
		"--rp-id", testAuthRPID, "--origin", es.origin)
	require.NoError(t, err, out)
	requestAndApprove(t, es, "no-ca", testEnrollAccount)

	_, err = runEnroll(t, "no-ca")
	require.Error(t, err)
	assert.Zero(t, es.requestCount(), "the handshake fails before any request is served")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "no-ca")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
}

func TestAuthenticatorEnroll_DoesNotFollowRedirects(t *testing.T) {
	var leaked bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = true
	}))
	defer target.Close()
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	rec := &authenticatorRecord{Name: "r", ControllerURL: redirector.URL, CredentialID: []byte("credential-id-0123456789abcdef")}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redirector.Certificate().Raw})
	caPEM = append(caPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw})...)
	rec.CACertPEM = string(caPEM)
	c, err := newEnrollClient(rec, testEnrollAccount, "bm9uY2Utbm9uY2Utbm9uY2U")
	require.NoError(t, err)

	_, err = c.begin(context.Background(), nil)
	require.Error(t, err)
	assert.False(t, leaked, "the enrollment headers must not follow a redirect")
}

// enroll takes no flag and no environment variable: the link-based inputs are gone, and
// nothing it prints or stores holds the request or any key bytes.
func TestAuthenticatorEnroll_TakesNoLinkInput(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)

	enroll := newAuthenticatorEnrollCmd()
	var names []string
	enroll.Flags().VisitAll(func(f *pflag.Flag) { names = append(names, f.Name) })
	assert.Empty(t, names)
	for _, flag := range []string{"--link-file", "--link-stdin", "--link", "--token"} {
		_, err := runEnroll(t, "agent-1", flag, "x")
		require.Error(t, err, flag)
	}
	assert.Zero(t, es.requestCount(), "refused flags send nothing")

	// The old environment variable is not read: the run uses the approval alone.
	t.Setenv("CFGMS_ENROLLMENT_LINK", es.origin+"/enroll/"+strings.Repeat("f", 40))
	out, err := runEnroll(t, "agent-1")
	require.NoError(t, err, out)
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.True(t, rec.Registered)
}

func TestAuthenticatorEnroll_RequiresOneName(t *testing.T) {
	_, err := runEnroll(t)
	require.Error(t, err)
	_, err = runEnroll(t, "../escape")
	require.Error(t, err)
}

func TestEnrollRefusal_SanitisesServerMessage(t *testing.T) {
	err := enrollRefusal("finish", &enrollResponse{
		status: 403,
		body:   []byte(`{"error":{"code":"BAD CODE\n","message":"line1\u001b[31m red"}}`),
	})
	assert.NotContains(t, err.Error(), "\x1b")
	assert.NotContains(t, err.Error(), "BAD CODE")
	assert.Contains(t, err.Error(), "HTTP 403")

	err = enrollRefusal("begin", &enrollResponse{status: 502, body: []byte("<html>")})
	assert.Contains(t, err.Error(), "HTTP 502")
}

// tpmRefusal is a refusal the fake controller sends.
type tpmRefusal struct {
	status        int
	code, message string
}

// tpmPolicy is the controller half of the TPM wire contract, shared by the fake
// enrollment and admin register servers. It checks the begin body's shape, makes
// the credential challenge with credactivation.Generate for the offered AK and
// EK, and at finish records the attestation format and the cfgmsActivation the
// client returned. Real go-webauthn verification of the attestation itself runs
// in the servers' finish handlers.
type tpmPolicy struct {
	// require refuses a begin that carries no TPM body, as for a root agent account.
	require bool
	// noChallenge answers a TPM body with plain creation options.
	noChallenge bool
	// corruptChallenge makes the credential for an attestation key other than the
	// one offered, so no TPM can activate it.
	corruptChallenge bool
	// ca, when set, must have issued the offered EK certificate.
	ca *x509.Certificate

	mu         sync.Mutex
	bodies     [][]byte
	secret     []byte
	activation []byte
	format     string
	finishes   int
}

func (p *tpmPolicy) beginBodies() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.bodies...)
}

func (p *tpmPolicy) finishResult() (format string, activation, secret []byte, finishes int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.format, p.activation, p.secret, p.finishes
}

// begin returns the cfgmsTpm member to add to the options, or a refusal.
func (p *tpmPolicy) begin(body []byte) (map[string]any, *tpmRefusal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bodies = append(p.bodies, append([]byte(nil), body...))
	if len(body) == 0 {
		if p.require {
			return nil, &tpmRefusal{http.StatusForbidden, "TPM_ATTESTATION_REQUIRED",
				"This account requires a TPM-held authenticator key"}
		}
		return nil, nil
	}
	challenge, err := p.challenge(body)
	if err != nil {
		return nil, &tpmRefusal{http.StatusBadRequest, "TPM_PROOF_INVALID", err.Error()}
	}
	if p.noChallenge {
		return nil, nil
	}
	return challenge, nil
}

// challenge checks the wire shape of body and builds the cfgmsTpm member.
func (p *tpmPolicy) challenge(body []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var req struct {
		TPM *struct {
			EKCertChain [][]byte `json:"ek_cert_chain"`
			AKPublic    []byte   `json:"ak_public"`
		} `json:"tpm"`
	}
	if err := dec.Decode(&req); err != nil || req.TPM == nil {
		return nil, errors.New("the begin body must be {\"tpm\":{\"ek_cert_chain\":[...],\"ak_public\":\"...\"}}")
	}
	if len(req.TPM.EKCertChain) == 0 || len(req.TPM.AKPublic) == 0 {
		return nil, errors.New("ek_cert_chain and ak_public are required")
	}
	ekCert, err := x509.ParseCertificate(req.TPM.EKCertChain[0])
	if err != nil {
		return nil, errors.New("ek_cert_chain[0] is not a DER certificate")
	}
	if p.ca != nil {
		if err := ekCert.CheckSignatureFrom(p.ca); err != nil {
			return nil, errors.New("the EK certificate does not chain to a trusted root")
		}
	}
	ak, err := tpm2.Unmarshal[tpm2.TPMTPublic](req.TPM.AKPublic)
	if err != nil {
		return nil, errors.New("ak_public is not a TPMT_PUBLIC")
	}
	a := ak.ObjectAttributes
	if ak.Type != tpm2.TPMAlgECC || !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin || !a.Restricted || !a.SignEncrypt {
		return nil, errors.New("ak_public is not a restricted, fixed ECC signing key")
	}
	name, err := tpm2.ObjectName(ak)
	if err != nil || len(name.Buffer) <= 2 {
		return nil, errors.New("ak_public has no name")
	}
	p.secret = make([]byte, 32)
	if _, err := rand.Read(p.secret); err != nil {
		return nil, err
	}
	akName := append([]byte(nil), name.Buffer[2:]...)
	if p.corruptChallenge {
		akName[0] ^= 0x01
	}
	blob, enc, err := credactivation.Generate(&legacytpm.HashValue{Alg: legacytpm.AlgSHA256, Value: akName},
		ekCert.PublicKey, 16, p.secret)
	if err != nil {
		return nil, errors.New("cannot make a credential for that EK")
	}
	return map[string]any{
		"credential_blob":  base64.StdEncoding.EncodeToString(blob),
		"encrypted_secret": base64.StdEncoding.EncodeToString(enc),
	}, nil
}

// finish records what the finish body carried.
func (p *tpmPolicy) finish(body []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.finishes++
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return
	}
	obj := parsed.Response.AttestationObject
	p.format = obj.Format
	p.activation, _ = obj.AttStatement["cfgmsActivation"].([]byte)
}

// withTPMChallenge adds the cfgmsTpm member to the creation options.
func withTPMChallenge(creation any, challenge map[string]any) any {
	if challenge == nil {
		return creation
	}
	raw, err := json.Marshal(creation)
	if err != nil {
		return creation
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return creation
	}
	m["cfgmsTpm"] = challenge
	return m
}

// tpmTestPublicBlob is a marshalled TPM2B_PUBLIC for a fresh P-256 signing key.
// It is valid to parse; no TPM holds the key. Tests that need a "tpm" record on a
// host with no TPM use it, since they never reach a TPM operation.
func tpmTestPublicBlob(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pt := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, SignEncrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: key.X.FillBytes(make([]byte, 32))},
			Y: tpm2.TPM2BECCParameter{Buffer: key.Y.FillBytes(make([]byte, 32))},
		}),
	}
	return tpm2.Marshal(tpm2.New2B(pt))
}

// convertToTPMRecord turns the stored "store" record name into a "tpm" record whose
// blobs parse but belong to no TPM.
func convertToTPMRecord(t *testing.T, store *CredentialStore, name string) {
	t.Helper()
	rec, err := loadAuthenticatorRecord(context.Background(), store, name)
	require.NoError(t, err)
	rec.KeyPKCS8 = nil
	rec.KeyPublicBlob = tpmTestPublicBlob(t)
	rec.KeyPrivateBlob = []byte("not-a-real-private-blob")
	rec.Protection = authenticatorProtectionTPM
	require.NoError(t, saveAuthenticatorRecord(context.Background(), store, rec))
}

// useTPMOpener replaces the TPM opener for the test.
func useTPMOpener(t *testing.T, open func() (transport.TPMCloser, error)) {
	t.Helper()
	orig := openAuthenticatorTPM
	openAuthenticatorTPM = open
	t.Cleanup(func() { openAuthenticatorTPM = orig })
}

func noTPM() (transport.TPMCloser, error) { return nil, errors.New("no TPM device on this host") }

// With a "store" record and a controller that offers no TPM challenge, begin has no
// body and the finish carries "packed" self attestation.
func TestAuthenticatorEnroll_StoreRecordSendsNoBeginBodyAndFmtNone(t *testing.T) {
	es := newEnrollTestServer(t)
	es.tpm = &tpmPolicy{}
	store := enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)

	out, err := runEnroll(t, "agent-1")
	require.NoError(t, err, out)

	bodies := es.tpm.beginBodies()
	require.Len(t, bodies, 1)
	assert.Empty(t, bodies[0], "a store record sends no begin body")
	format, activation, _, finishes := es.tpm.finishResult()
	assert.Equal(t, 1, finishes)
	assert.Equal(t, "packed", format, "the approved-key route needs self attestation from a non-TPM key")
	assert.Empty(t, activation)
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.True(t, rec.Registered)
}

// A TPM_ATTESTATION_REQUIRED refusal prints the remedy that names --key-provider tpm,
// and leaves the record unregistered.
func TestAuthenticatorEnroll_TPMAttestationRequiredNamesTheRemedy(t *testing.T) {
	es := newEnrollTestServer(t)
	es.tpm = &tpmPolicy{require: true}
	store := enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)

	_, err := runEnroll(t, "agent-1")
	require.Error(t, err)
	assertRootAgentTPMRemedy(t, err, "TPM_ATTESTATION_REQUIRED")
	assert.Equal(t, 1, es.requestCount(), "begin is refused, finish is never sent")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
}

// assertRootAgentTPMRemedy checks that an enroll refusal for a non-TPM record names the
// remedy: a root agent account needs an authenticator created with --key-provider tpm,
// whose own request an administrator approves; and that the server's code is kept.
func assertRootAgentTPMRemedy(t *testing.T, err error, code string) {
	t.Helper()
	assert.Contains(t, err.Error(), "root agent account")
	assert.Contains(t, err.Error(), "requires a TPM-held key")
	assert.Contains(t, err.Error(), "--key-provider tpm")
	assert.Contains(t, err.Error(), "cfg authenticator request <name> --account "+testEnrollAccount)
	assert.Contains(t, err.Error(), code)
	assert.Contains(t, err.Error(), "the authenticator stays unregistered")
}

// Required: a non-TPM record on a root agent account is refused at finish with
// ENROLLMENT_PROOF_REQUIRED; the refusal names the remedy as the begin refusal does,
// and the record stays unregistered.
func TestAuthenticatorEnroll_ProofRequiredOnRootAgentAccountNamesTheRemedy(t *testing.T) {
	es := newEnrollTestServer(t)
	es.rootAgent = true
	store := enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)

	out, err := runEnroll(t, "agent-1")
	require.Error(t, err)
	assertRootAgentTPMRemedy(t, err, "ENROLLMENT_PROOF_REQUIRED")
	assert.Contains(t, err.Error(), "403")
	assert.NotContains(t, out, "enrolled")
	assert.Equal(t, 2, es.requestCount(), "the refusal is the finish answer")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
	assert.Empty(t, rec.UserHandle)
}

func TestExplainEnrollRefusal(t *testing.T) {
	store := &authenticatorRecord{Name: "a", Protection: authenticatorProtectionStore, EnrollAccount: testEnrollAccount}
	for _, code := range []string{"TPM_ATTESTATION_REQUIRED", "ENROLLMENT_PROOF_REQUIRED"} {
		base := errors.New("the controller refused enrollment (HTTP 403 " + code + "); the authenticator stays unregistered")
		got := explainEnrollRefusal(store, base)
		assertRootAgentTPMRemedy(t, got, code)
		assert.ErrorIs(t, got, base)
		assert.Equal(t, 1, strings.Count(got.Error(), "--key-provider tpm"), "the remedy is given once")
	}

	// A TPM record is not told to create a TPM authenticator.
	tpmRec := &authenticatorRecord{Name: "a", Protection: authenticatorProtectionTPM, EnrollAccount: testEnrollAccount}
	tpmErr := explainEnrollRefusal(tpmRec, errors.New("controller said TPM_ATTESTATION_REQUIRED"))
	assert.Contains(t, tpmErr.Error(), "did not accept the TPM attestation")
	assert.NotContains(t, tpmErr.Error(), "create a new authenticator")
	proof := errors.New("controller said ENROLLMENT_PROOF_REQUIRED")
	assert.Contains(t, explainEnrollRefusal(tpmRec, proof).Error(), "did not accept the TPM attestation")

	other := errors.New("some other failure")
	assert.Equal(t, other, explainEnrollRefusal(store, other))
	assert.NoError(t, explainEnrollRefusal(store, nil))
}

// Required: a registered record is refused before any network call: enroll registers
// a first passkey, and the record is left as it was.
func TestAuthenticatorEnroll_RegisteredRecordRefusedBeforeNetwork(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	rec.Registered = true
	rec.UserHandle = []byte("existing-handle")
	require.NoError(t, saveAuthenticatorRecord(context.Background(), store, rec))

	out, err := runEnroll(t, "agent-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already registered")
	assert.Zero(t, es.requestCount(), "no request may reach the server")
	assert.NotContains(t, out, "enrolled")
	after, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.True(t, after.Registered)
	assert.Equal(t, []byte("existing-handle"), after.UserHandle, "the record is untouched")
}

// A "tpm" record on a host whose TPM cannot be opened is refused before any request.
func TestAuthenticatorEnroll_TPMRecordWithoutUsableTPMRefusedBeforeNetwork(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	rec.EnrollAccount = testEnrollAccount
	require.NoError(t, saveAuthenticatorRecord(context.Background(), store, rec))
	convertToTPMRecord(t, store, "agent-1")
	useTPMOpener(t, noTPM)

	_, err = runEnroll(t, "agent-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "TPM")
	assert.Contains(t, err.Error(), "cannot be opened")
	assert.Zero(t, es.requestCount(), "no request may reach the server")
	rec, err = loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
}

func TestParseTPMChallenge(t *testing.T) {
	c, err := parseTPMChallenge([]byte(`{"publicKey":{}}`))
	require.NoError(t, err)
	assert.Nil(t, c, "no cfgmsTpm member means no challenge")

	c, err = parseTPMChallenge([]byte(`{"cfgmsTpm":{"credential_blob":"AQI=","encrypted_secret":"AwQ="}}`))
	require.NoError(t, err)
	require.NotNil(t, c)
	assert.Equal(t, []byte{1, 2}, c.CredentialBlob)
	assert.Equal(t, []byte{3, 4}, c.EncryptedSecret)

	for name, raw := range map[string]string{
		"empty member":   `{"cfgmsTpm":{}}`,
		"missing secret": `{"cfgmsTpm":{"credential_blob":"AQI="}}`,
		"not base64":     `{"cfgmsTpm":{"credential_blob":"!!","encrypted_secret":"AwQ="}}`,
		"not an object":  `{"cfgmsTpm":"x"}`,
		"malformed json": `{`,
	} {
		_, err := parseTPMChallenge([]byte(raw))
		assert.Error(t, err, name)
	}
}

func TestExplainTPMRefusal(t *testing.T) {
	base := errors.New("controller said TPM_ATTESTATION_REQUIRED")

	storeErr := explainTPMRefusal(&authenticatorRecord{Name: "a", Protection: authenticatorProtectionStore}, base)
	assert.Contains(t, storeErr.Error(), "--key-provider tpm")
	assert.ErrorIs(t, storeErr, base)

	tpmErr := explainTPMRefusal(&authenticatorRecord{Name: "a", Protection: authenticatorProtectionTPM}, base)
	assert.Contains(t, tpmErr.Error(), "did not accept the TPM attestation")
	assert.NotContains(t, tpmErr.Error(), "create a new authenticator")

	other := errors.New("some other failure")
	assert.Equal(t, other, explainTPMRefusal(&authenticatorRecord{Name: "a"}, other))
	assert.NoError(t, explainTPMRefusal(&authenticatorRecord{Name: "a"}, nil))
}

// Against the controller's real router over TLS, with its WebAuthn relying party
// configured: the client's headers are well formed for the real routes (a malformed
// header is a 400, never the handler's 401), and an account with no approved key gets
// the uniform 401 whatever the account name. The controller's own tests cover the
// approved path.
func TestAuthenticatorEnroll_RealControllerRefusesAnUnapprovedKeyUniformly(t *testing.T) {
	c := newRealController(t, "https://127.0.0.1:8080")
	tlsSrv := httptest.NewTLSServer(c.srv.GetRouter())
	t.Cleanup(tlsSrv.Close)
	u, err := url.Parse(tlsSrv.URL)
	require.NoError(t, err)
	origin := "https://" + testAuthRPID + ":" + u.Port()
	wa, err := controllerapi.NewWebAuthnFromConfig(testAuthRPID, testAuthRPID, []string{origin})
	require.NoError(t, err)
	c.srv.SetWebAuthn(wa)

	_, store := authTestStore(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caPath,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}), 0o600))
	out, err := runAuthenticator(t, "", "create", "--key-provider", "store", "agent-1", "--url", tlsSrv.URL,
		"--rp-id", testAuthRPID, "--origin", origin, "--ca-cert", caPath)
	require.NoError(t, err, out)

	var messages []string
	for _, account := range []string{testEnrollAccount, "no-such-account"} {
		_ = requestTextFor(t, "agent-1", account)
		_, err = runEnroll(t, "agent-1")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "HTTP 401 ENROLLMENT_KEY_NOT_APPROVED", "the real handler answered")
		assert.Contains(t, err.Error(), "ask an administrator to approve")
		assert.NotContains(t, err.Error(), account, "the answer does not say which account was asked about")
		messages = append(messages, err.Error())
	}
	assert.Equal(t, messages[0], messages[1], "an account that does not exist is answered as one with no approval")
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.False(t, rec.Registered)
}

// Required: enroll shows the tenant the controller reports before it registers, and
// refuses to register when it is not the tenant the request was built for, or when the
// controller reports none. Nothing reaches finish and the record stays unregistered.
func TestAuthenticatorEnroll_TenantTheControllerReports(t *testing.T) {
	other := softauthn.EnrollmentScope{TenantID: "other-tenant"}
	root := softauthn.EnrollmentScope{RootScope: true}
	for name, tc := range map[string]struct {
		report *softauthn.EnrollmentScope
		omit   bool
		want   []string
	}{
		"another tenant": {report: &other, want: []string{
			"Registering authenticator \"agent-1\" as account " + testEnrollAccount + " in tenant other-tenant\n"}},
		"root scope": {report: &root, want: []string{
			"Registering authenticator \"agent-1\" as account " + testEnrollAccount + " in root scope\n"}},
		"none": {omit: true},
	} {
		t.Run(name, func(t *testing.T) {
			es := newEnrollTestServer(t)
			store := enrollTestRecord(t, es, "agent-1")
			requestAndApprove(t, es, "agent-1", testEnrollAccount)
			es.reportScope, es.omitScope = tc.report, tc.omit

			out, err := runEnroll(t, "agent-1")
			require.Error(t, err, out)
			for _, w := range tc.want {
				assert.Contains(t, out, w, "the reported tenant is shown before the refusal")
			}
			if tc.omit {
				assert.Contains(t, err.Error(), "did not report the tenant")
			} else {
				assert.Contains(t, err.Error(), "enrollment request was made for tenant "+testEnrollTenant)
				assert.Contains(t, err.Error(), "nothing was registered")
			}
			es.mu.Lock()
			assert.Len(t, es.headers, 1, "only begin was sent; nothing reached finish")
			assert.Nil(t, es.registered)
			es.mu.Unlock()
			rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
			require.NoError(t, err)
			assert.False(t, rec.Registered)
		})
	}
}

// A record whose request a previous cfg built stores no tenant: enroll shows the tenant
// the controller reports and registers.
func TestAuthenticatorEnroll_RecordWithoutTenantShowsTheReportedOne(t *testing.T) {
	es := newEnrollTestServer(t)
	store := enrollTestRecord(t, es, "agent-1")
	requestAndApprove(t, es, "agent-1", testEnrollAccount)
	rec, err := loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	rec.EnrollTenantID, rec.EnrollRootScope = "", false
	require.NoError(t, saveAuthenticatorRecord(context.Background(), store, rec))

	out, err := runEnroll(t, "agent-1")
	require.NoError(t, err, out)
	assert.Contains(t, out, "as account "+testEnrollAccount+" in tenant "+testEnrollTenant+"\n")
	rec, err = loadAuthenticatorRecord(context.Background(), store, "agent-1")
	require.NoError(t, err)
	assert.True(t, rec.Registered)
}
