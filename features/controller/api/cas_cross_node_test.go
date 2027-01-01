// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #3775 (Epic #3751 / ADR-031 Decision 1): [REQUIRED TEST] cross-node
// concurrent-transition coverage for the six compare-and-set transitions this story
// moves off per-process sync.Mutex guards (or, for the credential-request approve
// transition, adds real protection to for the first time) and onto
// SecretStore.CompareAndSwapSecret. Each test uses setupTwoNodeSharedStoreServers
// (handlers_accounts_test.go, Issue #3311) — two independent *Server instances
// sharing one durable secret store, modelling two controller nodes — and proves that
// of two concurrent attempts at the same transition, exactly one succeeds and the
// other observes a conflict, never a double-grant or lost update.
//
// Scope, stated precisely so these are not read as more than they are: the shared
// store here is flatfile-backed, so what they exercise is the handler logic plus the
// file-locked compare-and-swap — two processes, one host. They do NOT exercise the
// production cluster shape, where the backend is PostgreSQL and atomicity comes from
// a conditional write rather than a file lock. That primitive is proved directly
// against a real database in
// pkg/storage/providers/database/config_store_cas_test.go, the secret store's
// selection of it in pkg/secrets/providers/sops/cas_test.go, and the refusal to run a
// cluster-mode controller without it in
// TestNewSecretStore_ClusterModeRejectsNonAtomicSwap (secret_store_guard_test.go).
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// lodgeCredentialRequestDirect calls handleLodgeCredentialRequest directly rather
// than through server.router — the handler itself checks the Authorization header,
// so no router dispatch is needed, and calling it directly keeps this file's cross-
// node tests independent of each node's individual router/middleware wiring.
func lodgeCredentialRequestDirect(t *testing.T, server *Server, bearerToken string, body LodgeCredentialRequestBody) *httptest.ResponseRecorder {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/credential-requests/lodge", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	rec := httptest.NewRecorder()
	server.handleLodgeCredentialRequest(rec, req)
	return rec
}

// base64URLEncode matches the credential_id path-parameter encoding
// handleWebAuthnRevokeCredential expects (base64.RawURLEncoding).
func base64URLEncode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// errIsAlreadyCollected reports whether err is errCredentialRequestAlreadyCollected.
func errIsAlreadyCollected(err error) bool {
	return errors.Is(err, errCredentialRequestAlreadyCollected)
}

// clientCertConfigForTest builds a minimal cert.ClientCertConfig for acct, mirroring
// the shape signAndBindCollectedCertificate and renewBoundCertificate use in
// production, for tests that sign a certificate directly.
func clientCertConfigForTest(_ *testing.T, acct *account) cert.ClientCertConfig {
	return cert.ClientCertConfig{
		CommonName:   acct.Username,
		Organization: "CFGMS",
		ClientID:     acct.ID,
		ValidityDays: credentialCollectValidityDays,
	}
}

// ---- 1. handleWebAuthnRevokeCredential (formerly credentialMu) ----------------------

func TestCrossNode_WebAuthnRevoke_ConcurrentTransition(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)

	rec := postAccount(t, nodeA, testAdminPrincipal(), AccountRequest{Username: "cross-node-webauthn"})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	// Three credentials so removing any single one never reaches zero — the
	// anti-lockout guard must not confound this test with a second, unrelated
	// reason for a 409.
	credA := []byte("cross-node-cred-a")
	credB := []byte("cross-node-cred-b")
	credC := []byte("cross-node-cred-c")
	injectCredential(t, nodeA, "cross-node-webauthn", credA)
	injectCredential(t, nodeA, "cross-node-webauthn", credB)
	injectCredential(t, nodeA, "cross-node-webauthn", credC)

	acct, err := nodeA.getAccount(context.Background(), "cross-node-webauthn")
	require.NoError(t, err)
	require.Len(t, acct.Credentials, 3)

	// Both nodes revoke the SAME credential. Two revokes of two *different*
	// credentials are two independent, individually-valid transitions: if the
	// scheduler happens to serialize them, both legitimately succeed and both
	// credentials are legitimately gone, so "exactly one success" is not a property
	// of the system under test — it is a property of the interleaving the runner
	// happened to produce. Targeting one credential makes the outcome invariant
	// hold under every interleaving, which is what this test is for.
	credAParam := base64URLEncode(credA)

	var wg sync.WaitGroup
	var recA, recB *httptest.ResponseRecorder
	wg.Add(2)
	go func() {
		defer wg.Done()
		recA = doRevokeCredentialCookieAuth(t, nodeA, acct, "cross-node-webauthn", credAParam)
	}()
	go func() {
		defer wg.Done()
		recB = doRevokeCredentialCookieAuth(t, nodeB, acct, "cross-node-webauthn", credAParam)
	}()
	wg.Wait()

	// Two goroutines started together are not guaranteed to overlap: on a loaded
	// runner one can complete the whole revoke — reload, guard, compare-and-swap —
	// before the other reloads. Both interleavings must refuse the second revoke,
	// for different reasons, and both are asserted here rather than only the one a
	// fast machine happens to produce:
	//   - overlapping: both reload the same version, the loser's compare-and-swap is
	//                  rejected -> 409 ACCOUNT_MODIFIED
	//   - serialized:  the loser reloads after the winner's write and no longer finds
	//                  the credential -> 404 CREDENTIAL_NOT_FOUND
	// What must never happen in either is a second success, which would mean two
	// writers each acted on the pre-removal state — the lost update this transition
	// moved onto CompareAndSwapSecret to prevent (Issue #3775).
	codes := []int{recA.Code, recB.Code}
	successes, refusals := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusNoContent:
			successes++
		case http.StatusConflict, http.StatusNotFound:
			refusals++
		}
	}
	assert.Equal(t, 1, successes, "exactly one concurrent revoke of one credential must succeed (204): %v", codes)
	assert.Equal(t, 1, refusals, "the race loser must be refused — 409 when it loses the compare-and-swap, 404 when the winner already removed the credential: %v", codes)

	final, err := nodeB.getAccount(context.Background(), "cross-node-webauthn")
	require.NoError(t, err)
	remaining := make([][]byte, 0, len(final.Credentials))
	for _, c := range final.Credentials {
		remaining = append(remaining, c.ID)
	}
	assert.ElementsMatch(t, [][]byte{credB, credC}, remaining,
		"exactly the revoked credential must have been removed — never a second one, never none")
}

// ---- 2. enrolment-token spend-then-lodge (formerly credentialRequestMu) ------------

func TestCrossNode_EnrolmentTokenSpend_ConcurrentTransition(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)

	rawToken := "cross-node-raw-token-0123456789abcdef0123456789abcdef"
	tok := &enrolmentToken{
		ID:          "et-cross-node",
		TenantID:    "cross-node-tenant",
		TokenHash:   hashCredentialSecret(rawToken),
		TokenPrefix: enrolmentTokenDisplayPrefix(rawToken),
		CreatedAt:   time.Now().UTC(),
		CreatedBy:   "test-setup",
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	}
	require.NoError(t, nodeA.persistEnrolmentToken(context.Background(), tok))

	csrA := generateTestCSR(t, "cross-node-lodge-a")
	csrB := generateTestCSR(t, "cross-node-lodge-b")

	var wg sync.WaitGroup
	var recA, recB *httptest.ResponseRecorder
	wg.Add(2)
	go func() {
		defer wg.Done()
		recA = lodgeCredentialRequestDirect(t, nodeA, rawToken, LodgeCredentialRequestBody{CSRPEM: csrA})
	}()
	go func() {
		defer wg.Done()
		recB = lodgeCredentialRequestDirect(t, nodeB, rawToken, LodgeCredentialRequestBody{CSRPEM: csrB})
	}()
	wg.Wait()

	codes := []int{recA.Code, recB.Code}
	successes, unauthorized := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusCreated:
			successes++
		case http.StatusUnauthorized:
			unauthorized++
		}
	}
	assert.Equal(t, 1, successes, "exactly one concurrent lodge must spend the token and succeed (201): %v", codes)
	assert.Equal(t, 1, unauthorized, "the race loser must observe the same uniform unauthorized response as an already-spent token (401): %v", codes)

	metas, err := nodeB.secretStore.ListSecrets(context.Background(), &secretsif.SecretFilter{
		TenantID: "cross-node-tenant",
		Tags:     []string{"credential_request"},
	})
	require.NoError(t, err)
	assert.Len(t, metas, 1, "exactly one pending credential request must have been lodged against this token, never two")
}

// ---- 3. credential-request approved->collected (formerly credentialRequestCollectMu) --

func TestCrossNode_CredentialRequestCollect_ConcurrentTransition(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)
	nodeA.certManager = newTestCertManager(t)
	nodeB.certManager = newTestCertManager(t)

	fx := lodgeAndApprove(t, nodeA, "cross-node-collect-tenant", "cross-node-collect-owner", ApproveCredentialRequestBody{})

	var wg sync.WaitGroup
	var claimedA, claimedB *pendingCredentialRequest
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		claimedA, errA = nodeA.claimCredentialRequestForCollection(context.Background(), fx.requestID)
	}()
	go func() {
		defer wg.Done()
		claimedB, errB = nodeB.claimCredentialRequestForCollection(context.Background(), fx.requestID)
	}()
	wg.Wait()

	results := []struct {
		claimed *pendingCredentialRequest
		err     error
	}{{claimedA, errA}, {claimedB, errB}}
	successes, conflicts := 0, 0
	for _, r := range results {
		switch {
		case r.err == nil && r.claimed != nil:
			successes++
		case errIsAlreadyCollected(r.err):
			conflicts++
		}
	}
	assert.Equal(t, 1, successes, "exactly one concurrent claim must win the approved->collected transition")
	assert.Equal(t, 1, conflicts, "the race loser must observe errCredentialRequestAlreadyCollected, never a second claim")

	final, err := nodeB.getPendingCredentialRequestByID(context.Background(), fx.requestID)
	require.NoError(t, err)
	require.NotNil(t, final)
	assert.Equal(t, credentialRequestStatusCollected, final.Status, "the request must be collected exactly once")
}

// ---- 4. CLI-login approved->collected (formerly cliLoginCollectMu) -----------------

func TestCrossNode_CliLoginCollect_ConcurrentTransition(t *testing.T) {
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)

	now := time.Now().UTC()
	approvedBy := "cross-node-approver"
	req := &pendingCliLoginRequest{
		ID:           "cli-cross-node",
		Status:       cliLoginRequestStatusApproved,
		VerifierHash: hashCredentialSecret("cross-node-verifier"),
		UserCode:     "CROS-NODE",
		CreatedAt:    now,
		ExpiresAt:    now.Add(time.Hour),
		ApprovedAt:   &now,
		ApprovedBy:   approvedBy,
		SessionID:    "sess-cross-node",
		SessionToken: "tok-cross-node",
	}
	require.NoError(t, nodeA.persistCliLoginRequest(context.Background(), req))

	var wg sync.WaitGroup
	var claimedA, claimedB *pendingCliLoginRequest
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		claimedA, errA = nodeA.claimCliLoginRequestForCollection(context.Background(), req.ID)
	}()
	go func() {
		defer wg.Done()
		claimedB, errB = nodeB.claimCliLoginRequestForCollection(context.Background(), req.ID)
	}()
	wg.Wait()

	results := []struct {
		claimed *pendingCliLoginRequest
		err     error
	}{{claimedA, errA}, {claimedB, errB}}
	successes, conflicts := 0, 0
	for _, r := range results {
		switch {
		case r.err == nil && r.claimed != nil:
			successes++
			assert.Equal(t, "tok-cross-node", r.claimed.SessionToken, "the winner must receive the session token exactly once")
		case r.err == errCliLoginRequestAlreadyCollected:
			conflicts++
		}
	}
	assert.Equal(t, 1, successes, "exactly one concurrent claim must win the approved->collected transition")
	assert.Equal(t, 1, conflicts, "the race loser must observe errCliLoginRequestAlreadyCollected, never a second claim, and never a second copy of the token")

	final, err := nodeB.getCliLoginRequestByID(context.Background(), req.ID)
	require.NoError(t, err)
	require.NotNil(t, final)
	assert.Equal(t, cliLoginRequestStatusCollected, final.Status)
	assert.Empty(t, final.SessionToken, "the durable record must never retain the token once collected")
}

// ---- 5. credential issue-and-rebind (formerly credentialRenewalMu) -----------------

func TestCrossNode_CredentialRenewal_ConcurrentTransition(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)
	certMgrA := newTestCertManager(t)
	certMgrB := newTestCertManager(t)
	nodeA.certManager = certMgrA
	nodeB.certManager = certMgrB

	// Bind an initial certificate to a shared account via nodeA (durable, so nodeB
	// sees it too).
	rec := postAccount(t, nodeA, testAdminPrincipal(), AccountRequest{Username: "cross-node-renewal"})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	acct, err := nodeA.getAccount(context.Background(), "cross-node-renewal")
	require.NoError(t, err)

	oldCSR := generateTestCSR(t, "cross-node-renewal-old")
	oldParsed, err := parseAndVerifyCSR(oldCSR)
	require.NoError(t, err)
	oldCfg := clientCertConfigForTest(t, acct)
	issuedOld, err := certMgrA.SignClientCertificateRequest(oldParsed.PublicKey, &oldCfg)
	require.NoError(t, err)

	oldFP, _ := publicKeyFingerprint(oldParsed.RawSubjectPublicKeyInfo)
	require.NoError(t, nodeA.bindCertOnAccount(context.Background(), acct.Username, CertBinding{
		Serial:      issuedOld.SerialNumber,
		Fingerprint: oldFP,
		BoundAt:     time.Now().UTC(),
	}, "test-setup"))

	newCSRA, err := parseAndVerifyCSR(generateTestCSR(t, "cross-node-renewal-new-a"))
	require.NoError(t, err)
	newCSRB, err := parseAndVerifyCSR(generateTestCSR(t, "cross-node-renewal-new-b"))
	require.NoError(t, err)
	fpA, _ := publicKeyFingerprint(newCSRA.RawSubjectPublicKeyInfo)
	fpB, _ := publicKeyFingerprint(newCSRB.RawSubjectPublicKeyInfo)

	var wg sync.WaitGroup
	var issuedA, issuedB *cert.Certificate
	var errA, errB error
	wg.Add(2)
	go func() {
		defer wg.Done()
		issuedA, _, _, errA = nodeA.renewBoundCertificate(context.Background(), issuedOld.SerialNumber, newCSRA, fpA, nil, "renewer-a")
	}()
	go func() {
		defer wg.Done()
		issuedB, _, _, errB = nodeB.renewBoundCertificate(context.Background(), issuedOld.SerialNumber, newCSRB, fpB, nil, "renewer-b")
	}()
	wg.Wait()

	// Two goroutines started together are not guaranteed to overlap: on a loaded
	// runner one can complete the whole renewal — claim, sign, bind, revoke, unbind,
	// release — before the other reaches its claim. Both interleavings must refuse the
	// second renewal, for different reasons, and both are asserted here rather than
	// only the one a fast machine happens to produce:
	//   - overlapping: the loser cannot take the claim -> errCredentialRenewalInProgress
	//   - serialized:  the loser takes the claim, then finds under it that the serial is
	//                  no longer bound (the winner revoked and unbound it)
	//                  -> errCredentialRenewalNoAccountBinding
	// What must never happen in either is a second success, which is a second live
	// certificate minted for one renewal of one serial.
	results := []struct {
		issued *cert.Certificate
		err    error
	}{{issuedA, errA}, {issuedB, errB}}
	successes, refusals := 0, 0
	for _, r := range results {
		switch {
		case r.err == nil:
			successes++
			assert.NotNil(t, r.issued, "a successful renewal must return the certificate it issued")
		case errors.Is(r.err, errCredentialRenewalInProgress), errors.Is(r.err, errCredentialRenewalNoAccountBinding):
			refusals++
			assert.Nil(t, r.issued, "a refused renewal must never have signed a certificate: %v", r.err)
		}
	}
	assert.Equal(t, 1, successes, "exactly one concurrent renewal must claim and sign a new certificate: errA=%v errB=%v", errA, errB)
	assert.Equal(t, 1, refusals, "the race loser must be refused before signing anything, never succeed: errA=%v errB=%v", errA, errB)

	final, err := nodeB.getAccount(context.Background(), "cross-node-renewal")
	require.NoError(t, err)
	newSerials := 0
	for _, b := range final.CertBindings {
		if b.Serial != issuedOld.SerialNumber {
			newSerials++
		}
	}
	assert.Equal(t, 1, newSerials, "exactly one new certificate must ever have been bound for this renewal, never two")
}

// TestCrossNode_CredentialRenewal_SecondAttemptAfterWinnerReleases pins the outcome
// invariant behind the renewal claim, deterministically and without depending on how
// two goroutines interleave: once a serial has been renewed, a second renewal of that
// same serial on another node is refused and mints nothing — no matter that the claim
// is by then long released. The claim record is a mutex, not a rate limiter; the winner
// deletes it on return, so nothing about "the claim is free again" may be read as
// permission to renew a serial that has already been renewed, revoked and unbound.
//
// nodeB resolves the binding before nodeA renews, so nodeB's account cache holds the
// pre-renewal state and the refusal has to come from durable re-resolution rather than
// from nodeB happening not to know about the old binding.
//
// This is the sequential form. The racing form — where nodeB resolves the binding and
// is then descheduled until after nodeA has released the claim — is what
// TestCrossNode_CredentialRenewal_ConcurrentTransition samples; that interleaving is
// scheduler-dependent and cannot be forced from a test, which is precisely why
// renewBoundCertificate re-resolves the account under the claim instead of before it
// (Issue #3775).
func TestCrossNode_CredentialRenewal_SecondAttemptAfterWinnerReleases(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)
	nodeA.certManager = newTestCertManager(t)
	nodeB.certManager = newTestCertManager(t)

	rec := postAccount(t, nodeA, testAdminPrincipal(), AccountRequest{Username: "renewal-after-release"})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	acct, err := nodeA.getAccount(context.Background(), "renewal-after-release")
	require.NoError(t, err)

	oldParsed, err := parseAndVerifyCSR(generateTestCSR(t, "renewal-after-release-old"))
	require.NoError(t, err)
	oldCfg := clientCertConfigForTest(t, acct)
	issuedOld, err := nodeA.certManager.SignClientCertificateRequest(oldParsed.PublicKey, &oldCfg)
	require.NoError(t, err)
	oldFP, _ := publicKeyFingerprint(oldParsed.RawSubjectPublicKeyInfo)
	require.NoError(t, nodeA.bindCertOnAccount(context.Background(), acct.Username, CertBinding{
		Serial:      issuedOld.SerialNumber,
		Fingerprint: oldFP,
		BoundAt:     time.Now().UTC(),
	}, "test-setup"))

	// nodeB resolves the binding before nodeA renews, exactly as a losing attempt
	// would, leaving nodeB's in-memory account cache holding the old serial.
	staleOnB, err := nodeB.getAccountByCertSerial(context.Background(), issuedOld.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, staleOnB, "nodeB must start from the pre-renewal state this test is about")

	winnerCSR, err := parseAndVerifyCSR(generateTestCSR(t, "renewal-after-release-winner"))
	require.NoError(t, err)
	winnerFP, _ := publicKeyFingerprint(winnerCSR.RawSubjectPublicKeyInfo)
	winner, _, _, err := nodeA.renewBoundCertificate(
		context.Background(), issuedOld.SerialNumber, winnerCSR, winnerFP, nil, "renewer-a")
	require.NoError(t, err)
	require.NotNil(t, winner)

	loserCSR, err := parseAndVerifyCSR(generateTestCSR(t, "renewal-after-release-loser"))
	require.NoError(t, err)
	loserFP, _ := publicKeyFingerprint(loserCSR.RawSubjectPublicKeyInfo)
	loser, _, _, err := nodeB.renewBoundCertificate(
		context.Background(), issuedOld.SerialNumber, loserCSR, loserFP, nil, "renewer-b")
	require.ErrorIs(t, err, errCredentialRenewalNoAccountBinding,
		"a renewal of a serial that has already been renewed, revoked and unbound must be refused, "+
			"not permitted because the claim it lost has since been released")
	assert.Nil(t, loser, "the refused renewal must never have signed a certificate")

	final, err := nodeA.getAccount(context.Background(), "renewal-after-release")
	require.NoError(t, err)
	serials := make([]string, 0, len(final.CertBindings))
	for _, b := range final.CertBindings {
		serials = append(serials, b.Serial)
	}
	assert.Equal(t, []string{winner.SerialNumber}, serials,
		"exactly one certificate must be bound after the renewal — the winner's")
}

// TestCrossNode_CredentialRenewal_AbandonedClaimIsRecoverable proves a renewal that
// died between claiming and releasing does not lock the certificate out of renewal
// forever.
//
// The claim record is durable and nothing sweeps it: no read path can see it once it
// expires and releaseCertificateRenewalClaim never runs for a process that crashed.
// Recovery therefore rests entirely on CompareAndSwapSecret treating an expired
// record as absent (Issue #3775). Without that, every later renewal of this serial
// answers 409 RENEWAL_IN_PROGRESS forever — and for an admin whose only credential is
// that certificate, expiry is a permanent lockout.
//
// The abandoned claim is created here with a short TTL rather than by waiting out
// credentialRenewalClaimTTL: the state under test is "a claim record whose TTL has
// elapsed", and this constructs exactly that state through the same
// CompareAndSwapSecret call the production claim path uses.
func TestCrossNode_CredentialRenewal_AbandonedClaimIsRecoverable(t *testing.T) {
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)
	certMgr := newTestCertManager(t)
	nodeA.certManager = certMgr
	nodeB.certManager = certMgr

	rec := postAccount(t, nodeA, testAdminPrincipal(), AccountRequest{Username: "abandoned-claim"})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	acct, err := nodeA.getAccount(context.Background(), "abandoned-claim")
	require.NoError(t, err)

	oldParsed, err := parseAndVerifyCSR(generateTestCSR(t, "abandoned-claim-old"))
	require.NoError(t, err)
	oldCfg := clientCertConfigForTest(t, acct)
	issuedOld, err := certMgr.SignClientCertificateRequest(oldParsed.PublicKey, &oldCfg)
	require.NoError(t, err)
	oldFP, _ := publicKeyFingerprint(oldParsed.RawSubjectPublicKeyInfo)
	require.NoError(t, nodeA.bindCertOnAccount(context.Background(), acct.Username, CertBinding{
		Serial:      issuedOld.SerialNumber,
		Fingerprint: oldFP,
		BoundAt:     time.Now().UTC(),
	}, "test-setup"))

	claimTenant := accountStorageTenant(acct.TenantID)
	claimKey := credentialRenewalClaimKey(issuedOld.SerialNumber)

	// A live claim blocks a second attempt — the property the claim exists for, and
	// the control for the recovery assertion below.
	_, ok, err := nodeA.secretStore.CompareAndSwapSecret(context.Background(), claimTenant+"/"+claimKey, 0,
		&secretsif.SecretRequest{
			Key: claimKey, Value: "", TenantID: claimTenant, CreatedBy: "crashed-renewer",
			Tags: []string{"credential_renewal_claim"}, TTL: time.Hour,
		})
	require.NoError(t, err)
	require.True(t, ok)

	blockedCSR, err := parseAndVerifyCSR(generateTestCSR(t, "abandoned-claim-blocked"))
	require.NoError(t, err)
	blockedFP, _ := publicKeyFingerprint(blockedCSR.RawSubjectPublicKeyInfo)
	_, _, _, err = nodeB.renewBoundCertificate(context.Background(), issuedOld.SerialNumber, blockedCSR, blockedFP, nil, "renewer-b")
	require.ErrorIs(t, err, errCredentialRenewalInProgress,
		"a live claim must block a concurrent renewal on another node")

	// Replace it with the state a crashed renewer leaves behind once its TTL has
	// elapsed: the record is still on disk, but expired.
	current, err := nodeA.secretStore.GetSecret(context.Background(), claimTenant+"/"+claimKey)
	require.NoError(t, err)
	_, ok, err = nodeA.secretStore.CompareAndSwapSecret(context.Background(), claimTenant+"/"+claimKey, current.Version,
		&secretsif.SecretRequest{
			Key: claimKey, Value: "", TenantID: claimTenant, CreatedBy: "crashed-renewer",
			Tags: []string{"credential_renewal_claim"}, TTL: 20 * time.Millisecond,
		})
	require.NoError(t, err)
	require.True(t, ok)

	require.Eventually(t, func() bool {
		_, err := nodeA.secretStore.GetSecret(context.Background(), claimTenant+"/"+claimKey)
		return err != nil
	}, time.Second, 5*time.Millisecond, "the abandoned claim must become unreadable once its TTL elapses")

	recoveredCSR, err := parseAndVerifyCSR(generateTestCSR(t, "abandoned-claim-recovered"))
	require.NoError(t, err)
	recoveredFP, _ := publicKeyFingerprint(recoveredCSR.RawSubjectPublicKeyInfo)
	issuedNew, _, _, err := nodeB.renewBoundCertificate(context.Background(), issuedOld.SerialNumber, recoveredCSR, recoveredFP, nil, "renewer-b")
	require.NoError(t, err, "an expired claim must not block renewal forever; the TTL is the fail-safe")
	require.NotNil(t, issuedNew)

	final, err := nodeA.getAccount(context.Background(), "abandoned-claim")
	require.NoError(t, err)
	newSerials := 0
	for _, b := range final.CertBindings {
		if b.Serial != issuedOld.SerialNumber {
			newSerials++
		}
	}
	assert.Equal(t, 1, newSerials,
		"recovery must issue exactly one new certificate — the blocked attempt must never have signed one")
}

// ---- 6. credential-request pending->approved (previously unprotected) -------------

func TestCrossNode_CredentialRequestApprove_ConcurrentTransition(t *testing.T) {
	t.Parallel()
	nodeA, nodeB := setupTwoNodeSharedStoreServers(t)

	lodged := lodgeTestCredentialRequest(t, nodeA, "cross-node-approve-tenant")
	acctA := createApprovalTestAccount(t, nodeA, "cross-node-approve-owner-a", "cross-node-approve-tenant")
	acctB := createApprovalTestAccount(t, nodeA, "cross-node-approve-owner-b", "cross-node-approve-tenant")

	bodyA := ApproveCredentialRequestBody{Fingerprint: lodged.PublicKeyFingerprint, AccountID: acctA.ID}
	bodyB := ApproveCredentialRequestBody{Fingerprint: lodged.PublicKeyFingerprint, AccountID: acctB.ID}

	var wg sync.WaitGroup
	var recA, recB *httptest.ResponseRecorder
	wg.Add(2)
	go func() {
		defer wg.Done()
		recA = approveCredentialRequest(t, nodeA, implicitAdminPrincipal("approver-a"), lodged.RequestID, bodyA)
	}()
	go func() {
		defer wg.Done()
		recB = approveCredentialRequest(t, nodeB, implicitAdminPrincipal("approver-b"), lodged.RequestID, bodyB)
	}()
	wg.Wait()

	codes := []int{recA.Code, recB.Code}
	successes, conflicts := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusOK:
			successes++
		case http.StatusConflict:
			conflicts++
		}
	}
	// This is the transition that had NO protection at all before Issue #3775: two
	// concurrent approvals could both pass the pending check and both write, binding
	// two different accounts to one CSR with the second write silently winning.
	require.Equal(t, 1, successes, "exactly one concurrent approval must succeed (200): %v", codes)
	require.Equal(t, 1, conflicts, "the race loser must receive 409 Conflict, never a silent second write: %v", codes)

	final, err := nodeB.getPendingCredentialRequestByID(context.Background(), lodged.RequestID)
	require.NoError(t, err)
	require.NotNil(t, final)
	assert.Equal(t, credentialRequestStatusApproved, final.Status)
	assert.Contains(t, []string{acctA.ID, acctB.ID}, final.BoundAccountID,
		"the durably bound account must be exactly the winner's, not a merge or corruption")
}
