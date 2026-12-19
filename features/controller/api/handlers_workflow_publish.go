// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
//
// ADR-036 section 4: publish one stored workflow version with a passkey tap.
//
//	POST /api/v1/workflows/{id}/versions/{version}/publish/begin
//	     Loads the exact stored version, resolves every library script its script steps
//	     reference to the tenant's library version and its approval hash (refusing with
//	     SCRIPT_REFERENCE_UNRESOLVED before any ceremony exists when one does not
//	     resolve), builds the operatorpayload workflow envelope (tenant, name, version,
//	     the canonical content hash and those script bindings, with a fresh nonce and
//	     expiry) and issues a WebAuthn challenge equal to its ChallengeHash.
//
//	POST /api/v1/workflows/{id}/versions/{version}/publish/finish
//	     Reloads the version, re-resolves its script bindings from the CURRENT library,
//	     rebuilds the envelope from the CURRENT canonical hash and refuses unless it
//	     equals the one the ceremony issued (a version edit or a library change between
//	     begin and finish changes the challenge), verifies the assertion through
//	     VerifyAssertion (the account's registered credential key is the only trust
//	     anchor), and stores a workflow.Publication, script bindings included, on that
//	     exact version.
//
// The controller holds no workflow-signing key: it stores the authenticator's assertion
// and re-verifies it with VerifyWorkflowPublication whenever a published version is used.
package api

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// workflowPublishAuditAction is the audit action recorded for a completed publish.
const workflowPublishAuditAction = "workflow.publish"

// workflowPublishAuditActionFailure is the audit action for a publish assertion by a
// software authenticator that did not verify (Issue #6144).
const workflowPublishAuditActionFailure = "workflow.publish.failure"

// workflowPublishSessionKey keys a publish ceremony apart from a payload-sign ceremony
// of the same web session, so neither can consume or replace the other.
func workflowPublishSessionKey(sessID string) string { return "workflow-publish:" + sessID }

// WorkflowPublishBeginResponse is the JSON response from publish/begin.
type WorkflowPublishBeginResponse struct {
	Assertion   *protocol.CredentialAssertion `json:"assertion"`
	Name        string                        `json:"name"`
	Version     string                        `json:"version"`
	ContentHash string                        `json:"content_hash"` // canonical hash of the version being published
	// ScriptBindings are the library script versions the publication binds; never null.
	ScriptBindings []workflow.ScriptBinding `json:"script_bindings"`
}

// WorkflowPublishFinishResponse is the JSON response from publish/finish. It carries no
// ceremony state.
type WorkflowPublishFinishResponse struct {
	Name            string    `json:"name"`
	Version         string    `json:"version"`
	ContentHash     string    `json:"content_hash"`
	SignerAccountID string    `json:"signer_account_id"`
	SignedAt        time.Time `json:"signed_at"`
}

// publishTarget is the stored workflow version a publish request addresses.
type publishTarget struct {
	store   *workflow.WorkflowStore
	version workflow.SemanticVersion
	vw      *workflow.VersionedWorkflow
}

// loadPublishTarget resolves the tenant store for the caller and loads the exact stored
// version named in the URL. It writes the response and returns false when the request
// is refused; a version outside the caller's tenant is simply not found.
func (s *Server) loadPublishTarget(w http.ResponseWriter, r *http.Request) (*publishTarget, bool) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	if h == nil || h.engine == nil || h.configStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "workflow engine not available", "WORKFLOW_UNAVAILABLE")
		return nil, false
	}
	vars := mux.Vars(r)
	name := vars["id"]
	sv, err := workflow.ParseSemanticVersion(vars["version"])
	if name == "" || err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "a workflow name and semantic version are required", "INVALID_VERSION")
		return nil, false
	}
	store, ok := h.workflowStoreForRequest(w, r)
	if !ok {
		return nil, false
	}
	vw, err := store.GetWorkflow(r.Context(), name, *sv)
	if err != nil || vw == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "workflow version not found", "NOT_FOUND")
		return nil, false
	}
	return &publishTarget{store: store, version: *sv, vw: vw}, true
}

// accountHoldsWorkflowPublish reports whether acct may publish in tenantID right now: it
// is enabled and either root-scoped or holds workflow:publish with tenantID inside its
// own tenant's subtree. It is deliberately not accountHoldsOperatorPayloadSigning, which
// answers for a different permission.
//
// A root-scope account publishes in any tenant, as it always has: that rule is kept
// here, in the publish caller, and is wider than accountHoldsPermissionIn's root-scope
// rule (the root tenant itself or an active ADR-025 crossing), which the fire-time
// trigger check uses. Every other account goes through accountHoldsPermissionIn.
func (s *Server) accountHoldsWorkflowPublish(ctx context.Context, acct *account, tenantID string) bool {
	if acct != nil && !acct.Disabled && acct.RootScope {
		return true
	}
	return s.accountHoldsPermissionIn(ctx, acct, workflow.PublishPermission, tenantID)
}

// accountHoldsPermissionIn reports whether acct holds permission in tenantID right now.
// A disabled account holds nothing. A root agent account (rootAgentSession) holds
// nothing here. Any other root-scope account holds it only in the root tenant itself or
// while authorizeRootScopedTenantAccess allows tenantID for it now (an active ADR-025
// crossing), so a standing trigger never acts as a standing crossing. Every other
// account holds it when permission is in its permissions and tenantID is its tenant or
// a descendant. It fails closed: no tenant data, an empty tenant id or a lookup error
// all answer false.
func (s *Server) accountHoldsPermissionIn(ctx context.Context, acct *account, permission, tenantID string) bool {
	if acct == nil || acct.Disabled || tenantID == "" {
		return false
	}
	if acct.RootScope {
		return s.rootScopeReach(ctx, acct, tenantID)
	}
	if !slices.Contains(acct.Permissions, permission) {
		return false
	}
	return s.tenantSubtreeContains(ctx, acct.TenantID, tenantID)
}

// rootScopeReach reports whether acct, a root-scope account, reaches tenantID now: the
// root tenant itself, or a tenant authorizeRootScopedTenantAccess allows for it (an
// active ADR-025 crossing). A root agent account reaches nothing here.
func (s *Server) rootScopeReach(ctx context.Context, acct *account, tenantID string) bool {
	if rootAgentSession(acct) || s.tenantManager == nil {
		return false
	}
	return s.authorizeRootScopedTenantAccess(ctx, acct.ID, tenantID) == tenantAuthAllowed
}

// publicationSigner adapts a live account to workflow.PublicationSigner.
type publicationSigner struct {
	s    *Server
	acct *account
}

func (p publicationSigner) Enabled() bool { return !p.acct.Disabled }

func (p publicationSigner) VerifyAssertion(envelope operatorpayload.Envelope, pub *workflow.Publication) error {
	proof, err := proofFromPublication(pub)
	if err != nil {
		return err
	}
	_, err = p.s.VerifyAssertion(p.acct, envelope, proof)
	return err
}

// proofFromPublication decodes the stored assertion fields.
func proofFromPublication(pub *workflow.Publication) (*OperatorWebAuthnProof, error) {
	dec := base64.RawURLEncoding.DecodeString
	var proof OperatorWebAuthnProof
	var err error
	if proof.CredentialID, err = dec(pub.CredentialID); err != nil {
		return nil, errors.New("stored credential id is malformed")
	}
	if proof.AuthenticatorData, err = dec(pub.AuthenticatorData); err != nil {
		return nil, errors.New("stored authenticator data is malformed")
	}
	if proof.ClientDataJSON, err = dec(pub.ClientDataJSON); err != nil {
		return nil, errors.New("stored client data is malformed")
	}
	if proof.Signature, err = dec(pub.Signature); err != nil {
		return nil, errors.New("stored signature is malformed")
	}
	return &proof, nil
}

// VerifyWorkflowPublication re-verifies the stored Publication of vw, a version stored in
// tenantID. It reads the signer account live on every call and caches nothing.
func (s *Server) VerifyWorkflowPublication(ctx context.Context, tenantID string, vw *workflow.VersionedWorkflow) error {
	return workflow.VerifyPublication(ctx, tenantID, vw,
		func(ctx context.Context, accountID string) (workflow.PublicationSigner, error) {
			acct, err := s.getAccountByID(ctx, accountID)
			if err != nil || acct == nil {
				return nil, err
			}
			// Issue #6143: a publication signed by a software credential the policy no
			// longer permits stops verifying (and verifies again when it is back on).
			permitted, _ := s.permittedAccountView(ctx, acct)
			return publicationSigner{s: s, acct: permitted}, nil
		},
		func(ctx context.Context, accountID, permissionID, tenantID string) bool {
			if permissionID != workflow.PublishPermission {
				return false
			}
			acct, err := s.getAccountByID(ctx, accountID)
			return err == nil && s.accountHoldsWorkflowPublish(ctx, acct, tenantID)
		})
}

// ceremonyAccount loads the calling account for a publish ceremony call. It writes the
// response and returns false when the request cannot proceed.
func (s *Server) ceremonyAccount(w http.ResponseWriter, r *http.Request) (*Principal, string, *account, bool) {
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if principal == nil {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return nil, "", nil, false
	}
	sessID, _ := r.Context().Value(webSessionIDContextKey).(string)
	if sessID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Publishing requires a cookie-authenticated web session", "SESSION_REQUIRED")
		return nil, "", nil, false
	}
	acct, err := s.getAccountByID(r.Context(), principal.ID)
	if err != nil {
		s.logger.Error("Workflow publish: failed to load account",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to load account", "STORE_ERROR")
		return nil, "", nil, false
	}
	if acct == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "Account not found", "ACCOUNT_NOT_FOUND")
		return nil, "", nil, false
	}
	return principal, sessID, acct, true
}

// handleWorkflowPublishBegin handles POST /api/v1/workflows/{id}/versions/{version}/publish/begin.
func (s *Server) handleWorkflowPublishBegin(w http.ResponseWriter, r *http.Request) {
	wa := s.getWebAuthn()
	if wa == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}
	principal, sessID, acct, ok := s.ceremonyAccount(w, r)
	if !ok {
		return
	}
	permitted, _ := s.permittedAccountView(r.Context(), acct)
	if len(permitted.Credentials) == 0 {
		s.writeErrorResponse(w, http.StatusConflict,
			"No WebAuthn credentials registered — enroll a passkey first", "NO_CREDENTIALS")
		return
	}
	target, ok := s.loadPublishTarget(w, r)
	if !ok {
		return
	}
	tenantID := target.store.TenantID()
	// A publication the signer could not later pass VerifyPublication with is refused now.
	if !s.accountHoldsWorkflowPublish(r.Context(), acct, tenantID) {
		s.writeErrorResponse(w, http.StatusForbidden, "Insufficient permissions", "FORBIDDEN")
		return
	}

	bindings, ok := s.publishScriptBindings(w, tenantID, target.vw)
	if !ok {
		return
	}
	envelope, contentHash, hash, ok := s.newPublishChallenge(w, tenantID, target.vw, bindings)
	if !ok {
		return
	}

	assertion, sessionData, err := wa.BeginLogin(buildWebauthnUser(permitted),
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithChallenge(hash[:]))
	if err != nil {
		s.logger.Error("Workflow publish begin: BeginLogin failed",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to begin publish ceremony", "WEBAUTHN_BEGIN_ERROR")
		return
	}
	if out := s.putPayloadSignSession(r.Context(), workflowPublishSessionKey(sessID), &operatorPayloadSignSession{
		data:      *sessionData,
		expires:   time.Now().Add(webAuthnSessionTTL),
		accountID: principal.ID,
		envelope:  envelope,
		hash:      hash,
	}); out != ceremonyOK {
		s.writeCeremonyUnavailable(w)
		return
	}

	s.writeResponse(w, http.StatusOK, WorkflowPublishBeginResponse{
		Assertion:      assertion,
		Name:           target.vw.Name,
		Version:        target.version.String(),
		ContentHash:    contentHash,
		ScriptBindings: nonNilBindings(bindings),
	})
}

// nonNilBindings returns bindings, or an empty slice so the JSON field is never null.
func nonNilBindings(bindings []workflow.ScriptBinding) []workflow.ScriptBinding {
	if bindings == nil {
		return []workflow.ScriptBinding{}
	}
	return bindings
}

// publishScriptBindings resolves the library script versions vw's script steps reference
// in tenantID's CURRENT library. It writes a 400 SCRIPT_REFERENCE_UNRESOLVED (or a 500)
// and returns false when they cannot all be bound.
func (s *Server) publishScriptBindings(w http.ResponseWriter, tenantID string, vw *workflow.VersionedWorkflow) ([]workflow.ScriptBinding, bool) {
	s.mu.RLock()
	repo := s.scriptRepo
	s.mu.RUnlock()
	resolver, _ := repo.(script.TenantScriptResolver)
	bindings, err := workflow.ResolveScriptBindings(tenantID, vw, resolver)
	if errors.Is(err, workflow.ErrScriptReferenceUnresolved) {
		s.logger.Info("Workflow publish: script reference does not resolve",
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusBadRequest,
			"A script step references a script version that is not in the workflow tenant's library",
			"SCRIPT_REFERENCE_UNRESOLVED")
		return nil, false
	}
	if err != nil {
		s.logger.Error("Workflow publish: failed to resolve script bindings",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve script references", "STORE_ERROR")
		return nil, false
	}
	return bindings, true
}

// newPublishChallenge builds the publish envelope for vw in tenantID with a fresh nonce
// and ceremony expiry, and its WebAuthn challenge hash. It writes the response and
// returns false when the envelope cannot be built.
func (s *Server) newPublishChallenge(w http.ResponseWriter, tenantID string, vw *workflow.VersionedWorkflow, bindings []workflow.ScriptBinding) (operatorpayload.Envelope, string, [32]byte, bool) {
	nonce, err := generateOperatorPayloadSignNonce()
	if err != nil {
		s.logger.Error("Workflow publish begin: nonce generation failed",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to generate nonce", "NONCE_ERROR")
		return operatorpayload.Envelope{}, "", [32]byte{}, false
	}
	// Whole seconds in UTC, so the expiry survives storage and rebuilds the same bytes.
	expiresAt := time.Now().Add(operatorpayload.WorkflowEnvelopeMaxTTL).UTC().Truncate(time.Second)
	envelope, contentHash, err := workflow.PublicationEnvelope(tenantID, vw, bindings, nonce, expiresAt)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Workflow version cannot be published", "INVALID_ENVELOPE")
		return operatorpayload.Envelope{}, "", [32]byte{}, false
	}
	hash, err := operatorpayload.ChallengeHash(envelope)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Workflow version cannot be published", "INVALID_ENVELOPE")
		return operatorpayload.Envelope{}, "", [32]byte{}, false
	}
	return envelope, contentHash, hash, true
}

// takePublishSession consumes the publish ceremony session of sessID. The session is
// single use: it is consumed whatever the outcome. It writes the response and returns
// false when there is no live session issued to principalID.
func (s *Server) takePublishSession(w http.ResponseWriter, r *http.Request, sessID, principalID string) (*operatorPayloadSignSession, bool) {
	pending, out := s.takePayloadSignSession(r.Context(), workflowPublishSessionKey(sessID))
	if out == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return nil, false
	}
	if out != ceremonyOK || (pending.accountID != "" && pending.accountID != principalID) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"No active publish session — call begin first", "NO_ACTIVE_PUBLISH_SESSION")
		return nil, false
	}
	if time.Now().After(pending.expires) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Publish session expired — restart with begin", "SESSION_EXPIRED")
		return nil, false
	}
	return pending, true
}

// publishThrottled reports whether failed attempts on the web session or client IP have
// tripped the sign throttle, writing the response when they have.
func (s *Server) publishThrottled(w http.ResponseWriter, sessID, ipKey string) bool {
	blocked, _ := s.checkSignThrottle(signSessionThrottleKey(sessID))
	if !blocked && ipKey != "" {
		blocked, _ = s.checkSignThrottle(signIPThrottleKey(ipKey))
	}
	if blocked {
		s.writeErrorResponse(w, http.StatusTooManyRequests, "Too many failed attempts — try again later", "THROTTLED")
	}
	return blocked
}

// rebuildPublishEnvelope reloads the version's CURRENT canonical hash into the envelope
// the ceremony issued and refuses unless its challenge equals the issued one: an edit
// between begin and finish changes the hash, so the signed challenge no longer matches.
func rebuildPublishEnvelope(tenantID string, vw *workflow.VersionedWorkflow, bindings []workflow.ScriptBinding, pending *operatorPayloadSignSession) (operatorpayload.Envelope, string, int, string, string) {
	envelope, contentHash, err := workflow.PublicationEnvelope(tenantID, vw, bindings, pending.envelope.Nonce, pending.envelope.ExpiresAt)
	if err != nil {
		return operatorpayload.Envelope{}, "", http.StatusConflict, "Workflow version cannot be published", "INVALID_ENVELOPE"
	}
	rebuilt, err := operatorpayload.ChallengeHash(envelope)
	if err != nil || rebuilt != pending.hash {
		return operatorpayload.Envelope{}, "", http.StatusConflict, "Workflow version changed since the publish ceremony began — restart with begin", "VERSION_CHANGED"
	}
	return envelope, contentHash, 0, "", ""
}

// rebuildPublishChallenge re-resolves vw's script bindings from the CURRENT library (a
// refusal there is not a throttle failure) and rebuilds the envelope the ceremony
// issued, counting a changed version or library through fail. It writes the response
// and returns false when the ceremony cannot proceed.
func (s *Server) rebuildPublishChallenge(w http.ResponseWriter, tenantID string, vw *workflow.VersionedWorkflow, pending *operatorPayloadSignSession, fail func(int, string, string)) (operatorpayload.Envelope, string, []workflow.ScriptBinding, bool) {
	bindings, ok := s.publishScriptBindings(w, tenantID, vw)
	if !ok {
		return operatorpayload.Envelope{}, "", nil, false
	}
	envelope, contentHash, status, msg, code := rebuildPublishEnvelope(tenantID, vw, bindings, pending)
	if status != 0 {
		fail(status, msg, code)
		return operatorpayload.Envelope{}, "", nil, false
	}
	return envelope, contentHash, bindings, true
}

// publishAssertion is a verified publish assertion and the credential that made it.
type publishAssertion struct {
	proof      *OperatorWebAuthnProof
	credential *WebAuthnCredential
	newCount   uint32
}

// verifyPublishAssertion reads the assertion from the request body and verifies it over
// envelope under acct's registered credential, refusing a non-advancing sign count. It
// writes the response (counting a throttle failure through fail where the attempt is a
// failed verification) and returns false when the assertion does not verify.
func (s *Server) verifyPublishAssertion(w http.ResponseWriter, r *http.Request, acct *account, principalID string, envelope operatorpayload.Envelope, fail func(int, string, string)) (*publishAssertion, bool) {
	body, err := readAllAndClose(r)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Failed to read request body", "INVALID_BODY")
		return nil, false
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		fail(http.StatusBadRequest, "WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return nil, false
	}
	raw := parsed.Raw.AssertionResponse
	proof := &OperatorWebAuthnProof{
		AuthenticatorData: []byte(raw.AuthenticatorData),
		ClientDataJSON:    []byte(raw.ClientDataJSON),
		Signature:         []byte(raw.Signature),
		CredentialID:      parsed.RawID,
	}
	// Issue #6143: verify against the permitted view; acct stays the full record for the
	// sign-count persist.
	permitted, _ := s.permittedAccountView(r.Context(), acct)
	credential, err := s.VerifyAssertion(permitted, envelope, proof)
	if err != nil {
		s.logger.Warn("Workflow publish finish: assertion verification failed",
			"principal_id", logging.SanitizeLogValue(principalID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.auditSoftwareAuthenticatorFailure(r.Context(), acct, proof.CredentialID, workflowPublishAuditActionFailure)
		fail(http.StatusBadRequest, "WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return nil, false
	}
	newCount := parsed.Response.AuthenticatorData.Counter
	if !signCountAdvances(credential.SignCount, newCount) {
		s.logger.Warn("Workflow publish finish: sign count not advancing — potential authenticator clone",
			"principal_id", logging.SanitizeLogValue(principalID))
		s.auditSoftwareAuthenticatorFailure(r.Context(), acct, proof.CredentialID, workflowPublishAuditActionFailure)
		fail(http.StatusBadRequest, "WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return nil, false
	}
	return &publishAssertion{proof: proof, credential: credential, newCount: newCount}, true
}

// storePublication stores published over target's version and audits it. An unaudited
// publish must not stand, so an audit failure puts the version back as it was. It
// writes the response and returns false on failure.
func (s *Server) storePublication(w http.ResponseWriter, r *http.Request, target *publishTarget, tenantID string, acct *account, published *workflow.VersionedWorkflow) bool {
	if err := target.store.StoreWorkflow(r.Context(), published); err != nil {
		s.logger.Error("Workflow publish finish: failed to store publication",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to store publication", "STORE_ERROR")
		return false
	}
	if err := s.auditWorkflowPublish(r.Context(), tenantID, acct, published); err != nil {
		s.logger.Error("Workflow publish finish: audit failed, withdrawing publication",
			"error", logging.SanitizeLogValue(err.Error()))
		if rbErr := target.store.StoreWorkflow(r.Context(), target.vw); rbErr != nil {
			s.logger.Error("Workflow publish finish: failed to withdraw publication",
				"error", logging.SanitizeLogValue(rbErr.Error()))
		}
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to audit publication", "AUDIT_ERROR")
		return false
	}
	return true
}

// handleWorkflowPublishFinish handles POST /api/v1/workflows/{id}/versions/{version}/publish/finish.
func (s *Server) handleWorkflowPublishFinish(w http.ResponseWriter, r *http.Request) {
	if s.getWebAuthn() == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return
	}
	principal, sessID, acct, ok := s.ceremonyAccount(w, r)
	if !ok {
		return
	}
	pending, ok := s.takePublishSession(w, r, sessID, principal.ID)
	if !ok {
		return
	}
	ipKey := s.clientIPKey(r)
	if s.publishThrottled(w, sessID, ipKey) {
		return
	}
	fail := func(status int, msg, code string) {
		s.recordSignFailures(sessID, ipKey)
		s.writeErrorResponse(w, status, msg, code)
	}

	target, ok := s.loadPublishTarget(w, r)
	if !ok {
		return
	}
	tenantID := target.store.TenantID()
	envelope, contentHash, bindings, ok := s.rebuildPublishChallenge(w, tenantID, target.vw, pending, fail)
	if !ok {
		return
	}
	verified, ok := s.verifyPublishAssertion(w, r, acct, principal.ID, envelope, fail)
	if !ok {
		return
	}
	if !s.accountHoldsWorkflowPublish(r.Context(), acct, tenantID) {
		s.writeErrorResponse(w, http.StatusForbidden, "Insufficient permissions", "FORBIDDEN")
		return
	}
	s.persistAdvancedSignCount(r.Context(), acct, verified.credential.ID, verified.newCount, principal.ID, "Workflow publish finish")

	b64 := base64.RawURLEncoding.EncodeToString
	signedAt := time.Now().UTC()
	published := *target.vw
	published.Publication = &workflow.Publication{
		ContentHash:       contentHash,
		Nonce:             pending.envelope.Nonce,
		ExpiresAt:         pending.envelope.ExpiresAt,
		CredentialID:      b64(verified.credential.ID),
		AuthenticatorData: b64(verified.proof.AuthenticatorData),
		ClientDataJSON:    b64(verified.proof.ClientDataJSON),
		Signature:         b64(verified.proof.Signature),
		SignerAccountID:   acct.ID,
		SignedAt:          signedAt,
		ScriptBindings:    bindings,
	}
	if !s.storePublication(w, r, target, tenantID, acct, &published) {
		return
	}

	s.writeResponse(w, http.StatusOK, WorkflowPublishFinishResponse{
		Name:            published.Name,
		Version:         target.version.String(),
		ContentHash:     contentHash,
		SignerAccountID: acct.ID,
		SignedAt:        signedAt,
	})
}

// auditWorkflowPublish records workflow.publish naming the workflow, version, content
// hash, script bindings and signer, plus the software-authenticator fields for the signing credential
// (Issue #6144). A failure is returned: an unaudited publish fails. signer is the full
// record of the signing account.
func (s *Server) auditWorkflowPublish(ctx context.Context, tenantID string, signer *account, vw *workflow.VersionedWorkflow) error {
	if s.auditManager == nil {
		return errors.New("audit manager unavailable")
	}
	signerID := signer.ID
	signingCredential, _ := base64.RawURLEncoding.DecodeString(vw.Publication.CredentialID)
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventDataModification).
		Action(workflowPublishAuditAction).
		User(signerID, business.AuditUserTypeHuman).
		Resource("workflow", vw.Name, vw.Name).
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityHigh).
		Details(map[string]interface{}{
			"name":          vw.Name,
			"version":       vw.SemanticVersion.String(),
			"hash":          vw.Publication.ContentHash,
			"signer":        signerID,
			"credential_id": vw.Publication.CredentialID,
			// The library script versions the signer approved with the version.
			"script_bindings": nonNilBindings(vw.Publication.ScriptBindings),
		}).
		Details(softwareAuthenticatorAuditDetails(signer, signingCredential))
	return s.auditManager.RecordEvent(ctx, b)
}

// Run now of a library script is a trigger of its published one-step workflow (Epic
// #6900): workflow.BuildScriptRunWorkflow builds the workflow version of one script
// version, POST /scripts/{id}/versions/{version}/run-workflow saves it, a person who
// may publish publishes it through the publish ceremony above, its permission list is
// set through PUT /workflows/{id}/versions/{version}/permissions, and a run is POST
// /workflows/{id}/execute with the exact version and the run inputs.

// Run-workflow states of GET /scripts/{id}/versions/{version}/run-workflow.
const (
	runWorkflowMissing   = "missing"   // no version of the one-step workflow is saved
	runWorkflowSaved     = "saved"     // saved, not published (or its Publication no longer verifies)
	runWorkflowPublished = "published" // saved, published, and its Publication binds the script version as it is now
	runWorkflowStale     = "stale"     // saved, but the script version changed since it was built or published
	runWorkflowForeign   = "foreign"   // the workflow name is held by an ancestor tenant (not named)
)

// ScriptRunWorkflowResponse is the state of a script version's one-step workflow.
type ScriptRunWorkflowResponse struct {
	State           string `json:"state"`
	WorkflowID      string `json:"workflow_id"`
	WorkflowVersion string `json:"workflow_version"`
	// ContentHash is the canonical hash of the workflow version built from the script
	// version now; a saved version with another hash is stale.
	ContentHash string `json:"content_hash"`
	// MayPublish is whether the caller may publish in the tenant right now.
	MayPublish bool `json:"may_publish"`
}

// scriptRunWorkflow is a script version and the one-step workflow built from it, in
// the tenant whose library holds the script.
type scriptRunWorkflow struct {
	h      *WorkflowHandler
	rs     workflowRunScope
	vs     *script.VersionedScript
	built  *workflow.VersionedWorkflow
	hash   string
	stored *workflow.VersionedWorkflow
}

// loadScriptRunWorkflow reads the script version the URL names from the library of
// the tenant the request acts in and builds its one-step workflow. It writes the
// response and returns false when the request is refused.
func (s *Server) loadScriptRunWorkflow(w http.ResponseWriter, r *http.Request) (*scriptRunWorkflow, bool) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	if h == nil || h.engine == nil || h.configStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "workflow engine not available", "WORKFLOW_UNAVAILABLE")
		return nil, false
	}
	req := runScriptRef{ScriptID: mux.Vars(r)["id"], ScriptVersion: mux.Vars(r)["version"]}
	if !isExactScriptVersion(req.ScriptVersion) {
		s.writeInvalidRunScriptVersion(w, req.ScriptID, req.ScriptVersion)
		return nil, false
	}
	rs, ok := h.runScopeForRequest(w, r, workflowTargetRefusedAuditAction)
	if !ok {
		return nil, false
	}
	vs, ok := s.readRunScript(w, rs.tenant, &req)
	if !ok {
		return nil, false
	}
	return s.buildScriptRunWorkflow(w, r, h, rs, vs)
}

// buildScriptRunWorkflow builds vs's one-step workflow and reads the version of it the
// tenant holds, if any.
func (s *Server) buildScriptRunWorkflow(w http.ResponseWriter, r *http.Request, h *WorkflowHandler, rs workflowRunScope, vs *script.VersionedScript) (*scriptRunWorkflow, bool) {
	built, err := workflow.BuildScriptRunWorkflow(vs)
	if err != nil {
		s.logger.Warn("Script run workflow refused", "script_id", logging.SanitizeLogValue(vs.Metadata.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusUnprocessableEntity, "the script version cannot be run as a workflow", "SCRIPT_NOT_RUNNABLE")
		return nil, false
	}
	hash, err := workflow.CanonicalWorkflowHash(built)
	if err != nil {
		s.writeErrorResponse(w, http.StatusUnprocessableEntity, "the script version cannot be run as a workflow", "SCRIPT_NOT_RUNNABLE")
		return nil, false
	}
	rw := &scriptRunWorkflow{h: h, rs: rs, vs: vs, built: built, hash: hash}
	rw.stored, _ = workflow.NewWorkflowStore(h.configStore, rs.tenant).GetWorkflow(r.Context(), built.Name, built.SemanticVersion)
	return rw, true
}

// runWorkflowState decides the state of the one-step workflow (see the runWorkflow*
// states). A foreign state does not name the ancestor that holds the name.
func (s *Server) runWorkflowState(ctx context.Context, rw *scriptRunWorkflow) string {
	if rw.stored == nil {
		found, err := rw.h.resolveWorkflow(ctx, rw.rs, rw.built.Name)
		if err == nil && found.OwnerTenant != rw.rs.tenant {
			return runWorkflowForeign
		}
		return runWorkflowMissing
	}
	if storedHash, err := workflow.CanonicalWorkflowHash(rw.stored); err != nil || storedHash != rw.hash {
		return runWorkflowStale
	}
	if _, err := s.publishedContentHash(ctx, rw.rs.tenant, rw.stored); err != nil {
		return runWorkflowSaved
	}
	b, bound := workflow.FindScriptBinding(rw.stored.Publication.ScriptBindings, rw.vs.Metadata.ID, rw.built.Version)
	if !bound || b.ApprovalHash != script.ScriptApprovalHash(rw.rs.tenant, rw.vs) {
		return runWorkflowStale
	}
	return runWorkflowPublished
}

// runWorkflowResponse is the state of rw for the caller.
func (s *Server) runWorkflowResponse(r *http.Request, rw *scriptRunWorkflow) ScriptRunWorkflowResponse {
	resp := ScriptRunWorkflowResponse{State: s.runWorkflowState(r.Context(), rw), WorkflowID: rw.built.Name,
		WorkflowVersion: rw.built.Version, ContentHash: rw.hash}
	if p, ok := r.Context().Value(principalContextKey).(*Principal); ok && p.AccountBound {
		acct, err := s.getAccountByID(r.Context(), p.ID)
		resp.MayPublish = err == nil && s.accountHoldsWorkflowPublish(r.Context(), acct, rw.rs.tenant)
	}
	return resp
}

// handleGetScriptRunWorkflow handles GET /api/v1/scripts/{id}/versions/{version}/run-workflow:
// the state of the script version's one-step workflow in the tenant the request acts in.
func (s *Server) handleGetScriptRunWorkflow(w http.ResponseWriter, r *http.Request) {
	rw, ok := s.loadScriptRunWorkflow(w, r)
	if !ok {
		return
	}
	s.writeSuccessResponse(w, s.runWorkflowResponse(r, rw))
}

// handlePostScriptRunWorkflow handles POST /api/v1/scripts/{id}/versions/{version}/run-workflow:
// it saves the one-step workflow version built from the script version in the
// caller's own tenant (workflow:write). A version already saved with the same content
// is kept as it is, Publication included; a stale one is replaced and must be
// published again. A name an ancestor holds is not saved (409 RUN_WORKFLOW_FOREIGN).
// Saving never publishes.
func (s *Server) handlePostScriptRunWorkflow(w http.ResponseWriter, r *http.Request) {
	rw, ok := s.loadScriptRunWorkflow(w, r)
	if !ok {
		return
	}
	switch s.runWorkflowState(r.Context(), rw) {
	case runWorkflowForeign:
		s.writeErrorResponse(w, http.StatusConflict, "an ancestor tenant holds this workflow name", "RUN_WORKFLOW_FOREIGN")
		return
	case runWorkflowMissing, runWorkflowStale:
		if rw.rs.targeted {
			s.writeErrorResponse(w, http.StatusForbidden, "the one-step workflow is saved in the caller's own tenant only", "FORBIDDEN")
			return
		}
		if err := workflow.NewWorkflowStore(rw.h.configStore, rw.rs.tenant).StoreWorkflow(r.Context(), rw.built); err != nil {
			s.logger.Error("Failed to save script run workflow", "script_id", logging.SanitizeLogValue(rw.vs.Metadata.ID),
				"error", logging.SanitizeLogValue(err.Error()))
			s.writeErrorResponse(w, http.StatusInternalServerError, "failed to save the workflow", "INTERNAL_ERROR")
			return
		}
		rw.stored = rw.built
	}
	s.writeSuccessResponse(w, s.runWorkflowResponse(r, rw))
}

// checkScriptRunContent reports whether vw, saved in tenantID under a name with the
// reserved prefix workflow.ScriptRunWorkflowPrefix, is exactly the one-step workflow
// the script version it names (script id from the name, version from vw) builds in
// that tenant's library: same canonical content hash. Anything else (another step,
// another script, an edited input) is an error.
func (s *Server) checkScriptRunContent(_ context.Context, tenantID string, vw *workflow.VersionedWorkflow) error {
	id := strings.TrimPrefix(vw.Name, workflow.ScriptRunWorkflowPrefix)
	version := vw.SemanticVersion.String()
	resolver, ok := s.scriptRepo.(script.TenantScriptResolver)
	if !ok || !scriptRefCanExist(id, version) {
		return errors.New("the named script version cannot be read")
	}
	vs, err := resolver.GetForTenant(tenantID, id, version)
	if err != nil {
		return err
	}
	built, err := workflow.BuildScriptRunWorkflow(vs)
	if err != nil {
		return err
	}
	want, err := workflow.CanonicalWorkflowHash(built)
	if err != nil {
		return err
	}
	if got, err := workflow.CanonicalWorkflowHash(vw); err != nil || got != want {
		return errors.New("the content is not the script version's one-step workflow")
	}
	return nil
}
