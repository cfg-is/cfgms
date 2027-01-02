// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
//
// ADR-036 section 4: publish one stored workflow version with a passkey tap.
//
//	POST /api/v1/workflows/{id}/versions/{version}/publish/begin
//	     Loads the exact stored version, resolves every library script its script steps
//	     reference to the tenant's library version and its approval hash (refusing with
//	     SCRIPT_REFERENCE_UNRESOLVED before any ceremony exists when one does not
//	     resolve) and every workflow it calls to the highest stored version of that
//	     workflow whose publication verifies now (refusing with
//	     WORKFLOW_REFERENCE_UNRESOLVED when one has none), builds the operatorpayload
//	     workflow envelope (tenant, name, version, the canonical content hash and those
//	     script and workflow bindings, with a fresh nonce and expiry) and issues a
//	     WebAuthn challenge equal to its ChallengeHash. The answer also names the
//	     published callers this publish would stop (stopped_callers); it never refuses
//	     for them.
//
//	POST /api/v1/workflows/{id}/versions/{version}/publish/finish
//	     Reloads the version, re-resolves its script and workflow bindings from the
//	     CURRENT library and workflow store, rebuilds the envelope from the CURRENT
//	     canonical hash and refuses unless it equals the one the ceremony issued (a
//	     version edit, a library change or a called workflow's change between begin and
//	     finish changes the challenge), verifies the assertion through VerifyAssertion
//	     (the account's registered credential key is the only trust anchor), and stores
//	     a workflow.Publication, script and workflow bindings included, on that exact
//	     version.
//
// The controller holds no workflow-signing key: it stores the authenticator's assertion
// and re-verifies it with VerifyWorkflowPublication whenever a published version is used.
package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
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

// passkeyCeremony is what a begin and finish passkey ceremony over a web session has as
// its own: the key of its pending state, the audit action of a failed assertion and its
// texts. The publication of a workflow version and the opening of a risky osquery table
// for a query set are two of them.
type passkeyCeremony struct {
	// name starts the log messages.
	name string
	// keyPrefix keys the pending state apart from that of every other ceremony of the
	// same web session, so none can consume or replace another.
	keyPrefix     string
	failureAction string
	needsSession  string
	noSession     string
	noSessionCode string
	expired       string
}

func (c passkeyCeremony) sessionKey(sessID string) string { return c.keyPrefix + sessID }

var workflowPublishCeremony = passkeyCeremony{
	name:          "Workflow publish",
	keyPrefix:     "workflow-publish:",
	failureAction: workflowPublishAuditActionFailure,
	needsSession:  "Publishing requires a cookie-authenticated web session",
	noSession:     "No active publish session — call begin first",
	noSessionCode: "NO_ACTIVE_PUBLISH_SESSION",
	expired:       "Publish session expired — restart with begin",
}

// WorkflowPublishBeginResponse is the JSON response from publish/begin.
type WorkflowPublishBeginResponse struct {
	Assertion   *protocol.CredentialAssertion `json:"assertion"`
	Name        string                        `json:"name"`
	Version     string                        `json:"version"`
	ContentHash string                        `json:"content_hash"` // canonical hash of the version being published
	// ScriptBindings are the library script versions the publication binds; never null.
	ScriptBindings []workflow.ScriptBinding `json:"script_bindings"`
	// WorkflowBindings are the called workflow versions the publication binds; never null.
	WorkflowBindings []workflow.WorkflowBinding `json:"workflow_bindings"`
	// StoppedCallers are the published workflow versions of the tenant that this publish
	// stops until each is published again, in that order; never null.
	StoppedCallers []workflow.StoppedCaller `json:"stopped_callers"`
	// StoppedCallersUnavailable says StoppedCallers, or their EnabledTrigger marks,
	// could not be computed.
	StoppedCallersUnavailable bool `json:"stopped_callers_unavailable,omitempty"`
}

// WorkflowPublishFinishResponse is the JSON response from publish/finish. It carries no
// ceremony state.
type WorkflowPublishFinishResponse struct {
	Name            string    `json:"name"`
	Version         string    `json:"version"`
	ContentHash     string    `json:"content_hash"`
	SignerAccountID string    `json:"signer_account_id"`
	SignedAt        time.Time `json:"signed_at"`
	// WorkflowBindings are the called workflow versions the stored publication binds;
	// never null.
	WorkflowBindings []workflow.WorkflowBinding `json:"workflow_bindings"`
}

// publishBindings is what a publication binds besides the version itself: the library
// script versions its script steps reference and the workflow versions it calls.
type publishBindings struct {
	scripts   []workflow.ScriptBinding
	workflows []workflow.WorkflowBinding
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
	if strings.HasPrefix(name, workflow.ScriptRunWorkflowPrefix) {
		// The one-step workflow of a script version is never published: its publication
		// is the person's tapped publish of the script version.
		body := scriptRunReservedBody()
		s.writeErrorResponse(w, http.StatusConflict, body["error"].(string), body["code"].(string))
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
// The permission is decided with the breadth a request of the account's own gets
// (accountPrincipalBreadth and hasPermission, for a root-scope account too): a
// root-scope account is a platform administrator and holds every permission, any other
// account holds the permissions on it. A disabled account holds nothing, and a root
// agent account (rootAgentSession) holds nothing here either (stricter than its request
// allowlist). Where it holds it: a root-scope account only in the root tenant itself or
// while authorizeRootScopedTenantAccess allows tenantID for it now (an active ADR-025
// crossing), so a standing trigger never acts as a standing crossing; any other account
// when tenantID is its tenant or a descendant. It fails closed: no tenant data, an empty
// tenant id or a lookup error all answer false.
func (s *Server) accountHoldsPermissionIn(ctx context.Context, acct *account, permission, tenantID string) bool {
	if acct == nil || acct.Disabled || tenantID == "" || rootAgentSession(acct) {
		return false
	}
	perms, admin := accountPrincipalBreadth(acct, false)
	if !s.hasPermission(&Principal{Permissions: perms, ImplicitAdmin: admin}, permission) {
		return false
	}
	if acct.RootScope {
		return s.rootScopeReach(ctx, acct, tenantID)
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

// publicationSigner adapts the signer's account record to workflow.PublicationSigner.
type publicationSigner struct {
	s    *Server
	acct *account // permittedAccountView of held
	held *account // the account as stored
	// undecided is why it could not be decided whether held's software credentials are
	// permitted, so that acct lacks them (the root tenant could not be resolved); nil else.
	undecided error
}

func (p publicationSigner) VerifyAssertion(envelope operatorpayload.Envelope, pub *workflow.Publication) error {
	proof, err := proofFromPublication(pub)
	if err != nil {
		return err
	}
	if _, err = p.s.VerifyAssertion(p.acct, envelope, proof); err != nil && p.credentialUndecided(proof.CredentialID) {
		return fmt.Errorf("%w: %w: %w", workflow.ErrPublicationCheckUnavailable, p.undecided, err)
	}
	return err
}

// credentialUndecided reports whether the assertion failed for a credential that acct lacks
// only because the root tenant could not be resolved: the credential id of held is a software
// one, which held's flag and its tenant's listing permit. For any other credential, and for
// one those two already refuse, the failure is a finding.
func (p publicationSigner) credentialUndecided(id []byte) bool {
	if p.undecided == nil || !p.held.AllowSoftwareAuthenticator || !p.s.SoftwareAuthenticatorTenantListed(p.held.TenantID) {
		return false
	}
	return slices.ContainsFunc(p.held.Credentials, func(c WebAuthnCredential) bool {
		return c.isSoftwareAuthenticator() && bytes.Equal(c.ID, id)
	})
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
// tenantID. It is the one check of a publication at every run start (a manual run, a
// trigger fire, an automation grant run and a script step outside a grant) and caches
// nothing. It reads, fresh, the signer's set-up revocation record (setUpRevokedAt), so a
// revocation of what the signer set up revokes the publication everywhere at once, and
// the signer's account record (publicationSignerByID), whose registered credential the
// stored assertion must verify under. The signer's account being disabled or losing
// workflow:publish does not stop the publication.
func (s *Server) VerifyWorkflowPublication(ctx context.Context, tenantID string, vw *workflow.VersionedWorkflow) error {
	return workflow.VerifyPublication(ctx, tenantID, vw, s.publicationSignerByID, s.setUpRevokedAt)
}

// publicationSignerByID is the signer account accountID as the durable store holds it
// now, never the account cache, seen through permittedAccountView (Issue #6143: a
// publication signed by a software credential the policy no longer permits stops
// verifying, and verifies again when it is back on). When the account is gone it is the
// account's deleted-account record (deletedAccountByID), which keeps the passkey public
// keys and revoked credential IDs, seen the same way: a deleted signer counts like a
// disabled one (Epic #6490). It is (nil, nil) when the store holds neither, as for an
// account deleted by an earlier release; a deleted-account record that cannot be read or
// is not valid is an error. Either way the publication does not verify.
func (s *Server) publicationSignerByID(ctx context.Context, accountID string) (workflow.PublicationSigner, error) {
	acct, err := s.accountOrDeletedRecord(ctx, accountID)
	if err != nil || acct == nil {
		return nil, err
	}
	permitted, err := s.permittedAccountView(ctx, acct)
	return publicationSigner{s: s, acct: permitted, held: acct, undecided: err}, nil
}

// ceremonyAccount loads the calling account for a call of ceremony c. It writes the
// response and returns false when the request cannot proceed.
func (s *Server) ceremonyAccount(w http.ResponseWriter, r *http.Request, c passkeyCeremony) (*Principal, string, *account, bool) {
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if principal == nil {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return nil, "", nil, false
	}
	sessID, _ := r.Context().Value(webSessionIDContextKey).(string)
	if sessID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, c.needsSession, "SESSION_REQUIRED")
		return nil, "", nil, false
	}
	acct, err := s.getAccountByID(r.Context(), principal.ID)
	if err != nil {
		s.logger.Error(c.name+": failed to load account",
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
	principal, sessID, acct, ok := s.ceremonyAccount(w, r, workflowPublishCeremony)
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
	// Only a person who holds workflow:publish in the tenant now may publish in it.
	if !s.accountHoldsWorkflowPublish(r.Context(), acct, tenantID) {
		s.writeErrorResponse(w, http.StatusForbidden, "Insufficient permissions", "FORBIDDEN")
		return
	}

	bindings, ok := s.resolvePublishBindings(r.Context(), w, tenantID, target.vw)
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
	if out := s.putPayloadSignSession(r.Context(), workflowPublishCeremony.sessionKey(sessID), &operatorPayloadSignSession{
		data:      *sessionData,
		expires:   time.Now().Add(webAuthnSessionTTL),
		accountID: principal.ID,
		envelope:  envelope,
		hash:      hash,
	}); out != ceremonyOK {
		s.writeCeremonyUnavailable(w)
		return
	}

	stopped, unavailable := s.publishStoppedCallers(r.Context(), tenantID, target.vw, bindings.workflows)
	s.writeResponse(w, http.StatusOK, WorkflowPublishBeginResponse{
		Assertion:        assertion,
		Name:             target.vw.Name,
		Version:          target.version.String(),
		ContentHash:      contentHash,
		ScriptBindings:   nonNilBindings(bindings.scripts),
		WorkflowBindings: nonNilBindings(bindings.workflows),

		StoppedCallers:            stopped,
		StoppedCallersUnavailable: unavailable,
	})
}

// nonNilBindings returns bindings, or an empty slice so the JSON field is never null.
func nonNilBindings[B workflow.ScriptBinding | workflow.WorkflowBinding](bindings []B) []B {
	if bindings == nil {
		return []B{}
	}
	return bindings
}

// resolvePublishBindings resolves everything vw's publication binds in tenantID now: its
// script bindings (publishScriptBindings) and its workflow bindings
// (publishWorkflowBindings). It writes the response and returns false when either
// cannot be bound.
func (s *Server) resolvePublishBindings(ctx context.Context, w http.ResponseWriter, tenantID string, vw *workflow.VersionedWorkflow) (publishBindings, bool) {
	scripts, ok := s.publishScriptBindings(w, tenantID, vw)
	if !ok {
		return publishBindings{}, false
	}
	workflows, ok := s.publishWorkflowBindings(ctx, w, tenantID, vw)
	if !ok {
		return publishBindings{}, false
	}
	return publishBindings{scripts: scripts, workflows: workflows}, true
}

// publishWorkflowBindings binds every workflow vw calls to the highest version tenantID's
// workflow store holds of it whose publication verifies now (VerifyWorkflowPublication).
// It writes a 409 WORKFLOW_REFERENCE_UNRESOLVED saying why the calls cannot be bound,
// naming the called workflow where there is one to name, a 503
// WORKFLOW_REFERENCE_UNCHECKED naming the called version whose publication could not be
// checked, or a 500, and returns false when they cannot all be bound.
func (s *Server) publishWorkflowBindings(ctx context.Context, w http.ResponseWriter, tenantID string, vw *workflow.VersionedWorkflow) ([]workflow.WorkflowBinding, bool) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	lookup := workflow.WorkflowBindingLookup{Verify: s.VerifyWorkflowPublication}
	if h != nil {
		lookup.ConfigStore = h.configStore
	}
	bindings, err := workflow.ResolveWorkflowBindings(ctx, tenantID, vw, lookup)
	if errors.Is(err, workflow.ErrWorkflowReferenceUnresolved) {
		s.logger.Info("Workflow publish: called workflow does not resolve",
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusConflict,
			"Not published: "+logging.SanitizeLogValue(err.Error())+
				fmt.Sprintf("; call each workflow by name, at most %d distinct workflows, publish each one first, then publish this version",
					workflow.MaxBoundWorkflowCalls),
			"WORKFLOW_REFERENCE_UNRESOLVED")
		return nil, false
	}
	var unchecked *workflow.UncheckedVersionError
	if errors.As(err, &unchecked) {
		s.logger.Error("Workflow publish: the publication of a called workflow could not be checked",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, fmt.Sprintf(
			"Not published: the publication of called workflow %q version %s could not be checked; try again shortly, or publish that workflow again first",
			logging.SanitizeLogValue(unchecked.Name), unchecked.Version), "WORKFLOW_REFERENCE_UNCHECKED")
		return nil, false
	}
	if err != nil {
		s.logger.Error("Workflow publish: failed to resolve workflow bindings",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve called workflows", "STORE_ERROR")
		return nil, false
	}
	return bindings, true
}

// publishScriptBindings resolves the library script versions vw's script steps reference
// in tenantID's CURRENT library. It writes a 400 OUTBOUND_DESTINATION_NOT_LITERAL, a 400 SCRIPT_REFERENCE_UNRESOLVED (or a 500)
// and returns false when they cannot all be bound.
func (s *Server) publishScriptBindings(w http.ResponseWriter, tenantID string, vw *workflow.VersionedWorkflow) ([]workflow.ScriptBinding, bool) {
	// A stored version that predates the outbound destination rule is never published.
	if err := workflow.CheckOutboundDestinationInDefinition(vw.Workflow); err != nil {
		if !errors.Is(err, workflow.ErrOutboundDestinationNotLiteral) {
			s.logger.Error("Workflow publish: definition cannot be inspected", "error", logging.SanitizeLogValue(err.Error()))
			s.writeErrorResponse(w, http.StatusInternalServerError, "Workflow version cannot be published", "INTERNAL_ERROR")
			return nil, false
		}
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "OUTBOUND_DESTINATION_NOT_LITERAL")
		return nil, false
	}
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
func (s *Server) newPublishChallenge(w http.ResponseWriter, tenantID string, vw *workflow.VersionedWorkflow, bindings publishBindings) (operatorpayload.Envelope, string, [32]byte, bool) {
	nonce, err := generateOperatorPayloadSignNonce()
	if err != nil {
		s.logger.Error("Workflow publish begin: nonce generation failed",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to generate nonce", "NONCE_ERROR")
		return operatorpayload.Envelope{}, "", [32]byte{}, false
	}
	// Whole seconds in UTC, so the expiry survives storage and rebuilds the same bytes.
	expiresAt := time.Now().Add(operatorpayload.WorkflowEnvelopeMaxTTL).UTC().Truncate(time.Second)
	envelope, contentHash, err := workflow.PublicationEnvelope(tenantID, vw, bindings.scripts, bindings.workflows, nonce, expiresAt)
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

// takeCeremonySession consumes the pending state of ceremony c of sessID. It is single
// use: it is consumed whatever the outcome. It writes the response and returns false
// when there is no live state issued to principalID.
func (s *Server) takeCeremonySession(w http.ResponseWriter, r *http.Request, c passkeyCeremony, sessID, principalID string) (*operatorPayloadSignSession, bool) {
	pending, out := s.takePayloadSignSession(r.Context(), c.sessionKey(sessID))
	if out == ceremonyUnavailable {
		s.writeCeremonyUnavailable(w)
		return nil, false
	}
	if out != ceremonyOK || (pending.accountID != "" && pending.accountID != principalID) {
		s.writeErrorResponse(w, http.StatusBadRequest, c.noSession, c.noSessionCode)
		return nil, false
	}
	if time.Now().After(pending.expires) {
		s.writeErrorResponse(w, http.StatusBadRequest, c.expired, "SESSION_EXPIRED")
		return nil, false
	}
	return pending, true
}

// finishThrottled reports whether failed attempts on the web session or client IP have
// tripped the sign throttle, writing the response when they have.
func (s *Server) finishThrottled(w http.ResponseWriter, sessID, ipKey string) bool {
	blocked, _ := s.checkSignThrottle(signSessionThrottleKey(sessID))
	if !blocked && ipKey != "" {
		blocked, _ = s.checkSignThrottle(signIPThrottleKey(ipKey))
	}
	if blocked {
		s.writeErrorResponse(w, http.StatusTooManyRequests, "Too many failed attempts — try again later", "THROTTLED")
	}
	return blocked
}

// rebuildPublishEnvelope reloads the version's CURRENT canonical hash and bindings into
// the envelope the ceremony issued and refuses unless its challenge equals the issued
// one: an edit, or a changed binding, between begin and finish changes the envelope, so
// the signed challenge no longer matches.
func rebuildPublishEnvelope(tenantID string, vw *workflow.VersionedWorkflow, bindings publishBindings, pending *operatorPayloadSignSession) (operatorpayload.Envelope, string, int, string, string) {
	envelope, contentHash, err := workflow.PublicationEnvelope(tenantID, vw, bindings.scripts, bindings.workflows, pending.envelope.Nonce, pending.envelope.ExpiresAt)
	if err != nil {
		return operatorpayload.Envelope{}, "", http.StatusConflict, "Workflow version cannot be published", "INVALID_ENVELOPE"
	}
	rebuilt, err := operatorpayload.ChallengeHash(envelope)
	if err != nil || rebuilt != pending.hash {
		return operatorpayload.Envelope{}, "", http.StatusConflict, "Workflow version changed since the publish ceremony began — restart with begin", "VERSION_CHANGED"
	}
	return envelope, contentHash, 0, "", ""
}

// rebuildPublishChallenge re-resolves vw's script and workflow bindings from the CURRENT
// library and workflow store (a refusal there is not a throttle failure) and rebuilds
// the envelope the ceremony issued, counting a changed version, library or called
// workflow through fail. It writes the response and returns false when the ceremony
// cannot proceed.
func (s *Server) rebuildPublishChallenge(ctx context.Context, w http.ResponseWriter, tenantID string, vw *workflow.VersionedWorkflow, pending *operatorPayloadSignSession, fail func(int, string, string)) (operatorpayload.Envelope, string, publishBindings, bool) {
	bindings, ok := s.resolvePublishBindings(ctx, w, tenantID, vw)
	if !ok {
		return operatorpayload.Envelope{}, "", publishBindings{}, false
	}
	envelope, contentHash, status, msg, code := rebuildPublishEnvelope(tenantID, vw, bindings, pending)
	if status != 0 {
		fail(status, msg, code)
		return operatorpayload.Envelope{}, "", publishBindings{}, false
	}
	return envelope, contentHash, bindings, true
}

// ceremonyAssertion is a verified assertion and the credential that made it.
type ceremonyAssertion struct {
	proof      *OperatorWebAuthnProof
	credential *WebAuthnCredential
	newCount   uint32
}

// verifyCeremonyAssertion reads the assertion from the request body and verifies it over
// envelope under acct's registered credential, refusing a non-advancing sign count. It
// writes the response (counting a throttle failure through fail where the attempt is a
// failed verification) and returns false when the assertion does not verify.
func (s *Server) verifyCeremonyAssertion(w http.ResponseWriter, r *http.Request, c passkeyCeremony, acct *account, principalID string, envelope operatorpayload.Envelope, fail func(int, string, string)) (*ceremonyAssertion, bool) {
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
		s.logger.Warn(c.name+" finish: assertion verification failed",
			"principal_id", logging.SanitizeLogValue(principalID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.auditSoftwareAuthenticatorFailure(r.Context(), acct, proof.CredentialID, c.failureAction)
		fail(http.StatusBadRequest, "WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return nil, false
	}
	newCount := parsed.Response.AuthenticatorData.Counter
	if !signCountAdvances(credential.SignCount, newCount) {
		s.logger.Warn(c.name+" finish: sign count not advancing — potential authenticator clone",
			"principal_id", logging.SanitizeLogValue(principalID))
		s.auditSoftwareAuthenticatorFailure(r.Context(), acct, proof.CredentialID, c.failureAction)
		fail(http.StatusBadRequest, "WebAuthn verification failed", "WEBAUTHN_VERIFY_ERROR")
		return nil, false
	}
	return &ceremonyAssertion{proof: proof, credential: credential, newCount: newCount}, true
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
	principal, sessID, acct, ok := s.ceremonyAccount(w, r, workflowPublishCeremony)
	if !ok {
		return
	}
	pending, ok := s.takeCeremonySession(w, r, workflowPublishCeremony, sessID, principal.ID)
	if !ok {
		return
	}
	ipKey := s.clientIPKey(r)
	if s.finishThrottled(w, sessID, ipKey) {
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
	envelope, contentHash, bindings, ok := s.rebuildPublishChallenge(r.Context(), w, tenantID, target.vw, pending, fail)
	if !ok {
		return
	}
	verified, ok := s.verifyCeremonyAssertion(w, r, workflowPublishCeremony, acct, principal.ID, envelope, fail)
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
		ScriptBindings:    bindings.scripts,
		WorkflowBindings:  bindings.workflows,
	}
	if !s.storePublication(w, r, target, tenantID, acct, &published) {
		return
	}

	s.writeResponse(w, http.StatusOK, WorkflowPublishFinishResponse{
		Name:             published.Name,
		Version:          target.version.String(),
		ContentHash:      contentHash,
		SignerAccountID:  acct.ID,
		SignedAt:         signedAt,
		WorkflowBindings: nonNilBindings(bindings.workflows),
	})
}

// auditWorkflowPublish records workflow.publish naming the workflow, version, content
// hash, script and workflow bindings and signer, plus the software-authenticator fields for the signing credential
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
			// The called workflow versions the signer approved with the version.
			"workflow_bindings": nonNilBindings(vw.Publication.WorkflowBindings),
		}).
		Details(softwareAuthenticatorAuditDetails(signer, signingCredential))
	return s.auditManager.RecordEvent(ctx, b)
}

// Run now of a library script is one act (Epic #6900): POST
// /api/v1/workflows/script-run-<id>/execute with the exact script version, the targets
// and the parameter values, under workflow:execute and the one start check. The
// one-step workflow (workflow.BuildScriptRunWorkflow) adds nothing to the script
// version: it is never saved, published or read from the workflow store. Wherever it is
// resolved (the run, a trigger's set-up pin and fire, the run-workflow state) it is
// built from the script version the run tenant's library chain holds, and it may run
// only while a person's tapped publish or approval of that script version holds
// (scriptVersionPublished). The engine admits it through VerifyScriptRunWorkflow.

// Run-workflow states of GET /scripts/{id}/versions/{version}/run-workflow.
const (
	// runWorkflowPublished: a person published (or approved with a tap) the script
	// version as it is now, and that record still stands (personRecordStands): it runs
	// now.
	runWorkflowPublished = "published"
	// runWorkflowUnpublished: it does not run now.
	runWorkflowUnpublished = "unpublished"
)

// ScriptRunWorkflowResponse is the run-now state of a script version.
type ScriptRunWorkflowResponse struct {
	State           string `json:"state"`
	WorkflowID      string `json:"workflow_id"`
	WorkflowVersion string `json:"workflow_version"`
	// ContentHash is the canonical hash of the one-step workflow built from the script
	// version now: the hash a trigger set up for it pins.
	ContentHash string `json:"content_hash"`
	// RunTenant is the ID of the tenant the request acts in (runScopeForRequest): the
	// tenant ?tenant= names, else the caller's own. A run now of the same request runs
	// there and selects only that tenant's devices.
	RunTenant string `json:"run_tenant"`
}

// Errors of deriveScriptRun.
var (
	errScriptRunNotFound    = errors.New("the script version is not in the run tenant's library chain")
	errScriptRunNotRunnable = errors.New("the script version cannot be run as a workflow")
	errScriptRunUnavailable = errors.New("the script library could not be read")
	errScriptRunUnpublished = errors.New("no person published the script version with a tap")
)

// scriptRunDeriver derives the one-step workflow of a script version (Server).
type scriptRunDeriver interface {
	deriveScriptRun(ctx context.Context, rs workflowRunScope, scriptID, version string) (*scriptRunContent, error)
	scriptRunOwner(ctx context.Context, rs workflowRunScope, scriptID string) (string, error)
}

// scriptRunContent is a script version, the tenant whose library holds it, the one-step
// workflow built from it and that workflow's canonical content hash, and whether a
// person published the script version with a tap (scriptVersionPublished).
type scriptRunContent struct {
	vs        *script.VersionedScript
	owner     string
	vw        *workflow.VersionedWorkflow
	hash      string
	published bool
}

// scriptRunID is the script id a workflow name with the reserved prefix names.
func scriptRunID(name string) (string, bool) {
	id, ok := strings.CutPrefix(name, workflow.ScriptRunWorkflowPrefix)
	return id, ok && id != ""
}

// deriveScriptRun resolves script id at the exact version for rs (resolveRunScript:
// the library chain of rs's tenant, with rs's origin, ceiling and target honoured),
// builds its one-step workflow and decides whether a person published the script
// version with a tap. Nothing is read from the workflow store and nothing is stored.
// Errors: errScriptRunNotFound, errScriptRunNotRunnable, errScriptRunUnavailable and
// *workflow.AmbiguousWorkflowError.
func (s *Server) deriveScriptRun(ctx context.Context, rs workflowRunScope, scriptID, version string) (*scriptRunContent, error) {
	vs, owner, err := s.resolveRunScript(ctx, rs, scriptID, version)
	if err != nil {
		return nil, err
	}
	c, err := buildScriptRunContent(vs, owner)
	if err != nil {
		return nil, err
	}
	if c.published, err = s.scriptVersionPublished(ctx, owner, vs); err != nil {
		s.logger.Error("Script run: whether the script version is published could not be decided",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("%w: %w", errScriptRunUnavailable, err)
	}
	return c, nil
}

// scriptRunOwner is the tenant whose library holds script id for rs (scriptRunHolder).
func (s *Server) scriptRunOwner(ctx context.Context, rs workflowRunScope, scriptID string) (string, error) {
	_, owner, err := s.resolveRunScript(ctx, rs, scriptID, "")
	return owner, err
}

// resolveRunScript reads script id at version ("" is the latest) from the library of
// the tenant scriptRunHolder picks for rs, and returns it with that tenant.
func (s *Server) resolveRunScript(ctx context.Context, rs workflowRunScope, scriptID, version string) (*script.VersionedScript, string, error) {
	repo, isTenantLib := s.ScriptRepository().(*script.TenantScriptRepository)
	if !isTenantLib || repo == nil || s.tenantManager == nil {
		return nil, "", errScriptRunUnavailable
	}
	// The library chain never resolves an id holding ".." (ResolveInherited), and no
	// published script has one: it is not found rather than a library failure.
	if scriptID == "" || strings.Contains(scriptID, "..") || !scriptRefCanExist(scriptID, version) {
		return nil, "", errScriptRunNotFound
	}
	owner, err := s.scriptRunHolder(ctx, repo, rs, scriptID)
	if err != nil {
		return nil, "", err
	}
	vs, _, err := repo.ResolveInherited(ctx, []string{owner}, scriptID, version)
	if err := s.runScriptLookupError(vs, version, err); err != nil {
		return nil, "", err
	}
	return vs, owner, nil
}

// scriptRunHolder picks the library a script-run of scriptID resolves in for rs, the
// way a workflow name resolves (resolveWorkflow): every library of the chain of rs's
// tenant up to the root tenant that holds the id is a holder. With ?origin= the holder
// it names is used (any other origin is not found). Without it, a single holder is used,
// except that a targeted request never silently picks a library below the caller's own
// scope tenant (the target or a tenant between them); several holders, or such a one,
// are a *workflow.AmbiguousWorkflowError naming them, so a nearer library holding the
// same id never silently changes what runs.
func (s *Server) scriptRunHolder(ctx context.Context, repo *script.TenantScriptRepository, rs workflowRunScope, scriptID string) (string, error) {
	chain, err := s.runScriptChain(ctx, rs.tenant)
	if err != nil {
		return "", err
	}
	holders, err := s.scriptHolders(ctx, repo, chain, scriptID)
	if err != nil {
		return "", err
	}
	switch {
	case rs.origin != "":
		if slices.Contains(holders, rs.origin) {
			return rs.origin, nil
		}
		return "", errScriptRunNotFound
	case len(holders) == 0:
		return "", errScriptRunNotFound
	case len(holders) > 1 || rs.targeted && belowCeiling(chain, holders[0], rs.ceiling):
		return "", &workflow.AmbiguousWorkflowError{Holders: holders}
	}
	return holders[0], nil
}

// scriptHolders is every tenant of chain whose own library holds script id, nearest
// first (the owner each lookup reads back).
func (s *Server) scriptHolders(ctx context.Context, repo *script.TenantScriptRepository, chain []string, scriptID string) ([]string, error) {
	var holders []string
	for _, tenantID := range chain {
		_, owner, err := repo.ResolveInherited(ctx, []string{tenantID}, scriptID, "")
		switch {
		case errors.Is(err, script.ErrScriptNotFound) || err != nil && configMissing(err):
		case err != nil:
			s.logger.Error("Script run: library lookup failed", "error", logging.SanitizeLogValue(err.Error()))
			return nil, errScriptRunUnavailable
		case !slices.Contains(holders, owner):
			holders = append(holders, owner)
		}
	}
	return holders, nil
}

// belowCeiling reports whether holder sits below ceiling on chain (nearest first): the
// target of a targeted request or a tenant between it and the caller's scope tenant. A
// holder or ceiling chain does not name counts as below.
func belowCeiling(chain []string, holder, ceiling string) bool {
	h, c := slices.Index(chain, holder), slices.Index(chain, ceiling)
	return h < 0 || c < 0 || h < c
}

// runScriptChain is runTenant's library chain up to its root tenant.
func (s *Server) runScriptChain(ctx context.Context, runTenant string) ([]string, error) {
	path, err := s.tenantManager.GetTenantPath(ctx, runTenant)
	if err != nil || len(path) == 0 {
		return nil, errScriptRunUnavailable
	}
	chain, err := tenant.LibraryChain(ctx, s.tenantManager, runTenant, path[0])
	if err != nil {
		return nil, errScriptRunUnavailable
	}
	return chain, nil
}

// runScriptLookupError maps the library chain lookup of a script at version ("" is
// the latest) to errScriptRunNotFound, errScriptRunUnavailable or nil.
func (s *Server) runScriptLookupError(vs *script.VersionedScript, version string, err error) error {
	switch {
	case errors.Is(err, script.ErrScriptNotFound) || err != nil && configMissing(err):
		return errScriptRunNotFound
	case err != nil:
		s.logger.Error("Script run: library lookup failed", "error", logging.SanitizeLogValue(err.Error()))
		return errScriptRunUnavailable
	case version == "" && vs != nil && vs.Metadata != nil && vs.Metadata.Version != nil, hasVersion(vs, version):
		return nil
	}
	return errScriptRunNotFound
}

// buildScriptRunContent builds the one-step workflow of vs, held in owner's library.
func buildScriptRunContent(vs *script.VersionedScript, owner string) (*scriptRunContent, error) {
	built, err := workflow.BuildScriptRunWorkflow(owner, vs)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errScriptRunNotRunnable, err)
	}
	hash, err := workflow.CanonicalWorkflowHash(built)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errScriptRunNotRunnable, err)
	}
	return &scriptRunContent{vs: vs, owner: owner, vw: built, hash: hash}, nil
}

// VerifyScriptRunWorkflow is the engine's script-run verifier (workflow.ScriptRunVerifier)
// for vw, a script-run workflow whose script ownerTenant's library holds: it reads the
// script version vw names from ownerTenant's library, rebuilds the one-step workflow and
// requires its canonical hash to equal vw's, and requires a person's tapped publish or
// approval of the script version now (scriptVersionPublished). It returns the content
// hash and the one binding (script id, version, ScriptApprovalHash in ownerTenant). It
// reads no workflow store and stores nothing.
func (s *Server) VerifyScriptRunWorkflow(ctx context.Context, ownerTenant string, vw *workflow.VersionedWorkflow) (*workflow.ScriptRunPublication, error) {
	vs, hash, err := s.verifiedScriptRunVersion(ctx, ownerTenant, vw)
	if err != nil {
		return nil, err
	}
	scriptID, _ := scriptRunID(vw.Name)
	return &workflow.ScriptRunPublication{ContentHash: hash, Bindings: []workflow.ScriptBinding{{
		ScriptID: scriptID, ScriptVersion: vw.SemanticVersion.String(), ApprovalHash: script.ScriptApprovalHash(ownerTenant, vs)}}}, nil
}

// verifiedScriptRunVersion is the check VerifyScriptRunWorkflow and the approval
// evaluator share: the script version the script-run workflow vw names in ownerTenant's
// library, vw's canonical hash, and nil only when vw is exactly the one-step workflow of
// that version and a person's tapped publish or approval of it stands now.
func (s *Server) verifiedScriptRunVersion(ctx context.Context, ownerTenant string, vw *workflow.VersionedWorkflow) (*script.VersionedScript, string, error) {
	vs, err := s.scriptRunVersionIn(ownerTenant, vw)
	if err != nil {
		return nil, "", err
	}
	c, err := buildScriptRunContent(vs, ownerTenant)
	if err != nil {
		return nil, "", err
	}
	if got, err := workflow.CanonicalWorkflowHash(vw); err != nil || got != c.hash {
		return nil, "", errors.New("the workflow is not the one-step workflow of the script version")
	}
	published, err := s.scriptVersionPublished(ctx, ownerTenant, vs)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %w", errScriptRunUnavailable, err)
	}
	if !published {
		return nil, "", errScriptRunUnpublished
	}
	return vs, c.hash, nil
}

// ScriptRunVersionResolver resolves the script version a script-run workflow vw names in
// ownerTenant's library, proving vw is that version's built-in one-step workflow and that
// a person's publication of it stands. Server.ResolveScriptRunVersion is the production one.
type ScriptRunVersionResolver func(ctx context.Context, ownerTenant string, vw *workflow.VersionedWorkflow) (*script.VersionedScript, error)

// ResolveScriptRunVersion implements ScriptRunVersionResolver through verifiedScriptRunVersion.
func (s *Server) ResolveScriptRunVersion(ctx context.Context, ownerTenant string, vw *workflow.VersionedWorkflow) (*script.VersionedScript, error) {
	vs, _, err := s.verifiedScriptRunVersion(ctx, ownerTenant, vw)
	return vs, err
}

// scriptRunVersionIn reads the script version the script-run workflow vw names (its
// name and version) from ownerTenant's own library; errScriptRunNotFound otherwise.
func (s *Server) scriptRunVersionIn(ownerTenant string, vw *workflow.VersionedWorkflow) (*script.VersionedScript, error) {
	if vw == nil {
		return nil, errScriptRunNotFound
	}
	scriptID, ok := scriptRunID(vw.Name)
	version := vw.SemanticVersion.String()
	resolver, isResolver := s.ScriptRepository().(script.TenantScriptResolver)
	if !ok || !isResolver || ownerTenant == "" || !scriptRefCanExist(scriptID, version) {
		return nil, errScriptRunNotFound
	}
	vs, err := resolver.GetForTenant(ownerTenant, scriptID, version)
	if err != nil || !hasVersion(vs, version) {
		return nil, errScriptRunNotFound
	}
	return vs, nil
}

// writeScriptRunError answers a failed deriveScriptRun: 404 SCRIPT_NOT_FOUND, 422
// SCRIPT_NOT_RUNNABLE, or 503 SERVICE_UNAVAILABLE.
func (s *Server) writeScriptRunError(w http.ResponseWriter, err error) {
	status, msg, code := scriptRunErrorAnswer(err)
	s.writeErrorResponse(w, status, msg, code)
}

// scriptRunErrorAnswer is the status, message and code of a failed deriveScriptRun.
func scriptRunErrorAnswer(err error) (int, string, string) {
	switch {
	case errors.Is(err, errScriptRunNotFound):
		return http.StatusNotFound, "Script not found", "SCRIPT_NOT_FOUND"
	case errors.Is(err, errScriptRunNotRunnable):
		return http.StatusUnprocessableEntity, "the script version cannot be run as a workflow", "SCRIPT_NOT_RUNNABLE"
	}
	return http.StatusServiceUnavailable, "Script library not available", "SERVICE_UNAVAILABLE"
}

// handleGetScriptRunWorkflow handles GET /api/v1/scripts/{id}/versions/{version}/run-workflow:
// whether the script version runs now in the tenant the request acts in (published: a
// person published or approved it with a tap and that record still stands; unpublished: not), with
// the id, version and content hash of its one-step workflow, and that tenant's ID.
func (s *Server) handleGetScriptRunWorkflow(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	if h == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "workflow engine not available", "WORKFLOW_UNAVAILABLE")
		return
	}
	scriptID, version := mux.Vars(r)["id"], mux.Vars(r)["version"]
	if !isExactScriptVersion(version) {
		s.writeInvalidRunScriptVersion(w, scriptID, version)
		return
	}
	rs, ok := h.runScopeForRequest(w, r, workflowTargetRefusedAuditAction)
	if !ok {
		return
	}
	c, err := s.deriveScriptRun(r.Context(), rs, scriptID, version)
	var ambiguous *workflow.AmbiguousWorkflowError
	switch {
	case errors.As(err, &ambiguous):
		h.sendResolveError(w, workflow.ScriptRunWorkflowName(scriptID), err)
		return
	case err != nil:
		s.writeScriptRunError(w, err)
		return
	}
	state := runWorkflowUnpublished
	if c.published {
		state = runWorkflowPublished
	}
	s.writeSuccessResponse(w, ScriptRunWorkflowResponse{State: state, WorkflowID: c.vw.Name,
		WorkflowVersion: c.vw.Version, ContentHash: c.hash, RunTenant: rs.tenant})
}

// resolveScriptRun resolves a run of the script-run workflow name in rs (handleExecuteWorkflow):
// the exact script version the request names (version, required; not the latest of
// anything stored), built from rs's library chain, which a person published with a tap.
// It writes the refusal and returns false: 400 INVALID_VERSION without one exact version,
// 404 VERSION_NOT_FOUND for a script version the chain does not hold, 422
// SCRIPT_NOT_RUNNABLE, 409 VERSION_NOT_PUBLISHED, 503 when it cannot be decided.
func (h *WorkflowHandler) resolveScriptRun(w http.ResponseWriter, r *http.Request, rs workflowRunScope, name, version string) (manualRun, bool) {
	scriptID, _ := scriptRunID(name)
	if !isExactScriptVersion(version) {
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{
			"error": "a script run names one exact script version", "code": "INVALID_VERSION"})
		return manualRun{}, false
	}
	if h.scriptRuns == nil {
		h.sendError(w, http.StatusServiceUnavailable, "script runs are not available")
		return manualRun{}, false
	}
	c, err := h.scriptRuns.deriveScriptRun(r.Context(), rs, scriptID, version)
	var ambiguous *workflow.AmbiguousWorkflowError
	switch {
	case errors.As(err, &ambiguous):
		h.sendResolveError(w, name, err)
	case errors.Is(err, errScriptRunNotFound):
		h.sendJSON(w, http.StatusNotFound, map[string]interface{}{"error": "the version is not present", "code": "VERSION_NOT_FOUND"})
	case err != nil:
		status, msg, code := scriptRunErrorAnswer(err)
		h.sendJSON(w, status, map[string]interface{}{"error": msg, "code": code})
	case !c.published:
		h.sendJSON(w, http.StatusConflict, scriptRunNotPublishedBody())
	default:
		return manualRun{scope: rs, vw: c.vw, owner: c.owner, vs: c.vs}, true
	}
	return manualRun{}, false
}

// scriptRunNotPublishedBody is the 409 answer to a run of a script version no person
// published with a tap (or whose publisher may no longer publish it).
func scriptRunNotPublishedBody() map[string]interface{} {
	return map[string]interface{}{"error": "the version is not published", "code": "VERSION_NOT_PUBLISHED"}
}
