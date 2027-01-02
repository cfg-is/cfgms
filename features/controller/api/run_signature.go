// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// A person's signature over one run now of a library script (Epic #6900).
//
// POST /api/v1/operator-payload/sign/begin with a library_run (passkey) and POST
// /api/v1/operator-payload/library-run/envelope (a local X.509 signature) build the
// envelope a person signs for a run of a script version: the server resolves the
// version as the run now of script-run-<id> resolves it and binds the SHA-256 of its
// exact bytes, its interpreter, the signed parameter values and the names of the
// parameters the controller fills at dispatch (operatorpayload.LibraryRunContent under
// operatorpayload.LibraryRunShell; script.PersonRunParameters splits them). POST
// /api/v1/workflows/script-run-<id>/execute requires the proof from a person as the
// run_signature body field, and it stands in for that request's presence tap
// (signedRunExemptForRequest): before anything starts the server rebuilds the envelope
// from the run it is about to start, verifies that the proof is the caller's, refuses
// an expired envelope and a nonce already used, and records the signature on the run's
// origin. The workflow run step checks it against the run again and copies it onto
// the queue entries, and the dispatcher sends it to every target, locked or not, whose
// steward verifies it again.
//
// Signed targets: sign/begin and the envelope route resolve the selector in the run
// tenant only (runTenantTargets), and the execute refuses a signature that names a
// device that is not a device of the run tenant the caller may act in
// (checkSignedTargets). The run resolves its own targets from its targets input; the
// run step refuses a run that targets a device the signature does not name, the
// dispatcher does not send it to a locked steward that is not one of them
// (locked_run_unsigned), and every steward checks membership itself.

// Error codes of the run_signature field of the execute route.
const (
	errCodeRunSignatureRequired    = "RUN_SIGNATURE_REQUIRED"
	errCodeRunSignatureNotAllowed  = "RUN_SIGNATURE_NOT_ALLOWED"
	errCodeInvalidRunSignature     = "INVALID_RUN_SIGNATURE"
	errCodeRunSignatureExpired     = "RUN_SIGNATURE_EXPIRED"
	errCodeRunSignatureNotVerified = "RUN_SIGNATURE_NOT_VERIFIED"
	errCodeRunSignatureNonceUsed   = "RUN_SIGNATURE_NONCE_USED"
	// errCodeBindingsUnavailable answers 503 when the run tenant's admin DNA
	// bindings of the script cannot be read.
	errCodeBindingsUnavailable = "BINDINGS_UNAVAILABLE"
)

// RunSignatureRequest is the optional run_signature field of a run now of a library
// script: the envelope coordinates the person signed and exactly one proof. The
// signed content is never taken from the request; the server rebuilds it from the
// run it starts.
type RunSignatureRequest struct {
	Targets []string `json:"targets"`
	Nonce   string   `json:"nonce"`
	// ExpiresAt is the RFC3339 envelope expiry, at most
	// operatorpayload.ActionEnvelopeMaxTTL from now.
	ExpiresAt string `json:"expires_at"`
	// ExecutionContext must be empty: a run now of a library script runs under the
	// steward's default account and delivers no execution context.
	ExecutionContext string `json:"execution_context,omitempty"`
	OperatorProof
}

// runSignatureVerifier verifies a person's proof over an envelope as the request's
// caller (Server.verifyRunSignature) and applies the tenant's target bound to the
// signed targets (Server.checkTargetBound).
type runSignatureVerifier interface {
	verifyRunSignature(ctx context.Context, envelope operatorpayload.Envelope, proof OperatorProof) (string, error)
	checkTargetBound(ctx context.Context, principal *Principal, tenantID string, targets []string, payload auditedPayload, credentialID string) (string, bool)
	// ScriptParamBindings reads the run tenant's admin parameter bindings of a
	// library script, which the run step reads too (Server.ScriptParamBindings).
	ScriptParamBindings(ctx context.Context, tenantID, scriptID string) (map[string]string, error)
	// signedTargetsActable reports whether every signed target is a device of the
	// run tenant the caller may act in (Server.signedTargetsActable).
	signedTargetsActable(r *http.Request, runTenant string, targets []string) (bool, error)
}

// verifyRunSignature verifies proof over envelope as the authenticated principal in
// ctx, through the shared operator-envelope verification: X.509 by the signature over
// the canonical bytes plus the operator certificate's chain, payload-signing marker,
// revocation and binding to the caller's account (verifyActionX509); WebAuthn by an
// assertion of a credential registered to the caller's own account, whose owner holds
// operator-payload:sign (verifyActionWebAuthn). Exactly one proof is accepted. It
// returns the credential identifier.
func (s *Server) verifyRunSignature(ctx context.Context, envelope operatorpayload.Envelope, proof OperatorProof) (string, error) {
	if (proof.X509 == nil) == (proof.WebAuthn == nil) {
		return "", errors.New("operator proof must carry exactly one credential type")
	}
	if proof.X509 != nil {
		return s.verifyActionX509(ctx, envelope, proof.X509)
	}
	return s.verifyActionWebAuthn(ctx, envelope, proof.WebAuthn)
}

// libraryRunOf is the run a person signs for a run of vs with the literal parameter
// values params, under the run tenant's admin parameter bindings bindings: the script
// id, the SHA-256 of the version's exact bytes (the bytes the dispatcher sends), its
// interpreter, and the signed values and controller-filled names
// script.PersonRunParameters gives (the run step compares the same split). Its
// operatorpayload.LibraryRunContent is the signed content.
func libraryRunOf(vs *script.VersionedScript, params, bindings map[string]string) operatorpayload.LibraryRun {
	sum := sha256.Sum256([]byte(vs.Content))
	signed, controller := script.PersonRunParameters(vs.Metadata, bindings, params)
	return operatorpayload.LibraryRun{
		ScriptID:             vs.Metadata.ID,
		ScriptSHA256:         hex.EncodeToString(sum[:]),
		Shell:                string(vs.Metadata.Shell),
		Parameters:           signed,
		ControllerParameters: controller,
	}
}

// runInputParams are the literal parameter values a run now of vs is given by the
// request's values: the string value of each declared parameter's run input. A value
// that is not a string is left out; the engine refuses it when the run starts.
func runInputParams(vs *script.VersionedScript, values map[string]interface{}) map[string]string {
	params := map[string]string{}
	if vs == nil || vs.Metadata == nil {
		return params
	}
	for _, p := range vs.Metadata.Parameters {
		if v, ok := values[workflow.ScriptRunParamInputPrefix+p.Name].(string); ok {
			params[p.Name] = v
		}
	}
	return params
}

// mayCarryRunSignature reports whether principal's run of run may carry a run
// signature: only a person's top-level run now of a library script's script-run
// workflow, not through a share and not part of a fan-out. A person who can sign is
// an account-bound principal authenticated on one of the person channels: a web
// session cookie, a cfg CLI Bearer session or an mTLS admin certificate
// (isHumanChannel). Every other channel is refused, an unknown one included (an
// account-bound principal a trigger builds carries none), so a new channel carries no
// run signature until it is added here; so is a principal on a person channel with no
// account (a cfg Bearer session with no bound account), which has no credential to
// sign with and is refused either way (personMustSignRun).
func mayCarryRunSignature(principal *Principal, run *manualRun) bool {
	return isPerson(principal) && run.vs != nil && run.vs.Metadata != nil && run.share == nil && run.fanoutID == ""
}

// isPerson reports whether principal is a person who can sign a run: an
// account-bound principal authenticated on a person channel (isHumanChannel).
func isPerson(principal *Principal) bool {
	return onPersonChannel(principal) && principal.AccountBound && principal.ID != ""
}

// onPersonChannel reports whether principal was authenticated on a person channel
// (isHumanChannel), bound to an account or not.
func onPersonChannel(principal *Principal) bool {
	return principal != nil && isHumanChannel(principal.Channel)
}

// workflowExecuteRoute is the route of a manual run of a workflow, whose
// script-run-<id> request from a person carries the person's run signature
// (Requirement.SignedRunRoutes).
const workflowExecuteRoute = "POST /api/v1/workflows/{id}/execute"

// personMustSignRun reports whether principal's run of the workflow named name
// must carry the person's signature over that run: a run now of a library script
// (name is a script-run workflow name) by any principal on a person channel
// (onPersonChannel), whether or not it is bound to an account. One with no account
// cannot sign (mayCarryRunSignature), so its run now is always refused: 400
// RUN_SIGNATURE_REQUIRED without a signature, 403 RUN_SIGNATURE_NOT_ALLOWED with
// one. It is the one predicate both the execute handler (requireRunSignature) and
// the presence check (signedRunExemptForRequest) apply, so a request the presence
// check lets through without a tap is always one the handler refuses without a
// verified signature.
func personMustSignRun(principal *Principal, name string) bool {
	return onPersonChannel(principal) && strings.HasPrefix(name, workflow.ScriptRunWorkflowPrefix)
}

// requireRunSignature refuses a person's run now of a library script that carries
// no run signature: 400 RUN_SIGNATURE_REQUIRED, nothing starts. Every person's run
// now of a library script carries the person's signature over that exact run; it is
// the run's per-action proof, in place of a presence tap.
func (h *WorkflowHandler) requireRunSignature(w http.ResponseWriter, principal *Principal, name string, req *ExecuteWorkflowRequest) bool {
	if req.RunSignature != nil || !personMustSignRun(principal, name) {
		return true
	}
	h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"code": errCodeRunSignatureRequired,
		"error": "a person's run now of a library script carries that person's signature over the run (run_signature); sign the run and send it again"})
	return false
}

// admitRunSignature admits the run_signature of a run now: it refuses (and writes the
// answer) a run or caller that may not carry one (403 RUN_SIGNATURE_NOT_ALLOWED), a
// malformed one (400 INVALID_RUN_SIGNATURE), an expired one or one valid for longer
// than operatorpayload.ActionEnvelopeMaxTTL (400 RUN_SIGNATURE_EXPIRED), a proof that
// does not verify over this run as this caller (400 RUN_SIGNATURE_NOT_VERIFIED),
// signed targets over the run tenant's target bound (400 BLAST_RADIUS_EXCEEDED, as the
// inline run route refuses them), a signed target that is not a device of the run
// tenant the caller may act in (400 INVALID_RUN_SIGNATURE) and a nonce already used
// (409 RUN_SIGNATURE_NONCE_USED). What cannot be decided now is 503 with a code
// (BINDINGS_UNAVAILABLE, or SERVICE_UNAVAILABLE). On success run carries the verified
// signature, which the run's origin records. Nothing has started either way.
func (h *WorkflowHandler) admitRunSignature(w http.ResponseWriter, r *http.Request, principal *Principal, run *manualRun, req *ExecuteWorkflowRequest) bool {
	sigReq := req.RunSignature
	if !mayCarryRunSignature(principal, run) {
		h.sendJSON(w, http.StatusForbidden, map[string]interface{}{"code": errCodeRunSignatureNotAllowed,
			"error": "only a person's own run now of a library script may carry a run signature"})
		return false
	}
	expiresAt, err := checkRunSignatureRequest(sigReq, time.Now())
	if err != nil {
		code := errCodeInvalidRunSignature
		if errors.Is(err, errRunSignatureExpired) {
			code = errCodeRunSignatureExpired
		}
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"code": code, "error": err.Error()})
		return false
	}
	if h.runSignatures == nil {
		h.sendError(w, http.StatusServiceUnavailable, "run signatures cannot be verified")
		return false
	}
	signed, content, ok := h.signedRunOf(w, r, run, req)
	if !ok {
		return false
	}
	envelope := operatorpayload.Envelope{Content: content, Shell: operatorpayload.LibraryRunShell,
		Targets: sigReq.Targets, Nonce: sigReq.Nonce, ExpiresAt: expiresAt}
	credentialID, ok := h.verifyRunSignatureProof(w, r, principal, envelope, sigReq.OperatorProof)
	if !ok {
		return false
	}
	// The bound is checked after the proof verifies, as on the inline run route, so a
	// forged request never trips it, and for either proof: a WebAuthn assertion may be
	// over an envelope sign begin never built.
	if refusal, within := h.runSignatures.checkTargetBound(r.Context(), principal, run.scope.tenant, envelope.Targets, payloadOf(envelope), credentialID); !within {
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"code": errCodeBlastRadiusExceeded, "error": refusal})
		return false
	}
	if !h.checkSignedTargets(w, r, run.scope.tenant, envelope.Targets) {
		return false
	}
	if !h.claimRunSignatureNonce(w, r, sigReq.Nonce, expiresAt) {
		return false
	}
	run.runSignature = runSignatureRecord(signed, envelope, sigReq.OperatorProof)
	return true
}

// checkSignedTargets refuses (400 INVALID_RUN_SIGNATURE) a run signature whose signed
// targets name a device that is not a device of the run tenant runTenant the caller
// may act in: the targets sign/begin and the envelope route resolve
// (runTenantTargets), held to the same tenant decision (authorizeFleetTargets). A
// decision that cannot be made now is 503 SERVICE_UNAVAILABLE. It writes the refusal
// and returns false.
func (h *WorkflowHandler) checkSignedTargets(w http.ResponseWriter, r *http.Request, runTenant string, targets []string) bool {
	actable, err := h.runSignatures.signedTargetsActable(r, runTenant, targets)
	switch {
	case err != nil:
		h.logger.Error("Run now refused: the run signature's targets could not be checked",
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusServiceUnavailable, "the run signature's targets could not be checked")
		return false
	case !actable:
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"code": errCodeInvalidRunSignature,
			"error": "the run signature names a device that is not a device of the run tenant; sign the run again"})
		return false
	}
	return true
}

// signedTargetsActable reports whether every one of targets is a device of
// runTenant (the fleet holds it under exactly that tenant) and the caller may act in
// runTenant (tenantAccessForScope, the decision authorizeFleetTargets applies to
// the devices sign/begin resolves). An error means it cannot be decided now.
func (s *Server) signedTargetsActable(r *http.Request, runTenant string, targets []string) (bool, error) {
	if s.fleetQuery == nil {
		return false, errors.New("no fleet query is configured")
	}
	results, err := s.fleetQuery.Search(r.Context(), fleet.Filter{TenantID: runTenant, IDs: targets})
	if err != nil {
		return false, fmt.Errorf("resolve signed targets: %w", err)
	}
	inTenant := make(map[string]bool, len(results))
	for _, res := range results {
		if res.TenantID == runTenant {
			inTenant[res.ID] = true
		}
	}
	for _, id := range targets {
		if !inTenant[id] {
			return false, nil
		}
	}
	return s.tenantAccessForScope(r.Context(), callerTenantScope(r), runTenant, workflowExecuteRoute) == tenantAuthAllowed, nil
}

// signedRunOf rebuilds the run a person signs for the run now run with req's
// parameter inputs, under the run tenant's admin DNA bindings read now, and its
// signed content. Bindings that cannot be read are 503 BINDINGS_UNAVAILABLE, values
// that cannot be signed 400 INVALID_RUN_SIGNATURE. It writes the refusal and
// returns false.
func (h *WorkflowHandler) signedRunOf(w http.ResponseWriter, r *http.Request, run *manualRun, req *ExecuteWorkflowRequest) (operatorpayload.LibraryRun, []byte, bool) {
	bindings, err := h.runSignatures.ScriptParamBindings(r.Context(), run.scope.tenant, run.vs.Metadata.ID)
	if err != nil {
		h.logger.Error("Run now refused: the script's parameter bindings could not be read",
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendJSON(w, http.StatusServiceUnavailable, map[string]interface{}{"code": errCodeBindingsUnavailable,
			"error": "the run's parameter bindings could not be read"})
		return operatorpayload.LibraryRun{}, nil, false
	}
	signed := libraryRunOf(run.vs, runInputParams(run.vs, req.suppliedValues()), bindings)
	content, err := operatorpayload.LibraryRunContent(signed)
	if err != nil {
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"code": errCodeInvalidRunSignature,
			"error": "the run cannot be signed: its parameter values are not valid"})
		return operatorpayload.LibraryRun{}, nil, false
	}
	return signed, content, true
}

// errRunSignatureExpired marks an envelope expiry outside the admission window.
var errRunSignatureExpired = errors.New("run signature expired")

// checkRunSignatureRequest checks the shape of a run signature and its admission
// window, and returns its expiry.
func checkRunSignatureRequest(req *RunSignatureRequest, now time.Time) (time.Time, error) {
	expiresAt, err := time.Parse(time.RFC3339, req.ExpiresAt)
	switch {
	case err != nil:
		return time.Time{}, errors.New("run_signature.expires_at must be RFC3339")
	case len(req.Targets) == 0 || req.Nonce == "":
		return time.Time{}, errors.New("run_signature needs targets and a nonce")
	case req.ExecutionContext != "":
		return time.Time{}, errors.New("run_signature.execution_context must be empty: a run now of a library script runs under the steward's default account")
	case (req.X509 == nil) == (req.WebAuthn == nil):
		return time.Time{}, errors.New("run_signature carries exactly one proof: x509 or webauthn")
	case !expiresAt.After(now):
		return time.Time{}, fmt.Errorf("%w: the run signature has expired; sign the run again", errRunSignatureExpired)
	case expiresAt.After(now.Add(operatorpayload.ActionEnvelopeMaxTTL)):
		return time.Time{}, fmt.Errorf("%w: a run signature is valid for at most %s", errRunSignatureExpired, operatorpayload.ActionEnvelopeMaxTTL)
	}
	return expiresAt, nil
}

// verifyRunSignatureProof verifies the proof over envelope as principal and returns
// the credential identifier. A failure is answered with the generic 400
// RUN_SIGNATURE_NOT_VERIFIED; the cause is logged. Its caller, admitRunSignature,
// has answered 503 already when there is no verifier.
func (h *WorkflowHandler) verifyRunSignatureProof(w http.ResponseWriter, r *http.Request, principal *Principal, envelope operatorpayload.Envelope, proof OperatorProof) (string, bool) {
	credentialID, err := h.runSignatures.verifyRunSignature(r.Context(), envelope, proof)
	if err != nil {
		h.logger.Warn("Run now refused: the run signature does not verify",
			"principal_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendJSON(w, http.StatusBadRequest, map[string]interface{}{"code": errCodeRunSignatureNotVerified,
			"error": "the run signature is not the caller's signature over this run"})
		return "", false
	}
	return credentialID, true
}

// Single-use run signature nonces. A nonce is claimed once, durably and atomically
// (cfgconfig.CreateIfAbsent, cluster-atomic on a conditional store and refused on a
// configured cluster without one), in a namespace of the workflow config store. The
// record is kept past the envelope's expiry, after which the signature is refused as
// expired anyway, and pruned when a later claim succeeds.
const (
	runSignatureNonceTenant    = "_global"
	runSignatureNonceNamespace = "run-signature-nonces"
	// runSignatureNonceRetention is how long past its expiry a nonce record is kept.
	runSignatureNonceRetention = 10 * time.Minute
)

// runSignatureNonceRecord is one claimed nonce.
type runSignatureNonceRecord struct {
	ExpiresAt time.Time `json:"expires_at"`
}

// claimRunSignatureNonce claims nonce for a run signature that expires at expiresAt.
// A nonce already claimed is answered 409 RUN_SIGNATURE_NONCE_USED; a claim that
// cannot be decided 503.
func (h *WorkflowHandler) claimRunSignatureNonce(w http.ResponseWriter, r *http.Request, nonce string, expiresAt time.Time) bool {
	claimed, err := claimRunSignatureNonce(r.Context(), h.configStore, nonce, expiresAt, time.Now().UTC())
	switch {
	case err != nil:
		h.logger.Error("Run now refused: the run signature nonce could not be claimed",
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusServiceUnavailable, "the run signature nonce could not be checked")
		return false
	case !claimed:
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{"code": errCodeRunSignatureNonceUsed,
			"error": "the run signature was already used; sign the run again"})
		return false
	}
	return true
}

func runSignatureNonceKey(nonce string) *cfgconfig.ConfigKey {
	return signatureNonceKey("nonce-", nonce)
}

// removalSignatureNonceKey is the record of a nonce used to request the removal of
// an agent. Its prefix keeps it apart from a run's nonce of the same value; it
// shares the namespace, and so the pruning.
func removalSignatureNonceKey(nonce string) *cfgconfig.ConfigKey {
	return signatureNonceKey("removal-", nonce)
}

func signatureNonceKey(prefix, nonce string) *cfgconfig.ConfigKey {
	sum := sha256.Sum256([]byte(nonce))
	return &cfgconfig.ConfigKey{TenantID: runSignatureNonceTenant, Namespace: runSignatureNonceNamespace,
		Name: prefix + hex.EncodeToString(sum[:])}
}

// claimRunSignatureNonce claims the nonce of a run signature (claimSignatureNonce).
func claimRunSignatureNonce(ctx context.Context, store cfgconfig.ConfigStore, nonce string, expiresAt, now time.Time) (bool, error) {
	return claimSignatureNonce(ctx, store, runSignatureNonceKey(nonce), expiresAt, now)
}

// claimSignatureNonce stores the nonce record key only if none exists; exactly one
// concurrent claimer gets true. A successful claim prunes records past retention.
func claimSignatureNonce(ctx context.Context, store cfgconfig.ConfigStore, key *cfgconfig.ConfigKey, expiresAt, now time.Time) (bool, error) {
	if store == nil {
		return false, errors.New("no config store for run signature nonces")
	}
	data, err := json.Marshal(runSignatureNonceRecord{ExpiresAt: expiresAt.UTC()})
	if err != nil {
		return false, fmt.Errorf("encode run signature nonce: %w", err)
	}
	entry := &cfgconfig.ConfigEntry{
		Key: key, Data: data, Format: cfgconfig.ConfigFormatJSON,
		Checksum:  fmt.Sprintf("%x", sha256.Sum256(data)),
		UpdatedAt: now, UpdatedBy: runSignatureNonceNamespace, Source: runSignatureNonceNamespace,
	}
	if err := cfgconfig.CreateIfAbsent(ctx, store, entry); err != nil {
		if errors.Is(err, cfgconfig.ErrAlreadyExists) {
			return false, nil
		}
		return false, fmt.Errorf("claim run signature nonce: %w", err)
	}
	pruneRunSignatureNonces(ctx, store, now)
	return true, nil
}

// pruneRunSignatureNonces deletes nonce records whose envelope expired more than
// runSignatureNonceRetention before now. A failure leaves them for a later prune.
func pruneRunSignatureNonces(ctx context.Context, store cfgconfig.ConfigStore, now time.Time) {
	entries, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: runSignatureNonceTenant, Namespace: runSignatureNonceNamespace})
	if err != nil {
		return
	}
	for _, e := range entries {
		var rec runSignatureNonceRecord
		if e == nil || e.Key == nil || json.Unmarshal(e.Data, &rec) != nil {
			continue
		}
		if rec.ExpiresAt.Add(runSignatureNonceRetention).Before(now) {
			_ = store.DeleteConfig(ctx, e.Key)
		}
	}
}

// runSignatureRecord is the verified signature the run's origin records, with the
// proof in the form a steward reads (WebAuthn fields standard base64).
func runSignatureRecord(signed operatorpayload.LibraryRun, envelope operatorpayload.Envelope, proof OperatorProof) *business.RunSignature {
	rec := &business.RunSignature{
		ScriptID: signed.ScriptID, ScriptSHA256: signed.ScriptSHA256, Shell: signed.Shell, Parameters: signed.Parameters,
		ControllerParameters: signed.ControllerParameters,
		Targets:              append([]string(nil), envelope.Targets...), Nonce: envelope.Nonce, ExpiresAt: envelope.ExpiresAt.UTC(),
		ExecutionContext: envelope.ExecutionContext,
	}
	if proof.X509 != nil {
		rec.Algorithm, rec.Value, rec.PublicKey = proof.X509.Algorithm, proof.X509.Value, proof.X509.PublicKey
		return rec
	}
	b64 := base64.StdEncoding.EncodeToString
	rec.WebAuthnAuthenticatorData = b64(proof.WebAuthn.AuthenticatorData)
	rec.WebAuthnClientDataJSON = b64(proof.WebAuthn.ClientDataJSON)
	rec.WebAuthnSignature = b64(proof.WebAuthn.Signature)
	rec.WebAuthnCredentialID = b64(proof.WebAuthn.CredentialID)
	return rec
}

// libraryRunSignRequest checks a sign begin request that names a library run and
// sets the content and shell the server builds for it: the library run content
// (signLibraryRunPayload) under operatorpayload.LibraryRunShell. It writes the
// refusal and returns false.
func (s *Server) libraryRunSignRequest(w http.ResponseWriter, r *http.Request, req OperatorPayloadSignBeginRequest) (OperatorPayloadSignBeginRequest, bool) {
	if !s.checkSignLibraryRunRequest(w, &req) {
		return req, false
	}
	content, runTenant, ok := s.signLibraryRunPayload(w, r, req.LibraryRun)
	if !ok {
		return req, false
	}
	req.Content, req.Shell, req.runTenant = content, operatorpayload.LibraryRunShell, runTenant
	return req, true
}

// checkSignLibraryRunRequest checks a sign begin request that names a library run:
// it carries no content or shell of its own (the server builds both) and no execution
// context (a run now of a library script delivers none). It writes the refusal and
// returns false.
func (s *Server) checkSignLibraryRunRequest(w http.ResponseWriter, req *OperatorPayloadSignBeginRequest) bool {
	switch {
	case len(req.Content) > 0 || req.Shell != "":
		s.writeErrorResponse(w, http.StatusBadRequest,
			"a library_run request carries no content or shell: the server builds them from the script library", "INVALID_LIBRARY_RUN")
	case req.ExecutionContext != "":
		s.writeErrorResponse(w, http.StatusBadRequest,
			"execution_context must be empty for a library_run: a run now of a library script runs under the steward's default account",
			"INVALID_EXECUTION_CONTEXT")
	case req.LibraryRun.ScriptID == "":
		s.writeErrorResponse(w, http.StatusBadRequest, "library_run.script_id is required", "INVALID_LIBRARY_RUN")
	default:
		return true
	}
	return false
}

// signLibraryRunPayload builds the content a person signs for the library run lr and
// returns it with the run tenant: the caller passes the permission and assurance
// checks of workflow:execute the execute route's gate applies
// (requireRunNowPermission), the script version resolves exactly as the run now of
// script-run-<id> resolves it (runScopeForRequest, then resolveScriptRun: the same
// library chain, holder rules, ?tenant= and ?origin=, and the same refusals), each
// parameter must be one the version declares with a literal value, and the content
// is operatorpayload.LibraryRunContent of libraryRunOf. It writes the refusal and
// returns false.
func (s *Server) signLibraryRunPayload(w http.ResponseWriter, r *http.Request, lr *OperatorPayloadSignLibraryRun) ([]byte, string, bool) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	if h == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "workflow engine not available", "WORKFLOW_UNAVAILABLE")
		return nil, "", false
	}
	// The content tells what the library read tells (the script's hash, interpreter
	// and parameter defaults): only a caller who may run it now gets it.
	if !s.requireRunNowPermission(w, r) {
		return nil, "", false
	}
	rs, ok := h.runScopeForRequest(w, r, workflowTargetRefusedAuditAction)
	if !ok {
		return nil, "", false
	}
	run, ok := h.resolveScriptRun(w, r, rs, workflow.ScriptRunWorkflowName(lr.ScriptID), lr.Version)
	if !ok {
		return nil, "", false
	}
	if !declaresLiteralParameters(run.vs.Metadata, lr.Parameters) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"library_run.parameters names only parameters the script version declares, with literal values", "INVALID_LIBRARY_RUN")
		return nil, "", false
	}
	bindings, err := s.ScriptParamBindings(r.Context(), rs.tenant, run.vs.Metadata.ID)
	if err != nil {
		s.logger.Error("Library run sign refused: the script's parameter bindings could not be read",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "the run's parameter bindings could not be read", errCodeBindingsUnavailable)
		return nil, "", false
	}
	content, err := operatorpayload.LibraryRunContent(libraryRunOf(run.vs, lr.Parameters, bindings))
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "the library run cannot be signed", "INVALID_LIBRARY_RUN")
		return nil, "", false
	}
	return content, rs.tenant, true
}

// requireRunNowPermission applies to a library_run request the checks the gate of
// POST /api/v1/workflows/{id}/execute applies for workflow:execute before the
// handler: the caller holds it (403 INSUFFICIENT_PERMISSIONS), the assurance
// requirement resolves with the tenant's assurance policy overrides (503
// SERVICE_UNAVAILABLE when they cannot be read) and the caller's assurance meets its
// floor (a step-up challenge otherwise). The presence check is left to the execute:
// building the envelope runs nothing. It writes the refusal and returns false.
func (s *Server) requireRunNowPermission(w http.ResponseWriter, r *http.Request) bool {
	pr, ok := s.newPermissionRequest(w, r, "workflow", "execute")
	if !ok {
		return false
	}
	return s.checkPermissionHeld(w, r, pr) && s.resolveAssuranceRequirementFor(w, r, pr) && s.checkAssuranceFloor(w, r, pr)
}

// declaresLiteralParameters reports whether every parameter of params is one meta
// declares and its value is a literal run input.
func declaresLiteralParameters(meta *script.ScriptMetadata, params map[string]string) bool {
	declared := make(map[string]bool, len(meta.Parameters))
	for _, p := range meta.Parameters {
		declared[p.Name] = true
	}
	for name, value := range params {
		if !declared[name] || !workflow.IsLiteralRunInput(value) {
			return false
		}
	}
	return true
}

// admitPersonRunSignature admits the run_signature of a manual run of name: a person's
// run now of a library script must carry one (requireRunSignature), and one that is
// sent is verified (admitRunSignature). It writes the refusal and returns false.
func (h *WorkflowHandler) admitPersonRunSignature(w http.ResponseWriter, r *http.Request, principal *Principal, name string, run *manualRun, req *ExecuteWorkflowRequest) bool {
	if !h.requireRunSignature(w, principal, name, req) {
		return false
	}
	return req.RunSignature == nil || h.admitRunSignature(w, r, principal, run, req)
}

// OperatorPayloadLibraryRunEnvelopeResponse is the JSON response of POST
// /api/v1/operator-payload/library-run/envelope: the envelope the server would build
// for the library run, for a client that signs it locally.
type OperatorPayloadLibraryRunEnvelopeResponse struct {
	Envelope OperatorPayloadSignedEnvelope `json:"envelope"`
}

// handleLibraryRunEnvelope handles POST /api/v1/operator-payload/library-run/envelope
// (Epic #6900): the envelope a person signs for one run now of a library script,
// with no WebAuthn ceremony, for a client that signs it locally with the person's
// operator X.509 signing certificate, as cfg steward exec signs an inline command.
// The body is the sign begin body with a library_run and no content or shell: the
// content is the library-run content the server builds (signLibraryRunPayload, which
// also requires workflow:execute as the execute route's gate does), under
// operatorpayload.LibraryRunShell, the targets are resolved from the selector in the
// run tenant as sign begin resolves them (buildSignEnvelope: the run tenant's devices,
// the caller's tenant decision and the run tenant's target bound), and the server
// sets the nonce and the expiry. Nothing is stored: the execute route rebuilds the
// content from the run it starts, verifies the signature as the caller's and claims
// the nonce once.
func (s *Server) handleLibraryRunEnvelope(w http.ResponseWriter, r *http.Request) {
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if principal == nil || principal.ID == "" {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return
	}
	var req OperatorPayloadSignBeginRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxLibraryRunEnvelopeBody)).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return
	}
	if req.LibraryRun == nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "library_run is required", "INVALID_LIBRARY_RUN")
		return
	}
	req, ok := s.libraryRunSignRequest(w, r, req)
	if !ok {
		return
	}
	envelope, ok := s.buildSignEnvelope(w, r, principal, req, "POST /api/v1/operator-payload/library-run/envelope")
	if !ok {
		return
	}
	s.writeResponse(w, http.StatusOK, OperatorPayloadLibraryRunEnvelopeResponse{Envelope: toSignedEnvelopeView(envelope)})
}

// maxLibraryRunEnvelopeBody bounds the library-run envelope request body.
const maxLibraryRunEnvelopeBody = 64 << 10
