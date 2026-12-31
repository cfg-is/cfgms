// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// stewardActionKindSteward is the target kind of the removal of the agent; its
// target name is the steward's own id.
const stewardActionKindSteward = "steward"

// stewardRemovalActionWord is the action word of a removal in a prepare request.
const stewardRemovalActionWord = "remove"

// Why a removal ends when a steward is retired, banned or cut off.
const (
	removalEndedDecommission = "the steward was decommissioned"
	removalEndedBan          = "the steward was banned"
	removalEndedRotation     = "the steward's credentials were rotated"
	removalEndedCopyRetired  = "the steward was retired when its identity was linked to another record"
)

// stewardRemovalAction is what a person signs to remove the agent of stewardID.
func stewardRemovalAction(stewardID string) operatorpayload.Action {
	return operatorpayload.Action{Verb: "steward.remove", TargetKind: stewardActionKindSteward, TargetName: stewardID}
}

// buildPreparedStewardAction is the action a prepare request for the steward
// stewardID asks to sign.
func buildPreparedStewardAction(stewardID string, req stewardActionPrepareRequest) (operatorpayload.Action, error) {
	if req.TargetKind != stewardActionKindSteward {
		return buildStewardAction(req.TargetKind, req.TargetName, req.Action, req.Image)
	}
	switch {
	case req.Action != stewardRemovalActionWord:
		return operatorpayload.Action{}, errors.New("unsupported steward action")
	case req.TargetName != stewardID:
		return operatorpayload.Action{}, errors.New("target must be the addressed steward")
	case req.Image != "":
		return operatorpayload.Action{}, errors.New("image applies to process actions only")
	}
	return stewardRemovalAction(stewardID), nil
}

// SetAgentRemovals wires the service that removes the agent from a steward's
// device. Until it is set the removal routes answer 503.
func (s *Server) SetAgentRemovals(svc *agentremoval.Service) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agentRemovals = svc
}

func (s *Server) agentRemovalService() *agentremoval.Service {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.agentRemovals
}

// recordScopedStewardWrapper authorizes the {id} steward against the caller's tenant
// scope and the ADR-025 crossing boundary from its durable record, so it also finds a
// steward that is not connected to this node. A steward of another tenant is 404.
func (s *Server) recordScopedStewardWrapper(route string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.authorizedStewardRecord(w, r, mux.Vars(r)["id"], route); ok {
			next.ServeHTTP(w, r)
		}
	})
}

// authorizedStewardRecord loads stewardID's durable record and checks that the caller
// may act on its tenant. On false the response has been written.
func (s *Server) authorizedStewardRecord(w http.ResponseWriter, r *http.Request, stewardID, route string) (*business.StewardRecord, bool) {
	if s.stewardStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet store unavailable", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	record, err := s.readStewardRecord(r.Context(), stewardID)
	if err != nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet store unavailable", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	if record == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
		return nil, false
	}
	access := s.tenantAccessForScope(r.Context(), callerTenantScope(r), record.TenantID, route)
	if access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, record.TenantID) {
			s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
		}
		return nil, false
	}
	return record, true
}

// handleRequestStewardRemoval handles POST /api/v1/stewards/{id}/removal. It always
// requires a person's operator envelope over steward.remove for this steward, verified
// before anything is written: a session alone does not remove an agent.
func (s *Server) handleRequestStewardRemoval(w http.ResponseWriter, r *http.Request) {
	principal, _, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}
	// The durable record also finds a steward that is not connected to this node.
	record, ok := s.authorizedStewardRecord(w, r, mux.Vars(r)["id"], "POST /api/v1/stewards/{id}/removal")
	if !ok {
		return
	}
	svc := s.agentRemovalService()
	if svc == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Removal service not available", "SERVICE_UNAVAILABLE")
		return
	}

	signed, ok := s.decodeRemovalRequest(w, r, record.ID)
	if !ok {
		return
	}
	target := stewardSignedTarget{tenantID: record.TenantID, stewardID: record.ID, principalID: principal.ID, action: stewardRemovalAction(record.ID)}
	credentialID, ok := s.admitSignedStewardRequest(w, r, target, signed)
	if !ok {
		return
	}
	if !s.claimRemovalNonce(w, r, target, signed, credentialID) {
		return
	}
	if !s.attachRemovalManifest(w, r, record, target, signed, credentialID) {
		return
	}

	answer := s.requestRemoval(r.Context(), svc, record, target, signed.justification, credentialID,
		removalSignatureParams(signed.signature, signed.targets, signed.nonce, signed.expiresAt))
	if answer.code != "" {
		s.writeErrorResponse(w, answer.status, answer.message, answer.code)
		return
	}
	s.writeResponse(w, http.StatusAccepted, answer.removal)
}

// removalAnswer is what a verified request came to for one steward: its removal, or
// the refusal.
type removalAnswer struct {
	removal *AgentRemovalView
	status  int
	message string
	code    string
	result  business.AuditResult
}

// requestRemoval asks for the removal of record's agent, retires the steward when its
// agent is already gone, and audits what came of it. params is the envelope that goes
// to the device, nil when none does.
func (s *Server) requestRemoval(ctx context.Context, svc *agentremoval.Service, record *business.StewardRecord,
	target stewardSignedTarget, justification, credentialID string, params map[string]interface{}) removalAnswer {
	removal, err := svc.Request(ctx, record, agentremoval.Signature{Principal: target.principalID, Params: params})
	var answer removalAnswer
	if err != nil {
		answer = s.removalRefusal(record.ID, err)
	} else {
		answer = s.removalTaken(ctx, record.ID, removal)
	}
	s.emitStewardActionAudit(ctx, target.tenantID, target.principalID, record.ID, target.action, justification, credentialID, "",
		answer.result, answer.message)
	return answer
}

// decodeRemovalRequest reads and checks the body of a removal request for
// stewardID. It writes the refusal and returns false.
func (s *Server) decodeRemovalRequest(w http.ResponseWriter, r *http.Request, stewardID string) (signedStewardRequest, bool) {
	var req stewardProofRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, stewardActionMaxBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return signedStewardRequest{}, false
	}
	return s.checkStewardProofRequest(w, &req, stewardID)
}

// removalTaken is the answer for a removal the service took. A finished removal of a
// steward that is still registered means that the retirement after its report
// failed: this request completes it.
func (s *Server) removalTaken(ctx context.Context, stewardID string, removal *business.StewardRemoval) removalAnswer {
	if err := s.retireIfFinished(ctx, stewardID, removal); err != nil {
		s.logger.Error("Steward with a removed agent not retired",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return removalAnswer{status: http.StatusServiceUnavailable, message: "The agent is removed but the steward could not be retired",
			code: "REMOVAL_RETIRE_FAILED", result: business.AuditResultError}
	}
	return removalAnswer{removal: agentRemovalView(removal), result: business.AuditResultSuccess}
}

// claimRemovalNonce claims the signature's nonce, so that one signature requests
// one removal once: 409 REMOVAL_SIGNATURE_NONCE_USED when it was used, 503 when
// that cannot be decided. It writes the refusal and returns false.
func (s *Server) claimRemovalNonce(w http.ResponseWriter, r *http.Request, target stewardSignedTarget,
	signed signedStewardRequest, credentialID string) bool {
	claimed, err := claimSignatureNonce(r.Context(), s.rebootWindowConfigStore(),
		removalSignatureNonceKey(signed.nonce), signed.expiresAt, time.Now().UTC())
	status, message, code, result := http.StatusConflict, "The signature was already used; sign the removal again",
		"REMOVAL_SIGNATURE_NONCE_USED", business.AuditResultDenied
	switch {
	case err != nil:
		s.logger.Error("Agent removal refused: the signature nonce could not be claimed",
			"steward_id", logging.SanitizeLogValue(target.stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		status, message, code, result = http.StatusServiceUnavailable, "The signature's nonce could not be checked",
			"SERVICE_UNAVAILABLE", business.AuditResultError
	case claimed:
		return true
	}
	s.emitStewardActionAudit(r.Context(), target.tenantID, target.principalID, target.stewardID, target.action, signed.justification, credentialID, "",
		result, message, target.details...)
	s.writeErrorResponse(w, status, message, code)
	return false
}

// attachRemovalManifest adds the WebAuthn manifest to the signature of a locked
// (tampered) steward, which verifies the envelope itself. The proof of any other
// steward does not travel to the device, so it needs none.
func (s *Server) attachRemovalManifest(w http.ResponseWriter, r *http.Request, record *business.StewardRecord,
	target stewardSignedTarget, signed signedStewardRequest, credentialID string) bool {
	if record.Status != business.StewardStatusTampered || signed.proof.WebAuthn == nil {
		return true
	}
	manifest, err := s.buildWebAuthnManifestForTenant(r.Context(), record.TenantID)
	if err != nil {
		s.logger.Error("Agent removal not requested: WebAuthn manifest unavailable",
			"steward_id", logging.SanitizeLogValue(record.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.emitStewardActionAudit(r.Context(), target.tenantID, target.principalID, record.ID, target.action, signed.justification, credentialID, "",
			business.AuditResultError, "webauthn manifest unavailable")
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Operator credential manifest not available", "MANIFEST_UNAVAILABLE")
		return false
	}
	signed.signature.WebAuthnManifest = manifest
	return true
}

// removalSignatureParams are the operator envelope's command parameters, with the
// keys and value types the dispatcher sends for any steward action.
func removalSignatureParams(sig *controllerrun.CommandSignature, targets []string, nonce string, expiresAt time.Time) map[string]interface{} {
	params := map[string]interface{}{
		"targets":    targets,
		"nonce":      nonce,
		"expires_at": expiresAt.UTC().Format(time.RFC3339),
	}
	for key, value := range map[string]string{
		"signature_algorithm":         sig.Algorithm,
		"signature_value":             sig.Value,
		"signature_public_key":        sig.PublicKey,
		"webauthn_authenticator_data": sig.WebAuthnAuthenticatorData,
		"webauthn_client_data_json":   sig.WebAuthnClientDataJSON,
		"webauthn_signature":          sig.WebAuthnSignature,
		"webauthn_credential_id":      sig.WebAuthnCredentialID,
		"webauthn_manifest":           sig.WebAuthnManifest,
	} {
		if value != "" {
			params[key] = value
		}
	}
	return params
}

// removalRefusal is the answer for a removal the service did not take.
func (s *Server) removalRefusal(stewardID string, err error) removalAnswer {
	switch {
	case errors.Is(err, agentremoval.ErrRetired):
		return removalAnswer{status: http.StatusConflict, message: "The steward may not connect", code: "STEWARD_RETIRED", result: business.AuditResultDenied}
	case errors.Is(err, agentremoval.ErrConflict):
		return removalAnswer{status: http.StatusConflict, message: "The removal changed at the same time", code: "REMOVAL_CONFLICT", result: business.AuditResultError}
	}
	s.logger.Error("Failed to request agent removal",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"error", logging.SanitizeLogValue(err.Error()))
	return removalAnswer{status: http.StatusInternalServerError, message: "Failed to request the removal", code: "INTERNAL_ERROR", result: business.AuditResultError}
}

// handleStewardRemovalReport handles POST /api/v1/public/steward-removal-report. The
// steward is the CommonName of the client certificate, never a field of the body. A
// 400 and a 409 are final for a report; after another answer than success it is of
// use to send it again.
func (s *Server) handleStewardRemovalReport(w http.ResponseWriter, r *http.Request) {
	svc := s.agentRemovalService()
	if svc == nil || s.stewardStore == nil || s.certManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Removal service not available", "SERVICE_UNAVAILABLE")
		return
	}
	stewardID, ok := s.reportingSteward(w, r)
	if !ok {
		return
	}
	report, err := stewardremoval.Decode(r.Body)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid removal report", "INVALID_REPORT")
		return
	}
	err = s.recordRemovalReport(r.Context(), svc, stewardID, report)
	switch {
	case errors.Is(err, agentremoval.ErrUnknownRemoval):
		s.writeErrorResponse(w, http.StatusConflict, "No such removal", "UNKNOWN_REMOVAL")
	case err != nil:
		s.logger.Error("Agent removal report not recorded",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Removal report not recorded", "SERVICE_UNAVAILABLE")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// recordRemovalReport stores what a device reports and retires the identity of a
// steward whose removal the store holds as finished.
func (s *Server) recordRemovalReport(ctx context.Context, svc *agentremoval.Service, stewardID string, report stewardremoval.Report) error {
	removal, err := svc.Report(ctx, stewardID, report)
	if err != nil {
		return err
	}
	return s.retireIfFinished(ctx, stewardID, removal)
}

// retireIfFinished retires the steward when its removal is finished.
func (s *Server) retireIfFinished(ctx context.Context, stewardID string, removal *business.StewardRemoval) error {
	if removal == nil || removal.State != business.StewardRemovalFinished {
		return nil
	}
	return s.retireRemovedSteward(ctx, stewardID, removal)
}

// reportingSteward authorizes the client certificate of a report
// (stewardTenantFromPeerCertificate) and returns its steward. A revocation list or a
// record that cannot be read is answered 503, so that the device sends again.
func (s *Server) reportingSteward(w http.ResponseWriter, r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		s.writeErrorResponse(w, http.StatusUnauthorized, "A steward mTLS certificate is required", "AUTHENTICATION_REQUIRED")
		return "", false
	}
	peer := r.TLS.PeerCertificates[0]
	stewardID := peer.Subject.CommonName
	if _, err := s.certManager.IsRevoked(peer.SerialNumber.String()); err != nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Certificate status unavailable", "SERVICE_UNAVAILABLE")
		return "", false
	}
	if _, err := s.readStewardRecord(r.Context(), stewardID); err != nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet store unavailable", "SERVICE_UNAVAILABLE")
		return "", false
	}
	if _, ok := s.stewardTenantFromPeerCertificate(r); !ok {
		s.writeErrorResponse(w, http.StatusForbidden, "A registered steward mTLS certificate is required", "FORBIDDEN")
		return "", false
	}
	return stewardID, true
}

// retireRemovedSteward retires the identity of a steward whose agent is removed and
// audits it under the person who asked for the removal. Only a steward that may
// still connect is retired, so that a ban or an earlier retirement stays as it is. An
// identity that moves to another device at the same time keeps its status.
func (s *Server) retireRemovedSteward(ctx context.Context, stewardID string, removal *business.StewardRemoval) error {
	// A device that hangs up must not leave the retirement half done.
	ctx = context.WithoutCancel(ctx)
	record, err := s.stewardStore.GetSteward(ctx, stewardID)
	if err != nil {
		return err
	}
	if !holdsFinished(record, removal.ID) {
		return nil // the identity belongs to another device since the report
	}
	retired, err := s.stewardStore.TransitionStewardStatus(ctx, stewardID, business.StewardStatusDeregistered,
		business.MayConnectStatuses()...)
	if err != nil || !retired {
		return err
	}
	after, err := s.stewardStore.GetSteward(ctx, stewardID)
	if err != nil {
		return err
	}
	if !holdsFinished(after, removal.ID) {
		// The identity was moved between the read and the retirement.
		_, err = s.stewardStore.TransitionStewardStatus(ctx, stewardID, record.Status, business.StewardStatusDeregistered)
		return err
	}
	s.releaseRetiredSteward(ctx, stewardID, record)
	actor := agentremoval.Person(removal.RequestedBy)
	s.emitDecommissionAudit(ctx, auditTenantOrSystem(record.TenantID), actor.ID, actor.Type, stewardID)
	return nil
}

// holdsFinished reports whether the removal id of the steward is finished. A change of
// the steward's device identity drops it.
func holdsFinished(record *business.StewardRecord, id string) bool {
	return record.Removal != nil && record.Removal.ID == id && record.Removal.State == business.StewardRemovalFinished
}

// endAgentRemoval ends the open removal of a steward that the person actorID retired,
// banned or cut off by a rotation of its credentials. A failure is logged: what the
// person did stands.
func (s *Server) endAgentRemoval(ctx context.Context, stewardID, cause, actorID string) {
	svc := s.agentRemovalService()
	if svc == nil {
		return
	}
	if err := svc.Withdraw(context.WithoutCancel(ctx), stewardID, cause, agentremoval.Person(actorID)); err != nil {
		s.logger.Error("Agent removal of a steward that may not connect not ended",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// auditRemovalEndedByStore audits the removal that a move or a rebind ended in the
// same write, in the tenant before belongs to. before is the record as it was read
// ahead of that write. A failed read is logged.
func (s *Server) auditRemovalEndedByStore(ctx context.Context, before *business.StewardRecord, actor agentremoval.Actor) {
	if before == nil {
		return
	}
	after, err := s.stewardStore.GetSteward(context.WithoutCancel(ctx), before.ID)
	if err != nil {
		s.logger.Error("Ended agent removal not audited",
			"steward_id", logging.SanitizeLogValue(before.ID), "error", logging.SanitizeLogValue(err.Error()))
		return
	}
	ended := after.Removal.Clone()
	if !ended.EndedByIdentityOrTenant() {
		return
	}
	if before.Removal != nil && before.Removal.ID == ended.ID {
		if before.Removal.State == ended.State && ended.Revision == before.Removal.Revision+1 {
			return // ended before the move, and nothing opened it in between
		}
		ended.RequestedBy = before.Removal.RequestedBy
	}
	s.RecordAgentRemoval(ctx, before, ended, actor)
}

// agentRemovalView is the API view of a removal; nil stays nil.
func agentRemovalView(removal *business.StewardRemoval) *AgentRemovalView {
	if removal == nil {
		return nil
	}
	return &AgentRemovalView{
		ID:          removal.ID,
		State:       string(removal.State),
		RequestedAt: removal.RequestedAt,
		RequestedBy: removal.RequestedBy,
		UpdatedAt:   removal.UpdatedAt,
		SentAt:      removal.SentAt,
		StartedAt:   removal.StartedAt,
		EndedAt:     removal.EndedAt,
		Reason:      removal.Reason,
		Left:        removal.Left,
	}
}

func agentRemovalViewOf(rec *business.StewardRecord) *AgentRemovalView {
	return agentRemovalView(rec.Removal)
}

// agentRemovalActions names the audit action of each removal state.
var agentRemovalActions = map[business.StewardRemovalState]string{
	business.StewardRemovalPending:   "steward.removal_requested",
	business.StewardRemovalSigning:   "steward.removal_waiting_signature",
	business.StewardRemovalSent:      "steward.removal_sent",
	business.StewardRemovalStarted:   "steward.removal_started",
	business.StewardRemovalFinished:  "steward.removal_finished",
	business.StewardRemovalFailed:    "steward.removal_failed",
	business.StewardRemovalCancelled: "steward.removal_cancelled",
}

// RecordAgentRemoval writes one audit event for a removal that changed state
// (agentremoval.Recorder), in the tenant of steward, as caused by actor.
func (s *Server) RecordAgentRemoval(ctx context.Context, steward *business.StewardRecord, removal *business.StewardRemoval, actor agentremoval.Actor) {
	if steward == nil || removal == nil {
		return
	}
	if action, known := agentRemovalActions[removal.State]; known {
		s.recordRemovalEvent(ctx, steward, removal, actor, action)
	}
}

// recordRemovalEvent writes the audit event action about removal.
func (s *Server) recordRemovalEvent(ctx context.Context, steward *business.StewardRecord, removal *business.StewardRemoval, actor agentremoval.Actor, action string) {
	if s.auditManager == nil {
		return
	}
	result := business.AuditResultSuccess
	if removal.State == business.StewardRemovalFailed {
		result = business.AuditResultFailure
	}
	b := audit.NewEventBuilder().
		Tenant(auditTenantOrSystem(steward.TenantID)).
		Type(business.AuditEventSystemAccess).
		Action(action).
		User(actor.ID, actor.Type).
		Resource("steward", steward.ID, "").
		Result(result).
		Severity(business.AuditSeverityHigh).
		Detail("removal_id", removal.ID).
		Detail("requested_by", removal.RequestedBy)
	if removal.Reason != "" {
		b = b.Detail("reason", removal.Reason)
	}
	if len(removal.Left) > 0 {
		b = b.Detail("left", strings.Join(removal.Left, "; "))
	}
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	if err := s.auditManager.RecordEvent(auditCtx, b); err != nil {
		s.logger.Warn("Failed to emit agent removal audit event",
			"steward_id", logging.SanitizeLogValue(steward.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}
