// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	// stewardRemovalListName is the target name of a removal that names its stewards in
	// the targets of the signed envelope.
	stewardRemovalListName = "listed"
	// stewardRemovalListMaxBodyBytes bounds the body of a removal request for a list.
	stewardRemovalListMaxBodyBytes = 512 * 1024
	// stewardRemovalListWorkers is how many stewards of a list are asked for at once.
	stewardRemovalListWorkers = 8
	// stewardRemovalListTimeout bounds the work on a list, and stewardRemovalListAnswer
	// is the time left after it to write the answer.
	stewardRemovalListTimeout = 5 * time.Minute
	stewardRemovalListAnswer  = 30 * time.Second
	// stewardRemovalListAudited is how many stewards the audit of a refused list names.
	stewardRemovalListAudited = 10
)

// stewardRemovalListAction is what a person signs to remove the agents of all the
// stewards the envelope names. Its target kind and name are not those of any one
// steward, so a steward refuses it: the proof is for the controller only.
func stewardRemovalListAction() operatorpayload.Action {
	return operatorpayload.Action{Verb: "steward.remove", TargetKind: "stewards", TargetName: stewardRemovalListName}
}

// StewardRemovalResult is what one removal request came to for one of the stewards it
// names: the removal, or why there is none.
type StewardRemovalResult struct {
	StewardID string            `json:"steward_id"`
	Removal   *AgentRemovalView `json:"removal,omitempty"`
	Error     *APIError         `json:"error,omitempty"`
}

// StewardRemovalListResponse has one result for each steward of the request, in the
// order of its targets.
type StewardRemovalListResponse struct {
	Results []StewardRemovalResult `json:"results"`
}

// handlePrepareStewardRemovals handles POST /api/v1/stewards/removals/prepare: the
// content a person signs for a removal request that names many stewards.
func (s *Server) handlePrepareStewardRemovals(w http.ResponseWriter, _ *http.Request) {
	content, err := operatorpayload.ActionContent(stewardRemovalListAction())
	if err != nil {
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to build the content", "INTERNAL_ERROR")
		return
	}
	s.writeSuccessResponse(w, stewardActionPrepareResponse{
		Content: base64.StdEncoding.EncodeToString(content),
		Shell:   operatorpayload.ActionShell,
	})
}

// handleRequestStewardRemovals handles POST /api/v1/stewards/removals: one operator
// envelope asks for the removal of the agent of every steward it names. The proof
// stays on the controller, so a locked steward's removal is recorded and waits for a
// signature of its own.
func (s *Server) handleRequestStewardRemovals(w http.ResponseWriter, r *http.Request) {
	principal, _, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}
	svc := s.agentRemovalService()
	if svc == nil || s.stewardStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Removal service not available", "SERVICE_UNAVAILABLE")
		return
	}
	signed, ok := s.decodeRemovalListRequest(w, r)
	if !ok {
		return
	}
	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
	list := stewardSignedTarget{tenantID: tenantID, stewardID: stewardRemovalListName, principalID: principal.ID,
		action: stewardRemovalListAction(), details: removalListDetails(signed.targets)}
	s.extendRemovalListDeadline(w)
	records, bound, ok := s.authorizeRemovalList(w, r, list, signed)
	if !ok {
		return
	}

	credentialID, err := s.verifyOperatorListEnvelope(r.Context(), list.action, signed)
	if !s.admitVerifiedRequest(w, r, list, signed, credentialID, err, bound) {
		return
	}
	if !s.claimRemovalNonce(w, r, list, signed, credentialID) {
		return
	}
	// The signature is used up: the list is worked through also when the caller hangs up.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), stewardRemovalListTimeout)
	defer cancel()
	results := s.requestRemovals(ctx, svc, records, list, signed, credentialID)
	s.writeResponse(w, http.StatusAccepted, StewardRemovalListResponse{Results: results})
}

// extendRemovalListDeadline moves the response's write deadline, because the list is
// worked through inside the request.
func (s *Server) extendRemovalListDeadline(w http.ResponseWriter) {
	deadline := time.Now().Add(stewardRemovalListTimeout + stewardRemovalListAnswer)
	if err := http.NewResponseController(w).SetWriteDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.logger.Warn("Could not extend the write deadline for a removal list", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// removalListDetails are the audit details of a refused list: how many stewards it
// names, and the first of them.
func removalListDetails(targets []string) []auditDetail {
	first := targets[:min(len(targets), stewardRemovalListAudited)]
	return []auditDetail{{"target_count", strconv.Itoa(len(targets))}, {"first_targets", strings.Join(first, ",")}}
}

// decodeRemovalListRequest reads and checks the body of a removal request for many
// stewards. It writes the refusal and returns false.
func (s *Server) decodeRemovalListRequest(w http.ResponseWriter, r *http.Request) (signedStewardRequest, bool) {
	var req stewardProofRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, stewardRemovalListMaxBodyBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return signedStewardRequest{}, false
	}
	return s.checkProofRequest(w, &req, removalListFault)
}

// removalListFault is what is wrong with the targets of a list request, or "".
func removalListFault(targets []string) string {
	if len(targets) == 0 {
		return "targets must name at least one steward"
	}
	seen := make(map[string]bool, len(targets))
	for _, id := range targets {
		if id == "" || seen[id] {
			return "targets must name each steward once"
		}
		seen[id] = true
	}
	return ""
}

// verifyOperatorListEnvelope checks the proof of a request that names many stewards
// over exactly the list it names.
func (s *Server) verifyOperatorListEnvelope(ctx context.Context, action operatorpayload.Action, signed signedStewardRequest) (string, error) {
	content, err := operatorpayload.ActionContent(action)
	if err != nil {
		return "", fmt.Errorf("invalid operator action: %w", err)
	}
	return s.verifyEnvelopeProof(ctx, operatorpayload.Envelope{
		Content:   content,
		Shell:     operatorpayload.ActionShell,
		Targets:   signed.targets,
		Nonce:     signed.nonce,
		ExpiresAt: signed.expiresAt,
	}, operatorpayload.ActionEnvelopeMaxTTL, signed.proof)
}

// authorizeRemovalList loads the stewards signed names, by their place in the list, and
// returns the smallest target bound of the caller's tenant and theirs. An unknown
// steward and one of a tenant the caller may not act on stay nil. A list over the bound,
// a tenant that needs a crossing (ADR-025) and a list with no steward left refuse the
// whole request before anything is written.
func (s *Server) authorizeRemovalList(w http.ResponseWriter, r *http.Request, list stewardSignedTarget,
	signed signedStewardRequest) ([]*business.StewardRecord, int, bool) {
	bound := s.resolveMaxTargetsForTenant(r.Context(), list.tenantID)
	if !s.withinListBound(w, r, list, signed, bound) {
		return nil, 0, false
	}
	records := make([]*business.StewardRecord, len(signed.targets))
	access := map[string]tenantAuthDecision{}
	found := false
	for i, id := range signed.targets {
		record, err := s.readStewardRecord(r.Context(), id)
		if err != nil {
			s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet store unavailable", "SERVICE_UNAVAILABLE")
			return nil, 0, false
		}
		if record == nil {
			continue
		}
		decision := s.removalListAccess(r, access, record.TenantID)
		if s.writeTenantCrossingIfNeeded(w, decision, record.TenantID) {
			return nil, 0, false
		}
		if decision == tenantAuthAllowed {
			records[i], found = record, true
		}
	}
	if !found {
		s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
		return nil, 0, false
	}
	for tenantID, decision := range access {
		if decision == tenantAuthAllowed {
			bound = min(bound, s.resolveMaxTargetsForTenant(r.Context(), tenantID))
		}
	}
	return records, bound, s.withinListBound(w, r, list, signed, bound)
}

// removalListAccess decides once for each tenant of a list whether the caller may act
// on it, and keeps the decisions in access.
func (s *Server) removalListAccess(r *http.Request, access map[string]tenantAuthDecision, tenantID string) tenantAuthDecision {
	decision, known := access[tenantID]
	if !known {
		decision = s.tenantAccessForScope(r.Context(), callerTenantScope(r), tenantID, "POST /api/v1/stewards/removals")
		access[tenantID] = decision
	}
	return decision
}

// withinListBound refuses, audits and reports false for a list of more than bound stewards.
func (s *Server) withinListBound(w http.ResponseWriter, r *http.Request, list stewardSignedTarget, signed signedStewardRequest, bound int) bool {
	if len(signed.targets) <= bound {
		return true
	}
	message := fmt.Sprintf("target count %d exceeds the maximum of %d targets allowed for a tenant of the request", len(signed.targets), bound)
	s.emitStewardActionAudit(r.Context(), list.tenantID, list.principalID, list.stewardID, list.action, signed.justification, "", "",
		business.AuditResultDenied, message, list.details...)
	s.writeErrorResponse(w, http.StatusBadRequest, message, "BLAST_RADIUS_EXCEEDED")
	return false
}

// requestRemovals asks for the removal of every steward of records and returns one
// result for each target of the list. No envelope goes to a device.
func (s *Server) requestRemovals(ctx context.Context, svc *agentremoval.Service, records []*business.StewardRecord,
	list stewardSignedTarget, signed signedStewardRequest, credentialID string) []StewardRemovalResult {
	results := make([]StewardRemovalResult, len(records))
	slots := make(chan struct{}, stewardRemovalListWorkers)
	var wg sync.WaitGroup
	for i, record := range records {
		results[i].StewardID = signed.targets[i]
		if record == nil {
			results[i].Error = &APIError{Code: "STEWARD_NOT_FOUND", Message: "Steward not found"}
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			target := list
			target.tenantID, target.stewardID = record.TenantID, record.ID
			results[i].Removal, results[i].Error = s.requestListed(ctx, svc, record, target, signed.justification, credentialID)
		}()
	}
	wg.Wait()
	return results
}

// requestListed asks for the removal of one steward of a list. It runs outside the
// request's own goroutine, so it turns a panic into that steward's error itself, and
// audits it: the removal may be recorded by then.
func (s *Server) requestListed(ctx context.Context, svc *agentremoval.Service, record *business.StewardRecord,
	target stewardSignedTarget, justification, credentialID string) (removal *AgentRemovalView, refusal *APIError) {
	defer func() {
		if p := recover(); p != nil {
			s.logger.Error("Panic in the removal of a listed steward",
				"steward_id", logging.SanitizeLogValue(record.ID),
				"panic", logging.SanitizeLogValue(fmt.Sprint(p)))
			removal, refusal = nil, &APIError{Code: "INTERNAL_ERROR", Message: "Failed to request the removal"}
			s.emitStewardActionAudit(ctx, target.tenantID, target.principalID, record.ID, target.action, justification, credentialID, "",
				business.AuditResultError, refusal.Message)
		}
	}()
	answer := s.requestRemoval(ctx, svc, record, target, justification, credentialID, nil)
	if answer.code != "" {
		return nil, &APIError{Code: answer.code, Message: answer.message}
	}
	return answer.removal, nil
}
