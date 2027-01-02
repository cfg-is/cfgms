// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Target kinds of the two action endpoints.
const (
	stewardActionKindService = "service"
	stewardActionKindProcess = "process"
)

const (
	// stewardActionMaxBodyBytes bounds an action or prepare request body.
	stewardActionMaxBodyBytes = 64 * 1024
	// stewardActionMaxJustification bounds the mandatory justification text.
	stewardActionMaxJustification = 1024

	// stewardActionBudgetKeyPrefix namespaces the per-principal action counter within
	// the shared s.rateCounterStore table.
	stewardActionBudgetKeyPrefix = "steward-action:"
	// stewardActionBudgetWindow is the fixed window the per-principal budget counts in.
	stewardActionBudgetWindow = time.Minute
)

// stewardActionVerbs maps a request's action word to the steward verb it signs, per
// target kind. The set is the steward's own closed allowlist; anything else is refused
// here so the operator is never asked to sign a verb the steward would reject.
var stewardActionVerbs = map[string]map[string]string{
	stewardActionKindService: {"start": "service.start", "stop": "service.stop", "restart": "service.restart"},
	stewardActionKindProcess: {"end": "process.end", "suspend": "process.suspend", "resume": "process.resume"},
}

var (
	// stewardActionNamePattern and stewardActionImagePattern mirror the bounds the
	// steward applies to a target name and a process image name.
	stewardActionNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_.@:-]{1,256}$`)
	stewardActionImagePattern = regexp.MustCompile(`^[^\x00-\x1f/\\]{1,256}$`)
)

// stewardActionRequest is the body of the two action endpoints. Nonce, ExpiresAt and
// Targets are copied from the sign/begin envelope; Signature (X.509) or WebAuthn is the
// sign/finish proof. The action content is rebuilt from Action, Image and the path,
// never taken from the client.
type stewardActionRequest struct {
	Action string `json:"action"`
	Image  string `json:"image,omitempty"`
	stewardProofRequest
}

// stewardProofRequest is what every operator-signed steward request carries: the
// justification, the signed envelope coordinates and one proof.
type stewardProofRequest struct {
	Justification string                 `json:"justification"`
	Nonce         string                 `json:"nonce"`
	ExpiresAt     string                 `json:"expires_at"`
	Targets       []string               `json:"targets"`
	Signature     *OperatorX509Proof     `json:"signature,omitempty"`
	WebAuthn      *OperatorWebAuthnProof `json:"webauthn,omitempty"`
}

// stewardActionPrepareRequest is the body of POST /stewards/{id}/actions/prepare.
type stewardActionPrepareRequest struct {
	TargetKind string `json:"target_kind"`
	TargetName string `json:"target_name"`
	Action     string `json:"action"`
	Image      string `json:"image,omitempty"`
}

// stewardActionPrepareResponse carries only the canonical content and shell. Nonce,
// expiry and targets come from sign/begin, never from here.
type stewardActionPrepareResponse struct {
	Content string `json:"content"` // base64 of operatorpayload.ActionContent
	Shell   string `json:"shell"`
}

func peekStewardActionKind(raw []byte) (string, error) {
	var probe struct {
		TargetKind string `json:"target_kind"`
	}
	err := json.Unmarshal(raw, &probe)
	return probe.TargetKind, err
}

// buildStewardAction validates and assembles the action an operator signs. The target
// name is the service name, or the decimal PID for a process, whose single parameter is
// the image name the operator saw.
func buildStewardAction(kind, name, action, image string) (operatorpayload.Action, error) {
	verb, ok := stewardActionVerbs[kind][action]
	if !ok {
		return operatorpayload.Action{}, fmt.Errorf("unsupported %s action", kind)
	}
	if !stewardActionNamePattern.MatchString(name) {
		return operatorpayload.Action{}, errors.New("invalid target name")
	}
	a := operatorpayload.Action{Verb: verb, TargetKind: kind, TargetName: name}
	switch kind {
	case stewardActionKindService:
		if image != "" {
			return operatorpayload.Action{}, errors.New("image applies to process actions only")
		}
	case stewardActionKindProcess:
		if pid, err := strconv.ParseInt(name, 10, 32); err != nil || pid <= 0 {
			return operatorpayload.Action{}, errors.New("process target must be a decimal PID")
		}
		if !stewardActionImagePattern.MatchString(image) {
			return operatorpayload.Action{}, errors.New("a valid process image name is required")
		}
		a.Parameters = map[string]string{"image": image}
	}
	if _, err := operatorpayload.ActionContent(a); err != nil {
		return operatorpayload.Action{}, errors.New("invalid action")
	}
	return a, nil
}

// handlePrepareStewardAction handles POST /api/v1/stewards/{id}/actions/prepare. It
// returns the canonical content the operator signs and the shell, so the browser never
// re-implements canonicalization. Nothing is enqueued and nothing is signed here.
func (s *Server) handlePrepareStewardAction(w http.ResponseWriter, r *http.Request) {
	var req stewardActionPrepareRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return
	}
	action, err := buildPreparedStewardAction(mux.Vars(r)["id"], req)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_ACTION")
		return
	}
	content, err := operatorpayload.ActionContent(action)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "invalid action", "INVALID_ACTION")
		return
	}
	s.writeSuccessResponse(w, stewardActionPrepareResponse{
		Content: base64.StdEncoding.EncodeToString(content),
		Shell:   operatorpayload.ActionShell,
	})
}

// stewardActionProof selects the operator proof a steward action request carries and the
// matching run command signature. It writes the refusal and returns false unless the request
// carries exactly one proof.
func (s *Server) stewardActionProof(w http.ResponseWriter, req *stewardProofRequest) (OperatorProof, *controllerrun.CommandSignature, bool) {
	var proof OperatorProof
	switch {
	case req.Signature != nil && req.WebAuthn != nil:
		s.writeErrorResponse(w, http.StatusBadRequest, "provide exactly one operator proof", "INVALID_SIGNATURE")
		return proof, nil, false
	case req.Signature != nil:
		proof.X509 = req.Signature
		return proof, &controllerrun.CommandSignature{
			Algorithm: req.Signature.Algorithm, Value: req.Signature.Value, PublicKey: req.Signature.PublicKey,
		}, true
	case req.WebAuthn != nil:
		proof.WebAuthn = req.WebAuthn
		b64 := base64.StdEncoding.EncodeToString
		return proof, &controllerrun.CommandSignature{
			WebAuthnAuthenticatorData: b64(req.WebAuthn.AuthenticatorData),
			WebAuthnClientDataJSON:    b64(req.WebAuthn.ClientDataJSON),
			WebAuthnSignature:         b64(req.WebAuthn.Signature),
			WebAuthnCredentialID:      b64(req.WebAuthn.CredentialID),
		}, true
	default:
		s.writeErrorResponse(w, http.StatusForbidden, "operator signature is required", "OPERATOR_SIGNATURE_REQUIRED")
		return proof, nil, false
	}
}

// signedStewardRequest is a stewardProofRequest that passed validation.
type signedStewardRequest struct {
	justification string
	nonce         string
	expiresAt     time.Time
	targets       []string
	proof         OperatorProof
	signature     *controllerrun.CommandSignature
}

// checkStewardProofRequest validates the justification, the envelope window, the
// targets and the single proof of a signed request for stewardID. It writes the
// refusal and returns false.
func (s *Server) checkStewardProofRequest(w http.ResponseWriter, req *stewardProofRequest, stewardID string) (signedStewardRequest, bool) {
	return s.checkProofRequest(w, req, func(targets []string) string {
		if len(targets) != 1 || targets[0] != stewardID {
			return "targets must be exactly the addressed steward"
		}
		return ""
	})
}

// checkProofRequest is checkStewardProofRequest with targetsFault as the rule for the
// targets: it returns what is wrong with them, or "".
func (s *Server) checkProofRequest(w http.ResponseWriter, req *stewardProofRequest, targetsFault func([]string) string) (signedStewardRequest, bool) {
	signed := signedStewardRequest{nonce: req.Nonce, targets: req.Targets}
	var ok bool
	if signed.justification, ok = s.checkStewardJustification(w, req.Justification); !ok {
		return signed, false
	}
	if signed.expiresAt, ok = s.checkStewardEnvelopeWindow(w, req); !ok {
		return signed, false
	}
	if fault := targetsFault(req.Targets); fault != "" {
		s.writeErrorResponse(w, http.StatusBadRequest, fault, "INVALID_TARGETS")
		return signed, false
	}
	signed.proof, signed.signature, ok = s.stewardActionProof(w, req)
	return signed, ok
}

func (s *Server) checkStewardJustification(w http.ResponseWriter, raw string) (string, bool) {
	justification := strings.TrimSpace(raw)
	if justification == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "justification is required", "MISSING_JUSTIFICATION")
		return "", false
	}
	if len(justification) > stewardActionMaxJustification || strings.ContainsFunc(justification, unicode.IsControl) {
		s.writeErrorResponse(w, http.StatusBadRequest, "justification is too long or contains control characters", "INVALID_JUSTIFICATION")
		return "", false
	}
	return justification, true
}

func (s *Server) checkStewardEnvelopeWindow(w http.ResponseWriter, req *stewardProofRequest) (time.Time, bool) {
	if req.Nonce == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "nonce is required", "MISSING_NONCE")
		return time.Time{}, false
	}
	expiresAt, err := time.Parse(time.RFC3339, req.ExpiresAt)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "expires_at must be RFC3339", "INVALID_EXPIRES_AT")
		return time.Time{}, false
	}
	now := time.Now()
	if !expiresAt.After(now) {
		s.writeErrorResponse(w, http.StatusBadRequest, "operator envelope has expired", "ENVELOPE_EXPIRED")
		return time.Time{}, false
	}
	if expiresAt.After(now.Add(operatorpayload.ActionEnvelopeMaxTTL)) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			fmt.Sprintf("operator envelope expiry exceeds the %s maximum", operatorpayload.ActionEnvelopeMaxTTL), "ENVELOPE_TTL_EXCEEDED")
		return time.Time{}, false
	}
	return expiresAt, true
}

// stewardSignedTarget names who signed what for which steward, as audited.
type stewardSignedTarget struct {
	tenantID    string
	stewardID   string
	principalID string
	action      operatorpayload.Action
	details     []auditDetail // added to the audit of a refused request
}

// admitSignedStewardRequest verifies the operator envelope over target.action and
// counts the request against the principal's budget. It returns the signing
// credential's id. A refusal is audited as denied, written and reported as false.
func (s *Server) admitSignedStewardRequest(w http.ResponseWriter, r *http.Request, target stewardSignedTarget, signed signedStewardRequest) (string, bool) {
	credentialID, err := s.verifyOperatorActionEnvelope(r.Context(), target.stewardID, target.action, signed.targets, signed.nonce, signed.expiresAt, signed.proof)
	return credentialID, s.admitVerifiedRequest(w, r, target, signed, credentialID, err, s.resolveMaxTargetsForTenant(r.Context(), target.tenantID))
}

// admitVerifiedRequest takes the result of the envelope check: it refuses a request
// that did not verify, and counts any other one against the principal's budget, once
// for each steward the envelope names. A refusal is audited as denied, written and
// reported as false.
func (s *Server) admitVerifiedRequest(w http.ResponseWriter, r *http.Request, target stewardSignedTarget, signed signedStewardRequest,
	credentialID string, err error, bound int) bool {
	if err != nil {
		s.logger.Warn("Steward action refused: operator envelope not verified",
			"steward_id", logging.SanitizeLogValue(target.stewardID),
			"principal_id", logging.SanitizeLogValue(target.principalID),
			"error", logging.SanitizeLogValue(err.Error()))
		reason := "operator envelope not verified"
		if bindingReason := operatorCertBindingReason(err); bindingReason != "" {
			reason = bindingReason
		}
		s.emitStewardActionAudit(r.Context(), target.tenantID, target.principalID, target.stewardID, target.action, signed.justification, credentialID, "",
			business.AuditResultDenied, reason, target.details...)
		s.writeErrorResponse(w, http.StatusForbidden, "invalid operator signature", "INVALID_SIGNATURE")
		return false
	}

	// Fan-out bound (#3698): the bound on signed targets per request would not limit a
	// burst of requests. Count the stewards of verified requests per principal instead,
	// also those of a request the count then refuses.
	if !s.admitStewardAction(r.Context(), target.principalID, len(signed.targets), bound) {
		s.emitStewardActionAudit(r.Context(), target.tenantID, target.principalID, target.stewardID, target.action, signed.justification, credentialID, "",
			business.AuditResultDenied, fmt.Sprintf("action budget of %d per %s exceeded", bound, stewardActionBudgetWindow), target.details...)
		s.writeErrorResponse(w, http.StatusTooManyRequests, "steward action budget exceeded", "ACTION_BUDGET_EXCEEDED")
		return false
	}
	return true
}

// handlePostStewardAction handles the service and process action endpoints. The
// route wrapper has already authorized the permission, the caller's tenant scope and
// the ADR-025 crossing for the {id} steward. This handler validates the request,
// verifies the operator envelope before anything is queued, applies the per-principal
// budget, then creates the run and enqueues it through the shared stores. It never
// sends to the steward or waits for a result: the caller polls GET /runs/{run_id}.
func (s *Server) handlePostStewardAction(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.runManager == nil || s.runExecutionQueue == nil {
			s.writeErrorResponse(w, http.StatusServiceUnavailable, "Run service not available", "SERVICE_UNAVAILABLE")
			return
		}
		principal, _, ok := s.authRunAccess(w, r)
		if !ok {
			return
		}

		vars := mux.Vars(r)
		stewardID := vars["id"]
		name := vars["name"]
		if kind == stewardActionKindProcess {
			name = vars["pid"]
		}

		var req stewardActionRequest
		r.Body = http.MaxBytesReader(w, r.Body, stewardActionMaxBodyBytes)
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
			return
		}
		action, err := buildStewardAction(kind, name, req.Action, req.Image)
		if err != nil {
			s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_ACTION")
			return
		}
		signed, ok := s.checkStewardProofRequest(w, &req.stewardProofRequest, stewardID)
		if !ok {
			return
		}

		info, known := s.controllerService.GetStewardInfo(stewardID)
		if !known {
			s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
			return
		}
		stewardTenant := info.TenantID

		target := stewardSignedTarget{tenantID: stewardTenant, stewardID: stewardID, principalID: principal.ID, action: action}
		credentialID, ok := s.admitSignedStewardRequest(w, r, target, signed)
		if !ok {
			return
		}

		commandSignature := signed.signature
		if signed.proof.WebAuthn != nil {
			manifest, err := s.buildWebAuthnManifestForSteward(r.Context(), stewardID)
			if err != nil {
				s.logger.Error("Steward action not queued: WebAuthn manifest unavailable",
					"steward_id", logging.SanitizeLogValue(stewardID),
					"error", logging.SanitizeLogValue(err.Error()))
				s.emitStewardActionAudit(r.Context(), stewardTenant, principal.ID, stewardID, action, signed.justification, credentialID, "",
					business.AuditResultError, "webauthn manifest unavailable")
				s.writeErrorResponse(w, http.StatusServiceUnavailable, "Operator credential manifest not available", "MANIFEST_UNAVAILABLE")
				return
			}
			commandSignature.WebAuthnManifest = manifest
		}

		runID, err := controllerrun.SynthesizeActionRunForDevices(
			r.Context(), s.runManager, s.runExecutionQueue,
			[]fleet.StewardResult{{ID: stewardID, TenantID: stewardTenant}},
			stewardTenant, principal.ID,
			fleet.Filter{IDs: []string{stewardID}},
			scriptmodule.StewardActionSpec{
				Verb: action.Verb, TargetKind: action.TargetKind, TargetName: action.TargetName, Parameters: action.Parameters,
			},
			commandSignature, req.Targets, req.Nonce, signed.expiresAt,
		)
		if err != nil {
			s.logger.Error("Failed to synthesize steward action run",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"error", logging.SanitizeLogValue(err.Error()))
			s.emitStewardActionAudit(r.Context(), stewardTenant, principal.ID, stewardID, action, signed.justification, credentialID, "",
				business.AuditResultError, "failed to queue action")
			s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to create run", "INTERNAL_ERROR")
			return
		}

		s.emitStewardActionAudit(r.Context(), stewardTenant, principal.ID, stewardID, action, signed.justification, credentialID, runID,
			business.AuditResultSuccess, "")
		s.writeResponse(w, http.StatusAccepted, map[string]string{"run_id": runID})
	}
}

// emitStewardActionAudit records a steward action request or its refusal. The resource
// id is the cfg-declared steward id, never a live host name. The signing credential id is
// recorded as "signer_id": the audit manager redacts any key containing "credential". The completion of an
// accepted request is audited by the dispatcher when the steward reports. The entry is
// written also when ctx has ended: a request can be carried out after its caller hung up.
func (s *Server) emitStewardActionAudit(ctx context.Context, tenantID, principalID, stewardID string, action operatorpayload.Action,
	justification, credentialID, runID string, result business.AuditResult, reason string, extra ...auditDetail) {
	if s.auditManager == nil {
		return
	}
	if tenantID == "" {
		tenantID = audit.SystemTenantID
	}
	severity := business.AuditSeverityHigh
	if result != business.AuditResultSuccess {
		severity = business.AuditSeverityCritical
	}
	b := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventSystemAccess).
		Action("steward_action.request").
		User(principalID, business.AuditUserTypeHuman).
		Resource("steward", stewardID, action.Verb).
		Result(result).
		Severity(severity).
		Detail("verb", action.Verb).
		Detail("target_kind", action.TargetKind).
		Detail("target_name", action.TargetName).
		Detail("justification", justification).
		Detail("signer_id", credentialID).
		Detail("run_id", runID)
	if image := action.Parameters["image"]; image != "" {
		b = b.Detail("image", image)
	}
	for _, d := range extra {
		b = b.Detail(d.Key, logging.SanitizeLogValue(d.Value))
	}
	if reason != "" {
		b = b.Detail("rejection_reason", reason)
	}
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	if err := s.auditManager.RecordEvent(auditCtx, b); err != nil {
		s.logger.Warn("Failed to emit steward action audit event",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// localRates holds the node-local fixed-window counters under the keys of the
// rateCounterStore. The zero value is ready.
type localRates struct {
	mu     sync.Mutex
	counts map[string]localRate
	// swept is when the ended windows were last removed.
	swept time.Time
}

// localRate is the count of one window.
type localRate struct {
	start, end time.Time
	count      int
}

// localRatesSweep is the least time between two removals of the ended windows.
const localRatesSweep = time.Minute

// add adds amount to the count of key at now, and returns the count and the start of the
// window. Ended windows are removed, those of other keys at most once in localRatesSweep.
func (l *localRates) add(now time.Time, key string, window time.Duration, amount int) (int, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = make(map[string]localRate)
	}
	if now.Sub(l.swept) >= localRatesSweep {
		maps.DeleteFunc(l.counts, func(_ string, rate localRate) bool { return !now.Before(rate.end) })
		l.swept = now
	}
	rate, ok := l.counts[key]
	if !ok || !now.Before(rate.end) {
		rate = localRate{start: now, end: now.Add(window)}
	}
	rate.count += min(amount, business.MaxRateCounterCount-rate.count)
	l.counts[key] = rate
	return rate.count, rate.start
}

// admitStewardAction counts an accepted action on amount stewards for principalID in the
// current fixed window and reports whether the count is within bound. A store with no room
// for the counter denies, as in admitInWindow.
func (s *Server) admitStewardAction(ctx context.Context, principalID string, amount, bound int) bool {
	key := stewardActionBudgetKeyPrefix + principalID
	if s.rateCounterStore != nil {
		count, _, err := s.rateCounterStore.AddWindow(ctx, key, stewardActionBudgetWindow, amount)
		if err == nil {
			return count <= bound
		}
		if errors.Is(err, business.ErrRateCounterCapacityExhausted) {
			return false
		}
		s.logSharedCounterFailure(err)
	}
	count, _ := s.addLocalRate(key, stewardActionBudgetWindow, amount)
	return count <= bound
}

// admitInWindow counts one event for key in the current fixed window. It reports whether
// the count is within bound, and the time until the window ends. With a cluster-visible
// s.rateCounterStore the count is shared across nodes; ErrRateCounterCapacityExhausted
// denies (fail closed). Any other store error, or no store, falls back to a node-local
// counter, as the sign throttle does, so the bound still holds on a single node.
func (s *Server) admitInWindow(ctx context.Context, key string, window time.Duration, bound int) (bool, time.Duration) {
	if s.rateCounterStore != nil {
		count, remaining, err := s.rateCounterStore.Increment(ctx, key, window)
		if err == nil {
			return count <= bound, remaining
		}
		if errors.Is(err, business.ErrRateCounterCapacityExhausted) {
			return false, remaining
		}
		s.logSharedCounterFailure(err)
	}
	count, start := s.addLocalRate(key, window, 1)
	return count <= bound, window - time.Since(start)
}

// addInWindow adds amount to the count of key in the current fixed window and returns
// the count and the start of the window. It is admitInWindow for a count that refuses
// nothing: every error of the shared store, also a full store, falls back to the
// node-local counter.
func (s *Server) addInWindow(ctx context.Context, key string, window time.Duration, amount int) (int, time.Time) {
	if s.rateCounterStore != nil {
		count, start, err := s.rateCounterStore.AddWindow(ctx, key, window, amount)
		if err == nil {
			return count, start
		}
		s.logSharedCounterFailure(err)
	}
	return s.addLocalRate(key, window, amount)
}

func (s *Server) logSharedCounterFailure(err error) {
	s.logger.Warn("Request budget: shared counter unavailable; using node-local counter",
		"error", logging.SanitizeLogValue(err.Error()))
}

// addLocalRate adds amount to the node-local count of key, and returns the count and the
// start of the window.
func (s *Server) addLocalRate(key string, window time.Duration, amount int) (int, time.Time) {
	return s.localRateCounts.add(time.Now(), key, window, amount)
}
