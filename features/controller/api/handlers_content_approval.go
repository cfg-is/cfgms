// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Audit actions of the script approval routes.
const (
	auditActionContentApprovalApprove = "content_approval.approve"
	auditActionContentApprovalRevoke  = "content_approval.revoke"
	// auditActionContentApprovalNotStored is recorded, best effort, after a
	// content_approval.approve event whose approval was not stored: what was stored
	// changed first, or the write failed. It may be missing, so an approve event is
	// checked against the stored approval.
	auditActionContentApprovalNotStored = "content_approval.approve_not_stored"
)

// ScriptApprovalState is the evaluator state of one script version.
type ScriptApprovalState string

const (
	// ScriptApprovalApproved means an approval bound to the current approval hash exists.
	ScriptApprovalApproved ScriptApprovalState = "approved"
	// ScriptApprovalPending means no such approval exists.
	ScriptApprovalPending ScriptApprovalState = "pending"
)

// ContentApprovalStore returns the wired content approval store, or nil when
// unwired. Exposed so controller startup wiring can be regression-tested.
func (s *Server) ContentApprovalStore() *ContentApprovalStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.contentApprovalStore
}

// ApproveScriptRequest is the body of POST /api/v1/automation/approvals/scripts.
// ApprovalHash is the value the presence tap covers: it spans shell, timeout and
// parameters as well as content. ContentHash is optional; when present it must
// equal the stored content hash. A body without ApprovalHash is refused.
type ApproveScriptRequest struct {
	ScriptID     string `json:"script_id"`
	Version      string `json:"version"`
	ApprovalHash string `json:"approval_hash"`
	ContentHash  string `json:"content_hash,omitempty"`
}

// ScriptApprovalInfo is an approval as shown to the UI.
type ScriptApprovalInfo struct {
	ApprovedBy string `json:"approved_by"`
	ApprovedAt string `json:"approved_at"`
	Method     string `json:"method"`
}

// ScriptApprovalEntry is one script version with its evaluator state. It carries
// both hashes so the UI can show what is being approved.
type ScriptApprovalEntry struct {
	ScriptID     string              `json:"script_id"`
	Version      string              `json:"version"`
	ContentHash  string              `json:"content_hash"`
	ApprovalHash string              `json:"approval_hash"`
	State        ScriptApprovalState `json:"state"`
	Approval     *ScriptApprovalInfo `json:"approval,omitempty"`
	// Note is set on an approval answer when the approval was recorded but an
	// automation grant will not run the version yet; it names what to add.
	Note string `json:"note,omitempty"`
	// Outcome and Replaced are set on an approval answer only (approveOutcome*).
	Outcome  string              `json:"outcome,omitempty"`
	Replaced *ScriptApprovalInfo `json:"replaced,omitempty"`
	// CountsForRunNow is set on a list entry that has an approval: whether it still
	// counts as a person's tap on the version (approvalStands), which run now and the
	// version's one-step workflow under a trigger or grant need. RunNowReason says why it
	// does not; another person approving the version again renews it. It is not the
	// evaluator's state (State), which in approve mode, and in signed mode when the owner
	// tenant trusts no keys or the version carries no signature, counts a stored approval
	// by its presence, so a workflow's script step may still run a version whose approval
	// does not count here.
	CountsForRunNow *bool  `json:"counts_for_run_now,omitempty"`
	RunNowReason    string `json:"run_now_reason,omitempty"`
}

// ScriptApprovalListResponse is the body of GET /api/v1/automation/approvals/scripts.
type ScriptApprovalListResponse struct {
	Mode    ApprovalMode          `json:"mode"`
	Scripts []ScriptApprovalEntry `json:"scripts"`
}

// PendingScriptChange is one approved script whose new version awaits approval,
// as shown to an administrator of the owner tenant. Diff is the unified diff of
// the previous approved content against the new content; it is the only place
// script text leaves the library, and the notice email links here instead of
// carrying it. DiffUnavailable says why Diff is empty when it cannot be shown.
type PendingScriptChange struct {
	ScriptID             string `json:"script_id"`
	Version              string `json:"version"`
	ContentHash          string `json:"content_hash"`
	ApprovalHash         string `json:"approval_hash"`
	PreviousVersion      string `json:"previous_version"`
	PreviousApprovalHash string `json:"previous_approval_hash"`
	FirstSeen            string `json:"first_seen"`
	Diff                 string `json:"diff"`
	DiffUnavailable      string `json:"diff_unavailable,omitempty"`
}

// PendingScriptChangeList is the body of GET /api/v1/automation/approvals/scripts/pending.
type PendingScriptChangeList struct {
	Changes []PendingScriptChange `json:"changes"`
}

func init() { RegisterRoutes(registerContentApprovalPendingRoutes) }

// registerContentApprovalPendingRoutes registers the pending-change list. It is
// read-only and gated by automation-approval:read, like the approvals list.
func registerContentApprovalPendingRoutes(s *Server, api *mux.Router) {
	api.Handle("/automation/approvals/scripts/pending",
		s.requirePermission("automation-approval", "read")(http.HandlerFunc(s.handleListPendingScriptChanges))).Methods("GET")
}

// scriptVersionLibrary is implemented by a tenant-resolving repository that can
// open one tenant's library to enumerate its versions.
type scriptVersionLibrary interface {
	ForTenant(tenantID string) (*script.GitScriptRepository, error)
}

// evaluateScriptApproval is the evaluator for the approve mode: a version is
// approved only while a record bound to its current approval hash exists. It reads
// the store on every call, so a withdrawn approval reads as pending at once.
func (st *ContentApprovalStore) evaluateScriptApproval(ctx context.Context, owner string, vs *script.VersionedScript) (ScriptApprovalState, *ContentApproval, string, error) {
	hash := script.ScriptApprovalHash(owner, vs)
	if hash == "" {
		return ScriptApprovalPending, nil, "", nil
	}
	a, err := st.GetApproval(ctx, owner, LibraryKindScript, vs.Metadata.ID, vs.Metadata.Version.String(), hash)
	if err != nil {
		return "", nil, hash, err
	}
	if a == nil {
		return ScriptApprovalPending, nil, hash, nil
	}
	return ScriptApprovalApproved, a, hash, nil
}

// approvalDeps returns the wired store and the caller's own tenant, or writes the
// refusal. The caller's tenant must own the library the script is in.
func (s *Server) approvalDeps(w http.ResponseWriter, r *http.Request) (*ContentApprovalStore, script.TenantScriptResolver, string, bool) {
	s.mu.RLock()
	st, repo := s.contentApprovalStore, s.scriptRepo
	s.mu.RUnlock()
	resolver, isResolver := repo.(script.TenantScriptResolver)
	if st == nil || !isResolver {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Script approvals not available", "SERVICE_UNAVAILABLE")
		return nil, nil, "", false
	}
	tenant, ok := callerOwnTenant(r.Context())
	if !ok {
		s.writeErrorResponse(w, http.StatusForbidden, "No tenant scope", "NO_TENANT_SCOPE")
		return nil, nil, "", false
	}
	return st, resolver, tenant, true
}

// humanApprover returns the approving principal. Only a human channel may approve
// or withdraw: an API key, a relay or a grant principal never does, whatever the
// assurance gate in front of the route decided.
func (s *Server) humanApprover(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	p, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return nil, false
	}
	if isHumanChannel(p.Channel) {
		return p, true
	}
	s.writeErrorResponse(w, http.StatusForbidden, "Insufficient permissions", "INSUFFICIENT_PERMISSIONS")
	return nil, false
}

// isHumanChannel reports whether c is a channel only a person uses: a web
// session, a cfg session bearer or an mTLS admin certificate. An API key, a relay
// or a grant principal is not.
func isHumanChannel(c AuthChannel) bool {
	switch c {
	case AuthChannelWebCookie, AuthChannelCfgBearer, AuthChannelMTLS:
		return true
	}
	return false
}

// recordContentApprovalAudit stores the audit event in the audit store and returns
// its error. The callers write the approve and revoke events BEFORE changing the
// approval, so an audit failure changes nothing (storeTappedApproval for an approve). The
// wait is detached from the request and bounded by auditWriteTimeout. details are added
// to the event (nil: none).
func (s *Server) recordContentApprovalAudit(ctx context.Context, action, owner string, p *Principal, id, version, contentHash, approvalHash string, details map[string]interface{}) error {
	if s.auditManager == nil {
		return errors.New("audit manager not configured")
	}
	b := audit.NewEventBuilder().
		Tenant(owner).
		Type(business.AuditEventConfiguration).
		Action(action).
		User(p.ID, business.AuditUserTypeHuman).
		Resource("script_approval", id, "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityHigh).
		Detail("id", logging.SanitizeLogValue(id)).
		Detail("version", logging.SanitizeLogValue(version)).
		Detail("content_hash", logging.SanitizeLogValue(contentHash)).
		Detail("approval_hash", logging.SanitizeLogValue(approvalHash)).
		Detail("actor", logging.SanitizeLogValue(p.ID))
	if details != nil {
		b.Details(details)
	}
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	return s.auditManager.RecordEventDurable(auditCtx, b)
}

func (s *Server) writeAuditFailure(w http.ResponseWriter, action string, err error) {
	s.logger.Error("Failed to record audit event before a privileged library change",
		"action", action, "error", logging.SanitizeLogValue(err.Error()))
	s.writeErrorResponse(w, http.StatusInternalServerError, "Audit unavailable; nothing was changed", "AUDIT_UNAVAILABLE")
}

// loadApprovableScript decodes the approve body, loads the version from the
// caller tenant's library and checks the body hashes against what the controller
// holds now. It writes the refusal and returns ok=false on any difference.
func (s *Server) loadApprovableScript(w http.ResponseWriter, r *http.Request, resolver script.TenantScriptResolver, owner string) (ApproveScriptRequest, *script.VersionedScript, string, bool) {
	var req ApproveScriptRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return req, nil, "", false
	}
	if req.ScriptID == "" || req.Version == "" || req.ApprovalHash == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "script_id, version and approval_hash are required", "MISSING_FIELDS")
		return req, nil, "", false
	}
	vs, err := resolver.GetForTenant(owner, req.ScriptID, req.Version)
	if err != nil || !hasVersion(vs, req.Version) {
		s.writeErrorResponse(w, http.StatusNotFound, "Script version not found", "NOT_FOUND")
		return req, nil, "", false
	}
	approvalHash := script.ScriptApprovalHash(owner, vs)
	if approvalHash == "" {
		s.writeErrorResponse(w, http.StatusUnprocessableEntity, "Script cannot be approved", "NOT_APPROVABLE")
		return req, nil, "", false
	}
	if !req.matchesStored(approvalHash, vs.Hash) {
		s.writeErrorResponse(w, http.StatusConflict, "Hash does not match the stored script version", "HASH_MISMATCH")
		return req, nil, "", false
	}
	return req, vs, approvalHash, true
}

func hasVersion(vs *script.VersionedScript, version string) bool {
	return vs != nil && vs.Metadata != nil && vs.Metadata.Version != nil && vs.Metadata.Version.String() == version
}

// matchesStored reports whether the body names exactly what the controller holds
// now. The approval hash is required; the content hash is checked when present.
func (r ApproveScriptRequest) matchesStored(approvalHash, contentHash string) bool {
	if subtle.ConstantTimeCompare([]byte(r.ApprovalHash), []byte(approvalHash)) != 1 {
		return false
	}
	return r.ContentHash == "" || subtle.ConstantTimeCompare([]byte(r.ContentHash), []byte(contentHash)) == 1
}

// handleApproveScript handles POST /api/v1/automation/approvals/scripts.
func (s *Server) handleApproveScript(w http.ResponseWriter, r *http.Request) {
	st, resolver, owner, ok := s.approvalDeps(w, r)
	if !ok {
		return
	}
	p, ok := s.humanApprover(w, r)
	if !ok {
		return
	}
	req, vs, approvalHash, ok := s.loadApprovableScript(w, r, resolver, owner)
	if !ok {
		return
	}
	rec := ContentApproval{
		TenantID: owner, Kind: LibraryKindScript, ContentID: req.ScriptID, Version: req.Version,
		ContentHash: approvalHash, ApprovedBy: p.ID, Method: ApprovalMethodApproveTap,
	}
	renewal, ok := s.storeTappedApproval(w, r, st, rec, func(action string, details map[string]interface{}) error {
		return s.recordContentApprovalAudit(r.Context(), action, owner, p, req.ScriptID, req.Version, vs.Hash, approvalHash, details)
	})
	if !ok {
		return
	}
	// The approval is what lets the version run; clearing its pending record is
	// housekeeping. A failure leaves a record the pending list already hides
	// because its hash is approved, so it is logged and does not fail the approval.
	if err := st.ClearPending(r.Context(), owner, req.ScriptID, req.Version, approvalHash); err != nil {
		s.logger.Warn("Failed to clear pending content change after approval", "error", logging.SanitizeLogValue(err.Error()))
	}
	status, outcome := renewal.answer()
	s.writeResponse(w, status, ScriptApprovalEntry{
		ScriptID: req.ScriptID, Version: req.Version, ContentHash: vs.Hash, ApprovalHash: approvalHash,
		State: ScriptApprovalApproved, Approval: approvalInfoOf(renewal.Stored),
		Note: s.preapprovalNote(vs), Outcome: outcome, Replaced: approvalInfoOf(renewal.Replaced),
	})
}

// Outcomes of an approve answer (ScriptApprovalEntry.Outcome, WorkflowApprovalEntry.Outcome).
const (
	// approveOutcomeApproved: no approval was stored; the caller's is stored now (201).
	approveOutcomeApproved = "approved"
	// approveOutcomeRenewed: the stored approval no longer counted (approvalStands) and
	// the caller's replaced it (201); Replaced names the earlier one.
	approveOutcomeRenewed = "renewed"
	// approveOutcomeAlreadyApproved: a stored approval that counts is kept as it is (200);
	// Approval names it and the caller's was not written. When it was already stored when
	// the approve decided, no audit event was recorded; when another approval was stored
	// during the approve, the caller's approve event is already recorded and an
	// approve_not_stored event was attempted (approvalNotStored).
	approveOutcomeAlreadyApproved = "already_approved"
)

// answer is the status and outcome of an approve answer for the plan stored or kept.
func (r ApprovalPlan) answer() (int, string) {
	switch {
	case r.Kept:
		return http.StatusOK, approveOutcomeAlreadyApproved
	case r.Replaced != nil:
		return http.StatusCreated, approveOutcomeRenewed
	}
	return http.StatusCreated, approveOutcomeApproved
}

// approvalInfoOf is a as an approve or list answer shows it; nil for nil.
func approvalInfoOf(a *ContentApproval) *ScriptApprovalInfo {
	if a == nil {
		return nil
	}
	return &ScriptApprovalInfo{ApprovedBy: a.ApprovedBy, ApprovedAt: a.ApprovedAt.UTC().Format(time.RFC3339), Method: string(a.Method)}
}

// approveAuditDetails are the details of the approve event of plan: when the approval
// to be stored was made, and who made the approval it replaces, and when.
func approveAuditDetails(plan ApprovalPlan) map[string]interface{} {
	d := map[string]interface{}{"approved_at": plan.Stored.ApprovedAt.UTC().Format(time.RFC3339Nano)}
	if plan.Replaced != nil {
		d["replaced_approved_by"] = logging.SanitizeLogValue(plan.Replaced.ApprovedBy)
		d["replaced_approved_at"] = plan.Replaced.ApprovedAt.UTC().Format(time.RFC3339Nano)
	}
	return d
}

// Causes an approve_not_stored event names.
const (
	approveNotStoredChanged = "the stored approval changed before the write"
	approveNotStoredFailed  = "the approval store write failed"
)

// approvalStands is the one decision whether an approval record counts as a person's tap,
// the one the run-now check makes of it; an approve refuses an approval for which it is
// false. A person's tapped approval of a script version counts as
// that person's publication of it (scriptVersionPublished) while personRecordStands holds
// at the record's ApprovedAt: it stops counting once what the approver set up is revoked.
// Any other record counts while it is stored: the evaluator reads a workflow approval and
// a script approval in approve mode, and in signed mode when the owner tenant trusts no
// keys or the version carries no signature, by their presence (evaluateWorkflowApprove,
// evaluateScriptApproval, decideSigned).
func (s *Server) approvalStands(ctx context.Context, a *ContentApproval) (bool, error) {
	if a.Kind == LibraryKindScript && a.Method == ApprovalMethodApproveTap {
		return s.personRecordStands(ctx, a.ApprovedBy, a.ApprovedAt)
	}
	return true, nil
}

// storeTappedApproval is the one store step of both approve routes (scripts and
// workflows), fail-closed: PlanApproval decides against what is stored; a stored approval
// that still counts is kept with no event and no write. Otherwise the one approve event
// for the decided outcome is written first, so an audit failure changes nothing, and then
// one conditional write stores the approval only while the stored record is still the one
// decided on (StoreApprovalIfUnchanged). The decision is never made again after it was
// audited: when the write loses or fails, the controller tries to record an
// approve_not_stored event and answers from what is stored now (approvalNotStored). That
// event is best effort: if it fails too, or the controller stops between the two writes,
// the approve event stands alone, so an approve event is checked against the stored
// approval. When there is no approval to answer with, it writes the refusal and returns
// false.
func (s *Server) storeTappedApproval(w http.ResponseWriter, r *http.Request, st *ContentApprovalStore, rec ContentApproval,
	audit func(action string, details map[string]interface{}) error) (ApprovalPlan, bool) {
	plan, err := st.PlanApproval(r.Context(), rec, s.approvalStands)
	if err != nil {
		s.writeRenewalRefusal(w, rec, err)
		return ApprovalPlan{}, false
	}
	if plan.Kept {
		return plan, true
	}
	if err := audit(auditActionContentApprovalApprove, approveAuditDetails(plan)); err != nil {
		s.logger.Error("Approval not stored: its audit event could not be stored", approvalLogFields(&rec, err)...)
		s.writeAuditFailure(w, auditActionContentApprovalApprove, err)
		return ApprovalPlan{}, false
	}
	if err := st.StoreApprovalIfUnchanged(r.Context(), plan); err != nil {
		return s.approvalNotStored(w, r, st, plan, err, audit)
	}
	return plan, true
}

// approvalNotStored answers an approve whose audited plan's write lost or failed. It
// re-reads the record: when the approval is stored after all (a write that reported an
// error but landed) the plan stands. When the re-read fails too, whether the approval is
// stored is unknown: no approve_not_stored event is written, and the answer is 503 asking
// the caller to read the approvals. Otherwise it tries to record an approve_not_stored
// event naming the approval and the cause (best effort, bounded), and answers with the
// stored approval that still counts (200 already_approved), 409 APPROVAL_CHANGED, or 503.
// It never names an approver that was not stored.
func (s *Server) approvalNotStored(w http.ResponseWriter, r *http.Request, st *ContentApprovalStore, plan ApprovalPlan, cause error,
	audit func(action string, details map[string]interface{}) error) (ApprovalPlan, bool) {
	a := plan.Stored
	ctx, cancel := detachedAuditContext(r.Context())
	defer cancel()
	stored, readErr := st.GetApproval(ctx, a.TenantID, a.Kind, a.ContentID, a.Version, a.ContentHash)
	if readErr != nil {
		s.logger.Error("Approval write failed and its result could not be read back", approvalLogFields(a, readErr)...)
		s.writeErrorResponse(w, http.StatusServiceUnavailable,
			"The approval could not be confirmed as stored; read the approvals before approving again", "APPROVAL_STORE_UNAVAILABLE")
		return ApprovalPlan{}, false
	}
	if sameApproval(stored, a) {
		return plan, true
	}
	why := approveNotStoredFailed
	if errors.Is(cause, errApprovalChanged) {
		why = approveNotStoredChanged
	}
	s.logger.Warn("Approval not stored after its audit event", approvalLogFields(a, cause)...)
	details := approveAuditDetails(plan)
	details["cause"] = why
	if err := audit(auditActionContentApprovalNotStored, details); err != nil {
		s.logger.Error("Failed to record that an audited approval was not stored", approvalLogFields(a, err)...)
	}
	if stored != nil {
		if counts, err := s.approvalStands(ctx, stored); err == nil && counts {
			return ApprovalPlan{Stored: stored, Kept: true}, true
		}
	}
	if why == approveNotStoredChanged {
		s.writeErrorResponse(w, http.StatusConflict,
			"The approval changed while this one was being recorded; this approval was not stored. Read the approvals and approve again",
			"APPROVAL_CHANGED")
		return ApprovalPlan{}, false
	}
	s.writeErrorResponse(w, http.StatusServiceUnavailable, "The approval could not be stored; it was not recorded", "APPROVAL_STORE_UNAVAILABLE")
	return ApprovalPlan{}, false
}

// approvalLogFields are the identifiers of a (tenant, kind, id, version) and err, for a
// log line of a failed approval read, write or withdrawal. A record being approved holds
// the approver's principal ID, and CodeQL's go/clear-text-logging follows a struct's
// fields together, so the identifiers go through logging.RedactedID, the barrier it
// recognises (the operator's unredacted-values setting shows them in full; the audit
// event names them in full). The kind is one of two fixed names.
func approvalLogFields(a *ContentApproval, err error) []any {
	kind := "script"
	if a.Kind == LibraryKindWorkflow {
		kind = "workflow"
	}
	return []any{"tenant", logging.RedactedID(a.TenantID), "kind", kind,
		"id", logging.RedactedID(a.ContentID), "version", logging.RedactedID(a.Version),
		"error", logging.SanitizeLogValue(err.Error())}
}

// writeRenewalRefusal answers a PlanApproval error for rec.
func (s *Server) writeRenewalRefusal(w http.ResponseWriter, rec ContentApproval, err error) {
	switch {
	case errors.Is(err, errApprovalWouldNotCount):
		s.writeErrorResponse(w, http.StatusConflict, "An approval by this account would not count; nothing was changed",
			"APPROVAL_WOULD_NOT_COUNT")
	case errors.Is(err, errApprovalSameApprover):
		s.writeErrorResponse(w, http.StatusConflict,
			"An approval that no longer counts must be renewed by another person; nothing was changed", "APPROVAL_SAME_APPROVER")
	default:
		s.logger.Error("Failed to decide an approval", approvalLogFields(&rec, err)...)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to record approval", "INTERNAL_ERROR")
	}
}

// preapprovalNote is the note of an approval of vs: "" when its header requests
// pre-approval for automation, otherwise why an automation grant does not run the
// version yet: the line to add (script.PreapprovalMissingReason), or that the header is
// not valid. The parser's detail of an invalid header quotes header text, so it stays in
// the log (sanitized) and never reaches the caller. The approval itself stands either
// way (it also counts as a person's publication for run now).
func (s *Server) preapprovalNote(vs *script.VersionedScript) string {
	requested, err := script.ParsePreapprovalRequest(vs.Content, vs.Metadata.Shell)
	if err != nil {
		s.logger.Info("Approved script version has an invalid header",
			"script_id", logging.SanitizeLogValue(vs.Metadata.ID), "error", logging.SanitizeLogValue(err.Error()))
		return "the script header is not valid; an automation grant does not run this version until it is fixed"
	}
	if requested {
		return ""
	}
	return script.PreapprovalMissingReason(vs.Metadata.Shell) + "; an automation grant does not run this version until then"
}

// handleRevokeScriptApproval handles
// DELETE /api/v1/automation/approvals/scripts/{id}/{version}/{approval_hash}.
// The approval is found by its stored key, not recomputed from the script, so an
// approval of a version that has since changed can still be withdrawn.
func (s *Server) handleRevokeScriptApproval(w http.ResponseWriter, r *http.Request) {
	st, _, owner, ok := s.approvalDeps(w, r)
	if !ok {
		return
	}
	p, ok := s.humanApprover(w, r)
	if !ok {
		return
	}
	vars := mux.Vars(r)
	id, version, hash := vars["id"], vars["version"], vars["approval_hash"]
	existing, err := st.GetApproval(r.Context(), owner, LibraryKindScript, id, version, hash)
	if err != nil {
		s.logger.Error("Failed to read script approval", approvalLogFields(&ContentApproval{TenantID: owner, Kind: LibraryKindScript, ContentID: id, Version: version}, err)...)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to read approval", "INTERNAL_ERROR")
		return
	}
	if existing == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "Approval not found", "NOT_FOUND")
		return
	}
	if err := s.recordContentApprovalAudit(r.Context(), auditActionContentApprovalRevoke, owner, p, id, version, "", hash, nil); err != nil {
		s.writeAuditFailure(w, auditActionContentApprovalRevoke, err)
		return
	}
	if _, err := st.DeleteApproval(r.Context(), owner, LibraryKindScript, id, version, hash); err != nil {
		s.logger.Error("Failed to delete script approval", approvalLogFields(&ContentApproval{TenantID: owner, Kind: LibraryKindScript, ContentID: id, Version: version}, err)...)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to withdraw approval", "INTERNAL_ERROR")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleListScriptApprovals handles GET /api/v1/automation/approvals/scripts: the
// caller tenant's library, every version with its evaluator state.
func (s *Server) handleListScriptApprovals(w http.ResponseWriter, r *http.Request) {
	st, resolver, owner, ok := s.approvalDeps(w, r)
	if !ok {
		return
	}
	mode, err := st.GetMode(r.Context(), owner, LibraryKindScript)
	if err != nil {
		s.logger.Error("Failed to read library mode", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to read library mode", "INTERNAL_ERROR")
		return
	}
	entries, err := s.scriptApprovalEntries(r.Context(), st, resolver, owner)
	if err != nil {
		s.logger.Error("Failed to list script approvals", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list approvals", "INTERNAL_ERROR")
		return
	}
	s.writeSuccessResponse(w, ScriptApprovalListResponse{Mode: mode, Scripts: entries})
}

func (s *Server) scriptApprovalEntries(ctx context.Context, st *ContentApprovalStore, resolver script.TenantScriptResolver, owner string) ([]ScriptApprovalEntry, error) {
	metas, err := resolver.ListForTenant(owner, nil)
	if err != nil {
		return nil, fmt.Errorf("list library: %w", err)
	}
	out := []ScriptApprovalEntry{}
	for _, m := range metas {
		for _, version := range s.scriptVersionNames(resolver, owner, m) {
			e, ok, err := s.scriptApprovalEntry(ctx, st, resolver, owner, m.ID, version)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, e)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ScriptID != out[j].ScriptID {
			return out[i].ScriptID < out[j].ScriptID
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

// scriptApprovalEntry builds the list entry of one version, with whether its approval
// still counts (approvalCountsForRunNow). ok is false for a version that cannot be loaded, which
// the list leaves out.
func (s *Server) scriptApprovalEntry(ctx context.Context, st *ContentApprovalStore, resolver script.TenantScriptResolver, owner, id, version string) (ScriptApprovalEntry, bool, error) {
	vs, err := resolver.GetForTenant(owner, id, version)
	if err != nil || vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		return ScriptApprovalEntry{}, false, nil
	}
	state, a, approvalHash, err := st.evaluateScriptApproval(ctx, owner, vs)
	if err != nil {
		return ScriptApprovalEntry{}, false, err
	}
	e := ScriptApprovalEntry{
		ScriptID: id, Version: vs.Metadata.Version.String(), ContentHash: vs.Hash,
		ApprovalHash: approvalHash, State: state,
	}
	e.Approval = approvalInfoOf(a)
	if a != nil {
		counts, why := s.approvalCountsForRunNow(ctx, a)
		e.CountsForRunNow, e.RunNowReason = &counts, why
	}
	return e, true, nil
}

// Why an approval does not count for run now, as the approval list says it. Neither
// says which of the approver's records decided it.
const (
	runNowReasonLapsed    = "its approver's tap no longer counts"
	runNowReasonUndecided = "whether its approver's tap counts could not be decided"
)

// approvalCountsForRunNow is whether a still counts as a person's tap (approvalStands)
// and, when not, why. A failed read of the approver's records is shown as not counting,
// so the list never says it counts when that could not be decided, and stays readable.
func (s *Server) approvalCountsForRunNow(ctx context.Context, a *ContentApproval) (bool, string) {
	ok, err := s.approvalStands(ctx, a)
	if err != nil {
		s.logger.Warn("Could not decide whether a script approval counts", "error", logging.SanitizeLogValue(err.Error()))
		return false, runNowReasonUndecided
	}
	if !ok {
		return false, runNowReasonLapsed
	}
	return true, ""
}

// scriptVersionNames lists the versions of one library script, falling back to
// the listed (latest) version when the repository cannot enumerate versions.
func (s *Server) scriptVersionNames(resolver script.TenantScriptResolver, owner string, m *script.ScriptMetadata) []string {
	fallback := []string{""}
	if m.Version != nil {
		fallback = []string{m.Version.String()}
	}
	lib, ok := resolver.(scriptVersionLibrary)
	if !ok {
		return fallback
	}
	repo, err := lib.ForTenant(owner)
	if err != nil {
		return fallback
	}
	versions, err := repo.ListVersions(m.ID)
	if err != nil || len(versions) == 0 {
		return fallback
	}
	names := make([]string, 0, len(versions))
	for _, v := range versions {
		names = append(names, v.String())
	}
	return names
}

// handleListPendingScriptChanges handles GET /api/v1/automation/approvals/scripts/pending:
// the caller tenant's own pending changes, each with the diff of the previous
// approved content against the new content. It only reads. A record whose hash
// has been approved since is left out, so a record that failed to clear is never
// shown as pending.
func (s *Server) handleListPendingScriptChanges(w http.ResponseWriter, r *http.Request) {
	st, resolver, owner, ok := s.approvalDeps(w, r)
	if !ok {
		return
	}
	records, err := st.ListPending(r.Context(), owner)
	if err != nil {
		s.logger.Error("Failed to list pending content changes", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list pending changes", "INTERNAL_ERROR")
		return
	}
	out := make([]PendingScriptChange, 0, len(records))
	for _, rec := range records {
		approved, err := st.GetApproval(r.Context(), owner, LibraryKindScript, rec.ScriptID, rec.Version, rec.ApprovalHash)
		if err != nil {
			s.logger.Error("Failed to read script approval", approvalLogFields(&ContentApproval{TenantID: owner, Kind: LibraryKindScript, ContentID: rec.ScriptID, Version: rec.Version}, err)...)
			s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list pending changes", "INTERNAL_ERROR")
			return
		}
		if approved != nil {
			continue
		}
		change := PendingScriptChange{
			ScriptID: rec.ScriptID, Version: rec.Version, ContentHash: rec.ContentHash, ApprovalHash: rec.ApprovalHash,
			PreviousVersion: rec.PreviousVersion, PreviousApprovalHash: rec.PreviousApprovalHash,
			FirstSeen: rec.FirstSeen.UTC().Format(time.RFC3339),
		}
		change.Diff, change.DiffUnavailable = pendingChangeDiff(resolver, owner, rec)
		out = append(out, change)
	}
	s.writeSuccessResponse(w, PendingScriptChangeList{Changes: out})
}

// pendingChangeDiff returns the unified diff of the previous approved content
// against the new content of one pending change. Both versions are read from the
// owner's library and each must still hash to what the record names, so the diff
// is never of content that was not the approved or the pending one; otherwise it
// returns why there is no diff.
func pendingChangeDiff(resolver script.TenantScriptResolver, owner string, rec *PendingChange) (diff, unavailable string) {
	prev, err := resolver.GetForTenant(owner, rec.ScriptID, rec.PreviousVersion)
	if err != nil || !hasVersion(prev, rec.PreviousVersion) {
		return "", "the previously approved version is no longer in the library"
	}
	if script.ScriptApprovalHash(owner, prev) != rec.PreviousApprovalHash {
		return "", "the previous version no longer matches what was approved"
	}
	cur, err := resolver.GetForTenant(owner, rec.ScriptID, rec.Version)
	if err != nil || !hasVersion(cur, rec.Version) {
		return "", "the changed version is no longer in the library"
	}
	if script.ScriptApprovalHash(owner, cur) != rec.ApprovalHash {
		return "", "the changed version no longer matches the recorded change"
	}
	diff = unifiedDiff(noticeSafe(rec.ScriptID)+" "+noticeSafe(rec.PreviousVersion), noticeSafe(rec.ScriptID)+" "+noticeSafe(rec.Version),
		prev.Content, cur.Content)
	if diff == "" {
		return "", "the content is identical; the shell, timeout or parameters changed"
	}
	return diff, ""
}
