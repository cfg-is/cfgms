// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Shared workflows (ADR-036 Amendment 3 point 7, Epic #6490). A tenant makes one
// published version of a workflow it owns available to its descendants:
//
//	PUT    /api/v1/workflows/{id}/share   {"version":"<semver>"}
//	DELETE /api/v1/workflows/{id}/share
//
// Both act in the caller's own resolved tenant (workflowStoreForRequest), as
// PUT /api/v1/workflows/{id} does, and need workflow:share (a tap; no API key). Sharing
// needs the version to be stored in that tenant with a Publication that verifies there
// now; sharing again moves the pin. A descendant's request then resolves the name above
// its own scope tenant through the share record only, at the pinned version
// (handlers_workflows_target.go), and runs it in its own tenant after the Publication
// verifies again in the owner tenant (admitSharedRun). Nothing lets a descendant change
// the owner's versions or the record.

const (
	// workflowShareAuditAction and workflowUnshareAuditAction are recorded under the
	// owner tenant before the share record changes.
	workflowShareAuditAction   = "workflow.share"
	workflowUnshareAuditAction = "workflow.unshare"

	// maxWorkflowShareBody bounds the share request body.
	maxWorkflowShareBody = 4 << 10

	// errCodeSharedVersionNotVerified refuses a run of a shared version whose
	// Publication no longer verifies in the owner tenant, or whose content is not the
	// content that was shared.
	errCodeSharedVersionNotVerified = "SHARED_VERSION_NOT_VERIFIED"

	// errCodeWorkflowNotShareable refuses to share, or to run through a share, a version
	// that calls other workflows: the called workflow would resolve at the owner's latest
	// version, not at a pinned one.
	errCodeWorkflowNotShareable = "WORKFLOW_NOT_SHAREABLE"
	msgWorkflowNotShareable     = "a shared workflow must not call other workflows"

	// sharedRunNotVerifiedDetail is the one detail a denied run records, under the run
	// tenant, for every way the owner's version failed to verify.
	sharedRunNotVerifiedDetail = "shared_version_not_verified"
	// sharedRunCallsWorkflowsDetail is the detail of a run refused because the version
	// calls other workflows.
	sharedRunCallsWorkflowsDetail = "calls_other_workflows"
)

// callsOtherWorkflows reports whether vw references another workflow anywhere
// (workflow.ContainsWorkflowReference). A definition that cannot be inspected counts
// as calling one.
func callsOtherWorkflows(vw *workflow.VersionedWorkflow) bool {
	found, err := workflow.ContainsWorkflowReference(vw.Workflow)
	return err != nil || found
}

// registerShareRoutes registers PUT and DELETE /{id}/share on the workflow subrouter,
// each behind workflow:share through gate (RegisterWorkflowRoutes' permission gate).
func (h *WorkflowHandler) registerShareRoutes(router *mux.Router, gate func(resourceType, action string) func(http.Handler) http.Handler) {
	share := gate("workflow", "share")
	router.Handle("/{id}/share", share(http.HandlerFunc(h.handleShareWorkflow))).Methods(http.MethodPut)
	router.Handle("/{id}/share", share(http.HandlerFunc(h.handleUnshareWorkflow))).Methods(http.MethodDelete)
}

// SetWorkflowSharing wires shared workflows: ancestors returns a tenant's ancestors,
// nearest first, up to and including the root tenant; verify re-verifies the stored
// Publication of a version held by a tenant (Server.VerifyWorkflowPublication).
func (h *WorkflowHandler) SetWorkflowSharing(
	ancestors func(ctx context.Context, tenantID string) ([]string, error),
	verify func(ctx context.Context, tenantID string, vw *workflow.VersionedWorkflow) error,
) {
	h.ancestorsFn = ancestors
	h.verifyPublicationFn = verify
}

// shareStore is the share store over the handler's config store.
func (h *WorkflowHandler) shareStore() *workflow.WorkflowShareStore {
	return workflow.NewWorkflowShareStore(h.configStore, h.logger)
}

// sharedAncestors are the tenants that hold names for rs only through share records: the
// ancestors of a tenant-scoped caller's scope tenant. A root-scoped caller has none.
func (h *WorkflowHandler) sharedAncestors(ctx context.Context, rs workflowRunScope) ([]string, error) {
	if rs.caller == "" || h.ancestorsFn == nil {
		return nil, nil
	}
	return h.ancestorsFn(ctx, rs.caller)
}

// sharedDefinitionView is the definition a descendant sees of a version held through a
// share: the stored version without the owner-side records — the Publication (signer
// account, credential, client data, signature, nonce), the detached Signature, the
// changelog, the deprecation note and the owner's version tags. Whether the version is
// deprecated stays visible. The owner's own view is not affected.
func sharedDefinitionView(held workflow.InheritedWorkflow) *workflow.VersionedWorkflow {
	if held.Share == nil {
		return held.Workflow
	}
	view := *held.Workflow
	view.Publication = nil
	view.Signature = nil
	view.Changelog = nil
	view.DeprecationNote = ""
	view.VersionTags = nil
	return &view
}

// workflowShareView is a tenant's share of its own workflow, as its own list and get
// show it.
type workflowShareView struct {
	Version  string    `json:"version"`
	SharedBy string    `json:"shared_by"`
	SharedAt time.Time `json:"shared_at"`
}

// shareViewOf is the view of share, or nil.
func shareViewOf(share *workflow.WorkflowShare) *workflowShareView {
	if share == nil {
		return nil
	}
	return &workflowShareView{Version: share.Version, SharedBy: share.SharedBy, SharedAt: share.SharedAt}
}

// ownSharesForList returns the share records of rs's own tenant by name, for the list. It
// writes a 500 and returns false when they cannot be read.
func (h *WorkflowHandler) ownSharesForList(ctx context.Context, w http.ResponseWriter, rs workflowRunScope) (map[string]*workflow.WorkflowShare, bool) {
	shares, err := h.shareStore().List(ctx, rs.tenant)
	if err != nil {
		h.logger.Error("Failed to list workflow shares", "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to list workflows")
		return nil, false
	}
	byName := make(map[string]*workflow.WorkflowShare, len(shares))
	for _, share := range shares {
		byName[share.Name] = share
	}
	return byName, true
}

// ownShareOf returns, for a get that resolved found, the share record of rs's own tenant
// for the name when found is that tenant's own workflow.
func (h *WorkflowHandler) ownShareOf(ctx context.Context, rs workflowRunScope, found *workflow.InheritedWorkflow) map[string]*workflow.WorkflowShare {
	if found.Share != nil || found.OwnerTenant != rs.tenant {
		return nil
	}
	share, err := h.shareStore().Get(ctx, rs.tenant, found.Workflow.Name)
	if err != nil {
		if !errors.Is(err, workflow.ErrWorkflowShareNotFound) {
			h.logger.Warn("Failed to read workflow share", "error", logging.SanitizeLogValue(err.Error()))
		}
		return nil
	}
	return map[string]*workflow.WorkflowShare{share.Name: share}
}

// admitSharedRun checks a run of a version held through its owner's share before it
// starts: the version's Publication must verify in the owner tenant now, and its content
// hash must be the one that was shared. A refusal is a 409 SHARED_VERSION_NOT_VERIFIED,
// audited as a denied workflow.run under the run tenant, and nothing starts. A run of a
// version not held through a share passes.
func (h *WorkflowHandler) admitSharedRun(w http.ResponseWriter, r *http.Request, principal *Principal, run manualRun) bool {
	if run.share == nil {
		return true
	}
	if callsOtherWorkflows(run.vw) {
		h.refuseSharedRun(w, r, principal, run, errCodeWorkflowNotShareable, msgWorkflowNotShareable, sharedRunCallsWorkflowsDetail)
		return false
	}
	reason := ""
	switch {
	case h.verifyPublicationFn == nil:
		reason = "publication_verifier_unavailable"
	case run.vw.Publication == nil || run.vw.Publication.ContentHash != run.share.ContentHash:
		reason = "content_not_shared"
	default:
		if err := h.verifyPublicationFn(r.Context(), run.owner, run.vw); err != nil {
			h.logger.Warn("Shared workflow version did not verify in its owner tenant",
				"name", logging.SanitizeLogValue(run.vw.Name),
				"error", logging.SanitizeLogValue(err.Error()))
			reason = "publication_not_verified"
		}
	}
	if reason == "" {
		return true
	}
	// The denied event is filed under the run tenant, so it does not say why the owner's
	// version failed; the owner-side reason goes to the log only.
	h.logger.Warn("Run of a shared workflow version refused",
		"name", logging.SanitizeLogValue(run.vw.Name),
		"owner_tenant", logging.SanitizeLogValue(run.owner),
		"reason", reason)
	h.refuseSharedRun(w, r, principal, run, errCodeSharedVersionNotVerified,
		"the shared workflow version is no longer published by its owner tenant", sharedRunNotVerifiedDetail)
	return false
}

// refuseSharedRun answers a refused run of a shared version with 409 and code, and
// records a denied workflow.run under the run tenant with reason code and detail.
func (h *WorkflowHandler) refuseSharedRun(w http.ResponseWriter, r *http.Request, principal *Principal, run manualRun, code, message, detail string) {
	h.recordWorkflowAudit(r.Context(), workflowRunAuditAction, run.scope.tenant, principal, run.vw.Name, business.AuditResultDenied, map[string]interface{}{
		"workflow_name":    logging.SanitizeLogValue(run.vw.Name),
		"workflow_version": run.vw.SemanticVersion.String(),
		"owner_tenant":     run.owner,
		"shared":           true,
		"reason":           code,
		"detail":           detail,
	})
	h.sendJSON(w, http.StatusConflict, map[string]interface{}{"error": message, "code": code})
}

// WorkflowShareRequest is the body of PUT /api/v1/workflows/{id}/share.
type WorkflowShareRequest struct {
	Version string `json:"version"`
}

// decodeShareRequest reads the share body strictly: one JSON object with a version and no
// other field. It writes a 400 and returns false otherwise.
func (h *WorkflowHandler) decodeShareRequest(w http.ResponseWriter, r *http.Request) (workflow.SemanticVersion, bool) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWorkflowShareBody))
	dec.DisallowUnknownFields()
	var req WorkflowShareRequest
	if err := dec.Decode(&req); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		h.sendError(w, http.StatusBadRequest, "invalid JSON payload")
		return workflow.SemanticVersion{}, false
	}
	sv, err := workflow.ParseSemanticVersion(req.Version)
	if err != nil {
		h.sendError(w, http.StatusBadRequest, "a semantic version is required")
		return workflow.SemanticVersion{}, false
	}
	return *sv, true
}

// shareTarget is the request a share route acts on: the caller, the tenant it acts in
// and the workflow name.
type shareTarget struct {
	principal *Principal
	tenantID  string
	name      string
}

// loadShareTarget resolves the caller and its own tenant for a share route. It writes the
// response and returns false when the request is refused.
func (h *WorkflowHandler) loadShareTarget(w http.ResponseWriter, r *http.Request) (*shareTarget, bool) {
	if h.engine == nil || h.configStore == nil {
		h.sendError(w, http.StatusServiceUnavailable, "workflow engine not available")
		return nil, false
	}
	name := mux.Vars(r)["id"]
	if name == "" {
		h.sendError(w, http.StatusBadRequest, "workflow name is required")
		return nil, false
	}
	principal, ok := h.requireActingPrincipal(w, r)
	if !ok {
		return nil, false
	}
	store, ok := h.workflowStoreForRequest(w, r)
	if !ok {
		return nil, false
	}
	return &shareTarget{principal: principal, tenantID: store.TenantID(), name: name}, true
}

// handleShareWorkflow handles PUT /api/v1/workflows/{id}/share: it shares one published
// version of the caller's own workflow with the descendants of the caller's tenant, or
// moves the pin of an existing share. The version must be stored in the caller's tenant
// (404 WORKFLOW_VERSION_NOT_FOUND), carry a Publication (409
// WORKFLOW_VERSION_NOT_PUBLISHED) that verifies there now (409
// WORKFLOW_PUBLICATION_NOT_VERIFIED). workflow.share is recorded before the record is
// written, and the share is refused when it cannot be recorded.
func (h *WorkflowHandler) handleShareWorkflow(w http.ResponseWriter, r *http.Request) {
	target, ok := h.loadShareTarget(w, r)
	if !ok {
		return
	}
	sv, ok := h.decodeShareRequest(w, r)
	if !ok {
		return
	}
	if h.verifyPublicationFn == nil {
		h.logger.Error("Workflow share refused: publication verification is not wired")
		h.sendError(w, http.StatusServiceUnavailable, "workflow sharing not available")
		return
	}
	if !h.shareAvailableIn(w, r, target.tenantID) {
		h.auditShareOutcome(r, target, sv, business.AuditResultDenied, "share_refused")
		return
	}
	vw, ok := h.publishedVersionToShare(r.Context(), w, target, sv)
	if !ok {
		h.auditShareOutcome(r, target, sv, business.AuditResultDenied, "share_refused")
		return
	}
	share := &workflow.WorkflowShare{
		OwnerTenant: target.tenantID, Name: target.name, Version: sv.String(),
		ContentHash: vw.Publication.ContentHash, SharedBy: target.principal.ID, SharedAt: time.Now().UTC(),
	}
	details := map[string]interface{}{"version": share.Version, "content_hash": share.ContentHash}
	if previous, err := h.shareStore().Get(r.Context(), target.tenantID, target.name); err == nil {
		details["previous_version"] = previous.Version
	}
	if !h.recordShareAudit(w, r, workflowShareAuditAction, target, details) {
		return
	}
	if err := h.shareStore().Put(r.Context(), share); err != nil {
		h.auditShareOutcome(r, target, sv, business.AuditResultFailure, "store_failed")
		h.logger.Error("Failed to store workflow share", "name", logging.SanitizeLogValue(target.name), "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to share workflow")
		return
	}
	h.sendJSON(w, http.StatusOK, share)
}

// auditShareOutcome records a workflow.share that did not take effect (refused, or the
// record could not be stored after the success event) under the owner tenant.
func (h *WorkflowHandler) auditShareOutcome(r *http.Request, target *shareTarget, sv workflow.SemanticVersion, result business.AuditResult, reason string) {
	h.recordWorkflowAudit(r.Context(), workflowShareAuditAction, target.tenantID, target.principal, target.name, result, map[string]interface{}{
		"workflow_name": logging.SanitizeLogValue(target.name),
		"version":       sv.String(),
		"reason":        reason,
	})
}

// shareAvailableIn refuses a share in the root tenant with 409 WORKFLOW_SHARE_UNAVAILABLE:
// the root tenant is not a sharing ancestor (Server.workflowAncestors), so its share
// would reach no one. When the root tenant cannot be resolved the share is refused with
// 503. It writes the response and returns false when refused.
func (h *WorkflowHandler) shareAvailableIn(w http.ResponseWriter, r *http.Request, tenantID string) bool {
	root := ""
	if h.rootTenantFn != nil {
		root = h.rootTenantFn(r.Context())
	}
	switch root {
	case "":
		h.logger.Error("Workflow share refused: the root tenant could not be resolved")
		h.sendError(w, http.StatusServiceUnavailable, "workflow sharing not available")
		return false
	case tenantID:
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{
			"error": "the root tenant cannot share workflows with other tenants",
			"code":  "WORKFLOW_SHARE_UNAVAILABLE",
		})
		return false
	}
	return true
}

// publishedVersionToShare loads version sv of the target workflow from the caller's own
// tenant and checks that its Publication verifies there now. It writes the refusal and
// returns false otherwise.
func (h *WorkflowHandler) publishedVersionToShare(ctx context.Context, w http.ResponseWriter, target *shareTarget, sv workflow.SemanticVersion) (*workflow.VersionedWorkflow, bool) {
	vw, err := workflow.NewWorkflowStore(h.configStore, target.tenantID).GetWorkflow(ctx, target.name, sv)
	if err != nil || vw == nil {
		h.sendJSON(w, http.StatusNotFound, map[string]interface{}{
			"error": fmt.Sprintf("workflow %q has no version %s", target.name, sv.String()),
			"code":  "WORKFLOW_VERSION_NOT_FOUND",
		})
		return nil, false
	}
	if vw.Publication == nil {
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{
			"error": "only a published version can be shared; publish it first",
			"code":  "WORKFLOW_VERSION_NOT_PUBLISHED",
		})
		return nil, false
	}
	if err := h.verifyPublicationFn(ctx, target.tenantID, vw); err != nil {
		h.logger.Warn("Workflow share refused: the publication does not verify",
			"name", logging.SanitizeLogValue(target.name),
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{
			"error": "the version's publication no longer verifies; publish it again",
			"code":  "WORKFLOW_PUBLICATION_NOT_VERIFIED",
		})
		return nil, false
	}
	if callsOtherWorkflows(vw) {
		h.sendJSON(w, http.StatusConflict, map[string]interface{}{"error": msgWorkflowNotShareable, "code": errCodeWorkflowNotShareable})
		return nil, false
	}
	return vw, true
}

// handleUnshareWorkflow handles DELETE /api/v1/workflows/{id}/share: it removes the share
// record of the caller's own workflow, so no descendant can start it any more. A run
// already started continues. A name the caller's tenant does not share is a 404.
// workflow.unshare is recorded before the record is removed, and the removal is refused
// when it cannot be recorded.
func (h *WorkflowHandler) handleUnshareWorkflow(w http.ResponseWriter, r *http.Request) {
	target, ok := h.loadShareTarget(w, r)
	if !ok {
		return
	}
	notShared := func() {
		h.sendError(w, http.StatusNotFound, fmt.Sprintf("workflow %q is not shared", target.name))
	}
	share, err := h.shareStore().Get(r.Context(), target.tenantID, target.name)
	if errors.Is(err, workflow.ErrWorkflowShareNotFound) {
		notShared()
		return
	}
	if err != nil {
		h.logger.Error("Failed to read workflow share", "name", logging.SanitizeLogValue(target.name), "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to unshare workflow")
		return
	}
	if !h.recordShareAudit(w, r, workflowUnshareAuditAction, target, map[string]interface{}{"version": share.Version}) {
		return
	}
	if err := h.shareStore().Delete(r.Context(), target.tenantID, target.name); err != nil {
		if errors.Is(err, workflow.ErrWorkflowShareNotFound) {
			notShared()
			return
		}
		h.logger.Error("Failed to delete workflow share", "name", logging.SanitizeLogValue(target.name), "error", logging.SanitizeLogValue(err.Error()))
		h.sendError(w, http.StatusInternalServerError, "failed to unshare workflow")
		return
	}
	h.sendJSON(w, http.StatusOK, map[string]interface{}{"unshared": target.name, "version": share.Version})
}

// recordShareAudit records a share or unshare under the owner tenant, naming the actor,
// the workflow and the version. It writes a 500 and returns false when the event cannot
// be recorded: the share record must not change without it.
func (h *WorkflowHandler) recordShareAudit(w http.ResponseWriter, r *http.Request, action string, target *shareTarget, details map[string]interface{}) bool {
	err := errors.New("audit manager unavailable")
	if h.auditManager != nil {
		safeName := logging.SanitizeLogValue(target.name)
		details["workflow_name"] = safeName
		b := audit.NewEventBuilder().
			Tenant(target.tenantID).
			Type(business.AuditEventConfiguration).
			Action(action).
			User(target.principal.ID, principalAuditUserType(target.principal)).
			Resource("workflow", safeName, safeName).
			Result(business.AuditResultSuccess).
			Severity(business.AuditSeverityHigh).
			Details(details)
		auditCtx, cancel := detachedAuditContext(r.Context())
		defer cancel()
		err = h.auditManager.RecordEvent(auditCtx, b)
	}
	if err != nil {
		h.logger.Error("Workflow share refused: the audit event could not be recorded",
			"error", logging.SanitizeLogValue(err.Error()))
		h.sendJSON(w, http.StatusInternalServerError, map[string]interface{}{
			"error": "failed to audit the change; nothing was changed",
			"code":  "AUDIT_ERROR",
		})
		return false
	}
	return true
}

// workflowAncestors returns the ancestors of tenantID that can share with it, nearest
// first: tenant.LibraryChain from the tenant up to the top of its path, without the tenant
// itself and without the root tenant. The root tenant is not a sharing ancestor: whether
// root-level content is offered to MSPs is not decided, so nothing crosses the root/MSP
// seam this way. An unknown tenant has none, and so has a tenant whose path holds an ID
// the inherited lookup refuses (a realm-qualified ID): it takes no part in inherited
// resolution, and so none in sharing.
func (s *Server) workflowAncestors(ctx context.Context, tenantID string) ([]string, error) {
	if s.tenantManager == nil {
		return nil, errors.New("tenant manager is not wired")
	}
	path, err := s.tenantManager.GetTenantPath(ctx, tenantID)
	if errors.Is(err, business.ErrTenantDoesNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("tenant path lookup failed: %w", err)
	}
	if len(path) == 0 {
		return nil, errors.New("tenant path is empty")
	}
	chain, err := tenant.LibraryChain(ctx, s.tenantManager, tenantID, path[0])
	if errors.Is(err, tenant.ErrInvalidLibraryTenantID) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("tenant chain lookup failed: %w", err)
	}
	if len(chain) < 2 {
		return nil, nil
	}
	return chain[1 : len(chain)-1], nil
}
