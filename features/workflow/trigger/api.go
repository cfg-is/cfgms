// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
)

// APIHandler provides REST API endpoints for trigger management
type APIHandler struct {
	logger         *logging.ModuleLogger
	triggerManager TriggerManager
	// pinnedVersion says what the list and get answer about the pinned version of each
	// enabled trigger (SetPinnedVersion); nil answers nothing.
	pinnedVersion PinnedVersionFunc
	// namesWorkflows is the rule for the called workflow names in every trigger
	// answer (SetNamesWorkflows).
	namesWorkflows NamesWorkflowsFunc
}

// PinnedVersion is what the list and get say about a trigger's pinned version.
type PinnedVersion struct {
	// Publication says why the version does not verify and which called workflows to
	// publish first; nil when there is nothing to say.
	Publication *workflow.PublicationState
	// NotFound says, as a clause for Trigger.StatusReason, why a fire finds no version to
	// run (version_not_found) and what to do about it. Empty for a version a fire finds, and
	// for one that could not be read, which says nothing about the version.
	NotFound string
}

// PinnedVersionFunc returns a function, for one answer, that looks at the pinned version
// of a trigger that has one.
type PinnedVersionFunc func(ctx context.Context) func(*Trigger) PinnedVersion

// SetPinnedVersion wires what the trigger list and get say about the pinned version of
// each enabled trigger (listedTriggers).
func (api *APIHandler) SetPinnedVersion(fn PinnedVersionFunc) { api.pinnedVersion = fn }

// listedTrigger is one trigger of the list or get answer: the trigger and, for an
// enabled trigger with a pinned version, that version's publication state.
type listedTrigger struct {
	*Trigger
	PinnedPublication *workflow.PublicationState `json:"pinned_publication,omitempty"`
}

// listedTriggers is triggers as the list and get answer r (answeredTrigger): each
// enabled (active) trigger whose pinned version is not found is marked cannot_run, and else
// carries that version's publication state when api.pinnedVersion says one, because such a
// trigger fails with nobody watching.
func (api *APIHandler) listedTriggers(r *http.Request, triggers []*Trigger) []listedTrigger {
	var pinnedOf func(*Trigger) PinnedVersion
	if api.pinnedVersion != nil {
		pinnedOf = api.pinnedVersion(r.Context())
	}
	named := api.namesFor(r)
	out := make([]listedTrigger, 0, len(triggers))
	for _, t := range triggers {
		item := listedTrigger{Trigger: answeredTrigger(t, named)}
		if pinnedOf != nil && t.Status == TriggerStatusActive && t.WorkflowVersion != "" {
			pinned := pinnedOf(t)
			item.PinnedPublication = visibleState(named, t.TenantID, pinned.Publication)
			if pinned.NotFound != "" {
				markVersionNotFound(item.Trigger, pinned.NotFound)
			}
		}
		out = append(out, item)
	}
	return out
}

// matchesAttention reports whether t, as answered, matches the attention filter value want
// (cannot_run or any). any matches a trigger with a marker or with a PinnedPublication that
// does not verify, whatever its reason: cfg and the web's trigger table show both beside each
// other, so the filter lists each trigger for which they show either.
func (t listedTrigger) matchesAttention(want string) bool {
	if want == AttentionAny {
		return len(t.Attention) > 0 || t.PinnedPublication != nil && !t.PinnedPublication.Verifies
	}
	return slices.Contains(t.Attention, want)
}

// listMatching is the list answer r for filter. What the answer says about a pinned version
// (the cannot_run marker of one that is not found, and the publication state) is known only
// once the answer is made (listedTriggers), so a filter that this can match is applied to
// the answer, and the page is cut after it.
func (api *APIHandler) listMatching(r *http.Request, filter *TriggerFilter) ([]listedTrigger, error) {
	if api.pinnedVersion == nil || filter.Attention != AttentionCannotRun && filter.Attention != AttentionAny {
		triggers, err := api.triggerManager.ListTriggers(r.Context(), filter)
		if err != nil {
			return nil, err
		}
		return api.listedTriggers(r, triggers), nil
	}
	all := *filter
	all.Attention, all.Offset, all.Limit = "", 0, 0
	triggers, err := api.triggerManager.ListTriggers(r.Context(), &all)
	if err != nil {
		return nil, err
	}
	matching := slices.DeleteFunc(api.listedTriggers(r, triggers), func(t listedTrigger) bool {
		return !t.matchesAttention(filter.Attention)
	})
	return paginate(matching, filter), nil
}

// NewAPIHandler creates a new API handler for triggers
func NewAPIHandler(triggerManager TriggerManager) *APIHandler {
	logger := logging.ForModule("workflow.trigger.api").WithField("component", "rest_api")

	return &APIHandler{
		logger:         logger,
		triggerManager: triggerManager,
	}
}

// Gate actions RegisterGatedRoutes passes to its wrap function. Creating and
// updating a trigger are separate from the rest of the management routes so a
// caller can hold one without the other (ADR-036 Amendment 3).
const (
	ActionManage = "manage"
	ActionCreate = "create"
	ActionUpdate = "update"
)

// RegisterGatedRoutes registers all eleven trigger API routes on router, which must be a
// subrouter already scoped to the /triggers prefix (api.PathPrefix("/triggers").Subrouter()),
// so all paths here are relative. Every handler passes through wrap with the action that
// route needs: ActionCreate for POST
// "", ActionUpdate for PUT /{id} and POST /{id}/claim, and ActionManage for the
// other eight. The
// caller decides what each action means, so this package names no permission.
func (api *APIHandler) RegisterGatedRoutes(router *mux.Router, wrap func(action string, h http.Handler) http.Handler) {
	handle := func(path, action string, fn http.HandlerFunc, method string) {
		router.Handle(path, wrap(action, fn)).Methods(method)
	}
	// Health check (must be before {id} routes to avoid conflicts)
	handle("/health", ActionManage, api.handleHealthCheck, "GET")

	// Trigger management endpoints
	handle("", ActionCreate, api.handleCreateTrigger, "POST")
	handle("", ActionManage, api.handleListTriggers, "GET")
	handle("/{id}", ActionManage, api.handleGetTrigger, "GET")
	handle("/{id}", ActionUpdate, api.handleUpdateTrigger, "PUT")
	handle("/{id}", ActionManage, api.handleDeleteTrigger, "DELETE")

	// Trigger control endpoints
	handle("/{id}/enable", ActionManage, api.handleEnableTrigger, "POST")
	handle("/{id}/disable", ActionManage, api.handleDisableTrigger, "POST")
	handle("/{id}/execute", ActionManage, api.handleExecuteTrigger, "POST")
	// Claim takes over a trigger (ADR-036 Amendment 3): the update action.
	handle("/{id}/claim", ActionUpdate, api.handleClaimTrigger, "POST")

	// Trigger execution history
	handle("/{id}/executions", ActionManage, api.handleGetTriggerExecutions, "GET")
}

// handleCreateTrigger creates a new trigger
func (api *APIHandler) handleCreateTrigger(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := extractTenantFromContext(ctx)
	logger := api.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	logger.InfoCtx(ctx, "Creating trigger via API")

	var trigger Trigger
	if !api.decodeTriggerBody(w, r.Body, &trigger, false) {
		return
	}
	// A taken id (ErrTriggerExists, also another tenant's) is answered with a generic
	// 500 and no details. A create that names an id can still tell from 500 against 201
	// whether that id is taken; it learns nothing else, and generated ids are random.

	if err := api.triggerManager.CreateTrigger(ctx, &trigger); err != nil {
		if api.sendSetupError(w, err) {
			logger.WarnCtx(ctx, "Trigger create refused", "error", logging.SanitizeLogValue(err.Error()))
			return
		}
		logger.ErrorCtx(ctx, "Failed to create trigger", "error", logging.SanitizeLogValue(err.Error()))
		api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to create trigger", nil)
		return
	}

	api.sendJSONResponse(w, http.StatusCreated, answeredTrigger(&trigger, api.namesFor(r)))
	logger.InfoCtx(ctx, "Trigger created successfully via API",
		"trigger_id", logging.SanitizeLogValue(trigger.ID))
}

// handleListTriggers lists triggers with optional filtering
func (api *APIHandler) handleListTriggers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := extractTenantFromContext(ctx)
	logger := api.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	// Parse query parameters for filtering
	filter, err := api.parseFilterFromQuery(r)
	if err != nil {
		api.sendErrorResponse(w, http.StatusBadRequest, "Invalid query parameters", err)
		return
	}

	listed, err := api.listMatching(r, filter)
	if err != nil {
		logger.ErrorCtx(ctx, "Failed to list triggers", "error", logging.SanitizeLogValue(err.Error()))
		api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to list triggers", nil)
		return
	}

	response := map[string]interface{}{
		"triggers": listed,
		"count":    len(listed),
	}

	if filter != nil {
		response["filter"] = filter
	}

	api.sendJSONResponse(w, http.StatusOK, response)
}

// handleGetTrigger retrieves a specific trigger
func (api *APIHandler) handleGetTrigger(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := extractTenantFromContext(ctx)
	logger := api.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	vars := mux.Vars(r)
	triggerID := vars["id"]

	if triggerID == "" {
		api.sendErrorResponse(w, http.StatusBadRequest, "Trigger ID is required", nil)
		return
	}

	trigger, err := api.triggerManager.GetTrigger(ctx, triggerID)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			api.sendErrorResponse(w, http.StatusNotFound, "Trigger not found", nil)
		} else {
			logger.ErrorCtx(ctx, "Failed to get trigger", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
			api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to get trigger", nil)
		}
		return
	}

	api.sendJSONResponse(w, http.StatusOK, api.listedTriggers(r, []*Trigger{trigger})[0])
}

// handleUpdateTrigger updates an existing trigger
func (api *APIHandler) handleUpdateTrigger(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := extractTenantFromContext(ctx)
	logger := api.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	vars := mux.Vars(r)
	triggerID := vars["id"]

	if triggerID == "" {
		api.sendErrorResponse(w, http.StatusBadRequest, "Trigger ID is required", nil)
		return
	}

	var trigger Trigger
	if !api.decodeTriggerBody(w, r.Body, &trigger, false) {
		return
	}

	// Ensure ID matches URL parameter
	trigger.ID = triggerID

	if err := api.triggerManager.UpdateTrigger(ctx, &trigger); err != nil {
		if api.sendSetupError(w, err) {
			logger.WarnCtx(ctx, "Trigger update refused", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
			return
		}
		if strings.Contains(err.Error(), "not found") {
			api.sendErrorResponse(w, http.StatusNotFound, "Trigger not found", nil)
		} else {
			logger.ErrorCtx(ctx, "Failed to update trigger", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
			api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to update trigger", nil)
		}
		return
	}

	api.sendJSONResponse(w, http.StatusOK, answeredTrigger(&trigger, api.namesFor(r)))
	logger.InfoCtx(ctx, "Trigger updated successfully via API",
		"trigger_id", logging.SanitizeLogValue(triggerID))
}

// claimBodyMaxBytes caps a claim body (scope of up to workflow.MaxRunFanoutTargets ids).
const claimBodyMaxBytes = 64 << 10

// handleClaimTrigger makes the caller the owner of a trigger, with an optional body
// {scope, authority, workflow_version} replacing the stored fields.
func (api *APIHandler) handleClaimTrigger(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	logger := api.logger.WithTenant(logging.SanitizeLogValue(extractTenantFromContext(ctx)))
	triggerID := mux.Vars(r)["id"]
	if triggerID == "" {
		api.sendErrorResponse(w, http.StatusBadRequest, "Trigger ID is required", nil)
		return
	}
	claimer, ok := api.triggerManager.(TriggerClaimer)
	if !ok {
		api.sendErrorResponse(w, http.StatusNotImplemented, "Claim is not supported", nil)
		return
	}
	var req ClaimRequest
	if r.Body != nil && !api.decodeTriggerBody(w, http.MaxBytesReader(w, r.Body, claimBodyMaxBytes), &req, true) {
		return
	}
	claimed, err := claimer.ClaimTrigger(ctx, triggerID, &req)
	if err != nil {
		if api.sendSetupError(w, err) {
			logger.WarnCtx(ctx, "Trigger claim refused", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
			return
		}
		if strings.Contains(err.Error(), "not found") {
			api.sendErrorResponse(w, http.StatusNotFound, "Trigger not found", nil)
			return
		}
		logger.ErrorCtx(ctx, "Failed to claim trigger", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
		api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to claim trigger", nil)
		return
	}
	api.sendJSONResponse(w, http.StatusOK, answeredTrigger(claimed, api.namesFor(r)))
}

// removedTriggerFields are request fields a release removed, with the message a body
// that still sends one is refused with: refused rather than ignored, so a client is never
// misled into believing the field was applied.
var removedTriggerFields = map[string]string{
	"setup_grant": "setup_grant was removed: a trigger decides who may start which workflow version where, " +
		"and what a run may do comes from that version's permission list",
}

// CodeRemovedField is the error code of a request body that sends a removed field.
const CodeRemovedField = "removed_field"

// decodeTriggerBody decodes the JSON object of a create, update or claim body into v and
// reports whether it may go on. A malformed body is a 400 Invalid JSON payload, as is an
// unknown field when strict; an empty body is accepted only when strict (a claim's body
// is optional). A body naming a removedTriggerFields field is a 400 with
// CodeRemovedField and that field's message.
func (api *APIHandler) decodeTriggerBody(w http.ResponseWriter, body io.Reader, v interface{}, strict bool) bool {
	var raw json.RawMessage
	err := json.NewDecoder(body).Decode(&raw)
	if strict && errors.Is(err, io.EOF) {
		return true
	}
	var fields map[string]json.RawMessage
	if err == nil {
		err = json.Unmarshal(raw, &fields)
	}
	if err != nil {
		api.sendErrorResponse(w, http.StatusBadRequest, "Invalid JSON payload", nil)
		return false
	}
	for name, message := range removedTriggerFields {
		if _, sent := fields[name]; sent {
			api.sendCodedErrorResponse(w, http.StatusBadRequest, message, CodeRemovedField)
			return false
		}
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(v); err != nil {
		api.sendErrorResponse(w, http.StatusBadRequest, "Invalid JSON payload", nil)
		return false
	}
	return true
}

// sendSetupError answers a refused set-up (setup.go) and reports whether err was one.
// Only the set-up sentinels are mapped; every other error keeps its existing status.
func (api *APIHandler) sendSetupError(w http.ResponseWriter, err error) bool {
	var status int
	switch {
	case errors.Is(err, ErrSetupInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, ErrSetupForbidden):
		status = http.StatusForbidden
	case errors.Is(err, ErrScopeTenantUnavailable), errors.Is(err, ErrGrantUnavailable):
		status = http.StatusNotFound
	case errors.Is(err, ErrNotTriggerOwner), errors.Is(err, ErrTriggerRevoked), errors.Is(err, ErrTriggerChanged):
		status = http.StatusConflict
	case errors.Is(err, ErrSetupAuditUnavailable), errors.Is(err, ErrSetupCheckUnavailable):
		status = http.StatusServiceUnavailable
	default:
		return false
	}
	message := err.Error()
	code := setupReason(err)
	var se *SetupError
	var publication *workflow.PublicationState
	if errors.As(err, &se) {
		message, publication = se.Message, se.Publication
	}
	api.sendRefusal(w, status, message, code, publication)
	return true
}

// handleDeleteTrigger deletes a trigger
func (api *APIHandler) handleDeleteTrigger(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := extractTenantFromContext(ctx)
	logger := api.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	vars := mux.Vars(r)
	triggerID := vars["id"]

	if triggerID == "" {
		api.sendErrorResponse(w, http.StatusBadRequest, "Trigger ID is required", nil)
		return
	}

	if err := api.triggerManager.DeleteTrigger(ctx, triggerID); err != nil {
		if strings.Contains(err.Error(), "not found") {
			api.sendErrorResponse(w, http.StatusNotFound, "Trigger not found", nil)
		} else {
			logger.ErrorCtx(ctx, "Failed to delete trigger", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
			api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to delete trigger", nil)
		}
		return
	}

	w.WriteHeader(http.StatusNoContent)
	logger.InfoCtx(ctx, "Trigger deleted successfully via API",
		"trigger_id", logging.SanitizeLogValue(triggerID))
}

// handleEnableTrigger enables a trigger
func (api *APIHandler) handleEnableTrigger(w http.ResponseWriter, r *http.Request) {
	api.handleSetTriggerStatus(w, r, api.triggerManager.EnableTrigger, TriggerStatusActive, "enable", "enabled")
}

// handleDisableTrigger disables a trigger
func (api *APIHandler) handleDisableTrigger(w http.ResponseWriter, r *http.Request) {
	api.handleSetTriggerStatus(w, r, api.triggerManager.DisableTrigger, TriggerStatusInactive, "disable", "disabled")
}

// handleSetTriggerStatus serves an enable or a disable: set changes the trigger's status
// to status; verb and done name the action in messages. A refused change (a revoked
// trigger's enable, a write that kept losing its compare) is answered by sendSetupError.
func (api *APIHandler) handleSetTriggerStatus(w http.ResponseWriter, r *http.Request,
	set func(context.Context, string) error, status TriggerStatus, verb, done string) {
	ctx := r.Context()
	logger := api.logger.WithTenant(logging.SanitizeLogValue(extractTenantFromContext(ctx)))
	triggerID := mux.Vars(r)["id"]
	if triggerID == "" {
		api.sendErrorResponse(w, http.StatusBadRequest, "Trigger ID is required", nil)
		return
	}
	if err := set(ctx, triggerID); err != nil {
		if api.sendSetupError(w, err) {
			return
		}
		if strings.Contains(err.Error(), "not found") {
			api.sendErrorResponse(w, http.StatusNotFound, "Trigger not found", nil)
		} else {
			logger.ErrorCtx(ctx, "Failed to "+verb+" trigger", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
			api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to "+verb+" trigger", nil)
		}
		return
	}
	api.sendJSONResponse(w, http.StatusOK, map[string]string{
		"message":    "Trigger " + done + " successfully",
		"trigger_id": triggerID,
		"status":     string(status),
	})
	logger.InfoCtx(ctx, "Trigger "+done+" successfully via API", "trigger_id", logging.SanitizeLogValue(triggerID))
}

// handleExecuteTrigger manually executes a trigger
func (api *APIHandler) handleExecuteTrigger(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := extractTenantFromContext(ctx)
	logger := api.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	vars := mux.Vars(r)
	triggerID := vars["id"]

	if triggerID == "" {
		api.sendErrorResponse(w, http.StatusBadRequest, "Trigger ID is required", nil)
		return
	}

	// Parse optional execution data; an empty body is a run with no input
	var executionData map[string]interface{}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&executionData); err != nil && !errors.Is(err, io.EOF) {
			// Log it but continue with empty data. The decoder's error can quote a number of
			// the body, which is an input of the run.
			logger.WarnCtx(ctx, "Failed to decode execution data", "reason", "the body is no JSON object")
		}
	}
	// A person's run signature belongs only to that person's own run now of a
	// library script (POST /workflows/script-run-<id>/execute); a trigger's run is
	// never one, so a run now that sends one is refused, not run without it.
	if _, signed := executionData["run_signature"]; signed {
		api.sendCodedErrorResponse(w, http.StatusForbidden,
			"a trigger's run never carries a run signature", "RUN_SIGNATURE_NOT_ALLOWED")
		return
	}

	execution, err := api.triggerManager.ExecuteTrigger(ctx, triggerID, executionData)
	if err != nil {
		api.sendExecuteTriggerError(w, r, logger, triggerID, err)
		return
	}

	api.sendJSONResponse(w, http.StatusOK, answeredExecution(execution, api.namesFor(r)(tenantID)))

	logger.InfoCtx(ctx, "Trigger executed successfully via API",
		"trigger_id", logging.SanitizeLogValue(triggerID),
		"execution_id", logging.SanitizeLogValue(execution.ID))
}

// sendExecuteTriggerError answers a run now that ExecuteTrigger refused or failed: a
// set-up error, a fire refusal (with the publication state the caller may read), a
// trigger that is not found, or a failure.
func (api *APIHandler) sendExecuteTriggerError(w http.ResponseWriter, r *http.Request, logger *logging.ModuleLogger, triggerID string, err error) {
	ctx := r.Context()
	if api.sendSetupError(w, err) {
		return
	}
	var refused *FireRefusedError
	if errors.As(err, &refused) && refused.Reason != "" {
		logger.WarnCtx(ctx, "Trigger run-now refused", "reason", logging.SanitizeLogValue(refused.Reason))
		publication := visibleState(api.namesFor(r), refused.Tenant, refused.Publication)
		api.sendRefusal(w, http.StatusConflict, "The trigger may not start a run now", refused.Reason, publication)
		return
	}
	if strings.Contains(err.Error(), "not found") {
		api.sendErrorResponse(w, http.StatusNotFound, "Trigger not found", nil)
		return
	}
	logger.ErrorCtx(ctx, "Failed to execute trigger", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
	api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to execute trigger", nil)
}

// handleGetTriggerExecutions retrieves execution history for a trigger
func (api *APIHandler) handleGetTriggerExecutions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := extractTenantFromContext(ctx)
	logger := api.logger.WithTenant(logging.SanitizeLogValue(tenantID))

	vars := mux.Vars(r)
	triggerID := vars["id"]

	if triggerID == "" {
		api.sendErrorResponse(w, http.StatusBadRequest, "Trigger ID is required", nil)
		return
	}

	// Parse limit parameter
	limit := 50 // Default limit
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		parsedLimit, err := strconv.Atoi(limitStr)
		if err != nil {
			api.sendErrorResponse(w, http.StatusBadRequest, "Invalid limit parameter", err)
			return
		}
		if parsedLimit <= 0 {
			api.sendErrorResponse(w, http.StatusBadRequest, "Invalid limit parameter: must be greater than 0", nil)
			return
		}
		limit = parsedLimit
	}

	executions, err := api.triggerManager.GetTriggerExecutions(ctx, triggerID, limit)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			api.sendErrorResponse(w, http.StatusNotFound, "Trigger not found", nil)
		} else {
			logger.ErrorCtx(ctx, "Failed to get trigger executions", "trigger_id", logging.SanitizeLogValue(triggerID), "error", logging.SanitizeLogValue(err.Error()))
			api.sendErrorResponse(w, http.StatusInternalServerError, "Failed to get trigger executions", nil)
		}
		return
	}

	response := map[string]interface{}{
		"trigger_id": triggerID,
		"executions": executions,
		"count":      len(executions),
		"limit":      limit,
	}

	api.sendJSONResponse(w, http.StatusOK, response)
}

// handleHealthCheck returns the health status of the trigger system
func (api *APIHandler) handleHealthCheck(w http.ResponseWriter, r *http.Request) {
	status := map[string]interface{}{
		"status":    "healthy",
		"timestamp": time.Now().Format(time.RFC3339),
		"service":   "workflow-trigger-api",
	}

	api.sendJSONResponse(w, http.StatusOK, status)
}

// Helper methods

// parseFilterFromQuery parses query parameters into a TriggerFilter
func (api *APIHandler) parseFilterFromQuery(r *http.Request) (*TriggerFilter, error) {
	query := r.URL.Query()

	filter := &TriggerFilter{}

	// Parse type filter
	if typeStr := query.Get("type"); typeStr != "" {
		filter.Type = TriggerType(typeStr)
	}

	// Parse status filter
	if statusStr := query.Get("status"); statusStr != "" {
		filter.Status = TriggerStatus(statusStr)
	}

	// Parse tenant_id filter
	if tenantID := query.Get("tenant_id"); tenantID != "" {
		filter.TenantID = tenantID
	}

	// Parse attention filter (ADR-036 Amendment 3)
	attention := query.Get("attention")
	if attention != "" && !ValidAttentionFilter(attention) {
		return nil, fmt.Errorf("invalid attention parameter: must be owner_unknown, not_pinned, stopped, schedule_off, cannot_run or any")
	}
	filter.Attention = attention

	// Parse tags filter
	if tagsStr := query.Get("tags"); tagsStr != "" {
		filter.Tags = strings.Split(tagsStr, ",")
	}

	// Parse created_after and created_before filters (an unparsable value is ignored)
	filter.CreatedAfter = parseRFC3339Param(query.Get("created_after"))
	filter.CreatedBefore = parseRFC3339Param(query.Get("created_before"))

	// Parse limit
	if limitStr := query.Get("limit"); limitStr != "" {
		limit, err := strconv.Atoi(limitStr)
		if err != nil {
			return nil, fmt.Errorf("invalid limit parameter: must be a positive integer")
		}
		if limit <= 0 {
			return nil, fmt.Errorf("invalid limit parameter: must be greater than 0")
		}
		filter.Limit = limit
	}

	// Parse offset
	if offsetStr := query.Get("offset"); offsetStr != "" {
		offset, err := strconv.Atoi(offsetStr)
		if err != nil {
			return nil, fmt.Errorf("invalid offset parameter: must be a non-negative integer")
		}
		if offset < 0 {
			return nil, fmt.Errorf("invalid offset parameter: must be greater than or equal to 0")
		}
		filter.Offset = offset
	}

	return filter, nil
}

// sendJSONResponse sends a JSON response
func (api *APIHandler) sendJSONResponse(w http.ResponseWriter, statusCode int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)

	if err := json.NewEncoder(w).Encode(data); err != nil {
		api.logger.Error("Failed to encode JSON response", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// sendErrorResponse sends an error response
func (api *APIHandler) sendErrorResponse(w http.ResponseWriter, statusCode int, message string, err error) {
	errorResponse := map[string]interface{}{
		"error":     message,
		"timestamp": time.Now().Format(time.RFC3339),
	}

	if err != nil {
		errorResponse["details"] = err.Error()
	}

	api.sendJSONResponse(w, statusCode, errorResponse)
}

// sendCodedErrorResponse sends an error response whose body carries the
// machine-readable reason as "code" beside the message: {"error", "code", "timestamp"}.
func (api *APIHandler) sendCodedErrorResponse(w http.ResponseWriter, statusCode int, message, code string) {
	api.sendJSONResponse(w, statusCode, map[string]interface{}{
		"error":     message,
		"code":      code,
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

// sendRefusal is sendCodedErrorResponse with, when publication is not nil, the
// "publication" field: why the version does not verify and which called workflows to
// publish first.
func (api *APIHandler) sendRefusal(w http.ResponseWriter, statusCode int, message, code string, publication *workflow.PublicationState) {
	if publication == nil {
		api.sendCodedErrorResponse(w, statusCode, message, code)
		return
	}
	api.sendJSONResponse(w, statusCode, map[string]interface{}{
		"error":       message,
		"code":        code,
		"publication": publication,
		"timestamp":   time.Now().Format(time.RFC3339),
	})
}

// parseRFC3339Param returns the time v names, or nil when v is empty or not RFC 3339.
func parseRFC3339Param(v string) *time.Time {
	if v == "" {
		return nil
	}
	ts, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil
	}
	return &ts
}
