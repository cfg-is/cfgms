// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	notifif "github.com/cfgis/cfgms/pkg/notification/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Query sets: the shipped sets of features/controller/osquery and the custom
// sets of a tenant. The set and the question limit of a role are stored here and in
// handlers_rbac.go, and the own set of an account here. queryAskerFor, queryGrant and admitQuestion decide what a caller may
// ask with them, for POST /api/v1/query, POST /api/v1/query/raw and
// GET /api/v1/query/kinds (handlers_osquery.go).

const (
	querySetMaxBody = 64 << 10
	// roleChangeTimeout bounds a store write that no longer depends on the request.
	roleChangeTimeout = 30 * time.Second

	querySetAuditCreate  = "query_set.create"
	querySetAuditUpdate  = "query_set.update"
	querySetAuditDelete  = "query_set.delete"
	roleQuerySetAudit    = "role.query_set_change"
	roleQueryLimitAudit  = "role.query_limit_change"
	subjectQuerySetAudit = "subject.query_set_change"
	querySetResourceType = "query_set"

	// questionKeyPrefix namespaces the question counter of an account within the shared
	// s.rateCounterStore table.
	questionKeyPrefix = "fleet-question:"
	// questionWindow is the fixed window that the query limit of a role counts in.
	questionWindow = time.Minute

	// The alarm on unusual use counts over an hour: long enough that a short burst
	// inside the query limit does not raise it, short enough that a person hears of
	// steady collection the same day.
	questionAlarmWindow = time.Hour
	// questionAlarmFactor times the query limit is the line for questions in the
	// window: five minutes of asking at the full limit, more than work by hand needs.
	questionAlarmFactor = 5
	// deviceAlarmFactor times the query limit is the line for target devices in the
	// window: 1000 devices for each question of one minute at the limit, so that
	// questions about a large fleet do not raise it at once.
	deviceAlarmFactor = 1000

	measureQuestions = "questions"
	measureDevices   = "devices"

	// questionAlarmAuditAction is the audit record of a raised alarm.
	questionAlarmAuditAction = "fleet.question_alarm"
)

// QuerySetInfo is a query set in the REST API.
type QuerySetInfo struct {
	ID          string     `json:"id"`
	TenantID    string     `json:"tenant_id,omitempty"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	FactKinds   []string   `json:"fact_kinds"`
	Tables      []string   `json:"tables"`
	AllowRaw    bool       `json:"allow_raw"`
	Version     int64      `json:"version,omitempty"`
	ReadOnly    bool       `json:"read_only"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	UpdatedAt   *time.Time `json:"updated_at,omitempty"`
}

// querySetRequest is the body of a create or update. An update replaces the
// whole set and carries the version it was made from.
type querySetRequest struct {
	TenantID    string   `json:"tenant_id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	FactKinds   []string `json:"fact_kinds"`
	Tables      []string `json:"tables"`
	AllowRaw    bool     `json:"allow_raw"`
	Version     int64    `json:"version"`
}

// querySetInfo shows what a set grants now (osquery.Effective).
func querySetInfo(stored *business.QuerySet, readOnly bool) QuerySetInfo {
	set := osquery.Effective(stored)
	info := QuerySetInfo{
		ID: set.ID, TenantID: set.TenantID, Name: set.Name, Description: set.Description,
		FactKinds: append([]string{}, set.FactKinds...), Tables: append([]string{}, set.Tables...),
		AllowRaw: set.AllowRaw, Version: set.Version, ReadOnly: readOnly,
	}
	if !readOnly {
		info.CreatedAt, info.UpdatedAt = &set.CreatedAt, &set.UpdatedAt
	}
	return info
}

// inheritedQuerySetInfo shows a set of a tenant above the caller's: what is needed to
// choose it for a role, and nothing else of that tenant.
func inheritedQuerySetInfo(stored *business.QuerySet) QuerySetInfo {
	info := querySetInfo(stored, true)
	info.Version = 0
	return info
}

// querySetStore returns the store of the sets, or writes 503.
func (s *Server) querySetStore(w http.ResponseWriter) (business.RBACStore, bool) {
	if s.rbacManager == nil || s.rbacManager.GetRBACStore() == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	return s.rbacManager.GetRBACStore(), true
}

func (s *Server) querySetFailure(w http.ResponseWriter, message string, err error) {
	s.logger.Error(message, "error", logging.SanitizeLogValue(err.Error()))
	s.writeErrorResponse(w, http.StatusInternalServerError, message, "INTERNAL_ERROR")
}

func (s *Server) writeQuerySetNotFound(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusNotFound, "Query set not found", "QUERY_SET_NOT_FOUND")
}

// readQuerySet reads the stored set, or writes 404 or 500.
func (s *Server) readQuerySet(w http.ResponseWriter, r *http.Request, store business.RBACStore, id string) (*business.QuerySet, bool) {
	set, err := store.GetQuerySet(r.Context(), id)
	if errors.Is(err, business.ErrQuerySetNotFound) {
		s.writeQuerySetNotFound(w)
		return nil, false
	}
	if err != nil {
		s.querySetFailure(w, "Failed to read query set", err)
		return nil, false
	}
	return set, true
}

// loadQuerySetForWrite loads a custom set the caller may change. A shipped set
// is 403, and a set outside the caller's subtree is 404, as for a role.
func (s *Server) loadQuerySetForWrite(w http.ResponseWriter, r *http.Request, store business.RBACStore, id string) (*business.QuerySet, bool) {
	if _, shipped := osquery.ShippedQuerySet(id); shipped {
		s.writeErrorResponse(w, http.StatusForbidden, "Shipped query sets cannot be changed", "SHIPPED_QUERY_SET_IMMUTABLE")
		return nil, false
	}
	set, ok := s.readQuerySet(w, r, store, id)
	if !ok {
		return nil, false
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, set.TenantID, "query set write"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, set.TenantID) {
			s.writeQuerySetNotFound(w)
		}
		return nil, false
	}
	return set, true
}

// tenantsAbove returns the tenants above the caller's own, whose sets a role of the
// caller's tenant may name. A script relay request acts in its own tenant only, so
// it sees none of them.
func (s *Server) tenantsAbove(ctx context.Context, tenantID string) ([]string, error) {
	if _, locked := ctxkeys.ExactTenantLock(ctx); locked || s.tenantManager == nil {
		return nil, nil
	}
	path, err := s.tenantManager.GetTenantPath(ctx, tenantID)
	if errors.Is(err, tenant.ErrTenantNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(path), func(id string) bool { return id == tenantID }), nil
}

// querySetReadScope says which custom sets the list shows to the caller. The read by ID
// uses it too.
type querySetReadScope struct {
	read *tenantReadScope
	// above are the tenants above the caller's; their sets are shown in short form.
	above []string
	// direct are the caller's tenant and each tenant under a crossing, which are the
	// tenants whose roles the role list shows.
	direct []string
}

// querySetReadScope builds the read scope of the request, or writes 401 or 500.
func (s *Server) querySetReadScope(w http.ResponseWriter, r *http.Request, route string) (*querySetReadScope, bool) {
	tenantID, _ := r.Context().Value(ctxkeys.TenantID).(string)
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return nil, false
	}
	above, err := s.tenantsAbove(r.Context(), tenantID)
	if err != nil {
		s.querySetFailure(w, "Failed to read the tenants above", err)
		return nil, false
	}
	read := s.tenantReadScope(r, route)
	return &querySetReadScope{read, above, append([]string{tenantID}, read.CrossingTenants()...)}, true
}

// info returns what the caller sees of a stored set, and false for a set it does not see.
func (q *querySetReadScope) info(set *business.QuerySet) (QuerySetInfo, bool) {
	switch {
	case slices.Contains(q.above, set.TenantID):
		return inheritedQuerySetInfo(set), true
	case slices.Contains(q.direct, set.TenantID) && !q.read.Skips(set.TenantID):
		return querySetInfo(set, false), true
	}
	return QuerySetInfo{}, false
}

// handleListQuerySets handles GET /api/v1/rbac/query-sets: the shipped sets and the
// custom sets of querySetReadScope.
func (s *Server) handleListQuerySets(w http.ResponseWriter, r *http.Request) {
	store, ok := s.querySetStore(w)
	if !ok {
		return
	}
	scope, ok := s.querySetReadScope(w, r, "GET /api/v1/rbac/query-sets")
	if !ok {
		return
	}
	defer scope.read.LogSummary()

	infos := []QuerySetInfo{}
	for _, set := range osquery.ShippedQuerySets() {
		infos = append(infos, querySetInfo(set, true))
	}
	seen := map[string]bool{}
	for _, listTenant := range slices.Concat(scope.above, scope.direct) {
		sets, err := store.ListQuerySets(r.Context(), listTenant)
		if err != nil {
			s.querySetFailure(w, "Failed to list query sets", err)
			return
		}
		for _, set := range sets {
			if info, shown := scope.info(set); shown && !seen[set.ID] {
				seen[set.ID] = true
				infos = append(infos, info)
			}
		}
	}
	s.writeSuccessResponse(w, infos)
}

// handleGetQuerySet handles GET /api/v1/rbac/query-sets/{id}. A set that the list shows
// has the same content here.
func (s *Server) handleGetQuerySet(w http.ResponseWriter, r *http.Request) {
	store, ok := s.querySetStore(w)
	if !ok {
		return
	}
	id := mux.Vars(r)["id"]
	if set, shipped := osquery.ShippedQuerySet(id); shipped {
		s.writeSuccessResponse(w, querySetInfo(set, true))
		return
	}
	set, ok := s.readQuerySet(w, r, store, id)
	if !ok {
		return
	}
	const route = "GET /api/v1/rbac/query-sets/{id}"
	if !s.authorizeCrossingRead(w, r, set.TenantID, route, func() { s.writeQuerySetNotFound(w) }) {
		return
	}
	scope, ok := s.querySetReadScope(w, r, route)
	if !ok {
		return
	}
	info, shown := scope.info(set)
	if !shown && s.isWithinTenantScope(r.Context(), callerTenantFilter(r.Context()), set.TenantID) { //architecture:allow-root-scope -- unrestricted callers keep global scope; a boundary-subject root caller was decided by authorizeCrossingRead above
		info, shown = querySetInfo(set, false), true
	}
	if !shown {
		s.writeQuerySetNotFound(w)
		return
	}
	s.writeSuccessResponse(w, info)
}

// queryFactKindInfo and queryTableInfo are what a person picks from to build a set.
type queryFactKindInfo struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Source      string            `json:"source"`
	Columns     []queryColumnInfo `json:"columns"`
	Tables      []string          `json:"tables"`
	Platforms   []string          `json:"platforms"`
	// Private marks a kind that returns command lines or arguments.
	Private bool `json:"private"`
}

type queryColumnInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Order is "number", "version" or "release", and absent for a column that greater and less do not take.
	Order osquery.ColumnOrder `json:"order,omitempty"`
}

type queryTableInfo struct {
	Name    string `json:"name"`
	Minimal bool   `json:"minimal"`
	Private bool   `json:"private"`
	// CommandLines marks a table that is not private but shows command lines or
	// script text to a raw query.
	CommandLines bool     `json:"command_lines"`
	Platforms    []string `json:"platforms"`
}

type queryCatalog struct {
	Kinds  []queryFactKindInfo `json:"kinds"`
	Tables []queryTableInfo    `json:"tables"`
	// RiskyTables are listed with the reason; a query is refused them where they are risky.
	RiskyTables []queryRiskyTableInfo `json:"risky_tables"`
}

type queryRiskInfo struct {
	Platforms []string `json:"platforms"`
	Reason    string   `json:"reason"`
}

type queryRiskyTableInfo struct {
	Name  string          `json:"name"`
	Risks []queryRiskInfo `json:"risks"`
}

func queryRiskyTableInfos() []queryRiskyTableInfo {
	var infos []queryRiskyTableInfo
	for _, table := range osquery.RiskyTables() {
		info := queryRiskyTableInfo{Name: table.Name}
		for _, risk := range table.Risks {
			info.Risks = append(info.Risks, queryRiskInfo(risk))
		}
		infos = append(infos, info)
	}
	return infos
}

func queryFactKindInfos() []queryFactKindInfo {
	var infos []queryFactKindInfo
	for _, kind := range osquery.FactKinds() {
		info := queryFactKindInfo{
			Name: kind.Name, Description: kind.Description, Source: string(kind.Source),
			Tables: append([]string{}, kind.Tables()...), Platforms: []string{}, Private: kind.Private,
		}
		for _, column := range kind.Columns {
			info.Columns = append(info.Columns, queryColumnInfo(column))
		}
		for _, platform := range osquery.QueryPlatforms() {
			// A platform has a query for the kind, or the kind is read from stored facts there.
			if _, live := kind.Live[platform]; live || kind.SourceOn(platform) == osquery.FactStored {
				info.Platforms = append(info.Platforms, platform)
			}
		}
		infos = append(infos, info)
	}
	return infos
}

func queryTableInfos() []queryTableInfo {
	var infos []queryTableInfo
	for _, table := range osquery.SafeTables() {
		infos = append(infos, queryTableInfo(table))
	}
	return infos
}

// handleListQueryFactKinds handles GET /api/v1/rbac/query-sets/kinds. The
// registry and the safe-table list are compiled in and belong to no tenant.
//
//architecture:allow-unscoped-tenant-read -- compiled-in catalog, no owning tenant
func (s *Server) handleListQueryFactKinds(w http.ResponseWriter, _ *http.Request) {
	s.writeSuccessResponse(w, queryCatalog{
		Kinds: queryFactKindInfos(), Tables: queryTableInfos(), RiskyTables: queryRiskyTableInfos(),
	})
}

// decodeQuerySet reads and checks the body, and returns the set it describes,
// without ID, tenant, version or times.
func (s *Server) decodeQuerySet(w http.ResponseWriter, r *http.Request) (querySetRequest, *business.QuerySet, bool) {
	var request querySetRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, querySetMaxBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return request, nil, false
	}
	name, description, err := validateRoleFields(request.Name, request.Description)
	if err != nil {
		message := strings.ReplaceAll(err.Error(), "role ", "query set ")
		s.writeErrorResponse(w, http.StatusBadRequest, message, "INVALID_QUERY_SET")
		return request, nil, false
	}
	return request, &business.QuerySet{
		Name: name, Description: description, FactKinds: request.FactKinds, Tables: request.Tables,
		AllowRaw: request.AllowRaw,
	}, true
}

// checkQuerySetContent refuses a set that may not be saved, with the reason.
func (s *Server) checkQuerySetContent(w http.ResponseWriter, set *business.QuerySet) bool {
	if err := osquery.ValidateQuerySet(set); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_QUERY_SET")
		return false
	}
	return true
}

// querySetAuditEvent is one change of a query set or of the set of a role.
type querySetAuditEvent struct {
	action, tenantID, resourceType, id string
	details                            map[string]any
}

// recordQuerySetAudit records ev. A success event is stored before this returns: the
// caller must not make the change without it. A failure event corrects it after the
// change failed.
func (s *Server) recordQuerySetAudit(r *http.Request, principal *Principal, ev querySetAuditEvent, result business.AuditResult) error {
	if s.auditManager == nil {
		return errors.New("no audit manager")
	}
	event := audit.NewEventBuilder().
		Tenant(ev.tenantID).
		Type(business.AuditEventConfiguration).
		Action(ev.action).
		User(principal.ID, principalAuditUserType(principal)).
		Resource(ev.resourceType, ev.id, "").
		Result(result).
		Severity(business.AuditSeverityHigh).
		Detail("tenant", ev.tenantID).
		Detail("actor", principal.ID).
		Details(ev.details)
	ctx, cancel := detachedAuditContext(r.Context())
	defer cancel()
	if result == business.AuditResultSuccess {
		return s.auditManager.RecordEventDurable(ctx, event)
	}
	return s.auditManager.RecordEvent(ctx, event)
}

// roleChangeContext is the context of a store write that the handler has authorized. It
// does not end with the request, so that the outcome is known and the audit trail is
// true. As for every role write it acts in tenantID, which may be below the caller's own.
func roleChangeContext(r *http.Request, tenantID string) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(roleWriteContext(r, tenantID)), roleChangeTimeout)
}

// auditedChange stores the audit event and then makes the change, with the context of
// roleChangeContext. Only a person changes what a role may ask for: a script relay run
// and every other automation principal is refused with 403, whatever permissions it
// lists. It writes 503 and makes no change when the event cannot be stored, and records
// a failure event when the change fails. The returned error is that of the change;
// false means a response was already written.
func (s *Server) auditedChange(w http.ResponseWriter, r *http.Request, ev querySetAuditEvent, change func(context.Context) error) (bool, error) {
	principal, ok := s.humanApprover(w, r)
	if !ok {
		return false, nil
	}
	if err := s.recordQuerySetAudit(r, principal, ev, business.AuditResultSuccess); err != nil {
		s.logger.Error("Change refused: audit event not recorded", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Audit trail unavailable; nothing was changed", "AUDIT_UNAVAILABLE")
		return false, nil
	}
	ctx, cancel := roleChangeContext(r, ev.tenantID)
	defer cancel()
	err := change(ctx)
	if err != nil {
		if aerr := s.recordQuerySetAudit(r, principal, ev, business.AuditResultFailure); aerr != nil {
			s.logger.Warn("Failed to record change failure audit", "error", logging.SanitizeLogValue(aerr.Error()))
		}
	}
	return true, err
}

// querySetEvent is the audit event of a change to set. The names are kept as lists, one
// value each, so that none is cut.
func querySetEvent(action string, set *business.QuerySet) querySetAuditEvent {
	return querySetAuditEvent{action, set.TenantID, querySetResourceType, set.ID, map[string]any{
		"name":        set.Name,
		"description": set.Description,
		"fact_kinds":  append([]string{}, set.FactKinds...),
		"tables":      append([]string{}, set.Tables...),
		"allow_raw":   set.AllowRaw,
		"version":     set.Version,
	}}
}

// querySetUpdateEvent is querySetEvent with what the update changes in previous.
func querySetUpdateEvent(previous, next *business.QuerySet) querySetAuditEvent {
	ev := querySetEvent(querySetAuditUpdate, next)
	ev.details["previous_name"] = previous.Name
	ev.details["previous_allow_raw"] = previous.AllowRaw
	ev.details["fact_kinds_added"] = notIn(next.FactKinds, previous.FactKinds)
	ev.details["fact_kinds_removed"] = notIn(previous.FactKinds, next.FactKinds)
	ev.details["tables_added"] = notIn(next.Tables, previous.Tables)
	ev.details["tables_removed"] = notIn(previous.Tables, next.Tables)
	return ev
}

// notIn returns the names that are not in others.
func notIn(names, others []string) []string {
	return slices.DeleteFunc(append([]string{}, names...), func(name string) bool { return slices.Contains(others, name) })
}

// saveQuerySet audits and stores a set, and writes the response.
func (s *Server) saveQuerySet(w http.ResponseWriter, r *http.Request, store business.RBACStore, set *business.QuerySet, ev querySetAuditEvent, status int) {
	made, err := s.auditedChange(w, r, ev, func(ctx context.Context) error { return store.StoreQuerySet(ctx, set) })
	switch {
	case !made:
	case errors.Is(err, business.ErrQuerySetVersionConflict):
		s.writeErrorResponse(w, http.StatusConflict, "Query set was changed; read it again", "VERSION_CONFLICT")
	case errors.Is(err, business.ErrQuerySetNameTaken):
		s.writeErrorResponse(w, http.StatusConflict, "The tenant has another query set with this name", "QUERY_SET_NAME_TAKEN")
	case errors.Is(err, business.ErrQuerySetLimit):
		s.writeErrorResponse(w, http.StatusConflict,
			"A tenant holds at most "+strconv.Itoa(business.MaxQuerySetsPerTenant)+" query sets; delete one that no role and no account uses", "QUERY_SET_LIMIT")
	case err != nil:
		s.querySetFailure(w, "Failed to save query set", err)
	default:
		s.writeResponse(w, status, querySetInfo(set, false))
	}
}

// newQuerySetTenant returns the tenant that owns a set to be created: requested, or the
// tenant of the session, which for a root caller is the root tenant. It writes the
// refusal and returns false when the caller may not create there.
func (s *Server) newQuerySetTenant(w http.ResponseWriter, r *http.Request, requested string) (string, bool) {
	own, _ := callerOwnTenant(r.Context())
	tenantID := cmp.Or(requested, own)
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "tenant_id is required", "INVALID_QUERY_SET")
		return "", false
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, tenantID, "POST /api/v1/rbac/query-sets"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, tenantID) {
			s.writeErrorResponse(w, http.StatusBadRequest, "TenantId is outside caller's scope", "TENANT_SCOPE_VIOLATION")
		}
		return "", false
	}
	// Asked only of a caller whose scope holds the tenant: the answer says whether it exists.
	// A tenant that is deleted between this and the write is not noticed.
	if s.tenantManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Tenant service not available", "SERVICE_UNAVAILABLE")
		return "", false
	}
	_, err := s.tenantManager.GetTenant(r.Context(), tenantID)
	if errors.Is(err, tenant.ErrTenantNotFound) {
		s.writeErrorResponse(w, http.StatusBadRequest, "Tenant does not exist", "INVALID_QUERY_SET")
		return "", false
	}
	if err != nil {
		s.querySetFailure(w, "Failed to read the tenant", err)
		return "", false
	}
	return tenantID, true
}

// handleCreateQuerySet handles POST /api/v1/rbac/query-sets. The server assigns
// the ID.
func (s *Server) handleCreateQuerySet(w http.ResponseWriter, r *http.Request) {
	store, ok := s.querySetStore(w)
	if !ok {
		return
	}
	request, set, ok := s.decodeQuerySet(w, r)
	if !ok {
		return
	}
	if !s.checkQuerySetContent(w, set) {
		return
	}
	if set.TenantID, ok = s.newQuerySetTenant(w, r, request.TenantID); !ok {
		return
	}
	now := time.Now().UTC()
	set.ID, set.Version, set.CreatedAt, set.UpdatedAt = uuid.New().String(), 1, now, now
	s.saveQuerySet(w, r, store, set, querySetEvent(querySetAuditCreate, set), http.StatusCreated)
}

// handleUpdateQuerySet handles PUT /api/v1/rbac/query-sets/{id}.
func (s *Server) handleUpdateQuerySet(w http.ResponseWriter, r *http.Request) {
	store, ok := s.querySetStore(w)
	if !ok {
		return
	}
	existing, ok := s.loadQuerySetForWrite(w, r, store, mux.Vars(r)["id"])
	if !ok {
		return
	}
	request, set, ok := s.decodeQuerySet(w, r)
	if !ok {
		return
	}
	if request.TenantID != "" && request.TenantID != existing.TenantID {
		s.writeErrorResponse(w, http.StatusBadRequest, "TenantId cannot be changed", "TENANT_IMMUTABLE")
		return
	}
	set.ID, set.TenantID, set.CreatedAt = existing.ID, existing.TenantID, existing.CreatedAt
	if !s.checkQuerySetContent(w, set) {
		return
	}
	if request.Version != existing.Version {
		s.writeErrorResponse(w, http.StatusConflict, "Query set was changed; read it again", "VERSION_CONFLICT")
		return
	}
	set.Version, set.UpdatedAt = existing.Version+1, time.Now().UTC()
	s.saveQuerySet(w, r, store, set, querySetUpdateEvent(existing, set), http.StatusOK)
}

// rolesUsingQuerySet returns how many roles name the set, and how many of them
// are in the caller's scope. It reads the persistent store, which holds the
// roles written by every node.
func (s *Server) rolesUsingQuerySet(r *http.Request, store business.RBACStore, id string) (int, int, error) {
	roles, err := store.ListRoles(r.Context(), "")
	if err != nil {
		return 0, 0, err
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	all, visible := 0, 0
	for _, role := range roles {
		if role.QuerySetId != id {
			continue
		}
		all++
		if role.IsSystemRole || s.tenantAccessForScope(r.Context(), scope, role.TenantId, "query set use") == tenantAuthAllowed {
			visible++
		}
	}
	return all, visible, nil
}

// accountsUsingQuerySet is rolesUsingQuerySet for the accounts that name the set as
// their own.
func (s *Server) accountsUsingQuerySet(r *http.Request, store business.RBACStore, id string) (int, int, error) {
	subjects, err := store.ListSubjects(r.Context(), "", common.SubjectType_SUBJECT_TYPE_UNSPECIFIED)
	if err != nil {
		return 0, 0, err
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	all, visible := 0, 0
	for _, subject := range subjects {
		if subject.QuerySetId != id {
			continue
		}
		all++
		if s.tenantAccessForScope(r.Context(), scope, subject.TenantId, "query set use") == tenantAuthAllowed {
			visible++
		}
	}
	return all, visible, nil
}

// refuseQuerySetInUse writes 409 for a set that a role or an account uses, or 500 when
// that cannot be read. It reports whether it wrote a response.
func (s *Server) refuseQuerySetInUse(w http.ResponseWriter, r *http.Request, store business.RBACStore, id string) bool {
	roles, visibleRoles, err := s.rolesUsingQuerySet(r, store, id)
	if err != nil {
		s.querySetFailure(w, "Failed to check the roles of the query set", err)
		return true
	}
	accounts, visibleAccounts, err := s.accountsUsingQuerySet(r, store, id)
	if err != nil {
		s.querySetFailure(w, "Failed to check the accounts of the query set", err)
		return true
	}
	if roles == 0 && accounts == 0 {
		return false
	}
	s.writeErrorResponse(w, http.StatusConflict, fmt.Sprintf("Query set is in use by %d role(s) and %d account(s) in your scope",
		visibleRoles, visibleAccounts), "QUERY_SET_IN_USE")
	return true
}

// handleDeleteQuerySet handles DELETE /api/v1/rbac/query-sets/{id}. A set that
// a role or an account uses is not deleted. A role or an account that is given the
// set while it is deleted keeps an ID without a set, which grants nothing.
func (s *Server) handleDeleteQuerySet(w http.ResponseWriter, r *http.Request) {
	store, ok := s.querySetStore(w)
	if !ok {
		return
	}
	set, ok := s.loadQuerySetForWrite(w, r, store, mux.Vars(r)["id"])
	if !ok || s.refuseQuerySetInUse(w, r, store, set.ID) {
		return
	}
	made, err := s.auditedChange(w, r, querySetEvent(querySetAuditDelete, set),
		func(ctx context.Context) error { return store.DeleteQuerySet(ctx, set.ID) })
	switch {
	case !made:
	case errors.Is(err, business.ErrQuerySetNotFound):
		s.writeQuerySetNotFound(w)
	case err != nil:
		s.querySetFailure(w, "Failed to delete query set", err)
	default:
		s.writeSuccessResponse(w, map[string]interface{}{"id": set.ID, "deleted": true})
	}
}

// authorizeQuerySet reports whether a role or an account of holderTenant may name the
// set: no set (a role keeps or gets its default, an account has none of its own), a
// shipped set, or a custom set of that tenant or of a tenant above it. A set of any
// other tenant is refused with the text of a set that does not exist.
func (s *Server) authorizeQuerySet(w http.ResponseWriter, r *http.Request, id, holderTenant string) bool {
	if _, shipped := osquery.ShippedQuerySet(id); shipped || id == "" {
		return true
	}
	store, ok := s.querySetStore(w)
	if !ok {
		return false
	}
	set, err := store.GetQuerySet(r.Context(), id)
	if err != nil && !errors.Is(err, business.ErrQuerySetNotFound) {
		s.querySetFailure(w, "Failed to read query set", err)
		return false
	}
	if err != nil || (set.TenantID != holderTenant && !s.tenantSubtreeContains(r.Context(), set.TenantID, holderTenant)) {
		s.writeErrorResponse(w, http.StatusBadRequest, "Query set does not exist", "INVALID_QUERY_SET")
		return false
	}
	return true
}

// handleSetRoleQuerySet handles PUT /api/v1/rbac/roles/{id}/query-set. It
// changes the query set of a role and nothing else.
func (s *Server) handleSetRoleQuerySet(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil || s.rbacManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}
	var request struct {
		QuerySetID string `json:"query_set_id"`
	}
	if err := decodeSetting(w, r, &request); err != nil || request.QuerySetID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "query_set_id is required", "INVALID_QUERY_SET")
		return
	}
	role, _, ok := s.loadRoleForSetting(w, r)
	if !ok {
		return
	}
	roleID := role.Id
	previous, ok := s.authorizeRoleSetChange(w, r, role, request.QuerySetID)
	if !ok {
		return
	}
	if request.QuerySetID == previous || s.changeRole(w, r, "Failed to set the query set of the role", role, previous, request.QuerySetID,
		func(ctx context.Context) error {
			return s.rbacManager.SetRoleQuerySet(ctx, roleID, previous, request.QuerySetID)
		}) {
		s.writeSuccessResponse(w, map[string]string{"id": roleID, "query_set_id": request.QuerySetID})
	}
}

// handleGetSubjectQuerySet handles GET /api/v1/rbac/subjects/{id}/query-set: the own
// query set of the subject, empty for none.
func (s *Server) handleGetSubjectQuerySet(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}
	// subjectRecordInCallerScope reads the subject again from the durable store.
	subject, _, ok := s.subjectRecordInCallerScope(w, r, mux.Vars(r)["id"], callerTenantFilter(r.Context()))
	if !ok {
		return
	}
	s.writeSuccessResponse(w, map[string]string{"id": subject.Id, "query_set_id": subject.QuerySetId})
}

// decodeSubjectQuerySet reads the set that the body names, empty to take the own set
// away. A body without query_set_id is refused.
func (s *Server) decodeSubjectQuerySet(w http.ResponseWriter, r *http.Request) (string, bool) {
	var request struct {
		QuerySetID *string `json:"query_set_id"`
	}
	if err := decodeSetting(w, r, &request); err != nil || request.QuerySetID == nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "query_set_id is required", "INVALID_QUERY_SET")
		return "", false
	}
	return *request.QuerySetID, true
}

// loadAccountSubject loads the subject of an account that the caller may change, or
// writes the refusal. Only an account can have a query set of its own.
func (s *Server) loadAccountSubject(w http.ResponseWriter, r *http.Request) (*common.Subject, bool) {
	subject, acct, ok := s.subjectRecordInCallerScope(w, r, mux.Vars(r)["id"], callerTenantFilter(r.Context()))
	if !ok {
		return nil, false
	}
	if acct == nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Only an account can have its own query set", "NOT_AN_ACCOUNT")
		return nil, false
	}
	return subject, true
}

// handleSetSubjectQuerySet handles PUT /api/v1/rbac/subjects/{id}/query-set. It
// changes the own query set of an account and nothing else (osquery.NewReach says
// what the set decides).
func (s *Server) handleSetSubjectQuerySet(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil || s.rbacManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}
	next, ok := s.decodeSubjectQuerySet(w, r)
	if !ok {
		return
	}
	justification, ok := s.requireRoleJustification(w, r)
	if !ok {
		return
	}
	subject, ok := s.loadAccountSubject(w, r)
	if !ok {
		return
	}
	id, previous := subject.Id, subject.QuerySetId
	if next != previous {
		if !s.authorizeQuerySet(w, r, next, subject.TenantId) {
			return
		}
		ev := querySetAuditEvent{subjectQuerySetAudit, subject.TenantId, "subject", id, map[string]any{
			"previous_query_set": previous, "new_query_set": next, "justification": justification,
		}}
		made, err := s.auditedChange(w, r, ev, func(ctx context.Context) error {
			return s.rbacManager.SetSubjectQuerySet(ctx, id, subject.TenantId, previous, next)
		})
		if !made {
			return
		}
		if err != nil {
			s.writeSubjectQuerySetError(w, err)
			return
		}
	}
	s.writeSuccessResponse(w, map[string]string{"id": id, "query_set_id": next})
}

// writeSubjectQuerySetError answers a failed change of the own set of an account: 409
// when the set was changed in between, as for the set of a role.
func (s *Server) writeSubjectQuerySetError(w http.ResponseWriter, err error) {
	if errors.Is(err, business.ErrSubjectQuerySetChanged) {
		s.writeErrorResponse(w, http.StatusConflict, "The query set of the account was changed; read it again", "VERSION_CONFLICT")
		return
	}
	s.querySetFailure(w, "Failed to set the query set of the account", err)
}

// decodeSetting reads the body of a route that changes one setting of a role or an
// account into request. An unknown field is an error.
func decodeSetting(w http.ResponseWriter, r *http.Request, request any) error {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, querySetMaxBody))
	decoder.DisallowUnknownFields()
	return decoder.Decode(request)
}

// loadRoleForSetting checks the justification of a change of one setting of a role and
// loads the role the caller may change (loadRoleForWrite), or writes the refusal.
func (s *Server) loadRoleForSetting(w http.ResponseWriter, r *http.Request) (*common.Role, string, bool) {
	justification, ok := s.requireRoleJustification(w, r)
	if !ok {
		return nil, "", false
	}
	role, ok := s.loadRoleForWrite(w, r, mux.Vars(r)["id"], callerTenantFilter(r.Context()), "modified")
	return role, justification, ok
}

// writeInvalidQueryLimit answers a query limit that a role cannot be given.
func (s *Server) writeInvalidQueryLimit(w http.ResponseWriter, message string) {
	s.writeErrorResponse(w, http.StatusBadRequest, message, "INVALID_QUERY_LIMIT")
}

// queryLimitRangeText says which limits a role may have.
var queryLimitRangeText = "query_limit must be a number from 1 to " + strconv.Itoa(int(business.MaxQueryLimit))

// handleSetRoleQueryLimit handles PUT /api/v1/rbac/roles/{id}/query-limit. It
// changes the query limit of a role and nothing else.
func (s *Server) handleSetRoleQueryLimit(w http.ResponseWriter, r *http.Request) {
	if s.rbacService == nil || s.rbacManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return
	}
	var request struct {
		QueryLimit int32 `json:"query_limit"`
	}
	if err := decodeSetting(w, r, &request); err != nil || !business.ValidQueryLimit(request.QueryLimit) {
		s.writeInvalidQueryLimit(w, queryLimitRangeText)
		return
	}
	role, justification, ok := s.loadRoleForSetting(w, r)
	if !ok {
		return
	}
	previous, next := role.QueryLimit, request.QueryLimit
	if next != previous {
		made, err := s.auditedChange(w, r, querySetAuditEvent{roleQueryLimitAudit, role.TenantId, "role", role.Id, map[string]any{
			"previous_query_limit": previous, "new_query_limit": next, "justification": justification,
		}}, func(ctx context.Context) error {
			return s.rbacManager.SetRoleQueryLimit(ctx, role.Id, previous, next)
		})
		if !made {
			return
		}
		if err != nil {
			s.writeRoleWriteError(w, "Failed to set the query limit of the role", role.Id, err)
			return
		}
	}
	s.writeSuccessResponse(w, map[string]any{"id": role.Id, "query_limit": next})
}

// changeRole runs write on a stored role as writeRoleWithQuerySet does, and writes every
// refusal and failure, with message for the 500. It reports whether the change was made.
func (s *Server) changeRole(w http.ResponseWriter, r *http.Request, message string, role *common.Role, previous, next string,
	write func(context.Context) error) bool {
	made, err := s.writeRoleWithQuerySet(w, r, role.TenantId, role.Id, previous, next, 0, write)
	if made && err != nil {
		s.writeRoleWriteError(w, message, role.Id, err)
	}
	return made && err == nil
}

// requireRoleJustification returns the X-Justification header, held to the rule of a role
// update (rbac.ValidateSensitiveOperation), or writes 400 with the reason.
func (s *Server) requireRoleJustification(w http.ResponseWriter, r *http.Request) (string, bool) {
	justification := r.Header.Get("X-Justification")
	if err := rbac.ValidateSensitiveOperation(&rbac.SensitiveOperationContext{
		OperationType: rbac.SensitiveOpModifyRole, Justification: justification,
	}); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "JUSTIFICATION_REQUIRED")
		return "", false
	}
	return justification, true
}

// writeRoleWithQuerySet runs write, which creates or updates a role, with the context
// of roleChangeContext. A change needs a justification and a person, and is audited
// first, in one event: next names a set and is not previous (empty for a new role), or
// limit is the limit of a new role that is not the default (0 otherwise). It reports
// false when a response was written.
func (s *Server) writeRoleWithQuerySet(w http.ResponseWriter, r *http.Request, tenantID, roleID, previous, next string,
	limit int32, write func(context.Context) error) (bool, error) {
	namesSet := next != "" && next != previous
	if !namesSet && limit == 0 {
		ctx, cancel := roleChangeContext(r, tenantID)
		defer cancel()
		return true, write(ctx)
	}
	if s.rbacManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "RBAC service not available", "SERVICE_UNAVAILABLE")
		return false, nil
	}
	justification, ok := s.requireRoleJustification(w, r)
	if !ok {
		return false, nil
	}
	action, details := roleQueryLimitAudit, map[string]any{"justification": justification}
	if limit != 0 {
		details["previous_query_limit"], details["new_query_limit"] = int32(0), limit
	}
	if namesSet {
		action = roleQuerySetAudit
		details["previous_query_set"], details["new_query_set"] = previous, next
	}
	return s.auditedChange(w, r, querySetAuditEvent{action, tenantID, "role", roleID, details}, write)
}

// queryAsker is an account that asks about the fleet, with what its roles let it ask, or
// a run of a workflow, with what its query set lets it ask (AskForRun).
type queryAsker struct {
	// accountID is the id of the workflow for a run.
	accountID string
	// tenantID is the tenant of the account, the root tenant for a root-scope account.
	tenantID string
	reach    osquery.Reach
	// workflow marks a run of a workflow.
	workflow bool
}

// askerType names what an asker is, in logs and audit records.
func askerType(workflow bool) string {
	if workflow {
		return "workflow"
	}
	return "account"
}

// counterID names the asker in the shared counters. A workflow is counted in its tenant,
// apart from accounts; the length keeps two pairs of ids from giving one name.
func (a *queryAsker) counterID() string {
	if a.workflow {
		return fmt.Sprintf("workflow:%d:%s:%s", len(a.tenantID), a.tenantID, a.accountID)
	}
	return a.accountID
}

// queryAskerFor returns the asker behind the request, or writes the refusal. Roles and
// sets are read from the store at each call. Only the roles of the account count: the
// permissions, GlobalScope, ImplicitAdmin and RootScoped of its principal grant nothing.
func (s *Server) queryAskerFor(w http.ResponseWriter, r *http.Request) (*queryAsker, bool) {
	principal, ok := s.askingPrincipal(w, r)
	if !ok {
		return nil, false
	}
	store, ok := s.querySetStore(w)
	if !ok {
		return nil, false
	}
	asker, err := s.loadQueryAsker(r.Context(), store, principal)
	if err != nil {
		s.logger.Error("Failed to read what the account may ask",
			"account_id", logging.SanitizeLogValue(principal.ID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to read the roles of the account", "STORE_ERROR")
		return nil, false
	}
	if asker == nil {
		s.writeErrorResponse(w, http.StatusForbidden,
			"A question about the fleet needs a role; ask an administrator to give your account one", "NO_QUERY_ROLE")
		return nil, false
	}
	return asker, true
}

// askingPrincipal returns the principal of a person or an agent account, or writes the
// refusal. Every channel that is not one of a person is refused.
func (s *Server) askingPrincipal(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	if isRelayRequest(r) {
		s.writeErrorResponse(w, http.StatusForbidden, "A script on a device cannot ask about the fleet", "SCRIPT_CANNOT_ASK")
		return nil, false
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return nil, false
	}
	if !isHumanChannel(principal.Channel) {
		s.writeErrorResponse(w, http.StatusForbidden,
			"Only a signed-in person or agent account can ask about the fleet", "CALLER_CANNOT_ASK")
		return nil, false
	}
	return principal, true
}

// loadQueryAsker reads the account of principal, its roles and its own set. It returns
// nil when there is no account, the account is disabled or it has no role that is valid
// now.
func (s *Server) loadQueryAsker(ctx context.Context, store business.RBACStore, principal *Principal) (*queryAsker, error) {
	acct, err := s.activeAccount(ctx, principal)
	if err != nil || acct == nil {
		return nil, err
	}
	tenantID := s.accountPrincipalTenant(ctx, acct)
	roles, own, err := s.rolesAndOwnSet(ctx, store, acct.ID, tenantID)
	if err != nil || len(roles) == 0 {
		return nil, err
	}
	return &queryAsker{accountID: acct.ID, tenantID: tenantID, reach: osquery.NewReach(tenantID, roles, own)}, nil
}

// activeAccount reads the account of principal and brings its subject in line with it.
// It returns nil when there is no account or the account is disabled.
func (s *Server) activeAccount(ctx context.Context, principal *Principal) (*account, error) {
	if !principal.AccountBound {
		return nil, nil
	}
	acct, err := s.loadAccountByIDFresh(ctx, principal.ID)
	if err != nil || acct == nil {
		return nil, err
	}
	acct, err = s.refreshSubject(ctx, acct.ID, acct)
	if errors.Is(err, errAccountSubjectGone) {
		return nil, nil
	}
	if err != nil || acct.Disabled {
		return nil, err
	}
	return acct, nil
}

// rolesAndOwnSet reads the roles of the account in tenantID and its own set. The
// subject is read before and after the roles: a change of the own set or a move of the
// account in between is an error, so a question is never answered from the sets of the
// roles alone after an own set was given.
func (s *Server) rolesAndOwnSet(ctx context.Context, store business.RBACStore,
	accountID, tenantID string) ([]osquery.RoleReach, *osquery.OwnSet, error) {
	before, err := s.askerSubject(ctx, store, accountID, tenantID)
	if err != nil {
		return nil, nil, err
	}
	roles, err := s.queryRoles(ctx, store, accountID, tenantID)
	if err != nil {
		return nil, nil, err
	}
	after, err := s.askerSubject(ctx, store, accountID, tenantID)
	if err != nil {
		return nil, nil, err
	}
	id, err := stableQuerySetID(before, after, tenantID)
	if err != nil {
		return nil, nil, err
	}
	own, err := s.ownQuerySet(ctx, store, id, tenantID)
	if err != nil {
		return nil, nil, err
	}
	return roles, own, nil
}

// askerSubject reads the subject of the account from the durable store.
func (s *Server) askerSubject(ctx context.Context, store business.RBACStore, accountID, tenantID string) (*common.Subject, error) {
	subject, err := store.GetSubject(rbac.WithRoleTenant(ctx, tenantID), accountID)
	if err != nil {
		return nil, fmt.Errorf("failed to read the subject of the account: %w", err)
	}
	return subject, nil
}

// errSubjectChangedWhileRead refuses a question whose roles and own set may not belong
// together.
var errSubjectChangedWhileRead = errors.New("the subject of the account was changed while its roles were read")

// stableQuerySetID returns the ID of the own set, when two reads of the subject agree on
// it and both are of tenantID, the tenant that the roles were read for.
func stableQuerySetID(before, after *common.Subject, tenantID string) (string, error) {
	if before.TenantId != tenantID || after.TenantId != tenantID || before.QuerySetId != after.QuerySetId {
		return "", errSubjectChangedWhileRead
	}
	return after.QuerySetId, nil
}

// ownQuerySet returns the own set id of an account of tenantID, nil when id is empty.
func (s *Server) ownQuerySet(ctx context.Context, store business.RBACStore, id, tenantID string) (*osquery.OwnSet, error) {
	if id == "" {
		return nil, nil
	}
	set, err := s.usableQuerySet(ctx, store, id, tenantID)
	if err != nil {
		return nil, err
	}
	return &osquery.OwnSet{Set: set}, nil
}

// queryRoles returns the reach of each role the account holds now. An expired assignment
// and a role that is gone are left out, and so is an assignment with conditions, which
// nothing here evaluates.
func (s *Server) queryRoles(ctx context.Context, store business.RBACStore, accountID, tenantID string) ([]osquery.RoleReach, error) {
	assignments, err := s.rbacManager.GetSubjectAssignments(ctx, accountID, tenantID)
	if err != nil {
		return nil, err
	}
	var roles []osquery.RoleReach
	for _, assignment := range assignments {
		if len(assignment.Conditions) > 0 {
			continue
		}
		stored, err, storeErr := s.getStoredRole(ctx, assignment.RoleId)
		if storeErr != nil {
			return nil, storeErr
		}
		if err != nil || stored.Role == nil {
			continue
		}
		reach := osquery.RoleReach{TenantID: stored.Role.TenantId, System: stored.Role.IsSystemRole, QueryLimit: stored.Role.QueryLimit}
		if reach.Set, err = s.usableQuerySet(ctx, store, stored.Role.QuerySetId, stored.Role.TenantId); err != nil {
			return nil, err
		}
		roles = append(roles, reach)
	}
	return roles, nil
}

// usableQuerySet returns the set id as it is stored, or nil when there is none that a
// role or an account of holderTenant may name: authorizeQuerySet has the same rule for
// the tenant of the set when one is given.
func (s *Server) usableQuerySet(ctx context.Context, store business.RBACStore, id, holderTenant string) (*business.QuerySet, error) {
	if set, shipped := osquery.ShippedQuerySet(id); shipped {
		return set, nil
	}
	set, err := store.GetQuerySet(ctx, id)
	if errors.Is(err, business.ErrQuerySetNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if within, err := s.tenantSubtreeContainsErr(ctx, set.TenantID, holderTenant); err != nil || !within {
		return nil, err
	}
	return set, nil
}

// queryGrant returns what asker may ask of the devices of deviceTenant. On an error it
// grants nothing.
func (s *Server) queryGrant(ctx context.Context, asker *queryAsker, deviceTenant string) (osquery.Grant, error) {
	return asker.reach.For(deviceTenant, func(owner, tenantID string) (bool, error) {
		return s.tenantSubtreeContainsErr(ctx, owner, tenantID)
	})
}

// countQuestion counts one question of the asker against its query limit. An admitted
// question also counts towards the alarm. wait is the rest of the window.
func (s *Server) countQuestion(ctx context.Context, asker *queryAsker) (admitted bool, wait time.Duration) {
	admitted, wait = s.admitInWindow(ctx, questionKeyPrefix+asker.counterID(), questionWindow, int(asker.reach.QueryLimit()))
	if admitted {
		s.countForQuestionAlarm(ctx, asker, measureQuestions, 1)
	}
	return admitted, wait
}

// admitQuestion counts one question of the account, with the highest query limit of its
// roles, or writes 429.
func (s *Server) admitQuestion(w http.ResponseWriter, r *http.Request, asker *queryAsker) bool {
	admitted, wait := s.countQuestion(r.Context(), asker)
	if admitted {
		return true
	}
	seconds := max(1, int((wait+time.Second-1)/time.Second))
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	s.writeErrorResponse(w, http.StatusTooManyRequests, "Too many questions in a minute; try again later", "QUERY_LIMIT_REACHED")
	return false
}

// questionAlarmKey is the counter of one measure of one asker (queryAsker.counterID).
func questionAlarmKey(measure, askerID string) string {
	return "fleet-alarm:" + measure + ":" + askerID
}

// questionAlarm is one raised alarm.
type questionAlarm struct {
	// accountID is the id of the workflow when workflow is set.
	accountID, tenantID, measure string
	count, line                  int
	limit                        int32
	workflow                     bool
}

// subject is what the asker of the alarm is: the resource type of its audit record.
func (a questionAlarm) subject() string {
	return askerType(a.workflow)
}

// countForQuestionAlarm adds amount to a measure of the account and raises the alarm when
// the count of the window is above the line and no alarm was raised in this window. The
// first addition to a second counter, of this window, is the one that raises it, on
// whichever node. The caller going away does not end the count. It refuses nothing.
func (s *Server) countForQuestionAlarm(ctx context.Context, asker *queryAsker, measure string, amount int) {
	if amount < 1 {
		return
	}
	limit := asker.reach.QueryLimit()
	factor := questionAlarmFactor
	if measure == measureDevices {
		factor = deviceAlarmFactor
	}
	line := factor * int(limit)
	countCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	key := questionAlarmKey(measure, asker.counterID())
	count, start := s.addInWindow(countCtx, key, questionAlarmWindow, amount)
	if count <= line {
		return
	}
	raisedKey := fmt.Sprintf("%s:raised:%d", key, start.UnixMicro())
	if raised, _ := s.addInWindow(countCtx, raisedKey, questionAlarmWindow, 1); raised == 1 {
		alarm := questionAlarm{accountID: asker.accountID, tenantID: asker.tenantID,
			measure: measure, count: count, line: line, limit: limit, workflow: asker.workflow}
		s.raiseQuestionAlarm(alarm)
	}
}

// raiseQuestionAlarm logs the alarm and announces it in a tracked goroutine, as
// announceStewardTamper does. Close() waits on crossingNotifyWG. The notice is the
// controller's own, so its context carries nothing of the request.
func (s *Server) raiseQuestionAlarm(alarm questionAlarm) {
	s.logger.Warn("Unusual number of questions about the fleet",
		"asker_type", logging.SanitizeLogValue(alarm.subject()), "asker_id", logging.SanitizeLogValue(alarm.accountID),
		"tenant_id", logging.SanitizeLogValue(alarm.tenantID),
		"measure", logging.SanitizeLogValue(alarm.measure),
		"count", alarm.count,
		"line", alarm.line)
	ctx, cancel := context.WithTimeout(context.Background(), stewardTamperNotifyTimeout)
	s.crossingNotifyWG.Add(1)
	go func() {
		defer s.crossingNotifyWG.Done()
		defer cancel()
		s.announceQuestionAlarm(ctx, alarm)
	}()
}

// announceQuestionAlarm mails the administrator contacts of the tenant of the asker and
// writes the audit record with the outcome of the mail. The record has its own time limit,
// so a mail server that uses up the time of ctx does not cost the record.
func (s *Server) announceQuestionAlarm(ctx context.Context, alarm questionAlarm) {
	at := time.Now().UTC()
	outcome, source := s.notifyTenantAdmins(ctx, emailRulePlatformOnly, alarm.tenantID,
		func() bool { return true },
		func(contacts []string) notifif.Message {
			return s.composeQuestionAlarmEmail(ctx, alarm, at, contacts)
		})
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	s.recordQuestionAlarmAudit(auditCtx, alarm, outcome, source)
}

// composeQuestionAlarmEmail builds the notice. It holds no question text and no device
// names.
func (s *Server) composeQuestionAlarmEmail(ctx context.Context, alarm questionAlarm, at time.Time, contacts []string) notifif.Message {
	tenantName := alarm.tenantID
	if s.tenantManager != nil {
		if t, err := s.tenantManager.GetTenant(ctx, alarm.tenantID); err == nil && t != nil && t.Name != "" {
			tenantName = t.Name
		}
	}
	tenantName = headerSafe(tenantName)

	counted := "Questions asked"
	if alarm.measure == measureDevices {
		counted = "Target devices of the questions"
	}
	who := s.questionAlarmWording(ctx, alarm)
	body := fmt.Sprintf(`%s has made unusual use of the questions about the fleet. Its questions are not stopped.

%s: %s
Tenant: %s (%s)
Measure: %s
%s within one hour: %d
Alarm line: %d
%s: %d questions in a minute
Time: %s

The fleet.question audit records of the %s show what was asked; a question that was refused may have none. %s
`, who.one, who.label, headerSafe(who.name), tenantName, headerSafe(alarm.tenantID), alarm.measure, counted, alarm.count,
		alarm.line, who.limit, alarm.limit, at.Format(time.RFC3339), alarm.subject(), who.advice)

	return notifif.Message{
		To:      contacts,
		Subject: "Fleet question alarm in tenant " + tenantName,
		Body:    body,
	}
}

// questionAlarmWords are the parts of the notice that depend on who asked.
type questionAlarmWords struct{ one, label, name, limit, advice string }

func (s *Server) questionAlarmWording(ctx context.Context, alarm questionAlarm) questionAlarmWords {
	if alarm.workflow {
		return questionAlarmWords{"A workflow", "Workflow", alarm.accountID, "Query limit of a workflow",
			"The query limit of a workflow is fixed."}
	}
	account := alarm.accountID
	if stored, err := s.loadAccountByIDFresh(ctx, alarm.accountID); err == nil && stored != nil && stored.Username != "" {
		account = stored.Username + " (" + alarm.accountID + ")"
	}
	return questionAlarmWords{"An account", "Account", account, "Query limit of the account's roles",
		"If this use is expected, the query limit of the role can be changed; the alarm line follows it."}
}

// recordQuestionAlarmAudit writes the record of the alarm in the tenant of the asker.
// A failure is logged and goes no further.
func (s *Server) recordQuestionAlarmAudit(ctx context.Context, alarm questionAlarm, outcome string, source emailSenderSource) {
	if s.auditManager == nil {
		return
	}
	actor := business.AuditUserTypeHuman
	if alarm.workflow {
		actor = business.AuditUserTypeWorkflow
	}
	event := audit.NewEventBuilder().
		Tenant(alarm.tenantID).
		Type(business.AuditEventSecurityEvent).
		Action(questionAlarmAuditAction).
		User(alarm.accountID, actor).
		Resource(alarm.subject(), alarm.accountID, "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityCritical).
		Detail(alarm.subject()+"_id", alarm.accountID).
		Detail("measure", alarm.measure).
		Detail("count", alarm.count).
		Detail("line", alarm.line).
		Detail("query_limit", alarm.limit).
		Detail("window", questionAlarmWindow.String()).
		Detail("notification", outcome).
		Detail("sender", string(source))
	if err := s.auditManager.RecordEvent(ctx, event); err != nil {
		s.logger.Warn("Failed to record the fleet question alarm",
			"asker_type", logging.SanitizeLogValue(alarm.subject()), "asker_id", logging.SanitizeLogValue(alarm.accountID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}
