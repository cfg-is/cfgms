// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Query sets: the shipped sets of features/controller/osquery and the custom
// sets of a tenant, and the passkey ceremony that opens a risky table for a set.
// The set of a role is stored here and in handlers_rbac.go; the query workspace
// that follows enforces the sets.

const (
	querySetMaxBody = 64 << 10
	// maxQuerySetsPerTenant bounds the custom sets of one tenant.
	maxQuerySetsPerTenant = 200
	// roleChangeTimeout bounds a store write that no longer depends on the request.
	roleChangeTimeout = 30 * time.Second

	querySetAuditCreate = "query_set.create"
	querySetAuditUpdate = "query_set.update"
	querySetAuditDelete = "query_set.delete"
	querySetAuditOpen   = "query_set.open_table"
	// querySetAuditOpenFailure is the action of an opening assertion by a software
	// authenticator that did not verify.
	querySetAuditOpenFailure = "query_set.open_table.failure"
	roleQuerySetAudit        = "role.query_set_change"

	querySetResourceType = "query_set"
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
	// Openings are the risky tables a person opened for the set; absent when there are none.
	Openings []QuerySetOpeningInfo `json:"openings,omitempty"`
}

// QuerySetOpeningInfo is the opening of one risky table. A set of a tenant above the
// caller's names only the table and whether the opening is usable.
type QuerySetOpeningInfo struct {
	Table string `json:"table"`
	// OpenedBy is the account ID of the person, OpenedByName the username when the
	// account exists.
	OpenedBy     string     `json:"opened_by,omitempty"`
	OpenedByName string     `json:"opened_by_name,omitempty"`
	OpenedAt     *time.Time `json:"opened_at,omitempty"`
	// Usable is false when a steward refuses the opening; Reason says why.
	Usable bool   `json:"usable"`
	Reason string `json:"reason,omitempty"`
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

// openingRefusal says why a steward refuses the opening of a set of tenantID, and ""
// when the controller knows no reason. It returns the account of the person who opened
// the table when it exists.
func (s *Server) openingRefusal(ctx context.Context, tenantID string, opening business.QuerySetOpening) (*account, string, error) {
	acct, err := s.loadAccountByIDFresh(ctx, opening.OpenedBy)
	switch {
	case err != nil:
		return nil, "", err
	case acct == nil:
		return nil, "the account of the person who opened the table is deleted", nil
	case acct.Disabled:
		return acct, "the account of the person who opened the table is disabled", nil
	case !s.accountHoldsTableOpening(ctx, acct, tenantID):
		return acct, "the person who opened the table does not hold " + OpenRiskyTableGrant + " for the tenant of the set", nil
	}
	// A view that cannot resolve the policy holds no software credential.
	permitted, _ := s.permittedAccountView(ctx, acct)
	if registeredCredential(permitted, opening.CredentialID) == nil {
		return acct, "the passkey that signed the opening is not registered, or the software authenticator policy does not permit it", nil
	}
	return acct, "", nil
}

// usableOpenings returns set with only the openings a steward accepts. osquery.Effective
// of the result holds no risky table that a steward refuses for its opening.
func (s *Server) usableOpenings(ctx context.Context, set *business.QuerySet) (*business.QuerySet, error) {
	usable := *set
	usable.Openings = nil
	for _, opening := range set.Openings {
		_, refusal, err := s.openingRefusal(ctx, set.TenantID, opening)
		if err != nil {
			return nil, err
		}
		if refusal == "" {
			usable.Openings = append(usable.Openings, opening)
		}
	}
	return &usable, nil
}

// openingInfo describes one opening of a set of tenantID.
func (s *Server) openingInfo(ctx context.Context, tenantID string, opening business.QuerySetOpening) QuerySetOpeningInfo {
	info := QuerySetOpeningInfo{Table: opening.Table, OpenedBy: opening.OpenedBy, OpenedAt: &opening.OpenedAt}
	acct, refusal, err := s.openingRefusal(ctx, tenantID, opening)
	if err != nil {
		s.logger.Error("Failed to check the opening of a table", "error", logging.SanitizeLogValue(err.Error()))
		refusal = "the account of the person who opened the table could not be read"
	}
	if acct != nil {
		info.OpenedByName = acct.Username
	}
	info.Usable, info.Reason = refusal == "", refusal
	return info
}

// querySetInfo shows what a set grants now (osquery.Effective).
func (s *Server) querySetInfo(ctx context.Context, stored *business.QuerySet, readOnly bool) QuerySetInfo {
	set := osquery.Effective(stored)
	info := QuerySetInfo{
		ID: set.ID, TenantID: set.TenantID, Name: set.Name, Description: set.Description,
		FactKinds: append([]string{}, set.FactKinds...), Tables: append([]string{}, set.Tables...),
		AllowRaw: set.AllowRaw, Version: set.Version, ReadOnly: readOnly,
	}
	for _, opening := range set.Openings {
		info.Openings = append(info.Openings, s.openingInfo(ctx, set.TenantID, opening))
	}
	if !readOnly {
		info.CreatedAt, info.UpdatedAt = &set.CreatedAt, &set.UpdatedAt
	}
	return info
}

// inheritedQuerySetInfo shows a set of a tenant above the caller's: what is needed to
// choose it for a role, and nothing else of that tenant.
func (s *Server) inheritedQuerySetInfo(ctx context.Context, stored *business.QuerySet) QuerySetInfo {
	info := s.querySetInfo(ctx, stored, true)
	info.Version = 0
	for i, opening := range info.Openings {
		info.Openings[i] = QuerySetOpeningInfo{Table: opening.Table, Usable: opening.Usable}
	}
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
	server *Server
	read   *tenantReadScope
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
	return &querySetReadScope{s, read, above, append([]string{tenantID}, read.CrossingTenants()...)}, true
}

// info returns what the caller sees of a stored set, and false for a set it does not see.
func (q *querySetReadScope) info(ctx context.Context, set *business.QuerySet) (QuerySetInfo, bool) {
	switch {
	case slices.Contains(q.above, set.TenantID):
		return q.server.inheritedQuerySetInfo(ctx, set), true
	case slices.Contains(q.direct, set.TenantID) && !q.read.Skips(set.TenantID):
		return q.server.querySetInfo(ctx, set, false), true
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
		infos = append(infos, s.querySetInfo(r.Context(), set, true))
	}
	seen := map[string]bool{}
	for _, listTenant := range slices.Concat(scope.above, scope.direct) {
		sets, err := store.ListQuerySets(r.Context(), listTenant)
		if err != nil {
			s.querySetFailure(w, "Failed to list query sets", err)
			return
		}
		for _, set := range sets {
			if info, shown := scope.info(r.Context(), set); shown && !seen[set.ID] {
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
		s.writeSuccessResponse(w, s.querySetInfo(r.Context(), set, true))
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
	info, shown := scope.info(r.Context(), set)
	if !shown && s.isWithinTenantScope(r.Context(), callerTenantFilter(r.Context()), set.TenantID) { //architecture:allow-root-scope -- unrestricted callers keep global scope; a boundary-subject root caller was decided by authorizeCrossingRead above
		info, shown = s.querySetInfo(r.Context(), set, false), true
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
	// RiskyTables are the tables a person may open for a set.
	RiskyTables []queryRiskyTableInfo `json:"risky_tables"`
}

// queryRiskInfo is one risk of a table and the platforms that have it.
type queryRiskInfo struct {
	Platforms []string `json:"platforms"`
	Reason    string   `json:"reason"`
}

type queryRiskyTableInfo struct {
	Name  string          `json:"name"`
	Risks []queryRiskInfo `json:"risks"`
	// ClosedOn lists the platforms that have the table and on which it is closed.
	ClosedOn []string `json:"closed_on"`
}

func queryRiskInfos(risks []osquery.TableRisk) []queryRiskInfo {
	infos := []queryRiskInfo{}
	for _, risk := range risks {
		infos = append(infos, queryRiskInfo(risk))
	}
	return infos
}

func queryRiskyTableInfos() []queryRiskyTableInfo {
	var infos []queryRiskyTableInfo
	for _, table := range osquery.RiskyTables() {
		infos = append(infos, queryRiskyTableInfo{
			Name: table.Name, Risks: queryRiskInfos(table.Risks), ClosedOn: append([]string{}, table.ClosedOn...),
		})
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
			// A stored kind has no query and is read for every platform.
			if _, live := kind.Live[platform]; live || kind.Source == osquery.FactStored {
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
	ev.details["openings_removed"] = notIn(openingTables(previous.Openings), openingTables(next.Openings))
	return ev
}

func openingTables(openings []business.QuerySetOpening) []string {
	tables := []string{}
	for _, opening := range openings {
		tables = append(tables, opening.Table)
	}
	return tables
}

// keptOpenings returns the openings of the stored set that an update to tables keeps:
// those of a table that is in the stored set and in tables. An update makes none.
func keptOpenings(stored *business.QuerySet, tables []string) []business.QuerySetOpening {
	var kept []business.QuerySetOpening
	for _, opening := range stored.Openings {
		if slices.Contains(stored.Tables, opening.Table) && slices.Contains(tables, opening.Table) {
			kept = append(kept, opening)
		}
	}
	return kept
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
	case err != nil:
		s.querySetFailure(w, "Failed to save query set", err)
	default:
		s.writeResponse(w, status, s.querySetInfo(r.Context(), set, false))
	}
}

// newQuerySetTenant returns the tenant that owns a set to be created: requested, or the
// tenant of the session, which for a root caller is the root tenant. It writes the
// refusal and returns false when the caller may not create there or the tenant holds
// the most sets it may.
func (s *Server) newQuerySetTenant(w http.ResponseWriter, r *http.Request, store business.RBACStore, requested string) (string, bool) {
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
	held, err := store.ListQuerySets(r.Context(), tenantID)
	if err != nil {
		s.querySetFailure(w, "Failed to list query sets", err)
		return "", false
	}
	if len(held) >= maxQuerySetsPerTenant {
		s.writeErrorResponse(w, http.StatusConflict,
			"A tenant holds at most "+strconv.Itoa(maxQuerySetsPerTenant)+" query sets; delete one that no role uses", "QUERY_SET_LIMIT")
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
	if set.TenantID, ok = s.newQuerySetTenant(w, r, store, request.TenantID); !ok {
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
	set.Openings = keptOpenings(existing, set.Tables)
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

var tableOpeningCeremony = passkeyCeremony{
	name:          "Table opening",
	keyPrefix:     "query-set-open:",
	failureAction: querySetAuditOpenFailure,
	needsSession:  "Opening a table requires a cookie-authenticated web session",
	noSession:     "No active opening session; call begin first",
	noSessionCode: "NO_ACTIVE_OPENING_SESSION",
	expired:       "Opening session expired; restart with begin",
}

// querySetOpenBeginRequest names the version of the set the person looked at.
type querySetOpenBeginRequest struct {
	Version int64 `json:"version"`
}

// querySetRef names the query set of a table opening.
type querySetRef struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Name     string `json:"name"`
	Version  int64  `json:"version"`
}

// QuerySetOpenBeginResponse is what a person is shown, and signs, to open a table.
type QuerySetOpenBeginResponse struct {
	Assertion *protocol.CredentialAssertion `json:"assertion"`
	Envelope  OperatorPayloadSignedEnvelope `json:"envelope"`
	Table     string                        `json:"table"`
	Risks     []queryRiskInfo               `json:"risks"`
	ClosedOn  []string                      `json:"closed_on"`
	QuerySet  querySetRef                   `json:"query_set"`
}

// tableOpening is one call of the ceremony: the person and the store of the sets.
type tableOpening struct {
	principal *Principal
	sessID    string
	acct      *account
	store     business.RBACStore
}

// tableOpeningCaller checks that a person with a web session calls. It writes the
// response and returns false otherwise.
func (s *Server) tableOpeningCaller(w http.ResponseWriter, r *http.Request) (*tableOpening, bool) {
	if s.getWebAuthn() == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "WebAuthn not configured", "WEBAUTHN_NOT_CONFIGURED")
		return nil, false
	}
	if _, ok := s.humanApprover(w, r); !ok {
		return nil, false
	}
	principal, sessID, acct, ok := s.ceremonyAccount(w, r, tableOpeningCeremony)
	if !ok {
		return nil, false
	}
	store, ok := s.querySetStore(w)
	if !ok {
		return nil, false
	}
	return &tableOpening{principal: principal, sessID: sessID, acct: acct, store: store}, true
}

// openableSet loads the set of the path and checks that the caller may open the table
// of the path for it. It writes the response and returns false otherwise.
func (s *Server) openableSet(w http.ResponseWriter, r *http.Request, o *tableOpening) (*business.QuerySet, string, bool) {
	set, ok := s.loadQuerySetForWrite(w, r, o.store, mux.Vars(r)["id"])
	if !ok {
		return nil, "", false
	}
	if !s.accountHoldsTableOpening(r.Context(), o.acct, set.TenantID) {
		s.writeErrorResponse(w, http.StatusForbidden, "Insufficient permissions", "FORBIDDEN")
		return nil, "", false
	}
	table := mux.Vars(r)["table"]
	if err := osquery.CheckOpenable(table); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_QUERY_SET")
		return nil, "", false
	}
	return set, table, true
}

// querySetAtVersion writes 409 and returns false when set does not have the version.
func (s *Server) querySetAtVersion(w http.ResponseWriter, set *business.QuerySet, version int64) bool {
	if set.Version != version {
		s.writeErrorResponse(w, http.StatusConflict, "Query set was changed; read it again", "VERSION_CONFLICT")
		return false
	}
	return true
}

// tableNotOpen writes 409 and returns false when the set has a usable opening of table.
func (s *Server) tableNotOpen(w http.ResponseWriter, r *http.Request, set *business.QuerySet, table string) bool {
	usable, err := s.usableOpenings(r.Context(), set)
	if err != nil {
		s.querySetFailure(w, "Failed to check the openings of the query set", err)
		return false
	}
	if usable.Opening(table) != nil {
		s.writeErrorResponse(w, http.StatusConflict, "The table is open for this query set", "TABLE_ALREADY_OPEN")
		return false
	}
	return true
}

// tableOpeningEnvelope is the envelope a person signs to open table for set.
func tableOpeningEnvelope(set *business.QuerySet, table, nonce string, expiresAt time.Time) (operatorpayload.Envelope, [32]byte, error) {
	envelope, err := operatorpayload.TableOpeningEnvelope(operatorpayload.TableOpening{
		TenantID: set.TenantID, QuerySetID: set.ID, Table: table,
	}, nonce, expiresAt)
	if err != nil {
		return operatorpayload.Envelope{}, [32]byte{}, err
	}
	hash, err := operatorpayload.ChallengeHash(envelope)
	return envelope, hash, err
}

// newTableOpeningChallenge issues the assertion options over a new opening envelope and
// keeps the pending state. It writes the response and returns false on failure.
func (s *Server) newTableOpeningChallenge(w http.ResponseWriter, r *http.Request, o *tableOpening, set *business.QuerySet, table string) (*protocol.CredentialAssertion, operatorpayload.Envelope, bool) {
	var none operatorpayload.Envelope
	permitted, _ := s.permittedAccountView(r.Context(), o.acct)
	if len(permitted.Credentials) == 0 {
		s.writeErrorResponse(w, http.StatusConflict,
			"No WebAuthn credentials registered; enroll a passkey first", "NO_CREDENTIALS")
		return nil, none, false
	}
	nonce, err := generateOperatorPayloadSignNonce()
	if err != nil {
		s.querySetFailure(w, "Failed to generate nonce", err)
		return nil, none, false
	}
	// Whole seconds in UTC, so the stored expiry rebuilds the same bytes.
	expiresAt := time.Now().Add(operatorpayload.TableOpeningCeremonyTTL).UTC().Truncate(time.Second)
	envelope, hash, err := tableOpeningEnvelope(set, table, nonce, expiresAt)
	if err != nil {
		s.querySetFailure(w, "Failed to build the table opening", err)
		return nil, none, false
	}
	assertion, data, err := s.getWebAuthn().BeginLogin(buildWebauthnUser(permitted),
		webauthn.WithUserVerification(protocol.VerificationRequired),
		webauthn.WithChallenge(hash[:]))
	if err != nil {
		s.querySetFailure(w, "Failed to begin the opening ceremony", err)
		return nil, none, false
	}
	if out := s.putPayloadSignSession(r.Context(), tableOpeningCeremony.sessionKey(o.sessID), &operatorPayloadSignSession{
		data: *data, expires: time.Now().Add(webAuthnSessionTTL), accountID: o.principal.ID,
		envelope: envelope, hash: hash, version: set.Version,
	}); out != ceremonyOK {
		s.writeCeremonyUnavailable(w)
		return nil, none, false
	}
	return assertion, envelope, true
}

// handleOpenTableBegin handles POST /api/v1/rbac/query-sets/{id}/tables/{table}/open/begin.
func (s *Server) handleOpenTableBegin(w http.ResponseWriter, r *http.Request) {
	o, ok := s.tableOpeningCaller(w, r)
	if !ok {
		return
	}
	var request querySetOpenBeginRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, querySetMaxBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return
	}
	set, table, ok := s.openableSet(w, r, o)
	if !ok || !s.querySetAtVersion(w, set, request.Version) || !s.tableNotOpen(w, r, set, table) {
		return
	}
	assertion, envelope, ok := s.newTableOpeningChallenge(w, r, o, set, table)
	if !ok {
		return
	}
	closedOn := []string{}
	for _, risky := range osquery.RiskyTables() {
		if risky.Name == table {
			closedOn = append(closedOn, risky.ClosedOn...)
		}
	}
	s.writeResponse(w, http.StatusOK, QuerySetOpenBeginResponse{
		Assertion: assertion, Envelope: toSignedEnvelopeView(envelope), Table: table,
		Risks: queryRiskInfos(osquery.RisksOf(table)), ClosedOn: closedOn,
		QuerySet: querySetRef{ID: set.ID, TenantID: set.TenantID, Name: set.Name, Version: set.Version},
	})
}

// handleOpenTableFinish handles POST /api/v1/rbac/query-sets/{id}/tables/{table}/open/finish.
// The body is the assertion. The envelope is rebuilt from the set and the table of the
// path as they are now, and the set must have the version it had at begin.
func (s *Server) handleOpenTableFinish(w http.ResponseWriter, r *http.Request) {
	o, ok := s.tableOpeningCaller(w, r)
	if !ok {
		return
	}
	pending, ok := s.takeCeremonySession(w, r, tableOpeningCeremony, o.sessID, o.principal.ID)
	if !ok {
		return
	}
	ipKey := s.clientIPKey(r)
	if s.finishThrottled(w, o.sessID, ipKey) {
		return
	}
	fail := func(status int, msg, code string) {
		s.recordSignFailures(o.sessID, ipKey)
		s.writeErrorResponse(w, status, msg, code)
	}
	set, table, ok := s.openableSet(w, r, o)
	if !ok || !s.querySetAtVersion(w, set, pending.version) {
		return
	}
	envelope, hash, err := tableOpeningEnvelope(set, table, pending.envelope.Nonce, pending.envelope.ExpiresAt)
	if err != nil || hash != pending.hash {
		fail(http.StatusConflict, "The opening differs from the one of begin; restart with begin", "TABLE_OPENING_CHANGED")
		return
	}
	verified, ok := s.verifyCeremonyAssertion(w, r, tableOpeningCeremony, o.acct, o.principal.ID, envelope, fail)
	if !ok {
		return
	}
	s.persistAdvancedSignCount(r.Context(), o.acct, verified.credential.ID, verified.newCount, o.principal.ID, "Table opening finish")
	opening := business.QuerySetOpening{
		Table: table, OpenedBy: o.acct.ID, OpenedAt: time.Now().UTC(),
		Nonce: envelope.Nonce, ExpiresAt: envelope.ExpiresAt, CredentialID: verified.credential.ID,
		AuthenticatorData: verified.proof.AuthenticatorData, ClientDataJSON: verified.proof.ClientDataJSON,
		Signature: verified.proof.Signature,
	}
	next := withOpening(set, opening)
	s.saveQuerySet(w, r, o.store, next, tableOpeningEvent(next, o.acct, opening), http.StatusOK)
}

// withOpening returns the next version of set, which holds the table of opening and that
// opening in place of an earlier one.
func withOpening(set *business.QuerySet, opening business.QuerySetOpening) *business.QuerySet {
	next := *set
	next.Tables = append([]string{}, set.Tables...)
	if !slices.Contains(next.Tables, opening.Table) {
		next.Tables = append(next.Tables, opening.Table)
		slices.Sort(next.Tables)
	}
	next.Openings = slices.DeleteFunc(slices.Clone(set.Openings),
		func(o business.QuerySetOpening) bool { return o.Table == opening.Table })
	next.Openings = append(next.Openings, opening)
	next.Version, next.UpdatedAt = set.Version+1, opening.OpenedAt
	return &next
}

// tableOpeningEvent is the audit event of the opening of a table by signer.
func tableOpeningEvent(set *business.QuerySet, signer *account, opening business.QuerySetOpening) querySetAuditEvent {
	ev := querySetEvent(querySetAuditOpen, set)
	reasons, platforms := []string{}, []string{}
	for _, risk := range osquery.RisksOf(opening.Table) {
		reasons = append(reasons, risk.Reason)
		platforms = append(platforms, risk.Platforms...)
	}
	slices.Sort(platforms)
	ev.details["table"] = opening.Table
	ev.details["reasons"] = reasons
	ev.details["platforms"] = slices.Compact(platforms)
	maps.Copy(ev.details, softwareAuthenticatorAuditDetails(signer, opening.CredentialID))
	return ev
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

// handleDeleteQuerySet handles DELETE /api/v1/rbac/query-sets/{id}. A set that
// a role uses is not deleted. A role that is given the set while it is deleted
// keeps an ID without a set, which grants nothing.
func (s *Server) handleDeleteQuerySet(w http.ResponseWriter, r *http.Request) {
	store, ok := s.querySetStore(w)
	if !ok {
		return
	}
	set, ok := s.loadQuerySetForWrite(w, r, store, mux.Vars(r)["id"])
	if !ok {
		return
	}
	all, visible, err := s.rolesUsingQuerySet(r, store, set.ID)
	if err != nil {
		s.querySetFailure(w, "Failed to check the roles of the query set", err)
		return
	}
	if all > 0 {
		s.writeErrorResponse(w, http.StatusConflict,
			"Query set is in use by "+strconv.Itoa(visible)+" role(s) in your scope", "QUERY_SET_IN_USE")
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

// authorizeRoleQuerySet reports whether a role of roleTenant may name the set:
// no set (the role keeps or gets its default), a shipped set, or a custom set of
// that tenant or of a tenant above it. A set of any other tenant is refused with the text of a set that does not exist.
func (s *Server) authorizeRoleQuerySet(w http.ResponseWriter, r *http.Request, id, roleTenant string) bool {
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
	if err != nil || (set.TenantID != roleTenant && !s.tenantSubtreeContains(r.Context(), set.TenantID, roleTenant)) {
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
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, querySetMaxBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || request.QuerySetID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "query_set_id is required", "INVALID_QUERY_SET")
		return
	}
	if _, ok := s.requireRoleJustification(w, r); !ok {
		return
	}
	roleID := mux.Vars(r)["id"]
	role, ok := s.loadRoleForWrite(w, r, roleID, callerTenantFilter(r.Context()), "modified")
	if !ok {
		return
	}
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

// changeRole runs write on a stored role as writeRoleWithQuerySet does, and writes every
// refusal and failure, with message for the 500. It reports whether the change was made.
func (s *Server) changeRole(w http.ResponseWriter, r *http.Request, message string, role *common.Role, previous, next string,
	write func(context.Context) error) bool {
	made, err := s.writeRoleWithQuerySet(w, r, role.TenantId, role.Id, previous, next, write)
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
// of roleChangeContext. When next names a set and is not previous (empty for a new
// role), the change of the set needs a justification and a person, and is audited
// first. It reports false when a response was written.
func (s *Server) writeRoleWithQuerySet(w http.ResponseWriter, r *http.Request, tenantID, roleID, previous, next string,
	write func(context.Context) error) (bool, error) {
	if next == "" || next == previous {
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
	return s.auditedChange(w, r, querySetAuditEvent{roleQuerySetAudit, tenantID, "role", roleID, map[string]any{
		"previous_query_set": previous, "new_query_set": next, "justification": justification,
	}}, write)
}
