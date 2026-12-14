// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// ScriptBasicSet is the script basic set: the permissions every script version
// has, whether or not a person set a permission list on it. A version whose list
// was received (git sync, MSP share-down, import, or never edited) has exactly
// this set. Today it holds no API permission: running on the endpoint needs
// none. A later epic adds the custom DNA property write.
//
// It is the one definition of the basic set. Read it through contentBasicSet,
// which returns a copy.
var ScriptBasicSet = []string{}

// contentPermsKindScript is the Kind of a script version's permission list.
const contentPermsKindScript = "script"

// Answers of the permission list routes.
const (
	permsStateEdited   = "edited"
	permsStateReceived = "received"

	auditActionContentPermsSet = "content_permissions.set"
	maxPermsBodyBytes          = 64 << 10
	maxPermsAuditItems         = 64

	// contentPermsSource is the Source of every record the person route writes. A
	// stored entry with any other Source (a library sync writes "git-sync:...") is
	// not a person-set list.
	contentPermsSource = "content-permissions"

	// permsAuditStoreFailed is the audit code of an edit whose write failed after
	// its accepted event was stored.
	permsAuditStoreFailed = "STORE_FAILED"
)

// ContentPermissionList is the permission list a person set on one version of
// library content: existing permission ids from the RBAC registry that the
// version may use. It is stored in the owner tenant's config store under
// namespace "content-permissions-<kind>", name ContentID and scope Version, and
// counts only while ApprovalHash is the version's current approval hash.
// Revision is the compare-and-set token of the record. Only the person route
// (PUT .../versions/{version}/permissions) writes one; library sync, share and
// import never do.
type ContentPermissionList struct {
	Kind         string    `json:"kind"`
	ContentID    string    `json:"content_id"`
	Version      string    `json:"version"`
	ApprovalHash string    `json:"approval_hash"`
	Items        []string  `json:"items"`
	SetBy        string    `json:"set_by"`
	SetAt        time.Time `json:"set_at"`
	Revision     int64     `json:"revision"`
}

// contentPerms is a version's list as the controller holds it now. edited is
// true only for a valid record bound to the version's current approval hash;
// items are then its items, otherwise none. effective is items ∪ the basic set.
type contentPerms struct {
	record       *ContentPermissionList
	revision     int64
	edited       bool
	items        []string
	basic        []string
	effective    []string
	approvalHash string
}

// ScriptVersionPermissions is the body of GET and PUT
// /api/v1/scripts/{id}/versions/{version}/permissions.
type ScriptVersionPermissions struct {
	ScriptID     string   `json:"script_id"`
	Version      string   `json:"version"`
	State        string   `json:"state"`
	Items        []string `json:"items"`
	BasicSet     []string `json:"basic_set"`
	Effective    []string `json:"effective"`
	SetBy        string   `json:"set_by,omitempty"`
	SetAt        string   `json:"set_at,omitempty"`
	Revision     int64    `json:"revision"`
	ApprovalHash string   `json:"approval_hash"`
}

// SetScriptVersionPermissionsRequest is the body of the PUT route. ApprovalHash
// and Revision are the values of the caller's last read.
type SetScriptVersionPermissionsRequest struct {
	Items        []string `json:"items"`
	ApprovalHash string   `json:"approval_hash"`
	Revision     int64    `json:"revision"`
}

// contentBasicSet returns a copy of the basic set of kind.
func contentBasicSet(kind string) []string {
	if kind == contentPermsKindScript {
		return append([]string{}, ScriptBasicSet...)
	}
	return []string{}
}

// normalizePerms returns items sorted and de-duplicated, never nil.
func normalizePerms(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, it := range items {
		if !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	sort.Strings(out)
	return out
}

func contentPermsKey(kind, owner, id, version string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: owner, Namespace: "content-permissions-" + kind, Name: id, Scope: version}
}

// errPermsRecordDamaged is a record the person route wrote that does not decode
// or does not name the version it is stored under. Callers fail closed on it.
var errPermsRecordDamaged = errors.New("stored permission list is damaged")

// decodeContentPerms builds the list state of owner's version from a stored entry
// (nil when none). An entry the person route did not write (another Source, or a
// key that is not exactly owner, namespace, id and version) is not a person-set
// list: it counts as none and is logged. A route-written entry that does not
// decode, or names another kind, id or version, is errPermsRecordDamaged.
func decodeContentPerms(entry *cfgconfig.ConfigEntry, kind, owner, id, version, approvalHash string) (contentPerms, error) {
	if entry == nil {
		return permsState(nil, kind, id, version, approvalHash), nil
	}
	want := contentPermsKey(kind, owner, id, version)
	if entry.Source != contentPermsSource || entry.Key == nil || *entry.Key != *want {
		logging.ForComponent("content-permissions").Warn("Ignoring a permission list entry the person route did not write",
			"tenant_id", logging.SanitizeLogValue(owner), "id", logging.SanitizeLogValue(id),
			"version", logging.SanitizeLogValue(version), "source", logging.SanitizeLogValue(entry.Source))
		return permsState(nil, kind, id, version, approvalHash), nil
	}
	var rec ContentPermissionList
	if err := json.Unmarshal(entry.Data, &rec); err != nil {
		return contentPerms{}, fmt.Errorf("%w: %w", errPermsRecordDamaged, err)
	}
	if rec.Kind != kind || rec.ContentID != id || rec.Version != version {
		return contentPerms{}, errPermsRecordDamaged
	}
	return permsState(&rec, kind, id, version, approvalHash), nil
}

// permsState builds the list state from a record (nil when none) already known
// to name kind, id and version. A record bound to another approval hash keeps
// its revision but approves nothing.
func permsState(rec *ContentPermissionList, kind, id, version, approvalHash string) contentPerms {
	st := contentPerms{basic: contentBasicSet(kind), items: []string{}, approvalHash: approvalHash}
	if rec != nil && rec.Kind == kind && rec.ContentID == id && rec.Version == version {
		st.record, st.revision = rec, rec.Revision
		if approvalHash != "" && rec.ApprovalHash == approvalHash {
			st.edited, st.items = true, normalizePerms(rec.Items)
		}
	}
	st.effective = normalizePerms(append(append([]string{}, st.items...), st.basic...))
	return st
}

// readContentPerms reads the list of one version. A store read failure and a
// damaged record are errors; callers fail closed on them.
func readContentPerms(ctx context.Context, store cfgconfig.ConfigStore, kind, owner, id, version, approvalHash string) (contentPerms, error) {
	if store == nil {
		return permsState(nil, kind, id, version, approvalHash), nil
	}
	entry, err := store.GetConfig(ctx, contentPermsKey(kind, owner, id, version))
	if err != nil && !configMissing(err) {
		return contentPerms{}, fmt.Errorf("read permission list: %w", err)
	}
	if err != nil {
		entry = nil
	}
	return decodeContentPerms(entry, kind, owner, id, version, approvalHash)
}

// scriptVersionPerms reads the list of vs held in owner's library.
func scriptVersionPerms(ctx context.Context, store cfgconfig.ConfigStore, owner string, vs *script.VersionedScript) (contentPerms, error) {
	if vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		return contentPerms{}, errors.New("a resolved script version is required")
	}
	return readContentPerms(ctx, store, contentPermsKindScript, owner, vs.Metadata.ID,
		vs.Metadata.Version.String(), script.ScriptApprovalHash(owner, vs))
}

// beyondBasic returns the effective permissions that are not in the basic set:
// what a version may do that a received version may not. Automation never runs a
// version for which this is non-empty.
func (st contentPerms) beyondBasic() []string {
	basic := make(map[string]bool, len(st.basic))
	for _, b := range st.basic {
		basic[b] = true
	}
	out := []string{}
	for _, e := range st.effective {
		if !basic[e] {
			out = append(out, e)
		}
	}
	return out
}

// view renders the state; showSetBy is false for a list an ancestor owns.
func (st contentPerms) view(id, version string, showSetBy bool) ScriptVersionPermissions {
	v := ScriptVersionPermissions{ScriptID: id, Version: version, State: permsStateReceived,
		Items: st.items, BasicSet: st.basic, Effective: st.effective, Revision: st.revision, ApprovalHash: st.approvalHash}
	if st.edited {
		v.State = permsStateEdited
		if showSetBy {
			v.SetBy, v.SetAt = st.record.SetBy, st.record.SetAt.UTC().Format(time.RFC3339)
		}
	}
	return v
}

var errPermsChanged = errors.New("the permission list changed since it was read")

// permsNotHeldError names an added item the editor does not hold.
type permsNotHeldError struct{ item string }

func (e *permsNotHeldError) Error() string { return "editor does not hold " + e.item }

// permsAuditError is an audit event that could not be stored before the change.
type permsAuditError struct{ err error }

func (e *permsAuditError) Error() string { return e.err.Error() }

// casContentPerms stores next in owner's library when the stored revision is
// expect. check runs inside the update with the items already approved on the
// version (the stored items when bound to next.ApprovalHash, otherwise none) and
// refuses by returning an error; nothing is then stored. With a store that
// compare-and-swaps, check may run again after a lost race. A damaged stored
// record refuses the write.
func casContentPerms(ctx context.Context, store cfgconfig.ConfigStore, owner string, next ContentPermissionList, expect int64, check func(kept []string) error) (ContentPermissionList, error) {
	key := contentPermsKey(next.Kind, owner, next.ContentID, next.Version)
	err := cfgconfig.AtomicUpdate(ctx, store, key, func(cur *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
		st, err := decodeContentPerms(cur, next.Kind, owner, next.ContentID, next.Version, next.ApprovalHash)
		if err != nil {
			return nil, err
		}
		if st.revision != expect {
			return nil, errPermsChanged
		}
		if err := check(st.items); err != nil {
			return nil, err
		}
		next.Revision = expect + 1
		data, err := json.Marshal(next)
		if err != nil {
			return nil, err
		}
		return &cfgconfig.ConfigEntry{Key: key, Data: data, Format: cfgconfig.ConfigFormatJSON,
			UpdatedAt: next.SetAt, UpdatedBy: next.SetBy, Source: contentPermsSource}, nil
	})
	return next, err
}

// firstUnheldAddition returns the first item of items that is not in kept and
// that p does not hold, or "". Items already approved on the version may stay
// whoever edits; every item added must be held by the editor.
func (s *Server) firstUnheldAddition(p *Principal, kept, items []string) string {
	approved := make(map[string]bool, len(kept))
	for _, k := range kept {
		approved[k] = true
	}
	for _, it := range items {
		if !approved[it] && !s.hasPermission(p, it) {
			return it
		}
	}
	return ""
}

// permsRefusal is an answer the permission list routes give instead of a list.
type permsRefusal struct {
	status        int
	message, code string
}

var (
	refusePermsLibraryUnavailable = &permsRefusal{http.StatusServiceUnavailable, "Script library not available", "SERVICE_UNAVAILABLE"}
	refusePermsVersionNotFound    = &permsRefusal{http.StatusNotFound, "Script version not found", "NOT_FOUND"}
)

// scriptPermsLibrary returns the tenant script library the permission list routes
// read, or the refusal when the controller has none.
func (s *Server) scriptPermsLibrary() (*script.TenantScriptRepository, *permsRefusal) {
	repo, isTenantLib := s.ScriptRepository().(*script.TenantScriptRepository)
	if !isTenantLib || repo == nil || s.tenantManager == nil {
		return nil, refusePermsLibraryUnavailable
	}
	return repo, nil
}

// scriptPermsChain returns the libraries a version is resolved from: the caller's
// library chain up its ancestors (inherited, GET) or only the caller's own library
// (PUT), or the refusal when the chain cannot be built.
func (s *Server) scriptPermsChain(r *http.Request, own string, inherited bool) ([]string, *permsRefusal) {
	chain := []string{own}
	if !inherited {
		return chain, nil
	}
	path, err := s.tenantManager.GetTenantPath(r.Context(), own)
	if err == nil && len(path) > 0 {
		chain, err = tenant.LibraryChain(r.Context(), s.tenantManager, own, path[0])
	}
	if err != nil {
		s.logger.Error("Permission list: library chain failed", "error", logging.SanitizeLogValue(err.Error()))
		return nil, refusePermsLibraryUnavailable
	}
	return chain, nil
}

// scriptPermsVersion reads the version named by the route from the caller's
// library chain (GET) or the caller's own library (PUT), or returns the refusal.
func (s *Server) scriptPermsVersion(r *http.Request, own string, inherited bool) (*script.VersionedScript, string, *permsRefusal) {
	repo, refusal := s.scriptPermsLibrary()
	if refusal != nil {
		return nil, "", refusal
	}
	id, version := mux.Vars(r)["id"], mux.Vars(r)["version"]
	if !scriptRefCanExist(id, version) {
		return nil, "", refusePermsVersionNotFound
	}
	chain, refusal := s.scriptPermsChain(r, own, inherited)
	if refusal != nil {
		return nil, "", refusal
	}
	vs, owner, err := repo.ResolveInherited(r.Context(), chain, id, version)
	if err != nil && !errors.Is(err, script.ErrScriptNotFound) && !configMissing(err) {
		s.logger.Error("Permission list: script lookup failed", "error", logging.SanitizeLogValue(err.Error()))
		return nil, "", refusePermsLibraryUnavailable
	}
	if err != nil || !hasVersion(vs, version) {
		return nil, "", refusePermsVersionNotFound
	}
	return vs, owner, nil
}

// handleGetScriptVersionPermissions handles
// GET /api/v1/scripts/{id}/versions/{version}/permissions: the list of a version
// resolved from the caller's tenant library up its ancestors. Who set the list of
// a version an ancestor owns is not shown.
func (s *Server) handleGetScriptVersionPermissions(w http.ResponseWriter, r *http.Request) {
	own, hasTenant := callerOwnTenant(r.Context())
	if !hasTenant {
		s.writeErrorResponse(w, http.StatusForbidden, "No tenant scope", "NO_TENANT_SCOPE")
		return
	}
	vs, owner, refusal := s.scriptPermsVersion(r, own, true)
	if refusal != nil {
		s.writeErrorResponse(w, refusal.status, refusal.message, refusal.code)
		return
	}
	st, err := scriptVersionPerms(r.Context(), s.PrivilegeStore(), owner, vs)
	if err != nil {
		s.logger.Error("Permission list could not be read", "error", logging.SanitizeLogValue(err.Error()))
		if errors.Is(err, errPermsRecordDamaged) {
			s.writeErrorResponse(w, http.StatusInternalServerError, "Permission list could not be read", "INTERNAL_ERROR")
			return
		}
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Permission list not available", "SERVICE_UNAVAILABLE")
		return
	}
	s.writeSuccessResponse(w, st.view(vs.Metadata.ID, vs.Metadata.Version.String(), owner == own))
}

// permsEdit is one PUT attempt, as audited. revision is the revision the request
// expected (-1 before the body was read).
type permsEdit struct {
	owner, id, version, approvalHash string
	actor                            *Principal
	items                            []string
	revision                         int64
}

// auditPermsItems renders at most maxPermsAuditItems items for an audit detail.
func auditPermsItems(items []string) string {
	if len(items) <= maxPermsAuditItems {
		return strings.Join(items, ",")
	}
	return strings.Join(items[:maxPermsAuditItems], ",") + fmt.Sprintf(",...(+%d more)", len(items)-maxPermsAuditItems)
}

// recordPermsEditAudit stores the audit event of an accepted (code "") or refused
// edit, or of a write that failed after its accepted event (permsAuditStoreFailed),
// and returns its error.
func (s *Server) recordPermsEditAudit(ctx context.Context, e permsEdit, code, item string) error {
	if s.auditManager == nil {
		return errors.New("audit manager not configured")
	}
	result := business.AuditResultSuccess
	switch code {
	case "":
	case permsAuditStoreFailed:
		result = business.AuditResultError
	default:
		result = business.AuditResultDenied
	}
	b := audit.NewEventBuilder().
		Tenant(e.owner).
		Type(business.AuditEventConfiguration).
		Action(auditActionContentPermsSet).
		User(e.actor.ID, business.AuditUserTypeHuman).
		Resource("script_permissions", logging.SanitizeLogValue(e.id), "").
		Result(result).
		Severity(business.AuditSeverityHigh).
		Detail("kind", contentPermsKindScript).
		Detail("id", logging.SanitizeLogValue(e.id)).
		Detail("version", logging.SanitizeLogValue(e.version)).
		Detail("approval_hash", logging.SanitizeLogValue(e.approvalHash)).
		Detail("items", logging.SanitizeLogValue(auditPermsItems(e.items))).
		Detail("item_count", len(e.items)).
		Detail("revision", e.revision).
		Detail("actor", logging.SanitizeLogValue(e.actor.ID))
	if code != "" {
		b = b.Detail("code", code)
	}
	if item != "" {
		b = b.Detail("item", logging.SanitizeLogValue(item))
	}
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	return s.auditManager.RecordEventDurable(auditCtx, b)
}

// refusePermsEdit audits a refused edit and answers it; an audit that cannot be
// stored answers AUDIT_UNAVAILABLE instead.
func (s *Server) refusePermsEdit(w http.ResponseWriter, r *http.Request, e permsEdit, status int, message, code, item string) {
	if err := s.recordPermsEditAudit(r.Context(), e, code, item); err != nil {
		s.writeAuditFailure(w, auditActionContentPermsSet, err)
		return
	}
	s.writeErrorResponse(w, status, message, code)
}

// decodePermsRequest decodes the PUT body, or returns the refusal.
func decodePermsRequest(w http.ResponseWriter, r *http.Request) (SetScriptVersionPermissionsRequest, *permsRefusal) {
	var req SetScriptVersionPermissionsRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPermsBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Revision < 0 {
		return req, &permsRefusal{http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST"}
	}
	if req.ApprovalHash == "" {
		return req, &permsRefusal{http.StatusBadRequest, "approval_hash is required", "MISSING_FIELDS"}
	}
	return req, nil
}

// handlePutScriptVersionPermissions handles
// PUT /api/v1/scripts/{id}/versions/{version}/permissions. A person sets the list
// of a version in the caller's own library. Every item added relative to the list
// approved on that version must be held by the editor; approved items may stay.
// Every refused edit of an authenticated caller with a tenant is audited before
// the answer; an accepted one is audited before the change, and a write that
// fails after that event gets a failure event.
func (s *Server) handlePutScriptVersionPermissions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	own, hasTenant := callerOwnTenant(r.Context())
	if !hasTenant {
		s.writeErrorResponse(w, http.StatusForbidden, "No tenant scope", "NO_TENANT_SCOPE")
		return
	}
	e := permsEdit{owner: own, id: mux.Vars(r)["id"], version: mux.Vars(r)["version"], actor: p, items: []string{}, revision: -1}
	refuse := func(rf *permsRefusal) { s.refusePermsEdit(w, r, e, rf.status, rf.message, rf.code, "") }
	if !isHumanChannel(p.Channel) {
		refuse(&permsRefusal{http.StatusForbidden, "Insufficient permissions", "INSUFFICIENT_PERMISSIONS"})
		return
	}
	store := s.PrivilegeStore()
	if store == nil {
		refuse(&permsRefusal{http.StatusServiceUnavailable, "Permission list not available", "SERVICE_UNAVAILABLE"})
		return
	}
	vs, owner, refusal := s.scriptPermsVersion(r, own, false)
	if refusal != nil {
		refuse(refusal)
		return
	}
	e.owner, e.id, e.version, e.approvalHash = owner, vs.Metadata.ID, vs.Metadata.Version.String(), script.ScriptApprovalHash(owner, vs)
	req, refusal := decodePermsRequest(w, r)
	if refusal != nil {
		refuse(refusal)
		return
	}
	e.items, e.revision = normalizePerms(req.Items), req.Revision
	if refusal = permsEditRefusal(e, req); refusal != nil {
		refuse(refusal)
		return
	}
	s.storePermsEdit(w, r, store, e)
}

// permsEditRefusal checks a decoded edit against the version it names: the
// request must carry the version's current approval hash, and every item must be
// a known permission. It returns the refusal, or nil.
func permsEditRefusal(e permsEdit, req SetScriptVersionPermissionsRequest) *permsRefusal {
	if e.approvalHash == "" || req.ApprovalHash != e.approvalHash {
		return &permsRefusal{http.StatusConflict, "The script version changed; read it again", "VERSION_CHANGED"}
	}
	for _, it := range e.items {
		if !isKnownPermission(it) {
			return &permsRefusal{http.StatusUnprocessableEntity, "The list names an id that is not a known permission", "PERMISSIONS_NOT_SETTABLE"}
		}
	}
	return nil
}

// storePermsEdit runs the compare-and-set of an edit and answers it. The accepted
// event is stored once, before the write; a step re-run after a lost race does not
// store it again. Any failure after it is followed by a refused or failed event, so
// the trail shows a success only next to a stored write.
func (s *Server) storePermsEdit(w http.ResponseWriter, r *http.Request, store cfgconfig.ConfigStore, e permsEdit) {
	next := ContentPermissionList{Kind: contentPermsKindScript, ContentID: e.id, Version: e.version,
		ApprovalHash: e.approvalHash, Items: e.items, SetBy: e.actor.ID, SetAt: time.Now().UTC()}
	accepted := false
	stored, err := casContentPerms(r.Context(), store, e.owner, next, e.revision, func(kept []string) error {
		if item := s.firstUnheldAddition(e.actor, kept, e.items); item != "" {
			return &permsNotHeldError{item: item}
		}
		if accepted {
			return nil
		}
		if err := s.recordPermsEditAudit(r.Context(), e, "", ""); err != nil {
			return &permsAuditError{err: err}
		}
		accepted = true
		return nil
	})
	var notHeld *permsNotHeldError
	var auditErr *permsAuditError
	switch {
	case err == nil:
	case errors.Is(err, errPermsChanged):
		s.refusePermsEdit(w, r, e, http.StatusConflict, "The permission list changed; read it again", "PERMISSIONS_CHANGED", "")
		return
	case errors.As(err, &notHeld):
		s.refusePermsEdit(w, r, e, http.StatusForbidden,
			fmt.Sprintf("cannot add permission %q: caller does not hold it", notHeld.item), "INSUFFICIENT_PERMISSIONS", notHeld.item)
		return
	case errors.As(err, &auditErr):
		s.writeAuditFailure(w, auditActionContentPermsSet, auditErr.err)
		return
	default:
		s.logger.Error("Failed to store permission list", "error", logging.SanitizeLogValue(err.Error()))
		s.refusePermsEdit(w, r, e, http.StatusInternalServerError, "Failed to store permission list", permsAuditStoreFailed, "")
		return
	}
	st := permsState(&stored, contentPermsKindScript, e.id, e.version, e.approvalHash)
	s.writeSuccessResponse(w, st.view(e.id, e.version, true))
}
