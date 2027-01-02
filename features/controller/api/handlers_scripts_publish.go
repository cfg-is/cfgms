// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// auditActionScriptPublish is the audit action of a script version publish.
const auditActionScriptPublish = "script.publish"

// maxPublishBodyBytes bounds the publish request body.
const maxPublishBodyBytes = 8 << 20

// scriptPublisher is implemented by the tenant script repository: the one
// server-side writer of the library.
type scriptPublisher interface {
	Publish(ctx context.Context, tenantID string, in script.PublishInput, opts script.PublishOptions) (script.PublishResult, error)
}

// ScriptPublishResponse is the body of a successful script publish.
type ScriptPublishResponse struct {
	ScriptID     string `json:"script_id"`
	Version      string `json:"version"`
	ContentHash  string `json:"content_hash"`
	ApprovalHash string `json:"approval_hash"`
	Created      bool   `json:"created"`
}

// publishDeps returns the wired writer and the caller's own tenant, or writes the
// refusal. The publish never names a tenant: a tenant or tenant_id query is refused.
func (s *Server) publishDeps(w http.ResponseWriter, r *http.Request) (scriptPublisher, string, bool) {
	s.mu.RLock()
	repo := s.scriptRepo
	s.mu.RUnlock()
	pub, isPublisher := repo.(scriptPublisher)
	// A publish records who published the version (ScriptPublication): without the
	// store that holds the record, nothing is published.
	if !isPublisher || s.ContentApprovalStore() == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Script publishing not available", "SERVICE_UNAVAILABLE")
		return nil, "", false
	}
	tenant, ok := callerOwnTenant(r.Context())
	if !ok {
		s.writeErrorResponse(w, http.StatusForbidden, "No tenant scope", "NO_TENANT_SCOPE")
		return nil, "", false
	}
	q := r.URL.Query()
	if q.Has("tenant") || q.Has("tenant_id") {
		s.writeErrorResponse(w, http.StatusBadRequest, "A script is published into the caller's own tenant; tenant cannot be named", "INVALID_REQUEST")
		return nil, "", false
	}
	return pub, tenant, true
}

// decodePublishBody reads the publish body: one JSON object, no unknown fields, no
// trailing data, at most maxPublishBodyBytes.
func (s *Server) decodePublishBody(w http.ResponseWriter, r *http.Request) (script.PublishInput, bool) {
	var in script.PublishInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPublishBodyBytes))
	dec.DisallowUnknownFields()
	err := dec.Decode(&in)
	if err == nil {
		// A second value, or a read error past the first object, is refused. The
		// token read keeps the size-limit error so an oversized body is a 413.
		if _, tokErr := dec.Token(); tokErr != io.EOF {
			err = tokErr
			if err == nil {
				err = errors.New("unexpected data after the JSON object")
			}
		}
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.writeErrorResponse(w, http.StatusRequestEntityTooLarge, "Request body too large", "REQUEST_TOO_LARGE")
			return in, false
		}
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return in, false
	}
	return in, true
}

// resolvePublishID applies the path id of the /versions route: an empty body id
// takes it, a different one is refused.
func (s *Server) resolvePublishID(w http.ResponseWriter, r *http.Request, in *script.PublishInput) bool {
	pathID, ok := mux.Vars(r)["id"]
	if !ok {
		return true
	}
	if in.Metadata.ID == "" {
		in.Metadata.ID = pathID
		return true
	}
	if in.Metadata.ID != pathID {
		s.writeErrorResponse(w, http.StatusBadRequest, "metadata.id does not match the script id in the path", "ID_MISMATCH")
		return false
	}
	return true
}

// publishOutcomeAlreadyStored is the outcome of a follow-up event when a concurrent
// identical publish stored the version after this request's pre-store event.
const publishOutcomeAlreadyStored = "already_stored"

// scriptPublishEvent builds the audit event of a publish. outcome is empty for the
// pre-store event (result success). A follow-up event carries an outcome: the
// response code with result failure when this request stored nothing, or
// publishOutcomeAlreadyStored with result success when a concurrent identical
// publish stored the version, whether this request then completed or answered
// PUBLISH_INCOMPLETE.
func scriptPublishEvent(tenant string, p *Principal, vs *script.VersionedScript, signed bool, result business.AuditResult, outcome string) *audit.AuditEventBuilder {
	b := audit.NewEventBuilder().
		Tenant(tenant).
		Type(business.AuditEventConfiguration).
		Action(auditActionScriptPublish).
		User(p.ID, business.AuditUserTypeHuman).
		Resource("script", vs.Metadata.ID, "").
		Result(result).
		Severity(business.AuditSeverityHigh).
		Detail("id", logging.SanitizeLogValue(vs.Metadata.ID)).
		Detail("version", logging.SanitizeLogValue(vs.Metadata.Version.String())).
		Detail("content_hash", logging.SanitizeLogValue(vs.Hash)).
		Detail("signed", signed).
		Detail("actor", logging.SanitizeLogValue(p.ID))
	if outcome != "" {
		b = b.Detail("outcome", logging.SanitizeLogValue(outcome))
	}
	return b
}

// recordPublishFollowUp writes a follow-up event after the pre-store event, best
// effort, detached from the request so a cancelled request still records it, and
// bounded by auditWriteTimeout so a full audit queue cannot hold the handler.
func (s *Server) recordPublishFollowUp(r *http.Request, tenant string, p *Principal, vs *script.VersionedScript, result business.AuditResult, outcome string) {
	if s.auditManager == nil {
		return
	}
	ev := scriptPublishEvent(tenant, p, vs, vs.Signature != nil, result, outcome)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), auditWriteTimeout)
	defer cancel()
	if err := s.auditManager.RecordEvent(ctx, ev); err != nil {
		s.logger.Error("Failed to record script publish follow-up event", "outcome", logging.SanitizeLogValue(outcome), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// recordScriptPublishAudit stores the pre-store event in the audit store. It runs
// in the writer's BeforeStore, so a failure stores nothing. The wait is detached
// from the request and bounded by auditWriteTimeout.
func (s *Server) recordScriptPublishAudit(ctx context.Context, tenant string, p *Principal, vs *script.VersionedScript) error {
	if s.auditManager == nil {
		return errors.New("audit manager not configured")
	}
	auditCtx, cancel := detachedAuditContext(ctx)
	defer cancel()
	return s.auditManager.RecordEventDurable(auditCtx, scriptPublishEvent(tenant, p, vs, vs.Signature != nil, business.AuditResultSuccess, ""))
}

// publishAuditError marks an error that came from the audit step, so the handler
// answers AUDIT_UNAVAILABLE rather than a store error.
type publishAuditError struct{ err error }

func (e *publishAuditError) Error() string { return e.err.Error() }
func (e *publishAuditError) Unwrap() error { return e.err }

// publishErrorResponse maps a writer error to its status and code.
func publishErrorResponse(err error) (int, string) {
	switch {
	case errors.Is(err, script.ErrPublishOutcomeUnknown):
		return http.StatusInternalServerError, "PUBLISH_OUTCOME_UNKNOWN"
	case errors.Is(err, script.ErrPublishIncomplete):
		return http.StatusInternalServerError, "PUBLISH_INCOMPLETE"
	case errors.Is(err, script.ErrInvalidScript):
		return http.StatusBadRequest, "INVALID_SCRIPT"
	case errors.Is(err, script.ErrInvalidSignature):
		return http.StatusBadRequest, "INVALID_SIGNATURE"
	case errors.Is(err, script.ErrVersionExists):
		return http.StatusConflict, "VERSION_EXISTS"
	case errors.Is(err, cfgconfig.ErrNotClusterAtomic):
		return http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE"
	}
	return http.StatusInternalServerError, "INTERNAL_ERROR"
}

// publishIncompleteMessage tells the caller how to finish an incomplete publish.
const publishIncompleteMessage = "The script version was stored but the publish did not complete; publish the same version again to finish"

// publishOutcomeUnknownMessage tells the caller how to settle a publish whose
// outcome is unknown.
const publishOutcomeUnknownMessage = "Whether the script version was stored is unknown; publish the same version again to settle it"

// failPublish answers a publish the writer did not complete.
//
//   - An audit error: AUDIT_UNAVAILABLE, nothing stored.
//   - ErrPublishOutcomeUnknown: the version write errored and whether it landed
//     is unknown, so no follow-up event is written; the identical re-publish
//     settles it.
//   - ErrPublishIncomplete: the version is stored with this request's content, so
//     the pre-store success event is true and no failure event follows. When a
//     concurrent identical publish stored it after the pre-store event
//     (ErrVersionAlreadyStored), the already_stored follow-up says this request
//     stored nothing.
//   - Any other error after the pre-store event: this request stored nothing, so a
//     failure event carrying the response code follows.
func (s *Server) failPublish(w http.ResponseWriter, r *http.Request, tenant string, p *Principal, preStored *script.VersionedScript, err error) {
	var auditErr *publishAuditError
	if errors.As(err, &auditErr) {
		s.writeAuditFailure(w, auditActionScriptPublish, auditErr.err)
		return
	}
	status, code := publishErrorResponse(err)
	switch {
	case errors.Is(err, script.ErrPublishOutcomeUnknown):
		s.logger.Error("Script publish could not tell whether the version was stored", "code", code, "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, status, publishOutcomeUnknownMessage, code)
		return
	case errors.Is(err, script.ErrPublishIncomplete):
		if preStored != nil && errors.Is(err, script.ErrVersionAlreadyStored) {
			s.recordPublishFollowUp(r, tenant, p, preStored, business.AuditResultSuccess, publishOutcomeAlreadyStored)
		}
		s.logger.Error("Script publish stored the version but did not complete", "code", code, "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, status, publishIncompleteMessage, code)
		return
	}
	if preStored != nil {
		s.recordPublishFollowUp(r, tenant, p, preStored, business.AuditResultFailure, strconv.Itoa(status))
	}
	if status >= http.StatusInternalServerError {
		s.logger.Error("Script publish failed", "code", code, "error", logging.SanitizeLogValue(err.Error()))
	} else {
		s.logger.Info("Script publish refused", "code", code, "error", logging.SanitizeLogValue(err.Error()))
	}
	msg := "Script publish failed"
	if status == http.StatusBadRequest || status == http.StatusConflict {
		msg = err.Error()
	}
	s.writeErrorResponse(w, status, msg, code)
}

// handlePublishScript handles POST /api/v1/scripts and
// POST /api/v1/scripts/{id}/versions: one immutable version into the caller's own
// tenant library. Publishing approves nothing for automation; it records who
// published the version (recordScriptPublication), which is what lets a person run it
// now (scriptVersionPublished).
func (s *Server) handlePublishScript(w http.ResponseWriter, r *http.Request) {
	pub, tenant, ok := s.publishDeps(w, r)
	if !ok {
		return
	}
	p, ok := s.humanApprover(w, r)
	if !ok {
		return
	}
	in, ok := s.decodePublishBody(w, r)
	if !ok || !s.resolvePublishID(w, r, &in) {
		return
	}
	var preStored *script.VersionedScript
	result, err := pub.Publish(r.Context(), tenant, in, script.PublishOptions{
		BeforeStore: func(vs *script.VersionedScript) error {
			if aerr := s.recordScriptPublishAudit(r.Context(), tenant, p, vs); aerr != nil {
				return &publishAuditError{err: aerr}
			}
			preStored = vs
			return nil
		},
	})
	if err != nil {
		s.failPublish(w, r, tenant, p, preStored, err)
		return
	}
	s.answerPublish(w, r, tenant, p, preStored, result)
}

// answerPublish completes a publish the writer stored (or found stored, identical):
// it records the person's publish of the version (recordScriptPublication), after the
// audit event and the version store, so a refused publish leaves no record, then
// answers 201 for a new version and 200 for an identical one. A record that could not
// be written answers PUBLISH_INCOMPLETE: the identical re-publish writes it.
func (s *Server) answerPublish(w http.ResponseWriter, r *http.Request, tenant string, p *Principal, preStored *script.VersionedScript, result script.PublishResult) {
	if err := s.recordScriptPublication(r.Context(), tenant, p, result); err != nil {
		s.logger.Error("Script publish stored the version but its publication record was not written",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, publishIncompleteMessage, "PUBLISH_INCOMPLETE")
		return
	}
	status := http.StatusOK
	if result.Created {
		status = http.StatusCreated
	} else if preStored != nil {
		// The pre-store event was written, but a concurrent identical publish
		// stored the version first: say that this request stored nothing.
		s.recordPublishFollowUp(r, tenant, p, preStored, business.AuditResultSuccess, publishOutcomeAlreadyStored)
	}
	s.writeResponse(w, status, ScriptPublishResponse{
		ScriptID:     result.Script.Metadata.ID,
		Version:      result.Script.Metadata.Version.String(),
		ContentHash:  result.Script.Hash,
		ApprovalHash: script.ScriptApprovalHash(tenant, result.Script),
		Created:      result.Created,
	})
}

// recordScriptPublication records that p, a person, published the version in
// tenant's library with a tap (ScriptPublication), bound to its approval hash as
// stored. The record binds only what the person submitted: the approval hash of the
// submitted version must equal the stored one's, else nothing is recorded. A
// principal with no account (an admin certificate) has no account to re-check
// later: no record is written, and the version does not run now on the strength of
// that publish.
func (s *Server) recordScriptPublication(ctx context.Context, tenant string, p *Principal, result script.PublishResult) error {
	if !p.AccountBound || p.ID == "" {
		return nil
	}
	st := s.ContentApprovalStore()
	if st == nil {
		return errors.New("content approval store not configured")
	}
	vs := result.Script
	if vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		return errors.New("the published version is incomplete")
	}
	hash := script.ScriptApprovalHash(tenant, vs)
	if hash == "" {
		return errors.New("the published version has no approval hash")
	}
	if result.Submitted == nil || script.ScriptApprovalHash(tenant, result.Submitted) != hash {
		return errors.New("the stored version is not the version submitted")
	}
	return st.PutScriptPublication(context.WithoutCancel(ctx), ScriptPublication{TenantID: tenant, ScriptID: vs.Metadata.ID,
		Version: vs.Metadata.Version.String(), ApprovalHash: hash, PublishedBy: p.ID})
}

// scriptVersionPublished reports whether a person published vs, held in owner's
// library, with a tap (Epic #6900): a publication record bound to its approval hash
// now (recordScriptPublication), or an approval given with a tap (approve-tap, bound to
// the same hash), that still stands (personRecordStands, through approvalStands for an
// approval: the person's account still exists and what they set up was not revoked after
// they made it). Whether that person
// is enabled now, or holds script:publish or content-approval:approve now, is not read
// (Epic #6490): the same rule as a workflow publication. It is the one decision that
// lets the version run now as its one-step workflow; nothing is cached, every record is
// read fresh. A version no person published with a tap (git sync wrote it) is not
// published. An error means it could not be decided; callers fail closed.
func (s *Server) scriptVersionPublished(ctx context.Context, owner string, vs *script.VersionedScript) (bool, error) {
	st := s.ContentApprovalStore()
	if st == nil {
		return false, errors.New("content approval store not configured")
	}
	ref, ok := publishedScriptRef(owner, vs)
	if !ok {
		return false, nil
	}
	if ok, err := s.publicationStands(ctx, st, ref); err != nil || ok {
		return ok, err
	}
	approval, err := st.GetTappedScriptApproval(ctx, ref.owner, ref.id, ref.version, ref.hash)
	if err != nil || approval == nil {
		return false, err
	}
	return s.approvalStands(ctx, approval)
}

// scriptVersionRef names one script version of owner's library bound to its approval
// hash now.
type scriptVersionRef struct {
	owner, id, version, hash string
}

// publishedScriptRef is the reference scriptVersionPublished looks up for vs in
// owner; false when vs is incomplete or has no approval hash.
func publishedScriptRef(owner string, vs *script.VersionedScript) (scriptVersionRef, bool) {
	if owner == "" || vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		return scriptVersionRef{}, false
	}
	hash := script.ScriptApprovalHash(owner, vs)
	return scriptVersionRef{owner: owner, id: vs.Metadata.ID, version: vs.Metadata.Version.String(), hash: hash}, hash != ""
}

// publicationStands reports whether ref has a publication record that still stands
// (personRecordStands, at the record's PublishedAt).
func (s *Server) publicationStands(ctx context.Context, st *ContentApprovalStore, ref scriptVersionRef) (bool, error) {
	rec, err := st.GetScriptPublication(ctx, ref.owner, ref.id, ref.version, ref.hash)
	if err != nil || rec == nil {
		return false, err
	}
	return s.personRecordStands(ctx, rec.PublishedBy, rec.PublishedAt)
}

// personRecordStands decides a record the person accountID made at madeAt (a script
// publication or a tapped approval) by the rule a workflow publication follows
// (Epic #6490): the account, read fresh, must still exist or have left a deleted-account
// record (accountOrDeletedRecord; a person deleted with no record leaves nothing that
// stands), its enabled state and permissions are not read, and the person's
// set-up revocation record (setUpRevokedAt) revokes it when it reaches madeAt
// (workflow.SetUpRevocationReaches). madeAt is the time the controller wrote when it
// stored the record (ScriptPublication.PublishedAt, ContentApproval.ApprovedAt), never a
// time the person sent. A failed read of either record is an error.
func (s *Server) personRecordStands(ctx context.Context, accountID string, madeAt time.Time) (bool, error) {
	acct, err := s.accountOrDeletedRecord(ctx, accountID)
	if err != nil || acct == nil {
		return false, err
	}
	revokedAt, found, err := s.setUpRevokedAt(ctx, accountID)
	if err != nil {
		return false, err
	}
	return !found || !workflow.SetUpRevocationReaches(madeAt, revokedAt), nil
}
