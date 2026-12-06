// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	notifyChannelAuditCreate = "notify_channel.create"
	notifyChannelAuditDelete = "notify_channel.delete"
	notifyChannelMaxBody     = 8 << 10
)

// notifyChannelCreateRequest is the POST body. TenantID is optional: it defaults to
// the caller's tenant, and a root-scoped caller must supply it. URL is the only
// place the full URL appears; no response, log line or audit event repeats it.
type notifyChannelCreateRequest struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	TenantID string `json:"tenant_id,omitempty"`
}

// errNotifyChannelAuditUnavailable is what the create hook returns when the audit
// event could not be recorded.
var errNotifyChannelAuditUnavailable = errors.New("notify channel audit event not recorded")

// notifyChannelStoreOrUnavailable returns the wired store, or writes a 503. Audit is
// part of the contract of every channel change, so a missing audit manager is a 503
// for the changes.
func (s *Server) notifyChannelStoreOrUnavailable(w http.ResponseWriter, needAudit bool) (*NotifyChannelStore, bool) {
	store := s.NotifyChannelStore()
	if store == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Notify channels not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	if needAudit && s.auditManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Audit trail not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	return store, true
}

// recordNotifyChannelAudit records one notify_channel.create or .delete event naming
// the channel, its tenant, name and display host, and the actor. It returns the
// error: a channel is never changed without its event. The URL is not an input, so it
// cannot reach the record.
func (s *Server) recordNotifyChannelAudit(r *http.Request, principal *Principal, action string, ch *NotifyChannel, result business.AuditResult) error {
	b := audit.NewEventBuilder().
		Tenant(ch.TenantID).
		Type(business.AuditEventConfiguration).
		Action(action).
		User(principal.ID, principalAuditUserType(principal)).
		Resource("notify_channel", ch.ID, "").
		Result(result).
		Severity(business.AuditSeverityHigh).
		Detail("channel_id", ch.ID).
		Detail("name", ch.Name).
		Detail("display", ch.Display).
		Detail("tenant", ch.TenantID).
		Detail("actor", principal.ID)
	auditCtx, cancel := detachedAuditContext(r.Context())
	defer cancel()
	return s.auditManager.RecordEvent(auditCtx, b)
}

// decodeNotifyChannelCreate reads the POST body: exactly one JSON object with no
// unknown fields. It writes the response and returns false when the body is rejected.
func (s *Server) decodeNotifyChannelCreate(w http.ResponseWriter, r *http.Request) (notifyChannelCreateRequest, bool) {
	var req notifyChannelCreateRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, notifyChannelMaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return req, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return req, false
	}
	return req, true
}

// writeNotifyChannelCreateError answers a Create the store refused.
func (s *Server) writeNotifyChannelCreateError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidNotifyChannel):
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_NOTIFY_CHANNEL")
	case errors.Is(err, ErrNotifyChannelConflict):
		s.writeErrorResponse(w, http.StatusConflict, "A channel with this name or URL is already registered for the tenant", "NOTIFY_CHANNEL_EXISTS")
	case errors.Is(err, errNotifyChannelAuditUnavailable):
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Audit trail unavailable; channel not created", "AUDIT_UNAVAILABLE")
	case errors.Is(err, ErrNotifyChannelLimit):
		s.writeErrorResponse(w, http.StatusConflict, "The tenant has reached its notify channel limit", "NOTIFY_CHANNEL_LIMIT")
	default:
		s.logger.Error("Failed to create notify channel", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to create notify channel", "INTERNAL_ERROR")
	}
}

// handleCreateNotifyChannel handles POST /api/v1/automation/notify-channels.
//
// A channel widens where restricted runs can send, so creating one takes a presence
// tap (enforced by requirePermission). The create event is recorded before the
// channel is written: if it cannot be, nothing is written.
func (s *Server) handleCreateNotifyChannel(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok || !s.requireRootResolved(w, r, principal) {
		return
	}
	store, ok := s.notifyChannelStoreOrUnavailable(w, true)
	if !ok {
		return
	}
	req, ok := s.decodeNotifyChannelCreate(w, r)
	if !ok {
		return
	}
	tenantID, ok := s.resolveCreateTenant(w, r, principal, req.TenantID, s.authorizeTenantTargetAcrossRootSeam)
	if !ok {
		return
	}

	// The audit event is recorded before the write (the hook runs once the record is
	// built and checked, before it is stored): if it cannot be recorded nothing is
	// written. A write that then fails is recorded as a failure.
	var staged *NotifyChannel
	audited := false
	ch, err := store.CreateWith(r.Context(), tenantID, req.Name, req.URL, principal.ID, func(c *NotifyChannel) error {
		staged = c
		if aerr := s.recordNotifyChannelAudit(r, principal, notifyChannelAuditCreate, c, business.AuditResultSuccess); aerr != nil {
			s.logger.Error("Notify channel creation refused: audit event not recorded",
				"error", logging.SanitizeLogValue(aerr.Error()))
			return errNotifyChannelAuditUnavailable
		}
		audited = true
		return nil
	})
	if err != nil {
		if audited {
			s.recordNotifyChannelFailure(r, principal, notifyChannelAuditCreate, staged)
		}
		s.writeNotifyChannelCreateError(w, err)
		return
	}
	s.writeResponse(w, http.StatusCreated, ch.View())
}

// recordNotifyChannelFailure records the failure event that corrects a success event
// recorded ahead of a change that then failed.
func (s *Server) recordNotifyChannelFailure(r *http.Request, principal *Principal, action string, ch *NotifyChannel) {
	if aerr := s.recordNotifyChannelAudit(r, principal, action, ch, business.AuditResultFailure); aerr != nil {
		s.logger.Warn("Failed to record notify channel failure audit",
			"error", logging.SanitizeLogValue(aerr.Error()))
	}
}

// handleListNotifyChannels handles GET /api/v1/automation/notify-channels: the
// channels inside the caller's tenant subtree, or for a root-scoped caller the one
// tenant selected with ?tenant=. A record never holds the URL, so a list cannot
// return it.
func (s *Server) handleListNotifyChannels(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok || !s.requireRootResolved(w, r, principal) {
		return
	}
	store, ok := s.notifyChannelStoreOrUnavailable(w, false)
	if !ok {
		return
	}
	serveAutomationList(s, w, r, "notify channels", "channels", s.listScopeAcrossRootSeam, func(ctx context.Context, ids []string) ([]*NotifyChannelView, error) {
		channels, err := store.List(ctx, ids)
		views := make([]*NotifyChannelView, 0, len(channels))
		for _, c := range channels {
			v := c.View()
			views = append(views, &v)
		}
		return views, err
	})
}

// handleDeleteNotifyChannel handles DELETE /api/v1/automation/notify-channels/{id}.
//
// Removing a channel only takes power away, so it takes no presence tap, but it is
// audited before it is made: if the event cannot be recorded the channel is left as
// it was. A channel outside the caller's subtree is a 404.
func (s *Server) handleDeleteNotifyChannel(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok || !s.requireRootResolved(w, r, principal) {
		return
	}
	store, ok := s.notifyChannelStoreOrUnavailable(w, true)
	if !ok {
		return
	}
	id := mux.Vars(r)["id"]
	if !validNotifyChannelID(id) {
		s.writeErrorResponse(w, http.StatusNotFound, "Notify channel not found", "NOTIFY_CHANNEL_NOT_FOUND")
		return
	}
	// An unreadable record is found by its storage key, so it can be removed too.
	ch, _, err := store.locate(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotifyChannelNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, "Notify channel not found", "NOTIFY_CHANNEL_NOT_FOUND")
			return
		}
		s.logger.Error("Failed to read notify channel", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to read notify channel", "INTERNAL_ERROR")
		return
	}
	if !s.authorizeTenantTargetAcrossRootSeam(w, r, principal, ch.TenantID, "Notify channel not found", "NOTIFY_CHANNEL_NOT_FOUND") {
		return
	}
	if err := s.recordNotifyChannelAudit(r, principal, notifyChannelAuditDelete, ch, business.AuditResultSuccess); err != nil {
		s.logger.Error("Notify channel removal refused: audit event not recorded",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Audit trail unavailable; channel not removed", "AUDIT_UNAVAILABLE")
		return
	}
	if err := store.Delete(r.Context(), ch.TenantID, ch.ID); err != nil {
		s.logger.Error("Failed to delete notify channel", "error", logging.SanitizeLogValue(err.Error()))
		s.recordNotifyChannelFailure(r, principal, notifyChannelAuditDelete, ch)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to delete notify channel", "INTERNAL_ERROR")
		return
	}
	s.writeSuccessResponse(w, map[string]any{"deleted": ch.ID})
}
