// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/audit"
	pkgconfig "github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	schedule "github.com/cfgis/cfgms/pkg/maintenance/schedule"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// rebootWindowPutRequest is the body for PUT /api/v1/tenants/{id}/reboot-window
// and PUT /api/v1/stewards/{id}/reboot-window.
type rebootWindowPutRequest struct {
	// ScheduleYAML is the raw YAML for the reboot_window block (validated via schedule.Parse).
	ScheduleYAML string `json:"schedule_yaml"`
	// TenantDefaultTimezone sets StewardSettings.TenantDefaultTimezone (tenant PUT only).
	TenantDefaultTimezone string `json:"tenant_default_timezone,omitempty"`
}

// rebootWindowResponse is returned by GET and PUT /api/v1/{tenants|stewards}/{id}/reboot-window.
type rebootWindowResponse struct {
	TenantID              string `json:"tenant_id,omitempty"`
	StewardID             string `json:"steward_id,omitempty"`
	TenantDefaultTimezone string `json:"tenant_default_timezone,omitempty"`
	// DeclaredScheduleYAML is the raw YAML for the declared reboot_window at this level.
	DeclaredScheduleYAML string `json:"declared_schedule_yaml,omitempty"`
	// NextOccurrence is the ISO-8601 timestamp of the next window start.
	// Empty when no window is in effect (see Status field).
	NextOccurrence string `json:"next_occurrence,omitempty"`
	// NextOccurrenceDisplay is a human-readable form of the next occurrence.
	NextOccurrenceDisplay string `json:"next_occurrence_display,omitempty"`
	// Status is "scheduled" when a window is in effect, or "unrestricted" when none is declared.
	Status string `json:"status"`
}

// handlePutTenantRebootWindow implements PUT /api/v1/tenants/{id}/reboot-window.
// Writes TenantDefaultTimezone + a validated RebootWindow into the tenant's config doc.
func (s *Server) handlePutTenantRebootWindow(w http.ResponseWriter, r *http.Request) {
	configStore := s.rebootWindowConfigStore()
	if configStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Config store not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	tenantID := mux.Vars(r)["tenant_id"]
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Tenant ID is required", "MISSING_TENANT_ID")
		return
	}

	var req rebootWindowPutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return
	}

	if strings.TrimSpace(req.ScheduleYAML) == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "schedule_yaml is required", "MISSING_SCHEDULE")
		return
	}

	// Validate the schedule via schedule.Parse (Issue #2975).
	parsed, _, err := schedule.Parse([]byte(req.ScheduleYAML))
	if err != nil {
		s.logger.Info("Invalid reboot_window schedule submitted",
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusBadRequest,
			fmt.Sprintf("invalid schedule: %s", err.Error()), "INVALID_SCHEDULE")
		return
	}

	// Determine config key based on tenant hierarchy level.
	configKey, err := s.rebootWindowTenantConfigKey(r.Context(), tenantID)
	if err != nil {
		s.logger.Error("Failed to resolve tenant config key",
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve tenant config", "INTERNAL_ERROR")
		return
	}

	// Read-modify-write: preserve any existing fields in the stored config doc.
	storedCfg, _, ok := s.modifyLevelConfig(w, r, configStore, levelConfigWrite{
		key: configKey, actorID: principal.ID, source: "reboot-window-admin",
		target: "tenant/" + tenantID,
	}, func(cfg *stewardtypes.StewardConfig) (bool, error) {
		cfg.Steward.RebootWindow = parsed
		if req.TenantDefaultTimezone != "" {
			cfg.Steward.TenantDefaultTimezone = req.TenantDefaultTimezone
		}
		return true, nil
	})
	if !ok {
		return
	}

	s.logger.Info("Reboot window updated for tenant",
		"tenant_id", logging.SanitizeLogValue(tenantID),
		"namespace", logging.SanitizeLogValue(configKey.Namespace))

	s.recordRebootWindowAuditEvent(r.Context(), tenantID, "tenants/"+tenantID, "update", principal.ID)

	resp := buildNextOccurrenceResponse(parsed, storedCfg.Steward.TenantDefaultTimezone)
	resp.TenantID = tenantID
	resp.TenantDefaultTimezone = storedCfg.Steward.TenantDefaultTimezone
	resp.DeclaredScheduleYAML = req.ScheduleYAML
	s.writeSuccessResponse(w, resp)
}

// handleGetTenantRebootWindow implements GET /api/v1/tenants/{id}/reboot-window.
// Returns the declared rule and the resolved next occurrence from the effective cascade.
func (s *Server) handleGetTenantRebootWindow(w http.ResponseWriter, r *http.Request) {
	tenantID := mux.Vars(r)["tenant_id"]
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Tenant ID is required", "MISSING_TENANT_ID")
		return
	}

	// Resolve effective config via full cascade (Issue #2976 InheritanceResolver).
	// stewardID="" means no device-level config is applied; only tenant cascade.
	var resolvedWindow *schedule.Config
	var tenantDefaultTZ string

	if s.configService != nil {
		effective, err := s.configService.GetEffectiveConfiguration(r.Context(), tenantID, "")
		if err != nil {
			s.logger.Error("Failed to resolve effective configuration",
				"tenant_id", logging.SanitizeLogValue(tenantID),
				"error", logging.SanitizeLogValue(err.Error()))
			s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve configuration", "INTERNAL_ERROR")
			return
		}
		if effective.Config != nil {
			resolvedWindow = effective.Config.Steward.RebootWindow
			tenantDefaultTZ = effective.Config.Steward.TenantDefaultTimezone
		}
	}

	// Read the directly declared config at this tenant's level for the "declared" field.
	var declaredYAML string
	configStore := s.rebootWindowConfigStore()
	if configStore != nil {
		if configKey, keyErr := s.rebootWindowTenantConfigKey(r.Context(), tenantID); keyErr == nil {
			if existingEntry, getErr := configStore.GetConfig(r.Context(), configKey); getErr == nil {
				var storedCfg stewardtypes.StewardConfig
				if unmarshalErr := yaml.Unmarshal(existingEntry.Data, &storedCfg); unmarshalErr == nil && storedCfg.Steward.RebootWindow != nil {
					if rawBytes, marshalErr := yaml.Marshal(storedCfg.Steward.RebootWindow); marshalErr == nil {
						declaredYAML = string(rawBytes)
					}
				}
			}
		}
	}

	resp := buildNextOccurrenceResponse(resolvedWindow, tenantDefaultTZ)
	resp.TenantID = tenantID
	resp.TenantDefaultTimezone = tenantDefaultTZ
	if declaredYAML != "" {
		resp.DeclaredScheduleYAML = declaredYAML
	}
	s.writeSuccessResponse(w, resp)
}

// handlePutStewardRebootWindow implements PUT /api/v1/stewards/{id}/reboot-window.
// Writes a device-level RebootWindow override into the stewards namespace.
func (s *Server) handlePutStewardRebootWindow(w http.ResponseWriter, r *http.Request) {
	configStore := s.rebootWindowConfigStore()
	if configStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Config store not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	stewardID := mux.Vars(r)["id"]
	if stewardID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Steward ID is required", "MISSING_STEWARD_ID")
		return
	}

	// Resolve the steward's tenant via the in-memory controller registry and enforce the
	// caller's tenant boundary before touching any config. The permission middleware
	// cannot do this for these routes (see authorizeStewardRebootWindowTenant).
	stewardTenant, tenantOK := s.authorizeStewardRebootWindowTenant(w, r, stewardID)
	if !tenantOK {
		return
	}

	var req rebootWindowPutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return
	}

	if strings.TrimSpace(req.ScheduleYAML) == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "schedule_yaml is required", "MISSING_SCHEDULE")
		return
	}

	parsed, _, err := schedule.Parse([]byte(req.ScheduleYAML))
	if err != nil {
		s.logger.Info("Invalid reboot_window schedule submitted for steward",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusBadRequest,
			fmt.Sprintf("invalid schedule: %s", err.Error()), "INVALID_SCHEDULE")
		return
	}

	// Read-modify-write: preserve any existing steward-level fields.
	if _, _, ok := s.modifyLevelConfig(w, r, configStore, levelConfigWrite{
		key: stewardLevelConfigKey(stewardTenant, stewardID), actorID: principal.ID, source: "reboot-window-admin",
		target: "steward/" + stewardID,
	}, func(cfg *stewardtypes.StewardConfig) (bool, error) {
		cfg.Steward.RebootWindow = parsed
		return true, nil
	}); !ok {
		return
	}

	s.logger.Info("Reboot window updated for steward",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"tenant_id", logging.SanitizeLogValue(stewardTenant))

	s.recordRebootWindowAuditEvent(r.Context(), stewardTenant, "stewards/"+stewardID, "update", principal.ID)

	resp := buildNextOccurrenceResponse(parsed, "")
	resp.StewardID = stewardID
	resp.DeclaredScheduleYAML = req.ScheduleYAML
	s.writeSuccessResponse(w, resp)
}

// handleGetStewardRebootWindow implements GET /api/v1/stewards/{id}/reboot-window.
// Returns the declared rule and resolved next occurrence from the full effective cascade.
func (s *Server) handleGetStewardRebootWindow(w http.ResponseWriter, r *http.Request) {
	stewardID := mux.Vars(r)["id"]
	if stewardID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "Steward ID is required", "MISSING_STEWARD_ID")
		return
	}

	// Resolve the steward's tenant and enforce the caller's tenant boundary before any
	// config read (see authorizeStewardRebootWindowTenant).
	stewardTenant, tenantOK := s.authorizeStewardRebootWindowTenant(w, r, stewardID)
	if !tenantOK {
		return
	}

	var resolvedWindow *schedule.Config
	var tenantDefaultTZ string

	if s.configService != nil {
		effective, err := s.configService.GetEffectiveConfiguration(r.Context(), stewardTenant, stewardID)
		if err != nil {
			s.logger.Error("Failed to resolve effective configuration for steward",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"error", logging.SanitizeLogValue(err.Error()))
			s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to resolve configuration", "INTERNAL_ERROR")
			return
		}
		if effective.Config != nil {
			resolvedWindow = effective.Config.Steward.RebootWindow
			tenantDefaultTZ = effective.Config.Steward.TenantDefaultTimezone
		}
	}

	// Directly declared config at the steward level for the "declared" field.
	var declaredYAML string
	configStore := s.rebootWindowConfigStore()
	if configStore != nil {
		configKey := &cfgconfig.ConfigKey{
			TenantID:  stewardTenant,
			Namespace: "stewards",
			Name:      stewardID,
		}
		if existingEntry, getErr := configStore.GetConfig(r.Context(), configKey); getErr == nil {
			var storedCfg stewardtypes.StewardConfig
			if unmarshalErr := yaml.Unmarshal(existingEntry.Data, &storedCfg); unmarshalErr == nil && storedCfg.Steward.RebootWindow != nil {
				if rawBytes, marshalErr := yaml.Marshal(storedCfg.Steward.RebootWindow); marshalErr == nil {
					declaredYAML = string(rawBytes)
				}
			}
		}
	}

	resp := buildNextOccurrenceResponse(resolvedWindow, tenantDefaultTZ)
	resp.StewardID = stewardID
	resp.TenantDefaultTimezone = tenantDefaultTZ
	if declaredYAML != "" {
		resp.DeclaredScheduleYAML = declaredYAML
	}
	s.writeSuccessResponse(w, resp)
}

// rebootWindowConfigStore returns the ConfigStore used for reboot window operations.
// Re-uses the configService's config store so PUT and GET share the same backend.
func (s *Server) rebootWindowConfigStore() cfgconfig.ConfigStore {
	if s.configService == nil {
		return nil
	}
	return s.configService.GetConfigStore()
}

// rebootWindowTenantConfigKey resolves the ConfigKey for a tenant's policy-level config doc.
// The key comes from cfgms config.TenantLevelConfigKey, the same function the inheritance
// resolver reads with, so the window is saved where resolution looks for it:
//   - level 0 (MSP)    → msp-policies / global
//   - level 1 (Client) → client-policies / {tenant leaf name}
//   - level ≥2 (Group) → group-policies / {tenant leaf name}-groups
//
// When s.tenantStore is nil (e.g. lightweight test setups without tenant hierarchy),
// it defaults to the client-policies namespace, which is the most common tenant level.
func (s *Server) rebootWindowTenantConfigKey(ctx context.Context, tenantID string) (*cfgconfig.ConfigKey, error) {
	level := pkgconfig.LevelClient
	if s.tenantStore != nil {
		path, err := s.tenantStore.GetTenantPath(ctx, tenantID)
		if err != nil {
			return nil, fmt.Errorf("get tenant path: %w", err)
		}
		level = pkgconfig.TenantLevelForDepth(len(path) - 1)
	}
	key, ok := pkgconfig.TenantLevelConfigKey(level, tenantID)
	if !ok {
		return nil, fmt.Errorf("no tenant config document for hierarchy level %d", level)
	}
	return key, nil
}

// resolveStewardTenant looks up the tenant for a steward via the in-memory controller service.
func (s *Server) resolveStewardTenant(stewardID string) (string, bool) {
	if s.controllerService == nil {
		return "", false
	}
	info, ok := s.controllerService.GetStewardInfo(stewardID)
	if !ok {
		return "", false
	}
	return info.TenantID, true
}

// authorizeStewardRebootWindowTenant resolves the steward's tenant and enforces the
// caller's tenant boundary for the steward-scoped reboot_window endpoints. It returns
// the steward's tenant, or writes the refusal response and returns ok=false.
//
// The permission middleware cannot enforce this. requirePermission's isolation-engine
// and ADR-025 boundary checks both derive the target tenant from the request path
// (extractTargetTenantFromRequest / extractBoundaryTenantFromRequest in middleware.go),
// which yields the "tenant_id" var — or "id" only when resourceType is "tenant". These
// routes carry a *steward* ID under {id} with resourceType "reboot_window", so both
// extractors return "" and both checks are skipped. A steward's tenant is only knowable
// after a registry lookup, so the check has to happen here, which is the same stance
// every sibling steward handler takes (handlers_stewards.go).
//
// Refusals:
//   - unknown steward, or a steward outside a tenant-scoped caller's subtree → 404
//     STEWARD_NOT_FOUND. 404 rather than 403 so a cross-tenant caller cannot use the
//     status code as an existence oracle for steward IDs.
//   - root-scoped caller (ADR-025 Amendment 1 A1.3) acting on a tenant below root with
//     no active crossing → tenant-crossing challenge (ADR-025 Decision 3), so a
//     legitimate break-glass invocation still learns its remedy.
func (s *Server) authorizeStewardRebootWindowTenant(w http.ResponseWriter, r *http.Request, stewardID string) (string, bool) {
	stewardTenant, tenantOK := s.resolveStewardTenant(stewardID)
	if !tenantOK {
		s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
		return "", false
	}

	// Migrated to ctxkeys.TenantScope (Issue #4335): an unset scope is refused, not
	// silently treated as unrestricted the way a raw callerTenant=="" comparison would.
	// tenantAccessForScope also applies the ADR-025 crossing boundary to a root caller
	// subject to it (Issue #4665): the route carries a steward ID, so this is the only
	// guard.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, stewardTenant, "/api/v1/stewards/{id}/reboot-window"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, stewardTenant) {
			s.logger.Info("Cross-tenant steward reboot_window access refused",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"steward_tenant", logging.SanitizeLogValue(stewardTenant))
			s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
		}
		return "", false
	}

	return stewardTenant, true
}

// buildNextOccurrenceResponse computes the resolved next occurrence from a schedule.Config.
// Returns a response with Status "unrestricted" when cfg is nil or has no schedules.
// ADR-026 decision 6: never omit this computation — if no window is in effect, say so explicitly.
func buildNextOccurrenceResponse(cfg *schedule.Config, tenantDefaultTZ string) *rebootWindowResponse {
	if cfg == nil || len(cfg.Schedules) == 0 {
		return &rebootWindowResponse{
			Status:                "unrestricted",
			NextOccurrenceDisplay: "no reboot_window in effect — unrestricted",
		}
	}

	// Resolve timezone: window timezone > tenant default > UTC.
	tz := cfg.Timezone
	if tz == "" {
		tz = tenantDefaultTZ
	}
	if tz == "" || tz == "device" {
		tz = "UTC"
	}

	loc, err := time.LoadLocation(tz)
	if err != nil {
		loc = time.UTC
		tz = "UTC"
	}

	now := time.Now().In(loc)
	var earliest time.Time
	for _, sched := range cfg.Schedules {
		next := schedule.NextOccurrence(now, sched)
		if earliest.IsZero() || next.Before(earliest) {
			earliest = next
		}
	}

	if earliest.IsZero() {
		return &rebootWindowResponse{
			Status:                "unrestricted",
			NextOccurrenceDisplay: "no reboot_window in effect — unrestricted",
		}
	}

	return &rebootWindowResponse{
		NextOccurrence:        earliest.UTC().Format(time.RFC3339),
		NextOccurrenceDisplay: formatNextOccurrenceDisplay(earliest, tz),
		Status:                "scheduled",
	}
}

// formatNextOccurrenceDisplay formats a next-occurrence time for human display,
// e.g. "Thu 16 Jan 2026, 02:00 (America/New_York)".
func formatNextOccurrenceDisplay(t time.Time, tz string) string {
	display := t.Format("Mon 02 Jan 2006, 15:04")
	if tz != "" && tz != "UTC" {
		display += " (" + tz + ")"
	}
	return display
}

// recordRebootWindowAuditEvent emits an audit event for a reboot_window write.
// Fire-and-forget: audit failures are logged but do not surface as errors to callers.
func (s *Server) recordRebootWindowAuditEvent(ctx context.Context, tenantID, resourceID, action, actorID string) {
	if s.auditManager == nil {
		return
	}

	actor := actorID
	if actor == "" {
		actor = audit.SystemUserID
	}

	event := audit.NewEventBuilder().
		Tenant(tenantID).
		Type(business.AuditEventConfiguration).
		Action(action).
		User(actor, business.AuditUserTypeHuman).
		Resource("reboot_window", resourceID, "").
		Detail("resource_id", resourceID).
		Detail("actor", actor)

	if err := s.auditManager.RecordEvent(ctx, event); err != nil {
		s.logger.Warn("Failed to record reboot_window audit event",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// errLevelConfigUnparsable is returned by readLevelConfig when a stored document does
// not parse as a StewardConfig. Such a document is never replaced: that would drop
// every other field stored at that level.
var errLevelConfigUnparsable = errors.New("stored config document is unparsable")

// stewardLevelConfigKey is the key of a steward's own config document, the one the
// inheritance resolver applies last (device level).
func stewardLevelConfigKey(stewardTenant, stewardID string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: stewardTenant, Namespace: "stewards", Name: stewardID}
}

// readLevelConfig returns the config document stored under key and its parsed form.
// A document that does not exist is (nil, empty config, nil). A read failure is
// returned as is; a document that does not parse is errLevelConfigUnparsable.
func readLevelConfig(ctx context.Context, store cfgconfig.ConfigStore, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, *stewardtypes.StewardConfig, error) {
	cfg := &stewardtypes.StewardConfig{}
	existing, err := store.GetConfig(ctx, key)
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil, cfg, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if err := yaml.Unmarshal(existing.Data, cfg); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", errLevelConfigUnparsable, err)
	}
	return existing, cfg, nil
}

// levelConfigWrite names one read-modify-write of the config document stored at one
// level: a tenant's policy document or a steward's own document.
type levelConfigWrite struct {
	key     *cfgconfig.ConfigKey
	actorID string
	// source is recorded as the entry's Source.
	source string
	// target names the level in log lines (e.g. "steward/<id>"); it is sanitized.
	target string
}

// levelConfigRefusal is returned by a modifyLevelConfig mutation to refuse the write
// with a client error. Its message is sent to the client as is, so it names nothing
// internal.
type levelConfigRefusal struct {
	status  int
	code    string
	message string
}

func (e *levelConfigRefusal) Error() string { return e.message }

// errLevelConfigUnchanged aborts an atomic update whose mutation changed nothing, so
// nothing is stored.
var errLevelConfigUnchanged = errors.New("level config unchanged")

// modifyLevelConfig reads the document stored under wr.key, applies mutate to it and
// stores the result, so every field mutate does not touch is kept. The document's
// creation stamp is kept too. The read and the store run inside the config store's
// atomic update (cfgconfig.AtomicUpdate), so two writes to the same level never lose
// each other's fields; mutate may run more than once and must not keep state between
// runs other than what it returns.
//
// mutate reports whether it changed anything; when it did not, nothing is stored and
// changed is false. A *levelConfigRefusal from mutate is written as that client error and
// nothing is stored. A document that cannot be read or parsed is never replaced. On
// failure it writes the response and returns ok=false; on success it returns the config
// as stored (or as found, when nothing changed).
func (s *Server) modifyLevelConfig(w http.ResponseWriter, r *http.Request, store cfgconfig.ConfigStore, wr levelConfigWrite, mutate func(*stewardtypes.StewardConfig) (bool, error)) (cfg *stewardtypes.StewardConfig, changed bool, ok bool) {
	err := cfgconfig.AtomicUpdate(r.Context(), store, wr.key, func(current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
		var next *cfgconfig.ConfigEntry
		var err error
		cfg, next, err = nextLevelConfigEntry(current, wr, mutate)
		return next, err
	})
	switch {
	case err == nil:
		return cfg, true, true
	case errors.Is(err, errLevelConfigUnchanged):
		return cfg, false, true
	}
	var refusal *levelConfigRefusal
	if errors.As(err, &refusal) {
		s.writeErrorResponse(w, refusal.status, refusal.message, refusal.code)
		return nil, false, false
	}
	msg := "Failed to store config document"
	if errors.Is(err, errLevelConfigUnparsable) {
		msg = "Existing config document is unparsable; refusing to overwrite"
	}
	s.logger.Error(msg,
		"target", logging.SanitizeLogValue(wr.target),
		"namespace", logging.SanitizeLogValue(wr.key.Namespace),
		"error", logging.SanitizeLogValue(err.Error()))
	s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to store config", "INTERNAL_ERROR")
	return nil, false, false
}

// nextLevelConfigEntry parses current (nil when nothing is stored), applies mutate and
// returns the parsed config and the entry to store. It returns errLevelConfigUnchanged
// when mutate changed nothing.
func nextLevelConfigEntry(current *cfgconfig.ConfigEntry, wr levelConfigWrite, mutate func(*stewardtypes.StewardConfig) (bool, error)) (*stewardtypes.StewardConfig, *cfgconfig.ConfigEntry, error) {
	cfg := &stewardtypes.StewardConfig{}
	if current != nil {
		if err := yaml.Unmarshal(current.Data, cfg); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", errLevelConfigUnparsable, err)
		}
	}
	changed, err := mutate(cfg)
	if err != nil {
		return nil, nil, err
	}
	if !changed {
		return cfg, nil, errLevelConfigUnchanged
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal updated config document: %w", err)
	}
	now := time.Now().UTC()
	entry := &cfgconfig.ConfigEntry{
		Key:       wr.key,
		Data:      data,
		Format:    cfgconfig.ConfigFormatYAML,
		Checksum:  fmt.Sprintf("%x", sha256.Sum256(data)),
		CreatedAt: now,
		UpdatedAt: now,
		CreatedBy: wr.actorID,
		UpdatedBy: wr.actorID,
		Source:    wr.source,
	}
	if current != nil {
		entry.CreatedAt = current.CreatedAt
		entry.CreatedBy = current.CreatedBy
	}
	return cfg, entry, nil
}

// launcherDeclarationManagedMessage tells a caller of a general config write where a
// launcher declaration is written instead.
const launcherDeclarationManagedMessage = "steward.upgrade.desired_launcher_version and allow_launcher_downgrade are set only through the launcher rollout API (POST /api/v1/launcher-rollout, .../halt and .../rollback); leave them out of this write or match the stored declaration"

// writeLauncherDeclarationManaged writes the 403 a general config write gets when it
// would set, change or drop a launcher declaration.
func (s *Server) writeLauncherDeclarationManaged(w http.ResponseWriter) {
	s.writeErrorResponse(w, http.StatusForbidden, launcherDeclarationManagedMessage, "LAUNCHER_DECLARATION_MANAGED")
}

// refuseLauncherDeclarationWrite writes the 403 and returns true when err is the config
// service's refusal of a general write that would set, change or drop a launcher
// declaration (service.ErrLauncherDeclarationManaged).
func (s *Server) refuseLauncherDeclarationWrite(w http.ResponseWriter, err error, stewardIDForLog string) bool {
	if err == nil || !errors.Is(err, service.ErrLauncherDeclarationManaged) {
		return false
	}
	s.logger.Info("General config write refused: launcher declaration is managed by the launcher rollout API",
		"steward_id", stewardIDForLog)
	s.writeLauncherDeclarationManaged(w)
	return true
}
