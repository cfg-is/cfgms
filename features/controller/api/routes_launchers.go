// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/gorilla/mux"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/push"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgversion "github.com/cfgis/cfgms/pkg/version"
)

func init() { RegisterRoutes(registerLauncherRoutes) }

// handlePublishLauncher handles POST /api/v1/installer/launchers/{version}/{platform}/{arch}.
func (s *Server) handlePublishLauncher(w http.ResponseWriter, r *http.Request) {
	s.publishBinaryArtifact(w, r, launcherKind)
}

// handleApproveLauncher handles POST /api/v1/installer/launchers/{version}/{platform}/{arch}/approve.
func (s *Server) handleApproveLauncher(w http.ResponseWriter, r *http.Request) {
	s.approveBinaryArtifactRoute(w, r, launcherKind)
}

// handleGetLauncher handles GET /api/v1/installer/launchers/{version}/{platform}/{arch}.
func (s *Server) handleGetLauncher(w http.ResponseWriter, r *http.Request) {
	s.getBinaryArtifact(w, r, launcherKind)
}

// handleGetLauncherAuthenticated handles
// GET /api/v1/public/launchers-authenticated/{version}/{platform}/{arch}?tenant=<tenantID>.
// It sits on the base router like the steward binary's authenticated route and serves
// approved launchers only. There is no anonymous launcher route.
//
//architecture:allow-unscoped-tenant-read -- caller is an authenticated steward and the query-selected namespace holds only publisher-signed, approved launchers
func (s *Server) handleGetLauncherAuthenticated(w http.ResponseWriter, r *http.Request) {
	s.serveAuthenticatedBinary(w, r, launcherKind)
}

func registerLauncherRoutes(s *Server, api *mux.Router) {
	// Launcher publish/approve/get endpoints (ADR-013 Amendment 1). They use the steward
	// binary's permissions; blobs live under the "launchers" namespace.
	launchers := api.PathPrefix("/installer/launchers").Subrouter()
	launchers.Handle("/{version}/{platform}/{arch}",
		s.requirePermission("installer", "publish:steward")(http.HandlerFunc(s.handlePublishLauncher))).Methods("POST")
	launchers.Handle("/{version}/{platform}/{arch}/approve",
		s.requirePermission("installer", "approve:steward")(http.HandlerFunc(s.handleApproveLauncher))).Methods("POST")
	launchers.Handle("/{version}/{platform}/{arch}",
		s.requirePermission("installer", "read")(http.HandlerFunc(s.handleGetLauncher))).Methods("GET")
}

func init() { RegisterRoutes(registerLauncherRolloutRoutes) }

func registerLauncherRolloutRoutes(s *Server, api *mux.Router) {
	// Launcher rollout endpoints (ADR-013 Amendment 1, point 4). The writes share the
	// steward upgrade permission; halt and rollback are exempt from the presence tap
	// (assurance.go). Handlers return 503 when the config store is not wired.
	launcherRollout := api.PathPrefix("/launcher-rollout").Subrouter()
	launcherRollout.Handle("",
		s.requirePermission("installer", "read")(http.HandlerFunc(s.handleGetLauncherRollout))).Methods("GET")
	launcherRollout.Handle("",
		s.requirePermission("installer", "dispatch:steward")(http.HandlerFunc(s.handleStartLauncherRollout))).Methods("POST")
	launcherRollout.Handle("/halt",
		s.requirePermission("installer", "dispatch:steward")(http.HandlerFunc(s.handleHaltLauncherRollout))).Methods("POST")
	launcherRollout.Handle("/rollback",
		s.requirePermission("installer", "dispatch:steward")(http.HandlerFunc(s.handleRollbackLauncher))).Methods("POST")
}

// A launcher rollout (ADR-013 Amendment 1, point 4) is a declaration in the controller's
// config store: steward.upgrade.desired_launcher_version, with the launcher's own
// downgrade authorization steward.upgrade.allow_launcher_downgrade, written on one
// steward's document or on one tenant's policy document. Each steward places the declared
// launcher itself when config arrives and on each convergence tick, and reports what it
// runs on its heartbeat. There is no push command and no per-steward dispatch record.

// Routes of the launcher rollout endpoints. They are fixed strings, never request-derived.
const (
	launcherRolloutRouteRead     = "GET /api/v1/launcher-rollout"
	launcherRolloutRouteHalt     = "POST /api/v1/launcher-rollout/halt"
	launcherRolloutRouteRollback = "POST /api/v1/launcher-rollout/rollback"
)

// launcherRolloutSource is recorded as the Source of a config entry a launcher rollout
// route writes.
const launcherRolloutSource = "launcher-rollout-admin"

// launcherRolloutRequest is the body of POST /api/v1/launcher-rollout, .../halt and
// .../rollback. Exactly one of StewardID and TenantID names the level written; halt
// takes no version.
type launcherRolloutRequest struct {
	StewardID string `json:"steward_id"`
	TenantID  string `json:"tenant_id"`
	Version   string `json:"version"`
}

// launcherRolloutResponse is the launcher declaration stored at one level: the steward's
// own document or the tenant's policy document. It is never the inherited value.
type launcherRolloutResponse struct {
	StewardID      string `json:"steward_id,omitempty"`
	TenantID       string `json:"tenant_id,omitempty"`
	Version        string `json:"version"`
	AllowDowngrade bool   `json:"allow_downgrade"`
	Declared       bool   `json:"declared"`
}

// launcherRolloutTarget is the authorized level a request reads or writes.
type launcherRolloutTarget struct {
	stewardID string
	// tenantID is the tenant the target belongs to: the named tenant, or the steward's
	// owning tenant.
	tenantID string
	key      *cfgconfig.ConfigKey
}

// response builds the response for the declaration cfg holds at this target.
func (t launcherRolloutTarget) response(cfg *stewardtypes.StewardConfig) launcherRolloutResponse {
	resp := launcherRolloutResponse{}
	if t.stewardID != "" {
		resp.StewardID = t.stewardID
	} else {
		resp.TenantID = t.tenantID
	}
	if cfg != nil && cfg.Steward.Upgrade.DesiredLauncherVersion != "" {
		resp.Version = cfg.Steward.Upgrade.DesiredLauncherVersion
		resp.AllowDowngrade = cfg.Steward.Upgrade.AllowLauncherDowngrade
		resp.Declared = true
	}
	return resp
}

// resourceID names the target in audit rows and log lines: "steward/<id>" or
// "tenant/<id>".
func (t launcherRolloutTarget) resourceID() string {
	if t.stewardID != "" {
		return "steward/" + t.stewardID
	}
	return "tenant/" + t.tenantID
}

// handleGetLauncherRollout handles GET /api/v1/launcher-rollout?steward_id=<id> or
// ?tenant_id=<tenant>. It returns the declaration stored at that level, not the value a
// steward inherits.
func (s *Server) handleGetLauncherRollout(w http.ResponseWriter, r *http.Request) {
	store, ok := s.launcherRolloutConfigStore(w)
	if !ok {
		return
	}
	if _, ok := s.requireActingPrincipal(w, r); !ok {
		return
	}
	q := r.URL.Query()
	target, ok := s.resolveLauncherRolloutTarget(w, r, q.Get("steward_id"), q.Get("tenant_id"), launcherRolloutRouteRead, false)
	if !ok {
		return
	}
	_, cfg, err := readLevelConfig(r.Context(), store, target.key)
	if err != nil {
		s.logger.Error("Failed to read launcher rollout declaration",
			"target", logging.SanitizeLogValue(target.resourceID()),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to read config", "INTERNAL_ERROR")
		return
	}
	s.writeSuccessResponse(w, target.response(cfg))
}

// handleStartLauncherRollout handles POST /api/v1/launcher-rollout. It declares an
// approved launcher version at one level with the launcher downgrade authorization off.
// A person takes a passkey tap; the rollout credential passes only through the
// unattended-rollouts gate.
func (s *Server) handleStartLauncherRollout(w http.ResponseWriter, r *http.Request) {
	s.declareLauncherVersion(w, r, gateRouteStartLauncher, false)
}

// handleRollbackLauncher handles POST /api/v1/launcher-rollout/rollback. It declares an
// approved launcher version older than the one the level already declares and
// authorizes the downgrade with the launcher's own setting (allow_launcher_downgrade,
// never allow_downgrade). No tap, and not gated by the unattended-rollouts setting, so it
// is refused (409) for a level with no declaration and for a version that is not
// strictly older than the declared one: those go through start.
func (s *Server) handleRollbackLauncher(w http.ResponseWriter, r *http.Request) {
	s.declareLauncherVersion(w, r, launcherRolloutRouteRollback, true)
}

// declareLauncherVersion is the start and rollback write: validate, authorize the level,
// gate the rollout credential (start only), require an approved launcher of the version,
// store the declaration, deliver it to a targeted steward and audit.
func (s *Server) declareLauncherVersion(w http.ResponseWriter, r *http.Request, route string, rollback bool) {
	store, ok := s.launcherRolloutConfigStore(w)
	if !ok {
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	req, ok := s.decodeLauncherVersionRequest(w, r)
	if !ok {
		return
	}
	target, ok := s.resolveLauncherRolloutTarget(w, r, req.StewardID, req.TenantID, route, true)
	if !ok {
		return
	}
	if !rollback && s.refuseUnattendedRollout(w, r, principal, target.tenantID, gateRouteStartLauncher) {
		return
	}
	if s.refuseUnapprovedLauncher(w, r, target, req.Version) {
		return
	}

	previous := ""
	cfg, ok := s.writeLauncherDeclaration(w, r, store, principal, target, declareLauncherChange(req.Version, rollback, &previous),
		func(ar *http.Request) {
			s.emitLauncherRolloutAudit(ar, principal, target, launcherDeclarationAction(rollback), req.Version,
				// allow_launcher_downgrade records whether the write authorized a launcher
				// downgrade: true for a rollback. (A key containing "auth" would be redacted.)
				map[string]interface{}{"version": req.Version, "previous_version": previous, "allow_launcher_downgrade": rollback})
		})
	if !ok {
		return
	}
	s.writeSuccessResponse(w, target.response(cfg))
}

// declareLauncherChange is the start (rollback=false) or rollback change to a level's
// upgrade settings. It records the version declared before the change in *previous and
// refuses a rollback checkLauncherRollback does not admit.
func declareLauncherChange(version string, rollback bool, previous *string) func(*stewardtypes.UpgradeConfig) (bool, error) {
	return func(u *stewardtypes.UpgradeConfig) (bool, error) {
		*previous = u.DesiredLauncherVersion
		if u.DesiredLauncherVersion == version && u.AllowLauncherDowngrade == rollback {
			return false, nil // already declared: a no-op
		}
		if rollback {
			if err := checkLauncherRollback(u.DesiredLauncherVersion, version); err != nil {
				return false, err
			}
		}
		u.DesiredLauncherVersion = version
		u.AllowLauncherDowngrade = rollback
		return true, nil
	}
}

// checkLauncherRollback refuses a rollback unless declared (the version the level
// declares now) is set and version is strictly older than it under semantic versioning,
// the comparison the steward applies before it places a launcher. A declared version
// that cannot be compared is refused too.
func checkLauncherRollback(declared, version string) error {
	if declared == "" {
		return &levelConfigRefusal{status: http.StatusConflict, code: "NO_LAUNCHER_DECLARATION",
			message: "No launcher is declared at this level, so there is nothing to roll back; declare a version with POST /api/v1/launcher-rollout"}
	}
	if cmp, err := pkgversion.CompareSemantic(version, declared); err != nil || cmp >= 0 {
		return &levelConfigRefusal{status: http.StatusConflict, code: "ROLLBACK_NOT_OLDER",
			message: fmt.Sprintf("A rollback must declare a version older than the declared launcher %s; declare a newer or equal version with POST /api/v1/launcher-rollout",
				logging.SanitizeLogValue(declared))}
	}
	return nil
}

// launcherDeclarationAction is the audit action of a start or a rollback.
func launcherDeclarationAction(rollback bool) string {
	if rollback {
		return auditLauncherRolledBack
	}
	return auditLauncherRolloutStarted
}

// handleHaltLauncherRollout handles POST /api/v1/launcher-rollout/halt. It removes the
// launcher declaration (version and downgrade authorization) at one level. A steward
// keeps the launcher it runs; nothing is reverted. No tap, and not gated by the
// unattended-rollouts setting.
func (s *Server) handleHaltLauncherRollout(w http.ResponseWriter, r *http.Request) {
	store, ok := s.launcherRolloutConfigStore(w)
	if !ok {
		return
	}
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}
	req, ok := s.decodeLauncherRolloutRequest(w, r)
	if !ok {
		return
	}
	target, ok := s.resolveLauncherRolloutTarget(w, r, req.StewardID, req.TenantID, launcherRolloutRouteHalt, true)
	if !ok {
		return
	}

	removed := ""
	cfg, ok := s.writeLauncherDeclaration(w, r, store, principal, target, func(u *stewardtypes.UpgradeConfig) (bool, error) {
		removed = u.DesiredLauncherVersion
		if u.DesiredLauncherVersion == "" && !u.AllowLauncherDowngrade {
			return false, nil
		}
		u.DesiredLauncherVersion = ""
		u.AllowLauncherDowngrade = false
		return true, nil
	}, func(ar *http.Request) {
		s.emitLauncherRolloutAudit(ar, principal, target, auditLauncherRolloutHalted, removed,
			map[string]interface{}{"removed_version": removed})
	})
	if !ok {
		return
	}
	s.writeSuccessResponse(w, target.response(cfg))
}

// launcherRolloutConfigStore returns the config store the declarations live in, or
// writes a 503 when there is none.
func (s *Server) launcherRolloutConfigStore(w http.ResponseWriter) (cfgconfig.ConfigStore, bool) {
	store := s.rebootWindowConfigStore()
	if store == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Config store not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	return store, true
}

// decodeLauncherRolloutRequest reads the request body, writing a 400 when it is not a
// JSON object of the expected fields.
func (s *Server) decodeLauncherRolloutRequest(w http.ResponseWriter, r *http.Request) (launcherRolloutRequest, bool) {
	var req launcherRolloutRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_BODY")
		return req, false
	}
	return req, true
}

// decodeLauncherVersionRequest reads a start or rollback body and validates its version,
// writing the 400 on failure.
func (s *Server) decodeLauncherVersionRequest(w http.ResponseWriter, r *http.Request) (launcherRolloutRequest, bool) {
	req, ok := s.decodeLauncherRolloutRequest(w, r)
	return req, ok && s.validateLauncherRolloutVersion(w, req.Version)
}

// validateLauncherRolloutVersion requires version and checks it with the validator the
// launcher publish route uses, writing the 400 when it is missing or invalid.
func (s *Server) validateLauncherRolloutVersion(w http.ResponseWriter, version string) bool {
	if version == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "version is required", "MISSING_VERSION")
		return false
	}
	if !stewardBinaryVersionRe.MatchString(version) {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Invalid version: "+logging.SanitizeLogValue(version)+"; must match ^v\\d+\\.\\d+\\.\\d+(-[a-zA-Z0-9][a-zA-Z0-9.-]*)?",
			"INVALID_VERSION")
		return false
	}
	return true
}

// resolveLauncherRolloutTarget requires exactly one of stewardID and tenantID and
// authorizes the caller for it, writing the refusal and returning ok=false otherwise.
//
// A steward is resolved to its owning tenant (live registry, then the durable store); an
// unknown steward, or one outside the caller's scope, is 404 STEWARD_NOT_FOUND, the stance
// of every steward-keyed handler. A tenant outside the caller's subtree is 403
// CROSS_TENANT, as for a rollout start's tenant_id. A root caller subject to the ADR-025
// boundary gets the crossing challenge for a tenant below root with no active crossing.
// write selects the write decision; a read uses the shared read decision.
func (s *Server) resolveLauncherRolloutTarget(w http.ResponseWriter, r *http.Request, stewardID, tenantID, route string, write bool) (launcherRolloutTarget, bool) {
	var target launcherRolloutTarget
	if (stewardID == "") == (tenantID == "") {
		s.writeErrorResponse(w, http.StatusBadRequest, "Exactly one of steward_id or tenant_id is required", "INVALID_TARGET")
		return target, false
	}

	if stewardID != "" {
		if !identifierRegex.MatchString(stewardID) {
			s.writeErrorResponse(w, http.StatusBadRequest, "Invalid steward ID format", "INVALID_STEWARD_ID")
			return target, false
		}
		var stewardTenant string
		var ok bool
		if write {
			stewardTenant, ok = s.authorizeStewardScopeTenant(w, r, stewardID, route)
		} else {
			stewardTenant, ok = s.authorizeStewardReadTenant(w, r, stewardID, route)
		}
		if !ok {
			return target, false
		}
		return launcherRolloutTarget{
			stewardID: stewardID,
			tenantID:  stewardTenant,
			key:       stewardLevelConfigKey(stewardTenant, stewardID),
		}, true
	}

	if !s.authorizeLauncherRolloutTenant(w, r, tenantID, route, write) {
		return target, false
	}
	key, err := s.rebootWindowTenantConfigKey(r.Context(), tenantID)
	if err != nil {
		s.logger.Info("Launcher rollout tenant has no config document",
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
		return target, false
	}
	return launcherRolloutTarget{tenantID: tenantID, key: key}, true
}

// authorizeLauncherRolloutTenant checks the format of a tenant named in the request body
// or query (400 INVALID_TENANT_ID, the tenant path validator the steward tenant move
// uses) and applies the caller's tenant decision to it, which the permission middleware
// cannot see.
func (s *Server) authorizeLauncherRolloutTenant(w http.ResponseWriter, r *http.Request, tenantID, route string, write bool) bool {
	if !tenantPathRegex.MatchString(tenantID) {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid tenant ID format", "INVALID_TENANT_ID")
		return false
	}
	if !write {
		return s.authorizeRecordRead(w, r, tenantID, route, func() {
			s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
		})
	}
	if access := s.tenantAccessForScope(r.Context(), callerTenantScope(r), tenantID, route); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, tenantID) {
			s.writeErrorResponse(w, http.StatusForbidden,
				"Target tenant is outside the caller's authorized subtree", "CROSS_TENANT")
		}
		return false
	}
	return true
}

// launcherReachFilter is the fleet filter selecting the stewards a declaration on
// target reaches: the one steward of a steward-level target, else every steward whose
// tenant is the target tenant or a descendant. A failed subtree walk is returned as an
// error, never narrowed to the target tenant.
func (s *Server) launcherReachFilter(ctx context.Context, target launcherRolloutTarget) (fleet.Filter, error) {
	if target.stewardID != "" {
		return fleet.Filter{IDs: []string{target.stewardID}}, nil
	}
	subtree, err := s.tenantSubtreeIDsErr(ctx, target.tenantID)
	if err != nil {
		return fleet.Filter{}, fmt.Errorf("launcher approval coverage: tenant subtree walk: %w", err)
	}
	ids := make([]string, 0, len(subtree))
	for id := range subtree {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return fleet.Filter{TenantSubtree: target.tenantID, TenantSubtreeIDs: ids}, nil
}

// launcherNamespacesApproved is the rule for a declaration that reaches no steward
// with a known platform and arch: the version must be approved for at least one
// platform and arch in "default", or else in the namespace of the target tenant and
// of each tenant a reached steward belongs to. Any read error is returned and never
// read as approved.
func (s *Server) launcherNamespacesApproved(ctx context.Context, target launcherRolloutTarget, stewards []fleet.StewardResult, version string) (bool, error) {
	if ok, err := s.launcherApprovedIn(ctx, "default", version); err != nil || ok {
		return ok, err
	}
	tenants := map[string]bool{target.tenantID: true}
	for _, st := range stewards {
		tenants[st.TenantID] = true
	}
	for _, tenantID := range sortedAllowList(tenants) {
		ns := installerBlobTenant(tenantID)
		if ns == "default" {
			return false, nil
		}
		if ok, err := s.launcherApprovedIn(ctx, ns, version); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// launcherApprovedIn reports whether a launcher of version is published and approved in
// blob namespace ns for at least one supported platform and arch. The approval must
// cover the SHA-256 recomputed from the stored bytes.
func (s *Server) launcherApprovedIn(ctx context.Context, ns, version string) (bool, error) {
	for _, p := range sortedAllowList(validPlatforms) {
		for _, a := range sortedAllowList(validArchs) {
			ok, err := s.binaryBlobApproved(ctx, launcherKind, ns, version, p, a)
			if err != nil || ok {
				return ok, err
			}
		}
	}
	return false, nil
}

// refuseUnapprovedLauncher writes the refusal and returns true when a declaration on
// target of version is not covered. Every (platform, arch) among the stewards the
// declaration reaches needs an approved launcher of version, checked in the order the
// steward fetches it: its own tenant's namespace, then "default". When it reaches no
// steward with a known platform and arch, the version must be approved for some
// platform and arch (launcherNamespacesApproved). The refusal names no tenant or
// namespace. It fails closed: a missing binary store, approval store or fleet query,
// a failed subtree walk or a failed read refuses with 503.
func (s *Server) refuseUnapprovedLauncher(w http.ResponseWriter, r *http.Request, target launcherRolloutTarget, version string) bool {
	if s.blobStore == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Binary storage not available", "BINARY_STORE_UNAVAILABLE")
		return true
	}
	if s.StewardBinaryApprovalStore() == nil {
		s.writeBinaryApprovalUnavailable(w, launcherKind, errStewardBinaryApprovalUnavailable)
		return true
	}
	ctx := r.Context()
	filter, err := s.launcherReachFilter(ctx, target)
	if err != nil {
		s.writeBinaryApprovalUnavailable(w, launcherKind, err)
		return true
	}
	stewards, err := s.approvalFleetStewards(ctx, filter)
	if err != nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, err.Error(), "FLEET_QUERY_UNAVAILABLE")
		return true
	}
	targets := binaryTargetsOf(stewards)
	var uncovered bool
	var missing rolloutBinaryTarget
	if len(targets) == 0 {
		var approved bool
		approved, err = s.launcherNamespacesApproved(ctx, target, stewards, version)
		uncovered = !approved
	} else {
		missing, uncovered, err = s.newRolloutApprovalCheck(ctx, launcherKind, version).firstUncovered(targets)
	}
	if err != nil {
		s.writeBinaryApprovalUnavailable(w, launcherKind, err)
		return true
	}
	if uncovered {
		s.writeErrorResponse(w, http.StatusForbidden, launcherNotApprovedMessage(version, missing), "NOT_APPROVED")
	}
	return uncovered
}

// launcherNotApprovedMessage is the refusal for a version with no approved launcher.
// missing names the uncovered platform and arch; it is empty when the declaration
// reaches no steward with a known one. It names no tenant or namespace.
func launcherNotApprovedMessage(version string, missing rolloutBinaryTarget) string {
	const advice = "; publish and approve the launcher before declaring it"
	if missing.platform == "" {
		return "No approved launcher for " + logging.SanitizeLogValue(version) + advice
	}
	return fmt.Sprintf("No approved launcher for %s on %s/%s%s", logging.SanitizeLogValue(version),
		logging.SanitizeLogValue(missing.platform), logging.SanitizeLogValue(missing.arch), advice)
}

// writeLauncherDeclaration applies change to the upgrade settings stored at the target
// level, keeping every other field. A write that changes nothing stored is a no-op: no
// audit and no delivery, and the caller still answers 200. When it changed something,
// audit runs first, on a request whose context the client cannot cancel, so a stored
// change is always audited; then the new config is delivered the way a per-steward
// config update is (a durable sync_config delivery record and an immediate sync
// trigger): at once to a targeted steward, or in the background to the registered
// stewards in the targeted tenant's subtree (deliverConfigToTenantSubtree). A delivery that fails is logged
// and its record stays pending (it drains when the steward reconnects); it never fails
// the write, which is already stored.
func (s *Server) writeLauncherDeclaration(w http.ResponseWriter, r *http.Request, store cfgconfig.ConfigStore, principal *Principal, target launcherRolloutTarget, change func(*stewardtypes.UpgradeConfig) (bool, error), audit func(*http.Request)) (*stewardtypes.StewardConfig, bool) {
	cfg, changed, ok := s.modifyLevelConfig(w, r, store, levelConfigWrite{
		key: target.key, actorID: principal.ID, source: launcherRolloutSource, target: target.resourceID(),
	}, func(c *stewardtypes.StewardConfig) (bool, error) {
		return change(&c.Steward.Upgrade)
	})
	if !ok || !changed {
		return cfg, ok
	}
	detached := r.WithContext(context.WithoutCancel(r.Context()))
	audit(detached)
	if target.stewardID != "" {
		s.recordConfigUpdateDelivery(detached, principal, target.stewardID, target.tenantID,
			logging.SanitizeLogValue(target.stewardID), map[string]any{})
		return cfg, true
	}
	s.deliverConfigToTenantSubtree(r.Context(), principal.ID, target.tenantID)
	return cfg, true
}

// tenantDeliveryRecordTimeout bounds the time a tenant-level write waits for the
// delivery records of its stewards, well inside the server's write timeout.
const tenantDeliveryRecordTimeout = 5 * time.Second

// deliverConfigToTenantSubtree delivers a tenant-level config change to every steward
// tenantConfigRecipients returns. The delivery records are committed together before it
// returns, so a steward that is lost or offline, or not reached before a shutdown, gets
// its config sync when it reconnects: a steward does not pull its config on a reconnect
// by itself. When they cannot be, each record is written with its delivery instead. The
// deliveries run in one background goroutine, one steward after another, so the response
// does not wait on them. The goroutine is bound to the server's lifecycle: it stops at
// shutdown and Close waits for it.
func (s *Server) deliverConfigToTenantSubtree(ctx context.Context, issuedBy, tenantID string) {
	if s.controllerService == nil || s.commandStore == nil {
		return
	}
	// The recipients are chosen even if the client has gone: the declaration is stored.
	ctx = context.WithoutCancel(ctx)
	reachable, lost := s.tenantConfigRecipients(ctx, tenantID)
	records := make([]*business.CommandRecord, 0, len(reachable)+len(lost))
	for _, st := range append(reachable, lost...) {
		records = append(records, newConfigUpdateRecord(issuedBy, st.ID, st.TenantID))
	}
	if len(records) == 0 {
		return
	}
	recordCtx, cancel := context.WithTimeout(ctx, tenantDeliveryRecordTimeout)
	err := s.commandStore.CreateCommandRecords(recordCtx, records)
	cancel()
	if err != nil {
		s.logger.Error("Failed to record the config deliveries of a tenant write together; recording them one by one",
			"tenant_id", logging.SanitizeLogValue(tenantID), "error", logging.SanitizeLogValue(err.Error()))
	}
	recorded := err == nil
	lifecycle := s.shutdownContext()
	s.configDeliveryWG.Add(1)
	go func() {
		defer s.configDeliveryWG.Done()
		for i, rec := range records {
			if lifecycle.Err() != nil {
				return
			}
			s.deliverTenantConfigUpdate(lifecycle, rec, recorded, i >= len(reachable))
		}
	}()
}

// deliverTenantConfigUpdate sends rec's config sync, recording rec first when recorded is
// false. The record of a lost steward stays pending whatever the send answers: its
// connection may be dead without the controller having closed it yet, and a send on it
// succeeds locally. The steward then gets the sync again when it connects, which is
// harmless.
func (s *Server) deliverTenantConfigUpdate(ctx context.Context, rec *business.CommandRecord, recorded, lost bool) {
	stewardIDForLog := logging.SanitizeLogValue(rec.StewardID)
	if !recorded {
		if err := s.commandStore.CreateCommandRecord(ctx, rec); err != nil {
			// Send it all the same: the row exists when the store reported a failure for
			// a batch that it committed.
			s.logger.Warn("Failed to durably record config update delivery",
				"steward_id", stewardIDForLog, "error", logging.SanitizeLogValue(err.Error()))
		}
	}
	if !lost {
		s.deliverConfigUpdate(ctx, rec, rec.StewardID, stewardIDForLog)
		return
	}
	if s.commandPublisher == nil {
		return
	}
	if err := s.commandPublisher.TriggerConfigSyncWithID(ctx, rec.ID, rec.StewardID); err != nil {
		s.logger.Debug("Config sync of a lost steward waits for its reconnect",
			"steward_id", stewardIDForLog, "error", logging.SanitizeLogValue(err.Error()))
	}
}

// tenantConfigRecipients are the registered stewards of tenantID's subtree that a
// tenant-level config change is delivered to: the reachable ones, and the lost ones,
// which may connect again. A steward that went silent while this node ran is lost in its
// durable record only; when those records cannot be read every steward counts as lost,
// which costs a second sync and loses none. Deregistered, revoked, quarantined and
// tampered stewards are left out.
func (s *Server) tenantConfigRecipients(ctx context.Context, tenantID string) (reachable, lost []*service.StewardInfo) {
	subtree := s.tenantSubtreeIDs(ctx, tenantID)
	recordedLost, readOK := s.stewardIDsRecordedLost(ctx)
	// System-internal fleet read: the subtree filter below is the authoritative scope,
	// and the caller was authorized for tenantID before the write.
	for _, st := range s.controllerService.ListFleetStewards(ctxkeys.WithSystem(ctx)) {
		switch {
		case st == nil || !subtree.Contains(st.TenantID):
		case st.Status == string(business.StewardStatusLost):
			lost = append(lost, st)
		case !push.Reachable(st.Status) || !stewardReachable(st.Status):
		case !readOK || recordedLost[st.ID]:
			lost = append(lost, st)
		default:
			reachable = append(reachable, st)
		}
	}
	return reachable, lost
}

// stewardIDsRecordedLost returns the IDs of the stewards whose durable record is lost, and
// whether the records could be read.
func (s *Server) stewardIDsRecordedLost(ctx context.Context) (map[string]bool, bool) {
	if s.stewardStore == nil {
		return nil, true
	}
	recs, err := s.stewardStore.ListStewardsByStatus(ctx, business.StewardStatusLost)
	if err != nil {
		s.logger.Warn("Failed to list the lost stewards for a tenant config delivery",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, false
	}
	ids := make(map[string]bool, len(recs))
	for _, rec := range recs {
		ids[rec.ID] = true
	}
	return ids, true
}

// emitLauncherRolloutAudit audits a launcher rollout write under the target's tenant and
// writes its marker row, as upgrade dispatch and rollback do.
func (s *Server) emitLauncherRolloutAudit(r *http.Request, principal *Principal, target launcherRolloutTarget, action, version string, details map[string]interface{}) {
	details["tenant_id"] = target.tenantID
	if target.stewardID != "" {
		details["steward_id"] = target.stewardID
		details["target_kind"] = "steward"
	} else {
		details["target_kind"] = "tenant"
	}
	s.emitOperatorDeployEvent(r, principal, rolloutAuditEvent{
		tenantID:     target.tenantID,
		action:       action,
		markerKind:   action,
		resourceType: "launcher_rollout",
		resourceID:   target.resourceID(),
		revision:     version,
		severity:     business.AuditSeverityHigh,
		details:      details,
	})
}

// sortedAllowList returns the keys of m in order, so a check over an allow-list visits it the
// same way every time.
func sortedAllowList(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
