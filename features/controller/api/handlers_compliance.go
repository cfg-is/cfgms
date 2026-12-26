// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/service"
	reportinterfaces "github.com/cfgis/cfgms/features/reports/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ComplianceStatusResponse represents the compliance status of a steward.
// Status derives from the drift signal (DNA delta detection) and the result of
// the last configuration run, not from agent liveness. ConnectionStatus carries
// the liveness/connectivity state separately so operators can distinguish "drifted but connected" from "lost."
type ComplianceStatusResponse struct {
	DeviceID   string `json:"device_id"`
	DeviceName string `json:"device_name"`
	// Status is "compliant", "warning" or "critical".
	Status           string `json:"status"`
	ConnectionStatus string `json:"connection_status"` // fleet status, e.g. "active" or "lost" (service.FleetStatus) — liveness only
	DaysUntilBreach  int    `json:"days_until_breach"`
	LastChecked      string `json:"last_checked"` // ISO 8601 timestamp
	AlertLevel       string `json:"alert_level"`  // "info", "warning", "critical"
}

// ComplianceReportResponse represents detailed compliance information.
// Status derives from the drift signal and the result of the last configuration
// run; ConnectionStatus carries liveness separately.
type ComplianceReportResponse struct {
	DeviceID          string                     `json:"device_id"`
	DeviceName        string                     `json:"device_name"`
	Status            string                     `json:"status"`            // from drift signal and last run
	ConnectionStatus  string                     `json:"connection_status"` // fleet status, as in ComplianceStatusResponse — liveness only
	DaysUntilBreach   int                        `json:"days_until_breach"`
	MissingPatches    []MissingPatchResponse     `json:"missing_patches"`
	OSVersion         string                     `json:"os_version"`
	LastPatchDate     string                     `json:"last_patch_date"` // ISO 8601
	ReportGeneratedAt string                     `json:"report_generated_at"`
	Policy            PatchPolicyResponse        `json:"policy"`
	CompatibilityInfo *CompatibilityInfoResponse `json:"compatibility_info,omitempty"`
	// ResourcesNotApplied lists what the last configuration run did not apply;
	// ResourcesNotAppliedOmitted counts those beyond the stored limit.
	ResourcesNotApplied        []ResourceNotAppliedResponse `json:"resources_not_applied"`
	ResourcesNotAppliedOmitted int                          `json:"resources_not_applied_omitted,omitempty"`
}

// ResourceNotAppliedResponse names a resource the last run did not apply.
// Resource is empty for a required module that could not be installed and that no
// resource uses, and Module too for a run that failed as a whole.
type ResourceNotAppliedResponse struct {
	Resource string `json:"resource"`
	Module   string `json:"module"`
	Reason   string `json:"reason"`
}

// StewardComplianceInfo is the compliance part of GET /api/v1/stewards/{id}: the status
// and the list of the compliance report, or Error alone.
type StewardComplianceInfo struct {
	Status                     string                       `json:"status,omitempty"`
	ResourcesNotApplied        []ResourceNotAppliedResponse `json:"resources_not_applied,omitzero"`
	ResourcesNotAppliedOmitted int                          `json:"resources_not_applied_omitted,omitempty"`
	// Error is one of the compliance* codes; the other fields are then absent.
	Error string `json:"error,omitempty"`
}

const (
	// complianceNotPermitted: the caller does not hold steward:read-compliance.
	complianceNotPermitted = "not_permitted"
	// complianceAssuranceRequired: the caller holds it and does not meet its assurance
	// requirement in this request.
	complianceAssuranceRequired = "assurance_required"
	// complianceUnavailable: the verdict could not be determined.
	complianceUnavailable = "unavailable"
)

// MissingPatchResponse represents a missing patch
type MissingPatchResponse struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	Category     string `json:"category"`
	ReleaseDate  string `json:"release_date"` // ISO 8601
	DaysOverdue  int    `json:"days_overdue"`
	DaysUntilDue int    `json:"days_until_due"`
}

// PatchPolicyResponse represents the applied patch policy
type PatchPolicyResponse struct {
	CriticalDeadlineDays         int  `json:"critical_deadline_days"`
	ImportantDeadlineDays        int  `json:"important_deadline_days"`
	ModerateDeadlineDays         int  `json:"moderate_deadline_days"`
	LowDeadlineDays              int  `json:"low_deadline_days"`
	WarningThresholdDays         int  `json:"warning_threshold_days"`
	CriticalThresholdDays        int  `json:"critical_threshold_days"`
	MaintenanceWindowsConfigured bool `json:"maintenance_windows_configured"`
}

// CompatibilityInfoResponse represents Windows 11 upgrade compatibility
type CompatibilityInfoResponse struct {
	Windows11Compatible bool     `json:"windows11_compatible"`
	MissingRequirements []string `json:"missing_requirements"`
	Warnings            []string `json:"warnings,omitempty"`
	LastChecked         string   `json:"last_checked"` // ISO 8601
}

// ComplianceSummaryResponse represents system-wide compliance status
type ComplianceSummaryResponse struct {
	TotalDevices     int                      `json:"total_devices"`
	CompliantDevices int                      `json:"compliant_devices"`
	WarningDevices   int                      `json:"warning_devices"`
	CriticalDevices  int                      `json:"critical_devices"`
	BreachedDevices  int                      `json:"breached_devices"`
	ByTenant         []TenantComplianceStatus `json:"by_tenant"`
	GeneratedAt      string                   `json:"generated_at"`
}

// TenantComplianceStatus represents compliance status for a tenant
type TenantComplianceStatus struct {
	TenantID         string `json:"tenant_id"`
	TenantName       string `json:"tenant_name"`
	TotalDevices     int    `json:"total_devices"`
	CompliantDevices int    `json:"compliant_devices"`
	WarningDevices   int    `json:"warning_devices"`
	CriticalDevices  int    `json:"critical_devices"`
	BreachedDevices  int    `json:"breached_devices"`
}

// TenantComplianceDevice is one device row of a tenant's compliance drill-down.
// Status uses the same buckets as the summary.
type TenantComplianceDevice struct {
	StewardID string `json:"steward_id"`
	Hostname  string `json:"hostname"`
	Status    string `json:"status"` // "compliant", "warning", "critical"
}

// TenantComplianceDevicesResponse is a page of a tenant's devices.
type TenantComplianceDevicesResponse struct {
	TenantID string                   `json:"tenant_id"`
	Devices  []TenantComplianceDevice `json:"devices"`
	Total    int                      `json:"total"`
	Limit    int                      `json:"limit"`
	Offset   int                      `json:"offset"`
}

// tenantDevicesDefaultLimit is the page size when ?limit is absent.
const tenantDevicesDefaultLimit = 50

// complianceDashboardWindow is the default look-back window for compliance
// queries. Matches the reports engine dashboard default.
const complianceDashboardWindow = 24 * time.Hour

// complianceTimeBuffer is added to the range End so drift events computed
// immediately after the handler captures "now" still fall within the range.
// DetectDrift sets event.Timestamp = time.Now() at detection time, which is
// always after the handler's snapshot of "now"; without this buffer the filter
// inside GetDriftEvents would drop those events.
const complianceTimeBuffer = time.Minute

// stewardDetailComplianceTimeout bounds the verdict in the steward detail. It is well under
// the write timeout of the REST server.
const stewardDetailComplianceTimeout = 5 * time.Second

// riskLevelToCompliance maps a DeviceStats.RiskLevel directly to the
// compliance status and alert-level strings the API returns.
// Reading RiskLevel directly (rather than re-deriving from ComplianceScore)
// preserves calculateRiskLevel's critical-event override:
//
//	criticalCount > 0 || complianceScore < 0.3  →  Critical
//
// A score-only threshold would silently drop that override.
func riskLevelToCompliance(level reportinterfaces.RiskLevel) (status, alertLevel string) {
	switch level {
	case reportinterfaces.RiskLevelLow:
		return "compliant", "info"
	case reportinterfaces.RiskLevelMedium:
		return "warning", "warning"
	default: // RiskLevelHigh and RiskLevelCritical
		return "critical", "critical"
	}
}

// complianceVerdict is the compliance status and alert level of a device: the
// drift verdict, raised from compliant to warning when the last configuration
// run is incomplete.
func complianceVerdict(level reportinterfaces.RiskLevel, run *business.StewardRunResult) (status, alertLevel string) {
	status, alertLevel = riskLevelToCompliance(level)
	if status == "compliant" && run.Incomplete() {
		return "warning", "warning"
	}
	return status, alertLevel
}

// lastRun reads the last run result of one steward for a caller authorized for
// tenantID. Without a store or a record there is none; any other failure is
// returned, so it never reads as compliant. A record that has moved to another
// tenant since the authorization is business.ErrStewardNotFound.
func (s *Server) lastRun(ctx context.Context, stewardID, tenantID string) (*business.StewardRunResult, error) {
	if s.stewardStore == nil {
		return nil, nil
	}
	rec, err := s.stewardStore.GetSteward(ctx, stewardID)
	if errors.Is(err, business.ErrStewardNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read last run: %w", err)
	}
	if rec.TenantID != "" && rec.TenantID != tenantID {
		return nil, business.ErrStewardNotFound
	}
	return rec.LastRun, nil
}

// lastRuns is lastRun for the whole fleet, in one read.
func (s *Server) lastRuns(ctx context.Context) (map[string]*business.StewardRunResult, error) {
	if s.stewardStore == nil {
		return nil, nil
	}
	records, err := s.stewardStore.ListStewards(ctx)
	if err != nil {
		return nil, fmt.Errorf("read last runs: %w", err)
	}
	runs := make(map[string]*business.StewardRunResult, len(records))
	for _, rec := range records {
		runs[rec.ID] = rec.LastRun
	}
	return runs, nil
}

// complianceStatuses returns the compliance status of every steward in ids.
func (s *Server) complianceStatuses(ctx context.Context, ids []string) (map[string]string, error) {
	statuses := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return statuses, nil
	}
	now := time.Now().UTC()
	statsMap, err := s.dataProvider.GetDeviceStats(ctx, ids, reportinterfaces.TimeRange{
		Start: now.Add(-complianceDashboardWindow),
		End:   now.Add(complianceTimeBuffer),
	})
	if err != nil {
		return nil, fmt.Errorf("get device stats: %w", err)
	}
	runs, err := s.lastRuns(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		// A requested steward missing from the result had its stats calculation
		// fail (storage error), which the provider logs and skips. Its zero-value
		// stats would count as "critical", so the request fails instead.
		stats, ok := statsMap[id]
		if !ok {
			return nil, fmt.Errorf("incomplete device stats: none for steward %s", id)
		}
		statuses[id], _ = complianceVerdict(stats.RiskLevel, runs[id])
	}
	return statuses, nil
}

// stewardComplianceData is what the two single-steward compliance endpoints share.
type stewardComplianceData struct {
	id         string
	connection string
	status     string
	alertLevel string
	lastSeen   string // ISO 8601
	run        *business.StewardRunResult
	now        time.Time
}

// complianceSteward returns the steward that a compliance read of route names, with its
// status as the fleet knows it. On false the response has been written.
func (s *Server) complianceSteward(w http.ResponseWriter, r *http.Request, route string) (*service.StewardInfo, bool) {
	if s.dataProvider == nil {
		http.Error(w, "compliance data unavailable", http.StatusServiceUnavailable)
		return nil, false
	}

	stewardID := mux.Vars(r)["id"]
	if stewardID == "" {
		http.Error(w, "steward ID is required", http.StatusBadRequest)
		return nil, false
	}

	stewardInfo, found := s.fleetStewardInfo(r.Context(), stewardID)
	if !found {
		// Not known to this node: a peer node may serve it, and the record is shared.
		var ok bool
		if stewardInfo, ok = s.recordedSteward(w, r, stewardID, route); !ok {
			return nil, false
		}
	}

	// Cross-tenant guard: a caller scoped to tenant A must not see tenant B's
	// steward compliance data. 404 (not 403) avoids disclosing steward existence
	// across tenants — matching tenantScopedTerminalWrapper behavior.
	return stewardInfo, s.authorizeRecordRead(w, r, stewardInfo.TenantID, route, func() {
		http.Error(w, "steward not found", http.StatusNotFound)
	})
}

// recordedSteward returns a steward from its durable record alone. On false the
// response has been written.
func (s *Server) recordedSteward(w http.ResponseWriter, r *http.Request, stewardID, route string) (*service.StewardInfo, bool) {
	rec, err := (*business.StewardRecord)(nil), business.ErrStewardNotFound
	if s.stewardStore != nil {
		rec, err = s.stewardStore.GetSteward(r.Context(), stewardID)
	}
	// A record without a tenant does not say who may read it.
	if errors.Is(err, business.ErrStewardNotFound) || (err == nil && rec.TenantID == "") {
		http.Error(w, "steward not found", http.StatusNotFound)
		return nil, false
	}
	if err != nil {
		s.logger.Error("Failed to read the steward record for compliance",
			"route", route,
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return nil, false
	}
	return stewardFromRecord(rec), true
}

// stewardFromRecord is what the compliance reads need of a steward that is known from its
// durable record alone.
func stewardFromRecord(rec *business.StewardRecord) *service.StewardInfo {
	return &service.StewardInfo{ID: rec.ID, TenantID: rec.TenantID, Status: string(rec.Status), LastHeartbeat: recordLastSeen(rec)}
}

// stewardCompliance authorizes the request for one steward and reads its
// verdict. ok is false when the response has been written.
func (s *Server) stewardCompliance(w http.ResponseWriter, r *http.Request, route string) (data stewardComplianceData, ok bool) {
	stewardInfo, ok := s.complianceSteward(w, r, route)
	if !ok {
		return data, false
	}
	data, err := s.complianceOf(r.Context(), stewardInfo, route)
	if errors.Is(err, business.ErrStewardNotFound) {
		http.Error(w, "steward not found", http.StatusNotFound)
		return data, false
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return data, false
	}
	return data, true
}

// complianceOf reads the verdict of a steward the caller was authorized to read. It logs
// a failure before it returns it. A steward that has moved to another tenant since the
// authorization is business.ErrStewardNotFound.
func (s *Server) complianceOf(ctx context.Context, stewardInfo *service.StewardInfo, route string) (data stewardComplianceData, err error) {
	stewardID := stewardInfo.ID

	now := time.Now().UTC()
	statsMap, err := s.dataProvider.GetDeviceStats(ctx, []string{stewardID}, reportinterfaces.TimeRange{
		Start: now.Add(-complianceDashboardWindow),
		End:   now.Add(complianceTimeBuffer),
	})
	if err != nil {
		s.logger.Error("Failed to get device stats for compliance",
			"route", route,
			"error", logging.SanitizeLogValue(err.Error()))
		return data, fmt.Errorf("get device stats: %w", err)
	}

	// A DataProvider omits any device whose stats it could not compute: a storage
	// read failure is logged and the device skipped, so one unreadable device never
	// fails a fleet-wide query. For a single explicitly-requested steward that
	// omission IS the failure — indexing the map anyway yields a zero-value
	// DeviceStats whose empty RiskLevel maps to "critical", turning a storage
	// outage into a fabricated compliance verdict. Fail loudly instead.
	stats, found := statsMap[stewardID]
	if !found {
		s.logger.Error("No compliance stats returned for steward",
			"route", route,
			"steward_id", logging.SanitizeLogValue(stewardID))
		return data, errors.New("no device stats for the steward")
	}

	run, err := s.lastRun(ctx, stewardID, stewardInfo.TenantID)
	if errors.Is(err, business.ErrStewardNotFound) {
		return data, err
	}
	if err != nil {
		s.logger.Error("Failed to read the last run for compliance",
			"route", route,
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return data, err
	}

	lastSeen := stats.LastSeen
	if lastSeen.IsZero() {
		lastSeen = stewardInfo.LastHeartbeat
	}
	data = stewardComplianceData{
		id:         stewardID,
		connection: stewardInfo.Status,
		lastSeen:   lastSeen.UTC().Format(time.RFC3339),
		run:        run,
		now:        now,
	}
	data.status, data.alertLevel = complianceVerdict(stats.RiskLevel, run)
	return data, nil
}

// stewardDetailCompliance is the compliance part of the detail of a steward whose tenant
// the caller was authorized for. It holds the verdict only for a caller that passes the
// gate of the compliance report without a step-up, and it is never nil. It has its own
// time limit, so that a slow store costs the detail its verdict and nothing else.
func (s *Server) stewardDetailCompliance(r *http.Request, stewardInfo *service.StewardInfo) *StewardComplianceInfo {
	const route = "GET /api/v1/stewards/{id}"
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	permissionID := s.buildPermissionID("steward", "read-compliance")
	if !s.hasPermission(principal, permissionID) {
		return &StewardComplianceInfo{Error: complianceNotPermitted}
	}
	pr, err := s.assuranceForRead(r, principal, permissionID)
	if err != nil || s.dataProvider == nil {
		return &StewardComplianceInfo{Error: complianceUnavailable}
	}
	if !assuranceFloorMet(pr) || (pr.assuranceReq.RequireUserPresence && !pr.floorsLifted()) {
		return &StewardComplianceInfo{Error: complianceAssuranceRequired}
	}
	ctx, cancel := context.WithTimeout(r.Context(), stewardDetailComplianceTimeout)
	defer cancel()
	data, err := s.complianceOf(ctx, stewardInfo, route)
	if err != nil {
		return &StewardComplianceInfo{Error: complianceUnavailable}
	}
	info := &StewardComplianceInfo{Status: data.status}
	info.ResourcesNotApplied, info.ResourcesNotAppliedOmitted = resourcesNotApplied(data.run)
	return info
}

// resourcesNotApplied renders the resources of run; the list is never nil.
func resourcesNotApplied(run *business.StewardRunResult) ([]ResourceNotAppliedResponse, int) {
	list := []ResourceNotAppliedResponse{}
	if run == nil {
		return list, 0
	}
	for _, r := range run.NotApplied {
		list = append(list, ResourceNotAppliedResponse{Resource: r.Resource, Module: r.Module, Reason: r.Reason})
	}
	return list, run.NotAppliedOmitted
}

// handleGetStewardCompliance returns the compliance status for a specific steward.
//
// GET /api/v1/stewards/{id}/compliance
//
// Compliance status is derived from the drift signal produced by GetDeviceStats
// and the result of the last configuration run, not from the steward's
// connection status, which is included separately as connection_status.
// Returns 503 when the data provider is unavailable.
func (s *Server) handleGetStewardCompliance(w http.ResponseWriter, r *http.Request) {
	data, ok := s.stewardCompliance(w, r, "GET /api/v1/stewards/{id}/compliance")
	if !ok {
		return
	}

	response := ComplianceStatusResponse{
		DeviceID:         data.id,
		DeviceName:       data.id,
		Status:           data.status,
		ConnectionStatus: data.connection,
		DaysUntilBreach:  0,
		LastChecked:      data.lastSeen,
		AlertLevel:       data.alertLevel,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		s.logger.Error("Failed to encode compliance status response", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
}

// handleGetStewardComplianceReport returns detailed compliance report for a steward.
//
// GET /api/v1/stewards/{id}/compliance/report
//
// Compliance status is derived from the drift signal and the result of the last
// configuration run, whose resources that were not applied are listed;
// connection status is present as a separate connection_status field.
// Returns 503 when the data provider is unavailable.
func (s *Server) handleGetStewardComplianceReport(w http.ResponseWriter, r *http.Request) {
	data, ok := s.stewardCompliance(w, r, "GET /api/v1/stewards/{id}/compliance/report")
	if !ok {
		return
	}

	// Return real steward data; patch details require patch module integration
	response := ComplianceReportResponse{
		DeviceID:          data.id,
		DeviceName:        data.id,
		Status:            data.status,
		ConnectionStatus:  data.connection,
		DaysUntilBreach:   0,
		MissingPatches:    []MissingPatchResponse{},
		OSVersion:         "",
		LastPatchDate:     data.lastSeen,
		ReportGeneratedAt: data.now.Format(time.RFC3339),
		Policy: PatchPolicyResponse{
			CriticalDeadlineDays:         7,
			ImportantDeadlineDays:        14,
			ModerateDeadlineDays:         30,
			LowDeadlineDays:              60,
			WarningThresholdDays:         7,
			CriticalThresholdDays:        1,
			MaintenanceWindowsConfigured: false,
		},
	}
	response.ResourcesNotApplied, response.ResourcesNotAppliedOmitted = resourcesNotApplied(data.run)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		s.logger.Error("Failed to encode compliance report response", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
}

// complianceFleet returns the stewards that the compliance summary and the tenant device
// list count: the fleet without the deregistered ones, whose last verdict no run can
// change. Hidden and quarantined stewards count.
func (s *Server) complianceFleet(ctx context.Context) []*service.StewardInfo {
	visibility := stewardListVisibility{includeQuarantined: true, includeHidden: true}
	return slices.DeleteFunc(s.controllerService.ListFleetStewards(ctx), func(st *service.StewardInfo) bool {
		return visibility.excludes(st.Status, st.Status, st.Hidden)
	})
}

// countTenantCompliance counts the stewards ids of one tenant by their status.
func countTenantCompliance(tenantID string, ids []string, statuses map[string]string) TenantComplianceStatus {
	tcs := TenantComplianceStatus{TenantID: tenantID, TenantName: tenantID, TotalDevices: len(ids)}
	for _, id := range ids {
		switch statuses[id] {
		case "compliant":
			tcs.CompliantDevices++
		case "warning":
			tcs.WarningDevices++
		default: // "critical"
			tcs.CriticalDevices++
		}
	}
	return tcs
}

// handleGetComplianceSummary returns system-wide compliance summary.
//
// GET /api/v1/compliance/summary
//
// Query parameters:
// - tenant_id: Filter by specific tenant (optional, root/unscoped callers only)
//
// Compliance buckets are derived from DeviceStats.RiskLevel (drift signal) and
// the last configuration run, not from steward connection status.
// Returns 503 when the data provider is unavailable.
func (s *Server) handleGetComplianceSummary(w http.ResponseWriter, r *http.Request) {
	if s.dataProvider == nil {
		http.Error(w, "compliance data unavailable", http.StatusServiceUnavailable)
		return
	}

	// TenantID is always taken from the authenticated context for scoped callers;
	// unscoped callers may use the tenant_id query param to filter.
	tenantFilter := r.URL.Query().Get("tenant_id")

	// Collect steward IDs while applying tenant scoping from the steward registry.
	stewardsByTenant := make(map[string][]string) // tenantID → steward IDs
	// A root caller subject to the ADR-025 boundary counts only root-tenant and
	// crossing-covered stewards (Issue #4715); a tenant-scoped caller keeps its subtree.
	readScope := s.tenantReadScope(r, "GET /api/v1/compliance/summary")
	tenantScoped := callerTenantScope(r).IsTenant() // tenant_id applies to unscoped callers only
	for _, st := range s.complianceFleet(r.Context()) {
		if !readScope.Allows(st.TenantID) {
			continue
		}
		if tenantFilter != "" && !tenantScoped && st.TenantID != tenantFilter {
			continue
		}
		stewardsByTenant[st.TenantID] = append(stewardsByTenant[st.TenantID], st.ID)
	}

	// Gather all steward IDs for a single bulk DeviceStats call.
	var allIDs []string
	for _, ids := range stewardsByTenant {
		allIDs = append(allIDs, ids...)
	}

	statuses, err := s.complianceStatuses(r.Context(), allIDs)
	if err != nil {
		s.logger.Error("Failed to determine compliance for the summary",
			"error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	// Aggregate the counts per tenant and in total.
	totalDevices := 0
	compliantDevices := 0
	warningDevices := 0
	criticalDevices := 0
	byTenant := make([]TenantComplianceStatus, 0, len(stewardsByTenant))
	for tenantID, ids := range stewardsByTenant {
		tcs := countTenantCompliance(tenantID, ids, statuses)
		totalDevices += tcs.TotalDevices
		compliantDevices += tcs.CompliantDevices
		warningDevices += tcs.WarningDevices
		criticalDevices += tcs.CriticalDevices
		byTenant = append(byTenant, tcs)
	}

	response := ComplianceSummaryResponse{
		TotalDevices:     totalDevices,
		CompliantDevices: compliantDevices,
		WarningDevices:   warningDevices,
		CriticalDevices:  criticalDevices,
		BreachedDevices:  0, // Requires patch module integration
		ByTenant:         byTenant,
		GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(response); err != nil {
		s.logger.Error("Failed to encode compliance summary response", "error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
}

// deviceRef names one device of the tenant device list.
type deviceRef struct{ id, hostname string }

// tenantDeviceRefs returns the devices of tenantID in the order of their steward IDs.
func (s *Server) tenantDeviceRefs(ctx context.Context, tenantID string) []deviceRef {
	var refs []deviceRef
	for _, st := range s.complianceFleet(ctx) {
		if st.TenantID != tenantID {
			continue
		}
		hostname := ""
		if st.DNA != nil {
			hostname = service.FlattenDNAFragments(st.DNA.Fragments)["hostname"]
		}
		refs = append(refs, deviceRef{id: st.ID, hostname: hostname})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].id < refs[j].id })
	return refs
}

// handleGetTenantComplianceDevices returns a page of one tenant's devices with
// their compliance status.
//
// GET /api/v1/compliance/tenants/{id}/devices?limit=&offset=
//
// The tenant must be within the caller's scope (ADR-025); a tenant outside it
// returns 404 without disclosing whether it exists, and a root caller subject to
// the crossing boundary receives the crossing challenge. Devices are sorted by
// steward ID so pages are stable. Returns 503 when the data provider is
// unavailable.
func (s *Server) handleGetTenantComplianceDevices(w http.ResponseWriter, r *http.Request) {
	if s.dataProvider == nil {
		http.Error(w, "compliance data unavailable", http.StatusServiceUnavailable)
		return
	}

	tenantID := mux.Vars(r)["id"]
	if tenantID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "tenant id is required", "MISSING_TENANT_ID")
		return
	}

	limit, offset, paginated, err := parseStewardPagination(r.URL.Query())
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, err.Error(), "INVALID_PAGINATION")
		return
	}
	if !paginated {
		limit = tenantDevicesDefaultLimit
	}

	if access := s.tenantAccessForScope(r.Context(), callerTenantScope(r), tenantID, "compliance/tenants/devices"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, tenantID) {
			s.writeErrorResponse(w, http.StatusNotFound, "tenant not found", "TENANT_NOT_FOUND")
		}
		return
	}

	refs := s.tenantDeviceRefs(r.Context(), tenantID)
	total := len(refs)
	start := min(offset, total)
	end := min(start+limit, total)
	page := refs[start:end]

	ids := make([]string, len(page))
	for i, ref := range page {
		ids[i] = ref.id
	}
	statuses, err := s.complianceStatuses(r.Context(), ids)
	if err != nil {
		s.logger.Error("Failed to determine compliance for tenant devices",
			"error", logging.SanitizeLogValue(err.Error()))
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	devices := make([]TenantComplianceDevice, 0, len(page))
	for _, ref := range page {
		devices = append(devices, TenantComplianceDevice{StewardID: ref.id, Hostname: ref.hostname, Status: statuses[ref.id]})
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(TenantComplianceDevicesResponse{
		TenantID: tenantID, Devices: devices, Total: total, Limit: limit, Offset: offset,
	}); err != nil {
		s.logger.Error("Failed to encode tenant compliance devices response", "error", logging.SanitizeLogValue(err.Error()))
	}
}
