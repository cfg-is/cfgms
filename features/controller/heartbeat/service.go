// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package heartbeat provides heartbeat monitoring for steward connections.
//
// This service monitors steward heartbeats via the ControlPlaneProvider and provides
// failover detection with <15 second detection time as required by Story #198.
//
// Story #363: Uses ControlPlaneProvider abstraction for transport-agnostic heartbeat monitoring.
package heartbeat

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/audit"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
)

// StewardStatus represents the current status of a steward.
type StewardStatus struct {
	StewardID string
	// LastHeartbeat is the steward-supplied send time (steward clock) from the
	// most recent heartbeat. It is reported for observability ONLY and must NOT
	// be used for staleness detection — see receivedAt. Trusting a steward-
	// asserted timestamp for the controller's own liveness accounting is unsound
	// under clock skew, delivery latency, or a compromised steward.
	LastHeartbeat  time.Time
	Status         string
	Healthy        bool
	Metrics        map[string]string
	MissedBeats    int
	ConnectedSince time.Time

	// receivedAt is the controller's wall-clock time when the most recent
	// heartbeat was received. Staleness is measured against this (not the
	// steward-supplied LastHeartbeat) so offline detection is purely controller-
	// local and immune to clock skew and steward-supplied-time manipulation
	// (Issue #2037).
	receivedAt time.Time

	// DNAHash is the most-recently reported DNA attribute hash from the steward
	// heartbeat, kept for status output. It is not compared with expectedDNAHash.
	// Empty when the steward has not yet sent a DNA hash (older steward versions).
	DNAHash string

	// ActiveSessions is the number of active control-channel streams reported by the steward.
	// Value is 1 when connected, 0 otherwise.
	ActiveSessions int

	// ConnectionState is the steward's self-reported connection state string.
	// Values: "connected", "disconnected", "connecting", "reconnecting".
	ConnectionState string

	// Reasons is the steward's current health reason set from its latest
	// heartbeat, capped on receive. It replaces the previous set every
	// heartbeat; empty when the steward reports none.
	Reasons []controlplaneTypes.HealthReason

	// expectedDNAHash is the host aggregate root the controller expects the
	// steward to report, set after a successful full DNA sync. Compared against
	// the heartbeat's DNAAggregateRoot to detect DNA the controller has not seen.
	// Empty means the controller knows no root to expect, for example because it
	// has never fully synced this steward or could not store its last full sync
	// (ForgetExpectedDNAHash); a well-formed heartbeat root then counts as a
	// mismatch, so the steward is asked for the full sync the controller is
	// missing.
	expectedDNAHash string

	// syncRequestRoot is the heartbeat root the last full-sync request was made
	// for, and syncRequestAt the controller time (Service.now) of that request.
	// While both are set and less than the sync-request interval has passed,
	// a mismatch with the same root requests no further sync. A heartbeat whose
	// root equals expectedDNAHash, or SetExpectedDNAHash, clears them. They are
	// ephemeral: after a restart the next mismatch requests a sync at once.
	syncRequestRoot string
	syncRequestAt   time.Time
}

// StatusChangeCallback is called when a steward's status changes.
type StatusChangeCallback func(stewardID string, healthy bool, status StewardStatus)

// DNAHashMismatchCallback is called when a heartbeat carries a well-formed DNA
// aggregate root that differs from the expected hash. No expected hash yet (a
// steward the controller has never fully synced) counts as a mismatch. The
// controller should respond by sending CommandSyncDNA to request a full sync
// over the data plane. It is called at most once per steward and heartbeat root
// within Config.DNASyncRequestInterval, so a sync that is still running or was
// rejected is not requested again on every heartbeat; a different root, or
// SetExpectedDNAHash, ends that hold at once.
type DNAHashMismatchCallback func(stewardID string)

// HeartbeatReceivedCallback is called on every heartbeat, unconditionally.
// Unlike OnStatusChange which fires only on healthy→unhealthy transitions,
// this fires on every received heartbeat so components like the job dispatcher
// can use the heartbeat as a trigger to drain pending work. reasons is the
// heartbeat's health reason set after the receive-side caps were re-applied
// (nil when the steward reports none); the callback owns persisting it.
type HeartbeatReceivedCallback func(stewardID string, reasons []controlplaneTypes.HealthReason)

// RepairHeartbeatCallback is called for a heartbeat that reports repair.completed.
// peerSerial is the serial of the client certificate that authenticated the
// stream the heartbeat arrived on (stamped by the control-plane provider, never
// taken from the heartbeat body). It lets the receiver count only heartbeats on
// the repaired steward's new certificate (Issue #5727).
type RepairHeartbeatCallback func(ctx context.Context, stewardID, peerSerial string, reasons []controlplaneTypes.HealthReason)

// FragmentRootCallback is called whenever a heartbeat carries a non-empty
// DNAAggregateRoot. The receiver should compare the claimed root to its own
// stored root and request a fragment delta via SYNC_DNA if they differ
// (ADR-017 §7). Optional — nil disables partial-sync detection.
//
// The heartbeat's claimed tenant is deliberately not passed. Heartbeat fields are
// steward-supplied, so a compromised steward can claim any tenant path; a receiver
// that needs a tenant must resolve it from controller-side state keyed by the
// mTLS-verified steward identity, never take it from the heartbeat.
type FragmentRootCallback func(ctx context.Context, stewardID, claimedRoot string)

// BulkRootCallback is called whenever a heartbeat carries a non-empty DNABulkRoot,
// the aggregate root over the steward's per-object (bulk-lane) fragments. The
// receiver compares it to the stored bulk root and runs a bulk round on mismatch.
// Optional — nil disables bulk-lane detection. As with FragmentRootCallback the
// claimed tenant is deliberately not passed.
type BulkRootCallback func(ctx context.Context, stewardID, claimedRoot string)

// TrustEvaluator receives liveness signals from the heartbeat service and
// decides whether an IP should be promoted to trusted status (Issue #1694).
// The implementation (e.g. IPTrustEvaluator via the server.go adapter) is
// responsible for resolving tenant and IP information from the steward store.
type TrustEvaluator interface {
	RecordLiveness(ctx context.Context, stewardID string, healthy bool) error
}

// Service monitors steward heartbeats via the ControlPlaneProvider.
type Service struct {
	mu sync.RWMutex

	// Control plane provider for heartbeat subscriptions (Story #363)
	controlPlane controlplaneInterfaces.ControlPlaneProvider

	// Steward status tracking
	stewards map[string]*StewardStatus

	// Configuration
	// HeartbeatTimeout is the HA-failover detection threshold (Story #198, <15 s).
	// StewardOfflineTimeout is the steward-liveness threshold (epic #1664, 60 s).
	// Do not merge these fields.
	heartbeatTimeout      time.Duration // HA-failover detection (Story #198, 15 s)
	stewardOfflineTimeout time.Duration // Steward-liveness detection (epic #1664, 60 s)
	checkInterval         time.Duration // How often to check for timeouts

	dnaSyncRequestInterval time.Duration
	// now is the clock of the sync-request hold only, so tests can move it.
	now func() time.Time

	// Callbacks
	onStatusChange      StatusChangeCallback
	onDNAHashMismatch   DNAHashMismatchCallback
	onHeartbeatReceived HeartbeatReceivedCallback
	onRepairHeartbeat   RepairHeartbeatCallback
	onFragmentRoot      FragmentRootCallback
	onBulkRoot          BulkRootCallback

	// Trust evaluator for IP-trust establishment (Issue #1694). Optional — nil disables.
	trustEvaluator TrustEvaluator

	// Control
	ctx    context.Context
	cancel context.CancelFunc
	logger logging.Logger
}

// Config holds heartbeat service configuration.
type Config struct {
	// ControlPlane is the control plane provider for heartbeat subscriptions (Story #363)
	ControlPlane controlplaneInterfaces.ControlPlaneProvider

	// HeartbeatTimeout is the HA-failover detection threshold (Story #198, <15 s).
	// StewardOfflineTimeout is the steward-liveness threshold (epic #1664, 60 s).
	// Do not merge these fields.

	// HeartbeatTimeout is the HA-failover detection threshold.
	// Default: 15 seconds (Story #198 requirement).
	HeartbeatTimeout time.Duration

	// StewardOfflineTimeout is the steward-liveness detection threshold used by
	// checkStaleHeartbeats to mark a steward offline after extended silence.
	// Default: 60 seconds (epic #1664 — 3 missed heartbeats at 20 s interval).
	StewardOfflineTimeout time.Duration

	// CheckInterval is how often to check for stale heartbeats
	// Default: 5 seconds
	CheckInterval time.Duration

	// OnStatusChange callback for status changes
	OnStatusChange StatusChangeCallback

	// OnDNAHashMismatch is called when a heartbeat carries a well-formed DNA
	// aggregate root that differs from the hash the controller expects (set via
	// SetExpectedDNAHash). No expected hash yet counts as a mismatch, so a
	// steward the controller has never fully synced is asked for one.
	// The controller should respond by sending CommandSyncDNA to the steward.
	// It is called at most once per steward and heartbeat root within
	// DNASyncRequestInterval (see DNAHashMismatchCallback).
	// Optional — if nil hash-mismatch detection is disabled.
	OnDNAHashMismatch DNAHashMismatchCallback

	// DNASyncRequestInterval is how long a full-sync request for one steward
	// and heartbeat root holds further requests for that same root.
	// Default: 2 minutes.
	DNASyncRequestInterval time.Duration

	// OnHeartbeatReceived is called unconditionally on every heartbeat, after
	// status fields are updated. Use this to trigger work that must happen on
	// every heartbeat (e.g., job dispatch). Unlike OnStatusChange, this fires
	// even when the steward remains healthy. Optional — nil disables.
	OnHeartbeatReceived HeartbeatReceivedCallback

	// OnRepairHeartbeat is called for a heartbeat whose reasons include
	// repair.completed, with the serial of the certificate the stream is
	// authenticated by. Optional — nil disables the return to trusted of a
	// repaired steward.
	OnRepairHeartbeat RepairHeartbeatCallback

	// OnFragmentRoot is called whenever a heartbeat carries a non-empty
	// DNAAggregateRoot. The receiver compares the claimed root to its stored
	// root and requests a fragment delta on mismatch (ADR-017 §7). Optional.
	OnFragmentRoot FragmentRootCallback

	// OnBulkRoot is called whenever a heartbeat carries a non-empty DNABulkRoot.
	OnBulkRoot BulkRootCallback

	// TrustEvaluator receives healthy/unhealthy liveness signals so the
	// IP-trust establishment gate (Issue #1694) can promote IPs to trusted
	// status after sustained liveness. Optional — nil disables.
	TrustEvaluator TrustEvaluator

	// RepairAudit receives the audit events for repair.running and the repair
	// failure codes a tampered steward reports. StewardTenant resolves the
	// tenant of the steward from controller-side state (never from the
	// heartbeat). Both must be set for repair progress to be recorded.
	RepairAudit   *audit.Manager
	StewardTenant func(ctx context.Context, stewardID string) (string, error)

	// Logger for service logging
	Logger logging.Logger
}

const defaultDNASyncRequestInterval = 2 * time.Minute

// New creates a new heartbeat monitoring service.
func New(cfg *Config) (*Service, error) {
	if cfg.ControlPlane == nil {
		return nil, fmt.Errorf("control plane provider is required")
	}

	heartbeatTimeout := cfg.HeartbeatTimeout
	if heartbeatTimeout == 0 {
		heartbeatTimeout = 15 * time.Second // Story #198 requirement: <15s failover detection
	}

	stewardOfflineTimeout := cfg.StewardOfflineTimeout
	if stewardOfflineTimeout == 0 {
		stewardOfflineTimeout = DefaultStewardOfflineTimeout // epic #1664: 3 missed heartbeats at 20s interval
	}

	checkInterval := cfg.CheckInterval
	if checkInterval == 0 {
		checkInterval = 5 * time.Second
	}

	dnaSyncRequestInterval := cfg.DNASyncRequestInterval
	if dnaSyncRequestInterval == 0 {
		dnaSyncRequestInterval = defaultDNASyncRequestInterval
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &Service{
		controlPlane:          cfg.ControlPlane,
		stewards:              make(map[string]*StewardStatus),
		heartbeatTimeout:      heartbeatTimeout,
		stewardOfflineTimeout: stewardOfflineTimeout,
		checkInterval:         checkInterval,
		onStatusChange:        cfg.OnStatusChange,
		onDNAHashMismatch:     cfg.OnDNAHashMismatch,
		onHeartbeatReceived:   withRepairProgress(cfg),
		onRepairHeartbeat:     cfg.OnRepairHeartbeat,
		onFragmentRoot:        cfg.OnFragmentRoot,
		onBulkRoot:            cfg.OnBulkRoot,
		trustEvaluator:        cfg.TrustEvaluator,
		ctx:                   ctx,
		cancel:                cancel,
		logger:                cfg.Logger,

		dnaSyncRequestInterval: dnaSyncRequestInterval,
		now:                    time.Now,
	}, nil
}

// Start begins monitoring heartbeats.
func (s *Service) Start(ctx context.Context) error {
	s.logger.Info("Starting heartbeat monitoring service",
		"ha_failover_timeout", s.heartbeatTimeout,
		"steward_offline_timeout", s.stewardOfflineTimeout,
		"check_interval", s.checkInterval)

	// Subscribe to heartbeats via control plane provider (Story #363)
	// Uses new topic pattern: cfgms/heartbeats/+ instead of cfgms/steward/+/heartbeat
	if err := s.controlPlane.SubscribeHeartbeats(ctx, s.handleHeartbeatFromProvider); err != nil {
		return fmt.Errorf("failed to subscribe to heartbeats: %w", err)
	}

	// Note: Will/LWT messages are no longer subscribed separately.
	// Steward disconnection is detected via heartbeat timeout in monitorHeartbeats().

	// Start background checker for stale heartbeats
	go s.monitorHeartbeats()

	s.logger.Info("Heartbeat monitoring service started")
	return nil
}

// Stop stops the heartbeat monitoring service.
func (s *Service) Stop(ctx context.Context) error {
	s.logger.Info("Stopping heartbeat monitoring service")
	s.cancel()

	// Provider cleanup is handled by the provider's Stop method
	return nil
}

// handleHeartbeatFromProvider processes incoming heartbeats from the ControlPlaneProvider.
// Story #363: Processes typed heartbeat messages from ControlPlaneProvider.
// Issue #418: Detects DNA aggregate root mismatches and fires OnDNAHashMismatch callback.
//
// It updates the steward status under s.mu and releases the lock before it calls
// any injected callback (onStatusChange, onHeartbeatReceived, onDNAHashMismatch,
// onRepairHeartbeat, onFragmentRoot, onBulkRoot) or the trust evaluator, so a
// callback may take other locks (for example ControllerService.mu) without
// risking a lock-order inversion. Callbacks receive copies, never pointers into
// s.stewards. Because the calls happen after unlock, onStatusChange calls for
// one steward may be ordered differently from the status transitions when a
// heartbeat races the stale-heartbeat monitor.
func (s *Service) handleHeartbeatFromProvider(ctx context.Context, hb *controlplaneTypes.Heartbeat) error {
	reasons := controlplaneTypes.TruncateHealthReasons(hb.Reasons)
	statusCopy, previouslyHealthy, mismatch, cbs := s.applyHeartbeat(hb, reasons)

	if mismatch && cbs.dnaHashMismatch != nil {
		cbs.dnaHashMismatch(hb.StewardID)
	}

	// Trigger callback if status changed
	if !previouslyHealthy && s.onStatusChange != nil {
		s.onStatusChange(hb.StewardID, true, statusCopy)
	}

	// Fire unconditional per-heartbeat hook (e.g. for job dispatch).
	if s.onHeartbeatReceived != nil {
		s.onHeartbeatReceived(hb.StewardID, reasons)
	}

	// A heartbeat that reports a finished repair is the signal the repaired
	// steward may return to trusted; the receiver checks the rest.
	if s.onRepairHeartbeat != nil && reportsRepairCompleted(reasons) {
		s.onRepairHeartbeat(ctx, hb.StewardID, hb.PeerSerial, reasons)
	}

	// Fire fragment-root callback for partial-sync detection (ADR-017 §7).
	if hb.DNAAggregateRoot != "" && cbs.fragmentRoot != nil {
		cbs.fragmentRoot(ctx, hb.StewardID, hb.DNAAggregateRoot)
	}

	// Fire bulk-root callback for the per-object lane. The root arrives on the
	// heartbeat Metrics side-channel (dna_bulk_root) and is lifted onto
	// hb.DNABulkRoot by the control-plane provider's heartbeat conversion.
	if hb.DNABulkRoot != "" && cbs.bulkRoot != nil {
		cbs.bulkRoot(ctx, hb.StewardID, hb.DNABulkRoot)
	}

	// Notify the trust evaluator of a healthy liveness event (Issue #1694).
	s.recordLiveness(ctx, hb.StewardID, true)

	return nil
}

// recordLiveness reports a liveness event to the trust evaluator, if one is
// configured, and logs (never returns) its error. It takes no lock; callers must
// not hold s.mu.
func (s *Service) recordLiveness(ctx context.Context, stewardID string, healthy bool) {
	if s.trustEvaluator == nil {
		return
	}
	if err := s.trustEvaluator.RecordLiveness(ctx, stewardID, healthy); err != nil {
		msg := "Trust evaluator error on healthy heartbeat"
		if !healthy {
			msg = "Trust evaluator error on stale detection"
		}
		s.logger.Warn(msg,
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// heartbeatCallbacks holds the settable callbacks (see SetOnDNAHashMismatch,
// SetOnFragmentRoot, SetOnBulkRoot), read under s.mu so they can be invoked
// after it is released.
type heartbeatCallbacks struct {
	dnaHashMismatch DNAHashMismatchCallback
	fragmentRoot    FragmentRootCallback
	bulkRoot        BulkRootCallback
}

// applyHeartbeat records hb against the steward's status under s.mu. It returns
// a copy of the updated status, whether the steward was healthy before, whether
// the DNA aggregate root mismatched the expected hash, and the settable callbacks. It
// calls nothing outside this package's own state while holding the lock.
func (s *Service) applyHeartbeat(hb *controlplaneTypes.Heartbeat, reasons []controlplaneTypes.HealthReason) (statusCopy StewardStatus, previouslyHealthy, mismatch bool, cbs heartbeatCallbacks) {
	s.mu.Lock()
	defer s.mu.Unlock()

	status, exists := s.stewards[hb.StewardID]
	if !exists {
		// New steward
		status = &StewardStatus{
			StewardID:      hb.StewardID,
			ConnectedSince: time.Now(),
		}
		s.stewards[hb.StewardID] = status
		s.logger.Info("New steward registered", "steward_id", logging.SanitizeLogValue(hb.StewardID))
	}

	previouslyHealthy = status.Healthy

	// Update status. LastHeartbeat records the steward-supplied send time for
	// observability; receivedAt records the controller receipt time and is the
	// authoritative basis for staleness detection (Issue #2037).
	status.LastHeartbeat = hb.Timestamp
	status.receivedAt = time.Now()
	status.Status = string(hb.Status)

	status.Metrics = stringifyMetrics(hb.Metrics, status.Metrics)

	status.ActiveSessions = int(hb.ActiveSessions)
	status.ConnectionState = hb.ConnectionState

	// Reasons are steward-controlled: re-apply the caps rather than trust the
	// transport conversion, and replace (never append to) the previous set.
	status.Reasons = reasons

	status.MissedBeats = 0
	status.Healthy = true

	mismatch = s.trackDNAHash(status, hb)

	cbs = heartbeatCallbacks{
		dnaHashMismatch: s.onDNAHashMismatch,
		fragmentRoot:    s.onFragmentRoot,
		bulkRoot:        s.onBulkRoot,
	}
	return *status, previouslyHealthy, mismatch, cbs
}

// trackDNAHash records the heartbeat's DNA attribute hash for status output and
// reports whether the caller should request a full sync once it has released
// s.mu: the heartbeat's host aggregate root differs from the root the controller
// expects, and no request for that same root was made within the sync-request
// interval. A heartbeat whose root equals the expected root clears the held
// request. The caller holds s.mu; trackDNAHash calls no callback.
//
// Only DNAAggregateRoot is compared. DNAHash is a hash of the flat attribute
// map, a different definition from the expected root, and never decides a sync.
func (s *Service) trackDNAHash(status *StewardStatus, hb *controlplaneTypes.Heartbeat) (mismatch bool) {
	prevHash := status.DNAHash
	if hb.DNAHash != "" {
		status.DNAHash = hb.DNAHash
	}

	if aggregateRootMismatch(status.expectedDNAHash, hb.DNAAggregateRoot) {
		return s.claimSyncRequest(status, hb.StewardID, hb.DNAAggregateRoot)
	}
	if hb.DNAAggregateRoot != "" && hb.DNAAggregateRoot == status.expectedDNAHash {
		status.clearSyncRequest()
	}
	if hb.DNAHash != "" && prevHash != hb.DNAHash {
		s.logger.Debug("Steward DNA hash updated",
			"steward_id", logging.SanitizeLogValue(hb.StewardID),
			"old_hash", logging.SanitizeLogValue(prevHash),
			"new_hash", logging.SanitizeLogValue(hb.DNAHash))
	}
	return false
}

// claimSyncRequest reports whether a mismatch for root should request a full
// sync. A request for the same root less than the sync-request interval ago
// holds this one. A request is recorded only while a mismatch callback is set,
// so heartbeats before late wiring do not hold the first real request. The
// caller holds s.mu.
func (s *Service) claimSyncRequest(status *StewardStatus, stewardID, root string) bool {
	now := s.now()
	if status.syncRequestRoot == root && now.Sub(status.syncRequestAt) < s.dnaSyncRequestInterval {
		s.logger.Debug("DNA hash mismatch — full sync already requested for this root",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"heartbeat_root", logging.SanitizeLogValue(root))
		return false
	}
	if s.onDNAHashMismatch != nil {
		status.syncRequestRoot = root
		status.syncRequestAt = now
	}
	s.logger.Warn("DNA hash mismatch detected — requesting full sync",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"heartbeat_root", logging.SanitizeLogValue(root),
		"expected_hash", logging.SanitizeLogValue(status.expectedDNAHash))
	return true
}

func (status *StewardStatus) clearSyncRequest() {
	status.syncRequestRoot = ""
	status.syncRequestAt = time.Time{}
}

// aggregateRootMismatch reports whether a heartbeat's aggregate root differs
// from the expected one. No expected hash yet counts as a mismatch for a
// well-formed root: a steward the controller has never fully synced (one that
// registered after the controller started) is asked for a full sync by its
// first heartbeat that carries a root. It is false for a heartbeat whose root
// is empty or malformed: a steward that sends no usable root is never asked for
// a full sync on that ground.
func aggregateRootMismatch(expected, heartbeatRoot string) bool {
	return sdna.IsValidAggregateRoot(heartbeatRoot) && heartbeatRoot != expected
}

// monitorHeartbeats runs in the background checking for stale heartbeats.
func (s *Service) monitorHeartbeats() {
	ticker := time.NewTicker(s.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.checkStaleHeartbeats()
		}
	}
}

// checkStaleHeartbeats checks for stewards with stale heartbeats.
//
// It marks stale stewards unhealthy under s.mu, collecting a copy of each, and
// releases the lock before it calls onStatusChange (a durable store write) and
// the trust evaluator. It calls nothing outside this package while holding the
// lock. Because those calls happen after unlock, onStatusChange calls for one
// steward may be ordered differently from the status transitions when a
// heartbeat races this monitor.
func (s *Service) checkStaleHeartbeats() {
	type staleEntry struct {
		id     string
		status StewardStatus
	}
	var stale []staleEntry

	s.mu.Lock()
	now := time.Now()
	for stewardID, status := range s.stewards {
		if status.Healthy {
			// Measure staleness against the controller receipt time (Issue #2037),
			// never the steward-supplied LastHeartbeat, which may be skewed.
			timeSinceLastBeat := now.Sub(status.receivedAt)
			if timeSinceLastBeat > s.stewardOfflineTimeout {
				// Mark as unhealthy
				status.Healthy = false
				status.MissedBeats++
				status.Status = "timeout"

				s.logger.Warn("Steward heartbeat timeout",
					"steward_id", logging.SanitizeLogValue(stewardID),
					"last_received", status.receivedAt,
					"last_heartbeat_reported", status.LastHeartbeat,
					"timeout", timeSinceLastBeat)

				stale = append(stale, staleEntry{id: stewardID, status: *status})
			}
		}
	}
	s.mu.Unlock()

	for _, e := range stale {
		if s.onStatusChange != nil {
			s.onStatusChange(e.id, false, e.status)
		}

		// Notify the trust evaluator that this steward went offline (Issue #1694).
		s.recordLiveness(context.Background(), e.id, false)
	}
}

// GetStatus returns the current status of a steward.
func (s *Service) GetStatus(stewardID string) (*StewardStatus, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	status, exists := s.stewards[stewardID]
	if !exists {
		return nil, false
	}

	// Return a copy to prevent race conditions
	statusCopy := *status
	return &statusCopy, true
}

// GetAllStatuses returns the status of all stewards.
func (s *Service) GetAllStatuses() map[string]StewardStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	statuses := make(map[string]StewardStatus, len(s.stewards))
	for id, status := range s.stewards {
		statuses[id] = *status
	}

	return statuses
}

// GetHealthyStewards returns a list of healthy steward IDs.
func (s *Service) GetHealthyStewards() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var healthy []string
	for id, status := range s.stewards {
		if status.Healthy {
			healthy = append(healthy, id)
		}
	}

	return healthy
}

// FreshHeartbeatCount returns how many stewards have a heartbeat whose
// controller receipt time is within StewardOfflineTimeout of now. It is computed
// from the receipt time (never the steward-supplied LastHeartbeat) and does not
// read Healthy, which only flips on the monitorHeartbeats tick and so lags a
// steward that has gone silent by up to CheckInterval.
func (s *Service) FreshHeartbeatCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := time.Now()
	fresh := 0
	for _, status := range s.stewards {
		if status.receivedAt.IsZero() {
			continue
		}
		if now.Sub(status.receivedAt) <= s.stewardOfflineTimeout {
			fresh++
		}
	}
	return fresh
}

// SetExpectedDNAHash records the host aggregate root the controller expects the
// steward to report in future heartbeats (Heartbeat.DNAAggregateRoot). Call this
// after a successful full DNA sync via the data plane so that subsequent
// heartbeats can be validated against the root of what was received. It clears
// any held full-sync request, so a later differing root requests a sync at once.
func (s *Service) SetExpectedDNAHash(stewardID, hash string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	status, exists := s.stewards[stewardID]
	if !exists {
		status = &StewardStatus{
			StewardID:      stewardID,
			ConnectedSince: time.Now(),
		}
		s.stewards[stewardID] = status
	}
	status.expectedDNAHash = hash
	status.clearSyncRequest()
}

// ForgetExpectedDNAHash empties the expected root of a steward whose full DNA sync could not
// be stored: the DNA in the registry and the stored DNA can then differ, so no root is
// expected and any well-formed heartbeat root counts as a mismatch. Unlike SetExpectedDNAHash
// it keeps a held full-sync request: while syncs keep failing, a root that stays the same is
// requested once per sync-request interval, and a changed root at once. Nothing is kept for a
// steward the service does not know, which has no expected root.
func (s *Service) ForgetExpectedDNAHash(stewardID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if status, exists := s.stewards[stewardID]; exists {
		status.expectedDNAHash = ""
	}
}

// GetUnhealthyStewards returns a list of unhealthy steward IDs.
func (s *Service) GetUnhealthyStewards() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var unhealthy []string
	for id, status := range s.stewards {
		if !status.Healthy {
			unhealthy = append(unhealthy, id)
		}
	}

	return unhealthy
}

// SetOnDNAHashMismatch registers the callback that fires when a heartbeat carries
// a well-formed DNA aggregate root that differs from the expected hash, or when
// no expected hash is set yet for the steward, at most once per steward and
// heartbeat root within the sync-request interval. This setter allows
// late-wiring after construction — the same pattern used by signingRotationSvc.SetPublisher
// in server.go — so commandPublisher can be registered once available, breaking
// the init cycle between heartbeat.Service and commands.Publisher.
func (s *Service) SetOnDNAHashMismatch(cb DNAHashMismatchCallback) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onDNAHashMismatch = cb
}

// SetOnBulkRoot registers the callback that fires when a heartbeat carries a
// non-empty DNABulkRoot. Same late-wiring pattern as SetOnFragmentRoot.
func (s *Service) SetOnBulkRoot(cb BulkRootCallback) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onBulkRoot = cb
}

// SetOnFragmentRoot registers the callback that fires when a heartbeat carries
// a non-empty DNAAggregateRoot. The callback should compare the claimed root to
// its stored root and request a fragment delta on mismatch (ADR-017 §7).
// This setter follows the same late-wiring pattern as SetOnDNAHashMismatch.
func (s *Service) SetOnFragmentRoot(cb FragmentRootCallback) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onFragmentRoot = cb
}

// stringifyMetrics converts a heartbeat's metrics from map[string]interface{} to
// map[string]string. A nil input keeps the previous value.
func stringifyMetrics(in map[string]interface{}, prev map[string]string) map[string]string {
	if in == nil {
		return prev
	}
	metrics := make(map[string]string, len(in))
	for k, v := range in {
		metrics[k] = fmt.Sprintf("%v", v)
	}
	return metrics
}

// reportsRepairCompleted reports whether reasons include repair.completed.
func reportsRepairCompleted(reasons []controlplaneTypes.HealthReason) bool {
	for _, r := range reasons {
		if r.Code == controlplaneTypes.ReasonCodeRepairCompleted {
			return true
		}
	}
	return false
}
