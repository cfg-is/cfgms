// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	common "github.com/cfgis/cfgms/api/proto/common"
	controller "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/config/rollback"
	"github.com/cfgis/cfgms/features/controller/clusterregistry"
	controllerconfig "github.com/cfgis/cfgms/features/controller/config"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	"github.com/cfgis/cfgms/pkg/cache"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/transport/registry"
	cfgversion "github.com/cfgis/cfgms/pkg/version"
	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// ErrStewardNotInRegistry reports that a steward has no entry in the live
// in-memory registry. UpdateStewardTenant returns it (wrapped) after the durable
// device_tenant mapping has been written successfully, so callers can tell an
// offline steward — benign, the durable mapping is authoritative — apart from a
// failure to persist the move, which is not benign (Issue #3324).
var ErrStewardNotInRegistry = errors.New("steward not present in live registry")

// heartbeatPersistInterval bounds how often a steward's last-seen is written to
// the shared steward store. It is well inside the 60s StewardOfflineTimeout.
const heartbeatPersistInterval = 30 * time.Second

// stewardOfflineAfter is the silence after which a steward counts as offline:
// the default of heartbeat.Config.StewardOfflineTimeout, through the constant that
// already mirrors it.
const stewardOfflineAfter = clusterregistry.DeadOwnerStaleThreshold

// heartbeatPersistState is the last attempted store write time and last successfully persisted version for one steward.
type heartbeatPersistState struct {
	at      time.Time
	version string
}

// healthReasonsRecheckInterval bounds how long a node trusts its cached copy of
// a steward's persisted health reasons. After it elapses the next heartbeat
// re-reads the durable record, so a steward that moved to another node and back
// cannot leave a stale set behind.
const healthReasonsRecheckInterval = 5 * time.Minute

// launcherIdentityRewriteInterval bounds how long a node trusts that the
// launcher identity it last wrote is still the durable one. After it elapses
// the next heartbeat rewrites it, so a steward that changed launcher while
// attached to another node and changed back cannot leave a stale pair behind.
const launcherIdentityRewriteInterval = 5 * time.Minute

// launcherIdentityRewriteJitterMax bounds the per-steward offset added to
// launcherIdentityRewriteInterval, so stewards attached together do not all
// rewrite their launcher identity in the same second.
const launcherIdentityRewriteJitterMax = 30 * time.Second

// launcherIdentityRetryBackoff is how long a node waits before retrying a
// launcher identity write that failed or found no durable record, so a steward
// with no record or a failing store is not retried on every heartbeat.
const launcherIdentityRetryBackoff = time.Minute

// launcherIdentityRewriteJitter returns the steward's offset, within
// ±launcherIdentityRewriteJitterMax, from launcherIdentityRewriteInterval. It
// is derived from the steward ID (FNV-1a), so it is stable per steward and
// spread across stewards without a random source.
var launcherIdentityRewriteJitter = func(stewardID string) time.Duration {
	h := fnv.New64a()
	_, _ = h.Write([]byte(stewardID)) // hash.Hash.Write never returns an error
	span := uint64(2*launcherIdentityRewriteJitterMax/time.Millisecond) + 1
	return time.Duration(h.Sum64()%span)*time.Millisecond - launcherIdentityRewriteJitterMax
}

// launcherIdentity is a steward's reported launcher version and binary hash,
// the state and target version of its most recent launcher change, and the
// launcher version declared to it with its placement state and error.
type launcherIdentity struct {
	version       string
	sha256        string
	changeState   string
	changeVersion string

	declaredVersion string
	placementState  string
	placementError  string
}

// launcherIdentityOf returns the launcher identity a launcher report carries.
func launcherIdentityOf(r business.LauncherReport) launcherIdentity {
	return launcherIdentity{
		version: r.LauncherVersion, sha256: r.LauncherSHA256,
		changeState: r.LauncherChangeState, changeVersion: r.LauncherChangeVersion,
		declaredVersion: r.LauncherDeclaredVersion,
		placementState:  r.LauncherPlacementState, placementError: r.LauncherPlacementError,
	}
}

// report returns id as a launcher report.
func (id launcherIdentity) report() business.LauncherReport {
	return business.LauncherReport{
		LauncherVersion: id.version, LauncherSHA256: id.sha256,
		LauncherChangeState: id.changeState, LauncherChangeVersion: id.changeVersion,
		LauncherDeclaredVersion: id.declaredVersion,
		LauncherPlacementState:  id.placementState, LauncherPlacementError: id.placementError,
	}
}

// infoLauncherIdentity returns the launcher identity on a registry entry.
func infoLauncherIdentity(info *StewardInfo) launcherIdentity {
	return launcherIdentity{
		version: info.LauncherVersion, sha256: info.LauncherSHA256,
		changeState: info.LauncherChangeState, changeVersion: info.LauncherChangeVersion,
		declaredVersion: info.LauncherDeclaredVersion,
		placementState:  info.LauncherPlacementState, placementError: info.LauncherPlacementError,
	}
}

// setInfoLauncherIdentity copies id onto a registry entry.
func setInfoLauncherIdentity(info *StewardInfo, id launcherIdentity) {
	info.LauncherVersion, info.LauncherSHA256 = id.version, id.sha256
	info.LauncherChangeState, info.LauncherChangeVersion = id.changeState, id.changeVersion
	info.LauncherDeclaredVersion = id.declaredVersion
	info.LauncherPlacementState, info.LauncherPlacementError = id.placementState, id.placementError
}

// launcherIdentityState is this node's last persistence attempt for one
// steward's launcher identity: the pair, whether the write failed (or found no
// durable record), and when the next write may be attempted.
type launcherIdentityState struct {
	identity launcherIdentity
	failed   bool
	nextAt   time.Time
}

// healthReasonsState is the last health reason set this node saw persisted for
// one steward and when it was last confirmed against the durable record.
type healthReasonsState struct {
	reasons    []business.HealthReasonRecord
	verifiedAt time.Time
}

// ControllerService implements the Controller service
type ControllerService struct {
	logger logging.Logger

	// mu guards the steward registry (stewards) and dnaWriteLocks. It is never held
	// across storage I/O: every heartbeat and every registry read needs it. The DNA
	// message of an entry is replaced, never changed in place.
	mu         sync.RWMutex
	stewards   map[string]*StewardInfo
	dnaStorage *fleetStorage.Manager
	// keptDNA holds the stored DNA records that the fleet list read last (keptDNARecords).
	// It is set with dnaStorage.
	keptDNA *cache.Cache

	// dnaWriteLocks holds the locks of lockDNAWrites, one for a steward, which order the
	// DNA writes of that steward on this node. Only a steward with a registry entry has
	// one, so unknown IDs do not grow the map.
	dnaWriteLocks map[string]*sync.Mutex

	// stewardStore is the durable fleet registry (Issue #3403). Wired via
	// SetStewardStore after construction. Nil when the storage backend does not
	// provide one (e.g. in-memory-only test setups).
	stewardStore business.StewardStore

	// heartbeatPersist rate-limits RecordHeartbeat's write-through to
	// stewardStore (Issue #4525). It has its own mutex so the registry lock s.mu
	// is never held across storage I/O.
	heartbeatPersistMu sync.Mutex
	heartbeatPersist   map[string]heartbeatPersistState

	// healthReasons caches the persisted reason set per steward so a steady
	// heartbeat causes no store write. Own mutex: never held across storage I/O.
	healthReasonsMu sync.Mutex
	healthReasons   map[string]healthReasonsState

	// connectionReports holds the IDs of the stewards whose connection failure report
	// this node handles now (RecordConnectionFailure).
	connectionReports sync.Map

	// launcherIdentities caches the launcher identity this node last persisted
	// per steward so a steady heartbeat causes no store write. Own mutex: never
	// held across storage I/O.
	launcherIdentityMu sync.Mutex
	launcherIdentities map[string]launcherIdentityState

	// capConns holds the live connection this node owns for each steward, with
	// its in-memory capability state (Issue #6310). Own mutex: never held across
	// storage I/O.
	capMu           sync.Mutex
	capConns        map[string]*registry.StewardConnection
	capPollInterval time.Duration

	// tenantAncestry resolves tenant subtree containment for ListFleetStewards'
	// tenant scoping. Wired via SetTenantAncestry; nil denies every non-identical
	// tenant (fail closed).
	tenantAncestry TenantAncestryFunc

	ringMu     sync.RWMutex
	ringConfig controllerconfig.DeploymentRingConfig

	// postDNASyncHook is called at the end of SyncDNA after durable storage
	// write, under the steward's DNA write lock.  Set via SetPostDNASyncHook following the late-wiring idiom used
	// by signingRotationSvc.SetPublisher and heartbeat.Service.SetOnDNAHashMismatch.
	postDNASyncHook func(stewardID string, dna *common.DNA)

	// dnaStoreFailedHook is called at the end of SyncDNA instead of
	// postDNASyncHook when the store write failed (SetDNAStoreFailedHook).
	dnaStoreFailedHook func(stewardID string, dna *common.DNA)

	// tagStore is the durable controller-side tag store (Issue #2542).
	// Tags are controller-owned and survive DNA refreshes.  Wired in via
	// SetTagStore following the late-wiring idiom; nil until wired.
	tagStore *tagstore.Store

	// clockSkewWarnThreshold is the absolute clock offset above which
	// RecordHeartbeat logs a warning (Issue #4539). Guarded by s.mu.
	clockSkewWarnThreshold time.Duration
}

// DefaultClockSkewWarnThreshold is the default absolute steward clock offset
// above which a warning is logged.
const DefaultClockSkewWarnThreshold = 30 * time.Second

// clockSkewWarnInterval is the minimum time between clock-skew warnings for
// one steward.
const clockSkewWarnInterval = 5 * time.Minute

// SetClockSkewWarnThreshold sets the absolute clock offset above which a
// heartbeat logs a skew warning. A non-positive value restores the default.
func (s *ControllerService) SetClockSkewWarnThreshold(d time.Duration) {
	if d <= 0 {
		d = DefaultClockSkewWarnThreshold
	}
	s.mu.Lock()
	s.clockSkewWarnThreshold = d
	s.mu.Unlock()
}

// recordClockOffset stores the offset on steward and reports whether a skew
// warning is due. Caller must hold s.mu for writing.
func (s *ControllerService) recordClockOffset(steward *StewardInfo, offset time.Duration, known bool, now time.Time) (warn bool) {
	steward.ClockOffsetKnown = known
	if !known {
		steward.ClockOffset = 0
		return false
	}
	steward.ClockOffset = offset
	abs := offset
	if abs < 0 {
		abs = -abs
	}
	threshold := s.clockSkewWarnThreshold
	if threshold <= 0 {
		threshold = DefaultClockSkewWarnThreshold
	}
	if abs <= threshold || now.Sub(steward.lastSkewWarn) < clockSkewWarnInterval {
		return false
	}
	steward.lastSkewWarn = now
	return true
}

func (s *ControllerService) warnClockSkew(stewardID string, offset time.Duration) {
	s.logger.Warn("Steward clock offset exceeds threshold",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"clock_offset", offset.String())
}

// StewardInfo holds connection/heartbeat state for a registered steward.
// Full DNA is persisted to durable storage; this struct tracks only live state.
type StewardInfo struct {
	ID       string
	TenantID string // Multi-tenant support
	// tenantMoves counts the moves UpdateStewardTenant wrote to a registry entry. It
	// lets a tenant read see that a move completed on this node meanwhile
	// (tenantReading).
	tenantMoves uint64
	Version     string
	DNA         *common.DNA
	// LastHeartbeat is the time shown as last_seen. After a control-plane heartbeat
	// it is the steward's send time (steward clock); see LastContact.
	LastHeartbeat time.Time
	// LastContact is when this node last received a registration, connect or heartbeat
	// from the steward, on this node's clock. Zero on an entry built from storage
	// alone: this node has had no contact. FleetStatus compares it with the time a
	// record became lost, which no steward clock may decide.
	LastContact time.Time
	// heartbeatWritten is when this node last finished writing a heartbeat of the
	// steward to the durable record. A recorded heartbeat after it and after LastContact
	// is one another node received (UseRecordedHeartbeat).
	heartbeatWritten time.Time
	// heartbeatRecorded is set by UseRecordedHeartbeat when LastHeartbeat was taken from
	// the durable record. Never set on a registry entry.
	heartbeatRecorded bool
	// Status is changed on a registry entry through setStatus only, which counts the
	// writes in statusWrites: a write of the same value counts too (entryStatusMark).
	Status       string
	statusWrites uint64
	Metrics      map[string]string
	Token        string

	// ClockOffset is the steward's clock minus the controller's clock at the
	// last heartbeat (negative when the steward is behind). Only meaningful
	// when ClockOffsetKnown is true (Issue #4539).
	ClockOffset      time.Duration
	ClockOffsetKnown bool
	// lastSkewWarn rate-limits the clock-skew warning for this steward.
	lastSkewWarn time.Time

	// Hidden is the operator-controlled fleet-view visibility flag (Issue #2944).
	// Orthogonal to Status: hiding a steward does not change its lifecycle state.
	Hidden bool

	// HealthReasons mirrors the steward's current health reason set for the
	// node-local view. The durable record is authoritative; the API reads that.
	HealthReasons []business.HealthReasonRecord

	// LauncherVersion and LauncherSHA256 are the launcher identity the steward
	// last reported in a heartbeat (RecordLauncherIdentity), or the durable
	// record's for an entry built from storage. Empty when none was reported.
	LauncherVersion string
	LauncherSHA256  string

	// LauncherChangeState and LauncherChangeVersion are the state ("pending",
	// "committed", "rolled_back") and target version of the most recent launcher
	// change the steward reported, set alongside the launcher identity. Empty
	// when none was reported.
	LauncherChangeState   string
	LauncherChangeVersion string

	// LauncherDeclaredVersion, LauncherPlacementState and LauncherPlacementError
	// are the launcher version declared in the last config the steward applied
	// and whether placing it failed ("none", "ok" or "failed", with the reason
	// only for "failed"), as the steward last reported them, set alongside the launcher identity.
	// Empty when none was reported.
	LauncherDeclaredVersion string
	LauncherPlacementState  string
	LauncherPlacementError  string

	// dnaUnread is set on an entry built from durable storage (warm load, a
	// reconnection, an authenticated connect, the heartbeat backstop or a
	// registration of a steward that has a stored record) when the
	// steward's stored DNA could not be read: DNA is then an empty stub (or nil),
	// not the steward's DNA. A re-registration with a degenerate snapshot keeps it.
	// Config resolution that depends on the DNA (cluster membership, role
	// selectors) reads the stored DNA again while it is set and fails when that
	// read fails; the stub is never stored over the unreadable record. Cleared
	// when the steward's DNA is next synced to this node or a read of the
	// stored DNA succeeds (rereadUnreadDNA). recordedSteward sets it too, on a
	// StewardInfo that is no registry entry and whose DNA it did not read.
	// ListFleetStewards sets and clears it on the copies it returns, by its own
	// read of the stored DNA; that does not change the registry entry.
	dnaUnread bool

	// recordOnly is set by recordedSteward on a StewardInfo that is no registry entry of
	// this node: it comes from the steward's durable record.
	recordOnly bool

	// Tags holds the controller-assigned tags for this steward (Issue #3494).
	// Populated only by ListFleetStewards; never by GetStewardInfo, so
	// existing callers of the latter see nil.
	Tags []string

	// tagsUnread is set by ListFleetStewards when the tag store cannot give the tags of
	// the steward. Tags is then empty, which does not say that the steward has none.
	tagsUnread bool
}

// TagsUnread reports that the controller-side tags of a steward of ListFleetStewards could
// not be read.
func (i *StewardInfo) TagsUnread() bool { return i.tagsUnread }

// DNAUnread reports that the stored DNA of the steward was not read, because it cannot be
// or because the source of this entry reads none, so DNA is an empty stub and no fact of
// the steward's DNA is known.
func (i *StewardInfo) DNAUnread() bool { return i.dnaUnread }

// maxVersionLen is the maximum number of bytes stored for a steward-supplied
// Version string. Caps memory amplification at 50k-steward scale against a
// malicious or buggy steward sending an oversized value (threat model: stewards
// on compromised hosts).
const maxVersionLen = 64

// cloneDNA returns a deep copy of a DNA proto message, or nil if dna is nil.
// Safe to call under s.mu.RLock() — proto.Clone reads only, never writes.
func cloneDNA(dna *common.DNA) *common.DNA {
	if dna == nil {
		return nil
	}
	return proto.Clone(dna).(*common.DNA)
}

// copyMetrics returns a shallow copy of a string→string metrics map.
func copyMetrics(m map[string]string) map[string]string {
	copied := make(map[string]string, len(m))
	for k, v := range m {
		copied[k] = v
	}
	return copied
}

// NewControllerService creates a new Controller service without DNA storage.
// Use NewControllerServiceWithStorage to enable durable DNA persistence.
func NewControllerService(logger logging.Logger) *ControllerService {
	return &ControllerService{
		logger:                 logger,
		clockSkewWarnThreshold: DefaultClockSkewWarnThreshold,
		stewards:               make(map[string]*StewardInfo),
	}
}

// NewControllerServiceWithStorage creates a new Controller service with a durable
// DNA storage backend. DNA is written on every heartbeat and full sync, and
// reloaded from storage on controller startup to warm the in-memory registry.
func NewControllerServiceWithStorage(logger logging.Logger, storage *fleetStorage.Manager) *ControllerService {
	svc := &ControllerService{
		logger:     logger,
		stewards:   make(map[string]*StewardInfo),
		dnaStorage: storage,
		keptDNA:    newKeptDNA(),
	}
	return svc
}

// LoadFromStorage warms the in-memory steward registry by loading the latest
// DNA record for every device persisted in the fleet storage backend. Call
// this once during controller startup, after NewControllerServiceWithStorage.
//
// Issue #3403: also warm-loads enrolled stewards from the durable StewardStore
// that have no DNA history yet (enrolled but never connected). This ensures a
// steward that received its mTLS cert but never ran a gRPC check-in survives a
// controller restart and remains visible in GET /api/v1/stewards.
//
// The stores are read without s.mu held. An entry that a steward gets from a live
// contact during the load is kept.
func (s *ControllerService) LoadFromStorage(ctx context.Context) error {
	if s.dnaStorage == nil && s.stewardStore == nil {
		return nil
	}

	// Tenant comes from the dedicated device_tenant mapping (Issue #3324),
	// independent of dna_history, so tenant resolution survives retiring the
	// flat DNARecord write path.
	var tenantMap map[string]string
	var deviceIDs []string
	if s.dnaStorage != nil {
		var err error
		tenantMap, err = s.dnaStorage.ListDeviceTenants(ctx)
		if err != nil {
			return fmt.Errorf("failed to list device tenants from storage: %w", err)
		}

		// Enumerate devices that have DNA history records.
		deviceIDs, err = s.dnaStorage.ListAllDeviceIDs(ctx)
		if err != nil {
			return fmt.Errorf("failed to list device IDs from storage: %w", err)
		}
	}

	// Build union of all known devices from DNA sources.
	allDevices := make(map[string]struct{}, len(tenantMap)+len(deviceIDs))
	for id := range tenantMap {
		allDevices[id] = struct{}{}
	}
	for _, id := range deviceIDs {
		allDevices[id] = struct{}{}
	}

	// Also include stewards that are in the durable fleet registry but have no
	// DNA history yet — enrolled (cert issued) but never connected (Issue #3403).
	// These are the stewards that caused the cfg-lab incident: visible in
	// StewardStore but absent from DNA storage after a backend migration.
	stewardStoreByID := s.warmLoadRecords(ctx)
	for id := range stewardStoreByID {
		allDevices[id] = struct{}{}
	}

	s.logger.Info("Loading steward registry from storage", "device_count", len(allDevices))

	for deviceID := range allDevices {
		// Live steward takes precedence over persisted state.
		if s.hasEntry(deviceID) {
			continue
		}
		if entry := s.warmLoadEntry(ctx, deviceID, tenantMap, stewardStoreByID[deviceID]); entry != nil {
			s.addEntryIfAbsent(entry)
		}
	}

	s.logger.Info("Steward registry warm-load complete", "loaded", len(allDevices))
	return nil
}

// warmLoadRecords returns the records of the steward store by ID, none when there is no
// store. A failed read is logged and returns none too: warm load goes on without them.
func (s *ControllerService) warmLoadRecords(ctx context.Context) map[string]*business.StewardRecord {
	if s.stewardStore == nil {
		return nil
	}
	records, err := s.stewardStore.ListStewards(ctx)
	if err != nil {
		s.logger.Warn("Failed to list stewards from durable store during warm-load",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	byID := make(map[string]*business.StewardRecord, len(records))
	for _, rec := range records {
		byID[rec.ID] = rec
	}
	return byID
}

// hasEntry reports whether stewardID has an entry in this node's registry.
func (s *ControllerService) hasEntry(stewardID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.stewards[stewardID]
	return ok
}

// addEntryIfAbsent adds entry, built from durable storage without s.mu held, to the
// registry. An entry the steward got meanwhile stays.
func (s *ControllerService) addEntryIfAbsent(entry *StewardInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.stewards[entry.ID]; !ok {
		s.stewards[entry.ID] = entry
	}
}

// warmLoadEntry builds the registry entry warm load creates for deviceID from
// the device_tenant mapping (tenantMap, nil when unavailable), its stored DNA
// and its steward store record (nil when none). It returns nil for a device
// whose tenant cannot be resolved. An entry whose stored DNA could not be read
// is marked dnaUnread.
func (s *ControllerService) warmLoadEntry(ctx context.Context, deviceID string, tenantMap map[string]string, rec *business.StewardRecord) *StewardInfo {
	// Tenant from the dedicated mapping is the authoritative source (Issue #3324).
	var tenantID string
	if tenantMap != nil {
		tenantID = tenantMap[deviceID]
	}

	// DNA data is loaded from the flat store. GetLatestByDeviceID is used here
	// for DNA only, not for tenant resolution (Issue #3324).
	dna, storedAt, status, tenantID, readOK := s.warmLoadDNA(ctx, deviceID, tenantID)

	// Merge StewardStore data for this device. StewardStore is the authoritative
	// source for lifecycle status (Issue #3403): decommission only writes to
	// StewardStore, not to DNA, so a DNA-derived status such as "active" can be
	// stale after a deregister or revoke. Always prefer the StewardStore status
	// when it is set. For enrolled-but-never-connected stewards it is the only
	// source. The record also carries the last reported version and launcher
	// identity, so an offline steward shows them after a restart.
	facts := mergeStewardRecord(registryFacts{tenantID: tenantID, status: status, storedAt: storedAt}, rec)

	// Skip devices with no resolvable tenant: inserting a fabricated entry with
	// empty tenantID violates the no-fabrication contract (Issue #2008).
	if facts.tenantID == "" {
		s.logger.Warn("Skipping device with unresolvable tenant during warm-load",
			"device_id", logging.SanitizeLogValue(deviceID))
		return nil
	}
	entry := facts.stewardInfo(deviceID, dna)
	entry.dnaUnread = !readOK
	return entry
}

// warmLoadDNA reads the latest stored DNA for a device during warm-load. The
// tenant resolved from the device_tenant mapping is returned unchanged unless it
// is empty and the DNA record names one (devices registered before the
// device_tenant migration, until the SQL migration seeds it on first startup).
// readOK is false when a stored record exists but could not be read; a device
// with no record is not a read failure.
func (s *ControllerService) warmLoadDNA(ctx context.Context, deviceID, tenantID string) (dna *common.DNA, storedAt time.Time, status, tenant string, readOK bool) {
	tenant = tenantID
	record, readOK := s.readLatestDNA(ctx, deviceID)
	if record == nil {
		return nil, storedAt, "", tenant, readOK
	}
	if tenant == "" {
		tenant = record.TenantID
	}
	return record.DNA, record.StoredAt, record.Status, tenant, true
}

// newDurableEntry builds the registry entry of a steward rebuilt from durable
// storage, seeded with its stored DNA (an empty stub when there is none or it
// cannot be read). dnaUnread marks an entry whose stored DNA could not be read.
func newDurableEntry(stewardID, tenantID, status string, dna *common.DNA, dnaUnread bool, now time.Time) *StewardInfo {
	if dna == nil {
		dna = &common.DNA{Id: stewardID}
	}
	return &StewardInfo{
		ID:            stewardID,
		TenantID:      tenantID,
		DNA:           dna,
		LastHeartbeat: now,
		LastContact:   now,
		Status:        status,
		Metrics:       make(map[string]string),
		dnaUnread:     dnaUnread,
	}
}

// carryForwardDNALocked gives entry, built by a registration whose DNA
// snapshot was degenerate, the DNA of the steward's prior registry entry when
// that entry has the same tenant, with its dnaUnread mark: DNA that could not
// be read stays unread until the steward syncs DNA. The caller holds s.mu.
func (s *ControllerService) carryForwardDNALocked(entry *StewardInfo) {
	prior, ok := s.stewards[entry.ID]
	if !ok || prior.TenantID != entry.TenantID {
		return
	}
	entry.DNA = prior.DNA
	entry.dnaUnread = prior.dnaUnread
}

// readLatestDNA reads the latest stored DNA record of deviceID. The record is
// nil when there is none or it cannot be read; readOK is false only in the
// second case, which is logged. Callers treat unread DNA as unknown, never as
// a device without DNA: config resolution of the device fails until its DNA
// is stored again (see StewardInfo.dnaUnread).
func (s *ControllerService) readLatestDNA(ctx context.Context, deviceID string) (record *fleetStorage.DNARecord, readOK bool) {
	if s.dnaStorage == nil {
		return nil, true
	}
	record, err := s.dnaStorage.GetLatestByDeviceID(ctx, deviceID)
	if errors.Is(err, fleetStorage.ErrDNARecordNotFound) {
		return nil, true
	}
	if err != nil {
		s.logger.Warn("Failed to read stored DNA for device; treated as unread, not as absent",
			"device_id", logging.SanitizeLogValue(deviceID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, false
	}
	return record, true
}

// StorageReady is the controller's real-state readiness check: a bounded
// round-trip to the durable DNA fleet store. Unlike an object-presence
// (liveness) check, a nil return proves the controller can actually reach and
// query its durable backend — so a candidate that bound its API port but cannot
// serve from storage is detectable by the blue/green cutover smoketest
// (Issue #2012). Returns an error when no durable storage is configured or the
// round-trip fails.
func (s *ControllerService) StorageReady(ctx context.Context) error {
	if s.dnaStorage == nil {
		return fmt.Errorf("dna storage not configured")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := s.dnaStorage.Ping(probeCtx); err != nil {
		return fmt.Errorf("dna storage round-trip failed: %w", err)
	}
	return nil
}

// reconnectionAdmissibleStatus reports whether a durable steward record in the given
// lifecycle state may be adopted by a caller-asserted reconnection: in the states in
// which the approval gate admits a steward. The locked state stays across
// the reconnection (EnsureSteward never promotes it); only an operator restore ends it.
func reconnectionAdmissibleStatus(status business.StewardStatus) bool {
	return status.MayConnect()
}

// AcceptRegistration handles steward registration requests
func (s *ControllerService) AcceptRegistration(ctx context.Context, req *controller.RegisterRequest) (*controller.RegisterResponse, error) {
	// Treat nil InitialDna as an empty snapshot so callers that omit it get a
	// clean integrity-rejection path rather than a nil-dereference panic.
	if req.InitialDna == nil {
		req.InitialDna = &common.DNA{}
	}

	// Registration is attributed to the caller's tenant; with none there is no
	// tenant to register under, so refuse before touching any state.
	tenantID, ok := ctx.Value(ctxkeys.TenantID).(string)
	if !ok || tenantID == "" {
		return nil, grpcstatus.Error(codes.InvalidArgument, "tenant context required for registration")
	}

	s.logger.Info("Registration request received",
		"tenant_id", logging.SanitizeLogValue(tenantID),
		"version", logging.SanitizeLogValue(req.Version),
		"is_reconnection", req.IsReconnection,
		"steward_dna_id", logging.SanitizeLogValue(req.InitialDna.Id))

	var stewardID string
	var syncStatus *common.SyncStatus
	var requiresDNAResync, requiresConfigResync bool
	now := time.Now()

	// Handle reconnection vs new registration
	if req.IsReconnection {
		// For reconnections, try to find existing steward by DNA ID
		if existingSteward := s.findStewardByDNAId(req.InitialDna.Id); existingSteward != nil {
			// Tenant gate (Issue #4346): findStewardByDNAId matches a caller-asserted
			// DNA ID against every in-memory steward regardless of tenant, so without
			// this check a caller in tenant A could claim a tenant-B steward's DNA ID
			// and be handed that steward's identity — the same risk the durable
			// branch below already guards against with its own tenant comparison.
			// The two branches must not disagree, so this mirrors that check exactly:
			// a mismatch falls through to a fresh registration rather than adopting
			// the foreign steward.
			if existingSteward.TenantID != tenantID {
				s.logger.Warn("Reconnection refused: steward belongs to a different tenant",
					"dna_id", logging.SanitizeLogValue(req.InitialDna.Id),
					"request_tenant_id", logging.SanitizeLogValue(tenantID))
				req.IsReconnection = false
			} else {
				stewardID = existingSteward.ID
				s.logger.Info("Reconnection detected", "steward_id", stewardID)

				// Verify sync status
				syncStatus, requiresDNAResync, requiresConfigResync = s.verifySyncStatus(existingSteward, req)
			}
		} else {
			// Not in the in-memory registry. Check the durable StewardStore before
			// treating as a new registration and minting a fresh ID (Issue #3403).
			// This covers the scenario where a controller restarted after a backend
			// migration that wiped DNA storage but left StewardStore intact.
			//
			// req.InitialDna.Id is caller-asserted, so a record found under it may
			// only be adopted after two gates — otherwise the writes further down
			// (in-memory TenantID and the durable device_tenant mapping, both set
			// from the CALLER's context tenant) would rebind someone else's steward:
			//
			//  1. Lifecycle. Only registered|active|lost may re-enter the fleet.
			//     GetSteward returns records in every state, including revoked
			//     ("permanently denied re-entry") and deregistered; the caller must
			//     apply the revocation gate itself (ADR-010 §3, StewardStore docs).
			//     Same admissible set as the reference gate in
			//     pkg/controlplane/providers/grpc/approval.go.
			//  2. Tenant. The record's tenant must equal the caller's context tenant,
			//     so a caller in tenant A cannot assert a tenant-B steward ID.
			//
			// A failed gate falls through to req.IsReconnection = false: a fresh ID is
			// minted by generateStewardID() and the named record is left untouched.
			var resolved *business.StewardRecord
			if s.stewardStore != nil {
				sr, storeErr := s.stewardStore.GetSteward(ctx, req.InitialDna.Id)
				switch {
				case storeErr != nil || sr == nil:
					// No durable record (or the store is unreachable): treat as new.
				case !reconnectionAdmissibleStatus(sr.Status):
					s.logger.Warn("Reconnection refused: steward lifecycle state forbids re-entry",
						"dna_id", logging.SanitizeLogValue(req.InitialDna.Id),
						"status", logging.SanitizeLogValue(string(sr.Status)))
				case sr.TenantID != tenantID:
					s.logger.Warn("Reconnection refused: steward belongs to a different tenant",
						"dna_id", logging.SanitizeLogValue(req.InitialDna.Id),
						"request_tenant_id", logging.SanitizeLogValue(tenantID))
				default:
					resolved = sr
				}
			}

			if resolved != nil {
				s.logger.Info("Reconnection: resolved steward from durable fleet store",
					"steward_id", logging.SanitizeLogValue(resolved.ID))
				stewardID = resolved.ID
				// Rehydrate into memory so subsequent lookups succeed. Seed the
				// DNA field from durable storage (as RecordHeartbeat and
				// EnsureSteward do) rather than an empty snapshot: an in-memory
				// entry claiming zero fragments while a complete durable record
				// exists makes the registry disagree with GET /api/v1/stewards
				// and weakens the SyncDNA integrity guard. Storage I/O runs
				// outside s.mu so the registry does not serialize behind it. A
				// stored DNA that cannot be read marks the entry dnaUnread.
				durableDNA, dnaUnread := s.lookupDurableDNA(stewardID)
				s.addEntryIfAbsent(newDurableEntry(stewardID, resolved.TenantID, string(resolved.Status), durableDNA, dnaUnread, now))
				syncStatus = &common.SyncStatus{
					LastSyncTime:    req.InitialDna.LastSyncTime,
					SyncFingerprint: req.InitialDna.SyncFingerprint,
					IsInSync:        true,
					Reason:          "Reconnection after restart (StewardStore fallback)",
				}
			} else {
				s.logger.Warn("Reconnection claimed but no existing steward found", "dna_id", logging.SanitizeLogValue(req.InitialDna.Id))
				// Treat as new registration
				req.IsReconnection = false
			}
		}
	}

	if !req.IsReconnection {
		// Generate a unique steward ID for new registration
		var err error
		stewardID, err = s.generateStewardID()
		if err != nil {
			s.logger.Error("Failed to generate steward ID", "error", err)
			return nil, fmt.Errorf("registration failed: %w", err)
		}

		// For new registrations, sync is considered good initially
		syncStatus = &common.SyncStatus{
			LastSyncTime:    req.InitialDna.LastSyncTime,
			SyncFingerprint: req.InitialDna.SyncFingerprint,
			IsInSync:        true,
			Reason:          "New registration",
		}
	}

	// Generate authentication token
	token, err := s.generateToken()
	if err != nil {
		s.logger.Error("Failed to generate token for steward", "steward_id", stewardID, "error", err)
		return nil, fmt.Errorf("registration failed: %w", err)
	}

	// Validate DNA integrity. A degenerate snapshot (empty or missing core
	// identity fields) must not clobber good DNA, so we leave the DNA field nil
	// on the StewardInfo and skip the durable write. The registration itself
	// still succeeds structurally — the steward gets its ID and token.
	dnaCheck := checkDNAIntegrity(req.InitialDna, configTypeFullOSDevice)
	if !dnaCheck.valid {
		s.logger.Warn("dna_integrity_rejected",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"missing_fields", dnaCheck.missingFields)
	}

	var registrationDNA *common.DNA
	if dnaCheck.valid {
		registrationDNA = req.InitialDna
	}

	s.putRegisteredEntry(stewardID, tenantID, req.Version, token, registrationDNA, func() {
		// Persist the authoritative tenant mapping at registration time (Issue #3324).
		// Written unconditionally — the tenant mapping must exist even when DNA is
		// invalid, so that a later lookupDurableTenant can resolve the tenant.
		s.setDeviceTenant(ctx, stewardID, tenantID)

		// Persist initial DNA to durable storage only when the snapshot is valid:
		// registrationDNA is nil when it is not, and storeDNA stores no nil DNA.
		s.storeDNA(ctx, stewardID, tenantID, registrationDNA, "registered")
	})

	s.logger.Info("Steward registration completed",
		"steward_id", stewardID,
		"version", logging.SanitizeLogValue(req.Version),
		"requires_dna_resync", requiresDNAResync,
		"requires_config_resync", requiresConfigResync)

	return &controller.RegisterResponse{
		StewardId: stewardID,
		Status: &common.Status{
			Code:    common.Status_OK,
			Message: "Registration successful",
		},
		Token: &common.Token{
			AccessToken: token,
			ExpiresAt:   time.Now().Add(24 * time.Hour).Unix(),
		},
		SyncStatus:           syncStatus,
		RequiresDnaResync:    requiresDNAResync,
		RequiresConfigResync: requiresConfigResync,
	}, nil
}

// putRegisteredEntry stores the registry entry of a steward whose registration was
// accepted, with the DNA of its snapshot, or nil when that was degenerate. A
// degenerate snapshot must not blank an established DNA field either: a reconnecting
// steward re-registers with a bare {Id} snapshot, so replacing the entry's DNA with
// nil here would make the registry disagree with the durable record and leave the
// SyncDNA integrity guard nothing in memory to compare against. The prior
// last-known-good snapshot is carried forward instead — but only when that prior
// entry belongs to the CALLER's tenant. stewardID is not always tenant-gated on the
// way here: the in-memory reconnection lookup (findStewardByDNAId) matches a
// caller-asserted DNA ID across the whole registry, so an unscoped carry-forward
// would copy another tenant's host facts into the entry stamped with the caller's
// tenant, and the next heartbeat's storeDNA would persist them under that tenant.
// Only the durable branch of AcceptRegistration carries its own tenant gate. A
// genuinely new registration has no prior entry, so its DNA stays nil when the
// snapshot is degenerate. store writes the registration to durable storage, see putEntry.
func (s *ControllerService) putRegisteredEntry(stewardID, tenantID, version, token string, dna *common.DNA, store func()) {
	s.putEntry(stewardID, func() *StewardInfo {
		now := time.Now()
		return &StewardInfo{
			ID:            stewardID,
			TenantID:      tenantID,
			Version:       version,
			DNA:           dna,
			LastHeartbeat: now,
			LastContact:   now,
			Status:        "registered",
			Metrics:       make(map[string]string),
			Token:         token,
		}
	}, store)
}

// ProcessHeartbeat records the status and metrics of a heartbeat request in the
// steward's registry entry and stores the entry's DNA again with that status. The
// write runs under the steward's DNA write lock and without s.mu. The heartbeats of
// the control plane arrive through RecordHeartbeat, not here.
func (s *ControllerService) ProcessHeartbeat(ctx context.Context, req *controller.HeartbeatRequest) (*common.Status, error) {
	s.logger.Debug("Heartbeat received", "steward_id", logging.SanitizeLogValue(req.StewardId), "status", logging.SanitizeLogValue(req.Status))

	unlock, known := s.lockDNAWrites(req.StewardId)
	defer unlock()
	var tenantID string
	var dna *common.DNA
	if known {
		tenantID, dna, known = s.applyHeartbeatRequest(req)
	}
	if !known {
		s.logger.Warn("Heartbeat from unknown steward", "steward_id", logging.SanitizeLogValue(req.StewardId))
		return stewardNotFoundStatus(), nil
	}
	s.storeDNA(ctx, req.StewardId, tenantID, dna, req.Status)

	s.logger.Debug("Heartbeat processed successfully", "steward_id", logging.SanitizeLogValue(req.StewardId))

	return &common.Status{
		Code:    common.Status_OK,
		Message: "Heartbeat processed",
	}, nil
}

// applyHeartbeatRequest writes the contact, status and metrics of req to the steward's
// registry entry. It returns the entry's tenant and a copy of its DNA to store with the
// new status; the DNA is nil when there is none to store. known is false when the
// steward has no entry.
func (s *ControllerService) applyHeartbeatRequest(req *controller.HeartbeatRequest) (tenantID string, dna *common.DNA, known bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	steward, exists := s.stewards[req.StewardId]
	if !exists {
		return "", nil, false
	}
	now := time.Now()
	steward.LastHeartbeat = now
	steward.LastContact = now
	steward.setStatus(req.Status)
	steward.Metrics = req.Metrics

	// An entry whose stored DNA could not be read holds a stub; storing it would
	// replace the steward's DNA record with an empty one.
	if !steward.dnaUnread {
		dna = cloneDNA(steward.DNA)
	}
	return steward.TenantID, dna, true
}

// stewardNotFoundStatus is the answer to a request of a steward without a registry entry.
func stewardNotFoundStatus() *common.Status {
	return &common.Status{
		Code:    common.Status_NOT_FOUND,
		Message: "Steward not found",
	}
}

// lockDNAWrites takes the lock that orders the DNA writes of stewardID on this node.
// The highest version is a steward's current DNA, so a writer takes the lock before it
// changes the registry entry and keeps it until its write has ended: what is stored last
// is then what the entry got last. SyncDNA, ProcessHeartbeat, UpdateStewardStatusDurable
// and a registration that replaces an entry use it. A call that adds the steward's first
// entry on this node and stores DNA for it holds the lock from the moment the entry is
// there (addFirstEntryLocked). known is false, with nothing locked, when the steward has no
// registry entry; unlock may be called in both cases.
//
// Lock order: this lock first, then s.mu. The caller must not hold s.mu.
func (s *ControllerService) lockDNAWrites(stewardID string) (unlock func(), known bool) {
	lock := s.dnaWriteLock(stewardID)
	if lock == nil {
		return func() {}, false
	}
	lock.Lock()
	return lock.Unlock, true
}

// dnaWriteLock returns the DNA write lock of stewardID, not locked, or nil when the
// steward has no registry entry.
func (s *ControllerService) dnaWriteLock(stewardID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.stewards[stewardID]; !ok {
		return nil
	}
	lock, ok := s.dnaWriteLocks[stewardID]
	if !ok {
		if s.dnaWriteLocks == nil {
			s.dnaWriteLocks = make(map[string]*sync.Mutex)
		}
		lock = &sync.Mutex{}
		s.dnaWriteLocks[stewardID] = lock
	}
	return lock
}

// heldDNAWriteLock returns a new DNA write lock, already taken, for addFirstEntryLocked.
func heldDNAWriteLock() *sync.Mutex {
	lock := &sync.Mutex{}
	lock.Lock()
	return lock
}

// addFirstEntryLocked adds the first registry entry of a steward, together with its DNA
// write lock. The caller took that lock with heldDNAWriteLock before s.mu and keeps it at
// least until it has stored DNA for the entry, so no other DNA write of the steward
// comes in between. An entry is never removed, so a steward without one has no lock yet.
// The caller holds s.mu and has checked that the steward has no entry.
func (s *ControllerService) addFirstEntryLocked(entry *StewardInfo, held *sync.Mutex) {
	s.stewards[entry.ID] = entry
	if s.dnaWriteLocks == nil {
		s.dnaWriteLocks = make(map[string]*sync.Mutex)
	}
	s.dnaWriteLocks[entry.ID] = held
}

// putEntry gives a steward that registers the entry that build returns, in place of the
// one it may have, and calls store, which writes its DNA to durable storage. Both happen
// under the steward's DNA write lock: the steward may be in a DNA sync, and may start one
// as soon as it has an entry. build and store run without s.mu. build runs a second time
// when another call adds the steward's first entry meanwhile.
func (s *ControllerService) putEntry(stewardID string, build func() *StewardInfo, store func()) {
	unlock, known := s.lockDNAWrites(stewardID)
	if !known {
		if s.putFirstEntry(build(), store) {
			return
		}
		unlock, _ = s.lockDNAWrites(stewardID)
	}
	defer unlock()
	s.replaceEntry(build())
	store()
}

// putFirstEntry is putEntry for a steward without a registry entry. It returns false, with
// nothing changed, when the steward has one.
func (s *ControllerService) putFirstEntry(entry *StewardInfo, store func()) bool {
	held := heldDNAWriteLock()
	defer held.Unlock()

	s.mu.Lock()
	_, exists := s.stewards[entry.ID]
	if !exists {
		s.addFirstEntryLocked(entry, held)
	}
	s.mu.Unlock()
	if exists {
		return false
	}
	store()
	return true
}

// replaceEntry puts entry in the place of the steward's registry entry. An entry without
// DNA gets the DNA of the one it replaces when both name the same tenant
// (carryForwardDNALocked).
func (s *ControllerService) replaceEntry(entry *StewardInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.DNA == nil {
		s.carryForwardDNALocked(entry)
	}
	s.stewards[entry.ID] = entry
}

// DNASyncOutcome says what became of a DNA snapshot given to SyncDNA.
type DNASyncOutcome int

const (
	// DNANotStored means no write was tried: this node has no durable DNA storage, or no
	// registry entry for the steward.
	DNANotStored DNASyncOutcome = iota
	// DNAStored means the snapshot was written to durable storage.
	DNAStored
	// DNARefused means the integrity check refused the snapshot; the record is unchanged.
	DNARefused
	// DNAStoreFailed means the snapshot was accepted and its write to durable storage failed.
	DNAStoreFailed
)

// DNASyncResult is the answer to a DNA sync: the response status and what became of
// the snapshot.
type DNASyncResult struct {
	*common.Status
	Outcome DNASyncOutcome
}

// SyncDNA handles DNA synchronization requests.
// The full DNA snapshot is written to durable storage on every accepted sync.
//
// The sync holds the steward's DNA write lock from before it changes the registry entry
// until its write has ended and its hook has returned (lockDNAWrites). s.mu is never held across a read or a write
// of the store: RecordHeartbeat of a steward with an entry and reads of the registry do
// not wait for the write. The DNA record is stored under the steward's recorded tenant,
// read before the lock is taken.
//
// The post-sync hook is called after the write. It tells the heartbeat service that this
// DNA is the current one. When the write failed, the store-failed hook is called in its
// place: a controller node without a registry entry for the steward reads the stored DNA,
// so the full sync must be requested again. The answer to the steward is the same in both
// cases.
//
// A hook runs under the steward's DNA write lock, so the hooks of two syncs of one steward
// run in the order of their writes and the last one tells the result of the last accepted
// sync. A refused sync changes nothing and calls no hook. A hook must not start a DNA
// write of the same steward: it would wait for itself. It never runs under s.mu, because it
// takes other locks (heartbeat.Service.mu via SetExpectedDNAHash) and may read the registry.
func (s *ControllerService) SyncDNA(ctx context.Context, dna *common.DNA) (*DNASyncResult, error) {
	s.logger.Debug("DNA sync request received", "steward_id", logging.SanitizeLogValue(dna.Id))

	// A full snapshot carries no time. It gets the time it arrived, which a later store of
	// the same record (a status change, a reconnect) keeps.
	if dna.GetLastUpdated().GetSeconds() <= 0 {
		dna.LastUpdated = timestamppb.Now()
	}

	// An unreadable record was logged where it was read; the entry's tenant is used then.
	tenant, _, _ := s.readStewardTenant(ctx, dna.Id)
	result := s.syncAndStoreDNA(ctx, dna, tenant)

	if result.Outcome == DNAStored {
		s.logger.Debug("DNA synchronized successfully", "steward_id", logging.SanitizeLogValue(dna.Id))
	}

	return result, nil
}

// syncAndStoreDNA applies the DNA sync to the registry entry, stores the snapshot and, when
// the snapshot was accepted, calls the post-sync hook or, when the store write failed, the
// store-failed hook. All of it happens under the steward's DNA write lock.
// tenant is the steward's tenant as read before the lock.
func (s *ControllerService) syncAndStoreDNA(ctx context.Context, dna *common.DNA, tenant tenantReading) *DNASyncResult {
	unlock, known := s.lockDNAWrites(dna.Id)
	defer unlock()
	if !known {
		return &DNASyncResult{Status: s.refuseUnknownSync(dna.Id)}
	}

	// Validate DNA integrity before writing. A degenerate snapshot (empty or
	// missing hostname/os) must not overwrite the prior last-known-good DNA;
	// the snapshot is also not appended to history.
	check := checkDNAIntegrity(dna, configTypeFullOSDevice)
	protected := !check.valid && s.hasPriorGoodDNA(dna.Id)

	entry, known := s.applyDNASync(dna, check, protected, tenant)
	if !known {
		return &DNASyncResult{Status: s.refuseUnknownSync(dna.Id)}
	}
	if !entry.accepted {
		s.logger.Warn("dna_integrity_rejected",
			"steward_id", logging.SanitizeLogValue(dna.Id),
			"missing_fields", check.missingFields)
		return &DNASyncResult{Status: &common.Status{
			Code:    common.Status_OK,
			Message: "DNA rejected: degenerate snapshot (missing core identity fields)",
		}, Outcome: DNARefused}
	}
	if !check.valid {
		s.logger.Warn("dna_integrity_partial_accept",
			"steward_id", logging.SanitizeLogValue(dna.Id),
			"missing_fields", check.missingFields)
	}

	outcome := s.storeDNA(ctx, dna.Id, entry.tenantID, dna, entry.status)
	hook := entry.hook // the post-sync hook (Issue #2524)
	if outcome == DNAStoreFailed {
		hook = entry.storeFailedHook
	}
	if hook != nil {
		hook(dna.Id, dna)
	}

	return &DNASyncResult{Status: &common.Status{
		Code:    common.Status_OK,
		Message: "DNA synchronized",
	}, Outcome: outcome}
}

// refuseUnknownSync logs a DNA sync of a steward without a registry entry and returns
// the answer to it.
func (s *ControllerService) refuseUnknownSync(stewardID string) *common.Status {
	s.logger.Warn("DNA sync from unknown steward", "steward_id", logging.SanitizeLogValue(stewardID))
	return stewardNotFoundStatus()
}

// hasPriorGoodDNA reports whether the steward has DNA that a degenerate snapshot must
// not replace, in its registry entry or in durable storage.
//
// Durable storage is asked as well as memory, because the record this guards is the
// durable one (written by storeDNA, served by GET /api/v1/stewards). The two
// legitimately diverge: a reconnection or an authenticated reconnect rehydrates the
// registry entry, and a registration whose initial snapshot was degenerate leaves
// StewardInfo.DNA nil — in each case memory holds zero fragments while a complete
// durable record exists. Reading memory alone would let a steward drive itself into
// that empty state (IsReconnection=true) and then shed an established required field
// such as os, which fleet/config targeting relies on.
func (s *ControllerService) hasPriorGoodDNA(stewardID string) bool {
	return s.entryHasDNA(stewardID) || s.durableDNAProtected(stewardID)
}

// entryHasDNA reports whether the registry entry of stewardID holds DNA attributes.
func (s *ControllerService) entryHasDNA(stewardID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.stewards[stewardID]
	return ok && dnaHasAttributes(entry.DNA)
}

// dnaHasAttributes reports whether the fragments of dna carry any attribute.
func dnaHasAttributes(dna *common.DNA) bool {
	return len(FlattenDNAFragments(dna.GetFragments())) > 0
}

// syncedEntry is the result of applyDNASync: whether the snapshot was accepted and, when
// it was, the tenant and status to store it with and the hooks to call after the write.
type syncedEntry struct {
	accepted bool
	tenantID string
	status   string
	hook     func(stewardID string, dna *common.DNA)
	// storeFailedHook is called instead of hook when the store write fails.
	storeFailedHook func(stewardID string, dna *common.DNA)
}

// applyDNASync puts dna in the steward's registry entry and returns what its store
// write needs, or accepted false, with the entry unchanged, when the snapshot is
// refused. known is false when the steward has no entry. The entry may have been replaced
// since protected (hasPriorGoodDNA) was read, so its DNA is looked at again.
//
// A steward that already has known-good DNA is protected unconditionally: an incomplete
// update must never regress an established field back to missing. A brand new steward
// with no prior record has nothing to protect, so a genuinely-present field (e.g.
// hostname, collected synchronously) is not discarded merely because a sibling field
// (e.g. os, collected only by an async background gatherer) has not arrived on this same
// first sync (Issue #3807): the complete snapshot follows only when the steward's slow
// collection has ended.
func (s *ControllerService) applyDNASync(dna *common.DNA, check dnaIntegrityResult, protected bool, tenant tenantReading) (entry syncedEntry, known bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	steward, exists := s.stewards[dna.Id]
	if !exists {
		return syncedEntry{}, false
	}
	if !check.valid && (protected || dnaHasAttributes(steward.DNA) || !check.anyRequiredFieldPresent) {
		return syncedEntry{}, true
	}
	steward.DNA = dna
	steward.dnaUnread = false
	return syncedEntry{
		accepted: true, tenantID: tenant.of(steward), status: steward.Status,
		hook: s.postDNASyncHook, storeFailedHook: s.dnaStoreFailedHook,
	}, true
}

// GetStewardDNA returns the DNA stored last for a steward, whichever controller
// node it was stored through: it reads the durable record on each call, because
// the registry entry of this node can be older than the record or absent. The
// entry answers only when there is no durable DNA storage or it holds no record
// of the steward. The DNA is nil, without an error, when none is known for the
// steward; whether the steward itself is known is for the caller to decide. A
// record that cannot be read is an error, never an older answer.
func (s *ControllerService) GetStewardDNA(ctx context.Context, req *controller.StewardRequest) (*common.DNA, error) {
	s.logger.Debug("DNA retrieval request", "steward_id", logging.SanitizeLogValue(req.StewardId))

	stored := s.storedDNAOfOne(ctx, req.StewardId)
	if stored.Unreadable {
		return nil, fmt.Errorf("stored DNA of steward %s cannot be read", logging.SanitizeLogValue(req.StewardId))
	}
	return stored.DNA, nil
}

// registryDNA returns a copy of the DNA in this node's registry entry of
// stewardID, or nil when there is no entry.
func (s *ControllerService) registryDNA(stewardID string) *common.DNA {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.stewards[stewardID]
	if !ok {
		return nil
	}
	return cloneDNA(entry.DNA)
}

// durableDNAProtected reports whether the stored DNA of stewardID must be
// protected from a degenerate snapshot: it has fragments, or it cannot be read
// (a read fault is never taken for a steward without DNA).
func (s *ControllerService) durableDNAProtected(stewardID string) bool {
	dna, unread := s.lookupDurableDNA(stewardID)
	return unread || dnaHasAttributes(dna)
}

// storeDNA writes a DNA snapshot to durable storage and reports what became of it:
// DNAStored, DNAStoreFailed, or DNANotStored when there is no durable storage or no DNA.
// It is safe to call concurrently; errors are logged but do not propagate to callers.
func (s *ControllerService) storeDNA(ctx context.Context, stewardID, tenantID string, dna *common.DNA, status string) DNASyncOutcome {
	if s.dnaStorage == nil || dna == nil {
		return DNANotStored
	}
	opts := &fleetStorage.StoreOptions{
		TenantID: tenantID,
		Status:   status,
	}
	if err := s.dnaStorage.Store(ctx, stewardID, dna, opts); err != nil {
		s.logger.Error("Failed to persist DNA to fleet storage",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()))
		return DNAStoreFailed
	}
	return DNAStored
}

// generateStewardID generates a unique steward ID
func (s *ControllerService) generateStewardID() (string, error) {
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return "steward-" + hex.EncodeToString(bytes), nil
}

// generateToken generates a secure random token
func (s *ControllerService) generateToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

// GetStewardCount returns the number of registered stewards
func (s *ControllerService) GetStewardCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.stewards)
}

// GetStewardInfo returns information about a specific steward from the
// node-local in-memory registry. It only knows stewards that registered or
// reconnected through this controller node, or were loaded at startup; other
// stewards of a cluster are invisible here. See ListFleetStewards for the
// cluster-wide read.
//
// The tenant is the recorded one, read from the durable stores on every call
// (stewardTenant), so a move made through a peer node is seen at once. When it
// cannot be read, the fault is logged and the tenant is the one of this node's
// entry, which the steward may have left; stewardInfoChecked and TenantForDeviceChecked
// report the fault.
//
// The returned value is a copy-on-read: the DNA pointer is deep-cloned and
// the Metrics map is shallow-copied under the read lock, so callers can
// safely read (or marshal) the result concurrently with SyncDNA writes.
func (s *ControllerService) GetStewardInfo(stewardID string) (*StewardInfo, bool) {
	info, exists, _ := s.stewardInfoChecked(context.Background(), stewardID)
	return info, exists
}

// CheckStewardTenant returns an error when an entry of stewardID on this node does not
// confirm that the steward belongs to tenantID: the recorded tenant cannot be read, or it is
// another one. A caller that authorized the steward with the tenant of GetStewardInfo uses it
// before it acts on data that all nodes share. A steward without an entry is no error: its
// tenant comes from its record alone.
func (s *ControllerService) CheckStewardTenant(ctx context.Context, stewardID, tenantID string) error {
	info, exists, err := s.stewardInfoChecked(ctx, stewardID)
	if err != nil {
		return err
	}
	if exists && info.TenantID != tenantID {
		return errors.New("the steward is recorded in another tenant than the access check used")
	}
	return nil
}

// stewardInfoChecked is GetStewardInfo for a caller that must not act on a tenant the
// steward may have left (configuration resolution): when the recorded tenant cannot be
// read it also returns an error. The entry is returned in that case too.
func (s *ControllerService) stewardInfoChecked(ctx context.Context, stewardID string) (*StewardInfo, bool, error) {
	tenant, known, readErr := s.readStewardTenant(ctx, stewardID)
	if !known {
		return nil, false, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	info, exists := s.stewards[stewardID]
	if !exists {
		return nil, false, nil
	}
	copied := *info
	copied.TenantID = tenant.of(info)
	copied.DNA = cloneDNA(info.DNA)
	copied.Metrics = copyMetrics(info.Metrics)
	copied.HealthReasons = append([]business.HealthReasonRecord(nil), info.HealthReasons...)
	return &copied, true, readErr
}

// configurationSteward returns the steward a configuration is resolved for: its entry on
// this node (stewardInfoChecked) or, when there is none, what its durable record says of
// it, so a node the steward never contacted resolves its configuration too. Nothing is
// written to the registry. known is false for a steward with neither; a record that cannot
// be read is an error, never an unknown steward.
func (s *ControllerService) configurationSteward(ctx context.Context, stewardID string) (info *StewardInfo, known bool, err error) {
	info, known, err = s.stewardInfoChecked(ctx, stewardID)
	if known || err != nil {
		return info, known, err
	}
	return s.recordedSteward(ctx, stewardID)
}

// recordedSteward builds the StewardInfo of a steward from its durable record alone. The
// result carries no DNA and is marked dnaUnread, so a role selector reads the stored DNA
// (stewardSelectorQuery) and callers that need only the tenant do not. A record without a
// tenant does not say whose configuration the steward gets: known is false for it, as for a
// steward without a record and for the empty ID of a tenant-only resolution, which a store
// may refuse to look up.
func (s *ControllerService) recordedSteward(ctx context.Context, stewardID string) (info *StewardInfo, known bool, err error) {
	if s.stewardStore == nil || stewardID == "" {
		return nil, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, stewardTenantReadTimeout)
	defer cancel()
	rec, err := s.stewardStore.GetSteward(ctx, stewardID)
	if errors.Is(err, business.ErrStewardNotFound) {
		return nil, false, nil
	}
	if err != nil {
		s.logger.Warn("Failed to read the durable record of a steward that has no entry on this node",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, false, fmt.Errorf("steward record: %w", errFleetSourcesUnreadable)
	}
	if rec == nil || rec.TenantID == "" {
		return nil, false, nil
	}
	info = mergeStewardRecord(registryFacts{}, rec).stewardInfo(stewardID, nil)
	info.dnaUnread, info.recordOnly = true, true
	return info, true, nil
}

// TenantForDevice returns the tenant that owns deviceID, where a device ID is a
// steward ID: the recorded tenant, read on every call as GetStewardInfo reads it, with
// the same fallback to the tenant of this node's entry. known is false when the
// steward is not in the registry of this node, so callers enforcing a tenant boundary
// treat unknown devices as out of scope rather than unowned. This satisfies the
// reports API's DeviceTenantResolver.
func (s *ControllerService) TenantForDevice(deviceID string) (tenantID string, known bool) {
	// An unreadable record was logged where it was read.
	tenantID, known, _ = s.TenantForDeviceChecked(context.Background(), deviceID)
	return tenantID, known
}

// TenantForDeviceChecked is TenantForDevice for a caller that must not act on a tenant the
// steward may have left: when the recorded tenant cannot be read it also returns an error.
// The tenant of this node's entry is returned in that case too. A nil service knows no device.
func (s *ControllerService) TenantForDeviceChecked(ctx context.Context, deviceID string) (tenantID string, known bool, err error) {
	if s == nil {
		return "", false, nil
	}
	tenant, known, readErr := s.readStewardTenant(ctx, deviceID)
	if !known {
		return "", false, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	info, exists := s.stewards[deviceID]
	if !exists {
		return "", false, nil
	}
	return tenant.of(info), true, readErr
}

// stewardTenantReadTimeout bounds the read of one steward's tenant, which callers of
// GetStewardInfo and TenantForDevice make without a context of their own.
const stewardTenantReadTimeout = 5 * time.Second

// tenantReading is a read of a steward's tenant from the durable stores, made without
// s.mu held, with the entry's tenant and move count when it began.
type tenantReading struct {
	entry  string
	moves  uint64
	tenant string
}

// of returns the steward's tenant, given its entry now. When a move through this node, or
// a registration, changed the entry since the read began, what was read may be older, so
// the entry decides. The caller holds s.mu.
func (r tenantReading) of(info *StewardInfo) string {
	if info.TenantID != r.entry || info.tenantMoves != r.moves {
		return info.TenantID
	}
	return r.tenant
}

// readStewardTenant reads the tenant of a steward that has an entry on this node from
// the durable stores (stewardTenant). known is false, and nothing is read, when there is
// no entry. A failed read is logged and returned, with the tenant of the entry as the
// reading. The result is not written to the entry: a read that began before a move could
// then undo it. The caller must not hold s.mu.
func (s *ControllerService) readStewardTenant(ctx context.Context, stewardID string) (r tenantReading, known bool, err error) {
	s.mu.RLock()
	info, known := s.stewards[stewardID]
	if known {
		r = tenantReading{entry: info.TenantID, moves: info.tenantMoves, tenant: info.TenantID}
	}
	s.mu.RUnlock()
	if !known {
		return r, false, nil
	}

	ctx, cancel := context.WithTimeout(ctx, stewardTenantReadTimeout)
	defer cancel()
	tenant, err := s.durableStewardTenant(ctx, stewardID, r.entry)
	if err != nil {
		s.logger.Warn("Failed to read the recorded tenant of a steward; this node's entry may name one it has left",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return r, true, fmt.Errorf("recorded tenant of the steward: %w", errFleetSourcesUnreadable)
	}
	r.tenant = tenant
	return r, true, nil
}

// durableStewardTenant applies stewardTenant to the steward's record and mapping.
func (s *ControllerService) durableStewardTenant(ctx context.Context, stewardID, entryTenant string) (string, error) {
	var rec *business.StewardRecord
	if s.stewardStore != nil {
		var err error
		rec, err = s.stewardStore.GetSteward(ctx, stewardID)
		if err != nil && !errors.Is(err, business.ErrStewardNotFound) {
			return "", fmt.Errorf("steward record: %w", err)
		}
	}
	return stewardTenant(rec, func() (string, error) {
		if s.dnaStorage == nil {
			return "", nil
		}
		mapped, _, err := s.dnaStorage.GetDeviceTenant(ctx, stewardID)
		return mapped, err
	}, entryTenant)
}

// stewardTenant is the one precedence rule for the tenant of a steward: its record rec
// (nil when there is none), then the device_tenant mapping, then entryTenant, the tenant
// of its entry on this node ("" when there is none). A move writes the record first and
// the mapping after it (applyStewardMove in the REST API), so the record decides; the
// mapping covers a device without one. mapped reads the mapping ("" when it has no
// tenant) and is called only when the record names no tenant.
func stewardTenant(rec *business.StewardRecord, mapped func() (string, error), entryTenant string) (string, error) {
	if rec != nil && rec.TenantID != "" {
		return rec.TenantID, nil
	}
	tenantID, err := mapped()
	if err != nil {
		return "", fmt.Errorf("device tenant mapping: %w", err)
	}
	if tenantID != "" {
		return tenantID, nil
	}
	return entryTenant, nil
}

// The steward registry is the rollback manager's ownership authority; the
// assertion keeps that wiring a compile-time fact.
var _ rollback.TargetTenantResolver = (*ControllerService)(nil)

// TenantForTarget returns the tenant that owns a rollback target, satisfying
// rollback.TargetTenantResolver so the rollback manager bounds every entry point
// to the caller's tenant subtree against the steward registry rather than
// against caller-supplied data or Git commit metadata (Issue #4340).
//
// Device and steward targets are steward IDs and resolve through the registry.
// Group, client and MSP-wide targets have no ownership authority here, so they
// report unknown: a root-scoped caller may still roll them back, a tenant-scoped
// caller is refused rather than served unchecked. Give one of those target kinds
// an authority and it resolves here, in the single place target ownership is
// decided. A recorded tenant that cannot be read is an error (TenantForDeviceChecked).
func (s *ControllerService) TenantForTarget(ctx context.Context, targetType rollback.TargetType, targetID string) (tenantID string, known bool, err error) {
	switch targetType {
	case rollback.TargetTypeDevice, rollback.TargetTypeSteward:
		if tenantID, known, err = s.TenantForDeviceChecked(ctx, targetID); err != nil {
			return "", false, err
		}
		return tenantID, known, nil
	default:
		return "", false, nil
	}
}

// RecordHeartbeat advances the live heartbeat state for a registered steward in
// the in-memory registry that the steward API serves (handlers_stewards.go ->
// GetStewardInfo). It is the bridge from the control-plane heartbeat dispatch
// into that registry.
//
// Without this bridge the registry is only ever populated by registration and
// warm-load (LastHeartbeat = record.StoredAt), so GET /api/v1/stewards/{id}
// reports a last_seen frozen at registration time and a status stuck at
// "registered" even while the steward is actively heartbeating (Issue #1986).
//
// On the first heartbeat a freshly-registered steward is promoted to "active",
// mirroring the durable StewardStore lifecycle. A zero ts falls back to now.
// Returns false when the steward is unknown to this controller (e.g. a heartbeat
// arriving before warm-load or for a deregistered steward).
func (s *ControllerService) RecordHeartbeat(stewardID, version string, ts time.Time) bool {
	receivedAt := time.Now()
	// A zero ts means the caller has no steward timestamp: the offset is
	// unknown, not zero (Issue #4539).
	offsetKnown := !ts.IsZero()
	var offset time.Duration
	if offsetKnown {
		offset = ts.Sub(receivedAt)
	} else {
		ts = receivedAt
	}
	if len(version) > maxVersionLen {
		version = version[:maxVersionLen]
	}

	// Fast path: the steward is already in the registry. Hold the lock only long
	// enough to mutate the in-memory entry; never call storage under s.mu.
	s.mu.Lock()
	if steward, exists := s.stewards[stewardID]; exists {
		warn := s.refreshHeartbeatLocked(steward, version, ts, offset, offsetKnown, receivedAt)
		s.mu.Unlock()
		if warn {
			s.warnClockSkew(stewardID, offset)
		}
		s.persistHeartbeat(stewardID, version)
		return true
	}
	s.mu.Unlock()

	// BACKSTOP (Issue #2008): a steward that reconnected via cert-reuse never
	// re-runs HTTP registration, so it can heartbeat while absent from this
	// registry (e.g. after a controller restart that warm-loaded nothing for it).
	// Self-heal by adding it — but ONLY when we can resolve its tenant
	// authoritatively from the durable device-tenant mapping (Issue #3324). The
	// tenant drives exec cross-tenant scoping and config storage location, so
	// fabricating an entry with a wrong or empty tenant is worse than leaving it
	// absent. When no durable tenant is available we decline here and let the
	// connect hook handle it, preserving the no-fabrication contract.
	//
	// Both lookups are blocking storage I/O — run OUTSIDE s.mu to keep the whole
	// registry from serializing behind storage at fleet scale (50k+ stewards,
	// amplified under heartbeat flapping).
	tenantID, ok := s.lookupDurableTenant(stewardID)
	if !ok {
		return false
	}

	// Fetch DNA separately so it has its own storage source (Issue #3324). A
	// stored DNA that cannot be read marks the entry dnaUnread.
	dna, dnaUnread := s.lookupDurableDNA(stewardID)

	// A tampered record keeps its durable status in the rebuilt entry.
	createdStatus := "active"
	if s.durableStatus(stewardID) == business.StewardStatusTampered {
		createdStatus = string(business.StewardStatusTampered)
	}

	// Re-acquire and double-check: a concurrent connect-hook upsert or another
	// heartbeat may have inserted the steward while the lock was released. Refresh
	// the existing entry rather than overwriting it. A new entry comes with the steward's
	// DNA write lock, held until this call returns: DNA it stores is stored by then.
	held := heldDNAWriteLock()
	defer held.Unlock()
	s.mu.Lock()
	if steward, exists := s.stewards[stewardID]; exists {
		warn := s.refreshHeartbeatLocked(steward, version, ts, offset, offsetKnown, receivedAt)
		s.mu.Unlock()
		if warn {
			s.warnClockSkew(stewardID, offset)
		}
		s.persistHeartbeat(stewardID, version)
		return true
	}
	created := &StewardInfo{
		ID:            stewardID,
		TenantID:      tenantID,
		Version:       version,
		DNA:           dna,
		LastHeartbeat: ts,
		LastContact:   receivedAt,
		Status:        createdStatus,
		Metrics:       make(map[string]string),
		dnaUnread:     dnaUnread,
	}
	s.addFirstEntryLocked(created, held)
	warn := s.recordClockOffset(created, offset, offsetKnown, receivedAt)
	s.mu.Unlock()
	if warn {
		s.warnClockSkew(stewardID, offset)
	}

	// Persist so the durable record's timestamp is refreshed consistently with
	// EnsureSteward. storeDNA runs outside s.mu.
	s.storeDNA(context.Background(), stewardID, tenantID, dna, createdStatus)
	s.persistHeartbeat(stewardID, version)
	return true
}

// refreshHeartbeatLocked applies a heartbeat to an existing registry entry:
// last heartbeat, last contact, version (when reported), registered or lost -> active promotion
// (any other lifecycle status, e.g. an operator-set state or tampered, is left
// untouched) and the clock offset. It reports whether a clock
// skew warning is due. The caller holds s.mu.
func (s *ControllerService) refreshHeartbeatLocked(steward *StewardInfo, version string, ts time.Time, offset time.Duration, offsetKnown bool, receivedAt time.Time) bool {
	steward.LastHeartbeat = ts
	steward.LastContact = receivedAt
	if version != "" {
		steward.Version = version
	}
	if activeOnContact(steward.Status) {
		steward.setStatus("active")
	}
	return s.recordClockOffset(steward, offset, offsetKnown, receivedAt)
}

// RecordHealthReasons stores the health reasons a steward reported on its latest
// heartbeat. The set is capped here again (steward input is untrusted), mirrored
// onto the node-local registry entry, and written to the durable record only
// when it differs from the persisted set: a steady heartbeat causes no write,
// and a set that becomes empty is written once. A failed write is retried on
// the next heartbeat.
func (s *ControllerService) RecordHealthReasons(stewardID string, reasons []types.HealthReason) {
	incoming := healthReasonRecords(types.TruncateHealthReasons(reasons))

	s.mu.Lock()
	if info, ok := s.stewards[stewardID]; ok {
		info.HealthReasons = incoming
	}
	s.mu.Unlock()

	if s.stewardStore == nil {
		return
	}
	now := time.Now()
	known, ok := s.knownHealthReasons(stewardID, now)
	if !ok {
		return
	}
	if !healthReasonsEqual(known, incoming) && !s.persistHealthReasons(stewardID, incoming) {
		return
	}
	s.cacheHealthReasons(stewardID, incoming, now)
}

// healthReasonRecords converts capped wire reasons to their storage form; nil
// for an empty set.
func healthReasonRecords(capped []types.HealthReason) []business.HealthReasonRecord {
	if len(capped) == 0 {
		return nil
	}
	out := make([]business.HealthReasonRecord, len(capped))
	for i, r := range capped {
		out[i] = business.HealthReasonRecord{Component: r.Component, Code: r.Code, Message: r.Message}
	}
	return out
}

// knownHealthReasons returns the set believed persisted for the steward: the
// cached set while it is fresh, otherwise the durable record's (re-verified so a
// steward moving between nodes cannot leave a stale set). ok is false when there
// is no readable durable record; the next heartbeat tries again.
func (s *ControllerService) knownHealthReasons(stewardID string, now time.Time) (known []business.HealthReasonRecord, ok bool) {
	s.healthReasonsMu.Lock()
	state, cached := s.healthReasons[stewardID]
	s.healthReasonsMu.Unlock()
	if cached && now.Sub(state.verifiedAt) < healthReasonsRecheckInterval {
		return state.reasons, true
	}
	rec, err := s.stewardStore.GetSteward(context.Background(), stewardID)
	if err != nil {
		if !errors.Is(err, business.ErrStewardNotFound) {
			s.logger.Warn("Failed to read steward record for health reasons",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return nil, false
	}
	return rec.HealthReasons, true
}

// persistHealthReasons writes the set to the durable record, reporting whether
// it succeeded. A failed write is retried on the next heartbeat.
func (s *ControllerService) persistHealthReasons(stewardID string, reasons []business.HealthReasonRecord) bool {
	if err := s.stewardStore.SetHealthReasons(context.Background(), stewardID, reasons); err != nil {
		s.logger.Warn("Failed to persist steward health reasons",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	return true
}

// cacheHealthReasons records the set as persisted and verified at the given time.
func (s *ControllerService) cacheHealthReasons(stewardID string, reasons []business.HealthReasonRecord, at time.Time) {
	s.healthReasonsMu.Lock()
	defer s.healthReasonsMu.Unlock()
	if s.healthReasons == nil {
		s.healthReasons = make(map[string]healthReasonsState)
	}
	s.healthReasons[stewardID] = healthReasonsState{reasons: reasons, verifiedAt: at}
}

// healthReasonsEqual reports whether two reason sets are identical in order and
// content; nil and empty are the same set.
func healthReasonsEqual(a, b []business.HealthReasonRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RecordLauncherIdentity records the launcher identity a steward reported in a
// heartbeat. All values are steward-controlled and validated: a version is valid
// when it is at most maxVersionLen bytes of printable ASCII, the hash when it is
// 64 hex digits (stored lowercase).
//
// The identity (version and hash), the launcher change status (state and
// target version) and the placement status (declared version, placement state
// and error) are independent. The placement status follows the change status
// rule: it is replaced only by a heartbeat carrying a valid non-empty
// placement state (see validLauncherPlacement), an empty state keeps the
// stored status and an unknown state drops only the placement fields. The identity follows an all-or-nothing rule:
// a heartbeat with a non-empty but invalid identity value leaves the stored
// identity alone, one that carries neither value also leaves it, and one that
// carries either replaces both. The change status is replaced only by a
// heartbeat carrying a non-empty valid state (one of the launcher change states
// with a semantic target version, or none): an empty state keeps the stored
// status, so an older steward or a transient marker read error cannot wipe it,
// and an invalid change drops only the change fields. The result is mirrored
// onto the registry entry and written to the durable record when it differs from
// what this node last wrote, or when that write is older than
// launcherIdentityRewriteInterval (jittered per steward). A failed write, or one
// that found no durable record, is retried after launcherIdentityRetryBackoff.
func (s *ControllerService) RecordLauncherIdentity(stewardID string, r business.LauncherReport) {
	parts := s.validHeartbeatIdentity(stewardID, r)
	if parts == (launcherIdentity{}) {
		return
	}

	s.mu.Lock()
	if info, ok := s.stewards[stewardID]; ok {
		setInfoLauncherIdentity(info, infoLauncherIdentity(info).overlay(parts))
	}
	s.mu.Unlock()

	s.persistLauncherIdentity(stewardID, parts)
}

// overlay returns id with the parts present in p replacing it: the identity pair
// when p carries a version or a hash, the change pair when p carries a state,
// the placement group when p carries a placement state. The result is settled
// (settledPlacement).
func (id launcherIdentity) overlay(p launcherIdentity) launcherIdentity {
	if p.version != "" || p.sha256 != "" {
		id.version, id.sha256 = p.version, p.sha256
	}
	if p.changeState != "" {
		id.changeState, id.changeVersion = p.changeState, p.changeVersion
	}
	if p.placementState != "" {
		id.declaredVersion, id.placementState, id.placementError = p.declaredVersion, p.placementState, p.placementError
	}
	return id.settledPlacement()
}

// settledPlacement returns id with a placement failure for the declared
// version V replaced by "ok" without an error when the change state is
// committed for V and the reported running launcher is V: V runs, so a
// failure to place V is stale (a failure reported before the change
// committed, or kept from before a steward restart that reports no placement
// state). A committed V that no longer runs (a reinstall with an older
// launcher) keeps the failure.
func (id launcherIdentity) settledPlacement() launcherIdentity {
	if id.placementState == launcherPlacementFailed && id.declaredVersion != "" &&
		id.changeState == launcherChangeCommitted && id.changeVersion == id.declaredVersion &&
		id.version == id.declaredVersion {
		id.placementState, id.placementError = launcherPlacementOK, ""
	}
	return id
}

// SettledLauncherReport returns r, a steward's stored launcher report, as it
// is shown: a stale placement failure for a declared version that runs
// committed is "ok" without an error (settledPlacement). Every read of a
// stored record for display goes through it.
func SettledLauncherReport(r business.LauncherReport) business.LauncherReport {
	return launcherIdentityOf(r).settledPlacement().report()
}

// OverlayLauncherReport returns base with each group that over carries (identity,
// change status, placement status) replacing it as a whole. The result is as it is
// shown (SettledLauncherReport).
func OverlayLauncherReport(base, over business.LauncherReport) business.LauncherReport {
	return launcherIdentityOf(base).overlay(launcherIdentityOf(over)).report()
}

// validHeartbeatIdentity returns the valid parts of a heartbeat's launcher
// values: the identity pair when both are valid, the change pair when it is
// valid, the placement group when its state is valid. A part that is absent or
// invalid is left empty. Invalid parts are logged with sanitized values.
func (s *ControllerService) validHeartbeatIdentity(stewardID string, r business.LauncherReport) launcherIdentity {
	var parts launcherIdentity
	launcherVersion, launcherSHA256 := r.LauncherVersion, r.LauncherSHA256
	changeState, changeVersion := r.LauncherChangeState, r.LauncherChangeVersion
	v, h := validLauncherVersion(launcherVersion), validLauncherSHA256(launcherSHA256)
	if (launcherVersion != "" && v == "") || (launcherSHA256 != "" && h == "") {
		s.logger.Debug("Dropping heartbeat launcher identity with an invalid value",
			"steward_id", logging.SanitizeLogValue(stewardID))
	} else {
		parts.version, parts.sha256 = v, h
	}
	if state, cv, ok := validLauncherChange(changeState, changeVersion); ok {
		parts.changeState, parts.changeVersion = state, cv
	} else {
		s.logger.Debug("Dropping heartbeat launcher change with an invalid value",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"state", logging.SanitizeLogValue(changeState),
			"version", logging.SanitizeLogValue(changeVersion))
	}
	if state, declared, reason, ok := validLauncherPlacement(r.LauncherPlacementState, r.LauncherDeclaredVersion, r.LauncherPlacementError); ok {
		parts.placementState, parts.declaredVersion, parts.placementError = state, declared, reason
	} else {
		s.logger.Debug("Dropping heartbeat launcher placement with an unknown state",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"state", logging.SanitizeLogValue(r.LauncherPlacementState))
	}
	return parts
}

// Launcher placement states a steward reports (pkg/controlplane/types).
const (
	launcherPlacementNone   = types.LauncherPlacementNone
	launcherPlacementOK     = types.LauncherPlacementOK
	launcherPlacementFailed = types.LauncherPlacementFailed
)

// launcherChangeCommitted is the change state of a launcher change whose new
// launcher committed.
const launcherChangeCommitted = "committed"

// validLauncherPlacement validates a reported launcher placement group. An
// empty state means "not reported" (an older steward, or one that has not yet
// observed any config) and returns an empty group with ok true, so the stored
// group is kept. An unknown state is invalid. "none" carries no declared
// version and no error. With "ok" or "failed" the declared version is kept
// when it is empty or a semantic version within maxVersionLen and otherwise
// replaced by "" (the state is kept); the error is kept only with "failed",
// with control and other non-printable characters removed and cut to
// types.MaxLauncherPlacementErrorLen bytes.
func validLauncherPlacement(state, declared, reason string) (st, decl, errText string, ok bool) {
	switch state {
	case "":
		return "", "", "", true
	case launcherPlacementNone:
		return state, "", "", true
	case launcherPlacementOK, launcherPlacementFailed:
	default:
		return "", "", "", false
	}
	if declared != "" && (len(declared) > maxVersionLen || !cfgversion.IsSemantic(declared)) {
		declared = ""
	}
	if state != launcherPlacementFailed {
		return state, declared, "", true
	}
	return state, declared, printableLauncherError(reason), true
}

// printableLauncherError removes control characters, other non-printable
// characters and invalid UTF-8 from a steward-reported placement error and cuts
// it to types.MaxLauncherPlacementErrorLen bytes on a rune boundary.
func printableLauncherError(reason string) string {
	var b strings.Builder
	for _, r := range reason {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			continue
		}
		b.WriteRune(r)
	}
	return types.TruncateLauncherPlacementError(b.String())
}

// validLauncherChange validates a reported launcher change. An empty state with
// an empty version is valid and means "none reported"; a version without a
// state, an unknown state, or a version that is not a semantic version within
// maxVersionLen is invalid.
func validLauncherChange(state, changeVersion string) (string, string, bool) {
	if state == "" {
		return "", "", changeVersion == ""
	}
	if validLauncherChangeState(state) == "" {
		return "", "", false
	}
	if changeVersion != "" && (len(changeVersion) > maxVersionLen || !cfgversion.IsSemantic(changeVersion)) {
		return "", "", false
	}
	return state, changeVersion, true
}

// validLauncherChangeState returns s when it is a launcher change state a
// steward reports, otherwise "".
func validLauncherChangeState(s string) string {
	switch s {
	case "pending", launcherChangeCommitted, "rolled_back":
		return s
	}
	return ""
}

// persistLauncherIdentity writes the launcher identity to the durable record
// unless this node wrote the same pair and its rewrite time has not come, or a
// previous attempt failed and its backoff has not elapsed. It must be called
// without s.mu held.
func (s *ControllerService) persistLauncherIdentity(stewardID string, parts launcherIdentity) {
	if s.stewardStore == nil {
		return
	}
	now := time.Now()
	s.launcherIdentityMu.Lock()
	last, seen := s.launcherIdentities[stewardID]
	s.launcherIdentityMu.Unlock()
	if seen && now.Before(last.nextAt) && (last.failed || last.identity == last.identity.overlay(parts)) {
		return
	}
	id, err := s.writeLauncherIdentity(stewardID, parts)
	next := launcherIdentityState{
		identity: id,
		nextAt:   now.Add(launcherIdentityRewriteInterval + launcherIdentityRewriteJitter(stewardID)),
	}
	if err != nil {
		if !errors.Is(err, business.ErrStewardNotFound) {
			s.logger.Warn("Failed to persist steward launcher identity",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		next.failed = true
		next.nextAt = now.Add(launcherIdentityRetryBackoff)
	}
	s.launcherIdentityMu.Lock()
	if s.launcherIdentities == nil {
		s.launcherIdentities = make(map[string]launcherIdentityState)
	}
	s.launcherIdentities[stewardID] = next
	s.launcherIdentityMu.Unlock()
}

// writeLauncherIdentity writes the parts a heartbeat carried over the durable
// record's other values and returns the merged set. The durable record is read
// first, so a part the heartbeat did not carry is kept whatever this node's
// cache holds.
func (s *ControllerService) writeLauncherIdentity(stewardID string, parts launcherIdentity) (launcherIdentity, error) {
	ctx := context.Background()
	rec, err := s.stewardStore.GetSteward(ctx, stewardID)
	if err != nil {
		return parts, err
	}
	id := launcherIdentityOf(business.LauncherReportOf(rec)).overlay(parts)
	err = s.stewardStore.SetLauncherIdentity(ctx, stewardID, id.report())
	return id, err
}

// forgetLauncherIdentity drops this node's launcher identity write state for
// the steward, so the cache does not outlive the steward's connection or
// registration and the next heartbeat after a reconnect writes through.
func (s *ControllerService) forgetLauncherIdentity(stewardID string) {
	s.launcherIdentityMu.Lock()
	delete(s.launcherIdentities, stewardID)
	s.launcherIdentityMu.Unlock()
}

// validLauncherVersion returns v when it is a plausible launcher version
// (non-empty, at most maxVersionLen bytes, printable ASCII without spaces),
// otherwise "".
func validLauncherVersion(v string) string {
	if len(v) > maxVersionLen {
		return ""
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= ' ' || v[i] > '~' {
			return ""
		}
	}
	return v
}

// validLauncherSHA256 returns h in lowercase when it is a hex SHA-256 digest
// (64 hex digits), otherwise "".
func validLauncherSHA256(h string) string {
	if len(h) != hex.EncodedLen(sha256.Size) {
		return ""
	}
	if _, err := hex.DecodeString(h); err != nil {
		return ""
	}
	return strings.ToLower(h)
}

// persistHeartbeat writes last-seen and version to the shared steward store so
// every controller node reports the same values (Issue #4525). It writes at most
// once per heartbeatPersistInterval per steward unless the version changed. It
// must be called without s.mu held. Failures are logged and never propagate:
// the in-memory heartbeat has already succeeded. The update keys on the steward
// ID only and never touches the tenant. The store ends a durable lost with it, so a
// lost written late by a node the steward has left does not outlive the next write.
func (s *ControllerService) persistHeartbeat(stewardID, version string) {
	if s.stewardStore == nil {
		return
	}
	version, writeVersion, due := s.claimHeartbeatWrite(stewardID, version)
	if !due {
		return
	}
	if err := s.stewardStore.UpdateHeartbeat(context.Background(), stewardID, writeVersion); err != nil {
		if errors.Is(err, business.ErrStewardNotFound) {
			return
		}
		s.logger.Warn("Failed to persist steward heartbeat",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}
	s.noteHeartbeatWritten(stewardID, version)
}

// claimHeartbeatWrite reports whether a heartbeat of the steward that carried version is
// due to be written, and records the attempt when it is. It returns the version the record
// holds after the write, and the version to write: empty, which leaves the stored value
// untouched, unless it changed.
func (s *ControllerService) claimHeartbeatWrite(stewardID, version string) (recordVersion, writeVersion string, due bool) {
	now := time.Now()

	s.heartbeatPersistMu.Lock()
	defer s.heartbeatPersistMu.Unlock()
	last, seen := s.heartbeatPersist[stewardID]
	versionChanged := version != "" && version != last.version
	if seen && !versionChanged && now.Sub(last.at) < heartbeatPersistInterval {
		return "", "", false
	}
	if s.heartbeatPersist == nil {
		s.heartbeatPersist = make(map[string]heartbeatPersistState)
	}
	// Record the attempt time now (rate limit, no duplicate concurrent writes) but
	// keep the previously persisted version until the write succeeds, so a failed
	// version write is retried on the next heartbeat.
	s.heartbeatPersist[stewardID] = heartbeatPersistState{at: now, version: last.version}
	if !versionChanged {
		return last.version, "", true
	}
	return version, version, true
}

// noteHeartbeatWritten records that this node has just written a heartbeat of the steward
// to its durable record, which now holds version.
func (s *ControllerService) noteHeartbeatWritten(stewardID, version string) {
	written := time.Now()
	s.mu.Lock()
	if info, ok := s.stewards[stewardID]; ok {
		info.heartbeatWritten = written
	}
	s.mu.Unlock()

	s.heartbeatPersistMu.Lock()
	defer s.heartbeatPersistMu.Unlock()
	st := s.heartbeatPersist[stewardID]
	st.version = version
	s.heartbeatPersist[stewardID] = st
}

// EnsureSteward upserts a steward into the in-memory admin registry on an
// authenticated (re)connect (Issue #2008). It is the PRIMARY fix for the
// cert-reuse reconnect gap: the steward's normal reconnect reuses its existing
// certificate and returns WITHOUT calling HTTP /register, so RegisterSteward —
// the only other live-path writer — never runs. Wired to the gRPC OnConnect hook
// (server.go), it fires on every successful ControlChannel registration with the
// mTLS-authenticated CN, making a reconnecting steward visible to
// list/status/exec without waiting for a second controller restart.
//
// Behaviour:
//   - Absent: add a "active" entry. Tenant is resolved authoritatively from
//     durable storage; the supplied tenantID is used only as a fallback and is
//     never preferred over a storage-derived value. DNA is persisted (mirroring
//     RegisterSteward) so the entry survives a later controller restart.
//   - Present: refresh LastHeartbeat and promote registered or lost -> active. A status
//     that contact does not end is promoted too when the durable record no longer holds one.
//   - Both: the connect is written to the durable record as a heartbeat (recordConnect).
//
// Idempotent: repeated calls do not duplicate the entry.
//
// "Truly new" steward (no durable record AND no supplied tenant): no-op. A
// genuinely new steward reaches the controller through HTTP registration first,
// which mints its durable record; declining here avoids creating an entry with
// an unknown tenant that would corrupt cross-tenant exec scoping.
func (s *ControllerService) EnsureSteward(stewardID, tenantID, status string) {
	if stewardID == "" {
		return
	}
	now := time.Now()

	// Resolve the authoritative tenant from the durable device-tenant mapping
	// (Issue #3324). The storage-derived tenant always wins over the caller-supplied
	// value — the connect hook only knows the mTLS CN, never a tenant.
	durableTenant, haveDurable := s.lookupDurableTenant(stewardID)
	// Fetch DNA separately — it has its own storage source (Issue #3324). Runs
	// outside s.mu so storage I/O does not serialize the whole registry. A
	// stored DNA that cannot be read marks the entry dnaUnread.
	var durableDNA *common.DNA
	var dnaUnread bool
	if haveDurable {
		tenantID = durableTenant
		durableDNA, dnaUnread = s.lookupDurableDNA(stewardID)
	}

	// The entry is marked before the record is read: see refreshEnsuredLocked.
	seen := s.markEntryStatus(stewardID)
	durable := s.durableStatus(stewardID)
	status, tampered := connectStatus(status, durable, haveDurable)

	// A new entry comes with the steward's DNA write lock, held until this call returns: DNA
	// it stores is stored by then.
	held := heldDNAWriteLock()
	defer held.Unlock()
	s.mu.Lock()
	if existing, ok := s.stewards[stewardID]; ok {
		persist := refreshEnsuredLocked(existing, now, tampered, seen, durable)
		s.mu.Unlock()

		// Persist the status promotion and last-seen to the durable fleet store so
		// GET /api/v1/stewards shows "active" after a first connect (Issue #3403).
		if persist {
			s.transitionOnConnect(stewardID, business.StewardStatusActive,
				"EnsureSteward: failed to persist status promotion to fleet store")
		}
		s.recordConnect(stewardID, durable)
		return
	}

	if !haveDurable && tenantID == "" {
		// Truly new steward we have no authoritative tenant for: decline rather
		// than fabricate an entry with an unknown tenant. HTTP registration is
		// the correct first-contact path and will populate the registry.
		s.mu.Unlock()
		s.logger.Debug("EnsureSteward declined: no durable tenant for unknown steward",
			"steward_id", logging.SanitizeLogValue(stewardID))
		return
	}

	entry := newDurableEntry(stewardID, tenantID, status, durableDNA, dnaUnread, now)
	s.addFirstEntryLocked(entry, held)
	s.mu.Unlock()

	// Persist the tenant mapping so lookupDurableTenant resolves correctly
	// after a controller restart (Issue #3324). Mirrors RegisterSteward's
	// durable write; self-heals any device_tenant gap for backward-compat
	// devices that connected before their device_tenant row was written. The
	// stub DNA of an unread entry is not stored over the unreadable record.
	s.setDeviceTenant(context.Background(), stewardID, tenantID)
	if !dnaUnread {
		s.storeDNA(context.Background(), stewardID, tenantID, entry.DNA, status)
	}

	// Update the persistent fleet store status when this is a reconnect of a
	// known enrolled steward (Issue #3403). Only promote from non-terminal states
	// (registered, lost, active); terminal states (deregistered, revoked, archived,
	// dormant) must not be overwritten even if the approval checker failed to block
	// the connection — defence-in-depth. ErrStewardNotFound is benign.
	// A tampered record is not written: tampered is not in the from-list, and only
	// an operator restore ends it.
	if !tampered {
		s.transitionOnConnect(stewardID, business.StewardStatus(status),
			"EnsureSteward: failed to update fleet store status on reconnect")
	}
	s.recordConnect(stewardID, durable)

	s.logger.Info("Steward ensured in registry on authenticated connect",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"tenant_id", logging.SanitizeLogValue(tenantID),
		"status", logging.SanitizeLogValue(status))
}

// connectStatus returns the status an authenticated connect gives a registry entry:
// asserted ("active" when empty), except that a steward with a durable tenant whose
// record is tampered keeps that status across the reconnect.
func connectStatus(asserted string, durable business.StewardStatus, haveDurable bool) (status string, tampered bool) {
	if haveDurable && durable == business.StewardStatusTampered {
		return string(durable), true
	}
	if asserted == "" {
		return "active", false
	}
	return asserted, false
}

// activeOnContact reports whether a registry entry in status becomes active when
// its steward connects or heartbeats: a status not set yet, registered, or lost
// (an entry loaded at startup carries the durable lost). Every other status but active
// was set by an operator or a tamper alarm and stays (heldOnContact).
func activeOnContact(status string) bool {
	switch business.StewardStatus(status) {
	case "", business.StewardStatusRegistered, business.StewardStatusLost:
		return true
	default:
		return false
	}
}

// heldOnContact reports whether a steward in status keeps it when it connects or
// heartbeats: every status but active and those activeOnContact names. The node that sets
// or ends such a status writes the durable record first and then its own entry, so the
// entry of another node can still hold it after the record does not. Only a registration
// held as quarantined has no record: it gets one when it is claimed.
func heldOnContact(status string) bool {
	return status != string(business.StewardStatusActive) && !activeOnContact(status)
}

// setStatus sets the status of a registry entry and counts the write. The caller holds
// the registry's lock.
func (i *StewardInfo) setStatus(status string) {
	i.Status = status
	i.statusWrites++
}

// entryStatusMark identifies the last write of a registry entry's status. Two marks of a
// steward are equal only when its entry was neither replaced nor given a status between
// them, the same value included.
type entryStatusMark struct {
	entry  *StewardInfo
	writes uint64
}

// statusMark returns the entry's present mark. The caller holds the registry's lock.
func (i *StewardInfo) statusMark() entryStatusMark {
	return entryStatusMark{entry: i, writes: i.statusWrites}
}

// markEntryStatus returns the mark of the steward's entry on this node, the zero mark
// when there is no entry.
func (s *ControllerService) markEntryStatus(stewardID string) entryStatusMark {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if info, ok := s.stewards[stewardID]; ok {
		return info.statusMark()
	}
	return entryStatusMark{}
}

// refreshEnsuredLocked applies an authenticated connect to the steward's
// existing registry entry: last heartbeat and contact, the tampered status when the durable
// record is tampered, and registered or lost -> active promotion. An entry that holds a
// status contact does not end is promoted too when the record (status durable) holds none:
// another node ended it. That needs seen, the entry's mark from before the record was
// read, to be its mark still: a status set since is newer than durable. It reports
// whether the durable record must become active too: the entry was promoted, or only the
// record is lost (the steward went silent while this node ran) or registered (another node
// re-admitted it and this node's entry was active all the time). The caller holds s.mu.
func refreshEnsuredLocked(existing *StewardInfo, now time.Time, tampered bool, seen entryStatusMark, durable business.StewardStatus) (persist bool) {
	existing.LastHeartbeat = now
	existing.LastContact = now
	unchanged := existing.statusMark() == seen
	if tampered {
		existing.setStatus(string(business.StewardStatusTampered))
	}
	persist = durable == business.StewardStatusLost || durable == business.StewardStatusRegistered
	endedElsewhere := durable != "" && !heldOnContact(string(durable)) && unchanged
	if activeOnContact(existing.Status) || (endedElsewhere && heldOnContact(existing.Status)) {
		existing.setStatus("active")
		persist = true
	}
	return persist
}

// transitionOnConnect moves the durable fleet record to status `to`, only from
// a non-terminal status (registered, lost, active); the terminal check is atomic
// with the write (Issue #4851). A missing store is a no-op, ErrStewardNotFound is
// benign, and any other failure is logged with failureMsg.
func (s *ControllerService) transitionOnConnect(stewardID string, to business.StewardStatus, failureMsg string) {
	if s.stewardStore == nil {
		return
	}
	_, err := s.stewardStore.TransitionStewardStatus(context.Background(), stewardID, to,
		business.StewardStatusRegistered, business.StewardStatusLost, business.StewardStatusActive)
	if err != nil && err != business.ErrStewardNotFound {
		s.logger.Warn(failureMsg,
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// recordConnect writes an authenticated connect to the steward's durable record as a
// heartbeat, when the record's status durable is one that transitionOnConnect moves. A
// steward that reconnects in a running process sends its first heartbeat only at the next
// tick, and until then heartbeat.LostSweep would judge it by the time from before the
// outage. Of a tampered steward only the first connect is written, when the record holds no
// heartbeat, so that a restore knows that it connected: the restore check reads the time of
// the last heartbeat together with the reasons that heartbeat reported.
func (s *ControllerService) recordConnect(stewardID string, durable business.StewardStatus) {
	switch durable {
	case business.StewardStatusRegistered, business.StewardStatusLost, business.StewardStatusActive:
		s.persistHeartbeat(stewardID, "")
	case business.StewardStatusTampered:
		if s.holdsNoHeartbeat(stewardID) {
			s.persistHeartbeat(stewardID, "")
		}
	}
}

// holdsNoHeartbeat reports whether the steward's durable record can be read and holds no
// heartbeat time.
func (s *ControllerService) holdsNoHeartbeat(stewardID string) bool {
	rec, err := s.stewardStore.GetSteward(context.Background(), stewardID)
	return err == nil && rec != nil && rec.LastHeartbeatAt.IsZero()
}

// durableStatus returns the status in the steward's durable record. A missing
// store, a missing record or a read error all return "".
func (s *ControllerService) durableStatus(stewardID string) business.StewardStatus {
	if s.stewardStore == nil {
		return ""
	}
	rec, err := s.stewardStore.GetSteward(context.Background(), stewardID)
	if err != nil || rec == nil {
		return ""
	}
	return rec.Status
}

// SetRingConfig updates the deployment ring set. If the ring set has changed,
// an audit log entry is written with actor, before-state, and after-state.
// Ring-set mutation in this story happens only via controller config reload or restart.
func (s *ControllerService) SetRingConfig(rings controllerconfig.DeploymentRingConfig) {
	s.ringMu.Lock()
	prev := s.ringConfig
	s.ringConfig = rings
	s.ringMu.Unlock()
	s.logRingSetChange(prev, rings)
}

// GetRingConfig returns the current deployment ring configuration.
func (s *ControllerService) GetRingConfig() controllerconfig.DeploymentRingConfig {
	s.ringMu.RLock()
	defer s.ringMu.RUnlock()
	return s.ringConfig
}

// logRingSetChange emits a structured audit entry when the ring set changes.
// actor is always "controller" (ring changes come from config reload/restart).
func (s *ControllerService) logRingSetChange(prev, next controllerconfig.DeploymentRingConfig) {
	if ringConfigEqual(prev, next) {
		return
	}
	s.logger.Info("ring_set_changed",
		"actor", "controller",
		"before", ringConfigSummary(prev),
		"after", ringConfigSummary(next),
	)
}

// ringConfigSummary produces a compact human-readable representation for audit log entries.
func ringConfigSummary(rc controllerconfig.DeploymentRingConfig) string {
	parts := make([]string, len(rc.Rings))
	for i, r := range rc.Rings {
		if r.DesiredVersion != "" {
			parts[i] = r.Name + "=" + r.DesiredVersion
		} else {
			parts[i] = r.Name
		}
	}
	return fmt.Sprintf("[%s] fallback=%s", strings.Join(parts, ","), rc.FallbackRing)
}

// ringConfigEqual returns true when two ring configs are semantically identical
// (same ring order, names, versions, and fallback ring).
func ringConfigEqual(a, b controllerconfig.DeploymentRingConfig) bool {
	if a.FallbackRing != b.FallbackRing || len(a.Rings) != len(b.Rings) {
		return false
	}
	for i := range a.Rings {
		if a.Rings[i].Name != b.Rings[i].Name || a.Rings[i].DesiredVersion != b.Rings[i].DesiredVersion {
			return false
		}
	}
	return true
}

// lookupDurableTenant resolves a steward's authoritative tenant from the durable
// device-tenant mapping (Issue #3324). The tenant is written only at registration
// time by the controller, never accepted from steward input, preserving the
// cross-tenant exec scoping invariant (Issue #2008).
//
// Returns ok=false when there is no durable backend or no mapping for the steward;
// callers must treat that as "tenant unknown" and decline to fabricate a
// tenant-scoped registry entry.
func (s *ControllerService) lookupDurableTenant(stewardID string) (tenantID string, ok bool) {
	if s.dnaStorage == nil {
		return "", false
	}
	tid, found, err := s.dnaStorage.GetDeviceTenant(context.Background(), stewardID)
	if err != nil || !found {
		return "", false
	}
	return tid, true
}

// lookupDurableDNA retrieves the last-known DNA snapshot from the flat store.
// Used by AcceptRegistration, EnsureSteward and RecordHeartbeat to seed a new
// registry entry's DNA field; separate from lookupDurableTenant so DNA and
// tenant have independent sources (Issue #3324). unread is true when a stored
// record exists but cannot be read: the DNA is then nil and the entry it seeds
// must be marked dnaUnread, never treated as a steward without DNA.
func (s *ControllerService) lookupDurableDNA(stewardID string) (dna *common.DNA, unread bool) {
	record, readOK := s.readLatestDNA(context.Background(), stewardID)
	if record == nil {
		return nil, !readOK
	}
	return record.DNA, false
}

// persistDeviceTenant writes the durable (stewardID → tenantID) mapping that
// lookupDurableTenant treats as authoritative (Issue #3324). It is a no-op when
// no durable backend is configured or the tenant is unknown — there is nothing
// authoritative to record in either case, and writing an empty tenant would make
// the mapping claim a device belongs to no tenant.
func (s *ControllerService) persistDeviceTenant(ctx context.Context, stewardID, tenantID string) error {
	if s.dnaStorage == nil || tenantID == "" {
		return nil
	}
	return s.dnaStorage.SetDeviceTenant(ctx, stewardID, tenantID)
}

// setDeviceTenant durably persists the (stewardID → tenantID) mapping at
// registration time (Issue #3324). Errors are logged but not propagated —
// a failure here degrades restart-recovery; the registration itself succeeds.
func (s *ControllerService) setDeviceTenant(ctx context.Context, stewardID, tenantID string) {
	if err := s.persistDeviceTenant(ctx, stewardID, tenantID); err != nil {
		s.logger.Error("Failed to persist device tenant mapping",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// RegisterSteward records or updates a steward that registered via the HTTP path.
// It is idempotent: calling it twice with the same stewardID overwrites the entry.
//
// The steward is also persisted to durable DNA storage. Registration is the only
// live-path entry point into the registry, so without this write the registry is
// memory-only and a controller restart loses every steward (LoadFromStorage finds
// device_count: 0). Persisting here lets the next startup warm-load the steward
// before it reconnects, so GET /api/v1/stewards/{id} keeps returning it.
func (s *ControllerService) RegisterSteward(stewardID, tenantID, transportAddr, status string) error {
	return s.RegisterStewardWithAttributes(stewardID, tenantID, transportAddr, status, nil)
}

// RegisterStewardWithAttributes is like RegisterSteward but seeds an initial host:os
// fragment carrying hostname and os so the controller is not identity-blind before
// the first DNA sync (Issue #2640). The fragment uses authority "registration" to
// distinguish it from module- or osquery-sourced fragments; the first real DNA sync
// replaces it wholesale. Pass nil initialAttrs to get identical behaviour to
// RegisterSteward. DNA.Attributes (field 2) is retired; the identity hint is now
// seeded via DNA.Fragments (Issue #3331).
func (s *ControllerService) RegisterStewardWithAttributes(stewardID, tenantID, transportAddr, status string, initialAttrs map[string]string) error {
	dna := &common.DNA{Id: stewardID}
	if len(initialAttrs) > 0 {
		state := make(sdna.MapState, len(initialAttrs))
		for k, v := range initialAttrs {
			state[k] = v
		}
		frag, err := sdna.NewFragment("host:os", "registration", state)
		if err != nil {
			// Harmless if the identity hint is briefly absent — the first DNA sync
			// will supply the real host:os fragment.
			s.logger.Warn("RegisterStewardWithAttributes: could not build pre-sync host:os fragment",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"error", logging.SanitizeLogValue(err.Error()))
		} else {
			dna.Fragments = append(dna.Fragments, frag)
		}
	}

	var dnaUnread bool
	s.putEntry(stewardID, func() *StewardInfo {
		// A steward registering again may have a stored DNA record. When it cannot
		// be read, the entry is marked dnaUnread and the registration DNA is not
		// stored over the record (storage I/O runs outside s.mu).
		_, dnaUnread = s.lookupDurableDNA(stewardID)
		now := time.Now()
		return &StewardInfo{
			ID:            stewardID,
			TenantID:      tenantID,
			DNA:           dna,
			LastHeartbeat: now,
			LastContact:   now,
			Status:        status,
			Metrics:       make(map[string]string),
			dnaUnread:     dnaUnread,
		}
	}, func() {
		if !dnaUnread {
			s.storeDNA(context.Background(), stewardID, tenantID, dna, status)
		}
	})
	s.setDeviceTenant(context.Background(), stewardID, tenantID)
	return nil
}

// SetStewardDNA sets the in-memory DNA pointer for a registered steward,
// replacing whatever was there (including to nil). Returns false if the
// steward is not present in the registry.
func (s *ControllerService) SetStewardDNA(stewardID string, dna *common.DNA) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	steward, exists := s.stewards[stewardID]
	if !exists {
		return false
	}
	steward.DNA = dna
	return true
}

// UpdateStewardStatus updates the status of a registered steward in the
// in-memory registry only.
// Returns an error if the steward is not found.
func (s *ControllerService) UpdateStewardStatus(stewardID, status string) error {
	if status == string(business.StewardStatusDeregistered) {
		s.forgetLauncherIdentity(stewardID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	steward, exists := s.stewards[stewardID]
	if !exists {
		return fmt.Errorf("steward %s not found", stewardID)
	}
	steward.setStatus(status)
	return nil
}

// UpdateStewardStatusDurable updates the steward's status in both the
// in-memory registry and the durable DNA storage so a controller restart
// warm-loads the correct status (Issue #3403). The status is stored with the DNA
// of the latest stored record, not with the DNA of this node's registry entry,
// which can be older when the steward synced through another node: storing that
// would make the older DNA the latest record. The steward's DNA write lock is held
// from before the entry changes until the write has ended (lockDNAWrites), so a sync
// through this node comes wholly before or wholly after it, and a call waits for a
// running one. A peer node takes no part in that lock: DNA it stores between the read
// and the write is followed by a record with the DNA read before it, until the
// steward's next sync. It is a best-effort call: a missing in-memory entry is logged
// and the DNA write is skipped; a DNA read or write failure is logged but does not
// fail the caller.
func (s *ControllerService) UpdateStewardStatusDurable(stewardID, tenantID, status string) error {
	unlock, exists := s.lockDNAWrites(stewardID)
	defer unlock()
	var dna *common.DNA
	if exists {
		dna, exists = s.setEntryStatus(stewardID, status)
	}
	if !exists {
		s.logger.Warn("UpdateStewardStatusDurable: steward not in registry, skipping DNA update",
			"steward_id", logging.SanitizeLogValue(stewardID))
		return fmt.Errorf("steward %s not found in registry", stewardID)
	}

	record, readOK := s.readLatestDNA(context.Background(), stewardID)
	if !readOK {
		// Storing anything else would replace a record that may be readable later.
		s.logger.Warn("UpdateStewardStatusDurable: stored DNA cannot be read; DNA record not rewritten",
			"steward_id", logging.SanitizeLogValue(stewardID))
		return nil
	}
	if record != nil {
		dna = record.DNA
	}
	if dna == nil {
		// No DNA is known: the steward registered without initial attributes. The
		// placeholder carries only the steward ID and the status, which is enough for
		// warm-load; the steward's real DNA arrives on first sync.
		dna = &common.DNA{Id: stewardID}
	}
	s.storeDNA(context.Background(), stewardID, tenantID, dna, status)
	return nil
}

// setEntryStatus sets the status of the steward's registry entry and returns a copy of
// the entry's DNA. ok is false when the steward has no entry.
func (s *ControllerService) setEntryStatus(stewardID, status string) (dna *common.DNA, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	steward, ok := s.stewards[stewardID]
	if !ok {
		return nil, false
	}
	steward.setStatus(status)
	return cloneDNA(steward.DNA), true
}

// SetStewardHidden sets the operator-controlled visibility flag for the given steward
// in the in-memory registry. Returns an error if the steward is not found.
func (s *ControllerService) SetStewardHidden(stewardID string, hidden bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	steward, exists := s.stewards[stewardID]
	if !exists {
		return fmt.Errorf("steward %s not found", stewardID)
	}
	steward.Hidden = hidden
	return nil
}

// UpdateStewardTenant reassigns a steward to a different tenant in the live registry
// and persists the new mapping to the durable device_tenant store. Both writes are
// required: skipping the durable write causes tenant-reversion, because EnsureSteward
// and RecordHeartbeat let the durable tenant win unconditionally, so the next reconnect
// or controller restart would restore the pre-move tenant (Issue #3324).
//
// The durable write happens first and is independent of registry presence — a steward
// that is offline during the move is exactly the case that reverts. Callers that treat
// an absent registry entry as benign must match on ErrStewardNotInRegistry rather than
// on "error != nil"; any other error means the move was NOT persisted.
//
// The durable write uses a background context deliberately: an aborted request must not
// leave the mapping pointing at the old tenant after the move has been recorded elsewhere.
func (s *ControllerService) UpdateStewardTenant(stewardID, newTenantID string) error {
	if err := s.persistDeviceTenant(context.Background(), stewardID, newTenantID); err != nil {
		s.logger.Error("Failed to persist device tenant mapping on tenant move",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("failed to persist tenant mapping for steward %s: %w", stewardID, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	steward, exists := s.stewards[stewardID]
	if !exists {
		return fmt.Errorf("steward %s not found: %w", stewardID, ErrStewardNotInRegistry)
	}
	steward.TenantID = newTenantID
	steward.tenantMoves++
	return nil
}

// SetPostDNASyncHook registers a hook invoked at the end of a SyncDNA call,
// after the full DNA snapshot has been written to durable storage; a sync whose
// write failed does not invoke it. Without durable storage every accepted sync
// invokes it. The hook runs under the steward's DNA write lock (see SyncDNA), so it
// must not start a DNA write of the same steward.  Follows the
// same late-wiring pattern as heartbeat.Service.SetOnDNAHashMismatch — the hook
// receiver (heartbeat.Service) is constructed after ControllerService, so the
// hook cannot be supplied at construction time without creating an init cycle.
func (s *ControllerService) SetPostDNASyncHook(fn func(stewardID string, dna *common.DNA)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.postDNASyncHook = fn
}

// SetDNAStoreFailedHook registers a hook invoked at the end of a SyncDNA call in
// place of the post-sync hook when the durable write of the snapshot failed. dna is
// the snapshot that was not stored. It is never invoked without durable storage or
// for a refused snapshot. It runs under the same lock as the post-sync hook.
func (s *ControllerService) SetDNAStoreFailedHook(fn func(stewardID string, dna *common.DNA)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dnaStoreFailedHook = fn
}

// SetStewardStore wires the durable fleet registry store into the service
// (Issue #3403). The store is used by LoadFromStorage to warm-load enrolled
// stewards that have never connected, and by EnsureSteward to update the
// persistent lifecycle status on reconnect. Nil until wired.
//
// Callers must call this before any goroutines that read s.stewardStore are
// started; the field is not protected for concurrent access after the initial
// wiring (server.go calls it once at startup before serving begins).
func (s *ControllerService) SetStewardStore(store business.StewardStore) {
	s.stewardStore = store
}

// SetTenantAncestry wires the ParentID-ancestry lookup used to decide whether a
// steward's tenant is within a tenant-scoped caller's subtree.
func (s *ControllerService) SetTenantAncestry(fn TenantAncestryFunc) {
	s.tenantAncestry = fn
}

// SetTagStore wires the durable controller-side tag store into the service.
// Follows the same late-wiring idiom as SetPostDNASyncHook — the store is
// constructed during server startup and injected here so that the selector
// engine (S1b) and role adapter (S4) can reach it via TagStore().
func (s *ControllerService) SetTagStore(store *tagstore.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tagStore = store
}

// TagStore returns the controller-side tag store, or nil when not yet wired.
// Later stories (S1b selector merge, S4 role adapter) access tags via this accessor.
func (s *ControllerService) TagStore() *tagstore.Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tagStore
}

// stewardTagsKnown reports whether a role that selects by tag can be decided for info on
// this node. For a steward known only from its durable record it cannot when there is no
// tag store: the steward's tags may have been set through another node. A node of a
// cluster has the store that all nodes share.
func (s *ControllerService) stewardTagsKnown(info *StewardInfo) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !info.recordOnly || s.tagStore != nil
}

// liveStewardsSnapshot returns a copy-on-read snapshot of every entry of this
// node's registry. DNA is deep-cloned and Metrics is shallow-copied under the
// read lock, so callers can safely read the results concurrently with SyncDNA
// writes without holding a reference into the live registry. For an entry that
// withoutDNA (nil for none) selects, the copy has no DNA: the caller reads it
// from the store.
//
// This is a building block for ListFleetStewards, not a fleet source on its
// own: a steward that has no entry on this node is invisible here.
func (s *ControllerService) liveStewardsSnapshot(withoutDNA func(*StewardInfo) bool) map[string]*StewardInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := make(map[string]*StewardInfo, len(s.stewards))
	for id, info := range s.stewards {
		copied := *info
		if withoutDNA != nil && withoutDNA(info) {
			copied.DNA = nil
		} else {
			copied.DNA = cloneDNA(info.DNA)
		}
		copied.Metrics = copyMetrics(info.Metrics)
		snap[id] = &copied
	}
	return snap
}

// findStewardByDNAId finds an existing steward by DNA ID and returns a
// copy-on-read. The caller (verifySyncStatus) reads DNA fields — e.g.
// SyncFingerprint, AttributeCount — after the lock is released, so returning
// the live pointer would race with a concurrent SyncDNA write.
func (s *ControllerService) findStewardByDNAId(dnaId string) *StewardInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, steward := range s.stewards {
		if steward.DNA != nil && steward.DNA.Id == dnaId {
			copied := *steward
			copied.DNA = cloneDNA(steward.DNA)
			copied.Metrics = copyMetrics(steward.Metrics)
			return &copied
		}
	}
	return nil
}

// verifySyncStatus compares client and server sync state
func (s *ControllerService) verifySyncStatus(existingSteward *StewardInfo, req *controller.RegisterRequest) (*common.SyncStatus, bool, bool) {
	requiresDNAResync := false
	requiresConfigResync := false

	// Compare sync fingerprints
	serverFingerprint := existingSteward.DNA.SyncFingerprint
	clientFingerprint := req.ExpectedSyncFingerprint

	syncStatus := &common.SyncStatus{
		LastSyncTime:    existingSteward.DNA.LastSyncTime,
		SyncFingerprint: serverFingerprint,
		IsInSync:        serverFingerprint == clientFingerprint,
	}

	if !syncStatus.IsInSync {
		// Determine what needs resyncing
		if existingSteward.DNA.AttributeCount != req.InitialDna.AttributeCount {
			requiresDNAResync = true
			syncStatus.Reason = "DNA attribute count mismatch"
		} else if existingSteward.DNA.ConfigHash != req.InitialDna.ConfigHash {
			requiresConfigResync = true
			syncStatus.Reason = "Configuration hash mismatch"
		} else {
			// General sync mismatch
			requiresDNAResync = true
			requiresConfigResync = true
			syncStatus.Reason = "Sync fingerprint mismatch"
		}
	} else {
		syncStatus.Reason = "In sync"
	}

	s.logger.Info("Sync verification completed",
		"steward_id", existingSteward.ID,
		"in_sync", syncStatus.IsInSync,
		"reason", syncStatus.Reason,
		"server_fingerprint", serverFingerprint,
		"client_fingerprint", clientFingerprint)

	return syncStatus, requiresDNAResync, requiresConfigResync
}

// clusterTenantInScope reports whether resourceTenant falls within the subtree
// rooted at callerTenant, resolved through the injected ancestry lookup. An empty
// callerTenant means no restriction — callers pass "" only for a context
// ctxkeys.TenantRestriction reports unrestricted. A nil or failing lookup denies
// every tenant other than callerTenant itself.
func clusterTenantInScope(ctx context.Context, ancestry TenantAncestryFunc, logger logging.Logger, callerTenant, resourceTenant string) bool {
	if callerTenant == "" {
		return true
	}
	return tenantSubtreeContains(ctx, ancestry, logger, callerTenant, resourceTenant)
}

// ListFleetStewards returns the cluster-safe-by-construction fleet source
// (ADR-031 Decision 3, Issue #3764): every steward known to the durable
// backend — identity, status, DNA-fragment attributes, and controller tags —
// merged with this node's live control-plane registry.
//
// It replaces the former GetAllStewardsCluster/GetAllStewards split. Under
// that split, GetAllStewards was dispatch-safe but node-local-only, and
// GetAllStewardsCluster was fleet-wide but NOT dispatch-safe (sending to a
// peer-node steward from its list failed with "steward not connected").
// Callers no longer have to choose: dispatching to any steward in this list
// is safe regardless of which controller node currently holds its
// connection, because SendCommand/FanOutCommand — via
// pkg/controlplane/internaldelivery.ClusterAwareSender, wired into the
// dispatcher and command publisher in cluster mode — resolve node locality
// themselves through the shared routing table before falling back to the
// durable outbox (Issue #3757).
//
// Asks durable storage on every call, the same pattern
// POST /api/v1/fleet/resolve and `steward list` already use, rather than the
// retired StartClusterRefresh/refreshClusterInventory in-memory cache (which
// had a populate-lag window before its first tick and could serve minutes-old
// data between ticks).
//
// Entry rule: a steward with an entry on this node keeps what the entry says,
// except its status where FleetStatus says the durable record knows better, its
// tenant where one is recorded (fleetSources.recordedTenant: a move made through a
// peer node changes the durable stores, not this node's entry), and its DNA.
//
// DNA: the entry's DNA is used for a steward that has a control connection to this
// node and whose entry is not marked dnaUnread. For any other steward it is the DNA
// stored last, read in batches (eachStoredRecord): the entry can hold the DNA of an
// earlier time (see currentDNA). DNA read by an earlier list is used again only while
// the store names the same latest record (keptDNARecords). When none is stored, or the
// latest record holds no fact, the entry's DNA stays. Without DNA storage every entry keeps its DNA. The registry is not changed.
//
// Degradation: a list-level failure (ListDeviceTenants, ListAllDeviceIDs,
// ListStewards) degrades the entire class of devices that source would
// supply; devices known from other sources are still included. A steward whose
// stored DNA is needed and cannot be read has an empty DNA stub and DNAUnread
// true, never the older DNA of its entry. When ListAllDeviceIDs fails, no stored
// DNA is read and every steward that needs it is marked so.
//
// Tenant scoping: a context carrying a TenantID key limits the result to
// stewards within that tenant's subtree. An unscoped (admin) context returns
// the full fleet.
func (s *ControllerService) ListFleetStewards(ctx context.Context) []*StewardInfo {
	// Every read fault is logged in the list; it is built from what could be read
	// (see Degradation above).
	stewards, _ := s.listFleetStewards(ctx)
	return stewards
}

// ListFleetStewardsWithRecordedTenant is ListFleetStewards for a caller that decides
// on the tenant of each steward before it sends to it (ADR-025). When the steward
// records could not be read it returns an error and no list: the tenant this node
// remembers may be one the steward has left. A steward with no record keeps its
// remembered tenant: a move needs a record.
func (s *ControllerService) ListFleetStewardsWithRecordedTenant(ctx context.Context) ([]*StewardInfo, error) {
	stewards, recordsUnread := s.listFleetStewards(ctx)
	if recordsUnread {
		return nil, fmt.Errorf("steward records: %w", errFleetSourcesUnreadable)
	}
	return stewards, nil
}

// errFleetSourcesUnreadable is returned when a durable source that an answer needs
// (the steward records, or the recorded tenant or stored DNA of a steward) could not
// be read.
var errFleetSourcesUnreadable = errors.New("durable fleet sources could not be read")

// rereadUnreadDNA reads the stored DNA of stewardID, whose StewardInfo is marked
// dnaUnread. For a steward with no registry entry (recordedSteward) it returns
// what is stored, nil when there is none. For one with an entry it is a second
// read: when it succeeds the entry takes the stored DNA (when a record exists),
// the mark is cleared and the entry's DNA is returned; the record may have
// become readable again, or the steward synced its DNA through another
// controller node. When it fails the mark stays and the fault is
// returned. A DNA sync that cleared the mark meanwhile wins.
func (s *ControllerService) rereadUnreadDNA(ctx context.Context, stewardID string) (*common.DNA, error) {
	record, readOK := s.readLatestDNA(ctx, stewardID)
	if !readOK {
		return nil, fmt.Errorf("stored DNA of the steward cannot be read: %w", errFleetSourcesUnreadable)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.stewards[stewardID]
	if !ok {
		if record == nil {
			return nil, nil
		}
		return record.DNA, nil
	}
	if entry.dnaUnread {
		if record != nil {
			entry.DNA = record.DNA
		}
		entry.dnaUnread = false
	}
	return cloneDNA(entry.DNA), nil
}

// listFleetStewards builds the ListFleetStewards result. recordsUnread is true when the
// steward records could not be read.
func (s *ControllerService) listFleetStewards(ctx context.Context) (stewards []*StewardInfo, recordsUnread bool) {
	// The caller's reach comes from ctxkeys.TenantRestriction: a root-scoped or
	// system-internal context sees the whole fleet, a tenant caller its tenant,
	// and a context with no usable scope nothing (Issue #4665).
	callerTenant, unrestricted, ok := ctxkeys.TenantRestriction(ctx)
	if !ok {
		return nil, false
	}
	if unrestricted {
		callerTenant = ""
	}

	// Taken before the registry snapshot, so that no lock is held for each steward.
	connected := s.connectedStewards()
	needsStored := func(e *StewardInfo) bool {
		return s.dnaStorage != nil && (e.dnaUnread || !connected[e.ID])
	}
	liveSnap := s.liveStewardsSnapshot(needsStored)
	src := s.loadFleetSources(ctx)
	allDevices := src.deviceUnion(liveSnap)
	src.tags, src.tagsUnread = s.fleetTags(ctx, allDevices)

	list := fleetList{service: s, src: src, callerTenant: callerTenant,
		waiting: make(map[string]*StewardInfo), result: make([]*StewardInfo, 0, len(allDevices))}
	for deviceID := range allDevices {
		if live := liveSnap[deviceID]; live != nil {
			list.addLive(ctx, live, needsStored(live))
		} else {
			list.addDurable(ctx, deviceID)
		}
	}
	list.addStored(ctx)
	s.warnUnreadDNA(list.result)
	return list.result, src.recordsUnread
}

// liveFleetEntry builds the fleet entry of a steward from live, its entry on this
// node, with the tenant, status and heartbeat the durable sources know better and the
// controller tags. It returns nil when the tenant is outside the caller's scope.
func (s *ControllerService) liveFleetEntry(ctx context.Context, src fleetSources, live *StewardInfo, callerTenant string) *StewardInfo {
	entry := *live
	entry.TenantID = src.recordedTenant(live.ID, live.TenantID)
	if !clusterTenantInScope(ctx, s.tenantAncestry, s.logger, callerTenant, entry.TenantID) {
		return nil
	}
	rec := src.stewardByID[live.ID]
	src.setTags(&entry)
	entry.Status = FleetStatus(live.Status, live.LastContact, rec)
	entry.UseRecordedHeartbeat(rec)
	return &entry
}

// durableFleetEntry builds the fleet entry of deviceID, which has no entry on this
// node, from the durable sources; record and readOK are what a storedRecordVisitor takes.
// It returns nil for a device whose tenant cannot be resolved or is outside the caller's
// scope.
func (s *ControllerService) durableFleetEntry(ctx context.Context, src fleetSources, deviceID, callerTenant string, record *fleetStorage.DNARecord, readOK bool) *StewardInfo {
	var stored fleetStorage.DNARecord
	if record != nil {
		stored = *record
	}

	// Merge StewardStore data: its lifecycle status is authoritative for enrolled
	// stewards (Issue #3403). The durable record carries the version
	// persistHeartbeat and the launcher identity RecordLauncherIdentity wrote; a
	// steward attached to a peer node has no live entry on this node.
	facts := mergeStewardRecord(registryFacts{tenantID: src.recordedTenant(deviceID, ""), status: stored.Status, storedAt: stored.StoredAt}, src.stewardByID[deviceID])

	// Last resort: the tenant recorded on the DNA history record. This covers
	// devices that predate the device_tenant migration and have no fleet
	// registry record — but only when the device_tenant mapping was readable
	// and simply had no entry for this device. dna_history is never rewritten
	// on a tenant move, so treating it as a tenant source while the
	// authoritative mapping is unavailable would publish every moved steward
	// under the tenant it left (Issue #3494 security review).
	facts.tenantID = fleetTenantFallback(facts.tenantID, stored.TenantID, src.tenantMapReadable)

	if facts.tenantID == "" {
		s.logger.Warn("ListFleetStewards: skipping device with unresolvable tenant",
			"device_id", logging.SanitizeLogValue(deviceID))
		return nil
	}
	if !clusterTenantInScope(ctx, s.tenantAncestry, s.logger, callerTenant, facts.tenantID) {
		return nil
	}

	entry := facts.stewardInfo(deviceID, stored.DNA)
	entry.dnaUnread = !readOK
	entry.UseRecordedHeartbeat(src.stewardByID[deviceID])
	src.setTags(entry)
	return entry
}

// fleetSources are the durable sources ListFleetStewards unions: the
// device_tenant mapping (tenantMapReadable reports whether it was read), the
// DNA history device IDs and the steward store records by ID, with whether the
// device IDs and the steward records could not be read.
type fleetSources struct {
	tenantMap         map[string]string
	tenantMapReadable bool
	deviceIDs         []string
	stewardByID       map[string]*business.StewardRecord
	historyUnread     bool
	recordsUnread     bool
	// tags are the controller-side tag entries of the listed devices (fleetTags).
	tags map[string]tagstore.Tagged
	// tagsUnread says that the tags of no device could be read.
	tagsUnread bool
}

// recordedTenant returns the tenant of deviceID by the shared rule (stewardTenant).
// entryTenant is the tenant of its entry on this node, "" when there is none. A mapping
// that could not be read, which loadFleetSources logged, holds no tenant here.
func (src fleetSources) recordedTenant(deviceID, entryTenant string) string {
	tenantID, _ := stewardTenant(src.stewardByID[deviceID], func() (string, error) {
		return src.tenantMap[deviceID], nil // never fails
	}, entryTenant)
	return tenantID
}

// deviceUnion returns the union of all known device IDs across every source
// and every live steward; a live steward belongs in the fleet even when no
// durable record exists yet (e.g. newly registered).
func (src fleetSources) deviceUnion(liveSnap map[string]*StewardInfo) map[string]struct{} {
	allDevices := make(map[string]struct{})
	for id := range src.tenantMap {
		allDevices[id] = struct{}{}
	}
	for _, id := range src.deviceIDs {
		allDevices[id] = struct{}{}
	}
	for id := range src.stewardByID {
		allDevices[id] = struct{}{}
	}
	for id := range liveSnap {
		allDevices[id] = struct{}{}
	}
	return allDevices
}

// loadFleetSources reads the durable sources ListFleetStewards unions. A
// source that fails to read is logged and contributes nothing.
func (s *ControllerService) loadFleetSources(ctx context.Context) fleetSources {
	var src fleetSources
	if s.dnaStorage != nil {
		tm, tenantErr := s.dnaStorage.ListDeviceTenants(ctx)
		if tenantErr != nil {
			s.logger.Warn("ListFleetStewards: failed to list device tenants; durable tenant resolution limited to the fleet registry",
				"error", logging.SanitizeLogValue(tenantErr.Error()))
		} else {
			src.tenantMap = tm
			src.tenantMapReadable = true
		}

		ids, idsErr := s.dnaStorage.ListAllDeviceIDs(ctx)
		if idsErr != nil {
			s.logger.Warn("ListFleetStewards: failed to list device IDs",
				"error", logging.SanitizeLogValue(idsErr.Error()))
			src.historyUnread = true
		} else {
			src.deviceIDs = ids
		}
	}

	// Load all stewards from the durable fleet registry.
	if s.stewardStore != nil {
		recs, listErr := s.stewardStore.ListStewards(ctx)
		if listErr != nil {
			s.logger.Warn("ListFleetStewards: failed to list stewards from durable store",
				"error", logging.SanitizeLogValue(listErr.Error()))
			src.recordsUnread = true
		}
		src.stewardByID = make(map[string]*business.StewardRecord, len(recs))
		for _, rec := range recs {
			src.stewardByID[rec.ID] = rec
		}
	}
	return src
}

// fleetTags reads the controller-side tags of devices in one call. unread is true when the
// tag store could not be read; that is not a fleet fault. Without a tag store no device has
// tags.
func (s *ControllerService) fleetTags(ctx context.Context, devices map[string]struct{}) (tags map[string]tagstore.Tagged, unread bool) {
	if s.TagStore() == nil {
		return nil, false
	}
	tags, err := s.StoredTagsOf(ctx, slices.Collect(maps.Keys(devices)))
	if err != nil {
		s.logger.Warn("ListFleetStewards: failed to read steward tags",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, true
	}
	return tags, false
}

// setTags gives entry, a copy that the list returns, the controller-side tags of its steward,
// or marks them unread.
func (src fleetSources) setTags(entry *StewardInfo) {
	tagged := src.tags[entry.ID]
	entry.Tags = slices.Clone(tagged.Tags)
	entry.tagsUnread = src.tagsUnread || tagged.TagsUnknown()
}

// registryFacts are the facts a registry entry built from storage takes from
// DNA storage and the durable steward record.
type registryFacts struct {
	tenantID string
	status   string
	storedAt time.Time
	version  string
	launcher launcherIdentity
}

// stewardInfo builds the registry entry for a device from the merged facts and
// its stored DNA (an empty DNA carrying the device ID when there is none).
func (f registryFacts) stewardInfo(deviceID string, dna *common.DNA) *StewardInfo {
	if dna == nil {
		dna = &common.DNA{Id: deviceID}
	}
	info := &StewardInfo{
		ID:            deviceID,
		TenantID:      f.tenantID,
		Version:       f.version,
		DNA:           dna,
		LastHeartbeat: f.storedAt,
		Status:        f.status,
		Metrics:       make(map[string]string),
	}
	setInfoLauncherIdentity(info, f.launcher.settledPlacement())
	return info
}

// fleetTenantFallback returns the tenant recorded on the DNA history record
// when none was resolved, but only when the device_tenant mapping was readable.
func fleetTenantFallback(tenantID, dnaRecordTenant string, mappingReadable bool) string {
	if tenantID == "" && mappingReadable {
		return dnaRecordTenant
	}
	return tenantID
}

// FleetStatus returns the lifecycle status of a steward that has an entry on this
// node with status local, last contacted on this node at lastContact
// (StewardInfo.LastContact), and the durable record rec (nil when there is none). The
// record may have been written after this node's entry was last refreshed, so it decides
// when it holds a status that contact does not end (tampered, or one an operator set),
// when the entry holds one that the record does not, because another node ended it (a
// re-admission, a tamper restore, the claim of an approved registration), when the entry
// is lost, which a connect to a peer node ends in the record only, and
// when the entry is registered or active but the steward went silent, which is written
// to the record only, by the node that served it or by heartbeat.LostSweep
// (recordedLostSince). It also decides when the entry is registered and the record is
// active: the steward registered here and connected to a peer node. And it decides when
// the entry is active but another node set the record to registered, a re-admission that
// no connect has followed yet (recordedRegisteredSince).
func FleetStatus(local string, lastContact time.Time, rec *business.StewardRecord) string {
	if rec == nil || rec.Status == "" || !recordDecides(local, lastContact, rec) {
		return local
	}
	return string(rec.Status)
}

// recordDecides is the rule of FleetStatus for a steward that has a record with a status.
func recordDecides(local string, lastContact time.Time, rec *business.StewardRecord) bool {
	if heldOnContact(local) || heldOnContact(string(rec.Status)) {
		return true
	}
	switch business.StewardStatus(local) {
	case business.StewardStatusLost:
		return true
	case business.StewardStatusRegistered:
		return rec.Status == business.StewardStatusActive || recordedLostSince(lastContact, rec)
	case business.StewardStatusActive:
		return recordedLostSince(lastContact, rec) || recordedRegisteredSince(lastContact, rec)
	}
	return false
}

// recordedLostSince reports whether rec is lost and this node, whose last contact with
// the steward was at lastContact, has nothing that contradicts it. A lost record's
// LastSeen is the time it became lost; a record without one decides nothing. It holds
// when there was no contact here since that time. A lost that another node wrote before
// the last contact here is outlived by a steward that keeps heartbeating, but only for
// stewardOfflineAfter: that contact may not have reached the record
// (heartbeatPersistInterval), and a record that is already lost is not written again
// when the steward then goes silent.
func recordedLostSince(lastContact time.Time, rec *business.StewardRecord) bool {
	if rec.Status != business.StewardStatusLost || rec.LastSeen.IsZero() {
		return false
	}
	return !rec.LastSeen.Before(lastContact) || time.Since(lastContact) > stewardOfflineAfter
}

// recordedRegisteredSince reports whether rec is registered and this node, whose last
// contact with the steward was at lastContact, has nothing that contradicts it. That is so
// when the status was set after that contact, and when the last contact is older than
// stewardOfflineAfter. A heartbeat sets LastSeen too and leaves the record registered, but
// then LastSeen is LastHeartbeatAt: the last write was no change of status.
func recordedRegisteredSince(lastContact time.Time, rec *business.StewardRecord) bool {
	if rec.Status != business.StewardStatusRegistered || rec.LastSeen.IsZero() {
		return false
	}
	set := rec.LastSeen.After(lastContact) && rec.LastSeen.After(rec.LastHeartbeatAt)
	return set || time.Since(lastContact) > stewardOfflineAfter
}

// UseRecordedHeartbeat gives i, a copy of a registry entry or an entry built from
// storage, the last heartbeat in the durable record rec (nil when there is none) when
// this node did not receive it since it started: this node has had no contact with the steward for
// stewardOfflineAfter, and the record has a heartbeat later than that contact and than
// this node's own last write to it. A node that serves the steward, or served it last,
// keeps the time it received, until it restarts: an entry loaded from storage has no time of
// its own to keep. The record's LastSeen is not used, because a change of
// status sets it too. A record with no heartbeat leaves i unchanged.
func (i *StewardInfo) UseRecordedHeartbeat(rec *business.StewardRecord) {
	if rec == nil || time.Since(i.LastContact) <= stewardOfflineAfter ||
		!rec.LastHeartbeatAt.After(i.LastContact) || !rec.LastHeartbeatAt.After(i.heartbeatWritten) {
		return
	}
	i.LastHeartbeat = rec.LastHeartbeatAt
	i.heartbeatRecorded = true
}

// Live reports whether the steward i, an entry of the fleet list, counts as online: it is
// not lost and its last heartbeat is no older than stewardOfflineAfter. A heartbeat taken
// from the durable record can be heartbeatPersistInterval behind the last one received,
// because a node skips the write of a heartbeat that soon after the last write, so it may
// be that much older.
func (i *StewardInfo) Live() bool {
	if i.Status == string(business.StewardStatusLost) {
		return false
	}
	limit := stewardOfflineAfter
	if i.heartbeatRecorded {
		limit += heartbeatPersistInterval
	}
	return time.Since(i.LastHeartbeat) <= limit
}

// mergeStewardRecord applies a durable steward record to facts gathered from
// DNA storage: the record's tenant and registration time fill gaps only, its
// lifecycle status replaces a DNA-derived one when set, and the version and
// launcher identity are the record's. A nil record leaves f unchanged.
func mergeStewardRecord(f registryFacts, sr *business.StewardRecord) registryFacts {
	if sr == nil {
		return f
	}
	if f.tenantID == "" {
		f.tenantID = sr.TenantID
	}
	if sr.Status != "" {
		f.status = string(sr.Status)
	}
	if f.storedAt.IsZero() {
		f.storedAt = sr.RegisteredAt
	}
	f.version = sr.Version
	f.launcher = launcherIdentityOf(business.LauncherReportOf(sr))
	return f
}

// FleetVersionAttr is the fleet-index attribute that carries a steward's
// running version.
const FleetVersionAttr = "steward.version"

// Fleet-index attributes that carry the identity of the launcher supervising a
// steward (the steward's features/steward/client.DNAAttrLauncherVersion and
// DNAAttrLauncherSHA256).
const (
	FleetLauncherVersionAttr = "steward.launcher.version"
	FleetLauncherSHA256Attr  = "steward.launcher.sha256"
	// The state and target version of the most recent launcher change.
	FleetLauncherChangeStateAttr   = "steward.launcher.change_state"
	FleetLauncherChangeVersionAttr = "steward.launcher.change_version"
	// The launcher version declared to the steward and whether placing it
	// failed ("none", "ok" or "failed"), with the reason for "failed".
	FleetLauncherDeclaredVersionAttr = "steward.launcher.declared_version"
	FleetLauncherPlacementStateAttr  = "steward.launcher.placement_state"
	FleetLauncherPlacementErrorAttr  = "steward.launcher.placement_error"
)

// FleetDNAAttributes builds the attribute map the fleet index serves for a
// steward: the flattened DNA fragments with "platform" and "arch" derived from
// the reported "os" and "cpu_arch" (sdna.WithPlatformArch), ctrlTags merged into "tags",
// "steward.version" set from info.Version when it is non-empty and no fragment
// already supplied the key, and the steward.launcher.* attributes set by
// SetLauncherAttributes from the info.Launcher* fields. The steward adds the
// version and launcher identity keys to its local DNA attribute map, which
// feeds its DNA hash and observe-sweep baseline, but no DNA fragment it
// publishes carries them; the controller stores only fragments. The heartbeat
// (or the durable record it was persisted to) is therefore their source. The
// returned map is fresh on every call (nil only when there is nothing to
// report).
func FleetDNAAttributes(info *StewardInfo, ctrlTags []string) map[string]string {
	if info == nil {
		return nil
	}
	var attrs map[string]string
	if info.DNA != nil {
		attrs = sdna.WithPlatformArch(FlattenDNAFragments(info.DNA.Fragments))
	}
	if len(ctrlTags) > 0 {
		attrs = MergeControllerTags(attrs, ctrlTags)
	}
	attrs = setAttrUnlessPresent(attrs, FleetVersionAttr, info.Version)
	return SetLauncherAttributes(attrs, infoLauncherIdentity(info).report())
}

// FleetLauncherAttrPrefix starts every fleet attribute that carries the
// launcher identity, change status or placement status of a steward.
const FleetLauncherAttrPrefix = "steward.launcher."

// SetLauncherAttributes makes the controller's validated launcher values
// authoritative for every steward.launcher.* attribute: it removes every key
// with FleetLauncherAttrPrefix from attrs, whatever its source (a DNA
// fragment is published by the steward and never passes the heartbeat
// validation: the placement state set, the printable filter or the length
// cap), and then sets "steward.launcher.version", "steward.launcher.sha256",
// "steward.launcher.change_state", "steward.launcher.change_version",
// "steward.launcher.declared_version", "steward.launcher.placement_state" and
// "steward.launcher.placement_error" from r, each when it is non-empty. r is
// what RecordLauncherIdentity validated and stored (the registry entry or the
// durable record). attrs is changed in place and returned, allocated only when
// a value is set.
func SetLauncherAttributes(attrs map[string]string, r business.LauncherReport) map[string]string {
	for k := range attrs {
		if strings.HasPrefix(k, FleetLauncherAttrPrefix) {
			delete(attrs, k)
		}
	}
	for _, kv := range [...][2]string{
		{FleetLauncherVersionAttr, r.LauncherVersion},
		{FleetLauncherSHA256Attr, r.LauncherSHA256},
		{FleetLauncherChangeStateAttr, r.LauncherChangeState},
		{FleetLauncherChangeVersionAttr, r.LauncherChangeVersion},
		{FleetLauncherDeclaredVersionAttr, r.LauncherDeclaredVersion},
		{FleetLauncherPlacementStateAttr, r.LauncherPlacementState},
		{FleetLauncherPlacementErrorAttr, r.LauncherPlacementError},
	} {
		if kv[1] == "" {
			continue
		}
		if attrs == nil {
			attrs = make(map[string]string, 8)
		}
		attrs[kv[0]] = kv[1]
	}
	return attrs
}

// LauncherReportOfInfo returns the validated launcher values on a registry
// entry.
func LauncherReportOfInfo(info *StewardInfo) business.LauncherReport {
	return infoLauncherIdentity(info).report()
}

// setAttrUnlessPresent sets attrs[key] to value when value is non-empty and
// the key is absent, allocating attrs if needed, and returns attrs.
func setAttrUnlessPresent(attrs map[string]string, key, value string) map[string]string {
	if value == "" {
		return attrs
	}
	if _, ok := attrs[key]; ok {
		return attrs
	}
	if attrs == nil {
		attrs = make(map[string]string, 8)
	}
	attrs[key] = value
	return attrs
}

// --- Steward capability record (Issue #6310) ---

// defaultCapabilityPollInterval is how often a node that does not own a
// steward's connection re-reads the durable record while it waits for a pending
// connection to settle.
const defaultCapabilityPollInterval = 100 * time.Millisecond

// SetCapabilityPollInterval sets how often a non-owning node re-reads a pending
// durable record while waiting. A non-positive value restores the default.
func (s *ControllerService) SetCapabilityPollInterval(d time.Duration) {
	s.capMu.Lock()
	s.capPollInterval = d
	s.capMu.Unlock()
}

func (s *ControllerService) capabilityPollInterval() time.Duration {
	s.capMu.Lock()
	defer s.capMu.Unlock()
	if s.capPollInterval > 0 {
		return s.capPollInterval
	}
	return defaultCapabilityPollInterval
}

// ResetCapabilities starts a new connection's capability record: the connection
// becomes this node's live connection for the steward, and the durable record is
// replaced by a pending one keyed to the connection. The control plane calls it
// synchronously in the registration path, before the connection's receive loop
// starts. An error means the durable record still belongs to an earlier
// connection; CapabilityProfile and WaitCapabilities never read it for this one.
func (s *ControllerService) ResetCapabilities(ctx context.Context, conn *registry.StewardConnection) error {
	s.capMu.Lock()
	if s.capConns == nil {
		s.capConns = make(map[string]*registry.StewardConnection)
	}
	s.capConns[conn.StewardID] = conn
	s.capMu.Unlock()

	if s.stewardStore == nil {
		return nil
	}
	return s.stewardStore.ResetCapabilities(ctx, conn.StewardID, conn.ConnectionID)
}

// DeclareCapabilities writes the connection's declared or floor profile to the
// durable record as a compare-and-set on the connection ID. applied=false means
// a newer connection reset the record. It blocks on the store, so the control
// plane calls it off the receive loop; the connection's in-memory state, which
// this node's resolver reads, is updated inline by the control plane.
func (s *ControllerService) DeclareCapabilities(ctx context.Context, conn *registry.StewardConnection, profile types.CapabilityProfile) (bool, error) {
	if s.stewardStore == nil {
		return false, nil
	}
	return s.stewardStore.DeclareCapabilities(ctx, conn.StewardID, conn.ConnectionID, business.StewardCapabilityRecord{
		State:                  profile.State,
		CommandTypes:           profile.CommandTypes,
		SigningPayloadVersions: profile.SigningPayloadVersions,
		Features:               profile.Features,
	})
}

// CapabilityConnectionClosed forgets the connection when its stream ends. A newer
// connection for the same steward is left alone.
func (s *ControllerService) CapabilityConnectionClosed(conn *registry.StewardConnection) {
	s.capMu.Lock()
	current := s.capConns[conn.StewardID] == conn
	if current {
		delete(s.capConns, conn.StewardID)
	}
	s.capMu.Unlock()
	if current {
		s.forgetLauncherIdentity(conn.StewardID)
	}
}

// ownedConnection returns the live connection this node owns for the steward.
func (s *ControllerService) ownedConnection(stewardID string) *registry.StewardConnection {
	s.capMu.Lock()
	defer s.capMu.Unlock()
	return s.capConns[stewardID]
}

// connectedStewards returns the IDs of the stewards that have a live connection to
// this node.
func (s *ControllerService) connectedStewards() map[string]bool {
	s.capMu.Lock()
	defer s.capMu.Unlock()
	connected := make(map[string]bool, len(s.capConns))
	for id := range s.capConns {
		connected[id] = true
	}
	return connected
}

// pendingProfile is the profile of a connection that has declared nothing.
func pendingProfile() types.CapabilityProfile {
	return types.CapabilityProfile{State: types.CapabilityPending}
}

// profileFromSnapshot converts a connection's in-memory state.
func profileFromSnapshot(snap registry.CapabilitySnapshot) types.CapabilityProfile {
	if snap.State == registry.CapabilityFloor {
		return types.FloorProfile()
	}
	if snap.State != registry.CapabilityDeclared {
		return pendingProfile()
	}
	return types.CapabilityProfile{
		State:                  types.CapabilityDeclared,
		CommandTypes:           snap.CommandTypes,
		SigningPayloadVersions: snap.SigningPayloadVersions,
		Features:               snap.Features,
	}
}

// profileFromRecord converts the durable record. A missing record, an
// unreadable one and a pending one all read as pending: nothing is known.
func profileFromRecord(rec *business.StewardCapabilityRecord) types.CapabilityProfile {
	if rec == nil {
		return pendingProfile()
	}
	switch rec.State {
	case business.StewardCapabilityFloor:
		return types.FloorProfile()
	case business.StewardCapabilityDeclared:
		return types.CapabilityProfile{
			State:                  types.CapabilityDeclared,
			CommandTypes:           append([]int32(nil), rec.CommandTypes...),
			SigningPayloadVersions: append([]uint32(nil), rec.SigningPayloadVersions...),
			Features:               append([]string(nil), rec.Features...),
		}
	}
	return pendingProfile()
}

// CapabilityProfile returns the steward's current capability profile without
// waiting. On the node that owns the steward's connection it is that
// connection's in-memory state, which the control plane updates as the
// declaration arrives; a connection whose durable reset failed is therefore
// pending until it settles, and the stored record of an earlier connection is
// never consulted. On any other node it is the durable record, which the owning
// node's reset replaced with a pending one when the connection opened, so a
// previous connection's profile is never returned. A steward with no record, or
// a record that cannot be read, is pending (an error is also returned for the
// latter): the caller decides what to do while nothing is known.
func (s *ControllerService) CapabilityProfile(ctx context.Context, stewardID string) (types.CapabilityProfile, error) {
	if conn := s.ownedConnection(stewardID); conn != nil {
		return profileFromSnapshot(conn.CapabilitySnapshot()), nil
	}
	if s.stewardStore == nil {
		return pendingProfile(), nil
	}
	rec, err := s.stewardStore.GetSteward(ctx, stewardID)
	if err != nil {
		if errors.Is(err, business.ErrStewardNotFound) {
			return pendingProfile(), nil
		}
		return pendingProfile(), fmt.Errorf("read steward capability record: %w", err)
	}
	return profileFromRecord(rec.Capabilities), nil
}

// WaitCapabilities returns the steward's capability profile once its connection
// has left pending, or the pending profile with the context's error when ctx
// ends first. On the owning node it waits on the connection's settled signal; on
// any other node it re-reads the durable record until it is no longer pending.
// It sends nothing and holds nothing the receive loop needs.
func (s *ControllerService) WaitCapabilities(ctx context.Context, stewardID string) (types.CapabilityProfile, error) {
	if conn := s.ownedConnection(stewardID); conn != nil {
		select {
		case <-conn.CapabilitiesSettled():
			return profileFromSnapshot(conn.CapabilitySnapshot()), nil
		case <-ctx.Done():
			return pendingProfile(), ctx.Err()
		}
	}

	ticker := time.NewTicker(s.capabilityPollInterval())
	defer ticker.Stop()
	for {
		profile, err := s.CapabilityProfile(ctx, stewardID)
		if err != nil {
			return profile, err
		}
		if profile.State != types.CapabilityPending {
			return profile, nil
		}
		select {
		case <-ctx.Done():
			return pendingProfile(), ctx.Err()
		case <-ticker.C:
		}
	}
}
