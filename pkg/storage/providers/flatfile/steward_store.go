// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package flatfile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"

	"github.com/cfgis/cfgms/pkg/atomicfile"
)

// FlatFileStewardStore implements business.StewardStore using one JSON file per steward.
//
// File layout: <root>/stewards/<stewardID>.json
//
// Each file contains the full StewardRecord marshalled as JSON.
// Writes are atomic (temp-file + rename). ListStewards reads every file in the directory,
// which is a known O(n) limitation for large fleets; use SQLite for fleets where query
// performance matters.
//
// Single-writer only: this store is not safe for concurrent writers sharing the same root.
type FlatFileStewardStore struct {
	root  string
	mutex sync.RWMutex
}

// NewFlatFileStewardStore creates a FlatFileStewardStore rooted at <root>/stewards.
// The directory is created if it does not exist.
func NewFlatFileStewardStore(root string) (*FlatFileStewardStore, error) {
	stewardDir := filepath.Join(root, "stewards")
	if err := os.MkdirAll(stewardDir, dirMode); err != nil {
		return nil, fmt.Errorf("flatfile: failed to create steward directory: %w", err)
	}
	return &FlatFileStewardStore{root: root}, nil
}

// stewardDir returns the directory that holds all steward JSON files.
func (s *FlatFileStewardStore) stewardDir() string {
	return filepath.Join(s.root, "stewards")
}

// stewardPath returns the path for a given steward ID, validated against traversal.
func (s *FlatFileStewardStore) stewardPath(stewardID string) (string, error) {
	if stewardID == "" {
		return "", fmt.Errorf("flatfile: steward ID cannot be empty")
	}
	return safeJoin(s.stewardDir(), stewardID+".json")
}

// readSteward reads and unmarshals a steward record file. Must be called with at least a read lock.
func (s *FlatFileStewardStore) readSteward(stewardID string) (*business.StewardRecord, error) {
	path, err := s.stewardPath(stewardID)
	if err != nil {
		return nil, err
	}
	// path is validated by safeJoin; atomicfile.ReadFile retries Windows sharing
	// violations from concurrent writers.
	raw, err := atomicfile.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, business.ErrStewardNotFound
		}
		return nil, fmt.Errorf("flatfile: failed to read steward file: %w", err)
	}
	var record business.StewardRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return nil, fmt.Errorf("flatfile: failed to unmarshal steward record: %w", err)
	}
	record.LastRun = record.LastRun.ForTenant(record.TenantID)
	record.Removal = record.Removal.ForTenant(record.TenantID)
	return &record, nil
}

// writeSteward marshals and atomically writes a steward record. Must be called with a write lock.
func (s *FlatFileStewardStore) writeSteward(record *business.StewardRecord) error {
	path, err := s.stewardPath(record.ID)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("flatfile: failed to marshal steward record: %w", err)
	}
	return writeAtomic(path, raw)
}

// RegisterSteward creates a new steward record. Returns ErrStewardAlreadyExists if a record
// with the same ID already exists.
func (s *FlatFileStewardStore) RegisterSteward(_ context.Context, record *business.StewardRecord) error {
	if record == nil {
		return fmt.Errorf("flatfile: record cannot be nil")
	}
	now := time.Now().UTC()
	r := *record
	r.RegisteredAt = now
	r.LastSeen = now
	return s.createSteward(&r)
}

// ImportSteward writes a steward record with the status and times of the given record. Of a
// record that exists, only these are replaced, and a stored heartbeat time is never cleared.
func (s *FlatFileStewardStore) ImportSteward(_ context.Context, record *business.StewardRecord) error {
	if record == nil {
		return fmt.Errorf("flatfile: record cannot be nil")
	}
	err := s.createSteward(record)
	if !errors.Is(err, business.ErrStewardAlreadyExists) {
		return err
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()
	stored, err := s.readSteward(record.ID)
	if err != nil {
		return err
	}
	stored.Status = record.StatusOrRegistered()
	stored.RegisteredAt = record.RegisteredAt
	stored.LastSeen = record.LastSeen
	if !record.LastHeartbeatAt.IsZero() {
		stored.LastHeartbeatAt = record.LastHeartbeatAt
	}
	return s.writeSteward(stored)
}

// createSteward writes a new record with the times it holds.
func (s *FlatFileStewardStore) createSteward(record *business.StewardRecord) error {
	if record.ID == "" {
		return fmt.Errorf("flatfile: steward ID cannot be empty")
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	if _, err := s.readSteward(record.ID); err == nil {
		return business.ErrStewardAlreadyExists
	}

	if err := s.checkDeviceIDConflict(record); err != nil {
		return err
	}

	r := *record
	r.Capabilities = record.Capabilities.Clone()
	r.LastRun = record.LastRun.Clone()
	r.Removal = business.RegisteredStewardRemoval(record)
	r.Status = record.StatusOrRegistered()
	return s.writeSteward(&r)
}

// checkDeviceIDConflict applies tenant-scoped device_id uniqueness: a non-empty
// device_id must not already be held by a different steward in the same tenant.
// Empty device_id is exempt (optional field on stewards registered before
// ADR-010 was implemented). A deregistered record reserves no device_id, so it
// conflicts with none (Issue #4534). The caller holds s.mutex.
func (s *FlatFileStewardStore) checkDeviceIDConflict(record *business.StewardRecord) error {
	if record.DeviceID == "" || record.Status == business.StewardStatusDeregistered {
		return nil
	}
	all, err := s.readAllStewards()
	if err != nil {
		return fmt.Errorf("flatfile: failed to scan for device_id conflict: %w", err)
	}
	for _, r := range all {
		if r.TenantID == record.TenantID && r.DeviceID == record.DeviceID && r.ID != record.ID &&
			r.Status != business.StewardStatusDeregistered {
			return business.ErrStewardDeviceIDConflict
		}
	}
	return nil
}

// UpdateHeartbeat records a heartbeat for the steward, updating last_heartbeat_at and last_seen.
// An empty version leaves the stored version unchanged. A lost record becomes active.
func (s *FlatFileStewardStore) UpdateHeartbeat(_ context.Context, stewardID, version string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	record.LastHeartbeatAt = now
	record.LastSeen = now
	if version != "" {
		record.Version = version
	}
	if record.Status == business.StewardStatusLost {
		record.Status = business.StewardStatusActive
	}
	return s.writeSteward(record)
}

// GetSteward retrieves the record for the given steward ID.
func (s *FlatFileStewardStore) GetSteward(_ context.Context, stewardID string) (*business.StewardRecord, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	return s.readSteward(stewardID)
}

// GetStewardByDeviceID returns the record whose DeviceID matches the given
// 64-character hex fingerprint, with NO tenant predicate. Scans all steward
// files via readAllStewards. When more than one record shares deviceID (allowed
// across tenants by design), the match with the lexicographically smallest ID
// is returned — deterministic, not incidental file-listing order. Returns
// ErrStewardNotFound when no matching record exists. See the interface doc
// comment (business.StewardStore) for who may call this unscoped form.
func (s *FlatFileStewardStore) GetStewardByDeviceID(_ context.Context, deviceID string) (*business.StewardRecord, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("flatfile: device ID cannot be empty")
	}
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	all, err := s.readAllStewards()
	if err != nil {
		return nil, err
	}
	var matches []*business.StewardRecord
	for _, r := range all {
		if r.DeviceID == deviceID {
			matches = append(matches, r)
		}
	}
	return deterministicStewardMatch(matches)
}

// GetStewardByDeviceIDForTenant returns the record whose DeviceID matches the
// given fingerprint AND whose TenantID matches tenantID. Returns
// ErrStewardNotFound when no matching record exists in the given tenant, even
// if deviceID matches a record belonging to a different tenant.
func (s *FlatFileStewardStore) GetStewardByDeviceIDForTenant(_ context.Context, deviceID, tenantID string) (*business.StewardRecord, error) {
	if deviceID == "" {
		return nil, fmt.Errorf("flatfile: device ID cannot be empty")
	}
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	all, err := s.readAllStewards()
	if err != nil {
		return nil, err
	}
	var matches []*business.StewardRecord
	for _, r := range all {
		if r.DeviceID == deviceID && r.TenantID == tenantID {
			matches = append(matches, r)
		}
	}
	return deterministicStewardMatch(matches)
}

// deterministicStewardMatch picks the match with the lexicographically
// smallest ID so repeated lookups over the same data are deterministic,
// instead of depending on incidental file-listing order.
func deterministicStewardMatch(matches []*business.StewardRecord) (*business.StewardRecord, error) {
	if len(matches) == 0 {
		return nil, business.ErrStewardNotFound
	}
	// A non-deregistered record wins over deregistered ones, so a device that
	// re-enrolled after decommission resolves to its live record (Issue #4534).
	sort.Slice(matches, func(i, j int) bool {
		di := matches[i].Status == business.StewardStatusDeregistered
		dj := matches[j].Status == business.StewardStatusDeregistered
		if di != dj {
			return !di
		}
		return matches[i].ID < matches[j].ID
	})
	return matches[0], nil
}

// ListStewards returns all steward records. Reads every file in the stewards directory.
// For large fleets this is O(n); prefer the SQLite provider if query latency matters.
func (s *FlatFileStewardStore) ListStewards(_ context.Context) ([]*business.StewardRecord, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	return s.readAllStewards()
}

// readAllStewards reads all steward JSON files. Must be called with at least a read lock.
func (s *FlatFileStewardStore) readAllStewards() ([]*business.StewardRecord, error) {
	dir := s.stewardDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("flatfile: failed to read steward directory: %w", err)
	}

	var records []*business.StewardRecord
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		// path is rooted at s.stewardDir(); atomicfile.ReadFile retries Windows
		// sharing violations from concurrent writers.
		raw, err := atomicfile.ReadFile(path)
		if err != nil {
			continue // skip unreadable files
		}
		var record business.StewardRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			continue // skip malformed files
		}
		record.LastRun = record.LastRun.ForTenant(record.TenantID)
		record.Removal = record.Removal.ForTenant(record.TenantID)
		records = append(records, &record)
	}
	return records, nil
}

// ListStewardsByStatus returns records with the given status.
func (s *FlatFileStewardStore) ListStewardsByStatus(_ context.Context, status business.StewardStatus) ([]*business.StewardRecord, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	all, err := s.readAllStewards()
	if err != nil {
		return nil, err
	}
	var filtered []*business.StewardRecord
	for _, r := range all {
		if r.Status == status {
			filtered = append(filtered, r)
		}
	}
	return filtered, nil
}

// UpdateStewardStatus updates the lifecycle status of the given steward.
func (s *FlatFileStewardStore) UpdateStewardStatus(_ context.Context, stewardID string, status business.StewardStatus) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	record.Status = status
	record.LastSeen = time.Now().UTC()
	return s.writeSteward(record)
}

// TransitionStewardStatus applies status only if the stored status is in from.
// The read and the write happen under one write lock, so the check cannot go stale.
func (s *FlatFileStewardStore) TransitionStewardStatus(_ context.Context, stewardID string, status business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return false, err
	}
	if !slices.Contains(from, record.Status) {
		return false, nil
	}
	record.Status = status
	record.LastSeen = time.Now().UTC()
	if err := s.writeSteward(record); err != nil {
		return false, err
	}
	return true, nil
}

// SetStewardHidden sets the operator-controlled visibility flag for the given steward.
func (s *FlatFileStewardStore) SetStewardHidden(_ context.Context, stewardID string, hidden bool) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	record.Hidden = hidden
	return s.writeSteward(record)
}

// SetHealthReasons replaces the steward's current health reason set.
func (s *FlatFileStewardStore) SetHealthReasons(_ context.Context, stewardID string, reasons []business.HealthReasonRecord) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	if len(reasons) == 0 {
		record.HealthReasons = nil
	} else {
		record.HealthReasons = append([]business.HealthReasonRecord(nil), reasons...)
	}
	return s.writeSteward(record)
}

// RecordConnectionFailure replaces the reason set of a steward that never connected.
// The check and the write happen under one write lock.
func (s *FlatFileStewardStore) RecordConnectionFailure(_ context.Context, stewardID string, reason business.HealthReasonRecord) (bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return false, err
	}
	if !record.NeverConnected() {
		return false, nil
	}
	record.HealthReasons = []business.HealthReasonRecord{reason}
	if err := s.writeSteward(record); err != nil {
		return false, err
	}
	return true, nil
}

// SetLauncherIdentity replaces the launcher report (version, hash, change
// status, declared version and placement status) on the record.
func (s *FlatFileStewardStore) SetLauncherIdentity(_ context.Context, stewardID string, r business.LauncherReport) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	record.LauncherVersion = r.LauncherVersion
	record.LauncherSHA256 = r.LauncherSHA256
	record.LauncherChangeState = r.LauncherChangeState
	record.LauncherChangeVersion = r.LauncherChangeVersion
	record.LauncherDeclaredVersion = r.LauncherDeclaredVersion
	record.LauncherPlacementState = r.LauncherPlacementState
	record.LauncherPlacementError = r.LauncherPlacementError
	return s.writeSteward(record)
}

// ResetCapabilities starts a new connection's capability record (state pending).
func (s *FlatFileStewardStore) ResetCapabilities(_ context.Context, stewardID, connectionID string) error {
	rec, err := business.NewPendingStewardCapabilities(connectionID, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("flatfile: %w", err)
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	record.Capabilities = rec
	return s.writeSteward(record)
}

// DeclareCapabilities stores c only while the stored record still belongs to
// connectionID; the compare and the write happen under one lock.
func (s *FlatFileStewardStore) DeclareCapabilities(_ context.Context, stewardID, connectionID string, c business.StewardCapabilityRecord) (bool, error) {
	now := time.Now().UTC()
	if _, err := business.NewDeclaredStewardCapabilities(nil, connectionID, c, now); err != nil {
		return false, fmt.Errorf("flatfile: %w", err)
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return false, err
	}
	if record.Capabilities == nil || record.Capabilities.ConnectionID != connectionID {
		return false, nil
	}
	rec, err := business.NewDeclaredStewardCapabilities(record.Capabilities, connectionID, c, now)
	if err != nil {
		return false, fmt.Errorf("flatfile: %w", err)
	}
	record.Capabilities = rec
	if err := s.writeSteward(record); err != nil {
		return false, err
	}
	return true, nil
}

// RecordRun replaces the steward's last run result unless run is older than the
// stored one; the compare and the write happen under one lock.
func (s *FlatFileStewardStore) RecordRun(_ context.Context, stewardID string, run business.StewardRunResult) (bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return false, err
	}
	next := business.NextStewardRun(record.LastRun, record.TenantID, run)
	if next == nil {
		return false, nil
	}
	record.LastRun = next
	if err := s.writeSteward(record); err != nil {
		return false, err
	}
	return true, nil
}

// CompareAndSetRemoval replaces the steward's removal when the stored revision is
// expectRevision; the compare and the write happen under one lock.
func (s *FlatFileStewardStore) CompareAndSetRemoval(_ context.Context, stewardID string, expectRevision int64, next business.StewardRemoval) (*business.StewardRemoval, bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return nil, false, err
	}
	stored, applied, err := business.NextStewardRemoval(record.Removal, record.TenantID, expectRevision, next)
	if err != nil {
		return nil, false, fmt.Errorf("flatfile: %w", err)
	}
	if !applied {
		return stored, false, nil
	}
	record.Removal = stored
	if err := s.writeSteward(record); err != nil {
		return nil, false, err
	}
	return stored, true, nil
}

// SetStewardProvenance replaces the steward's provenance baseline.
func (s *FlatFileStewardStore) SetStewardProvenance(_ context.Context, stewardID, provenanceJSON string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	record.LastProvenanceJSON = provenanceJSON
	return s.writeSteward(record)
}

// RebindStewardIdentity replaces the steward's device identity and clears its
// provenance baseline, enforcing the same-tenant device_id uniqueness rule.
func (s *FlatFileStewardStore) RebindStewardIdentity(_ context.Context, stewardID, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.rebindLocked(stewardID, nil, deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm)
}

// RebindStewardIdentityIf is RebindStewardIdentity guarded by a compare-and-swap
// on the stored identity key: the stored key is compared with expectedOldKey
// under the same lock that applies the write.
func (s *FlatFileStewardStore) RebindStewardIdentityIf(_ context.Context, stewardID string, expectedOldKey []byte, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if expectedOldKey == nil {
		expectedOldKey = []byte{}
	}
	return s.rebindLocked(stewardID, &expectedOldKey, deviceID, identityKeyPub, keyProtectionLevel, keyAlgorithm)
}

// rebindLocked performs the rebind with s.mutex held. A non-nil expectedOldKey
// makes the rebind conditional on the stored identity key.
func (s *FlatFileStewardStore) rebindLocked(stewardID string, expectedOldKey *[]byte, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error {
	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	if expectedOldKey != nil && !bytes.Equal(record.IdentityKeyPub, *expectedOldKey) {
		return business.ErrIdentityKeyChanged
	}
	if err := s.checkRebindDeviceID(record, deviceID); err != nil {
		return err
	}
	record.DeviceID = deviceID
	record.IdentityKeyPub = identityKeyPub
	record.KeyProtectionLevel = keyProtectionLevel
	record.KeyAlgorithm = keyAlgorithm
	record.LastProvenanceJSON = ""
	record.Removal = record.Removal.Rebound(time.Now().UTC())
	return s.writeSteward(record)
}

// checkRebindDeviceID refuses a device_id that another live steward of record's
// tenant holds. s.mutex is held.
func (s *FlatFileStewardStore) checkRebindDeviceID(record *business.StewardRecord, deviceID string) error {
	if deviceID == "" {
		return nil
	}
	all, err := s.readAllStewards()
	if err != nil {
		return fmt.Errorf("flatfile: failed to scan for device_id conflict: %w", err)
	}
	for _, r := range all {
		if r.TenantID == record.TenantID && r.DeviceID == deviceID && r.ID != record.ID &&
			r.Status != business.StewardStatusDeregistered {
			return business.ErrStewardDeviceIDConflict
		}
	}
	return nil
}

// UpdateStewardTenant moves a steward to a different tenant by updating its
// TenantID field, guarded by a compare-and-swap on the steward's current
// tenant (Issue #3895): the write only applies if the on-disk record's
// TenantID still equals expectedTenantID at the instant this call re-reads it
// under the held mutex — the mutex alone only prevents intra-process races, not
// a caller's earlier GetSteward read going stale before this call runs.
func (s *FlatFileStewardStore) UpdateStewardTenant(_ context.Context, stewardID, expectedTenantID, newTenantID string) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	record, err := s.readSteward(stewardID)
	if err != nil {
		return err
	}
	if record.TenantID != expectedTenantID {
		return business.ErrStewardNotFound
	}
	record.TenantID = newTenantID
	record.LastRun = record.LastRun.WithoutDetails()
	record.Removal = record.Removal.Moved(newTenantID, time.Now().UTC())
	return s.writeSteward(record)
}

// DeregisterSteward marks the steward as deregistered. Records are retained for audit.
func (s *FlatFileStewardStore) DeregisterSteward(ctx context.Context, stewardID string) error {
	return s.UpdateStewardStatus(ctx, stewardID, business.StewardStatusDeregistered)
}

// GetStewardsSeen returns all stewards whose last_seen time is after the given time.
func (s *FlatFileStewardStore) GetStewardsSeen(_ context.Context, since time.Time) ([]*business.StewardRecord, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	all, err := s.readAllStewards()
	if err != nil {
		return nil, err
	}
	var result []*business.StewardRecord
	for _, r := range all {
		if r.LastSeen.After(since) {
			result = append(result, r)
		}
	}
	return result, nil
}

// HealthCheck verifies the steward directory is accessible.
func (s *FlatFileStewardStore) HealthCheck(_ context.Context) error {
	dir := s.stewardDir()
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("flatfile: steward directory not accessible: %w", err)
	}
	return nil
}

// Initialize ensures the steward directory exists.
func (s *FlatFileStewardStore) Initialize(_ context.Context) error {
	return os.MkdirAll(s.stewardDir(), dirMode)
}

// Close is a no-op for the flat-file provider (no persistent connections to release).
func (s *FlatFileStewardStore) Close() error { return nil }

// Compile-time assertion
var _ business.StewardStore = (*FlatFileStewardStore)(nil)
