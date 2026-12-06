// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Shared workflows (ADR-036 Amendment 3 point 7). A tenant makes one published version of
// a workflow it owns available to its descendant tenants by storing a share record for the
// name. A descendant then sees and runs exactly that version; it never sees any other
// version of the name, and it cannot change the owner's versions or the record. The record
// lives in the config store, one per (owner tenant, workflow name), in its own namespace.

// WorkflowShareNamespace is the config-store namespace of share records.
const WorkflowShareNamespace = "workflow-shares"

// ErrWorkflowShareNotFound is returned when a tenant has no (readable) share record for a
// workflow name.
var ErrWorkflowShareNotFound = errors.New("workflow is not shared")

// WorkflowShare is the share record of one workflow name in its owner tenant: the pinned
// semantic version, the content hash of that version's Publication when it was shared,
// and who shared it when.
type WorkflowShare struct {
	OwnerTenant string    `json:"owner_tenant"`
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	ContentHash string    `json:"content_hash"`
	SharedBy    string    `json:"shared_by"`
	SharedAt    time.Time `json:"shared_at"`
}

// validate checks the fields a stored record must carry.
func (s *WorkflowShare) validate() error {
	switch {
	case !validWorkflowSegment(s.OwnerTenant):
		return errors.New("invalid share owner tenant")
	case !validWorkflowSegment(s.Name):
		return errors.New("invalid share workflow name")
	case s.ContentHash == "" || s.SharedBy == "":
		return errors.New("a share needs a content hash and the principal that shared it")
	}
	if _, err := ParseSemanticVersion(s.Version); err != nil {
		return errors.New("invalid share version")
	}
	return nil
}

// WorkflowShareStore reads and writes share records. Nothing is cached: every call reads
// the config store, so an unshare is seen by every controller node on its next call.
type WorkflowShareStore struct {
	configStore cfgconfig.ConfigStore
	logger      logging.Logger
}

// NewWorkflowShareStore returns a share store over configStore. A nil logger discards
// the warnings about undecodable records.
func NewWorkflowShareStore(configStore cfgconfig.ConfigStore, logger logging.Logger) *WorkflowShareStore {
	if logger == nil {
		logger = logging.NewNoopLogger()
	}
	return &WorkflowShareStore{configStore: configStore, logger: logger}
}

func shareKey(ownerTenant, name string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: ownerTenant, Namespace: WorkflowShareNamespace, Name: name}
}

// Put stores share, replacing the record of the same name in the same owner tenant: a new
// share of another version moves the pin.
func (s *WorkflowShareStore) Put(ctx context.Context, share *WorkflowShare) error {
	if s.configStore == nil {
		return errors.New("config store is required")
	}
	if err := share.validate(); err != nil {
		return err
	}
	data, err := json.Marshal(share)
	if err != nil {
		return fmt.Errorf("failed to encode workflow share: %w", err)
	}
	if err := s.configStore.StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key:       shareKey(share.OwnerTenant, share.Name),
		Data:      data,
		Format:    cfgconfig.ConfigFormatJSON,
		CreatedBy: share.SharedBy,
		UpdatedBy: share.SharedBy,
		Tags:      []string{"workflow-share"},
		Source:    "workflow-share-store",
	}); err != nil {
		return fmt.Errorf("failed to store workflow share: %w", err)
	}
	return nil
}

// Get returns the share record of name in ownerTenant. A missing record and a record that
// cannot be decoded (logged) are ErrWorkflowShareNotFound: an unreadable record shares
// nothing.
func (s *WorkflowShareStore) Get(ctx context.Context, ownerTenant, name string) (*WorkflowShare, error) {
	if s.configStore == nil {
		return nil, errors.New("config store is required")
	}
	if !validWorkflowSegment(ownerTenant) || !validWorkflowSegment(name) {
		return nil, ErrWorkflowShareNotFound
	}
	entry, err := s.configStore.GetConfig(ctx, shareKey(ownerTenant, name))
	if isConfigNotFound(err) || (err == nil && entry == nil) {
		return nil, ErrWorkflowShareNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read workflow share: %w", err)
	}
	share, err := s.decode(entry, ownerTenant)
	if err != nil {
		return nil, ErrWorkflowShareNotFound
	}
	return share, nil
}

// List returns the readable share records of ownerTenant, by name. An undecodable record
// is skipped and logged, so one bad record never hides the tenant's other shares.
func (s *WorkflowShareStore) List(ctx context.Context, ownerTenant string) ([]*WorkflowShare, error) {
	if s.configStore == nil {
		return nil, errors.New("config store is required")
	}
	if !validWorkflowSegment(ownerTenant) {
		return nil, errors.New("invalid share owner tenant")
	}
	entries, err := s.configStore.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: ownerTenant, Namespace: WorkflowShareNamespace})
	if err != nil {
		return nil, fmt.Errorf("failed to list workflow shares: %w", err)
	}
	shares := make([]*WorkflowShare, 0, len(entries))
	for _, entry := range entries {
		if share, err := s.decode(entry, ownerTenant); err == nil {
			shares = append(shares, share)
		}
	}
	sort.Slice(shares, func(i, j int) bool { return shares[i].Name < shares[j].Name })
	return shares, nil
}

// Delete removes the share record of name in ownerTenant, or returns
// ErrWorkflowShareNotFound when there is none.
func (s *WorkflowShareStore) Delete(ctx context.Context, ownerTenant, name string) error {
	if s.configStore == nil {
		return errors.New("config store is required")
	}
	if !validWorkflowSegment(ownerTenant) || !validWorkflowSegment(name) {
		return ErrWorkflowShareNotFound
	}
	err := s.configStore.DeleteConfig(ctx, shareKey(ownerTenant, name))
	if isConfigNotFound(err) {
		return ErrWorkflowShareNotFound
	}
	if err != nil {
		return fmt.Errorf("failed to delete workflow share: %w", err)
	}
	return nil
}

// decode reads one stored record. The body must agree with the key it is stored under,
// and the key with the tenant that was asked for; anything else is refused and logged.
func (s *WorkflowShareStore) decode(entry *cfgconfig.ConfigEntry, ownerTenant string) (*WorkflowShare, error) {
	var share WorkflowShare
	err := json.Unmarshal(entry.Data, &share)
	if err == nil {
		err = share.validate()
	}
	if err == nil && (entry.Key == nil || entry.Key.TenantID != ownerTenant || share.OwnerTenant != entry.Key.TenantID || share.Name != entry.Key.Name) {
		err = errors.New("workflow share record does not match its storage key")
	}
	if err != nil {
		name := ""
		if entry.Key != nil {
			name = entry.Key.Name
		}
		s.logger.Warn("Skipping an unreadable workflow share record",
			"tenant_id", logging.SanitizeLogValue(ownerTenant),
			"name", logging.SanitizeLogValue(name),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, err
	}
	return &share, nil
}

// isConfigNotFound reports whether err is the config store's not-found error, as a
// sentinel or as the validation error some providers wrap it in.
func isConfigNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return true
	}
	var ve *cfgconfig.ConfigValidationError
	return errors.As(err, &ve) && ve.Code == cfgconfig.ErrConfigNotFound.Code
}
