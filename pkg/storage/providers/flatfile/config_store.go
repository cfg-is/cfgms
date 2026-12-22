// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package flatfile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/providers/internal/keysafe"
)

// dirMode is the mode for every directory the provider creates: owner-only,
// matching the 0600 mode of the files written inside them.
const dirMode os.FileMode = 0o700

// FlatFileConfigStore implements cfgconfig.ConfigStore using the local filesystem.
//
// File layout: <root>/<tenantID>/configs/<namespace>/<name>.<format>
//
// The entire ConfigEntry struct is JSON-encoded and written to the file; the
// file extension reflects the format of the Data field (.yaml or .json).
//
// Atomic writes: write to a temp file in the same directory, then os.Rename.
// This is crash-safe on Linux when both files are on the same filesystem. On
// Windows, renames across volumes may fail — keep root on a single filesystem.
type FlatFileConfigStore struct {
	root  string
	mutex sync.RWMutex
}

// AtomicLockRoot implements cfgconfig.AtomicLockDirProvider: per-key atomic-update
// lock files live in a private subdirectory of the store's own root.
func (s *FlatFileConfigStore) AtomicLockRoot() string { return s.root }

// NewFlatFileConfigStore creates a new FlatFileConfigStore rooted at root.
// The root directory is created (with MkdirAll) if it does not already exist.
func NewFlatFileConfigStore(root string) (*FlatFileConfigStore, error) {
	if err := os.MkdirAll(root, dirMode); err != nil {
		return nil, fmt.Errorf("failed to create config root: %w", err)
	}
	return &FlatFileConfigStore{root: root}, nil
}

// safeJoin validates and joins path components to prevent directory traversal.
// Returns an error if the resulting path escapes base.
func safeJoin(base string, parts ...string) (string, error) {
	joined := filepath.Join(append([]string{base}, parts...)...)
	cleaned := filepath.Clean(joined)
	cleanBase := filepath.Clean(base)
	if cleaned != cleanBase &&
		!strings.HasPrefix(cleaned, cleanBase+string(os.PathSeparator)) {
		return "", fmt.Errorf("path traversal detected in path components")
	}
	return cleaned, nil
}

// configExt returns the file extension for a given config format.
func configExt(format cfgconfig.ConfigFormat) string {
	switch format {
	case cfgconfig.ConfigFormatYAML:
		return "yaml"
	default:
		return "json"
	}
}

// configFileName returns the base filename for a config key.
func configFileName(key *cfgconfig.ConfigKey, format cfgconfig.ConfigFormat) string {
	name := key.Name
	if key.Scope != "" {
		name = key.Name + "@" + key.Scope
	}
	return name + "." + configExt(format)
}

// validateConfigKey checks all user-controlled fields of a ConfigKey for path-safety.
// Must be called at the top of every public method that accepts a *ConfigKey before
// any filesystem operation is performed.
func (s *FlatFileConfigStore) validateConfigKey(key *cfgconfig.ConfigKey) error {
	if key == nil {
		return fmt.Errorf("config key must not be nil")
	}
	if err := keysafe.ValidateTenantID(key.TenantID); err != nil {
		return err
	}
	if err := keysafe.ValidateLeafField("namespace", key.Namespace); err != nil {
		return err
	}
	if err := keysafe.ValidateLeafField("name", key.Name); err != nil {
		return err
	}
	if key.Scope != "" {
		if err := keysafe.ValidateLeafField("scope", key.Scope); err != nil {
			return err
		}
	}
	return nil
}

// configPath returns the filesystem path for a config entry with the given format.
// The entire path including the leaf filename is validated by safeJoin.
func (s *FlatFileConfigStore) configPath(key *cfgconfig.ConfigKey, format cfgconfig.ConfigFormat) (string, error) {
	return safeJoin(s.root, key.TenantID, "configs", key.Namespace, configFileName(key, format))
}

// errConfigRootUnavailable is returned in place of ErrConfigNotFound when the
// store root itself is gone (the directory does not exist or cannot be
// stat'ed) or is not a directory: a store fault, never "no configuration". It
// names no path. A root that exists but is empty, such as the empty mount
// point of a volume that is not mounted, is not detected: it reads as a store
// with no configs.
var errConfigRootUnavailable = errors.New("config store root is unavailable")

// notFound returns ErrConfigNotFound for a config file that does not exist,
// or errConfigRootUnavailable when the store root is gone, so a store that
// lost its root does not report every config as absent.
func (s *FlatFileConfigStore) notFound() error {
	if err := s.checkRoot(); err != nil {
		return err
	}
	return cfgconfig.ErrConfigNotFound
}

// checkRoot reports errConfigRootUnavailable unless the store root is a
// directory.
func (s *FlatFileConfigStore) checkRoot() error {
	info, err := os.Stat(s.root)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Error("config store: store root unreadable",
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return errConfigRootUnavailable
	}
	if !info.IsDir() {
		return errConfigRootUnavailable
	}
	return nil
}

// findConfigFile locates the file for a config key, trying .yaml then .json.
// Returns ErrConfigNotFound only if neither file exists and the store root
// does (notFound). Path validation and other Stat errors are returned wrapped
// so they are not hidden as missing-config errors.
func (s *FlatFileConfigStore) findConfigFile(key *cfgconfig.ConfigKey) (string, error) {
	for _, format := range []cfgconfig.ConfigFormat{cfgconfig.ConfigFormatYAML, cfgconfig.ConfigFormatJSON} {
		path, err := safeJoin(s.root, key.TenantID, "configs", key.Namespace, configFileName(key, format))
		if err != nil {
			return "", fmt.Errorf("invalid path components: %w", err)
		}
		_, statErr := os.Stat(path)
		if statErr == nil {
			return path, nil
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			return "", fmt.Errorf("failed to stat config file: %w", statErr)
		}
	}
	return "", s.notFound()
}

// writeAtomic writes data to path atomically via a temp file in the same directory.
// The directory is created if it does not exist.
//
// On POSIX, os.Rename is atomic and concurrent readers always observe either
// the pre-rename or post-rename file in full. On Windows, os.Rename FAILS
// with ERROR_ACCESS_DENIED when a concurrent reader has the destination
// file open — unlike POSIX, Windows doesn't let you rename over an
// open-for-read file. To deliver the same cross-process safety on Windows
// (needed for #1919 blue/green), atomicfile.AtomicReplace retries on EACCES with a
// short backoff long enough to outlast any reasonable single read.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	tmpFile, err := os.CreateTemp(dir, ".tmp-cfg-*")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write temp file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temp file: %w", err)
	}
	if err := atomicfile.AtomicReplace(tmpPath, path); err != nil {
		return fmt.Errorf("atomic rename failed: %w", err)
	}
	success = true
	return nil
}

// dataChecksum computes a SHA-256 hex checksum of data.
func dataChecksum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// readConfigFile reads and unmarshals a config file. Must be called without holding mutex.
func (s *FlatFileConfigStore) readConfigFile(key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	path, err := s.findConfigFile(key)
	if err != nil {
		return nil, err
	}

	// atomicfile.ReadFile retries Windows ERROR_SHARING_VIOLATION (a concurrent
	// flatfile writer's in-flight rename) up to renameMaxWait; on POSIX
	// it is a direct os.ReadFile and contention does not arise.
	raw, err := atomicfile.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, s.notFound()
		}
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var entry cfgconfig.ConfigEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config entry: %w", err)
	}
	return &entry, nil
}

// StoreConfig stores a configuration entry atomically.
// If an entry already exists, its version is incremented and CreatedAt/CreatedBy are preserved.
func (s *FlatFileConfigStore) StoreConfig(ctx context.Context, config *cfgconfig.ConfigEntry) error {
	if config.Key == nil || config.Key.TenantID == "" {
		return cfgconfig.ErrTenantRequired
	}
	if config.Key.Namespace == "" {
		return cfgconfig.ErrNamespaceRequired
	}
	if config.Key.Name == "" {
		return cfgconfig.ErrNameRequired
	}
	if err := s.validateConfigKey(config.Key); err != nil {
		return fmt.Errorf("invalid config key: %w", err)
	}

	s.mutex.Lock()
	defer s.mutex.Unlock()

	now := time.Now().UTC()

	existing, err := s.readConfigFile(config.Key)
	if err != nil && !errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return fmt.Errorf("failed to read existing config: %w", err)
	}

	entry := *config
	if existing != nil {
		entry.Version = existing.Version + 1
		entry.CreatedAt = existing.CreatedAt
		entry.CreatedBy = existing.CreatedBy
	} else {
		entry.Version = 1
		// Preserve caller-supplied CreatedAt (e.g. rollback operations with
		// historic timestamps); fall back to now for new entries without one.
		if entry.CreatedAt.IsZero() {
			entry.CreatedAt = now
		}
	}
	entry.UpdatedAt = now
	entry.Checksum = dataChecksum(config.Data)

	if entry.Format == "" {
		entry.Format = cfgconfig.ConfigFormatJSON
	}

	// Remove old file if format changed
	if existing != nil && existing.Format != entry.Format {
		if oldPath, err := s.configPath(config.Key, existing.Format); err == nil {
			_ = os.Remove(oldPath)
		}
	}

	path, err := s.configPath(config.Key, entry.Format)
	if err != nil {
		return fmt.Errorf("invalid config key: %w", err)
	}

	raw, err := json.Marshal(&entry)
	if err != nil {
		return fmt.Errorf("failed to marshal config entry: %w", err)
	}

	if err := writeAtomic(path, raw); err != nil {
		return fmt.Errorf("failed to write config: %w", err)
	}
	return nil
}

// GetConfig retrieves a configuration entry by key.
func (s *FlatFileConfigStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if err := s.validateConfigKey(key); err != nil {
		return nil, fmt.Errorf("invalid config key: %w", err)
	}
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	return s.readConfigFile(key)
}

// DeleteConfig removes a configuration entry.
func (s *FlatFileConfigStore) DeleteConfig(ctx context.Context, key *cfgconfig.ConfigKey) error {
	if err := s.validateConfigKey(key); err != nil {
		return fmt.Errorf("invalid config key: %w", err)
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()

	path, err := s.findConfigFile(key)
	if err != nil {
		return err
	}

	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s.notFound()
		}
		return fmt.Errorf("failed to delete config: %w", err)
	}
	return nil
}

// inConfigsLayout reports whether path, relative to root, has a "configs" path
// segment before its file name (a segment test: hierarchical tenant IDs are
// directories).
func inConfigsLayout(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	for _, part := range parts[:len(parts)-1] {
		if part == "configs" {
			return true
		}
	}
	return false
}

// ListConfigs returns all configuration entries matching the filter.
func (s *FlatFileConfigStore) ListConfigs(ctx context.Context, filter *cfgconfig.ConfigFilter) ([]*cfgconfig.ConfigEntry, error) {
	if err := validateConfigFilter(filter); err != nil {
		return nil, err
	}
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	searchRoot, err := s.listSearchRoot(filter)
	if err != nil {
		return nil, err
	}
	// A missing tenant or namespace directory lists nothing; a missing store
	// root is a fault, not an empty store.
	if err := s.checkRoot(); err != nil {
		return nil, err
	}

	var results []*cfgconfig.ConfigEntry

	walkErr := filepath.WalkDir(searchRoot, func(path string, d os.DirEntry, ferr error) error {
		if ferr != nil {
			if os.IsNotExist(ferr) {
				return nil
			}
			return ferr
		}
		entry, err := s.readListedConfig(path, d)
		if err != nil || entry == nil {
			return err
		}
		if applyConfigFilter(entry, filter) {
			results = append(results, entry)
		}
		return nil
	})
	if walkErr != nil && !os.IsNotExist(walkErr) {
		return nil, fmt.Errorf("failed to list configs: %w", walkErr)
	}

	sortConfigs(results, filter)
	results = paginateConfigs(results, filter)
	return results, nil
}

// readListedConfig reads the config entry at path, a file ListConfigs walked
// to. It returns nil without an error for anything that is not a config file
// under a <tenant>/configs/ path, and for one removed after the walk saw it.
func (s *FlatFileConfigStore) readListedConfig(path string, d os.DirEntry) (*cfgconfig.ConfigEntry, error) {
	if d.IsDir() {
		return nil, nil
	}
	ext := filepath.Ext(path)
	if ext != ".yaml" && ext != ".json" {
		return nil, nil
	}

	// path originates from WalkDir rooted at s.root; atomicfile.ReadFile retries
	// transient Windows sharing violations from concurrent writers.
	// Only files under a <tenant>/configs/ path are configs; other
	// flatfile stores may share the root.
	if !inConfigsLayout(s.root, path) {
		return nil, nil
	}
	raw, err := atomicfile.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil // removed after the walk saw it: a concurrent delete
		}
		slog.Error("config store: unreadable config file",
			"path", logging.SanitizeLogValue(path),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, errors.New("failed to read config file")
	}
	var entry cfgconfig.ConfigEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		slog.Error("config store: malformed config file",
			"path", logging.SanitizeLogValue(path),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, errors.New("failed to parse config file")
	}
	return &entry, nil
}

// validateConfigFilter rejects filter fields that are unsafe to use as path
// components. A nil filter is valid.
func validateConfigFilter(filter *cfgconfig.ConfigFilter) error {
	if filter == nil {
		return nil
	}
	if filter.TenantID != "" {
		if err := keysafe.ValidateTenantID(filter.TenantID); err != nil {
			return fmt.Errorf("invalid filter tenant ID: %w", err)
		}
	}
	if filter.Namespace != "" {
		if err := keysafe.ValidateLeafField("namespace", filter.Namespace); err != nil {
			return fmt.Errorf("invalid filter namespace: %w", err)
		}
	}
	for _, name := range filter.Names {
		if err := keysafe.ValidateLeafField("name", name); err != nil {
			return fmt.Errorf("invalid filter name: %w", err)
		}
	}
	return nil
}

// listSearchRoot returns the directory to start the WalkDir from, based on filter.
func (s *FlatFileConfigStore) listSearchRoot(filter *cfgconfig.ConfigFilter) (string, error) {
	if filter == nil || filter.TenantID == "" {
		return s.root, nil
	}
	base, err := safeJoin(s.root, filter.TenantID, "configs")
	if err != nil {
		return "", fmt.Errorf("invalid tenant ID in filter: %w", err)
	}
	if filter.Namespace != "" {
		ns, err := safeJoin(base, filter.Namespace)
		if err != nil {
			return "", fmt.Errorf("invalid namespace in filter: %w", err)
		}
		return ns, nil
	}
	return base, nil
}

// applyConfigFilter returns true if the entry matches all filter criteria.
func applyConfigFilter(entry *cfgconfig.ConfigEntry, filter *cfgconfig.ConfigFilter) bool {
	if filter == nil {
		return true
	}
	if filter.TenantID != "" && (entry.Key == nil || entry.Key.TenantID != filter.TenantID) {
		return false
	}
	if filter.Namespace != "" && (entry.Key == nil || entry.Key.Namespace != filter.Namespace) {
		return false
	}
	if len(filter.Names) > 0 {
		found := false
		for _, n := range filter.Names {
			if entry.Key != nil && entry.Key.Name == n {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if filter.CreatedBy != "" && entry.CreatedBy != filter.CreatedBy {
		return false
	}
	if filter.UpdatedBy != "" && entry.UpdatedBy != filter.UpdatedBy {
		return false
	}
	if filter.CreatedAfter != nil && entry.CreatedAt.Before(*filter.CreatedAfter) {
		return false
	}
	if filter.CreatedBefore != nil && entry.CreatedAt.After(*filter.CreatedBefore) {
		return false
	}
	if filter.UpdatedAfter != nil && entry.UpdatedAt.Before(*filter.UpdatedAfter) {
		return false
	}
	if filter.UpdatedBefore != nil && entry.UpdatedAt.After(*filter.UpdatedBefore) {
		return false
	}
	for _, filterTag := range filter.Tags {
		found := false
		for _, tag := range entry.Tags {
			if tag == filterTag {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// sortConfigs sorts results according to the filter's SortBy and Order fields.
func sortConfigs(results []*cfgconfig.ConfigEntry, filter *cfgconfig.ConfigFilter) {
	if filter == nil || filter.SortBy == "" {
		return
	}
	ascending := filter.Order != "desc"
	sort.Slice(results, func(i, j int) bool {
		var less bool
		switch filter.SortBy {
		case "name":
			if results[i].Key != nil && results[j].Key != nil {
				less = results[i].Key.Name < results[j].Key.Name
			}
		case "updated_at":
			less = results[i].UpdatedAt.Before(results[j].UpdatedAt)
		case "version":
			less = results[i].Version < results[j].Version
		default: // "created_at"
			less = results[i].CreatedAt.Before(results[j].CreatedAt)
		}
		if ascending {
			return less
		}
		return !less
	})
}

// paginateConfigs applies offset and limit from the filter.
func paginateConfigs(results []*cfgconfig.ConfigEntry, filter *cfgconfig.ConfigFilter) []*cfgconfig.ConfigEntry {
	if filter == nil {
		return results
	}
	if filter.Offset > 0 {
		if filter.Offset >= len(results) {
			return nil
		}
		results = results[filter.Offset:]
	}
	if filter.Limit > 0 && filter.Limit < len(results) {
		results = results[:filter.Limit]
	}
	return results
}

// GetConfigHistory returns the current entry as the only history item.
// The flat-file provider does not retain historical versions; only the
// current state is stored. Use git-sync if you need PR-based change history.
func (s *FlatFileConfigStore) GetConfigHistory(ctx context.Context, key *cfgconfig.ConfigKey, limit int) ([]*cfgconfig.ConfigEntry, error) {
	if err := s.validateConfigKey(key); err != nil {
		return nil, fmt.Errorf("invalid config key: %w", err)
	}
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	entry, err := s.readConfigFile(key)
	if err != nil {
		return nil, err
	}
	return []*cfgconfig.ConfigEntry{entry}, nil
}

// GetConfigVersion returns the current entry if its version matches; otherwise ErrConfigNotFound.
// The flat-file provider does not retain historical versions.
func (s *FlatFileConfigStore) GetConfigVersion(ctx context.Context, key *cfgconfig.ConfigKey, version int64) (*cfgconfig.ConfigEntry, error) {
	if err := s.validateConfigKey(key); err != nil {
		return nil, fmt.Errorf("invalid config key: %w", err)
	}
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	entry, err := s.readConfigFile(key)
	if err != nil {
		return nil, err
	}
	if entry.Version != version {
		return nil, fmt.Errorf("%w: version %d not available (current: %d)",
			cfgconfig.ErrConfigNotFound, version, entry.Version)
	}
	return entry, nil
}

// StoreConfigBatch stores multiple configuration entries, stopping on first error.
func (s *FlatFileConfigStore) StoreConfigBatch(ctx context.Context, configs []*cfgconfig.ConfigEntry) error {
	for _, config := range configs {
		if err := s.StoreConfig(ctx, config); err != nil {
			return fmt.Errorf("batch store failed at %v: %w", config.Key, err)
		}
	}
	return nil
}

// DeleteConfigBatch deletes multiple configuration entries, ignoring not-found entries.
func (s *FlatFileConfigStore) DeleteConfigBatch(ctx context.Context, keys []*cfgconfig.ConfigKey) error {
	for _, key := range keys {
		err := s.DeleteConfig(ctx, key)
		if err != nil && !errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return fmt.Errorf("batch delete failed at %v: %w", key, err)
		}
	}
	return nil
}

// ResolveConfigWithInheritance resolves a config by walking up the tenant hierarchy.
// TenantIDs must be path-based (e.g., "root/msp-a/client-1"). The method returns
// the config at the most specific level, falling back to ancestors.
//
// Example resolution order for tenant "root/msp-a/client-1":
//  1. root/msp-a/client-1/configs/<namespace>/<name>
//  2. root/msp-a/configs/<namespace>/<name>
//  3. root/configs/<namespace>/<name>
func (s *FlatFileConfigStore) ResolveConfigWithInheritance(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if err := s.validateConfigKey(key); err != nil {
		return nil, fmt.Errorf("invalid config key: %w", err)
	}
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	parts := strings.Split(key.TenantID, "/")

	for i := len(parts); i > 0; i-- {
		tenantID := strings.Join(parts[:i], "/")
		searchKey := &cfgconfig.ConfigKey{
			TenantID:  tenantID,
			Namespace: key.Namespace,
			Name:      key.Name,
			Scope:     key.Scope,
		}
		// Defense in depth: re-validate each synthesized key before filesystem access.
		if err := s.validateConfigKey(searchKey); err != nil {
			return nil, fmt.Errorf("invalid synthesized key at tenant %q: %w", tenantID, err)
		}
		entry, err := s.readConfigFile(searchKey)
		if err == nil {
			return entry, nil
		}
		if !errors.Is(err, cfgconfig.ErrConfigNotFound) {
			return nil, err
		}
	}
	return nil, cfgconfig.ErrConfigNotFound
}

// ValidateConfig validates the required fields of a configuration entry.
func (s *FlatFileConfigStore) ValidateConfig(ctx context.Context, config *cfgconfig.ConfigEntry) error {
	if config.Key == nil || config.Key.TenantID == "" {
		return cfgconfig.ErrTenantRequired
	}
	if config.Key.Namespace == "" {
		return cfgconfig.ErrNamespaceRequired
	}
	if config.Key.Name == "" {
		return cfgconfig.ErrNameRequired
	}
	if err := s.validateConfigKey(config.Key); err != nil {
		return fmt.Errorf("invalid config key: %w", err)
	}
	if config.Format != "" &&
		config.Format != cfgconfig.ConfigFormatYAML &&
		config.Format != cfgconfig.ConfigFormatJSON {
		return cfgconfig.ErrInvalidFormat
	}
	if config.Checksum != "" && len(config.Data) > 0 {
		if config.Checksum != dataChecksum(config.Data) {
			return cfgconfig.ErrChecksumMismatch
		}
	}
	return nil
}

// GetConfigStats scans the root directory and returns aggregate statistics.
func (s *FlatFileConfigStore) GetConfigStats(ctx context.Context) (*cfgconfig.ConfigStats, error) {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	stats := &cfgconfig.ConfigStats{
		ConfigsByTenant:    make(map[string]int64),
		ConfigsByFormat:    make(map[string]int64),
		ConfigsByNamespace: make(map[string]int64),
		LastUpdated:        time.Now().UTC(),
	}

	var oldest, newest *time.Time

	walkErr := filepath.WalkDir(s.root, func(path string, d os.DirEntry, ferr error) error {
		if ferr != nil {
			// An error reading the root itself (permission denied, unmounted
			// volume, etc.) means the store cannot be enumerated at all — that
			// is a genuine health-check failure, not a skippable per-file
			// hiccup. Errors on descendants stay non-fatal: one unreadable or
			// corrupt config entry should not fail stats for the whole store.
			if path == s.root {
				return ferr
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		ext := filepath.Ext(path)
		if ext != ".yaml" && ext != ".json" {
			return nil
		}

		// path from WalkDir rooted at s.root; atomicfile.ReadFile retries Windows
		// sharing violations from concurrent writers.
		raw, err := atomicfile.ReadFile(path)
		if err != nil {
			return nil
		}
		var entry cfgconfig.ConfigEntry
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil
		}

		recordConfigStats(stats, &entry, int64(len(raw)), &oldest, &newest)
		return nil
	})
	if walkErr != nil && !os.IsNotExist(walkErr) {
		return nil, fmt.Errorf("failed to compute config stats: %w", walkErr)
	}

	stats.OldestConfig = oldest
	stats.NewestConfig = newest
	if stats.TotalConfigs > 0 {
		stats.AverageSize = stats.TotalSize / stats.TotalConfigs
	}
	return stats, nil
}

// recordConfigStats folds one decoded config entry of the given on-disk size
// into stats and advances the oldest/newest creation-time bounds.
func recordConfigStats(stats *cfgconfig.ConfigStats, entry *cfgconfig.ConfigEntry, size int64, oldest, newest **time.Time) {
	stats.TotalConfigs++
	stats.TotalSize += size

	if entry.Key != nil {
		stats.ConfigsByTenant[entry.Key.TenantID]++
		stats.ConfigsByNamespace[entry.Key.Namespace]++
	}
	stats.ConfigsByFormat[string(entry.Format)]++

	if *oldest == nil || entry.CreatedAt.Before(**oldest) {
		t := entry.CreatedAt
		*oldest = &t
	}
	if *newest == nil || entry.CreatedAt.After(**newest) {
		t := entry.CreatedAt
		*newest = &t
	}
}
