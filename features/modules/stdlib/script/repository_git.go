// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2025 CFGMS Contributors
package script

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"gopkg.in/yaml.v3"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// GitScriptRepository implements ScriptRepository using the global git storage provider via ConfigStore
type GitScriptRepository struct {
	configStore cfgconfig.ConfigStore
	tenantID    string
	namespace   string // Namespace for scripts in storage (e.g., "scripts" or "scripts/templates")
	global      bool   // Whether this is the global template repository
}

// NewGitScriptRepository creates a new git-based script repository
func NewGitScriptRepository(configStore cfgconfig.ConfigStore, tenantID string, global bool) (*GitScriptRepository, error) {
	if configStore == nil {
		return nil, fmt.Errorf("configStore is required")
	}

	namespace := "scripts"
	if global {
		namespace = "scripts/templates"
	}

	return &GitScriptRepository{
		configStore: configStore,
		tenantID:    tenantID,
		namespace:   namespace,
		global:      global,
	}, nil
}

// Create creates a new script with initial version
func (r *GitScriptRepository) Create(script *VersionedScript) error {
	if err := script.Metadata.Validate(); err != nil {
		return fmt.Errorf("invalid script metadata: %w", err)
	}

	// Check if script already exists
	existing, err := r.Get(script.Metadata.ID, "")
	if err == nil && existing != nil {
		return fmt.Errorf("script %s already exists", script.Metadata.ID)
	}

	// Set timestamps
	now := time.Now()
	script.Metadata.CreatedAt = now
	script.Metadata.UpdatedAt = now

	// Calculate content hash
	script.Hash = r.calculateHash(script.Content)

	// Store script
	return r.storeScript(context.Background(), script)
}

// Get retrieves a script by ID and version (empty version = latest). An id or
// version the library does not hold matches ErrScriptNotFound and keeps the store's
// ErrConfigNotFound in the chain; any other failed read matches neither.
func (r *GitScriptRepository) Get(id string, version string) (*VersionedScript, error) {
	if version == "" {
		version = "latest"
	}

	key := &cfgconfig.ConfigKey{
		TenantID:  r.tenantID,
		Namespace: r.namespace,
		Name:      id,
		Scope:     version,
	}

	entry, err := r.configStore.GetConfig(context.Background(), key)
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil, fmt.Errorf("%w: %s (version %s): %w", ErrScriptNotFound, id, version, err)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read script %s (version %s): %w", id, version, err)
	}

	// Parse script from YAML
	var script VersionedScript
	if err := yaml.Unmarshal(entry.Data, &script); err != nil {
		return nil, fmt.Errorf("%w: failed to parse script: %w", ErrStoredScriptDamaged, err)
	}

	// Verify hash
	expectedHash := r.calculateHash(script.Content)
	if script.Hash != expectedHash {
		return nil, fmt.Errorf("%w: script integrity check failed: hash mismatch", ErrStoredScriptDamaged)
	}

	applyReadDefaults(&script)
	return &script, nil
}

// applyReadDefaults applies the defaults every read of a stored version applies:
// the system default timeout for a version stored with Timeout == 0.
func applyReadDefaults(vs *VersionedScript) {
	if vs.Metadata != nil && vs.Metadata.Timeout == 0 {
		vs.Metadata.Timeout = 15 * time.Minute
	}
}

// List lists all scripts with optional filtering
func (r *GitScriptRepository) List(filter *ScriptFilter) ([]*ScriptMetadata, error) {
	// List all scripts in this namespace with scope="latest"
	configFilter := &cfgconfig.ConfigFilter{
		TenantID:  r.tenantID,
		Namespace: r.namespace,
		// We'll filter by scope="latest" after retrieval since ConfigFilter might not support scope
	}

	entries, err := r.configStore.ListConfigs(context.Background(), configFilter)
	if err != nil {
		return nil, fmt.Errorf("failed to list scripts: %w", err)
	}

	results := make([]*ScriptMetadata, 0)
	for _, entry := range entries {
		// Only process "latest" versions
		if entry.Key.Scope != "latest" {
			continue
		}

		// Parse script
		var script VersionedScript
		if err := yaml.Unmarshal(entry.Data, &script); err != nil {
			continue // Skip invalid scripts
		}

		// Apply user filter
		if filter != nil && !r.matchesFilter(script.Metadata, filter) {
			continue
		}

		results = append(results, script.Metadata)
	}

	// Sort by name
	sort.Slice(results, func(i, j int) bool {
		return results[i].Name < results[j].Name
	})

	return results, nil
}

// Update creates a new version of an existing script
func (r *GitScriptRepository) Update(script *VersionedScript) error {
	if err := script.Metadata.Validate(); err != nil {
		return fmt.Errorf("invalid script metadata: %w", err)
	}

	// Check if script exists
	existing, err := r.Get(script.Metadata.ID, "")
	if err != nil {
		return fmt.Errorf("script %s not found: %w", script.Metadata.ID, err)
	}

	// Validate version increment
	if script.Metadata.Version.Compare(existing.Metadata.Version) <= 0 {
		return fmt.Errorf("new version %s must be greater than current version %s",
			script.Metadata.Version.String(), existing.Metadata.Version.String())
	}

	// Preserve creation time, update modification time
	script.Metadata.CreatedAt = existing.Metadata.CreatedAt
	script.Metadata.UpdatedAt = time.Now()

	// Calculate content hash
	script.Hash = r.calculateHash(script.Content)

	// Store new version
	return r.storeScript(context.Background(), script)
}

// Delete removes a script (all versions or specific version)
func (r *GitScriptRepository) Delete(id string, version string) error {
	ctx := context.Background()

	if version == "" {
		// Delete all versions - list all versions first
		versions, err := r.ListVersions(id)
		if err != nil {
			return fmt.Errorf("failed to list versions for deletion: %w", err)
		}

		// Delete each version
		for _, v := range versions {
			key := &cfgconfig.ConfigKey{
				TenantID:  r.tenantID,
				Namespace: r.namespace,
				Name:      id,
				Scope:     v.String(),
			}
			if err := r.configStore.DeleteConfig(ctx, key); err != nil {
				return fmt.Errorf("failed to delete version %s: %w", v.String(), err)
			}
		}

		// Delete "latest" pointer
		latestKey := &cfgconfig.ConfigKey{
			TenantID:  r.tenantID,
			Namespace: r.namespace,
			Name:      id,
			Scope:     "latest",
		}
		return r.configStore.DeleteConfig(ctx, latestKey)
	}

	// Delete specific version
	key := &cfgconfig.ConfigKey{
		TenantID:  r.tenantID,
		Namespace: r.namespace,
		Name:      id,
		Scope:     version,
	}

	if err := r.configStore.DeleteConfig(ctx, key); err != nil {
		return fmt.Errorf("failed to delete script version: %w", err)
	}

	// If we deleted the latest version, update the "latest" pointer
	latestKey := &cfgconfig.ConfigKey{
		TenantID:  r.tenantID,
		Namespace: r.namespace,
		Name:      id,
		Scope:     "latest",
	}

	latestEntry, err := r.configStore.GetConfig(ctx, latestKey)
	if err != nil {
		// Latest doesn't exist or error reading it
		return nil
	}

	// Check if the deleted version was the latest
	var latestScript VersionedScript
	if err := yaml.Unmarshal(latestEntry.Data, &latestScript); err == nil {
		if latestScript.Metadata.Version.String() == version {
			// We deleted the latest - find the new latest
			versions, err := r.ListVersions(id)
			if err != nil || len(versions) == 0 {
				// No versions left, delete the latest pointer
				return r.configStore.DeleteConfig(ctx, latestKey)
			}

			// Get the new latest version and update pointer
			newLatest, err := r.Get(id, versions[0].String())
			if err != nil {
				return fmt.Errorf("failed to get new latest version: %w", err)
			}

			return r.storeScript(ctx, newLatest)
		}
	}

	return nil
}

// ListVersions lists all versions of a script
func (r *GitScriptRepository) ListVersions(id string) ([]*Version, error) {
	// List all configs for this script
	filter := &cfgconfig.ConfigFilter{
		TenantID:  r.tenantID,
		Namespace: r.namespace,
		Names:     []string{id}, // Filter by script ID
	}

	entries, err := r.configStore.ListConfigs(context.Background(), filter)
	if err != nil {
		return nil, fmt.Errorf("failed to list versions: %w", err)
	}

	versions := make([]*Version, 0)
	for _, entry := range entries {
		// Skip "latest" scope
		if entry.Key.Scope == "latest" || entry.Key.Scope == "" {
			continue
		}

		// Parse version from scope
		version, err := ParseVersion(entry.Key.Scope)
		if err != nil {
			continue // Skip invalid versions
		}

		versions = append(versions, version)
	}

	// Sort versions in descending order (newest first)
	sort.Slice(versions, func(i, j int) bool {
		return versions[i].Compare(versions[j]) > 0
	})

	return versions, nil
}

// GetLatestVersion returns the latest version of a script
func (r *GitScriptRepository) GetLatestVersion(id string) (*Version, error) {
	script, err := r.Get(id, "latest")
	if err != nil {
		return nil, fmt.Errorf("failed to get latest version: %w", err)
	}

	return script.Metadata.Version, nil
}

// Rollback rolls back a script to a previous version
func (r *GitScriptRepository) Rollback(id string, version string) error {
	// Get the specified version
	script, err := r.Get(id, version)
	if err != nil {
		return fmt.Errorf("rollback failed: %w", err)
	}

	// Get current version
	currentVersion, err := r.GetLatestVersion(id)
	if err != nil {
		return fmt.Errorf("failed to get current version: %w", err)
	}

	// Create a new version that's one patch higher than current
	newVersion := &Version{
		Major: currentVersion.Major,
		Minor: currentVersion.Minor,
		Patch: currentVersion.Patch + 1,
	}

	// Update metadata with new version
	script.Metadata.Version = newVersion
	script.Metadata.UpdatedAt = time.Now()
	script.Metadata.Description = fmt.Sprintf("[ROLLBACK] %s (rolled back from %s to %s)",
		script.Metadata.Description, currentVersion.String(), version)

	// Store as new version
	return r.storeScript(context.Background(), script)
}

// storeScript stores a script using ConfigStore
func (r *GitScriptRepository) storeScript(ctx context.Context, script *VersionedScript) error {
	data, checksum, err := encodeScript(script)
	if err != nil {
		return err
	}

	versionEntry := r.scriptEntry(script, script.Metadata.Version.String(), data, checksum, script.Metadata.Tags)
	if err := r.configStore.StoreConfig(ctx, versionEntry); err != nil {
		return fmt.Errorf("failed to store script version: %w", err)
	}

	latestEntry := r.scriptEntry(script, "latest", data, checksum, append(script.Metadata.Tags, "latest"))
	if err := r.configStore.StoreConfig(ctx, latestEntry); err != nil {
		return fmt.Errorf("failed to update latest version: %w", err)
	}

	return nil
}

// encodeScript serializes a script to YAML and returns the data and its checksum.
func encodeScript(script *VersionedScript) ([]byte, string, error) {
	data, err := yaml.Marshal(script)
	if err != nil {
		return nil, "", fmt.Errorf("failed to serialize script: %w", err)
	}
	return data, fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func (r *GitScriptRepository) scriptKey(id, scope string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{
		TenantID:  r.tenantID,
		Namespace: r.namespace,
		Name:      id,
		Scope:     scope,
	}
}

// scriptEntry builds the config entry for one scope (a version or "latest") of a script.
func (r *GitScriptRepository) scriptEntry(script *VersionedScript, scope string, data []byte, checksum string, tags []string) *cfgconfig.ConfigEntry {
	return &cfgconfig.ConfigEntry{
		Key:       r.scriptKey(script.Metadata.ID, scope),
		Data:      data,
		Format:    cfgconfig.ConfigFormatYAML,
		Checksum:  checksum,
		CreatedAt: script.Metadata.CreatedAt,
		UpdatedAt: script.Metadata.UpdatedAt,
		Tags:      tags,
		Source:    "script-repository",
		Metadata: map[string]interface{}{
			"script_id":      script.Metadata.ID,
			"script_name":    script.Metadata.Name,
			"script_version": script.Metadata.Version.String(),
			"category":       script.Metadata.Category,
			"platform":       script.Metadata.Platform,
			"shell":          string(script.Metadata.Shell),
			"author":         script.Metadata.Author,
		},
	}
}

// errLatestUnchanged aborts an AtomicUpdate of the latest pointer without writing.
var errLatestUnchanged = errors.New("latest version is not older than the published version")

// storeImmutableVersion stores vs as a version that is never rewritten. An
// existing identical record (timestamps aside) is returned with created=false;
// a differing one is ErrVersionExists. beforeStore runs only when the version is
// new, before the first write; its error is returned unchanged. The latest
// pointer only moves forward, and is repaired on an identical re-publish. A
// store that cannot write atomically across a configured cluster is refused
// before anything is read, so beforeStore never runs for a version that could
// not be stored. An error after the version entry is known to hold this request's
// content matches ErrPublishIncomplete, and also ErrVersionAlreadyStored when
// another request wrote that entry. A version write that errored and whose entry
// cannot be read again matches ErrPublishOutcomeUnknown.
func (r *GitScriptRepository) storeImmutableVersion(ctx context.Context, vs *VersionedScript, beforeStore func(*VersionedScript) error) (*VersionedScript, bool, error) {
	if cfgconfig.ClusterConfigured() && !cfgconfig.ClusterAtomic(r.configStore) {
		return nil, false, cfgconfig.ErrNotClusterAtomic
	}
	if err := r.checkLatestOwner(ctx, vs.Metadata.ID); err != nil {
		return nil, false, err
	}
	key := r.scriptKey(vs.Metadata.ID, vs.Metadata.Version.String())
	existing, err := r.readRawScript(ctx, key)
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		return r.resolveExistingVersion(ctx, vs, existing)
	}
	if beforeStore != nil {
		if err := beforeStore(vs); err != nil {
			return nil, false, err
		}
	}
	// beforeStore has recorded the publish (the caller's audit event says it is
	// happening), so the store does not follow the caller's cancellation: a client
	// that goes away must not leave a recorded publish with no version or a version
	// whose latest pointer never moved. The CAS attempt limit caps retries, not the
	// time one store call takes, so publishStoreTimeout bounds the whole store.
	storeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), publishStoreTimeout)
	defer cancel()
	return r.createVersion(storeCtx, vs, key)
}

// publishStoreTimeout bounds the detached store of one published version.
const publishStoreTimeout = 30 * time.Second

func (r *GitScriptRepository) createVersion(ctx context.Context, vs *VersionedScript, key *cfgconfig.ConfigKey) (*VersionedScript, bool, error) {
	data, checksum, err := encodeScript(vs)
	if err != nil {
		return nil, false, err
	}
	err = cfgconfig.CreateIfAbsent(ctx, r.configStore, r.scriptEntry(vs, key.Scope, data, checksum, vs.Metadata.Tags))
	if errors.Is(err, cfgconfig.ErrAlreadyExists) {
		existing, rerr := r.readRawScript(ctx, key)
		if rerr != nil {
			return nil, false, rerr
		}
		if existing == nil {
			return nil, false, fmt.Errorf("script version %s was removed during publish", key.Scope)
		}
		return r.resolveExistingVersion(ctx, vs, existing)
	}
	if err != nil {
		return r.settleFailedVersionWrite(ctx, vs, key, data, checksum, err)
	}
	return r.completeNewVersion(ctx, data, checksum)
}

// settleFailedVersionWrite decides what a version write that returned writeErr
// left in the store. A store can answer with an error after the write landed (a
// commit error reported after the database committed), so the entry is read
// again: absent means nothing was stored, this request's own bytes (they carry
// its timestamps) mean the write landed, and another record is a concurrent
// publish. A failed re-read is ErrPublishOutcomeUnknown.
func (r *GitScriptRepository) settleFailedVersionWrite(ctx context.Context, vs *VersionedScript, key *cfgconfig.ConfigKey, data []byte, checksum string, writeErr error) (*VersionedScript, bool, error) {
	existing, err := r.readRawScript(ctx, key)
	if err != nil {
		return nil, false, publishOutcomeUnknown(writeErr, err)
	}
	if existing == nil {
		return nil, false, fmt.Errorf("failed to store script version: %w", writeErr)
	}
	if bytes.Equal(existing.entry.Data, data) {
		return r.completeNewVersion(ctx, data, checksum)
	}
	return r.resolveExistingVersion(ctx, vs, existing)
}

// completeNewVersion finishes a publish whose version entry holds this request's
// data: a failure from here on is an incomplete publish, not a failed one.
func (r *GitScriptRepository) completeNewVersion(ctx context.Context, data []byte, checksum string) (*VersionedScript, bool, error) {
	stored, err := decodeStoredScript(data)
	if err != nil {
		return nil, false, publishIncomplete(err)
	}
	if err := r.advanceLatest(ctx, stored, data, checksum); err != nil {
		return nil, false, publishIncomplete(err)
	}
	return stored, true, nil
}

// storedScript is a raw version entry and its decoded record.
type storedScript struct {
	entry  *cfgconfig.ConfigEntry
	script *VersionedScript
}

// readRawScript reads a version entry without the defaults Get applies. It
// returns nil when the entry does not exist, and an error when the record is not
// the one the key names: a store on a case-insensitive file system maps ids that
// differ only by case onto one entry.
func (r *GitScriptRepository) readRawScript(ctx context.Context, key *cfgconfig.ConfigKey) (*storedScript, error) {
	entry, err := r.configStore.GetConfig(ctx, key)
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read script version: %w", err)
	}
	script, err := decodeStoredScript(entry.Data)
	if err != nil {
		return nil, err
	}
	if script.Metadata.ID != key.Name || script.Metadata.Version.String() != key.Scope {
		return nil, errors.New("stored script version does not match the id and version it is stored under")
	}
	return &storedScript{entry: entry, script: script}, nil
}

// errLatestOwnedByOtherID refuses an id whose latest entry holds a record for a
// different id, which a case-insensitive store produces for ids that differ only
// by case.
var errLatestOwnedByOtherID = fmt.Errorf("%w: id collides with a stored script whose id differs only by case", ErrInvalidScript)

// checkLatestOwner refuses id when its latest entry decodes to a record for
// another id. An unreadable latest entry is not a collision: advanceLatest
// rebuilds it from the version entries.
func (r *GitScriptRepository) checkLatestOwner(ctx context.Context, id string) error {
	entry, err := r.configStore.GetConfig(ctx, r.scriptKey(id, "latest"))
	if errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to read latest version: %w", err)
	}
	held, err := decodeStoredScript(entry.Data)
	if err == nil && held.Metadata.ID != id {
		return errLatestOwnedByOtherID
	}
	return nil
}

func decodeStoredScript(data []byte) (*VersionedScript, error) {
	var script VersionedScript
	if err := yaml.Unmarshal(data, &script); err != nil {
		return nil, fmt.Errorf("failed to parse script: %w", err)
	}
	if script.Metadata == nil || script.Metadata.Version == nil {
		return nil, fmt.Errorf("failed to parse script: metadata or version missing")
	}
	return &script, nil
}

func (r *GitScriptRepository) resolveExistingVersion(ctx context.Context, vs *VersionedScript, existing *storedScript) (*VersionedScript, bool, error) {
	same, err := sameScriptRecord(vs, existing.script)
	if err != nil {
		return nil, false, err
	}
	if !same {
		return nil, false, fmt.Errorf("%w: %s differs from the stored version", ErrVersionExists, vs.Metadata.Version.String())
	}
	// The stored record is identical to this request's, so a failure to move
	// latest leaves this request's version stored: an incomplete publish, though
	// this request did not write the entry.
	if err := r.advanceLatest(ctx, existing.script, existing.entry.Data, existing.entry.Checksum); err != nil {
		return nil, false, publishIncompleteAlreadyStored(err)
	}
	return existing.script, false, nil
}

// sameScriptRecord compares two records on their canonical YAML form with
// timestamps cleared, so values that differ only by decoded Go type (a JSON
// float64 against a YAML int) compare equal.
func sameScriptRecord(a, b *VersionedScript) (bool, error) {
	ca, err := canonicalScriptYAML(a)
	if err != nil {
		return false, err
	}
	cb, err := canonicalScriptYAML(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ca, cb), nil
}

func canonicalScriptYAML(vs *VersionedScript) ([]byte, error) {
	data, _, err := encodeScript(vs)
	if err != nil {
		return nil, err
	}
	decoded, err := decodeStoredScript(data)
	if err != nil {
		return nil, err
	}
	decoded.Metadata.CreatedAt = time.Time{}
	decoded.Metadata.UpdatedAt = time.Time{}
	out, _, err := encodeScript(decoded)
	return out, err
}

func (r *GitScriptRepository) latestEntry(script *VersionedScript, data []byte, checksum string) *cfgconfig.ConfigEntry {
	tags := append(slices.Clone(script.Metadata.Tags), "latest")
	return r.scriptEntry(script, "latest", data, checksum, tags)
}

// advanceLatest points latest at script only when latest is absent or holds a
// lower version. The version entries are the source of truth: an unreadable
// latest entry is rebuilt from the highest stored version. A readable latest
// entry for another id is an error and is left in place.
func (r *GitScriptRepository) advanceLatest(ctx context.Context, script *VersionedScript, data []byte, checksum string) error {
	next := r.latestEntry(script, data, checksum)
	err := cfgconfig.AtomicUpdate(ctx, r.configStore, next.Key, func(current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
		if current == nil {
			return next, nil
		}
		held, err := decodeStoredScript(current.Data)
		if err != nil {
			return r.rebuiltLatest(ctx, script.Metadata.ID)
		}
		if held.Metadata.ID != script.Metadata.ID {
			return nil, errLatestOwnedByOtherID
		}
		if script.Metadata.Version.Compare(held.Metadata.Version) <= 0 {
			return nil, errLatestUnchanged
		}
		return next, nil
	})
	if errors.Is(err, errLatestUnchanged) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to update latest version: %w", err)
	}
	return nil
}

// rebuiltLatest returns the latest entry derived from the highest stored version
// of id.
func (r *GitScriptRepository) rebuiltLatest(ctx context.Context, id string) (*cfgconfig.ConfigEntry, error) {
	versions, err := r.ListVersions(id)
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		return nil, fmt.Errorf("script %s has no stored version to rebuild latest from", id)
	}
	top, err := r.readRawScript(ctx, r.scriptKey(id, versions[0].String()))
	if err != nil {
		return nil, err
	}
	if top == nil {
		return nil, fmt.Errorf("script version %s was removed while rebuilding latest", versions[0].String())
	}
	return r.latestEntry(top.script, top.entry.Data, top.entry.Checksum), nil
}

// calculateHash calculates SHA256 hash of script content
func (r *GitScriptRepository) calculateHash(content string) string {
	hash := sha256.Sum256([]byte(content))
	return fmt.Sprintf("%x", hash)
}

// matchesFilter checks if script metadata matches the filter
func (r *GitScriptRepository) matchesFilter(metadata *ScriptMetadata, filter *ScriptFilter) bool {
	if filter.Category != "" && metadata.Category != filter.Category {
		return false
	}

	if filter.Platform != "" {
		platformMatch := false
		for _, platform := range metadata.Platform {
			if platform == filter.Platform {
				platformMatch = true
				break
			}
		}
		if !platformMatch {
			return false
		}
	}

	if filter.Shell != "" && string(metadata.Shell) != filter.Shell {
		return false
	}

	if filter.Author != "" && metadata.Author != filter.Author {
		return false
	}

	if len(filter.Tags) > 0 {
		tagMatch := false
		for _, filterTag := range filter.Tags {
			for _, metaTag := range metadata.Tags {
				if filterTag == metaTag {
					tagMatch = true
					break
				}
			}
			if tagMatch {
				break
			}
		}
		if !tagMatch {
			return false
		}
	}

	return true
}
