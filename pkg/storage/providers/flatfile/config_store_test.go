// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package flatfile_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/providers/flatfile"
)

// newTestConfigStore creates a FlatFileConfigStore backed by a temporary directory.
func newTestConfigStore(t *testing.T) *flatfile.FlatFileConfigStore {
	t.Helper()
	store, err := flatfile.NewFlatFileConfigStore(t.TempDir())
	require.NoError(t, err)
	return store
}

// testEntry builds a minimal ConfigEntry for testing.
func testEntry(tenantID, namespace, name string, data []byte, format cfgconfig.ConfigFormat) *cfgconfig.ConfigEntry {
	return &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{
			TenantID:  tenantID,
			Namespace: namespace,
			Name:      name,
		},
		Data:      data,
		Format:    format,
		CreatedBy: "test",
		UpdatedBy: "test",
	}
}

// TestStoreAndGetConfig verifies basic store and retrieve round-trip.
func TestStoreAndGetConfig(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entry := testEntry("tenant1", "default", "policy", []byte(`{"key":"value"}`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, entry))

	got, err := store.GetConfig(ctx, entry.Key)
	require.NoError(t, err)
	assert.Equal(t, entry.Key.Name, got.Key.Name)
	assert.Equal(t, entry.Key.TenantID, got.Key.TenantID)
	assert.Equal(t, entry.Data, got.Data)
	assert.Equal(t, int64(1), got.Version)
	assert.NotEmpty(t, got.Checksum)
	assert.False(t, got.CreatedAt.IsZero())
	assert.False(t, got.UpdatedAt.IsZero())
}

// TestStoreConfigYAML verifies YAML-format storage.
func TestStoreConfigYAML(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entry := testEntry("tenant1", "ns", "rules", []byte("key: value\n"), cfgconfig.ConfigFormatYAML)
	require.NoError(t, store.StoreConfig(ctx, entry))

	got, err := store.GetConfig(ctx, entry.Key)
	require.NoError(t, err)
	assert.Equal(t, cfgconfig.ConfigFormatYAML, got.Format)
	assert.Equal(t, entry.Data, got.Data)
}

// TestStoreConfigVersionIncrement verifies that re-storing a config increments the version.
func TestStoreConfigVersionIncrement(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entry := testEntry("tenant1", "ns", "cfg", []byte(`v1`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, entry))

	entry.Data = []byte(`v2`)
	require.NoError(t, store.StoreConfig(ctx, entry))

	got, err := store.GetConfig(ctx, entry.Key)
	require.NoError(t, err)
	assert.Equal(t, int64(2), got.Version)
	assert.Equal(t, []byte(`v2`), got.Data)
}

// TestGetConfigNotFound verifies that a missing config returns ErrConfigNotFound.
func TestGetConfigNotFound(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	_, err := store.GetConfig(ctx, &cfgconfig.ConfigKey{
		TenantID:  "tenant1",
		Namespace: "ns",
		Name:      "nonexistent",
	})
	assert.Equal(t, cfgconfig.ErrConfigNotFound, err)
}

// TestDeleteConfig verifies that a stored config can be deleted.
func TestDeleteConfig(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entry := testEntry("t1", "ns", "cfg", []byte(`data`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, entry))
	require.NoError(t, store.DeleteConfig(ctx, entry.Key))

	_, err := store.GetConfig(ctx, entry.Key)
	assert.Equal(t, cfgconfig.ErrConfigNotFound, err)
}

// TestDeleteConfigNotFound verifies that deleting a non-existent config returns ErrConfigNotFound.
func TestDeleteConfigNotFound(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	err := store.DeleteConfig(ctx, &cfgconfig.ConfigKey{
		TenantID:  "t1",
		Namespace: "ns",
		Name:      "gone",
	})
	assert.Equal(t, cfgconfig.ErrConfigNotFound, err)
}

// TestListConfigs verifies that stored configs can be listed.
func TestListConfigs(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entries := []*cfgconfig.ConfigEntry{
		testEntry("t1", "ns", "alpha", []byte(`a`), cfgconfig.ConfigFormatJSON),
		testEntry("t1", "ns", "beta", []byte(`b`), cfgconfig.ConfigFormatJSON),
		testEntry("t1", "ns2", "gamma", []byte(`c`), cfgconfig.ConfigFormatJSON),
	}
	for _, e := range entries {
		require.NoError(t, store.StoreConfig(ctx, e))
	}

	t.Run("all entries", func(t *testing.T) {
		results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: "t1"})
		require.NoError(t, err)
		assert.Len(t, results, 3)
	})

	t.Run("filter by namespace", func(t *testing.T) {
		results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: "t1", Namespace: "ns"})
		require.NoError(t, err)
		assert.Len(t, results, 2)
	})

	t.Run("filter by name", func(t *testing.T) {
		results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: "t1", Names: []string{"alpha"}})
		require.NoError(t, err)
		require.Len(t, results, 1)
		assert.Equal(t, "alpha", results[0].Key.Name)
	})

	t.Run("empty result", func(t *testing.T) {
		results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: "notexist"})
		require.NoError(t, err)
		assert.Empty(t, results)
	})
}

// TestListConfigsPagination verifies offset and limit in ListConfigs.
func TestListConfigsPagination(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		e := testEntry("t1", "ns", fmt.Sprintf("cfg%d", i), []byte(`x`), cfgconfig.ConfigFormatJSON)
		require.NoError(t, store.StoreConfig(ctx, e))
	}

	results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{
		TenantID: "t1",
		Limit:    2,
		Offset:   1,
	})
	require.NoError(t, err)
	assert.Len(t, results, 2)
}

// TestResolveConfigWithInheritanceTwoLevel tests two-level tenant inheritance.
func TestResolveConfigWithInheritanceTwoLevel(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	// Store at parent level (root/msp-a)
	parent := testEntry("root/msp-a", "firewall", "rules", []byte(`parent`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, parent))

	// Resolve from child (root/msp-a/client-1) — should fall back to parent
	childKey := &cfgconfig.ConfigKey{
		TenantID:  "root/msp-a/client-1",
		Namespace: "firewall",
		Name:      "rules",
	}
	got, err := store.ResolveConfigWithInheritance(ctx, childKey)
	require.NoError(t, err)
	assert.Equal(t, []byte(`parent`), got.Data)
	assert.Equal(t, "root/msp-a", got.Key.TenantID)

	// Now store a child-level override
	child := testEntry("root/msp-a/client-1", "firewall", "rules", []byte(`child`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, child))

	// Resolve again — should now return child override
	got, err = store.ResolveConfigWithInheritance(ctx, childKey)
	require.NoError(t, err)
	assert.Equal(t, []byte(`child`), got.Data)
}

// TestResolveConfigWithInheritanceNotFound returns ErrConfigNotFound when absent at all levels.
func TestResolveConfigWithInheritanceNotFound(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	_, err := store.ResolveConfigWithInheritance(ctx, &cfgconfig.ConfigKey{
		TenantID:  "root/msp-a/client-1",
		Namespace: "ns",
		Name:      "nope",
	})
	assert.Equal(t, cfgconfig.ErrConfigNotFound, err)
}

// TestStoreConfigValidation verifies required-field validation.
func TestStoreConfigValidation(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	t.Run("missing tenant", func(t *testing.T) {
		err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{
			Key:  &cfgconfig.ConfigKey{Namespace: "ns", Name: "n"},
			Data: []byte(`x`),
		})
		assert.Error(t, err)
	})

	t.Run("missing namespace", func(t *testing.T) {
		err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{
			Key:  &cfgconfig.ConfigKey{TenantID: "t1", Name: "n"},
			Data: []byte(`x`),
		})
		assert.Error(t, err)
	})

	t.Run("missing name", func(t *testing.T) {
		err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{
			Key:  &cfgconfig.ConfigKey{TenantID: "t1", Namespace: "ns"},
			Data: []byte(`x`),
		})
		assert.Error(t, err)
	})

	t.Run("nil key", func(t *testing.T) {
		err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{Data: []byte(`x`)})
		assert.Error(t, err)
	})
}

// TestPathTraversalPrevention ensures directory traversal is rejected.
func TestPathTraversalPrevention(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{
			TenantID:  "../escaped",
			Namespace: "ns",
			Name:      "cfg",
		},
		Data:   []byte(`bad`),
		Format: cfgconfig.ConfigFormatJSON,
	})
	require.Error(t, err)
}

// TestStoreConfigRefusesNameWindowsCannotHold: on every OS the store refuses a name
// holding a character a Windows file name cannot hold, and a reserved device name,
// before it writes anything: no file exists under the store root afterwards.
func TestStoreConfigRefusesNameWindowsCannotHold(t *testing.T) {
	for _, name := range []string{"a?b", "CON"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			store, err := flatfile.NewFlatFileConfigStore(root)
			require.NoError(t, err)

			err = store.StoreConfig(context.Background(), testEntry("tenant-1", "scripts", name, []byte(`{"a":1}`), cfgconfig.ConfigFormatJSON))
			require.Error(t, err)

			var files []string
			require.NoError(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					files = append(files, path)
				}
				return err
			}))
			assert.Empty(t, files, "a refused key must create no file under the store root")
		})
	}
}

// TestConcurrentWrites verifies no data corruption with 10 goroutines writing to the same namespace.
func TestConcurrentWrites(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	const numGoroutines = 10
	var wg sync.WaitGroup
	errs := make([]error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		i := i
		go func() {
			defer wg.Done()
			entry := &cfgconfig.ConfigEntry{
				Key: &cfgconfig.ConfigKey{
					TenantID:  "concurrent-tenant",
					Namespace: "shared-ns",
					Name:      fmt.Sprintf("cfg-%d", i),
				},
				Data:   []byte(fmt.Sprintf(`{"writer":%d}`, i)),
				Format: cfgconfig.ConfigFormatJSON,
			}
			errs[i] = store.StoreConfig(ctx, entry)
		}()
	}
	wg.Wait()

	for i, err := range errs {
		assert.NoError(t, err, "goroutine %d returned error", i)
	}

	// Verify all writes are readable without corruption
	results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{
		TenantID:  "concurrent-tenant",
		Namespace: "shared-ns",
	})
	require.NoError(t, err)
	assert.Len(t, results, numGoroutines)

	for _, r := range results {
		assert.NotNil(t, r.Key)
		assert.NotEmpty(t, r.Data)
	}
}

// TestStoreConfigBatch verifies batch store and retrieval.
func TestStoreConfigBatch(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entries := []*cfgconfig.ConfigEntry{
		testEntry("t1", "ns", "a", []byte(`1`), cfgconfig.ConfigFormatJSON),
		testEntry("t1", "ns", "b", []byte(`2`), cfgconfig.ConfigFormatJSON),
	}
	require.NoError(t, store.StoreConfigBatch(ctx, entries))

	for _, e := range entries {
		got, err := store.GetConfig(ctx, e.Key)
		require.NoError(t, err)
		assert.Equal(t, e.Data, got.Data)
	}
}

// TestDeleteConfigBatch verifies batch deletion.
func TestDeleteConfigBatch(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entries := []*cfgconfig.ConfigEntry{
		testEntry("t1", "ns", "a", []byte(`1`), cfgconfig.ConfigFormatJSON),
		testEntry("t1", "ns", "b", []byte(`2`), cfgconfig.ConfigFormatJSON),
	}
	require.NoError(t, store.StoreConfigBatch(ctx, entries))

	keys := []*cfgconfig.ConfigKey{entries[0].Key, entries[1].Key}
	require.NoError(t, store.DeleteConfigBatch(ctx, keys))

	for _, key := range keys {
		_, err := store.GetConfig(ctx, key)
		assert.Equal(t, cfgconfig.ErrConfigNotFound, err)
	}
}

// TestGetConfigHistory returns at least the current version.
func TestGetConfigHistory(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entry := testEntry("t1", "ns", "cfg", []byte(`v1`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, entry))

	history, err := store.GetConfigHistory(ctx, entry.Key, 10)
	require.NoError(t, err)
	assert.NotEmpty(t, history)
	assert.Equal(t, entry.Key.Name, history[0].Key.Name)
}

// TestGetConfigVersion returns current version on match, error on mismatch.
func TestGetConfigVersion(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entry := testEntry("t1", "ns", "cfg", []byte(`v1`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, entry))

	got, err := store.GetConfigVersion(ctx, entry.Key, 1)
	require.NoError(t, err)
	assert.Equal(t, int64(1), got.Version)

	_, err = store.GetConfigVersion(ctx, entry.Key, 999)
	assert.Error(t, err)
}

// TestValidateConfig verifies validation helper.
func TestValidateConfig(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	t.Run("valid entry", func(t *testing.T) {
		err := store.ValidateConfig(ctx, testEntry("t1", "ns", "cfg", []byte(`x`), cfgconfig.ConfigFormatJSON))
		assert.NoError(t, err)
	})

	t.Run("invalid format", func(t *testing.T) {
		e := testEntry("t1", "ns", "cfg", []byte(`x`), "")
		e.Format = "xml" // unsupported
		err := store.ValidateConfig(ctx, e)
		assert.Error(t, err)
	})

	t.Run("checksum mismatch", func(t *testing.T) {
		e := testEntry("t1", "ns", "cfg", []byte(`data`), cfgconfig.ConfigFormatJSON)
		e.Checksum = "badhash"
		err := store.ValidateConfig(ctx, e)
		assert.Error(t, err)
	})
}

// TestGetConfigStats returns stats for stored configs.
func TestGetConfigStats(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entries := []*cfgconfig.ConfigEntry{
		testEntry("t1", "ns", "a", []byte(`data1`), cfgconfig.ConfigFormatJSON),
		testEntry("t1", "ns", "b", []byte(`data2`), cfgconfig.ConfigFormatYAML),
	}
	for _, e := range entries {
		require.NoError(t, store.StoreConfig(ctx, e))
	}

	stats, err := store.GetConfigStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(2), stats.TotalConfigs)
	assert.Greater(t, stats.TotalSize, int64(0))
	assert.NotNil(t, stats.OldestConfig)
	assert.NotNil(t, stats.NewestConfig)
}

// TestGetConfigStats_RootUnreadable_ReturnsError verifies that a root directory
// which exists but cannot be listed (permission denied, unmounted volume) makes
// GetConfigStats fail loudly instead of silently reporting an empty store. This
// is the store's health signal: callers like the secrets provider's
// HealthCheck rely on GetConfigStats propagating a real error when the store is
// unusable, not just when the config data underneath a single file is corrupt.
func TestGetConfigStats_RootUnreadable_ReturnsError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod does not enforce POSIX directory permissions on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("permission checks are not enforced for root")
	}

	root := t.TempDir()
	store, err := flatfile.NewFlatFileConfigStore(root)
	require.NoError(t, err)

	require.NoError(t, os.Chmod(root, 0o000))
	t.Cleanup(func() { _ = os.Chmod(root, 0o750) })

	_, err = store.GetConfigStats(context.Background())
	require.Error(t, err, "an unreadable store root must surface as a real error")
}

// TestGetConfigStats_UnreadableEntry_IsSkippedNotFatal verifies that a single
// unreadable config file deeper in the tree is skipped (not counted, not
// fatal) rather than failing the whole health check — only the root itself
// being unusable is a store-wide failure.
func TestGetConfigStats_UnreadableEntry_IsSkippedNotFatal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod does not enforce POSIX file permissions on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("permission checks are not enforced for root")
	}

	root := t.TempDir()
	store, err := flatfile.NewFlatFileConfigStore(root)
	require.NoError(t, err)
	ctx := context.Background()

	entry := testEntry("t1", "ns", "a", []byte(`data1`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, entry))

	configPath := filepath.Join(root, "t1", "configs", "ns", "a.json")
	require.NoError(t, os.Chmod(configPath, 0o000))
	t.Cleanup(func() { _ = os.Chmod(configPath, 0o640) })

	stats, err := store.GetConfigStats(ctx)
	require.NoError(t, err, "one unreadable file must not fail the whole health check")
	assert.Equal(t, int64(0), stats.TotalConfigs, "the unreadable entry must be skipped, not counted")
}

// TestConfigScopeInKey verifies that scope is used in the filename.
func TestConfigScopeInKey(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entry := &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{
			TenantID:  "t1",
			Namespace: "ns",
			Name:      "cfg",
			Scope:     "group1",
		},
		Data:   []byte(`scoped`),
		Format: cfgconfig.ConfigFormatJSON,
	}
	require.NoError(t, store.StoreConfig(ctx, entry))

	got, err := store.GetConfig(ctx, entry.Key)
	require.NoError(t, err)
	assert.Equal(t, entry.Data, got.Data)
}

// TestListConfigsSortByName verifies sort ordering.
func TestListConfigsSortByName(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	for _, name := range []string{"zzz", "aaa", "mmm"} {
		require.NoError(t, store.StoreConfig(ctx, testEntry("t1", "ns", name, []byte(`x`), cfgconfig.ConfigFormatJSON)))
	}

	results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{
		TenantID: "t1",
		SortBy:   "name",
		Order:    "asc",
	})
	require.NoError(t, err)
	require.Len(t, results, 3)
	assert.Equal(t, "aaa", results[0].Key.Name)
	assert.Equal(t, "mmm", results[1].Key.Name)
	assert.Equal(t, "zzz", results[2].Key.Name)
}

// TestCreatedAtPreservedOnUpdate verifies CreatedAt is not overwritten on subsequent stores.
func TestCreatedAtPreservedOnUpdate(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	beforeFirst := time.Now().UTC()
	entry := testEntry("t1", "ns", "cfg", []byte(`v1`), cfgconfig.ConfigFormatJSON)
	require.NoError(t, store.StoreConfig(ctx, entry))

	got1, err := store.GetConfig(ctx, entry.Key)
	require.NoError(t, err)
	originalCreatedAt := got1.CreatedAt

	// Verify CreatedAt was set after we began
	assert.True(t, !originalCreatedAt.Before(beforeFirst), "CreatedAt must be >= before first store")

	// Perform the second store without any sleep; rely on ordering not wall-clock comparison
	beforeSecond := time.Now().UTC()
	entry.Data = []byte(`v2`)
	require.NoError(t, store.StoreConfig(ctx, entry))

	got2, err := store.GetConfig(ctx, entry.Key)
	require.NoError(t, err)

	// CreatedAt must be unchanged across updates
	assert.Equal(t, originalCreatedAt.UnixNano(), got2.CreatedAt.UnixNano(),
		"CreatedAt must not change on update")

	// UpdatedAt must be set to at least the time before the second store
	assert.True(t, !got2.UpdatedAt.Before(beforeSecond),
		"UpdatedAt must be >= before second store call")

	// Version must have incremented
	assert.Equal(t, int64(2), got2.Version)
}

// TestValidateConfigKey_RejectsMaliciousLeafFields verifies that malicious inputs in
// Name, Scope, and Namespace are rejected as path traversal attempts.
func TestValidateConfigKey_RejectsMaliciousLeafFields(t *testing.T) {
	malicious := []string{
		"../etc/passwd",
		"foo/../bar",
		"with\x00null",
		"/abs",
		`..\\windows`,
		"C:foo",
		".",
		"foo.",
		"foo ",
		" foo",
	}

	store := newTestConfigStore(t)
	ctx := context.Background()

	for _, bad := range malicious {
		bad := bad
		t.Run("name="+bad, func(t *testing.T) {
			err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{
				Key: &cfgconfig.ConfigKey{
					TenantID:  "tenant1",
					Namespace: "ns",
					Name:      bad,
				},
				Data:   []byte(`x`),
				Format: cfgconfig.ConfigFormatJSON,
			})
			assert.Error(t, err, "expected rejection of malicious Name %q", bad)
		})

		t.Run("namespace="+bad, func(t *testing.T) {
			err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{
				Key: &cfgconfig.ConfigKey{
					TenantID:  "tenant1",
					Namespace: bad,
					Name:      "cfg",
				},
				Data:   []byte(`x`),
				Format: cfgconfig.ConfigFormatJSON,
			})
			assert.Error(t, err, "expected rejection of malicious Namespace %q", bad)
		})

		t.Run("scope="+bad, func(t *testing.T) {
			err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{
				Key: &cfgconfig.ConfigKey{
					TenantID:  "tenant1",
					Namespace: "ns",
					Name:      "cfg",
					Scope:     bad,
				},
				Data:   []byte(`x`),
				Format: cfgconfig.ConfigFormatJSON,
			})
			assert.Error(t, err, "expected rejection of malicious Scope %q", bad)
		})
	}
}

// TestValidateConfigKey_AcceptsHierarchicalTenantID verifies that the TenantID
// validator allows internal "/" but rejects structural anomalies and ".." segments.
func TestValidateConfigKey_AcceptsHierarchicalTenantID(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	t.Run("accepts root/msp-a/client-1", func(t *testing.T) {
		// Storing creates the key, which must be accepted.
		entry := testEntry("root/msp-a/client-1", "ns", "cfg", []byte(`x`), cfgconfig.ConfigFormatJSON)
		assert.NoError(t, store.StoreConfig(ctx, entry))
	})

	t.Run("rejects root//msp-a", func(t *testing.T) {
		entry := testEntry("root//msp-a", "ns", "cfg", []byte(`x`), cfgconfig.ConfigFormatJSON)
		assert.Error(t, store.StoreConfig(ctx, entry))
	})

	t.Run("rejects /root (leading slash)", func(t *testing.T) {
		entry := testEntry("/root", "ns", "cfg", []byte(`x`), cfgconfig.ConfigFormatJSON)
		assert.Error(t, store.StoreConfig(ctx, entry))
	})

	t.Run("rejects root/.. (dotdot segment)", func(t *testing.T) {
		entry := testEntry("root/..", "ns", "cfg", []byte(`x`), cfgconfig.ConfigFormatJSON)
		assert.Error(t, store.StoreConfig(ctx, entry))
	})
}

// TestValidateConfigKey_AcceptsEmptyScope is a regression guard ensuring that
// unscoped configs (Scope == "") are not rejected by the validator.
func TestValidateConfigKey_AcceptsEmptyScope(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	entry := &cfgconfig.ConfigEntry{
		Key: &cfgconfig.ConfigKey{
			TenantID:  "t1",
			Namespace: "ns",
			Name:      "cfg",
			Scope:     "", // explicitly empty
		},
		Data:   []byte(`x`),
		Format: cfgconfig.ConfigFormatJSON,
	}
	assert.NoError(t, store.StoreConfig(ctx, entry))
}

// TestFlatFileConfigStore_RejectsTraversalAtPublicMethods verifies that every
// public method that accepts a ConfigKey rejects malicious Name values and does
// not perform any filesystem operations outside the configured root.
func TestFlatFileConfigStore_RejectsTraversalAtPublicMethods(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	maliciousKey := &cfgconfig.ConfigKey{
		TenantID:  "tenant1",
		Namespace: "ns",
		Name:      "../etc/passwd",
	}

	t.Run("StoreConfig", func(t *testing.T) {
		err := store.StoreConfig(ctx, &cfgconfig.ConfigEntry{
			Key:    maliciousKey,
			Data:   []byte(`bad`),
			Format: cfgconfig.ConfigFormatJSON,
		})
		assert.Error(t, err)
		assert.NotEqual(t, cfgconfig.ErrConfigNotFound, err)
	})

	t.Run("GetConfig", func(t *testing.T) {
		_, err := store.GetConfig(ctx, maliciousKey)
		assert.Error(t, err)
		assert.NotEqual(t, cfgconfig.ErrConfigNotFound, err)
	})

	t.Run("DeleteConfig", func(t *testing.T) {
		err := store.DeleteConfig(ctx, maliciousKey)
		assert.Error(t, err)
		assert.NotEqual(t, cfgconfig.ErrConfigNotFound, err)
	})

	t.Run("ListConfigs", func(t *testing.T) {
		_, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{
			TenantID: "tenant1",
			Names:    []string{"../etc/passwd"},
		})
		assert.Error(t, err)
	})

	t.Run("GetConfigHistory", func(t *testing.T) {
		_, err := store.GetConfigHistory(ctx, maliciousKey, 10)
		assert.Error(t, err)
		assert.NotEqual(t, cfgconfig.ErrConfigNotFound, err)
	})

	t.Run("GetConfigVersion", func(t *testing.T) {
		_, err := store.GetConfigVersion(ctx, maliciousKey, 1)
		assert.Error(t, err)
		assert.NotEqual(t, cfgconfig.ErrConfigNotFound, err)
	})

	t.Run("ResolveConfigWithInheritance", func(t *testing.T) {
		_, err := store.ResolveConfigWithInheritance(ctx, maliciousKey)
		assert.Error(t, err)
		assert.NotEqual(t, cfgconfig.ErrConfigNotFound, err)
	})
}

// TestFindConfigFile_ReturnsValidationErrorNotNotFound verifies that path traversal
// attempts do not silently resolve to ErrConfigNotFound but return a validation error.
func TestFindConfigFile_ReturnsValidationErrorNotNotFound(t *testing.T) {
	store := newTestConfigStore(t)
	ctx := context.Background()

	// GetConfig exercises findConfigFile internally; with a malicious key the
	// result must be a validation error, not ErrConfigNotFound.
	_, err := store.GetConfig(ctx, &cfgconfig.ConfigKey{
		TenantID:  "tenant1",
		Namespace: "ns",
		Name:      "../etc/passwd",
	})
	require.Error(t, err)
	assert.NotEqual(t, cfgconfig.ErrConfigNotFound, err,
		"path traversal must return a validation error, not ErrConfigNotFound")
}

// lockDir makes dir unreadable and restores it on cleanup. It skips where
// directory mode bits are not enforced.
func lockDir(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("directory mode bits not enforced")
	}
	if os.Geteuid() == 0 {
		t.Skip("directory mode bits not enforced when running as root")
	}
	require.NoError(t, os.Chmod(dir, 0o000))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
}

func TestReadErrorIsNotConfigNotFound(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := flatfile.NewFlatFileConfigStore(root)
	require.NoError(t, err)

	require.NoError(t, store.StoreConfig(ctx, testEntry("root/msp-a", "firewall", "rules", []byte(`parent`), cfgconfig.ConfigFormatJSON)))
	require.NoError(t, store.StoreConfig(ctx, testEntry("root/msp-a/client-1", "firewall", "rules", []byte(`child`), cfgconfig.ConfigFormatJSON)))

	childKey := &cfgconfig.ConfigKey{TenantID: "root/msp-a/client-1", Namespace: "firewall", Name: "rules"}

	// A genuinely missing file is still ErrConfigNotFound.
	_, err = store.GetConfig(ctx, &cfgconfig.ConfigKey{TenantID: "root/msp-a/client-1", Namespace: "firewall", Name: "missing"})
	assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound)

	lockDir(t, filepath.Join(root, "root", "msp-a", "client-1", "configs", "firewall"))

	_, err = store.GetConfig(ctx, childKey)
	require.Error(t, err)
	assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)

	// The inherited lookup must not fall through to the parent document.
	got, err := store.ResolveConfigWithInheritance(ctx, childKey)
	require.Error(t, err)
	assert.Nil(t, got)
	assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)

	// DeleteConfig must not report an unreadable document as absent.
	err = store.DeleteConfig(ctx, childKey)
	require.Error(t, err)
	assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)

	// StoreConfig over an unreadable existing document returns the error.
	err = store.StoreConfig(ctx, testEntry("root/msp-a/client-1", "firewall", "rules", []byte(`new`), cfgconfig.ConfigFormatJSON))
	require.Error(t, err)
	assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)

	require.NoError(t, os.Chmod(filepath.Join(root, "root", "msp-a", "client-1", "configs", "firewall"), 0o755))
	got, err = store.GetConfig(ctx, childKey)
	require.NoError(t, err)
	assert.Equal(t, int64(1), got.Version, "failed StoreConfig must keep the version")
	assert.Equal(t, []byte(`child`), got.Data)
}

func TestInvalidKeyIsNotConfigNotFound(t *testing.T) {
	store := newTestConfigStore(t)
	_, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{TenantID: "root", Namespace: "../etc", Name: "x"})
	require.Error(t, err)
	assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)
}

// newRawConfigStore returns a store plus its root so tests can plant raw files.
func newRawConfigStore(t *testing.T) (*flatfile.FlatFileConfigStore, string) {
	t.Helper()
	root := t.TempDir()
	store, err := flatfile.NewFlatFileConfigStore(root)
	require.NoError(t, err)
	return store, root
}

func plantFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, data, mode))
}

func TestListConfigs_UnparsableFileIsError(t *testing.T) {
	store, root := newRawConfigStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreConfig(ctx, testEntry("t1", "ns", "ok", []byte(`a`), cfgconfig.ConfigFormatJSON)))
	bad := filepath.Join(root, "t1", "configs", "ns", "broken.json")
	plantFile(t, bad, []byte("{not json"), 0o600)

	for name, filter := range map[string]*cfgconfig.ConfigFilter{
		"tenant filter": {TenantID: "t1"},
		"empty filter":  {},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := store.ListConfigs(ctx, filter)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), bad)
			assert.NotContains(t, err.Error(), "broken.json")
			assert.NotContains(t, err.Error(), root)
		})
	}
}

func TestListConfigs_UnreadableFileIsError(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("cannot make a file unreadable on this platform/user")
	}
	store, root := newRawConfigStore(t)
	ctx := context.Background()
	bad := filepath.Join(root, "t1", "configs", "ns", "locked.json")
	plantFile(t, bad, []byte("{}"), 0o000)
	t.Cleanup(func() { _ = os.Chmod(bad, 0o600) })

	for name, filter := range map[string]*cfgconfig.ConfigFilter{
		"tenant filter": {TenantID: "t1"},
		"empty filter":  {},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := store.ListConfigs(ctx, filter)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), bad)
		})
	}
}

func TestListConfigs_StrayFileOutsideConfigsIgnored(t *testing.T) {
	store, root := newRawConfigStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreConfig(ctx, testEntry("t1", "ns", "ok", []byte(`a`), cfgconfig.ConfigFormatJSON)))
	plantFile(t, filepath.Join(root, "other", "stray.json"), []byte("{not json"), 0o600)
	plantFile(t, filepath.Join(root, "t1", "notes.yaml"), []byte(": : bad"), 0o600)

	results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{})
	require.NoError(t, err)
	assert.Len(t, results, 1)
}

func TestListConfigs_FileRemovedAfterWalkIsSkipped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	store, root := newRawConfigStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreConfig(ctx, testEntry("t1", "ns", "ok", []byte(`a`), cfgconfig.ConfigFormatJSON)))
	// A dangling link is seen by the walk but fails to open with not-exist,
	// the same outcome as a file deleted between the walk and the read.
	link := filepath.Join(root, "t1", "configs", "ns", "gone.json")
	require.NoError(t, os.Symlink(filepath.Join(root, "missing-target"), link))

	results, err := store.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: "t1"})
	require.NoError(t, err)
	assert.Len(t, results, 1)
}
