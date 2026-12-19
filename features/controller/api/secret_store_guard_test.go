// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// setupKeyFileForGuardTest creates a real 32-byte AES key file under dir and
// returns its path. The key file is stored separately from the secrets root so
// that the SOPS provider's co-location check passes.
func setupKeyFileForGuardTest(t *testing.T, dir string) string {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	keyPath := filepath.Join(dir, "ctrl-secrets.key")
	err = os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)), 0o600)
	require.NoError(t, err)
	return keyPath
}

// flatfileConfigForGuardTest returns a StorageConfig using the flatfile provider.
func flatfileConfigForGuardTest() *config.StorageConfig {
	return &config.StorageConfig{Provider: "flatfile"}
}

// persistentDirForGuardTest returns a directory the ephemeral guard classifies
// as persistent, without writing anything outside the test's own scratch space.
//
// The guard's ephemeral root is os.TempDir(), which Go derives from the
// environment ($TMPDIR on Unix, $TMP/$TEMP on Windows). The helper points those
// variables at a dedicated "ephemeral" subdirectory of the test's scratch space,
// which makes the sibling "persistent" subdirectory genuinely non-ephemeral by
// exactly the rule production uses. Nothing is written to the repository working
// tree, so key material and secret stores cannot survive into git, and the
// fixture is hermetic on any host or CI runner.
func persistentDirForGuardTest(t *testing.T) string {
	t.Helper()

	base := t.TempDir()
	ephemeral := filepath.Join(base, "ephemeral")
	require.NoError(t, os.MkdirAll(ephemeral, 0o700))
	persistent := filepath.Join(base, "persistent")
	require.NoError(t, os.MkdirAll(persistent, 0o700))

	// Redirect the temporary-directory lookup on every supported platform.
	t.Setenv("TMPDIR", ephemeral) // Unix
	t.Setenv("TMP", ephemeral)    // Windows
	t.Setenv("TEMP", ephemeral)   // Windows
	require.False(t, isEphemeralSecretsPath(persistent),
		"fixture directory must be outside the relocated ephemeral root")

	return persistent
}

// TestNewSecretStore_RejectsEphemeralPath verifies that NewSecretStore returns
// a clear error when CFGMS_SECRETS_REPO_PATH resolves to a path under
// os.TempDir() and the dev override is not set.
func TestNewSecretStore_RejectsEphemeralPath(t *testing.T) {
	keyDir := t.TempDir()
	keyPath := setupKeyFileForGuardTest(t, keyDir)

	secretsDir := filepath.Join(t.TempDir(), "secrets")

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", secretsDir)
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()

	_, err := NewSecretStore(cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing ephemeral secret storage",
		"must name the ephemeral-storage rejection so operators understand why startup failed")
}

// TestNewSecretStore_AllowsEphemeralWithOverride verifies that
// CFGMS_ALLOW_EPHEMERAL_SECRETS=true downgrades the ephemeral-path hard fail
// to a WARN and allows the store to initialize. This is the dev/test escape
// hatch; it must not be set in production.
func TestNewSecretStore_AllowsEphemeralWithOverride(t *testing.T) {
	keyDir := t.TempDir()
	keyPath := setupKeyFileForGuardTest(t, keyDir)

	secretsDir := filepath.Join(t.TempDir(), "secrets")

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", secretsDir)
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "true")

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()

	store, err := NewSecretStore(cfg)
	require.NoError(t, err, "dev override must suppress the ephemeral-path error")
	require.NotNil(t, store)
	require.NoError(t, store.Close())
}

// TestNewSecretStore_AllowsPersistentPath verifies that a flatfile secrets path
// outside os.TempDir() passes the ephemeral guard and starts the store without
// requiring the dev override.
func TestNewSecretStore_AllowsPersistentPath(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)

	// Key file in t.TempDir() — the key may live anywhere, only the secrets
	// root is checked for ephemerality.
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())
	secretsDir := filepath.Join(persistentBase, "secrets")

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", secretsDir)
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "") // must NOT be needed for persistent path

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()

	store, err := NewSecretStore(cfg)
	require.NoError(t, err, "persistent (non-tmp) path must not trigger ephemeral rejection")
	require.NotNil(t, store)
	require.NoError(t, store.Close())
}

// TestNewSecretStore_DatabaseProviderNotEphemeral verifies that the flatfile
// ephemeral-path check is not applied when cfg.Storage.Provider is "database".
// The error returned must be a store-creation error (provider not registered
// or DB unreachable), not an ephemeral-storage rejection.
func TestNewSecretStore_DatabaseProviderNotEphemeral(t *testing.T) {
	keyDir := t.TempDir()
	keyPath := setupKeyFileForGuardTest(t, keyDir)

	// CFGMS_SECRETS_REPO_PATH is still required by the path computation even
	// for the database provider, but its value must not trigger the ephemeral
	// guard because the path is unused for database-backed secrets.
	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "") // override must not be needed

	cfg := config.DefaultConfig()
	cfg.Storage = &config.StorageConfig{
		Provider: "database",
		Config: map[string]interface{}{
			// Non-ephemeral DSN (no :memory:, not under /tmp). The connection
			// will fail because no Postgres is running in unit-test context, but
			// the failure must NOT be the ephemeral-storage guard.
			"dsn": "host=localhost port=5432 dbname=cfgms sslmode=disable",
		},
	}

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "store creation with unreachable database must return an error")
	assert.NotContains(t, err.Error(), "refusing ephemeral secret storage",
		"database provider with non-ephemeral DSN must not be rejected by the ephemeral guard")
}

// TestNewSecretStore_DatabaseMemoryDSN_Rejected verifies that a database
// provider configured with an in-memory DSN (:memory:) is rejected by the
// ephemeral guard the same way a flatfile tmp path is.
func TestNewSecretStore_DatabaseMemoryDSN_Rejected(t *testing.T) {
	keyDir := t.TempDir()
	keyPath := setupKeyFileForGuardTest(t, keyDir)

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	cfg := config.DefaultConfig()
	cfg.Storage = &config.StorageConfig{
		Provider: "database",
		Config: map[string]interface{}{
			"dsn": ":memory:",
		},
	}

	_, err := NewSecretStore(cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing ephemeral secret storage",
		":memory: database DSN must be rejected as ephemeral")
}

// TestNewSecretStore_FailsOnUnhealthyStore_NoOverride verifies that a store
// initialization failure propagates as an error when CFGMS_ALLOW_EPHEMERAL_SECRETS
// is not set. This is the fail-closed behaviour for broken stores: the controller
// refuses to start rather than running with an unusable secret store.
//
// A persistent path is used so that the ephemeral guard does not fire first,
// isolating the test to the store-creation failure path. A missing key file
// forces a creation-time error (loadExternalKey fails). See
// TestNewSecretStore_HealthCheckFailure_NoOverride below for the distinct
// post-creation store.HealthCheck() failure path.
func TestNewSecretStore_FailsOnUnhealthyStore_NoOverride(t *testing.T) {
	// Use a persistent (non-tmp) path so the ephemeral guard does not fire.
	persistentBase := persistentDirForGuardTest(t)

	// Missing key file forces a store creation failure.
	t.Setenv("CFGMS_SECRETS_KEY_FILE", filepath.Join(persistentBase, "nonexistent.key"))
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(persistentBase, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "") // no override → error must propagate

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "store initialization failure must propagate without the dev override")
	assert.Contains(t, err.Error(), "failed to create secret store",
		"error must name the store creation failure")
	assert.NotContains(t, err.Error(), "refusing ephemeral secret storage",
		"persistent path must not trigger the ephemeral guard")
}

// TestNewSecretStore_OverrideDoesNotSuppressStoreFailure verifies that
// CFGMS_ALLOW_EPHEMERAL_SECRETS governs the storage-location decision only. A
// broken store (missing key file) must still abort startup with the override
// set — one flag must not disable two independent fail-closed controls.
func TestNewSecretStore_OverrideDoesNotSuppressStoreFailure(t *testing.T) {
	base := t.TempDir()

	t.Setenv("CFGMS_SECRETS_KEY_FILE", filepath.Join(base, "nonexistent.key"))
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(base, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "true") // covers the tmp path only

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "the ephemeral override must not suppress a broken secret store")
	assert.NotContains(t, err.Error(), "refusing ephemeral secret storage",
		"the override must still cover the ephemeral path itself")
}

// secretsDirUnreadableForHealthCheckTest creates a flatfile secrets root under a
// persistent (non-ephemeral) directory and revokes all permissions on it, so
// the flatfile ConfigStore's GetConfigStats — the same call
// store.HealthCheck() drives — fails with a real permission error rather than
// treating the store as empty. NewFlatFileConfigStore's os.MkdirAll is a no-op
// on an already-existing directory (Stat only needs traversal permission on
// its parents, not on the directory itself), so store creation still succeeds
// and the failure surfaces only from the post-creation health check.
func secretsDirUnreadableForHealthCheckTest(t *testing.T, persistentBase string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("os.Chmod does not enforce POSIX directory permissions on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("permission checks are not enforced for root")
	}

	secretsDir := filepath.Join(persistentBase, "secrets")
	require.NoError(t, os.MkdirAll(secretsDir, 0o750))
	require.NoError(t, os.Chmod(secretsDir, 0o000))
	t.Cleanup(func() { _ = os.Chmod(secretsDir, 0o750) })
	return secretsDir
}

// TestNewSecretStore_HealthCheckFailure_NoOverride verifies that a store which
// is created successfully but fails its post-creation store.HealthCheck() call
// aborts startup when CFGMS_ALLOW_EPHEMERAL_SECRETS is not set. This is
// distinct from TestNewSecretStore_FailsOnUnhealthyStore_NoOverride, which
// covers a store-creation-time failure; this test drives the health-check call
// itself (server.go's "secret store health check failed" branch) using a real
// flatfile store whose root directory cannot be listed.
func TestNewSecretStore_HealthCheckFailure_NoOverride(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)
	secretsDir := secretsDirUnreadableForHealthCheckTest(t, persistentBase)
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", secretsDir)
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "a real store.HealthCheck() failure must abort startup")
	assert.Contains(t, err.Error(), "secret store health check failed",
		"error must name the health-check failure, not a creation or ephemeral-path error")
}

// TestNewSecretStore_OverrideDoesNotSuppressHealthCheckFailure verifies that
// CFGMS_ALLOW_EPHEMERAL_SECRETS=true does not downgrade a real
// store.HealthCheck() failure to a WARN-and-continue. The override governs
// only the ephemeral-location decision (see NewSecretStore's doc comment);
// store-health validation is a separate, unconditional fail-closed control.
func TestNewSecretStore_OverrideDoesNotSuppressHealthCheckFailure(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)
	secretsDir := secretsDirUnreadableForHealthCheckTest(t, persistentBase)
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", secretsDir)
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "true")

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "the ephemeral override must not suppress a real health-check failure")
	assert.Contains(t, err.Error(), "secret store health check failed",
		"the override must not turn a broken store into a WARN-and-continue")
}

// TestNewSecretStore_SQLiteWithoutPath_Rejected verifies that storage.provider:
// sqlite with no configured database path is rejected. The sqlite backend keys
// off "path" and treats an absent value as ":memory:", so a persistent
// CFGMS_SECRETS_REPO_PATH must not be accepted as evidence of durability.
func TestNewSecretStore_SQLiteWithoutPath_Rejected(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(persistentBase, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	cfg := config.DefaultConfig()
	cfg.Storage = &config.StorageConfig{Provider: "sqlite"}

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "sqlite without a database path resolves to an in-memory store")
	assert.Contains(t, err.Error(), "refusing ephemeral secret storage",
		"the ephemeral guard must reject a path-less sqlite secret store")
	assert.Contains(t, err.Error(), "storage.sqlite_path",
		"the error must name the setting that fixes it")
}

// TestNewSecretStore_SQLiteMemoryPath_Rejected verifies that an explicitly
// in-memory sqlite path is rejected the same way an absent one is.
func TestNewSecretStore_SQLiteMemoryPath_Rejected(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(persistentBase, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	cfg := config.DefaultConfig()
	cfg.Storage = &config.StorageConfig{
		Provider:   "sqlite",
		SQLitePath: ":memory:",
	}

	_, err := NewSecretStore(cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refusing ephemeral secret storage",
		"in-memory sqlite path must be rejected")
}

// TestNewSecretStore_SQLitePersistentPath_PassesGuard verifies that a sqlite
// backend with a persistent database file is not rejected by the ephemeral
// guard. Store creation still fails (the sqlite provider has no config-store
// implementation), which must surface as a store-creation error rather than an
// ephemeral-storage rejection.
func TestNewSecretStore_SQLitePersistentPath_PassesGuard(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(persistentBase, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	cfg := config.DefaultConfig()
	cfg.Storage = &config.StorageConfig{
		Provider:   "sqlite",
		SQLitePath: filepath.Join(persistentBase, "secrets.db"),
	}

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "the sqlite provider does not implement a config store")
	assert.NotContains(t, err.Error(), "refusing ephemeral secret storage",
		"a persistent sqlite database file must pass the ephemeral guard")
	assert.Contains(t, err.Error(), "failed to create secret store")
}

// TestNewSecretStore_SQLiteModeMemoryDirectory_PassesGuard verifies that a
// durable sqlite database file inside a directory named "mode=memory" passes the
// ephemeral guard: the SQLite provider opens that path as a file
// (sqlitefile.IsMemoryDSN), so the guard must not call it in memory.
func TestNewSecretStore_SQLiteModeMemoryDirectory_PassesGuard(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(persistentBase, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	modeMemoryDir := filepath.Join(persistentBase, "mode=memory")
	require.NoError(t, os.MkdirAll(modeMemoryDir, 0o700))

	cfg := config.DefaultConfig()
	cfg.Storage = &config.StorageConfig{
		Provider:   "sqlite",
		SQLitePath: filepath.Join(modeMemoryDir, "secrets.db"),
	}

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "the sqlite provider does not implement a config store")
	assert.NotContains(t, err.Error(), "refusing ephemeral secret storage",
		"a durable file in a directory named mode=memory must pass the ephemeral guard")
	assert.Contains(t, err.Error(), "failed to create secret store")
}

// TestResolveSecretsBackend_HandsSQLitePathToBackend verifies that the guard and
// the secrets backend read the same configuration: the map returned for the
// sqlite provider carries the resolved "path" key the backend consumes, not the
// flat-file "root" key it ignores.
func TestResolveSecretsBackend_HandsSQLitePathToBackend(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "secrets.db")

	backend, reason := resolveSecretsBackend(&config.StorageConfig{
		Provider:   "sqlite",
		SQLitePath: dbPath,
	}, "/var/lib/cfgms/secrets")

	assert.Equal(t, dbPath, backend["path"],
		"sqlite backend config must carry the resolved database path")
	assert.NotContains(t, backend, "root",
		"the flat-file root key is meaningless to the sqlite backend")
	assert.NotEmpty(t, reason,
		"a tmp-directory database file is ephemeral even when the secrets path is persistent")
}

// TestResolveSecretsBackend_ConfigPathWinsOverSQLitePath verifies precedence:
// storage.config.path is what the backend reads first, so the guard must judge
// that value rather than storage.sqlite_path.
func TestResolveSecretsBackend_ConfigPathWinsOverSQLitePath(t *testing.T) {
	backend, reason := resolveSecretsBackend(&config.StorageConfig{
		Provider:   "sqlite",
		SQLitePath: "/var/lib/cfgms/persistent.db",
		Config:     map[string]interface{}{"path": ":memory:"},
	}, "/var/lib/cfgms/secrets")

	assert.Equal(t, ":memory:", backend["path"])
	assert.NotEmpty(t, reason, "the in-memory config path must be judged, not the persistent fallback")
}

// TestIsEphemeralSQLitePath covers the sqlite path-detection helper.
func TestIsEphemeralSQLitePath(t *testing.T) {
	tmp := os.TempDir()

	cases := []struct {
		name string
		path string
		want bool
	}{
		{"memory", ":memory:", true},
		{"named memory DSN", "file:secrets?mode=memory&cache=shared", true},
		{"tmp file", filepath.Join(tmp, "secrets.db"), true},
		{"tmp file URI", "file:" + filepath.Join(tmp, "secrets.db"), true},
		{"persistent file", "/var/lib/cfgms/secrets.db", false},
		{"persistent file URI", "file:/var/lib/cfgms/secrets.db", false},
		{"relative file", "data/secrets.db", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isEphemeralSQLitePath(tc.path))
		})
	}
}

// TestIsEphemeralSQLitePath_ModeMemoryOutsideQueryIsDurable verifies that the
// guard decides "in memory" with the SQLite provider's rule
// (sqlitefile.IsMemoryDSN): the text "mode=memory" outside a "file:" query is a
// directory name, not an in-memory database, while every in-memory form stays
// ephemeral.
func TestIsEphemeralSQLitePath_ModeMemoryOutsideQueryIsDurable(t *testing.T) {
	dir := persistentDirForGuardTest(t)
	durable := filepath.Join(dir, "mode=memory", "secrets.db")

	assert.False(t, isEphemeralSQLitePath(durable),
		"a file in a directory named mode=memory is durable")
	assert.False(t, isEphemeralSQLitePath("file:"+durable),
		"a file: URI whose path holds mode=memory outside the query is durable")

	for _, inMemory := range []string{
		":memory:",
		"file::memory:",
		"file::memory:?cache=shared",
		"file:secrets?mode=memory&cache=shared",
	} {
		assert.True(t, isEphemeralSQLitePath(inMemory), "%q is in memory", inMemory)
	}
}

// TestIsEphemeralSecretsPath covers the path-detection helper.
func TestIsEphemeralSecretsPath(t *testing.T) {
	tmp := os.TempDir()

	cases := []struct {
		name string
		path string
		want bool
	}{
		{"under os.TempDir", filepath.Join(tmp, "secrets"), true},
		{"deep under os.TempDir", filepath.Join(tmp, "a", "b", "c"), true},
		{"os.TempDir itself", tmp, true},
		{"dev shm", "/dev/shm/cfgms", true},
		{"run user", "/run/user/1000/cfgms", true},
		{"var lib", "/var/lib/cfgms/secrets", false},
		{"workspace", "/workspace/data/secrets", false},
		{"root relative path", "data/secrets", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isEphemeralSecretsPath(tc.path)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestIsDatabaseDSNEphemeral covers the DSN-detection helper.
func TestIsDatabaseDSNEphemeral(t *testing.T) {
	tmp := os.TempDir()

	cases := []struct {
		name string
		dsn  string
		want bool
	}{
		{"empty DSN", "", false},
		{"memory DSN", ":memory:", true},
		{"file memory URI", "file::memory:", true},
		{"file memory URI with params", "file::memory:?cache=shared", true},
		{"file tmp path", "file:" + filepath.Join(tmp, "foo.db"), true},
		{"bare tmp path", filepath.Join(tmp, "foo.db"), true},
		{"postgres DSN", "host=pg.example.com port=5432 dbname=cfgms sslmode=require", false},
		{"persistent file path", "/var/lib/cfgms/cfgms.db", false},
		{"persistent file URI", "file:/var/lib/cfgms/cfgms.db", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isDatabaseDSNEphemeral(tc.dsn)
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestResolveEphemeralPath_ResolvesDeepestExistingAncestor pins the normalisation
// the ephemeral-path guard depends on.
//
// filepath.EvalSymlinks only succeeds on a path that exists. The guard compares a
// configured secrets path against os.TempDir(); the latter always exists and so
// was always resolved, while a secrets directory that had not been created yet
// was left as written. Where the temp root is reached through a symlink (macOS
// /var/folders → /private/var/folders) or an alias (Windows 8.3 short names) the
// two sides normalised differently, the prefix comparison missed, and a
// fail-closed guard returned "not ephemeral".
//
// Resolving the deepest existing ancestor and re-appending the remainder must
// give the same answer whether or not the full path exists.
func TestResolveEphemeralPath_ResolvesDeepestExistingAncestor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevation on Windows; the Windows alias case is covered by hasPathPrefix")
	}

	realDir := filepath.Join(t.TempDir(), "real")
	require.NoError(t, os.MkdirAll(realDir, 0o750))
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(realDir, link))

	// The expectation must itself be resolved. t.TempDir() can sit under a
	// symlinked root — on macOS /var/folders/... is reached through /var, which
	// links to /private/var — so realDir as constructed is not the canonical
	// path. Asserting against the unresolved form is the same mistake the
	// production code made, and it fails on exactly the platform this test
	// exists to protect.
	wantReal, err := filepath.EvalSymlinks(realDir)
	require.NoError(t, err)

	existing := resolveEphemeralPath(link)
	assert.Equal(t, wantReal, existing, "an existing symlinked path must resolve to its target")

	// The failing case: the leaf does not exist, so EvalSymlinks fails on the
	// full path and only an ancestor is resolvable.
	notYetCreated := resolveEphemeralPath(filepath.Join(link, "a", "b", "c"))
	assert.Equal(t, filepath.Join(wantReal, "a", "b", "c"), notYetCreated,
		"a not-yet-created path must normalise the same way as an existing one")
}

// TestIsEphemeralSecretsPath_SymlinkedTempDir reproduces the platform failure on
// any host by pointing TMPDIR at a symlink, which is what macOS does natively.
// Without the deepest-existing-ancestor resolution this returns false and the
// guard fails open, allowing a controller to start with its secret store on a
// volume that is wiped on reboot.
func TestIsEphemeralSecretsPath_SymlinkedTempDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevation on Windows")
	}

	realTmp := filepath.Join(t.TempDir(), "realtmp")
	require.NoError(t, os.MkdirAll(realTmp, 0o750))
	linkTmp := filepath.Join(t.TempDir(), "linktmp")
	require.NoError(t, os.Symlink(realTmp, linkTmp))

	t.Setenv("TMPDIR", linkTmp)
	require.Equal(t, linkTmp, os.TempDir(), "test precondition: os.TempDir must follow TMPDIR")

	assert.True(t, isEphemeralSecretsPath(filepath.Join(os.TempDir(), "cfgms", "secrets")),
		"a not-yet-created secrets dir under a symlinked TMPDIR is still ephemeral")
	assert.True(t, isDatabaseDSNEphemeral(filepath.Join(os.TempDir(), "cfgms.db")),
		"a database file under a symlinked TMPDIR is still ephemeral")
	assert.False(t, isEphemeralSecretsPath("/var/lib/cfgms/secrets"),
		"a persistent path must not be misclassified once resolution changes")
}

// TestHasPathPrefix_WindowsIsCaseInsensitive covers the Windows half of the same
// fail-open class: Windows paths compare case-insensitively, so a configured
// C:\TEMP\secrets must match an os.TempDir() of C:\Temp.
func TestHasPathPrefix_WindowsIsCaseInsensitive(t *testing.T) {
	same := hasPathPrefix(`C:\TEMP\secrets`, `C:\Temp\`)
	if runtime.GOOS == "windows" {
		assert.True(t, same, "Windows path comparison must ignore case or the guard fails open")
		return
	}
	assert.False(t, same, "case folding must stay Windows-only: POSIX paths are case-sensitive")
}

// TestNewSecretStore_ClusterModeRejectsNonAtomicSwap is the fail-closed proof for
// Issue #3775: cluster mode must refuse a secret store whose compare-and-swap is not
// atomic across controller nodes.
//
// The flatfile-backed store coordinates with an OS file lock, which is real but
// node-scoped. Without this gate a cluster-mode controller would run every
// credential-issuing transition — enrolment-token spend, approved->collected,
// CLI-login collect, account revoke, the renewal claim — on a swap two nodes can both
// win, minting two client certificates for one approval. assertClusterBackendsReady
// checks only the storage provider and would not catch it.
func TestNewSecretStore_ClusterModeRejectsNonAtomicSwap(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(persistentBase, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()
	cfg.HA = &config.HAConfig{Mode: "cluster"}
	require.True(t, cfg.HA.IsClusterMode(), "fixture must actually be in cluster mode")

	_, err := NewSecretStore(cfg)
	require.Error(t, err, "cluster mode must refuse a secret store with a node-local compare-and-swap")
	assert.Contains(t, err.Error(), "atomic across nodes",
		"the error must name the missing property so an operator knows what to change")
	assert.NotContains(t, err.Error(), "refusing ephemeral secret storage",
		"the persistent path must not be what failed here")
}

// TestNewSecretStore_SingleModeAllowsFileLockedSwap is the other half of the gate:
// outside cluster mode there is no second node, so the file-locked swap is the
// correct primitive and must not be refused. A gate that rejected it everywhere
// would make the single-node flatfile deployment unstartable.
func TestNewSecretStore_SingleModeAllowsFileLockedSwap(t *testing.T) {
	persistentBase := persistentDirForGuardTest(t)
	keyPath := setupKeyFileForGuardTest(t, t.TempDir())

	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(persistentBase, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "")

	cfg := config.DefaultConfig()
	cfg.Storage = flatfileConfigForGuardTest()
	require.False(t, cfg.HA.IsClusterMode(), "default configuration must not be cluster mode")

	store, err := NewSecretStore(cfg)
	require.NoError(t, err, "single-node mode must accept the file-locked compare-and-swap")
	require.NotNil(t, store)
	assert.False(t, secretsif.CompareAndSwapIsClusterAtomic(store),
		"the store must still report honestly that its swap is not cluster-atomic")
	require.NoError(t, store.Close())
}
