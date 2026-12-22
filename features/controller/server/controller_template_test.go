// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/initialization"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
)

// Controller key material is generated once per test binary and copied into each
// test. RSA key generation under the race detector costs seconds per key, and a
// controller with certificate management mints a CA and a 4096-bit config-signing
// identity, so generating them in every test made this package the slowest
// binary of the controller-core group (Issue #6672). Every template is produced
// at test time by the real code (cert.NewManager, initialization.Run and the
// signing-identity bootstrap of New), and every test gets its own copy of the
// files: its own CA directory, certificate store, signing cursor and revocation
// state. The template's config-signing key is copied into the secrets
// repository the test uses (by default the binary-wide one TestMain provisions);
// a test that rotates or revokes signing material makes a new serial or changes
// its own copies, never the shared key. A test that must prove two controllers
// hold different CA keys creates its own CA instead. No helper here changes the
// environment, so tests that use them may run in parallel.

// controllerTemplateBase holds every template of this test binary. TestMain
// removes it after the run.
var controllerTemplateBase struct {
	once sync.Once
	dir  string
	err  error
}

func controllerTemplateBaseDir() (string, error) {
	controllerTemplateBase.once.Do(func() {
		controllerTemplateBase.dir, controllerTemplateBase.err = os.MkdirTemp("", "cfgms-server-templates-")
	})
	return controllerTemplateBase.dir, controllerTemplateBase.err
}

func controllerTemplateDir(t *testing.T) string {
	t.Helper()
	dir, err := controllerTemplateBaseDir()
	require.NoError(t, err, "create controller template directory")
	return dir
}

// removeControllerTemplates deletes the templates. Called by TestMain.
func removeControllerTemplates() {
	if controllerTemplateBase.dir != "" {
		_ = os.RemoveAll(controllerTemplateBase.dir)
	}
}

// controllerTemplate is one generated controller state: the files under root
// and the secrets repository that holds its config-signing key.
type controllerTemplate struct {
	root    string
	secrets string

	mu          sync.Mutex
	installedIn map[string]bool // secrets repositories that already hold the key
}

// controllerTemplates caches the initializeControllerForTest templates by name.
// Each is built on first use, inside the test that asks for it; the build sets
// environment variables, so those tests cannot run in parallel.
var controllerTemplates = struct {
	mu    sync.Mutex
	built map[string]*controllerTemplate
}{built: map[string]*controllerTemplate{}}

// controllerTemplateFor returns the initializeControllerForTest template called
// name, building it with build the first time. build receives a fresh directory
// of its own and returns the root whose files make up the template. It runs
// while CFGMS_SECRETS_REPO_PATH names the template's secrets directory, so the
// secrets it provisions land there. A failed build fails the test that asked for it; nothing half-built is
// kept.
func controllerTemplateFor(t *testing.T, name string, build func(t *testing.T, dir string) (root string)) *controllerTemplate {
	t.Helper()
	controllerTemplates.mu.Lock()
	defer controllerTemplates.mu.Unlock()
	if tmpl, ok := controllerTemplates.built[name]; ok {
		return tmpl
	}

	dir, err := os.MkdirTemp(controllerTemplateDir(t), name+"-")
	require.NoError(t, err)
	secrets := filepath.Join(dir, "secrets")
	require.NoError(t, os.MkdirAll(secrets, 0o700))

	// The calling test gets its own value back as soon as the build is done.
	testRepo := os.Getenv("CFGMS_SECRETS_REPO_PATH")
	t.Setenv("CFGMS_SECRETS_REPO_PATH", secrets)
	failedBefore := t.Failed()
	root := build(t, filepath.Join(dir, "build"))
	t.Setenv("CFGMS_SECRETS_REPO_PATH", testRepo)
	if !failedBefore && t.Failed() {
		t.FailNow()
	}
	tmpl := &controllerTemplate{root: root, secrets: secrets, installedIn: map[string]bool{}}
	controllerTemplates.built[name] = tmpl
	return tmpl
}

// install copies the template's files into root and its secrets into the
// secrets repository CFGMS_SECRETS_REPO_PATH names, where New looks for the
// signing key. A test that points CFGMS_SECRETS_REPO_PATH elsewhere must do so
// before this call.
func (tmpl *controllerTemplate) install(t *testing.T, root string) {
	t.Helper()
	require.NoError(t, copyTemplateTree(tmpl.root, root), "copy controller template")
	repo := os.Getenv("CFGMS_SECRETS_REPO_PATH")
	require.NotEmpty(t, repo, "controller template: CFGMS_SECRETS_REPO_PATH is empty, so the signing key has nowhere to go")
	require.NoError(t, tmpl.installSecrets(repo), "copy controller template secrets")
}

// installSecrets copies the template's secrets into repo once per repository:
// every copy of a template carries the same files. copyTemplateTree is not
// atomic, so a repository that parallel tests read must get its copy before
// they run, as TestMain does for the preinit template. TestMain installs the preinit
// template into the binary-wide repository before any test runs, so parallel
// tests only read that key.
func (tmpl *controllerTemplate) installSecrets(repo string) error {
	tmpl.mu.Lock()
	defer tmpl.mu.Unlock()
	if tmpl.installedIn[repo] {
		return nil
	}
	if err := copyTemplateTree(tmpl.secrets, repo); err != nil {
		return err
	}
	tmpl.installedIn[repo] = true
	return nil
}

// provisionSigningIdentity runs the certificate steps of New against cfg: it
// loads the CA and mints the transport certificate and the config-signing
// identity, whose key goes to the secrets repository CFGMS_SECRETS_REPO_PATH
// names. A New on a copy of the result adopts that identity instead of minting
// one.
func provisionSigningIdentity(t *testing.T, cfg *config.Config) {
	t.Helper()
	require.NoError(t, provisionSigningIdentityErr(cfg), "provision template certificates")
}

func provisionSigningIdentityErr(cfg *config.Config) (err error) {
	logger := logging.NewNoopLogger()
	manager, err := loadExistingCertificateManager(cfg, nil, logger)
	if err != nil {
		return fmt.Errorf("load template CA: %w", err)
	}
	defer func() {
		if closeErr := manager.Close(); err == nil {
			err = closeErr
		}
	}()
	return ensureSeparatedCertificates(cfg, logger, manager)
}

// copyTemplateTree copies every directory and regular file under src to dst,
// keeping permission bits. Existing files in dst are overwritten; other files
// in dst are left alone.
func copyTemplateTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(target, info.Mode().Perm())
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path) // #nosec G304 -- path comes from walking the test's own template directory
			if err != nil {
				return err
			}
			return os.WriteFile(target, data, info.Mode().Perm())
		default:
			return fmt.Errorf("controller template holds a non-regular file: %s", rel)
		}
	})
}

// preinitTemplate is the controller state PreInitControllerForTest installs.
// TestMain builds it (buildPreinitTemplate) before any test runs, because the
// build points CFGMS_SECRETS_REPO_PATH at the template for a moment and a test
// that changes the environment cannot run in parallel.
var preinitTemplate *controllerTemplate

// buildPreinitTemplate creates a CA with cert.NewManager, writes the init
// marker, and provisions the config-signing identity through New's own
// certificate steps. Called by TestMain only.
func buildPreinitTemplate() (err error) {
	base, err := controllerTemplateBaseDir()
	if err != nil {
		return fmt.Errorf("create controller template directory: %w", err)
	}
	dir, err := os.MkdirTemp(base, "preinit-")
	if err != nil {
		return err
	}
	secrets := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(secrets, 0o700); err != nil {
		return err
	}
	root := filepath.Join(dir, "build")
	caPath := filepath.Join(root, "ca")

	previous, hadPrevious := os.LookupEnv("CFGMS_SECRETS_REPO_PATH")
	if err := os.Setenv("CFGMS_SECRETS_REPO_PATH", secrets); err != nil {
		return err
	}
	defer func() {
		var restoreErr error
		if hadPrevious {
			restoreErr = os.Setenv("CFGMS_SECRETS_REPO_PATH", previous)
		} else {
			restoreErr = os.Unsetenv("CFGMS_SECRETS_REPO_PATH")
		}
		if err == nil {
			err = restoreErr
		}
	}()

	if _, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: root,
		CAConfig: &cert.CAConfig{
			Organization: "Test Org",
			Country:      "US",
			ValidityDays: 3650,
		},
	}); err != nil {
		return fmt.Errorf("create CA: %w", err)
	}
	if err := initialization.CreateLegacyMarker(caPath); err != nil {
		return fmt.Errorf("write init marker: %w", err)
	}
	if err := provisionSigningIdentityErr(&config.Config{
		Storage:     &config.StorageConfig{Provider: "flatfile", FlatfileRoot: filepath.Join(root, "flatfile")},
		Certificate: &config.CertificateConfig{EnableCertManagement: true, CAPath: caPath},
	}); err != nil {
		return fmt.Errorf("provision signing identity: %w", err)
	}
	// The template's flatfile store only served the provisioning above.
	if err := os.RemoveAll(filepath.Join(root, "flatfile")); err != nil {
		return err
	}
	preinitTemplate = &controllerTemplate{root: root, secrets: secrets, installedIn: map[string]bool{}}
	return nil
}

// PreInitControllerForTest gives certPath an initialized controller CA (the CA,
// an init marker and a config-signing identity), satisfying the controller's
// first-run init guard (Story #410). caPath must be certPath/ca, the directory
// New derives from Certificate.CAPath. The signing key is copied into the
// secrets repository CFGMS_SECRETS_REPO_PATH names, so a test that points it
// elsewhere must do so before this call, or New finds a signing cursor whose key
// it cannot resolve and fails. It does not change the environment, so a test
// that calls it may run in parallel.
func PreInitControllerForTest(t *testing.T, certPath, caPath string) {
	t.Helper()
	require.Equal(t, filepath.Join(certPath, "ca"), filepath.Clean(caPath),
		"PreInitControllerForTest: the CA directory must be certPath/ca")
	require.NotNil(t, preinitTemplate, "PreInitControllerForTest: TestMain builds the template")
	preinitTemplate.install(t, certPath)
}

// initializeControllerForTest leaves cfg's data root in the state `controller
// --init` (initialization.Run) leaves it, plus the config-signing identity New
// would mint on first start. One real Run per name and test binary produces the
// template; each test gets a copy. name must identify the shape of cfg: the
// same name must always come with the same configuration apart from the data
// root. Every path in cfg must lie under root, and root must be the controller
// base directory (controllerDataRootForTest), because initialization.Run refuses
// data directories outside it on Windows.
func initializeControllerForTest(t *testing.T, name, root string, cfg *config.Config) {
	t.Helper()
	tmpl := controllerTemplateFor(t, "init-"+name, func(t *testing.T, dir string) string {
		// Run the template under a base directory of its own, then give the
		// test its own base directory back.
		testProgramData := os.Getenv("ProgramData")
		t.Setenv("ProgramData", filepath.Join(dir, "programdata"))
		defer t.Setenv("ProgramData", testProgramData)
		templateRoot := initialization.ControllerBaseDir()
		require.NoError(t, os.MkdirAll(templateRoot, 0o700))

		templateCfg := rebaseControllerConfig(t, cfg, root, templateRoot)
		_, err := initialization.Run(templateCfg, logging.NewNoopLogger())
		require.NoError(t, err, "initialization.Run for template %s", name)
		provisionSigningIdentity(t, templateCfg)
		return templateRoot
	})
	// An initialized template's secrets also hold the admin account that
	// initialization.Run binds to the template's admin certificate, under a
	// fixed name. Copies of two templates in one repository would overwrite each
	// other's account, so a test that still uses the binary-wide repository gets
	// one of its own. These tests change the environment anyway (the template
	// build above), so they never run in parallel.
	if os.Getenv("CFGMS_SECRETS_REPO_PATH") == binaryWideSecretsRepo {
		t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	}
	tmpl.install(t, root)
}

// binaryWideSecretsRepo is the secrets repository TestMain provisions for the
// whole test binary.
var binaryWideSecretsRepo string

// rebaseControllerConfig returns a copy of cfg whose data paths lie under
// newRoot instead of oldRoot. It fails the test for a data path outside oldRoot,
// which a copied template could not carry.
func rebaseControllerConfig(t *testing.T, cfg *config.Config, oldRoot, newRoot string) *config.Config {
	t.Helper()
	rebase := func(p string) string {
		if p == "" {
			return p
		}
		rel, err := filepath.Rel(oldRoot, p)
		require.NoError(t, err)
		require.False(t, rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)),
			"controller template: path %s is outside the data root %s", p, oldRoot)
		return filepath.Join(newRoot, rel)
	}
	out := *cfg
	out.CertPath = rebase(cfg.CertPath)
	out.DataDir = rebase(cfg.DataDir)
	out.AdminBundlePath = rebase(cfg.AdminBundlePath)
	if cfg.Storage != nil {
		storage := *cfg.Storage
		storage.FlatfileRoot = rebase(storage.FlatfileRoot)
		storage.SQLitePath = rebase(storage.SQLitePath)
		out.Storage = &storage
	}
	if cfg.Certificate != nil {
		certificate := *cfg.Certificate
		certificate.CAPath = rebase(certificate.CAPath)
		out.Certificate = &certificate
	}
	return &out
}

// sqliteSchemaTemplate is a database file holding the schema the SQLite storage
// provider creates on first open, and nothing else. It is built once per test
// binary by the real provider. Creating that schema is most of what New spends
// on storage under the race detector, and it is the same for every test.
var sqliteSchemaTemplate struct {
	mu   sync.Mutex
	path string
}

func sqliteSchemaTemplatePath(t *testing.T) string {
	t.Helper()
	sqliteSchemaTemplate.mu.Lock()
	defer sqliteSchemaTemplate.mu.Unlock()
	if sqliteSchemaTemplate.path != "" {
		return sqliteSchemaTemplate.path
	}

	dir, err := os.MkdirTemp(controllerTemplateDir(t), "sqlite-schema-")
	require.NoError(t, err)
	path := filepath.Join(dir, "schema.db")
	provider, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err, "the sqlite storage provider is registered")
	store, err := provider.CreateTenantStore(map[string]interface{}{"path": path})
	require.NoError(t, err, "create the SQLite schema template")
	closer, ok := store.(io.Closer)
	require.True(t, ok, "the SQLite tenant store can be closed")
	require.NoError(t, closer.Close())
	// The last connection to close checkpoints the write-ahead log into the
	// database file and removes it, so the file alone is the whole database.
	_, err = os.Stat(path + "-wal")
	require.True(t, os.IsNotExist(err), "the SQLite schema template still has a write-ahead log")

	sqliteSchemaTemplate.path = path
	return path
}

// seedSQLiteSchemaForTest gives a test's SQLite database path the provider's
// schema before New first opens it, so New takes the path of a controller that
// restarts on its database instead of creating every table. A path that already
// exists is left as it is. Tests that are about creating the schema itself live
// with the provider, in pkg/storage/providers/sqlite.
func seedSQLiteSchemaForTest(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		return
	}
	data, err := os.ReadFile(sqliteSchemaTemplatePath(t))
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, data, 0o600))
}
