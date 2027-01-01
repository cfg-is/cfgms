// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/initialization"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/pkg/cert"
	dataplaneGRPC "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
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
// state. The template's config-signing key is copied into the secrets repository
// below the controller's own data directory. A test that must prove two
// controllers hold different CA keys creates its own CA instead. Only
// provisionControllerBaseDir, which TestMain calls before any test, changes the
// environment, so tests that use the other helpers may run in parallel.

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

// provisionControllerBaseDir points ProgramData below the template directory and
// creates initialization.ControllerBaseDir() there. Called by TestMain only.
func provisionControllerBaseDir() error {
	base, err := controllerTemplateBaseDir()
	if err != nil {
		return err
	}
	if err := os.Setenv("ProgramData", filepath.Join(base, "programdata")); err != nil {
		return err
	}
	return os.MkdirAll(initialization.ControllerBaseDir(), 0o700)
}

// removeControllerTemplates deletes the templates. Called by TestMain.
func removeControllerTemplates() {
	if controllerTemplateBase.dir != "" {
		_ = os.RemoveAll(controllerTemplateBase.dir)
	}
}

// controllerTemplates caches the initializeControllerForTest templates by name,
// each the directory whose files make up the template. Each is built on first
// use, inside the test that asks for it.
var controllerTemplates = struct {
	mu    sync.Mutex
	built map[string]string
}{built: map[string]string{}}

// secretsDirName is the directory below data_dir where a controller keeps its
// secrets while CFGMS_SECRETS_REPO_PATH is not set. TestMain unsets the variable.
const secretsDirName = "secrets"

// provisionSigningIdentity runs the certificate steps of New against cfg: it
// loads the CA and mints the transport certificate and the config-signing
// identity, whose key goes to the secrets repository below cfg.DataDir. A New on
// a copy of the result adopts that identity instead of minting one.
func provisionSigningIdentity(cfg *config.Config) (err error) {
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

// preinitTemplate is the controller state PreInitControllerForTest and
// provideDataDirForTest install: root holds the CA, the init marker and the
// signing cursor, secrets the config-signing key.
var preinitTemplate struct {
	root, secrets string
}

// buildPreinitTemplate creates a CA with cert.NewManager, writes the init
// marker, and provisions the config-signing identity through New's own
// certificate steps. Called by TestMain only.
func buildPreinitTemplate() error {
	base, err := controllerTemplateBaseDir()
	if err != nil {
		return fmt.Errorf("create controller template directory: %w", err)
	}
	dir, err := os.MkdirTemp(base, "preinit-")
	if err != nil {
		return err
	}
	root := filepath.Join(dir, "build")
	caPath := filepath.Join(root, "ca")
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
	if err := provisionSigningIdentity(&config.Config{
		DataDir:     dir,
		Storage:     &config.StorageConfig{Provider: "flatfile", FlatfileRoot: filepath.Join(dir, "flatfile")},
		Certificate: &config.CertificateConfig{EnableCertManagement: true, CAPath: caPath},
	}); err != nil {
		return fmt.Errorf("provision signing identity: %w", err)
	}
	preinitTemplate.root, preinitTemplate.secrets = root, filepath.Join(dir, secretsDirName)
	return nil
}

// PreInitControllerForTest gives certPath an initialized controller CA (the CA,
// an init marker and a config-signing identity), satisfying the controller's
// first-run init guard (Story #410). caPath must be certPath/ca, the directory
// New derives from Certificate.CAPath. provideDataDirForTest, which
// newOnSeededDatabases calls, adds the signing key to the controller's secrets.
func PreInitControllerForTest(t *testing.T, certPath, caPath string) {
	t.Helper()
	require.Equal(t, filepath.Join(certPath, "ca"), filepath.Clean(caPath),
		"PreInitControllerForTest: the CA directory must be certPath/ca")
	require.NotEmpty(t, preinitTemplate.root, "PreInitControllerForTest: TestMain builds the template")
	require.NoError(t, copyTemplateTree(preinitTemplate.root, certPath), "copy controller template")
}

// provideDataDirForTest gives cfg a data directory when it names none: the
// directory of its database, or a temporary one without a database. A data
// directory without secrets gets a secrets repository that holds the signing key
// of PreInitControllerForTest. Controllers with different data directories so keep
// their secrets apart.
func provideDataDirForTest(t *testing.T, cfg *config.Config) {
	t.Helper()
	if cfg == nil {
		return
	}
	if cfg.DataDir == "" {
		if cfg.Storage != nil && cfg.Storage.SQLitePath != "" {
			cfg.DataDir = filepath.Dir(cfg.Storage.SQLitePath)
		} else {
			cfg.DataDir = t.TempDir()
		}
	}
	require.True(t, filepath.IsAbs(cfg.DataDir), "a test controller must not write below the source tree: %s", cfg.DataDir)
	secrets := filepath.Join(cfg.DataDir, secretsDirName)
	if _, err := os.Stat(secrets); err == nil {
		return
	}
	require.NotEmpty(t, preinitTemplate.secrets, "TestMain builds the template")
	require.NoError(t, copyTemplateTree(preinitTemplate.secrets, secrets), "copy controller template secrets")
}

// initializeControllerForTest leaves cfg's data root in the state `controller
// --init` (initialization.Run) leaves it, plus the config-signing identity New
// would mint on first start. One real Run per name and test binary produces the
// template; each test gets a copy. name must identify the shape of cfg: the
// same name must always come with the same configuration apart from the data
// root. Every path in cfg must lie under root, which controllerDataRootForTest
// returns, and cfg.DataDir must be set, so that the template holds its secrets.
func initializeControllerForTest(t *testing.T, name, root string, cfg *config.Config) {
	t.Helper()
	require.NotEmpty(t, cfg.DataDir, "initializeControllerForTest: cfg needs a DataDir for its secrets")
	controllerTemplates.mu.Lock()
	defer controllerTemplates.mu.Unlock()
	template, ok := controllerTemplates.built[name]
	if !ok {
		var err error
		template, err = os.MkdirTemp(initialization.ControllerBaseDir(), "template-")
		require.NoError(t, err)
		templateCfg := rebaseControllerConfig(t, cfg, root, template)
		_, err = initialization.Run(templateCfg, logging.NewNoopLogger())
		require.NoError(t, err, "initialization.Run for template %s", name)
		require.NoError(t, provisionSigningIdentity(templateCfg), "provision template certificates")
		controllerTemplates.built[name] = template
	}
	require.NoError(t, copyTemplateTree(template, root), "copy controller template")
}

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

// controllerDatabases names the SQLite files a single-node controller opens: the
// business database, which the tag store and the run store also use, the entity
// graph and the DNA reports.
type controllerDatabases struct {
	business, entityGraph, dna string
}

// controllerDatabasesOf returns where New opens its databases for cfg.
func controllerDatabasesOf(cfg *config.Config) controllerDatabases {
	return controllerDatabases{
		business:    cfg.Storage.SQLitePath,
		entityGraph: filepath.Join(filepath.Dir(cfg.Storage.SQLitePath), "entitygraph.db"),
		dna:         filepath.Join(resolveDNADataRoot(cfg), "dna-reports", "dna.db"),
	}
}

// databaseTemplate holds the databases of a controller with every table created
// and no other content, so that a test does not pay for creating them. TestMain
// builds it before any test runs, because some tests swap a registered storage
// provider.
var databaseTemplate controllerDatabases

// buildDatabaseTemplate creates the template with the code New runs to open each
// store. Called by TestMain only.
func buildDatabaseTemplate() error {
	base, err := controllerTemplateBaseDir()
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(base, "databases-")
	if err != nil {
		return err
	}
	cfg := &config.Config{Storage: &config.StorageConfig{
		Provider:     "flatfile",
		FlatfileRoot: filepath.Join(dir, "flatfile"),
		SQLitePath:   filepath.Join(dir, "cfgms.db"),
	}}
	files := controllerDatabasesOf(cfg)
	if err := createControllerDatabases(cfg); err != nil {
		return fmt.Errorf("create controller databases: %w", err)
	}
	for _, path := range []string{files.business, files.entityGraph, files.dna} {
		// The last connection to close checkpoints the write-ahead log into the
		// database file and removes it, so the file alone is the whole database.
		if _, err := os.Stat(path); err != nil {
			return err
		}
		if _, err := os.Stat(path + "-wal"); !os.IsNotExist(err) {
			return fmt.Errorf("template %s still has a write-ahead log", path)
		}
	}
	databaseTemplate = files
	return nil
}

// createControllerDatabases opens and closes each store of cfg once.
func createControllerDatabases(cfg *config.Config) error {
	ctx, logger := context.Background(), logging.NewNoopLogger()
	manager, err := interfaces.CreateOSSStorageManager(cfg.Storage.FlatfileRoot, cfg.Storage.SQLitePath)
	if err != nil {
		return err
	}
	if err := manager.Close(); err != nil {
		return err
	}
	tags := initializeLocalTagStore(ctx, cfg, logger)
	if tags == nil {
		return errors.New("the tag store did not open")
	}
	if err := tags.Close(); err != nil {
		return err
	}
	runs, err := controllerrun.NewRunStoreSQLFromDSN(cfg.Storage.SQLitePath)
	if err != nil {
		return err
	}
	if err := errors.Join(runs.Init(ctx), runs.Close()); err != nil {
		return err
	}
	graph, err := initializeEntityGraphProvider(cfg, logger, nil)
	if err != nil {
		return err
	}
	if err := graph.Close(); err != nil {
		return err
	}
	var opened openedStoreList
	dna := newDNAStorageManager(cfg, logger, false, &opened)
	if dna == nil {
		return errors.New("the DNA storage did not open")
	}
	return dna.Close()
}

// seedDatabasesForTest gives the databases of a single-node controller their
// tables before New first opens them, so New takes the path of a controller that
// starts on existing databases instead of creating every table. A file that
// already exists is left as it is. Tests that are about creating a schema live
// with the store that owns it.
func seedDatabasesForTest(t *testing.T, cfg *config.Config) {
	t.Helper()
	if cfg == nil || cfg.Storage == nil || cfg.Storage.Provider != "flatfile" || cfg.Storage.SQLitePath == "" {
		return
	}
	require.True(t, filepath.IsAbs(cfg.Storage.SQLitePath), "a test controller must not write below the source tree: %s", cfg.Storage.SQLitePath)
	from, to := databaseTemplate, controllerDatabasesOf(cfg)
	require.NotEmpty(t, from.business, "TestMain builds the database template")
	copyDatabaseForTest(t, from.business, to.business)
	copyDatabaseForTest(t, from.entityGraph, to.entityGraph)
	copyDatabaseForTest(t, from.dna, to.dna)
}

// useOwnDataPlaneProvider gives srv a gRPC data plane provider of its own. The
// registry New takes the provider from holds one for the process, because a
// controller process runs one controller. A test that starts a controller with a
// transport while another test runs one calls this before Start.
func useOwnDataPlaneProvider(srv *Server) {
	srv.dataPlaneProvider = dataplaneGRPC.New()
}

func copyDatabaseForTest(t *testing.T, from, to string) {
	t.Helper()
	if _, err := os.Stat(to); err == nil {
		return
	}
	data, err := os.ReadFile(from)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(to), 0o700))
	require.NoError(t, os.WriteFile(to, data, 0o600))
}

// newOnSeededDatabases is New on databases that already hold their tables
// (seedDatabasesForTest) and on a data directory of the test's own
// (provideDataDirForTest).
func newOnSeededDatabases(t *testing.T, cfg *config.Config, logger logging.Logger) (*Server, error) {
	t.Helper()
	provideDataDirForTest(t, cfg)
	seedDatabasesForTest(t, cfg)
	return New(cfg, logger)
}
