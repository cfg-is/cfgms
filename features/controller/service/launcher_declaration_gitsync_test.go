// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/gitsync"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil"
)

var _ gitsync.DocumentGuard = LauncherDeclarationGuard{}

// gitSyncFixture is a real git origin, a real config store and a real syncer
// that carries the real document guard.
type gitSyncFixture struct {
	t        *testing.T
	store    cfgconfig.ConfigStore
	syncer   *gitsync.Syncer
	bindings *gitsync.BindingStore
	binding  gitsync.ScopeBinding
	audit    *audit.Manager
	work     string
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	out, err := testutil.GitCommand(t, dir, args...).CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
}

// newGitSyncFixture creates an origin holding files and a syncer bound to
// tenant/namespace with the document guard the controller wires.
func newGitSyncFixture(t *testing.T, tenant, namespace string, files map[string]string) *gitSyncFixture {
	t.Helper()
	return newGitSyncFixtureOn(t, pkgtesting.SetupTestStorage(t).GetConfigStore(), tenant, namespace, files)
}

// newGitSyncFixtureOn is newGitSyncFixture over an existing config store. opts are
// applied after the fixture's own (a WithDocumentGuard among them replaces the guard).
func newGitSyncFixtureOn(t *testing.T, store cfgconfig.ConfigStore, tenant, namespace string, files map[string]string, opts ...gitsync.Option) *gitSyncFixture {
	t.Helper()
	testutil.IsolateGitEnv(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found in PATH; skipping test that requires real git")
	}
	root := t.TempDir()
	src := filepath.Join(root, "src")
	bare := filepath.Join(root, "bare")
	work := filepath.Join(root, "work")
	require.NoError(t, os.MkdirAll(src, 0750))
	gitRun(t, src, "init", "-b", "main")
	gitRun(t, src, "-c", "user.name=test", "-c", "user.email=test@test.com", "commit", "--allow-empty", "-m", "initial")
	gitRun(t, root, "clone", "--bare", src, bare)
	gitRun(t, root, "clone", bare, work)

	auditManager := pkgtesting.SetupTestAuditManager(t)
	bindings, err := gitsync.NewBindingStore(filepath.Join(root, "data"))
	require.NoError(t, err)
	syncer, err := gitsync.NewSyncer(store, bindings, filepath.Join(root, "repos"), logging.ForComponent("gitsync-guard-test"),
		append([]gitsync.Option{gitsync.WithAuditManager(auditManager), gitsync.WithDocumentGuard(GitSyncGuard{})}, opts...)...)
	require.NoError(t, err)
	binding := gitsync.ScopeBinding{TenantPath: tenant, Namespace: namespace, OriginURL: bare, Branch: "main"}
	require.NoError(t, bindings.Add(binding))

	f := &gitSyncFixture{t: t, store: store, syncer: syncer, bindings: bindings, binding: binding, audit: auditManager, work: work}
	if len(files) > 0 {
		f.push(files)
	}
	return f
}

func (f *gitSyncFixture) commitAndPush(msg string) {
	f.t.Helper()
	gitRun(f.t, f.work, "-c", "user.name=test", "-c", "user.email=test@test.com", "commit", "--allow-empty", "-m", msg)
	gitRun(f.t, f.work, "push", "origin", "main")
}

func (f *gitSyncFixture) push(files map[string]string) {
	f.t.Helper()
	for name, content := range files {
		require.NoError(f.t, os.WriteFile(filepath.Join(f.work, name), []byte(content), 0640))
		gitRun(f.t, f.work, "add", name)
	}
	f.commitAndPush("update files")
}

func (f *gitSyncFixture) remove(names ...string) {
	f.t.Helper()
	for _, name := range names {
		gitRun(f.t, f.work, "rm", "-q", name)
	}
	f.commitAndPush("remove files")
}

func (f *gitSyncFixture) sync() {
	f.t.Helper()
	require.NoError(f.t, f.syncer.TriggerSync(context.Background(), f.binding))
}

func (f *gitSyncFixture) key(name string) *cfgconfig.ConfigKey {
	return &cfgconfig.ConfigKey{TenantID: f.binding.TenantPath, Namespace: f.binding.Namespace, Name: name}
}

func (f *gitSyncFixture) entry(name string) *cfgconfig.ConfigEntry {
	f.t.Helper()
	e, err := f.store.GetConfig(context.Background(), f.key(name))
	require.NoError(f.t, err, "config %s", name)
	return e
}

func (f *gitSyncFixture) requireNotStored(name string) {
	f.t.Helper()
	_, err := f.store.GetConfig(context.Background(), f.key(name))
	require.ErrorIs(f.t, err, cfgconfig.ErrConfigNotFound, "config %s", name)
}

func (f *gitSyncFixture) parsed(name string) *stewardtypes.StewardConfig {
	f.t.Helper()
	cfg := &stewardtypes.StewardConfig{}
	require.NoError(f.t, yaml.Unmarshal(f.entry(name).Data, cfg))
	return cfg
}

func (f *gitSyncFixture) declaration(name string) launcherDeclaration {
	f.t.Helper()
	return launcherDeclarationOf(f.parsed(name))
}

// routeDeclare writes a launcher declaration the way the launcher rollout routes do:
// an atomic read-modify-write of the stored document that keeps every other field.
func (f *gitSyncFixture) routeDeclare(name, version string, allowDowngrade bool) {
	f.t.Helper()
	require.NoError(f.t, routeDeclare(f.store, f.key(name), version, allowDowngrade))
}

func routeDeclare(store cfgconfig.ConfigStore, key *cfgconfig.ConfigKey, version string, allowDowngrade bool) error {
	return cfgconfig.AtomicUpdate(context.Background(), store, key, func(current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
		return declaredEntry(current, version, allowDowngrade)
	})
}

// declaredEntry is the entry a launcher rollout route stores in place of current: the
// stored document with the declaration set and every other field kept.
func declaredEntry(current *cfgconfig.ConfigEntry, version string, allowDowngrade bool) (*cfgconfig.ConfigEntry, error) {
	cfg := &stewardtypes.StewardConfig{}
	if current != nil {
		if err := yaml.Unmarshal(current.Data, cfg); err != nil {
			return nil, err
		}
	}
	cfg.Steward.Upgrade.DesiredLauncherVersion = version
	cfg.Steward.Upgrade.AllowLauncherDowngrade = allowDowngrade
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return &cfgconfig.ConfigEntry{Data: data, Format: cfgconfig.ConfigFormatYAML, Source: "launcher-rollout-admin"}, nil
}

func (f *gitSyncFixture) status() gitsync.ScopeStatus {
	f.t.Helper()
	for _, st := range f.syncer.Status() {
		if st.TenantPath == f.binding.TenantPath && st.Namespace == f.binding.Namespace {
			return st
		}
	}
	f.t.Fatalf("no status for scope %s/%s", f.binding.TenantPath, f.binding.Namespace)
	return gitsync.ScopeStatus{}
}

func (f *gitSyncFixture) refused() map[string]string {
	f.t.Helper()
	out := map[string]string{}
	for _, st := range f.syncer.Status() {
		if st.TenantPath == f.binding.TenantPath && st.Namespace == f.binding.Namespace {
			for _, r := range st.Refused {
				out[r.Name] = r.Reason
			}
		}
	}
	return out
}

func (f *gitSyncFixture) auditActions(action string) []string {
	f.t.Helper()
	ctx := context.Background()
	require.NoError(f.t, f.audit.Flush(ctx))
	entries, err := f.audit.QueryEntries(ctx, &business.AuditFilter{TenantID: f.binding.TenantPath, Actions: []string{action}})
	require.NoError(f.t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.ResourceID)
	}
	return names
}

const stewardDocNoDeclaration = "# managed in git\nsteward:\n  id: s1\n  upgrade:\n    desired_version: v0.9.0\nmodules:\n  file: v1.0.0\ncustom_field: kept\n"

func stewardDocWithDeclaration(version string, allowDowngrade bool) string {
	doc := "steward:\n  id: s1\n  upgrade:\n    desired_launcher_version: " + version + "\n"
	if allowDowngrade {
		doc += "    allow_launcher_downgrade: true\n"
	}
	return doc + "modules:\n  file: v2.0.0\n"
}

// A repo document that sets, changes or downgrade-authorizes a launcher declaration is
// refused: the stored document stays as it was, the refusal is reported (status, audit)
// and every other file of the same sync is stored.
func TestGitSyncLauncherGuard_RefusesSetChangeAndDowngrade(t *testing.T) {
	cases := []struct {
		name     string
		declared string // declared through the route before the repo change; "" = none
		repoDoc  string
	}{
		{name: "set", declared: "", repoDoc: stewardDocWithDeclaration("v2.0.0", false)},
		{name: "change", declared: "v1.0.0", repoDoc: stewardDocWithDeclaration("v2.0.0", false)},
		{name: "downgrade authorization", declared: "v1.0.0", repoDoc: stewardDocWithDeclaration("v1.0.0", true)},
		{name: "downgrade authorization alone", declared: "v1.0.0", repoDoc: "steward:\n  upgrade:\n    allow_launcher_downgrade: true\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{"s1.yaml": stewardDocNoDeclaration, "s2.yaml": "steward:\n  id: s2\n"})
			f.sync()
			if tc.declared != "" {
				f.routeDeclare("s1", tc.declared, false)
			}
			before := f.entry("s1")

			f.push(map[string]string{"s1.yaml": tc.repoDoc, "s2.yaml": "steward:\n  id: s2-changed\n"})
			f.sync()

			after := f.entry("s1")
			assert.Equal(t, string(before.Data), string(after.Data), "the refused document must not replace the stored one")
			assert.Equal(t, before.Source, after.Source)
			assert.Equal(t, launcherDeclaration{version: tc.declared}, f.declaration("s1"))
			assert.Equal(t, "s2-changed", f.parsed("s2").Steward.ID, "other files of the sync are stored")
			assert.Contains(t, f.refused()["s1"], "launcher rollout API")
			assert.Equal(t, []string{"s1"}, f.auditActions("git_sync_config_refused"))
			st := f.status()
			assert.Equal(t, gitsync.SyncStateIdle, st.State)
			assert.Equal(t, "gitsync: 1 config document(s) refused and kept at their stored content: s1", st.LastError,
				"a sync that refused a document does not look clean")
			assert.NotEmpty(t, st.LastSyncedSHA)

			// A later sync of another commit does not prune the refused file's entry.
			f.push(map[string]string{"s2.yaml": "steward:\n  id: s2-again\n"})
			f.sync()
			assert.Equal(t, string(before.Data), string(f.entry("s1").Data))
		})
	}
}

// A repo document that sets a declaration under a name nothing is stored at yet is
// refused and nothing is stored.
func TestGitSyncLauncherGuard_RefusesDeclarationOnFirstImport(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{
		"s1.yaml": stewardDocWithDeclaration("v2.0.0", false),
		"s2.yaml": "steward:\n  id: s2\n",
	})
	f.sync()
	_, err := f.store.GetConfig(context.Background(), f.key("s1"))
	assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound)
	assert.Equal(t, "s2", f.parsed("s2").Steward.ID)
	assert.Contains(t, f.refused(), "s1")
}

// A repo document whose declaration equals the stored one is stored.
func TestGitSyncLauncherGuard_AcceptsEqualDeclaration(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{"s1.yaml": stewardDocNoDeclaration})
	f.sync()
	f.routeDeclare("s1", "v1.0.0", true)

	f.push(map[string]string{"s1.yaml": stewardDocWithDeclaration("v1.0.0", true)})
	f.sync()

	assert.Equal(t, stewardDocWithDeclaration("v1.0.0", true), string(f.entry("s1").Data), "an equal declaration stores the repo bytes as they are")
	assert.Equal(t, "v2.0.0", f.parsed("s1").Modules["file"])
	assert.Empty(t, f.refused())
}

// A declaration made through the route survives a following sync of a document that
// does not mention it (erase by omission): the repo content is stored with the
// declaration carried in, and the rest of the document is kept as written.
func TestGitSyncLauncherGuard_CarriesRouteDeclarationThroughSync(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{"s1.yaml": "steward:\n  id: s1\n"})
	f.sync()
	f.routeDeclare("s1", "v1.0.0", true)

	f.push(map[string]string{"s1.yaml": stewardDocNoDeclaration})
	f.sync()

	e := f.entry("s1")
	assert.True(t, strings.HasPrefix(e.Source, "git-sync:"), e.Source)
	cfg := f.parsed("s1")
	assert.Equal(t, launcherDeclaration{version: "v1.0.0", allowDowngrade: true}, launcherDeclarationOf(cfg))
	assert.Equal(t, "v0.9.0", cfg.Steward.Upgrade.DesiredVersion)
	assert.Equal(t, "v1.0.0", cfg.Modules["file"])
	assert.Contains(t, string(e.Data), "# managed in git")
	assert.Contains(t, string(e.Data), "custom_field: kept")
	assert.Empty(t, f.refused())

	// An explicit empty value is "not set" too: carried, not refused.
	f.push(map[string]string{"s1.yaml": "steward:\n  id: s1\n  upgrade:\n    desired_launcher_version: \"\"\n"})
	f.sync()
	assert.Equal(t, launcherDeclaration{version: "v1.0.0", allowDowngrade: true}, f.declaration("s1"))
}

// A JSON repo document has the declaration carried in too; the stored document is YAML.
func TestGitSyncLauncherGuard_CarriesIntoJSONDocument(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{"s1.json": `{"steward": {"id": "s1"}}`})
	f.sync()
	f.routeDeclare("s1", "v1.0.0", false)

	f.push(map[string]string{"s1.json": `{"steward": {"id": "s1", "upgrade": {"desired_version": "v0.9.1"}}, "modules": {"file": "v3.0.0"}}`})
	f.sync()

	e := f.entry("s1")
	assert.Equal(t, cfgconfig.ConfigFormatYAML, e.Format)
	cfg := f.parsed("s1")
	assert.Equal(t, "v1.0.0", cfg.Steward.Upgrade.DesiredLauncherVersion)
	assert.Equal(t, "v0.9.1", cfg.Steward.Upgrade.DesiredVersion)
	assert.Equal(t, "v3.0.0", cfg.Modules["file"])
}

// Removing a file whose stored document declares a launcher keeps the declaration: the
// entry is replaced by a document holding only the declaration, which later syncs leave
// alone. A removed file without a declaration is deleted as before.
func TestGitSyncLauncherGuard_PruneKeepsDeclaration(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{
		"s1.yaml": stewardDocNoDeclaration,
		"s2.yaml": "steward:\n  id: s2\n",
		"s3.yaml": "steward:\n  id: s3\n",
	})
	f.sync()
	f.routeDeclare("s1", "v1.0.0", true)
	// A sync carries the declaration into a git-sync entry first, so the prune sees it.
	f.push(map[string]string{"s1.yaml": stewardDocNoDeclaration + "# touched\n"})
	f.sync()
	require.True(t, strings.HasPrefix(f.entry("s1").Source, "git-sync:"))

	f.remove("s1.yaml", "s2.yaml")
	f.sync()

	retained := f.entry("s1")
	assert.Equal(t, LauncherDeclarationRetainedSource, retained.Source)
	cfg := f.parsed("s1")
	assert.Equal(t, launcherDeclaration{version: "v1.0.0", allowDowngrade: true}, launcherDeclarationOf(cfg))
	want := &stewardtypes.StewardConfig{}
	want.Steward.Upgrade.DesiredLauncherVersion = "v1.0.0"
	want.Steward.Upgrade.AllowLauncherDowngrade = true
	assert.Equal(t, want, cfg, "the rest of the removed document stops applying")
	_, err := f.store.GetConfig(context.Background(), f.key("s2"))
	assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound, "a removed document without a declaration is deleted")
	assert.Equal(t, []string{"s1"}, f.auditActions("git_sync_config_retained"))
	assert.Equal(t, []string{"s2"}, f.auditActions("git_sync_config_pruned"))

	// A later sync leaves the retained declaration alone.
	f.push(map[string]string{"s3.yaml": "steward:\n  id: s3-changed\n"})
	f.sync()
	assert.Equal(t, string(retained.Data), string(f.entry("s1").Data))

	// Putting the file back stores it again, with the declaration carried in.
	f.push(map[string]string{"s1.yaml": stewardDocNoDeclaration})
	f.sync()
	assert.True(t, strings.HasPrefix(f.entry("s1").Source, "git-sync:"))
	assert.Equal(t, launcherDeclaration{version: "v1.0.0", allowDowngrade: true}, f.declaration("s1"))
	assert.Equal(t, "v1.0.0", f.parsed("s1").Modules["file"])
}

// A document without launcher fields, with no declaration stored, is stored exactly as
// git sync stored it before the guard: the repo bytes, the same Source, and pruned on
// removal.
func TestGitSyncLauncherGuard_DocumentWithoutDeclarationUnchanged(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{"s1.yaml": stewardDocNoDeclaration, "notes.json": `{"a": 1}`})
	f.sync()
	e := f.entry("s1")
	assert.Equal(t, stewardDocNoDeclaration, string(e.Data))
	assert.Equal(t, cfgconfig.ConfigFormatYAML, e.Format)
	head, err := testutil.GitCommand(t, f.work, "rev-parse", "HEAD").Output()
	require.NoError(t, err)
	// The origin is a local path, as in the pkg/gitsync tests (which run on Windows too);
	// the Source carries it sanitized, the way the syncer writes it on every OS.
	assert.Equal(t, "git-sync:"+logging.SanitizeLogValue(f.binding.OriginURL)+"@"+strings.TrimSpace(string(head))[:8], e.Source)
	assert.Equal(t, `{"a": 1}`, string(f.entry("notes").Data))
	assert.Equal(t, cfgconfig.ConfigFormatJSON, f.entry("notes").Format)

	f.remove("s1.yaml")
	f.sync()
	_, err = f.store.GetConfig(context.Background(), f.key("s1"))
	assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound)
	assert.Empty(t, f.refused())
}

// A repo document that does not parse is stored as before when nothing is declared, and
// refused when storing it would drop a stored declaration.
func TestGitSyncLauncherGuard_UnparsableDocument(t *testing.T) {
	const broken = "steward: [unclosed\n"
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{"s1.yaml": broken, "s2.yaml": "steward:\n  id: s2\n"})
	f.sync()
	assert.Equal(t, broken, string(f.entry("s1").Data))

	f.routeDeclare("s2", "v1.0.0", false)
	f.push(map[string]string{"s2.yaml": broken})
	f.sync()
	assert.Equal(t, launcherDeclaration{version: "v1.0.0"}, f.declaration("s2"))
	assert.Contains(t, f.refused()["s2"], "does not parse")
}

// A file refused once is imported again with the next commit after the declaration has
// changed: here, after a halt through the route clears it. Until then every sync keeps
// reporting it.
func TestGitSyncLauncherGuard_RefusedFileImportedAfterHalt(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{"s1.yaml": stewardDocNoDeclaration})
	f.sync()
	f.routeDeclare("s1", "v1.0.0", false)

	f.push(map[string]string{"s1.yaml": "steward:\n  id: s1\n  upgrade:\n    desired_launcher_version: v1.0.0\n  converge_interval: 5m\n"})
	f.sync()
	assert.Empty(t, f.refused(), "an equal declaration is accepted")
	assert.Empty(t, f.status().LastError)

	f.routeDeclare("s1", "", false) // halt
	f.sync()                        // same commit: nothing is imported, nothing is refused yet
	f.push(map[string]string{"other.yaml": "a: 1\n"})
	f.sync()
	assert.Contains(t, f.refused(), "s1", "the repo file now sets a declaration the store does not hold")
	assert.Contains(t, f.status().LastError, "s1")

	f.push(map[string]string{"s1.yaml": "steward:\n  id: s1\n  converge_interval: 10m\n"})
	f.sync()
	assert.Empty(t, f.refused())
	assert.Empty(t, f.status().LastError, "a clean import clears the refusal")
	assert.Equal(t, "10m", f.parsed("s1").Steward.ConvergeInterval)
}

// A steward or upgrade section that comes from an alias or a merge key cannot take a
// carried declaration; the refusal says so.
func TestGitSyncLauncherGuard_AliasedSectionRefusedWithReason(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a", "stewards", map[string]string{"s1.yaml": stewardDocNoDeclaration})
	f.sync()
	f.routeDeclare("s1", "v1.0.0", false)

	f.push(map[string]string{"s1.yaml": "base: &b\n  upgrade:\n    desired_version: v0.9.0\nsteward:\n  <<: *b\n  id: s1\n"})
	f.sync()
	assert.Contains(t, f.refused()["s1"], "alias or merge key")
	assert.Equal(t, launcherDeclaration{version: "v1.0.0"}, f.declaration("s1"))
}

// The guard applies to tenant policy documents as well as steward documents.
func TestGitSyncLauncherGuard_TenantPolicyDocument(t *testing.T) {
	f := newGitSyncFixture(t, "root/msp-a/client-1", "client-policies", map[string]string{"client-1.yaml": "modules:\n  file: v1.0.0\n"})
	f.sync()
	f.routeDeclare("client-1", "v1.0.0", false)

	f.push(map[string]string{"client-1.yaml": "steward:\n  upgrade:\n    desired_launcher_version: v0.1.0\n    allow_launcher_downgrade: true\n"})
	f.sync()
	assert.Equal(t, launcherDeclaration{version: "v1.0.0"}, f.declaration("client-1"))
	assert.Contains(t, f.refused(), "client-1")

	f.push(map[string]string{"client-1.yaml": "modules:\n  file: v2.0.0\n"})
	f.sync()
	assert.Equal(t, launcherDeclaration{version: "v1.0.0"}, f.declaration("client-1"))
	assert.Equal(t, "v2.0.0", f.parsed("client-1").Modules["file"])
}

// observedGuard is the real LauncherDeclarationGuard with two observation points:
// guarding receives a value each time the syncer asks whether a key is guarded, which it
// does just before it takes that key's atomic lock, and prepared counts PrepareStore
// calls, which the syncer makes only while it holds the lock.
type observedGuard struct {
	LauncherDeclarationGuard
	guarding chan struct{}
	prepared atomic.Int32
}

func (g *observedGuard) Guards(key *cfgconfig.ConfigKey) bool {
	g.guarding <- struct{}{}
	return g.LauncherDeclarationGuard.Guards(key)
}

func (g *observedGuard) PrepareStore(key *cfgconfig.ConfigKey, current, next *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
	g.prepared.Add(1)
	return g.LauncherDeclarationGuard.PrepareStore(key, current, next)
}

// A declaration a route is writing while a sync imports the same document is not lost:
// the sync waits for the route's atomic update to finish, then reads the document the
// route stored and carries its declaration into the repo content.
func TestGitSyncLauncherGuard_RouteWriteInFlightIsNotLost(t *testing.T) {
	ctx := context.Background()
	guard := &observedGuard{guarding: make(chan struct{}, 1)}
	f := newGitSyncFixtureOn(t, pkgtesting.SetupTestStorage(t).GetConfigStore(), "root/msp-a", "stewards",
		map[string]string{"s1.yaml": stewardDocNoDeclaration}, gitsync.WithDocumentGuard(guard))
	f.sync()
	<-guard.guarding // the first sync's single store
	guard.prepared.Store(0)
	f.routeDeclare("s1", "v1.0.0", false)
	before := f.entry("s1")
	f.push(map[string]string{"s1.yaml": "steward:\n  id: s1\n  converge_interval: 7m\n"})

	// The route's atomic update takes the key's lock and holds it until release.
	held, release := make(chan struct{}), make(chan struct{})
	routeDone := make(chan error, 1)
	go func() {
		var once sync.Once
		routeDone <- cfgconfig.AtomicUpdate(ctx, f.store, f.key("s1"), func(current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
			once.Do(func() { close(held) })
			<-release
			return declaredEntry(current, "v2.0.0", false)
		})
	}()
	<-held

	syncDone := make(chan error, 1)
	go func() { syncDone <- f.syncer.TriggerSync(ctx, f.binding) }()
	<-guard.guarding // the sync is about to take the key's lock

	assert.Zero(t, guard.prepared.Load(), "the sync has not read the document while the route holds it")
	assert.Equal(t, string(before.Data), string(f.entry("s1").Data), "the sync has not stored")

	close(release)
	require.NoError(t, <-routeDone)
	require.NoError(t, <-syncDone)
	assert.Equal(t, int32(1), guard.prepared.Load())
	cfg := f.parsed("s1")
	assert.Equal(t, launcherDeclaration{version: "v2.0.0"}, launcherDeclarationOf(cfg), "the route's declaration is carried, not lost")
	assert.Equal(t, "7m", cfg.Steward.ConvergeInterval, "the repo content is stored")
	assert.Empty(t, f.refused())
}

// withLauncherDeclaration writes the two fields and keeps every other part of the
// document; where that cannot be done without changing what the resolver reads, it
// refuses.
func TestWithLauncherDeclaration(t *testing.T) {
	d := launcherDeclaration{version: "v1.0.0"}
	carried := func(doc string) *stewardtypes.StewardConfig {
		cfg := &stewardtypes.StewardConfig{}
		require.NoError(t, yaml.Unmarshal([]byte(doc), cfg))
		cfg.Steward.Upgrade.DesiredLauncherVersion = d.version
		cfg.Steward.Upgrade.AllowLauncherDowngrade = d.allowDowngrade
		return cfg
	}

	t.Run("later documents of the stream are kept", func(t *testing.T) {
		doc := "steward:\n  id: s1\n---\nother: doc\n"
		out, err := withLauncherDeclaration([]byte(doc), d, carried(doc))
		require.NoError(t, err)
		assert.Contains(t, string(out), "---\nother: doc\n")
	})
	t.Run("a null steward becomes a mapping", func(t *testing.T) {
		doc := "steward:\nmodules:\n  file: v1.0.0\n"
		out, err := withLauncherDeclaration([]byte(doc), d, carried(doc))
		require.NoError(t, err)
		assert.Equal(t, "steward:\n  upgrade:\n    desired_launcher_version: v1.0.0\nmodules:\n  file: v1.0.0\n", string(out))
	})
	t.Run("a declared field is removed for a zero value", func(t *testing.T) {
		doc := "steward:\n  upgrade:\n    desired_launcher_version: v0.1.0\n    allow_launcher_downgrade: true\n"
		zero := &stewardtypes.StewardConfig{}
		out, err := withLauncherDeclaration([]byte(doc), launcherDeclaration{}, zero)
		require.NoError(t, err)
		assert.NotContains(t, string(out), "launcher")
	})
	t.Run("an aliased steward is refused", func(t *testing.T) {
		doc := "base: &b\n  id: s1\nsteward: *b\n"
		_, err := withLauncherDeclaration([]byte(doc), d, carried(doc))
		assert.ErrorIs(t, err, errDeclarationSectionAliased)
	})
	t.Run("an upgrade value that is an alias is refused", func(t *testing.T) {
		doc := "base: &b\n  desired_version: v0.9.0\nsteward:\n  upgrade: *b\n"
		_, err := withLauncherDeclaration([]byte(doc), d, carried(doc))
		assert.ErrorIs(t, err, errDeclarationSectionAliased)
	})
	t.Run("a merge key in an upgrade section that leaves the result unchanged is kept", func(t *testing.T) {
		doc := "base: &b\n  desired_version: v0.9.0\nsteward:\n  upgrade:\n    <<: *b\n"
		out, err := withLauncherDeclaration([]byte(doc), d, carried(doc))
		require.NoError(t, err)
		assert.Contains(t, string(out), "desired_launcher_version: v1.0.0")
	})
	t.Run("an upgrade block from a merge key is refused", func(t *testing.T) {
		doc := "base: &b\n  upgrade:\n    desired_version: v0.9.0\nsteward:\n  <<: *b\n  id: s1\n"
		_, err := withLauncherDeclaration([]byte(doc), d, carried(doc))
		assert.ErrorIs(t, err, errDeclarationSectionAliased)
	})
}

// Documents outside the namespaces the resolver reads a launcher declaration from are
// stored exactly as the repository holds them, launcher fields included, and the
// steward's effective configuration (the real resolution, which takes the declaration
// only from the tenant policy and steward documents) does not carry those fields.
func TestGitSyncLauncherGuard_OtherNamespacesStoredUnchangedAndNotResolved(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	sm := pkgtesting.SetupTestStorage(t)
	require.NoError(t, sm.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-a", Name: "tenant-a", Status: business.TenantStatusActive}))

	fleet := openFleetStorageAt(t, t.TempDir())
	t.Cleanup(func() { _ = fleet.Close() })
	controllerSvc := NewControllerServiceWithStorage(logging.NewNoopLogger(), fleet)
	require.NoError(t, controllerSvc.RegisterSteward("member", "tenant-a", "addr-1", "active"))
	clusterFrag, err := sdna.NewFragment("cluster:my-cluster", "hyperv", sdna.MapState{"name": "my-cluster", "resource_owner": map[string]string{}})
	require.NoError(t, err)
	resp, err := controllerSvc.SyncDNA(ctx, &commonpb.DNA{Id: "member", Fragments: []*commonpb.Fragment{
		clusterFrag,
		mustFragment("host:os", map[string]interface{}{"os": "linux"}),
		mustFragment("hostname", map[string]interface{}{"hostname": "member-host"}),
	}})
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)

	const roleDoc = `{"name": "web", "selector": "os:linux", "fragment": {"steward": {"upgrade": {"desired_launcher_version": "v9.0.0", "allow_launcher_downgrade": true}}, "resources": [{"name": "role-res", "module": "file", "config": {"value": "role"}}]}}`
	const clusterDoc = "steward:\n  upgrade:\n    desired_launcher_version: v8.0.0\nresources:\n  - name: cluster-res\n    module: file\n    config:\n      value: cluster\n"
	store := sm.GetConfigStore()
	roles := newGitSyncFixtureOn(t, store, "tenant-a", "role-policies", map[string]string{"web.json": roleDoc})
	clusters := newGitSyncFixtureOn(t, store, "tenant-a", "cluster-policies", map[string]string{"my-cluster.yaml": clusterDoc})
	roles.sync()
	clusters.sync()

	assert.Equal(t, roleDoc, string(roles.entry("web").Data))
	assert.Equal(t, cfgconfig.ConfigFormatJSON, roles.entry("web").Format)
	assert.Equal(t, clusterDoc, string(clusters.entry("my-cluster").Data))
	assert.Empty(t, roles.refused())
	assert.Empty(t, clusters.refused())
	assert.Empty(t, roles.status().LastError)
	assert.Empty(t, clusters.status().LastError)

	svc := NewConfigurationServiceV2(logging.NewNoopLogger(), sm, controllerSvc)
	t.Cleanup(svc.Close)
	effective, err := svc.GetEffectiveConfiguration(ctx, "tenant-a", "member")
	require.NoError(t, err)
	assert.Equal(t, "role", findResource(t, effective.Config.Resources, "role-res").Config["value"], "the role document is resolved")
	assert.Equal(t, "cluster", findResource(t, effective.Config.Resources, "cluster-res").Config["value"], "the cluster document is resolved")
	assert.Empty(t, effective.Config.Steward.Upgrade.DesiredLauncherVersion, "their launcher fields are not")
	assert.False(t, effective.Config.Steward.Upgrade.AllowLauncherDowngrade)

	// A declaration made through the route at the steward's own document is the one
	// resolved.
	require.NoError(t, routeDeclare(store, &cfgconfig.ConfigKey{TenantID: "tenant-a", Namespace: "stewards", Name: "member"}, "v1.0.0", false))
	effective, err = svc.GetEffectiveConfiguration(ctx, "tenant-a", "member")
	require.NoError(t, err)
	assert.Equal(t, "v1.0.0", effective.Config.Steward.Upgrade.DesiredLauncherVersion)
	assert.False(t, effective.Config.Steward.Upgrade.AllowLauncherDowngrade)
}
