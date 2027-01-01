// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/gitsync"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil"
)

// The syncer the controller builds runs with the document guard: a repository document
// that sets a launcher declaration is not stored, and the other files of the same sync
// are.
func TestInitializeGitSync_RefusesLauncherDeclaration(t *testing.T) {
	requireInitializedSyncRefuses(t, "stewards",
		"steward:\n  id: s1\n  upgrade:\n    desired_launcher_version: v9.9.9\n", "steward:\n  id: s2\n")
}

// The same syncer refuses a role config whose selector carries a tenant path.
func TestInitializeGitSync_RefusesRoleSelectorTenantPath(t *testing.T) {
	requireInitializedSyncRefuses(t, "role-policies",
		`{"name": "s1", "selector": "root/msp-a/os:linux"}`, `{"name": "s2", "selector": "os:linux"}`)
}

// requireInitializedSyncRefuses syncs two files into namespace with the syncer
// initializeGitSync builds and checks that only the accepted one is stored.
func requireInitializedSyncRefuses(t *testing.T, namespace, refusedDoc, acceptedDoc string) {
	t.Helper()
	testutil.IsolateGitEnv(t)
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not found in PATH; skipping test that requires real git")
	}
	git := func(dir string, args ...string) {
		t.Helper()
		out, err := testutil.GitCommand(t, dir, args...).CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
	}
	root := t.TempDir()
	src := filepath.Join(root, "src")
	require.NoError(t, os.MkdirAll(src, 0750))
	git(src, "init", "-b", "main")
	require.NoError(t, os.WriteFile(filepath.Join(src, "s1.yaml"), []byte(refusedDoc), 0640))
	require.NoError(t, os.WriteFile(filepath.Join(src, "s2.yaml"), []byte(acceptedDoc), 0640))
	git(src, "add", "s1.yaml", "s2.yaml")
	git(src, "-c", "user.name=test", "-c", "user.email=test@test.com", "commit", "-m", "files")
	bare := filepath.Join(root, "bare")
	git(root, "clone", "--bare", src, bare)

	store := pkgtesting.SetupTestStorage(t).GetConfigStore()
	syncer, _ := initializeGitSync(filepath.Join(root, "data"), store, logging.ForComponent("gitsync-wiring-test"), nil, nil)
	require.NotNil(t, syncer)
	t.Cleanup(syncer.Stop)
	// A local bare repository path as the origin, the form the pkg/gitsync tests use on
	// every OS (they run on the Windows CI leg too).
	binding := gitsync.ScopeBinding{TenantPath: "root/msp-a", Namespace: namespace, OriginURL: bare, Branch: "main"}
	require.NoError(t, syncer.AddBinding(binding))
	require.NoError(t, syncer.TriggerSync(context.Background(), binding))

	_, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{TenantID: "root/msp-a", Namespace: namespace, Name: "s1"})
	assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound, "the refused document is not stored")
	_, err = store.GetConfig(context.Background(), &cfgconfig.ConfigKey{TenantID: "root/msp-a", Namespace: namespace, Name: "s2"})
	assert.NoError(t, err)
}
