// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/discovery"
	"github.com/cfgis/cfgms/features/steward/factory"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	moduleruntime "github.com/cfgis/cfgms/features/steward/modules/runtime"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
)

// useNoLocalConfig points the per-user and per-machine search paths that a test
// can move at empty directories, and proves that no configuration file is found.
func useNoLocalConfig(t *testing.T) {
	t.Helper()
	t.Chdir(t.TempDir())
	for _, name := range []string{"HOME", "USERPROFILE", "PROGRAMDATA"} {
		t.Setenv(name, t.TempDir())
	}
	_, err := stewardconfig.LoadConfiguration("")
	require.ErrorIs(t, err, stewardconfig.ErrNoConfiguration)
}

func TestLoadConnectedRuntimeConfig_NoLocalFileUsesDefaults(t *testing.T) {
	useNoLocalConfig(t)
	for _, publicBeta := range []bool{false, true} {
		t.Run(fmt.Sprintf("publicBeta=%v", publicBeta), func(t *testing.T) {
			cfg, err := loadConnectedRuntimeConfig(publicBeta)
			require.NoError(t, err)
			assert.Equal(t, stewardconfig.ModuleTrustModeController, cfg.Steward.ModuleTrust.Mode)
			assert.Equal(t, publicBeta, cfg.Steward.ScriptSigning.RequireSignedAdhoc)
		})
	}
}

// TestResolveConnectedRuntimeConfig_UnreachableFileStaysStrict: a local file that
// may exist but cannot be reached can hold stricter settings, so it must never be
// taken for "no file" and get the defaults.
func TestResolveConnectedRuntimeConfig_UnreachableFileStaysStrict(t *testing.T) {
	useNoLocalConfig(t)
	dir := t.TempDir()
	t.Chdir(dir)
	link, target := filepath.Join(dir, "steward.cfg"), filepath.Join(dir, "not-mounted")
	require.NoError(t, os.Mkdir(target, 0o750))
	if runtime.GOOS == "windows" {
		// A junction needs no privilege, unlike a symbolic link.
		out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
		require.NoError(t, err, string(out))
	} else {
		require.NoError(t, os.Symlink(target, link))
	}
	require.NoError(t, os.Remove(target))

	cfg, fault := resolveConnectedRuntimeConfig(true, logging.NewNoopLogger())
	require.NotNil(t, fault, "the rejection is reported")
	assert.Equal(t, invalidConfigRuntimeConfig(), cfg)
}

func TestLoadConnectedRuntimeConfig_NoLocalFileLoadsInstalledModule(t *testing.T) {
	const echoSource = "../../features/steward/modules/runtime/testdata/echo_module"
	require.NoError(t, buildinputs.Track(echoSource))
	bin := filepath.Join(t.TempDir(), "echo_module")
	out, err := exec.Command("go", "build", "-o", bin, echoSource).CombinedOutput()
	require.NoError(t, err, string(out))
	content, err := os.ReadFile(bin)
	require.NoError(t, err)

	root := filepath.Join(t.TempDir(), "modules")
	require.NoError(t, install.EnsureProtectedDir(root))
	testutil.NewSignedBundle(t, testutil.BundleOptions{
		Name:          "widget",
		BinaryContent: map[string][]byte{runtime.GOOS + "-" + runtime.GOARCH: content},
	}).WriteRoot(t, filepath.Join(root, "widget"), bundle.WriteOptions{})
	t.Setenv(install.BundleDirEnvVar, root)

	useNoLocalConfig(t)
	cfg, err := loadConnectedRuntimeConfig(true)
	require.NoError(t, err)

	// A Unix socket path has a short length limit that t.TempDir() can exceed.
	socketDir := t.TempDir()
	if runtime.GOOS != "windows" {
		socketDir, err = os.MkdirTemp("/tmp", "cfgms-steward-rt-")
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	}
	f := factory.New(discovery.ModuleRegistry{}, cfg.Steward.ErrorHandling, logging.NewNoopLogger())
	f.SetModuleRuntime(moduleruntime.NewModuleRuntime(socketDir), cfg.Steward.ModuleTrust.Mode, cfg.Steward.ModuleTrust.AdditionalPublishers)
	t.Cleanup(f.UnloadAllModules)

	module, err := f.CreateModuleInstance("widget")
	require.NoError(t, err)
	// The echo module answers Get with "echo:<id>"; " x" makes that a YAML mapping.
	state, err := module.Get(context.Background(), " x")
	require.NoError(t, err)
	assert.Equal(t, map[string]interface{}{"echo": "x"}, state.AsMap())
}
