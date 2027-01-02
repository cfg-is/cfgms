// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package execution_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/steward/execution"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	stewardtesting "github.com/cfgis/cfgms/features/steward/testing"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/testutil"
)

// TestModuleLoadFailure_ReasonIsInResultAndOutcome installs a real signed bundle
// and runs it under an unset trust mode, which the trust check refuses. The
// executor's own factory uses the continue policy, as in a connected steward.
func TestModuleLoadFailure_ReasonIsInResultAndOutcome(t *testing.T) {
	const reason = "unknown module trust mode"

	root := filepath.Join(t.TempDir(), "modules")
	require.NoError(t, install.EnsureProtectedDir(root))
	testutil.NewSignedBundle(t, testutil.BundleOptions{Name: "widget"}).
		WriteRoot(t, filepath.Join(root, "widget"), bundle.WriteOptions{})
	t.Setenv(install.BundleDirEnvVar, root)
	ex := newRMExecutor(t, "", nil)

	result := ex.ExecuteResource(context.Background(), stewardtypes.ResourceConfig{
		Name: "uses-module", Module: "widget", Config: map[string]interface{}{"key": "value"},
	})
	assert.Equal(t, execution.StatusFailed, result.Status)
	assert.Contains(t, result.Error, reason)

	sibling := filepath.Join(t.TempDir(), "sibling")
	report, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, sibling, "widget"), "v1")
	require.NoError(t, err)
	assert.DirExists(t, sibling, "the other resources still converge")
	assert.Equal(t, "ERROR", report.Status)
	require.Len(t, report.ApplyOutcomes, 2)
	outcome := report.ApplyOutcomes[0]
	assert.Equal(t, "uses-module", outcome.ResourceID)
	assert.Equal(t, "widget", outcome.ModuleName)
	assert.Equal(t, "failed", outcome.Status)
	assert.Contains(t, outcome.Error, reason)
	assert.Equal(t, "applied", report.ApplyOutcomes[1].Status)
	assert.Empty(t, report.ApplyOutcomes[1].Error)
	assert.Equal(t, "ERROR", report.Modules["widget"].Status)
}

// TestModuleLoadFailure_ReasonIsBounded installs a damaged bundle with a large
// broken manifest: discovery repeats its text, and every resource carries it.
func TestModuleLoadFailure_ReasonIsBounded(t *testing.T) {
	root := filepath.Join(t.TempDir(), "modules")
	require.NoError(t, install.EnsureProtectedDir(root))
	require.NoError(t, os.Mkdir(filepath.Join(root, "widget"), 0o750))
	var manifest strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&manifest, "unknown_field_%d: x\n", i)
	}
	require.NoError(t, os.WriteFile(filepath.Join(root, "widget", bundle.ManifestFileName), []byte(manifest.String()), 0o600))
	t.Setenv(install.BundleDirEnvVar, root)
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, nil)

	result := ex.ExecuteResource(context.Background(), stewardtypes.ResourceConfig{
		Name: "uses-module", Module: "widget", Config: map[string]interface{}{"key": "value"},
	})
	assert.Equal(t, execution.StatusFailed, result.Status)
	assert.Contains(t, result.Error, "could not be read")
	assert.Less(t, len(result.Error), 1100)
}

// TestCancelledRun_NamesUnreachedResources cancels a run from the drift handler
// of its first resource, which monitor mode reports without changing it.
func TestCancelledRun_NamesUnreachedResources(t *testing.T) {
	ex := newRMExecutor(t, "", nil)
	ex.SetDriftMode(stewardtypes.DriftModeMonitor)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ex.SetDriftEventHandler(func(string, string, *stewardtesting.StateDiff) { cancel() })

	base := t.TempDir()
	resource := func(name string) map[string]interface{} {
		return map[string]interface{}{"name": name, "module": "directory", "config": map[string]interface{}{
			"type": "directory", "allowed_base_path": base, "path": filepath.Join(base, name),
		}}
	}
	data, err := json.Marshal(map[string]interface{}{
		"steward":   map[string]interface{}{"id": "s"},
		"resources": []interface{}{resource("reached"), resource("second"), resource("third")},
	})
	require.NoError(t, err)

	report, err := ex.ApplyConfiguration(ctx, data, "v1")
	require.NoError(t, err)
	assert.Equal(t, "ERROR", report.Status)
	require.Len(t, report.ApplyOutcomes, 3)
	assert.Equal(t, "reached", report.ApplyOutcomes[0].ResourceID)
	assert.Equal(t, "partial", report.ApplyOutcomes[0].Status, "a recorded result stays as it is")
	for i, name := range []string{"second", "third"} {
		outcome := report.ApplyOutcomes[i+1]
		assert.Equal(t, name, outcome.ResourceID)
		assert.Equal(t, "directory", outcome.ModuleName)
		assert.Equal(t, "failed", outcome.Status)
		assert.Equal(t, "not run: execution cancelled: context canceled", outcome.Error)
	}
}
