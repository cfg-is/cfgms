// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package execution_test

import (
	"context"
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
	assert.Equal(t, execution.StatusSkipped, result.Status)
	assert.Contains(t, result.Error, reason)

	sibling := filepath.Join(t.TempDir(), "sibling")
	report, err := ex.ApplyConfiguration(context.Background(), rmConfig(t, sibling, "widget"), "v1")
	require.NoError(t, err)
	assert.DirExists(t, sibling, "the other resources still converge")
	require.Len(t, report.ApplyOutcomes, 2)
	outcome := report.ApplyOutcomes[0]
	assert.Equal(t, "uses-module", outcome.ResourceID)
	assert.Equal(t, "widget", outcome.ModuleName)
	assert.Equal(t, "partial", outcome.Status)
	assert.Contains(t, outcome.Error, reason)
	assert.Empty(t, report.ApplyOutcomes[1].Error)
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
	assert.Equal(t, execution.StatusSkipped, result.Status)
	assert.Contains(t, result.Error, "could not be read")
	assert.Less(t, len(result.Error), 1100)
}
