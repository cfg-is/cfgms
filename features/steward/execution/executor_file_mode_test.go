//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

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
	"gopkg.in/yaml.v3"

	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/execution"
)

const fileModeContent = "managed\n"

// modeResource parses a file or directory resource from YAML, so that a mode
// reaches the executor with the type a real config gives it. modeLine is the
// line that declares the mode (or another field), as an author writes it.
func modeResource(t *testing.T, kind, path, modeLine string) stewardconfig.ResourceConfig {
	t.Helper()
	source := fmt.Sprintf("name: managed\nmodule: %s\nconfig:\n  type: %s\n  path: %q\n  allowed_base_path: %q\n  %s\n",
		kind, kind, path, filepath.Dir(path), modeLine)
	if kind == "file" && !strings.HasPrefix(modeLine, "content:") {
		source += fmt.Sprintf("  content: %q\n", fileModeContent)
	}
	var resource stewardconfig.ResourceConfig
	require.NoError(t, yaml.Unmarshal([]byte(source), &resource))
	return resource
}

func requirePerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.Equalf(t, want, info.Mode().Perm(), "mode on disk is %#o, want %#o", info.Mode().Perm(), want)
}

func TestExecutor_FileMode_EveryAcceptedSpellingConverges(t *testing.T) {
	tests := []struct {
		kind, modeLine string
		want           os.FileMode
	}{
		{"file", `mode: "644"`, 0644},
		{"file", `mode: "750"`, 0750},
		{"directory", `mode: "644"`, 0644},
		{"directory", `mode: "750"`, 0750},
		{"file", `mode: 0640`, 0640},
		{"directory", `mode: 0750`, 0750},
		{"file", `mode: "0750"`, 0750},
		{"file", `permissions: 0640`, 0640},
	}
	for _, tt := range tests {
		t.Run(tt.kind+" "+tt.modeLine, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "target")
			resource := modeResource(t, tt.kind, path, tt.modeLine)
			executor := newDriftExecutor(t, stewardconfig.DriftModeApply, nil)

			first := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusSuccess, first.Status, first.Error)
			requirePerm(t, path, tt.want)

			second := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusNoChange, second.Status, second.Error)
			assert.False(t, second.DriftDetected)
			requirePerm(t, path, tt.want)
		})
	}
}

func TestExecutor_FileMode_DriftedModeIsCorrected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.WriteFile(path, []byte(fileModeContent), 0600))
	require.NoError(t, os.Chmod(path, 0600))

	result := newDriftExecutor(t, stewardconfig.DriftModeApply, nil).
		ExecuteResource(context.Background(), modeResource(t, "file", path, `mode: "644"`))

	require.Equal(t, execution.StatusSuccess, result.Status, result.Error)
	assert.True(t, result.DriftDetected)
	requirePerm(t, path, 0644)
}

func TestExecutor_FileMode_UnusableModeIsRefusedBeforeWriting(t *testing.T) {
	const existing = "existing\n"
	tests := []struct{ modeLine, wantError string }{
		{`mode: "0999"`, `invalid permissions: mode "0999"`},
		{`mode: "rwxr-x"`, `invalid permissions: mode "rwxr-x"`},
		{`permissions: "0640"`, `invalid permissions: permissions "0640"`},
		{`mode: 0438`, `invalid permissions: mode "438"`},
	}
	for _, driftMode := range []stewardconfig.DriftMode{stewardconfig.DriftModeApply, stewardconfig.DriftModeMonitor} {
		for _, tt := range tests {
			t.Run(string(driftMode)+" "+tt.modeLine, func(t *testing.T) {
				executor := newDriftExecutor(t, driftMode, nil)
				dir := t.TempDir()

				for _, kind := range []string{"file", "directory"} {
					path := filepath.Join(dir, "new-"+kind)
					result := executor.ExecuteResource(context.Background(), modeResource(t, kind, path, tt.modeLine))
					assert.Equal(t, execution.StatusFailed, result.Status)
					assert.Contains(t, result.Error, tt.wantError)
					assert.False(t, result.DriftDetected, "refused before the resource is read")
					assert.False(t, result.ChangesApplied)
					_, err := os.Lstat(path)
					assert.ErrorIs(t, err, os.ErrNotExist, "nothing may be created")
				}

				path := filepath.Join(dir, "existing")
				require.NoError(t, os.WriteFile(path, []byte(existing), 0600))
				require.NoError(t, os.Chmod(path, 0600))
				result := executor.ExecuteResource(context.Background(), modeResource(t, "file", path, tt.modeLine))
				assert.Equal(t, execution.StatusFailed, result.Status)
				content, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, existing, string(content))
				requirePerm(t, path, 0600)
			})
		}
	}
}

func TestExecutor_FileMode_ResourceConfigIsNotChanged(t *testing.T) {
	resource := modeResource(t, "file", filepath.Join(t.TempDir(), "target"), `mode: "644"`)
	result := newDriftExecutor(t, stewardconfig.DriftModeApply, nil).ExecuteResource(context.Background(), resource)
	require.Equal(t, execution.StatusSuccess, result.Status, result.Error)
	assert.Equal(t, "644", resource.Config["mode"])
}

// A file that must not exist converges whichever fields of a present file it also
// declares, and the declared mode is still checked before the file is removed.
func TestExecutor_FileMode_AbsentFileWithDeclaredFieldsConverges(t *testing.T) {
	for _, line := range []string{
		`mode: "0644"`, `mode: "644"`, `permissions: 0644`, `content: "old"`, `owner: root`, `group: root`, "recursive: true",
	} {
		t.Run(line, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "target")
			require.NoError(t, os.WriteFile(path, []byte(fileModeContent), 0600))
			resource := modeResource(t, "file", path, line)
			resource.Config["state"] = "absent"
			executor := newDriftExecutor(t, stewardconfig.DriftModeApply, nil)

			first := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusSuccess, first.Status, first.Error)
			_, err := os.Lstat(path)
			require.ErrorIs(t, err, os.ErrNotExist)

			second := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusNoChange, second.Status, second.Error)
		})
	}

	path := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.WriteFile(path, []byte(fileModeContent), 0600))
	resource := modeResource(t, "file", path, `mode: "0999"`)
	resource.Config["state"] = "absent"
	result := newDriftExecutor(t, stewardconfig.DriftModeApply, nil).ExecuteResource(context.Background(), resource)
	assert.Equal(t, execution.StatusFailed, result.Status)
	assert.FileExists(t, path)
}

// recursive is an instruction for creating the directory, not a property of it, so
// a directory with a declared mode converges with it.
func TestExecutor_FileMode_RecursiveDirectoryWithDeclaredModeConverges(t *testing.T) {
	for _, line := range []string{
		"recursive: true\n  mode: \"750\"",
		"recursive: true\n  permissions: 0750",
		"recursive: false\n  mode: \"750\"",
	} {
		t.Run(line, func(t *testing.T) {
			base := t.TempDir()
			parent := filepath.Join(base, "a", "b")
			if strings.Contains(line, "recursive: false") {
				require.NoError(t, os.MkdirAll(parent, 0750))
			}
			path := filepath.Join(parent, "target")
			resource := modeResource(t, "directory", path, line)
			resource.Config["allowed_base_path"] = base
			executor := newDriftExecutor(t, stewardconfig.DriftModeApply, nil)

			first := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusSuccess, first.Status, first.Error)
			requirePerm(t, path, 0750)

			second := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusNoChange, second.Status, second.Error)

			require.NoError(t, os.Chmod(path, 0700))
			third := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusSuccess, third.Status, third.Error)
			requirePerm(t, path, 0750)
		})
	}
}

// noModeLines are the ways to declare that no mode is enforced.
var noModeLines = map[string]string{
	"no mode":       "",
	"permissions 0": "permissions: 0",
	"mode 0000":     `mode: "0000"`,
}

func TestExecutor_FileMode_ExistingDirectoryWithoutModeIsLeftAlone(t *testing.T) {
	for _, driftMode := range []stewardconfig.DriftMode{stewardconfig.DriftModeApply, stewardconfig.DriftModeMonitor} {
		for _, recursive := range []string{"recursive: true", "recursive: false", ""} {
			for name, modeLine := range noModeLines {
				t.Run(fmt.Sprintf("%s %s %s", driftMode, recursive, name), func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "target")
					require.NoError(t, os.Mkdir(path, 0700))
					resource := modeResource(t, "directory", path, recursive+"\n  "+modeLine)
					executor := newDriftExecutor(t, driftMode, nil)

					for range 2 {
						result := executor.ExecuteResource(context.Background(), resource)
						require.Equal(t, execution.StatusNoChange, result.Status, result.Error)
						assert.False(t, result.DriftDetected)
						assert.False(t, result.ChangesApplied)
						requirePerm(t, path, 0700)
					}
				})
			}
		}
	}
}

func TestExecutor_FileMode_NewRecursiveDirectoryWithoutModeConverges(t *testing.T) {
	for name, modeLine := range noModeLines {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			path := filepath.Join(base, "parent", "target")
			resource := modeResource(t, "directory", path, "recursive: true\n  "+modeLine)
			resource.Config["allowed_base_path"] = base
			executor := newDriftExecutor(t, stewardconfig.DriftModeApply, nil)

			first := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusSuccess, first.Status, first.Error)
			requirePerm(t, path, 0755)

			second := executor.ExecuteResource(context.Background(), resource)
			require.Equal(t, execution.StatusNoChange, second.Status, second.Error)
			assert.False(t, second.DriftDetected)
			requirePerm(t, path, 0755)
		})
	}
}

func TestExecutor_FileMode_FileWithZeroModeConverges(t *testing.T) {
	for _, modeLine := range []string{"permissions: 0", `mode: "0000"`} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s existing=%t", modeLine, existing), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "target")
				if existing {
					require.NoError(t, os.WriteFile(path, []byte("old\n"), 0600))
				}
				resource := modeResource(t, "file", path, modeLine)
				executor := newDriftExecutor(t, stewardconfig.DriftModeApply, nil)

				first := executor.ExecuteResource(context.Background(), resource)
				require.Equal(t, execution.StatusSuccess, first.Status, first.Error)
				content, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, fileModeContent, string(content))
				if existing {
					requirePerm(t, path, 0600)
				}

				second := executor.ExecuteResource(context.Background(), resource)
				require.Equal(t, execution.StatusNoChange, second.Status, second.Error)
				assert.False(t, second.DriftDetected)
			})
		}
	}
}

func TestConfigState_RecursiveIsNeverCompared(t *testing.T) {
	for _, data := range []map[string]interface{}{
		{"recursive": true},
		{"recursive": false},
		{"recursive": true, "permissions": 0},
		{"recursive": true, "mode": "0000"},
		{"recursive": true, "permissions": 0750},
		{"recursive": true, "mode": "0750"},
	} {
		fields := execution.NewConfigState(data).GetManagedFields()
		assert.NotContains(t, fields, "recursive", "%v", data)
		assert.Len(t, fields, len(data)-1, "every other field stays compared: %v", data)
	}
}
