// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

func TestParseVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    *Version
		wantErr bool
	}{
		{
			name:    "simple version",
			version: "1.2.3",
			want:    &Version{Major: 1, Minor: 2, Patch: 3},
		},
		{
			name:    "version with v prefix",
			version: "v2.0.0",
			want:    &Version{Major: 2, Minor: 0, Patch: 0},
		},
		{
			name:    "version with prerelease",
			version: "1.0.0-alpha.1",
			want:    &Version{Major: 1, Minor: 0, Patch: 0, Prerelease: "alpha.1"},
		},
		{
			name:    "version with build metadata",
			version: "1.0.0+20230101",
			want:    &Version{Major: 1, Minor: 0, Patch: 0, BuildMeta: "20230101"},
		},
		{
			name:    "version with prerelease and build metadata",
			version: "1.0.0-beta.2+exp.sha.5114f85",
			want:    &Version{Major: 1, Minor: 0, Patch: 0, Prerelease: "beta.2", BuildMeta: "exp.sha.5114f85"},
		},
		{
			name:    "invalid version",
			version: "invalid",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseVersion(tt.version)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestVersionCompare(t *testing.T) {
	tests := []struct {
		name string
		v1   *Version
		v2   *Version
		want int
	}{
		{
			name: "equal versions",
			v1:   &Version{Major: 1, Minor: 0, Patch: 0},
			v2:   &Version{Major: 1, Minor: 0, Patch: 0},
			want: 0,
		},
		{
			name: "v1 greater major",
			v1:   &Version{Major: 2, Minor: 0, Patch: 0},
			v2:   &Version{Major: 1, Minor: 0, Patch: 0},
			want: 1,
		},
		{
			name: "v1 greater minor",
			v1:   &Version{Major: 1, Minor: 1, Patch: 0},
			v2:   &Version{Major: 1, Minor: 0, Patch: 0},
			want: 1,
		},
		{
			name: "v1 greater patch",
			v1:   &Version{Major: 1, Minor: 0, Patch: 1},
			v2:   &Version{Major: 1, Minor: 0, Patch: 0},
			want: 1,
		},
		{
			name: "release greater than prerelease",
			v1:   &Version{Major: 1, Minor: 0, Patch: 0},
			v2:   &Version{Major: 1, Minor: 0, Patch: 0, Prerelease: "alpha"},
			want: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.v1.Compare(tt.v2)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestVersionCompare_PrereleasePrecedence(t *testing.T) {
	mustParse := func(t *testing.T, s string) *Version {
		t.Helper()
		v, err := ParseVersion(s)
		require.NoError(t, err)
		return v
	}

	// Semver 2.0.0 section 11 example, ascending.
	ordered := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
	}
	for i := 0; i+1 < len(ordered); i++ {
		lo, hi := ordered[i], ordered[i+1]
		t.Run(lo+" < "+hi, func(t *testing.T) {
			assert.Equal(t, -1, mustParse(t, lo).Compare(mustParse(t, hi)))
			assert.Equal(t, 1, mustParse(t, hi).Compare(mustParse(t, lo)))
		})
	}

	t.Run("rc.9 < rc.10", func(t *testing.T) {
		assert.Equal(t, -1, mustParse(t, "1.0.0-rc.9").Compare(mustParse(t, "1.0.0-rc.10")))
		assert.Equal(t, 1, mustParse(t, "1.0.0-rc.10").Compare(mustParse(t, "1.0.0-rc.9")))
	})

	t.Run("equal prereleases compare 0", func(t *testing.T) {
		for _, s := range ordered {
			assert.Equal(t, 0, mustParse(t, s).Compare(mustParse(t, s)), s)
		}
		assert.Equal(t, 0, mustParse(t, "1.0.0-rc.10").Compare(mustParse(t, "1.0.0-rc.10")))
	})

	t.Run("numeric identifiers do not overflow", func(t *testing.T) {
		small := mustParse(t, "1.0.0-99999999999999999999")
		big := mustParse(t, "1.0.0-100000000000000000000")
		assert.Equal(t, -1, small.Compare(big))
		assert.Equal(t, 1, big.Compare(small))
	})

	// ParseVersion still accepts leading zeros so stored versions stay
	// listable; such look-alikes must stay distinct and ordered consistently.
	t.Run("leading-zero look-alikes stay distinct", func(t *testing.T) {
		a := mustParse(t, "1.0.0-01")
		b := mustParse(t, "1.0.0-1")
		assert.NotEqual(t, 0, a.Compare(b))
		assert.Equal(t, -a.Compare(b), b.Compare(a))
	})
}

func TestVersionIsCompatibleWith(t *testing.T) {
	tests := []struct {
		name     string
		version  *Version
		required *Version
		want     bool
	}{
		{
			name:     "same version",
			version:  &Version{Major: 1, Minor: 0, Patch: 0},
			required: &Version{Major: 1, Minor: 0, Patch: 0},
			want:     true,
		},
		{
			name:     "higher minor version",
			version:  &Version{Major: 1, Minor: 2, Patch: 0},
			required: &Version{Major: 1, Minor: 0, Patch: 0},
			want:     true,
		},
		{
			name:     "different major version",
			version:  &Version{Major: 2, Minor: 0, Patch: 0},
			required: &Version{Major: 1, Minor: 0, Patch: 0},
			want:     false,
		},
		{
			name:     "lower version",
			version:  &Version{Major: 1, Minor: 0, Patch: 0},
			required: &Version{Major: 1, Minor: 1, Patch: 0},
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.version.IsCompatibleWith(tt.required)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestScriptMetadataValidate(t *testing.T) {
	tests := []struct {
		name     string
		metadata *ScriptMetadata
		wantErr  bool
	}{
		{
			name: "valid metadata",
			metadata: &ScriptMetadata{
				ID:       "test-script",
				Name:     "Test Script",
				Version:  &Version{Major: 1, Minor: 0, Patch: 0},
				Shell:    ShellBash,
				Platform: []string{"linux"},
			},
			wantErr: false,
		},
		{
			name: "missing ID",
			metadata: &ScriptMetadata{
				Name:     "Test Script",
				Version:  &Version{Major: 1, Minor: 0, Patch: 0},
				Shell:    ShellBash,
				Platform: []string{"linux"},
			},
			wantErr: true,
		},
		{
			name: "missing shell",
			metadata: &ScriptMetadata{
				ID:       "test-script",
				Name:     "Test Script",
				Version:  &Version{Major: 1, Minor: 0, Patch: 0},
				Platform: []string{"linux"},
			},
			wantErr: true,
		},
		{
			name: "invalid platform",
			metadata: &ScriptMetadata{
				ID:       "test-script",
				Name:     "Test Script",
				Version:  &Version{Major: 1, Minor: 0, Patch: 0},
				Shell:    ShellBash,
				Platform: []string{"invalid"},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.metadata.Validate()
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestScriptMetadataClone(t *testing.T) {
	original := &ScriptMetadata{
		ID:          "test-script",
		Name:        "Test Script",
		Description: "Original description",
		Version:     &Version{Major: 1, Minor: 0, Patch: 0},
		Author:      "test@example.com",
		Tags:        []string{"tag1", "tag2"},
		Category:    "testing",
		Platform:    []string{"linux", "darwin"},
		Shell:       ShellBash,
		Parameters: []ScriptParameter{
			{Name: "param1", Type: "string", Required: true},
		},
		CreatedAt: time.Now().Add(-24 * time.Hour),
		UpdatedAt: time.Now().Add(-1 * time.Hour),
	}

	newVersion := &Version{Major: 1, Minor: 1, Patch: 0}
	clone := original.Clone(newVersion)

	assert.Equal(t, original.ID, clone.ID)
	assert.Equal(t, original.Name, clone.Name)
	assert.Equal(t, newVersion, clone.Version)
	assert.Equal(t, original.CreatedAt, clone.CreatedAt)
	assert.True(t, clone.UpdatedAt.After(original.UpdatedAt))
	assert.Equal(t, original.Tags, clone.Tags)
	assert.Equal(t, original.Platform, clone.Platform)

	// Ensure deep copy (modifying clone doesn't affect original)
	clone.Tags[0] = "modified"
	assert.NotEqual(t, original.Tags[0], clone.Tags[0])
}

// TestVersionedScriptYAMLRoundTrip_NewFields verifies that Signature, Idempotent, and Timeout
// round-trip through YAML marshalling both when present and when absent.
func TestVersionedScriptYAMLRoundTrip_NewFields(t *testing.T) {
	t.Run("fields present", func(t *testing.T) {
		original := &VersionedScript{
			Metadata: &ScriptMetadata{
				ID:         "test-script",
				Name:       "Test Script",
				Version:    &Version{Major: 1, Minor: 0, Patch: 0},
				Shell:      ShellBash,
				Platform:   []string{"linux"},
				Idempotent: true,
				Timeout:    30 * time.Minute,
			},
			Content: "#!/bin/bash\necho hello\n",
			Hash:    "abc123",
			Signature: &ScriptSignature{
				Algorithm:  "rsa-sha256",
				Signature:  "base64sig==",
				PublicKey:  "base64pub==",
				Thumbprint: "fingerprint",
			},
		}

		data, err := yaml.Marshal(original)
		require.NoError(t, err)

		var restored VersionedScript
		require.NoError(t, yaml.Unmarshal(data, &restored))

		require.NotNil(t, restored.Metadata)
		assert.True(t, restored.Metadata.Idempotent)
		assert.Equal(t, 30*time.Minute, restored.Metadata.Timeout)
		require.NotNil(t, restored.Signature)
		assert.Equal(t, "rsa-sha256", restored.Signature.Algorithm)
		assert.Equal(t, "base64sig==", restored.Signature.Signature)
		assert.Equal(t, "fingerprint", restored.Signature.Thumbprint)
	})

	t.Run("fields absent", func(t *testing.T) {
		original := &VersionedScript{
			Metadata: &ScriptMetadata{
				ID:       "min-script",
				Name:     "Minimal Script",
				Version:  &Version{Major: 1, Minor: 0, Patch: 0},
				Shell:    ShellBash,
				Platform: []string{"linux"},
			},
			Content: "#!/bin/bash\necho hi\n",
			Hash:    "def456",
		}

		data, err := yaml.Marshal(original)
		require.NoError(t, err)

		var restored VersionedScript
		require.NoError(t, yaml.Unmarshal(data, &restored))

		require.NotNil(t, restored.Metadata)
		assert.False(t, restored.Metadata.Idempotent)
		assert.Equal(t, time.Duration(0), restored.Metadata.Timeout)
		assert.Nil(t, restored.Signature)
	})
}

// TestGitScriptRepository_TimeoutDefault verifies that Get returns Timeout = 15 * time.Minute
// for a script stored with Timeout == 0.
func TestGitScriptRepository_TimeoutDefault(t *testing.T) {
	sm := pkgtesting.SetupTestStorage(t)
	repo, err := NewGitScriptRepository(sm.GetConfigStore(), "test-tenant", false)
	require.NoError(t, err)

	script := &VersionedScript{
		Metadata: &ScriptMetadata{
			ID:       "timeout-test",
			Name:     "Timeout Test",
			Version:  &Version{Major: 1, Minor: 0, Patch: 0},
			Shell:    ShellBash,
			Platform: []string{"linux"},
			// Timeout intentionally zero — Get must apply the 15-min default.
		},
		Content: "#!/bin/bash\ndate\n",
	}
	require.NoError(t, repo.Create(script))

	got, err := repo.Get("timeout-test", "")
	require.NoError(t, err)
	require.NotNil(t, got.Metadata)
	assert.Equal(t, 15*time.Minute, got.Metadata.Timeout, "Get must return 15-min default for zero Timeout")
}

// TestGitScriptRepository_TimeoutPreserved verifies that a non-zero Timeout is not overwritten.
func TestGitScriptRepository_TimeoutPreserved(t *testing.T) {
	sm := pkgtesting.SetupTestStorage(t)
	repo, err := NewGitScriptRepository(sm.GetConfigStore(), "test-tenant-2", false)
	require.NoError(t, err)

	script := &VersionedScript{
		Metadata: &ScriptMetadata{
			ID:       "timeout-preserved",
			Name:     "Timeout Preserved",
			Version:  &Version{Major: 1, Minor: 0, Patch: 0},
			Shell:    ShellBash,
			Platform: []string{"linux"},
			Timeout:  5 * time.Minute,
		},
		Content: "#!/bin/bash\ndate\n",
	}
	require.NoError(t, repo.Create(script))

	got, err := repo.Get("timeout-preserved", "")
	require.NoError(t, err)
	require.NotNil(t, got.Metadata)
	assert.Equal(t, 5*time.Minute, got.Metadata.Timeout, "explicitly set Timeout must not be overwritten")
}
