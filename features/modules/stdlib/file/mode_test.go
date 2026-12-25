// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package file

import (
	"context"
	"maps"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/modules"
)

type fields = map[string]interface{}

func normalize(t *testing.T, config fields) (fields, error) {
	t.Helper()
	normalizer, ok := New().(modules.DesiredStateNormalizer)
	require.True(t, ok, "the file module must implement modules.DesiredStateNormalizer")
	return normalizer.NormalizeDesired(config)
}

func TestNormalizeDesired_AcceptedModes(t *testing.T) {
	tests := []struct {
		name     string
		declared fields
		want     fields
	}{
		{"mode string without leading zero", fields{"mode": "644"}, fields{"mode": "0644"}},
		{"mode string with leading zero", fields{"mode": "0750"}, fields{"mode": "0750"}},
		{"mode string with more leading zeros", fields{"mode": "000640"}, fields{"mode": "0640"}},
		{"mode string one digit", fields{"mode": "7"}, fields{"mode": "07"}},
		{"mode string upper bound", fields{"mode": "777"}, fields{"mode": "0777"}},
		{"mode string zero is left out", fields{"mode": "0000"}, fields{}},
		{"mode number zero is left out", fields{"mode": 0}, fields{}},
		{"mode number", fields{"mode": 0640}, fields{"mode": "0640"}},
		{"permissions int", fields{"permissions": 0640}, fields{"permissions": 0640}},
		{"permissions int64", fields{"permissions": int64(0640)}, fields{"permissions": 0640}},
		{"permissions uint64", fields{"permissions": uint64(0640)}, fields{"permissions": 0640}},
		{"permissions zero is left out", fields{"permissions": 0}, fields{}},
		{"both zero are left out", fields{"permissions": 0, "mode": "0"}, fields{}},
		{"permissions upper bound", fields{"permissions": 511}, fields{"permissions": 0777}},
		{"permissions decimal in range", fields{"permissions": 400}, fields{"permissions": 0620}},
		{"both with the same value", fields{"permissions": 0640, "mode": "640"}, fields{"permissions": 0640, "mode": "0640"}},
		{"none declared", fields{}, fields{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := fields{"path": "/srv/app/x", "content": "x", "allowed_base_path": "/srv/app"}
			declared, want := maps.Clone(base), maps.Clone(base)
			maps.Copy(declared, tt.declared)
			maps.Copy(want, tt.want)
			before := maps.Clone(declared)

			got, err := normalize(t, declared)
			require.NoError(t, err)
			assert.Equal(t, want, got, "only the declared mode fields change, and no key is added")
			assert.Equal(t, before, declared, "the input must not be changed")

			got["content"] = "changed"
			assert.Equal(t, before, declared, "the result must not share the input map")
		})
	}
}

// The canonical mode is only useful when it is exactly what Get emits. Zero is not
// a mode the module enforces.
func TestNormalizeDesired_ModeMatchesAsMap(t *testing.T) {
	for mode := 1; mode <= 0777; mode++ {
		got, err := normalize(t, fields{"mode": mode})
		require.NoError(t, err)
		for _, kind := range []string{"file", "directory"} {
			require.Equal(t, (&FileConfig{Type: kind, Permissions: mode}).AsMap()["mode"], got["mode"])
		}
	}
}

func TestNormalizeDesired_RefusedModes(t *testing.T) {
	tests := []struct {
		name     string
		declared fields
		field    string
	}{
		{"mode symbolic", fields{"mode": "rwxr-x"}, "mode"},
		{"mode not octal", fields{"mode": "0999"}, "mode"},
		{"mode Go octal prefix", fields{"mode": "0o640"}, "mode"},
		{"mode trailing text", fields{"mode": "0640junk"}, "mode"},
		{"mode surrounding space", fields{"mode": " 640 "}, "mode"},
		{"mode signed", fields{"mode": "+640"}, "mode"},
		{"mode negative string", fields{"mode": "-640"}, "mode"},
		{"mode empty", fields{"mode": ""}, "mode"},
		{"mode special bits", fields{"mode": "4755"}, "mode"},
		{"mode string beyond 64 bits", fields{"mode": "7777777777777777777777777"}, "mode"},
		{"mode number too large", fields{"mode": 750}, "mode"},
		{"mode null", fields{"mode": nil}, "mode"},
		{"mode bool", fields{"mode": true}, "mode"},
		{"mode list", fields{"mode": []interface{}{"0640"}}, "mode"},
		{"permissions number too large", fields{"permissions": 750}, "permissions"},
		{"permissions just too large", fields{"permissions": 512}, "permissions"},
		{"permissions negative", fields{"permissions": -1}, "permissions"},
		{"mode whole float", fields{"mode": float64(0640)}, "mode"},
		{"permissions whole float", fields{"permissions": float64(0640)}, "permissions"},
		{"permissions fraction", fields{"permissions": 416.5}, "permissions"},
		{"permissions NaN", fields{"permissions": math.NaN()}, "permissions"},
		{"permissions beyond int64", fields{"permissions": uint64(math.MaxUint64)}, "permissions"},
		{"permissions string", fields{"permissions": "0640"}, "permissions"},
		{"permissions null", fields{"permissions": nil}, "permissions"},
		{"bad permissions with a good mode", fields{"permissions": "0640", "mode": "0640"}, "permissions"},
		{"good permissions with a bad mode", fields{"permissions": 0640, "mode": "0999"}, "mode"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := normalize(t, tt.declared)
			require.ErrorIs(t, err, ErrInvalidPermissions)
			assert.ErrorContains(t, err, ErrInvalidPermissions.Error()+": "+tt.field+" ", "the error must name the field")
			assert.Nil(t, got)
		})
	}
}

func TestNormalizeDesired_ConflictingPermissionsAndMode(t *testing.T) {
	for _, tt := range []struct {
		declared fields
		want     string
	}{
		{fields{"permissions": 0640, "mode": "0600"}, "permissions 0640 and mode 0600"},
		{fields{"permissions": 0, "mode": "0640"}, "permissions 0 and mode 0640"},
		{fields{"permissions": 0640, "mode": "0000"}, "permissions 0640 and mode 0"},
	} {
		before := maps.Clone(tt.declared)
		_, err := normalize(t, tt.declared)
		require.ErrorIs(t, err, ErrInvalidPermissions)
		assert.ErrorContains(t, err, tt.want)
		assert.Equal(t, before, tt.declared, "the input must not be changed")
	}
}

// Get reports nothing about an absent resource but its state and type, so a declared
// field that describes a present one can never match it.
func TestNormalizeDesired_AbsentLeavesOutFieldsOfAPresentResource(t *testing.T) {
	declared := fields{
		"state": "absent", "type": "file", "path": "/srv/app/x", "allowed_base_path": "/srv/app",
		"mode": "644", "permissions": 0644, "content": "x", "owner": "root", "group": "root", "recursive": true,
	}
	before := maps.Clone(declared)

	got, err := normalize(t, declared)
	require.NoError(t, err)
	assert.Equal(t, fields{"state": "absent", "type": "file", "path": "/srv/app/x", "allowed_base_path": "/srv/app"}, got)
	assert.Equal(t, before, declared, "the input must not be changed")

	_, err = normalize(t, fields{"state": "absent", "mode": "0999"})
	assert.ErrorIs(t, err, ErrInvalidPermissions, "an unusable mode is refused for an absent resource too")
}

// A YAML number with a leading zero is octal and one without is decimal, which is
// why the documentation asks for the leading zero.
func TestNormalizeDesired_YAMLNumbers(t *testing.T) {
	var octal, decimal fields
	require.NoError(t, yaml.Unmarshal([]byte("mode: 0640\n"), &octal))
	require.NoError(t, yaml.Unmarshal([]byte("mode: 640\n"), &decimal))

	got, err := normalize(t, octal)
	require.NoError(t, err)
	assert.Equal(t, "0640", got["mode"])

	_, err = normalize(t, decimal)
	assert.ErrorContains(t, err, "leading zero")
}

// YAML decodes a number that looks octal but holds an 8 or a 9 as a decimal float.
// 0438 would become 0666, a mode nobody wrote.
func TestNormalizeDesired_YAMLNumbersWithANonOctalDigit(t *testing.T) {
	for _, field := range []string{"mode", "permissions"} {
		for _, number := range []string{"0438", "0390", "0080", "08", "0999"} {
			var declared fields
			require.NoError(t, yaml.Unmarshal([]byte(field+": "+number+"\n"), &declared))
			_, err := normalize(t, declared)
			assert.ErrorIs(t, err, ErrInvalidPermissions, "%s: %s", field, number)
			assert.ErrorContains(t, err, ": "+field+" ", "%s: %s", field, number)
		}
	}
}

// Set refuses an unusable mode by itself: a caller that did not normalise the
// config, such as the gRPC module server, must not get a file with a default mode.
func TestSet_RefusesUnusableModeBeforeWriting(t *testing.T) {
	for name, declared := range map[string]fields{
		"mode":        {"mode": "rwxr-x"},
		"permissions": {"permissions": "0640"},
	} {
		for _, kind := range []string{"file", "directory"} {
			t.Run(name+" "+kind, func(t *testing.T) {
				base := t.TempDir()
				path := filepath.Join(base, "target")
				config := fields{"type": kind, "content": "new", "allowed_base_path": base}
				maps.Copy(config, declared)

				err := New().Set(context.Background(), path, mapState(config))
				require.ErrorIs(t, err, ErrInvalidPermissions)
				_, statErr := os.Lstat(path)
				assert.ErrorIs(t, statErr, os.ErrNotExist, "nothing may be created")
			})
		}
	}
}

// mapState is a desired state as the module receives it from a caller: a plain map.
type mapState map[string]interface{}

func (s mapState) AsMap() map[string]interface{} { return s }
func (s mapState) ToYAML() ([]byte, error)       { return yaml.Marshal(map[string]interface{}(s)) }
func (s mapState) FromYAML(data []byte) error    { return yaml.Unmarshal(data, &s) }
func (s mapState) Validate() error               { return nil }
func (s mapState) GetManagedFields() []string    { return nil }
