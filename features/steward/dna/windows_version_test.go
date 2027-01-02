// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"io/fs"
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordedKey holds the values of the Windows version key of one device. A value that is
// not in it does not exist, as on a registry key.
type recordedKey struct {
	texts   map[string]string
	numbers map[string]uint64
}

func (k recordedKey) GetStringValue(name string) (string, uint32, error) {
	value, ok := k.texts[name]
	if !ok {
		return "", 0, fs.ErrNotExist
	}
	return value, 1, nil
}

func (k recordedKey) GetIntegerValue(name string) (uint64, uint32, error) {
	value, ok := k.numbers[name]
	if !ok {
		return 0, 0, fs.ErrNotExist
	}
	return value, 4, nil
}

func windowsKey(product, build string, revision uint64) recordedKey {
	return recordedKey{
		texts: map[string]string{"ProductName": product, "CurrentBuildNumber": build},
		numbers: map[string]uint64{
			"CurrentMajorVersionNumber": 10, "CurrentMinorVersionNumber": 0, "UBR": revision,
		},
	}
}

func TestReadWindowsVersion(t *testing.T) {
	for _, tt := range []struct {
		name                       string
		product, build             string
		revision                   uint64
		wantCaption, wantInVersion string
	}{
		{"Windows 10 22H2", "Windows 10 Pro", "19045", 5011, "Windows 10 Pro", "10.0.19045.5011"},
		{"build before Windows 11", "Windows 10 Pro", "21999", 1, "Windows 10 Pro", "10.0.21999.1"},
		{"first Windows 11", "Windows 10 Pro", "22000", 318, "Windows 11 Pro", "10.0.22000.318"},
		{"Windows 11 25H2", "Windows 10 Enterprise LTSC", "26200", 6584, "Windows 11 Enterprise LTSC", "10.0.26200.6584"},
		{"Windows 11 by its own name", "Windows 11 Home", "26200", 6584, "Windows 11 Home", "10.0.26200.6584"},
		{"Server 2022", "Windows Server 2022 Datacenter", "20348", 2762, "Windows Server 2022 Datacenter", "10.0.20348.2762"},
		{"Server 2025", "Windows Server 2025 Standard", "26100", 32684, "Windows Server 2025 Standard", "10.0.26100.32684"},
		{"revision zero", "Windows 10 Pro", "26200", 0, "Windows 11 Pro", "10.0.26200.0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			attrs := map[string]string{}
			require.NoError(t, readWindowsVersion(windowsKey(tt.product, tt.build, tt.revision), attrs))
			assert.Equal(t, map[string]string{
				"windows_caption":      tt.wantCaption,
				"windows_build_number": tt.build,
				"windows_version":      tt.wantInVersion,
			}, attrs)
		})
	}
}

// A value that cannot be read is named in the error, and the other facts stay.
func TestReadWindowsVersion_MissingValue(t *testing.T) {
	all := map[string]string{
		"windows_caption":      "Windows 11 Pro",
		"windows_build_number": "26200",
		"windows_version":      "10.0.26200.6584",
	}
	with := func(changed map[string]string) map[string]string {
		want := maps.Clone(all)
		for key, value := range changed {
			if value == "" {
				delete(want, key)
				continue
			}
			want[key] = value
		}
		return want
	}
	for _, tt := range []struct {
		missing string
		want    map[string]string
	}{
		{"UBR", with(map[string]string{"windows_version": "10.0.26200"})},
		{"ProductName", with(map[string]string{"windows_caption": ""})},
		{"CurrentMajorVersionNumber", with(map[string]string{"windows_version": ""})},
		{"CurrentMinorVersionNumber", with(map[string]string{"windows_version": ""})},
		// Without the build nothing tells Windows 11 from Windows 10.
		{"CurrentBuildNumber", map[string]string{"windows_caption": "Windows 10 Pro"}},
	} {
		t.Run(tt.missing, func(t *testing.T) {
			key := windowsKey("Windows 10 Pro", "26200", 6584)
			delete(key.texts, tt.missing)
			delete(key.numbers, tt.missing)
			attrs := map[string]string{}
			err := readWindowsVersion(key, attrs)
			require.ErrorIs(t, err, fs.ErrNotExist)
			assert.ErrorContains(t, err, tt.missing)
			assert.Equal(t, tt.want, attrs)
		})
	}

	t.Run("empty build", func(t *testing.T) {
		attrs := map[string]string{}
		err := readWindowsVersion(windowsKey("Windows Server 2025 Standard", "", 1), attrs)
		assert.ErrorContains(t, err, "CurrentBuildNumber")
		assert.Equal(t, map[string]string{"windows_caption": "Windows Server 2025 Standard"}, attrs)
	})
}
