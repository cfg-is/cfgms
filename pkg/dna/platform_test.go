// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dna

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWithPlatformArch(t *testing.T) {
	cases := []struct {
		name string
		in   map[string]string
		want map[string]string
	}{
		{
			name: "derives both from os and cpu_arch",
			in:   map[string]string{"os": "linux", "cpu_arch": "amd64", "hostname": "h"},
			want: map[string]string{"os": "linux", "cpu_arch": "amd64", "hostname": "h", "platform": "linux", "arch": "amd64"},
		},
		{
			name: "keeps a platform and arch already present",
			in:   map[string]string{"os": "linux", "cpu_arch": "amd64", "platform": "windows", "arch": "arm64"},
			want: map[string]string{"os": "linux", "cpu_arch": "amd64", "platform": "windows", "arch": "arm64"},
		},
		{
			name: "an empty target is filled",
			in:   map[string]string{"os": "darwin", "cpu_arch": "arm64", "platform": "", "arch": ""},
			want: map[string]string{"os": "darwin", "cpu_arch": "arm64", "platform": "darwin", "arch": "arm64"},
		},
		{
			name: "no cpu_arch reported leaves arch absent",
			in:   map[string]string{"os": "windows"},
			want: map[string]string{"os": "windows", "platform": "windows"},
		},
		{
			name: "no os reported leaves platform absent",
			in:   map[string]string{"cpu_arch": "arm64"},
			want: map[string]string{"cpu_arch": "arm64", "arch": "arm64"},
		},
		{
			name: "empty sources add nothing",
			in:   map[string]string{"os": "", "cpu_arch": ""},
			want: map[string]string{"os": "", "cpu_arch": ""},
		},
		{
			name: "nil stays nil",
			in:   nil,
			want: nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var before map[string]string
			if tc.in != nil {
				before = make(map[string]string, len(tc.in))
				for k, v := range tc.in {
					before[k] = v
				}
			}
			got := WithPlatformArch(tc.in)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, before, tc.in, "the input map is never modified")
		})
	}
}

func TestWithPlatformArch_ResultDoesNotAliasInput(t *testing.T) {
	in := map[string]string{"os": "linux", "cpu_arch": "amd64"}
	got := WithPlatformArch(in)
	got["extra"] = "x"
	_, leaked := in["extra"]
	assert.False(t, leaked, "a derived map is a copy")
}
