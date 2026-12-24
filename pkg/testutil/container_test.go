// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package testutil

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContainerMarkerExists(t *testing.T) {
	tests := []struct {
		name    string
		present []string
		want    bool
	}{
		{name: "only the Docker marker", present: []string{dockerContainerMarker}, want: true},
		{name: "only the podman marker", present: []string{podmanContainerMarker}, want: true},
		{name: "both markers", present: []string{dockerContainerMarker, podmanContainerMarker}, want: true},
		{name: "no marker", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for _, marker := range tt.present {
				path := filepath.Join(root, marker)
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
				require.NoError(t, os.WriteFile(path, nil, 0o600))
			}

			assert.Equal(t, tt.want, containerMarkerExists(
				filepath.Join(root, dockerContainerMarker),
				filepath.Join(root, podmanContainerMarker),
			))
		})
	}
}

// TestContainerMarkerPaths pins the two paths the engines really create: the
// table above would also pass with a misspelled marker.
func TestContainerMarkerPaths(t *testing.T) {
	assert.Equal(t, "/.dockerenv", dockerContainerMarker)
	assert.Equal(t, "/run/.containerenv", podmanContainerMarker)
}
