//go:build !windows

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
)

// TestSyncConfigNow_DeliveredFileModeIsApplied: a delivered config carries every
// number as a protobuf double, and the file module refuses a float as a mode. The
// steward must hand the module an integer.
func TestSyncConfigNow_DeliveredFileModeIsApplied(t *testing.T) {
	f := newSerializationFixture(t)
	base := t.TempDir()
	modes := map[string]map[string]interface{}{
		"permissions": {"permissions": 0640},
		"mode-number": {"mode": 0640},
		"mode-string": {"mode": "640"},
	}
	var resources []*controllerpb.ResourceConfig
	for name, declared := range modes {
		config := map[string]interface{}{
			"path": filepath.Join(base, name), "allowed_base_path": base, "content": "delivered\n",
		}
		for field, value := range declared {
			config[field] = value
		}
		desired, err := structpb.NewStruct(config)
		require.NoError(t, err)
		resources = append(resources, &controllerpb.ResourceConfig{Name: name, Module: "file", Config: desired})
	}
	f.script(f.configPull(t, "v-mode", &controllerpb.StewardSettings{Id: f.c.stewardID}, resources))

	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-mode", nil))

	for name := range modes {
		info, err := os.Lstat(filepath.Join(base, name))
		require.NoError(t, err, name)
		assert.Equal(t, os.FileMode(0640), info.Mode().Perm(), name)
	}
}
