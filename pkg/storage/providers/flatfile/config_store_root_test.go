// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package flatfile_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/providers/flatfile"
)

// TestConfigStore_MissingRootIsNotNotFound: once the store root is gone (an
// unmounted volume, a removed directory) no read answers "not found": a get,
// an inherited resolve, a delete and a list fail with an error that is not
// ErrConfigNotFound, so no caller takes a store fault for "no configuration".
func TestConfigStore_MissingRootIsNotNotFound(t *testing.T) {
	ctx := context.Background()
	key := &cfgconfig.ConfigKey{TenantID: "root/msp-a/client-1", Namespace: "stewards", Name: "s1"}
	present := testEntry("root/msp-a", "stewards", "s1", []byte(`{"a":1}`), cfgconfig.ConfigFormatJSON)

	for name, read := range map[string]func(*flatfile.FlatFileConfigStore) error{
		"get": func(s *flatfile.FlatFileConfigStore) error {
			_, err := s.GetConfig(ctx, key)
			return err
		},
		"get of a stored key": func(s *flatfile.FlatFileConfigStore) error {
			_, err := s.GetConfig(ctx, present.Key)
			return err
		},
		"resolve with inheritance": func(s *flatfile.FlatFileConfigStore) error {
			_, err := s.ResolveConfigWithInheritance(ctx, key)
			return err
		},
		"delete": func(s *flatfile.FlatFileConfigStore) error {
			return s.DeleteConfig(ctx, key)
		},
		"list": func(s *flatfile.FlatFileConfigStore) error {
			_, err := s.ListConfigs(ctx, &cfgconfig.ConfigFilter{TenantID: "root/msp-a"})
			return err
		},
		"list of every tenant": func(s *flatfile.FlatFileConfigStore) error {
			_, err := s.ListConfigs(ctx, nil)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "configs-volume")
			store, err := flatfile.NewFlatFileConfigStore(root)
			require.NoError(t, err)
			require.NoError(t, store.StoreConfig(ctx, present))
			// With the root in place an absent key is "not found" and a list
			// succeeds.
			_, err = store.GetConfig(ctx, key)
			require.ErrorIs(t, err, cfgconfig.ErrConfigNotFound)

			require.NoError(t, os.RemoveAll(root))

			err = read(store)
			require.Error(t, err)
			assert.False(t, errors.Is(err, cfgconfig.ErrConfigNotFound), "a missing store root is not \"not found\": %v", err)
			assert.NotContains(t, err.Error(), root, "the error does not disclose the store path")
		})
	}
}
