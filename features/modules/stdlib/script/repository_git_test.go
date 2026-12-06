// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	. "github.com/cfgis/cfgms/features/modules/stdlib/script"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

func TestGitScriptRepositoryGet_MissingIsScriptNotFound(t *testing.T) {
	const tenantID = "tenant-a"
	library, err := NewTenantScriptRepository(pkgtesting.SetupTestStorage(t).GetConfigStore())
	require.NoError(t, err)
	seedTenantScript(t, library, tenantID, "deploy")
	repo, err := library.ForTenant(tenantID)
	require.NoError(t, err)

	stored, err := repo.Get("deploy", "1.0.0")
	require.NoError(t, err)
	require.Equal(t, "1.0.0", stored.Metadata.Version.String())

	for name, ref := range map[string]struct{ id, version string }{
		"unknown id, latest":         {"nope", ""},
		"unknown id, named version":  {"nope", "1.0.0"},
		"stored id, unknown version": {"deploy", "9.9.9"},
	} {
		t.Run(name, func(t *testing.T) {
			reads := map[string]func() (*VersionedScript, error){
				"Get":          func() (*VersionedScript, error) { return repo.Get(ref.id, ref.version) },
				"GetForTenant": func() (*VersionedScript, error) { return library.GetForTenant(tenantID, ref.id, ref.version) },
			}
			for read, call := range reads {
				vs, err := call()
				require.Error(t, err, read)
				assert.Nil(t, vs, read)
				assert.ErrorIs(t, err, ErrScriptNotFound, read)
				assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound, read)
			}
		})
	}
}
