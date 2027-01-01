// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// levelConfigTestWrite runs one modifyLevelConfig on the server's real config store.
func levelConfigTestWrite(server *Server, key *cfgconfig.ConfigKey, mutate func(*stewardtypes.StewardConfig) (bool, error)) (*httptest.ResponseRecorder, bool, bool) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/level-config-test", nil)
	_, changed, ok := server.modifyLevelConfig(rec, req, server.rebootWindowConfigStore(), levelConfigWrite{
		key: key, actorID: "level-config-test", source: "level-config-test", target: "steward/" + key.Name,
	}, mutate)
	return rec, changed, ok
}

func readLevelConfigForTest(t *testing.T, server *Server, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, *stewardtypes.StewardConfig) {
	t.Helper()
	entry, err := server.rebootWindowConfigStore().GetConfig(context.Background(), key)
	require.NoError(t, err)
	cfg := &stewardtypes.StewardConfig{}
	require.NoError(t, yaml.Unmarshal(entry.Data, cfg))
	return entry, cfg
}

// Concurrent read-modify-writes of one level's document lose no update: each write
// runs inside the store's atomic update, so every field each writer set survives.
func TestModifyLevelConfig_ConcurrentWritesLoseNothing(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	key := stewardLevelConfigKey("level-config-tenant", "level-config-steward")

	const writers = 12
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec, changed, ok := levelConfigTestWrite(server, key, func(c *stewardtypes.StewardConfig) (bool, error) {
				if c.Modules == nil {
					c.Modules = map[string]string{}
				}
				c.Modules[fmt.Sprintf("module-%02d", i)] = "v1.0.0"
				return true, nil
			})
			assert.True(t, ok, rec.Body.String())
			assert.True(t, changed)
		}(i)
	}
	wg.Wait()

	_, cfg := readLevelConfigForTest(t, server, key)
	assert.Len(t, cfg.Modules, writers, "every concurrent write must survive")
}

// A mutation that changes nothing stores nothing; a refusal writes its own response and
// stores nothing.
func TestModifyLevelConfig_UnchangedAndRefusedWritesStoreNothing(t *testing.T) {
	server := setupTestServer(t)
	key := stewardLevelConfigKey("level-config-tenant", "level-config-steward-2")

	_, changed, ok := levelConfigTestWrite(server, key, func(c *stewardtypes.StewardConfig) (bool, error) {
		c.Steward.ConvergeInterval = "30m"
		return true, nil
	})
	require.True(t, ok)
	require.True(t, changed)
	before, _ := readLevelConfigForTest(t, server, key)

	_, changed, ok = levelConfigTestWrite(server, key, func(c *stewardtypes.StewardConfig) (bool, error) {
		return false, nil
	})
	require.True(t, ok)
	assert.False(t, changed)

	rec, changed, ok := levelConfigTestWrite(server, key, func(c *stewardtypes.StewardConfig) (bool, error) {
		c.Steward.ConvergeInterval = "5m"
		return true, &levelConfigRefusal{status: http.StatusConflict, code: "TEST_REFUSED", message: "refused for the test"}
	})
	assert.False(t, ok)
	assert.False(t, changed)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, rec.Body.String(), "TEST_REFUSED")

	after, cfg := readLevelConfigForTest(t, server, key)
	assert.Equal(t, before.Data, after.Data)
	assert.Equal(t, before.UpdatedAt, after.UpdatedAt)
	assert.Equal(t, "30m", cfg.Steward.ConvergeInterval)
}
