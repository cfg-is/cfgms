// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/dispatcher"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// isolatedQueueDatabaseDSN creates an empty database on the test PostgreSQL and
// drops it when the test ends: the sealing key is one secret per database, and a
// shared one would be left encrypted under this test's key file.
func isolatedQueueDatabaseDSN(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping PostgreSQL-backed test in short mode")
	}
	port := os.Getenv("CFGMS_TEST_DB_PORT")
	if port == "" {
		port = "5432"
	}
	base := fmt.Sprintf("host=localhost port=%s dbname=cfgms_test user=cfgms_test password=%s sslmode=disable",
		port, testutil.GetTestDBPassword())
	admin, err := sql.Open("postgres", base)
	require.NoError(t, err)
	t.Cleanup(func() { _ = admin.Close() })
	suffix := make([]byte, 8)
	_, err = rand.Read(suffix)
	require.NoError(t, err)
	name := "cfgms_srv_" + hex.EncodeToString(suffix)
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		if os.Getenv("CFGMS_TEST_INTEGRATION") == "1" {
			t.Fatalf("cannot create an isolated test database: %v", err)
		}
		t.Skip("PostgreSQL test database not reachable or cannot create databases:", err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			t.Logf("drop isolated test database: %v", err)
		}
	})
	return base + " dbname=" + name
}

// In cluster mode the queue the server builds queues and delivers an execution,
// and holds its sealing key in the secret store the server passes it.
func TestNewScriptDispatchStage_ClusterQueueDeliversAndUsesTheSecretStore(t *testing.T) {
	dsn := isolatedQueueDatabaseDSN(t)
	cfg := &config.Config{
		DataDir: t.TempDir(),
		HA:      &config.HAConfig{Mode: "cluster"},
		Storage: &config.StorageConfig{Provider: "database", Config: map[string]interface{}{"dsn": dsn}},
	}
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	storageManager, err := interfaces.CreateClusterStorageManager(dsn, hex.EncodeToString(key), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = storageManager.Close() })
	// How New builds the secret store it hands to the queue.
	secrets, err := api.NewSecretStore(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = secrets.Close() })
	logger := logging.NewNoopLogger()

	stage, err := newScriptDispatchStage(cfg, storageManager, registry.NewRegistry(), secrets, logger, &dispatcher.Config{
		ControlPlane: grpcCP.New(grpcCP.ModeServer), Logger: logger,
	})
	require.NoError(t, err)
	t.Cleanup(stage.queue.Stop)

	const keyRef = "system/execution-queue/sealing-key"
	_, err = secrets.GetSecret(context.Background(), keyRef)
	require.ErrorIs(t, err, secretsif.ErrSecretNotFound)

	require.NoError(t, stage.queue.QueueExecution("device-1", &scriptmodule.QueuedExecution{
		ExecutionID: "exec-1", Shell: scriptmodule.ShellBash, Parameters: map[string]string{"password": "server-wiring-value"},
	}))

	_, err = secrets.GetSecret(context.Background(), keyRef)
	require.NoError(t, err)
	db, err := sql.Open("postgres", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	var rows int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM cfgms_execution_queue WHERE execution_id = 'exec-1'`).Scan(&rows))
	assert.Equal(t, 1, rows, "the entry is in the shared queue")
	var sealed bool
	var stored string
	require.NoError(t, db.QueryRow(`SELECT payload ? $1, q::text FROM cfgms_execution_queue q WHERE execution_id = 'exec-1'`,
		business.SealedExecutionQueueField).Scan(&sealed, &stored))
	assert.True(t, sealed, "the entry is stored sealed")
	assert.NotContains(t, stored, "server-wiring-value")

	claimed, err := stage.queue.DequeueForDevice("device-1")
	require.NoError(t, err)
	require.Len(t, claimed, 1)
	assert.Equal(t, "server-wiring-value", claimed[0].Parameters["password"])
}
