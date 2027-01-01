// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/transport/tenantqueue"
)

const dnaLogSteward = "steward-dna-log"

// dnaLogFixture is a DNAHandler on a real ControllerService with durable fleet
// storage that already holds a complete record of dnaLogSteward.
type dnaLogFixture struct {
	handler *DNAHandler
	fleet   *fleetStorage.Manager
	logs    *recordingLogger
}

func newDNALogFixture(t *testing.T) *dnaLogFixture {
	t.Helper()
	cfg := fleetStorage.DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.EnableDeduplication = false
	fleet, err := fleetStorage.NewManager(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = fleet.Close() })

	logs := &recordingLogger{}
	svc := service.NewControllerServiceWithStorage(logs, fleet)
	require.NoError(t, svc.RegisterStewardWithAttributes(dnaLogSteward, "t1", "", "active",
		map[string]string{"hostname": "h", "os": "linux"}))
	return &dnaLogFixture{
		handler: NewDNAHandler(logs, tenantqueue.NewTenantQueue(), svc),
		fleet:   fleet,
		logs:    logs,
	}
}

// sync streams a full snapshot of attrs to the handler and requires the steward
// to be answered with Accepted.
func (f *dnaLogFixture) sync(t *testing.T, attrs map[string]string) {
	t.Helper()
	ctx := peerContextWithCA(t, newTestCA(t), dnaLogSteward)
	stream := newTestDNAStream(ctx, dnaChunksFor(t, dnaLogSteward, attrs, 1)...)
	require.NoError(t, f.handler.HandleGRPC(stream))
	require.NotNil(t, stream.resp)
	assert.True(t, stream.resp.GetAccepted())
}

func TestDNAHandler_RefusedSnapshotLoggedAsRefused(t *testing.T) {
	f := newDNALogFixture(t)

	f.sync(t, map[string]string{"hostname": "h"})

	logs := f.logs.all()
	assert.Contains(t, logs, "WARN DNA sync refused; the stored record is unchanged")
	assert.NotContains(t, logs, "persisted")
	assert.NotContains(t, logs, "synced")

	record, err := f.fleet.GetLatestByDeviceID(context.Background(), dnaLogSteward)
	require.NoError(t, err)
	require.NotNil(t, record)
	assert.Equal(t, "linux", service.FlattenDNAFragments(record.DNA.GetFragments())["os"])
}

func TestDNAHandler_StoredSnapshotLoggedAsPersisted(t *testing.T) {
	f := newDNALogFixture(t)

	f.sync(t, map[string]string{"hostname": "h2", "os": "linux"})

	logs := f.logs.all()
	assert.Contains(t, logs, "INFO DNA sync persisted")
	assert.NotContains(t, logs, "DNA sync refused")
	assert.NotContains(t, logs, "not written to storage")
}

func TestDNAHandler_FailedStoreNotLoggedAsPersisted(t *testing.T) {
	f := newDNALogFixture(t)
	require.NoError(t, f.fleet.Close())

	f.sync(t, map[string]string{"hostname": "h2", "os": "linux"})

	logs := f.logs.all()
	assert.Contains(t, logs, "ERROR Failed to persist DNA to fleet storage")
	assert.Contains(t, logs, "WARN DNA sync accepted but not written to storage")
	assert.NotContains(t, logs, "persisted")
	assert.NotContains(t, logs, "DNA sync refused")
}
