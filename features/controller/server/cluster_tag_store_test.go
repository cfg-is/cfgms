// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Tests of the tag store that newControllerService wires (Issue #7477): every node of a
// cluster has the tags of the shared store, with the tags of its SQLite file carried over
// into it, and a single node keeps them in its file.
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	common "github.com/cfgis/cfgms/api/proto/common"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/config"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	controllerTransport "github.com/cfgis/cfgms/features/controller/transport"
	"github.com/cfgis/cfgms/features/tenant"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	dataplaneTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const tagsDifferedWarning = "Steward tags of this node differ from the shared ones: the union is stored, and a tag that was removed on another node can be back"

// tagNodeConfig returns the configuration of one controller node with its own SQLite path
// in its own directory.
func tagNodeConfig(t *testing.T, mode string) *config.Config {
	t.Helper()
	return &config.Config{
		HA:      &config.HAConfig{Mode: mode},
		Storage: &config.StorageConfig{SQLitePath: filepath.Join(t.TempDir(), "controller.db")},
	}
}

type tagNode struct {
	service *service.ControllerService
	tags    *tagstore.Store
	opened  openedStoreList
}

func (n *tagNode) stop(logger logging.Logger) {
	n.opened.releaseAll(logger)
	n.opened = nil
}

// startTagNode builds a controller node as the server does: its tag store is the one
// newControllerService returns.
func startTagNode(t *testing.T, cfg *config.Config, logger logging.Logger, sm *interfaces.StorageManager, dna *fleetStorage.Manager) (*tagNode, error) {
	t.Helper()
	node := &tagNode{}
	var err error
	node.service, node.tags, err = newControllerService(cfg, logger, sm,
		tenant.NewManager(sm.GetTenantStore(), nil), dna, &node.opened)
	t.Cleanup(func() { node.stop(logger) })
	return node, err
}

func mustStartTagNode(t *testing.T, cfg *config.Config, logger logging.Logger, sm *interfaces.StorageManager) *tagNode {
	t.Helper()
	node, err := startTagNode(t, cfg, logger, sm, nil)
	require.NoError(t, err)
	require.NotNil(t, node.tags)
	return node
}

// uniqueStewardID returns a steward ID no other test uses and removes its shared tags
// when the test ends.
func uniqueStewardID(t *testing.T, sm *interfaces.StorageManager, name string) string {
	t.Helper()
	id := fmt.Sprintf("tags-%s-%d", name, time.Now().UnixNano())
	t.Cleanup(func() {
		assert.NoError(t, sm.GetStewardTagStore().DeleteStewardTags(context.Background(), id))
	})
	return id
}

// writeLocalTags sets the tags in the SQLite file of a node, as a build that keeps them
// there does.
func writeLocalTags(t *testing.T, cfg *config.Config, tags map[string][]string) {
	t.Helper()
	ctx := context.Background()
	store, err := tagstore.NewFromDSN(cfg.Storage.SQLitePath, logging.NewNoopLogger())
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	require.NoError(t, store.Initialize(ctx))
	for stewardID, list := range tags {
		require.NoError(t, store.Set(ctx, stewardID, list))
	}
}

// localTagRows returns the rows of the SQLite file of a node as they are stored.
func localTagRows(t *testing.T, cfg *config.Config) []string {
	t.Helper()
	db, err := sqlitefile.Open(cfg.Storage.SQLitePath)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	rows, err := db.QueryContext(context.Background(), `SELECT steward_id, tags, updated_at FROM steward_tags`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	var result []string
	for rows.Next() {
		var id, tags, updatedAt string
		require.NoError(t, rows.Scan(&id, &tags, &updatedAt))
		result = append(result, id+" "+tags+" "+updatedAt)
	}
	require.NoError(t, rows.Err())
	sort.Strings(result)
	return result
}

func requireTags(t *testing.T, node *tagNode, stewardID string, want ...string) {
	t.Helper()
	got, err := node.tags.Get(context.Background(), stewardID)
	require.NoError(t, err)
	if len(want) == 0 {
		assert.Empty(t, got)
		return
	}
	assert.Equal(t, want, got)
}

// recordedChunks receives the configuration a ConfigHandler sends.
type recordedChunks struct {
	grpc.ServerStreamingServer[transportpb.ConfigChunk]
	chunks []*transportpb.ConfigChunk
}

func (r *recordedChunks) Send(chunk *transportpb.ConfigChunk) error {
	r.chunks = append(r.chunks, chunk)
	return nil
}

// stewardPeer returns a context whose gRPC peer holds a client certificate of stewardID.
func stewardPeer(t *testing.T, ca *cfgcert.CA, stewardID string) context.Context {
	t.Helper()
	issued, err := ca.GenerateClientCertificate(&cfgcert.ClientCertConfig{CommonName: stewardID, ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	block, _ := pem.Decode(issued.CertificatePEM)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates:  []*x509.Certificate{cert},
		VerifiedChains:    [][]*x509.Certificate{{cert}},
		HandshakeComplete: true,
	}}})
}

func newTagTestSigner(t *testing.T, ca *cfgcert.CA) signature.Signer {
	t.Helper()
	issued, err := ca.GenerateServerCertificate(&cfgcert.ServerCertConfig{
		CommonName: "controller-signing", DNSNames: []string{"localhost"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	signer, err := signature.NewSigner(&signature.SignerConfig{PrivateKeyPEM: issued.PrivateKeyPEM, CertificatePEM: issued.CertificatePEM})
	require.NoError(t, err)
	return signer
}

// configNode is what a node answers configuration reads with.
type configNode struct {
	*tagNode
	configs *service.ConfigurationServiceV2
	handler *controllerTransport.ConfigHandler
}

// pulled returns the configuration that a pull of stewardID receives.
func (n *configNode) pulled(t *testing.T, ca *cfgcert.CA, stewardID string) string {
	t.Helper()
	stream := &recordedChunks{}
	err := n.handler.HandleGRPC(stewardPeer(t, ca, stewardID), &transportpb.ConfigSyncRequest{StewardId: stewardID}, stream)
	require.NoError(t, err, "code %s", status.Code(err))
	require.Equal(t, codes.OK, status.Code(err))
	var data []byte
	for _, chunk := range stream.chunks {
		data = append(data, chunk.Data...)
	}
	var transfer dataplaneTypes.ConfigTransfer
	require.NoError(t, json.Unmarshal(data, &transfer))
	return string(transfer.Data)
}

// requireKiosk asserts whether the role that selects by tag is in the configuration that
// node resolves and delivers for stewardID. The role that selects by os is always in it.
func requireKiosk(t *testing.T, node *configNode, ca *cfgcert.CA, tenantID, stewardID string, want bool) {
	t.Helper()
	effective, err := node.configs.GetEffectiveConfiguration(ctxkeys.WithSystem(context.Background()), tenantID, stewardID)
	require.NoError(t, err)
	resolved, err := json.Marshal(effective)
	require.NoError(t, err)
	for _, got := range []string{string(resolved), node.pulled(t, ca, stewardID)} {
		assert.Contains(t, got, "base-resource")
		if want {
			assert.Contains(t, got, "kiosk-resource")
		} else {
			assert.NotContains(t, got, "kiosk-resource")
		}
	}
}

func storeTagRole(t *testing.T, store cfgconfig.ConfigStore, tenantID, name, selector string) {
	t.Helper()
	role, err := json.Marshal(map[string]interface{}{"name": name, "selector": selector, "fragment": stewardtypes.StewardConfig{
		Modules: map[string]string{"file": "file"},
		Resources: []stewardtypes.ResourceConfig{
			{Name: name + "-resource", Module: "file", Config: map[string]interface{}{"path": "/tmp/" + name}},
		},
	}})
	require.NoError(t, err)
	require.NoError(t, store.StoreConfig(ctxkeys.WithSystem(context.Background()), &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "role-policies", Name: name},
		Data: role, Format: cfgconfig.ConfigFormatJSON,
	}))
}

// A tag set or removed through one node of a cluster is set or removed on every node, and a
// role that selects by the tag is in, or out of, the configuration that each node resolves
// and delivers: for a steward attached to either node and for one that both know only from
// its durable record.
func TestClusterNodes_ShareStewardTags(t *testing.T) {
	ctx := ctxkeys.WithSystem(context.Background())
	logger := logging.NewNoopLogger()
	smA := clusterStorageManagerOrSkip(t)
	smB := clusterStorageManagerOrSkip(t)

	dnaConfig := fleetStorage.DefaultConfig()
	dnaConfig.DataDir = t.TempDir()
	dna, err := fleetStorage.NewManager(dnaConfig, logger)
	require.NoError(t, err)
	t.Cleanup(func() { _ = dna.Close() })

	ca, err := cfgcert.NewCA(&cfgcert.CAConfig{Organization: "CFGMS Tag Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	signer := newTagTestSigner(t, ca)

	startNode := func(sm *interfaces.StorageManager) *configNode {
		node, err := startTagNode(t, tagNodeConfig(t, "cluster"), logger, sm, dna)
		require.NoError(t, err)
		require.NotNil(t, node.tags)
		configs := service.NewConfigurationServiceV2(logger, sm, node.service)
		t.Cleanup(configs.Close)
		return &configNode{tagNode: node, configs: configs,
			handler: controllerTransport.NewConfigHandler(configs, logger, signer).WithControllerService(node.service)}
	}
	nodeA, nodeB := startNode(smA), startNode(smB)
	require.NotSame(t, nodeA.tags, nodeB.tags)

	tenantID := fmt.Sprintf("tags-tenant-%d", time.Now().UnixNano())
	require.NoError(t, smA.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: tenantID, Name: tenantID, Status: business.TenantStatusActive}))
	storeTagRole(t, smA.GetConfigStore(), tenantID, "base", "os:linux")
	storeTagRole(t, smA.GetConfigStore(), tenantID, "kiosk", "tag:kiosk")

	// The stewards appear after both nodes have loaded their registries.
	osFragment, err := sdna.NewFragment("host:os", "test", sdna.MapState{"os": "linux"})
	require.NoError(t, err)
	addSteward := func(name string, attachedTo *configNode) string {
		id := uniqueStewardID(t, smA, name)
		require.NoError(t, smA.GetStewardStore().RegisterSteward(ctx,
			&business.StewardRecord{ID: id, TenantID: tenantID, Status: business.StewardStatusActive}))
		require.NoError(t, dna.Store(ctx, id, &common.DNA{Id: id, Fragments: []*common.Fragment{osFragment}},
			&fleetStorage.StoreOptions{TenantID: tenantID, Status: "active"}))
		if attachedTo != nil {
			require.NoError(t, attachedTo.service.RegisterStewardWithAttributes(id, tenantID, "", "active", map[string]string{"os": "linux"}))
		}
		return id
	}
	stewards := []string{addSteward("on-a", nodeA), addSteward("on-b", nodeB), addSteward("record-only", nil)}

	// requireOnBoth asserts the tags of id, and the role they select, on both nodes.
	requireOnBoth := func(id string, tags ...string) {
		for _, node := range []*configNode{nodeA, nodeB} {
			requireTags(t, node.tagNode, id, tags...)
			requireKiosk(t, node, ca, tenantID, id, len(tags) > 0)
		}
	}
	directions := []struct{ setThrough, removeThrough *configNode }{{nodeA, nodeB}, {nodeB, nodeA}}

	for _, id := range stewards {
		requireOnBoth(id)
		for _, direction := range directions {
			require.NoError(t, direction.setThrough.tags.Set(ctx, id, []string{"kiosk"}))
			requireOnBoth(id, "kiosk")

			_, err := direction.removeThrough.tags.Update(ctx, id, func([]string) ([]string, error) { return []string{}, nil })
			require.NoError(t, err)
			requireOnBoth(id)
		}
	}
}

func TestClusterNodes_CarryOverLocalTags(t *testing.T) {
	ctx := context.Background()
	smA := clusterStorageManagerOrSkip(t)
	smB := clusterStorageManagerOrSkip(t)
	both := uniqueStewardID(t, smA, "both")
	onlyA := uniqueStewardID(t, smA, "only-a")
	onlyB := uniqueStewardID(t, smA, "only-b")
	cfgA, cfgB := tagNodeConfig(t, "cluster"), tagNodeConfig(t, "cluster")
	writeLocalTags(t, cfgA, map[string][]string{both: {"zulu", "alpha"}, onlyA: {"from-a"}})
	writeLocalTags(t, cfgB, map[string][]string{both: {"bravo"}, onlyB: {"from-b"}})
	rowsA, rowsB := localTagRows(t, cfgA), localTagRows(t, cfgB)

	logA, logB := logging.NewCapturingLogger(), logging.NewCapturingLogger()
	nodeA := mustStartTagNode(t, cfgA, logA, smA)
	_, warned := logA.FindWarn(tagsDifferedWarning)
	assert.False(t, warned, "the first node finds no shared entry")
	info, ok := logA.FindInfo("Steward tags of this node carried over to the shared store")
	require.True(t, ok)
	assert.Equal(t, 2, info["carried"])

	nodeB := mustStartTagNode(t, cfgB, logB, smB)
	for _, node := range []*tagNode{nodeA, nodeB} {
		requireTags(t, node, both, "alpha", "bravo", "zulu")
		requireTags(t, node, onlyA, "from-a")
		requireTags(t, node, onlyB, "from-b")
	}
	require.Equal(t, 1, logB.WarnCount())
	warning, ok := logB.FindWarn(tagsDifferedWarning)
	require.True(t, ok)
	assert.Equal(t, both, warning["steward_id"])
	assert.Equal(t, "alpha,zulu", warning["shared_tags"])
	assert.Equal(t, "bravo", warning["node_tags"])
	assert.Equal(t, "alpha,bravo,zulu", warning["stored_tags"])
	assert.Equal(t, rowsA, localTagRows(t, cfgA), "the local rows are unchanged")
	assert.Equal(t, rowsB, localTagRows(t, cfgB), "the local rows are unchanged")

	t.Run("a removed tag does not come back when a node starts again", func(t *testing.T) {
		require.NoError(t, nodeB.tags.Set(ctx, both, []string{"alpha"}))
		require.NoError(t, nodeB.tags.Delete(ctx, onlyA))
		nodeA.stop(logA)
		restartLog := logging.NewCapturingLogger()
		restarted := mustStartTagNode(t, cfgA, restartLog, smA)
		requireTags(t, restarted, both, "alpha")
		requireTags(t, restarted, onlyA)
		assert.Zero(t, restartLog.WarnCount())
		_, carried := restartLog.FindInfo("Steward tags of this node carried over to the shared store")
		assert.False(t, carried)
	})

	t.Run("a row changed during a rollback is carried at the next start", func(t *testing.T) {
		writeLocalTags(t, cfgA, map[string][]string{onlyA: {"set-in-rollback"}})
		restarted := mustStartTagNode(t, cfgA, logging.NewNoopLogger(), smA)
		requireTags(t, restarted, onlyA, "set-in-rollback")
		requireTags(t, nodeB, onlyA, "set-in-rollback")
		requireTags(t, restarted, both, "alpha")
	})

	t.Run("an entry emptied through the shared store is merged and logged", func(t *testing.T) {
		emptied := uniqueStewardID(t, smA, "emptied")
		require.NoError(t, nodeB.tags.Set(ctx, emptied, []string{"gone"}))
		require.NoError(t, nodeB.tags.Set(ctx, emptied, []string{}))
		cfg := tagNodeConfig(t, "cluster")
		writeLocalTags(t, cfg, map[string][]string{emptied: {"gone"}})
		log := logging.NewCapturingLogger()
		old := mustStartTagNode(t, cfg, log, smA)
		requireTags(t, old, emptied, "gone")
		warning, ok := log.FindWarn(tagsDifferedWarning)
		require.True(t, ok)
		assert.Equal(t, emptied, warning["steward_id"])
		assert.Equal(t, "", warning["shared_tags"])
		assert.Equal(t, "gone", warning["node_tags"])
		assert.Equal(t, "gone", warning["stored_tags"])
	})
}

// execLocalTagSQL runs a statement on the SQLite tag file of a node.
func execLocalTagSQL(t *testing.T, cfg *config.Config, query string, args ...any) {
	t.Helper()
	db, err := sqlitefile.Open(cfg.Storage.SQLitePath)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	_, err = db.ExecContext(context.Background(), query, args...)
	require.NoError(t, err)
}

// execSharedTagSQL runs a statement on the PostgreSQL database that the nodes share.
func execSharedTagSQL(t *testing.T, query string, args ...any) {
	t.Helper()
	db, err := sql.Open("postgres", buildStorageRequirementsWiringPostgresDSN())
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	_, err = db.ExecContext(context.Background(), query, args...)
	require.NoError(t, err)
}

func sharedTagEntry(t *testing.T, sm *interfaces.StorageManager, stewardID string) *business.StewardTagEntry {
	t.Helper()
	entry, err := sm.GetStewardTagStore().GetStewardTags(context.Background(), stewardID)
	require.NoError(t, err)
	require.NotNil(t, entry)
	return entry
}

func TestClusterNode_CarryOverOfListsThatDifferOnlyInOrder(t *testing.T) {
	sm := clusterStorageManagerOrSkip(t)
	id := uniqueStewardID(t, sm, "order")
	_, err := sm.GetStewardTagStore().UpdateStewardTags(context.Background(), id,
		func([]string) ([]string, error) { return []string{"zulu", "alpha"}, nil })
	require.NoError(t, err)
	before := sharedTagEntry(t, sm, id)
	cfg := tagNodeConfig(t, "cluster")
	writeLocalTags(t, cfg, map[string][]string{id: {"alpha", "zulu"}})

	log := logging.NewCapturingLogger()
	mustStartTagNode(t, cfg, log, sm)

	assert.Zero(t, log.WarnCount())
	after := sharedTagEntry(t, sm, id)
	assert.Equal(t, []string{"zulu", "alpha"}, after.Tags)
	assert.True(t, after.ChangedAt.Equal(before.ChangedAt), "got %s", after.ChangedAt)
}

func TestClusterNode_CarryOverOfAnEmptyListWithoutASharedEntry(t *testing.T) {
	sm := clusterStorageManagerOrSkip(t)
	id := uniqueStewardID(t, sm, "no-tags")
	cfg := tagNodeConfig(t, "cluster")
	writeLocalTags(t, cfg, map[string][]string{id: {}})

	log := logging.NewCapturingLogger()
	node := mustStartTagNode(t, cfg, log, sm)

	assert.Zero(t, log.WarnCount())
	info, ok := log.FindInfo("Steward tags of this node carried over to the shared store")
	require.True(t, ok)
	assert.Equal(t, 1, info["carried"])
	assert.Empty(t, sharedTagEntry(t, sm, id).Tags)
	requireTags(t, node, id)
}

func TestClusterNode_CarryOverKeepsTheLocalTimeAndLogsTheTags(t *testing.T) {
	sm := clusterStorageManagerOrSkip(t)
	id := uniqueStewardID(t, sm, "local-time")
	cfg := tagNodeConfig(t, "cluster")
	writeLocalTags(t, cfg, map[string][]string{id: {"web", "prod"}})
	localTime := time.Date(2020, 1, 2, 3, 4, 5, 123456000, time.UTC)
	execLocalTagSQL(t, cfg, `UPDATE steward_tags SET updated_at = ?`, localTime.Format(time.RFC3339Nano))

	log := logging.NewCapturingLogger()
	mustStartTagNode(t, cfg, log, sm)

	entry := sharedTagEntry(t, sm, id)
	assert.True(t, entry.ChangedAt.Equal(localTime), "got %s", entry.ChangedAt)
	info, ok := log.FindInfo("Carrying over the steward tags of this node")
	require.True(t, ok)
	assert.Equal(t, id, info["steward_id"])
	assert.Equal(t, "web,prod", info["node_tags"])
	assert.Equal(t, "prod,web", info["stored_tags"])
	assert.Equal(t, "", info["shared_tags"])
}

// insertLocalTagRows writes one row for each steward in one transaction.
func insertLocalTagRows(t *testing.T, cfg *config.Config, stewardIDs []string) {
	t.Helper()
	ctx := context.Background()
	writeLocalTags(t, cfg, nil)
	db, err := sqlitefile.Open(cfg.Storage.SQLitePath)
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, id := range stewardIDs {
		_, err := tx.ExecContext(ctx, `INSERT INTO steward_tags (steward_id, tags, updated_at) VALUES (?, ?, ?)`,
			id, `["bulk"]`, time.Now().UTC().Format(time.RFC3339Nano))
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit())
}

// The rows are asked for in batches of 1000.
func TestClusterNode_CarryOverOfMoreRowsThanOneBatch(t *testing.T) {
	sm := clusterStorageManagerOrSkip(t)
	prefix := fmt.Sprintf("tags-bulk-%d-", time.Now().UnixNano())
	ids := make([]string, 1001)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s%04d", prefix, i)
	}
	t.Cleanup(func() {
		execSharedTagSQL(t, `DELETE FROM cfgms_steward_tags WHERE starts_with(steward_id, $1)`, prefix)
	})
	cfg := tagNodeConfig(t, "cluster")
	insertLocalTagRows(t, cfg, ids)

	log := logging.NewCapturingLogger()
	mustStartTagNode(t, cfg, log, sm)

	info, ok := log.FindInfo("Steward tags of this node carried over to the shared store")
	require.True(t, ok)
	assert.Equal(t, len(ids), info["carried"])
	entries, err := sm.GetStewardTagStore().ListStewardTags(context.Background(), ids)
	require.NoError(t, err)
	require.Len(t, entries, len(ids))
	for _, id := range ids {
		require.Equal(t, []string{"bulk"}, entries[id].Tags, id)
	}
}

// A write to the shared store that fails stops the start. The next start carries the rows
// that are left, and no earlier row a second time.
func TestClusterNode_FailedSharedWriteStopsTheStart(t *testing.T) {
	ctx := context.Background()
	sm := clusterStorageManagerOrSkip(t)
	// The rows are carried in the order of the steward IDs.
	first := uniqueStewardID(t, sm, "write-a")
	middle := uniqueStewardID(t, sm, "write-b")
	last := uniqueStewardID(t, sm, "write-c")
	execSharedTagSQL(t, `INSERT INTO cfgms_steward_tags (steward_id, tags, changed_at)
		VALUES ($1, '{"not":"a list"}', clock_timestamp())`, middle)
	cfg := tagNodeConfig(t, "cluster")
	writeLocalTags(t, cfg, map[string][]string{first: {"one"}, middle: {"two"}, last: {"three"}})

	node, err := startTagNode(t, cfg, logging.NewNoopLogger(), sm, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, sqlitefile.FilePath(cfg.Storage.SQLitePath))
	assert.ErrorContains(t, err, middle)
	assert.Nil(t, node.tags)
	assert.Equal(t, []string{"one"}, sharedTagEntry(t, sm, first).Tags)

	// A tag removed after the failed start stays removed.
	_, err = sm.GetStewardTagStore().UpdateStewardTags(ctx, first,
		func([]string) ([]string, error) { return []string{}, nil })
	require.NoError(t, err)
	execSharedTagSQL(t, `UPDATE cfgms_steward_tags SET tags = '["repaired"]' WHERE steward_id = $1`, middle)

	log := logging.NewCapturingLogger()
	restarted := mustStartTagNode(t, cfg, log, sm)
	info, ok := log.FindInfo("Steward tags of this node carried over to the shared store")
	require.True(t, ok)
	assert.Equal(t, 2, info["carried"])
	requireTags(t, restarted, first)
	requireTags(t, restarted, middle, "repaired", "two")
	requireTags(t, restarted, last, "three")
}

func TestClusterNode_CarryOverLogsLongListsInFull(t *testing.T) {
	sm := clusterStorageManagerOrSkip(t)
	id := uniqueStewardID(t, sm, "long")
	_, err := sm.GetStewardTagStore().UpdateStewardTags(context.Background(), id,
		func([]string) ([]string, error) { return []string{"shared"}, nil })
	require.NoError(t, err)
	long := make([]string, 20)
	for i := range long {
		long[i] = fmt.Sprintf("t%02d%s", i, strings.Repeat("x", 61))
		require.Len(t, long[i], 64)
	}
	cfg := tagNodeConfig(t, "cluster")
	writeLocalTags(t, cfg, map[string][]string{id: long})

	log := logging.NewCapturingLogger()
	mustStartTagNode(t, cfg, log, sm)

	warning, ok := log.FindWarn(tagsDifferedWarning)
	require.True(t, ok)
	assert.Equal(t, "shared", warning["shared_tags"])
	assert.Equal(t, strings.Join(long, ","), warning["node_tags"])
	assert.Equal(t, "shared,"+strings.Join(long, ","), warning["stored_tags"])
}

// A cluster node that cannot carry its tags over does not start.
func TestClusterNode_UnreadableLocalTagsStopTheStart(t *testing.T) {
	ctx := context.Background()
	sm := clusterStorageManagerOrSkip(t)

	t.Run("a row that cannot be decoded", func(t *testing.T) {
		broken := uniqueStewardID(t, sm, "broken")
		cfg := tagNodeConfig(t, "cluster")
		writeLocalTags(t, cfg, nil)
		db, err := sqlitefile.Open(cfg.Storage.SQLitePath)
		require.NoError(t, err)
		_, err = db.ExecContext(ctx,
			`INSERT INTO steward_tags (steward_id, tags, updated_at) VALUES (?, ?, ?)`, broken, "{not a list", "then")
		require.NoError(t, err)
		require.NoError(t, db.Close())

		node, err := startTagNode(t, cfg, logging.NewNoopLogger(), sm, nil)
		require.Error(t, err)
		assert.ErrorContains(t, err, sqlitefile.FilePath(cfg.Storage.SQLitePath))
		assert.ErrorContains(t, err, broken)
		assert.Nil(t, node.service)
		assert.Nil(t, node.tags)
	})

	t.Run("a table with other columns", func(t *testing.T) {
		cfg := tagNodeConfig(t, "cluster")
		execLocalTagSQL(t, cfg, `CREATE TABLE steward_tags (steward_id TEXT, other TEXT)`)
		_, err := startTagNode(t, cfg, logging.NewNoopLogger(), sm, nil)
		assert.ErrorContains(t, err, "tag store: cannot")
		assert.ErrorContains(t, err, sqlitefile.FilePath(cfg.Storage.SQLitePath))
	})

	t.Run("a file that is not a database", func(t *testing.T) {
		cfg := tagNodeConfig(t, "cluster")
		require.NoError(t, os.WriteFile(cfg.Storage.SQLitePath, []byte("not a database, but long enough to be read as one"), 0o600))
		_, err := startTagNode(t, cfg, logging.NewNoopLogger(), sm, nil)
		assert.ErrorContains(t, err, sqlitefile.FilePath(cfg.Storage.SQLitePath))
	})
}

func TestClusterNode_WithoutALocalFileCreatesNone(t *testing.T) {
	sm := clusterStorageManagerOrSkip(t)
	cfg := tagNodeConfig(t, "cluster")
	mustStartTagNode(t, cfg, logging.NewNoopLogger(), sm)
	_, err := os.Stat(cfg.Storage.SQLitePath)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestSingleNode_KeepsTagsInItsFile(t *testing.T) {
	ctx := context.Background()
	sm := pkgtesting.SetupTestStorage(t)
	require.Nil(t, sm.GetStewardTagStore())
	cfg := tagNodeConfig(t, "single")
	logger := logging.NewNoopLogger()

	node := mustStartTagNode(t, cfg, logger, sm)
	require.NoError(t, node.tags.Set(ctx, "steward-1", []string{"kiosk"}))
	node.stop(logger)
	_, err := os.Stat(cfg.Storage.SQLitePath)
	require.NoError(t, err)

	requireTags(t, mustStartTagNode(t, cfg, logger, sm), "steward-1", "kiosk")
}

func TestClusterNode_WithoutASharedStoreIsAnError(t *testing.T) {
	sm := pkgtesting.SetupTestStorage(t)
	node, err := startTagNode(t, tagNodeConfig(t, "cluster"), logging.NewNoopLogger(), sm, nil)
	assert.ErrorContains(t, err, "cluster mode needs")
	assert.Nil(t, node.tags)
}
