// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/controller/config"
	controllerFleet "github.com/cfgis/cfgms/features/controller/fleet"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	certpkg "github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil"
)

const liveQueryWait = 30 * time.Second

// namedTLSPair returns server and client TLS with a client certificate named
// clientName, all made for this test.
func namedTLSPair(t *testing.T, clientName string) (serverTLS, clientTLS *tls.Config) {
	t.Helper()
	certConfig := testutil.DefaultCertConfig()
	certConfig.ClientName = clientName
	certDir, cleanup := testutil.SetupTestCertsWithConfig(t, certConfig)
	t.Cleanup(cleanup)
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(certDir, name)) // #nosec G304 -- test-generated path under the test's own temp dir
		require.NoError(t, err)
		return data
	}
	serverTLS, err := certpkg.CreateServerTLSConfig(read("server.crt"), read("server.key"), read("ca.crt"), tls.VersionTLS13)
	require.NoError(t, err)
	clientTLS, err = certpkg.CreateClientTLSConfig(read("client.crt"), read("client.key"), read("ca.crt"), "cfgms-controller", tls.VersionTLS13)
	require.NoError(t, err)
	return serverTLS, clientTLS
}

// TestLiveQueryClusterWiring asks node A for a steward whose query stream node B
// holds, with each node wired the way server.New and Start wire it.
func TestLiveQueryClusterWiring(t *testing.T) {
	t.Parallel()
	const stewardID = "steward-on-b"
	ctx, cancel := context.WithTimeout(context.Background(), liveQueryWait)
	defer cancel()
	logger := logging.NewNoopLogger()

	stewards := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NoError(t, stewards.RegisterSteward(ctx, &business.StewardRecord{
		ID: stewardID, TenantID: "tenant-a", Hostname: "h", Platform: "linux", Status: business.StewardStatusActive,
		RegisteredAt: time.Now(), LastSeen: time.Now(),
	}))
	lockdown := controllerFleet.NewLockdown(stewards, logger)
	routingStore := newFlatFileRoutingStore(t)

	// Node B: the delivery server of the controller, and its composite transport.
	// Node A calls it with the certificate the controller makes for itself.
	mesh := newTrackingMesh(t, trackingNodeA, trackingNodeB)
	deliveryTLS, peerTLS := mesh.serverTL, newDeliveryClientTLSConfig(logger, mesh.certs, trackingNodeA)
	require.NotNil(t, peerTLS)
	nodeB := newTrackingNode(t, 0, func(controlplaneInterfaces.ControlPlaneProvider) *internaldelivery.ClusterAwareSender { return nil })
	deliveryServer := newInternalDeliveryServer(&config.Config{}, nil, nodeB.local, newClusterMembership(nil, logger), mesh.certs, logger)
	deliveryServer.SetPeerAuthorizer(internaldelivery.NewPeerAuthorizer(nodesOf(trackingNodeA), logger).WithNodeCA(mesh.certs.IsSigningCA))
	serverB := &Server{logger: logger, lockdown: lockdown, deliveryServer: deliveryServer}
	compositeB := &compositeTransportServer{}
	serverB.wireOsqueryHandler(compositeB)
	resolver := staticNodeResolver{trackingNodeB: nodeB.listenDelivery(t, deliveryServer, deliveryTLS)}

	// Node A: it has no stream of the steward and a cluster sender.
	nodeA := newTrackingNode(t, 0, func(local controlplaneInterfaces.ControlPlaneProvider) *internaldelivery.ClusterAwareSender {
		return newTrackingSender(t, trackingNodeA, local, routingStore, resolver, peerTLS)
	})
	serverA := &Server{logger: logger, lockdown: lockdown,
		clusterAwareSender: newTrackingSender(t, trackingNodeA, nodeA.local, routingStore, resolver, peerTLS)}
	compositeA := &compositeTransportServer{}
	serverA.wireOsqueryHandler(compositeA)

	// The steward opens its query stream to node B.
	transportTLS, stewardTLS := namedTLSPair(t, stewardID)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	transport := grpc.NewServer(grpc.Creds(credentials.NewTLS(transportTLS)))
	transportpb.RegisterStewardTransportServer(transport, compositeB)
	go func() { _ = transport.Serve(lis) }()
	t.Cleanup(transport.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(stewardTLS)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	stream, err := transportpb.NewStewardTransportClient(conn).OsqueryQuery(ctx)
	require.NoError(t, err)
	go func() {
		for {
			req, err := stream.Recv()
			if err != nil {
				return
			}
			_ = stream.Send(&transportpb.OsqueryQueryResponse{
				StewardId: req.GetStewardId(), RequestId: req.GetRequestId(),
				Outcome:   transportpb.OsqueryOutcome_OSQUERY_OUTCOME_COMPLETE,
				TableJson: []byte(`{"columns":["name"],"rows":[["a"]]}`),
			})
		}
	}()
	require.NoError(t, routingStore.RecordConnection(ctx, stewardID, trackingNodeB))

	query, err := osquerymodule.CheckQuery("linux", []string{"os_version"}, "SELECT name FROM os_version")
	require.NoError(t, err)

	// The stream is registered on node B some time after the client opened it:
	// until then node B says that the steward is not connected.
	require.Eventually(t, func() bool {
		answer, err := compositeA.osqueryHandler.QuerySteward(ctx, stewardID, query, nil, nil)
		if err != nil {
			return false
		}
		return assert.Equal(t, [][]string{{"a"}}, answer.Rows)
	}, liveQueryWait, 10*time.Millisecond)
}

// The certificate of a node for its own calls is made at start and is in no store. It
// comes with the intermediate that issued it, because the other node trusts the root.
func TestDeliveryClientTLSConfig_OfAnImportedIntermediate(t *testing.T) {
	t.Parallel()
	root, err := certpkg.NewManager(&certpkg.ManagerConfig{StoragePath: t.TempDir(), CAConfig: &certpkg.CAConfig{
		Organization: "Test Root", Country: "US", ValidityDays: 3, KeySize: 2048, PathLength: 1, PathLengthSet: true,
	}})
	require.NoError(t, err)
	rootPEM, err := root.GetCACertificate()
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signed, err := root.SignSubordinateCA(&key.PublicKey, &certpkg.SubordinateCAConfig{
		CommonName: "Test Intermediate", Organization: "Test", ValidityDays: 2,
	})
	require.NoError(t, err)
	storage := t.TempDir()
	node, err := certpkg.NewManagerFromCAMaterial(&certpkg.ManagerConfig{StoragePath: storage}, signed.CertificatePEM,
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), rootPEM)
	require.NoError(t, err)

	config := newDeliveryClientTLSConfig(logging.NewNoopLogger(), node, trackingNodeA)

	require.NotNil(t, config)
	require.Len(t, config.Certificates, 1)
	chain := config.Certificates[0].Certificate
	require.Len(t, chain, 2, "the certificate and the intermediate")
	leaf, err := x509.ParseCertificate(chain[0])
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(chain[1])
	require.NoError(t, err)
	assert.Equal(t, trackingNodeA, leaf.Subject.CommonName)
	assert.True(t, certpkg.HasClusterNodeMarker(leaf))
	assert.True(t, node.IsSigningCA(issuer))
	require.NoError(t, filepath.WalkDir(storage, func(path string, entry fs.DirEntry, err error) error {
		assert.False(t, strings.HasPrefix(entry.Name(), "key"), "a key in %s", path)
		return err
	}))
	stored, err := node.ListCertificates()
	require.NoError(t, err)
	for _, info := range stored {
		assert.NotEqual(t, trackingNodeA, info.CommonName)
	}
}
