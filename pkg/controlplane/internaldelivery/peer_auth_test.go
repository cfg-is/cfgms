// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package internaldelivery

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	deliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// peerAuthCA is one real controller-shaped CA: it signs the delivery listener's
// server certificate, the peer nodes' client certificates, and the steward and
// admin client certificates. That single anchor is the point of these tests —
// the controller CA signs every one of those identities in production too, so
// the TLS handshake cannot be what separates a peer node from a steward.
type peerAuthCA struct {
	ca    *cert.CA
	caPEM []byte
}

func newPeerAuthCA(t *testing.T) *peerAuthCA {
	t.Helper()

	ca, err := cert.NewCA(&cert.CAConfig{
		Organization: "CFGMS Test",
		Country:      "US",
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))

	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)

	return &peerAuthCA{ca: ca, caPEM: caPEM}
}

// serverTLS returns the delivery listener's mTLS server config: client
// certificates are required and verified against the same CA.
func (c *peerAuthCA) serverTLS(t *testing.T) *tls.Config {
	t.Helper()

	serverCert, err := c.ca.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName:   "localhost",
		DNSNames:     []string{"localhost"},
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)

	serverTLS, err := cert.CreateServerTLSConfig(
		serverCert.CertificatePEM, serverCert.PrivateKeyPEM, c.caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	return serverTLS
}

// clientTLS mints a client certificate with the given identity and returns a
// client TLS config presenting it. modifier stamps extra template state (the
// admin marker) when non-nil.
func (c *peerAuthCA) clientTLS(t *testing.T, commonName, organization string, modifier func(*x509.Certificate)) *tls.Config {
	t.Helper()

	clientCert, err := c.ca.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName:       commonName,
		Organization:     organization,
		ValidityDays:     1,
		KeySize:          2048,
		TemplateModifier: modifier,
	})
	require.NoError(t, err)

	clientTLS, err := cert.CreateClientTLSConfig(
		clientCert.CertificatePEM, clientCert.PrivateKeyPEM, c.caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	return clientTLS
}

// nodeTLS is clientTLS with the certificate a controller node makes for itself: its
// ID as the CommonName, and the cluster node marker.
func (c *peerAuthCA) nodeTLS(t *testing.T, nodeID string) *tls.Config {
	t.Helper()
	return c.clientTLS(t, nodeID, "CFGMS", cert.SetClusterNodeMarker)
}

// nodesOf is a NodeIDSource with these nodes.
func nodesOf(ids ...string) NodeIDSource {
	return func(context.Context) ([]string, error) { return ids, nil }
}

// startAuthorizedDeliveryListener serves the real delivery service behind the
// real PeerAuthorizer over real mTLS, and returns its dial address.
func startAuthorizedDeliveryListener(t *testing.T, serverTLS *tls.Config, nodeIDs NodeIDSource) string {
	t.Helper()

	handler := NewServer(registry.NewRegistry(), nil, logging.NewNoopLogger())
	authorizer := NewPeerAuthorizer(nodeIDs, logging.NewNoopLogger())

	grpcServer := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(serverTLS)),
		grpc.UnaryInterceptor(authorizer.UnaryInterceptor),
	)
	deliverypb.RegisterDeliveryServiceServer(grpcServer, handler)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	return lis.Addr().String()
}

// callDelivery issues one DeliverCommand RPC against addr as clientTLS.
func callDelivery(t *testing.T, addr string, clientTLS *tls.Config) (*deliverypb.DeliverCommandResponse, error) {
	t.Helper()

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS)))
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	return deliverypb.NewDeliveryServiceClient(conn).DeliverCommand(ctx, newTestRequest("steward-target", "cmd-authz"))
}

// TestPeerAuthorizer_AuthorizesClusterPeerNode proves the allow path: a client
// certificate whose CommonName is a known cluster node ID reaches the handler.
func TestPeerAuthorizer_AuthorizesClusterPeerNode(t *testing.T) {
	ca := newPeerAuthCA(t)
	addr := startAuthorizedDeliveryListener(t, ca.serverTLS(t), nodesOf("node-a", "node-b"))

	resp, err := callDelivery(t, addr, ca.clientTLS(t, "node-b", "CFGMS", nil))
	require.NoError(t, err, "a peer node certificate must be authorized")
	assert.True(t, resp.GetNotConnected(),
		"the handler must have run: the target steward is absent from this node's registry")
}

// TestPeerAuthorizer_RejectsStewardCertificate is the primary security
// regression test (security review, Issue #3764): every steward client
// certificate is signed by the controller CA that also anchors this listener,
// so a steward completes the handshake. Delivering to it would hand any
// registered steward in any tenant a connectivity oracle over the whole fleet.
//
// The steward's CommonName here is deliberately a valid cluster node ID: the
// Organization marker must be sufficient on its own, so an ID collision cannot
// buy access.
func TestPeerAuthorizer_RejectsStewardCertificate(t *testing.T) {
	ca := newPeerAuthCA(t)
	addr := startAuthorizedDeliveryListener(t, ca.serverTLS(t), nodesOf("node-a"))

	_, err := callDelivery(t, addr, ca.clientTLS(t, "node-a", StewardCertOrganization, nil))
	require.Error(t, err, "a steward certificate must never reach the inter-node delivery RPC")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

// TestPeerAuthorizer_RejectsAdminCertificate covers the other identity the
// controller CA signs: an mTLS admin certificate carries full API authority but
// is not a cluster node, and the internal delivery RPC is not part of the admin
// API surface.
func TestPeerAuthorizer_RejectsAdminCertificate(t *testing.T) {
	ca := newPeerAuthCA(t)
	addr := startAuthorizedDeliveryListener(t, ca.serverTLS(t), nodesOf("admin-user"))

	_, err := callDelivery(t, addr, ca.clientTLS(t, "admin-user", "CFGMS", cert.SetAdminMarker))
	require.Error(t, err, "an admin certificate must not be usable as a cluster peer identity")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

// TestPeerAuthorizer_RejectsUnknownNodeID covers a well-formed, CA-signed
// certificate that simply is not a member of this cluster.
func TestPeerAuthorizer_RejectsUnknownNodeID(t *testing.T) {
	ca := newPeerAuthCA(t)
	addr := startAuthorizedDeliveryListener(t, ca.serverTLS(t), nodesOf("node-a"))

	_, err := callDelivery(t, addr, ca.clientTLS(t, "node-unknown", "CFGMS", nil))
	require.Error(t, err, "a CN outside the cluster membership must be refused")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

// TestPeerAuthorizer_FailsClosedWithoutMembership proves the fail-closed
// contract: with no membership source, no caller is authorized — a
// misconfiguration must not silently open the endpoint.
func TestPeerAuthorizer_FailsClosedWithoutMembership(t *testing.T) {
	ca := newPeerAuthCA(t)

	t.Run("nil node ID source", func(t *testing.T) {
		addr := startAuthorizedDeliveryListener(t, ca.serverTLS(t), nil)
		_, err := callDelivery(t, addr, ca.clientTLS(t, "node-a", "CFGMS", nil))
		require.Error(t, err)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})

	t.Run("empty cluster membership", func(t *testing.T) {
		addr := startAuthorizedDeliveryListener(t, ca.serverTLS(t), nodesOf())
		_, err := callDelivery(t, addr, ca.clientTLS(t, "node-a", "CFGMS", nil))
		require.Error(t, err)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})
}

// TestPeerAuthorizer_RejectsNonMTLSContext covers the guard that runs before any
// certificate inspection: a context with no verified TLS peer (a plaintext
// listener, or a handshake that produced no verified chain) is denied rather
// than treated as anonymous-but-allowed.
func TestPeerAuthorizer_RejectsNonMTLSContext(t *testing.T) {
	authorizer := NewPeerAuthorizer(nodesOf("node-a"), logging.NewNoopLogger())

	err := authorizer.Authorize(context.Background())
	require.Error(t, err, "an RPC with no peer TLS identity must be denied")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

// TestPeerAuthorizer_DenialMessageLeaksNothing guards the error contract: every
// rejection returns the same opaque message, so the endpoint cannot be used to
// enumerate cluster membership or learn why a certificate was refused.
func TestPeerAuthorizer_DenialMessageLeaksNothing(t *testing.T) {
	ca := newPeerAuthCA(t)
	addr := startAuthorizedDeliveryListener(t, ca.serverTLS(t), nodesOf("node-secret-id"))

	_, stewardErr := callDelivery(t, addr, ca.clientTLS(t, "steward-1", StewardCertOrganization, nil))
	require.Error(t, stewardErr)
	_, unknownErr := callDelivery(t, addr, ca.clientTLS(t, "node-other", "CFGMS", nil))
	require.Error(t, unknownErr)

	assert.Equal(t, status.Convert(stewardErr).Message(), status.Convert(unknownErr).Message(),
		"every denial must be indistinguishable to the caller")
	assert.NotContains(t, status.Convert(unknownErr).Message(), "node-secret-id",
		"a denial must not disclose cluster membership")
}

// The handler reads the cluster membership once for a call, also when the call
// carries the operator-origin marker.
func TestServer_ReadsTheMembershipOncePerCall(t *testing.T) {
	ca := newPeerAuthCA(t)
	var reads atomic.Int32
	handler := NewServer(nil, nil, logging.NewNoopLogger())
	handler.SetPeerAuthorizer(NewPeerAuthorizer(func(context.Context) ([]string, error) {
		reads.Add(1)
		return []string{"node-a"}, nil
	}, logging.NewNoopLogger()).WithNodeCA(ca.ca.IsSigningCA))
	runner := &liveRunner{}
	handler.SetLiveQueryRunner(runner)
	sender := peerSender(t, ca, serveDeliveryHandler(t, ca, handler))

	_, err := sender.ForwardLiveQuery(controlplaneInterfaces.WithOperatorOrigin(liveContext(t), "operator-1"), liveRequest())

	require.NoError(t, err)
	require.Len(t, runner.calls(), 1)
	assert.True(t, runner.calls()[0].marked)
	assert.EqualValues(t, 1, reads.Load())
}

// intermediateUnder returns a CA that signs with its own intermediate under root.
func intermediateUnder(t *testing.T, root *cert.Manager, name string) *cert.Manager {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signed, err := root.SignSubordinateCA(&key.PublicKey, &cert.SubordinateCAConfig{
		CommonName: name, Organization: "CFGMS Test", ValidityDays: 2,
	})
	require.NoError(t, err)
	return managerWithIntermediate(t, root, signed, key)
}

func managerWithIntermediate(t *testing.T, root *cert.Manager, signed *cert.Certificate, key *rsa.PrivateKey) *cert.Manager {
	t.Helper()
	rootPEM, err := root.GetCACertificate()
	require.NoError(t, err)
	manager, err := cert.NewManagerFromCAMaterial(&cert.ManagerConfig{StoragePath: t.TempDir()}, signed.CertificatePEM,
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), rootPEM)
	require.NoError(t, err)
	return manager
}

// managerNodeTLS is the client TLS of a node whose certificates manager signs.
func managerNodeTLS(t *testing.T, manager *cert.Manager, nodeID string) *tls.Config {
	t.Helper()
	leaf, err := manager.GenerateUnstoredClientCertificate(&cert.ClientCertConfig{
		CommonName: nodeID, ValidityDays: 1, KeySize: 2048, TemplateModifier: cert.SetClusterNodeMarker,
	})
	require.NoError(t, err)
	rootPEM, err := manager.GetCACertificate()
	require.NoError(t, err)
	config, err := cert.CreateClientTLSConfig(leaf.ChainPEM(), leaf.PrivateKeyPEM, rootPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	return config
}

// With an imported intermediate the listener trusts the root. A live query and the
// operator origin of a command need a certificate that the intermediate of the cluster
// issued: another intermediate under the same root, and the root itself, are other issuers.
func TestPeerAuthorizer_ANodeCertificateComesFromTheSigningCA(t *testing.T) {
	root, err := cert.NewManager(&cert.ManagerConfig{StoragePath: t.TempDir(), CAConfig: &cert.CAConfig{
		Organization: "CFGMS Test Root", Country: "US", ValidityDays: 3, KeySize: 2048, PathLength: 1, PathLengthSet: true,
	}})
	require.NoError(t, err)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	sign := func() *cert.Certificate {
		signed, err := root.SignSubordinateCA(&key.PublicKey, &cert.SubordinateCAConfig{
			CommonName: "Region 1", Organization: "CFGMS Test", ValidityDays: 2,
		})
		require.NoError(t, err)
		return signed
	}
	own := managerWithIntermediate(t, root, sign(), key)

	server, err := own.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	rootPEM, err := own.GetCACertificate()
	require.NoError(t, err)
	serverTLS, err := cert.CreateServerTLSConfig(server.ChainPEM(), server.PrivateKeyPEM, rootPEM, tls.VersionTLS13)
	require.NoError(t, err)
	runner := &liveRunner{}
	handler := NewServer(nil, nil, logging.NewNoopLogger())
	handler.SetPeerAuthorizer(NewPeerAuthorizer(nodesOf("node-a", "node-b"), nil).WithNodeCA(own.IsSigningCA))
	handler.SetLiveQueryRunner(runner)
	grpcServer := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	deliverypb.RegisterDeliveryServiceServer(grpcServer, handler)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = grpcServer.Serve(lis) }()
	t.Cleanup(grpcServer.Stop)

	for name, tc := range map[string]struct {
		issuer *cert.Manager
		want   error
	}{
		"the intermediate of the cluster":           {own, nil},
		"the same key in another certificate of it": {managerWithIntermediate(t, root, sign(), key), nil},
		"another intermediate of the same name":     {intermediateUnder(t, root, "Region 1"), ErrPeerUnreachable},
		"the root":                                  {root, ErrPeerUnreachable},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(runner.calls())
			sender := liveSender(t, managerNodeTLS(t, tc.issuer, "node-a"), "node-b", map[string]string{"node-b": lis.Addr().String()})

			_, err := sender.ForwardLiveQuery(controlplaneInterfaces.WithOperatorOrigin(liveContext(t), "operator-1"), liveRequest())

			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				assert.Len(t, runner.calls(), before)
				return
			}
			require.NoError(t, err)
			require.Len(t, runner.calls(), before+1)
			assert.True(t, runner.calls()[before].marked)
		})
	}
}

// The reasons of a refusal are logged once a minute for each name.
func TestPeerAuthorizer_LogsARefusalOnceAMinute(t *testing.T) {
	logger := logging.NewCapturingLogger()
	authorizer := NewPeerAuthorizer(nodesOf("node-a"), logger)
	clock := &setClock{now: time.Now()}
	authorizer.denied = NewLogPause(clock)
	refuse := func(name string) {
		t.Helper()
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: name}}
		ctx := peer.NewContext(t.Context(), &peer.Peer{AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}},
		}})
		require.Equal(t, codes.PermissionDenied, status.Code(authorizer.Authorize(ctx)))
	}

	refuse("node-x")
	refuse("node-x")
	assert.Len(t, logger.WarnEntries, 1)
	refuse("node-y")
	assert.Len(t, logger.WarnEntries, 2)
	clock.now = clock.now.Add(time.Minute + time.Second)
	refuse("node-x")
	assert.Len(t, logger.WarnEntries, 3)
}

// Without the membership the authorizer knows this node only.
func TestPeerAuthorizer_WithoutTheMembership(t *testing.T) {
	ca := newPeerAuthCA(t)
	addr := startAuthorizedDeliveryListener(t, ca.serverTLS(t), func(context.Context) ([]string, error) {
		return []string{"node-b"}, errors.New("store down")
	})

	_, err := callDelivery(t, addr, ca.nodeTLS(t, "node-a"))
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	_, err = callDelivery(t, addr, ca.nodeTLS(t, "node-b"))
	assert.NoError(t, err)
}
