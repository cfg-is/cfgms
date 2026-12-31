// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/config"
	controllerFleet "github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/initialization"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	certinterfaces "github.com/cfgis/cfgms/pkg/cert/interfaces"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	storageinterfaces "github.com/cfgis/cfgms/pkg/storage/interfaces"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

const (
	statusClusterTenant = "root"
	statusClusterToken  = "cfgms_reg_status_cluster"
	// statusClusterWait is the failure limit of every wait in these tests.
	statusClusterWait = 60 * time.Second
	// revokedStatusText is the gRPC status of a refused, revoked certificate.
	revokedStatusText = "code = PermissionDenied desc = client certificate revoked"
)

// statusClusterNode is one controller node: its own certificate directory, API server,
// connection registry and gRPC control plane.
type statusClusterNode struct {
	name    string
	certs   *cert.Manager
	api     *api.Server
	reg     registry.Registry
	control *grpcCP.Provider
}

// statusCluster is two nodes that share the CA, the revocation store, the secret store and the
// business stores, and an administrator bound to a certificate.
type statusCluster struct {
	storage *storageinterfaces.StorageManager
	entries secretsif.TenantSecretAccessor
	admin   *x509.Certificate
	a, b    *statusClusterNode
}

func newStatusCluster(t *testing.T) *statusCluster {
	t.Helper()
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(t.TempDir(), "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "true")

	shared := t.TempDir()
	revocations, err := cert.NewFileRevocationStore(shared)
	require.NoError(t, err)
	cursor, err := cert.NewFileSigningCursorStore(shared)
	require.NoError(t, err)
	seedDir := t.TempDir()
	_, err = cert.NewManager(&cert.ManagerConfig{
		StoragePath: seedDir,
		CAConfig:    &cert.CAConfig{Organization: "Test", Country: "US", ValidityDays: 1, KeySize: 2048},
	})
	require.NoError(t, err)

	c := &statusCluster{storage: pkgtesting.SetupTestStorage(t)}
	certsA := statusClusterCerts(t, seedDir, revocations, cursor)
	certsB := statusClusterCerts(t, seedDir, revocations, cursor)

	issued, err := certsA.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: "status-admin", ValidityDays: 1, KeySize: 2048, TemplateModifier: cert.SetAdminMarker,
	})
	require.NoError(t, err)
	c.admin, err = cert.ParseCertificateFromPEM(issued.CertificatePEM)
	require.NoError(t, err)
	secrets, err := api.NewSecretStore(config.DefaultConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = secrets.Close() })
	require.NoError(t, initialization.BindAdminCertificate(context.Background(), secrets,
		"status-admin", issued.SerialNumber, issued.Fingerprint))
	entries, ok := secrets.(secretsif.TenantSecretAccessor)
	require.True(t, ok)
	c.entries = entries

	tokens := statusClusterTokens(t)
	c.a = c.startNode(t, "node A", certsA, tokens)
	c.b = c.startNode(t, "node B", certsB, tokens)
	return c
}

// statusClusterCerts builds a certificate directory of its own on the CA of seedDir.
func statusClusterCerts(t *testing.T, seedDir string, revocations certinterfaces.RevocationStore, cursor certinterfaces.SigningCursorStore) *cert.Manager {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "ca"), 0o700))
	for _, name := range []string{"ca.crt", "ca.key"} {
		data, err := os.ReadFile(filepath.Join(seedDir, "ca", name))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "ca", name), data, 0o600))
	}
	mgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: dir, LoadExistingCA: true, RevocationStore: revocations, SigningCursorStore: cursor,
	})
	require.NoError(t, err)
	require.NoError(t, mgr.EnsureSigningCertificate(&cert.SigningCertConfig{
		CommonName: "status-config-signer", ValidityDays: 1, KeySize: 2048,
	}))
	return mgr
}

func statusClusterTokens(t *testing.T) registration.Store {
	t.Helper()
	raw, err := storageinterfaces.CreateRegistrationTokenStoreFromConfig("sqlite", map[string]interface{}{"path": ":memory:"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.Initialize(context.Background()))
	tokens := registration.NewStorageAdapter(raw)
	require.NoError(t, tokens.SaveToken(context.Background(), &registration.Token{
		Token: statusClusterToken, TenantID: statusClusterTenant, ControllerURL: "grpc://controller:7443",
	}))
	return tokens
}

func (c *statusCluster) startNode(t *testing.T, name string, certs *cert.Manager, tokens registration.Store) *statusClusterNode {
	t.Helper()
	logger := logging.NewNoopLogger()
	cfg := config.DefaultConfig()
	cfg.Certificate.EnableCertManagement = false

	rbacManager := rbac.NewManagerWithStorage(c.storage.GetAuditStore(), c.storage.GetRBACStore())
	require.NoError(t, rbacManager.Initialize(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), statusClusterWait)
		defer cancel()
		_ = rbacManager.Close(ctx)
	})
	tenants := tenant.NewManager(tenant.NewStorageAdapter(c.storage.GetTenantStore()), rbacManager)
	if _, err := tenants.GetTenant(ctxkeys.WithSystem(context.Background()), statusClusterTenant); err != nil {
		_, err = tenants.CreateTenant(ctxkeys.WithSystem(context.Background()),
			&tenant.TenantRequest{ID: statusClusterTenant, Name: statusClusterTenant})
		require.NoError(t, err)
	}
	controllerService := service.NewControllerService(logger)
	controllerService.SetStewardStore(c.storage.GetStewardStore())
	auditManager, err := audit.NewManager(c.storage.GetAuditStore(), "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditManager.Stop(context.Background()) })

	server, err := api.New(cfg, logger, controllerService,
		service.NewConfigurationServiceV2(logger, c.storage, controllerService),
		service.NewCertificateProvisioningService(certs, logger),
		service.NewRBACService(rbacManager), certs, tenants, rbacManager,
		nil, nil, tokens, "", nil, auditManager, nil, nil, nil, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), statusClusterWait)
		defer cancel()
		assert.NoError(t, server.Close(ctx))
	})
	// The server reads these settings per request. They are set after New, which requires a
	// database secret store for a cluster.
	cfg.HA = &config.HAConfig{Mode: "cluster"}
	cfg.Transport.ExternalAddress = "localhost"
	reg := registry.NewRegistry()
	server.SetApprovalHook(&api.AlwaysApproveHook{})
	server.SetStewardStore(c.storage.GetStewardStore())
	server.SetPendingStore(c.storage.GetPendingRegistrationStore())
	server.SetPendingRefreshStore(c.storage.GetPendingRefreshStore())
	server.SetRefreshPolicyStore(c.storage.GetRefreshPolicyStore())
	server.SetNonceStore(c.storage.GetNonceStore())
	server.SetAuditStore(c.storage.GetAuditStore())
	server.SetRegistry(reg)

	node := &statusClusterNode{name: name, certs: certs, api: server, reg: reg}
	c.startControlPlane(t, node, controllerService, auditManager)
	return node
}

// startControlPlane starts the node's gRPC control plane with the gates and observers the
// controller wires, and a short admission re-check interval.
func (c *statusCluster) startControlPlane(t *testing.T, node *statusClusterNode, controllerService *service.ControllerService, auditManager *audit.Manager) {
	t.Helper()
	logger := logging.NewNoopLogger()
	relay := &repairGuardRelay{logger: logger}
	relay.Set(node.api)
	stewards := c.storage.GetStewardStore()
	lockdown := controllerFleet.NewLockdown(stewards, logger)
	node.control = newGRPCControlPlaneProvider(&controlPlaneInputs{
		logger: logger, certManager: node.certs, controllerService: controllerService,
		auditManager: auditManager, admissionQueues: newIngestAdmissionQueues(),
		repairGuard: relay, lateReplay: &lateReplayRelay{},
	}, service.NewOrderedCompositeOnConnectHook(logger), stewards, lockdown)
	grpcCP.WithRevocationRecheckInterval(200 * time.Millisecond)(node.control)

	caPEM, err := node.certs.GetCACertificate()
	require.NoError(t, err)
	serverCert, err := node.certs.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	serverTLS, err := cert.CreateServerTLSConfig(serverCert.CertificatePEM, serverCert.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	serverTLS.NextProtos = []string{quictransport.ALPNProtocol}
	require.NoError(t, node.control.Initialize(context.Background(), map[string]interface{}{
		"mode": "server", "addr": "127.0.0.1:0", "tls_config": serverTLS, "registry": node.reg,
	}))
	lockdown.SetSender(node.control)
	require.NoError(t, node.control.Start(context.Background()))
	t.Cleanup(node.control.ForceStop)
}

// statusSteward is a steward that holds its device key and the key of its certificate.
type statusSteward struct {
	id, deviceID string
	identity     ed25519.PrivateKey
}

// statusCredential is one certificate of a steward with the key the steward generated for it.
type statusCredential struct {
	serial string
	tls    *tls.Config
}

// newStatusCSR generates a certificate key and the signing request over it.
func newStatusCSR(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{Subject: pkix.Name{CommonName: "steward"}}, key)
	require.NoError(t, err)
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func newStatusCredential(t *testing.T, key *ecdsa.PrivateKey, certPEM, caPEM string) statusCredential {
	t.Helper()
	leaf, err := cert.ParseCertificateFromPEM([]byte(certPEM))
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	clientTLS, err := cert.CreateClientTLSConfig([]byte(certPEM),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), []byte(caPEM), "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	clientTLS.NextProtos = []string{quictransport.ALPNProtocol}
	return statusCredential{serial: leaf.SerialNumber.String(), tls: clientTLS}
}

// send sends one request through the router of n and decodes a successful answer into out. A
// non-nil admin certificate authenticates the request.
func (n *statusClusterNode) send(t *testing.T, admin *x509.Certificate, path string, body, out interface{}, want int) {
	t.Helper()
	payload, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	if admin != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{admin}}
	}
	rec := httptest.NewRecorder()
	n.api.GetRouter().ServeHTTP(rec, req)
	require.Equal(t, want, rec.Code, "%s on %s: %s", path, n.name, rec.Body.String())
	if out != nil {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), out))
	}
}

// register registers a new steward through n and returns its first certificate.
func (c *statusCluster) register(t *testing.T, n *statusClusterNode) (statusSteward, statusCredential) {
	t.Helper()
	pub, identity, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	digest := sha256.Sum256(pub)
	deviceID := hex.EncodeToString(digest[:])
	key, csr := newStatusCSR(t)
	var answer api.RegistrationResponse
	n.send(t, nil, "/api/v1/register", api.RegistrationRequest{
		Token: statusClusterToken, DeviceID: deviceID,
		IdentityKeyPub: base64.StdEncoding.EncodeToString(pub), CSRPEM: csr,
	}, &answer, http.StatusOK)
	require.NotEmpty(t, answer.StewardID)
	return statusSteward{id: answer.StewardID, deviceID: deviceID, identity: identity},
		newStatusCredential(t, key, answer.ClientCert, answer.CACert)
}

// proof requests a challenge from n and signs it with the steward's device key.
func (s statusSteward) proof(t *testing.T, n *statusClusterNode) (nonce string, issuedAt int64, signature string) {
	t.Helper()
	var challenge api.RefreshChallengeResponse
	n.send(t, nil, "/api/v1/stewards/"+s.deviceID+"/refresh/challenge",
		api.RefreshChallengeRequest{TenantID: statusClusterTenant}, &challenge, http.StatusOK)
	raw, err := base64.RawURLEncoding.DecodeString(challenge.Nonce)
	require.NoError(t, err)
	message := append(raw, s.deviceID...)
	message = binary.BigEndian.AppendUint64(message, challenge.ServerTS)
	digest := sha256.Sum256(message)
	return challenge.Nonce, int64(challenge.ServerTS),
		base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.identity, digest[:]))
}

// rotate runs the credential rotation of the steward on n as the administrator.
func (c *statusCluster) rotate(t *testing.T, n *statusClusterNode, steward statusSteward, oldSerial string) {
	t.Helper()
	var answer struct {
		Data struct {
			Status         string   `json:"status"`
			RevokedSerials []string `json:"revoked_serials"`
		} `json:"data"`
	}
	n.send(t, c.admin, "/api/v1/stewards/"+steward.id+"/credentials/rotate", nil, &answer, http.StatusOK)
	assert.Equal(t, "archived", answer.Data.Status)
	assert.Contains(t, answer.Data.RevokedSerials, oldSerial)
}

// readmit asks n for a new certificate with the device key: the request is queued, the
// administrator approves it and the steward claims the certificate.
func (c *statusCluster) readmit(t *testing.T, n *statusClusterNode, steward statusSteward) statusCredential {
	t.Helper()
	key, csr := newStatusCSR(t)
	base := "/api/v1/stewards/" + steward.deviceID + "/refresh/"
	nonce, issuedAt, signature := steward.proof(t, n)
	var queued api.RefreshCompleteResponse
	n.send(t, nil, base+"complete", api.RefreshCompleteRequest{
		TenantID: statusClusterTenant, Nonce: nonce, IssuedAt: issuedAt, Signature: signature, CSRPEM: csr,
	}, &queued, http.StatusAccepted)
	require.NotEmpty(t, queued.PendingID)

	n.send(t, c.admin, "/api/v1/stewards/refresh/"+queued.PendingID+"/approve",
		api.AdminRefreshApproveRequest{Reason: "machine checked"}, nil, http.StatusOK)

	nonce, issuedAt, signature = steward.proof(t, n)
	var claimed api.RefreshCompleteResponse
	n.send(t, nil, base+"claim", api.RefreshClaimRequest{
		PendingID: queued.PendingID, Nonce: nonce, IssuedAt: issuedAt, Signature: signature,
	}, &claimed, http.StatusOK)
	return newStatusCredential(t, key, claimed.ClientCert, claimed.CACert)
}

// dial starts a control-plane client of the steward against n. The window is how long Start
// waits for the node to refuse the certificate.
func (s statusSteward) dial(t *testing.T, n *statusClusterNode, credential statusCredential, window time.Duration, onRefused func(error)) (*grpcCP.Provider, error) {
	t.Helper()
	client := grpcCP.New(grpcCP.ModeClient)
	if onRefused != nil {
		grpcCP.WithOnIdentityRejected(onRefused)(client)
	}
	require.NoError(t, client.Initialize(context.Background(), map[string]interface{}{
		"mode": "client", "addr": n.control.ListenAddr(), "tls_config": credential.tls,
		"steward_id": s.id, "admission_window": window,
	}))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	return client, client.Start(context.Background())
}

// lastAccepted is the certificate serial the shared entry of the steward names as accepted.
func (c *statusCluster) lastAccepted(stewardID string) string {
	entry, err := c.entries.GetTenantSecret(context.Background(), audit.SystemTenantID, "current-steward-cert-"+stewardID)
	if err != nil {
		return ""
	}
	return entry.Metadata["last_accepted"]
}

// requireAccepted connects to n, waits until the node holds the stream and has recorded the
// certificate, and closes the connection again.
func (c *statusCluster) requireAccepted(t *testing.T, n *statusClusterNode, steward statusSteward, credential statusCredential) {
	t.Helper()
	client, err := steward.dial(t, n, credential, time.Second, nil)
	require.NoError(t, err, n.name)
	require.Eventually(t, func() bool {
		_, held := n.reg.Get(steward.id)
		return held && c.lastAccepted(steward.id) == credential.serial
	}, statusClusterWait, 10*time.Millisecond, "%s accepts certificate %s", n.name, credential.serial)
	require.NoError(t, client.Stop(context.Background()))
	require.Eventually(t, func() bool { _, held := n.reg.Get(steward.id); return !held },
		statusClusterWait, 10*time.Millisecond, "%s releases the closed stream", n.name)
}

func assertRevokedStatus(t *testing.T, err error, node string) {
	t.Helper()
	require.Error(t, err, node)
	assert.ErrorIs(t, err, controlplaneInterfaces.ErrIdentityRejected, node)
	// The client keeps the status of the node as text.
	assert.ErrorContains(t, err, revokedStatusText, node)
}

func (c *statusCluster) requireRefused(t *testing.T, steward statusSteward, credential statusCredential) {
	t.Helper()
	for _, n := range []*statusClusterNode{c.a, c.b} {
		_, err := steward.dial(t, n, credential, statusClusterWait, nil)
		assertRevokedStatus(t, err, n.name)
	}
}

func TestStewardCertificatesOnTwoNodes_RotationAndReadmission(t *testing.T) {
	c := newStatusCluster(t)
	steward, old := c.register(t, c.a)
	c.requireAccepted(t, c.a, steward, old)

	c.rotate(t, c.b, steward, old.serial)
	c.requireRefused(t, steward, old)

	renewed := c.readmit(t, c.a, steward)
	require.NotEqual(t, old.serial, renewed.serial)
	c.requireRefused(t, steward, old)
	c.requireAccepted(t, c.a, steward, renewed)
	c.requireAccepted(t, c.b, steward, renewed)
}

// An open stream on node A ends after a step on node B.
func TestStewardCertificatesOnTwoNodes_OpenStreamCloses(t *testing.T) {
	tests := map[string]struct {
		step  func(*testing.T, *statusCluster, statusSteward, statusCredential)
		cause string
	}{
		// The rotation archives the steward and then revokes the certificate, and the re-check of
		// the stream can run between the two. Both end the stream.
		"rotation": {func(t *testing.T, c *statusCluster, steward statusSteward, old statusCredential) {
			c.rotate(t, c.b, steward, old.serial)
		}, "code = PermissionDenied"},
		// The steward keeps its status, so only the revocation can end the stream.
		"revocation of the certificate alone": {func(t *testing.T, c *statusCluster, _ statusSteward, old statusCredential) {
			require.NoError(t, c.b.certs.Revoke(old.serial))
		}, revokedStatusText},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			c := newStatusCluster(t)
			steward, old := c.register(t, c.a)
			refused := make(chan error, 1)
			_, err := steward.dial(t, c.a, old, time.Second, func(cause error) {
				select {
				case refused <- cause:
				default:
				}
			})
			require.NoError(t, err)
			require.Eventually(t, func() bool { _, held := c.a.reg.Get(steward.id); return held },
				statusClusterWait, 10*time.Millisecond, "node A holds the stream")

			tt.step(t, c, steward, old)

			require.Eventually(t, func() bool { _, held := c.a.reg.Get(steward.id); return !held },
				statusClusterWait, 10*time.Millisecond, "node A ends the open stream")
			select {
			case cause := <-refused:
				assert.ErrorContains(t, cause, tt.cause)
			case <-time.After(statusClusterWait):
				t.Fatal("the steward was not told why its stream ended")
			}
			c.requireRefused(t, steward, old)
		})
	}
}
