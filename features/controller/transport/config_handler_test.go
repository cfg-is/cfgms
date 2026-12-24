// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	common "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	dataplaneTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// testConfigStream is a test double for grpc.ServerStreamingServer[transportpb.ConfigChunk].
// HandleGRPC calls only Send(); the remaining ServerStream methods are no-ops.
type testConfigStream struct {
	chunks []*transportpb.ConfigChunk
}

func (s *testConfigStream) Send(c *transportpb.ConfigChunk) error {
	s.chunks = append(s.chunks, c)
	return nil
}
func (s *testConfigStream) SetHeader(metadata.MD) error  { return nil }
func (s *testConfigStream) SendHeader(metadata.MD) error { return nil }
func (s *testConfigStream) SetTrailer(metadata.MD)       {}
func (s *testConfigStream) Context() context.Context     { return ctxkeys.WithSystem(context.Background()) }
func (s *testConfigStream) SendMsg(interface{}) error    { return nil }
func (s *testConfigStream) RecvMsg(interface{}) error    { return nil }

// newTestCA creates and initialises a fresh CA backed by in-memory key material.
func newTestCA(t *testing.T) *cfgcert.CA {
	t.Helper()
	ca, err := cfgcert.NewCA(&cfgcert.CAConfig{
		Organization: "CFGMS Transport Test",
		Country:      "US",
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	return ca
}

// peerContextWithCA generates a real client certificate from ca with cn as its
// Common Name and returns a context carrying that certificate as the gRPC peer.
func peerContextWithCA(t *testing.T, ca *cfgcert.CA, cn string) context.Context {
	t.Helper()
	cert, err := ca.GenerateClientCertificate(&cfgcert.ClientCertConfig{
		CommonName:   cn,
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)

	block, _ := pem.Decode(cert.CertificatePEM)
	require.NotNil(t, block, "PEM decode of client cert must succeed")
	x509Cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	p := &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates:  []*x509.Certificate{x509Cert},
				VerifiedChains:    [][]*x509.Certificate{{x509Cert}},
				HandshakeComplete: true,
			},
		},
	}
	return peer.NewContext(ctxkeys.WithSystem(context.Background()), p)
}

// createTestService returns a ConfigurationServiceV2 backed by real flatfile+SQLite
// storage rooted in a temporary directory that is cleaned up after the test.
// A "default" tenant is seeded so that GetConfiguration (which routes through
// InheritanceResolver) can resolve tenant paths for single-tenant test setups.
func createTestService(t *testing.T) *service.ConfigurationServiceV2 {
	t.Helper()
	storageManager := pkgtesting.SetupTestStorage(t)
	svc := service.NewConfigurationServiceV2(logging.NewNoopLogger(), storageManager, nil)
	require.NoError(t, storageManager.GetTenantStore().CreateTenant(
		ctxkeys.WithSystem(context.Background()),
		&business.TenantData{ID: "default", Name: "Default", Status: business.TenantStatusActive},
	))
	return svc
}

// minimalStewardConfig returns a valid StewardConfig for stewardID.
func minimalStewardConfig(stewardID string) *stewardtypes.StewardConfig {
	return &stewardtypes.StewardConfig{
		Steward: stewardtypes.StewardSettings{
			ID: stewardID,
			Logging: stewardtypes.LoggingConfig{
				Level: "info",
			},
			ErrorHandling: stewardtypes.ErrorHandlingConfig{
				ModuleLoadFailure:  stewardtypes.ActionContinue,
				ResourceFailure:    stewardtypes.ActionWarn,
				ConfigurationError: stewardtypes.ActionFail,
			},
		},
		Modules: map[string]string{
			"directory": "directory",
		},
		Resources: []stewardtypes.ResourceConfig{
			{
				Name:   "test-dir",
				Module: "directory",
				Config: map[string]interface{}{
					"path":        "/tmp/cfgms-test",
					"permissions": "755",
				},
			},
		},
	}
}

// ---------------------------------------------------------------------------
// HandleGRPC — mTLS peer validation tests
// ---------------------------------------------------------------------------

// TestHandleGRPC_MissingPeerCert verifies that a request arriving with no peer
// in context (no mTLS certificate at all) is rejected with Unauthenticated.
func TestHandleGRPC_MissingPeerCert(t *testing.T) {
	svc := createTestService(t)
	h := NewConfigHandler(svc, logging.NewNoopLogger(), nil)

	req := &transportpb.ConfigSyncRequest{StewardId: "steward-xyz"}
	stream := &testConfigStream{}

	// ctxkeys.WithSystem(context.Background()) carries no peer info.
	err := h.HandleGRPC(ctxkeys.WithSystem(context.Background()), req, stream)

	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	assert.Empty(t, stream.chunks, "no chunks should be sent on auth failure")
}

// TestHandleGRPC_StewardIDMismatch verifies that when the steward ID in the
// request does not match the CN from the peer's mTLS certificate the handler
// returns PermissionDenied without leaking the actual CN or steward ID values.
func TestHandleGRPC_StewardIDMismatch(t *testing.T) {
	ca := newTestCA(t)
	svc := createTestService(t)
	h := NewConfigHandler(svc, logging.NewNoopLogger(), newTestSignerFromCA(t, ca))

	// Peer authenticates as "steward-alice".
	ctx := peerContextWithCA(t, ca, "steward-alice")

	// Request claims to be "steward-bob" — intentional mismatch.
	req := &transportpb.ConfigSyncRequest{StewardId: "steward-bob"}
	stream := &testConfigStream{}

	err := h.HandleGRPC(ctx, req, stream)

	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	// Error message must not include the CN or steward ID (no information disclosure).
	msg := status.Convert(err).Message()
	assert.NotContains(t, msg, "steward-alice", "error must not disclose the peer CN")
	assert.NotContains(t, msg, "steward-bob", "error must not disclose the request steward ID")

	assert.Empty(t, stream.chunks, "no chunks should be sent on permission denied")
}

// TestHandleGRPC_MatchingStewardIDProceedsNormally verifies that when the steward
// ID in the request matches the CN from the peer's mTLS certificate the auth
// check passes and the handler successfully streams config chunks to the client.
func TestHandleGRPC_MatchingStewardIDProceedsNormally(t *testing.T) {
	const stewardID = "steward-matching"

	ca := newTestCA(t)
	svc := createTestService(t)
	controllerSvc := service.NewControllerService(logging.NewNoopLogger())
	require.NoError(t, controllerSvc.RegisterSteward(stewardID, "default", "localhost:4433", "connected"))
	h := NewConfigHandler(svc, logging.NewNoopLogger(), newTestSignerFromCA(t, ca)).WithControllerService(controllerSvc)

	// Store a real configuration so GetConfiguration returns OK.
	err := svc.SetConfiguration(ctxkeys.WithSystem(context.Background()), "default", stewardID, minimalStewardConfig(stewardID))
	require.NoError(t, err)

	ctx := peerContextWithCA(t, ca, stewardID)
	req := &transportpb.ConfigSyncRequest{StewardId: stewardID}
	stream := &testConfigStream{}

	err = h.HandleGRPC(ctx, req, stream)

	require.NoError(t, err, "matching steward ID must allow the request through")
	assert.NotEmpty(t, stream.chunks, "at least one config chunk must be sent on success")
}

// ---------------------------------------------------------------------------
// HandleGRPC — ConfigTransfer.Signature population tests
// ---------------------------------------------------------------------------

// newTestSignerFromCA generates a server certificate from ca and builds a
// real ConfigSigner from its private key for use in HandleGRPC tests.
func newTestSignerFromCA(t *testing.T, ca *cfgcert.CA) signature.Signer {
	t.Helper()
	cert, err := ca.GenerateServerCertificate(&cfgcert.ServerCertConfig{
		CommonName:   "controller-signing",
		DNSNames:     []string{"localhost"},
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)
	signer, err := signature.NewSigner(&signature.SignerConfig{
		PrivateKeyPEM:  cert.PrivateKeyPEM,
		CertificatePEM: cert.CertificatePEM,
	})
	require.NoError(t, err)
	return signer
}

// assembleConfigTransfer reassembles the chunks captured by testConfigStream into
// a ConfigTransfer by sorting, concatenating, and JSON-unmarshalling.
func assembleConfigTransfer(t *testing.T, stream *testConfigStream) *dataplaneTypes.ConfigTransfer {
	t.Helper()
	require.NotEmpty(t, stream.chunks, "must have at least one chunk")

	sorted := make([]*transportpb.ConfigChunk, len(stream.chunks))
	copy(sorted, stream.chunks)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ChunkIndex < sorted[j].ChunkIndex
	})

	var data []byte
	for _, c := range sorted {
		data = append(data, c.Data...)
	}

	var transfer dataplaneTypes.ConfigTransfer
	err := json.Unmarshal(data, &transfer)
	require.NoError(t, err, "chunks must reassemble to a valid ConfigTransfer JSON")
	return &transfer
}

// TestHandleGRPC_PopulatesSignatureWhenSignerSet verifies that HandleGRPC stores a
// non-empty JSON-encoded ConfigSignature in ConfigTransfer.Signature when a signer
// is configured, and that the signature covers the serialised proto config payload.
func TestHandleGRPC_PopulatesSignatureWhenSignerSet(t *testing.T) {
	const stewardID = "steward-signed"

	ca := newTestCA(t)
	svc := createTestService(t)
	signer := newTestSignerFromCA(t, ca)
	controllerSvc := service.NewControllerService(logging.NewNoopLogger())
	require.NoError(t, controllerSvc.RegisterSteward(stewardID, "default", "localhost:4433", "connected"))
	h := NewConfigHandler(svc, logging.NewNoopLogger(), signer).WithControllerService(controllerSvc)

	err := svc.SetConfiguration(ctxkeys.WithSystem(context.Background()), "default", stewardID, minimalStewardConfig(stewardID))
	require.NoError(t, err)

	ctx := peerContextWithCA(t, ca, stewardID)
	req := &transportpb.ConfigSyncRequest{StewardId: stewardID}
	stream := &testConfigStream{}

	err = h.HandleGRPC(ctx, req, stream)
	require.NoError(t, err)

	transfer := assembleConfigTransfer(t, stream)

	assert.NotEmpty(t, transfer.Signature,
		"ConfigTransfer.Signature must be populated when a signer is configured")
	assert.NotEmpty(t, transfer.Data,
		"ConfigTransfer.Data must contain the serialised proto payload")

	// The signature must be a valid JSON-encoded ConfigSignature.
	var sig signature.ConfigSignature
	err = json.Unmarshal(transfer.Signature, &sig)
	require.NoError(t, err, "transfer.Signature must be valid JSON ConfigSignature")
	assert.True(t, sig.Algorithm.IsValid(), "signature algorithm must be valid")
	assert.NotEmpty(t, sig.Signature, "signature bytes must be non-empty")
}

// TestHandleGRPC_RejectsWhenSignerNil verifies configuration cannot be
// dispatched unsigned when the signing service is unavailable.
func TestHandleGRPC_RejectsWhenSignerNil(t *testing.T) {
	const stewardID = "steward-unsigned"

	ca := newTestCA(t)
	svc := createTestService(t)
	controllerSvc := service.NewControllerService(logging.NewNoopLogger())
	require.NoError(t, controllerSvc.RegisterSteward(stewardID, "default", "localhost:4433", "connected"))
	h := NewConfigHandler(svc, logging.NewNoopLogger(), nil).WithControllerService(controllerSvc) // nil signer

	err := svc.SetConfiguration(ctxkeys.WithSystem(context.Background()), "default", stewardID, minimalStewardConfig(stewardID))
	require.NoError(t, err)

	ctx := peerContextWithCA(t, ca, stewardID)
	req := &transportpb.ConfigSyncRequest{StewardId: stewardID}
	stream := &testConfigStream{}

	err = h.HandleGRPC(ctx, req, stream)
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Empty(t, stream.chunks)
}

// ---------------------------------------------------------------------------
// HandleGRPC — tenant isolation tests (Issue #1720)
// ---------------------------------------------------------------------------

// createTestServiceWithControllerSvc returns a ConfigurationServiceV2 backed by
// real storage and wired to a ControllerService so tenant resolution uses the
// fleet registry. Both "tenant-a" and "default" tenants are seeded so that the
// InheritanceResolver can walk tenant paths in both directions.
func createTestServiceWithControllerSvc(t *testing.T, controllerSvc *service.ControllerService) *service.ConfigurationServiceV2 {
	t.Helper()
	storageManager := pkgtesting.SetupTestStorage(t)
	svc := service.NewConfigurationServiceV2(logging.NewNoopLogger(), storageManager, controllerSvc)
	for _, tid := range []string{"default", "tenant-a"} {
		require.NoError(t, storageManager.GetTenantStore().CreateTenant(
			ctxkeys.WithSystem(context.Background()),
			&business.TenantData{ID: tid, Name: tid, Status: business.TenantStatusActive},
		))
	}
	return svc
}

// TestHandleGRPC_TenantIsolation_ReceivesRegisteredTenantConfig asserts that a
// steward registered in tenant-a receives its tenant-a config — not a config stored
// under the default tenant — when SyncConfig is called after (re)connect.
//
// This is the [REQUIRED TEST] from Issue #1720: "A test asserts a steward registered
// in tenant A, reconnecting after a controller restart, receives tenant-A config —
// not config from any other tenant or the default tenant."
//
// The test uses two storage slots: a distinct config under "tenant-a" and a distinct
// config under "default". WithControllerService injects "tenant-a" into the context,
// so GetConfiguration resolves to the tenant-a config. Without the injection the
// handler would have no tenant and refuse the lookup.
func TestHandleGRPC_TenantIsolation_ReceivesRegisteredTenantConfig(t *testing.T) {
	const stewardID = "steward-tenant-a"

	ca := newTestCA(t)
	controllerSvc := service.NewControllerService(logging.NewNoopLogger())
	require.NoError(t, controllerSvc.RegisterSteward(stewardID, "tenant-a", "localhost:4433", "connected"))

	svc := createTestServiceWithControllerSvc(t, nil) // nil: service does not see controllerSvc
	h := NewConfigHandler(svc, logging.NewNoopLogger(), newTestSignerFromCA(t, ca)).
		WithControllerService(controllerSvc)

	// Store config under tenant-a only; no config under default.
	// If the handler correctly injects "tenant-a", the call succeeds.
	// If it incorrectly falls back to "default", GetConfiguration returns NOT_FOUND.
	tenantACfg := minimalStewardConfig(stewardID)
	tenantACfg.Steward.ID = "tenant-a-config-marker"
	require.NoError(t, svc.SetConfiguration(ctxkeys.WithSystem(context.Background()), "tenant-a", stewardID, tenantACfg))

	ctx := peerContextWithCA(t, ca, stewardID)
	req := &transportpb.ConfigSyncRequest{StewardId: stewardID}
	stream := &testConfigStream{}

	err := h.HandleGRPC(ctx, req, stream)
	require.NoError(t, err,
		"steward registered in tenant-a must receive its config without error; "+
			"a NOT_FOUND error means the handler used the wrong tenant (default instead of tenant-a)")
	assert.NotEmpty(t, stream.chunks, "at least one config chunk must be streamed")
}

// TestHandleGRPC_MovedStewardOnPeerNode: after a move through one node, a configuration
// sync of the steward on another node, whose entry names the former tenant, delivers the
// configuration of the new tenant.
func TestHandleGRPC_MovedStewardOnPeerNode(t *testing.T) {
	const stewardID = "steward-moved"
	ctx := ctxkeys.WithSystem(context.Background())
	storageManager := pkgtesting.SetupTestStorage(t)
	records := storageManager.GetStewardStore()
	dnaConfig := fleetStorage.DefaultConfig()
	dnaConfig.DataDir = t.TempDir()
	dnaStorage, err := fleetStorage.NewManager(dnaConfig, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = dnaStorage.Close() })

	newNode := func() *service.ControllerService {
		svc := service.NewControllerServiceWithStorage(logging.NewNoopLogger(), dnaStorage)
		svc.SetStewardStore(records)
		require.NoError(t, svc.RegisterSteward(stewardID, "tenant-a", "localhost:4433", "active"))
		return svc
	}
	node, peerNode := newNode(), newNode()
	require.NoError(t, records.RegisterSteward(ctx, &business.StewardRecord{
		ID: stewardID, TenantID: "tenant-a", Status: business.StewardStatusActive,
	}))
	svc := service.NewConfigurationServiceV2(logging.NewNoopLogger(), storageManager, peerNode)
	for _, tenantID := range []string{"tenant-a", "tenant-b"} {
		require.NoError(t, storageManager.GetTenantStore().CreateTenant(ctx,
			&business.TenantData{ID: tenantID, Name: tenantID, Status: business.TenantStatusActive}))
		cfg := minimalStewardConfig(stewardID)
		cfg.Resources[0].Name = tenantID + "-dir"
		require.NoError(t, svc.SetConfiguration(ctx, tenantID, stewardID, cfg))
	}

	ca := newTestCA(t)
	h := NewConfigHandler(svc, logging.NewNoopLogger(), newTestSignerFromCA(t, ca)).WithControllerService(peerNode)
	syncedResources := func() []string {
		t.Helper()
		stream := &testConfigStream{}
		require.NoError(t, h.HandleGRPC(peerContextWithCA(t, ca, stewardID), &transportpb.ConfigSyncRequest{StewardId: stewardID}, stream))
		signed := &controllerpb.SignedConfig{}
		require.NoError(t, proto.Unmarshal(assembleConfigTransfer(t, stream).Data, signed))
		cfg, err := stewardtypes.FromProto(signed.Config)
		require.NoError(t, err)
		names := make([]string, 0, len(cfg.Resources))
		for _, r := range cfg.Resources {
			names = append(names, r.Name)
		}
		return names
	}

	require.Equal(t, []string{"tenant-a-dir"}, syncedResources(), "before the move")
	require.NoError(t, records.UpdateStewardTenant(ctx, stewardID, "tenant-a", "tenant-b"))
	require.NoError(t, node.UpdateStewardTenant(stewardID, "tenant-b"))
	assert.Equal(t, []string{"tenant-b-dir"}, syncedResources(), "after the move")
}

// TestHandleGRPC_TenantIsolation_NoInjection_FallsBackToDefault verifies the
// baseline: without WithControllerService, a gRPC context carries no tenant and
// no tenant is substituted, so the config lookup fails. This confirms the
// injection in the positive test is doing meaningful work.
func TestHandleGRPC_TenantIsolation_NoInjection_FailsClosed(t *testing.T) {
	const stewardID = "steward-tenant-b"

	ca := newTestCA(t)
	svc := createTestServiceWithControllerSvc(t, nil)
	// No WithControllerService — handler has no registry, context carries no tenant.
	h := NewConfigHandler(svc, logging.NewNoopLogger(), nil)

	// Store config only under tenant-b. "default" has no config for this steward.
	require.NoError(t, svc.SetConfiguration(ctxkeys.WithSystem(context.Background()), "tenant-a", stewardID, minimalStewardConfig(stewardID)))

	ctx := peerContextWithCA(t, ca, stewardID)
	req := &transportpb.ConfigSyncRequest{StewardId: stewardID}
	stream := &testConfigStream{}

	err := h.HandleGRPC(ctx, req, stream)
	require.Error(t, err,
		"without tenant injection, context has no tenant and none is substituted, so the call must fail")
	assert.Empty(t, stream.chunks, "no chunks should be sent when config is not found")
}

// TestHandleGRPC_NoConfigurationReturnsNotFound is the required test for Issue
// #7034: a steward known to the fleet registry with no configuration at any level
// is answered with codes.NotFound, which the steward treats as "no configuration
// assigned yet". The controller logs this normal state at Debug only.
func TestHandleGRPC_NoConfigurationReturnsNotFound(t *testing.T) {
	const stewardID = "steward-unconfigured"

	ca := newTestCA(t)
	controllerSvc := service.NewControllerService(logging.NewNoopLogger())
	require.NoError(t, controllerSvc.RegisterSteward(stewardID, "tenant-a", "localhost:4433", "connected"))

	svc := createTestServiceWithControllerSvc(t, controllerSvc)
	logger := logging.NewCapturingLogger()
	h := NewConfigHandler(svc, logger, newTestSignerFromCA(t, ca)).WithControllerService(controllerSvc)

	stream := &testConfigStream{}
	err := h.HandleGRPC(peerContextWithCA(t, ca, stewardID), &transportpb.ConfigSyncRequest{StewardId: stewardID}, stream)

	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err), "no configuration must reach the steward as codes.NotFound")
	assert.Empty(t, stream.chunks, "no chunk may be sent when there is no configuration")
	assert.Equal(t, 0, logger.WarnCount(), "no configuration is a normal state: no Warn")
	assert.Equal(t, 0, logger.ErrorCount(), "no configuration is a normal state: no Error")
}

// TestHandleGRPC_UnknownStewardIsNotNotFound is the required test for Issue #7034:
// the config service's "Steward not found" answer is a fault, so it must not reach
// the steward as codes.NotFound (the steward would log it as "no configuration
// assigned yet") nor as codes.Unknown. A real signer is configured so that the
// signer-unavailable FailedPrecondition cannot stand in for the mapped code.
func TestHandleGRPC_UnknownStewardIsNotNotFound(t *testing.T) {
	const stewardID = "steward-unknown"

	ca := newTestCA(t)
	svc := createTestServiceWithControllerSvc(t, nil)
	// No WithControllerService: no registry and no tenant, so the service answers
	// "Steward not found".
	h := NewConfigHandler(svc, logging.NewNoopLogger(), newTestSignerFromCA(t, ca))

	stream := &testConfigStream{}
	err := h.HandleGRPC(peerContextWithCA(t, ca, stewardID), &transportpb.ConfigSyncRequest{StewardId: stewardID}, stream)

	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.NotEqual(t, codes.NotFound, status.Code(err))
	assert.NotEqual(t, codes.Unknown, status.Code(err))
	assert.Empty(t, stream.chunks)
}

// TestConfigStatusCode_MapsEveryServiceStatus pins the config service status to
// gRPC code table: only the no-configuration NOT_FOUND maps to codes.NotFound.
func TestConfigStatusCode_MapsEveryServiceStatus(t *testing.T) {
	tests := []struct {
		name string
		st   *common.Status
		want codes.Code
	}{
		{"no configuration", &common.Status{Code: common.Status_NOT_FOUND, Message: service.NoConfigurationMessage}, codes.NotFound},
		{"steward not found", &common.Status{Code: common.Status_NOT_FOUND, Message: "Steward not found"}, codes.FailedPrecondition},
		{"unauthorized", &common.Status{Code: common.Status_UNAUTHORIZED, Message: "Cross-tenant access denied"}, codes.PermissionDenied},
		{"invalid request", &common.Status{Code: common.Status_INVALID_REQUEST, Message: "bad"}, codes.InvalidArgument},
		{"error", &common.Status{Code: common.Status_ERROR, Message: "Failed to serialize configuration"}, codes.Internal},
		{"internal error", &common.Status{Code: common.Status_INTERNAL_ERROR, Message: "boom"}, codes.Internal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, configStatusCode(tt.st))
		})
	}
}

// readFaultConfigStore delegates to a real ConfigStore but fails every GetConfig
// with a storage fault.
type readFaultConfigStore struct {
	cfgconfig.ConfigStore
}

func (readFaultConfigStore) GetConfig(context.Context, *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	return nil, errors.New("storage backend unavailable")
}

// TestHandleGRPC_CascadeFaultIsInternal is a test for Issue #7034: a storage
// fault while resolving the configuration cascade for a registered steward whose
// tenant has a full record reaches the steward as codes.Internal, never as
// codes.NotFound ("no configuration assigned yet") or codes.Unknown, and the
// controller logs it at Error.
func TestHandleGRPC_CascadeFaultIsInternal(t *testing.T) {
	const stewardID = "steward-cascade-fault"

	ca := newTestCA(t)
	controllerSvc := service.NewControllerService(logging.NewNoopLogger())
	require.NoError(t, controllerSvc.RegisterSteward(stewardID, "tenant-a", "localhost:4433", "connected"))

	real := pkgtesting.SetupTestStorage(t)
	require.NoError(t, real.GetTenantStore().CreateTenant(ctxkeys.WithSystem(context.Background()),
		&business.TenantData{ID: "tenant-a", Name: "tenant-a", Status: business.TenantStatusActive}))
	sm := interfaces.NewStorageManagerFromStores(
		readFaultConfigStore{ConfigStore: real.GetConfigStore()}, real.GetAuditStore(), real.GetRBACStore(),
		real.GetTenantStore(), real.GetRegistrationTokenStore(), real.GetSessionStore(), real.GetStewardStore(),
		real.GetCommandStore(), real.GetTriggerStore(), real.GetPushStore())
	svc := service.NewConfigurationServiceV2(logging.NewNoopLogger(), sm, controllerSvc)

	logger := logging.NewCapturingLogger()
	h := NewConfigHandler(svc, logger, newTestSignerFromCA(t, ca)).WithControllerService(controllerSvc)

	stream := &testConfigStream{}
	err := h.HandleGRPC(peerContextWithCA(t, ca, stewardID), &transportpb.ConfigSyncRequest{StewardId: stewardID}, stream)

	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err), "a cascade storage fault must reach the steward as codes.Internal")
	assert.NotContains(t, err.Error(), "storage backend unavailable", "the fault text must not be sent to the steward")
	assert.Empty(t, stream.chunks)
	_, logged := logger.FindError("Failed to get configuration")
	assert.True(t, logged, "the controller must log the fault at Error")
}
