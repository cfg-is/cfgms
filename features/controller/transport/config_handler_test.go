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
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"

	common "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/fleet"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	cfgcert "github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	dataplaneTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	sdna "github.com/cfgis/cfgms/pkg/dna"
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

// A steward that pulls from a node that knows it only from its durable record, and does not
// know its tags, is answered codes.Internal when a role of its tenant selects by tag.
// codes.NotFound would make it drop the configuration in force.
func TestHandleGRPC_UnknownTagsAreNotNotFound(t *testing.T) {
	const stewardID = "steward-of-a-peer"
	ctx := ctxkeys.WithSystem(context.Background())

	storageManager := pkgtesting.SetupTestStorage(t)
	require.NoError(t, storageManager.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: "tenant-a", Name: "tenant-a", Status: business.TenantStatusActive}))
	require.NoError(t, storageManager.GetStewardStore().RegisterSteward(ctx,
		&business.StewardRecord{ID: stewardID, TenantID: "tenant-a", Status: business.StewardStatusActive}))
	role, err := json.Marshal(map[string]interface{}{"name": "kiosk", "selector": "tag:kiosk", "fragment": stewardtypes.StewardConfig{}})
	require.NoError(t, err)
	require.NoError(t, storageManager.GetConfigStore().StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: "tenant-a", Namespace: "role-policies", Name: "kiosk"},
		Data: role, Format: cfgconfig.ConfigFormatJSON,
	}))

	dnaConfig := fleetStorage.DefaultConfig()
	dnaConfig.DataDir = t.TempDir()
	dnaStorage, err := fleetStorage.NewManager(dnaConfig, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = dnaStorage.Close() })
	osFragment, err := sdna.NewFragment("host:os", "test", sdna.MapState{"os": "linux"})
	require.NoError(t, err)
	require.NoError(t, dnaStorage.Store(ctx, stewardID, &common.DNA{Id: stewardID, Fragments: []*common.Fragment{osFragment}},
		&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
	controllerSvc := service.NewControllerServiceWithStorage(logging.NewNoopLogger(), dnaStorage)
	controllerSvc.SetStewardStore(storageManager.GetStewardStore())
	tags, err := tagstore.NewFromDSN(filepath.Join(t.TempDir(), "tags.db"), logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, tags.Initialize(ctx))
	t.Cleanup(func() { _ = tags.Close() })
	controllerSvc.SetTagStore(tags)
	svc := service.NewConfigurationServiceV2(logging.NewNoopLogger(), storageManager, controllerSvc)
	t.Cleanup(svc.Close)

	ca := newTestCA(t)
	h := NewConfigHandler(svc, logging.NewNoopLogger(), newTestSignerFromCA(t, ca)).WithControllerService(controllerSvc)
	pull := func() (codes.Code, *testConfigStream) {
		stream := &testConfigStream{}
		return status.Code(h.HandleGRPC(peerContextWithCA(t, ca, stewardID), &transportpb.ConfigSyncRequest{StewardId: stewardID}, stream)), stream
	}
	code, _ := pull()
	require.Equal(t, codes.NotFound, code, "precondition: with its tags known, the steward has no configuration")

	controllerSvc.SetTagsNodeLocal(true)
	code, stream := pull()
	assert.Equal(t, codes.Internal, code)
	assert.Empty(t, stream.chunks)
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

// withConfigReadFault returns the stores of real with a config store that fails
// every read.
func withConfigReadFault(real *interfaces.StorageManager) *interfaces.StorageManager {
	return interfaces.NewStorageManagerFromStores(
		readFaultConfigStore{ConfigStore: real.GetConfigStore()}, real.GetAuditStore(), real.GetRBACStore(),
		real.GetTenantStore(), real.GetRegistrationTokenStore(), real.GetSessionStore(), real.GetStewardStore(),
		real.GetCommandStore(), real.GetTriggerStore(), real.GetPushStore())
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
	svc := service.NewConfigurationServiceV2(logging.NewNoopLogger(), withConfigReadFault(real), controllerSvc)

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

// ---------------------------------------------------------------------------
// HandleGRPC — a request that names the configuration the steward holds
// ---------------------------------------------------------------------------

const (
	checkSteward = "steward-check"
	checkTenant  = "default"
)

// configCheckFixture serves checkSteward from one store through any number of
// controller nodes.
type configCheckFixture struct {
	t        *testing.T
	sm       *interfaces.StorageManager
	ca       *cfgcert.CA
	peer     context.Context
	signer   signature.Signer
	verifier signature.Verifier
}

// configCheckNode is one controller node: its own registry, configuration
// service and handler.
type configCheckNode struct {
	*ConfigHandler
	verifier signature.Verifier
}

func newConfigCheckFixture(t *testing.T) *configCheckFixture {
	t.Helper()
	ca := newTestCA(t)
	f := &configCheckFixture{t: t, sm: pkgtesting.SetupTestStorage(t), ca: ca, peer: peerContextWithCA(t, ca, checkSteward)}
	f.signer, f.verifier = newTestSigningPair(t, ca)
	require.NoError(t, f.sm.GetTenantStore().CreateTenant(ctxkeys.WithSystem(context.Background()),
		&business.TenantData{ID: checkTenant, Name: checkTenant, Status: business.TenantStatusActive}))
	return f
}

func (f *configCheckFixture) node(sm *interfaces.StorageManager) *configCheckNode {
	f.t.Helper()
	registry := service.NewControllerService(logging.NewNoopLogger())
	require.NoError(f.t, registry.RegisterSteward(checkSteward, checkTenant, "localhost:4433", "connected"))
	svc := service.NewConfigurationServiceV2(logging.NewNoopLogger(), sm, registry)
	f.t.Cleanup(svc.Close)
	return &configCheckNode{
		ConfigHandler: NewConfigHandler(svc, logging.NewNoopLogger(), f.signer).WithControllerService(registry),
		verifier:      f.verifier,
	}
}

func (n *configCheckNode) store(t *testing.T, cfg *stewardtypes.StewardConfig) {
	t.Helper()
	require.NoError(t, n.configService.SetConfiguration(ctxkeys.WithSystem(context.Background()), checkTenant, checkSteward, cfg))
}

// requestConfig sends the request of checkSteward that names contentID.
func requestConfig(ctx context.Context, h *ConfigHandler, contentID string) (*testConfigStream, error) {
	stream := &testConfigStream{}
	err := h.HandleGRPC(ctx, &transportpb.ConfigSyncRequest{StewardId: checkSteward, CurrentVersion: contentID}, stream)
	return stream, err
}

// requireTransfer requires that the answer to a request that names contentID is
// a whole configuration, signed by n, and returns it.
func (n *configCheckNode) requireTransfer(t *testing.T, ctx context.Context, contentID string) *dataplaneTypes.ConfigTransfer {
	t.Helper()
	stream, err := requestConfig(ctx, n.ConfigHandler, contentID)
	require.NoError(t, err)
	for _, c := range stream.chunks {
		require.False(t, c.GetUnchanged(), "a chunk of a transfer must not claim the configuration is unchanged")
	}
	transfer := assembleConfigTransfer(t, stream)
	require.NotEmpty(t, transfer.ContentID)

	var detached signature.ConfigSignature
	require.NoError(t, json.Unmarshal(transfer.Signature, &detached))
	require.NoError(t, n.verifier.Verify(transfer.Data, &detached))
	signed := &controllerpb.SignedConfig{}
	require.NoError(t, proto.Unmarshal(transfer.Data, signed))
	_, err = signature.VerifyProtoConfig(n.verifier, signed)
	require.NoError(t, err)
	return transfer
}

// requireUnchanged requires that the answer to a request that names contentID is
// the one unchanged chunk, which carries nothing else.
func (n *configCheckNode) requireUnchanged(t *testing.T, ctx context.Context, contentID string) {
	t.Helper()
	stream, err := requestConfig(ctx, n.ConfigHandler, contentID)
	require.NoError(t, err)
	require.Len(t, stream.chunks, 1)
	want := &transportpb.ConfigChunk{TotalChunks: 1, Unchanged: true}
	require.True(t, proto.Equal(want, stream.chunks[0]), "got chunk %v", stream.chunks[0])
}

// checkedConfig is a configuration that sets every delivered setting a device
// document may hold. Its maps have several keys, so an encoding that depends on
// map order does not repeat.
func checkedConfig() *stewardtypes.StewardConfig {
	cfg := minimalStewardConfig(checkSteward)
	cfg.Steward.ModulePaths = []string{"/opt/modules"}
	cfg.Steward.Secrets = stewardtypes.SecretsConfig{SecretsDir: "/var/lib/secrets", Provider: "steward"}
	cfg.Steward.ConvergeInterval = "30m"
	cfg.Steward.Upgrade.DesiredVersion = "v0.5.0"
	cfg.Steward.DriftMode = stewardtypes.DriftModeApply
	cfg.Steward.ModuleDriftModes = map[string]stewardtypes.DriftMode{}
	for _, module := range []string{"directory", "file", "firewall", "package", "service", "user"} {
		cfg.Modules[module] = module
		cfg.Steward.ModuleDriftModes[module] = stewardtypes.DriftModeApply
	}
	cfg.Steward.ScriptSigning = stewardtypes.ScriptSigningConfig{
		Policy:      stewardtypes.ScriptSigningPolicyOptional,
		TrustMode:   stewardtypes.TrustModeTrustedKeys,
		TrustedKeys: []stewardtypes.TrustedKeyRef{{Name: "ops", Thumbprint: "aa11", PublicKeyRef: "keys/ops"}},
	}
	cfg.Resources = append(cfg.Resources, stewardtypes.ResourceConfig{
		Name: "test-file", Module: "file",
		Config: map[string]interface{}{
			"path": "/tmp/f", "content": "one", "permissions": "644", "owner": "root", "group": "root",
			"options": map[string]interface{}{"backup": true, "retries": 3},
		},
	})
	return cfg
}

// Every node computes the same identifier for the same configuration, although
// each signs with its own key, so a steward may ask any of them.
func TestHandleGRPC_ContentIDIsStableAcrossRequestsAndNodes(t *testing.T) {
	f := newConfigCheckFixture(t)
	node, peerNode := f.node(f.sm), f.node(f.sm)
	peerNode.signer, peerNode.verifier = newTestSigningPair(t, f.ca)
	require.NotEqual(t, node.signer.KeyFingerprint(), peerNode.signer.KeyFingerprint())
	node.store(t, checkedConfig())

	contentID := node.requireTransfer(t, f.peer, "").ContentID
	for range 5 {
		for _, n := range []*configCheckNode{node, peerNode} {
			assert.Equal(t, contentID, n.requireTransfer(t, f.peer, "").ContentID)
			n.requireUnchanged(t, f.peer, contentID)
		}
	}
}

// Every change of delivered content changes the identifier, and storing the
// former content again brings the former identifier back.
func TestHandleGRPC_ContentIDFollowsDeliveredContent(t *testing.T) {
	type steward = stewardtypes.StewardConfig
	tests := []struct {
		name   string
		change func(*steward)
	}{
		{"steward ID", func(c *steward) { c.Steward.ID = "other-id" }},
		{"logging level", func(c *steward) { c.Steward.Logging.Level = "debug" }},
		{"module load failure action", func(c *steward) { c.Steward.ErrorHandling.ModuleLoadFailure = stewardtypes.ActionFail }},
		{"resource failure action", func(c *steward) { c.Steward.ErrorHandling.ResourceFailure = stewardtypes.ActionFail }},
		{"configuration error action", func(c *steward) { c.Steward.ErrorHandling.ConfigurationError = stewardtypes.ActionWarn }},
		{"module paths", func(c *steward) { c.Steward.ModulePaths = []string{"/opt/modules", "/srv/modules"} }},
		{"converge interval", func(c *steward) { c.Steward.ConvergeInterval = "31m" }},
		{"desired version", func(c *steward) { c.Steward.Upgrade.DesiredVersion = "v0.5.1" }},
		{"drift mode", func(c *steward) { c.Steward.DriftMode = stewardtypes.DriftModeMonitor }},
		{"module drift mode", func(c *steward) { c.Steward.ModuleDriftModes["file"] = stewardtypes.DriftModeMonitor }},
		{"script signing policy", func(c *steward) { c.Steward.ScriptSigning.Policy = stewardtypes.ScriptSigningPolicyRequired }},
		{"script signing trust mode", func(c *steward) { c.Steward.ScriptSigning.TrustMode = stewardtypes.TrustModeTrustedKeysAndPublic }},
		{"script signing public CA", func(c *steward) { c.Steward.ScriptSigning.AllowPublicCA = true }},
		{"trusted key name", func(c *steward) { c.Steward.ScriptSigning.TrustedKeys[0].Name = "dev" }},
		{"trusted key thumbprint", func(c *steward) { c.Steward.ScriptSigning.TrustedKeys[0].Thumbprint = "bb22" }},
		{"trusted key reference", func(c *steward) { c.Steward.ScriptSigning.TrustedKeys[0].PublicKeyRef = "keys/dev" }},
		{"module map value", func(c *steward) { c.Modules["file"] = "file-v2" }},
		{"module map entry", func(c *steward) { c.Modules["time"] = "time" }},
		{"resource config value", func(c *steward) { c.Resources[1].Config["content"] = "two" }},
		{"nested resource config value", func(c *steward) {
			c.Resources[1].Config["options"] = map[string]interface{}{"backup": true, "retries": 4}
		}},
		{"resource config key", func(c *steward) { delete(c.Resources[1].Config, "group") }},
		{"resource name", func(c *steward) { c.Resources[1].Name = "renamed" }},
		{"resource module", func(c *steward) { c.Resources[1].Module = "directory" }},
		{"resource order", func(c *steward) { c.Resources[0], c.Resources[1] = c.Resources[1], c.Resources[0] }},
		{"resource added", func(c *steward) {
			c.Resources = append(c.Resources, stewardtypes.ResourceConfig{Name: "added", Module: "file", Config: map[string]interface{}{"path": "/tmp/a"}})
		}},
		{"resource removed", func(c *steward) { c.Resources = c.Resources[:1] }},
	}

	f := newConfigCheckFixture(t)
	node := f.node(f.sm)
	node.store(t, checkedConfig())
	held := node.requireTransfer(t, f.peer, "").ContentID

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			changed := checkedConfig()
			tt.change(changed)
			node.store(t, changed)
			transfer := node.requireTransfer(t, f.peer, held)
			assert.NotEqual(t, held, transfer.ContentID)
			node.requireUnchanged(t, f.peer, transfer.ContentID)

			node.store(t, checkedConfig())
			node.requireUnchanged(t, f.peer, held)
		})
	}
}

// SetConfiguration refuses the launcher settings, and the tenant cascade does not
// deliver the secrets settings, so these compare the converted configuration.
func TestConfigContentID_FollowsSettingsADeviceDocumentCannotDeliver(t *testing.T) {
	contentIDOf := func(t *testing.T, cfg *stewardtypes.StewardConfig) string {
		t.Helper()
		converted, err := stewardtypes.ToProto(cfg)
		require.NoError(t, err)
		contentID, err := configContentID(checkTenant, converted)
		require.NoError(t, err)
		return contentID
	}
	tests := map[string]func(*stewardtypes.StewardSettings){
		"secrets directory":           func(s *stewardtypes.StewardSettings) { s.Secrets.SecretsDir = "/srv/secrets" },
		"secrets provider":            func(s *stewardtypes.StewardSettings) { s.Secrets.Provider = "other" },
		"launcher version":            func(s *stewardtypes.StewardSettings) { s.Upgrade.DesiredLauncherVersion = "v0.2.0" },
		"launcher downgrade approval": func(s *stewardtypes.StewardSettings) { s.Upgrade.AllowLauncherDowngrade = true },
	}
	base := contentIDOf(t, checkedConfig())
	require.Equal(t, base, contentIDOf(t, checkedConfig()))
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			changed := checkedConfig()
			change(&changed.Steward)
			assert.NotEqual(t, base, contentIDOf(t, changed))
		})
	}
}

// The version counts the steward's own document only, so a change of an inherited
// document shows in the identifier alone.
func TestHandleGRPC_InheritedChangeKeepsVersionAndChangesContentID(t *testing.T) {
	f := newConfigCheckFixture(t)
	node := f.node(f.sm)
	node.store(t, checkedConfig())
	storeTenantDocument := func(path string) {
		t.Helper()
		key, ok := config.TenantLevelConfigKey(config.LevelMSP, checkTenant)
		require.True(t, ok)
		data, err := yaml.Marshal(stewardtypes.StewardConfig{Resources: []stewardtypes.ResourceConfig{
			{Name: "tenant-file", Module: "file", Config: map[string]interface{}{"path": path}},
		}})
		require.NoError(t, err)
		require.NoError(t, f.sm.GetConfigStore().StoreConfig(ctxkeys.WithSystem(context.Background()),
			&cfgconfig.ConfigEntry{Key: key, Data: data, Format: cfgconfig.ConfigFormatYAML}))
	}

	storeTenantDocument("/tmp/before")
	before := node.requireTransfer(t, f.peer, "")
	node.requireUnchanged(t, f.peer, before.ContentID)

	storeTenantDocument("/tmp/after")
	after := node.requireTransfer(t, f.peer, before.ContentID)
	assert.Equal(t, before.Version, after.Version)
	assert.NotEqual(t, before.ContentID, after.ContentID)
	assert.Contains(t, string(after.Data), "/tmp/after")
	node.requireUnchanged(t, f.peer, after.ContentID)
}

// The identifier names the tenant too: a moved steward gets the configuration again,
// also when the new tenant's one is equal, and reports its runs under the new tenant.
func TestHandleGRPC_ContentIDFollowsTheTenant(t *testing.T) {
	const newTenant = "other-tenant"
	f := newConfigCheckFixture(t)
	node := f.node(f.sm)
	node.store(t, checkedConfig())
	before := node.requireTransfer(t, f.peer, "")

	require.NoError(t, f.sm.GetTenantStore().CreateTenant(ctxkeys.WithSystem(context.Background()),
		&business.TenantData{ID: newTenant, Name: newTenant, Status: business.TenantStatusActive}))
	require.NoError(t, node.controllerSvc.UpdateStewardTenant(checkSteward, newTenant))
	require.NoError(t, node.configService.SetConfiguration(ctxkeys.WithSystem(context.Background()), newTenant, checkSteward, checkedConfig()))

	after := node.requireTransfer(t, f.peer, before.ContentID)
	_, contentBefore, _ := strings.Cut(before.ContentID, ".")
	_, contentAfter, _ := strings.Cut(after.ContentID, ".")
	assert.Equal(t, contentBefore, contentAfter)
	assert.Equal(t, business.StewardConfigID(checkTenant, contentBefore), before.ContentID)
	assert.Equal(t, business.StewardConfigID(newTenant, contentAfter), after.ContentID)
	node.requireUnchanged(t, f.peer, after.ContentID)
}

// Naming the current identifier gains a refused steward nothing: the answer is
// the refusal of a pull, so it does not confirm the identifier either.
func TestHandleGRPC_CheckIsRefusedLikeAPull(t *testing.T) {
	f := newConfigCheckFixture(t)
	node := f.node(f.sm)
	node.store(t, checkedConfig())
	contentID := node.requireTransfer(t, f.peer, "").ContentID

	stewards := f.sm.GetStewardStore()
	require.NoError(t, stewards.RegisterSteward(ctxkeys.WithSystem(context.Background()), &business.StewardRecord{
		ID: checkSteward, TenantID: checkTenant, Hostname: checkSteward, Platform: "linux",
		Status: business.StewardStatusTampered, RegisteredAt: time.Now(), LastSeen: time.Now(),
	}))
	lockedDown := f.node(f.sm).WithLockdown(fleet.NewLockdown(stewards, logging.NewNoopLogger()))
	_, lockdownRefusal := requestConfig(f.peer, lockedDown, contentID)
	requireLockedDown(t, lockdownRefusal)
	unsigned := f.node(f.sm).ConfigHandler
	unsigned.signer = nil

	tests := []struct {
		name string
		h    *ConfigHandler
		ctx  context.Context
		want codes.Code
	}{
		{"locked down", lockedDown, f.peer, status.Code(lockdownRefusal)},
		{"certificate of another steward", node.ConfigHandler, peerContextWithCA(t, f.ca, "steward-other"), codes.PermissionDenied},
		{"no peer certificate", node.ConfigHandler, ctxkeys.WithSystem(context.Background()), codes.Unauthenticated},
		{"no signer", unsigned, f.peer, codes.FailedPrecondition},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			node.requireUnchanged(t, f.peer, contentID)

			pull, pullErr := requestConfig(tt.ctx, tt.h, "")
			check, checkErr := requestConfig(tt.ctx, tt.h, contentID)
			require.Error(t, pullErr)
			require.Error(t, checkErr)
			assert.Equal(t, tt.want, status.Code(checkErr))
			assert.True(t, proto.Equal(status.Convert(pullErr).Proto(), status.Convert(checkErr).Proto()),
				"pull refused with %v, check with %v", pullErr, checkErr)
			assert.NotContains(t, checkErr.Error(), contentID)
			assert.Empty(t, pull.chunks)
			assert.Empty(t, check.chunks)
		})
	}
}

func TestHandleGRPC_UnknownContentIDGetsTheConfiguration(t *testing.T) {
	f := newConfigCheckFixture(t)
	node := f.node(f.sm)
	node.store(t, checkedConfig())
	current := node.requireTransfer(t, f.peer, "")

	for name, named := range map[string]string{
		"none":                       "",
		"another digest":             strings.Repeat("0", len(current.ContentID)),
		"the version of the content": current.Version,
		"a part of the current one":  current.ContentID[:len(current.ContentID)-1],
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, current.ContentID, node.requireTransfer(t, f.peer, named).ContentID)
		})
	}
}

// A steward that names the configuration it holds still learns that it was
// removed, and a fault is not reported as an unchanged configuration.
func TestHandleGRPC_CheckReportsRemovalAndFault(t *testing.T) {
	f := newConfigCheckFixture(t)
	node := f.node(f.sm)
	node.store(t, checkedConfig())
	contentID := node.requireTransfer(t, f.peer, "").ContentID

	stream, err := requestConfig(f.peer, f.node(withConfigReadFault(f.sm)).ConfigHandler, contentID)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Empty(t, stream.chunks)

	node.requireUnchanged(t, f.peer, contentID)
	require.NoError(t, node.configService.DeleteConfiguration(ctxkeys.WithSystem(context.Background()), checkTenant, checkSteward))
	stream, err = requestConfig(f.peer, node.ConfigHandler, contentID)
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Equal(t, service.NoConfigurationMessage, status.Convert(err).Message())
	assert.Empty(t, stream.chunks)
}
