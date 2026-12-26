// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package transport provides data plane handlers for controller operations.
package transport

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	common "github.com/cfgis/cfgms/api/proto/common"
	controller "github.com/cfgis/cfgms/api/proto/controller"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/service"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	dataplaneTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ConfigSyncStreamID is the stream ID for configuration synchronization.
// Client-initiated bidirectional streams use IDs 0, 4, 8, 12... (multiples of 4)
// Stream 0 is handshake, so first data stream is 4.
const ConfigSyncStreamID = 4

// ConfigHandler handles configuration sync over data plane streams.
type ConfigHandler struct {
	configService *service.ConfigurationServiceV2
	logger        logging.Logger
	signer        signature.Signer
	// controllerSvc, when set, enables tenant-context injection before GetConfiguration.
	// The steward's TenantID from the fleet registry is written into the request context
	// so that extractTenantID(ctx) returns the correct tenant on the mTLS-authenticated
	// data-plane sync path, which carries no tenant value in the gRPC context. (Issue #1720)
	controllerSvc *service.ControllerService
	// lockdown, when set, refuses the pull for a locked-down steward (Issue #5666).
	lockdown controlplaneInterfaces.LockdownChecker
}

// NewConfigHandler creates a new config sync handler.
func NewConfigHandler(configService *service.ConfigurationServiceV2, logger logging.Logger, signer signature.Signer) *ConfigHandler {
	return &ConfigHandler{
		configService: configService,
		logger:        logger,
		signer:        signer,
	}
}

// WithControllerService wires the fleet registry into the handler so the steward's
// authenticated tenant ID is injected into the request context before GetConfiguration
// is called. Without this, extractTenantID(ctx) reports no tenant on the data-plane
// sync path and the config lookup has no tenant to scope to. (Issue #1720)
func (h *ConfigHandler) WithControllerService(cs *service.ControllerService) *ConfigHandler {
	h.controllerSvc = cs
	return h
}

// WithLockdown wires the lockdown predicate. A locked-down steward gets the typed
// lockdown refusal instead of a configuration (Issue #5666).
func (h *ConfigHandler) WithLockdown(c controlplaneInterfaces.LockdownChecker) *ConfigHandler {
	h.lockdown = c
	return h
}

// authorizeSync validates the request's steward ID against the mTLS peer CN,
// closing the steward-impersonation gap, then applies the lockdown gate. The
// gate keys on the authenticated peer, never on the request body.
func (h *ConfigHandler) authorizeSync(ctx context.Context, stewardID string) error {
	peerID, err := moduleFetchPeerID(ctx)
	if err != nil {
		return status.Error(codes.Unauthenticated, "mTLS certificate required")
	}
	if stewardID != peerID {
		return status.Error(codes.PermissionDenied, "steward ID mismatch")
	}
	return controlplaneInterfaces.CheckStewardPull(ctx, h.lockdown, peerID)
}

// HandleGRPC processes a SyncConfig RPC on the shared gRPC-over-QUIC server.
// This is the gRPC path used by the composite handler (Story #515).
//
// It extracts the steward ID from the request, looks up the configuration,
// requires a configured signer, and streams signed ConfigChunks. A request that
// names the content the steward holds is authorized and resolved the same way;
// when the configuration still has that content, the answer is one unchanged
// chunk and no configuration.
func (h *ConfigHandler) HandleGRPC(ctx context.Context, req *transportpb.ConfigSyncRequest, stream grpc.ServerStreamingServer[transportpb.ConfigChunk]) error {
	stewardID := req.GetStewardId()
	h.logger.Info("Handling gRPC config sync request",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"current_version", logging.SanitizeLogValue(req.GetCurrentVersion()))

	if err := h.authorizeSync(ctx, stewardID); err != nil {
		return err
	}

	configResp, tenantID, err := h.effectiveConfig(ctx, stewardID)
	if err != nil {
		return err
	}
	if h.signer == nil {
		return status.Error(codes.FailedPrecondition, "configuration signing service unavailable")
	}
	contentID, err := configContentID(tenantID, configResp.Config.Config)
	if err != nil {
		h.logger.Error("Failed to identify configuration content",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return err
	}
	if req.GetCurrentVersion() == contentID {
		h.logger.Info("Configuration unchanged; none sent", "steward_id", logging.SanitizeLogValue(stewardID))
		return stream.Send(&transportpb.ConfigChunk{TotalChunks: 1, Unchanged: true})
	}

	transfer, err := h.signedTransfer(stewardID, contentID, configResp)
	if err != nil {
		return err
	}

	// JSON-encode the ConfigTransfer so chunksToConfigTransfer can reassemble it.
	transferBytes, err := json.Marshal(transfer)
	if err != nil {
		return fmt.Errorf("failed to marshal config transfer: %w", err)
	}

	totalChunks, err := streamConfigChunks(stream, transferBytes, configResp.Version, transfer.ID)
	if err != nil {
		return err
	}

	h.logger.Info("gRPC config sync successful",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"version", configResp.Version,
		"chunks", totalChunks,
		"bytes", len(transferBytes),
		"signed", h.signer != nil)

	return nil
}

// effectiveConfig returns the configuration the controller serves stewardID and the
// tenant that delivers it, or the gRPC status error the steward receives instead.
func (h *ConfigHandler) effectiveConfig(ctx context.Context, stewardID string) (resp *controller.ConfigResponse, tenantID string, err error) {
	// Inject the steward's authenticated tenant ID from the fleet registry into the
	// request context before calling GetConfiguration. The mTLS data-plane sync path
	// carries no tenant context value, so without this injection extractTenantID(ctx)
	// reports no tenant and the config lookup has nothing to scope to. (Issue #1720)
	//
	// The caller here is a steward proven by its certificate to be stewardID, not a
	// tenant principal, so the context is marked system-internal (Issue #4665); the
	// steward's own tenant, injected below whenever the registry knows it, confines
	// every tenant-guarded read to that tenant.
	ctx = ctxkeys.WithSystem(ctx)
	if h.controllerSvc != nil {
		if info, ok := h.controllerSvc.GetStewardInfo(stewardID); ok && info.TenantID != "" {
			ctx = context.WithValue(ctx, ctxkeys.TenantID, info.TenantID)
		}
	}

	configResp, tenantID, err := h.configService.GetConfigurationWithTenant(ctx, &controller.ConfigRequest{StewardId: stewardID})
	if err != nil {
		h.logger.Error("Failed to get configuration",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		// A storage or cascade fault: report it as Internal with a fixed message.
		// Wrapping err would forward its text to the steward and could re-expose
		// a wrapped gRPC NotFound, which the steward reads as "no configuration".
		return nil, "", status.Error(codes.Internal, "failed to get configuration")
	}
	if configResp.Status.Code != common.Status_OK {
		return nil, "", h.configStatusError(stewardID, configResp.Status)
	}
	return configResp, tenantID, nil
}

// configContentID identifies the content of a configuration as tenantID delivers it:
// by the tenant and by the SHA-256 of its deterministic encoding, before any
// signature or timestamp. It depends on nothing else, so every controller node
// computes the same one. The tenant is part of it, because the steward returns it
// with its run reports, and the controller keeps the details of a run only for the
// tenant that delivered its configuration (business.NextStewardRun).
func configContentID(tenantID string, cfg *controller.StewardConfig) (string, error) {
	content, err := proto.MarshalOptions{Deterministic: true}.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("failed to marshal configuration content: %w", err)
	}
	return business.StewardConfigID(tenantID, fmt.Sprintf("%x", sha256.Sum256(content))), nil
}

// signedTransfer signs the configuration in configResp and builds the transfer
// that carries it to stewardID, with a detached signature over the same bytes.
func (h *ConfigHandler) signedTransfer(stewardID, contentID string, configResp *controller.ConfigResponse) (*dataplaneTypes.ConfigTransfer, error) {
	finalConfig, err := signature.SignProtoConfig(h.signer, configResp.Config.Config)
	if err != nil {
		h.logger.Error("Failed to sign configuration",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("failed to sign configuration: %w", err)
	}
	h.logger.Info("Configuration signed successfully",
		"steward_id", logging.SanitizeLogValue(stewardID),
		"algorithm", h.signer.Algorithm(),
		"key_fingerprint", h.signer.KeyFingerprint())

	configBytes, err := proto.Marshal(finalConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal configuration: %w", err)
	}

	sig, err := h.signer.Sign(configBytes)
	if err != nil {
		h.logger.Error("Failed to sign config transfer",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("failed to sign config transfer: %w", err)
	}
	sigJSON, err := json.Marshal(sig)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal config signature: %w", err)
	}
	return &dataplaneTypes.ConfigTransfer{
		ID:        fmt.Sprintf("cfg-%s-%d", stewardID, time.Now().UnixNano()),
		StewardID: stewardID,
		Version:   configResp.Version,
		ContentID: contentID,
		Timestamp: time.Now(),
		Data:      configBytes,
		Signature: sigJSON,
	}, nil
}

// configStatusError turns a non-OK config service status into the gRPC status
// error the steward receives. The no-configuration answer is a normal state for a
// steward that has nothing assigned yet, so it is logged at Debug; every other
// status is a fault and is logged at Warn. The status messages are fixed literals
// in the config service and carry no request data.
func (h *ConfigHandler) configStatusError(stewardID string, st *common.Status) error {
	code := configStatusCode(st)
	if code == codes.NotFound {
		h.logger.Debug("No configuration assigned to steward",
			"steward_id", logging.SanitizeLogValue(stewardID))
	} else {
		h.logger.Warn("Configuration request failed",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"status", st.Code.String(),
			"message", st.Message)
	}
	return status.Error(code, st.Message)
}

// configStatusCode maps a config service status to a gRPC code. Only the
// no-configuration NOT_FOUND maps to codes.NotFound: the steward treats NotFound
// as "no configuration assigned yet", so an unknown steward ("Steward not found")
// must reach it as a fault, codes.FailedPrecondition.
func configStatusCode(st *common.Status) codes.Code {
	switch st.Code {
	case common.Status_NOT_FOUND:
		if st.Message == service.NoConfigurationMessage {
			return codes.NotFound
		}
		return codes.FailedPrecondition
	case common.Status_UNAUTHORIZED:
		return codes.PermissionDenied
	case common.Status_INVALID_REQUEST:
		return codes.InvalidArgument
	default:
		return codes.Internal
	}
}

// streamConfigChunks splits transferBytes into ConfigChunks and sends them on
// stream. It returns the number of chunks sent.
func streamConfigChunks(stream grpc.ServerStreamingServer[transportpb.ConfigChunk], transferBytes []byte, version, configID string) (int, error) {
	totalChunks := (len(transferBytes) + dataplaneTypes.DefaultChunkSize - 1) / dataplaneTypes.DefaultChunkSize
	if totalChunks == 0 {
		totalChunks = 1
	}
	if totalChunks > math.MaxInt32 {
		return 0, status.Error(codes.ResourceExhausted, "configuration too large to stream")
	}

	for i := 0; i < totalChunks; i++ {
		start := i * dataplaneTypes.DefaultChunkSize
		end := start + dataplaneTypes.DefaultChunkSize
		if end > len(transferBytes) {
			end = len(transferBytes)
		}

		// #nosec G115 -- i and totalChunks are non-negative and explicitly
		// bounded by MaxInt32 above before constructing the protobuf chunk.
		chunk := &transportpb.ConfigChunk{
			Data:        transferBytes[start:end],
			ChunkIndex:  int32(i),
			TotalChunks: int32(totalChunks),
			Version:     version,
			ConfigId:    configID,
		}

		if err := stream.Send(chunk); err != nil {
			return 0, fmt.Errorf("failed to send config chunk %d/%d: %w", i+1, totalChunks, err)
		}
	}
	return totalChunks, nil
}
