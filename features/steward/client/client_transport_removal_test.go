// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package client

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/pkg/cert"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// recordingRemover implements commands.Remover and records its calls. There is no
// real implementation to use.
type recordingRemover struct {
	mu      sync.Mutex
	started []string
}

func (r *recordingRemover) Start(_ context.Context, executionID string) (func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started = append(r.started, executionID)
	return func() {}, nil
}

func (r *recordingRemover) calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.started...)
}

func removalParams(executionID string) map[string]interface{} {
	return map[string]interface{}{
		"execution_id": executionID,
		"verb":         "steward.remove",
		"target":       map[string]interface{}{"kind": "steward", "name": reportOnlyStewardID},
		"parameters":   map[string]string{},
	}
}

func signRemoval(t *testing.T, id string, params map[string]interface{}, signer *cert.Certificate, chain []byte) *cpTypes.SignedCommand {
	t.Helper()
	sc := &cpTypes.SignedCommand{Command: cpTypes.Command{
		ID: id, Type: cpTypes.CommandStewardAction, StewardID: reportOnlyStewardID, Timestamp: time.Now(),
		Params: params, SigningPayloadVersion: cpTypes.SigningPayloadV2,
	}}
	s, err := signature.NewSigner(&signature.SignerConfig{CertificatePEM: signer.CertificatePEM, PrivateKeyPEM: signer.PrivateKeyPEM})
	require.NoError(t, err)
	data, err := cpTypes.CommandSigningBytesVersion(&sc.Command, cpTypes.InterfaceParamsToStringMap(params), cpTypes.SigningPayloadV2)
	require.NoError(t, err)
	sc.Signature, err = s.Sign(data)
	require.NoError(t, err)
	sc.SignerChainPEM = chain
	return sc
}

func TestCommandHandlerUsesConfiguredRemover(t *testing.T) {
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "Removal Wiring Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	signing, err := ca.GenerateSigningCertificate(&cert.SigningCertConfig{CommonName: "signer", Organization: "Test", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)

	remover := &recordingRemover{}
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL: "127.0.0.1:1", Logger: newTestLogger(t),
		SigningCertPEM: string(signing.CertificatePEM), Remover: remover,
	})
	require.NoError(t, err)
	handler, err := c.setupCommandHandler(context.Background(), reportOnlyStewardID)
	require.NoError(t, err)

	require.NoError(t, handler.HandleCommand(context.Background(), signRemoval(t, "rm-1", removalParams("exec-1"), signing, nil)))
	handler.Wait()
	assert.Equal(t, []string{"exec-1"}, remover.calls())
}

func TestLockedCommandHandlerUsesConfiguredRemover(t *testing.T) {
	ctl := startLockedCtl(t, nil, "127.0.0.1:0")
	manifest := newManifestServer(t, ctl.signing, ctl.operator)
	remover := &recordingRemover{}
	newLockedClient(t, ctl, lockedClientOpts{
		manifest: manifest, remover: remover,
		tools: LockedToolsConfig{MatchesBakedRoot: bakedMatcher(ctl.root)},
	})

	ctl.send(t, signRemoval(t, "rm-unproven", removalParams("exec-unproven"), ctl.signing, ctl.chainPEM))

	content, err := operatorpayload.ActionContent(operatorpayload.Action{Verb: "steward.remove", TargetKind: "steward", TargetName: reportOnlyStewardID})
	require.NoError(t, err)
	params := removalParams("exec-proven")
	for k, v := range envelopeParams(t, ctl.operator, content, operatorpayload.ActionShell, []string{reportOnlyStewardID}, lockedNonce(), time.Now().Add(time.Minute)) {
		params[k] = v
	}
	ctl.send(t, signRemoval(t, "rm-proven", params, ctl.signing, ctl.chainPEM))

	ev := ctl.waitEvent(t, cpTypes.EventScriptCompleted, "rm-proven")
	assert.Equal(t, "ok", ev.Details["result_code"])
	assert.Equal(t, []string{"exec-proven"}, remover.calls(), "the removal without a proof did not start")
}

func TestRemoteRemovalDeclaredOnlyWithARemover(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate   func(*TransportConfig)
		declares bool
	}{
		"without a remover": {nil, false},
		"with a remover":    {func(cfg *TransportConfig) { cfg.Remover = &recordingRemover{} }, true},
	} {
		t.Run(name, func(t *testing.T) {
			ctl := newReportOnlyController(t)
			c := newReportOnlyClient(t, ctl, tc.mutate)
			snap := waitDeclared(t, ctl, "").CapabilitySnapshot()
			assert.Equal(t, tc.declares, slices.Contains(snap.Features, cpTypes.FeatureRemoteRemoval), "%v", snap.Features)
			assert.Contains(t, snap.Features, cpTypes.FeatureLockedLibraryRun)

			// A control plane that was handed in is told the same.
			caps := c.localCapabilities(reportOnlyStewardID)
			assert.Equal(t, tc.declares, slices.Contains(caps.Features, cpTypes.FeatureRemoteRemoval))
			if !tc.declares {
				assert.Equal(t, grpcCP.LocalCapabilities(reportOnlyStewardID), caps)
			}
		})
	}
}
