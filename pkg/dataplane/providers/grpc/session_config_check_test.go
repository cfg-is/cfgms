// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package grpc

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	"github.com/cfgis/cfgms/pkg/dataplane/types"
)

const (
	heldContentID = "held-content"
	fetchLimit    = 30 * time.Second
)

// checkSession returns a session whose controller answers every request with
// chunks, and the channel that holds the requests it got.
func checkSession(t *testing.T, chunks ...*transportpb.ConfigChunk) (interfaces.DataPlaneSession, <-chan *transportpb.ConfigSyncRequest) {
	t.Helper()
	requests := make(chan *transportpb.ConfigSyncRequest, 4)
	serverTLS, clientTLS := newMutualTLS(t)
	addr := configRequestServer(t, serverTLS, func(req *transportpb.ConfigSyncRequest, s configStream) error {
		requests <- req
		for _, c := range chunks {
			if err := s.Send(c); err != nil {
				return err
			}
		}
		return nil
	})
	return clientSession(t, addr, clientTLS), requests
}

func unchangedChunk() *transportpb.ConfigChunk {
	return &transportpb.ConfigChunk{TotalChunks: 1, Unchanged: true}
}

func TestReceiveConfigIfChanged_ReturnsTheNewConfiguration(t *testing.T) {
	want := &types.ConfigTransfer{
		ID: "c", StewardID: "steward-idle", Version: "v1", ContentID: "new-content",
		Data: make([]byte, 2*types.DefaultChunkSize), Signature: []byte("sig"),
	}
	chunks, err := configTransferToChunks(want)
	require.NoError(t, err)
	require.Greater(t, len(chunks), 1)
	s, requests := checkSession(t, chunks...)

	got, err := checkWithin(t, s, heldContentID, fetchLimit)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	req := <-requests
	assert.Equal(t, heldContentID, req.GetCurrentVersion())
	assert.Equal(t, "steward-idle", req.GetStewardId())

	got, err = receiveWithin(t, s, fetchLimit)
	require.NoError(t, err)
	assert.Equal(t, want, got)
	assert.Empty(t, (<-requests).GetCurrentVersion(), "ReceiveConfig asks for the configuration itself")
}

func TestReceiveConfigIfChanged_Unchanged(t *testing.T) {
	s, _ := checkSession(t, unchangedChunk())

	got, err := checkWithin(t, s, heldContentID, fetchLimit)
	require.ErrorIs(t, err, interfaces.ErrConfigUnchanged)
	assert.Nil(t, got)
	stats := &s.(*Session).provider.stats
	assert.Zero(t, stats.transferErrors.Load(), "an unchanged configuration is not a failed transfer")
	assert.Zero(t, stats.configsReceived.Load(), "nothing was received")
}

// A steward that named nothing has no configuration that could be unchanged.
func TestReceiveConfig_UnchangedAnswerIsNotUnchanged(t *testing.T) {
	s, requests := checkSession(t, unchangedChunk())

	got, err := receiveWithin(t, s, fetchLimit)
	require.Empty(t, (<-requests).GetCurrentVersion())
	assert.NotErrorIs(t, err, interfaces.ErrConfigUnchanged)
	if err == nil {
		assert.Empty(t, got.Data, "no configuration was sent")
		assert.Empty(t, got.Signature)
	}
}

func TestReceiveConfigIfChanged_EndsWhenNothingAnswers(t *testing.T) {
	const bound = time.Second
	setConfigBounds(t, fetchLimit, bound)
	serverTLS, clientTLS := newMutualTLS(t)
	s := clientSession(t, configServer(t, serverTLS, func(s configStream) error {
		<-s.Context().Done()
		return s.Context().Err()
	}), clientTLS)

	_, err := checkWithin(t, s, heldContentID, 10*bound)
	require.ErrorIs(t, err, interfaces.ErrConfigNoAnswer)
	assert.NotErrorIs(t, err, interfaces.ErrConfigNotConnected)
	assert.NotErrorIs(t, err, interfaces.ErrConfigUnchanged)
}

// A controller that predates the check ignores the identifier and sends a
// transfer without one. The steward must not take the one it named for it.
func TestReceiveConfigIfChanged_OlderControllerSendsNoContentID(t *testing.T) {
	s, _ := checkSession(t, &transportpb.ConfigChunk{
		Data:        []byte(`{"id":"c","steward_id":"steward-idle","version":"v7","data":"Y2Zn"}`),
		TotalChunks: 1, Version: "v7", ConfigId: "c",
	})

	got, err := checkWithin(t, s, heldContentID, fetchLimit)
	require.NoError(t, err)
	assert.Empty(t, got.ContentID)
	assert.Equal(t, "v7", got.Version)
	assert.Equal(t, []byte("cfg"), got.Data)
}
