// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// recordingPeerObserver records the serials it is told about.
type recordingPeerObserver struct {
	mu       sync.Mutex
	revoked  []string
	admitted []string
	accepted []string

	// release, when set, holds back every accepted connection until it is closed.
	release chan struct{}
}

func (r *recordingPeerObserver) ObserveRevokedPeer(_ context.Context, stewardID, serial string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked = append(r.revoked, stewardID+"|"+serial)
}

func (r *recordingPeerObserver) ObserveAdmittedPeer(_ context.Context, stewardID, serial string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.admitted = append(r.admitted, stewardID+"|"+serial)
}

func (r *recordingPeerObserver) ObserveAcceptedPeer(_ context.Context, stewardID, serial string) {
	if r.release != nil {
		<-r.release
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepted = append(r.accepted, stewardID+"|"+serial)
}

func (r *recordingPeerObserver) acceptedSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.accepted...)
}

// requireAccepted waits for the first accepted report and checks that it is the only one.
func (r *recordingPeerObserver) requireAccepted(t *testing.T, want string) {
	t.Helper()
	require.Eventually(t, func() bool { return len(r.acceptedSnapshot()) > 0 }, 30*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{want}, r.acceptedSnapshot())
}

func (r *recordingPeerObserver) snapshot() (revoked, admitted []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.revoked...), append([]string(nil), r.admitted...)
}

func TestPeerCredentialObserver_RevokedSerialIsReportedAndRefused(t *testing.T) {
	t.Parallel()
	env := newRevocationEnv(t)
	obs := &recordingPeerObserver{}
	server, _ := env.startServer(t, WithRevocationChecker(env.mgr), WithPeerCredentialObserver(obs))
	tlsCfg, serial := env.clientTLS(t, "steward-obs-revoked")
	require.NoError(t, env.mgr.Revoke(serial))

	_, err := startRevocationClient(t, server.ListenAddr(), tlsCfg, "steward-obs-revoked", 2*time.Second)
	require.Error(t, err)

	require.Eventually(t, func() bool { r, _ := obs.snapshot(); return len(r) > 0 }, 5*time.Second, 10*time.Millisecond)
	revoked, admitted := obs.snapshot()
	assert.Equal(t, "steward-obs-revoked|"+serial, revoked[0])
	assert.Empty(t, admitted, "a refused connection is never reported as admitted")
	assert.Empty(t, obs.acceptedSnapshot(), "a revoked serial is never reported as accepted")
}

func TestPeerCredentialObserver_AdmittedSerialIsReportedAndHeartbeatsCarryIt(t *testing.T) {
	t.Parallel()
	env := newRevocationEnv(t)
	obs := &recordingPeerObserver{}
	server, _ := env.startServer(t, WithRevocationChecker(env.mgr), WithPeerCredentialObserver(obs))
	got := make(chan *controlplaneTypes.Heartbeat, 1)
	require.NoError(t, server.SubscribeHeartbeats(context.Background(), func(_ context.Context, hb *controlplaneTypes.Heartbeat) error {
		select {
		case got <- hb:
		default:
		}
		return nil
	}))
	tlsCfg, serial := env.clientTLS(t, "steward-obs-ok")

	client, err := startRevocationClient(t, server.ListenAddr(), tlsCfg, "steward-obs-ok", 0)
	require.NoError(t, err)
	require.Eventually(t, func() bool { _, a := obs.snapshot(); return len(a) > 0 }, 5*time.Second, 10*time.Millisecond)
	revoked, admitted := obs.snapshot()
	assert.Empty(t, revoked)
	assert.Equal(t, "steward-obs-ok|"+serial, admitted[0])

	require.NoError(t, client.SendHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID: "steward-obs-ok", Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
		PeerSerial: "forged-by-the-steward",
	}))
	select {
	case hb := <-got:
		assert.Equal(t, serial, hb.PeerSerial, "the controller stamps the serial of the authenticated stream")
	case <-time.After(30 * time.Second):
		t.Fatal("heartbeat not received")
	}
	obs.requireAccepted(t, "steward-obs-ok|"+serial)
}

func TestPeerCredentialObserver_CopyByProvenanceIsAdmittedButNotAccepted(t *testing.T) {
	t.Parallel()
	env := newProvEnv(t, "steward-obs-copy", baselineJSON)
	obs := &recordingPeerObserver{}
	server, _ := env.startServer(t, WithProvenanceChecker(env.spy), WithPeerCredentialObserver(obs),
		WithRevocationChecker(env.mgr))
	tlsCfg, serial := env.clientTLS(t, "steward-obs-copy")

	requireIdentityInUse(t, recvStatus(t, openStreamFrom(t, "127.0.0.1", server.ListenAddr(), tlsCfg, copyAttrs)))

	// The controller calls the observer before it ends the stream.
	_, admitted := obs.snapshot()
	require.Equal(t, []string{"steward-obs-copy|" + serial}, admitted)
	assert.Empty(t, obs.acceptedSnapshot())
}

func TestPeerCredentialObserver_SecondHostIsAdmittedButNotAccepted(t *testing.T) {
	env := newRevocationEnv(t)
	obs := &recordingPeerObserver{}
	_, reg, port := env.startWildcardServer(t, WithRevocationChecker(env.mgr), WithPeerCredentialObserver(obs))
	tlsCfg, serial := env.sharedClientTLS(t, "steward-obs-second")

	_ = openStreamFrom(t, "127.0.0.1", "127.0.0.1:"+port, tlsCfg, nil)
	require.Eventually(t, func() bool { _, ok := reg.Get("steward-obs-second"); return ok },
		30*time.Second, 10*time.Millisecond)

	requireIdentityInUse(t, recvStatus(t, openStreamFrom(t, "::1", "[::1]:"+port, tlsCfg, nil)))

	_, admitted := obs.snapshot()
	assert.Len(t, admitted, 2)
	obs.requireAccepted(t, "steward-obs-second|"+serial)
}

// A slow observer gives a second host no time to pass the copy check.
func TestPeerCredentialObserver_SlowObserverDoesNotDelayRegistration(t *testing.T) {
	env := newRevocationEnv(t)
	obs := &recordingPeerObserver{release: make(chan struct{})}
	_, reg, port := env.startWildcardServer(t, WithRevocationChecker(env.mgr), WithPeerCredentialObserver(obs))
	t.Cleanup(func() { close(obs.release) }) // before the server stops
	tlsCfg, _ := env.sharedClientTLS(t, "steward-obs-slow")

	_ = openStreamFrom(t, "127.0.0.1", "127.0.0.1:"+port, tlsCfg, nil)
	require.Eventually(t, func() bool { _, ok := reg.Get("steward-obs-slow"); return ok },
		30*time.Second, 10*time.Millisecond)

	requireIdentityInUse(t, recvStatus(t, openStreamFrom(t, "::1", "[::1]:"+port, tlsCfg, nil)))
	assert.Empty(t, obs.acceptedSnapshot(), "the observer still holds the first connection")
}

// A stream can be closed while the observer still works on it.
func TestPeerCredentialObserver_SlowObserverDoesNotDelayEviction(t *testing.T) {
	env := newRevocationEnv(t)
	obs := &recordingPeerObserver{release: make(chan struct{})}
	_, reg, port := env.startWildcardServer(t, WithRevocationChecker(env.mgr), WithPeerCredentialObserver(obs))
	t.Cleanup(func() { close(obs.release) }) // before the server stops
	tlsCfg, _ := env.sharedClientTLS(t, "steward-obs-evicted")

	stream := openStreamFrom(t, "127.0.0.1", "127.0.0.1:"+port, tlsCfg, nil)
	var conn *registry.StewardConnection
	require.Eventually(t, func() bool {
		var ok bool
		conn, ok = reg.Get("steward-obs-evicted")
		return ok
	}, 30*time.Second, 10*time.Millisecond)
	conn.Evict(status.Error(codes.PermissionDenied, "closed by the test"))

	assert.Equal(t, codes.PermissionDenied, status.Code(recvStatus(t, stream)))
	assert.Empty(t, obs.acceptedSnapshot(), "the observer still holds the connection")
}
