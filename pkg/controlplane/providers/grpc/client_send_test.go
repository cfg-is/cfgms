// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// clientSendWait bounds every wait for something that must happen.
const clientSendWait = 10 * time.Second

// observedStream is a real client stream that records the calls inside Send.
type observedStream struct {
	controlClientStream
	hold func(msg *transportpb.ControlMessage)

	mu        sync.Mutex
	inside    int
	maxInside int
	sent      []*transportpb.ControlMessage
}

func (s *observedStream) Send(msg *transportpb.ControlMessage) error {
	s.mu.Lock()
	s.inside++
	s.maxInside = max(s.maxInside, s.inside)
	s.sent = append(s.sent, msg)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inside--
		s.mu.Unlock()
	}()

	s.hold(msg)
	return s.controlClientStream.Send(msg)
}

// snapshot returns the maximum number of overlapping Send calls and the messages
// in the order they entered Send.
func (s *observedStream) snapshot() (int, []*transportpb.ControlMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxInside, append([]*transportpb.ControlMessage(nil), s.sent...)
}

// observeClientStream wraps the client's current stream. hold runs inside each Send.
func observeClientStream(client *Provider, hold func(s *observedStream, msg *transportpb.ControlMessage)) *observedStream {
	s := &observedStream{}
	s.hold = func(msg *transportpb.ControlMessage) { hold(s, msg) }
	WrapControlStreamUnderSendMu(client, func(real controlClientStream) controlClientStream {
		s.controlClientStream = real
		return s
	})
	return s
}

// waitObservedContext never ends. It closes waiting when a caller first asks for
// Done, which a send does only once it has to wait for the stream.
type waitObservedContext struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *waitObservedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return nil
}

func requireClosed(t *testing.T, ch <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(clientSendWait):
		require.FailNow(t, msg)
	}
}

func requireResult(t *testing.T, ch <-chan error, msg string) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(clientSendWait):
		require.FailNow(t, msg)
		return nil
	}
}

func clientStats(t *testing.T, client *Provider) *types.ControlPlaneStats {
	t.Helper()
	stats, err := client.GetStats(context.Background())
	require.NoError(t, err)
	return stats
}

func testEvent(stewardID, id string) *types.Event {
	return &types.Event{ID: id, Type: types.EventConfigApplied, StewardID: stewardID, Timestamp: time.Now()}
}

func TestClientSend_ParallelSendersNeverOverlap(t *testing.T) {
	const (
		stewardID      = "steward-parallel-send"
		sendersPerKind = 3
		sendsPerSender = 8
	)
	env := newTestEnv(t, stewardID)
	stream := observeClientStream(env.client, func(*observedStream, *transportpb.ControlMessage) {
		time.Sleep(2 * time.Millisecond)
	})

	ctx := context.Background()
	kinds := []func(sender, n int) error{
		func(_, _ int) error { return env.client.SendHeartbeat(ctx, testHeartbeat(stewardID, "")) },
		func(sender, n int) error {
			return env.client.PublishEvent(ctx, testEvent(stewardID, fmt.Sprintf("evt-%d-%d", sender, n)))
		},
		func(sender, n int) error {
			return env.client.SendResponse(ctx, &types.Response{
				CommandID: fmt.Sprintf("cmd-%d-%d", sender, n),
				StewardID: stewardID,
				Success:   true,
				Timestamp: time.Now(),
			})
		},
		func(_, _ int) error {
			return env.client.SendCapabilities(ctx, &types.StewardCapabilities{SigningPayloadVersions: []uint32{1}})
		},
	}

	start := make(chan struct{})
	errs := make(chan error, len(kinds)*sendersPerKind*sendsPerSender)
	var senders sync.WaitGroup
	for _, send := range kinds {
		for sender := range sendersPerKind {
			senders.Add(1)
			go func() {
				defer senders.Done()
				<-start
				for n := range sendsPerSender {
					errs <- send(sender, n)
				}
			}()
		}
	}
	close(start)
	done := make(chan struct{})
	go func() { senders.Wait(); close(done) }()
	requireClosed(t, done, "every send must return")
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}

	maxInside, sent := stream.snapshot()
	assert.Equal(t, 1, maxInside, "sends on one stream must never overlap")
	assert.Len(t, sent, len(kinds)*sendersPerKind*sendsPerSender)

	next := make([]int, sendersPerKind)
	for _, msg := range sent {
		event := msg.GetEvent()
		if event == nil {
			continue
		}
		var sender, n int
		_, err := fmt.Sscanf(event.GetId(), "evt-%d-%d", &sender, &n)
		require.NoError(t, err)
		assert.Equal(t, next[sender], n, "events of sender %d must keep their order", sender)
		next[sender]++
	}
	for sender, n := range next {
		assert.Equal(t, sendsPerSender, n, "every event of sender %d must reach the stream", sender)
	}
}

func TestClientSend_StuckSendDoesNotBlockClose(t *testing.T) {
	const stewardID = "steward-stuck-send"
	tc := newTestCA(t)
	server := New(ModeServer)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode":       "server",
		"addr":       "127.0.0.1:0",
		"tls_config": tc.serverTLSConfig(t),
		"registry":   registry.NewRegistry(),
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)
	arrived := make(chan struct{}, 1)
	require.NoError(t, server.SubscribeHeartbeats(context.Background(), func(context.Context, *types.Heartbeat) error {
		select {
		case arrived <- struct{}{}:
		default:
		}
		return nil
	}))

	client := newTestClient(t, server.ListenAddr(), tc.clientTLSConfig(t, stewardID), stewardID)
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })

	inSend := make(chan struct{})
	var entered sync.Once
	testOver := make(chan struct{})
	t.Cleanup(func() { close(testOver) })
	stream := observeClientStream(client, func(s *observedStream, _ *transportpb.ControlMessage) {
		entered.Do(func() { close(inSend) })
		select {
		case <-s.Context().Done():
		case <-testOver:
		}
	})
	before := clientStats(t, client)

	stuck := make(chan error, 1)
	go func() { stuck <- client.PublishEvent(context.Background(), testEvent(stewardID, "evt-stuck")) }()
	requireClosed(t, inSend, "the first send must enter Send")

	waitCtx := &waitObservedContext{Context: context.Background(), waiting: make(chan struct{})}
	waiting := make(chan error, 1)
	go func() { waiting <- client.PublishEvent(waitCtx, testEvent(stewardID, "evt-waiting")) }()

	// A provider that holds sendMu during Send never lets the second send reach its
	// wait, so the close is tried whether or not the wait was seen.
	sawWait := false
	select {
	case <-waitCtx.waiting:
		sawWait = true
	case <-time.After(clientSendWait / 2):
	}

	reconnected := make(chan error, 1)
	go func() { reconnected <- client.Reconnect(context.Background()) }()
	require.NoError(t, requireResult(t, reconnected, "Reconnect must not wait for a stuck send"))
	require.True(t, sawWait, "the second send must wait for the first")

	assert.Error(t, requireResult(t, stuck, "closing the connection must end the stuck send"))
	assert.Error(t, requireResult(t, waiting, "closing the connection must end the waiting send"))
	maxInside, sent := stream.snapshot()
	assert.Equal(t, 1, maxInside)
	assert.Len(t, sent, 2, "the waiting send must stay on the stream it started on")

	after := clientStats(t, client)
	assert.Equal(t, before.DeliveryFailures+2, after.DeliveryFailures)
	assert.Equal(t, before.EventsPublished, after.EventsPublished)

	require.Eventually(t, func() bool {
		if client.SendHeartbeat(context.Background(), testHeartbeat(stewardID, "")) != nil {
			return false
		}
		select {
		case <-arrived:
			return true
		case <-time.After(100 * time.Millisecond):
			return false
		}
	}, clientSendWait, 20*time.Millisecond, "a heartbeat sent after the reconnect must arrive at the server")
}

func TestClientSend_StuckSendDoesNotHoldBackNextStream(t *testing.T) {
	const stewardID = "steward-next-stream"
	env := newTestEnv(t, stewardID)

	inSend := make(chan struct{})
	release := make(chan struct{})
	var entered, released sync.Once
	releaseSend := func() { released.Do(func() { close(release) }) }
	t.Cleanup(releaseSend)
	observeClientStream(env.client, func(*observedStream, *transportpb.ControlMessage) {
		entered.Do(func() { close(inSend) })
		<-release
	})
	stuck := make(chan error, 1)
	go func() { stuck <- env.client.PublishEvent(context.Background(), testEvent(stewardID, "evt-stuck")) }()
	requireClosed(t, inSend, "the first send must enter Send")

	require.NoError(t, env.client.Reconnect(context.Background()))
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		return env.client.SendHeartbeat(ctx, testHeartbeat(stewardID, "")) == nil
	}, clientSendWait, 20*time.Millisecond, "the new stream must accept sends while the old one is stuck")

	releaseSend()
	assert.Error(t, requireResult(t, stuck, "the stuck send must return once released"))
}

func TestClientSend_WaitingHeartbeatReportsContextEnd(t *testing.T) {
	const stewardID = "steward-waiting-heartbeat"
	env := newTestEnv(t, stewardID)

	inSend := make(chan struct{})
	release := make(chan struct{})
	var entered, released sync.Once
	releaseSend := func() { released.Do(func() { close(release) }) }
	t.Cleanup(releaseSend)
	observeClientStream(env.client, func(*observedStream, *transportpb.ControlMessage) {
		entered.Do(func() { close(inSend) })
		<-release
	})

	held := make(chan error, 1)
	go func() { held <- env.client.PublishEvent(context.Background(), testEvent(stewardID, "evt-held")) }()
	requireClosed(t, inSend, "the first send must enter Send")
	before := clientStats(t, env.client)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	heartbeat := make(chan error, 1)
	go func() { heartbeat <- env.client.SendHeartbeat(ctx, testHeartbeat(stewardID, "")) }()
	require.ErrorIs(t, requireResult(t, heartbeat, "the heartbeat must return when its context ends"), context.DeadlineExceeded)

	after := clientStats(t, env.client)
	assert.Equal(t, before.DeliveryFailures+1, after.DeliveryFailures)
	assert.Equal(t, before.HeartbeatsSent, after.HeartbeatsSent)

	releaseSend()
	require.NoError(t, requireResult(t, held, "the held send must return once released"))
	require.NoError(t, env.client.SendHeartbeat(context.Background(), testHeartbeat(stewardID, "")))
	assert.Equal(t, before.HeartbeatsSent+1, clientStats(t, env.client).HeartbeatsSent)
}

func TestClientSend_FreeStreamIgnoresEndedContext(t *testing.T) {
	const stewardID = "steward-ended-context"
	env := newTestEnv(t, stewardID)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for range 50 {
		require.NoError(t, env.client.SendHeartbeat(ctx, testHeartbeat(stewardID, "")))
	}
}
