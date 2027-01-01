// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/pkg/logging"
)

const closedUnacknowledged = "EventEmitter: closed with entries the controller did not acknowledge"

func endedContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// closeStarted starts an emitter on transport, lets use work with it and closes it with
// ctx. It returns the emitter, its log and the time Close took.
func closeStarted(t *testing.T, ctx context.Context, transport transportpb.StewardTransportClient, use func(*client.EventEmitter)) (*client.EventEmitter, *logging.CapturingLogger, time.Duration) {
	t.Helper()
	log := logging.NewCapturingLogger()
	emitter := client.NewEventEmitter(client.EventEmitterConfig{
		ClientSource: func() transportpb.StewardTransportClient { return transport },
		StewardID:    "steward-close",
		Logger:       log,
	})
	emitter.Start(context.Background())
	use(emitter)

	start := time.Now()
	emitter.Close(ctx)
	return emitter, log, time.Since(start)
}

func enqueueN(emitter *client.EventEmitter, n int, message string) {
	for range n {
		emitter.Enqueue(&transportpb.LogEntry{StewardId: "steward-close", Message: message})
	}
}

func waitStreamOpen(t *testing.T, srv *testLogStreamServer) {
	t.Helper()
	select {
	case <-srv.ready:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for the log stream")
	}
}

func requireGivenUp(t *testing.T, emitter *client.EventEmitter, log *logging.CapturingLogger, took time.Duration, entries int64) {
	t.Helper()
	assert.Less(t, took, 10*time.Second)
	assert.Equal(t, entries, emitter.Lost())
	warned, ok := log.FindWarn(closedUnacknowledged)
	require.True(t, ok)
	assert.Equal(t, entries, warned["entries"])
	enqueueN(emitter, 1, "after the close")
	assert.Equal(t, entries+1, emitter.Lost())
	assert.ErrorIs(t, emitter.Flush(context.Background()), client.ErrEmitterNotRunning, "the send goroutine has ended")
}

func TestEventEmitter_Close_ControllerDoesNotAnswer_GivesUpAndCountsTheEntries(t *testing.T) {
	// It waits beside the other parallel tests of the package.
	t.Parallel()
	for name, message := range map[string]string{
		"acknowledgement": "short",
		// More than the stream takes while the controller reads nothing.
		"blocked send": strings.Repeat("x", 256*1024),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := newEmitterTestEnv(t)
			env.srv.silent.Store(true)
			emitter, log, took := closeStarted(t, endedContext(), env.client, func(e *client.EventEmitter) {
				waitStreamOpen(t, env.srv)
				enqueueN(e, 40, message)
			})
			requireGivenUp(t, emitter, log, took, 40)
		})
	}
}

func TestEventEmitter_Close_DuringAFlush_TheFlushFails(t *testing.T) {
	env := newEmitterTestEnv(t)
	env.srv.silent.Store(true)
	flushed := make(chan error, 1)
	emitter, log, took := closeStarted(t, endedContext(), env.client, func(e *client.EventEmitter) {
		waitStreamOpen(t, env.srv)
		enqueueN(e, 1, "flushed")
		go func() { flushed <- e.Flush(context.Background()) }()
		// The send goroutine takes nothing more off the queue once it waits for the
		// acknowledgement of the flush.
		time.Sleep(200 * time.Millisecond)
		enqueueN(e, 2, "queued behind the flush")
	})
	requireGivenUp(t, emitter, log, took, 3)
	select {
	case err := <-flushed:
		require.Error(t, err, "entries that were given up are not reported as delivered")
	case <-time.After(5 * time.Second):
		t.Fatal("the flush did not end")
	}
}

// The controller takes a part of what is queued and then breaks the stream. The entries it
// took, the one whose send failed and those still queued are each lost once.
func TestEventEmitter_Close_TheStreamBreaksWhileItDrains_CountsEachEntryOnce(t *testing.T) {
	env := newEmitterTestEnv(t)
	env.srv.hold = make(chan struct{})
	env.srv.refuseAfter = 30
	env.srv.refuse.Store(true)
	// More than the stream takes unread, so each send waits for the controller to read.
	message := strings.Repeat("x", 128*1024)
	emitter, log, took := closeStarted(t, context.Background(), env.client, func(e *client.EventEmitter) {
		waitStreamOpen(t, env.srv)
		enqueueN(e, 60, message)
		// The controller starts to read when the close is under way. The send goroutine
		// chooses between the close and an entry after each send, so it drains long
		// before the 30th.
		time.AfterFunc(200*time.Millisecond, func() { close(env.srv.hold) })
	})
	requireGivenUp(t, emitter, log, took, 60)
	assert.Len(t, env.srv.Collected(), 30)
}

func TestEventEmitter_Close_WhileTheStreamIsBeingOpened(t *testing.T) {
	// It waits beside the other parallel tests of the package.
	t.Parallel()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() }) // It accepts no connection, so no handshake ends.
	_, creds := emitterMTLSCreds(t)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(creds))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	emitter, log, took := closeStarted(t, endedContext(), transportpb.NewStewardTransportClient(conn), func(e *client.EventEmitter) {
		enqueueN(e, 1, "never sent")
		time.Sleep(200 * time.Millisecond) // the open is under way
	})
	requireGivenUp(t, emitter, log, took, 1)
}

// The caller's time can be over before Close starts. A controller that answers still gets
// what is queued.
func TestEventEmitter_Close_ContextAlreadyEnded_DeliversToAControllerThatAnswers(t *testing.T) {
	env := newEmitterTestEnv(t)
	env.srv.answerAfter = 300 * time.Millisecond
	emitter, log, _ := closeStarted(t, endedContext(), env.client, func(e *client.EventEmitter) {
		waitStreamOpen(t, env.srv)
		enqueueN(e, 100, "delivered")
	})
	assert.Len(t, env.srv.Collected(), 100)
	assert.Zero(t, emitter.Lost())
	_, warned := log.FindWarn(closedUnacknowledged)
	assert.False(t, warned)
}
