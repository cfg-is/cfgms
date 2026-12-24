// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// udpRelay forwards datagrams between the steward and the harness controller.
// Each client socket is one flow. It drops every datagram of the first flow that
// starts while stall reports true.
type udpRelay struct {
	front  *net.UDPConn
	server *net.UDPAddr

	mu      sync.Mutex
	stall   func() bool
	flows   map[string]*net.UDPConn // nil value: a stalled flow
	stalled bool
	closed  bool
	wg      sync.WaitGroup
}

func newUDPRelay(t *testing.T, serverAddr string) *udpRelay {
	t.Helper()
	server, err := net.ResolveUDPAddr("udp", serverAddr)
	require.NoError(t, err)
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	r := &udpRelay{front: front, server: server, flows: make(map[string]*net.UDPConn)}
	r.wg.Add(1)
	go r.serve()
	t.Cleanup(func() {
		_ = front.Close()
		r.mu.Lock()
		r.closed = true
		for _, c := range r.flows {
			if c != nil {
				_ = c.Close()
			}
		}
		r.mu.Unlock()
		r.wg.Wait()
	})
	return r
}

func (r *udpRelay) addr() string { return r.front.LocalAddr().String() }

// stallOnce arms the relay to drop the first new flow for which fn reports true.
func (r *udpRelay) stallOnce(fn func() bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stall = fn
}

func (r *udpRelay) hasStalled() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stalled
}

func (r *udpRelay) serve() {
	defer r.wg.Done()
	buf := make([]byte, 64*1024)
	for {
		n, client, err := r.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if back := r.flow(client); back != nil {
			_, _ = back.Write(buf[:n])
		}
	}
}

func (r *udpRelay) flow(client *net.UDPAddr) *net.UDPConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	if back, known := r.flows[client.String()]; known || r.closed {
		return back
	}
	if r.stall != nil && !r.stalled && r.stall() {
		r.stalled = true
		r.flows[client.String()] = nil
		return nil
	}
	back, err := net.DialUDP("udp", nil, r.server)
	if err != nil {
		return nil
	}
	r.flows[client.String()] = back
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buf := make([]byte, 64*1024)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			_, _ = r.front.WriteToUDP(buf[:n], client)
		}
	}()
	return back
}

// The first handshake of the renewed data connection gets no answer: the steward
// gives that connection up, dials again and applies the configuration, within the
// wait of the other re-admission tests.
func TestIdentityLifecycle_ReadmissionFetchSurvivesALostHandshake(t *testing.T) {
	h, certs := newSigningServer(t, "queue")
	id := h.storedIdentity(t)
	relay := newUDPRelay(t, id.TransportAddress)
	id.TransportAddress = relay.addr()
	require.NoError(t, saveIdentity(h.dir, id))
	h.connectStored(t)
	require.Eventually(t, func() bool { return len(h.endpoint.fetchSerials()) == 1 },
		20*time.Second, 20*time.Millisecond, "the on-connect fetch has happened")

	version := h.endpoint.serveConfig(t, certs.current.signer)
	h.controller.setSigningCert(certs.current.pem())
	original := h.revokeAndQueue(t)
	// The control connection is dialled first, so the first flow that starts
	// while it is up on the new certificate is the data connection.
	relay.stallOnce(func() bool {
		s := h.presentedSerials()
		return s[len(s)-1] != original && h.tc.ControlStreamConnected()
	})

	renewed := h.approveAndReconnect(t, original)

	require.Eventually(t, func() bool { return len(h.endpoint.appliedVersions()) > 0 },
		20*time.Second, 50*time.Millisecond, "the configuration is fetched on a new connection and applied")
	assert.True(t, relay.hasStalled(), "a handshake was lost")
	assert.Equal(t, []string{version}, h.endpoint.appliedVersions())
	assert.Equal(t, []string{renewed}, h.endpoint.fetchSerials()[1:], "fetched on the new client certificate")
}

// The first handshake of the data connection gets no answer when the steward
// starts: the on-connect fetch is repeated on a new connection.
func TestStewardStart_OnConnectFetchSurvivesALostHandshake(t *testing.T) {
	h, certs := newSigningServer(t, "queue")
	id := h.storedIdentity(t)
	relay := newUDPRelay(t, id.TransportAddress)
	id.TransportAddress = relay.addr()
	require.NoError(t, saveIdentity(h.dir, id))
	version := h.endpoint.serveConfig(t, certs.old1.signer)
	flows := 0
	relay.stallOnce(func() bool {
		flows++
		return flows == 2 // the control connection is dialled first
	})

	h.connectStored(t)

	require.Eventually(t, func() bool { return len(h.endpoint.appliedVersions()) > 0 },
		20*time.Second, 50*time.Millisecond, "the configuration is fetched on a new connection and applied")
	assert.True(t, relay.hasStalled(), "a handshake was lost")
	assert.Equal(t, []string{version}, h.endpoint.appliedVersions())
	assert.Len(t, h.presentedSerials(), 2, "the control connection was dialled once, so the lost one was the data connection")
}
