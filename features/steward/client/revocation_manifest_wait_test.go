// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/steward/commands"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// A command an operator signed can reach a new connection before the client has fetched
// its first revocation manifest. These tests send such commands over the real control
// stream while the manifest server holds the first fetch.

// heldManifests is a manifestServer whose answers wait until release is called.
type heldManifests struct {
	*manifestServer
	held    chan struct{}
	release func()
	fail    atomic.Bool
	arrived atomic.Int64
	open    atomic.Int64 // HTTPS connections open now
}

func newHeldManifests(t *testing.T, signer *cert.Certificate, operators ...*cert.Certificate) *heldManifests {
	t.Helper()
	m := &heldManifests{manifestServer: newManifestServer(t, signer, operators...), held: make(chan struct{})}
	m.release = sync.OnceFunc(func() { close(m.held) })
	manifests := m.srv.Config.Handler
	m.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.arrived.Add(1)
		select {
		case <-m.held:
		case <-r.Context().Done():
			return
		}
		if m.fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		manifests.ServeHTTP(w, r)
	}))
	m.srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			m.open.Add(1)
		case http.StateClosed, http.StateHijacked:
			m.open.Add(-1)
		}
	}
	m.srv.StartTLS()
	t.Cleanup(m.srv.Close)
	t.Cleanup(m.release)
	return m
}

// signedCommandHarness is a client that has just connected, with its first manifest
// fetch held.
type signedCommandHarness struct {
	ctl              *reportOnlyController
	signer, operator *cert.Certificate
	manifests        *heldManifests
	client           *TransportClient
}

func newSignedCommandHarness(t *testing.T, mutate ...func(*TransportConfig)) *signedCommandHarness {
	t.Helper()
	h := &signedCommandHarness{ctl: newReportOnlyController(t)}
	var err error
	h.signer, err = h.ctl.mgr.GenerateSigningCertificate(&cert.SigningCertConfig{CommonName: "wait-signer", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	h.operator = newOperatorCert(t, h.ctl.mgr)
	h.manifests = newHeldManifests(t, h.signer, h.operator)
	h.client = newRestartClient(t, h.ctl, string(h.signer.CertificatePEM), func(cfg *TransportConfig) {
		cfg.ControllerHTTPSBaseURL = h.manifests.srv.URL
		cfg.ModuleTrustMode = stewardtypes.ModuleTrustModeStrict
		for _, m := range mutate {
			m(cfg)
		}
	})
	h.client.upgradeHTTPClient = h.manifests.srv.Client()
	require.NoError(t, h.client.Connect(t.Context()))
	h.ctl.waitConnected(t, reportOnlyStewardID)
	require.Eventually(t, func() bool { return h.manifests.arrived.Load() == 1 }, 10*time.Second, 5*time.Millisecond)
	return h
}

func (h *signedCommandHarness) sendScript(t *testing.T, id string, term uint64) {
	t.Helper()
	h.send(t, buildCommand(t, kindScript, id, h.operator, h.signer, nil, term))
}

func (h *signedCommandHarness) sendSync(t *testing.T, id string, term uint64) {
	t.Helper()
	cmd := syncCommand(id, term)
	cmd.StewardID = reportOnlyStewardID
	h.send(t, signedBy(t, h.signer, cmd))
}

func (h *signedCommandHarness) send(t *testing.T, sc *cpTypes.SignedCommand) {
	t.Helper()
	require.NoError(t, h.ctl.cp.SendCommand(controlplaneInterfaces.WithOperatorOrigin(context.Background(), "operator-1"), sc))
}

func (h *signedCommandHarness) requireWaiting(t *testing.T, n int32) {
	t.Helper()
	require.Eventually(t, func() bool { return h.client.manifestWaiters.Load() == n }, 5*time.Second, 5*time.Millisecond)
}

// receiveNow runs sc through the receive path of the client and requires that it did
// not wait there.
func (h *signedCommandHarness) receiveNow(t *testing.T, sc *cpTypes.SignedCommand) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	err := h.client.receiveCommand(ctx, sc, h.client.commandHandler.HandleCommand)
	require.NoError(t, ctx.Err(), "the command waited")
	return err
}

// receiveInBackground runs a script command through the receive path of the client.
func (h *signedCommandHarness) receiveInBackground(t *testing.T, id string) <-chan error {
	t.Helper()
	sc, received := buildCommand(t, kindScript, id, h.operator, h.signer, nil, 0), make(chan error, 1)
	go func() {
		received <- h.client.receiveCommand(context.Background(), sc, h.client.commandHandler.HandleCommand)
	}()
	return received
}

// ran reports whether the scripts complete within window.
func (h *signedCommandHarness) ran(window time.Duration, ids ...string) bool {
	return h.sawEvents(cpTypes.EventScriptCompleted, window, ids...)
}

// received reports whether the client passes the command on to its handler within window.
func (h *signedCommandHarness) received(id string, window time.Duration) bool {
	return h.sawEvents(cpTypes.EventCommandReceived, window, id)
}

func (h *signedCommandHarness) sawEvents(typ cpTypes.EventType, window time.Duration, ids ...string) bool {
	missing := map[string]bool{}
	for _, id := range ids {
		missing[id] = true
	}
	deadline := time.After(window)
	for len(missing) > 0 {
		select {
		case e := <-h.ctl.events:
			if e.Type == typ {
				delete(missing, e.CommandID)
			}
		case <-deadline:
			return false
		}
	}
	return true
}

func TestSignedCommand_BeforeTheFirstManifest_RunsOnceItIsFetched(t *testing.T) {
	h := newSignedCommandHarness(t)
	h.sendScript(t, "early-1", 9)
	h.sendScript(t, "early-2", 9)
	h.requireWaiting(t, 2)
	require.False(t, h.ran(300*time.Millisecond, "early-1"), "no fresh manifest is held yet")

	// The waiting commands neither delay another command nor raise the term it needs.
	h.sendSync(t, "sync", 5)
	require.True(t, h.received("sync", 5*time.Second))

	h.manifests.release()
	assert.True(t, h.ran(20*time.Second, "early-1", "early-2"))
	assert.Equal(t, int64(1), h.manifests.arrived.Load(), "both commands waited for the fetch that was running")
	// The client saves the term after the script was started, which can be after its last event.
	require.Eventually(t, func() bool {
		saved, term, err := stewardconfig.NewFenceRatchet(h.client.certStoreDir).Load()
		return err == nil && saved && term == 9
	}, 30*time.Second, 5*time.Millisecond, "the term of the commands is saved")
}

// The control plane holds the commands that arrive before the client subscribes and then
// hands them over one after another.
func TestSignedCommand_HeldBeforeTheSubscription_DoesNotDelayTheOnesBehindIt(t *testing.T) {
	h := newSignedCommandHarness(t)
	cp := h.client.controlPlane
	require.NoError(t, cp.SubscribeCommands(t.Context(), reportOnlyStewardID, nil))
	received := func() int64 {
		stats, err := cp.GetStats(t.Context())
		require.NoError(t, err)
		return stats.CommandsReceived
	}
	before := received()
	h.sendScript(t, "held", 0)
	h.sendSync(t, "sync", 0)
	require.Eventually(t, func() bool { return received() == before+2 }, 10*time.Second, 5*time.Millisecond)

	require.NoError(t, h.client.subscribeCommands(t.Context(), cp, reportOnlyStewardID))
	require.True(t, h.received("sync", 5*time.Second))
	h.requireWaiting(t, 1)
	h.manifests.release()
	assert.True(t, h.ran(20*time.Second, "held"))
}

func TestSignedCommand_PanicBesideTheQueue_IsRecoveredAndReported(t *testing.T) {
	log := logging.NewCapturingLogger()
	h := newSignedCommandHarness(t, func(cfg *TransportConfig) {
		cfg.Logger = panicInfoLogger{CapturingLogger: log, on: "Command waits for the revocation manifest"}
	})
	h.sendScript(t, "panics", 0)

	require.Eventually(t, func() bool { return len(h.client.HealthReasons()) == 1 }, 10*time.Second, 5*time.Millisecond)
	reason := h.client.HealthReasons()[0]
	assert.Equal(t, componentCommandHandle, reason.Component)
	assertFixedPanicReason(t, &reason, componentCommandHandle, panicSecret)
	var refused logging.LogEntry
	require.Eventually(t, func() bool {
		var logged bool
		refused, logged = log.FindError("command handler error")
		return logged
	}, 5*time.Second, 5*time.Millisecond)
	assert.Equal(t, "panics", refused["command_id"])
	h.requireWaiting(t, 0)

	// The client goes on: the next command runs and clears the reason.
	h.sendSync(t, "sync", 0)
	require.True(t, h.received("sync", 5*time.Second))
	require.Eventually(t, func() bool { return len(h.client.HealthReasons()) == 0 }, 10*time.Second, 5*time.Millisecond)
}

func TestSignedCommand_NotOfTheControllerForThisSteward_DoesNotWaitForTheManifest(t *testing.T) {
	h := newSignedCommandHarness(t)
	require.ErrorIs(t, h.receiveNow(t, buildCommand(t, kindScript, "bad-signer", h.operator, h.operator, nil, 0)), commands.ErrUnauthenticatedCommand)

	old := buildCommand(t, kindScript, "old", h.operator, h.signer, nil, 0)
	old.Command.Timestamp = time.Now().Add(-time.Hour)
	require.ErrorIs(t, h.receiveNow(t, signedBy(t, h.signer, &old.Command)), commands.ErrCommandStale)

	foreign := buildCommand(t, kindScript, "foreign", h.operator, h.signer, nil, 0)
	foreign.Command.StewardID = "another-steward"
	require.ErrorIs(t, h.receiveNow(t, signedBy(t, h.signer, &foreign.Command)), commands.ErrWrongSteward)
}

func TestSignedCommand_TheNumberThatWaitsIsBounded(t *testing.T) {
	h := newSignedCommandHarness(t)
	h.client.manifestWaiters.Store(maxManifestWaiters)
	oneMore := buildCommand(t, kindScript, "one-more", h.operator, h.signer, nil, 0)
	require.ErrorIs(t, h.receiveNow(t, oneMore), commands.ErrUnauthenticatedCommand, "it is checked without a manifest")
	assert.Equal(t, int32(maxManifestWaiters), h.client.manifestWaiters.Load())
}

func TestSignedCommand_BeforeTheFirstManifest_IsRefusedWithoutAnAcceptableOne(t *testing.T) {
	for name, tc := range map[string]struct {
		spoil   func(*signedCommandHarness)
		refusal string
	}{
		"failed fetch": {func(h *signedCommandHarness) { h.manifests.fail.Store(true) }, "no revocation manifest has been verified"},
		"stale manifest": {func(h *signedCommandHarness) {
			h.manifests.issuedAt = func() time.Time { return time.Now().Add(-time.Hour) }
		}, "older than"},
		"revoked signer": {func(h *signedCommandHarness) { h.manifests.revoke(h.operator.SerialNumber) }, "has been revoked"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newSignedCommandHarness(t)
			tc.spoil(h)
			received := h.receiveInBackground(t, "refused")
			h.requireWaiting(t, 1)
			h.manifests.release()
			require.ErrorContains(t, result(t, received), tc.refusal)
			assert.False(t, h.ran(300*time.Millisecond, "refused"))
		})
	}
}

func TestSignedCommand_AfterAFailedFirstFetch_DoesNotWaitForThePeriodicOne(t *testing.T) {
	h := newSignedCommandHarness(t)
	h.manifests.fail.Store(true)
	h.manifests.release()
	h.sendScript(t, "refused", 0)
	require.False(t, h.ran(500*time.Millisecond, "refused"))

	h.manifests.fail.Store(false)
	require.Eventually(t, func() bool {
		id := "retry-" + lockedNonce()
		h.sendScript(t, id, 0)
		return h.ran(2*time.Second, id)
	}, 30*time.Second, 10*time.Millisecond)
}

func TestSignedCommand_WaitingForTheManifest_DoesNotRunAfterTheClientStopped(t *testing.T) {
	for name, stop := range map[string]func(*testing.T, *TransportClient){
		"locked": func(_ *testing.T, c *TransportClient) {
			c.EnterReportOnly(cpTypes.ReasonCodeTamperLocked, tamperLockedMessage)
		},
		"disconnected": disconnectWithin,
	} {
		t.Run(name, func(t *testing.T) {
			h := newSignedCommandHarness(t)
			received := h.receiveInBackground(t, "waiting")
			h.requireWaiting(t, 1)
			stop(t, h.client)
			h.manifests.release()
			require.ErrorContains(t, result(t, received), "the client stopped while the command waited")
			assert.False(t, h.ran(300*time.Millisecond, "waiting"))
		})
	}
}

func TestDisconnect_EndsTheManifestRefresh(t *testing.T) {
	t.Run("full client", func(t *testing.T) {
		h := newSignedCommandHarness(t)
		h.manifests.release()
		require.Eventually(t, h.client.manifestRefresher.Fresh, 10*time.Second, 5*time.Millisecond)
		require.Positive(t, h.manifests.open.Load())

		disconnectWithin(t, h.client)
		require.Eventually(t, func() bool { return h.manifests.open.Load() == 0 }, 10*time.Second, 10*time.Millisecond)
	})
	t.Run("locked client", func(t *testing.T) {
		ctl := startLockedCtl(t, nil, "127.0.0.1:0")
		manifests := newHeldManifests(t, ctl.signing, ctl.operator)
		c := newLockedClient(t, ctl, lockedClientOpts{manifest: manifests.manifestServer})
		require.Eventually(t, func() bool { return manifests.arrived.Load() == 1 }, 10*time.Second, 5*time.Millisecond)

		disconnectWithin(t, c)
		require.Eventually(t, func() bool { return manifests.open.Load() == 0 }, 10*time.Second, 10*time.Millisecond)
	})
}
