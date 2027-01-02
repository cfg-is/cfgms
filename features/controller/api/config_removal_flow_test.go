// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api_test

// Flow tests of a steward whose configuration the controller removes: a launcher
// rollout halted on a steward whose only configuration was the declaration, the same
// halt while the steward is disconnected, and the deletion of a steward's last
// configuration document. Each runs a whole controller and a steward connected over
// the gRPC-over-QUIC transport with mTLS (startFlowController, connectFlowSteward in
// launcher_rollout_flow_test.go). The steward drives its convergence tick through
// TriggerConvergence, the call its scheduled loop makes, instead of waiting for it.
//
// A config sync of a known steward fails with something other than "no
// configuration" when the controller cannot read it (an unknown steward, a store
// fault); the steward then keeps its configuration in force. That is covered where
// each side decides it: features/controller/transport/config_handler_test.go
// (TestHandleGRPC_UnknownStewardIsNotNotFound, TestHandleGRPC_CascadeFaultIsInternal,
// TestConfigStatusCode_MapsEveryServiceStatus) and
// features/steward/client/sync_on_connect_test.go
// (TestSyncConfigNow_RetrievalFaultKeepsConfiguration).

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	// flowUnplaceableLauncher is declared while it is approved only for another
	// platform than the steward's, so the steward cannot download it.
	flowUnplaceableLauncher = "v1.7.0"

	flowConfigRemoved = "Configuration removed by the controller; the last applied configuration is no longer enforced"
	// flowConvergenceRefetch is logged by a convergence tick that finds no
	// configuration in force and asks the controller for one; the
	// controller still answering "no configuration" logs flowNoConfiguration.
	flowConvergenceRefetch = "No configuration in force; asking the controller for one"
	flowNoConfiguration    = "No configuration assigned to this steward yet"
	flowReconnectDeadline  = 90 * time.Second
)

// otherPlatform is a platform the steward does not run on.
func otherPlatform() string {
	if runtime.GOOS == "linux" {
		return "windows"
	}
	return "linux"
}

// declareUnplaceable declares flowUnplaceableLauncher for the steward, approved only
// for another platform, and waits until the steward's placement failed and the
// controller shows it failed.
func declareUnplaceable(t *testing.T, ctrl *flowController, driver *controllerapi.LauncherRolloutDriver, s *flowSteward) {
	t.Helper()
	content := []byte("cfgms launcher " + flowUnplaceableLauncher + " for another platform")
	rec := driver.PublishLauncher(flowUnplaceableLauncher, otherPlatform(), "amd64", content)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = driver.ApproveLauncher(flowUnplaceableLauncher, otherPlatform(), "amd64", content)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = driver.StartLauncherRollout(s.id, flowUnplaceableLauncher)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	s.waitPlacement(t, "the failed placement of the unplaceable launcher", func() bool {
		entry, ok := s.log.FindWarn(flowPlacementFailed)
		return ok && entry["desired_launcher_version"] == flowUnplaceableLauncher
	})
	s.waitReportedPlacement(t, ctrl, flowUnplaceableLauncher, "failed")
	s.waitAllAcknowledged(t, driver)
	s.assertNothingPlaced(t)
}

// waitReportedPlacement sends heartbeats until the controller shows the steward's
// launcher declaration as declared and its placement state as state.
func (s *flowSteward) waitReportedPlacement(t *testing.T, ctrl *flowController, declared, state string) {
	t.Helper()
	var seenDeclared, seenState string
	s.waitFor(t, "the controller showing placement "+state, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := s.client.SendHeartbeat(ctx, "healthy", nil); err != nil {
			return false
		}
		info, ok := ctrl.ctrl.GetControllerService().GetStewardInfo(s.id)
		if !ok {
			return false
		}
		seenDeclared, seenState = info.LauncherDeclaredVersion, info.LauncherPlacementState
		return seenDeclared == declared && seenState == state
	})
	assert.Equal(t, state, seenState)
}

// assertHaltHolds proves the halted declaration is not converged: the controller
// shows no placement, and once the version is approved for the steward's own
// platform a convergence tick finds no configuration and places nothing.
func assertHaltHolds(t *testing.T, ctrl *flowController, driver *controllerapi.LauncherRolloutDriver, s *flowSteward) {
	t.Helper()
	s.waitReportedPlacement(t, ctrl, "", "none")

	content := []byte("cfgms launcher " + flowUnplaceableLauncher)
	rec := driver.PublishLauncher(flowUnplaceableLauncher, runtime.GOOS, runtime.GOARCH, content)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = driver.ApproveLauncher(flowUnplaceableLauncher, runtime.GOOS, runtime.GOARCH, content)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// TriggerConvergence is the steward's convergence tick; the steward under test
	// runs no scheduled loop, so these are the only ticks.
	require.NoError(t, s.client.TriggerConvergence(context.Background()))
	assertTickFoundNoConfiguration(t, s)
	_, applied := s.log.FindInfo("Running convergence against last-received cfg")
	assert.False(t, applied, "no convergence tick applies the removed configuration")
	s.assertNothingPlaced(t)
}

func TestLauncherRolloutFlow_HaltOfOnlyDeclarationStopsPlacement(t *testing.T) {
	ctrl := startFlowController(t)
	ctrl.createTenant(t, controllerapi.LauncherFlowTenant)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	steward := connectFlowSteward(t, ctrl.base, ctrl.registerFlowSteward(t, controllerapi.LauncherFlowTenant), driver.PublisherTrustStore())

	// The declaration is the steward's only configuration.
	declareUnplaceable(t, ctrl, driver, steward)

	declared := deliveryIDs(driver, steward.id)
	rec := driver.HaltLauncherRollout(steward.id)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	removedBy := steward.waitConfigRemoved(t, driver, 30*time.Second)
	assert.NotContains(t, declared, removedBy, "the halt's own config sync removed the configuration")

	assertHaltHolds(t, ctrl, driver, steward)
}

func TestLauncherRolloutFlow_HaltWhileDisconnectedAppliesOnReconnect(t *testing.T) {
	ctrl := startFlowController(t)
	ctrl.createTenant(t, controllerapi.LauncherFlowTenant)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	reg := ctrl.registerFlowSteward(t, controllerapi.LauncherFlowTenant)
	relay := startFlowRelay(t, reg.TransportAddress)
	steward := connectFlowStewardVia(t, ctrl.base, relay.addr(), reg, driver.PublisherTrustStore())

	declareUnplaceable(t, ctrl, driver, steward)

	// The steward loses its connection and cannot open a new one.
	relay.refuseNewConnections(true)
	require.True(t, driver.DropStewardConnection(steward.id), "the steward was connected")
	steward.waitFor(t, "the controller seeing the steward disconnected", func() bool {
		return !driver.StewardConnected(steward.id)
	})

	rec := driver.HaltLauncherRollout(steward.id)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	halt := pendingDelivery(t, driver, steward.id)
	_, dropped := steward.log.FindWarn(flowConfigRemoved)
	require.False(t, dropped, "a disconnected steward has not heard of the halt")

	// The steward reconnects; the controller delivers the pending config sync.
	relay.refuseNewConnections(false)
	removedBy := steward.waitConfigRemoved(t, driver, flowReconnectDeadline)
	assert.Equal(t, halt.ID, removedBy, "the halt's own config sync, delivered on reconnect, removed the configuration")
	steward.waitFor(t, "the steward connected again", func() bool { return driver.StewardConnected(steward.id) })

	assertHaltHolds(t, ctrl, driver, steward)
}

// pendingDelivery returns stewardID's one config sync delivery that is still
// pending.
func pendingDelivery(t *testing.T, driver *controllerapi.LauncherRolloutDriver, stewardID string) *business.CommandRecord {
	t.Helper()
	var pending []*business.CommandRecord
	for _, d := range driver.ConfigUpdateDeliveries(stewardID) {
		if d.DeliveryStatus == business.DeliveryStatusPending {
			pending = append(pending, d)
		}
	}
	require.Len(t, pending, 1, "one config sync waits for the steward")
	return pending[0]
}

// deliveryIDs are the IDs of stewardID's config sync deliveries.
func deliveryIDs(driver *controllerapi.LauncherRolloutDriver, stewardID string) []string {
	var ids []string
	for _, d := range driver.ConfigUpdateDeliveries(stewardID) {
		ids = append(ids, d.ID)
	}
	return ids
}

// waitConfigRemoved waits, for at most limit, until the steward drops its
// configuration, and returns the config sync delivery that made it, which the
// steward acknowledged.
func (s *flowSteward) waitConfigRemoved(t *testing.T, driver *controllerapi.LauncherRolloutDriver, limit time.Duration) string {
	t.Helper()
	var removed map[string]interface{}
	s.waitForWithin(t, limit, "the steward dropping the removed configuration", func() bool {
		var ok bool
		removed, ok = s.log.FindWarn(flowConfigRemoved)
		return ok
	})
	commandID, _ := removed["command_id"].(string)
	id := service.DeliveryRowID(commandID)
	require.Contains(t, deliveryIDs(driver, s.id), id, "a config sync the controller recorded removed the configuration")
	s.waitAcknowledged(t, driver, id)
	return id
}

func TestConfigRemovalFlow_DeletedConfigurationIsNoLongerEnforced(t *testing.T) {
	// This controller makes its own RSA-4096 signing key. With the smaller key of the
	// other flows the delete below can overtake the config sync of the PUT. Use
	// startFlowController when this test waits for that sync (Issue #7774).
	ctrl := startFlowControllerSigned(t, logging.NewNoopLogger(), flowAnyHTTPPort, func(*testing.T, string) string { return "" })
	ctrl.createTenant(t, controllerapi.LauncherFlowTenant)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	steward := connectFlowSteward(t, ctrl.base, ctrl.registerFlowSteward(t, controllerapi.LauncherFlowTenant), driver.PublisherTrustStore())

	dir := t.TempDir()
	path := filepath.ToSlash(filepath.Join(dir, "managed.txt"))
	rec := driver.PutStewardConfig(steward.id, managedFileConfig(steward.id, filepath.ToSlash(dir), path))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	steward.waitFor(t, "the steward applying its configuration", func() bool {
		b, err := os.ReadFile(path) //nolint:gosec // test: path is under t.TempDir()
		return err == nil && string(b) == "managed"
	})
	// While the configuration is in force a convergence tick restores drift.
	require.NoError(t, os.WriteFile(path, []byte("drifted"), 0o600))
	require.NoError(t, steward.client.TriggerConvergence(context.Background()))
	assertFileContent(t, path, "managed", "a convergence tick restores the managed file")

	stored := deliveryIDs(driver, steward.id)
	rec = driver.DeleteStewardConfig(steward.id)
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	removedBy := steward.waitConfigRemoved(t, driver, 30*time.Second)
	assert.NotContains(t, stored, removedBy, "the delete's own config sync removed the configuration")

	// Nothing on the host is reverted, and the deleted configuration is no longer
	// enforced: a convergence tick leaves the drift.
	assertFileContent(t, path, "managed", "the delete reverts nothing on the host")
	require.NoError(t, os.WriteFile(path, []byte("drifted"), 0o600))
	require.NoError(t, steward.client.TriggerConvergence(context.Background()))
	assertFileContent(t, path, "drifted", "a convergence tick no longer enforces the deleted configuration")
	assertTickFoundNoConfiguration(t, steward)
}

// assertTickFoundNoConfiguration proves the steward's convergence tick found
// no configuration in force, pulled it again and the controller still answered
// "no configuration".
func assertTickFoundNoConfiguration(t *testing.T, s *flowSteward) {
	t.Helper()
	_, refetched := s.log.FindInfo(flowConvergenceRefetch)
	assert.True(t, refetched, "the convergence tick finds no configuration in force and pulls it again")
	_, none := s.log.FindInfo(flowNoConfiguration)
	assert.True(t, none, "the controller still answers no configuration")
}

// managedFileConfig is a steward configuration that manages one file at path.
func managedFileConfig(stewardID, dir, path string) string {
	return `
steward:
  id: ` + stewardID + `
  mode: controller
modules:
  file: file
resources:
  - name: managed-file
    module: file
    config:
      path: "` + path + `"
      content: managed
      allowed_base_path: "` + dir + `"
`
}

func assertFileContent(t *testing.T, path, want, msg string) {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test: path is under t.TempDir()
	require.NoError(t, err)
	assert.Equal(t, want, string(b), msg)
}

// flowRelay forwards UDP datagrams between a steward and the controller's transport,
// one upstream socket per steward socket, so a test can keep a steward that lost its
// connection from opening a new one. Datagrams of a connection already relayed pass;
// while new connections are refused, a datagram from a new steward socket is dropped.
type flowRelay struct {
	pc       net.PacketConn
	upstream *net.UDPAddr
	refuse   atomic.Bool
	silent   atomic.Bool

	mu       sync.Mutex
	sessions map[string]*net.UDPConn
}

// startFlowRelay starts a relay on a loopback port to the transport at upstream.
func startFlowRelay(t *testing.T, upstream string) *flowRelay {
	t.Helper()
	up, err := net.ResolveUDPAddr("udp", upstream)
	require.NoError(t, err)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	r := &flowRelay{pc: pc, upstream: up, sessions: make(map[string]*net.UDPConn)}
	go r.serve()
	t.Cleanup(r.close)
	return r
}

func (r *flowRelay) addr() string { return r.pc.LocalAddr().String() }

// refuseNewConnections drops the datagrams of steward sockets not relayed yet
// while on is set.
func (r *flowRelay) refuseNewConnections(on bool) { r.refuse.Store(on) }

// dropAll drops every datagram in both directions while on is set: the connection is
// dead and neither end has noticed yet.
func (r *flowRelay) dropAll(on bool) { r.silent.Store(on) }

func (r *flowRelay) serve() {
	buf := make([]byte, 64*1024)
	for {
		n, from, err := r.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if r.silent.Load() {
			continue
		}
		if up := r.session(from); up != nil {
			_, _ = up.Write(buf[:n])
		}
	}
}

// session returns the upstream socket of steward socket from, opening one unless
// new connections are refused.
func (r *flowRelay) session(from net.Addr) *net.UDPConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	if up, ok := r.sessions[from.String()]; ok {
		return up
	}
	if r.refuse.Load() || r.sessions == nil {
		return nil
	}
	up, err := net.DialUDP("udp", nil, r.upstream)
	if err != nil {
		return nil
	}
	r.sessions[from.String()] = up
	go r.back(up, from)
	return up
}

// back relays the controller's datagrams on up to the steward socket to.
func (r *flowRelay) back(up *net.UDPConn, to net.Addr) {
	buf := make([]byte, 64*1024)
	for {
		n, err := up.Read(buf)
		if err != nil {
			return
		}
		if r.silent.Load() {
			continue
		}
		_, _ = r.pc.WriteTo(buf[:n], to)
	}
}

func (r *flowRelay) close() {
	_ = r.pc.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, up := range r.sessions {
		_ = up.Close()
	}
	r.sessions = nil
}
