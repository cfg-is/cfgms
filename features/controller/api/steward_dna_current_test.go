// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api_test

// Flow tests of the DNA the controller stores for a connected steward. Each runs a
// whole controller and a real steward client (startFlowController,
// connectFlowStewardVia in launcher_rollout_flow_test.go) with a real dna.Collector
// whose platform sub-collectors replay a captured snapshot, so that the test decides
// what the device reports and when its background read ends.

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/steward/client"
	"github.com/cfgis/cfgms/features/steward/dna"
	stewardregistration "github.com/cfgis/cfgms/features/steward/registration"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/testing/dnasnapshot"
)

// dnaCurrentFeature is a Windows feature attribute of the device.
const dnaCurrentFeature = "windows_feature.Microsoft-Hyper-V"

// dnaDevice is what the replayed device reports.
type dnaDevice struct {
	snap *dnasnapshot.Snapshot
	// osVersion is the operating system version the light read reports.
	osVersion atomic.Value
	// release holds the background read of a collector until it is closed.
	release <-chan struct{}
}

func newDNADevice(t *testing.T) *dnaDevice {
	t.Helper()
	snap, err := dnasnapshot.Load("../../steward/dna/testdata/dna_snapshot.json")
	require.NoError(t, err, "load DNA snapshot fixture")
	snap.Software[dnaCurrentFeature] = "enabled"
	released := make(chan struct{})
	close(released)
	d := &dnaDevice{snap: snap, release: released}
	d.osVersion.Store(snap.Software["os_version"])
	return d
}

// dnaDeviceSoftware is the software collector of a dnaDevice.
type dnaDeviceSoftware struct {
	*dnasnapshot.SoftwareCollector
	device  *dnaDevice
	release <-chan struct{}
}

func (s dnaDeviceSoftware) CollectOSVersion(ctx context.Context, attributes map[string]string) error {
	err := s.SoftwareCollector.CollectOSVersion(ctx, attributes)
	attributes["os_version"], _ = s.device.osVersion.Load().(string)
	return err
}

// CollectPackages is part of the background read, which it holds until release.
func (s dnaDeviceSoftware) CollectPackages(ctx context.Context, attributes map[string]string) error {
	select {
	case <-s.release:
		return s.SoftwareCollector.CollectPackages(ctx, attributes)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// dnaDeviceCollector is the DNA collector of the steward under test: a real
// dna.Collector joined with the module state of the client's executor.
//
//duplication:justified cmd/steward/main.go -- dnaCollectorAdapter is in package main, which cannot be imported
type dnaDeviceCollector struct {
	*dna.Collector
	modules atomic.Pointer[client.TransportClient]
}

func (c *dnaDeviceCollector) CollectAttributes(ctx context.Context) (map[string]string, error) {
	attributes := c.RawAttributes(ctx)
	if modules := c.modules.Load(); modules != nil {
		maps.Copy(attributes, modules.CollectModuleDNAAttributes(ctx))
	}
	return attributes, nil
}

func (c *dnaDeviceCollector) CollectFragments(ctx context.Context) []*commonpb.Fragment {
	var fragments []*commonpb.Fragment
	if result, err := c.Collect(ctx); err == nil {
		fragments = result.Fragments
	}
	if modules := c.modules.Load(); modules != nil {
		fragments = append(fragments, modules.CollectModuleFragments(ctx)...)
	}
	return fragments
}

func (c *dnaDeviceCollector) CollectFragmentsTracked(ctx context.Context) ([]*commonpb.Fragment, error) {
	return c.CollectFragments(ctx), nil
}

// countingLog is a logger that counts the entries of one message.
type countingLog struct {
	*logging.CapturingLogger
	message string
	entries atomic.Int32
}

func (l *countingLog) Info(msg string, kv ...interface{}) {
	l.count(msg)
	l.CapturingLogger.Info(msg, kv...)
}

func (l *countingLog) Warn(msg string, kv ...interface{}) {
	l.count(msg)
	l.CapturingLogger.Warn(msg, kv...)
}

func (l *countingLog) count(msg string) {
	if msg == l.message {
		l.entries.Add(1)
	}
}

// connectDNASteward connects a steward client that reads device with a new collector.
func connectDNASteward(t *testing.T, ctrl *flowController, driver *controllerapi.LauncherRolloutDriver, reg *stewardregistration.RegistrationResponse, device *dnaDevice) (*flowSteward, *countingLog) {
	t.Helper()
	collector := &dnaDeviceCollector{Collector: dna.NewCollector(logging.NewNoopLogger(),
		dna.WithHardwareCollector(dnasnapshot.NewHardwareCollector(device.snap.Hardware)),
		dna.WithSoftwareCollector(dnaDeviceSoftware{
			SoftwareCollector: dnasnapshot.NewSoftwareCollector(device.snap.Software),
			device:            device,
			release:           device.release,
		}),
		dna.WithNetworkCollector(dnasnapshot.NewNetworkCollector(device.snap.Network)),
		dna.WithSecurityCollector(dnasnapshot.NewSecurityCollector(device.snap.Security)),
	)}
	t.Cleanup(collector.Stop)
	log := &countingLog{message: "Configuration sync completed"}
	steward := connectFlowStewardVia(t, ctrl.base, reg.TransportAddress, reg, driver.PublisherTrustStore(),
		func(cfg *client.TransportConfig) {
			log.CapturingLogger, _ = cfg.Logger.(*logging.CapturingLogger)
			cfg.Logger = log
			cfg.DNACollector = collector
		})
	collector.modules.Store(steward.client)
	return steward, log
}

// startDNAReads does what the steward does once it is connected: it publishes its
// facts and starts the convergence loop.
func startDNAReads(t *testing.T, s *flowSteward) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, s.client.PublishCurrentDNA(ctx))
	s.client.StartConvergenceLoop(ctx)
}

// storedDNA returns the attributes of the DNA the controller has stored for stewardID.
func storedDNA(t *testing.T, ctrl *flowController, stewardID string) map[string]string {
	t.Helper()
	stored, err := ctrl.ctrl.GetControllerService().GetStewardDNA(context.Background(),
		&controllerpb.StewardRequest{StewardId: stewardID})
	require.NoError(t, err)
	return service.FlattenDNAFragments(stored.GetFragments())
}

// waitStoredDNA waits until the stored DNA of the steward holds every value of want.
// The steward can hold a send back for 60 seconds, twice when the values come with
// two runs.
func waitStoredDNA(t *testing.T, ctrl *flowController, s *flowSteward, what string, want map[string]string) {
	t.Helper()
	s.waitForWithin(t, 150*time.Second, what, func() bool {
		stored := storedDNA(t, ctrl, s.id)
		for key, value := range want {
			if stored[key] != value {
				return false
			}
		}
		return true
	})
}

// monitoredFileConfig is managedFileConfig in monitor drift mode, so a changed file
// stays changed, with a convergence run every second.
func monitoredFileConfig(stewardID, dir, path string) string {
	return `
steward:
  id: ` + stewardID + `
  mode: controller
  drift_mode: monitor
  converge_interval: 1s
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

func TestStewardDNACurrent_ChangesReachTheStoreAfterTheNextRun(t *testing.T) {
	ctrl := startFlowController(t)
	ctrl.createTenant(t, controllerapi.LauncherFlowTenant)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	device := newDNADevice(t)
	reg := ctrl.registerFlowSteward(t, controllerapi.LauncherFlowTenant)

	// The configuration is stored before the steward connects, so it reaches the
	// steward by its own pull and by the recorded delivery only. A write to a
	// connected steward also sends a second sync_config that no record tracks and
	// that could publish the change on its own.
	dir := t.TempDir()
	path := filepath.ToSlash(filepath.Join(dir, "managed.txt"))
	require.NoError(t, os.WriteFile(path, []byte("managed"), 0o600))
	rec := driver.PutStewardConfig(reg.StewardID, monitoredFileConfig(reg.StewardID, filepath.ToSlash(dir), path))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	steward, log := connectDNASteward(t, ctrl, driver, reg, device)
	steward.waitAllAcknowledged(t, driver)
	startDNAReads(t, steward)
	// `os` comes with the background read, so no read of it is still to end.
	waitStoredDNA(t, ctrl, steward, "the first state being stored", map[string]string{
		"os":         device.snap.Software["os"],
		"os_version": device.snap.Software["os_version"],
		"content":    "managed",
	})
	deliveries := deliveryIDs(driver, steward.id)
	syncs := log.entries.Load()

	require.NoError(t, os.WriteFile(path, []byte("changed on the device"), 0o600))
	device.osVersion.Store("14 (changed on the device)")

	waitStoredDNA(t, ctrl, steward, "the changes being stored", map[string]string{
		"os_version": "14 (changed on the device)",
		"content":    "changed on the device",
	})
	assert.Equal(t, syncs, log.entries.Load(), "no config sync followed the change")
	assert.Equal(t, deliveries, deliveryIDs(driver, steward.id), "the controller pushed no configuration")
	assertFileContent(t, path, "changed on the device", "monitor mode leaves the change")
}

func TestStewardDNACurrent_NewConnectionKeepsAWindowsFeature(t *testing.T) {
	ctrlLog := &countingLog{CapturingLogger: logging.NewCapturingLogger(), message: "dna_integrity_rejected"}
	ctrl := startFlowControllerLogged(t, ctrlLog, flowAnyHTTPPort)
	ctrl.createTenant(t, controllerapi.LauncherFlowTenant)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	reg := ctrl.registerFlowSteward(t, controllerapi.LauncherFlowTenant)
	device := newDNADevice(t)

	first, _ := connectDNASteward(t, ctrl, driver, reg, device)
	startDNAReads(t, first)
	waitStoredDNA(t, ctrl, first, "the feature being stored", map[string]string{dnaCurrentFeature: "enabled"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, first.client.Disconnect(ctx))
	first.waitFor(t, "the controller seeing the steward disconnected", func() bool {
		return !driver.StewardConnected(first.id)
	})
	// The first connection can have had an early snapshot refused too.
	refusedBefore := ctrlLog.entries.Load()

	const changedMemory = "65536000"
	release := make(chan struct{})
	device.release = release
	device.snap.Hardware = maps.Clone(device.snap.Hardware)
	device.snap.Hardware["memory_total_kb"] = changedMemory
	second, _ := connectDNASteward(t, ctrl, driver, reg, device)
	startDNAReads(t, second)

	// The controller has processed the snapshot without the background facts when
	// it has refused it, or when the changed memory total is stored.
	second.waitFor(t, "the controller processing the incomplete snapshot", func() bool {
		return ctrlLog.entries.Load() > refusedBefore || storedDNA(t, ctrl, second.id)["memory_total_kb"] == changedMemory
	})
	held := storedDNA(t, ctrl, second.id)
	require.Equal(t, "enabled", held[dnaCurrentFeature], "the incomplete snapshot removes no feature")
	require.NotEqual(t, changedMemory, held["memory_total_kb"], "the incomplete snapshot is not stored")

	close(release)
	waitStoredDNA(t, ctrl, second, "the facts of the new connection being stored", map[string]string{
		"memory_total_kb": changedMemory,
		dnaCurrentFeature: "enabled",
	})
}

// largeFilesConfig is monitoredFileConfig for the files of paths.
func largeFilesConfig(stewardID, dir string, paths []string) string {
	var cfg strings.Builder
	cfg.WriteString(`
steward:
  id: ` + stewardID + `
  mode: controller
  drift_mode: monitor
  converge_interval: 5s
modules:
  file: file
resources:`)
	for i, path := range paths {
		fmt.Fprintf(&cfg, `
  - name: large-file-%02d
    module: file
    config:
      path: "%s"
      content: managed
      allowed_base_path: "%s"`, i, path, dir)
	}
	return cfg.String() + "\n"
}

// TestStewardDNACurrent_ManagedStateAboveOneMessageKeepsTheSteward manages files whose
// state is together larger than the 8 MiB that the controller takes in one message.
// The steward leaves a part of it out, and everything else follows the device.
func TestStewardDNACurrent_ManagedStateAboveOneMessageKeepsTheSteward(t *testing.T) {
	ctrlLog := &countingLog{CapturingLogger: logging.NewCapturingLogger(), message: "steward ControlChannel closed"}
	ctrl := startFlowControllerLogged(t, ctrlLog, flowAnyHTTPPort)
	ctrl.createTenant(t, controllerapi.LauncherFlowTenant)
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	device := newDNADevice(t)
	reg := ctrl.registerFlowSteward(t, controllerapi.LauncherFlowTenant)

	const files, fileBytes = 24, 400 * 1024
	dir := t.TempDir()
	paths := make([]string, files)
	for i := range paths {
		paths[i] = filepath.ToSlash(filepath.Join(dir, fmt.Sprintf("large-%02d.txt", i)))
		require.NoError(t, os.WriteFile(paths[i], bytes.Repeat([]byte{'a' + byte(i)}, fileBytes), 0o600))
	}
	rec := driver.PutStewardConfig(reg.StewardID, largeFilesConfig(reg.StewardID, filepath.ToSlash(dir), paths))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	steward, _ := connectDNASteward(t, ctrl, driver, reg, device)
	steward.waitAllAcknowledged(t, driver)
	startDNAReads(t, steward)
	waitStoredDNA(t, ctrl, steward, "the first state being stored", map[string]string{"os": device.snap.Software["os"]})

	device.osVersion.Store("14 (changed on the device)")
	waitStoredDNA(t, ctrl, steward, "the change being stored", map[string]string{"os_version": "14 (changed on the device)"})

	stored, err := ctrl.ctrl.GetControllerService().GetStewardDNA(context.Background(),
		&controllerpb.StewardRequest{StewardId: steward.id})
	require.NoError(t, err)
	managed := 0
	for _, f := range stored.GetFragments() {
		if strings.Contains(f.GetFragmentId(), "large-") {
			managed++
		}
	}
	assert.Positive(t, managed, "the files that fit are stored")
	assert.Less(t, managed, files, "the state of all files does not fit in one message")
	assert.Zero(t, ctrlLog.entries.Load(), "the control stream stayed open")
}
