// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// The run that a monitor event starts gives a module the same resource
// configuration, values and types, as the normal run.
package client

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/modules/hyperv"
	"github.com/cfgis/cfgms/features/steward/execution"
)

// configRecordingModule is a real Monitor-capable module whose state always
// differs from the declared one, so each run calls Set. It sends the
// configuration of each Set to seen.
type configRecordingModule struct {
	changes chan modules.ChangeEvent
	seen    chan map[string]interface{}
	started map[string]interface{} // what Monitor got
	closed  chan struct{}          // closed by Close, when set
}

var _ modules.Monitor = (*configRecordingModule)(nil)

func (m *configRecordingModule) Get(context.Context, string) (modules.ConfigState, error) {
	return execution.NewConfigState(map[string]interface{}{"state": "drifted"}), nil
}

func (m *configRecordingModule) Set(_ context.Context, _ string, desired modules.ConfigState) error {
	m.seen <- desired.AsMap()
	return nil
}

func (m *configRecordingModule) Monitor(_ context.Context, _ string, desired modules.ConfigState) error {
	m.started = desired.AsMap()
	return nil
}

func (m *configRecordingModule) Changes() <-chan modules.ChangeEvent { return m.changes }

func (m *configRecordingModule) Close() error {
	if m.closed != nil {
		close(m.closed)
	}
	return nil
}

// syncResource delivers one resource to the client as a signed config over the
// config sync, with mod as the module named bundle.
func syncResource(t *testing.T, bundle string, mod modules.Module, resource *controllerpb.ResourceConfig) {
	t.Helper()
	f := newSerializationFixture(t)
	executor := newExecutorWithModule(t, bundle, mod)
	executor.SetMonitorDebounceWindow(time.Millisecond)
	t.Cleanup(executor.StopMonitors)
	f.c.mu.Lock()
	f.c.configExecutor = executor
	f.c.mu.Unlock()
	f.script(f.configPull(t, "v-types", &controllerpb.StewardSettings{Id: f.c.stewardID},
		[]*controllerpb.ResourceConfig{resource}))
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-types", nil))
}

func TestMonitorEventRun_PassesTheConfigOfTheNormalRun(t *testing.T) {
	declared := map[string]interface{}{
		"state":   "present",
		"whole":   1024,
		"million": 1000000,
		"large":   123456789012,
		"decimal": 0.25,
		"enabled": true,
		"off":     false,
		"text":    "1024",
		// yaml.Marshal changes or breaks each of the next three.
		"indented": "\n  first\nsecond",
		"tabbed":   "\tfirst\nsecond",
		"merge":    map[string]interface{}{"<<": map[string]interface{}{"kept": "yes"}},
		"block": map[string]interface{}{
			"count": 2000000, "ratio": 2.5, "on": true,
			"inner": map[string]interface{}{"port": 443},
		},
		"list": []interface{}{1, 5000000, 1.5, false, "a", map[string]interface{}{"id": 7}},
	}
	config, err := structpb.NewStruct(declared)
	require.NoError(t, err)

	mod := &configRecordingModule{
		changes: make(chan modules.ChangeEvent, 1),
		seen:    make(chan map[string]interface{}, 2),
	}
	syncResource(t, "recorded", mod, &controllerpb.ResourceConfig{Name: "res", Module: "recorded.item", Config: config})
	normal := awaitSet(t, mod, "the normal run")

	mod.changes <- modules.ChangeEvent{ResourceID: "item:res", ChangeType: modules.ChangeTypeModified}
	event := awaitSet(t, mod, "the run of the monitor event")

	assert.Equal(t, declared, normal, "the normal run passes what was declared")
	assert.Equal(t, declared, event, "the run of the monitor event passes what was declared")
	assert.Equal(t, declared, mod.started, "the monitor starts with what was declared")
}

// TestRestartMonitors_UnreadableConfigStopsTheMonitors: the monitors of the
// config before do not keep running beside a config that cannot be read.
func TestRestartMonitors_UnreadableConfigStopsTheMonitors(t *testing.T) {
	f := newSerializationFixture(t)
	mod := &configRecordingModule{closed: make(chan struct{})}
	executor := newExecutorWithModule(t, "recorded", mod)
	t.Cleanup(executor.StopMonitors)
	f.c.restartMonitors(context.Background(), executor,
		[]byte("resources: [{name: res, module: recorded.item, config: {state: present}}]"))
	require.NotNil(t, mod.started, "the monitor runs")

	f.c.restartMonitors(context.Background(), executor, []byte("resources: {"))
	select {
	case <-mod.closed:
	default:
		t.Fatal("the monitor still runs")
	}
}

func awaitSet(t *testing.T, mod *configRecordingModule, run string) map[string]interface{} {
	t.Helper()
	select {
	case config := <-mod.seen:
		return config
	case <-time.After(30 * time.Second):
		t.Fatalf("%s called no Set", run)
		return nil
	}
}

// vmHost stands in for the Hyper-V host at the host boundary that the hyperv
// module exports. It has no VM, and sends the arguments of each New-VM to created.
type vmHost struct {
	created chan map[string]string
}

func (h *vmHost) ExecutePS(_ context.Context, command string, args map[string]string) (string, error) {
	if strings.Contains(command, "New-VM -Name") {
		h.created <- args
	}
	return `{"found":false}`, nil
}

// vmHostDetector reports a Hyper-V host, so the module runs on every platform.
type vmHostDetector struct{}

func (vmHostDetector) IsHypervHost(context.Context) (bool, error) { return true, nil }

// signalledHyperv is the Get and Set of the real hyperv module, with the change
// events sent by the test: the module's own monitor needs the event log of a
// Windows host. Configure is not part of it, so the executor does not call it.
type signalledHyperv struct {
	modules.Module
	changes chan modules.ChangeEvent
}

var _ modules.Monitor = (*signalledHyperv)(nil)

func (m *signalledHyperv) Monitor(context.Context, string, modules.ConfigState) error { return nil }
func (m *signalledHyperv) Changes() <-chan modules.ChangeEvent                        { return m.changes }
func (m *signalledHyperv) Close() error                                               { return nil }

func TestMonitorEventRun_HypervReadsMemoryCPUAndGeneration(t *testing.T) {
	config, err := structpb.NewStruct(map[string]interface{}{
		"state":      "running",
		"memory_mb":  1024,
		"cpu_count":  3,
		"generation": 1,
		"vhd_path":   `C:\VMs\web-01.vhdx`,
	})
	require.NoError(t, err)
	host := &vmHost{created: make(chan map[string]string, 2)}
	mod := &signalledHyperv{
		Module:  hyperv.New(vmHostDetector{}, hyperv.WithHostCommandTransport(host)),
		changes: make(chan modules.ChangeEvent, 1),
	}
	syncResource(t, "hyperv", mod, &controllerpb.ResourceConfig{Name: "web-01", Module: "hyperv.vm", Config: config})
	assertCreatedAsDeclared(t, host, "the normal run")

	mod.changes <- modules.ChangeEvent{ResourceID: "vm:web-01", ChangeType: modules.ChangeTypeModified}
	assertCreatedAsDeclared(t, host, "the run of the monitor event")
}

func assertCreatedAsDeclared(t *testing.T, host *vmHost, run string) {
	t.Helper()
	select {
	case args := <-host.created:
		assert.Equal(t, "1024", args["MemoryMB"], run)
		assert.Equal(t, "3", args["CPU"], run)
		assert.Equal(t, "1", args["Generation"], run)
	case <-time.After(30 * time.Second):
		t.Fatalf("%s created no VM", run)
	}
}
