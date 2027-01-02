// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package execution_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/execution"
	stewardtesting "github.com/cfgis/cfgms/features/steward/testing"
	"github.com/cfgis/cfgms/pkg/logging"
)

// vmModule is a module with a monitor whose Get is behind the device: it gives the
// power state that became visible last. Like the hyperv module, its events for a
// machine have no Details.
type vmModule struct {
	mu      sync.Mutex
	visible string
	getErr  error
	setErr  error
	gets    []vmRead
	sets    []string
	events  chan modules.ChangeEvent
	hold    chan struct{} // when set, Get waits until it is closed
}

// vmRead is one call of Get.
type vmRead struct {
	resourceID string
	at         time.Time
}

func newVMModule(state string) *vmModule {
	return &vmModule{visible: state, events: make(chan modules.ChangeEvent, 128)}
}

func (m *vmModule) Get(_ context.Context, resourceID string) (modules.ConfigState, error) {
	m.mu.Lock()
	hold := m.hold
	m.mu.Unlock()
	if hold != nil {
		<-hold
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets = append(m.gets, vmRead{resourceID, time.Now()})
	if m.getErr != nil {
		return nil, m.getErr
	}
	return execution.NewConfigState(map[string]interface{}{"state": m.visible}), nil
}

func (m *vmModule) Set(_ context.Context, _ string, desired modules.ConfigState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, _ := desired.AsMap()["state"].(string)
	m.sets = append(m.sets, state)
	if m.setErr == nil {
		m.visible = state
	}
	return m.setErr
}

func (m *vmModule) Monitor(context.Context, string, modules.ConfigState) error { return nil }
func (m *vmModule) Changes() <-chan modules.ChangeEvent                        { return m.events }
func (m *vmModule) Close() error                                               { return nil }

// show makes Get give another state, without an event.
func (m *vmModule) show(state string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.visible = state
}

// block makes Get wait until the returned function is called.
func (m *vmModule) block() (release func()) {
	hold := make(chan struct{})
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hold = hold
	return sync.OnceFunc(func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.hold = nil
		close(hold)
	})
}

func (m *vmModule) failGet(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getErr = err
}

// calls returns the number of reads and the states that were set.
func (m *vmModule) calls() (gets int, sets []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.gets), append([]string(nil), m.sets...)
}

func (m *vmModule) event(names ...string) {
	for _, name := range names {
		m.events <- modules.ChangeEvent{ResourceID: "vm:" + name, ChangeType: modules.ChangeTypeModified}
	}
}

func vmConfig(state string, names ...string) []stewardconfig.ResourceConfig {
	var resources []stewardconfig.ResourceConfig
	for _, name := range names {
		resources = append(resources, stewardconfig.ResourceConfig{
			Name: name, Module: "vmtest.vm", Config: map[string]interface{}{"state": state},
		})
	}
	return resources
}

// startVM converges the machine "web" once and starts its monitor. It must be called
// inside a synctest bubble.
func startVM(t *testing.T, mod *vmModule, mode stewardconfig.DriftMode, desired string) *execution.Executor {
	t.Helper()
	e := newMonitorExecutor(t)
	execution.ExecutorFactory(e).RegisterModule("vmtest", mod)
	e.SetDriftMode(mode)
	resources := vmConfig(desired, "web")
	e.ExecuteConfiguration(t.Context(), stewardconfig.StewardConfig{Resources: resources})
	require.NoError(t, e.StartMonitors(t.Context(), resources))
	t.Cleanup(e.StopMonitors)
	return e
}

func storedState(t *testing.T, e *execution.Executor) string {
	t.Helper()
	return e.CollectModuleDNAAttributes(t.Context())["vm:web.state"]
}

func after(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

func TestFollowUp_StateBehindTheEventIsReplacedWithoutAnotherEvent(t *testing.T) {
	for name, tc := range map[string]struct {
		first  string        // what the read after the event gives
		behind time.Duration // how long after the event the final state shows
	}{
		"on the way to the final state":   {first: "starting", behind: 3 * time.Second},
		"still the state before":          {first: "stopped", behind: 3 * time.Second},
		"the first follow-up is too soon": {first: "starting", behind: 12 * time.Second},
		"at the last follow-up":           {first: "starting", behind: 40 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mod := newVMModule("running")
				e := startVM(t, mod, stewardconfig.DriftModeMonitor, "running")
				var signals int
				e.SetModuleStateObserver(func() { signals++ })

				mod.show(tc.first)
				mod.event("web")
				after(2 * time.Second)
				require.Equal(t, tc.first, storedState(t, e))
				signalled := signals

				after(tc.behind - 2*time.Second)
				mod.show("running")
				after(time.Minute - tc.behind)

				assert.Equal(t, "running", storedState(t, e))
				assert.Greater(t, signals, signalled, "the owner of the executor is told")
			})
		})
	}
}

// The two events of a quick off and on are less than one debounce window apart, so
// the targeted reconcile runs right after the second one.
func TestFollowUp_CountsFromTheLastEvent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		e := startVM(t, mod, stewardconfig.DriftModeMonitor, "running")
		before, _ := mod.calls()
		start := time.Now()

		mod.show("stopped")
		mod.event("web")
		after(1400 * time.Millisecond)
		mod.show("starting")
		mod.event("web")
		after(200 * time.Millisecond)
		require.Equal(t, "starting", storedState(t, e), "read 0.1 s after the second event")
		after(time.Hour)

		mod.mu.Lock()
		defer mod.mu.Unlock()
		var at []time.Duration
		for _, get := range mod.gets[before:] {
			at = append(at, get.at.Sub(start))
		}
		last := 1400 * time.Millisecond
		assert.Equal(t, []time.Duration{
			1500 * time.Millisecond, last + 5*time.Second, last + 20*time.Second, last + 45*time.Second,
		}, at, "a machine that stays at starting gives these reads and no more")
	})
}

func TestFollowUp_ReconcilesTheChangeThatTheFirstReadMissed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		e := startVM(t, mod, stewardconfig.DriftModeApply, "running")

		mod.event("web") // stopped by hand; Get is behind
		after(3 * time.Second)
		_, sets := mod.calls()
		require.Empty(t, sets, "the first read finds no drift")
		mod.show("stopped")
		after(3 * time.Second)

		_, sets = mod.calls()
		assert.Equal(t, []string{"running"}, sets)
		assert.Equal(t, "running", storedState(t, e))
	})
}

func TestFollowUp_DoesNotRepeatWhatWasHandled(t *testing.T) {
	for name, tc := range map[string]struct {
		mode stewardconfig.DriftMode
		sets int
	}{
		"change that fails":   {mode: stewardconfig.DriftModeApply, sets: 1},
		"drift only reported": {mode: stewardconfig.DriftModeMonitor},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mod := newVMModule("running")
				mod.setErr = errors.New("set failed")
				e := startVM(t, mod, tc.mode, "running")
				var reported int
				e.SetDriftEventHandler(func(string, string, *stewardtesting.StateDiff) { reported++ })

				mod.show("stopped")
				mod.event("web")
				after(time.Hour)

				_, sets := mod.calls()
				assert.Len(t, sets, tc.sets)
				assert.Equal(t, 1, reported)
				assert.Equal(t, "stopped", storedState(t, e))
			})
		})
	}
}

// A failed change is not tried again in the same state. In another state it is, but
// only the event counts towards the failures after which the resource is left alone.
func TestFollowUp_FailuresDoNotUseUpTheBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		mod.setErr = errors.New("set failed")
		startVM(t, mod, stewardconfig.DriftModeApply, "running")

		for event := range 3 {
			mod.show("stopped")
			mod.event("web")
			for _, state := range []string{"saving", "stopped", "saved"} {
				after(3 * time.Second)
				mod.show(state)
				after(12 * time.Second)
			}
			after(time.Hour)
			_, sets := mod.calls()
			assert.Len(t, sets, 4*(event+1), "one for each state that was read")
		}
	})
}

func TestFollowUp_ReadsAResourceThatIsNotReconciled(t *testing.T) {
	for name, tc := range map[string]struct {
		desired string
		prepare func(*testing.T, *vmModule, *execution.Executor)
	}{
		"declared absent": {desired: "absent", prepare: func(*testing.T, *vmModule, *execution.Executor) {}},
		"failed too often": {desired: "saved", prepare: func(t *testing.T, mod *vmModule, e *execution.Executor) {
			e.SetDriftMode(stewardconfig.DriftModeApply)
			mod.setErr = errors.New("set failed")
			for range 5 {
				e.RunTargetedReconcile(t.Context(), "vm:web")
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mod := newVMModule("stopped")
				e := startVM(t, mod, stewardconfig.DriftModeMonitor, tc.desired)
				tc.prepare(t, mod, e)
				_, before := mod.calls()
				var signals int
				e.SetModuleStateObserver(func() { signals++ })

				mod.show("running")
				mod.event("web")
				after(time.Minute)

				_, sets := mod.calls()
				assert.Len(t, sets, len(before))
				assert.Equal(t, "running", storedState(t, e))
				assert.Equal(t, 1, signals, "the owner of the executor is told")
			})
		})
	}
}

func TestFollowUp_ComesAfterTheFirstReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		e := newMonitorExecutor(t)
		execution.ExecutorFactory(e).RegisterModule("vmtest", mod)
		e.SetDriftMode(stewardconfig.DriftModeMonitor)
		others := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
		resources := vmConfig("running", append([]string{"web", "db"}, others...)...)
		e.ExecuteConfiguration(t.Context(), stewardconfig.StewardConfig{Resources: resources})
		require.NoError(t, e.StartMonitors(t.Context(), resources))
		t.Cleanup(e.StopMonitors)

		mod.event("web")
		after(2 * time.Second)
		mod.event("db")
		after(time.Second)
		mod.event(others...)
		release := mod.block() // the read of db waits; web and the others become due
		defer release()
		after(3 * time.Second)
		before, _ := mod.calls()
		release()
		synctest.Wait()

		mod.mu.Lock()
		defer mod.mu.Unlock()
		var order []string
		for _, get := range mod.gets[before:] {
			order = append(order, get.resourceID)
		}
		require.Len(t, order, len(others)+2)
		assert.Equal(t, "vm:db", order[0])
		assert.Equal(t, "vm:web", order[len(order)-1])
	})
}

// The monitors are restarted while a follow-up read is in progress that finds the
// change that the first read missed. The new engine must still correct it.
func TestFollowUp_RestartDuringTheReadKeepsTheCorrection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		e := startVM(t, mod, stewardconfig.DriftModeApply, "running")
		mod.event("web")
		after(44 * time.Second)
		release := mod.block()
		defer release()
		after(2 * time.Second) // the last read is in progress
		mod.show("stopped")

		restarted := make(chan error)
		go func() { restarted <- e.StartMonitors(t.Context(), vmConfig("running", "web")) }()
		synctest.Wait()
		release()
		require.NoError(t, <-restarted)
		after(time.Second)

		_, sets := mod.calls()
		assert.Equal(t, []string{"running"}, sets)
	})
}

func TestFollowUp_ResourceRemovedDuringTheReadStaysRemoved(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		e := startVM(t, mod, stewardconfig.DriftModeMonitor, "running")
		mod.event("web")
		after(4 * time.Second)
		release := mod.block()
		defer release()
		after(2 * time.Second) // the first follow-up read is in progress
		mod.show("stopped")

		e.ExecuteConfiguration(t.Context(), stewardconfig.StewardConfig{})
		release()
		after(time.Hour)

		assert.Empty(t, e.CollectModuleDNAAttributes(t.Context()))
	})
}

func TestFollowUp_AFailedReadKeepsTheStateAndTheNextOneCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		e := startVM(t, mod, stewardconfig.DriftModeMonitor, "running")

		mod.show("stopped")
		mod.failGet(errors.New("host is busy"))
		mod.event("web")
		after(6 * time.Second)
		require.Equal(t, "running", storedState(t, e))
		mod.failGet(nil)
		after(20 * time.Second)

		assert.Equal(t, "stopped", storedState(t, e))
	})
}

// An event with Details gives the state that the monitor saw itself.
func TestFollowUp_NoneAfterAnEventWithDetails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		startVM(t, mod, stewardconfig.DriftModeMonitor, "running")
		before, _ := mod.calls()

		mod.events <- modules.ChangeEvent{
			ResourceID: "vm:web",
			ChangeType: modules.ChangeTypeModified,
			Details:    execution.NewConfigState(map[string]interface{}{"state": "running"}),
		}
		after(time.Hour)

		gets, _ := mod.calls()
		assert.Equal(t, 1, gets-before, "the targeted reconcile only")
	})
}

func TestFollowUp_SurvivesARestartOfTheMonitors(t *testing.T) {
	for name, replaced := range map[string]bool{"same executor": false, "new executor": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := execution.NewModuleDNASnapshot()
				mod := newVMModule("running")
				start := func(e *execution.Executor) {
					execution.ExecutorFactory(e).RegisterModule("vmtest", mod)
					resources := vmConfig("running", "web")
					e.SetDriftMode(stewardconfig.DriftModeMonitor)
					e.ExecuteConfiguration(t.Context(), stewardconfig.StewardConfig{Resources: resources})
					require.NoError(t, e.StartMonitors(t.Context(), resources))
					t.Cleanup(e.StopMonitors)
				}
				e := newMonitorExecutorWithDNAStore(t, store)
				start(e)

				mod.show("starting")
				mod.event("web")
				after(time.Second)
				if replaced {
					e.StopMonitors()
					e = newMonitorExecutorWithDNAStore(t, store)
				}
				start(e)
				require.Equal(t, "starting", storedState(t, e), "read by the pass of the new configuration")
				mod.show("running")
				after(time.Minute)

				assert.Equal(t, "running", storedState(t, e))
			})
		})
	}
}

// The monitors of a configuration run until the next one is applied.
func TestFollowUp_EndsWithTheResource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mod := newVMModule("running")
		e := startVM(t, mod, stewardconfig.DriftModeMonitor, "running")
		mod.event("web", "undeclared")
		after(2 * time.Second)

		e.ExecuteConfiguration(t.Context(), stewardconfig.StewardConfig{})
		before, _ := mod.calls()
		after(time.Hour)

		gets, _ := mod.calls()
		assert.Zero(t, gets-before)
	})
}

func TestFollowUp_CoversAnEventThatWasShed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logger := logging.NewCapturingLogger()
		mod := newVMModule("running")
		e := newMonitorExecutorWithLogger(t, logger)
		execution.ExecutorFactory(e).RegisterModule("vmtest", mod)
		e.SetDriftMode(stewardconfig.DriftModeMonitor)
		e.SetMonitorFanInCap(1)
		names := []string{"web", "db", "mail", "files"}
		resources := vmConfig("running", names...)
		e.ExecuteConfiguration(t.Context(), stewardconfig.StewardConfig{Resources: resources})
		require.NoError(t, e.StartMonitors(t.Context(), resources))
		t.Cleanup(e.StopMonitors)

		release := mod.block()
		defer release()
		mod.show("stopped")
		mod.event("web")
		after(2 * time.Second) // the engine waits in Get, so the queue fills up
		mod.event(names[1:]...)
		synctest.Wait()
		_, shed := logger.FindWarn("Monitor event queue full, event shed to scheduled poll")
		release()
		require.True(t, shed)
		after(time.Minute)

		attrs := e.CollectModuleDNAAttributes(t.Context())
		for _, name := range names {
			assert.Equal(t, "stopped", attrs["vm:"+name+".state"], name)
		}
	})
}
