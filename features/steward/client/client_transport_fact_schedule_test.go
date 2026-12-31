// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Tests of when the facts of the device are read and sent: after each
// convergence run, at the end of each background read, and on a report-only link
// on its own timer. Time is that of a synctest bubble.
package client

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	dna "github.com/cfgis/cfgms/features/steward/dna"
	"github.com/cfgis/cfgms/features/steward/execution"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/testing/dnasnapshot"
)

// changeableHost holds what a test changes on a host that otherwise is the
// captured snapshot.
type changeableHost struct {
	mu    sync.Mutex
	facts map[string]string
	boot  time.Time
	gate  chan struct{} // when set, holds the background read

	memoryReads atomic.Int32
}

func (h *changeableHost) set(key, value string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.facts[key] = value
}

func (h *changeableHost) setBoot(boot time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.boot = boot
}

// hold keeps the background reads that start from now on open until the
// returned function is called.
func (h *changeableHost) hold() (release func()) {
	gate := make(chan struct{})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gate = gate
	return sync.OnceFunc(func() { close(gate) })
}

// overlay writes the changed facts over attrs; with keys, only those.
func (h *changeableHost) overlay(attrs map[string]string, keys ...string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, key := range keys {
		if value, ok := h.facts[key]; ok {
			attrs[key] = value
		}
	}
	if len(keys) == 0 {
		for key, value := range h.facts {
			attrs[key] = value
		}
	}
}

// The four sources replay the snapshot and add the changes of the host. Each
// overrides the last of its reads, so no replay writes over a change.
type changeableHardware struct {
	*dnasnapshot.HardwareCollector
	host *changeableHost
}

func (c changeableHardware) CollectMotherboard(ctx context.Context, attrs map[string]string) error {
	err := c.HardwareCollector.CollectMotherboard(ctx, attrs)
	c.host.memoryReads.Add(1)
	c.host.overlay(attrs, "cpu_model", "memory_total_kb", "bios_version", "memory_free_kb", "system_uptime")
	return err
}

func (c changeableHardware) CollectBootTime(context.Context) (time.Time, error) {
	c.host.mu.Lock()
	defer c.host.mu.Unlock()
	return c.host.boot, nil
}

type changeableSoftware struct {
	*dnasnapshot.SoftwareCollector
	host *changeableHost
}

func (c changeableSoftware) CollectOSVersion(ctx context.Context, attrs map[string]string) error {
	err := c.SoftwareCollector.CollectOSVersion(ctx, attrs)
	c.host.overlay(attrs, dnasnapshot.OSVersionKeys...)
	return err
}

// CollectPackages is part of the background read only.
func (c changeableSoftware) CollectPackages(ctx context.Context, attrs map[string]string) error {
	c.host.mu.Lock()
	gate := c.host.gate
	c.host.mu.Unlock()
	if gate != nil {
		<-gate
	}
	err := c.SoftwareCollector.CollectPackages(ctx, attrs)
	c.host.overlay(attrs, "windows_feature.Telnet-Client")
	return err
}

type changeableSecurity struct {
	*dnasnapshot.SecurityCollector
	host *changeableHost
}

func (c changeableSecurity) CollectDomain(ctx context.Context, attrs map[string]string) error {
	err := c.SecurityCollector.CollectDomain(ctx, attrs)
	c.host.overlay(attrs, dnasnapshot.DomainKeys...)
	return err
}

type changeableNetwork struct {
	*dnasnapshot.NetworkCollector
	host *changeableHost
}

// CollectInterfaces also gives the host name, which wins over the one of the
// machine the test runs on.
func (c changeableNetwork) CollectInterfaces(ctx context.Context, attrs map[string]string) error {
	err := c.NetworkCollector.CollectInterfaces(ctx, attrs)
	c.host.overlay(attrs, "hostname")
	return err
}

// hostDNA is the real dna.Collector with the fragment of one managed file, as
// the steward's adapter joins host facts and module state.
type hostDNA struct {
	*dna.Collector
	host *changeableHost

	mu   sync.Mutex
	file *commonpb.Fragment
}

func (h *hostDNA) CollectAttributes(ctx context.Context) (map[string]string, error) {
	return h.RawAttributes(ctx), nil
}

func (h *hostDNA) CollectFragments(ctx context.Context) []*commonpb.Fragment {
	collected, err := h.Collect(ctx)
	if err != nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return append(collected.Fragments, h.file)
}

func (h *hostDNA) setFile(t *testing.T, content string) {
	t.Helper()
	file := mustTestFragment(t, "file:/etc/motd", map[string]interface{}{"content": content})
	h.mu.Lock()
	defer h.mu.Unlock()
	h.file = file
}

var _ backgroundCollector = (*hostDNA)(nil)

// newHostDNA must be called inside the synctest bubble that uses it.
func newHostDNA(t *testing.T) *hostDNA {
	t.Helper()
	snap, err := dnasnapshot.Load("../dna/testdata/dna_snapshot.json")
	require.NoError(t, err)
	host := &changeableHost{facts: map[string]string{
		"hostname":        "host-a",
		"os_version":      "1.0",
		"domain_joined":   "true",
		"domain_name":     "a.example",
		"cpu_model":       "processor-a",
		"memory_total_kb": "8000000",
		"bios_version":    "1.0",
	}, boot: dnasnapshot.DefaultBootTime}
	h := &hostDNA{host: host, Collector: dna.NewCollector(logging.NewNoopLogger(),
		dna.WithHardwareCollector(changeableHardware{dnasnapshot.NewHardwareCollector(snap.Hardware), host}),
		dna.WithSoftwareCollector(changeableSoftware{dnasnapshot.NewSoftwareCollector(snap.Software), host}),
		dna.WithSecurityCollector(changeableSecurity{dnasnapshot.NewSecurityCollector(snap.Security), host}),
		dna.WithNetworkCollector(changeableNetwork{dnasnapshot.NewNetworkCollector(snap.Network), host}),
		dna.WithPDCEmulatorResolver(nil),
		dna.WithHardwareInterval(time.Nanosecond),
	)}
	t.Cleanup(h.Stop)
	h.setFile(t, "first")
	return h
}

// newFactClient returns a client whose events and heartbeats the returned
// control plane records.
func newFactClient(t *testing.T, collector DNACollector) (*TransportClient, *heartbeatCapture) {
	t.Helper()
	c, _ := newClientWithOfflineQueue(t)
	hc := &heartbeatCapture{eventCapture: newEventCapture()}
	c.controlPlane = hc
	c.dnaCollector = collector
	return c, hc
}

// sentDNA returns the DNA events sent since the last call.
func sentDNA(hc *heartbeatCapture) []*cpTypes.Event {
	var events []*cpTypes.Event
	for _, e := range drainEvents(hc.events) {
		if e.Type == cpTypes.EventDNAChanged {
			events = append(events, e)
		}
	}
	return events
}

// startHostRuns sends the first facts of host, waits for its first background
// read and starts the convergence loop.
func startHostRuns(t *testing.T, host *hostDNA) (c *TransportClient, hc *heartbeatCapture, tick func()) {
	t.Helper()
	c, hc = newFactClient(t, host)
	require.NoError(t, c.PublishCurrentDNA(t.Context()))
	synctest.Wait()
	tick = startConvergeTicks(t, c)
	require.NotEmpty(t, sentDNA(hc))
	return c, hc, tick
}

func fragmentHashes(fragments []*commonpb.Fragment) map[string]string {
	hashes := make(map[string]string, len(fragments))
	for _, f := range fragments {
		hashes[f.GetFragmentId()] = f.GetFragmentHash()
	}
	return hashes
}

// a.
func TestFactSchedule_RunSendsOneEventAfterTheBackgroundRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		c, hc, tick := startHostRuns(t, host)

		release := host.host.hold()
		defer release() // also after a failed check, or the read never ends
		host.setFile(t, "second")
		host.host.set("os_version", "2.0")
		host.host.set("windows_feature.Telnet-Client", "enabled")
		tick()
		require.Empty(t, sentDNA(hc), "nothing is sent while the background read runs")

		release()
		synctest.Wait()
		events := sentDNA(hc)
		require.Len(t, events, 1)
		fragments := eventDNAFragments(t, events[0])
		facts := pkgdna.FlattenFragments(fragments)
		assert.Equal(t, "2.0", facts["os_version"])
		assert.Equal(t, "enabled", facts["windows_feature.Telnet-Client"])
		file := mustTestFragment(t, "file:/etc/motd", map[string]interface{}{"content": "second"})
		assert.Equal(t, file.GetFragmentHash(), fragmentHashes(fragments)["file:/etc/motd"])
		assert.Equal(t, rootOf(t, fragments), lastHeartbeatRoot(t, c, hc))
	})
}

// b.
func TestFactSchedule_EachFactAloneChangesTheHeartbeatRoot(t *testing.T) {
	set := func(key, value string) func(*testing.T, *hostDNA) {
		return func(_ *testing.T, h *hostDNA) { h.host.set(key, value) }
	}
	for name, tc := range map[string]struct {
		fragment string
		change   func(*testing.T, *hostDNA)
	}{
		"host name":                {"host:os", set("hostname", "host-b")},
		"operating system version": {"host:os", set("os_version", "2.0")},
		"domain":                   {"host:os", set("domain_name", "b.example")},
		"Windows feature":          {"host:os", set("windows_feature.Telnet-Client", "enabled")},
		"processor":                {"host:cpu", set("cpu_model", "processor-b")},
		"memory":                   {"host:memory", set("memory_total_kb", "16000000")},
		"BIOS":                     {"host:bios", set("bios_version", "2.0")},
		"boot time": {"host:os", func(_ *testing.T, h *hostDNA) {
			h.host.setBoot(dnasnapshot.DefaultBootTime.Add(time.Hour))
		}},
		"managed file": {"file:/etc/motd", func(t *testing.T, h *hostDNA) { h.setFile(t, "second") }},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := newHostDNA(t)
				c, hc, tick := startHostRuns(t, host)
				tick()
				before := lastHeartbeatRoot(t, c, hc)
				held := fragmentHashes(c.currentDNAFragments)
				require.Empty(t, sentDNA(hc))

				tc.change(t, host)
				tick()

				after := lastHeartbeatRoot(t, c, hc)
				assert.NotEqual(t, before, after)
				events := sentDNA(hc)
				require.Len(t, events, 1)
				fragments := eventDNAFragments(t, events[0])
				assert.Equal(t, rootOf(t, fragments), after)
				var changed []string
				for id, hash := range fragmentHashes(fragments) {
					if held[id] != hash {
						changed = append(changed, id)
					}
				}
				assert.Equal(t, []string{tc.fragment}, changed)
			})
		})
	}
}

// c.
func TestFactSchedule_NothingNewSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		c, hc, tick := startHostRuns(t, host)
		tick()
		root := lastHeartbeatRoot(t, c, hc)
		require.Empty(t, sentDNA(hc))

		reads := host.host.memoryReads.Load()
		tick()
		require.Greater(t, host.host.memoryReads.Load(), reads, "the run read the hardware again")
		assert.Empty(t, sentDNA(hc))
		assert.Equal(t, root, lastHeartbeatRoot(t, c, hc))

		host.host.set("memory_free_kb", "123")
		host.host.set("system_uptime", "999999")
		tick()
		require.Equal(t, "123", host.RawAttributes(t.Context())["memory_free_kb"], "the change was read")
		assert.Empty(t, sentDNA(hc))
		assert.Equal(t, root, lastHeartbeatRoot(t, c, hc))
	})
}

// d.
func TestFactSchedule_EveryKindOfRunIsFollowedByReadAndSend(t *testing.T) {
	withExecutor := func(t *testing.T, c *TransportClient, logger logging.Logger, cfg string) {
		executor, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: logger})
		require.NoError(t, err)
		c.configExecutor = executor
		c.lastConfigYAML = []byte(cfg)
	}
	for name, tc := range map[string]struct {
		setup   func(*testing.T, *TransportClient)
		message string // what shows that the run went this way
	}{
		"no configuration": {
			setup:   func(*testing.T, *TransportClient) {},
			message: "No configuration available yet, skipping convergence run",
		},
		"run that ends in an error": {
			setup: func(_ *testing.T, c *TransportClient) {
				c.lastConfigYAML = []byte("steward:\n  id: x\n") // and no executor
			},
			message: "Scheduled convergence failed",
		},
		"run that panics": {
			setup: func(t *testing.T, c *TransportClient) {
				withExecutor(t, c, panicInfoLogger{CapturingLogger: logging.NewCapturingLogger()}, "steward:\n  id: x\n")
			},
			message: "Recovered from panic",
		},
		"run in drift mode monitor": {
			setup: func(t *testing.T, c *TransportClient) {
				withExecutor(t, c, logging.NewNoopLogger(), "steward:\n  id: x\n  drift_mode: monitor\n")
			},
			message: "Convergence run completed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				collector := newSlowFactsCollector(t)
				c, hc := newFactClient(t, collector)
				log := logging.NewCapturingLogger()
				c.logger = log
				tc.setup(t, c)
				require.NoError(t, c.PublishCurrentDNA(t.Context()))
				require.Len(t, sentDNA(hc), 1)
				tick := startConvergeTicks(t, c)

				collector.set(collector.complete)
				tick()

				require.True(t, logged(log, tc.message), "the run did not go the way of this case")
				events := sentDNA(hc)
				require.Len(t, events, 1)
				assert.Equal(t, rootOf(t, collector.complete), rootOf(t, eventDNAFragments(t, events[0])))
			})
		})
	}
}

// logged reports whether log holds message at any level a run uses.
func logged(log *logging.CapturingLogger, message string) bool {
	for _, find := range []func(string) (logging.LogEntry, bool){log.FindInfo, log.FindWarn, log.FindError} {
		if _, ok := find(message); ok {
			return true
		}
	}
	return false
}

// ticksOf returns how many convergence runs have been counted for the sweep.
func ticksOf(c *TransportClient) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.observeSweepCounter
}

// e.
func TestFactSchedule_HungBackgroundReadDoesNotHoldTheRuns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		collector := newSlowFactsCollector(t)
		collector.slowRead = true
		c, hc := newFactClient(t, collector)
		c.convergeInterval = 2 * time.Minute
		c.observeSweepN = 1000 // only counts the runs here
		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		require.Len(t, sentDNA(hc), 1)
		tick := startConvergeTicks(t, c)
		collector.set(collector.complete)

		tick() // the run at 2m, whose send waits until 7m
		tick()
		tick()
		assert.Equal(t, 3, ticksOf(c), "the runs at 4m and 6m are not delayed")
		time.Sleep(time.Minute - 2*time.Second) // 1s before 7m
		synctest.Wait()
		assert.Empty(t, sentDNA(hc))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		assert.Len(t, sentDNA(hc), 1, "sent after 5 minutes without the end of the read")

		collector.endRun(collector.later)
		synctest.Wait()
		events := sentDNA(hc)
		require.Len(t, events, 1, "sent once more when the read ends")
		assert.Equal(t, rootOf(t, collector.later), rootOf(t, eventDNAFragments(t, events[0])))
	})
}

// f.
func TestFactSchedule_FirstCompleteEventComesWithTheFirstBackgroundRead(t *testing.T) {
	for name, endedBeforeStart := range map[string]bool{
		"the read ends after the sender started":   false,
		"the read ended before the sender started": true,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				collector := newSlowFactsCollector(t)
				c, hc := newFactClient(t, collector)
				require.NoError(t, c.PublishCurrentDNA(t.Context()))
				require.Len(t, sentDNA(hc), 1)
				start := time.Now()

				if endedBeforeStart {
					collector.endRun(collector.complete)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				c.StartConvergenceLoop(ctx)
				synctest.Wait()
				if !endedBeforeStart {
					require.Empty(t, sentDNA(hc))
					collector.endRun(collector.complete)
					synctest.Wait()
				}

				events := sentDNA(hc)
				require.Len(t, events, 1)
				assert.Equal(t, rootOf(t, collector.complete), rootOf(t, eventDNAFragments(t, events[0])))
				assert.Zero(t, time.Since(start), "no tick was needed")
			})
		})
	}
}

// g.
func TestFactSchedule_ReportOnlyLinkSendsOnItsOwnTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		collector := newSlowFactsCollector(t)
		c, hc := newFactClient(t, collector)
		c.reportOnly.Store(true)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.StartDNAInventoryLoop(ctx)
		synctest.Wait()
		require.Len(t, sentDNA(hc), 1, "the first facts go out at once")

		collector.set(collector.complete)
		time.Sleep(30*time.Minute - time.Second)
		synctest.Wait()
		assert.Empty(t, sentDNA(hc))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		assert.Len(t, sentDNA(hc), 1)
	})
}

// g.
func TestFactSchedule_EnterReportOnlyGoesBackToThirtyMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		collector := newSlowFactsCollector(t)
		c, hc := newFactClient(t, collector)
		c.convergeInterval = 2 * time.Hour
		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		require.Len(t, sentDNA(hc), 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.StartConvergenceLoop(ctx)
		synctest.Wait()

		c.EnterReportOnly(ReasonControllerLockedDown, "locked")
		synctest.Wait()
		collector.set(collector.complete)
		time.Sleep(30*time.Minute + time.Second)
		synctest.Wait()

		assert.Len(t, sentDNA(hc), 1)
		c.mu.RLock()
		defer c.mu.RUnlock()
		assert.Equal(t, 30*time.Minute, c.convergeInterval)
	})
}

// h.
func TestFactSchedule_SweepRequestFollowsTheDNAEventOfItsRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		collector := newSlowFactsCollector(t)
		c, hc := newFactClient(t, collector)
		c.observeSweepN = 1
		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		require.Len(t, sentDNA(hc), 1)
		tick := startConvergeTicks(t, c)

		collector.set(collector.complete)
		tick()

		assert.Equal(t, []cpTypes.EventType{cpTypes.EventDNAChanged, cpTypes.EventObserveSweepRequest}, eventTypes(drainEvents(hc.events)))
	})
}

// h.
func TestFactSchedule_SweepRequestWithoutDNACollector(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, hc := newFactClient(t, nil)
		c.observeSweepN = 1
		tick := startConvergeTicks(t, c)

		tick()

		assert.Equal(t, []cpTypes.EventType{cpTypes.EventObserveSweepRequest}, eventTypes(drainEvents(hc.events)))
	})
}

// h and i.
func TestFactSchedule_RunsDuringAWaitingSendLeadToOneSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		collector := newSlowFactsCollector(t)
		collector.slowRead = true
		var reads atomic.Int32
		c, hc := newFactClient(t, collector)
		c.convergeInterval = time.Minute
		c.observeSweepN = 1
		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		require.Len(t, sentDNA(hc), 1)
		collector.onFragments = func() { reads.Add(1) }
		tick := startConvergeTicks(t, c)

		for range 4 {
			tick()
		}
		require.Empty(t, eventTypes(drainEvents(hc.events)), "the send and the sweep wait for the background read")
		require.Zero(t, reads.Load())
		collector.endRun(collector.complete)
		synctest.Wait()

		assert.Equal(t, []cpTypes.EventType{cpTypes.EventDNAChanged, cpTypes.EventObserveSweepRequest}, eventTypes(drainEvents(hc.events)))
		assert.EqualValues(t, 1, reads.Load(), "one read and send for all the runs")
		assert.Equal(t, 1, collector.started(), "no further background read was asked for")
	})
}
