// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Tests of when the facts of the device are read and sent: after each
// convergence run, at the end of each background read, and on a report-only link
// on its own timer. Time is that of a synctest bubble.
package client

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	dna "github.com/cfgis/cfgms/features/steward/dna"
	"github.com/cfgis/cfgms/features/steward/execution"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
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

	memoryReads  atomic.Int32
	factReads    atomic.Int32 // reads of all facts by the client
	packageReads atomic.Int32 // background reads that started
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
	c.host.packageReads.Add(1)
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

// hostDNA joins the real dna.Collector with the module state of a real executor,
// as the steward's adapter does. The executor runs the real `file` module.
//
//duplication:justified cmd/steward/main.go -- dnaCollectorAdapter is in package main, which cannot be imported
type hostDNA struct {
	*dna.Collector
	host     *changeableHost
	executor *execution.Executor // nil when narrowed to host facts
	path     string              // the managed file, and the ID of its fragment

	mu     sync.Mutex
	onRead func()
}

func (h *hostDNA) CollectAttributes(ctx context.Context) (map[string]string, error) {
	attrs := h.RawAttributes(ctx)
	if h.executor != nil {
		maps.Copy(attrs, h.executor.CollectModuleDNAAttributes(ctx))
	}
	return attrs, nil
}

func (h *hostDNA) CollectFragments(ctx context.Context) []*commonpb.Fragment {
	collected, err := h.Collect(ctx)
	if err != nil {
		return nil
	}
	fragments := collected.Fragments
	if h.executor != nil {
		fragments = append(fragments, h.executor.CollectModuleFragments(ctx)...)
	}
	h.host.factReads.Add(1)
	h.mu.Lock()
	hook := h.onRead
	h.onRead = nil
	h.mu.Unlock()
	if hook != nil {
		hook()
	}
	return fragments
}

func (h *hostDNA) HostFactsOnly() DNACollector {
	return &hostDNA{Collector: h.Collector, host: h.host, path: h.path}
}

// onNextRead runs hook in the next read of the facts, after they were read.
func (h *hostDNA) onNextRead(hook func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onRead = hook
}

// setFile writes the managed file on the device.
func (h *hostDNA) setFile(t *testing.T, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(h.path, []byte(content), 0o600))
}

func (h *hostDNA) requireFile(t *testing.T, content string) {
	t.Helper()
	data, err := os.ReadFile(h.path)
	require.NoError(t, err)
	require.Equal(t, content, string(data))
}

// manage gives the client the executor and a held configuration that manages the
// file in drift mode monitor, so a run reads the file and leaves it as it is.
func (h *hostDNA) manage(t *testing.T) func(*TransportClient) {
	return func(c *TransportClient) {
		t.Helper()
		cfg := stewardconfig.StewardConfig{
			Steward: stewardconfig.StewardSettings{ID: "x", DriftMode: stewardconfig.DriftModeMonitor},
			Resources: []stewardconfig.ResourceConfig{{
				Name:   "managed-file",
				Module: "file",
				Config: map[string]interface{}{
					"path":              h.path,
					"content":           "managed",
					"allowed_base_path": filepath.ToSlash(filepath.Dir(h.path)),
				},
			}},
		}
		data, err := yaml.Marshal(cfg)
		require.NoError(t, err)
		c.configExecutor = h.executor
		c.applyConfigSettings(h.executor, &cfg)
		c.lastConfigYAML = data
	}
}

// fileFact returns the content of the managed file as fragments report it, and
// whether they hold the file at all.
func (h *hostDNA) fileFact(fragments []*commonpb.Fragment) (string, bool) {
	for _, f := range fragments {
		if f.GetFragmentId() == h.path {
			return pkgdna.FlattenFragments([]*commonpb.Fragment{f})["content"], true
		}
	}
	return "", false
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
	executor, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	t.Cleanup(func() { executor.Close(context.Background()) })
	path := filepath.ToSlash(filepath.Join(t.TempDir(), "motd"))
	h := &hostDNA{host: host, executor: executor, path: path, Collector: dna.NewCollector(logging.NewNoopLogger(),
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
// read, configures the client and starts the convergence loop.
func startHostRuns(t *testing.T, host *hostDNA, configure ...func(*TransportClient)) (c *TransportClient, hc *heartbeatCapture, tick func()) {
	t.Helper()
	c, hc = newFactClient(t, host)
	require.NoError(t, c.PublishCurrentDNA(t.Context()))
	synctest.Wait()
	for _, fn := range configure {
		fn(c)
	}
	tick = startConvergeTicks(t, c)
	require.NotEmpty(t, sentDNA(hc))
	return c, hc, tick
}

// startManagedRuns is startHostRuns with the managed file, after the first run
// that read it.
func startManagedRuns(t *testing.T, host *hostDNA) (c *TransportClient, hc *heartbeatCapture, tick func()) {
	t.Helper()
	c, hc, tick = startHostRuns(t, host, host.manage(t))
	tick()
	content, held := host.fileFact(eventDNAFragments(t, oneDNA(t, hc)))
	require.True(t, held, "the run read the managed file")
	require.Equal(t, "first", content)
	return c, hc, tick
}

// firstReadDueAtFirstTick sets the converge interval and lets time pass so that
// the first tick is the first moment a second background read is due. The default
// interval between such reads is 30 minutes, less one minute of slack.
func firstReadDueAtFirstTick(interval time.Duration) func(*TransportClient) {
	return func(c *TransportClient) {
		c.convergeInterval = interval
		time.Sleep(29*time.Minute - interval/2)
	}
}

// factsOf returns the facts an event carries.
func factsOf(t *testing.T, event *cpTypes.Event) map[string]string {
	t.Helper()
	return pkgdna.FlattenFragments(eventDNAFragments(t, event))
}

// oneDNA returns the only DNA event sent since the last call.
func oneDNA(t *testing.T, hc *heartbeatCapture) *cpTypes.Event {
	t.Helper()
	events := sentDNA(hc)
	require.Len(t, events, 1)
	return events[0]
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
		c, hc, tick := startManagedRuns(t, host)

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
		content, held := host.fileFact(fragments)
		assert.True(t, held)
		assert.Equal(t, "second", content)
		host.requireFile(t, "second")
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
		"managed file": {"", func(t *testing.T, h *hostDNA) { h.setFile(t, "second") }},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := newHostDNA(t)
				c, hc, tick := startManagedRuns(t, host)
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
				// The managed file has no ID in the table: its ID is its path.
				assert.Equal(t, []string{cmp.Or(tc.fragment, host.path)}, changed)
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
		setup   func(*testing.T, *TransportClient, *hostDNA)
		message string // what shows that the run went this way
		managed bool   // the run reads the managed file
	}{
		"no configuration": {
			setup:   func(*testing.T, *TransportClient, *hostDNA) {},
			message: "No configuration available yet, skipping convergence run",
		},
		"run that ends in an error": {
			setup: func(_ *testing.T, c *TransportClient, _ *hostDNA) {
				c.lastConfigYAML = []byte("steward:\n  id: x\n") // and no executor
			},
			message: "Scheduled convergence failed",
		},
		"run that panics": {
			setup: func(t *testing.T, c *TransportClient, _ *hostDNA) {
				withExecutor(t, c, panicInfoLogger{CapturingLogger: logging.NewCapturingLogger()}, "steward:\n  id: x\n")
			},
			message: "Recovered from panic",
		},
		"run in drift mode monitor": {
			setup: func(t *testing.T, c *TransportClient, host *hostDNA) {
				host.manage(t)(c)
			},
			message: "Convergence run completed",
			managed: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := newHostDNA(t)
				log := logging.NewCapturingLogger()
				_, hc, tick := startHostRuns(t, host, func(c *TransportClient) {
					c.logger = log
					tc.setup(t, c, host)
				})

				host.setFile(t, "second") // drifted from the configuration
				host.host.set("os_version", "2.0")
				host.host.set("windows_feature.Telnet-Client", "enabled")
				tick()

				require.True(t, logged(log, tc.message), "the run did not go the way of this case")
				host.requireFile(t, "second")
				fragments := eventDNAFragments(t, oneDNA(t, hc))
				content, held := host.fileFact(fragments)
				assert.Equal(t, tc.managed, held)
				if tc.managed {
					assert.Equal(t, "second", content)
				}
				facts := pkgdna.FlattenFragments(fragments)
				assert.Equal(t, "2.0", facts["os_version"])
				assert.Equal(t, "enabled", facts["windows_feature.Telnet-Client"], "of the background read")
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
//
// The collector drops a background read that took longer than 5 minutes, so only
// a send that waits less can be followed by the facts of the read it gave up on.
func TestFactSchedule_HungBackgroundReadDoesNotHoldTheRuns(t *testing.T) {
	for name, tc := range map[string]struct {
		wait, limit time.Duration // wait is what is configured, limit what holds
		readEnds    bool          // the read ends in time for the collector to keep it
	}{
		"default wait": {limit: 5 * time.Minute},
		"shorter wait": {wait: 270 * time.Second, limit: 270 * time.Second, readEnds: true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := newHostDNA(t)
				c, hc, tick := startHostRuns(t, host, firstReadDueAtFirstTick(2*time.Minute), func(c *TransportClient) {
					c.observeSweepN = 1000 // only counts the runs here
					c.factTiming.backgroundReadWait = tc.wait
				})
				release := host.host.hold()
				defer release()
				host.host.set("os_version", "2.0")
				host.host.set("windows_feature.Telnet-Client", "enabled")

				tick() // the run at 2m, whose send waits for the read
				tick()
				tick()
				assert.Equal(t, 3, ticksOf(c), "the runs at 4m and 6m are not delayed")
				time.Sleep(tc.limit - 4*time.Minute - 2*time.Second) // 1s before the limit
				synctest.Wait()
				assert.Empty(t, sentDNA(hc))
				time.Sleep(2 * time.Second)
				synctest.Wait()
				facts := factsOf(t, oneDNA(t, hc)) // without the end of the read
				assert.Equal(t, "2.0", facts["os_version"])
				assert.NotContains(t, facts, "windows_feature.Telnet-Client")

				if tc.readEnds {
					release()
					synctest.Wait()
					assert.Equal(t, "enabled", factsOf(t, oneDNA(t, hc))["windows_feature.Telnet-Client"],
						"sent once more when the read ends")
				}
			})
		})
	}
}

// f.
func TestFactSchedule_FirstCompleteEventComesWithTheFirstBackgroundRead(t *testing.T) {
	for name, endedBeforeStart := range map[string]bool{
		"the read ends after the sender started":   false,
		"the read ended before the sender started": true,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := newHostDNA(t)
				host.host.set("windows_feature.Telnet-Client", "enabled")
				release := host.host.hold()
				defer release()
				c, hc := newFactClient(t, host)
				require.NoError(t, c.PublishCurrentDNA(t.Context()))
				assert.NotContains(t, factsOf(t, oneDNA(t, hc)), "windows_feature.Telnet-Client")
				start := time.Now()

				if endedBeforeStart {
					release()
					synctest.Wait()
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				c.StartConvergenceLoop(ctx)
				synctest.Wait()
				if !endedBeforeStart {
					require.Empty(t, sentDNA(hc))
					release()
					synctest.Wait()
				}

				assert.Equal(t, "enabled", factsOf(t, oneDNA(t, hc))["windows_feature.Telnet-Client"])
				assert.Zero(t, time.Since(start), "no tick was needed")
			})
		})
	}
}

// g.
func TestFactSchedule_ReportOnlyLinkSendsOnItsOwnTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		release := host.host.hold()
		defer release()
		c, hc := newFactClient(t, host)
		c.reportOnly.Store(true)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.StartDNAInventoryLoop(ctx)
		synctest.Wait()
		require.Len(t, sentDNA(hc), 1, "the first facts go out at once")
		release()
		synctest.Wait()
		sentDNA(hc) // the facts of the first background read

		host.host.set("os_version", "2.0")
		time.Sleep(30*time.Minute - time.Second)
		synctest.Wait()
		assert.Empty(t, sentDNA(hc))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		assert.Equal(t, "2.0", factsOf(t, oneDNA(t, hc))["os_version"])
	})
}

// g.
func TestFactSchedule_EnterReportOnlyGoesBackToThirtyMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		c, hc := newFactClient(t, host)
		c.convergeInterval = 2 * time.Hour
		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		c.StartConvergenceLoop(ctx)
		synctest.Wait()

		c.EnterReportOnly(ReasonControllerLockedDown, "locked")
		c.setConvergeInterval(time.Minute) // a report-only link keeps its own
		synctest.Wait()
		sentDNA(hc)
		host.host.set("os_version", "2.0")
		time.Sleep(30*time.Minute - time.Second)
		synctest.Wait()
		assert.Empty(t, sentDNA(hc))
		time.Sleep(2 * time.Second)
		synctest.Wait()

		assert.Equal(t, "2.0", factsOf(t, oneDNA(t, hc))["os_version"])
		c.mu.RLock()
		defer c.mu.RUnlock()
		assert.Equal(t, 30*time.Minute, c.convergeInterval)
	})
}

func sweepEveryRun(c *TransportClient) { c.observeSweepN = 1 }

// dnaThenSweep is what one run with a change and a sweep sends.
var dnaThenSweep = []cpTypes.EventType{cpTypes.EventDNAChanged, cpTypes.EventObserveSweepRequest}

// h.
func TestFactSchedule_SweepRequestFollowsTheDNAEventOfItsRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		_, hc, tick := startHostRuns(t, host, sweepEveryRun)

		host.host.set("os_version", "2.0")
		tick()

		assert.Equal(t, dnaThenSweep, eventTypes(drainEvents(hc.events)))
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
		host := newHostDNA(t)
		_, hc, tick := startHostRuns(t, host, firstReadDueAtFirstTick(time.Minute), sweepEveryRun)
		release := host.host.hold()
		defer release()
		host.host.set("os_version", "2.0")
		reads, backgroundReads := host.host.factReads.Load(), host.host.packageReads.Load()

		for range 4 {
			tick()
		}
		require.Empty(t, eventTypes(drainEvents(hc.events)), "the send and the sweep wait for the background read")
		require.Equal(t, reads, host.host.factReads.Load())
		release()
		synctest.Wait()

		assert.Equal(t, dnaThenSweep, eventTypes(drainEvents(hc.events)))
		assert.Equal(t, reads+1, host.host.factReads.Load(), "one read and send for all the runs")
		assert.Equal(t, backgroundReads+1, host.host.packageReads.Load(), "no further background read was asked for")
	})
}

func TestFactSchedule_SweepOfARunThatEndsDuringAReadFollowsItsOwnRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		_, hc, tick := startHostRuns(t, host, sweepEveryRun, func(c *TransportClient) {
			c.convergeInterval = time.Minute
		})
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		host.onNextRead(func() { <-gate })

		host.host.set("os_version", "2.0")
		tick() // the read of this run is held
		host.host.set("os_version", "3.0")
		tick()
		require.Empty(t, eventTypes(drainEvents(hc.events)))
		release()
		synctest.Wait()

		want := append(append([]cpTypes.EventType{}, dnaThenSweep...), dnaThenSweep...)
		assert.Equal(t, want, eventTypes(drainEvents(hc.events)))
	})
}

func TestFactSchedule_ReadThatPanicsDoesNotLoseTheSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		_, hc, tick := startHostRuns(t, host, sweepEveryRun)
		host.onNextRead(func() { panic("read failed") })

		host.host.set("os_version", "2.0")
		tick()

		assert.Equal(t, []cpTypes.EventType{cpTypes.EventObserveSweepRequest}, eventTypes(drainEvents(hc.events)))
		tick()
		assert.Equal(t, dnaThenSweep, eventTypes(drainEvents(hc.events)), "the sender goes on")
	})
}

// slowRunLogger makes the next run that finds no configuration take as long as
// takes says.
type slowRunLogger struct {
	*logging.CapturingLogger
	takes atomic.Int64
}

func (l *slowRunLogger) Info(msg string, keysAndValues ...interface{}) {
	if msg == "No configuration available yet, skipping convergence run" {
		time.Sleep(time.Duration(l.takes.Swap(0)))
	}
	l.CapturingLogger.Info(msg, keysAndValues...)
}

func TestFactSchedule_LongRunDoesNotCostTheNextOneItsBackgroundRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		log := &slowRunLogger{CapturingLogger: logging.NewCapturingLogger()}
		_, hc, tick := startHostRuns(t, host, func(c *TransportClient) { c.logger = log })
		log.takes.Store(int64(5 * time.Minute))

		host.host.set("windows_feature.Telnet-Client", "enabled")
		tick() // the run at 30m, which ends at 35m
		require.Empty(t, sentDNA(hc), "the run is still going")
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		assert.Equal(t, "enabled", factsOf(t, oneDNA(t, hc))["windows_feature.Telnet-Client"])

		host.host.set("windows_feature.Telnet-Client", "disabled")
		time.Sleep(25 * time.Minute) // the run at 60m
		synctest.Wait()
		assert.Equal(t, "disabled", factsOf(t, oneDNA(t, hc))["windows_feature.Telnet-Client"])
	})
}

// The background read is not due at the tick of the run, and is due at its end.
func TestFactSchedule_ReadThatBecomesDueDuringARunIsInItsMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		log := &slowRunLogger{CapturingLogger: logging.NewCapturingLogger()}
		_, hc, tick := startHostRuns(t, host, func(c *TransportClient) {
			c.logger = log
			c.convergeInterval = 28 * time.Minute
		})
		log.takes.Store(int64(3 * time.Minute))

		host.host.set("os_version", "next") // read at once
		host.host.set("windows_feature.Telnet-Client", "enabled")
		tick()
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		facts := factsOf(t, oneDNA(t, hc))
		assert.Equal(t, "next", facts["os_version"])
		assert.Equal(t, "enabled", facts["windows_feature.Telnet-Client"])
	})
}

func TestFactSchedule_ReportOnlyBeforeTheConvergenceLoopStarts(t *testing.T) {
	for name, inventoryRuns := range map[string]bool{
		"no inventory loop yet":    false,
		"the inventory loop is on": true,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := newHostDNA(t)
				host.host.set("windows_feature.Telnet-Client", "enabled")
				release := host.host.hold()
				defer release()
				c, hc := newFactClient(t, host)
				log := logging.NewCapturingLogger()
				c.logger = log
				c.lastConfigYAML = []byte("steward:\n  id: x\n")
				c.reportOnly.Store(true)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()

				if inventoryRuns {
					c.StartDNAInventoryLoop(ctx)
				}
				c.StartConvergenceLoop(ctx)
				synctest.Wait()
				require.Len(t, sentDNA(hc), 1, "the facts go out at once")
				require.EqualValues(t, 1, host.host.factReads.Load(), "one loop reads")
				release()
				synctest.Wait()
				require.Len(t, sentDNA(hc), 1)
				time.Sleep(time.Second)

				for _, version := range []string{"2.0", "3.0"} {
					host.host.set("os_version", version)
					reads := host.host.factReads.Load()
					time.Sleep(30 * time.Minute)
					synctest.Wait()
					assert.Equal(t, version, factsOf(t, oneDNA(t, hc))["os_version"])
					assert.Equal(t, reads+1, host.host.factReads.Load(), "one loop reads")
				}
				assert.False(t, logged(log, "Scheduled convergence triggered"), "nothing is converged")
			})
		})
	}
}

func TestFactSchedule_ReportOnlyDuringACollectionDropsIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		c, hc, tick := startManagedRuns(t, host)
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		host.onNextRead(func() { <-gate })
		host.setFile(t, "second")
		host.host.set("os_version", "2.0")
		tick()
		held := storedRoot(c)

		c.EnterReportOnly(ReasonControllerLockedDown, "locked")
		release()
		synctest.Wait()
		assert.Empty(t, sentDNA(hc))
		assert.Equal(t, held, storedRoot(c))

		tick()
		requireHostFactsOnly(t, host, oneDNA(t, hc), "2.0")
	})
}

// requireHostFactsOnly checks that event carries the host facts with osVersion
// and no managed file.
func requireHostFactsOnly(t *testing.T, host *hostDNA, event *cpTypes.Event, osVersion string) {
	t.Helper()
	fragments := eventDNAFragments(t, event)
	assert.Equal(t, osVersion, pkgdna.FlattenFragments(fragments)["os_version"])
	_, held := host.fileFact(fragments)
	assert.False(t, held, "module state left a report-only client")
}

// readManagedFile returns a client whose executor has read the managed file in a
// run, so that every full collection holds it.
func readManagedFile(t *testing.T, host *hostDNA) (*TransportClient, *heartbeatCapture) {
	t.Helper()
	c, hc := newFactClient(t, host)
	host.manage(t)(c)
	require.NoError(t, c.TriggerConvergence(t.Context()))
	_, held := host.fileFact(host.CollectFragments(t.Context()))
	require.True(t, held)
	return c, hc
}

// A caller can have taken the collector before the client became report-only.
func TestFactSchedule_ReportOnlyNarrowsACollectorTakenBefore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		c, hc := readManagedFile(t, host)
		c.reportOnly.Store(true)

		require.NoError(t, c.collectAndPublishDNA(t.Context(), host))

		requireHostFactsOnly(t, host, oneDNA(t, hc), "1.0")
		synctest.Wait()
	})
}

func TestFactSchedule_ReportOnlyWhileASweepIsDueRequestsNone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		c, hc, tick := startHostRuns(t, host, sweepEveryRun)
		gate := make(chan struct{})
		release := sync.OnceFunc(func() { close(gate) })
		defer release()
		host.onNextRead(func() { <-gate })
		tick() // the sweep of this run waits for its read
		require.Empty(t, eventTypes(drainEvents(hc.events)))

		c.EnterReportOnly(ReasonControllerLockedDown, "locked")
		release()
		synctest.Wait()
		tick()

		assert.NotContains(t, eventTypes(drainEvents(hc.events)), cpTypes.EventObserveSweepRequest)
	})
}

func TestFactSchedule_ReportOnlyBetweenStoreAndPublishSendsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		c, hc := readManagedFile(t, host)
		drainEvents(hc.events) // the status of the run
		attrs, err := c.collectCurrentDNA(t.Context(), host)
		require.NoError(t, err)

		c.EnterReportOnly(ReasonControllerLockedDown, "locked")
		err = c.PublishDNAUpdate(t.Context(), attrs, "", "")

		require.ErrorIs(t, err, errBecameReportOnly)
		assert.Empty(t, sentDNA(hc))
		assert.Zero(t, c.offlineQueue.Len())

		require.NoError(t, c.PublishCurrentDNA(t.Context()))
		requireHostFactsOnly(t, host, oneDNA(t, hc), "1.0")
		synctest.Wait()
	})
}

// The offline queue takes what the controller does not, so a publish fails only
// without one.
func TestFactSchedule_FailedPublishIsSentByTheNextRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		host := newHostDNA(t)
		log := logging.NewCapturingLogger()
		c, hc, tick := startHostRuns(t, host, func(c *TransportClient) { c.logger = log })
		use := func(cp controlplaneInterfaces.ControlPlaneProvider) {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.controlPlane, c.offlineQueue = cp, nil
		}

		use(&failingControlPlane{publishErr: errors.New("unreachable")})
		host.host.set("os_version", "2.0")
		tick()
		require.True(t, logged(log, "Device facts not sent; the next read sends them"))

		use(hc)
		tick() // no fact changed since
		assert.Equal(t, "2.0", factsOf(t, oneDNA(t, hc))["os_version"])
	})
}
