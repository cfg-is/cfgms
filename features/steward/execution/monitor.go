// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package execution

import (
	"context"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/steward/config"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
)

// monitorQueueCapacity is the maximum number of ChangeEvents the fan-in channel
// can buffer. When full, events are shed to the next scheduled convergence pass.
const monitorQueueCapacity = 64

// clusterFragmentIDPrefix marks the resourceIDs whose fragments have a live
// controller-side consumer (clusterregistry.BuildRegistry parses cluster:*
// fragments on every cluster API read). Used to order fragment emission so a
// steward at the fragment budget never drops a cluster fragment in favour of an
// arbitrary file/service resource.
const clusterFragmentIDPrefix = "cluster:"

// Steward-side bounds on what CollectModuleFragments emits.
//
// CollectModuleFragments emits one fragment per convergence-touched resource
// (Issue #3333), and nothing steward-side bounds how many resources a cfg
// declares. The controller's ingest validation rejects the ENTIRE DNA snapshot —
// not the offending fragment — once a steward exceeds its bounds
// (features/controller/transport/dna_handler.go: maxDNATransferFragments = 1024,
// maxDNAFragmentBytes = 1 MB per marshalled fragment), so an unbounded producer
// black-holes every full DNA sync from a large steward rather than degrading.
// These bounds keep the producer inside the ingest envelope by construction.
//
// Bounding here loses no state today: every resource is still published in full
// through the flat CollectModuleDNAAttributes carrier, which these fragments
// duplicate.
const (
	// maxModuleFragments caps how many fragments one CollectModuleFragments call
	// emits. Half of the controller's 1024-fragment per-snapshot cap: module
	// fragments share that snapshot budget with the host:* fragments
	// PartitionHostFacts produces, so the module producer takes half and leaves
	// half as headroom.
	maxModuleFragments = 512

	// maxModuleFragmentCanonicalBytes caps a single fragment's canonical payload.
	// The controller bounds one marshalled Fragment at 1 MB; 512 KB of canonical
	// bytes leaves room for the proto envelope (fragment ID, authority, 32-byte
	// hash, field framing) and is an order of magnitude above the largest
	// realistic module state.
	maxModuleFragmentCanonicalBytes = 512 * 1024
)

// monitorEntry pairs a module's Monitor with its resource configuration.
// Used to fan-in ChangeEvents and dispatch targeted reconciles.
type monitorEntry struct {
	resourceID string
	resource   config.ResourceConfig
	monitor    modules.Monitor
}

// maxTargetedReconcileFailures bounds how many consecutive failing targeted
// reconciles runTargetedReconcile will dispatch for one resourceID before it
// stops trying (Issue #3876). Without a ceiling, a persistently-failing
// reconcile (e.g. a module error on every Set) retries every time its monitor
// re-signals — observed live as ~11-second-cadence New-VM attempts running for
// over 20 minutes, allocating a fresh Hyper-V VM ID each time — with no backoff
// and no way for an operator to stop it short of a steward service restart. The
// count resets whenever StartMonitors rebuilds monitorEntries (Issue #3876
// desired-state bullet 4): pushing a corrected config is a full engine restart
// (stopMonitorEngine runs before the new entries are retained), so recovery
// needs no service restart.
const maxTargetedReconcileFailures = 5

// resourceDeclaredAbsent reports whether resource's own desired config declares
// state: absent. Used by runTargetedReconcile (Issue #3876) to refuse the create
// path for a resource whose last declared state was absent — the specific
// defect observed live: an orphaned/stale monitor entry retried New-VM against a
// VM that had already been torn down, because nothing stopped a reconcile from
// running against a resource whose OWN declared state says it should not exist.
// Only the literal string "absent" qualifies — an empty/missing state field
// means "module default", not "declared absent", and must still reconcile
// normally.
func resourceDeclaredAbsent(resource config.ResourceConfig) bool {
	state, _ := resource.Config["state"].(string)
	return state == "absent"
}

// bundleNameFromModuleRef extracts the module bundle name from a module reference.
// "hyperv.vm" → "hyperv"; "file" → "file".
func bundleNameFromModuleRef(moduleRef string) string {
	if idx := strings.IndexByte(moduleRef, '.'); idx >= 0 {
		return moduleRef[:idx]
	}
	return moduleRef
}

// monitorFields holds the monitor-engine state added to Executor (Issue #2435).
// Separated into a struct purely for readability; Executor embeds these fields inline.
type monitorFields struct {
	// monitorMu guards monitorEntries and monitorStop so StartMonitors and
	// StopMonitors can coordinate without holding the executor's main RWMutex.
	monitorMu      sync.Mutex
	monitorEntries []monitorEntry
	monitorStop    chan struct{} // closed by StopMonitors; recreated by StartMonitors
	monitorWg      sync.WaitGroup

	// monitorStateMu guards monitorState and monitorStateObserver.
	monitorStateMu       sync.Mutex
	monitorState         map[string]*monitorSnapshot
	monitorStateObserver func(resourceID string)

	// monitorDebounceWindow is the per-resource debounce interval (default 1500ms).
	// Overridden by SetMonitorDebounceWindow for tests.
	monitorDebounceWindow time.Duration

	// monitorFanInCap overrides the fan-in channel capacity when non-zero.
	// Tests set a small value to guarantee queue overflow without relying on timing.
	monitorFanInCap int

	// monitorReconcileObserver is called after a targeted reconcile applies changes.
	// Standalone mode wires in DNA refresh + counter increment; controller mode leaves nil.
	monitorReconcileObserver func(ctx context.Context, resourceID string)

	// moduleState tells the owner of the executor that module state may have changed.
	moduleState moduleStateNotifier

	// monitorFailures tracks consecutive targeted-reconcile failures per
	// resourceID (Issue #3876), guarded by monitorMu. A resourceID absent from
	// the map has no recorded failures. Reset in full whenever stopMonitorEngine
	// runs — including the stop-then-restart StartMonitors performs on every
	// call — so a fresh config (even redeclaring the same resourceID) gets a
	// clean failure budget rather than inheriting one from before the push.
	monitorFailures map[string]int
}

// SetMonitorReconcileObserver registers a callback invoked by the monitor engine
// after a targeted reconcile applies changes (ChangesApplied is true). Standalone
// mode wires this to detectUnmanagedDNADrift + counter increment; controller mode
// leaves it nil. Pass nil to clear the observer.
func (e *Executor) SetMonitorReconcileObserver(fn func(ctx context.Context, resourceID string)) {
	e.monitorMu.Lock()
	e.monitorReconcileObserver = fn
	e.monitorMu.Unlock()
}

// moduleStateNotifier calls fn on a goroutine of its own, so a slow fn never holds
// up the monitor engine. Calls that come while fn runs lead to one more call.
type moduleStateNotifier struct {
	mu      sync.Mutex
	fn      func()
	running bool
	pending bool
}

func (n *moduleStateNotifier) notify() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fn == nil {
		return
	}
	if n.running {
		n.pending = true
		return
	}
	n.running = true
	go n.run(n.fn)
}

func (n *moduleStateNotifier) run(fn func()) {
	for {
		fn()
		n.mu.Lock()
		if !n.pending {
			n.running = false
			n.mu.Unlock()
			return
		}
		n.pending = false
		n.mu.Unlock()
	}
}

// SetModuleStateObserver registers fn, which is called when a change on the device can
// have changed the result of CollectModuleFragments between two convergence passes:
// after a targeted reconcile, whatever its result, after a follow-up read that
// recorded another state, and after a change event was cached, also one for a resource
// that no configuration declares. A resource that leaves monitoring is no such
// change. fn gets no value and may be called when nothing changed. Several changes can
// lead to one call. fn runs on a goroutine of its own. Call before StartMonitors.
func (e *Executor) SetModuleStateObserver(fn func()) {
	e.moduleState.mu.Lock()
	e.moduleState.fn = fn
	e.moduleState.mu.Unlock()
}

// SetMonitorDebounceWindow overrides the debounce window for tests.
// Call before StartMonitors; has no effect on a running engine.
func (e *Executor) SetMonitorDebounceWindow(d time.Duration) {
	e.monitorMu.Lock()
	e.monitorDebounceWindow = d
	e.monitorMu.Unlock()
}

// SetMonitorStateObserver registers a callback invoked synchronously,
// immediately after cacheMonitorState applies a ChangeEvent's snapshot to
// monitorState for the given resourceID — i.e. once
// CollectModuleDNAAttributes / CollectModuleFragments are guaranteed to
// reflect that event. This fires on the debounce-independent cache-write
// path (a module's ChangeEvent is cached as soon as the fan-in goroutine
// reads it, before the debounced targeted reconcile runs), so callers that
// need to know "the change has landed" can wait on this instead of polling
// CollectModuleDNAAttributes with a wall-clock timeout. Pass nil to clear.
// Safe to call at any time; guarded by monitorStateMu.
func (e *Executor) SetMonitorStateObserver(fn func(resourceID string)) {
	e.monitorStateMu.Lock()
	e.monitorStateObserver = fn
	e.monitorStateMu.Unlock()
}

// SetMonitorFanInCap overrides the fan-in channel capacity for tests.
// Call before StartMonitors; has no effect on a running engine.
func (e *Executor) SetMonitorFanInCap(cap int) {
	e.monitorMu.Lock()
	e.monitorFanInCap = cap
	e.monitorMu.Unlock()
}

// StartMonitors iterates the provided resources, loads each module from the
// factory, type-asserts modules.Monitor, and calls Monitor(ctx, resourceID,
// desired) for each module that implements the interface. A fan-in goroutine
// forwards all ChangeEvents to a single dispatch loop that calls
// runTargetedReconcile on the affected resource.
//
// Any previously-running monitor engine is stopped (all goroutines and module
// instances closed) before the new one starts — a full stop+restart, no
// incremental diffing. This is safe because factory.ModuleFactory caches
// instances: calling Monitor() on an already-monitoring instance without an
// intervening Close() is undefined/leaky.
//
// Modules that do not implement Monitor are silently skipped — they fall back
// to the scheduled convergence interval.
func (e *Executor) StartMonitors(ctx context.Context, resources []config.ResourceConfig) error {
	if e.closed.Load() {
		return nil
	}
	// Stop any previously-running engine first. Full stop+restart — no diff.
	e.stopMonitorEngine()

	var entries []monitorEntry

	for _, resource := range resources {
		if entry, ok := e.startMonitor(ctx, resource); ok {
			entries = append(entries, entry)
		}
	}

	if len(entries) == 0 {
		return nil
	}

	e.monitorMu.Lock()
	e.monitorEntries = entries
	stopCh := make(chan struct{})
	e.monitorStop = stopCh
	debounce := e.monitorDebounceWindow
	fanInCap := e.monitorFanInCap
	e.monitorMu.Unlock()

	if debounce <= 0 {
		debounce = 1500 * time.Millisecond
	}

	// Fan-in: one forwarding goroutine per monitor; all send to fanIn.
	// fanIn is bounded; excess events are shed to the next scheduled convergence
	// pass (non-blocking drop with Warn log).
	cap := monitorQueueCapacity
	if fanInCap > 0 {
		cap = fanInCap
	}
	fanIn := make(chan modules.ChangeEvent, cap)

	for _, entry := range entries {
		ch := entry.monitor.Changes()
		e.monitorWg.Add(1)
		go func(ch <-chan modules.ChangeEvent) {
			defer e.monitorWg.Done()
			// seen tracks every resourceID this goroutine cached state for,
			// so all of them are evicted when monitoring stops.
			seen := make(map[string]struct{})
			defer func() { e.evictMonitorState(seen) }()
			for {
				select {
				case evt, ok := <-ch:
					if !ok {
						return
					}
					// Cache the latest observed state BEFORE the non-blocking
					// send, so even a shed event still refreshes the module
					// DNA snapshot (Issue #2423).
					// The same goes for the follow-up reads.
					if e.recordEvent(evt) {
						seen[evt.ResourceID] = struct{}{}
					}
					// Non-blocking send: if the queue is full, shed this event.
					select {
					case fanIn <- evt:
					default:
						e.logger.Warn("Monitor event queue full, event shed to scheduled poll",
							"resource_id", logging.SanitizeLogValue(evt.ResourceID))
					}
				case <-ctx.Done():
					return
				case <-stopCh:
					return
				}
			}
		}(ch)
	}

	e.monitorWg.Add(1)
	go func() {
		defer e.monitorWg.Done()
		e.monitorEventLoop(ctx, fanIn, stopCh, debounce)
	}()

	// Close can fall between the check above and the start.
	if e.closed.Load() {
		e.stopMonitorEngine()
	}
	return nil
}

// startMonitor starts the monitor of resource's module. It returns false when
// the module does not load, is no Monitor or does not start monitoring.
func (e *Executor) startMonitor(ctx context.Context, resource config.ResourceConfig) (monitorEntry, bool) {
	mod, err := e.factory.LoadModule(bundleNameFromModuleRef(resource.Module))
	if err != nil || mod == nil {
		return monitorEntry{}, false
	}

	mon, ok := mod.(modules.Monitor)
	if !ok {
		return monitorEntry{}, false
	}

	resourceID := e.GetResourceID(resource)
	desired := NewConfigState(resource.Config)

	if err := mon.Monitor(ctx, resourceID, desired); err != nil {
		// err is module-supplied text — sanitize it, not just the ID.
		e.logger.Warn("Failed to start module monitor",
			"resource", logging.SanitizeLogValue(resource.Name),
			"resource_id", logging.SanitizeLogValue(resourceID),
			"error", logging.SanitizeLogValue(err.Error()))
		return monitorEntry{}, false
	}

	return monitorEntry{
		resourceID: resourceID,
		resource:   resource,
		monitor:    mon,
	}, true
}

// StopMonitors stops the running monitor engine: closes all goroutines, waits
// for them to exit, closes all monitor instances, and clears state. Idempotent
// — safe to call when no engine is running.
func (e *Executor) StopMonitors() {
	e.stopMonitorEngine()
}

// stopMonitorEngine is the internal implementation shared by StartMonitors
// (before re-starting) and StopMonitors (public teardown).
func (e *Executor) stopMonitorEngine() {
	e.monitorMu.Lock()
	stopCh := e.monitorStop
	entries := e.monitorEntries
	e.monitorStop = nil
	e.monitorEntries = nil
	e.monitorFailures = nil
	// Under the lock: who finds no entries must also find the engine stopped.
	if stopCh != nil {
		close(stopCh)
	}
	e.monitorMu.Unlock()

	// Wait for all fan-in and event-loop goroutines to exit before closing
	// monitor instances — no further ChangeEvents will be produced after Close().
	e.monitorWg.Wait()

	// Close all monitor instances (releases OS-level watchers).
	for _, entry := range entries {
		if err := entry.monitor.Close(); err != nil {
			e.logger.Warn("Failed to close monitor",
				"resource_id", logging.SanitizeLogValue(entry.resourceID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}

	// Clear cached state so CollectModuleDNAAttributes returns empty after stop.
	e.monitorStateMu.Lock()
	e.monitorState = nil
	e.monitorStateMu.Unlock()
}

// monitorEventLoop reads ChangeEvents from the fan-in channel and dispatches
// debounced targeted reconciles. Multiple events for the same resourceID within
// the debounce window are coalesced into a single runTargetedReconcile call. It also
// does the follow-up reads of the events (followUpDelays).
// Exits when ctx is cancelled or stopCh is closed.
func (e *Executor) monitorEventLoop(ctx context.Context, events <-chan modules.ChangeEvent, stopCh <-chan struct{}, debounce time.Duration) {
	// fireCh receives debounced resourceIDs after their timer window elapses.
	fireCh := make(chan string, 16)
	pending := make(map[string]*time.Timer)
	// afterFuncWg tracks in-flight AfterFunc goroutines so monitorEventLoop
	// does not return until every timer callback has exited (goroutine-leak guard).
	var afterFuncWg sync.WaitGroup

	defer func() {
		// Stop pending timers; if t.Stop() returns true the goroutine never ran,
		// so call Done() ourselves to balance the Add(1).
		for _, t := range pending {
			if t.Stop() {
				afterFuncWg.Done()
			}
		}
		afterFuncWg.Wait()
	}()

	followUp := time.NewTimer(0)
	defer followUp.Stop()
	for {
		e.armFollowUp(followUp)
		select {
		case <-ctx.Done():
			return
		case <-stopCh:
			return
		case <-followUp.C:
			e.runDueFollowUp(ctx, stopCh, len(events)+len(fireCh))
		case evt, ok := <-events:
			if !ok {
				return
			}
			e.logger.Info("Monitor change event received",
				"resource_id", logging.SanitizeLogValue(evt.ResourceID),
				"change_type", fmt.Sprintf("%d", evt.ChangeType))
			resourceID := evt.ResourceID
			if _, exists := pending[resourceID]; !exists {
				afterFuncWg.Add(1)
				pending[resourceID] = time.AfterFunc(debounce, func() {
					defer afterFuncWg.Done()
					sendUnlessStopped(ctx, stopCh, fireCh, resourceID)
				})
			}
			// Duplicate events within the window are coalesced — the existing
			// timer fires once after the debounce window elapses.
		case resourceID := <-fireCh:
			delete(pending, resourceID)
			e.runTargetedReconcile(ctx, stopCh, resourceID)
		}
	}
}

func sendUnlessStopped(ctx context.Context, stopCh <-chan struct{}, to chan<- string, resourceID string) {
	select {
	case to <- resourceID:
	case <-ctx.Done():
	case <-stopCh:
	}
}

// monitorSnapshot holds the Details of one ChangeEvent. Each event gets a new one.
type monitorSnapshot struct{ fields map[string]interface{} }

func (e *Executor) monitorSnapshotOf(resourceID string) *monitorSnapshot {
	e.monitorStateMu.Lock()
	defer e.monitorStateMu.Unlock()
	return e.monitorState[resourceID]
}

// executeInPass is ExecuteResource for a pass over the whole configuration. A state
// that the pass read replaces the event that came before it. A targeted reconcile does
// this only after a Set that succeeded: it reads so soon after the event that the
// module may still report the state before the change.
func (e *Executor) executeInPass(ctx context.Context, resource config.ResourceConfig) ResourceResult {
	resourceID := e.GetResourceID(resource)
	before, lastRead := e.monitorSnapshotOf(resourceID), e.moduleDNA.lastRead(resourceID)
	result := e.ExecuteResource(ctx, resource)
	if e.moduleDNA.lastRead(resourceID) != lastRead {
		e.dropReconciledDetails(resourceID, before)
	}
	return result
}

// dropReconciledDetails removes the fields that a reconcile has read again from the
// event that came before it, so that the state after the reconcile shows. A later
// event stays whole, and so does a field that only the event reports.
func (e *Executor) dropReconciledDetails(resourceID string, before *monitorSnapshot) {
	if before == nil || e.moduleDNA == nil {
		return
	}
	recorded, _ := e.moduleDNA.collectAll()
	e.monitorStateMu.Lock()
	defer e.monitorStateMu.Unlock()
	if e.monitorState[resourceID] != before {
		return
	}
	maps.DeleteFunc(before.fields, func(field string, _ interface{}) bool {
		_, read := recorded[resourceID][field]
		return read
	})
}

// recordEvent keeps what an event says: its state, or, when it has none, that the
// resource must be read again. It returns true when a state was cached.
func (e *Executor) recordEvent(evt modules.ChangeEvent) bool {
	if evt.Details == nil {
		e.moduleDNA.scheduleFollowUps(evt.ResourceID, time.Now())
		return false
	}
	return e.cacheMonitorState(evt)
}

// cacheMonitorState stores the latest ChangeEvent Details snapshot for a
// resourceID (Issue #2423). Returns true when a snapshot was cached.
// Nil Details or an empty ResourceID cache nothing.
func (e *Executor) cacheMonitorState(evt modules.ChangeEvent) bool {
	if evt.ResourceID == "" || evt.Details == nil {
		return false
	}
	snap := evt.Details.AsMap()
	if snap == nil {
		return false
	}
	// Shallow-copy so a module mutating the map it returned cannot race the flattener.
	copied := make(map[string]interface{}, len(snap))
	for k, v := range snap {
		copied[k] = v
	}
	e.monitorStateMu.Lock()
	if e.monitorState == nil {
		e.monitorState = make(map[string]*monitorSnapshot)
	}
	e.monitorState[evt.ResourceID] = &monitorSnapshot{fields: copied}
	observer := e.monitorStateObserver
	e.monitorStateMu.Unlock()

	if observer != nil {
		observer(evt.ResourceID)
	}
	e.moduleState.notify()
	return true
}

// evictMonitorState removes the given resourceIDs from the module-DNA cache.
// Called when a fan-in goroutine exits so a resource that leaves monitoring
// disappears from CollectModuleDNAAttributes — the missing key becomes the
// "this is gone" signal on the next PublishDNAUpdate delta.
func (e *Executor) evictMonitorState(resourceIDs map[string]struct{}) {
	if len(resourceIDs) == 0 {
		return
	}
	e.monitorStateMu.Lock()
	for id := range resourceIDs {
		delete(e.monitorState, id)
	}
	e.monitorStateMu.Unlock()
}

// ModuleDNASnapshot is a process-stable store of each managed resource's last
// observed state (AsMap) and module bundle authority, keyed by resourceID. It
// is shared across Executor instances so module DNA survives executor
// re-initialization on reconnect (#2520): InitializeConfigExecutor replaces the
// Executor on every connect, and a per-Executor snapshot would be lost each
// time — the client owns ONE snapshot and passes it into every Executor it
// builds. Safe for concurrent use.
type ModuleDNASnapshot struct {
	mu        sync.Mutex
	snap      map[string]map[string]interface{}
	authority map[string]string // resourceID → module bundle name
	reads     uint64            // counts the calls of set
	readOf    map[string]uint64 // resourceID → reads at its last set

	// followUps holds when a resource is read again after a change event, in order
	// and never empty. It is here so that a restart of the monitors or a new
	// Executor keeps it.
	followUps map[string][]time.Time
}

// NewModuleDNASnapshot returns an empty shared module-DNA store.
func NewModuleDNASnapshot() *ModuleDNASnapshot {
	return &ModuleDNASnapshot{
		snap:      make(map[string]map[string]interface{}),
		authority: make(map[string]string),
		readOf:    make(map[string]uint64),
		followUps: make(map[string][]time.Time),
	}
}

func (s *ModuleDNASnapshot) set(resourceID, bundleName string, attrs map[string]interface{}) {
	s.mu.Lock()
	s.snap[resourceID] = attrs
	s.reads++
	s.readOf[resourceID] = s.reads
	if bundleName != "" {
		s.authority[resourceID] = bundleName
	}
	s.mu.Unlock()
}

func (s *ModuleDNASnapshot) prune(keep map[string]struct{}) {
	s.mu.Lock()
	for id := range s.followUps {
		if _, ok := keep[id]; !ok {
			delete(s.followUps, id)
		}
	}
	for id := range s.snap {
		if _, ok := keep[id]; !ok {
			delete(s.snap, id)
			delete(s.authority, id)
			delete(s.readOf, id)
		}
	}
	s.mu.Unlock()
}

// lastRead returns a number that changes with each recorded read of the resource.
func (s *ModuleDNASnapshot) lastRead(resourceID string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readOf[resourceID]
}

// collect flattens every stored resource's fields into out under the DNA key
// convention "<resourceID>.<field>".
func (s *ModuleDNASnapshot) collect(out map[string]string) {
	s.mu.Lock()
	for resourceID, fields := range s.snap {
		for field, v := range fields {
			flattenDNAValue(resourceID+"."+field, v, out)
		}
	}
	s.mu.Unlock()
}

// collectAll returns copies of all stored snapshots and their recorded
// authorities under a single lock to prevent races between concurrent set and
// collect calls. Used by CollectModuleFragments to build the two-source union
// without holding the lock during fragment canonicalization.
func (s *ModuleDNASnapshot) collectAll() (snaps map[string]map[string]interface{}, authorities map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snaps = make(map[string]map[string]interface{}, len(s.snap))
	for id, fields := range s.snap {
		snaps[id] = fields
	}
	authorities = make(map[string]string, len(s.authority))
	for id, auth := range s.authority {
		authorities[id] = auth
	}
	return snaps, authorities
}

// cacheModuleDNAState records a managed resource's observed state (AsMap) and
// module bundle authority into the shared module-DNA snapshot, keyed by
// resourceID. Called after each successful convergence / targeted-reconcile Get
// (executor.ExecuteResource) so a STABLE resource still contributes module DNA
// between change-events — the steady-state source for #2520 mechanism 1 — and
// again with the verification read after a Set, so a changed resource is not
// published with its pre-Set state. No extra module call: it reuses the reads the
// Get→Compare→Set→Verify cycle already performs. The bundleName is stored
// alongside the state so CollectModuleFragments can resolve authority for
// steady-state-only resources (#3333).
func (e *Executor) cacheModuleDNAState(resourceID, bundleName string, state modules.ConfigState) {
	if resourceID == "" || state == nil || e.moduleDNA == nil {
		return
	}
	snap := state.AsMap()
	if snap == nil {
		return
	}
	// Shallow-copy so a module mutating the map it returned cannot race the reader.
	copied := make(map[string]interface{}, len(snap))
	for k, v := range snap {
		copied[k] = v
	}
	e.moduleDNA.set(resourceID, bundleName, copied)
}

// pruneModuleDNAState drops shared-snapshot entries whose resourceID is not in
// keep, so a resource removed from the config disappears from module DNA on the
// next full convergence pass (ExecuteConfiguration). Targeted single-resource
// reconciles never call this — only the full pass knows the complete resource set.
func (e *Executor) pruneModuleDNAState(keep map[string]struct{}) {
	if e.moduleDNA == nil {
		return
	}
	e.moduleDNA.prune(keep)
}

// CollectModuleDNAAttributes returns a flattened, namespaced snapshot of every
// managed module resource's latest observed state (Issue #2423, #2520).
//
// Two sources are unioned:
//   - the shared moduleDNA snapshot: the convergence/targeted-reconcile Get result
//     for every managed resource — the STEADY-STATE source, present even when
//     nothing has changed and surviving executor re-init on reconnect.
//   - monitorState: the monitor change-event cache — a fresher per-change overlay
//     (e.g. cluster status carried on the event before the triggered reconcile's
//     Get lands). On key collision the monitor value wins as the more recent.
//
// Key convention:
//   - every key is "<resourceID>.<field>" with the resourceID verbatim
//   - nested map keys join with "." → "cluster:cfg-lab.resource_owner.web-01"
//   - slice values join with ","   → "CFG-70-02,CFG-AB-02"
//   - any other value stringifies via fmt.Sprintf("%v", v)
func (e *Executor) CollectModuleDNAAttributes(_ context.Context) map[string]string {
	out := make(map[string]string)
	// Steady-state snapshot first (covers all managed resources)...
	if e.moduleDNA != nil {
		e.moduleDNA.collect(out)
	}
	// ...then overlay fresher monitor change-event deltas.
	e.monitorStateMu.Lock()
	for resourceID, snap := range e.monitorState {
		for field, v := range snap.fields {
			flattenDNAValue(resourceID+"."+field, v, out)
		}
	}
	e.monitorStateMu.Unlock()
	return out
}

// RunTargetedReconcile is the exported entry point for targeted reconcile
// dispatch, called by tests that need to exercise the reconcile path directly
// without going through the async event loop (e.g. to test the "unmanaged
// resource" early-exit without starting monitors). A never-closed stop channel
// is used so the function never exits early via the shutdown path.
func (e *Executor) RunTargetedReconcile(ctx context.Context, resourceID string) {
	neverStop := make(chan struct{})
	e.runTargetedReconcile(ctx, neverStop, resourceID)
}

// runTargetedReconcile finds the monitorEntry whose resourceID matches and calls
// ExecuteResource for it. The ChangeEvent that triggered this call is a hint only
// — current state is read via module.Get() and desired state comes from the
// retained monitorEntry's ResourceConfig, never from the event.
//
// If resourceID is not in the retained entries (unmanaged resource), the call is
// a no-op. Both ctx.Done() and stopCh are checked before the reconcile so a
// shutdown mid-dispatch exits cleanly without calling Set after Close().
//
// Two guards run before ExecuteResource is called (Issue #3876), both aimed at
// the same observed defect — a monitor-driven reconcile hammering a module
// indefinitely:
//
//   - A resource whose retained desired state is literally "absent" never
//     reconciles here at all. A monitor firing against a resource declared
//     absent has nothing legitimate to converge toward — the create path is
//     exactly what must never run for it — so scheduled convergence (which
//     reads the current, non-stale config on every pass) is left to handle any
//     eventual deletion instead.
//   - A resourceID that has already failed maxTargetedReconcileFailures times
//     in a row is skipped without calling ExecuteResource again. This is the
//     bounded-retry-with-backoff AC: an operator recovers by pushing a
//     corrected config (StartMonitors resets the counter), not by restarting
//     the steward service.
//
// An optional monitorReconcileObserver is called when ChangesApplied is true;
// standalone mode registers DNA refresh logic there (Issue #2435).
func (e *Executor) runTargetedReconcile(ctx context.Context, stopCh <-chan struct{}, resourceID string) {
	e.reconcileMonitored(ctx, stopCh, resourceID, true)
}

// reconcileMonitored is runTargetedReconcile. It reports whether ExecuteResource ran.
// countFailure false leaves a failure out of the budget of the resource, so that the
// follow-up reads of one event do not use it up.
func (e *Executor) reconcileMonitored(ctx context.Context, stopCh <-chan struct{}, resourceID string, countFailure bool) bool {
	if stopped(ctx, stopCh) {
		return false
	}

	resource, monitored := e.monitoredResource(resourceID)
	e.monitorMu.Lock()
	observer := e.monitorReconcileObserver
	failures := e.monitorFailures[resourceID]
	e.monitorMu.Unlock()

	if failures >= maxTargetedReconcileFailures {
		// Already gave up and logged why when the budget was first exhausted
		// (recordReconcileOutcome) — nothing further to log on every subsequent
		// no-op fire, which would just reproduce the same log-spam problem this
		// guard exists to stop.
		return false
	}

	if !monitored {
		e.logger.Info("Monitor event for unmanaged resource (not in cfg, skipping)",
			"resource_id", logging.SanitizeLogValue(resourceID))
		return false
	}
	if resourceDeclaredAbsent(resource) {
		e.logger.Info("Skipping targeted reconcile: resource's declared state is absent",
			"resource", logging.SanitizeLogValue(resource.Name),
			"resource_id", logging.SanitizeLogValue(resourceID))
		return false
	}

	e.logger.Info("Running targeted reconcile for monitored resource",
		"resource", logging.SanitizeLogValue(resource.Name),
		"resource_id", logging.SanitizeLogValue(resourceID))
	before := e.monitorSnapshotOf(resourceID)
	result := e.ExecuteResource(ctx, resource)
	if countFailure || !isReconcileFailure(result.Status) {
		e.recordReconcileOutcome(resourceID, result.Status)
	}
	if result.ChangesApplied {
		e.dropReconciledDetails(resourceID, before)
	}
	e.moduleState.notify()
	if result.ChangesApplied && observer != nil {
		observer(ctx, resourceID)
	}
	return true
}

// isReconcileFailure reports whether status represents a targeted reconcile
// outcome that should count against a resourceID's failure budget (Issue
// #3876). Deliberately excludes StatusDeferred: a reboot-window deferral is an
// intentional, self-clearing wait, not a hammering failure, and already carries
// its own DeferredUntil-based re-check — counting it here would back off a
// perfectly-behaving deferred reboot. StatusSuccess/
// StatusNoChange/StatusNonCompliant are not failures either. StatusFailed,
// StatusTimeout, and StatusRetryExhausted are: a persistent module error, a
// wedged module call, and a module that has already exhausted its own bounded
// retry all describe the same "retrying this will not help" shape the monitor
// engine must stop repeating.
func isReconcileFailure(status ResourceStatus) bool {
	switch status {
	case StatusFailed, StatusTimeout, StatusRetryExhausted:
		return true
	default:
		return false
	}
}

// recordReconcileOutcome updates resourceID's consecutive-failure count after a
// dispatched targeted reconcile (Issue #3876): a non-failure clears the count
// (the resource has recovered, or was never failing), and a failure increments
// it, logging once — at the moment the budget is exhausted, not on every
// subsequent no-op skip — so an operator can find why a resource stopped
// reconciling without the log volume the unbounded retry itself produced.
func (e *Executor) recordReconcileOutcome(resourceID string, status ResourceStatus) {
	e.monitorMu.Lock()
	defer e.monitorMu.Unlock()

	if !isReconcileFailure(status) {
		delete(e.monitorFailures, resourceID)
		return
	}

	if e.monitorFailures == nil {
		e.monitorFailures = make(map[string]int)
	}
	e.monitorFailures[resourceID]++
	if e.monitorFailures[resourceID] == maxTargetedReconcileFailures {
		e.logger.Warn("Targeted reconcile failure budget exhausted; no longer retrying until config changes",
			"resource_id", logging.SanitizeLogValue(resourceID),
			"attempts", e.monitorFailures[resourceID])
	}
}

// overlayMonitorState lays the cached change events over merged. A declared resource
// (in declared) that merged lacks has no good Get yet and is left out.
func (e *Executor) overlayMonitorState(merged map[string]map[string]interface{}, declared map[string]string) {
	e.monitorStateMu.Lock()
	defer e.monitorStateMu.Unlock()
	for id, snapshot := range e.monitorState {
		_, recorded := merged[id]
		if _, managed := declared[id]; managed && !recorded {
			continue
		}
		fields := make(map[string]interface{}, len(merged[id])+len(snapshot.fields))
		maps.Copy(fields, merged[id])
		maps.Copy(fields, snapshot.fields)
		merged[id] = fields
	}
}

// CollectModuleFragments returns ADR-017 fragments for module resources observed
// in either the shared moduleDNA snapshot (steady-state, convergence-touched
// resources) or the monitor change-event cache.
//
// Source semantics (deliberate divergence from CollectModuleDNAAttributes):
//   - moduleDNA: the convergence/targeted-reconcile Get result — the STEADY-STATE
//     source, present for every managed resource whether or not it has an active
//     monitor.
//   - monitorState: the monitor change-event cache — a fresher per-change overlay.
//     On field collision the monitor value wins.
//
// One resource class is deliberately withheld: a resource that is DECLARED IN CFG
// AND MONITORED but has no moduleDNA entry yet. For that resource a targeted
// reconcile is pending (debounced, ~1.5s) whose module.Get will add fields the
// change event never carried, so a fragment emitted now would carry a transient
// hash that changes when the Get lands — a fragment-changed event the controller
// would answer with a resync it did not need. ADR-017 clause 2a ("for a managed
// object the fragment IS the module's Get output") and clause 5 ("identical
// observed state ⇒ identical canonical_bytes") both make waiting the correct
// behaviour. (Issue #3527)
//
// A resource seen ONLY through a change stream — one no cfg declares, such as the
// cluster:<name> state a hyperv module reports while monitoring its VMs (#2908) —
// is NOT withheld. runTargetedReconcile skips unmanaged resourceIDs, so no Get is
// pending and none will ever run: the change-event snapshot is that object's
// complete and final observed state, and withholding it would drop the fragment
// permanently rather than briefly.
//
// Withheld resources remain visible through CollectModuleDNAAttributes, which
// carries every monitor entry as best-available data for config targeting.
//
// Authority per fragment is resolved from:
//  1. active monitorEntries (live, by resourceID match) — fresher source.
//  2. the bundle name recorded in moduleDNA at cacheModuleDNAState time — covers
//     steady-state-only resources with no active monitor (#3333).
//
// Fragment construction goes through sdna.NewFragment so canonical bytes and
// fragment hash are produced by the same code path the controller-side registry
// parses (FragmentId is the resourceID verbatim, e.g. "cluster:cfg-lab" or
// "/etc/hosts"; Authority is the module bundle name, e.g. "hyperv" or "file").
//
// Emission is bounded by maxModuleFragments (count) and
// maxModuleFragmentCanonicalBytes (per fragment), both reconciled with the
// controller's snapshot-level ingest caps — see the constants for why an
// unbounded producer would black-hole the steward's whole DNA snapshot. Anything
// the bounds exclude is still published through CollectModuleDNAAttributes.
func (e *Executor) CollectModuleFragments(_ context.Context) []*commonpb.Fragment {
	// Step 1: resolve authority from active monitor entries (best-effort, live source).
	e.monitorMu.Lock()
	monitorAuthority := make(map[string]string, len(e.monitorEntries))
	for _, entry := range e.monitorEntries {
		monitorAuthority[entry.resourceID] = bundleNameFromModuleRef(entry.resource.Module)
	}
	e.monitorMu.Unlock()

	// Step 2: collect steady-state snapshots and DNA-recorded authorities.
	var dnaSnaps map[string]map[string]interface{}
	var dnaAuthority map[string]string
	if e.moduleDNA != nil {
		dnaSnaps, dnaAuthority = e.moduleDNA.collectAll()
	}

	// Step 3: build merged resourceID → state map: steady-state first, then the
	// monitor overlay (monitor wins on field collision).
	//
	// The one exclusion is a resource that is both declared in cfg (present in
	// monitorAuthority, which is keyed by the active monitorEntry resourceIDs) and
	// absent from moduleDNA: its debounced targeted reconcile has not landed, so
	// its Get is still pending and will change the fragment. Emitting now would
	// publish a transient hash (Issue #3527). A resourceID with no monitorEntry
	// has no reconcile pending — runTargetedReconcile skips unmanaged IDs — so its
	// change-event snapshot is final and is emitted immediately (#2908).
	merged := make(map[string]map[string]interface{}, len(dnaSnaps))
	for id, snap := range dnaSnaps {
		merged[id] = snap
	}

	e.overlayMonitorState(merged, monitorAuthority)

	// Step 4: curate the merged set down to the steward-side fragment budget, then
	// emit a fragment per surviving resourceID.
	ids := boundedFragmentIDs(merged)
	if dropped := len(merged) - len(ids); dropped > 0 {
		e.logger.Warn("CollectModuleFragments: resource count exceeds the fragment budget, emitting a bounded subset",
			"resource_count", len(merged),
			"fragment_budget", maxModuleFragments,
			"dropped", dropped)
	}

	var frags []*commonpb.Fragment
	for _, resourceID := range ids {
		// Monitor entry authority takes precedence (live); fall back to DNA-recorded.
		auth := monitorAuthority[resourceID]
		if auth == "" {
			auth = dnaAuthority[resourceID]
		}
		frag, err := buildModuleFragment(resourceID, auth, merged[resourceID])
		if err != nil {
			// The error text carries the resourceID (sdna.NewFragment wraps it)
			// and can carry module-supplied state keys from canonicalization, so
			// the error value is sanitized too — a sanitized ID beside a raw err
			// is still a log-injection sink.
			e.logger.Warn("CollectModuleFragments: fragment dropped",
				"resource_id", logging.SanitizeLogValue(resourceID),
				"error", logging.SanitizeLogValue(err.Error()))
			continue
		}
		frags = append(frags, frag)
	}
	return frags
}

// boundedFragmentIDs returns the resourceIDs CollectModuleFragments emits: every
// key of merged, in a stable order, truncated to maxModuleFragments.
//
// The order is deterministic — cluster:* first, each group sorted — for two
// reasons. Stability: the emitted set feeds the fragment manifest and the
// aggregate root the controller persists as append-only version history, so
// cutting a randomly-ordered map iteration would churn a new DNA version on
// every sync for an otherwise unchanged host. Curation: cluster:* fragments are
// the ones with a live controller-side consumer, so the cap drops ordinary
// host resources (still carried flat by CollectModuleDNAAttributes) first.
func boundedFragmentIDs(merged map[string]map[string]interface{}) []string {
	clusterIDs := make([]string, 0, len(merged))
	otherIDs := make([]string, 0, len(merged))
	for id := range merged {
		if strings.HasPrefix(id, clusterFragmentIDPrefix) {
			clusterIDs = append(clusterIDs, id)
		} else {
			otherIDs = append(otherIDs, id)
		}
	}
	sort.Strings(clusterIDs)
	sort.Strings(otherIDs)

	ids := append(clusterIDs, otherIDs...)
	if len(ids) > maxModuleFragments {
		ids = ids[:maxModuleFragments]
	}
	return ids
}

// buildModuleFragment canonicalizes one resource's merged state into an ADR-017
// fragment and enforces the per-fragment size bound.
//
// Rejecting an over-sized fragment here rather than emitting it is deliberate:
// the controller rejects the whole snapshot that carries an over-sized fragment,
// so dropping the single offender is what keeps the rest of the steward's DNA
// deliverable.
func buildModuleFragment(resourceID, authority string, snap map[string]interface{}) (*commonpb.Fragment, error) {
	frag, err := sdna.NewFragment(resourceID, authority, sdna.MapState(snap))
	if err != nil {
		return nil, fmt.Errorf("canonicalize failed: %w", err)
	}
	if n := len(frag.GetCanonicalBytes()); n > maxModuleFragmentCanonicalBytes {
		return nil, fmt.Errorf("canonical bytes %d exceed the %d-byte per-fragment bound",
			n, maxModuleFragmentCanonicalBytes)
	}
	return frag, nil
}

// flattenDNAValue flattens one value into out under key, per the convention
// documented on CollectModuleDNAAttributes. Handles the ConfigState.AsMap
// shapes that occur in practice and falls back to fmt.Sprintf("%v") for
// anything else — never panics on an unexpected type.
func flattenDNAValue(key string, v interface{}, out map[string]string) {
	switch val := v.(type) {
	case map[string]interface{}:
		for k, sub := range val {
			flattenDNAValue(key+"."+k, sub, out)
		}
	case map[string]string:
		for k, sub := range val {
			out[key+"."+k] = sub
		}
	case []string:
		out[key] = strings.Join(val, ",")
	case []interface{}:
		parts := make([]string, 0, len(val))
		for _, elem := range val {
			parts = append(parts, fmt.Sprintf("%v", elem))
		}
		out[key] = strings.Join(parts, ",")
	case string:
		out[key] = val
	default:
		out[key] = fmt.Sprintf("%v", val)
	}
}
