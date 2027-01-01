// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package dna provides system DNA (host-fact fragment) collection for stewards.
//
// DNA represents the digital fingerprint of a system, expressed as a set of
// ADR-017 fragments. Each fragment covers one host-fact domain (host:cpu,
// host:os, host:network, etc.) and carries a canonical-bytes payload and hash
// for partial-sync validation.
//
// Basic usage:
//
//	collector := dna.NewCollector(logger)
//	dna, err := collector.Collect(ctx)
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	fmt.Printf("System ID: %s\n", dna.Id)
//	fmt.Printf("Fragments: %d\n", len(dna.Fragments))
package dna

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/modules"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// CollectorOption configures optional Collector behaviour.
type CollectorOption func(*Collector)

// WithOsquerySource returns an option that wires an OsquerySource for
// host:* fragment collection. When the source is active and healthy on a cycle,
// PartitionHostFactsFromOsquery is called instead of PartitionHostFacts (ADR-017
// Amendment 3, Issue #3565). When nil or inactive, the gatherer path is used.
func WithOsquerySource(src OsquerySource) CollectorOption {
	return func(c *Collector) { c.osquery = src }
}

// WithHardwareCollector returns an option that selects the HardwareCollector
// implementation Collect uses, in place of the platform default
// newPlatformHardwareCollector would build. The intended use is test
// injection: a snapshot-backed HardwareCollector (pkg/testing/dnasnapshot)
// that replays data captured once from a real collector run, so tests that
// assert on Collect's assembly, caching and partitioning logic don't pay the
// cost of probing real hardware on every run (the Windows platform collector
// issues nine WMI queries per run, Issue #4222).
func WithHardwareCollector(h HardwareCollector) CollectorOption {
	return func(c *Collector) { c.hardware = h }
}

// WithSoftwareCollector returns an option that selects the SoftwareCollector
// implementation Collect uses, in place of the platform default
// newPlatformSoftwareCollector would build. See WithHardwareCollector.
func WithSoftwareCollector(s SoftwareCollector) CollectorOption {
	return func(c *Collector) { c.software = s }
}

// WithNetworkCollector returns an option that selects the NetworkCollector
// implementation Collect uses, in place of the platform default
// newPlatformNetworkCollector would build. See WithHardwareCollector.
func WithNetworkCollector(n NetworkCollector) CollectorOption {
	return func(c *Collector) { c.network = n }
}

// WithSecurityCollector returns an option that selects the SecurityCollector
// implementation Collect uses, in place of the platform default
// newPlatformSecurityCollector would build. See WithHardwareCollector.
func WithSecurityCollector(s SecurityCollector) CollectorOption {
	return func(c *Collector) { c.security = s }
}

// WithPDCEmulatorResolver returns an option that selects the PDCEmulatorResolver
// collectDirectoryRoleInfo uses for ad_pdc_emulator, in place of the platform
// default (the DsGetDcNameW resolver on Windows, none elsewhere).
func WithPDCEmulatorResolver(r PDCEmulatorResolver) CollectorOption {
	return func(c *Collector) {
		c.pdcResolver = r
		c.pdcResolverSet = true
	}
}

// Collector collects system DNA (attributes) for identification and targeting.
//
// The collector gathers hardware, software, and network information to create
// a comprehensive system profile. This information is used by the controller
// for configuration targeting and system management.
//
// Facts are read on three schedules. The operating system version, the kernel
// and the domain membership are light reads made on every Collect and
// RawAttributes; the Windows firewall profiles are read on every Collect.
// Software, security and network facts are re-read about once
// per slow-collection interval, and processor, memory, motherboard and boot time
// once per hardware interval; both re-reads run in a background goroutine that
// Collect starts, so no caller waits for them. Disks are read once.
type Collector struct {
	logger logging.Logger

	// osquery is the optional osquery source for host:* fact collection.
	// When non-nil and IsActiveAndHealthy() returns true, PartitionHostFactsFromOsquery
	// is used instead of PartitionHostFacts (ADR-017 Amendment 3, Issue #3565).
	// Gatherers (collectHardwareInfo, collectNetworkInfo, etc.) and RawAttributes
	// run unconditionally regardless of which source wins the fragment decision.
	osquery OsquerySource

	// Sub-collector overrides — nil unless set via WithHardwareCollector,
	// WithSoftwareCollector, WithNetworkCollector, or WithSecurityCollector.
	// When nil, collectHardwareInfo/collectSoftwareInfo/collectNetworkInfo/
	// collectSecurityInfo build the platform-specific collector as before.
	hardware HardwareCollector
	software SoftwareCollector
	network  NetworkCollector
	security SecurityCollector

	// pdcResolver feeds ad_pdc_emulator. pdcResolverSet records that
	// WithPDCEmulatorResolver chose it; otherwise the platform default is used.
	pdcResolver    PDCEmulatorResolver
	pdcResolverSet bool

	// Hardware cache. The first caller reads it under hwCacheOnce; background
	// runs refresh it. hwCacheMu guards hwCache, hwReadAt and bootTime and is
	// never held while a platform collector runs.
	hwCacheOnce      sync.Once
	hwCacheMu        sync.RWMutex
	hwCache          map[string]string
	hwReadAt         time.Time
	bootTime         time.Time // zero until a boot time read succeeds
	hardwareInterval time.Duration
	// hardwareRereadTimeout bounds one re-read inside a background run.
	hardwareRereadTimeout time.Duration

	// Network cache, read by the first caller and refreshed by background runs.
	netOnce  sync.Once
	netMu    sync.RWMutex
	netCache map[string]string

	// Last results of the light reads. lightReadMu is held over a read and its
	// update, so an older read cannot replace a newer one. lightMu guards the
	// facts and is never held during a read.
	lightReadMu sync.Mutex
	lightMu     sync.Mutex
	lightOS     lightFacts
	lightDomain lightFacts

	// Background collection — slow software/security data collected asynchronously.
	// The first run closes bgDone (exactly once, via bgDoneOnce); later runs are
	// re-collections that replace slowAttrs atomically. slowMu guards slowAttrs;
	// slowStateMu guards the single-flight and schedule state below.
	bgDone     chan struct{} // closed when the first background collection completes
	bgDoneOnce sync.Once
	slowMu     sync.RWMutex
	slowAttrs  map[string]string
	// slowSoftware is the last good read of the installed programs, nil before
	// the first one. A run whose read fails leaves it as it is.
	slowSoftware *installedSoftware
	// firstSoftware makes the first Collect read the programs itself: the read is
	// fast, and a list that is missing until the first slow run ends would look
	// like a change after every restart.
	firstSoftware sync.Once

	slowInterval    time.Duration // minimum time between slow-collection attempts
	slowStateMu     sync.Mutex
	slowRunning     bool      // a slow collection is in progress (single-flight)
	slowAttempted   bool      // at least one run has been started
	slowLastAttempt time.Time // start time of the most recent run
	slowCollectedAt time.Time // completion time of the last run whose result was kept
	runsEnded       uint64    // background runs that ended other than by Stop
	runsNext        chan struct{}

	// stopCtx is the parent of every slow run's context. Stop cancels it, which
	// ends a run in progress and keeps any new run from starting.
	stopCtx    context.Context
	stopCancel context.CancelFunc
}

// DefaultSlowCollectionInterval is how often slow software and security
// attributes are re-collected when WithSlowCollectionInterval is not used.
const DefaultSlowCollectionInterval = 30 * time.Minute

// slowCollectionTimeout bounds a single slow collection run.
const slowCollectionTimeout = 5 * time.Minute

// maxScheduleSlack is the most by which a slow read starts before its interval
// is over, so that callers one interval apart each start one.
const maxScheduleSlack = time.Minute

// DefaultHardwareInterval is how often processor, memory, motherboard and boot
// time are re-read when WithHardwareInterval is not used.
const DefaultHardwareInterval = 24 * time.Hour

// firstReadTimeout bounds the synchronous first read of hardware or network
// facts. It does not follow the caller's deadline, so the cache is always filled.
const firstReadTimeout = 3 * time.Minute

// hardwareRereadTimeout bounds one hardware re-read. It is below
// slowCollectionTimeout, so a hanging hardware tool does not cost the slow run.
const hardwareRereadTimeout = 2 * time.Minute

// lightReadTimeout bounds each light read; callers wait for them.
const lightReadTimeout = 10 * time.Second

// lightMaxAgeIntervals is for how many slow-collection intervals after its last
// successful read a held light value outlives failing reads.
const lightMaxAgeIntervals = 2

// bootTimeTolerance is the smallest change of the boot instant that replaces the
// held one. A new boot ends the process, so any change is a correction of the
// clock; a small one is ignored.
const bootTimeTolerance = 5 * time.Minute

// The attribute keys each light read owns.
var (
	osVersionKeys = []string{
		"os_name", "os_version", "os_id", "os_id_like", "os_version_id",
		"os_version_codename", "os_pretty_name", "os_home_url", "os_support_url",
		"os_bug_report_url", "os_build", "kernel_version",
		"windows_caption", "windows_build_number", "windows_version",
	}
	domainKeys = []string{"domain_joined", "domain_name"}
)

// lightFacts holds the last result of one light read.
type lightFacts struct {
	held      map[string]string
	complete  bool      // a successful read is held
	lastGood  time.Time // when the last successful read ended
	lastError string    // text of the last read's error, empty after a success
}

// update takes in one read. A successful read replaces the held facts; a failed
// one only overlays the keys it did read. Once the last successful read is more
// than maxAge old, a failed read holds only what it did read itself. It reports
// whether the read failed with another error text than the one before.
func (l *lightFacts) update(read map[string]string, err error, maxAge time.Duration) (newError bool) {
	if err == nil {
		l.held, l.complete, l.lastError = read, true, ""
		l.lastGood = time.Now()
		return false
	}
	merged := make(map[string]string, len(l.held)+len(read))
	if !l.lastGood.IsZero() && time.Since(l.lastGood) > maxAge {
		l.complete = false
	} else {
		mergeAttributes(merged, l.held)
	}
	mergeAttributes(merged, read)
	l.held = merged
	newError = err.Error() != l.lastError
	l.lastError = err.Error()
	return newError
}

// apply makes the held facts win over attributes. Once a read has succeeded,
// keys the group no longer has are removed from attributes too.
func (l *lightFacts) apply(attributes map[string]string, keys []string) {
	if l.complete {
		for _, k := range keys {
			delete(attributes, k)
		}
	}
	mergeAttributes(attributes, l.held)
}

func mergeAttributes(dst, src map[string]string) {
	for k, v := range src {
		dst[k] = v
	}
}

// WithHardwareInterval sets the minimum time between re-reads of processor,
// memory, motherboard and boot time. A non-positive value keeps
// DefaultHardwareInterval.
func WithHardwareInterval(d time.Duration) CollectorOption {
	return func(c *Collector) {
		if d > 0 {
			c.hardwareInterval = d
		}
	}
}

// WithSlowCollectionInterval sets the interval of the slow software and security
// collection runs. A run counts as due up to a minute, or a thirtieth of the
// interval if that is shorter, before the interval is over. A non-positive value
// keeps DefaultSlowCollectionInterval.
func WithSlowCollectionInterval(d time.Duration) CollectorOption {
	return func(c *Collector) {
		if d > 0 {
			c.slowInterval = d
		}
	}
}

// NewCollector creates a new DNA collector.
//
// The collector will gather system information using platform-specific methods
// and create a comprehensive DNA profile for the system. Optional opts are
// applied after construction (e.g. WithOsquerySource to enable osquery-sourced
// host:* fragment collection per ADR-017 Amendment 3).
func NewCollector(logger logging.Logger, opts ...CollectorOption) *Collector {
	stopCtx, stopCancel := context.WithCancel(context.Background())
	c := &Collector{
		logger:       logger,
		bgDone:       make(chan struct{}),
		slowInterval: DefaultSlowCollectionInterval,
		stopCtx:      stopCtx,
		stopCancel:   stopCancel,
		runsNext:     make(chan struct{}),

		hardwareInterval:      DefaultHardwareInterval,
		hardwareRereadTimeout: hardwareRereadTimeout,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Collect gathers the current system DNA (attributes).
//
// On the first call, this method synchronously collects fast data (basic system
// info, hardware, network, light reads, environment) and immediately returns.
// Slow data (installed packages, services, processes, security) is collected
// asynchronously in a background goroutine. The "os" attribute comes from that
// data, so it is absent until the first background run has ended.
//
// On subsequent calls, if the background collection has completed, the returned
// DNA includes the full merged dataset. If background collection is still
// running, only fast data is returned.
//
// The context controls per-command timeouts for platform-specific WMI and
// shell commands. A 30-second per-command timeout is applied automatically.
//
// Returns a DNA structure with a unique system ID and all collected attributes.
func (c *Collector) Collect(ctx context.Context) (*commonpb.DNA, error) {
	startTime := time.Now()
	c.logger.Debug("Collecting system DNA")

	// Start the background goroutine for slow data on the first call, and again
	// once the slow-collection interval has elapsed. Never blocks and never
	// overlaps a run already in progress. The synchronous first reads come
	// before it, so the first run does not repeat them.
	c.firstHardwareRead()
	c.firstNetworkRead()
	c.maybeStartSlowCollection(time.Now())

	attributes := c.gatherAttributes(ctx)

	// Read the firewall profiles; on Windows this waits up to 10 seconds for WMI
	firewall := c.collectFirewallProfiles(ctx)

	// Source-selection gate (ADR-017 Amendment 3, Issue #3565): a single
	// deterministic per-cycle decision — osquery if active and healthy, gatherer
	// otherwise. The source and its label are set together, never split:
	// gatherer-sourced content is never labeled "osquery" and vice versa.
	//
	// Gatherers (collectHardwareInfo etc.) and RawAttributes run unconditionally
	// above regardless of which source wins here.
	var (
		hostFragments []*commonpb.Fragment
		hostEnvelopes map[string]*commonpb.FragmentEnvelope
		fragErr       error
	)
	if c.osquery != nil && c.osquery.IsActiveAndHealthy() {
		hostFragments, hostEnvelopes, fragErr = PartitionHostFactsFromOsquery(
			ctx, c.osquery, entitygraphtypes.DefaultTaxonomy(), stdlibModuleOwnership())
		if fragErr != nil {
			c.logger.Error("Failed to partition host facts via osquery",
				"error", logging.SanitizeLogValue(fragErr.Error()))
			// Non-fatal: continue with nil fragment fields.
		}
	} else {
		hostFragments, hostEnvelopes, fragErr = PartitionHostFacts(
			attributes, entitygraphtypes.DefaultTaxonomy(), stdlibModuleOwnership())
		if fragErr != nil {
			c.logger.Error("Failed to partition host facts into fragments",
				"error", logging.SanitizeLogValue(fragErr.Error()))
			// Non-fatal: continue with nil fragment fields.
		}
	}

	// The installed software always comes from the gatherer, whichever source
	// supplied the other host facts.
	c.firstSoftware.Do(func() { c.keepSoftware(c.collectInstalledSoftware(ctx)) })
	hostFragments = c.appendSoftwareFragment(hostFragments, &hostEnvelopes)

	// The firewall profiles too, as read in this collection.
	hostFragments = c.appendFirewallFragment(hostFragments, &hostEnvelopes, firewall)

	// Build the sorted manifest and compute the aggregate root for partial-sync.
	var manifest []*commonpb.ManifestEntry
	for _, frag := range hostFragments {
		manifest = append(manifest, &commonpb.ManifestEntry{
			FragmentId:   frag.FragmentId,
			FragmentHash: frag.FragmentHash,
		})
	}
	aggregateRoot := ""
	if len(manifest) > 0 {
		var rootErr error
		aggregateRoot, rootErr = pkgdna.AggregateRoot(manifest)
		if rootErr != nil {
			c.logger.Error("Failed to compute DNA aggregate root", "error", rootErr)
		}
	}

	// Generate stable system ID from hardware characteristics
	systemID := c.generateSystemID(attributes)

	now := time.Now()
	totalDuration := now.Sub(startTime)

	dna := &commonpb.DNA{
		Id:          systemID,
		LastUpdated: timestamppb.New(now),

		// Sync metadata (will be updated by steward with config info)
		ConfigHash:      "",
		LastSyncTime:    timestamppb.New(now),
		AttributeCount:  c.safeInt32(len(attributes)), // Safe conversion with bounds validation
		SyncFingerprint: c.generateSyncFingerprint(systemID, attributes, ""),

		// ADR-017 fragment fields (Amendment 3: gatherers as interim host-fact authority).
		Fragments:     hostFragments,
		Envelopes:     hostEnvelopes,
		AggregateRoot: aggregateRoot,
		Manifest:      manifest,
	}

	c.logger.Info("System DNA collected",
		"id", systemID,
		"attributes", len(attributes),
		"fragments", len(hostFragments),
		"total_duration", totalDuration)

	return dna, nil
}

// stdlibModuleOwnership returns the ownership declarations for the standard
// library modules, hardcoded from features/modules/stdlib/*/module.yaml.
// These kinds are module-owned and must never be promoted to host:* fragments
// by the gatherer partition step (ADR-017 §2, Amendment 3).
func stdlibModuleOwnership() map[string][]modules.OwnershipDeclaration {
	return map[string][]modules.OwnershipDeclaration{
		"cert_trust": {{Kind: "cert_trust"}},
		"file":       {{Kind: "file"}},
		"firewall":   {{Kind: "firewall"}},
		"hostname":   {{Kind: "hostname"}},
		"package":    {{Kind: "package"}},
		"patch":      {{Kind: "patch"}},
		"script":     {{Kind: "script"}},
		"service":    {{Kind: "service"}},
		"time":       {{Kind: "time"}},
		"user":       {{Kind: "user"}},
	}
}

// SlowCollectedAt returns the completion time of the last slow software and
// security collection whose result was kept, or the zero time before the first
// run completes. A later run that ends with an expired or cancelled context
// keeps the previous result and does not advance this time.
func (c *Collector) SlowCollectedAt() time.Time {
	c.slowStateMu.Lock()
	defer c.slowStateMu.Unlock()
	return c.slowCollectedAt
}

// Stop ends the collector's slow software and security collection: it cancels
// a run in progress and returns without waiting for it to finish. After Stop,
// Collect and RawAttributes still return facts (with the slow attributes of
// the last completed run, if any), but no new slow run starts. A run that Stop
// cancelled keeps no partial result and does not advance SlowCollectedAt; if
// it was the first run it still releases WaitForBackground.
//
// The owner of a collector calls Stop when the collector's user is gone, for
// example when the connection the collector was built for is disconnected.
// Stop is safe to call more than once and concurrently with Collect.
func (c *Collector) Stop() {
	c.stopCancel()
}

// maybeStartSlowCollection starts a slow collection goroutine when none is
// running, the collector has not been stopped, and either none has been
// attempted yet or the slow-collection interval has elapsed since the last
// attempt started. It never blocks. scheduled is when the caller's schedule fired.
// The attempt counts as started then when it was due then, and now when it became
// due since.
//
// The goroutine's context is bounded by slowCollectionTimeout and derives from
// the collector's stop context, not from the caller's, so the run outlives a
// short-lived Collect context but ends when Stop is called.
func (c *Collector) maybeStartSlowCollection(scheduled time.Time) {
	now := time.Now()
	c.slowStateMu.Lock()
	if c.slowRunning || c.stopCtx.Err() != nil ||
		(c.slowAttempted && !c.dueEveryInterval(c.slowLastAttempt, now)) {
		c.slowStateMu.Unlock()
		return
	}
	first := !c.slowAttempted
	c.slowRunning = true
	c.slowAttempted = true
	if c.dueEveryInterval(c.slowLastAttempt, scheduled) {
		c.slowLastAttempt = scheduled
	} else {
		c.slowLastAttempt = now
	}
	c.slowStateMu.Unlock()

	bgCtx, bgCancel := context.WithTimeout(c.stopCtx, slowCollectionTimeout)
	go func() {
		defer bgCancel()
		c.runBackgroundCollection(bgCtx, first)
	}()
}

// StartBackgroundRun starts a background run when one is due now, as Collect would,
// and does not wait for it. A caller that wants the facts of a due run in its next
// Collect calls this first and waits on BackgroundRuns. scheduled is when the
// caller's own schedule fired. A run that was due then counts as started then, so
// work of varying length before the call does not make a caller with a fixed schedule
// skip a run. Before the first Collect it does nothing: that one reads facts of its
// own before it starts the first run.
func (c *Collector) StartBackgroundRun(scheduled time.Time) {
	c.slowStateMu.Lock()
	collected := c.slowAttempted
	c.slowStateMu.Unlock()
	if collected {
		c.maybeStartSlowCollection(scheduled)
	}
}

// dueEveryInterval reports whether a read last made at last is due again at now. It is
// due slightly before the slow-collection interval is over.
func (c *Collector) dueEveryInterval(last, now time.Time) bool {
	slack := min(maxScheduleSlack, c.slowInterval/30)
	return now.Sub(last) >= c.slowInterval-slack
}

// BackgroundRuns reports on the background runs, as one consistent snapshot.
// ended counts the runs that ended for any reason except Stop, running says
// whether one is in progress, and next is closed when ended next grows. The
// results of a run are visible to Collect before its next is closed. A listener
// that compares ended with the value it saw last misses no run.
func (c *Collector) BackgroundRuns() (ended uint64, running bool, next <-chan struct{}) {
	c.slowStateMu.Lock()
	defer c.slowStateMu.Unlock()
	return c.runsEnded, c.slowRunning, c.runsNext
}

// finishRun ends the run in progress. counted is false for a run ended by Stop.
func (c *Collector) finishRun(counted bool) {
	c.slowStateMu.Lock()
	defer c.slowStateMu.Unlock()
	c.slowRunning = false
	if !counted {
		return
	}
	c.runsEnded++
	close(c.runsNext)
	c.runsNext = make(chan struct{})
}

// WaitForBackground blocks until the first asynchronous background collection
// started by Collect has completed, or until ctx is cancelled. Background
// collection is kicked off by Collect, so callers must call Collect
// at least once before WaitForBackground for it to make progress; a second
// Collect after this returns yields the merged full snapshot. It exists so that
// external packages (e.g. integration tests) can wait for the full snapshot
// without reaching into the unexported bgDone channel.
func (c *Collector) WaitForBackground(ctx context.Context) {
	select {
	case <-c.bgDone:
	case <-ctx.Done():
	}
}

// RawAttributes rebuilds and returns the full flat attributes map — the same
// intermediate map that Collect() assembles before partitioning it into
// host:* fragments. Unlike Collect(), it does not create or return a DNA proto,
// and does not trigger background collection (call Collect + WaitForBackground
// first to include slow software/security attributes).
//
// After Issue #3332 the DNA proto no longer carries the flat Attributes field,
// so this is the access path for the consumers that are not fragment-aware yet:
//
//   - the steward's DNA attribute payload (cmd/steward's dnaCollectorAdapter),
//     which the controller's required-field integrity check reads for the
//     device-identity fields (hostname, os) before it will persist a snapshot;
//   - unmanaged-drift detection (features/steward.detectUnmanagedDNADrift), whose
//     detector compares flat attribute maps and would report "no drift"
//     unconditionally — a detection control failing open — if fed empty ones;
//   - the must-collect integration test, which verifies every must-collect
//     attribute is gathered even where no fragment spec covers its domain.
//
// Re-homing the first two onto fragments retires this method.
func (c *Collector) RawAttributes(ctx context.Context) map[string]string {
	return c.gatherAttributes(ctx)
}

// gatherAttributes assembles the flat attribute map from the caches, the light
// reads and the last completed background data.
func (c *Collector) gatherAttributes(ctx context.Context) map[string]string {
	attributes := make(map[string]string)
	c.collectBasicInfo(attributes)
	c.collectHardwareInfo(ctx, attributes)
	c.collectNetworkInfo(ctx, attributes)
	// Not cached: the PDC-emulator role can move.
	c.collectDirectoryRoleInfo(ctx, attributes)
	c.collectEnvironmentInfo(attributes)
	// Merge slow background data if already completed.
	select {
	case <-c.bgDone:
		c.slowMu.RLock()
		mergeAttributes(attributes, c.slowAttrs)
		c.slowMu.RUnlock()
	default:
	}
	// Last, so the light reads win over the caches and the slow data.
	c.collectLightFacts(ctx, attributes)
	return attributes
}

// collectLightFacts reads the operating system version and the domain
// membership and applies what is held for both to attributes.
func (c *Collector) collectLightFacts(ctx context.Context, attributes map[string]string) {
	c.lightReadMu.Lock()
	defer c.lightReadMu.Unlock()

	software := c.softwareCollector(ctx)
	c.lightRead(ctx, attributes, &c.lightOS, osVersionKeys,
		"Failed to read the operating system version", software.CollectOSVersion)
	c.lightRead(ctx, attributes, &c.lightDomain, domainKeys,
		"Failed to read the domain membership", c.securityCollector().CollectDomain)
}

// lightRead makes one light read under its time limit, takes it into facts and
// applies those to attributes. The caller holds lightReadMu.
func (c *Collector) lightRead(
	ctx context.Context, attributes map[string]string, facts *lightFacts, keys []string,
	failure string, collect func(context.Context, map[string]string) error,
) {
	readCtx, cancel := context.WithTimeout(ctx, lightReadTimeout)
	defer cancel()
	read := make(map[string]string)
	err := collect(readCtx, read)

	c.lightMu.Lock()
	newError := facts.update(read, err, lightMaxAgeIntervals*c.slowInterval)
	facts.apply(attributes, keys)
	c.lightMu.Unlock()

	c.logLightError(failure, err, newError)
}

// logLightError warns about a light read error once; a repeat of the same error
// is a debug line, since light reads run on every collection.
func (c *Collector) logLightError(msg string, err error, isNew bool) {
	if err == nil {
		return
	}
	log := c.logger.Debug
	if isNew {
		log = c.logger.Warn
	}
	log(msg, "error", logging.SanitizeLogValue(err.Error()))
}

// runBackgroundCollection collects slow software and security data asynchronously,
// and re-reads network and hardware facts when those are due. The reads run
// concurrently since they write to separate caches.
// It replaces slowAttrs atomically when finished and closes bgDone after the
// first run. A run whose result is dropped (see discardSlowRun: any run ended
// by Stop, or a re-run that hit its timeout) leaves slowAttrs as they were.
func (c *Collector) runBackgroundCollection(ctx context.Context, first bool) {
	c.logger.Debug("Starting background DNA collection (software + security)")
	start := time.Now()

	swAttrs := make(map[string]string)
	secAttrs := make(map[string]string)

	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		c.refreshNetwork(ctx, first)
	}()
	go func() {
		defer wg.Done()
		c.refreshHardware(ctx)
	}()
	go func() {
		defer wg.Done()
		// Read first and kept at once: slow external commands can use up the
		// run's time, and then its attributes are dropped.
		c.keepSoftware(c.collectInstalledSoftware(ctx))
		c.collectSoftwareInfo(ctx, swAttrs)
	}()
	go func() {
		defer wg.Done()
		c.collectSecurityInfo(ctx, secAttrs)
	}()
	wg.Wait()

	slowAttrs := make(map[string]string, len(swAttrs)+len(secAttrs))
	for k, v := range swAttrs {
		slowAttrs[k] = v
	}
	for k, v := range secAttrs {
		slowAttrs[k] = v
	}

	if c.discardSlowRun(ctx, first, start) {
		return
	}

	c.slowMu.Lock()
	c.slowAttrs = slowAttrs
	c.slowMu.Unlock()

	c.slowStateMu.Lock()
	c.slowCollectedAt = time.Now()
	c.slowStateMu.Unlock()

	// bgDone before finishRun: a listener woken by it must see slowAttrs.
	c.bgDoneOnce.Do(func() { close(c.bgDone) })
	c.finishRun(true)
	c.logger.Info("Background DNA collection completed",
		"attributes", len(slowAttrs),
		"duration", time.Since(start))
}

// discardSlowRun reports whether a finished slow run's result must be dropped,
// and when it is, ends the run without touching slowAttrs or slowCollectedAt.
// A run cancelled by Stop is always dropped; a first run cancelled that way
// still closes bgDone so WaitForBackground returns. A re-run that hit its own
// timeout is dropped and keeps the previous result; a first run that hit its
// timeout is kept, partial as it is.
func (c *Collector) discardSlowRun(ctx context.Context, first bool, start time.Time) bool {
	ctxErr := ctx.Err()
	// The run's context is cancelled (not expired) only through stopCtx: the
	// goroutine's own cancel runs after runBackgroundCollection returns.
	stopped := errors.Is(ctxErr, context.Canceled)
	if ctxErr == nil || (first && !stopped) {
		return false
	}

	if stopped {
		c.finishRun(false)
		c.bgDoneOnce.Do(func() { close(c.bgDone) })
		c.logger.Debug("Background DNA collection stopped; result discarded",
			"duration", time.Since(start))
		return true
	}
	c.finishRun(true)
	c.logger.Warn("Background DNA re-collection did not complete; keeping previous slow attributes",
		"error", logging.SanitizeLogValue(ctxErr.Error()),
		"duration", time.Since(start))
	return true
}

// collectBasicInfo collects basic system information.
func (c *Collector) collectBasicInfo(attributes map[string]string) {
	attributes["timestamp"] = time.Now().UTC().Format(time.RFC3339)
	attributes["runtime_version"] = runtime.Version()
	attributes["runtime_os"] = runtime.GOOS
	attributes["runtime_arch"] = runtime.GOARCH
	attributes["num_cpu"] = fmt.Sprintf("%d", runtime.NumCPU())

	if hostname, err := os.Hostname(); err == nil {
		attributes["hostname"] = hostname
	}

	if wd, err := os.Getwd(); err == nil {
		attributes["working_directory"] = wd
	}
}

// collectHardwareInfo copies the cached hardware facts and the boot time into
// attributes, reading them first if no caller has yet.
func (c *Collector) collectHardwareInfo(_ context.Context, attributes map[string]string) {
	c.firstHardwareRead()

	c.hwCacheMu.RLock()
	mergeAttributes(attributes, c.hwCache)
	if !c.bootTime.IsZero() {
		attributes["boot_time"] = c.bootTime.UTC().Truncate(time.Minute).Format(time.RFC3339)
	}
	c.hwCacheMu.RUnlock()

	// Runtime fallback — always present, fast.
	attributes["runtime_arch"] = runtime.GOARCH
	attributes["runtime_os"] = runtime.GOOS
}

func (c *Collector) hardwareCollector(ctx context.Context) HardwareCollector {
	if c.hardware != nil {
		return c.hardware
	}
	return NewHardwareCollector(ctx)
}

// hardwareSubRead is one hardware read and the name it is logged under.
type hardwareSubRead struct {
	name    string
	collect func(context.Context, map[string]string) error
}

// firstHardwareRead fills the hardware cache once. Concurrent callers wait for
// it. What a failed sub-read gathered is kept, since nothing is held yet.
func (c *Collector) firstHardwareRead() {
	c.hwCacheOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), firstReadTimeout)
		defer cancel()

		hw := c.hardwareCollector(ctx)
		cache := make(map[string]string)
		for _, read := range []hardwareSubRead{
			{"CPU", hw.CollectCPU},
			{"memory", hw.CollectMemory},
			{"disk", hw.CollectDisk},
			{"motherboard", hw.CollectMotherboard},
		} {
			if err := read.collect(ctx, cache); err != nil {
				c.logger.Error("Failed to collect hardware information",
					"part", read.name, "error", logging.SanitizeLogValue(err.Error()))
			}
		}
		fillFirstReadDefaults(cache, runtime.GOOS)
		boot := c.readBootTime(ctx, hw)

		c.hwCacheMu.Lock()
		defer c.hwCacheMu.Unlock()
		c.hwCache, c.bootTime, c.hwReadAt = cache, boot, time.Now()
	})
}

// fillFirstReadDefaults sets the facts that the first read could not determine.
// Nothing is held yet, so they take a default; a re-read that cannot determine
// them leaves them out instead and the held values stay.
func fillFirstReadDefaults(cache map[string]string, goos string) {
	setMissing := func(key, value string) {
		if cache[key] == "" {
			cache[key] = value
		}
	}
	setMissing("cpu_count", fmt.Sprintf("%d", runtime.NumCPU()))

	var hypervKey string
	switch goos {
	case "linux":
		hypervKey = "hyperv_host"
	case "windows":
		hypervKey = "hyperv_role_installed"
	default:
		return
	}
	setMissing("virtualization_type", "none")
	setMissing(hypervKey, "false")
	setMissing("virtualization_role", virtualizationRole(cache["virtualization_type"], cache[hypervKey]))
}

// virtualizationRole returns guest, host or baremetal from the virtualization
// type and from whether the machine is a Hyper-V host ("true" or "false"). It
// returns "" when what is known does not decide it.
func virtualizationRole(virtType, hypervHost string) string {
	switch {
	case virtType != "" && virtType != "none":
		return "guest"
	case virtType == "" || hypervHost == "":
		return ""
	case hypervHost == "true":
		return "host"
	default:
		return "baremetal"
	}
}

// readBootTime returns the boot instant, or the zero time when it cannot be read.
func (c *Collector) readBootTime(ctx context.Context, hw HardwareCollector) time.Time {
	boot, err := hw.CollectBootTime(ctx)
	if err != nil {
		c.logger.Warn("Failed to read the boot time",
			"error", logging.SanitizeLogValue(err.Error()))
		return time.Time{}
	}
	return boot
}

// refreshHardware re-reads processor, memory, motherboard and boot time once the
// hardware interval is over. A fact that a read did not give keeps its value.
// Disks are not read again.
func (c *Collector) refreshHardware(ctx context.Context) {
	c.hwCacheMu.RLock()
	last := c.hwReadAt
	c.hwCacheMu.RUnlock()
	// A zero time means the first read, which a caller makes, has not happened.
	if last.IsZero() || time.Since(last) < c.hardwareInterval {
		return
	}

	started := time.Now()
	readCtx, cancel := context.WithTimeout(ctx, c.hardwareRereadTimeout)
	defer cancel()
	hw := c.hardwareCollector(readCtx)
	fresh := make(map[string]string)
	for _, read := range []hardwareSubRead{
		{"CPU", hw.CollectCPU},
		{"memory", hw.CollectMemory},
		{"motherboard", hw.CollectMotherboard},
	} {
		part := make(map[string]string)
		if err := read.collect(readCtx, part); err != nil {
			c.logger.Warn("Failed to re-read hardware information; keeping the last values",
				"part", read.name, "error", logging.SanitizeLogValue(err.Error()))
			continue
		}
		for k, v := range part {
			if v != "" {
				fresh[k] = v
			}
		}
	}
	boot := c.readBootTime(readCtx, hw)
	// Cancelled means Stop: no later run uses this read.
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	// A re-read that ran out of time is dropped as a whole, but counts as made,
	// so that a hanging tool is tried once per hardware interval.
	if readCtx.Err() != nil {
		c.logger.Warn("Hardware re-read did not end in time; keeping the last values")
		c.keepHardware(nil, time.Time{}, started)
		return
	}
	c.keepHardware(fresh, boot, started)
}

// keepHardware overlays a re-read on the held hardware facts.
func (c *Collector) keepHardware(fresh map[string]string, boot, readAt time.Time) {
	c.hwCacheMu.Lock()
	defer c.hwCacheMu.Unlock()
	mergeAttributes(c.hwCache, fresh)
	if !boot.IsZero() && (c.bootTime.IsZero() || boot.Sub(c.bootTime).Abs() >= bootTimeTolerance) {
		c.bootTime = boot
	}
	c.hwReadAt = readAt
}

// collectSoftwareInfo collects software and OS information using platform-specific collectors.
func (c *Collector) collectSoftwareInfo(ctx context.Context, attributes map[string]string) {
	swCollector := c.softwareCollector(ctx)

	// Collect OS information
	if err := swCollector.CollectOS(ctx, attributes); err != nil {
		c.logger.Error("Failed to collect OS information", "error", err)
	}

	// Collect installed packages/applications
	if err := swCollector.CollectPackages(ctx, attributes); err != nil {
		c.logger.Error("Failed to collect package information", "error", err)
	}

	// Collect service information
	if err := swCollector.CollectServices(ctx, attributes); err != nil {
		c.logger.Error("Failed to collect service information", "error", logging.SanitizeLogValue(err.Error()))
	}

	// Collect process information
	if err := swCollector.CollectProcesses(ctx, attributes); err != nil {
		c.logger.Error("Failed to collect process information", "error", err)
	}

	// Environment-based OS info as backup
	if osName := os.Getenv("OS"); osName != "" {
		attributes["env_os_name"] = osName
	}
}

func (c *Collector) softwareCollector(ctx context.Context) SoftwareCollector {
	if c.software != nil {
		return c.software
	}
	return NewSoftwareCollector(ctx)
}

// collectInstalledSoftware returns the installed programs, or nil when the
// platform has no such list or it could not be read.
func (c *Collector) collectInstalledSoftware(ctx context.Context) *installedSoftware {
	source, ok := c.softwareCollector(ctx).(installedProgramsSource)
	if !ok {
		return nil
	}
	programs, unread, err := source.InstalledPrograms(ctx)
	if err != nil {
		c.logger.Error("Failed to read installed programs",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	if unread > 0 {
		c.logger.Warn("Some installed program entries could not be read", "unread", unread)
	}
	readAt := time.Now()
	inventory, err := buildSoftwareInventory(programs, unread)
	if err != nil {
		c.logger.Error("Failed to bound installed programs",
			"error", logging.SanitizeLogValue(err.Error()))
		return nil
	}
	return &installedSoftware{inventory: inventory, readAt: readAt}
}

// keepSoftware makes read the current list unless it is nil or older than the
// one held.
func (c *Collector) keepSoftware(read *installedSoftware) {
	if read == nil {
		return
	}
	c.slowMu.Lock()
	defer c.slowMu.Unlock()
	if c.slowSoftware == nil || read.readAt.After(c.slowSoftware.readAt) {
		c.slowSoftware = read
	}
}

// appendSoftwareFragment adds the host:software fragment of the last good read,
// if there is one.
func (c *Collector) appendSoftwareFragment(
	fragments []*commonpb.Fragment, envelopes *map[string]*commonpb.FragmentEnvelope,
) []*commonpb.Fragment {
	c.slowMu.RLock()
	read := c.slowSoftware
	c.slowMu.RUnlock()
	if read == nil {
		return fragments
	}
	fragment, envelope, err := softwareFragment(*read)
	if err != nil {
		c.logger.Error("Failed to build the software fragment",
			"error", logging.SanitizeLogValue(err.Error()))
		return fragments
	}
	if *envelopes == nil {
		*envelopes = make(map[string]*commonpb.FragmentEnvelope)
	}
	(*envelopes)[fragment.FragmentId] = envelope
	return append(fragments, fragment)
}

// appendFirewallFragment adds the host:firewall fragment of obs, which is nil
// when the platform has no firewall profiles.
func (c *Collector) appendFirewallFragment(
	fragments []*commonpb.Fragment, envelopes *map[string]*commonpb.FragmentEnvelope, obs *firewallObservation,
) []*commonpb.Fragment {
	if obs == nil {
		return fragments
	}
	fragment, envelope, err := firewallFragment(*obs)
	if err != nil {
		c.logger.Error("Failed to build the firewall fragment",
			"error", logging.SanitizeLogValue(err.Error()))
		return fragments
	}
	if *envelopes == nil {
		*envelopes = make(map[string]*commonpb.FragmentEnvelope)
	}
	(*envelopes)[fragment.FragmentId] = envelope
	return append(fragments, fragment)
}

// networkCollector returns the given network collector, or that of the platform.
func (c *Collector) networkCollector() NetworkCollector {
	if c.network != nil {
		return c.network
	}
	return NewNetworkCollector()
}

// collectNetworkInfo copies the cached network facts into attributes, reading
// them first if no caller has yet.
func (c *Collector) collectNetworkInfo(_ context.Context, attributes map[string]string) {
	c.firstNetworkRead()

	c.netMu.RLock()
	defer c.netMu.RUnlock()
	mergeAttributes(attributes, c.netCache)
}

// firstNetworkRead fills the network cache once. Concurrent callers wait for it.
func (c *Collector) firstNetworkRead() {
	c.netOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), firstReadTimeout)
		defer cancel()
		c.keepNetwork(c.readNetwork(ctx))
	})
}

// refreshNetwork re-reads the network facts in a background run and replaces the
// cached set as a whole, unless the read failed. The first run follows right after the first read, so it
// does not read them again.
func (c *Collector) refreshNetwork(ctx context.Context, first bool) {
	if first {
		return
	}
	read := c.readNetwork(ctx)
	if ctx.Err() != nil || c.lostPrimaryMAC(read) {
		return
	}
	c.keepNetwork(read)
}

// lostPrimaryMAC reports whether read has no primary MAC address although the cached
// facts have one. The interfaces were not read then, and the system ID needs it.
func (c *Collector) lostPrimaryMAC(read map[string]string) bool {
	c.netMu.RLock()
	defer c.netMu.RUnlock()
	return read["primary_mac"] == "" && c.netCache["primary_mac"] != ""
}

func (c *Collector) keepNetwork(read map[string]string) {
	c.netMu.Lock()
	defer c.netMu.Unlock()
	c.netCache = read
}

// readNetwork collects network configuration information using platform-specific collectors.
func (c *Collector) readNetwork(ctx context.Context) map[string]string {
	attributes := make(map[string]string)
	netCollector := c.networkCollector()

	for _, read := range []struct {
		name    string
		collect func(context.Context, map[string]string) error
	}{
		{"interface", netCollector.CollectInterfaces},
		{"routing", netCollector.CollectRouting},
		{"DNS", netCollector.CollectDNS},
		{"firewall", netCollector.CollectFirewall},
	} {
		if err := read.collect(ctx, attributes); err != nil {
			c.logger.Error("Failed to collect network information",
				"part", read.name, "error", logging.SanitizeLogValue(err.Error()))
		}
	}
	return attributes
}

// collectFirewallProfiles reads the firewall profiles for the host:firewall
// fragment. It returns nil when the network collector has no such profiles.
func (c *Collector) collectFirewallProfiles(ctx context.Context) *firewallObservation {
	source, ok := c.networkCollector().(firewallProfilesSource)
	if !ok {
		return nil
	}
	profiles, err := source.FirewallProfiles(ctx)
	if err != nil {
		c.logger.Error("Failed to read the firewall profiles",
			"error", logging.SanitizeLogValue(err.Error()))
		profiles = unknownFirewallProfiles()
	}
	return &firewallObservation{profiles: profiles, readAt: time.Now()}
}

// collectDirectoryRoleInfo collects ad_pdc_emulator on the baseline fast path, so
// the observe sweep sees it. It is collected every cycle, never cached: after a
// FSMO transfer the new role holder must report on its next sweep.
func (c *Collector) collectDirectoryRoleInfo(ctx context.Context, attributes map[string]string) {
	resolver := c.pdcResolver
	if !c.pdcResolverSet {
		resolver = newPlatformPDCEmulatorResolver()
	}
	if err := collectPDCEmulator(ctx, resolver, attributes); err != nil {
		c.logger.Warn("Could not resolve the PDC emulator; reporting ad_pdc_emulator=false",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

func (c *Collector) securityCollector() SecurityCollector {
	if c.security != nil {
		return c.security
	}
	return NewSecurityCollector()
}

// collectSecurityInfo collects security attributes using platform-specific collectors.
func (c *Collector) collectSecurityInfo(ctx context.Context, attributes map[string]string) {
	secCollector := c.securityCollector()

	// Collect user information
	if err := secCollector.CollectUsers(ctx, attributes); err != nil {
		c.logger.Error("Failed to collect user information", "error", err)
	}

	// Collect group information
	if err := secCollector.CollectGroups(ctx, attributes); err != nil {
		c.logger.Error("Failed to collect group information", "error", err)
	}

	// Collect permission information
	if err := secCollector.CollectPermissions(ctx, attributes); err != nil {
		c.logger.Error("Failed to collect permission information", "error", err)
	}

	// Collect certificate information
	if err := secCollector.CollectCertificates(ctx, attributes); err != nil {
		c.logger.Error("Failed to collect certificate information", "error", err)
	}
}

// collectEnvironmentInfo collects environment and user information.
func (c *Collector) collectEnvironmentInfo(attributes map[string]string) {
	// User information
	if user := os.Getenv("USER"); user != "" {
		attributes["user"] = user
	}
	if home := os.Getenv("HOME"); home != "" {
		attributes["home_directory"] = home
	}

	// Path information
	if path := os.Getenv("PATH"); path != "" {
		// Store only the count to avoid exposing sensitive paths
		attributes["path_elements"] = fmt.Sprintf("%d", len(strings.Split(path, string(os.PathListSeparator))))
	}

	// Shell information
	if shell := os.Getenv("SHELL"); shell != "" {
		attributes["shell"] = shell
	}

	// Terminal information
	if term := os.Getenv("TERM"); term != "" {
		attributes["terminal"] = term
	}

	// Timezone
	if tz := os.Getenv("TZ"); tz != "" {
		attributes["timezone"] = tz
	} else {
		// Get timezone from system
		if zone, offset := time.Now().Zone(); zone != "" {
			attributes["timezone"] = zone
			attributes["timezone_offset"] = fmt.Sprintf("%d", offset)
		}
	}
}

// generateSystemID creates a stable system identifier from hardware characteristics.
//
// The system ID is generated from stable hardware identifiers like MAC addresses
// and hostname to ensure the same system gets the same ID across restarts.
func (c *Collector) generateSystemID(attributes map[string]string) string {
	// Use stable identifiers to generate system ID
	var identifiers []string

	// Primary MAC address (most stable)
	if mac := attributes["primary_mac"]; mac != "" {
		identifiers = append(identifiers, mac)
	}

	// Hostname (usually stable)
	if hostname := attributes["hostname"]; hostname != "" {
		identifiers = append(identifiers, hostname)
	}

	// CPU count and architecture (hardware characteristics). num_cpu is fixed for
	// the life of the process, unlike cpu_count, which is re-read.
	if cpuCount := attributes["num_cpu"]; cpuCount != "" {
		identifiers = append(identifiers, cpuCount)
	}
	if arch := attributes["arch"]; arch != "" {
		identifiers = append(identifiers, arch)
	}

	// If we have no stable identifiers, use runtime characteristics
	if len(identifiers) == 0 {
		identifiers = append(identifiers,
			attributes["runtime_os"],
			attributes["runtime_arch"],
			fmt.Sprintf("%d", time.Now().Unix()/3600), // Change hourly as fallback
		)
	}

	// Generate SHA256 hash of identifiers
	data := strings.Join(identifiers, "|")
	hash := sha256.Sum256([]byte(data))

	// Return first 16 characters of hex encoding
	return fmt.Sprintf("%x", hash[:8])
}

// generateSyncFingerprint creates a fingerprint for sync verification.
//
// This combines the system ID, number of attributes, and config hash into a single
// fingerprint that can be used to quickly verify if DNA and configuration are in sync.
func (c *Collector) generateSyncFingerprint(systemID string, attributes map[string]string, configHash string) string {
	// Combine stable elements for sync verification
	elements := []string{
		systemID,
		fmt.Sprintf("%d", len(attributes)),
		configHash,
	}

	// Generate SHA256 hash
	data := strings.Join(elements, "|")
	hash := sha256.Sum256([]byte(data))

	// Return first 12 characters for compact representation
	return fmt.Sprintf("%x", hash[:6])
}

// ComputeHash computes a deterministic SHA-256 hash of the given DNA attributes.
//
// The hash is stable across Go map iteration order: keys are sorted before
// hashing so the same attribute set always produces the same hash regardless
// of insertion order. Returns an empty string when attributes is nil or empty.
//
// Both the steward and the controller call this function with the same attribute
// set so that matching hashes confirm synchronisation without full retransmission.
func ComputeHash(attributes map[string]string) string {
	if len(attributes) == 0 {
		return ""
	}

	keys := make([]string, 0, len(attributes))
	for k := range attributes {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	h := sha256.New()
	for _, k := range keys {
		// Write errors on hash.Hash are documented as always nil; ignore per io.Writer contract.
		_, _ = fmt.Fprintf(h, "%s=%s\n", k, attributes[k])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// safeInt32 safely converts an int to int32 with bounds validation
func (c *Collector) safeInt32(value int) int32 {
	// Clamp to int32 max to prevent overflow
	if value > 2147483647 {
		return 2147483647
	}
	if value < -2147483648 {
		return -2147483648
	}
	return int32(value) // Safe: bounds validated above
}
