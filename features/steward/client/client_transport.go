// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package client provides transport client functionality for steward-controller communication.
//
// This package implements the steward-side client for communicating with
// the CFGMS controller using the gRPC-over-QUIC ControlPlaneProvider (control plane)
// and gRPC DataPlaneProvider (data plane). Both share the same transport_address
// received from the HTTP registration response.
// Story #516: Introduced TransportClient using gRPC providers.
package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"gopkg.in/yaml.v3"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controller "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/steward/commands"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	dna "github.com/cfgis/cfgms/features/steward/dna"
	"github.com/cfgis/cfgms/features/steward/driftdiff"
	"github.com/cfgis/cfgms/features/steward/execution"
	"github.com/cfgis/cfgms/features/steward/factory"
	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	"github.com/cfgis/cfgms/features/steward/operatorroster"
	stewardtesting "github.com/cfgis/cfgms/features/steward/testing"
	"github.com/cfgis/cfgms/pkg/cert"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	dataplaneInterfaces "github.com/cfgis/cfgms/pkg/dataplane/interfaces"
	grpcDP "github.com/cfgis/cfgms/pkg/dataplane/providers/grpc"
	dpTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/version"
)

// ErrCommandTermFenced is returned by the command receive path when an inbound
// command fails the Raft-term fence (Story #3436, ADR-029 Decision 6): its term
// is below the highest this steward has observed, or it omits the term after the
// ratchet has been set by a prior stamped command. It is a plain refusal, handled
// identically to the pre-existing ErrWrongSteward / ErrCommandReplay rejections —
// clientReceiveLoop (pkg/controlplane/providers/grpc/provider.go) only logs a
// non-nil handler error, so a fenced command never triggers a reconnect or a
// convergence-loop retry.
var ErrCommandTermFenced = errors.New("command rejected: raft term fenced")

// DNACollector is the interface used by the fact sender to read
// system attributes on each tick. Production code wraps dna.Collector; tests
// inject a stub returning deterministic attribute maps without real I/O.
type DNACollector interface {
	CollectAttributes(ctx context.Context) (map[string]string, error)

	// CollectFragments returns ADR-017 fragments for cluster:* resources from the
	// module monitor cache. Returns nil when no module source is wired.
	CollectFragments(ctx context.Context) []*commonpb.Fragment
}

// backgroundCollector is implemented by a DNACollector that reads its slow facts
// in background runs.
type backgroundCollector interface {
	// BackgroundRuns returns how many background runs have ended, whether one is
	// in progress, and a channel that is closed when the next one ends. A run
	// that ended with the collector is not counted.
	BackgroundRuns() (ended uint64, running bool, next <-chan struct{})

	// StartBackgroundRun starts a background run when one is due now, and does not
	// wait for it. The next one is counted from scheduled when the run was due
	// then, and from now otherwise. The first run comes with the first collection,
	// not from here.
	StartBackgroundRun(scheduled time.Time)
}

// ObserveModuleLoader loads steward modules by name for the Tier-2 whole-domain
// observe sweep (Issue #3104, ADR-024 Amendment 1 §3). Production code wraps
// factory.ModuleFactory; tests inject a deterministic in-memory implementation.
type ObserveModuleLoader interface {
	LoadModule(name string) (modules.Module, error)
	// StartUsedModule returns why the module name does not start, and nil when it
	// runs or LoadModule was never called for it.
	StartUsedModule(name string) error
	// ReplaceModule runs swap, which replaces the installed files of the module
	// name, while the loader runs no process of it.
	ReplaceModule(ctx context.Context, name string, swap func() error) error
	// Close stops every module process of the loader and starts none after it.
	Close(ctx context.Context)
}

// FragmentCollector is an optional extension of DNACollector. When the wired
// collector also implements this interface, the client maintains
// currentDNAFragments and currentDNAAggregateRoot for the partial-sync protocol
// (ADR-017 §7). The S5 story wires the real multi-fragment collector here.
//
// Named CollectFragmentsTracked (not CollectFragments) so a single type can
// implement both DNACollector.CollectFragments (no error, best-effort) and this
// tracked variant (error-returning, used for the partial-sync root) without a
// method-signature collision.
type FragmentCollector interface {
	CollectFragmentsTracked(ctx context.Context) ([]*commonpb.Fragment, error)
}

// maxRequestedFragmentIDs bounds the fragment_ids list accepted from a SYNC_DNA
// command. The controller only ever asks for IDs already in its stored manifest,
// so a list this long indicates a malformed or hostile command.
const maxRequestedFragmentIDs = 10000

// Bulk-lane request bounds and reply sizing.
const (
	// maxRequestedBuckets bounds the buckets list of a bulk=manifest request.
	maxRequestedBuckets = pkgdna.BucketCount
	// maxBulkReplyBytes is the canonical-byte budget of one bulk=fragments reply
	// transfer. Replies split on object boundaries, never inside one object.
	maxBulkReplyBytes = 8 << 20
)

// revocationManifestRefreshInterval is how often setupCommandHandler's periodic
// revocation-manifest refresh polls the controller (Issue #4400). Well below
// the 30-minute default of the convergence interval: a leaked operator certificate's exposure
// window is bounded by this interval (on top of however long the revocation itself
// takes), so this is a security control's polling cadence, not a config-sync one.
const revocationManifestRefreshInterval = 5 * time.Minute

// parseFragmentIDs normalises the fragment_ids param of a SYNC_DNA command into a
// []string.
//
// Command params cross the wire as map[string]string and are re-parsed on arrival:
// pkg/controlplane/providers/grpc.stringMapToInterfaceMap JSON-decodes any value
// that is valid JSON, so the JSON array the controller marshals arrives as
// []interface{}, NOT as the string it was sent as. Both shapes (plus a native
// []string from in-process transports) must therefore be accepted — asserting a
// single shape silently disables partial sync on the real control plane.
//
// Non-string elements and empty IDs are rejected rather than coerced, so a
// malformed command surfaces as an error instead of a silent no-op.
func parseFragmentIDs(raw interface{}) ([]string, error) {
	var ids []string

	switch v := raw.(type) {
	case nil:
		return nil, nil
	case string:
		if v == "" {
			return nil, nil
		}
		if err := json.Unmarshal([]byte(v), &ids); err != nil {
			return nil, fmt.Errorf("fragment_ids is not a JSON string array: %w", err)
		}
	case []string:
		ids = v
	case []interface{}:
		ids = make([]string, 0, len(v))
		for i, elem := range v {
			s, isString := elem.(string)
			if !isString {
				return nil, fmt.Errorf("fragment_ids[%d] is %T, want string", i, elem)
			}
			ids = append(ids, s)
		}
	default:
		return nil, fmt.Errorf("fragment_ids has unsupported type %T", raw)
	}

	if len(ids) > maxRequestedFragmentIDs {
		return nil, fmt.Errorf("fragment_ids contains %d entries, limit is %d",
			len(ids), maxRequestedFragmentIDs)
	}
	for i, id := range ids {
		if id == "" {
			return nil, fmt.Errorf("fragment_ids[%d] is empty", i)
		}
	}
	return ids, nil
}

// TransportClient represents the steward client using gRPC-over-QUIC for both
// control plane and data plane communication with the controller.
// Story #516: Connects once to transport_address for both CP and DP.
type TransportClient struct {
	mu sync.RWMutex

	// Steward identification
	stewardID string
	tenantID  string

	// Transport address (gRPC-over-QUIC, from registration response)
	transportAddress string

	// controllerHTTPSBaseURL is the controller HTTPS REST base for the desired_version
	// self-fetch path (Issue #2833). Empty disables self-fetch (degrade safe).
	controllerHTTPSBaseURL string
	// connectReports tells the controller over HTTPS why a connection attempt
	// failed (connect_report.go). Nil on a client not built by NewTransportClient.
	connectReports *connectReporter

	// Control plane provider (gRPC, Story #516)
	controlPlane controlplaneInterfaces.ControlPlaneProvider

	// Data plane session (gRPC, Story #516)
	dataPlaneSession dataplaneInterfaces.DataPlaneSession

	// Certificate path for mTLS (disk-based fallback when PEM certs unavailable)
	certPath string

	// Certificate PEMs (from registration response)
	caCertPEM        string
	serverCertPEM    string     // Controller's server cert for config signature verification (Story #315)
	signingCertPEMs  []string   // Issue #1816: mutable set of signing certs (rotation support)
	overlapExpiresAt *time.Time // Issue #1816: rotation overlap deadline for client-side expiry

	// signingTrustGen counts push_signing_cert updates to signingCertPEMs.
	// refetchConfigOnTrustChange records that a config transfer failed signature
	// verification against the current trust set, so the next push re-fetches
	// config (Issue #4678). Both are protected by mu.
	signingTrustGen            uint64
	refetchConfigOnTrustChange bool

	// signingPushWaiters holds the commands that wait for a signing certificate push
	// to end. signingPushWait overrides defaultSigningPushWait in tests; zero selects
	// the default.
	signingPushWaiters signingPushQueue
	signingPushWait    time.Duration

	// signingTrustMu serializes the read-compute-persist-apply sequence of
	// push_signing_cert and ReplaceSigningCertificates, so concurrent updates
	// each start from the previous result and neither the identity file nor
	// signingCertPEMs loses an update. It is separate from mu, which hot-path
	// readers take, and is always acquired before mu.
	signingTrustMu sync.Mutex

	// readmissionFetchPending is set while a goroutine of ReconnectReadmitted
	// waits for the control connection before it fetches the configuration.
	readmissionFetchPending atomic.Bool

	// dataPlaneDialMu makes one re-dial of the data connection run at a time. It
	// is acquired before mu.
	dataPlaneDialMu sync.Mutex

	// identityPersistFunc is called by the push-signing-cert handler to atomically
	// persist updated signing cert PEMs before in-memory state is updated (Issue #1816).
	// If nil, persistence is skipped and the cert is learned in memory only.
	identityPersistFunc func(signingCertPEMs []string, overlapExpiresAt *time.Time) error

	// transportAddressPersistFunc is called by the advertise_transport_address
	// handler to persist the controller's advertised transport address. If nil,
	// the address is not learned (Issue #6255).
	transportAddressPersistFunc func(addr string) error

	// advertiseAddressMu serializes advertise_transport_address handler runs so
	// two commands never interleave their compare-and-persist (Issue #6255).
	advertiseAddressMu sync.Mutex

	// certManager provides on-demand client certificate loading per TLS handshake (Issue #920).
	// When non-nil, GetClientCertificate is used instead of static PEM certs.
	certManager *cert.Manager

	// Command handler
	commandHandler *commands.Handler

	// manifestRefresher keeps the manifest of commandHandler's revocation verifier
	// current. Nil when no manifest can be fetched and on a client built report-only.
	// Guarded by mu.
	manifestRefresher *operatorroster.ManifestRefresher
	// manifestWaiters counts the commands in awaitRevocationManifest.
	manifestWaiters atomic.Int32

	// Configuration executor (unified engine — same as standalone mode)
	configExecutor *execution.Executor
	// retiredExecutors are replaced executors whose module processes are not
	// stopped yet (retireExecutorLocked). Guarded by mu.
	retiredExecutors map[*execution.Executor]struct{}

	// moduleDNAStore is the process-stable module-DNA snapshot shared across every
	// executor this client builds. InitializeConfigExecutor replaces configExecutor
	// on each connect/reconnect; a per-executor snapshot would be lost, so the store
	// lives on the (stable) client and is injected into each executor (#2520).
	moduleDNAStore *execution.ModuleDNASnapshot

	// eventEmitter sends convergence observation events to the controller via LogStream.
	// Initialised once by InitializeConfigExecutor; nil until then.
	eventEmitter *EventEmitter

	// osqueryStream answers live queries of the controller (osquery_stream.go).
	// osqueryStopped is set for good by Disconnect and EnterReportOnly. Both are
	// protected by mu. In tests osqueryRun replaces the runner of the installed
	// osquery, and osqueryCheckParents the check of the folders above the work
	// folder; both are nil in production.
	osqueryStream       *osqueryStream
	osqueryStopped      bool
	osqueryRun          osqueryRunFunc
	osqueryCheckParents func(path string) error

	// Command authentication settings (Story #919)
	// moduleTrustMode mirrors TransportConfig.ModuleTrustMode; see that field's doc
	// comment for why the revocation-manifest fetch (Issue #4400) reuses it rather
	// than taking its own configuration knob.
	moduleTrustMode stewardtypes.ModuleTrustMode

	// remoteTerminalDisabled mirrors TransportConfig.RemoteTerminalDisabled.
	remoteTerminalDisabled bool

	// moduleTrustAdditionalPublishers mirrors
	// TransportConfig.ModuleTrustAdditionalPublishers — steward.cfg's
	// module_trust.additional_publishers, forwarded to every executor's
	// auto-created ModuleFactory so strict-mode bundle verification (Issue
	// #4410/#4426) sees the same additional-publisher list every other
	// module_trust consumer does.
	moduleTrustAdditionalPublishers []string

	commandReplayWindow   time.Duration
	commandMaxParamsBytes int

	// Raft-term fence (Story #3436, ADR-029 Decision 6). Held on TransportClient,
	// not commands.Handler: setupCommandHandler builds a fresh Handler on every
	// reconnect, so scoping the ratchet there would let a forced reconnect silently
	// reset it. Guarded by mu.
	// fenceRatchet persists the two fields across restarts (#3437).
	termRatchetSet  bool
	highestTermSeen uint64
	// inflightTerms counts stamped commands that passed the fence compare and
	// have not yet finished dispatch, keyed by term. A concurrent command with a
	// lower term than any entry is refused, so the compare and the commit cannot
	// be raced apart (Issue #5090).
	inflightTerms map[uint64]int
	fenceRatchet  *stewardconfig.FenceRatchet

	// Script signature verification policy (Issue #1671). Wired into the command
	// handler by setupCommandHandler so CommandExecuteScript signature enforcement
	// is active in controller-connected deployments, not just standalone mode.
	scriptSigning stewardconfig.ScriptSigningConfig
	publicBeta    bool

	// Last configuration received from the controller (for scheduled re-convergence)
	lastConfigYAML    []byte
	lastConfigMu      sync.RWMutex
	lastConfigVersion string
	// lastConfigContentID is the identifier the controller sent with
	// lastConfigYAML; a convergence tick names it to ask whether the
	// configuration changed. Empty when the controller sent none.
	lastConfigContentID string
	// lastConfigSeq is the config fetch sequence number of lastConfigYAML; a
	// convergence tick observes the config's launcher declaration with it, so
	// the declaration of a newer accepted fetch wins.
	lastConfigSeq uint64

	// configApplyMu serializes config application: a config sync's store,
	// apply, monitor start, launcher start and DNA publish, the drop of a
	// removed configuration, and a convergence tick's apply and status
	// publish. The steward version and launcher steps that follow run after it
	// is released, and act only while configGen is unchanged. Taken through
	// lockConfigApply, never with a command's context, after the config fetch
	// and its signature check. Clients of one steward share it (hostApplyLock).
	configApplyMu hostApplyLock
	// configGen counts changes of the config in force (a config applied, a
	// config removed). Written under configApplyMu.
	configGen atomic.Uint64
	// configFetchSeq numbers config fetches in the order they start; a fetch
	// takes its number before GetConfiguration.
	configFetchSeq atomic.Uint64
	// configAppliedSeq is the number of the last fetch whose result (a config
	// or the controller's "no configuration") was applied; a result of an
	// older fetch is stale and discarded. Protected by configApplyMu.
	configAppliedSeq uint64
	// scheduledPullBound limits the pull a convergence tick makes, which the
	// tick's own apply waits for.
	scheduledPullBound time.Duration
	// configApplyWaitHook, when set (tests only), is called when a config
	// application finds configApplyMu held and starts waiting for it.
	configApplyWaitHook func()

	// Convergence loop control
	convergenceStop  chan struct{}
	convergeInterval time.Duration // cfg-driven; updated on each sync_config
	// convergeIntervalCh wakes the convergence loop when convergeInterval
	// changes so it resets its ticker immediately. Without it the running
	// ticker keeps its stale period (the 30-minute startup default) until the
	// next tick fires — a cfg lowering converge_interval would not take effect
	// for up to 30 minutes. Buffered (1) so senders never block.
	convergeIntervalCh chan struct{}

	// Connection state — single flag for unified gRPC transport
	connected bool

	// disconnected guards the one-time close of heartbeatStop/convergenceStop/
	// factSenderStop in Disconnect. A pushed-upgrade graceful self-exit (Issue #2001)
	// adds a second shutdown trigger path (runCancel → runCtx.Done → Disconnect), so
	// Disconnect can now legitimately be invoked more than once; closing an already-closed
	// channel panics, so the close is gated on this flag under c.mu.
	disconnected bool

	// onDisconnect is the hook SetOnDisconnect installs. The first Disconnect
	// takes it under c.mu and runs it after releasing c.mu. Guarded by c.mu.
	onDisconnect func()

	// Heartbeat
	heartbeatInterval time.Duration
	heartbeatStop     chan struct{}
	// heartbeatJitter, when positive, replaces heartbeatJitterMax for this
	// client. A test seam.
	heartbeatJitter time.Duration
	// rng is the per-instance RNG for per-tick heartbeat jitter (epic #1664).
	// Only accessed from the startHeartbeat goroutine; no mutex required.
	rng *rand.Rand

	// offlineQueue persists reports locally when the controller is unreachable.
	// Issue #419: drained in order after a successful reconnect.
	offlineQueue *OfflineQueue

	// secretStore is the steward's secret store, retained here so that
	// InitializeConfigExecutor can pass it to the unified Executor's default
	// factory. Modules implementing SecretStoreInjectable (e.g. hyperv) need
	// the store wired into the factory before Configure runs. Without this,
	// every controller-pushed config that touches a hyperv resource fails
	// with `hyperv: secret store must be injected before Configure`.
	secretStore secretsif.SecretStore

	// DNA state for hash-based sync (Issue #418).
	// dnaMu guards currentDNAHash, currentDNAAttrs, lastPublishedDNA,
	// currentDNAFragments, currentDNAAggregateRoot, and lastPublishedFragments.
	dnaMu                   sync.RWMutex
	currentDNAHash          string               // SHA-256 hash of most-recently collected DNA (Issue #2521)
	currentDNAAttrs         map[string]string    // full enriched snapshot of most-recently collected DNA (Issue #2521)
	lastPublishedDNA        map[string]string    // full DNA from the last PublishDNAUpdate call (used as config-apply fallback)
	currentDNAFragments     []*commonpb.Fragment // fragments from last fragment-collection (Issue #2906)
	currentDNAAggregateRoot string               // AggregateRoot of currentDNAFragments (Issue #2906)
	moduleFragmentIDs       map[string]bool      // ids that the last read of the executor gave, also of some that were left out of currentDNAFragments
	currentDNAHostOnly      bool                 // currentDNAFragments was collected as a report-only client

	// fragmentsLeftOut holds the ids, as one string, that boundStoredFragments left
	// out the last time.
	fragmentsLeftOut atomic.Value

	// dnaCollectMu makes each read of the collector and the store of its fragments
	// one step. Without it, a collection that read the host before the slow facts
	// arrived could be stored after one that has them. The observe sweep takes it
	// only to store (storeSweptDNA). Taken before dnaMu; no network send runs
	// under it.
	dnaCollectMu sync.Mutex

	// Bulk lane: per-object fragments are held apart from currentDNAFragments so
	// the host aggregate root, the control-plane DNA event and full-sync
	// snapshots never see them. All guarded by dnaMu, in memory only, rebuilt by
	// the next observe sweep.
	currentBulkFragments   []*commonpb.Fragment          // per-object fragments from the last sweep
	currentBulkByID        map[string]*commonpb.Fragment // index over currentBulkFragments
	currentBulkRoot        string                        // dna.BulkRoot of currentBulkFragments; "" when none
	bulkKinds              map[string]bool               // per-object kinds seen in sweep specs
	lastPublishedFragments []*commonpb.Fragment          // fragments from the last successful PublishDNAUpdate (Issue #3330)

	// driftDiffs buffers drift-diff records accumulated since the last DNA sync
	// (Issue #3373). The drift handler registered in InitializeConfigExecutor appends;
	// the DNA send path drains on each SYNC_DNA cycle. The buffer is bounded and
	// drop-oldest because only the controller triggers a drain: a partitioned steward
	// must not grow this without limit while waiting for SYNC_DNA. See
	// driftdiff.Accumulator. Held by value so a directly-constructed TransportClient
	// still gets a bounded, working buffer rather than a nil one that discards.
	driftDiffs driftdiff.Accumulator

	// The fact sender (fact_sender.go). runEnded holds one pending signal that a
	// convergence run has ended, with the time of its tick. moduleChanged holds one
	// that module state may have changed between two runs.
	runEnded       chan time.Time
	moduleChanged  chan struct{}
	factSenderStop chan struct{}
	factTiming     factTiming
	// factSends is the history that the clients of this process share. Without one
	// the senders of this client use ownFactSends, which is held by value so that a
	// directly-constructed TransportClient has one too.
	factSends    *FactSendHistory
	ownFactSends FactSendHistory
	// dnaCollector is the DNA collection implementation used by the fact sender.
	// Injectable for testing; production code uses dna.NewCollector.
	dnaCollector DNACollector

	// Tier-2 whole-domain observe sweep (Issue #3104, ADR-024 Amendment 1 §3).
	// observeSweepN is the cadence: run sweep every Nth convergence cycle.
	// 0 = disabled. Protected by mu.
	observeSweepN int
	// observeSweepCounter counts convergence ticks toward the next sweep.
	// Resets to 0 after each sweep. Protected by mu.
	observeSweepCounter int
	// observeModuleLoader loads modules by name for the Tier-2 sweep.
	// Nil = disabled. Injectable for testing. Protected by mu.
	observeModuleLoader ObserveModuleLoader
	// observeSweepDue is set by the convergence tick whose sweep has to be
	// requested. The fact sender takes it with that run and asks for the sweep after
	// the read and the send of the run.
	observeSweepDue atomic.Bool
	// observeSweepInFlight is the single-flight guard for handleObserveModules.
	// Command handlers run one goroutine per command, and the cadence of
	// countObserveSweepTick keeps firing while a sweep is still running
	// (a module Get slower than N convergence ticks yields two in-flight
	// observe_modules commands with distinct IDs, which replay de-duplication
	// does not catch). Overlapping sweeps would drive concurrent module loads
	// and concurrent fragment merges, so a second sweep is dropped while one is
	// in flight rather than queued — the dropped sweep's work is fully covered
	// by the next cadence tick.
	observeSweepInFlight atomic.Bool

	// certStoreDir is the on-disk cert/identity directory. The upgrade handler
	// downloads binaries to a subdirectory here. (Issue #1943)
	certStoreDir          string
	admissionWindow       time.Duration
	onIdentityRejected    func(cause error)
	hostAttributes        func() map[string]string
	initialConnectTimeout time.Duration

	// revokedVersions is the controller-supplied list of revoked steward versions.
	// Protected by revokedVersionsMu. Updated via SetRevokedVersions. (Issue #1943)
	revokedVersionsMu sync.RWMutex
	revokedVersions   []string

	// upgradeAllowDowngrade permits installing a version ≤ the running version.
	// From steward.cfg upgrade.allow_downgrade. Protected by mu. (Issue #1943)
	upgradeAllowDowngrade bool
	// localUpgradeAllowDowngrade is the steward.cfg value upgradeAllowDowngrade
	// started from; it is in force again when the controller removes the
	// steward's configuration. Set at construction only.
	localUpgradeAllowDowngrade bool

	// lastStagedVersion and lastStagedBinaryPath record the version and on-disk
	// path of the binary most recently staged by handlePushStewardBinary.
	// TriggerConvergence uses them to re-issue the launcher swap when the
	// desired_version config key is set and the running binary hasn't changed yet.
	// Protected by mu. (Issue #2260)
	lastStagedVersion    string
	lastStagedBinaryPath string

	// launcherSwapFunc is the function invoked to call the launcher swap subcommand.
	// When nil the default exec.CommandContext implementation is used. Injectable
	// for testing so tests do not require the launcher binary on disk. (Issue #1943)
	launcherSwapFunc func(ctx context.Context, launcherPath, version, binaryPath string) error

	// upgradePublisherTrustStore, when non-nil, overrides CFGMSPublisherIdentity()
	// in the signature verification step. Injectable for testing. (Issue #1943)
	upgradePublisherTrustStore trust.TrustStore

	// upgradeHTTPClient, when non-nil, overrides the default mTLS HTTP client
	// used by the upgrade download step. Injectable for testing. (Issue #1943)
	upgradeHTTPClient *http.Client

	// pushDownloadJitter, when non-nil, replaces the random [0, 1s) jitter added to
	// each push-download retry wait. Injectable for testing.
	pushDownloadJitter func() time.Duration

	// launcherPathOverride, when non-empty, overrides the compile-time constant
	// launcher path returned by launcherPath(). Injectable for testing. (Issue #1943)
	launcherPathOverride string

	// launcherUpdatePathsOverride and launcherGuardSpawnerOverride, when set,
	// replace launcherupdate.DefaultPaths() and launcherupdate.NewGuardSpawner()
	// for PlaceLauncher. Injectable for testing (temp dirs, a recording spawner
	// in place of the OS guard facility). Protected by mu.
	launcherUpdatePathsOverride  *launcherupdate.Paths
	launcherGuardSpawnerOverride launcherupdate.GuardSpawner

	// dataPlane is this client's own data plane provider. No other client uses
	// it, so starting and stopping it never touches the data connection of
	// another client in the process.
	dataPlane dataplaneInterfaces.DataPlaneProvider

	// launcherPlaceMu serializes PlaceLauncher calls: one launcher placement
	// at a time per steward process.
	launcherPlaceMu sync.Mutex

	// upgradeExclusion keeps steward-binary upgrades and launcher placements
	// in this process from starting beside each other.
	upgradeExclusion upgradeExclusionState

	// launcherConverge keeps the convergence tick and the config-apply path
	// from fetching a declared launcher at the same time, and remembers which
	// launcher-convergence warnings were already logged.
	launcherConverge launcherConvergeState

	// launcherIdentityMu guards launcherSHA256 and launcherSHA256Done. The
	// launcher binary is hashed at most once successfully per process (it cannot
	// change without a service restart); a failed read is not cached, so a later
	// DNA enrichment retries it.
	// launcherRootOverride, when set, replaces the launcher install root the
	// launcher-change markers are read from. Injectable for testing.
	launcherRootOverride string

	launcherIdentityMu sync.Mutex
	launcherSHA256     string
	launcherSHA256Done bool

	// shutdownFunc triggers a graceful shutdown of the steward process. After a
	// successful push_steward_binary swap the upgrade handler schedules this so
	// the launcher's supervise loop re-execs the now-current staged binary. In
	// production it is wired (via SetShutdownFunc) to cancel the steward's root
	// context, which drives the clean Disconnect+return path in runSteward — NOT
	// a hard os.Exit. Injectable for testing so unit tests never exit the test
	// binary. When nil the upgrade handler logs and skips the trigger. (Issue #2001)
	shutdownFunc func()

	// shutdownCtx is the steward's RUN context (process lifecycle). It is cancelled
	// only on a real shutdown path — SCM stop, OS signal, or runCancel — and is the
	// context the upgrade grace-delay timer watches for early-exit. It must NOT be a
	// per-command context: those are cancelled the instant a command handler returns
	// (executeCommand's `defer cancel()`), which would always win the race against
	// the grace delay and suppress the auto-apply self-exit. Wired via SetShutdownFunc.
	// When nil the upgrade handler falls back to a plain timer with no early-exit.
	// Protected by mu. (Issue #2003)
	shutdownCtx context.Context

	// pendingUpgradeSelfExit records that a launcher-managed push_steward_binary
	// swap was staged while shutdownFunc was still nil — the swap arrived in the
	// window between command subscription (Connect → SubscribeCommands) and the
	// SetShutdownFunc wiring in main.go. Without recovery the staged (possibly
	// broken) binary would silently defer to an unbounded "next restart" with the
	// launcher's startup-window auto-rollback never firing. When set, SetShutdownFunc
	// fires the deferred graceful self-exit as soon as the trigger is wired.
	// Protected by mu. (Issue #2602)
	pendingUpgradeSelfExit bool

	// launcherManaged reports whether this steward is supervised by a launcher
	// that will re-exec the staged binary after a graceful exit. It is defaulted
	// in NewTransportClient from os.Getenv(version.EnvStewardLauncherManaged)=="1"
	// (the launcher sets that env on its child). After a successful upgrade swap,
	// the handler self-exits ONLY when this is true; a bare/standalone steward
	// (dev, fleet-e2e, systemd-without-launcher) stages the binary and keeps
	// running, applying it on the next restart. Without this gate a bare steward
	// would self-exit with nothing to re-exec it — downtime, or a crash loop as
	// the controller redelivers the upgrade on each reconnect. Test-injectable
	// (set directly), consistent with launcherSwapFunc/shutdownFunc. Protected by
	// mu. (Issue #2003)
	launcherManaged bool

	// upgradeShutdownGraceDelay is how long the upgrade handler waits, after the
	// push_steward_binary handler returns, before invoking shutdownFunc. The delay
	// gives commands.Handler.executeCommand time to publish the EventCommand
	// completion ack before the process exits — otherwise the controller could
	// record the upgrade command as timed-out. A value of 0 (the zero value) means
	// "use defaultUpgradeShutdownGraceDelay (3s)"; tests that want a small real
	// timer set an explicit small positive value. Protected by mu. (Issue #2001)
	upgradeShutdownGraceDelay time.Duration

	// statusFunc returns the current health status string for the periodic heartbeat.
	// When nil, "healthy" is used as the default. Set via SetStatusFunc after
	// connection to wire in the subsystem state tracker. (Issue #2034)
	statusFunc func() string

	// reasons is the health-reason registry sent on every heartbeat. Created
	// lazily; may be replaced via UseHealthReasons. Guarded by reasonsMu.
	reasonsMu sync.Mutex
	reasons   *HealthReasonRegistry

	// shutdownScheduleFunc schedules trigger to run after delay. When nil the
	// default real implementation (a timer goroutine) is used. Injectable for
	// testing so the grace delay is exercised synchronously without time.Sleep
	// and without spawning detached goroutines. (Issue #2001)
	shutdownScheduleFunc func(delay time.Duration, trigger func())

	// Report-only link state (report_only.go). reportOnly is set by
	// TransportConfig.ReportOnly or EnterReportOnly and never cleared: leaving
	// report-only means a restart. The inbound callbacks and the drop counters
	// are guarded by reportOnlyMu.
	reportOnly       atomic.Bool
	inventoryLoop    atomic.Bool // StartDNAInventoryLoop has started its loop
	reportOnlyMu     sync.Mutex
	tamperHandler    func(locked bool)
	controllerLocked bool // a TamperState{locked: true} arrived
	pullRefused      bool // report-only because of a refused pull, before any such lock
	refusalLifted    bool // TamperState{locked: false} arrived after that
	repairHandler    func(req cpTypes.RepairRequest)
	lockedCmdHandler LockedCommandHandler
	lockedTrust      *commands.LockedTrust
	reportOnlyParts  []string
	droppedInbound   map[string]int64

	// Logger
	logger logging.Logger
}

// defaultUpgradeShutdownGraceDelay is the default grace period between the
// push_steward_binary handler returning and the graceful shutdown firing.
//
// 3s comfortably exceeds the in-process publish of EventCommandCompleted, which
// is sub-millisecond in tests. It does NOT guarantee the controller has
// network-acked the event before the process exits; the offline event queue is
// the durability backstop — if the steward exits before the ack reaches the
// controller, the queued completion event is redelivered on the next connect
// (drainOfflineQueue). (Issue #2001)
const defaultUpgradeShutdownGraceDelay = 3 * time.Second

// TransportConfig holds configuration for the gRPC-over-QUIC transport client.
type TransportConfig struct {
	// ControllerURL is the gRPC-over-QUIC transport address (e.g., "controller:4433").
	// Received from the registration response as transport_address.
	ControllerURL string

	// ControllerHTTPSBaseURL is the controller's HTTPS REST base (e.g.
	// "https://controller:9080"). The desired_version self-fetch builds the binary
	// download URL from it (Issue #2833), and the operator revocation manifest is
	// fetched from it. Distinct from ControllerURL, which is the QUIC transport address.
	// The steward defaults it to the controller URL it is configured to register with
	// (install URL, else compiled URL) as scheme://host[:port] when that URL is https;
	// CFGMS_CONTROLLER_HTTPS_URL is an optional override, and an invalid override leaves
	// it empty. When empty the steward cannot self-fetch or fetch the manifest. The
	// self-fetch pins its host to the transport host before any download.
	ControllerHTTPSBaseURL string

	// RegistrationToken for initial registration
	RegistrationToken string

	// TLSCertPath for mTLS (optional if PEM certs provided from registration)
	TLSCertPath string

	// CACertPEM is the CA certificate PEM (for TLS verification)
	CACertPEM string

	// ClientCertPEM is the client certificate PEM (for mTLS)
	ClientCertPEM string

	// ServerCertPEM is the controller's server certificate PEM (for config signature verification)
	// Story #315: Used to verify configurations signed by the controller
	ServerCertPEM string

	// SigningCertPEM is the controller's dedicated signing certificate PEM (Story #377).
	// When present and SigningCertPEMs is empty, it seeds the runtime signingCertPEMs slice
	// in NewTransportClient for backward compatibility. Registration call sites need not change.
	SigningCertPEM string

	// SigningCertPEMs is the mutable set of signing certs (Issue #1816).
	// When non-empty, takes precedence over SigningCertPEM for seeding signingCertPEMs.
	SigningCertPEMs []string

	// IdentityPersistFunc is called by the push-signing-cert handler to atomically
	// persist updated signing cert PEMs before the in-memory state is updated (Issue #1816).
	// If nil, persistence is skipped (cert learned in memory only).
	IdentityPersistFunc func(signingCertPEMs []string, overlapExpiresAt *time.Time) error

	// TransportAddressPersistFunc is called by the advertise_transport_address
	// handler with a validated host:port that differs from the address this client
	// was built with. It persists the address for the next stored-identity
	// reconnect; the running client keeps its current address (Issue #6255).
	// If nil, the advertised address is not learned.
	TransportAddressPersistFunc func(addr string) error

	// HeartbeatInterval for periodic heartbeats
	HeartbeatInterval time.Duration

	// QueueDir is the directory used to persist the offline report queue.
	// If empty the queue operates in-memory only (events are lost on restart).
	// Issue #419: set this to a stable path (e.g. steward data directory) for
	// durable offline queueing across restarts.
	QueueDir string

	// MaxQueueSize is the maximum number of events to retain in the offline
	// queue before the oldest is evicted. Defaults to 1000.
	MaxQueueSize int

	// MaxQueueAge is the maximum time an event is kept in the offline queue
	// before being discarded. Defaults to 24 hours.
	MaxQueueAge time.Duration

	// SignedCommandReplayWindow is the maximum age of an accepted command timestamp.
	// Commands older than this are rejected as potential replays.
	// Zero means the commands.Handler default (5 minutes) applies.
	SignedCommandReplayWindow time.Duration

	// SignedCommandMaxParamsBytes is the maximum JSON-serialized size of Command.Params.
	// Zero means the commands.Handler default (65536 bytes) applies.
	SignedCommandMaxParamsBytes int

	// ScriptSigning is the steward-level script signing policy loaded from the
	// local steward config. It is wired into the command handler so that
	// CommandExecuteScript signature verification (library-script TrustedKeys
	// enforcement, require_signed_adhoc, operator-cert CA chaining) is active in
	// controller-connected production deployments (Issue #1671). The zero value
	// means signing enforcement is inactive (policy: none).
	ScriptSigning stewardconfig.ScriptSigningConfig

	// ModuleTrustMode is steward.cfg's module_trust.mode (strict/controller/bypass,
	// CLAUDE.md's "Threat Model" section). Reused, not duplicated, as the trust mode
	// for the operator-certificate revocation manifest fetch (Issue #4400) — both
	// decide the same question, "does this steward independently verify a
	// controller-signed artifact, or trust the controller's live word for it", so one
	// config value answers it for both. The zero value is treated as
	// stewardtypes.ModuleTrustModeController, matching features/steward/config's own
	// default for an unset mode.
	ModuleTrustMode stewardtypes.ModuleTrustMode

	// RemoteTerminalDisabled is steward.cfg's remote_terminal.enabled: false. Set
	// only from the local file at start-up; never from controller-delivered config.
	// The zero value keeps remote terminal enabled. (Issue #5146)
	RemoteTerminalDisabled bool

	// ModuleTrustAdditionalPublishers is steward.cfg's
	// module_trust.additional_publishers — publisher names trusted in addition
	// to the baked-in CFGMS identity, consulted only when ModuleTrustMode is
	// "strict". Forwarded to every executor's auto-created ModuleFactory so
	// installed-bundle loading (Issue #4410) honours the same list
	// StewardTrustEnforcer.VerifyForLoad does.
	ModuleTrustAdditionalPublishers []string

	// PublicBeta enables the fail-closed connected-execution contract. It
	// requires signed ad-hoc commands and a valid, loaded controller CA root.
	// Development and tests must opt out explicitly by leaving this false.
	PublicBeta bool

	// CertManager provides on-demand client certificate loading for TLS handshakes
	// (Issue #920). When non-nil, GetClientCertificate is used per handshake so
	// certificate rotations are picked up automatically. When nil the client falls
	// back to disk-path or environment-variable certificate loading.
	CertManager *cert.Manager

	// SecretStore is used by the offline queue to persist its AES-256-GCM
	// encryption key across restarts (Issue #920). May be nil.
	SecretStore secretsif.SecretStore

	// CertStoreDir is the on-disk cert/identity directory used by the upgrade
	// handler to download and stage new steward binaries. When empty the upgrade
	// handler returns an error. (Issue #1943)
	CertStoreDir string

	// AdmissionWindow, when set, makes Connect fail with an error wrapping
	// controlplane interfaces.ErrIdentityRejected when the controller definitively
	// refuses this identity, waiting up to this long after the control stream
	// opens for its verdict (Issue #4532). An unreachable controller is retried
	// until ctx ends either way. Zero — right after a fresh registration — retries
	// every failure. The stored-identity reconnect sets it so a rejected identity
	// hands control back to the registration fallback.
	AdmissionWindow time.Duration

	// HostAttributes supplies the host provenance attributes sent to the
	// controller on every ControlChannel dial (ADR-034 §2). Called per dial so a
	// reconnect reports current values. Nil sends none.
	HostAttributes func() map[string]string

	// InitialConnectTimeout bounds the initial control-plane dial (Issue #4532).
	// Zero retries until the controller is reachable — right after a fresh
	// registration. The stored-identity reconnect sets it so an unreachable
	// controller hands control back to the re-admission sequence.
	InitialConnectTimeout time.Duration

	// UpgradeAllowDowngrade, when true, permits the upgrade handler to install a
	// steward version older than or equal to the currently running version.
	// Mirrors steward.cfg upgrade.allow_downgrade. (Issue #1943)
	UpgradeAllowDowngrade bool

	// UpgradePublisherTrustStore, when non-nil, overrides CFGMSPublisherIdentity()
	// during steward binary signature verification. Intended for test environments
	// only — production deployments leave this nil. (Issue #1948)
	UpgradePublisherTrustStore trust.TrustStore

	// LauncherUpdatePaths and LauncherGuardSpawner, when set, replace
	// launcherupdate.DefaultPaths() and launcherupdate.NewGuardSpawner() for
	// launcher placement (temp dirs and a recording spawner in tests that run a
	// whole controller and steward). Intended for test environments only —
	// production deployments leave both nil.
	LauncherUpdatePaths  *launcherupdate.Paths
	LauncherGuardSpawner launcherupdate.GuardSpawner

	// DataPlaneProvider, when set, is the data plane provider the client uses
	// instead of a gRPC provider it creates for itself. The client starts and stops
	// it, so it must not be shared with another client. A test sets it to observe
	// the provider. Production deployments leave it nil.
	DataPlaneProvider dataplaneInterfaces.DataPlaneProvider

	// DNACollector reads the facts of the device for the fact sender. When nil, no
	// facts are read. Injectable for testing — production code passes a
	// real dna.Collector via main.go after registration.
	DNACollector DNACollector

	// FactSends holds the sends that the limit of the fact sender counts. The clients
	// of one steward process share it. When nil, the client counts only its own sends.
	FactSends *FactSendHistory

	// ObserveSweepN sets the Tier-2 observe sweep cadence: every Nth convergence
	// cycle the steward publishes an EventObserveSweepRequest so the controller can
	// push back the resolved observe-module set (Issue #3104, ADR-024 Amendment 1 §3).
	// 0 (the zero value) disables the sweep.
	ObserveSweepN int

	// ObserveModuleLoader loads steward modules by name for the Tier-2 sweep.
	// When nil, the sweep runs but cannot execute module Get calls (no-op).
	// Production code wires factory.ModuleFactory; tests inject a deterministic
	// in-memory implementation.
	ObserveModuleLoader ObserveModuleLoader

	// ReportOnly makes the client a report-only link (report_only.go): it
	// connects with the stored mTLS identity, sends heartbeats with reasons, DNA
	// inventory and logs out, and enforces nothing the controller sends. Its
	// offline queue is in memory only whatever QueueDir and SecretStore say.
	ReportOnly bool

	// Logger for client logging
	Logger logging.Logger
}

func validControllerCARoots(caPEM string, now time.Time) (*x509.CertPool, error) {
	if caPEM == "" {
		return nil, fmt.Errorf("controller CA PEM is empty")
	}
	remaining := []byte(caPEM)
	validRoots := 0
	for {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		remaining = rest
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("controller CA PEM contains unexpected block %q", block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse controller CA certificate: %w", err)
		}
		if !certificate.IsCA || !certificate.BasicConstraintsValid ||
			certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("controller signing root %q is not a certificate authority", certificate.Subject.CommonName)
		}
		if now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
			return nil, fmt.Errorf("controller signing root %q is not currently valid", certificate.Subject.CommonName)
		}
		validRoots++
	}
	if strings.TrimSpace(string(remaining)) != "" {
		return nil, fmt.Errorf("controller CA PEM contains malformed trailing data")
	}
	if validRoots == 0 {
		return nil, fmt.Errorf("controller CA PEM contains no valid certificate roots")
	}
	pool, err := cert.CertPoolFromPEM([]byte(caPEM))
	if err != nil {
		return nil, err
	}
	return pool, nil
}

// seedSigningCertPEMs seeds signingCertPEMs from the multi-cert field if
// provided; otherwise it falls back to the singular SigningCertPEM for backward
// compatibility. The result is de-duplicated.
func seedSigningCertPEMs(cfg *TransportConfig) []string {
	signingCertPEMs := cfg.SigningCertPEMs
	if len(signingCertPEMs) == 0 && cfg.SigningCertPEM != "" {
		signingCertPEMs = []string{cfg.SigningCertPEM}
	}
	return dedupeSigningCertPEMs(signingCertPEMs)
}

// NewTransportClient creates a new steward transport client.
func NewTransportClient(cfg *TransportConfig) (*TransportClient, error) {
	if cfg.ControllerURL == "" {
		return nil, fmt.Errorf("controller URL is required")
	}
	if cfg.Logger == nil {
		return nil, fmt.Errorf("logger is required")
	}
	if cfg.PublicBeta {
		if !cfg.ScriptSigning.RequireSignedAdhoc {
			return nil, fmt.Errorf("public-beta connected execution requires require_signed_adhoc: true")
		}
		if _, err := validControllerCARoots(cfg.CACertPEM, time.Now()); err != nil {
			return nil, fmt.Errorf("public-beta connected execution requires valid controller signing roots: %w", err)
		}
	}

	heartbeatInterval := cfg.HeartbeatInterval
	if heartbeatInterval == 0 {
		heartbeatInterval = 20 * time.Second // epic #1664: 20s base + [0,10s) jitter
	}

	// Per-instance RNG for per-tick heartbeat jitter (epic #1664).
	rng := rand.New(rand.NewSource(time.Now().UnixNano())) //#nosec G404 -- non-crypto jitter

	// Initialize offline queue for durable report persistence (Issue #419).
	// Pass the SecretStore so the encryption key is persisted across restarts (Issue #920).
	queueDir, queueSecrets := offlineQueueStorage(cfg)
	offlineQueue, err := NewOfflineQueue(OfflineQueueConfig{
		Dir:         queueDir,
		MaxSize:     cfg.MaxQueueSize,
		MaxAge:      cfg.MaxQueueAge,
		SecretStore: queueSecrets,
		Logger:      cfg.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to initialize offline queue: %w", err)
	}

	// Load Raft-term fence ratchet state persisted from a previous run (#3437).
	// If no state file exists (first boot or after an enrollment reset) both fields
	// default to zero — the ratchet starts in the "never seen a stamped command"
	// state and behaves identically to the pre-#3437 in-memory-only behaviour.
	fenceRatchet := stewardconfig.NewFenceRatchet(cfg.CertStoreDir)
	ratchetSet, highestTermSeen, err := fenceRatchet.Load()
	if err != nil {
		// Corrupt or unreadable state file: log and start fresh rather than
		// refusing to start. The fence still works in-memory for this run. ERROR
		// level because a lost ratchet silently drops the fencing high-water mark.
		cfg.Logger.Error("failed to load persisted fence ratchet state; starting fresh",
			"path", logging.SanitizeLogValue(filepath.Join(cfg.CertStoreDir, "fence_ratchet.json")),
			"error", logging.SanitizeLogValue(err.Error()))
	}

	signingCertPEMs := seedSigningCertPEMs(cfg)

	c := &TransportClient{
		heartbeatInterval:               heartbeatInterval,
		rng:                             rng,
		heartbeatStop:                   make(chan struct{}),
		convergenceStop:                 make(chan struct{}),
		factSenderStop:                  make(chan struct{}),
		convergeInterval:                defaultConvergeInterval,
		scheduledPullBound:              defaultScheduledPullBound,
		convergeIntervalCh:              make(chan struct{}, 1),
		runEnded:                        make(chan time.Time, 1),
		moduleChanged:                   make(chan struct{}, 1),
		dnaCollector:                    cfg.DNACollector,
		factSends:                       cfg.FactSends,
		transportAddress:                cfg.ControllerURL,
		controllerHTTPSBaseURL:          cfg.ControllerHTTPSBaseURL,
		certPath:                        cfg.TLSCertPath,
		caCertPEM:                       cfg.CACertPEM,
		serverCertPEM:                   cfg.ServerCertPEM,
		signingCertPEMs:                 signingCertPEMs,
		certManager:                     cfg.CertManager,
		offlineQueue:                    offlineQueue,
		commandReplayWindow:             cfg.SignedCommandReplayWindow,
		commandMaxParamsBytes:           cfg.SignedCommandMaxParamsBytes,
		scriptSigning:                   cfg.ScriptSigning,
		moduleTrustMode:                 cfg.ModuleTrustMode,
		remoteTerminalDisabled:          cfg.RemoteTerminalDisabled,
		moduleTrustAdditionalPublishers: cfg.ModuleTrustAdditionalPublishers,
		publicBeta:                      cfg.PublicBeta,
		identityPersistFunc:             cfg.IdentityPersistFunc,
		transportAddressPersistFunc:     cfg.TransportAddressPersistFunc,
		secretStore:                     cfg.SecretStore,
		certStoreDir:                    cfg.CertStoreDir,
		admissionWindow:                 cfg.AdmissionWindow,
		hostAttributes:                  cfg.HostAttributes,
		initialConnectTimeout:           cfg.InitialConnectTimeout,
		fenceRatchet:                    fenceRatchet,
		termRatchetSet:                  ratchetSet,
		highestTermSeen:                 highestTermSeen,
		upgradeAllowDowngrade:           cfg.UpgradeAllowDowngrade,
		localUpgradeAllowDowngrade:      cfg.UpgradeAllowDowngrade,
		upgradePublisherTrustStore:      cfg.UpgradePublisherTrustStore,
		launcherUpdatePathsOverride:     cfg.LauncherUpdatePaths,
		launcherGuardSpawnerOverride:    cfg.LauncherGuardSpawner,
		dataPlane:                       dataPlaneProviderFor(cfg),
		// Self-exit after a pushed-upgrade swap only when a launcher is supervising
		// this process (it sets EnvStewardLauncherManaged=1 on its child). (Issue #2003)
		launcherManaged:     os.Getenv(version.EnvStewardLauncherManaged) == "1",
		observeSweepN:       cfg.ObserveSweepN,
		observeModuleLoader: cfg.ObserveModuleLoader,
		logger:              cfg.Logger,
	}
	c.applyReportOnlyConfig(cfg)
	c.connectReports = newConnectReporter(c)

	c.configApplyMu.share(cfg.CertStoreDir)
	return c, nil
}

// InitializeConfigExecutor creates and initializes the configuration executor.
// This must be called after the client is connected but before config sync.
// Uses the unified execution engine (all 7 modules, Get→Compare→Set→Verify).
func (c *TransportClient) InitializeConfigExecutor(tenantID string) error {
	c.mu.RLock()
	stewardID := c.stewardID
	controlPlane := c.controlPlane
	existingEmitter := c.eventEmitter // may already be set by setupCommandHandler (Issue #2143)
	c.mu.RUnlock()

	// Reuse the EventEmitter started in setupCommandHandler when available; otherwise
	// build one now (e.g. standalone InitializeConfigExecutor call without prior Connect).
	// ADR-012 §2: emitter shares the control-plane gRPC connection.
	emitter := existingEmitter
	if emitter == nil {
		if cp, ok := controlPlane.(*grpcCP.Provider); ok {
			if tc := cp.TransportClient(); tc != nil {
				emitter = NewEventEmitter(EventEmitterConfig{
					ClientSource: cp.TransportClient,
					StewardID:    stewardID,
					Logger:       c.logger,
					OnPanic:      c.recordComponentPanic,
				})
			}
		}
	}

	// Ensure the shared module-DNA store exists so it survives executor re-init on
	// reconnect (#2520). Created once, reused by every executor this client builds.
	c.mu.Lock()
	if c.moduleDNAStore == nil {
		c.moduleDNAStore = execution.NewModuleDNASnapshot()
	}
	moduleDNAStore := c.moduleDNAStore
	observeLoader := c.observeModuleLoader
	c.mu.Unlock()

	execCfg := &execution.ExecutorConfig{
		TenantID:          tenantID,
		Logger:            c.logger,
		SecretStore:       c.secretStore,
		StewardID:         stewardID,
		ModuleDNASnapshot: moduleDNAStore,
		// Wires installed bundle module loading (Issue #4410) into the factory
		// NewExecutor auto-creates for this — the controller-connected —
		// steward path, which sets no Factory field of its own. mode and
		// additional_publishers are forwarded exactly as configured, never
		// hardcoded, so strict-mode verification (Issue #4426) is honoured.
		ModuleRuntime:        factory.NewDefaultModuleRuntime(),
		ModuleTrustMode:      c.moduleTrustMode,
		AdditionalPublishers: c.moduleTrustAdditionalPublishers,
		// Explicit rather than relying on executor.go's 120s fallback (Issue
		// #3801): now that sync_config's ApplyConfiguration/StartMonitors run
		// under a context with no command-level deadline (see the
		// CommandSyncConfig handler above), this is the real effective budget
		// per module.Get/Set/verifyChanges call (ADR-012 §7). 120s comfortably
		// covers observed cloud-image VM provisioning (25-27s) with headroom
		// for slower hosts while still bounding a wedged module.
		ModuleCallTimeoutSec: 120,
	}
	// Controller-issued initial passwords (Issue #5555) are requested over the
	// unary IssueInitialCredential RPC on the shared transport connection, never as
	// a control-plane event: events pass through the offline queue, which persists
	// to disk. The client resolves the gRPC client per call, so it follows
	// reconnects.
	if cp, ok := controlPlane.(*grpcCP.Provider); ok {
		execCfg.CredentialClient = NewCredentialClient(cp.TransportClient)
	}
	// Assign the emitter only when one was built. ExecutorConfig.EventEmitter is an
	// interface, so assigning a nil *EventEmitter unconditionally would store a
	// typed-nil: the executor's `if e.eventEmitter != nil` guard passes and the first
	// drift detection calls Enqueue on a nil receiver, panicking the steward. That
	// happens whenever the control plane is not a *grpcCP.Provider or has no
	// transport client yet.
	if emitter != nil {
		execCfg.EventEmitter = emitter
	}
	if observeLoader != nil {
		execCfg.ObserveLoader = observeLoader
	}
	executor, err := execution.NewExecutor(execCfg)
	if err != nil {
		return fmt.Errorf("failed to create config executor: %w", err)
	}

	// Wire the drift-diff accumulator (ADR-022 §6, Issue #3373). The handler
	// builds a DriftDiffRecord from the StateDiff and appends it to the pending
	// accumulator; the DNA send path drains the accumulator on each sync cycle.
	executor.SetDriftEventHandler(func(resourceName string, _ string, diff *stewardtesting.StateDiff) {
		c.lastConfigMu.RLock()
		configRevision := c.lastConfigVersion
		c.lastConfigMu.RUnlock()

		rec := driftdiff.BuildRecord(diff, configRevision)
		if rec == nil {
			// No resource identifier on the diff: the record could not be addressed
			// to an entity-graph EID on the controller side, so it is not buffered.
			c.logger.Warn("managed resource drift carried no resource identifier; drift-diff record not produced",
				"resource", logging.SanitizeLogValue(resourceName))
			return
		}
		c.driftDiffs.Append(rec)
		c.logger.Debug("drift-diff record accumulated for next DNA sync",
			"resource", logging.SanitizeLogValue(resourceName),
			"fragment_id", logging.SanitizeLogValue(rec.FragmentID),
			"field_count", len(rec.Fields))
	})

	if err := c.adoptExecutor(executor, emitter); err != nil {
		return err
	}
	c.logger.Info("Configuration executor initialized", "tenant_id", tenantID,
		"steward_id", logging.RedactedID(stewardID), "event_emitter", emitter != nil)
	return nil
}

// Connect establishes gRPC control plane and data plane connections to the controller.
// Both use the unified transport_address over QUIC. The data plane is initialized
// eagerly alongside the control plane — no lazy connect_dataplane command required.
// Story #516: Unified gRPC-over-QUIC connection for both control and data plane.
func (c *TransportClient) Connect(ctx context.Context) error {
	c.logger.Info("Connecting to controller via gRPC transport")

	c.mu.RLock()
	stewardID := c.stewardID
	controlPlane := c.controlPlane
	transportAddress := c.transportAddress
	tenantID := c.tenantID
	c.mu.RUnlock()

	if stewardID == "" {
		return fmt.Errorf("not registered - call SetStewardID first")
	}
	if c.reportOnly.Load() {
		return c.connectReportOnly(ctx)
	}

	// Create TLS configuration for gRPC-over-QUIC. mTLS is mandatory; a
	// configuration failure is fatal — there is no legitimate path without TLS.
	tlsConfig, err := c.createTLSConfig()
	if err != nil {
		return fmt.Errorf("failed to create TLS config: %w", err)
	}
	if tlsConfig == nil {
		return fmt.Errorf("failed to create TLS config: no TLS configuration was produced " +
			"and no error was reported; refusing to connect without mutual TLS")
	}

	// Initialize and start the gRPC control plane provider (connects over QUIC).
	providerPreset := controlPlane != nil
	controlPlane, err = c.ensureControlPlane(ctx, controlPlane, stewardID, transportAddress, tenantID, tlsConfig)
	if err != nil {
		return err
	}
	c.installInboundHooks(controlPlane)
	if err := c.startControlPlane(ctx, controlPlane, transportAddress, stewardID, providerPreset); err != nil {
		return err
	}

	// Initialize gRPC data plane provider eagerly — shares the same transport_address
	if err := c.connectDataPlane(ctx, transportAddress, stewardID, tlsConfig); err != nil {
		return err
	}

	if err := c.subscribeCommands(ctx, controlPlane, stewardID); err != nil {
		// The caller gets no client to disconnect, only this error.
		c.closeDataPlane(ctx)
		return err
	}

	c.mu.Lock()
	c.connected = true
	c.mu.Unlock()

	c.startOsqueryStream()
	c.autoInitializeConfigExecutor()

	// Drain any events queued during the offline period (Issue #419).
	// Done synchronously before starting the heartbeat so the controller
	// receives a complete history before the next heartbeat arrives.
	c.drainOfflineQueue(ctx)

	// Pull any config stored while this steward was offline (Issue #1720).
	// Runs in a background goroutine so Connect() returns promptly. A non-nil
	// error (e.g. no config stored yet) is logged at Info level and ignored —
	// the absence of config is a valid first-connect state.
	// No outer deadline here: the executor's per-call ModuleCallTimeoutSec budget
	// (ADR-012 §7) already bounds each individual module.Get/Set/verifyChanges
	// invocation. An additional outer cap would silently truncate long-running but
	// legitimate Set calls (e.g. large installer downloads) to 30s even when the
	// module's declared budget is 120s (Issue #2480).
	// #nosec G118 -- on-connect sync intentionally survives Connect's caller;
	// every module operation is bounded by its declared ModuleCallTimeoutSec.
	c.startOnConnectSync()

	// Start heartbeat
	// #nosec G118 -- heartbeat is client-owned, each send has a five-second
	// timeout, and Disconnect closes heartbeatStop to end the goroutine.
	go c.startHeartbeat()

	c.logger.Info("Connected to controller successfully via gRPC transport")
	return nil
}

// subscribeCommands sets up the command handler and subscribes it to the commands
// that arrive on controlPlane.
func (c *TransportClient) subscribeCommands(ctx context.Context, controlPlane controlplaneInterfaces.ControlPlaneProvider, stewardID string) error {
	cmdHandler, err := c.setupCommandHandler(ctx, stewardID)
	if err != nil {
		return fmt.Errorf("failed to setup command handler: %w", err)
	}

	c.mu.Lock()
	c.commandHandler = cmdHandler
	c.mu.Unlock()

	receive := func(ctx context.Context, sc *cpTypes.SignedCommand) error {
		err := c.receiveCommand(ctx, sc, cmdHandler.HandleCommand)
		// Reached only when the dispatch did not panic (a panic unwinds to the recover
		// of the provider or of receiveBesideQueue), so a completed command clears the
		// panic reason.
		c.healthReasonRegistry().ClearIfCode(componentCommandHandle, healthReasonCodePanic)
		return err
	}
	c.logger.Info("Subscribing to commands", "steward_id", logging.RedactedID(stewardID))
	if err := controlPlane.SubscribeCommands(ctx, stewardID, func(ctx context.Context, sc *cpTypes.SignedCommand) error {
		if c.needsRevocationManifest(sc) {
			go c.receiveBesideQueue(ctx, sc, receive)
			return nil
		}
		return receive(ctx, sc)
	}); err != nil {
		return fmt.Errorf("failed to subscribe to commands: %w", err)
	}
	return nil
}

// autoInitializeConfigExecutor initializes the config executor when the tenant
// ID is already known and no executor has been set. This lets the on-connect
// sync run without the caller needing to call InitializeConfigExecutor first.
// (Issue #1720)
func (c *TransportClient) autoInitializeConfigExecutor() {
	c.mu.RLock()
	hasExecutor := c.configExecutor != nil
	knownTenant := c.tenantID
	c.mu.RUnlock()
	if !hasExecutor && knownTenant != "" {
		if initErr := c.InitializeConfigExecutor(knownTenant); initErr != nil {
			c.logger.Warn("Could not auto-initialize config executor during connect", "error", initErr)
		}
	}
}

// ensureControlPlane returns cp, or when it is nil creates the control plane
// provider and records it on the client.
func (c *TransportClient) ensureControlPlane(ctx context.Context, cp controlplaneInterfaces.ControlPlaneProvider, stewardID, transportAddress, tenantID string, tlsConfig *tls.Config) (controlplaneInterfaces.ControlPlaneProvider, error) {
	if cp != nil {
		return cp, nil
	}
	cp, err := c.newControlPlaneProvider(ctx, stewardID, transportAddress, tenantID, tlsConfig)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.controlPlane = cp
	c.mu.Unlock()
	return cp, nil
}

// startControlPlane connects cp to the controller when it is not connected yet.
// A provider that was handed in rather than created here is then told to declare
// this build's capabilities (a provider created here declares as the first
// message of each stream it opens).
func (c *TransportClient) startControlPlane(ctx context.Context, cp controlplaneInterfaces.ControlPlaneProvider, transportAddress, stewardID string, preset bool) error {
	if !cp.IsConnected() {
		c.logger.Info("Starting gRPC control plane connection", "addr", transportAddress)
		if err := cp.Start(ctx); err != nil {
			return fmt.Errorf("failed to start gRPC control plane: %w", err)
		}
		c.logger.Info("gRPC control plane connection established")
	}
	if preset {
		c.declareCapabilities(ctx, cp, stewardID)
	}
	return nil
}

// declareCapabilities declares this build's capabilities on a control plane
// provider. It never waits for a reply: the controller sends none. A provider
// that cannot declare, or a failed send, is logged and ignored; the controller
// then runs the steward on the baseline profile.
func (c *TransportClient) declareCapabilities(ctx context.Context, cp controlplaneInterfaces.ControlPlaneProvider, stewardID string) {
	sender, ok := cp.(controlplaneInterfaces.CapabilitiesSender)
	if !ok {
		return
	}
	caps := grpcCP.LocalCapabilities(stewardID)
	if err := sender.SendCapabilities(ctx, &caps); err != nil {
		c.logger.Warn("Failed to declare capabilities to controller",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// newControlPlaneProvider creates and initializes the steward's gRPC control
// plane client provider for transportAddress. mTLS is mandatory: a nil tlsConfig
// is refused.
func (c *TransportClient) newControlPlaneProvider(ctx context.Context, stewardID, transportAddress, tenantID string, tlsConfig *tls.Config) (controlplaneInterfaces.ControlPlaneProvider, error) {
	c.logger.Info("Initializing gRPC control plane provider",
		"addr", transportAddress, "steward_id", logging.RedactedID(stewardID))

	provider := grpcCP.New(grpcCP.ModeClient, grpcCP.WithHostAttributes(c.hostAttributes),
		grpcCP.WithOnIdentityRejected(c.fireIdentityRejected),
		// Why a connection attempt failed goes to the controller over HTTPS.
		grpcCP.WithOnConnectFailure(c.connectReports.report),
		// The first message of every stream, the first and each reconnect, is the
		// capability declaration, derived from what this build handles. The
		// controller never replies and nothing here waits for it, so an older
		// controller, which ignores the message, is unaffected.
		grpcCP.WithStewardCapabilities(grpcCP.LocalCapabilities(stewardID)),
		grpcCP.WithPanicHook(func(component string, recovered interface{}) {
			// The provider has already logged the sanitized panic; only the
			// fixed-string reason reaches the heartbeat.
			_ = recovered
			c.SetHealthReason(component, healthReasonCodePanic, panicReasonMessage(component))
		}))

	providerCfg := map[string]interface{}{
		"mode":       "client",
		"addr":       transportAddress,
		"steward_id": stewardID,
		"logger":     c.logger,
	}
	if tenantID != "" {
		providerCfg["tenant_id"] = tenantID
	}
	if c.admissionWindow > 0 {
		providerCfg["admission_window"] = c.admissionWindow
	}
	if c.initialConnectTimeout > 0 {
		providerCfg["initial_connect_timeout"] = c.initialConnectTimeout
	}
	if tlsConfig == nil {
		return nil, fmt.Errorf("refusing to initialize gRPC control plane provider without a TLS configuration; mutual TLS is mandatory")
	}
	providerCfg["tls_config"] = tlsConfig

	if err := provider.Initialize(ctx, providerCfg); err != nil {
		return nil, fmt.Errorf("failed to initialize gRPC control plane provider: %w", err)
	}
	return provider, nil
}

// receiveCommand is the steward's command-receive path (Story #3436): it enforces
// the Raft-term fence before an inbound command reaches the authenticated dispatch
// pipeline (commands.Handler.HandleCommand, passed as dispatch). Extracted as its
// own method — rather than inlined in the SubscribeCommands closure — so the
// ordering (fence check strictly before dispatch) is directly unit-testable.
func (c *TransportClient) receiveCommand(
	ctx context.Context,
	sc *cpTypes.SignedCommand,
	dispatch func(context.Context, *cpTypes.SignedCommand) error,
) error {
	attempt := func() error {
		if err := c.awaitRevocationManifest(ctx, sc); err != nil {
			return err
		}
		return c.attemptCommand(ctx, sc, dispatch)
	}
	err := c.checkInStreamOrder(ctx, sc, attempt)
	if err != nil {
		// Before the report: a slow control channel must not hold up a later push.
		sc.Position.EndPush()
		c.reportRejection(ctx, sc, err)
	}
	return err
}

// checkInStreamOrder checks one command against the state that the signing certificate
// pushes before it on the control stream leave behind. A push waits for them and is then
// checked once. Any other command is checked at once, and one more time after them when
// its signature did not verify.
//
// A command has no stream position when it was received in report-only, where no push is
// accepted, or did not come from a control plane provider. retryAfterSigningPush orders
// those by their first failed check.
func (c *TransportClient) checkInStreamOrder(ctx context.Context, sc *cpTypes.SignedCommand, attempt func() error) error {
	if sc.Position != nil {
		return c.checkAtPosition(ctx, sc, attempt)
	}
	err := attempt()
	var refused *commands.SignatureCheckError
	if errors.As(err, &refused) {
		return c.retryAfterSigningPush(ctx, sc, refused, attempt)
	}
	return err
}

// checkAtPosition checks a command that has a stream position. A waiting push holds no
// term reservation, which would refuse other commands: the attempt after the wait
// includes the term fence.
func (c *TransportClient) checkAtPosition(ctx context.Context, sc *cpTypes.SignedCommand, attempt func() error) error {
	isPush := sc.Command.Type == cpTypes.CommandPushSigningCert
	if isPush {
		c.awaitEarlierPushes(ctx, sc)
	}
	// Also for a command that did not wait itself: it can have been held behind one that did.
	if c.dropsReceivedCommands(ctx) {
		return fmt.Errorf("%w: the client stopped before the command was checked", commands.ErrUnauthenticatedCommand)
	}
	err := attempt()
	var refused *commands.SignatureCheckError
	if isPush || !errors.As(err, &refused) {
		return err
	}
	return c.recheckAfterEarlierPushes(ctx, sc, refused, attempt)
}

// recheckAfterEarlierPushes gives a command that failed the signature check one more
// attempt after the pushes that came before it. The attempt can only have another result
// when one of them replaced the verifier since the failed check read it.
func (c *TransportClient) recheckAfterEarlierPushes(
	ctx context.Context,
	sc *cpTypes.SignedCommand,
	refused *commands.SignatureCheckError,
	attempt func() error,
) error {
	c.awaitEarlierPushes(ctx, sc)
	_, verifierChanged := refused.SigningPush()
	if !verifierChanged || c.dropsReceivedCommands(ctx) {
		return refused
	}
	return attempt()
}

// dropsReceivedCommands reports whether a command that was received before must no longer
// run. The control plane drops commands from the moment the client is report-only, but
// only on receipt.
func (c *TransportClient) dropsReceivedCommands(ctx context.Context) bool {
	return ctx.Err() != nil || c.reportOnly.Load()
}

// awaitEarlierPushes blocks until every push that came before sc on the control stream
// has ended, the time limit is reached or ctx ends. It does not wait when
// maxSigningPushWaiters commands do.
func (c *TransportClient) awaitEarlierPushes(ctx context.Context, sc *cpTypes.SignedCommand) {
	earlierEnded := sc.Position.EarlierPushesEnded()
	select {
	case <-earlierEnded:
		return
	default:
	}
	_, leave, ok := c.signingPushWaiters.join()
	if !ok {
		c.logger.Warn("Too many commands wait for signing certificate pushes; checking this one now",
			"command_id", logging.SanitizeLogValue(sc.Command.ID))
		return
	}
	defer leave()
	c.logger.Info("Command waits for the signing certificate pushes that came before it",
		"command_id", logging.SanitizeLogValue(sc.Command.ID),
		"command_type", logging.SanitizeLogValue(string(sc.Command.Type)))

	ctx, cancel := context.WithTimeout(ctx, c.signingPushWaitLimit())
	defer cancel()
	select {
	case <-earlierEnded:
	case <-ctx.Done():
		c.logger.Warn("Signing certificate pushes that came before a command did not end while it waited",
			"command_id", logging.SanitizeLogValue(sc.Command.ID))
	}
}

func (c *TransportClient) signingPushWaitLimit() time.Duration {
	if c.signingPushWait == 0 {
		return defaultSigningPushWait
	}
	return c.signingPushWait
}

// maxManifestWaiters bounds the commands that wait for a revocation manifest at the
// same time. A command over the bound is checked at once.
const maxManifestWaiters = 32

// needsRevocationManifest reports whether sc has an X.509 operator proof while the client
// has no fresh revocation manifest, as on a new connection whose first fetch still runs.
func (c *TransportClient) needsRevocationManifest(sc *cpTypes.SignedCommand) bool {
	c.mu.RLock()
	refresher := c.manifestRefresher
	c.mu.RUnlock()
	return refresher != nil && !refresher.Fresh() && commands.HasX509OperatorProof(sc)
}

// receiveBesideQueue receives a command that can wait for the revocation manifest. It
// runs in its own goroutine: the control plane hands over the commands it held before
// the subscription one after another, and the wait must not delay the ones behind it.
func (c *TransportClient) receiveBesideQueue(ctx context.Context, sc *cpTypes.SignedCommand, receive func(context.Context, *cpTypes.SignedCommand) error) {
	if err := recoverToError(c.logger, componentCommandHandle, c.recordComponentPanic, func() error { return receive(ctx, sc) }); err != nil {
		c.logger.Error("command handler error",
			"command_id", logging.SanitizeLogValue(sc.Command.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// awaitRevocationManifest holds a command that needs a revocation manifest until a fetch
// has ended (ManifestRefresher.AwaitFresh). The dispatch then checks the certificate, and
// refuses it when there is still no fresh manifest. The wait comes before the term
// reservation and before the command ID is recorded, and only for a command of the
// controller for this steward.
func (c *TransportClient) awaitRevocationManifest(ctx context.Context, sc *cpTypes.SignedCommand) error {
	if !c.needsRevocationManifest(sc) {
		return nil
	}
	c.mu.RLock()
	handler, refresher := c.commandHandler, c.manifestRefresher
	c.mu.RUnlock()
	if err := handler.PrecheckOrigin(sc); err != nil {
		var badSignature *commands.SignatureCheckError
		if errors.As(err, &badSignature) {
			// Not left to the dispatch: a signing push that ends in between would let the
			// command pass there without the wait. The caller checks it again after the push.
			return err
		}
		return nil // The dispatch refuses it.
	}
	defer c.manifestWaiters.Add(-1)
	if c.manifestWaiters.Add(1) > maxManifestWaiters {
		c.logger.Warn("Too many commands wait for the revocation manifest; checking this one now",
			"command_id", logging.SanitizeLogValue(sc.Command.ID))
		return nil
	}
	c.logger.Info("Command waits for the revocation manifest",
		"command_id", logging.SanitizeLogValue(sc.Command.ID),
		"command_type", logging.SanitizeLogValue(string(sc.Command.Type)))
	refresher.AwaitFresh(ctx)
	if c.dropsReceivedCommands(ctx) || c.clientStopping() {
		return fmt.Errorf("%w: the client stopped while the command waited for the revocation manifest", commands.ErrUnauthenticatedCommand)
	}
	return nil
}

// attemptCommand runs the fence check and the dispatch for one command, once. It
// holds no term reservation when it returns.
func (c *TransportClient) attemptCommand(
	ctx context.Context,
	sc *cpTypes.SignedCommand,
	dispatch func(context.Context, *cpTypes.SignedCommand) error,
) error {
	if err := c.checkTermFence(sc); err != nil {
		return err
	}
	if err := dispatch(ctx, sc); err != nil {
		c.releaseTermFence(sc)
		return err
	}
	// dispatch returned nil, so the command passed signature, steward ID,
	// timestamp, replay, size and script pre-flight checks. Only now may its
	// (unsigned) term move the ratchet — and only if the handler actually
	// verified a signature (a handler without a verifier skips that check).
	if c.commandsSignatureVerified() {
		c.commitTermFence(sc)
	} else {
		c.releaseTermFence(sc)
	}
	return nil
}

const (
	// defaultSigningPushWait bounds the time one command waits for signing
	// certificate pushes to end. A push saves one small file and takes well under a
	// second; the limit covers a slow disk and still reports the refusal soon.
	defaultSigningPushWait = 10 * time.Second

	// maxSigningPushWaiters bounds the commands that wait at the same time, so a
	// flood of badly signed commands cannot hold goroutines. A controller sends a
	// steward only a few commands within the time of one push.
	maxSigningPushWaiters = 8
)

// retryAfterSigningPush gives a command without a stream position that failed the
// signature check one more attempt when a signing certificate push can have changed the result. A command
// signed with a certificate that is still being applied arrives as badly signed, and
// the controller does not send a refused command again.
//
// Waiting commands get their attempt one at a time, in the order their first check
// failed, and only while no push is in progress. A second push that waits here is
// therefore applied before a command that waits behind it, signed with the
// certificate that push carries, is checked.
func (c *TransportClient) retryAfterSigningPush(
	ctx context.Context,
	sc *cpTypes.SignedCommand,
	refused *commands.SignatureCheckError,
	attempt func() error,
) error {
	lastAttempt := func() error {
		// The control plane drops commands from the moment the client is
		// report-only, but only on receipt; this one was received before.
		if c.reportOnly.Load() {
			return refused
		}
		return attempt()
	}
	inProgress, verifierChanged := refused.SigningPush()
	if verifierChanged {
		return lastAttempt()
	}
	if inProgress == nil {
		return refused
	}
	turn, leave, ok := c.signingPushWaiters.join()
	if !ok {
		return refused
	}
	defer leave()
	c.logger.Info("Command signature check failed while a signing certificate push is being applied; checking it again after the push",
		"command_id", logging.SanitizeLogValue(sc.Command.ID))
	if !c.awaitSigningPush(ctx, turn, refused) {
		// One of several pushes can have been applied while another is still open.
		_, verifierChanged = refused.SigningPush()
		if ctx.Err() != nil || !verifierChanged {
			return refused
		}
	}
	return lastAttempt()
}

// awaitSigningPush blocks until it is the command's turn and no signing certificate
// push is in progress. It reports false when the time limit or ctx ended the wait.
func (c *TransportClient) awaitSigningPush(ctx context.Context, turn <-chan struct{}, refused *commands.SignatureCheckError) bool {
	ctx, cancel := context.WithTimeout(ctx, c.signingPushWaitLimit())
	defer cancel()

	for next := turn; next != nil; next, _ = refused.SigningPush() {
		select {
		case <-next:
		case <-ctx.Done():
			return false
		}
	}
	return ctx.Err() == nil
}

// signingPushQueue holds the waiting commands in the order they joined. The turn of the
// first one has come. A command with a stream position joins only to be counted: its
// position orders it, not its turn.
type signingPushQueue struct {
	mu    sync.Mutex
	turns []chan struct{}
}

// join adds a command to the queue. turn is closed when its turn has come, and leave
// removes it. It reports false when maxSigningPushWaiters commands already wait.
func (q *signingPushQueue) join() (turn <-chan struct{}, leave func(), ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.turns) >= maxSigningPushWaiters {
		return nil, nil, false
	}
	mine := make(chan struct{})
	q.turns = append(q.turns, mine)
	if len(q.turns) == 1 {
		close(mine)
	}
	return mine, func() { q.remove(mine) }, true
}

func (q *signingPushQueue) remove(mine chan struct{}) {
	q.mu.Lock()
	defer q.mu.Unlock()
	i := slices.Index(q.turns, mine)
	q.turns = slices.Delete(q.turns, i, i+1)
	if i == 0 && len(q.turns) > 0 {
		close(q.turns[0])
	}
}

// Rejection reason codes carried in the rejection Response (Issue #4569). The
// controller's CommandRejectionRecorder accepts exactly this set.
const (
	rejectionTermFenced      = "term_fenced"
	rejectionUnauthenticated = "unauthenticated"
	rejectionWrongSteward    = "wrong_steward"
	rejectionStaleTimestamp  = "stale_timestamp"
	rejectionDuplicateID     = "duplicate_id"
	rejectionParamsTooLarge  = "params_too_large"
	rejectionInvalidCommand  = "invalid_command"
)

// rejectionSendTimeout bounds the rejection report so a slow control channel
// cannot hold a receive goroutine.
const rejectionSendTimeout = 5 * time.Second

// rejectionReason maps a receive-path error to its reason code and whether the
// controller may retry the command. The first matching row wins. Only a
// term_fenced rejection is retryable.
func rejectionReason(err error) (reason string, retryable bool) {
	switch {
	case errors.Is(err, ErrCommandTermFenced):
		return rejectionTermFenced, true
	case errors.Is(err, commands.ErrUnauthenticatedCommand):
		return rejectionUnauthenticated, false
	case errors.Is(err, commands.ErrWrongSteward):
		return rejectionWrongSteward, false
	case errors.Is(err, commands.ErrCommandStale):
		return rejectionStaleTimestamp, false
	case errors.Is(err, commands.ErrCommandDuplicate):
		return rejectionDuplicateID, false
	case errors.Is(err, commands.ErrParamsTooLarge):
		return rejectionParamsTooLarge, false
	default:
		return rejectionInvalidCommand, false
	}
}

// reportRejection tells the controller that this steward refused an inbound
// command. The Response carries only the reason code — never err.Error(), whose
// fence text includes the steward's highest seen term. A send failure is logged
// and otherwise ignored: the caller still returns the original rejection error.
func (c *TransportClient) reportRejection(ctx context.Context, sc *cpTypes.SignedCommand, cause error) {
	if sc == nil || sc.Command.ID == "" {
		return
	}

	c.mu.RLock()
	cp := c.controlPlane
	stewardID := c.stewardID
	c.mu.RUnlock()

	sender, ok := cp.(controlplaneInterfaces.ResponseSender)
	if !ok {
		return
	}

	reason, retryable := rejectionReason(cause)
	sendCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rejectionSendTimeout)
	defer cancel()
	if err := sender.SendResponse(sendCtx, &cpTypes.Response{
		CommandID: sc.Command.ID,
		StewardID: stewardID,
		Success:   false,
		Message:   reason,
		Timestamp: time.Now(),
		Details:   map[string]interface{}{"reason": reason, "retryable": retryable},
	}); err != nil {
		c.logger.Warn("Failed to report command rejection to controller",
			"command_id", logging.SanitizeLogValue(sc.Command.ID),
			"reason", reason,
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// checkTermFence enforces ADR-029 Decision 6's three-state ratchet (Story #3436
// implements the comparison logic; Story #3437 adds persistence and the reset path):
//
//  1. Never seen a stamped (term > 0) command: accept any command, stamped or
//     not. A stamped command's term becomes the new high-water mark and sets the
//     ratchet; an unstamped one is accepted without changing state (genuine
//     bootstrap, or mid-rollout behind a controller predating #3390).
//  2. Ratchet set: an unstamped command is refused as a downgrade attempt (real
//     Raft terms are never 0 once a leader has been elected), and a stamped one
//     is accepted only when its term is at or above the high-water mark.
//
// checkTermFence is the compare step only: it never changes ratchet state. An
// admitted stamped command is recorded as in flight under the same lock, and the
// caller must follow with commitTermFence or releaseTermFence.
// Command.Term is covered by the signature only under signing-payload v2 (#5174),
// so an unauthenticated command could otherwise raise the mark and fence out every
// legitimate command. The ratchet advances in commitTermFence, after the command
// has authenticated; once this steward has accepted a v2 command, the handler
// refuses stamped v1 commands, so every term that moves the mark is signed.
//
// Every value in the rejection log line is attacker-influenced (a compromised or
// downgraded controller chooses Command.ID/Type/Term freely — Term is unsigned
// until the command authenticates) and goes through
// logging.SanitizeLogValue() per this repo's standing log-injection rule.
func (c *TransportClient) checkTermFence(sc *cpTypes.SignedCommand) error {
	term := sc.Command.Term

	c.mu.Lock()
	ratchetSet := c.termRatchetSet
	highestSeen := c.highestTermSeen
	// Terms of commands admitted but not yet committed count toward the mark, so
	// a lower-term command cannot slip in while a higher one is dispatching.
	for t, n := range c.inflightTerms {
		if n > 0 && (!ratchetSet || t > highestSeen) {
			ratchetSet = true
			highestSeen = t
		}
	}

	if term == 0 {
		if !ratchetSet {
			c.mu.Unlock()
			return nil
		}
		c.mu.Unlock()
		c.logger.Warn("rejected inbound command: raft term fence — missing term after ratchet set",
			"command_id", logging.SanitizeLogValue(sc.Command.ID),
			"command_type", logging.SanitizeLogValue(string(sc.Command.Type)),
			"highest_seen_term", logging.SanitizeLogValue(fmt.Sprintf("%d", highestSeen)),
		)
		return fmt.Errorf("%w: command %q omits term but ratchet is set (highest seen %d)",
			ErrCommandTermFenced, sc.Command.ID, highestSeen)
	}

	if !ratchetSet || term >= highestSeen {
		if c.inflightTerms == nil {
			c.inflightTerms = make(map[uint64]int)
		}
		c.inflightTerms[term]++
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	c.logger.Warn("rejected inbound command: raft term fence — term below highest seen",
		"command_id", logging.SanitizeLogValue(sc.Command.ID),
		"command_type", logging.SanitizeLogValue(string(sc.Command.Type)),
		"claimed_term", logging.SanitizeLogValue(fmt.Sprintf("%d", term)),
		"highest_seen_term", logging.SanitizeLogValue(fmt.Sprintf("%d", highestSeen)),
	)
	return fmt.Errorf("%w: command %q term %d below highest seen %d",
		ErrCommandTermFenced, sc.Command.ID, term, highestSeen)
}

// commitTermFence advances the ratchet to the term of a command that has passed
// authentication (commands.Handler.HandleCommand returned nil). The new state is
// persisted to fenceRatchet so it survives a steward process restart (#3437).
// Persistence failures are logged and do not block command delivery — the
// in-memory state remains authoritative for the lifetime of this process.
func (c *TransportClient) commitTermFence(sc *cpTypes.SignedCommand) {
	term := sc.Command.Term
	if term == 0 {
		return
	}

	c.mu.Lock()
	c.releaseInflightLocked(term)
	if c.termRatchetSet && term < c.highestTermSeen {
		// A concurrent authenticated command already moved the mark past this one.
		c.mu.Unlock()
		return
	}
	c.termRatchetSet = true
	c.highestTermSeen = term
	c.mu.Unlock()
	// Persist outside c.mu to avoid holding the client lock during file I/O:
	// inbound commands run one goroutine per command, so several accepted
	// commands can reach Save concurrently and in any order. FenceRatchet.Save
	// is the serialization point — it takes its own mutex, writes through a
	// uniquely named temp file, and refuses to lower the stored term — so the
	// persisted high-water mark cannot regress or be truncated by that race.
	if err := c.fenceRatchet.Save(true, term); err != nil {
		c.logger.Warn("failed to persist fence ratchet state; in-memory state is still authoritative",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// releaseTermFence drops the in-flight reservation taken by checkTermFence for a
// command that did not authenticate, without moving the ratchet.
func (c *TransportClient) releaseTermFence(sc *cpTypes.SignedCommand) {
	if sc.Command.Term == 0 {
		return
	}
	c.mu.Lock()
	c.releaseInflightLocked(sc.Command.Term)
	c.mu.Unlock()
}

// releaseInflightLocked decrements the in-flight count for term. c.mu must be held.
func (c *TransportClient) releaseInflightLocked(term uint64) {
	if n := c.inflightTerms[term]; n > 1 {
		c.inflightTerms[term] = n - 1
	} else {
		delete(c.inflightTerms, term)
	}
}

// commandsSignatureVerified reports whether the command handler verifies command
// signatures. With no handler wired (receive-path unit tests) there is nothing to
// contradict, so it reports true.
func (c *TransportClient) commandsSignatureVerified() bool {
	// A report-only link's commands are verified through the locked handler's
	// chain, not a configured signature verifier: an unsigned Term never moves
	// the stored fence.
	if c.reportOnly.Load() {
		return false
	}
	c.mu.RLock()
	h := c.commandHandler
	c.mu.RUnlock()
	return h == nil || h.HasVerifier()
}

// publishStatusEvent publishes a command status event via the offline-queued path
// so events are not lost if the controller is temporarily unreachable (Issue #419).
func (c *TransportClient) publishStatusEvent(ctx context.Context, event *cpTypes.Event) {
	if err := c.publishEventWithQueue(ctx, event); err != nil {
		c.logger.Error("Failed to publish status event", "error", err)
	}
}

// commandHandlerCARoots resolves the CA roots that verify operator-signed inline
// command certs and applies the policy that depends on them.
//
// controllerCARoots verifies operator-signed inline command certs chain to the
// controller CA — the same CA bundle used for mTLS. Left nil when no usable CA
// PEM is available, which the handler treats as "skip operator-cert CA
// verification". validControllerCARoots checks each root is a currently-valid
// CA before building the pool, and builds it through pkg/cert (the central
// certificate provider) rather than assembling an x509 pool locally.
func (c *TransportClient) commandHandlerCARoots(caCertPEM string, scriptSigning stewardconfig.ScriptSigningConfig) (*x509.CertPool, error) {
	controllerCARoots, rootsErr := validControllerCARoots(caCertPEM, time.Now())
	if rootsErr != nil {
		if c.publicBeta {
			return nil, fmt.Errorf("public-beta connected execution requires valid controller signing roots: %w", rootsErr)
		}
		// Outside public beta an unusable bundle disables operator-cert chaining
		// rather than failing the connection. Say so, so a misconfigured CA is
		// diagnosable instead of silently reducing verification.
		c.logger.Warn("Controller CA PEM unusable for operator certificate verification",
			"error", rootsErr)
	}

	// A required-signature policy without roots would accept an otherwise valid
	// signature from an arbitrary certificate. Refuse to construct the connected
	// command handler rather than silently dropping operator-certificate chaining.
	if controllerCARoots == nil && scriptSigning.RequireSignedAdhoc {
		return nil, fmt.Errorf("require_signed_adhoc requires a valid controller CA certificate")
	}
	if c.publicBeta && !scriptSigning.RequireSignedAdhoc {
		return nil, fmt.Errorf("public-beta connected execution requires require_signed_adhoc: true")
	}
	return controllerCARoots, nil
}

// commandScriptEmitter builds the EventEmitter for script output streaming (Issue #2143).
// It reuses the already-started emitter when available; otherwise it creates one now
// so the command handler can emit script_output LogEntries from the first connected
// session. The emitter shares the control-plane gRPC connection — no extra TLS required.
// The result is a nil interface unless an emitter is available.
func (c *TransportClient) commandScriptEmitter(existingEmitter *EventEmitter, stewardID string) commands.EventEmitter {
	if existingEmitter != nil {
		return existingEmitter
	}
	c.mu.RLock()
	cp := c.controlPlane
	c.mu.RUnlock()
	grpcProv, ok := cp.(*grpcCP.Provider)
	if !ok || grpcProv.TransportClient() == nil {
		return nil
	}
	built := NewEventEmitter(EventEmitterConfig{
		ClientSource: grpcProv.TransportClient,
		StewardID:    stewardID,
		Logger:       c.logger,
		OnPanic:      c.recordComponentPanic,
	})
	built.Start(context.Background())
	c.mu.Lock()
	c.eventEmitter = built
	c.mu.Unlock()
	return built
}

// startRevocationManifestRefresh runs delivery (Issue #4400): fetch-on-startup plus
// periodic refresh against the controller's steward-authenticated, per-steward-filtered
// manifest endpoint (operatorroster.ManifestPath — see that constant's doc comment for
// why this is a separate route from the admin-only, certificate:list-gated
// GET /api/v1/certificates/revocation-manifest a steward certificate cannot reach).
// Started in a goroutine that ends with ctx or when the client disconnects. ctx is the
// context Connect received from its caller, which in production is the steward's
// process-lifetime run context (see cmd/steward/main.go's registerAndConnect and
// runStewardInternal), never a per-command context — so a slow or unreachable
// controller never blocks Connect returning: execution availability must not depend on
// a controller round trip, exactly the case this control exists for (a leaked operator
// credential coinciding with an attacker blocking the connection). A fetch failure only
// logs; the verifier keeps answering from whatever manifest, if any, it last verified,
// and X.509 operator payloads are refused once that manifest is older than
// operatorroster.ManifestMaxAge. A command that carries one when no fresh manifest is
// held waits for a fetch first (awaitRevocationManifest).
func (c *TransportClient) startRevocationManifestRefresh(ctx context.Context, revocationVerifier *operatorroster.RevocationVerifier) {
	manifestURL, urlErr := operatorroster.BuildManifestURL(c.controllerHTTPSBaseURL)
	if urlErr != nil {
		c.logger.Warn("Revocation manifest fetch disabled: cannot build manifest URL",
			"error", logging.SanitizeLogValue(urlErr.Error()))
		return
	}
	httpClient, clientErr := c.buildControllerHTTPClient()
	if clientErr != nil {
		c.logger.Warn("Revocation manifest fetch disabled: cannot build mTLS HTTP client",
			"error", logging.SanitizeLogValue(clientErr.Error()))
		return
	}
	// The refresh error is sanitized because it is tainted: FetchAndVerify's error
	// chain interpolates controller response-body content (operatorroster.
	// VerifyManifest's "unexpected manifest kind %q"), so an attacker-controlled or
	// tampered response reaches this sink. Same rule as every other error logged in
	// this file — never log a bare err.
	ctx, cancel := c.untilDisconnect(ctx)
	refresher := operatorroster.NewManifestRefresher(ctx, revocationVerifier, httpClient, manifestURL, c.effectiveModuleTrustMode(),
		func(err error) {
			c.logger.Warn("Revocation manifest fetch failed; continuing on last verified manifest",
				"error", logging.SanitizeLogValue(err.Error()))
		})
	c.mu.Lock()
	c.manifestRefresher = refresher
	c.mu.Unlock()
	go func() {
		defer cancel()
		refresher.Run(revocationManifestRefreshInterval)
	}()
}

// setupCommandHandler creates and configures the command handler with all command types.
// Story #516: connect_dataplane handler removed — DP is initialized eagerly in Connect().
func (c *TransportClient) setupCommandHandler(ctx context.Context, stewardID string) (*commands.Handler, error) {
	// Build the verifier on demand from the stored signing/server cert PEMs.
	// Not cached — Issue #920 removes the configVerifier field.
	verifier := c.buildVerifierOnDemand()

	// Wire script signature verification into the command handler (Issue #1671).
	// Without this, CommandExecuteScript signing enforcement is inactive in
	// controller-connected deployments: require_signed_adhoc is ignored, library
	// scripts fail TrustedKeys verification, and operator-cert CA chaining is skipped.
	c.mu.RLock()
	scriptSigning := c.scriptSigning
	caCertPEM := c.caCertPEM
	existingEmitter := c.eventEmitter
	c.mu.RUnlock()

	signingConfig := stewardconfig.BuildModuleSigningConfig(scriptSigning)

	controllerCARoots, err := c.commandHandlerCARoots(caCertPEM, scriptSigning)
	if err != nil {
		return nil, err
	}

	scriptEmitter := c.commandScriptEmitter(existingEmitter, stewardID)

	// RevocationVerifier answers whether an operator certificate has been revoked
	// (Issue #3699), independently verified against the same controllerCARoots
	// chain-of-trust used above. Constructed unconditionally (even when
	// controllerCARoots is nil — VerifyManifest then rejects every strict-mode manifest
	// on its nil-roots guard, so the verifier never holds a manifest and X.509 operator
	// payloads are refused as "revocation state unknown", as they are whenever the last
	// verified manifest is older than operatorroster.ManifestMaxAge).
	revocationVerifier := operatorroster.NewRevocationVerifier(controllerCARoots)
	c.startRevocationManifestRefresh(ctx, revocationVerifier)

	handler, err := commands.New(&commands.Config{
		StewardID:          stewardID,
		OnStatus:           c.publishStatusEvent,
		Logger:             c.logger,
		OnPanic:            c.recordComponentPanic,
		Verifier:           verifier,
		ReplayWindow:       c.commandReplayWindow,
		MaxParamsBytes:     c.commandMaxParamsBytes,
		SigningConfig:      signingConfig,
		RequireSignedAdhoc: scriptSigning.RequireSignedAdhoc,
		ControllerCARoots:  controllerCARoots,
		// TenantID confines a fleet-wide authorized-WebAuthn-credential roster entry to
		// the tenant subtree its owning account belongs to (Issue #3697). Empty until
		// registration assigns one, in which case only a root-scope entry authorizes
		// inline execution.
		TenantID:           c.GetTenantID(),
		RevocationVerifier: revocationVerifier,
		EventEmitter:       scriptEmitter,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create command handler: %w", err)
	}

	// Register sync_config handler — delegates to syncConfigNow for both
	// command-triggered syncs and the on-connect pull (Issue #1720).
	handler.RegisterHandler(cpTypes.CommandSyncConfig, c.handleSyncConfigCommand)

	// Register sync_dna handler — sends full DNA or a fragment delta over the
	// data plane. Triggered by the controller on initial registration (full sync),
	// hash mismatch (full sync), or aggregate-root mismatch (partial sync, ADR-017 §7).
	handler.RegisterHandler(cpTypes.CommandSyncDNA, c.handleSyncDNACommand)

	// Register reconnect handler — closes the current gRPC connection and launches
	// the backoff-reconnect loop so the steward re-establishes its ControlChannel
	// against the new Raft leader after an HA failover.
	handler.RegisterHandler(cpTypes.CommandReconnect, c.handleReconnectCommand)

	// Register execute_script handler — dispatches controller-sent scripts through
	// the script module executor and publishes EventScriptCompleted (Issue #1669).
	handler.RegisterExecuteScriptHandler()

	// Register relay_response handler — delivers the controller's answer to a
	// library script's API call to the per-execution relay waiting for it
	// (Issue #1675). Not registered on a locked steward, which refuses
	// relay_response and library scripts.
	handler.RegisterRelayResponseHandler()

	// Register open_terminal handler — steward dials out Terminal RPC and bridges
	// it to a local PTY for an interactive admin session. (Issue #2760)
	//
	// The dialer resolves the gRPC transport client lazily at Dial() time rather
	// than at setup time. Registering unconditionally (like every other handler)
	// removes the silent "no handler for command type" failure mode that occurred
	// when the transport client was not yet available at setup, and makes the
	// wiring exercisable with an in-process control plane.
	handler.RegisterOpenTerminalHandler(&terminalDialer{c: c})
	if c.remoteTerminalDisabled {
		// Local policy (steward.cfg remote_terminal.enabled: false); restart-only. (Issue #5146)
		handler.DisableRemoteTerminal()
	}

	// Register steward_action handler — structured, operator-signed actions from a
	// closed verb allowlist (service start/stop/restart) via in-process OS APIs. (Issue #4623)
	handler.RegisterStewardActionHandler()

	// Register push_signing_cert handler — controller pushes current signing cert on connect
	// or after rotation. The handler persists before updating in-memory state (Issue #1816).
	handler.RegisterHandler(cpTypes.CommandPushSigningCert, func(ctx context.Context, cmd *cpTypes.Command) error {
		return c.handlePushSigningCert(ctx, cmd)
	})

	// Register advertise_transport_address handler — controller advertises its transport
	// address on connect; the steward persists it for the next stored-identity reconnect
	// (Issue #6255).
	handler.RegisterHandler(cpTypes.CommandAdvertiseTransportAddress, func(ctx context.Context, cmd *cpTypes.Command) error {
		return c.handleAdvertiseTransportAddress(ctx, cmd)
	})

	// Register push_steward_binary handler — controller pushes a new steward binary.
	// The handler downloads, verifies, and stages the binary via the launcher. (Issue #1943)
	handler.RegisterHandler(cpTypes.CommandPushStewardBinary, c.runPushStewardBinary)

	// Register observe_modules handler — controller pushes the resolved Tier-2
	// observe-module set. The handler loads each module, runs Get read-only, and
	// merges the resulting fragments into the existing DNA fragment emission path.
	// (Issue #3104, ADR-024 Amendment 1 §3)
	handler.RegisterHandler(cpTypes.CommandObserveModules, func(ctx context.Context, cmd *cpTypes.Command) error {
		return c.handleObserveModules(ctx, cmd)
	})

	return handler, nil
}

// handleSyncConfigCommand handles sync_config. Optional module filter comes from
// cmd.Params["modules"].
func (c *TransportClient) handleSyncConfigCommand(ctx context.Context, cmd *cpTypes.Command) error {
	c.logger.Info("Received sync_config command", "command_id", cmd.ID, "params_keys", paramKeys(cmd.Params))

	// Extract optional module filter from command params.
	var modules []string
	if modulesParam, ok := cmd.Params["modules"].([]interface{}); ok {
		for _, m := range modulesParam {
			if modStr, ok := m.(string); ok {
				modules = append(modules, modStr)
			}
		}
	}

	// ctx here is executeCommand's 30s-unless-overridden deadline
	// (handler.go:475) — fine for the fast config-retrieval leg inside
	// syncConfigNow, but syncConfigNow itself derives an independent
	// background context before ApplyConfiguration/StartMonitors so THAT
	// deadline does not also cap every module.Get/Set/verifyChanges call
	// (Issue #3801; see the comment at syncConfigNow's Apply step).
	return c.syncConfigNow(ctx, cmd.ID, modules)
}

// handleReconnectCommand handles reconnect by reconnecting the control plane.
func (c *TransportClient) handleReconnectCommand(ctx context.Context, cmd *cpTypes.Command) error {
	c.logger.Info("Received reconnect command, reconnecting to controller",
		"command_id", logging.SanitizeLogValue(cmd.ID))
	c.mu.RLock()
	cp := c.controlPlane
	c.mu.RUnlock()
	if cp == nil {
		return fmt.Errorf("control plane not connected")
	}
	if err := cp.Reconnect(ctx); err != nil {
		return fmt.Errorf("reconnect failed: %w", err)
	}
	return nil
}

// handleSyncDNACommand handles sync_dna: the bulk lane, a partial fragment sync, or a
// full snapshot over the data plane.
//
// Branch on cmd.Params["fragment_ids"]:
//   - absent → full-snapshot path
//   - present → partial-sync: send only the requested fragments with Delta=true
func (c *TransportClient) handleSyncDNACommand(ctx context.Context, cmd *cpTypes.Command) error {
	c.mu.RLock()
	session := c.dataPlaneSession
	sid := c.stewardID
	tid := c.tenantID
	c.mu.RUnlock()

	if session == nil || session.IsClosed() {
		return fmt.Errorf("data plane session not available for DNA sync")
	}

	// Bulk lane (per-object fragments): answered separately from the host
	// partial/full sync paths below.
	if rawBulk, present := cmd.Params[cpTypes.SyncDNAParamBulk]; present {
		return c.handleSyncDNABulk(ctx, session, sid, tid, cmd, rawBulk)
	}

	// Partial-sync branch: fragment_ids param carries the IDs the controller
	// wants us to send (ADR-017 §7 step 2 response).
	if rawIDs, present := cmd.Params["fragment_ids"]; present {
		sent, err := c.syncDNAPartial(ctx, session, sid, tid, cmd, rawIDs)
		if err != nil || sent {
			return err
		}
	}

	return c.syncDNAFull(ctx, session, sid, tid, cmd)
}

// syncDNAPartial sends the requested fragment delta. It reports sent=false (and a nil
// error) when the request is empty or cannot be satisfied, so the caller falls through
// to a full sync.
func (c *TransportClient) syncDNAPartial(ctx context.Context, session dataplaneInterfaces.DataPlaneSession,
	sid, tid string, cmd *cpTypes.Command, rawIDs interface{}) (bool, error) {
	requestedIDs, parseErr := parseFragmentIDs(rawIDs)
	if parseErr != nil {
		return false, fmt.Errorf("failed to parse fragment_ids: %w", parseErr)
	}
	if len(requestedIDs) == 0 {
		return false, nil
	}
	if selected, allFound := c.selectRequestedFragments(requestedIDs, cmd); allFound {
		return true, c.sendPartialDNA(ctx, session, sid, tid, cmd, selected)
	}
	// Requested fragments not available — fall through to full sync.
	c.logger.Info("Fragment state unavailable; falling back to full DNA sync",
		"command_id", logging.SanitizeLogValue(cmd.ID))
	return false, nil
}

// selectRequestedFragments returns the current DNA fragments for requestedIDs. allFound
// is false when there is no current fragment state or any requested ID is missing.
func (c *TransportClient) selectRequestedFragments(requestedIDs []string, cmd *cpTypes.Command) (selected []*commonpb.Fragment, allFound bool) {
	c.dnaMu.RLock()
	currentFragments := make([]*commonpb.Fragment, len(c.currentDNAFragments))
	copy(currentFragments, c.currentDNAFragments)
	c.dnaMu.RUnlock()

	if len(currentFragments) == 0 {
		return nil, false
	}
	fragByID := make(map[string]*commonpb.Fragment, len(currentFragments))
	for _, f := range currentFragments {
		fragByID[f.GetFragmentId()] = f
	}

	selected = make([]*commonpb.Fragment, 0, len(requestedIDs))
	for _, id := range requestedIDs {
		f, exists := fragByID[id]
		if !exists {
			// id originates from controller-supplied command params;
			// sanitize before logging (CLAUDE.md log-injection rule).
			c.logger.Warn("requested fragment not in current DNA; falling back to full sync",
				"fragment_id", logging.SanitizeLogValue(id),
				"command_id", logging.SanitizeLogValue(cmd.ID))
			return nil, false
		}
		selected = append(selected, f)
	}
	return selected, true
}

// sendPartialDNA sends the selected fragments as a delta transfer.
func (c *TransportClient) sendPartialDNA(ctx context.Context, session dataplaneInterfaces.DataPlaneSession,
	sid, tid string, cmd *cpTypes.Command, selected []*commonpb.Fragment) error {
	c.logger.Info("Received partial sync_dna command, sending fragment delta",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"fragment_count", len(selected))
	// Drain and encode accumulated drift-diff records for this sync.
	driftBytes := c.encodeDriftDiffs(driftRecordBudget(selected))
	deltaTransfer := &dpTypes.DNATransfer{
		ID:             fmt.Sprintf("dna_delta_%d", time.Now().UnixNano()),
		StewardID:      sid,
		TenantID:       tid,
		Timestamp:      time.Now(),
		Delta:          true,
		Fragments:      selected,
		DriftDiffBytes: driftBytes,
		Metadata: map[string]string{
			"command_id":       cmd.ID,
			"fragment_count":   fmt.Sprintf("%d", len(selected)),
			"drift_diff_count": fmt.Sprintf("%d", len(driftBytes)),
		},
	}
	if err := session.SendDNA(ctx, deltaTransfer); err != nil {
		return fmt.Errorf("failed to send partial DNA via data plane: %w", err)
	}
	c.logger.Info("Partial DNA sync completed via data plane",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"fragment_count", len(selected))
	return nil
}

// syncDNAFull sends the full DNA snapshot over the data plane. The fragment half
// is the steward's stored host fragment set, the set whose aggregate root every
// heartbeat carries, so the root the controller computes over the payload equals
// the heartbeat root until the stored set changes.
func (c *TransportClient) syncDNAFull(ctx context.Context, session dataplaneInterfaces.DataPlaneSession,
	sid, tid string, cmd *cpTypes.Command) error {
	c.logger.Info("Received sync_dna command, initiating full DNA sync via data plane", "command_id", cmd.ID)

	currentDNA, err := c.currentDNAForFullSync(ctx)
	if err != nil {
		return err
	}
	frags, fragBytes := c.storedHostFragmentBytes(ctx)

	// Drain and encode accumulated drift-diff records for this sync.
	driftBytes := c.encodeDriftDiffs(driftRecordBudget(frags))
	transfer := &dpTypes.DNATransfer{
		ID:             fmt.Sprintf("dna_full_%d", time.Now().UnixNano()),
		StewardID:      sid,
		TenantID:       tid,
		Timestamp:      time.Now(),
		FragmentBytes:  fragBytes,
		Delta:          false, // full snapshot
		DriftDiffBytes: driftBytes,
		Metadata: map[string]string{
			"command_id":       cmd.ID,
			"dna_hash":         dna.ComputeHash(currentDNA),
			"attr_count":       fmt.Sprintf("%d", len(currentDNA)),
			"fragment_count":   fmt.Sprintf("%d", len(fragBytes)),
			"drift_diff_count": fmt.Sprintf("%d", len(driftBytes)),
		},
	}

	if err := session.SendDNA(ctx, transfer); err != nil {
		return fmt.Errorf("failed to send full DNA via data plane: %w", err)
	}

	c.logger.Info("Full DNA sync completed via data plane",
		"command_id", cmd.ID,
		"attributes", len(currentDNA))
	return nil
}

// currentDNAForFullSync reads the current DNA snapshot maintained by #2521 — the same
// source used for heartbeat DNA hashes, ensuring sync_dna ⇄ heartbeat hash
// consistency. Unlike lastPublishedDNA, currentDNAAttrs is populated
// by RefreshCurrentDNA before the first heartbeat, so this path never
// fails due to an empty publish cache.
//
// If no snapshot exists yet (e.g. first run before any refresh),
// collect one now so the handler streams a real snapshot. A full DNA
// sync must never proceed with no internal DNA state (empty attrs AND
// no fragments): doing so would tell the controller the steward has no
// DNA and clobber its record. If we cannot produce any snapshot (refresh
// error, or collector yields nothing), fail the command so the controller
// can retry rather than corrupt its state. A zero-managed-resource
// steward may have empty attrs but non-empty fragments — that is a valid
// sync (Issue #3332).
func (c *TransportClient) currentDNAForFullSync(ctx context.Context) (map[string]string, error) {
	c.dnaMu.RLock()
	currentDNA := copyStringMap(c.currentDNAAttrs)
	c.dnaMu.RUnlock()

	if len(currentDNA) != 0 {
		return currentDNA, nil
	}
	if refreshErr := c.RefreshCurrentDNA(ctx); refreshErr != nil {
		return nil, fmt.Errorf("no DNA snapshot available and refresh failed for full sync: %w", refreshErr)
	}
	c.dnaMu.RLock()
	currentDNA = copyStringMap(c.currentDNAAttrs)
	fragmentsAfterRefresh := len(c.currentDNAFragments)
	c.dnaMu.RUnlock()

	if len(currentDNA) == 0 && fragmentsAfterRefresh == 0 {
		return nil, fmt.Errorf("no DNA state available for full sync")
	}
	return currentDNA, nil
}

// storedHostFragmentBytes marshals the stored host fragment set
// (currentDNAFragments) for the full DNA sync. It never collects afresh: the
// payload and the heartbeat aggregate root (currentDNAAggregateRoot, computed
// over exactly this set in storeDNAFragments) must cover one set, or the
// controller sees a root mismatch on every heartbeat. When no set is stored yet
// it refreshes once; with still nothing stored the sync carries no fragments.
// Bulk-lane fragments never enter currentDNAFragments, so they are never sent.
func (c *TransportClient) storedHostFragmentBytes(ctx context.Context) (frags []*commonpb.Fragment, fragBytes [][]byte) {
	frags = c.storedHostFragments()
	if len(frags) == 0 {
		if err := c.RefreshCurrentDNA(ctx); err != nil {
			c.logger.Warn("sync_dna: fragment refresh failed, sending no fragments",
				"error", logging.SanitizeLogValue(err.Error()))
			return nil, nil
		}
		frags = c.storedHostFragments()
	}
	for _, frag := range frags {
		b, mErr := proto.Marshal(frag)
		if mErr != nil {
			c.logger.Warn("sync_dna: failed to marshal fragment, skipping",
				"fragment_id", logging.SanitizeLogValue(frag.GetFragmentId()),
				"error", logging.SanitizeLogValue(mErr.Error()))
			continue
		}
		fragBytes = append(fragBytes, b)
	}
	return frags, fragBytes
}

// storedHostFragments returns a copy of the stored host fragment slice.
func (c *TransportClient) storedHostFragments() []*commonpb.Fragment {
	c.dnaMu.RLock()
	defer c.dnaMu.RUnlock()
	return append([]*commonpb.Fragment(nil), c.currentDNAFragments...)
}

// syncConfigNow pulls the latest config from the controller via the data plane and
// applies it. It is the shared implementation for the CommandSyncConfig handler and
// the on-(re)connect pull triggered in Connect() (Issue #1720).
//
// Config applications are serialized (configApplyMu): a sync applies its
// result (a config, or the controller's "no configuration") only after every
// application in progress ended, and only when no fetch that started after it
// had its result applied first; a stale result is discarded.
//
// commandID is used only for log correlation; pass "" when triggered outside of a
// command context. modules is not used: the controller serves the configuration
// as a whole.
func (c *TransportClient) syncConfigNow(ctx context.Context, commandID string, modules []string) error {
	// The fetch takes its number before it starts, so a result that arrives
	// after the result of a later fetch was applied is recognized as stale.
	seq := c.configFetchSeq.Add(1)
	transfer, err := c.GetConfiguration(ctx, "")
	if err != nil {
		return c.handleConfigRetrievalError(commandID, seq, err)
	}
	goConfig, err := c.decodeVerifiedConfig(commandID, transfer.Version, transfer.Data)
	if err != nil {
		return err
	}
	return c.applyPulledConfig(commandID, seq, transfer, goConfig)
}

// applyPulledConfig puts the verified configuration goConfig, delivered by
// transfer to config fetch seq, in force, unless the result is stale, and
// converges the steward version it declares.
func (c *TransportClient) applyPulledConfig(commandID string, seq uint64, transfer *dpTypes.ConfigTransfer, goConfig *stewardconfig.StewardConfig) error {
	c.logger.Info("Configuration retrieved",
		"command_id", logging.SanitizeLogValue(commandID),
		"version", logging.SanitizeLogValue(transfer.Version),
		"config_size", len(transfer.Data))

	// Compute SHA-256 of the raw wire bytes for DNA delivery verification (Issue #1316).
	configHash := fmt.Sprintf("%x", sha256.Sum256(transfer.Data))

	// The verified config is accepted: its launcher declaration is in force for
	// a placement's re-check from now on, before the apply and before the wait
	// for configApplyMu (ordered by fetch, a newer fetch's declaration wins).
	newer := c.launcherConverge.observeFetched(seq, goConfig.Steward.Upgrade.DesiredLauncherVersion, goConfig.Steward.Upgrade.AllowLauncherDowngrade)

	// The fetch and the signature check before this keep the caller's ctx and run
	// beside other config applications; the application holds configApplyMu,
	// which is waited for without that ctx.
	fetch := fetchedConfig{seq: seq, newer: newer, contentID: transfer.ContentID}
	gen, applied, err := c.applyFetchedConfigLocked(fetch, commandID, transfer.Version, configHash, goConfig)
	if !applied {
		return err
	}

	// Version auto-convergence on config delivery. syncConfigNow is the config-change
	// entry point of the on-connect pull and the sync_config command, and a scheduled
	// run that found a changed config ends here too. Without this call, a freshly
	// delivered desired_version would not be acted on until the next scheduled
	// convergence tick — up to converge_interval later. Running it here
	// makes "declare desired_version -> steward self-fetches and swaps" converge as soon
	// as the new config lands. Idempotent: a no-op when desired_version is absent, equals
	// the running version, or is already staged. (Issue #2833) It runs after
	// configApplyMu is released, so a config sync or removal arriving during the
	// self-fetch is applied at once, and only while this config is still in force.
	if c.configStillCurrent(gen) {
		c.triggerVersionConvergence(context.Background(), goConfig.Steward.Upgrade.DesiredVersion, goConfig.Steward.Upgrade.AllowDowngrade)
	}
	return nil
}

// fetchedConfig identifies an accepted config fetch: its sequence number,
// whether observeFetched found it newer than every fetch observed before, and
// the content identifier the controller sent with the config.
type fetchedConfig struct {
	seq       uint64
	newer     bool
	contentID string
}

// applyFetchedConfigLocked applies the result of config fetch fetch holding
// configApplyMu, unless the client is stopping or the result is stale. It
// reports the generation of the config it put in force and whether it was
// applied without error. A stale result is no error, a newer one was applied; a
// client that is stopping or report-only is (lockConfigApply).
func (c *TransportClient) applyFetchedConfigLocked(fetch fetchedConfig, commandID, version, configHash string, goConfig *stewardconfig.StewardConfig) (gen uint64, applied bool, err error) {
	if err := c.lockConfigApply(); err != nil {
		return 0, false, err
	}
	defer c.configApplyMu.Unlock()
	if c.staleConfigFetch(fetch.seq, commandID, version) {
		return 0, false, nil
	}
	if err := c.applyFetchedConfig(fetch, commandID, version, configHash, goConfig); err != nil {
		return 0, false, err
	}
	return c.configGen.Load(), true, nil
}

// applyFetchedConfig applies a fetched and verified config: its steward
// settings, the store for re-convergence, the executor apply, the module
// monitors, the status and DNA publish, and the start of the launcher
// convergence. The caller holds configApplyMu.
func (c *TransportClient) applyFetchedConfig(fetch fetchedConfig, commandID, version, configHash string, goConfig *stewardconfig.StewardConfig) error {
	// Apply configuration using executor.
	c.mu.RLock()
	executor := c.configExecutor
	sid := c.stewardID
	c.mu.RUnlock()

	if executor == nil {
		c.logger.Error("Configuration executor not initialized", "command_id", logging.SanitizeLogValue(commandID))
		return fmt.Errorf("configuration executor not available")
	}

	c.applyConfigSettings(executor, goConfig)

	// Marshal to YAML for executor.
	configYAML, err := modules.MarshalConfigYAML(goConfig)
	if err != nil {
		c.logger.Error("Failed to marshal config to YAML",
			"command_id", logging.SanitizeLogValue(commandID),
			"version", logging.SanitizeLogValue(version),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	// Store validated config for scheduled re-convergence runs.
	// Set before Apply so a failed apply still updates the retry baseline.
	c.lastConfigMu.Lock()
	c.lastConfigYAML = configYAML
	c.lastConfigVersion = version
	c.lastConfigContentID = fetch.contentID
	c.lastConfigSeq = fetch.seq
	c.lastConfigMu.Unlock()
	c.configGen.Add(1)

	// From here on, ApplyConfiguration/StartMonitors and everything that depends on
	// their result run under an independent background context rather than the
	// ctx this function was called with. Command-triggered syncs arrive with
	// executeCommand's 30s-unless-overridden deadline (handler.go:475), meant for
	// CommandExecuteScript/CommandOpenTerminal; letting it also bound
	// module.Get/Set/verifyChanges inside ApplyConfiguration would silently cap
	// every module call at whatever remained of that 30s instead of the executor's
	// own per-call ModuleCallTimeoutSec budget (ADR-012 §7) — even though that
	// budget defaults to 120s and is set explicitly at both NewExecutor call
	// sites. Mirrors the on-connect sync path (:993, Issue #2480), which already
	// passes context.Background() for this same reason. GetConfiguration above
	// deliberately keeps the caller's ctx: that leg is a fast data-plane fetch we
	// still want cut short by an expired or cancelled ctx (Issue #3801).
	applyCtx := context.Background()

	report, err := executor.ApplyConfiguration(applyCtx, configYAML, version)
	if err != nil {
		c.logger.Error("Configuration application failed", "command_id", logging.SanitizeLogValue(commandID), "error", logging.SanitizeLogValue(err.Error()))
		if report != nil {
			report.StewardID = sid
			if pubErr := c.publishConfigStatus(report); pubErr != nil {
				c.logger.Error("Failed to publish config status after error", "error", logging.SanitizeLogValue(pubErr.Error()))
			}
		}
		return fmt.Errorf("config application failed: %w", err)
	}

	c.restartMonitors(applyCtx, executor, configYAML)

	// Publish configuration status report.
	report.StewardID = sid
	if err := c.publishConfigStatus(report); err != nil {
		c.logger.Error("Failed to publish config status", "error", logging.SanitizeLogValue(err.Error()))
	}

	c.logger.Info("Configuration sync completed",
		"command_id", logging.SanitizeLogValue(commandID),
		"version", logging.SanitizeLogValue(version),
		"status", report.Status)

	c.publishDNAAfterApply(applyCtx, configHash)

	// Launcher convergence on config delivery (ADR-013 Amendment 1): the
	// steward places the declared launcher itself, in the background, so the
	// apply neither waits for nor fails because of the launcher.
	c.startLauncherConvergence(fetch.newer, goConfig.Steward.Upgrade.DesiredLauncherVersion, goConfig.Steward.Upgrade.AllowLauncherDowngrade)

	return nil
}

// restartMonitors starts the module monitors for the resources of a new config
// (Issue #2435), after a full stop of the ones a previous config started. A run
// that re-applies the config in force must not call it. A client that became
// report-only during the apply gets no monitors: EnterReportOnly stopped them.
//
// configYAML is what ApplyConfiguration got, so the run that a monitor event
// starts passes a module the same values and types as the normal run. When it
// cannot be read, the monitors are stopped and none start.
func (c *TransportClient) restartMonitors(ctx context.Context, executor *execution.Executor, configYAML []byte) {
	if c.reportOnly.Load() {
		return
	}
	var cfg stewardconfig.StewardConfig
	if err := yaml.Unmarshal(configYAML, &cfg); err != nil {
		c.logger.Warn("Failed to read the config for the module monitors", "error", logging.SanitizeLogValue(err.Error()))
		executor.StopMonitors()
		return
	}
	if err := executor.StartMonitors(ctx, cfg.Resources); err != nil {
		c.logger.Warn("Failed to start module monitors after config sync", "error", logging.SanitizeLogValue(err.Error()))
	}
	// The switch can fall between the check above and the start.
	if c.reportOnly.Load() {
		executor.StopMonitors()
	}
}

// applyConfigSettings puts the steward settings of a delivered config in force:
// the convergence interval, the drift modes, the module installer and the
// steward binary downgrade authorization.
func (c *TransportClient) applyConfigSettings(executor *execution.Executor, goConfig *stewardconfig.StewardConfig) {
	// Update convergence interval from the received cfg so the scheduled loop
	// respects the controller-delivered converge_interval value.
	c.setConvergeInterval(stewardconfig.GetConvergeInterval(*goConfig))

	// Thread drift mode from the controller-delivered cfg into the executor.
	// This is the only authorised source of DriftMode — local steward.cfg
	// cannot set it (the local-file loading path clears the field).
	executor.SetDriftMode(applyDriftModeDefault(goConfig.Steward.DriftMode))
	executor.SetModuleDriftModes(goConfig.Steward.ModuleDriftModes)

	// Let the executor pull required_modules that are not installed (Issue #4987).
	// Built per sync from the current transport client, the configured
	// module_trust.mode and additional_publishers. Without a transport client
	// (not a gRPC control plane) the installer is cleared and nothing is pulled.
	executor.SetModuleInstaller(c.newModuleInstaller(executor))

	// Thread allow_downgrade from the controller-delivered cfg so both
	// handlePushStewardBinary and triggerVersionConvergence use the current value.
	c.mu.Lock()
	c.upgradeAllowDowngrade = goConfig.Steward.Upgrade.AllowDowngrade
	c.mu.Unlock()
}

// setConvergeInterval sets the interval of the scheduled convergence loop and,
// when it changed, wakes the loop so it resets its ticker to the new interval
// now rather than after the next (stale) tick fires.
//
// A report-only client converges nothing and keeps the default interval: its loop
// is only the clock of the fact sender.
func (c *TransportClient) setConvergeInterval(interval time.Duration) {
	c.mu.Lock()
	// Read under the lock: EnterReportOnly sets the default after it has set the
	// flag, so no other interval is stored after that.
	if c.reportOnly.Load() {
		interval = defaultConvergeInterval
	}
	changed := c.convergeInterval != interval
	c.convergeInterval = interval
	c.mu.Unlock()
	if !changed {
		return
	}
	select {
	case c.convergeIntervalCh <- struct{}{}:
	default:
	}
}

// decodeVerifiedConfig decodes the SignedConfig wire bytes of a config sync,
// verifies its signature against the controller's signing key and converts it to
// the steward's Go config. Every failure is logged and returned; nothing from an
// unverified config is used.
func (c *TransportClient) decodeVerifiedConfig(commandID, version string, configData []byte) (*stewardconfig.StewardConfig, error) {
	// Unmarshal protobuf SignedConfig.
	var signedProtoConfig controller.SignedConfig
	if err := proto.Unmarshal(configData, &signedProtoConfig); err != nil {
		c.logger.Error("Failed to unmarshal protobuf configuration",
			"command_id", logging.SanitizeLogValue(commandID),
			"version", logging.SanitizeLogValue(version),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("failed to unmarshal protobuf config: %w", err)
	}

	// Verify configuration signature — verifier obtained on demand (Issue #920).
	verifier := c.buildVerifierOnDemand()

	if verifier == nil {
		return nil, fmt.Errorf("configuration signature verification failed: verifier unavailable")
	}
	if signedProtoConfig.Signature == nil {
		c.logger.Error("Configuration is not signed",
			"command_id", logging.SanitizeLogValue(commandID),
			"version", logging.SanitizeLogValue(version))
		return nil, fmt.Errorf("configuration signature verification failed: missing signature")
	}

	unsignedProtoConfig, err := signature.VerifyProtoConfig(verifier, &signedProtoConfig)
	if err != nil {
		c.logger.Error("Configuration signature verification failed",
			"command_id", logging.SanitizeLogValue(commandID),
			"version", logging.SanitizeLogValue(version),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("configuration signature verification failed: %w", err)
	}

	c.logger.Info("Configuration signature verified",
		"command_id", logging.SanitizeLogValue(commandID),
		"version", logging.SanitizeLogValue(version))

	// Convert protobuf to Go struct.
	goConfig, err := stewardconfig.FromProto(unsignedProtoConfig)
	if err != nil {
		c.logger.Error("Failed to convert protobuf to Go struct",
			"command_id", logging.SanitizeLogValue(commandID),
			"version", logging.SanitizeLogValue(version),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("failed to convert protobuf config: %w", err)
	}
	return goConfig, nil
}

// publishDNAAfterApply publishes a DNA update carrying the config hash so the
// controller can verify delivery via heartbeats (Issue #1316). A config apply
// IS a convergence, so it re-collects the full composite DNA (hardware facts
// plus the module state the apply just captured) and stores the fragments as
// the current host set before publishing: the event then carries the
// post-apply fragments, and the aggregate root the next heartbeat reports
// covers that same set. Same order as collectAndPublishDNA. When ctx or the
// connection has ended by the end of the collection, nothing is stored or published.
func (c *TransportClient) publishDNAAfterApply(ctx context.Context, configHash string) {
	c.mu.RLock()
	collector := c.dnaCollector
	c.mu.RUnlock()
	currentDNA, err := c.collectDNAAfterApply(ctx, collector)
	if err == nil {
		currentDNA["config_hash"] = configHash
		err = c.PublishDNAUpdate(ctx, currentDNA, configHash, "")
	}
	if err != nil {
		c.logger.Info("DNA update after config apply skipped", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// collectDNAAfterApply stores the DNA of the host as it is after an apply and
// returns the attributes to publish. When no attributes can be collected, these
// are the attributes of the last publish.
func (c *TransportClient) collectDNAAfterApply(ctx context.Context, collector DNACollector) (map[string]string, error) {
	c.dnaCollectMu.Lock()
	defer c.dnaCollectMu.Unlock()
	collector, reportOnly := c.linkCollector(collector)
	var attrs map[string]string
	var frags []*commonpb.Fragment
	if collector != nil {
		var err error
		if attrs, err = collector.CollectAttributes(ctx); err != nil {
			attrs = nil
			c.logger.Info("Composite DNA collect after config apply failed; using cached snapshot",
				"error", logging.SanitizeLogValue(err.Error()))
		}
		frags = collector.CollectFragments(ctx)
	}
	if err := c.storeCollectedDNA(ctx, attrs, frags, reportOnly); err != nil {
		return nil, err
	}
	if len(attrs) > 0 {
		return attrs, nil
	}
	c.dnaMu.RLock()
	defer c.dnaMu.RUnlock()
	if c.lastPublishedDNA == nil {
		return make(map[string]string), nil
	}
	return copyStringMap(c.lastPublishedDNA), nil
}

// GetConfiguration retrieves the configuration from the controller via the gRPC
// data plane and verifies the signature of the transfer. A non-empty
// heldContentID names the configuration the steward holds: when the controller
// would serve that same one, nothing is transferred and the error is
// ErrConfigUnchanged.
func (c *TransportClient) GetConfiguration(ctx context.Context, heldContentID string) (*dpTypes.ConfigTransfer, error) {
	if c.reportOnly.Load() {
		return nil, ErrReportOnly
	}
	c.logger.Info("Requesting configuration via gRPC data plane")

	session := c.currentDataPlaneSession()
	if session == nil || session.IsClosed() {
		return nil, fmt.Errorf("data plane session not available")
	}

	transfer, err := receiveConfig(ctx, session, heldContentID)
	if err != nil {
		c.HandleLockedDown(err)
		return nil, fmt.Errorf("failed to receive configuration: %w", err)
	}

	if len(transfer.Signature) == 0 {
		return nil, status.Error(codes.DataLoss, "config signature missing")
	}
	// Read the trust generation before building the verifier: a push that lands
	// in between then shows up as a changed generation, never as a missed one.
	c.mu.RLock()
	trustGen := c.signingTrustGen
	c.mu.RUnlock()
	verifier := c.buildVerifierOnDemand()
	if verifier == nil {
		return nil, status.Error(codes.FailedPrecondition, "config signature verifier unavailable")
	}
	var sig signature.ConfigSignature
	if err := json.Unmarshal(transfer.Signature, &sig); err != nil {
		return nil, status.Error(codes.DataLoss, "config signature verification failed")
	}
	if err := verifier.Verify(transfer.Data, &sig); err != nil {
		c.logger.Error("Config transfer signature verification failed",
			"version", logging.SanitizeLogValue(transfer.Version),
			"error", logging.SanitizeLogValue(err.Error()))
		c.refetchConfigWhenTrusted(trustGen)
		return nil, status.Error(codes.DataLoss, "config signature verification failed")
	}

	c.logger.Info("Configuration received",
		"version", logging.SanitizeLogValue(transfer.Version),
		"data_size", len(transfer.Data))

	return transfer, nil
}

// receiveConfig asks the peer of session for the configuration, or for a
// different one than heldContentID names when that is not empty.
func receiveConfig(ctx context.Context, session dataplaneInterfaces.DataPlaneSession, heldContentID string) (*dpTypes.ConfigTransfer, error) {
	if heldContentID == "" {
		return session.ReceiveConfig(ctx)
	}
	return session.ReceiveConfigIfChanged(ctx, heldContentID)
}

// SendHeartbeat sends a heartbeat to the controller via the gRPC control plane provider.
func (c *TransportClient) SendHeartbeat(ctx context.Context, status string, metrics map[string]string) error {
	c.mu.RLock()
	stewardID := c.stewardID
	tenantID := c.tenantID
	cp := c.controlPlane
	c.mu.RUnlock()

	if stewardID == "" {
		return fmt.Errorf("not registered")
	}

	if cp == nil {
		return fmt.Errorf("control plane not connected")
	}

	// Convert string metrics to interface{} map for the Heartbeat type
	var metricsMap map[string]interface{}
	if metrics != nil {
		metricsMap = make(map[string]interface{}, len(metrics))
		for k, v := range metrics {
			metricsMap[k] = v
		}
	}

	c.dnaMu.RLock()
	currentDNAHash := c.currentDNAHash
	currentDNAAggregateRoot := c.currentDNAAggregateRoot
	currentDNABulkRoot := c.currentBulkRoot
	c.dnaMu.RUnlock()

	activeSessions := int32(0)
	connectionState := "disconnected"
	if cp.IsConnected() {
		activeSessions = 1
		connectionState = "connected"
	}

	launcherVersion, launcherSHA256 := c.launcherIdentity()
	launcherChangeState, launcherChangeVersion := c.launcherChange()
	launcherDeclared, launcherPlacementState, launcherPlacementError := c.launcherPlacement()

	heartbeat := &cpTypes.Heartbeat{
		StewardID:        stewardID,
		TenantID:         tenantID,
		Status:           cpTypes.HeartbeatStatus(status),
		Timestamp:        time.Now(),
		Metrics:          metricsMap,
		DNAHash:          currentDNAHash,
		DNAAggregateRoot: currentDNAAggregateRoot,
		DNABulkRoot:      currentDNABulkRoot,
		ActiveSessions:   activeSessions,
		ConnectionState:  connectionState,
		Version:          version.Short(),
		Reasons:          cpTypes.TruncateHealthReasons(c.HealthReasons()),
		LauncherVersion:  launcherVersion,
		LauncherSHA256:   launcherSHA256,

		LauncherChangeState:   launcherChangeState,
		LauncherChangeVersion: launcherChangeVersion,

		LauncherDeclaredVersion: launcherDeclared,
		LauncherPlacementState:  launcherPlacementState,
		LauncherPlacementError:  launcherPlacementError,
	}

	if err := cp.SendHeartbeat(ctx, heartbeat); err != nil {
		return fmt.Errorf("failed to send heartbeat: %w", err)
	}

	return nil
}

// PublishDNAUpdate publishes DNA changes to the controller via the gRPC control plane provider.
//
// Whether to publish is decided by a fragment delta: c.currentDNAFragments is
// compared against c.lastPublishedFragments by (FragmentId, FragmentHash), and
// an empty delta suppresses the publish to minimise bandwidth (Issue #3330).
// On the first call after connection there is no previous state, so the delta
// is non-empty and a publish occurs. When a publish does occur, the payload is
// the full current fragment set, not just the changed fragments — the
// integrity check on the controller side requires seeing the complete picture
// on every delta publish. A non-empty configHash (config was applied) always
// triggers a publish regardless of fragment delta.
// If the controller is unreachable the event is queued locally and delivered on reconnect (Issue #419).
//
// After an error nothing counts as published, so the next call sends again. A
// report-only client sends only what it collected as one; for an older set the error
// is errBecameReportOnly.
func (c *TransportClient) PublishDNAUpdate(ctx context.Context, dnaAttrs map[string]string, configHash, syncFingerprint string) error {
	// Always inject the running binary version so the controller fleet view is
	// always current. Copies, so the caller's map stays as it is. (Issue #2260)
	_, err := c.publishDNAUpdate(ctx, c.enrichDNAAttrs(dnaAttrs), configHash, syncFingerprint)
	return err
}

// publishDNAUpdate is PublishDNAUpdate for enriched attributes that also reports
// whether there was something to send. That is true for a send that failed too. With
// nil attributes the stored ones stay.
func (c *TransportClient) publishDNAUpdate(ctx context.Context, dnaAttrs map[string]string, configHash, syncFingerprint string) (sent bool, err error) {
	defer func() {
		if err != nil {
			c.forgetPublishedFragments()
		}
	}()
	step := c.takePublishStep(dnaAttrs)

	// A read that changed no fragment publishes nothing.
	// Config-apply publishes (configHash != "") always proceed so the controller
	// records the applied config hash even when DNA fragments are stable.
	if step.changed == 0 && configHash == "" {
		c.logger.Debug("No DNA fragment changes detected, skipping control plane publish")
		return false, nil
	}

	c.mu.RLock()
	stewardID := c.stewardID
	tenantID := c.tenantID
	c.mu.RUnlock()

	if stewardID == "" {
		return true, fmt.Errorf("not registered")
	}

	details := map[string]interface{}{
		"dna_hash":         step.hash,
		"config_hash":      configHash,
		"sync_fingerprint": syncFingerprint,
		"is_delta":         true,
		"total_count":      len(step.fragments),
	}

	// Only include the fragment payload when there are fragments to send.
	// Config-apply events with no current fragments omit "dna" so the controller
	// does not process an empty fragment set. (Issue #3330)
	if len(step.fragments) > 0 {
		dnaPayload, err := marshalFragmentsToJSONString(step.fragments)
		if err != nil {
			return true, fmt.Errorf("failed to marshal fragment payload: %w", err)
		}
		details["dna"] = dnaPayload
	}

	event := &cpTypes.Event{
		ID:        newEventID("dna", time.Now()),
		Type:      cpTypes.EventDNAChanged,
		StewardID: stewardID,
		TenantID:  tenantID,
		Timestamp: time.Now(),
		Details:   details,
	}

	if err := c.publishDNAEvent(ctx, event, step.hostOnly || len(step.fragments) == 0); err != nil {
		return true, fmt.Errorf("failed to publish DNA fragment update: %w", err)
	}

	c.logger.Info("Published DNA fragment update",
		"changed_count", step.changed,
		"total_count", len(step.fragments),
		"dna_hash", step.hash)
	return true, nil
}

// dnaPublishStep is what one publish decides on: the fragments to send and how many
// of them differ from what was last published.
type dnaPublishStep struct {
	fragments []*commonpb.Fragment
	hostOnly  bool
	changed   int
	hash      string
}

// takePublishStep stores the attributes, also when nothing is sent after it, so the
// hash is there for heartbeats while the control plane is unavailable. currentDNAAttrs
// and currentDNAHash hold the newest collected state; lastPublishedDNA is kept for the
// config-apply fallback at syncConfigNow. Changed fragments count as published from
// here on; publishDNAUpdate takes that back after an error. With nil attributes the
// stored ones stay.
func (c *TransportClient) takePublishStep(dnaAttrs map[string]string) dnaPublishStep {
	c.dnaMu.Lock()
	defer c.dnaMu.Unlock()
	fragments := make([]*commonpb.Fragment, len(c.currentDNAFragments))
	copy(fragments, c.currentDNAFragments)
	changed := len(computeFragmentDelta(c.lastPublishedFragments, fragments))
	if changed > 0 {
		c.lastPublishedFragments = fragments
	}
	if dnaAttrs == nil {
		dnaAttrs = c.currentDNAAttrs
	}
	c.lastPublishedDNA = copyStringMap(dnaAttrs)
	c.currentDNAAttrs = copyStringMap(dnaAttrs)
	c.currentDNAHash = dna.ComputeHash(dnaAttrs)
	return dnaPublishStep{fragments: fragments, hostOnly: c.currentDNAHostOnly, changed: changed, hash: c.currentDNAHash}
}

// publishDNAEvent sends event, or queues it. From a report-only client only an event
// without module state may leave (hostOnly).
func (c *TransportClient) publishDNAEvent(ctx context.Context, event *cpTypes.Event, hostOnly bool) error {
	if c.reportOnly.Load() && !hostOnly {
		return errBecameReportOnly
	}
	return c.publishEventWithQueue(ctx, event)
}

func (c *TransportClient) forgetPublishedFragments() {
	c.dnaMu.Lock()
	defer c.dnaMu.Unlock()
	c.lastPublishedFragments = nil
}

// publishConfigStatus reports the result of a run of the configuration in force to
// the controller. The caller holds configApplyMu, so that configuration is the one
// the run applied. If the controller is unreachable the report is queued locally and
// delivered on reconnect (Issue #419).
func (c *TransportClient) publishConfigStatus(report *cpTypes.ConfigStatusReport) error {
	c.mu.RLock()
	stewardID := c.stewardID
	tenantID := c.tenantID
	c.mu.RUnlock()

	if stewardID == "" {
		return fmt.Errorf("not registered")
	}

	c.lastConfigMu.RLock()
	configID := c.lastConfigContentID
	c.lastConfigMu.RUnlock()

	event := &cpTypes.Event{
		ID:        newEventID("cfg", time.Now()),
		Type:      cpTypes.EventConfigApplied,
		StewardID: stewardID,
		TenantID:  tenantID,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"config_version": report.ConfigVersion,
			"config_id":      configID,
			"status":         report.Status,
			"message":        report.Message,
			"modules":        report.Modules,
			"apply_outcomes": report.ApplyOutcomes,
		},
	}

	if err := c.publishEventWithQueue(context.Background(), event); err != nil {
		return fmt.Errorf("failed to publish config status: %w", err)
	}

	c.logger.Info("Published configuration status report",
		"config_version", report.ConfigVersion,
		"status", report.Status,
		"modules", len(report.Modules),
		"apply_outcomes", len(report.ApplyOutcomes))

	return nil
}

// ValidateConfiguration validates a configuration with the controller without applying it.
// TODO: Add validation support to ControlPlaneProvider interface (Story #363 carried forward).
func (c *TransportClient) ValidateConfiguration(
	ctx context.Context,
	config []byte,
	version string,
) ([]string, error) {
	return nil, fmt.Errorf("configuration validation not yet supported via control plane provider")
}

// applyDriftModeDefault returns DriftModeApply when mode is empty.
// An unset drift_mode on the wire decodes to "". Apply is the fleet default; this makes the intent explicit and testable.
func applyDriftModeDefault(mode stewardconfig.DriftMode) stewardconfig.DriftMode {
	if mode == "" {
		return stewardconfig.DriftModeApply
	}
	return mode
}

// StartConvergenceLoop starts a background goroutine that converges on a schedule
// driven by the cfg's converge_interval field.
//
// The initial interval defaults to 30 minutes and is updated automatically
// whenever a sync_config command delivers a cfg with a different converge_interval
// value. The ticker is reset when the interval changes so that the new value
// takes effect on the next tick.
//
// On each tick the loop calls TriggerConvergence, which asks the controller for a
// changed cfg and applies that, or else re-applies the last verified cfg, using
// the unified execution engine.
//
// The end of each tick, whatever came of its run, is the clock of the fact sender
// (fact_sender.go), which this also starts. The loop never waits for a read.
//
// The loop stops when ctx is cancelled or Disconnect is called.
//
// A client that is report-only by now converges nothing. It gets the inventory loop
// of a report-only link, unless that one runs already.
func (c *TransportClient) StartConvergenceLoop(ctx context.Context) {
	if c.reportOnly.Load() {
		c.ensureDNAInventoryLoop(ctx)
		return
	}
	c.mu.RLock()
	interval := c.convergeInterval
	c.mu.RUnlock()

	c.startFactSender(ctx)

	c.logger.Info("Starting scheduled convergence loop", "interval", interval)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.convergenceStop:
				return
			case <-c.convergeIntervalCh:
				// A sync_config delivery changed converge_interval. Reset the
				// ticker now so the new interval takes effect on the next tick
				// instead of waiting out the stale (possibly 30-minute) period.
				c.mu.RLock()
				current := c.convergeInterval
				c.mu.RUnlock()
				if current != interval {
					interval = current
					ticker.Reset(interval)
					c.logger.Info("Convergence interval updated", "interval", interval)
				}
			case <-ticker.C:
				ticked := time.Now()
				// Re-read the interval on every tick as a fallback in case an
				// interval-change signal was missed.
				c.mu.RLock()
				current := c.convergeInterval
				c.mu.RUnlock()
				if current != interval {
					interval = current
					ticker.Reset(interval)
					c.logger.Info("Convergence interval updated", "interval", interval)
				}
				c.guard(componentConvergence, func() {
					c.logger.Info("Scheduled convergence triggered", "interval", interval)
					if err := c.TriggerConvergence(ctx); err != nil {
						c.logConfigSyncFailure(c.logger.Warn, "Scheduled convergence failed", err)
					}
					// Tier-2 cadence: run whole-domain observe sweep every Nth cycle.
					// The counter increments regardless of convergence success so the
					// cadence is wall-clock-based, not config-dependent.
					c.countObserveSweepTick()
				})
				// Outside the guard, so also after a run that panicked.
				c.signalRunEnded(ticked)
			}
		}
	}()
}

// TriggerConvergence runs one convergence: it asks the controller for a changed
// configuration and applies that one, or else re-applies the last configuration
// received from the controller.
//
// The scheduled convergence loop calls it on each tick. Returns nil without error
// if there is no cfg to apply. A failed pull does not fail the run: the last
// configuration stays in force and is applied.
func (c *TransportClient) TriggerConvergence(ctx context.Context) error {
	if c.reportOnly.Load() {
		return nil
	}
	if ended, err := c.pullScheduledConfig(ctx); ended {
		return err
	}
	run, err := c.convergeLastConfig(ctx)
	if err != nil || !run.applied {
		return err
	}
	c.convergeVersionsOfConfig(ctx, run.gen, run.upgrade)
	return nil
}

// convergenceRun is what the locked part of a convergence tick leaves to the
// rest of the tick: the generation and the upgrade declarations of the config
// it applied.
type convergenceRun struct {
	applied bool
	gen     uint64
	upgrade stewardconfig.UpgradeConfig
}

// convergeLastConfig is the locked part of a convergence run against the last
// stored config: the apply, its status publish and the observation of its
// launcher declaration, holding configApplyMu so no config sync or removal is
// applied meanwhile.
func (c *TransportClient) convergeLastConfig(ctx context.Context) (convergenceRun, error) {
	if c.lockConfigApply() != nil {
		return convergenceRun{}, nil
	}
	defer c.configApplyMu.Unlock()

	c.lastConfigMu.RLock()
	lastCfg := c.lastConfigYAML
	lastVersion := c.lastConfigVersion
	lastSeq := c.lastConfigSeq
	c.lastConfigMu.RUnlock()

	if len(lastCfg) == 0 {
		c.logger.Info("No configuration available yet, skipping convergence run")
		return convergenceRun{}, nil
	}

	c.mu.RLock()
	executor := c.configExecutor
	sid := c.stewardID
	c.mu.RUnlock()

	if executor == nil {
		return convergenceRun{}, fmt.Errorf("configuration executor not available")
	}

	c.logger.Info("Running convergence against last-received cfg", "version", logging.SanitizeLogValue(lastVersion))

	report, err := executor.ApplyConfiguration(ctx, lastCfg, lastVersion)
	if err != nil {
		return convergenceRun{}, fmt.Errorf("convergence failed: %w", err)
	}
	c.publishConvergenceStatus(report, sid, lastVersion)

	var parsedCfg stewardconfig.StewardConfig
	if err := yaml.Unmarshal(lastCfg, &parsedCfg); err != nil {
		return convergenceRun{}, nil
	}
	upgrade := parsedCfg.Steward.Upgrade
	// Observed with the stored config's fetch: ignored when a newer fetch (a
	// halt waiting for this tick, say) was already accepted.
	c.launcherConverge.observeFetched(lastSeq, upgrade.DesiredLauncherVersion, upgrade.AllowLauncherDowngrade)
	return convergenceRun{applied: true, gen: c.configGen.Load(), upgrade: upgrade}, nil
}

// publishConvergenceStatus publishes the report of a convergence run's apply
// (nil when the executor returned none) and logs the end of the run.
func (c *TransportClient) publishConvergenceStatus(report *cpTypes.ConfigStatusReport, sid, lastVersion string) {
	if report == nil {
		c.logger.Info("Convergence run completed", "version", logging.SanitizeLogValue(lastVersion))
		return
	}
	report.StewardID = sid
	if pubErr := c.publishConfigStatus(report); pubErr != nil {
		c.logger.Warn("Failed to publish convergence status", "error", logging.SanitizeLogValue(pubErr.Error()))
	}
	c.logger.Info("Convergence run completed", "version", logging.SanitizeLogValue(lastVersion), "status", report.Status)
}

// convergeVersionsOfConfig runs the steward version and launcher convergence
// of a convergence tick for the config of generation gen the tick applied. It
// runs without configApplyMu, so a config sync or removal arriving meanwhile
// is applied at once: each step acts only while that config is still in force,
// and a launcher placement re-checks its declaration before it places.
func (c *TransportClient) convergeVersionsOfConfig(ctx context.Context, gen uint64, upgrade stewardconfig.UpgradeConfig) {
	if !c.configStillCurrent(gen) {
		return
	}
	// Version auto-convergence: when desired_version is set and differs from
	// the running binary, retry the launcher swap for the already-staged binary.
	// Errors are non-fatal — the next convergence tick will retry. (Issue #2260)
	c.triggerVersionConvergence(ctx, upgrade.DesiredVersion, upgrade.AllowDowngrade)
	if !c.configStillCurrent(gen) {
		return
	}
	// Launcher convergence on each tick, so a steward that was offline when the
	// launcher version was declared converges when it is back. The tick
	// observed the declaration under configApplyMu.
	c.convergeLauncher(ctx, upgrade.DesiredLauncherVersion, upgrade.AllowLauncherDowngrade)
}

// logSelfFetchFailure logs why version convergence could not self-fetch the
// desired binary; every case is retried on the next tick.
func (c *TransportClient) logSelfFetchFailure(desiredVersion, runningVersion, stagedVersion string, err error) {
	kv := []interface{}{
		"desired_version", logging.SanitizeLogValue(desiredVersion),
		"running_version", runningVersion,
	}
	switch {
	case errors.Is(err, errSelfFetchNotConfigured):
		c.logger.Info("Version convergence: desired_version differs from running; self-fetch not configured, awaiting controller binary push",
			append(kv, "staged_version", logging.SanitizeLogValue(stagedVersion))...)
	case errors.Is(err, errLauncherChangeInProgress):
		c.logger.Info("Version convergence: self-fetch waits for the launcher change; retrying on the next tick",
			append(kv, "reason", logging.SanitizeLogValue(err.Error()))...)
	default:
		c.logger.Warn("Version convergence: self-fetch failed; awaiting controller binary push or next retry",
			append(kv, "error", logging.SanitizeLogValue(err.Error()))...)
	}
}

// logSwapRetryFailure logs a failed launcher swap retry; the next tick retries.
func (c *TransportClient) logSwapRetryFailure(desiredVersion string, err error) {
	if errors.Is(err, errLauncherChangeInProgress) {
		c.logger.Info("Version convergence: launcher swap waits for the launcher change; retrying on the next tick",
			"desired_version", logging.SanitizeLogValue(desiredVersion),
			"reason", logging.SanitizeLogValue(err.Error()))
		return
	}
	c.logger.Warn("Version convergence: launcher swap failed",
		"desired_version", logging.SanitizeLogValue(desiredVersion),
		"error", logging.SanitizeLogValue(err.Error()))
}

// triggerVersionConvergence checks whether the running binary version matches
// the controller-declared desired_version and, if not, re-issues the launcher
// swap using the last staged binary. It is idempotent: a no-op when versions
// already match, when desired_version is absent, or when no binary has been
// staged for the desired version yet. (Issue #2260)
func (c *TransportClient) triggerVersionConvergence(ctx context.Context, desiredVersion string, cfgAllowDowngrade bool) {
	if desiredVersion == "" {
		return
	}

	if !stewardBinaryVersionRe.MatchString(desiredVersion) {
		c.logger.Warn("desired_version has invalid format; skipping version convergence",
			"desired_version", logging.SanitizeLogValue(desiredVersion))
		return
	}

	runningVersion := version.Short()
	if desiredVersion == runningVersion {
		return
	}

	// Downgrade guard: refuse if desired_version is older and downgrade is not
	// permitted. cfgAllowDowngrade covers inheritance from the controller cfg;
	// c.upgradeAllowDowngrade covers the initial local steward.cfg value.
	c.mu.RLock()
	allowDowngrade := c.upgradeAllowDowngrade || cfgAllowDowngrade
	stagedVersion := c.lastStagedVersion
	stagedPath := c.lastStagedBinaryPath
	lPathOverride := c.launcherPathOverride
	c.mu.RUnlock()

	if !allowDowngrade && !isNewerVersion(desiredVersion, version.Version) {
		c.logger.Warn("desired_version is not newer than running version and downgrade is not permitted",
			"desired_version", logging.SanitizeLogValue(desiredVersion),
			"running_version", runningVersion)
		return
	}

	if stagedVersion != desiredVersion || stagedPath == "" {
		// Nothing staged for the desired version. Try to self-fetch it from the
		// controller (Issue #2833) so declaring a desired_version converges hands-off,
		// with no controller push required. selfFetchDesiredVersion verifies, stages,
		// and swaps on success; on any failure it degrades safe and we retry next cycle.
		if err := c.selfFetchDesiredVersion(ctx, desiredVersion); err != nil {
			c.logSelfFetchFailure(desiredVersion, runningVersion, stagedVersion, err)
		}
		return
	}

	lPath := lPathOverride
	if lPath == "" {
		lPath = launcherPath()
	}

	c.logger.Info("Version convergence: retrying launcher swap for desired version",
		"desired_version", logging.SanitizeLogValue(desiredVersion),
		"running_version", runningVersion)

	if err := c.execLauncherSwap(ctx, lPath, desiredVersion, stagedPath, allowDowngrade); err != nil {
		c.logSwapRetryFailure(desiredVersion, err)
		return
	}

	c.logger.Info("Version convergence: launcher swap succeeded",
		"desired_version", logging.SanitizeLogValue(desiredVersion))

	c.mu.RLock()
	launcherManaged := c.launcherManaged
	c.mu.RUnlock()
	if launcherManaged {
		c.scheduleGracefulShutdownAfterSwap()
	}
}

// setCurrentDNAFromAttrs enriches raw collected attributes with the running
// steward version, then atomically updates currentDNAAttrs and currentDNAHash
// under dnaMu. It does not touch lastPublishedDNA, so heartbeat hash and
// publish-delta state are tracked independently. (Issue #2521)
func (c *TransportClient) setCurrentDNAFromAttrs(attrs map[string]string) {
	enriched := c.enrichDNAAttrs(attrs)
	hash := dna.ComputeHash(enriched)
	c.dnaMu.Lock()
	c.currentDNAAttrs = enriched
	c.currentDNAHash = hash
	c.dnaMu.Unlock()
}

// RefreshCurrentDNA collects the current DNA attributes from the configured
// DNACollector and updates currentDNAHash so the next heartbeat carries a
// truthful, non-empty hash. It does not publish a delta to the controller.
//
// If the collector also implements FragmentCollector, currentDNAFragments and
// currentDNAAggregateRoot are updated for the partial-sync protocol (ADR-017 §7).
//
// This is called by the reconnect path (tryReconnectWithStoredIdentity) before
// the first SendHeartbeat so the steward never reports an empty hash immediately
// after a reconnect. (Issue #2521)
func (c *TransportClient) RefreshCurrentDNA(ctx context.Context) error {
	c.mu.RLock()
	collector := c.dnaCollector
	c.mu.RUnlock()

	if collector == nil {
		return nil
	}

	c.dnaCollectMu.Lock()
	defer c.dnaCollectMu.Unlock()
	attrs, err := collector.CollectAttributes(ctx)
	if err != nil {
		return fmt.Errorf("DNA collection failed: %w", err)
	}

	// Collect fragments before the empty-attrs guard so a hardware-facts-only
	// steward (whose attrs map is empty) still updates its partial-sync state
	// (ADR-017 §7) when fragments are present (Issue #3332).
	var frags []*commonpb.Fragment
	if fc, ok := collector.(FragmentCollector); ok {
		collected, fragErr := fc.CollectFragmentsTracked(ctx)
		if fragErr != nil {
			c.logger.Warn("fragment collection failed; partial-sync root not updated", "error", fragErr)
		} else {
			frags = collected
		}
	}

	if len(attrs) == 0 && len(frags) == 0 {
		return nil
	}
	if len(attrs) > 0 {
		c.setCurrentDNAFromAttrs(attrs)
	}
	if len(frags) > 0 {
		c.setCurrentHostDNAFragments(frags)
	}
	return nil
}

// isBulkFragmentID reports whether a fragment id belongs to a known per-object
// kind: "<kind>:<object>". Caller holds dnaMu.
func (c *TransportClient) isBulkFragmentID(id string) bool {
	if len(c.bulkKinds) == 0 {
		return false
	}
	kind, _, found := strings.Cut(id, ":")
	return found && c.bulkKinds[kind]
}

// manifestOf builds the (fragment_id, fragment_hash) manifest of a fragment set.
func manifestOf(fragments []*commonpb.Fragment) []*commonpb.ManifestEntry {
	manifest := make([]*commonpb.ManifestEntry, 0, len(fragments))
	for _, f := range fragments {
		manifest = append(manifest, &commonpb.ManifestEntry{
			FragmentId:   f.GetFragmentId(),
			FragmentHash: f.GetFragmentHash(),
		})
	}
	return manifest
}

// setCurrentDNAFragments replaces the steward's fragment state. Fragments whose
// id starts with a known per-object kind go to the bulk lane (currentBulkFragments,
// BulkRoot); the rest are host fragments whose aggregate root is computed exactly
// as before, so it is byte-identical for input without bulk fragments. Host fragments
// that do not fit in one message are left out (boundStoredFragments).
func (c *TransportClient) setCurrentDNAFragments(fragments []*commonpb.Fragment) {
	c.storeDNAFragments(fragments, false)
}

// setCurrentHostDNAFragments is setCurrentDNAFragments for the reads of the
// collector: the collector produces no bulk fragments, so the bulk lane built by
// the last observe sweep is left untouched instead of being wiped at every read.
func (c *TransportClient) setCurrentHostDNAFragments(fragments []*commonpb.Fragment) {
	c.storeDNAFragments(fragments, true)
}

func (c *TransportClient) storeDNAFragments(fragments []*commonpb.Fragment, keepBulk bool) {
	c.dnaMu.RLock()
	host := make([]*commonpb.Fragment, 0, len(fragments))
	var bulk []*commonpb.Fragment
	for _, f := range fragments {
		if c.isBulkFragmentID(f.GetFragmentId()) {
			bulk = append(bulk, f)
		} else {
			host = append(host, f)
		}
	}
	c.dnaMu.RUnlock()
	host, report := c.boundStoredFragments(host)
	report()

	root, err := pkgdna.AggregateRoot(manifestOf(host))
	if err != nil {
		c.logger.Warn("failed to compute aggregate root; partial-sync root not updated", "error", logging.SanitizeLogValue(err.Error()))
		return
	}

	c.dnaMu.Lock()
	defer c.dnaMu.Unlock()
	c.currentDNAFragments = host
	c.currentDNAHostOnly = false
	c.currentDNAAggregateRoot = root
	if keepBulk {
		c.moduleFragmentIDs = moduleFragmentIDsOf(host)
		return
	}
	byID := make(map[string]*commonpb.Fragment, len(bulk))
	for _, f := range bulk {
		byID[f.GetFragmentId()] = f
	}
	c.currentBulkFragments = bulk
	c.currentBulkByID = byID
	c.currentBulkRoot = pkgdna.BulkRoot(manifestOf(bulk))
}

// moduleFragmentIDsOf returns the ids of the fragments of a collector read that came
// from the executor: all except the host facts.
func moduleFragmentIDsOf(fragments []*commonpb.Fragment) map[string]bool {
	ids := make(map[string]bool)
	for _, f := range fragments {
		if id := f.GetFragmentId(); !strings.HasPrefix(id, hostFactFragmentPrefix) {
			ids[id] = true
		}
	}
	return ids
}

// hostFactFragmentPrefix starts the id of every fragment of the host-fact collector.
const hostFactFragmentPrefix = "host:"

// publishModuleChange reads the module fragments of the executor from memory, puts
// them in the stored set and publishes the set when it differs from the last
// publish. It reads no host fact and starts no process. Before the first full read
// there is no set to change, and that read has the module fragments itself. sent is
// as in publishDNAUpdate.
func (c *TransportClient) publishModuleChange(ctx context.Context) (sent bool, err error) {
	if !c.refreshModuleFragments(ctx) {
		return false, nil
	}
	return c.publishDNAUpdate(ctx, nil, "", "")
}

// refreshModuleFragments replaces the fragments of the last executor read by those
// of a read now, and drops the ones that are gone. Host facts, fragments of an
// observe sweep and the bulk lane stay. It reports false when it stored nothing.
func (c *TransportClient) refreshModuleFragments(ctx context.Context) bool {
	c.dnaCollectMu.Lock()
	defer c.dnaCollectMu.Unlock()
	executor := c.GetConfigExecutor()
	if executor == nil || c.reportOnly.Load() {
		return false
	}
	fresh := executor.CollectModuleFragments(ctx)
	if c.dnaPublishEnded(ctx) || c.GetConfigExecutor() != executor {
		return false
	}

	report := func() {}
	defer func() { report() }() // after the unlock of dnaMu
	c.dnaMu.Lock()
	defer c.dnaMu.Unlock()
	if len(c.currentDNAFragments) == 0 {
		return false
	}
	next, ids := c.withModuleFragments(fresh)
	next, report = c.boundStoredFragments(next)
	root, err := pkgdna.AggregateRoot(manifestOf(next))
	if err != nil {
		c.logger.Warn("Module fragments not stored; the next convergence run reads them again",
			"error", logging.SanitizeLogValue(err.Error()))
		return false
	}
	c.currentDNAFragments = next
	c.currentDNAAggregateRoot = root
	c.moduleFragmentIDs = ids
	return true
}

// withModuleFragments returns the stored set with fresh in the place of the
// fragments of the last executor read, and the ids of fresh. Caller holds dnaMu.
func (c *TransportClient) withModuleFragments(fresh []*commonpb.Fragment) ([]*commonpb.Fragment, map[string]bool) {
	next := make([]*commonpb.Fragment, 0, len(c.currentDNAFragments)+len(fresh))
	ids := make(map[string]bool, len(fresh))
	for _, f := range fresh {
		if id := f.GetFragmentId(); !c.isBulkFragmentID(id) && !strings.HasPrefix(id, hostFactFragmentPrefix) {
			ids[id] = true
			next = append(next, f)
		}
	}
	for _, f := range c.currentDNAFragments {
		if id := f.GetFragmentId(); !ids[id] && !c.moduleFragmentIDs[id] {
			next = append(next, f)
		}
	}
	return next, ids
}

// PublishCurrentDNA collects the FULL composite DNA (hardware facts + module
// state) via the wired collector and publishes it. Every DNA publish must be
// composite: PublishDNAUpdate delta-compresses against the last publish, so a
// host-only publish would REMOVE previously-published module keys (cluster:*,
// vm:*) — the clobber that made module DNA flicker in and out (#2520). Use this
// for one-shot startup/selector publishes instead of a raw host-only collector.
//
// When ctx or the connection ends during the collection, nothing is stored or
// published and the error is errDNAPublishEnded.
func (c *TransportClient) PublishCurrentDNA(ctx context.Context) error {
	c.mu.RLock()
	collector := c.dnaCollector
	c.mu.RUnlock()
	if collector == nil {
		return nil
	}
	_, err := c.collectAndPublishDNA(ctx, collector)
	return err
}

// errDNAPublishEnded reports a DNA publish given up because its context or its
// connection ended.
var errDNAPublishEnded = errors.New("DNA publish ended with its connection")

// errBecameReportOnly reports DNA that is dropped because the client became
// report-only meanwhile: it can hold module state, which must not leave the host.
var errBecameReportOnly = errors.New("client became report-only before this DNA was sent")

// collectAndPublishDNA collects from collector, makes the result the current
// snapshot and publishes it. sent is as in publishDNAUpdate.
func (c *TransportClient) collectAndPublishDNA(ctx context.Context, collector DNACollector) (sent bool, err error) {
	attrs, err := c.collectCurrentDNA(ctx, collector)
	if err != nil {
		return false, err
	}
	if len(attrs) == 0 {
		// Nothing attribute-based to publish; the fragment state is updated.
		return false, nil
	}
	return c.publishDNAUpdate(ctx, c.enrichDNAAttrs(attrs), "", "")
}

// collectCurrentDNA collects attributes and fragments from collector and stores
// them as the current snapshot, so heartbeats carry a truthful hash also when no
// publish follows. The fragments are stored whenever there are any: a
// hardware-facts-only steward has no attributes and still needs its partial-sync
// state (Issue #3332). It returns the attributes.
func (c *TransportClient) collectCurrentDNA(ctx context.Context, collector DNACollector) (map[string]string, error) {
	c.dnaCollectMu.Lock()
	defer c.dnaCollectMu.Unlock()
	collector, reportOnly := c.linkCollector(collector)
	attrs, err := collector.CollectAttributes(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.storeCollectedDNA(ctx, attrs, collector.CollectFragments(ctx), reportOnly); err != nil {
		return nil, err
	}
	return attrs, nil
}

// storeCollectedDNA makes a collection the current snapshot. When ctx or the
// connection has ended it stores nothing and returns errDNAPublishEnded: a
// collection cut short by ctx can lack facts, and no publish may follow. The
// caller holds dnaCollectMu. reportOnly is what linkCollector returned before the
// collection; when the client became report-only since, the error is
// errBecameReportOnly.
func (c *TransportClient) storeCollectedDNA(ctx context.Context, attrs map[string]string, frags []*commonpb.Fragment, reportOnly bool) error {
	if c.reportOnly.Load() != reportOnly {
		return errBecameReportOnly
	}
	if c.dnaPublishEnded(ctx) {
		return errDNAPublishEnded
	}
	if len(frags) > 0 {
		c.setCurrentHostDNAFragments(frags)
		c.dnaMu.Lock()
		c.currentDNAHostOnly = reportOnly
		c.dnaMu.Unlock()
	}
	if len(attrs) > 0 {
		c.setCurrentDNAFromAttrs(attrs)
	}
	return nil
}

// dnaPublishEnded reports whether ctx or the connection has ended.
func (c *TransportClient) dnaPublishEnded(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	case <-c.factSenderStop:
		return true
	default:
		return false
	}
}

// SetShutdownFunc wires the graceful-shutdown trigger used after a successful
// push_steward_binary swap. In production main.go passes the steward's RUN
// context (runCtx) and its cancel func (runCancel) so a pushed upgrade ends the
// process cleanly (runSteward then disconnects and returns), letting the launcher
// re-exec the staged binary. Passing a nil fn disables the auto-apply trigger (the
// steward would then only pick up the staged binary on the next restart).
//
// runCtx is stored so the grace-delay timer in scheduleGracefulShutdownAfterSwap
// can watch the PROCESS lifecycle for early-exit — never the per-command context,
// which is cancelled the instant a command handler returns and would always
// suppress the self-exit. (Issue #2001, #2003)
func (c *TransportClient) SetShutdownFunc(runCtx context.Context, fn func()) {
	c.mu.Lock()
	c.shutdownCtx = runCtx
	c.shutdownFunc = fn
	// A launcher-managed swap can be staged in the window between command
	// subscription (Connect) and this wiring, where scheduleGracefulShutdownAfterSwap
	// found shutdownFunc==nil and deferred the self-exit. Now that the trigger is
	// wired, fire it so the launcher re-execs the staged binary (its startup-window
	// auto-rollback still guards a broken binary). (Issue #2602)
	pending := c.pendingUpgradeSelfExit && fn != nil
	c.pendingUpgradeSelfExit = false
	c.mu.Unlock()

	if pending {
		c.logger.Info("Firing deferred launcher self-exit for a swap staged before the shutdown trigger was wired")
		c.scheduleGracefulShutdownAfterSwap()
	}
}

// Disconnect closes all gRPC connections to the controller. The first call
// then runs the SetOnDisconnect hook, if one is set, without holding c.mu.
func (c *TransportClient) Disconnect(ctx context.Context) error {
	// Before c.mu is taken: a report in progress reads the client under it.
	c.connectReports.stop()
	hook := c.disconnectLocked(ctx)
	// After c.mu is released: it waits for running module calls.
	c.closeModuleProcesses(ctx)
	if hook != nil {
		hook()
	}
	return nil
}

// SetOnDisconnect installs fn to run once, on the first Disconnect, after the
// client has released its lock, so fn may call other client methods. When the
// client is already disconnected, fn runs at once. A later call replaces a hook
// that has not run yet. The connect paths use it to end work bound to one
// connection, such as the slow DNA collection of the connection's collector.
func (c *TransportClient) SetOnDisconnect(fn func()) {
	c.mu.Lock()
	if !c.disconnected {
		c.onDisconnect = fn
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// disconnectLocked tears the client down under c.mu and returns the
// SetOnDisconnect hook when this is the first Disconnect, nil otherwise.
func (c *TransportClient) disconnectLocked(ctx context.Context) func() {
	c.logger.Info("Disconnecting from controller")

	// Before c.mu is taken: it waits for the kill of a running query.
	c.stopOsqueryStream(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()

	var hook func()

	// Disconnect can be called more than once — e.g. a signal/SCM stop racing a
	// pushed-upgrade graceful self-exit (Issue #2001). Closing the stop channels
	// twice would panic, so gate the close on disconnected. Subsequent calls
	// still tear down the data/control planes (those Close/Stop calls are
	// idempotent at their own layers) and return cleanly.
	if !c.disconnected {
		c.disconnected = true
		hook, c.onDisconnect = c.onDisconnect, nil
		// Stop the heartbeat, the convergence loop and the fact sender.
		close(c.heartbeatStop)
		close(c.convergenceStop)
		if c.factSenderStop != nil {
			close(c.factSenderStop)
		}
	}

	// Stop module monitors before closing connections so no further ExecuteResource
	// calls fire against a disconnected transport (Issue #2435).
	if c.configExecutor != nil {
		c.configExecutor.StopMonitors()
	}

	// Drain and stop the event emitter before closing the gRPC connection so
	// buffered convergence events are flushed to the controller first. The wait is
	// bounded: the steward opens its next connection only after this one is closed.
	if c.eventEmitter != nil {
		c.eventEmitter.Close(ctx)
	}

	c.closeDataPlaneLocked(ctx)

	// Stop control plane provider
	if c.controlPlane != nil {
		if err := c.controlPlane.Stop(ctx); err != nil {
			c.logger.Warn("Failed to stop control plane", "error", err)
		}
	}

	c.connected = false

	c.logger.Info("Disconnected from controller")
	return hook
}

// connectDataPlane initializes and starts the gRPC data plane provider for
// transportAddress over tlsConfig and opens the data plane session Connect keeps.
func (c *TransportClient) connectDataPlane(ctx context.Context, transportAddress, stewardID string, tlsConfig *tls.Config) error {
	c.logger.Info("Initializing gRPC data plane provider", "addr", transportAddress)
	dpCfg := map[string]interface{}{
		"mode":        "client",
		"server_addr": transportAddress,
		"steward_id":  stewardID,
	}
	if tlsConfig == nil {
		return fmt.Errorf("refusing to initialize gRPC data plane provider without a TLS configuration; mutual TLS is mandatory")
	}
	dpCfg["tls_config"] = tlsConfig

	if err := c.dataPlane.Initialize(ctx, dpCfg); err != nil {
		return fmt.Errorf("failed to initialize gRPC data plane provider: %w", err)
	}

	if err := c.dataPlane.Start(ctx); err != nil {
		return fmt.Errorf("failed to start gRPC data plane provider: %w", err)
	}

	session, err := c.dataPlane.Connect(ctx, "")
	if err != nil {
		return errors.Join(fmt.Errorf("failed to establish data plane session: %w", err), c.dataPlane.Stop(ctx))
	}

	c.mu.Lock()
	c.dataPlaneSession = session
	c.mu.Unlock()

	c.logger.Info("gRPC data plane initialized", "session_id", logging.RedactedID(session.ID()))
	return nil
}

// dataPlaneProviderFor returns the data plane provider of a client built from
// cfg: the configured one, else a new gRPC provider.
func dataPlaneProviderFor(cfg *TransportConfig) dataplaneInterfaces.DataPlaneProvider {
	if cfg.DataPlaneProvider != nil {
		return cfg.DataPlaneProvider
	}
	return grpcDP.New()
}

// closeDataPlane is closeDataPlaneLocked for a caller that does not hold c.mu.
func (c *TransportClient) closeDataPlane(ctx context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeDataPlaneLocked(ctx)
}

// closeDataPlaneLocked closes the data plane session and stops the provider, which
// closes its connection to the controller. It does nothing when no data plane was
// started. The caller holds c.mu.
func (c *TransportClient) closeDataPlaneLocked(ctx context.Context) {
	if c.dataPlaneSession != nil {
		if err := c.dataPlaneSession.Close(ctx); err != nil {
			c.logger.Warn("Failed to close data plane session",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	if c.dataPlane != nil {
		if err := c.dataPlane.Stop(ctx); err != nil {
			c.logger.Warn("Failed to stop data plane provider",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
}

// IsConnected returns whether the client is connected.
func (c *TransportClient) IsConnected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connected
}

// CertManager returns the certificate manager the client loads its mTLS client
// certificate from on every handshake, or nil when the client has none. A
// certificate imported into it is used by the next dial.
func (c *TransportClient) CertManager() *cert.Manager {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.certManager
}

// ControlStreamConnected reports whether the control plane connection is up.
func (c *TransportClient) ControlStreamConnected() bool {
	c.mu.RLock()
	cp := c.controlPlane
	c.mu.RUnlock()
	return cp != nil && cp.IsConnected()
}

// ReconnectWithNewCredentials drops the current control connection and re-dials
// on the SAME client. The TLS configuration loads the newest client certificate
// from the certificate manager on each handshake (CreateOnDemandClientTLSConfig),
// so a certificate imported before this call is the one presented. Without a
// certificate manager the client holds a static certificate that cannot change,
// so this refuses rather than re-dialling with the old one.
func (c *TransportClient) ReconnectWithNewCredentials(ctx context.Context) error {
	c.mu.RLock()
	cp := c.controlPlane
	certMgr := c.certManager
	c.mu.RUnlock()
	if certMgr == nil {
		return fmt.Errorf("client has no certificate manager; credentials cannot be renewed in place")
	}
	if cp == nil {
		return fmt.Errorf("control plane not connected")
	}
	r, ok := cp.(interface{ Reconnect(context.Context) error })
	if !ok {
		return fmt.Errorf("control plane does not support reconnect")
	}
	if err := r.Reconnect(ctx); err != nil {
		return fmt.Errorf("reconnect with new credentials: %w", err)
	}
	return nil
}

// controlStreamPoll is how often waitControlStream looks at the control connection.
const controlStreamPoll = 250 * time.Millisecond

// ReconnectReadmitted brings a re-admitted client back on its new client
// certificate. It first renews the data connection, which would otherwise keep
// presenting the certificate the controller refuses, then the control connection,
// and fetches the configuration when the control connection is up. An error
// means that the client is not back; the caller may call it again. A report-only
// client gets its control connection only. Calls must not overlap, and ctx must live
// as long as the client: the wait for the control connection ends with it.
func (c *TransportClient) ReconnectReadmitted(ctx context.Context) error {
	if err := c.redialDataPlane(ctx); err != nil && !errors.Is(err, ErrReportOnly) {
		return fmt.Errorf("renew data connection: %w", err)
	}
	if err := c.ReconnectWithNewCredentials(ctx); err != nil {
		return err
	}
	// A goroutine that still waits from an earlier call fetches for this one too.
	if c.readmissionFetchPending.CompareAndSwap(false, true) {
		go c.guard(componentConfigRefetch, func() { c.fetchAfterReadmission(ctx) })
	}
	return nil
}

// fetchAfterReadmission waits for the control connection and fetches the
// configuration. When ctx ends before the connection is up it does nothing; the
// end of ctx does not cut a started fetch short.
func (c *TransportClient) fetchAfterReadmission(ctx context.Context) {
	up := c.waitControlStream(ctx)
	// Cleared before the fetch: a re-admission from here on renews the data
	// connection under it and has to fetch again.
	c.readmissionFetchPending.Store(false)
	if !up {
		return
	}
	if err := c.syncConfigInBackground(ctx, "readmission"); err != nil {
		c.logConfigSyncFailure(c.logger.Warn, "Configuration fetch after re-admission failed", err)
	}
}

// backgroundFetchAttempts is how often syncConfigInBackground fetches when the
// controller gives no answer.
const backgroundFetchAttempts = 3

// syncConfigInBackground is syncConfigNow for a sync that no command waits for,
// so nobody else would ask again. A fetch that got no answer is repeated, up to
// backgroundFetchAttempts in all, on the data connection that is current then.
// ctx ends the repeats, not a fetch or an apply in progress.
func (c *TransportClient) syncConfigInBackground(ctx context.Context, trigger string) error {
	for attempt := 1; ; attempt++ {
		session := c.currentDataPlaneSession()
		// #nosec G118 -- the sync outlives its caller; the fetch and each module
		// operation have their own bound.
		err := c.syncConfigNow(context.Background(), trigger, nil)
		if err == nil || attempt == backgroundFetchAttempts || !errors.Is(err, dataplaneInterfaces.ErrConfigNoAnswer) ||
			!c.prepareRefetch(ctx, session, err) {
			return err
		}
	}
}

// prepareRefetch gets the client ready to repeat a fetch that got no answer on
// session. A connection that was never established is renewed: every fetch on it
// would wait for the same dial. One that is up is kept, since other transfers use
// it. Then it waits a random time, so stewards that lost their answers together do
// not ask again together. It reports false when the client must not fetch again.
func (c *TransportClient) prepareRefetch(ctx context.Context, session dataplaneInterfaces.DataPlaneSession, fetchErr error) bool {
	if errors.Is(fetchErr, dataplaneInterfaces.ErrConfigNotConnected) {
		// Before the wait, in which a slow dial could still succeed and other
		// transfers start on the connection. The next fetch dials the new one.
		if err := c.renewDataPlane(ctx, session); err != nil {
			c.logger.Warn("Data connection not renewed after a fetch without an answer",
				"error", logging.SanitizeLogValue(err.Error()))
			return false
		}
	}
	c.logger.Info("Configuration fetch got no answer; fetching again shortly")
	pause := time.NewTimer(500*time.Millisecond + time.Duration(rand.Int63n(int64(time.Second)))) //#nosec G404 -- non-crypto jitter
	defer pause.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-c.heartbeatStop:
		return false
	case <-pause.C:
		return true
	}
}

// renewDataPlane re-dials the data connection unless session is no longer the
// current one: then a later re-admission renewed it already.
func (c *TransportClient) renewDataPlane(ctx context.Context, session dataplaneInterfaces.DataPlaneSession) error {
	c.dataPlaneDialMu.Lock()
	defer c.dataPlaneDialMu.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if c.currentDataPlaneSession() != session {
		return nil
	}
	return c.redialDataPlaneLocked(ctx)
}

// waitControlStream blocks until the control connection is up and reports true,
// or false when ctx ends, the client disconnects or it enters report-only first.
// It must see the connection up twice in a row: a refusal arrives only on the first
// receive, so a stream that just opened can still be refused.
func (c *TransportClient) waitControlStream(ctx context.Context) bool {
	ticker := time.NewTicker(controlStreamPoll)
	defer ticker.Stop()
	seenUp := false
	for ctx.Err() == nil && c.dataPlaneRefusal() == nil {
		up := c.ControlStreamConnected()
		if up && seenUp {
			return true
		}
		seenUp = up
		select {
		case <-ctx.Done():
			return false
		case <-c.heartbeatStop:
			return false
		case <-ticker.C:
		}
	}
	return false
}

// errClientDisconnected refuses a new data connection after Disconnect.
var errClientDisconnected = errors.New("client is disconnected")

// dataPlaneRefusal says why this client must not hold a data connection:
// ErrReportOnly, errClientDisconnected, or nil when it may.
func (c *TransportClient) dataPlaneRefusal() error {
	if c.reportOnly.Load() {
		return ErrReportOnly
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.disconnected {
		return errClientDisconnected
	}
	return nil
}

// redialDataPlane replaces the data connection with a new one to the same
// address. The new handshake loads the newest client certificate from the
// certificate manager. A report-only or disconnected client is refused, also
// when it becomes one during the re-dial.
func (c *TransportClient) redialDataPlane(ctx context.Context) error {
	c.dataPlaneDialMu.Lock()
	defer c.dataPlaneDialMu.Unlock()
	return c.redialDataPlaneLocked(ctx)
}

// redialDataPlaneLocked is redialDataPlane for a caller that holds dataPlaneDialMu.
func (c *TransportClient) redialDataPlaneLocked(ctx context.Context) error {
	if err := c.dataPlaneRefusal(); err != nil {
		return err
	}
	tlsConfig, err := c.createTLSConfig()
	if err != nil {
		return fmt.Errorf("create TLS config: %w", err)
	}
	c.mu.RLock()
	transportAddress, stewardID := c.transportAddress, c.stewardID
	c.mu.RUnlock()
	if err := c.dataPlane.Stop(ctx); err != nil {
		return fmt.Errorf("stop data plane provider: %w", err)
	}
	if err := c.connectDataPlane(ctx, transportAddress, stewardID, tlsConfig); err != nil {
		return err
	}
	if err := c.dataPlaneRefusal(); err != nil {
		c.dropDataPlaneSession()
		return errors.Join(err, c.dataPlane.Stop(ctx))
	}
	return nil
}

// currentDataPlaneSession returns the data plane session, nil when there is none.
func (c *TransportClient) currentDataPlaneSession() dataplaneInterfaces.DataPlaneSession {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.dataPlaneSession
}

// dropDataPlaneSession forgets the data plane session.
func (c *TransportClient) dropDataPlaneSession() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dataPlaneSession = nil
}

// SetIdentityRejectedHandler registers fn to be told, once per rejection episode,
// that the controller refused this steward's identity mid-session (revoked,
// tenant policy, admission refusal). The control connection keeps retrying
// regardless; the handler is how the process learns of the refusal. If a refusal
// is already outstanding when the handler is registered, it is told at once so a
// refusal that landed before registration is not lost. A nil fn unregisters.
func (c *TransportClient) SetIdentityRejectedHandler(fn func(cause error)) {
	c.mu.Lock()
	c.onIdentityRejected = fn
	cp := c.controlPlane
	c.mu.Unlock()
	if fn == nil {
		return
	}
	if a, ok := cp.(interface{ IdentityRejectionActive() bool }); ok && a.IdentityRejectionActive() {
		go fn(controlplaneInterfaces.ErrIdentityRejected)
	}
}

// fireIdentityRejected forwards a provider rejection to the registered handler.
func (c *TransportClient) fireIdentityRejected(cause error) {
	c.mu.RLock()
	fn := c.onIdentityRejected
	c.mu.RUnlock()
	if fn != nil {
		fn(cause)
	}
}

// GetStewardID returns the steward ID.
func (c *TransportClient) GetStewardID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.stewardID
}

// GetTenantID returns the tenant ID.
func (c *TransportClient) GetTenantID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tenantID
}

// SetStewardID sets the steward ID (used after HTTP registration).
func (c *TransportClient) SetStewardID(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stewardID = id
}

// GetConfigExecutor returns the configuration executor. Returns nil when not yet
// initialized (before InitializeConfigExecutor is called). The executor implements
// moduleDNASource after StartMonitors is called — wire it into the DNA collector
// adapter immediately after InitializeConfigExecutor succeeds (Issue #2435).
func (c *TransportClient) GetConfigExecutor() *execution.Executor {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.configExecutor
}

// CollectModuleDNAAttributes delegates to the CURRENT config executor's module DNA
// snapshot. Wiring the DNA collector adapter to the client (not a captured executor
// instance) is deliberate: InitializeConfigExecutor replaces c.configExecutor on
// every connect/reconnect, so a captured *Executor reference goes stale and module
// DNA silently stops flowing (#2520). Delegating through the stable client always
// reads the live executor. Returns nil before the executor exists.
func (c *TransportClient) CollectModuleDNAAttributes(ctx context.Context) map[string]string {
	c.mu.RLock()
	executor := c.configExecutor
	c.mu.RUnlock()
	if executor == nil {
		return nil
	}
	return executor.CollectModuleDNAAttributes(ctx)
}

// CollectModuleFragments delegates to the CURRENT config executor's ADR-017
// fragment collector (cluster:* resources, #2908). It delegates through the
// stable client for the same reason CollectModuleDNAAttributes does:
// InitializeConfigExecutor replaces c.configExecutor on every connect/reconnect,
// so a captured *Executor reference would go stale. Returns nil before the
// executor exists.
func (c *TransportClient) CollectModuleFragments(ctx context.Context) []*commonpb.Fragment {
	c.mu.RLock()
	executor := c.configExecutor
	c.mu.RUnlock()
	if executor == nil {
		return nil
	}
	return executor.CollectModuleFragments(ctx)
}

// SetTenantID sets the tenant ID (used after HTTP registration).
func (c *TransportClient) SetTenantID(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tenantID = id
}

// SetStatusFunc wires a health-status provider into the periodic heartbeat so the
// controller receives the real subsystem state instead of a hardcoded "healthy".
// Called from cmd/steward/main.go after connection to pass subsystemState.status.
// Thread-safe. (Issue #2034)
func (c *TransportClient) SetStatusFunc(f func() string) {
	c.mu.Lock()
	c.statusFunc = f
	c.mu.Unlock()
}

// heartbeatStatus returns the current health status string for the heartbeat.
// Returns the value from statusFunc if set, otherwise "healthy". (Issue #2034)
func (c *TransportClient) heartbeatStatus() string {
	c.mu.RLock()
	fn := c.statusFunc
	c.mu.RUnlock()
	if c.reportOnly.Load() {
		// A report-only link exists because something refused or failed; it
		// never claims to be healthy, whatever the status function says.
		return string(cpTypes.StatusError)
	}
	status := "healthy"
	if fn != nil {
		status = fn()
	}
	// A set reason means the steward is not healthy; an error-class (or any
	// other non-healthy) status from the function is kept as is.
	if status == string(cpTypes.StatusHealthy) && len(c.HealthReasons()) > 0 {
		return string(cpTypes.StatusDegraded)
	}
	return status
}

// SetRevokedVersions updates the cached list of revoked steward versions received
// from the controller. The upgrade handler checks this list before invoking the
// launcher swap. (Issue #1943)
func (c *TransportClient) SetRevokedVersions(versions []string) {
	c.revokedVersionsMu.Lock()
	defer c.revokedVersionsMu.Unlock()
	c.revokedVersions = make([]string, len(versions))
	copy(c.revokedVersions, versions)
}

// PublishUpgradeLifecycleEvent emits a single upgrade lifecycle event (committed
// or rolled-back) detected from launcher-written flag files on startup. Called by
// cmd/steward/main.go's checkUpgradeFlagFiles. (Issue #1943)
func (c *TransportClient) PublishUpgradeLifecycleEvent(ctx context.Context, eventType, version string) error {
	c.mu.RLock()
	sid := c.stewardID
	tid := c.tenantID
	c.mu.RUnlock()

	var et cpTypes.EventType
	switch eventType {
	case string(cpTypes.EventStewardUpgradeCommitted):
		et = cpTypes.EventStewardUpgradeCommitted
	case string(cpTypes.EventStewardUpgradeRolledBack):
		et = cpTypes.EventStewardUpgradeRolledBack
	default:
		return fmt.Errorf("unknown upgrade lifecycle event type %q", eventType)
	}

	return c.publishEventWithQueue(ctx, &cpTypes.Event{
		ID:        newEventID("upg_lc", time.Now()),
		Type:      et,
		StewardID: sid,
		TenantID:  tid,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"version": version,
		},
	})
}

// createTLSConfig creates a TLS configuration for gRPC-over-QUIC with mTLS.
// Sets ALPN to "cfgms-grpc" required by the QUIC transport layer.
//
// Source priority (Issue #920):
//  1. certManager path: GetClientCertificate callback (on-demand per handshake)
//  2. Disk path (TLSCertPath): static cert loaded from files
//  3. Environment variables: CFGMS_TLS_CERT_PATH / KEY / CA
func (c *TransportClient) createTLSConfig() (*tls.Config, error) {
	c.mu.RLock()
	caCertPEMStr := c.caCertPEM
	certPath := c.certPath
	certMgr := c.certManager
	c.mu.RUnlock()

	var tlsConfig *tls.Config
	var caCertPEM []byte // used for CA pool and verifier fallback
	var err error

	if certMgr != nil {
		// Primary path (Issue #920): on-demand client cert per TLS handshake.
		c.logger.Info("Using on-demand TLS certificate loading via CertManager")
		if caCertPEMStr != "" {
			caCertPEM = []byte(caCertPEMStr)
		}
		tlsConfig, err = certMgr.CreateOnDemandClientTLSConfig(caCertPEM, tls.VersionTLS13)
		if err != nil {
			return nil, fmt.Errorf("failed to create on-demand TLS config: %w", err)
		}
		tlsConfig.NextProtos = []string{quictransport.ALPNProtocol}
		return tlsConfig, nil
	}

	// Fallback paths: build TLS config from static cert files.
	var clientCertPEM, clientKeyPEM []byte

	if certPath != "" {
		// Secondary path: certificates on disk.
		caCertPath := filepath.Join(certPath, "ca.crt")
		// #nosec G304 - Certificate paths are controlled via configuration
		caCertPEM, err = os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate from %s: %w", caCertPath, err)
		}

		clientCertPath := filepath.Join(certPath, "client.crt")
		clientKeyPath := filepath.Join(certPath, "client.key")
		// #nosec G304 - Certificate paths are controlled via configuration
		clientCertPEM, err = os.ReadFile(clientCertPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read client certificate from %s: %w", clientCertPath, err)
		}
		// #nosec G304 - Certificate paths are controlled via configuration
		clientKeyPEM, err = os.ReadFile(clientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read client key from %s: %w", clientKeyPath, err)
		}

		c.logger.Info("Loaded TLS configuration from disk", "cert_path", certPath)
	} else {
		// Tertiary path: environment variables.
		certFile := os.Getenv("CFGMS_TLS_CERT_PATH")
		keyFile := os.Getenv("CFGMS_TLS_KEY_PATH")
		caFile := os.Getenv("CFGMS_TLS_CA_PATH")

		var missing []string
		if certFile == "" {
			missing = append(missing, "CFGMS_TLS_CERT_PATH")
		}
		if keyFile == "" {
			missing = append(missing, "CFGMS_TLS_KEY_PATH")
		}
		if caFile == "" {
			missing = append(missing, "CFGMS_TLS_CA_PATH")
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf(
				"no TLS certificate material configured: no certificate manager, no on-disk "+
					"certificate path, and environment variable(s) %s are unset; mutual TLS is "+
					"mandatory for all internal communication",
				strings.Join(missing, ", "))
		}

		// #nosec G304 G703 -- certificate paths come only from the steward's
		// administrator-controlled process environment, never protocol input.
		clientCertPEM, err = os.ReadFile(certFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read client certificate: %w", err)
		}
		// #nosec G304 G703 -- the private-key path is administrator-controlled
		// startup configuration and is not influenced by a controller request.
		clientKeyPEM, err = os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read client key: %w", err)
		}
		// #nosec G304 G703 -- the CA path is administrator-controlled startup
		// configuration and is not influenced by a controller request.
		caCertPEM, err = os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA certificate: %w", err)
		}

		c.logger.Info("Loaded TLS configuration from environment variables")
	}

	tlsConfig, err = cert.CreateClientTLSConfig(clientCertPEM, clientKeyPEM, caCertPEM, "", tls.VersionTLS13)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}

	// gRPC-over-QUIC requires the cfgms-grpc ALPN protocol.
	tlsConfig.NextProtos = []string{quictransport.ALPNProtocol}

	return tlsConfig, nil
}

// certFingerprint returns the hex SHA-256 of a certificate's DER bytes.
func certFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// dedupeSigningCertPEMs drops entries whose certificate DER fingerprint was
// already seen, preserving order. Entries that do not parse are kept verbatim
// (de-duplicated by exact text) so a malformed persisted entry is not silently
// discarded here.
func dedupeSigningCertPEMs(pems []string) []string {
	if len(pems) == 0 {
		return pems
	}
	seen := make(map[string]struct{}, len(pems))
	out := make([]string, 0, len(pems))
	for _, p := range pems {
		key := "raw:" + p
		if parsed, err := cert.ParseCertificateFromPEM([]byte(p)); err == nil {
			key = certFingerprint(parsed.Raw)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

// verifyPushedSigningCertChain verifies leaf against the pinned CA roots with
// the CodeSigning usage, using any further certificates in bundlePEM as
// intermediates. Errors never include certificate bytes.
func verifyPushedSigningCertChain(bundlePEM []byte, leaf *x509.Certificate, caPEM string, now time.Time) error {
	roots, err := validControllerCARoots(caPEM, now)
	if err != nil {
		return fmt.Errorf("no usable pinned controller CA to verify signing certificate")
	}
	// Every CERTIFICATE block after the leaf is a candidate intermediate. The
	// pool is built through pkg/cert; unparseable blocks are skipped, and a
	// bundle carrying no usable intermediate leaves the pool nil so the leaf
	// must chain directly to a pinned root.
	var intermediatePEM []byte
	rest := bundlePEM
	first := true
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if first {
			first = false
			continue
		}
		intermediatePEM = append(intermediatePEM, pem.EncodeToMemory(block)...)
	}
	var intermediates *x509.CertPool
	if len(intermediatePEM) > 0 {
		if pool, perr := cert.NewCertPoolFromPEM(intermediatePEM); perr == nil {
			intermediates = pool
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}); err != nil {
		return fmt.Errorf("signing certificate does not chain to the pinned controller CA")
	}
	return nil
}

// parseRetireSerials decodes the optional retire_serials param (JSON array of
// strings; params cross the wire as strings and are JSON-decoded back).
func parseRetireSerials(v interface{}) (map[string]bool, error) {
	if v == nil {
		return nil, nil
	}
	var items []string
	switch t := v.(type) {
	case []string:
		items = t
	case []interface{}:
		for _, e := range t {
			str, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("retire_serials must be an array of strings")
			}
			items = append(items, str)
		}
	case string:
		if t == "" {
			return nil, nil
		}
		if err := json.Unmarshal([]byte(t), &items); err != nil {
			return nil, fmt.Errorf("retire_serials must be a JSON array of strings")
		}
	default:
		return nil, fmt.Errorf("retire_serials must be an array of strings")
	}
	out := make(map[string]bool, len(items))
	for _, it := range items {
		out[it] = true
	}
	return out, nil
}

// nextSigningCertPEMs computes the trust set that results from pushing leafPEM
// onto existing. retireOld replaces the set with the pushed leaf; otherwise the
// leaf is appended and any certs whose serial is in retireSerials are dropped
// (never the pushed cert itself). It refuses a result that would be empty.
func nextSigningCertPEMs(existing []string, leafPEM string, pushed *x509.Certificate, retireOld bool, retireSerials map[string]bool) ([]string, error) {
	if retireOld {
		return []string{leafPEM}, nil
	}
	newPEMs := dedupeSigningCertPEMs(append(existing, leafPEM))
	if len(retireSerials) == 0 {
		return newPEMs, nil
	}
	pushedFP := certFingerprint(pushed.Raw)
	kept := make([]string, 0, len(newPEMs))
	for _, p := range newPEMs {
		parsed, perr := cert.ParseCertificateFromPEM([]byte(p))
		if perr == nil && certFingerprint(parsed.Raw) != pushedFP &&
			retireSerials[parsed.SerialNumber.String()] {
			continue
		}
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		return nil, fmt.Errorf("push_signing_cert: retire_serials would leave the trust set empty")
	}
	return kept, nil
}

// isForbiddenAddressRune reports whether r may not appear in an advertised transport
// address: a slash, whitespace or a control character.
func isForbiddenAddressRune(r rune) bool {
	return r == '/' || unicode.IsSpace(r) || unicode.IsControl(r)
}

// ValidateTransportAddress checks that addr is a syntactically valid host:port:
// non-empty host, numeric port in 1-65535, and no whitespace, control characters
// or slash (so a URL such as https://host:4433 is refused). It does not resolve
// or dial the address.
func ValidateTransportAddress(addr string) error {
	if addr == "" {
		return fmt.Errorf("empty address")
	}
	if strings.IndexFunc(addr, isForbiddenAddressRune) >= 0 {
		return fmt.Errorf("address contains a forbidden character")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("not a host:port address: %w", err)
	}
	if host == "" {
		return fmt.Errorf("empty host")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n < 1 {
		return fmt.Errorf("port must be a number between 1 and 65535")
	}
	return nil
}

// handleAdvertiseTransportAddress processes a COMMAND_TYPE_ADVERTISE_TRANSPORT_ADDRESS
// command: it validates the advertised host:port and, when it differs from the address
// this client was built with, persists it for the next stored-identity reconnect. The
// running client keeps its current address (Issue #6255).
func (c *TransportClient) handleAdvertiseTransportAddress(_ context.Context, cmd *cpTypes.Command) error {
	addr, ok := cmd.Params[cpTypes.ParamTransportAddress].(string)
	if !ok {
		return fmt.Errorf("advertise_transport_address: missing or non-string %s param", cpTypes.ParamTransportAddress)
	}
	if err := ValidateTransportAddress(addr); err != nil {
		return fmt.Errorf("advertise_transport_address: invalid %s: %w", cpTypes.ParamTransportAddress, err)
	}

	c.advertiseAddressMu.Lock()
	defer c.advertiseAddressMu.Unlock()

	if c.transportAddressPersistFunc == nil {
		return nil
	}
	c.mu.RLock()
	current := c.transportAddress
	c.mu.RUnlock()
	if addr == current {
		return nil
	}
	if err := c.transportAddressPersistFunc(addr); err != nil {
		return fmt.Errorf("advertise_transport_address: persist transport address: %w", err)
	}
	c.logger.Info("Learned advertised transport address",
		"command_id", cmd.ID,
		"transport_address", logging.SanitizeLogValue(addr))
	return nil
}

// handlePushSigningCert processes a COMMAND_TYPE_PUSH_SIGNING_CERT command from the
// controller. It validates the pushed cert, persists it atomically (persist-before-ack),
// then updates the in-memory signing cert set and rebuilds the MultiVerifier (Issue #1816).
func (c *TransportClient) handlePushSigningCert(_ context.Context, cmd *cpTypes.Command) error {
	c.logger.Info("Received push_signing_cert command", "command_id", cmd.ID)

	// Extract cert_pem (base64-encoded PEM) from params.
	certPEMB64, ok := cmd.Params["cert_pem"].(string)
	if !ok || certPEMB64 == "" {
		return fmt.Errorf("push_signing_cert: missing or empty cert_pem param")
	}

	// Decode base64 → PEM bytes.
	pemBytes, err := decodeBase64(certPEMB64)
	if err != nil {
		return fmt.Errorf("push_signing_cert: decode cert_pem: %w", err)
	}

	// The pushed certificate must chain to the CA roots this steward pins, in
	// addition to arriving in a command signed by a trusted key. Applies even
	// when no trust set exists yet (no command-signature check in that case).
	x509Cert, err := checkSigningCert(pemBytes, c.pinnedCAPEM(), time.Now())
	if err != nil {
		return fmt.Errorf("push_signing_cert: %w", err)
	}

	retireSerials, err := parseRetireSerials(cmd.Params["retire_serials"])
	if err != nil {
		return fmt.Errorf("push_signing_cert: %w", err)
	}

	// Parse optional overlap_expires_at (RFC3339).
	var overlapExpiresAt *time.Time
	if raw, ok := cmd.Params["overlap_expires_at"].(string); ok && raw != "" {
		t, parseErr := time.Parse(time.RFC3339, raw)
		if parseErr != nil {
			return fmt.Errorf("push_signing_cert: parse overlap_expires_at %q: %w", raw, parseErr)
		}
		overlapExpiresAt = &t
	}

	// Build updated cert PEMs slice: retire_old=true replaces; otherwise append.
	retireOld, _ := cmd.Params["retire_old"].(bool)

	c.signingTrustMu.Lock()
	defer c.signingTrustMu.Unlock()

	c.mu.RLock()
	existing := make([]string, len(c.signingCertPEMs))
	copy(existing, c.signingCertPEMs)
	c.mu.RUnlock()

	newPEMs, err := nextSigningCertPEMs(existing, signingLeafPEM(x509Cert), x509Cert, retireOld, retireSerials)
	if err != nil {
		return err
	}

	// If persist fails, return error — controller will retry.
	refetchConfig, err := c.applySigningTrustLocked(newPEMs, overlapExpiresAt)
	if err != nil {
		return fmt.Errorf("push_signing_cert: %w", err)
	}

	// Resolve the applied cert's serial for the log. Prefer the controller-supplied
	// "serial" param (exact controller-side string form); fall back to the parsed
	// cert's serial so the serial is always recorded even for older controllers or
	// pushes that omit the param.
	appliedSerial, _ := cmd.Params["serial"].(string)
	if appliedSerial == "" {
		appliedSerial = x509Cert.SerialNumber.String()
	}

	c.logger.Info("Signing cert push applied",
		"command_id", cmd.ID,
		"serial", appliedSerial,
		"cert_count", len(newPEMs),
		"trust_serials", strings.Join(signingCertSerials(newPEMs), ","),
		"retire_old", retireOld)

	if refetchConfig {
		c.startConfigRefetch()
	}
	return nil
}

// checkSigningCert parses the leaf of bundlePEM and accepts it as a signing
// certificate only when it is unexpired, carries the CodeSigning usage and
// chains to a root in caPEM, the controller CA this steward pins. Further
// certificates in the bundle are candidate intermediates. Errors never include
// certificate bytes.
func checkSigningCert(bundlePEM []byte, caPEM string, now time.Time) (*x509.Certificate, error) {
	leaf, err := cert.ParseCertificateFromPEM(bundlePEM)
	if err != nil {
		return nil, fmt.Errorf("parse cert: %w", err)
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("pushed cert is expired (NotAfter=%s)", leaf.NotAfter.Format(time.RFC3339))
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) {
		return nil, fmt.Errorf("cert missing ExtKeyUsageCodeSigning")
	}
	if err := verifyPushedSigningCertChain(bundlePEM, leaf, caPEM, now); err != nil {
		return nil, err
	}
	return leaf, nil
}

// CheckedSigningCertificate applies the check of ReplaceSigningCertificates to
// bundlePEM and returns its leaf in stored form. It is for a steward that is
// re-admitted at process start, before it has a client.
func CheckedSigningCertificate(bundlePEM, caPEM string) (string, error) {
	leaf, err := checkSigningCert([]byte(bundlePEM), caPEM, time.Now())
	if err != nil {
		return "", err
	}
	return signingLeafPEM(leaf), nil
}

// pinnedCAPEM returns the controller CA this steward pins.
func (c *TransportClient) pinnedCAPEM() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.caCertPEM
}

// signingLeafPEM is the form a signing certificate is stored in: the leaf alone,
// because a chain carried beside it is verification input only.
func signingLeafPEM(leaf *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
}

// signingCertSerials lists the serials of the certificates in pems that parse.
func signingCertSerials(pems []string) []string {
	serials := make([]string, 0, len(pems))
	for _, p := range pems {
		if parsed, err := cert.ParseCertificateFromPEM([]byte(p)); err == nil {
			serials = append(serials, parsed.SerialNumber.String())
		}
	}
	return serials
}

// applySigningTrustLocked makes pems the signing trust set with the given overlap
// deadline (nil clears it). It persists the set first, so a failed save changes
// nothing, then puts it in force in memory and in the command handler, which
// otherwise keeps the verifier it was built with at connect (Issue #1844). It
// reports whether an earlier configuration transfer was refused under the old
// set and is due to be fetched again. The caller holds signingTrustMu.
func (c *TransportClient) applySigningTrustLocked(pems []string, overlapExpiresAt *time.Time) (refetchConfig bool, err error) {
	if c.identityPersistFunc != nil {
		if err := c.identityPersistFunc(pems, overlapExpiresAt); err != nil {
			return false, fmt.Errorf("persist identity: %w", err)
		}
	}

	c.mu.Lock()
	c.signingCertPEMs = pems
	c.overlapExpiresAt = overlapExpiresAt
	c.signingTrustGen++
	refetchConfig = c.refetchConfigOnTrustChange
	c.refetchConfigOnTrustChange = false
	handler := c.commandHandler
	c.mu.Unlock()

	if handler != nil {
		handler.UpdateVerifier(c.buildVerifierOnDemand())
	}
	return refetchConfig, nil
}

// ReplaceSigningCertificates makes the leaf of bundlePEM the only signing
// certificate this steward trusts, in the stored identity and in memory, and
// clears an overlap deadline. It is for the response of an approved re-admission,
// which reaches the steward over its authenticated HTTPS connection to the
// controller. Unlike a push, that response is not signed by a certificate the
// steward already trusts: a steward that holds only old ones could never accept
// it. The certificate itself passes the same check as a pushed one. On an error
// the previous set is unchanged. A report-only steward refuses it, as it refuses
// a push.
//
// It starts no configuration fetch: at this point the controller still refuses
// the old client certificate. ReconnectReadmitted starts it.
func (c *TransportClient) ReplaceSigningCertificates(bundlePEM string) error {
	leaf, err := checkSigningCert([]byte(bundlePEM), c.pinnedCAPEM(), time.Now())
	if err != nil {
		return fmt.Errorf("replace signing certificates: %w", err)
	}

	c.signingTrustMu.Lock()
	defer c.signingTrustMu.Unlock()
	if c.reportOnly.Load() {
		return fmt.Errorf("replace signing certificates: %w", ErrReportOnly)
	}
	if _, err := c.applySigningTrustLocked([]string{signingLeafPEM(leaf)}, nil); err != nil {
		return fmt.Errorf("replace signing certificates: %w", err)
	}
	c.logger.Info("Signing certificates replaced after re-admission", "serial", leaf.SerialNumber.String())
	return nil
}

// refetchConfigWhenTrusted is called when a config transfer failed signature
// verification against the trust set at generation gen. A steward reconnecting
// after a missed rotation pulls config signed with the new cert while the
// on-connect push_signing_cert that carries it is still being applied; rather
// than leave that config unapplied until the next convergence tick, the steward
// fetches it again once a push changes its trust set (Issue #4678). If the trust
// set already changed since gen, that push has run, so the fetch starts now.
func (c *TransportClient) refetchConfigWhenTrusted(gen uint64) {
	c.mu.Lock()
	if c.signingTrustGen == gen {
		c.refetchConfigOnTrustChange = true
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	c.startConfigRefetch()
}

// startOnConnectSync pulls and applies the stored config in a background
// goroutine, recovering a panic as an "on_connect_sync" health reason.
func (c *TransportClient) startOnConnectSync() {
	// #nosec G118 -- on-connect sync intentionally survives Connect's caller; a
	// disconnect ends its repeats, and every module operation is bounded by its
	// declared ModuleCallTimeoutSec.
	go c.guard(componentOnConnectSync, func() {
		if err := c.syncConfigInBackground(context.Background(), "on-connect"); err != nil {
			c.logConfigSyncFailure(c.logger.Info, "On-connect config sync skipped", err)
		}
	})
}

// startConfigRefetch pulls and applies config in the background after the
// signing trust set changed.
func (c *TransportClient) startConfigRefetch() {
	c.logger.Info("Re-fetching configuration after a signing-cert trust change")
	// #nosec G118 -- like the on-connect sync, the re-fetch outlives the push
	// command that triggered it; each module operation is bounded by its declared
	// ModuleCallTimeoutSec.
	go c.guard(componentConfigRefetch, func() {
		if err := c.syncConfigInBackground(context.Background(), "signing-trust-change"); err != nil {
			c.logConfigSyncFailure(c.logger.Info, "Configuration re-fetch after signing-cert trust change failed", err)
		}
	})
}

// decodeBase64 decodes a standard base64-encoded string, accepting both padded
// and unpadded variants.
func decodeBase64(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
	}
	return b, err
}

// buildVerifierOnDemand constructs a config/command signature verifier from the
// controller's certificate PEMs stored in the client. Returns nil only when no
// certificate material exists at all. When material exists but cannot become a
// verifier, it returns a verifier that rejects every signature (fail closed), so
// commands are refused rather than dispatched unauthenticated.
//
// When signingCertPEMs contains multiple entries (rotation overlap window), a
// MultiVerifier is returned so either cert can verify a signature. When
// overlapExpiresAt is set and in the past, only the newest cert is included.
//
// The verifier is NOT cached (Issue #920 removes the configVerifier field).
// The cost is trivial — each call parses a PEM block and builds a verifier struct.
func (c *TransportClient) buildVerifierOnDemand() signature.Verifier {
	c.mu.RLock()
	signingCertPEMs := make([]string, len(c.signingCertPEMs))
	copy(signingCertPEMs, c.signingCertPEMs)
	overlapAt := c.overlapExpiresAt
	serverCertPEM := c.serverCertPEM
	caCertPEM := c.caCertPEM
	certPath := c.certPath
	c.mu.RUnlock()

	// Build verifier from the signing cert set when available.
	if len(signingCertPEMs) > 0 {
		// Client-side overlap expiry: when the overlap window has passed, drop all
		// but the most recently pushed cert to close the replay-attack window.
		activePEMs := signingCertPEMs
		if overlapAt != nil && time.Now().After(*overlapAt) && len(signingCertPEMs) > 1 {
			activePEMs = signingCertPEMs[len(signingCertPEMs)-1:]
		}

		if len(activePEMs) == 1 {
			verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: []byte(activePEMs[0])})
			if err != nil {
				c.logger.Warn("Failed to create signing cert verifier", "error", err)
				return rejectAllVerifier{}
			}
			c.logger.Debug("Signing cert verifier built", "key_fingerprint", verifier.KeyFingerprint())
			return verifier
		}

		// Multiple active certs — build MultiVerifier for OR-semantics during overlap window.
		var certs []*x509.Certificate
		for _, pem := range activePEMs {
			x509Cert, parseErr := cert.ParseCertificateFromPEM([]byte(pem))
			if parseErr != nil {
				c.logger.Warn("Failed to parse signing cert PEM for verifier", "error", parseErr)
				continue
			}
			certs = append(certs, x509Cert)
		}
		if len(certs) == 0 {
			return rejectAllVerifier{}
		}
		mv, err := signature.NewMultiVerifier(certs)
		if err != nil {
			c.logger.Warn("Failed to create multi-signing-cert verifier", "error", err)
			return rejectAllVerifier{}
		}
		c.logger.Debug("Multi-signing-cert verifier built", "cert_count", len(certs), "key_fingerprint", mv.KeyFingerprint())
		return mv
	}

	// Legacy fallback paths (serverCertPEM, disk signing.crt, caCertPEM).
	var certPEM []byte

	switch {
	case serverCertPEM != "":
		certPEM = []byte(serverCertPEM)
		c.logger.Debug("Using server certificate for signature verification")
	case certPath != "":
		// Story #377: prefer signing.crt, fall back to server.crt.
		signingPath := filepath.Join(certPath, "signing.crt")
		serverPath := filepath.Join(certPath, "server.crt")
		// #nosec G304 - Certificate paths are controlled via configuration
		if raw, err := os.ReadFile(signingPath); err == nil {
			certPEM = raw
			c.logger.Debug("Using signing.crt from disk for signature verification")
		} else if raw, err := os.ReadFile(serverPath); err == nil {
			certPEM = raw
		} else if caCertPEM != "" {
			certPEM = []byte(caCertPEM)
			c.logger.Warn("Signing/server certificate not found; falling back to CA for signature verification")
		}
	case caCertPEM != "":
		certPEM = []byte(caCertPEM)
		c.logger.Warn("No server certificate available; using CA for signature verification")
	}

	if len(certPEM) == 0 {
		return nil
	}

	verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: certPEM})
	if err != nil {
		c.logger.Warn("Failed to create configuration verifier", "error", err)
		return rejectAllVerifier{}
	}
	c.logger.Debug("Configuration signature verifier built", "key_fingerprint", verifier.KeyFingerprint())
	return verifier
}

// rejectAllVerifier stands in for a verifier that could not be built from
// signing material that is present. It rejects every signature.
type rejectAllVerifier struct{}

func (rejectAllVerifier) Verify([]byte, *signature.ConfigSignature) error {
	return errors.New("signing certificate unusable; command signatures cannot be verified")
}

func (rejectAllVerifier) SupportsAlgorithm(signature.Algorithm) bool { return false }

// publishEventWithQueue attempts to publish an event via the control plane.
// If the control plane is unavailable or the publish fails, the event is
// queued locally for delivery when the connection is restored (Issue #419).
//
// Returns nil when the event was either published or queued successfully.
// Returns an error when the control plane is unavailable AND no offline queue is
// configured, or when the connected control plane finds the event larger than the
// controller takes: such an event is not queued.
func (c *TransportClient) publishEventWithQueue(ctx context.Context, event *cpTypes.Event) error {
	c.mu.RLock()
	cp := c.controlPlane
	q := c.offlineQueue
	c.mu.RUnlock()

	if cp != nil {
		err := cp.PublishEvent(ctx, event)
		if err == nil {
			return nil
		}
		if errors.Is(err, controlplaneInterfaces.ErrMessageTooLarge) {
			return err // no later delivery can succeed
		}
		// Fall through to queue the event.
		c.logger.Warn("Failed to publish event to controller, queuing for later delivery",
			"event_id", event.ID, "event_type", event.Type)
	}

	if q != nil {
		if q.Enqueue(event) {
			c.logger.Info("Event queued for offline delivery",
				"event_id", event.ID, "event_type", event.Type, "queue_depth", q.Len())
		}
		return nil
	}

	return fmt.Errorf("control plane unavailable and no offline queue configured")
}

// hasQueuedEvents reports whether the offline queue holds events.
func (c *TransportClient) hasQueuedEvents() bool {
	c.mu.RLock()
	q := c.offlineQueue
	c.mu.RUnlock()
	return q != nil && q.Len() > 0
}

// drainOfflineQueue delivers all queued events to the controller in order.
// Called immediately after a successful Connect() to resync reports that
// accumulated during any offline period (Issue #419).
//
// It stops when the client becomes report-only: the queue can hold module state.
func (c *TransportClient) drainOfflineQueue(ctx context.Context) {
	c.mu.RLock()
	q := c.offlineQueue
	cp := c.controlPlane
	reportOnly := c.reportOnly.Load()
	c.mu.RUnlock()

	if q == nil || q.Len() == 0 {
		return
	}

	depth := q.Len()
	c.logger.Info("Draining offline event queue after reconnect", "depth", depth)

	dropped := 0
	delivered := q.Drain(func(event *cpTypes.Event) error {
		if c.reportOnly.Load() != reportOnly {
			return errBecameReportOnly
		}
		err := cp.PublishEvent(ctx, event)
		if errors.Is(err, controlplaneInterfaces.ErrMessageTooLarge) {
			// It would hold back every event behind it until it expires.
			c.logger.Warn("Queued event dropped: the controller does not take a message of this size",
				"event_id", logging.SanitizeLogValue(event.ID), "event_type", event.Type,
				"error", logging.SanitizeLogValue(err.Error()))
			dropped++
			return nil
		}
		return err
	})

	c.logger.Info("Offline queue drain complete",
		"delivered", delivered-dropped, "dropped", dropped, "remaining", q.Len())
}

// heartbeatJitterMax bounds the uniform per-tick heartbeat jitter.
const heartbeatJitterMax = 10 * time.Second

// startHeartbeat starts the periodic heartbeat goroutine.
// Each tick fires after base + uniform jitter in [0, 10 s) so the effective
// interval is always in [20 s, 30 s). Jitter keeps 50k stewards from
// synchronising their heartbeats and spiking controller CPU (epic #1664).
// After each successful heartbeat, queued offline events are drained so the
// controller receives them promptly (Issue #419).
func (c *TransportClient) startHeartbeat() {
	jitterMax := heartbeatJitterMax
	if c.heartbeatJitter > 0 {
		jitterMax = c.heartbeatJitter
	}

	rng := c.rng
	if rng == nil {
		rng = rand.New(rand.NewSource(time.Now().UnixNano())) //#nosec G404 -- non-crypto jitter
	}

	nextInterval := func() time.Duration {
		return c.heartbeatInterval + time.Duration(rng.Int63n(int64(jitterMax)))
	}

	timer := time.NewTimer(nextInterval())
	defer timer.Stop()

	for {
		select {
		case <-c.heartbeatStop:
			return
		case <-timer.C:
			c.guard(componentHeartbeat, func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := c.SendHeartbeat(ctx, c.heartbeatStatus(), nil); err != nil {
					c.logger.Warn("Failed to send heartbeat", "error", err)
				} else {
					// Heartbeat succeeded — drain any events queued during a
					// transient disconnect that did not trigger a full reconnect.
					c.drainOfflineQueue(ctx)
				}
			})
			timer.Reset(nextInterval())
		}
	}
}

// ---------------------------------------------------------------------------
// DNA sync helpers (Issue #418)
// ---------------------------------------------------------------------------

// computeFragmentDelta returns fragments from current that differ from old by
// fragment_id/fragment_hash comparison. A fragment is "changed" when its
// fragment_id is absent from old, or its fragment_hash differs. Fragments
// present in old but absent from current are included as sentinel entries
// carrying only the fragment_id so the controller knows they were removed.
// Returns nil (empty) when nothing changed — callers check len(delta) > 0.
// (Issue #3330, replaces computeDelta's flat-map diff for the change-notification path)
func computeFragmentDelta(old, current []*commonpb.Fragment) []*commonpb.Fragment {
	oldByID := make(map[string]string, len(old))
	for _, f := range old {
		if f != nil {
			oldByID[f.GetFragmentId()] = f.GetFragmentHash()
		}
	}

	var delta []*commonpb.Fragment
	seen := make(map[string]bool, len(current))
	for _, f := range current {
		if f == nil {
			continue
		}
		seen[f.GetFragmentId()] = true
		oldHash, existed := oldByID[f.GetFragmentId()]
		if !existed || oldHash != f.GetFragmentHash() {
			delta = append(delta, f)
		}
	}

	// Sentinel entries for fragments removed from current.
	for _, f := range old {
		if f != nil && !seen[f.GetFragmentId()] {
			delta = append(delta, &commonpb.Fragment{FragmentId: f.GetFragmentId()})
		}
	}
	return delta
}

// marshalFragmentsToJSONString encodes each fragment with protojson and returns
// a JSON array string suitable for storage in an event Details value. protojson
// is used instead of encoding/json because commonpb.Fragment is a proto message
// and encoding/json mis-handles proto well-known types (timestamps, oneofs,
// enums-as-numbers). The plain JSON string round-trips safely through the
// control-plane envelope's encoding/json pass without requiring a byte-envelope.
// (Issue #3330)
func marshalFragmentsToJSONString(frags []*commonpb.Fragment) (string, error) {
	opts := protojson.MarshalOptions{EmitUnpopulated: false}
	var sb strings.Builder
	sb.WriteByte('[')
	for i, frag := range frags {
		if i > 0 {
			sb.WriteByte(',')
		}
		b, err := opts.Marshal(frag)
		if err != nil {
			return "", fmt.Errorf("marshal fragment %q: %w", frag.GetFragmentId(), err)
		}
		sb.Write(b)
	}
	sb.WriteByte(']')
	return sb.String(), nil
}

// paramKeys returns the sorted key names from a command params map.
// Values are not logged — they may contain secret fingerprints, tokens, or paths.
func paramKeys(params map[string]interface{}) []string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// copyStringMap returns a shallow copy of a string→string map.
// Returns nil when the input is nil.
func copyStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ---------------------------------------------------------------------------
// Tier-2 whole-domain observe sweep (Issue #3104, ADR-024 Amendment 1 §3)
// ---------------------------------------------------------------------------

// countObserveSweepTick is called by StartConvergenceLoop after each convergence
// run that did not panic. It increments the Tier-2 counter; when the counter reaches observeSweepN it
// marks a whole-domain observe sweep as due and resets the counter. N=0 disables
// the sweep. The fact sender requests a sweep that is due (factSender.afterRun).
func (c *TransportClient) countObserveSweepTick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.observeSweepN <= 0 {
		return
	}
	c.observeSweepCounter++
	if c.observeSweepCounter >= c.observeSweepN {
		c.observeSweepCounter = 0
		c.observeSweepDue.Store(true)
	}
}

// eventSeq numbers the event IDs that newEventID makes in this process.
var eventSeq atomic.Int64

// newEventID returns the ID of an event of the given kind made at the given time.
// The offline queue drops an event whose ID it already holds, and two events can
// be made within one tick of a coarse clock (seen on Windows CI runners). The
// sequence number keeps their IDs apart, so the later event is not lost.
func newEventID(kind string, at time.Time) string {
	return fmt.Sprintf("evt_%s_%d_%d", kind, at.UnixNano(), eventSeq.Add(1))
}

// triggerObserveSweep publishes an EventObserveSweepRequest carrying the current
// baseline DNA to the controller. The controller resolves the observe-module set
// and responds with CommandObserveModules. (Issue #3104, ADR-024 Amendment 1 §3)
//
// A report-only client requests none: the baseline can hold module state, and the
// command that answers is dropped.
func (c *TransportClient) triggerObserveSweep(ctx context.Context) {
	if c.reportOnly.Load() {
		return
	}
	c.mu.RLock()
	sid := c.stewardID
	tid := c.tenantID
	c.mu.RUnlock()

	if sid == "" {
		c.logger.Debug("Tier-2 observe sweep skipped: steward not yet registered")
		return
	}

	c.dnaMu.RLock()
	attrs := copyStringMap(c.currentDNAAttrs)
	c.dnaMu.RUnlock()

	dnaJSON, err := marshalBaseline(attrs)
	if err != nil {
		c.logger.Warn("Tier-2 observe sweep: failed to marshal baseline DNA", "error", logging.SanitizeLogValue(err.Error()))
		return
	}

	event := &cpTypes.Event{
		ID:        newEventID("obs", time.Now()),
		Type:      cpTypes.EventObserveSweepRequest,
		StewardID: sid,
		TenantID:  tid,
		Timestamp: time.Now(),
		Details: map[string]interface{}{
			"baseline_dna": string(dnaJSON),
		},
	}

	if err := c.publishEventWithQueue(ctx, event); err != nil {
		c.logger.Warn("Tier-2 observe sweep: failed to publish sweep request", "error", logging.SanitizeLogValue(err.Error()))
	}
}

// handleObserveModules processes a COMMAND_TYPE_OBSERVE_MODULES command from the
// controller. It loads each specified module, calls Get read-only, and merges
// the resulting fragments into currentDNAFragments through the existing
// setCurrentDNAFragments path (ADR-024 Amendment 1 §2 — no new parallel channel).
//
// Sweeps are single-flight: while one sweep is running, any further
// observe_modules command is dropped instead of running concurrently. The
// controller re-requests on the next cadence tick, so no observation is lost.
func (c *TransportClient) handleObserveModules(ctx context.Context, cmd *cpTypes.Command) error {
	if !c.observeSweepInFlight.CompareAndSwap(false, true) {
		c.logger.Warn("observe_modules: sweep already in flight; dropping overlapping command",
			"command_id", logging.SanitizeLogValue(cmd.ID))
		return nil
	}
	defer c.observeSweepInFlight.Store(false)

	c.mu.RLock()
	loader := c.observeModuleLoader
	c.mu.RUnlock()

	if loader == nil {
		c.logger.Warn("observe_modules: no module loader configured; skipping observe sweep")
		return nil
	}

	specs, err := parseObserveModuleSpecs(cmd.Params["modules"])
	if err != nil {
		return fmt.Errorf("observe_modules: %w", err)
	}

	// Per-object kinds named by this sweep. A kind held from an earlier sweep
	// that is absent here is retired: the module is no longer active on this
	// host (e.g. the PDC emulator role moved). A sweep with no specs omits every
	// held kind.
	sweepBulkKinds := make(map[string]bool)
	for _, spec := range specs {
		if spec.PerObject {
			sweepBulkKinds[spec.Kind] = true
		}
	}
	retiring := c.holdsOtherBulkKind(sweepBulkKinds)

	if len(specs) == 0 && !retiring {
		return nil
	}

	// Load each module once and build the inputs for Assembler.Assemble. A module
	// may own several kinds; every spec contributes its own ownership declaration.
	activeModules := make(map[string]modules.Module, len(specs))
	ownership := make(map[string][]modules.OwnershipDeclaration, len(specs))
	loadFailed := make(map[string]bool)
	for _, spec := range specs {
		if loadFailed[spec.Name] {
			continue
		}
		if _, loaded := activeModules[spec.Name]; !loaded {
			mod, loadErr := loader.LoadModule(spec.Name)
			if loadErr != nil {
				c.logger.Warn("observe sweep: module load failed; skipping",
					"module", logging.SanitizeLogValue(spec.Name), "error", logging.SanitizeLogValue(loadErr.Error()))
				loadFailed[spec.Name] = true
				continue
			}
			activeModules[spec.Name] = mod
		}
		ownership[spec.Name] = append(ownership[spec.Name],
			modules.OwnershipDeclaration{Kind: spec.Kind, PerObject: spec.PerObject})
	}

	if len(activeModules) == 0 && !retiring {
		return nil
	}

	// Snapshot current host-fact and previously observed bulk fragments as input
	// to the assembler so that module-owned kinds preempt the corresponding
	// host-fact fragments (ADR-016 clause 5, Assembler phase 3) and a per-object
	// kind whose Get fails keeps its previous objects. Bulk fragments of retired
	// kinds are dropped here.
	c.dnaMu.RLock()
	hostFactFragments := make([]*commonpb.Fragment, 0, len(c.currentDNAFragments)+len(c.currentBulkFragments))
	hostFactFragments = append(hostFactFragments, c.currentDNAFragments...)
	taken := c.moduleFragmentHashes()
	retiredFragments := 0
	for _, f := range c.currentBulkFragments {
		kind, _, _ := strings.Cut(f.GetFragmentId(), ":")
		if sweepBulkKinds[kind] {
			hostFactFragments = append(hostFactFragments, f)
		} else {
			retiredFragments++
		}
	}
	c.dnaMu.RUnlock()

	// Merge observe-module fragments with host-fact fragments. The Assembler
	// handles authority resolution per ADR-016 and ADR-017.
	assembler := dna.NewAssembler(c.logger)
	merged, _, assembleErr := assembler.Assemble(ctx, activeModules, ownership, hostFactFragments)
	if assembleErr != nil {
		return fmt.Errorf("observe sweep: assemble fragments: %w", assembleErr)
	}

	// Write through the existing fragment emission path (ADR-024 Amendment 1 §2).
	// setCurrentDNAFragments updates currentDNAAggregateRoot and the bulk root,
	// which the heartbeat loop carries to the controller; the controller detects
	// the change and issues CommandSyncDNA to pull the merged fragment set. The
	// bulk kinds are installed first so the split sees this sweep's kinds.
	c.storeSweptDNA(merged, taken, sweepBulkKinds)

	if retiredFragments > 0 {
		c.logger.Info("Tier-2 observe sweep retired per-object fragments",
			"retired_fragments", retiredFragments)
	}
	c.logger.Info("Tier-2 observe sweep completed",
		"observe_modules", len(activeModules),
		"total_fragments", len(merged))

	return nil
}

// holdsOtherBulkKind reports whether a per-object kind is held that kinds lacks.
func (c *TransportClient) holdsOtherBulkKind(kinds map[string]bool) bool {
	c.dnaMu.RLock()
	defer c.dnaMu.RUnlock()
	for kind := range c.bulkKinds {
		if !kinds[kind] {
			return true
		}
	}
	return false
}

// storeSweptDNA stores the fragments of an observe sweep and its bulk kinds. The
// sweep took its copy of the stored set before it called the modules. taken holds the
// executor fragments of that copy (moduleFragmentHashes): those that the sweep left as
// they were are replaced by the ones stored since, and those it left out stay out.
func (c *TransportClient) storeSweptDNA(merged []*commonpb.Fragment, taken map[string]string, bulkKinds map[string]bool) {
	c.dnaCollectMu.Lock()
	defer c.dnaCollectMu.Unlock()
	c.dnaMu.Lock()
	c.bulkKinds = bulkKinds
	settled := make(map[string]bool, len(merged)+len(taken)) // ids the sweep decided on
	for id := range taken {
		settled[id] = true
	}
	next := make([]*commonpb.Fragment, 0, len(merged))
	for _, f := range merged {
		id := f.GetFragmentId()
		if taken[id] == f.GetFragmentHash() {
			delete(settled, id)
			continue
		}
		settled[id] = true
		next = append(next, f)
	}
	for _, f := range c.currentDNAFragments {
		if id := f.GetFragmentId(); c.moduleFragmentIDs[id] && !settled[id] {
			next = append(next, f)
		}
	}
	c.dnaMu.Unlock()
	c.setCurrentDNAFragments(next)
}

// moduleFragmentHashes returns the ids and hashes of the stored executor fragments.
// Caller holds dnaMu.
func (c *TransportClient) moduleFragmentHashes() map[string]string {
	hashes := make(map[string]string, len(c.moduleFragmentIDs))
	for _, f := range c.currentDNAFragments {
		if id := f.GetFragmentId(); c.moduleFragmentIDs[id] {
			hashes[id] = f.GetFragmentHash()
		}
	}
	return hashes
}

// parseObserveModuleSpecs converts the "modules" param from a CommandObserveModules
// command into a []cpTypes.ObserveModuleSpec. It handles the three shapes the param
// can arrive in:
//
//   - string: JSON-encoded array (gRPC wire path)
//   - []interface{}: already-parsed JSON array (in-process path)
//   - []cpTypes.ObserveModuleSpec: native slice (test path)
func parseObserveModuleSpecs(raw interface{}) ([]cpTypes.ObserveModuleSpec, error) {
	if raw == nil {
		return nil, nil
	}

	var specs []cpTypes.ObserveModuleSpec

	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil, nil
		}
		if err := json.Unmarshal([]byte(v), &specs); err != nil {
			return nil, fmt.Errorf("modules param is not a JSON array: %w", err)
		}
	case []interface{}:
		specs = make([]cpTypes.ObserveModuleSpec, 0, len(v))
		for i, elem := range v {
			m, ok := elem.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("modules[%d]: expected object, got %T", i, elem)
			}
			spec := cpTypes.ObserveModuleSpec{}
			if name, ok := m["name"].(string); ok {
				spec.Name = name
			}
			if kind, ok := m["kind"].(string); ok {
				spec.Kind = kind
			}
			if perObject, ok := m["per_object"].(bool); ok {
				spec.PerObject = perObject
			}
			specs = append(specs, spec)
		}
	case []cpTypes.ObserveModuleSpec:
		specs = v
	default:
		return nil, fmt.Errorf("modules param has unsupported type %T", raw)
	}

	for i, spec := range specs {
		if spec.Name == "" {
			return nil, fmt.Errorf("modules[%d]: name is required", i)
		}
		if spec.Kind == "" {
			return nil, fmt.Errorf("modules[%d]: kind is required", i)
		}
	}

	return specs, nil
}

// encodeDriftDiffs drains the bounded drift-diff accumulator and encodes each record
// as JSON bytes for DNATransfer.DriftDiffBytes. The returned slice is nil when no
// records are pending.
//
// Records dropped because the accumulator filled between syncs are reported here
// rather than in the drift handler: the drop is only meaningful relative to a sync
// cycle, and reporting at append time would let a drifting fleet spam the log.
//
// maxBytes is the room in the transfer: records that do not fit would make the
// controller refuse the fragments too.
func (c *TransportClient) encodeDriftDiffs(maxBytes int) [][]byte {
	pending, dropped := c.driftDiffs.Drain()
	if dropped > 0 {
		c.logger.Warn("drift-diff records dropped: accumulator reached capacity between DNA syncs",
			"dropped", dropped, "capacity", c.driftDiffs.Capacity())
	}
	if len(pending) == 0 {
		return nil
	}
	out := make([][]byte, 0, len(pending))
	for _, rec := range pending {
		b, err := json.Marshal(rec)
		if err != nil {
			c.logger.Warn("failed to encode drift-diff record; skipping",
				"fragment_id", logging.SanitizeLogValue(rec.FragmentID),
				"error", logging.SanitizeLogValue(err.Error()))
			continue
		}
		out = append(out, b)
	}
	kept := boundDriftRecords(out, maxBytes)
	if left := len(out) - len(kept); left > 0 {
		c.logger.Warn("drift-diff records left out: larger than the controller takes in one DNA sync",
			"left_out", left, "record_count", len(out))
	}
	return kept
}

// newModuleInstaller builds the required-module installer of executor from the
// control-plane transport client and the configured module_trust settings. It
// returns nil when no transport client is available.
func (c *TransportClient) newModuleInstaller(executor *execution.Executor) execution.ModuleInstaller {
	c.mu.RLock()
	cp := c.controlPlane
	c.mu.RUnlock()
	grpcProv, ok := cp.(*grpcCP.Provider)
	if !ok {
		return nil
	}
	tc := grpcProv.TransportClient()
	if tc == nil {
		return nil
	}
	return &install.Installer{
		Mode:                     c.effectiveModuleTrustMode(),
		AdditionalPublisherNames: c.moduleTrustAdditionalPublishers,
		Enforcer:                 trust.NewStewardTrustEnforcer(),
		Client:                   lockdownWatchingClient{inner: tc, onErr: c.HandleLockedDown},
		Logger:                   c.logger,
		Replace:                  c.moduleReplacer(executor),
	}
}

// effectiveModuleTrustMode returns the configured module_trust.mode, or the
// default when none is configured.
func (c *TransportClient) effectiveModuleTrustMode() stewardtypes.ModuleTrustMode {
	if c.moduleTrustMode == "" {
		return stewardtypes.ModuleTrustModeController
	}
	return c.moduleTrustMode
}

// parseBucketNumbers normalises the buckets param of a bulk=manifest SYNC_DNA
// command. Like fragment_ids it crosses the wire JSON-decoded, so a JSON string,
// []interface{} of numbers, or a native []int are all accepted. Out-of-range
// numbers and lists over maxRequestedBuckets are rejected.
func parseBucketNumbers(raw interface{}) ([]int, error) {
	nums, err := decodeBucketNumbers(raw)
	if err != nil {
		return nil, err
	}
	if len(nums) > maxRequestedBuckets {
		return nil, fmt.Errorf("buckets contains %d entries, limit is %d", len(nums), maxRequestedBuckets)
	}
	for i, n := range nums {
		if n < 0 || n >= pkgdna.BucketCount {
			return nil, fmt.Errorf("buckets[%d] is out of range", i)
		}
	}
	return nums, nil
}

// decodeBucketNumbers converts the raw buckets param into a number list without
// range-checking its values: nil and "" are an empty list, a string is a JSON
// number array, and a []interface{} must hold only integral numbers and may not
// exceed maxRequestedBuckets.
func decodeBucketNumbers(raw interface{}) ([]int, error) {
	switch v := raw.(type) {
	case nil:
		return nil, nil
	case string:
		return decodeBucketNumbersJSON(v)
	case []int:
		return v, nil
	case []interface{}:
		return decodeBucketNumbersList(v)
	default:
		return nil, fmt.Errorf("buckets has unsupported type %T", raw)
	}
}

// decodeBucketNumbersJSON parses a JSON number array; "" is an empty list.
func decodeBucketNumbersJSON(v string) ([]int, error) {
	if v == "" {
		return nil, nil
	}
	var nums []int
	if err := json.Unmarshal([]byte(v), &nums); err != nil {
		return nil, fmt.Errorf("buckets is not a JSON number array: %w", err)
	}
	return nums, nil
}

// decodeBucketNumbersList converts a JSON-decoded []interface{} of float64 into
// ints, rejecting non-integral elements and lists over maxRequestedBuckets.
func decodeBucketNumbersList(v []interface{}) ([]int, error) {
	if len(v) > maxRequestedBuckets {
		return nil, fmt.Errorf("buckets contains %d entries, limit is %d", len(v), maxRequestedBuckets)
	}
	nums := make([]int, 0, len(v))
	for i, elem := range v {
		f, isNum := elem.(float64)
		if !isNum || f != float64(int(f)) {
			return nil, fmt.Errorf("buckets[%d] is not an integer", i)
		}
		nums = append(nums, int(f))
	}
	return nums, nil
}

// handleSyncDNABulk answers a SYNC_DNA bulk-lane request (bulk=buckets,
// bulk=manifest, bulk=fragments) from the held per-object fragments. Requests
// over the bounds are rejected with a logged error and no reply. Fragment ids
// and contents are never logged, only counts.
func (c *TransportClient) handleSyncDNABulk(ctx context.Context, session dataplaneInterfaces.DataPlaneSession,
	sid, tid string, cmd *cpTypes.Command, rawMode interface{}) error {
	mode, _ := rawMode.(string)

	c.dnaMu.RLock()
	bulk := make([]*commonpb.Fragment, len(c.currentBulkFragments))
	copy(bulk, c.currentBulkFragments)
	byID := c.currentBulkByID
	c.dnaMu.RUnlock()

	switch mode {
	case cpTypes.SyncDNABulkBuckets:
		return c.sendBulkBucketRoots(ctx, session, sid, tid, cmd, bulk)
	case cpTypes.SyncDNABulkManifest:
		return c.sendBulkManifest(ctx, session, sid, tid, cmd, bulk)
	case cpTypes.SyncDNABulkFragments:
		return c.sendBulkFragments(ctx, session, sid, tid, cmd, byID)
	}
	return c.rejectBulk(cmd, fmt.Errorf("unknown bulk mode"))
}

// rejectBulk logs a rejected bulk-lane request and returns the error the command
// handler reports.
func (c *TransportClient) rejectBulk(cmd *cpTypes.Command, err error) error {
	c.logger.Error("sync_dna bulk request rejected",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"error", logging.SanitizeLogValue(err.Error()))
	return fmt.Errorf("sync_dna bulk request rejected: %w", err)
}

// newBulkTransfer starts a bulk-lane DNATransfer for the command; kind names the
// reply ("buckets", "manifest", "fragments") in the transfer ID.
func newBulkTransfer(kind, sid, tid string, cmd *cpTypes.Command) *dpTypes.DNATransfer {
	return &dpTypes.DNATransfer{
		ID:        fmt.Sprintf("dna_bulk_%s_%d", kind, time.Now().UnixNano()),
		StewardID: sid,
		TenantID:  tid,
		Timestamp: time.Now(),
		Bulk:      true,
		Metadata:  map[string]string{"command_id": cmd.ID},
	}
}

// sendBulkBucketRoots answers bulk=buckets with the 256 bucket roots of the held
// per-object fragments.
func (c *TransportClient) sendBulkBucketRoots(ctx context.Context, session dataplaneInterfaces.DataPlaneSession,
	sid, tid string, cmd *cpTypes.Command, bulk []*commonpb.Fragment) error {
	t := newBulkTransfer("buckets", sid, tid, cmd)
	t.BucketRoots = pkgdna.BucketRoots(manifestOf(bulk))
	if err := session.SendDNA(ctx, t); err != nil {
		return fmt.Errorf("failed to send bulk bucket roots: %w", err)
	}
	c.logger.Info("Bulk bucket roots sent", "command_id", logging.SanitizeLogValue(cmd.ID),
		"fragment_count", len(bulk))
	return nil
}

// sendBulkManifest answers bulk=manifest with the manifest entries that fall in
// the requested buckets, sorted by fragment id.
func (c *TransportClient) sendBulkManifest(ctx context.Context, session dataplaneInterfaces.DataPlaneSession,
	sid, tid string, cmd *cpTypes.Command, bulk []*commonpb.Fragment) error {
	buckets, err := parseBucketNumbers(cmd.Params[cpTypes.SyncDNAParamBuckets])
	if err != nil {
		return c.rejectBulk(cmd, err)
	}
	wanted := make(map[int]bool, len(buckets))
	for _, b := range buckets {
		wanted[b] = true
	}
	var entries []*commonpb.ManifestEntry
	for _, e := range manifestOf(bulk) {
		if wanted[pkgdna.BucketOf(e.GetFragmentId())] {
			entries = append(entries, e)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].GetFragmentId() < entries[j].GetFragmentId() })
	t := newBulkTransfer("manifest", sid, tid, cmd)
	t.Manifest = entries
	if err := session.SendDNA(ctx, t); err != nil {
		return fmt.Errorf("failed to send bulk manifest: %w", err)
	}
	c.logger.Info("Bulk manifest sent", "command_id", logging.SanitizeLogValue(cmd.ID),
		"bucket_count", len(wanted), "entry_count", len(entries))
	return nil
}

// sendBulkFragments answers bulk=fragments with the requested held fragments,
// split into transfers on object boundaries.
func (c *TransportClient) sendBulkFragments(ctx context.Context, session dataplaneInterfaces.DataPlaneSession,
	sid, tid string, cmd *cpTypes.Command, byID map[string]*commonpb.Fragment) error {
	ids, err := parseFragmentIDs(cmd.Params[cpTypes.SyncDNAParamFragmentIDs])
	if err != nil {
		return c.rejectBulk(cmd, err)
	}
	// Unknown ids are skipped: the controller diffed against a manifest that
	// may have moved on, and a fallback to full sync would drag in host data.
	selected := make([]*commonpb.Fragment, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if f, ok := byID[id]; ok && !seen[id] {
			seen[id] = true
			selected = append(selected, f)
		}
	}
	chunks := chunkFragmentsByBytes(selected, maxBulkReplyBytes)
	for i, chunk := range chunks {
		t := newBulkTransfer("fragments", sid, tid, cmd)
		t.ID = fmt.Sprintf("%s_%d", t.ID, i)
		t.Delta = true
		t.Fragments = chunk
		t.Metadata["fragment_count"] = fmt.Sprintf("%d", len(chunk))
		if err := session.SendDNA(ctx, t); err != nil {
			return fmt.Errorf("failed to send bulk fragments: %w", err)
		}
	}
	c.logger.Info("Bulk fragments sent", "command_id", logging.SanitizeLogValue(cmd.ID),
		"requested_count", len(ids), "fragment_count", len(selected), "transfer_count", len(chunks))
	return nil
}

// chunkFragmentsByBytes splits fragments on object boundaries so no chunk's
// canonical bytes exceed maxBytes (a single larger fragment gets a chunk of its
// own, never split). It always returns at least one chunk, so an empty selection
// still produces one empty reply.
func chunkFragmentsByBytes(fragments []*commonpb.Fragment, maxBytes int) [][]*commonpb.Fragment {
	var chunks [][]*commonpb.Fragment
	var cur []*commonpb.Fragment
	curBytes := 0
	for _, f := range fragments {
		n := len(f.GetCanonicalBytes())
		if len(cur) > 0 && curBytes+n > maxBytes {
			chunks = append(chunks, cur)
			cur, curBytes = nil, 0
		}
		cur = append(cur, f)
		curBytes += n
	}
	if len(cur) > 0 || len(chunks) == 0 {
		chunks = append(chunks, cur)
	}
	return chunks
}
