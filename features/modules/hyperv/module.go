// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package hyperv

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

var (
	errConfigRequired      = errors.New("hyperv: config must not be nil")
	errSecretStoreRequired = errors.New("hyperv: secret store must be injected before Configure")

	// errWinRMRemoved is returned by Configure when the config still asks for the
	// WinRM transport (transport: "winrm", or any winrm_* key). The transport was
	// removed: its command text carried module config values into PowerShell
	// parsing. Configure fails rather than selecting another transport.
	errWinRMRemoved = errors.New("hyperv: the WinRM transport was removed; remove transport \"winrm\" and the winrm_host, winrm_user_secret and winrm_pass_secret keys — the module runs only on the in-host PowerShell host (transport \"ps-host\")")

	// errInvalidDebugSSHKey is returned when debug_ssh_authorized_key does not
	// match a single-line SSH public key (Issue #3788). The value is
	// interpolated unquoted into cloudInitUserDataTemplate's
	// ssh_authorized_keys: YAML list item; a newline in the value would inject
	// additional cloud-config structure that cloud-init runs as root.
	errInvalidDebugSSHKey = errors.New("hyperv: invalid debug_ssh_authorized_key: must be a single-line SSH public key (\"ssh-<type> <base64> [comment]\")")

	// errInvalidEnrollToken is returned when enroll_token contains a
	// newline, quote, or shell metacharacter (Issue #3788). The value is
	// interpolated unquoted into the preseed late_command shell line and into a
	// cmd.exe /c command line in the Windows autounattend template.
	errInvalidEnrollToken = errors.New("hyperv: invalid enroll_token: must be an opaque token containing only letters, digits, '.', '_', or '-'")

	// errInvalidEnrollCAFingerprint is returned when enroll_ca_fingerprint
	// contains a newline, quote, or shell metacharacter (Issue #3788). Same
	// injection-prone sinks as enroll_token.
	errInvalidEnrollCAFingerprint = errors.New("hyperv: invalid enroll_ca_fingerprint: must be a hex digest, optionally colon-separated")

	// errInvalidEnrollStewardPath, errInvalidEnrollLauncherPath and
	// errInvalidEnrollCAPath are returned when the matching enroll_*_path is not
	// a local absolute drive-letter path free of UNC prefixes, ".." segments and
	// wildcard characters (Issue #5347). The values become Copy-Item sources run
	// as LocalSystem, so a UNC or traversing path could stage an unintended file.
	errInvalidEnrollStewardPath  = errors.New("hyperv: invalid enroll_steward_path: must be a local absolute path (X:\\...) without UNC prefix, '..' segments or wildcards")
	errInvalidEnrollLauncherPath = errors.New("hyperv: invalid enroll_launcher_path: must be a local absolute path (X:\\...) without UNC prefix, '..' segments or wildcards")
	errInvalidEnrollCAPath       = errors.New("hyperv: invalid enroll_ca_path: must be a local absolute path (X:\\...) without UNC prefix, '..' segments or wildcards")
)

// debugSSHKeyPattern is the allowlist for debug_ssh_authorized_key: a
// single-line "<type> <base64> [comment]" SSH public key, matching the
// standard authorized_keys entry shape. It admits the common key types plus an
// optional trailing comment (letters, digits, '@', '.', '_', '-', spaces) and
// excludes newlines, quotes, and YAML-structural characters — the value is
// interpolated unquoted into a YAML list item
// (cloudInitUserDataTemplate's ssh_authorized_keys: block).
var debugSSHKeyPattern = regexp.MustCompile(`^(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) [A-Za-z0-9+/]+=*( [A-Za-z0-9@._\-]{1,255})?$`)

// enrollTokenPattern is the allowlist for enroll_token: an opaque bearer-token
// alphabet (base64url-safe characters plus '.' for JWT-shaped tokens) with no
// newline, quote, or shell metacharacter — the value is interpolated unquoted
// into a preseed late_command shell line and a cmd.exe command line.
var enrollTokenPattern = regexp.MustCompile(`^[A-Za-z0-9._\-]{1,512}$`)

// validEnrollSourcePath reports whether p is an absolute local drive-letter
// path with no UNC prefix, no ".." segment and no wildcard characters.
func validEnrollSourcePath(p string) bool {
	if strings.HasPrefix(p, `\\`) || !vhdPathPattern.MatchString(p) {
		return false
	}
	if strings.ContainsAny(p, "*?[]") || strings.Contains(p[2:], ":") {
		return false
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '\\' || r == '/' }) {
		if seg == ".." {
			return false
		}
	}
	return true
}

// enrollCAFingerprintPattern is the allowlist for enroll_ca_fingerprint: hex
// digest characters with optional colon separators (the conventional SHA-256
// fingerprint presentation), same injection-prone sinks as enroll_token.
var enrollCAFingerprintPattern = regexp.MustCompile(`^[A-Fa-f0-9:]{1,128}$`)

// psTransport is the module's internal host-execution seam: every Hyper-V
// operation is a PowerShell invocation issued through ExecutePS. The production
// implementation is the in-host PowerShell host (psHostTransport); tests set a
// fake on the module.
type psTransport interface {
	ExecutePS(ctx context.Context, psCommand string, psArgs map[string]string) (string, error)
}

// hypervModule implements modules.Module and modules.Configurable for Hyper-V
// management on the host the steward runs on, through the in-host PowerShell
// host.
type hypervModule struct {
	modules.DefaultLoggingSupport
	modules.DefaultSecretStoreSupport

	tenantID  string
	stewardID string

	// Failover-cluster scope (S1/S5). clusterName is the single cluster this
	// steward is permitted to read; getCluster / clusterOwnershipHelper reject
	// any other cluster name with ErrClusterNotDeclared BEFORE touching the
	// transport (the scope cap). clusterRoleNames bounds the set of clustered VM
	// role names in scope (S5). nodeHostname is the local node identity captured
	// once in Configure (os.Hostname) and used as the audit node identity for
	// ownership decisions — recordHypervOp's host arg is otherwise empty under
	// the ps-host transport.
	clusterName      string
	clusterRoleNames []string
	nodeHostname     string

	auditMgr  *audit.Manager
	transport psTransport
	executor  hypervExecutor

	// transportPinned records that the host-execution boundary was supplied by
	// the caller (WithHostCommandTransport) rather than selected by Configure.
	// A pinned transport is owned by the caller for the module's lifetime, so
	// Configure wires everything else but never replaces it.
	transportPinned bool

	// detector gates every Get and Set — the module refuses operations when the
	// host is not a Hyper-V host. detMu protects the 5-minute result cache.
	detector  HypervDetector
	detMu     sync.Mutex
	detResult bool
	detExpiry time.Time

	// vms is the write-through VM cache. Keys are the exact VM names admins
	// specify (identical to the host-side names). Updated on executor success
	// only. The cache is never used as the source of truth for an apply
	// decision — setVM always reconciles against live host state via getVM.
	vmsMu sync.RWMutex
	vms   map[string]VMConfig

	// Cluster resource-owner read cache (Story #2577). readResourceOwners is a
	// single bulk cluster read that returns EVERY clustered role's owner, but the
	// read-path membership probe (probeClusterRoleMembership) calls it once per HA
	// VM — so N HA VMs cost N identical full cluster reads per converge pass. This
	// caches the bulk result for a short freshness window so a pass issues ONE
	// cluster read and filters per-VM in process, and is invalidated by any
	// cluster-mutating op (invalidateClusterOwnersCache) so work we just performed
	// is reflected on the next read. It backs only the fail-safe read path; the
	// safety-critical write-path owner gate (clusterOwnershipHelper) always reads
	// live.
	clusterOwnersMu  sync.Mutex
	clusterOwners    map[string]string
	clusterOwnersAt  time.Time
	clusterOwnersTTL time.Duration

	// storageMoveLocks serialises convergeStorageLocation per VM name so the
	// move-record check and the dispatch+mark are one atomic step (#5365).
	storageMoveLocks keyedMutex

	// setVMLocks serialises setVM per VM name: the monitor's targeted reconciles
	// run beside the convergence loop on this one instance. The second one waits,
	// and does not take the record of a create that still runs on this host for
	// one that was cut off.
	setVMLocks keyedMutex

	// checkpointDesired maps a VM name to the authored `checkpoints` block last
	// seen for it, so getVM's compliance echo is policy-aware (#2627). It is
	// keyed by VM name and mutex-guarded because the factory caches ONE module
	// instance per bundle (factory.LoadModule) — every hyperv resource on a
	// steward shares this instance, and the monitor goroutine's targeted
	// reconciles run concurrently with the convergence loop. It is populated by
	// setVM (which receives the per-resource desired config as an argument, so it
	// is correctly scoped per VM), NOT by Configure (a module-level hook on the
	// shared instance — using it for per-VM state would race/leak across VMs). A
	// VM converges its policy on the first Set (the authored `checkpoints` key
	// drifts until getVM can echo it); an empty entry ⇒ observe-only.
	checkpointDesiredMu sync.RWMutex
	checkpointDesired   map[string]interface{}

	// vhdPathDesired maps a VM name to the authored `vhd_path` last seen for it,
	// so getVM can echo the desired path back on the Get surface WHEN the VM's
	// disk already lives in the desired home directory (#2776 follow-up). The
	// module manages the VHD's home DIRECTORY (#2411 convergeStorageLocation keys
	// on vmHomeDir), never the file's leaf name — a rename (Rename-VM) does not
	// rename the VHD, and the module never renames disk files. Without the echo, a
	// declared vhd_path whose leaf differs from the on-disk file (e.g. after a
	// rename) drifts forever on a difference the module will not reconcile. Keyed
	// by VM name + mutex-guarded for the same shared-instance reason as
	// checkpointDesired; populated by setVM, echoed by getVM only when the home
	// directory already matches (a wrong directory still drifts → storage move).
	vhdPathDesiredMu sync.RWMutex
	vhdPathDesired   map[string]string

	// vswitches is the write-through vSwitch cache. Keys are the exact switch
	// names admins specify (identical to the host-side names). Updated on
	// transport success only.
	vswitchesMu sync.RWMutex
	vswitches   map[string]VSwitchConfig

	// provisionStore persists per-VM provisioning records for the
	// create-from-source state machine (ADR-009 §2/§3). Defaults to an
	// in-memory store via New(); tests inject an alternative with
	// WithProvisionStore.
	provisionStore ProvisionStore

	// csvProvisionStore, when non-nil, overrides the CSV-backed store that
	// storeFor constructs for an ha_role+CSV VM (ADR-009 A1.4 Option A, #2447).
	// In production it is nil and storeFor builds one rooted at the VM's CSV home
	// per convergence; tests inject a fake here to assert routing and drive the
	// surface-and-wait behavior without a real CSV mount (mirrors the
	// provisionStore/WithProvisionStore seam).
	csvProvisionStore ProvisionStore

	// fallbackMoveStore backs the storage-location move records (#2411) when
	// provisionStore does not implement MoveStore (both in-repo stores do; this
	// exists so a custom ProvisionStore cannot panic the move path). Lazily
	// created by moveStore().
	fallbackMoveStore *memProvisionStore

	// profileStore loads unattended-install profiles referenced as
	// profile://<name> in a VM source (ADR-009 §7). It is wired from the
	// controller's stored-config backend in Configure() when a "config_store"
	// is supplied, or injected directly in tests via WithProfileStore. It may
	// be nil when no config store is available; callers must handle that.
	profileStore ProfileStore

	// enroll* hold the controller-supplied enrollment wiring for the
	// create-from-source path (ADR-010 §2/§4). They arrive via the existing
	// controller→steward config sync (NOT the steward's local SecretStore,
	// which has no operator write path — the #2077 gap). enrollToken is the
	// tenant's low-sensitivity join token baked into the rendered answer file;
	// enrollCAFingerprint is the controller CA's SHA-256 for the guest's
	// install-time TOFU; enrollStewardPath / enrollCAPath are host paths to the
	// steward binary and CA cert staged onto the seed VHDX so the guest can
	// self-install without guest network/installer infra. enrollLauncherPath is
	// the host path to the cfgms-steward-launcher binary, staged alongside the
	// steward so the guest performs a launcher-managed (push-upgradeable) install
	// — Linux `cfgms-steward install` requires the launcher next to it.
	enrollToken         string
	enrollCAFingerprint string
	enrollStewardPath   string
	enrollLauncherPath  string
	enrollCAPath        string

	// debugSSHAuthorizedKey is an optional SSH PUBLIC key added to a provisioned
	// Linux guest's authorized_keys so operators can log in to diagnose a failed
	// enrollment. Empty = disabled (production default). A public key is not a
	// secret. From config key "debug_ssh_authorized_key".
	debugSSHAuthorizedKey string

	// seedDir is a host-local directory for the ephemeral provisioning seed
	// VHDX. It MUST NOT be on a Cluster Shared Volume (C:\ClusterStorage\...):
	// Mount-VHD against a CSV-resident VHDX hangs on a cluster node. When empty
	// the seed lands next to the VM's primary VHD (fine for non-cluster hosts).
	seedDir string

	// Monitor (modules.Monitor, #2114) state. A single host-level Windows Event
	// Log subscription fans out to per-VM ChangeEvents on the one monChanges
	// channel. Fields live here (cross-platform) so module.go owns the struct;
	// the subscription is driven entirely by the build-tagged monitor_*.go files.
	//
	// monSub holds the wevtapi EvtSubscribe handle as a uintptr so this struct
	// stays platform-neutral (monitor_windows.go casts it to windows.Handle).
	// Zero means "no active subscription". monInterest is the set of registered
	// resourceIDs (vm:<name>); the subscription is created on first interest and
	// torn down when the last is removed or on Close.
	monMu       sync.Mutex               //nolint:unused // written and read by monitor_windows.go; invisible to non-Windows builds
	monChanges  chan modules.ChangeEvent //nolint:unused // written and read by monitor_windows.go; invisible to non-Windows builds
	monInterest map[string]struct{}      //nolint:unused // written and read by monitor_windows.go; invisible to non-Windows builds
	monSub      uintptr                  //nolint:unused // written and read by monitor_windows.go; invisible to non-Windows builds
	monClosed   bool                     //nolint:unused // written and read by monitor_windows.go; invisible to non-Windows builds
	// monTeardown stops the reader goroutine and releases the EvtSubscribe and
	// signal handles. It is set by the platform establish routine when the
	// subscription is created and cleared on Close. nil means "no subscription".
	monTeardown func() error //nolint:unused // written and read by monitor_windows.go; invisible to non-Windows builds

	// Cluster DNA Monitor (#2241) state. Unlike the VM monitor (one host-level
	// Event Log subscription), each watched cluster gets its own polling
	// goroutine — there is no FailoverCluster event channel, so ownership /
	// membership is polled on a ticker and emitted as a ChangeEvent with a
	// *ClusterStatus payload (the epic #415 DNA contract). Fields are guarded by
	// monMu; the pollers are owned by the Monitor()/Close() lifecycle.
	monClusterInterest map[string]struct{}      //nolint:unused // written and read by monitor_windows.go / cluster_windows.go
	monClusterStop     map[string]chan struct{} //nolint:unused // per-cluster poller stop channels
	monClusterWG       sync.WaitGroup           //nolint:unused // joins cluster pollers before the changes channel is closed
	// clusterPollInterval overrides the cluster DNA poll cadence (Configure key
	// "cluster_poll_interval", a Go duration string). Zero ⇒ the 30s default.
	clusterPollInterval time.Duration //nolint:unused // read by monitor_windows.go (cluster poller)
}

// HypervOption configures a hypervModule at construction time.
type HypervOption func(*hypervModule)

// WithProvisionStore overrides the default in-memory ProvisionStore. Tests
// inject an alternative store to inspect or seed provisioning records.
func WithProvisionStore(s ProvisionStore) HypervOption {
	return func(m *hypervModule) {
		if s != nil {
			m.provisionStore = s
		}
	}
}

// WithCSVProvisionStore overrides the CSV-backed ProvisionStore that storeFor
// otherwise constructs per-VM for an ha_role+CSV VM (#2447). Tests inject a fake
// to assert store routing and drive the mid-provision-failover surface-and-wait
// path without a real Cluster Shared Volume. A nil store is ignored.
func WithCSVProvisionStore(s ProvisionStore) HypervOption {
	return func(m *hypervModule) {
		if s != nil {
			m.csvProvisionStore = s
		}
	}
}

// HostCommandTransport is the module's host-execution boundary: every Hyper-V
// operation the module performs is a PowerShell invocation issued through this
// single interface (the production implementation is the local PS host
// subprocess, selected by Configure).
//
// It is exported so a caller OUTSIDE this package can drive the real module —
// its real existence gating, its real seed-phase retry-vs-exhausted decision —
// against a scripted host instead of a live Hyper-V machine. Cross-package
// integration tests need that: without it, the only way to reach the module's
// decision logic from another package is to re-implement it, which would then
// silently drift from the real thing.
type HostCommandTransport interface {
	// ExecutePS runs psCommand on the host. User-supplied values travel in
	// psArgs (transmitted as separate PowerShell -ArgumentList entries), never
	// interpolated into psCommand — the injection-safety contract every
	// production implementation upholds.
	ExecutePS(ctx context.Context, psCommand string, psArgs map[string]string) (string, error)
}

// WithHostCommandTransport pins the module's host-execution boundary to t.
// Configure then wires the rest of the module normally but never replaces the
// transport, so a caller that owns the host boundary keeps it for the module's
// lifetime (Configure runs on every convergence pass). A nil transport is
// ignored, leaving the normal Configure-driven selection in place.
func WithHostCommandTransport(t HostCommandTransport) HypervOption {
	return func(m *hypervModule) {
		if t != nil {
			m.transport = t
			m.transportPinned = true
		}
	}
}

// WithProfileStore overrides the ProfileStore wired from the config store.
// Tests inject a memProfileStore (or another ProfileStore) to supply profiles
// without a stored-config backend. A nil store is ignored.
func WithProfileStore(s ProfileStore) HypervOption {
	return func(m *hypervModule) {
		if s != nil {
			m.profileStore = s
		}
	}
}

// New creates a new hypervModule. Production callers pass newDefaultDetector();
// tests inject a fakeDetector via newModuleWithDetector. Optional HypervOption
// values override defaults (e.g. WithProvisionStore for the provisioning
// record store, which otherwise defaults to an in-memory store).
func New(detector HypervDetector, opts ...HypervOption) modules.Module {
	m := &hypervModule{
		executor:          newExecutor(),
		vms:               make(map[string]VMConfig),
		vswitches:         make(map[string]VSwitchConfig),
		checkpointDesired: make(map[string]interface{}),
		vhdPathDesired:    make(map[string]string),
		detector:          detector,
		provisionStore:    NewMemProvisionStore(),
		// Freshness window for the bulk cluster-owner read cache (Story #2577).
		// Long enough to collapse the per-VM membership probes of a single
		// converge pass into one cluster read, short enough that an external
		// failover is picked up on the read path within a few seconds; any op we
		// perform invalidates it immediately regardless.
		clusterOwnersTTL: 5 * time.Second,
	}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// checkDetection calls the injected HypervDetector and enforces the 5-minute
// result cache. Returns ErrHostNotHyperV when the host is not a Hyper-V host
// or when no detector was provided.
func (m *hypervModule) checkDetection(ctx context.Context) error {
	if m.detector == nil {
		return ErrHostNotHyperV
	}

	m.detMu.Lock()
	defer m.detMu.Unlock()

	if time.Now().Before(m.detExpiry) {
		if !m.detResult {
			return ErrHostNotHyperV
		}
		return nil
	}

	result, err := m.detector.IsHypervHost(ctx)
	if err != nil {
		return err
	}
	if result {
		m.detResult = true
		m.detExpiry = time.Now().Add(5 * time.Minute)
	}
	if !result {
		return ErrHostNotHyperV
	}
	return nil
}

// Configure implements modules.Configurable. It starts the in-host PowerShell
// host transport and wires per-resource bookkeeping.
//
// SecretStore must be injected before calling.
//
// Optional config keys:
//
//   - tenant_id        — tenant identifier recorded on audit events and DNA
//     (default ""). It is NOT used to namespace host-side names: VMs and
//     switches are created with the exact name the admin specifies.
//   - steward_id       — audit-trail subject id (default "<tenant>/hyperv").
//   - audit_manager    — *audit.Manager to record verb invocations.
//   - transport        — "ps-host" (default), the persistent powershell.exe
//     subprocess described in pstransport_windows.go. It is the only value.
//
// A config that asks for the removed WinRM transport (transport "winrm", or any
// of winrm_host, winrm_user_secret, winrm_pass_secret) fails with
// errWinRMRemoved. A PowerShell host that cannot start (always the case on
// non-Windows builds) returns its error; no other transport is tried.
func (m *hypervModule) Configure(config modules.ConfigState) error {
	if config == nil {
		return errConfigRequired
	}

	if _, injected := m.GetSecretStore(); !injected {
		return errSecretStoreRequired
	}

	configMap := config.AsMap()

	if winrmRequested(configMap) {
		return errWinRMRemoved
	}

	m.tenantID, _ = configMap["tenant_id"].(string)
	m.auditMgr, _ = configMap["audit_manager"].(*audit.Manager)

	if err := m.configureEnrollment(configMap); err != nil {
		return err
	}

	m.configureClusterScope(configMap)
	m.configurePollInterval(configMap)
	m.configureProfileStore(configMap)
	m.configureStewardID(configMap)

	// A caller-pinned host boundary (WithHostCommandTransport) is never replaced
	// — same reasoning as the established-ps-host reuse below: the transport is a
	// live resource whose lifetime the caller owns, and Configure runs on every
	// convergence pass.
	if m.transportPinned {
		return nil
	}

	transportChoice, _ := configMap["transport"].(string)
	if transportChoice == "" {
		transportChoice = "ps-host"
	}

	if transportChoice != "ps-host" {
		return fmt.Errorf("hyperv: unknown transport %q (valid: \"ps-host\")", transportChoice)
	}

	// Reuse an already-established PS host transport. Configure is called on
	// every convergence/reconcile pass (the executor re-configures before each
	// Get/Set); spawning a fresh powershell.exe each time would orphan the prior
	// subprocess (and its stderr-drain goroutine) and leak a handle per cycle.
	if _, ok := m.transport.(*psHostTransport); ok {
		return nil
	}
	ps, err := newPSHostTransport(context.Background())
	if err != nil {
		return fmt.Errorf("hyperv: cannot start the in-host PowerShell host: %w", err)
	}
	m.transport = ps
	return nil
}

// configureEnrollment reads the controller-supplied enrollment wiring and
// validates each field, returning the field's sentinel error on a bad value.
func (m *hypervModule) configureEnrollment(configMap map[string]interface{}) error {
	if err := m.configureEnrollCredentials(configMap); err != nil {
		return err
	}
	if err := m.configureEnrollPaths(configMap); err != nil {
		return err
	}
	return m.configureDebugAndSeed(configMap)
}

// configureEnrollCredentials reads and validates the enrollment token and CA
// fingerprint.
func (m *hypervModule) configureEnrollCredentials(configMap map[string]interface{}) error {
	// Controller-supplied enrollment wiring for create-from-source (ADR-010).
	// These ride the existing config sync; absence is non-fatal (a VM source
	// without enrollment still creates/installs, it just won't auto-register).
	m.enrollToken, _ = configMap["enroll_token"].(string)
	if m.enrollToken != "" && !enrollTokenPattern.MatchString(m.enrollToken) {
		return errInvalidEnrollToken
	}
	m.enrollCAFingerprint, _ = configMap["enroll_ca_fingerprint"].(string)
	if m.enrollCAFingerprint != "" && !enrollCAFingerprintPattern.MatchString(m.enrollCAFingerprint) {
		return errInvalidEnrollCAFingerprint
	}
	return nil
}

// configureEnrollPaths reads and validates the enrollment source paths.
func (m *hypervModule) configureEnrollPaths(configMap map[string]interface{}) error {
	m.enrollStewardPath, _ = configMap["enroll_steward_path"].(string)
	if m.enrollStewardPath != "" && !validEnrollSourcePath(m.enrollStewardPath) {
		return errInvalidEnrollStewardPath
	}
	m.enrollLauncherPath, _ = configMap["enroll_launcher_path"].(string)
	if m.enrollLauncherPath != "" && !validEnrollSourcePath(m.enrollLauncherPath) {
		return errInvalidEnrollLauncherPath
	}
	m.enrollCAPath, _ = configMap["enroll_ca_path"].(string)
	if m.enrollCAPath != "" && !validEnrollSourcePath(m.enrollCAPath) {
		return errInvalidEnrollCAPath
	}
	return nil
}

// configureDebugAndSeed reads the debug SSH key and seed directory.
func (m *hypervModule) configureDebugAndSeed(configMap map[string]interface{}) error {
	m.debugSSHAuthorizedKey, _ = configMap["debug_ssh_authorized_key"].(string)
	if m.debugSSHAuthorizedKey != "" && !debugSSHKeyPattern.MatchString(m.debugSSHAuthorizedKey) {
		return errInvalidDebugSSHKey
	}
	m.seedDir, _ = configMap["seed_dir"].(string)
	return nil
}

// configureClusterScope captures the failover-cluster scope cap and the local
// node identity.
func (m *hypervModule) configureClusterScope(configMap map[string]interface{}) {
	// Failover-cluster scope cap (S5). cluster_name bounds which cluster this
	// steward will read; cluster_role_names bounds the clustered VM roles in
	// scope. nodeHostname is the local node identity recorded on ownership audit
	// events (S8) — recordHypervOp's host arg is empty under the ps-host
	// transport, so capture os.Hostname() once here. A failed os.Hostname()
	// leaves it "" (non-fatal); audit then records an empty node identity, which
	// the ownership helper still functions without.
	m.clusterName = m.deriveClusterName(configMap)
	m.clusterRoleNames = parseStringList(configMap["cluster_role_names"])
	m.nodeHostname, _ = os.Hostname()
}

// deriveClusterName returns the top-level cluster_name, falling back to the
// nested ha_role block when the key is absent.
func (m *hypervModule) deriveClusterName(configMap map[string]interface{}) string {
	name, _ := configMap["cluster_name"].(string)
	// An ha_role vm resource carries its cluster name only under the nested
	// ha_role block, never as a top-level cluster_name key. Derive the S5 scope
	// cap from there when the top-level key is absent, so the Get path
	// (probeClusterRoleMembership) can report ha_role in current state and the
	// resource round-trips through the executor's verify step. Without this,
	// m.clusterName stays "" for an ha_role vm, the probe is gated off, Get omits
	// ha_role, and every converge cycle re-detects it as unapplied "added" drift
	// — a resource that never reports converged (Story #2577).
	if name == "" {
		if hr := parseHARoleMap(configMap["ha_role"]); hr != nil {
			name = hr.ClusterName
		}
	}
	return name
}

// configurePollInterval reads the optional cluster DNA poll cadence.
func (m *hypervModule) configurePollInterval(configMap map[string]interface{}) {
	// Optional cluster DNA poll cadence (#2241). Accept a Go duration string;
	// an unset/invalid value leaves the 30s default in place.
	if pollStr, ok := configMap["cluster_poll_interval"].(string); ok && pollStr != "" {
		if d, derr := time.ParseDuration(pollStr); derr == nil && d > 0 {
			m.clusterPollInterval = d
		}
	}
}

// configureProfileStore wires the stored-config-backed profile store.
func (m *hypervModule) configureProfileStore(configMap map[string]interface{}) {
	// Wire the stored-config-backed profile store when a config store is
	// supplied (same injection pattern as audit_manager). Operators define
	// unattended-install profiles in the controller's stored-config backend and
	// reference them as profile://<name>; this makes them loadable without code
	// changes (ADR-009 §7). When no config store is provided, profileStore stays
	// as set by WithProfileStore (nil in production without a backend).
	if configStore, ok := configMap["config_store"].(cfgconfig.ConfigStore); ok && configStore != nil {
		m.profileStore = &ConfigBackedProfileStore{store: configStore, tenantID: m.tenantID}
	}
}

// configureStewardID sets the steward identity, defaulting to tenant/hyperv.
func (m *hypervModule) configureStewardID(configMap map[string]interface{}) {
	stewardID, _ := configMap["steward_id"].(string)
	if stewardID == "" {
		stewardID = m.tenantID + "/hyperv"
	}
	m.stewardID = stewardID
}

// winrmRequested reports whether the config still selects the removed WinRM
// transport or carries one of its connection keys.
func winrmRequested(configMap map[string]interface{}) bool {
	if choice, _ := configMap["transport"].(string); choice == "winrm" {
		return true
	}
	for _, k := range []string{"winrm_host", "winrm_user_secret", "winrm_pass_secret"} {
		if _, ok := configMap[k]; ok {
			return true
		}
	}
	return false
}

// Get returns the current Hyper-V resource configuration.
// Supported resource ID prefixes:
//   - "vm:<name>":       retrieve VMConfig for the named virtual machine
//   - "vswitch:<name>":  retrieve VSwitchConfig for the named virtual switch
//   - "cluster:<name>":  retrieve ClusterStatus (read-only) for the named
//     failover cluster, subject to the cluster_name scope cap (S5)
//   - "domain:hyperv":   retrieve DomainObservation — a deterministic summary
//     of cluster membership, VM names, and vswitch names, requiring no declared
//     hyperv.* resource (whole-domain observe path, ADR-024)
func (m *hypervModule) Get(ctx context.Context, resourceID string) (modules.ConfigState, error) {
	if err := m.checkDetection(ctx); err != nil {
		if errors.Is(err, ErrHostNotHyperV) {
			if logger, ok := m.GetLogger(); ok {
				logger.Warn("hyperv: declining resource — host is not a Hyper-V host",
					"resource_id", logging.SanitizeLogValue(resourceID))
			}
		}
		return nil, err
	}
	prefix, name, ok := splitResourceID(resourceID)
	if !ok {
		return nil, modules.ErrNotImplemented
	}
	switch prefix {
	case "vm":
		return m.getVM(ctx, name)
	case "vswitch":
		return m.getVSwitch(ctx, name)
	case "cluster":
		return m.getCluster(ctx, name)
	case "domain":
		_ = name // always "hyperv"; reserved for future sub-domain scoping
		return m.getDomainSummary(ctx)
	default:
		return nil, modules.ErrNotImplemented
	}
}

// parseStringList normalises a config-map value into a []string. It accepts a
// native []string (module-decoded YAML) and a []interface{} (executor-supplied
// generic map). Any other shape — including nil — yields a nil slice.
func parseStringList(v interface{}) []string {
	switch t := v.(type) {
	case []string:
		out := make([]string, len(t))
		copy(out, t)
		return out
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// Set applies the desired Hyper-V resource configuration.
// Supported resource ID prefixes:
//   - "vm:<name>": create, update, or delete the named virtual machine
//   - "vswitch:<name>": create or delete the named virtual switch
//   - "cluster:<name>": create / remove clustered VM roles on the named
//     failover cluster (S2). Only the CNO-owner node mutates (coordination, not
//     authorization); role removal is gated behind allow_destructive (S6).
//
// VM network connectivity is declarative on the VM via switch_name (single
// switch — the common case). Multi-NIC reconciliation is tracked in #2021.
func (m *hypervModule) Set(ctx context.Context, resourceID string, config modules.ConfigState) error {
	if err := m.checkDetection(ctx); err != nil {
		if errors.Is(err, ErrHostNotHyperV) {
			if logger, ok := m.GetLogger(); ok {
				logger.Warn("hyperv: declining resource — host is not a Hyper-V host",
					"resource_id", logging.SanitizeLogValue(resourceID))
			}
		}
		return err
	}
	prefix, _, ok := splitResourceID(resourceID)
	if !ok {
		return modules.ErrNotImplemented
	}
	switch prefix {
	case "vm":
		if config == nil {
			return modules.ErrNotImplemented
		}
		return m.setVM(ctx, resourceID, config)
	case "vswitch":
		if config == nil {
			return modules.ErrNotImplemented
		}
		return m.setVSwitch(ctx, resourceID, config)
	case "cluster":
		if config == nil {
			return modules.ErrNotImplemented
		}
		return m.setCluster(ctx, resourceID, config)
	default:
		return modules.ErrNotImplemented
	}
}

// splitResourceID splits "prefix:name" into its parts. Returns ok=false if
// there is no colon separator.
func splitResourceID(resourceID string) (prefix, name string, ok bool) {
	idx := strings.IndexByte(resourceID, ':')
	if idx < 0 {
		return "", "", false
	}
	return resourceID[:idx], resourceID[idx+1:], true
}
