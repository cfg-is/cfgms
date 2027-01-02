// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/mux"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	clusterdeliverypb "github.com/cfgis/cfgms/api/proto/clusterdelivery"
	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/config/rollback"
	"github.com/cfgis/cfgms/features/controller/agentremoval"
	"github.com/cfgis/cfgms/features/controller/changegate"
	"github.com/cfgis/cfgms/features/controller/cluster"
	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/config"
	initialcreds "github.com/cfgis/cfgms/features/controller/credentials"
	"github.com/cfgis/cfgms/features/controller/directory"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/health"
	"github.com/cfgis/cfgms/features/controller/modules/resolution"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/features/controller/push"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/controller/tagstore"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/monitoring"
	"github.com/cfgis/cfgms/features/rbac"
	"github.com/cfgis/cfgms/features/rbac/authdefense"
	reportapi "github.com/cfgis/cfgms/features/reports/api"
	reportinterfaces "github.com/cfgis/cfgms/features/reports/interfaces"
	"github.com/cfgis/cfgms/features/tenant"
	tenantsecurity "github.com/cfgis/cfgms/features/tenant/security"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/internaldelivery"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/ha"
	"github.com/cfgis/cfgms/pkg/lease"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	notifif "github.com/cfgis/cfgms/pkg/notification/interfaces"
	"github.com/cfgis/cfgms/pkg/registration"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	_ "github.com/cfgis/cfgms/pkg/secrets/providers/sops" // Auto-register SOPS provider
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	blob "github.com/cfgis/cfgms/pkg/storage/interfaces/blob"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// Server represents the REST API server component of the controller
type Server struct {
	mu                              sync.RWMutex
	cfg                             *config.Config
	logger                          logging.Logger
	httpServer                      *http.Server
	metricsHTTPServer               *http.Server
	internalHTTPServer              *http.Server
	deliveryHandler                 *internaldelivery.Server // ADR-031 Decision 3, Issue #3764: internal controller-to-controller delivery RPC
	deliveryListenAddr              string
	injectedMetricsListener         net.Listener
	injectedInternalListener        net.Listener
	injectedDeliveryListener        net.Listener
	deliveryPeerNodeIDs             internaldelivery.NodeIDSource // cluster node IDs authorized to call the delivery RPC (nil denies every caller)
	deliveryGRPCServer              *grpc.Server
	router                          *mux.Router
	metricsRouter                   *mux.Router
	internalRouter                  *mux.Router
	apiRouter                       *mux.Router // /api/v1 subrouter; used by Set* methods for lazy route registration
	controllerService               *service.ControllerService
	configService                   *service.ConfigurationServiceV2
	certProvisioningService         *service.CertificateProvisioningService
	rbacService                     *service.RBACService
	certManager                     *cert.Manager
	tenantManager                   *tenant.Manager
	rbacManager                     *rbac.Manager
	systemMonitor                   *monitoring.SystemMonitor
	healthCollector                 *health.Collector
	apiSignals                      apiSignals      // Issue #6055: API request latency and count instruments, registered on healthCollector on first use
	healthDetailHandler             *health.Handler // Issue #4208: detailed health/metrics/alerts/trace handler; nil when constructed without a collector, alert manager and trace manager
	haManager                       *ha.Manager
	rateCounterStore                business.RateCounterStore                // Issue #3896, ADR-031: cluster-visible fixed-window abuse-budget counter store (nil: every consumer below uses its in-memory default)
	keyCache                        map[string]*APIKey                       // In-memory cache for fast lookup; the secret store is the source of truth (Issue #4574)
	apiKeyClock                     func() time.Time                         // Issue #4574: clock for API-key re-validation; nil → time.Now. Overridable in tests.
	apiKeyIdx                       *apiKeyIndex                             // Issue #4574: key hash → tenant locator for the durable API-key records
	apiKeyIndexWG                   sync.WaitGroup                           // Issue #4574: tracks detached API-key index scans so Close() can wait for them before secretStore.Close()
	apiKeyTombstones                map[string]time.Time                     // Issue #4574: key hash → deletion time for keys deleted on this node (guarded by mu, lazily made); blocks a racing load from re-caching a deleted key
	emailMu                         sync.RWMutex                             // Issue #4710: guards emailNotifier and emailExtra
	emailNotifier                   notifif.Notifier                         // Issue #4710: nil when email is not configured or the credential is absent
	mspEmailSenderStore             *MSPEmailSenderStore                     // per-MSP email sender settings (set via SetMSPEmailSenderStore)
	mspEmailExtra                   map[string]interface{}                   // extra provider keys for the MSP sender (tests only, same role as emailExtra)
	emailExtra                      map[string]interface{}                   // Issue #4710: extra provider keys (tests only, e.g. root_ca_pem for an in-process SMTP server)
	secretStore                     secretsif.SecretStore                    // M-AUTH-1: Central secrets provider for API keys
	payloadDigester                 *controllerrun.PayloadDigester           // Keyed digest of a signed payload in its audit entry
	accounts                        map[string]*account                      // Issue #2490: web-admin account cache (lazy-init, guarded by mu; durable copy lives in secretStore)
	registrationTokenStore          registration.Store                       // Registration token store for steward registration
	corsConfig                      *CORSConfig                              // CORS configuration
	signerCertSerial                string                                   // Story #378: Serial of cert used for config signing
	authDefense                     *authdefense.AuthDefenseSystem           // Story #380: Three-tier auth defense
	publicDownloadGuard             *publicDownloadGuard                     // PB-015: successful anonymous-download rate/concurrency budgets
	stewardBinaryDownloads          *stewardBinaryDownloadLimiter            // authenticated steward binary downloads in flight: per steward and per node
	publicDownloadCache             *publicDownloadCache                     // PB-015: bounded/coalesced installer and steward-binary response cache
	rollbackManager                 rollback.RollbackManager                 // Story #416: Rollback system
	reportsHandler                  *reportapi.Handler                       // Story #416: Reports engine
	dataProvider                    reportinterfaces.DataProvider            // Issue #3265: drift-based compliance derivation
	workflowHandler                 *WorkflowHandler                         // Story #414: Workflow engine REST API
	approvalHook                    RegistrationApprovalHook                 // Issue #422: Registration approval hook
	fleetQuery                      fleet.FleetQuery                         // ADR-031 Decision 3, Issue #3764: one cluster-safe-by-construction fleet source (retires the Issue #603/#3495 node-local vs. cluster-wide split)
	gitSyncWebhookHandler           http.Handler                             // Issue #666: git-sync webhook endpoint (optional)
	auditManager                    *audit.Manager                           // Issue #775: registration audit events
	scriptRepo                      script.ScriptRepository                  // Issue #1670: git-backed script library
	privilegeStore                  cfgconfig.ConfigStore                    // Issue #1670: controller-side script privilege metadata
	commandPublisher                *commands.Publisher                      // Issue #1319: fan-out config push to active stewards
	pushStore                       business.PushStore                       // Issue #1320: durable push-state persistence for HA failover
	commandStore                    business.CommandStore                    // Issue #3757: durable delivery-lifecycle outbox for steward-directed writes (ADR-031 Decision 2)
	tamperNotifier                  TamperStateNotifier                      // Issue #5667: sends the restored (unlocked) tamper state to a connected steward
	registry                        registry.Registry                        // Issue #1323: active steward connection registry
	mountPointValidator             MountPointValidator                      // Issue #1396: config source connection test
	configSourceSecretStore         secretsif.SecretStore                    // Issue #1396: secrets for config source validator
	configSourceRateLimits          sync.Map                                 // Issue #1396: per-tenant rate-limit counters
	pendingStore                    business.PendingRegistrationStore        // Issue #1696: durable pending-registration queue
	ipTrustStore                    business.IPTrustStore                    // Issue #1698: operator IP-trust management
	alertStore                      business.AlertStore                      // Issue #3266: alert acknowledge and silence
	runManager                      *controllerrun.Manager                   // Issue #1673: run/job/execution model
	runExecutionQueue               *script.ExecutionQueue                   // Issue #1673: queue for ad-hoc run synthesis
	trustedProxies                  []net.IPNet                              // Issue #1695: parsed from TrustedProxies config; XFF honored only when peer is in this list
	blobStore                       blob.BlobStore                           // Issue #1702: installer artifact storage
	signingRotationService          *service.SigningRotationService          // Issue #1816: signing cert rotation endpoint
	stewardSigningMigration         *service.StewardSigningMigrationService  // Issue #4797: steward signing-cert migration progress endpoint
	signingRetirementService        *service.SigningRetirementService        // Issue #4795: signing cert emergency revoke endpoint
	moduleCacheLister               resolution.CacheLister                   // Issue #1884: controller module cache for required_modules resolution
	moduleBundleResolver            resolution.BundleResolver                // Issue #1884: git source resolver for uncached modules
	moduleBundleApprover            resolution.BundleApprover                // Issue #1884: approval workflow for newly resolved modules
	moduleTrustStore                trust.TrustStore                         // Issue #1884: publisher trust store consulted during approval
	moduleBundleReviewer            resolution.BundleReviewer                // Issue #2728: human approve/reject for queued module bundles
	stewardBinaryTrustStore         trust.TrustStore                         // Issue #1944: overridable trust store for steward binary signature verification (injected in tests)
	testAutoApproveStewardBinaries  bool                                     // Issue #1948: when true, publish records an approval for the published bytes automatically (test-only, CFGMS_SEED_TEST_API_KEYS gate)
	upgradeStore                    business.UpgradeStore                    // Issue #1945: durable per-steward upgrade state; nil means dispatch is refused with 503
	stewardStore                    business.StewardStore                    // Issue #2096: durable fleet-registry store for device-ID refresh gate
	pendingRefreshStore             business.PendingRefreshStore             // Issue #2096: durable pending-refresh queue
	refreshPolicyStore              business.RefreshPolicyStore              // Issue #2096: per-tenant refresh policy
	auditStore                      business.AuditStore                      // Issue #2098: direct audit store for test-mode count endpoint
	nonceStore                      business.NonceStore                      // Issue #3755, ADR-031: durable registration-refresh nonce store (any-node)
	repair                          *repairDelivery                          // Issue #5726: signer, chain builder and sender of repair requests; nil disables repair
	popVerifier                     PoPVerifier                              // Issue #2096: injectable for revoked-before-PoP testing
	isolationEngine                 *tenantsecurity.TenantIsolationEngine    // Issue #2123: tenant isolation enforcement for scoped API keys
	stewardEventLoggingManager      *logging.LoggingManager                  // Issue #2139: dedicated sink for steward events; queried by handleGetStewardLogs (S6)
	sessionManager                  session.Manager                          // Issue #2232: admin session token issuance/revocation
	sessionCfg                      session.Config                           // Issue #2232: session lifecycle tunables (idle TTL, absolute cap, grace window)
	webSessionManager               session.Manager                          // Issue #2492: second session manager for browser cookie auth (ADR-018 §1,2)
	sessionKeyAlgs                  []string                                 // Issue #6648: device key algorithm allowlist (ADR-014 A1.5); empty = session.DefaultKeyAlgorithms; set once before the listener starts, read without a lock
	proofClock                      func() time.Time                         // Issue #6648: clock for the age of a session proof; nil = time.Now (tests inject one)
	cliSessionsRequireKey           bool                                     // Issue #6648: a cfg session is issued only to a request with a device key proof (ADR-014 A1.1, A1.3); true with SetDurableSessionStore; set once before the listener starts, read without a lock
	publicAPILeaf                   *x509.Certificate                        // Issue #6648: the public API certificate validated at Start; a session proof is accepted only for a host it covers (or the external_url host). Set once before the listener starts
	membershipStore                 cluster.MembershipStore                  // Issue #2283: cluster node membership (nil when cluster not configured)
	routingStore                    business.RoutingStore                    // Issue #3895: shared steward-routing table (ADR-031 Decision 3), consulted for the decommission drain-wait's target-node session count; nil falls back to the local registry
	decommissionTimeout             time.Duration                            // Issue #3895: how long the decommission drain-wait polls before forcing decommission; defaults to defaultDecommissionTimeout in NewServer, overridable in tests
	changes                         changegate.Gate                          // closed while the database is compacted (PauseChanges)
	clusterDraining                 atomic.Bool                              // Issue #2283: true after drain is initiated; causes /health to return 503
	batchJobStore                   business.BatchJobStore                   // Issue #2296: durable batch-job persistence
	batchJobExecutor                jobExecutor                              // Issue #2296: rolling-batch executor for fleet-wide updates
	rolloutStore                    business.RolloutStore                    // Issue #2340: durable rollout-orchestration-state persistence
	onRolloutSoak                   func(rolloutID string)                   // Issue #2340: test-only lifecycle hook; nil in production. Fired when runRollout enters a ring soak.
	onRolloutTerminal               func(rolloutID string)                   // Issue #2340: test-only lifecycle hook; nil in production. Fired after runRollout commits a terminal (completed/halted) store update.
	rolloutHaltChans                sync.Map                                 // Issue #3761: map[rolloutID string]chan struct{} — per-process fast-path halt signal; moved from a package-level var so two Server instances sharing one rolloutStore behave like two cluster nodes, not one shared process.
	rolloutHaltPollInterval         time.Duration                            // Issue #3761: how often runRollout re-reads the rollout record from rolloutStore during a ring soak to notice a halt persisted by a peer node; defaults to 5s in NewServer, overridable in tests.
	stopCleanup                     chan struct{}                            // signals startAPIKeyCleanup to exit
	cleanupDone                     chan struct{}                            // closed when cleanup goroutine exits
	closeOnce                       sync.Once                                // idempotent Close
	roleConfigStore                 cfgconfig.ConfigStore                    // Issue #2543: role-config storage under role-policies namespace
	hypervProfileConfigStore        cfgconfig.ConfigStore                    // Issue #3785: hyperv profile storage under hyperv-profiles namespace
	automationGrantStore            *AutomationGrantStore                    // ADR-036 section 3: authenticates cfgag_ grant credentials (nil: every grant credential is refused)
	contentApprovalStore            *ContentApprovalStore                    // Issue #5840: library approval modes (sole writer of the mode namespace)
	unattendedRolloutStore          *UnattendedRolloutStore                  // Issue #6065: unattended rollout cell setting (sole writer of its namespace)
	stewardBinaryApprovalStore      *StewardBinaryApprovalStore              // Issue #6053: steward binary approvals bound to the binary SHA-256 (sole writer of its namespace)
	tagStore                        *tagstore.Store                          // Issue #2545: steward tag store for tag: selector support
	softwareAuthenticatorTenants    map[string]struct{}                      // Issue #6140: controller.cfg tenant list (exact match); empty → off
	softwareAuthenticatorRootAgents bool                                     // Issue #6225: controller.cfg root_agent_accounts; false → off
	rootAgentX509OperatorProof      bool                                     // Issue #7215: controller.cfg root_agent_x509_operator_proof; false → a root agent's X.509 operator proof is refused
	rootAgentTPMRoots               *x509.CertPool                           // Issue #6227: controller.cfg root_agent_tpm_roots; nil → every root agent registration refused
	webAuthn                        *webauthn.WebAuthn                       // Issue #2782: WebAuthn RP instance; nil → endpoints return 503
	webAuthnSessions                sync.Map                                 // Issue #2782: pending registration sessions (non-ClusterMode only; ClusterMode uses NonceStore, Issue #4527); key=username, value=*webAuthnPendingSession
	webAuthnPresenceSessions        sync.Map                                 // Issue #2784: pending presence-assertion sessions; key=principalID, value=*webAuthnPendingSession
	presenceTokens                  sync.Map                                 // Issue #2784: short-lived single-use presence tokens; key=tokenHash, value=*presenceTokenRecord
	terminalTickets                 sync.Map                                 // Issue #5121: one-time terminal tickets; key=ticketHash, value=*terminalTicketRecord
	webAuthnElevateSessions         sync.Map                                 // Issue #2965: pending step-up elevation sessions; key=sessionID, value=*webAuthnElevateSession
	webAuthnElevateThrottle         sync.Map                                 // Issue #2965: per-session/per-IP failed elevation throttle; key="session:<id>"|"ip:<ip>", value=*elevateThrottleRecord
	operatorPayloadSignSessions     sync.Map                                 // Issue #3695: pending operator-payload sign ceremonies; key=sessionID, value=*operatorPayloadSignSession
	operatorPayloadSignThrottle     sync.Map                                 // Issue #3695: per-session/per-IP failed sign-ceremony throttle; key="session:<id>"|"ip:<ip>", value=*elevateThrottleRecord
	localRateCounts                 localRates                               // Issue #4628: node-local fallback of admitInWindow and addInWindow
	passkeyLoginSessions            sync.Map                                 // Issue #2993: pending passkey login ceremonies; key=ceremonyID, value=*passkeyLoginSession
	passkeyLoginThrottle            sync.Map                                 // Issue #2993: per-account/per-IP failed login throttle; key="account:<username>"|"ip:<ip>", value=*elevateThrottleRecord
	passkeyEnrollSessions           sync.Map                                 // Issue #2966: first-passkey enrollment ceremonies; key=tokenHash, value=*webAuthnPendingSession
	passkeyEnrollKeySessions        sync.Map                                 // Epic #6825: approved-key enrollment ceremonies; key=enrollKeyCeremonyID(username, credID, nonce), value=*webAuthnPendingSession
	passkeyEnrollKeyPending         atomic.Int64                             // Epic #6825: count of pending passkeyEnrollKeySessions entries; enforces the begin cap
	passkeyEnrollKeySessionCap      int                                      // Epic #6825: pending enroll-key cap; 0 means maxPendingEnrollKeySessions (tests shrink it)
	passkeyEnrollKeyPendingByAcct   sync.Map                                 // Epic #6825: per-account pending enroll-key count; key=account ID, value=*atomic.Int64
	passkeyLoginPending             atomic.Int64                             // Issue #4572: count of pending passkeyLoginSessions entries; enforces the begin cap
	passkeyLoginSessionCap          int                                      // Issue #4572: pending passkey login cap; 0 means maxPendingPasskeyLoginSessions (tests shrink it)
	passkeyLoginPendingByClient     sync.Map                                 // Issue #4572: per-client pending passkey login count; key=clientIPKey, value=*atomic.Int64
	passkeyLoginSessionClientCap    int                                      // Issue #4572: per-client pending cap; 0 means maxPendingPasskeyLoginSessionsPerClient (tests shrink it)
	passkeyLoginBeginWindowOverride time.Duration                            // Issue #6519: ClusterMode begin-count window; 0 means passkeyLoginBeginWindow (tests shrink it)
	stopWebAuthnCeremonySweep       chan struct{}                            // Issue #4572: signals the WebAuthn ceremony expiry sweep to exit
	webAuthnCeremonySweepDone       chan struct{}                            // Issue #4572: closed when the WebAuthn ceremony sweep goroutine exits
	telemetryHandler                http.Handler                             // Issue #2765: telemetry fan-out WebSocket handler
	egConfigstoreWriter             egConfigstoreIngestor                    // Issue #2879: desired-state entity-graph internal writer (nil = disabled)
	egProvider                      egReadProvider                           // Issue #2880: entity graph read API
	credentialStore                 initialcreds.CredentialStore             // Issue #5559: one-time initial-password reveal (nil when unwired)
	credentialClock                 func() time.Time                         // tests only: clock for the reveal API (nil = time.Now)
	repairClock                     func() time.Time                         // tests only: clock for the repair guard windows (nil = time.Now)
	directoryMembership             directory.MembershipStore                // Issue #5557: durable directory membership (nil when unwired)
	egWriter                        egWriteProvider                          // Issue #3374: operator edge assertion write path
	terminalHandler                 http.Handler                             // Issue #2761: terminal WebSocket relay handler
	tenantStore                     business.TenantStore                     // Issue #2839: tenant hierarchy for per-tenant assurance resolution
	assurancePolicyStore            business.AssurancePolicyStore            // Issue #2839: per-tenant assurance-policy overrides
	blastRadiusPolicyStore          business.BlastRadiusPolicyStore          // Issue #3698: per-tenant operator-payload blast-radius overrides
	tenantCrossingStore             business.TenantCrossingStore             // ADR-025 Decision 2: tenant-crossing grants and break-glass
	crossingGrantUseSeen            sync.Map                                 // principal|grant -> struct{}: grant-use audit dedup hint (tenantReadScope)
	casesStore                      business.CaseStore                       // Issue #3605: cockpit investigation case CRUD
	egWatchProv                     egWatchProvider                          // Issue #3613: cockpit Watch cursor fan-out to browser WebSocket
	watchPongWait                   time.Duration                            // Issue #3613: cockpit watch keepalive window; 0 = defaultWatchPongWait
	watchPingInterval               time.Duration                            // Issue #3613: cockpit watch ping cadence; 0 = defaultWatchPingInterval
	absentCapabilities              []interfaces.AbsentCapability            // Issue #3409: declared-optional capabilities absent in this deployment
	osqueryDispatcher               stewardOsqueryDispatcher                 // Issue #3569: controller-side dispatch to steward OsqueryQuery streams
	osqueryQuestions                atomic.Int32                             // live osquery requests on this node now, at most maxLiveOsqueryQuestions
	rawQuestions                    stewardosquery.RawPlaces                 // raw queries on this node now, which also hold a place of osqueryQuestions
	storedQuestions                 atomic.Int32                             // questions that read stored facts on this node now, at most maxStoredQuestions
	enrolmentTokenMintLimiter       *sourceRateLimiter                       // Issue #3717: per-source rate limit on enrolment-token mint
	credentialRequestLodgeLimiter   *sourceRateLimiter                       // Issue #3717: per-source rate limit on credential-request lodge
	stopCredentialRequestSweep      chan struct{}                            // Issue #3717: signals runCredentialRequestExpirySweep to exit
	credentialRequestSweepDone      chan struct{}                            // Issue #3717: closed when the sweep goroutine exits
	stopTenantCrossingExpirySweep   chan struct{}                            // Issue #4874: signals the tenant-crossing expiry sweep goroutine to exit
	tenantCrossingExpirySweepDone   chan struct{}                            // Issue #4874: closed when the tenant-crossing expiry sweep goroutine exits
	tenantCrossingExpirySweepLease  lease.SingletonJob                       // Issue #4874: cluster-singleton claim for the tenant-crossing expiry sweep
	credentialRequestSweepLease     lease.SingletonJob                       // ADR-031 Decision 4: cluster-singleton claim for the credential-request/enrolment-token expiry sweep
	credentialRequestCollectLimiter *sourceRateLimiter                       // Issue #3719: per-source rate limit on credential-request collect
	certBindingLastUsedThrottle     sync.Map                                 // Issue #3715: serial -> last recording-attempt time; coalesces last-used persistence writes
	tamperNotify                    tamperNotifyState                        // Issue #5652: per-steward tamper notification cooldown (node-local)
	lockedAdmission                 lockedAdmissionState                     // Issue #5671: per-token cap and notification window for broken-trust admissions
	crossingNotifyWG                sync.WaitGroup                           // Issue #4713: tracks in-flight break-glass announcement goroutines so Close() can wait for them before the audit manager stops
	shutdownCtx                     context.Context                          // Issue #6326: parent of every detached store-touching goroutine (cert-binding persists, API-key index scans); cancelled at the start of teardown so Close() bounds them
	shutdownCancel                  context.CancelFunc                       // Issue #6326: cancels shutdownCtx; nil on *Server literals built without New()
	stewardCertificatesPending      atomic.Bool                              // true while recordLocalCertificates has not recorded every steward certificate of this node
	stewardCertificatesWG           sync.WaitGroup                           // tracks recordLocalCertificates so Close() can wait for it before secretStore.Close()
	certBindingLastUsedWG           sync.WaitGroup                           // Issue #3715: tracks in-flight recordCertBindingUse goroutines so Close() can wait for them before secretStore.Close()
	grantRunEndWG                   sync.WaitGroup                           // tracks grant trigger run-end goroutines (grantFireStarter.StartRun) so Close() can wait for them
	grantRunEndMu                   sync.Mutex                               // guards grantRunEndClosed and orders every grantRunEndWG.Add before Close's Wait
	grantRunEndClosed               bool                                     // set when Close begins, before it waits on grantRunEndWG; no run-end goroutine is counted after it
	configDeliveryWG                sync.WaitGroup                           // tracks background config-delivery fan-outs (tenant-level launcher declarations) so Close() can wait for them
	onCertBindingLastUsedPersisted  func(username, serial string, err error) // Issue #3715: test-only lifecycle hook; nil in production. Fired after each async last-used persist attempt (success or failure).
	cliLoginLodgeLimiter            *sourceRateLimiter                       // Issue #3721: per-source rate limit on cli-login lodge
	cliLoginCollectLimiter          *sourceRateLimiter                       // Issue #3721: per-source rate limit on cli-login collect
	stopCliLoginSweep               chan struct{}                            // Issue #3721: signals the cli-login expiry sweep to exit
	cliLoginSweepDone               chan struct{}                            // Issue #3721: closed when the cli-login sweep goroutine exits
	cliLoginSweepLease              lease.SingletonJob                       // ADR-031 Decision 4: cluster-singleton claim for the cli-login expiry sweep
	cliPresenceLodgeLimiter         *sourceRateLimiter                       // Issue #4287: per-source rate limit on cli-presence lodge
	cliPresenceCollectLimiter       *sourceRateLimiter                       // Issue #4287: per-source rate limit on cli-presence collect
	registrationRefreshLimiter      *sourceRateLimiter                       // Issue #4532: per-source rate limit on the registration-refresh handshake
	stewardRemovalReportLimiter     *sourceRateLimiter                       // per-source rate limit on the report of an agent removal
	stopCliPresenceSweep            chan struct{}                            // Issue #4287: signals the cli-presence expiry sweep to exit
	cliPresenceSweepDone            chan struct{}                            // Issue #4287: closed when the cli-presence sweep goroutine exits
	cliPresenceSweepLease           lease.SingletonJob                       // ADR-031 Decision 4: cluster-singleton claim for the cli-presence expiry sweep

	agentRemovals *agentremoval.Service // removal of the agent from a steward's device; guarded by mu

	// Listeners retained so Close can shut them regardless of whether their serve
	// goroutine has reached Serve yet: http.Server.Shutdown closes only listeners
	// it already tracks, and tracking begins inside Serve. A Start followed
	// promptly by a Close would otherwise leak a bound socket — fatal for the
	// metrics listener, which binds a fixed port and cannot silently rebind.
	publicTLSListener   net.Listener
	metricsTLSListener  net.Listener
	internalTLSListener net.Listener
}

// SetDraining implements cluster.DrainHealthRegistrar. When draining is true,
// GET /api/v1/health returns HTTP 503 so the load balancer stops routing new
// steward connections to this node. Called by cluster.Drain() after setting the
// membership state; safe to call concurrently with handleHealth.
func (s *Server) SetDraining(draining bool) {
	s.clusterDraining.Store(draining)
}

// SetAbsentCapabilities stores the declared-optional capabilities that are absent
// in this deployment. Call once at composition time; the value is served verbatim
// by GET /api/v1/ha/status (Issue #3409). Thread-safe.
func (s *Server) SetAbsentCapabilities(caps []interfaces.AbsentCapability) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.absentCapabilities = caps
}

// SetOsqueryDispatcher wires the steward-side osquery dispatch interface (Issue #3569).
// When nil (default), a question that asks a device over POST /api/v1/query or
// POST /api/v1/query/raw returns 503. Call after New() and before Start(). The dispatcher is implemented by *osquery.OsqueryHandler, which
// registers connected steward streams via its HandleGRPC method.
func (s *Server) SetOsqueryDispatcher(d stewardOsqueryDispatcher) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.osqueryDispatcher = d
}

// APIKey represents an API key for external authentication
type APIKey struct {
	ID          string     `json:"id"`
	Key         string     `json:"key"`
	Name        string     `json:"name"`
	Permissions []string   `json:"permissions"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	TenantID    string     `json:"tenant_id"`
	// Kind is the key's durable credential kind, read from its secret-store record
	// (Issue #6066). Empty for an ordinary key; see isRolloutCredential.
	Kind string `json:"-"`
	// RoleID is the role ID the key was minted with, read from its secret-store record.
	// It is a label for the fixed permission set copied onto the key, not an RBAC role
	// assignment, and never an input to authorization. Empty for a key minted with a
	// plain permission list.
	RoleID string `json:"-"`

	// recordRef names the durable secret-store record this cache entry mirrors: the
	// record's key (the SHA-256 of the API key) within TenantID. Every key minted by
	// mintAPIKey, and every key lazy-loaded by loadKeyEntryFromStore, carries one, and
	// authenticateMiddleware re-validates such entries against the store (Issue #4574).
	// Empty only for the env-gated test keys seeded in New, which have no durable
	// record to revoke.
	recordRef string
	// validatedAt is when this entry was last confirmed present in the secret store.
	validatedAt time.Time
}

// apiKeyRevalidateInterval bounds how long a cached, store-backed API key is
// trusted before authenticateMiddleware re-reads its record from the secret store
// (Issue #4574). The store is the source of truth: a key deleted on another
// controller node stops authenticating here at most this long after the delete.
// The node that serves the delete evicts its own cache entry immediately.
const apiKeyRevalidateInterval = 30 * time.Second

// apiKeyMaxStaleness is the hard ceiling on serving a cached API key whose
// re-validation failed because the store was unavailable (Issue #4574). A record that
// is gone, expired, or cannot be decrypted is not an outage and is never covered by it.
//
// Failing closed on the first transient store error would lock every API-key
// client out of every node for the length of any storage blip; serving
// indefinitely would let a revoked key outlive its revocation for as long as this
// node cannot reach the store. The compromise: while the last successful
// validation is younger than this bound the cached entry keeps serving (and every
// request retries the store); once it is older, the request is refused until the
// store answers again. A not-found, expired or undecryptable record is never treated
// as transient — it evicts the entry and rejects the request at once.
const apiKeyMaxStaleness = 2 * time.Minute

// ServerConfig contains configuration for the REST API server
type ServerConfig struct {
	ListenAddr string
	TLSEnabled bool
	CertFile   string
	KeyFile    string
}

// CORSConfig contains CORS configuration for the API server
type CORSConfig struct {
	AllowedOrigins []string
}

// New creates a new REST API server instance
func New(
	cfg *config.Config,
	logger logging.Logger,
	controllerService *service.ControllerService,
	configService *service.ConfigurationServiceV2,
	certProvisioningService *service.CertificateProvisioningService,
	rbacService *service.RBACService,
	certManager *cert.Manager,
	tenantManager *tenant.Manager,
	rbacManager *rbac.Manager,
	systemMonitor *monitoring.SystemMonitor,
	haManager *ha.Manager,
	registrationTokenStore registration.Store,
	signerCertSerial string, // Story #378: Serial of cert used for config signing
	healthCollector *health.Collector, // Story #417: CFGMS health monitoring
	auditManager *audit.Manager, // Issue #775: registration audit events
	commandPublisher *commands.Publisher, // Issue #1319: fan-out config push to active stewards
	pushStore business.PushStore, // Issue #1320: durable push-state persistence for HA failover
	blobStore blob.BlobStore, // Issue #1702: installer artifact storage
	healthAlertManager health.AlertManager, // Issue #4208: reused from server.go's health.NewAlertManager instance
	healthTraceManager health.TraceManager, // Issue #4208: reused from server.go's health.NewTraceManager instance
) (*Server, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config cannot be nil")
	}

	healthDetailHandler := newHealthDetailHandler(healthCollector, healthAlertManager, healthTraceManager)

	// M-AUTH-1: Initialize central secrets provider for API key storage
	secretStore, err := NewSecretStore(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize secret store: %w", err)
	}

	leases, err := newExpirySweepLeases(haManager, logger)
	if err != nil {
		return nil, err
	}

	trustedProxies := parseTrustedProxies(cfg, logger)

	// Issue #6326: cancelled at the start of teardown (see Server.Close).
	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())

	server := &Server{
		cfg:                     cfg,
		logger:                  logger,
		controllerService:       controllerService,
		configService:           configService,
		certProvisioningService: certProvisioningService,
		rbacService:             rbacService,
		certManager:             certManager,
		tenantManager:           tenantManager,
		rbacManager:             rbacManager,
		systemMonitor:           systemMonitor,
		healthCollector:         healthCollector,
		healthDetailHandler:     healthDetailHandler, // Issue #4208
		haManager:               haManager,
		registrationTokenStore:  registrationTokenStore,
		signerCertSerial:        signerCertSerial,         // Story #378: For registration handler
		keyCache:                make(map[string]*APIKey), // In-memory cache
		apiKeyIdx:               newAPIKeyIndex(),         // Issue #4574: API-key hash → tenant locator
		secretStore:             secretStore,              // M-AUTH-1: Central secrets provider
		approvalHook:            &IPTrustApprovalHook{},   // Issue #1695: nil store → fail-closed (quarantine all)
		trustedProxies:          trustedProxies,           // Issue #1695: parsed from TrustedProxies config
		auditManager:            auditManager,             // Issue #775: registration audit events
		commandPublisher:        commandPublisher,         // Issue #1319: fan-out config push to active stewards
		pushStore:               pushStore,                // Issue #1320: durable push-state persistence for HA failover
		blobStore:               blobStore,                // Issue #1702: installer artifact storage
		publicDownloadGuard:     newPublicDownloadGuard(defaultPublicDownloadGuardConfig()),
		publicDownloadCache:     newPublicDownloadCache(),
		stewardBinaryDownloads:  newStewardBinaryDownloadLimiter(stewardBinaryDownloadMaxPerSteward, cfg.StewardBinaryDownload.GetMaxConcurrent()),
		popVerifier:             defaultPoPVerifier{},    // Issue #2096: default PoP verifier; override in tests
		sessionCfg:              session.DefaultConfig(), // Issue #2232: ADR-014 session lifecycle tunables
		stopCleanup:             make(chan struct{}),
		cleanupDone:             make(chan struct{}),
		shutdownCtx:             shutdownCtx,
		shutdownCancel:          shutdownCancel,
		// Issue #3717: per-source rate limits on enrolment-token mint and credential-request
		// lodge. Limits are deliberately generous (mint is an occasional admin action; lodge
		// is a one-shot per enrolling machine) — they exist to bound abuse, not normal use.
		enrolmentTokenMintLimiter:     newSourceRateLimiter(10, time.Minute),
		credentialRequestLodgeLimiter: newSourceRateLimiter(20, time.Minute),
		stopCredentialRequestSweep:    make(chan struct{}),
		credentialRequestSweepDone:    make(chan struct{}),
		credentialRequestSweepLease:   leases.credentialRequest,
		payloadDigester:               controllerrun.NewPayloadDigester(secretStore, logger),

		stopTenantCrossingExpirySweep:  make(chan struct{}),
		tenantCrossingExpirySweepDone:  make(chan struct{}),
		tenantCrossingExpirySweepLease: leases.tenantCrossing,
		// Issue #3719: collect is polled by a waiting machine, so its budget is more
		// generous than lodge's one-shot allowance.
		credentialRequestCollectLimiter: newSourceRateLimiter(30, time.Minute),
		// Issue #3721: per-source rate limits on cli-login lodge and collect, mirroring
		// the credential-request lodge/collect budgets.
		cliLoginLodgeLimiter:   newSourceRateLimiter(20, time.Minute),
		cliLoginCollectLimiter: newSourceRateLimiter(30, time.Minute),
		stopCliLoginSweep:      make(chan struct{}),
		cliLoginSweepDone:      make(chan struct{}),
		cliLoginSweepLease:     leases.cliLogin,
		// Issue #4287: per-source rate limits on cli-presence lodge and collect,
		// mirroring the cli-login lodge/collect budgets — both routes are
		// authenticated here, but a compromised low-privilege credential is still
		// bounded from hammering either one.
		cliPresenceLodgeLimiter:   newSourceRateLimiter(20, time.Minute),
		cliPresenceCollectLimiter: newSourceRateLimiter(30, time.Minute),
		// Issue #4532: challenge + complete/claim per re-admission. Generous
		// because many stewards at one site share a NAT address and re-admit
		// together after an outage; it bounds abuse, not a site's recovery.
		registrationRefreshLimiter: newSourceRateLimiter(240, time.Minute),
		// A report refused by the budget (429) can be sent again.
		stewardRemovalReportLimiter: newSourceRateLimiter(240, time.Minute),
		stopCliPresenceSweep:        make(chan struct{}),
		cliPresenceSweepDone:        make(chan struct{}),
		cliPresenceSweepLease:       leases.cliPresence,
		// Issue #4572: in-memory WebAuthn ceremony/throttle expiry sweep.
		stopWebAuthnCeremonySweep: make(chan struct{}),
		webAuthnCeremonySweepDone: make(chan struct{}),
		// Issue #3761: default poll interval for runRollout to notice a halt persisted
		// by a peer node during a ring soak; tests shrink this for determinism.
		rolloutHaltPollInterval: defaultRolloutHaltPollInterval,
		// Issue #3895: default decommission drain-wait timeout; tests shrink this for
		// determinism.
		decommissionTimeout: defaultDecommissionTimeout,
	}

	// Issue #4346: wire the certificate provisioning service's cross-tenant
	// containment check to the same authoritative steward registry this
	// server itself resolves ownership from. Service-layer defense-in-depth
	// alongside handleProvisionCertificate's own containment check (Issue
	// #4334) — several service-layer callers can exist beyond that one handler.
	if certProvisioningService != nil && controllerService != nil {
		certProvisioningService.SetTenantResolver(controllerService)
	}

	server.authDefense = newServerAuthDefense(server, logger)

	// Configure CORS settings (H-AUTH-3)
	server.configureCORS()

	// Initialize router with middleware
	server.setupRouter()

	// Issue #5416: a stale presence exemption must fail construction.
	if err := server.validatePresenceExemptRoutes(); err != nil {
		return nil, err
	}

	server.loadAPIKeysAndScan()

	// Certificates issued before records existed become known to every node here.
	server.recordLocalCertificates()

	server.seedTestAPIKeys()

	// M-AUTH-1: Do NOT generate default API keys (security anti-pattern)
	// API keys must be explicitly created by administrators

	// ADR-031 Decision 3, Issue #3764: one cluster-safe-by-construction fleet
	// source for every consumer. Retires the Issue #603/#3495 node-local vs.
	// cluster-wide split — dispatch through pkg/controlplane/internaldelivery's
	// ClusterAwareSender (wired in cluster mode) resolves node locality itself,
	// so a fleet-wide steward list is no longer unsafe to dispatch against.
	server.fleetQuery = fleet.NewMemoryQuery(&controllerServiceAdapter{svc: controllerService})

	registerSaveDeployFanout(configService, controllerService, commandPublisher, logger)

	// Issue #4710: build the email notifier from config plus the stored credential.
	server.initEmailNotifier(context.Background())

	server.startExpirySweeps()

	return server, nil
}

// newHealthDetailHandler builds the detailed-health handler (Issue #4208).
// health.NewHandler's methods (detailed health, metrics, alerts, traces) existed
// and were unit-tested but had no caller outside their own package. Constructed
// only when all three dependencies are present — some lightweight test servers
// intentionally omit them, in which case the /api/v1/health/... detail routes are
// simply not registered (registerHealthDetailRoutes).
func newHealthDetailHandler(collector *health.Collector, alerts health.AlertManager, traces health.TraceManager) *health.Handler {
	if collector != nil && alerts != nil && traces != nil {
		return health.NewHandler(collector, alerts, traces)
	}
	return nil
}

// expirySweepLeases holds the cluster-singleton lease claim of each expiry sweep.
type expirySweepLeases struct {
	tenantCrossing    lease.SingletonJob
	credentialRequest lease.SingletonJob
	cliLogin          lease.SingletonJob
	cliPresence       lease.SingletonJob
}

// newExpirySweepLeases builds the lease claims for the expiry sweeps.
//
// ADR-031 Decision 4: cluster-singleton lease claims for the expiry
// sweeps. NewBackgroundLoopLease is nil-receiver-safe — a nil
// haManager (OSS single-node) yields a SingletonJob that always runs,
// matching this sweep's pre-#3762 unconditional behavior.
func newExpirySweepLeases(haManager *ha.Manager, logger logging.Logger) (expirySweepLeases, error) {
	var leases expirySweepLeases
	var err error
	leases.tenantCrossing, err = haManager.NewBackgroundLoopLease("controller-tenant-crossing-expiry", logger)
	if err != nil {
		return leases, fmt.Errorf("failed to create tenant-crossing expiry sweep lease: %w", err)
	}
	leases.credentialRequest, err = haManager.NewBackgroundLoopLease("controller-credential-request-expiry", logger)
	if err != nil {
		return leases, fmt.Errorf("failed to construct credential-request expiry lease job: %w", err)
	}
	leases.cliLogin, err = haManager.NewBackgroundLoopLease("controller-cli-login-request-expiry", logger)
	if err != nil {
		return leases, fmt.Errorf("failed to construct cli-login expiry lease job: %w", err)
	}
	leases.cliPresence, err = haManager.NewBackgroundLoopLease("controller-cli-presence-request-expiry", logger)
	if err != nil {
		return leases, fmt.Errorf("failed to construct cli-presence expiry lease job: %w", err)
	}
	return leases, nil
}

// parseTrustedProxies parses the TrustedProxies CIDRs once at startup so
// per-request extractSourceIP calls never parse strings (Issue #1695).
func parseTrustedProxies(cfg *config.Config, logger logging.Logger) []net.IPNet {
	var trustedProxies []net.IPNet
	if cfg.Registration == nil {
		return trustedProxies
	}
	for _, cidr := range cfg.Registration.TrustedProxies {
		_, ipNet, parseErr := net.ParseCIDR(cidr)
		if parseErr != nil {
			logger.Warn("Invalid trusted_proxy CIDR, skipping",
				"cidr", logging.SanitizeLogValue(cidr), "error", parseErr)
			continue
		}
		trustedProxies = append(trustedProxies, *ipNet)
	}
	return trustedProxies
}

// newServerAuthDefense builds the three-tier auth defense system (Story #380).
func newServerAuthDefense(server *Server, logger logging.Logger) *authdefense.AuthDefenseSystem {
	return authdefense.New(
		authdefense.DefaultConfig(),
		logger,
		// Issue #4573: key Tier-1 per-IP limiting on the trusted-proxy-aware,
		// IPv6-/64-normalised client address shared with every per-IP throttle.
		authdefense.WithIPExtractor(serverIPExtractor{s: server}),
		authdefense.WithTenantExtractor(func(r *http.Request) string {
			if tid, ok := r.Context().Value(ctxkeys.TenantID).(string); ok {
				return tid
			}
			return ""
		}),
	)
}

// loadAPIKeysAndScan loads the persisted API keys, runs the startup scans over them
// and over stored accounts, and gives stored accounts their RBAC subjects. Every failure is logged and construction
// continues.
func (s *Server) loadAPIKeysAndScan() {
	// M-AUTH-1: Load existing API keys from secret store
	if err := s.loadAPIKeysFromStore(); err != nil {
		s.logger.Warn("Failed to load API keys from store", "error", logging.SanitizeLogValue(err.Error()))
	}

	// Issue #2226: Scan for API keys holding Tier-3 permissions so operators can revoke them.
	if err := s.scanAPIKeysForPrivilegedAccess(context.Background()); err != nil {
		s.logger.Warn("Startup scan for privileged API keys failed; continuing", "error", err)
	}

	// Issue #3574: Scan for accounts whose stored permissions contain IDs that
	// isKnownPermission no longer recognizes (stale grants after the permission-ID
	// rename in #3574). Those grants match nothing hasPermission will honor; this
	// log makes the break observable to operators instead of silently denying requests.
	if err := s.scanAccountsForStalePermissions(context.Background()); err != nil {
		s.logger.Warn("Startup scan for accounts with stale permissions failed; continuing", "error", err)
	}

	// Accounts stored before they had an RBAC subject get one, so that roles can be
	// assigned to them.
	s.ensureStoredAccountSubjects(context.Background())
}

// seedTestAPIKeys seeds test API keys only when explicitly requested via environment variable.
// Never runs in production — must be set deliberately in test environments.
func (s *Server) seedTestAPIKeys() {
	if os.Getenv("CFGMS_SEED_TEST_API_KEYS") != "1" {
		return
	}
	s.seedRegionAPIKeys()
	s.seedInstallerAPIKey()
	s.seedUpgradeTestAPIKey()
	s.seedAutomationGrantReaderAPIKey()
	s.seedTestStewardPublisher()
}

func (s *Server) seedRegionAPIKeys() {
	for _, envVar := range []string{"CFGMS_API_KEY_EAST", "CFGMS_API_KEY_CENTRAL", "CFGMS_API_KEY_WEST"} {
		if keyVal := os.Getenv(envVar); keyVal != "" {
			s.keyCache[keyVal] = &APIKey{ //nolint:gosec // test-only seeding, env-gated
				// Named: handlers that record the actor refuse a principal
				// without an ID (requireActingPrincipal).
				ID:  "seeded-" + strings.ToLower(strings.TrimPrefix(envVar, "CFGMS_API_KEY_")) + "-key",
				Key: keyVal,
				// The ha:read-* grants let test/integration/ha observe the
				// cluster it just started. Every HA route is permission-gated
				// (routes_ha.go), so without them the suite's polling helpers
				// read 403 bodies as "no leader" and "empty node ID" and fail
				// with assertion messages that never mention authorization.
				//
				// steward:read-dna and config:push cover the other endpoints
				// that suite calls: GET /stewards/{id}/dna for the config hash
				// and POST /config/push for configuration continuity.
				// workflow:write lets it create the workflows that it executes.
				Permissions: []string{
					"steward:read", "steward:read-dna", "steward:auth-refresh",
					"config:push",
					"workflow:execute", "workflow:read", "workflow:write",
					"ha:read-status", "ha:read-cluster", "ha:read-leader", "ha:read-nodes",
				},
				// Steward lookups are tenant-scoped. These keys exist to observe
				// the stewards started by the HA compose profile, which register
				// with the seeded "integration_reusable" token and therefore land
				// in test-tenant-integration (features/controller/server.Server,
				// CFGMS_SEED_TEST_TOKENS block). Scoping the keys to "default"
				// put them in a tenant containing no stewards at all, so
				// GET /api/v1/stewards/{id} answered STEWARD_NOT_FOUND for a
				// steward that had registered successfully seconds earlier.
				TenantID: "test-tenant-integration",
			}
		}
	}
}

// seedInstallerAPIKey seeds the Issue #1709 installer key. It is separate from the
// EAST/CENTRAL/WEST keys because it requires different permissions and must upload under the root
// tenant, whose artifacts the public download endpoint serves. The root tenant
// is resolved by position (Issue #4667), as the download resolves it. When
// none resolves the key is not seeded (Issue #4673).
func (s *Server) seedInstallerAPIKey() {
	keyVal := os.Getenv("CFGMS_API_KEY_INSTALLER")
	if keyVal == "" {
		return
	}
	installerTenant := s.rootTenantID(context.Background())
	if installerTenant == "" {
		s.logger.Warn("CFGMS_API_KEY_INSTALLER not seeded: no root tenant resolved")
		return
	}
	s.keyCache[keyVal] = &APIKey{ //nolint:gosec // test-only seeding, env-gated
		ID:          "seeded-installer-key",
		Key:         keyVal,
		Permissions: []string{"installer:upload", "installer:read", "installer:delete", "steward:list"},
		TenantID:    installerTenant,
	}
}

// seedUpgradeTestAPIKey seeds the Issue #1948 upgrade test key — publishes + dispatches under the
// fleet-child-a tenant so E2E upgrade tests target real fleet stewards without requiring a
// manual API key creation step in every test run.
func (s *Server) seedUpgradeTestAPIKey() {
	keyVal := os.Getenv("CFGMS_API_KEY_UPGRADE_TEST")
	if keyVal == "" {
		return
	}
	s.keyCache[keyVal] = &APIKey{ //nolint:gosec // test-only seeding, env-gated
		ID:          "seeded-upgrade-test-key",
		Key:         keyVal,
		Permissions: []string{"installer:publish:steward", "installer:dispatch:steward", "installer:read"},
		TenantID:    "fleet-root/fleet-child-a",
	}
}

// seedAutomationGrantReaderAPIKey seeds a key that can list automation grants, so a
// test that builds the controller through its production constructor has a principal
// for the grant routes (Issue #6394). It is named, because the grant handlers refuse a
// principal without an ID, and tenant-scoped to CFGMS_API_KEY_GRANT_READER_TENANT.
// Creating or revoking a grant takes Strong assurance, which no API key holds.
func (s *Server) seedAutomationGrantReaderAPIKey() {
	keyVal := os.Getenv("CFGMS_API_KEY_GRANT_READER")
	tenant := os.Getenv("CFGMS_API_KEY_GRANT_READER_TENANT")
	if keyVal == "" || tenant == "" {
		return
	}
	s.keyCache[keyVal] = &APIKey{ //nolint:gosec // test-only seeding, env-gated
		ID:          "seeded-grant-reader-key",
		Key:         keyVal,
		Permissions: []string{"automation-grant:read"},
		TenantID:    tenant,
	}
}

// seedTestStewardPublisher overrides the steward binary trust store with a test Ed25519 key
// and enables auto-approval so published binaries can be dispatched immediately (Issue #1948).
// Both are only active when CFGMS_SEED_TEST_API_KEYS=1 — never in production.
func (s *Server) seedTestStewardPublisher() {
	pubKeyBase64 := os.Getenv("CFGMS_TEST_STEWARD_PUBLISHER_KEY")
	if pubKeyBase64 == "" {
		return
	}
	pubKeyBytes, decErr := base64.StdEncoding.DecodeString(pubKeyBase64)
	if decErr != nil || len(pubKeyBytes) != ed25519.PublicKeySize {
		return
	}
	testTrust := trust.NewInMemoryTrustStore()
	_ = testTrust.AddPublisher(trust.PublisherIdentity{
		Name:      "cfgms",
		PublicKey: pubKeyBytes,
		Algorithm: "ed25519",
	})
	s.stewardBinaryTrustStore = testTrust
	s.testAutoApproveStewardBinaries = true
	s.logger.Info("Test mode: steward binary trust store overridden with test key; auto-approve enabled (Issue #1948)")
}

// registerSaveDeployFanout registers the save=deploy fanout callback (Issue #1521): every
// successful SetConfiguration automatically distributes to all active stewards of the
// affected tenant. Registered only when both the config service and the command publisher
// are present.
func registerSaveDeployFanout(configService *service.ConfigurationServiceV2, controllerService *service.ControllerService, commandPublisher *commands.Publisher, logger logging.Logger) {
	if configService == nil || commandPublisher == nil {
		return
	}
	configService.RegisterFanoutCallback(func(ctx context.Context, tenantID, cfgID string) {
		cfg := &push.StewardConfiguration{
			ConfigID:  cfgID,
			TenantID:  tenantID,
			Version:   fmt.Sprintf("%d", time.Now().UnixNano()),
			AppliedAt: time.Now().UTC(),
			Source:    "save-deploy",
		}
		// Fleet-wide read filtered to tenantID below; system-internal, since a
		// save=deploy fanout has no caller of its own (Issue #4665).
		allStewards := controllerService.ListFleetStewards(ctxkeys.WithSystem(ctx))
		var tenantStewards []*service.StewardInfo
		for _, st := range allStewards {
			if st.TenantID == tenantID {
				tenantStewards = append(tenantStewards, st)
			}
		}
		// #nosec G118 -- save-deploy fan-out is an explicitly asynchronous,
		// tenant-bounded callback and publisher operations enforce deadlines.
		go func() {
			result := push.Fanout(context.Background(), cfg, tenantStewards, commandPublisher, logger)
			logger.Info("Save=deploy fan-out complete",
				"tenant_id", logging.SanitizeLogValue(tenantID),
				"cfg_id", logging.SanitizeLogValue(cfgID),
				"succeeded", len(result.Succeeded),
				"failed", len(result.Failed))
		}()
	})
	logger.Info("Save=deploy fanout callback registered on config service")
}

// startExpirySweeps starts the background goroutines New owns.
func (s *Server) startExpirySweeps() {
	// Start background cleanup for expired API keys
	s.startAPIKeyCleanup()

	// Issue #3717: background sweep for expired enrolment tokens and pending
	// credential requests — reaped on a timer, not only lazily on read.
	s.startCredentialRequestSweep()

	// Issue #4874: records the expired crossing meta-log entry once per crossing.
	s.startTenantCrossingExpirySweep()

	// Issue #3721: background sweep for expired cli-login requests — reaped on a
	// timer, not only lazily on read, so an "expiry" audit event fires even when
	// nobody is actively polling collect.
	s.startCliLoginRequestSweep()

	// Issue #4287: background sweep for expired cli-presence requests, mirroring the
	// cli-login sweep above.
	s.startCliPresenceRequestSweep()

	// Issue #4572: background sweep for expired in-memory WebAuthn ceremony and
	// throttle entries, so an abandoned ceremony does not stay resident forever.
	s.startWebAuthnCeremonySweep()
}

// controllerServiceAdapter adapts *service.ControllerService to fleet.StewardProvider.
// Population source is ListFleetStewards (ADR-031 Decision 3, Issue #3764): the single
// cluster-safe-by-construction fleet source, replacing the former node-local
// controllerServiceAdapter / cluster-wide clusterServiceAdapter split (Issue #603, #3495).
// Dispatching to any steward this adapter returns is safe regardless of which controller
// node currently holds its connection — see ListFleetStewards's doc comment.
type controllerServiceAdapter struct {
	svc *service.ControllerService
}

func (a *controllerServiceAdapter) GetAllStewards() []fleet.StewardData {
	// System-internal (ctxkeys.WithSystem, Issue #4665): tenant scoping is applied
	// downstream by MemoryQuery.Search via Filter.TenantSubtree/TenantID, not at
	// the provider level, and a bare context would be refused.
	return stewardFleetData(a.svc.ListFleetStewards(ctxkeys.WithSystem(context.Background())))
}

// GetStewardsWithRecordedTenant implements fleet.RecordedTenantProvider.
func (a *controllerServiceAdapter) GetStewardsWithRecordedTenant(ctx context.Context) ([]fleet.StewardData, error) {
	infos, err := a.svc.ListFleetStewardsWithRecordedTenant(ctxkeys.WithSystem(ctx))
	if err != nil {
		return nil, err
	}
	return stewardFleetData(infos), nil
}

func stewardFleetData(infos []*service.StewardInfo) []fleet.StewardData {
	result := make([]fleet.StewardData, 0, len(infos))
	for _, info := range infos {
		// The fleet list already copies Tags from the tag store.
		result = append(result, buildStewardFleetData(info, info.Tags))
	}
	return result
}

// buildStewardFleetData converts *service.StewardInfo to fleet.StewardData with both
// DNAAttributes (flattened from fragments + ctrlTags merged) and DNAFragments populated.
// controllerServiceAdapter passes info.Tags (already populated by ListFleetStewards).
// (Issue #3495, #3764)
func buildStewardFleetData(info *service.StewardInfo, ctrlTags []string) fleet.StewardData {
	var frags []*commonpb.Fragment
	if info.DNA != nil {
		frags = info.DNA.Fragments
	}
	attrs := service.FleetDNAAttributes(info, ctrlTags)
	return fleet.StewardData{
		ID:            info.ID,
		TenantID:      info.TenantID,
		Status:        info.Status,
		LastHeartbeat: info.LastHeartbeat,
		DNAAttributes: attrs,
		DNAFragments:  frags,
		Hidden:        info.Hidden,
		DNAUnread:     info.DNAUnread(),
		TagsUnread:    info.TagsUnread(),
	}
}

// setupRouter initializes the HTTP router with all routes and middleware
func (s *Server) setupRouter() {
	s.router = mux.NewRouter()
	s.metricsRouter = mux.NewRouter()
	s.internalRouter = mux.NewRouter()

	// Add middleware
	s.router.Use(s.securityHeadersMiddleware)
	s.router.Use(s.authDefense.Middleware) // Per-source budget covers public and authenticated surfaces.
	s.router.Use(s.requestBodyLimitMiddleware)
	s.router.Use(s.loggingMiddleware)
	s.router.Use(s.signalsMiddleware) // Issue #6055: outside authenticationMiddleware so 401/403 count
	s.router.Use(s.corsMiddleware)
	s.router.Use(s.contentTypeMiddleware)
	// ADR-036 Amendment 3: a script relay request reaches only permission-gated routes,
	// on this router (public routes included), not only on the api subrouter.
	s.router.Use(s.relayRouteGuard)
	s.router.Use(s.changeGateMiddleware) // refuses what can change something while PauseChanges holds

	// gorilla/mux's Use() middleware chain is only built for matched routes
	// (mux.Router.Match skips it whenever MatchErr != nil), so unmatched-route 404s and
	// method-mismatch 405s bypass every middleware registered above — including
	// securityHeadersMiddleware — unless these two fields are wired explicitly
	// (Issue #4183, DAST 10035/10049).
	s.router.NotFoundHandler = s.notFoundHandler()
	s.router.MethodNotAllowedHandler = s.methodNotAllowedHandler()

	// The private metrics listener retains the same source budgets, browser
	// hardening, authentication, and request validation as the public API.
	// It intentionally has no SPA fallback or non-metrics product routes.
	s.metricsRouter.Use(s.securityHeadersMiddleware)
	s.metricsRouter.Use(s.authDefense.Middleware)
	s.metricsRouter.Use(s.requestBodyLimitMiddleware)
	s.metricsRouter.Use(s.loggingMiddleware)
	s.metricsRouter.Use(s.signalsMiddleware) // Issue #6055
	s.metricsRouter.Use(s.contentTypeMiddleware)
	registerPrivateMetricsRoutes(s, s.metricsRouter)

	// API routes with authentication and validation
	api := s.router.PathPrefix("/api/v1").Subrouter()
	api.Use(s.authenticationMiddleware) // extract principal (API key or mTLS)
	api.Use(s.automationRouteGuard)     // ADR-036: default-deny a grant principal outside the automation route table
	// requireTier(TierAny) removed: it was a no-op passthrough (Issue #2780 migrates to assurance-based enforcement).
	api.Use(s.validationMiddleware)
	api.Use(s.csrfMiddleware) // Issue #2493: session-bound CSRF for unsafe cookie-auth methods
	// Issue #2966: enrollment confinement — a cookie-authenticated session with zero enrolled
	// passkeys is refused all api routes; first-passkey enrollment is on the base router.
	api.Use(s.enrollmentConfinementMiddleware)
	s.apiRouter = api // saved so Set* methods can lazy-register routes after construction

	// --- Tier 0 (TierPublic) — no authentication required ---
	//   GET  /api/v1/health
	//   GET  /api/v1/ready
	//   POST /api/v1/register
	//   GET  /api/v1/registration/status/{pending_id}
	//   POST /api/v1/stewards/{device_id}/refresh/challenge   (PoP-auth in handler)
	//   POST /api/v1/stewards/{device_id}/refresh/complete    (PoP-auth in handler)
	//   GET  /api/v1/installer/download/{platform}/{arch}
	//   GET  /api/v1/public/steward-binaries/{version}/{platform}/{arch}
	//   GET  /api/v1/public/steward-binaries-authenticated/{version}/{platform}/{arch}   (handler authenticates the steward by its mTLS certificate)
	//   GET  /api/v1/public/launchers-authenticated/{version}/{platform}/{arch}   (handler authenticates the steward by its mTLS certificate)
	//   POST /api/v1/public/steward-removal-report   (handler authenticates the steward by its mTLS certificate)

	// Health check (no auth required) — liveness / object-presence.
	s.router.HandleFunc("/api/v1/health", s.handleHealth).Methods("GET", "OPTIONS")

	// Readiness probe (no auth required) — real-state: round-trips durable
	// storage. Used by the blue/green cutover smoketest (Issue #2012).
	s.router.HandleFunc("/api/v1/ready", s.handleReady).Methods("GET", "OPTIONS")

	// Steward registration (no auth required - uses registration token)
	s.router.HandleFunc("/api/v1/register", s.handleRegister).Methods("POST", "OPTIONS")

	// Registration status poll (no API-key auth — authenticated by regtoken Bearer header)
	s.router.HandleFunc("/api/v1/registration/status/{pending_id}", s.handleRegistrationStatus).Methods("GET")

	// Integration-test administration routes are registered only in binaries
	// compiled with -tags=cfgms_test_endpoints. The production implementation
	// of registerTestRoutes is a no-op, so an environment variable can never
	// expose these handlers in a release binary.
	registerTestRoutes(s)

	// Registration-refresh endpoints (unauthenticated — authenticated by device key PoP).
	// Registered on the base router like /api/v1/register (Issue #2096).
	// One per-source budget across the three, bounding abuse of the public
	// handshake (Issue #4532).
	s.router.Handle("/api/v1/stewards/{device_id}/refresh/challenge",
		s.registrationRefreshLimiter.middleware(s.trustedProxies, s.validationMiddleware(http.HandlerFunc(s.handleRefreshChallenge)))).Methods("POST", "OPTIONS")
	s.router.Handle("/api/v1/stewards/{device_id}/refresh/complete",
		s.registrationRefreshLimiter.middleware(s.trustedProxies, s.validationMiddleware(http.HandlerFunc(s.handleRefreshComplete)))).Methods("POST", "OPTIONS")
	s.router.Handle("/api/v1/stewards/{device_id}/refresh/claim",
		s.registrationRefreshLimiter.middleware(s.trustedProxies, s.validationMiddleware(http.HandlerFunc(s.handleRefreshClaim)))).Methods("POST", "OPTIONS")

	// All routes on the api subrouter require authentication (enforced by authenticationMiddleware).
	// Routes whose permissions appear in permissionAssurance additionally enforce an assurance-level
	// minimum via requirePermission — see assurance.go and Issue #2780 (ADR-021 migration).

	// Feature route registrars — each named-subrouter block is self-registered from its own
	// routes_*.go file via package init(). Adding a new endpoint only requires a new file;
	// no edit to this function body is needed (Issue #2796).
	for _, register := range routeRegistrars {
		register(s, api)
	}

	// Audit log readback endpoint (Issue #2190)
	api.Handle("/audit/entries", s.requirePermission("audit", "list")(http.HandlerFunc(s.handleListAuditEntries))).Methods("GET")

	// Configuration list endpoint (Issue #1570)
	api.Handle("/configs", s.requirePermission("config", "list")(http.HandlerFunc(s.handleListConfigs))).Methods("GET")

	// Configuration deployments endpoint (Issue #1598)
	api.Handle("/configs/{id}/deployments", s.requirePermission("config", "list-deployments")(http.HandlerFunc(s.handleGetConfigDeployments))).Methods("GET")

	// Session management endpoints (Issue #2232, #2368, #2780, #3584).
	// POST /sessions mints a new long-lived Bearer credential — requirePermission enforces
	// session:create (Min: AssuranceStrong in permissionAssurance). A Basic-assurance
	// caller (web-session cookie or existing cfg-CLI Bearer) cannot satisfy that bar, closing
	// the self-perpetuating-compromise gap. A tenant-scoped account explicitly granted
	// session:create can mint a CLI Bearer session after passkey step-up; the resulting
	// session is confined to the account's permission grants (Issue #3576 ensures the
	// principal is re-derived from the bound account on every Bearer request).
	// GET /sessions and DELETE /sessions/{id} are grantable via session:list / session:revoke
	// (Issue #3584), and intentionally absent from permissionAssurance — revoking a session
	// is a de-escalation action that must work even when the strong authenticator is unavailable.
	api.Handle("/sessions", s.requirePermission("session", "create")(http.HandlerFunc(s.handleSessionCreate))).Methods("POST")
	api.Handle("/sessions", s.requirePermission("session", "list")(http.HandlerFunc(s.handleSessionList))).Methods("GET")
	api.Handle("/sessions/{id}", s.requirePermission("session", "revoke")(http.HandlerFunc(s.handleSessionRevoke))).Methods("DELETE")

	// Registration approval endpoints (Issue #1568)
	api.Handle("/registration/pending", s.requirePermission("registration", "list-pending")(http.HandlerFunc(s.handleListPendingRegistrations))).Methods("GET")
	api.Handle("/registration/{id}/approve", s.requirePermission("registration", "approve")(http.HandlerFunc(s.handleApproveRegistration))).Methods("POST")
	api.Handle("/registration/{id}/deny", s.requirePermission("registration", "deny")(http.HandlerFunc(s.handleDenyRegistration))).Methods("POST")

	// Bulk registration approval and IP-trust management (Issue #1698, #2969)
	api.Handle("/registration/approve-all", s.requirePermission("registration", "approve")(http.HandlerFunc(s.handleApproveAllRegistrations))).Methods("POST")
	// Preview (dry-run) must be registered before the mutation POST to avoid path ambiguity.
	api.Handle("/registration/approve-by-cidr/preview", s.requirePermission("registration", "list-pending")(http.HandlerFunc(s.handleApproveByCIDRPreview))).Methods("GET")
	api.Handle("/registration/approve-by-cidr", s.requirePermission("registration", "approve-by-cidr")(http.HandlerFunc(s.handleApproveByCIDR))).Methods("POST")
	api.Handle("/registration/ip-trust", s.requirePermission("registration", "list-ip-trust")(http.HandlerFunc(s.handleListIPTrust))).Methods("GET")
	api.Handle("/registration/ip-trust", s.requirePermission("registration", "manage-ip-trust")(http.HandlerFunc(s.handleAddIPTrust))).Methods("POST")
	// {cidr:.+} allows the CIDR slash to appear literally in the URL path after decoding.
	api.Handle("/registration/ip-trust/{tenant_id}/{cidr:.+}", s.requirePermission("registration", "manage-ip-trust")(http.HandlerFunc(s.handleRevokeIPTrust))).Methods("DELETE")

	// Refresh approval queue endpoints (Issue #2097). Registered on the api subrouter
	// (not the stewards subrouter) so they are not confused with /{id} parameterized routes.
	api.Handle("/stewards/refresh/pending",
		s.requirePermission("refresh", "list-pending")(http.HandlerFunc(s.handleListPendingRefreshes))).Methods("GET")
	api.Handle("/stewards/refresh/{pending_id}/approve",
		s.requirePermission("refresh", "approve")(http.HandlerFunc(s.handleApproveRefresh))).Methods("POST")
	api.Handle("/stewards/refresh/{pending_id}/reject",
		s.requirePermission("refresh", "reject")(http.HandlerFunc(s.handleRejectRefresh))).Methods("POST")

	// Web CSRF / logout / passkey-login endpoints (Issue #2493, #2993, ADR-018 §3,4).
	// Registered on the BASE router (TierPublic pattern). The router-level
	// s.router.Use(s.authDefense.Middleware) above covers these routes and the
	// passkey enrollment routes below, so each request passes auth-defense once
	// and a refused request is one failure against its source address. Wrapping a
	// handler here a second time would count it twice (Issue #6631).
	s.router.HandleFunc("/api/v1/web/csrf", s.handleGetWebCSRF).Methods("GET")
	s.router.HandleFunc("/api/v1/web/logout", s.handleWebLogout).Methods("POST")
	s.router.HandleFunc("/api/v1/web/passkey/login/begin", s.handlePasskeyLoginBegin).Methods("POST")
	s.router.HandleFunc("/api/v1/web/passkey/login/finish", s.handlePasskeyLoginFinish).Methods("POST")

	// First-passkey enrollment routes (Issue #2966: ADR-021 Amendment 1).
	// Registered on the BASE router (public pattern): the enrollment token is the bearer
	// credential; no web session is required. Self-scoped to the account the token identifies —
	// never to a caller-supplied {username}. Token is passed via X-Enrollment-Token header.
	s.router.HandleFunc("/api/v1/web/passkey/enroll/begin", s.handlePasskeyEnrollBegin).Methods("POST")
	s.router.HandleFunc("/api/v1/web/passkey/enroll/finish", s.handlePasskeyEnrollFinish).Methods("POST")

	// Approved-key enrollment (Epic #6825, ADR-021 Amendment 14): the administrator's
	// approval of the agent's public key authorizes the registration; no token.
	s.router.HandleFunc("/api/v1/web/passkey/enroll-key/begin", s.handleEnrollKeyBegin).Methods("POST")
	s.router.HandleFunc("/api/v1/web/passkey/enroll-key/finish", s.handleEnrollKeyFinish).Methods("POST")

	// Installer package download — public, no auth required (Issue #1704).
	// Assembles a per-platform tar.gz on the fly. The download URL is the distribution mechanism.
	s.router.Handle(
		"/api/v1/installer/download/{platform}/{arch}",
		s.publicDownloadGuard.middleware(s.trustedProxies, http.HandlerFunc(s.handleDownloadInstallPackage)),
	).Methods("GET")

	// Steward binary public download — no auth required (Issue #1948).
	// The binary's Ed25519 signature authenticates content at the steward side.
	// Stewards of this release download from the steward-authenticated route below, for a
	// pushed upgrade and for a self-fetch. This anonymous route stays for stewards of older
	// releases, and for the self-fetch fallback when that route answers 404 under every tenant.
	s.router.Handle(
		"/api/v1/public/steward-binaries/{version}/{platform}/{arch}",
		s.publicDownloadGuard.middleware(s.trustedProxies, http.HandlerFunc(s.handleGetStewardBinaryPublic)),
	).Methods("GET")

	// Steward binary download authenticated by the steward's own mTLS certificate
	// (stewardTenantFromPeerCertificate); the public prefix only keeps it on the base
	// router. Budgets: 1 download in flight per steward and steward_binary_download.max_concurrent
	// per controller node, not the anonymous guard's per-IP budgets.
	// push_steward_binary download URLs name this route and a self-fetch requests it first.
	s.router.HandleFunc(
		"/api/v1/public/steward-binaries-authenticated/{version}/{platform}/{arch}",
		s.handleGetStewardBinaryAuthenticated,
	).Methods("GET")

	// Launcher download (ADR-013 Amendment 1): same steward mTLS authentication and the
	// same limiter as the steward binary route above, approved launchers only. There is
	// no anonymous launcher route.
	s.router.HandleFunc(
		"/api/v1/public/launchers-authenticated/{version}/{platform}/{arch}",
		s.handleGetLauncherAuthenticated,
	).Methods("GET")

	// Steward-scoped revocation manifest — no API key/admin-cert/session auth; the
	// steward's own mTLS certificate authenticates it (Issue #4400). Registered on the
	// base router for the same reason as the steward-binary download immediately
	// above: a steward certificate carries no CFGMS admin marker, so it produces no
	// principal via authenticationMiddleware and can never reach the api subrouter.
	// The handler itself resolves and authorizes the caller from r.TLS.PeerCertificates
	// (see handleGetStewardRevocationManifest's doc comment) — this is not an
	// unauthenticated route, just one authenticated outside the admin-principal system.
	s.router.HandleFunc(
		"/api/v1/public/steward-revocation-manifest",
		s.handleGetStewardRevocationManifest,
	).Methods("GET")

	// Report of a removal of the agent: the steward's own mTLS certificate authorizes
	// it (handleStewardRemovalReport), so it is on the base router like the revocation
	// manifest above, with its own per-source budget.
	s.router.Handle(stewardremoval.ReportPath,
		s.stewardRemovalReportLimiter.middleware(s.trustedProxies, http.HandlerFunc(s.handleStewardRemovalReport)),
	).Methods("POST")

	// Steward connection report (Issue #7531): a steward that cannot open its control
	// connection says why, over HTTPS. Authenticated by the handler from
	// r.TLS.PeerCertificates, like the revocation manifest above.
	s.router.HandleFunc(
		"/api/v1/public/steward-connection-report",
		s.handleStewardConnectionReport,
	).Methods("POST")

	// Git-sync webhook (Issue #666, #3263): pre-registered here so gorilla/mux can
	// match it before the SPA PathPrefix("/") catch-all below (routes are matched in
	// registration order).  The handler is resolved lazily at request time so it can
	// be wired via SetGitSyncWebhookHandler after New() returns.  Returns 503 until
	// the handler is wired; delegates via h.ServeHTTP once it is.
	s.router.HandleFunc("/api/v1/webhooks/git-push", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		h := s.gitSyncWebhookHandler
		s.mu.RUnlock()
		if h == nil {
			http.Error(w, "git-sync webhook service not available", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}).Methods("POST")

	// The private mTLS-only internal listener (created by Start) still serves
	// the internal controller-to-controller delivery gRPC service (Issue
	// #3764). It carried the Raft message/status HTTP routes before Issue
	// #3763 deleted the Raft transport those handlers delegated to; GET
	// /api/v1/ha/status's lease-backed is_leader field is the surviving status
	// surface (ADR-031 Decision 5).
	s.internalRouter.Use(s.requestBodyLimitMiddleware)
	s.internalRouter.Use(s.loggingMiddleware)
	s.internalRouter.Use(s.contentTypeMiddleware)

	// Terminal WebSocket relay is registered by routes_terminal.go (Issue #2761).
	// The handler is wired via SetTerminalHandler after server construction.

	// SPA catch-all: lowest-precedence handler for the embedded web UI (Issue #2494).
	// All /api/* and /raft/* routes registered above take precedence via gorilla/mux
	// ordering; unmatched paths in those namespaces are refused by spaHandler itself.
	// A binary built without a frontend build embeds only the tracked
	// web/dist/index.html placeholder. Serving that would look like a working
	// (but permanently stale) SPA, so "/" is left unrouted and the reason is
	// logged loudly instead (Issue #3043).
	spa, spaErr := newEmbeddedSPAHandler(spaAssets)
	if spaErr != nil {
		s.logger.Error("Embedded SPA assets unavailable; refusing to route \"/\" (web UI will be unavailable)",
			"error", logging.SanitizeLogValue(spaErr.Error()))
	} else {
		// The catch-all must not match /api paths: a method-less match would clear
		// mux's method-mismatch state, turning a wrong method on an API route into the
		// SPA handler's 404 instead of the router's JSON 405 (Issue #5022).
		s.router.PathPrefix("/").MatcherFunc(func(r *http.Request, _ *mux.RouteMatch) bool {
			return !strings.HasPrefix(r.URL.Path, "/api/")
		}).Handler(spa)
	}
}

// Start starts the HTTP server
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Determine listen address for HTTP server (different from gRPC)
	httpAddr := s.getHTTPListenAddr()
	metricsAddr := s.cfg.MetricsListenAddr
	if s.injectedMetricsListener != nil {
		metricsAddr = s.injectedMetricsListener.Addr().String()
	}
	if err := config.ValidatePrivateListenerAddress(metricsAddr); err != nil {
		return fmt.Errorf("invalid private metrics listener: %w", err)
	}

	// Public API TLS is mandatory. Certificate discovery and validation happen
	// synchronously before a listener goroutine is started, so unreadable,
	// malformed, expired, or identity-mismatched material cannot silently
	// downgrade the controller to plaintext HTTP.
	tlsConfig, err := s.setupTLS()
	if err != nil {
		return fmt.Errorf("refusing to start public API without valid TLS: %w", err)
	}
	if err := s.validatePublicAPITLSConfig(tlsConfig); err != nil {
		return fmt.Errorf("refusing to start public API without valid TLS: %w", err)
	}

	var internalAddr string
	var internalTLSConfig *tls.Config
	if s.cfg.HA.IsClusterMode() {
		internalAddr = s.cfg.InternalListenAddr
		if s.injectedInternalListener != nil {
			internalAddr = s.injectedInternalListener.Addr().String()
		}
		if err := validatePrivateListenAddr(internalAddr); err != nil {
			return fmt.Errorf("invalid internal Raft listener: %w", err)
		}
		internalTLSConfig, err = s.internalRaftTLSConfig(tlsConfig)
		if err != nil {
			return fmt.Errorf("refusing to start internal Raft listener without mTLS: %w", err)
		}
	}

	// Bind synchronously so Start cannot report success while a listener is
	// unavailable. The TLS wrappers use the already preflighted configurations.
	publicListener, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("bind public API listener: %w", err)
	}
	metricsListener := s.injectedMetricsListener
	if metricsListener == nil {
		metricsListener, err = net.Listen("tcp", metricsAddr)
		if err != nil {
			_ = publicListener.Close()
			return fmt.Errorf("bind private metrics listener: %w", err)
		}
	}
	var internalListener net.Listener
	if internalTLSConfig != nil {
		internalListener = s.injectedInternalListener
		if internalListener == nil {
			internalListener, err = net.Listen("tcp", internalAddr)
		}
		if err != nil {
			_ = publicListener.Close()
			_ = metricsListener.Close()
			return fmt.Errorf("bind private Raft listener: %w", err)
		}
	}

	// Internal controller-to-controller delivery RPC (ADR-031 Decision 3, Issue
	// #3764): a separate listener from the Raft one above — gRPC needs to own
	// its connections directly rather than sharing net/http's listener — reusing
	// the same mTLS trust material (internalTLSConfig, the HA peer CA).
	var deliveryListener net.Listener
	deliveryAddr := s.deliveryListenAddr
	if s.injectedDeliveryListener != nil {
		deliveryAddr = s.injectedDeliveryListener.Addr().String()
	}
	if internalTLSConfig != nil && s.deliveryHandler != nil && deliveryAddr != "" {
		if err := validatePrivateListenAddr(deliveryAddr); err != nil {
			_ = publicListener.Close()
			_ = metricsListener.Close()
			if internalListener != nil {
				_ = internalListener.Close()
			}
			return fmt.Errorf("invalid internal delivery listener: %w", err)
		}
		deliveryListener = s.injectedDeliveryListener
		if deliveryListener == nil {
			deliveryListener, err = net.Listen("tcp", deliveryAddr)
		}
		if err != nil {
			_ = publicListener.Close()
			_ = metricsListener.Close()
			if internalListener != nil {
				_ = internalListener.Close()
			}
			return fmt.Errorf("bind private delivery listener: %w", err)
		}
	}

	// Create HTTPS server only after TLS preflight and listener binding succeed.
	s.httpServer = &http.Server{
		Addr:              publicListener.Addr().String(),
		Handler:           s.router,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         tlsConfig,
	}
	metricsTLSConfig := tlsConfig.Clone()
	metricsTLSConfig.MinVersion = tls.VersionTLS13
	s.metricsHTTPServer = &http.Server{
		Addr:              metricsListener.Addr().String(),
		Handler:           s.metricsRouter,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         metricsTLSConfig,
	}
	if internalTLSConfig != nil {
		s.internalHTTPServer = &http.Server{
			Addr:              internalListener.Addr().String(),
			Handler:           s.internalRouter,
			ReadTimeout:       15 * time.Second,
			ReadHeaderTimeout: 5 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    1 << 20,
			TLSConfig:         internalTLSConfig,
		}
	}

	// Start server in goroutine
	publicServer := s.httpServer
	publicTLSListener := tls.NewListener(publicListener, tlsConfig)
	metricsServer := s.metricsHTTPServer
	metricsTLSListener := tls.NewListener(metricsListener, metricsTLSConfig)
	s.publicTLSListener = publicTLSListener
	s.metricsTLSListener = metricsTLSListener
	go func() {
		s.logger.Info("Starting HTTPS REST API server", "address", publicServer.Addr)
		if serveErr := publicServer.Serve(publicTLSListener); serveErr != nil && serveErr != http.ErrServerClosed {
			s.logger.Error("HTTP server failed", "error", serveErr)
		}
	}()
	go func() {
		s.logger.Info("Starting private HTTPS metrics server", "address", metricsServer.Addr)
		if serveErr := metricsServer.Serve(metricsTLSListener); serveErr != nil && serveErr != http.ErrServerClosed {
			s.logger.Error("Private metrics server failed", "error", serveErr)
		}
	}()
	if s.internalHTTPServer != nil {
		internalServer := s.internalHTTPServer
		internalTLSListener := tls.NewListener(internalListener, internalTLSConfig)
		s.internalTLSListener = internalTLSListener
		go func() {
			s.logger.Info("Starting private mTLS Raft server", "address", internalServer.Addr)
			if serveErr := internalServer.Serve(internalTLSListener); serveErr != nil && serveErr != http.ErrServerClosed {
				s.logger.Error("Private Raft server failed", "error", serveErr)
			}
		}()
	}
	s.startDeliveryServer(deliveryListener, internalTLSConfig)

	s.logger.Info("REST API server started", "address", publicServer.Addr, "private_metrics_address", metricsServer.Addr)
	return nil
}

// startDeliveryServer serves the internal delivery service on deliveryListener. Without a
// listener it does nothing.
func (s *Server) startDeliveryServer(deliveryListener net.Listener, internalTLSConfig *tls.Config) {
	if deliveryListener == nil {
		return
	}
	// The listener's client CA pool is the public API pool (controller CA,
	// which also signs every steward and admin client certificate) plus the
	// HA peer CA, so the handshake alone does not establish "peer controller
	// node". The interceptor is what enforces that identity, mirroring the
	// CN allowlist pkg/ha's Raft transport applies on the sibling internal
	// listener. It is constructed here rather than by the caller so the
	// delivery service can never be served unauthenticated; a nil node-ID
	// source denies every call.
	peerAuth := internaldelivery.NewPeerAuthorizer(s.deliveryPeerNodeIDs, s.logger)
	deliveryServer := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(internalTLSConfig)),
		grpc.UnaryInterceptor(peerAuth.UnaryInterceptor),
		internaldelivery.ServerKeepalive(),
	)
	clusterdeliverypb.RegisterDeliveryServiceServer(deliveryServer, s.deliveryHandler)
	s.deliveryGRPCServer = deliveryServer
	go func() {
		s.logger.Info("Starting private mTLS internal delivery server", "address", deliveryListener.Addr().String())
		if serveErr := deliveryServer.Serve(deliveryListener); serveErr != nil {
			s.logger.Error("Private internal delivery server failed", "error", logging.SanitizeLogValue(serveErr.Error()))
		}
	}()
}

func validatePrivateListenAddr(address string) error {
	return config.ValidatePrivateListenerAddress(address)
}

func (s *Server) internalRaftTLSConfig(publicTLS *tls.Config) (*tls.Config, error) {
	if publicTLS == nil || len(publicTLS.Certificates) == 0 {
		return nil, fmt.Errorf("server certificate is unavailable")
	}
	internalTLS := publicTLS.Clone()
	internalTLS.MinVersion = tls.VersionTLS13
	internalTLS.ClientAuth = tls.RequireAndVerifyClientCert

	var haCA []byte
	if s.haManager != nil {
		haCA = s.haManager.GetCACertPEM()
	}

	if internalTLS.ClientCAs == nil {
		// The inherited public TLS config carries no client CA pool, so the HA
		// peer CA is the only trust anchor available for the internal Raft
		// listener. pkg/cert is the single construction point for CA pools; it
		// also rejects empty or unparseable PEM, which keeps this listener from
		// starting with a pool that trusts nothing.
		pool, err := cert.NewCertPoolFromPEM(haCA)
		if err != nil {
			return nil, fmt.Errorf("no trusted client CA is configured: %w", err)
		}
		internalTLS.ClientCAs = pool
		return internalTLS, nil
	}

	if len(haCA) > 0 {
		// Adding the HA peer CA to an inherited pool must not silently no-op:
		// unparseable PEM means peers would be rejected at handshake time.
		if _, err := cert.NewCertPoolFromPEM(haCA); err != nil {
			return nil, fmt.Errorf("HA peer CA is invalid: %w", err)
		}
		internalTLS.ClientCAs.AppendCertsFromPEM(haCA)
		return internalTLS, nil
	}

	// Inherited pool with no HA CA to add: reject an empty pool rather than
	// serving mTLS that can never verify a client.
	if len(internalTLS.ClientCAs.Subjects()) == 0 { //nolint:staticcheck // SA1019: Subjects() is only deprecated for system pools; this pool is built in-process from PEM, where it is the only way to detect an empty trust store.
		return nil, fmt.Errorf("no trusted client CA is configured")
	}
	return internalTLS, nil
}

// validatePublicAPITLSConfig binds the loaded certificate to the configured
// public API identity. Go's server-side TLS stack validates the key pair during
// handshakes but does not verify that a server certificate covers the hostname
// clients are told to use.
func (s *Server) validatePublicAPITLSConfig(tlsConfig *tls.Config) error {
	if tlsConfig == nil || len(tlsConfig.Certificates) == 0 {
		return fmt.Errorf("TLS configuration has no server certificate")
	}

	leaf, err := cert.ValidateServerCertificate(tlsConfig.Certificates[0], time.Now())
	if err != nil {
		return err
	}

	if s.cfg == nil || s.cfg.ExternalURL == "" {
		return fmt.Errorf("external_url is required to verify the public API certificate identity")
	}
	publicURL, err := url.Parse(s.cfg.ExternalURL)
	if err != nil {
		return fmt.Errorf("invalid external_url: %w", err)
	}
	if !strings.EqualFold(publicURL.Scheme, "https") {
		return fmt.Errorf("external_url must use https")
	}
	hostname := publicURL.Hostname()
	if hostname == "" {
		return fmt.Errorf("external_url must include a hostname")
	}
	if err := leaf.VerifyHostname(hostname); err != nil {
		return fmt.Errorf("public API certificate does not match external_url hostname %q: %w", hostname, err)
	}
	s.publicAPILeaf = leaf
	return nil
}

// Close gracefully stops all background goroutines owned by this Server and
// shuts down the HTTP listener. It is safe to call more than once (idempotent).
func (s *Server) Close(ctx context.Context) error {
	errs := &closeErrors{}
	s.closeOnce.Do(func() { s.teardown(ctx, errs) })
	s.closeListeners()
	return errs.result(ctx)
}

// closeErrors keeps the first error teardown hit; later failures are dropped. It
// also records when each teardown stage began, so a deadline error can be pinned on
// the stage that was running when the deadline passed (Issue #6326).
type closeErrors struct {
	first      error
	firstStage string
	stages     []closeStage
}

// closeStage is one teardown stage and the time it began.
type closeStage struct {
	name  string
	start time.Time
}

// enter marks the start of the teardown stage called name. Later errors recorded
// by that stage are attributed to it.
func (e *closeErrors) enter(name string) {
	e.stages = append(e.stages, closeStage{name: name, start: time.Now()})
}

func (e *closeErrors) record(err error) {
	if err != nil && e.first == nil {
		e.first = err
		if n := len(e.stages); n > 0 {
			e.firstStage = e.stages[n-1].name
		}
	}
}

// result returns the first error teardown hit. When that error is the shared
// context's expiry, the stage that observed it is not necessarily the one that
// consumed the budget: a stage that finishes late lets the next one see an
// already-expired context. The error is then re-attributed to the stage that was
// running when ctx's deadline passed, keeping the "api server close: timed out
// waiting for <stage>" text shape.
func (e *closeErrors) result(ctx context.Context) error {
	if e.first == nil {
		return nil
	}
	deadline, ok := ctx.Deadline()
	if !ok || !errors.Is(e.first, context.DeadlineExceeded) {
		return e.first
	}
	running := ""
	for _, st := range e.stages {
		if st.start.After(deadline) {
			break
		}
		running = st.name
	}
	if running == "" || running == e.firstStage {
		return e.first
	}
	return fmt.Errorf("api server close: timed out waiting for %s: %w", running, context.DeadlineExceeded)
}

// teardown is the once-guarded body of Close: it stops the goroutines, caches and
// stores this Server owns, then shuts the servers down.
func (s *Server) teardown(ctx context.Context, errs *closeErrors) {
	// Issue #6326: cancel the server-owned shutdown context first. Detached
	// store-touching goroutines (cert-binding last-used persists, API-key index
	// scans) derive their contexts from it, so they stop at the store instead of
	// running to their own 30 s timeouts, and nothing new starts once shutdown has
	// begun. The WaitGroup wait below then only covers work already unwinding, and
	// secretStore.Close() still runs after every such goroutine has returned
	// (Issues #3715, #4574).
	if s.shutdownCancel != nil {
		s.shutdownCancel()
	}
	// No grant trigger run-end goroutine is counted from here on, also on a Server
	// built without New() (see trackGrantRunEnd); the "grant run bindings" stage
	// below waits for the ones already counted.
	s.closeGrantRunEnd()

	s.stopExpirySweeps(ctx, errs)

	// Issue #4713: break-glass announcements write a follow-up audit entry, so
	// they finish before the audit manager stops. Each is bounded by
	// tenantCrossingNotifyTimeout.
	errs.enter("break-glass notifications")
	errs.record(waitGroupOrTimeout(ctx, "break-glass notifications", s.crossingNotifyWG.Wait))

	s.stopAuditAndServices(ctx, errs)

	// Issue #3715: wait for any in-flight cert-binding last-used persistence
	// goroutines (spawned by recordCertBindingUse) to finish before secretStore
	// is closed below — otherwise a goroutine can still be writing to the store
	// after Close() returns, racing whatever the caller does next (e.g. a test's
	// t.TempDir() cleanup deleting the directory out from under an in-flight write).
	errs.enter("cert-binding last-used persistence")
	errs.record(waitGroupOrTimeout(ctx, "cert-binding last-used persistence", func() {
		s.certBindingLastUsedWG.Wait()
		// Issue #4574: detached API-key index scans read the same store.
		s.apiKeyIndexWG.Wait()
		// So does the recording of this node's steward certificates.
		s.stewardCertificatesWG.Wait()
	}))
	// Grant trigger run-end goroutines stop on the shutdown context cancelled above
	// and check it again before they write; this waits only for a run-binding write
	// that passed that check before shutdown began. The gate closed above orders
	// every grantRunEndWG.Add before this Wait.
	errs.enter("grant run bindings")
	errs.record(waitGroupOrTimeout(ctx, "grant run bindings", s.grantRunEndWG.Wait))
	// Background config-delivery fan-outs stop on the shutdown context cancelled
	// above; this waits only for a delivery already under way.
	errs.enter("config deliveries")
	errs.record(waitGroupOrTimeout(ctx, "config deliveries", s.configDeliveryWG.Wait))

	s.mu.Lock()
	defer s.mu.Unlock()

	errs.enter("auth defense and secret store")
	s.stopAuthDefenseAndSecretStore(ctx, errs)
	errs.enter("http servers")
	s.shutdownHTTPServers(ctx, errs)
	errs.enter("delivery server")
	s.stopDeliveryServer(ctx, errs)
}

// shutdownContext returns the context cancelled when Close begins. A *Server built
// as a literal without New() has none, and its goroutines run unbounded as before.
func (s *Server) shutdownContext() context.Context {
	if s.shutdownCtx == nil {
		return context.Background()
	}
	return s.shutdownCtx
}

// awaitDone waits for done, or for ctx to expire, in which case it returns the
// timeout error for what was being waited on.
func awaitDone(ctx context.Context, what string, done <-chan struct{}) error {
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("api server close: timed out waiting for %s: %w", what, ctx.Err())
	}
}

// waitGroupOrTimeout runs wait (a WaitGroup wait) and returns the timeout error if
// ctx expires first. wait keeps running in the background in that case.
func waitGroupOrTimeout(ctx context.Context, what string, wait func()) error {
	done := make(chan struct{})
	go func() {
		wait()
		close(done)
	}()
	return awaitDone(ctx, what, done)
}

// stopExpirySweeps signals the cleanup goroutine and each expiry sweep to exit and
// waits for it.
func (s *Server) stopExpirySweeps(ctx context.Context, errs *closeErrors) {
	// Signal the cleanup goroutine to exit — do this before acquiring s.mu
	// to avoid deadlock: cleanupExpiredAPIKeys also holds s.mu.
	close(s.stopCleanup)
	errs.enter("cleanup goroutine")
	errs.record(awaitDone(ctx, "cleanup goroutine", s.cleanupDone))

	// The sweeps are guarded by nil checks (unlike stopCleanup above) because
	// several tests build a *Server literal directly without going through New(),
	// and the sweep starters — unlike startAPIKeyCleanup — are never separately
	// special-cased by those helpers.
	//
	// Issue #3717: credential-request sweep. Issue #4874: tenant-crossing expiry
	// sweep. Issue #3721: cli-login sweep. Issue #4287: cli-presence sweep.
	// Issue #4572: WebAuthn ceremony sweep.
	sweeps := []struct {
		stop chan struct{}
		done chan struct{}
		what string
	}{
		{s.stopCredentialRequestSweep, s.credentialRequestSweepDone, "credential-request sweep goroutine"},
		{s.stopTenantCrossingExpirySweep, s.tenantCrossingExpirySweepDone, "tenant-crossing expiry sweep goroutine"},
		{s.stopCliLoginSweep, s.cliLoginSweepDone, "cli-login sweep goroutine"},
		{s.stopCliPresenceSweep, s.cliPresenceSweepDone, "cli-presence sweep goroutine"},
		{s.stopWebAuthnCeremonySweep, s.webAuthnCeremonySweepDone, "WebAuthn ceremony sweep goroutine"},
	}
	for _, sweep := range sweeps {
		if sweep.stop != nil {
			close(sweep.stop)
			errs.enter(sweep.what)
			errs.record(awaitDone(ctx, sweep.what, sweep.done))
		}
	}
}

// stopAuditAndServices stops the audit manager, the execution queue and the config
// service's router cache.
func (s *Server) stopAuditAndServices(ctx context.Context, errs *closeErrors) {
	// Stop audit manager before closing the HTTP server so that any
	// in-flight audit writes can still reach storage.
	errs.enter("audit manager")
	if s.auditManager != nil {
		errs.record(s.auditManager.Stop(ctx))
	}

	errs.enter("execution queue and config service")
	// Stop the execution queue's background maintenance goroutine.
	if s.runExecutionQueue != nil {
		s.runExecutionQueue.Stop()
	}

	// Stop the config service's router cache goroutine (configrouting source cache).
	if s.configService != nil {
		s.configService.Close()
	}
}

// stopAuthDefenseAndSecretStore stops the auth defense system and closes the secret
// store, bounded by ctx. The caller holds s.mu.
func (s *Server) stopAuthDefenseAndSecretStore(ctx context.Context, errs *closeErrors) {
	// authDefense.Stop() and secretStore.Close() both call cache.Close() →
	// c.cleanupDone.Wait() with no built-in timeout. On Windows, slower goroutine
	// scheduling can cause them to block well past ctx's deadline. Run them in a
	// single goroutine so Close() always honours the caller's context.
	authDef := s.authDefense
	secStore := s.secretStore
	cacheDone := make(chan error, 1)
	go func() {
		// Story #380: Stop auth defense system
		if authDef != nil {
			authDef.Stop()
		}
		// M-AUTH-1: Close secret store to stop its internal cache cleanup goroutine.
		var storeErr error
		if secStore != nil {
			storeErr = secStore.Close()
		}
		cacheDone <- storeErr
	}()
	select {
	case storeErr := <-cacheDone:
		errs.record(storeErr)
	case <-ctx.Done():
		errs.record(fmt.Errorf("api server close: timed out stopping auth defense and secret store: %w", ctx.Err()))
	}
}

// shutdownHTTPServers gracefully shuts down the public API, the private metrics and
// the private Raft servers. The caller holds s.mu.
func (s *Server) shutdownHTTPServers(ctx context.Context, errs *closeErrors) {
	s.shutdownHTTPServer(ctx, errs, s.httpServer, "Failed to shutdown HTTP server gracefully")
	s.shutdownHTTPServer(ctx, errs, s.metricsHTTPServer, "Failed to shutdown private metrics server gracefully")
	s.shutdownHTTPServer(ctx, errs, s.internalHTTPServer, "Failed to shutdown private Raft server gracefully")
}

// shutdownHTTPServer shuts srv down. A failure is logged and kept only when it is the
// first error teardown hit.
func (s *Server) shutdownHTTPServer(ctx context.Context, errs *closeErrors, srv *http.Server, failureMsg string) {
	if srv == nil {
		return
	}
	if err := srv.Shutdown(ctx); err != nil && errs.first == nil {
		s.logger.Error(failureMsg, "error", err)
		errs.first = err
	}
}

// stopDeliveryServer stops the internal delivery gRPC server. The caller holds s.mu.
func (s *Server) stopDeliveryServer(ctx context.Context, errs *closeErrors) {
	if s.deliveryGRPCServer == nil {
		return
	}
	// grpc.Server has no context-aware Shutdown; bound GracefulStop by ctx
	// the same way the auth-defense/secret-store teardown above does, so a
	// slow-draining internal delivery RPC cannot hang Close indefinitely.
	deliveryStopped := make(chan struct{})
	go func() {
		s.deliveryGRPCServer.GracefulStop()
		close(deliveryStopped)
	}()
	select {
	case <-deliveryStopped:
	case <-ctx.Done():
		// The hard Stop is deliberately NOT called synchronously here.
		// grpc-go's stop() holds the server mutex while it waits for
		// in-flight handlers, and GracefulStop is already inside that
		// wait — so a synchronous Stop() blocks on that mutex for
		// exactly as long as the RPC this fallback exists to abandon,
		// turning the timeout into the indefinite hang it is meant to
		// prevent. Firing it in the background still force-closes the
		// connections in the cases where the drain is stuck on a
		// lingering connection rather than a running handler (there
		// the mutex is released across the wait), and Close stays
		// bounded by ctx either way. The listener itself is already
		// closed: GracefulStop closes listeners before it starts
		// draining, so no port is held past this point.
		go s.deliveryGRPCServer.Stop()
		errs.record(fmt.Errorf("api server close: timed out stopping internal delivery server: %w", ctx.Err()))
	}
}

// closeListeners closes the listeners Start created.
//
// Deliberately called OUTSIDE closeOnce. The once guards one-shot teardown of
// caches, stores and goroutines, but listeners are re-created by every Start.
// A Server that is stopped and started again therefore holds fresh listeners
// that a once-guarded Close could never reach, leaking the socket for the life
// of the process.
//
// Shutdown normally closes these already; it only closes listeners its server
// is tracking, and tracking starts inside Serve, which runs in a goroutine
// spawned just after bind. A Start followed promptly by a Close can outrun it.
//
// The public and Raft listeners take an OS-assigned port, so a leak there is
// invisible and the next Start just binds elsewhere. The metrics listener binds
// a FIXED port — ValidatePrivateListenerAddress rejects port 0 — so the same
// leak makes the next Start fail with "address already in use".
//
// Closing an already-closed listener is a harmless no-op error.
//
// Guarded by s.mu because Start writes these fields under the same lock. The
// once-body releases s.mu via defer before returning, and on a second
// Close it never runs at all, so acquiring here cannot deadlock.
func (s *Server) closeListeners() {
	s.mu.Lock()
	listeners := []net.Listener{s.publicTLSListener, s.metricsTLSListener, s.internalTLSListener}
	s.publicTLSListener, s.metricsTLSListener, s.internalTLSListener = nil, nil, nil
	s.mu.Unlock()
	for _, l := range listeners {
		if l != nil {
			_ = l.Close()
		}
	}
}

// Stop gracefully shuts down the HTTP server. Prefer Close when a context is available.
func (s *Server) Stop() error {
	s.logger.Info("Shutting down REST API server")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return s.Close(ctx)
}

// SetRollbackManager sets the rollback manager and registers rollback API routes (Story #416).
// Call this after New() returns but before Start() is called.
func (s *Server) SetRollbackManager(m rollback.RollbackManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rollbackManager = m
	if m == nil {
		return
	}
	// Read the principal from the request context (set by authenticationMiddleware)
	// so both mTLS admin principals and scoped API-key principals are evaluated.
	rollbackPrincipalExtractor := func(r *http.Request) *Principal {
		p, _ := r.Context().Value(principalContextKey).(*Principal)
		return p
	}
	// Resolve the steward's registered tenant from the controller registry.
	// This is the authoritative cross-tenant check — it cannot be bypassed by
	// the caller supplying a fabricated steward_tenant_path in the request body.
	// The live registry is per-node, so a steward that is offline or attached to a
	// peer controller is resolved from its durable record (stewardOwnerTenant), as
	// every other steward-scoped handler does (Issue #4665).
	stewardTenantLookup := func(ctx context.Context, stewardID string) (string, error) {
		if s.controllerService == nil || stewardID == "" {
			return "", nil
		}
		tenant, _, err := s.stewardOwnerTenant(ctx, stewardID)
		return tenant, err
	}
	rollbackHandler := NewRollbackHandler(m, rollbackPrincipalExtractor, stewardTenantLookup, s.auditManager, s.tenantSubtreeContains)
	rollbackHandler.tenantAccess = s.tenantAccessForScope
	rollbackHandler.crossingTenant = s.crossingCoveringTenant
	rollbackRouter := s.apiRouter.PathPrefix("/rollback").Subrouter()
	// Require config/rollback permission for all rollback endpoints — same gate pattern
	// as every other mutating endpoint in this server.
	rollbackRouter.Use(s.requirePermission("config", "rollback"))
	rollbackHandler.RegisterRoutes(rollbackRouter)
	s.logger.Info("Rollback API routes registered")
}

// SetReportsHandler sets the reports handler and registers reports API routes (Story #416).
// Wires requirePermission into the handler so every reports route is RBAC-gated:
// report:read for all GET endpoints, report:generate for POST /reports/generate (Issue #3282).
// Call this after New() returns but before Start() is called.
func (s *Server) SetReportsHandler(h *reportapi.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reportsHandler = h
	if h == nil {
		return
	}
	h.SetRequirePermFn(s.requirePermission)
	h.SetTenantReadScope(s.reportsTenantReadScope)
	reportsRouter := s.apiRouter.PathPrefix("/reports").Subrouter()
	h.RegisterRoutes(reportsRouter)
	s.logger.Info("Reports API routes registered")
}

// SetDataProvider wires the reports DataProvider for drift-based compliance derivation (Issue #3265).
// Call this after New() returns but before Start() is called.
func (s *Server) SetDataProvider(dp reportinterfaces.DataProvider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dataProvider = dp
}

// requestHoldsPermission reports whether the request's authenticated principal holds
// permissionID. WorkflowHandler uses it for the checks that sit beside a route's own
// permission gate: an approval gate's approver_permission and the workflow:execute
// check on the trigger routes (Issue #6488).
func (s *Server) requestHoldsPermission(r *http.Request, permissionID string) bool {
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	return s.hasPermission(principal, permissionID)
}

// SetWorkflowHandler sets the workflow handler and registers workflow and trigger API routes
// (Issue #414). Propagates the server's fleet query so that script dispatch targeting is wired
// at setup time (Issue #609). Wires requirePermission into the handler so every workflow route
// is RBAC-gated and the trigger routes are gated per route: trigger:create, trigger:update and trigger:manage (Issue #2725).
// Call this after New() returns but before Start() is called.
func (s *Server) SetWorkflowHandler(h *WorkflowHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.workflowHandler = h
	// ADR-031 Decision 3, Issue #3764: s.fleetQuery is now the single
	// cluster-safe-by-construction fleet source (the former clusterFleetQuery
	// split is retired). Both workflow nodes that would consume a propagated
	// fleet.FleetQuery are unreachable in production (see Issue #3495, Problem
	// being fixed), so this rewiring has no behavioural effect today.
	if h != nil && s.fleetQuery != nil {
		h.SetFleetQuery(s.fleetQuery)
	}
	if h == nil {
		return
	}
	h.SetRequirePermFn(s.requirePermission)
	h.SetTenantResolution(s.rootTenantID, s.selectAuthorizedTenant)
	h.SetTargetTenantResolution(s.selectWorkflowTargetTenant, s.workflowLibraryChain)
	h.SetAuditManager(s.auditManager)
	h.SetPermissionCheck(s.requestHoldsPermission)
	h.SetWorkflowSharing(s.workflowAncestors, s.VerifyWorkflowPublication)
	h.SetFanoutTargetResolution(s.selectFanoutTargets, s.fanoutTargetStillAllowed)
	// Epic #6900: every manual run start passes the one start check, and every step of
	// a running run checks that its origin is still live (the check's liveness part).
	h.SetRunStartCheck(s.authorizeRunStart)
	h.SetWorkflowListCheck(s.originMayListWorkflowsIn)
	if h.engine != nil {
		h.engine.SetRunOriginCheck(s.RunOriginLive)
	}
	// Epic #6900: script-run-<id> is derived from the script library whenever it runs.
	h.scriptRuns = s
	// Epic #6900: a run now of a library script may carry the person's run signature.
	h.runSignatures = s
	// ADR-036 Amendment 3: the trigger manager checks and audits every set-up.
	s.installTriggerSetup(h)
	workflowRouter := s.apiRouter.PathPrefix("/workflows").Subrouter()
	if err := h.RegisterWorkflowRoutes(workflowRouter); err != nil {
		// SetRequirePermFn was just called above with a non-nil gate, so this is
		// unreachable in a correctly wired server; RegisterWorkflowRoutes' fail-closed
		// contract (Issue #4316) makes that guarantee worth asserting rather than
		// leaving workflow routes silently unregistered if it ever regresses.
		panic(fmt.Sprintf("SetWorkflowHandler: %v", err))
	}
	triggerRouter := s.apiRouter.PathPrefix("/triggers").Subrouter()
	h.RegisterTriggerRoutes(triggerRouter, s.requirePermission)
	// New() validated every presence exemption except the ones whose routes are
	// registered here (latePresenceExemptPermissions); a stale exemption must still fail
	// loudly rather than silently leave a route untapped or gated by a name that no
	// longer exists (Issue #6488). The workflow routes are always registered; the
	// trigger routes only with a trigger manager.
	if err := s.validatePresenceExemptRoutesFor(func(perm string) bool {
		return latePresenceExemptPermissions[perm] && (perm != "trigger:manage" || h.triggerAPI != nil)
	}); err != nil {
		panic(fmt.Sprintf("SetWorkflowHandler: %v", err))
	}
	if err := s.validateSignedRunRoutes(); err != nil {
		panic(fmt.Sprintf("SetWorkflowHandler: %v", err))
	}
	s.logger.Info("Workflow and trigger API routes registered")
}

// SetApprovalHook replaces the registration approval hook (Issue #422).
// Called during server startup when a workflow engine is available.
func (s *Server) SetApprovalHook(hook RegistrationApprovalHook) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if hook != nil {
		s.approvalHook = hook
	}
}

// GetRouter returns the HTTP router for testing purposes.
func (s *Server) GetRouter() http.Handler {
	return s.router
}

// GetSecretStore returns the central secrets provider so callers outside the api
// package (e.g. server.initializeWorkflowHandler) can thread it into subsystems
// that require secret access (Issue #2374).
func (s *Server) GetSecretStore() secretsif.SecretStore {
	return s.secretStore
}

// SetScriptRepository wires the git-backed script library so that
// GET /api/v1/scripts returns real script metadata (Issue #1670).
// Call this after New() returns but before Start() is called.
func (s *Server) SetScriptRepository(r script.ScriptRepository) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scriptRepo = r
}

// SetPrivilegeStore wires the config store used to persist controller-side
// script privilege metadata (Issue #1670).
// Call this after New() returns but before Start() is called.
func (s *Server) SetPrivilegeStore(cs cfgconfig.ConfigStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.privilegeStore = cs
}

// ScriptRepository returns the wired script library, or nil when unwired. Exposed
// so controller startup wiring can be regression-tested.
func (s *Server) ScriptRepository() script.ScriptRepository {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.scriptRepo
}

// PrivilegeStore returns the wired script privilege store, or nil when unwired.
func (s *Server) PrivilegeStore() cfgconfig.ConfigStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.privilegeStore
}

// SetRoleConfigStore wires the config store used to persist role configs under
// the role-policies namespace (Issue #2543).
// Call this after New() returns but before Start() is called.
func (s *Server) SetRoleConfigStore(cs cfgconfig.ConfigStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roleConfigStore = cs
}

// SetTagStore wires the tag store for steward tag management (Issue #2545).
// Call this after New() returns but before Start() is called.
func (s *Server) SetTagStore(ts *tagstore.Store) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tagStore = ts
}

// TagStore returns the wired tag store, or nil when unwired. Exposed so
// controller startup wiring can be regression-tested (the tag REST endpoints
// 503 when this is nil — Issue #2545/#2548).
func (s *Server) TagStore() *tagstore.Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.tagStore
}

// RoleConfigStore returns the wired role-config store, or nil when unwired.
// Exposed so controller startup wiring can be regression-tested (the role REST
// endpoints 503 when this is nil — Issue #2543/#2548).
func (s *Server) RoleConfigStore() cfgconfig.ConfigStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.roleConfigStore
}

// SetHypervProfileConfigStore wires the config store used to persist hyperv
// VM-provisioning profiles under the hyperv-profiles namespace (Issue #3785).
// Call this after New() returns but before Start() is called.
func (s *Server) SetHypervProfileConfigStore(cs cfgconfig.ConfigStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hypervProfileConfigStore = cs
}

// HypervProfileConfigStore returns the wired hyperv-profile config store, or nil
// when unwired. Exposed so controller startup wiring can be regression-tested
// (the hyperv profile REST endpoints 503 when this is nil — Issue #3785).
func (s *Server) HypervProfileConfigStore() cfgconfig.ConfigStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hypervProfileConfigStore
}

// SetMSPEmailSenderStore wires the store holding each MSP tenant's email sender
// settings. Call this after New() returns but before Start() is called.
func (s *Server) SetMSPEmailSenderStore(st *MSPEmailSenderStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mspEmailSenderStore = st
}

// MSPEmailSenderStore returns the wired MSP email sender store, or nil when
// unwired. Exposed so controller startup wiring can be regression-tested.
func (s *Server) MSPEmailSenderStore() *MSPEmailSenderStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.mspEmailSenderStore
}

// SetContentApprovalStore wires the store that holds the approval mode of each
// tenant's script and workflow library (Issue #5840). Until it is set the library
// mode routes answer 503.
func (s *Server) SetContentApprovalStore(st *ContentApprovalStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.contentApprovalStore = st
}

// SetUnattendedRolloutStore wires the store that holds the cell's unattended rollout
// setting (Issue #6065). Until it is set the setting routes answer 503.
func (s *Server) SetUnattendedRolloutStore(st *UnattendedRolloutStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unattendedRolloutStore = st
}

// SetAutomationGrantStore wires the store that authenticates automation grant
// credentials. Until it is set every request carrying a grant credential is refused.
func (s *Server) SetAutomationGrantStore(st *AutomationGrantStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.automationGrantStore = st
}

// AutomationGrantStore returns the wired automation grant store, or nil when none is
// wired.
func (s *Server) AutomationGrantStore() *AutomationGrantStore {
	return s.grantStoreOrNil()
}

// SetRegistry wires the active-steward connection registry so that
// GET /api/v1/stewards/{id} can report connection_state and active_sessions
// (Issue #1323). Call this after New() returns but before Start() is called.
func (s *Server) SetRegistry(r registry.Registry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.registry = r
}

// SetDeliveryHandler wires the internal controller-to-controller delivery RPC
// service (ADR-031 Decision 3, Issue #3764). handler must be constructed
// against the same registry passed to SetRegistry and the node-local (not
// cluster-aware) control-plane provider, so the delivery service's own local
// delivery attempt can never recurse into cluster forwarding. listenAddr is
// the internal delivery gRPC listener address (cfg.InternalDeliveryListenAddr).
// Call this after New() returns but before Start() is called. A nil handler
// or empty listenAddr leaves the delivery service unstarted — the expected
// state for a single-node (non-cluster) deployment.
//
// peerNodeIDs supplies the cluster node IDs whose client certificates may call
// the delivery RPC; it is evaluated per RPC so membership changes apply without
// a restart. The listener's mTLS trust anchor is wider than the peer set (the
// controller CA also signs steward and admin certificates), so this is the
// control that keeps a steward or admin certificate from reaching the service.
// A nil peerNodeIDs denies every caller.
func (s *Server) SetDeliveryHandler(handler *internaldelivery.Server, listenAddr string, peerNodeIDs internaldelivery.NodeIDSource) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deliveryHandler = handler
	s.deliveryListenAddr = listenAddr
	s.deliveryPeerNodeIDs = peerNodeIDs
}

// SetMetricsListener hands Start an already-bound listener for the private
// metrics endpoint instead of having it bind cfg.MetricsListenAddr. The listener's
// bound address is validated with config.ValidatePrivateListenerAddress, so the
// production rules are unchanged. Once Start succeeds it owns the listener and
// Close closes it; if Start returns early, the caller still owns it. A nil listener (the default) keeps the net.Listen path.
// Call before Start().
func (s *Server) SetMetricsListener(l net.Listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.injectedMetricsListener = l
}

// SetInternalListener is SetMetricsListener for the cluster-mode internal Raft
// listener; it is ignored outside cluster mode.
func (s *Server) SetInternalListener(l net.Listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.injectedInternalListener = l
}

// SetDeliveryListener is SetMetricsListener for the internal delivery listener.
// It takes effect only when SetDeliveryHandler has also been called.
func (s *Server) SetDeliveryListener(l net.Listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.injectedDeliveryListener = l
}

// Registry returns the wired active-steward connection registry, or nil if
// none has been set. Used by controller wiring and tests to verify the API
// server and the control-plane provider share a single registry instance.
func (s *Server) Registry() registry.Registry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.registry
}

// SetGitSyncWebhookHandler wires the git-sync push-event webhook handler.
// The route POST /api/v1/webhooks/git-push is pre-registered in setupRouter()
// and resolves this handler lazily at request time; it returns 503 until this
// method is called.  Call this after New() returns but before Start() is called
// (Issue #666, #3263).
func (s *Server) SetGitSyncWebhookHandler(h http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gitSyncWebhookHandler = h
}

// SetRunManager wires the run manager and execution queue for ad-hoc run endpoints
// (Issue #1673), and makes the queue decide each pinned run's relay scope at
// dispatch through ContentAPIScope (Epic #6900). Call this after New() returns but
// before Start() is called.
func (s *Server) SetRunManager(m *controllerrun.Manager, queue *script.ExecutionQueue) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runManager = m
	s.runExecutionQueue = queue
	if queue != nil {
		queue.SetAPIScopeLookup(s.ContentAPIScope)
	}
}

// SetPendingStore wires the durable pending-registration store (Issue #1696).
// Call this after New() returns but before Start() is called.
func (s *Server) SetPendingStore(store business.PendingRegistrationStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingStore = store
}

// SetIPTrustStore wires the IP-trust store for operator ip-trust management (Issue #1698).
// Call this after New() returns but before Start() is called.
func (s *Server) SetIPTrustStore(store business.IPTrustStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ipTrustStore = store
}

// IPTrustStore returns the wired IP-trust store, or nil when unwired. Exposed so
// controller startup wiring can be regression-tested: the three
// /api/v1/registration/ip-trust endpoints 503 when this is nil, which is exactly
// what shipped until story #3096 found the setter had no production caller.
func (s *Server) IPTrustStore() business.IPTrustStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ipTrustStore
}

// PendingStore returns the wired pending-registration store, or nil when
// unwired. Exposed alongside IPTrustStore so both halves of the registration
// admission path can be regression-tested from controller startup (#3096).
func (s *Server) PendingStore() business.PendingRegistrationStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.pendingStore
}

// SetAlertStore wires the alert store for alert acknowledge and silence (Issue #3266).
// Call this after New() returns but before Start() is called.
func (s *Server) SetAlertStore(store business.AlertStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alertStore = store
}

// SetUpgradeStore wires the durable UpgradeStore used by the steward upgrade
// dispatch endpoint (Issue #1945). When nil, POST /api/v1/stewards/upgrade
// returns 503. No silent in-memory fallback.
func (s *Server) SetUpgradeStore(store business.UpgradeStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upgradeStore = store
}

// SetRolloutStore wires the durable RolloutStore used by the ring-advance rollout
// endpoints (Issue #2340). When nil, POST /api/v1/rollout returns 503.
func (s *Server) SetRolloutStore(store business.RolloutStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rolloutStore = store
}

// SetStewardStore wires the durable StewardStore used by the registration-refresh
// endpoints (Issue #2096). When nil, the refresh endpoints return 503.
func (s *Server) SetStewardStore(store business.StewardStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stewardStore = store
}

// SetPendingRefreshStore wires the durable PendingRefreshStore for the
// registration-refresh approval queue (Issue #2096).
func (s *Server) SetPendingRefreshStore(store business.PendingRefreshStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pendingRefreshStore = store
}

// SetRefreshPolicyStore wires the per-tenant RefreshPolicyStore (Issue #2096).
func (s *Server) SetRefreshPolicyStore(store business.RefreshPolicyStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshPolicyStore = store
}

// SetNonceStore wires the durable NonceStore for the registration-refresh
// challenge/response nonce (Issue #3755, ADR-031 amendment to ADR-011). When
// nil, the challenge and complete endpoints return 503.
func (s *Server) SetNonceStore(store business.NonceStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonceStore = store
}

// NonceStore returns the wired nonce store, or nil when unwired. Exposed so the
// controller startup wiring can be regression-tested (Issue #3755) — handler
// tests call SetNonceStore directly and therefore cannot catch a composition
// root that never calls the setter.
func (s *Server) NonceStore() business.NonceStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nonceStore
}

// SetTenantStore wires the TenantStore for tenant-hierarchy resolution (Issue #2839).
// TenantStore is a core, always-present store — wired unconditionally at startup.
func (s *Server) SetTenantStore(store business.TenantStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tenantStore = store
}

// SetAssurancePolicyStore wires the per-tenant AssurancePolicyStore (Issue #2839).
// When nil (default), resolveAssuranceRequirement returns the global permissionAssurance
// floor unchanged — no behavior change for existing tests that build a bare Server.
func (s *Server) SetAssurancePolicyStore(store business.AssurancePolicyStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.assurancePolicyStore = store
}

// SetBlastRadiusPolicyStore wires the per-tenant BlastRadiusPolicyStore (Issue #3698).
// When nil (default), resolveMaxTargetsForTenant returns defaultMaxOperatorPayloadTargets
// unchanged for every tenant — the bound is still enforced, just not per-tenant
// configurable, so a bare Server without this store wired stays safe rather than open.
func (s *Server) SetBlastRadiusPolicyStore(store business.BlastRadiusPolicyStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.blastRadiusPolicyStore = store
}

// SetCommandStore wires the durable command/delivery outbox store (Issue #3757,
// ADR-031 Decision 2). When nil (default), handleConfigPush skips creating
// durable delivery rows entirely and falls back to synchronous best-effort
// fan-out only — the same degraded posture other optional stores use (e.g.
// pushStore, egConfigstoreWriter) when their backing provider is unavailable.
func (s *Server) SetCommandStore(store business.CommandStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commandStore = store
}

// SetAuditStore wires a direct AuditStore reference for the test-mode count endpoint
// (Issue #2098). Production code uses s.auditManager; this allows test endpoints to
// query audit entries without needing sqlite3 CLI in the controller container.
func (s *Server) SetAuditStore(store business.AuditStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditStore = store
}

// SetTenantCrossingStore wires the ADR-025 Decision 2 tenant-crossing grant/break-glass
// store. When nil (default), isCallerAuthorizedForTenant fails closed: a root-scoped
// caller is denied access to any strict descendant of "root" (no crossing mechanism
// available means no crossing can be active) — no behavior change for existing tests
// that build a bare Server.
func (s *Server) SetTenantCrossingStore(store business.TenantCrossingStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tenantCrossingStore = store
}

// SetRateCounterStore wires a cluster-visible, database-backed
// business.RateCounterStore into the per-source rate limiters and the
// operator-payload sign-ceremony throttle (Issue #3896, ADR-031 follow-up to
// Issue #3761's clusterBudgetDivisor even-distribution approximation),
// replacing the per-process in-memory counters those consult by default with a
// shared, fleet-wide count.
//
// No-op unless s.haManager reports ha.ClusterMode — SingleServerMode and
// BlueGreenMode deployments keep every consumer on its in-memory default
// unconditionally, even when store is non-nil, matching the deployment-shape
// gate clusterBudgetDivisor applied for those shapes. store may also be nil
// (the running storage provider does not implement RateCounterStoreCreator);
// either case leaves every consumer on its in-memory backend.
func (s *Server) SetRateCounterStore(store business.RateCounterStore) {
	if store == nil || s.haManager == nil || s.haManager.GetDeploymentMode() != ha.ClusterMode {
		return
	}
	s.mu.Lock()
	s.rateCounterStore = store
	s.mu.Unlock()
	for routeName, limiter := range map[string]*sourceRateLimiter{
		"enrolment-token-mint":       s.enrolmentTokenMintLimiter,
		"credential-request-lodge":   s.credentialRequestLodgeLimiter,
		"credential-request-collect": s.credentialRequestCollectLimiter,
		"cli-login-lodge":            s.cliLoginLodgeLimiter,
		"cli-login-collect":          s.cliLoginCollectLimiter,
		"cli-presence-lodge":         s.cliPresenceLodgeLimiter,
		"cli-presence-collect":       s.cliPresenceCollectLimiter,
		"registration-refresh":       s.registrationRefreshLimiter,
		"steward-removal-report":     s.stewardRemovalReportLimiter,
	} {
		if limiter != nil {
			limiter.useSharedCounter(routeName, store, s.logger)
		}
	}
}

// RateCounterStore returns the wired cluster-visible rate counter store, or nil
// when this deployment shape left every consumer on its in-memory default.
// Exposed so the controller startup wiring can be regression-tested (Issue
// #3896, same rationale as NonceStore above): the api-package tests call
// SetRateCounterStore directly and therefore cannot catch a composition root
// that never calls the setter.
func (s *Server) RateCounterStore() business.RateCounterStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rateCounterStore
}

// SetPoPVerifier replaces the proof-of-possession verifier.
// Used in tests to assert the verifier is never called for revoked devices.
func (s *Server) SetPoPVerifier(v PoPVerifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v != nil {
		s.popVerifier = v
	}
}

// SetIsolationEngine wires the tenant isolation engine used by requirePermission
// to enforce tenant-scoped API-key isolation (Issue #2123). When nil (default),
// isolation checks are skipped — only set in deployments that require tenant
// boundary enforcement for agent credentials.
func (s *Server) SetIsolationEngine(engine *tenantsecurity.TenantIsolationEngine) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.isolationEngine = engine
}

// SetSigningRotationService wires the signing rotation service for the
// POST /api/v1/certificates/signing/rotate endpoint (Issue #1816).
// Call this after New() returns but before Start() is called.
func (s *Server) SetSigningRotationService(svc *service.SigningRotationService) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signingRotationService = svc
}

// SetStewardSigningMigrationService wires the steward signing-cert migration
// service for GET /api/v1/certificates/signing/migration (Issue #4797).
// Call this after New() returns but before Start() is called.
func (s *Server) SetStewardSigningMigrationService(svc *service.StewardSigningMigrationService) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stewardSigningMigration = svc
}

// SetSigningRetirementService wires the retirement service for the
// POST /api/v1/certificates/signing/revoke endpoint (Issue #4795).
// Call this after New() returns but before Start() is called.
func (s *Server) SetSigningRetirementService(svc *service.SigningRetirementService) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.signingRetirementService = svc
}

// SetSessionManager wires the session Manager for admin session-token issuance and
// revocation (Issue #2232). When nil (default), POST /api/v1/sessions and
// DELETE /api/v1/sessions/{id} return 503. Call after New() but before Start().
func (s *Server) SetSessionManager(mgr session.Manager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionManager = mgr
}

// SetCertManager wires the certificate Manager used for cert issuance,
// revocation, and rotation. Exposed for tests that need to inject a Manager
// backed by a failure-injecting RevocationStore (real implementation, not a
// mock — see certinterfaces.RevocationStore) to exercise a revocation-failure
// path deterministically.
func (s *Server) SetCertManager(mgr *cert.Manager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certManager = mgr
}

// SetWebSessionManager wires the web session Manager used to authenticate browser
// clients via the __Host-cfgms_session HttpOnly cookie (Issue #2492, ADR-018 §1,2).
// Uses explicit Config (idle 60m / absolute 12h / grace 30s) — distinct from the
// cfg-CLI sessionManager (idle 15m / absolute 8h). When nil (default), the cookie
// branch in authenticationMiddleware is bypassed. Call after New() but before Start().
func (s *Server) SetWebSessionManager(mgr session.Manager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.webSessionManager = mgr
}

// SetDurableSessionStore wires both session managers with a shared durable session.Store
// (Issue #2736, epic #2735). The CLI manager uses ADR-014 defaults (idle 15m / absolute 8h /
// grace 30s); the web manager uses a longer-lived config (idle 60m / absolute 12h / grace 30s).
// Sharing the same store lets sessions survive controller restarts and validate across cluster
// nodes. Call after New() but before Start(); it overwrites any prior SetSessionManager /
// SetWebSessionManager wiring.
//
// Every cfg session is device-bound (ADR-014 Amendment 1, A1.1, A1.3): the CLI manager
// refuses to issue a session without a device key and refuses a stored session that has
// none, and the handlers refuse a session-issuing or login-lodging request that carries
// no proof. The web manager accepts a session with no key (a browser); the web
// sessions cfg --authenticator opens are bound by the passkey login handlers instead.
func (s *Server) SetDurableSessionStore(store session.Store) {
	webCfg := session.Config{
		IdleTimeout:     60 * time.Minute,
		AbsoluteTimeout: 12 * time.Hour,
		GraceWindow:     30 * time.Second,
		Channel:         "web",
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Copy the CLI config and assign the "cli" channel so the CLI manager rejects
	// tokens issued by the web manager, and vice versa (Issue #3310).
	cliCfg := s.sessionCfg
	cliCfg.Channel = "cli"
	cliCfg.KeyAlgorithms = s.sessionKeyAlgs
	cliCfg.RequireKeyBinding = true
	webCfg.KeyAlgorithms = s.sessionKeyAlgs
	s.cliSessionsRequireKey = true
	s.sessionManager = session.NewManager(cliCfg, store, time.Now)
	s.webSessionManager = session.NewManager(webCfg, store, time.Now)
}

// SetSessionKeyAlgorithms sets the allowlist of device key algorithms (ADR-014
// Amendment 1, A1.5): a session bound with an algorithm outside it is refused, so
// removing an algorithm ends every session bound with it. Only
// session.KeyAlgorithmES256 and session.KeyAlgorithmES384 are accepted; an unknown name
// and an empty non-nil list are refused with an error. nil keeps the default
// (session.DefaultKeyAlgorithms). It must be called before SetDurableSessionStore,
// which hands the list to the session managers. Set once before the listener starts and
// never changed afterwards, so the request path reads it without a lock.
func (s *Server) SetSessionKeyAlgorithms(algs []string) error {
	if algs != nil && len(algs) == 0 {
		return errors.New("session key algorithms: the list must not be empty")
	}
	for _, alg := range algs {
		if alg != session.KeyAlgorithmES256 && alg != session.KeyAlgorithmES384 {
			return fmt.Errorf("session key algorithms: unknown algorithm %q (allowed: %s, %s)",
				alg, session.KeyAlgorithmES384, session.KeyAlgorithmES256)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessionKeyAlgs = append([]string(nil), algs...)
	return nil
}

// SetMembershipStore wires the cluster MembershipStore used by the drain endpoint
// (Issue #2283). When nil (default), POST /api/v1/cluster/nodes/{id}/drain returns
// 503. Call after New() but before Start().
func (s *Server) SetMembershipStore(store cluster.MembershipStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.membershipStore = store
}

// SetRoutingStore wires the shared steward-routing table consulted by the
// decommission drain-wait to resolve the target node's session count under
// any-node routing (Issue #3895). When nil (default), the decommission
// handler falls back to the local registry's Count(), which is only correct
// when the request happens to land on the node being decommissioned. Call
// after New() but before Start().
func (s *Server) SetRoutingStore(store business.RoutingStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routingStore = store
}

// SetBatchJobStore wires the durable BatchJobStore used by the batch job endpoints
// (Issue #2296). When nil (default), POST /api/v1/jobs and GET /api/v1/jobs/{id}
// return 503. Call after New() but before Start().
func (s *Server) SetBatchJobStore(store business.BatchJobStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchJobStore = store
}

// SetBatchJobExecutor wires the rolling-batch executor used to run batch jobs
// asynchronously (Issue #2296). When nil (default), POST /api/v1/jobs answers
// 503 and stores nothing, while GET /api/v1/jobs and GET /api/v1/jobs/{id} still
// read the store. Call after New() but before Start().
func (s *Server) SetBatchJobExecutor(exec jobExecutor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchJobExecutor = exec
}

// GetStewardEventLoggingManager returns the steward-event LoggingManager used
// by handleGetStewardLogs, or nil when none is wired.
func (s *Server) GetStewardEventLoggingManager() *logging.LoggingManager {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.stewardEventLoggingManager
}

// SetStewardEventLoggingManager injects the dedicated steward-event
// LoggingManager. Call after New() and before Start(). The manager is used by
// handleGetStewardLogs (S6) to serve per-steward event queries.
func (s *Server) SetStewardEventLoggingManager(m *logging.LoggingManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stewardEventLoggingManager = m
}

// SetTelemetryHandler wires the telemetry fan-out WebSocket handler and lazily
// registers GET /api/v1/telemetry/ws/{id} behind the steward:telemetry permission
// gate with cross-tenant isolation (Issue #2765). The wrapper enforces the same
// tenant-ancestry check as handleGetStewardDNA: a scoped API-key principal can only
// subscribe to stewards in its own tenant subtree; 404 is returned for out-of-scope
// stewards. Call after New() and before Start().
func (s *Server) SetTelemetryHandler(h http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.telemetryHandler = h
	if h == nil {
		return
	}
	s.apiRouter.Handle(
		"/telemetry/ws/{id}",
		s.requirePermission("steward", "telemetry")(s.tenantScopedTelemetryWrapper(h)),
	).Methods("GET")
	s.logger.Info("Telemetry WebSocket endpoint registered at /api/v1/telemetry/ws/{id}")
}

// SetTerminalHandler wires the terminal WebSocket relay handler (Issue #2761).
// The route GET /api/v1/terminal/ws/{steward_id} is already registered by
// routes_terminal.go; this call stores the handler so that the route closure can
// dispatch to it. Call after New() and before Start().
func (s *Server) SetTerminalHandler(h http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.terminalHandler = h
}

// tenantScopedTelemetryWrapper wraps a WebSocket handler with cross-tenant isolation.
// It replicates the steward-scoping logic from handleGetStewardDNA so that a scoped
// API-key principal cannot subscribe to telemetry for stewards outside its tenant tree.
// The {id} path variable carries the steward ID, consistent with other steward routes.
func (s *Server) tenantScopedTelemetryWrapper(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vars := mux.Vars(r)
		stewardID := vars["id"]
		if stewardID == "" {
			s.writeErrorResponse(w, http.StatusBadRequest, "Steward ID is required", "MISSING_STEWARD_ID")
			return
		}
		// Live telemetry is served from the node-local registry, so a steward known
		// only to the durable store is not found here. A tenant-scoped caller is
		// confined to its subtree (404); a root caller subject to the ADR-025
		// boundary needs a crossing for a client tenant's steward (Issue #4715).
		notFound := func() {
			s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
		}
		info, exists := s.controllerService.GetStewardInfo(stewardID)
		if !exists {
			notFound()
			return
		}
		if !s.authorizeRecordRead(w, r, info.TenantID, "GET /api/v1/telemetry/ws/{id}", notFound) {
			return
		}
		// The upgraded socket outlives the request's authentication: once per keepalive
		// interval re-derive the principal and re-run the permission and tenant decision
		// (credential revoked, account disabled, steward:telemetry removed, ADR-025
		// crossing ended), and cancel the request context, which makes the handler
		// close the stream, when it no longer holds. A request with no recorded
		// credential re-check fails the first tick.
		recheck := s.authzRecheck(r, "steward:telemetry", info.TenantID, "GET /api/v1/telemetry/ws/{id}")
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		_, interval := s.watchKeepalive()
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if !recheck(ctx) {
						cancel()
						return
					}
				}
			}
		}()
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}

// SetModuleResolution wires the controller-side module resolution dependencies
// used by handleUpdateStewardConfig to enforce required_modules: on cfg push
// (Issue #1884). When all four are non-nil, a cfg upload that declares
// required_modules is blocked with HTTP 422 until every listed module is cached
// and approved. When any dependency is nil the cfg upload proceeds without
// module resolution — required_modules: is parsed and stored but not enforced.
// This nil-tolerant wiring keeps existing deployments and tests that do not yet
// run the module subsystem unaffected.
func (s *Server) SetModuleResolution(
	cache resolution.CacheLister,
	resolver resolution.BundleResolver,
	approver resolution.BundleApprover,
	store trust.TrustStore,
) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.moduleCacheLister = cache
	s.moduleBundleResolver = resolver
	s.moduleBundleApprover = approver
	s.moduleTrustStore = store
}

// ModuleBundleResolver returns the currently wired git source resolver, or nil
// if startup did not construct one (Issue #4409). Exposed so wiring tests
// outside the api package can assert that the production startup path actually
// supplied a resolver, not just that SetModuleResolution is reachable.
func (s *Server) ModuleBundleResolver() resolution.BundleResolver {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.moduleBundleResolver
}

// ModuleBundleApprover returns the wired approval workflow, or nil (Issue #4984).
// Exposed for the same reason as ModuleBundleResolver: wiring tests outside the
// api package assert that production startup supplied it.
func (s *Server) ModuleBundleApprover() resolution.BundleApprover {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.moduleBundleApprover
}

// ModuleTrustStore returns the wired module trust store, or nil (Issue #4984).
func (s *Server) ModuleTrustStore() trust.TrustStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.moduleTrustStore
}

// SetModuleBundleReviewer wires the human-decision interface for module bundle approval.
// When nil (default), POST .../approve and POST .../reject return 503.
// Call after New() but before Start().
func (s *Server) SetModuleBundleReviewer(r resolution.BundleReviewer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.moduleBundleReviewer = r
}

// SetConfigStoreWriter wires the ConfigStore → desired-state entity-graph writer
// (Issue #2879). When set, handleConfigPush records desired-state observations
// for every targeted steward immediately on push acceptance.
func (s *Server) SetConfigStoreWriter(w egConfigstoreIngestor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.egConfigstoreWriter = w
}

// SetEntityGraphProvider wires the entity graph read provider into the REST
// API, enabling the /api/v1/entities/* endpoints (Issue #2880).
func (s *Server) SetEntityGraphProvider(p egReadProvider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.egProvider = p
}

// SetDirectoryMembershipStore wires the durable directory membership store read by
// the member, group-of and membership-change routes under /api/v1/directory
// (Issue #5557). When nil (default) those routes return 503.
func (s *Server) SetDirectoryMembershipStore(store directory.MembershipStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.directoryMembership = store
}

// SetCredentialStore wires the one-time initial-password store behind the
// /api/v1/directory/credentials routes (Issue #5559). When nil (default) they
// return 503.
func (s *Server) SetCredentialStore(store initialcreds.CredentialStore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credentialStore = store
}

// SetEntityGraphWriteProvider wires the entity graph write provider into the REST
// API, enabling the POST /api/v1/entities/edges endpoint (Issue #3374).
func (s *Server) SetEntityGraphWriteProvider(p egWriteProvider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.egWriter = p
}

// SetEntityGraphWatchProvider wires the entity graph watch provider into the REST
// API, enabling the GET /api/v1/cases/{id}/watch WebSocket endpoint (Issue #3613).
// When nil (default), the endpoint returns 503. Call after New() but before Start().
func (s *Server) SetEntityGraphWatchProvider(p egWatchProvider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.egWatchProv = p
}

// EntityGraphWatchProvider returns the wired watch provider, or nil when unwired.
// Exposed so controller startup wiring can be regression-tested (Issue #3613).
func (s *Server) EntityGraphWatchProvider() egWatchProvider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.egWatchProv
}

// EntityGraphProvider returns the wired entity graph read provider, or nil when
// unwired. Exposed so controller startup wiring can be regression-tested (the
// entity REST endpoints 503 when this is nil — Issue #2880/#3253).
func (s *Server) EntityGraphProvider() egReadProvider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.egProvider
}

// ConfigStoreWriter returns the wired ConfigStore desired-state entity-graph
// writer, or nil when unwired. Exposed so controller startup wiring can be
// regression-tested (Issue #2879/#3253).
func (s *Server) ConfigStoreWriter() egConfigstoreIngestor {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.egConfigstoreWriter
}

// EntityGraphWriteProvider returns the wired entity graph write provider, or
// nil when unwired. Exposed so controller startup wiring can be
// regression-tested (the POST /api/v1/entities/edges endpoint 503s when this
// is nil — Issue #3374/#3253).
func (s *Server) EntityGraphWriteProvider() egWriteProvider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.egWriter
}

// getHTTPListenAddr determines the HTTP listen address with the
// precedence established by Story #1919:
//
//	CLI flag --listen-api-addr (already applied to cfg.ListenAddr by
//	cmd/controller/main.go's applyListenOverrides) >
//	env var CFGMS_HTTP_LISTEN_ADDR >
//	cfg file listen_addr >
//	built-in default 0.0.0.0:9080.
//
// The CLI flag and env var are both applied to cfg.ListenAddr before
// the server starts (the env var by config.LoadWithPath, the CLI flag
// by main's applyListenOverrides), so reading cfg.ListenAddr here
// honours both. The env-var-direct fast path is retained for callers
// that bypass cfg (none in the regular startup flow, but defensive).
func (s *Server) getHTTPListenAddr() string {
	// If environment variable is set explicitly and cfg didn't reflect it,
	// honour it. This is a safety net — config.LoadWithPath already pulls
	// CFGMS_HTTP_LISTEN_ADDR into cfg.ListenAddr, so this branch only
	// fires for non-config-managed callers (none today).
	if addr := os.Getenv("CFGMS_HTTP_LISTEN_ADDR"); addr != "" {
		return addr
	}

	// cfg.ListenAddr carries the resolved CLI flag / env var / cfg-file
	// value from controller startup. This is what makes the blue/green
	// substrate work: a green controller spawned with --listen-api-addr
	// :9081 actually binds on :9081 instead of the default :9080.
	if s.cfg != nil && s.cfg.ListenAddr != "" {
		return s.cfg.ListenAddr
	}

	// Default to port 9080 for HTTP API (gRPC typically on 8080)
	// Bind to 0.0.0.0 for Docker compatibility
	return "0.0.0.0:9080"
}

// setupTLS configures TLS for the HTTP server
func (s *Server) setupTLS() (*tls.Config, error) {
	// If certificate management is enabled, use managed certificates
	if s.certManager != nil {
		return s.setupManagedTLS()
	}

	// Fall back to legacy certificates
	return s.setupLegacyTLS()
}

// setupManagedTLS configures TLS using managed certificates. The server certificate is
// sent with its issuer chain, because the clients trust the root of the controller CA.
func (s *Server) setupManagedTLS() (*tls.Config, error) {
	serverCert, err := s.getServerCertificate()
	if err != nil {
		return nil, fmt.Errorf("failed to get server certificate: %w", err)
	}

	// Populate ClientCAs with the controller CA so that presented admin certs
	// are chain-verified at the TLS handshake layer (Story #1415).
	controllerCACertPEM, err := s.certManager.GetCACertificate()
	if err != nil {
		return nil, fmt.Errorf("failed to get controller CA certificate: %w", err)
	}

	tlsConfig, err := cert.CreateServerTLSConfig(serverCert.ChainPEM(), serverCert.PrivateKeyPEM, controllerCACertPEM, tls.VersionTLS12)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}

	// Use VerifyClientCertIfGiven (not RequireAndVerifyClientCert): when a client
	// presents a cert the TLS stack verifies it against ClientCAs; clients without
	// a cert fall through to API-key auth in the application layer. This implements
	// mTLS admin auth alongside the existing API-key path (H2).
	tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven

	// Cluster mode (HA): merge the HA peer CA into ClientCAs so that both admin
	// certs (controller CA) and HA peer certs (HA CA) pass TLS chain verification.
	inClusterMode := s.haManager != nil && s.haManager.GetDeploymentMode() == ha.ClusterMode
	if inClusterMode {
		if haCACertPEM := s.haManager.GetCACertPEM(); len(haCACertPEM) > 0 {
			tlsConfig.ClientCAs.AppendCertsFromPEM(haCACertPEM)
		}
	}

	return tlsConfig, nil
}

// setupLegacyTLS configures TLS using legacy certificate files
func (s *Server) setupLegacyTLS() (*tls.Config, error) {
	certFile := filepath.Join(s.cfg.CertPath, "server.crt")
	keyFile := filepath.Join(s.cfg.CertPath, "server.key")

	// Load certificate PEM data from files
	// #nosec G304 - Certificate paths are controlled via configuration
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate file: %w", err)
	}
	// #nosec G304 - Certificate paths are controlled via configuration
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file: %w", err)
	}

	// Create TLS config using pkg/cert helper (no client auth for legacy mode)
	tlsConfig, err := cert.CreateBasicTLSConfig(certPEM, keyPEM, tls.VersionTLS12)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}

	return tlsConfig, nil
}

// getServerCertificate returns the current public API certificate (PurposeAPI).
// Falls back to generating a new PublicAPI cert if none exists and cert management is enabled.
func (s *Server) getServerCertificate() (*cert.Certificate, error) {
	apiCert, err := s.certManager.GetCurrentCertForPurpose(cert.PurposeAPI)
	if err == nil {
		missing, coverErr := s.missingServerCertSANs(apiCert)
		if coverErr == nil && len(missing) == 0 {
			s.logger.Info("Using existing API certificate for HTTP server",
				"serial", apiCert.SerialNumber,
				"expires", apiCert.ExpiresAt.Format("2006-01-02"))
			return apiCert, nil
		}

		if !s.cfg.Certificate.EnableCertManagement {
			if coverErr != nil {
				return nil, fmt.Errorf("failed to inspect existing API certificate: %w", coverErr)
			}
			s.logger.Warn("Existing API certificate does not cover configured SANs and certificate lifecycle management is disabled; keeping it",
				"serial", apiCert.SerialNumber,
				"missing_sans", missing)
			return apiCert, nil
		}

		if coverErr != nil {
			s.logger.Info("Existing API certificate could not be inspected; reissuing",
				"serial", apiCert.SerialNumber,
				"error", logging.SanitizeLogValue(coverErr.Error()))
		} else {
			s.logger.Info("Existing API certificate lacks configured SANs; reissuing",
				"serial", apiCert.SerialNumber,
				"missing_sans", missing)
		}
	} else if !s.cfg.Certificate.EnableCertManagement {
		// No valid cert found — generate only if cert management is enabled
		return nil, fmt.Errorf("no valid API certificate found and certificate lifecycle management is disabled")
	}

	names := s.cfg.Certificate.ServerOrDefault()
	s.logger.Info("Generating new API certificate for HTTP server",
		"common_name", names.CommonName)

	serverConfig := &cert.ServerCertConfig{
		CommonName:   names.CommonName,
		DNSNames:     names.DNSNames,
		IPAddresses:  names.IPAddresses,
		Organization: names.Organization,
		ValidityDays: s.cfg.Certificate.ServerCertValidityDays,
	}

	serverCert, err := s.certManager.GenerateServerCertificate(serverConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to generate API certificate: %w", err)
	}

	s.logger.Info("Generated new API certificate for HTTP server",
		"serial", serverCert.SerialNumber,
		"expires", serverCert.ExpiresAt.Format("2006-01-02"))

	return serverCert, nil
}

// missingServerCertSANs returns the configured certificate.server DNS names and
// IP addresses that the given certificate's SANs do not cover. Extra SANs on the
// certificate are ignored. DNS names compare case-insensitively.
func (s *Server) missingServerCertSANs(c *cert.Certificate) ([]string, error) {
	parsed, err := cert.ParseCertificateFromPEM(c.CertificatePEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse API certificate: %w", err)
	}

	names := s.cfg.Certificate.ServerOrDefault()
	var missing []string
	for _, want := range names.DNSNames {
		if !slices.ContainsFunc(parsed.DNSNames, func(have string) bool { return strings.EqualFold(want, have) }) {
			missing = append(missing, want)
		}
	}
	for _, want := range names.IPAddresses {
		// An entry that is not an IP address parses to nil, which equals no SAN.
		if !slices.ContainsFunc(parsed.IPAddresses, net.ParseIP(want).Equal) {
			missing = append(missing, want)
		}
	}
	return missing, nil
}

// GetListenAddr returns the HTTP server's listen address
func (s *Server) GetListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.httpServer != nil {
		return s.httpServer.Addr
	}
	return s.getHTTPListenAddr()
}

// GetMetricsListenAddr returns the dedicated private metrics server address.
func (s *Server) GetMetricsListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.metricsHTTPServer != nil {
		return s.metricsHTTPServer.Addr
	}
	if s.cfg == nil {
		return ""
	}
	return s.cfg.MetricsListenAddr
}

// startAPIKeyCleanup starts a background goroutine to clean up expired API keys.
// The goroutine exits when Close is called.
func (s *Server) startAPIKeyCleanup() {
	go func() {
		defer close(s.cleanupDone)
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		// Issue #4574: this goroutine is the single background refresher of the
		// API-key index, so keys created on other controller nodes become locatable
		// here within apiKeyRevalidateInterval without any request paying for a scan.
		indexTicker := time.NewTicker(apiKeyRevalidateInterval)
		defer indexTicker.Stop()

		s.logger.Info("Started API key cleanup background process", "interval", "10 minutes")

		for {
			select {
			case <-s.stopCleanup:
				return
			case <-ticker.C:
				s.cleanupExpiredAPIKeys()
			case <-indexTicker.C:
				if s.secretStore == nil {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), apiKeyRevalidateInterval)
				if err := s.refreshAPIKeyIndex(ctx); err != nil {
					s.logger.Warn("API key index refresh failed",
						"error", logging.SanitizeLogValue(err.Error()))
				}
				cancel()
			}
		}
	}()
}

// cleanupExpiredAPIKeys removes expired API keys from memory to prevent memory leaks
func (s *Server) cleanupExpiredAPIKeys() {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	expiredKeys := make([]string, 0)
	cleanedCount := 0

	// Find expired keys
	for keyString, apiKey := range s.keyCache {
		if apiKey.ExpiresAt != nil && now.After(*apiKey.ExpiresAt) {
			expiredKeys = append(expiredKeys, keyString)
		}
	}

	// Remove expired keys
	for _, keyString := range expiredKeys {
		apiKey := s.keyCache[keyString]
		delete(s.keyCache, keyString)
		cleanedCount++

		s.logger.Debug("Cleaned up expired API key",
			"id", apiKey.ID,
			"name", apiKey.Name,
			"tenant_id", apiKey.TenantID,
			"expired_at", apiKey.ExpiresAt.Format(time.RFC3339),
			"expired_ago", now.Sub(*apiKey.ExpiresAt).String())
	}

	if cleanedCount > 0 {
		s.logger.Info("API key cleanup completed",
			"cleaned_count", cleanedCount,
			"remaining_keys", len(s.keyCache),
			"next_cleanup", now.Add(10*time.Minute).Format(time.RFC3339))
	} else {
		s.logger.Debug("API key cleanup completed - no expired keys found",
			"remaining_keys", len(s.keyCache))
	}
}

// envAllowDevCORSOrigins is the development opt-in that lets
// CFGMS_ALLOWED_ORIGINS contain plain-HTTP loopback origins (localhost,
// 127.0.0.1, [::1]). Unset, only https:// origins are accepted.
const envAllowDevCORSOrigins = "CFGMS_ALLOW_DEV_CORS_ORIGINS"

// configureCORS sets up the CORS allowed origins.
//
// The default is same-origin only: with CFGMS_ALLOWED_ORIGINS unset the
// allowlist is empty and no cross-origin request is allowed. Entries are
// comma-separated, trimmed, and empties dropped. A non-https:// entry is
// ignored with a warning (not a startup failure), except that
// CFGMS_ALLOW_DEV_CORS_ORIGINS=true also admits http:// loopback origins.
func (s *Server) configureCORS() {
	allowDev := os.Getenv(envAllowDevCORSOrigins) == "true"
	origins := []string{}

	for _, entry := range strings.Split(os.Getenv("CFGMS_ALLOWED_ORIGINS"), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !isAcceptableCORSOrigin(entry, allowDev) {
			s.logger.Warn("Ignoring CORS origin: must be https:// (http:// loopback only with "+envAllowDevCORSOrigins+"=true)",
				"origin", logging.SanitizeLogValue(entry))
			continue
		}
		origins = append(origins, entry)
	}

	s.corsConfig = &CORSConfig{AllowedOrigins: origins}
	if len(origins) == 0 {
		s.logger.Info("CORS: same-origin only (no cross-origin requests allowed)")
		return
	}
	s.logger.Info("CORS configured from environment", "allowed_origins", origins)
}

// isAcceptableCORSOrigin reports whether entry is an https:// origin, or, when
// allowDev is set, an http:// origin whose host is a loopback name.
func isAcceptableCORSOrigin(entry string, allowDev bool) bool {
	u, err := url.Parse(entry)
	if err != nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		if !allowDev {
			return false
		}
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return true
		}
	}
	return false
}

// envAllowEphemeralSecrets is the dev/test-only override that downgrades the
// ephemeral-secret-store hard fail to a WARN. Never set in production: an
// ephemeral store loses all passkeys and account records on controller
// restart, locking out every human account (ADR-021 Amendment 1).
//
// Scope: this flag governs the storage-location decision only. Store creation
// failures and a failing store health check remain fail-closed regardless of
// its value — one flag must not switch off two independent controls.
const envAllowEphemeralSecrets = "CFGMS_ALLOW_EPHEMERAL_SECRETS"

// resolveEphemeralPath normalises p for prefix comparison.
//
// filepath.EvalSymlinks only succeeds on a path that exists, which made the
// comparison asymmetric: os.TempDir() always exists and was resolved, while a
// candidate secrets path that has not been created yet was left as written. The
// two sides then normalised differently and the prefix check missed — on macOS
// (/var/folders/… → /private/var/folders/…) and on Windows (8.3 short names such
// as C:\Users\RUNNER~1 → C:\Users\runneradmin). Linux CI has neither a symlinked
// TMPDIR nor short-name aliasing, so both sides matched there and the defect was
// invisible until the cross-platform build ran in the merge queue.
//
// Because the caller is a fail-closed guard, a miss returns "not ephemeral" and
// lets a controller start with its secret store on a volume that is wiped on
// reboot — the guard failed open on exactly the two platforms it was not
// exercised on.
//
// Resolving the deepest existing ancestor and re-appending the remainder gives
// both sides the same normalisation whether or not the full path exists yet.
func resolveEphemeralPath(p string) string {
	p = filepath.Clean(p)
	rest := ""
	for cur := p; ; {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return filepath.Clean(resolved)
			}
			return filepath.Clean(filepath.Join(resolved, rest))
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			// Reached the root without finding an existing ancestor: nothing is
			// resolvable, so compare the path as written.
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// hasPathPrefix reports whether path sits under prefix, honouring the platform's
// path-case semantics. Windows paths are case-insensitive, so a configured
// C:\TEMP\secrets must match an os.TempDir() of C:\Temp — a case-sensitive
// comparison there would fail open the same way the symlink asymmetry did.
func hasPathPrefix(path, prefix string) bool {
	if runtime.GOOS == "windows" {
		return strings.HasPrefix(strings.ToLower(path), strings.ToLower(prefix))
	}
	return strings.HasPrefix(path, prefix)
}

// isEphemeralSecretsPath returns true when secretsPath lives under a directory
// that is wiped on reboot: os.TempDir(), /dev/shm/, or /run/user/. Symlinks and
// Windows short names are resolved first (see resolveEphemeralPath) so that
// macOS /tmp → /private/tmp, or a path written through an 8.3 alias, cannot
// bypass the check.
func isEphemeralSecretsPath(secretsPath string) bool {
	withSep := func(p string) string {
		return resolveEphemeralPath(p) + string(filepath.Separator)
	}
	p := withSep(secretsPath)
	if hasPathPrefix(p, withSep(os.TempDir())) {
		return true
	}
	// The tmpfs prefixes below are written with forward slashes, but
	// filepath.Clean inside resolveEphemeralPath rewrites separators to the
	// host's — on Windows "/dev/shm/cfgms" becomes "\dev\shm\cfgms" and no
	// forward-slash prefix can ever match. Comparing in slash form keeps the
	// check platform-independent. A POSIX tmpfs path configured on Windows is
	// nonsense either way, but this guard is fail-closed: classifying it as
	// ephemeral is the safe direction.
	slashed := filepath.ToSlash(p)
	for _, prefix := range []string{"/dev/shm/", "/run/user/"} {
		if hasPathPrefix(slashed, prefix) {
			return true
		}
	}
	return false
}

// isDatabaseDSNEphemeral returns true when the database DSN points to an
// in-memory or tmp-path SQLite database that will not survive a restart.
func isDatabaseDSNEphemeral(dsn string) bool {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return false
	}
	if dsn == ":memory:" {
		return true
	}
	// Handle SQLite file URIs: file::memory:, file:/tmp/foo.db, file::memory:?cache=shared
	if strings.HasPrefix(dsn, "file:") {
		filePart := strings.SplitN(dsn[len("file:"):], "?", 2)[0]
		if filePart == ":memory:" || filePart == "" {
			return true
		}
		return isEphemeralSecretsPath(filePart)
	}
	// Bare absolute paths (e.g. "/tmp/foo.db")
	if filepath.IsAbs(dsn) {
		return isEphemeralSecretsPath(dsn)
	}
	return false
}

// isEphemeralSQLitePath returns true when a SQLite database path resolves to a
// database that does not survive a restart: an in-memory database, decided by
// sqlitefile.IsMemoryDSN (the rule the SQLite provider opens the path by, so the
// guard and the backend cannot disagree), or a file under a directory wiped on
// reboot.
func isEphemeralSQLitePath(path string) bool {
	if sqlitefile.IsMemoryDSN(path) {
		return true
	}
	if strings.HasPrefix(path, "file:") {
		return isDatabaseDSNEphemeral(path)
	}
	return isEphemeralSecretsPath(path)
}

// sqliteSecretsPath resolves the SQLite database file that backs the secret
// store: storage.config.path first, then storage.sqlite_path (the key the OSS
// composite storage manager uses). An empty result means the sqlite backend
// would fall back to an in-memory database.
func sqliteSecretsPath(storage *config.StorageConfig) string {
	if v, ok := storage.Config["path"].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return strings.TrimSpace(storage.SQLitePath)
}

// resolveSecretsBackend builds the storage-provider configuration handed to the
// secrets backend and reports why that configuration is ephemeral, if it is.
//
// Constructing the configuration and judging its durability in one place is
// deliberate: the guard must inspect the exact map the backend receives.
// Branching on cfg.Storage.Provider alone let storage.provider: sqlite through
// on the strength of a persistent CFGMS_SECRETS_REPO_PATH — a value the sqlite
// backend never reads, since it keys off "path" and treats an absent "path" as
// ":memory:" (pkg/storage/providers/sqlite/plugin.go getPath).
//
// The returned map is the storage_config passed to the SOPS provider, so the
// judged configuration and the used configuration can no longer diverge.
func resolveSecretsBackend(storage *config.StorageConfig, secretsPath string) (map[string]interface{}, string) {
	switch strings.ToLower(strings.TrimSpace(storage.Provider)) {
	case "database":
		// Database provider consumes the full connection configuration; only an
		// in-memory or tmp-path SQLite DSN is non-durable.
		dsn, _ := storage.Config["dsn"].(string)
		if isDatabaseDSNEphemeral(dsn) {
			return storage.Config, fmt.Sprintf(
				"database DSN %q is ephemeral (in-memory or tmp-path SQLite). "+
					"Passkeys and account records will be lost on controller restart. "+
					"Fix: use a persistent database DSN. "+
					"Dev/test only: set %s=true to override.",
				dsn, envAllowEphemeralSecrets)
		}
		return storage.Config, ""

	case "sqlite":
		backend := make(map[string]interface{}, len(storage.Config)+1)
		for k, v := range storage.Config {
			backend[k] = v
		}
		path := sqliteSecretsPath(storage)
		backend["path"] = path
		switch {
		case path == "":
			return backend, fmt.Sprintf(
				"storage.provider is sqlite but no database path is configured, so the secret "+
					"store resolves to an in-memory database that is discarded on controller "+
					"restart, locking out all human accounts. CFGMS_SECRETS_REPO_PATH does not "+
					"apply to a sqlite-backed secret store. "+
					"Fix: set storage.sqlite_path (or storage.config.path) to a persistent file "+
					"such as /var/lib/cfgms/secrets.db, or use storage.provider: flatfile. "+
					"Dev/test only: set %s=true to override.",
				envAllowEphemeralSecrets)
		case isEphemeralSQLitePath(path):
			return backend, fmt.Sprintf(
				"sqlite database path %q is ephemeral (in-memory, or under a directory wiped on "+
					"reboot). Passkeys and account records will be lost on controller restart. "+
					"Fix: set storage.sqlite_path to a persistent file outside %s. "+
					"Dev/test only: set %s=true to override.",
				path, os.TempDir(), envAllowEphemeralSecrets)
		}
		return backend, ""

	default:
		// File-backed providers (flatfile) store secret data under secretsPath.
		// storage.flatfile_root configures the business-data composite manager,
		// not the secret store, so the resolved secrets path is what matters here.
		backend := map[string]interface{}{"root": secretsPath}
		if isEphemeralSecretsPath(secretsPath) {
			return backend, fmt.Sprintf(
				"secrets path %q is under an ephemeral directory (%s). "+
					"Passkeys and account records stored here will be lost on "+
					"controller restart, locking out all human accounts. "+
					"Fix: set CFGMS_SECRETS_REPO_PATH to a persistent directory outside %s, "+
					"or use storage.provider: database. "+
					"Dev/test only: set %s=true to override.",
				secretsPath, os.TempDir(), os.TempDir(), envAllowEphemeralSecrets)
		}
		return backend, ""
	}
}

// NewSecretStore initializes and returns the central secrets provider for the controller.
// It is exported so that cmd/controller/main.go can initialize the store before logging
// is configured, while server.New continues to call it internally unchanged.
//
// Fail-closed guard: the function refuses to start when the storage
// configuration handed to the secrets backend resolves to an ephemeral location
// — a secrets path under a tmp directory, /dev/shm or /run/user, an in-memory or
// tmp-path database DSN, or a sqlite backend with a missing/in-memory/tmp-path
// database file — because a controller restart would wipe every passkey and
// account record, locking out all human accounts (ADR-021 Amendment 1).
// Set CFGMS_ALLOW_EPHEMERAL_SECRETS=true to downgrade that rejection to a WARN
// for dev/test environments only; store creation and health-check failures stay
// fail-closed regardless.
func NewSecretStore(cfg *config.Config) (secretsif.SecretStore, error) {
	logger := logging.ForComponent("controller")
	if cfg == nil || cfg.Storage == nil {
		return nil, fmt.Errorf("storage configuration is required for secret storage")
	}

	secretsPath, err := resolveSecretsPath(cfg)
	if err != nil {
		return nil, err
	}

	keyFile := strings.TrimSpace(os.Getenv("CFGMS_SECRETS_KEY_FILE"))
	if keyFile == "" {
		return nil, fmt.Errorf("CFGMS_SECRETS_KEY_FILE is required; plaintext secret storage is prohibited")
	}

	allowEphemeral := strings.EqualFold(strings.TrimSpace(os.Getenv(envAllowEphemeralSecrets)), "true")

	// Guard: fail closed on ephemeral secret storage (ADR-021 Amendment 1).
	// A controller restart wipes passkeys and account records stored in
	// ephemeral locations, locking out all human accounts. The decision is made
	// from the storage configuration actually handed to the secrets backend, so
	// no provider can pass the guard on a value it never reads.
	storageConfig, ephemeralReason := resolveSecretsBackend(cfg.Storage, secretsPath)

	if ephemeralReason != "" {
		if !allowEphemeral {
			return nil, fmt.Errorf("refusing ephemeral secret storage — %s", ephemeralReason)
		}
		logger.Warn("DANGER: secret store is using ephemeral storage",
			"reason", logging.SanitizeLogValue(ephemeralReason),
			"risk", "passkeys and account records will be lost on controller restart; all human accounts will be locked out",
			"override", envAllowEphemeralSecrets+"=true")
	}

	// Create secrets provider configuration
	// M-AUTH-1: Encrypt before handing bytes to flat-file or database storage.
	secretsConfig := map[string]interface{}{
		"storage_provider": cfg.Storage.Provider, // Use controller's global storage provider
		"cache_enabled":    true,
		"cache_ttl":        300,  // 5 minutes
		"cache_max_size":   1000, // Cache up to 1000 secrets
		"key_file":         keyFile,
		// storageConfig is the same map the ephemeral guard judged above.
		"storage_config": storageConfig,
	}

	// Create secret store using SOPS provider
	store, err := secretsif.CreateSecretStoreFromConfig("sops", secretsConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create secret store: %w", err)
	}

	// Fail-closed guard: in cluster mode the secret store must have a
	// compare-and-swap that is atomic across controller nodes (Issue #3775).
	//
	// Every credential-issuing transition in this package — enrolment-token spend,
	// approved->collected, CLI-login collect, account revoke, the renewal claim —
	// is guarded by CompareAndSwapSecret and mints a certificate on the strength of
	// winning it. A store whose swap is only node-local lets two nodes both win one
	// approval and both mint a certificate, so it must be refused here rather than
	// documented as a limitation: assertClusterBackendsReady gates the storage
	// provider, and nothing else gates this. The condition is a property of the
	// backend the store was actually built on, asked of the constructed store, not
	// inferred from the provider name.
	if cfg.HA.IsClusterMode() && !secretsif.CompareAndSwapIsClusterAtomic(store) {
		_ = store.Close()
		return nil, fmt.Errorf(
			"cluster mode requires a secret store whose compare-and-swap is atomic across nodes; "+
				"backend %q does not provide one. Configure storage.provider: database (PostgreSQL "+
				"conditional writes) for the secret store, or use a cluster-capable secrets provider",
			cfg.Storage.Provider)
	}

	// Verify store is healthy. Fail closed unconditionally: a broken store at
	// startup means passkeys and account records are inaccessible. This is
	// a separate control from the ephemeral-path guard and is deliberately not
	// governed by envAllowEphemeralSecrets — that flag only downgrades the
	// ephemeral-location rejection, and must never disable store-health
	// validation as a side effect.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.HealthCheck(ctx); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("secret store health check failed: %w", err)
	}

	logger.Info("Secret store initialized",
		"provider", "sops",
		"backend", cfg.Storage.Provider,
		"secrets_path", logging.SanitizeLogValue(secretsPath),
		"encryption", "AES-256-GCM envelope")
	return store, nil
}

// resolveSecretsPath determines the explicit secret-data path: CFGMS_SECRETS_REPO_PATH,
// else data_dir/secrets. Production must never fall back to a shared temporary
// directory, so neither being set is an error.
func resolveSecretsPath(cfg *config.Config) (string, error) {
	secretsPath := os.Getenv("CFGMS_SECRETS_REPO_PATH")
	if secretsPath != "" {
		return secretsPath, nil
	}
	if strings.TrimSpace(cfg.DataDir) == "" {
		return "", fmt.Errorf("secret storage path is required: configure data_dir or CFGMS_SECRETS_REPO_PATH")
	}
	return filepath.Join(cfg.DataDir, "secrets"), nil
}

// M-AUTH-1: API keys are loaded into the memory cache lazily, on first use.
// Issue #4574: what is built up front is the API-key index (key hash → tenant), with
// one store listing, so a cache miss never needs a store-wide scan of its own.
func (s *Server) loadAPIKeysFromStore() error {
	if s.secretStore == nil {
		return nil
	}
	if err := s.refreshAPIKeyIndex(context.Background()); err != nil {
		return fmt.Errorf("failed to build API key index: %w", err)
	}
	s.logger.Info("Secret store ready - API key index built; keys load on first access")
	return nil
}

// Issue #2226, #2780: scanAPIKeysForPrivilegedAccess reports API keys that hold permissions
// requiring assurance levels above AssuranceMachine. Those permissions are unreachable via
// API key (requirePermission returns 403 without a step-up challenge); operators should
// revoke or reprovision the affected keys. The scan consumes permissionAssurance from
// assurance.go so the enforcement and the scan can never drift.
func (s *Server) scanAPIKeysForPrivilegedAccess(ctx context.Context) error {
	if s.secretStore == nil {
		return nil
	}
	secrets, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: string(secretsif.SecretTypeAPIKey),
		},
	})
	if err != nil {
		s.logger.Warn("Startup scan: failed to list API keys from secret store", "error", err)
		return err
	}
	for _, meta := range secrets {
		var overlapping []string
		for _, p := range parsePermissions(meta.Metadata["permissions"]) {
			if req, found := permissionAssurance[p]; found && req.Min > session.AssuranceMachine && !req.AllowMachine {
				overlapping = append(overlapping, p)
			}
		}
		if len(overlapping) > 0 {
			s.logger.Warn(
				"API key holds permissions requiring elevated assurance; "+
					"unreachable via API key — consider revoking this key",
				"key_id", logging.SanitizeLogValue(meta.Metadata["id"]),
				"tenant_id", logging.SanitizeLogValue(meta.TenantID),
				"overlapping_permissions", logging.SanitizeLogValue(strings.Join(overlapping, ",")),
			)
		}
	}
	return nil
}

// Issue #3574: scanAccountsForStalePermissions enumerates every account in the secret
// store and logs a warning for any account whose stored Permissions slice contains an ID that
// isKnownPermission no longer recognizes. Stale grants (permission IDs renamed or removed)
// silently match nothing hasPermission will honor; this scan makes the break observable at
// startup so operators can update affected accounts rather than silently seeing all requests
// denied.
func (s *Server) scanAccountsForStalePermissions(ctx context.Context) error {
	if s.secretStore == nil {
		return nil
	}
	secrets, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: accountSecretType,
		},
	})
	if err != nil {
		s.logger.Warn("Startup scan: failed to list accounts from secret store", "error", err)
		return err
	}
	for _, meta := range secrets {
		var stale []string
		for _, p := range parsePermissions(meta.Metadata["permissions"]) {
			if !isKnownPermission(p) {
				stale = append(stale, p)
			}
		}
		if len(stale) > 0 {
			s.logger.Warn(
				"Account holds unrecognized permission IDs (stale after rename); "+
					"those grants match nothing — update the account's permissions",
				"username", logging.SanitizeLogValue(meta.Metadata["username"]),
				"tenant_id", logging.SanitizeLogValue(meta.TenantID),
				"stale_permissions", logging.SanitizeLogValue(strings.Join(stale, ",")),
			)
		}
	}
	return nil
}
