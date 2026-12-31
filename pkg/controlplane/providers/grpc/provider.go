// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package grpc provides a gRPC-over-QUIC control plane provider implementation.
//
// This provider implements the ControlPlaneProvider interface using a persistent
// bidirectional gRPC ControlChannel stream per steward, enabling direct
// controller-steward communication over QUIC.
package grpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	quicgo "github.com/quic-go/quic-go"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/internal/pendingcmd"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// Mode defines the provider operating mode.
type Mode string

const (
	// ModeServer indicates controller (server) mode.
	ModeServer Mode = "server"

	// ModeClient indicates steward (client) mode.
	ModeClient Mode = "client"
)

// option is an unexported functional option for New.
type option func(*Provider)

// withBackoff injects a custom backoff configuration into the provider.
// Intended for testing only; production code uses the defaults.
func withBackoff(b *backoff) option {
	return func(p *Provider) {
		p.backoffOverride = b
	}
}

// withQUICConfig injects a custom QUIC configuration into the provider.
// Intended for testing only; production code uses the defaults.
func withQUICConfig(cfg *quicgo.Config) option {
	return func(p *Provider) {
		p.quicConfigOverride = cfg
	}
}

// Provider implements the ControlPlaneProvider interface using gRPC-over-QUIC.
type Provider struct {
	mu sync.RWMutex

	// Durable capability writes (server mode) are detached from their stream, so
	// the provider tracks them: capWriteWG counts the writer goroutines, and
	// capWriteStopping (set with capWriteMu held, as shutdown begins) makes
	// beginCapabilityWrite refuse new ones so Add never races the drain's Wait.
	capWriteMu       sync.Mutex
	capWriteWG       sync.WaitGroup
	capWriteStopping bool

	name string
	mode Mode

	// Server-side components
	grpcServer    *grpc.Server
	ownGRPCServer bool // true when this provider created the gRPC server
	listener      *quictransport.Listener
	registry      registry.Registry
	serverImpl    *transportServer

	// Client-side components
	grpcConn      *grpc.ClientConn
	grpcClient    transportpb.StewardTransportClient
	controlStream grpc.BidiStreamingClient[transportpb.ControlMessage, transportpb.ControlMessage]
	// controlSendSlot is a one-place send slot: its holder is the only sender inside
	// controlStream.Send. Each stream has its own, so a send stuck on an old stream
	// cannot hold back the new one.
	controlSendSlot chan struct{}
	// sendMu guards the fields of the current connection (grpcConn, grpcClient,
	// controlStream, controlSendSlot, the stream* facts), the reconnect facts
	// (credGen, dialedGen, dialing, dialWake, dials, closing) and addr while the client
	// reconnects. It does not serialize sends. Never hold it while waiting for the
	// slot or inside Send: closing the connection takes it and ends a stuck Send.
	sendMu sync.Mutex
	// dialing is true while a goroutine owns the reconnect: at most one runs
	// reconnectLoop. The owner gives it up only while a stream is published or when
	// the provider stops, so a lost stream always finds or becomes an owner. The first
	// dials of Start own nothing: a Reconnect during them starts a loop beside them.
	dialing bool
	// dialWake is closed by Reconnect to end the backoff wait in progress.
	dialWake chan struct{}
	// dials holds the connection of every dial in progress: a dial of Start and one of the
	// loop can run together. Reconnect closes them, because their results would not count.
	dials map[*grpc.ClientConn]struct{}
	// closing is closed when every connection that Reconnect has dropped is closed.
	closing       chan struct{}
	connState     atomic.Int32
	onStateChange func(ConnectionState)

	// Shared configuration
	config          map[string]interface{}
	addr            string
	tlsConfig       *tls.Config
	keepalivePeriod time.Duration // 0 = use QUIC default (25s)
	idleTimeout     time.Duration // 0 = use QUIC default (90s)
	// admissionWindow, when set (client mode), makes Start report a definitive
	// identity rejection instead of retrying it: dialInitial stops on one, and
	// after the stream opens Start waits up to admissionWindow for the
	// controller's verdict on the first receive (Issue #4532). 0 keeps retrying
	// every failure until p.ctx is done (Issue #3849).
	admissionWindow time.Duration
	// initialConnectTimeout bounds dialInitial's retries (Issue #4532). 0 retries
	// until p.ctx is done (Issue #3849). It never bounds the established session.
	initialConnectTimeout time.Duration
	// onIdentityRejected, when set, is told once per rejection episode that the
	// controller refused this identity mid-session. identityRejected is true from
	// the first refusal until a message is received (or Reconnect is called).
	onIdentityRejected func(cause error)
	identityRejected   atomic.Bool
	// credGen counts explicit Reconnect calls (new credentials). A stream records
	// the value current when its dial began (streamGen, under sendMu); a refusal on
	// a stream dialled before the latest Reconnect may have presented the old
	// credentials, so it is not a verdict on the new ones and starts no episode.
	// credGen changes only under sendMu, together with the clearing of the stream.
	credGen   atomic.Uint64
	streamGen uint64
	// dialedGen is the credGen of the latest dial. While it is behind credGen, a
	// Reconnect still waits for its dial.
	dialedGen uint64
	// streamReceived is true once a receive loop has taken the published stream.
	streamReceived bool
	// onConnectFailure (client mode), when set, is told the reason of each failed
	// attempt to open the control stream. streamAttempt is the attempt that
	// opened the published stream, under sendMu.
	onConnectFailure func(code, address string)
	streamAttempt    *dialAttempt
	rejectOnce       sync.Once
	rejectedCh       chan struct{}
	rejectErr        error
	firstRecvOnce    sync.Once
	firstRecvCh      chan struct{}
	maxConnections   int
	stewardID        string
	tenantID         string
	logger           logging.Logger
	startTime        time.Time

	// Per-instance overrides injected via constructor options (test-only)
	backoffOverride *backoff
	// panicHook is called after a command handler panic was recovered.
	panicHook func(component string, recovered interface{})
	// reconnectBackoff persists across reconnectLoop invocations so successive
	// refused cycles keep escalating. It must NOT be rebuilt per call: a stream
	// that opens and is then rejected on its first Recv re-enters reconnectLoop,
	// so a per-call backoff restarts at the initial interval every cycle and
	// never grows (Issue #3481).
	reconnectBackoff   *backoff
	backoffMu          sync.Mutex // guards reconnectBackoff
	quicConfigOverride *quicgo.Config

	// approvalChecker gates reconnecting stewards on the ControlChannel path.
	// Nil means "always admit" (default). Injected by WithApprovalChecker for
	// the approval-gate epic (#1690–#1698).
	approvalChecker StewardApprovalChecker

	// revocationChecker refuses peers whose client-certificate serial is revoked
	// (Issue #4930). Nil means "no revocation check" (default); the controller
	// always injects cert.Manager via WithRevocationChecker.
	revocationChecker CertRevocationChecker
	// revocationRecheckInterval is how often an open ControlChannel re-checks
	// its peer serial and the approval of its steward. Zero means defaultRevocationRecheckInterval.
	revocationRecheckInterval time.Duration

	// onConnectHook is called after a steward successfully registers, before the
	// receive loop begins. Nil means no-op (default). Injected via WithOnConnectHook
	// for refresh-on-connect cert delivery (Issue #1817).
	onConnectHook StewardOnConnectHook

	// capabilityRecorder (server mode) keeps each connection's capability record:
	// it resets the durable record to pending when a stream is admitted, before
	// the receive loop starts, and stores what the steward declares or the
	// grace period settles on. Nil means in-memory state only. Injected via
	// WithCapabilityRecorder.
	capabilityRecorder CapabilityRecorder
	// capabilityGrace is how long a connection may stay pending before it is
	// settled at the floor profile. Zero means DefaultCapabilityGrace. Injected
	// via WithCapabilityGrace.
	capabilityGrace time.Duration
	// onLateCapabilities is called once when a declaration arrives after the
	// grace period already settled the connection at the floor profile. Nil is a
	// no-op. Injected via WithOnLateCapabilities.
	onLateCapabilities func(ctx context.Context, stewardID string)

	// declaredCaps (client mode) is the capability declaration sent as the first
	// message of every stream this provider opens, including reconnects. Nil
	// sends none. Set by WithStewardCapabilities and SendCapabilities.
	declaredCapsMu sync.Mutex
	declaredCaps   *types.StewardCapabilities

	// tenantAdmission gates the Register (connect) and ControlChannel heartbeat
	// paths with a per-tenant concurrency limit. Nil means no admission control
	// (default). Injected via WithTenantAdmission (Issue #3759, ADR-031 Decision 6).
	tenantAdmission TenantAdmission

	// eventAdmission gates steward events on the ControlChannel with its own
	// per-tenant queue, separate from tenantAdmission. Nil disables the tenant
	// gate; the per-stream limit applies regardless. Injected via
	// WithEventAdmission (Issue #5120).
	eventAdmission TenantAdmission

	// responseAdmission gates steward responses on the ControlChannel with its
	// own per-tenant queue. Nil disables the tenant gate; the per-stream limit
	// applies regardless. Injected via WithResponseAdmission.
	responseAdmission TenantAdmission

	// stewardTenantResolver maps an mTLS-verified steward identity to its tenant
	// using server-side fleet records, so admission buckets are never keyed on a
	// caller-supplied tenant field. Nil falls back to per-steward buckets.
	// Injected via WithStewardTenantResolver.
	stewardTenantResolver StewardTenantResolver

	// identityConflictObserver is told when a second endpoint opens a
	// ControlChannel for a steward ID that already has a live stream from a
	// different host (ADR-034 §3). Nil = no-op. Injected via
	// WithIdentityConflictObserver.
	identityConflictObserver IdentityConflictObserver

	// peerCredentialObserver is told about revoked and admitted client
	// certificate serials at ControlChannel admission (Issue #5727). Optional.
	peerCredentialObserver PeerCredentialObserver

	// lockdownGate is the default-deny gate on controller-pushed commands
	// (Issue #5665). Nil = no gate. Injected via WithLockdown.
	lockdownGate *interfaces.LockdownGate

	// provenanceChecker compares a connecting host's attributes against the
	// approved record after the revocation and approval gates (ADR-034 §2).
	// Nil = no check. Injected via WithProvenanceChecker.
	provenanceChecker ProvenanceChecker

	// hostAttributes (client mode) supplies the attributes sent in the
	// HostAttrsHeader on each ControlChannel dial. Nil = none sent.
	hostAttributes func() map[string]string

	// Inbound switch (client mode). hooks are the narrow callbacks for the few
	// message kinds a report-only steward accepts; reportOnly makes the receive
	// loop hand commands only to hooks.OnCommand and drop everything else.
	// anchorPool is the trust anchor the per-stream anchor check verifies the
	// server chain against (default: the TLS config's RootCAs). streamChain and
	// streamAnchorOK describe the stream dialAndOpenStream opened last, under
	// sendMu, so each receive loop reads the facts of its own stream.
	inboundMu      sync.RWMutex
	hooks          interfaces.InboundHooks
	reportOnly     atomic.Bool
	anchorPool     *x509.CertPool
	streamChain    []*x509.Certificate
	streamAnchorOK bool
	inboundDropped atomic.Int64

	// Subscription handlers (client mode). commands holds the subscribed command
	// handler and any commands that arrive before it is subscribed (Issue #4678).
	commands *pendingcmd.Queue

	// Server-side tenant binding store. When non-nil, Register() enforces that
	// the registration token (creds.ClientId) maps to a tenant matching creds.TenantId.
	// Injected via Initialize config key "registration_token_store".
	registrationTokenStore business.RegistrationTokenStore
	requireSecurityStores  bool

	// Subscription handlers (server mode)
	eventHandlers     []eventSubscription
	heartbeatHandlers []interfaces.HeartbeatHandler
	responseHandlers  []interfaces.ResponseHandler

	// Lifecycle
	ctx    context.Context
	cancel context.CancelFunc

	// Statistics (atomic for lock-free updates)
	commandsSent       atomic.Int64
	commandsReceived   atomic.Int64
	eventsPublished    atomic.Int64
	eventsReceived     atomic.Int64
	heartbeatsSent     atomic.Int64
	heartbeatsReceived atomic.Int64
	responsesSent      atomic.Int64
	responsesReceived  atomic.Int64
	deliveryFailures   atomic.Int64
	reconnectAttempts  atomic.Int64
	identityMismatches atomic.Int64

	// eventsDropped / heartbeatsDropped count steward messages shed by the tenant
	// gate or the per-stream in-flight limit (Issue #5120).
	eventsDropped     atomic.Int64
	heartbeatsDropped atomic.Int64
	responsesDropped  atomic.Int64

	// Connection timestamps (protected by mu)
	lastConnectedAt    time.Time
	lastDisconnectedAt time.Time
}

// eventSubscription represents an event subscription with filter.
type eventSubscription struct {
	filter  *types.EventFilter
	handler interfaces.EventHandler
}

var (
	_ interfaces.InboundController  = (*Provider)(nil)
	_ interfaces.ResponseSender     = (*Provider)(nil)
	_ interfaces.ResponseSubscriber = (*Provider)(nil)
	_ interfaces.CapabilitiesSender = (*Provider)(nil)
)

// New creates a new gRPC control plane provider.
func New(mode Mode, opts ...option) *Provider {
	p := &Provider{
		name:              "grpc",
		mode:              mode,
		eventHandlers:     []eventSubscription{},
		heartbeatHandlers: []interfaces.HeartbeatHandler{},
		logger:            logging.NewNoopLogger(),
		maxConnections:    50000,
		rejectedCh:        make(chan struct{}),
		firstRecvCh:       make(chan struct{}),
		commands:          pendingcmd.New(pendingcmd.DefaultLimit),
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

func (p *Provider) Name() string { return p.name }

// Registry returns the steward connection registry used by this provider in
// server mode. It is the registry passed via the "registry" Initialize config
// key, or the one auto-created when none was supplied. Controller wiring uses
// this to share a single registry instance with the HTTP API server so
// connection_state stays accurate (Issue #1572).
func (p *Provider) Registry() registry.Registry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.registry
}

// Initialize configures the provider.
//
// Common config keys:
//   - "mode": string - "server" or "client"
//   - "addr": string - Listen address (server) or controller address (client)
//   - "tls_config": *tls.Config - TLS configuration for mTLS
//   - "logger": logging.Logger - Logger (optional)
//   - "keepalive_period": time.Duration - QUIC keepalive interval (optional, default 25s)
//   - "idle_timeout": time.Duration - QUIC idle timeout (optional, default 90s)
//   - "on_state_change": func(ConnectionState) - Connection state change callback (optional, client mode only)
//   - "admission_window": time.Duration - Client mode: Start returns an error wrapping
//     interfaces.ErrIdentityRejected when the controller definitively refuses the identity,
//     waiting up to this long after the stream opens for the verdict (optional; 0 retries
//     every failure until the provider's context ends)
//   - "initial_connect_timeout": time.Duration - Client mode: stop retrying the initial dial after
//     this long and return the last error (optional; 0 retries until the provider's context ends)
//
// Server mode additional keys:
//   - "grpc_server": *grpc.Server - Externally-created gRPC server (optional; when provided,
//     the provider will not create its own QUIC listener or gRPC server)
//   - "registry": registry.Registry - Connection registry (optional, creates one if nil)
//
// Client mode additional keys:
//   - "steward_id": string - This steward's ID
//   - "tenant_id": string - Tenant ID (optional)
func (p *Provider) Initialize(ctx context.Context, config map[string]interface{}) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.config = config

	if modeStr, ok := config["mode"].(string); ok {
		p.mode = Mode(modeStr)
	}

	if logger, ok := config["logger"].(logging.Logger); ok {
		p.logger = logger
	}

	if addr, ok := config["addr"].(string); ok {
		p.addr = addr
	}

	if tlsCfg, ok := config["tls_config"].(*tls.Config); ok {
		p.tlsConfig = tlsCfg
	}

	if kp, ok := config["keepalive_period"].(time.Duration); ok {
		p.keepalivePeriod = kp
	}
	if it, ok := config["idle_timeout"].(time.Duration); ok {
		p.idleTimeout = it
	}
	if aw, ok := config["admission_window"].(time.Duration); ok {
		if aw < 0 {
			return fmt.Errorf("admission_window must not be negative")
		}
		p.admissionWindow = aw
	}
	if ict, ok := config["initial_connect_timeout"].(time.Duration); ok {
		if ict < 0 {
			return fmt.Errorf("initial_connect_timeout must not be negative")
		}
		p.initialConnectTimeout = ict
	}
	if max, ok := config["max_connections"].(int); ok {
		if max < 1 {
			return fmt.Errorf("max_connections must be at least 1")
		}
		p.maxConnections = max
	}
	if cb, ok := config["on_state_change"].(func(ConnectionState)); ok {
		p.onStateChange = cb
	}

	switch p.mode {
	case ModeServer:
		return p.initializeServer(config)
	case ModeClient:
		return p.initializeClient(config)
	default:
		return fmt.Errorf("invalid mode: %s (must be 'server' or 'client')", p.mode)
	}
}

func (p *Provider) initializeServer(config map[string]interface{}) error {
	// Accept an externally-created gRPC server (Story #515: shared CP+DP server).
	// When provided, the provider will not create its own QUIC listener or gRPC server.
	if srv, ok := config["grpc_server"].(*grpc.Server); ok && srv != nil {
		p.grpcServer = srv
		p.ownGRPCServer = false
		p.logger.Info("CP provider using external gRPC server (ownGRPCServer=false)")
	} else {
		p.ownGRPCServer = true
		p.logger.Info("CP provider will create own gRPC server (ownGRPCServer=true)")
		if p.addr == "" {
			return fmt.Errorf("server mode requires 'addr' or 'grpc_server' in config")
		}
		if p.tlsConfig == nil {
			return fmt.Errorf("server mode requires 'tls_config' when creating own gRPC server")
		}
	}

	if reg, ok := config["registry"].(registry.Registry); ok {
		p.registry = reg
	} else {
		p.registry = registry.NewRegistry()
	}

	if ts, ok := config["registration_token_store"].(business.RegistrationTokenStore); ok {
		p.registrationTokenStore = ts
	}
	if required, _ := config["require_security_stores"].(bool); required {
		p.requireSecurityStores = true
		if p.approvalChecker == nil {
			return fmt.Errorf("server mode requires an approval checker")
		}
		if p.registrationTokenStore == nil {
			return fmt.Errorf("server mode requires a registration token store")
		}
		if _, ok := p.registrationTokenStore.(business.RegistrationTokenClaimer); !ok {
			return fmt.Errorf("server mode requires atomic registration token claiming")
		}
	}

	return nil
}

func (p *Provider) initializeClient(config map[string]interface{}) error {
	if p.addr == "" {
		return fmt.Errorf("client mode requires 'addr' in config")
	}
	if p.tlsConfig == nil {
		return fmt.Errorf("client mode requires 'tls_config' in config")
	}

	stewardID, ok := config["steward_id"].(string)
	if !ok || stewardID == "" {
		return fmt.Errorf("client mode requires 'steward_id' in config")
	}
	p.stewardID = stewardID

	if tenantID, ok := config["tenant_id"].(string); ok {
		p.tenantID = tenantID
	}

	return nil
}

// Start begins control plane operation.
func (p *Provider) Start(ctx context.Context) error {
	p.mu.Lock()
	p.ctx, p.cancel = context.WithCancel(ctx)
	p.resumeCapabilityWrites()
	p.startTime = time.Now()
	mode := p.mode

	switch mode {
	case ModeServer:
		defer p.mu.Unlock()
		return p.startServer()
	case ModeClient:
		// startClient manages its own locking rather than holding mu for the
		// duration of this call -- see its doc comment.
		p.mu.Unlock()
		return p.startClient()
	default:
		p.mu.Unlock()
		return fmt.Errorf("provider not initialized")
	}
}

// quicConfig returns a *quicgo.Config with any user overrides, or nil for defaults.
func (p *Provider) quicConfig() *quicgo.Config {
	if p.quicConfigOverride != nil {
		return p.quicConfigOverride
	}
	if p.keepalivePeriod == 0 && p.idleTimeout == 0 {
		return nil // use QUIC transport defaults
	}
	cfg := &quicgo.Config{}
	if p.keepalivePeriod > 0 {
		cfg.KeepAlivePeriod = p.keepalivePeriod
	}
	if p.idleTimeout > 0 {
		cfg.MaxIdleTimeout = p.idleTimeout
	}
	return cfg
}

func (p *Provider) startServer() error {
	p.serverImpl = &transportServer{provider: p}

	if p.ownGRPCServer {
		ql, err := quictransport.ListenWithLimits(
			p.addr,
			p.tlsConfig,
			p.quicConfig(),
			quictransport.LimitsForMaxConnections(p.maxConnections),
		)
		if err != nil {
			return fmt.Errorf("failed to start QUIC listener: %w", err)
		}
		p.listener = ql

		p.grpcServer = grpc.NewServer(
			grpc.Creds(quictransport.TransportCredentials()),
		)
		transportpb.RegisterStewardTransportServer(p.grpcServer, p.serverImpl)

		// Capture local references: ForceStop/stopServer may nil the shared
		// fields before this goroutine runs, and reading p.grpcServer inside
		// the goroutine would then panic.
		grpcSrv := p.grpcServer
		go func() {
			if err := grpcSrv.Serve(ql); err != nil {
				p.logger.Error("gRPC server stopped", "error", logging.SanitizeLogValue(err.Error()))
			}
		}()

		p.logger.Info("gRPC control plane server started", "addr", logging.SanitizeLogValue(p.addr))
	} else {
		// External gRPC server (Story #515): the caller is responsible for
		// registering a composite handler and starting the server. We only
		// create serverImpl so ServerHandler() returns a usable handler.
		p.logger.Info("gRPC control plane handler attached to existing gRPC server")
	}

	return nil
}

// startClient performs the initial ControlChannel dial. Unlike startServer,
// it is NOT called with p.mu held: dialInitial retries the dial until p.ctx
// is done, and a concurrent Stop() needs p.mu.Lock() to reach p.cancel() and
// unblock that retry. Holding mu here would make Stop() wait on the very
// thing only Stop() can end -- the same reason reconnectLoop never holds mu
// across dialAndOpenStream or its own backoff wait.
func (p *Provider) startClient() error {
	p.setState(StateConnecting)

	// A Reconnect meanwhile makes the dial in progress fail and has its own loop, which
	// may have connected the client by the time dialInitial gives up.
	if err := p.dialInitial(); err != nil && p.getState() != StateConnected {
		p.setState(StateDisconnected)
		return err
	}

	p.mu.Lock()
	p.lastConnectedAt = time.Now()
	p.mu.Unlock()
	p.setState(StateConnected)

	go p.clientReceiveLoop()

	if p.admissionWindow > 0 {
		if err := p.awaitAdmission(); err != nil {
			p.setState(StateDisconnected)
			return err
		}
	}

	p.logger.Info("gRPC control plane client connected", "addr", logging.SanitizeLogValue(p.addr), "steward_id", logging.SanitizeLogValue(p.stewardID))
	return nil
}

// awaitAdmission waits for the controller's verdict on a just-opened stream. The
// controller sends nothing when it admits a stream and refuses one by ending it
// with a status, which the first Recv observes within a round trip of its
// approval check. So a refusal inside the window is reported; a first message,
// or the window elapsing with neither, counts as admitted (Issue #4532).
func (p *Provider) awaitAdmission() error {
	timer := time.NewTimer(p.admissionWindow)
	defer timer.Stop()
	select {
	case <-p.rejectedCh:
		return p.rejectErr
	case <-p.firstRecvCh:
		return nil
	case <-timer.C:
		return nil
	case <-p.ctx.Done():
		return p.ctx.Err()
	}
}

// markIdentityRejected records the first definitive identity rejection and
// returns it wrapped in interfaces.ErrIdentityRejected.
func (p *Provider) markIdentityRejected(cause error) error {
	p.rejectOnce.Do(func() {
		sentinel := interfaces.ErrIdentityRejected
		if isIdentityInUse(cause) {
			sentinel = interfaces.ErrIdentityInUse
		}
		p.rejectErr = fmt.Errorf("%w: %v", sentinel, cause)
		close(p.rejectedCh)
	})
	return p.rejectErr
}

// noteStreamRefusal records err for awaitAdmission when it is the controller
// refusing this identity, and starts a rejection episode when the stream that
// carried it was dialled with the current credentials (generation gen).
func (p *Provider) noteStreamRefusal(err error, gen uint64) {
	if !isIdentityRejection(err) {
		return
	}
	_ = p.markIdentityRejected(err)
	if p.beginRejection(gen) && p.onIdentityRejected != nil {
		// On its own goroutine, so it can never stall the receive loop.
		go p.onIdentityRejected(err)
	}
}

// beginRejection starts a rejection episode for a refusal at generation gen. It reports
// false when the refusal is older than the latest Reconnect or an episode lasts already
// (the reconnect loop being refused again). A Reconnect cannot come between the look at
// the generation and the start: it would end the episode it never saw.
func (p *Provider) beginRejection(gen uint64) bool {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	return gen == p.credGen.Load() && p.identityRejected.CompareAndSwap(false, true)
}

// endRejection ends the rejection episode and the escalation of the backoff for a message
// received at generation gen. A message of a stream older than the latest Reconnect says
// nothing about the new credentials.
func (p *Provider) endRejection(gen uint64) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if gen != p.credGen.Load() {
		return
	}
	p.resetReconnectBackoff()
	p.identityRejected.Store(false)
}

// IdentityRejectionActive reports whether the controller's refusal of this
// identity is still unanswered by a received message.
func (p *Provider) IdentityRejectionActive() bool {
	return p.identityRejected.Load()
}

// isIdentityRejection reports whether err is the controller definitively refusing
// this steward's identity: an Unauthenticated or PermissionDenied control-channel
// status, which the controller returns only after authenticating the TLS peer and
// looking the steward up (unknown, deregistered or revoked steward).
//
// TLS handshake failures are deliberately NOT rejections, even certificate ones:
// they have transient causes that must never cost a healthy steward its one-time
// registration token. A controller whose clock is skewed rejects a valid client
// certificate as not yet valid or expired (Go's TLS server sends bad_certificate
// for every verification failure), and a TLS-intercepting proxy presents a
// certificate the stored CA does not trust. A steward whose controller is truly
// gone is re-enrolled explicitly with install --reenroll (Issue #4532).
func isIdentityRejection(err error) bool {
	if err == nil {
		return false
	}
	s, ok := status.FromError(err)
	if !ok {
		return false
	}
	switch s.Code() {
	case codes.Unauthenticated, codes.PermissionDenied:
		return true
	}
	return false
}

// isIdentityInUse reports whether err is the controller's IDENTITY_IN_USE
// refusal: a PermissionDenied status carrying an ErrorInfo detail with that
// reason in the cfgms.io domain (ADR-034 §4).
func isIdentityInUse(err error) bool {
	s, ok := status.FromError(err)
	if !ok || s.Code() != codes.PermissionDenied {
		return false
	}
	for _, d := range s.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok &&
			info.GetReason() == identityInUseReason && info.GetDomain() == identityInUseDomain {
			return true
		}
	}
	return false
}

// identityInUseError builds the refusal returned to a connection that copies an
// identity already in use. The text is fixed: it never names the other
// endpoint's address, hostname or provenance.
func identityInUseError() error {
	st := status.New(codes.PermissionDenied, "steward identity is in use by another device")
	withDetail, err := st.WithDetails(&errdetails.ErrorInfo{Reason: identityInUseReason, Domain: identityInUseDomain})
	if err != nil {
		return st.Err()
	}
	return withDetail.Err()
}

// dialInitial repeats dialAndOpenStream, using the same escalating backoff as
// reconnectLoop, until it succeeds or p.ctx is done.
//
// A single dialAndOpenStream attempt can hit gRPC-go's own per-attempt
// connect ceiling (MinConnectTimeout, 20s by default) before a QUIC+TLS
// handshake completes under CPU contention -- even though the peer is
// already listening -- and because ControlChannel is a fail-fast call (no
// WaitForReady), that one failed attempt surfaces immediately as Unavailable.
// Bumping the per-attempt ceiling would only move the same race to a bigger
// number. Retrying against the caller's own context instead makes the
// initial connect deterministic under load: as long as the caller does not
// impose its own deadline, the dial keeps trying until the peer is reachable
// (Issue #3849).
//
// When admissionWindow is set, a definitive identity rejection stops retrying and
// is returned wrapping interfaces.ErrIdentityRejected (Issue #4532): a steward
// reconnecting with a stored identity falls back to registration only then. An
// unreachable or slow controller is retried until p.ctx is done, or until
// initialConnectTimeout elapses when it is set: the budget covers only this
// initial connect, never the session p.ctx governs, and lets a steward with a
// stored identity move on to re-admission (Issue #4532).
func (p *Provider) dialInitial() error {
	b := defaultBackoff()
	var deadline time.Time
	if p.initialConnectTimeout > 0 {
		deadline = time.Now().Add(p.initialConnectTimeout)
	}
	for {
		err := p.dialAndOpenStream()
		if err == nil {
			return nil
		}
		if p.admissionWindow > 0 && isIdentityRejection(err) {
			return p.markIdentityRejected(err)
		}

		select {
		case <-p.ctx.Done():
			return err
		default:
		}

		wait := b.next()
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return fmt.Errorf("initial connect gave up after %s: %w", p.initialConnectTimeout, err)
			}
			if wait > remaining {
				wait = remaining
			}
		}

		timer := time.NewTimer(wait)
		select {
		case <-p.ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
}

// dialAndOpenStream makes one attempt to open the control stream and reports the
// reason when it fails.
func (p *Provider) dialAndOpenStream() error {
	attempt := &dialAttempt{}
	err := p.openStream(attempt)
	if err != nil {
		p.reportConnectFailure(attempt, err)
	}
	return err
}

// openStream creates a new gRPC client connection over QUIC and opens the
// ControlChannel bidi stream, recording the attempt in attempt. On failure, or when the
// provider was stopped or Reconnect was called meanwhile, the new connection is closed. On
// success, a connection it replaces is closed.
func (p *Provider) openStream(attempt *dialAttempt) error {
	// Check context before attempting to dial
	select {
	case <-p.ctx.Done():
		return p.ctx.Err()
	default:
	}

	// sendMu serializes the read of addr with the test helper restartServerAndRepoint.
	p.sendMu.Lock()
	addr := p.addr
	gen := p.credGen.Load()
	p.dialedGen = gen
	p.sendMu.Unlock()
	attempt.addr, attempt.gen = addr, gen

	dialer := attempt.record(quictransport.NewDialer(p.tlsConfig, p.quicConfig()))

	conn, err := grpc.NewClient(
		quictransport.DialTarget(addr),
		grpc.WithContextDialer(dialer),
		grpc.WithTransportCredentials(quictransport.TransportCredentials()),
	)
	if err != nil {
		return fmt.Errorf("failed to create gRPC client: %w", err)
	}
	if !p.registerDial(conn, gen) {
		_ = conn.Close()
		return errDialSuperseded
	}
	defer p.unregisterDial(conn)

	stream, err := transportpb.NewStewardTransportClient(conn).ControlChannel(p.streamContext())
	if err != nil {
		// Before the close, which ends a dial still in progress with its own error.
		attempt.seal()
		_ = conn.Close()
		return fmt.Errorf("failed to open ControlChannel: %w", err)
	}

	chain := peerCertChain(stream.Context())

	// The declaration is the stream's first message, sent before the stream is
	// published for any other send.
	p.declareCapabilitiesOnStream(stream)

	attempt.seal()
	return p.publishStream(conn, stream, attempt, chain)
}

// errDialSuperseded ends a dial that began before the latest Reconnect: it may have
// presented the old credentials.
var errDialSuperseded = errors.New("reconnect was requested during the dial")

// registerDial records conn, dialled at generation gen, so that the next Reconnect ends the
// dial. It reports false when Reconnect was called since the dial began.
func (p *Provider) registerDial(conn *grpc.ClientConn, gen uint64) bool {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if gen != p.credGen.Load() {
		return false
	}
	if p.dials == nil {
		p.dials = make(map[*grpc.ClientConn]struct{})
	}
	p.dials[conn] = struct{}{}
	return true
}

// unregisterDial forgets conn when its dial has ended.
func (p *Provider) unregisterDial(conn *grpc.ClientConn) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	delete(p.dials, conn)
}

// publishStream makes stream, opened by attempt, the current one and closes the
// connection it replaces. When the provider was stopped or Reconnect was called since the
// dial began, it closes conn instead and returns an error.
func (p *Provider) publishStream(conn *grpc.ClientConn, stream grpc.BidiStreamingClient[transportpb.ControlMessage, transportpb.ControlMessage], attempt *dialAttempt, chain []*x509.Certificate) error {
	gen := attempt.gen
	anchorOK := p.anchorCheck(chain)

	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	// Stop cancels p.ctx before it closes the published connection under sendMu. A
	// connection published after that would never be closed.
	err := p.ctx.Err()
	if err == nil && gen != p.credGen.Load() {
		err = errDialSuperseded
	}
	if err != nil {
		_ = conn.Close()
		return err
	}
	if replaced := p.withdrawConnLocked(); replaced != nil {
		_ = replaced.Close()
	}
	p.grpcConn = conn
	p.grpcClient = transportpb.NewStewardTransportClient(conn)
	p.controlStream = stream
	p.controlSendSlot = make(chan struct{}, 1)
	p.streamGen = gen
	p.streamChain = chain
	p.streamAnchorOK = anchorOK
	p.streamReceived = false
	p.streamAttempt = attempt
	return nil
}

// streamContext returns the provider context, carrying the host attributes header when
// this host reports any.
func (p *Provider) streamContext() context.Context {
	if p.hostAttributes == nil {
		return p.ctx
	}
	enc := encodeHostAttrs(p.hostAttributes())
	if enc == "" {
		return p.ctx
	}
	return metadata.AppendToOutgoingContext(p.ctx, HostAttrsHeader, enc)
}

// peerCertChain returns the certificate chain the stream's peer presented, or nil
// when ctx carries no TLS peer.
func peerCertChain(ctx context.Context) []*x509.Certificate {
	pr, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	ti, ok := pr.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil
	}
	return ti.State.PeerCertificates
}

// clientReceiveLoop reads messages from the published ControlChannel stream and
// dispatches them. When that stream breaks, it runs the reconnection loop unless the
// provider is shutting down or the stream is no longer the published one. It returns
// at once when no stream is published or another receive loop has taken it: after a
// Reconnect in between, the owner of the reconnect starts the next receive loop.
func (p *Provider) clientReceiveLoop() {
	// The stream's facts are captured once: the fields change with the next dial.
	p.sendMu.Lock()
	if p.controlStream == nil || p.streamReceived {
		p.sendMu.Unlock()
		return
	}
	p.streamReceived = true
	conn := p.grpcConn
	stream := p.controlStream
	gen := p.streamGen
	chain := p.streamChain
	anchorOK := p.streamAnchorOK
	attempt := p.streamAttempt
	p.sendMu.Unlock()
	received := false
	peerChain := interfaces.PeerChain(func() []*x509.Certificate { return chain })

	for {
		msg, err := stream.Recv()
		if err == nil {
			// The stream has proven it can carry traffic, so this connection
			// counts as a genuine success and the escalating backoff is cleared.
			// Doing it here rather than at stream-open is what keeps a
			// persistently-refused steward escalating while leaving an ordinary
			// transport drop reconnecting promptly (Issue #3481).
			p.endRejection(gen)
			received = true
			p.firstRecvOnce.Do(func() { close(p.firstRecvCh) })
		}
		if err != nil {
			// The stream is withdrawn before the refusal is recorded: Start returns on the
			// record, and a refused client must not look connected then.
			reconnect := p.closeEndedConn(conn)
			// Reconnection below is unchanged by a refusal: a steward refused mid-session
			// keeps retrying (Issue #4532).
			// Before the refusal is recorded, so that the callback has run when Start returns.
			p.reportRefusedStream(attempt, received, err)
			p.noteStreamRefusal(err, gen)
			if !reconnect {
				return
			}
			if p.ctx.Err() == nil {
				p.logger.Error("ControlChannel receive error", "error", logging.SanitizeLogValue(err.Error()))
			}
			// Ends at once when the provider stops.
			p.reconnectLost()
			return
		}

		p.dispatchInbound(msg, peerChain, anchorOK)
	}
}

// closeEndedConn closes conn, whose stream has ended, and withdraws it. It reports true when
// the caller now owns the reconnect. It reports false when conn is no longer the published
// connection (another one replaced it, or Reconnect or Stop withdrew it) or when the
// reconnect has an owner already. A second reconnect would only take down the new one.
//
// It closes conn before it releases sendMu. Otherwise a Stop in between would find no
// connection to close and return while conn is still open.
func (p *Provider) closeEndedConn(conn *grpc.ClientConn) (reconnect bool) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.grpcConn != conn {
		return false
	}
	p.withdrawConnLocked()
	_ = conn.Close()
	return p.claimReconnectLocked()
}

// withdrawConnLocked clears the published connection and its stream and returns the
// connection, or nil without one. The caller holds sendMu and closes the connection, which
// ends the stream. CloseSend would race with the Recv in clientReceiveLoop.
func (p *Provider) withdrawConnLocked() *grpc.ClientConn {
	conn := p.grpcConn
	p.controlStream = nil
	p.grpcConn = nil
	return conn
}

// claimReconnectLocked makes the caller the owner of the reconnect and reports true, or
// reports false when it has an owner already. The caller holds sendMu.
func (p *Provider) claimReconnectLocked() bool {
	if p.dialing {
		return false
	}
	p.dialing = true
	return true
}

// dispatchInbound is the client receive switch. Command goes to the normal
// subscription, or in report-only to the locked-trust handler; TamperState and
// RepairRequest follow their signal rules; every other payload kind, including
// one this build does not know, is dropped and counted.
func (p *Provider) dispatchInbound(msg *transportpb.ControlMessage, peerChain interfaces.PeerChain, anchorOK bool) {
	switch payload := msg.GetPayload().(type) {
	case *transportpb.ControlMessage_Command:
		p.receiveCommandMessage(payload.Command, peerChain)
	case *transportpb.ControlMessage_TamperState:
		p.receiveTamperState(payload.TamperState, anchorOK)
	case *transportpb.ControlMessage_RepairRequest:
		p.receiveRepairRequest(payload.RepairRequest, anchorOK)
	case *transportpb.ControlMessage_Event:
		p.dropInbound("event")
	case *transportpb.ControlMessage_Heartbeat:
		p.dropInbound("heartbeat")
	case *transportpb.ControlMessage_Response:
		p.dropInbound("response")
	default:
		// A payload kind this build does not know, or no payload at all.
		p.dropInbound("unknown")
	}
}

// receiveCommandMessage routes one received command.
func (p *Provider) receiveCommandMessage(pb *transportpb.Command, peerChain interfaces.PeerChain) {
	sc := signedCommandFromProto(pb)
	p.commandsReceived.Add(1)

	// Report-only enforces nothing the controller sends: a command goes only to
	// the locked-trust handler, and is dropped when there is none.
	if p.reportOnly.Load() {
		p.deliverLockedCommand(sc, peerChain)
		return
	}

	// The controller sends on-connect commands (the signing-cert refresh,
	// queued deliveries) as soon as this stream registers, which is before
	// the steward has subscribed. Those are held and delivered on
	// SubscribeCommands rather than dropped (Issue #4678).
	handler, dropped := p.commands.Admit(sc)
	if dropped {
		p.deliveryFailures.Add(1)
		p.logger.Warn("command dropped: received before subscription and the pending-command backlog is full",
			"command_id", logging.SanitizeLogValue(sc.Command.ID),
			"command_type", logging.SanitizeLogValue(string(sc.Command.Type)))
	}
	if handler != nil {
		go p.handleCommand(handler, sc)
	}
}

// Bounds on the fixed-shape inbound signals. A signal over a bound is
// malformed and ignored, never truncated and acted on.
const (
	maxRepairIDLen         = 128
	maxApprovedLossCodes   = 64
	maxApprovedLossCodeLen = 128
	maxRepairDigestLen     = 256
	maxRepairSignatureLen  = 16 << 10
	maxRepairChainPEMLen   = 64 << 10
)

// SetInboundHooks replaces the client-mode inbound callbacks.
func (p *Provider) SetInboundHooks(hooks interfaces.InboundHooks) {
	p.inboundMu.Lock()
	p.hooks = hooks
	p.inboundMu.Unlock()
}

// SetReportOnly switches the receive loop between normal operation and
// report-only. It takes effect for the next message received.
func (p *Provider) SetReportOnly(on bool) { p.reportOnly.Store(on) }

// InboundDropped returns how many inbound payloads the receive switch dropped.
func (p *Provider) InboundDropped() int64 { return p.inboundDropped.Load() }

// WithTrustAnchor sets the pool the per-stream anchor check verifies the server
// chain against. By default the check uses the TLS config's RootCAs, which is
// the same anchor the handshake verified; setting it separately makes the check
// an explicit, independent step.
func WithTrustAnchor(pool *x509.CertPool) option {
	return func(p *Provider) { p.anchorPool = pool }
}

// anchorCheck reports whether the server chain verifies against the trust
// anchor. A missing anchor or chain fails the check. It never looks at the
// baked fingerprint list: connecting and reporting must survive a controller
// root rotation.
func (p *Provider) anchorCheck(chain []*x509.Certificate) bool {
	pool := p.anchorPool
	if pool == nil && p.tlsConfig != nil {
		pool = p.tlsConfig.RootCAs
	}
	if pool == nil || len(chain) == 0 {
		return false
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         pool,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err == nil
}

// dropInbound counts a dropped inbound payload and tells the OnDropped hook.
func (p *Provider) dropInbound(kind string) {
	p.inboundDropped.Add(1)
	p.inboundMu.RLock()
	fn := p.hooks.OnDropped
	p.inboundMu.RUnlock()
	if fn != nil {
		fn(kind)
	}
}

// deliverLockedCommand hands a report-only command to the locked-trust handler,
// or drops it when none is installed.
func (p *Provider) deliverLockedCommand(sc *types.SignedCommand, chain interfaces.PeerChain) {
	p.inboundMu.RLock()
	fn := p.hooks.OnCommand
	p.inboundMu.RUnlock()
	if fn == nil || sc == nil {
		p.dropInbound("command")
		return
	}
	go p.handleCommand(func(ctx context.Context, c *types.SignedCommand) error {
		return fn(ctx, c, chain)
	}, sc)
}

// hasUnknownFields reports whether a message carries fields outside its fixed
// shape, which makes it malformed.
func hasUnknownFields(m interface{ ProtoReflect() protoreflect.Message }) bool {
	return len(m.ProtoReflect().GetUnknown()) > 0
}

// receiveTamperState applies the TamperState signal rules: locked=true is always
// honored (it only lowers trust); locked=false only on a session whose server
// certificate verified against the anchor. A nil or malformed signal is ignored.
func (p *Provider) receiveTamperState(ts *transportpb.TamperState, anchorOK bool) {
	if ts == nil || hasUnknownFields(ts) {
		p.dropInbound("tamper_state")
		return
	}
	if !ts.GetLocked() && !anchorOK {
		p.dropInbound("tamper_state")
		return
	}
	p.inboundMu.RLock()
	fn := p.hooks.OnTamperState
	p.inboundMu.RUnlock()
	if fn == nil {
		p.dropInbound("tamper_state")
		return
	}
	fn(ts.GetLocked())
}

// receiveRepairRequest applies the RepairRequest rules: it is delivered only on
// a session that passed the anchor check, and only when it has a repair ID, no
// unknown fields and every field within its bound. The signature itself is
// checked by the repair handler, not here.
func (p *Provider) receiveRepairRequest(rr *transportpb.RepairRequest, anchorOK bool) {
	if !anchorOK || !wellFormedRepair(rr) {
		p.dropInbound("repair_request")
		return
	}
	p.inboundMu.RLock()
	fn := p.hooks.OnRepair
	p.inboundMu.RUnlock()
	if fn == nil {
		p.dropInbound("repair_request")
		return
	}
	fn(repairRequestFromProto(rr))
}

func wellFormedRepair(rr *transportpb.RepairRequest) bool {
	if rr == nil || hasUnknownFields(rr) || rr.GetRepairId() == "" {
		return false
	}
	return repairFieldsWithinBounds(rr) && lossCodesValid(rr.GetApprovedLossCodes())
}

func repairFieldsWithinBounds(rr *transportpb.RepairRequest) bool {
	return len(rr.GetRepairId()) <= maxRepairIDLen &&
		len(rr.GetLossDigest()) <= maxRepairDigestLen &&
		len(rr.GetSignature()) <= maxRepairSignatureLen &&
		len(rr.GetSignerChainPem()) <= maxRepairChainPEMLen
}

func lossCodesValid(codes []string) bool {
	if len(codes) > maxApprovedLossCodes {
		return false
	}
	for _, code := range codes {
		if code == "" || len(code) > maxApprovedLossCodeLen {
			return false
		}
	}
	return true
}

// nextReconnectBackoff returns the next reconnect delay and the attempt number
// it corresponds to, lazily creating the provider-scoped backoff on first use.
//
// The backoff deliberately lives on the Provider: an admission refusal does not
// fail dialAndOpenStream (the stream opens; the rejection surfaces on the first
// Recv), so clientReceiveLoop re-enters reconnectLoop on every refusal. A backoff
// built per reconnectLoop call therefore restarted at its initial interval every
// cycle and never grew — measured live at "attempt 1, backoff 1s" indefinitely,
// 78 MB of controller log in a day from three refused stewards (Issue #3481).
func (p *Provider) nextReconnectBackoff() (time.Duration, int) {
	p.backoffMu.Lock()
	defer p.backoffMu.Unlock()
	b := p.reconnectBackoffLocked()
	return b.next(), b.attempt
}

// firstReconnectBackoff returns the wait of a first attempt and leaves the escalation
// as it is.
func (p *Provider) firstReconnectBackoff() time.Duration {
	p.backoffMu.Lock()
	defer p.backoffMu.Unlock()
	first := *p.reconnectBackoffLocked()
	first.reset()
	return first.next()
}

func (p *Provider) reconnectBackoffLocked() *backoff {
	if p.reconnectBackoff == nil {
		p.reconnectBackoff = defaultBackoff()
		if p.backoffOverride != nil {
			p.reconnectBackoff = &backoff{
				initial:    p.backoffOverride.initial,
				max:        p.backoffOverride.max,
				multiplier: p.backoffOverride.multiplier,
				jitter:     p.backoffOverride.jitter,
			}
		}
	}
	return p.reconnectBackoff
}

// resetReconnectBackoff clears the escalating reconnect backoff after a stream
// has demonstrably carried a message.
func (p *Provider) resetReconnectBackoff() {
	p.backoffMu.Lock()
	defer p.backoffMu.Unlock()
	if p.reconnectBackoff != nil {
		p.reconnectBackoff.reset()
	}
}

// reconnectLost reports the loss of the connection and dials a new one. The caller owns
// the reconnect.
func (p *Provider) reconnectLost() {
	p.setState(StateDisconnected)
	p.mu.Lock()
	p.lastDisconnectedAt = time.Now()
	p.mu.Unlock()

	p.reconnectLoop()
}

// reconnectLoop attempts to re-establish the ControlChannel with exponential backoff.
// The caller owns the reconnect (claimReconnectLocked). The loop gives it up when a stream
// dialled after the latest Reconnect is published, or when the provider stops.
func (p *Provider) reconnectLoop() {
	for {
		attempt, ok := p.waitToDial()
		if !ok {
			break
		}
		if err := p.dialAndOpenStream(); err != nil {
			p.logger.Warn("reconnection failed", "error", logging.SanitizeLogValue(err.Error()), "attempt", attempt)
			continue
		}

		// The stream is OPEN, which is not the same as usable: a server-side
		// admission refusal is delivered on the first Recv, not by
		// dialAndOpenStream. Resetting the backoff here therefore rewarded a
		// connection that was about to be rejected. The reset now happens in
		// clientReceiveLoop once a message has actually been received, so a
		// stream that never carries one keeps escalating (Issue #3481).
		p.setState(StateConnected)
		p.mu.Lock()
		p.lastConnectedAt = time.Now()
		p.mu.Unlock()

		addr, ok := p.releaseReconnect()
		if !ok {
			continue
		}
		p.logger.Info("reconnected to controller", "addr", logging.SanitizeLogValue(addr), "steward_id", logging.SanitizeLogValue(p.stewardID))

		// The receive loop starts only after the release, so when its stream breaks it
		// can become the next owner.
		go p.clientReceiveLoop()
		return
	}

	p.sendMu.Lock()
	p.dialing = false
	p.sendMu.Unlock()
	p.setState(StateDisconnected)
}

// releaseReconnect gives up the ownership of the reconnect and reports the address when a
// stream dialled after the latest Reconnect is published. Otherwise ok is false and the
// caller stays the owner: it has to dial again.
func (p *Provider) releaseReconnect() (addr string, ok bool) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.controlStream == nil || p.streamGen != p.credGen.Load() {
		return "", false
	}
	p.dialing = false
	return p.addr, true
}

// waitToDial waits out the backoff before the next dial and returns the attempt number.
// ok is false when the provider stops. A Reconnect that has not had its dial yet cuts the
// wait to that of a first attempt, also when it arrives during the wait. The escalation
// still takes its step, so a client that stays refused is not back to its first waits
// (Issue #3481).
func (p *Provider) waitToDial() (attempt int, ok bool) {
	if p.ctx.Err() != nil {
		return attempt, false
	}
	p.setState(StateReconnecting)
	p.reconnectAttempts.Add(1)

	wait, attempt := p.nextReconnectBackoff()
	addr, wake := p.armDialWake()
	if wake == nil {
		wait = p.firstReconnectBackoff()
	}
	p.logger.Info("reconnecting to controller",
		"attempt", attempt,
		"backoff", wait,
		"addr", logging.SanitizeLogValue(addr),
	)

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-p.ctx.Done():
		return attempt, false
	case <-timer.C:
		return attempt, true
	case <-wake:
	}

	wait = p.firstReconnectBackoff()
	p.logger.Info("reconnect requested during the backoff", "attempt", attempt, "backoff", wait)
	timer.Reset(wait)
	select {
	case <-p.ctx.Done():
		return attempt, false
	case <-timer.C:
		return attempt, true
	}
}

// armDialWake returns the address of the next dial and a channel that the next Reconnect
// closes. The channel is nil when a Reconnect already waits for that dial.
func (p *Provider) armDialWake() (addr string, wake <-chan struct{}) {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	if p.dialedGen != p.credGen.Load() {
		return p.addr, nil
	}
	p.dialWake = make(chan struct{})
	return p.addr, p.dialWake
}

// Reconnect tears down the current connection and re-establishes it without
// cancelling p.ctx. Only valid in client mode; returns an error in server mode.
// A reconnectLoop that runs already dials again for this call; otherwise Reconnect
// starts one.
func (p *Provider) Reconnect(_ context.Context) error {
	if p.mode != ModeClient {
		return fmt.Errorf("Reconnect called on server-mode provider")
	}
	p.sendMu.Lock()
	// New credentials are being presented, so a refusal of them is a new episode.
	p.credGen.Add(1)
	p.identityRejected.Store(false)
	dropped := []*grpc.ClientConn{p.withdrawConnLocked()}
	for conn := range p.dials {
		dropped = append(dropped, conn)
	}
	p.dials = nil
	closed, earlier := make(chan struct{}), p.closing
	p.closing = closed
	if p.dialWake != nil {
		close(p.dialWake)
		p.dialWake = nil
	}
	if p.claimReconnectLocked() {
		go p.reconnectLost()
	}
	p.sendMu.Unlock()

	// Closing waits up to 5 s for a send that is stuck on a dead path. The new dial does not
	// wait for it, and neither does the caller: it would see a refusal of the new
	// credentials only after that.
	go func() {
		defer close(closed)
		for _, conn := range dropped {
			if conn != nil {
				_ = conn.Close()
			}
		}
		if earlier != nil {
			<-earlier
		}
	}()
	return nil
}

// closeClientConn closes the current gRPC connection and clears the stream reference. It
// returns when the connections that Reconnect dropped are closed too.
func (p *Provider) closeClientConn() {
	p.sendMu.Lock()
	conn, closing := p.withdrawConnLocked(), p.closing
	p.sendMu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	if closing != nil {
		<-closing
	}
}

// setState updates the connection state and fires the on_state_change callback.
func (p *Provider) setState(state ConnectionState) {
	// #nosec G115 -- ConnectionState is a closed enum whose constants are all
	// within int32; callers cannot construct an out-of-range enum value here.
	old := ConnectionState(p.connState.Swap(int32(state)))
	if old == state {
		return
	}
	if p.onStateChange != nil {
		p.onStateChange(state)
	}
}

// getState returns the current connection state. A client is connected exactly while a
// stream is published. The reported state follows a little later, and out of order when a
// Reconnect overlaps Start.
func (p *Provider) getState() ConnectionState {
	p.sendMu.Lock()
	published := p.controlStream != nil
	p.sendMu.Unlock()
	if published {
		return StateConnected
	}
	if state := ConnectionState(p.connState.Load()); state != StateConnected {
		return state
	}
	return StateDisconnected
}

// sendControlMessage sends msg on the client stream that is current when it is called.
// sendMu covers only reading the stream and its slot; the slot keeps at most one
// Send running on that stream. A free slot is taken even when ctx has ended. ctx
// bounds the wait for a taken slot, not a Send in progress, which ends when it
// completes or its stream ends. msg never moves to a later stream: once its stream
// has ended, Send returns an error and the caller handles it.
func (p *Provider) sendControlMessage(ctx context.Context, msg *transportpb.ControlMessage) error {
	p.sendMu.Lock()
	stream, slot := p.controlStream, p.controlSendSlot
	p.sendMu.Unlock()

	// The stream may have been cleared after the caller's checkClientConnected.
	if stream == nil {
		return fmt.Errorf("provider is %s", p.getState())
	}

	select {
	case slot <- struct{}{}:
	default:
		select {
		case slot <- struct{}{}:
		case <-ctx.Done():
			return fmt.Errorf("waiting for the control stream: %w", ctx.Err())
		}
	}
	defer func() { <-slot }()
	return stream.Send(msg)
}

// checkClientConnected returns an error if the client is not in the Connected state.
func (p *Provider) checkClientConnected() error {
	state := p.getState()
	if state != StateConnected {
		return fmt.Errorf("provider is %s", state)
	}
	return nil
}

// Stop gracefully shuts down the control plane.
func (p *Provider) Stop(ctx context.Context) error {
	p.mu.Lock()
	p.stopCapabilityWrites()
	if p.cancel != nil {
		p.cancel()
	}
	mode := p.mode
	p.mu.Unlock()
	// mu is released before the blocking teardown so that ControlChannel
	// handlers (which acquire mu.RLock in dispatchEvent/dispatchHeartbeat)
	// can exit without deadlocking against GracefulStop.

	switch mode {
	case ModeServer:
		stopErr := p.stopServer()
		// The writers' context was cancelled above, so in-flight capability
		// writes end promptly; the caller may close the store once Stop returns.
		if drainErr := p.drainCapabilityWrites(ctx); drainErr != nil {
			return drainErr
		}
		return stopErr
	case ModeClient:
		return p.stopClient()
	default:
		return nil
	}
}

func (p *Provider) stopServer() error {
	// Snapshot and clear fields under mu so concurrent calls and
	// ForceStop() see nil fields and skip double-teardown.
	p.mu.Lock()
	ownGRPC := p.ownGRPCServer
	listener := p.listener
	grpcServer := p.grpcServer
	p.listener = nil
	p.grpcServer = nil
	p.serverImpl = nil
	p.eventHandlers = nil
	p.heartbeatHandlers = nil
	p.responseHandlers = nil
	p.mu.Unlock()

	if ownGRPC {
		// Close the QUIC listener first so that all active ControlChannel
		// streams receive an error from stream.Recv(). This unblocks
		// GracefulStop, which would otherwise wait forever for persistent
		// bidirectional streams to close on their own.
		if listener != nil {
			_ = listener.Close()
		}
		if grpcServer != nil {
			grpcServer.GracefulStop()
		}
	}
	return nil
}

func (p *Provider) stopClient() error {
	// cancel() was already called in Stop(), which will cause reconnectLoop
	// and clientReceiveLoop to exit. Clean up the connection.
	p.closeClientConn()
	p.setState(StateDisconnected)
	return nil
}

// --- Commands (Controller → Steward) ---

func (p *Provider) SendCommand(ctx context.Context, cmd *types.SignedCommand) error {
	if p.mode != ModeServer {
		return fmt.Errorf("SendCommand is only available in server mode")
	}
	if cmd == nil {
		return fmt.Errorf("SendCommand: command must not be nil")
	}

	// The lockdown gate runs before the registry lookup: a locked steward that is
	// attached to another node must be refused here, not reported as not
	// connected, which would send the command to that peer.
	locked, err := p.lockdownGate.CheckLocked(ctx, cmd.Command.StewardID, cmd.Command.Type)
	if err != nil {
		p.deliveryFailures.Add(1)
		return err
	}

	conn, ok := p.registry.Get(cmd.Command.StewardID)
	if !ok {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("steward %s not connected: %w", cmd.Command.StewardID, interfaces.ErrStewardNotConnected)
	}

	msg := &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_Command{Command: signedCommandToProto(withSignerChain(cmd, locked))},
	}

	if err := conn.Send(msg); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to send command to steward %s: %w", cmd.Command.StewardID, err)
	}

	p.commandsSent.Add(1)
	return nil
}

// SendTamperState sends a TamperState signal to a connected steward.
func (p *Provider) SendTamperState(_ context.Context, stewardID string, locked bool) error {
	return p.sendSignal(stewardID, &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_TamperState{TamperState: &transportpb.TamperState{Locked: locked}},
	})
}

// SendRepair sends a RepairRequest to a connected steward.
func (p *Provider) SendRepair(_ context.Context, stewardID string, req types.RepairRequest) error {
	return p.sendSignal(stewardID, &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_RepairRequest{RepairRequest: repairRequestToProto(req)},
	})
}

func (p *Provider) sendSignal(stewardID string, msg *transportpb.ControlMessage) error {
	if p.mode != ModeServer {
		return fmt.Errorf("signals can only be sent in server mode")
	}
	conn, ok := p.registry.Get(stewardID)
	if !ok {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("steward %s not connected: %w", stewardID, interfaces.ErrStewardNotConnected)
	}
	if err := conn.Send(msg); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to send signal to steward %s: %w", stewardID, err)
	}
	return nil
}

// withSignerChain returns cmd as it goes to one steward: unchanged for a
// locked-down steward, and without the signer chain for every other steward, so
// unlocked traffic is the same on the wire as before the chain existed.
func withSignerChain(cmd *types.SignedCommand, locked bool) *types.SignedCommand {
	if locked || (len(cmd.SignerChainPEM) == 0 && len(cmd.Command.SignerChainPEM) == 0) {
		return cmd
	}
	stripped := *cmd
	stripped.SignerChainPEM = nil
	stripped.Command.SignerChainPEM = nil
	return &stripped
}

func (p *Provider) FanOutCommand(ctx context.Context, cmd *types.SignedCommand, stewardIDs []string) (*types.FanOutResult, error) {
	if p.mode != ModeServer {
		return nil, fmt.Errorf("FanOutCommand is only available in server mode")
	}
	if len(stewardIDs) == 0 {
		return nil, fmt.Errorf("stewardIDs must not be empty")
	}

	result := &types.FanOutResult{
		Failed: make(map[string]error),
	}

	// Two wire forms, built once: with the signer chain for locked-down stewards,
	// without it for every other steward.
	chained := &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_Command{Command: signedCommandToProto(withSignerChain(cmd, true))},
	}
	plain := &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_Command{Command: signedCommandToProto(withSignerChain(cmd, false))},
	}

	conns := p.registry.GetMany(stewardIDs)

	for _, id := range stewardIDs {
		locked, err := p.lockdownGate.CheckLocked(ctx, id, cmd.Command.Type)
		if err != nil {
			result.Failed[id] = err
			p.deliveryFailures.Add(1)
			continue
		}
		msg := plain
		if locked {
			msg = chained
		}
		conn, ok := conns[id]
		if !ok {
			result.Failed[id] = fmt.Errorf("steward %s not connected: %w", id, interfaces.ErrStewardNotConnected)
			p.deliveryFailures.Add(1)
			continue
		}

		if err := conn.Send(msg); err != nil {
			result.Failed[id] = err
			p.deliveryFailures.Add(1)
			continue
		}

		result.Succeeded = append(result.Succeeded, id)
		p.commandsSent.Add(1)
	}

	return result, nil
}

func (p *Provider) SubscribeCommands(ctx context.Context, stewardID string, handler interfaces.CommandHandler) error {
	if p.mode != ModeClient {
		return fmt.Errorf("SubscribeCommands is only available in client mode")
	}

	// Commands that arrived before this subscription are delivered first, in
	// arrival order; commands received meanwhile queue behind them (Issue #4678).
	if p.commands.Subscribe(handler) {
		go p.commands.Drain(p.handleCommand)
	}

	return nil
}

// PanicComponentCommandHandler is the component name passed to the PanicHook
// when a command handler panics.
const PanicComponentCommandHandler = "command_handler"

// WithPanicHook sets a callback invoked after the provider recovered from a
// panic in a command handler goroutine. The hook receives the component name and
// the recovered value; it must not place the value in controller-visible text.
func WithPanicHook(hook func(component string, recovered interface{})) option {
	return func(p *Provider) { p.panicHook = hook }
}

// WithOnIdentityRejected installs a callback invoked once per rejection episode
// when the controller refuses the steward's identity mid-session. An episode ends
// when a message is received after a reconnect, or on an explicit Reconnect. The
// reconnect loop keeps retrying regardless; the callback is how the process
// learns of the refusal. The cause may carry controller text: sanitize it before
// logging.
func WithOnIdentityRejected(cb func(cause error)) option {
	return func(p *Provider) { p.onIdentityRejected = cb }
}

// WithOnConnectFailure installs a callback invoked once for each failed attempt
// to open the control stream (client mode), with a connection.* reason code of
// pkg/controlplane/types and the address the attempt dialled. The end of an
// opened stream before anything was received counts as a failed attempt. That is
// also the end of a stream that the controller admitted and sent nothing on: the
// client cannot tell the two apart. The controller records a report only of a
// steward that has never connected. It is not called for an attempt that Stop or Reconnect ended. It runs on
// the goroutine that dials or receives, so it must not block.
func WithOnConnectFailure(cb func(code, address string)) option {
	return func(p *Provider) { p.onConnectFailure = cb }
}

// handleCommand runs the subscribed command handler for one received command.
// Both delivery paths (the live stream and the post-subscribe backlog Drain) run
// it, so the recover here keeps a panicking handler from ending the process or
// stopping the receive loop. The recover wraps the handler call only: the handler
// owns signature verification and rejects on its own panic (fail closed), and a
// command whose handler panicked has not been executed.
func (p *Provider) handleCommand(handler pendingcmd.Handler, sc *types.SignedCommand) {
	defer func() {
		if r := recover(); r != nil {
			p.logger.Error("command handler panicked; recovered",
				"component", PanicComponentCommandHandler,
				"command_id", logging.SanitizeLogValue(sc.Command.ID),
				"panic", logging.SanitizeLogValue(fmt.Sprint(r)))
			if p.panicHook != nil {
				p.panicHook(PanicComponentCommandHandler, r)
			}
		}
	}()
	if err := pendingcmd.Deliver(p.ctx, handler, sc); err != nil {
		p.logger.Error("command handler error",
			"command_id", logging.SanitizeLogValue(sc.Command.ID),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// --- Events (Steward → Controller) ---

func (p *Provider) PublishEvent(ctx context.Context, event *types.Event) error {
	if p.mode != ModeClient {
		return fmt.Errorf("PublishEvent is only available in client mode")
	}
	if event == nil {
		return fmt.Errorf("PublishEvent: event must not be nil")
	}
	if err := p.checkClientConnected(); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to publish event: %w", err)
	}

	msg := &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_Event{Event: eventToProto(event)},
	}

	if err := p.sendControlMessage(ctx, msg); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to publish event: %w", err)
	}

	p.eventsPublished.Add(1)
	return nil
}

func (p *Provider) SubscribeEvents(ctx context.Context, filter *types.EventFilter, handler interfaces.EventHandler) error {
	if p.mode != ModeServer {
		return fmt.Errorf("SubscribeEvents is only available in server mode")
	}

	p.mu.Lock()
	p.eventHandlers = append(p.eventHandlers, eventSubscription{
		filter:  filter,
		handler: handler,
	})
	p.mu.Unlock()

	return nil
}

// --- Heartbeats ---

func (p *Provider) SendHeartbeat(ctx context.Context, heartbeat *types.Heartbeat) error {
	if p.mode != ModeClient {
		return fmt.Errorf("SendHeartbeat is only available in client mode")
	}
	if heartbeat == nil {
		return fmt.Errorf("SendHeartbeat: heartbeat must not be nil")
	}
	if err := p.checkClientConnected(); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to send heartbeat: %w", err)
	}

	msg := &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_Heartbeat{Heartbeat: heartbeatToProto(heartbeat)},
	}

	if err := p.sendControlMessage(ctx, msg); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to send heartbeat: %w", err)
	}

	p.heartbeatsSent.Add(1)
	return nil
}

// SendCapabilities declares the steward's capabilities to the controller (client
// mode). The declaration is remembered and sent again as the first message of
// every later stream the provider opens, so a reconnect declares afresh. The
// controller never replies, and SendCapabilities does not wait for one.
func (p *Provider) SendCapabilities(ctx context.Context, caps *types.StewardCapabilities) error {
	if p.mode != ModeClient {
		return fmt.Errorf("SendCapabilities is only available in client mode")
	}
	if caps == nil {
		return fmt.Errorf("SendCapabilities: capabilities must not be nil")
	}
	cp := *caps
	cp.CommandTypes = append([]int32(nil), caps.CommandTypes...)
	cp.SigningPayloadVersions = append([]uint32(nil), caps.SigningPayloadVersions...)
	cp.Features = append([]string(nil), caps.Features...)
	p.declaredCapsMu.Lock()
	p.declaredCaps = &cp
	p.declaredCapsMu.Unlock()

	if err := p.checkClientConnected(); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to send capabilities: %w", err)
	}
	msg := &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_Capabilities{Capabilities: capabilitiesToProto(&cp)},
	}
	if err := p.sendControlMessage(ctx, msg); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to send capabilities: %w", err)
	}
	return nil
}

func (p *Provider) SubscribeHeartbeats(ctx context.Context, handler interfaces.HeartbeatHandler) error {
	if p.mode != ModeServer {
		return fmt.Errorf("SubscribeHeartbeats is only available in server mode")
	}

	p.mu.Lock()
	p.heartbeatHandlers = append(p.heartbeatHandlers, handler)
	p.mu.Unlock()

	return nil
}

// SubscribeResponses registers a server-side handler for steward responses
// (Issue #4569). Handlers run on the control-channel receive goroutine, after
// the authenticated-CN check, so resp.StewardID is always the sender's identity.
func (p *Provider) SubscribeResponses(ctx context.Context, handler interfaces.ResponseHandler) error {
	if p.mode != ModeServer {
		return fmt.Errorf("SubscribeResponses is only available in server mode")
	}
	if handler == nil {
		return fmt.Errorf("SubscribeResponses: handler must not be nil")
	}

	p.mu.Lock()
	p.responseHandlers = append(p.responseHandlers, handler)
	p.mu.Unlock()

	return nil
}

// dispatchResponse runs every subscribed response handler through runHandlers.
// A handler error is logged and never ends the stream. release runs once after
// every started handler has returned, or immediately when there are none.
func (p *Provider) dispatchResponse(resp *types.Response, release func()) {
	p.mu.RLock()
	handlers := make([]interfaces.ResponseHandler, len(p.responseHandlers))
	copy(handlers, p.responseHandlers)
	ctx := p.ctx
	p.mu.RUnlock()
	if ctx == nil {
		ctx = context.Background()
	}

	p.runHandlers(len(handlers), "response", func(i int) {
		if err := handlers[i](ctx, resp); err != nil {
			p.logger.Error("response handler error",
				"command_id", logging.SanitizeLogValue(resp.CommandID),
				"steward_id", logging.SanitizeLogValue(resp.StewardID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}, release)
}

func (p *Provider) SendResponse(ctx context.Context, response *types.Response) error {
	if p.mode != ModeClient {
		return fmt.Errorf("SendResponse is only available in client mode")
	}
	if response == nil {
		return fmt.Errorf("SendResponse: response must not be nil")
	}
	if err := p.checkClientConnected(); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to send response: %w", err)
	}

	msg := &transportpb.ControlMessage{
		Payload: &transportpb.ControlMessage_Response{Response: responseToProto(response)},
	}

	if err := p.sendControlMessage(ctx, msg); err != nil {
		p.deliveryFailures.Add(1)
		return fmt.Errorf("failed to send response: %w", err)
	}

	p.responsesSent.Add(1)
	return nil
}

// runHandlers starts one goroutine per handler and calls release exactly once,
// after every goroutine has returned (including ones that panicked or failed),
// or at once when n is zero. A nil release is a no-op. A handler panic is
// recovered and logged so it cannot end the controller process, and the wait
// group and release callback still run.
func (p *Provider) runHandlers(n int, kind string, run func(i int), release func()) {
	if n == 0 {
		if release != nil {
			release()
		}
		return
	}
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					p.logger.Error(kind+" handler panicked", "panic", logging.SanitizeLogValue(fmt.Sprint(r)))
				}
			}()
			run(i)
		}(i)
	}
	go func() {
		wg.Wait()
		if release != nil {
			release()
		}
	}()
}

// dispatchEvent routes an incoming event to matching event handlers. release
// runs once after every started handler has returned, or immediately when no
// handler matches.
func (p *Provider) dispatchEvent(event *types.Event, release func()) {
	p.eventsReceived.Add(1)

	p.mu.RLock()
	handlers := make([]eventSubscription, 0, len(p.eventHandlers))
	for _, sub := range p.eventHandlers {
		if sub.filter != nil && !sub.filter.Match(event) {
			continue
		}
		handlers = append(handlers, sub)
	}
	p.mu.RUnlock()

	p.runHandlers(len(handlers), "event", func(i int) {
		if err := handlers[i].handler(p.ctx, event); err != nil {
			p.logger.Error("event handler error", "event_id", logging.SanitizeLogValue(event.ID), "error", logging.SanitizeLogValue(err.Error()))
		}
	}, release)
}

// dispatchHeartbeat routes an incoming heartbeat to all heartbeat handlers.
// release runs once after every started handler has returned, or immediately
// when there are none.
func (p *Provider) dispatchHeartbeat(hb *types.Heartbeat, release func()) {
	p.heartbeatsReceived.Add(1)

	p.mu.RLock()
	handlers := make([]interfaces.HeartbeatHandler, len(p.heartbeatHandlers))
	copy(handlers, p.heartbeatHandlers)
	p.mu.RUnlock()

	p.runHandlers(len(handlers), "heartbeat", func(i int) {
		if err := handlers[i](p.ctx, hb); err != nil {
			p.logger.Error("heartbeat handler error", "steward_id", logging.SanitizeLogValue(hb.StewardID), "error", logging.SanitizeLogValue(err.Error()))
		}
	}, release)
}

// --- Status & Monitoring ---

func (p *Provider) GetStats(ctx context.Context) (*types.ControlPlaneStats, error) {
	stats := &types.ControlPlaneStats{
		CommandsSent:       p.commandsSent.Load(),
		CommandsReceived:   p.commandsReceived.Load(),
		EventsPublished:    p.eventsPublished.Load(),
		EventsReceived:     p.eventsReceived.Load(),
		HeartbeatsSent:     p.heartbeatsSent.Load(),
		HeartbeatsReceived: p.heartbeatsReceived.Load(),
		ResponsesSent:      p.responsesSent.Load(),
		ResponsesReceived:  p.responsesReceived.Load(),
		DeliveryFailures:   p.deliveryFailures.Load(),
		EventsDropped:      p.eventsDropped.Load(),
		HeartbeatsDropped:  p.heartbeatsDropped.Load(),
		ResponsesDropped:   p.responsesDropped.Load(),
		IdentityMismatches: p.identityMismatches.Load(),
		ProviderMetrics:    make(map[string]interface{}),
	}

	p.mu.RLock()
	if !p.startTime.IsZero() {
		stats.Uptime = time.Since(p.startTime)
	}
	numEventHandlers := int64(len(p.eventHandlers))
	numHeartbeatHandlers := int64(len(p.heartbeatHandlers))
	lastConnected := p.lastConnectedAt
	lastDisconnected := p.lastDisconnectedAt
	p.mu.RUnlock()

	stats.ActiveSubscriptions = numEventHandlers + numHeartbeatHandlers

	if p.mode == ModeServer && p.registry != nil {
		stats.ConnectedStewards = int64(p.registry.Count())
	}

	// Client-mode reconnection metrics
	if p.mode == ModeClient {
		stats.ProviderMetrics["reconnect_attempts"] = p.reconnectAttempts.Load()
		stats.ProviderMetrics["connection_state"] = p.getState().String()
		if !lastConnected.IsZero() {
			stats.ProviderMetrics["last_connected_at"] = lastConnected
		}
		if !lastDisconnected.IsZero() {
			stats.ProviderMetrics["last_disconnected_at"] = lastDisconnected
		}
	}

	return stats, nil
}

func (p *Provider) IsConnected() bool {
	switch p.mode {
	case ModeServer:
		p.mu.RLock()
		defer p.mu.RUnlock()
		if p.ownGRPCServer {
			return p.grpcServer != nil && p.listener != nil
		}
		return p.grpcServer != nil && p.serverImpl != nil
	case ModeClient:
		return p.getState() == StateConnected
	default:
		return false
	}
}

// ListenAddr returns the actual listen address after Start() in server mode.
// Returns empty string if not started or in client mode.
func (p *Provider) ListenAddr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.listener != nil {
		return p.listener.Addr().String()
	}
	return ""
}

// ForceStop immediately closes all connections and stops the server without
// waiting for in-progress RPCs to complete. Use in tests when GracefulStop
// would hang on long-lived ControlChannel streams.
func (p *Provider) ForceStop() {
	// Cancel the provider context and snapshot+clear shared fields under mu
	// so that concurrent Stop() calls and multiple ForceStop() invocations
	// are safe (mu also guards p.listener and p.grpcServer against races).
	p.mu.Lock()
	p.stopCapabilityWrites()
	if p.cancel != nil {
		p.cancel()
	}
	ownGRPC := p.ownGRPCServer
	listener := p.listener
	grpcServer := p.grpcServer
	p.listener = nil
	p.grpcServer = nil
	p.serverImpl = nil
	p.mu.Unlock()

	if ownGRPC {
		if listener != nil {
			_ = listener.Close()
		}
		if grpcServer != nil {
			grpcServer.Stop()
		}
	}

	// Capability writes were cancelled above, so the wait is short; the bound keeps
	// a recorder that ignores its context from hanging shutdown.
	drainCtx, cancel := context.WithTimeout(context.Background(), capabilityWriteTimeout)
	defer cancel()
	if err := p.drainCapabilityWrites(drainCtx); err != nil {
		p.logger.Error("force stop left capability writes running",
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// ServerHandler returns the CP handler that implements StewardTransportServer
// for control plane RPCs (Register, Ping, ControlChannel). Used by the controller
// to build a composite handler that delegates CP and DP RPCs appropriately.
// Returns nil if Start() has not been called.
func (p *Provider) ServerHandler() transportpb.StewardTransportServer {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.serverImpl
}

// TransportClient returns the gRPC StewardTransportClient used by this provider.
// This client shares the same gRPC-over-QUIC connection as the ControlChannel.
// Returns nil when the provider is running in server mode or before Start().
func (p *Provider) TransportClient() transportpb.StewardTransportClient {
	p.sendMu.Lock()
	defer p.sendMu.Unlock()
	return p.grpcClient
}

// --- gRPC StewardTransportServer implementation ---

// transportServer implements the gRPC StewardTransportServer interface,
// delegating to the Provider for handler dispatch and registry management.
type transportServer struct {
	transportpb.UnimplementedStewardTransportServer
	provider *Provider
}

func (s *transportServer) Register(ctx context.Context, req *controllerpb.RegisterRequest) (*controllerpb.RegisterResponse, error) {
	// Derive steward identity from the mTLS-verified peer certificate CN.
	// req.GetCredentials().GetClientId() is caller-supplied and forgeable;
	// it must never be used as the authoritative identity source.
	stewardID, err := extractStewardIDFromPeer(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "failed to extract steward identity from mTLS certificate: %v", err)
	}
	if _, err := s.provider.checkPeerRevocation(ctx, stewardID); err != nil {
		return nil, err
	}

	// Tenant binding: enforced when a registration token store is wired in.
	// The authoritative tenant comes from the server-side RegistrationTokenStore lookup
	// using the token string the steward supplies in creds.ClientId. creds.TenantId is only
	// a post-derivation consistency check and must never be the source of truth.
	//
	// This block runs BEFORE the admission gate below (Issue #3759 security
	// review): the gate's bucket key must be a tenant the caller has proven, so
	// the proof has to come first.
	var verifiedTenantID string
	if ts := s.provider.registrationTokenStore; ts != nil {
		creds := req.GetCredentials()

		claimedTenantID := creds.GetTenantId()
		if claimedTenantID == "" {
			return nil, status.Error(codes.PermissionDenied, "registration rejected: creds.tenant_id must not be empty")
		}

		// creds.ClientId carries the registration token issued at HTTP registration time.
		// The identity (stewardID) is authoritative from the mTLS cert CN above; ClientId
		// is reused here as the token-string key into the server-side RegistrationTokenStore.
		tokenStr := creds.GetClientId()
		if tokenStr == "" {
			return nil, status.Error(codes.PermissionDenied, "registration rejected: no registration token provided in creds.client_id")
		}

		tokenData, lookupErr := ts.GetToken(ctx, tokenStr)
		if lookupErr != nil || tokenData == nil || !tokenData.IsValid() {
			return nil, status.Error(codes.PermissionDenied, "registration rejected: invalid or expired registration token")
		}

		if claimedTenantID != tokenData.TenantID {
			s.provider.logger.Warn("registration tenant mismatch",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"claimed_tenant", logging.SanitizeLogValue(claimedTenantID))
			return nil, status.Error(codes.PermissionDenied, "registration rejected: creds.tenant_id does not match registration token")
		}

		// The token is not spent here. Registration tokens are perennial
		// (Issue #1690) — one enrolment token is what an RMM or GPO deployment
		// bakes into a script for a whole fleet, so revoking it on first use
		// would lock out every remaining endpoint. At this point the caller has
		// already presented an mTLS client certificate that only the REST
		// issuance boundary can mint, and that boundary holds the per-device
		// single-issuance guard (RegistrationTokenClaimer). The token's role
		// here is tenant binding, which the checks above enforce.
		verifiedTenantID = tokenData.TenantID
	}

	// Per-tenant admission control (Issue #3759, ADR-031 Decision 6): the same
	// mechanism the DNA ingest path uses (TenantQueue, same per-tenant limit),
	// on its own instance, so a single tenant cannot exhaust connect capacity on
	// a shared cell.
	//
	// The bucket is keyed on server-verified state only — the tenant the
	// registration token is bound to, else the tenant on this steward's fleet
	// record, else the mTLS-verified certificate CN. creds.tenant_id is never an
	// input: it is caller-supplied, so keying on it would let any steward with a
	// valid certificate pin all of a victim tenant's connect and heartbeat slots.
	if s.provider.tenantAdmission != nil {
		bucket := s.provider.admissionBucket(ctx, stewardID, verifiedTenantID)
		if aErr := s.provider.tenantAdmission.Acquire(bucket); aErr != nil {
			return nil, status.Error(codes.ResourceExhausted, "tenant connect queue full")
		}
		defer s.provider.tenantAdmission.Release(bucket)
	}

	s.provider.logger.Info("steward registered", "steward_id", logging.SanitizeLogValue(stewardID), "version", logging.SanitizeLogValue(req.GetVersion()))

	return &controllerpb.RegisterResponse{
		StewardId: stewardID,
		Status: &commonpb.Status{
			Code:    commonpb.Status_OK,
			Message: "registered",
		},
	}, nil
}

func (s *transportServer) Ping(ctx context.Context, req *transportpb.PingRequest) (*transportpb.PingResponse, error) {
	return &transportpb.PingResponse{
		RequestTimestampNs:  req.GetTimestampNs(),
		ResponseTimestampNs: timestamppb.Now().AsTime().UnixNano(),
	}, nil
}

func (s *transportServer) ControlChannel(stream grpc.BidiStreamingServer[transportpb.ControlMessage, transportpb.ControlMessage]) error {
	// Extract steward identity from mTLS peer certificate
	p, ok := peer.FromContext(stream.Context())
	if !ok {
		return status.Error(codes.Unauthenticated, "no peer info")
	}

	stewardID, err := extractStewardIDFromPeer(stream.Context())
	if err != nil {
		return status.Errorf(codes.Unauthenticated, "failed to extract steward identity: %v", err)
	}

	// Revocation gate (Issue #4930): before any other admission work.
	peerSerial, err := s.provider.checkPeerRevocation(stream.Context(), stewardID)
	if err != nil {
		return err
	}

	// Approval gate hook (Issue #1719): checked before admitting the stream.
	if err := s.provider.checkApproval(stream.Context(), stewardID); err != nil {
		return err
	}

	// Per-tenant admission bucket for every heartbeat on this stream (Issue
	// #3759). Resolved ONCE here, at connect, from the server-side fleet record
	// for the mTLS-verified CN — never from heartbeat.tenant_id, which is
	// caller-supplied and unverified, and which a saturated bucket would let a
	// steward use to silently drop an entire victim tenant's liveness traffic.
	// Resolving once also keeps the per-heartbeat path free of store lookups.
	var heartbeatBucket string
	if s.provider.tenantAdmission != nil || s.provider.eventAdmission != nil || s.provider.responseAdmission != nil {
		heartbeatBucket = s.provider.admissionBucket(stream.Context(), stewardID, "")
	}

	if peerSerial == "" {
		// No revocation checker configured: still record the serial as evidence.
		peerSerial, _ = peerCertSerial(stream.Context())
	}
	s.provider.observeAdmittedPeer(stream.Context(), stewardID, peerSerial)

	// Provenance (ADR-034 §2): demote-only and last — it runs only for a
	// connection the revocation and approval gates above already admitted, and
	// only classifies it. Refusing a Copy is a separate gate.
	provenance := s.provider.assessProvenance(stream.Context(), stewardID)

	// Duplicate-identity detection (ADR-034 §3): reported before any refusal.
	existing := s.provider.reportIdentityConflict(stream.Context(), stewardID, p.Addr.String(), peerSerial, provenance)

	// Copy refusal (ADR-034 §2/§4), before registry.Register so a refused
	// connection never displaces the live one. Rule 1: provenance first; a
	// positive ApprovedMachine displaces a live connection from another host.
	// Rule 2: otherwise the endpoint that already holds the channel keeps it.
	displaced := (*registry.StewardConnection)(nil)
	switch {
	case provenance.Decision == ProvenanceCopy:
		s.provider.logger.Warn("steward ControlChannel refused: identity in use by another device",
			"steward_id", logging.SanitizeLogValue(stewardID))
		return identityInUseError()
	case existing != nil && provenance.Decision != ProvenanceApprovedMachine:
		s.provider.logger.Warn("steward ControlChannel refused: identity already connected from another host",
			"steward_id", logging.SanitizeLogValue(stewardID))
		return identityInUseError()
	case existing != nil:
		displaced = existing
	}

	// Create a stream sender adapter for the registry
	sender := &streamSender{stream: stream}

	evictCh := make(chan error, 1)
	conn := &registry.StewardConnection{
		StewardID:    stewardID,
		ConnectionID: newConnectionID(),
		Sender:       sender,
		ConnectedAt:  time.Now(),
		RemoteAddr:   p.Addr.String(),
		PeerSerial:   peerSerial,
		Evict: func(err error) {
			select {
			case evictCh <- err:
			default:
			}
		},
	}

	// Capability record: the new connection starts pending, durably, before it is
	// registered, before the receive loop can read a declaration and before any
	// hook runs. The reset therefore cannot overwrite a declaration, and no node
	// reads the previous connection's record as this one's.
	defer s.resetConnectionCapabilities(stream.Context(), conn)()

	if err := s.provider.registry.Register(conn); err != nil {
		return status.Errorf(codes.Internal, "failed to register steward: %v", err)
	}
	if displaced != nil && displaced.Evict != nil {
		displaced.Evict(identityInUseError())
	}
	// Reconnect-safe cleanup: if the steward restarts, its new ControlChannel
	// registers a fresh connection before this stale handler's stream.Recv
	// finally errors. Unregistering by ID would evict the live new connection;
	// UnregisterConn only removes this exact connection if it is still current.
	defer s.provider.registry.UnregisterConn(conn)

	s.provider.logger.Info("steward connected to ControlChannel", "steward_id", logging.SanitizeLogValue(stewardID), "remote_addr", logging.SanitizeLogValue(p.Addr.String()))

	// Receive loop: authenticated-CN-wins contract — the mTLS peer CN is the
	// authoritative steward identity. Empty payload StewardIDs are stamped with
	// the CN; mismatched payload StewardIDs are rejected and counted without
	// tearing down the stream (misconfiguration tolerance per Issue #828).
	capWriter := &capabilityWriter{}
	go s.runCapabilityGrace(stream.Context(), conn, capWriter)

	recvDone := make(chan struct{})
	go func() {
		defer close(recvDone)
		s.controlChannelRecvLoop(stream, stewardID, conn, heartbeatBucket, newStreamIngest(), capWriter)
	}()

	// Issue #1817: fire the on-connect hook after successful registration so the
	// refresh push goes out first on the stream. It runs beside the receive loop,
	// not before it, and off this handler: a hook that blocks on a send the peer
	// is not reading, or waits for a reply only the receive loop can read, must
	// not leave the session unread and unable to be evicted or revoked. Its
	// context ends with the stream. Fail-open: a missed refresh is recoverable via
	// the overlap window; refusing the stream is not.
	if s.provider.onConnectHook != nil {
		go s.runOnConnectHook(stream.Context(), stewardID)
	}

	// Close the stream once its steward is no longer admitted. Returning from the
	// handler cancels the stream context, which unblocks Recv.
	tick, stopTick := s.provider.admissionTick(peerSerial)
	defer stopTick()
	for {
		select {
		case <-recvDone:
			return nil
		case evictErr := <-evictCh:
			return evictErr
		case <-tick:
			if err := s.provider.recheckAdmission(stream.Context(), stewardID, peerSerial); err != nil {
				return err
			}
		}
	}
}

// runOnConnectHook runs the on-connect hook for an admitted ControlChannel. A
// hook error or panic is logged and never ends the stream.
func (s *transportServer) runOnConnectHook(ctx context.Context, stewardID string) {
	defer func() {
		if r := recover(); r != nil {
			s.provider.logger.Error("on-connect hook panicked, steward continues (fail-open)",
				"steward_id", logging.SanitizeLogValue(stewardID),
				"panic", logging.SanitizeLogValue(fmt.Sprint(r)))
		}
	}()
	if err := s.provider.onConnectHook.OnConnect(ctx, stewardID); err != nil {
		s.provider.logger.Warn("on-connect hook error, steward continues (fail-open)",
			"steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// controlChannelRecvLoop is the receive loop of an admitted ControlChannel.
func (s *transportServer) controlChannelRecvLoop(stream grpc.BidiStreamingServer[transportpb.ControlMessage, transportpb.ControlMessage], stewardID string, conn *registry.StewardConnection, heartbeatBucket string, ingest *streamIngest, capWriter *capabilityWriter) {
	for {
		msg, err := stream.Recv()
		if err != nil {
			s.provider.logger.Info("steward ControlChannel closed", "steward_id", logging.SanitizeLogValue(stewardID), "error", logging.SanitizeLogValue(err.Error()))
			return
		}

		conn.UpdateActivity()

		switch payload := msg.GetPayload().(type) {
		case *transportpb.ControlMessage_Event:
			event := eventFromProto(payload.Event)
			if event.StewardID == "" {
				event.StewardID = stewardID
			} else if event.StewardID != stewardID {
				s.provider.logger.Warn("controlchannel event stewardID mismatch",
					"authenticated_cn", logging.SanitizeLogValue(stewardID),
					"payload_steward_id", logging.SanitizeLogValue(event.StewardID))
				s.provider.identityMismatches.Add(1)
				continue
			}

			// Events use their own tenant queue and a per-stream in-flight cap;
			// both slots are held until every handler has returned. The receive
			// loop never blocks (Issue #5120).
			if !ingest.tryEvent() {
				s.provider.dropMessage(ingest.eventDrops, &s.provider.eventsDropped, "event", "stream in-flight limit reached", stewardID, heartbeatBucket)
				continue
			}
			release := ingest.releaseEvent
			if ea := s.provider.eventAdmission; ea != nil {
				if aErr := ea.Acquire(heartbeatBucket); aErr != nil {
					ingest.releaseEvent()
					s.provider.dropMessage(ingest.eventDrops, &s.provider.eventsDropped, "event", "tenant admission queue full", stewardID, heartbeatBucket)
					continue
				}
				// The stream slot is freed before the tenant slot, so a free
				// tenant slot implies its stream slot is free as well.
				release = func() {
					ingest.releaseEvent()
					ea.Release(heartbeatBucket)
				}
			}
			s.provider.dispatchEvent(event, release)

		case *transportpb.ControlMessage_Heartbeat:
			s.receiveHeartbeat(payload.Heartbeat, stewardID, conn, heartbeatBucket, ingest)

		case *transportpb.ControlMessage_Capabilities:
			// Updated inline and never dropped (unlike a heartbeat): the in-memory
			// state moves here, the durable write runs off the loop (Issue #5120).
			s.receiveCapabilities(stream.Context(), payload.Capabilities, stewardID, conn, capWriter)

		case *transportpb.ControlMessage_Response:
			s.receiveResponse(payload.Response, stewardID, heartbeatBucket, ingest)
		}
	}
}

// receiveResponse admits one response received on an authenticated ControlChannel
// and hands it to the response handlers. The authenticated CN wins: a response
// naming another steward is rejected and counted without ending the stream.
func (s *transportServer) receiveResponse(pb *transportpb.Response, stewardID, heartbeatBucket string, ingest *streamIngest) {
	resp := responseFromProto(pb)
	if resp.StewardID == "" {
		resp.StewardID = stewardID
	} else if resp.StewardID != stewardID {
		s.provider.logger.Warn("controlchannel response stewardID mismatch",
			"authenticated_cn", logging.SanitizeLogValue(stewardID),
			"payload_steward_id", logging.SanitizeLogValue(resp.StewardID))
		s.provider.identityMismatches.Add(1)
		return
	}
	// No controller logic awaits responses (epic #747 removed
	// WaitForResponse); subscribers receive them fire-and-forget, e.g. the
	// command rejection recorder (Issue #4569).
	s.provider.responsesReceived.Add(1)
	s.provider.logger.Debug("controlchannel response received",
		"command_id", logging.SanitizeLogValue(resp.CommandID),
		"steward_id", logging.SanitizeLogValue(resp.StewardID))

	// Responses use their own tenant queue and a per-stream in-flight
	// cap, like events; the receive loop never blocks on a handler.
	// The bucket is the server-resolved heartbeatBucket, never resp data.
	if !ingest.tryResponse() {
		s.provider.dropMessage(ingest.responseDrops, &s.provider.responsesDropped, "response", "stream in-flight limit reached", stewardID, heartbeatBucket)
		return
	}
	release := ingest.releaseResponse
	if ra := s.provider.responseAdmission; ra != nil {
		if aErr := ra.Acquire(heartbeatBucket); aErr != nil {
			ingest.releaseResponse()
			s.provider.dropMessage(ingest.responseDrops, &s.provider.responsesDropped, "response", "tenant admission queue full", stewardID, heartbeatBucket)
			return
		}
		release = func() {
			ingest.releaseResponse()
			ra.Release(heartbeatBucket)
		}
	}
	s.provider.dispatchResponse(resp, release)
}

// receiveHeartbeat admits one heartbeat received on an authenticated
// ControlChannel and hands it to the heartbeat handlers. The serial of the
// stream's client certificate is stamped on it by the controller (Issue #5727).
func (s *transportServer) receiveHeartbeat(pb *transportpb.Heartbeat, stewardID string, conn *registry.StewardConnection, heartbeatBucket string, ingest *streamIngest) {
	hb := heartbeatFromProto(pb)
	hb.PeerSerial = conn.PeerSerial
	if hb.StewardID == "" {
		hb.StewardID = stewardID
	} else if hb.StewardID != stewardID {
		s.provider.logger.Warn("controlchannel heartbeat stewardID mismatch",
			"authenticated_cn", logging.SanitizeLogValue(stewardID),
			"payload_steward_id", logging.SanitizeLogValue(hb.StewardID))
		s.provider.identityMismatches.Add(1)
		return
	}

	// Per-tenant admission control (Issue #3759, ADR-031 Decision 6) plus
	// one heartbeat in flight per stream (Issue #5120). Slots are held
	// until every heartbeat handler has returned, so they bound handlers
	// running at once, not just how fast they start. The bucket is
	// heartbeatBucket, resolved server-side at connect; hb.TenantID is
	// payload data and never selects a bucket.
	if !ingest.tryHeartbeat() {
		s.provider.dropMessage(ingest.heartbeatDrops, &s.provider.heartbeatsDropped, "heartbeat", "stream in-flight limit reached", stewardID, heartbeatBucket)
		return
	}
	release := ingest.releaseHeartbeat
	if ta := s.provider.tenantAdmission; ta != nil {
		if aErr := ta.Acquire(heartbeatBucket); aErr != nil {
			ingest.releaseHeartbeat()
			s.provider.dropMessage(ingest.heartbeatDrops, &s.provider.heartbeatsDropped, "heartbeat", "tenant admission queue full", stewardID, heartbeatBucket)
			return
		}
		// Stream slot first, then tenant slot (see the event path).
		release = func() {
			ingest.releaseHeartbeat()
			ta.Release(heartbeatBucket)
		}
	}
	s.provider.dispatchHeartbeat(hb, release)
}

// extractStewardIDFromPeer extracts the steward ID from the peer's TLS certificate CN.
//
// The QUIC transport credentials (quictransport.TransportCredentials) bridge the
// QUIC-layer TLS state into gRPC's peer AuthInfo as credentials.TLSInfo. This
// function reads the peer certificates from that TLS state and extracts the CN.
func extractStewardIDFromPeer(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", fmt.Errorf("no peer info in context")
	}

	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return "", fmt.Errorf("no TLS auth info in peer (got %T)", p.AuthInfo)
	}

	return quictransport.PeerStewardID(tlsInfo.State)
}

// streamSender adapts a gRPC server stream to the registry.MessageSender interface.
type streamSender struct {
	stream grpc.BidiStreamingServer[transportpb.ControlMessage, transportpb.ControlMessage]
}

func (s *streamSender) SendMsg(msg interface{}) error {
	cm, ok := msg.(*transportpb.ControlMessage)
	if !ok {
		return fmt.Errorf("expected *ControlMessage, got %T", msg)
	}
	return s.stream.Send(cm)
}
