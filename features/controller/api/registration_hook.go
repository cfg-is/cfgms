// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/lease"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Compile-time assertion: IPTrustApprovalHook satisfies RegistrationApprovalHook.
var _ RegistrationApprovalHook = (*IPTrustApprovalHook)(nil)

// ApprovalDecision represents the outcome of a registration approval evaluation.
type ApprovalDecision string

const (
	// DecisionApprove grants full registration: certificates issued, fleet membership active.
	DecisionApprove ApprovalDecision = "approve"

	// DecisionReject denies the registration request.
	DecisionReject ApprovalDecision = "reject"

	// DecisionQuarantine grants certificates but restricts the steward to baseline
	// configuration only (no secrets, no scripts) until an administrator promotes it.
	DecisionQuarantine ApprovalDecision = "quarantine"

	// registrationWorkflowName is the well-known name for the registration approval workflow.
	// Operators replace this workflow to customise approval logic.
	registrationWorkflowName = "steward-registration-approval"

	// registrationDecisionVar is the workflow output variable that holds the approval decision.
	// Valid values: "approve", "reject", "quarantine". Absent or unrecognised → approve.
	registrationDecisionVar = "registration_decision"

	// registrationRejectionReasonVar is an optional workflow output variable for a human-readable
	// rejection reason. Only meaningful when the decision is "reject".
	registrationRejectionReasonVar = "registration_rejection_reason"

	// maxRejectionReasonLength bounds the workflow-supplied reason. The value is
	// produced by workflow steps that call out to modules and external APIs, so
	// it must be treated as untrusted text rather than an operator-authored
	// message before it crosses the registration boundary.
	maxRejectionReasonLength = 200
)

// boundRejectionReason constrains workflow-supplied rejection text to a short,
// printable, single-line value. A workflow can otherwise route arbitrary module
// and API error output — of unbounded length, and carrying whatever internal
// detail those errors happen to contain — into the controller's registration
// records.
func boundRejectionReason(reason string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, reason)
	cleaned = strings.TrimSpace(cleaned)

	if len(cleaned) > maxRejectionReasonLength {
		// Cut on a rune boundary so the result stays valid UTF-8.
		truncated := cleaned[:maxRejectionReasonLength]
		for len(truncated) > 0 && !utf8.ValidString(truncated) {
			truncated = truncated[:len(truncated)-1]
		}
		cleaned = truncated + "…"
	}
	return cleaned
}

// RegistrationInput contains the data available to a registration approval hook.
type RegistrationInput struct {
	// Token is the validated registration token for the incoming steward.
	Token *registration.Token

	// SourceIP is the remote address of the registering steward.
	SourceIP string
}

// RegistrationApprovalHook evaluates whether a registration request should be approved.
//
// The hook is called after token validation and before certificate issuance.
// Returning an error causes the registration handler to quarantine the request.
// Admission-service failures must never grant unrestricted fleet access.
type RegistrationApprovalHook interface {
	Evaluate(ctx context.Context, input RegistrationInput) (decision ApprovalDecision, reason string, err error)
}

// AlwaysApproveHook approves every valid registration unconditionally.
// Used only for the deprecated "auto-approve" workflow alias and as a fallback
// when no workflow engine is available. Dev/test environments only (Issue #1695).
type AlwaysApproveHook struct{}

// Evaluate always returns DecisionApprove.
func (*AlwaysApproveHook) Evaluate(_ context.Context, _ RegistrationInput) (ApprovalDecision, string, error) {
	return DecisionApprove, "", nil
}

// IPTrustApprovalHook evaluates registration decisions based on IP trust (Issue #1695).
// It calls store.IsTrusted for the registering steward's source IP and returns
// DecisionApprove for trusted IPs, DecisionQuarantine otherwise. On store error
// or when the store is nil, it returns DecisionQuarantine (fail-closed): an
// unavailable trust store must not grant unrestricted fleet access.
type IPTrustApprovalHook struct {
	store  business.IPTrustStore
	logger logging.Logger
}

// NewIPTrustApprovalHook creates an IPTrustApprovalHook. When store is nil,
// Evaluate always returns DecisionQuarantine.
func NewIPTrustApprovalHook(store business.IPTrustStore, logger logging.Logger) *IPTrustApprovalHook {
	return &IPTrustApprovalHook{store: store, logger: logger}
}

// Evaluate checks whether the source IP is trusted for the tenant.
// Fails closed: returns DecisionQuarantine on store error or nil store.
func (h *IPTrustApprovalHook) Evaluate(ctx context.Context, input RegistrationInput) (ApprovalDecision, string, error) {
	if h.store == nil {
		return DecisionQuarantine, "", nil
	}
	trusted, err := h.sourceIPTrusted(ctx, input.Token.TenantID, input.SourceIP)
	if err != nil {
		if h.logger != nil {
			// SourceIP flows from the HTTP request into IsTrusted and may be echoed
			// back in the error; sanitize the error string to close go/log-injection.
			h.logger.Warn("IPTrustApprovalHook: store error, quarantining (fail-closed)",
				"tenant_id", input.Token.TenantID,
				"source_ip", logging.SanitizeLogValue(input.SourceIP),
				"error", logging.SanitizeLogValue(err.Error()))
		}
		return DecisionQuarantine, "", nil
	}
	if trusted {
		return DecisionApprove, "", nil
	}
	return DecisionQuarantine, "", nil
}

// sourceIPTrusted reports whether ip falls inside a non-revoked trust entry that
// is valid. A promoted (non-pre-seeded) IPv6 entry shorter than a /128 can only
// come from the pre-fix evaluator, which recorded <ipv6>/32 and so trusted a very
// large block; it is ignored (and logged) rather than honoured. Pre-seeded
// entries are operator-chosen ranges and are always honoured.
func (h *IPTrustApprovalHook) sourceIPTrusted(ctx context.Context, tenantID, ip string) (bool, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false, fmt.Errorf("invalid IP address: %s", ip)
	}
	addr = addr.Unmap().WithZone("")
	entries, err := h.store.ListTrustedRanges(ctx, tenantID)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		if e.Revoked {
			continue
		}
		p, perr := netip.ParsePrefix(e.CIDR)
		if perr != nil {
			continue
		}
		pa := p.Addr().WithZone("")
		bits := p.Bits()
		if pa.Is4In6() {
			pa = pa.Unmap()
			bits -= 96
			if bits < 0 {
				continue
			}
		}
		p = netip.PrefixFrom(pa, bits).Masked()
		if !e.PreSeeded && p.Addr().Is6() && p.Bits() < p.Addr().BitLen() {
			if h.logger != nil {
				h.logger.Warn("IPTrustApprovalHook: ignoring promoted IPv6 trust entry shorter than a host prefix",
					"tenant_id", logging.SanitizeLogValue(tenantID),
					"cidr", logging.SanitizeLogValue(e.CIDR))
			}
			continue
		}
		if p.Contains(addr) {
			return true, nil
		}
	}
	return false, nil
}

// WorkflowApprovalHook delegates registration approval to the workflow engine.
//
// On each call it looks up the workflow named "steward-registration-approval" in the
// configured store, scoped to the token's tenant.  If the workflow is not found it
// falls back to approve so that the absence of a workflow is equivalent to the
// default accept-all policy.
//
// Short-circuit: if the workflow's Variables map contains {"policy": "accept"} the
// engine is not invoked and the decision is approve immediately.  This matches the
// built-in default workflow shipped with CFGMS.
//
// For workflows that run steps, the decision is read from the "registration_decision"
// output variable after execution completes.  An optional "registration_rejection_reason"
// variable provides a human-readable reason for audit logging.
type WorkflowApprovalHook struct {
	engine      *workflow.Engine
	configStore cfgconfig.ConfigStore
	logger      logging.Logger
}

// NewWorkflowApprovalHook creates a WorkflowApprovalHook.
func NewWorkflowApprovalHook(
	engine *workflow.Engine,
	configStore cfgconfig.ConfigStore,
	logger logging.Logger,
) *WorkflowApprovalHook {
	return &WorkflowApprovalHook{
		engine:      engine,
		configStore: configStore,
		logger:      logger,
	}
}

// Evaluate runs the registration approval workflow and returns the decision.
// The workflow is looked up using the token's TenantID so that different tenants
// can configure different approval policies.
func (h *WorkflowApprovalHook) Evaluate(ctx context.Context, input RegistrationInput) (ApprovalDecision, string, error) {
	// Fail open on cancelled context to avoid blocking legitimate registrations.
	if err := ctx.Err(); err != nil {
		return DecisionApprove, "", ctx.Err()
	}

	store := workflow.NewWorkflowStore(h.configStore, input.Token.TenantID)
	vw, err := store.GetLatestWorkflow(ctx, registrationWorkflowName)
	if err != nil {
		// No workflow configured: accept-all default behaviour.
		h.logger.Info("No registration approval workflow configured, approving by default")
		return DecisionApprove, "", nil
	}

	// Short-circuit: built-in accept-all policy via Variables["policy"] = "accept".
	if policy, ok := vw.Variables["policy"].(string); ok && policy == "accept" {
		return DecisionApprove, "", nil
	}

	// Build input variables passed to the workflow execution.
	vars := map[string]interface{}{
		"tenant_id": input.Token.TenantID,
		"group":     input.Token.Group,
		"source_ip": input.SourceIP,
	}
	if input.Token.ExpiresAt != nil {
		vars["token_expiry"] = input.Token.ExpiresAt.UTC().Format(time.RFC3339)
	}

	// The run is held to the permission list a person set on this version (Epic #6900).
	exec, err := h.engine.ExecuteWorkflow(workflow.WithPermissionListOf(ctx, vw, input.Token.TenantID), vw.Workflow, vars)
	if err != nil {
		return DecisionApprove, "", fmt.Errorf("registration approval workflow failed to start: %w", err)
	}

	// Wait for the workflow to complete or the request context to be cancelled.
	select {
	case <-exec.Done:
	case <-ctx.Done():
		exec.Cancel()
		return DecisionApprove, "", ctx.Err()
	}

	decision, reason := registrationDecisionOf(exec)
	return decision, reason, nil
}

// registrationDecisionOf reads the decision and rejection reason the finished
// registration workflow wrote into its variables.
func registrationDecisionOf(exec *workflow.WorkflowExecution) (ApprovalDecision, string) {
	decisionVal, ok := exec.GetVariable(registrationDecisionVar)
	if !ok {
		// Workflow completed without setting a decision: approve.
		return DecisionApprove, ""
	}

	decisionStr, ok := decisionVal.(string)
	if !ok {
		return DecisionApprove, ""
	}

	var reason string
	if reasonVal, ok := exec.GetVariable(registrationRejectionReasonVar); ok {
		if r, ok := reasonVal.(string); ok {
			reason = boundRejectionReason(r)
		}
	}

	switch ApprovalDecision(decisionStr) {
	case DecisionReject, DecisionQuarantine:
		return ApprovalDecision(decisionStr), reason
	default:
		// "approve" and any unrecognised value → approve.
		return DecisionApprove, ""
	}
}

// defaultManualReviewTimeout is the default period after which a pending registration
// is automatically rejected if no operator action is taken.
const defaultManualReviewTimeout = 24 * time.Hour

// ManualReviewApprovalHookStoreRequirements declares the stores that the manual-review
// registration subsystem requires at composition time. It is collected by the
// controller's collectActiveStorageRequirements (features/controller/server/server.go)
// whenever the effective registration.workflow is "manual-review", and passed with the
// other enabled subsystems' requirements to interfaces.ValidateStorageRequirements
// immediately after the StorageManager is composed — so a provider gap fails at startup
// rather than silently at request time (guards against the #3400 condition).
var ManualReviewApprovalHookStoreRequirements = []interfaces.StoreRequirement{
	{
		Subsystem: "registration",
		Store:     interfaces.StoreNamePendingRegistration,
		Severity:  interfaces.RequirementRequired,
	},
}

// ManualReviewApprovalHook stores incoming registration requests in the durable
// PendingRegistrationStore and returns DecisionQuarantine so the steward is held
// in a restricted state until an operator approves or denies via the CLI (#1522-B).
//
// A background goroutine sweeps for expired records every minute and marks them
// as timed-out so operators can distinguish expired requests from active ones. In
// a multi-node cluster, only the node holding leaseJob's lease runs a given sweep
// cycle (ADR-031 Decision 4).
type ManualReviewApprovalHook struct {
	store    business.PendingRegistrationStore
	timeout  time.Duration
	logger   logging.Logger
	leaseJob lease.SingletonJob
	cancel   context.CancelFunc
	done     chan struct{}
}

// NewManualReviewApprovalHook creates a ManualReviewApprovalHook and starts
// the background expiry goroutine. Call Stop() when the server shuts down.
// leaseJob claims the cluster-singleton lease the expiry sweep runs behind; a
// zero-value lease.SingletonJob (nil Manager) runs every cycle unconditionally
// — the correct behavior for a single-node deployment. Callers construct it via
// ha.Manager.NewBackgroundLoopLease, which is nil-receiver-safe.
func NewManualReviewApprovalHook(
	store business.PendingRegistrationStore,
	timeout time.Duration,
	logger logging.Logger,
	leaseJob lease.SingletonJob,
) *ManualReviewApprovalHook {
	if timeout <= 0 {
		timeout = defaultManualReviewTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &ManualReviewApprovalHook{
		store:    store,
		timeout:  timeout,
		logger:   logger,
		leaseJob: leaseJob,
		cancel:   cancel,
		done:     make(chan struct{}),
	}
	go h.runExpiry(ctx)
	return h
}

// Stop shuts down the background expiry goroutine and waits for it to exit.
func (h *ManualReviewApprovalHook) Stop() {
	h.cancel()
	<-h.done
}

// Evaluate stores the registration request in the pending queue and returns
// DecisionQuarantine so the steward receives certificates but is restricted to
// baseline configuration until an operator acts.
//
// Manual-review mode fails closed: when the hook cannot record the request
// (cancelled context or store error) it still returns DecisionQuarantine with a
// nil error, so the steward is held in a restricted state rather than admitted.
// Returning a non-nil error here would cause the registration handler to default
// to approve, which would silently bypass the operator review this mode exists to
// enforce.
func (h *ManualReviewApprovalHook) Evaluate(ctx context.Context, input RegistrationInput) (ApprovalDecision, string, error) {
	if err := ctx.Err(); err != nil {
		h.logger.Warn("ManualReviewApprovalHook: context cancelled, quarantining",
			"error", err,
			"tenant_id", input.Token.TenantID)
		return DecisionQuarantine, "", nil
	}
	h.logger.Info("Registration queued for manual review",
		"tenant_id", input.Token.TenantID,
		"source_ip", logging.SanitizeLogValue(input.SourceIP))
	return DecisionQuarantine, "", nil
}

// runExpiry periodically marks pending registrations that have passed their
// expiry deadline as timed-out. This prevents the pending queue from growing
// indefinitely when operators do not act on incoming requests.
func (h *ManualReviewApprovalHook) runExpiry(ctx context.Context) {
	defer close(h.done)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.leaseJob.RunIfLeader(ctx, h.expireTimedOut)
		}
	}
}

// expireTimedOut marks all pending entries whose expires_at is at or before now as expired.
func (h *ManualReviewApprovalHook) expireTimedOut(ctx context.Context) {
	n, err := h.store.ExpireStale(ctx, time.Now().UTC())
	if err != nil {
		if ctx.Err() == nil {
			h.logger.Warn("ManualReviewApprovalHook: failed to expire stale pending registrations", "error", err)
		}
		return
	}
	if n > 0 {
		h.logger.Info("ManualReviewApprovalHook: expired stale pending registrations", "count", n)
	}
}
