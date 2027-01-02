// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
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

	// DecisionQuarantine leaves the registration pending: no certificate is issued until
	// an operator approves it.
	DecisionQuarantine ApprovalDecision = "quarantine"

	// registrationWorkflowName is the name of the workflow WorkflowApprovalHook looks up.
	// The controller does not wire that hook, so a stored workflow of this name is not
	// run for a registration.
	registrationWorkflowName = "steward-registration-approval"

	// registrationDecisionVar is the workflow output variable that holds the approval decision.
	// Valid values: "approve", "reject", "quarantine". Absent or unrecognised → quarantine.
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
// Used only for the deprecated registration.workflow value "auto-approve".
// Dev/test environments only (Issue #1695).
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
// The controller does not wire it: wireRegistrationApprovalHook
// (features/controller/server/server.go) selects the IP-trust, manual-review or
// auto-approve hook.
//
// On each call it looks up the workflow named "steward-registration-approval" in the
// configured store, scoped to the token's tenant, and uses the latest version that parses
// (a deprecated version only when all are deprecated). It approves in three cases only:
//   - no version of that workflow is stored for the tenant;
//   - the workflow's Variables map contains {"policy": "accept"}; the engine is not
//     invoked;
//   - the run completed and its "registration_decision" variable is "approve".
//
// A completed run may also decide "reject" or "quarantine", with an optional
// human-readable "registration_rejection_reason". A completed run with no decision, or
// with any other value, quarantines. Everything else fails closed, DecisionQuarantine
// with an error: no engine or config store, a cancelled request context, a store that
// cannot be read, stored versions of which none parses, a run that cannot start, and a
// run that is cut short or ends in any state other than completed, whatever variables it
// set.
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
// can configure different approval policies. Every error comes with DecisionQuarantine.
func (h *WorkflowApprovalHook) Evaluate(ctx context.Context, input RegistrationInput) (ApprovalDecision, string, error) {
	if h.engine == nil || h.configStore == nil {
		return DecisionQuarantine, "", errors.New("registration approval workflow unavailable: no workflow engine or config store")
	}

	vw, err := h.storedWorkflow(ctx, input.Token.TenantID)
	if err != nil {
		return DecisionQuarantine, "", fmt.Errorf("registration approval workflow could not be read: %w", err)
	}
	// After the read, because a store may ignore the context: the approve cases below
	// that run nothing hold for a live request only.
	if err := ctx.Err(); err != nil {
		return DecisionQuarantine, "", fmt.Errorf("registration request cancelled: %w", err)
	}
	if vw == nil {
		h.logger.Info("No registration approval workflow configured, approving by default")
		return DecisionApprove, "", nil
	}

	// Short-circuit: built-in accept-all policy via Variables["policy"] = "accept".
	if policy, ok := vw.Variables["policy"].(string); ok && policy == "accept" {
		return DecisionApprove, "", nil
	}

	exec, err := h.runToEnd(ctx, vw, input)
	if err != nil {
		return DecisionQuarantine, "", err
	}
	decision, reason := h.registrationDecisionOf(exec)
	return decision, reason, nil
}

// storedWorkflow returns the latest version of the registration approval workflow that
// parses, or nil when no version is stored for the tenant. The version list leaves out
// entries that do not parse, so an empty list is checked against the stored entries: when
// versions are stored and none parses, that is an error, never "no workflow".
func (h *WorkflowApprovalHook) storedWorkflow(ctx context.Context, tenantID string) (*workflow.VersionedWorkflow, error) {
	store := workflow.NewWorkflowStore(h.configStore, tenantID)
	versions, err := store.ListWorkflowVersions(ctx, registrationWorkflowName)
	if err != nil {
		return nil, err
	}
	if len(versions) > 0 {
		return store.GetLatestWorkflow(ctx, registrationWorkflowName)
	}

	entries, err := h.configStore.ListConfigs(ctx, &cfgconfig.ConfigFilter{
		TenantID:  tenantID,
		Namespace: workflow.WorkflowNamespace,
		Names:     []string{registrationWorkflowName},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list stored workflow entries: %w", err)
	}
	if len(entries) > 0 {
		return nil, fmt.Errorf("none of the %d stored versions can be parsed", len(entries))
	}
	return nil, nil
}

// runToEnd runs vw for the registration and returns its execution once the run has
// completed. A run that does not start, that is cut short or that ends in any other state
// is an error.
func (h *WorkflowApprovalHook) runToEnd(ctx context.Context, vw *workflow.VersionedWorkflow, input RegistrationInput) (*workflow.WorkflowExecution, error) {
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
		return nil, fmt.Errorf("registration approval workflow failed to start: %w", err)
	}

	select {
	case <-exec.Done:
	case <-ctx.Done():
		exec.Cancel()
	}
	// Both channels can be ready at once; a cancelled request never takes a decision.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("registration request cancelled during the approval workflow: %w", err)
	}
	// The engine also returns an execution, with no error, for a run it did not start
	// because it is shut down. Only the status tells that run from a completed one.
	if status := exec.GetStatus(); status != workflow.StatusCompleted {
		return nil, fmt.Errorf("registration approval workflow run %s did not complete: status %s", exec.ID, status)
	}
	// A try step can swallow the interruption of an engine shutdown or of the workflow's
	// own timeout; the engine then records the run as completed. Its context tells.
	if err := exec.Context.Err(); err != nil {
		return nil, fmt.Errorf("registration approval workflow run %s was cut short: %w", exec.ID, err)
	}
	return exec, nil
}

// registrationDecisionOf reads the decision and rejection reason a completed
// registration workflow wrote into its variables. Without a valid decision it
// quarantines.
func (h *WorkflowApprovalHook) registrationDecisionOf(exec *workflow.WorkflowExecution) (ApprovalDecision, string) {
	decisionVal, _ := exec.GetVariable(registrationDecisionVar)
	decisionStr, _ := decisionVal.(string)

	var reason string
	if reasonVal, ok := exec.GetVariable(registrationRejectionReasonVar); ok {
		if r, ok := reasonVal.(string); ok {
			reason = boundRejectionReason(r)
		}
	}

	switch decision := ApprovalDecision(decisionStr); decision {
	case DecisionApprove:
		return DecisionApprove, ""
	case DecisionReject, DecisionQuarantine:
		return decision, reason
	default:
		h.logger.Warn("Registration approval workflow completed without a valid decision, quarantining",
			"execution_id", exec.ID,
			"decision", logging.SanitizeLogValue(decisionStr))
		return DecisionQuarantine, ""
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

// ManualReviewApprovalHook returns DecisionQuarantine for every registration, so each one
// stays pending until an operator approves or denies it (#1522-B).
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

// Evaluate returns DecisionQuarantine for every registration, also when the request
// context is cancelled, always with a nil error. The registration handler records the
// pending entry and issues no certificate until an operator approves it.
// The registration handler also quarantines on a non-nil error.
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
