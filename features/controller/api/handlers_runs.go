// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// bannedPatterns is the controller-side command denylist (CLAUDE.md §Modules,
// execution path 3). The steward re-applies the same list at exec time for
// defense-in-depth. Do NOT log the command string — log only the matched name.
var bannedPatterns = []struct {
	name    string
	pattern string
}{
	{"iex", "iex"},
	{"Invoke-Expression", "invoke-expression"},
	{"EncodedCommand", "-encodedcommand"},
	{"ExecutionPolicyBypass", "-executionpolicy bypass"},
	{"bash-c", "bash -c"},
	{"eval", "eval"},
	{"python-c", "python -c"},
}

// allowedShells is the set of shells accepted by POST /api/v1/runs/command.
// Any value outside this set is rejected with UNSUPPORTED_SHELL.
// The set is kept in lockstep with the steward executor's accepted shells
// (features/modules/stdlib/script/executor.go). Valid taxonomy per platform:
//   - Unix:    bash, sh
//   - Windows: powershell (Windows PowerShell 5.1), pwsh (PowerShell Core), cmd
//   - pwsh is also valid on Unix (PowerShell Core is cross-platform).
var allowedShells = map[string]bool{
	"bash":       true,
	"sh":         true,
	"powershell": true,
	"pwsh":       true,
	"cmd":        true,
}

// containsBannedPattern returns the pattern name and true if s contains any
// entry from bannedPatterns (case-insensitive). The raw command string is never
// returned to avoid logging it.
func containsBannedPattern(s string) (string, bool) {
	lower := strings.ToLower(s)
	for _, bp := range bannedPatterns {
		if strings.Contains(lower, bp.pattern) {
			return bp.name, true
		}
	}
	return "", false
}

// execCommandSignature is the optional signature block sent by cfg steward exec.
type execCommandSignature struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
	PublicKey string `json:"public_key"`
}

// postRunCommandRequest is the body of POST /api/v1/runs/command.
// Content is the inline script body, base64-encoded.
//
// Targets, Nonce, and ExpiresAt (Issue #3694) are the client-resolved, signed
// coordinates of the operator's operatorpayload.Envelope: Targets is the frozen list
// of steward IDs the signature authorizes, Nonce is a single-use replay token, and
// ExpiresAt (RFC3339) bounds the envelope's validity. All three are forwarded to the
// steward unmodified — the controller never re-signs or strips them.
type postRunCommandRequest struct {
	Target    string                 `json:"target"`     // fleet selector string
	Content   string                 `json:"content"`    // base64-encoded inline script
	Shell     string                 `json:"shell"`      // shell to use (e.g. "bash")
	Params    map[string]string      `json:"params"`     // script parameters
	Signature *execCommandSignature  `json:"signature"`  // X.509 operator signature (exactly one of signature / webauthn)
	WebAuthn  *OperatorWebAuthnProof `json:"webauthn"`   // passkey operator proof (exactly one of signature / webauthn)
	Targets   []string               `json:"targets"`    // resolved steward IDs the signature binds
	Nonce     string                 `json:"nonce"`      // single-use replay-prevention token
	ExpiresAt string                 `json:"expires_at"` // RFC3339 envelope expiry
	// TimeoutSeconds bounds execution on the steward. It is not part of the signed
	// operator envelope; the steward clamps what a controller can request. Zero or
	// absent selects defaultRunCommandTimeout.
	TimeoutSeconds *int `json:"timeout_seconds"`
	// SkipOffline leaves out every matched steward whose fleet status is offline
	// (offlineRunTargetStatuses). It is not part of the signed operator envelope:
	// Targets still names every steward the signature authorizes.
	SkipOffline bool `json:"skip_offline"`
}

// runCommandResponse answers an accepted POST /api/v1/runs/command. SkippedOffline
// holds the IDs of the matched stewards that skip_offline left out.
type runCommandResponse struct {
	RunID          string   `json:"run_id"`
	SkippedOffline []string `json:"skipped_offline,omitempty"`
}

// offlineRunTargetStatuses are the fleet statuses skip_offline leaves out. The fleet
// status holds for the whole cluster; this node's connection registry does not, because
// a steward can be connected to another node. The target search has already left out the
// deregistered and revoked ones (fleet.OnlyReachable); they are listed so that the set is
// complete by itself.
var offlineRunTargetStatuses = map[business.StewardStatus]bool{
	business.StewardStatusRegistered:   true,
	business.StewardStatusLost:         true,
	business.StewardStatusArchived:     true,
	business.StewardStatusDormant:      true,
	business.StewardStatusDeregistered: true,
	business.StewardStatusRevoked:      true,
}

const (
	defaultRunCommandTimeout = 5 * time.Minute
	minRunCommandTimeout     = time.Second
	maxRunCommandTimeout     = 60 * time.Minute
)

// validatePublicBetaCommandSignature verifies the operator signature over the
// reconstructed operatorpayload.Envelope canonical bytes (content, shell, targets,
// nonce, expiry) — never over content alone. It runs unconditionally for every caller
// of POST /api/v1/runs/command (Issue #3694): the prior SecurityProfilePublicBeta gate
// is gone, so this now changes behavior for every deployment, not just public-beta
// ones. It performs cryptographic verification plus operator-credential trust
// (CA chain, payload-signing marker, revocation) and the binding of the certificate to the
// authenticated principal in ctx (verifyOperatorSigningCertificate); expiry and
// nonce-replay enforcement are the steward's responsibility (independent of the outer command's own replay
// window), not re-checked here.
//
// The marker requirement is HasPayloadSigningMarker, not HasAdminMarker (Issue #3696).
// This endpoint sits on the trust boundary between the two ends of the signed ad-hoc
// path, and all three must agree on one credential type: cfg signs with the zero-custody
// CSR credential (signCommandContent, cmd/cfg/cmd/steward.go), this check mediates the
// submission, and the steward re-verifies on delivery (verifyOperatorCert,
// features/steward/commands/execute_script.go). An admin transport bundle authenticates
// mTLS; it does not authorize signing an operator payload.
// It returns the operator signing certificate's serial number on success — the
// signing-credential identifier the Issue #3698 audit trail records — so callers
// never need to re-parse sig.PublicKey just to learn which credential authorized
// the dispatch.
func (s *Server) validatePublicBetaCommandSignature(ctx context.Context, content []byte, shell string, targets []string, nonce string, expiresAt time.Time, sig *execCommandSignature) (string, error) {
	if sig == nil || sig.Algorithm == "" || sig.Value == "" || sig.PublicKey == "" {
		return "", fmt.Errorf("ad-hoc execution requires an operator signature")
	}
	if s.certManager == nil {
		return "", fmt.Errorf("ad-hoc execution requires loaded controller signing roots")
	}

	envelope := operatorpayload.Envelope{
		Content:   content,
		Shell:     shell,
		Targets:   targets,
		Nonce:     nonce,
		ExpiresAt: expiresAt,
	}
	canonicalBytes, err := operatorpayload.CanonicalBytes(envelope)
	if err != nil {
		return "", fmt.Errorf("invalid operator envelope: %w", err)
	}

	scriptSig := &scriptmodule.ScriptSignature{
		Algorithm: sig.Algorithm,
		Signature: sig.Value,
		PublicKey: sig.PublicKey,
	}
	if err := scriptmodule.VerifyScriptSignature(
		canonicalBytes,
		scriptSig,
		scriptmodule.ShellType(shell),
		scriptmodule.ModuleSigningConfig{TrustMode: scriptmodule.TrustModeAnyValid},
	); err != nil {
		return "", fmt.Errorf("invalid operator signature: %w", err)
	}

	return s.verifyOperatorSigningCertificate(ctx, sig.PublicKey)
}

// verifyCommandWebAuthn verifies a passkey operator proof over an inline command's
// envelope (content, shell, targets, nonce, expiry). It calls verifyActionWebAuthn
// directly rather than verifyOperatorEnvelope, which admits only a single target: the
// sign ceremony freezes however many stewards the selector resolved. The request's
// targets are the envelope's frozen targets — the challenge hash binds them, so any
// other set fails the assertion. Admission: expiry must not be past nor later than
// operatorpayload.ActionEnvelopeMaxTTL from now. The credential must belong to the
// authenticated principal (checked by verifyActionWebAuthn). It returns the hex
// credential ID, the form the sign ceremony audits.
func (s *Server) verifyCommandWebAuthn(ctx context.Context, content []byte, shell string, targets []string, nonce string, expiresAt time.Time, proof *OperatorWebAuthnProof) (string, error) {
	now := time.Now()
	if !expiresAt.After(now) {
		return "", fmt.Errorf("operator envelope has expired")
	}
	if expiresAt.After(now.Add(operatorpayload.ActionEnvelopeMaxTTL)) {
		return "", fmt.Errorf("operator envelope expiry exceeds the %s maximum", operatorpayload.ActionEnvelopeMaxTTL)
	}
	if len(targets) == 0 {
		return "", fmt.Errorf("operator envelope has no targets")
	}
	return s.verifyActionWebAuthn(ctx, operatorpayload.Envelope{
		Content:   content,
		Shell:     shell,
		Targets:   targets,
		Nonce:     nonce,
		ExpiresAt: expiresAt,
	}, proof)
}

// operatorCertBindingError is a refusal to treat a chain-valid operator signing certificate
// as the authorization of the dispatching principal: the certificate names no account, names
// another principal's account, or names an account that no longer holds operator-payload
// signing authority. reason is a fixed phrase safe to record in an audit entry; it carries no
// certificate, chain or revocation detail. Callers answer the client with the generic
// "invalid operator signature" and audit the refusal with the principal and serial.
type operatorCertBindingError struct{ reason string }

func (e *operatorCertBindingError) Error() string { return e.reason }

// reasonRootAgentX509OperatorProof is the binding refusal of an X.509 operator proof whose
// certificate is bound to a root agent account while
// webauthn.allow_software_authenticators.root_agent_x509_operator_proof is off (Issue #7215).
const reasonRootAgentX509OperatorProof = "signing certificate owner is a root agent account"

// operatorCertBindingReason returns the audit reason when err is a binding or grant refusal,
// and "" for any other failure.
func operatorCertBindingReason(err error) string {
	var bindingErr *operatorCertBindingError
	if errors.As(err, &bindingErr) {
		return bindingErr.reason
	}
	return ""
}

// parseOperatorSigningCertificate decodes the PEM certificate an operator envelope carries.
func parseOperatorSigningCertificate(publicKeyPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, fmt.Errorf("operator signing certificate is not valid PEM")
	}
	operatorCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("operator signing certificate is invalid: %w", err)
	}
	return operatorCert, nil
}

// verifyOperatorSigningCertificate applies the operator-credential trust checks shared
// by every X.509-signed operator envelope: the certificate chains to the controller CA
// for client authentication, carries the payload-signing marker, is not revoked, and is
// bound to the authenticated principal in ctx (verifyOperatorCertificateBinding). It
// returns the certificate's serial number. The signature itself is verified by the
// caller; this establishes only that the key that made it is one the controller trusts
// and that its owner is the principal making the request.
//
// The serial is returned together with a binding or grant error so the caller can audit
// the refusal against the certificate that was presented; every earlier failure returns
// "" because the certificate was never established as one of ours.
func (s *Server) verifyOperatorSigningCertificate(ctx context.Context, publicKeyPEM string) (string, error) {
	if s.certManager == nil {
		return "", fmt.Errorf("operator signing requires loaded controller signing roots")
	}
	caPEM, err := s.certManager.GetCACertificate()
	if err != nil {
		return "", fmt.Errorf("controller signing roots unavailable: %w", err)
	}
	// Build the verification pool through pkg/cert, the single construction point
	// for CA pools in CFGMS (CLAUDE.md §Central Provider System). The helper fails
	// closed on empty or unparseable PEM, so this can never hold an empty pool that
	// would reject every operator chain it is asked to verify.
	roots, err := cert.NewCertPoolFromPEM(caPEM)
	if err != nil {
		return "", fmt.Errorf("controller signing roots are invalid: %w", err)
	}
	operatorCert, err := parseOperatorSigningCertificate(publicKeyPEM)
	if err != nil {
		return "", err
	}
	if _, err := operatorCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", fmt.Errorf("operator signing certificate is not trusted by the controller CA: %w", err)
	}
	if !cert.HasPayloadSigningMarker(operatorCert) {
		return "", fmt.Errorf("operator signing certificate is not a payload-signing certificate")
	}
	serial := operatorCert.SerialNumber.String()
	revoked, err := s.certManager.IsRevoked(serial)
	if err != nil {
		return "", fmt.Errorf("failed to check operator signing certificate revocation status: %w", err)
	}
	if revoked {
		return "", fmt.Errorf("operator signing certificate is revoked")
	}
	if err := s.verifyOperatorCertificateBinding(ctx, operatorCert); err != nil {
		return serial, err
	}
	return serial, nil
}

// verifyOperatorCertificateBinding requires that the certificate belongs to the account of the
// authenticated principal in ctx and that the account still holds operator-payload signing
// authority — the controller-side counterpart of what verifyActionWebAuthn requires of a
// passkey. The owner is read from the account-binding extension, never from the CommonName
// (display-only), so a certificate issued through one session of an account is accepted from
// another session of the same account, and one issued to a different account is not.
//
// A certificate with no binding (issued before the extension existed) and a principal that is
// not account-bound (the bootstrap mTLS admin, an API key, an unbound CLI session) are refused
// outright: every signer must trace to an account, and there is no unbound fallback. The
// account is loaded fresh on each call, so disabling it or removing its grant takes effect on
// the next request instead of at certificate expiry. A failure to load the account is not a
// binding refusal: it is reported as an ordinary error and fails closed.
//
// A certificate bound to a root agent account (rootAgentSession) is refused unless the
// controller.cfg setting root_agent_x509_operator_proof is on (Issue #7215): such an
// account's operator proof needs a TPM-attested key (ADR-021 Amendment 12) and the
// controller cannot tell where a certificate's key is held.
func (s *Server) verifyOperatorCertificateBinding(ctx context.Context, operatorCert *x509.Certificate) error {
	principal, _ := ctx.Value(principalContextKey).(*Principal)
	if principal == nil || !principal.AccountBound || principal.ID == "" {
		return &operatorCertBindingError{reason: "operator signing requires an account-bound principal"}
	}
	boundAccountID, ok := cert.AccountBindingFromCertificate(operatorCert)
	if !ok {
		return &operatorCertBindingError{reason: "signing certificate is not bound to an account"}
	}
	if boundAccountID != principal.ID {
		return &operatorCertBindingError{reason: "signing certificate is not bound to the dispatching principal"}
	}
	acct, err := s.getAccountByID(ctx, boundAccountID)
	if err != nil {
		return fmt.Errorf("load signing certificate owner account: %w", err)
	}
	if !accountHoldsOperatorPayloadSigning(acct) {
		return &operatorCertBindingError{reason: "signing certificate owner does not hold " + OperatorPayloadSignGrant}
	}
	if rootAgentSession(acct) && !s.SoftwareAuthenticatorRootAgentX509OperatorProof() {
		return &operatorCertBindingError{reason: reasonRootAgentX509OperatorProof}
	}
	return nil
}

// authRunAccess authenticates a request to the ad-hoc run API and returns the
// principal and its tenant scope. Admin mTLS and session principals carry global
// (cross-tenant) scope with an empty TenantID (middleware.go); the run path is
// designed for that — an empty tenant yields an unscoped fleet search, the
// dispatch RBAC check is skipped, and the audit uses the system-tenant sentinel.
// Only a machine (API-key) principal with no tenant is a genuine auth failure.
//
// This deliberately checks principal.Assurance == session.AssuranceMachine rather
// than !principal.GlobalScope: Assurance is the direct signal for machine-authenticated
// principals; GlobalScope models tenant-visibility breadth — an orthogonal axis that
// must not be collapsed with authentication method (see Principal doc comment). Both
// session paths now compute GlobalScope from actual scope (web-session: acct.RootScope
// at middleware.go:433; cfg-CLI Bearer: sess.TenantID=="" at middleware.go:357), so
// !GlobalScope is no longer a dead check — but it would answer the wrong question.
//
// On failure it writes the 401 and returns ok=false (Issue #1990).
func (s *Server) authRunAccess(w http.ResponseWriter, r *http.Request) (principal *Principal, tenantID string, ok bool) {
	principal, hasPrincipal := s.requireActingPrincipal(w, r)
	if !hasPrincipal {
		return nil, "", false
	}
	tenantID = callerTenantFilter(r.Context())
	if tenantID == "" && principal.Assurance == session.AssuranceMachine { //architecture:allow-root-scope -- refuses a machine credential with no tenant; not a grant
		s.writeErrorResponse(w, http.StatusUnauthorized, "Authentication required", "AUTHENTICATION_REQUIRED")
		return nil, "", false
	}
	return principal, tenantID, true
}

// resolveAuthorizedRunTargets resolves an ad-hoc command run's targets with the
// filter runCommandTargetFilter scoped, authorizes them
// (searchAuthorizedRunTargets) and refuses a selector that matched no steward
// (requireMatchedRunTargets), so the list authorized here is the list
// synthesized, with no second fleet search in between (Issue #4554), and a run
// is never created without a job. It writes the response and returns ok=false
// on refusal.
func (s *Server) resolveAuthorizedRunTargets(w http.ResponseWriter, r *http.Request, principal *Principal, filter fleet.Filter) ([]fleet.StewardResult, bool) {
	devices, ok := s.searchAuthorizedRunTargets(w, r, principal, filter)
	if !ok || !s.requireMatchedRunTargets(w, devices) {
		return nil, false
	}
	return devices, true
}

// runCommandTargetFilter parses an ad-hoc command's target selector and refuses one the
// caller may not name. search is scoped to the tenant the selector names, or to tenantID
// and the tenants beneath it when it names none (scopeSelector): the same set
// POST /api/v1/fleet/resolve and POST /api/v1/operator-payload/sign/begin resolve. The
// noTenantScope sentinel resolves to no descendants and matches no steward. A root caller
// (tenantID "") that names no tenant stays unscoped; its matches pass the crossing check
// in searchAuthorizedRunTargets. parsed is what the run records: the selector's terms and
// the tenant it names. It writes the response and returns ok=false on refusal.
func (s *Server) runCommandTargetFilter(w http.ResponseWriter, r *http.Request, target, tenantID string) (parsed, search fleet.Filter, ok bool) {
	parsed, tenantPath, ok := s.parseRunTargetAndRequireFleet(w, target)
	if !ok {
		return parsed, search, false
	}
	search = parsed
	if rerr := s.scopeSelector(r, &search, tenantPath, selectorScope{bound: tenantID, actionRoute: "POST /api/v1/runs/command"}); rerr != nil {
		s.writeSelectorResolveError(w, rerr)
		return parsed, search, false
	}
	if tenantPath != "" {
		parsed.TenantSubtree = search.TenantSubtree
	}
	return parsed, search, s.enforceCallerRunIDTargetScope(w, r, parsed)
}

// searchAuthorizedRunTargets searches the stewards the filter matches, as the
// caller scoped it, leaves out those that can never receive the run
// (fleet.Reachable) and authorizes the rest against ADR-025's tenant-crossing
// boundary (authorizeRunTargetTenants). It writes the response and returns
// ok=false on refusal; an empty result is not refused here.
func (s *Server) searchAuthorizedRunTargets(w http.ResponseWriter, r *http.Request, principal *Principal, filter fleet.Filter) ([]fleet.StewardResult, bool) {
	if s.fleetQuery == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	devices, err := s.searchFleetForAction(w, r, filter, "POST /api/v1/runs/command")
	if err != nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	devices = fleet.OnlyReachable(devices)
	if !s.authorizeRunTargetTenants(w, r, principal, devices) {
		return nil, false
	}
	return devices, true
}

// requireMatchedRunTargets refuses a run whose target selector matched no
// steward with 400 NO_TARGETS_MATCHED, as POST
// /api/v1/operator-payload/sign/begin does, so no run, job or queue entry is
// created. It writes the response and returns false on refusal.
func (s *Server) requireMatchedRunTargets(w http.ResponseWriter, devices []fleet.StewardResult) bool {
	if len(devices) == 0 {
		s.writeErrorResponse(w, http.StatusBadRequest, "selector matched no stewards", "NO_TARGETS_MATCHED")
		return false
	}
	return true
}

// authorizeRunTargetTenants applies ADR-025's tenant-crossing boundary to a
// run's matched stewards. For a caller subject to the boundary (a root-scoped
// principal) every matched steward's tenant must pass authorizeTenantAccess:
// the root tenant itself, or a tenant covered by an active crossing. A steward
// with no tenant is denied. A run that would reach any other tenant is refused
// whole, never silently narrowed: the crossing challenge when a crossing would
// admit it, 404 otherwise. Each tenant decision is evaluated (and audited)
// through authorizeTenantAccess, as for config push. Callers not subject to the
// boundary keep their existing checks; a tenant-scoped caller's matches are in
// its subtree by construction of the search filter.
//
// It writes the response and returns false on refusal.
func (s *Server) authorizeRunTargetTenants(w http.ResponseWriter, r *http.Request, principal *Principal, devices []fleet.StewardResult) bool {
	if !subjectToTenantCrossingBoundary(principal) {
		return true
	}
	if s.tenantManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return false
	}
	checked := make(map[string]bool, len(devices))
	for _, device := range devices {
		if device.TenantID == "" {
			// authorizeTenantAccess treats an empty resource tenant as allowed; a
			// dispatch target must belong to a tenant, so deny it here.
			s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
			return false
		}
		if checked[device.TenantID] {
			continue
		}
		checked[device.TenantID] = true
		switch s.authorizeTenantAccess(r.Context(), principal, device.TenantID) {
		case tenantAuthAllowed:
		case tenantAuthNeedsCrossing:
			s.writeTenantCrossingChallenge(w, device.TenantID)
			return false
		default:
			s.writeErrorResponse(w, http.StatusNotFound, "Steward not found", "STEWARD_NOT_FOUND")
			return false
		}
	}
	return true
}

// runAccess decides whether the caller may read/cancel the given run, using the
// caller's ctxkeys.TenantScope (Issue #4335) rather than the raw tenantID string:
// an unset scope is refused (not treated as root), a tenant scope is checked via
// subtree containment, and a root caller subject to the ADR-025 crossing boundary
// needs a crossing for a run in a tenant below root (Issue #4665). Callers answer
// tenantAuthDenied with 404 (not 403) to avoid leaking cross-tenant run existence
// (Issue #1990), and tenantAuthNeedsCrossing with the crossing challenge.
//
// A caller admitted by the workflow permission alone (requireRunPermission) reaches
// only a run a workflow execution started; any other run is denied like a run of
// another tenant.
func (s *Server) runAccess(ctx context.Context, scope ctxkeys.TenantScope, run *controllerrun.RunRecord, route string) tenantAuthDecision {
	if workflowOnly, _ := ctx.Value(runWorkflowPermissionKey{}).(bool); workflowOnly && run.WorkflowExecutionID == "" {
		return tenantAuthDenied
	}
	return s.tenantAccessForScope(ctx, scope, run.TenantID, route)
}

// runWorkflowPermissionKey marks a request to one run admitted by the workflow
// permission rather than the steward script permission.
type runWorkflowPermissionKey struct{}

// requireRunPermission gates the status, jobs and cancel of one run (Epic #6900). A
// caller that holds steward:<scriptAction> passes requirePermission for it, as
// always. A caller that holds only workflow:<workflowAction> passes requirePermission
// for that instead (every stage: assurance, presence, tenant scope), and runAccess
// then admits only a run a workflow execution started: the run of a script's
// one-step workflow is read and cancelled with the workflow permissions in its tenant.
func (s *Server) requireRunPermission(scriptAction, workflowAction string) func(http.Handler) http.Handler {
	return s.requireEitherPermission(
		"steward:"+scriptAction, s.requirePermission("steward", scriptAction),
		"workflow:"+workflowAction, s.requirePermission("workflow", workflowAction),
		runWorkflowPermissionKey{})
}

// requireEitherPermission gates a route by two permissions, either of which admits the
// caller. A caller that holds primaryID passes viaPrimary, as always. A caller that holds
// only fallbackID passes viaFallback (every stage: assurance, presence, tenant scope), and
// the handler sees markKey set to true in the request context so it can narrow what it
// answers. A caller that holds neither is refused by viaPrimary. viaPrimary and viaFallback
// are requirePermission gates, so each permission is still a route permission the
// coverage test resolves.
func (s *Server) requireEitherPermission(primaryID string, viaPrimary func(http.Handler) http.Handler,
	fallbackID string, viaFallback func(http.Handler) http.Handler, markKey any) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		primary := viaPrimary(next)
		fallback := viaFallback(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), markKey, true)))
		}))
		return permissionGate(func(w http.ResponseWriter, r *http.Request) {
			p, _ := r.Context().Value(principalContextKey).(*Principal)
			if !s.hasPermission(p, primaryID) && s.hasPermission(p, fallbackID) {
				fallback.ServeHTTP(w, r)
				return
			}
			primary.ServeHTTP(w, r)
		})
	}
}

// writeUnsupportedRunShell writes the 400 for a shell outside allowedShells.
func (s *Server) writeUnsupportedRunShell(w http.ResponseWriter, shell string) {
	s.writeErrorResponse(w, http.StatusBadRequest,
		fmt.Sprintf("unsupported shell %q; allowed: bash, sh, powershell, pwsh, cmd", logging.SanitizeLogValue(shell)),
		"UNSUPPORTED_SHELL")
}

// parseRunTargetAndRequireFleet parses the target selector and requires a fleet
// query to be wired. It writes the response and returns ok=false on refusal.
func (s *Server) parseRunTargetAndRequireFleet(w http.ResponseWriter, target string) (fleet.Filter, string, bool) {
	filter, tenantPath, err := parseRunTarget(target)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid target selector: "+err.Error(), "INVALID_TARGET")
		return filter, "", false
	}
	if s.fleetQuery == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return filter, "", false
	}
	return filter, tenantPath, true
}

// denyExecScopeDecision writes the response for a non-allowed tenant-scope
// decision and reports whether it did. An indeterminate scope is denied with a
// response distinct from the genuine out-of-scope denial (Issue #4091 AC1).
func (s *Server) denyExecScopeDecision(w http.ResponseWriter, decision execTenantScopeDecision) bool {
	switch decision {
	case execScopeForbidden:
		s.writeErrorResponse(w, http.StatusForbidden,
			"access denied: steward is not in your tenant scope", "FORBIDDEN")
		return true
	case execScopeIndeterminate:
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return true
	}
	return false
}

// enforceRunIDTargetScope applies decide to every explicit id: target in the
// filter (filter.IDs, then the legacy filter.DeviceID) and writes the denial for
// the first one that is not allowed. It returns ok=false on refusal.
func (s *Server) enforceRunIDTargetScope(w http.ResponseWriter, filter fleet.Filter, decide func(deviceID string) execTenantScopeDecision) bool {
	for _, targetID := range filter.IDs {
		if s.denyExecScopeDecision(w, decide(targetID)) {
			return false
		}
	}
	if filter.DeviceID != "" && s.denyExecScopeDecision(w, decide(filter.DeviceID)) {
		return false
	}
	return true
}

// ScriptParamBindings returns the admin-configured DNA key paths bound to the
// script's parameters in tenantID, read by loadPrivilegeMetadata like a direct
// run. A script with no stored privilege metadata, an empty tenant or an unwired
// store has no bindings (nil, nil); any other read failure is returned so the
// caller can refuse rather than resolve against a partial binding set.
func (s *Server) ScriptParamBindings(ctx context.Context, tenantID, scriptID string) (map[string]string, error) {
	if s.privilegeStore == nil || tenantID == "" { //architecture:allow-root-scope -- skips per-tenant privilege metadata for root; not a grant
		return nil, nil
	}
	meta, err := s.loadPrivilegeMetadata(ctx, tenantID, scriptID)
	if err != nil {
		if configMissing(err) {
			return nil, nil
		}
		return nil, err
	}
	if meta == nil {
		return nil, nil
	}
	return meta.ParamPlatformBindings, nil
}

// isExactScriptVersion reports whether v is one exact canonical library version:
// it parses, carries no build metadata and prints back unchanged, so a tag such as
// "latest", a range, a "v" prefix or a padded number never names a version.
func isExactScriptVersion(v string) bool {
	parsed, err := scriptmodule.ParseVersion(v)
	return err == nil && parsed.BuildMeta == "" && parsed.String() == v
}

// writeInvalidRunScriptVersion refuses a script_version that is not one exact version.
func (s *Server) writeInvalidRunScriptVersion(w http.ResponseWriter, scriptID, version string) {
	s.logger.Warn("Refusing library script run with a script_version that is not an exact version",
		"script_id", logging.SanitizeLogValue(scriptID),
		"script_version", logging.SanitizeLogValue(version))
	s.writeErrorResponse(w, http.StatusBadRequest, "script_version must be an exact version", "INVALID_SCRIPT_VERSION")
}

// scriptFileNameMax is the longest file name one path component can hold on the file
// systems the flat-file config store runs on (255 bytes on ext4, NTFS, APFS).
const scriptFileNameMax = 255

// scriptFileNameSuffixMax is the longest suffix the flat-file store adds to a name:
// "@" before the scope and ".yaml" or ".json" after it. The store keeps one object as
// the single file <id>@<version or "latest"><ext> (pkg/storage/providers/flatfile
// config_store.go, configFileName).
const scriptFileNameSuffixMax = 1 + len(".yaml")

// scriptRefFitsFileName reports whether the flat-file store's one file name for the
// id and version (an empty version would read "latest") fits scriptFileNameMax; a
// longer one
// makes the file system fail with a name-too-long error rather than "not found".
func scriptRefFitsFileName(id, version string) bool {
	if version == "" {
		version = "latest"
	}
	return len(id)+len(version)+scriptFileNameSuffixMax <= scriptFileNameMax
}

// scriptRefNamesStoredObject reports whether a script id or version can name a
// stored library object at all: it mirrors the config store's key rule for one
// segment, so a reference the store would refuse is a 404 instead of a library
// failure, and one the store accepts (an interior "..", for instance) is never hidden.
// The store refuses, on every OS: a NUL, leading or trailing whitespace, a leading or
// trailing dot, a path separator, an absolute path (always led by a separator, so the
// separator rule covers it), any of the characters : * ? < > | " anywhere (which also
// covers a Windows drive-letter prefix), and a reserved Windows device name (CON, PRN,
// AUX, NUL, COM1-COM9, LPT1-LPT9) as the base name before the first ".", in any letter
// case, with or without an extension. An empty value passes here.
//
// This restates keysafe.ValidateLeafField (pkg/storage/providers/internal/keysafe/keysafe.go):
// business code may not import a storage provider's internal package, and the handler
// must tell "cannot exist" from "read failed" before the store is asked.
func scriptRefNamesStoredObject(v string) bool {
	switch {
	case v == "":
		return true
	case strings.ContainsRune(v, 0), strings.ContainsAny(v, `/\:*?<>|"`):
		return false
	case v != strings.TrimFunc(v, unicode.IsSpace):
		return false
	case strings.HasPrefix(v, ".") || strings.HasSuffix(v, "."):
		return false
	}
	return !isReservedDeviceName(v)
}

// reservedDeviceNames are the Windows device names the config store's key rule refuses
// as a segment's base name.
var reservedDeviceNames = []string{
	"CON", "PRN", "AUX", "NUL",
	"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
	"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}

// isReservedDeviceName reports whether v's base name (before the first ".", or all of
// v) is a reserved Windows device name in any letter case: "CON", "con.txt" and
// "aux.tar.gz" are; "CONSOLE", "COM10" and "nul-check" are not.
func isReservedDeviceName(v string) bool {
	base, _, _ := strings.Cut(v, ".")
	for _, name := range reservedDeviceNames {
		if strings.EqualFold(base, name) {
			return true
		}
	}
	return false
}

// scriptRefCanExist reports whether the id and version can name a stored library
// object: each is a valid key segment and together they fit one file name.
func scriptRefCanExist(id, version string) bool {
	return scriptRefNamesStoredObject(id) && scriptRefNamesStoredObject(version) && scriptRefFitsFileName(id, version)
}

// decodeRunCommandBody decodes and validates the request body of
// POST /api/v1/runs/command up to and including the base64 content. It writes the
// response and returns ok=false on refusal.
func (s *Server) decodeRunCommandBody(w http.ResponseWriter, r *http.Request) (req postRunCommandRequest, inlineContent []byte, ok bool) {
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return req, nil, false
	}
	if req.Content == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "content is required", "MISSING_CONTENT")
		return req, nil, false
	}
	if req.Shell == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "shell is required", "MISSING_SHELL")
		return req, nil, false
	}
	if !allowedShells[req.Shell] {
		s.writeUnsupportedRunShell(w, req.Shell)
		return req, nil, false
	}
	inlineContent, err := base64.StdEncoding.DecodeString(req.Content)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "content must be base64-encoded", "INVALID_CONTENT")
		return req, nil, false
	}
	return req, inlineContent, true
}

// parseRunCommandTiming parses the envelope expiry and the per-run timeout. It
// writes the response and returns ok=false on refusal.
func (s *Server) parseRunCommandTiming(w http.ResponseWriter, req *postRunCommandRequest) (expiresAt time.Time, timeout time.Duration, ok bool) {
	expiresAt, err := time.Parse(time.RFC3339, req.ExpiresAt)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "expires_at must be RFC3339", "INVALID_EXPIRES_AT")
		return expiresAt, 0, false
	}
	timeout = defaultRunCommandTimeout
	if req.TimeoutSeconds != nil {
		secs := *req.TimeoutSeconds
		if secs < int(minRunCommandTimeout/time.Second) || secs > int(maxRunCommandTimeout/time.Second) {
			s.writeErrorResponse(w, http.StatusBadRequest,
				"timeout_seconds must be between 1s and 60m (1-3600 seconds)", "INVALID_TIMEOUT")
			return expiresAt, 0, false
		}
		timeout = time.Duration(secs) * time.Second
	}
	return expiresAt, timeout, true
}

// verifyRunCommandProof verifies exactly one operator proof (WebAuthn or X.509
// signature) over the signed envelope and returns the signing credential id. It
// writes the response and returns ok=false on refusal.
//
// An X.509 verification failure is answered with the generic "invalid operator signature",
// whatever the cause: the detail (chain, revocation, binding) is logged through
// logging.SanitizeLogValue and never reaches the client. A binding or grant failure is also
// audited as a denied dispatch carrying the dispatching principal and the certificate serial.
func (s *Server) verifyRunCommandProof(w http.ResponseWriter, ctx context.Context, principal *Principal, tenantID string, req *postRunCommandRequest, inlineContent []byte, expiresAt time.Time) (string, bool) {
	switch {
	case req.Signature != nil && req.WebAuthn != nil:
		s.writeErrorResponse(w, http.StatusBadRequest, "provide exactly one operator proof", "INVALID_SIGNATURE")
		return "", false
	case req.WebAuthn != nil:
		credentialID, err := s.verifyCommandWebAuthn(ctx, inlineContent, req.Shell, req.Targets, req.Nonce, expiresAt, req.WebAuthn)
		if err != nil {
			s.logger.Warn("Run command refused: operator envelope not verified",
				"principal_id", logging.SanitizeLogValue(principal.ID),
				"error", logging.SanitizeLogValue(err.Error()))
			s.auditRunProofFailure(ctx, principal.ID, tenantID, req, inlineContent)
			s.writeErrorResponse(w, http.StatusBadRequest, "invalid operator signature", "INVALID_SIGNATURE")
			return "", false
		}
		return credentialID, true
	case req.Signature == nil:
		s.writeErrorResponse(w, http.StatusBadRequest, "ad-hoc execution requires an operator signature", "INVALID_SIGNATURE")
		return "", false
	default:
		serial, err := s.validatePublicBetaCommandSignature(ctx, inlineContent, req.Shell, req.Targets, req.Nonce, expiresAt, req.Signature)
		if err != nil {
			s.logger.Warn("Run command refused: operator envelope not verified",
				"principal_id", logging.SanitizeLogValue(principal.ID),
				"error", logging.SanitizeLogValue(err.Error()))
			if reason := operatorCertBindingReason(err); reason != "" {
				s.emitOperatorPayloadDispatchAudit(ctx, tenantID, principal.ID, auditedPayload{content: inlineContent},
					serial, req.Targets, "", business.AuditResultDenied, reason)
			}
			s.writeErrorResponse(w, http.StatusBadRequest, "invalid operator signature", "INVALID_SIGNATURE")
			return "", false
		}
		return serial, true
	}
}

// auditRunProofFailure records a WebAuthn run-command proof that did not verify when the
// credential it names is a CFGMS software authenticator (Issue #6144).
func (s *Server) auditRunProofFailure(ctx context.Context, principalID, tenantID string, req *postRunCommandRequest, inlineContent []byte) {
	acct, err := s.getAccountByID(ctx, principalID)
	if err != nil || acct == nil {
		return
	}
	s.auditDispatchCredentialFailure(ctx, acct, tenantID, principalID, auditedPayload{content: inlineContent}, req.WebAuthn.CredentialID, req.Targets)
}

// enforceRunBlastRadius applies the blast-radius bound (Issue #3698): a hard reject
// at admission, checked against the operator-signed, already-resolved Targets list —
// after signature verification (so a malformed or forged request is never what trips
// this check) and before dispatch. A good signature does not exempt an oversized
// target set: the bound is a compensating control for a compromised-controller
// UI-trust gap, not a defense against forgery. It writes the response and returns
// ok=false on refusal.
func (s *Server) enforceRunBlastRadius(w http.ResponseWriter, ctx context.Context, principal *Principal, tenantID string, req *postRunCommandRequest, inlineContent []byte, credentialID string) bool {
	refusal, ok := s.checkTargetBound(ctx, principal, tenantID, req.Targets, auditedPayload{content: inlineContent}, credentialID)
	if !ok {
		s.writeErrorResponse(w, http.StatusBadRequest, refusal, errCodeBlastRadiusExceeded)
	}
	return ok
}

// errCodeBlastRadiusExceeded is the error code of a signed payload whose targets
// exceed the tenant's target bound.
const errCodeBlastRadiusExceeded = "BLAST_RADIUS_EXCEEDED"

// checkTargetBound applies the per-tenant target bound (Issue #3698,
// resolveMaxTargetsForTenant) to the signed targets of payload: within it, it returns
// true. Over it, it records the denied operator_payload.dispatch audit event and
// returns the refusal text and false. The inline run route (enforceRunBlastRadius)
// and the run signature of a run now (admitRunSignature) share it.
func (s *Server) checkTargetBound(ctx context.Context, principal *Principal, tenantID string, targets []string, payload auditedPayload, credentialID string) (string, bool) {
	maxTargets := s.resolveMaxTargetsForTenant(ctx, tenantID)
	if len(targets) <= maxTargets {
		return "", true
	}
	s.emitOperatorPayloadDispatchAudit(ctx, tenantID, principal.ID, payload,
		credentialID, targets, "", business.AuditResultDenied,
		fmt.Sprintf("resolved target count %d exceeds tenant bound of %d", len(targets), maxTargets))
	return fmt.Sprintf("resolved target count %d exceeds the maximum of %d targets allowed for this tenant", len(targets), maxTargets), false
}

// rejectBannedRunPattern is the controller-side banned-pattern enforcement
// (defense-in-depth; the steward also checks). It writes the response and returns
// ok=false on refusal.
func (s *Server) rejectBannedRunPattern(w http.ResponseWriter, inlineContent []byte) bool {
	patternName, found := containsBannedPattern(string(inlineContent))
	if !found {
		return true
	}
	s.logger.Warn("command rejected: banned pattern detected", "pattern", patternName)
	s.writeErrorResponse(w, http.StatusBadRequest, "command contains a prohibited pattern", "BANNED_PATTERN")
	return false
}

// runCommandSignature converts the request's operator proof to the dispatch form.
func runCommandSignature(req *postRunCommandRequest) *controllerrun.CommandSignature {
	var commandSignature *controllerrun.CommandSignature
	if req.Signature != nil {
		commandSignature = &controllerrun.CommandSignature{
			Algorithm: req.Signature.Algorithm,
			Value:     req.Signature.Value,
			PublicKey: req.Signature.PublicKey,
		}
	}
	if req.WebAuthn != nil {
		b64 := base64.StdEncoding.EncodeToString
		commandSignature = &controllerrun.CommandSignature{
			WebAuthnAuthenticatorData: b64(req.WebAuthn.AuthenticatorData),
			WebAuthnClientDataJSON:    b64(req.WebAuthn.ClientDataJSON),
			WebAuthnSignature:         b64(req.WebAuthn.Signature),
			WebAuthnCredentialID:      b64(req.WebAuthn.CredentialID),
		}
	}
	return commandSignature
}

// verifyAndAdmitRunCommand verifies the command's operator proof and then applies the
// blast-radius bound and the banned-pattern check, in that order. It returns the signing
// credential id; on refusal it writes the response and returns ok=false.
func (s *Server) verifyAndAdmitRunCommand(w http.ResponseWriter, ctx context.Context, principal *Principal, tenantID string, req *postRunCommandRequest, inlineContent []byte, expiresAt time.Time) (credentialID string, ok bool) {
	credentialID, ok = s.verifyRunCommandProof(w, ctx, principal, tenantID, req, inlineContent, expiresAt)
	return credentialID, ok &&
		s.enforceRunBlastRadius(w, ctx, principal, tenantID, req, inlineContent, credentialID) &&
		s.rejectBannedRunPattern(w, inlineContent)
}

// skipOfflineRunTargets splits a run's authorized stewards into those that get a job and
// the IDs of those left out as offline. Without skip every steward gets a job. When all
// are offline it refuses the run with 400 NO_CONNECTED_TARGETS, so no run, job or queue
// entry is created, and returns ok=false.
func (s *Server) skipOfflineRunTargets(w http.ResponseWriter, skip bool, devices []fleet.StewardResult) (kept []fleet.StewardResult, skipped []string, ok bool) {
	if !skip {
		return devices, nil, true
	}
	for _, device := range devices {
		if offlineRunTargetStatuses[business.StewardStatus(device.Status)] {
			skipped = append(skipped, device.ID)
			continue
		}
		kept = append(kept, device)
	}
	if len(kept) == 0 {
		s.writeErrorResponse(w, http.StatusBadRequest,
			fmt.Sprintf("every matched steward is offline (%d matched); nothing was queued", len(devices)),
			"NO_CONNECTED_TARGETS")
		return nil, nil, false
	}
	return kept, skipped, true
}

// runCommandTargets is what an ad-hoc command's selector resolved to: the filter the run
// records, the stewards that get a job, and the IDs of those skip_offline left out.
type runCommandTargets struct {
	filter         fleet.Filter
	devices        []fleet.StewardResult
	skippedOffline []string
}

// auditDetails says in the dispatch audit event how many of the signed targets got no job.
// It is empty when no steward was left out.
func (t runCommandTargets) auditDetails() []auditDetail {
	if len(t.skippedOffline) == 0 {
		return nil
	}
	return []auditDetail{{Key: "skipped_offline_count", Value: strconv.Itoa(len(t.skippedOffline))}}
}

// resolveRunCommandTargets resolves the request's selector once and authorizes every
// match against ADR-025's tenant-crossing boundary (resolveAuthorizedRunTargets), then
// leaves out the offline ones when the request says so. Exactly the devices it returns
// are dispatched (Issue #4554). It writes the response and returns ok=false on refusal.
func (s *Server) resolveRunCommandTargets(w http.ResponseWriter, r *http.Request, principal *Principal, tenantID string, req *postRunCommandRequest) (targets runCommandTargets, ok bool) {
	filter, search, ok := s.runCommandTargetFilter(w, r, req.Target, tenantID)
	if !ok {
		return targets, false
	}
	matched, ok := s.resolveAuthorizedRunTargets(w, r, principal, search)
	if !ok {
		return targets, false
	}
	devices, skipped, ok := s.skipOfflineRunTargets(w, req.SkipOffline, matched)
	return runCommandTargets{filter: filter, devices: devices, skippedOffline: skipped}, ok
}

// buildRunWebAuthnManifests builds the per-device roster manifests for a WebAuthn
// proof (none for any other proof). Each steward
// verifies the proof against its own roster manifest, so one is built per device;
// a device without one is not dispatched to. It writes the response and returns
// ok=false on refusal.
func (s *Server) buildRunWebAuthnManifests(w http.ResponseWriter, ctx context.Context, principal *Principal, tenantID string, req *postRunCommandRequest, inlineContent []byte, credentialID string, devices []fleet.StewardResult) (map[string]string, bool) {
	if req.WebAuthn == nil {
		return nil, true
	}
	manifests := make(map[string]string, len(devices))
	for _, device := range devices {
		manifest, err := s.buildWebAuthnManifestForSteward(ctx, device.ID)
		if err != nil {
			s.logger.Error("Run command not queued: WebAuthn manifest unavailable",
				"steward_id", logging.SanitizeLogValue(device.ID),
				"error", logging.SanitizeLogValue(err.Error()))
			s.emitOperatorPayloadDispatchAudit(ctx, tenantID, principal.ID, auditedPayload{content: inlineContent},
				credentialID, req.Targets, "", business.AuditResultError, "webauthn manifest unavailable")
			s.writeErrorResponse(w, http.StatusServiceUnavailable, "Operator credential manifest not available", "MANIFEST_UNAVAILABLE")
			return nil, false
		}
		manifests[device.ID] = manifest
	}
	return manifests, true
}

// enforceCallerRunIDTargetScope applies the tenant RBAC check for id: targets — enforce
// admin.tenant_path is a prefix of steward.tenant_path. Applied to every caller that is not
// root-scoped; a root caller has fleet-wide reach (Issue #4665). selector.Parse populates
// filter.IDs (comma-OR list); filter.DeviceID is the legacy query-param path only. It writes
// the refusal and returns false when a target is outside the caller's scope.
func (s *Server) enforceCallerRunIDTargetScope(w http.ResponseWriter, r *http.Request, filter fleet.Filter) bool {
	execTenant := callerTenantFilter(r.Context())
	if execTenant == "" { //architecture:allow-root-scope -- tenant callers' id: targets; a root caller's targets pass resolveAuthorizedRunTargets
		return true
	}
	return s.enforceRunIDTargetScope(w, filter, func(deviceID string) execTenantScopeDecision {
		return s.enforceExecTenantScope(r.Context(), deviceID, execTenant)
	})
}

// handlePostRunCommand handles POST /api/v1/runs/command.
// Creates a run record for an inline (ad-hoc) script and fans out one
// QueuedExecution per matched steward; with skip_offline, per matched steward that is
// not offline.
func (s *Server) handlePostRunCommand(w http.ResponseWriter, r *http.Request) {
	if s.runManager == nil || s.runExecutionQueue == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Run service not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, tenantID, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	req, inlineContent, ok := s.decodeRunCommandBody(w, r)
	if !ok {
		return
	}
	expiresAt, timeout, ok := s.parseRunCommandTiming(w, &req)
	if !ok {
		return
	}
	credentialID, ok := s.verifyAndAdmitRunCommand(w, r.Context(), principal, tenantID, &req, inlineContent, expiresAt)
	if !ok {
		return
	}

	targets, ok := s.resolveRunCommandTargets(w, r, principal, tenantID, &req)
	if !ok {
		return
	}

	manifests, ok := s.buildRunWebAuthnManifests(w, r.Context(), principal, tenantID, &req, inlineContent, credentialID, targets.devices)
	if !ok {
		return
	}

	runID, err := controllerrun.SynthesizeCommandRunForDevices(
		r.Context(),
		s.runManager,
		s.runExecutionQueue,
		targets.devices,
		tenantID,
		principal.ID,
		targets.filter,
		string(inlineContent),
		scriptmodule.ShellType(req.Shell),
		req.Params,
		runCommandSignature(&req),
		manifests,
		req.Targets,
		req.Nonce,
		expiresAt,
		timeout,
	)
	if err != nil {
		s.logger.Error("Failed to synthesize command run",
			"shell", logging.SanitizeLogValue(req.Shell),
			"error", logging.SanitizeLogValue(err.Error()),
		)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to create run", "INTERNAL_ERROR")
		return
	}

	// Audit every accepted dispatch (Issue #3698) — the payload's keyed digest, the full
	// operator-signed target list, the signing credential id, and the caller identity.
	s.emitOperatorPayloadDispatchAudit(r.Context(), tenantID, principal.ID, auditedPayload{content: inlineContent},
		credentialID, req.Targets, runID, business.AuditResultSuccess, "", targets.auditDetails()...)

	s.writeSuccessResponse(w, runCommandResponse{RunID: runID, SkippedOffline: targets.skippedOffline})
}

// handleListRuns handles GET /api/v1/runs.
// Returns a tenant-scoped, paginated list of runs, newest first. The tenant is the
// authenticated principal's own; global-scope (admin mTLS) principals receive runs
// across all tenants. ?tenant= lists the runs of that one tenant instead, when the
// caller may read it (selectRunListTenant). A tenant_id query param is ignored.
func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	if s.runManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Run service not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, tenantID, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	selected, ok := s.selectRunListTenant(w, r, "GET /api/v1/runs")
	if !ok {
		s.logger.Info("Run list refused for the tenant the request names",
			"principal_id", logging.SanitizeLogValue(principal.ID))
		return
	}
	if selected != "" {
		tenantID = selected
	}

	limit, offset := runListPage(r)

	readScope := s.tenantReadScope(r, "GET /api/v1/runs")
	var runs []*controllerrun.RunRecord
	var err error
	if selected == "" && readScope.boundarySubject() {
		runs, err = s.listReadableRuns(r.Context(), readScope, limit, offset)
		readScope.LogSummary()
	} else {
		runs, err = s.runManager.ListRuns(r.Context(), tenantID, limit, offset)
	}
	if err != nil {
		s.logger.Error("Failed to list runs",
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()),
		)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list runs", "INTERNAL_ERROR")
		return
	}

	s.writeSuccessResponse(w, runViews(runs))
}

// runListPage is the page a run list request asks for: limit (default 50, clamped to
// 1-500) and offset (default 0). A value that is not a number is ignored.
func runListPage(r *http.Request) (limit, offset int) {
	limit = 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
		limit = min(max(l, 1), 500)
	}
	if o, err := strconv.Atoi(r.URL.Query().Get("offset")); err == nil && o >= 0 {
		offset = o
	}
	return limit, offset
}

// selectRunListTenant resolves the ?tenant= of a run list to the stored ID of the one
// tenant to list, "" when the request names none. A tenant-scoped caller names its own
// tenant or one below it, decided as for the ?tenant= of a workflow run
// (selectWorkflowTargetTenant); a root-scoped caller names the root tenant or one its
// ADR-025 crossing covers (selectAuthorizedTenant). Any other tenant, an empty value and
// a repeated parameter get the 404 of an unknown tenant, a missing crossing its
// challenge, and 503 answers when the tenants cannot be resolved. A read that only an
// MSP's grant admits is recorded for that MSP (selectedTenantReadAllowed). It writes the
// response and returns ok=false on refusal.
func (s *Server) selectRunListTenant(w http.ResponseWriter, r *http.Request, route string) (tenantID string, ok bool) {
	values, named := r.URL.Query()["tenant"]
	if !named {
		return "", true
	}
	scope := callerTenantScope(r)
	switch {
	case len(values) != 1 || values[0] == "":
		s.writeTenantNotFound(w)
		return "", false
	case scope.IsRoot(): //architecture:allow-root-scope -- a root caller names one tenant, which passes the ADR-025 crossing
		tenantID, ok = s.selectAuthorizedTenant(w, r, values[0])
	case scope.IsTenant() && scope.Path() != "":
		if values[0] == scope.Path() {
			return scope.Path(), true
		}
		tenantID, _, ok = s.selectWorkflowTargetTenant(w, r, values[0])
	default:
		s.writeTenantNotFound(w)
		return "", false
	}
	if !ok {
		return "", false
	}
	if !s.selectedTenantReadAllowed(r, tenantID, route) {
		s.writeTenantNotFound(w)
		return "", false
	}
	return tenantID, true
}

// runView is a run as GET /runs and GET /runs/{run_id} return it: the stored record
// plus signed_by, the account that signed a person's signed run now
// (controllerrun.RunRecord.SignedBy: the run's created_by, since the controller
// accepts only the starter's own credential), present only with signature_kind.
// GET /runs/{run_id} adds signed_by_name, that account's username, when the caller may
// read the account (runSignerName).
type runView struct {
	*controllerrun.RunRecord
	SignedBy     string `json:"signed_by,omitempty"`
	SignedByName string `json:"signed_by_name,omitempty"`
}

func newRunView(run *controllerrun.RunRecord) runView {
	return runView{RunRecord: run, SignedBy: run.SignedBy()}
}

// runSignerName is the username of the account that signed run, for a caller who could
// learn it without this read: the signer, or a caller GET /api/v1/accounts/{username}
// would answer for that account (mayReadAccountsNow, accountReadableBy). It is empty for
// every other caller, for a run no person signed, for an account the durable store no
// longer holds (also when this node still caches it) and when the account could not be
// read; the run read itself never fails on it. Clients poll this read, so the account is
// read as the session check reads it (lookupAccountByID: one tenant's records when the
// account is cached), not from the whole store.
func (s *Server) runSignerName(r *http.Request, run *controllerrun.RunRecord) string {
	const route = "GET /api/v1/runs/{run_id}"
	signer := run.SignedBy()
	principal, _ := r.Context().Value(principalContextKey).(*Principal)
	if signer == "" || principal == nil {
		return ""
	}
	self := principal.ID == signer
	if !self && !s.mayReadAccountsNow(r, principal) {
		return ""
	}
	acct, stored, err := s.lookupAccountByID(r.Context(), signer)
	if err != nil {
		s.logger.Warn("Signer's account could not be read; the run is returned without the name",
			"error", logging.SanitizeLogValue(err.Error()))
		return ""
	}
	if acct == nil || !stored || (!self && !s.accountReadableBy(r, acct, route)) {
		return ""
	}
	return acct.Username
}

// runViews is runs as GET /runs returns them; never nil.
func runViews(runs []*controllerrun.RunRecord) []runView {
	views := make([]runView, 0, len(runs))
	for _, run := range runs {
		views = append(views, newRunView(run))
	}
	return views
}

// handleGetRun handles GET /api/v1/runs/{run_id}.
func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	if s.runManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Run service not available", "SERVICE_UNAVAILABLE")
		return
	}

	_, _, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	runID := vars["run_id"]
	if runID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "run_id is required", "MISSING_RUN_ID")
		return
	}

	run, err := s.runManager.GetRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, controllerrun.ErrNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, "Run not found", "NOT_FOUND")
			return
		}
		s.logger.Error("Failed to get run", "run_id", logging.SanitizeLogValue(runID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to get run", "INTERNAL_ERROR")
		return
	}

	// Tenant isolation: return 404 (not 403) to avoid leaking existence across tenants.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.runAccess(r.Context(), scope, run, "GET /api/v1/runs/{run_id}"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, run.TenantID) {
			s.writeErrorResponse(w, http.StatusNotFound, "Run not found", "NOT_FOUND")
		}
		return
	}

	view := newRunView(run)
	view.SignedByName = s.runSignerName(r, run)
	s.writeSuccessResponse(w, view)
}

// runJobView is a job as GET /runs/{run_id}/jobs returns it: the stored record plus
// result_detail, the text for an outcome the controller itself assigned ("expired, not
// run" for an action that was never delivered, "rejected by steward: <reason>" for a
// script the steward refused, naming a code of the closed rejection set). The
// steward's own error text is never carried — a result is a code only. note is
// controllerrun.JobNote: what the device's result has to say about how the script
// ran.
type runJobView struct {
	*controllerrun.JobRecord
	ResultDetail string `json:"result_detail,omitempty"`
	Note         string `json:"note,omitempty"`
}

// handleGetRunJobs handles GET /api/v1/runs/{run_id}/jobs.
func (s *Server) handleGetRunJobs(w http.ResponseWriter, r *http.Request) {
	if s.runManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Run service not available", "SERVICE_UNAVAILABLE")
		return
	}

	_, _, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	runID := vars["run_id"]
	if runID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "run_id is required", "MISSING_RUN_ID")
		return
	}

	// Verify run existence and tenant ownership before returning job details.
	run, err := s.runManager.GetRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, controllerrun.ErrNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, "Run not found", "NOT_FOUND")
			return
		}
		s.logger.Error("Failed to get run", "run_id", logging.SanitizeLogValue(runID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list jobs", "INTERNAL_ERROR")
		return
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.runAccess(r.Context(), scope, run, "GET /api/v1/runs/{run_id}/jobs"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, run.TenantID) {
			s.writeErrorResponse(w, http.StatusNotFound, "Run not found", "NOT_FOUND")
		}
		return
	}

	jobs, err := s.runManager.ListRunJobs(r.Context(), runID)
	if err != nil {
		s.logger.Error("Failed to list run jobs", "run_id", logging.SanitizeLogValue(runID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to list jobs", "INTERNAL_ERROR")
		return
	}

	s.writeSuccessResponse(w, s.readableRunJobViews(r, jobs))
}

// readableRunJobViews returns the jobs the caller may read as runJobViews. A run
// can fan out across tenants. A boundary-subject root caller sees only the
// per-target rows whose steward sits in a tenant it can read; rows for other
// tenants are omitted, not challenged (ADR-025 A2.5). A steward whose tenant
// cannot be resolved is omitted too.
func (s *Server) readableRunJobViews(r *http.Request, jobs []*controllerrun.JobRecord) []runJobView {
	readScope := s.tenantReadScope(r, "GET /api/v1/runs/{run_id}/jobs")
	boundary := readScope.boundarySubject()
	views := make([]runJobView, 0, len(jobs))
	for _, job := range jobs {
		if boundary {
			deviceTenant, found := s.resolveStewardTenant(job.DeviceID)
			if !found || !readScope.Allows(deviceTenant) {
				continue
			}
		}
		views = append(views, runJobView{JobRecord: job, ResultDetail: controllerrun.JobResultDetail(job), Note: controllerrun.JobNote(job)})
	}
	return views
}

// listReadableRuns pages through every run and keeps those the boundary-subject
// root caller may read: root's own plus those under a crossing. The filter runs
// before offset/limit so a page is never short because rows were dropped after the
// store paged them.
func (s *Server) listReadableRuns(ctx context.Context, readScope *tenantReadScope, limit, offset int) ([]*controllerrun.RunRecord, error) {
	const pageSize = 500
	// Bound the limit here as well as in the caller so a page never exceeds
	// pageSize. The slice grows by append rather than being pre-sized from the
	// request-supplied limit, so no allocation size derives from user input.
	if limit < 1 {
		limit = 1
	}
	if limit > pageSize {
		limit = pageSize
	}
	out := make([]*controllerrun.RunRecord, 0)
	skip := offset
	for storeOffset := 0; ; storeOffset += pageSize {
		page, err := s.runManager.ListRuns(ctx, "", pageSize, storeOffset)
		if err != nil {
			return nil, err
		}
		for _, run := range page {
			if !readScope.Allows(run.TenantID) {
				continue
			}
			if skip > 0 {
				skip--
				continue
			}
			out = append(out, run)
			if len(out) == limit {
				return out, nil
			}
		}
		if len(page) < pageSize {
			return out, nil
		}
	}
}

// handleDeleteRun handles DELETE /api/v1/runs/{run_id}.
// Returns 200 on success, 404 when not found, 409 when already terminal.
func (s *Server) handleDeleteRun(w http.ResponseWriter, r *http.Request) {
	if s.runManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Run service not available", "SERVICE_UNAVAILABLE")
		return
	}

	_, _, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	vars := mux.Vars(r)
	runID := vars["run_id"]
	if runID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "run_id is required", "MISSING_RUN_ID")
		return
	}

	// Verify tenant ownership before cancelling. Returns 404 on mismatch to avoid
	// leaking cross-tenant run existence (IDOR prevention).
	run, err := s.runManager.GetRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, controllerrun.ErrNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, "Run not found", "NOT_FOUND")
			return
		}
		s.logger.Error("Failed to get run for cancel", "run_id", logging.SanitizeLogValue(runID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to cancel run", "INTERNAL_ERROR")
		return
	}
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.runAccess(r.Context(), scope, run, "DELETE /api/v1/runs/{run_id}"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, run.TenantID) {
			s.writeErrorResponse(w, http.StatusNotFound, "Run not found", "NOT_FOUND")
		}
		return
	}

	if run.Status.IsTerminal() {
		s.writeErrorResponse(w, http.StatusConflict, "Run is already in a terminal state", "ALREADY_TERMINAL")
		return
	}

	err = s.runManager.CancelRun(r.Context(), runID)
	if err != nil {
		if errors.Is(err, controllerrun.ErrNotFound) {
			s.writeErrorResponse(w, http.StatusNotFound, "Run not found", "NOT_FOUND")
			return
		}
		if errors.Is(err, controllerrun.ErrAlreadyTerminal) {
			s.writeErrorResponse(w, http.StatusConflict, "Run is already in a terminal state", "ALREADY_TERMINAL")
			return
		}
		s.logger.Error("Failed to cancel run", "run_id", logging.SanitizeLogValue(runID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to cancel run", "INTERNAL_ERROR")
		return
	}

	s.writeSuccessResponse(w, map[string]bool{"cancelled": true})
}

// parseRunTarget converts an optional fleet selector string to a fleet.Filter and the
// tenant path it names, if any. An empty target matches all stewards in the caller's
// tenant subtree: the caller's tenant and its descendant tenants (runCommandTargetFilter
// scopes the search). An explicit id: target outside the subtree is refused by
// enforceExecTenantScope; an unknown one passes that check, matches no steward and the run
// is refused with NO_TARGETS_MATCHED.
func parseRunTarget(target string) (fleet.Filter, string, error) {
	if target == "" || target == "all" {
		return fleet.Filter{}, "", nil
	}
	return selector.Parse(target)
}

// execTenantScopeDecision is the three-outcome result of enforceExecTenantScope.
// A plain bool cannot distinguish "checked and denied" from "could not check" —
// collapsing the two into one "forbidden" value means the error path either fails
// open (if mapped to allowed) or is indistinguishable from a genuine out-of-scope
// denial (if mapped to forbidden). Both are wrong: "I checked and you may not" and
// "I could not check" are different facts, and the caller must be able to tell them
// apart (Issue #4091).
type execTenantScopeDecision int

const (
	// execScopeAllowed means the caller is in scope, or the steward was not found —
	// the latter is a deliberate allow (the target search then matches no steward and
	// the run is refused with NO_TARGETS_MATCHED; steward IDs are not secret, admins
	// get them via cfg steward list), not a stand-in for the error case below.
	execScopeAllowed execTenantScopeDecision = iota
	// execScopeForbidden means the steward was found but is outside the principal's
	// tenant scope — a genuine authorization denial.
	execScopeForbidden
	// execScopeIndeterminate means scope could not be established because the fleet
	// query dependency is absent or the query itself failed. An error is not an
	// absence: the check cannot tell whether the steward is in scope, so it must
	// deny rather than permit.
	execScopeIndeterminate
)

// enforceExecTenantScope checks whether the principal's tenantID is the target
// steward's tenant or one of its ParentID ancestors. See execTenantScopeDecision
// for the meaning of each outcome. Callers must deny on execScopeIndeterminate,
// not treat it as execScopeAllowed.
func (s *Server) enforceExecTenantScope(ctx context.Context, deviceID, principalTenantID string) execTenantScopeDecision {
	if s.fleetQuery == nil {
		return execScopeIndeterminate
	}
	results, err := s.fleetQuery.Search(ctx, fleet.Filter{DeviceID: deviceID})
	if err != nil {
		return execScopeIndeterminate
	}
	for _, sr := range results {
		if sr.ID != deviceID {
			continue
		}
		// Steward found — allowed when its tenant is the principal's or a ParentID descendant.
		if s.tenantSubtreeContains(ctx, principalTenantID, sr.TenantID) {
			return execScopeAllowed
		}
		return execScopeForbidden // steward exists but outside tenant scope
	}
	return execScopeAllowed // steward not found — allow; the run is then refused with NO_TARGETS_MATCHED
}

// defaultMaxOperatorPayloadTargets is the blast-radius bound applied when no tenant
// along the root-to-leaf path (including the root) has configured a narrower
// override (Issue #3698). It is a flat count, never a percentage-of-fleet — a
// percentage grows exactly as the fleet gets more dangerous — and it is the
// deliberately chosen enforced primitive for the epic, not a placeholder for a
// future percentage-based or more elaborate policy engine.
const defaultMaxOperatorPayloadTargets = 1000

// resolveMaxTargetsForTenant resolves the per-tenant maximum-target-count bound for
// operator payload dispatch (Issue #3698), walking the tenant path root-to-leaf and
// taking the MINIMUM MaxTargets set anywhere along that path — not the last value
// seen. This is the control the threat model names for bounding the blast radius of
// a compromised admin or controller (Issue #4091 AC3): a descendant tenant may lower
// the bound inherited from an ancestor, but must never be able to raise it above a
// bound the ancestor set. Overwriting the running value on each iteration (last-wins)
// would let a leaf tenant's policy widen a bound its ancestor deliberately narrowed,
// which defeats the purpose of the control. When blastRadiusPolicyStore or tenantStore is nil,
// or tenantID is empty, it returns defaultMaxOperatorPayloadTargets unchanged —
// preserving safe behavior for bare Server instances built without these stores.
//
// GetTenantPath or GetPolicy errors are logged at Warn. A storage hiccup must never
// turn into an unbounded blast radius (fail-open past the default) or a fleet-wide
// dispatch outage (treating the error as "reject everything"), but "fall back to the
// default" is conservative only for a tenant that never configured a narrower bound.
// For a tenant that did, defaultMaxOperatorPayloadTargets (1000) is a WIDENING of the
// bound it set, not a ceiling — so a GetPolicy error partway through the walk does not
// abandon it: the walk stops at the failure and returns the narrowest MaxTargets
// already resolved from the path elements visited before it (Issue #4099), which the
// min-across-path walk above guarantees is never wider than the default. GetTenantPath
// failing, or the FIRST GetPolicy in the walk failing, means nothing has been resolved
// yet — there is no narrower bound to clamp to, and rejecting the dispatch is ruled out
// by the fleet-wide-outage concern above — so those two cases resolve to the default.
func (s *Server) resolveMaxTargetsForTenant(ctx context.Context, tenantID string) int {
	if s.blastRadiusPolicyStore == nil || s.tenantStore == nil || tenantID == "" {
		return defaultMaxOperatorPayloadTargets
	}

	path, err := s.tenantStore.GetTenantPath(ctx, tenantID)
	if err != nil {
		s.logger.Warn("resolveMaxTargetsForTenant: failed to get tenant path; using default bound",
			"tenant_id", logging.SanitizeLogValue(tenantID),
			"error", logging.SanitizeLogValue(err.Error()),
		)
		return defaultMaxOperatorPayloadTargets
	}

	result := defaultMaxOperatorPayloadTargets
	for _, t := range path {
		policy, err := s.blastRadiusPolicyStore.GetPolicy(ctx, t)
		if err != nil {
			s.logger.Warn("resolveMaxTargetsForTenant: failed to get blast-radius policy; using narrowest bound resolved so far",
				"tenant_id", logging.SanitizeLogValue(t),
				"error", logging.SanitizeLogValue(err.Error()),
			)
			break
		}
		if policy.MaxTargets != nil && *policy.MaxTargets < result {
			result = *policy.MaxTargets
		}
	}
	return result
}

// auditDetail is an extra key/value detail appended to the operator_payload.dispatch event.
type auditDetail struct{ Key, Value string }

// auditedPayload is a signed payload as a dispatch event names it.
type auditedPayload struct {
	content    []byte
	libraryRun bool // content is an operatorpayload.LibraryRunContent
}

// payloadOf returns the payload that envelope signs.
func payloadOf(envelope operatorpayload.Envelope) auditedPayload {
	return auditedPayload{content: envelope.Content, libraryRun: envelope.Shell == operatorpayload.LibraryRunShell}
}

// payloadDigestUnavailable is recorded in place of a digest while its key cannot be loaded.
const payloadDigestUnavailable = "unavailable"

// payloadAuditDetails returns the fields that name the payload in an event of tenantID: a digest
// keyed with a controller secret, the identifier of that secret, and the length of an
// inline payload.
func (s *Server) payloadAuditDetails(ctx context.Context, tenantID string, payload auditedPayload) map[string]interface{} {
	digest, keyID, err := s.payloadDigester.Digest(ctx, tenantID, payload.content)
	if err != nil {
		s.logger.Warn("Operator payload dispatch audit event has no payload digest",
			"error", logging.SanitizeLogValue(err.Error()))
		digest = payloadDigestUnavailable
	}
	details := map[string]interface{}{"payload_hmac_sha256": digest}
	if keyID != "" {
		details["payload_key_id"] = keyID
	}
	if !payload.libraryRun {
		details["payload_bytes"] = strconv.Itoa(len(payload.content))
	}
	return details
}

// emitOperatorPayloadDispatchAudit records an operator payload dispatch attempt —
// accepted or rejected, either credential path — via audit.NewEventBuilder, mirroring
// emitOsqueryAudit's field shape (handlers_osquery.go). It is a no-op when auditManager
// is nil.
//
// The payload is recorded as a digest keyed with a controller secret, never as literal
// text (payloadAuditDetails). An operator payload is arbitrary operator-authored script
// text and routinely carries credentials inline, and a filter over free-form text misses
// the shapes it does not model. While the key cannot be loaded the event is recorded with
// payloadDigestUnavailable in place of the digest. ADR-004 and ADR-021 say what the audit
// trail establishes and what it does not.
//
// Every steward reference in targets is already a cfg-declared resource id (steward ID),
// never a live hostname. Target entries beyond the first 10 are counted but not
// individually recorded, to keep audit record size bounded — the same cap
// emitOsqueryAudit applies.
func (s *Server) emitOperatorPayloadDispatchAudit(ctx context.Context, tenantID, callerID string, payload auditedPayload, credentialID string, targets []string, runID string, result business.AuditResult, rejectionReason string, extra ...auditDetail) {
	if s.auditManager == nil {
		return
	}
	// Use a non-empty sentinel when tenantID is empty (mTLS admin with global scope).
	auditTenantID := tenantID
	if auditTenantID == "" {
		auditTenantID = audit.SystemTenantID
	}

	severity := business.AuditSeverityHigh
	if result != business.AuditResultSuccess {
		severity = business.AuditSeverityCritical
	}

	// AuditEntry.ResourceID is a required, non-empty field (Manager.validateEntry) — but
	// the WebAuthn path's begin-time blast-radius rejection has no credential yet (the
	// operator has not authenticated an assertion), so credentialID can legitimately be
	// "". Recording that absence must not silently drop the whole audit event: the
	// resource identifier falls back to a sentinel, while the actual (possibly empty)
	// credential id is always recorded verbatim in the "credential_id" detail — the field
	// the AC requires.
	resourceID := credentialID
	if resourceID == "" {
		resourceID = "unresolved"
	}

	b := audit.NewEventBuilder().
		Tenant(auditTenantID).
		Type(business.AuditEventSystemAccess).
		Action("operator_payload.dispatch").
		User(callerID, business.AuditUserTypeHuman).
		Resource("operator_credential", logging.SanitizeLogValue(resourceID), "").
		Result(result).
		Severity(severity).
		Details(s.payloadAuditDetails(ctx, auditTenantID, payload)).
		Detail("credential_id", logging.SanitizeLogValue(credentialID)).
		Detail("target_count", fmt.Sprintf("%d", len(targets))).
		Detail("run_id", runID)
	if rejectionReason != "" {
		b = b.Detail("rejection_reason", rejectionReason)
	}
	// Issue #6144: software_authenticator, aaguid and credential_id for a credential on
	// the caller's account. The event's own credential_id (hex) is kept as recorded.
	b = b.Details(s.dispatchCredentialAuditDetails(ctx, callerID, credentialID))

	for _, d := range extra {
		b = b.Detail(d.Key, logging.SanitizeLogValue(d.Value))
	}

	for i, target := range targets {
		if i >= 10 {
			// Cap per-target detail entries to avoid unbounded audit record size.
			b = b.Detail("targets_truncated", "true")
			break
		}
		b = b.Detail(fmt.Sprintf("target_%d", i), logging.SanitizeLogValue(target))
	}

	if err := s.auditManager.RecordEvent(ctx, b); err != nil {
		s.logger.Warn("Failed to emit operator payload dispatch audit event",
			"error", logging.SanitizeLogValue(err.Error()),
			"run_id", logging.SanitizeLogValue(runID),
		)
	}
}

// dispatchCredentialAuditDetails returns the software-authenticator audit fields for the
// credential a dispatch event names (Issue #6144). credentialID is the hex form the
// event records; callerID is the account the credential belongs to. It returns nil
// when the ID is not hex, the caller has no account, or the credential is not one of
// that account's (an X.509 certificate serial, for one), so those events are unchanged.
// credential_id is left out: the dispatch event records it itself, in hex.
func (s *Server) dispatchCredentialAuditDetails(ctx context.Context, callerID, credentialID string) map[string]interface{} {
	raw, err := hex.DecodeString(credentialID)
	if err != nil || len(raw) == 0 || callerID == "" {
		return nil
	}
	acct, err := s.getAccountByID(ctx, callerID)
	if err != nil {
		return nil
	}
	details := softwareAuthenticatorAuditDetails(acct, raw)
	delete(details, auditKeyCredentialID)
	return details
}

// auditDispatchCredentialFailure records a WebAuthn operator proof that did not verify
// when the credential it named is a CFGMS software authenticator: denied when the policy
// refuses the credential, failed otherwise. A failed proof by any other credential records
// nothing here, as before. acct is the full record of the caller's account.
func (s *Server) auditDispatchCredentialFailure(ctx context.Context, acct *account, tenantID, callerID string, payload auditedPayload, credentialID []byte, targets []string, extra ...auditDetail) {
	result, _, software := s.softwareAuthenticatorFailedUse(ctx, acct, credentialID)
	if !software {
		return
	}
	reason := "operator proof not verified"
	if result == business.AuditResultDenied {
		reason = "software authenticator policy refused the credential"
	}
	s.emitOperatorPayloadDispatchAudit(ctx, tenantID, callerID, payload,
		hex.EncodeToString(credentialID), targets, "", result, reason, extra...)
}

// loadPrivilegeMetadata retrieves ScriptPrivilegeMetadata for the given script from
// the privilege store. Returns (nil, nil) when the entry does not exist.
func (s *Server) loadPrivilegeMetadata(ctx context.Context, tenantID, scriptID string) (*ScriptPrivilegeMetadata, error) {
	if s.privilegeStore == nil {
		return nil, nil
	}
	entry, err := s.privilegeStore.GetConfig(ctx, &cfgconfig.ConfigKey{
		TenantID:  tenantID,
		Namespace: privilegeNamespace,
		Name:      scriptID,
	})
	if err != nil {
		return nil, err
	}
	var meta ScriptPrivilegeMetadata
	if err := json.Unmarshal(entry.Data, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}
