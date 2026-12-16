// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/sha256"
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

// postRunScriptRequest is the body of POST /api/v1/runs/script.
type postRunScriptRequest struct {
	Target        string            `json:"target"`         // fleet selector string
	ScriptID      string            `json:"script_id"`      // script identifier in the library
	ScriptVersion string            `json:"script_version"` // required: the exact library version to run; never resolved to latest
	Shell         string            `json:"shell"`          // optional shell override
	Params        map[string]string `json:"params"`         // script parameters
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

// resolveAuthorizedRunTargets resolves an ad-hoc command run's targets within
// the caller's tenant subtree (scopeRunTargetFilter), authorizes them
// (searchAuthorizedRunTargets) and refuses a selector that matched no steward
// (requireMatchedRunTargets), so the list authorized here is the list
// synthesized, with no second fleet search in between (Issue #4554), and a run
// is never created without a job. It writes the response and returns ok=false
// on refusal.
func (s *Server) resolveAuthorizedRunTargets(w http.ResponseWriter, r *http.Request, principal *Principal, tenantID string, filter fleet.Filter) ([]fleet.StewardResult, bool) {
	s.scopeRunTargetFilter(r.Context(), &filter, tenantID)
	devices, ok := s.searchAuthorizedRunTargets(w, r, principal, filter)
	if !ok || !s.requireMatchedRunTargets(w, devices) {
		return nil, false
	}
	return devices, true
}

// scopeRunTargetFilter scopes an operator run's target search to tenantID and
// the tenants beneath it (scopeFilterToTenantSubtree): the same set
// POST /api/v1/fleet/resolve and POST /api/v1/operator-payload/sign/begin
// resolve for a tenant-scoped caller. The noTenantScope sentinel resolves to no
// descendants and matches no steward. A root caller (tenantID "") stays
// unscoped; its matches pass the crossing check in searchAuthorizedRunTargets.
func (s *Server) scopeRunTargetFilter(ctx context.Context, filter *fleet.Filter, tenantID string) {
	if tenantID != "" { //architecture:allow-root-scope -- builds the query filter only; a root caller's targets pass authorizeRunTargetTenants
		s.scopeFilterToTenantSubtree(ctx, filter, tenantID)
	}
}

// searchAuthorizedRunTargets searches the stewards the filter matches, as the
// caller scoped it, and authorizes them against ADR-025's tenant-crossing
// boundary (authorizeRunTargetTenants). It writes the response and returns
// ok=false on refusal; an empty result is not refused here.
func (s *Server) searchAuthorizedRunTargets(w http.ResponseWriter, r *http.Request, principal *Principal, filter fleet.Filter) ([]fleet.StewardResult, bool) {
	if s.fleetQuery == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	devices, err := s.fleetQuery.Search(r.Context(), filter)
	if err != nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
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

// requireAPIScopedRunInRunTenant refuses a run of a script version whose effective
// permission list is not empty when a matched steward is not in the run's tenant. The
// dispatcher gives such a script's steward a relay API grant on the run's tenant
// (createRunGrant reads the tenant_id synthesis stamps from the run), so a
// steward in a descendant tenant would hold an API grant on its parent tenant.
// It answers 403 API_SCOPE_TENANT_MISMATCH, so nothing is created, and returns
// false; a version with an empty list is not limited here.
func (s *Server) requireAPIScopedRunInRunTenant(w http.ResponseWriter, tenantID string, requiredAPIScope []string, devices []fleet.StewardResult) bool {
	if len(requiredAPIScope) == 0 {
		return true
	}
	for _, device := range devices {
		if device.TenantID != tenantID {
			s.writeErrorResponse(w, http.StatusForbidden,
				"A script that needs API access runs only on stewards of the run's tenant", "API_SCOPE_TENANT_MISMATCH")
			return false
		}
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
	viaScript := s.requirePermission("steward", scriptAction)
	viaWorkflow := s.requirePermission("workflow", workflowAction)
	return func(next http.Handler) http.Handler {
		script := viaScript(next)
		wf := viaWorkflow(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), runWorkflowPermissionKey{}, true)))
		}))
		return permissionGate(func(w http.ResponseWriter, r *http.Request) {
			p, _ := r.Context().Value(principalContextKey).(*Principal)
			if !s.hasPermission(p, "steward:"+scriptAction) && s.hasPermission(p, "workflow:"+workflowAction) {
				wf.ServeHTTP(w, r)
				return
			}
			script.ServeHTTP(w, r)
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
func (s *Server) parseRunTargetAndRequireFleet(w http.ResponseWriter, target string) (fleet.Filter, bool) {
	filter, err := parseRunTarget(target)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid target selector: "+err.Error(), "INVALID_TARGET")
		return filter, false
	}
	if s.fleetQuery == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Fleet query not available", "SERVICE_UNAVAILABLE")
		return filter, false
	}
	return filter, true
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

// lookupRunScriptBindings looks up the admin-configured DNA path overrides for
// parameter resolution. Privilege metadata is tenant-scoped. A global admin (empty
// tenant) is not bound by per-tenant script metadata, so skip the lookup rather than
// querying the store with an empty tenant key (which is undefined/store-dependent) —
// Issue #1990.
func (s *Server) lookupRunScriptBindings(ctx context.Context, tenantID, scriptID string) map[string]string {
	if s.privilegeStore == nil || tenantID == "" { //architecture:allow-root-scope -- skips per-tenant privilege metadata for root; not a grant
		return nil
	}
	meta, loadErr := s.loadPrivilegeMetadata(ctx, tenantID, scriptID)
	if loadErr != nil || meta == nil {
		return nil
	}
	return meta.ParamPlatformBindings
}

// runScriptPermissions returns the relay scope of a run of the exact version vs the
// run pins, held in tenantID's library: ContentAPIScope for a run outside a
// workflow, the version's list ∪ the script basic set (Epic #6900). It is read
// from the store, never from the request body; each dispatch narrows it again to
// what the list says then. A list that cannot be read refuses the run with 503
// rather than running it with a list it does not have; it writes the refusal and
// returns ok=false.
func (s *Server) runScriptPermissions(w http.ResponseWriter, r *http.Request, tenantID string, vs *scriptmodule.VersionedScript) ([]string, bool) {
	scope, err := s.ContentAPIScope(r.Context(), scriptmodule.APIScopeRequest{ScriptOwner: tenantID, Script: vs})
	if err != nil {
		s.logger.Error("Run script refused: the permission list could not be read",
			"script_id", logging.SanitizeLogValue(vs.Metadata.ID), "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Script library not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	return scope, true
}

// runScriptScope returns the DNA path overrides and the relay scope of a run of
// the pinned version vs in tenantID's library: the bindings from the privilege
// metadata and the version's effective permission list, which every matched
// steward must be in the run's tenant to receive. It writes the refusal and
// returns ok=false when the list cannot be read or a steward is outside the
// tenant.
func (s *Server) runScriptScope(w http.ResponseWriter, r *http.Request, tenantID, scriptID string, vs *scriptmodule.VersionedScript, devices []fleet.StewardResult) (map[string]string, []string, bool) {
	paramPlatformBindings := s.lookupRunScriptBindings(r.Context(), tenantID, scriptID)
	requiredAPIScope, ok := s.runScriptPermissions(w, r, tenantID, vs)
	if !ok || !s.requireAPIScopedRunInRunTenant(w, tenantID, requiredAPIScope, devices) {
		return nil, nil, false
	}
	return paramPlatformBindings, requiredAPIScope, true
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

// decodeRunScriptRequest decodes and validates the body of POST /api/v1/runs/script
// and parses its target. It writes the response and returns ok=false on refusal.
func (s *Server) decodeRunScriptRequest(w http.ResponseWriter, r *http.Request) (req postRunScriptRequest, filter fleet.Filter, ok bool) {
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid request body", "INVALID_REQUEST")
		return req, filter, false
	}
	if req.ScriptID == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "script_id is required", "MISSING_SCRIPT_ID")
		return req, filter, false
	}
	if strings.TrimSpace(req.ScriptVersion) == "" {
		s.writeMissingRunScriptVersion(w, req.ScriptID)
		return req, filter, false
	}
	if !isExactScriptVersion(req.ScriptVersion) {
		s.writeInvalidRunScriptVersion(w, req.ScriptID, req.ScriptVersion)
		return req, filter, false
	}
	if req.Shell != "" && !allowedShells[req.Shell] {
		s.writeUnsupportedRunShell(w, req.Shell)
		return req, filter, false
	}
	filter, ok = s.parseRunTargetAndRequireFleet(w, req.Target)
	return req, filter, ok
}

// writeMissingRunScriptVersion refuses a library run that names no script
// version: a run executes only the exact version the operator named, never the
// latest, so nothing is created.
func (s *Server) writeMissingRunScriptVersion(w http.ResponseWriter, scriptID string) {
	s.logger.Warn("Refusing library script run without a script_version",
		"script_id", logging.SanitizeLogValue(scriptID))
	s.writeErrorResponse(w, http.StatusBadRequest, "script_version is required", "MISSING_SCRIPT_VERSION")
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

// resolveRunScriptTenant decides the tenant a library run acts in. A tenant-scoped
// caller acts in its own tenant and never reads ?tenant=. A root-scoped caller that
// names a tenant with ?tenant=<id> acts in it. The named tenant is judged for every
// such caller, boundary-subject or not, by authorizeTenantAccess exactly once: the
// root tenant itself and a tenant covered by an active crossing pass, a tenant below
// the root without a crossing gets the crossing challenge, and any other outcome
// (an unknown tenant, a caller the decision denies) is 404 TENANT_NOT_FOUND. The
// tenant's stored ID is used from then on. A root-scoped caller that names none, and
// a caller with no usable scope, keep callerTenant unchanged. It writes the response
// and returns ok=false on refusal.
func (s *Server) resolveRunScriptTenant(w http.ResponseWriter, r *http.Request, principal *Principal, callerTenant string) (string, bool) {
	if callerTenant != "" { //architecture:allow-root-scope -- only a root-scoped caller (empty tenant filter) may name a tenant; the selection is decided by authorizeTenantAccess below
		return callerTenant, true
	}
	named := strings.TrimSpace(r.URL.Query().Get("tenant"))
	if named == "" {
		return callerTenant, true
	}
	if s.tenantManager == nil {
		return s.storedTenantID(w, r, named) // writes the 503
	}
	if principal == nil {
		s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
		return "", false
	}
	switch s.authorizeTenantAccess(r.Context(), principal, named) {
	case tenantAuthAllowed:
	case tenantAuthNeedsCrossing:
		s.writeTenantCrossingChallenge(w, named)
		return "", false
	default:
		s.writeErrorResponse(w, http.StatusNotFound, "Tenant not found", "TENANT_NOT_FOUND")
		return "", false
	}
	return s.storedTenantID(w, r, named)
}

// authorizeRunScriptTargets applies the tenant scope check for explicit id: targets
// (Issue #4335), mirroring handlePostRunCommand's enforceExecTenantScope gate: a
// tenant-scoped caller may only target stewards within its own subtree, and a
// root-scoped caller that named a tenant (tenantID != "") only within that tenant's
// subtree (the search below then matches exactly that tenant, so an id: target
// beneath it matches nothing). A root-scoped caller naming no tenant is
// unrestricted here. It then
// resolves the run's targets once, and authorizes them against ADR-025's
// tenant-crossing boundary; exactly this list is dispatched
// (Issue #4554). A tenant-scoped caller's search covers its tenant and the
// tenants beneath it (scopeRunTargetFilter); a root-scoped caller's named tenant
// is searched exactly, and a root-scoped caller naming none searches the whole
// fleet. A library run needs a tenant: a caller without one is refused with
// TENANT_REQUIRED after the crossing check, so a root-scoped caller whose selector
// reaches an uncrossed tenant still gets the crossing answer. A selector that matched
// no steward is then refused with NO_TARGETS_MATCHED. It writes the response and
// returns ok=false on refusal.
func (s *Server) authorizeRunScriptTargets(w http.ResponseWriter, r *http.Request, principal *Principal, tenantID string, filter fleet.Filter) ([]fleet.StewardResult, bool) {
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	switch {
	case !scope.IsRoot(): //architecture:allow-root-scope -- a root caller's targets pass the crossing in searchAuthorizedRunTargets below
		if !s.enforceRunIDTargetScope(w, filter, func(deviceID string) execTenantScopeDecision {
			return s.enforceExecTenantScopeForCallerScope(r.Context(), deviceID, scope)
		}) {
			return nil, false
		}
		s.scopeRunTargetFilter(r.Context(), &filter, tenantID)
	case tenantID != "": //architecture:allow-root-scope -- a root caller that named a tenant: id: targets within its subtree, search of exactly that tenant; not a grant
		if !s.enforceRunIDTargetScope(w, filter, func(deviceID string) execTenantScopeDecision {
			return s.enforceExecTenantScope(r.Context(), deviceID, tenantID)
		}) {
			return nil, false
		}
		// A root caller's named tenant is searched exactly: the run does not reach
		// the tenants beneath it.
		filter.TenantID = tenantID
	}
	devices, ok := s.searchAuthorizedRunTargets(w, r, principal, filter)
	if !ok {
		return nil, false
	}
	if tenantID == "" { //architecture:allow-root-scope -- refuses an empty tenant (TENANT_REQUIRED); not a grant
		s.writeErrorResponse(w, http.StatusBadRequest, "Tenant is required", "TENANT_REQUIRED")
		return nil, false
	}
	if !s.requireMatchedRunTargets(w, devices) {
		return nil, false
	}
	return devices, true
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
// id and version (an empty version would read "latest"; the run route refuses one
// before this check) fits scriptFileNameMax; a longer one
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
// case, with or without an extension. An empty value passes here; the run route
// refuses an empty script_version before this check.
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

// writeRunScriptNotFound answers a script or version that does not exist (or cannot
// name a stored object) with the 404 and logs why.
func (s *Server) writeRunScriptNotFound(w http.ResponseWriter, req *postRunScriptRequest, reason string) {
	s.logger.Warn("Run script refused: the script was not found in the library",
		"script_id", logging.SanitizeLogValue(req.ScriptID),
		"script_version", logging.SanitizeLogValue(req.ScriptVersion),
		"reason", reason)
	s.writeErrorResponse(w, http.StatusNotFound, "Script not found", "SCRIPT_NOT_FOUND")
}

// writeRunScriptLibraryUnavailable answers a library that could not be read (its
// store failed the read, or a stored record does not parse or fails its integrity
// check): the same 503 as a controller with no library. The cause is logged once.
func (s *Server) writeRunScriptLibraryUnavailable(w http.ResponseWriter, req *postRunScriptRequest, cause string) {
	s.logger.Error("Run script refused: the script library could not be read",
		"script_id", logging.SanitizeLogValue(req.ScriptID),
		"script_version", logging.SanitizeLogValue(req.ScriptVersion),
		"error", logging.SanitizeLogValue(cause))
	s.writeErrorResponse(w, http.StatusServiceUnavailable, "Script library not available", "SERVICE_UNAVAILABLE")
}

// readRunScript reads the version the run delivers from the tenant's library once.
// tenantID is never empty here: authorizeRunScriptTargets refuses an empty one with
// TENANT_REQUIRED (400). It writes the refusal and returns ok=false with 503
// SERVICE_UNAVAILABLE when no library is wired, its store failed the read, or the
// stored record is damaged (does not parse or fails its integrity check), and with
// 404 SCRIPT_NOT_FOUND when the script or version does not exist, the id or version
// cannot name a stored object, the stored record reads back with no metadata or no
// version, or its own version is not the one named (as a case-insensitive file
// system or a misfiled record can return). Every message is generic. The run is
// pinned only to the exact version the request named.
func (s *Server) readRunScript(w http.ResponseWriter, tenantID string, req *postRunScriptRequest) (*scriptmodule.VersionedScript, bool) {
	resolver, isTenantLib := s.scriptRepo.(scriptmodule.TenantScriptResolver)
	if !isTenantLib {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Script library not available", "SERVICE_UNAVAILABLE")
		return nil, false
	}
	if !scriptRefCanExist(req.ScriptID, req.ScriptVersion) {
		s.writeRunScriptNotFound(w, req, "the id or version cannot name a stored object")
		return nil, false
	}
	vs, err := resolver.GetForTenant(tenantID, req.ScriptID, req.ScriptVersion)
	switch {
	case errors.Is(err, scriptmodule.ErrScriptNotFound):
		s.writeRunScriptNotFound(w, req, "no such script or version")
		return nil, false
	case err != nil:
		// A store that failed the read and a damaged stored record
		// (ErrStoredScriptDamaged) both mean the library cannot be used.
		s.writeRunScriptLibraryUnavailable(w, req, err.Error())
		return nil, false
	case !s.acceptRunScriptRecord(w, req, vs):
		return nil, false
	}
	return vs, true
}

// acceptRunScriptRecord checks the record the library returned for the named key: a
// record with no metadata or no version, and a record whose own version is not the
// one the request named, are not found (404). It writes the refusal and returns false.
func (s *Server) acceptRunScriptRecord(w http.ResponseWriter, req *postRunScriptRequest, vs *scriptmodule.VersionedScript) bool {
	if vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		s.writeRunScriptNotFound(w, req, "the library returned an incomplete script")
		return false
	}
	if vs.Metadata.Version.String() != req.ScriptVersion {
		s.writeRunScriptNotFound(w, req, "the library returned another version than the one named")
		return false
	}
	return true
}

// directRunPermission is what a direct script run's person or key needs in the run
// tenant, then and while the run is live: the route's permission.
const directRunPermission = "steward:execute-scripts"

// directRunOrigin is the origin of a direct script run principal starts (Epic #6900),
// as for a manual run (manualRunOrigin): the person's account or the API key, which
// must keep steward:execute-scripts in the run tenant for the run's queued commands to
// be sent and its relay to serve. A credential with neither names no origin.
func directRunOrigin(principal *Principal, tenantID string, checkedAt time.Time) business.RunOrigin {
	o := manualRunOrigin(principal, tenantID, checkedAt)
	if o == nil {
		return business.RunOrigin{}
	}
	o.Permission = directRunPermission
	return *o
}

// handlePostRunScript handles POST /api/v1/runs/script.
// The request must name the exact script version (script_version is required and
// never resolved to latest). Reads that version from the caller tenant's library once, pins
// the run to it and fans out one QueuedExecution per matched steward.
func (s *Server) handlePostRunScript(w http.ResponseWriter, r *http.Request) {
	// The run starts when its checks begin (Epic #6900).
	checkedAt := time.Now().UTC()
	if s.runManager == nil || s.runExecutionQueue == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Run service not available", "SERVICE_UNAVAILABLE")
		return
	}

	principal, tenantID, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	req, filter, ok := s.decodeRunScriptRequest(w, r)
	if !ok {
		return
	}

	tenantID, ok = s.resolveRunScriptTenant(w, r, principal, tenantID)
	if !ok {
		return
	}

	devices, ok := s.authorizeRunScriptTargets(w, r, principal, tenantID, filter)
	if !ok {
		return
	}

	vs, ok := s.readRunScript(w, tenantID, &req)
	if !ok {
		return
	}
	paramPlatformBindings, requiredAPIScope, ok := s.runScriptScope(w, r, tenantID, req.ScriptID, vs, devices)
	if !ok {
		return
	}

	runID, err := controllerrun.SynthesizeScriptRunForDevices(
		r.Context(),
		s.runManager,
		s.runExecutionQueue,
		devices,
		tenantID,
		principal.ID,
		filter,
		req.ScriptID,
		controllerrun.ScriptRunPin{
			OwnerTenant:      tenantID,
			Version:          vs.Metadata.Version.String(),
			ApprovalHash:     scriptmodule.ScriptApprovalHash(tenantID, vs),
			ContentHash:      vs.Hash,
			RequestedVersion: req.ScriptVersion,
			Origin:           directRunOrigin(principal, tenantID, checkedAt),
		},
		scriptmodule.ShellType(req.Shell),
		req.Params,
		vs.Metadata,
		paramPlatformBindings,
		requiredAPIScope,
	)
	if err != nil {
		s.logger.Error("Failed to synthesize script run",
			"script_id", logging.SanitizeLogValue(req.ScriptID),
			"error", logging.SanitizeLogValue(err.Error()),
		)
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to create run", "INTERNAL_ERROR")
		return
	}

	s.writeSuccessResponse(w, map[string]string{"run_id": runID})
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
				s.emitOperatorPayloadDispatchAudit(ctx, tenantID, principal.ID, string(inlineContent),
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
	s.auditDispatchCredentialFailure(ctx, acct, tenantID, principalID, string(inlineContent), req.WebAuthn.CredentialID, req.Targets)
}

// enforceRunBlastRadius applies the blast-radius bound (Issue #3698): a hard reject
// at admission, checked against the operator-signed, already-resolved Targets list —
// after signature verification (so a malformed or forged request is never what trips
// this check) and before dispatch. A good signature does not exempt an oversized
// target set: the bound is a compensating control for a compromised-controller
// UI-trust gap, not a defense against forgery. It writes the response and returns
// ok=false on refusal.
func (s *Server) enforceRunBlastRadius(w http.ResponseWriter, ctx context.Context, principal *Principal, tenantID string, req *postRunCommandRequest, inlineContent []byte, credentialID string) bool {
	maxTargets := s.resolveMaxTargetsForTenant(ctx, tenantID)
	if len(req.Targets) <= maxTargets {
		return true
	}
	s.emitOperatorPayloadDispatchAudit(ctx, tenantID, principal.ID, string(inlineContent),
		credentialID, req.Targets, "", business.AuditResultDenied,
		fmt.Sprintf("resolved target count %d exceeds tenant bound of %d", len(req.Targets), maxTargets))
	s.writeErrorResponse(w, http.StatusBadRequest,
		fmt.Sprintf("resolved target count %d exceeds the maximum of %d targets allowed for this tenant", len(req.Targets), maxTargets),
		"BLAST_RADIUS_EXCEEDED")
	return false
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

// admitRunCommandPayload applies the blast-radius bound and then the banned-pattern
// check, in that order, to a command whose proof has already verified. It writes
// the response and returns ok=false on refusal.
func (s *Server) admitRunCommandPayload(w http.ResponseWriter, ctx context.Context, principal *Principal, tenantID string, req *postRunCommandRequest, inlineContent []byte, credentialID string) bool {
	return s.enforceRunBlastRadius(w, ctx, principal, tenantID, req, inlineContent, credentialID) &&
		s.rejectBannedRunPattern(w, inlineContent)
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
			s.emitOperatorPayloadDispatchAudit(ctx, tenantID, principal.ID, string(inlineContent),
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
// QueuedExecution per matched steward.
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
	credentialID, ok := s.verifyRunCommandProof(w, r.Context(), principal, tenantID, &req, inlineContent, expiresAt)
	if !ok {
		return
	}
	if !s.admitRunCommandPayload(w, r.Context(), principal, tenantID, &req, inlineContent, credentialID) {
		return
	}

	filter, ok := s.parseRunTargetAndRequireFleet(w, req.Target)
	if !ok {
		return
	}

	if !s.enforceCallerRunIDTargetScope(w, r, filter) {
		return
	}

	// Resolve the run's targets once and authorize them against ADR-025's
	// tenant-crossing boundary; exactly this list is dispatched (Issue #4554).
	devices, ok := s.resolveAuthorizedRunTargets(w, r, principal, tenantID, filter)
	if !ok {
		return
	}

	manifests, ok := s.buildRunWebAuthnManifests(w, r.Context(), principal, tenantID, &req, inlineContent, credentialID, devices)
	if !ok {
		return
	}

	runID, err := controllerrun.SynthesizeCommandRunForDevices(
		r.Context(),
		s.runManager,
		s.runExecutionQueue,
		devices,
		tenantID,
		principal.ID,
		filter,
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

	// Audit every accepted dispatch (Issue #3698) — literal payload text, the full
	// operator-signed target list, the signing credential id, and the caller identity.
	s.emitOperatorPayloadDispatchAudit(r.Context(), tenantID, principal.ID, string(inlineContent),
		credentialID, req.Targets, runID, business.AuditResultSuccess, "")

	s.writeSuccessResponse(w, map[string]string{"run_id": runID})
}

// handleListRuns handles GET /api/v1/runs.
// Returns a tenant-scoped, paginated list of runs. TenantID is always sourced
// from the authenticated principal's context — any tenant_id query param supplied
// by the caller is silently discarded. Global-scope (admin mTLS) principals
// receive runs across all tenants.
func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	if s.runManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Run service not available", "SERVICE_UNAVAILABLE")
		return
	}

	_, tenantID, ok := s.authRunAccess(w, r)
	if !ok {
		return
	}

	limit := 50
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil {
			if l < 1 {
				l = 1
			}
			if l > 500 {
				l = 500
			}
			limit = l
		}
	}

	offset := 0
	if offsetStr := r.URL.Query().Get("offset"); offsetStr != "" {
		if o, err := strconv.Atoi(offsetStr); err == nil && o >= 0 {
			offset = o
		}
	}

	readScope := s.tenantReadScope(r, "GET /api/v1/runs")
	var runs []*controllerrun.RunRecord
	var err error
	if readScope.boundarySubject() {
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

	if runs == nil {
		runs = []*controllerrun.RunRecord{}
	}
	s.writeSuccessResponse(w, runs)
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

	s.writeSuccessResponse(w, run)
}

// runJobView is a job as GET /runs/{run_id}/jobs returns it: the stored record plus
// result_detail, the text for an outcome the controller itself assigned ("expired, not
// run" for an action that was never delivered, "rejected by steward: <reason>" for a
// script the steward refused, naming a code of the closed rejection set). The
// steward's own error text is never carried — a result is a code only.
type runJobView struct {
	*controllerrun.JobRecord
	ResultDetail string `json:"result_detail,omitempty"`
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
		views = append(views, runJobView{JobRecord: job, ResultDetail: controllerrun.JobResultDetail(job)})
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

// parseRunTarget converts an optional fleet selector string to a fleet.Filter.
// An empty target matches all stewards in the caller's tenant subtree: the caller's
// tenant and its descendant tenants (scopeRunTargetFilter scopes the search).
// The tenant path extracted by selector.Parse is discarded here. An explicit id: target
// outside the subtree is refused by enforceExecTenantScope; an unknown one passes that
// check, matches no steward and the run is refused with NO_TARGETS_MATCHED.
func parseRunTarget(target string) (fleet.Filter, error) {
	if target == "" || target == "all" {
		return fleet.Filter{}, nil
	}
	f, _, err := selector.Parse(target)
	return f, err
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

// enforceExecTenantScopeForCallerScope is the ctxkeys.TenantScope-based counterpart to
// enforceExecTenantScope (Issue #4335): root scope always allows; an unset scope (or a
// tenant scope with an empty path) always denies — fail closed, unlike a raw
// principalTenantID=="" comparison, which cannot distinguish a genuine root caller from
// a plumbing bug that lost the caller's tenant; a tenant scope defers to the same
// fleet-lookup/prefix logic as enforceExecTenantScope.
func (s *Server) enforceExecTenantScopeForCallerScope(ctx context.Context, deviceID string, scope ctxkeys.TenantScope) execTenantScopeDecision {
	switch {
	case scope.IsRoot(): //architecture:allow-root-scope -- root callers are decided by their caller, which applies resolveAuthorizedRunTargets
		return execScopeAllowed
	case scope.IsTenant() && scope.Path() != "":
		return s.enforceExecTenantScope(ctx, deviceID, scope.Path())
	default:
		return execScopeForbidden
	}
}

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

// emitOperatorPayloadDispatchAudit records an operator payload dispatch attempt —
// accepted or rejected, either credential path — via audit.NewEventBuilder, mirroring
// emitOsqueryAudit's field shape (handlers_osquery.go). It is a no-op when auditManager
// is nil.
//
// The payload is recorded as a SHA-256 digest and a byte length, never as literal
// text. Issue #3698 makes the blast-radius bound and this audit trail the compensating
// controls for the epic's accepted UI-trust residual risk (a compromised controller
// could show an operator one payload and sign another), and a digest discharges that:
// an investigator holding a candidate payload can prove or disprove that it is the one
// dispatched. Storing the text itself cannot be reconciled with the project rule against
// writing secrets to disk — an operator payload is arbitrary operator-authored script
// text and routinely carries credentials inline. Redaction was attempted and rejected:
// a filter over free-form script text in any shell leaks on the shapes it does not
// model, so the digest is the enforced form rather than a best-effort scrub.
//
// Every steward reference in targets is already a cfg-declared resource id (steward ID),
// never a live hostname. Target entries beyond the first 10 are counted but not
// individually recorded, to keep audit record size bounded — the same cap
// emitOsqueryAudit applies.
func (s *Server) emitOperatorPayloadDispatchAudit(ctx context.Context, tenantID, callerID, payloadText, credentialID string, targets []string, runID string, result business.AuditResult, rejectionReason string, extra ...auditDetail) {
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

	// The payload is identified by digest, never stored. hex.EncodeToString of a
	// sha256 sum is fixed-width and contains no operator-supplied bytes, so it needs
	// no sanitizing before it reaches the audit record.
	digest := sha256.Sum256([]byte(payloadText))
	payloadDigest := hex.EncodeToString(digest[:])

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
		Detail("payload_sha256", payloadDigest).
		Detail("payload_bytes", fmt.Sprintf("%d", len(payloadText))).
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
func (s *Server) auditDispatchCredentialFailure(ctx context.Context, acct *account, tenantID, callerID, payloadText string, credentialID []byte, targets []string, extra ...auditDetail) {
	result, _, software := s.softwareAuthenticatorFailedUse(ctx, acct, credentialID)
	if !software {
		return
	}
	reason := "operator proof not verified"
	if result == business.AuditResultDenied {
		reason = "software authenticator policy refused the credential"
	}
	s.emitOperatorPayloadDispatchAudit(ctx, tenantID, callerID, payloadText,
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
