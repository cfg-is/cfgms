// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

// Note: auth_tiers.go was replaced by this file (Issue #2780). The filename
// assurance.go was chosen for clarity; the PR description documents this choice.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/gorilla/mux"

	"github.com/cfgis/cfgms/pkg/session"
)

// Requirement declares the minimum assurance level a permission needs and
// whether a fresh user-presence proof is required for catastrophic operations.
// RequireUserPresence: true is ENFORCED as of Issue #2784: requirePermission
// validates the X-Presence-Token header and rejects requests without a valid,
// fresh, single-use token with 401 WWW-Authenticate: CFGMS-StepUp.
type Requirement struct {
	Min                 session.AssuranceLevel
	RequireUserPresence bool

	// PresenceExemptRoutes lists routes under this permission that skip the presence
	// check while still passing every other check. Each entry is
	// "<METHOD> <mux path template>", e.g. "DELETE /api/v1/runs/{run_id}". The
	// default is a tap: a route not listed is gated. validatePresenceExemptRoutes
	// fails construction when an entry matches no registered route.
	PresenceExemptRoutes []string

	// SignedRunRoutes lists routes under this permission ("<METHOD> <mux path
	// template>", with an {id} workflow name) whose handler requires a person's
	// signature over the exact run of a library script when {id} is a script-run
	// workflow (requireRunSignature, Epic #6900). For exactly those requests (a
	// person, personMustSignRun) the signature is the per-action proof and the
	// presence check does not apply; every other request on the route (another
	// workflow, a principal that is not a person) keeps it. An override that
	// requires presence withdraws it, as it withdraws PresenceExemptRoutes.
	// validateSignedRunRoutes fails startup when an entry matches no route.
	SignedRunRoutes []string

	// AllowMachine lets an AssuranceMachine (API-key) principal that holds the permission
	// skip both the Min check and the presence check, for automation that cannot tap a
	// passkey. Human principals keep the full floor. Set only in code: assurance-policy
	// overrides raise Min and presence but never read or write this field.
	AllowMachine bool
}

// permissionAssurance is the authoritative registry of permission IDs that require
// elevated assurance (ADR-021). Permissions absent from this map can be held by any
// credential type (AssuranceMachine included). Permissions with Min > AssuranceMachine
// cannot be satisfied by API-key principals; the startup scan enforces this at boot.
//
// Authoring rule: new permission IDs that require elevated assurance belong here, not
// in a separate Tier-3 list. The registry is the single source of truth consumed by
// both requirePermission (enforcement) and scanAPIKeysForPrivilegedAccess (startup check).
//
// tenant:billing-read (ADR-025 Amendment 6) is intentionally absent: it is a read, at the
// same tier as tenant:read.
var permissionAssurance = map[string]Requirement{
	// Former tier3Permissions set — 20 entries, all migrated to Min: AssuranceStrong.
	"certificate:provision":               {Min: session.AssuranceStrong},                            // POST /certificates/provision
	"certificate:rotate":                  {Min: session.AssuranceStrong},                            // POST /certificates/signing/rotate, /signing/revoke and /signing/elect
	"certificate:revoke":                  {Min: session.AssuranceStrong},                            // POST /certificates/{serial}/revoke (Issue #3129)
	"rbac:create-role":                    {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /rbac/roles
	"rbac:update-role":                    {Min: session.AssuranceStrong, RequireUserPresence: true}, // PUT  /rbac/roles/{id}, PUT /rbac/subjects/{id}/query-set
	"rbac:delete-role":                    {Min: session.AssuranceStrong},                            // DELETE /rbac/roles/{id}
	"rbac:list-query-sets":                {Min: session.AssuranceStrong},                            // GET /rbac/query-sets and /query-sets/kinds
	"rbac:read-query-set":                 {Min: session.AssuranceStrong},                            // GET /rbac/query-sets/{id}
	"rbac:create-query-set":               {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /rbac/query-sets
	"rbac:update-query-set":               {Min: session.AssuranceStrong, RequireUserPresence: true}, // PUT  /rbac/query-sets/{id}
	"rbac:delete-query-set":               {Min: session.AssuranceStrong, RequireUserPresence: true}, // DELETE /rbac/query-sets/{id}
	"rbac:open-risky-table":               {Min: session.AssuranceStrong},                            // POST /rbac/query-sets/{id}/tables/{table}/open/begin|finish; no presence token, the ceremony assertion is the tap (as workflow:publish)
	"rbac:assign-role":                    {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /rbac/subjects/{id}/roles
	"rbac:revoke-role":                    {Min: session.AssuranceStrong},                            // DELETE /rbac/subjects/{id}/roles/{role_id}
	"api-key:create":                      {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /api-keys
	"api-key:delete":                      {Min: session.AssuranceStrong},                            // DELETE /api-keys/{id}
	"registration:create-token":           {Min: session.AssuranceStrong},                            // POST /registration/tokens
	"registration:delete-token":           {Min: session.AssuranceStrong},                            // DELETE /registration/tokens/{token}
	"registration:revoke-token":           {Min: session.AssuranceStrong},                            // POST /registration/tokens/{token}/revoke
	"registration:rotate-token":           {Min: session.AssuranceStrong},                            // POST /registration/tokens/{tenant_id}/rotate
	"registration:approve":                {Min: session.AssuranceStrong},                            // POST /registration/{id}/approve + approve-all
	"registration:manage-ip-trust":        {Min: session.AssuranceStrong},                            // POST + DELETE /registration/ip-trust
	"tenant:create":                       {Min: session.AssuranceStrong},                            // POST /tenants
	"tenant:delete":                       {Min: session.AssuranceStrong},                            // POST /tenants/{id}/delete, DELETE /tenants/{id}/delete (Issue #3182)
	"tenant:approve-delete":               {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /tenants/{id}/delete/approve (Issue #3182)
	"notification:configure":              {Min: session.AssuranceStrong},                            // GET/PUT/POST /notifications/email... (Issue #4710)
	"notification:configure-msp":          {Min: session.AssuranceStrong},                            // GET/PUT/DELETE /tenants/{id}/email-sender (Issue #6243)
	"report:manage":                       {Min: session.AssuranceStrong},                            // POST/DELETE /reports/custom-templates, POST /reports/custom-templates/{id}/share
	"tenant:manage":                       {Min: session.AssuranceStrong},                            // POST /tenants/{id}/suspend, POST /tenants/{id}/config-source/test
	"tenant:crossing-grant":               {Min: session.AssuranceStrong},                            // POST /tenants/{id}/access-grants
	"tenant:crossing-end":                 {Min: session.AssuranceStrong},                            // DELETE /tenants/{id}/access-grants/{crossing_id}
	"tenant:crossing-break-glass":         {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /tenants/{id}/break-glass
	"tenant:crossing-approve-break-glass": {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /tenants/{id}/break-glass/{crossing_id}/approve
	"refresh:approve":                     {Min: session.AssuranceStrong},                            // POST /stewards/refresh/{pending_id}/approve
	"refresh:reject":                      {Min: session.AssuranceStrong},                            // POST /stewards/refresh/{pending_id}/reject (Issue #6383, mirrors refresh:approve)
	// role:write (Issue #6383, mirrors the rbac:*-role writes; presence per ADR-021 Amendment 13):
	// POST/PUT /roles... are gated. DELETE /roles/{name} removes permissions, so it stays tap-free.
	"role:write": {
		Min:                  session.AssuranceStrong,
		RequireUserPresence:  true,
		PresenceExemptRoutes: []string{"DELETE /api/v1/roles/{name}"},
	},
	"refresh:set-policy":             {Min: session.AssuranceStrong, RequireUserPresence: true}, // PUT /tenants/{tenant_path}/refresh-policy
	"steward:move":                   {Min: session.AssuranceStrong},                            // POST /stewards/{id}/move
	"steward:decommission":           {Min: session.AssuranceStrong},                            // DELETE /stewards/{id}
	"steward:rotate-credentials":     {Min: session.AssuranceStrong},                            // POST /stewards/{id}/credentials/rotate (ADR-034 §5)
	"steward:move-identity":          {Min: session.AssuranceStrong},                            // POST /stewards/{id}/identity/move (ADR-034 §5)
	"steward:tamper-restore":         {Min: session.AssuranceStrong},                            // POST /stewards/{id}/tamper/restore
	"steward:tamper-ban":             {Min: session.AssuranceStrong},                            // POST /stewards/{id}/tamper/ban
	"steward:tamper-repair":          {Min: session.AssuranceStrong},                            // POST, GET /stewards/{id}/tamper/repair
	"account:create":                 {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /accounts (Issue #3574)
	"account:update":                 {Min: session.AssuranceStrong, RequireUserPresence: true}, // PUT  /accounts/{username} (Issue #3126: can reset password or disable; Issue #3574)
	"account:delete":                 {Min: session.AssuranceStrong},                            // DELETE /accounts/{username} (Issue #3574)
	"account:revoke-enrollment-link": {Min: session.AssuranceStrong},                            // POST /accounts/{username}/enrollment-link/revoke, enrollment-key/revoke (Issue #3574)

	// Cluster node lifecycle permissions — new in Issue #2780.
	"cluster:drain-node":        {Min: session.AssuranceStrong}, // POST /cluster/nodes/{id}/drain
	"cluster:decommission-node": {Min: session.AssuranceStrong}, // POST /cluster/nodes/{id}/decommission

	// Workflow approval decision (Issue #4610): approving or rejecting a gate releases or
	// fails a suspended run, so it needs a phishing-resistant factor.
	"workflow:approve": {Min: session.AssuranceStrong}, // POST /workflows/approvals/{approval_id}/decision

	// Session credential-minting — new in Issue #2780.
	// session:list and session:revoke are intentionally absent: revoking a session
	// is a de-escalation/safety action that must not be gated on AssuranceStrong
	// (a lost/stolen device needs revocation to succeed, not fail for assurance).
	"session:create": {Min: session.AssuranceStrong}, // POST /sessions — mints long-lived Bearer token

	// WebAuthn passkey / FIDO2 registration and revocation (Issue #2782, #2783).
	// Credential-minting and credential-removal surfaces — both gated at AssuranceStrong,
	// consistent with session:create and account:create. List (webauthn:list) is read-only
	// and is intentionally absent from this map (reads are outside the elevated surface).
	"webauthn:register": {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /accounts/{username}/webauthn/register/begin|finish (Issue #3574)
	"webauthn:revoke":   {Min: session.AssuranceStrong},                            // POST /accounts/{username}/webauthn/revoke/{credential_id} (Issue #3574)
	"webauthn:rename":   {Min: session.AssuranceStrong},                            // PATCH /accounts/{username}/webauthn/credentials/{credential_id} (Issue #4626)

	// mTLS admin certificate binding management (Issue #3578, #3579).
	// bind and revoke are credential-mutation surfaces gated at AssuranceStrong, mirroring
	// webauthn:register and webauthn:revoke. list is read-only and is intentionally absent
	// from this map (reads are outside the elevated surface, matching webauthn:list).
	// rotate composes bind + revoke atomically and is gated at AssuranceStrong.
	"cert-binding:bind":   {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /accounts/{username}/certs/bind
	"cert-binding:revoke": {Min: session.AssuranceStrong},                            // POST /accounts/{username}/certs/revoke/{serial}
	"cert-binding:rotate": {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /accounts/{username}/certs/rotate/{old_serial} (Issue #3579)

	// WebAuthn presence-assertion endpoint (Issue #2784).
	// Mints a short-lived, single-use presence token consumed by RequireUserPresence-gated
	// routes. AssuranceStrong is required: the principal must already hold strong assurance
	// before they can perform a fresh presence ceremony.
	"webauthn:assert-presence": {Min: session.AssuranceStrong}, // POST /webauthn/presence/begin|finish

	// Steward visibility toggle (Issue #2918): AssuranceBasic (not Machine) so bare/compromised
	// API keys cannot hide an active steward. Reachable from web-session cookies and cfg Bearer
	// sessions. scanAPIKeysForPrivilegedAccess warns at boot on any key granted this permission.
	"steward:visibility": {Min: session.AssuranceBasic}, // PATCH /stewards/{id}/visibility

	// WebAuthn step-up elevation endpoint (ADR-021 Amendment 2, Issue #2965).
	// Callable at AssuranceBasic: this IS the step-up path (the caller cannot already be
	// at AssuranceStrong via a different path to reach here). AssuranceMachine principals
	// (API keys) cannot call this endpoint — they hold no web session to elevate.
	"webauthn:elevate": {Min: session.AssuranceBasic}, // POST /webauthn/elevate/begin|finish

	// Terminal relay (Issue #2761). Browser WebSocket clients must hold a WebAuthn-strength
	// session (AssuranceStrong) before an interactive terminal to a steward is opened.
	// The steward leg authenticates via mTLS independently of this check.
	"terminal:create": {Min: session.AssuranceStrong}, // GET /terminal/ws/{steward_id}

	// Steward service and process actions (Issue #4628): start, stop, restart a service or
	// end, suspend, resume a process on one steward. Each request is also operator-signed.
	"steward:service-control": {Min: session.AssuranceStrong}, // POST /stewards/{id}/services/{name}/actions
	"steward:process-control": {Min: session.AssuranceStrong}, // POST /stewards/{id}/processes/{pid}/actions

	// Catastrophic permissions: module bundle approval and publisher trust.
	// RequireUserPresence: true is ENFORCED as of Issue #2784: requirePermission now validates
	// the X-Presence-Token header (minted by POST /api/v1/webauthn/presence/finish) and rejects
	// requests without a valid, fresh, single-use token with:
	//   401 WWW-Authenticate: CFGMS-StepUp realm="cfgms", required="strong", presence="required"
	// The presence mechanism: POST /webauthn/presence/begin → finish → attach X-Presence-Token.

	// Module bundle approval (Issue #2728/#2732) — code that runs on every managed endpoint.
	"module:approve":      {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /modules/approvals/{address}/approve
	"module:reject":       {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /modules/approvals/{address}/reject
	"publisher-trust:add": {Min: session.AssuranceStrong, RequireUserPresence: true}, // no registered REST route

	// Per-tenant assurance-policy admin (Issue #2839).
	// Requires AssuranceStrong so only a strongly-authenticated admin can raise a tenant's
	// own assurance posture — consistent with refresh:set-policy's existing bar.
	// assurance-policy:get is intentionally absent (reads stay unrestricted at the assurance
	// layer, matching refresh:get-policy's absence from this map).
	"assurance-policy:set": {Min: session.AssuranceStrong}, // PUT /tenants/{tenant_path}/assurance-policy

	// Bulk CIDR registration approval (Issue #2969): RFC1918 ranges collide across tenants,
	// making this a trust-boundary decision that must not be a convenience gate.
	// Approve-by-CIDR requires AssuranceStrong + a fresh user-presence proof.
	// (Single-entry approve and approve-all use registration:approve — AssuranceStrong only.)
	"registration:approve-by-cidr": {Min: session.AssuranceStrong, RequireUserPresence: true},

	// Alert silence (Issue #3266): silencing hides a real alert until it expires —
	// treat it like other consequential write actions already in this map.
	// alert:acknowledge is intentionally absent: low-risk read-adjacent action.
	"alert:silence":   {Min: session.AssuranceStrong},
	"alert:unsilence": {Min: session.AssuranceStrong},

	// A change of the administrator contacts, who receive the security notices of the
	// tenant, takes a presence tap: PUT /tenants/{id}/admin-contacts (ADR-021 Decision 4).
	// The tenant update itself, PUT /tenants/{id}, takes none.
	"tenant:update": {Min: session.AssuranceStrong, RequireUserPresence: true, PresenceExemptRoutes: []string{"PUT /api/v1/tenants/{id}"}},

	// Fleet queries (Issue #3569, #6542): gates POST /api/v1/query and
	// POST /api/v1/query/raw.
	// Strong sign-in with no presence tap: a question only reads, within the query sets and
	// the query limit of the caller's roles, and is audited before anything is asked.
	"osquery:execute": {Min: session.AssuranceStrong},

	// Strong-credential floor for script execution and CSR/WebAuthn permission
	// registry (Issue #3687, Epic #3665). Before this entry, resolveAssuranceRequirement
	// returned found=false for steward:execute-scripts and script:admin, so any
	// AssuranceMachine (API-key) principal holding either permission could reach code
	// execution or script-library administration. Issue #5416 adds a per-action
	// presence tap to every route under both, except the listed exemptions.
	//
	// steward:execute-scripts (POST /runs/command; DELETE /runs/{run_id}): a library
	// script is started only by a workflow run (Epic #6900), under the workflow routes.
	//   - DELETE /runs/{run_id} cancels a run: it stops work rather than starting it.
	//   - POST /runs/command already carries a per-action X.509 operator signature
	//     over the command envelope, so a passkey tap would be a second proof.
	"steward:execute-scripts": {
		Min:                  session.AssuranceStrong,
		RequireUserPresence:  true,
		PresenceExemptRoutes: []string{"DELETE /api/v1/runs/{run_id}", "POST /api/v1/runs/command"},
	},
	// script:admin: PUT /scripts/{id}/privilege and PUT
	// /scripts/{id}/versions/{version}/permissions are gated; the three reads are
	// exempt because they change nothing. GET /scripts and GET /scripts/{id} also admit
	// workflow:execute (the run-pick view), exempt under it for the same reason.
	"script:admin": {
		Min:                 session.AssuranceStrong,
		RequireUserPresence: true,
		PresenceExemptRoutes: []string{"GET /api/v1/scripts", "GET /api/v1/scripts/{id}",
			"GET /api/v1/scripts/{id}/versions/{version}/permissions"},
	},
	// script:publish: POST /scripts and POST /scripts/{id}/versions add a version to
	// the caller's tenant library. Every route under it takes a tap, none is exempt.
	"script:publish": {Min: session.AssuranceStrong, RequireUserPresence: true},

	// Steward config push (Issue #3792): PUT /stewards/{id}/config applies the
	// submitted resources as declared state on the target host — root-equivalent,
	// same blast radius as steward:execute-scripts. Before this entry an
	// AssuranceMachine (API-key) principal could push config cross-tenant with no
	// assurance floor at all. Gated at AssuranceStrong only, no RequireUserPresence:
	// config push is a routine, often-automated operation (CI/CD, scheduled
	// deploys), unlike the one-off admin actions that carry RequireUserPresence
	// (module:approve, module:reject) — mirrors steward:move rather than those.
	"steward:write-config": {Min: session.AssuranceStrong}, // PUT /stewards/{id}/config

	// Operator payload signing and signing-credential issuance (Issue #3687).
	// signing-credential:request carries RequireUserPresence: true, mirroring
	// module:approve, because the operation mints a CSR-signing
	// credential.
	"operator-payload:sign":      {Min: session.AssuranceStrong},                            // POST /operator-payload/sign/begin|finish
	"signing-credential:request": {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /signing-credential/request

	// Enrolment tokens (Issue #3717, Epic #3711): mint and revoke are credential-minting
	// and credential-destroying surfaces, gated at AssuranceStrong like
	// registration:create-token / registration:revoke-token. credential-request:list
	// (read) and credential-request:deny (de-escalation — denying can never grant
	// trust) are intentionally absent, mirroring registration:list-pending and
	// registration:deny.
	"enrolment-token:mint":   {Min: session.AssuranceStrong},
	"enrolment-token:revoke": {Min: session.AssuranceStrong},

	// Approve decision for a pending credential request (Issue #3718, Epic #3711).
	// RequireUserPresence: true is load-bearing, not merely consistent with the other
	// credential-minting entries above: ImplicitAdmin satisfies every permission-string
	// check by construction, so the presence requirement is what actually confines the
	// retained bootstrap admin credential here (ADR-021 Amendment 5) — it resolves to
	// no bound account, so no presence token can ever be minted for it.
	"credential-request:approve": {Min: session.AssuranceStrong, RequireUserPresence: true},

	// Revocation and containment for enrolment-issued credentials (Issue #3725, Epic
	// #3711): revoke-issued-credentials, cancel and revoke-orphaned are credential-
	// destroying surfaces, gated at AssuranceStrong like cert-binding:revoke — no
	// RequireUserPresence, mirroring that entry rather than credential-request:approve
	// (containment is a destructive admin action, not a new-credential-minting one).
	// credential-request:list-orphaned (read) is intentionally absent, mirroring
	// credential-request:list / cert-binding:list.
	"enrolment-token:revoke-issued":      {Min: session.AssuranceStrong},
	"credential-request:cancel":          {Min: session.AssuranceStrong},
	"credential-request:revoke-orphaned": {Min: session.AssuranceStrong},

	// Browser-authenticated CLI login approval (Issue #3721, Epic #3711): mints a
	// cfg-CLI Bearer session for the approving principal through the same branch
	// session:create uses. AssuranceStrong, no RequireUserPresence — mirrors
	// session:create's own bar exactly, since approval performs exactly that mint.
	"cli-login:approve": {Min: session.AssuranceStrong},

	// Hyper-V VM-provisioning profile write path (Issue #3785). A stored profile
	// is rendered and executed as root by cloud-init/preseed at guest first boot,
	// so create/delete are code-execution-equivalent on every future VM that
	// references it — gated identically to module:approve. read/list are
	// intentionally absent (no elevated assurance floor for reads).
	"hyperv-profile:create": {Min: session.AssuranceStrong, RequireUserPresence: true},
	"hyperv-profile:delete": {Min: session.AssuranceStrong, RequireUserPresence: true},

	// One-time initial-password reveal (Issue #5559). The reveal returns a credential and
	// destroys it, so it needs Strong and a fresh passkey tap, and no API key may use it
	// (AllowMachine false, stated for the reader). directory:credential-list shows only
	// record metadata and is intentionally absent: no elevated floor.
	"directory:credential-reveal": {Min: session.AssuranceStrong, RequireUserPresence: true, AllowMachine: false},

	// Installer and upgrade actions (Issue #5298): a human session needs a per-action passkey
	// tap; scoped API keys keep working for automation (AllowMachine).
	// config:push (Issue #5419) gates POST /api/v1/config/push and GET /api/v1/config/push/{id};
	// both routes share the permission, so a human session needs Strong on both. Scoped API
	// keys keep working for automation (AllowMachine), with no presence tap.
	"config:push": {Min: session.AssuranceStrong, AllowMachine: true},
	// config:rollback (Issue #6383) gates the config rollback route, a push of a prior
	// version; it mirrors config:push, including the machine allowance for automation.
	"config:rollback": {Min: session.AssuranceStrong, AllowMachine: true},

	// monitoring:write-markers gates POST /api/v1/monitoring/markers on the private metrics
	// listener. The deploy agent holds an API key and cannot tap a passkey, so the
	// requirement is Strong with AllowMachine and no presence tap. monitoring:read-markers is
	// a read and intentionally absent (ADR-021 Decision 2).
	"monitoring:write-markers": {Min: session.AssuranceStrong, AllowMachine: true},

	// workflow:write (Issue #5498) gates POST /api/v1/workflows, PUT /api/v1/workflows/{id}
	// and DELETE /api/v1/workflows/{id}; workflow:execute gates POST /api/v1/workflows/{id}/execute.
	// Workflows can run steps that change managed systems, so a human session needs Strong.
	// A human takes a passkey tap to save a workflow and a tap to start one (Issue #5899): a
	// workflow is one approved composition, so its steps take no per-action approval while it
	// runs. Scoped API keys and triggers keep working with no tap (AllowMachine; machine
	// principals are never asked for presence, as with installer:upload). A script step runs
	// outside an automation grant only from a version a human published (workflow:publish).
	// workflow:read is unchanged.
	"workflow:write": {Min: session.AssuranceStrong, RequireUserPresence: true, AllowMachine: true},
	// DELETE /runs/{run_id} cancels the run a workflow execution started (Epic #6900):
	// it stops work rather than starting it, as under steward:execute-scripts. The
	// library reads that let a person pick a script and see whether a version runs now
	// (GET /scripts, GET /scripts/{id}, GET .../run-workflow) change nothing. A
	// person's run now of a library script (POST /workflows/script-run-<id>/execute)
	// carries the person's signature over that exact run, which the handler requires:
	// the signature is the one tap, as the operator signature is on POST
	// /runs/command. Every other workflow's execute keeps the tap.
	"workflow:execute": {Min: session.AssuranceStrong, RequireUserPresence: true, AllowMachine: true,
		PresenceExemptRoutes: []string{"DELETE /api/v1/runs/{run_id}",
			"GET /api/v1/scripts", "GET /api/v1/scripts/{id}",
			"GET /api/v1/scripts/{id}/versions/{version}/run-workflow"},
		SignedRunRoutes: []string{workflowExecuteRoute}},

	// A trigger is a persistent way to run a workflow later without the person present, so
	// creating, re-targeting, re-scheduling, enabling or manually running one takes the same
	// tap as running the workflow (Issue #6488). Creating and updating a trigger have their own
	// permissions, trigger:create and trigger:update, registered in trigger_permissions.go with
	// a tap and no machine allowance (ADR-036 Amendment 3). Classification is per permission ID,
	// so the eight other routes under /api/v1/triggers share this entry: delete, disable and the
	// reads are the only routes exempt from the tap (stopping or removing automation is a de-escalation, and
	// reads change nothing) but still need a Strong session. Machine principals are treated as
	// for workflow:execute. The routes are registered by SetWorkflowHandler after New() has
	// validated the exemptions, so this permission is validated there
	// (latePresenceExemptPermissions). The workflow:execute check for create, update and
	// manual execute lives in WorkflowHandler.triggerWorkflowExecuteMiddleware.
	"trigger:manage": {
		Min:                 session.AssuranceStrong,
		RequireUserPresence: true,
		AllowMachine:        true,
		PresenceExemptRoutes: []string{
			"GET /api/v1/triggers/health",
			"GET /api/v1/triggers",
			"GET /api/v1/triggers/{id}",
			"DELETE /api/v1/triggers/{id}",
			"POST /api/v1/triggers/{id}/disable",
			"GET /api/v1/triggers/{id}/executions",
			// The lists of what an account and a deleted account set up (the routes
			// also need account:get): reads, so they take a Strong session and no tap
			// (Epic #6490).
			"GET /api/v1/accounts/{username}/set-up",
			"GET /api/v1/deleted-accounts/{id}/set-up",
		},
	},

	"installer:upload":          {Min: session.AssuranceStrong, RequireUserPresence: true, AllowMachine: true}, // PUT /installer/artifacts/{platform}/{arch}
	"installer:delete":          {Min: session.AssuranceStrong, RequireUserPresence: true, AllowMachine: true}, // DELETE /installer/artifacts/{platform}/{arch}
	"installer:publish:steward": {Min: session.AssuranceStrong, RequireUserPresence: true, AllowMachine: true}, // steward binary publish (routes_steward_binaries.go)
	// installer:approve:steward gates the steward binary approve route (Issue #6053). The
	// approval is what lets a binary reach stewards, so it is a human decision: a tap, and
	// no machine principal (AllowMachine is not set).
	"installer:approve:steward": {Min: session.AssuranceStrong, RequireUserPresence: true},
	// installer:dispatch:steward gates POST /rollout (start), POST /rollout/{rollout_id}/halt,
	// POST /stewards/upgrade (dispatch), POST /stewards/upgrade/{upgrade_id}/rollback and
	// the launcher rollout writes: POST /launcher-rollout (start), POST
	// /launcher-rollout/halt and POST /launcher-rollout/rollback. Halt and rollback are
	// stop actions used during an incident and stay fast: no tap.
	"installer:dispatch:steward": {
		Min:                 session.AssuranceStrong,
		RequireUserPresence: true,
		AllowMachine:        true,
		PresenceExemptRoutes: []string{
			"POST /api/v1/rollout/{rollout_id}/halt",
			"POST /api/v1/stewards/upgrade/{upgrade_id}/rollback",
			"POST /api/v1/launcher-rollout/halt",
			"POST /api/v1/launcher-rollout/rollback",
		},
	},

	// Automation epic (Issue #5831, Epic #5421). None sets AllowMachine: no API key may
	// use any of them. The reads (automation-grant:read, automation-approval:read,
	// content-library:read) are intentionally absent (ADR-021 Decision 2).
	// content-approval:revoke has no presence tap: revoking approval is a de-escalation
	// that must stay fast. content-approval:approve and :revoke each gate the script and
	// the workflow approval routes.
	"automation-grant:create":  {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /automation/grants
	"automation-grant:revoke":  {Min: session.AssuranceStrong},                            // DELETE /automation/grants/{id}
	"content-approval:approve": {Min: session.AssuranceStrong, RequireUserPresence: true}, // POST /automation/approvals/scripts|workflows
	"content-library:set-mode": {Min: session.AssuranceStrong, RequireUserPresence: true}, // PUT /automation/libraries/{kind}/mode
	"workflow:publish":         {Min: session.AssuranceStrong},                            // POST /workflows/{id}/versions/{version}/publish/begin|finish
	"content-approval:revoke":  {Min: session.AssuranceStrong},                            // DELETE /automation/approvals/scripts|workflows/{id}/{version}/{approval_hash}

	// rollout-automation:set gates PUT /rollout-settings/unattended (Issue #6065): turning
	// machine-initiated rollouts on is a tap-gated human decision, so no API key may use it.
	// rollout-automation:read is intentionally absent (a read).
	"rollout-automation:set": {Min: session.AssuranceStrong, RequireUserPresence: true},

	// account:set-software-authenticator gates PUT /accounts/{username}/software-authenticator
	// (Issue #6141): allowing an account to enrol a CFGMS software authenticator is a
	// tap-gated human decision, so no API key may use it. The handler additionally needs
	// a root-scope caller to enable; clearing is open to a caller who may manage the
	// account's tenant.
	"account:set-software-authenticator": {Min: session.AssuranceStrong, RequireUserPresence: true},

	// rollout-credential:create gates POST /rollout-credentials (Issue #6066): minting the
	// scoped rollout credential is a tap-gated human act, so no API key may mint one.
	"rollout-credential:create": {Min: session.AssuranceStrong, RequireUserPresence: true},
}

// legacyPermissionIDs maps a current permission ID to the historical IDs that named the
// same operation before Issue #3574 renamed the web-account surface to account:*.
//
// Why this exists: per-tenant assurance-policy overrides are persisted keyed by the literal
// permission ID an admin wrote at the time (AssurancePolicyOverrideDTO.PermissionID) and are
// matched by string compare during resolution. Renaming the permission ID would therefore
// drop every stored override an admin had deliberately set on the old ID — a tenant that
// required a fresh WebAuthn presence assertion for web-account:delete would silently resolve
// to the global floor for account:delete, with no error, no log and no 4xx. That is the
// fail-OPEN direction relative to admin intent.
//
// Overrides can only raise Min (max) and can only set RequireUserPresence (OR), never clear
// either, so honouring a pre-rename override can never lower the effective bar.
//
// This mapping is read-side only and deliberately does not apply to grants: knownPermissions /
// isKnownPermission still reject the old IDs outright, which is the fail-CLOSED direction and
// is the hard-break behaviour Issue #3574 intends. scanAccountsForStalePermissions makes
// those dead grants observable at startup.
var legacyPermissionIDs = map[string][]string{
	"account:list":                   {"web-account:list"},
	"account:create":                 {"web-account:create"},
	"account:get":                    {"web-account:get"},
	"account:update":                 {"web-account:update"},
	"account:delete":                 {"web-account:delete"},
	"account:revoke-enrollment-link": {"web-account:revoke-enrollment-link"},
}

// overrideAppliesTo reports whether a stored assurance-policy override keyed by storedID
// governs permissionID: either an exact match, or a pre-rename ID for the same operation
// (see legacyPermissionIDs).
func overrideAppliesTo(storedID, permissionID string) bool {
	if storedID == permissionID {
		return true
	}
	for _, legacy := range legacyPermissionIDs[permissionID] {
		if storedID == legacy {
			return true
		}
	}
	return false
}

// latePresenceExemptPermissions lists the permissions whose routes are registered
// after New() has run validatePresenceExemptRoutes, by SetWorkflowHandler. Their
// exemptions are validated by validateLatePresenceExemptRoutes once those routes
// exist, so server construction does not fail on routes that are not registered
// yet and a stale exemption is still caught.
var latePresenceExemptPermissions = map[string]bool{
	"trigger:manage": true, // routes registered by SetWorkflowHandler (Issue #6488)
	"workflow:share": true, // routes registered by SetWorkflowHandler (Epic #6490)
}

// validatePresenceExemptRoutes walks the router and returns an error naming every
// PresenceExemptRoutes entry that matches no registered route, so a renamed route
// cannot leave a stale exemption behind. Permissions in
// latePresenceExemptPermissions are skipped: their routes are validated by
// validateLatePresenceExemptRoutes after they are registered.
func (s *Server) validatePresenceExemptRoutes() error {
	return s.validatePresenceExemptRoutesFor(func(perm string) bool { return !latePresenceExemptPermissions[perm] })
}

// validateLatePresenceExemptRoutes validates the exemptions of every permission in
// latePresenceExemptPermissions. SetWorkflowHandler validates the subset whose routes it
// registered (the workflow share routes always, the trigger routes only with a trigger
// manager) through validatePresenceExemptRoutesFor.
func (s *Server) validateLatePresenceExemptRoutes() error {
	return s.validatePresenceExemptRoutesFor(func(perm string) bool { return latePresenceExemptPermissions[perm] })
}

func (s *Server) validatePresenceExemptRoutesFor(include func(perm string) bool) error {
	registered := s.registeredRoutes()
	var missing []string
	for perm, req := range permissionAssurance {
		if !include(perm) {
			continue
		}
		for _, e := range req.PresenceExemptRoutes {
			if !registered[e] {
				missing = append(missing, fmt.Sprintf("%s: %q", perm, e))
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("presence-exempt routes match no registered route: %s", strings.Join(missing, "; "))
	}
	return nil
}

// validateSignedRunRoutes returns an error naming every SignedRunRoutes entry that
// matches no registered route. The workflow routes are registered by
// SetWorkflowHandler, which calls it once they are.
func (s *Server) validateSignedRunRoutes() error {
	registered := s.registeredRoutes()
	var missing []string
	for perm, req := range permissionAssurance {
		for _, e := range req.SignedRunRoutes {
			if !registered[e] {
				missing = append(missing, fmt.Sprintf("%s: %q", perm, e))
			}
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("signed-run routes match no registered route: %s", strings.Join(missing, "; "))
	}
	return nil
}

// registeredRoutes is the set of "<METHOD> <path template>" of every route on the
// router.
func (s *Server) registeredRoutes() map[string]bool {
	registered := map[string]bool{}
	if s.router != nil {
		_ = s.router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
			tmpl, err := route.GetPathTemplate()
			if err != nil {
				return nil
			}
			methods, err := route.GetMethods()
			if err != nil {
				return nil
			}
			for _, m := range methods {
				registered[m+" "+tmpl] = true
			}
			return nil
		})
	}
	return registered
}
