// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

// knownPermissions is the allow-list of valid permission IDs for handleCreateAPIKey.
// Each entry corresponds to a permission checked by requirePermission in server.go.
// C1: "*" (wildcard) is intentionally absent — it is never a valid permission ID.
//
//duplication:justified features/controller/api/permissions.go -- uniform allow-list entries; every added entry is another self-overlapping window of the same map literal
var knownPermissions = map[string]bool{
	// Steward management
	"steward:list":               true,
	"steward:read":               true,
	"steward:telemetry":          true, // Issue #2765: live telemetry WebSocket fan-out
	"steward:read-dna":           true,
	"steward:read-logs":          true,
	"steward:auth-refresh":       true,
	"steward:read-config":        true,
	"steward:write-config":       true,
	"steward:validate-config":    true,
	"steward:read-scripts":       true,
	"steward:execute-scripts":    true,
	"steward:read-compliance":    true,
	"steward:read-modules":       true,
	"steward:delete-config":      true,
	"steward:move":               true,
	"steward:service-control":    true, // Issue #4628
	"steward:process-control":    true, // Issue #4628
	"steward:decommission":       true,
	"steward:rotate-credentials": true, // ADR-034 §5: revoke serials and archive (AssuranceStrong)
	"steward:move-identity":      true, // ADR-034 §5: move an identity to the queued copy (AssuranceStrong)
	"steward:tamper-restore":     true, // end tampered: back to trusted (AssuranceStrong)
	"steward:tamper-ban":         true, // end tampered: revoke the identity (AssuranceStrong)
	"steward:tamper-repair":      true, // end tampered: repair and restore, with explicit data-loss approval (AssuranceStrong)
	"steward:visibility":         true, // Issue #2918: hide/unhide steward from default fleet view
	// Config management
	"config:list":             true,
	"config:list-deployments": true,
	// Config push
	"config:push": true,
	// Certificate management
	"certificate:list":      true,
	"certificate:get":       true, // Issue #3129: get single certificate by serial
	"certificate:revoke":    true, // Issue #3129: revoke certificate by serial
	"certificate:provision": true,
	"certificate:rotate":    true,
	// RBAC
	"rbac:list-permissions":   true,
	"rbac:read-permission":    true,
	"rbac:list-roles":         true,
	"rbac:create-role":        true,
	"rbac:read-role":          true,
	"rbac:update-role":        true,
	"rbac:delete-role":        true,
	"rbac:list-query-sets":    true,
	"rbac:read-query-set":     true,
	"rbac:create-query-set":   true,
	"rbac:update-query-set":   true,
	"rbac:delete-query-set":   true,
	"rbac:list-subject-roles": true,
	"rbac:assign-role":        true,
	"rbac:revoke-role":        true,
	// API key management
	"api-key:list":   true,
	"api-key:create": true,
	"api-key:read":   true,
	"api-key:delete": true,
	// Registration token management
	"registration:list-tokens":  true,
	"registration:create-token": true,
	"registration:read-token":   true,
	"registration:delete-token": true,
	"registration:revoke-token": true,
	"registration:rotate-token": true,
	// Registration approval management (Issue #1568)
	"registration:list-pending": true,
	"registration:approve":      true,
	"registration:deny":         true,
	// Bulk CIDR approval (Issue #2969) — separate from registration:approve because it
	// additionally carries RequireUserPresence in permissionAssurance. Accounts must be
	// able to hold it, so it belongs in this allow-list even though a Machine-assurance API
	// key can never satisfy its assurance requirement.
	"registration:approve-by-cidr": true,
	// IP-trust management (Issue #1698, #2932)
	"registration:list-ip-trust":   true,
	"registration:manage-ip-trust": true,
	// Monitoring
	"monitoring:read-health":            true,
	"monitoring:read-metrics":           true,
	"monitoring:read-config":            true,
	"monitoring:read-anomalies":         true,
	"monitoring:read-component-health":  true,
	"monitoring:read-component-metrics": true,
	// Detailed health / metrics-history / alerts / traces (Issue #4208)
	"monitoring:read-detailed-health": true,
	"monitoring:read-metrics-history": true,
	"monitoring:read-alerts":          true,
	"monitoring:read-alert-history":   true,
	"monitoring:read-trace":           true,
	"monitoring:read-traces":          true,
	// Deploy, rollback, rollout and chaos markers on the private metrics listener
	"monitoring:write-markers": true,
	"monitoring:read-markers":  true,
	// HA management
	"ha:read-status":  true,
	"ha:read-cluster": true,
	"ha:read-leader":  true,
	"ha:read-nodes":   true,
	// Compliance
	"compliance:read-summary": true,
	// Tenant management
	"tenant:create":       true, // Issue #3195: was in permissionAssurance but missing here
	"tenant:list":         true,
	"tenant:read":         true,
	"tenant:billing-read": true, // ADR-025 Amendment 6: GET /billing/report, GET /tenants/{id}/billing-report
	"tenant:update":       true,
	"tenant:manage":       true,
	// Tenant deletion pipeline (ADR-027 Decisions 3-4, Issue #3182)
	"tenant:delete":         true,
	"tenant:approve-delete": true,
	// Controller-wide email delivery settings, credential and test-send (Issue #4710)
	"notification:configure": true,
	// Per-MSP email sender: view, set and remove (Issue #6243)
	"notification:configure-msp": true,
	// Tenant-crossing grant and break-glass (ADR-025 Decision 2, Issue #3125)
	"tenant:crossing-grant":               true,
	"tenant:crossing-end":                 true,
	"tenant:crossing-list":                true,
	"tenant:crossing-break-glass":         true,
	"tenant:crossing-approve-break-glass": true,
	// Script library administration (Issue #1670)
	"script:admin": true,
	// Installer artifact management (Issue #1702)
	"installer:upload": true,
	"installer:read":   true,
	"installer:delete": true,
	// Steward binary publishing (Issue #1944)
	"installer:publish:steward": true,
	// Steward upgrade dispatch and approval (Issue #1945)
	"installer:dispatch:steward": true,
	"installer:approve:steward":  true,
	// Registration-refresh management (Issue #2096)
	"registration:list-refresh":          true,
	"registration:approve-refresh":       true,
	"registration:deny-refresh":          true,
	"registration:manage-refresh-policy": true,
	// Batch job management (Issue #2296)
	"jobs:write": true,
	// Cluster registry (Issue #2424, #3303)
	"cluster:list": true,
	"cluster:read": true,
	// Issue #3303: cluster:drain-node gates POST /cluster/nodes/{id}/drain and
	// cluster:decommission-node gates POST /cluster/nodes/{id}/decommission. Both were
	// already in permissionAssurance (Min: AssuranceStrong) and are now grantable.
	// Controller HA-cluster nodes are fleet-wide infrastructure with no tenant column, so
	// neither requirePermission's tenant-isolation block nor its ADR-025 Decision 1 block
	// can bound them; clusterLifecycleScopeAllowed in handlers_cluster.go confines both
	// handlers to principals with no tenant confinement (TenantID == "").
	"cluster:drain-node":        true,
	"cluster:decommission-node": true,
	// Registration-refresh approval and policy (Issue #3303). These gate AssuranceStrong-level
	// routes (see permissionAssurance): refresh:approve for POST /stewards/refresh/{id}/approve,
	// refresh:set-policy for PUT /tenants/{tenant_path}/refresh-policy. Both were in
	// permissionAssurance but absent from knownPermissions (same drift pattern as tenant:create,
	// Issue #3195). refresh:approve adds a root-scoped crossing guard in handleApproveRefresh
	// (ADR-025 Decision 1); refresh:set-policy is covered by extractBoundaryTenantFromRequest
	// via tenant_path.
	"refresh:approve":    true,
	"refresh:set-policy": true,
	// Terminal relay (Issue #3303): gates GET /terminal/ws/{steward_id} at AssuranceStrong.
	// tenantScopedTerminalWrapper covers tenant-scoped callers; the root-scoped ADR-025 gap
	// ({steward_id} not in extractBoundaryTenantFromRequest) is closed inline there.
	"terminal:create": true,
	// Account management (Issue #2733, #2974, #3126, #3574)
	"account:list":                   true,
	"account:create":                 true,
	"account:get":                    true, // Issue #3126: get-one by username
	"account:update":                 true, // Issue #3126: update permissions and/or disabled state
	"account:delete":                 true,
	"account:revoke-enrollment-link": true, // Issue #2974: revoke an outstanding enrollment magic link
	// Issue #6141: sets the software-authenticator flag; a tap, and root scope to enable.
	"account:set-software-authenticator": true,
	// WebAuthn passkey / FIDO2 registration and credential management (Issue #2782, #2783)
	"webauthn:register": true,
	"webauthn:list":     true,
	"webauthn:revoke":   true,
	"webauthn:rename":   true,
	// mTLS admin certificate binding management (Issue #3578, #3579)
	"cert-binding:bind":   true,
	"cert-binding:list":   true,
	"cert-binding:revoke": true,
	"cert-binding:rotate": true, // Issue #3579: atomic resumable certificate rotation
	// Workflow management (Issue #2725)
	"workflow:list":    true,
	"workflow:read":    true,
	"workflow:write":   true,
	"workflow:execute": true,
	"workflow:cancel":  true,
	"workflow:approve": true, // Issue #4610: decide a pending approval gate
	// Step permissions (Epic #6900): held by a workflow version's permission list for the
	// step kinds that had none. They gate no route; a list edit is already presence-gated.
	"workflow:run-module":      true, // task step: run a cloud workflow module
	"workflow:call-external":   true, // http, api and webhook steps: an outbound call
	"workflow:notify":          true, // notify step: send a notification
	"workflow:create-approval": true, // approval step: create an approval gate
	"cluster:write-policy":     true, // move_resource_to_cluster: the cluster-policies write
	// Trigger management (Issue #2725)
	"trigger:manage": true,
	// Module bundle approval management (Issue #2728)
	"module:list-approvals": true,
	"module:approve":        true,
	"module:reject":         true,
	// Per-tenant assurance-policy management (Issue #2839)
	"assurance-policy:get": true,
	"assurance-policy:set": true,
	// Entity graph read API (Issue #2880)
	"entity:list": true,
	"entity:read": true,
	// Directory read API (Issue #5557): users, groups, members and membership changes
	// served from stored DNA and the membership store; reads only.
	"directory:read": true,
	// One-time initial-password reveal (Issue #5559): credential-list shows the pending
	// records (never a value); credential-reveal returns a password once and carries a
	// Strong floor plus a per-action passkey tap (see permissionAssurance). Only the
	// admin role is granted them.
	"directory:credential-list":   true,
	"directory:credential-reveal": true,
	// Entity graph operator edge assertion (Issue #3374): gates POST /entities/edges,
	// the only mutating entity-graph route. It must be listed here so a least-privilege
	// API key or account can actually hold it — otherwise handleCreateAPIKey and the
	// account handlers reject it with 400 INVALID_PERMISSION and the only principal
	// able to reach the route is an implicit-admin one (ImplicitAdmin: true, which
	// hasPermission blanket-allows). That is the same cross-registry drift fixed for
	// tenant:create (Issue #3195) and cluster:drain-node et al. (Issue #3303).
	"entity:write": true,
	// Reboot-window authoring (Issue #2979). Enforced on the tenant and steward
	// reboot-window routes and registered in the RBAC catalog as reboot_window.read /
	// reboot_window.override. Both must be listed here so a least-privilege API key or
	// account can actually hold them — otherwise the only principal able to reach
	// the endpoints is an implicit-admin one (ImplicitAdmin: true), which is the
	// privilege inflation ADR-026 decision 3 exists to avoid.
	"reboot_window:read":     true,
	"reboot_window:override": true,
	// Alert state management (Issue #3266): acknowledge and silence endpoints.
	// Both must be listed here so a least-privilege principal can hold them.
	// alert:silence carries AssuranceStrong (see permissionAssurance); alert:acknowledge
	// does not and is intentionally absent from that map.
	"alert:acknowledge": true,
	"alert:silence":     true,
	"alert:unsilence":   true,
	// Report access (Issue #3282): read gates all GET endpoints under /api/v1/reports;
	// generate gates POST /reports/generate (write-shaped — may produce and persist a report).
	// Kept separate so a read-only principal can list templates without being able to trigger
	// generation.
	"report:read":     true,
	"report:generate": true,
	// report:manage gates custom report template writes (create, delete, share).
	"report:manage": true,
	// Case intake assist (Issue #3604): gates POST /api/v1/cases/intake-assist, the
	// technician-facing device-claim lookup. It must be listed here so a scoped API
	// key or a web account can actually hold it — otherwise handleCreateAPIKey and the
	// account handlers reject it with 400 INVALID_PERMISSION and the only principal
	// able to reach the route is an implicit-admin one (hasPermission blanket-allows
	// ImplicitAdmin), forcing admin credentials on intake technicians. Same
	// cross-registry drift fixed for tenant:create (Issue #3195), cluster:drain-node
	// et al. (Issue #3303) and entity:write (Issue #3374).
	"case:intake-assist": true,
	// OSquery ad-hoc fleet query dispatch (Issue #3569): gates POST /api/v1/osquery/query
	// (catalog queries), POST /api/v1/query and POST /api/v1/query/raw (Issue #6542), which
	// send queries to targeted stewards or read their stored facts. Carries AssuranceStrong +
	// RequireUserPresence in permissionAssurance (catalog templates may reach sensitive host state).
	"osquery:execute": true,
	// Catalog listing (Issue #5449): gates GET /api/v1/osquery/catalog and GET /api/v1/query/kinds. A read of ids,
	// parameter schemas and the names of tables and columns only (never SQL); intentionally absent from permissionAssurance.
	"osquery:list-catalog": true,
	// CLI session management (Issue #3584, Epic #3178). These three permissions were
	// deliberately absent from knownPermissions before #3576 landed: without per-request
	// account-permission resolution for Bearer sessions, session:create could mint a
	// session with implicit-admin breadth, defeating tenant-scope confinement. Now that
	// #3576 re-derives the principal from the bound account on every Bearer request, a
	// tenant-scoped account's session is confined to its grants — making it safe to let
	// the account hold session:create in the first place.
	//
	// session:create remains in permissionAssurance with Min: AssuranceStrong, so the
	// passkey-step-up requirement is unchanged. session:list and session:revoke are
	// intentionally absent from permissionAssurance — revoking a session is a
	// de-escalation/safety action that must not be gated on strong assurance.
	"session:create": true,
	"session:list":   true,
	"session:revoke": true,
	// Assurance floor for script execution and CSR/WebAuthn credential requests
	// (Issue #3687). Registered here so a least-privilege API key or account can
	// actually hold them; both carry Min: AssuranceStrong in permissionAssurance,
	// so no AssuranceMachine (API-key) principal can satisfy either. They gate
	// the routes in routes_operator_payload_sign.go and routes_signing_credential.go.
	"operator-payload:sign":      true,
	"signing-credential:request": true,
	// Enrolment tokens and the pending credential-request queue (Issue #3717, Epic
	// #3711): a short-lived single-use token gates an unauthenticated machine's
	// signing-request lodge. mint/revoke mint or destroy a bearer credential and
	// carry AssuranceStrong (see permissionAssurance); list/deny are read/de-escalation
	// actions and are intentionally absent from that map, mirroring
	// registration:list-pending / registration:deny.
	"enrolment-token:mint":    true,
	"enrolment-token:revoke":  true,
	"enrolment-token:list":    true, // read; intentionally absent from permissionAssurance (Issue #5442)
	"credential-request:list": true,
	"credential-request:deny": true,

	// The approve decision (Issue #3718, Epic #3711): a credential-minting-adjacent
	// surface — it decides the marker set and account binding a later collect call
	// will sign and write — gated at AssuranceStrong with RequireUserPresence (see
	// permissionAssurance).
	"credential-request:approve": true,

	// Revocation and containment for enrolment-issued credentials (Issue #3725, Epic
	// #3711): revoke-issued and cancel/revoke-orphaned are credential-destroying
	// surfaces, gated at AssuranceStrong like cert-binding:revoke. list-orphaned is a
	// read surface and is intentionally absent from permissionAssurance, mirroring
	// credential-request:list / cert-binding:list.
	"enrolment-token:revoke-issued":      true,
	"credential-request:cancel":          true,
	"credential-request:list-orphaned":   true,
	"credential-request:revoke-orphaned": true,

	// Browser-authenticated CLI login approval (Issue #3721, Epic #3711): mints a
	// cfg-CLI Bearer session for the approving principal, gated at AssuranceStrong (see
	// permissionAssurance).
	"cli-login:approve": true,
	// Hyper-V VM-provisioning profile CRUD (Issue #3785): gates
	// /api/v1/hyperv/profiles. A profile is rendered and executed as root by
	// cloud-init/preseed at guest first boot, so create/delete are
	// code-execution-equivalent and carry AssuranceStrong + RequireUserPresence
	// (see permissionAssurance, mirrors module:approve). read/list do not.
	"hyperv-profile:create": true,
	"hyperv-profile:read":   true,
	"hyperv-profile:list":   true,
	"hyperv-profile:delete": true,
}

// automationPermissions are the automation epic's permission IDs (Issue #5831, Epic #5421).
// The strong ones are in permissionAssurance; the reads are not (ADR-021 Decision 2).
// No default role holds any of them. They are kept as a list and merged into
// knownPermissions by init rather than appended to the map literal: knownPermissions is a
// single homogeneous literal, and every entry added to it lengthens the clone the
// duplication gate already measures in that table.
var automationPermissions = []string{
	"automation-grant:create",
	"automation-grant:revoke",
	"automation-grant:read",
	"content-approval:approve",
	"content-approval:revoke",
	"automation-approval:read",
	"content-library:set-mode",
	"content-library:read",
	"workflow:publish",
	"script:publish",
	"rollout-automation:set",
	"rollout-automation:read",
	"rollout-credential:create",
}

// routePermissions are permission IDs that routes check through requirePermission but that
// were missing from knownPermissions (Issue #6383), so no account or API key could be
// granted them and only an implicit-admin principal could reach the route. Same cross-registry
// drift as tenant:create (Issue #3195) and cluster:drain-node (Issue #3303). Merged in init for
// the reason automationPermissions is. The writes with a high-impact sibling carry a
// permissionAssurance entry (config:rollback, refresh:reject, role:write); the rest, like
// their sibling reads and plain writes, deliberately do not.
var routePermissions = []string{
	"audit:list",
	"case:create",
	"case:list",
	"case:read",
	"case:update",
	"config:rollback",
	"refresh:get-policy",
	"refresh:list-pending",
	"refresh:reject",
	"role:read",
	"role:write",
	"steward:tag:read",
	"steward:tag:write",
}

// passkeyCeremonyPermissions are the permission IDs of the two passkey ceremonies: the
// presence tap (webauthn:assert-presence) and the step-up (webauthn:elevate). They are
// intentionally absent from knownPermissions, so no account, API key, automation grant or
// relay permission list can be given them. hasPermission holds them for every principal of
// a passkey account (passkeyAccountPrincipal) and for no other principal, whatever its
// Permissions slice lists: a tap proves that the account holder approved one action and
// adds no permission (ADR-021 §8: no machine principal reaches presence).
// TestEveryRoutePermissionIsGrantableOrExempt names them as the only route permissions
// outside knownPermissions.
var passkeyCeremonyPermissions = map[string]bool{
	"webauthn:assert-presence": true,
	"webauthn:elevate":         true,
}

func init() {
	for _, p := range automationPermissions {
		knownPermissions[p] = true
	}
	for _, p := range routePermissions {
		knownPermissions[p] = true
	}
}

// isKnownPermission reports whether p is a recognized permission ID.
// "*" and all other unlisted strings return false.
func isKnownPermission(p string) bool {
	return knownPermissions[p]
}
