# Product Security Architecture

Review the trust and authorization boundaries of current CFGMS paths. Accepted
ADRs own decisions; the linked runtime/route contracts own implementation details.
An accepted requirement or component helper does not by itself prove all callers
are wired or a release has passed security validation.

## Communication and execution boundaries

- Stewards initiate gRPC-over-QUIC connections to controllers, using mTLS and
  the installed/compiled trust anchor. HTTPS serves external APIs and installer
  distribution. [Certificate purposes](certificate-architecture.md) are distinct.
- Controller clustering requires shared stores, node identity and configured
  endpoint routing. See [ADR-031](../architecture/decisions/031-controller-cluster-service-model.md).
- Outpost is future product direction, not the normal intermediary in today's
  deployment. Do not draw an implemented proxy topology from the vision alone.
- Publisher-signed modules, script-signing floors and operator proof are separate
  controls. A [behavioral envelope](../architecture/modules/behavioral-envelope.md)
  declares intent; it does not create OS confinement in the current runtime.
- A steward lets a live query read a risky osquery table only with an opening: a passkey
  signature by which a person lets one query set read one table. The steward verifies the
  signature itself, against a list of passkeys that the controller signs. The signer's
  account must hold `rbac:open-risky-table` and cover the steward's tenant. Only a person's
  account does: an agent account holds it in no tenant, so it opens no table.
  `operator-payload:sign` does not count, and an opening authorizes no script, action or
  terminal. It counts for every holder of the set, also a later one, in the tenant of the set
  and every tenant below it.
  A stolen login, a stolen API key and anyone who cannot use
  the controller's signing key cannot open a table. A thief who runs the controller or has
  that key can: such a thief can sign a list with a passkey of their own, and a copy of an
  opening that was removed from its set stays a valid signature for them. The controller
  sends an opening only to devices in the tenant of the set and the tenants below it, and
  only while the signer's account, permission and passkey count. A steward cannot check
  the tenant of the set. A closed
  table is refused in every case. See
  [the osquery module](../architecture/modules/osquery.md#the-rules-do-not-trust-the-controller).
- Audit evidence is tamper-evident within its documented adversary bound, not
  universally tamper-proof. [ADR-033](../architecture/decisions/033-audit-sink-architecture-and-adversary-bound.md)
  owns that boundary.

## Authentication and authorization

Current browser credential/session, CSRF and principal contracts follow below.
For an endpoint, confirm the registered route and policy manifest as well as the
handler's tenant/resource checks. A role, ancestor tenant or logging tenant tag
is not by itself an authorized crossing into another client's data.

### Web-Admin Credentials (Browser Passkey Login)

The controller holds a local web-admin account store that backs the browser
passkey login (ADR-018 addendum, ADR-021 Amendment 1, Issue #2993). Human
web-account login is passkey-only — the password credential and its storage
were retired end-to-end (no migration shim; pre-production clean break):

- **Storage:** accounts hold registered WebAuthn credential public keys only —
  never a password or password hash — persisted through the central
  `pkg/secrets` provider (encrypted at rest, distinct `secret_type:
  account`), with an in-memory map as cache only. Accounts survive
  controller restart.
- **Provisioning:** `POST /api/v1/accounts` (`account:create`: create, and
  admin-driven reset via upsert) and `PUT /api/v1/accounts/{username}`
  (`account:update`) require AssuranceStrong and a presence tap for each
  request (ADR-021; see [Auth-Tier Policy](#auth-tier-policy)).
  `DELETE /api/v1/accounts/{username}` (`account:delete`) requires
  AssuranceStrong only. API-key callers, and callers that do not hold the
  permission, receive `403 INSUFFICIENT_PERMISSIONS` (an admin certificate bound to
  no account gets `403 ADMIN_CERT_UNBOUND`). Of the callers that hold
  it, a Basic-assurance session receives `401` with a
  `WWW-Authenticate: CFGMS-StepUp` challenge, and on a create or an update a
  Strong caller without a presence token receives the same challenge with
  `presence="required"`.
  Three kinds of account can complete a `POST /api/v1/accounts`:
  - **A root-scope account with a passkey.** It reaches Strong with a passkey
    login session, a WebAuthn-elevated session or its bound mTLS admin
    certificate, and gives the tap with its passkey.
  - **A tenant-scoped account with a passkey that holds `account:create`**, unless
    it belongs to the root tenant itself. It creates accounts in its own tenant
    and the tenants below it, grants only permissions it holds itself, and gives
    the tap with its own passkey.
  - **The root agent account.** Its fixed permission list holds
    `account:create` but not `account:update` or `account:delete`, and the
    handler limits it to creating a new tenant-scoped account: a root-scope
    account, an existing username or a credential reset is refused with
    `403 ROOT_AGENT_LIMITED`.

  A script run whose content permission list names `account:create` or
  `account:update` makes the request without a tap of its own, in the run's
  tenant. A signed-in account that held the permission added it to the list and
  gave a tap for that edit; a later editor may keep it there without holding it (see
  [Auth-Tier Policy](#auth-tier-policy)).

  Approving a credential request with a new username
  (`credential-request:approve`, for a signed-in account AssuranceStrong and a
  tap) also creates an account, with no permissions.

  A root-scope identity creating an account in a client tenant also needs an
  active tenant crossing into that tenant. Who can give the tap is described in
  [Who can give a tap](#who-can-give-a-tap). The operator steps are in
  [Account creation and module approval need a presence tap](../administration/agent-onboarding.md#account-creation-and-module-approval-need-a-presence-tap).
  Every create/reset/delete emits an audit event with the sanitized username
  and the acting admin principal. Passkeys are registered separately through
  the existing WebAuthn enrollment ceremony (Issue #2782) and are never
  included in logs or error responses.
- **Scope:** a tenant-scoped web account carries a tenant scope and an
  allow-listed permission set, and is held to that set — RBAC-equivalent to an
  API-key principal. Root-scope accounts are described in
  [Principal Model and Implicit Admin](#principal-model-and-implicit-admin-adr-025-amendment-3).
- **Login-assertion hardening:** the login-begin endpoint always returns a
  discoverable (usernameless) WebAuthn challenge regardless of whether the
  optional username exists or has enrolled credentials, so unknown-account,
  unenrolled-account, and enrolled-account requests are indistinguishable — no
  account-enumeration oracle. Failed login assertions are throttled per-account
  and per-source-IP with exponential backoff and no hard lockout (see
  Web Login below).

**Threat notes:** a create (`account:create`), an update (`account:update`) and a
passkey registration (`webauthn:register`) each take a Strong credential and a
presence tap that is bound to the one request it approves, so a stolen API key
that calls these routes cannot mint a web account or enroll a passkey for it,
and a hijacked session cannot do so without a fresh gesture on the account
holder's authenticator. The exception is a script run whose content permission
list names the permission: the run needs neither, and an API key that holds
`workflow:execute` can start a published script, so treat such a script as able
to change accounts. For a signed-in account, disabling an account with an update
takes a tap. Deleting an account, and revoking a passkey, a certificate binding,
an enrollment link or an enrollment key, takes a Strong credential and no tap,
unless an assurance policy that applies to the caller adds one. A delete
disables the account first and leaves it disabled when a step before the removal
of the account record fails. A
script run whose list names the permission needs neither proof for these
actions either. An account create or update by a compromised admin session emits
an audit event that names the account and the acting principal; the event does
not list which permissions changed, and when it cannot be stored that is logged
and the change stands. Public-key-only storage means a stolen secret store yields no crackable credential material —
there is no password hash to attack offline.

> Note (2026-11-25): the pre-release clean-break rule (no migration path for a breaking change) was the rule in force when the password credential was retired. It was retired on 2026-11-17. The current rule is [`develop` stays deployable](../product/vision.md#principles).

### Web Session Transport (Issue #2492, ADR-018 §1,2)

The controller authenticates browser clients via a `__Host-cfgms_session` HttpOnly cookie,
using a **second, web-specific session manager** distinct from the `cfg`-CLI manager:

**Cookie flags (ADR-018 §1):**

```
Set-Cookie: __Host-cfgms_session=<token>; HttpOnly; Secure; SameSite=Strict; Path=/
```

- **HttpOnly** — token is unreadable from JavaScript; XSS cannot exfiltrate the session.
- **Secure** — transmitted only over HTTPS.
- **SameSite=Strict** — the primary CSRF defense; the cookie is never sent on cross-site requests.
- **Path=/** — one origin serves both SPA and REST API.

**Lifetimes (ADR-018 §2):**

| Bound | `cfg` CLI (ADR-014) | Web console (ADR-018) |
|-------|---------------------|------------------------|
| Idle timeout | 15 min | 60 min |
| Absolute cap | 8 h | 12 h |
| Grace window | 30 s | 30 s |

Web console tunables are intentionally longer than the `cfg` CLI defaults for operator
comfort during long console sessions. Expiry is server-side and authoritative; the cookie
carries no `Max-Age`. Server-side revocation takes effect immediately.

**Implementation:**

- A **second `session.Manager` instance** (`webSessionManager`) is wired with explicit
  web `session.Config{IdleTimeout: 60m, AbsoluteTimeout: 12h, GraceWindow: 30s}`. The
  first manager (`sessionManager`) retains `DefaultConfig()` (15m/8h/30s) for `cfg` CLI
  use; neither config touches the other.
- Rolling renewal: every authenticated cookie request refreshes `LastActivity` and emits
  a new `Set-Cookie` header with the rotated token. The SPA never sees or handles the
  token value.
- Expired or revoked cookie sessions → `401`; the SPA transitions to the "session expired"
  login screen. No `302` redirects from `/api` paths.

**Credential precedence (security B5.2):**

Any header credential (`Authorization: Bearer`, `Authorization: DPoP`, `X-API-Key`) or admin mTLS identity
**always wins** over the cookie. When a header credential is present, the `__Host-cfgms_session`
cookie is ignored entirely — not validated, not renewed, no `Set-Cookie` emitted. This
ensures existing Bearer/API-key/mTLS clients are byte-identical before and after the
cookie branch.

**Visibility note (security A5.7):** web session tokens are not listed via
`GET /api/v1/sessions` or revocable via `DELETE /api/v1/sessions/{id}` — those
endpoints operate on the `cfg`-CLI `sessionManager` only. Web sessions are revoked
server-side via `POST /api/v1/web/logout`.

**CORS note (security A5.8):** the `corsMiddleware` never sets
`Access-Control-Allow-Credentials: true`. Web session cookies are same-origin only;
credentialed cross-origin requests are not supported and must never be enabled.

### Web Login / CSRF / Throttle / Logout (Issue #2993, ADR-018 §3,4, ADR-021 Amendment 1)

#### Login flow

```
GET  /api/v1/web/csrf                        → Set-Cookie: __Host-cfgms_csrf_pre=<token>; Secure; SameSite=Strict; Max-Age=600
POST /api/v1/web/passkey/login/begin  (X-CSRF-Token: <token>)
     → Set-Cookie: __Host-cfgms_passkey_ceremony=...; HttpOnly; Secure; SameSite=Strict; Path=/
     → { publicKey: <WebAuthn discoverable-assertion challenge> }
POST /api/v1/web/passkey/login/finish (WebAuthn assertion body)
     → Set-Cookie: __Host-cfgms_session=...; HttpOnly; Secure; SameSite=Strict; Path=/
     → Set-Cookie: __Host-cfgms_csrf=...; Secure; SameSite=Strict; Path=/   (non-HttpOnly)
```

1. **Pre-session CSRF gate (ADR-018 §3):** `GET /api/v1/web/csrf` issues a 32-byte
   `crypto/rand` token in `__Host-cfgms_csrf_pre` (Secure; SameSite=Strict; Max-Age=600s).
   The browser echoes it as `X-CSRF-Token` on the login-begin POST. The server compares
   cookie value to header value with `subtle.ConstantTimeCompare`. Mismatch or
   absence → 403 before any WebAuthn work.

2. **No account-enumeration oracle:** `begin` always calls `BeginDiscoverableLogin` and
   returns the identical challenge shape whether the optional username field is absent,
   unknown, or belongs to an enrolled account. The username, when supplied, is stored
   only as a throttle/audit hint and never used to populate `allowCredentials`.

3. **Per-account and per-source-IP throttle, no hard lockout:** failed assertions
   increment an exponential-backoff counter keyed by `account:<username>` (when a
   username hint was supplied) and independently by `ip:<source-ip>`. Both axes reuse
   the elevation throttle schedule (`elevateBackoff`/`elevateThrottleRecord`) — repeated
   failures widen the delay, but the account is never locked outright.

4. **Assertion verification:** `handlePasskeyLoginFinish` runs the real WebAuthn
   `FinishDiscoverableLogin` verification against the authenticator's signature (no
   password fallback), resolves the account from the authenticator-provided user
   handle, and rejects a non-advancing signature counter as a possible cloned
   authenticator.

5. **Session fixation defence:** any valid `__Host-cfgms_session` cookie presented with the
   finish request is revoked server-side before the new session is issued.

6. **Fresh session at Strong assurance (ADR-021 Decision 3):** `webSessionManager.Issue`
   mints a new Basic session, then `Manager.Elevate` immediately raises it to
   `AssuranceStrong` — a login-time passkey assertion is itself phishing-resistant, so it
   earns Strong directly in one round trip. The raw token is set in `__Host-cfgms_session`
   (HttpOnly) and never logged.

7. **Session-bound CSRF token:** a second 32-byte `crypto/rand` value is generated and
   written to `__Host-cfgms_csrf` (non-HttpOnly so the SPA can read it and set
   `X-CSRF-Token` on subsequent mutations). Its SHA-256 hash, never the raw token, is
   stored on the durable session record (`session.Session.CSRFTokenHash`) before the
   session is elevated, so it survives controller restarts, rolling deploys and
   fail-over for the session's whole lifetime. A session issued by a controller that
   predates the stored hash has none and is refused on unsafe methods until the user logs
   in again.

8. **Response body:** the authenticated `username`, `tenant_id`, and `root_scope` —
   no token is ever included (security A5.5).

#### Session-bound CSRF middleware

All **unsafe cookie-authenticated** requests (POST/PUT/PATCH/DELETE on the api subrouter)
pass through `csrfMiddleware` (applied after `authenticationMiddleware`):

- Safe methods (GET, HEAD) are exempt.
- Bearer-token, DPoP-session, API-key, and mTLS requests are **never** CSRF-checked — only
  cookie-authenticated requests are in scope.
- The SHA-256 of the `X-CSRF-Token` header is compared to the hash on the durable session
  record (`subtle.ConstantTimeCompare`), so any controller node answers the same way.
  Mismatch, absence, or a session with no stored hash → 403.
- Invariant: at any merge point no unsafe cookie-authenticated method is reachable
  without this protection.

The four endpoints on the **base router** (`/api/v1/web/csrf`,
`/api/v1/web/passkey/login/begin`, `/api/v1/web/passkey/login/finish`,
`/api/v1/web/logout`) are outside the api subrouter middleware chain. The base router's
own auth-defense middleware (`s.router.Use(s.authDefense.Middleware)`) covers them: each
request passes it once, and a request answered 401 or 403 counts as one failure against
the source address.

#### Logout

`POST /api/v1/web/logout` is CSRF-checked (session-bound token required). On success:
- Revokes the server-side session (subsequent cookie use → 401).
- Removes the session record, and with it the stored CSRF token hash.
- Expires both `__Host-cfgms_session` and `__Host-cfgms_csrf` cookies (`Max-Age=0`).

The answer is 200 only when the session record was removed. When the record cannot be
removed (a session store error), the answer is 503 `SERVICE_UNAVAILABLE`: both cookies
are still expired, but the session stays live, on this node as in the store. A retried
logout with the same session cookie and CSRF token ends it.

#### Audit events

Every login attempt and logout emits a structured `AuditEventAuthentication` event:

| Event | Action | Result |
|-------|--------|--------|
| Passkey login success | `web.passkey.login.success` | `success` |
| Passkey login failure (bad assertion, throttled, or expired ceremony) | `web.passkey.login.failure` | `failure` |
| Logout | `web.logout` | `success` |
| Logout whose revocation failed | `web.logout` | `failure` |

Audit payloads carry sanitized username, tenant, outcome. Credential material
(passkey signatures, tokens) is never included. All log lines use
`logging.SanitizeLogValue` for any request-derived field.

### Role-Based Access Control (RBAC)

- Fine-grained permission system
- Role definitions
- Permission inheritance
- Access audit logging

### Auth-Tier Policy

The controller REST API assigns every endpoint to one of three authentication tiers. The tier determines what credential strength is required to reach the handler — independently of which permissions the caller holds.

**Identity assurance levels** (ADR-021, Issue #2780 — replaces the former Tier-3 / `requireTier(TierMTLSOnly)` gate):

| Level | Name | Credential type |
|-------|------|-----------------|
| 0 | Machine | API key |
| 1 | Basic | cfg-CLI session (ADR-014), bound to a device key; a web session (ADR-018) that has lost its Strong standing |
| 2 | Strong | mTLS admin certificate; a passkey login session; a web session raised by the WebAuthn step-up |

A browser login is a passkey assertion, so the web session it issues starts at Strong (ADR-021 Amendment 1). A Strong session falls back to Basic when a request arrives from a source IP other than the one its last proof came from (ADR-021 Decision 5). The step-up — `POST /api/v1/webauthn/elevate/begin` and `/finish` (`webauthn:elevate`, callable at Basic) — raises a web session to Strong again with a fresh passkey assertion (ADR-021 Amendment 2). A session that `cfg` opens with a software authenticator (`--authenticator`) is a passkey login session of this kind. A cfg-CLI session is issued at Basic and stays there.

Routes that require elevated assurance are declared in `permissionAssurance` (`features/controller/api/assurance.go`). The `requirePermission` middleware enforces the check after authentication: a Machine-assurance principal holding the matching permission receives `403 INSUFFICIENT_PERMISSIONS`; a Basic-assurance principal receives `401` with a `WWW-Authenticate: CFGMS-StepUp realm="cfgms", required="strong"` challenge. An entry with `AllowMachine: true` is the exception for automation that cannot tap a passkey: an API-key principal that holds the permission passes the assurance check and the presence check, while a human session keeps the full requirement. A script relay principal passes both checks for a permission on its own list only: the list is its run's content permission list (Epic #6900). For a run now of a library script that is the script version's list; for a script step of another workflow it is what the script version's list and the workflow version's list both name. Each permission on it was added by a signed-in account, a person's or an agent's, that held it and gave a presence tap for that edit. An edit is checked for what it adds only, so a later editor may keep a permission without holding it, and the account recorded as the last to set the list need not hold all of it. Anything not on the list is `403`. A relay principal exists only while its run's origin is live: before it is built, every relay call re-reads the origin the run's grant recorded (the person or API key, the trigger and the owner it fired for, or the automation grant) through the liveness part of the one start check, and a revoked origin is answered `403` and ends the grant, so a run that already fired loses its API access at its next call (see [When a run's access ends](../architecture/controller-operating-model.md#script-api-relay)). Disabling the account of a trigger's owner is not a revocation of what that owner set up: revoke that as well, or disable the trigger. The registry holds the built-in requirements, and the tables below show those. A tenant's assurance policy (`assurance-policy:set`) can raise the level or add a presence tap for a permission, and can never lower either; a tap added this way also withdraws that permission's exempt routes. The policy applies to callers that belong to that tenant or its descendants. It does not apply to a caller from a tenant above, root-scope included, that acts on that tenant, and it adds no step-up or tap for an API key on an `AllowMachine` permission or for a script run on a permission on its list.

**Strong-assurance endpoint surface** (`permissionAssurance` registry, `Min: AssuranceStrong`, no presence tap). The presence-gated permissions in the [next table](#presence-gated-permissions) require Strong as well and are listed only there.

| Permission | Endpoint |
|------------|----------|
| `certificate:provision` | `POST /api/v1/certificates/provision` |
| `certificate:rotate` | `POST /api/v1/certificates/signing/rotate`, `POST /api/v1/certificates/signing/revoke`, `POST /api/v1/certificates/signing/elect` |
| `certificate:revoke` | `POST /api/v1/certificates/{serial}/revoke` |
| `rbac:delete-role` | `DELETE /api/v1/rbac/roles/{id}` |
| `rbac:revoke-role` | `DELETE /api/v1/rbac/subjects/{id}/roles/{role_id}` |
| `rbac:list-query-sets` | `GET /api/v1/rbac/query-sets`, `GET /api/v1/rbac/query-sets/kinds` |
| `rbac:read-query-set` | `GET /api/v1/rbac/query-sets/{id}` |
| `rbac:open-risky-table` | `POST /api/v1/rbac/query-sets/{id}/tables/{table}/open/begin`, `POST /api/v1/rbac/query-sets/{id}/tables/{table}/open/finish` (the passkey assertion of the ceremony is the presence tap) |
| `osquery:execute` | `POST /api/v1/query`, `POST /api/v1/query/raw` |
| `api-key:delete` | `DELETE /api/v1/api-keys/{id}` |
| `registration:create-token` | `POST /api/v1/registration/tokens` |
| `registration:delete-token` | `DELETE /api/v1/registration/tokens/{token}` |
| `registration:revoke-token` | `POST /api/v1/registration/tokens/{token}/revoke` |
| `registration:rotate-token` | `POST /api/v1/registration/tokens/{tenant_id}/rotate` |
| `registration:approve` | `POST /api/v1/registration/{id}/approve`, `POST /api/v1/registration/approve-all` |
| `registration:manage-ip-trust` | `POST /api/v1/registration/ip-trust`, `DELETE /api/v1/registration/ip-trust/{tenant_id}/{cidr}` |
| `tenant:create` | `POST /api/v1/tenants` |
| `tenant:manage` | `POST /api/v1/tenants/{id}/suspend`, `POST /api/v1/tenants/{id}/restore`, `POST /api/v1/tenants/{id}/config-source/test`, `PUT /api/v1/tenants/{id}/config-source/credential`, `PUT /api/v1/tenants/{id}/m365-connection`, `DELETE /api/v1/tenants/{id}/m365-connection`, `POST /api/v1/tenants/{id}/m365-gdap-customers`, `POST /api/v1/tenants/{id}/m365-gdap-links` |
| `tenant:delete` | `POST /api/v1/tenants/{id}/delete`, `DELETE /api/v1/tenants/{id}/delete` |
| `tenant:crossing-grant` | `POST /api/v1/tenants/{id}/access-grants` |
| `tenant:crossing-end` | `DELETE /api/v1/tenants/{id}/access-grants/{crossing_id}` |
| `assurance-policy:set` | `PUT /api/v1/tenants/{tenant_path}/assurance-policy` |
| `notification:configure` | `GET /api/v1/notifications/email`, `PUT /api/v1/notifications/email/credential`, `POST /api/v1/notifications/email/test` |
| `notification:configure-msp` | `GET /api/v1/tenants/{id}/email-sender`, `PUT /api/v1/tenants/{id}/email-sender`, `DELETE /api/v1/tenants/{id}/email-sender`, `POST /api/v1/tenants/{id}/email-sender/test` |
| `report:manage` | `POST /api/v1/reports/custom-templates`, `DELETE /api/v1/reports/custom-templates/{id}`, `POST /api/v1/reports/custom-templates/{id}/share` |
| `refresh:approve` | `POST /api/v1/stewards/refresh/{pending_id}/approve` |
| `refresh:reject` | `POST /api/v1/stewards/refresh/{pending_id}/reject` |
| `steward:move` | `POST /api/v1/stewards/{id}/move` |
| `steward:decommission` | `DELETE /api/v1/stewards/{id}`; `POST /api/v1/stewards/{id}/removal`; `POST /api/v1/stewards/removals`; `POST /api/v1/stewards/removals/prepare`; `POST /api/v1/stewards/{id}/actions/prepare` when the request body targets the steward |
| `steward:rotate-credentials` | `POST /api/v1/stewards/{id}/credentials/rotate` |
| `steward:move-identity` | `POST /api/v1/stewards/{id}/identity/move` |
| `steward:tamper-restore` | `POST /api/v1/stewards/{id}/tamper/restore` |
| `steward:tamper-ban` | `POST /api/v1/stewards/{id}/tamper/ban` |
| `steward:tamper-repair` | `POST /api/v1/stewards/{id}/tamper/repair`, `GET /api/v1/stewards/{id}/tamper/repair` |
| `steward:write-config` | `PUT /api/v1/stewards/{id}/config` |
| `steward:service-control` | `POST /api/v1/stewards/{id}/services/{name}/actions`; `POST /api/v1/stewards/{id}/actions/prepare` when the request body targets a service |
| `steward:process-control` | `POST /api/v1/stewards/{id}/processes/{pid}/actions`; `POST /api/v1/stewards/{id}/actions/prepare` when the request body targets a process |
| `terminal:create` | `GET /api/v1/terminal/ws/{steward_id}`, `POST /api/v1/terminal/prepare/{steward_id}`, `POST /api/v1/terminal/tickets/{steward_id}` |
| `operator-payload:sign` | `POST /api/v1/operator-payload/sign/begin`, `POST /api/v1/operator-payload/sign/finish`, `POST /api/v1/operator-payload/library-run/envelope` |
| `account:delete` | `DELETE /api/v1/accounts/{username}` |
| `account:revoke-enrollment-link` | `POST /api/v1/accounts/{username}/enrollment-link/revoke`, `POST /api/v1/accounts/{username}/enrollment-key/revoke` |
| `webauthn:revoke` | `POST /api/v1/accounts/{username}/webauthn/revoke/{credential_id}` |
| `webauthn:rename` | `PATCH /api/v1/accounts/{username}/webauthn/credentials/{credential_id}` |
| `webauthn:assert-presence` | `POST /api/v1/webauthn/presence/begin`, `POST /api/v1/webauthn/presence/finish` — not grantable, held by passkey accounts with the exceptions in [Who can give a tap](#who-can-give-a-tap) |
| `cert-binding:revoke` | `POST /api/v1/accounts/{username}/certs/revoke/{serial}` — `cert-binding:list` is permission-gated only (reads are outside the elevated surface) |
| `session:create` | `POST /api/v1/sessions` — grantable to tenant-scoped accounts (Issue #3584); `session:list` and `session:revoke` are also grantable but absent from this table (no elevated assurance required for list/revoke) |
| `cli-login:approve` | `GET /api/v1/cli-login/{id}`, `POST /api/v1/cli-login/{id}/approve` |
| `enrolment-token:mint` | `POST /api/v1/enrolment-tokens` |
| `enrolment-token:revoke` | `POST /api/v1/enrolment-tokens/{id}/revoke` |
| `enrolment-token:revoke-issued` | `POST /api/v1/enrolment-tokens/{id}/revoke-issued-credentials` |
| `credential-request:cancel` | `POST /api/v1/credential-requests/{id}/cancel` |
| `credential-request:revoke-orphaned` | `POST /api/v1/credential-requests/orphaned/{serial}/revoke` |
| `cluster:drain-node` | `POST /api/v1/cluster/nodes/{id}/drain` |
| `cluster:decommission-node` | `POST /api/v1/cluster/nodes/{id}/decommission` |
| `alert:silence` | `POST /api/v1/alerts/{id}/silence` |
| `alert:unsilence` | `POST /api/v1/alerts/{id}/unsilence` |
| `workflow:approve` | `POST /api/v1/workflows/approvals/{approval_id}/decision` |
| `workflow:publish` | `POST /api/v1/workflows/{id}/versions/{version}/publish/begin`, `POST /api/v1/workflows/{id}/versions/{version}/publish/finish` |
| `automation-grant:revoke` | `DELETE /api/v1/automation/grants/{id}` |
| `content-approval:revoke` | `DELETE /api/v1/automation/approvals/scripts/{id}/{version}/{approval_hash}`, `DELETE /api/v1/automation/approvals/workflows/{id}/{version}/{approval_hash}` |
| `config:push` | `POST /api/v1/config/push`, `GET /api/v1/config/push/{id}`, `GET /api/v1/commands/{id}` — `AllowMachine`: an API key that holds the permission passes |
| `config:rollback` | every route under `/api/v1/rollback`: `GET /points`, `POST /preview`, `POST /execute`, `GET /{rollback_id}/status`, `POST /{rollback_id}/cancel`, `GET /history` — `AllowMachine`: an API key that holds the permission passes |
| `monitoring:write-markers` | `POST /api/v1/monitoring/markers`, served on the private metrics listener only — `AllowMachine`: an API key that holds the permission passes |

Two entries have a Basic floor instead, which keeps API keys out without asking for a strong proof: `steward:visibility` (`PATCH /api/v1/stewards/{id}/visibility`) and `webauthn:elevate` (the step-up routes above).

The canonical source of truth is `permissionAssurance` in `features/controller/api/assurance.go`. The `TestF2_AssuranceGate_ParityWithPermissionRegistry` test asserts at test time that the wired route set and the registry match — any drift is a test failure.

**Grantable session permissions (Issue #3584):** `session:create`, `session:list`, and `session:revoke` are present in `knownPermissions` and can be explicitly granted to a tenant-scoped account or API key via `POST /api/v1/accounts` or `POST /api/v1/api-keys`. `session:create` retains its `AssuranceStrong` floor — a Basic-assurance session (a cfg-CLI session, or a web session that has lost its Strong standing) cannot satisfy the gate, closing the self-perpetuating-compromise gap. `session:list` and `session:revoke` are intentionally absent from `permissionAssurance` (revoking a session is a de-escalation/safety action that must succeed even when the strong authenticator is unavailable).

**Confinement guarantee (Issue #3576 + #3584):** A CLI session minted by a tenant-scoped account is confined to that account's permission grants on every request. `authenticationMiddleware` re-derives the principal from the bound account on each CLI session request — `ImplicitAdmin` is set only for root-scope or unbound (certificate-derived) sessions; a tenant-scoped account session is held to its `Permissions` slice verbatim. The session also holds the two passkey ceremony permissions, with the exceptions in [Who can give a tap](#who-can-give-a-tap), and may call the CLI presence-relay routes; none of these gives it another permission. A session minted by an account that holds only `session:create` cannot reach `steward:list`, `rbac:assign-role`, or any other route whose permission the account does not hold.

#### Presence-gated permissions

For a permission with `RequireUserPresence: true` (ADR-021 Decision 4), `AssuranceStrong` alone is not sufficient. `requirePermission` additionally requires an `X-Presence-Token` header: a short-lived, single-use token minted by `POST /api/v1/webauthn/presence/finish` after a WebAuthn assertion with `userVerification: "required"`. The token is bound to the principal that made the gesture and to the one request it approves (method, path with its query, body hash and permission). The path is compared in its percent-encoded form, so a token bound to `/a%2Fb` does not satisfy a request to `/a/b`. A request without one receives `401` with `WWW-Authenticate: CFGMS-StepUp realm="cfgms", required="strong", presence="required", permission="<permission ID>"`.

The table lists every presence-gated permission. A route in the third column is exempt through `PresenceExemptRoutes`: it needs Strong and no tap. The last column says what an API-key principal that holds the permission gets: `403`, or, where the entry sets `AllowMachine: true`, the request passes the assurance and presence checks with no step-up and no tap. The `TestSecurityArchitectureDoc_*` tests (`features/controller/api`) compare the permissions, the exempt routes and the API-key answer with the registry, and the routes that need a tap with the answers of the controller's router.

<!-- presence-gated-permissions-table -->
| Permission | A tap is required on | No tap on (Strong only) | API key |
|------------|----------------------|-------------------------|---------|
| `account:create` | `POST /api/v1/accounts` | — | `403` |
| `account:update` | `PUT /api/v1/accounts/{username}`, `POST /api/v1/accounts/{username}/revoke-set-up`, `POST /api/v1/deleted-accounts/{id}/revoke-set-up` | — | `403` |
| `account:set-software-authenticator` | `PUT /api/v1/accounts/{username}/software-authenticator` | — | `403` |
| `webauthn:register` | `POST /api/v1/accounts/{username}/webauthn/register/begin`, `POST /api/v1/accounts/{username}/webauthn/register/finish` | — | `403` |
| `cert-binding:bind` | `POST /api/v1/accounts/{username}/certs/bind` | — | `403` |
| `cert-binding:rotate` | `POST /api/v1/accounts/{username}/certs/rotate/{old_serial}` | — | `403` |
| `api-key:create` | `POST /api/v1/api-keys` | — | `403` |
| `rbac:create-role` | `POST /api/v1/rbac/roles` | — | `403` |
| `rbac:update-role` | `PUT /api/v1/rbac/roles/{id}`, `PUT /api/v1/rbac/roles/{id}/query-set`, `PUT /api/v1/rbac/roles/{id}/query-limit`, `PUT /api/v1/rbac/subjects/{id}/query-set` | — | `403` |
| `rbac:assign-role` | `POST /api/v1/rbac/subjects/{id}/roles` | — | `403` |
| `rbac:create-query-set` | `POST /api/v1/rbac/query-sets` | — | `403` |
| `rbac:update-query-set` | `PUT /api/v1/rbac/query-sets/{id}` | — | `403` |
| `rbac:delete-query-set` | `DELETE /api/v1/rbac/query-sets/{id}` | — | `403` |
| `role:write` | `POST /api/v1/roles` | `DELETE /api/v1/roles/{name}` | `403` |
| `signing-credential:request` | `POST /api/v1/signing-credential/request` | — | `403` |
| `credential-request:approve` | `POST /api/v1/credential-requests/{id}/approve` | — | `403` |
| `rollout-credential:create` | `POST /api/v1/rollout-credentials` | — | `403` |
| `directory:credential-reveal` | `POST /api/v1/directory/credentials/{id}/reveal` | — | `403` |
| `tenant:approve-delete` | `POST /api/v1/tenants/{id}/delete/approve` | — | `403` |
| `tenant:update` | `PUT /api/v1/tenants/{id}/admin-contacts` | `PUT /api/v1/tenants/{id}` | `403` |
| `tenant:crossing-break-glass` | `POST /api/v1/tenants/{id}/break-glass` | — | `403` |
| `tenant:crossing-approve-break-glass` | `POST /api/v1/tenants/{id}/break-glass/{crossing_id}/approve` | — | `403` |
| `refresh:set-policy` | `PUT /api/v1/tenants/{tenant_path}/refresh-policy` | — | `403` |
| `registration:approve-by-cidr` | `POST /api/v1/registration/approve-by-cidr` | — | `403` |
| `module:approve` | `POST /api/v1/modules/approvals/{address}/approve` | — | `403` |
| `module:reject` | `POST /api/v1/modules/approvals/{address}/reject` | — | `403` |
| `publisher-trust:add` | _(no route is registered for this permission)_ | — | `403` |
| `steward:execute-scripts` | _(none: a library script runs only as a workflow step, Epic #6900)_ | `POST /api/v1/runs/command`, `DELETE /api/v1/runs/{run_id}` | `403` |
| `script:admin` | `PUT /api/v1/scripts/{id}/privilege`, `PUT /api/v1/scripts/{id}/versions/{version}/permissions` | `GET /api/v1/scripts`, `GET /api/v1/scripts/{id}`, `GET /api/v1/scripts/{id}/versions/{version}/permissions` | `403` |
| `script:publish` | `POST /api/v1/scripts`, `POST /api/v1/scripts/{id}/versions` | — | `403` |
| `hyperv-profile:create` | `POST /api/v1/hyperv/profiles` | — | `403` |
| `hyperv-profile:delete` | `DELETE /api/v1/hyperv/profiles/{name}` | — | `403` |
| `workflow:write` | `POST /api/v1/workflows`, `PUT /api/v1/workflows/{id}`, `DELETE /api/v1/workflows/{id}`, `PUT /api/v1/workflows/{id}/versions/{version}/permissions` | — | passes, except on the version's permission list: only a signed-in account sets it, an API key gets `403` |
| `workflow:execute` | `POST /api/v1/workflows/{id}/execute` (a signed-in account's run now of a library script, `script-run-<id>`, carries the account's signature over that run instead of a tap), `POST /api/v1/workflows/{id}/fanout` | `DELETE /api/v1/runs/{run_id}` (a run a workflow execution started), `GET /api/v1/scripts`, `GET /api/v1/scripts/{id}`, `GET /api/v1/scripts/{id}/versions/{version}/run-workflow` (the library reads that pick and check a script to run now) | passes |
| `workflow:share` | `PUT /api/v1/workflows/{id}/share` | `DELETE /api/v1/workflows/{id}/share` | `403` |
| `trigger:create` | `POST /api/v1/triggers` | — | `403` |
| `trigger:update` | `PUT /api/v1/triggers/{id}`, `POST /api/v1/triggers/{id}/claim` | — | `403` |
| `trigger:manage` | `POST /api/v1/triggers/{id}/enable`, `POST /api/v1/triggers/{id}/execute` | `GET /api/v1/triggers/health`, `GET /api/v1/triggers`, `GET /api/v1/triggers/{id}`, `DELETE /api/v1/triggers/{id}`, `POST /api/v1/triggers/{id}/disable`, `GET /api/v1/triggers/{id}/executions`, `GET /api/v1/accounts/{username}/set-up`, `GET /api/v1/deleted-accounts/{id}/set-up` | passes |
| `installer:upload` | `PUT /api/v1/installer/artifacts/{platform}/{arch}` | — | passes |
| `installer:delete` | `DELETE /api/v1/installer/artifacts/{platform}/{arch}` | — | passes |
| `installer:publish:steward` | `POST /api/v1/installer/steward-binaries/{version}/{platform}/{arch}`, `POST /api/v1/installer/launchers/{version}/{platform}/{arch}` | — | passes |
| `installer:approve:steward` | `POST /api/v1/installer/steward-binaries/{version}/{platform}/{arch}/approve`, `POST /api/v1/installer/launchers/{version}/{platform}/{arch}/approve` | — | `403` |
| `installer:dispatch:steward` | `POST /api/v1/rollout`, `POST /api/v1/stewards/upgrade`, `POST /api/v1/launcher-rollout` | `POST /api/v1/rollout/{rollout_id}/halt`, `POST /api/v1/stewards/upgrade/{upgrade_id}/rollback`, `POST /api/v1/launcher-rollout/halt`, `POST /api/v1/launcher-rollout/rollback` | passes |
| `rollout-automation:set` | `PUT /api/v1/rollout-settings/unattended` | — | `403` |
| `automation-grant:create` | `POST /api/v1/automation/grants` | — | `403` |
| `content-approval:approve` | `POST /api/v1/automation/approvals/scripts`, `POST /api/v1/automation/approvals/workflows` | — | `403` |
| `content-library:set-mode` | `PUT /api/v1/automation/libraries/{kind}/mode` | — | `403` |

What the tap protects:

- **Identities, credentials and authority:** creating or changing an account, registering a passkey, binding or rotating an admin certificate, allowing a software authenticator, creating an API key, writing or assigning a role, requesting a signing credential, approving a credential request, minting a rollout credential, and the one-time reveal of a directory credential.
- **Code that runs on managed endpoints:** an approved module bundle is code that executes on every managed endpoint (`publisher-trust:add` is in the registry for the same reason); the same reach holds for a script run, a script's privilege, a Hyper-V provisioning profile, a workflow and its triggers, and installer artifacts, steward binaries and their rollout.
- **Trust boundaries:** `registration:approve-by-cidr` admits every pending steward in an IP range in a single call; RFC1918 ranges collide across tenants, so the match set is a trust-boundary decision, not a convenience filter. A break-glass session, and its approval by a second root-scope operator, open a client tenant to a root-scope operator. `refresh:set-policy` sets a tenant's steward refresh policy. Approving a tenant deletion is irreversible — the subtree and all its resources are permanently removed.
- **Who is warned:** the administrator contacts of a tenant receive its security notices (`PUT /api/v1/tenants/{id}/admin-contacts` under `tenant:update`).
- **Standing permission for machines:** an automation grant, a content approval, a library's approval mode and the unattended-rollout setting each let automation act later with no person present.
- **Content offered to other tenants:** sharing a published workflow lets every descendant tenant's users run it in their own tenants.

`osquery:execute` takes no tap: a question reads devices and changes nothing (ADR-021 Decision 4). The query set of the caller's account, or else the query sets of its roles, limit what a question can read, an audit record is stored before a device is asked, each role has a limit on questions, and an unusual number of questions or devices raises an alarm.

The exempt routes are reads, and actions that stop or remove something (cancel a run, halt a rollout, roll back an upgrade, disable or delete a trigger, delete a role, withdraw a workflow share). `POST /api/v1/runs/command` is exempt because each command already carries a per-action operator signature. For the same reason a signed-in account's run now of a library script needs no presence token: the execute handler refuses it without the account's signature over that exact run (`400 RUN_SIGNATURE_REQUIRED`). When the assurance policy of the account's own tenant or of a tenant above it requires presence for `workflow:execute`, the tap is needed as well.

The read-only dry run for the CIDR match set — `GET /api/v1/registration/approve-by-cidr/preview` — is *not* in this set. It mutates nothing and is gated on `registration:list-pending` (Machine assurance), so an operator can inspect exactly which entries a call would approve before spending a presence gesture on the mutation.

**Rationale:** Endpoints in the Strong set can issue credentials, modify trust anchors, or alter the authorization model itself. Requiring `AssuranceStrong` means a session with no current strong proof cannot reach them: a signed-in caller presents an mTLS admin certificate or makes a passkey assertion, at login or through the step-up. A stolen API key cannot reach them with a direct call, except the `AllowMachine` entries. A script run reaches the permissions on its content permission list without either proof, as described above. For a signed-in account the routes in the tap column need a gesture for each request, so a hijacked Strong session cannot use them on its own; a run now of a library script takes the account's signature in its place.

#### Who can give a tap

The presence routes (`POST /api/v1/webauthn/presence/begin` and `/finish`) require `webauthn:assert-presence` at `AssuranceStrong`, and the account that calls them must have a registered WebAuthn credential that it is permitted to use (`409 NO_CREDENTIALS` otherwise). The step-up routes need `webauthn:elevate`, follow the same rule for who holds it, and raise a web session only (the same account on a `cfg` session or an admin certificate gets `400 SESSION_REQUIRED`). Neither is a grantable permission: account, API-key and automation-grant creation accept only the IDs in `knownPermissions`, and these two are not among them. A permission list that names them grants nothing.

With one exception, named below, `hasPermission` holds both IDs for every principal of an account on a channel a person signs in on: a web session cookie, a `cfg` session, or an admin certificate bound to the account (see [Principal Model and Implicit Admin](#principal-model-and-implicit-admin-adr-025-amendment-3)). That includes tenant-scoped accounts, people and agents. API keys, automation grants, rollout credentials, relay principals and stewards never hold them. A caller with no account cannot give a tap: an admin certificate bound to no account is refused with `403 ADMIN_CERT_UNBOUND`, and a `cfg` session with no bound account, where the controller accepts one, is an implicit admin and holds both IDs, but stays at Basic and gets the step-up challenge on the presence routes. Three kinds of account give a tap:

- **A root-scope account** that is not a root agent account. It holds every permission as an implicit admin, so with a passkey it can give the tap on every route in the table. A route that acts on a client tenant still needs a tenant crossing, except the routes that start and approve a break-glass, which open one.
- **A tenant-scoped account**, person or agent. With a passkey it gives the tap for the actions whose permission it holds, in its own tenant subtree. The exception is an account that is not root-scope but belongs to the root tenant itself. It holds neither ID and does not give a tap: its tenant subtree is every tenant, which a root-scope identity reaches only inside a tenant crossing, so it is refused on the presence and step-up routes with `403 INSUFFICIENT_PERMISSIONS`. While the controller cannot resolve the root tenant, it refuses every tenant-scoped account there in the same way.
- **The root agent account** (ADR-021 Amendment 11): a root-scope account that carries the software-authenticator flag. It is not an implicit admin; its fixed permission list (`rootAgentPermissions` in `features/controller/api/root_agent_permissions.go`) is all it holds, and that list includes `webauthn:assert-presence`. It taps with its software authenticator, for the presence-gated permissions on that list that have a route with a tap: `account:create` and `module:approve`. The list also holds `steward:execute-scripts`, whose routes are exempt. An assurance policy of the root tenant can add a tap for it and for other permissions on the list. [Presence-protected actions](../administration/operator-credentials.md#presence-protected-actions) describes how its `cfg` session answers the challenge.

A tap adds no permission. The guarded route checks its own permission first, and tenant isolation and the tenant crossing rules are unchanged, so a tenant-scoped account completes a presence-gated action only when it holds that action's permission and the target is in its own tenant subtree. Some routes refuse it also then: the controller-wide settings and the permission ceiling in the next paragraph, enabling a software authenticator (`403 ROOT_SCOPE_REQUIRED`), registering a passkey for another account from a web session, and creating, updating, claiming or running a trigger without `workflow:execute`. Without the permission it receives `403 INSUFFICIENT_PERMISSIONS` on the guarded route. A presence token is single-use, short-lived, and bound to the account that ran the ceremony and to the exact request: method, path, body hash and permission. The presence ceremony needs a Strong session or an admin certificate bound to the account; the step-up needs only a Basic web session.

The routes that change controller-wide settings refuse a tenant-scoped caller: `PUT /api/v1/rollout-settings/unattended` answers `403 FORBIDDEN`, and module approval stays with a root-scope identity. The routes that provision a credential to another account (passkey registration on the admin path, certificate bind and rotate, credential-request approval bound to an existing account, account create and reset) apply the caller's permission ceiling: the caller must hold the whole breadth of the target account, or the request ends with `403 PERMISSION_ESCALATION`. Granting the root-scope marker in a credential-request approval needs a root-scope account (`403 MARKER_NOT_GRANTABLE`). The two passkey ceremony permissions cannot be named in an assurance-policy override: `PUT /api/v1/tenants/{tenant_path}/assurance-policy` refuses one with `400`, and an override stored earlier is ignored when requirements are resolved. A tap therefore never widens what the caller can reach.

A tenant agent account's software credential is usable, also for a tap, only when its tenant is listed in `controller.cfg` and the account's software-authenticator flag is set; each use is marked in the audit record. Only a root-scope caller may enable the flag. A tenant administrator who manages the tenant may clear it, which takes a tap.

### Principal Model and Implicit Admin (ADR-025 Amendment 3)

Every request that passes authentication resolves to a `Principal` struct
(`features/controller/api/middleware.go`). `hasPermission` is the single
function that decides permission breadth — it is consulted by `requirePermission`
and by handler-internal held-scope ceiling checks.

**ImplicitAdmin field (Issue #3585):** Exactly three `Principal` construction
sites set `ImplicitAdmin: true`:

1. **mTLS admin certs** — `extractAdminPrincipal`
2. **CLI sessions** — `authenticationMiddleware` session branch: sessions
   with no bound account (certificate-derived), or sessions bound to a
   root-scope account.
3. **Root-scope web accounts** — `authenticationMiddleware` web-cookie branch:
   an account whose `RootScope == true` in the secret store.

All other principals — API keys, relay principals, tenant-scoped accounts, and
any `account.RootScope == false` account — have `ImplicitAdmin: false` and are
held to their `Permissions` slice verbatim. The one exception is the two passkey
ceremony permissions (`webauthn:assert-presence`, `webauthn:elevate`): a principal
of a passkey account holds them whatever its slice lists, and no other principal
does (see [Who can give a tap](#who-can-give-a-tap)).

**Zero-value safety:** A zero-valued `Principal{}` has `ImplicitAdmin == false`
and `Permissions == nil` (empty range). `hasPermission` returns false for every
named permission, so a forgotten-to-set-up principal fails closed rather than
being silently promoted to superadmin.

**Breadth ≠ proof strength.** `hasPermission` decides breadth only.
`requirePermission` applies `permissionAssurance` immediately after, so an
implicit admin is still challenged for `AssuranceStrong` permissions (WebAuthn
step-up) and `RequireUserPresence` ones (single-use presence token). Setting
`ImplicitAdmin: true` cannot widen the assurance gate.

**Why not enumerate?** Root-scope accounts hold every current and future
permission by construction. Enumerating all IDs at account-creation time would
silently strip an administrator of any permission introduced after the account
was created; the implicit-admin switch is the correct model (Founder decision,
2026-08-25).


## Operating securely

Use the [security configuration entry](SECURITY_CONFIGURATION.md),
[tenant support/recovery procedure](../operations/tenant-support-access.md),
[module publishing](../operations/module-publishing.md) and
[certificate rotation](certificate-rotation.md) for their distinct tasks. The
[release checklist](../testing/release-validation-checklist.md) requires actual
failure/isolation evidence; this architecture page does not declare “no critical
vulnerabilities” from an old analysis.

Report a vulnerability through [SECURITY.md](../../SECURITY.md). Keep deployment
credentials, topology and incident records in the deployment's controlled systems.
