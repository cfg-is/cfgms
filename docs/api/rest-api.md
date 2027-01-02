# CFGMS REST API Documentation

The CFGMS controller provides a REST API for external system integration and management operations. The API runs alongside the gRPC services and provides HTTP endpoints for common operations.

## Base URL

By default, the REST API listens on port 9080. In production the server uses TLS when a certificate manager is configured:

```
https://controller.example.com:9080/api/v1
```

Use the configured CA and a certificate-covered hostname, including in development:

```bash
curl --fail --cacert /path/to/controller-ca.crt https://localhost:9080/api/v1/health
```

Override the listen address with `CFGMS_HTTP_LISTEN_ADDR` (default: `0.0.0.0:9080`).

## Authentication

Protected routes use the configured authenticated principal: browser session,
operator/mTLS client or scoped machine credential as appropriate. Public health,
enrollment, refresh and download endpoints have explicit route policies; “public”
does not remove their token/proof, ceremony, validation or rate-limit requirements.
See [security architecture](../security/architecture.md) and the current route
registrars/security classification tests. Credential possession alone does not
satisfy a route's tenant crossing, assurance or operator-proof requirement.

API keys can be provided in two ways:

### X-API-Key Header

```bash
curl --cacert /path/to/controller-ca.crt -H "X-API-Key: your-api-key" https://localhost:9080/api/v1/stewards
```

### Authorization Bearer Token

```bash
curl --cacert /path/to/controller-ca.crt -H "Authorization: Bearer your-api-key" https://localhost:9080/api/v1/stewards
```

A `cfg` session is not a bearer credential. Its token is accepted only as `Authorization: DPoP <token>` together with a proof signed by the session's device key on every request, so a copy of the token is refused on another machine. See [Device-bound sessions](#device-bound-sessions).

### Permission Scopes

Each endpoint requires a specific permission scope. Scopes follow the format `resource:action`. A key must hold the exact permission listed in each endpoint's **Required permission** field. The permission is checked by the `requirePermission(scope, action)` middleware registered in `server.go setupRouter()`.

### Tenant Scope

Every authenticated caller is either **root** (a `root_scope` account, or the bootstrap admin certificate) or **bound to one tenant**. A root caller's identity carries the deployment's root tenant; its reach comes from the root flag, never from an empty tenant. A credential that is neither root nor bound to a tenant is refused with `403 NO_TENANT_SCOPE` before any handler runs.

A tenant-scoped caller reaches its own tenant's records. A root caller not subject to the boundary (for example an unbound bootstrap certificate) lists and reads every tenant. A root caller subject to the boundary lists and reads by ID across every tenant, except for the identity and credential records and the operational records below, which it reads for a client tenant only under a crossing. For a root caller subject to the tenant-crossing boundary (ADR-025), an action on a record owned by a tenant below root — whether the route names that tenant, names the record by ID (an account, a certificate or cert binding, a token, a registration or credential request, a rollout, a run, a rollback, an API key, a role), or selects stewards with a fleet selector (a config push, a batch job, an upgrade, an osquery query, a signed operator payload) — requires an active grant or break-glass crossing, and otherwise returns `401` with `WWW-Authenticate: CFGMS-StepUp realm="cfgms", required="tenant-crossing"` and a body naming the tenant's break-glass endpoint:

```json
{
  "error": "tenant_crossing_required",
  "required_assurance": "tenant-crossing",
  "break_glass_endpoint": "/api/v1/tenants/<msp-tenant>/break-glass",
  "reason_categories": ["account_recovery", "security_incident", "legal_request", "billing_dispute"]
}
```

`break_glass_endpoint` names the MSP tenant that covers the record you asked for — the tenant you invoke break-glass on, or receive a grant from — never the client tenant that owns the record. When the record belongs to the MSP tenant itself, that is the MSP. If the covering tenant cannot be resolved the field is omitted.

`reason_categories` lists the values `break_glass_endpoint` accepts as `reason_category`, so a client can render the choices.

For the operator procedure (grants, break-glass and account recovery) see the [tenant support access guide](../operations/tenant-support-access.md).

Bulk approvals (approve-all, approve-by-CIDR) skip registrations the caller may not act on instead of returning the challenge.

**Entity graph, cluster and cockpit reads.** These reads apply the same rule to a root caller subject to the boundary, per owning tenant:

- Entity lists (`GET /api/v1/entities`, `/entities/drifted`) return only entities owned by the root tenant plus tenants covered by an active crossing. `GET /api/v1/entities/timeline` omits the entities the caller may not read, and omits any `same-as-change` event that names an entity the caller may not read in `from`, `to` or `edge_subject`. `GET /api/v1/entities/{eid}/edges` and `/neighborhood` omit any edge or neighbor that is a client-tenant entity the caller may not read.
- An entity-keyed read of a client-tenant entity (`/entities/{eid}` and its `/edges`, `/neighborhood`, `/history`, `/diff`, `/drift` and `/desired-state` sub-routes) returns the crossing challenge. A tenant-scoped caller still gets `404` for an entity outside its subtree.
- `GET /api/v1/clusters` is built only from stewards the caller can read. `GET /api/v1/clusters/{name}` and `/reconciliation` return the crossing challenge for a cluster that exists only in a client tenant the caller holds no crossing for, and `404` otherwise.
- `POST /api/v1/cases/intake-assist` drops candidate entities in a client tenant without a crossing. `GET /api/v1/cases/{id}/watch` returns the crossing challenge, before the WebSocket upgrade, for a case in a client tenant.

**Identity and credential reads.** A client tenant's accounts, certificates, tokens, sessions, roles and cases are that tenant's business data. A root caller subject to the boundary reads them per owning tenant:

- **Lists** (`GET /api/v1/accounts`, `/deleted-accounts`, `/certificates`, `/sessions`, `/credential-requests`, `/credential-requests/orphaned`, `/registration/tokens`, `/registration/pending`, `/api-keys`, `/cases`, `/rbac/roles`; `/roles` and `/registration/ip-trust` take an explicit `tenant` and answer the challenge for a client tenant) return only records owned by the root tenant plus tenants covered by an active crossing. Root-scope operator accounts belong to the root tenant. Records of other tenants are omitted silently.
- **By-ID reads** (`GET /api/v1/accounts/{username}` and its `/certs`, `/webauthn/credentials` and `/set-up` sub-routes, `/deleted-accounts/{id}/set-up`, `/certificates/{serial}`, `/registration/tokens/{token}`, `/api-keys/{id}`, `/cases/{id}`, `/rbac/roles/{id}`, `/roles/{name}`, `/rbac/subjects/{id}/roles`) of a client tenant's record return `401` with the tenant-crossing challenge. An unknown ID is still `404`.
- A root operator still reads their own account, passkeys, sessions and API keys, root-tenant records, and system roles (which belong to no tenant) with no crossing.
- `GET /api/v1/certificates/revocation-manifest` stays available to an unrestricted root caller without a crossing. It is a signed, fleet-wide platform trust artifact that lists revoked serials with no tenant attribution, not tenant business data; tenant-scoped callers still receive `403`.

With an active crossing the same requests succeed as before.

Where an operation needs a tenant the request does not name, it uses the caller's own tenant — the root tenant for a root caller — never a fallback tenant.

## Response Format

Most JSON handlers use the wrappers below. Binary/download, WebSocket and some narrow lookup routes have their own documented response shape; do not assume every response is wrapped.

### Success Response

```json
{
  "data": {},
  "timestamp": "2025-01-12T10:30:00Z"
}
```

### Error Response

```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "Human readable error message",
    "details": "Optional additional details"
  },
  "timestamp": "2025-01-12T10:30:00Z"
}
```

### Pauses for Changes

A single-node controller compacts its database file when encrypted values have replaced
older ones (see [Command Text in the Run Store](../architecture/controller-operating-model.md#command-text-in-the-run-store)).
While it waits for the changes in progress, and until it is over, a request that can change
something and every authenticated request in a session, also one that only reads, wait for
up to 5 seconds and are then answered with `503`, the code `CHANGES_PAUSED` and
`Retry-After` in seconds. Such a request was not carried out and can be sent again. A
session stays valid; a logout that is answered this way has not ended it.

<a id="undecided-stewards"></a>
### Stewards a selector could not decide

A fleet selector or filter such as `os:linux` is decided by the DNA of each steward. For a
steward that is connected to the node that answers, this is the DNA that the node holds of
it. For any other steward, or when the node holds none, it is the DNA stored last. "Unread DNA" means that the node needs
the stored DNA of a steward and cannot read it. When such a steward does not match by what
the controller knows of it without the DNA, it is left out of the result.

A term on tags (`tag:web-server`, `dna.tags:web-server`, or the `tag` parameter) is decided by the
[tags the controller keeps](../architecture/controller-operating-model.md#controller-side-tag-store-issue-2542) together with a tag in the DNA. "Unread tags" means that
the tag store cannot be read, or not for this steward. A steward with unread tags that does not
match, but matches every term that is not on tags, is left out of the result for this reason. A node without
a tag store is not such a case: no steward has controller tags there.

The response then has a header with a JSON value, one header for each reason:

```
X-Stewards-Undecided: {"count":2,"reason":"dna_unreadable","steward_ids":["steward-a","steward-b"]}
X-Stewards-Undecided-Tags: {"count":1,"reason":"tags_unreadable","steward_ids":["steward-c"]}
```

| Field | Meaning |
|---|---|
| `count` | Number of all the stewards left out for this reason that the caller may read |
| `reason` | `dna_unreadable` or `tags_unreadable` |
| `steward_ids` | Their IDs in sorted order, at most 50. The value is ASCII: other characters are JSON `\u` escapes |

A header is absent when there is no such steward. A steward with unread DNA and unread tags is
only in the first one. The headers name only stewards the caller may
read. A route that acts on the stewards does not name a `deregistered` or `revoked` one
(see [Targets of an action](#action-targets)). A header can be there on a refusal too, for
example when nothing matched. A steward in [`GET /api/v1/stewards`](#get-apiv1stewards)
with unread DNA has `dna_unreadable: true`, so the list shows all of them, not only
the 50 the header lists. The list has no such field for unread tags. A list without `q` or a filter parameter leaves some stewards out
[by default](#steward-list-defaults).

These routes send them: `GET /api/v1/stewards` with `q` or a filter parameter,
`POST /api/v1/fleet/resolve`, `POST /api/v1/config/push`, `POST /api/v1/jobs`,
`POST /api/v1/stewards/upgrade`, `POST /api/v1/runs/command`,
`POST /api/v1/query`, `POST /api/v1/query/raw`, `POST /api/v1/operator-payload/sign/begin`,
`POST /api/v1/operator-payload/library-run/envelope`, `POST /api/v1/rollout` and
`GET /api/v1/rollout/{rollout_id}` of a rollout in progress. The two rollout routes select by
ring, not by tags, so they never send the second header.

A script step and a `query_ring_health` step of a workflow send no header. They list the
devices left out in their output as `undecided_devices`.

What follows from unread DNA when a steward is targeted anyway, for example by its ID:

- A library script with a parameter that takes its value from the DNA of the device
  (a `dna_path` or an admin DNA binding) is refused for all devices of the step, and nothing
  is queued, unless the run gives a value for that parameter.
- A rolling batch job puts the steward in a batch of its own, because it can be in any
  cluster.
- The health counts of a rollout ring, and those of `query_ring_health`, count a steward
  whose ring cannot be read when its latest upgrade to the version failed: as failed, or as
  on-version when it reports that version now. They leave any other such steward out.

What follows from unread tags when a steward is targeted anyway: a library script with a
parameter whose value depends on the DNA path `tags` is also refused for all devices of the
step, and nothing is queued, unless the run gives a value for that parameter. See
[Library script parameters](../modules/script-module.md#library-script-parameters).

## Endpoints

This is an integration/behavior guide, not a second exhaustive schema catalog.
The [OpenAPI subset](openapi.yaml) owns its documented serialized field shapes;
registered handlers and their tests own availability, validation and authorization.
Operations not included in that curated subset retain their usage detail below.
Neither a documented route nor a handler helper proves optional service wiring.


### Health Check

#### GET /api/v1/health

Check the health status of the CFGMS controller. The unauthenticated response
carries the overall `status` only (`healthy` or `degraded`, the latter with HTTP
503). The build version and component detail are served by the authenticated
`GET /api/v1/health/detailed`.

**Authentication:** None required

### Steward Self-Registration


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/register

Steward-initiated self-registration. Called by the steward agent on first boot. Uses a pre-issued registration token instead of an API key. The token encodes the target tenant, group membership, and controller URL.

**Authentication:** None required (registration token in request body)

**Request Body:**

```json
{
  "token": "reg-token-value",
  "steward_id": "server-001",
  "hostname": "server-001.example.com",
  "clone_of": "stwd-abc123"
}
```

`clone_of` is optional and informational. A steward that the controller refused as a copy of an existing device (`IDENTITY_IN_USE`) re-keys and registers as a new device, naming the original steward ID here. The controller keeps it only when it is at most 128 characters and names an existing steward in the **same tenant as the registration token**; otherwise it is dropped silently, with no difference in the response, so one tenant cannot probe another's steward IDs. It never influences approval, tenant assignment or any authorization decision. A registration queued with a valid `clone_of` writes the `steward_clone_registration_queued` audit event (`security_event`, severity `medium`).

**Response:** Returns controller URL, issued mTLS certificate, and tenant assignment. `409` when the controller already holds an active record for the request's device ID; the steward then re-admits through the registration-refresh handshake below.

### Steward Re-admission (Registration Refresh)

A steward whose stored identity cannot reconnect re-admits with its device identity key (ADR-011 and its Amendment 1). The three calls carry no API key: identity is proven by an Ed25519 signature, made with the device key, over `sha256(nonce || device_id || server_ts)`. The three share one per-source rate limit; over it they answer `429`.

#### POST /api/v1/stewards/{device_id}/refresh/challenge

Issues a single-use nonce (60 s) for the device.

**Response:** `200 {"nonce": "<base64url>", "server_ts": <unix nanoseconds>, "expires_in": 60}`. `403` revoked or deregistered steward (no nonce is issued), `404` unknown device.

#### POST /api/v1/stewards/{device_id}/refresh/complete

Submits the proof and a CSR over a fresh keypair generated on the steward.

**Request Body:** `{"nonce": "...", "issued_at": <server_ts>, "signature": "<base64url>", "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----..."}`

**Response:**
- `200` — issued now (tenant policy `auto_accept`): `client_cert`, `ca_cert`, `issuer_chain`, `signing_cert` (the current signing certificate followed by its own issuer chain), `server_cert` (the same certificate alone), `steward_id`, `tenant_id`, `transport_address`. No private key is ever returned.
- `202` — queued for approval: `{"status": "queued", "pending_id": "..."}`. A new request from the same device supersedes its open one.
- `401` bad or expired proof, `403` revoked or deregistered steward (whatever the tenant policy says) or refused by policy, `404` unknown device.

#### POST /api/v1/stewards/{device_id}/refresh/claim

Collects the outcome of a queued request, with a fresh challenge's proof. The approved certificate is signed from the CSR submitted with the original `/refresh/complete`, so the steward pairs it with the key it kept for that request.

**Request Body:** `{"pending_id": "...", "nonce": "...", "issued_at": <server_ts>, "signature": "<base64url>"}`

**Response:**
- `200` — approved: the same certificate bundle as `/refresh/complete`'s `200`. Delivered exactly once; the entry is then `claimed`.
- `202` — still pending.
- `401` bad or expired proof, `403` rejected request, or revoked or deregistered steward.
- `404` — unknown, expired, already claimed, belonging to another device, or signed for another steward (the device registered again since): the steward files a new request. A `200` lost in transit therefore costs one more approval under `require_approval`.

Operators approve or reject queued requests with `cfg steward refresh list|approve|reject` (`/api/v1/stewards/refresh/pending`, `/api/v1/stewards/refresh/{pending_id}/approve|reject`). An approval answers `403` when the steward is revoked or deregistered, and `409` when the request is no longer `pending`, or was made by an earlier steward of the device before it registered again; neither delivers a certificate. A decommission sets the `pending` and `approved` requests of the steward's device to `expired`.

Each `403` for a revoked or deregistered steward writes an audit event (`refresh_challenge_rejected`, `refresh_rejected`, `refresh_claim_rejected` or `refresh_admin_approve_rejected`) whose `reason` is `revoked` or `deregistered`. The device of a deregistered steward can enroll again with a registration token (`POST /api/v1/register`); it is then a new steward. With an unchanged device key it needs a token that it has not used before: a token it used answers `409`.

Each item in the `GET /api/v1/stewards/refresh/pending` array carries `hostname`, the steward-reported hostname for `device_id` resolved within the entry's own tenant. It is an empty string when the device is unknown, and is untrusted text.

### Steward Management

All steward management endpoints require an API key. The `cfg steward list/status` CLI (Epic #1501) wraps these endpoints.

#### GET /api/v1/stewards

Each item carries the steward's operator-assigned `tags` (omitted when the steward has none), read in one batch from the tag store for the rows returned, so the list needs no per-steward `/tags` request. Tags follow the same tenant scope as the rows themselves.

List registered stewards. The returned set depends on the session's tenant scope:

- **Root-scoped session** (web account with `root_scope: true`, or mTLS admin bundle with empty tenant): a session subject to the tenant-crossing boundary (ADR-025) returns the root tenant's own stewards plus the stewards of every tenant covered by an active grant or break-glass crossing; stewards of other tenants are silently omitted, and `total` under pagination counts only the returned set. This applies to the `?q=` selector and filter parameters too. A root session not subject to the boundary (an unbound bootstrap certificate) returns stewards from all tenants.
- **Tenant-scoped session** (web account with a `tenant_id`): returns only stewards in the session tenant's subtree — path-prefix inclusive, not exact-match. For example, a session scoped to `root/msp-a` sees stewards under `root/msp-a`, `root/msp-a/client-1`, etc.

With `?q=` or a filter parameter, the response reports the stewards whose unread DNA or tags left them out: see [Stewards a selector could not decide](#undecided-stewards).

Use the `?q=` selector parameter to narrow further (e.g. `?q=root/msp-a/all` or `?q=name:web-01`). The selector grammar is defined in `features/controller/fleet/selector`; the forms a tenant path may take and how it is refused are in [Tenant-path scoping](../administration/cli-selectors.md#tenant-path-scoping).

**Steward reads by ID need a crossing.** For a root session subject to the boundary, every `GET` under `/api/v1/stewards/{id}` — the steward, `/dna`, `/logs`, `/modules`, `/config`, `/config/effective`, `/connection`, `/tags`, `/compliance`, `/compliance/report`, `/reboot-window` and `/pending-deliveries` — on a steward owned by a tenant below root returns the `401` tenant-crossing challenge (see [Tenant Scope](#tenant-scope)) instead of data, whether the steward is attached to this node or served from the durable record. With an active crossing on the owning MSP or on that client, the request succeeds as for any other caller. A steward unknown to the controller is `404` for every caller on each of these routes except `/config` and `/config/effective`, which authorize such an ID against the caller's own tenant. On all of them a tenant-scoped caller still receives `404` for a steward outside its subtree. `/pending-deliveries` lists only the records whose owning tenant the caller can read, so a tenant-scoped caller is not shown a pending push made by a tenant above its own. The same rule applies to `GET /api/v1/compliance/summary`, `GET /api/v1/stewards/refresh/pending`, `POST /api/v1/fleet/resolve` and the live telemetry stream `GET /api/v1/telemetry/ws/{id}`: client-tenant rows are omitted from the lists, and the stream is refused with the challenge, until a crossing is active.

**Steward tags in a cluster.** The nodes of a cluster share the tags, so `GET`, `POST` and `DELETE /api/v1/stewards/{id}/tags` answer a caller that passes the access check with `500 INTERNAL_ERROR` when the node has an entry for the steward and the steward's recorded tenant cannot be read, or is another one when it is read again after the access check. No tag is shown or changed then. A single-node controller uses the tenant of its own entry when the recorded one cannot be read.

<a id="steward-status"></a>**`status` and `lost`.** A steward that is `lost` in its durable record and has had no contact with the answering controller node since is `lost` in every list, detail, count and selector: this list with and without `?q=`, `GET /api/v1/stewards/{id}`, the `unreachable` count of `GET /api/v1/fleet/health` and every other route that shows a steward's fleet status. This includes the node the steward was last connected to. Two times decide it, both controller times: the time the record became `lost`, and the time this node last received a registration, connection or heartbeat from the steward. `last_seen` is not one of them; for a steward this node served it can be the send time on the steward's clock. A steward whose record another node marked `lost` does not show `lost` here while its last contact with this node is later than that and no older than 60 seconds. A record becomes `lost` when its last heartbeat or connection, received by any controller node, is more than 60 seconds old. The node that last served the steward checks this when it stops hearing from it, and one node of the controller checks all active stewards every 30 seconds, starting 6 minutes after that node started. So a steward that goes silent while its controller node is down becomes `lost` too, and one that moves to another node within 60 seconds stays `active`. See [who writes `lost`](../architecture/controller-operating-model.md#who-writes-lost).

**`last_seen`** is the steward's last heartbeat or authenticated connection, in the list, in the detail and in every other route that returns it from the fleet. A controller node that has not heard from the steward for 60 seconds shows the last heartbeat in the durable record when that is later than its own; the record can be 30 seconds plus one heartbeat interval old while the steward keeps heartbeating. A change of status, such as becoming `lost`, does not move it. A steward that has never sent a heartbeat shows the time it registered, connected or stored its DNA.

<a id="never-connected"></a>**`never_connected`.** A steward joins in two steps: it registers over HTTPS, then it opens its control connection on the transport port. Commands and configuration use the control connection. A steward that did the first step and not the second has the object `never_connected` in every route that returns a steward: this list with and without `?q=`, `GET /api/v1/stewards/{id}` and `POST /api/v1/fleet/resolve`. Its `status` is `registered`, and its `connected_at` is the zero time `0001-01-01T00:00:00Z`.

| Field | Description |
|-------|-------------|
| `registered_at` | Time the steward registered |
| `waiting_seconds` | Seconds since then, by the controller's clock |
| `last_attempt_at` | Time of the last recorded report of a failed connection attempt, by the controller's clock. Absent when there is none |

`health_reasons` of such a steward holds one entry with the component `control_connection`: why the connection is not open. When the steward has reported a reason over HTTPS, the `message` is the controller's text for the code, followed by the address the steward dialled when that has at most 128 bytes and only the characters of a host and port.

| `code` | Meaning |
|--------|---------|
| `connection.unknown` | The steward has not reported a reason |
| `connection.address_unusable` | The address has no valid host and port, or is a wildcard such as `0.0.0.0` |
| `connection.name_lookup_failed` | The host name did not resolve |
| `connection.no_answer` | The attempt timed out: a firewall drops the port, or nothing listens on it. On Windows, an outbound rule of the device's own firewall usually gives this code and not `connection.blocked_on_device`, because Windows reports the send as successful |
| `connection.refused` | The device's operating system reported a refusal. Rare: the transport uses UDP, where a closed port usually gives `connection.no_answer` |
| `connection.network_unreachable` | The device has no route to the address |
| `connection.blocked_on_device` | The device's own operating system did not permit the connection |
| `connection.certificate_untrusted` | The device does not trust the certificate that answered |
| `connection.certificate_name` | The certificate that answered is for another name |
| `connection.certificate_expired` | The certificate that answered is outside its validity period |
| `connection.certificate_refused` | The controller refused the steward's certificate |
| `connection.identity_refused` | The controller refused the steward's identity |
| `connection.failed` | Any other failure |

The state comes from the steward's durable record, so every controller node gives the same answer. The state and the reason end when a controller node admits the steward's control connection; nobody has to clear them. A steward that connected before does not get it, also when it is `registered` again after a re-admission, or after a restore from `tampered`. A registration that waits for approval does not have it either: such a device is not registered yet (see `GET /api/v1/registration/pending`).

<a id="steward-list-defaults"></a>**Stewards left out by default.** A list with no `q` and no filter parameter (`os`, `platform`, `arch`, `status`, `hostname`, `tag`) leaves out **deregistered**, **quarantined** and **operator-hidden** stewards. Each `include_*` parameter adds its own kind; a steward of two kinds, for example hidden and quarantined, needs both parameters. This is the same for every caller, root-scoped or tenant-scoped, and `limit` and `offset` do not change it: `total` counts the stewards that the list returns over all pages. A hidden steward that is `tampered` is listed. A list with `q` or with a filter parameter leaves out none of the three: it returns every steward that matches, whatever its status, and ignores the `include_*` parameters.

**Authentication:** Required  
**Required permission:** `steward:list`

**Query parameters:**

| Parameter | Default | Description |
|-----------|---------|-------------|
| `q` | (none) | Selector string — see `features/controller/fleet/selector` |
| `status` | (none) | Return only the stewards with this status. See below |
| `limit` | (none) | Page size, 1 to 500. Without `limit` the whole list is returned |
| `offset` | 0 | Page offset. Needs `limit` |
| `include_hidden` | `false` | Set `true` to include operator-hidden stewards. Ignored with `q` or a filter parameter |
| `include_quarantined` | `false` | Set `true` to include quarantined stewards. Ignored with `q` or a filter parameter |
| `include_deregistered` | `false` | Set `true` to include deregistered stewards. Ignored with `q` or a filter parameter |

`status` compares with the `status` that the list shows, so a silent steward is returned for `lost` and not for `active` (see [`status` and `lost`](#steward-status)). It accepts `registered`, `active`, `lost`, `deregistered`, `archived`, `dormant`, `revoked`, `tampered` and `quarantined`. `online` is another name for `active` and `offline` another name for `lost`; a steward in any other status is in neither. `any` matches every status. Another value is refused with `400 INVALID_FILTER`. A hidden, quarantined or deregistered steward that has the requested status is returned without its `include_*` parameter. With `q`, `status` is ignored and not checked.

Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### GET /api/v1/stewards/{id}

Get information about a specific steward, including connection state and active sessions from the connection registry. `status` follows the same rule as the list, so a silent steward is `lost` in both (see [`status` and `lost`](#steward-status)).

**Authentication:** Required  
**Required permission:** `steward:read`; `compliance` holds a verdict only for a caller that also passes the permission check of `GET /api/v1/stewards/{id}/compliance/report` without a step-up

**Parameters:**

- `id` (path): Steward ID

**`compliance`** is always present in this answer and never in the steward list. It holds `status`, `resources_not_applied` and `resources_not_applied_omitted` with the values of the [compliance report](#compliance), or only `error`:

- `not_permitted`: the caller does not hold `steward:read-compliance`.
- `assurance_required`: the caller holds it, but does not meet its assurance requirement, for example one that the tenant raised. The compliance report refuses such a caller. When the required sign-in level is above the caller's, the answer is a step-up challenge (`401`), or a plain `403` for an API key, which cannot step up. When only user presence is missing, the answer is the `401` challenge with `presence="required"`, for an API key too, although it cannot answer that challenge.
- `unavailable`: the verdict cannot be determined, for example because a store cannot be read or does not answer within 5 seconds.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

A steward with a requested removal of its agent carries [`removal`](#remote-removal-of-the-agent), here and in the list. A deregistered steward keeps it.

#### GET /api/v1/stewards/{id}/dna

Get DNA information for a specific steward. Every controller node answers with the DNA that was stored last for the steward, also a node the steward has never connected to.

**Authentication:** Required  
**Required permission:** `steward:read-dna`

**Parameters:**

- `id` (path): Steward ID
- `attribute` (query, optional): return the value of this one attribute, as `{"value": "..."}`

| Status | Code | Meaning |
|---|---|---|
| 404 | `STEWARD_NOT_FOUND` | Steward unknown or outside the caller's tenant |
| 404 | `DNA_NOT_FOUND` | The steward is known and has no DNA yet |
| 500 | `INTERNAL_ERROR` | The stored DNA cannot be read; the answer is never older DNA instead |


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/stewards/{id}/auth/refresh

Refresh the mTLS credentials for a steward. Called when the steward's certificate approaches expiry.

**Authentication:** Required  
**Required permission:** `steward:auth-refresh`

**Parameters:**

- `id` (path): Steward ID

#### PATCH /api/v1/stewards/{id}/visibility

Set the operator-controlled visibility flag on a steward. Hidden stewards are excluded from the default list response and health tile counts, but their count is always surfaced in `GET /api/v1/fleet/health` as the non-suppressible `hidden` field.

**Reversible:** call again with `{"hidden": false}` to restore normal visibility.

**Authentication:** Required (web session or mTLS admin; API keys are rejected with `403`)  
**Required permission:** `steward:visibility` (`AssuranceBasic` minimum — API keys cannot hide stewards)  
**Audit:** emitted at `Medium` severity as `steward.visibility_changed`

**Parameters:**

- `id` (path): Steward ID

**Request body:**

```json
{ "hidden": true }
```

**Response:**

```json
{
  "id": "steward-001",
  "hidden": true
}
```

**Error responses:**

| Code | Condition |
|------|-----------|
| `400` | Malformed request body or invalid steward ID format |
| `403` | API key (machine-assurance) caller — use a web session |
| `404` | Steward not found, or steward belongs to a different tenant |
| `503` | Durable store unavailable |

#### GET /api/v1/stewards/{id}/connection

Get transport-level connection detail for a specific steward: whether it is currently streaming, when it connected, its remote network address, and the last-activity timestamp. Sourced from the live connection registry.

Returns `connected: false` (HTTP 200) for a known steward that is not currently streaming. Returns 404 for an unknown steward ID.

**Authentication:** Required  
**Required permission:** `steward:read`

**Parameters:**

- `id` (path): Steward ID

**Response (connected):**

```json
{
  "data": {
    "steward_id": "steward-001",
    "connected": true,
    "connected_at": "2026-01-12T10:29:00Z",
    "remote_addr": "198.51.100.42:54321",
    "last_activity": "2026-01-12T10:30:00Z"
  },
  "timestamp": "2026-01-12T10:30:05Z"
}
```

**Response (known but not connected):**

```json
{
  "data": {
    "steward_id": "steward-001",
    "connected": false
  },
  "timestamp": "2026-01-12T10:30:05Z"
}
```

#### GET /api/v1/stewards/connections/all

List all currently-connected stewards from the live connection registry, filtered to the authenticated caller's tenant. A root session subject to the tenant-crossing boundary sees only connections of root-tenant stewards and of tenants covered by an active crossing. Returns transport-level connection detail for each connected steward.

**Authentication:** Required  
**Required permission:** `steward:read`

**Response:**

```json
{
  "data": {
    "connections": [
      {
        "steward_id": "steward-001",
        "connected_at": "2026-01-12T10:29:00Z",
        "remote_addr": "198.51.100.42:54321",
        "last_activity": "2026-01-12T10:30:00Z"
      }
    ]
  },
  "timestamp": "2026-01-12T10:30:05Z"
}
```

### Fleet Health

#### GET /api/v1/fleet/health

Return tenant-scoped counts of stewards by health classification.

**Authentication:** Required  
**Required permission:** `steward:list`

**Degraded rule:** A steward with `status == "active"` whose last heartbeat arrived more than 5 minutes ago is counted as Degraded (`DegradedHeartbeatAge = 5m`, defined in `features/controller/api/handlers_fleet.go`).

**Classification:**

| Bucket | Condition |
|--------|-----------|
| `healthy` | `status == "active"` and last heartbeat, on any controller node, within 5 minutes |
| `degraded` | `status == "active"` and last heartbeat, on any controller node, older than 5 minutes: a silent steward whose record is not `lost` yet, for example just after a controller restart, because a controller node checks all stewards only when it has run for 6 minutes |
| `unreachable` | `status == "lost"`: lost in the durable record, which was silent for more than 60 seconds, with no contact on this node since (see [`status` and `lost`](#steward-status)) |
| `hidden` | `hidden == true` (excluded from healthy/degraded/unreachable buckets) |

Lifecycle terminal states (registered, deregistered, archived, dormant, revoked) are not counted in any bucket. Scoping includes the caller's full tenant subtree (caller plus all descendants).

For a root session subject to the tenant-crossing boundary, the four counters above cover only stewards the caller may read (root-tenant stewards and tenants covered by an active crossing). Client-tenant stewards without a crossing are summarised separately in an optional `walled_off` object, present only when such stewards exist and limited to the anonymized platform metrics of ADR-025 Amendment 6 (A6.1) — no host names or device identifiers:

```json
{
  "healthy": 1, "degraded": 0, "unreachable": 0, "hidden": 0,
  "walled_off": {
    "online": 1,
    "offline": 1,
    "platform": { "windows": 1, "linux": 0, "darwin": 1, "other": 0 },
    "versions": { "v2.0": 2 }
  }
}
```

The `hidden` field is **non-suppressible** — it is always present in the response regardless of query parameters. A non-zero value signals that concealment is in effect, so operators are never blind to hidden stewards even when the default list view excludes them.

**Response:**

```json
{
  "data": {
    "healthy": 42,
    "degraded": 3,
    "unreachable": 1,
    "hidden": 2
  },
  "timestamp": "2026-07-18T10:30:05Z"
}
```

### Configuration Management

#### GET /api/v1/stewards/{id}/config

Get configuration for a specific steward.

**Authentication:** Required  
**Required permission:** `steward:read-config`

**Tenant scope:** a scoped caller may read configuration only for a steward
within its own tenant subtree: a steward of the caller's own tenant or of a
descendant of it. A steward outside the subtree is rejected with
`404 STEWARD_NOT_FOUND`. A caller confined to the root tenant reads only that
tenant's own stewards: the root tenant's access does not extend to its
descendants (ADR-025), and the request is refused. Root/unscoped callers may
read any steward's configuration.

**Steward outside the live registry.** A steward that is not in the live registry of
the node that answers, for example one attached to another node, is served from
its durable record: the configuration is resolved for the tenant in the record,
and its role configs are selected by the stored DNA and the steward's tags. The read does not add the
steward to the live registry. The answer is `500 INTERNAL_ERROR`, never a
configuration that lacks a layer, in these cases:

- the record or the stored DNA cannot be read;
- the steward's tags cannot be read, and its tenant has a role config;
- no DNA attributes of the steward are stored, and its tenant has a cluster policy
  or a role config that selects by more than `id:` and does not exclude the
  steward by it;
- the node has no tag store, and a role config of the steward's tenant has a `tag:`
  or `dna.tags:` term and its other terms match the steward.

During the upgrade of a cluster to the revision that shares the steward tags, a
role config that selects by a tag can be missing from the answer; see
[Steward tags during the rollout](../operations/rolling-cluster-upgrade.md#steward-tags-during-the-rollout).

A steward that is in the live registry of the node but not connected to it, for
example one that the node loaded at its start, gets its role configs and cluster
policies by the stored DNA too. The answer is `500 INTERNAL_ERROR` when that DNA
cannot be read.

A steward ID that the controller has no record of is answered
`400 CONFIG_ERROR`.
`GET /api/v1/stewards/{id}/config/effective` and
`GET /api/v1/stewards/{id}/reboot-window` serve a steward from its durable record
the same way; their answers for an ID with no record are in their own sections.

**Parameters:**

- `id` (path): Steward ID
- `modules` (query, optional): Comma-separated list of module names to filter


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### PUT /api/v1/stewards/{id}/config

Update configuration for a specific steward.

**Authentication:** Required  
**Required permission:** `steward:write-config`

**Tenant scope:** the configuration is stored under the steward's own tenant
(the caller's own tenant only for a steward not yet known). A scoped caller may
write configuration only for a steward within its own tenant subtree; an
out-of-subtree steward is rejected with `404 STEWARD_NOT_FOUND` (not `403`, to
avoid disclosing that the steward exists in another tenant). Root callers retain
authority across tenants, subject to the tenant-crossing boundary (see
[Tenant Scope](#tenant-scope)). `GET /api/v1/stewards/{id}/config/effective`,
`DELETE /api/v1/stewards/{id}/config` and `POST /api/v1/stewards/{id}/config/validate`
resolve and authorize the steward's tenant the same way. When the recorded tenant of the
steward cannot be read, each of them answers `500 INTERNAL_ERROR` to every caller, and
nothing is stored, deleted or sent. So do `GET /api/v1/stewards/{id}/config` and the
`reboot-window` routes of a steward.

**Parameters:**

- `id` (path): Steward ID

**Request Body:** Same structure as the GET response `data` field.

**Launcher declaration:** `steward.upgrade.desired_launcher_version` and
`steward.upgrade.allow_launcher_downgrade` are written only through the
[launcher rollout routes](#launcher-rollout). This write keeps the declaration
stored on the steward's document: a body that leaves both fields out (or repeats
the stored values) is stored with the stored declaration carried forward, and a
body that sets either field to anything else is refused with `403`
`LAUNCHER_DECLARATION_MANAGED` and stores nothing. `GET /api/v1/stewards/{id}/config`
returns the effective configuration, so it can carry a declaration inherited from
a tenant: when nothing is declared on the steward's own document, a body that
repeats the effective declaration is accepted and the declaration is not stored on
the steward's document. The stored document is read and
written in one atomic update. `DELETE /api/v1/stewards/{id}/config` is refused
the same way while the document declares a launcher (halt the launcher rollout
first), and `POST /api/v1/roles` refuses a fragment that sets either field.
The effective declaration is read only from the steward's and its tenants'
documents in the controller's config store, which the launcher rollout routes
write; values in git-sourced documents, cluster-policies documents and role
fragments are ignored.

<a id="config-delivery-status"></a>
**Delivery:** the write records a `sync_config` delivery and sends it. The response
names it: `command_id`, `delivery_status` and, when there is one, `delivery_detail`.
`delivery_status` is normally `pending` at this moment, also when all is well: the
controller sent the sync and waits for the steward. Read
`GET /api/v1/commands/{command_id}` to follow it:

| `delivery_status` | `delivery_detail` | Meaning |
|---|---|---|
| `pending` | `sent_awaiting_steward` | Sent; the steward has not reported yet. Normal while it fetches and runs the configuration |
| `pending` | `steward_reported_failure` | The steward could not fetch, verify or read the configuration. The sync is sent again when it connects again |
| `pending` | `steward_not_connected` or empty | Not sent yet. It is sent when the steward connects |
| `pending` | `send_failed` | The send failed or its outcome is not known; the controller's log has the reason. It is sent again when the steward connects |
| `pending` | `covered_by_command:<command ID>` | The sync that was sent for a newer change also brings this one. It is settled with that command |
| `acknowledged` | | The steward fetched its configuration and ran it. Final. A resource that failed is reported in the steward's configuration status, not here |
| `rejected` | a reason code | The steward refused the command, or the controller ended the delivery. It is not sent again |

A sync that the steward did not confirm is sent again when it connects again, under a
command ID that is the `command_id` followed by `~` and eight hex digits. Every
`sync_config` delivery (config delete, launcher rollout, config push, tag and role
changes) follows these rules. A delivery recorded by an earlier controller version can
show `delivered`: sent, not confirmed.

#### DELETE /api/v1/stewards/{id}/config

Delete the steward's own configuration document.

**Authentication:** Required  
**Required permission:** `steward:delete-config`

Answers `204` and, as a configuration update does, records a `sync_config`
delivery for the steward and sends it; a steward that is not connected, or whose
connection had gone silent, receives it when it reconnects (see
[Delivery](#config-delivery-status)). The steward then pulls its configuration again: it applies
what its tenants still declare, and when no configuration is left at any level it
stops enforcing the deleted document (it no longer applies it on convergence,
stops its monitors and places no launcher it declared). Nothing already applied
on the host is reverted. A steward with no document answers `404
CONFIG_NOT_FOUND`; a document that declares a launcher is refused (see above).

#### GET /api/v1/stewards/{id}/config/effective

Get the effective (merged/inherited) configuration for a specific steward, resolving tenant hierarchy inheritance.

**Authentication:** Required  
**Required permission:** `steward:read-config`

**Tenant scope:** the same as `GET /api/v1/stewards/{id}/config`: a scoped
caller may read a steward of its own tenant or of a descendant of it, a
steward outside that subtree is rejected with `404 STEWARD_NOT_FOUND`, and a
caller confined to the root tenant reads only that tenant's own stewards. The
configuration is resolved against the steward's own tenant, whichever of these
callers asks. A steward ID that the controller has no record of resolves under
the caller's own tenant.

**Parameters:**

- `id` (path): Steward ID

#### GET /api/v1/stewards/{id}/reboot-window

Get the reboot window in effect for a specific steward, resolved from its
effective configuration, with its next occurrence and the schedule declared on
the steward itself.

**Authentication:** Required  
**Required permission:** `reboot_window:read`

**Tenant scope:** the same as `GET /api/v1/stewards/{id}/config`: a scoped
caller may read a steward of its own tenant or of a descendant of it, and a
caller confined to the root tenant reads only that tenant's own stewards. A
steward outside the caller's subtree, or one that the controller has no record
of, is rejected with `404 STEWARD_NOT_FOUND`.

**Parameters:**

- `id` (path): Steward ID

#### GET /api/v1/tenants/{tenant_id}/reboot-window

Get the reboot window in effect for a tenant, resolved from the configuration of
the tenant and the tenants above it, with its next occurrence and the schedule
declared on the tenant itself.

**Authentication:** Required  
**Required permission:** `reboot_window:read`

**Tenant scope:** a scoped caller may read its own tenant and every descendant of
it, and gets the same answer as a caller of the target tenant. A tenant outside
the caller's subtree, a tenant above the caller's own included, is refused with
`403 CROSS_TENANT_ACCESS_DENIED`. The request of a caller confined to the root
tenant is refused for every other tenant, with `500 INTERNAL_ERROR`: the root
tenant's access does not extend to its descendants (ADR-025). A root caller
subject to the boundary needs an active crossing for a tenant below root (see
[Tenant Scope](#tenant-scope)).

**Parameters:**

- `tenant_id` (path): Tenant ID

#### POST /api/v1/stewards/{id}/config/validate

Validate configuration for a steward without applying it.

**Authentication:** Required  
**Required permission:** `steward:validate-config`

**Tenant scope:** a scoped caller may validate configuration only for a steward
within its own tenant subtree. An out-of-subtree steward is rejected with
`404 STEWARD_NOT_FOUND`. A steward ID that the controller has no record of is
validated for the caller's own tenant. Root callers may validate for any steward,
subject to the tenant-crossing boundary (see [Tenant Scope](#tenant-scope)).

**Parameters:**

- `id` (path): Steward ID


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/config/push

Trigger an immediate fan-out of a configuration version to the stewards matched by `selector` within the configuration's tenant. Returns `202 Accepted` once the controller has tried to notify the matched stewards; it means that the push was accepted, not that every steward received it. Any controller node accepts the request.

The response reports the stewards whose unread DNA or tags left them out: see [Stewards a selector could not decide](#undecided-stewards).

A `selector` field is **required** — there is no implicit "all" default. Use the literal string `"all"` to target every steward in `tenant_id`'s fleet; a deregistered or revoked steward is never a target and gets no delivery record (see [Targets of an action](#action-targets)). The fan-out is always scoped to `tenant_id` and the tenants below it: an admin pushing a tenant-A-labelled config with `"all"` reaches only stewards in tenant A's subtree, never other tenants'.

A root caller subject to the tenant-crossing boundary also needs an active crossing for the tenant of each matched steward, whatever `tenant_id` the configuration carries (see [Tenant Scope](#tenant-scope)). When one matched steward needs a crossing the caller does not have, the whole push is refused with the tenant-crossing challenge: nothing is recorded and nothing is sent to any steward.

Each entry of `deliveries` names the steward, its `command_id` and the delivery `status`, normally `pending` until the steward confirms (see [Delivery](#config-delivery-status)).

A delivery that was not made during the request, or that the steward did not confirm, can be made later: when the steward connects, or when a controller starts and resumes an interrupted push. For the push of a root caller subject to the boundary, a later delivery to a tenant below root needs a crossing that admits the caller and is active for the steward's tenant at that time. When a steward connects and its pending delivery may not be sent, `GET /api/v1/commands/{id}` shows `delivery_status` `rejected` with one of these values in `delivery_detail`, and the delivery is not sent at a later connect. It may have been sent once before, without a confirmation from the steward. Push the configuration again.

| `delivery_detail` | Meaning |
|---|---|
| `push_crossing_not_active` | No crossing that admits the caller was active for the steward's tenant |
| `push_origin_unknown_push_again` | The controller has no record of whether the caller was subject to the boundary. This does not depend on a crossing, and it can also end a delivery of a tenant-scoped caller's push |

The later delivery of a push that is recorded as made by a tenant-scoped caller needs no crossing.

**Authentication:** Required  
**Required permission:** `config:push`

**Request Body:**

```json
{
  "selector": "all",
  "config_id": "cfg-001",
  "version": "1.2.3",
  "tenant_id": "default"
}
```

`selector` supports the full fleet selector grammar (same as `POST /api/v1/fleet/resolve` and `POST /api/v1/jobs`): `id:`, `name:`, `os:`, `platform:`, `arch:`, `tag:`, `dna.<key>:`. Empty selector → 400. Unknown selector key → 400. [A term that takes one value](../administration/cli-selectors.md#grammar) given more than once → 400. A leading tenant path must name `tenant_id` or a tenant below it; the forms a tenant path may take and how it is refused are in [Tenant-path scoping](../administration/cli-selectors.md#tenant-path-scoping).

**Error responses:**

| Status | Condition |
|--------|-----------|
| `400` | Missing or empty `selector`, invalid selector expression, missing required config fields |
| `401` | No valid authentication |
| `401` | Tenant-crossing challenge (see [Tenant Scope](#tenant-scope)): a root caller without a crossing for `tenant_id`, for the tenant a selector's path is judged on (see [Tenant-path scoping](../administration/cli-selectors.md#tenant-path-scoping)), or for the tenant of a matched steward. A caller admitted to `tenant_id` gets `403` for a path outside its subtree |
| `403` | Tenant-scoped caller submitted a `tenant_id` different from their own, or the selector's tenant path does not name `tenant_id` or a tenant below it (whatever crossing a root caller holds on the tenant it names) |
| `404` | `STEWARD_NOT_FOUND`: the controller could not confirm that the tenant of a matched steward is one the caller may reach |
| `500` | The fleet could not be searched, or the records that hold the stewards' tenants could not be read; nothing is recorded or sent |
| `503` | The tenant hierarchy could not be read for the selector's tenant path |

**Response (202 Accepted):**

```json
{
  "push_id": "push-1705051800000000000",
  "status": "accepted",
  "queued_at": "2025-01-12T10:30:00Z"
}
```

Use `GET /api/v1/config/push/{push_id}` to poll delivery status after receiving the 202.

> Writing configuration through the ConfigStore triggers distribution to the affected stewards (save=deploy; see `features/controller/push` `Fanout`). This endpoint is the explicit re-sync for a targeted set of stewards.

#### GET /api/v1/config/push/{id}

Retrieve the status of a single push operation by its `push_id` (returned in the `202` response from `POST /api/v1/config/push`).

A root caller subject to the tenant-crossing boundary receives the tenant-crossing challenge for a push owned by a client tenant, and the push once it holds an active grant or break-glass crossing (see [Tenant Scope](#tenant-scope)).

**Authentication:** Required  
**Required permission:** `config:push`

**Parameters:**

- `id` (path): The `push_id` from the `POST /api/v1/config/push` response.

**Tenant isolation:** Callers may only read push records owned by their own tenant. A push ID that exists but belongs to a different tenant returns `404` (not `403`) to avoid disclosing cross-tenant push existence. Admin (mTLS) callers may read any push record.

**Error responses:**

| Status | Condition |
|--------|-----------|
| `401` | No valid authentication |
| `404` | Push ID not found, or owned by a different tenant |
| `503` | Push store not configured |

**Response (200 OK):**

```json
{
  "push_id": "push-1705051800000000000",
  "config_id": "cfg-001",
  "tenant_id": "default",
  "version": "1.2.3",
  "status": "completed",
  "initiated_by": "",
  "created_at": "2025-01-12T10:30:00Z",
  "updated_at": "2025-01-12T10:30:05Z"
}
```

`status` values: `pending`, `in_progress`, `completed`, `failed`.


##### Operational record reads and the root crossing rule

What was run against a client tenant's endpoints, and with what output, is that tenant's business data. A root caller subject to the tenant-crossing boundary reads a client tenant's command, config push, batch job, run, rollout and upgrade records only under an active grant or break-glass crossing for the owning tenant:

- **Lists** (`GET /api/v1/jobs`, `GET /api/v1/runs`, `GET /api/v1/stewards/{id}/pending-deliveries`) return only records owned by the root tenant plus tenants covered by a crossing. Records of other tenants are omitted silently; `limit` and `offset` count only the records the caller may read.
- **By-ID reads** (`GET /api/v1/commands/{id}`, `GET /api/v1/config/push/{id}`, `GET /api/v1/jobs/{id}`, `GET /api/v1/runs/{run_id}`, `GET /api/v1/runs/{run_id}/jobs`, `GET /api/v1/rollout/{rollout_id}`, `GET /api/v1/stewards/upgrade/{upgrade_id}`) of a client tenant's record return `401` with the tenant-crossing challenge. An unknown ID is still `404`.
- A run that fanned out across tenants lists, in `GET /api/v1/runs/{run_id}/jobs`, only the per-target rows whose steward is in a tenant the caller can read. A row whose steward's tenant cannot be resolved is omitted.

With an active crossing the same requests succeed as before. Tenant-scoped callers and unrestricted certificate administrators are unchanged.

### Script Publication

Two routes add one immutable script version to the caller's tenant script library. This is how a library script comes to exist on the controller; a version published here can be listed with `GET /api/v1/scripts` and, once the content-approval evaluator and the library mode allow it, run.

#### POST /api/v1/scripts

Publishes a version; the script id is `metadata.id`. The script is created when it has no version yet and gains a version otherwise.

**Required permission:** `script:publish`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="script:publish"` in the challenge.

#### POST /api/v1/scripts/{id}/versions

Publishes a version; the script id is the path `{id}`. When `metadata.id` is present and differs from `{id}`, the request is refused with `400` `ID_MISMATCH`; when it is empty, the path id is used. This is the route clients use, because it needs no read first.

CLI: `cfg script publish <file> --id <id> --version <v> --shell <shell> --platform <platform>` ([flags](../administration/workflows.md#publishing-a-script-version)).

**Authentication:** Required, human channels only: a web session cookie, a `cfg` session bearer or an mTLS channel. An API key or an automation grant principal is refused with `403`.  
**Required permission:** `script:publish` (the implicit administrator holds it; no default role holds it, and any other account holds it only when an operator grants it explicitly)  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="script:publish"` in the challenge. The token is bound to the exact
request body.

**Tenant:** the caller's own tenant only. A caller with no tenant is refused with `403` `NO_TENANT_SCOPE`. A root-scoped caller publishes into the root tenant's own library only; publishing into a tenant below root is not supported. A `tenant_id` field in the body is an unknown field (`400` `INVALID_REQUEST`), and a `tenant` or `tenant_id` query parameter is refused with `400` `INVALID_REQUEST`.

**Request body:**

```json
{
  "metadata": {
    "id": "disk-cleanup",
    "name": "Disk cleanup",
    "version": "1.2.0",
    "platform": ["windows"],
    "shell": "powershell",
    "description": "Removes temporary files",
    "tags": ["maintenance"],
    "parameters": [{"name": "MinAgeDays", "type": "int", "required": false}],
    "idempotent": true,
    "timeout": "10m"
  },
  "content": "# cfgms-preapproved: automation\nGet-ChildItem ...",
  "signature": {
    "algorithm": "ecdsa-sha256",
    "signature": "<base64>",
    "public_key": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
  }
}
```

- `metadata` fields: `id` (required on `POST /api/v1/scripts`), `name`, `version`, `platform` (one or more of `windows`, `linux`, `darwin`) and `shell` are required; `description`, `author`, `tags`, `category`, `parameters`, `idempotent` and `timeout` are optional. A parameter has `name`, `type`, `required`, and optionally `description`, `default`, `allowed_values` and `dna_path`.
- `content` is the script text. The controller computes the content hash; a hash sent by the caller is an unknown field.
- `signature` is optional: the detached signature produced by `cfg script sign` over the content bytes. `algorithm` is one of `rsa-sha256`, `rsa-sha512`, `ecdsa-sha256` or `ecdsa-sha384`; `signature` is base64 (standard or URL-safe); `public_key` is PEM.

**Validation.** Unknown JSON fields and data after the JSON object are refused with `400` `INVALID_REQUEST`. The body is limited to 8 MiB (`413` `REQUEST_TOO_LARGE`) and `content` to 1 MiB. `id` matches `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$` and is not a reserved device name (`CON`, `NUL`, `COM1` and the like). `version` is a canonical semantic version without a `v` prefix or build metadata. `shell` is one of `bash`, `zsh`, `sh`, `python`, `python3`, `powershell`, `pwsh` or `cmd`. `timeout`, when set, is a Go duration greater than 0 and at most 24h. At most 64 parameters; parameter names match `^[A-Za-z_][A-Za-z0-9_]{0,255}$` and are unique ignoring case. Text fields carry no control characters (a description may contain newlines and tabs). The metadata as a whole is at most 64 KiB, `public_key` at most 16 KiB and `signature` at most 8 KiB. A misspelled `cfgms-` header directive in the content is refused. A failed check is `400` `INVALID_SCRIPT` (or `INVALID_SIGNATURE` for the signature) with a bounded reason that names the field and never echoes content.

**Signature.** A supplied signature is verified against its own `public_key` only. Whether that key is trusted is not checked at publish: the content-approval evaluator decides under the library mode, and the steward verifies the signature against its own trusted keys when the script runs. A script with no signature can be published.

**Versions.** A version is immutable. Publishing a version that already exists with identical content, metadata and signature is a no-op. Any difference, including adding a signature to a stored unsigned version, is `409` `VERSION_EXISTS`; publish a new version instead. A lower version can be added after a higher one; the library's `latest` pointer only moves forward.

**Publishing approves nothing.** Whether a published version may run under an automation grant is decided as before by the content-approval evaluator and the library mode (`signed`, `approve` or `comment`); see [Automation Grants and Approvals](#automation-grants-and-approvals). Pre-approval is a separate action. The response carries `approval_hash`, the hash a later approval names. In `comment` library mode a version whose content carries the pre-approval header declaration is pre-approved by the declaration alone, so publishing it makes it runnable under a grant ([residual risk (c)](../security/automation-grants.md#c-comment-mode-makes-repository-write-access-equal-to-system-execution-through-automation)).

**Publishing records the publisher.** A publish by a person (an account-bound session; an admin certificate has no account) also writes a publication record naming the person, the tenant, the script id, the version and its approval hash, after the `script.publish` event and the version store; an identical re-publish (`200`, `"created": false`) writes it again and names the latest publisher. The record is what lets a person [run the version now](#run-now-of-a-library-script) while the publisher's account exists, or the controller holds the deleted-account record of a deleted publisher, and until what the publisher set up is revoked (a person deleted with no such record leaves nothing that stands); the publisher being disabled or no longer holding `script:publish` does not stop it. If the record cannot be written the response is `500` `PUBLISH_INCOMPLETE` and the version, which is stored, does not run now until it is published again. Without the store that keeps the record the routes answer `503` `SERVICE_UNAVAILABLE` and nothing is stored. Only the controller writes the record; git sync never does, so a version received by sync does not run now until a person publishes or approves it with a tap.

**Audit.** A new version stores the high-severity audit event `script.publish` (result `success`, details `id`, `version`, `content_hash`, `signed`, `actor`) in the audit store before anything is stored. If the event cannot be stored the response is `500` `AUDIT_UNAVAILABLE` and nothing is stored. A follow-up `script.publish` event, written after that first event, always carries the detail `outcome`:

- Result `failure` with `outcome` set to the response status: this request stored nothing (the version write failed and the controller found nothing stored, or another node stored a different version under the same number first and the response is `409`).
- Result `success` with `outcome` `already_stored`: a concurrent identical publish stored the version after this request's first event; the response is `200` with `"created": false`, or `500` `PUBLISH_INCOMPLETE` when the publish then fails after the store.

A version write that returned an error but did land is found by reading the version back: the publish completes like any new version (`201`, `"created": true`, no follow-up event). When the controller cannot tell whether the version write landed, the response is `500` `PUBLISH_OUTCOME_UNKNOWN` and no follow-up event is written; repeat the identical publish to settle it, which answers `201` when nothing was stored and `200` with `"created": false` when the version was stored.

A failure after this request stored the version (moving `latest` or reading the stored version back) writes no follow-up event, because the first event is true; the response is `500` `PUBLISH_INCOMPLETE` and `latest` may not have moved. Repeat the identical publish to finish: it answers `200` with `"created": false` and moves `latest` when the version is the highest. A re-publish of a version that was already stored before the request writes no event. Follow-up events are best effort. The library is the record of whether a version exists: check a lone success event against it.

**Responses:**

| Status | Meaning |
|---|---|
| `201` | New version stored. `{"data": {"script_id", "version", "content_hash", "approval_hash", "created": true}}` |
| `200` | Identical version already stored; same body with `"created": false`. No audit event, except the `already_stored` follow-up when a concurrent identical publish stored it after this request's first event |
| `400` | `INVALID_REQUEST`, `ID_MISMATCH`, `INVALID_SCRIPT` or `INVALID_SIGNATURE` |
| `401` | Presence token missing or not bound to this request (step-up challenge naming `script:publish`) |
| `403` | Missing permission, non-human channel, or `NO_TENANT_SCOPE` |
| `409` | `VERSION_EXISTS` |
| `413` | `REQUEST_TOO_LARGE` |
| `500` | `AUDIT_UNAVAILABLE` (nothing stored), `PUBLISH_INCOMPLETE` (the version is stored, `latest` may not have moved; repeat the identical publish to finish), `PUBLISH_OUTCOME_UNKNOWN` (the controller cannot tell whether the version was stored; repeat the identical publish to settle it) or `INTERNAL_ERROR` |
| `503` | The controller has no script library that can publish, or its store cannot make the write atomic across controller nodes |

### Script Version Permissions

Each script version carries a permission list: existing permission ids from the RBAC registry (API actions and steward actions); it adds no new permissions. A run reaches the API only through the steward relay, and the relay serves exactly the run's scope, decided from the pinned versions' lists each time its command is dispatched: a library script runs only as a workflow script step, which gets (script version items ∩ workflow version items) ∪ the script basic set, so the workflow version's list must carry the script's items; a queue entry that is not a workflow step (only one stored by a controller before the upgrade) gets the script basic set, and an unpinned one no scope. A workflow a script starts through the relay carries the origin of the run whose grant it serves and stops when that origin is revoked. There is no never list for a run: each item on a list was added by a signed-in account, a person's or an agent's, that held it and gave a presence tap for that edit, so the relay does not refuse a listed item for an assurance floor or a tenant's presence override. An edit is checked for what it adds only, so a later editor may keep an item without holding it, and the account recorded as the last to set the list need not hold all of it. An unknown id is dropped and anything not listed is `403`. The relay serves a run only while its origin is live (the person, key, trigger or automation grant that started it; see [When a run's access ends](../architecture/controller-operating-model.md#script-api-relay)): every call after a revocation is `403`, and a call whose origin cannot be checked is `503`.

The effective list of a version is the person-set items, when a record exists and is bound to the version's current approval hash, together with the script basic set. Otherwise it is the basic set alone and the state is `received`: the version came from git sync, share-down or import, was never edited, or changed after its list was set. The basic set holds no API permission today, because running a script on the endpoint needs none. The record is stored per version in the owner tenant's config store; only the `PUT` route writes it. Library sync, share-down and import never do, and a git sync binding may not name the `content-permissions-` namespaces. A stored entry the route did not write (another source, or a key that is not exactly the version's) is not a person-set list: the version reads as `received` and the controller logs a warning. A record the route wrote that cannot be decoded fails closed: `GET` answers `500` `INTERNAL_ERROR`, a person's run of that version is refused, and a queued run of it ends `not_delivered` when it is dispatched.

**Required permission:** `script:admin` at strong assurance, on both routes.

#### GET /api/v1/scripts and GET /api/v1/scripts/{id}

Read the caller's tenant script library: the list, and one script. Both resolve the library of the tenant the caller acts in and nothing else; another tenant's library is never visible, and a script of it answers `404`.

**Required permission:** `script:admin` or `workflow:execute`, at strong assurance, no tap. Neither permission answers `403` `INSUFFICIENT_PERMISSIONS`.

- A caller with `script:admin` gets the library entry as before: the script metadata (and, for one script, its content, hash and signature).
- A caller that holds `workflow:execute` and not `script:admin` gets the **run-pick view**, only what a person needs to pick a script and fill in a run now: `run_pick` (always `true`), `id`, `name`, `description`, `shell`, `version` (the current version) and `parameters`, each with `name`, `type`, `required`, `description` and `allowed_values`. It carries no script content, no hash or signature, no author, tags, platform or timestamps, no parameter default or DNA binding, no privilege setting and no permission list of a version. Whether a version runs now is the answer of [`GET .../run-workflow`](#get-apiv1scriptsidversionsversionrun-workflow), which a version that no person published with a tap answers `unpublished`.

Every write under `/api/v1/scripts` stays `script:admin` (or `script:publish` to publish).

#### GET /api/v1/scripts/{id}

Returns the latest version of one script from the library of the tenant the caller acts in. Inherited scripts are not read here.

**Required permission:** `script:admin` at strong assurance, no presence tap; a caller with `workflow:execute` and not `script:admin` gets the run-pick view ([the library reads](#get-apiv1scripts-and-get-apiv1scriptsid)).

An id that holds a character other than a letter, a digit, `-` or `_`, or is longer than 4096 characters, is refused with `400` `VALIDATION_ERROR` before the handler runs. A script the library does not hold answers `404`, and so does an id that cannot name a stored script (a reserved device name such as `CON`, or an id of 244 to 4096 characters), which is refused before the library is read. A library that could not be read (the store failed, or the stored record of the script does not parse or fails its integrity check) answers `503` with a generic message; the response carries nothing of the cause.

| Status | Code | Meaning |
|---|---|---|
| 400 | `VALIDATION_ERROR` | The id holds a character other than a letter, a digit, `-` or `_`, or is longer than 4096 characters |
| 400 | `TENANT_REQUIRED` | The caller acts in no tenant |
| 401 | | Not authenticated |
| 403 | `INSUFFICIENT_PERMISSIONS` | Neither `script:admin` nor `workflow:execute` |
| 404 | `NOT_FOUND` | The script is not in the caller tenant's library, or the id cannot name a stored script |
| 503 | `SERVICE_UNAVAILABLE` | No script library is configured, or the library could not be read |

#### GET /api/v1/scripts/{id}/versions/{version}/permissions

Reads the list of one version. No presence tap. The version is resolved from the caller's tenant library, then its ancestors; the nearest library holding the script id wins.

`200 OK`:

```json
{
  "data": {
    "script_id": "disk-cleanup",
    "version": "1.2.0",
    "state": "edited",
    "items": ["steward:read-scripts"],
    "basic_set": [],
    "effective": ["steward:read-scripts"],
    "set_by": "alice",
    "set_at": "2026-12-01T10:00:00Z",
    "revision": 3,
    "approval_hash": "<hash>"
  }
}
```

`state` is `edited` or `received`. `set_by` and `set_at` appear only for state `edited` and only when the version is in the caller's own library. `revision` is the stored record's revision (0 when none). `approval_hash` is the version's current approval hash.

| Status | Code | Meaning |
|---|---|---|
| 401 | | Not authenticated |
| 403 | `INSUFFICIENT_PERMISSIONS` | Missing `script:admin` |
| 403 | `NO_TENANT_SCOPE` | The caller has no tenant |
| 404 | `NOT_FOUND` | Unknown script or version |
| 500 | `INTERNAL_ERROR` | The stored list of the version is damaged |
| 503 | `SERVICE_UNAVAILABLE` | The library or the list cannot be read |

#### PUT /api/v1/scripts/{id}/versions/{version}/permissions

Replaces the list of one version.

**Authentication:** Required, a person only: a web session, a `cfg` session bearer or an mTLS admin certificate. An API key, a relay or a grant principal is refused with `403` `INSUFFICIENT_PERMISSIONS`.  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="script:admin"` in the challenge. `GET /api/v1/scripts`,
`GET /api/v1/scripts/{id}` and `GET /api/v1/scripts/{id}/versions/{version}/permissions`
share the permission but take no tap.

```json
{"items": ["steward:read-scripts"], "approval_hash": "<hash>", "revision": 3}
```

`items` is the new list (an empty list is allowed; items are stored sorted and de-duplicated). `approval_hash` is required and must be the one `GET` returned. `revision` is the revision `GET` returned, 0 when there is no record. Unknown fields are refused. The version must be in the caller's own tenant library; a version shared down from an ancestor answers `404`.

Checks run in this order. The approval hash must be the version's current one. Every id must be a known permission. Then, under a compare-and-set of the stored record, the revision must match, and the editor must hold every item added relative to the items currently approved on that version (the stored list when it is bound to the current approval hash, otherwise none). Items already approved may stay, so an editor who lacks them can still narrow or keep the list. There is no never-list check at this step.

`200 OK` carries the same body as `GET`, with state `edited` and the revision incremented.

Every edit by an authenticated caller with a tenant is recorded as audit action `content_permissions.set`: an accepted edit with result `success`, and every refusal below (`400`, `403`, `404`, `409`, `422`, `503`) with result `denied` and its code. An accepted event is stored once, before the change. A write that fails after it is followed by a second event: `denied` with `PERMISSIONS_CHANGED` when another edit won the race, or `error` with `STORE_FAILED`, so a `success` event stands alone only for a stored list. Each event is stored before the answer; when it cannot be stored the answer is `500` `AUDIT_UNAVAILABLE` and nothing changes. The event lists at most 64 items and the item count.

| Status | Code | Meaning |
|---|---|---|
| 400 | `INVALID_REQUEST` | Invalid JSON or an unknown field |
| 400 | `MISSING_FIELDS` | `approval_hash` is missing |
| 401 | | Presence token missing or not bound to this request |
| 403 | `INSUFFICIENT_PERMISSIONS` | Missing `script:admin`, a caller that is not a person, or an added item the editor does not hold (the message names the item) |
| 403 | `NO_TENANT_SCOPE` | The caller has no tenant |
| 404 | `NOT_FOUND` | Unknown version, or a version owned by an ancestor tenant |
| 409 | `VERSION_CHANGED` | `approval_hash` is not the version's current one |
| 409 | `PERMISSIONS_CHANGED` | `revision` does not match the stored record |
| 422 | `PERMISSIONS_NOT_SETTABLE` | An id is not a known permission |
| 500 | `AUDIT_UNAVAILABLE` | The audit event could not be stored; nothing changed |
| 500 | `STORE_FAILED` | The list could not be stored (or the stored list is damaged); nothing changed |
| 503 | `SERVICE_UNAVAILABLE` | The library or the list cannot be read |

CLI: `cfg script permissions show <id> --version <v>` and `cfg script permissions set <id> --version <v> (--item <perm> [--item ...] | --none)`. `set` reads the version first and sends its approval hash and revision, and needs a presence check.

### Signed Action Envelope

Steward-action endpoints accept an operator-signed envelope instead of trusting the
caller's session alone. The operator signs `operatorpayload.Envelope` with `shell` set to
`steward-action`, `content` set to the canonical action JSON (`verb`, `target_kind`,
`target_name`, `parameters`), `targets` set to exactly the one steward ID the request
addresses, a single-use `nonce`, and an `expires_at`.

The proof carries one credential block, never both:

- **X.509** (`algorithm`, `value`, `public_key`): the signature is over the canonical
  envelope bytes. The certificate must chain to the controller CA, carry the
  payload-signing marker, and not be revoked. It must also be bound to the authenticated
  caller: the account ID in its account-binding extension (not its `CommonName`) must equal
  the caller's account ID, and that account must be enabled and hold
  `operator-payload:sign`, re-checked on every request. A certificate with no binding, and
  a caller that is not account-bound (the bootstrap mTLS admin, an API key, an unbound CLI
  session), are refused. The credential identifier recorded is the certificate serial.
  Every X.509 failure is answered with the generic `invalid operator signature` /
  `INVALID_SIGNATURE`; the detail is logged and, for a binding or grant failure, recorded
  in a denied audit entry carrying the caller's ID and the certificate serial.
- **WebAuthn** (`authenticator_data`, `client_data_json`, `signature`, `credential_id`):
  the raw assertion returned by `POST /api/v1/operator-payload/sign/finish`. The credential
  must be registered to the authenticated caller, and its account must hold
  `operator-payload:sign`. Verification at the API does not re-check or advance the sign
  count, which `sign/finish` has already done.

An envelope whose `expires_at` is past, or more than 5 minutes ahead, is refused, as is one
whose signed `targets` are not exactly the addressed steward (a
[removal from many stewards](#post-apiv1stewardsremovals) signs all of them). A refused envelope returns
`invalid operator signature` with no further detail.

The controller forwards the signed envelope to the steward unchanged and never re-signs or
strips it. For a WebAuthn proof it also attaches `webauthn_manifest`, a CA-signed roster of
the credentials authorized for that steward's tenant, so the steward can verify the
assertion independently. Nonce single-use is enforced by the steward. For a
[removal of the agent](#remote-removal-of-the-agent) the controller enforces it, and a locked steward as well
(`409 REMOVAL_SIGNATURE_NONCE_USED`).

### Steward Identity Clones

Operator endpoints for a steward identity that appears on two machines (ADR-034 §5). Detection and refusal are automatic; these endpoints are how the operator acts on a detected copy. Split and removal of a queued copy use `POST /api/v1/registration/{id}/approve` and `/deny`.

#### GET /api/v1/stewards/identity-clones

Permission `steward:read`, tenant-scoped (a tenant outside the caller's scope is omitted, and a root caller subject to the tenant-crossing boundary sees only tenants it has a crossing for). Returns, per steward ID, the detection evidence from the `steward_identity_conflict_detected` and `steward_provenance_divergence` audit events and every queued pending registration whose `clone_of` equals that steward ID. Nothing is stored for this view.

```json
{"data": {"clones": [{
  "steward_id": "steward-1", "tenant_id": "acme-corp",
  "first_detected": "2026-10-01T10:00:00Z", "last_detected": "2026-10-01T11:00:00Z",
  "detection_count": 2,
  "existing_peer": "192.0.2.10:5000", "other_peer": "192.0.2.20:6000",
  "serials": ["1001", "1002"],
  "divergent_fields": ["hostname", "machine_id"],
  "queued_copies": [{"pending_id": "pending-9", "hostname": "copy-host", "source_ip": "10.0.0.9", "registered_at": "2026-10-01T10:05:00Z"}]
}]}}
```

`divergent_fields` are provenance field **names**; values are never returned. A steward with a queued copy but no recorded detection event is listed with `detection_count` 0.

#### POST /api/v1/stewards/{id}/credentials/rotate

Permission `steward:rotate-credentials`, **AssuranceStrong**. Revokes the certificates of the steward ([below](#revoking-a-stewards-certificates)) and sets the record to `archived`, so the next refresh is queued for approval regardless of policy; only a steward that is locked meanwhile renews by the refresh policy of the tenant, and stays locked. Returns `{"id", "status": "archived", "revoked_serials", "previously_revoked_serials", "current_certificate", "next_step"}` and records the high-severity security audit event `steward_credentials_rotated` with the same three certificate fields. Repeating it on an archived steward succeeds. `404` for an unknown steward or one outside the caller's tenant scope; `409` for a revoked, deregistered or locked steward. When the revocation fails, `409` `STEWARD_CERTIFICATES_NOT_FOUND` included, the record gets its status back, unless another request changed the status meanwhile. The message says so when a store failed, or when another rotation of the steward has started or succeeded since and decides the status. `409` `STEWARD_NOT_ACTIVE` when another request changed the steward meanwhile.

#### POST /api/v1/stewards/{id}/identity/move

Permission `steward:move-identity`, **AssuranceStrong**. Request body `{"pending_id": "..."}`. The pending registration must be in the steward's tenant, have `clone_of` equal to `{id}`, and be `pending`; otherwise `404` (a pending ID from another tenant or without `clone_of` is indistinguishable from an unknown one) or `409` (not pending). The steward record is rebound to the queued machine's device identity (`409` `DEVICE_ID_CONFLICT` if another live steward in the tenant holds it; nothing changes), its provenance baseline is cleared, the queued entry is pointed at the original steward ID, the certificates of that ID are revoked ([below](#revoking-a-stewards-certificates)), and the entry is approved. The queued machine claims under the original steward ID. Returns `{"id", "pending_id", "status", "next_step"}` with the three certificate fields. Audit event `steward_identity_moved` (high). A [repair](../architecture/controller-operating-model.md#restore-repair-and-ban) is the only other way a steward's device identity changes.

The entry is approved also when the revocation fails. With the entry approved, the identity is moved, and the answer reports the failed revocation: `409` `STEWARD_CERTIFICATES_NOT_FOUND` when the current certificate is not known, otherwise `500`. `credentials/rotate` then finishes the revocation; after the `409`, run it when the previous machine has connected again, because that connection records its certificate. When the queued entry cannot be pointed at the original steward ID or cannot be approved (`409` `PENDING_CONFLICT` or `500`), the controller binds the record to the previous device again, and the identity is not moved unless that fails too. In the first case no certificate is revoked; in the second, certificates that were revoked stay revoked. The message says whether the identity was moved back, whether the revocation ran and succeeded, and what could not be undone. Repeat the move only when `GET /api/v1/registration/pending` lists the entry with a `steward_id` other than `{id}`. Otherwise deny the entry and call `credentials/rotate`; the steps are in the [runbook](../runbooks/steward-identity-clone.md#move).

**Link of a locked copy.** When the queued entry belongs to a copy that was admitted locked, the request links the copy back to `{id}`: it revokes the certificates of the copy and then those of `{id}`, and `status` is `linked`. The certificate fields of the answer are those of `{id}`. A failed revocation of either stops the link at that step, and the request can be repeated. When the current certificate of `{id}` is not known, the link stops before it changes the copy. A repeated request that has only its last step left revokes nothing; its answer has empty lists and no `current_certificate`.

#### Ban of a locked steward

The route, its permission and its audit event are in the [controller operating model](../architecture/controller-operating-model.md#restore-repair-and-ban). It needs **AssuranceStrong** and takes an optional body `{"reason": "..."}`. The record becomes `revoked`, its certificates are revoked ([below](#revoking-a-stewards-certificates)) and its control stream is closed. Returns `{"id", "status": "revoked", "note"}` with the three certificate fields. `409` without a change when the steward is not locked. On `409` `STEWARD_CERTIFICATES_NOT_FOUND` the ban is in force, because the status refuses the steward on its own, and the audit event is recorded as a `failure`. After any other failed revocation the steward is locked again and the ban can be repeated; the message says so when the record stays `revoked`.

#### Revoking a steward's certificates

Rotate, move, link, ban and the completion of a repair revoke in the same way, and the result holds for the whole cluster, whichever node answers. They revoke every certificate that is recorded for the steward ID by any node, and every certificate for it in the directory of the node that answers. A revoked certificate is refused at control-plane admission on every node, and an open stream on it is closed at its next re-check. How the records are written is in the [controller operating model](../architecture/controller-operating-model.md#records-of-steward-certificates).

| Field | Content |
|---|---|
| `revoked_serials` | The serials this request revoked |
| `previously_revoked_serials` | The serials that were revoked before this request |
| `current_certificate` | `serials` of the steward's current certificate, and `state`: `revoked_now` when this request revoked at least one of them, `revoked_before` when all of them were revoked already. It has two serials when a newer certificate was issued than the one the steward last connected with |

`409` `STEWARD_CERTIFICATES_NOT_FOUND` means that no certificate of the steward is known to be its current one. The certificates that are known have been revoked, and the message says how many. A node learns the current certificate when it issues one to the steward or accepts a connection from it. What to do next depends on the action:

- **Rotate:** repeat the request after the steward has come back online, or got a new certificate through a refresh, which can wait for an approval; or decommission the device when it is gone for good.
- **Move:** do not repeat it. The identity is moved; call `credentials/rotate` when the previous machine has connected again ([Move](#post-apiv1stewardsididentitymove)).
- **Link of a locked copy:** the message names the step that failed. Repeat the request after the steward whose certificate is not known has connected once: the steward `{id}`, or the copy at the step that retires it. When that steward can never connect again, the link cannot be completed; ban the copy when it is still locked.
- **Ban:** nothing. The ban is in force, and a second ban is refused because the steward is not locked any more.
- **Repair:** the steward completes a repair and gets a `500` instead. It stays locked; request another repair after it has connected again.

A record on the steward's certificates that the controller cannot decrypt or parse fails the revocation, like a store that does not answer: no action that finds one answers success. Unless the store fails as well, the certificates that are known are revoked all the same and the record is replaced, so that the next request does not meet it again; the exceptions are in [Records of steward certificates](../architecture/controller-operating-model.md#records-of-steward-certificates). Then repeat a rotate, a ban or a link, request another repair, and after a move call `credentials/rotate`.

`503` `SERVICE_UNAVAILABLE` from rotate, move, link and ban also means that the node has started and is still recording the certificates of its own directory. Nothing has been changed; retry.

### Script Runs

A library script runs only as a step of a workflow run: run it now or on a schedule or event as a trigger of its one-step workflow ([Run now of a library script](#run-now-of-a-library-script)). No other route puts a library script on the execution queue; the controller refuses to queue one from any other path. The run, its jobs and its cancel are read and acted on under `/api/v1/runs/{run_id}`. An inline command (`POST /api/v1/runs/command`) and a steward action are not library scripts and keep their own routes. A selector of `POST /api/v1/runs/command` that matches no steward is refused with `400` `NO_TARGETS_MATCHED`, and no run is created; a deregistered or revoked steward is never a match (see [Targets of an action](#action-targets)).

**`skip_offline` on `POST /api/v1/runs/command`.** Without it (absent or `false`), every matched steward gets a job, an offline one included. With `"skip_offline": true`, nothing is queued for a matched steward that is offline.

- A steward is offline when its fleet status (the `status` of a steward read) is `lost`, `dormant`, `archived`, `registered` (it has not connected since it registered), `deregistered` or `revoked`. The last two are never a target ([Targets of an action](#action-targets)), so they are neither matched nor named in `skipped_offline`. A steward in any other status gets a job. The status holds for the whole cluster: a steward connected to another controller node is not offline.
- A steward that has just lost its connection may not show `lost` yet. It still gets a job, and the command runs if the steward comes back in time.
- When at least one steward was left out, the answer names them beside `run_id`: `{"run_id": "...", "skipped_offline": ["<steward id>", ...]}`. Otherwise `skipped_offline` is absent.
- When every matched steward is offline, the request is refused with `400` `NO_CONNECTED_TARGETS`; no run, job or queue entry is created.
- `skip_offline` is not part of the signed envelope. `targets` still lists every steward the signature authorizes, the offline ones included, and the caller must be allowed to act on every matched steward, also one that is left out. The `operator_payload.dispatch` audit event names the signed targets and, when stewards were left out, how many in `skipped_offline_count`.

**Unread DNA or tags on `POST /api/v1/runs/command`.** The response reports the stewards whose unread DNA or tags left them out: see [Stewards a selector could not decide](#undecided-stewards).

#### GET /api/v1/runs

Permission `steward:read-scripts`. Returns an array of runs, newest first. `limit` (default 50, clamped to 1-500; a value below 0 or above 1000 is refused with `400`) and `offset` (default 0) select the page; a page shorter than `limit` is the last one.

Without `tenant` a tenant-scoped caller gets the runs of its own tenant only, and a root-scoped caller every run it may read ([Operational record reads](#operational-record-reads-and-the-root-crossing-rule)). `?tenant=<id>` lists the runs of exactly that tenant: a tenant-scoped caller names its own tenant or one below it, a root-scoped caller the root tenant or a tenant its crossing covers. A tenant-scoped caller of the root tenant needs a crossing for a tenant below it too. A tenant that needs a crossing the caller does not have answers `401` with the tenant-crossing challenge; any other tenant, an unknown one, an empty value and a repeated parameter answer `404` `TENANT_NOT_FOUND`. `503` `SERVICE_UNAVAILABLE` means the run service or the tenants could not be read. A run now with `?tenant=` belongs to the tenant it names, so its list is read with the same `?tenant=`.

#### GET /api/v1/runs/{run_id} and GET /api/v1/runs/{run_id}/jobs

A run of a library script carries the version it was pinned to. The run record returns:

- `script_version`: the library version the run is pinned to.
- `script_hash`: the library's content hash of that version.
- `script_version_requested`: the script version the workflow step names; it equals `script_version`. It is absent on a run created before the field existed, or by a route since removed whose caller named none.

Each row of `GET /api/v1/runs/{run_id}/jobs` returns the same `script_version` and `script_hash`. A delivery for a job sends exactly that version or nothing, so for a job that ran they are what its steward received. The three fields are absent on an ad-hoc command run, on a steward action run and on a run created before the fields existed.

A run of a library script is started by the script step of a workflow execution ([Run now of a library script](#run-now-of-a-library-script)) and also returns `workflow_execution_id` and `workflow_name`; both are absent on an ad-hoc command run and a steward action run.

A person's run now of a library script, which carries that person's signature ([A person's run signature](#a-persons-run-signature)), also returns `signature_kind` and `signed_by`. `signature_kind` is `passkey` for a WebAuthn proof or `certificate` for an X.509 proof. `signed_by` is the account that signed the run, which is the run's `created_by`: the controller accepts only a signature made with the starter's own credential. The run stores the kind only, never the signature. Both fields are absent on every other run (a run a trigger or an API key started, an inline command run and a steward action run) and on a run created before the fields existed. `GET /api/v1/runs` returns both fields on each run in the same way.

`GET /api/v1/runs/{run_id}` adds `signed_by_name`, the username of the `signed_by` account, only for a caller who may read that account: the signer, or a caller that holds `account:get`, meets that permission's assurance requirement without a step-up or a tap, and has the account in its scope as `GET /api/v1/accounts/{username}` decides it. For every other caller, and when the account no longer exists or could not be read, the field is absent and the rest of the answer is the same. The list never carries it.

**Permissions of one run.** `GET /api/v1/runs/{run_id}` and `GET /api/v1/runs/{run_id}/jobs` take `steward:read-scripts`, and `DELETE /api/v1/runs/{run_id}` takes `steward:execute-scripts`, as before. A caller that holds neither but holds `workflow:read` (the reads) or `workflow:execute` (the cancel) passes that permission's gate instead (its own assurance requirement; the cancel takes no tap under either permission) and reaches only a run a workflow execution started, in a tenant the caller may act in; any other run answers `404` `NOT_FOUND`, as a run of another tenant does. `GET /api/v1/runs` (the list) takes `steward:read-scripts` only.

### Run now of a library script

Running a library script now is one act: [`POST /api/v1/workflows/script-run-<id>/execute`](#post-apiv1workflowsidexecute) (`workflow:execute`) with the body `{"version": "<script version>", "inputs": {"targets": "...", "param_<name>": "..."}, "run_signature": {...}}`. A person's request carries that person's signature over the exact run ([A person's run signature](#a-persons-run-signature)); the signature is the run's one tap, so this route takes no presence token for it, and a person's request without one is refused. A scoped API key that holds `workflow:execute` runs it with no tap and no signature, as it runs any workflow, and its run is never operator-origin. The caller needs no `workflow:write` or `workflow:publish`. `script-run-<id>` names the one-step workflow of the library script `<id>`, numbered as the script version: its one `script` step pins that script version and reads the run inputs `targets` (a device selector, required) and `param_<name>` for each parameter the script version declares. The targets and parameter values are run inputs, never content. The run tenant is the tenant the run acts in (the caller's, or the one it names with `?tenant=`), never an input.

The one-step workflow is never saved or published: the controller builds it from the script version each time it resolves `script-run-<id>`, reading the script from the run tenant's library or, for an inherited script, from the ancestor library that holds it. That library is found as a workflow name's holder is ([name resolution](#workflow-engine)): every tenant of the run tenant's library chain whose own library holds `<id>` is a holder, and `?origin=<tenant>` names the one meant. Without `origin`, more than one holder answers `409` `WORKFLOW_NAME_AMBIGUOUS` with the holders, nearest first, and so does, in a targeted request (`?tenant=`), a single holder that is the target or a tenant between the target and the caller; the controller never picks one silently. The one-step workflow's content hash binds the holder tenant and the script content: its step carries the script version's approval hash (`script_approval_hash`), so the hash changes when another library comes to hold the id or the content changes. It runs only while a person published the script version with a tap: a person published it (`POST /api/v1/scripts` or `POST /api/v1/scripts/{id}/versions`, `script:publish` with a tap) or approved that version with a tap (`POST /api/v1/automation/approvals/scripts`, see [Automation Grants and Approvals](#automation-grants-and-approvals)), and that person's account still exists. That person being disabled or no longer holding the permission does not stop it; a revocation of what the person set up does, for a publish or approval made before it or within about a minute after it, and the same person publishing the version again after that makes it runnable again, as does an approval of it by another person whose own approval counts, which replaces the approval that no longer counts. Both are bound to the version's approval hash: a version changed under the same id and version does not run. A version that reached the library another way, such as by git sync, does not run now until a person publishes or approves it with a tap. Every start checks this again.

1. Optionally read the library with `GET /api/v1/scripts` to pick the script and the state with `GET /api/v1/scripts/{id}/versions/{version}/run-workflow`; both take `workflow:execute` ([the library reads](#get-apiv1scripts-and-get-apiv1scriptsid)).
2. Get the envelope of the run and sign it: `POST /api/v1/operator-payload/sign/begin` and `sign/finish` with a passkey, or `POST /api/v1/operator-payload/library-run/envelope` and a local signature with the person's operator signing certificate ([A person's run signature](#a-persons-run-signature)).
3. Run it with `POST /api/v1/workflows/script-run-<id>/execute`, with the signature as `run_signature`. `version` is required and is the exact script version; it need not be the latest. Send the `content_hash` the read answered, so the run starts only on the content that was shown (`409` `CONTENT_HASH_MISMATCH` otherwise).
4. Poll `GET /api/v1/workflows/script-run-<id>/executions/{exec_id}` (`workflow:read`) until its `variables.run_id` is set (the step's output `run_id` carries it too). A caller that holds `workflow:execute` and not `workflow:read` has started the run but gets `403` on this read: it learns the execution id from the execute answer and follows the run when it holds `workflow:read`. Then read the run with [`GET /api/v1/runs/{run_id}`](#get-apiv1runsrun_id-and-get-apiv1runsrun_idjobs) and its jobs, and cancel it with `DELETE /api/v1/runs/{run_id}`.

**Execute answers for `script-run-<id>`.** `400` `INVALID_VERSION` when `version` is missing or not one exact version; `404` `VERSION_NOT_FOUND` when the run tenant's library chain holds no such script version; `422` `SCRIPT_NOT_RUNNABLE` when a parameter name cannot name a run input; `409` `VERSION_NOT_PUBLISHED` when no person published or approved that version with a tap (also when the engine finds it so at start); `409` `WORKFLOW_NAME_AMBIGUOUS` with `holders` when more than one library holds the script (name one with `?origin=`); `409` `CONTENT_HASH_MISMATCH` when the request's `content_hash` is not the hash the script version builds now; `400` `RUN_SIGNATURE_REQUIRED` when a person's request carries no `run_signature` (with or without a presence token: a tap never stands in for the signature), and the `run_signature` refusals below; `503` with a `code` (`SERVICE_UNAVAILABLE`, or `BINDINGS_UNAVAILABLE`) when it cannot be decided. Nothing starts on a refusal.

**On a schedule or on an event.** (No inbound route delivers events to an event trigger yet; only a schedule fires on its own.) A [trigger](#workflow-triggers) of `script-run-<id>` pinning the script version, with the run inputs as its `variables` (`{"targets": "...", "param_<name>": "..."}`), runs the script version at each fire with exactly those inputs; set-up resolves the script from the trigger's tenant without `origin` and refuses a version no person published with a tap (`403` `version_not_published`), a script more than one library holds (`version_not_found`) and inputs the version does not take (`400` `inputs_invalid`). A fire is refused when the script no longer resolves to one library (`version_not_found`), and when the content it builds now (its holder tenant or its content) is not the pinned content or no person's tapped publish holds (`version_not_verified`). A trigger bound to an automation grant needs the script version approved for automation as well (the header line `cfgms-preapproved: automation` and the owner library's mode, as for any script run under a grant, with the library that holds the script as the owner); the built-in workflow needs no separate publish. Set-up evaluates the approval in the trigger's tenant; each fire evaluates it again in every target tenant. Set-up refuses a version that is not approved with `400` `version_not_approved`. Its message names the reason only when that reason is safe to show and tells the caller what to do: a missing header (the message names the exact line to add, in the script's comment syntax, for example `# cfgms-preapproved: automation` or `REM cfgms-preapproved: automation`) or `no approval exists for this exact version and content`; every other reason (an invalid header, a signature that does not verify, and so on) is the generic `the pinned workflow version is not approved for automation`. The fire is refused with `version_not_approved` when the approval is lost (for example its approval record is revoked), and with `version_not_verified` when no person's tapped publish holds. A grant fire runs the built-in workflow as a restricted grant run, not as a run now: its script step asks the approver about the script version in the target tenant again and queues one command per device, guarded by the grant run and pinned to the script version; it creates no script run (no run record or job records under `/api/v1/runs`) and sets no `run_id`, and the step's output (`run_result`: `queued`, `results` per device, `execution_id`) is read from the execution. The step runs only the content the trigger pinned: its `script_approval_hash` must equal the approval hash of the version the approver approves, so a nearer library in the target tenant's chain holding the same id and version does not run in its place (the step fails, `the approved content differs from the content this workflow pins`, with nothing queued). The step's error names the reason a script version is pending or not approved under the same rule as set-up. Each queued command's relay scope is the script version's permission list plus the script basic set, decided at each dispatch: the command pins the built-in workflow of the library that holds the script as its workflow version, which adds nothing to the script version. No event datum sets a run input or the tenant. `cfg workflow trigger create --script` and Schedule / On event in the web script run panel set one up (see [On a schedule or on an event](../administration/workflows.md#on-a-schedule-or-on-an-event)).

The step reads `targets` and the `param_<name>` values only from the run inputs admitted at start (a snapshot the execution keeps, also across an approval resume), never from the run's variables, which a step before it could set. A script step may read only inputs the workflow declares: a save (`POST`/`PUT /api/v1/workflows`) or start of a workflow whose script step names anything else in `target_input` or `parameter_inputs` is refused with `400` and `fields`.

The name prefix `script-run-` is reserved: `POST` and `PUT /api/v1/workflows` and the publish ceremony refuse any workflow under it, whatever its content, with `409` `SCRIPT_RUN_WORKFLOW_RESERVED`, and a stored `script-run-` version (for example one received by sync) is never read: `GET /api/v1/workflows/{id}` and the version permission routes answer `404` for it, fan-out and share refuse the name with `409` `SCRIPT_RUN_WORKFLOW_RESERVED`, and a `workflow`, composite or error-workflow step that names a `script-run-` workflow fails. `run_id` is reserved too: `POST /api/v1/workflows/{id}/execute` refuses, for every workflow, an input or variable named `run_id` with `400` and `fields`, and no input may be declared with that name, so the execution's `run_id` is always the one its run step set. Only a run step sets it.

A run now, and a trigger fire under its owner's authority, creates one run record and one job per targeted device; a grant-bound fire creates neither (see above). Every queued command is pinned to the script version and to the one-step workflow version; the relay scope is the script version list ∪ the script basic set (no workflow list is involved), decided at each dispatch. A person's run now of a script's `script-run-<id>` workflow is operator-origin (a locked-down steward accepts its command, without a controller-resolved environment and with no API answers); a schedule, event, grant, API key or any other workflow run is not. Parameters with no input value are filled per device: the admin DNA binding, then the parameter's `dna_path`, then its default. A supplied value wins over all three, an empty string included: send no `param_<name>` to let a DNA binding fill it.

**Refusals.** A `param_<name>` input the script version does not declare, and a `targets` or parameter value that is not a literal string (it holds `{{` or `${`), refuse the start with `400` and `fields`; nothing starts. A `targets` selector that names a tenant (`<tenant>/...`), does not parse, matches no device of the run tenant, or names with `id:` a device the run tenant's matches do not hold (a device of another tenant, an unknown one, or a [deregistered or revoked one](#action-targets)) fails the execution before anything is created or queued; a device of another tenant is never targeted.

**Mixed versions.** During a rolling upgrade, a controller node that predates this step does not know `target_input`: it runs the step with no devices or device filter and fails it with nothing queued and no run created. Start such runs once every node runs the new version.

#### A person's run signature

Every run now of a library script by a person carries that person's signature over the exact run, and every steward the run reaches verifies it before the script starts. The execute body of `script-run-<id>` carries it as `run_signature`: `{"targets": [...], "nonce": "...", "expires_at": "<RFC3339>", "x509": {"algorithm", "value", "public_key"}}` or the same with `"webauthn": {"authenticator_data", "client_data_json", "signature", "credential_id"}` (the [Signed Action Envelope](#signed-action-envelope) proof blocks, exactly one). The web console signs with one passkey tap; `cfg steward run-script` signs with the person's operator signing credential (the library-run envelope, signed locally) or, with `--passkey` and `--authenticator`, with a passkey.

- **Who sends one.** A person: an account-bound caller authenticated by a web session cookie, a `cfg` CLI Bearer session or an mTLS admin certificate. A person's request without one is refused with `400` `RUN_SIGNATURE_REQUIRED` and nothing starts. Every caller on one of those channels must sign, bound to an account or not; one with no account (a `cfg` session with no bound account) has no credential to sign with, so its run now is always refused: `400` `RUN_SIGNATURE_REQUIRED` without a signature, `403` `RUN_SIGNATURE_NOT_ALLOWED` with one (an admin certificate bound to no account is refused before that, `403` `ADMIN_CERT_UNBOUND`). The signature is the request's per-action proof: the `workflow:execute` presence check does not apply to a person's `POST /api/v1/workflows/script-run-<id>/execute`, as it does not apply to `POST /api/v1/runs/command`, which requires an operator signature. A tenant assurance policy that requires presence for `workflow:execute` takes the tap as well. Every other workflow's execute keeps the tap. A credential signature counts: an X.509 signature needs no browser tap. Every caller that is not a person (an API key, a script's call through the relay, an automation grant, a principal with no authentication channel), and every other workflow, is refused with `403` `RUN_SIGNATURE_NOT_ALLOWED` when it sends one; an API key's run now takes neither a tap nor a signature. A run through a share or a fan-out never carries one. A trigger's run never carries one: `POST /api/v1/triggers/{id}/execute` keeps its `trigger:manage` tap and refuses a `run_signature` field with `403` `RUN_SIGNATURE_NOT_ALLOWED`, and the fan-out route refuses the field as unknown. Schedules, events and grants carry none.
- **What is signed.** The person signs an `operatorpayload.Envelope` whose `shell` is the reserved `library-script-run` and whose `content` is `operatorpayload.LibraryRunContent`: the script id, the SHA-256 of the script version's exact bytes (the bytes the steward receives), its interpreter, the parameter values the person gives (each `param_<name>` input plus the static default of a declared parameter with no input and no DNA binding) and `controller_parameters`, the sorted names of the declared parameters the controller fills at dispatch: each parameter with a `dna_path` or an admin DNA binding that the request gives no input (its value is per device, so the person signs that the controller fills it, never the value; such a parameter's default is not a signed value). `controller_parameters` is left out when there are none. The server builds the envelope in either of two ways, with the same body, `{"selector": "...", "library_run": {"script_id": "<id>", "version": "<script version>", "parameters": {"<name>": "<value>"}}}` with no `content` or `shell`, on the same path query (`?tenant=`, `?origin=`) as the execute, whose run tenant the selector resolves in:
  - `POST /api/v1/operator-payload/sign/begin` (passkey): the WebAuthn ceremony over the envelope; `sign/finish` is unchanged.
  - `POST /api/v1/operator-payload/library-run/envelope` (operator certificate, no WebAuthn ceremony): `200` `{"data": {"envelope": {"content", "shell", "targets", "nonce", "expires_at"}}}`, the envelope the server would build, for a client that signs `operatorpayload.CanonicalBytes` of it locally with the person's operator X.509 signing certificate, as `cfg steward exec` signs an inline command. It needs `operator-payload:sign` and `workflow:execute` (checked as the execute's gate checks it: the permission and its assurance with the tenant's assurance policy; no tap) and stores nothing; the nonce is claimed once when the signature is used. A body that is not JSON is `400` `INVALID_JSON`.

  The script version resolves exactly as the execute resolves it, with the same refusals; `parameters` names only parameters the version declares, with literal values (`400` `INVALID_LIBRARY_RUN` otherwise, also for a `library_run` sent with `content` or `shell`, and on the envelope route for a body with no `library_run`); `execution_context` must be empty (`400` `INVALID_EXECUTION_CONTEXT`: a run now delivers none); a `library_run` needs `workflow:execute` (`403` `INSUFFICIENT_PERMISSIONS`); `503` `BINDINGS_UNAVAILABLE` when the admin DNA bindings cannot be read. The selector resolves into the signed `targets` among the devices of the run tenant only, as the run's step selects them: a person of a parent tenant who runs in a child (`?tenant=`) with `all` signs the child's devices, not the parent's. A selector that names a tenant is `400` `INVALID_SELECTOR`; one that matches no steward of the run tenant, or names with `id:` a device the run tenant does not hold, is `400` `NO_TARGETS_MATCHED`; the caller's tenant decision and the run tenant's target bound apply (`400` `BLAST_RADIUS_EXCEEDED`), and the server sets the nonce and an expiry 5 minutes ahead. A `sign/begin` that sends `shell` `library-script-run` itself is refused with `400` `RESERVED_SHELL`.

  Both envelope routes report the stewards whose unread DNA or tags left them out of the signed `targets`: see [Stewards a selector could not decide](#undecided-stewards).
- **What the execute checks.** Before anything starts, the controller rebuilds the envelope from the run it is about to start (the resolved script version, the request's parameter inputs and the run tenant's admin DNA bindings now, with the request's `targets`, `nonce` and `expires_at`) and verifies the proof as the caller's: an X.509 certificate bound to the caller's account with the chain, payload-signing marker and revocation checks of the Signed Action Envelope, or a passkey registered to the caller's account; either way the account holds `operator-payload:sign`. The signed `targets` are held to the run tenant's maximum target count, the bound `POST /api/v1/runs` applies to its signed targets, for either proof (`400` `BLAST_RADIUS_EXCEEDED`, audited as a denied `operator_payload.dispatch`), and each must be a device of the run tenant the caller may act in (`400` `INVALID_RUN_SIGNATURE` otherwise, a device of another tenant or an unknown one). The nonce is single-use, claimed in the controller's durable configuration store.
- **Refusals.** `400` `RUN_SIGNATURE_REQUIRED` (a person's request without one); `400` `INVALID_RUN_SIGNATURE` (malformed: `expires_at` not RFC3339, no `targets` or `nonce`, a non-empty `execution_context`, not exactly one proof; or a signed target that is not a device of the run tenant); `400` `RUN_SIGNATURE_EXPIRED` (expired, or valid for more than 5 minutes from now); `400` `RUN_SIGNATURE_NOT_VERIFIED` (the proof is not the caller's signature over this run: another person's credential, or a changed script version, parameter value, admin DNA binding, target list, nonce or expiry); `400` `BLAST_RADIUS_EXCEEDED` (more signed targets than the run tenant allows); `403` `RUN_SIGNATURE_NOT_ALLOWED` (see above); `409` `RUN_SIGNATURE_NONCE_USED` (the nonce was already used); `503` `BINDINGS_UNAVAILABLE` when the bindings cannot be read, and `503` `SERVICE_UNAVAILABLE` when the nonce claim, the signed targets' check or the verification cannot be made. Every answer is `{"error", "code"}`, and nothing starts on a refusal.

The run's stored origin records the verified signature (the execution reads do not return it). The run step checks it again when it starts the run: the script version, interpreter, signed values and controller-filled names it starts must be the signed ones and every device it targets must be one of the signed `targets`; otherwise the execution fails with nothing queued (`sign the run again`). It then copies the signature onto each queued command; a queued command's own origin and a relay grant never carry it. The controller sends the person's proof to every target and the steward verifies it itself:

- A steward that is not locked receives the proof (`run_signature_*`, or `webauthn_*` with its roster manifest), the signed `targets`, `nonce` and `expires_at`, the signed parameter values plus, for each name in `controller_parameters`, the value the controller resolved for that device, and the names as `controller_parameters`; the publisher signature is still sent and verified. It is sent only when the steward declares it verifies a person's run (`person_run_verified_v1`); otherwise the job ends `run_unsupported` and nothing is sent. A device that resolves no value for a controller-filled parameter (an optional DNA-bound parameter it lacks) is sent none, and its steward runs the script without it, as a run no person signed would: the signature binds the names the controller fills, not that every device has a value. A value delivered under a name the person neither signed nor listed is still refused.
- A locked steward that declares it can run a library script while locked receives the proof with exactly the signed parameter values. A locked target that cannot be sent the run ends its job with `locked_run_unsupported` (its version cannot run a library script while locked), `locked_run_unsigned`, `locked_run_dna_parameter` or `expired` ([Run fields for actions](#run-fields-for-actions)). Any library script run that is not a person's run now is refused for a locked steward (`refused`). On a locked steward the script runs without cfg API access, also when its version declares API actions, and the device's result says so (`note`, [Run fields for actions](#run-fields-for-actions)). The script's author must handle a failed API call, because on a locked steward every such call fails.

A signature that expired before the run reached its steward, locked or not, is not sent: the job ends `expired` with `result_detail` `the person's signature for this run expired before it reached the steward; start the run again`. A person's run is never retried, even for an idempotent script: the person signed one attempt and its nonce is spent, so a failed attempt ends the job with that attempt's result. A queue entry of a person's run that carries no readable signature (a retry copy, which keeps the operator principal and drops the signature, or a damaged record) is never sent, to a locked or an unlocked steward: the job ends `not_delivered` for an unlocked steward and `locked_run_unsigned` for a locked one that can run library scripts (a retry ends `failed` with a text that says an earlier attempt ran, without that code).

#### GET /api/v1/scripts/{id}/versions/{version}/run-workflow

**Required permission:** `workflow:execute` and nothing else (it tells what the execute tells), at its assurance; no tap. The tenant is resolved as on the workflow read routes (`?tenant=` for a tenant-scoped caller's descendant, the ADR-025 crossing for a root caller). The script version is read from that tenant's library chain (an inherited script included), from the library found as for execute (`?origin=` names it; see [Run now of a library script](#run-now-of-a-library-script)).

`200 OK`:

```json
{
  "data": {
    "state": "published",
    "workflow_id": "script-run-patch-probe",
    "workflow_version": "1.0.0",
    "content_hash": "<canonical hash of the one-step workflow the script version builds>",
    "run_tenant": "acme-corp"
  }
}
```

`run_tenant` is the ID of the tenant the request acts in, the tenant an execute with the same `?tenant=` runs in: the tenant `?tenant=` names, otherwise the caller's own tenant (the root tenant for a root-scoped caller). A run now selects devices of that tenant only, never of the tenants below it. `state` is `published` when the script version runs now (a person published or approved it with a tap, that person's account exists or, once deleted, the controller holds their deleted-account record, and what they set up has not been revoked since; a later change to their access does not stop it) and `unpublished` otherwise. `content_hash` binds the holder tenant and the script content; send it with the execute request. Nothing is saved or published by this route, and there is no other route under this path.

| Status | Code | Meaning |
|--------|------|---------|
| 400 | `INVALID_SCRIPT_VERSION` | `{version}` is not one exact version |
| 404 | `SCRIPT_NOT_FOUND` | The script version is not in the tenant's library chain |
| 409 | `WORKFLOW_NAME_AMBIGUOUS` | More than one library holds the script (`holders`, nearest first); name one with `?origin=` |
| 422 | `SCRIPT_NOT_RUNNABLE` | A parameter name cannot name a run input (`param_<name>` must match `^[A-Za-z_][A-Za-z0-9_]*$`) |
| 503 | `WORKFLOW_UNAVAILABLE` / `SERVICE_UNAVAILABLE` | No workflow engine, or the library could not be read |

### Batch Jobs

A batch job sends a `sync_config` command to a set of stewards, wave by wave: the selector is resolved once, when the job is submitted, to the steward IDs the job targets, and those targets are split into waves of `batch_size` stewards. The next wave starts when every steward of the current wave has completed and the job is still running. All six job routes require `jobs:write`, and none has an assurance or user-presence requirement, so a cancel is as reachable as a submit. Every response is wrapped as described under [Response Format](#response-format).

The job record is serialised with the Go field names as keys:

```json
{
  "data": {
    "ID": "5b0f5a62-8d54-4a52-9d3c-0c7b0f6f4e11",
    "TenantID": "acme-corp",
    "Selector": "tag:web",
    "Config": { "BatchSize": 2, "PreviousConfigRef": "cfg-v1" },
    "Targets": ["steward-a", "steward-b", "steward-c"],
    "Status": "paused",
    "PauseReason": "operator",
    "ControlActions": [
      { "Action": "pause", "Actor": "operator-1", "At": "2025-01-12T10:31:00Z" }
    ],
    "Steps": [
      {
        "Index": 0,
        "StewardIDs": ["steward-a", "steward-b"],
        "Status": "completed",
        "StartedAt": "2025-01-12T10:30:01Z",
        "CompletedAt": "2025-01-12T10:30:40Z",
        "FailedIDs": [],
        "RollbackJobID": ""
      }
    ],
    "CreatedAt": "2025-01-12T10:30:00Z",
    "UpdatedAt": "2025-01-12T10:31:00Z",
    "InitiatedBy": "operator-1"
  },
  "timestamp": "2025-01-12T10:31:00Z"
}
```

`Status` is one of `pending`, `running`, `paused`, `completed`, `failed`, `rolled_back` and `cancelled`; the last four are final. `PauseReason` is set while the job is `paused` and empty otherwise: `operator` for a job an operator paused, `step_failed` for a job the controller paused after a wave failed in a job that has no `previous_config_ref`. `ControlActions` lists the pause, resume and cancel actions on the job, oldest first, each with the action, the ID of the principal that took it and the time.

A job carries the tenant of the caller that submitted it. A job a root caller submitted carries no tenant, whatever tenant its selector names. A caller outside the job's tenant subtree gets the same `404 NOT_FOUND` as for an ID that does not exist, on every route that takes an ID; a job that carries no tenant can be read, paused and cancelled by a root caller only. A root caller subject to the tenant-crossing boundary gets the crossing challenge described under [Tenant Scope](#tenant-scope) for a job that carries a client tenant. A resume makes the controller send, so it additionally needs the caller to be allowed, at the time of the resume, to write to the tenant of every steward the job targets (for a root caller subject to the boundary, a crossing for each client tenant among them). Otherwise it answers the crossing challenge or `404 STEWARD_NOT_FOUND`, also when a target is no longer in the fleet.

#### GET /api/v1/jobs

Lists the caller's batch jobs.

**Required permission:** `jobs:write`

Query parameters: `limit` (default 50, clamped to 1-500) and `offset` (default 0; a negative or non-numeric value is ignored). A `tenant_id` parameter is ignored: a tenant-scoped caller lists its own tenant's jobs and a root caller lists across tenants, subject to the crossing boundary above. The response is `200` with an array of job records, `[]` when there are none.

| Status | Code | Meaning |
|--------|------|---------|
| 401 | `AUTHENTICATION_REQUIRED` | No authenticated principal, or a machine credential with no tenant |
| 403 | `INSUFFICIENT_PERMISSIONS` | The caller does not hold `jobs:write` |
| 403 | `FORBIDDEN` | The request carries no tenant scope |
| 500 | `INTERNAL_ERROR` | The request could not be served |
| 503 | `SERVICE_UNAVAILABLE` | The controller has no batch job store |

#### POST /api/v1/jobs

Submits a batch job and starts it.

**Required permission:** `jobs:write`

Body fields: `selector` (required; a fleet selector such as `all`, `tag:web` or `os:linux`, with an optional leading [tenant path](../administration/cli-selectors.md#tenant-path-scoping)), `batch_size` (optional; a value of 0 or less means 10) and `previous_config_ref` (optional; the config version to return to). When a wave fails in a job that has a `previous_config_ref`, the controller sends the baseline to the stewards of every completed wave and the job ends `rolled_back` or `failed`. In a job without one, the job is paused with `PauseReason` `step_failed`.

The response is `202` with the ID the job is polled under:

```json
{
  "data": { "job_id": "5b0f5a62-8d54-4a52-9d3c-0c7b0f6f4e11", "status": "pending", "target_count": 3 },
  "timestamp": "2025-01-12T10:30:00Z"
}
```

The job runs after the response is sent; read its progress with `GET /api/v1/jobs/{id}`. A deregistered or revoked steward is never a target and is not in `target_count` (see [Targets of an action](#action-targets)). Every other matched steward must be in a tenant the caller may write to; a request that matches a steward outside that scope is refused whole.

The response reports the stewards whose unread DNA or tags left them out: see [Stewards a selector could not decide](#undecided-stewards).

| Status | Code | Meaning |
|--------|------|---------|
| 401 | `AUTHENTICATION_REQUIRED` | No authenticated principal, or a machine credential with no tenant |
| 403 | `INSUFFICIENT_PERMISSIONS` | The caller does not hold `jobs:write` |
| 400 | `INVALID_JSON` | The body is not valid JSON |
| 400 | `MISSING_SELECTOR` | `selector` is empty |
| 400 | `INVALID_SELECTOR` | The selector does not parse, for example because it gives [a term that takes one value](../administration/cli-selectors.md#grammar) more than once |
| 403 | `CROSS_TENANT` | The selector's tenant path names a tenant outside the caller's subtree, or does not resolve |
| 404 | `STEWARD_NOT_FOUND` | A matched steward has no tenant or its tenant is outside the caller's scope |
| 500 | `INTERNAL_ERROR` | The request could not be served |
| 503 | `SERVICE_UNAVAILABLE` | The controller has no batch job store, or no command publisher to run jobs with, or the tenant hierarchy could not be read for the selector's tenant path; nothing is stored |

#### GET /api/v1/jobs/{id}

Returns one job record, with `200`.

**Required permission:** `jobs:write`

| Status | Code | Meaning |
|--------|------|---------|
| 401 | `AUTHENTICATION_REQUIRED` | No authenticated principal, or a machine credential with no tenant |
| 403 | `INSUFFICIENT_PERMISSIONS` | The caller does not hold `jobs:write` |
| 404 | `NOT_FOUND` | No job has this ID, or the job belongs to a tenant outside the caller's scope (same answer) |
| 500 | `INTERNAL_ERROR` | The request could not be served |
| 503 | `SERVICE_UNAVAILABLE` | The controller has no batch job store |

#### POST /api/v1/jobs/{id}/pause, POST /api/v1/jobs/{id}/resume and POST /api/v1/jobs/{id}/cancel

Pause stops the job from starting further waves. Resume continues a job an operator paused. Cancel ends a job for good.

**Required permission:** `jobs:write`

The requests take no body. Each answers `200` with the job record as the action left it, carrying the new `Status`, the `PauseReason` and the action appended to `ControlActions`. Each successful action writes one audit event (`batch_job.paused`, `batch_job.resumed` or `batch_job.cancelled`, severity high) with the job ID, the acting principal's ID and the job's status after the action. A refused request writes none.

Which states allow each action:

| Action | Allowed when the job is | Result |
|--------|-------------------------|--------|
| pause | `pending` or `running` | `paused`, `PauseReason` `operator` |
| resume | `paused` with `PauseReason` `operator`, and no wave of the job still `running` or failed | `running` |
| cancel | `pending`, `running` or `paused` (any `PauseReason`) | `cancelled` |

A job in any other state answers `409 JOB_STATE_CONFLICT`, and nothing changes. In particular: a final job cannot be paused, resumed or cancelled; a job paused with `step_failed` can only be cancelled; a job paused while a wave is in flight cannot be resumed until that wave has settled; a cancelled job cannot be resumed.

What an action does:

- Pause and cancel stop new sends only. A command a steward has already received runs to its end. A wave in flight settles and its result is kept on its step.
- After a cancel no forward command and no rollback command is sent.
- A resume sends only to the targets that no wave has started for, as new waves after the existing ones, and completes the job when none is left. It starts a new run of the job.
- A job paused before its first wave starts sends nothing until it is resumed.

| Status | Code | Meaning |
|--------|------|---------|
| 401 | `tenant_crossing_required` (challenge) | A root caller subject to the tenant-crossing boundary needs a crossing for the job's tenant or, for a resume, for the tenant of a target; see [Tenant Scope](#tenant-scope) |
| 401 | `AUTHENTICATION_REQUIRED` | No authenticated principal, or a machine credential with no tenant |
| 403 | `INSUFFICIENT_PERMISSIONS` | The caller does not hold `jobs:write` |
| 404 | `NOT_FOUND` | No job has this ID, or the job belongs to a tenant outside the caller's scope (same answer) |
| 404 | `STEWARD_NOT_FOUND` | Resume only: a target is no longer in the fleet, has no tenant, or is in a tenant the caller may not write to |
| 409 | `JOB_STATE_CONFLICT` | The job's current state does not allow the action, or the job changed state while the action was applied (send the request again) |
| 500 | `INTERNAL_ERROR` | The request could not be served |
| 503 | `SERVICE_UNAVAILABLE` | The controller has no batch job store. For a resume, also no command publisher to run the job with, or no fleet query; the job is left unchanged |

### Fleet Query

<a id="action-targets"></a>**Targets of an action.** A fleet selector matches stewards of every status. A route that acts on the matched stewards leaves out the `deregistered` and the `revoked` ones, because neither can ever receive the action: they are not authorized, counted, signed, recorded or sent to. This applies to `POST /api/v1/operator-payload/sign/begin`, `POST /api/v1/runs/command`, `POST /api/v1/jobs`, `POST /api/v1/query`, `POST /api/v1/query/raw`, `POST /api/v1/config/push`, `POST /api/v1/stewards/upgrade` and to a script step of a workflow. A steward in any other status, `lost` included, stays a target. A selector that matches only deregistered or revoked stewards, also `id:<steward id>`, gets the answer the route gives for a selector that matches no steward. A script step that names a deregistered or revoked device by ID in its run input `targets`, or in the `devices` of a published or restricted step, is refused whole and queues nothing.

`POST /api/v1/fleet/resolve` is a read: it returns the deregistered and revoked stewards too, each with its `status`. A client that uses it to preview an action leaves them out itself. The response reports the stewards whose unread DNA or tags left them out: see [Stewards a selector could not decide](#undecided-stewards).

### Remote Removal of the Agent

A person asks for the removal of the CFGMS agent from a device. The controller sends the signed
command `steward.remove` only to a steward that declares the capability `remote_removal_v1`. The
steward of this version does not declare it. For a steward without it the removal waits, and
`reason` says that the steward must be upgraded when the controller has tried to send the command
and knows what the steward declares.

#### POST /api/v1/stewards/{id}/removal

**Required permission:** `steward:decommission`, at strong assurance.

The request always carries a person's operator envelope over the action `steward.remove` for
this steward (see [Signed Action Envelope](#signed-action-envelope)). The content to sign comes
from `actions/prepare`, and the nonce, expiry and targets from
`POST /api/v1/operator-payload/sign/begin` with selector `id:<steward id>`. The controller
verifies the envelope before it writes anything.

Body fields: `justification`, `nonce`, `expires_at`, `targets` and exactly one of `signature`
or `webauthn`, with the rules of the [action routes](#post-apiv1stewardsidservicesnameactions).
Another field is refused. The request counts against the same per-principal action budget.

**One signature, one request.** The controller claims the envelope's `nonce` durably after it
has verified the envelope and counted the request against the budget. A second request with the
same nonce is `409 REMOVAL_SIGNATURE_NONCE_USED`, also when the first one failed after the claim:
sign the removal again. The nonce records of removals and of run signatures are separate.

The steward does not need to be connected. A request for a steward with an open removal joins it
and starts its count of sends again, and one after a failed removal takes it up again under the
same `id`. A request for a steward that may still connect and holds a `finished` removal starts no
removal: it retires the steward's identity and returns that removal.

Response `202`: `{"data": <removal>}`

| Status | Code | Meaning |
|--------|------|---------|
| 400 | `INVALID_REQUEST`, `INVALID_TARGETS`, `MISSING_JUSTIFICATION`, `INVALID_JUSTIFICATION`, `MISSING_NONCE`, `INVALID_EXPIRES_AT`, `ENVELOPE_EXPIRED`, `ENVELOPE_TTL_EXCEEDED`, `INVALID_SIGNATURE` | Malformed request; `INVALID_SIGNATURE` here means that it carries two proofs |
| 401 | | Below strong assurance (step-up challenge) or tenant-crossing challenge |
| 403 | `OPERATOR_SIGNATURE_REQUIRED`, `INVALID_SIGNATURE` | No proof, or the proof does not verify for this removal |
| 404 | `STEWARD_NOT_FOUND` | Steward unknown or outside the caller's tenant |
| 409 | `STEWARD_RETIRED` | The steward's status admits no connection. When it was retired during the request and a command had gone out, the answer is `202` with the ended removal |
| 409 | `REMOVAL_CONFLICT` | During the request the stored removal kept changing, the steward moved to another tenant, or a finished removal was dropped because the steward's identity moved to another device |
| 409 | `REMOVAL_SIGNATURE_NONCE_USED` | The signature's nonce was used before |
| 429 | `ACTION_BUDGET_EXCEEDED` | The action budget is used up |
| 500 | `INTERNAL_ERROR` | The removal could not be recorded or read. It may be recorded: read the steward before the next request |
| 503 | `SERVICE_UNAVAILABLE`, `MANIFEST_UNAVAILABLE` | No store or removal service, the nonce could not be checked, or no WebAuthn manifest for a locked steward. No removal is recorded |
| 503 | `REMOVAL_RETIRE_FAILED` | The agent is removed, but its steward could not be retired. Request the removal again |

#### POST /api/v1/stewards/removals

**Required permission:** `steward:decommission`, at strong assurance.

Asks for the removal of the agent of every steward the signed envelope names, with one tap or
one signature. The body has the fields of the request for one steward. `targets` is the list from
`sign/begin`, unchanged, and names each steward once. `POST /api/v1/stewards/removals/prepare`
(same permission, no body) returns the `content` and `shell` to sign. The signature covers the
whole list, so another list needs a new signature, and it is no signature for the route of one
steward.

- **The proof stays on the controller.** The controller verifies it and sends a steward that is
  not locked the same command as after a request for one steward. A locked steward verifies a
  person's signature over its own removal, so its removal is recorded as `waiting_signature`:
  request it for that steward alone. A removal that is `started`, or whose signed command was
  sent less than a minute ago, stays as it is.
- **Limit.** The list may be as long as the smallest target bound of the caller's tenant and of
  the tenants of the stewards it names. Once the proof has verified, every target counts against
  the per-principal action budget, also one that is not found and also when the budget then
  refuses the list.
- **Refused whole.** A tenant that needs a crossing, a list over the limit, a proof that does not
  verify and a list with no steward the caller may act on refuse the request, and no removal is
  recorded.
- **Otherwise each steward has its own result.** The nonce is claimed as for one steward. After
  that the controller works through the list for up to 5 minutes, also when the caller closes the
  connection. A steward it did not get to by then has the error `INTERNAL_ERROR`.

Response `202`: `{"data": {"results": [{"steward_id": "...", "removal": <removal>}, {"steward_id": "...", "error": {"code": "...", "message": "..."}}]}}`,
in the order of `targets`. A result has `removal` or `error`. The `error` codes are
`STEWARD_NOT_FOUND`, `STEWARD_RETIRED`, `REMOVAL_CONFLICT`, `INTERNAL_ERROR` and
`REMOVAL_RETIRE_FAILED`, with the meaning they have above.

The whole request is refused with these answers, which mean what they mean above:

| Status | Code | Meaning |
|--------|------|---------|
| 400 | the codes above | Malformed request; `INVALID_TARGETS` also for an empty list and a steward named twice |
| 400 | `BLAST_RADIUS_EXCEEDED` | The list is longer than the limit |
| 401 | | As above |
| 403 | `OPERATOR_SIGNATURE_REQUIRED`, `INVALID_SIGNATURE` | No proof, or the proof does not verify for this list |
| 404 | `STEWARD_NOT_FOUND` | The list holds no steward the caller may act on |
| 409 | `REMOVAL_SIGNATURE_NONCE_USED` | As above |
| 429 | `ACTION_BUDGET_EXCEEDED` | The list and what was counted before it in the same one minute window are over the limit |
| 503 | `SERVICE_UNAVAILABLE` | As above |

#### The `removal` object

`id`, `state`, `requested_at`, `requested_by`, `updated_at`, `sent_at`, `started_at`,
`ended_at`, `reason` and `left` (what stays on the device). Of these, unset ones are omitted,
except `id`, `state`, `requested_at` and `updated_at`.

| `state` | Meaning |
|---------|---------|
| `pending` | No command is known to have reached the steward. The controller sends one when the steward connects, if it declares the capability and is not locked |
| `waiting_signature` | The steward was locked when the controller last acted on the removal. A person has to send a signed request while it is connected |
| `sent` | The command is sent, or it is not known whether it was delivered |
| `started` | The device started the removal job |
| `finished` | The job reported that the agent is removed. The controller retires the steward's identity |
| `failed` | The removal did not finish; `reason` says why. A later `finished` report of the same removal replaces this state, as long as the report route still accepts the steward's certificate (it does not once the steward is deregistered, banned, archived or dormant) |
| `cancelled` | The removal ended and takes no report |

A removal in `pending`, `waiting_signature`, `sent` or `started` is open. These end an open
removal without the device's report:

- `DELETE /api/v1/stewards/{id}`, `POST /api/v1/stewards/{id}/credentials/rotate` (one that could
  not revoke the certificates or end the rotation leaves the removal open), a tamper ban,
  the retirement of a locked copy that is linked to its old identity, and a move to another tenant.
  When the controller knows that no command for the removal was sent it becomes `cancelled`.
  Otherwise it becomes `failed`, and `reason` says that what happened on the device is not known.
- A change of the steward's device identity (`identity/move`, the link of a locked copy, a tamper
  repair). The removal becomes `cancelled`, also after a send, so that a report cannot retire the
  machine that now holds the identity. The same change also makes a `failed` removal `cancelled`
  and drops a `finished` one. It stays so when the controller undoes the change because a later
  step failed: request the removal again.

A connect acts on an open removal as follows:

- An unlocked steward gets a `sent` command again after 1 minute without an answer, and a
  `started` one after 15 minutes without a report.
- A locked steward does not get the command again. A `sent` removal becomes `waiting_signature`
  after 1 minute without an answer; a `started` one stays `started`.
- After 10 sends since the last request, a connect that finds the answer overdue ends the
  removal as `failed`.
- When the answer is not overdue yet, the controller node that holds the connection looks once more
  when it is. It looks once more after 1 minute when it is not known whether the steward supports
  the removal, or when the send failed for another reason than a missing connection.

Only a locked steward receives the person's proof. When a signed request cannot reach a locked
steward, `reason` says to sign again while the device is connected. A failed or refused answer to
a command older than the last one sent changes nothing.

A change of state that a request, a send, an answer or a report makes writes one audit event: `steward.removal_requested`, `_waiting_signature`,
`_sent`, `_started`, `_finished`, `_failed` or `_cancelled`. `_sent` is written only after a
command went out or may have gone out; a send that leaves the state as it was writes nothing, and
a send that did not happen writes no `_sent` event. The actor of `_requested` is the person who asked; of an event that a
person's decommission, ban, rotation, move or link of a locked copy caused, that person;
the steward for its answer or report; and the controller (`system`) otherwise. The event of a
removal that a tenant move ended is in the source tenant. A `finished` removal that a change of the
identity drops writes none. Each accepted request is also audited as
`steward_action.request` with the justification and the signing credential.

#### POST /api/v1/public/steward-removal-report

The removal job on the device posts its outcome here. The steward's client certificate
authorizes the request, and its common name names the steward. Requests are limited per source
address (240 per minute).

Body, at most 16 KiB, no other fields: `execution_id`, `outcome` (`finished` or `failed`),
`reason` (required for `failed`, absent for `finished`; at most 1000 bytes) and `left` (at most 20
notes of at most 300 bytes each). Text is UTF-8 without control characters and without invisible
format characters (Unicode category `Cf`, among them those that change the text direction).

For `finished` the controller deregisters the steward when its status still admits a connection,
expires its open refresh requests, closes the connection that the answering node holds and writes
`steward.decommissioned` under the person who asked for the removal (`system` when a tenant move
cleared that name). A banned or already retired steward keeps its status.

Sending the same report again is of use after a `5xx` or `429` answer, and for a short time after a
`401`, `403` or `404`, which a rollout or a proxy can cause. It changes no other `4xx` except `408` and `425`.

| Status | Code | Meaning |
|--------|------|---------|
| 204 | | The outcome is recorded, or the removal is `finished` already: it stays so after a `failed` report, and the steward is retired when it was not yet |
| 400 | `INVALID_REPORT` | The body breaks the rules above |
| 401 | `AUTHENTICATION_REQUIRED` | No client certificate |
| 403 | `FORBIDDEN` | The certificate is revoked, or names no steward that may connect |
| 409 | `UNKNOWN_REMOVAL` | `execution_id` is not the steward's removal, or that removal is `cancelled` |
| 429 | | Over the per-source limit. The body is plain text, with a `Retry-After` header |
| 503 | `SERVICE_UNAVAILABLE` | The report or the retirement could not be stored, the certificate could not be checked, or the removal service is not available |

Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

### Questions about the fleet

A question names one fact kind and filters on its columns. A `stored`
kind is answered from what the controller holds, so no steward is contacted and offline
devices answer too. A `live` kind is asked of the connected devices. A `mixed` kind is asked
of the connected devices on some platforms and answered from what the controller holds on
others. The web page `/query`
and `cfg query` ask fact kinds. A [raw query](#post-apiv1queryraw) is one SQL `SELECT` over
the tables that the query sets of the caller allow. It is always live. The web page and
`cfg query raw` send it too.

A person or an agent account asks, with its [query sets](#query-sets) and the
[query limit](#query-limit) of its roles. API keys, automation grants and scripts on devices
are refused. An assignment with conditions does not count.

The query sets of a caller are the sets of its roles that reach the tenant of the device,
added up. An account with its [own query set](#own-query-set-of-an-account) has that set
alone instead, in the same tenants. The query limit comes from the roles in both cases, and
an account without a role cannot ask.

#### GET /api/v1/query/kinds

The fact kinds the caller may ask of its own tenant now, the operators, and the tables it may
name there in a raw query.

**Required permission:** `osquery:list-catalog`

```json
{"data": {"kinds": [{"name": "uptime", "description": "Time since the device started.", "source": "live",
                     "columns": [{"name": "days", "description": "whole days", "order": "number"}],
                     "platforms": ["darwin", "linux", "windows"]}],
          "operators": ["equals", "not_equals", "contains", "starts_with", "greater", "less"],
          "raw": true,
          "raw_tables": [{"name": "uptime", "platforms": ["darwin", "linux", "windows"],
                          "columns": ["days", "hours", "minutes", "seconds", "total_seconds"]}]},
 "timestamp": "2026-12-30T14:03:05Z"}
```

`platforms` of a kind is present for a live and a mixed kind. `order` of a column is `number`,
`version` or `release`, and is absent for a column of texts, which the operators `greater` and `less` do not take.

| Kind | Source | Linux and macOS | Windows |
|------|--------|-----------------|---------|
| `software` | `mixed` | Asked of the device | Answered from the DNA that the controller holds. No Windows device is contacted |
| `firewall_state` | `mixed` | macOS: asked of the device. Linux: `not_available` | Answered from the DNA that the controller holds. No Windows device is contacted |

For Windows `firewall_state` has one row for each of the profiles `domain`, `private` and
`public`. The `state` is `on` or `off`, the state in force also when group policy sets it, or
`unknown` when the device could not read it. A device with an `unknown` profile is `partial`.

For Windows the `software` list holds the programs installed for the whole machine. Store apps and
programs installed for one user only are not included. A device whose platform is not known is
treated as a live one and is `not_available`.

For Windows the kind `os` has the name with the edition, for example `Windows 11 Pro`, and a `version` that ends in the
update revision, for example `10.0.26200.6584`. It ends in the build when the device could not read the revision. A
steward of an older version reports Windows 11 as `Windows 10` and no revision. `greater` and `less` do not decide
for a version without the revision where the filter has a revision of the same build: the row counts in `not_compared`. Each update changes the version; to
find a release of Windows, compare `build`, and `name` too where a client and a server share the build. A raw query on
the osquery table `os_version` of Windows 11 gives another name, such as `Microsoft Windows 11 Pro`, and the
version without the revision, such as `10.0.26200`. The revision is in the column `revision`.

`raw` is `true` when a query set of the caller that allows raw queries has at least one table
to read in its own tenant. A raw query also needs the permission `osquery:execute`.
`raw_tables` are the tables of those sets, and `[]` when `raw` is `false`. `platforms` are
those on which the caller can read the table: where it is safe, and where it is risky and was
[opened](#query-sets) for a set of the caller. The query check refuses it on the others. `columns` are
those that a query may name on at least one of these platforms.

#### POST /api/v1/query

**Required permission:** `osquery:execute`  
**Assurance:** Strong session. No presence tap.

```json
{"kind": "os", "filters": [{"column": "name", "op": "contains", "value": "server"}], "selector": "all"}
```

| Field | Meaning |
|-------|---------|
| `kind` | Name of the fact kind |
| `filters` | At most 8; a row must pass all of them. A value has at most 256 bytes and no control character |
| `selector` | [Fleet selector](../administration/cli-selectors.md#grammar). A tenant prefix must lie within the caller's tenant subtree, and without one the caller's own subtree is used |
| `devices` | Steward ids, at most 10000. Give either `selector` or `devices` |

The body has at most 1 MiB and no other field. Deregistered and revoked stewards are left out. With `selector`, the response reports the stewards whose unread DNA or tags left them out: see [Stewards a selector could not decide](#undecided-stewards).

| Operator | A row passes when |
|----------|-------------------|
| `equals`, `not_equals` | The column is, or is not, the value |
| `contains`, `starts_with` | The column contains, or starts with, the value |
| `greater`, `less` | The column has the `order` `number` and both are numbers, compared as 64-bit floating point; or the `order` `version` or `release` and both are versions, compared part by part |

Text operators ignore the case of ASCII letters only, and `%` and `_` stand for themselves. A
number is an optional minus sign and digits with an optional decimal point between digits. A
value that the device did not report is the empty text, which passes `not_equals`. A platform
does not report every column of the stored kinds.

A version is whole numbers with one dot between two of them. The numbers are compared from the left,
and a number that one version lacks is 0: `1.10` is greater than `1.9`, `159.0.4402.78` is less
than `160`, and `1.0` is neither greater nor less than `1`. Each number has at most 18 digits.

A column with the `order` `release` (`version` and `kernel_version` of the kind `os`) also takes a
version with more text after its numbers, when the text starts with a space, `-`, `+` or `_`. The
numbers decide from the left where both have a number and the two differ: `13 (trixie)` is greater than
`12`, and `6.1.0-18-amd64` is less than `6.6`. Where the numbers of a value with more text end first, or the
numbers are equal and a value has more text, the order is not known, unless the two texts are the same: `13 (trixie)` is not compared
with `13` or `13.1`, and `5.14.0-427.el9` is not compared with `5.14.0-503`. A version of Windows that ends in the
build, such as `10.0.26200`, does not say the update revision of the device: it is not compared with a revision of
the same build, such as `10.0.26200.6584`.

`greater` and `less` put no other value in an order, for example the package version `1:2.30-1ubuntu4` or
`2.0rc1`, or an empty value. Such a row is not in `rows`. When no filter leaves it out, it
counts in `not_compared` of the device, and `summary` has the sum. So a device with no rows and a
`not_compared` above 0 can have a match. For a `partial` device the number is that of the rows that arrived.

To narrow an answer, send the `device_id` values of the devices that have rows as `devices`,
with one more filter or another kind. The controller keeps nothing between the requests.

##### Order of the refusals

Each step refuses before the next one runs.

1. The request and the question: 400 `INVALID_JSON`, `INVALID_TARGET` or `INVALID_QUESTION`.
2. The caller: 403 `SCRIPT_CANNOT_ASK`, `CALLER_CANNOT_ASK` or `NO_QUERY_ROLE`.
3. The limit of the role: 429 `QUERY_LIMIT_REACHED` with `Retry-After`.
4. The devices: 400 `INVALID_SELECTOR`, 403 `CROSS_TENANT`, 404 `STEWARD_NOT_FOUND`, or the
   tenant-crossing challenge (401) for a root caller.
5. The query sets, decided for each tenant of the devices: 403 `KIND_NOT_ALLOWED` when every
   device is refused, or when no device matched and the kind is not allowed in the tenant of
   the account. Otherwise the devices of a refused tenant have the outcome `refused`.
6. 503 `QUERY_BUSY`: for a question that asks devices, and for each raw query, when this node already runs 8 live
   requests, this route and `POST /api/v1/query/raw` together;
   for a question that reads stored facts when it already answers 8 such questions. A question
   over a mixed kind that does both needs both places, and takes both or none. Raw queries hold only [some of the 8](#post-apiv1queryraw).
7. Devices that are asked: a filter value that the query check refuses is 400
   `INVALID_QUESTION`.
8. The audit record: 503 `AUDIT_UNAVAILABLE`, and nothing is read or asked.

When this node could not check the query of a platform, the devices of that platform are `failed`
and the reason ends with "the query could not be checked, try again". It says nothing about the query.

503 `SERVICE_UNAVAILABLE` means that the source of the kind or the fleet query is not
configured on this node. 500 `INTERNAL_ERROR` can mean that the controller could not read which
tenant each device belongs to. Nothing is asked then.

##### Answer

```json
{"data": {
  "kind": "uptime", "source": "live", "columns": ["days", "hours", "minutes", "total_seconds"],
  "asked_at": "2026-12-30T14:03:05Z",
  "summary": {"devices": 2, "with_rows": 1, "answered": 1, "partial": 0, "not_reached": 1,
              "not_available": 0, "no_data": 0, "failed": 0, "refused": 0, "unknown_ids": 0,
              "not_compared": 0},
  "devices": [
    {"device_id": "s-1", "hostname": "h-1", "tenant_id": "acme-corp", "outcome": "answered", "source": "live",
     "observed_at": "2026-12-30T14:03:06Z", "last_seen": "2026-12-30T14:02:00Z",
     "rows": [{"days": "3", "hours": "1", "minutes": "2", "total_seconds": "262920"}]},
    {"device_id": "s-2", "hostname": "h-2", "tenant_id": "acme-corp", "outcome": "not_reached", "source": "live",
     "last_seen": "2026-12-29T09:00:00Z", "reason": "no connection of the device for live questions was found"}
  ]},
 "timestamp": "2026-12-30T14:03:06Z"}
```

The `source` of each entry is that of its device. The `source` of the answer is `stored` or
`live` when all devices of the question have that source, else `mixed`; with no device it is
the source of the kind. The stored part of a question is read first, then the devices are
asked, within one time limit and one 32 MiB budget for their rows.

`notes` is a list of texts that say what the rows do not hold, and is left out when there is
none. An answer with a Windows device whose software came from stored facts has the note
`Windows: the list holds the programs installed for the whole machine. Store apps and programs
installed for one user only are not included.` The devices that a selector could not decide are in
the headers [`X-Stewards-Undecided` and `X-Stewards-Undecided-Tags`](#undecided-stewards), not in `notes`.

Every device that matched has one entry, ordered by hostname and then id, and
`answered + partial + not_reached + not_available + no_data + failed + refused` equals
`devices`. `with_rows` counts the entries with at least one row. `unknown_ids` counts the ids
in `devices` that named no device for this caller. `observed_at` is the time a live answer
came. For stored facts it is the time of the last DNA update that the controller stored, or the
time the record was written when it holds no time. A connected device sends an update when a fact
changed or a fetched configuration was applied, so an older time does not mean that the device is
offline. For `custom_properties` it is the time the tags were last changed. `last_seen` is present when a heartbeat is on record.

| Outcome | Meaning |
|---------|---------|
| `answered` | The whole result; there may be no rows. For a live kind, rows that are the same in every column come once |
| `partial` | Not the whole answer; `reason` says why. For a cut list it names the limit: 8 MiB for one device, 32 MiB for one question, or a limit of the device. For stored `software` it also says when the device reported only part of its list, and for stored `firewall_state` it names the profiles that the device could not read, whose `state` is `unknown` |
| `not_reached` | Device that is asked: no open query stream of the device was found, on this node or, in a cluster, on the node to which the controller has the device connected. That node is asked when [`internal_delivery_listen_addr`](../reference/config-schema.md) is set on every node |
| `not_available` | Device that is asked: the platform has no query for the kind, or is not known, or the device cannot tell the fact; `reason` says which |
| `no_data` | Stored facts: the controller holds no such fact. A device without custom properties is `answered` with no rows |
| `failed` | Any other end; `reason` says which, for example that the controller node that holds the connection of the device could not be asked. The work on the devices ends 12 seconds after the request started |
| `refused` | The query sets do not allow the kind, or a raw query, in the tenant of the device, or the query check refuses the raw query for the device |

#### POST /api/v1/query/raw

**Required permission:** `osquery:execute`  
**Assurance:** Strong session. No presence tap.

```json
{"sql": "SELECT name, version FROM os_version", "selector": "all"}
```

| Field | Meaning |
|-------|---------|
| `sql` | One `SELECT` of 1 to 8192 bytes that passes the [query check](../architecture/modules/osquery.md#query-check) |
| `selector`, `devices` | As for `POST /api/v1/query`: give either one |

A person or an agent account that holds the permission may send a raw query when a query set that
counts for it has `allow_raw` and at least one table. Its
[own query set](#own-query-set-of-an-account) counts alone when it has one, and the sets of its roles
count otherwise, in both cases in a tenant that a role of it reaches. The query may read the
tables of the counting sets with `allow_raw` only; a table of another set is refused. This is decided for each tenant of the devices, and each device is
checked with the tables that are allowed in its own tenant. The steward checks the query again
before it runs it.

The body rules, the order of the refusals, the query limit, the alarm, the 8 live places and
the time limit are those of `POST /api/v1/query`. These steps differ:

- Step 1: there is no `INVALID_QUESTION`. An empty or wrong `sql` is refused in step 7.
- Step 5: 403 `RAW_NOT_ALLOWED` when no device is in a tenant where the sets allow raw queries,
  or when no device matched and they allow none in the tenant of the account. Otherwise the
  devices of such a tenant have the outcome `refused`.
- Step 6: raw queries hold at most 4 of the 8 live places of a node, and those of one account
  at most 2. A raw query over either number is 503 `QUERY_BUSY` too. When the account itself has 2
  running, the message says so: wait until one of them has ended. Else the
  places of the node are taken: try again in a few seconds. A raw query keeps its place until its answer is written.
- Step 7: 400 `QUERY_REFUSED` with the reason when the check passes for no device. Nothing is
  asked and no audit record is stored. When it passes for some devices, those for which it
  does not pass have the outcome `refused` with the reason, and those for which this node could not
  check it are `failed`. When it passes for no device and this node could not make one of the
  checks, the answer is 503 `QUERY_NOT_CHECKED`: try again. When the signed
  roster for the opened tables of the query is over the 1 MiB that a device takes, the answer is 500
  `OPENING_ROSTER_TOO_LONG` and nothing is asked; the roster holds the revoked certificates of the fleet. When no device matched, or the platform of none is known,
  the check must pass on one of Linux, macOS and Windows.

The answer has the form of `POST /api/v1/query`, with the `kind` `raw` and the `source` `live`.
`columns` holds the columns of all devices that have rows, each once, in the order of the
devices. The columns of one device are sorted by name, not in the order of the `SELECT`. The rows of a device have the columns that this device returned, so a row can lack
some of `columns`. Do not name a column `cfgms_cannot_tell`: the controller keeps that name for
itself. A device whose platform is not known is `not_available`, unless its tenant is
refused in step 5.

##### Audit

Before anything is read or asked, the controller stores a `fleet.question` record in the
tenant of the account and one in each other tenant that has a device in the question. A
record holds the account, the kind, its source, the filters or the raw query, and the address and user agent
of the client. The record in the tenant of the account also holds the first 1024 bytes of
the `selector` when the request had one. It also has `unknown_ids`, the number of ids in
`devices` that named no device for this caller, when there are any. A record does not hold the
answer. The filters, and the text of a raw query, are in the record of every tenant that has a device in the question,
so its auditors can read them.

`device_count` and `device_ids` are the devices of that tenant in the question for which the
query sets that count for the account allow it, also when a device is not connected or has no stored fact.
`refused_count` and `refused_device_ids` are the other ones; for a raw query also those for
which the query check refuses it. The result is `denied` when all devices of the tenant are
refused, else `success`. One record holds at most 1000 ids: a tenant with more devices has
more records, numbered with `record` and `records`, and the counts in each are those of the
whole tenant. A question that is refused as a whole has no record. When a record cannot be
stored, the answer is 503 `AUDIT_UNAVAILABLE` and nothing is asked; records of the question
that were stored before it stay.

A [question of a workflow run](../architecture/modules/osquery.md#a-question-of-a-workflow-run)
has such records too. They hold the workflow in place of the account, `run_id` and
`query_set_id`, and no address and no user agent.

The record of a raw query has the resource type `raw_query` and no filters. `tables` lists the
tables that the query reads. `query` is the text that the devices get, with one space between
its parts. The record holds it as a list of pieces: put together they are the text, without what was redacted. In a
string literal, what follows a word like `password` or `token` and an `=` or `:` is redacted, up to
the next comma or line break, or to the end of a value in double quotes. The
text outside of string literals is always whole. `query_redacted` is `true` when something was
taken out of the text.

##### Alarm

An unusual number of questions, or of target devices, raises an alarm. The alarm refuses and
stops nothing. It counts each account over a fixed window of 1 hour, on all controller nodes
that share a rate counter store, else on each node by itself. When the shared counter cannot
be used, the node counts by itself and logs a warning.

| Measure | What is counted | The alarm is raised when the count passes |
|---------|-----------------|--------------------------------------------|
| `questions` | Each question that the [query limit](#query-limit) admits, also one that is refused later | 5 times the query limit |
| `devices` | The devices that the questions target, also those that are refused | 1000 times the query limit |

The query limit is the highest of the account's roles at the time of the question. The alarm
is raised once in a window for each measure, by the first question that finds the count above
the line. When the shared counter fails within a window, a node may raise it once more by its
own count, or count too few questions to raise it.

The controller logs a warning, sends at most one mail to the administrator contacts of the tenant of
the account through the controller-wide sender, and stores a `fleet.question_alarm` record
(security event, critical) in that tenant. The record holds `account_id`, `measure`, `count`,
`line`, `query_limit`, `window`, `sender` and `notification`, which is the outcome of the
mail: `sent`, `partial`, `failed`, `not_configured` or `no_contacts`. The mail names the
account, the tenant, the measure, the count, the line, the query limit and the time. It holds
no question text and no device name. What to do:
[fleet question alarm](../operations/production-runbooks.md#fleet-question-alarm).

A workflow whose runs ask questions is counted in the same way, for each of its tenants by
itself, with a limit of 600 questions in a minute that no role changes. Its record holds
`workflow_id` in place of `account_id`, and its mail names the workflow.

### Steward Service and Process Actions

An operator can start, stop or restart a service, or end, suspend or resume a process, on
one steward. Each request is step-up gated (`steward:service-control` or
`steward:process-control`, both at strong assurance), operator-signed per action (see
[Signed Action Envelope](#signed-action-envelope)), requires a justification, and is audited.
The API checks permission, tenant scope and the ADR-025 crossing boundary, creates an action
run, queues it through the shared queue and returns `202` with the run id. It never waits for
the steward: completion arrives only on the node holding the steward session, so the caller
polls `GET /api/v1/runs/{run_id}`, which every node serves from the shared run store.

#### POST /api/v1/stewards/{id}/actions/prepare

Returns only the canonical action content and the envelope shell, so a client never
re-implements canonicalization. The nonce, expiry and targets come from
`POST /api/v1/operator-payload/sign/begin` with selector `id:<steward id>`, never from here.

**Required permission:** `steward:service-control` for `target_kind` `service`,
`steward:process-control` for `process`, `steward:decommission` for `steward`

For `target_kind` `steward` the `action` is `remove` and `target_name` is the steward ID in the
path ([Remote Removal of the Agent](#remote-removal-of-the-agent)). This kind also answers for a
steward that is not connected.

Response: `{"data": {"content": "<base64 canonical action content>", "shell": "steward-action"}}`


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/stewards/{id}/services/{name}/actions
#### POST /api/v1/stewards/{id}/processes/{pid}/actions

**Required permission:** `steward:service-control` (service), `steward:process-control` (process)

Body fields: `action` (`start|stop|restart` for a service; `end|suspend|resume` for a process),
`justification` (required, at most 1024 characters), `image` (process only: the image name the
operator saw), and `nonce`, `expires_at` and `targets` copied from the `sign/begin` envelope.
The proof is exactly one of `signature` (`algorithm`, `value`, `public_key`) or `webauthn`
(`authenticator_data`, `client_data_json`, `signature`, `credential_id`), the field names
`sign/finish` returns. The server rebuilds the action content from the parsed body and verifies
the envelope before anything is queued. `targets` must be exactly the steward in the path.

Response `202`: `{"data": {"run_id": "..."}}`

| Status | Code | Meaning |
|--------|------|---------|
| 400 | `ENVELOPE_EXPIRED` | `expires_at` is already past |
| 400 | `ENVELOPE_TTL_EXCEEDED` | `expires_at` is more than 5 minutes ahead |
| 400 | `INVALID_TARGETS` | `targets` is not exactly the path steward |
| 400 | `MISSING_JUSTIFICATION`, `INVALID_ACTION` | Malformed request |
| 401 | | Below strong assurance (step-up challenge) or tenant-crossing challenge |
| 403 | `OPERATOR_SIGNATURE_REQUIRED`, `INVALID_SIGNATURE` | No proof, or the proof does not verify for this action and steward |
| 404 | `STEWARD_NOT_FOUND` | Steward unknown or outside the caller's tenant |
| 429 | `ACTION_BUDGET_EXCEEDED` | Accepted actions by this principal in the one minute window exceeded the tenant's maximum targets setting |

The action budget is counted per principal in the cluster-visible rate counter store (a
node-local counter when none is wired) and only for requests that pass verification; a refused
request queues nothing. A [removal from many stewards](#post-apiv1stewardsremovals) counts once
for each steward it names. A queued action that is not delivered within 2 minutes ends `expired`.

#### Run fields for actions

`GET /api/v1/runs/{run_id}` returns `kind` (`script` or `steward_action`). `GET
/api/v1/runs/{run_id}/jobs` returns each job's `status` and, for an action, `result_code`:
`ok`, `self_protect`, `process_changed`, `unsupported`, `not_found`, `permission_denied`,
`failed`, `expired` or `no_result`. A script job carries a `result_code` only when the
controller ended it: `rejected`, `not_delivered`, `refused`, `locked_run_unsupported`,
`locked_run_unsigned`, `locked_run_dna_parameter`, `run_unsupported`, `deduplicated`, `expired` (a
script job whose queue entry expired, or a person's run signature that expired before it was sent) or
`no_result`. `result_detail`
carries the controller's text for an outcome it assigned itself: `expired, not run` (a steward
action), `expired in the queue, no record that it was sent` (a script job), `sent, no
result reported`, `its queue entry ended, the controller holds no result` (a script job),
`starting its run did not finish, the controller holds no result` (a script job), `refused: locked
down`, `steward too old: it does not support this action`,
`not run: the same script run was already queued for this device`, `this steward's version cannot
run a library script while it is locked down; update the steward`, `a locked steward runs a library
script only when the person who runs it signs that run`, `the person's signature for this run expired
before it reached the steward; start the run again`, `a DNA-bound parameter cannot be signed for
a locked steward`, `this steward's version cannot verify a person's run of a library script; update the
steward`, or
`rejected by steward: <reason>`, which names the steward's refusal code. The steward's raw error
text is never returned. A `self_protect` refusal is visible only as the job `result_code`;
there is no synchronous 409.

A job also carries `note` `ran without cfg API access (steward locked)` when its device reported
the result of a script it ran (`completed` or `failed`, with no `result_code`) from a command
that left out the cfg API access the script version declares because the steward was locked.
The note follows the command that reported: when an entry was sent more than once, a result
from a send with access has no note. The job keeps only the commands of its last two sends without
API access, so after a third such send a result from the command of the first has no note. An
attempt without API access that was not sent has its record undone, but the undo does not restore
the older of two commands the job kept before that attempt, so a result from that command then
has no note. A command the steward reports it could not run (for
example no logged-in user, invalid parameters, a relay or process that could not start) has
no note; a script that started and then failed (for example on its timeout) has the note when
its steward reports that it started (`script_started` on its `command_failed` event); a
steward version that does not report it gives no note for such a failure. Such a job
has `api_access_withheld` `true`, set as the result is recorded. `note` is absent on every
other job.

A script job whose `execute_script` the steward refused on receipt (for example as
`unauthenticated`) ends
`failed` with `result_code` `rejected`, exit code 1, and `result_detail`
`rejected by steward: <reason>`, where `<reason>` is one of the steward's refusal codes
(`unauthenticated`, `wrong_steward`, `stale_timestamp`, `params_too_large` or
`invalid_command`). Only the controller assigns `rejected`; nothing ran on the device, and the
execution is not sent again. Run the command again once the cause is fixed.

A locked-down steward is sent a library script only for a person's run now. Any other library
script job for it (a schedule, event, trigger's run now or API key run, a retry of an idempotent one
included) ends `failed` with `result_code` `refused` and `result_detail` `refused: locked down`. For a
first attempt nothing was sent. For a retry only the retry was not sent: an earlier attempt of the job
was sent before the steward was locked, ran on the device and failed (that attempt may still have been
running when the steward was locked).

A person's run now job for a locked-down steward whose version cannot run a library script while
locked ends `failed` with `result_code` `locked_run_unsupported`, exit code 1, and that text as
`result_detail` and `stderr`. Only the controller assigns `locked_run_unsupported`; a steward cannot
report it. Nothing was sent to the device and the execution is not sent again: update the steward,
then run the script again.

A person's run now job for a locked-down steward that can run a library script while locked, but whose
queue entry carries no readable person's run signature naming that steward (or a passkey signature
with no roster manifest for it), ends `failed` with `result_code` `locked_run_unsigned` and `result_detail` `a locked
steward runs a library script only when the person who runs it signs that run`. A signed run whose
signature expired (its `expires_at`, at most 5 minutes after signing, passed) before the controller
could send it to its steward, locked or not, is not a locked-steward refusal: it ends `failed` with
`result_code` `expired` and `result_detail` `the person's signature for this run expired before it
reached the steward; start the run again`: sign and start the run again. A signed run of a
script that declares a DNA-bound parameter (a `dna_path`, or an admin DNA binding) ends `failed` with
`result_code` `locked_run_dna_parameter` and `result_detail` `a DNA-bound parameter cannot be signed
for a locked steward`: the person cannot sign a value the controller resolves per device. Only the
controller assigns either code; a steward cannot report it. Nothing was sent to the device and the
execution is not sent again. A person's run is never retried.

A person's run now of a library script to a steward that is not locked and whose version does not
declare it verifies a person's run (`person_run_verified_v1`) ends `failed` with `result_code`
`run_unsupported`, exit code 1, and `result_detail` and `stderr` `this steward's version cannot verify
a person's run of a library script; update the steward`. Only the controller assigns it; a steward
cannot report it. Nothing was sent to the device and the execution is not sent again: update the
steward, then run the script again. A schedule, event, grant or API key run is sent to such a steward
as before.

A library script job whose pinned version the controller can never deliver (it is missing, changed or
damaged, or a permission list its relay scope is read from is damaged) ends `failed` with `result_code`
`not_delivered`, which only the controller assigns and a steward cannot report; nothing was sent to
the device. `stderr` carries the reason as text for people to read. The retry of an idempotent run
that cannot be delivered ends `failed` without that code, because an earlier attempt ran.

A library script job whose device already has the same execution queued and not yet sent (same
script, device, parameters and pinned version), or an inline command job whose device already has
the same command queued and not yet sent (same text, shell and parameters; a different text or
shell is a separate command and runs), ends `cancelled` as soon as its run starts, with
`result_code` `deduplicated` and `result_detail`
`not run: the same script run was already queued for this device`. Only the controller assigns
`deduplicated`; a steward cannot report it. Nothing is queued for that job: the queue keeps the
earlier run's entry, and the job does not follow that entry's result. A run whose jobs are all
`cancelled` ends `cancelled`, with 0 completed and 0 failed jobs; any other finished run ends `failed`
when a job failed, expired or reported no result, and `completed` otherwise. A library script job
that carries a person's run signature (`run_signature`) is its own queue entry and never ends
`deduplicated`: the signature's nonce is part of the queue's duplicate check, so it is queued beside
an identical queued run, signed or unsigned, and each such entry that is delivered runs, on a locked
or an unlocked steward. Every person's run now of a library script carries one, so a person who
runs the same script twice gets two runs; runs without a signature (schedules, events, grants, an API
key's run now) are de-duplicated as described above.

A script job (inline command or library script) whose queue entry expired (24 hours after it was
queued, by default) ends `no_result` with `result_detail` `sent, no result reported` when the
controller recorded sending its command (the command may have run), and otherwise `expired` with
`result_detail` `expired in the queue, no record that it was sent`. When the queue holds an entry of
the job that ended in another way, but the controller could not store the job's outcome at that
moment (for example during a database outage), the job is closed later, once it is older than that
queue limit, as `no_result` with `result_detail` `its queue entry ended, the controller holds no
result`. A job for which the controller had already stored `refused`, `rejected`, `not_delivered` or
`locked_run_unsupported` ends `failed` with that `result_code` instead, however its queue entry
ended. A script job that has no queue entry while its run is still `pending` past that limit belongs
to a start that stopped midway, for example because the controller stopped: it ends `no_result` with
`result_detail` `starting its run did not finish, the controller holds no result`, or `cancelled`
when the controller had already stored `deduplicated` for it. All of these carry a completion time
and, except a `cancelled` one, count as failed when the run's status is computed. A job that already
ended is never changed, also not by a cancel of its run. While a
script job is open, `dispatched_at` is the time its command was first handed to the steward; it is
absent until then.

A job whose run's origin was revoked while its command waited in the queue (the person or API key
that started the run is disabled, deleted or no longer holds `workflow:execute` in the run
tenant; for a run started by an automation grant, the grant is revoked or expired) also ends `failed`
with `result_code` `not_delivered`; nothing was sent to the device, and `stderr` reads
`not delivered: the run's origin was revoked` (the specific reason is logged, not shown). The
revocation is permanent for the run: enabling the account again does not revive it. A job already
sent keeps running on the device, but the run's relay calls are refused with `403` from the next
call on (Epic #6900).

Audit: each request (accepted or refused) writes `steward_action.request` with the verb,
target, justification and signing credential id (`signer_id`); the steward's result, or the
controller closing the action as expired, writes `steward_action_completed` or
`steward_action_expired`. Audit resource ids are the steward id.

### Terminal Tickets

A browser cannot attach an operator proof to a WebSocket upgrade. The Shell tab signs with its
passkey, posts the proof here, and receives a short-lived one-time ticket to present on the
WebSocket. Both endpoints require `terminal:create` (strong assurance); a steward outside the
caller's tenant is a `404`.

#### POST /api/v1/terminal/prepare/{steward_id}

Returns the canonical terminal-open content and the envelope shell, to feed to
`POST /api/v1/operator-payload/sign/begin`. Body: `{"terminal_shell": "bash"}`. An empty
`terminal_shell` resolves to the default for the target steward's platform (`powershell` for
`windows`, `bash` otherwise), never the controller's. A non-empty value must be a supported
shell (`400 INVALID_TERMINAL_SHELL` otherwise). A steward with no known platform returns
`409 STEWARD_PLATFORM_UNKNOWN`; pass an explicit `terminal_shell`.

Response: `{"data": {"content": "<base64 canonical content>", "shell": "terminal-open", "terminal_shell": "bash"}}`

#### POST /api/v1/terminal/tickets/{steward_id}

Verifies the operator proof over the terminal-open envelope and mints a ticket. Body:
`terminal_shell` (required, supported shell), `nonce`, `expires_at` and `targets` copied from the
`sign/begin` envelope, and exactly one of `signature` or `webauthn` (the `sign/finish` fields).
`targets` must be exactly the steward in the path, and `expires_at` at most 5 minutes ahead.

Response: `{"data": {"ticket": "<base64url>"}}`

The ticket is valid for 30 seconds and is single use: the first redemption consumes it, on any
controller node. Only its SHA-256 is stored. It is presented as the WebSocket subprotocol
`cfgms.ticket.<ticket>` alongside `cfgms.terminal.v1`; the server selects only `cfgms.terminal.v1`.

| Status | Code | Meaning |
|--------|------|---------|
| 400 | `INVALID_REQUEST`, `INVALID_TERMINAL_SHELL` | Malformed JSON, or missing or unsupported `terminal_shell` |
| 403 | `INVALID_SIGNATURE` | No proof, both proofs, an invalid proof, wrong envelope shell or steward, expired, validity above the maximum, or `targets` not exactly the steward |
| 404 | `STEWARD_NOT_FOUND` | Steward unknown or outside the caller's tenant |
| 503 | `WEBAUTHN_CEREMONY_STORE_UNAVAILABLE` | Cluster mode with no usable shared store; no ticket is minted |

#### GET /api/v1/terminal/ws/{steward_id}

Opens the terminal WebSocket. The request must offer the subprotocols `cfgms.terminal.v1` and
`cfgms.ticket.<ticket>` in `Sec-WebSocket-Protocol`; the ticket is never read from the URL, and the
response selects only `cfgms.terminal.v1`. The ticket is redeemed after the permission and tenant
checks, so a caller outside the steward's tenant (404) does not consume it. A missing, unknown,
used or expired ticket, or one minted for a different principal, tenant, web session or steward,
is `403 TERMINAL_TICKET_REQUIRED` before the upgrade (a mismatched ticket is already consumed).
The shell and operator proof come from the ticket, not the query string, and are forwarded to the
steward unchanged.

### Certificate Management

#### GET /api/v1/certificates

List certificates.

**Authentication:** Required  
**Required permission:** `certificate:list`

**Tenant scope:** a scoped caller sees only certificates whose owning steward is
within its own tenant subtree; a certificate that cannot be attributed to any
steward (a controller-internal CA/signing/server certificate) remains visible
to every caller. If the steward store needed to evaluate subtree membership is
unavailable, the request fails closed with `503 SERVICE_UNAVAILABLE` rather
than returning an unfiltered list. Root/unscoped callers see every
certificate, unfiltered.

**Parameters:**

- `steward_id` (query, optional): Filter certificates by steward ID


`tenant_id` is the tenant of the steward that owns the certificate; it is omitted when the certificate has no owning steward or the steward has no fleet record. `issued_at` is the time the certificate was issued.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/certificates/provision

Provision a new certificate for a steward.

**Authentication:** Required  
**Required permission:** `certificate:provision`

**Tenant scope:** a tenant-scoped caller may provision only for a `steward_id` with a
durable steward record inside its own subtree. A `steward_id` registered under another
tenant, and a `steward_id` with no record at all, are both refused with `403 FORBIDDEN`
— without a record the target cannot be attributed to the caller's subtree, and this
endpoint returns a signed certificate together with its private key. New-device
onboarding is therefore a root/unscoped operation, or follows the steward's
registration to a tenant. Root callers may provision for any steward, subject to the
tenant-crossing boundary (see [Tenant Scope](#tenant-scope)) for every existing steward
the certificate would name.

**Steward status:** a request whose `steward_id` or `common_name` names a revoked or
deregistered steward is refused with `409 STEWARD_NOT_ACTIVE`. The certificates that such a
steward already has can still be revoked.

**Record of the certificate:** when `common_name` has the form of a steward ID and at most
128 characters, the certificate is recorded for every node of the cluster before the
response is sent. When the record cannot be written, the certificate is revoked and the
request fails with `500 INTERNAL_ERROR`.

**Certificate subject:** for a tenant-scoped caller, `common_name` is always the
resolved steward's own ID and `organization` is always the steward certificate
organization; an explicit value for either is accepted only when it already matches,
and refused with `403 FORBIDDEN` otherwise. The subject — not `steward_id` — is what
peers authenticate on, so a request-supplied subject would let a caller pass the
containment check with one steward and receive a certificate naming another. A root
caller may choose `common_name`. For every caller, the certificate's organization is
always the steward certificate organization — any other `organization` is refused with
`403 FORBIDDEN` — and a `steward_id` or `common_name` naming a controller cluster node is
refused with `403 FORBIDDEN`, so this endpoint never mints a controller peer identity.
When the cluster membership cannot be read, the answer is `503 SERVICE_UNAVAILABLE` and no
certificate is issued.

**Validity ceiling:** `validity_days` may not exceed 825. A request above the ceiling
is refused with `400 BAD_REQUEST` — the requested period is never silently clamped
down to the maximum.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/certificates/signing/rotate

Rotate the controller's payload/client signing CA certificate, issuing a new one and
retiring the old one after an overlap window.

**Authentication:** Required (mTLS admin certificate, `AssuranceStrong`)  
**Required permission:** `certificate:rotate`

**Caller:** a certificate-authenticated root principal (admin certificate). A root web or
`cfg` session is refused with `403 FORBIDDEN`: rotation replaces the chain every steward
verifies operator commands against.

**Tenant scope:** the signing CA is a single fleet-wide resource, not owned by any
one tenant — rotating it replaces the chain every tenant's certificates verify
against. Available to unscoped (root) administrators only; a tenant-scoped caller
receives `403 FORBIDDEN` regardless of the permission grant.

**Request Body (optional):**

```json
{
  "overlap_days": 7,
  "force": false
}
```

**Response:**

```json
{
  "data": {
    "old_serial": "123456789",
    "new_serial": "987654321",
    "overlap_days": 7,
    "stewards_notified": 42,
    "overlap_expires_at": "2026-01-19T10:30:00Z"
  },
  "timestamp": "2025-01-12T10:30:00Z"
}
```

**Clustered controllers:** a rotation through any node is one cluster-wide event. The
node claims a cluster-wide rotation claim, generates the new certificate, stores its key
in the shared secret store, moves the shared cursor and releases the claim. Every node
then signs with the new certificate; no signing key is written to a node's local disk.

**Errors:**

| Status | Code | Meaning |
|--------|------|---------|
| 409 | `ROTATION_IN_PROGRESS` | The previous overlap window is still open (without `force`), or another node is rotating right now. Retry later; `force: true` bypasses the overlap guard but still waits for an in-flight rotation. |
| 409 | `SIGNING_MIGRATION_PENDING` | The cluster still signs with per-node local keys and has not moved to the shared signing identity. Rotation is refused until the migration completes; nothing is changed. |

**Audit:** every successful rotation records a `signing_certificate_rotated` audit event
(`security_event`, severity high) with `operator_serial`, `old_serial`, `new_serial`,
`node_id` (the controller node that performed it), `overlap_days` and
`overlap_expires_at`. No certificate or key material is recorded.

#### POST /api/v1/certificates/signing/revoke

Withdraw one named signing certificate from the whole fleet immediately. The serial is
recorded in the revocation store with a signing-certificate reason (visible to every
controller node), retired from the rotation cursor when it is the rotating serial, and
sent to every steward as `retire_serials` in a `push_signing_cert` command. A steward
that is offline receives the same instruction in the push it already gets when it
reconnects.

**Authentication:** Required (mTLS admin certificate, `AssuranceStrong`)  
**Required permission:** `certificate:rotate`

**Caller:** the same gates as rotation: a certificate-authenticated root principal. A
tenant-scoped caller, a principal below `AssuranceStrong` and a session without an admin
certificate serial are refused with `403 FORBIDDEN`.

**Request Body:**

```json
{
  "serial": "123456789",
  "reason": "key exposed in a build log"
}
```

`serial` is required and must be a certificate serial number (alphanumeric, with internal
hyphens, at most 128 characters). `reason` is optional and at most 256 characters.

**Response:**

```json
{
  "data": {
    "serial": "123456789",
    "stewards_notified": 42,
    "retired_from_cursor": true
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

**Errors:**

| Status | Code | Meaning |
|--------|------|---------|
| 400 | `VALIDATION_ERROR` | Missing or malformed `serial`, or a `reason` over 256 characters. |
| 409 | `CURRENT_SIGNING_CERT` | The serial is the current signing certificate. Rotate first (with `overlap_days: 0`), then revoke the superseded serial. |

**Audit:** every successful revoke records a `signing_certificate_revoked` audit event
(`security_event`, severity high) with `operator_serial`, `serial`, `reason`,
`stewards_notified` and `retired_from_cursor`. No certificate or key material is recorded.

When a rotation's overlap window ends, the leader controller sends the same
`retire_serials` instruction for the rotating serial without an operator request and
records a `signing_certificate_retired` audit event.

#### POST /api/v1/certificates/signing/elect

Name one existing node-local signing certificate as the cluster's shared signing
certificate (Issue #4796). Use it only when the shared signing cursor is empty and the
cluster is still in `legacy_local` mode: the controller never picks a certificate itself,
and with neither a cursor nor an explicit election the cluster stays in `legacy_local`
mode. The election creates the cursor (create-if-absent), so it never overrides an
existing one. See [Cluster Signing Identity Migration](../operations/cluster-signing-migration.md).

**Authentication:** Required (mTLS admin certificate, `AssuranceStrong`)  
**Required permission:** `certificate:rotate`

**Caller:** the same gates as rotation: a certificate-authenticated root principal. A
tenant-scoped caller, a principal below `AssuranceStrong` and a session without an admin
certificate serial are refused with `403 FORBIDDEN`.

**Request Body:**

```json
{
  "serial": "123456789"
}
```

`serial` is required and must be the serial of a certificate that a node has already
validated and imported into the migration namespace.

**Response:**

```json
{
  "data": {
    "serial": "123456789"
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

**Errors:**

| Status | Code | Meaning |
|--------|------|---------|
| 400 | `VALIDATION_ERROR` | Missing or malformed `serial`, or invalid JSON. |
| 400 | `SERIAL_NOT_MIGRATED` | The serial is not in the migration namespace, so it was never validated or imported. |
| 409 | `ALREADY_ELECTED` | A cursor already exists; the message names its serial. Nothing is changed. |
| 409 | `NOT_CLUSTER_MODE` | The controller has no shared signing key store. |

**Audit:** every successful election records a `signing_certificate_elected` audit event
(`security_event`, severity high) with `operator_serial` and `serial`. No certificate or key
material is recorded.

#### GET /api/v1/certificates/signing/migration

Progress of moving the stewards onto the shared signing certificate (Issue #4797): the
shared serial, how many stewards exist, how many have confirmed the shared certificate,
and a bounded list of those that have not. See
[Cluster Signing Identity Migration](../operations/cluster-signing-migration.md#moving-stewards-to-the-shared-certificate).

**Authentication:** Required (mTLS admin certificate, `AssuranceStrong`)  
**Required permission:** `certificate:list`

**Caller:** the same gates as rotation: a certificate-authenticated root principal. A
tenant-scoped caller, a principal below `AssuranceStrong` and a session without an admin
certificate serial are refused with `403 FORBIDDEN`. The report is fleet-wide and
tenant-independent.

**Response:**

```json
{
  "data": {
    "shared_serial": "123456789",
    "stewards": 120,
    "confirmed": 118,
    "unconfirmed_steward_ids": ["steward-017", "steward-094"],
    "unconfirmed_truncated": false
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

`unconfirmed_steward_ids` is sorted and holds at most 100 IDs; `unconfirmed_truncated` is
`true` when more stewards are unconfirmed than listed.

**Errors:**

| Status | Code | Meaning |
|--------|------|---------|
| 409 | `NOT_SHARED_MODE` | The cluster has no shared signing certificate yet, so there is nothing to report. |
| 503 | `SERVICE_UNAVAILABLE` | The controller has no steward migration service (no transport configured). |

### Signing Credentials

#### POST /api/v1/signing-credential/request

Issue a CSR-based payload-signing certificate (Issue #3693): the caller generates an
ECDSA P-256 keypair locally and submits only the public key here. The CA never sees
a private key for this credential.

**Authentication:** Required (mTLS admin certificate, `AssuranceStrong`)  
**Required permission:** `signing-credential:request`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="signing-credential:request"` in the challenge.

**Tenant scope:** the issued credential is bound exclusively to the caller's own
identity (`CommonName`/`ClientID` are always the authenticated principal's own, never
request-supplied) — there is no separate target resource to contain. An unset
caller scope is refused with `403 FORBIDDEN` (Issue #4316 fail-closed contract).

**Account binding:** the certificate carries the caller's account ID in a CFGMS
account-binding extension; verifiers authorize against that ID, and the `CommonName` is
display-only. An admin certificate with no bound account is refused at authentication
with `403 ADMIN_CERT_UNBOUND`, and a scoped API key is refused by the assurance floor with
`403 INSUFFICIENT_PERMISSIONS`, before the handler runs. The handler refuses any other
principal that is not account-bound with `403 ACCOUNT_BINDING_REQUIRED`. In each case
nothing is issued. A certificate issued without the extension is refused by the
controller and the steward; request a new credential.

**Name:** a principal whose name is the ID of a controller cluster node is refused with
`403 FORBIDDEN`. When the cluster membership cannot be read, the answer is
`503 SERVICE_UNAVAILABLE`. In both cases nothing is issued.

**Request Body:**

```json
{
  "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...ECDSA P-256 SubjectPublicKeyInfo...\n-----END PUBLIC KEY-----"
}
```

**Response (201 Created):**

```json
{
  "data": {
    "certificate_pem": "-----BEGIN CERTIFICATE-----\n...",
    "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\n...",
    "serial_number": "123456789",
    "expires_at": "2027-01-12T10:30:00Z"
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

### Credential Renewal

#### POST /api/v1/credential-renewal

Renew an enrolment-issued credential before it expires: the renewing host presents
its expiring certificate over mutual TLS to prove identity and submits a CSR for a
freshly generated keypair. The controller signs, binds, and revokes-and-unbinds the
old certificate in one operation.

**Authentication:** the expiring certificate itself, presented over mutual TLS — no
API key or session credential can substitute for it.  
**Required permission:** none (gated entirely by certificate possession); no route
permission is registered for this endpoint.

**Tenant scope:** renewal is scoped exclusively to the account resolved from the
presented certificate's own serial — there is no separate caller-supplied target.
An unset caller scope, or one that disagrees with the resolved account's own tenant,
is refused with `403 NO_ACCOUNT_BINDING` (Issue #4316 fail-closed contract).

**Name:** an account whose username is the ID of a controller cluster node is refused with
`403 FORBIDDEN`. When the cluster membership cannot be read, the answer is
`503 SERVICE_UNAVAILABLE`. In both cases the presented certificate stays valid.

**Request Body:**

```json
{
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----"
}
```

**Response (200 OK):**

```json
{
  "data": {
    "certificate_pem": "-----BEGIN CERTIFICATE-----\n...",
    "ca_certificate_pem": "-----BEGIN CERTIFICATE-----\n...",
    "serial_number": "987654321",
    "account_id": "550e8400-e29b-41d4-a716-446655440000",
    "granted_markers": ["admin"],
    "expires_at": "2027-01-12T10:30:00Z"
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

### RBAC Management

#### GET /api/v1/rbac/permissions

List available permissions.

**Authentication:** Required  
**Required permission:** `rbac:list-permissions`

**Parameters:**

- `resource_type` (query, optional): Filter permissions by resource type


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### GET /api/v1/rbac/permissions/{id}

Get a specific permission by ID.

**Authentication:** Required  
**Required permission:** `rbac:read-permission`

**Parameters:**

- `id` (path): Permission ID, as `GET /api/v1/rbac/permissions` lists it (for example
  `steward.read`): letters, digits, `-`, `_` and `.`, at most 255 bytes. Any other form is
  refused with `400 VALIDATION_ERROR`

#### GET /api/v1/rbac/roles

List roles: the authenticated caller's own tenant roles plus system roles.

**Authentication:** Required  
**Required permission:** `rbac:list-roles`

**Tenant scope:** derived from the authenticated session. A `tenant_id` query
parameter is ignored — it cannot be used to read another tenant's roles. Requests
without a session tenant are rejected with `401`.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/rbac/roles

Create a new role in the caller's own tenant or a tenant below it.

**Authentication:** Required  
**Required permission:** `rbac:create-role`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="rbac:create-role"` in the challenge. The root agent account does not hold
`rbac:create-role`. Any other account with a passkey that holds it completes this request,
tenant-scoped accounts included, for a target in its own tenant or a tenant below it. The tap adds no
permission: an account without `rbac:create-role` is refused with `403 INSUFFICIENT_PERMISSIONS`,
and so is an API key on this route.

**Justification:** the `X-Justification` header is required, 10-1000 bytes. A request
without it, or with one of another length, is refused with `400 JUSTIFICATION_REQUIRED`.

**Tenant scope:** `tenant_id` is the caller's own tenant or a tenant below it. A tenant account
may omit it: the role is then created in the account's own tenant. Any other tenant, a parent or
a sibling included, is refused with `400 TENANT_SCOPE_VIOLATION`. A root caller needs a tenant
crossing for a client tenant (`401` with the crossing challenge) and names the tenant itself: a
role it creates without `tenant_id` belongs to no tenant. The role `id` is assigned by the
server; a body `id` is ignored.

**Permissions:** `permissions` holds at most 100 IDs that `GET /api/v1/rbac/permissions` lists,
for example `steward.read`. An ID that is not listed is refused with `400 UNKNOWN_PERMISSION`,
and the message names it.

**Validation:** `name` is required, at most 128 characters; `description` at most 512
characters; neither may contain control characters (`400 INVALID_ROLE`). A malformed permission
ID or a list of more than 100 is refused with `400 VALIDATION_ERROR`. An empty or omitted
`permissions` makes a role with no permission.

**Query set:** `query_set_id` is optional; a role created without it has
`minimal-technician`. See [Query sets](#query-sets).

**Query limit:** `query_limit` is optional, 1 to 6000; a role created without it, or with 0,
has 60. Another value is `400 INVALID_QUERY_LIMIT`. See [Query limit](#query-limit).

A refused request stores nothing.

Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### GET /api/v1/rbac/roles/{id}

Get a specific role by ID.

**Authentication:** Required  
**Required permission:** `rbac:read-role`

**Parameters:**

- `id` (path): Role ID, as `GET /api/v1/rbac/roles` lists it (for example `steward.service` or
  `<tenant>.tenant.viewer`): letters, digits, `-`, `_` and `.`, at most 255 bytes. Any other
  form is refused with `400 VALIDATION_ERROR`

**Tenant scope:** readable roles are those of the caller's own tenant and the tenants below it,
plus system roles. Another tenant's role returns `404 ROLE_NOT_FOUND` (the response does not
confirm that it exists), or, for a root caller without a tenant crossing, `401` with the
crossing challenge.

`permissions` is what the role holds as stored, also when the controller does not list one of
the IDs.

#### PUT /api/v1/rbac/roles/{id}

Update an existing role of the caller's own tenant or a tenant below it.

**Authentication:** Required  
**Required permission:** `rbac:update-role`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="rbac:update-role"` in the challenge.

**Parameters:**

- `id` (path): Role ID: letters, digits, `-` and `_`. The ID of a built-in role holds a `.`
  and is refused with `400 VALIDATION_ERROR`: built-in roles, the system roles included, are
  read-only, except for the [query limit](#query-limit) of a default tenant role

**Justification:** as for `POST /api/v1/rbac/roles`.

**Tenant scope:** a role of any other tenant returns `404 ROLE_NOT_FOUND`, or, for a root
caller without a tenant crossing, `401` with the crossing challenge. `tenant_id` may be
omitted; one that differs from the role's tenant returns `400 TENANT_IMMUTABLE` — a role's tenant cannot be reassigned
through an update. Tenant scope, system-role status, hierarchy links and creation
time are carried over from the stored role.

**Request Body:** `name`, `description` and `permissions`, validated as for
POST /api/v1/rbac/roles, and optionally `query_set_id`. They replace the stored values. An ID
that is not listed is refused also when the role already holds it: leave it out to remove it.
Without `query_set_id`, or with an empty one, the role keeps its query set. An update does
not change the query limit: a `query_limit` that is neither 0 nor the stored value is
`400 INVALID_QUERY_LIMIT`. Change it with
[`PUT /api/v1/rbac/roles/{id}/query-limit`](#query-limit).

#### DELETE /api/v1/rbac/roles/{id}

Delete a role of the caller's own tenant or a tenant below it.

**Authentication:** Required  
**Required permission:** `rbac:delete-role`

**Parameters:**

- `id` (path): Role ID: letters, digits, `-` and `_`. The ID of a built-in role holds a `.`
  and is refused with `400 VALIDATION_ERROR`: built-in roles, the system roles included, are
  read-only, except for the [query limit](#query-limit) of a default tenant role

**Justification:** as for `POST /api/v1/rbac/roles`.

**Tenant scope:** a role of any other tenant returns `404 ROLE_NOT_FOUND`, or, for a root
caller without a tenant crossing, `401` with the crossing challenge.

#### Query sets

A query set names the fact kinds and osquery tables a caller may ask for, and whether it
allows raw queries (`allow_raw`). With a set that allows them, a person and an agent account
alike may write a raw query; API keys and scripts may not. Every role has one set
(`query_set_id` in the role create, read, list and update bodies), and an account may have
[its own](#own-query-set-of-an-account).
[`POST /api/v1/query`](#questions-about-the-fleet) enforces the fact kinds of the sets, and
[`POST /api/v1/query/raw`](#post-apiv1queryraw) the tables of the sets that allow raw queries.
A set does not change who holds `osquery:execute`.

| Route | Permission | Assurance |
|---|---|---|
| `GET /api/v1/rbac/query-sets` | `rbac:list-query-sets` | Strong |
| `GET /api/v1/rbac/query-sets/kinds` | `rbac:list-query-sets` | Strong |
| `GET /api/v1/rbac/query-sets/{id}` | `rbac:read-query-set` | Strong |
| `POST /api/v1/rbac/query-sets` | `rbac:create-query-set` | Strong and a presence tap |
| `PUT /api/v1/rbac/query-sets/{id}` | `rbac:update-query-set` | Strong and a presence tap |
| `DELETE /api/v1/rbac/query-sets/{id}` | `rbac:delete-query-set` | Strong and a presence tap |
| `POST /api/v1/rbac/query-sets/{id}/tables/{table}/open/begin` and `/finish` | `rbac:open-risky-table` | Strong; the passkey assertion of the ceremony is the tap |

**Assurance:** the three writes (`POST`, `PUT` and `DELETE`) take a Strong session and a presence
tap: a fresh `X-Presence-Token` for each request. The reads take no tap.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with the permission of the
route in the challenge: `permission="rbac:create-query-set"`
for `POST`, `permission="rbac:update-query-set"` for `PUT` and
`permission="rbac:delete-query-set"` for `DELETE`.

**Shipped sets** are `minimal-technician`, `agent-default` and `all`. They are computed by
the controller from the reviewed table list, are marked `read_only`, and a change is
`403 SHIPPED_QUERY_SET_IMMUTABLE`. Fact kinds marked `private` (they return command lines,
arguments or script text) are in `all` only, among the shipped sets. In the catalogue of
`/query-sets/kinds`, `command_lines` marks a table that is not private but shows command
lines or script text, where people put passwords: a set with raw queries opens them.

**Custom sets** belong to a tenant. The body of a create or update holds `name`,
`description`, `fact_kinds`, `tables`, `allow_raw`, and on create optionally `tenant_id`
(default: the session tenant, for a root caller the root tenant). The server assigns the ID.
A `name` holds ASCII letters, digits, space, `-`, `_` and `.`, and starts with a letter or a
digit. It is unique in its tenant, ignoring letter case (`409 QUERY_SET_NAME_TAKEN`). A
tenant holds at most 200 sets (`409 QUERY_SET_LIMIT`). An update replaces the whole set
and carries the `version` it was made from; a different stored version is
`409 VERSION_CONFLICT`. An unknown body field is refused. A save is refused with
`400 INVALID_QUERY_SET` for a shipped name or one that differs from it only in letter case,
spaces, `_`, `.` or `-`, an unknown fact kind, a table that is not
reviewed or is closed, a risky table that has no opening in the set, or a fact kind whose
tables are not all in the set. A read shows what the set grants now: a table that is closed,
a table that is risky on every platform and has no opening, and each fact kind that needs one
of them, are left out.
The [osquery page](../architecture/modules/osquery.md#safe-table-review) describes closed,
risky and safe tables.

An update keeps the opening of each table that stays in `tables`, and removes the opening of
each table that is left out, also for a table that is safe on some platform. An update makes
no opening, and a create holds no table that is risky on every platform. A body with `openings`
is refused.

**Opening a risky table** lets one custom set read one table of the risky group. A person
with `rbac:open-risky-table` for the tenant of the set signs it with a passkey, over a web
session. Only a person opens a table: an agent account, which is an account with
`allow_software_authenticator`, cannot, in any tenant and whatever permissions it has. An opening
serves [raw queries](#post-apiv1queryraw) only, so it has an effect only in a set with `allow_raw`.

An opening counts for every holder of the set, and not only for those who have it today. It counts
for a person or an agent account that gets the set later, and it takes effect when `allow_raw` is
turned on later. It counts in the tenant of the set and in every tenant below it: the administrators
there may give the set to their own roles and accounts. Nobody is asked again when that happens.

- `POST .../tables/{table}/open/begin` takes `{"version": N}`, the version of the set the
  person looked at. It returns `assertion` (the WebAuthn options), `envelope` (what the
  assertion signs), `table`, `risks` (`platforms` and `reason`), `closed_on` and `query_set`
  (`id`, `tenant_id`, `name`, `version`, `allow_raw`). A client shows `risks`, `closed_on` and
  `allow_raw` before the person signs: `reason` is the text of the table review. `table` is written in lower case. A
  table that was not reviewed, is closed or is safe on every platform that has it is
  `400 INVALID_QUERY_SET`; another version is `409 VERSION_CONFLICT`; a table with a usable
  opening is `409 TABLE_ALREADY_OPEN`; an account without the permission, and every agent
  account, is `403`; an account without a passkey is `409 NO_CREDENTIALS`.
- `POST .../tables/{table}/open/finish` takes the assertion as its body and returns the set.
  The ceremony can be finished once. The permission is checked again (`403`), and then the version:
  a set that was changed after begin, in any part, is `409 VERSION_CONFLICT`, also when another
  person finished at the same time. At the same version, a path that names another set or another
  table than begin did is `409 TABLE_OPENING_CHANGED`. The
  table is then in `tables`, the opening replaces an unusable one, and the version rises by one.

A read shows `openings`, when the set has any: `table`, `opened_by` (account ID),
`opened_by_name` (when the account exists), `opened_at`, `usable` and `reason`. `opened_by` and
`opened_by_name` are absent when the caller may not read the account of the person: when it is not
in the caller's tenant or a tenant below it, as that of a root administrator, and for a root caller
when it is in a client tenant that the caller has no
tenant crossing (see [Tenant Scope](#tenant-scope)) into. They are also absent for a deleted account,
unless the caller needs no crossing at all. `usable` is
`false`, with a reason, when the account of the person is deleted or disabled or does not hold
the permission for the tenant of the set, when it is an agent account now, or when the passkey is
not registered. To a reader to whom the
person is hidden the reason is only `the person who opened the table may no longer open it`. The
controller does not send such an opening, and a steward
refuses it. The table stays in `tables`, so that it can be sent back in an update. A set of a
tenant above the caller's shows `table` and `usable` only.

To close a table, leave it out of `tables` in an update. The controller then no longer sends the
opening, but [the signature itself stays valid](../architecture/modules/osquery.md#what-the-signature-does-not-stop)
for a thief who can use the controller's signing key.

The catalogue of `/query-sets/kinds` has `risky_tables`: `name`, `risks` (`platforms` and
`reason`) and `closed_on`, the platforms on which the table is closed.

**Tenant scope:** as for roles. A set outside the caller's subtree that the list does not show is
`404 QUERY_SET_NOT_FOUND`, and a client tenant's set needs a tenant crossing from a root
caller. The list holds the shipped sets, the sets of the caller's tenant and the sets of
tenants under an active crossing. It also holds the sets of the tenants above the caller's,
because a role may name them: these are `read_only` and show only `id`, `tenant_id`, `name`,
`description`, `fact_kinds`, `tables` and `allow_raw`. `GET /api/v1/rbac/query-sets/{id}`
returns such a set in the same form; a change or delete of it is `404 QUERY_SET_NOT_FOUND`. A role may name a shipped set, or a custom set of its own
tenant or of a tenant above it; any other ID is `400 INVALID_QUERY_SET`, with the same text
as an ID that does not exist. A set that a role or an account uses is not deleted
(`409 QUERY_SET_IN_USE`); the message is `Query set is in use by N role(s) and M account(s)
in your scope`, and it counts those in the caller's scope.
Deleting a tenant deletes its sets.

A create that names a tenant that does not exist is `400 INVALID_QUERY_SET`; a caller whose
scope does not hold the named ID gets the scope refusal instead.

**People only:** a script relay run and every other automation caller is refused with
`403 INSUFFICIENT_PERMISSIONS` when it creates, changes or deletes a set, opens a table, or
changes the set of a role or of an account, whatever its permission list says.

**Audit:** `query_set.create`, `query_set.update`, `query_set.delete`,
`role.query_set_change` and `subject.query_set_change` are stored before the change, with the result `success`. When the
store then refuses the change (for example `409 QUERY_SET_NAME_TAKEN`), a second record of
the same action follows with the result `failure`: a `failure` record after a `success` record
of the same change means that nothing was changed. The first record stays as it was stored.
A set's record lists its fact kinds and tables, and for an update also
what was added and removed and the previous `allow_raw`. The record of an update and that of a
delete have `openings_removed`, the opened tables whose opening goes. The record of an
opening, `query_set.open_table`, also has the table, the reasons and platforms of its risk and the
credential ID. The record of a role or an account
holds the previous set, the new set and the justification. When
the record cannot be stored the request is refused with `503 AUDIT_UNAVAILABLE` and nothing
changes.

**`PUT /api/v1/rbac/roles/{id}/query-set`** changes the query set of a role and nothing
else, with the body `{"query_set_id": "<set-id>"}`. It takes the tenant rules of a role update
and the `role.query_set_change` audit record.
`X-Justification` (10 to 1000 characters) is required here, and in a role create or update
that names a new set: without it the answer is `400 JUSTIFICATION_REQUIRED`. When the set was
changed by someone else in between, the answer is `409 VERSION_CONFLICT` and nothing changes.
Use it to change the set, so that a permission change made at the same time is not
overwritten.

**Required permission:** `rbac:update-role`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="rbac:update-role"` in the challenge.

With `cfg`: `cfg query-set list|show|kinds|create|update|delete`, and
`cfg role set-query-set <role-id> --query-set <set-id> --justification <text>`.

#### Own query set of an account

An account may have a query set of its own. It decides what the account may ask, alone, in
place of the sets of its roles, in every tenant that at least one role of the account
reaches. It can allow more or less than the roles do. In a tenant that no role reaches it
grants nothing. An own set that does not exist, or that is a custom set of a tenant that is
not the account's or above it, grants nothing: the sets of the roles do not apply instead.
The query limit still comes from the roles.

**`PUT /api/v1/rbac/subjects/{id}/query-set`**, with the account ID and the body
`{"query_set_id": "<set-id>"}`, sets it; `""` takes it away, and the sets of the roles apply
again. A body without `query_set_id` is `400 INVALID_QUERY_SET`. The account may name a
shipped set, or a custom set of its own tenant or of a tenant above it; any other ID is
`400 INVALID_QUERY_SET`. A subject that is no account is `400 NOT_AN_ACCOUNT`. The tenant
rules are those of [assigning a role](#accounts-and-rbac-roles), and
`X-Justification` (10 to 1000 characters) is required. The stored value given again is `200`
and nothing is written. When the set was changed by someone else in between, the answer is
`409 VERSION_CONFLICT` and nothing changes. The change is recorded as
`subject.query_set_change`. No other request body sets this value.
`cfg account set-query-set <username> --query-set <set-id> --justification <text>` calls it,
and `--remove` in place of `--query-set` sends `""`. `cfg account show-query-set <username>`
reads the value.

While nodes of the previous version still run, such a node answers from the sets of the
roles. An own set limits an account only when every node is upgraded. The own set stays
when the roles of the account are revoked, and counts again when the account gets a role.

**Required permission:** `rbac:update-role`, as for the query set of a role  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="rbac:update-role"` in the challenge.

**`GET /api/v1/rbac/subjects/{id}/query-set`** returns `{"id": "...", "query_set_id": "..."}`,
empty for none. **Required permission:** `rbac:list-subject-roles`.

An account that moves to another tenant loses its roles and its own set. The audit event
`account.roles_removed` names the removed roles (`role_ids`) and the removed own set
(`removed_query_set`), also when the account had no role. Deleting an account removes both.

#### Query limit

Every role has a query limit (`query_limit` in the role create, read, list and update bodies
and in `GET /api/v1/rbac/subjects/{id}/roles`): the number of questions one holder of the
role may ask in a minute, 1 to 6000, 60 unless another is chosen.
[`POST /api/v1/query`](#questions-about-the-fleet) and
[`POST /api/v1/query/raw`](#post-apiv1queryraw) count the questions together and enforce the
limit. The lines of the
[alarm](#alarm) on unusual use are multiples of the limit, so they follow a change of it.

**`PUT /api/v1/rbac/roles/{id}/query-limit`** changes the limit of a role and nothing else,
with the body `{"query_limit": 120}`. It takes an `X-Justification` header (10 to 1000
characters) and the tenant rules of a role update;
system roles are refused, and so is an automation caller (`403 INSUFFICIENT_PERMISSIONS`).
A value outside 1 to 6000 or an unknown body field is `400 INVALID_QUERY_LIMIT`. The stored
value given again is `200` and nothing is written. When the limit was changed by someone
else in between, the answer is `409 QUERY_LIMIT_CONFLICT` and nothing changes.

**Required permission:** `rbac:update-role`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="rbac:update-role"` in the challenge.

**Audit:** `role.query_limit_change`, with the previous limit, the new limit and the
justification, is stored before the change with the result `success`. As for a
[query set](#query-sets), a `failure` record after it means that nothing was changed. When it cannot be stored the request is refused with `503 AUDIT_UNAVAILABLE`. A
role create with a limit other than 0 or 60 needs a person and is recorded the same way (previous
limit 0); when it also names a query set, the one record is `role.query_set_change` and
holds both.

With `cfg`: `cfg role set-query-limit <role-id> --per-minute <n> --justification <text>`;
`cfg role assigned --account <username>` shows the set and limit of each role.

**Agent role:** each new tenant gets the default role Tenant Agent
(`<tenant>.tenant.agent`): read-only, query set `agent-default`, 600 per minute. The limit of a
default tenant role can be changed as above; its name, permissions and query set cannot. For
an existing tenant a person creates a role with that set and limit with
`POST /api/v1/rbac/roles` (no `cfg` command creates an RBAC role):

```json
{"name": "Agent", "tenant_id": "<tenant-id>",
 "permissions": ["steward.read", "config.read", "module.read", "tenant.read"],
 "query_set_id": "agent-default", "query_limit": 600}
```

To give an existing custom role that set and limit:

```bash
cfg role set-query-set <role-id> --query-set agent-default --justification "<text>"
cfg role set-query-limit <role-id> --per-minute 600 --justification "<text>"
```

### API Key Management

The console's API keys page (`/api-keys`) creates, lists and deletes keys using these endpoints.

#### GET /api/v1/api-keys

List API keys.

**Authentication:** Required  
**Required permission:** `api-key:list`

**Tenant scope:** only API keys belonging to the caller's own tenant are
returned — an exact tenant match, not a subtree (unlike most list endpoints in
this document). A request with no resolved tenant is rejected with
`401 AUTHENTICATION_REQUIRED`.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/api-keys

Create a new API key.

**Authentication:** Required  
**Required permission:** `api-key:create`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="api-key:create"` in the challenge. The root agent account does not hold
`api-key:create`. Any other account with a passkey that holds it completes this request,
tenant-scoped accounts included, for a target in its own tenant or a tenant below it. The tap adds no
permission: an account without `api-key:create` is refused with `403 INSUFFICIENT_PERMISSIONS`,
and so is an API key on this route.

**Tenant scope:** the created key's `tenant_id` (explicit, or the caller's own
tenant when omitted) must equal or descend from the caller's own tenant subtree —
a tenant-scoped caller cannot mint a key for a sibling tenant by an out-of-scope
`tenant_id`. Root callers may target any tenant, subject to the tenant-crossing
boundary (see [Tenant Scope](#tenant-scope)). A caller may also only
grant a `permissions` entry it itself holds — a caller cannot mint a key with a
permission it does not have, independent of the tenant check.

**Note:** The actual API key is only returned upon creation. Store it securely as it cannot be retrieved later.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### GET /api/v1/api-keys/{id}

Get a specific API key (metadata only — the key value is not returned after creation).

**Authentication:** Required  
**Required permission:** `api-key:read`

**Tenant scope:** a key owned by another tenant returns `404 KEY_NOT_FOUND` (not
`403`) — the same response as an unknown ID, so this endpoint cannot be used to
probe for a key's existence across tenants. Root/unscoped callers may read any key.

**Parameters:**

- `id` (path): API key ID

#### DELETE /api/v1/api-keys/{id}

Delete an API key. The key is immediately invalidated.

**Authentication:** Required  
**Required permission:** `api-key:delete`

**Tenant scope:** a key owned by another tenant returns `404 KEY_NOT_FOUND` (not
`403`) and is not deleted — the same response as an unknown ID. Root/unscoped
callers may delete any key.

**Parameters:**

- `id` (path): API key ID

#### cfg commands

`cfg api-key` drives the same routes as the console page. Common flags: `--url`, `--tls-insecure`, `--server-name`; `--output json` prints JSON.

| Command | Route | Required permission |
|---|---|---|
| `cfg api-key list` | `GET /api/v1/api-keys` | `api-key:list` |
| `cfg api-key get <id>` | `GET /api/v1/api-keys/{id}` | `api-key:read` |
| `cfg api-key create --name <name> --permission <permission>... [--expires <duration \| RFC 3339>] [--tenant <id>] [--store-credential <target>]` | `POST /api/v1/api-keys` | `api-key:create` |
| `cfg api-key revoke <id>` | `DELETE /api/v1/api-keys/{id}` | `api-key:delete` |

**Credentials.** `create` and `revoke` need a Strong credential: the admin mTLS bundle or a `--authenticator` passkey session. `create` also needs a presence check: with the admin bundle `cfg` prints a code and a confirmation URL and retries once you touch your key in the browser; with `--authenticator` the agent's own passkey answers it, so a tenant-scoped agent account that holds `api-key:create` completes it for a key in its own tenant (see [Presence-protected actions](../administration/operator-credentials.md#presence-protected-actions)); the root agent account does not hold `api-key:create`. A `cfg login` or `cfg connect` browser session is Basic: it can `list` and `get`, and the controller refuses `create` and `revoke` from it with a step-up challenge that `cfg` reports as an error.

**Where the key goes.** `create` writes the key to stdout, alone on one line, and the id, name, tenant and expiry to stderr. With `--output json` stdout carries the create response, including `key`. The key is shown once.

With `--store-credential <target>` the key goes to the OS secret store instead, as the item `cfgms/api-key/<target>` (service `cfgms` in the macOS keychain and a Linux Secret Service; a generic credential of that name in the Windows Credential Manager, kept across logoff). `<target>` is 1 to 128 letters, digits, `.`, `_` or `-`, and not `.` or `..`. stdout then carries only the key id and expiry; with `--output json`, the create response without `key`. Before it calls the controller, `cfg` checks that a persistent OS secret store is open and that the item does not exist, and refuses otherwise, so no key is created that cannot be stored. Right before the write it checks the item again and does not replace an item it finds then. If the write fails after the key was created, `cfg` does not show the key: it exits non-zero with the key id and the `cfg api-key revoke <id>` command to remove it.

`list` and `get` never show the key. `--expires` takes a duration such as `720h` or an RFC 3339 time in the future; without it the key has no expiry. A refusal from the controller is reported as its HTTP status and error code, for example `403 PERMISSION_ESCALATION` or `404 KEY_NOT_FOUND`.

```bash
cfg api-key create --name example-report --permission steward:read --expires 720h
cfg api-key create --name example-report --permission steward:read --store-credential example-report
cfg api-key list
cfg api-key revoke key-1
```

### Session Management

Admin auth sessions are zero-standing-privilege sessions issued to `cfg` CLI users holding an admin mTLS bundle (ADR-014). Each session is bound to a device key, and each request that uses it carries a DPoP proof signed with that key (see [Device-bound sessions](#device-bound-sessions)). The raw token is returned once at creation and never re-stored; the controller holds only a SHA-256 hash. Sessions have an idle TTL (15 min) and an absolute cap (8 h). These endpoints require an admin principal (`IsAdmin == true`).

#### POST /api/v1/sessions

Create a new admin session. The caller must present an admin mTLS certificate and a DPoP proof in the `DPoP` header; the session is bound to the proof's key. Without a proof the request is refused with `401 INVALID_DPOP_PROOF` and `WWW-Authenticate: DPoP algs="ES384 ES256"`. Returns a one-time session token — store it securely in the OS keychain.

**Authentication:** admin mTLS certificate, with a `DPoP` proof header

**Request body:**

```json
{
  "connection_name": "my-ctrl"
}
```

**Response (201 Created):**

```json
{
  "session_id": "abc123",
  "token": "<43-char base64url session token>",
  "issued_at": "2026-07-07T00:00:00Z",
  "idle_ttl": 900,
  "absolute_expiry": "2026-07-07T08:00:00Z"
}
```

#### GET /api/v1/sessions

List currently active admin sessions. A session is active if it is not revoked and has not exceeded its idle TTL or absolute cap. Tenant-scoped admins see only sessions belonging to their tenant; global admins (no tenant) see all tenants' sessions.

**Authentication:** admin mTLS certificate, or a session token (`Authorization: DPoP <token>` with a `DPoP` proof header)

**Response (200 OK):**

```json
{
  "sessions": [
    {
      "session_id": "abc123",
      "principal_id": "alice",
      "connection_name": "my-ctrl",
      "issued_at": "2026-07-07T00:00:00Z",
      "last_activity": "2026-07-07T00:10:00Z",
      "absolute_expiry": "2026-07-07T08:00:00Z"
    }
  ]
}
```

Fields returned: `session_id`, `principal_id`, `connection_name`, `issued_at`, `last_activity`, `absolute_expiry`. The session token is never included.

#### DELETE /api/v1/sessions/{id}

Revoke a session by ID. Accepts either a valid session token (`Authorization: DPoP <token>` with a `DPoP` proof header) or an admin mTLS certificate as credentials, so an admin can revoke sessions even if a token is unavailable.

**Authentication:** admin mTLS certificate, or a session token with a `DPoP` proof header

**Parameters:**

- `id` (path): session ID

**Response (200 OK):**

```json
{
  "id": "abc123",
  "revoked": true
}
```

#### Device-bound sessions

Every `cfg` session is bound to a key pair that the client holds (ADR-014 Amendment 1). A bound session is accepted only together with a proof made with that key on each request, so a copy of the token or cookie alone is refused. A web session opened with a software authenticator (what `cfg --authenticator` uses) is bound the same way. A browser session is not bound and is sent without a proof.

**The proof.** A DPoP proof (RFC 9449) in the `DPoP` request header: a JWS with `typ` `dpop+jwt`, `alg` `ES256` or `ES384`, and the public key in the `jwk` header. Its claims:

| Claim | Value |
|---|---|
| `htm` | the HTTP method of the request |
| `htu` | the request URL: scheme, host, port and path, without query or fragment. The host must be a name of this controller: one that its public API certificate covers, or the host of `external_url`. A proof for any other host is refused, whatever the `Host` header says |
| `iat` | when the proof was made. The controller accepts a proof that is at most 60 seconds old and at most 5 seconds ahead, by its own clock; every response carries that clock in the `Date` header |
| `jti` | a random one-time ID. A second request with the same proof is refused, on any controller node |
| `ath` | base64url SHA-256 of the credential the request carries: the value of an `Authorization` header with the `DPoP` or `Bearer` scheme, else the value of the `__Host-cfgms_session` cookie. Absent when the request has no such header and no session cookie; a request with an API key or another `Authorization` scheme carries none |

The accepted algorithms are set by `session_key_algorithms` in the controller configuration (default `ES384` and `ES256`; see the [configuration reference](../reference/config-schema.md)).

**Binding at issuance.** The request that opens a session carries a proof, and the session is bound to the proof's key:

| Request | Effect of a valid proof |
|---|---|
| `POST /api/v1/sessions` | The new session is bound to the proof's key. The request is refused without one |
| `POST /api/v1/cli-login/lodge` | The session minted at approval is bound to the proof's key. `POST /api/v1/cli-login/{id}/collect` then returns the token only with a proof from the same key, whose `ath` covers the verifier; any other collect gets the same `404 REQUEST_NOT_FOUND` as a wrong verifier and leaves the request collectable |
| `POST /api/v1/web/passkey/login/finish` | Required when the credential is a software authenticator: the new web session is bound to the proof's key. Any other passkey login opens a browser session, which is not bound |

A request that needs a proof and carries none, or one that is malformed, too old, used before or made for another request, is refused with `401 INVALID_DPOP_PROOF` and a `WWW-Authenticate: DPoP algs="ES384 ES256"` header that lists the accepted algorithms (the configured `session_key_algorithms`). The key and its algorithm are fixed for the life of the session.

**Using a bound session.**

- A `cfg` session token is accepted only as `Authorization: DPoP <token>` with the `DPoP` header. The same token sent with the `Bearer` scheme is refused.
- A bound web session is sent as the session cookie with the `DPoP` header.
- The renewed token in `X-Session-Token` and a rotated session cookie stay bound to the same key. The previous token, which stays valid for the 30 second grace window, also needs a proof.
- `POST /api/v1/web/logout` of a bound session needs a proof. Without one it answers `401 SESSION_INVALID`, as for an unknown cookie, and the session stays open.
- A request with a bound session and no proof, a proof from another key, or a proof that fails any check gets the same `401 INVALID_SESSION_TOKEN` as an unknown token. The response does not say which check failed.
- A `cfg` session that has no key is refused the same way; the operator signs in again. A web session of a software authenticator that has no key is refused with `401 INVALID_SESSION_TOKEN` on every request.

API keys, the admin mTLS certificate and steward credentials do not use proofs.

### Registration Token Management

Registration tokens authorise steward self-registration. The token encodes the target tenant and is consumed by `POST /api/v1/register`.

**Note:** The path is `/api/v1/registration/tokens` — NOT `/admin/registration-tokens`.

**Show-once secret:** The full token secret is only ever returned in the response body of create and rotate — never on list, get, or revoke. Once that response is dismissed the secret cannot be re-fetched; only a 6-char `token_prefix` remains visible. The secret is never written to the audit trail or server logs — audit events for create/delete/revoke/rotate record `token_prefix` and the stable `token_id` (UUID) only.

**Path parameter, two forms:** `{token}` in the paths below accepts either the full token secret (exact match — used by mTLS admin callers that hold the raw token) or the token's stable `token_id` UUID (used by the web UI, which never receives the raw secret outside the mint/rotate response). Lookup tries an exact match first, then falls back to UUID lookup.

#### GET /api/v1/registration/tokens

List registration tokens. Each entry includes `token_id` (stable UUID, safe to expose) and `token_prefix`, never the secret, plus the optional operator-written `label` (omitted when the token was minted without one).

**Authentication:** Required  
**Required permission:** `registration:list-tokens`

**Tenant scope:** a tenant-scoped caller always sees only its own tenant's
tokens — a `tenant_id` query parameter is ignored for a tenant-scoped caller.
Root/unscoped callers may narrow the list with `?tenant_id=`; omitting it lists
every tenant's tokens. A caller with no resolved tenant scope at all is
rejected with `403 FORBIDDEN`.

#### POST /api/v1/registration/tokens

Create a new registration token. The response includes the full secret (`token`) and the stable `token_id` — this is the only time the secret is returned.

**Request body:** `tenant_id` (required), `controller_url` (required), `group` (optional), `expires_in` (optional), and `label` (optional). `expires_in` is a Go duration (for example `30m`, `24h`) or a whole number of days (for example `7d`, `30d`); when omitted or empty the token expires 15 minutes after creation. There is no no-expiry value, so set a longer lifetime explicitly for a long-running rollout. `label` is free text for operators — at most 100 characters, printable only; an over-length label or one containing control characters is rejected with `400`. It is stored as-is, returned in the create and list responses, recorded (sanitised) in the creation audit event, and is never part of the token secret or its lookup key. It cannot be edited after mint, and a rotated token does not inherit it.

**Authentication:** Required  
**Required permission:** `registration:create-token`

**Tenant scope:** the token's `tenant_id` must be within the caller's own
tenant subtree, or the request is rejected with `403 FORBIDDEN`.

#### GET /api/v1/registration/tokens/{token}

Get a specific registration token's metadata (redacted — no secret).

**Authentication:** Required  
**Required permission:** `registration:read-token`

**Tenant scope:** a token owned by another tenant returns `404` (the same
response as an unknown token), so this endpoint cannot be used to probe token
existence across tenants. Root/unscoped callers may read any token.

**Parameters:**

- `token` (path): Registration token value or `token_id`

#### DELETE /api/v1/registration/tokens/{token}

Delete a registration token.

**Authentication:** Required  
**Required permission:** `registration:delete-token`

**Tenant scope:** a token owned by another tenant returns `404` (the same
response as an unknown token) and is not deleted. Root/unscoped callers may
delete any token.

**Parameters:**

- `token` (path): Registration token value or `token_id`

#### POST /api/v1/registration/tokens/{token}/revoke

Revoke a registration token without deleting it. A revoked token remains in the store but is rejected on use. Response is redacted (no secret).

**Authentication:** Required  
**Required permission:** `registration:revoke-token`

**Tenant scope:** a token owned by another tenant returns `404` (the same
response as an unknown token) and is not revoked. Root/unscoped callers may
revoke any token.

**Parameters:**

- `token` (path): Registration token value or `token_id`

#### POST /api/v1/registration/tokens/{tenant_id}/rotate

Atomically revoke the active token(s) for a tenant (optionally scoped to `group`) and mint a replacement. The response includes the full secret of the new token — this is a mint window like create.

**Authentication:** Required  
**Required permission:** `registration:rotate-token`

**Tenant scope:** `tenant_id` must be within the caller's own tenant subtree, or
the request is rejected with `403 FORBIDDEN` before any token is minted.
Root/unscoped callers may rotate tokens for any tenant.

**Parameters:**

- `tenant_id` (path): Tenant to rotate tokens for
- `group` (body, optional): Restrict rotation to tokens in this group

#### GET /api/v1/registration/pending

List devices quarantined at registration and awaiting approval. Approved, denied, claimed and expired entries are not returned. The response is a bare JSON array.

**Authentication:** Required  
**Required permission:** `registration:list-pending`

**Tenant scope:** a tenant-scoped caller sees the entries of its own tenant and of every descendant tenant (an MSP sees its clients' pending stewards), ordered by registration time, oldest first. A tenant outside the caller's subtree is never listed, including one whose ID merely starts with the caller's ID. An unscoped caller sees all tenants. `POST /api/v1/registration/approve-all`, `POST /api/v1/registration/approve-by-cidr` and `GET /api/v1/registration/approve-by-cidr/preview` act on the same set: the caller's tenant plus its descendants.

An entry can name a steward that has a record already (a steward admitted locked, or the target of an identity move). When that steward is revoked or deregistered, `POST /api/v1/registration/{id}/approve` answers `409`, the bulk approvals and the preview leave the entry out. It can be denied, or, when it belongs to the [link of a locked copy](#post-apiv1stewardsididentitymove) that stopped part-way, completed by repeating that request. An entry approved before that gives no certificate: `GET /api/v1/registration/status/{pending_id}` answers `409` and an audit event `registration_rejected` has the reason.

Each item:

- `hostname` — reported by the device itself and not authenticated. It is sanitised on write (control characters and `<>&"'` and backtick removed, capped at 253 characters). Treat it as a hint and render it as text.
- `key_fingerprint` — lowercase hex SHA-256 of the public key in the device's certificate signing request (DER SubjectPublicKeyInfo), computed by the controller. This is the value to verify against the device.
- Both fields are omitted for entries created before they were recorded.
- `clone_of` — present when the device registered after being refused as a copy of an existing steward in the same tenant; the value is that original steward ID. Informational only. `cfg registration pending` shows it in the `CLONE OF` column.

### Monitoring

CFGMS provides monitoring capabilities through dedicated endpoints.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### GET /api/v1/monitoring/health

System health overview including service status and resource utilisation.

**Authentication:** Required  
**Required permission:** `monitoring:read-health`


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### GET /api/v1/monitoring/metrics

System performance metrics.

**Listener:** Private metrics HTTPS listener only; the public product listener returns `404`

**Authentication:** Required  
**Required permission:** `monitoring:read-metrics`


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### GET /api/v1/monitoring/config

Current monitoring system configuration and exporter status.

**Authentication:** Required  
**Required permission:** `monitoring:read-config`

**Response:**

```json
{
  "data": {
    "enabled": true,
    "collection_interval": "30s",
    "retention_period": "7d",
    "exporters": {
      "prometheus": {
        "enabled": true,
        "endpoint": "http://prometheus:9090/api/v1/write",
        "status": "active"
      },
      "otlp": {
        "enabled": false,
        "endpoint": "http://jaeger:14268/api/traces"
      }
    }
  },
  "timestamp": "2025-01-12T10:30:00Z"
}
```

#### GET /api/v1/monitoring/anomalies

Platform-detected anomalies.

**Authentication:** Required  
**Required permission:** `monitoring:read-anomalies`

#### GET /api/v1/monitoring/components/{component}/health

Health status for a specific component.

**Authentication:** Required  
**Required permission:** `monitoring:read-component-health`

**Parameters:**

- `component` (path): One of `grpc_server`, `storage`, `certificate_ca`, `rbac_service`, `transport`

**Response (200):** `status` (`healthy`, `degraded` or `unhealthy`), `message`, and
`last_checked` (RFC 3339). Nothing else is returned. A component whose probe fails reports
`unhealthy` with the message `Health check failed`; the underlying error is logged, never served.

**Errors:** `404` for a component name that is not monitored.

#### GET /api/v1/monitoring/components/{component}/metrics

Metrics for a specific component.

**Listener:** Private metrics HTTPS listener only; the public product listener returns `404`

**Authentication:** Required  
**Required permission:** `monitoring:read-component-metrics`

**Parameters:**

- `component` (path): Same component names as the health endpoint

**Response (200):** the component's metrics as a JSON object (fields vary by component).

**Errors:** `404` for a component name that is not monitored; `503` when that component's
metrics are currently unavailable.

### High Availability

HA endpoints expose cluster topology and leadership state. These are only meaningful in multi-node deployments; single-node OSS deployments always report as leader.

#### GET /api/v1/ha/status

Overall HA cluster status.

**Authentication:** Required  
**Required permission:** `ha:read-status`

#### GET /api/v1/ha/cluster

Full cluster topology.

**Authentication:** Required  
**Required permission:** `ha:read-cluster`

**Node schema fields:** each node object carries the database schema range the node reports through the shared node registry, so the mixed-version state of a rolling deploy can be read from one response:

- `schema_required`: the database schema version the node requires.
- `schema_min_tolerated`: the oldest database schema version the node tolerates.

Both are integers and always present. `0` means the registry provider does not track a schema range, or the node predates these fields; treat `0` as unknown, not as "no requirement".

#### GET /api/v1/ha/leader

Current leader identity.

**Authentication:** Required  
**Required permission:** `ha:read-leader`

#### GET /api/v1/ha/nodes

List of all cluster nodes and their state.

**Authentication:** Required  
**Required permission:** `ha:read-nodes`

### Compliance

Compliance status follows two things: the drift signal (DNA delta detection) and
the result of the steward's last configuration run. A rendered "94% compliant"
means that 94% of the devices match their desired state, not that 94% of the
agents are connected. Liveness/connectivity is exposed as a separate `connection_status` field
on per-steward responses so operators can distinguish "drifted but connected"
from "lost."

The drift verdict maps from `DeviceStats.RiskLevel` (computed by the reports
engine): `low` → compliant, `medium` → warning, `high`/`critical` → critical.
`RiskLevel` includes a critical-event override (`criticalCount > 0` forces
Critical regardless of aggregate score) that score-only thresholds would drop.

**Last configuration run.** A device that drift calls compliant is `warning`
when its last run report has the status `ERROR` or `RETRY_EXHAUSTED`, or has a
resource with the outcome `failed` or `retry_exhausted`. A `critical` drift
verdict stays `critical`. The status, report, summary and tenant device list
endpoints and the `compliance` part of the steward detail use this rule. It clears when a later run report has none of these.
The controller keeps the result of the last run in the steward's durable record,
so it survives a controller restart, and an offline steward keeps the result of
its last run. A steward that has reported no run has the drift verdict. A report
older than the stored one is ignored for 10 minutes after the stored one was
received. When the steward store cannot be read, the request fails with `500` (in
the steward detail, `compliance` has the `error` `unavailable`); a stored result that is not readable counts as a run that was not complete. When
the steward's configuration is removed, the result of its last run stays until a
later run reports.

Names and reasons are shown only for a run of a configuration that the steward's
present tenant delivered, which the steward's report states. For any other run the
verdict is the same and `resources_not_applied` is empty;
`resources_not_applied_omitted` then gives the number. This is so:

- after the steward moves to another tenant, until a run of the new tenant's configuration reports;
- for a steward version whose reports do not state the configuration, until the steward is updated;
- for a configuration that an earlier controller version delivered, until the steward gets one from this version;
- for a steward whose record names no tenant.

#### GET /api/v1/stewards/{id}/compliance

Compliance status for a specific steward.

**Authentication:** Required  
**Required permission:** `steward:read-compliance`

**Tenant scope:** Non-root callers are restricted to stewards within their own tenant subtree. A request for a steward outside the caller's tenant returns 404 (not 403, to avoid disclosing steward existence across tenants).

**Parameters:**

- `id` (path): Steward ID

**Response fields:**

- `status`: compliance status from the drift signal and the last configuration run — `"compliant"`, `"warning"`, or `"critical"`.
- `connection_status`: liveness/connectivity state. The steward's fleet status, for example `"active"` or `"lost"`, decided by the same rule as in the steward list (see [`status` and `lost`](#steward-status)). Never used to compute `status`.
- `alert_level`: mirrors severity of `status` — `"info"`, `"warning"`, or `"critical"`.
- `last_checked`: ISO 8601 timestamp, the same time as the steward's `last_seen` (see [Steward Management](#steward-management)).
- `days_until_breach`: reserved for future patch-deadline integration; currently always `0`.

**Error responses:**

- `503 Service Unavailable`: DNA data provider not yet wired (controller startup in progress).

#### GET /api/v1/stewards/{id}/compliance/report

Full compliance report for a specific steward.

**Authentication:** Required  
**Required permission:** `steward:read-compliance`

**Tenant scope:** Non-root callers are restricted to stewards within their own tenant subtree. A request for a steward outside the caller's tenant returns 404 (not 403, to avoid disclosing steward existence across tenants).

**Parameters:**

- `id` (path): Steward ID

**Response fields:**

- `status`: compliance status from the drift signal and the last configuration run — same semantics as the `/compliance` endpoint.
- `resources_not_applied`: the resources the last run did not apply, one `{resource, module, reason}` per resource and module. A required module that could not be installed and that no resource uses is an entry with an empty `resource`; when the run failed and its report names no resource and no module, there is one entry with only a `reason`, the message of the run if it has one. Always an array; empty when there is nothing to name. At most 100 entries; `resource` is at most 256 bytes, `module` 128 and `reason` 512. The values come from the steward, with control characters replaced and text direction characters removed.
- `resources_not_applied_omitted`: the number of entries that the list does not show: those beyond 100, or all of them when the report does not state that the run applied a configuration of the steward's present tenant. Absent when zero.
- `connection_status`: liveness/connectivity state, with the same values and rule as in the compliance status above (see [`status` and `lost`](#steward-status)). Separate from `status`, never used to compute it.
- `missing_patches`, `days_until_breach`: reserved for future patch module integration; currently empty/zero.

**Error responses:**

- `503 Service Unavailable`: DNA data provider not yet wired.

#### GET /api/v1/compliance/summary

Fleet-wide compliance summary across all stewards except deregistered ones. A decommissioned steward leaves the counts at once. Stewards of every other status are counted, and hidden ones too. The [default steward list](#steward-list-defaults) leaves out hidden and quarantined stewards, so it can be shorter.

**Authentication:** Required  
**Required permission:** `compliance:read-summary`

**Tenant scope:** Non-root callers are forced to their own tenant (and its descendant tenants) regardless of any `tenant_id` query parameter value. Root/unscoped callers may use `tenant_id` as an optional filter.

**Response fields:**

- `compliant_devices`, `warning_devices`, `critical_devices`: counts from the drift signal and each steward's last configuration run, not liveness. An offline steward with no detected drift and a complete last run is counted as compliant.
- `by_tenant`: per-tenant breakdown using the same buckets.

**Error responses:**

- `503 Service Unavailable`: DNA data provider not yet wired.

#### GET /api/v1/compliance/tenants/{id}/devices

Per-device compliance list for one tenant — the drill-down behind a By-tenant row on the Compliance summary.

**Authentication:** Required  
**Required permission:** `compliance:read-summary`

**Parameters:**

- `id` (path): Tenant ID (a tenant path such as `root/msp-a/client-1` is accepted)
- `limit` (query, optional): Page size, 1–500, default 50
- `offset` (query, optional): Page offset, default 0

**Response fields:**

- `devices`: array of `{steward_id, hostname, status}` sorted by steward ID. `status` is `compliant`, `warning` or `critical`, from the drift signal and the last configuration run exactly as in the summary.
- `total`, `limit`, `offset`: pagination envelope; `total` is the number of the tenant's devices on all pages. The list holds the same devices as the summary counts, so no deregistered ones.

Per-device policy deadlines and outstanding patches are on the steward's Compliance tab, not here.

**Tenant scope:** The tenant must be within the caller's scope. A tenant outside it returns `404` without disclosing whether it exists; a root caller subject to the ADR-025 crossing boundary receives the crossing challenge for a client tenant.

**Error responses:**

- `400 Bad Request`: invalid `limit` or `offset`.
- `404 Not Found`: tenant outside the caller's scope.
- `503 Service Unavailable`: DNA data provider not yet wired.

### Tenants

#### GET /api/v1/tenants

List the tenants visible to the caller.

**Authentication:** Required  
**Required permission:** `tenant:list`

Each item is the tenant record plus an additive `device_count` field: the number of
stewards in the tenant's subtree (the tenant itself and every descendant tenant visible
to the caller). Registered, active and lost stewards count, as do hidden stewards;
stewards in a terminal state (deregistered, revoked, archived, dormant) do not. Stewards
in tenants the caller cannot see are never included, so a scoped caller never counts a
sibling's stewards.

Every full row also carries `boundary: false` and `accessible: true`.

**Boundary rows.** A root-scoped caller also receives one boundary row for each MSP (a
direct child of the root tenant) it holds no active grant or break-glass crossing for.
A boundary row is marked `boundary: true`, `accessible: false` and carries only `id`,
`name`, `parent_id`, `status` (`active` or `suspended` only, never a suspension reason),
`tech_count`, `device_count` and `client_count`. `client_count` is the number of direct
client tenants of the MSP; no client is named or identified, and tenants below an MSP
never appear in the list. The row grants nothing: `GET /api/v1/tenants/{id}` on it still
returns the tenant-crossing challenge, and the row exists so break-glass has a target. An
MSP the caller holds a crossing for appears only as its full row, never also as a
boundary row. Callers that are not root-scoped never receive boundary rows.

Counts exclude stewards in a terminal state (deregistered, archived, dormant, revoked)
and disabled accounts. `tech_count` counts the MSP's accounts across its whole subtree.
The list calls the steward count `device_count`; the billing reports call the same fact
`endpoint_count`.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/tenants/{id}/config-source/test

Test connectivity to a tenant's config source (e.g., validate git repository access credentials before saving them).

**Authentication:** Required  
**Required permission:** `tenant:manage`

**Parameters:**

- `id` (path): Tenant ID

#### PUT /api/v1/tenants/{id}/config-source/credential

Store the access token of a tenant's git config source together with the repository URL it is bound to. The token and the binding are written in one operation; the bound URL cannot change without a new token, and there is no metadata-only update. A second call for the same tenant replaces the secret and its binding.

**Authentication:** Required  
**Required permission:** `tenant:manage` (`tenant:update` alone is refused with `403`)

**Parameters:**

- `id` (path): Tenant ID (the flat tenant ID, not a path)

**Request body:** both fields are required; unknown fields are refused.

```json
{"url": "https://git.example.com/org/configs.git", "token": "<access token>"}
```

`url` is validated exactly as `config_source_url` is: HTTPS only, no embedded credentials, no private, loopback or link-local address literal. `token` must be non-empty.

**Response (`200 OK`):**

```json
{"data": {"credential_ref": "client-1/config-source-git", "bound_repository_url": "https://git.example.com/org/configs"}}
```

`credential_ref` is the value to set as the tenant metadata `config_source_credential`. `bound_repository_url` is the normalized URL stored in the secret's `bound_repository_url` metadata: scheme and host lowercased, default port, trailing `/` and trailing `.git` removed. The token is never returned or logged.

**Errors:** `400` (`INVALID_URL`, `INVALID_TOKEN`, `INVALID_REQUEST`; nothing is stored and an existing credential is unchanged), `404` for an unknown or out-of-scope tenant, the tenant-crossing challenge (`401`) for a root-scoped caller without an active crossing, `503` when no secret store is configured.

**Audit:** `config_source.credential.set` names the tenant, the actor and the bound URL, never the token.

#### GET /api/v1/billing/report

Cross-MSP billing report. Lists every MSP (direct child of the root tenant) with its sizes and metrics, and sizes each of its clients under an opaque label. Both billing reports are projections of one aggregation, so their numbers cannot disagree.

**Authentication:** Required  
**Required permission:** `tenant:billing-read`  
**Who may call:** a root-scoped caller, a caller bound to the root tenant, or an unscoped certificate-authenticated caller. A certificate authenticates, it does not authorize: the caller must still hold `tenant:billing-read`. A root-scoped caller needs no grant or crossing. Any other caller gets `403` (`BILLING_ROOT_ONLY`) and no data.

**Response (`200 OK`):** `data.msps`, one entry per MSP:

- `id`, `name`: the MSP.
- `tech_count`, `endpoint_count`: the MSP's whole subtree.
- `client_count`: number of clients.
- `metrics`: `endpoints_online` (active), `endpoints_offline` (lost), `endpoints_pending` (registered), `endpoints_by_platform` (`windows`, `linux`, `darwin`, `other`) and `endpoints_by_version`.
- `msp_own`: `tech_count` and `endpoint_count` attached to the MSP itself rather than to a client.
- `clients`: `[{label, endpoint_count, tech_count}]`.

A client is a direct child of an MSP with its whole subtree rolled up into it. Endpoint counts exclude stewards in a terminal state (deregistered, archived, dormant, revoked). Tech counts exclude disabled accounts.

`label` is a stable, opaque identifier stored with the client. The response carries no client name, no client tenant ID and no client-level metrics, host names, IP addresses or steward IDs. No route accepts a label: used as a tenant ID it is an unknown tenant (`404`). Reading this report is not individually audited; root's billing visibility is standing and disclosed.

#### GET /api/v1/tenants/{id}/billing-report

The same report for the subtree of one tenant, with real client names and IDs.

**Authentication:** Required  
**Required permission:** `tenant:billing-read`

**Parameters:**

- `id` (path): Tenant ID (typically an MSP)

**Response (`200 OK`):** `data` has `id`, `name`, `tech_count`, `endpoint_count`, `client_count`, `metrics` and `msp_own` as above, and `clients: [{id, name, endpoint_count, tech_count}]`. Counting rules are those of `GET /api/v1/billing/report`.

**Errors:** a caller outside `{id}`'s subtree, or an unknown tenant, gets `404`. A root-scoped caller without an active crossing into `{id}` gets the tenant-crossing step-up challenge (`401`).

#### POST /api/v1/tenants/{id}/break-glass

Invoke a justified, 30-minute break-glass elevation into a tenant. Only a root-scoped caller subject to the tenant-crossing boundary may call it (`403 NOT_ROOT_SCOPED` otherwise), and not on the root tenant (`403 ROOT_TENANT_NOT_CROSSABLE`).

**Authentication:** Required  
**Required permission:** `tenant:crossing-break-glass`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="tenant:crossing-break-glass"` in the challenge.

**Request body:**

```json
{"reason_category": "account_recovery", "justification": "Client lost all admin passkeys, ticket INC-4821"}
```

- `reason_category` (required): one of `account_recovery`, `security_incident`, `legal_request`, `billing_dispute`. There is no header fallback.
- `justification` (required): 10-1000 characters after trimming. The `X-Justification` header is accepted when the body carries no justification.

**Response (`201 Created`):** the crossing record, including `reason_category`. The audit entry `tenant.crossing_break_glass_invoked` carries `reason_category` in its details.

**Errors:**

- `400 REASON_CATEGORY_REQUIRED`: no `reason_category`.
- `400 INVALID_REASON_CATEGORY`: a value outside the four categories.
- `400 JUSTIFICATION_REQUIRED`: justification missing or outside 10-1000 characters.

No crossing is created on any `400`.

**Second approver:** when the controller setting `tenant_admin.break_glass_requires_second_approver` is `true` (default `false`), the crossing is created with `approval_state: "pending"` and admits nothing until approved; the audit entry is `tenant.crossing_break_glass_requested` instead of `tenant.crossing_break_glass_invoked`. A pending crossing expires unapproved after the same 30-minute window. With the setting off the crossing is created `approved` and active at once.

#### POST /api/v1/tenants/{id}/break-glass/{crossing_id}/approve

Approve a pending break-glass crossing. The caller must be a root-scoped principal other than the invoker. The crossing becomes `approved` and its 30-minute window restarts at approval time. The audit entry is `tenant.crossing_break_glass_approved` (critical severity).

**Authentication:** Required  
**Required permission:** `tenant:crossing-approve-break-glass`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="tenant:crossing-approve-break-glass"` in the challenge.

**Response (`200 OK`):** the approved crossing record, in the crossing response shape (see [Crossing response](#crossing-response)), with `approval_state: "approved"`.

**Errors:**

- `403 NOT_ROOT_SCOPED`: the caller is not a root-scoped principal.
- `403 SAME_APPROVER`: the caller is the principal that invoked the break-glass.
- `404 CROSSING_NOT_FOUND`: no break-glass crossing with that ID on the tenant.
- `409 NOT_PENDING`: the crossing is already approved, revoked, or expired while pending.

#### GET /api/v1/tenants/{id}/access-grants

List every grant and break-glass crossing (active, expired, pending and revoked) for the tenant, as an array of the [crossing response](#crossing-response). Break-glass rows carry `reason_category`; for grants it is empty.

#### POST /api/v1/tenants/{id}/access-grants

Create an MSP access grant: it admits all root support principals into the tenant for a duration and names no person. The grant is stored with an empty principal.

**Request body:** `{"duration_minutes": 60}` — between 1 and 1440. Nothing else is accepted.

**Response (`201 Created`):** the [crossing response](#crossing-response) with `kind: "grant"` and empty `principal_id` / `principal_name`.

**Errors:**

- `400 GRANT_PRINCIPAL_NOT_ALLOWED`: the body carries `principal_id` (even an empty string). No crossing is created.
- `400 INVALID_DURATION`: `duration_minutes` outside 1-1440.
- `403 ROOT_SCOPED_CANNOT_GRANT`, `403 ROOT_TENANT_NOT_GRANTABLE`, `404 TENANT_NOT_FOUND`.

#### Crossing response

Grant create, break-glass create and approve, list, and end all return this snake_case shape:

| Field | Description |
|-------|-------------|
| `id`, `tenant_id` | Crossing and owning tenant |
| `principal_id` | Break-glass invoker; empty for a grant |
| `principal_name` | Best-effort invoker account name; may be empty, always empty for a grant |
| `kind` | `grant` or `break-glass` |
| `granted_by` | Principal that created the record |
| `justification`, `reason_category` | Break-glass only; empty for a grant |
| `approval_state` | `approved` or `pending` |
| `created_at`, `expires_at`, `revoked_at` | Timestamps; `revoked_at` is `null` until ended |
| `status` | Derived: `revoked` if ended, else `expired` if past `expires_at`, else `pending` if awaiting a second approver, else `active` |

#### Loud break-glass

Operator procedure: [tenant support access guide](../operations/tenant-support-access.md#4-account-recovery-break-glass-procedure).

Every break-glass that becomes active is announced on three channels, for all four reason categories. A break-glass becomes active when it is created `approved`, or when it is approved from `pending` (second-approver setting on); a pending break-glass announces nothing. The crossing is persisted first. A failure of any announcement channel never fails or delays the request and never undoes the crossing.

1. **Email.** When the controller's email delivery is configured and the tenant has administrator contacts (see `GET /api/v1/tenants/{id}/admin-contacts`), one email is sent to those contacts. The subject names the tenant. The body states the tenant, reason category, invoking operator (username), start and expiry time, and how to end the elevation. The justification text is not in the email; MSP administrators read it in the console and the audit view. The send is bounded at 20 seconds and runs after the response. Its outcome is recorded as the audit entry `tenant.crossing_break_glass_notified` (critical) with `outcome` set to `sent`, `partial` (some recipients refused), `failed`, `not_configured` or `no_contacts`, and `sender` set to `platform` or, when the controller-wide email delivery is not configured, `none`. This notice always uses the controller-wide sender, never an MSP's own sender. An unconfigured email channel does not block the other two.
2. **Active-elevation feed.** `GET /api/v1/tenant-crossings/active`, below.
3. **Audit.** The tenant-scoped entry and a root meta-log entry, below.

**Meta-log.** Grant creation, grant or break-glass end, and break-glass request, invocation and approval each write two audit entries with the same action name: the tenant-scoped entry in the target tenant's audit scope, and a second entry in the root tenant's own audit scope. The root entry's details carry `target_tenant`, `kind`, `reason_category`, `actor` and `expires_at`, and not the justification. Grants and their ending send no email.

**Expiry entries.** A crossing that reaches its expiry without being ended also gets a meta-log entry: `tenant.crossing_grant_expired` (high) for a grant and `tenant.crossing_break_glass_expired` (critical) for a break-glass, including a pending break-glass that expired unapproved. Each is written to both the tenant's audit scope and root's audit scope, with actor `system` (user type `system`). The details are the same as the other crossing entries plus `approval_state` (`approved` or `pending`). A background sweep records them within about a minute of expiry, once per crossing, on one controller node of a cluster. A crossing ended early gets no expired entry; its `..._ended` entry stands. Expiry sends no email. Crossings already expired when the controller is upgraded to this version get no entry.

### Audit entries read by a root-scoped caller

`GET /api/v1/audit/entries` returns the audit trail in the caller's scope. A tenant-scoped caller sees its own tenant and an unrestricted certificate administrator sees every tenant. A root-scoped operator session is subject to the tenant-crossing boundary (ADR-025 Decision 4):

- **Without a crossing** it receives (1) every entry in the root tenant's own audit scope, including the crossing meta-log, in full; and (2) from each MSP (a direct child of root) only the entries in the carve-out below. Nothing from a tenant below an MSP is returned, and an MSP's ordinary entries (configuration changes, tenant creation and the like) are not returned.
- **With an active crossing** on tenant T, every entry recorded in T and its descendants is also returned in full, for the lifetime of the crossing. After the crossing ends or is revoked those entries are no longer returned.

Carve-out categories (a closed list): failed web logins and credential assertions on MSP administrator accounts (`web.passkey.login.failure`; the controller audits no separate lockout action); crossing meta-log actions (`tenant.crossing_*`); platform events (`event_type=system_event`). The controller audits no rate-limit or resource-exhaustion signals today, so there is no category for them. Carve-out rows carry only `actor`, `action`, `result`, `time` and `source_address` in `details`; resource, path, error and change fields are omitted.

Entries from all sources are ordered newest first and `limit`, `offset` and `has_more` apply to the merged list. For a root-scoped caller `offset` is capped at 5000; a larger value returns `400`.

**Time range.** `since` and `until` are optional RFC 3339 timestamps with a time and an offset (for example `2026-01-01T00:00:00Z`, or `2026-01-01T09:00:00+02:00` sent as `2026-01-01T09:00:00%2B02:00`); only entries at or after `since` and at or before `until` are returned. An absent or empty value sets no bound. Any other value, including a date without a time such as `2026-12-22`, returns `400 VALIDATION_ERROR` with a message that names the parameter, and no entries. So does a `since` or `until` given more than once, and a query string that cannot be parsed (a bad percent escape or an unescaped `;`). This applies to every caller.


#### GET /api/v1/tenant-crossings/active

The active grants and break-glass crossings the caller may see, derived from the store on each call: a crossing is listed exactly while it is approved, unexpired and not ended. A pending break-glass is not listed.

**Authentication:** Required  
**Required permission:** `tenant:crossing-list`

- A caller inside a tenant sees every active grant and break-glass whose tenant is in the caller's own subtree.
- A root-scoped caller subject to the tenant-crossing boundary sees the active break-glass crossings held by that principal plus every active grant (a grant admits all root support). Another operator's break-glass is not listed.
- A root caller not subject to the boundary (an unbound bootstrap certificate) sees every active crossing.

**Response (`200 OK`):** an array of the [crossing response](#crossing-response) with two added fields: `tenant_name`, and `principal_name` (the invoking operator, empty for a grant). For a root-scoped caller `tenant_name` is filled only when the tenant is an MSP; for a client tenant it is empty, because root never sees client tenant names.

#### GET /api/v1/tenants/{id}/admin-contacts

Read the tenant's administrator contact addresses: where security notifications for the tenant are sent. The list is MSP-managed and stored in the tenant's metadata under the reserved key `cfgms.admin_contacts`.

**Authentication:** Required  
**Required permission:** `tenant:read`

**Response (`200 OK`):** `{"data": {"contacts": ["ops@example.com"]}}`. An unset list is `[]`.

Applies the ordinary tenant-scope decision: a tenant outside the caller's subtree, or a missing one, is `404 TENANT_NOT_FOUND`. A root-scoped caller without an active crossing on the tenant receives the tenant-crossing challenge.

#### PUT /api/v1/tenants/{id}/admin-contacts

Replace the tenant's administrator contact list.

**Authentication:** Required  
**Required permission:** `tenant:update`

**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each request, as for [`POST /api/v1/accounts`](#post-apiv1accounts), with `permission="tenant:update"` in the challenge. The token is bound to the exact request. `PUT /api/v1/tenants/{id}`, the other route under `tenant:update`, takes no tap. An API key is refused with `403`.

**Request body:** `{"contacts": ["ops@example.com", "sec@example.com"]}`

**Validation:**

- Each entry must parse as a bare email address; display-name forms (`Ops <ops@example.com>`) are rejected.
- At most 20 addresses; an empty list is allowed and clears the contacts.
- CR/LF in any entry is rejected.
- Addresses are lower-cased and deduplicated before storage.

**Response (`200 OK`):** the stored list, in the same shape as the GET response.

**Errors:**

- `400 INVALID_CONTACTS`: an entry or the list failed validation. `400 INVALID_REQUEST`: the body is not JSON or lacks `contacts`.
- `401` step-up challenge with `presence="required"`: no presence token, or one that does not match the request; the contacts are unchanged.
- `401` tenant-crossing challenge: the caller is root-scoped and holds no active crossing on the tenant; the contacts are unchanged.
- `403 ROOT_SCOPED_CANNOT_EDIT_CONTACTS`: the caller is root-scoped. This applies even with an active crossing, because the list is where the MSP is told about root's own access. Only the MSP edits it.
- `404 TENANT_NOT_FOUND`: the tenant does not exist or is outside the caller's subtree. A client-tenant admin therefore cannot write its parent MSP's contacts.
- `500 UPDATE_FAILED`: the stored list could not be read or the new one could not be written; nothing is changed.

Every change is audited as `tenant.admin_contacts_updated` (tenant-scoped, high severity) with the number of addresses; the addresses themselves are not written to the audit detail.

**Notice of a change.** When the stored list differs from the list before, the controller sends one mail through the controller-wide sender to the addresses of the list before. It names the tenant, the account that made the change (username) and the time, says that the list of administrator contacts was changed, and points to the console and the audit view. It does not name the addresses of the new list. The send is bounded at 20 seconds and runs after the response; a mail problem does not fail, delay or undo the change. The outcome is recorded as `tenant.admin_contacts_change_notified` (tenant-scoped, high severity) with `outcome` set to `sent`, `partial`, `failed`, `not_configured` or `no_contacts` (the list before was empty, so no mail is sent), and `sender` set to `platform` or `none`. The record holds no address. A request that leaves the list unchanged sends no mail and writes no such record.

The reserved key cannot be set through the generic tenant endpoints: `POST /api/v1/tenants` and `PUT /api/v1/tenants/{id}` return `400 RESERVED_METADATA_KEY` when `metadata` contains `cfgms.admin_contacts`, and `PUT /api/v1/tenants/{id}` preserves the stored contacts when `metadata` is omitted or replaced.

#### DELETE /api/v1/tenants/{id}/access-grants/{crossing_id}

End an active tenant crossing (a client-granted access grant or a break-glass elevation) early. The crossing stops granting access immediately.

**Authentication:** Required  
**Required permission:** `tenant:crossing-end` (Strong assurance; step-up challenge otherwise)

**Parameters:**

- `id` (path): Tenant that owns the crossing
- `crossing_id` (path): Crossing ID

**Who may end what:**

- A grant: an administrator of the granting tenant. A root-scoped caller never ends a grant (`403`, `ROOT_SCOPED_CANNOT_END_GRANT`).
- A break-glass crossing: the root principal that invoked it, or an administrator of the owning tenant. Any other root-scoped caller gets `403` (`NOT_CROSSING_OWNER`).

**Responses:**

- `200 OK`: the crossing after the call. Ending an already revoked or expired crossing is idempotent and returns its current state.
- `403 Forbidden`: the caller may not end this crossing.
- `404 Not Found`: unknown tenant, or the crossing does not belong to `{id}` (no disclosure which).

An audit event is recorded with the actor, crossing ID and kind (High severity for a grant, Critical for break-glass).

### Email Delivery

Controller-wide email delivery: the **platform sender** (one SMTP configuration for the whole controller). MSPs can also have their own sender, see [MSP Email Sender](#msp-email-sender); the [email delivery guide](../operations/email-delivery.md) says which mail uses which. The non-secret settings
live in the controller config under `notifications.email` (see
[config schema](../reference/config-schema.md#notifications)); the SMTP password is written through the
credential endpoint and held in the controller's secret store under `password_secret_key`.

All three endpoints require the `notification:configure` permission, a **root-scoped** principal, and
`AssuranceStrong` (API keys are refused). A tenant-scoped caller receives `403`.

#### `GET /api/v1/notifications/email`

Returns the non-secret settings. The password is never returned.

`configured` is true when `host`, `from` and `password_secret_key` are set; `credential_present` is true when a
password is stored.

#### `PUT /api/v1/notifications/email/credential`

Write-only. Body (limited to 4 KiB): `{"password": "..."}`. Stores the password and rebuilds the email sender.
Returns `{"credential_present": true, "configured": true}` and never the password.

- `400 Bad Request`: missing or empty password, or oversized body.
- `409 Conflict` (`EMAIL_NOT_CONFIGURED`): `notifications.email` is not configured.

#### `POST /api/v1/notifications/email/test`

Sends a fixed test message to the configured `from` address. The request body must be empty: the recipient and
the message content are fixed server-side, and any field in the body (`to`, `subject`, `body`, ...) is rejected
with `400 Bad Request`.

On failure `delivered` is `false` and `failure_reason` carries a sanitized reason that never contains the password.

- `400 Bad Request`: the body names any field (for example `to`, `subject` or `body`), or is not valid JSON.
- `409 Conflict` (`EMAIL_NOT_CONFIGURED`): email is not configured or no credential has been stored.

### MSP Email Sender

An MSP tenant can have its own email sender (operator guide: [email delivery](../operations/email-delivery.md)). Operational mail for the MSP and its client tenants is sent through it when it is complete; the platform sender (above) carries everything else, including security notices. The settings are held per MSP tenant and the password in the secret store under the same tenant.

The endpoints take the MSP tenant id in `{id}` (a direct child of the deployment root), require the `notification:configure-msp` permission at `AssuranceStrong` (API keys are refused), and apply the ordinary tenant-scope decision. Viewing the sender needs the same assurance as changing it. Administrators of an MSP hold the permission implicitly.

- A tenant outside the caller's subtree, a missing tenant, and a client tenant (a client has no sender of its own) are `404 TENANT_NOT_FOUND`. An administrator of one MSP therefore cannot reach another MSP's sender.
- A root-scoped caller without an active crossing on the MSP receives the tenant-crossing challenge (`401`) on every route. With a crossing it may read the sender (`GET`); `PUT`, `DELETE` and the test send are refused with `403 ROOT_SCOPED_CANNOT_EDIT_EMAIL_SENDER` even with a crossing, because the sender is what tells the MSP about root's own access and sending mail as the MSP is a write.
- `503 SERVICE_UNAVAILABLE`: the sender store or the secret store is not wired.

`GET`, `PUT` and `DELETE` return the same body, and it never contains the password:

```json
{"data": {"configured": true, "password_present": true, "host": "smtp.example.com", "port": 587,
          "tls_mode": "starttls", "from": "ops@example.com", "username": "mailer"}}
```

`configured` is true when a sender record exists; `password_present` is true when a password is stored. An MSP with no sender reads as `configured: false`, `password_present: false` and empty settings.

#### `GET /api/v1/tenants/{id}/email-sender`

Returns the sender's settings and the two flags above.

#### `PUT /api/v1/tenants/{id}/email-sender`

Sets or replaces the sender. Body (limited to 8 KiB; unknown fields are rejected):

```json
{"host": "smtp.example.com", "port": 587, "tls_mode": "starttls", "from": "ops@example.com",
 "username": "mailer", "password": "..."}
```

- `host`: required; no whitespace, control characters or `/`.
- `port`: empty (the default for the mode) or `465` or `587`.
- `tls_mode`: `starttls` (default when omitted) or `implicit_tls`. Plaintext is refused.
- `from`: required; a bare address of at most 254 bytes, no display name.
- `username`: optional; at most 256 bytes, no control characters.
- `password`: write-only; at most 1024 bytes, no control characters. It is required when the MSP has no stored password. When one is already stored it may be left out, and a settings-only edit keeps the stored password.

Returns `200 OK` with the body above. The password is stored first and the record second; an invalid body stores neither.

- `400 INVALID_REQUEST`: the body is not JSON, names an unknown field, or exceeds the limit.
- `400 INVALID_EMAIL_SENDER`: a field failed validation, or the first set has no password.

#### `DELETE /api/v1/tenants/{id}/email-sender`

Removes the password and the record. Removing an absent sender succeeds. Returns `200 OK` with `configured: false`. Mail for the MSP then goes through the platform sender.

Every `PUT` and `DELETE` is audited as `tenant.email_sender_updated` or `tenant.email_sender_removed` (tenant-scoped to the MSP, high severity, naming the acting principal). The detail holds the host, port, TLS mode and `from` address only: never the password or the username.

#### `POST /api/v1/tenants/{id}/email-sender/test`

Sends one fixed message through the MSP's own sender and returns the per-recipient result. The request body must be empty: any content, including `{}`, is `400 INVALID_REQUEST`. The recipient is the sender's configured `from` address and the subject and text are fixed on the server, so no request value reaches the message and the route cannot send arbitrary mail. The platform sender is never used.

```json
{"data": {"delivered": true,
          "recipients": [{"address": "ops@example.com", "accepted": true}]}}
```

- `delivered` is true when the mail server accepted every recipient. When it is false, `failure_reason` is a short fixed phrase (for example `delivery failed`, `delivery timed out`, `recipient not accepted`) and `recipients` lists any per-recipient rejection.
- The sender connects through the address guard: a host that resolves to a loopback, private, link-local or unspecified address is refused before any connection is made and reports `delivered: false`. The reason never contains the resolved address.
- `409 EMAIL_NOT_CONFIGURED`: the MSP has no sender record or no stored password. There is no fallback to the platform sender.
- `503 SERVICE_UNAVAILABLE`: the sender store or the secret store is not wired.

Every test that attempts a send is audited as `tenant.email_sender_tested` (tenant-scoped to the MSP, high severity, naming the acting principal, result `success` when delivered and `failure` otherwise). The event carries no address, host or credential. A request refused before a send is attempted is not audited.

### Webhooks


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/webhooks/git-push

Receive a git push event from an upstream SCM and trigger a config sync. The route is always registered at server startup and returns `503 Service Unavailable` until a git-sync handler is configured via `SetGitSyncWebhookHandler()`.

**Authentication:** HMAC-SHA256 signature validation (no API key). The signature is checked by the webhook handler, not the standard auth middleware. Validation is mandatory and fails closed: a push event that matches a scope binding is synced only when `X-Hub-Signature-256` validates against that binding's configured webhook secret. A matched binding with no `webhook_secret_ref` has no credential to authenticate the caller and is rejected with the same `401` as an invalid signature — it is not webhook-triggerable and syncs on its polling interval only.

**Headers:**

- `X-Hub-Signature-256`: HMAC-SHA256 of the request body using the configured webhook secret.

**Responses:**

- `202 Accepted`: signature validated; sync triggered for one or more bindings.
- `204 No Content`: no binding matches the pushed repository and branch.
- `400 Bad Request`: unreadable or unparseable payload.
- `401 Unauthorized`: signature invalid, missing, or the matched binding has no webhook secret configured.
- `405 Method Not Allowed`: non-POST request.
- `503 Service Unavailable`: no git-sync handler wired.

### Role Configs

#### GET /api/v1/roles

List the role configs of the target tenant (`tenant` query parameter).

**Authentication:** Required
**Required permission:** `role:read`

**Response:** `data` is the array of valid role configs. A role config that cannot be read or parsed is not omitted: it is reported in a top-level `errors` array, a sibling of `data`, with one `{name, reason}` item per broken role. `reason` is a fixed string (`malformed role config`), never the raw parse error. `errors` is absent when every role is readable.

A role config that is applied to no steward because its selector names a tenant other than the role's own, or because its selector does not parse, stays in `data` and carries `not_applied`, a string with a fixed reason for each of the two cases. The usual cause of a stored selector that does not parse is [a term that takes one value](../administration/cli-selectors.md#grammar) given more than once; the reason names that cause and holds no part of the stored selector. The field is computed on read, reports these two cases only, and is absent from every other role. `GET /api/v1/roles/{name}` returns the same field. To repair such a role, create it again under the same name with a corrected selector, without a tenant path. When git sync wrote the role, correct its file at the git origin instead.

```json
{
  "data": [{"name": "web-servers", "selector": "os:linux"}],
  "errors": [{"name": "broken-role", "reason": "malformed role config"}],
  "timestamp": "2026-10-19T12:00:00Z"
}
```

`cfg role ls` prints each reported role to stderr as a warning and still lists the valid roles. `cfg role ls` and `cfg role show` also print a warning to stderr for a role with `not_applied`.

#### POST /api/v1/roles

Create a role config in the target tenant (`tenant` query parameter). A create over an existing name replaces that role config.

**Authentication:** Required  
**Required permission:** `role:write`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="role:write"` in the challenge. `DELETE /api/v1/roles/{name}` shares the
permission but takes no tap.

**Request Body:** `name`, `selector` and `fragment` (a partial steward configuration).

`selector` uses the [selector syntax](../administration/cli-selectors.md) without a tenant path: a role applies to stewards of its own tenant only. A selector that carries a tenant path, the role's own tenant included, is refused with `400` and code `INVALID_SELECTOR`. The message is the same whichever tenant the path names, and nothing is stored. A selector that does not parse, for example because it gives [a term that takes one value](../administration/cli-selectors.md#grammar) more than once, is refused with the same code and the parse error, and nothing is stored.

**Delivery:** a create, a replace and a `DELETE /api/v1/roles/{name}` record and send a `sync_config` delivery for each steward of the role's tenant that matches the new, the replaced or the deleted selector, whichever controller node the steward is attached to. The request does not wait for the sends. A deregistered or revoked steward gets none. A steward for which the node cannot evaluate a selector, for example because its stored DNA cannot be read, and that matches no other selector of the edit, gets none either: the node logs a WARN, and the steward gets the change at a later scheduled configuration check, when its configuration can be resolved. The delivery follows the rules of a [configuration update](#config-delivery-status): one that cannot be sent stays `pending` and is sent when the steward connects again. A failed delivery never fails the request.

### Rollback Management

Rollback endpoints are registered only when a `RollbackManager` is wired in (`SetRollbackManager()`). They are available in all deployments that include the rollback feature.

Every rollback endpoint is bounded to the caller's tenant subtree by the rollback manager, which resolves the target's owning tenant from the steward registry — the same device→tenant authority the reports endpoints use. A tenant-scoped caller receives `403 Forbidden` for a target owned outside its subtree and for a target the registry does not own at all; the response names no target, so it neither confirms nor denies the existence of another tenant's steward. `GET /api/v1/rollback/history` filters instead of failing: it returns only the operations inside the caller's subtree. A manager wired without an ownership authority fails closed — a tenant-scoped caller receives `503 Service Unavailable`, never unauthorized data. Root-scoped admin certificates are unrestricted. When the recorded tenant of the target steward cannot be read, a rollback endpoint answers `500` and does nothing; an operation that is recorded for a tenant outside the caller's subtree is `404` then too.

#### GET /api/v1/rollback/points

List available rollback points.

**Authentication:** Required

**Parameters:**

- `target_type` (query, optional): Filter by target type
- `target_id` (query, optional): Filter by target ID
- `limit` (query, optional): Maximum results to return

#### POST /api/v1/rollback/preview

Preview the effect of a rollback before executing it.

**Authentication:** Required

#### POST /api/v1/rollback/execute

Execute a rollback to a specific point.

**Authentication:** Required

#### GET /api/v1/rollback/{rollback_id}/status

Get the status of a running or completed rollback operation.

**Authentication:** Required

**Parameters:**

- `rollback_id` (path): Rollback operation ID

#### POST /api/v1/rollback/{rollback_id}/cancel

Cancel a rollback operation in progress.

**Authentication:** Required

**Parameters:**

- `rollback_id` (path): Rollback operation ID

#### GET /api/v1/rollback/history

List rollback operation history.

**Authentication:** Required

### Reports Engine

Reports endpoints are registered only when a `ReportsHandler` is wired in (`SetReportsHandler()`).

Device selectors (`device_id`, `device_ids`, and `device_ids` in the generate request body) are the selector the report data path actually resolves, so they are authorized against the steward registry before reaching the report engine. A handler wired without a device→tenant authority fails closed: a tenant-scoped caller supplying a device selector receives 503, never unauthorized data.

**Root callers and tenant crossings:** a root-scoped operator subject to the ADR-025 crossing boundary needs a crossing to read a client tenant's report data. This applies to `POST /reports/generate`, `GET /reports/compliance/status`, `GET /reports/drift/summary` and the three `GET /reports/dashboard/*` endpoints:

- **Tenant selection.** `tenant_id` / `tenant_ids` (or `tenant_ids` in the generate body) naming a client tenant without a crossing answers `401` with the tenant-crossing challenge (`WWW-Authenticate: CFGMS-StepUp ... required="tenant-crossing"`). With no tenant named, the report covers the root tenant plus crossing-covered tenants only, never all tenants.
- **Device selection.** Each named device is authorized through its owning tenant. A device in a client tenant without a crossing answers the same challenge; an unknown device answers `404`.
- **Anonymized aggregates.** `GET /reports/dashboard/overview` and `/trends` add an `anonymized_fleet` object to the response for such callers: online and offline steward counts, operating-system platform mix and steward version mix over the stewards of tenants the caller holds no crossing for (ADR-025 Amendment 6 A6.1). It contains counts only — no host names, device identifiers or per-device rows. `GET /reports/dashboard/alerts` is per-device and is restricted to readable tenants.
- With an active crossing the same requests succeed as before. Tenant-scoped callers and unrestricted certificate admins are unchanged.
- `GET /api/v1/health/*` and `GET /api/v1/monitoring/*` describe the controller platform (ADR-025 Decision 4, system and platform logs and metrics) and stay reachable to a root caller without a crossing.

#### POST /api/v1/reports/generate

Generate a report on demand.

**Authentication:** Required

**Tenant scope:** The request body's `tenant_ids` is advisory — for a non-root caller it is replaced with the caller's own tenant — and each `device_ids` entry is authorized against the caller's tenant subtree, returning 404 for a device owned by another tenant or unknown to the steward registry. Root/unscoped callers may supply any `tenant_ids`/`device_ids`.

#### GET /api/v1/reports/templates

List available report templates.

**Authentication:** Required

#### GET /api/v1/reports/templates/{template}

Get a specific report template.

**Authentication:** Required

#### Custom reports and custom templates

Custom reports are caller-defined queries over the caller's own tenant data; custom templates are reusable, durable definitions of them. They live under `/api/v1/reports/custom` and `/api/v1/reports/custom-templates`; the built-in `/templates` routes are unchanged.

| Method and path | Permission | Purpose |
|---|---|---|
| `POST /api/v1/reports/custom/generate` | `report:generate` | Generate a custom report from a query; large results return `is_streamed`, `stream_token` and `total_pages` CLI: `cfg report custom run --file report.yaml` |
| `GET /api/v1/reports/custom/data` | `report:read` | One page of a streamed report: query parameters `stream_token`, `page` (default 1), `page_size`; the `X-Has-More` response header reports whether more pages follow CLI: `cfg report custom page --stream-token <token> --page 2` |
| `GET /api/v1/reports/custom-templates` | `report:read` | Templates owned by or shared with the caller's tenant CLI: `cfg report template list` |
| `GET /api/v1/reports/custom-templates/{id}` | `report:read` | One template CLI: `cfg report template show <id>` |
| `POST /api/v1/reports/custom-templates` | `report:manage` | Create or update a template CLI: `cfg report template create --file template.yaml` |
| `DELETE /api/v1/reports/custom-templates/{id}` | `report:manage` | Delete a template the caller's tenant owns CLI: `cfg report template delete <id> [--yes]` |
| `POST /api/v1/reports/custom-templates/{id}/share` | `report:manage` | Share a template (`shared_with_tenants`, `permissions` of `read`, `execute`, `modify`, optional `expires_at`) with tenants under the same MSP CLI: `cfg report template share <id> --with <tenant> --permission read [--expires-in 72h]` |

`report:manage` requires strong assurance; API keys cannot hold it.

**Tenant scope:** The tenant for every custom route is the caller's own tenant from the authenticated session. `tenant_id`, `created_by` and `shared_by` in a request body, and `template_id` in a share body, are overwritten and never used as input. A request with no tenant in the session is refused with 403. A root-scoped caller is refused with 403 on `POST /custom/generate` and `GET /custom/data`: custom reports cover only the caller's own non-root tenant, and cross-tenant reports stay on the built-in routes.

**Errors:** a template that does not exist and one owned by another tenant both return 404 with the same body; an unknown, expired or foreign `stream_token` returns 404; validation and query errors return 400; a refused share target returns 400 with a message that names no tenant; other errors return 500 with a generic message. When the managers are not wired the routes return 503 `custom reports not available`. The `stream_token` is a bearer for a cached page and is never logged or echoed.

#### GET /api/v1/reports/dashboard/overview

Dashboard overview report.

**Authentication:** Required

**Tenant scope:** Non-root callers are forced to their own tenant regardless of any `tenant_id`/`tenant_ids` query parameter, and every `device_id`/`device_ids` value is authorized against the caller's tenant subtree using the steward registry — a device owned by another tenant, or unknown to the registry, returns 404 (not 403, to avoid disclosing device existence across tenants) and the whole request is rejected rather than partially served. Root/unscoped callers may supply `tenant_id` as an optional filter and may select any device.

#### GET /api/v1/reports/dashboard/trends

Dashboard trend data.

**Authentication:** Required

**Tenant scope:** Non-root callers are forced to their own tenant regardless of any `tenant_id`/`tenant_ids` query parameter, and every `device_id`/`device_ids` value is authorized against the caller's tenant subtree using the steward registry — a device owned by another tenant, or unknown to the registry, returns 404 (not 403, to avoid disclosing device existence across tenants) and the whole request is rejected rather than partially served. Root/unscoped callers may supply `tenant_id` as an optional filter and may select any device.

#### GET /api/v1/reports/dashboard/alerts

Dashboard alert summary. Returns drift-derived alerts with per-alert acknowledgement and silence state from `AlertStore`. Actively silenced alerts (silence window still open) are excluded from the response unless `include_silenced=true` is passed.

**Authentication:** Required

**Tenant scope:** Non-root callers are forced to their own tenant regardless of any `tenant_id`/`tenant_ids` query parameter, and every `device_id`/`device_ids` value is authorized against the caller's tenant subtree using the steward registry — a device owned by another tenant, or unknown to the registry, returns 404 (not 403, to avoid disclosing device existence across tenants) and the whole request is rejected rather than partially served. Root/unscoped callers may supply `tenant_id` as an optional filter and may select any device.

**Query parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `severity` | string | `warning,critical` | Comma-separated severity filter. Valid values: `critical`, `warning`, `info`. Defaults to `warning,critical` when absent, returning both warning and critical alerts. |
| `include_silenced` | boolean | `false` | When `true`, alerts whose silence window is still open are included, with `silenced: true`. Absent or any other value keeps the default (actively silenced alerts excluded). |

**Alert identity:** Each alert row is identified by a stable `alertID` derived as `hex(SHA-256(deviceID + "|" + description))`. This ID is stable across report regenerations for the same logical alert and matches the `alertID` used by `POST /api/v1/alerts/{alertID}/acknowledge` and `POST /api/v1/alerts/{alertID}/silence`.

**Response fields per alert:**

| Field | Type | Description |
|-------|------|-------------|
| `timestamp` | string | Event timestamp |
| `device_id` | string | Steward ID of the affected device |
| `severity` | string | `critical`, `warning`, or `info` |
| `description` | string | Human-readable description of the drift event |
| `acknowledged` | boolean | Whether the alert has been acknowledged |
| `silenced` | boolean | `true` only for an actively silenced alert returned because `include_silenced=true`; otherwise `false` |
| `acknowledged_by` | string | Principal that acknowledged the alert. Present only when known |
| `silenced_by` | string | Principal that silenced the alert. Present only when known |

#### GET /api/v1/reports/compliance/status

Compliance status report.

**Authentication:** Required

**Tenant scope:** Non-root callers are forced to their own tenant regardless of any `tenant_id`/`tenant_ids` query parameter, and every `device_id`/`device_ids` value is authorized against the caller's tenant subtree using the steward registry — a device owned by another tenant, or unknown to the registry, returns 404 (not 403, to avoid disclosing device existence across tenants) and the whole request is rejected rather than partially served. Root/unscoped callers may supply `tenant_id` as an optional filter and may select any device.

#### GET /api/v1/reports/drift/summary

Configuration drift summary report.

**Authentication:** Required

**Tenant scope:** Non-root callers are forced to their own tenant regardless of any `tenant_id`/`tenant_ids` query parameter, and every `device_id`/`device_ids` value is authorized against the caller's tenant subtree using the steward registry — a device owned by another tenant, or unknown to the registry, returns 404 (not 403, to avoid disclosing device existence across tenants) and the whole request is rejected rather than partially served. Root/unscoped callers may supply `tenant_id` as an optional filter and may select any device.

### Workflow Engine

Workflow endpoints are registered only when a `WorkflowHandler` is wired in via `SetWorkflowHandler()`. All routes inherit the API subrouter's authentication middleware and each is gated by a `workflow:<action>` permission.

**Tenant scope:** A tenant-scoped caller's workflows live in its own tenant. A root-scoped caller's workflows live in the deployment's root tenant; it may select another tenant with the `tenant` query parameter (`?tenant=<id>`) on any workflow route, and a client tenant selected that way requires an active tenant crossing (`401` with `WWW-Authenticate: ... required="tenant-crossing"` otherwise; `404` for an unknown tenant). When no root tenant can be resolved, a root-scoped request without `?tenant=` returns `400`. An execution runs under the tenant its workflow was resolved in, so its tenant-scoped steps (script dispatch, config writes) act on that tenant's own devices only. The crossing is checked when the execution starts; an execution already running continues to completion if the crossing expires meanwhile, and later requests for that tenant are challenged again.

**Target tenant for tenant-scoped callers:** on the read and run routes — `GET /api/v1/workflows`, `GET /api/v1/workflows/{id}`, `POST /api/v1/workflows/{id}/execute`, `GET /api/v1/workflows/{id}/executions`, `GET /api/v1/workflows/{id}/executions/{exec_id}` and `POST /api/v1/workflows/{id}/executions/{exec_id}/cancel` — a tenant-scoped caller may pass `?tenant=<id>` naming its own tenant or one of its descendants. The request then acts in that tenant, authorized by the caller's own permissions there: executions run, are stored and are read and cancelled under it, and a run's permissions come from the permission list of the version it runs. Any other value — a sibling, the caller's parent, another MSP's tenant, an unknown ID, an empty value or a repeated parameter — returns `404` with the same body an unknown tenant returns (`{"error":{"code":"TENANT_NOT_FOUND","message":"Tenant not found"},"timestamp":"..."}`), so the response never says whether the tenant exists. A caller whose own tenant is the root tenant without being root-scoped (an API key minted with no tenant, an account created in the root tenant) is held to the ADR-025 boundary like a root-scoped caller: any tenant below the root needs an active crossing, and without one the route answers the same `401` crossing challenge a root-scoped caller gets. Whether a caller lives in the root tenant is decided from its own tenant record (no parent, confirmed as the deployment's root); when that cannot be decided, a `?tenant=` naming another tenant answers `503` `SERVICE_UNAVAILABLE` and nothing is read or started. Without `?tenant=` the caller's own tenant is used, as before. A refused `?tenant=` is audited under the caller's own tenant with the requested value sanitized, as a denied `workflow.run` on execute and a denied `workflow.target_refused` on the other five routes; the record does not say whether that tenant exists. The two [approval routes](#workflow-approvals) take `?tenant=` with exactly the same decision, answers and audit (a refusal is a denied `workflow.target_refused`). The write routes (create, update, delete, validate, parse and render), the [share routes](#put-apiv1workflowsidshare) and the trigger routes ignore `?tenant=` for a tenant-scoped caller and always act in its own tenant. To run one workflow in several tenants at once, see [MSP-wide runs](#post-apiv1workflowsidfanout).

**Name resolution:** a workflow name resolves along a chain of holders. Up to the caller's own tenant, from the target tenant (or the caller's own tenant when no other target is named), a tenant holds a name when it stores any version of it and resolves to its latest version (the latest non-deprecated one; a tenant holding only deprecated versions is a holder and resolves to its latest). Above the caller's own tenant, up to but not including the root tenant, an ancestor holds a name only when it [shares](#put-apiv1workflowsidshare) it, and then holds exactly the pinned version: never its latest, never another version, nothing it did not share. A root-scoped caller's selected tenant, and the target of a caller whose own tenant is the root tenant, resolve names in that tenant only; for them no ancestor holds anything.

- `?origin=<tenant id>` (get, execute, execution list, execution get, cancel) names the holder whose workflow is meant. An origin that is not on the chain, or does not hold the name (an ancestor that stores the name but does not share it included), gets the answer an unknown workflow gets on that route, so the answer says nothing about what an ancestor stores. On the execution routes that is the visibility answer below: the list is empty, or `403` in the caller's own tenant when runs of that name exist (`404` in a targeted request), and get and cancel answer `403` for a run that exists and `404` for one that does not.
- In the caller's own tenant without `origin`, the holders are the tenant itself (when it holds the name) and every ancestor that shares the name. A single holder is used: the tenant's own workflow resolves as before when no ancestor shares the name, and the shared pinned version when only ancestors share it. More than one holder, the tenant and a sharing ancestor included, answers `409` `WORKFLOW_NAME_AMBIGUOUS` with the holders, the tenant first and then the ancestors nearest first; neither is preferred, and the caller names which one it means with `origin`. The body names ancestor tenants of the caller. When the tenant tree cannot be read, so that it is not known what the caller's ancestors share, get and execute answer `503` and nothing starts.
- In a targeted request (another tenant named with `?tenant=`) without `origin`, a share above the caller never changes what the chain from the target up to the caller resolves to: when any tenant of that part holds the name, a single holder is used only when it is the caller's own tenant. Only when no tenant of that part holds the name is a single sharing ancestor used. A name held by more than one tenant of the chain, or only by the target or a tenant between the target and the caller, answers `409` with `{"error":"...","code":"WORKFLOW_NAME_AMBIGUOUS","holders":["<nearest>","..."]}`, nearest first. Nothing starts.
- Execution routes show a run only when the tenant that owns its definition (the run record's `owner_tenant`, else the run tenant) is a holder of the name for the request: the holder `origin` names, or every holder of the name on the chain. A holder that holds the name only through a share shows only the runs started through that share (run record `shared: true`), never a run its own operators started in the tenant. Creating a workflow of the same name therefore never reveals or cancels another tenant's run. In a targeted request a name the request cannot resolve answers the `404` an unknown workflow gets on the execution list, whether or not runs of that name exist.
- A run started through a share stays readable, and cancellable while it runs, after its owner withdraws the share: in the caller's own tenant, when the request names that owner with `origin`, or names no origin and no tenant holds the name. A targeted request does not see it once the share is gone.

**Composed workflows:** a nested `workflow` step, a step's `error_workflow` and a composite component reference another workflow by `workflow_name`, which resolves in the tenant that owns the running definition (at the version the calling version's publication binds, below, else at the latest version stored there): the executing tenant for its own workflow, and the owner tenant for a workflow inherited from an ancestor. A run tenant therefore cannot substitute a workflow of its own for a step of a definition it does not own, and a name never resolves to an unrelated tenant's workflow. A definition that references a workflow by `workflow_path` is refused with `400`; the controller never loads workflow definitions from its filesystem. A run calls each workflow at the version its publication binds. A version published with a [Publication](#workflow-publication) that binds the workflows it calls (`workflow_bindings`) runs each call at exactly the bound version, stored in the tenant that owns the calling version, never at a later one: the bound version must exist there, have the bound content hash, hold own workflow bindings (its Publication's) whose hash is the bound `bindings_hash`, none when the binding carries none (so the calling version's publication fixes the version of every workflow at every depth), and carry a Publication that verifies now (revocation included), and its own calls follow its own bindings, at every depth (at most 8 levels and 64 bindings followed in all; a cycle fails). A bound version needs no approval for automation of its own: the approval of the version that calls it covers the composition. Every start of such a version, a person's included, first checks each bound version at every depth and is refused (`version_not_verified`, or `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED` / `SHARED_VERSION_NOT_VERIFIED` through a share on the manual routes) when one no longer holds, or `authorization_unavailable` (`503`) when a bound version cannot be read; a call the engine reaches whose bound version no longer holds fails the calling step and nothing of the called workflow runs. A start that runs only the one version it names (a trigger's fire or run now, a start under an automation grant, a run of a shared version, a start a script of a trigger's run asks through the relay) is refused when that version calls other workflows its publication does not bind (`calls_other_workflows`: a draft, or a version published before publications bound the workflows they call; publish it again to bind them; see [execute](#post-apiv1workflowsidexecute) and [triggers](#workflow-triggers)), and the engine refuses any unbound call a run of a trigger, a grant or a share reaches, any unbound call of a run a script of a trigger's or a grant's run started through the relay, of a relay-started run whose record names no known origin, and of a run with no run record. A bound version runs as a published version: in a person's or a trigger's run its script steps run under its own publication; in a grant-bound run a script step of a called version is refused, as in any workflow the grant's run did not start itself. The run record of a nested run of a called version that carries a publication (the bound version, or a published latest version a person's run of an unpublished version calls) names that version (`run_record.version`, read with `GET /api/v1/workflows/{id}/executions/{executionId}`); that of an unpublished called version names none. A refused call stores one sentence on the run and the calling step, "a called workflow did not pass its version check", behind the step's own prefix where it has one (for example `nested workflow execution failed: `); it names no bound version or reason, which are logged on the controller only, because a run tenant (a client running a shared version) reads the run. The called run's rejected record stores it too, with the called workflow's name, only when the refusal happens at that run's admission; a refusal when the call loads creates no child record. The engine verifies the calling version's publication again when it admits the run: when it no longer verifies there (what its signer set up was revoked after the start check, or the check could not be made), the start is refused (`409` `WORKFLOW_PUBLICATION_NOT_VERIFIED` on the execute and grant routes, `SHARED_VERSION_NOT_VERIFIED` through a share) and the run never calls a workflow at its latest version instead. In a person's own run of an unpublished version, each call resolves at the latest version of its name and is checked when it loads, as a direct start of it is: one that carries a publication must verify now in the tenant that owns it (a publication whose publisher's set-up was revoked, whose signing passkey was removed, or whose content changed does not), else the calling step fails, the run fails as it does for any failed step, and nothing of the called workflow runs. A called version that verifies runs as the published version it is: its script steps run under its own publication and its own calls run at the versions its publication binds. A called version with no publication runs only if it has no script step, as a person's own start of an unpublished version does; one with a script step is refused before any of its steps run.

#### GET /api/v1/workflows

List workflow definitions for the calling tenant, or for the tenant named with `?tenant=` (see [target tenant](#workflow-engine)).

**Authentication:** Required

**Parameters:**

- `tenant` (query, optional): target tenant in the caller's subtree.

For a target tenant other than the caller's own, the list holds every holder's entry: a name held by several tenants of the chain is listed once per holder. Each entry carries `"origin_tenant": "<holder tenant ID>"`, and an entry held by an ancestor of the target also carries `"inherited": true`. In the caller's own tenant neither field appears on the tenant's own entries.

Every request also lists one entry per workflow each ancestor of the caller shares, at the pinned version, marked `"origin_tenant": "<owner>"`, `"inherited": true`, `"shared_version": "<pinned version>"` and `"read_only": true`. A shared entry, here and on get, carries the definition without the owner's publication record, signature, changelog, deprecation note and version tags. A name the tenant holds and an ancestor shares appears twice; the tenant's own entry then also carries `"origin_tenant": "<own tenant>"` so the two can be told apart. Nothing an ancestor stores without sharing is listed. In the tenant that shares a workflow, its own entry carries `"shared": {"version": "...", "shared_by": "<principal id>", "shared_at": "..."}`.


The `workflows` key is always a JSON array — never `null`. When the tenant has no
workflows, the response is `{"workflows": [], "count": 0}`.

Each item also carries a summary, computed from one trigger query and one
execution scan per request and scoped to the calling tenant:

- `trigger_count` — triggers that start this workflow.
- `enabled_trigger_count` — those triggers whose status is `active`.
- `last_execution` — `{id, status, start_time}` of the most recently started run
  of that entry's definition in the tenant (for a shared entry, of the runs started
  through the share), or `null` when it has never run.
- `publication_state` — the [publication state](#publication-state) of the entry's
  version, checked in the tenant that holds it (a state may be kept up to 30 seconds,
  see below); absent for a version with no
  publication and for an entry an ancestor shares. It names called workflows only for
  an entry of the tenant the request acts in; an entry an ancestor holds carries the
  reason alone.

A workflow with no triggers or runs returns `0`, `0` and `null`.

#### Publication state

A publication state says whether a published version's publication verifies now, its
bound versions at every depth included, and when it does not, why and what to publish:

```json
{"verifies": false, "reason": "called_not_verified",
 "called": {"name": "collect-logs", "version": "1.4.0"},
 "publish_first": [{"name": "collect-logs", "version": "1.4.0"}],
 "message": "A workflow called by this version, directly or through other workflows, at the version bound (collect-logs version 1.4.0), is no longer stored, is not the content bound, or its own publication does not verify now. Publish collect-logs (bound at 1.4.0) first; then publish this version again."}
```

- `verifies` — `true` (with no other field) when the publication and every bound version
  verify now.
- `reason` — `calls_not_bound`, `called_not_verified`, `called_bindings_hash_missing`,
  `called_bindings_changed`, `calls_over_limit`, `revoked`, `not_verified`,
  `not_published`, `unavailable` or `pinned_content_changed`; see
  [Why a published version is refused](../administration/workflows.md#why-a-published-version-is-refused).
- `called` — the called workflow the reason is about and its bound version.
- `publish_first` — the workflows to publish before this version is published again: in
  this order, bottom up, for `called_not_verified`, `called_bindings_hash_missing` and
  `called_bindings_changed`. For `calls_not_bound` and `not_published` they are, in no
  particular order, the called workflows of which no version that is not deprecated
  verifies now, without a version.
  Only the newest 16 versions of each called workflow are checked: one with more
  versions, none of those 16 verifying, is not listed.
- `message` — the same in one sentence.

`called` and `publish_first` are present, and `message` names a workflow, only for a
caller that acts in the tenant that holds the version. On the automation grant route and
for a start, a trigger run now or a trigger list or read a script asks through the relay,
they are present only when, in addition, the
run's authority may list workflows in that tenant now (`workflow:list`, the permission of
`GET /api/v1/workflows`): the account that created the grant, the owner of the trigger
whose run the script belongs to, or the person or API key whose run it belongs to; the
run token is held by a script on a managed host. A state without names reads `revoked` as
`not_verified`, with that reason's sentence, so another tenant is not told that a set-up
was revoked. A reason never changes what is refused: the refusal codes and audit records
are the ones listed for each route.

A computed state is kept for 30 seconds, per tenant, name, version, content hash and
publication (a version changed or published again is computed anew), and the workflow
list, the trigger list and the refusals of a trigger may show a kept state: a list may
show a state up to 30 seconds old, and so may the state a trigger's fire records when the
pinned version itself is refused and a trigger set-up refused `calls_other_workflows`. A
start never decides on a kept state: every start checks the version and the versions it
binds again.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/workflows

Create a new workflow definition.

**Authentication:** Required  
**Required permission:** `workflow:write`  
**Assurance:** `workflow:write` takes a Strong session and a presence tap from a human
session: a fresh `X-Presence-Token` for each request. A scoped API key that holds the
permission needs no tap and no Strong session.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts),
with `permission="workflow:write"` in the challenge.

**Request Body:**

```json
{
  "name": "patch-linux-fleet",
  "description": "Apply OS patches to Linux stewards",
  "version": "1.0.0",
  "steps": [
    { "name": "run-patch", "type": "task", "module": "patch" }
  ],
  "variables": { "target_group": "linux-servers" },
  "preapproved_for_automation": false
}
```

`preapproved_for_automation` (boolean, optional, default `false`) is the request for [automation grants](../security/automation-grants.md) to run this version. It only asks: whether a grant may run the version is still decided by a verified publication or the owner tenant's library mode. The field is part of the version's content, so changing it changes the content hash and an existing publication or approval of the version no longer applies.

**Response:** `201 Created` — returns the created `VersionedWorkflow` object (same shape as the list entry above).

A definition with a `script` step, at any depth, whose `config` sets `generate_api_key` or `api_key_ttl` is refused with `400 Bad Request` (`script step sets "<key>": a script run is never given an API key; ...`) and nothing is stored. The same keys in the config of a step of another type are not refused.

A definition with an `http`, `webhook` or `notify` step, at any depth, whose `url` builds its scheme, host or port from a template (`https://{{ .host }}/x`, `{{ .base }}/x`) is refused with `400 Bad Request` (`step "<name>": the scheme, host and port of an outbound step's URL must be written literally in the workflow; ...`) and nothing is stored. The path, query and body may use templates. See [Outbound destinations](../architecture/workflow-engine.md#outbound-destinations).

#### GET /api/v1/workflows/{id}

Get the latest version of a workflow by name, resolved as described in [name resolution](#workflow-engine).

**Authentication:** Required

**Parameters:**

- `id` (path): Workflow name
- `tenant` (query, optional): target tenant in the caller's subtree

- `origin` (query, optional): holder tenant on the chain (see [name resolution](#workflow-engine))

In a target tenant the response carries `"origin_tenant"`, and `"inherited": true` when the holder is an ancestor. A workflow an ancestor shares returns the pinned version's definition with `"origin_tenant"`, `"inherited": true`, `"shared_version"` and `"read_only": true`, in any request. In the tenant that shares it, its own workflow carries `"shared"` as in the list. A name ambiguous without `origin` (see [name resolution](#workflow-engine)) is `409` `WORKFLOW_NAME_AMBIGUOUS`.

**Response:** `200 OK`

```json
{
  "name": "patch-linux-fleet",
  "version": "1.0.0",
  "steps": [ { "name": "run-patch", "type": "task", "module": "patch" } ],
  "semantic_version": { "major": 1, "minor": 0, "patch": 0 }
}
```

#### PUT /api/v1/workflows/{id}

Replace a workflow definition. Creates a new stored version; the `name` field in the body is ignored — the path `{id}` sets the workflow name.

**Authentication:** Required  
**Required permission:** `workflow:write`  
**Assurance:** `workflow:write` takes a Strong session and a presence tap from a human
session: a fresh `X-Presence-Token` for each request. A scoped API key that holds the
permission needs no tap and no Strong session.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts),
with `permission="workflow:write"` in the challenge.

**Parameters:**

- `id` (path): Workflow name

**Request Body:** Same shape as `POST /api/v1/workflows`. The body replaces the whole definition, so a body that omits `preapproved_for_automation` clears it.

**Response:** `200 OK` — returns the updated `VersionedWorkflow` object.

A definition whose `script` step sets `generate_api_key` or `api_key_ttl`, or whose outbound step builds its scheme, host or port from a template, is refused with `400 Bad Request` as on create, and the stored workflow is unchanged.

#### DELETE /api/v1/workflows/{id}

Delete all stored versions of a workflow.

**Authentication:** Required  
**Required permission:** `workflow:write`  
**Assurance:** `workflow:write` takes a Strong session and a presence tap from a human
session: a fresh `X-Presence-Token` for each request. A scoped API key that holds the
permission needs no tap and no Strong session.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts),
with `permission="workflow:write"` in the challenge.

**Parameters:**

- `id` (path): Workflow name

**Response:**

```json
{
  "deleted": "patch-linux-fleet",
  "versions": 2
}
```

#### PUT /api/v1/workflows/{id}/share

Make one published version of the caller's own workflow available to every descendant of the caller's tenant, or move the pin of an existing share to another version. A descendant then sees and runs exactly that version in its own tenant (see [name resolution](#workflow-engine)); it cannot change the workflow, its versions or the share. The route acts in the caller's own resolved tenant, as `PUT /api/v1/workflows/{id}` does: `?tenant=` is ignored for a tenant-scoped caller, and a root-scoped caller's `?tenant=` passes the ADR-025 crossing.

**Authentication:** Required  
**Required permission:** `workflow:share` (`workflow:write` alone is not enough)  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request. An API key is refused with `403` even when it holds the permission.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="workflow:share"` in the challenge. `DELETE /api/v1/workflows/{id}/share`
shares the permission but takes no tap.

**Request Body:** `{"version": "1.2.0"}`. Unknown fields, a second JSON value and an invalid version are `400`.

**Response:** `200 OK` with the share record:

```json
{
  "owner_tenant": "msp-a",
  "name": "patch-linux-fleet",
  "version": "1.2.0",
  "content_hash": "<content hash of the version's Publication>",
  "shared_by": "operator-account-id",
  "shared_at": "2026-12-05T12:00:00Z"
}
```

**Refusals:**

- `404` `WORKFLOW_VERSION_NOT_FOUND` — the caller's tenant stores no such version of the workflow.
- `409` `WORKFLOW_VERSION_NOT_PUBLISHED` — the version has no [Publication](#workflow-publication).
- `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED` — the Publication no longer verifies in the caller's tenant (an administrator revoked what the signer set up, the signing passkey was removed or the credential policy no longer permits it, the signer was deleted and the controller holds no deleted-account record of them, or the version changed or moved tenant; the signer being disabled or losing `workflow:publish` does not stop it). See [Workflow publication](#workflow-publication).
- `409` `WORKFLOW_NOT_SHAREABLE` — the version calls other workflows (a `workflow`, `error_workflow` or `composite` step, or a workflow-level error workflow, at any depth) its publication does not bind; publish it again to bind the workflows it calls. A run calls each workflow at the version its publication binds, from the owner tenant, so a run through the share never resolves a called workflow at a later version or in the caller's tenant. A run through a share record of such a version is refused with the same code, audited as a denied `workflow.run`, and nothing starts.
- `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED` (also) — a workflow the version calls is no longer stored at the version its publication binds, has other content, holds own workflow bindings whose hash is not the bound `bindings_hash`, or its publication no longer verifies, at any depth, or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all. A run through the share of such a version is refused with `409` `SHARED_VERSION_NOT_VERIFIED`.
- `503` — a version the publication binds cannot be read; nothing changed.
- `409` `WORKFLOW_SHARE_UNAVAILABLE` — the caller's tenant is the root tenant. The root tenant is not a sharing ancestor, so nothing it shares would reach an MSP or a client.
- `500` `AUDIT_ERROR` — the audit event could not be recorded; nothing changed.

The share record is stored durably in the config store, one per owner tenant and workflow name. Sharing again replaces it. Audit event `workflow.share` under the owner tenant, naming the actor, the workflow, the version and the version it replaced; it is recorded before the record is written.

#### DELETE /api/v1/workflows/{id}/share

Withdraw the share of the caller's own workflow. A descendant can no longer see or start it (a run request answers as for an unknown workflow); a run already started continues, and its execution stays readable in the tenant it ran in (see [name resolution](#workflow-engine)). The stored versions are not touched.

**Authentication:** Required  
**Required permission:** `workflow:share`  
**Assurance:** Strong, no presence tap (withdrawing a share is a de-escalation). An API key is refused with `403`.

**Response:** `200 OK` `{"unshared": "patch-linux-fleet", "version": "1.2.0"}`; `404` when the caller's tenant does not share the workflow; `500` `AUDIT_ERROR` when the audit event could not be recorded (nothing changed). Audit event `workflow.unshare` under the owner tenant, recorded before the record is removed.

An automation-grant credential reaches neither share route.

#### POST /api/v1/workflows/{id}/execute

Trigger immediate execution of a workflow.

**Authentication:** Required

**Required permission:** `workflow:execute`  
**Assurance:** Strong session and a presence tap from a human session: a fresh
`X-Presence-Token` for each request. A scoped API key that holds the permission needs no tap
and no Strong session.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts),
with `permission="workflow:execute"` in the challenge. A person's run
now of a library script (`script-run-<id>`) carries the person's signature over the run in place of
the tap ([A person's run signature](#a-persons-run-signature)).
`DELETE /api/v1/runs/{run_id}`, `GET /api/v1/scripts`, `GET /api/v1/scripts/{id}` and
`GET /api/v1/scripts/{id}/versions/{version}/run-workflow` share the permission but take no tap.

A run that a trigger's schedule starts needs no tap. The steps of a running workflow take no per-step tap. A `script` step runs only from a version published with a tap; see [Workflow publication](#workflow-publication) and [Script step](#script-step).

A run needs an authenticated principal; a request without one is refused with `401` (`AUTHENTICATION_REQUIRED`). The run executes in the target tenant (`tenant_id`), never in the tenant that owns the version, and runs the version the [name resolution](#workflow-engine) picks (a holder's latest version, or the version an ancestor shares); an ambiguous name is `409` `WORKFLOW_NAME_AMBIGUOUS` and starts nothing. When that version is held by an ancestor, its Publication is verified against the owner tenant, its script steps read, pin and dispatch their library scripts from the owner tenant's library (devices are still selected in the run tenant), and nested workflow references resolve in the owner tenant's store.

A version an ancestor [shares](#put-apiv1workflowsidshare) runs at the pinned version in the caller's (or target) tenant. Before it starts, its Publication is verified against the owner tenant every time, also when the workflow has no script step, and its content hash must be the one that was shared. When either check fails the run is refused with `409` `{"error":"...","code":"SHARED_VERSION_NOT_VERIFIED"}`, audited as a denied `workflow.run` with that reason, and nothing starts. The run record carries `"shared": true`.

Each run is audited as `workflow.run` under the run tenant when it starts, naming the actor, the workflow, the version, the owner tenant when inherited, whether it ran through a share, the execution ID and the result of the start. A refused `?tenant=` is audited as a denied `workflow.run` under the caller's own tenant. When a run that carries a run record (every run of this route, a fan-out or an automation grant) reaches a terminal state and that state is stored, `workflow.run.finished` is recorded once under the run tenant: the final `status` (`completed`, `failed` or `cancelled`; a run an approval rejection fails is `failed`, a start the engine refused is a `failed` run too), the execution ID, the workflow and version, who started it and on what authority, the owner tenant and `fanout_id` when set. It carries no inputs, variables or error text; the error is in the execution record. A trigger-fired run carries a run record too (`started_by.kind` `trigger`, authority `owner`) and records the same event.

**Parameters:**

- `id` (path): Workflow name
- `tenant` (query, optional): target tenant in the caller's subtree
- `origin` (query, optional): holder tenant on the chain

**Request Body (optional):**

```json
{
  "variables": { "target_group": "staging" },
  "inputs": { "environment": "prod" },
  "version": "1.2.0",
  "content_hash": "<canonical content hash the client read>"
}
```

`inputs` supplies values for the workflow's declared `inputs` (see
[Workflow Engine](../architecture/workflow-engine.md)); they are merged with
`variables`, and an input wins on a name clash.

`version` (optional) is the exact version the client checked. When it is set the run
starts only if it is the version the name resolution picks and that version carries a
Publication: `400` `INVALID_VERSION` for a value that is not a semantic version, `404`
`VERSION_NOT_FOUND` when the owner holds no such version, `409` `VERSION_NOT_LATEST` when
a later version is the one the name resolves to, and `409` `VERSION_NOT_PUBLISHED` when it
carries no Publication. Nothing starts on a refusal. The engine still verifies the
Publication at start. For a `script-run-<id>` name, `version` is required and names the
exact script version, which need not be the latest; it runs only while a person published
it with a tap (see [Run now of a library script](#run-now-of-a-library-script)), and no
stored workflow version is read.

`content_hash` (optional) is the canonical content hash the client read. When it is set
the run starts only if the version the name resolution picks has that hash, else `409`
`CONTENT_HASH_MISMATCH` and nothing starts.

**Response:** `202 Accepted`

```json
{
  "execution_id": "exec-abc123",
  "workflow_name": "patch-linux-fleet",
  "status": "running",
  "start_time": "2026-07-07T12:00:00Z",
  "tenant_id": "client-1",
  "run_record": {
    "started_by": { "kind": "user", "id": "operator-account-id" },
    "authority": "caller",
    "version": "1.2.0",
    "owner_tenant": "msp-a"
  }
}
```

**Run record:** every execution started by this route, and every execution an automation grant starts, carries `run_record`:

- `started_by.kind` — `user` (a person's session), `api_key`, `relay` (a script run's call through the steward relay; it acts with the script run's content permissions, never as a person), `automation_grant`, or `trigger` (a schedule or run-now fire of a trigger). `started_by.id` is the account, API key, relay principal (`relay:<steward>:<execution>`), grant or trigger ID.
- `authority` — `caller` for a manual run whose start the caller's own permissions authorized, `grant` for an automation grant run whose start the grant authorized, `owner` for a trigger run whose start its owner authorized (`workflow:execute` at set-up, the owner's reach at each fire; see [Workflow Triggers](#workflow-triggers)). For all three the run's permissions come from the permission list of the version it runs.
- `version` — the semantic version that ran.
- `owner_tenant` — the tenant that owns that version, present only when it is not the run tenant.
- `shared` — `true` when the version ran through its owner's share; absent otherwise.
- `fanout_id` — the [fan-out](#post-apiv1workflowsidfanout) that started the run, one of its runs per tenant (a person's fan-out, or a trigger fire across several tenants); absent for any other start. A record written before the field existed reads without it, and a reader that predates it ignores it.

The record is persisted with the execution and returned by the execution reads below; nested runs inherit it without `version`. Executions started by a path that records none (the registration hook) omit the field.

**Response:** `400 Bad Request` when the supplied inputs violate the workflow's
declared inputs. No execution is started. Each entry in `fields` names the
input and the rule it broke; the supplied value is never echoed.

```json
{
  "error": "invalid workflow inputs",
  "fields": [
    { "field": "host", "message": "is required" },
    { "field": "environment", "message": "must be one of the declared options" }
  ]
}
```

**Response:** before the engine sees it, the start passes the one start check ([Automation Grants](../security/automation-grants.md#one-start-check)): `403 Forbidden` `START_NOT_PERMITTED` when the caller does not hold `workflow:execute` in the run tenant, `409` `SHARED_VERSION_NOT_VERIFIED` for a shared version (above), `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED` when the version that runs carries a [Publication](#workflow-publication) that no longer verifies (also when the workflow has no script step; an unpublished version is not refused for this, except in a start a script of a trigger's run asks through the relay, below), `503` `START_CHECK_UNAVAILABLE` only when the check could not be made (also when the signer's record of a publication could not be read). A person's run of a published version whose publication binds the workflows it calls is refused `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED` when a bound version, at any depth, no longer holds, and otherwise calls each workflow at its bound version. A person's own run of an unpublished version that calls other workflows starts; each version it calls is checked when it loads, as a direct start of it is (see **Composed workflows** under [Workflow Engine](#workflow-engine)): a called version whose publication no longer verifies fails the calling step and the run, and nothing of it runs. A start that a script asks through the relay for a run under an automation grant (or a trigger bound to one) is held to the grant: `409` `APPROVAL_PENDING` or `403` `CONTENT_NOT_APPROVED` for a version not approved for automation, `409` `WORKFLOW_CALLS_OTHER_WORKFLOWS` for a version that calls other workflows its publication does not bind (publish it again to bind them), `403` `OUTSIDE_GRANT_REACH` for a run tenant that is unavailable or outside the grant's reach. A run that such a run started by running a trigger now stays under the same grant. A start made by a run passes every grant that applies: when that trigger is itself bound to a grant, the run tenant must lie in the reach of both grants, and both must be usable. A start that a script asks through the relay for a run of a trigger under no grant is held to the rule of the trigger's run: the version must carry a [Publication](#workflow-publication) that verifies now (`409` `WORKFLOW_PUBLICATION_NOT_VERIFIED`, also for a version with no publication; a script's one-step workflow `script-run-<id>` instead needs a person's tapped publish of that script version that still stands, `409` `VERSION_NOT_PUBLISHED` when there is none) and bind every workflow it calls (`409` `WORKFLOW_CALLS_OTHER_WORKFLOWS` otherwise; an unpublished version that calls workflows is refused with this code first); it need not be approved for automation, and the run it starts calls each workflow at the version its publication binds. A start a script asks for a run whose trigger or grant was revoked, expired, removed, disabled or set up again since the run started is `403` `RUN_ORIGIN_ENDED`, with the refusal `reason`. Any other definite refusal is `403` `START_REFUSED` with its `reason`. Each is audited as a denied `workflow.run` and nothing ran. A `409` `WORKFLOW_PUBLICATION_NOT_VERIFIED` or `WORKFLOW_CALLS_OTHER_WORKFLOWS` of the start check also carries `publication` (except a `WORKFLOW_PUBLICATION_NOT_VERIFIED` for a version with no publication, or a script's one-step workflow, that a trigger's run asks through the relay), a [publication state](#publication-state) that says why and which called workflow to publish first, and its `error` is that state's `message`; the called workflows are named only when the run tenant is the tenant that holds the version (a targeted run of an ancestor's version gets the reason alone) and, for a start a script asks through the relay, the run's authority may list workflows there (see [publication state](#publication-state)). `SHARED_VERSION_NOT_VERIFIED` never carries one. A refusal the engine makes at admission carries none.

**Response:** `403 Forbidden` `START_REFUSED` when the engine refuses a start whose version owner and run-record owner differ; nothing ran.

**Response:** `403 Forbidden` `STEP_NOT_PERMITTED` when the version's [permission list](#workflow-version-permissions) does not allow one of its steps. The engine checks every step, nested ones included, before any step runs, so nothing ran. The body names the step, its type and, when the step needs one, the permission:

```json
{
  "error": "step \"set-ha-role\" (type \"set_ha_role\") needs permission \"steward:write-config\", which is not on the workflow version's permission list",
  "code": "STEP_NOT_PERMITTED",
  "step": "set-ha-role",
  "step_type": "set_ha_role",
  "permission": "steward:write-config"
}
```

**Response:** `503` `STEP_PERMISSIONS_UNAVAILABLE` when the version's permission list could not be read; nothing ran. `500` for any other start failure.

#### POST /api/v1/workflows/{id}/fanout

Run one workflow across several tenants of the caller's subtree at once (an MSP-wide run). The controller starts one run per target tenant. Each run is locked to its tenant alone, exactly as a [targeted run](#post-apiv1workflowsidexecute) with `?tenant=<target>&origin=<caller tenant>`: it executes, is stored and is audited under that tenant, its start is authorized by the caller's own permissions there, its permissions come from the permission list of the version it runs, and it has its own outcome. No run acts in two tenants, and one failed run does not hide the others.

**Required permission:** `workflow:execute`. An automation-grant credential is refused (`403` `AUTOMATION_ROUTE_DENIED`).  
**Assurance:** Strong session and a presence tap from a human session: a fresh
`X-Presence-Token` for each request. A scoped API key that holds the permission needs no tap
and no Strong session.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts),
with `permission="workflow:execute"` in the challenge.
`DELETE /api/v1/runs/{run_id}`, `GET /api/v1/scripts`, `GET /api/v1/scripts/{id}` and
`GET /api/v1/scripts/{id}/versions/{version}/run-workflow` share the permission but take no tap.

**Workflow:** the caller's own tenant's workflow `{id}` at its latest version. A name the caller's tenant does not hold answers `404` `{"error":"workflow \"<id>\" not found"}`, as an unknown workflow does; a workflow a descendant holds, or an ancestor shares, is not a fan-out source.

**Request body** (strict: one JSON object, no unknown field):

```json
{
  "tenants": ["client-1", "client-2"],
  "inputs": { "ring": "early" },
  "variables": { "window": "sat-0200" }
}
```

Name the targets with exactly one of `tenants` (tenant IDs, each the caller's own tenant or a descendant) and `"all_clients": true` (every active direct child of the caller's tenant at the time of the request, sorted by tenant ID; not a suspended or otherwise non-active client, not their children). A suspended tenant named in `tenants` is run as a single `?tenant=` run would be. Repeated IDs count once. `inputs` and `variables` are as on execute and go to every run.

**Validation before anything starts:**

- `413` `{"error":"request body too large"}` — the body is larger than 256 KiB (its inputs and variables are copied into every run).
- `400` `{"error":"invalid JSON payload"}` — the body is not one JSON object with known fields.
- `400` `INVALID_FANOUT_TARGETS` — neither or both of `tenants` and `all_clients`, `all_clients` not `true`, no target, or more than 200 targets after removing repeats.
- `409` `FANOUT_UNAVAILABLE` — the caller is root-scoped, or lives in the root tenant (an API key minted with no tenant, an account created in the root tenant). A run set never spans MSPs; such a caller runs a workflow in one tenant at a time with execute and the ADR-025 crossing.
- `503` `SERVICE_UNAVAILABLE` — whether the caller lives in the root tenant cannot be decided, or the client tenants cannot be listed for `all_clients`.
- `404` `TENANT_NOT_FOUND` — any named tenant is outside the caller's subtree or does not exist. The whole request is refused with the same body a targeted run gets for one such tenant, so it never says which tenant was refused or whether it exists.
- `409` `FANOUT_IN_PROGRESS` — a fan-out of the caller's tenant is being started on this controller node; try again when it has answered. At most one fan-out per caller tenant is being started at a time on one node.
- `400` `{"error":"invalid workflow inputs","fields":[...]}` — the inputs are invalid for the workflow (and so for every run).

Every refusal after the body was read (`400` `INVALID_FANOUT_TARGETS`, the `404`, both `409`s and the invalid-inputs `400`) is audited as a denied `workflow.fanout` under the caller's own tenant (a root-scoped caller's under the root tenant), with a reason (`invalid_targets`, `target_tenant_refused`, `fanout_unavailable`, `fanout_in_progress`, `invalid_inputs`), at most 50 of the requested tenant values, each sanitized and cut to 128 bytes (marked `...(truncated)` when cut), and `requested_count`; the record does not say which of them exist.

**Not idempotent, synchronous:** the runs start inside the request, and the `202` is written once every target was attempted. The route moves its own response write deadline to 5 minutes, past the server-wide 15 seconds. A fan-out is not idempotent: a client that retries after losing the response starts every run again; read `GET /api/v1/workflows/fanouts` first to see whether the first request was taken.

**Starting:** the fan-out record is stored first, with every target `pending`. The runs then start one after another, in the order of the response, each through the same start path as a targeted manual run (the owner tenant's Publication is verified, the run record names `authority: caller`, the acting principal and `owner_tenant` = the caller's tenant when it is not the run tenant, plus `fanout_id`). Right before its start each target is decided again with the same decision: a target the caller can no longer act in (for example a tenant removed after the request was checked) is marked `refused` with reason `target_unavailable`, gets no run and no `workflow.run` event, and the other targets still start. A target whose start the one start check or the engine refuses (for example a version whose publication no longer verifies) is marked `refused` with reason `start_refused` and, when the engine recorded the failed execution, its `execution_id`; the other targets still start. The record is stored again after each attempt and once more when every target was attempted (`state` `complete`).

**Audit:** each started run is a `workflow.run` event under its own tenant, as on execute, with `fanout_id` in the details; each target whose start the one start check refused a denied `workflow.run` under its tenant with the check's reason (for example `version_not_verified`), and each target whose start the engine refused a failed `workflow.run`. A target refused as `target_unavailable` gets no `workflow.run`. One `workflow.fanout` event under the caller's tenant names the actor, the workflow, the version, and each target tenant with its start outcome (and execution ID or reason); it is a success when every target started. Each run's final outcome is recorded by its own `workflow.run.finished` under its tenant (see [execute](#post-apiv1workflowsidexecute)) and shown live by the follow route.

**Response:** `202 Accepted`, targets in the order of the request (for `all_clients`, by tenant ID):

```json
{
  "fanout_id": "fo_3f2a9c0d4b1e8f7a6c5d4e3f2a1b0c9d",
  "workflow_name": "patch-linux-fleet",
  "version": "1.2.0",
  "origin_tenant": "msp-a",
  "started_at": "2026-12-06T12:00:00Z",
  "targets": [
    { "tenant_id": "client-1", "status": "started", "execution_id": "exec-abc123" },
    { "tenant_id": "client-2", "status": "refused", "execution_id": "exec-def456", "reason": "start_refused" }
  ]
}
```

Each run is then read, cancelled and, at an approval step, decided in its tenant with `?tenant=<tenant_id>` on the execution and [approval](#workflow-approvals) routes.

#### GET /api/v1/workflows/fanouts

The caller tenant's fan-out records, newest first, at most 100, without live status. Requires `workflow:read`. A caller without a tenant scope has none.

```json
{
  "fanouts": [
    {
      "fanout_id": "fo_3f2a9c0d4b1e8f7a6c5d4e3f2a1b0c9d",
      "workflow_name": "patch-linux-fleet",
      "version": "1.2.0",
      "origin_tenant": "msp-a",
      "started_by": { "kind": "user", "id": "operator-account-id" },
      "started_at": "2026-12-06T12:00:00Z",
      "state": "complete",
      "targets": [
        { "tenant_id": "client-1", "status": "started", "execution_id": "exec-abc123" }
      ]
    }
  ],
  "count": 1
}
```

`state` is `starting` while targets are being attempted and `complete` once every target was attempted. If the controller stops midway, the record keeps `starting`, lists the attempted targets with their outcome and the rest as `pending`; pending targets are not resumed.

#### GET /api/v1/workflows/fanouts/{fanout_id}

One fan-out record, as in the list, with each target's live execution state, read from the target tenant, so a failed client run is visible next to the others. Requires `workflow:read`. Only a caller whose own tenant started the fan-out reads it; any other caller, an unknown ID and a malformed ID get the same `404` `{"error":"workflow fan-out not found"}`. The ID shape (`fo_` and 32 lowercase hex characters) is checked before any store read.

```json
{
  "fanout_id": "fo_3f2a9c0d4b1e8f7a6c5d4e3f2a1b0c9d",
  "workflow_name": "patch-linux-fleet",
  "version": "1.2.0",
  "origin_tenant": "msp-a",
  "started_by": { "kind": "user", "id": "operator-account-id" },
  "started_at": "2026-12-06T12:00:00Z",
  "state": "complete",
  "targets": [
    {
      "tenant_id": "client-1", "status": "started", "execution_id": "exec-abc123",
      "execution": { "status": "completed", "start_time": "2026-12-06T12:00:00Z", "end_time": "2026-12-06T12:03:10Z" }
    },
    {
      "tenant_id": "client-2", "status": "started", "execution_id": "exec-def456",
      "execution": { "status": "failed", "start_time": "2026-12-06T12:00:01Z", "end_time": "2026-12-06T12:01:00Z", "error": "approval rejected by approver-account-id" }
    }
  ]
}
```

Each target is decided again, with the decision the fan-out made, before its live state is read: a target the caller can no longer act in shows its stored outcome without `execution`. `execution` is also omitted for a target without an execution, and for one whose execution cannot be read or is not that fan-out's run in that tenant.

The path segment `fanouts` is reserved for reads: `GET /api/v1/workflows/fanouts` and `GET /api/v1/workflows/fanouts/{x}` are the two routes above, so a workflow named `fanouts` cannot be read with the first, nor its executions listed with `GET /api/v1/workflows/fanouts/executions` (that answers the fan-out `404`). Its other routes still reach it: `PUT` and `DELETE /api/v1/workflows/fanouts`, `POST /api/v1/workflows/fanouts/execute`, and `GET /api/v1/workflows/fanouts/executions/{exec_id}`. Workflow create does not refuse the name, as it does not refuse `approvals` or `validate`.

#### GET /api/v1/workflows/{id}/executions

List all execution records for a workflow in the caller's tenant, or in the tenant named with `?tenant=`.

**Authentication:** Required

**Parameters:**

- `id` (path): Workflow name
- `tenant` (query, optional): target tenant in the caller's subtree
- `origin` (query, optional): keep only runs of the workflow this holder tenant owns

Each execution carries `tenant_id` and, when one was recorded, `run_record` (see [execute](#post-apiv1workflowsidexecute)).

The list holds the runs of the name the request may see. When the name does not resolve for the request: in a targeted request (`?tenant=` another tenant) the answer is `404`; in the caller's own tenant it is an empty list, or `403` `{"error":"access denied"}` when runs of that name exist and none is visible.

**Response:**

```json
{
  "executions": [
    {
      "id": "exec-abc123",
      "workflow_name": "patch-linux-fleet",
      "status": "completed",
      "start_time": "2026-07-07T12:00:00Z",
      "end_time": "2026-07-07T12:05:00Z",
      "step_results": {},
      "variables": {}
    }
  ],
  "count": 1
}
```

#### GET /api/v1/workflows/{id}/executions/{exec_id}

Get the status and details of a specific workflow execution.

**Authentication:** Required  
The execution is looked up in the request tenant first: an unknown ID, an ID of another workflow name and another tenant's run are `404`. A run that exists there but whose definition owner is not a holder of the name for the request (its own workflow or one inherited along the chain to the caller's tenant, as `origin` narrows it) is `403 Forbidden` `{"error":"access denied"}`, also in a targeted request.

**Parameters:**

- `id` (path): Workflow name
- `exec_id` (path): Execution ID
- `tenant` (query, optional): target tenant in the caller's subtree; the execution must belong to that tenant
- `origin` (query, optional): holder tenant on the chain; a run whose definition owner is not a holder the request names is `403`

**Response:** `200 OK`

```json
{
  "id": "exec-abc123",
  "workflow_name": "patch-linux-fleet",
  "status": "running",
  "start_time": "2026-07-07T12:00:00Z",
  "current_step": "run-patch",
  "step_results": {},
  "variables": {}
}
```

Error details of an execution carry no Go stack frames and no variable snapshots, in this read, the list above and a [fan-out](#get-apiv1workflowsfanoutsfanout_id) follow.

`step_results[<step>].output` of a script step carries `script_version` and `script_hash`; see [Script step](#script-step).

**Error responses:**

- `404 Not Found` — execution ID does not exist in the request tenant or does not belong to the named workflow
- `403 Forbidden` — the run's definition owner is not a holder of the name for the request

#### POST /api/v1/workflows/{id}/executions/{exec_id}/cancel

Cancel a running or pending workflow execution.

**Authentication:** Required  
A run another tenant started is `404`, as it is not in the request tenant; a run in the request tenant whose definition owner is not a holder of the name for the request is `403 Forbidden`. Already-terminal executions return `409 Conflict`.

**Parameters:**

- `id` (path): Workflow name
- `exec_id` (path): Execution ID
- `tenant` (query, optional): target tenant in the caller's subtree; the execution must belong to that tenant
- `origin` (query, optional): holder tenant on the chain; a run whose definition owner is not a holder the request names is `403`

**Response:** `200 OK`

```json
{
  "cancelled": "exec-abc123"
}
```

**Error responses:**

- `404 Not Found` — execution ID does not exist in the request tenant or does not belong to the named workflow
- `403 Forbidden` — the run's definition owner is not a holder of the name for the request
- `409 Conflict` — execution is already in a terminal state (`completed`, `failed`, or `cancelled`)
- `409 Conflict` `EXECUTION_NOT_WAITING` — the approval of the execution was decided or has expired, or another controller node has claimed the steps after it. This cancel does not end the execution: read it again. When it is then at work on the node that answers, a new cancel can end it
- `500 Internal Server Error` — the approval of the execution could not be closed. Read the execution again. `awaiting_approval`: it still waits, and the cancel can be repeated. `cancelled`: it was at work and is stopped, a repeated cancel answers `409`, and no controller of this release continues it while it is in the run history, also after a restart; the controller closes the approval that the execution was resumed from itself when the store works again. An approval that the execution was just creating can stay in the pending list until it is decided (`409`) or expires. Only when the execution could not be stored either (the whole store was down) can a controller run its remaining steps: after a restart, or once the claim has lapsed, 10 minutes after the execution was resumed

### Workflow Version Permissions

Each workflow version carries a permission list: existing permission ids from the RBAC registry. A person sets it; a run of the version never does more than its list. A workflow has no basic set of its own.

Before any step of a run starts, the engine walks every step, nested steps, `try`/`catch`/`finally` blocks, `switch` cases, fallback steps and fan-out worker templates included, and refuses the run when a step is not allowed. It checks each step again as it runs; a step that needs a permission (every row below except control flow and `script`) is checked against the list read again at that moment, so a list narrowed while a run goes on stops its later steps, and a list that cannot be read then refuses the step. What each step kind needs:

| Step kinds | Runs when |
|---|---|
| `sequential`, `parallel`, `conditional`, `delay`, `for`, `while`, `foreach`, `switch`, `try`, `break`, `continue`, `barrier`, `semaphore`, `lock`, `waitgroup`, `fanout`, `fanin`, `transform` (control flow) | always |
| `script` | always; its relay serves (script version items ∩ workflow version items) ∪ the script basic set (for run now of a script, `script-run-<id>`: script version items ∪ the script basic set), read when its command is dispatched |
| `set_ha_role` | `steward:write-config` is on the list |
| `move_resource_to_cluster` | `steward:write-config` (the device half) and `cluster:write-policy` (the cluster-policies write) are on the list |
| `workflow`, `composite`, `error_workflow` (and a workflow-level `error_workflows` entry) | `workflow:execute` is on the list; the child workflow runs under its own version's list |
| `query_ring_health` | `steward:list` is on the list |
| `task` | `workflow:run-module` is on the list |
| `http`, `api`, `webhook` | `workflow:call-external` is on the list |
| `notify` | `workflow:notify` is on the list |
| `approval` | `workflow:create-approval` is on the list |
| any other step type | never |

A version whose list no person set is **received**: it came from git sync, an MSP share-down or an import, was never edited, or its content changed after its list was set. A received version runs script steps and control flow, and nothing else. A run that names no stored version follows the same rule, as does a run whose definition is not exactly the stored version's.

The list of a version is the one set in its owner tenant. A version an MSP shares down runs under the list the MSP set on it; the share-down adds nothing, and only the owner tenant sets the list. The list is read again at each start, at each step that needs a permission, when a run resumes after an approval gate (the steps left to run are checked against the list as it is then, and a checkpoint that does not hold the definition the run was admitted with refuses the resume), and for each child workflow; it is never stored with the execution. A list that cannot be read refuses the run; the execution record says only that the list could not be read.

The record is stored per version in the owner tenant's config store under namespace `content-permissions-workflow`, and counts only while it is bound to the version's current approval hash, which covers the canonical content hash: when the stored body of a version changes, its list no longer counts. The `GET`, `PUT`, compare-and-set, audit and refusal rules are those of [Script Version Permissions](#script-version-permissions), with the differences below.

**Required permission:** `workflow:read` for `GET` (no presence tap), `workflow:write` for `PUT` (a person only, with a [presence tap](#put-apiv1workflowsidversionsversionpermissions)).

#### GET /api/v1/workflows/{id}/versions/{version}/permissions

Reads the list of one version the caller sees. The name resolves as for [GET /api/v1/workflows/{id}](#get-apiv1workflowsid): the caller's tenant (or `?tenant=`), `?origin=` naming the holder, and versions ancestors share down. A version held through a share is the pinned version only, and `set_by` and `set_at` are not shown for it.

`200 OK`:

```json
{
  "data": {
    "workflow_id": "promote-hv-role",
    "version": "1.0.0",
    "state": "edited",
    "items": ["steward:write-config"],
    "basic_set": [],
    "effective": ["steward:write-config"],
    "set_by": "alice",
    "set_at": "2026-12-14T10:00:00Z",
    "revision": 1,
    "approval_hash": "<hash>",
    "content_hash": "<canonical content hash>",
    "editable": true
  }
}
```

`editable` is true when the caller may set this list: the version is in the caller's own tenant's library and the caller holds `workflow:write`.

| Status | Code | Meaning |
|---|---|---|
| 403 | `INSUFFICIENT_PERMISSIONS` | Missing `workflow:read` |
| 404 | `NOT_FOUND` | Unknown workflow or version, or a version of a sharing ancestor other than the shared one |
| 409 | `AMBIGUOUS_WORKFLOW` | More than one tenant the caller sees holds the name; name one with `?origin=` |
| 422 | `PERMISSIONS_NOT_SETTABLE` | The stored version has no canonical content hash |
| 500 | `INTERNAL_ERROR` | The stored list of the version is damaged |
| 503 | `SERVICE_UNAVAILABLE` | The workflow library or the list cannot be read |

A refused `?tenant=` answers as on the other workflow read routes.

#### PUT /api/v1/workflows/{id}/versions/{version}/permissions

Replaces the list of one version in the caller's own tenant's workflow library, as the script `PUT`: `?tenant=` is not read, because the editor's permissions are held in its own tenant. The body, the checks and their order, the audit (`content_permissions.set`, resource type `workflow_permissions`, detail `kind` `workflow`, with the version's `content_hash`) and the answers are those of the [script `PUT`](#put-apiv1scriptsidversionsversionpermissions): every item added must be held by the editor, items already on the list may stay, the request carries the `approval_hash` and `revision` of the last `GET`, and an edit made against another body of the version is refused with `409` `VERSION_CHANGED`. A version shared down from an ancestor is not in the caller's library and answers `404` `NOT_FOUND`. A version that is not a semantic version answers `404`.

**Required permission:** `workflow:write`; a person only, an API key is refused with `403`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="workflow:write"` in the challenge.

CLI: `cfg workflow permissions show <id> --version <v>` and `cfg workflow permissions set <id> --version <v> [--permission <perm> ...] [--content-hash <hash>]`. `set` reads the version first and sends its approval hash and revision; without `--permission` it sets an empty list (which still marks the version edited); with `--content-hash` it refuses unless the version holds that content. `cfg workflow promote-hv-role` puts `steward:write-config` and `cluster:write-policy` on the list of the version it saves before it runs it: it refuses when the stored version does not hold exactly the content it posted, prints the items it added, and refuses when the name does not resolve to that version.

### Validate a Workflow

#### POST /api/v1/workflows/validate

Validate a workflow definition without saving or running it. The body has the same shape as workflow create. Requires `workflow:read`; no step-up is needed. Returns `200 OK` for any well-formed body, with every issue found rather than only the first. Caller-supplied values echoed in messages are truncated.

**Response:** `200 OK`

An approval step nested inside a parallel, loop, try, switch or conditional block is reported at its own path with "approval steps must be top-level". A `script` step that sets `generate_api_key` or `api_key_ttl`, which create and update refuse, is reported at path `steps` with the same message, and an `http`, `webhook` or `notify` step whose `url` does not write its scheme, host and port literally is reported at path `steps.<type>.url` with the step's name. A valid definition returns `{"valid": true, "issues": []}`. A body that is not valid JSON returns `400 Bad Request`.

### Parse and Render Workflow YAML

Both endpoints use the server parser as the single authority for the YAML format, require `workflow:read`, and store and run nothing. Request bodies are capped at 10 MB (`413 Request Entity Too Large` above that).


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/workflows/parse-yaml

The body is a YAML workflow document (`Content-Type: application/yaml` or `text/plain`). The response carries the parsed workflow as JSON plus every validation issue, in the same shape as the validate endpoint. A document with `preapproved_for_automation: true` returns it as a top-level `preapproved_for_automation` field beside `workflow`.

**Response:** `200 OK`

A document that is not parseable YAML, or has an unparseable duration, returns `400 Bad Request` with the generic message `invalid workflow YAML`; the document is never echoed back.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/workflows/render-yaml

The body is workflow JSON (same shape as workflow create). The response is the canonical YAML text (`Content-Type: application/yaml`), which parse-yaml reads back to an equal workflow. `preapproved_for_automation` in the body is written to the YAML document. A body that is not valid JSON, or a workflow that uses fields the YAML format cannot express, returns `400 Bad Request`.

### Workflow Approvals

An approval step suspends a run until an operator decides it. The approval is filed under the tenant the run executes in. Both endpoints act in the caller's tenant, resolved as for the workflow endpoints, or in the tenant a tenant-scoped caller names with `?tenant=<id>`: its own tenant or a descendant, with exactly the decision, `404` `TENANT_NOT_FOUND` body, root-tenant crossing rule and denied `workflow.target_refused` audit of the [read and run routes](#workflow-engine). This is how the operator who started a run in a client tenant (with `?tenant=` on execute, or by a [fan-out](#post-apiv1workflowsidfanout)) lists and decides its approval. An approval in another tenant is indistinguishable from an unknown ID and returns `404`.

#### GET /api/v1/workflows/approvals

List the pending approvals of the caller's tenant, or of the tenant named with `?tenant=`, oldest first. Requires `workflow:read`.

**Response:** `200 OK`


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/workflows/approvals/{approval_id}/decision

Approve or reject a pending approval. Approving resumes the suspended run; rejecting fails it. Cancelling the run closes its approval: it leaves the list and takes no decision any more.

**Authentication:** Required. The `workflow:approve` permission requires strong assurance: a caller below it receives `401` with a `WWW-Authenticate: CFGMS-StepUp` challenge. If the approval step names an `approver_permission`, the caller must also hold that permission.


`decision` is `approve` or `reject`.

**Response:** `200 OK`

`resumed` is `false` when the decision was recorded but this request did not resume the run. Engine recovery tries again while the run can be resumed. A run whose saved state cannot be restored is not resumed and is recorded as `failed`. Read the execution for its state.

**Error responses:**

- `400 Bad Request` — `decision` is not `approve` or `reject`
- `401 Unauthorized` — step-up required
- `403 Forbidden` — the caller lacks the step's `approver_permission`, or started the run (`code: SELF_APPROVAL`)
- `404 Not Found` — no such approval in the caller's tenant (or the tenant named with `?tenant=`), or a `?tenant=` the caller may not act in (`TENANT_NOT_FOUND`)
- `500 Internal Server Error` — the approval could not be read, or the decision could not be recorded. When the store fails for longer, the decision can be recorded all the same, without an audit event: read the execution again
- `409 Conflict` — the approval was already decided or has expired, or its run was cancelled or has ended. Such a run is not resumed, now or later. The approval of a cancelled run can still be pending when a controller of an earlier release cancelled it, or when the cancel answered `500`: the decision is then recorded and audited, and the answer is this `409`. When this request cannot find that out (for example, a read fails or recovery handles the approval at that moment), the answer is `200` with `resumed` `false`, and recovery closes the approval without resuming the run

Every decision writes a `workflow.approval_decided` audit event recording the principal, approval, decision and justification.

### Workflow Triggers

Trigger endpoints manage scheduled workflow execution and the set-up of event triggers. No inbound route delivers events to a trigger yet (there is no webhook listener and no log or SIEM event feed that fires a trigger); event delivery is planned separately, so a `webhook` or `siem` trigger can be created but nothing fires it today. The `/triggers` subrouter is registered alongside `/workflows` when a `WorkflowHandler` is wired in via `SetWorkflowHandler()`. All routes inherit the API subrouter's authentication middleware. Trigger types: `schedule`, `webhook`, `siem`, `manual`.

**Permission and assurance (applies to every endpoint below):** creating and changing a
trigger have their own permissions: `POST /api/v1/triggers` needs `trigger:create`, and
`PUT /api/v1/triggers/{id}` and `POST /api/v1/triggers/{id}/claim` need `trigger:update`.
The other eight routes need
`trigger:manage`. No permission implies another: `trigger:manage` alone cannot create or
change a trigger, and editing a workflow (`workflow:write`), creating or changing a trigger
and running a workflow (`workflow:execute`) are granted independently. From a human session
every trigger route needs a Strong session. Five routes also take a presence tap, a fresh
`X-Presence-Token` for each request: `POST /api/v1/triggers`,
`PUT /api/v1/triggers/{id}`, `POST /api/v1/triggers/{id}/claim`,
`POST /api/v1/triggers/{id}/enable` and `POST /api/v1/triggers/{id}/execute`. The other
six take no tap:
`GET /api/v1/triggers/health`, `GET /api/v1/triggers`, `GET /api/v1/triggers/{id}`,
`DELETE /api/v1/triggers/{id}`, `POST /api/v1/triggers/{id}/disable` and
`GET /api/v1/triggers/{id}/executions`. Two reads outside this section share
`trigger:manage` and take no tap either:
[`GET /api/v1/accounts/{username}/set-up`](#get-apiv1accountsusernameset-up) and
[`GET /api/v1/deleted-accounts/{id}/set-up`](#get-apiv1deleted-accountsidset-up).
A scoped API key that holds `trigger:manage` needs
no tap and no Strong session on the `trigger:manage` routes. An API key is refused with
`403` on create, update and claim even when it holds `trigger:create`, `trigger:update`
and `workflow:execute`: only a person with a tap creates, changes or claims a trigger.
Create, update, claim and manual execute also need `workflow:execute`, checked after the
tap; a caller without it gets `403`.

**Owner and pinned version:** every trigger has an `owner` (the account that created or
last claimed it, set by the server, never from a request body) and runs one exact,
published `workflow_version` of its workflow. The pin is the content, not only the number:
set-up stores the version's content hash as `workflow_hash`. A fire runs that content,
never the latest: storing a newer version, published or not, does not change what the
trigger runs, and a pinned version overwritten in place and published again does not run
(`version_not_verified`) until its owner pins it again with an update or a claim. Only the
owner can change a trigger with `PUT`; anyone else gets `409` (`not_owner`) and claims it
first. Set-up refuses an owner the fire-time check would refuse at once (`403`
`permission_missing`). The owner's `workflow:execute` in each run tenant is checked when the trigger is set up or claimed; at each fire only the owner's reach is checked (an owner of the root tenant reaches a tenant below it only while an active ADR-025 crossing allows it), never the owner's account state or permissions.

**What a trigger decides:** a trigger decides who may start which workflow version, and
where. What a run may do comes from the permission list of the version it runs
([Workflow Version Permissions](#workflow-version-permissions)), never from the trigger.
A create, update or claim body that still sends the removed `setup_grant` field is refused
with `400` and code `removed_field`; a trigger stored with one by an earlier release loads
with the field ignored and never returns it. See
[Automation Grants](../security/automation-grants.md#one-start-check) for the one start
check every run passes.

**Trigger fields set by the server:**

- `owner` — the owner's account ID; absent when unknown.
- `workflow_version` — the pinned semantic version (required on create and on claim).
- `workflow_hash` — the canonical content hash of the pinned version when it was pinned
  (the hash its publication covers).
- `scope` — the tenants the trigger's runs target, set only at set-up (create, update,
  claim) and never from workflow inputs, variables or an event payload:
  - `{"mode": "own"}` (the default): the trigger's own tenant.
  - `{"mode": "tenants", "tenants": ["client-1", "client-2"]}`: the named tenants, each
    the trigger's tenant itself or inside its subtree, at most 200, no repeats. The
    trigger's own tenant runs only when it is named.
  - `{"mode": "clients"}`: the active direct child tenants of the trigger's tenant,
    resolved at each fire (a client added later is included, a suspended one is not),
    the same set as `"all_clients": true` of a fan-out. Never the trigger's own tenant.

  Under `tenants` and `clients` each fire is one run per tenant, a fan-out (below).
- `authority` — who authorizes the start, not what the run may do. `{"kind": "owner"}`
  (the default): the owner's `workflow:execute` in each run tenant at set-up, and the owner's reach at each fire;
  or `{"kind": "grant", "grant_id": "..."}`: the grant's reach, and each run is a grant-bound run of that
  automation grant (see [Automation Grants](../security/automation-grants.md)). The
  server adds `grant_tenant`, the tenant the grant belongs to; a value in a request body
  is ignored.
- `authorized_by`, `authorized_at` — who last set the owner, workflow, scope, authority,
  version or pinned content, and when.
- `attention` — computed on every read: `owner_unknown` (no owner), `not_pinned` (no
  pinned version), `stopped` (the trigger was stopped and `stopped` says why, or its
  `error_handling` stopped its schedule and `status_reason` says so), `schedule_off` (the
  `schedule` of an `active` trigger has `enabled` false, so no run starts at its times; an update
  with `enabled` true turns it on, an enable of the trigger does not), `cannot_run` (the
  trigger could not be set up to fire, or, on `GET /api/v1/triggers` and
  `GET /api/v1/triggers/{id}`, it is `active` and a fire finds no version to run
  (`version_not_found`, see fire check 6); `status_reason` says why). A pinned version that
  cannot be read is not marked, also when its stored record no longer decodes;
  each fire is then refused with `authorization_unavailable`, in `last_fire`.
- `status_reason` — for an `active` trigger whose `error_handling` stopped its schedule: when,
  and after how many failed starts (see `schedule.next_execution`). For an `active` trigger
  marked `cannot_run`: why a fire finds no version to run, and what to do. When both hold it
  says both. For any other trigger,
  why a trigger with `status` `error` does not fire, found when the
  controller loads it: for a schedule that cannot run, the sentence a
  create with it is refused with (`schedule_invalid`), for example `the schedule cannot run: it names a
  date that never comes`; for anything else a general sentence, and the controller log has
  the detail. A set-up refuses such a schedule, so it is met on a trigger stored by an
  earlier release, or on a node that does not know the schedule's time zone. An update
  with a schedule that runs repairs it. A trigger stored with another
  status than `active` is not set up to fire, so it carries neither the reason nor the
  marker, even when its schedule cannot run. Enabling it is refused in that case; a
  trigger whose schedule runs is not refused for this (see
  [enable](#post-apiv1triggersidenable)). One exception: when a node cannot read
  the changed record of a trigger it already knows, it does not fire that trigger and
  answers `error`, the marker and the general sentence, whatever the stored status is, until
  it can read the record.
- `stopped` — `{"reason": ..., "at": ..., "by": ...}` when the trigger was stopped: by a
  fire (`owner_deleted`, `grant_revoked`, `grant_expired`, `grant_unavailable`; no `by`), or
  by an administrator who revoked what its owner set up (`owner_access_revoked`, `by` the
  administrator's principal ID). A claim clears any stop and makes the trigger `active`
  again. A successful update, enable or disable clears a fire's stop (a disable makes the
  admin's disable the reason it is inactive) but never `owner_access_revoked`: enabling such
  a trigger is refused, and an update or a disable keeps it revoked and inactive.
- `last_fire` — the outcome of the last fire: `at`, `outcome` (`started`, `refused`, or
  `failed` when the check allowed the fire but the engine started no run), `reason`,
  `targets`, `dropped` (`[{"tenant": ..., "reason": ...}]`), `execution_ids` (the runs
  that started), `runs` (every target in order:
  `{"tenant", "execution_id", "error_reason", "error_detail"}`), `fanout_id` (for a fan-out) and
  `since` (when the current run of fires with this same outcome and reason began), and
  for a fire refused `version_not_verified` or `calls_other_workflows`, when one is
  available, `publication`: a [publication state](#publication-state) of the pinned
  version that names the called workflows to publish first. A script's one-step workflow
  has none, and neither does a fire whose kept state still reads as verifying. It is
  recorded with names whoever ran the trigger; every trigger answer carries it, and
  `pinned_publication`, under the [rule for called workflow names](#publication-state).
  For a start that failed, `error_reason` is `step_not_permitted` (the version's permission
  list does not allow a step), `step_permissions_unavailable` (that list could not be read),
  `inputs_invalid` (the run's inputs are not the ones the version declares),
  `version_not_verified` (a version that calls workflows or has a script step did not
  verify when the engine started it), `grant_run_refused` or `start_failed` (anything else), and `execution_id`,
  when present, is the execution the engine recorded for the refused start. `error_detail`
  is present only for a refused step or refused inputs: one sentence, at most 512 bytes,
  that names the pinned version's own steps, permissions or inputs, never an input value.
  A step is often named after the workflow it calls, so an answer that may not name called
  workflows ([publication state](#publication-state)) carries no `error_detail`.
  The `reason` of a `failed` fire is the runs'
  `error_reason` when all are the same, else `start_failed`.
- `pinned_publication` — on `GET /api/v1/triggers` and `GET /api/v1/triggers/{id}`, for each `active` trigger with a
  pinned version: the [publication state](#publication-state) of that version as a fire
  would find it, checked in the trigger's tenant (a state may be kept up to 30 seconds)
  (absent for a script's one-step workflow and for a pinned version that is not found or cannot be read). `pinned_content_changed` marks a pinned
  version that verifies but was changed and published again since it was pinned.

- `schedule.next_execution` — on the reads of a schedule trigger, the next time (UTC) the
  schedule is due, computed by the node that answers from `cron_expression`, `timezone`,
  `start_time` and `end_time`, so every node answers it, also before the first run. It is
  absent when the trigger is not `active` or the schedule is not due again: it is not
  `enabled`, `end_time` comes first, it has reached `max_runs`, or the trigger's
  `error_handling` stopped it (`on_error` set to `pause` or `disable`, or
  `max_consecutive_failures` reached). It does not include `jitter`, which can start a run
  up to that many seconds later.

  An `error_handling` stop is stored with the trigger, so every node answers it, and the
  schedule stays stopped after a restart and when another node takes over the scheduler. The
  trigger stays `active`: a run now still starts, and the runs it already started go on. The
  `attention` marker `stopped` and `status_reason` say that the schedule is stopped. An update,
  a claim or an enable lifts the stop (the web console offers a disable, then an enable).
  Failed starts in a row are counted on every node together, in
  `error_handling.current_consecutive_failures`: a start that was refused counts, except
  with `authorization_unavailable` (the reason of a check that could not be made), a start of any
  one of several runs is no failure, and a run now is not counted. A scheduled run that starts, an
  update, a claim, an enable and a disable begin the count again.

  The run count for `max_runs` does not hold for good: only the memory of the node that ran the
  schedule keeps it. The schedule runs again after that node restarts, also when it is the only
  node (a scheduled run does not store `current_runs`, so the restart forgets the runs since the
  trigger was last changed), and when another node takes over the scheduler, which can already
  answer a `next_execution` for it. A change to the trigger can start the count of runs again.
  To stop a schedule for good, disable the trigger or set the schedule's `end_time`.

  A schedule names times on the clock of its `timezone`. A time that a clock change skips
  (02:30 on the day the clocks go forward from 02:00 to 03:00) is skipped, not run late:
  the schedule runs next at the following time it names. A time that a clock change repeats
  (01:30 on the day the clocks go back from 02:00 to 01:00) comes twice, and the schedule
  runs both times. A schedule in UTC, the default, meets neither.

  The controller looks for due schedules once a minute, so a run can start up to about a
  minute after the time the schedule names, and several times that have passed since the last
  look start one run. A `cron_expression` with 6 fields begins with the seconds, but it does
  not run more often than that: `*/20 * * * * *` runs once a minute.

  A change to an `active` trigger does not lose a run, on whichever node the change is made
  and whichever node runs the schedule:
  - A time that was due before the change and has not started a run yet starts one, once, with
    the trigger as changed. That also holds for a change of the schedule itself, unless the
    changed schedule may not run at that moment: it is not `enabled`, `start_time` is still to
    come, `end_time` has passed, or `max_runs` is reached.
  - From the change on, only the times that the changed schedule names are due, and a time it
    names from before the change is not run late. The node that runs the schedules takes over a
    change made through another node within about 15 seconds; until then it can still start a
    run at a time that the change removed.
  - A trigger that is disabled and enabled again starts from the moment it is enabled: a time
    that was due before that is not run.

  Three cases are outside this. A run that seems to be missing can still start late in each of
  them, except for a time that only the first of two changes named (the first case), so do not
  start it by hand at once. First let the nodes list the stored triggers again,
  or finish the upgrade; a few minutes after that (longer with a `jitter`), look at the runs of
  the trigger (`GET /api/v1/triggers/{id}/executions`).
  - Every 15 seconds a node takes over the changes that other nodes made. When it takes over
    two changes of the schedule at once (also `enabled` off and on again), it sees only the
    last one. A time between the two then follows the schedule from before both: the node can
    start a run at a time that the first change had removed, and starts none at a time that
    only the first change had named.
  - A node that cannot list the stored triggers does not take over the changes of other nodes.
    While it runs the schedules, it keeps to each schedule as it last took it over: it can
    start a run at a time that a change removed, and a time that only the changed schedule
    names starts its run late, when the node can list the triggers again, or not at all when
    the node restarts before that. When a trigger that another node changed is changed again
    through this node, any time of the trigger that is due shortly before that, or before the
    node can list the triggers again, can start its run late or not at all.
  - During an upgrade, a node that still runs an earlier release can lose a time that was due
    just before a change.

  `scheduled_at` is when the schedule was set: at the create, or at the last update that
  changed when it is due (its expression, time zone, start, end or `enabled`). It is absent on
  a trigger without a schedule, and on one that an earlier release stored and whose schedule
  has not been changed since.
- `schedule.last_execution` — when the schedule last started a run (a refused fire and a run
  now do not count), from the stored fire history, which keeps the last 50 fires.

A request body that sets `owner`, `workflow_hash`, `authorized_by`, `authorized_at`, `scheduled_at`,
`attention`, `status_reason`, `stopped`, `last_fire` or `recent_fires` is ignored for those fields. The fire
history behind `recent_fires` is read with `GET /api/v1/triggers/{id}/executions`.

**Fire-time check:** every fire — a schedule and
`POST /api/v1/triggers/{id}/execute` — passes one check before a run starts. The check
reads the trigger fresh from the trigger store (a node's own copy is never used, so a
change made through another controller node counts at once) and reads the owner's
account fresh from the account store (never from a node's cache). It fails closed and
refuses with the first reason that applies, in this order:

Before any of these, `POST /api/v1/triggers/{id}/execute` by a person who is not the
trigger's owner checks that person: they must hold `workflow:execute` in every tenant the
trigger's scope names, under the same rules as an owner. Otherwise the run now answers
`403` with code `run_now_not_permitted` before anything about the trigger, its owner or
its grant is read; it is audited as a denied `trigger.fire` but is not the trigger's fire
(`last_fire` is not written) and never stops it. Every run now's `trigger.fire` event names
the caller (`run_now_by`), and the run's origin stays the trigger.

1. `trigger_not_active` — the trigger's status is not `active`, or it no longer exists
   (then nothing is written).
2. `owner_unknown` — the trigger has no owner.
3. `no_pinned_version` — the trigger has no pinned version or no pinned content hash.
4. The owner's account: `authorization_unavailable` when it cannot be read (or no account
   store is available). When the store holds no such account the owner is decided on the
   deleted-account record the account delete keeps: an owner who was not root-bound (not
   root-scope, not of the root tenant) stays the owner and the fire goes on; an owner who
   was root-bound, or one with no such record (deleted by an earlier release), runs only a
   trigger of the root tenant, and any other trigger is refused with `owner_deleted`; a
   deleted-account record that cannot be read, or a root tenant that cannot be resolved,
   is `authorization_unavailable`. An `owner_deleted` refusal refuses every fire at once
   and stops the trigger only once the owner has been missing, fire after fire, for at
   least five minutes (`last_fire.since`): an account
   store that cannot read a record may list it as missing for a moment, and a stop needs a
   person to undo it. A stopped trigger's status becomes `inactive`, `stopped` records the
   reason, and it does not fire again until it is enabled or claimed. A disabled owner, or
   one who lost a permission or a role, is not a reason: the trigger keeps running under
   its recorded owner, while its pinned version still verifies (step 6), until an
   administrator revokes what the owner set up (see
   [What an account set up](#what-an-account-set-up)). Earlier releases refused a fire
   with `owner_disabled`; that code can still appear in an older `last_fire` or `stopped`.
5. The targets: the scope is resolved now (`own`: the trigger's tenant; `tenants`: the
   stored list; `clients`: the active direct children read now, a suspended child is
   dropped). A listing error, a stored scope mode this release does not know, or a scope
   beyond the own tenant for a root owner or a root-tenant trigger refuses with
   `authorization_unavailable`. Each candidate tenant is dropped, with the reason in
   `last_fire.dropped`, when it no longer exists, is not active or is no longer inside the
   trigger tenant's subtree (`tenant_unavailable`; a tenant-tree read error is not a
   drop, it refuses the whole fire with `authorization_unavailable`), or when an owner of
   the root tenant may no longer run there (`owner_lost_access`): a root-scope owner, and
   an owner account that lives in the root tenant without being root-scope, runs only in
   the root tenant itself, or in another tenant while it has an active tenant crossing
   there, and a root agent account never owns a run; when the root tenant cannot be
   resolved the fire is refused with `authorization_unavailable`. The owner's permissions
   are not checked at fire. Under `clients` the candidates after the first 200 by tenant
   ID are dropped (`over_limit`). With no target left the fire is refused with
   `owner_lost_access` when every drop had that reason, else `no_target` (also when the
   scope names no tenant at all, such as `clients` with no active client). A drop never
   stops the trigger.
6. `version_not_found` — the pinned version does not exist, or, for a script's one-step
   workflow, more than one library of the trigger's tenant chain holds the script id or the
   version cannot run as a workflow (when the version, a library or the record of who
   published the version cannot be read, the fire is refused with `authorization_unavailable`); `version_not_verified` — it
   has no publication, its publication no longer verifies (for example its passkey was
   removed from its publisher, or an administrator revoked what its publisher set up; its
   publisher being disabled or losing `workflow:publish` does not stop it), or its content
   is not the content pinned in `workflow_hash`; `calls_other_workflows` — the pinned
   version calls other workflows (a `workflow`, `error_workflow` or `composite` step, or a
   workflow-level error workflow, at any depth) its publication does not bind: a run calls
   each workflow at the version its publication binds, so publish it again to bind the
   workflows it calls and pin the new publication. A version whose publication binds them
   is refused `version_not_verified` when a bound version, at any depth, is no longer
   stored in the trigger's tenant, has other content, holds own workflow bindings whose hash
   is not the bound `bindings_hash`, or no longer verifies (its publisher's
   set-up revoked, for example); a bound version whose stored record cannot be read
   refuses the fire `authorization_unavailable` instead, since nothing was found wrong. A trigger stored by an earlier release on an unbound
   calling version meets `calls_other_workflows` at every fire. The trigger is not stopped.
   A fire refused with either reason records a [publication state](#publication-state) of
   the pinned version in `last_fire.publication` when one is available (a script's one-step
   workflow has none, and neither does a fire whose kept state still reads as verifying),
   and a run now so refused answers it as `publication` beside `code`; a run now a script
   asks through the relay gets it without the called workflows' names unless the run's
   authority may list workflows in the trigger's tenant (see
   [publication state](#publication-state)).

A trigger with grant authority reads its grant right after the owner's account (see
**Grant authority at fire** below), before the targets are resolved; approval for automation is
checked per target after step 6. The run's tenants come only from the trigger, never from an event
payload, the request body of a run-now or the trigger's `variables`.

**One run per target:** an allowed fire starts the pinned version once in each target,
each run locked to its tenant with its own run record (`started_by` the trigger,
authority `owner`, the version, `owner_tenant` when the target is not the trigger's
tenant). A start that fails in one target does not stop the others; the fire's outcome is
`started` when at least one run started. A fire whose scope is not `own`, or that has more
than one target, is a fan-out: every run record carries one `fanout_id`, and a fan-out
record is stored under the trigger's tenant (written before the first start, after each
target and when complete; `started_by` is the trigger, each target `started` with its
execution or `refused` with the run's `error_reason`), read through
[`GET /api/v1/workflows/fanouts/{fanout_id}`](#get-apiv1workflowsfanoutsfanout_id) and
the fan-out list. Dropped tenants are not targets of that record; they are in
`last_fire.dropped`. A fan-out fire whose record cannot be created or first stored is
refused with `record_unavailable` (not a stop) and starts nothing; later updates of the
record are best effort. A start that fails or panics in one target is that target's
failure, with its `error_reason`; the other targets, the fan-out record, the fire record and the audit
still complete. Each run gets its own deep copy of the trigger's variables and the event
data. When the pinned version's script steps read run inputs (a script's one-step
workflow), only the trigger's stored `variables` set them: an event datum (a payload
or header, even through `payload_mapping`, a schedule's or event's field, the
body of a run now) named like a run input the steps read, or `param_<name>`, is dropped
before the run starts. Other event data still reaches the run as variables. A trigger's
run calls other workflows only at the versions its publication binds (step 6 above), and no
fire passes run inputs on to a called workflow: in every run, a calling workflow (a
workflow step, an error workflow or a component) never maps a variable onto a run input of
the called workflow's script steps; the step fails with the input named before the called
workflow starts. An error workflow whose script steps read a run input named like a
parameter the engine gives every error workflow (`original_execution_id`,
`original_workflow`, `error_message`, `error_details`) is refused the same way, so the
failed run's identity and error text never become a run input.

**Audit:** every fire is audited as `trigger.fire`: in full under the trigger's tenant, and as
a copy under each other tenant it affects, whether it started, was refused or stopped the trigger.
Nothing is written for a trigger that no longer exists, or for a due time of a schedule that
`error_handling` has already stopped. A record that cannot be written is logged and does not change
what started or stopped.

| Under | Record |
|---|---|
| the trigger's tenant | One record of the fire: `trigger_id`, `owner`, `runs_as` (`owner` or `grant`), `workflow_name`, `workflow_version`, `outcome`, `targets`, `dropped`, `failed_targets`, `execution_ids` and, for a fan-out, `fanout_id`. A started fire is a success. One that was refused or started no run is denied with `reason`. A refused one names the other tenants it affects in `affected_tenants` |
| the trigger's tenant | For each dropped tenant, one denied record with `tenant` and `reason` |
| each target tenant | That tenant's own run: `outcome` `started` with `execution_id`, or `failed` with `reason` |
| each dropped tenant | Denied, `outcome` `refused`, with the `reason` it was dropped for |
| each other tenant a refused fire affects | Denied, `outcome` `refused`, with the `reason` the tenant was dropped for, if `dropped` names it, else that of the refusal |

A refused fire affects every tenant a `tenants` scope names, or for `clients` every direct child
tenant at that moment, suspended ones included. A refused fire for an event mapped to one tenant
affects only that tenant, if the scope covers it; when it stops the trigger it affects all of them.
A tenant that got no run and was deleted or moved out of the subtree of the trigger's tenant gets no
copy. When the affected tenants cannot all be read, the record under the trigger's tenant has
`affected_incomplete: true`, and only the tenants that were read get their copy; when the clients of
a `clients` scope cannot be listed, a refused fire has none.

A fire that stopped the trigger has `stopped: true` in the record and in each copy. One that made
`error_handling` stop the schedule has `schedule_stopped: true` there.

A copy names the trigger (`trigger_id`), its tenant (`trigger_tenant`), `workflow_name`,
`workflow_version`, and `fanout_id` and `grant_id` when there is one. Of the tenants the trigger runs
in it names none but its own. It carries the trigger's name as its resource name and the owner, or
for a grant fire the grant, as the acting user (`system` for a trigger with no owner). A run now has `run_now: true` in the copies; who
asked for it is only in the record under the trigger's tenant (`run_now_by`). The names of the
trigger and of its workflow are free text, so do not put a client's name in them when the trigger
runs across clients. Runs missed while a trigger did not fire are never
replayed.

Each set-up action (`trigger.create`, `trigger.update`, `trigger.claim`, `trigger.enable`,
`trigger.disable`, `trigger.revoke`, `trigger.delete`) is audited in full under the trigger's
tenant. An action that was made also gets a copy under each other tenant it affects: every tenant a
`tenants` scope names, or for `clients` every direct child tenant at that moment, suspended ones
included, and for an update or a claim also each tenant that only the scope before it covered.
A tenant that was deleted or moved out of the subtree of the trigger's tenant gets none. The
copy names `trigger_id`, the trigger's tenant (`trigger_tenant`), the `owner`, and `in_scope`:
`false` when the change took this tenant out of the scope, else `true`. It carries the
trigger's name as its resource name and the person who acted as its acting user, and lists no
other tenant. A denied action gets no copy, nor does an update or a claim that lost to a change
made at the same time, or a revocation that was not made.

These failures get a record with the result `failure` and a `reason`, with copies under the
affected tenants:

| Action | `reason` | What it means |
|---|---|---|
| create, update, claim | `audit_failed` | The change could not be recorded in full, so it was refused (`503`): it was not made, or it was undone |
| create | `store_failed` | The trigger store did not confirm the new trigger, for example because its ID is taken. The new trigger was not stored, unless the store wrote it and only the answer was lost |
| create | `register_failed` | The trigger could not be put into operation and was deleted again |
| create, update, claim | `register_failed_not_undone`, `audit_failed_not_undone` (not for a create) | The change was stored, could then not be put into operation or recorded, and the store did not confirm the undo: take the change as made and look at the trigger |

A create is recorded before the trigger is stored, so the `failure` can follow a
`trigger.create` with the result `success`. Each copy of a `failure` names the `reason` too. It has
`in_scope` only for the two reasons that end in `_not_undone`, and then for the changed scope,
which is not the current one when the undo applied after all or the trigger was changed again. A
copy without `in_scope` does not say whether the trigger's scope covers this tenant. The `owner` in
a `failure` is the one the change asked for, so for a claim the person who tried it.

A create, an update or a claim whose new scope cannot be read is denied before it is made. When
the affected tenants cannot be read as the change is recorded, for example one that only the scope
before it covered, it is refused with `audit_failed`, and the `failure` is recorded under the
trigger's tenant and the affected tenants that could be read. An enable, a disable, a revocation
or a delete is made all the same, and is recorded under the trigger's tenant and the affected
tenants that could be read.

The fire record is a read-modify-write of the stored trigger: it re-reads the record and
writes back only `last_fire` (and, for a stop, `stopped` and the status) in the stored
payload and status, never the webhook credentials. A stop is applied only while the stored
trigger still has the owner the check decided on. The write applies only while the record
is unchanged since it was read (the SQLite and PostgreSQL trigger stores offer this
conditional update): a change made in between is kept, the record is read again, and
after three such conflicts the fire record is dropped (the run, if it started, is not
affected). A trigger store without the conditional update gets no fire record at all;
the record is kept on the firing node only. What stays possible: the
check decides on the trigger as read when the fire starts, so a disable, delete or claim
stored after that read does not stop that one run. A plain fire record does not change
`updated_at`; every controller node still answers the stored `last_fire` on its next
list or read of the trigger.

**Set-up refusals:** create, update and claim answer a refusal with
`{"error": "<message>", "code": "<reason>", "timestamp": "..."}`. Codes include
`not_pinned` and `version_invalid` (`400`), `schedule_invalid` (`400`: the schedule cannot
run; the message says why), `trigger_invalid` (`400`: the definition is not valid; the message
names the field and the reason), `notify_unsupported` (`400`), `version_not_found` (`400`),
`version_not_published` (`403`), `permission_missing` (the caller lacks the permission,
or the owner would be refused at fire time) and `not_a_person` (`403`),
`not_owner` (`409`), `no_authorizer` and `no_principal` (`403`), `authority_kind_invalid`,
`authority_grant_missing`, `authority_grant_unexpected` and `authority_grant_invalid`
(`400`), `scope_tenants_empty` and `scope_tenants_unexpected` (`400`), `inputs_invalid`
(`400`: the pinned version's script steps read run inputs, such as a script's one-step
workflow, and the trigger's `variables` are not inputs the engine admits at start: a
required input such as `targets` missing, a `param_<name>` the script version does not
declare, a value that is not a literal string, or a `targets` selector that names a tenant
or does not parse; the message names each input), `calls_other_workflows` (`400`: the
pinned version calls other workflows its publication does not bind; publish it again to
bind the workflows it calls; nothing is stored), `version_not_verified` (`403`: a workflow
the pinned version calls is no longer published at the version its publication binds, at
any depth; nothing is stored; each of these two also carries `publication`, a
[publication state](#publication-state), and its `error` ends with that state's `message`) and
`audit_failed` (`503`). A scope is checked at set-up: the caller
must hold `workflow:execute` (`403` `permission_missing`) and, for every tenant the scope
names (for `clients`: every current active direct child; none is allowed), the tenant must
exist under exactly the given id (no case, space or path variant), lie inside the
trigger tenant's subtree and be one the caller may run in. Any tenant that fails, and a
malformed id, refuses the whole set-up with one identical answer, `404`
`scope_tenant_unavailable`, that does not say which tenant or why, so it does not reveal
whether a tenant exists. A list with more than 200 tenants is `400`
`scope_tenants_too_many`, a repeated tenant `400` `scope_tenant_duplicate`, an unknown mode
`400` `scope_mode_invalid`. A root-scope caller, a caller whose account lives in the root
tenant, and a trigger of the root tenant can only use scope `own` (`400`
`scope_root_unsupported`): a run set never spans MSPs. Binding a trigger to a grant needs
the grant to exist in the trigger's tenant or an ancestor, be neither revoked nor expired,
cover every tenant of the scope, and the caller to hold `automation-grant:create` in the
grant's tenant; any of these failing is one identical `404` `grant_unavailable`. A pinned
version not approved for automation is `400` `version_not_approved`; for a version without
`preapproved_for_automation` the message says to set it on the version and save it again.

**Grant authority at fire:** the owner's account must still exist, or the owner must have
been deleted without having been root-bound (step 4; its disabled state is not a reason,
as under owner authority), and the owner's reach is not checked: the grant, read fresh from the grant store,
takes its place. A revoked grant (`grant_revoked`) or an expired one (`grant_expired`)
stops the trigger; a grant record that is missing is refused (`grant_unavailable`) and
stops the trigger only after five minutes missing; a grant that cannot be read refuses
with `authorization_unavailable`. A target outside the grant's reach (its tenant's
subtree) is dropped (`outside_grant_reach`), and the pinned version must be approved for
automation for each target (`version_not_approved`). Each target then gets its own grant
run binding (event source `trigger`; a target whose binding the grant refuses, for example
at its open-run cap, fails with `grant_run_refused`) and a grant-bound run (the version's permission list and the run bounds,
pre-approved content; its permissions come from the pinned version's permission list, read in the tenant that owns the version: for `script-run-<id>`, the tenant whose library holds the script), with a run record naming the trigger, authority
`grant`, `grant_id` and that owner tenant when it is not the target; the binding ends when the run finishes. `trigger.fire` for a grant
fire is audited with the grant as the user and `grant_id` in the details.

**Tenant scope (applies to every endpoint below):** every trigger operation is
scoped strictly to one resolved tenant, resolved exactly as for the workflow
endpoints: a tenant-scoped caller's own tenant; for a root-scoped caller the
deployment's root tenant, or a tenant selected with `?tenant=<id>`, which for a
client tenant requires an active tenant crossing (`401` challenge otherwise).
There is no all-tenants view. A trigger runs its workflow from the same tenant,
and the execution acts on that tenant's devices only. Triggers persist in the
controller's trigger store (credentials in the secret store) and survive a
restart. `POST /api/v1/triggers` always stores the trigger under the
resolved tenant; a `tenant_id` in the request body is accepted but ignored
(overwritten server-side) — the example bodies below show it only because the
field is echoed back, not because it is honoured. `GET /api/v1/triggers`
returns only the caller's own tenant's triggers; the `tenant_id` query
parameter narrows further within that set — an exact match, not a path prefix
— and can never broaden it to another tenant. Every other operation
(`GET`/`PUT`/`DELETE /{id}`, `.../enable`, `.../disable`, `.../execute`,
`.../executions`) treats a trigger outside the caller's tenant identically to
an unknown ID and returns `404`. A request with no resolved tenant at all is
rejected outright on create/list; per-ID operations simply match no trigger.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### GET /api/v1/triggers/health

Health status of the trigger subsystem.

**Authentication:** Required

**Response:**

```json
{
  "status": "healthy",
  "timestamp": "2026-07-07T12:00:00Z",
  "service": "workflow-trigger-api"
}
```

#### POST /api/v1/triggers

Create a new trigger. The controller generates the `id` unless the body names one. The
store write is insert-only, so a create never replaces a stored trigger: a body `id`
that is already taken, in any tenant, is refused with the same `500` and message as a create
the controller could not store, saying nothing about the trigger that holds it.

**Authentication:** Required  
**Required permission:** `trigger:create` and `workflow:execute`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request. An API key is refused with `403`.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="trigger:create"` in the challenge.

`workflow_version` is required: an exact semantic version of `workflow_name`, stored in
the trigger's tenant and published. The caller becomes the trigger's `owner`. `variables`
are stored and passed to every run; for a version whose script steps read run inputs they
must be inputs the version takes (`inputs_invalid` otherwise). A `schedule` or `webhook`
fires only with `"enabled": true`; a create without it leaves the schedule off, and an active
trigger then carries the `attention` marker `schedule_off`.

A `schedule` that cannot run is refused with `400` and code `schedule_invalid`, whatever the
trigger's `status`, and `error` says why: `cron_expression` is missing, does not have 5 or 6
fields or has a value a field does not take, `timezone` is not known, or the expression
names a date that never comes (`0 0 31 2 *`). `PUT /api/v1/triggers/{id}` and
`POST /api/v1/triggers/{id}/enable` refuse it in the same way.

A create and an update refuse any other invalid definition, whatever the trigger's `status`,
with `400` and code `trigger_invalid`; `error` names the field and the reason. The rules: `name`,
`workflow_name` and `type` are required, and `type` is one of the four above; a `webhook`
trigger has a `webhook` block with a `path`; a `siem` trigger has a `siem` block with at least one
entry in `event_types`, a `window_size` above 0 and at most 24 hours, a `field` and an `operator`
in each condition, and a value above 0 and none below 0 in a `threshold`; an `id` has no `/`, `\` or `..`. The `id` of a
trigger with a webhook credential has at most 190 bytes, no null byte and none of `: * ? < > | "`,
because the credential is stored under a name that holds it.

A value that is not known is refused in the same way: a `status` other than `active`, `inactive`
or `paused` (an update may send back the `error` a read answered), an `error_handling.on_error`,
a `webhook.authentication.type` or an `operator` in `siem.conditions` that is not one of the
values in the [OpenAPI description](openapi.yaml), a `regex` condition whose `value` is not a
regular expression, an empty entry in `event_types`, an `error_handling.max_consecutive_failures`
below 0, and a `name` of only spaces. A trigger that an earlier release stored with such a value
stays as it is and is answered with it; an update may send that value back and change something
else.

`error_handling.on_error` is `continue`, `pause` or `disable`; `pause` and `disable` both stop the
schedule after a failed start, and with `continue` it stops after `max_consecutive_failures` failed
starts in a row (0 sets no limit). A start refused with `authorization_unavailable` is not a failed
one: it neither stops the schedule nor counts, however often it comes. Both act only on the starts of a schedule, and have no effect
on webhook, SIEM and manual starts. A trigger sends no notification:
`on_error` `notify` and a non-empty `error_handling.notification_channels` are refused on a create
and an update with `400` and code `notify_unsupported`. A trigger that an earlier release stored
with them stays readable: it is answered with no channels and with `on_error` `continue` in place
of `notify`, which is what it does, and an update can send that back.

These fields are only stored with the trigger and answered as sent: `workflow_path`,
`concurrency`, `conditions` (the field of the trigger, not `siem.conditions`), `monitoring`,
`error_handling.retry_policy`, `siem.priority`, `siem.aggregation.count_by`, and of the `webhook`
block `method`, `headers`, `content_type`, `rate_limit` and `allowed_ips`.

`timezone` is an IANA time zone name (`Europe/Berlin`, `UTC`). A create, and an update that
changes the time zone, refuse `Local` (also `localtime` and `posixrules`) with
`schedule_invalid`: it is the time zone of whichever controller node runs the schedule. A
trigger that an earlier release stored with it still runs that way; change it to a named one.

**Request Body:**

```json
{
  "name": "nightly-patch",
  "description": "Run patch workflow every night at 02:00 UTC",
  "type": "schedule",
  "workflow_name": "patch-linux-fleet",
  "workflow_version": "1.2.0",
  "status": "active",
  "tenant_id": "root/msp-a/client-1",
  "schedule": {
    "cron_expression": "0 2 * * *",
    "timezone": "UTC",
    "enabled": true
  }
}
```

**Response:** `201 Created` — returns the created `Trigger` object.

```json
{
  "id": "trigger-xyz789",
  "name": "nightly-patch",
  "type": "schedule",
  "status": "active",
  "workflow_name": "patch-linux-fleet",
  "workflow_version": "1.2.0",
  "tenant_id": "root/msp-a/client-1",
  "owner": "3f1c2a9e-account-id",
  "scope": { "mode": "own" },
  "authority": { "kind": "owner" },
  "authorized_by": "3f1c2a9e-account-id",
  "authorized_at": "2026-07-07T12:00:00Z",
  "created_at": "2026-07-07T12:00:00Z",
  "updated_at": "2026-07-07T12:00:00Z"
}
```

#### GET /api/v1/triggers

List triggers with optional filtering, sorted by trigger ID.

**Authentication:** Required

**Query parameters (all optional):**

- `type` — `schedule` | `webhook` | `siem` | `manual`
- `status` — `active` | `inactive` | `paused` | `error` | `deleted`
- `tenant_id` — exact tenant filter
- `tags` — comma-separated list
- `created_after` / `created_before` — RFC 3339 timestamps
- `attention` — `owner_unknown` | `not_pinned` | `stopped` | `schedule_off` | `cannot_run` | `any` (a trigger
  with at least one marker, or with a `pinned_publication` whose `verifies` is false, also when it
  could not be checked); any other value is `400`. `?attention=owner_unknown` lists the
  triggers an admin must claim or delete (`cfg workflow trigger claim` or
  `cfg workflow trigger delete`).
- `limit` / `offset` — pagination (without `limit` every matching trigger is returned)

**Response:**

The `triggers` key is always a JSON array — never `null`. When the tenant has no
triggers matching the filter, the response includes `"triggers": []`.

```json
{
  "triggers": [ { "id": "trigger-xyz789", "name": "nightly-patch" } ],
  "count": 1,
  "filter": { "type": "schedule", "status": "active" }
}
```

#### GET /api/v1/triggers/{id}

Get a trigger by ID.

**Authentication:** Required

**Parameters:**

- `id` (path): Trigger ID

**Response:** `200 OK` — returns the `Trigger` object (same shape as the `POST /api/v1/triggers` response).

#### PUT /api/v1/triggers/{id}

Update a trigger. The `{id}` path value overrides any `id` field in the body. Only the
trigger's owner may update it; anyone else gets `409` with code `not_owner` and claims
the trigger first. The owner and `last_fire` are kept; a successful update clears a
fire's `stopped`. The status is the one in the body; a body with no `status`, or with the
`error` a read answered, keeps the stored one. A trigger revoked with its owner's
access (`stopped.reason` `owner_access_revoked`) stays revoked and `inactive` whatever the
body says.

An update replaces the whole definition: a field the body leaves out (`tags`, `monitoring` or
`error_handling`, for example) is cleared, so send back what a read answered.

**Authentication:** Required  
**Required permission:** `trigger:update` and `workflow:execute`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request. An API key is refused with `403`.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="trigger:update"` in the challenge.

**Parameters:**

- `id` (path): Trigger ID

**Request Body:** Same shape as `POST /api/v1/triggers`.

**Response:** `200 OK` — returns the updated `Trigger` object.

#### POST /api/v1/triggers/{id}/claim

Take over a trigger: the caller becomes its owner. This is a full set-up: it works for a
trigger with no owner and for one owned by someone else, and the caller must pass the
same checks as create.

**Authentication:** Required  
**Required permission:** `trigger:update` and `workflow:execute`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request. An API key is refused with `403`.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="trigger:update"` in the challenge.

**Request Body:** `workflow_version` is required (`400` `not_pinned` without it). A claim
inherits none of the previous owner's choices: `scope` and `authority` are reset to own
and owner unless the body names them (and a named one is checked like a create), the
content of the chosen version is pinned again, and `authorized_by`/`authorized_at` are the
claimant and now. Unknown fields are refused with `400`.

```json
{
  "workflow_version": "1.2.0",
  "scope": { "mode": "own" }
}
```

The claimant picks the published version the trigger runs. Nothing is pinned
automatically.

**Response:** `200 OK` — returns the claimed `Trigger` object. A claim of a stopped trigger
(`stopped` set: by the fire-time check, or revoked with its owner's access) clears
`stopped` and makes it `active` again; a trigger an admin disabled (no `stopped`) keeps
its status. The claim is audited as
`trigger.claim`.

#### DELETE /api/v1/triggers/{id}

Delete a trigger.

**Authentication:** Required

**Parameters:**

- `id` (path): Trigger ID

**Response:** `204 No Content`, with no body.

#### POST /api/v1/triggers/{id}/enable

Enable a previously disabled trigger. Enabling clears a fire's `stopped` and keeps
`last_fire`. Disabling also clears it and keeps `last_fire`, so a later claim leaves a
trigger an admin disabled inactive. A trigger revoked with its owner's access
(`stopped.reason` `owner_access_revoked`) is not enabled: the request answers `409` with
code `TRIGGER_REVOKED` (audited as a denied `trigger.enable`), and only a claim resumes it.
A disable keeps such a trigger revoked.

Any other trigger whose stored schedule cannot run is not enabled either: the request answers `400`
with code `schedule_invalid` and the reason (audited the same way).

**Authentication:** Required  
**Required permission:** `trigger:manage`  
**Assurance:** Strong session and a presence tap from a human session: a fresh
`X-Presence-Token` for each request. A scoped API key needs no tap.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts),
with `permission="trigger:manage"` in the challenge. The introduction of
[Workflow Triggers](#workflow-triggers) names the routes that share the permission but
take no tap.

**Parameters:**

- `id` (path): Trigger ID

**Response:**

```json
{
  "message": "Trigger enabled successfully",
  "trigger_id": "trigger-xyz789",
  "status": "active"
}
```

#### POST /api/v1/triggers/{id}/disable

Disable an active trigger without deleting it.

**Authentication:** Required

**Parameters:**

- `id` (path): Trigger ID

**Response:**

```json
{
  "message": "Trigger disabled successfully",
  "trigger_id": "trigger-xyz789",
  "status": "inactive"
}
```

#### POST /api/v1/triggers/{id}/execute

Manually fire a trigger immediately, bypassing its schedule or conditions. The fire passes
the fire-time check above and runs the pinned version on the trigger's authority (its owner, or its
bound grant): the run record names the trigger (`started_by.kind` `trigger`) and authority
`owner` (or `grant`). A caller who is not the owner must also be allowed to run the workflow
(`workflow:execute`) in every tenant the trigger's scope names, else `403 run_now_not_permitted`.

**Authentication:** Required  
**Required permission:** `trigger:manage` and `workflow:execute`  
**Assurance:** Strong session and a presence tap from a human session: a fresh
`X-Presence-Token` for each request. A scoped API key needs no tap.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts),
with `permission="trigger:manage"` in the challenge. The introduction of
[Workflow Triggers](#workflow-triggers) names the routes that share the permission but
take no tap.

**Parameters:**

- `id` (path): Trigger ID

**Request Body (optional):** Key-value map of execution data passed to the triggered workflow.

```json
{
  "override_target": "staging"
}
```

The body never changes the tenant the run executes in.

**Response:** `200 OK` — returns the `TriggerExecution` object. When the fire-time check
refuses the fire, nothing starts and the answer is `409 Conflict` with the reason code:

```json
{
  "error": "The trigger may not start a run now",
  "code": "owner_unknown",
  "timestamp": "2026-07-07T12:00:00Z"
}
```

A start that fails for another reason keeps its existing answer: `status` `failed` with
`error`. In an answer that may not name called workflows
([publication state](#publication-state)), `error` is the reason code of the failure (the
`error_reason` values of `last_fire`), because its text can name steps. A started run
answers `status` `success`:

```json
{
  "id": "exec_4f2c0b9e-6a1d-4b7e-9a35-1c0d2e8f7a64",
  "trigger_id": "trigger-xyz789",
  "workflow_execution_id": "wfx-123",
  "status": "success",
  "start_time": "2026-07-07T12:00:00Z"
}
```

The `id` of this answer is generated for the call and is not the id the
[executions list](#get-apiv1triggersidexecutions) shows: the list identifies a started run by
its `workflow_execution_id`.

#### GET /api/v1/triggers/{id}/executions

List the trigger's recent fires, newest first, from the controller's durable record: every
schedule firing and run now, whichever controller node handled it,
and the same list after a restart. The controller keeps the 50 most recent fires of a trigger
(a fire that starts runs in several tenants counts once and lists one entry per run). A trigger
outside the caller's tenant answers `404`.

**Authentication:** Required

**Parameters:**

- `id` (path): Trigger ID
- `limit` (query, optional): Maximum entries (runs, not fires) to return (default: 50; must be > 0). A
  fire that started runs in many tenants can fill the default limit by itself.

Each entry is one run of a fire:

- `status` `success` for a run that started (`workflow_execution_id` is its id and `tenant_id`
  the tenant it runs in), `failed` for a target whose start failed (`error` is the run's
  `error_reason`, for example `step_not_permitted`; `workflow_execution_id` names the refused
  execution when the engine recorded one) and `skipped` for a refused fire (`error` is the refusal reason
  code; no run started, no `tenant_id`).
- `id` is the workflow execution id of a started run, otherwise derived from the fire time; it
  is the same on every read.
- `start_time` is the time of the fire. `trigger_data.trigger_type` says what fired it
  (`schedule`, or `manual` for a run now, which also names `run_now_by`).
  The workflow run itself is read with its execution id from the workflow routes.
- A history entry of a wide fan-out keeps its first 20 runs and the number left out; the
  workflow executions of every tenant stay readable through the workflow execution routes.
- A trigger whose scope covers several tenants lists the run of each target tenant, each with
  its `tenant_id`; the list is visible to callers of the trigger's own tenant.
- Consecutive refusals with the same reason are kept as one entry (the latest), so a trigger
  that is refused fire after fire does not push its run history out.

**Response:**

```json
{
  "trigger_id": "trigger-xyz789",
  "executions": [
    {
      "id": "wfx-123",
      "trigger_id": "trigger-xyz789",
      "workflow_execution_id": "wfx-123",
      "status": "success",
      "tenant_id": "client-1",
      "start_time": "2026-07-07T02:00:00Z",
      "trigger_data": {"trigger_id": "trigger-xyz789", "trigger_type": "schedule"}
    }
  ],
  "count": 1,
  "limit": 50
}
```

### Automation Grants and Approvals

Automation grants let a machine principal run pre-approved scripts and workflow versions for one tenant per run, with no human present. The model is in the [controller operating model](../architecture/controller-operating-model.md#automation-grants-and-pre-approved-content-adr-036) and the threat model in the [automation grants security guide](../security/automation-grants.md). Every response uses the standard `{ "data": ..., "timestamp": ... }` envelope and the error format above.

Two groups of routes exist. The **management routes** are for humans and are permission gated. The **run routes** are reachable only by a grant principal: a grant credential is refused with `403` (`AUTOMATION_ROUTE_DENIED`) on every other route, and a human credential has no run routes.

The controller must have the automation grant store installed for the grant and run routes; without it the management routes answer `503` and a grant credential is refused with `401` (`INVALID_AUTOMATION_GRANT`).

#### Grant management

| Method and path | Permission | Assurance |
|---|---|---|
| `POST /api/v1/automation/grants` | `automation-grant:create` | strong, presence tap |
| `GET /api/v1/automation/grants` | `automation-grant:read` | none beyond the permission |
| `DELETE /api/v1/automation/grants/{id}` | `automation-grant:revoke` | strong, no tap |

**Assurance:** `POST /api/v1/automation/grants` takes a Strong session and a presence tap: a fresh
`X-Presence-Token` for each request. The revoke takes no tap.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="automation-grant:create"` in the challenge.

##### POST /api/v1/automation/grants

Creates a grant. Body: `name` (required), `tenant_id` (optional; defaults to the caller's tenant; a root-scoped caller must supply it and passes the tenant-crossing rule for a client tenant) and `expires_at` (optional, RFC 3339, in the future, no maximum; omitted or `null` means the grant has no expiry and lasts until it is revoked). Unknown fields are refused.

`201 Created`, with `Cache-Control: no-store`:

```json
{
  "data": {
    "grant": {
      "id": "3f9c...",
      "tenant_id": "msp-a",
      "name": "triage",
      "created_by": "acct-123",
      "created_at": "2026-11-09T10:00:00Z",
      "expires_at": "2026-12-09T10:00:00Z"
    },
    "credential": "cfgag_<id>_<secret>"
  }
}
```

A grant with no expiry has no `expires_at` field in its record. `credential` is returned once and cannot be read again. Errors: `400` `INVALID_GRANT_REQUEST`, `INVALID_REQUEST` or `TENANT_REQUIRED`; `404` `TENANT_NOT_FOUND` (a tenant outside the caller's subtree is indistinguishable from an unknown one); `503` `SERVICE_UNAVAILABLE` or `AUDIT_UNAVAILABLE` (the create event could not be recorded; the grant is removed and no credential is returned). Audit event `automation_grant.create` (high), with the detail `expires_at` set to the end date or `none`.

##### GET /api/v1/automation/grants

Lists the grants inside the caller's tenant subtree: `{ "grants": [...], "count": N }`. A grant record never contains the credential. A root-scoped caller lists one tenant with `?tenant=` (default the root tenant).

##### DELETE /api/v1/automation/grants/{id}

Revokes a grant and ends its open runs: `{ "grant": {...}, "runs_ended": N }`. `404` `GRANT_NOT_FOUND` for an unknown grant or one outside the caller's subtree. A grant with no expiry has no `expires_at` field. The audit event `automation_grant.revoke` is written first; if it cannot be recorded the grant is left unchanged (`503` `AUDIT_UNAVAILABLE`). Repeating the request on a revoked grant keeps the original revocation record and ends any run still open.

#### Authenticating as a grant

Send the credential as `Authorization: Bearer cfgag_<id>_<secret>`. Sending `X-API-Key` as well is refused with `400` `CONFLICTING_CREDENTIALS`. A revoked, expired, unknown or wrong credential is `401` `INVALID_AUTOMATION_GRANT` with no detail; repeated failures from one source address are throttled (`429` `THROTTLED`). The grant principal has no permissions.

#### Run routes

All run routes are under `/api/v1/automation/runs`. After begin, the run id is taken from the URL path only. A call is refused with a uniform `403` `AUTOMATION_RUN_DENIED` when the run is unknown, belongs to another grant, has ended or expired, when the grant is revoked or expired, or when the query or JSON body names a tenant other than the run tenant. Every call, accepted or refused, is audited as `automation.call` under the grant, run and event reference.

##### POST /api/v1/automation/runs

Opens a run bound to one tenant and one triggering event. Body: `tenant_id`, `event_ref` and `event_source`, all required. `event_ref` and `event_source` are at most 128 characters of `A-Z a-z 0-9 . _ : / # -` starting with a letter or digit.

`201 Created`:

```json
{
  "data": {
    "run_id": "9b1d...",
    "tenant_id": "client-1",
    "event_ref": "ticket-4711",
    "event_source": "psa",
    "expires_at": "2026-11-09T11:00:00Z",
    "ended": false
  }
}
```

| Status | Code | Meaning |
|---|---|---|
| 400 | `INVALID_REQUEST` | Malformed body, missing or invalid field |
| 403 | `TENANT_OUT_OF_SCOPE` | `tenant_id` is not the grant tenant or a descendant |
| 409 | `EVENT_BOUND_TO_OTHER_TENANT` | The event is already bound to a different tenant |
| 429 | `OPEN_RUN_CAP` | The grant already has 5 open runs |
| 429 | `RATE_LIMITED` | More than 20 begin attempts in a minute (accepted or refused) |

A run lasts at most one hour. Audit event `automation.run.begin`.

##### POST /api/v1/automation/runs/{run_id}/end

Ends the run: `200` with the run record (`ended: true`). Ending an ended run keeps the original end time. Audit event `automation.run.end`.

##### Reads

All reads are `GET` under `/api/v1/automation/runs/{run_id}`. They return what the existing read of the same name returns, narrowed to devices whose own tenant is exactly the run tenant.

| Path | Returns |
|---|---|
| `/stewards` | Stewards of the run tenant only (a descendant tenant's stewards are dropped; pagination counts only the returned set) |
| `/stewards/{id}` | One steward of the run tenant, else `404` |
| `/stewards/{id}/dna` | The DNA of one steward of the run tenant, else `404` |
| `/executions` | The workflow executions this run started, newest first (at most the newest 500 of the run tenant are checked) |
| `/executions/{exec_id}` | One workflow execution this run started, else `404` |

An unknown run, another run's run and an out-of-tenant run all answer the same `404`.

A library script runs only as a step of a workflow run, so a grant reads a workflow execution's results through `/executions`.

##### GET /api/v1/automation/runs/{run_id}/scripts

Lists the scripts the run tenant sees through its library chain (the run tenant, then each ancestor up to and including the grant tenant). A grant does not start a script through its run: a script runs as a step of a workflow the grant starts (`POST .../workflows/{name}`). Each entry: `script_id`, `name`, `version` (the latest), `owner_tenant`, `state` (`approved`, `pending` or `denied`, as the evaluator decides the latest version), `reason` and `approval_hash`. It never returns script text. Audit event `automation.script.list`.

##### POST /api/v1/automation/runs/{run_id}/workflows/{name}

Starts one pinned workflow version as a grant-bound execution under the run tenant. Body: `version` (required, an exact semantic version; there is no latest) and `inputs` (values for the workflow's declared inputs, at most 64, each at most 4096 encoded bytes). The restricted mode, the run, the grant and the ceiling are never request fields.

`202 Accepted`: `execution_id`, `tenant_id`, `owner_tenant`, `workflow_name`, `version`, `approval_hash` and `status`. Read it with `/executions/{exec_id}`. The execution's `run_record` names `started_by` `{"kind": "automation_grant", "id": "<grant ID>"}`, `authority` `grant`, the `version` and, for an inherited version, `owner_tenant` (see [run record](#post-apiv1workflowsidexecute)).

| Status | Code | Meaning |
|---|---|---|
| 400 | `INVALID_REQUEST`, `MISSING_VERSION`, `INVALID_VERSION` | Request is invalid |
| 400 | `INPUT_REFUSED`, `INVALID_INPUTS` | An input is undeclared, too large, too many, or fails the declared type, options or required rule (the message names the field, never the value) |
| 403 | `CONTENT_NOT_APPROVED` | The evaluator denied this version (publication does not verify, or the library mode refuses it) |
| 404 | `WORKFLOW_NOT_FOUND` | No such version in the library chain |
| 409 | `APPROVAL_PENDING` | The version awaits approval, or does not opt in with `preapproved_for_automation` (set it in the `POST` or `PUT /api/v1/workflows` body, the workflow file, or the builder; saving a changed value needs a new publication or approval). For a missing opt-in the message ends with ``workflow does not request pre-approval for automation: set `preapproved_for_automation: true` on the version and save it again`` |
| 409 | `WORKFLOW_CALLS_OTHER_WORKFLOWS` | The version calls other workflows (a `workflow`, `error_workflow` or `composite` step, or a workflow-level error workflow, at any depth) its publication does not bind, approved or not; publish it again to bind the workflows it calls. Audited with reason `calls_other_workflows`; nothing ran |
| 409 | `WORKFLOW_PUBLICATION_NOT_VERIFIED` | A workflow the version calls is no longer stored at the version its publication binds, has other content, holds own workflow bindings whose hash is not the bound `bindings_hash`, or its publication no longer verifies, at any depth; or the version's own publication does not verify when the engine admits the run. Audited with reason `version_not_verified`; nothing ran |
| 403 | `STEP_NOT_PERMITTED` | The version's [permission list](#workflow-version-permissions) does not allow one of its steps; nothing ran |
| 503 | `SERVICE_UNAVAILABLE` | The version's permission list cannot be read; nothing ran |
| 503 | `SERVICE_UNAVAILABLE` | The workflow engine is not wired or authorization data is unavailable |

A `WORKFLOW_CALLS_OTHER_WORKFLOWS` or `WORKFLOW_PUBLICATION_NOT_VERIFIED` refusal of the start check carries `error.details.publication`, a [publication state](#publication-state), and `error.message` is its `message`. It names the called workflows only when the run tenant is the tenant that holds the version and the account that created the grant may list workflows there now (`workflow:list`); a grant whose creator is not an account, or may not, gets the reason alone.

A grant-started run acts with the permission list of the version it runs plus the script basic set, as a scheduled run or a run now of the same version does: a step the list does not allow is refused with `403` `STEP_NOT_PERMITTED` and nothing runs, and a step it allows starts. A grant-bound run calls each workflow at the version its publication binds: a grant never starts a version that calls workflows its publication does not bind (`409` `WORKFLOW_CALLS_OTHER_WORKFLOWS` above), each bound version must verify (it needs no approval of its own: the approval of the version the grant starts covers the composition), and a script step of a called version is refused, as in any workflow the grant's run did not start itself. The grant decides only which approved version it may start and in which tenant. A grant-bound run is bounded to 500 steps, 250 loop iterations, 10 parallel branches at once and 15 minutes, and the run guard is checked before every step. Audit event `automation.workflow.run`.

#### Content approvals

Approval routes act on the caller's own tenant's library. An approval is bound to the approval hash of one exact version and never carries to another. Only a human channel can approve or withdraw; a grant, API key or relay principal is refused. The audit event is written before the change.

| Method and path | Permission | Assurance |
|---|---|---|
| `GET /api/v1/automation/approvals/scripts` | `automation-approval:read` | none beyond the permission |
| `POST /api/v1/automation/approvals/scripts` | `content-approval:approve` | strong, presence tap |
| `DELETE /api/v1/automation/approvals/scripts/{id}/{version}/{approval_hash}` | `content-approval:revoke` | strong, no tap |
| `GET /api/v1/automation/approvals/scripts/pending` | `automation-approval:read` | none beyond the permission |
| `GET /api/v1/automation/approvals/workflows` | `automation-approval:read` | none beyond the permission |
| `POST /api/v1/automation/approvals/workflows` | `content-approval:approve` | strong, presence tap |
| `DELETE /api/v1/automation/approvals/workflows/{id}/{version}/{approval_hash}` | `content-approval:revoke` | strong, no tap |

**Assurance:** `POST /api/v1/automation/approvals/scripts` and
`POST /api/v1/automation/approvals/workflows` take a Strong session and a presence tap: a fresh
`X-Presence-Token` for each request. The two withdraw routes take no tap.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="content-approval:approve"` in the challenge.

- **List** returns `{ "mode": "...", "scripts": [...] }` (or `"workflows"`): every version in the caller's library with `content_hash`, `approval_hash`, `state` (`approved` or `pending`) and the `approval` record (`approved_by`, `approved_at`, `method`). Workflow entries also carry `reason`. A script entry with an approval carries `counts_for_run_now`: whether the stored approval still counts as a person's tap, which run now and the version's one-step workflow under a trigger or grant need, decided on the controller by the rule below, with `run_now_reason` when it does not (`its approver's tap no longer counts`, or `whether its approver's tap counts could not be decided` when the approver's records could not be read). It is not `state`: in approve mode, and in signed mode when the owner tenant trusts no keys or the version carries no signature, a workflow's script step counts a stored approval by its presence, so such a step can still run a version whose approval does not count for run now. Another person approving the version again renews it; the web script approval panel shows such an approval as "Not counted for run now", with the reason, and offers Approve, and `cfg automation approval list` shows it in its `RUN NOW` column.
- **Approve** takes `script_id` (or `workflow_id`), `version`, `approval_hash` (required) and `content_hash` (optional; must equal the stored one). `201 Created` with the entry. The approval of a script version whose header does not request pre-approval (no `cfgms-preapproved: automation` line in the leading comment block, or an invalid one) is still recorded, and counts as a person's publication for run now, but the entry carries a `note`: for a missing line it names the line to add in the script's comment syntax (for example `# cfgms-preapproved: automation`, or `REM cfgms-preapproved: automation` for `cmd`); for an invalid header it says the header is not valid, without quoting it. An automation grant does not run the version until the header carries the line. `cfg automation approve script` and the web approval panel show the note. `400` `MISSING_FIELDS`, `404` `NOT_FOUND`, `409` `HASH_MISMATCH` (the body no longer names what the controller holds), `422` `NOT_APPROVABLE`. Audit event `content_approval.approve`.
- **Approve** of a script version by a person whose own approval would not count as a person's tap (what that person set up was revoked moments ago, within the clock allowance, or the controller holds no account or deleted-account record of the caller) is `409` `APPROVAL_WOULD_NOT_COUNT`, whether or not an approval is stored; nothing is written or audited. A person's tapped approval of a script version stops counting when what that person set up is revoked (the same rule as for run now, above); a workflow approval counts while it is stored, so the workflow route never answers this. An approve of a version that already has an approval record decides against that record, then writes only if the record is unchanged, so approvals at the same time leave one record. While the stored approval still counts it is kept as it is: the answer is `200 OK` with `outcome` `already_approved` and `approval` naming the stored approver and time, and nothing is written. When that approval was already stored when the approve decided, no audit event is recorded; when it was stored during the approve, the caller's `content_approval.approve` event is already recorded and a `content_approval.approve_not_stored` event is attempted (below). When a stored script approval no longer counts, another person's approval replaces it: `201 Created` with `outcome` `renewed`, `approval` naming the new approver and `replaced` naming who approved before and when; the `content_approval.approve` event records `replaced_approved_by` and `replaced_approved_at`, and the earlier approval's event stays. The person who made the approval that no longer counts cannot renew it: `409` `APPROVAL_SAME_APPROVER`, nothing changed. An approval with no record before it answers `201 Created` with `outcome` `approved`. An approve that decides to write records its `content_approval.approve` event first; if the event cannot be stored nothing is written and the answer is `500` `AUDIT_UNAVAILABLE`. It then makes one conditional write that is stored only if the record is still the one it decided on, and is not decided again. When that write loses (another approval or a withdrawal changed the record in between) or fails, the controller reads the record back and then tries to record a `content_approval.approve_not_stored` event naming the approval of the earlier event (`actor`, `approved_at`) and the `cause`; if that fails too, or the controller stops between the two writes, the approve event stands alone, so check an approve event against the stored approval. The answer comes from what is stored: `200 OK` `already_approved` naming the stored approval when one that counts is stored, `409` `APPROVAL_CHANGED` when the record changed and none that counts is stored, or `503` `APPROVAL_STORE_UNAVAILABLE` when the write failed. When the record cannot be read back either, whether the approval was stored is unknown: no `approve_not_stored` event is written and the answer is `503` `APPROVAL_STORE_UNAVAILABLE` saying the approval could not be confirmed as stored; read the approvals before approving again. An answer never names an approver whose approval was not stored. A withdrawal is a conditional delete of the same record, so an approve decided before it cannot bring the withdrawn approval back. `cfg automation approve` and the web approval panels name the stored approver when it was kept and the replaced one when it was renewed.
- **Approve** of a workflow version that does not opt in with `preapproved_for_automation` is `409` `WORKFLOW_NOT_OPTED_IN` with the message ``workflow does not request pre-approval for automation: set `preapproved_for_automation: true` on the version and save it again``; nothing is recorded. The list shows such a version as `pending` with that sentence as its `reason`.
- **Withdraw** finds the approval by its stored key, so an approval of a version that has since changed can still be withdrawn. `204 No Content`, or `404` `NOT_FOUND`. Audit event `content_approval.revoke`.
- **Pending** lists approved scripts whose new version awaits approval: `{ "changes": [...] }` with `script_id`, `version`, `content_hash`, `approval_hash`, `previous_version`, `previous_approval_hash`, `first_seen` and a unified `diff` against the previously approved content. The diff is shown only to an administrator of the owner tenant. The `cfg` command lists a workflow's pending versions from the workflow approvals list.

#### Library approval mode

| Method and path | Permission | Assurance |
|---|---|---|
| `GET /api/v1/automation/libraries/{kind}/mode` | `content-library:read` | none beyond the permission |
| `PUT /api/v1/automation/libraries/{kind}/mode` | `content-library:set-mode` | strong, presence tap |

**Assurance:** `PUT /api/v1/automation/libraries/{kind}/mode` takes a Strong session and a presence
tap: a fresh `X-Presence-Token` for each request.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="content-library:set-mode"` in the challenge.

`{kind}` is `script` or `workflow` (`400` `INVALID_KIND` otherwise). Each tenant has one library per kind, with the mode `signed` (default), `approve` or `comment`. `GET` returns `{ "kind": "script", "mode": "signed" }`. `PUT` takes `{ "mode": "approve" }` (`400` `INVALID_MODE` for any other value) for the caller's own tenant's library; there is no parent floor. Setting the mode the library already has goes through the same permission, tap and audit. Audit event `content_library.mode_change` (high), recorded before the change; `503` `AUDIT_UNAVAILABLE` leaves the mode unchanged.

#### Unattended rollout setting

| Method and path | Permission | Assurance |
|---|---|---|
| `GET /api/v1/rollout-settings/unattended` | `rollout-automation:read` | none beyond the permission |
| `PUT /api/v1/rollout-settings/unattended` | `rollout-automation:set` | strong, presence tap, no API key |

**Assurance:** `PUT /api/v1/rollout-settings/unattended` takes a Strong session and a presence tap:
a fresh `X-Presence-Token` for each request.

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="rollout-automation:set"` in the challenge.

One setting for the whole cell, off by default. `GET` returns `{ "enabled": false, "changed_by": "", "changed_at": null }` until a value is stored. `PUT` takes `{ "enabled": true }` (`400` `INVALID_REQUEST` for a missing or non-boolean value) and returns the stored setting. Setting the value the cell already has goes through the same permission, tap and audit. The setting is one value for every tenant, so `PUT` is open only to a caller with no tenant confinement (root scope); a tenant-scoped caller, even one holding `rollout-automation:set`, is refused with `403 FORBIDDEN`. `GET` is unchanged. Audit event `unattended_rollouts_changed` (high; principal, previous and new value), recorded before the change; `503` `AUDIT_UNAVAILABLE` leaves the setting unchanged.

While the setting is off, a rollout credential is refused on `POST /api/v1/rollout`, `POST /api/v1/stewards/upgrade`, `POST /api/v1/installer/steward-binaries/{version}/{platform}/{arch}`, `POST /api/v1/installer/launchers/{version}/{platform}/{arch}` and `POST /api/v1/launcher-rollout` (see [Start a rollout](#start-a-rollout) for the refusals). The setting is read on every gated request, with no cache, so a change takes effect on the next request. `POST /api/v1/rollout/{rollout_id}/halt`, `POST /api/v1/stewards/upgrade/{upgrade_id}/rollback`, `POST /api/v1/launcher-rollout/halt` and `POST /api/v1/launcher-rollout/rollback` are not gated: the credential can halt and roll back with the setting off. Every other principal is not affected by the setting. For the rollout credential and the deploy-agent flow, see [Test cell deploy agent](../operations/test-cell-deploy-agent.md).

#### Start a rollout

`POST /api/v1/rollout` with `{ "target_version": "v1.2.3", "tenant_id": "acme-corp" }` starts a ring-by-ring rollout and returns `202` with `{ "rollout_id": "...", "status": "in_progress" }`. A steward belongs to a ring through its `deployment_ring` DNA attribute.

The response reports the stewards whose unread DNA left them out: see [Stewards a selector could not decide](#undecided-stewards).

`target_version` is required: a missing or empty value is refused with `400` `MISSING_FIELDS`. It must match `^v\d+\.\d+\.\d+(-[a-zA-Z0-9][a-zA-Z0-9.-]*)?$`, for example `v1.2.3` or `v1.2.3-rc1`; any other value, including one without the leading `v`, is refused with `400` `INVALID_VERSION`.

**Required permission:** `installer:dispatch:steward`  
**Assurance:** Strong session and a presence tap from a human session: a fresh `X-Presence-Token` for each request. A scoped API key that holds the permission needs no tap and no Strong session.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts), with `permission="installer:dispatch:steward"` in the challenge. `POST /api/v1/rollout/{rollout_id}/halt`, `POST /api/v1/stewards/upgrade/{upgrade_id}/rollback`, `POST /api/v1/launcher-rollout/halt` and `POST /api/v1/launcher-rollout/rollback` share the permission but take no tap.

The start is refused, and no rollout record is created, in these cases:

| Status | Code | Meaning |
|---|---|---|
| `403` | `UNATTENDED_ROLLOUTS_DISABLED` | The caller is a rollout credential and the cell's [unattended-rollouts setting](#unattended-rollout-setting) is off. |
| `503` | `UNATTENDED_ROLLOUTS_UNAVAILABLE` | The caller is a rollout credential and the unattended-rollouts setting cannot be read (the setting store is missing or the read fails). The controller refuses rather than treat the setting as either value. |
| `403` | `NOT_APPROVED` | A (platform, arch) pair reported by stewards in the tenant scope has no approved steward binary for `target_version`. The check looks first at the binary stored for the steward's own tenant: the pair is covered when that binary has an approval record for the SHA-256 the controller recomputes from the stored content or, when that binary is absent or not approved, when the `default` binary has one. A missing binary, or a platform or arch outside the supported set (`linux`, `windows`, `darwin`; `amd64`, `arm64`), counts as not approved. The message names the version, platform and arch that have no approved binary. |
| `503` | `FLEET_QUERY_UNAVAILABLE` | The fleet query is not configured, or the fleet query for the stewards in the tenant scope failed, so the controller cannot tell which binaries the rollout would reach. |
| `503` | `BINARY_STORE_UNAVAILABLE` | Binary storage is not available, so no stored binary can be checked. |
| `503` | `APPROVAL_UNAVAILABLE` | The steward binary approval store is missing, or reading a stored binary or its approval record failed. The message is `Steward binary approval status unavailable`. |
| `409` | `NO_RING_MEMBERS` | No steward in the tenant scope is known to be in a deployment ring. The message says when the ring of some stewards is unknown, because their stored DNA cannot be read. Nothing would be rolled out, so the controller does not report a rollout it cannot deliver. |
| `500` | `RING_QUERY_ERROR` | The fleet query that counts ring members failed. |
| `500` | `NO_RINGS` | No deployment rings are configured. |

The `403` `UNATTENDED_ROLLOUTS_DISABLED` and `503` `UNATTENDED_ROLLOUTS_UNAVAILABLE` refusals apply only to a rollout credential. The controller identifies the credential by the kind recorded on the key, not by its permission list; every other principal, including an API key that holds the same permissions, is not affected by the setting. Each of these two refusals is audited as `unattended_rollout_refused` with the principal, the route and the reason.

The approved-binary check (`NOT_APPROVED` and the three `503` refusals after it) runs after the unattended-rollouts check and before the ring checks. It queries the fleet first; when the tenant scope matches no steward, or no matched steward has reported its platform and arch, there is nothing to check and the start goes on to the ring checks. The check fails closed: an unavailable fleet query, binary store or approval store, or a failed read of a stored binary or its approval record, refuses with `503` and is never read as approved.

A rollout that starts with members and then finds no steward in any ring by its final ring ends `halted` with an error, not `completed`. It is audited as `rollout_auto_halted` with `halt_reason_class` `no_ring_members`, and no `rollout_completed` event or marker is written. A single empty ring among rings that have members still passes its health gate.

#### Launcher rollout

A launcher rollout declares which launcher stewards run (ADR-013 Amendment 1): the controller stores `steward.upgrade.desired_launcher_version` and the launcher's own downgrade authorization `steward.upgrade.allow_launcher_downgrade` on one steward's config document or on one tenant's policy document. Each steward places the declared launcher itself; there is no push command and no dispatch record. The operator workflow is in [Fleet Upgrades](../deployment/fleet-upgrades.md#roll-out-a-launcher).

| Method and path | Permission | Assurance |
|---|---|---|
| `GET /api/v1/launcher-rollout?steward_id=<id>` or `?tenant_id=<tenant>` | `installer:read` | none beyond the permission |
| `POST /api/v1/launcher-rollout` | `installer:dispatch:steward` | strong, presence tap; an API key needs no tap; the rollout credential only while [unattended rollouts](#unattended-rollout-setting) are on |
| `POST /api/v1/launcher-rollout/halt` | `installer:dispatch:steward` | strong, no tap; not gated by the unattended-rollouts setting |
| `POST /api/v1/launcher-rollout/rollback` | `installer:dispatch:steward` | strong, no tap; not gated by the unattended-rollouts setting |

**Assurance:** `POST /api/v1/launcher-rollout` takes a Strong session and a presence tap from a
human session: a fresh `X-Presence-Token` for each request. A scoped API key that holds the
permission needs no tap and no Strong session. Halt and rollback take no tap.

**Presence:** for a human session, as for [`POST /api/v1/accounts`](#post-apiv1accounts),
with `permission="installer:dispatch:steward"` in the challenge.
`POST /api/v1/rollout/{rollout_id}/halt` and
`POST /api/v1/stewards/upgrade/{upgrade_id}/rollback` also share the permission but take no tap.

The POST bodies name exactly one level, `{"steward_id": "<id>"}` or `{"tenant_id": "<tenant>"}`, plus `"version"` for start and rollback; unknown fields are refused. Every route answers `200` with the declaration stored at that level after the request, never the value a steward inherits:

```json
{"steward_id": "steward-abc123", "version": "v0.5.12", "allow_downgrade": false, "declared": true}
```

`tenant_id` replaces `steward_id` for a tenant. With no declaration at that level, `version` is `""` and `allow_downgrade` and `declared` are `false`.

- **Start** stores the version with `allow_launcher_downgrade: false`. **Rollback** stores the version with `allow_launcher_downgrade: true`; it requires a declaration at that level and a version strictly older (semantic version precedence) than the declared one, so it can never move a level forward without the start route's tap and gate. Neither changes `allow_downgrade`, `desired_version` or any other field at that level. **Halt** removes the version and the downgrade authorization; the stewards under that level no longer place the removed version, now or when they reconnect, a change a steward already placed finishes or rolls back as usual, and stewards keep the launcher they run. Halting a level with no declaration writes nothing.
- Start and rollback require a launcher of the version that is published and approved (the approval covering the SHA-256 recomputed from the stored bytes) for every platform and arch among the stewards the write reaches, each looked up in the steward's own tenant's blob namespace and then in `default`. When the write reaches no steward with a known platform and arch, one approved platform and arch is enough: in `default`, or else in the blob namespace of the target tenant and of every tenant below it with a registered steward. The `403` `NOT_APPROVED` refusal names the platform and arch that is not covered, and no tenant or namespace.
- A write that changes the stored declaration is audited first, then delivered. A write on a steward records a `sync_config` delivery and triggers it before the response, as `PUT /api/v1/stewards/{id}/config` does. A write on a tenant records a delivery for every registered steward in that tenant or a descendant tenant, skipping stewards that are deregistered, revoked, quarantined or tampered, and triggers them in the background; a steward that has no connection, is `lost` or whose connection had gone silent gets its config sync when it connects again (see [Delivery](#config-delivery-status)). A failed delivery never fails the write.
- A write that changes nothing stored (declaring the version and downgrade setting a level already holds, or a halt with nothing declared) is a no-op: `200` with the current declaration, and no store, audit or delivery.
- Audit events (with a marker row of the same kind): `launcher_rollout_started`, `launcher_rollout_halted` (with `removed_version`) and `launcher_rolled_back` (with `allow_launcher_downgrade: true`). Start and rollback also record `previous_version`, the version declared before the write. Each names the principal, the target (`target_kind`, `steward_id` or `tenant_id`) and the version.

| Status | Code | Meaning |
|---|---|---|
| 400 | `INVALID_BODY` | The body is not a JSON object of the expected fields |
| 400 | `INVALID_TARGET` | Not exactly one of `steward_id` and `tenant_id` |
| 400 | `INVALID_STEWARD_ID` | The steward ID has an invalid format |
| 400 | `INVALID_TENANT_ID` | The tenant ID is not a tenant path (`^[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$`) |
| 400 | `MISSING_VERSION`, `INVALID_VERSION` | Start or rollback without a version, or one that does not match `^v\d+\.\d+\.\d+(-[a-zA-Z0-9][a-zA-Z0-9.-]*)?$` |
| 403 | `NOT_APPROVED` | No approved launcher of the version for a platform and arch among the stewards the write reaches; the message names it |
| 403 | `CROSS_TENANT` | The tenant is outside the caller's subtree (writes) |
| 403 | `UNATTENDED_ROLLOUTS_DISABLED` | Start by the rollout credential while unattended rollouts are off (audited as `unattended_rollout_refused`) |
| 404 | `STEWARD_NOT_FOUND` | Unknown steward, or one outside the caller's scope |
| 404 | `TENANT_NOT_FOUND` | Unknown tenant, or (reads) one outside the caller's scope |
| 409 | `NO_LAUNCHER_DECLARATION` | Rollback on a level that declares no launcher; use start |
| 409 | `ROLLBACK_NOT_OLDER` | Rollback to a version that is not older than the declared one; use start |
| 500 | `INTERNAL_ERROR` | A write with a `steward_id` while the recorded tenant of the steward cannot be read; nothing is stored or sent. Also: the stored document cannot be read, parsed or written |
| 503 | `UNATTENDED_ROLLOUTS_UNAVAILABLE` | Start by the rollout credential while the setting cannot be read |
| 503 | `BINARY_STORE_UNAVAILABLE`, `APPROVAL_UNAVAILABLE` | The approved-launcher check cannot be made (including when the tenant subtree a tenant-level write reaches cannot be read); it fails closed |
| 503 | `FLEET_QUERY_UNAVAILABLE` | The stewards the write reaches cannot be read, so the controller cannot tell which platforms need an approved launcher |
| 503 | `SERVICE_UNAVAILABLE` | The config store is not available |

A root caller subject to the tenant-crossing boundary gets the crossing challenge for a client tenant's steward or tenant with no active crossing.

#### Workflow publication

Publishing a workflow version takes a passkey tap and makes the version eligible for automation and for script steps outside a grant. Both routes need permission `workflow:publish` at strong assurance, a cookie-authenticated web session and a registered passkey; the assertion collected by `finish` is itself the proof, so no separate presence token is sent. The signer must hold `workflow:publish` in the workflow's tenant.

##### POST /api/v1/workflows/{id}/versions/{version}/publish/begin

Loads the exact stored version, resolves every library script its script steps reference (nested steps included) in the workflow tenant's library, binds every workflow it calls, and returns a WebAuthn challenge over its envelope (tenant, name, version, canonical content hash, script bindings, workflow bindings, nonce and expiry):

```json
{
  "assertion": {...},
  "name": "...",
  "version": "...",
  "content_hash": "...",
  "script_bindings": [
    {"script_id": "inventory", "script_version": "1.0.0", "approval_hash": "<hex SHA-256>"}
  ],
  "workflow_bindings": [
    {"name": "collect-logs", "version": "1.4.0", "content_hash": "<hex SHA-256>"},
    {"name": "offboard-user", "version": "2.0.0", "content_hash": "<hex SHA-256>", "bindings_hash": "<hex SHA-256>"}
  ],
  "stopped_callers": [
    {"name": "nightly-offboarding", "version": "1.0.0", "enabled_trigger": true}
  ]
}
```

`script_bindings` holds one entry per distinct `script_id` and `script_version` the steps name, with the approval hash of that exact library version (the hash a script approval is bound to: content, shell, timeout and parameter schema under the workflow's tenant). It is `[]` for a version without script steps. The bindings are part of what the passkey assertion signs.

`workflow_bindings` holds one entry per workflow the version calls anywhere in its definition (a `workflow` step, an `error_workflow` step, a composite component or a workflow-level error workflow, nested steps included), sorted by name: the highest version the workflow's tenant holds of that workflow that is not deprecated and whose own publication verifies now (the check a run start makes, a revocation of what its signer set up included), with that version's canonical content hash and, when that version itself calls workflows, `bindings_hash`: the hex SHA-256 of the canonical JSON of that version's own `workflow_bindings` (sorted by name, each entry with its own `bindings_hash`). `bindings_hash` is absent for a version that calls no workflow. A newer version that is deprecated, not published, or whose publication no longer verifies, is not bound. When the publication of a newer version cannot be checked, the publish is refused (`503` `WORKFLOW_REFERENCE_UNCHECKED`) rather than bound to an older one. Only those four places are calls: a `workflow_name` key inside data a step carries (an `http` body, a `webhook` payload, a `notify` message, a transform, step config or variables) is not. It is `[]` for a version that calls no workflow. The bindings are part of what the passkey assertion signs, and the publisher sees them in this answer before the passkey prompt: the web console lists them under "This also approves:", and `cfg workflow publish` prints them before it signs. A version that calls more than 64 distinct workflows is refused before any called workflow is read. A calling version stays bound to those versions: a run calls each workflow at the version its publication binds (see **Composed workflows** under [Workflow Engine](#workflow-engine)), never a later one, and a start is refused while a bound version no longer holds. Because each binding fixes the workflow bindings of the version it binds, the publication fixes the version of every workflow the composition calls, at every depth: when a called version is published again (or removed, saved again and published) and its publication then binds other versions, every caller that binds it is refused at start, and at the call in a run, until that caller is published again. A caller whose binding of a version that calls workflows carries no `bindings_hash` (one published before bindings hashes were signed) is refused until it is published again; a binding of a version that calls no workflow carries none and needs none. To bind a newer published version of a called workflow, at any depth, publish each version above it again, from the one that calls it up.

`stopped_callers` names the published workflow versions of the same tenant that this publish stops until each is published again: the version being published already carries a publication, its new `workflow_bindings` differ from it, and the listed version binds it, directly or through other workflows. Only a version whose publication verifies now is listed, deprecated ones included; one that already fails is not. When the version being published is deprecated and its workflow has no other version that verifies, publish a version of it that is not deprecated first: a caller never binds a deprecated one. The order is the one to publish them again in: every listed version of a called name before the listed versions that call that name, otherwise by name and version; workflows whose names call each other in a cycle (through different versions) have no such order, and one of them may need publishing twice. Publishing a caller again binds the highest published version, not deprecated, of each workflow it calls, which can be newer than the one it bound before; `begin` of that publish lists those versions, and the web console and `cfg` show them before the tap. `enabled_trigger` is `true` when an enabled trigger of the tenant pins that name and version; a trigger in `error` counts as enabled. It is `[]` when the publish stops nothing, for example a first publish or unchanged bindings. The field informs only: `begin` does not refuse for it. When the list, or the triggers, cannot be read, `begin` still succeeds and adds `stopped_callers_unavailable: true`; the list is then empty, or complete with every `enabled_trigger` `false`. The controller spends at most 5 seconds on it; out of time, `begin` answers without it: the list is empty and `stopped_callers_unavailable` is `true`. The web console shows the list before the passkey prompt and `cfg workflow publish` prints it before it signs.

Errors: `400` `INVALID_VERSION` or `SESSION_REQUIRED`; `400` `OUTBOUND_DESTINATION_NOT_LITERAL` when an `http`, `webhook` or `notify` step does not write the scheme, host and port of its `url` literally; `400` `SCRIPT_REFERENCE_UNRESOLVED` when a script step names no `script_id` or no `script_version`, or names a version the workflow tenant's library does not hold under exactly that version string (an alias such as `latest` is refused), and no ceremony is started; `409` `WORKFLOW_REFERENCE_UNRESOLVED` when a workflow the version calls has no version in the workflow's tenant that is not deprecated and whose publication verifies, is called by `workflow_path` or names no workflow, or is a `script-run-*` name, or when the version calls more than 64 distinct workflows; the message names the called workflow where there is one to name (a called workflow with no version that verifies, or a `script-run-*` name) and gives the counts for more than 64, and no ceremony is started (publish the called workflow first); `503` `WORKFLOW_REFERENCE_UNCHECKED` when the publication of a called version, which the message names, could not be checked; `403` `FORBIDDEN`, `404` `NOT_FOUND`, `409` `NO_CREDENTIALS`, `503` `WEBAUTHN_NOT_CONFIGURED`.

##### POST /api/v1/workflows/{id}/versions/{version}/publish/finish

Body: the WebAuthn assertion produced for the `begin` challenge. The controller reloads the version and resolves its script references and its called workflows again, rebuilds the envelope from the current canonical hash, script bindings and workflow bindings and refuses with `409` `VERSION_CHANGED` if it no longer equals the one issued (the version, a referenced library version, the version a called workflow binds to or the workflow bindings of that version changed since `begin`, for example a newer version of it was published; a script reference that no longer resolves is `400` `SCRIPT_REFERENCE_UNRESOLVED`, a called workflow with no version that verifies any more is `409` `WORKFLOW_REFERENCE_UNRESOLVED`, and one whose publication cannot be checked `503` `WORKFLOW_REFERENCE_UNCHECKED`), verifies the assertion under the account's registered credential and stores it, with the script and workflow bindings, as the version's publication. `200` with `name`, `version`, `content_hash`, `signer_account_id`, `signed_at` and `workflow_bindings` (never null). A read of the version returns the stored bindings in its `publication` (`workflow_bindings` is absent when the version calls no workflow). A ceremony is single use: `400` `NO_ACTIVE_PUBLISH_SESSION`, `SESSION_EXPIRED` or `WEBAUTHN_VERIFY_ERROR`, `429` `THROTTLED`. Audit event `workflow.publish`.

The controller holds no workflow-signing key. A publication is re-verified at every evaluation and start, applies no maximum age, and stops verifying when the version changes or moves tenant, when its stored script or workflow bindings differ from the signed ones, when its workflow bindings do not name exactly the workflows the version calls (a calling version published before workflow bindings were signed names none, and a person's run of it is refused until it is published again; nothing binds it automatically; a run calls each workflow at the version its publication binds, and triggers, automation grants and shares refuse a calling version until its publication binds the workflows it calls), when the signing passkey is no longer registered to the signer, when the controller holds no record of the signer account, or when an administrator revoked what the signer set up (a publication whose ceremony began before the revocation, or within about a minute after it). The signer being disabled, losing `workflow:publish` or being deleted does not stop it: a deleted signer is verified against the passkey public keys its deleted-account record keeps. An account deleted by an earlier release has no such record, and its publications stop verifying.

#### Script step

A workflow step of `type: script` runs a library script on devices of the execution's tenant. It runs only in one of two places: the workflow a grant started, or an execution of a workflow version published with a tap (a published version another workflow calls, in a person's or a trigger's run, runs as that publication). Anywhere else (an unpublished version, also when another workflow calls it, a workflow a grant-started run calls, a fan-out worker) the engine refuses the run with nothing queued. A grant-started run calls each workflow at the version its publication binds. The tail of a grant-started run resumed after an approval gate still runs its script steps, bound to the same grant.

Step `config` keys in both places: `script_id` (required), `script_version` (required; the step never runs the latest), `parameters`, `devices` or `device_filter` (resolved through the fleet query inside the execution's tenant; a device or filter reaching another tenant refuses the whole step), `timeout`, `shell`, `execution_context` and `capture_output`. An inline script, a script path, a command and secret bindings are refused. A step whose `config` sets `generate_api_key` or `api_key_ttl`, with any value, is refused before anything is queued, with the message create and update give: a script run is never given an API key. In a restricted run parameters must be literal values for parameters the approved version declares, and the step is judged by the script evaluator under the script's owner tenant's mode; the step waits for the queued results and publishes them to later steps as the variable `<step name>_result`. In a published run the publisher's tap covers the step through the publication's script binding, so there is no evaluator check and no wait for results: before anything is queued, the step's `script_id` and `script_version` must have a binding in the publication and the library version read now must have the bound approval hash. A step with no binding (a version published before bindings existed: publish it again) or whose library version changed since publication (rewritten, or its shell, timeout or parameter schema changed) is refused with nothing queued. A published run reads, pins and dispatches the script version from the library of the tenant that owns the workflow version: the run tenant for its own workflow, the owner tenant for an ancestor's version run in a descendant. A same-id script in the run tenant's library is never used for an ancestor's version, and a script only the run tenant holds is not found for it.

A script step's result output (`step_results[<step>].output` on the execution read, and `<step name>_result` in a grant-bound run) carries `script_version`, the library version every command the step queued is pinned to, and `script_hash`, the content hash of that library object. Both are present in a published run and in a restricted run, also when the restricted step fails because a device failed. They are absent when the fleet filter matched no device, when the step is refused or ends without a result output (a restricted step that is cancelled or times out while it waits), and in a restricted run when the library object was replaced after it was approved: the output names the pinned object or nothing. A delivery sends exactly that version or nothing.

#### cfg commands

`cfg automation` drives the management routes. Presence-gated actions answer the controller's challenge through the presence relay: `cfg` prints a code and a confirmation URL and retries once you touch your key in the browser. The grant credential is printed once to stdout and is never written to disk. Common flags: `--url`, `--tls-insecure`, `--server-name`; `--output json` prints JSON.

| Command | Route |
|---|---|
| `cfg automation grant create --name <name> [--expires-in <duration> \| --expires-at <RFC 3339>] [--tenant <id>]` | `POST /api/v1/automation/grants` |
| `cfg automation grant list [--tenant <id>]` | `GET /api/v1/automation/grants` |
| `cfg automation grant revoke <id>` | `DELETE /api/v1/automation/grants/{id}` |
| `cfg automation approve script <script-id> --version <v> --approval-hash <hash> [--content-hash <hash>]` | `POST /api/v1/automation/approvals/scripts` |
| `cfg automation approve workflow <workflow-id> --version <v> --approval-hash <hash> [--content-hash <hash>]` | `POST /api/v1/automation/approvals/workflows` |
| `cfg automation approval list [--kind script\|workflow]` | `GET /api/v1/automation/approvals/scripts` or `.../workflows` |
| `cfg automation approval revoke script <script-id> --version <v> --approval-hash <hash>` | `DELETE /api/v1/automation/approvals/scripts/...` |
| `cfg automation approval revoke workflow <workflow-id> --version <v> --approval-hash <hash>` | `DELETE /api/v1/automation/approvals/workflows/...` |
| `cfg automation pending [--kind script\|workflow] [--show-diff]` | `GET /api/v1/automation/approvals/scripts/pending`, or the workflow approvals list with `--kind workflow` |
| `cfg automation mode get [--kind script\|workflow]` | `GET /api/v1/automation/libraries/{kind}/mode` |
| `cfg automation mode set <signed\|approve\|comment> [--kind script\|workflow]` | `PUT /api/v1/automation/libraries/{kind}/mode` |

Workflow publication is a passkey ceremony over a web session. `cfg workflow publish <id> <version> --authenticator <name>` drives it with a software authenticator (see [Workflow Operations](../administration/workflows.md#cfg-workflow-publish)).

### Cluster Management

Read-only view of the Hyper-V cluster topology derived on demand from steward DNA
fragments. **This API is eventually consistent**: it reflects whatever `cluster:<name>`
DNA fragments each steward last sent. A steward reads them with each convergence run
(`steward.converge_interval`, default 30 minutes) and sends them at the end of the run when
they changed; a change that the module's monitor reports is normally sent within about a minute. A cluster topology change — a new member node, a role ownership transfer —
can take one convergence interval, plus the run and the reads after it, to appear in these
endpoints. No safety decision may depend on them. This is acceptable because no safety-critical behavior (no-duplicate-VM
enforcement, owner-gated lifecycle actions) depends on this registry; those operations gate
off live PowerShell queries on every convergence tick, not off this read API.

#### GET /api/v1/clusters

List all clusters visible to the authenticated caller. Clusters are derived by decoding
the `cluster:<name>` fragments in each steward's `DNA.Fragments` (ADR-017). Only clusters
whose member stewards belong to the caller's tenant (or a descendant tenant) are returned.

**Required permission:** `cluster:list`

**Tenant scoping:** Caller's tenant from the authenticated context limits which stewards'
DNA is scanned. An admin mTLS principal (empty tenant) has no scope restriction and sees
all clusters.

**Response:**

```json
{
  "data": [
    {
      "name": "example-cluster",
      "members": ["steward-a", "steward-b"],
      "role_owners": {
        "csv": "HV-HOST-01",
        "cno": "HV-HOST-02"
      }
    }
  ],
  "timestamp": "2026-07-08T12:00:00Z"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Cluster name from the `cluster:<name>` DNA fragment ID |
| `members` | []string | Sorted steward IDs whose DNA carries a `cluster:<name>` fragment |
| `role_owners` | object | Map of role name → owner node, from the fragment's `resource_owner` field |

#### GET /api/v1/clusters/{name}

Get the registry entry for a single named cluster.

Returns 404 when the cluster does not exist or all its member stewards are outside
the caller's tenant scope. 404 (not 403) is used to avoid disclosing cluster existence
across tenant boundaries.

**Required permission:** `cluster:read`

**Parameters:**

- `name` (path): Cluster name (e.g., `example-cluster`)

**Response (200):**

```json
{
  "data": {
    "name": "example-cluster",
    "members": ["steward-a", "steward-b"],
    "role_owners": {
      "csv": "HV-HOST-01",
      "cno": "HV-HOST-02"
    }
  },
  "timestamp": "2026-07-08T12:00:00Z"
}
```

**Error responses:**

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `MISSING_CLUSTER_NAME` | `name` path variable is empty |
| 404 | `CLUSTER_NOT_FOUND` | Cluster does not exist or is outside the caller's tenant |

#### GET /api/v1/clusters/{name}/reconciliation

Reconcile the declared clustered resources for a named cluster against the actual
cluster registry. This is the **controller's accountable-authority** view: it
cross-checks the resource declarations stored in `cluster-policies/<name>` (the
"should exist" side) with the `resource_owner` field of the `cluster:<name>` DNA
fragments published by member stewards (the "does exist" side).

Returns 404 under the same conditions as `GET /api/v1/clusters/{name}`.

**Required permission:** `cluster:read`

**Parameters:**

- `name` (path): Cluster name (e.g., `example-cluster`)

**Response (200):**

```json
{
  "data": {
    "cluster_name": "example-cluster",
    "resources": [
      {
        "role_name": "csv",
        "status": "present-with-live-owner",
        "owner_id": "HV-HOST-01"
      },
      {
        "role_name": "vm2",
        "status": "declared-but-missing"
      },
      {
        "role_name": "cno",
        "status": "orphan-dead-owner",
        "owner_id": "HV-HOST-02"
      },
      {
        "role_name": "dfs",
        "status": "split-brain",
        "all_owner_claims": ["HV-HOST-01", "HV-HOST-02"]
      }
    ],
    "alerts": [
      {
        "id": "example-cluster/vm2/declared-but-missing",
        "severity": "critical",
        "title": "Cluster role not created",
        "metric_name": "cluster_role_missing",
        "status": "active"
      }
    ],
    "components": {
      "example-cluster/csv": { "name": "example-cluster/csv", "status": "healthy", "message": "owner is live" },
      "example-cluster/vm2": { "name": "example-cluster/vm2", "status": "unhealthy", "message": "declared but not created" }
    }
  },
  "timestamp": "2026-07-16T10:00:00Z"
}
```

**Resource status values:**

| Status | Meaning |
|--------|---------|
| `present-with-live-owner` | Declared resource exists in the registry with a heartbeat-live owner. |
| `declared-but-missing` | Declared in `cluster-policies` but no registry entry (create-coverage gap). Non-owner stewards' compliant-by-delegation abstain is **not safe** here. |
| `orphan-dead-owner` | Registry entry exists but the owner is `lost`, or its last heartbeat is older than 60 s (90 s when it was taken from the durable record, which is written at most every 30 s). |
| `split-brain` | Multiple cluster members report different owner values for the same role; all claims listed in `all_owner_claims`. |

**Alert severity:**

- `critical` — `declared-but-missing` or `split-brain` (resource availability is compromised)
- `warning` — `orphan-dead-owner` (owner offline but registry entry is intact)

**Notes:**

- Detection is on-demand: the endpoint scans the current DNA snapshot and config store on each call; there is no background reconciliation loop.
- When no `cluster-policies` config is stored for the cluster, the declared set is empty and only dead-owner and split-brain can be detected (no missing-resource alerts).
- Owner liveness: `owner_id` is matched to a steward by DNA `hostname` attribute first, then by steward ID; an unknown owner is treated as dead.

**Error responses:**

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `MISSING_CLUSTER_NAME` | `name` path variable is empty |
| 404 | `CLUSTER_NOT_FOUND` | Cluster does not exist or is outside the caller's tenant |

### Entity Graph

Read-only access to the entity graph (ADR-022/ADR-023): the accumulation point for
every typed entity, relationship, observation history, drift record, and change
event CFGMS knows about. This is the model surface the Web UI renders and the
external integration surface for the twin.

**Response format differs from the rest of this API.** These endpoints return the
requested object directly as the JSON body (no `data`/`timestamp` envelope), and
error bodies are plain text (no `error.code` envelope) — the response and error
formats documented under [Response Format](#response-format) do not apply here.

**Tenant scoping and non-disclosure (ADR-022 §7):** every handler derives the
caller's tenant subtree from the authenticated credential (API key or session),
never from a request parameter. A read for an entity, edge, history record, diff,
timeline event, or drift record outside the caller's tenant subtree returns
**404, not 403** — cross-tenant existence is not disclosed. For endpoints whose
provider method takes no tenant parameter (`GetHistory`, `Diff`, `GetNeighborhood`,
`GetTimeline`, `GetDriftState`), the handler performs a `GetEntity` access check
against the root/subject EID before calling the provider.

**Entity ID (EID) format:** `authority_type:authority_name[/local_id]`, e.g.
`host:SRV-001` or `host:SRV-001/disk0`. Path segments use `{eid:.+}` so
an EID containing `/` is matched in full; URL-encode the EID when building request
paths from untrusted input.

**Required permission** for every endpoint below is `entity:list` (collection
endpoints) or `entity:read` (single-entity and sub-resource endpoints).

#### GET /api/v1/entities

List entities matching a filter, paginated.

**Required permission:** `entity:list`

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `kind` | string | Filter by entity kind (e.g. `steward`, `service`) |
| `text_query` | string | Free-text match against entity attributes |
| `as_of` | RFC 3339 | Project entity state as of this timestamp |
| `page_token` | string | Opaque continuation cursor from a prior response's `NextToken` |
| `page_size` | int | 1–1000 (default provider-defined); 400 if out of range |

**Response (200):** `EntityPage`

```json
{
  "Entities": [
    { "Entity": { "EID": "host:SRV-001", "Kind": "host", "Attributes": {}, "OwningTenant": "root/msp-a" },
      "Sources": [], "Freshness": { "ObservedAt": "2026-08-08T10:00:00Z", "RecordedAt": "2026-08-08T10:00:01Z", "Stale": false },
      "CollapseGroup": null }
  ],
  "NextToken": ""
}
```

Tenant scoping: only entities in the caller's tenant subtree are returned; an
admin mTLS principal (empty tenant) sees all entities.

#### GET /api/v1/entities/{eid}

Get the current state, provenance, and freshness for a single entity.

**Required permission:** `entity:read`

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `as_of` | RFC 3339 | Project entity state as of this timestamp |
| `collapse_group` | `true` | Include the merged same-as group view (`CollapseGroup`). The group is limited to 256 members inside the caller's tenant subtree |

**Response (200):** `EntityView` (see example fields above)

**Error responses:**

| Status | Condition |
|--------|-----------|
| 400 | Malformed EID, or `as_of` not RFC 3339 |
| 404 | Entity does not exist, or is outside the caller's tenant subtree |
| 422 | `collapse_group` was set and the same-as group is too large or too expensive to collapse: more than 256 members inside the caller's tenant subtree, or an `as_of` walk that exceeded its 3 second budget (code `COLLAPSE_GROUP_TOO_LARGE`). Returned only to a caller who may read the entity; the same read without `collapse_group` succeeds |

#### GET /api/v1/entities/{eid}/edges

List edges attached to an entity.

**Required permission:** `entity:read`

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `edge_type` | string, repeatable | Filter by edge type (e.g. `?edge_type=contains&edge_type=runs-on`) |
| `source` | string | Filter by asserting source identity |
| `direction` | `outbound` \| `inbound` | Which side of the edge `{eid}` occupies (default `outbound`: edges where `{eid}` is `From`) |
| `limit` | integer | Page size, 1 to 1000 (default 100). Out of range is `400` |
| `page_token` | string | The `NextToken` of the previous page. A value that is not a valid token is `400` |

**Response (200):** `{ "Edges": [...], "NextToken": "" }`. `Edges` is a list of `EdgeView`, each
`{ "Edge": {...}, "Freshness": {...}, "Cursor": "..." }`, in a stable order. The endpoint no longer
returns every edge: without `limit` it returns the first 100. `NextToken` is empty on the last page,
including a last page that is exactly `limit` long. Otherwise pass it as `page_token` for the next
page. A caller subject to the root tenant boundary never sees an edge to a client-tenant entity it
may not read, and a `NextToken` never names one: the server reads further pages to fill the page
with readable edges. If ten consecutive reads of the store hold no readable edge, the response is
`422` with code `EDGE_SCAN_LIMIT` rather than a silently truncated listing.

This endpoint does not pre-check entity existence — an unknown or cross-tenant
`{eid}` returns an empty page (`"Edges": []`), not 404, because `GetEdges` filters by the
EID's `owning_tenant` at the storage layer.

#### POST /api/v1/entities/edges

Assert a manual operator edge (e.g. a `depends-on` relationship) through the
standard observation path — no privileged side door (ADR-022 §9). The edge is
recorded as an ordinary provenanced observation sourced
`operator-assertion:<caller>` and is readable through `GET /api/v1/entities/{eid}/edges`
like any other source's edges.

**Required permission:** `entity:write`

**Request body:**

```json
{
  "edge_type": "depends-on",
  "from_eid": "host:SRV-001",
  "to_eid": "host:SRV-002",
  "attributes": {}
}
```

| Field | Type | Description |
|-------|------|-------------|
| `edge_type` | string | A known taxonomy edge kind, or an open `related:<discriminator>` subtype (ADR-022 §2). Must not contain `\|`; at most 128 bytes. |
| `from_eid` | string | Source endpoint EID. Must parse and resolve within the caller's tenant subtree. |
| `to_eid` | string | Target endpoint EID. Must parse and resolve within the caller's tenant subtree. |
| `attributes` | object | Optional opaque edge attributes. Provider-reserved metadata keys (`tenant_path`, `owning_tenant`, `entity_kind`, `hostname`, `mac_addrs`, `machine_sid`, `dir_object_guid`, `serial_number`, `cloud_object_id`) are rejected. Limits: at most 32 attributes, each key at most 128 bytes, each value at most 4 KiB encoded and nested at most 4 levels deep, and the encoded map at most 16 KiB. Oversize requests return 400 with an error that does not echo values. |

**Response (201):** empty body.

**Error responses:**

| Status | Condition |
|--------|-----------|
| 400 | Malformed request body, invalid `edge_type` (unknown kind, not a `related:*` subtype, contains `\|`, or over 128 bytes), reserved attribute key present, an attribute limit exceeded, or either EID fails to parse |
| 401 | No authenticated principal ID; or a root-tenant caller subject to the ADR-025 crossing boundary names an endpoint owned by a tenant with no active grant or break-glass crossing (`WWW-Authenticate` carries `required="tenant-crossing"`). Nothing is written. |
| 404 | `from_eid` or `to_eid` does not exist, or is outside the caller's tenant subtree (ADR-022 §7 — not 403, to avoid disclosing cross-tenant existence) |
| 500 | An endpoint's owner could not be resolved, or the audit event could not be recorded (the edge is not written) |
| 503 | Entity graph provider unavailable |

Tenant scoping: both endpoint EIDs are resolved against the caller's tenant
subtree before the edge is written; a cross-tenant `from_eid` or `to_eid`
returns 404 with no partial write, matching the read-path convention above.
For a root-tenant caller subject to the ADR-025 crossing boundary, each endpoint's
owning tenant is also decided through the tenant-crossing check; both endpoints are
decided before anything is written.

Audit: every accepted assertion writes an `entity.edge_asserted` audit event naming
the principal, both endpoint EIDs and the edge type (never attribute values), in the
audit scope of each endpoint's owning tenant and, when the assertion crosses into
another tenant, in the caller's own tenant scope. The event is recorded before the
edge is written; if it cannot be recorded the edge is not written.

#### GET /api/v1/entities/{eid}/neighborhood

Depth-bounded connected subgraph starting at `{eid}`.

**Required permission:** `entity:read`

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `depth` | int | 1–3 (default 1); 400 outside this range — access-contract cap (ADR-022 §9) |
| `direction` | `outbound` \| `inbound` \| `both` | Traversal direction (default `outbound`) |
| `edge_type` | string, repeatable | Restrict traversal to these edge types |

**Response (200):** `Neighborhood`

```json
{ "Root": "host:SRV-001", "Nodes": [ { "EID": "host:SRV-001", "Kind": "host", "Attributes": {}, "OwningTenant": "root/msp-a" } ], "Edges": [], "Truncated": false }
```

The walk is capped at 1000 nodes (the root counts) and 5000 edge projection rows (one `Source` per row). When either cap is reached the walk stops, `Truncated` is `true`, and every returned edge still has both endpoints in `Nodes`. The caps count only nodes and edges inside the caller's tenant subtree, so `Truncated` does not reveal hidden neighbors.

**Error responses:**

| Status | Condition |
|--------|-----------|
| 400 | Malformed EID, `depth` out of 1–3, or invalid `direction` |
| 404 | Root entity does not exist, or is outside the caller's tenant subtree |

#### GET /api/v1/entities/{eid}/history

Versioned observation log for an entity over a time range.

**Required permission:** `entity:read`

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `from` | RFC 3339 (required) | Range start |
| `to` | RFC 3339 (required), must be after `from` | Range end |
| `limit` | integer 1..1000, default 100 | Records per page |
| `page_token` | positive integer | The `Version` of the last record of the previous page (the `NextToken` of that response) |

**Response (200):** `{ "Records": [...], "NextToken": "3" }`. Each record is `{ "Observation": {...}, "Version": 3 }`, in ascending `Version` order. A non-empty `NextToken` means more records follow: pass it as `page_token` to read the next page. `NextToken` is empty on the last page.

**Error responses:**

| Status | Condition |
|--------|-----------|
| 400 | Malformed EID, `from`/`to` missing, malformed, or `to` not after `from`, `limit` not an integer in 1..1000, or `page_token` not a positive integer |
| 404 | Entity does not exist, or is outside the caller's tenant subtree |

#### GET /api/v1/entities/{eid}/diff

Attribute-level delta between two points in time for an entity (ADR-022 §5).

**Required permission:** `entity:read`

**Query parameters:** same as `/history` (`from`, `to`, both required RFC 3339).

**Response (200):** `StateDiff`

```json
{
  "Subject": "host:SRV-001",
  "T1": "2026-08-01T00:00:00Z",
  "T2": "2026-08-08T00:00:00Z",
  "Changes": [
    { "Attribute": "os_version", "Before": "10.0.19045", "After": "10.0.22631", "Source": "enforcing-module:os-info" }
  ]
}
```

**Error responses:** same as `/history`.

#### GET /api/v1/entities/timeline

Merged change-event stream across one or more entities.

**Required permission:** `entity:list`

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `eid` | string, repeatable, required | Subject EID(s); 1 to 100 |
| `from` | RFC 3339 (required) | Range start |
| `to` | RFC 3339 (required), must be after `from` | Range end |

**Response (200):** `[]TimelineEvent`, each `{ "Subject": "...", "OccurredAt": "...", "Kind": "state-change", "Detail": {} }`

The stream holds at most 1000 events, the newest ones. When more matched, the response carries the header `X-Timeline-Truncated: true`; the header is absent otherwise.

Each `eid` is access-checked individually before the timeline is fetched: if
**any** requested EID does not exist or is outside the caller's tenant subtree,
the whole request returns 404 and no data for the other EIDs is disclosed.

**Error responses:**

| Status | Condition |
|--------|-----------|
| 400 | No `eid` given, more than 100 `eid` values, a malformed `eid`, or `from`/`to` missing, malformed, or out of order |
| 404 | Any requested `eid` does not exist, or is outside the caller's tenant subtree |

#### GET /api/v1/entities/{eid}/drift

Persisted desired-vs-actual drift record for one entity (ADR-022 §6).

**Required permission:** `entity:read`

**Response (200):** `DriftState`

```json
{
  "EID": "host:SRV-001",
  "DetectedAt": "2026-08-08T09:00:00Z",
  "Fields": [
    { "Attribute": "firewall.enabled", "Desired": true, "Actual": false, "Matching": false }
  ],
  "ConfigRevision": "a1b2c3d",
  "LifecycleStatus": "detected"
}
```

**Error responses:**

| Status | Condition |
|--------|-----------|
| 400 | Malformed EID |
| 404 | Entity does not exist, is outside the caller's tenant subtree, or has no drift record |

#### GET /api/v1/entities/drifted

List entities with active drift matching a filter.

**Required permission:** `entity:list`

**Query parameters:**

| Parameter | Type | Description |
|-----------|------|-------------|
| `lifecycle_status` | `detected` \| `acknowledged` \| `resolved` \| `ignored` | 400 if any other value |
| `kind` | string | Filter by entity kind |
| `limit` | integer | Page size, 1..1000, default 100; 400 otherwise |
| `page_token` | string | `NextToken` of the previous page; 400 if it is not an entity ID |

**Response (200):** `{"Drifted": [DriftState, ...], "NextToken": "<subject>"}` ordered by subject
(see `/drift` example above for the `DriftState` shape). `NextToken` is empty on the last page.
For a root caller subject to the tenant-crossing boundary, `limit` bounds the whole response
across all the caller's crossings, and `NextToken` only ever names a drift state the caller may read.

Tenant scoping: only drift records for entities in the caller's tenant subtree
are returned.

### Directory

Read-only access to directory users and groups (Active Directory and Microsoft 365) and their
membership (Issue #5557). Everything is served from stored state: objects from the entity graph,
membership from the directory membership store. No route calls a steward or Microsoft Graph, so a
response is as fresh as the last sync; each object carries `last_observed` and `stale`.

**Required permission:** `directory:read` for every route. The routes are reads, so there is no
elevated assurance floor.

**Objects.** User and group objects carry `source` (`ad` or `m365`), `kind`, `id` (the object id),
`authority` (the AD domain or the Microsoft 365 tenant GUID), `display_name`, `sam_account_name`,
`user_principal_name`, `mail` and `description` when known, `managed`, `last_observed` and `stale`.
Users also carry `enabled`. A fixed set of fields is returned; nothing else stored on the object
(distinguished names, SIDs, anything credential-shaped) is ever included. `groups_truncated: true`
means the source reported the object's group list as cut off, so the list may be incomplete.

**Tenant scoping.** The tenant cut is the caller's own, as for the entity routes. A by-id read of
an object owned by another tenant returns `404`, the same response as an object that does not exist.
A root caller subject to the tenant-crossing boundary sees client-tenant objects only under an
active crossing.

**Paging.** `limit` is 1–500 (default 100); `page_token` is an opaque cursor taken from
`next_page_token` of the previous response, absent on the last page. A list token is bound to the
caller's tenant cut and to the filters it was issued under; a token used elsewhere is a `400`. A
page holds up to `limit` rows; when filters make the server scan a long stretch of the directory
without finding `limit` matches it returns what it found with a `next_page_token`, so keep
following the token until it is absent. Invalid parameters return `400`.

#### GET /api/v1/directory/users and GET /api/v1/directory/groups

| Parameter | Type | Description |
|-----------|------|-------------|
| `source` | `ad` \| `m365` | Only that source; default both. Host-local users are never listed. |
| `q` | string | Case-insensitive text match against display name, account name, user principal name, mail and id. At most 256 characters of letters, digits, spaces and `- _ . @ ' + , # & ( )`. |
| `enabled` | `true` \| `false` | Users only. |
| `managed` | `true` \| `false` | Only objects with that `managed` attribute. |
| `limit` | integer | 1–500, default 100. |
| `page_token` | string | Cursor from a previous response. |

**Response (200):** `{"items": [object, ...], "next_page_token": "..."}`. List rows never include a
group list or any membership attribute.

#### GET /api/v1/directory/users/{source}/{id} and GET /api/v1/directory/groups/{source}/{id}

Return one object. `{source}` is `ad` or `m365`; `{id}` is at most 64 characters of
`[A-Za-z0-9._-]`. An object id is unique within one domain or tenant: if the same id exists in more
than one domain the caller can read, the request returns `409` and the `authority` query parameter
(the domain or tenant GUID) selects one. A user also carries `groups`, at most 100 entries of
`{id, display_name}`, and `groups_truncated: true` when it belongs to more, or when the source cut
the list off. When the membership store is not available the list is omitted and
`groups_truncated` is `true`.

#### GET /api/v1/directory/groups/{source}/{id}/members

Direct members, from the membership store, after the group itself passes the tenant check.
Query: `limit` (1–500, default 100), `page_token` (the store's opaque cursor, bound to the group
and its owning tenant). **Response (200):** `{"members": [{"id", "type", "display_name"}, ...],
"next_page_token": "..."}`. `type` is `user`, `group`, `computer`, `contact`,
`foreign_security_principal`, `device`, `service_principal` or `other`.

#### GET /api/v1/directory/users/{source}/{id}/groups

Direct groups of a user, paged from the membership store with the same query parameters.
**Response (200):** `{"groups": [{"id", "display_name"}, ...], "groups_truncated": false,
"next_page_token": "..."}`. Display names come from the stored group objects.

#### GET /api/v1/directory/groups/{source}/{id}/membership-changes

Membership changes of one group, newest first.

| Parameter | Type | Description |
|-----------|------|-------------|
| `since`, `until` | RFC 3339 | Bound the time the change was recorded; `until` must not be before `since`. |
| `member` | string | Only changes to that member id. |
| `include_baseline` | `true` \| `false` | The first observation of a group is logged as a baseline, not a change; excluded by default. |
| `limit` | integer | 1–500, default 100. |
| `page_token` | string | Cursor from a previous response, bound to the group and these filters. |

**Response (200):** `{"events": [{"group", "member", "member_type", "op", "observed_at",
"recorded_at", "source", "baseline"}, ...], "next_page_token": "..."}` where `group` and `member`
are entity ids, `op` is `added` or `removed`, and `source` is `directory:<domain>` or
`m365:<guid>`. A range holding more than 100,000 changes returns `400`; narrow it with `since` and
`until`.

#### One-time initial passwords

The controller generates the initial password for each account a cfg declares and holds it until
an admin reveals it (Issue #5559). The password can be revealed exactly once. Both routes answer
with `Cache-Control: no-store`, including the step-up challenge.

| Route | Permission | Floor |
|-------|------------|-------|
| `GET /api/v1/directory/credentials` | `directory:credential-list` | none |
| `POST /api/v1/directory/credentials/{id}/reveal` | `directory:credential-reveal` | Strong session and a presence tap; API keys are refused |

Only the admin role is granted these permissions; the viewer and other roles are not.

**GET /api/v1/directory/credentials** lists the caller tenant's pending, unexpired records.
**Response (200):** `{"items": [{"id", "resource_id", "created_at", "expires_at"}, ...]}`.
`resource_id` is the id the cfg declared for the account; `id` is a random 128-bit value (32
lowercase hex characters). The value is never listed.

**POST /api/v1/directory/credentials/{id}/reveal** returns the password once.

**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="directory:credential-reveal"` in the challenge.

**Response (200):** `{"id", "resource_id", "password"}`.

| Status | Meaning |
|--------|---------|
| `404` | No such record, or it belongs to a tenant the caller may not reach (the two are indistinguishable). |
| `409` | A reveal of this record is in progress; retry shortly. |
| `410` | Already revealed, expired, or the secret is gone. No secret is returned. |
| `503` | The store is unavailable, or the controller is a multi-node cluster and the config store is not cluster-atomic (the reveal fails closed with nothing changed). |

Once-only semantics: the record moves `pending` to `revealing` with an atomic update, the secret
is read and deleted, and the record is marked `revealed`. Of several concurrent reveals exactly
one receives the password. If a reveal crashes while the secret still exists, the record becomes
claimable again 60 seconds after it entered `revealing`; if the secret is already gone it answers
`410`.

**A lost response loses the password.** The secret is deleted before the response is written, and
there is no second read and no reset. If the HTTP response is lost, delete the account and have
it recreated.

Every reveal attempt, success or failure, writes an audit event (`credential.reveal`) naming the
revealing principal and the cfg-declared resource id; the password is never recorded.

## Internal Test Endpoints (not for external use)

Three routes exist solely for integration-test setup and carry no normal
authentication. They are not reachable in a production build — not because of
policy, but because of five controls that must all hold simultaneously:

- `PUT /api/v1/test/stewards/{id}/config`
- `PUT /api/v1/test/stewards/{id}/status`
- `GET /api/v1/test/audit/count`

1. **Build tag.** The routes are registered only in
   `features/controller/api/test_endpoints_enabled.go`, gated by
   `//go:build cfgms_test_endpoints`.
2. **Paired negative-tag file.** `features/controller/api/test_endpoints_disabled.go`
   carries the inverse tag (`//go:build !cfgms_test_endpoints`) and defines
   `registerTestRoutes` as a no-op. The default build of every binary compiles
   this file, not the one above, so the handlers do not exist in the compiled
   binary at all — not merely disabled at runtime.
3. **Environment gate.** Even in a binary built with the tag, each request is
   checked at runtime against `CFGMS_ENABLE_TEST_ENDPOINTS`; unset, or set to
   anything other than exactly `"true"`, returns a rejection instead of
   invoking the handler.
4. **Test-only wrapper.** The config/status routes are wrapped by a `testOnly`
   closure (in `test_endpoints_enabled.go`) that performs the environment
   check before delegating to the real handler; `handleTestSetStewardStatus`
   independently re-checks the same variable as defense-in-depth.
5. **Absent from release build targets.** No production `go build` or Docker
   build in this repository passes `-tags cfgms_test_endpoints`. The only
   places that set it are `docker-compose.test.yml` (a test-only compose file)
   and the `test-fast` Makefile target's `go vet` step, which vets the
   tag-gated code for compile errors without producing a binary.
   `cmd/controller/Dockerfile`'s `GO_BUILD_TAGS` build argument defaults to
   empty and is not overridden by any release or CI image-build workflow.

`registerTestRoutes(s)` is called unconditionally from `server.go`; which of
the two build-tag files above satisfies that call — the real registrations or
the no-op — is decided entirely at compile time, before the binary exists.

## Error Codes

| Code | Description |
|------|-------------|
| `MISSING_API_KEY` | API key not provided |
| `NO_TENANT_SCOPE` | The credential is neither root nor bound to a tenant |
| `TENANT_MISMATCH` | A `tenant_id` filter names a tenant outside the caller's scope |
| `INVALID_API_KEY` | API key is invalid |
| `EXPIRED_API_KEY` | API key has expired |
| `MISSING_STEWARD_ID` | Steward ID parameter is required |
| `STEWARD_NOT_FOUND` | Steward with given ID not found |
| `MISSING_CLUSTER_NAME` | Cluster name path variable is empty |
| `CLUSTER_NOT_FOUND` | Cluster does not exist or is outside the caller's tenant |
| `INVALID_JSON` | Request body contains invalid JSON |
| `SERVICE_UNAVAILABLE` | Required service is not available |
| `INTERNAL_ERROR` | Internal server error |
| `NOT_IMPLEMENTED` | Feature not yet implemented |

## Getting Started

1. **Start the controller:**

   ```bash
   ./bin/controller
   ```

2. **Check health (dev mode — self-signed cert):**

   ```bash
   curl --cacert /path/to/controller-ca.crt https://localhost:9080/api/v1/health
   ```

3. **List stewards:**

   ```bash
   curl --cacert /path/to/controller-ca.crt -H "X-API-Key: your-api-key" https://localhost:9080/api/v1/stewards
   ```

## mTLS Authentication (admin bundle)

The `cfg` CLI authenticates to the controller REST API using a mutual TLS (mTLS) admin
bundle file. The bundle contains the client certificate, client private key, CA certificate,
and the controller URL — everything needed for a full mTLS handshake.

### Bundle file location

When `cfg` authenticates with an admin bundle, it looks for the bundle file in the
following order:

| Priority | Source |
|----------|--------|
| 1 (highest) | `--bundle <path>` CLI flag |
| 2 | `CFGMS_ADMIN_BUNDLE` environment variable (non-empty) |
| 3 | `$XDG_CONFIG_HOME/cfgms/admin.bundle.yaml` (Linux/macOS: `~/.config/cfgms/admin.bundle.yaml`) |
| 4 (lowest) | `/etc/cfgms/admin.bundle.yaml` (Linux/macOS) · `%ProgramData%\cfgms\admin.bundle.yaml` (Windows) |

In this lookup a bundle named by `--bundle` or `CFGMS_ADMIN_BUNDLE` is the only
candidate. When that file does not exist, the lookup fails with an error that names
the path, and no other location is tried. The default locations (priorities 3 and 4)
are searched only when no bundle is named; the first one that exists is used.

### Bundle YAML schema

The bundle file (`admin.bundle.yaml`) is a YAML document with the following fields,
as defined in `pkg/cert/bundle`:

```yaml
cert_pem: |
  -----BEGIN CERTIFICATE-----
  ...
  -----END CERTIFICATE-----
key_pem: |
  -----BEGIN EC PRIVATE KEY-----
  ...
  -----END EC PRIVATE KEY-----
ca_pem: |
  -----BEGIN CERTIFICATE-----
  ...
  -----END CERTIFICATE-----
controller_url: "https://controller.example.com:9443"
audit_subject: "admin:cfgms-admin"
cert_serial: "1234567890"
cert_fingerprint: "sha256:..."
```

### Opting out of bundle discovery

Two settings stop `cfg` from reading an admin bundle file: the `--no-bundle` flag and
an empty `CFGMS_ADMIN_BUNDLE`. Neither one selects another kind of credential. Most
`cfg` commands authenticate with an admin bundle, with the stored session from
`cfg connect` / `cfg login`, or with a selected authenticator (`--authenticator` or
`CFGMS_AUTHENTICATOR`), and with nothing else; this subsection describes those
commands.

**`--no-bundle`** skips the bundle lookup and the stored session, which leaves the
command without a credential. Most commands, `cfg token list` among them, then fail
with the `no credential found` error:

```bash
# Fails with "no credential found": no bundle is looked up and the stored session is not used
cfg --no-bundle token list
```

**`CFGMS_ADMIN_BUNDLE=""`** (set to an empty value) reads no bundle file. What the
command uses instead depends on how it is called:

- Called without `--url` and `CFGMS_API_URL`, it uses the stored session from
  `cfg connect` / `cfg login` when a usable one is stored (one that has not passed
  its absolute expiry). When none is, it is left without a credential, as with
  `--no-bundle`.
- Called with `--url` or `CFGMS_API_URL`, it does not use the stored session, so it
  is left without a credential.

```bash
# Runs on the stored session; fails with "no credential found" when no usable session is stored
CFGMS_ADMIN_BUNDLE="" cfg token list
```

**`--bundle` together with an opt-out** is refused by the bundle lookup.
`--bundle <path>` names a bundle and the opt-out asks for none, so `cfg` follows
neither: given `--bundle` together with `--no-bundle`, or together with an empty
`CFGMS_ADMIN_BUNDLE`, the lookup fails, as its first step, with an error that names
both inputs. Most commands, `cfg token list` among them, then fail with that error:
the named file is not looked at, the command does not authenticate with the stored
session in its place, and it sends no request.

```bash
# Refused. The error ends with
# "--bundle cannot be combined with --no-bundle: provide exactly one"
cfg --bundle /etc/cfgms/admin.bundle.yaml --no-bundle token list

# Refused. The error ends with
# "--bundle cannot be combined with an empty CFGMS_ADMIN_BUNDLE, which opts out of bundles: unset CFGMS_ADMIN_BUNDLE or drop --bundle"
CFGMS_ADMIN_BUNDLE="" cfg --bundle /etc/cfgms/admin.bundle.yaml token list
```

An unset `CFGMS_ADMIN_BUNDLE` is not an opt-out: the normal lookup described in
[Bundle file location](#bundle-file-location) runs.

A selected authenticator is used in place of the stored session and the bundle.
`--bundle` or `--no-bundle` together with it is refused with an error.

The `cfg webauthn` commands and `cfg credential renew` accept an admin bundle only,
so they fail under either opt-out.

[One-Shot Use Without a Session](../deployment/cfg-operator-guide.md#10-one-shot-use-without-a-session)
in the operator guide describes how a named bundle, the empty variable and the stored
session relate.

### Workstation security guidance

**Treat `admin.bundle.yaml` exactly like an SSH private key.** The file contains a
private key that grants administrative access to your controller. Compromise of this
file is a full controller compromise.

**Do not:**
- Commit it to git. Dotfile repos (`~/.config` is frequently committed) are a common
  footgun. Add `admin.bundle.yaml` to your global `.gitignore`.
- Store it in a cloud-synced folder (any provider that mirrors local files to a
  remote drive).
- Store it in a Windows roaming profile — it will be transmitted to every machine
  you log into.
- Email it, paste it into a chat tool, or store it in a secrets manager that logs
  values (only use secret managers with envelope encryption and audit-only access
  logs).

**Do:**
- Keep it `chmod 600` on Linux/macOS (the controller writes it this way automatically):
  ```bash
  chmod 600 ~/.config/cfgms/admin.bundle.yaml
  ```
- On Windows, restrict the file to your user account only with `icacls`:
  ```powershell
  icacls "$env:APPDATA\cfgms\admin.bundle.yaml" /inheritance:r /grant:r "${env:USERNAME}:(R,W)"
  ```
- Rotate the bundle by re-running `cfgms-controller --init` or the admin re-enrollment
  procedure when you suspect compromise.

### Web Accounts

Web accounts are browser-based admin principals authenticated via WebAuthn passkeys (Issue #2993 / ADR-021 Amendment 1) — human web login has no password credential. A tenant-scoped account is held to its explicit `permissions` within its tenant scope, as an API-key principal is. For root-scope accounts, see [Principal Model and Implicit Admin](../security/architecture.md#principal-model-and-implicit-admin-adr-025-amendment-3).

#### Passkey login finish response

`POST /api/v1/web/passkey/login/finish` issues the web session as HttpOnly cookies. When the credential is a software authenticator, the request must carry a `DPoP` proof, and the session is bound to its key (otherwise `401 INVALID_DPOP_PROOF`); see [Device-bound sessions](#device-bound-sessions). The response body (inside the standard `data` envelope) identifies the principal and reports when the session ends:

```json
{
  "data": {
    "ok": true,
    "username": "admin@msp-a",
    "tenant_id": "root/msp-a",
    "root_scope": false,
    "expires_at": "2026-10-08T04:00:00Z"
  }
}
```

`expires_at` (RFC 3339) is the session's absolute expiry. The browser cannot read the HttpOnly session cookie, so this field is how the web UI shows the time remaining. It is informational only — the server enforces expiry. The body never contains the session or CSRF token.

#### GET /api/v1/web/session

Returns the principal behind the caller's own cookie web session. The web console calls it when it loads with an existing session (a page reload, or a deep link opened in a new tab) to restore the principal that the HttpOnly session cookie hides; until it answers, the console treats no one as the root operator.

The response is the same body as the passkey login finish response above, built by the same code, so the two carry identical values for a session: `tenant_id` is the account's tenant (the root tenant for a root-scope account), `root_scope` is the account's explicit root grant, and `expires_at` is the session's absolute expiry.

```json
{
  "data": {
    "ok": true,
    "username": "admin@msp-a",
    "tenant_id": "root/msp-a",
    "root_scope": false,
    "expires_at": "2026-10-08T04:00:00Z"
  }
}
```

**Auth:** an authenticated `/api/v1` route that accepts only a cookie web session. Any signed-in web session may read its own principal: there is no permission requirement and no minimum assurance. It has no side effects and needs no CSRF header (a `GET`). The body never contains a permission list, a session identifier or a CSRF token.

**Errors:**
- `401` — no valid session cookie (the authentication middleware's response).
- `401` `SESSION_REQUIRED` — the caller authenticated with an API key, an mTLS certificate or a `cfg` session instead of the web session cookie. No principal is synthesised for it.
- `401` `INVALID_SESSION_TOKEN` — the session or its account no longer resolves; the body does not say which.

#### Tenant scope

Each web account has exactly one of:

| Field | Meaning |
|-------|---------|
| `root_scope: true` | Account sees all tenants' data (subtree-inclusive from root). `tenant_id` is empty. |
| `tenant_id: "root/msp-a"` | Account sees only the `root/msp-a` subtree. `root_scope` is false. |
| neither | Account belongs to the caller's own tenant on creation. A caller with no tenant is refused with `403 NO_TENANT_SCOPE`. |

`root_scope` and `tenant_id` are mutually exclusive — supplying both returns `400 INVALID_SCOPE`. An empty `tenant_id` alone **never** grants root scope; `root_scope: true` must be set explicitly (defense-in-depth).

#### Accounts and RBAC roles

Every account has an RBAC subject whose ID is the account `id`. Creating an account
(this route, or approving a credential request for a new account) stores the subject
first. An account that the controller host's own setup tools create (the first
administrator and admin bundles) gets its subject at the next controller start, or when a
subject route first addresses it. A new account holds no role. The subject's
tenant follows the account's tenant; a root-scope account's subject is in the
deployment's root tenant. A reset that moves an account to another tenant removes all its
role assignments and its own query set, recorded as `account.roles_removed`. Deleting an account removes its
subject and assignments. A reset that keeps the account's tenant goes on when the subject
cannot be stored: the account event then carries `rbac_subject_store_failed`. A new account
and a tenant move fail with `500` instead. On a tenant move the roles are removed before the
account record is written, so a move that then fails with `409` or `500` has already
removed them; that is audited as `account.roles_removed`. At controller start, every stored account without a subject gets
one, a subject in another tenant than its account is moved (losing its roles), and a
subject a deleted account left behind is removed.

On the subject routes the account record decides the tenant: the caller's scope is checked
on the account's tenant, under the same rule as the account routes, and a subject stored
in another tenant is repaired before it is served.

`GET` and `POST /api/v1/rbac/subjects/{id}/roles` list and assign the roles of an account;
`DELETE /api/v1/rbac/subjects/{id}/roles/{role_id}` revokes one. Every controller node
reads the subject from the durable store on each of these requests, so a change made on
another node is seen; when the store cannot be read the answer is `500 STORE_ERROR`.
Assigning a role the account already holds answers success, adds nothing and writes no
audit event. A role is assigned to accounts of its own tenant: a role of another tenant
than the account's (a root-scope account belongs to the deployment's root tenant) is
refused with `409 ROLE_TENANT_MISMATCH`. A caller cannot assign a system role or a role
outside the tenants it can reach. Assigning, changing and deleting a role read it from the
durable store, so a role deleted on another node answers `404`. Assigning a role to an
account is audited as `account.role_assigned`, revoking one as `account.role_revoked`.

**Required permission:** `rbac:list-subject-roles` for `GET`, `rbac:assign-role` for `POST`
and `rbac:revoke-role` for `DELETE`  
**Assurance:** `POST` takes a Strong session and a presence tap: a fresh `X-Presence-Token`
for each request. `DELETE` takes a Strong session and no tap. `GET` takes no tap.

**Presence:** for `POST`, as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="rbac:assign-role"` in the challenge.

The controller's privilege escalation prevention limits assignments to one account. Each
node counts its own, in memory, and answers `403 ESCALATION_BLOCKED`:

- after four successful assignments to the account within 2 minutes, every further one;
- after two successful assignments of high-privilege roles within 5 minutes, another
  high-privilege role (a role whose name or ID contains `admin`, `super`, `root`, `system`,
  `manager` or `owner`);
- after assignment attempts in two tenants within 10 minutes (an account that was moved and
  given a role on both sides of the move), every further one until the older attempts are
  more than 10 minutes old.

A role grants an account no permission: those come only from the account's `permissions`
list, and the RBAC manager answers no permission for the subject of an account.

#### POST /api/v1/accounts

Create a new web admin account, or reset an existing one (upsert: omitted `tenant_id`/`permissions` retained from the existing record). This endpoint provisions the account identity and scope only — there is no password. Passkey credentials are enrolled separately via the WebAuthn registration ceremony (Issue #2782).

A newly created account (or one reset back to zero registered passkeys) has no
credentials yet, so the response also mints a single-use, TTL-bounded
**enrollment magic link** that the account's first passkey enrollment redeems
(Issue #2974). Resetting an account that already holds passkeys does not mint
a new link.

A request that carries `enrollment_request` approves an agent's authenticator key
instead and mints **no** link: the account's first passkey is the key the request
names, registered through the enrollment-key ceremony. The request names the account
it is for and its tenant, and is refused for any other username or tenant. See
[Approving an agent key](#approving-an-agent-key-enrollment_request) below.

An agent account is never given an enrollment link. An existing account is an agent
account when its software-authenticator flag is set, it has an approved key pending, or
it holds a CFGMS software credential. A reset of such an account must carry
`enrollment_request`; without one it is refused with `409 ENROLLMENT_REQUEST_REQUIRED`
and nothing is written. An upsert of one without a reset mints no link and revokes any
link the record still held. The enrollment-link registration route refuses a CFGMS
software authenticator for every account, and any passkey for an account whose flag is
set (`403 SOFTWARE_AUTHENTICATOR_NOT_ALLOWED`, audited as
`account.passkey_registration_denied` with reason `enrollment_link`); the link stays
unused.

**Authentication:** Required  
**Required permission:** `account:create`  
**Assurance:** Strong session (passkey or elevated mTLS) and a presence tap: a fresh
`X-Presence-Token` for each request

**Presence:** without a presence token the controller answers `401` with a
`CFGMS-StepUp` challenge (`presence="required"`, `permission="account:create"`). The
token comes from `POST /api/v1/webauthn/presence/begin` and `.../finish`, which need
`webauthn:assert-presence`. No account can be granted that permission; the controller
holds it for every account with a passkey, except an account that is not root-scope but
belongs to the root tenant itself, which is refused on the presence routes with
`403 INSUFFICIENT_PERMISSIONS`. Three kinds of account complete this request:

- a root-scope account with a passkey;
- a tenant-scoped account with a passkey that holds `account:create`, for an account in
  its own tenant or a tenant below it;
- the [root agent account](../security/SECURITY_CONFIGURATION.md#root-agent-accounts),
  which may only create a new tenant-scoped account. A reset, an existing username or
  `root_scope: true` is refused with `403 ROOT_AGENT_LIMITED`.

The tap adds no permission. An account without `account:create` is refused with
`403 INSUFFICIENT_PERMISSIONS` before the presence step, and so is an API key, which is
below Strong assurance. An account that holds no registered passkey it may use gets
`409 NO_CREDENTIALS` on the presence routes.

**Tenant scope:** checked after the presence step, so it applies to all three callers
above. Both the account being replaced (on reset) and the requested destination scope
must be within the caller's tenant subtree, otherwise `403 FORBIDDEN`. A root-scope
caller's subtree is every tenant, subject to the tenant-crossing boundary: an account
in a client tenant needs an active crossing into that tenant, and without one the
controller answers `401` with the tenant-crossing challenge (see
[Tenant Scope](#tenant-scope)). An account created with neither `root_scope` nor
`tenant_id` belongs to the caller's own tenant.

**Permission ceiling:** a create or reset provisions a credential (an enrollment link
or an approved key), so the caller must itself hold everything the *resulting* account
would sign in with, or the request is refused with `403 PERMISSION_ESCALATION` and
nothing is written:

- a tenant-scoped account: every permission in its resulting permission set. Because
  this endpoint is an upsert, that set is the retained one when `permissions` is
  omitted on a reset, so a caller cannot reset an account more privileged than itself
  and collect the enrollment link for it. The message names the first permission the
  caller lacks;
- a root-scope account: it signs in as implicit admin whatever its stored permissions,
  so only a root-scope administrator (an implicit-admin caller) passes. The message
  names no permission;
- a root agent account (root scope with the software-authenticator flag set): every
  permission of the [root agent set](../security/SECURITY_CONFIGURATION.md#root-agent-accounts).

The same check guards a credential-provisioning
[`PUT /api/v1/accounts/{username}`](#put-apiv1accountsusername). It runs after the
tenant check, so a caller outside the account's subtree gets `403 FORBIDDEN` and never
a message naming one of the account's permissions.

The same ceiling applies to the routes that attach another credential to an existing
account, each refused with `403 PERMISSION_ESCALATION`: passkey registration on the admin
path (`POST /api/v1/accounts/{username}/webauthn/register/begin` and `/finish`, where the
caller names an account other than its own; a web session registering a passkey on its own
account is not subject to it), [`POST /api/v1/accounts/{username}/certs/bind`](#post-apiv1accountsusernamecertsbind),
`POST /api/v1/accounts/{username}/certs/rotate/{old_serial}`, and
`POST /api/v1/credential-requests/{id}/approve` when the request is bound to an existing
account.

**Request body:**

```json
{
  "username": "alice",
  "root_scope": true,
  "permissions": ["steward:list", "steward:read-scripts"]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `username` | string | 3–64 chars, starting alphanumeric, then `[a-zA-Z0-9._-]` |
| `root_scope` | bool | Grant cross-tenant root scope. Mutually exclusive with `tenant_id`. |
| `tenant_id` | string | Scope account to this tenant subtree. Mutually exclusive with `root_scope`. |
| `permissions` | array | Permission IDs (e.g. `"steward:list"`). Unknown IDs are rejected. |
| `reset_credentials` | bool | Re-provision an existing account to zero passkeys and mint a fresh enrollment link (or approve the key in `enrollment_request`). An agent account's reset needs `enrollment_request` (`409 ENROLLMENT_REQUEST_REQUIRED` otherwise). |
| `enrollment_request` | string | Optional. The text form of an agent's signed enrollment request (`CFGMS-ENROLL-2.…`) made for this `username` in the account's tenant (or root scope). Approves that public key for the account; no enrollment link is minted. |

A root-scope account belongs to the deployment's root tenant (the single tenant with no
parent): responses report that tenant's ID in `tenant_id` alongside `root_scope: true`.
Root authority comes only from `root_scope`; an empty tenant never means root.

##### Approving an agent key (`enrollment_request`)

An agent host's software authenticator makes a signed enrollment request: its public
key, credential ID, the relying party ID of the controller it is for, the username of
the account it is for and that account's tenant ID (or root scope), signed by that key.
The request holds nothing secret. Usernames are unique across all tenants, so the
username binding alone would let an administrator of another tenant who sees the
request create that username in their own tenant; the tenant binding refuses that: the
key is approved only for an account, as the write leaves it, in the tenant the request
names (on create the body's `tenant_id` or `root_scope`, or the caller's own tenant
when neither is given; on an upsert the resulting record; on `PUT` the account's
current tenant). A request in the previous form (`CFGMS-ENROLL-1.…`) names no tenant
and is refused. When
`enrollment_request` is present,
the account records the key as its **approved enrollment key**, and no
`enrollment_magic_link` is returned (`has_outstanding_enrollment_link` is `false`).
Only the holder of the private key can later register that key; registering it
consumes the approval. The approval expires like an enrollment link, after the
controller's `registration.enrollment_link_ttl` (default 72 hours); an expired approval
authorizes no registration but stays on the account, with its `expires_at`, until it is
revoked or replaced. The same permission, assurance, presence tap, tenant scope and
permission ceiling apply as for any other create. An account never holds both an
outstanding link and an approved key.

The request is checked with the body, before any account is read:

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `ENROLLMENT_REQUEST_VERSION` | The text is a version 1 request (`CFGMS-ENROLL-1.`), made by an older `cfg`; it names no tenant. The agent makes a new request with a current `cfg`. |
| 400 | `INVALID_ENROLLMENT_REQUEST` | The text does not parse or its signature does not verify. The message does not echo the input. |
| 503 | `WEBAUTHN_NOT_CONFIGURED` | The controller has no WebAuthn relying party. |
| 400 | `ENROLLMENT_REQUEST_WRONG_CONTROLLER` | The request is bound to a different relying party ID than this controller's. |
| 400 | `ENROLLMENT_REQUEST_WRONG_ACCOUNT` | The request was made for a different username than the body's `username`. The message does not echo either. |

After the authorization checks, so that a caller outside the account's scope gets the
scope refusal, the tenant binding and the account state are checked:

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `ENROLLMENT_REQUEST_WRONG_TENANT` | The request names another tenant than the account's, as this write leaves it, or names root scope for a tenant-scoped account, or a tenant for a root-scope account. Nothing is written. The message names neither tenant. |
| 409 | `ENROLLMENT_REQUEST_SCOPE_CHANGE` | An upsert that carries a request would also move the existing account to another tenant or scope. A key is never approved in the write that moves the account, because the request would be checked against the tenant that write chose. Nothing is written; move the account in its own write first. |
| 409 | `ALREADY_ENROLLED` | The account would still hold a passkey. Send `reset_credentials: true` to wipe them and approve the key. |
| 409 | `ENROLLMENT_REQUEST_CURRENT_CREDENTIAL` | `reset_credentials: true` with a request whose credential ID is a passkey the account holds before the reset. A re-key never approves the credential it removes: create a new authenticator and its request. |
| 409 | `CREDENTIAL_REVOKED` | The credential ID is one of the account's revoked passkeys. |
| 409 | `ENROLLMENT_REQUEST_REQUIRED` | `reset_credentials: true` without `enrollment_request` for an agent account (flag set, key pending or a CFGMS software credential held). |

Approvals are per account: two accounts may approve the same credential ID, each from
a request made for its own username. The registration routes select the account by
username, so neither reaches the other's approval.

Sending the request again for an account with a pending key replaces the key (with a
new expiry) and revokes any link the record held. An upsert without
`enrollment_request` keeps a pending key, with its expiry, and mints no link. If it
moves the account to another tenant or changes its root scope, the approval does not
follow the account: the move drops the key and still mints no link, so the
administrator approves a request again in the new place. With `reset_credentials: true` the upsert needs a new
`enrollment_request`, which replaces the key; without one it is refused with
`409 ENROLLMENT_REQUEST_REQUIRED`. Adding a passkey to the account by any route (this ceremony, the enrollment
link, or `POST /api/v1/accounts/{username}/webauthn/register/finish`) removes the
approval, so revoking that passkey later does not restore it.

The audit event of the write (`account.created` or `account.reset`) carries:

| Detail | When |
|--------|------|
| `enrollment_key_approved` | Always: whether this request approved a key. |
| `key_fingerprint` | This request approved a key: its fingerprint. |
| `request_tenant_id` | This request approved a key for a tenant-scoped account: the tenant the request named (the account's). |
| `request_root_scope` | This request approved a key: whether the request named root scope. |
| `carried_key_fingerprint` | An upsert kept the pending key the account already had. |
| `replaced_key_fingerprint` | The write replaced a pending key: by a newly approved key or by nothing. |

**Response (201 Created or 200 OK on reset):**

```json
{
  "data": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "username": "alice",
    "tenant_id": "root",
    "root_scope": true,
    "permissions": ["steward:list", "steward:read-scripts"],
    "created_at": "2026-01-12T10:30:00Z",
    "has_outstanding_enrollment_link": true,
    "enrollment_magic_link": "<160-bit random token, opaque string>"
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

Root-scoped accounts have `tenant_id: ""` and `root_scope: true` in the response. Tenant-scoped accounts have a non-empty `tenant_id` and `root_scope: false`.

| Field | Type | Description |
|-------|------|-------------|
| `data.has_outstanding_enrollment_link` | bool | True when the account has an unredeemed, unexpired, unrevoked enrollment link. |
| `data.enrollment_key` | object | Present while the account has an approved, not yet registered key: `fingerprint` (16 base32 characters in four groups, for comparing with the agent host), `credential_id` (base64url), `approved_at` and `expires_at` (after which the approval authorizes no registration; an expired approval is still shown). Public data only. Also returned by `GET /api/v1/accounts`, `GET /api/v1/accounts/{username}` and `PUT /api/v1/accounts/{username}`. |
| `data.enrollment_magic_link` | string | The raw enrollment token. Present **only** in this response, when a link was minted (zero-credential account) — omitted otherwise. The server stores only a SHA-256 hash of this value and never returns or logs the raw token again; the admin UI shows it once for copy-to-clipboard handoff. Single-use and expires 72 hours after minting. |

#### POST /api/v1/accounts/{username}/enrollment-link/revoke

Revoke an outstanding (unredeemed) enrollment magic link, invalidating it before
it can be used — for a wrong recipient, a departed employee, or a suspected leak
(Issue #2974). Does not delete or otherwise modify the account itself.

**Authentication:** Required  
**Required permission:** `account:revoke-enrollment-link`  
**Assurance:** Strong session (passkey or elevated mTLS) required

Callers are authorized only within their own tenant subtree: a caller scoped to
a tenant that does not contain the target account's tenant receives `403
FORBIDDEN`, checked before the link's outstanding/expired state is evaluated so
an out-of-subtree caller cannot use this endpoint to probe an account's
enrollment status.

**Parameters:**

- `username` (path): Username of the account whose enrollment link should be revoked

**Response (200 OK):**

```json
{
  "data": {
    "username": "alice",
    "revoked": true
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

**Errors:**

| Status | Code | Condition |
|--------|------|-----------|
| 403 | `FORBIDDEN` | Caller's tenant scope does not contain the account's tenant |
| 404 | `ACCOUNT_NOT_FOUND` | No account with that username |
| 409 | `NO_OUTSTANDING_LINK` | No unredeemed, unexpired, unrevoked link exists for this account |

#### POST /api/v1/accounts/{username}/enrollment-key/revoke

Withdraw an approved, not yet registered enrollment key, so the agent's
authenticator can no longer enroll against the account. Does not delete or
otherwise modify the account.

**Authentication:** Required
**Required permission:** `account:revoke-enrollment-link`
**Assurance:** Strong session (passkey or elevated mTLS); no presence tap, because
revoking reduces access

The caller's tenant scope is checked before the key state is evaluated, so an
out-of-subtree caller cannot probe an account's enrollment status.

**Response (200 OK):**

```json
{
  "data": {
    "username": "agent-1",
    "revoked": true,
    "fingerprint": "ABCD-EFGH-IJKL-MNOP"
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

Audit action: `account.enrollment_key.revoked`, with `key_fingerprint`.

**Errors:**

| Status | Code | Condition |
|--------|------|-----------|
| 403 | `FORBIDDEN` | Caller's tenant scope does not contain the account's tenant |
| 404 | `ACCOUNT_NOT_FOUND` | No account with that username |
| 409 | `NO_PENDING_ENROLLMENT_KEY` | The account has no approved key to revoke |
| 409 | `ACCOUNT_MODIFIED` | The account changed during the request; retry |

#### POST /api/v1/web/passkey/enroll-key/begin and /finish

Register an agent's software authenticator as the first passkey of the account that
approved its key (see [Approving an agent key](#approving-an-agent-key-enrollment_request)).
No session, link or token is used: the approved key is the authorization and a fresh
WebAuthn challenge, answered with proof that the agent host holds the private key, is
the registration. Both routes are public and rate limited like the other passkey routes.

**Headers (both calls):**

| Header | Description |
|--------|-------------|
| `X-Enrollment-Account` | The username of the account the key was approved for (the `account` the enrollment request names). |
| `X-Enrollment-Credential` | The approved credential ID, base64url without padding. |
| `X-Enrollment-Ceremony` | A random value the client makes for this ceremony (16 to 64 bytes, base64url without padding) and sends on both calls. The pending ceremony is stored under a hash of the username, credential ID and this value, so a party that holds only the public request cannot replace or consume it. |

`begin` resolves the account by username, with one read of the account store, and
requires an unexpired approval of the credential ID. It answers with the WebAuthn
creation options (for a root agent account, with the TPM challenge, as on every
registration of such an account) and one extra top-level member, `cfgmsEnrollment`:
`{"tenant_id": "<tenant>"}` for a tenant-scoped account or `{"root_scope": true}`.
`cfg authenticator enroll` shows it and refuses to register when it is not the tenant
its request named. A caller holding the public enrollment request therefore learns
whether the account is a root agent account, its WebAuthn user handle and its tenant;
all are bound to that request, which already names the tenant (the approval was
refused for any other), and whose holder could learn the rest by enrolling.

Pending ceremonies are capped in total and per account: an account has at most 4
pending ceremonies, so a party holding one public request cannot fill the total cap
for every other agent. Past either cap `begin` answers `503 CEREMONY_CAPACITY`, as the
passkey login begin does, before it starts a ceremony or reads TPM material. On a
single controller a slot is given back when its ceremony is finished (whatever the
outcome), expires, or is replaced by a `begin` with the same headers, and when `begin`
fails after reserving it. In a cluster the caps count `begin` calls per 5-minute
ceremony lifetime on the shared counter store; a `begin` that is refused or fails
before its ceremony is stored does not count.
`finish` takes the authenticator's registration response and answers `201 Created` with
the credential ID.

**Proof of possession.** The approved credential ID and key are public, so `finish`
requires the registration to prove the caller holds the private key. An ordinary
account's registration must carry attestation format `packed` with self attestation
(WebAuthn §8.2: `attStmt` `{alg: -7, sig}`, no `x5c`, `sig` made by the credential key
over `authData || SHA-256(clientDataJSON)`), which the controller verifies against the
credential key; the CFGMS software authenticator produces it with
`softauthn.Config.SelfAttest`. A root agent account's registration must carry the `tpm`
attestation the controller verified. Either way the sign count must be zero and the
backup-eligible and backed-up flags clear. Anything else, including attestation `none`,
is refused with `403 ENROLLMENT_PROOF_REQUIRED`.

The controller then accepts only a CFGMS software authenticator whose credential ID and
public key equal the approved ones, and applies the software-authenticator policy (the
account flag, the tenant list and `root_agent_accounts` in `controller.cfg`, the
excluded account shapes, and the TPM attestation of a root agent account). A refused
attempt stores nothing and leaves the approval in place; a successful one consumes it.
Audit: `account.passkey_enrolled` with `delivery_channel: approved_key` and
`key_fingerprint`; a refused registration is audited as
`account.passkey_registration_denied` with its reason.

**Errors:**

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `MISSING_ENROLLMENT_ACCOUNT`, `MISSING_ENROLLMENT_CREDENTIAL`, `INVALID_ENROLLMENT_CEREMONY` | A header is missing or malformed |
| 401 | `ENROLLMENT_KEY_NOT_APPROVED` | No usable approval of this credential ID on the named account (no such account, no approval, approval expired, revoked, account disabled or already enrolled); one answer for all of them, at `begin` and at the start of `finish` |
| 400 | `TPM_ATTESTATION_REQUIRED` | `begin` for a root agent account without the TPM material |
| 403 | `TPM_ATTESTATION_REFUSED` | The TPM material or attestation of a root agent account does not verify |
| 400 | `NO_ACTIVE_ENROLLMENT`, `SESSION_EXPIRED` | `finish` without a matching, live `begin` |
| 400 | `WEBAUTHN_VERIFY_ERROR` | The registration response does not verify (challenge, origin, RP ID or attestation signature) |
| 403 | `ENROLLMENT_PROOF_REQUIRED` | The registration does not prove possession of the key (see above) |
| 403 | `ENROLLMENT_KEY_MISMATCH` | The registered credential ID or key is not the approved one |
| 403 | `SOFTWARE_AUTHENTICATOR_REQUIRED` | The registration is not from a CFGMS software authenticator |
| 403 | `SOFTWARE_AUTHENTICATOR_NOT_ALLOWED` | The software-authenticator policy refuses the account |
| 409 | `ALREADY_ENROLLED` | The account gained a passkey while the ceremony ran |
| 409 | `CREDENTIAL_REVOKED` | The credential ID is one of the account's revoked passkeys |
| 409 | `ACCOUNT_MODIFIED` | The account changed while the credential was written; restart with `begin` |
| 410 | `ENROLLMENT_KEY_NOT_APPROVED` | The approval was revoked, changed or expired while the registration was verified |
| 500 | `STORE_ERROR` | The account store could not be read or written |
| 503 | `WEBAUTHN_NOT_CONFIGURED` | The controller has no WebAuthn relying party |
| 503 | `CEREMONY_CAPACITY` | `begin` while the total or the account's pending-ceremony cap is reached; retry later |
| 503 | `WEBAUTHN_CEREMONY_STORE_UNAVAILABLE` | In a cluster, the shared ceremony or counter store is unavailable |
| 503 | `SOFTWARE_AUTHENTICATOR_POLICY_UNAVAILABLE` | The policy cannot be evaluated (root tenant unresolved) |

#### GET /api/v1/software-authenticator/eligibility

A read-only pre-check for creating an agent account that will hold a CFGMS software
authenticator. It reports whether an account of the given shape could hold one and
whether the caller could set its software-authenticator flag. It writes nothing and
names no account; `POST /api/v1/accounts`, the flag route
(`PUT /api/v1/accounts/{username}/software-authenticator`, see
[Software authenticator flag](../administration/tenant-management.md#software-authenticator-flag))
and the registration routes still decide everything themselves. `cfg account create
--enroll-authenticator` calls it before it creates anything.

**Authentication:** Required  
**Required permission:** `account:list`, the permission of `GET /api/v1/accounts`. No
presence tap, and no assurance floor beyond the permission.

**Query:** exactly one of

| Parameter | Description |
|-----------|-------------|
| `tenant_id=<T>` | An account in tenant `T`. |
| `root_scope=true` | A root-scope (root agent) account. |

Both, neither, an empty `tenant_id`, a `root_scope` value other than `true`, or a
parameter given twice is `400 INVALID_SCOPE`.

**Tenant scope:** the tenant decision of `POST /api/v1/accounts`. For a tenant-scoped
caller, a tenant outside its subtree returns `404 TENANT_NOT_FOUND`, the same response
as an unknown tenant, so such a caller cannot use the route to probe for tenants. A
root-scoped caller at the tenant-crossing boundary gets the crossing challenge for a
client tenant it has no active crossing into, as every route at that boundary answers
it (see [Tenant Scope](#tenant-scope)). `root_scope=true` from a tenant-scoped caller is
`403 FORBIDDEN`.

**Response (200 OK):**

```json
{
  "data": {
    "tenant_id": "acme-corp",
    "root_scope": false,
    "software_authenticator_allowed": true,
    "caller_may_set_flag": true,
    "flag_refusal_code": "",
    "tpm_required": false
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

| Field | Meaning |
|-------|---------|
| `tenant_id` | The tenant asked about; for `root_scope=true`, the root tenant. |
| `root_scope` | Whether the answer is for a root-scope account. |
| `software_authenticator_allowed` | The `controller.cfg` half of the policy: the tenant is in `webauthn.allow_software_authenticators.tenants`, or for root scope `root_agent_accounts` is on. Always `false` for the root tenant. |
| `caller_may_set_flag` | The caller is root scope, holds `account:set-software-authenticator` and meets that permission's assurance floor (`AssuranceStrong`, with any per-tenant override) with its current session. A caller below the floor would be asked to step up, which a `cfg` run cannot do, so it is reported `false`. Setting the flag still needs its own presence tap. |
| `flag_refusal_code` | The code the flag route would refuse a new account of this shape with (`SOFTWARE_AUTHENTICATOR_NOT_ALLOWED`), or `""`. |
| `tpm_required` | The account would be a root agent account, which registers only a TPM-held key. |

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `INVALID_SCOPE` | The query is not exactly one of the two forms. |
| 403 | `INSUFFICIENT_PERMISSIONS` | The caller does not hold `account:list` (a root agent account does not). |
| 403 | `FORBIDDEN` | `root_scope=true` from a tenant-scoped caller. |
| 404 | `TENANT_NOT_FOUND` | Unknown tenant, or one outside a tenant-scoped caller's subtree. |
| 503 | `SOFTWARE_AUTHENTICATOR_POLICY_UNAVAILABLE` | The root tenant cannot be resolved, so the tenant policy cannot be evaluated. |
| 503 | `SERVICE_UNAVAILABLE` | No tenant store, the tenant store cannot be read, or the assurance requirement of `account:set-software-authenticator` cannot be resolved. |

#### GET /api/v1/accounts

List all web admin accounts. No credential material (registered passkey public keys) is included.

**Authentication:** Required  
**Required permission:** `account:list`

**Tenant scope:** a scoped caller sees only accounts within its own tenant
subtree (filtered silently — out-of-subtree accounts are simply omitted, not
rejected). Root/unscoped callers see every tenant's accounts.

**Roles:** each item carries `roles`, the names of the RBAC roles bound to the
account (an empty array when it holds none). Roles are resolved per returned
account and only for callers holding `rbac:list-subject-roles` — the permission
that gates `GET /api/v1/rbac/subjects/{id}/roles`. Without it the `roles` field is
omitted and the list still succeeds.

**Response:**

```json
{
  "data": [
    {
      "id": "550e8400-e29b-41d4-a716-446655440000",
      "username": "alice",
      "tenant_id": "root",
      "root_scope": true,
      "permissions": ["steward:list", "steward:read-scripts"],
      "roles": ["fleet-admin"],
      "created_at": "2026-01-12T10:30:00Z"
    },
    {
      "id": "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
      "username": "bob",
      "tenant_id": "root/msp-a",
      "root_scope": false,
      "permissions": ["steward:list"],
      "roles": [],
      "created_at": "2026-01-10T08:00:00Z"
    }
  ],
  "timestamp": "2026-01-12T10:30:00Z"
}
```

#### PUT /api/v1/accounts/{username}

Update an existing web admin account. All request fields are optional — omitted
fields retain their existing values, allowing independent update of permissions,
disabled state, and credentials.

**Authentication:** Required  
**Required permission:** `account:update`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="account:update"` in the challenge. The root agent account does not hold
`account:update`. Any other account with a passkey that holds it completes this request,
tenant-scoped accounts included, for a target in its own tenant or a tenant below it. The tap adds no
permission: an account without `account:update` is refused with `403 INSUFFICIENT_PERMISSIONS`,
and so is an API key on this route.

**Tenant scope:** checked after the presence step. An account owned by another tenant
returns `404 ACCOUNT_NOT_FOUND`
(not `403`) — the same response as an unknown username, so this endpoint cannot be
used to probe for account existence across tenants. Root/unscoped callers may update
any account, subject to the tenant-crossing boundary (see
[Tenant Scope](#tenant-scope)). A caller may also only grant a `permissions` entry it itself holds.

**Permission ceiling:** an update with `reset_credentials: true` or with
`enrollment_request` provisions a credential (an enrollment link or an approved key),
so it is checked as on [`POST /api/v1/accounts`](#post-apiv1accounts): the caller must
hold everything the account, as this update leaves it, would sign in with, which is a
tenant-scoped account's permissions (after any `permissions` in the same body), every
permission for a root-scope account (implicit admin; a reset clears the
software-authenticator flag, so a reset root agent account counts as one), or the root
agent set for a root agent account. Otherwise the update is refused with
`403 PERMISSION_ESCALATION`, nothing is written, no session is revoked and no link is
returned. The check runs after the tenant scope check, so a caller outside the
account's tenant still gets `404 ACCOUNT_NOT_FOUND`. An update that provisions no
credential (permissions or `disabled` only) is not subject to it.

**Request body:**

```json
{
  "permissions": ["steward:list", "steward:read-scripts"],
  "disabled": false,
  "reset_credentials": false,
  "enrollment_request": "CFGMS-ENROLL-2....",
  "revoke_set_up": false
}
```

Every field is optional. `revoke_set_up: true` also revokes every trigger and schedule
the account owns and every workflow version it published once the update is written (see
[What an account set up](#what-an-account-set-up)); without it, the triggers keep
running whatever the update changes. `reset_credentials: true` removes the account's passkeys,
clears its software-authenticator flag, revokes its live sessions and mints a fresh
enrollment link, except for an agent account (flag set, key pending or a CFGMS
software credential held), which is never given a link: its reset must carry
`enrollment_request`.

`enrollment_request` re-keys an agent account. It is checked as on
[`POST /api/v1/accounts`](#approving-an-agent-key-enrollment_request) (`400
ENROLLMENT_REQUEST_VERSION`, `INVALID_ENROLLMENT_REQUEST`,
`ENROLLMENT_REQUEST_WRONG_CONTROLLER` or `ENROLLMENT_REQUEST_WRONG_ACCOUNT`, before the
account is read; then the permission ceiling above; then `400
ENROLLMENT_REQUEST_WRONG_TENANT` unless the request names the account's current tenant,
or root scope for a root-scope account) and approves the key it names; any link the account held is revoked and
none is minted. The request must come from a new authenticator: one naming a passkey
the account holds before the reset is refused. It is accepted with
`reset_credentials: true`, or without it for an account that holds no passkey. The
`account.credentials_reset` event (or `account.updated`, without a reset) carries the
approved-key details listed for `POST /api/v1/accounts`.

After the tenant scope and permission checks:

| Status | Code | Condition |
|--------|------|-----------|
| 403 | `PERMISSION_ESCALATION` | `reset_credentials: true` or `enrollment_request` for an account that would sign in with a permission the caller does not hold (see Permission ceiling). Nothing is written and no session is revoked. |
| 409 | `ENROLLMENT_REQUEST_REQUIRED` | `reset_credentials: true` without `enrollment_request` for an agent account. Nothing is written and no session is revoked. |
| 409 | `ENROLLMENT_REQUEST_CURRENT_CREDENTIAL` | `reset_credentials: true` with a request whose credential ID is a passkey the account holds before the reset. Create a new authenticator and its request. Nothing is written. |
| 400 | `ENROLLMENT_REQUEST_WRONG_TENANT` | `enrollment_request` made for another tenant than the account's (or for root scope on a tenant-scoped account, or the reverse). Nothing is written. |
| 409 | `ALREADY_ENROLLED` | `enrollment_request` without `reset_credentials` for an account that holds a passkey. |
| 409 | `CREDENTIAL_REVOKED` | The request's credential ID is one of the account's revoked passkeys. |

**Response (200 OK):** the updated `AccountInfo` (with `enrollment_key` while a key is
pending), plus `enrollment_magic_link` when `reset_credentials: true` minted a fresh
one. A reset without `enrollment_request` leaves no pending key; any other update
without `enrollment_request` keeps it. The response also carries `revoked_set_up` and
`publications_revoked` (and `revoke_failed`, `revoke_incomplete`), as described in
[What an account set up](#what-an-account-set-up).

#### GET /api/v1/accounts/{username}/webauthn/credentials

Lists the account's passkeys (public metadata only; permission `webauthn:list`). Each entry carries:

| Field | Meaning |
|-------|---------|
| `id` | base64url credential ID |
| `label` | display label (may be empty) |
| `transport` | stored authenticator transport hints |
| `registered_at`, `last_used_at` | timestamps (`last_used_at` omitted until first use) |
| `device_type` | transport heuristic: `platform` (transports include `internal`), `security_key` (`usb`/`nfc`/`ble`), `phone_or_other` (`hybrid`), or `unknown` (empty or unrecognised) |
| `synced` | the stored W3C backup-state (BS) flag |
| `sync_capable` | the stored W3C backup-eligible (BE) flag |
| `current` | `true` for the credential that last proved the caller's web session (passkey login, overwritten by each later step-up). Always `false` for `cfg` session, API-key and mTLS callers, and for sessions with no recorded credential |

`device_type` is a heuristic: attachment and AAGUID are not stored, and `platform` does not imply the key is non-synced. Sync state comes only from `synced` / `sync_capable`.

#### PATCH /api/v1/accounts/{username}/webauthn/credentials/{credential_id}

Renames a passkey. Requires permission `webauthn:rename` and Strong assurance (a Basic caller receives `401` with `WWW-Authenticate: CFGMS-StepUp`). Account scoping matches revoke: cookie-auth principals can rename only their own credentials; admin callers are tenant-contained.

The label is trimmed, control characters are removed and it is truncated to 64 characters; an empty label is `400 INVALID_LABEL`. Returns `204` on success, `404 CREDENTIAL_NOT_FOUND` for an unknown credential, `409 ACCOUNT_MODIFIED` on a concurrent write. The audit event `account.passkey_renamed` records the old and new label.


Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.

#### POST /api/v1/accounts/{username}/certs/bind

Bind an mTLS admin certificate to the account by serial number. The serial is the binding and lookup key — it matches what `extractAdminPrincipal` already checks via `certManager.IsRevoked(serial)` on every mTLS admin request.

The Accounts page lists an account's certificate bindings and binds, revokes and rotates them (revoke and rotate ask for an inline confirm first).

**Authentication:** Required  
**Required permission:** `cert-binding:bind`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="cert-binding:bind"` in the challenge. The root agent account does not hold
`cert-binding:bind`. Any other account with a passkey that holds it completes this request,
tenant-scoped accounts included, for a target in its own tenant or a tenant below it. The tap adds no
permission: an account without `cert-binding:bind` is refused with `403 INSUFFICIENT_PERMISSIONS`,
and so is an API key on this route.

**Tenant scope:** the target account must be within the caller's own tenant
subtree, checked after confirming the account exists — an unknown username
returns `404 ACCOUNT_NOT_FOUND` first, an existing but out-of-subtree account
returns `403 FORBIDDEN`. Root/unscoped callers may bind a certificate to any
account.

**Permission ceiling:** a bound admin certificate signs in as the account, so the
account create/reset ceiling applies: the caller must hold everything the account
signs in with (see Permission ceiling on [`POST /api/v1/accounts`](#post-apiv1accounts)),
or the request is refused with `403 PERMISSION_ESCALATION`.

**Parameters:**

- `username` (path): Username of the account to bind the certificate to

**Request body:**

```json
{
  "serial": "3a:2f:…",
  "fingerprint": "sha256:abc123…",
  "label": "primary laptop bundle"
}
```

- `serial` (required): Certificate serial number (the binding key).
- `fingerprint` (optional): Certificate fingerprint for audit correlation.
- `label` (optional): Admin-supplied free text description.

**Response (201 Created):**

```json
{
  "data": {
    "serial": "3a:2f:…",
    "fingerprint": "sha256:abc123…",
    "label": "primary laptop bundle",
    "bound_at": "2026-01-12T10:30:00Z"
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

**Errors:**

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `MISSING_SERIAL` | `serial` is absent from the request body |
| 404 | `ACCOUNT_NOT_FOUND` | No account with that username |
| 409 | `SERIAL_CONFLICT` | Serial is already bound to this or a different account |

#### GET /api/v1/accounts/{username}/certs

List all mTLS admin certificates bound to the account. Returns public metadata only — no private key material is ever stored.

**Authentication:** Required  
**Required permission:** `cert-binding:list`

**Tenant scope:** same rule as bind above — an unknown username returns
`404 ACCOUNT_NOT_FOUND`; an existing but out-of-subtree account returns
`403 FORBIDDEN`. Root/unscoped callers may list any account's bound
certificates.

**Parameters:**

- `username` (path): Username of the account to list certificates for

**Response (200 OK):**

```json
{
  "data": [
    {
      "serial": "3a:2f:…",
      "fingerprint": "sha256:abc123…",
      "label": "primary laptop bundle",
      "bound_at": "2026-01-12T10:30:00Z"
    }
  ],
  "timestamp": "2026-01-12T10:30:00Z"
}
```

Returns an empty array when no certificates are bound.

#### POST /api/v1/accounts/{username}/certs/revoke/{serial}

Remove a certificate binding from the account **and** revoke the certificate via `certManager.Revoke(serial)` in the same operation. A certificate cannot be left unbound from every account while still able to authenticate — the two steps are always coupled.

**Authentication:** Required  
**Required permission:** `cert-binding:revoke`  
**Assurance:** Strong session required

**Tenant scope:** same rule as bind above — an unknown username returns
`404 ACCOUNT_NOT_FOUND`; an existing but out-of-subtree account returns
`403 FORBIDDEN`. Root/unscoped callers may revoke a binding on any account.

**Parameters:**

- `username` (path): Username of the account
- `serial` (path): Serial number of the certificate to revoke

**Response (200 OK):**

```json
{
  "data": {
    "username": "alice",
    "serial": "3a:2f:…",
    "revoked": true
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

**Errors:**

| Status | Code | Condition |
|--------|------|-----------|
| 404 | `ACCOUNT_NOT_FOUND` | No account with that username |
| 404 | `BINDING_NOT_FOUND` | No binding for that serial on this account |

#### POST /api/v1/accounts/{username}/certs/rotate/{old_serial}

Atomically bind a new certificate and revoke the old one as a single resumable operation. The operation is safe to retry: if interrupted after binding the new certificate but before revoking the old one, the account temporarily holds two valid credentials; a repeated call with the same arguments completes the revocation without re-binding or erroring. A repeated call after a fully completed rotation is also idempotent (returns 200, no duplicate binding, no second revocation attempt).

**Authentication:** Required  
**Required permission:** `cert-binding:rotate`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="cert-binding:rotate"` in the challenge. The root agent account does not hold
`cert-binding:rotate`. Any other account with a passkey that holds it completes this request,
tenant-scoped accounts included, for a target in its own tenant or a tenant below it. The tap adds no
permission: an account without `cert-binding:rotate` is refused with `403 INSUFFICIENT_PERMISSIONS`,
and so is an API key on this route.

**Tenant scope:** same rule as bind above — an unknown username returns
`404 ACCOUNT_NOT_FOUND`; an existing but out-of-subtree account returns
`403 FORBIDDEN`. Root/unscoped callers may rotate a binding on any account.

**Permission ceiling:** as for bind: the caller must hold the account's whole
breadth, or the request is refused with `403 PERMISSION_ESCALATION`.

**Parameters:**

- `username` (path): Username of the account whose certificate is being rotated
- `old_serial` (path): Serial number of the certificate to revoke

**Request body:**

```json
{
  "serial": "new-certificate-serial",
  "fingerprint": "sha256:newcertfingerprint…"
}
```

- `serial` (required): Serial number of the new certificate to bind (must differ from `old_serial`).
- `fingerprint` (optional): New certificate fingerprint for audit correlation.

**Response (200 OK):**

```json
{
  "data": {
    "username": "alice",
    "old_serial": "old-serial-value",
    "new_serial": "new-serial-value",
    "rotated": true
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

**Resumability:** The two-phase sequence is bind-new-then-revoke-old. A partial failure between the two steps leaves both certificates valid (no lockout window). A repeated call with the same arguments completes step 2 without re-doing step 1.

**Errors:**

| Status | Code | Condition |
|--------|------|-----------|
| 400 | `MISSING_SERIAL` | `serial` (new certificate) is absent from the request body |
| 400 | `SERIAL_UNCHANGED` | `serial` (new) equals `old_serial` (old) |
| 404 | `ACCOUNT_NOT_FOUND` | No account with that username |
| 404 | `BINDING_NOT_FOUND` | `old_serial` is not bound to this account and the new serial is also not yet bound (not a valid rotation call) |
| 409 | `SERIAL_CONFLICT` | New certificate serial is already bound to a different account |
| 503 | `CERT_MANAGER_UNAVAILABLE` | Certificate management is not configured; the old certificate cannot be revoked |

#### DELETE /api/v1/accounts/{username}

Delete a web admin account. Removes both the in-memory cache entry and the durable secret-store record.

**Authentication:** Required  
**Required permission:** `account:delete`  
**Assurance:** Strong session required

**Tenant scope:** an account owned by another tenant returns `404 ACCOUNT_NOT_FOUND`
(not `403`) — the same response as an unknown username, so this endpoint cannot be
used to probe for account existence across tenants. Root/unscoped callers may
delete any account.

**Parameters:**

- `username` (path): Username of the account to delete
- `revoke_set_up` (query, optional): `true` also revokes every workflow version the
  account published, right after the account is disabled, and every trigger and schedule
  it owns once the account is deleted (see
  [What an account set up](#what-an-account-set-up)). Without it, a deleted owner's
  triggers keep running when the owner was not root-bound (not root-scope, not of the root
  tenant); a root-bound owner's triggers outside the root tenant are refused with
  `owner_deleted` fire after fire and stopped once refused for at least five minutes.

**Response (200 OK):**

```json
{
  "data": {
    "username": "alice",
    "deleted": true,
    "revoked_set_up": [],
    "publications_revoked": false
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

Before the account record is removed the controller writes a deleted-account record (the
account's ID, username, tenant, root scope, software-authenticator flag, passkey public
keys and revoked credential IDs, and the delete time; no secret) that no account list,
lookup or login reads; the fire-time trigger check decides a deleted owner on it, and
a publication the account signed keeps verifying against the public keys it keeps.

Returns `404 ACCOUNT_NOT_FOUND` if the account does not exist. The deleted-account record
is written from the account record as stored at that point, and the account record is
then confirmed unchanged at the version read before it is removed (a change in between,
such as a passkey revoked meanwhile, writes the record again from the changed account).
A passkey revoked, or reset away, on a disabled account that has a deleted-account record
(a delete in progress or one that failed) is removed from that record as well; when the
record cannot be updated the revoke answers `500` and a retry completes it. When another
delete of the same account completed first, the delete finds the account record gone and
the deleted-account record there and answers as a successful delete (running its
`revoke_set_up` choice).
Returns `500 ACCOUNT_DELETE_FAILED` when the deleted-account record could not be written,
the durable record could not be deleted, or the account changed in a way the delete
cannot carry (it is no longer disabled, it holds a certificate bound after the
certificates were revoked, or it kept changing): the account stays disabled, its sessions
and certificates are already revoked, no trigger it set up is revoked, and a retry
completes the delete.
`500 CERT_REVOKE_FAILED` and `500 SESSION_REVOKE_FAILED` likewise leave the account
disabled and undeleted for a retry. With `revoke_set_up=true`, the account's set-up
revocation record is stored right after the account is disabled, before any of these
steps; when it cannot be stored the delete stops with `500 SET_UP_REVOCATION_FAILED`
and the account stays disabled and undeleted for a retry. Every error after the disable
carries `error.details.publications_revoked` (`true` when the record was stored and the
account's workflow publications are revoked) and `error.details.revoke_incomplete: true`
(no trigger was revoked), and the revocation is audited as `account.set_up_revoked`. A
delete that succeeds with `revoke_set_up=true` has therefore always revoked the
account's publications; only triggers can be left unrevoked.

#### What an account set up

A change to a person's access (account disabled, a permission or role removed, the
account moved out of a tenant) leaves the triggers and schedules they own running, and
the workflow versions they published verifying: verification of a publication checks its
passkey signature against the credential registered to the publisher account (or, for
a deleted account, kept in its deleted-account record), never whether that account is
enabled or holds `workflow:publish`. An account deleted by an earlier release has no
deleted-account record, and its publications stop verifying.
Deleting the account stops its triggers on its own only when the controller cannot show
the owner was not root-bound (the account was root-scope or of the root tenant, or was
deleted by an earlier release): such a trigger outside the root tenant is refused with
`owner_deleted` fire after fire and stopped once refused for at least five minutes; a
deleted owner who was not root-bound keeps their triggers running. An administrator who
changes or removes a person's access may also revoke what the person set up, in every
tenant: their triggers and schedules, and every workflow version they published:

- `PUT /api/v1/accounts/{username}` with `"revoke_set_up": true` in the body;
- `DELETE /api/v1/accounts/{username}?revoke_set_up=true`;
- `DELETE /api/v1/rbac/subjects/{id}/roles/{role_id}?revoke_set_up=true`, for a user
  subject that is an account of the subject's own tenant, inside the caller's tenant
  scope, by a caller who also holds `account:update`. Otherwise the whole request is
  refused with `403 REVOKE_SET_UP_NOT_PERMITTED` before the role is revoked, so nothing
  half-happens;
- `POST /api/v1/accounts/{username}/revoke-set-up`, on its own (below);
- `POST /api/v1/deleted-accounts/{id}/revoke-set-up`, on its own, for an account that
  was deleted ([Deleted accounts](#deleted-accounts)).

With `cfg` the role revoke is `cfg role revoke <role-id> --account <username>
--justification <text> [--revoke-set-up]`; `cfg role assign` and `cfg role assigned` call
`POST` and `GET /api/v1/rbac/subjects/{id}/roles` (see
[cfg role assign, revoke and assigned](../administration/operator-credentials.md#cfg-role-assign-cfg-role-revoke-and-cfg-role-assigned)).

The revocation runs only after the account change was written: a refused or failed
change revokes nothing (an account delete whose durable delete fails answers `500
ACCOUNT_DELETE_FAILED`, leaves the account disabled and revokes nothing). It runs to the
end even when the client disconnects.

It first stores the account's set-up revocation record: one durable record per account,
holding the time of the latest revocation (a later revocation moves it forward, an
earlier one never moves it back), kept after the account is deleted. Every run start
reads it fresh when it verifies a workflow publication (a manual run, a trigger fire and
an automation grant run): a publication the account signed whose publish ceremony began
before that time no longer verifies, in every tenant, so the start is refused
(`version_not_verified` for a trigger, `SHARED_VERSION_NOT_VERIFIED` for a shared
version, `WORKFLOW_PUBLICATION_NOT_VERIFIED` for a manual run of a version of the
caller's own library chain, with or without a script step, a refused start otherwise), whoever starts it or owns the trigger. The same holds when such a publication is one a calling version binds, at any depth: a start of the calling version is refused the same way, and a call the engine reaches fails the calling step. A record that
cannot be read refuses the start. Publishing the version again with a fresh ceremony makes
it run again. A run already in progress is not stopped by it.

Then each trigger the account owns becomes inactive and is
unregistered, with `stopped` set to `{"reason": "owner_access_revoked", "at": ..., "by":
<administrator>}`. The write is conditional on the stored owner: a trigger claimed by
someone else in the meantime, or deleted, is left alone. Revoking twice is harmless. A
revoked trigger cannot be re-enabled (`POST /api/v1/triggers/{id}/enable` returns `409
TRIGGER_REVOKED`), an update or a disable keeps it revoked, and only a
[claim](#post-apiv1triggersidclaim) lifts the revocation, under the claimer; the claim
makes the trigger active again only when it was active when revoked (`stopped.resume_active`),
so a trigger an administrator had disabled stays disabled. A run already in progress
from a revoked trigger is cancelled before its next step (`trigger_not_active`).

An update, enable, disable or claim of a trigger writes it only while the stored record
is still the one it was decided on, and checks the stored record for a revocation at
write time, so a revocation stored meanwhile is never overwritten. Such a request is
decided again on the fresh trigger; when the trigger changes again it answers `409
TRIGGER_CHANGED` ("the trigger changed while it was being written; reload and retry").
A claim lifts a revocation only when it was decided on a read that showed it.

**Limits.** A revocation does not stop the person from claiming the triggers back,
since a claim needs only their current access: for a compromise, disable the account
(or remove its trigger and `workflow:execute` permissions) in the same change. During a
rolling upgrade, a controller node of the previous release that enables or updates a
revoked trigger clears the revocation: finish the upgrade of every node before relying
on a revocation, and run the standalone revoke again after it.

Each of these responses carries:

| Field | Meaning |
|-------|---------|
| `revoked_set_up` | IDs of the triggers this request revoked (an empty list when none were, or none was asked). |
| `revoke_failed` | IDs of triggers that could not be revoked. Omitted when empty. |
| `publications_revoked` | `true` when the account's set-up revocation record was stored, so every workflow version it published is revoked; `false` when it was not asked for or the record could not be stored (the triggers are still revoked, and `revoke_incomplete` is `true`). |
| `revoke_incomplete` | `true` when anything was not revoked: the set-up revocation record could not be stored, a trigger failed, a stored trigger could not be read (its owner is not known, so it is counted but not named), or the account's triggers could not be listed. Retry with the standalone route (`POST /api/v1/deleted-accounts/{id}/revoke-set-up` once the account is deleted). Omitted when `false`. |

Both lists name only triggers in tenants the caller can reach; the revocation itself
covers every tenant. A trigger that was already revoked, was claimed by someone else or
is gone is in neither list.

**Audit:** the account change's event (`account.updated`, `account.disabled`, `account.enabled`, `account.credentials_reset`,
`account.deleted`, the new `account.role_revoked` for a role revoke, or
`account.set_up_revoked` for the standalone routes) records the choice as
`revoke_set_up` and, when it was asked for, its outcome over every tenant, not only
the tenants the caller can see: `set_up_revoked_at` (the time stored in the set-up
revocation record), `publications_revoked`, `revoked_count`, `revoke_failed_count`,
`revoke_unreadable_count`, `revoke_not_listed` (the account's triggers could not be
listed) and `revoke_incomplete`. An `account.set_up_revoked` event has the result
`failure` unless the set-up revocation record was stored and nothing was left unrevoked.
Each trigger revoked is audited as `trigger.revoke` under the
trigger's own tenant, naming the administrator, with a copy under each other
tenant its scope covers (**Audit** under [Workflow Triggers](#workflow-triggers)); a trigger
that could not be revoked is audited as a `trigger.revoke` failure.

#### POST /api/v1/accounts/{username}/revoke-set-up

Revoke every trigger and schedule the account owns and every workflow version it
published, without changing the account.

**Authentication:** Required  
**Required permission:** `account:update`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="account:update"` in the challenge.

**Tenant scope:** as for `PUT /api/v1/accounts/{username}`: an account owned by another
tenant returns `404 ACCOUNT_NOT_FOUND`.

**Response (200 OK):**

```json
{
  "data": {
    "username": "alice",
    "revoked_set_up": ["trg-1", "trg-2"],
    "publications_revoked": true
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

The route emits one `account.set_up_revoked` event (the outcome fields above, with
`revoked_count` the total over every tenant) plus a `trigger.revoke` event per trigger.

#### GET /api/v1/accounts/{username}/set-up

List the triggers and schedules the account owns: what a revoke would stop.

**Authentication:** Required  
**Required permission:** `trigger:manage` (the route gate) and `account:get` (checked in
the handler: `403 INSUFFICIENT_PERMISSIONS` without it)  
**Assurance:** as the `trigger:manage` reads (`GET /api/v1/triggers`): a Strong session
from a human session and no presence tap; a scoped API key holding both permissions
needs no Strong session

**Tenant scope:** as for `GET /api/v1/accounts/{username}`: an account owned by another
tenant returns `404 ACCOUNT_NOT_FOUND`, and a root caller reading a client tenant's
account needs the tenant-crossing challenge. The list holds only triggers in tenants
the caller can reach.

**Response (200 OK):**

```json
{
  "data": {
    "username": "alice",
    "set_up": [
      {
        "id": "trg-1",
        "name": "nightly-report",
        "type": "schedule",
        "tenant_id": "acme-corp",
        "status": "inactive",
        "stopped_reason": "owner_access_revoked"
      }
    ]
  },
  "timestamp": "2026-01-12T10:30:00Z"
}
```

`stopped_reason` is present only for a stopped trigger. Returns `503
SERVICE_UNAVAILABLE` when triggers are not available and `500 STORE_ERROR` when the
store cannot be read.

### Deleted accounts

A deleted person's triggers and schedules keep running (unless the controller cannot show
the owner was not root-bound; see [What an account set up](#what-an-account-set-up)) and
the workflow versions they published keep verifying, against the passkey public keys
the deleted-account record keeps, until an administrator revokes what that person set
up. These routes keep that revocation possible after the delete. They name a deleted
account by its account ID, under their own prefix: a username can be used again, and
`deleted` is a valid username.

Each route decides the caller's scope on a deleted-account record as the account routes
decide it for a live account in the record's tenant: a tenant administrator reaches the
records of the tenants in their subtree, a root-scope account's record only a caller who
can reach a root-scope account, and a root caller subject to the tenant-crossing
boundary needs a crossing for a client tenant's record. When the account record with
that ID still exists (its removal failed after the deleted-account record was written),
the account is not deleted: the list leaves the record out, and the `{id}` routes decide
the scope on the account record and answer a caller who may reach it `404
ACCOUNT_NOT_DELETED` (use the [account routes](#web-accounts) on it, or retry the delete), a
caller who may not the plain `404 ACCOUNT_NOT_FOUND`.

The deleted-account record is written from the account record as stored at the end of
the delete, never from the copy read when it started: a passkey revoked while the delete
runs is not kept. The record also keeps the account's bound certificates (public data),
which the software-authenticator policy reads for a root-scope account.

#### GET /api/v1/deleted-accounts

List the deleted accounts in the caller's scope, most recently deleted first.

**Authentication:** Required  
**Required permission:** `account:list`  
**Assurance:** as for `GET /api/v1/accounts` (a read: no Strong session or presence tap)

**Response (200 OK):**

```json
{
  "data": {
    "deleted_accounts": [
      {
        "id": "3f0c6a52-1c1e-4b7e-9d43-2a7f6c1e9b10",
        "username": "alice",
        "tenant_id": "acme-corp",
        "root_scope": false,
        "deleted_at": "2026-01-12T10:30:00Z"
      }
    ],
    "skipped": 0
  },
  "timestamp": "2026-01-12T10:35:00Z"
}
```

`tenant_id` is the deployment's root tenant for a root-scope account (`root_scope:
true`), as in the account list. `skipped` counts the stored deleted-account records that
do not decode, for an unrestricted root caller only (`0` for every other caller); they are
never named, since their tenant cannot be known. Returns `503 SERVICE_UNAVAILABLE` when
the account store is not wired and `500 STORE_ERROR` when it (or the account records it
is checked against) cannot be listed.

#### POST /api/v1/deleted-accounts/{id}/revoke-set-up

Revoke every trigger and schedule the deleted account owns, in every tenant (the response
names only those in tenants the caller can reach), and every workflow version it
published: [`POST /api/v1/accounts/{username}/revoke-set-up`](#post-apiv1accountsusernamerevoke-set-up)
for a deleted account.

**Authentication:** Required  
**Required permission:** `account:update`  
**Assurance:** Strong session and a presence tap: a fresh `X-Presence-Token` for each
request

**Presence:** as for [`POST /api/v1/accounts`](#post-apiv1accounts), with
`permission="account:update"` in the challenge.

**Tenant scope:** an unknown ID, an ID outside the caller's scope and a record that is not
valid all return the same `404 ACCOUNT_NOT_FOUND`; a root caller subject to the
tenant-crossing boundary gets the crossing challenge for a client tenant's record. An ID
whose account record still exists returns `404 ACCOUNT_NOT_DELETED` (see above) and
revokes nothing. A store failure returns `500 STORE_ERROR`. A second call succeeds again:
it moves the recorded revocation time to that call and names no trigger already revoked.

**Response (200 OK):**

```json
{
  "data": {
    "id": "3f0c6a52-1c1e-4b7e-9d43-2a7f6c1e9b10",
    "username": "alice",
    "revoked_set_up": ["trg-1", "trg-2"],
    "publications_revoked": true
  },
  "timestamp": "2026-01-12T10:40:00Z"
}
```

The fields are those of [What an account set up](#what-an-account-set-up):
`publications_revoked: false` with `revoke_incomplete: true` when the set-up revocation
record could not be stored (the triggers are still revoked); retry the route. The route
emits one `account.set_up_revoked` event under the deleted account's tenant (the system
tenant for a root-scope account), with `deleted: true`, `account_id` and the outcome
fields above, plus a `trigger.revoke` event per trigger.

#### GET /api/v1/deleted-accounts/{id}/set-up

List the triggers and schedules the deleted account owns: what a revoke would stop. The
response is that of [`GET /api/v1/accounts/{username}/set-up`](#get-apiv1accountsusernameset-up).

**Authentication:** Required  
**Required permission:** `trigger:manage` (the route gate) and `account:get` (checked in
the handler: `403 INSUFFICIENT_PERMISSIONS` without it)  
**Assurance:** as for `GET /api/v1/accounts/{username}/set-up` (a Strong session and no
presence tap)

**Tenant scope:** as for the revoke above, with the read rule of `GET
/api/v1/accounts/{username}`: an unknown ID and one outside the caller's scope return the
same `404 ACCOUNT_NOT_FOUND`, and an ID whose account record still exists `404
ACCOUNT_NOT_DELETED`. The list holds only triggers in tenants the caller can reach.

## Alerts

Server-side durable state for alert acknowledgement and silencing. Alert records are created on first write (upsert semantics) — a pre-existing alert-manager record is not required.

**Required permission:** `alert:acknowledge` (acknowledge), `alert:silence` (silence) or `alert:unsilence` (unsilence)  
**Assurance:** Any for acknowledge; Strong for silence and unsilence.

#### POST /api/v1/alerts/{id}/acknowledge

Record that an alert has been acknowledged by the calling principal.

**Authentication:** Required  
**Required permission:** `alert:acknowledge`  
**Assurance:** Any (Machine-level API key accepted)

**Parameters:**

- `id` (path): Alert identifier (opaque string; typically the alerting system's alert ID)

**Request body (optional):**

```json
{
  "reason": "investigating spike in error rate"
}
```

**Response (204 No Content):** Alert state recorded. Body is empty.

Returns `503 Service Unavailable` when the alert store is not configured.

#### POST /api/v1/alerts/{id}/silence

Silence an alert until a specified time. The calling principal and expiry are recorded.

**Authentication:** Required  
**Required permission:** `alert:silence`  
**Assurance:** Strong session required (silencing can suppress alerts fleet-wide)

**Parameters:**

- `id` (path): Alert identifier

**Request body:**

```json
{
  "until": "2026-08-18T00:00:00Z"
}
```

- `until` (required): RFC3339 timestamp when the silence expires.

**Response (204 No Content):** Alert state recorded. Body is empty.

Returns `400 Bad Request` when `until` is missing or zero. Returns `503 Service Unavailable` when the alert store is not configured.

#### POST /api/v1/alerts/{id}/unsilence

Reverse a silence. Clears the silence flag, its expiry and the silencing principal; the acknowledgement is unaffected. The alert reappears in the default alerts feed.

**Authentication:** Required  
**Required permission:** `alert:unsilence`  
**Assurance:** Strong session required (same gate as silence)

**Parameters:**

- `id` (path): Alert identifier

**Request body:** none.

**Response (200 OK):** The updated alert state.

Idempotent: unsilencing an alert that is not silenced returns `200` with its current state. Returns `404 Not Found` when the caller's tenant holds no state for the alert (other tenants' alerts are not disclosed). Returns `503 Service Unavailable` when the alert store is not configured.

## Configuration

The REST API server can be configured via environment variables:

- `CFGMS_HTTP_LISTEN_ADDR`: HTTP/HTTPS listen address (default: `0.0.0.0:9080`)

## Security Considerations

- The server uses TLS automatically when a certificate manager is configured (`pkg/cert.Manager`). In development without a cert manager, it falls back to plain HTTP — use only on loopback.
- Always use HTTPS in production.
- Rotate API keys regularly.
- Use least-privilege permissions for API keys.
- Monitor API access logs.
- Consider rate limiting for production deployments.

Serialized request/response fields: [OpenAPI](openapi.yaml). Apply the behavior and authorization constraints above.
