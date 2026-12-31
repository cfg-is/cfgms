# Steward Registration-Refresh Management

When a steward's mTLS certificate expires while the device has been offline, it must
complete a **registration-refresh** challenge to regain fleet membership. Depending on
the tenant's configured refresh policy, these requests may be queued for manual
operator review.

The same queue serves a second purpose. After `cfg steward rotate-credentials <steward-id>`
a running steward asks for a refresh too, and that request always waits for an approval,
whatever the policy says. Approving it gives the steward a new client certificate and
replaces its signing certificates with the controller's current one, without a restart.
This is how a steward that missed two or more signing certificate rotations is brought
back; the steps, and the case in which they are needed twice, are in
[Offline Steward Recovery](../security/certificate-rotation.md#offline-steward-recovery).

This guide covers the `cfg steward refresh` commands for managing the refresh approval
queue and the per-tenant refresh policy.

## Prerequisites

- `cfg` CLI installed and authenticated (see [fleet walkthrough](fleet/walkthrough.md))
- An API key with the appropriate `refresh:*` permissions

## Commands

### List pending refresh requests

```bash
# All tenants
cfg steward refresh list

# Specific tenant
cfg steward refresh list --tenant acme-corp
```

Output:

```
Pending refresh requests (2):

PENDING ID              DEVICE ID          TENANT ID   SOURCE IP   STATUS   CREATED AT
refresh-1750001234567   aabbccddeeff0011…  acme-corp   10.0.1.5    pending  2026-06-20T09:00:00Z
refresh-1750009876543   aabbccddeeff0022…  acme-corp   10.0.1.6    pending  2026-06-20T09:05:00Z
```

### Approve a pending refresh request

Approves the request, generates a new mTLS certificate for the steward, and stores
the certificate bundle. The steward receives the bundle on its next poll.

```bash
cfg steward refresh approve refresh-1750001234567
```

### Reject a pending refresh request

Rejects the request. The steward must re-initiate the challenge flow to get a new
pending ID.

```bash
cfg steward refresh reject refresh-1750001234567
cfg steward refresh reject refresh-1750001234567 --reason "Device decommissioned"
```

## Decommissioned stewards

A decommission is final for the steward's record. The controller refuses every refresh
request of a decommissioned steward with `403`, whatever the tenant's refresh policy says,
so no new request of it appears for approval. A request that was waiting for an approval,
or was approved and not yet collected, is set to `expired` by the decommission: it can no
longer be approved, and its certificate is not delivered.

The device can be enrolled again, and is then a new steward with a new steward ID. The
steward on the device does not do this by itself: it keeps its stored identity and asks
for a refresh again every hour. To enroll the device again, on the device:

1. Run `cfgms-steward prepare-image`. It stops the steward service, removes the stored
   identity and keeps the registration token (see
   [Preparing a Steward Image](steward-image-preparation.md)).
2. Start the service. The steward registers with its token, through the tenant's normal
   registration approval. If the token was revoked or has expired, reinstall the steward
   with a valid one.

An archived steward is different: it comes back through a refresh that you approve, with
the same steward ID.

## Controller root of an enrolled steward

An enrolled steward accepts a refresh, a certificate renewal and a new registration only
from a controller under the root CA it is pinned to. This holds in every trust mode (see
[Controller root pin](../architecture/steward-operating-model.md#controller-root-pin)).

**Rebuilding a controller.** Rebuild it under the same root CA to get its stewards back. A
new intermediate CA under that root is fine. A steward does not come back to a controller
under a root it does not accept.

When the rebuilt controller has no record of a device, the result depends on the steward:

- A steward that has not connected since it started registers with its token and its present
  device key, through the tenant's normal registration approval.
- A steward that was connected and keeps running makes a new device key and registers as a
  new device with the reason `broken_trust`. When this registration waits for an approval,
  you approve or deny it like any other. When the controller approves it at once, for
  example from a trusted source address, the device is admitted locked: it gets no config
  and no automated commands until you restore it (see
  [Locked Admission](../architecture/controller-operating-model.md#locked-admission-after-broken-trust)).
  One registration token can have 5 locked devices waiting; the controller answers `429` to
  further ones, and they keep trying.

A running steward does this only when it has a registration token and its controller is
compile-baked or install-pinned. A trust-on-first-use steward counts as install-pinned once
it has restarted with its CA file in place. In all other cases the steward keeps its identity
and asks again.

Both ways need a registration token that the rebuilt controller accepts. A controller
without its earlier records does not know the tokens it issued before: create a new one and
reinstall the steward with it, with the same `--controller-url` and `--controller-ca` options
as at the first install.

To bring the stewards back with their present device keys, stop the steward service on the
devices before the rebuilt controller answers, and start it afterwards.

**What you see when a steward refuses a controller:**

- On the device, the local system log holds one entry: "a controller response did not match
  the controller root this steward is pinned to and was refused; nothing in that response
  was stored and the steward retries". The steward log names the operation `controller_root_refused` and
  the fingerprints.
- The steward keeps running and keeps trying. Its next heartbeat that reaches the controller
  carries the reason `trust.controller_root_refused`.
- An approved refresh request of that steward does not bring it back. Its next request
  appears in the queue again.

### Moving a steward to another controller root

This is a new enrollment. A person starts it on the device; the controller cannot do it.
You need the CA certificate of the new controller and a registration token of it.

1. On the device, run `cfgms-steward prepare-image`. It stops the service and removes the
   stored identity with its pinned root. It needs the registration token file to be present
   (see [Preparing a Steward Image](steward-image-preparation.md)).
2. Install again with the URL, the CA certificate and the fingerprint of the new controller,
   with the procedure for the platform in the
   [fleet walkthrough](fleet/walkthrough.md#phase-4--upload-installer-artifacts-and-register-remote-stewards)
   (4c to 4e).
   `prepare-image` keeps the installed CA file of the old controller, so name the new CA in
   every trust mode. A build with a baked root list must also be a binary whose list holds
   the new root.
3. Approve the device on the new controller. It is a new steward with a new steward ID.

## Refresh Policy

The refresh policy controls how the controller handles incoming refresh requests for
a given tenant. It can be set per-tenant. It has no effect on a revoked or decommissioned
steward: those are always refused.

### Policy modes

| Mode               | Behaviour                                                                    |
|--------------------|------------------------------------------------------------------------------|
| `require_approval` | Queue all requests for manual operator review (default).                     |
| `auto_accept`      | Approve automatically when the steward's provenance score is sufficient.     |
| `reject`           | Deny all refresh requests for this tenant.                                   |

### Get the current policy

```bash
cfg steward refresh policy get --tenant acme-corp
```

Output:

```
Tenant:           acme-corp
Mode:             require_approval
Max Dormancy:     disabled
```

### Set the policy

```bash
# Require manual approval (default)
cfg steward refresh policy set --mode require_approval --tenant acme-corp

# Auto-accept when provenance matches
cfg steward refresh policy set --mode auto_accept --tenant acme-corp

# Auto-accept with a 90-day dormancy backstop
cfg steward refresh policy set --mode auto_accept --max-dormancy-days 90 --set-dormancy --tenant acme-corp

# Reject all refresh requests
cfg steward refresh policy set --mode reject --tenant acme-corp
```

### Max dormancy days

`--max-dormancy-days` sets a cap on how long a steward may remain offline before its
refresh request is auto-rejected regardless of mode. When `0` or not set, the dormancy
backstop is disabled.

To explicitly disable a previously set dormancy limit, pass `--max-dormancy-days 0
--set-dormancy`.

## REST API

These commands communicate with the following authenticated REST endpoints. All
endpoints require a valid API key with the matching permission.

| Method | Path                                              | Permission           | Description                    |
|--------|---------------------------------------------------|----------------------|--------------------------------|
| GET    | `/api/v1/stewards/refresh/pending`                | `refresh:list-pending` | List pending refresh requests  |
| POST   | `/api/v1/stewards/refresh/{pending_id}/approve`   | `refresh:approve`    | Approve a pending request      |
| POST   | `/api/v1/stewards/refresh/{pending_id}/reject`    | `refresh:reject`     | Reject a pending request       |
| GET    | `/api/v1/tenants/{tenant_id}/refresh-policy`      | `refresh:get-policy` | Get the per-tenant policy      |
| PUT    | `/api/v1/tenants/{tenant_id}/refresh-policy`      | `refresh:set-policy` | Set the per-tenant policy      |

### Example: approve via REST

```bash
curl -s -X POST \
  -H "X-API-Key: $CFGMS_API_KEY" \
  https://controller.example.com/api/v1/stewards/refresh/refresh-1750001234567/approve \
  | jq '{status, pending_id, client_cert_present: (.client_cert != null)}'
```

### Example: set policy via REST

```bash
curl -s -X PUT \
  -H "X-API-Key: $CFGMS_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"mode":"auto_accept","max_dormancy_days":90}' \
  https://controller.example.com/api/v1/tenants/acme-corp/refresh-policy
```

## Global flags

All `cfg steward refresh` subcommands accept these flags (or the equivalent
environment variables):

| Flag              | Env var              | Description                               |
|-------------------|----------------------|-------------------------------------------|
| `--url`       | `CFGMS_API_URL`      | Controller REST API URL                   |
| `--bundle`        | `CFGMS_ADMIN_BUNDLE` | Path to admin mTLS bundle                 |
| `--tls-insecure`  | `CFGMS_TLS_INSECURE` | Skip TLS verification (development only)  |

`cfg` takes the controller CA from the sign-in: the admin bundle; the saved session
(`cfg connect` / `cfg login`) when neither a URL nor a bundle is named; or the
authenticator record with `--authenticator`. `cfg connect` saves the bundle's CA with
the session. A `cfg login` session holds no CA and is checked against the system trust
store.
