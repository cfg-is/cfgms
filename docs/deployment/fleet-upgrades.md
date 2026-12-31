# Fleet Upgrades

This document describes the operator workflow for upgrading steward binaries across a fleet using the `cfg` CLI, and for publishing, approving, rolling out, halting and rolling back launchers (see [Launchers](#launchers)).

## Overview

The upgrade workflow has five steps:

1. **Sign** — produce the publisher signature over the binary.
2. **Publish** — upload the steward binary and its signature to the controller's blob store.
3. **Approve** — approve the published binary, bound to its SHA-256, before it can be handed to any steward.
4. **Dispatch** — send the upgrade command to matching stewards.
5. **Monitor or rollback** — check per-steward status, and roll back if needed.

The upgrade from the support floor steward to the current build over this path is exercised by the steward compat job (see [Steward Compatibility Harness](../testing/steward-compat.md)).

## Step 1: Sign the steward binary

Unsigned uploads are rejected. The publisher signature covers a canonical
`content_hash|version|platform|arch` message, so a signature is valid **only** for the
exact version, platform, and arch it was minted for:

```
go run ./scripts/sign-steward-binary /path/to/steward-linux-amd64 v0.5.12 linux amd64
```

This writes `<binary>.sig` and prints the content hash and the URL-safe base64 signature.

By default it signs with the zero-seed **dev** publisher key, which only dev/lab
controllers trust. To sign for a fleet that trusts a real publisher identity, supply the
32-byte Ed25519 seed as standard base64 in `CFGMS_PUBLISHER_SEED`.

> **Why the coordinates are signed.** A content-hash-only signature lets a compromised
> controller serve a genuinely signed *older, vulnerable* binary at a *newer* version's
> URL: the signature verifies, the SHA-256 matches, and the downgrade guard is bypassed
> because the version is controller-attested rather than signed. Binding the coordinates
> closes that rollback path (Issue #2834).

## Step 2: Publish the steward binary

Use `cfg installer publish` to upload the binary and its signature:

```
cfg installer publish \
  --kind steward \
  --version v0.5.12 \
  --platform linux \
  --arch amd64 \
  --binary /path/to/steward-linux-amd64 \
  --signature /path/to/steward-linux-amd64.sig
```

The version, platform, and arch **must** match the values the binary was signed for, or
the controller rejects the upload with `SIGNATURE_VERIFICATION_FAILED`. Add `--force` to
overwrite an existing binary at the same coordinates.

The command prints the published version, platform, arch, size and SHA-256 on success. The
binary starts without an approval and must be approved before it can be dispatched, rolled
out or fetched by a steward.

### Migrating binaries signed before coordinate binding

Binaries signed under the previous content-hash-only scheme no longer verify. Re-sign and
re-publish (with `--force`) every steward binary the fleet may still converge to **before**
rolling out a controller/steward build that enforces the new scheme — otherwise every
upgrade fails closed until the re-publish completes.

## Step 3: Approve the binary

Approve the published binary with `cfg installer approve`, giving the binary you reviewed
(`--binary`, whose SHA-256 is sent) or the SHA-256 you reviewed (`--sha256`, for example
the hash `cfg installer publish` printed):

```
cfg installer approve \
  --kind steward \
  --version v0.5.12 \
  --platform linux \
  --arch amd64 \
  --binary /path/to/steward-linux-amd64
```

The command calls `POST /api/v1/installer/steward-binaries/{version}/{platform}/{arch}/approve`
with `{"sha256": "<hex>"}`. It needs the `installer:approve:steward` permission and a
passkey tap: a human session is required and API keys are refused. The approval is audited
with the approver, version, platform, arch and SHA-256.

**Approval is bound to the SHA-256.** The controller recomputes the SHA-256 of the stored
binary and refuses a mismatch with 409 `HASH_MISMATCH`, recording nothing, so an approval
never covers bytes the approver did not review. A binary counts as approved only while a
record exists for its tenant, version, platform, arch and the SHA-256 of its stored bytes. If
you re-publish with `--force` and different bytes, the earlier approval no longer matches and
the new bytes must be approved again. Approving bytes that are already approved succeeds and
keeps the first approver and time. Approving a version/platform/arch that was never published
returns 404.

Until a binary is approved, every path that hands it to a steward refuses it:

| Path | Unapproved result |
|------|-------------------|
| `POST /api/v1/stewards/upgrade` and its rollback | 403 `NOT_APPROVED` |
| `POST /api/v1/rollout` (rollout start) | 403 `NOT_APPROVED`, and no rollout is created. Every platform and arch among the stewards in the rollout's tenant needs an approved binary for the target version; a deregistered or revoked steward is not counted. |
| steward binary download, pushed or self-fetched (`GET /api/v1/public/steward-binaries-authenticated/...`, and the anonymous `GET /api/v1/public/steward-binaries/...` a self-fetch falls back to) | 404 |

If the approval store is not configured or cannot be read, these paths refuse with 503
`APPROVAL_UNAVAILABLE` rather than treating the binary as approved.

## Step 4: Dispatch the upgrade

Use `cfg steward upgrade` to dispatch the upgrade to stewards matching a selector:

```
cfg steward upgrade <selector> --version <version>
```

### Flags

| Flag | Required | Description |
|------|----------|-------------|
| `--version` | Yes | Target steward version (e.g. `v0.5.12`) |
| `--platform` | No | Target platform (`linux`, `windows`, `darwin`). Auto-detected from blob metadata if omitted. |
| `--arch` | No | Target architecture (`amd64`, `arm64`). Auto-detected from blob metadata if omitted. |
| `--wait` | No | Block until all dispatched stewards reach a terminal state |
| `--wait-timeout` | No | Maximum wait duration when `--wait` is set (default: `2m`) |
| `--url` | No | Controller API URL (overrides `CFGMS_API_URL`) |

Note: `--tls-insecure` is not available on the upgrade command.

`cfg` takes the controller CA from the sign-in: the admin bundle; the saved session
(`cfg connect` / `cfg login`) when neither a URL nor a bundle is named; or the
authenticator record with `--authenticator`. `cfg connect` saves the bundle's CA with
the session. A `cfg login` session holds no CA and is checked against the system trust
store.

### Examples

```bash
# Upgrade a specific steward (async — prints upgrade ID and returns)
cfg steward upgrade id:steward-1780659937223058807 --version v0.5.12

# Upgrade all stewards in a group and wait for completion
cfg steward upgrade group:production --version v0.5.12 --wait --wait-timeout 10m

# Upgrade with explicit platform and arch
cfg steward upgrade id:steward-abc123 --version v0.5.12 --platform linux --arch amd64
```

### Output (async)

```
Upgrade id: abc123-upgrade-id
Dispatched to: 12 stewards
```

### Output (with --wait)

```
Upgrade id: abc123-upgrade-id
Dispatched to: 3 stewards
Waiting... 3 of 3 stewards still in progress
Waiting... 1 of 3 stewards still in progress
DEVICE                                STATUS
------                                ------
steward-1780659937223058807           committed
steward-2890769947334169918           committed
steward-3901879957445270929           committed
```

Exit code is 1 if any steward reaches `failed` or `rolled_back` state.

The controller answers a binary download that is over a download budget (see
[How a steward downloads the binary](#how-a-steward-downloads-the-binary)) with
`429 Too Many Requests` and a `Retry-After` header. A steward that
receives 429 for a pushed upgrade retries the download, up to 5 attempts in total, waiting
the `Retry-After` value (capped at 10 s) plus up to 1 s of random jitter before each retry.
Any other non-200 status fails that steward's upgrade at once.

Both the steward and the privileged launcher enforce the downgrade boundary.
The steward accepts only valid semantic versions and passes an override to the
launcher only when `allow_downgrade` is explicitly authorized. The launcher
independently rejects an older semantic version (including a
release-to-prerelease rollback) and rejects opaque candidates after
semantic-version migration. A direct privileged downgrade requires the
launcher's explicit `--allow-downgrade` flag.

### How a steward downloads the binary

A steward downloads its binary from the steward-authenticated route of the controller's
HTTPS endpoint. A pushed upgrade carries a `download_url` on that route, and a steward
converging to a `desired_version` that is not staged requests the same route itself
(self-fetch):

```
GET /api/v1/public/steward-binaries-authenticated/{version}/{platform}/{arch}?tenant=<namespace>
```

A self-fetch sends this request to the controller HTTPS base the steward derives from the
controller URL it is configured to register with (the install `--controller-url`, else the
compiled `ControllerURL`, as `scheme://host[:port]` when it is an `https` URL), unless
`CFGMS_CONTROLLER_HTTPS_URL` overrides it; an override that is not a valid `https` URL
disables the self-fetch.

The `public` path prefix only reflects where the route is registered; the route is not
anonymous. The steward authenticates with its own mTLS certificate, and the controller
answers 403 unless all four conditions hold:

- the certificate chains to the controller CA;
- the certificate is not revoked;
- the certificate belongs to a registered steward;
- that steward's status is not deregistered, revoked, archived or dormant.

Every node of a controller cluster applies the same four conditions, so the download
succeeds whichever node answers it. A node that does not hold the steward in its live
registry (the steward registered or is connected through a peer node) reads the
steward's record from the shared steward store, and checks its status there. A node that
cannot read the steward's record answers 403, whether or not it holds the steward.

`?tenant=` selects the namespace the same way it does on the anonymous
`/api/v1/public/steward-binaries/...` route. Only published and approved binaries are
served; an unapproved binary returns 404.

A self-fetch requests the steward's own tenant first and then `default`; a 404 under one
tenant moves on to the next. When the route answers 404 under every tenant, the steward
runs the same tenant order once more against the anonymous
`GET /api/v1/public/steward-binaries/{version}/{platform}/{arch}?tenant=<namespace>`.
A controller of an older release does not have the steward-authenticated route and
answers 404 for it, so a newer steward still converges against it. Any other answer from
the steward-authenticated route (403, 429, a 5xx or a network error) ends the attempt
without a fallback, and the steward tries again on its next convergence cycle.

Two budgets limit downloads on this route. At most 1 download per steward is in flight
at a time (fixed, not configurable), and at most `steward_binary_download.max_concurrent`
downloads are in flight on one controller node. A request over either budget is answered
`429` with a `Retry-After` header. The anonymous route keeps its own limits (2 concurrent
per source IP, 8 per controller and 120 requests per IP per minute), which the installer
download and the self-fetch fallback also use.

### Sizing `steward_binary_download.max_concurrent`

The cap is the `max_concurrent` key of the `steward_binary_download` block in
`controller.cfg`. It is per controller node (each node reads its own `controller.cfg` and
counts only its own in-flight downloads), defaults to 256, must be at least 1, and has no
environment override. See the [config schema](../reference/config-schema.md#steward_binary_download).
The per-steward limit of 1 is fixed.

```yaml
steward_binary_download:
  max_concurrent: 256
```

One steward binary is about 40 MB, so the cap times 40 MB is the data in flight on one
node. A node with bandwidth B (MB/s) serves a full wave of `max_concurrent` downloads in
about `max_concurrent x 40 / B` seconds, and that is also roughly how long each download
in a full wave takes. For example, 256 concurrent downloads on a 1 Gbit/s link (about
125 MB/s) take about 256 x 40 / 125 = 82, or roughly 80 seconds per wave.

A download has to fit in two time limits:

- Up to 5 minutes for one download: the route sets a response write deadline of 5
  minutes, and the steward's download client gives up after the same time. A self-fetch
  download has no other limit.
- For a pushed upgrade, the steward's command timeout of 30 seconds, which covers the
  download, the verification and the launcher swap together.

For pushed upgrades the wave time has to stay well under 30 seconds. On the 1 Gbit/s
example link, 30 s x 125 MB/s / 40 MB is about 94, so a cap of about 90 concurrent
downloads or lower keeps a full wave inside the command timeout. The default of 256
keeps a full pushed wave inside it on a link of about 340 MB/s (2.7 Gbit/s) or faster
(256 x 40 MB / 30 s).

A download whose connection is lost without being closed keeps its slot until the
controller's write to it fails, at the latest when the 5-minute deadline passes. Until
then a new request from the same steward is answered `429`.

Lower the cap when downloads compete with other controller traffic or time out. Raise it
on a faster link.

## Step 5a: Check upgrade status

Use `cfg steward upgrade status` to check per-steward upgrade progress:

```
cfg steward upgrade status [selector]
cfg steward upgrade status --upgrade-id <id>
```

### Flags

| Flag | Description |
|------|-------------|
| `--upgrade-id` | Query a specific upgrade record by ID |
| `--url` | Controller API URL |

Pass either a positional selector argument or `--upgrade-id`. If a selector is
given, the most recent upgrade record per matching steward is returned.

Upgrade records are stored by the controller's storage provider. In a controller
cluster on the shared database every node reads the same records, so an
`--upgrade-id` lookup works against any node, including one that did not
dispatch the upgrade. If the controller has no upgrade store, status and
dispatch requests return `503 UPGRADE_STORE_UNAVAILABLE` rather than using
node-local memory.

### Examples

```bash
# Check a specific upgrade by ID
cfg steward upgrade status --upgrade-id abc123-upgrade-id

# Check the most recent upgrade status for a steward
cfg steward upgrade status id:steward-abc123

# Check upgrade status for all production stewards
cfg steward upgrade status group:production
```

### Output

```
STEWARD                                VERSION   STATUS     COMPLETED_AT
-------                                -------   ------     ------------
steward-1780659937223058807            v0.5.12   committed  2026-06-09T10:00:00Z
steward-2890769947334169918            v0.5.11   committed  2026-06-08T14:30:00Z
```

## Step 5b: Roll back an upgrade

Use `cfg steward upgrade rollback` to dispatch the steward of an upgrade back to an earlier
version:

```
cfg steward upgrade rollback --upgrade-id <id> [--to-version <ver>]
```

### Flags

| Flag | Required | Description |
|------|----------|-------------|
| `--upgrade-id` | Yes | Upgrade record ID to roll back |
| `--to-version` | No | Target version (default: the version the steward ran before the upgrade) |
| `--url` | No | Controller API URL |

Rollback requires an explicit `--upgrade-id`. There is no selector-based
most-recent rollback — the upgrade record must be identified explicitly to
prevent accidental fleet-wide rollbacks.

### How the target is chosen

When the controller creates an upgrade record, it stores in it the version that the steward
last reported running. Without `--to-version` the rollback targets that version.

`--to-version` is needed when the record holds no version to go back to:

- the controller knew no version of the steward when it created the record, or one that it does
  not store: a version is stored only in the form `vX.Y.Z` or `vX.Y.Z-suffix`, with at most 63
  characters and no `..`;
- the steward already ran the version that the upgrade dispatched;
- the record was written by a controller release that did not store the previous version.

The controller then answers `400 MISSING_VERSION` with a message that names `--to-version`,
creates no record and sends no command.

A target chosen either way must be published and approved for the platform and architecture
of the upgrade; the answer is otherwise `404 BINARY_NOT_FOUND` or `403 NOT_APPROVED`.

An accepted rollback creates a new upgrade record and sends the steward the same command as
an upgrade. By default a steward refuses a target that is not newer than the version it runs.
The rollback does not change that, so this command does not by itself bring a steward back to
an older version.

### Clusters

In a controller cluster the rollback can be sent to any node: it needs only the
upgrade record, which every node reads from the shared database. Without an
upgrade store the request returns `503 UPGRADE_STORE_UNAVAILABLE`.

### Examples

```bash
# Roll back to the version the steward ran before the upgrade
cfg steward upgrade rollback --upgrade-id abc123-upgrade-id

# Roll back to a specific prior version
cfg steward upgrade rollback --upgrade-id abc123-upgrade-id --to-version v0.5.10
```

### Output

The ID of the new upgrade record and the status of the request:

```
Upgrade id: def456-upgrade-id
Status: accepted
```

## Launchers

The launcher (`cfgms-steward-launcher`) is the process the OS service runs; it starts,
swaps and rolls back the steward. It is its own signed artifact kind, `launcher`
([ADR-013 Amendment 1](../architecture/decisions/013-steward-controller-trust-and-distribution.md#amendment-1-2026-12-11-the-launcher-is-its-own-signed-artifact)),
signed, published and approved apart from the steward binary. Publishing or approving a
steward binary never covers a launcher, and the reverse. Both kinds use the same
permissions: `installer:publish:steward` to publish and `installer:approve:steward` (with a
passkey tap) to approve.

### Which launcher a steward runs

Every steward heartbeat carries the launcher that supervises the steward: its version
(empty for launchers that predate version reporting), the SHA-256 of the launcher binary at
its fixed path, and the state and target version of the most recent launcher change on that
steward (`pending`, `committed` or `rolled_back`; empty when no change was ever made or the
steward is not launcher-managed). The steward re-reads the change state on every heartbeat. The controller keeps the last reported change until the steward reports a new state: a heartbeat with an empty state, from an older steward or after a marker read error, does not clear it.
The steward API returns them as `launcher_version`, `launcher_sha256`,
`launcher_change_state` and `launcher_change_version`. `cfg steward status` prints a
`Launcher:` line and, when a change state is present, a `Launcher change:` line such as
`Launcher change:  rolled back (v1.4.0)`. In the web UI, the fleet view has optional
**Launcher** and **Launcher change** columns and the steward drawer shows both values.

The heartbeat also carries the launcher version declared to the steward and whether placing
it failed: `launcher_declared_version` (the `steward.upgrade.desired_launcher_version` in the
last config the steward applied), `launcher_placement_state` and, only with `failed`,
`launcher_placement_error` (the reason, at most 256 bytes). The state is `none` as soon as
the applied config declares no launcher version; `ok` when a launcher convergence run in the
steward process placed the declared version, found it running or found a change pending; and
`failed` when a run found that placing it failed or cannot run on that host. Until a run in
the current steward process has judged the declared version (after the steward starts, which
waits at least 45 s, or after the declaration changes, or while runs are skipped because
another run, a steward binary upgrade or the startup wait is in progress) the steward reports
no placement status, and the controller keeps the last values it stored. Older stewards never
report it. A convergence tick that started before a newer config was applied does not report
or act on the older declaration.

The reason is a fixed phrase; it never carries command output, account names, SIDs or local
paths, which stay in the steward's own warn log:

| Reason | Cause |
|---|---|
| `steward is not launcher-managed` | The steward runs without a launcher. |
| `the declared launcher version is not a valid version` | The declaration is not a semantic version. |
| `no launcher guard can run on this host` | The OS mechanism refused before any download. With `: systemd is not available` (Linux), `: launchd is not available` (macOS) or `: Task Scheduler is not available` (Windows) when the facility is missing, or `: a steward or launcher directory can be changed by another account`. |
| `the controller download address is not configured on this steward`, `the launcher download cannot be prepared on this steward`, `the launcher download from the controller failed`, `the controller answered HTTP <code> to the launcher download`, `launcher <version> not found for <os>/<arch> under any tenant` | The download did not produce a launcher. |
| `the publisher signature of the downloaded launcher did not verify` | The signature check failed. |
| `the launcher could not be placed at the fixed path` | A placement step failed (staging, the copy of the previous launcher, `pending.json`, the move into the fixed path). With `: the launcher fixed path may be empty`, `: the staged launcher does not match the verified SHA-256` or the untrusted-directory detail when that is the cause. |
| `the launcher guard could not be started` | The new launcher was placed but its guard did not start; the previous launcher was put back or the change was left to a guard that may still act. With `: another launcher guard is running and did not take the change`, `: the guard did not report running in time` or the untrusted-directory detail when that is the cause. |
| `downgrade from the running launcher <version> is not authorized (allow_launcher_downgrade is not set)` | The declared version is older than the running launcher (without `<version>` when the placement itself refused it). |
| `the last change to this version rolled back; it is retried after the declaration changes` | The last change to the declared version rolled back; followed by `: ` and the reason the guard recorded, when it recorded one. |
| `cannot read the pending launcher change`, `cannot read the last launcher change result` | A launcher marker cannot be read. |
| `the launcher committed at the fixed path runs as <version>, not the declared version; not placed again` | The committed launcher reports another version. |
| `the launcher placement failed` | Any other error. |

The controller drops a report with an unknown state, blanks a declared version that is not a
semantic version, and removes control and other non-printable characters and invalid UTF-8
from the reason before it stores it. The steward API returns `launcher_declared_version`,
`launcher_placement_state` and `launcher_placement_error`. Every `steward.launcher.*` fleet
attribute (`version`, `sha256`, `change_state`, `change_version`, `declared_version`,
`placement_state`, `placement_error`) is set from these validated heartbeat values; a DNA
fragment the steward publishes with such a key is dropped. `GET /api/v1/stewards/{id}/dna`
includes the same `steward.launcher.*` attributes, from the durable steward record or, for
values the record does not hold, the registry entry of the controller node that answers.
`cfg steward status` prints, after the `Launcher change:` line, `Launcher target:  <version>`
when a declared version is reported and `Launcher error:   placement of <version> failed:
<reason>` when placing it failed. In the web UI, the fleet view has an optional **Launcher
target** column and the steward drawer, which reads `GET /api/v1/stewards/{id}/dna`, shows the
launcher version, the launcher change, the declared version and the placement error.

### Sign a launcher

The launcher signature covers `cfgms-launcher-v1|content_hash|version|platform|arch`. The
prefix keeps the kinds apart: a steward binary signature is refused for a launcher, and a
launcher signature is refused for a steward binary.

```
go run ./scripts/sign-steward-binary --launcher /path/to/cfgms-steward-launcher v0.5.12 linux amd64
```

Key material and output are the same as for a steward binary (Step 1): it writes
`<binary>.sig` and prints the content hash, the message and the signature.

### Publish a launcher

```
cfg installer publish \
  --kind launcher \
  --version v0.5.12 \
  --platform linux \
  --arch amd64 \
  --binary /path/to/cfgms-steward-launcher \
  --signature /path/to/cfgms-steward-launcher.sig
```

The command calls `POST /api/v1/installer/launchers/{version}/{platform}/{arch}`. The
controller verifies the launcher signature for the exact version, platform and arch before
it stores the launcher, and refuses a mismatch with `SIGNATURE_VERIFICATION_FAILED`.
`--force` overwrites an existing launcher at the same coordinates. In the web UI, the
Installer page's **Publish binary** form does the same with **Kind** set to **Launcher**.

A launcher published by the rollout credential is approved at publish, as a steward binary
is ([ADR-036 Amendment 1](../architecture/decisions/036-scoped-automation-grants-and-pre-approved-content.md)).

### Approve a launcher

```
cfg installer approve \
  --kind launcher \
  --version v0.5.12 \
  --platform linux \
  --arch amd64 \
  --binary /path/to/cfgms-steward-launcher
```

The command calls `POST /api/v1/installer/launchers/{version}/{platform}/{arch}/approve`
with `{"sha256": "<hex>"}`. The approval follows the steward binary rules in Step 3: it is
bound to the SHA-256 of the stored bytes, a mismatch is refused with 409 `HASH_MISMATCH`,
a re-publish with different bytes needs a new approval, and the approval is audited
(`launcher.approve`). In the web UI, use the Installer page's **Approve binary** form with
**Kind** set to **Launcher**; the same form approves steward binaries with **Kind** set to
**Steward binary**.

Stewards download an approved launcher from the steward-authenticated route

```
GET /api/v1/public/launchers-authenticated/{version}/{platform}/{arch}?tenant=<namespace>
```

with the same four mTLS conditions as the steward binary route, and shares its download
budgets (one download in flight per steward across both kinds, `steward_binary_download.max_concurrent`
per node). An unapproved launcher returns 404. There is no anonymous launcher route.

### Roll out a launcher

A launcher rollout is a declaration in the controller's config store, not a push:
`steward.upgrade.desired_launcher_version` written on one steward or on one tenant. There is
no per-steward dispatch record. Each steward places the declared launcher itself (see
[How a steward replaces its launcher](#how-a-steward-replaces-its-launcher)) when the config
reaches it and again on each convergence tick until it runs that version.

```
# One steward
cfg steward launcher rollout v0.5.12 --steward steward-abc123

# Every steward under a tenant (declared on the tenant's policy document)
cfg steward launcher rollout v0.5.12 --tenant acme-corp

# What is declared on a steward or tenant (that level only, not the inherited value)
cfg steward launcher show --tenant acme-corp
```

`--json` (or `--output json`) prints the declaration as JSON. In the web UI, use the
**Launcher rollout** section of the Installer page.

The command calls `POST /api/v1/launcher-rollout` with
`{"steward_id": "<id>", "version": "<version>"}` or `{"tenant_id": "<tenant>", "version": "<version>"}`
(exactly one of the two; `400` `INVALID_TARGET` otherwise). `GET /api/v1/launcher-rollout?steward_id=<id>`
or `?tenant_id=<tenant>` reads the declaration stored at that level. The tenant is named by its tenant
ID (for example `acme-corp`), not by a slash-separated path. Every route answers with
`{"data": {"steward_id" or "tenant_id", "version", "allow_downgrade", "declared"}, "timestamp": ...}`.

- The version must be a semantic version of the form the publish route accepts (`400`
  `INVALID_VERSION`). Every platform and arch among the stewards the declaration reaches needs
  a published and approved launcher of that version (`403` `NOT_APPROVED` otherwise; the
  message names the version and the uncovered platform and arch). A steward fetches from its
  own tenant's namespace and then `default`, so each platform and arch is covered when either
  holds an approved launcher. A declaration on one steward reaches that steward. A declaration
  on a tenant reaches every steward in the tenant and in the tenants under it. A steward that
  has not reported its platform and arch is skipped, and so is a deregistered or revoked
  steward, which no declaration reaches. When the declaration reaches no steward
  with a known platform and arch, the version must be approved for at least one platform and
  arch in `default`, or else in the namespace of the tenant and of every tenant with a
  reached steward. An approved steward binary of the same version does not count. If the fleet
  query, the binary store or the approval store is unavailable, or a read fails, the
  declaration is refused with `503` and nothing is stored.
- A rollout sets the launcher's downgrade authorization off (`allow_launcher_downgrade:
  false`): a steward that runs a newer launcher keeps it.
- Every other field stored at that level is kept; the steward binary's own `allow_downgrade`
  and `desired_version` are never changed.
- **Who may do it:** `installer:dispatch:steward`, inside the caller's tenant scope (an
  out-of-scope steward is `404`, an out-of-scope tenant `403` `CROSS_TENANT`). A person needs a
  Strong session and confirms each rollout with a passkey tap; an API key that holds the
  permission needs no tap. Reading a declaration needs `installer:read`. The rollout credential
  ([Test cell deploy agent](../operations/test-cell-deploy-agent.md)) may start a launcher
  rollout only while the cell's unattended-rollouts setting is on; otherwise it is refused with
  `403` `UNATTENDED_ROLLOUTS_DISABLED` and the refusal is audited.
- **Only through these routes:** the general config write (`PUT /api/v1/stewards/{id}/config`)
  keeps a stored declaration and refuses to set or change one (`403`
  `LAUNCHER_DECLARATION_MANAGED`); deleting a steward's config document is refused while it
  declares a launcher, and a role fragment cannot declare one. Git sync carries a stored
  declaration into each document it imports and refuses a repository document that sets or
  changes one (the scope's sync status reports the refused file, whose stored content is
  kept and which is imported again with the next commit after the declaration has changed,
  for example after a halt); a file removed from the repository leaves a document holding
  only the declaration.
- **When it arrives:** every write that changes the declaration is delivered the way a
  per-steward config update is: a `sync_config` delivery record and an immediate sync trigger.
  A write on one steward goes to that steward before the response. A write on a tenant
  records a delivery for every registered steward in that tenant or any tenant under it,
  except stewards that are deregistered, revoked, quarantined or tampered, and sends them in
  the background. The delivery stays `pending` until the steward reports that it fetched and
  ran its configuration, and is then `acknowledged` (the placement itself is reported
  separately, see [Follow a launcher rollout](#follow-a-launcher-rollout)). So a steward that has no connection
  or is `lost`, whose connection went silent before the controller noticed, or that is not
  reached before a controller shutdown gets the config sync when it connects again, without
  a restart. `GET /api/v1/stewards/{id}/pending-deliveries` lists what is still open. A failed
  delivery is logged and never undoes the stored declaration.
- **Repeating a write is a no-op:** declaring the version a level already declares (with the
  same downgrade setting), or halting a level with no declaration, stores, audits and
  delivers nothing, and still answers `200`.
- Audited as `launcher_rollout_started` with the target, the version and the principal, and
  written as the marker `marker_launcher_rollout_started`.

### Halt a launcher rollout

```
cfg steward launcher halt --steward steward-abc123
cfg steward launcher halt --tenant acme-corp
```

The command calls `POST /api/v1/launcher-rollout/halt` with `{"steward_id": "<id>"}` or
`{"tenant_id": "<tenant>"}`. It removes the launcher declaration (the version and the downgrade
authorization) stored at that level; every other field is kept, and the stewards under that
level get a config sync. From then on they no longer place the removed version: a connected
steward at once, one that is offline, or whose connection had gone silent, when it reconnects. This holds also for a steward whose only
configuration was the declaration: the controller answers it "no configuration" and the steward
stops enforcing the configuration it had. A change a steward already placed (its guard is
running) finishes or rolls back as usual. Halt does not revert anything: stewards keep the
launcher they run, and a steward still under a declaration at another level (a parent tenant, or
the steward's own document when a tenant is halted) keeps converging to that one. Halting a level
that declares nothing answers `200` and writes nothing.

Halt needs `installer:dispatch:steward` and no passkey tap, so it stays fast during an
incident; the rollout credential may halt whether or not unattended rollouts are on. Audited as
`launcher_rollout_halted` with the removed version (marker `marker_launcher_rollout_halted`).

### Roll back a launcher

```
cfg steward launcher rollback v0.5.11 --steward steward-abc123
cfg steward launcher rollback v0.5.11 --tenant acme-corp
```

The command calls `POST /api/v1/launcher-rollout/rollback` with the same body as a rollout. A
rollback must go back: the level must already declare a launcher and the version must be older
(by semantic version precedence) than the declared one. Otherwise it is refused with `409`
(`NO_LAUNCHER_DECLARATION` or `ROLLBACK_NOT_OLDER`) and nothing is stored; a newer or equal
version is a rollout, with its passkey tap and unattended-rollouts gate. A rollback may name
any approved version older than the declared one, not only the version declared before it, and
stewards that had not yet moved to the declared version move to the rollback version too. A
rollback declares the version and authorizes the downgrade with the launcher's own setting,
`allow_launcher_downgrade: true`; the steward binary's `allow_downgrade` is never set. The same
approved-launcher check applies, with the same platform and arch coverage (`403` `NOT_APPROVED`). Rollback needs
`installer:dispatch:steward` and no passkey tap, and the rollout credential may roll back
whether or not unattended rollouts are on. A later rollout at the same level turns the
downgrade authorization off again. Audited as `launcher_rolled_back` with the
new `version`, the `previous_version` and `allow_launcher_downgrade: true` (marker
`marker_launcher_rolled_back`).

### Follow a launcher rollout

Progress is what each steward reports (see [Which launcher a steward runs](#which-launcher-a-steward-runs)):
`cfg steward status <id>` prints the `Launcher:` and `Launcher change:` lines, and the web fleet
view has the **Launcher** and **Launcher change** columns. A steward that places the declared
launcher shows `Launcher change:  pending (<version>)` and then `committed`, or `rolled back`
when the new launcher did not come up and the guard put the previous one back. A steward that
cannot place the declared launcher shows `Launcher target:  <version>` with a `Launcher error:`
line naming the reason (the **Launcher target** column and the steward drawer in the web UI);
it reports the failure once a convergence run for that declaration has judged it, which is no
earlier than the 45 s the steward waits after it starts (see below). Until then the steward
reports no placement status and the previous values stay.

### How a steward replaces its launcher

A steward acts on the launcher version its config declares in
`steward.upgrade.desired_launcher_version`. The controller reads the declaration from the
steward's own document and its tenants' policy documents in the controller's config store,
which only the launcher rollout routes write; the most specific declaring level wins. Values
in git-sourced documents, cluster-policies documents and role fragments are ignored. It checks the
declaration when config arrives and on each convergence tick, so a steward that was offline
converges when it is back. A steward places a declared launcher only after its own process
has run past the launcher's startup window (30 s) plus a 15 s margin: placing restarts the
service, and the launcher rolls back a steward stopped inside that window unless its version
is already known-good, so a steward version that has just started (for example right after a
steward binary upgrade) is never rolled back by the restart. Config that arrives earlier is
acted on once that time has passed; a tick before it does nothing. When the steward is
launcher-managed and its running launcher is not the declared version, it downloads that
launcher from the steward-authenticated route, verifies its signature and places it. A declared version older than the running launcher is
placed only when the same config level also sets `steward.upgrade.allow_launcher_downgrade:
true`; the steward binary's `allow_downgrade` does not apply to launchers. A steward whose
launcher predates version reporting has no running launcher version to compare, so it places
any approved declared version without downgrade authorization; the launcher its first
committed change places reports its version.

The steward does nothing while a launcher change is pending or while a steward binary
download, swap or the restart after a swap is in progress; a steward binary upgrade likewise
does not start while a launcher placement runs or a launcher change is pending, and is tried
again on the next tick (a pushed binary is refused with an error). The steward does not place
the declared version again when its last change committed that version and those bytes are
still at the fixed path, even if the running launcher reports another version or none. It
does not retry a version whose last change rolled back until it has seen the declaration
change (to another version, or to none) and name that version again. To retry the same
version on a steward where it rolled back, halt the rollout and roll it out again. A failed
download or placement is logged and tried again on the next tick. Each of these refusals and
failures is reported in the steward's heartbeat as the placement error (see [Which launcher a
steward runs](#which-launcher-a-steward-runs)); a wait for a steward binary upgrade, for
another run or for the startup window is not, and a pending change reports `ok`.

A steward places a new launcher itself; nothing is asked of the running launcher. The files
live under the launcher root (`/opt/cfgms` on Linux and macOS, `C:\Program Files\CFGMS` on
Windows):

| Path | Content |
|------|---------|
| `launchers/<version>/` | the verified launcher being placed |
| `launchers/previous/` | a copy of the launcher that ran before the change |
| `launchers/pending.json` | the change in progress (target version, SHA-256 of both launchers) |
| `launchers/commit.json` | written by the new launcher once the steward under it stayed up past the startup window |
| `launchers/result.json` | how the last change ended: `committed` or `rolled_back` |
| `launchers/guard.log` | the guard runs' log, appended with a header line per run once the guard holds `guard.lock` and the directories passed the trust check (also written to the guard's stderr) |

On Linux and macOS the steward refuses to place a launcher, or to start a guard, when the
launcher root, `versions/`, `launchers/` or `launchers/previous/` is not a directory owned by
root, or is writable by group or other; the guard makes the same check before it acts. The
steward also refuses (as an untrusted directory) a guard executable that is a symlink, is not
owned by root or is writable by group or other, or any directory from `versions/` down to it
that is: before it places a launcher or starts a guard, so such a host writes no
`pending.json` and keeps its running launcher, and again right before it writes the guard's
systemd unit or LaunchDaemon plist.

On Windows the same four directories must be plain directories (no reparse point) owned by
SYSTEM or BUILTIN\Administrators. The launcher root and `versions\` may grant read access to
anyone (as `C:\Program Files` does) but write access only to SYSTEM, Administrators,
TrustedInstaller and CREATOR OWNER. `launchers\` and `launchers\previous\` are private: the
steward gives both owner Administrators and a protected ACL that grants full control to SYSTEM
and Administrators only, which everything below them inherits (`guard.lock`, the markers,
`guard-task.xml`, `guard.log`). Any grant there to another account, read included, is
refused, so no standard user can hold `guard.lock` open. Before it places a launcher (before it
writes `launchers\pending.json`), and again before it writes or registers the guard task, the
steward also refuses (as an untrusted directory) a guard executable that is not a plain file
owned by SYSTEM or BUILTIN\Administrators or that grants write access to anyone but SYSTEM,
Administrators, TrustedInstaller and CREATOR OWNER, or any directory from `versions\` down to
it that fails the check for `versions\`. The MSI installs as SYSTEM. A `cfgms-steward install`
run by an account that owns what it creates (the built-in Administrator, or an administrator
with UAC off) would leave the launcher root, `versions\` and the staged steward owned by that
account, so after staging the install hands them to Administrators with a protected ACL: full
control for SYSTEM and Administrators, read and execute for Users.

The steward writes `launchers/pending.json` first. Then it moves the new launcher to the fixed
path (`/usr/local/bin/cfgms-launcher`, or `C:\Program Files\CFGMS\cfgms-steward-launcher.exe`)
by a rename on the same volume, after a last SHA-256 check. If the steward stops between the
two, the change stays pending, and the guard the steward starts at its next start finishes it.
A guard then finishes the change from outside the steward service, so it survives the service
restart: the steward binary from its versioned path, run as
`cfgms-steward launcher-guard` with no other argument. The guard restarts the service and
waits up to 3 minutes for a commit marker that carries the new launcher's SHA-256. When the
marker comes, the change is committed. When it does not, the guard puts
`launchers/previous/` back at the fixed path and restarts the service again, so the steward
returns under the launcher that worked before.

Only one guard runs per change. A steward that starts while a change is pending starts a
guard again, as does the guard's registration at boot. Such a re-spawned
guard does not restart the service and waits up to 10 minutes from its own start, longer than
the first guard, because a booting host may take a while to start the service and bring the
steward up.

The guard's registration stays while the change is pending and starts the guard again at
boot, so a reboot during the change, or a lost guard, does not leave a new launcher that cannot
start in place: the guard comes back and restores the previous one. A
guard that starts, also at boot, with no `launchers/pending.json` removes its registration and
exits; a guard that commits or rolls back the change removes it as its last step. When a
placement created `launchers/` while such a guard was removing its registration, the guard
does not act on that change, because it no longer has a registration that would bring it back
after a reboot: it exits successfully without taking `guard.lock`, and the placement starts a
registered guard (below). A guard whose change stays pending (for example because the restore
failed) keeps its registration. Whichever way guards are started, only the one holding
`guard.lock` acts. When the steward places a launcher while an earlier guard still runs, it
waits up to 30 seconds (90 seconds on macOS, where launchd may hold a guard job back for its
60-second `ThrottleInterval` while no guard holds `guard.lock`): when that guard records that
it restarted the service for the new change, the change is left to it; when `guard.lock` is
free, the steward starts the guard again, which registers it, and keeps polling while the OS
still reports a guard running. A steward that starts with a change pending and finds a guard
running waits the same way, and starts the guard again once `guard.lock` is free.

The steward puts the previous launcher back after a guard did not start only while it holds
`guard.lock` itself, so no guard can act on the change at the same time; holding it, it reads
`pending.json` again and leaves a change that a guard took meanwhile to that guard. When a guard
holds `guard.lock`, the steward does not restore: it leaves the change pending, with the new
launcher and `launchers/previous/` in place, for that registered guard to commit or roll back,
and reports the placement as failed. A guard that finds `pending.json` withdrawn or replaced
before it records its restart writes nothing and restarts nothing. The registration's name and
path are fixed, so endpoint security tools can allow them.

On Linux the guard runs as the systemd unit `cfgms-launcher-guard.service`, defined by the unit
file `/etc/systemd/system/cfgms-launcher-guard.service` (root-owned, mode 0644, written from a
fixed template whose only variable is the steward binary's versioned path in `ExecStart`). When
a guard holds `guard.lock` or the unit is active, activating or deactivating, the steward
writes nothing and leaves the change to that guard. Otherwise it writes the unit file, runs `systemctl daemon-reload`, `systemctl enable` (for
`multi-user.target`), `systemctl reset-failed` (so an earlier start limit does not block the
new guard) and `systemctl start`. The unit is ordered after `cfgms-steward.service` and has
`Restart=on-failure` with `RestartSec=10`, so systemd starts a guard that failed again; a guard
that ends the change exits 0 and is not restarted. A failure that a restart cannot fix does not
loop: the unit is skipped when the steward binary is no longer executable
(`ConditionFileIsExecutable`), a guard that cannot read `pending.json`, finds the launcher
directories untrusted or cannot open `guard.lock` exits with status 78, which
`RestartPreventExitStatus` excludes from restarts, and a start limit of 10 starts in 600 seconds
ends any other quick crash loop. The registration stays in these cases, so the guard tries
again at the next boot or steward start. Removing the registration runs
`systemctl disable`, deletes the unit file and runs `systemctl daemon-reload`. The steward then
waits up to 30 seconds for the guard to take `guard.lock` (or record that it restarted the
service); when it does not, the steward stops the unit, removes its registration, puts the
previous launcher back and ends the change. When the unit cannot be stopped or its registration
cannot be removed, a guard may still run, so the steward leaves the change pending, with the new
launcher and `launchers/previous/` in place, for that guard (or the one its registration or the
next steward start brings back) to finish. A
Linux steward runs `systemctl` only from `/usr/bin/systemctl` or, when that does not exist,
`/bin/systemctl`, never through `PATH`; without `systemctl` at one of these paths, or without
`/etc/systemd/system`, it refuses to place a launcher. `cfgms-steward install` and `uninstall` stop the steward service, then stop the guard
unit, remove its registration and reset its failed state, stop the steward service again (the
guard may have restarted it) and only then cancel the change, so `pending.json` keeps a running
steward from placing a launcher until the service is down for good. When a step fails during an
install, the steward service is started again if it was active, activating (a steward that
crash-loops) or reloading, or a change was pending.

On Windows the guard runs as the scheduled task `\CFGMS\LauncherGuard` as SYSTEM. The
steward writes the task definition to `launchers\guard-task.xml`, registers it with
`schtasks.exe` from the Windows system directory (`/Create /XML`), reads the registration back
to check that it runs the guard as SYSTEM, and starts it with `/Run`. A registration that
already reads back as the guard of the same steward executable is kept and only run again,
and not even that while Task Scheduler runs the guard already, for example one it started at
boot that has not taken `launchers\guard.lock` yet. `/Run` is used without `/I`, so the task's
instance policy also keeps a run that races such a start from starting a second guard. Any other
registration is deleted and created again, but never while Task Scheduler runs it: the steward
then waits up to 15 seconds for that guard to take `guard.lock` and leaves it running, as a
guard that is already running. Starting a guard never ends a running guard task. The task has
one trigger, a boot trigger, so Task Scheduler also starts the guard at boot while the task is
registered. It runs on battery power, never starts a second instance, is ended after 30 minutes and has no restart-on-failure setting, so Task
Scheduler never starts a guard again because it failed: a guard that exits with status 78
(the failures a restart cannot fix, as on Linux) or 1 runs again only at the next boot or
steward start. The read-back must show exactly one principal (SYSTEM), one Exec action of
exactly the guard, exactly one enabled boot trigger and no other trigger, the instance policy
that ignores a new start while an instance runs (`IgnoreNew`, also when the export leaves it
out as the default), no restart-on-failure setting and the task's security descriptor, which
lets only SYSTEM and Administrators read or change the task; otherwise the steward deletes the
task. Task Scheduler starts the
guard outside the steward service's job object, so it lives through the service stop. The
steward then waits up to 30 seconds for the guard to take `launchers\guard.lock` (or record
that it restarted the service); when it does not, the steward ends the task (`/End`), deletes
it, puts the previous launcher back and ends the change. When the task cannot be ended or
deleted, a guard may still run, so the steward leaves the change pending for it, as on Linux. A guard is running only while it
holds `guard.lock`. The task's state, read through the Task Scheduler API rather than from
localized `schtasks` output, only keeps the steward from replacing a registration that Task
Scheduler runs. Removing the registration deletes
`launchers\guard-task.xml` and then the task (`schtasks /Delete /F`, never `/End`); the guard
does it as its last step, after the change's result is recorded, because Task Scheduler may end
the running instance of a task that is deleted.

Windows does not let a running executable be overwritten, but it can be renamed: the running
launcher is first renamed into `launchers\aside\`, then the new one is renamed into the fixed
path, so the service's binary path never changes. Each rename is retried for up to 20 seconds
while another process holds the file. If the new launcher cannot be moved in and the old one
cannot be moved back either, the steward copies `launchers\previous\` to the fixed path; if
that fails too, the change stays pending and the steward starts a guard, whose rollback
retries the restore and restarts the service. Files in `launchers\aside\` that
no process runs any more are deleted at the next placement. The guard restarts the
`CFGMSSteward` service through the service control manager. `cfgms-steward install` stops the
steward service, then ends the guard task and removes its registration, stops the service again
(a guard may have started it in between) and only then cancels the change; when the install
fails after the service was stopped, the service is started again, once, if it ran before or a
change was pending (its guard may have stopped the service in the middle of a restart), also
when the install hands a change it could not cancel to its guard again (see below): the service
is started before that guard. `cfgms-steward uninstall` stops and deletes the steward service, then ends the
guard task, removes its registration and cancels the change.

On macOS the guard runs as the LaunchDaemon `com.cfgms.launcher-guard`. Its job file is
written to `/Library/LaunchDaemons/com.cfgms.launcher-guard.plist` (root:wheel, mode 0644)
with `RunAtLoad`, `KeepAlive` `SuccessfulExit` false and a `ThrottleInterval` of 60 seconds, and
loaded with `launchctl bootstrap system`, so launchd also starts the guard at boot while the file
is there and starts it again, at most once a minute, when it exits unsuccessfully. launchd has no
equivalent of `RestartPreventExitStatus=`, so on macOS a failure that a restart cannot fix exits
0 instead of 78: launchd leaves the guard alone and its registration stays for the next boot. A finished guard job that is still
loaded is booted out before the next one is loaded, and the steward waits up to 10 seconds
until `launchctl print` reports the job as not loaded; a bootstrap that fails with status 5
(the label still going away) is tried up to 4 times, half a second apart. Removing the registration deletes the plist
(and `launchers/guard.plist`, where earlier stewards wrote it) and then runs
`launchctl bootout system/com.cfgms.launcher-guard` as the last step, which also ends the
guard that runs it. When the guard does not start, the steward removes the registration before
it puts the previous launcher back; when that removal fails, it leaves the change pending for
the guard, as on Linux. The guard restarts the steward with
`launchctl kickstart -k system/com.cfgms.steward`. `cfgms-steward install` and `uninstall`
remove the registration and wait, up to 10 seconds, until the job is no longer loaded. Renaming over a running executable is allowed on macOS, as on Linux.

On every OS, `cfgms-steward install` and `uninstall` cancel a pending change only after the
guard is stopped and its registration removed: they put `launchers/previous/` back at the fixed
path, after checking its SHA-256 against `pending.json`, and then remove `pending.json`, so an
install that fails afterwards and starts the service again never starts it on a launcher that
was not committed. Like the guard, they first refuse a launcher root that fails the directory
check above, because an account that could write it could forge `pending.json` and
`launchers/previous/` together; then `pending.json` stays and the install or uninstall fails.

On every OS a missing or changed `launchers/previous/` does not block either, because install
and uninstall are the repair path. Only a missing `launchers/previous/` or one whose SHA-256 is
not the recorded one counts as broken; any other failure to put it back (for example an I/O
error next to the fixed path) keeps `pending.json` and fails the install or uninstall, so a
change that the previous launcher could still end is never dropped. An install goes on with the
change still pending, writes its own launcher to the fixed path, and removes `pending.json` only
after that write succeeded. When the install fails before that write, it starts the steward
service again and then starts the guard again for the change (running
`<root>/versions/<current>/cfgms-steward launcher-guard`, `cfgms-steward.exe` on Windows,
`<current>` read from `state.json`), which watches that service and commits or rolls back. The
install starts the service itself because the guard may not: a guard that finds the change's
restart already recorded restarts nothing, and on macOS the install has unloaded the steward
job. A guard that cannot be started is reported with the install's error. When a step after the
launcher write fails (removing `pending.json`, staging the steward), the service is started
again too, as for the steps before the write. An uninstall drops the change (removes
`pending.json`) and goes on.

`cfgms-steward uninstall --purge` removes the `launchers/` directory with the rest of the
launcher root. On a Linux or macOS host that also runs a controller it removes only the
launcher's own files there (`versions/`, `launchers/`, `state.json` and the other state files)
and then the root when nothing else is in it. On Windows it always removes only these files and
keeps the root.

## Removal job: names for allowlisting

A steward that accepts `steward.remove` starts a job that the OS runs outside the steward
service. The [steward operating model](../architecture/steward-operating-model.md#remote-removal-stewardremove)
describes the flow; this section lists what endpoint security tools see.

| | Linux | macOS | Windows |
|---|---|---|---|
| Registration | unit `cfgms-agent-removal.service` | LaunchDaemon `com.cfgms.agent-removal` | scheduled task `\CFGMS-AgentRemoval` (at the task root) |
| Registration file | `/etc/systemd/system/cfgms-agent-removal.service` and its link in `multi-user.target.wants/` | `/Library/LaunchDaemons/com.cfgms.agent-removal.plist` | `task.xml` in the job folder, registered with `schtasks.exe` |
| Folder | `/opt/cfgms-removal` | `/opt/cfgms-removal` | `C:\Program Files\CFGMS-Removal` |
| Program and argument | `/opt/cfgms-removal/cfgms-steward agent-removal` | `/opt/cfgms-removal/cfgms-steward agent-removal` | `C:\Program Files\CFGMS-Removal\cfgms-steward.exe agent-removal` |
| Account | root | root | SYSTEM |

The program takes no flags and no other argument. It is a byte-identical copy of the steward that
started the job (the steward compares the SHA-256 of what it wrote with what it read), so a rule
for the steward's hash or publisher signature covers it. Only root, or SYSTEM and
Administrators, can write to the folder.

Files in the folder: the program, `removal.json` (the state of the removal: execution id,
controller address, identity folder, steward ID, installer CA path, attempts, outcome, and the
reason and leftovers of the last recorded failure; no secret), `removal.json.tmp-*`
while it is rewritten, `go`, `job.lock` and, on Windows, `task.xml`. A unit file or plist is
written through a temp file whose name starts with `.cfgms-agent-removal-`.

The job reads its folder, the steward's identity file and certificate store, on an
install-pinned steward the installer CA file, and what `uninstall --purge --all` reads to find
what to remove. It removes what that command removes, and its own registration and folder. Its
one network call is an HTTPS `POST` to `/api/v1/public/steward-removal-report` on the
controller, with the steward's client certificate (TLS 1.3).

Lifetime:

- The job is registered when the removal starts and also starts at boot while it is registered.
- Linux: `Restart=on-failure` after 10 seconds, at most 10 starts in 600 seconds, ordered after
  `cfgms-steward.service`; exit status 78 is not restarted.
- macOS: `RunAtLoad`, restarted after an unsuccessful exit, no sooner than 60 seconds later.
  The job exits with status 0 on every error that starting it again cannot fix, among them a
  marker that cannot be read or saved, a lock that cannot be taken and a registration that
  cannot be removed.
- Windows: one boot trigger, a time limit of 2 hours (`PT2H`), no restart on failure, one
  instance at a time, readable and changeable only by SYSTEM and Administrators.
- A removal that fails after the steward service is removed, and an identity that cannot be
  removed, keep the job registered: it runs again at the next boot. The first 10 starts may
  remove something; a later one removes nothing of the agent and removes the job.
- Within one run it waits: up to 1 minute for `go`, 30 seconds between tries of the removal,
  5 seconds between tries of the identity, and up to 1 hour while it sends the `finished`
  report, which it does at most once in a run (10 minutes for a `failed` one).
- When the job ends, it removes its registration and folder. On Windows the running program
  cannot be deleted: the job deletes its state files and removes the task last. After a finished
  removal it schedules the program, `job.lock` and the folder for deletion at the next restart.
  After a failed one the program stays until a later removal replaces it or
  `uninstall --purge --all` is run.

`cfgms-steward uninstall --purge --all` removes the job's registration, folder and temp files,
and refuses, changing nothing, while a job runs. On Windows it does not run from the job's
folder. `cfgms-steward install` also refuses while a job runs, and otherwise removes the job's
registration and folder before it installs. `uninstall` and `uninstall --purge` do not touch
them.

## Upgrade state machine

Each steward tracks upgrade state independently:

| State | Description |
|-------|-------------|
| `dispatched` | Upgrade command sent to steward; awaiting acknowledgement |
| `committed` | Steward successfully upgraded and running new version |
| `failed` | Upgrade failed; steward is on the previous version |
| `rolled_back` | Upgrade was explicitly rolled back |

Terminal states are `committed`, `failed`, and `rolled_back`. The `--wait` flag
polls until all stewards reach a terminal state.
