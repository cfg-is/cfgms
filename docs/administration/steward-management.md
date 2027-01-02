# Steward Management

Operational reference for managing registered stewards from the `cfg` CLI.

---

## cfg steward move

Move a steward to a different tenant.

```
cfg steward move <steward-id> --to-tenant <tenant-path>
```

**Flags**

| Flag | Description |
|------|-------------|
| `--to-tenant` | Destination tenant path (required). Accepts flat IDs (`corp`) or slash-separated hierarchical paths (`msp-a/client-1`). |
| `--url` | Controller base URL. Falls back to `CFGMS_API_URL`. |
| `--bundle` | Path to admin mTLS bundle. Falls back to `CFGMS_ADMIN_BUNDLE`. |
| `--tls-insecure` | Skip TLS verification (development only). |

**Authentication**

`cfg steward move` requires AssuranceStrong (admin mTLS cert, ADR-021). The CLI resolves the
controller session per ADR-014. `cfg` itself never sends an API key — a direct REST caller
presenting one is rejected with 403 (Machine assurance is insufficient).

`cfg` takes the controller CA from the sign-in: the admin bundle; the saved session
(`cfg connect` / `cfg login`) when neither a URL nor a bundle is named; or the
authenticator record with `--authenticator`. `cfg connect` saves the bundle's CA with
the session. A `cfg login` session holds no CA and is checked against the system trust
store.

**Authorization**

| Admin type | Rule |
|------------|------|
| Unscoped (root) admin — `TenantID=""` | Always permitted. The move is fully audited as a privileged cross-tenant action. |
| Scoped admin | Permitted only if the caller's scope is an ancestor of (or equal to) **both** the source and destination tenant, using the anchored-prefix form (`t == scope \|\| strings.HasPrefix(t, scope+"/")`). |

A scoped admin with insufficient scope on either side is denied with HTTP 403.
Every denied move is emitted as a Critical-severity security audit event.

**Source status restrictions**

Moves are accepted from the following statuses: `registered`, `active`, `lost`,
`archived`, `dormant`, `deregistered`. Revoked stewards cannot be moved — accepting
a move would silently re-admit a revoked device into a new tenant without going through
the registration-refresh approval flow.

**Destination tenant requirements**

The destination tenant must exist and have status `active`.

**Identity-continuity guarantee**

A steward's cryptographic identity (device key, certificate) is **not** reissued on
move. The steward retains its existing mTLS credential and steward ID across tenants.

However, the trust context changes **immediately and completely** to the destination
tenant:

- The steward is subject to the **destination** tenant's refresh policy. The source
  tenant's refresh schedule is no longer applied.
- After a successful move the refresh requests of the device in the source tenant, waiting or
  approved, are set to `expired`. They stay when another steward of that tenant that is not
  decommissioned is on the same device.
- Module trust and publisher trust are resolved from the **destination** tenant's
  configuration. No trust decision from the source tenant is carried over.
- Nothing keys trust on an `(old-tenant, device-key)` tuple. The old-tenant context
  is fully discarded once the move completes.

This means operators should verify that the destination tenant's `module_trust.mode`
and trusted publisher set are correct before moving production stewards.

**Audit trail**

Every move attempt — success or denial — produces an audit record containing:

- Source and destination tenant paths
- Admin identity (certificate CN, serial, and fingerprint)
- Source IP and request ID
- Before → after `tenant_id` diff
- Outcome (`success` / `denied`) and severity (`high` for success, `critical` for denial)

**Examples**

```sh
# Move steward-abc to dest-tenant (uses admin bundle from CFGMS_ADMIN_BUNDLE)
cfg steward move steward-abc --to-tenant dest-tenant

# Move with an explicit controller URL
cfg steward move steward-abc --to-tenant msp-a/client-1 --url https://controller.example.com
```

**Web console**

Move is available from the per-row action menu (kebab → Move to tenant) and the bulk selection bar.
Both paths use the browser session and require AssuranceStrong (ADR-021 §S3). If the current
session is below Strong, the web client triggers an elevation step-up ceremony before the request
is issued — no explicit step-up button is needed.

Bulk move fans out one `POST /api/v1/stewards/:id/move` call per selected steward. Each call is
individually authorized and audited server-side; there is no batch endpoint that would bypass
per-steward tenant scoping. Per-item success and failure are reported inline.

---

## Steward Decommission

Permanently decommission (tombstone) a steward. The steward's durable record is tombstoned,
its in-memory status is set to `deregistered`, and its active QUIC/gRPC session is dropped.
Its waiting and approved refresh requests are set to `expired`. To enroll the
device again, see
[Decommissioned stewards](../deployment/steward-refresh-management.md#decommissioned-stewards).

**Decommission does not remove software from the device.** It is meant for a device that is gone. On
a device that still runs, the agent stays installed with its private key and identity and can go on
applying the configuration it received last, until it restarts. It keeps trying to connect and is
refused, so no command from the controller reaches it. When you want the agent off the device,
[remove it there](#remove-the-agent-from-a-device-by-hand) first, then decommission the steward.

**Authentication and authorization**

Decommission requires AssuranceStrong (ADR-021). The caller must have `steward:decommission`
permission on the steward's tenant.

**Audit trail**

Every decommission produces an audit record with severity `high`, containing the steward ID,
admin identity, source IP, and request ID.

**Web console**

Decommission is available from the per-row action menu (kebab → Decommission) and the bulk
selection bar (Decommission selected → Confirm decommission). Both paths require
AssuranceStrong; the step-up elevation ceremony fires automatically if the current session
is below Strong.

Bulk decommission fans out one `DELETE /api/v1/stewards/:id` call per selected steward. Each
call is individually authorized and audited server-side; no batch endpoint is used. Per-item
success and failure are reported inline.

---

## Remove the agent from a device by hand

Run on the device, elevated (root on Linux and macOS, Administrator on Windows):

| Command | What it removes |
|---|---|
| `cfgms-steward uninstall` | The service. A later install can register again with the registration token file, which stays. |
| `cfgms-steward uninstall --purge` | The service, the installed launcher and steward, and the registration token file. |
| `cfgms-steward uninstall --purge --all` | All of that, and the rest of the agent: module and staging folders, the certificates, device key and secrets, the controller CA file, the local logs, the `cfgms` service account (Linux), the event log source and the installer product (Windows), and the installer receipt (macOS). |

On Windows, run `--all` from a copy of `cfgms-steward.exe` outside `C:\Program Files\CFGMS`: the
command refuses to run from the folder it deletes.

`--all` deletes the device's identity last, and only when every step before it succeeded. When a
step fails, the command names the step or what is left, and exits with an error. Remove the cause and run it
again; when the installed binaries are gone by then, run it from another copy of the binary. The
device must enroll again before CFGMS can manage it. The controller keeps the steward's record until
you [decommission](#steward-decommission) it.

Besides a step that fails, the command stops for these reasons:

- **A CFGMS folder is a link** to another place, for example `/var/lib/cfgms`. The command removes
  nothing behind a link. It checks this before it stops the service, so nothing has changed. Remove
  the steward's files there by hand, then the link, then run the command again.
- **The `acme` module issued certificates into the steward's state folder.** Services of the device
  may read them there. The default folder is `/var/lib/cfgms/certs/acme/certificates` (Linux) and
  `Library/Application Support/cfgms/certs/acme/certificates` below the steward's home (macOS). On
  Windows this concerns only a folder that `cert_store_path` names: by default the certificates are
  in the Windows certificate store, where they stay, and the module's own copies go. The command checks this before it stops the service, so
  nothing has changed. Move the certificates that are in use to another folder, delete that folder,
  then run the command again. After the removal nothing renews them.
- **Another steward process still runs with administrator rights** 30 seconds after the service was
  removed, for example one that was started by hand. The command names its process ID.

It goes on, and prints a line that starts with `Left on the device:`, when:

- something cannot be removed from a folder where local users can put or hold files (`/tmp`,
  `C:\Windows\Temp`, the staging folders of scripts that run as the logged-in user);
- a program file on Windows is in use. Windows deletes it at the next restart of the device.
  Restart the device before you install CFGMS on it again.

These stay on the device after `--all`:

- What modules configured on the device: files, packages, users, firewall rules, installed scripts
  and trusted certificates are the managed state of the device, not a part of the agent.
- Records in the operating system's own logs (the systemd journal, the Windows Event Log, the
  macOS unified log).
- On Linux and macOS, files in `/etc/cfgms` that the installer did not create, such as a
  `steward.cfg` that an administrator wrote. `%ProgramData%\cfgms` (Windows) and
  `/Library/Application Support/cfgms` (macOS) go with everything in them, except
  `%ProgramData%\cfgms\admin.bundle.yaml`, which belongs to the `cfg` command line tool.
- On macOS, the state of a steward that was started by hand under the home of a user other than the
  one who runs the command.
- The seed disk or image of a Hyper-V machine that is being set up at that moment, next to the
  machine's disk. It holds a registration token until the setup ends.
- A device key in a TPM or Secure Enclave that the operating system cannot open at that moment. The
  key cannot be read out of that hardware.
- A `cfgms` account whose user ID is not in the system range (1 to 999). The command prints that it
  leaves it.
- The `cfg` command line tool and its files.

**On a device that also runs a controller,** `--all` removes only the steward's own files. The
folders both use go only when nothing else is in them. The `cfgms` account and the logs in
`/var/log/cfgms` or `%ProgramData%\cfgms\logs` stay.

---

## cfg steward clones list / rotate-credentials / move-identity

Operator actions for a steward identity that appears on two machines (ADR-034 §5).
See the [identity clone runbook](../runbooks/steward-identity-clone.md) for when to use each.

```
cfg steward clones list [--format table|json]
cfg steward rotate-credentials <steward-id> [--yes]
cfg steward move-identity <steward-id> --to <pending-id> [--yes]
```

| Flag | Applies to | Description |
|------|-----------|-------------|
| `--format` | `clones list` | `table` (default; columns STEWARD, DETECTED, LAST SEEN, EXISTING PEER, OTHER PEER, QUEUED COPY, HOSTNAME) or `json`. |
| `--to` | `move-identity` | Pending registration ID of the queued copy that becomes the steward (required). |
| `--yes`, `-y` | `rotate-credentials`, `move-identity` | Skip the confirmation prompt. Without it a non-interactive run is refused. |
| `--url`, `--tls-insecure`, `--server-name` | all | Controller connection, as for the other `cfg steward` verbs. |

`rotate-credentials` and `move-identity` require AssuranceStrong (permissions
`steward:rotate-credentials` and `steward:move-identity`); `clones list` needs `steward:read`.
They take a steward ID, not a selector.

### Console row actions

The fleet table's row menu (the kebab at the end of each steward row) offers the same
operations as the `cfg` commands above:

- **Rotate credentials** — a confirm step names the steward; nothing is sent until you
  choose **Confirm** (**Cancel** backs out). Requires AssuranceStrong
  (`steward:rotate-credentials`), so the console prompts for your passkey when needed.
- **Move identity** — lists the queued copies of this steward from the identity-clone list
  (hostname, source IP and registration time). Pick one, choose **Move**, then **Confirm**
  in the step that names the steward; the console sends the chosen pending registration ID.
  When the steward has no queued copy the menu shows an empty state and no **Move** button.
  Requires AssuranceStrong (`steward:move-identity`); listing needs `steward:read`.
- **Refresh auth** — asks the steward to refresh its authentication and reports
  `refresh_requested`. This route has no step-up requirement.

## Passkey-signed exec

`cfg steward exec` signs the command with the operator's X.509 payload-signing credential by default. With `--passkey` it is signed by a passkey from a software authenticator instead:

```
cfg steward exec web-01 --command "hostname" --shell bash --passkey --authenticator agent-1
```

`--passkey` requires `--authenticator <name>` (or `CFGMS_AUTHENTICATOR`); without it the command fails before any network call. It cannot be combined with `--signing-credential`. See [Agent software authenticator](operator-credentials.md#agent-software-authenticator) for creating and enrolling the authenticator.

The CLI resolves the selector and applies the `--yes` confirmation as usual, then:

1. Calls `POST /api/v1/operator-payload/sign/begin` with the selector, command and shell. The controller resolves the selector itself and returns the envelope to sign (targets, nonce, expiry, command, shell) and a WebAuthn challenge.
2. Checks the response before signing anything. It refuses, and makes no sign finish call, when the command or shell differs from the request, the envelope sets an execution context, any target is not a steward the CLI resolved, or the challenge is not the hash of the returned envelope.
3. Signs the challenge with the authenticator and calls `POST /api/v1/operator-payload/sign/finish`.
4. Dispatches `POST /api/v1/runs/command` with the envelope from the begin response and the passkey proof as `webauthn`. The request carries no `signature`; exactly one operator proof is sent. The controller rejects a proof that does not match the envelope, and the CLI reports its error.

For each steward, `cfg steward exec` prints a `=== <host> ===` block with the exit code and the output. A job the controller ended without a result from the steward (for example de-duplicated, refused by lockdown, rejected by the steward on receipt, or expired in the queue) prints `Result:` and the controller's reason in place of the exit code, the same text `cfg steward run-result` shows. For example, a command identical to one the steward still has queued (same text, shell and parameters) is not run again and prints `Result: not run: the same script run was already queued for this device`; a different command, or the same text in another shell, is queued and runs.

The command runs under the steward's default execution context: SYSTEM on Windows, root on Linux and macOS. The dispatch carries no `execution_context`, and `features/steward/commands/execute_script.go` maps a missing `execution_context` to the system context; only `logged_in_user` changes it. `cfg steward exec` has no flag to select a different context.

## Reboot window

The steward detail drawer has a **Reboot window** section beside the `cfg` reboot-window commands. It edits the schedule declared for this one steward as YAML text, overriding the tenant window, and shows the returned status (`scheduled` or `unrestricted`) and next occurrence. A schedule the controller rejects shows the validation message verbatim and saves nothing. There is no timezone field here; the timezone is set on the tenant. Saving needs `reboot_window:override` and asks for no passkey tap.

## Installer artifacts and steward binaries

The console's **Installer** page manages the files stewards are installed and upgraded from.
Each action below asks for your passkey, and files larger than 64 MiB are refused before
anything is sent.

- **Upload installer artifact** — choose a platform (`windows`, `darwin`, `linux`), an
  architecture (`amd64`, `arm64`), enter the steward release **Version** (for example
  `v0.9.41`), paste the base64 **Signature** printed by
  `go run ./scripts/sign-steward-binary --installer <file> <version> <platform> <arch>` and choose
  the file, then **Upload artifact**. The file is sent as the body of
  `PUT /api/v1/installer/artifacts/{platform}/{arch}?signature=<base64>&version=<semver>`. Both
  query parameters are required (`SIGNATURE_REQUIRED`, `VERSION_REQUIRED`); the signature binds
  the version, and a version that is not semantic or carries build metadata is refused
  (`INVALID_VERSION`). The controller refuses a version older than the newest accepted for that
  tenant, platform and arch, including after the artifact is deleted, and refuses a different
  installer at an already accepted version (`409 INSTALLER_VERSION_NOT_NEWER`). There is no
  override: to undo a release, re-sign the older code under a higher version. Only the root
  tenant publishes installers: an upload for any other tenant is refused
  (`403 INSTALLER_UPLOAD_ROOT_ONLY`). The form does not
  send without all five fields, and shows the controller's refusal message.
- **Delete** — the **Delete** action on an artifact row asks for an inline **Confirm**, then
  sends `DELETE` to the same path.
- **Publish steward binary** — enter the version, platform and architecture, paste the base64
  signature the build pipeline produced, and choose the binary. The console posts the raw file
  to `/api/v1/installer/steward-binaries/{version}/{platform}/{arch}?signature=<base64>`
  (`installer:publish:steward`). The form does not send without all four fields.
