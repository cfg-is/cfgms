# Operator and Service Credential Reference

Command-specific enrollment, signing-credential, renewal, revocation and account
contracts. The [operator guide](../deployment/cfg-operator-guide.md) owns the
setup/reconnect walkthrough; this reference preserves the distinct operations
previously buried in the development command catalog. Current CLI definitions
under `cmd/cfg/cmd` own flags; accepted identity/session ADRs own security decisions.

## Signing Credential Management

`cfg credential` subcommands manage payload-signing credentials — a purpose distinct
from the mTLS admin bundle covered under [Connection Management](../deployment/cfg-operator-guide.md#2-first-connect-bootstrap-bundle--one-time-only).

### cfg credential request-signing-cert (Issue #3693)

Generate an ECDSA P-256 keypair locally and request a signed payload-signing
certificate from the controller. This is the primary — and, since `CFGMS_API_KEY`
was removed (Issue #3688), the only — CLI path to a signing credential: there is no
`--api-key` alternative.

```bash
cfg credential request-signing-cert --bundle /etc/cfgms/admin.bundle.yaml

# also write a copy of the issued certificate to ./signing-cert.pem
cfg credential request-signing-cert --bundle /etc/cfgms/admin.bundle.yaml \
  --cert-out ./signing-cert.pem

# store under an explicit name instead of the active connection's default
cfg credential request-signing-cert --signing-credential ops-laptop

# as an authenticator identity: stored as signing-key.authenticator.agent-1
cfg --authenticator agent-1 credential request-signing-cert
```

The private key is generated on the operator's machine and never transmitted —
only the PEM-encoded public key crosses the wire, in a `POST
/api/v1/signing-credential/request` request body that carries no other field. The
controller signs the submitted public key (never generating or seeing a private
key for it) and returns a certificate carrying the CFGMS payload-signing marker —
not the admin marker used by mTLS transport bundles, so the two credential types
remain distinguishable by construction. The certificate also names the owning account
in an account-binding extension; the `CommonName` is display-only and is never used for
authorization. The resulting keypair signs `operatorpayload.Envelope`s; it is never used
for mTLS session authentication.

**Who can sign.** Every signer traces to an account. An admin certificate with no bound
account is refused at authentication (`ADMIN_CERT_UNBOUND`), and the request handler
refuses any other principal that is not account-bound (`ACCOUNT_BINDING_REQUIRED`); such
a principal cannot sign an operator payload. When a command is submitted, the controller
requires that the certificate's
account is the account of the authenticated caller (the credential is bound to the
account of the bundle that requested it, and works from `cfg` with a bundle of that
account or from a web session of that same account), and that the account is enabled
and still holds `operator-payload:sign`; disabling the account or removing the grant takes
effect on the next request, not at certificate expiry. The steward independently accepts
the signature only when the controller's signed signer roster lists the certificate under
an account that holds the grant and whose tenant covers the steward. A steward refreshes
that roster every 5 minutes, so it accepts a newly issued certificate after its next
roster refresh, up to 5 minutes after `cfg credential request-signing-cert` returns; until
then it refuses a command signed with that certificate. The command's output says so.
A payload-signing certificate issued before the binding existed is refused everywhere;
request a new credential with `cfg credential request-signing-cert`.

**Per-connection credentials:** a signing credential (key plus certificate) belongs to
one controller connection, so an operator who works with more than one connection or
account keeps a separate credential for each. An authenticator identity has its own:
with `--authenticator <name>` (or `CFGMS_AUTHENTICATOR=<name>`) and no
`--signing-credential`, the key is stored as `signing-key.authenticator.<name>` and the
certificate is written to `<user config dir>/cfgms/signing-cert.authenticator.<name>.pem`,
whether or not a `cfg connect` session is stored. Without an authenticator and with a
live session the key is stored
in the credential store as `signing-key.<connection>` (the connection name `cfg
connect` registered) and the certificate is written to
`<user config dir>/cfgms/signing-cert.<connection>.pem`. When the connection name
begins with `authenticator.` or `_connection.` (in any letter case, for example a
controller host `authenticator.acme-corp.example`), the key is stored as
`signing-key._connection.<connection>` and the certificate as
`signing-cert._connection.<connection>.pem`, so a connection and an authenticator never
share a signing credential. A credential that such a connection stored earlier as
`signing-key.<connection>` is not chosen for it; the error names `cfg credential
request-signing-cert`, which creates the connection's own. An authenticator `<name>`
loads whatever is stored as `signing-key.authenticator.<name>`; when a connection stored
that entry earlier, run `cfg --authenticator <name> credential request-signing-cert` to
replace it with the authenticator's own. `--signing-credential
<name>` stores the key as `<name>` instead, with the certificate at
`signing-cert.<name>.pem` (a `<name>` of the form `signing-key.<x>` uses
`signing-cert.<x>.pem`, matching the derived form). The certificate is always written
to that default path, which is the file signing commands read; `--cert-out <path>`
writes an extra copy to `<path>` and does not change what signing commands read.
`CFGMS_SIGNING_CERT`, when set, is the certificate file signing commands read instead
of the default path. When it names a file the command did not write, the command says
that signing commands read that file and will not use the new certificate until
`CFGMS_SIGNING_CERT` is unset or that file is updated. The command prints the
certificate paths it wrote and the selector to use.
With a session stored and no `--signing-credential`, a request made
with `--bundle` still stores the key as `signing-key.<connection>` of that session.
The credential signs only for the bundle's account, not for the session's when the
two differ, so use a bundle bound to the session's account.

**Consumers (Issue #3696):** `cfg steward run-command`, `cfg steward exec` and the
signed steward actions (`cfg steward service`, `cfg steward process`) sign the
operator envelope with this credential. The credential is resolved in this order:

1. the `--signing-credential <name>` flag, accepted by all of these commands;
2. `signing-key.authenticator.<name>` when an authenticator is selected
   (`--authenticator <name>` or `CFGMS_AUTHENTICATOR=<name>`); the stored `cfg connect`
   session and the legacy `signing-key` are not used then;
3. `signing-key.<connection>` for the active session's connection
   (`signing-key._connection.<connection>` when the connection name begins with
   `authenticator.` or `_connection.`);
4. with no session (for example bundle-only use), the legacy `signing-key`.

Key and certificate are loaded together and the certificate's public key must match
the private key, otherwise signing is refused — a `CFGMS_SIGNING_CERT` from another
account cannot be paired with this key. If the selected credential does not exist the
error names the selector (or the derived name) and `cfg credential
request-signing-cert` (for an authenticator, `cfg --authenticator <name> credential
request-signing-cert`); `cfg` never falls back to a different account's key.

**Legacy `signing-key`:** a credential stored before credentials were scoped per
connection is unchanged on disk (key `signing-key`, certificate `signing-cert.pem`).
It keeps signing when no session is active and no authenticator is selected, and is
selected explicitly with
`--signing-credential signing-key` under a session. With a session and no selector it
is not used silently, because it may belong to a different account; the error says so.

Neither command reads the admin bundle's key for this signature: the
admin bundle (or an active
session) is still required to authenticate the API connection itself, but the
controller never holds the payload-signing private key at any point — the
zero-custody property this credential exists for is enforced end-to-end only once
these commands stop accepting an admin-bundle-signed envelope, which this story
completes. Run `cfg credential request-signing-cert` once per connection (and
`cfg --authenticator <name> credential request-signing-cert` once per authenticator)
before using these commands; a missing credential fails fast with an error naming
the command to run.

All three enforcement points on this path require the same credential type, so an
admin bundle is not a substitute at any of them: the CLI signs with the
payload-signing credential, `POST /api/v1/runs/command` rejects a submission whose
signing certificate lacks the payload-signing marker
(`validatePublicBetaCommandSignature`), and the steward re-verifies the marker
independently when the command is delivered (`verifyOperatorCert`).

The endpoint is gated by the `signing-credential:request` permission at
`AssuranceStrong` plus a fresh user-presence proof. Run this command with
`--bundle <path>`: the admin mTLS bundle (see [Connection
Management](../deployment/cfg-operator-guide.md#2-first-connect-bootstrap-bundle--one-time-only))
carries Strong assurance. A stored `cfg login` or `cfg connect` session is Basic: the
controller refuses the request from it with a step-up challenge, and `cfg` ends with
an error that names `--bundle`. When the controller asks for presence, `cfg` answers
through the presence
relay: it prints a code and a confirmation URL, opens the URL in a browser when it
runs on a terminal, and waits. Once the same account has confirmed with its passkey
in the web console, `cfg` repeats the request with the presence token. With no
terminal, with `--no-browser` or with `CFGMS_NO_BROWSER` set, it prints the URL and
waits without opening a browser; it stops with a timeout error after five minutes.
The confirming account is any account with a passkey, tenant-scoped accounts included
(see [Presence-protected actions](#presence-protected-actions)).

**Where the private key is kept:** the generated key is stored encrypted at rest in
the machine-bound credential store — `<user config dir>/cfgms/credentials/signing-key.<connection>.enc` (`signing-key.enc` for the legacy name, `signing-key.authenticator.<name>.enc` for an authenticator, `signing-key._connection.<connection>.enc` for a connection whose name begins with `authenticator.` or `_connection.`),
the same store `cfg connect` uses for the admin bundle's private key — not as a
cleartext PEM file. Mode 0600 alone is access control, not encryption at rest: it
does not protect the key from another process running as the operator, from a
backup, or from a cloud-synced config directory. Only the certificate, which
carries no secret, is written as a file: always at the credential's default path
(see the `--cert-out` row below), and with `--cert-out <path>` also as a copy at
`<path>`.

A cleartext export is available for development interop, but only on explicit
opt-in: `--key-out` without `--export-plaintext-key` is refused with an error
rather than silently writing an unencrypted key. With the opt-in, the encrypted
copy is still written, the export is mode 0600, and the command prints a warning
naming the exported path.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--cert-out` | none; the default path is `<user config dir>/cfgms/signing-cert.authenticator.<name>.pem` under `--authenticator <name>`; else `<user config dir>/cfgms/signing-cert.<connection>.pem` (`signing-cert._connection.<connection>.pem` when the connection name begins with `authenticator.` or `_connection.`; `signing-cert.pem` for the legacy `signing-key`) | The certificate PEM is always written to the default path, which signing commands read; `--cert-out <path>` also writes a copy to `<path>`; a file the command creates gets mode 0600 |
| `--signing-credential` | `signing-key.authenticator.<name>` under `--authenticator <name>`; else `signing-key.<active connection>` (`signing-key._connection.<active connection>` when the connection name begins with `authenticator.` or `_connection.`); `signing-key` with no session | Name the encrypted signing key is stored under; pass the same flag to the signing commands to select it. Replaces the removed `--credential-name` |
| `--export-plaintext-key` | false | Also export the private key as a cleartext PEM (development only); required to use `--key-out` |
| `--key-out` | `<user config dir>/cfgms/<signing credential name>.pem` | Path for the cleartext key export; ignored unless `--export-plaintext-key` is passed, and an error if passed without it |
| `--url` | — | Controller REST API URL (env: `CFGMS_API_URL`). Use the controller's configured API listener address (`--listen-api-addr`, `CFGMS_HTTP_LISTEN_ADDR` or the config file; default port `9080`). Examples below write it as `https://<controller-api>`. |
| `--tls-insecure` | false | Skip TLS certificate verification (development only, env: `CFGMS_TLS_INSECURE`) |
| `--server-name` | — | Override the TLS server name used for certificate verification |

### Reserved connection names

The credential store holds three kinds of entry in one directory: the admin bundle of a
connection under the connection's name, signing keys under `signing-key` and
`signing-key.<name>`, and software authenticators under `authenticator.<name>`. `cfg
connect --bundle` and `cfg credential enrol` therefore refuse a connection name that is
`signing-key` or begins with `signing-key.` or `authenticator.`, in any letter case and
whether it was given or derived from the `--url` host. A Windows short file name of such
an entry (for example `AUTHEN~1`) is refused too. They refuse it before they store
anything and before an enrolment token is spent:

```
connection name "authenticator.acme-corp.example" is reserved: cfg stores signing keys under signing-key and signing-key.<name>, and authenticators under authenticator.<name>; give the connection another name with --name <other>
```

A controller whose host name begins with `authenticator.` is used under another
connection name: pass `--name <other>`. `cfg login` stores no admin bundle and accepts
any of these names. A connection that is already stored under a reserved name still
reconnects with `cfg connect <name>`.

### Credential store errors

`cfg` keeps the admin bundle and the signing key encrypted under
`<user config dir>/cfgms/credentials/<name>.enc`. Every blob starts with a format
version header. When `cfg` cannot read an entry it reports one of three errors, and the
message names the entry:

| Message | Meaning | Remedy |
|---------|---------|--------|
| `credential store entry "<name>" was written by an older cfg format and is not migrated; re-run cfg connect or cfg credential request-signing-cert` | The file has no format header, so an older `cfg` wrote it (for example before the move to user-scope DPAPI on Windows). | Re-run `cfg connect` for a connection, or `cfg credential request-signing-cert` for the signing key. |
| `credential store entry "<name>" is protected for a different user or machine; run cfg as the user who stored it, or store it again here` | The file is intact but this user and machine cannot decrypt it. On Windows, DPAPI cannot tell a different user from a different machine, so the message covers both. | Run `cfg` as the user who stored the entry, or store the entry again on this machine. |
| `credential store entry "<name>" is corrupt or unreadable; remove it and store it again` | The file is empty, truncated, altered or has an unknown format version. | Remove the `.enc` file and store the entry again. |

Older-format entries are not decrypted by a fallback and are not migrated; the entry
has to be stored again. The messages contain no key material, entropy or platform
error text. A missing entry is reported separately as a locked credential and
asks you to store it with `cfg connect` or `cfg credential enrol`.

## Enrolment Tokens and the Pending Credential-Request Queue (Issue #3717)

Story #3717 (Epic #3711 — browser-authenticated CLI enrolment) adds the first half of
zero-custody operator enrolment: an administrator mints a short-lived, single-use
enrolment token and hands it to a machine out of band (e.g. read over a phone call, or
pasted into a terminal). That machine, holding no certificate yet, spends the token to
lodge a certificate signing request carrying only a public key. The request lands in a
durable pending queue that administrators can list and deny. Story #3718 adds the
approval decision, and story #3719 adds the single-use collect call that signs the
certificate and binds it to an account. Story #3720 (below) adds the `cfg` CLI commands
that drive both halves — minting/revoking from the administrator's workstation, and the
headless machine's own enrolment. Story #3721 (below) adds the interactive
counterpart, `cfg login`: no token to hand out of band, no certificate to mint — an
operator with a browser completes a passkey login and the CLI ends with a session.
Story #3724 (below) adds a further CLI command, `cfg credential renew`, for the step
after collection: keeping an already-issued credential current without a human
present. The REST reference for every endpoint these commands call follows the CLI
sections.

### cfg credential enrolment-token mint / revoke (Issue #3720)

Run by the **administrator**, from an already-authenticated workstation (an admin mTLS
bundle or an active session — see [Connection Management](../deployment/cfg-operator-guide.md#2-first-connect-bootstrap-bundle--one-time-only)).

```bash
cfg credential enrolment-token mint --tenant-id root/msp-a/client-1
```

Mints a single-use, one-hour token and prints the raw value **exactly once** — it cannot
be retrieved again afterward, only its non-secret prefix (in a future list command, or
in audit events). Hand that value to the enrolling machine out of band, then have its
operator run `cfg credential enrol` there. Requires `enrolment-token:mint` at
`AssuranceStrong`.

```bash
cfg credential enrolment-token revoke <id>
```

Revokes an unspent token before it is used. A token that has already been spent cannot
be revoked — its one use is already consumed, and the command reports the server's `409`
as an error naming that condition. Requires `enrolment-token:revoke` at
`AssuranceStrong`.

**Flags (both subcommands):**

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | — | Controller REST API URL (env: `CFGMS_API_URL`) |
| `--tls-insecure` | false | Skip TLS certificate verification (development only, env: `CFGMS_TLS_INSECURE`) |
| `--server-name` | — | Override the TLS server name used for certificate verification |

`mint` additionally requires `--tenant-id` (no default — a tenant-scoped caller may only
mint within its own subtree).

### cfg credential enrol (Issue #3720)

Run by the **operator on the headless machine** — the one with no `cfg` credential yet.

```bash
cfg credential enrol --token <token> --url https://<controller-api>
cfg credential enrol --token <token> --url https://<controller-api> --name prod
```

Generates an ECDSA P-256 keypair locally, builds a certificate signing request over the
public half, and lodges it authenticated by `--token` — the private key never leaves
this machine, and never appears in the request body (only the CSR, which carries the
public key alone). On success the command prints, together and prominently:

```
Credential request lodged (id: cr-...)
Public key fingerprint: AB12-CD34-EF56-7890
Compare this fingerprint with the administrator before they approve the request.
Approval endpoint (an administrator lists and approves pending requests here): https://<controller-api>/api/v1/credential-requests
Expires: 2026-08-28T11:00:00Z
```

**The fingerprint comparison is the actual security check** — read it to the
administrator (phone, chat, in person) before they approve. `public_key_fingerprint_short`
is a deterministic function of the public key alone, so the value the administrator sees
next to the pending request in their own tooling must match what this command printed;
approving a request whose fingerprint was never compared is a bare row click on a
credential the approver is about to mark admin-capable.

The command then polls the collect endpoint (`--poll-interval`, default 5s) until an
administrator decides, printing `Waiting for administrator approval...` between polls,
and exits with one of four distinct outcomes — the first three leave no credential file
anywhere on disk:

| Outcome | What happened | Message |
|---|---|---|
| Denied | An administrator denied the request | `credential request was denied by an administrator` |
| Expired | No decision arrived within the request's one-hour lifetime | `credential request expired before it was approved` |
| Interrupted | The operator pressed Ctrl-C while waiting | `enrolment interrupted; no credential was stored` |
| Collected | Approved, and this command already collected it (should not normally occur — see below) | `credential request was already collected` |
| **Success** | Approved and collected | `Enrolled as "<name>" (expires ...)` |

On success the command collects the signed certificate, then finishes the same way
`cfg connect --bundle` does on first import: it registers the connection in the local
registry, stores the certificate and private key through the encrypted credential store
(never cleartext), builds an mTLS client from them, exchanges the certificate for a
session via `POST /api/v1/sessions` bound to a new device key, and stores that session
token and the key in the OS keychain.
The next ordinary `cfg` command against this controller works without any further step.

The collect secret the lodge call returns is held only in a local variable for the life
of the process — it is never written to disk and never appears in this command's output,
at any verbosity.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--token` | — | Enrolment token minted by an administrator (env: `CFGMS_ENROLMENT_TOKEN`); required |
| `--url` | — | Controller HTTPS URL; required, and must be HTTPS for any non-loopback address (same rule as `cfg connect`) |
| `--name` | derived from URL host | Connection name to register; see [Reserved connection names](#reserved-connection-names) |
| `--hostname` | this machine's hostname | Display-only text sent with the request (shown to the administrator alongside the fingerprint) |
| `--label` | — | Display-only label sent with the request |
| `--platform` | — | Display-only platform sent with the request |
| `--purpose` | `cli enrolment` | Display-only purpose sent with the request |
| `--tls-insecure` | false | Skip TLS certificate verification (development only, env: `CFGMS_TLS_INSECURE`) |
| `--server-name` | — | Override the TLS server name used for certificate verification |
| `--poll-interval` | 5s | Interval between collect polls |

None of these flags select the certificate's markers (admin, payload-signing, root
scope) — that set is decided entirely by the administrator at approval time, never by
the requesting machine.

### Login and reconnect

Run by an **operator who already has a browser** but no `cfg` credential yet — the
default, everyday way to obtain a session. Where `cfg credential enrol` (above) is the
headless path, `cfg login` is the interactive one: no bundle file, no private key
transfer, no shell on the controller.

```bash
cfg login --url https://<controller-api>
cfg login --url https://<controller-api> --name prod
```

The command generates a random verifier locally (never written to disk, never placed in
a URL, sent to the controller only at collect time, with a proof from the device key
that lodged the request), lodges a login request over its own connection, and prints:

```
Code: AB3D-7FQK
Approve this login by visiting: https://<controller-api>/login/confirm?request_id=cli-login-...
Expires: 2026-08-28T11:05:00Z
```

It then opens the approval URL in the default browser (skip this and only print the URL
with `--no-browser`) — best-effort; if opening fails (a headless SSH session, an
unsupported platform) the command prints a notice and the operator copies the URL to any
browser, on any machine. Complete a passkey login there and confirm the same code this
command printed — **the code comparison is the actual security check**, and applies
uniformly regardless of the account's scope: `cfg login` succeeds the same way for a
root-scoped account as for a tenant-scoped one, and the resulting session carries
whatever scope the approving account has.

**No bundle, no relay, no listener.** `cfg login` never opens a local listening socket.
The session token is handed to this command exactly once, in the response body of the
collect call this command itself makes to the controller — the browser never talks to
this machine, and the token never appears in any URL, query string, fragment, redirect
target, log line, or output stream.

**A tenant-scoped account needs the `cli-login:approve` permission** (granted like any
other RBAC permission) before it can log in this way — `cfg login` reuses the existing
session-creation path (`POST /api/v1/sessions`) for the approving account, gated by its
own `cli-login:approve` permission rather than the `session:create` permission that path
normally requires; it does not mint through a separate route.

The command then polls the collect endpoint (`--poll-interval`, default 3s, bounded by
`--wait-timeout`, default 5m) until the browser confirms, printing `Waiting for browser
approval...` between polls, and exits with one of four distinct outcomes — none of which
leave a session on disk:

| Outcome | What happened | Message |
|---|---|---|
| Denied | The browser session declined the confirmation | `login request was denied by an administrator` |
| Timed out | The wait-timeout elapsed, or the login request's own short lifetime expired first | `timed out waiting for browser approval; run 'cfg credential enrol' for headless enrolment instead` |
| Interrupted | The operator pressed Ctrl-C while waiting | `login interrupted; no session was stored` |
| Already collected | This request was already collected (should not normally occur) | `login request was already collected` |
| **Success** | Confirmed in the browser and collected | `Logged in as "<name>" (expires ...)` |

On success the command registers the connection in the local registry (`unlock_method:
browser` — there is no bundle to later reconnect from; run `cfg login` again for a fresh
session) and stores the session token and its new device key in the OS keychain,
exactly as `cfg connect` does.
The next ordinary `cfg` command against this controller works without any further step.

If a previous session for this controller is already stored, `cfg login` checks it before
starting the browser flow and, if it is no longer usable, prints which of two distinct
reasons applies — both surface as the same `401` from the controller, so the command
never collapses them into one generic message:

```
Note: your previous session was revoked — this usually means the account was disabled. If a fresh login also fails, contact an administrator.
Note: your previous session expired. Logging in again...
```

This is informational only; the fresh browser login proceeds either way.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | — | Controller HTTPS URL; required, and must be HTTPS for any non-loopback address (same rule as `cfg connect`) |
| `--name` | derived from URL host | Connection label to register |
| `--tls-insecure` | false | Skip TLS certificate verification (development only, env: `CFGMS_TLS_INSECURE`) |
| `--server-name` | — | Override the TLS server name used for certificate verification |
| `--poll-interval` | 3s | Interval between collect polls |
| `--wait-timeout` | 5m | Maximum time to wait for browser approval |
| `--no-browser` | false | Never attempt to open a browser automatically; only print the URL |

### The device key of a session

Every sign-in (`cfg connect`, `cfg credential enrol`, `cfg login`, and each login
that `cfg --authenticator <name>` performs) makes a new key pair, and the controller
binds the new session to it. Every request that uses the session carries a proof
signed with that key. `cfg` makes the key in the host's secure chip when there is
one (the TPM, the Windows platform key store or the Secure Enclave); the OS keychain
item `cfgms/session-key/<thumbprint>`, beside the session record, then holds only a
reference to it. With no chip the item holds a software key. `cfg` writes no key to
a file in either case. When the key of the stored session is missing or unusable,
`cfg` does not use the session and fails with a message that tells the operator to
sign in again; `cfg disconnect` then removes the local entry and cannot revoke the
session on the controller. This key belongs to the session and is made at each
sign-in. It is not the key of a software authenticator (see
[Where the key lives](#where-the-key-lives)), which is made once by
`cfg authenticator create`. The
[operator guide](../deployment/cfg-operator-guide.md#the-session-is-bound-to-this-device)
has the order in which the key stores are tried, the messages, the clock and the
controller names for which a session works.

### cfg credential revoke-by-token / cancel-request / list-orphaned / revoke-orphaned (Issue #3725)

Run by the **administrator** when an enrolment token or an enrolled host is believed
compromised. Minting (above) and un-minting ship together: this is the containment
half. All four subcommands require `--force` or an interactive `y` confirmation
(`confirmDestructive`, the same guard `cfg account revoke-cert` and `cfg account
delete` use).

```bash
cfg credential revoke-by-token <token-id>
```

Revokes every certificate already issued from one enrolment token and blocks every
still-`pending`/`approved` request under that token from ever producing one. Prints a
per-request outcome (`contained` / `already_contained` / `error`) rather than an
all-or-nothing result. A token with no lodged requests is reported as a failure (non-zero
exit) rather than a silent success — a mistyped or already-exhausted token ID should
never look like "nothing to do."

```bash
cfg credential cancel-request <request-id>
```

Cancels a request that is `approved` but not yet `collected` — this is a state
transition, not a certificate revocation, because collect (not approval) mints the
certificate. Refused with a distinct error for a request that is `pending` (not yet
approved — use `deny` instead), already `collected` (use `revoke-by-token` or
`revoke-orphaned` instead), or already `denied`.

```bash
cfg credential list-orphaned
cfg credential revoke-orphaned <serial>
```

`list-orphaned` finds `collected` enrolment-flow certificates whose bound account no
longer carries a matching binding — the on-demand equivalent of the background sweep
(below) for an administrator who wants to act immediately. Listing never revokes
anything; `revoke-orphaned` is a separate, explicit action on a serial the list
surfaced. It refuses (409) a serial that is still bound to an account (not orphaned) or
already revoked.

**Flags (all four subcommands):**

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | — | Controller REST API URL (env: `CFGMS_API_URL`) |
| `--force` | false | Skip the interactive confirmation prompt (not on `list-orphaned`) |
| `--json` | false | Emit JSON output (`list-orphaned` only) |

### REST reference

The sections below document the endpoints the two commands above call. They remain
accurate for a direct API consumer that does not go through `cfg`.

### Minting and revoking an enrolment token

```
POST /api/v1/enrolment-tokens
{"tenant_id": "root/msp-a/client-1"}
```

Requires the `enrolment-token:mint` permission at `AssuranceStrong` (mTLS admin bundle or
a stepped-up web/CLI session — see [Connection Management](../deployment/cfg-operator-guide.md#2-first-connect-bootstrap-bundle--one-time-only)).
`tenant_id` is required; a tenant-scoped caller may only mint within its own subtree. The
response includes the raw token value **exactly once**:

```json
{
  "data": {
    "id": "et-<uuid>",
    "token": "<64-char hex — shown only here>",
    "token_prefix": "a1b2c3",
    "tenant_id": "root/msp-a/client-1",
    "created_at": "2026-08-28T10:00:00Z",
    "expires_at": "2026-08-28T11:00:00Z",
    "revoked": false
  }
}
```

Hand the `token` value to the enrolling machine out of band. It is single-use — spent the
moment a lodge succeeds against it, whether or not the resulting request is ever
approved — and expires on its own an hour after minting. Only `token_prefix` (its first 6
characters) is ever shown again, in logs or elsewhere; the full value cannot be retrieved
after this response.

To revoke an unspent token before it is used:

```
POST /api/v1/enrolment-tokens/{id}/revoke
```

Requires `enrolment-token:revoke` at `AssuranceStrong`. A token that has already been
spent cannot be revoked (409) — its one use is already consumed.

To list enrolment tokens for the tenants the caller can see:

```
GET /api/v1/enrolment-tokens
cfg credential enrolment-token list
```

Requires `enrolment-token:list` (no assurance floor — a read surface). Each row carries
`id`, `token_prefix`, `tenant_id`, `created_at`, `created_by`, `expires_at`, `status`
(`active`, `spent`, `expired` or `revoked`) and `spent_at`. The token secret is never
returned; only the short `token_prefix` identifies a token.

### Lodging a signing request

```
POST /api/v1/credential-requests/lodge
Authorization: Bearer <enrolment token>
{"csr_pem": "-----BEGIN CERTIFICATE REQUEST-----...", "hostname": "laptop-01", "label": "sales laptop", "platform": "linux", "purpose": "cli enrolment"}
```

This is the one endpoint in the epic that carries no API key, mTLS certificate, or web
session — only the enrolment token as a bearer credential, exactly as `POST
/api/v1/register` is unauthenticated by design. An absent, unknown, revoked, expired, or
already-spent token all return `401` with an identical body, so no response ever
discloses which of those five conditions applied.

`csr_pem` must be a single PEM `CERTIFICATE REQUEST` block whose own signature verifies
against the public key it carries; a body that also contains any private-key PEM block is
rejected outright. `hostname`, `label`, `platform`, and `purpose` are display-only text —
they are never trusted for any authorization decision, and no caller-supplied field (a
`tenant_id`, `permission`, `account`, or similar claim slipped into the body) has any
effect: the tenant is always derived from the token record.

On success the response is returned **once**:

```json
{
  "data": {
    "request_id": "cr-<uuid>",
    "public_key_fingerprint": "<64-char hex SHA-256 over the public key>",
    "public_key_fingerprint_short": "AB12-CD34-EF56-7890",
    "collect_secret": "<64-char hex — shown only here>",
    "expires_at": "2026-08-28T11:00:00Z"
  }
}
```

`public_key_fingerprint_short` is a deterministic function of the public key alone — the
enrolling machine can compute and print the same value locally, so an administrator
reviewing the pending queue can visually match what is on screen against what the machine
printed before approving. `collect_secret` is consumed by a later story; only its hash is
persisted here.

Lodge is rate limited per source address and bounded by a per-tenant outstanding-pending
cap: once a tenant's queue is full, further lodges are refused (`503`) rather than
evicting older entries — the cap is a ceiling, not a queue-flush primitive.

### Listing and denying pending requests

```
GET /api/v1/credential-requests
```

Requires `credential-request:list`. Returns pending requests scoped to the caller's
tenant subtree (an unscoped mTLS admin sees all), including the fingerprint, its short
comparable form, source address, requested purpose, and expiry — never the CSR, the
collect-secret hash, or which token lodged it.

```
POST /api/v1/credential-requests/{id}/deny
{"reason": "unrecognized device"}
```

Requires `credential-request:deny`. Denial is terminal: a denied request can never later
be approved or collected, and denying it twice returns `409`.

### Expiry

Both unspent enrolment tokens and pending requests expire on a one-hour lifetime and are
removed by a background sweep that runs independently of any read — an expired record is
not merely hidden on the next list call, it is deleted. Spent tokens and denied requests
are left in place; the sweep only removes records that are still live but past their
expiry.

### Approving a pending request (Issue #3718)

Story #3718 adds the approval decision. **Approving signs nothing** — the shipped steward
registration path already works this way (`handleApproveRegistration`'s own doc comment:
"no cert is generated here, generate-on-claim") and this endpoint mirrors it: it validates
the approver's own authority, decides which certificate markers the eventual credential
will carry, selects or creates the account it will bind to, and records all three together
on the pending request before moving it to `approved`. No certificate exists at the end of
this call — signing the lodged public key and writing the account binding atomically is the
collect story that follows.

```
POST /api/v1/credential-requests/{id}/approve
{
  "fingerprint": "AB12-CD34-EF56-7890",
  "account_id": "<existing account UUID>",
  "grant_admin_marker": true,
  "grant_payload_signing_marker": false,
  "grant_root_scope_marker": false
}
```

`fingerprint` must match the fingerprint recorded at lodge time — full or short form both
accepted — or the call is rejected with `409`. This closes the window where a second lodge
re-sorts the queue between rendering the list and clicking approve.

Exactly one of `account_id` (select an existing account within the caller's tenant subtree)
or `new_account_username` (plus optional `new_account_tenant_id`, defaulting to the
request's own tenant) must be supplied. A headless host is represented by its own account,
created through the same durable account-persistence path `POST /api/v1/accounts` uses.

Each of the three certificate markers (Epic #3711 D3) is granted only when explicitly
requested **and** only when the approver holds the authority for it — the default is
nothing, and a marker the approver cannot grant refuses the whole call (`403`) rather than
silently dropping it:

| Marker | Requested field | Requires |
|---|---|---|
| `AdminMarkerOID` | `grant_admin_marker` | The approver is themselves a platform administrator (`Principal.ImplicitAdmin`) |
| `PayloadSigningMarkerOID` | `grant_payload_signing_marker` | The approver holds `signing-credential:request` at `AssuranceStrong` — the same gate `POST /api/v1/signing-credential/request` enforces on itself |
| `RootScopeMarkerOID` | `grant_root_scope_marker` | The approver is a root-scope account: its request was authenticated by a non-revoked certificate bound to a root-scope account, or by a Strong session of a root-scope account. A certificate carrying the root-scope marker but bound to a tenant account does not count, and a Basic session never does, however many permissions it holds |

A refused marker is `403 MARKER_NOT_GRANTABLE`. When the request is bound to an existing
account (`account_id`), the approver must also hold that account's whole breadth, the
ceiling account create and reset apply, or the call is refused with
`403 PERMISSION_ESCALATION`.

An approver can therefore never mint a credential stronger than their own — which is also
what makes **self-approval safe**: approving one's own request (the selected or created
account is the approver's own) grants nothing the approver did not already have. The
approve endpoint records `self_approved` on the audit event so this is visible, not
something a reviewer has to infer.

Requires `credential-request:approve` at `AssuranceStrong` with a fresh user-presence
proof. The presence requirement is what actually confines the retained bootstrap admin
credential here ([ADR-021](../architecture/decisions/021-identity-assurance-levels.md)
Amendment 5): its `ImplicitAdmin` flag satisfies every permission-string check by
construction, but it resolves to no bound account, so no presence token can ever be minted
for it.

### Collecting the signed certificate (Issue #3719)

Story #3719 closes the loop: this is where the certificate is actually signed. The
machine that lodged the request, and only that machine, collects it — authenticated by
the `collect_secret` the lodge response returned exactly once, never by the request ID
or the public-key fingerprint (both are values an observer of the approval screen has
already seen). There is no API key, mTLS certificate, or web session on this call, and
no permission gate — the endpoint is not on the elevated-assurance surface at all,
exactly like lodge.

```
POST /api/v1/credential-requests/{id}/collect
Authorization: Bearer <collect secret>
```

The waiting machine polls this endpoint. Every response is one of:

| Response | Meaning |
|---|---|
| `404 REQUEST_NOT_FOUND` | Unknown ID, **or** a valid ID with the wrong (or absent) collect secret — the two are indistinguishable by design; the endpoint never confirms a request ID exists to an unauthenticated caller |
| `200 {"status": "pending"}` | Correct secret, but no admin decision yet — keep polling |
| `200 {"status": "denied"}` | The request was denied; it will never become collectible |
| `200 {"status": "expired"}` | The request (and its collect secret) passed its one-hour lifetime before it was collected |
| `403 FORBIDDEN` | The account has the ID of a controller cluster node as its name, so no certificate is issued. The request is untouched |
| `410 Gone` | Already collected — by this machine's own earlier call, or by the winner of a concurrent race. There is never a second certificate for one request |
| `503` | Not the authoritative node for minting, or the cluster membership cannot be read; the request is untouched — retry |
| `200` with a certificate body | Success (below) |

A successful collection returns:

```json
{
  "data": {
    "certificate_pem": "-----BEGIN CERTIFICATE-----...",
    "ca_certificate_pem": "-----BEGIN CERTIFICATE-----...",
    "serial_number": "...",
    "account_id": "<the account recorded at approval>",
    "granted_markers": ["admin"],
    "expires_at": "2027-08-28T10:00:00Z"
  }
}
```

The certificate is signed from exactly the marker set and account recorded at approval
— never recomputed, re-derived, or widened at collect, and never read from the bound
account's own attributes. There is no authenticated principal on this call to derive
anything else from. An approved request that is never collected leaves no certificate
in existence: nothing is signed until collect runs.

Collection is single-use, enforced as a conditional durable state transition
(`approved` → `collected`) that commits **before** the certificate is signed — so a
restart between the transition and the response can never produce a second
certificate, and the loser of a concurrent collect race always receives `410` rather
than a duplicate. The account binding is written **before** the certificate is
returned to the caller, and any failure after signing revokes the just-issued
certificate immediately: a signed certificate is never left observable in a state
where it resolves to no account (that state would otherwise fall through to the mTLS
middleware's bootstrap-fallback path and be granted implicit root).

Minting is leadership-gated, but only on the branch that actually mints: an approved
request found on a non-authoritative node returns `503` and stays `approved` untouched,
while every polling response above (`pending`/`denied`/`expired`/not-found) remains
available regardless of leadership — a waiting machine's poll loop does not stall
during a leadership change.

Collect is rate limited per source address, and the collect secret expires with the
request it belongs to (the same one-hour lifetime and the same background sweep
described above) — a captured secret has a bounded life.

### Revoking and containing enrolment-issued credentials (Issue #3725)

Story #3725 closes the loop on the other side: when an enrolment goes wrong, an
administrator can revoke every certificate already issued from one enrolment token,
cancel a request that was approved but never collected, and find — and, as a separate
explicit action, revoke — enrolment-issued certificates that exist with no account
binding. Minting and un-minting ship together.

```
POST /api/v1/enrolment-tokens/{id}/revoke-issued-credentials
```

Requires `enrolment-token:revoke-issued` at `AssuranceStrong`. Walks every credential
request lodged against the token and, per request:

- `collected`: revokes the issued certificate via the same fail-closed
  revoke-then-unbind ordering `POST /accounts/{username}/certs/revoke/{serial}` uses —
  a failure after the revoke leaves a revoked-but-still-bound certificate, never a live
  unbound one.
- `pending` or `approved`: transitions the request to `denied`, so it can never later be
  approved or collected — this is what makes the containment complete, not just a
  revoke of what has already been signed.
- `denied` already: no-op, reported as already contained.

The response reports one outcome per request rather than failing the whole call on the
first error:

```json
{
  "data": {
    "token_id": "et-<uuid>",
    "results": [
      {"request_id": "cr-<uuid>", "outcome": "contained"},
      {"request_id": "cr-<uuid>", "outcome": "already_contained"},
      {"request_id": "cr-<uuid>", "outcome": "error", "detail": "certificate revoked but binding removal failed"}
    ]
  }
}
```

```
POST /api/v1/credential-requests/{id}/cancel
```

Requires `credential-request:cancel` at `AssuranceStrong`. Cancels a request that is
`approved` but not yet `collected` — a state transition (`approved` → `denied`, the same
terminal status `deny` uses; there is no separate "cancelled" status), not a certificate
revocation, since collect — not approval — is what mints the certificate. Refuses (409)
with a distinct error code for every other status: `REQUEST_NOT_APPROVED` (still
`pending`), `REQUEST_ALREADY_COLLECTED` (a live certificate exists — use
`revoke-issued-credentials` or the orphaned-certificate endpoints instead), or
`REQUEST_ALREADY_DENIED`. Takes the same lock the collect endpoint's
approved→collected compare-and-set uses, so a cancel and an in-flight collect for the
same request can never both observe `approved`.

```
GET /api/v1/credential-requests/orphaned
```

Requires `credential-request:list-orphaned` (no assurance floor — a read surface,
mirroring `credential-request:list`). Lists `collected` requests whose recorded serial
does not appear in its bound account's `CertBindings` — the exact window the background
orphan sweep (above) closes on its own interval, surfaced on demand:

```json
{
  "data": [
    {
      "request_id": "cr-<uuid>",
      "tenant_id": "root/msp-a/client-1",
      "serial": "...",
      "account_id": "<the account recorded at approval>",
      "collected_at": "2026-08-28T10:00:00Z"
    }
  ]
}
```

```
POST /api/v1/credential-requests/orphaned/{serial}/revoke
```

Requires `credential-request:revoke-orphaned` at `AssuranceStrong`. Revokes a listed
serial — a separate explicit action from listing. Re-verifies the serial is still
orphaned immediately before revoking (409 `NOT_ORPHANED` if a binding now exists, 409
`ALREADY_REVOKED` if already revoked), so this endpoint can never be used as a side
channel to revoke a live, properly bound credential.

Every revocation and every cancel emits a durable audit event, and every mutating
handler here calls the same lease-backed leadership check the rest of this package
uses (`503` when not the authoritative node).

### Renewing an issued credential — cfg credential renew (Issue #3724)

Story #3724 closes the epic's last gap: a credential collected via #3719 renews
itself before it expires, with no human present, and cannot use renewal to gain
anything it did not already have.

```bash
cfg credential renew
cfg credential renew --unattended
cfg credential renew --bundle /etc/cfgms/admin.bundle.yaml --unattended
```

Renewal is authorised by presenting the **current, still-valid certificate itself**
over mutual TLS — there is no separate renewal credential, no bearer secret, and
nothing in the request body can name, select, or change which account the renewed
certificate binds to. The command reads the admin bundle (the same file `cfg
connect --bundle` imports and `cfg credential request-signing-cert` authenticates
with), generates a fresh keypair locally, and sends only the new public key as a
certificate signing request:

```
POST /api/v1/credential-renewal
{"csr_pem": "-----BEGIN CERTIFICATE REQUEST-----..."}
```

authenticated by presenting the bundle's own client certificate over mTLS. The
controller derives everything about the new certificate from that certificate: the
account it renews into (the one the presented serial is already bound to — a
presented certificate with no binding at all, the mTLS bootstrap-fallback case, is
refused rather than renewed into), and the exact marker set the presented
certificate carries, copied verbatim and never widened. A CSR that reuses the
current certificate's own public key is refused — a fresh keypair is required on
every renewal.

A successful renewal returns:

```json
{
  "data": {
    "certificate_pem": "-----BEGIN CERTIFICATE-----...",
    "ca_certificate_pem": "-----BEGIN CERTIFICATE-----...",
    "serial_number": "...",
    "account_id": "<the account the presented certificate is bound to>",
    "granted_markers": ["admin"],
    "expires_at": "2027-08-28T10:00:00Z"
  }
}
```

`cfg credential renew` writes the new certificate, its freshly generated private
key, and the CA certificate back into the same bundle file, preserving
`controller_url` and `audit_subject` — the file is fully usable for the next `cfg`
invocation with no further action. The old certificate is revoked and its binding
removed once the new one is confirmed bound; a failure earlier in that sequence
(before the new certificate is bound) leaves the old, still-valid certificate as the
working credential rather than none.

**The bundle path must be the bundle file itself.** The renewed bundle is written by
replacing the file at the bundle path, and a path that is a symbolic link (on Windows
also another reparse point, such as a directory junction) is not written to. When a
renewal would be attempted and the bundle path is such an entry, `cfg credential renew`
stops before it contacts the controller: nothing is sent, the current certificate stays
valid, and the entry and the file it points to are unchanged. Put the bundle file
itself at that path, or name a regular bundle file with `--bundle` or
`CFGMS_ADMIN_BUNDLE`.

**The renewal window.** The controller refuses renewal outside a 30-day window
before expiry, for an already-expired certificate, and for a revoked serial — a
certificate with most of its life left has no reason to renew early. `--unattended`
is the flag for periodic/cron/systemd-timer invocation: it checks the bundle
certificate's expiry **locally**, before contacting the controller at all, and exits
`0` with no network call when renewal is not yet due — so a job scheduled to run
daily, or even hourly, generates no noise or load until renewal actually matters.
Without `--unattended`, renewal is attempted unconditionally and the controller's
own window check is authoritative.

**The off switch is the bound account, not a lifetime cap.** There is no
total-renewal-count limit and no maximum credential age — a credential may renew
indefinitely. To stop it, disable the bound account
(`POST /api/v1/accounts/{username}` with `disabled: true`, or the equivalent web UI
action): a disabled account's certificate can no longer even authenticate, so the
very next renewal attempt fails, and the host cannot reach the controller for
anything else either.

**When renewal fails.** The error message names the reason (`OUTSIDE_RENEWAL_WINDOW`,
`CERTIFICATE_EXPIRED`, `NO_ACCOUNT_BINDING`, `KEY_REUSE_REJECTED`, or a `401` for a
revoked or disabled-account certificate that never authenticated in the first
place):

- Outside the renewal window: not an error to act on — the certificate is not due
  yet; a scheduled `--unattended` run will pick it up once it is.
- Certificate already expired, or the bound account was disabled: there is no
  recovery through this command. An administrator must mint a fresh enrolment
  token ([above](#minting-and-revoking-an-enrolment-token)) and the host must
  re-enrol from scratch — renewal only ever extends a credential that is still
  alive, never resurrects one that is not.
- Any other failure (network, `503` from a non-leader node, a `5xx`): safe to
  retry: the old certificate is left intact until a new one is confirmed bound, so
  a failed or interrupted renewal never leaves the host without a working
  credential.

Renewal has no RBAC permission gate — the presented certificate is itself the
authorization, matching the "no separate renewal credential" design. It is
leadership-gated on the controller (a non-leader node returns `503`, and the old
credential is left untouched) and records a durable audit event naming the old
serial, the new serial, and the granted marker set.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--unattended` | false | Only contact the controller if the certificate is within its renewal window; exit `0` without renewing otherwise |
| `--url` | bundle's `controller_url` | Controller REST API URL override |
| `--tls-insecure` | false | Skip TLS certificate verification (development only) |
| `--server-name` | — | Override the TLS server name used for certificate verification |

`--bundle`, `--no-bundle`, and `CFGMS_ADMIN_BUNDLE` (the global bundle-discovery
flags — see [Connection Management](../deployment/cfg-operator-guide.md#2-first-connect-bootstrap-bundle--one-time-only)) select which bundle
file is renewed; renewal always uses the resolved bundle's own certificate, never a
session token, even if one happens to be active.

### Permissions

| Permission | Assurance floor | Notes |
|------------|------------------|-------|
| `enrolment-token:mint` | `AssuranceStrong` | Mints a single-use, short-lived token |
| `enrolment-token:revoke` | `AssuranceStrong` | Revokes an unspent token |
| `enrolment-token:list` | none | Read-only; lists tokens without their secret |
| `credential-request:list` | none | Read-only; outside the elevated-assurance surface |
| `credential-request:deny` | none | De-escalation action, mirrors `registration:deny` |
| `credential-request:approve` | `AssuranceStrong` + presence | Decides the marker set and account binding (Issue #3718); signs nothing |
| `enrolment-token:revoke-issued` | `AssuranceStrong` | Revokes every certificate issued from a token and blocks its outstanding requests (Issue #3725) |
| `credential-request:cancel` | `AssuranceStrong` | Cancels an approved-but-uncollected request (Issue #3725) |
| `credential-request:list-orphaned` | none | Read-only; outside the elevated-assurance surface |
| `credential-request:revoke-orphaned` | `AssuranceStrong` | Revokes a listed orphaned certificate (Issue #3725) |
| — (none) | — | `POST /api/v1/credential-renewal` (Issue #3724) has no permission gate; the presented certificate is itself the authorization |
| `osquery:list-catalog` | none | Read-only; gates `GET /api/v1/query/kinds`, which lists the fact kinds, operators and raw-query tables the caller may ask, never query text (Issue #5449, #6542) |

## cfg account — Account Lifecycle and Certificate Credentials (Issue #3582)

Manage web-admin account lifecycle and bound mTLS certificate credentials.
Account commands call the `/api/v1/accounts` REST endpoints. Certificate binding
commands call the `/api/v1/accounts/{username}/certs` endpoints.

Authentication is resolved via the standard session-or-bundle chain (same as all
other `cfg` commands). The server enforces the required permission on each verb.

### cfg account create

Creates a new web-admin account, or resets an existing one (upsert). For a person,
a single-use enrollment magic link is printed once for the admin to share with the
account holder via a secure channel; the person enrolls a browser passkey with it.
For an agent, pass the agent's enrollment request instead: the controller approves
the request's public key on the account, issues no link, and the agent registers its
software authenticator itself (see [Agent software
authenticator](#agent-software-authenticator)).

```
cfg account create [--username <u>] [--tenant-id <t> | --root-scope] [--permission <p>]... [--enrollment-request <text> | --enrollment-request-file <path> | --enroll-authenticator <name>] [--reset-credentials] [--json]
```

Example:

```
cfg account create --username alice --tenant-id acme-corp
# Account provisioned: alice
#   ID:      <uuid>
#   Tenant:  acme-corp
#   ...
#   Enrollment link: deadbeef...
#   (shown once — share with the account holder via a secure channel)
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--username` | — | Account username (required, unless `--enrollment-request` or `--enrollment-request-file` is given: it is then taken from the request, and a different value is refused) |
| `--tenant-id` | — | Scope account to this tenant. With an enrollment request it may be left out: it is then taken from the request, and a different value is refused before anything is sent |
| `--root-scope` | false | Grant cross-tenant root scope (mutually exclusive with `--tenant-id`). With an enrollment request it may be left out: it is then taken from the request, and it is refused for a request made for a tenant |
| `--permission` | — | Permission to grant (repeatable) |
| `--enrollment-request` | — | An agent's enrollment request (`CFGMS-ENROLL-2....`, from `cfg authenticator request`). Approves its public key on the account instead of issuing an enrollment link. The request names the account and its tenant (or root scope); the controller approves it only for that account in that tenant |
| `--enrollment-request-file` | — | Read the enrollment request from this file (`-` for standard input); not combined with `--enrollment-request` |
| `--enroll-authenticator` | — | Same host as the agent: the name of a local software authenticator (`cfg authenticator create`). In one process `cfg` builds its enrollment request in memory, creates the account with the key approved, sets the account's software-authenticator flag and registers the authenticator. Needs `--username` and `--tenant-id` (or `--root-scope`, for a TPM-held authenticator only); not combined with an enrollment request or `--reset-credentials`. See [Admin and agent on the same host](agent-onboarding.md#admin-and-agent-on-the-same-host) |
| `--reset-credentials` | false | Valid only with an enrollment request (`--enrollment-request` or `--enrollment-request-file`): re-keys an existing agent account. It approves the request's key, removes the account's passkeys, ends its web sessions and clears its software-authenticator flag, so the full re-key is `cfg authenticator request` on the agent host, this command, `cfg account software-authenticator <username> --enabled=true` by a root-scope operator (presence tap), then `cfg authenticator enroll` on the agent host. Without a request it is refused; reset a person account with `cfg account update <username> --reset-credentials` |
| `--json` | false | Output as JSON (includes the enrollment link for a person account; for an agent account, the approved key's fingerprint as `enrollment_key`) |
| `--url` | env/bundle | Override controller URL |

With an enrollment request, `cfg` shows the request's fingerprint and tenant before it
sends anything; compare the fingerprint with the one `cfg authenticator request` showed
on the agent host, which guards against a key swapped in transit. Refusals of the
request:

- a request made by an older `cfg` (`CFGMS-ENROLL-1....`) names no tenant: `cfg`
  refuses it before sending, and the controller answers it with
  `400 ENROLLMENT_REQUEST_VERSION`. Make a new request on the agent host with a current
  `cfg`;
- a request made for another tenant (or for root scope when the account is
  tenant-scoped, or the reverse): the controller refuses it with
  `400 ENROLLMENT_REQUEST_WRONG_TENANT` and writes nothing. The message names neither
  tenant;
- a request given together with a `--tenant-id` or `--root-scope` that would move an
  existing account to another tenant or scope: the controller refuses it with
  `409 ENROLLMENT_REQUEST_SCOPE_CHANGE` and writes nothing. A key is never approved in
  the write that moves the account; leave the flags out to keep the account where it is;
- `400 ENROLLMENT_REQUEST_WRONG_ACCOUNT`, `400 ENROLLMENT_REQUEST_WRONG_CONTROLLER` and
  `400 INVALID_ENROLLMENT_REQUEST`: a request made for another username or controller,
  or one that does not verify.

The output shows the
approved key's fingerprint (`enrollment_key`). `cfg account get <username>` shows a
pending approved key with its fingerprint and expiry. With `--reset-credentials` the
request must come from a new authenticator: a request for a passkey the account holds
is refused with `409 ENROLLMENT_REQUEST_CURRENT_CREDENTIAL`. The output ends with a
reminder that a credential reset clears the account's software-authenticator flag and,
if it was set, the `cfg account software-authenticator <username> --enabled=true`
command that sets it again; with `--json` the reminder goes to standard error and standard
output is the controller's response unchanged. Until the flag is set again,
`cfg authenticator enroll` is refused with `403 SOFTWARE_AUTHENTICATOR_NOT_ALLOWED`. See
[Re-key an enrolled agent](agent-onboarding.md#re-key-an-enrolled-agent).

With `--enroll-authenticator`, `cfg` first checks the local record and asks the
controller's read-only pre-check
(`GET /api/v1/software-authenticator/eligibility`, `account:list`, no tap) whether the
tenant allows software authenticators and whether the session may set the flag (a
root-scope caller holding `account:set-software-authenticator` at its assurance level),
reads the account to make sure it does not exist yet (`--enroll-authenticator` only
creates a new account), and for a TPM-held key checks that the TPM can offer its proof.
If any check fails, it creates nothing and names the missing step. Otherwise it takes
two presence taps, one for the create and one for the flag, then registers the
authenticator. If a step after the create fails, the account and its approved key stay,
and the error names the command that finishes the enrollment (`cfg account
software-authenticator <username> --enabled=true` and/or `cfg authenticator enroll
<name>`). The authenticator and the operator's `cfg` credential must be in the same OS
user profile, the agent's, so end the operator's session there with `cfg disconnect`
and remove any admin bundle that user can read before the agent runs; see
[Admin and agent on the same host](agent-onboarding.md#admin-and-agent-on-the-same-host).

The endpoint is gated by the `account:create` permission at `AssuranceStrong` plus a
fresh proof of presence for each request. Any account with a passkey that the
software-authenticator policy permits gives that proof, tenant-scoped accounts
included: a root-scope operator with a passkey, the
[root agent account](../security/SECURITY_CONFIGURATION.md#root-agent-accounts), or a
tenant-scoped account that holds `account:create`. The tap adds no permission. A
tenant-scoped account creates accounts in its own tenant and the tenants below it,
and grants only permissions it holds itself. Without `account:create` the controller answers
`403 INSUFFICIENT_PERMISSIONS`. [Presence-protected actions](#presence-protected-actions)
describes the presence steps for a session opened with `--authenticator`.

A root-scope caller creating an account in a client tenant (`--tenant-id`) also needs an
active [tenant crossing](tenant-management.md#tenant-crossings) into that tenant. A
root-scope operator starts one with `cfg tenant break-glass`; that crossing admits
only the operator who started it. The root agent account cannot start a crossing: it
creates an account in a client tenant only while a grant given by the tenant's MSP
administrator (`cfg tenant grant`) is active. See
[Account creation and module approval need a presence tap](agent-onboarding.md#account-creation-and-module-approval-need-a-presence-tap)
for the identities and an example.

### cfg account list

Lists all web-admin accounts visible to the caller's tenant scope.

```
cfg account list [--json]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--json` | false | Output as JSON |
| `--url` | env/bundle | Override controller URL |

### cfg account get

Gets account identity and status for a single web-admin account. Returns
`tenant_id`, `root_scope`, `permissions`, `disabled` state, and whether an
outstanding enrollment link exists or an approved enrollment key is pending (its
fingerprint and expiry).

```
cfg account get <username> [--json]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--json` | false | Output as JSON |
| `--url` | env/bundle | Override controller URL |

### cfg account update

Updates account permissions and/or disabled state, or resets a person account's
passkeys. All flags are optional — omitted flags retain existing values.

```
cfg account update <username> [--permission <p>]... [--disabled=true|false] [--reset-credentials] [--revoke-set-up] [--json]
```

Example:

```
cfg account update alice --disabled=true
cfg account update alice --permission account:list --permission account:get
cfg account update alice --reset-credentials
cfg account update alice --disabled=true --revoke-set-up
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--permission` | — | Permissions to set (repeatable; replaces the full existing set) |
| `--disabled` | — | Set disabled state: `true` or `false` |
| `--reset-credentials` | false | Person account: revoke the account's existing passkeys, end its web sessions and issue a new enrollment link. Refused for an agent account (see below), and refused with `403 PERMISSION_ESCALATION` when the account holds a permission you do not hold |
| `--revoke-set-up` | false | Also revoke the schedules and triggers the person set up and the workflow versions they published, once the change is written. Sent only when given, and accepted only with `--disabled=true` or `--permission` (a change that can remove access); any other update refuses it locally and sends nothing |
| `--json` | false | Output as JSON |
| `--url` | env/bundle | Override controller URL |

By default a change to an account's access leaves the schedules and triggers the person
set up running under them and the workflow versions they published verifying. With
`--revoke-set-up` each trigger stops with the reason `owner_access_revoked`, cannot be
enabled again and runs only after a person claims it (`cfg workflow trigger claim`), and
every workflow version the person published (including one whose publish began within
about a minute after the revocation) stops verifying until a person who may publish
publishes it again. The output adds `Revoked N schedules and triggers: <ids>` and, when the
controller revoked the publications, `Revoked the workflow versions this person published`.
When the revocation is incomplete, a warning on standard error names the triggers not
revoked (and says when the workflow publications were not revoked) and the retry command,
and the exit status is non-zero; the account change itself was written. The same happens when the controller's answer does not confirm the revocation
(no `revoked_set_up` list, or an answer that cannot be read): cfg prints no "Revoked 0"
line, warns that the revocation could not be confirmed and exits non-zero; and when the
answer does not say whether the workflow publications were revoked (`publications_revoked`
missing, a controller that predates it), cfg warns that they may still verify and exits
non-zero. See what is covered first with `cfg account set-up <username>`.

A reset hands out a credential for the account, so the controller refuses it with
`403 PERMISSION_ESCALATION` when the account holds a permission you do not hold, or
when it is a root-scope account and you are not a root-scope administrator; nothing is
changed. Ask an administrator who holds those permissions to reset it. The same
applies to `cfg account create --reset-credentials`.

`--reset-credentials` is for a person account. An agent account enrolls by an
enrollment request and never gets an enrollment link: when the account's
software-authenticator flag is set, it has an approved key pending, or it holds a CFGMS
software-authenticator credential, the controller refuses the reset with
`409 ENROLLMENT_REQUEST_REQUIRED`. `cfg` then exits non-zero and prints the re-key
steps, in this order:

1. on the agent host, a new authenticator and its request:
   `cfg authenticator create <new-name> --url <controller-url> --ca-cert <controller-ca.pem>` and
   `cfg authenticator request <new-name> --account <username> --tenant-id <its tenant> --output <file>`
   (`--root-scope` instead of `--tenant-id` for a root agent account);
2. `cfg account create --username <username> --enrollment-request-file <file> --reset-credentials`
   (presence tap), which removes the account's passkeys and clears its
   software-authenticator flag;
3. a root-scope operator sets the flag again:
   `cfg account software-authenticator <username> --enabled=true` (presence tap);
4. on the agent host, `cfg authenticator enroll <new-name>`.

See [Re-key an enrolled agent](agent-onboarding.md#re-key-an-enrolled-agent).

### cfg account delete

Deletes a web-admin account via the offboarding cascade: disable → revoke bound
certificates → revoke sessions → delete. Requires `--force` or interactive
confirmation (mirrors `cfg webauthn revoke`).

```
cfg account delete <username> [--force] [--revoke-set-up]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--force` | false | Skip confirmation prompt |
| `--revoke-set-up` | false | Also revoke the workflow versions the person published (before the account is removed) and the schedules and triggers they set up (once it is deleted). Sent only when given |
| `--url` | env/bundle | Override controller URL |

Without `--revoke-set-up`, the workflow versions the person published keep verifying (the
deleted-account record keeps their passkey public keys), and the triggers the person set up
are left as they are: when the
person was not root-bound (not root-scope and not of the root tenant) they keep running;
otherwise a trigger outside the root tenant is refused (`owner_deleted`) and the controller
stops it once it has been refused, fire after fire, for at least five minutes (see
[When the owner's access changes](workflows.md#when-the-owners-access-changes)). With it they are revoked as
for `cfg account update --revoke-set-up`, including the output and the non-zero exit status
when the revocation is incomplete or not confirmed. The person's set-up revocation record,
which revokes their workflow versions, is stored before the account is removed: when it
cannot be stored the delete fails (`SET_UP_REVOCATION_FAILED`), the account stays disabled,
and running the delete again retries both. So after a delete only triggers can be left
unrevoked. The account is gone by then, so `cfg account revoke-set-up <username>` answers
404; the warning names the retry, `cfg account deleted revoke-set-up <id>` (the account ID
is in `cfg account deleted list`), and says that until then the triggers not revoked keep
running, except one outside the root tenant whose owner was root-bound, which is refused as
`owner_deleted` fire after fire and stopped once refused for at least five minutes.

### cfg account set-up

Lists the schedules and triggers an account owns, in the tenants you can see.

```
cfg account set-up <username> [--json]
```

The table has the columns ID, NAME, TYPE, TENANT, STATUS and STOPPED (the stop reason, `-`
when there is none). An account that owns nothing you can see prints
`This account owns no schedules or triggers you can see.` `--json` prints the controller's
answer (`GET /api/v1/accounts/{username}/set-up`). The list needs `trigger:manage` and
`account:get`; without them the controller refuses it, and a revoke can still be asked for.

### cfg account revoke-set-up

Revokes every schedule and trigger the account owns, in every tenant (the response names
only those in tenants you can see), and every workflow version the account published,
without changing the account. Use it to retry an incomplete revocation or to revoke later. It asks
for confirmation unless `--force` is given, and calls
`POST /api/v1/accounts/{username}/revoke-set-up`.

```
cfg account revoke-set-up <username> [--force] [--json]
```

The output and the exit status are those of `--revoke-set-up` on `cfg account update`.

### cfg account deleted

A deleted person's schedules and triggers keep running (unless the person was root-bound;
see `cfg account delete` above) and the workflow versions they published keep verifying
until an administrator revokes what that person set up. `cfg account deleted` keeps that
possible after the delete. A deleted account is named by its account ID: a username can be
used again by a new account.

```
cfg account deleted list [--json]
cfg account deleted set-up <id> [--json]
cfg account deleted revoke-set-up <id> [--force] [--json]
```

`list` prints the deleted accounts in the tenants you can see
(`GET /api/v1/deleted-accounts`, which needs `account:list`), most recently deleted first,
with the columns ID, USERNAME, TENANT (the root tenant for a root-scope account), ROOT
(`yes` for a root-scope account) and DELETED. A stored record that cannot be read is not
listed; for a root administrator the count of such records is printed as a warning on
standard error. A record whose account still exists (a delete that did not complete) is
not listed, and `set-up` and `revoke-set-up` answer that the account is not deleted: use
the account commands on it, or retry the delete.

`set-up` lists the schedules and triggers the deleted account owns, as `cfg account
set-up` does for a live account (`GET /api/v1/deleted-accounts/{id}/set-up`, which needs
`trigger:manage` and `account:get`).

`revoke-set-up` revokes every schedule and trigger the deleted account owns, in every
tenant (the response names only those in tenants you can see), and every workflow version
the person published
(`POST /api/v1/deleted-accounts/{id}/revoke-set-up`, which needs `account:update` and takes
a presence tap, as `cfg account revoke-set-up` does). It asks for confirmation unless
`--force` is given. The output and the exit status are those of `cfg account
revoke-set-up`: the warning on standard error and a non-zero exit status when the
revocation is incomplete (including when the publications were not revoked or the
controller does not say whether they were), with the retry `cfg account deleted
revoke-set-up <id>`. An unknown ID and one outside your scope both answer `deleted account
not found`.

### cfg role assign, cfg role revoke and cfg role assigned

Assign an RBAC role to an account, revoke it, and list the roles an account holds. They
call the RBAC subject routes with the account's ID as the subject, as the web console's
Roles panel does. Each verb first looks the account up by username
(`GET /api/v1/accounts/{username}`), which needs `account:get`; without it cfg says that
`account:get` is missing and sends nothing else.

```
cfg role assign <role-id> --account <username> --justification <text> [--output json]
cfg role revoke <role-id> --account <username> --justification <text> [--revoke-set-up] [--output json]
cfg role assigned --account <username> [--output json]
```

Example:

```
cfg role assign 6f1c2d9e-role --account alice --justification "on-call rotation, ticket OPS-123"
cfg role assigned --account alice
cfg role revoke 6f1c2d9e-role --account alice --justification "left the company" --revoke-set-up
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--account` | — | Username of the account (required) |
| `--justification` | — | `assign` and `revoke`: why the change is made, 10 to 1000 plain-text characters, sent as `X-Justification` (required). A missing or unusable justification is refused before anything is sent |
| `--revoke-set-up` | false | `revoke`: also revoke the schedules and triggers the person set up and the workflow versions they published, once the role is revoked (`?revoke_set_up=true`). Sent only when given |
| `--output json` | text | Print the controller's response unchanged |
| `--url` | env/bundle | Override controller URL |

`assign` first reads the account's roles (`GET /api/v1/rbac/subjects/{account-id}/roles`,
which needs `rbac:list-subject-roles`) and refuses, with nothing assigned, when the account
already holds the role; then it calls `POST /api/v1/rbac/subjects/{account-id}/roles`, which
needs `rbac:assign-role` and takes a presence tap (cfg shows where to approve it). The controller
refuses a system role and a role outside the tenants you can reach, and cfg says which in one
sentence. A role is assigned to accounts of its own tenant (`ROLE_TENANT_MISMATCH` otherwise;
a root-scope account belongs to the root tenant). Two limits can refuse an assignment with
`ESCALATION_BLOCKED`, counted per controller node: more than four assignments to one account
within 2 minutes (and more than two high-privilege roles within 5 minutes), and, after an
account was moved to another tenant, assignments in both tenants within 10 minutes. The exact
rules are in the [REST API reference](../api/rest-api.md#accounts-and-rbac-roles). A role grants an account no permission; those come from the account's permission
list.

`revoke` first reads the account's roles (`rbac:list-subject-roles`) and refuses, with nothing revoked, when the role is not assigned to the account; then it
calls `DELETE /api/v1/rbac/subjects/{account-id}/roles/{role-id}`, which needs
`rbac:revoke-role`. Without `--revoke-set-up` the schedules and triggers the person set up
keep running under them and the workflow versions they published keep verifying, and cfg
prints one line saying so and naming `cfg account revoke-set-up <username>`, which revokes
them later. With it they are revoked as for `cfg account update --revoke-set-up`, with the
same output (`Revoked N schedules and triggers: <ids>`, `Revoked the workflow versions this
person published`), the same warning on standard error and the same non-zero exit status
when the revocation is incomplete or not confirmed (the warning also says that the role itself
was revoked); the retry is `cfg account revoke-set-up <username>`. `--revoke-set-up` also needs `account:update`; without it, or for
an account outside the subject's own tenant or your scope, the controller refuses the whole
request (`403 REVOKE_SET_UP_NOT_PERMITTED`) and revokes nothing, the role included.

`assigned` prints ID, NAME, TENANT, QUERY SET, LIMIT/MIN and DESCRIPTION for each role; the
ID is what `revoke` takes. It needs `rbac:list-subject-roles`. When the account has an
[own query set](#cfg-query-set--query-sets), a line after the list names it.

### cfg account bind-cert

Binds an mTLS certificate serial to a web-admin account. A serial can be bound
to at most one account at a time.

```
cfg account bind-cert <username> --serial <s> [--label <l>] [--fingerprint <f>]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--serial` | — | Certificate serial number (required; 1-40 alphanumeric chars) |
| `--fingerprint` | — | Certificate fingerprint (optional; stored for audit correlation) |
| `--label` | — | Human-readable label for the binding |
| `--url` | env/bundle | Override controller URL |

### cfg account certs

Lists all mTLS certificate bindings for a web-admin account, including each
binding's last-used timestamp (Issue #3715) — the compensating control for
allowing credentials that renew themselves indefinitely: a host that no longer
needs its credential becomes visible because its binding stops accumulating
recent `Last used` activity.

```
cfg account certs <username> [--json]
```

Example:

```
cfg account certs alice

Certificate bindings for alice (2):

  [1] Serial:   12345
      Label:    primary laptop
      Bound at: 2026-08-01T00:00:00Z
      Last used: 2026-08-20T12:30:00Z

  [2] Serial:   67890
      Bound at: 2026-08-15T00:00:00Z
      Last used: never
```

`Last used` renders `never` when the binding has not yet been used to
authenticate — including every binding created before this story shipped.
This is an explicit value, not a blank line or a zero-value date: the
underlying `last_used_at` field is optional and is omitted from the JSON
response entirely until the certificate's first successful authentication.
The timestamp is recorded on a best-effort, coalesced basis (at most once
every few minutes per certificate) and is observational only — it never
affects whether a request is authorised.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--json` | false | Output as JSON |
| `--url` | env/bundle | Override controller URL |

### cfg account revoke-cert

Revokes an mTLS certificate via the controller CA and removes its binding.
This is irreversible — the certificate is added to the CRL. Requires `--force`
or interactive confirmation.

```
cfg account revoke-cert <username> <serial> [--force]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--force` | false | Skip confirmation prompt |
| `--url` | env/bundle | Override controller URL |

### cfg account revoke-enrollment-link

Revokes the account's outstanding enrollment link, so a leaked link can no
longer register a passkey. Nothing else changes: the account's passkeys, bound
certificates and sessions keep working. For a person account a new link is issued with
`cfg account update <username> --reset-credentials`, which is a full credential
reset: it also removes the account's passkeys and ends its web sessions (see
[cfg account update](#cfg-account-update)). An agent account gets no link: it is
re-keyed with a new enrollment request (see
[Re-key an enrolled agent](agent-onboarding.md#re-key-an-enrolled-agent)), and setting
its software-authenticator flag revokes any link still outstanding. There is no confirmation
prompt: revoking a link is a containment action. On success it prints one line,
`Enrollment link revoked (account: <username>)`, and never prints a link.

```
cfg account revoke-enrollment-link <username>
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | env/bundle | Override controller URL |

The command calls `POST /api/v1/accounts/{username}/enrollment-link/revoke`,
gated by the `account:revoke-enrollment-link` permission at `AssuranceStrong`
(no presence proof). The controller refuses, and `cfg` says so, when:

- the account has no outstanding link (never issued, already redeemed, already
  revoked or expired): `account "<username>" has no outstanding enrollment link`;
- the account does not exist: `account "<username>" not found`;
- the account was modified concurrently: `account "<username>" was modified
  concurrently; run the command again`.

### cfg account revoke-enrollment-key

Revokes the approved enrollment key of an agent account that has not yet registered,
so the approval can no longer be used. The account and its other credentials are
unchanged. The revocation is audited as `account.enrollment_key.revoked`. A new key is
approved with `cfg account create --username <username> --enrollment-request-file <path>`;
`--reset-credentials` is not needed, because the account holds no passkey while its key
is pending, and without a reset the software-authenticator flag stays as it was. To
replace the key of an agent that has already registered, use the full re-key sequence
in [Re-key an enrolled agent](agent-onboarding.md#re-key-an-enrolled-agent): request,
`cfg account create --enrollment-request-file <path> --reset-credentials`, the flag set
again, then `cfg authenticator enroll`.

```
cfg account revoke-enrollment-key <username>
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | env/bundle | Override controller URL |

The command calls `POST /api/v1/accounts/{username}/enrollment-key/revoke`, gated by
the `account:revoke-enrollment-link` permission. It is refused when the account has no
approved key pending.

### cfg account rotate-cert

Atomically binds a new certificate serial and revokes the old one in a single
resumable operation. Safe to retry if interrupted — a repeated call with the
same arguments completes the rotation without a second bind or revocation.

Rotation revokes the old serial through the CA, so it is irreversible in the
same way `revoke-cert` is and takes the same guard: `--force` or interactive
confirmation.

```
cfg account rotate-cert <username> <old_serial> --new-serial <s> [--force]
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--new-serial` | — | New certificate serial number (required) |
| `--fingerprint` | — | New certificate fingerprint (optional; for audit) |
| `--force` | false | Skip confirmation prompt |
| `--url` | env/bundle | Override controller URL |

### Revoking what an account set up in the web console

Changing a person's access does not stop the schedules and triggers they set up or the
workflow versions they published: by default the triggers keep running, the person stays
their owner and the published versions keep verifying. In the web console, the
**Accounts** screen offers an explicit choice, off by default, **Also revoke the
schedules, triggers and workflow publications this person set up**, in the confirm step of each change that
takes access away: disabling the account, saving a permission list that lacks a
permission the account holds now, revoking one of its roles and deleting it. Enabling
an account and adding permissions do not offer it. The choice shows what it covers, read
from `GET /api/v1/accounts/{username}/set-up`: each schedule or trigger the account owns
that you can see, with its name, type, tenant and status, or "This person owns no
schedules or triggers you can see." The workflow versions the person published are not
listed; the revocation covers them all. The list needs `trigger:manage` and `account:get`.
When it cannot be loaded (for example without those permissions) the dialog says so
and the choice stays available; the account change is never blocked by it. The flag is
sent (`revoke_set_up`) only when the box is checked.

After the change the screen says how many schedules and triggers were revoked and their
IDs, and that the workflow versions the person published were revoked. When the controller
reports the revocation as incomplete, or its answer does not confirm the revocation, the
screen names the triggers that could not be revoked, says when the workflow publications
were not revoked or the controller did not say whether they were, and offers
**Retry revoke**, which calls the standalone route; after a delete it calls the
deleted-account route (`POST /api/v1/deleted-accounts/{id}/revoke-set-up`), and the
screen says that until the retry succeeds the triggers not revoked keep running, except one
outside the root tenant whose owner was root-bound, which is refused as `owner_deleted` fire
after fire and stopped once refused for at least five minutes.

Each account row also has **Revoke what this person set up**, which lists the same
things and, after a confirmation, revokes them without changing the account
(`POST /api/v1/accounts/{username}/revoke-set-up`, which needs `account:update`). The
console does not hide the action from a caller without that permission; the controller
refuses it and the dialog shows the refusal.

The **Deleted accounts** tab lists the deleted accounts you can see
(`GET /api/v1/deleted-accounts`): username, tenant (marked root scope for a root-scope
account), when it was deleted and the account ID, and, for a root administrator, a count
of stored records that could not be read when there are any. Each row has **Revoke what this person set up**, with the
same confirmation (listing the schedules and triggers the deleted account owns, from
`GET /api/v1/deleted-accounts/{id}/set-up`) and the same outcome display and **Retry
revoke** as for a live account (`POST /api/v1/deleted-accounts/{id}/revoke-set-up`, which
needs `account:update`). Until it is used, a deleted person's triggers keep running
(unless the person was root-bound) and the workflow versions they published keep verifying.

See [Workflow Triggers: when the owner's access changes](workflows.md#when-the-owners-access-changes)
and [REST API: what an account set up](../api/rest-api.md#what-an-account-set-up).

## cfg query — Questions about the fleet

A question names a kind of fact and filters, or it is a raw query in SQL. The controller picks
the source of a kind of fact:
*stored* facts come from the DNA and tags it holds, and no device is contacted; *live* facts
are asked of the connected devices. A *mixed* kind is live on some platforms and stored on
others: `software` asks Linux and macOS devices and reads the DNA of Windows devices, without
contacting them; `firewall_state` asks macOS devices and reads the DNA of Windows devices. The Windows software list holds the programs installed for the whole machine only; the
answer says so in a note under the first line. A question needs a role whose
[query set](#cfg-query-set--query-sets) holds the kind. See
[Questions about the fleet](../api/rest-api.md#questions-about-the-fleet) for the rules.

A question needs a strong sign-in and no presence tap: an admin bundle (`--bundle` or
`CFGMS_ADMIN_BUNDLE`), or a session opened with `--authenticator`. A stored `cfg login` session is
Basic: it can list the kinds, and a question with it ends with a message that names `--bundle`.

```bash
cfg query kinds
cfg query os --selector all
cfg query services --selector acme/all --where "status equals failed"
cfg query os --device <device-id> --device <device-id>
cfg query raw "SELECT name, version FROM os_version" --selector all
cfg query raw - --selector acme/all < query.sql
```

`cfg query kinds` lists the kinds your query sets allow in your own tenant, with their source, the
platforms of each live and mixed kind, their columns and the operators. Then it says whether raw
queries are allowed there. When they are, it lists the raw tables with their platforms and
columns.

`cfg query raw "<sql>"` sends one `SELECT` to the connected devices. It needs a query set with
`allow_raw`, and it may read only the tables of such sets. It takes the same `--selector`,
`--device`, `--within` and `--json` as `cfg query <kind>`, and prints and exits in the same way.
The columns of a device come back sorted by name, not in the order of the `SELECT`. An account can run 2 raw
queries at the same time on one controller node; the message of one more says so.
It does not take `--where`: write the condition in the SQL. `-` in place of the SQL reads it from
standard input; `--within -` cannot be used with it. When the controller refuses the query, `cfg`
prints the reason. The page `/query` offers the same choice, **By kind** or **Raw query**, to an
account whose sets allow both, and only the SQL field when they allow raw queries and no kind.

`cfg query <kind>` takes exactly one of `--selector`, `--device` (repeatable) and `--within`.
`--where "<column> <operator> <value>"` is repeatable; the value may be empty and may hold spaces, but not at its start.
The operators are `equals`, `not_equals`, `contains`, `starts_with`, `greater` and `less`. The last two
take a column of numbers or versions, and compare a version part by part: `1.10` is greater than `1.9`.
In the kind `os` the numbers at the start decide for a version with more text: `13 (trixie)` is greater than `12`.
The answer says how many rows it could not compare, for example a package version with letters, or
`13 (trixie)` with `13`.

To narrow in steps, save an answer with `--json` and ask only the devices that had rows:

```bash
cfg query services --selector acme/all --where "name equals sshd.service" --json > a.json
cfg query processes --within a.json --where "name equals sshd"
```

`--within -` reads the answer from standard input. A saved answer of `cfg query raw --json` works
with `--within` in the same way.

The first line of the text output counts the devices by outcome and names the source and the time
of the question. One table holds the rows of all devices; `AGE` is the age of the facts of the
device when the question was asked, or `time unknown`. When the source of the answer is `mixed`,
a `SOURCE` column after `AGE` says `live` or `stored` for the device of each row, and the lists
of devices that answered in part or with no matching rows say it too. The page `/query` shows the
same beside the name of the device, and in those two lists. Blocks after it list the devices that
answered in part, answered with no matching rows, were not reached (with the time last seen and the reason),
failed, have no data, cannot be asked on their platform, or that your query sets do not allow you to
ask. Every device of the answer is shown. When a role's question limit is reached, `cfg` says
after how many seconds to try again.

### Devices need the osquery module for live questions

A device answers a live question, or a raw query, only when the `osquery` module of the publisher
`cfgms` is installed on it. The steward installer does not carry this module. Without it the
device is `failed` with "osquery is not installed on this device". Stored facts do not need it.
The steps are those of every module that is not in the installer:

1. A signed bundle is in the git repository `osquery` below the `cfgms` entry of
   `module_sources`, with its version as the tag
   ([publishing](../operations/module-publishing.md#2-publishing-a-module)).
   `scripts/osquery-release` builds this bundle.
2. The configuration of the device names the module and the version of that bundle:

   ```yaml
   required_modules:
     - name: "cfgms/osquery"
       version: "0.2.0"
   ```

3. The first upload of such a configuration fetches the bundle and is refused with
   `REQUIRED_MODULE_NOT_APPROVED`. [Approve it](../operations/module-publishing.md#4-approving-a-module)
   with `cfg module approve cfgms/osquery@0.2.0`, then upload the configuration again.

The device installs the module when it applies the configuration, and answers live questions from
then on, without a restart.

"no connection of the device for live questions was found" has another cause than the module: the
device is `not_reached`. It is off or cannot reach the controller, its steward is a version that
cannot answer live questions, or its steward only reports a security refusal and takes no requests.
In a cluster where [`internal_delivery_listen_addr`](../reference/config-schema.md) is not set on every
node, it can also be connected to another node.
Look at the last contact and the steward version of the device (`cfg steward status`).

## cfg query-set — Query Sets

A query set names what an account may ask devices for. The controller uses the sets of the roles
of an account for a [question about the fleet](../api/rest-api.md#questions-about-the-fleet). See
[Query sets](../api/rest-api.md#query-sets) for the rules.

An account may also have a query set of its own. That set decides alone what the account may
ask, in place of the sets of its roles, in every tenant that one of its roles reaches. In a
tenant that no role reaches it grants nothing, and a set that no longer exists or that the
account may not have grants nothing. The question limit still comes from the roles. See
[Own query set of an account](../api/rest-api.md#own-query-set-of-an-account).

```bash
cfg query-set list
cfg query-set show <set-id>
cfg query-set kinds
cfg query-set create --name helpdesk --fact-kind os,uptime --table uptime
cfg query-set create --file set.yaml
cfg query-set update <set-id> --fact-kind uptime,processes --table uptime,processes
cfg query-set delete <set-id>
cfg role set-query-set <role-id> --query-set <set-id> --justification "<text>"
cfg role set-query-limit <role-id> --per-minute <n> --justification "<text>"
cfg role assigned --account <username>
cfg account set-query-set <username> --query-set <set-id> --justification "<text>"
cfg account set-query-set <username> --remove --justification "<text>"
cfg account show-query-set <username>
```

`cfg account set-query-set` gives an account its own query set, or takes it away with
`--remove`. Give exactly one of `--query-set` and `--remove`. cfg looks the account up by
username, which needs `account:get`. The change needs `rbac:update-role` and a passkey tap,
and automation cannot do it. `cfg account show-query-set` shows the own set and needs
`account:get` and `rbac:list-subject-roles`.

`cfg query-set create --help` lists the flags and the YAML file fields (`name`,
`description`, `tenant_id`, `fact_kinds`, `tables`, `allow_raw`). `allow_raw` allows raw queries,
for people and agent accounts alike; API keys and scripts may not write one. Create, update, delete and
`cfg role set-query-set` each ask for a passkey tap, and automation cannot do them.
`cfg query-set kinds` marks the tables that show command lines or script text, and lists the
risky tables, with the platforms on which a query over them is refused, and the reason.
`set-query-set` changes the query set
alone, so a permission change made to the same role at the same time is kept.

`cfg role set-query-limit` sets the questions one holder of the role may ask in a minute (1 to
6000); it asks for a passkey tap too, and automation cannot do it. `POST /api/v1/query`
and `POST /api/v1/query/raw` count the questions and enforce the limit.
`cfg role assigned` shows the set and limit of each role. When the account has an own set, a
line after the list names it and says that it decides alone, in place of the sets of the
roles. With `--output json` it prints the roles only. For the Tenant Agent role, and what
to do for an existing tenant, see [Query limit](../api/rest-api.md#query-limit).

### Query sets in the web console

The **Query sets** page (`/query-sets`) lists the sets and shows the fact kinds and tables of
each. It creates, changes, copies and deletes the sets of a tenant. A shipped set, and a set of
a tenant above yours, can only be copied. In the form a fact kind brings the tables it needs, and
removing it removes them again, except a table that another picked kind needs or that was picked
before without a kind. The **Roles** tab of **Accounts** shows the query set and question limit of each role and
changes them, with a justification. Each change asks for a passkey tap. The page offers a change
only to a root-scope account, or to an account whose own permissions include it and that can
read its own account record.

On the **Accounts** tab, the expanded row of an account shows its own query set. It says either
"No own set: the sets of the roles count", or names the set that counts alone in place of the
sets of the roles. **Change own query set** sets or removes it, with a justification and a
passkey tap. A person who may not read the value does not see this part of the row.

## Agent software authenticator

`cfg authenticator` manages software WebAuthn authenticators: P-256 keys bound to
one controller's RP ID and origin, for operators and agents that have no hardware
key or browser. This section covers creating, listing, deleting and registering
them; later steps (headless login) are documented under their own sub-headings
here as they ship.

```
cfg authenticator create <name> --url <controller URL> [--rp-id <id>] [--origin <origin>] [--ca-cert <file>] [--label <text>] [--key-provider platform|store|tpm]
cfg authenticator list [--json]
cfg authenticator delete <name> [--force]
cfg authenticator request <name> --account <username> (--tenant-id <tenant> | --root-scope) [--output <path>] [--json]
cfg authenticator enroll <name>
cfg webauthn register --username <user> --authenticator <name> [--label <text>]
```

**`create`** generates a P-256 key and a random credential ID and stores the
authenticator as one encrypted record. Where the key itself lives depends on
`--key-provider` (see [Where the key lives](#where-the-key-lives)). Nothing is sent
to the controller, so a new authenticator is listed as not registered.

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | — | Controller URL (required, must be `https`) |
| `--rp-id` | host of `--url` | WebAuthn RP ID |
| `--origin` | `scheme://host[:port]` of `--url` | WebAuthn origin; must be `https`, with a host that is the RP ID or a subdomain of it |
| `--ca-cert` | — | PEM file with the CA certificate that signs the controller's TLS certificate; stored in the record |
| `--label` | — | Free-text label |
| `--key-provider` | `platform` on Windows; on Linux and macOS the TPM, else the OS keychain, else a refusal | `platform`: a non-exportable per-user key in the Windows platform key provider (Windows only; refused elsewhere). `store`: the key is kept in the encrypted credential store, the file store; it is never chosen unless named, and on Linux and macOS `create` warns about it. `tpm`: the key is created inside the host TPM 2.0 (Linux with `/dev/tpmrm0`, Windows with a TPM 2.0; refused on macOS), see [`tpm`](#where-the-key-lives). With no value on Linux and macOS, see [Default selection on Linux and macOS](#where-the-key-lives) |

Names are 1-64 letters, digits, `.`, `_` or `-`, starting with a letter or digit.
`create` refuses a name that already exists and leaves the existing record
untouched; delete it first to replace it. `http://` for `--url` or `--origin` is
refused before anything is written. There is no option to skip TLS verification
and no way to export the key.

**`list`** shows name, RP ID, origin, credential ID (base64url), whether the
authenticator is registered, and its protection level (`platform`: a
non-exportable key in the Windows platform key provider; `keychain`: the key is
in the OS keychain; `tpm`: the key is inside the host TPM; `store`: the key is in
the encrypted credential store, shown as `store (file store)`). `--json` prints
the same fields, plus the label and controller URL, as a JSON array; the
protection value there is `store` for the file store. Key material is never printed by any command.

**Root agent accounts.** The controller can also allow a software authenticator for
one dedicated root-scope agent account, so an agent can use presence-gated actions
such as module approval (ADR-021 Amendment 11). It needs
`webauthn.allow_software_authenticators.root_agent_accounts: true` in
`controller.cfg` (an operator edit and a controller restart), and the account must
carry the software-authenticator flag, must not be `cfgms-admin`, must hold no bound
admin certificate and must hold only software credentials. A root agent account
requires a key held in a TPM, and the controller verifies it: create its
authenticator with `--key-provider tpm`, which makes the key inside the host TPM
and lets `cfg` prove that to the controller at registration (see
[Registering with a controller](#registering-with-a-controller)). The controller
refuses every registration on a root agent account (the account carrying the flag, whatever
AAGUID the credential claims) that does not carry a TPM attestation whose
endorsement certificate chains to a TPM manufacturer root the operator configured in
`controller.cfg` (`webauthn.allow_software_authenticators.root_agent_tpm_roots`, see
[Root agent accounts](../security/SECURITY_CONFIGURATION.md#root-agent-accounts)); with no
root configured, every such registration is refused. A host with no usable TPM cannot
create one, a TPM whose endorsement certificate is not in NV storage is unsupported,
and macOS cannot, so a root agent account is not available from macOS. A credential on a root
agent account with no recorded TPM attestation, such as one registered before this
requirement, is inert and still listed; it also makes the account "already enrolled",
so a human root caller revokes it (`cfg webauthn revoke`) before the new authenticator
registers. A session
for a flagged root account holds only a fixed set of 16 permissions rather than full
administrator breadth, and still needs a crossing to act below the root tenant; see
[Software authenticators](../security/SECURITY_CONFIGURATION.md#software-authenticators).

<a id="registering-with-a-controller"></a>**Registering with a controller.** A new authenticator is registered by one of two
paths. Either way the controller must allow software authenticators for the
account, and on success `cfg authenticator list` shows the record as registered and
the record holds the account's user handle. If the controller refuses (for example
HTTP 403 `SOFTWARE_AUTHENTICATOR_NOT_ALLOWED`), the record stays unregistered, the
command exits non-zero and prints the server's code.

A `tpm` authenticator sends the controller a TPM proof when it registers: the
begin request carries the TPM's endorsement key certificate and the public part of
an attestation key derived from the endorsement hierarchy. When the controller
answers with a TPM challenge, `cfg` has the TPM activate it and the registration
carries a TPM attestation (WebAuthn attestation format `tpm`) that certifies the
credential key. A `store` or `platform` authenticator, or a controller that sends
no challenge, registers with attestation `none` as before. If the controller
refuses the registration with `TPM_ATTESTATION_REQUIRED`, the account requires a
TPM-held key: create a new authenticator with `--key-provider tpm` on a host with a
TPM and register that one instead.

- **`cfg authenticator request <name> --account <username> --tenant-id <tenant>`**
  makes the authenticator's enrollment request: its public key and credential ID for the
  named account in the named tenant, signed by that key (`CFGMS-ENROLL-2....`). It holds
  nothing secret and may travel by any channel. `--account` must be a controller account
  username (3-64 characters: alphanumerics, `.`, `_`, `-`, starting with an
  alphanumeric); any other name is refused before anything is built. Exactly one of
  `--tenant-id <tenant>` (1-128 characters of printable ASCII without whitespace) and
  `--root-scope` (a root agent account) is required. The account and tenant are kept in
  the authenticator's record for `enroll`. It prints the request, its fingerprint
  (`XXXX-XXXX-XXXX-XXXX`) and the tenant (`Tenant: <tenant>` or `Tenant: root scope`);
  `--output <path>` writes only the request text to a file and prints the fingerprint,
  the tenant and the path. `--json` prints one object with `account`, `tenant_id` (or
  `root_scope: true`), `authenticator`, `credential_id`, `fingerprint` and the request
  text as `enrollment_request`, also when `--output` is given (the object then names the
  file as `output_file`). The administrator passes the request to
  `cfg account create --enrollment-request` (or `--enrollment-request-file`) and
  compares the fingerprint `cfg` shows with this one. The controller approves the key
  only for that account in that tenant, stores the approved key on the account and
  issues no enrollment link.
- **`cfg authenticator enroll <name>`** registers the authenticator on the account
  that approved its key, in a live WebAuthn ceremony with a fresh controller
  challenge. It needs no link or token. Before the authenticator answers the
  controller's options, `enroll` prints the account and the tenant (or root scope) the
  controller reports for the approval, and refuses to register when that is not the
  tenant the record's request was made for, or when the controller reports none. The controller accepts only the approved key;
  a different key is refused, and a refused attempt does not use up the approval. The
  approval is single use and expires after the controller's enrollment link TTL
  (`registration.enrollment_link_ttl`). `enroll` verifies the controller with the
  record's `ca_cert_pem`. The record's `--label`, if any, is stored on the
  credential. An authenticator that is already registered is refused before anything
  is sent. A root agent account needs an authenticator created with
  `--key-provider tpm`: for any other, the controller refuses the registration with
  `TPM_ATTESTATION_REQUIRED` (begin) or `ENROLLMENT_PROOF_REQUIRED` (finish), and
  `enroll` names that remedy; the new authenticator needs its own request approved.
- **`cfg webauthn register --username <user> --authenticator <name>`** registers the
  authenticator on an existing account through the admin register routes. It still
  needs the admin bundle (mTLS certificate); a session alone fails with the
  mTLS requirement error (ADR-021 §7). `--label` is passed through to the
  controller. Without `--authenticator` the command keeps refusing and points at
  browser enrollment.

**`delete`** removes the record after a confirmation prompt (`--force` skips it),
and for a `platform` authenticator first deletes its key from the platform key
provider. A `tpm` authenticator has nothing to remove from the TPM: its key is a
wrapped blob in the record. It does not contact the controller: the controller keeps listing the
credential until it is revoked with `cfg webauthn revoke <credential-id>`. A
record that cannot be read can still be deleted; `delete` then warns that any
platform key it named could not be located. A key that is already gone, or whose
provider is no longer available, does not stop `delete`. If the key exists but
cannot be deleted, or the record names a key that `cfg` never creates, `delete`
keeps the record and fails; with `--force` it deletes the record anyway, leaves
the key, and warns.

#### Where the key lives

This section is about the authenticator's own key, made once by `create`. The device
key of a session, made at each sign-in, is a different key kept in its own keychain
item; see [The device key of a session](#the-device-key-of-a-session).

**Windows (default, `platform`).** `create` makes the P-256 key in a CNG key
storage provider as a persisted, sign-only, per-user key (not a machine key) with
export policy none: the Microsoft Platform Crypto Provider (the TPM) when it can
hold a key, otherwise the Microsoft Software Key Storage Provider. The private key
bytes never exist in the `cfg` process or on disk; signing happens inside the
provider. The record stores only the provider name and key name. `create` prints
which provider holds the key. When no platform key provider is available at all,
`create` without `--key-provider` falls back to `store` and says so; an explicit
`--key-provider platform` fails instead. Moving an existing authenticator between
providers is not supported: delete it and create it again.

What non-exportable protects, and what it does not:

- It keeps the key out of `cfg`: the credential store, a copied record, a backup
  or a memory dump of `cfg` does not contain the key, and no CNG call returns it.
- With the Platform Crypto Provider the key never leaves the TPM, so it cannot be
  used from another machine.
- With the Software Key Storage Provider, export policy none is enforced by the
  provider, and the key is persisted in the user's profile under DPAPI. A process
  running as the same user with tooling that reads DPAPI-protected key files can
  still recover it. This is stronger than `store` against casual reads, but not
  hardware protection. `create` says when the TPM could not hold the key, and
  `list` shows which provider holds each key (the `KEY PROVIDER` column, and
  `key_provider` in `--json`).
- Neither provider stops a process running as the same user on the same machine
  from asking the provider to sign with the key. Treat the authenticator as a
  credential of that user, as with `store`.

**Default selection on Linux and macOS (no `--key-provider`).** `create` puts the
key in the strongest store the host has, in this order, and `list` shows which one
it used:

1. **TPM (Linux).** When the host has a usable TPM 2.0 the key is created inside
   it, as for `tpm` below. The key is non-exportable. The endorsement key
   certificate is not required here: it is needed only for the attestation a root
   agent account requires, and `--key-provider tpm` keeps requiring it.
2. **OS keychain.** Otherwise the key is stored through the OS keychain: the login
   Keychain on macOS, or the Secret Service on Linux when a session bus exposes an
   unlocked collection. The record holds the protection `keychain` and the name
   of the keychain item (`cfgms/authenticator/<credential ID>`), never key bytes.
   The Linux kernel session keyring is never used for an authenticator key: it is
   lost at logout and reboot, so a key kept there would disappear.
3. **Neither available** (for example headless Linux with no TPM and no Secret
   Service). `create` exits non-zero, creates nothing, and says that no TPM and no
   OS keychain is available. Enable a TPM or virtual TPM, run a Secret Service, or
   pass `--key-provider store` to accept the file store and its risk. It never
   falls back to the file store on its own.

An older `cfg` cannot use a `keychain` record: it refuses it as an unknown
protection, and its `delete` removes only the record, not the keychain item.

**`store` (`--key-provider store`; named on every platform, the Windows fallback).**
The key is kept, PKCS#8-encoded, inside the encrypted record: the file store. On
Linux and macOS it is never chosen silently; `create` prints a warning on stderr
that the key is encrypted with values any process running as the same user can
read, so code running as that user can recover it. It exists so a host with no TPM
and no OS keychain, such as headless Linux, can still hold an authenticator for a
tenant agent account. A root agent account cannot use it: the controller requires
TPM attestation, which only `--key-provider tpm` produces. A record written by an
older `cfg` with protection `store` keeps loading, signing, listing and deleting.

**`tpm` (`--key-provider tpm`; Linux and Windows).** `create` makes the P-256
credential key inside the host TPM 2.0, through `/dev/tpmrm0` on Linux or the TPM
Base Services on Windows, as a signing key that is fixed to that TPM and its
parent and generated by the TPM. The record stores only the TPM-wrapped public and
private key blobs, never key bytes; the blobs are useless on any other TPM, and
signing happens inside the TPM. There is no fallback: with no usable TPM,
`--key-provider tpm` refuses with a message that a root agent account needs a
TPM-held key, and creates nothing. macOS is refused as unsupported. Requirements
and limits:

- The TPM must hold an endorsement key certificate in NV storage (the TCG
  locations 0x01C00002 for an RSA 2048 key or 0x01C0000A for an ECC P-256 key). A
  TPM whose endorsement certificate is not in NV storage is unsupported, and `create`
  refuses it. Intermediate certificates are not read from the TPM.
- On Windows the TPM is used directly through TBS, not through the CNG Platform
  Crypto Provider that `platform` uses. Whether a standard (non-administrator)
  user may create the endorsement-hierarchy key and read the endorsement
  certificate depends on the host and has not been measured on real hardware.
- As with the other protections, any process running as the same user on the
  same machine can ask the TPM to sign with the key, so treat it as a credential of
  that user.

**What each store protects on Linux and macOS.** Only the TPM path stops code
running as the agent's user from extracting the key. The macOS Keychain item
(written through the `security` command, which receives the value as a process
argument for a moment) and the Linux Secret Service item do not stop another
process of the same user from reading the key while the keychain is unlocked; they
do take the key out of a file whose decryption inputs sit beside it. No path stops
a process running as the same user from asking for a signature.

**The record:** `<user config dir>/cfgms/credentials/authenticator.<name>.enc`,
a versioned JSON record (version, name, credential ID, the PKCS#8 key for `store`,
the provider and key name for `platform`, the keychain item name for `keychain`,
or the wrapped public and private key blobs for `tpm`, RP ID, origin, controller URL,
optional CA certificate, user handle, registered flag, protection) encrypted by
the same credential store as the signing key above. The directory is
private to the current user: mode 0700 on Linux and macOS, and an ACL for the
current user and SYSTEM on Windows. The record has no AAGUID field; every response
carries the fixed CFGMS AAGUID, and no flag, environment variable or config changes
it. A record with an unknown `version` is rejected with an error naming the version;
there is no migration, so delete the authenticator and create it again.

**On-disk protection of the record by OS** (for `store`, this is the protection
of the key itself):

| OS | Protection of the record file |
|----|----------------------------|
| Linux | AES-256-GCM, key derived from the machine ID (`/etc/machine-id`, or a per-directory identity file where it is absent) and a per-store salt; file mode 0600 in a 0700 directory |
| macOS | AES-256-GCM, key derived from the hardware platform UUID and a per-store salt; file mode 0600 in a 0700 directory |
| Windows | User-scope DPAPI, with entropy derived from the machine GUID and a per-store salt; protected ACL for the current user and SYSTEM |

**Limits:**

- On Linux and macOS (and on Windows with `--key-provider store`) the encryption
  key is derived from values any process running as the same user can read, so
  any such process can decrypt the key. The
  encryption protects against a copied file, a backup or a synced config directory,
  not against code running as the operator. Treat the authenticator as a credential
  of that user.
- A `store` key is not moved to the TPM, Secure Enclave or OS keychain, so it
  works on headless hosts; that is why `--key-provider store` must be named.
- A record decrypts only for the same user on the same machine; copy it elsewhere
  and `list` fails with the credential store's different-user-or-machine error;
  delete the authenticator and create it again there.
- The stored web session of an authenticator (see
  [Running commands with `--authenticator`](#running-commands-with---authenticator))
  is bound to a device key, and the controller accepts it only with a proof signed by
  that key, so a copy taken to another machine is refused there. The session and its
  key are kept only in the OS keychain and are readable by code running as the same
  user, like a person's stored session.
- The software authenticator's user-verified flag only shows that the holder can
  use the key; it does not verify a person.

### Running commands with `--authenticator`

With `--authenticator <name>` (or `CFGMS_AUTHENTICATOR=<name>`), every `cfg`
command that uses a session or admin bundle (everything except `cfg webauthn ...`,
which only ever uses the admin bundle) uses the web session of that authenticator
for the command:

```
cfg login --authenticator agent-1
cfg --authenticator agent-1 token list
CFGMS_AUTHENTICATOR=agent-1 cfg token list
cfg disconnect --authenticator agent-1
```

The login is the controller's usernameless passkey login: `cfg` fetches the
pre-session CSRF token, begins the login, signs the challenge with the
authenticator's key, and finishes. The session is an ordinary web session (cookie
and CSRF token) with the same permissions as any other web session, and it is sent
over `https` to the controller the authenticator is bound to. It is stored in the
OS keychain in its own entry for each authenticator, `cfgms/authenticator-session/<name>`.
A person's session (`cfgms/active-session`) is not touched, no browser opens and no
`cfg connections` entry is created.

Each login makes a new device key for the session (see
[The device key of a session](#the-device-key-of-a-session)), and every request of the
session carries a proof signed with it. The key is in the host's secure chip where
there is one, and the keychain item `cfgms/session-key/<thumbprint>` then holds a
reference to it; otherwise the item holds the key. It is not the authenticator's own
key.

- **`cfg login --authenticator <name>`** (or `CFGMS_AUTHENTICATOR=<name> cfg login`)
  logs in and stores the session. `--url` is not needed: the authenticator's
  controller URL is used, and a given `--url` must equal it. It prints
  `Logged in with authenticator "agent-1" (expires 2026-12-01T02:15:00Z)`. When a
  session of that authenticator was already stored, the new session replaces it and
  the replaced one is ended on the controller. On a host where no OS keychain is
  available it fails before any network call.
- **Reuse.** `cfg --authenticator <name> <command>` uses the stored session: no
  login at the start and no logout at the end. When there is no stored session yet,
  the command logs in and stores one, so running `cfg login --authenticator` first
  is optional.
- **Cookie rotation.** The controller rotates the session cookie as the session is
  used. `cfg` writes the new value back to the keychain entry after each response
  that rotates it. When several `cfg` processes use one authenticator they share the
  entry. Before each request `cfg` reads the entry and, when another `cfg` process
  wrote a value there that this process has not held yet, sends that value, so
  parallel processes of one authenticator do not send a value another process
  already rotated away. When the entry changes while a request is on its way and the
  controller answers with a `401` that says the session is not valid, `cfg` reads
  the entry once more and repeats the request with the value it now holds; it logs
  in again only if that does not help.
- **Automatic login again.** When the stored session is missing or past its absolute
  expiry, `cfg` logs in with the same authenticator and stores the new session. A
  stored session that the controller refuses is replaced only when the `401` says
  that the session itself is not valid, which is a `401` with one of these error
  codes: `SESSION_EXPIRED`, `SESSION_REVOKED` (also answered when the account or
  the credential is disabled), `INVALID_SESSION_TOKEN` or `AUTHENTICATION_REQUIRED`.
  `cfg` then logs in again with the same authenticator, logs the replaced session
  out on the controller, stores the new session and repeats the request once. No
  person is involved. stderr names the code:
  `session SESSION_REVOKED: logged in again with authenticator "agent-1"`. A replaced
  session that had already ended is logged out silently; when its logout fails for
  another reason, stderr shows a warning. A `401` with any other code, or with no
  code, is about the request and not about the session: `cfg` reports it as the
  command's error, does not log in again and leaves the stored session as it is.
  If the controller still answers `401` after the fresh login, the command fails;
  it does not log in a second time.
- **Two logins at the same time.** When two `cfg` processes of one authenticator
  log in again at the same moment, each reads the keychain entry before it stores
  its new session and once more after. A process that finds the other's new session
  there does not log that session out and does not overwrite it: it logs its own
  new session out and uses the stored one. stderr then shows
  `session SESSION_REVOKED: another cfg process logged in again with authenticator "agent-1", its stored session is used`.
- **Lost device key.** When the key of the stored session is missing or unusable
  (the keychain was wiped, the item was removed, or the stored entry names no key),
  `cfg` does not use the session and sends
  nothing with it. It logs in again by itself and prints
  `Notice: the stored session of authenticator "agent-1" cannot be used on this device (its device key is missing or unusable); logging in again`.
  The old session ends on the controller at its expiry.
- **Limits.** The limits are the controller's web-session limits: 60 minutes idle
  and 12 hours absolute.
- **`cfg disconnect --authenticator <name>`** ends the session on the controller
  (`POST /api/v1/web/logout`) and removes the keychain entry. It prints
  `Disconnected authenticator "agent-1".` The entry is removed only when the session
  is known to be gone: the controller ended it now, the controller reports it as
  expired or revoked, or the entry is past the session's absolute expiry. When the
  controller cannot be reached, or does not confirm that the session ended, the
  entry is kept and the command fails, so it can be run again; the error says so,
  and `cfg login --authenticator <name>` replaces the session in that case. With no
  stored session it prints `No active session.` and exits 0. `cfg disconnect` with
  no authenticator selected (neither `--authenticator` nor `CFGMS_AUTHENTICATOR`)
  never touches an authenticator's session, and `cfg disconnect --authenticator`
  never touches a person's. When the key of the stored session is lost, the command
  removes the local entry, sends nothing, and prints
  `Notice: the stored session of authenticator "agent-1" cannot be used on this device (its device key is missing or unusable); it is removed here, and the session on the controller ends at its expiry`.
- **One registration, one session.** A stored session belongs to the registration it
  was created with: the authenticator's credential and the account it is enrolled
  for, on the controller it is bound to. After the same name is enrolled for another
  account, or deleted and created again, the stored session is not used; the next
  command removes it and logs in. `cfg disconnect --authenticator <name>` removes
  such an entry too and prints
  `Removed a stored session entry of authenticator "agent-1" that it cannot use; nothing was ended on the controller.`
- **`cfg authenticator delete <name>`** also removes that authenticator's stored
  session entry from the keychain. It does not contact the controller; run
  `cfg disconnect --authenticator <name>` first to end the session there. When the
  entry cannot be removed, the command prints a warning and still succeeds.
- **Where the session is stored.** On macOS and Windows the session lives in the OS
  keychain. On Linux it lives in the Secret Service when a session bus exposes one,
  and otherwise in the kernel session keyring. The kernel session keyring is emptied
  at logout and at reboot, after which the next command logs in again. This concerns
  the session entry only; the authenticator key is kept as described in
  [Where the key lives](#where-the-key-lives).
- **No OS keychain.** On a host where no OS keychain is available (for example a
  minimal Linux container with neither a Secret Service nor a usable kernel session
  keyring), or when a keychain write fails, the command logs in,
  holds the session in memory only and calls `POST /api/v1/web/logout` when the
  command ends, whether it succeeded or failed. It prints one line on stderr:
  `Notice: the OS keychain is unavailable, so the session of authenticator "agent-1" is not stored and ends with this command`,
  or, for a failed write,
  `Notice: could not store the session of authenticator "agent-1" (<reason>); it ends with this command`.
  The session's device key is held in memory too (with a TPM, the key is in the TPM
  and the reference to it is in memory), and ends with the command. A session
  is never written to a file. A failed logout prints a warning that names
  no cookie or token value and does not change the command's result; the session
  then ends when it expires.
- **Exactly one credential.** `--authenticator` cannot be combined with `--bundle`
  or `--no-bundle`; the command fails before any network call with an error that
  says to provide exactly one credential. `--authenticator` takes the place of the
  active `cfg connect` session and the default admin bundle.
- **Its own signing credential.** The signing commands (`cfg steward run-command`,
  `cfg steward exec`, `cfg steward service`, `cfg steward process`) sign with the
  authenticator identity's credential `signing-key.authenticator.<name>` (certificate
  `<user config dir>/cfgms/signing-cert.authenticator.<name>.pem`), never with the
  `cfg connect` session's `signing-key.<connection>` or the legacy `signing-key`; an
  explicit `--signing-credential` still selects another one.
  `cfg --authenticator <name> credential request-signing-cert` creates it; the request
  needs presence, answered as described under
  [Presence-protected actions](#presence-protected-actions). When the credential is
  missing, the error names that command. See
  [Signing Credential Management](#signing-credential-management).
- **No TLS-skip.** The controller's certificate is always verified, against the CA
  certificate stored in the authenticator record or the system pool. `--tls-insecure`
  and `CFGMS_TLS_INSECURE=true` are refused with `--authenticator`.
- **Bound to one controller.** `cfg` connects to the controller URL in the record.
  `--url` or `CFGMS_API_URL` must be omitted or equal to it. A record whose
  controller URL is not `https` is refused.
- **Must be registered.** An authenticator that is not yet registered with its
  controller fails before any network call; the error names `cfg authenticator
  enroll`.
- **RP ID check.** The login is refused, and nothing is signed, when the
  controller's challenge names an RP ID different from the authenticator's.

To sign `cfg steward exec` with the authenticator's passkey instead of the X.509 signing credential, see [Passkey-signed exec](steward-management.md#passkey-signed-exec).

#### Presence-protected actions

Some actions require a fresh proof of presence for each request (the controller
answers `401` with a `CFGMS-StepUp` challenge that names the permission and sets
`presence="required"`). In a session opened with `--authenticator`, `cfg` answers
that challenge itself, with no browser and no person involved, when the account can
give presence. Any account with a registered passkey that the software-authenticator
policy permits can, whether it is root-scope or tenant-scoped:

- **Tenant-scoped agent account.** It gives presence for the actions whose permission it
  holds, in its own tenant or a tenant below it. A tap adds no permission: the permission of the guarded
  route is checked first, and a request without it ends with
  `403 INSUFFICIENT_PERMISSIONS`. Its software credential is usable, also for a tap,
  only while its tenant is listed in `controller.cfg` and the account's flag is set; the
  audit record marks each use. `cfg account create` is an example; module approval is
  not, because only a root-scope identity can approve a module.
- **Root agent account.** The
  [root agent account](../security/SECURITY_CONFIGURATION.md#root-agent-accounts)
  completes the steps below for the presence-protected actions on its fixed permission
  list, such as `account:create` and `module:approve`.

The presence routes need `webauthn:assert-presence`, which the controller holds for
every account that signs in with a passkey. It is not a permission you grant, and API
keys, automation grants and stewards never hold it. See
[Account creation and module approval need a presence tap](agent-onboarding.md#account-creation-and-module-approval-need-a-presence-tap)
for who can make those requests.

The steps:

1. It begins a presence ceremony with `POST /api/v1/webauthn/presence/begin`,
   naming the exact request it is about to repeat: method, path (with its query),
   the SHA-256 of the request body and the permission from the challenge.
2. It signs the controller's challenge with the authenticator's key and finishes
   with `POST /api/v1/webauthn/presence/finish`, which returns a single-use token.
3. It repeats the original request once with the token in `X-Presence-Token`.

- **Bound to one request.** The controller accepts the token only for the method,
  path, body and permission named at begin, and only once; any other request is
  refused.
- **Never reused.** Every guarded request runs its own begin and finish. Nothing is
  cached, so two guarded commands (or two guarded requests in one command) use two
  tokens.
- **Same RP ID check.** The presence ceremony is refused, and nothing is signed,
  when the controller's challenge names an RP ID different from the authenticator's.
- **Fails closed.** A challenge that names no permission fails with an error and no
  ceremony starts. A challenge that is not a presence challenge means the
  authenticator's stored session has dropped to Basic (its source address changed,
  or the re-proof interval passed), and `cfg` cannot raise it. The error names the
  remedy: run `cfg disconnect` with the same `--authenticator` (or
  `CFGMS_AUTHENTICATOR`), then run the command again. That ends the stored session,
  and the next command logs in with the passkey again and gets a Strong session.
- **No relay.** The browser presence relay (`cfg` printing an approval URL) is used
  only by sessions that did not use `--authenticator`.
