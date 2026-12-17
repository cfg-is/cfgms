# cfg Operator Guide: Setup to Reconnect

This guide walks through the complete operator workflow for the `cfg` CLI — from
installation through first connect, daily reconnect, checking the active session,
and disconnect — and explains the zero-standing-privilege session model that
governs every admin interaction with the controller.

**Three ways to obtain a credential.** `cfg login` — a browser passkey assertion —
is the ordinary way an operator obtains a credential, and is the path described
by "Reconnecting" and everything after it in this guide. The admin bundle
described in "First Connect" below exists for exactly one moment: the very
first credential on a controller that has no account yet to log in against.
`controller bootstrap-admin` generates that bundle's keypair itself and hands
you both halves in a file — the one CFGMS credential whose private key the
controller ever holds. It administers the controller, and it cannot approve a
credential enrolment or renew itself: both require a fresh passkey presence
assertion, which a bootstrap certificate can never obtain. It also cannot
authorise code execution on a managed endpoint (see
[ADR-021 Amendment 5](../architecture/decisions/021-identity-assurance-levels.md)).
The third path, "Headless
Enrolment" below, is for a machine that cannot open a browser: it still needs
an administrator who already holds a credential to mint it a token, so it is
not a second bootstrap route — only `bootstrap-admin` creates the very first
credential on a controller. Every credential after the first one should come
from `cfg login` or headless enrolment, not another bundle.

**A bundle is only useful once its certificate is bound to an account.** An admin
certificate authenticates and confers nothing on its own: authority comes from the
administrator account it is bound to (ADR-025 Amendment 3). `controller --init`
and `controller bootstrap-admin` therefore create the administrator account and
bind the certificate they issue to it in the same operation, before the bundle
is written; if either write fails, no bundle is written. A bundle whose
certificate is not bound — one issued before binding existed, or one whose
account was deleted — still authenticates, but every request is refused with
`403 ADMIN_CERT_UNBOUND` and a message naming `bootstrap-admin`.

The account `bootstrap-admin` binds to is a root-scope account, so the bundle is
subject to the root<->MSP crossing boundary (ADR-025 Amendment 5): it reaches the
root tenant directly, and a tenant below root only through an active grant or
break-glass crossing (`cfg tenant grant`, `cfg tenant break-glass`).

> Signer verification on both the steward (`features/steward/commands/execute_script.go`)
> and the controller (`features/controller/api/handlers_runs.go`) requires the
> payload-signing marker (`cert.HasPayloadSigningMarker`); an admin-marked bundle
> certificate alone cannot authorise code execution on a managed endpoint
> (Issue #3696). The bundle still administers the controller — protect it like a
> root SSH key, and revoke it if it is ever copied or exposed.

## Prerequisites

- A CFGMS controller is running and reachable over HTTPS.
- The controller has been initialised (`controller --init`) and the admin bundle
  has been written to the platform-default path or another location you know.
  The bundle file contains your mTLS client certificate, private key, and the
  controller CA — all inline in a single YAML file. The certificate in it is
  already bound to an administrator account (`cfgms-admin` for the system
  bundle).
- `cfg` CLI is installed. See the [cfg Install Guide](cfg-install.md).

## 1. Installing `cfg`

See [cfg-install.md](cfg-install.md) for the full install procedure. The short
form:

**Linux/macOS:**
```bash
make build-cli && sudo bash scripts/install-cfg.sh
cfg version
```

**Windows:**
```
make build-cli && make install-cfg
cfg version
```

## 2. First Connect (Bootstrap Bundle — One Time Only)

### Issuing, regenerating and recovering a bundle

Run `bootstrap-admin` on the controller host, as a user who can read the
controller config and the CA directory. It opens the controller's secret store
to create the account, so the environment must carry the same secret-store
settings as the controller service (`CFGMS_SECRETS_KEY_FILE`, and
`CFGMS_SECRETS_REPO_PATH` when you set it for the service).

```bash
# A named operator bundle: creates (or reuses) the account "alice" and binds the certificate
cfgms-controller bootstrap-admin --name alice --output /tmp/alice.bundle.yaml

# The same, with the root-scope marker on the certificate
cfgms-controller bootstrap-admin --name alice --root-scoped --output /tmp/alice.bundle.yaml

# A new system bundle, bound to the existing cfgms-admin account
cfgms-controller bootstrap-admin --regenerate
```

`--name` is also the account username (3–64 characters: letters, digits and
hyphens). An existing account is reused only if it is an enabled root-scope
account; otherwise the command refuses and writes nothing. `--regenerate` leaves
the previous certificate valid until you revoke it with
`bootstrap-admin --revoke <serial>`.

**Recovery.** If a deployment loses its accounts, or a bundle's account was
deleted or disabled, its certificates stop authorizing and no remote
credential can repair that. Run `bootstrap-admin --regenerate` (or `--name`)
on the controller host: it needs shell access to the controller and no network
authentication, which is what keeps a stale bundle in a remote attacker's hands
useless.

### Importing the bundle

The first time you connect from a workstation — before any account exists on
the controller — you import the bootstrap admin bundle and register the
connection locally. This is the bootstrap exception, not the ordinary path;
see the note at the top of this guide.

```bash
cfg connect --bundle /etc/cfgms/admin.bundle.yaml --url https://controller.acme-corp.example:9443
```

What this does:

1. Reads and validates the bundle file (mTLS cert + key + CA).
2. Registers a named connection in the local connection registry — by default
   the name is derived from the URL hostname (`controller.acme-corp.example`).
   Override with `--name <name>` if you prefer a shorter alias.
3. Encrypts the bundle credential and stores it in the OS-native secret store
   (Windows Credential Manager, macOS Keychain, Linux Secret Service or
   kernel keyring). The bundle is never written to a plain file after this step.
4. Makes a new key pair, the session's device key, authenticates with the
   controller using mTLS and opens a short-lived session bound to that key.
5. Stores the resulting session token and the device key in the OS-native secret
   store — not on disk in any file.

**Successful output:**
```
Connected as "controller.acme-corp.example" (expires 2026-06-29T16:00:00Z)
```

The session is now active. Later `cfg` subcommands in this shell use the stored
session and its device key automatically. A command that is given `--bundle`, or that
runs with a non-empty `CFGMS_ADMIN_BUNDLE` in its environment, authenticates with that
bundle instead of the session (see [§10](#10-one-shot-use-without-a-session)).

A stored `cfg connect` / `cfg login` session is Basic, and `cfg` cannot raise it. The
rule is: every command whose request needs Strong assurance fails under the stored
session, and must be run with `--bundle <path>` or `CFGMS_ADMIN_BUNDLE` naming an
admin bundle bound to your account; its admin certificate is Strong. The controller
decides which permissions need Strong assurance: the two tables of
[Auth-Tier Policy](../security/architecture.md#auth-tier-policy) show the built-in
requirements, and a tenant's assurance policy can add more for that tenant. A command
whose request reaches such a permission under the stored session fails with an error
that says so: "step-up required: strong assurance needed for this action; a
stored cfg session is Basic and cfg cannot raise it: re-run this command with --bundle
<path> (or CFGMS_ADMIN_BUNDLE) naming an admin bundle bound to your account".

The rule covers most commands that change stewards, tenants, accounts, credentials,
scripts, workflows, installers and registration, and some reads of protected data.
The commands below are examples, not a complete list; the error above is what tells
you that a command needs a bundle:

- stewards: `cfg steward decommission`, `cfg steward move`, `cfg steward run-script`,
  `cfg steward run-command`, `cfg steward exec`, `cfg steward rotate-credentials`,
  `cfg steward tamper restore` and `cfg steward refresh approve`;
- modules: `cfg module approve`;
- tenants: `cfg tenant create`, `cfg tenant grant`, `cfg tenant end-crossing`,
  `cfg tenant break-glass` and `cfg tenant approve-break-glass`;
- accounts and credentials: `cfg account create`, `cfg account revoke-enrollment-link`,
  `cfg api-key create` and `cfg credential request-signing-cert`, which fails with its
  own error naming `--bundle`, because its request also needs a presence proof (see
  [cfg credential request-signing-cert](../administration/operator-credentials.md#cfg-credential-request-signing-cert-issue-3693));
- reads: `cfg script list` and `cfg workflow trigger list`.

### Custom connection name

```bash
cfg connect --bundle /etc/cfgms/admin.bundle.yaml \
            --url https://controller.acme-corp.example:9443 \
            --name acme-prod
```

### Where the connection registry is stored

Non-secret connection metadata (name, URL, admin identity, last used) is
persisted in a plain JSON file. No credential or token material is ever written
here.

| Platform | Path |
|----------|------|
| Linux    | `$XDG_CONFIG_HOME/cfgms/connections.json` (default: `~/.config/cfgms/connections.json`) |
| macOS    | `~/Library/Application Support/cfgms/connections.json` |
| Windows  | `%APPDATA%\cfgms\connections.json` |

### The session is bound to this device

At every sign-in — `cfg connect`, `cfg credential enrol`, `cfg login` and each
login that `cfg --authenticator <name>` performs — `cfg` makes a new key pair, the
session's device key, and the controller binds the new session to it. Every
request that uses the session carries a proof signed with that key. A copy of the
session token (or of an authenticator's session cookie) taken to another machine
is refused there with the same answer as an invalid session.

The key is an ECDSA key. `cfg` makes it in the host's secure chip when there is
one: the TPM on Linux; the Platform Crypto Provider (the TPM-backed key store of
Windows), then the TPM directly, on Windows; the Secure Enclave on macOS. The
private key stays inside the chip. The secret-store item
`cfgms/session-key/<thumbprint>` then holds only a reference to it: for a TPM key,
the key wrapped by that TPM, which no other machine can load; for a Windows
platform key or a Secure Enclave key, its name. On a host with no chip, `cfg` makes
a software key, and the item holds that key in the same OS-native secret store as
the session record. `cfg` writes no key to a file in either case.

`cfg` tries these in order: a chip key with P-384, a chip key with P-256, a
software key with P-384, a software key with P-256. It skips a chip the host does
not have, a curve the chip does not offer (the Secure Enclave offers P-256 only),
and an algorithm the controller does not accept. A chip key is used whenever the
chip makes a key of an algorithm the controller accepts; when the chip fails to
make one, `cfg` goes on to the next in the list. The Windows platform key store
and the Secure Enclave are not used on a host with no OS secret store, because a
key in them stays until it is deleted. A signature by a TPM takes longer than one
by a software key, and every request of the session needs one.

The person's session record is `cfgms/active-session`; an
authenticator's is `cfgms/authenticator-session/<name>`. All `cfg` processes of
the same user on the device use the stored session and that one key.

**Lost key.** When the key of the stored session is missing or cannot be used —
the secret store was wiped, the item was removed, the stored session names no key,
or the chip no longer has or can no longer use the key (the TPM was cleared or
replaced, the platform key or Secure Enclave key was deleted, the session was
copied to another machine) — `cfg` does not use the session. `cfg` checks the key
with one signature before it uses the session. It
sends nothing with the session's token, does not fall back to an admin bundle by
itself, and fails with:

```
the stored session for <connection name> cannot be used on this device: its device key is missing or unusable. Sign in again with "cfg connect", "cfg login" or "cfg credential enrol".
```

A session cannot be moved to a new key; sign in again. A command given `--bundle`,
or run with `CFGMS_ADMIN_BUNDLE`, still uses that bundle.

**No OS secret store.** On a host with no OS secret store, `cfg connect`,
`cfg credential enrol` and `cfg login` fail at the step that stores the session
(the error contains `session token: OS secret store unavailable`). The session
they opened is revoked on the controller before the command returns. If that
revoke fails, the error says so and the session ends at its expiry; the key, or
the reference to a key in the TPM, existed only in the memory of that command, so
the session cannot be used.

**Clock.** `cfg` dates its proofs by the controller's clock, which it reads from
the controller's responses, and keeps the difference beside the session. A wrong
workstation clock does not break `cfg`; the first command of a session then costs
one extra request. There is nothing to configure.

**Controller name.** The controller accepts a session's proofs only when `cfg`
reaches it under a name the controller answers to: a name its public API
certificate covers, or the host of its `external_url`. An operator who reaches the
controller under another name or address — for example by IP address with
`--tls-insecure`, when that address is not in the certificate — cannot open or use
a session there. Use a name the certificate covers. A bundle named with `--bundle`
is not affected.

## 3. Browser Login (`cfg login`) — the Ordinary Way

This is how every operator after the very first one obtains a credential — no
bundle file, no private key transfer, no shell on the controller. Run it from
any workstation with a browser, whether or not the controller is reachable
from that same machine:

```bash
cfg login --url https://controller.acme-corp.example:9443
```

The command prints a short code and an approval URL, and opens that URL in
your default browser (pass `--no-browser` to only print it):

```
Code: AB3D-7FQK
Approve this login by visiting: https://controller.acme-corp.example:9443/login/confirm?request_id=cli-login-...
Expires: 2026-06-29T16:05:00Z
```

Complete a passkey login in the browser, confirm the same code shown there
against what this command printed, and the command ends holding a session:

```
Logged in as "controller.acme-corp.example" (expires 2026-06-30T00:05:00Z)
```

**The code comparison is the actual security check** — the same principle as
the fingerprint comparison in "Headless Enrolment" below. The token that
approval mints never travels through the browser to this command: it is
collected only over this command's own already-pinned TLS connection to the
controller, using a verifier this command generated locally and never
disclosed until that collection call. `cfg login` never opens a local
listening socket.

**The browser and the command do not need to be the same machine.** If a
browser cannot be opened automatically here — an SSH session, a headless
workstation — the command prints a notice and you copy the URL to a browser
anywhere else you can complete the passkey ceremony.

**A tenant-scoped account needs the `cli-login:approve` permission** (granted
like any other RBAC permission — see [cfg account](../administration/operator-credentials.md#cfg-account--account-lifecycle-and-certificate-credentials-issue-3582))
before it can log in this way. This is a separate permission from
`session:create` — `cfg login` reuses the session-creation *path*, not its
permission, so granting `session:create` alone does not satisfy the approve
route. A root-scoped account needs nothing extra: the session `cfg login`
mints carries whatever scope the approving account already has, the same way
`POST /api/v1/sessions` always has.

From here on this connection behaves exactly like one that ran
`cfg connect --bundle` — see "Reconnecting", "Checking the Active Session",
and the rest of this guide — except that there is no bundle to later
reconnect from with `cfg connect <name>`; run `cfg login` again for a fresh
session against the same controller. The session is bound to a new device key, as
described in [The session is bound to this device](#the-session-is-bound-to-this-device).

If a login is denied in the browser, times out before a decision arrives, or
you interrupt the waiting command with Ctrl-C, the command exits with a
distinct message (see the table in [the command
reference](../administration/operator-credentials.md#login-and-reconnect))
and leaves no session behind. A timeout names `cfg credential enrol` (below)
as the headless alternative.

An automated agent logs in with its software authenticator instead of a browser:
`cfg login --authenticator <name>` (or `CFGMS_AUTHENTICATOR=<name> cfg login`). It
needs no `--url`, opens no browser and creates no `cfg connections` entry; the session
is stored in the OS keychain in its own entry for that authenticator, with its own
device key, and a person's session is not touched. See
[Running commands with `--authenticator`](../administration/operator-credentials.md#running-commands-with---authenticator).

## 4. Headless Enrolment (No Browser, No Bundle)

For a machine that cannot open a browser at all — headless, no display, `cfg
login` (above) is not an option — and does not hold a copy of the bootstrap
bundle, an administrator can mint a short-lived, single-use enrolment token
from their own already-connected
workstation and hand it to that machine out of band. See [Enrolment Tokens and
the Pending Credential-Request Queue](../administration/operator-credentials.md#enrolment-tokens-and-the-pending-credential-request-queue-issue-3717)
for the full command and flag reference; this section walks the happy path
end to end.

**On the administrator's own workstation** (already connected via `cfg connect`):

```bash
cfg credential enrolment-token mint --tenant-id root/msp-a/client-1
```

```
Enrolment token minted (id: et-..., tenant: root/msp-a/client-1, expires: 2026-06-29T17:00:00Z)
Token (shown once, cannot be retrieved again): 3f9a...c821
Hand this value to the enrolling machine out of band, then run there:
  cfg credential enrol --token <token> --url <controller-url>
```

Copy the token value out of band — read over a phone call, a chat message you
trust, or pasted directly into the target machine's terminal. It is a bearer
credential for the next hour: whoever holds it can lodge exactly one signing
request against it, so treat it the way you would a one-time password.

**On the headless machine**, with `cfg` installed but no credential yet:

```bash
cfg credential enrol --token 3f9a...c821 --url https://controller.acme-corp.example:9443
```

```
Credential request lodged (id: cr-...)
Public key fingerprint: AB12-CD34-EF56-7890
Compare this fingerprint with the administrator before they approve the request.
Approval endpoint (an administrator lists and approves pending requests here): https://controller.acme-corp.example:9443/api/v1/credential-requests
Expires: 2026-06-29T17:00:00Z
Waiting for administrator approval...
```

**Fingerprint comparison — do this before approving.** Read the printed
`Public key fingerprint` value back to the administrator (voice, a screenshot,
whatever channel you already trust for the token itself). The administrator
lists pending requests — today via `GET /api/v1/credential-requests`; a `cfg`
list/approve command is a later story in this epic — and confirms the
`public_key_fingerprint_short` shown there matches what the headless machine
printed, *before* approving. This comparison is the actual security boundary
of headless enrolment: the token proves someone holds the out-of-band secret,
not which machine lodged the request against it. Approving without comparing
the fingerprint is a bare row click on a credential about to be marked
admin-capable.

Once approved, the waiting `cfg credential enrol` command collects the signed
certificate on its next poll, registers the connection, exchanges the
certificate for a session bound to a new device key, and finishes:

```
Enrolled as "controller.acme-corp.example" (expires 2026-06-29T17:00:00Z)
```

From here on the headless machine behaves exactly like one that ran
`cfg connect --bundle` — see "Reconnecting", "Checking the Active Session",
and the rest of this guide.

**If the administrator denies the request, it expires before a decision
arrives, or the operator interrupts the waiting command with Ctrl-C**, the
command exits with a distinct message (see the table in [the command
reference](../administration/operator-credentials.md#cfg-credential-enrol-issue-3720))
and leaves no credential file anywhere on this machine — safe to simply mint a
fresh token and re-run `cfg credential enrol`.

## 5. Containing a Compromised Enrolment

If an enrolment token or a headless-enrolled host is believed compromised —
the token leaked before the intended machine used it, or a device enrolled via
"Headless Enrolment" above needs its credential pulled — `cfg credential`
carries the containment commands to shut it down. See [Revoking and
Containing Enrolment-Issued Credentials](../administration/operator-credentials.md#revoking-and-containing-enrolment-issued-credentials-issue-3725)
for the full command and flag reference; this section is the procedure to
follow when you suspect a problem, on the administrator's own already-connected
workstation.

**The token itself was never used, or you want to stop it from being used
again.** If you minted a token and it has not yet produced a credential (or
you no longer trust the channel it was handed over), revoke the token
directly:

```bash
cfg credential enrolment-token revoke <token-id>
```

**A credential was already issued from the token (or you are not sure), and
you want every trace of it gone.** Revoke every certificate issued from the
token and block any of its requests still sitting in `pending` or `approved`
from ever producing one, in a single action:

```bash
cfg credential revoke-by-token <token-id>
```

This reports one outcome per affected request (`contained` /
`already_contained` / `error`) rather than an all-or-nothing result — read
every line before treating the containment as complete. If a certificate
proves too far along to unbind cleanly (an `error` outcome), re-run the same
command; the underlying revoke and unbind steps are both safe to retry.

**A request was approved but the machine never collected it** — the
administrator approved, but the headless machine's `cfg credential enrol`
never finished (network trouble, the operator walked away, or the request now
looks suspicious). Cancel it so it can never later be collected:

```bash
cfg credential cancel-request <request-id>
```

This does not revoke a certificate — approval signs nothing, so there is
nothing yet to revoke. It is a state transition that permanently blocks
collection. If a certificate has already been collected, use
`revoke-by-token` (above) or the orphaned-certificate commands (below)
instead — `cancel-request` refuses with a distinct error in that case.

**You suspect a certificate exists with no account behind it** — a controller
crash between signing and account-binding during collect leaves exactly this
state, closed automatically within a few minutes by a background sweep, but
you do not have to wait:

```bash
cfg credential list-orphaned
cfg credential revoke-orphaned <serial>
```

`list-orphaned` only reads; nothing is revoked until you separately run
`revoke-orphaned` against a serial it printed.

All of the mutating commands above are destructive and prompt for
confirmation — pass `--force` to skip the prompt in a script.

## 6. Reconnecting in a Fresh Shell

When you open a new terminal, or after your session has expired, reconnect by
name:

```bash
cfg connect acme-prod
```

If you have only one connection registered you can omit the name:

```bash
cfg connect
```

If you have more than one connection and omit the name, `cfg` presents a
numbered selection prompt:

```
Multiple connections available:
  1) acme-prod (https://controller.acme-corp.example:9443)
  2) lab (https://lab-controller.example:9443)
Select number:
```

On reconnect `cfg` decrypts the stored bundle using the machine-bound key
(no interactive passphrase), authenticates with the controller over mTLS,
makes a new device key, and stores the new session token and that key. The bundle
itself is never re-imported. If the stored session cannot be used because its device
key is lost, `cfg connect <name>` replaces it (see
[The session is bound to this device](#the-session-is-bound-to-this-device)).

## 7. Checking the Active Session

```bash
cfg connections current
```

Output when a session is active:

```
Connection: acme-prod
URL:        https://controller.acme-corp.example:9443
Session ID: sess-...
Expires:    2026-06-29T16:00:00Z
```

Output when no session is active (or the token has passed its absolute expiry):

```
no active session
```

## 8. Listing Registered Connections

```bash
cfg connections list
```

Tabular output:

```
NAME        URL                                         IDENTITY            LAST USED
acme-prod   https://controller.acme-corp.example:9443  admin@acme-corp     2026-06-29T08:00:00Z
lab         https://lab-controller.example:9443         admin@acme-corp     2026-06-27T14:30:00Z
```

For machine-parseable output:

```bash
cfg connections list --json
```

## 9. Disconnecting

```bash
cfg disconnect
```

What this does:

1. Revokes the active session on the controller (`DELETE /api/v1/sessions/{id}`).
2. Removes the session token and its device key from the OS-native secret store.
3. Locks the stored credential (no-op for machine-bound unlock; the encrypted
   bundle remains in the secret store for the next `cfg connect`).

Output:

```
Disconnected from "acme-prod".
```

If no session is active, `cfg disconnect` exits cleanly with:

```
No active session.
```

After disconnecting, any `cfg` subcommand that requires authentication will
return an error until you run `cfg connect` again.

When the device key of the session is lost, the revoke cannot be made: it needs a
proof from that key. `cfg disconnect` then removes the local session record and key
item, sends nothing to the controller, and prints:

```
Disconnected from "<connection name>" locally: its device key is missing or unusable, so the session cannot be revoked from this device and ends on the controller at its expiry (<expiry>) unless an administrator revokes it.
```

To end an authenticator's session, run `cfg disconnect --authenticator <name>`. It
ends the session on the controller, removes that authenticator's keychain entry and
prints `Disconnected authenticator "<name>".` When the controller cannot be reached
or does not confirm that the session ended, the entry is kept and the command fails,
so it can be run again. `cfg disconnect` with no authenticator selected (neither
`--authenticator` nor `CFGMS_AUTHENTICATOR`) never touches an authenticator's
session. When the device key of the authenticator's session is lost, the command
removes the local entry, sends nothing, and prints a notice that ends with `it is
removed here, and the session on the controller ends at its expiry`. See
[Running commands with `--authenticator`](../administration/operator-credentials.md#running-commands-with---authenticator).

## 10. One-Shot Use Without a Session

The session model is the default for interactive operator use. For scripted or
CI-style automation where storing a session is undesirable, every `cfg`
subcommand accepts a one-shot `--bundle` flag that bypasses the session entirely.
No session is opened and no device key is made:

```bash
# Provide the bundle file directly on each invocation
cfg config list --bundle /etc/cfgms/admin.bundle.yaml

# Equivalently, via environment variable (e.g. in CI)
CFGMS_ADMIN_BUNDLE=/etc/cfgms/admin.bundle.yaml cfg config list
```

A bundle named with `--bundle`, or with a non-empty `CFGMS_ADMIN_BUNDLE`, is an
explicit choice of identity: the command authenticates with that bundle, not with
the session that `cfg connect`, `cfg login` or headless enrolment stored. When
`--bundle` and `CFGMS_ADMIN_BUNDLE` both name a path, `--bundle` is the one used.
The named bundle is the only bundle `cfg` uses. If that file cannot be read (it is
missing, unreadable, or not a valid bundle), the command fails with an error;
neither the stored session nor another bundle is used in its place.

Setting `CFGMS_ADMIN_BUNDLE` to an empty value (`CFGMS_ADMIN_BUNDLE=""`) opts out
of bundles: `cfg` reads no bundle file, so a command uses the stored session, when
a usable one is stored.

`--bundle` together with an empty `CFGMS_ADMIN_BUNDLE`, or together with
`--no-bundle`, names a bundle and opts out of bundles at once. `cfg` follows
neither: the bundle lookup refuses the combination, as its first step, with an
error that names both inputs. Most commands look up a bundle, `cfg config list`
among them, and fail with that error: the named file is not looked at, the command
does not authenticate with the stored session in its place, and it sends no
request. Unset the variable (or drop `--no-bundle`) to use the named bundle, or
drop `--bundle` to keep the opt-out.

The default bundle paths, `<user config dir>/cfgms/admin.bundle.yaml` and then the
system path (`/etc/cfgms/admin.bundle.yaml` on Linux and macOS,
`%ProgramData%\cfgms\admin.bundle.yaml` on Windows), are looked at only when no
bundle is named.

A selected authenticator (`--authenticator` or `CFGMS_AUTHENTICATOR`) comes before
all of the above. A command that accepts either a session or a bundle as its
credential refuses `--bundle` together with an authenticator.

Use the session model for interactive operator access; use the one-shot bundle
for unattended scripts. `cfg` accepts only these two credentials — an admin mTLS
bundle or a session from `cfg connect` — never a bare API key (Issue #3688):
automation that used to export `CFGMS_API_KEY` should export `CFGMS_ADMIN_BUNDLE`
instead, as shown above.

## 11. Keeping an Unattended Host's Credential Current

A bundle used the one-shot way (§10) — on a CI runner, a headless automation host,
or anywhere else nobody is present to run `cfg connect` — still carries a
certificate with an expiry date. `cfg credential renew` is how that host keeps its
credential alive without a human: it presents the certificate it already holds
over mutual TLS to prove who it is, generates a brand-new keypair locally, and asks
the controller for a new certificate bound to the exact same account. Nothing
about the account is chosen by the request — the controller derives it entirely
from the certificate presented.

```bash
# Run periodically (cron, a systemd timer, or equivalent) against the bundle
# a headless host authenticates with:
cfg credential renew --unattended --bundle /etc/cfgms/admin.bundle.yaml
```

`--unattended` is what makes this safe to schedule frequently: it checks the
bundle certificate's expiry itself before contacting the controller, and exits `0`
having done nothing when renewal is not yet due. Point a timer at it daily, or even
hourly, and it stays quiet until the certificate is actually within its renewal
window (30 days before expiry) — then it renews, and the bundle file is updated
in place with the new certificate, the new private key, and the CA, ready for the
very next `cfg` invocation.

**The off switch is the bound account — there is no expiry-count ceiling.** A
renewed credential can renew again indefinitely; nothing here ever forces
re-enrolment on its own. To take an unattended host's access away, disable the
account it authenticates as (the same account `cfg credential renew` has been
quietly renewing into all along):

```bash
cfg account update <username> --disabled=true
```

A disabled account's certificate stops authenticating immediately — not just to
renewal, to everything — so the very next scheduled renewal attempt fails, and the
host cannot reach the controller again until an administrator re-enables the
account or issues it a fresh credential through a new enrolment token.

**If a scheduled renewal starts failing**, the certificate's own expiry is the
first thing to check:

- Still has time left, but outside the 30-day window: not a problem — a later
  scheduled run will pick it up once it is due.
- Already expired, or the account was disabled: `cfg credential renew` cannot
  recover this credential — renewal only extends one that is still alive. An
  administrator must mint a fresh enrolment token and the host must re-enrol from
  the beginning (see the enrolment-token flow in
  [Adding Operators](single-controller/walkthrough.md#adding-operators), or the
  `POST /api/v1/enrolment-tokens` reference in
  [Commands Reference](../administration/operator-credentials.md#renewing-an-issued-credential--cfg-credential-renew-issue-3724)).
- Anything else (a network blip, the controller mid-failover): safe to leave
  alone — the old certificate is never touched until a new one is confirmed
  bound, so a failed or interrupted renewal never costs the host its existing,
  still-working credential.

See [Commands Reference — cfg credential renew](../administration/operator-credentials.md#renewing-an-issued-credential--cfg-credential-renew-issue-3724)
for the full flag reference and the exact controller-side contract.

## 12. The Zero-Standing-Privilege Model

The [session decision](../architecture/decisions/014-cfg-sessions-and-credential-unlock.md)
owns credential storage, rolling token and unlock semantics. The commands above
own the setup/reconnect procedure. Credentials stay in the OS-native store;
a connection registry is not a plaintext credential cache. Session idle/absolute
limits, revocation and assurance must be checked in the current implementation,
not inferred from an old copied lifetime table.

## Acting on a Service or Process

An operator can start, stop or restart a service, or end, suspend or resume a
process, on the stewards a selector matches. The action is signed with your
payload-signing credential (`cfg credential request-signing-cert` creates one per
connection, and one per authenticator when run with `--authenticator <name>`; it is
chosen from the selected authenticator, else the active connection, or with
`--signing-credential <name>`); the steward verifies that signature itself, so the controller cannot alter the
action in transit.

```sh
cfg steward service web-01 restart --name spooler --justification "stuck queue"
cfg steward process 'tag:kiosk' end --pid 4120 --image notepad.exe \
  --justification "hung" --yes
```

For each matched steward, in turn, the CLI signs one envelope whose only target
is that steward, submits it, polls the run, and prints a result:

| Result | Meaning |
|--------|---------|
| `ok` | The steward performed the action |
| `refused: the steward will not act on itself` | The target is the steward's own service or process |
| `refused: the process at that PID is not the one named` | The PID now belongs to a different image |
| `unsupported` | The steward cannot perform that action |
| `failed` | The action was attempted and failed |
| `expired, not run` | The steward did not collect the action in time; it did not run |
| `sent, no result reported: the action may have run` | Delivered, but no result came back |
| `not submitted` | The CLI stopped before this steward (see below) |

The exit code is 0 only when every steward is `ok`. `--json` prints only a JSON
object keyed by steward on stdout; progress goes to stderr.

These actions need a strong step-up. If the step-up takes longer than the
5-minute envelope lifetime, the CLI signs a fresh envelope and asks again once;
a second expiry fails with "signature expired during step-up; run the command
again". If the controller answers `429 ACTION_BUDGET_EXCEEDED`, the CLI stops
submitting and reports the remaining stewards as not submitted.

## Quick Reference

| Task | Command |
|------|---------|
| Log in via browser passkey (operator, the ordinary way) | `cfg login --url <url>` |
| First connect (import bootstrap bundle — one time only, before any account exists) | `cfg connect --bundle <path> --url <url>` |
| Reconnect by name | `cfg connect <name>` |
| Reconnect (single connection) | `cfg connect` |
| Mint an enrolment token (administrator) | `cfg credential enrolment-token mint --tenant-id <id>`, or Registration → Enrolment tokens → Mint token in the web console (the secret is shown once) |
| List enrolment tokens (administrator) | `cfg credential enrolment-token list`, or Registration → Enrolment tokens in the web console |
| Revoke an unspent enrolment token (administrator) | `cfg credential enrolment-token revoke <id>`, or Revoke on an active row in the web console |
| Enrol a headless machine (operator, on that machine) | `cfg credential enrol --token <token> --url <url>` |
| Revoke every credential issued from a token (administrator) | `cfg credential revoke-by-token <token-id>`, or Revoke issued credentials on the row in the web console |
| Cancel an approved-but-uncollected request (administrator) | `cfg credential cancel-request <request-id>`, or Cancel on the row in Registration → Credential Requests in the web console |
| List unbound enrolment-flow certificates (administrator) | `cfg credential list-orphaned`, or Registration → Orphaned in the web console |
| Revoke a listed unbound certificate (administrator) | `cfg credential revoke-orphaned <serial>`, or Revoke on the row in Registration → Orphaned in the web console |
| Start/stop/restart a service, or end/suspend/resume a process | `cfg steward service` / `cfg steward process` |
| Publish the one-step workflow a library script version runs through | `cfg script run-workflow publish <id> --version <version> --authenticator <name>` |
| Run a library script version now | `cfg steward run-script --script <id> --version <version> --target <selector>` (see [Running a library script now](../administration/workflows.md#running-a-library-script-now)); a library script runs only as a step of a workflow run, so this triggers the script version's one-step workflow |
| Run a library script version on a schedule or on an event | `cfg workflow trigger create <name> --script <id> --version <version> --target <selector> [--param name=value] --cron <expr> [--timezone <zone>]` or `--webhook-path <path>` (a webhook trigger can be set up and is tested in-process; delivering events from outside the controller is a separate epic; see [On a schedule or on an event](../administration/workflows.md#on-a-schedule-or-on-an-event)) |
| Check active session | `cfg connections current` |
| List all connections | `cfg connections list` |
| Disconnect | `cfg disconnect` |
| Log in with a software authenticator (agent) | `cfg login --authenticator <name>` |
| Disconnect a software authenticator's session (agent) | `cfg disconnect --authenticator <name>` |

## Related Docs

- [cfg Install Guide](cfg-install.md) — install the CLI binary
- [Single Controller Deployment](single-controller/walkthrough.md) — initial controller setup
- [Controller Operating Model](../architecture/controller-operating-model.md) — Admin Session Model internals
- [Steward Refresh Management](steward-refresh-management.md) — managing offline steward re-registration
- [Commands Reference: Enrolment Tokens and the Pending Credential-Request Queue](../administration/operator-credentials.md#enrolment-tokens-and-the-pending-credential-request-queue-issue-3717) — full flag and REST reference for headless enrolment
- [Commands Reference: Revoking and Containing Enrolment-Issued Credentials](../administration/operator-credentials.md#revoking-and-containing-enrolment-issued-credentials-issue-3725) — full flag and REST reference for containment
