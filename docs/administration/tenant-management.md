# Tenant Management

Inspect tenants from the `cfg` CLI. `cfg tenant create` is covered in the command's `--help`; this page covers reading tenants and tenant crossings.

Client resolution is the same for every `cfg tenant` verb: an active session or admin bundle, `--url` (or `CFGMS_API_URL`), and `--tls-insecure` for development only.

## List tenants

```bash
cfg tenant list
```

Prints one row per tenant:

```text
ID      PARENT  PATH            STATUS
root    -       root            active
msp-a   root    root/msp-a      active
client  msp-a   root/msp-a/client  active
```

`PATH` is the tenant's ancestry from the top-level tenant, built from the parent links of the tenants returned. When no tenants are visible the command prints `no tenants` and exits 0.

## Show one tenant

```bash
cfg tenant get <id>
```

The tenant ID is a positional argument. A tenant that does not exist, or that is outside the caller's scope, makes the command exit non-zero with the server's message and print no tenant fields.

## JSON output

Both list/get verbs accept `--json`:

```bash
cfg tenant list --json   # the response array exactly as received
cfg tenant get <id> --json   # the tenant object exactly as received
```

## Scope

The controller scopes results to the caller's tenant exactly as `GET /api/v1/tenants` and `GET /api/v1/tenants/{id}` do: the CLI shows the same tenants the API returns for the caller, no more. A path may start below the top-level tenant when its ancestors are outside the caller's scope.

## Tenant crossings

A root-scoped operator cannot reach an MSP tenant by default. A *crossing* opens that boundary for a limited time, either by the MSP's own consent (a grant) or by a justified, audited emergency elevation (break-glass). Five verbs manage them; each accepts `--json`, which prints the response exactly as received.

| Verb | Who may use it | What it does |
|------|----------------|--------------|
| `cfg tenant break-glass <tenant> --reason <reason> --justification "..."` | Root-scoped callers only | Starts a break-glass session into the tenant; the tenant is notified |
| `cfg tenant approve-break-glass <tenant> <crossing-id>` | A root-scoped operator other than the invoker | Approves a break-glass session that is pending a second approver |
| `cfg tenant grant <tenant> --duration <d>` | MSP administrator of the tenant (root-scoped callers are refused; they use break-glass) | Authorises root-scoped operators to cross into the tenant; a grant names no person |
| `cfg tenant crossings <tenant>` | A caller authorised for the tenant | Lists the active grants and break-glass sessions |
| `cfg tenant end-crossing <tenant> <crossing-id>` | A grant is ended by the tenant's MSP administrator; a break-glass session by the root principal that invoked it or the tenant's administrator | Ends an active crossing early |

```bash
cfg tenant break-glass client-1 --reason account_recovery --justification "MSP admins locked out, ticket INC-1234"
cfg tenant approve-break-glass client-1 <crossing-id>
cfg tenant grant client-1 --duration 90m
cfg tenant crossings client-1
cfg tenant end-crossing client-1 <crossing-id>
```

- **Break-glass window.** The controller fixes the window at 30 minutes; there is no duration flag. `--reason` is required and takes one of `account_recovery`, `security_incident`, `legal_request` or `billing_dispute`; a missing or unknown reason, or a justification outside 10-1000 characters, is refused before any request is sent. Both travel in the JSON body. A successful call prints the crossing id and `expires_at`. When the controller requires a second approver the response is `pending` and the command says so: another root-scoped operator must run `cfg tenant approve-break-glass`, which restarts the window at approval time. Break-glass is also the account-recovery path when the console is unusable; the loud notifications are sent by the controller for every caller, so the CLI is no bypass.
- **Grant duration.** `--duration` is a Go duration of whole minutes from `1m` to `24h` (`30m`, `90m`, `2h`). Values such as `30s`, `90m30s` or `25h` are refused before any request is sent.
- **Step-up.** `break-glass`, `approve-break-glass`, `grant` and `end-crossing` need Strong assurance (ADR-021); `break-glass` and `approve-break-glass` also need a presence tap. What happens depends on the credential the command uses:
  - A stored `cfg login` / `cfg connect` session is Basic, so all four commands get a step-up challenge that the session cannot answer. The command fails before any presence relay, with an error that contains `step-up required: strong assurance needed for this action` and names the remedy: run it again with `--bundle <path>` (or `CFGMS_ADMIN_BUNDLE`) naming an admin bundle bound to your account.
  - An admin bundle (`--bundle` or `CFGMS_ADMIN_BUNDLE`) is Strong. By default `grant` and `end-crossing` get no step-up challenge. `break-glass` and `approve-break-glass` get a presence challenge: the CLI runs its presence relay and replays the request, including the request body.
  - An `--authenticator` session is Strong. By default `grant` and `end-crossing` get no step-up challenge. On `break-glass` and `approve-break-glass` the authenticator answers the presence challenge itself, without the relay.

  The presence relay also runs when there is no terminal (scripted and agent sessions): it prints the confirmation URL and polls for the result without opening a browser, so a person or configured authenticator can confirm out of band. `cfg --no-browser <command>` (or `CFGMS_NO_BROWSER=1`, any non-empty value other than `0`) does the same on a terminal: the URL and code are printed, no local browser is launched, and a person can open the URL on another device. `cfg login` keeps its own `--no-browser` flag. The relay stops with the usual timeout or interrupt error if nobody does. A `required="tenant-crossing"` challenge is not a presence challenge: it is a tenant-boundary decision (ADR-025), so no presence relay, mTLS session or web-UI elevation satisfies it. The CLI reports the crossing remedy instead, in both interactive and non-interactive runs: request a grant from an administrator of the target tenant (`cfg tenant grant`) or use `cfg tenant break-glass` where you hold it, and the `break_glass_endpoint` when the controller supplied one.
- **Confirmation.** `break-glass`, `approve-break-glass`, `grant` and `end-crossing` print what they will do and prompt `Proceed? [y/N]`. `--yes` (`-y`) skips the prompt. With no terminal and no `--yes` they refuse, send no request and exit non-zero. `crossings` is read-only and never prompts.
- **Listing.** `crossings` prints active and pending records with their id, kind, reason category, status and expiry, or `no active crossings` and exits 0 when there are none. `--json` prints every record the server returned, including expired and ended ones.
- **Errors.** The server's message is printed and the command exits non-zero: `401` (session expired, or step-up not completed), `403` (for example `NOT_ROOT_SCOPED`, `ROOT_SCOPED_CANNOT_GRANT`), `404` (tenant or crossing not found), `400` (`INVALID_REASON_CATEGORY`, `INVALID_DURATION`, `JUSTIFICATION_REQUIRED`), `SAME_APPROVER` and `NOT_PENDING` when approving. When access to a tenant is refused because no crossing is active, the message suggests `cfg tenant break-glass`.

## Tenant settings in the console

In the web console, open the Tenants page and choose **Settings** on a tenant row to expand its settings panel. The panel has one section per setting.

- **Refresh policy** sets how the tenant handles steward credential refresh requests: `auto_accept`, `require_approval` or `reject`, with an optional maximum dormancy in days. Saving requires a strong session and a passkey tap.
- **Assurance policy** lists per-permission overrides: a permission ID, an optional minimum assurance (`basic` or `strong`) and whether a passkey tap is required. Overrides can only raise the bar above the platform default. An override naming `webauthn:assert-presence` or `webauthn:elevate` is refused with `400`, and one stored earlier is ignored when requirements are resolved. Saving requires a strong session. The server's message is shown unchanged when it rejects a value, for example an unknown permission ID.
- **Config source** stores the git credential for the tenant: a repository URL and an access token (a password field). The token is write-only: it is cleared from the form after saving and is never shown again. **Test connection** checks the stored credential and shows whether the repository is reachable, with the server's message when it is not. Saving and testing require a strong session; no passkey tap is needed.
- **M365 connection** shows a client tenant's M365 connection (mode, app ID, M365 tenant, partner tenant and GDAP roles, and a badge that says whether a client secret is set) and sets or replaces a direct-mode connection from an app ID, an M365 tenant ID and a client secret. The secret is a password field that is cleared after every request and never shown again. When a connection already exists the server answers 409; re-enter the secret and choose **Replace** to overwrite it. **Clear** asks for an inline Confirm or Cancel and sends nothing until Confirm. **GDAP customers** takes a partner tenant ID, app ID and client secret, lists the MSP's active GDAP customers, and links chosen customers to existing client tenants with optional GDAP roles. All M365 writes require a strong session; no passkey tap is needed. The same operations are available with `cfg tenant m365` (see [M365 connection](#m365-connection)).

Boundary rows (tenants outside your access) have no settings panel.

## Git config source credential

A tenant's git config source authenticates with a token that is bound to one repository URL. Store the credential with `cfg tenant config-source set-credential`, then point the tenant at it. The order matters:

1. Store the credential: `printf '%s\n' "$TOKEN" | cfg tenant config-source set-credential <tenant-id> --url https://git.example.com/org/configs.git`. The command prints the `credential_ref` (`<tenant-id>/config-source-git`).
2. Set the tenant metadata `config_source_credential` to that `credential_ref` and `config_source_url` to the same repository URL (together with `config_source_type: git`).

| Command | What it does |
|---------|--------------|
| `cfg tenant config-source set-credential <tenant-id> --url <repository URL> [--json]` | Stores the token with its repository binding; a second call replaces both |

- **Token.** No flag or argument accepts the token. It is read as one line from standard input, or typed at a no-echo prompt when standard input is a terminal. It never appears in process arguments, and the command never prints it.
- **Binding.** The secret records the normalized repository URL (scheme and host lowercased, default port, trailing `/` and `.git` removed). The URL must pass the same checks as `config_source_url`: HTTPS, no embedded credentials, no private or loopback address.

**Address checks at admission.** When a config-source or mount-point URL is admitted, a host name is resolved once and every returned address is checked; one blocked address rejects the URL even if others are public. A resolver error, timeout, cancelled request or empty answer also rejects it. Parsing stored tenant metadata performs no lookups. Hosts written as non-canonical numeric IPs (`2130706433`, `0177.0.0.1`, `0x7f.1`, `127.000.000.001`) are rejected without resolution. Blocked ranges: loopback, link-local (including the cloud metadata address), RFC 1918 and IPv6 unique-local, unspecified and `0.0.0.0/8`, shared address space (`100.64.0.0/10`, which also refuses overlay-network git hosts), `192.0.0.0/24`, `198.18.0.0/15`, multicast and reserved (`224.0.0.0/4`, `240.0.0.0/4`, including broadcast), IPv6 multicast (`ff00::/8`), site-local `fec0::/10`, and IPv6 forms that carry an IPv4 address (IPv4-mapped, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, IPv4-compatible `::/96`), which are checked as the embedded IPv4 address.

**Address checks at connect time.** Admission cannot stop a DNS answer that changes afterwards, an HTTP redirect, or a proxy hop, so every git connection made over HTTPS is re-checked as it is opened: the host is resolved again, every address is checked against the same blocked ranges, and the connection is made to the checked address rather than the host name. The check covers the connection test, repository clones, and each redirect hop; environment proxy settings are ignored. It fails closed: a resolver error, an empty answer or any blocked address refuses the connection, and the error names the host but never an address. The HTTPS transport is process-wide, so gitsync bindings are checked the same way. A gitsync binding to a git server on a private, loopback or shared (`100.64.0.0/10`) address is therefore refused; no operator allowance exists for this today.
- **Permissions.** Needs `tenant:manage`. A root-scoped operator needs an active crossing into the tenant. An unknown or out-of-scope tenant is reported as not found.
- **Audit.** Each call emits `config_source.credential.set` naming the tenant, the actor and the bound URL, never the token.

## M365 connection

A client tenant is connected to Microsoft 365 with `cfg tenant m365`. **A connection exists only on an existing client tenant**, a tenant whose parent is an MSP tenant (a direct child of the root tenant). The root tenant, an MSP tenant, a tenant that does not exist, a tenant below a client tenant and a client tenant that is not a child of the MSP named in the request are all refused before anything is written. No command creates a tenant, an account or a consent record. Setup is described in the [M365 Integration Guide](../M365_INTEGRATION_GUIDE.md#connecting-client-tenants).

| Command | What it does |
|---------|--------------|
| `cfg tenant m365 set <client-tenant> --app-id <id> --m365-tenant <directory-id> --client-secret-stdin [--replace] [--yes]` | Stores a direct-mode connection on one client tenant |
| `cfg tenant m365 get <client-tenant>` | Shows the mode, app ID, M365 tenant, partner tenant, GDAP roles and `client secret: set`; never the secret |
| `cfg tenant m365 delete <client-tenant> [--yes]` | Removes the stored connection and token |
| `cfg tenant m365 gdap-customers <msp-tenant> --partner-tenant <id> --app-id <id> --client-secret-stdin` | Lists the MSP's active GDAP customers with `CUSTOMER TENANT`, `NAME`, `STATUS`, `EXPIRES` and `LINKED TO` |
| `cfg tenant m365 gdap-link <msp-tenant> --partner-tenant <id> --app-id <id> --client-secret-stdin --link <customer>=<client-tenant> [--link ...] [--gdap-role <role> ...] [--replace] [--yes]` | Links many GDAP customers to existing client tenants in one all-or-nothing request |

- **Secrets.** No flag accepts a secret value. `--client-secret-stdin` reads the secret as one line from standard input. The secret is never echoed, logged or written to an audit entry.
- **Confirmation.** `delete`, `set --replace` and `gdap-link` print what they will change and prompt `Proceed? [y/N]`. `--yes` (`-y`) skips the prompt. With no terminal and no `--yes` they refuse, send no request and exit non-zero. A secret piped on stdin leaves no terminal, so a confirm-gated command that reads the secret from stdin needs `--yes`.
- **Output.** `--json` prints the response data as received.
- **Permissions.** `set`, `delete`, `gdap-customers` and `gdap-link` need `tenant:manage`; `get` needs `tenant:read`. A root-scoped operator needs an active crossing into the MSP.
- **Audit.** Each write emits one event per affected client tenant: `m365.connection.set`, `m365.connection.delete` or `m365.gdap.link`.

## MSP email sender

An MSP tenant can send its operational mail through its own SMTP sender. Manage it with `cfg tenant email-sender`. The sender exists only on an MSP tenant; a client tenant, the root tenant or an unknown tenant is reported as not found. Removing the sender sends the MSP's mail back through the platform sender.

| Command | What it does |
|---------|--------------|
| `cfg tenant email-sender show <msp-tenant>` | Shows the host, port, TLS mode, from-address and username, and `password: present` or `password: absent`; never the password |
| `cfg tenant email-sender set <msp-tenant> --host <host> --from <address> [--port <port>] [--tls-mode starttls\|implicit_tls] [--username <name>] [--password-stdin]` | Sets or replaces the sender |
| `cfg tenant email-sender remove <msp-tenant> [--yes]` | Removes the sender and its stored password |
| `cfg tenant email-sender test <msp-tenant>` | Sends one fixed test message to the sender's own from-address and prints each recipient as `accepted` or `rejected`, then `failure: <reason>` if there is one; exits non-zero when the message was not delivered |

- **Password.** No flag accepts the password; `--password` does not exist. `--password-stdin` reads it as one line from standard input. With no flag and a terminal on standard input, `set` asks at a no-echo prompt. Without a flag and without a terminal, `set` sends no password.
- **Keeping the password.** `set` replaces every setting, so pass all of them. When the MSP already has a stored password, `set` without `--password-stdin` (or an empty entry at the prompt) keeps it. A first-time sender needs a password.
- **Confirmation.** `remove` prints what it will remove and prompts `Proceed? [y/N]`. `--yes` (`-y`) skips the prompt. With no terminal and no `--yes` it refuses, sends no request and exits non-zero.
- **Output.** `--json` prints the response data as received.
- **Permissions.** All four commands need `notification:configure-msp`. A root-scoped operator needs an active crossing into the MSP to run `show`, and is refused `set`, `remove` and `test` even with a crossing.

## Software authenticator flag

A CFGMS software authenticator is accepted for a tenant-scoped account only when two things hold: the account's tenant is listed in `webauthn.allow_software_authenticators.tenants` in `controller.cfg` (see [Software authenticators](../security/SECURITY_CONFIGURATION.md#software-authenticators)), and the account carries the software-authenticator flag. A dedicated root-scope agent account instead needs `webauthn.allow_software_authenticators.root_agent_accounts: true` and the flag. This section covers the flag. **Setting the flag has no effect until the account's tenant is listed in `controller.cfg` (or, for a root-scope account, the root-agent setting is on).** No API writes either setting.

```text
PUT /api/v1/accounts/{username}/software-authenticator
{"enabled": true}
```

The command for the route is:

```bash
cfg account software-authenticator <username> --enabled=true|false [--json]
```

`--enabled` is required. The command prints the stored state (`--json` prints the response). A refusal from the controller (400 for an account shape that cannot take the flag, 403 for a missing tap or caller scope) is a non-zero exit carrying the controller's message. The command does not write the `controller.cfg` tenant list.

`enabled` is required and must be a boolean; any other field is rejected with 400. The response names the account, its tenant and the resulting `allow_software_authenticator`. `GET /api/v1/accounts/{username}` returns the same field.

- **Tap.** Both directions need a fresh presence tap (`account:set-software-authenticator`, Strong assurance). An API key is refused.
- **Enabling** needs a root-scope caller; a tenant-scoped caller gets 403. It is refused with 400 for an account with no tenant and an account in the root tenant, and with 503 when the root tenant cannot be resolved. A root-scope account is refused with 400 while `root_agent_accounts` is off, and always for `cfgms-admin` and for an account with a bound admin certificate. Once set on a root-scope account, the flag limits its sessions to a fixed set of 16 permissions (ADR-021 Amendment 11); a flagged account cannot clear its own flag.
- **Clearing** needs the same tenant scope as `account:update`, so a tenant administrator may clear the flag on an account in their tenant. A caller outside the account's tenant gets 404. Clearing is allowed for every account shape. It does not delete credentials: a software credential already registered stays on the account and is inert while the flag is off.
- **Enrollment link.** An account with the flag set enrolls only by an approved enrollment request, never by an enrollment link. Enabling the flag revokes a link the account still holds, in the same write. The link registration route refuses any passkey for a flagged account.
- **Audit.** Every change writes `account.software_authenticator_flag_changed` (account, tenant, previous and new value, acting principal, and `enrollment_link_revoked`: whether the change revoked a link) before the flag is written. If the event cannot be recorded the route returns 503 and the flag is unchanged.
- **No other writer.** `POST /api/v1/accounts` and `PUT /api/v1/accounts/{username}` cannot set the flag and ignore an `allow_software_authenticator` body field. An upsert leaves the flag as it was; `reset_credentials` clears it, and so does an upsert that moves the account to another tenant. After either, the flag has to be set again with the route above. A reset of an agent account (flag set, approved key pending, or a CFGMS software credential held) must carry an enrollment request (`409 ENROLLMENT_REQUEST_REQUIRED` otherwise). An agent re-key (`cfg account create --enrollment-request-file <file> --reset-credentials`) is such a reset, so the flag is set again before `cfg authenticator enroll`; see [Re-key an enrolled agent](agent-onboarding.md#re-key-an-enrolled-agent).
- **Pre-check.** `GET /api/v1/software-authenticator/eligibility?tenant_id=<T>` (or `?root_scope=true`) reports, with `account:list` and no tap, whether an account of that shape could hold a software authenticator and whether the caller could set the flag (see the [REST API reference](../api/rest-api.md#get-apiv1software-authenticatoreligibility)). `cfg account create --enroll-authenticator` uses it to refuse before it creates anything.

## Reboot window

The tenant settings panel has a **Reboot window** section beside the `cfg` reboot-window commands. It edits the tenant's declared schedule as YAML text (the same text the API takes) and the tenant default timezone. It shows the status the controller returns (`scheduled` or `unrestricted`) and the next occurrence. A schedule the controller rejects shows the controller's validation message verbatim under the editor and saves nothing. Saving needs `reboot_window:override` and asks for no passkey tap.
