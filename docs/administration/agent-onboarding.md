# Agent Onboarding

How to give an automated agent its own account and software authenticator in one
client tenant, so it can log in and work without a person at a keyboard for every
request. The agent authenticates with a passkey whose private key `cfg` holds (a
*software authenticator*) instead of a browser or a hardware key.

This guide is the end-to-end sequence. The references it builds on own the detail:

- [Agent software authenticator](operator-credentials.md#agent-software-authenticator) —
  `cfg authenticator`, where the key lives, `--authenticator`, presence-protected actions.
- [Software authenticators](../security/SECURITY_CONFIGURATION.md#software-authenticators) —
  the controller policy, its refusals and the audit trail.
- [Tenant management](tenant-management.md#tenant-crossings) — break-glass.
- [Workflow operations](workflows.md#cfg-workflow-publish),
  [Steward management](steward-management.md#passkey-signed-exec) and
  [Module publishing](../operations/module-publishing.md) — what the agent then runs.

The examples use placeholders: `<controller-url>` for the controller's HTTPS URL,
`acme-corp` for the client tenant, `agent-1` for both the account and the local
authenticator name.

## What you get, and what it costs

One root-scope operator crosses into the client tenant **once** (break-glass) to create
the first account and set its flag. After that the agent logs in with its own
authenticator and acts inside its tenant with no further crossing and no operator
present, for the permissions you gave the account. The exception is a request that
needs a presence tap, such as creating an account or approving a module: the agent's
account gives that tap itself with its own passkey. See
[Account creation and module approval need a presence tap](#account-creation-and-module-approval-need-a-presence-tap).

The setting is deliberately hard to widen. The tenant list lives in `controller.cfg`,
which has no API writer, so a phished administrator cannot enable it. Read
[Limits](#limits) before relying on it.

## Prerequisites

- A root-scope operator session on the controller (`cfg connect`, or `cfg login`),
  able to start a break-glass crossing. See the
  [operator guide](../deployment/cfg-operator-guide.md).
- Write access to `controller.cfg` on the controller host and the ability to restart
  the controller.
- The client tenant exists (`cfg tenant list`). It must not be the root tenant: the
  setting never applies there.
- The CA certificate that signs the controller's TLS certificate, as a PEM file, if it is
  not in the agent host's system pool. The software authenticator never skips TLS
  verification.

## The sequence

Order matters. The account flag (step 5) and the tenant list (step 6) must both be in
place **before** the authenticator registers (step 8); otherwise registration is
refused.

No secret leaves the agent host. The agent's key is made on the host and stays there.
What travels to the administrator is an *enrollment request*: the authenticator's
public key and credential ID, the account name and the tenant the account is in,
signed by that key. It holds nothing secret and may
travel by any channel (a file, chat, a ticket, an assistant's context). The
administrator approves the key on the account, and the agent then registers in a live
ceremony with a fresh controller challenge. The controller issues no enrollment link
for an agent account.

### 1. Create the authenticator on the agent host

Nothing is sent to the controller; the record is stored encrypted for the agent's user.

```bash
cfg authenticator create agent-1 --url <controller-url> --ca-cert ./controller-ca.pem --label acme-corp-agent
cfg authenticator list
```

`list` shows the record as not registered. The key is bound to this controller's RP ID
and origin. On Linux and macOS, with no `--key-provider`, `create` puts the key in the
first of these the host has: a usable TPM 2.0 (Linux; the key is created inside it),
then the OS keychain (the login Keychain on macOS, the Secret Service on Linux). The
record holds only a reference to a keychain item. With neither, `create` refuses and
creates nothing; enable a TPM or virtual TPM, run a Secret Service, or pass
`--key-provider store` to accept the encrypted file store, which keeps the key in a
file that any process of the same user can decrypt. `list` shows the protection of
each record: `tpm`, `keychain`, `store` (the file store) or `platform`. On Windows the
default is a per-user CNG key (see [Limits](#limits)). A root agent account needs
`--key-provider tpm`.

### 2. Make the enrollment request on the agent host

Name the account the authenticator is for and the tenant that account is in. The
command prints the request, a fingerprint (`XXXX-XXXX-XXXX-XXXX`) of the key in it and
the tenant.

```bash
cfg authenticator request agent-1 --account agent-1 --tenant-id acme-corp --output ./agent-1.enroll-request
```

`--account` must be a controller account username (3-64 characters: alphanumerics,
`.`, `_`, `-`, starting with an alphanumeric). Exactly one of `--tenant-id <tenant>` and
`--root-scope` (for a root agent account) is required. `--output <path>` writes the
request to a file and prints only the fingerprint, the tenant and the path; without it
the request (`CFGMS-ENROLL-2....`) is printed. `--json` prints one object with the
request text, its fingerprint and `tenant_id` (or `root_scope`), also when `--output`
is given (the object then names the file). Note the fingerprint: the administrator
compares it in step 4. The request is public, so the file needs no special
permissions, but it is only good for the account and tenant it names and the controller
it was made for. A request made by an older `cfg` (`CFGMS-ENROLL-1....`) names no tenant
and is refused; make a new one. An approval the controller recorded from such a request
before it checked tenants no longer lets the agent register: make a new request and
approve it as a re-key (see "Re-key an enrolled agent"). The controller also stops
honouring an approval once the account is no longer in the tenant or scope the request
named.

### 3. Cross into the client tenant once (root break-glass)

A root-scope operator cannot act inside a client tenant without a crossing. Break-glass
is the audited, time-boxed way in. The window is fixed at 30 minutes, the tenant is
notified, and the controller may require a second root-scope operator to approve it
(`cfg tenant approve-break-glass`). Run steps 4 and 5 inside the window.

Pick the reason category that fits (`account_recovery`, `security_incident`,
`legal_request` or `billing_dispute`); the justification is recorded in the audit trail.

```bash
cfg tenant break-glass acme-corp --reason account_recovery --justification "First agent account for the tenant, ticket INC-1234"
```

### 4. Create the agent's account with the enrollment request

Create it as a tenant-scoped account in the client tenant, holding only the permissions
the agent needs. A root-scope account is never the agent's identity here: see
[Root-scope accounts are excluded](#root-scope-accounts-are-excluded).

In the web app, the Accounts view's create form takes the same enrollment request,
pasted or loaded from a file, shows its fingerprint before anything is sent, and issues
no enrollment link. A pending approved key is shown on the account's row with its
fingerprint, and **Revoke key** revokes it.

```bash
cfg account create --username agent-1 --tenant-id acme-corp \
  --enrollment-request-file ./agent-1.enroll-request \
  --permission steward:list \
  --permission steward:execute-scripts \
  --permission operator-payload:sign \
  --permission workflow:read \
  --permission workflow:list \
  --permission workflow:publish \
  --json
```

Use `--enrollment-request <text>` to pass the request inline, or
`--enrollment-request-file -` to read it from standard input. `--username` and
`--tenant-id` may be left out; they are then taken from the request, and a username or
tenant that differs from the one in the request is refused before anything is sent.
The tenant comes from the request: the controller refuses to approve it for an account
in any other tenant (`400 ENROLLMENT_REQUEST_WRONG_TENANT`), so an administrator of
another tenant who sees the request cannot approve it there, even under the same
username.

Before it sends anything, `cfg` shows the request's fingerprint and tenant. **Compare it with the
fingerprint the agent host showed in step 2.** The comparison guards against a key
swapped in transit: the request is signed, but a signature made by a substituted key
verifies against that same substituted key. Stop if they differ.

Account creation needs the same presence tap as any other account creation. The
controller stores the approved public key on the account and issues **no enrollment
link**. The output, plain and `--json`, shows the approved key's fingerprint
(`enrollment_key`). An account that holds no passkey (its approval was revoked or
expired before it was used) takes a new approval without `--reset-credentials`. An
agent account that is already enrolled (a lost key, a new host) is re-keyed with a
reset and the flag set again: see [Re-key an enrolled agent](#re-key-an-enrolled-agent).

The approval is single use and expires after the controller's enrollment link TTL
(`registration.enrollment_link_ttl`, default 72 hours). `cfg account get agent-1` shows
a pending approved key with its fingerprint and expiry. If the request was made for the
wrong account or leaked to the wrong place, revoke the approval before it is used:

```bash
cfg account revoke-enrollment-key agent-1
```

The revocation is audited as `account.enrollment_key.revoked`. To approve another key,
run the `cfg account create` command above with the new request; `--reset-credentials`
is not needed, because the account holds no passkey while its key is pending, and the
software-authenticator flag stays as it was.

### 5. Set the account's software-authenticator flag

The flag is the account half of the policy. Setting it needs a root-scope caller, a
presence tap, and the crossing from step 3.

In the web app, the account's expanded row has a **Software authenticator** control
(**Turn on** / **Turn off**) with the same rules.

```bash
cfg account software-authenticator agent-1 --enabled=true
```

This only sets the flag. It has no effect until the tenant is listed in
`controller.cfg` (step 6). Setting it also revokes any enrollment link outstanding on
the account, so an account that may hold a CFGMS software authenticator has no
bearer link to enroll by.

### 6. List the tenant in `controller.cfg` and restart the controller

On the controller host, add the client tenant to `webauthn.allow_software_authenticators.tenants`:

```yaml
webauthn:
  allow_software_authenticators:
    tenants:
      - acme-corp
```

- **No `cfg` command writes this list.** It is an operator edit of `controller.cfg`.
  Tenant metadata is writable through the API, so it is deliberately not used.
- **It is read at controller startup.** The config loader has no hot reload, so the
  change needs a controller restart before it applies.
- **The list is an exact match.** A listed tenant does not cover its child tenants; list
  each one.
- An entry that is empty or has leading or trailing whitespace fails controller startup.

### 7. End the crossing

Nothing below needs it. List the crossing and end it early:

```bash
cfg tenant crossings acme-corp
cfg tenant end-crossing acme-corp <crossing-id>
```

### 8. Enroll the agent authenticator

On the agent host, register the authenticator. No link, file or token is needed: the
command runs a live WebAuthn ceremony with a fresh controller challenge.

```bash
cfg authenticator enroll agent-1
```

Before it registers, `cfg` prints the account and the tenant (or root scope) the
controller reports the approval is for, and refuses to register, sending nothing
further, when that tenant is not the one the request was made for. The controller's
own check in step 4 is the gate; this one is the agent's. The controller accepts only
the approved key. A different key is refused, and a refused attempt does not use up the
approval. A successful registration consumes it. On success `cfg authenticator list`
shows the record as registered.

If the controller refuses (`403 SOFTWARE_AUTHENTICATOR_NOT_ALLOWED`), the record stays
unregistered and the approval stays in place. The cause is one of: the tenant is not in
the list or the controller was not restarted, the flag is not set, or the account is one
of the excluded shapes (a credential reset also clears the flag: see
[Re-key an enrolled agent](#re-key-an-enrolled-agent)). Fix it and run `enroll` again.
If the approval has expired, repeat steps 2 and 4.

### 9. Run as the agent

Every `cfg` command takes `--authenticator <name>` (or `CFGMS_AUTHENTICATOR`). `cfg`
uses the authenticator's stored web session, which lives in the OS keychain under
`cfgms/authenticator-session/<name>`. When there is none, or the controller refuses it
(expired, revoked), `cfg` logs in again with the passkey, stores the new session and
repeats the request once; no person is involved. `cfg login --authenticator agent-1`
logs in ahead of time, and `cfg disconnect --authenticator agent-1` ends the session on
the controller and removes the keychain entry. On a host where no OS keychain is
available, `cfg` logs in for that command only, holds the session in memory and logs out
when the command ends. The agent does not use `cfg connect` and cannot combine
`--authenticator` with `--bundle`. Details are in
[Running commands with `--authenticator`](operator-credentials.md#running-commands-with---authenticator).

```bash
cfg login --authenticator agent-1
cfg --authenticator agent-1 workflow list
cfg --authenticator agent-1 steward list acme-corp/all
cfg --authenticator agent-1 steward exec acme-corp/web-01 --command "hostname" --shell bash --passkey
cfg --authenticator agent-1 workflow publish nightly-patch 1.2.0
cfg disconnect --authenticator agent-1
```

- **Sign-and-exec.** `--passkey` signs the command with the authenticator's passkey
  rather than an X.509 signing credential, so the agent needs no signing certificate.
  See [Passkey-signed exec](steward-management.md#passkey-signed-exec).
- **Workflow publish.** The version must already be stored on the controller; `publish`
  does not create or edit it. It signs the version with the passkey and prints the
  content hash; compare it with the hash you expect. Saving a workflow
  (`workflow:write`) needs a presence tap from a passkey session (see
  [Account creation and module approval need a presence tap](#account-creation-and-module-approval-need-a-presence-tap)),
  and step 4 does not grant the permission. Add `--permission workflow:write` to the
  account if the agent should save versions; its account then gives the tap itself.
  Otherwise a root-scope operator with a passkey saves the version in the tenant, inside
  a crossing into it, or an API key of the tenant that holds `workflow:write` saves it
  through the REST API; an API key is not asked for a tap.

#### Account creation and module approval need a presence tap

`account:create` and `module:approve` require a fresh proof of presence for each
request. Every account with a registered passkey that the software-authenticator policy
permits gives that tap itself, a tenant-scoped agent account included. A `cfg` session
opened with `--authenticator` answers the presence challenge with the agent's own
passkey, with no browser and no person involved.

A tap adds no permission. The agent's account must hold the permission of the action,
for example `account:create` for `cfg account create`, and the target must be in the
account's own tenant or a tenant below it. Without the permission the controller answers
`403 INSUFFICIENT_PERMISSIONS` before it asks for a tap, and a target in another tenant
is refused as it is without a tap. An account can grant only permissions it holds
itself. Module approval is one decision for the whole fleet, so only a root-scope
identity can approve a module: a tenant-scoped account is refused whatever it holds. The
tap permissions `webauthn:assert-presence` and `webauthn:elevate` are not in any
permission list you grant: the controller holds them for every account that signs in
with a passkey, and never for API keys, automation grants or stewards.

The agent's software credential gives a tap only while its tenant is listed in
`controller.cfg` and the account's flag is set. Each use is marked in the audit record.

Three identities can make these requests:

- **The tenant-scoped agent account**, for account creation in its own tenant or a tenant below it, when it
  holds `account:create`:

  ```bash
  cfg --authenticator agent-1 account create --username ops-user-1 --tenant-id acme-corp --permission steward:list
  ```

- **A root-scope operator with a passkey**, in the web console or with `cfg`, which
  prints a confirmation URL for the passkey tap. Step 4 creates the agent's account
  this way.
- **The root agent account**, a separate and more tightly limited
  [root-scope agent account](operator-credentials.md#agent-software-authenticator) with
  its own setting (`root_agent_accounts`) and its own authenticator. It approves modules
  and creates new tenant-scoped accounts; see
  [Root agent accounts](../security/SECURITY_CONFIGURATION.md#root-agent-accounts).

Step 4 creates the agent's first account in the tenant from root scope. A root-scope
identity creating an account in a client tenant needs an active
[tenant crossing](tenant-management.md#tenant-crossings) into that tenant. The break-glass of step 3 is the operator's crossing: it admits only the
operator who started it. A root agent account cannot start a crossing, so it creates an
account in a client tenant only while a grant given by the tenant's MSP administrator
is active (`cfg tenant grant`).

```bash
cfg --authenticator root-agent-1 module list --status pending
cfg --authenticator root-agent-1 module approve acme-corp/custom-module@1.3.0
# While a grant for acme-corp is active:
cfg --authenticator root-agent-1 account create --username ops-user-1 --tenant-id acme-corp --permission steward:list
```

Review the `SIGNATURES` column of `cfg module list` before approving. See
[Module publishing](../operations/module-publishing.md).

## Re-key an enrolled agent

When an enrolled agent's key is lost, or the agent moves to a new host, approve a new
key for the same account. The controller issues no enrollment link for an agent
account. `cfg account update <username> --reset-credentials` is the person-account
reset: for an account that enrolls by an enrollment request (its software-authenticator
flag is set, it has an approved key pending, or it holds a CFGMS software-authenticator
credential) the controller refuses it with `409 ENROLLMENT_REQUEST_REQUIRED`, and `cfg`
prints the steps below.

In the web app, the account's **Re-key** action does step 2: it takes the new request,
shows its fingerprint and resets the account with it. **Reset passkey** on an agent
account explains the refusal and opens **Re-key**. Step 3 is the **Software
authenticator** control on the account's row.

Run them in this order. Steps 2 and 3 are root-scope actions inside a crossing into the
client tenant, such as a break-glass as in step 3 of the sequence.

1. On the agent host, create a new authenticator and its enrollment request. A
   registered authenticator makes no request, so the new key needs a new record. The
   controller also refuses a re-key whose request names a passkey the account already
   holds (`409 ENROLLMENT_REQUEST_CURRENT_CREDENTIAL`): a reset never re-approves the
   credential it removes.

   ```bash
   cfg authenticator create agent-1-new --url <controller-url> --ca-cert ./controller-ca.pem --label acme-corp-agent
   cfg authenticator request agent-1-new --account agent-1 --tenant-id acme-corp --output ./agent-1.enroll-request
   ```

2. Approve the new key with a credential reset (presence tap). Compare the fingerprint
   `cfg` shows with the one the agent host showed.

   ```bash
   cfg account create --username agent-1 --enrollment-request-file ./agent-1.enroll-request --reset-credentials
   ```

   The reset removes the account's passkeys and ends its web sessions, so the old
   authenticator stops working. The account keeps its permissions when `--permission`
   is left out, and the request names its tenant. No enrollment link is issued. **The
   reset also clears the account's software-authenticator flag**; `cfg` says so after
   the result (on standard error with `--json`). The approving administrator must hold
   every permission the account holds (a root-scope agent account needs a root-scope
   administrator); otherwise the controller refuses with `403 PERMISSION_ESCALATION`.

3. A root-scope operator sets the flag again (presence tap):

   ```bash
   cfg account software-authenticator agent-1 --enabled=true
   ```

4. On the agent host, register the new authenticator, then remove the old record:

   ```bash
   cfg authenticator enroll agent-1-new
   cfg authenticator delete agent-1
   ```

   Run as the agent with `--authenticator agent-1-new` from now on.

The order matters. An `enroll` before step 3 is refused with
`403 SOFTWARE_AUTHENTICATOR_NOT_ALLOWED`; the record stays unregistered and the approval
stays in place, so set the flag and run `enroll` again.

## Admin and agent on the same host

When the root-scope operator works on the agent host itself, one `cfg account create`
run replaces steps 2, 4, 5 and 8. It runs in one process under the operator's own
`cfg` session (not `--authenticator`). It builds the enrollment request from the local
authenticator in memory and creates the account with that key approved. It then sets
the account's software-authenticator flag and registers the authenticator. Nothing
secret is printed, written or passed to another process, and no enrollment request
file is made.

**The operator's session ends up in the agent's profile.** The command reads the
authenticator record from the credential store of the OS user that runs it, so it works
only when the agent's authenticator and the operator's `cfg` credential are in the
**same OS user profile**: the profile the agent runs as. After the run, that profile
still holds the root-scope operator's stored `cfg` session, and anything running as the
agent's user can use it. Before the agent runs anything:

- End the operator's session in that profile with `cfg disconnect` (no
  `--authenticator`). It revokes the session on the controller and removes it from the
  OS secret store. Check with `cfg connections current`, which prints
  `no active session` when none is stored.
- Leave no admin bundle file the agent's user can read. That includes a bundle passed
  with `--bundle` or `CFGMS_ADMIN_BUNDLE` and one at a path `cfg` finds without them:
  `<user config dir>/cfgms/admin.bundle.yaml`, or the system path
  (`/etc/cfgms/admin.bundle.yaml` on Linux and macOS). Remove it from the host.
- Remove an imported bundle. A connection made with `cfg connect --bundle` keeps the
  bundle in the profile's credential store
  (`<user config dir>/cfgms/credentials/<connection>.enc`). It decrypts for that user
  without a passphrase, so `cfg connect <connection>` opens a new session from it, and
  `cfg disconnect` does not remove it. No `cfg` command removes it: delete that file.
  Do the same for a signing key stored there (`signing-key.<connection>.enc`). Keep the
  agent's own record, `authenticator.<name>.enc`.

On success the command prints this reminder to standard error. The agent's key is
protected only as well as its user's profile; see [Limits](#limits).

The other steps still apply, in this order: create the authenticator (step 1), list
the tenant in `controller.cfg` and restart the controller (step 6), cross into the
tenant (step 3), run the command, and end the crossing (step 7). The tenant must be
listed **before** the command runs.

```bash
cfg authenticator create agent-1 --url <controller-url> --ca-cert ./controller-ca.pem --label acme-corp-agent
cfg tenant break-glass acme-corp --reason account_recovery --justification "First agent account for the tenant, ticket INC-1234"
cfg account create --username agent-1 --tenant-id acme-corp --enroll-authenticator agent-1 \
  --permission steward:list \
  --permission workflow:list
```

`--enroll-authenticator <name>` names the local authenticator. It needs `--username` and
`--tenant-id` (`--root-scope` instead is for a root agent account, whose authenticator
must be a TPM key). It cannot be combined with `--enrollment-request`,
`--enrollment-request-file` or `--reset-credentials`.

Before it creates anything, `cfg` checks the local record, asks the controller whether
the account could hold a software authenticator and whether this session may set the
flag, reads the account to make sure it does not exist yet, and for a TPM-held key
checks that the TPM can offer its proof. These checks are read-only and take no tap.
The command creates nothing, and says what is missing, when (among others, such as a
controller that cannot be reached or answers with an error):

- the authenticator does not exist on this host, is already registered, or is bound to
  a controller other than the one the command calls;
- `--root-scope` is given and the authenticator is not TPM-held: a root agent account
  registers only a TPM key;
- the tenant is not in `webauthn.allow_software_authenticators.tenants` (or, for
  `--root-scope`, `root_agent_accounts` is off), or the tenant is the root tenant;
- the session cannot set the flag. Only a root-scope administrator holding
  `account:set-software-authenticator`, at that permission's assurance level, can set
  it, so a tenant-scoped account is refused here. The message gives the step-by-step
  alternative: `cfg authenticator request`, `cfg account create
  --enrollment-request-file`, a root-scope operator's `cfg account
  software-authenticator`, then `cfg authenticator enroll`;
- the session does not hold `account:list` (the pre-check's permission), as the root
  agent account does not, or `account:get` (the check that the account is new);
- the account already exists. `--enroll-authenticator` only creates a new account. For
  an existing agent account follow [Re-key an enrolled agent](#re-key-an-enrolled-agent):
  `cfg authenticator request`,
  `cfg account create --enrollment-request-file <file> --reset-credentials`, the flag set
  again with `cfg account software-authenticator`, then `cfg authenticator enroll`;
- the authenticator's key cannot be used: its TPM cannot be opened or has no endorsement
  key certificate, or the key in its store cannot be read.

The run then takes two presence taps, one for the account create and one for the flag,
and registers the authenticator with a live ceremony. The request it builds in memory
names the tenant from `--tenant-id` (or root scope from `--root-scope`). It prints the
key fingerprint, with the account and tenant, before the create, then one line for
each completed step. With `--json` those lines go
to standard error, and standard output is one object: `account` (read back after the
registration), `authenticator`, `fingerprint`, `flag_set` and `registered`.

The account name is written to the local record only after the controller has created
the account. If the controller refuses the create (a 4xx answer), nothing was
created. If no answer arrives (a network error or a timeout) or the answer is a server
error (5xx), the account may or may not exist: the message says so and
names `cfg account get <username>`. The command accepts only `201 Created`: if the
account appeared between the check and the create, the controller updates it instead
and approves the key on it, so the command stops there and names
`cfg account revoke-enrollment-key <username>`. It does the same if the controller
approved a key other than the local one.

If the flag or the registration fails after the account was created, the command stops
and names the step that failed. The account and its approved key stay. Finish with the
command it names: `cfg account software-authenticator <username> --enabled=true`, then
`cfg authenticator enroll <name>`, or only the enroll.

## Limits

State these to whoever approves the setting. The policy governs the CFGMS-shipped
authenticator and makes its use visible. It is not a boundary against someone who already
has enrollment rights.

- **The AAGUID is self-asserted.** For these accounts the controller requests no
  attestation, so it records whatever AAGUID the client reports. (A root agent account is
  the exception: its key must be TPM-attested, see
  [TPM attestation of the key](../security/SECURITY_CONFIGURATION.md#tpm-attestation-of-the-key-required).) A credential that reports another AAGUID registers
  on the ordinary passkey path and receives no different trust, assurance or exemption.
  Anyone who can approve an enrollment key can enroll any authenticator; the policy only
  controls where the CFGMS software authenticator is accepted and labels its use in the
  [audit trail](../security/SECURITY_CONFIGURATION.md#audit-trail-for-software-authenticators).
- **Only a TPM key stops code running as the agent's user from extracting the key.** A
  TPM key (Linux, the default when a TPM is usable) is created inside the TPM and cannot
  be read out. A macOS Keychain item or a Linux Secret Service item takes the key out of a
  file, but another process of the same user can read it while the keychain is unlocked
  (on macOS the `security` command also receives the value as a process argument for a
  moment). The named file store (`--key-provider store`) keeps the key encrypted at rest
  but not non-exportable: the file is encrypted with values any process running as the
  same user can read, so code running as that user can recover the key; `create` warns
  about this. On Windows the default per-user
  CNG key is non-exportable and, where a TPM is present, never leaves it. No path stops a
  process running as the same user from asking for a signature. Treat the authenticator as
  a credential of the agent's user and protect the agent host accordingly.
- **No store is chosen silently.** With no TPM and no OS keychain, `create` refuses
  rather than falling back to the file store. The Linux kernel session keyring is never
  used for the key, because it is lost at logout and reboot. A record written by an older
  `cfg` keeps working as a `store` record; an older `cfg` cannot use a `keychain` record
  and its `delete` removes only the record, not the keychain item.
- **The signature counter is always 0.** A software authenticator keeps no counter, so
  the controller cannot use counter regression to detect a cloned key.

### The enrollment request is public; the approval is the control

The request holds no secret, so a leaked request lets nobody register: only the holder
of the private key can complete the ceremony, and the approval is single use, bound to
the account and expires. Usernames are unique across all tenants, so the request also
names the tenant: the controller refuses to approve it for an account in any other
tenant, and an administrator of another tenant who sees it cannot create that username
in their own tenant and capture the agent. Tenant IDs are derived from the tenant's name
today, so the request shows that name-based ID to anyone who sees it. What needs care
is the approval itself. Compare the fingerprint in step 4, and revoke an approval that
was made in error with `cfg account revoke-enrollment-key <username>`.

A person's account is different: it enrolls a browser passkey through the enrollment
link that `cfg account create` prints when it is given no request. That link is a
bearer secret, handled by the person it is for and never argv, chat or logs. It is the
person path, not the agent path: the controller refuses every CFGMS software
authenticator on the link route, refuses a link reset for an agent account
(`ENROLLMENT_REQUEST_REQUIRED`), and revokes an outstanding link when the account's
software-authenticator flag is set.

### Root-scope accounts are excluded

The tenant list never applies to a root-scope account, an account with an empty tenant or
an account in the root tenant. Registration for those is refused whatever the list or the
flag say. A root-scope account is judged by the separate root agent rules (own setting,
limited permission set, no bound admin certificate, software credentials only); see
[Root agent accounts](../security/SECURITY_CONFIGURATION.md#root-agent-accounts).

### Turning it off

Removing the tenant from the list (and restarting the controller), or clearing the flag,
makes the account's software credentials and sessions inert at the next request. Web and
CLI-login sessions that rest on them end, and a workflow publication they signed stops
verifying. The stored credential is not deleted and works again if the policy is turned
back on. To remove it for good:

```bash
cfg account software-authenticator agent-1 --enabled=false
cfg webauthn revoke <credential-id> --username agent-1
cfg authenticator delete agent-1
```

Clearing the flag needs a presence tap, as setting it does (see
[Account creation and module approval need a presence tap](#account-creation-and-module-approval-need-a-presence-tap)). A
tenant administrator who manages the tenant and holds `account:set-software-authenticator`
clears it with its own passkey tap. A root-scope operator clears it inside a crossing
into the tenant, such as a break-glass as in step 3. Only a root-scope identity sets it
again.

## Verify

After step 8, check that the agent can log in and that the policy is enforced:

```bash
cfg authenticator list
cfg --authenticator agent-1 workflow list
```

Then confirm denial: remove the tenant from `controller.cfg`, restart the controller, and
the second command fails at its next request. The refusal is audited with the reason
`software_authenticator_policy`.
