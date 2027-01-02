# Workflow Operations

Run, inspect and cancel workflows using the current CLI. The
[workflow architecture](../architecture/workflow-engine.md) owns declaration and
execution semantics. Workflow authorization follows the accepted scoped-grant
contract; an example selector is not an access grant.

## Workflow Management

`cfg workflow` subcommands manage workflow definitions and their executions on the controller.

### cfg workflow run

Submits a workflow definition file to the controller and starts an execution, printing the execution ID.

```bash
cfg workflow run features/workflow/examples/simple-file-deployment.yaml
```

The file is decoded into the workflow engine's own definition type, in either of two forms: flat (`name`, `steps`, … at the top level) or nested under a top-level `workflow:` key. Durations are duration strings (`2s`, `5m`, `1h30m`). `version`, when present, must be a semantic version (`MAJOR.MINOR.PATCH`); the controller defaults it to `1.0.0`. Unknown fields are rejected rather than dropped. A file may set `preapproved_for_automation: true` to request that [automation grants](../security/automation-grants.md#how-a-workflow-opts-in) may run the saved version; the flag is sent to the controller with the definition and stored on the version. Without it a grant cannot run or be bound to the version, and approving the version is refused; the refusal says to set the flag and save the version again. The files in `features/workflow/examples/` are valid inputs.

The saved version runs only the steps its [permission list](#workflow-version-permissions) allows. A version nobody set a list on runs script steps and control flow only, so a file with `task`, `http` or other steps is refused at the execute step (`STEP_NOT_PERMITTED`, naming the step). Set the list once with `cfg workflow permissions set` and run the file again: saving the same content keeps the list.

### Workflow version permissions

Each workflow version carries a permission list: existing permission ids a person sets. A run never does more than its version's list. Before any step runs, the controller checks every step, nested ones included:

| Step kinds | Runs when |
|---|---|
| Control flow: `sequential`, `parallel`, `conditional`, `delay`, `for`, `while`, `foreach`, `switch`, `try`, `break`, `continue`, `barrier`, `semaphore`, `lock`, `waitgroup`, `fanout`, `fanin`, `transform` | always |
| `script` | always; its relay serves the items on both the script version's list and the workflow version's list (plus the script basic set) |
| `set_ha_role` | `steward:write-config` is on the list |
| `move_resource_to_cluster` | `steward:write-config` (the device half) and `cluster:write-policy` (the cluster-policies write) are on the list |
| `workflow`, `composite`, `error_workflow` | `workflow:execute` is on the list; the child workflow runs under its own version's list |
| `query_ring_health` | `steward:list` is on the list |
| `task` | `workflow:run-module` is on the list |
| `http`, `api`, `webhook` | `workflow:call-external` is on the list |
| `notify` | `workflow:notify` is on the list |
| `approval` | `workflow:create-approval` is on the list |

A version whose list nobody set is **received**: it came from git sync, an MSP share-down or an import, or was never edited, or its content changed after its list was set. A received version runs script steps and control flow, and nothing else. A version an MSP shares down runs under the list the MSP set on it; only the owner tenant sets the list, and a client tenant can read it. Every permission you add must be one you hold; items already on the list may stay. Setting the list needs a presence tap.

```bash
cfg workflow permissions show nightly-maintenance --version 1.2.0
cfg workflow permissions set nightly-maintenance --version 1.2.0 --permission workflow:execute
# Bind the edit to the content you reviewed (the content hash "show" prints):
cfg workflow permissions set nightly-maintenance --version 1.2.0 --permission steward:list --content-hash <hash>
```

`set` without `--permission` sets an empty list, which still marks the version edited. In the web console the workflow drawer has a **Permissions** tab with the same list. See [Workflow Version Permissions](../api/rest-api.md#workflow-version-permissions) for the routes.

### Where an outbound step sends

An `http`, `webhook` or `notify` step writes the scheme, host and port of its URL literally in the workflow. Only the path, query and fragment, and the body and headers, may use `{{ }}` templates, so a run input, a variable, a trigger payload or an earlier step's output can never move a request to another host. The rule is the same for a run now, a schedule, an event and an automation grant.

```yaml
url: "https://hooks.acme-corp.example:8443/deploy/{{ .env }}"   # saved
url: "https://{{ .host }}/deploy"                               # refused
```

Saving (create or update, from `cfg` or the web console) a workflow whose step builds the scheme, host or port from a template is refused with `400`: `step "<name>": the scheme, host and port of an outbound step's URL must be written literally in the workflow; only the path, query and body may come from inputs, variables or earlier steps`. The dry-run routes (`POST /api/v1/workflows/validate`, `POST /api/v1/workflows/parse-yaml`) report it as an issue, and a stored version that carries such a step cannot be published. A step that reaches the controller another way is refused when it runs. To use another host, edit the literal host and save a new version. An `api` step names a built-in provider operation and has no URL.

### cfg workflow list

List all workflow definitions registered on the controller.

```bash
cfg workflow list
# Optional override: name the controller; the command then signs in with the admin bundle
cfg workflow list --url=https://controller.example.com --bundle=/path/to/admin.bundle.yaml
```

Prints a plain-text table with columns: NAME, VERSION, STEPS, ORIGIN, NOTE.

- ORIGIN is the tenant that holds the entry; `-` is the listed tenant's own entry in its own list. When the tenant also holds a workflow of the same name that a parent shares, its own entry shows its own tenant as ORIGIN, so the two can be told apart.
- NOTE says how the entry is held. `inherited` is an entry held by an ancestor of the listed tenant. The version a parent tenant shares prints as `inherited, shared <version>, read-only`: the tenant runs exactly that version and cannot change it from here. `shared: <version>` is an entry of the listed tenant's own that it shares with its descendants. `-` is none of these.
- NOTE also says what to publish when the entry's version carries a publication that does not verify now, its bound versions included (see [Why a published version is refused](#why-a-published-version-is-refused)): `publish again after: <workflow> [<bound version>], then … (<reason>)` names, bottom up and in order, the called workflows to publish before this version is published again; for `calls_not_bound` they come in no particular order and are joined with `, ` (`publish again after: <workflow>, <workflow> (calls_not_bound)`); `publish again (<reason>)` when no workflow to publish first is named (only this version needs it, or the names are withheld); `change the calls (calls_over_limit)` when the calls nest too deep, form a cycle or bind too many versions; `publication could not be checked now` when the check could not be made. The names appear only for an entry the listed tenant holds itself; an entry an ancestor holds shows the reason alone, and an entry an ancestor shares shows nothing.

Example output:

```
NAME               VERSION  STEPS  ORIGIN  NOTE
deploy-ring        1.2.0    4      -       shared: 1.2.0
sync-entra         2.0.0    7      -       -
patch-linux-fleet  1.2.0    3      msp-a   inherited, shared 1.2.0, read-only
```

`--tenant <id>` lists a client tenant below yours; the list then holds every holder's entry for that tenant, each naming its origin. `--output json` prints the controller's response unchanged, including `origin_tenant`, `inherited`, `shared_version`, `read_only`, `shared` and `publication_state`.

When no workflows are registered, exits 0 and prints:

```
No workflows registered.
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--tenant` | own tenant | List this tenant below yours (a client tenant) |
| `--url` | — | Controller API URL (env: CFGMS_API_URL) |
| `--tls-insecure` | false | Skip TLS verification (development only, env: CFGMS_TLS_INSECURE) |
| `--server-name` | — | Override TLS server name for certificate verification |

Every `cfg workflow` verb finds the controller the way the other `cfg` commands do. Without
`--url` it comes from `--authenticator`, the saved session (`cfg connect` / `cfg login`) or
the admin bundle's controller URL. `--url` (or `CFGMS_API_URL`) names the controller
instead: the command then signs in with the admin bundle, or, with `--authenticator`, the
URL must equal the authenticator's controller. `cfg` takes the controller CA from the
sign-in: the admin bundle; the saved session when neither a URL nor a bundle is named; or
the authenticator record with `--authenticator`. `cfg connect` saves the bundle's CA with
the session. A `cfg login` session holds no CA and is checked against the system trust
store.

`--tenant` and `--origin` values are sent URL-escaped as query parameters. An error that quotes text from the controller prints it with control characters and invisible formatting characters shown as escapes (`\x1b`, `\u202e`).

### cfg workflow execute

Run a workflow that is already stored on the controller, by name. (`cfg workflow run` submits a file and runs it.)

```bash
cfg workflow execute <name> [--tenant <id>] [--origin <id>] [--input key=value]...
```

The controller asks a person for a presence tap to run a workflow, and `cfg` answers the challenge through its normal step-up path (a scoped API key needs none). Prints the execution ID, the status the controller returns and the tenant it runs in, then from the run record the version that runs and, when the version belongs to another tenant, the owner tenant, and whether it ran through a share:

```
Workflow execution started
Execution ID:  exec_1782879897336049056_1
Workflow:      patch-linux-fleet
Status:        running
Tenant:        client-1
Version:       1.2.0
Owner tenant:  msp-a
Shared:        yes (runs exactly the version its owner shares)
```

Run in a client tenant below yours (your own permissions there authorize the start, and the run acts with the version's permission list; a root-scoped caller needs an active tenant crossing):

```bash
cfg workflow execute nightly-report --tenant client-1
```

Run the workflow a parent tenant shares, when the name is held by more than one tenant. A name held by several tenants (your own and a sharing ancestor, or several holders seen from a target tenant) is refused with `WORKFLOW_NAME_AMBIGUOUS` and nothing starts; the error lists the holders and the exact flag to add:

```
run workflow: workflow "patch-linux-fleet" is held by more than one tenant and nothing started.
Holders: client-1, msp-a
Name the one you mean and run it again, with one of:
  --origin client-1
  --origin msp-a
```

```bash
cfg workflow execute patch-linux-fleet --tenant client-1 --origin msp-a
```

`--input key=value` gives a value to a declared input and may be repeated (a key given twice is refused). The values go in the request's `inputs` object. A value that is exactly `true` or `false` is sent as a boolean; a value in double quotes (`"true"`, `"hello world"`) is sent as the quoted text; anything else is sent as typed, so `42` and `null` arrive as the strings `"42"` and `"null"`. The controller checks the values against the declared inputs (string, enum, bool) and names each refused one.

Refusals map to one sentence each: `TENANT_NOT_FOUND` (the tenant does not exist or is not inside your tenant subtree; the API gives one answer for both), `SHARED_VERSION_NOT_VERIFIED` (the shared version is no longer published by its owner), `WORKFLOW_PUBLICATION_NOT_VERIFIED` (the version's publication no longer verifies, or a workflow it calls is no longer published at the version its publication binds, or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all; publish it again), `WORKFLOW_NOT_SHAREABLE` (the version calls other workflows its publication does not bind; publish it again to bind them), `START_REFUSED` (nothing ran). `--output json` prints the controller's response unchanged.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--tenant` | own tenant | Run in this tenant below yours |
| `--origin` | — | Tenant whose workflow is meant, when the name is held by several tenants |
| `--input` | — | Value for a declared input as `key=value` (repeatable) |
| `--url` | — | Controller API URL (env: CFGMS_API_URL) |
| `--tls-insecure` | false | Skip TLS verification (development only, env: CFGMS_TLS_INSECURE) |
| `--server-name` | — | Override TLS server name for certificate verification |

### cfg workflow status

Show the status of a single workflow execution.

```bash
cfg workflow status <execution-id> --workflow <name>
```

The `<execution-id>` is returned by `cfg workflow run` and `cfg workflow execute`. For an execution in a client tenant, pass `--tenant`; `--origin` names the holder when the workflow name is held by several tenants.

Example output:

```
execution_id:  exec_1782879897336049056_1
workflow:      deploy-ring
tenant:        client-1
status:        running
current_step:  step-canary
started_at:    2026-07-01T10:00:00Z
error:         -
started_by:    user acct-1
authority:     caller
version:       1.2.0
owner_tenant:  msp-a
shared:        yes (runs exactly the version its owner shares)
```

`started_by` is the kind (`user`, `api_key`, `automation_grant`, `trigger` or `relay`) and id of who started the run, `authority` is who authorized the start (`caller`, `owner` or `grant`; the run's permissions come from the version's permission list), `version` is the version that ran (for a workflow another workflow called, the called version when it carries a publication: the version the caller's publication binds, or the published latest version a person's run of an unpublished version calls; an unpublished called version shows none). `owner_tenant` appears only when the version belongs to another tenant, and `shared` only for a run through a share. An execution recorded without a run record prints `started_by:  -`.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--workflow` | — | Workflow name (required) |
| `--tenant` | own tenant | Read the execution in this tenant below yours |
| `--origin` | — | Tenant whose workflow is meant, when the name is held by several tenants |
| `--url` | — | Controller API URL (env: CFGMS_API_URL) |
| `--tls-insecure` | false | Skip TLS verification (development only, env: CFGMS_TLS_INSECURE) |
| `--server-name` | — | Override TLS server name for certificate verification |

### cfg workflow cancel

Cancel a workflow execution that runs or waits for an approval.

```bash
cfg workflow cancel <execution-id> --workflow <name> [--tenant <id>] [--origin <id>]
```

Returns an error if the execution is already in a terminal state (completed, failed, or cancelled).
A cancelled run stays cancelled: when it waited at an approval step, its approval is closed and can
no longer be approved or rejected.

On success:

```
Cancelled execution exec_1782879897336049056_1
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--workflow` | — | Workflow name (required) |
| `--tenant` | own tenant | Cancel the execution in this tenant below yours (the cancel acts there) |
| `--origin` | — | Tenant whose workflow is meant, when the name is held by several tenants |
| `--url` | — | Controller API URL (env: CFGMS_API_URL) |
| `--tls-insecure` | false | Skip TLS verification (development only, env: CFGMS_TLS_INSECURE) |
| `--server-name` | — | Override TLS server name for certificate verification |

### cfg workflow share

Share one published version of a workflow of your own tenant with every tenant below it.

```bash
cfg workflow share patch-linux-fleet --version 1.2.0 --authenticator agent-1
```

Sends `PUT /api/v1/workflows/{name}/share` with `{"version":"1.2.0"}`. The controller asks for a presence tap, and `cfg` answers it through its normal step-up path. Prints what was shared and who now runs it:

```
Workflow shared
Name:          patch-linux-fleet
Version:       1.2.0
Owner tenant:  msp-a
Content hash:  sha256:...
Tenants below msp-a now run exactly version 1.2.0 of patch-linux-fleet in their own tenant.
```

Descendants run exactly this version, not a later one; sharing again with another version moves the pin. Each refusal prints one sentence with its code: `WORKFLOW_VERSION_NOT_FOUND` (your tenant stores no such version), `WORKFLOW_VERSION_NOT_PUBLISHED` (publish it first), `WORKFLOW_PUBLICATION_NOT_VERIFIED` (the publication no longer verifies, or a workflow it calls is no longer published at the version its publication binds, or the workflows it calls nest deeper than 8, call each other in a cycle or bind more than 64 versions in all; publish it again), `WORKFLOW_NOT_SHAREABLE` (the version calls other workflows its publication does not bind; publish it again to bind them), `WORKFLOW_SHARE_UNAVAILABLE` (the root tenant cannot share). `--version` takes only `MAJOR.MINOR.PATCH` in plain digits, with no leading zeros and no pre-release or build suffix, and is sent as typed; anything else is refused before anything is sent.

| Flag | Default | Description |
|------|---------|-------------|
| `--version` | — | Published version to share, `MAJOR.MINOR.PATCH` (required) |
| `--url` | — | Controller API URL (env: CFGMS_API_URL) |
| `--tls-insecure` | false | Skip TLS verification (development only, env: CFGMS_TLS_INSECURE) |
| `--server-name` | — | Override TLS server name for certificate verification |

### cfg workflow unshare

Withdraw the share of a workflow of your own tenant; no presence tap.

```bash
cfg workflow unshare patch-linux-fleet
```

Prints `Workflow patch-linux-fleet is no longer shared (was version 1.2.0). Runs already started continue.` The command takes the same connection flags as `share`. A workflow your tenant does not share is refused with the controller's `404` text.

### cfg workflow publish

Publish one stored workflow version by driving the controller's publish ceremony
(`POST /api/v1/workflows/{id}/versions/{version}/publish/begin` and `/finish`) with a
software authenticator, then print the resulting publication: name, version, content
hash, signer and the workflows it calls.

```bash
cfg workflow publish <id> <version> --authenticator <name>
cfg workflow publish nightly-patch 1.2.0 --authenticator agent-1 --json
```

**Requires a passkey-authenticated web session.** The controller accepts a publish
ceremony only over a cookie session established by a passkey login, so an mTLS bundle
or a `cfg` CLI session cannot publish. `--authenticator <name>` (or
`CFGMS_AUTHENTICATOR`) is therefore required; without it the command fails before any
network call. The command uses that authenticator's stored session, logging in when
there is none, and leaves it in place (see
[Running commands with `--authenticator`](operator-credentials.md#running-commands-with---authenticator)).
It signs the publish challenge exactly as the controller issued it. The authenticator's account must hold `workflow:publish` for the
workflow's tenant, and the controller must have publishing enabled.

The command does not create or edit the version, and it does not unpublish or list
versions. It refuses to sign if the controller begins a ceremony for a different
workflow name or version than the one named.

The printed content hash is the canonical hash of the version the controller will
publish. The CLI has no route that reads one named version, so it cannot compare the
hash itself: compare it with the hash you expect. The signature covers that hash, the
tenant, the workflow name, the version and, for each library script version the
version's script steps reference, that script version's approval hash in the workflow's
tenant (the command does not print these bindings). A script step whose script version
is not in the tenant's library, or that names no version, is refused at begin
(`SCRIPT_REFERENCE_UNRESOLVED`). A version edited, or a referenced script version
changed, between begin and finish is refused by the controller (`VERSION_CHANGED`; a
reference that no longer resolves at finish is `SCRIPT_REFERENCE_UNRESOLVED`) and
nothing is published.

**The publication signs each workflow the version calls.** For each workflow the
version calls (a `workflow` step, an `error_workflow` step, a composite component or a
workflow-level error workflow, nested steps included), the controller picks the highest
version your tenant holds of that workflow that is not deprecated and whose own
publication verifies now, and the signature covers that name, version and content hash
and, when that version calls workflows itself, the hash of its own workflow bindings.
A field that only carries data, such as an `http` body, a `webhook` payload, a `notify`
message, a transform or step variables, is never read as a call, even when it holds a
`workflow_name` key. Before it signs, the command prints each called version the
signature also approves under `Signing this publication also approves:` (on standard
error with `--json`), and it prints them again as `Calls:` lines with the publication;
`--json` returns them as `workflow_bindings`. Publishing refuses, with nothing started,
a call it cannot bind (`WORKFLOW_REFERENCE_UNRESOLVED`; the message names the called
workflow where there is one to name: one with no version that verifies, or a
`script-run-*` name): a called workflow with no version that is not deprecated and whose
publication verifies in your tenant, a call by `workflow_path`, a call that names no
workflow, a `script-run-*` name, and a version that calls more than 64 distinct workflows. Publish the called workflow first, then the calling
one. When the publication of a called version that is newer than every one that verifies cannot be checked, the publish is
refused too (`503` `WORKFLOW_REFERENCE_UNCHECKED`; the message names that version), and no older version is bound in its
place: try again, or publish the called workflow again first. Finish is refused (`VERSION_CHANGED`) when, between begin and finish, a newer version
of a called workflow was published or a called version was published again with other
workflow bindings; publish again.

**It names the callers the publish stops.** Publishing a version again with other workflow
bindings stops each published caller that binds it, directly or through other workflows,
until that caller is published again. Before it signs, the command prints them, in the
order to publish them again, and marks the ones an enabled trigger pins, which would fail
with nobody watching (on standard error with `--json`):

```
This publish stops these published callers until each is published again, in this order:
  offboard-user 2.0.0
  nightly-offboarding 1.0.0 (has an enabled trigger)
```

Publishing a caller again binds the highest published version, not deprecated, of each
workflow it calls, which can be newer than the one it bound before; the command and the
web builder show those versions before the tap. The publish is not refused for them.
When the controller cannot check this, the command
prints that it could not be checked.

A run calls each workflow at the version its publication binds, from your tenant, never a
later one; the bound version runs as a published version, and its own calls follow its own
bindings. Every start of the calling version, by a person, a trigger, an automation grant
or through a share, first checks each bound version, at every depth (at most 8 levels
and 64 bindings followed in all; a cycle fails): it must still be stored at that version,
have the bound content, still bind the workflow versions it bound when the calling
version was published, and its publication must still verify (revoking what its
publisher set up stops it). Otherwise the start is refused (`version_not_verified`, or
`WORKFLOW_PUBLICATION_NOT_VERIFIED`, `SHARED_VERSION_NOT_VERIFIED` through a share) and
nothing runs; when a bound version cannot be read, or its publication cannot be checked, the
start is refused `authorization_unavailable` (`503`) instead. If the
calling version's own publication stops verifying between that check and the run's
start, the run is refused too; it never calls a workflow at its latest version instead. A
called version needs no approval for automation of its own: the approval of the version
that calls it covers it. The publication fixes every workflow the composition runs, at every
depth: each binding of a version that calls workflows also signs the hash of that version's
own workflow bindings (`bindings_hash`). Publishing a called version again with other
workflow bindings (for example after a newer version of a workflow it calls was published, or after
it was deleted, saved again and published) stops every caller that binds it until that
caller is published again; a later change to a called workflow never changes what a caller
runs. A caller whose binding of a version that calls workflows carries no `bindings_hash`
(one published before bindings hashes were signed) is refused until it is published
again; a binding of a version that calls nothing carries none and needs none. To move a calling version to a newer published version of a
called workflow, publish the calling version again (and, for a workflow further down,
each version between, from the bottom up). An unpublished calling version
runs its calls at their latest version only in a person's own run; a trigger, an
automation grant and a share refuse a calling version whose publication does not bind
them (`calls_other_workflows`, `WORKFLOW_CALLS_OTHER_WORKFLOWS`, `WORKFLOW_NOT_SHAREABLE`)
until it is published again.

A calling version published before workflow bindings were signed carries none, so its
publication no longer verifies and a person's run of it is refused until a person
publishes it again; nothing binds it automatically. A version that calls no workflow is
not affected.

A version that is already published can be published again; the new publication replaces
the stored one. `cfg workflow publish` publishes any published version again. The web
builder offers "Publish again" for two: a version whose publication no longer verifies,
which shows "Publication no longer counts" with the reason, and a version whose
publication verifies and calls other workflows, to bind their newest published versions.
It offers none for a verifying version that calls nothing, or while the check could not
be made. When the new publication binds other versions, `cfg` and the web builder name the
published callers it stops before the tap (see [`cfg workflow publish`](#cfg-workflow-publish)).

#### Why a published version is refused

When a start or a trigger fire is refused because the version's publication, or a
version it binds, does not verify now, the answer says why and which called workflow to
publish first. A trigger set-up or claim of a version whose own publication does not
verify still answers `version_not_published`, and a refusal the engine makes when it
admits the run carries no state. The refusal code stays the same (`version_not_verified`, `WORKFLOW_PUBLICATION_NOT_VERIFIED`,
or `calls_other_workflows`, `WORKFLOW_CALLS_OTHER_WORKFLOWS` for a version that calls
workflows its publication does not bind), and so does the audit record. The answer
carries a publication state: the reason, the called workflow it is about with its bound
version, and the workflows to publish first, then this version: bottom up, in order, for
the reasons about a bound version, and in no particular order for `calls_not_bound` and
`not_published`. `cfg workflow
execute` prints its sentence; the web console shows it. The reasons:

| Reason | What it means | What to publish |
|--------|---------------|-----------------|
| `calls_not_bound` | The publication does not bind the workflows the version calls, for example because it was published before publications signed the workflows they call | Each called workflow named (it holds at most 16 versions and none of them verifies now), then this version |
| `called_not_verified` | A version this version binds, at some depth, is no longer stored, is not the content bound, or its own publication does not verify | That called workflow, then each workflow between, bottom up, then this version |
| `called_bindings_hash_missing` | A called version that itself calls workflows is bound without the hash of its own bindings (bound before that hash was signed) | Each workflow between, bottom up, then this version |
| `called_bindings_changed` | A called version was published again since, binding the workflows it calls differently | Each workflow between, bottom up, then this version |
| `calls_over_limit` | The bound workflows nest deeper than 8, call each other in a cycle or bind more than 64 versions | Change the calls, then publish bottom up |
| `revoked` | An administrator revoked what the version's signer set up | This version |
| `not_verified` | The publication does not verify for another reason (its signing passkey removed or no longer permitted, its signer deleted with no record kept) | This version |
| `not_published` | The version carries no publication (a start that runs only a published version) | The called workflows named, then this version |
| `unavailable` | Whether it verifies could not be checked now | Nothing; try again |
| `pinned_content_changed` | A trigger's pinned version verifies but is not the content the trigger pinned | Set the trigger's version again |

The called workflows are named only to a caller that acts in the tenant that holds the
version: a person's run in that tenant, a trigger's fire, run now and set-up (a trigger's
pinned version is held by its own tenant), and the lists of that tenant. A grant start, a
start a script asks through the relay, and a trigger run now, list or read a script asks
through the relay are named only when the run tenant (for a trigger, its tenant) is that
tenant and the run's authority may list workflows there now (`workflow:list`): the account that
created the grant, the trigger's owner, or the person or API key whose run it is; the run
token is held by a script on a managed host. A run an operator targets at another tenant
gets the reason without names, and an answer without names reads `revoked` as
`not_verified`. A client running a version through its owner's share gets
`SHARED_VERSION_NOT_VERIFIED` with no publication state, and the run records the engine
stores stay as before. A trigger's last fire keeps the state with names whoever ran the
trigger; each answer that returns the trigger shows them under the rule above.

The same state shows before anything fails: `cfg workflow list` (NOTE) and the web
workflow list show it for every listed published version, other than one an ancestor
shares, and `cfg workflow trigger list`
(ATTENTION), `cfg workflow trigger show` and the web trigger panel show it for every enabled
trigger whose pinned version is affected, other than a script's one-step workflow or a pinned version that
cannot be read. A refused fire stores it on the trigger's last fire, when one is available, which `cfg
workflow trigger show` prints as `publication:`. The controller keeps a computed state for
30 seconds, so a list can lag a change by up to that long; a start always checks again.
In the web builder, a publication whose check could not be made (`unavailable`) shows
that it could not be checked, and Publish is not offered again.

On success:

```
Workflow published
  Name:         nightly-patch
  Version:      1.2.0
  Content hash: 3f5a…
  Signer:       account-1
  Signed at:    2026-11-12T09:40:00Z
  Calls:        collect-logs 1.4.0
```

There is one `Calls:` line per called workflow, and none for a version that calls no
workflow. In the web console's workflow builder, Publish on a calling version first lists
the called versions under "This also approves:" and opens the passkey prompt only after
you continue. The same confirmation lists the published workflows the publish stops,
marking those with an enabled trigger, or says that this could not be checked; it opens
for that even when the version calls nothing. Once published, the text next to the publication chip lists the same versions ("Calls
collect-logs 1.4.0").

A refusal from the controller exits non-zero and names the step, the HTTP status and the
server's error code, for example `publish refused at begin (status 403): FORBIDDEN: Insufficient permissions`
or `publish refused at finish (status 409): VERSION_CHANGED: …`.

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--authenticator` | — | Software authenticator to log in with (required; env: CFGMS_AUTHENTICATOR) |
| `--url` | the authenticator's controller | Must be omitted or equal the controller the authenticator is bound to |
| `--server-name` | — | Override TLS server name for certificate verification |
| `--json` | false | Print the publication as JSON (`name`, `version`, `content_hash`, `signer_account_id`, `signed_at`, `workflow_bindings`) |

`--bundle`, `--no-bundle` and `--tls-insecure` cannot be combined with `--authenticator`.

### Publishing a script version

`cfg script publish` and the web Scripts view store a file as one immutable version of a
script in the script library of your own tenant (`POST /api/v1/scripts/{id}/versions`). Both
need `script:publish` and one tap.

#### Publishing from cfg

```bash
cfg script publish cleanup.sh --id disk-cleanup --version 1.2.0 --shell bash --platform linux,darwin

# Signed, with a parameter
cfg script sign cleanup.sh --key signing-key.pem --algorithm ecdsa-sha256
cfg script publish cleanup.sh --id disk-cleanup --version 1.3.0 --shell bash --platform linux \
  --parameter '{"name":"level","type":"string","default":"low","allowed_values":["low","high"]}' \
  --signature cleanup.sh.sig --public-key signing-key.pub --algorithm ecdsa-sha256
```

| Flag | Meaning |
|---|---|
| `--id`, `--version`, `--shell`, `--platform` | Required. `--version` is `MAJOR.MINOR.PATCH` with an optional `-prerelease`; `--platform` is one or more of `windows`, `linux`, `darwin` |
| `--name`, `--description`, `--author`, `--category`, `--tags` | Shown with the script. `--name` is the id when not given |
| `--timeout`, `--idempotent` | Execution timeout (`10m`), and whether the script is safe to run more than once |
| `--parameter` | One parameter as a JSON object with `name`, `type` and optionally `required`, `description`, `default`, `allowed_values`, `dna_path`. Repeat it for more |
| `--parameters-file` | Every parameter as one JSON array in a file, instead of `--parameter`. Use it in Windows PowerShell 5.1, which removes the double quotes from an argument |
| `--signature`, `--public-key`, `--algorithm` | The `.sig` file `cfg script sign` wrote, the PEM public key or certificate, and one of `rsa-sha256` (the default), `rsa-sha512`, `ecdsa-sha256` or `ecdsa-sha384` |

Before the tap cfg prints what you confirm: the file, the script id, version, shell, platforms,
parameters, content size, whether it is signed, and the SHA-256 of the request body. The
confirmation page in the browser shows the first 16 characters of that digest next to
**Body**, and the whole digest when you point at them. The script content and the signature
are never printed.

The file is stored byte for byte. cfg refuses a file that is empty, is not valid UTF-8 or is
larger than 1 MiB, one of `--signature` and `--public-key` without the other, any other
algorithm, and a signature that does not verify over the file with that key, before it sends
anything.

The result names the content hash and the approval hash. The same publish again says that the
version was already published and nothing changed, and exits 0: the stored version stays as it
is, and your publish of it is recorded, which lets a version that git sync stored run now.
Other content, other metadata or another signature under a stored version is refused
(`VERSION_EXISTS`): publish it under a new version. An ECDSA signature differs each time a
file is signed, so keep the `.sig` file you published with. After `PUBLISH_INCOMPLETE` or
`PUBLISH_OUTCOME_UNKNOWN`, run the same command again with the same files to finish the
publish. With `--output json` the controller's answer is JSON on stdout and the text goes to
stderr.

#### Publishing from the web

On the Scripts page, **Publish a script version** opens the form. It is there also when the
library is empty or you may not list it. With a script selected, **Publish a new version of**
that script opens it filled from the listed version; with the run-only view of the list
(`workflow:execute` without `script:admin`), the fields that view does not show start empty.
The form takes the same metadata and parameters as the cfg flags (a default you type is sent
as text), the script file and, for a signed version, the `.sig` file, the PEM public key or
certificate and the algorithm. The tenant switcher has no effect: the
version goes into your own tenant's library.

**Review** sends nothing. It shows what you confirm, your tenant and the name and size of each
chosen file included. It refuses a missing script file, id, version, shell or platform; a
parameter without a name or type; an id that is not 1 to 64 letters, digits, `-` and `_`
starting with a letter or digit; a script file that is empty, is not valid UTF-8 or is larger
than 1 MiB (it is sent byte for byte); one of the signature and public key files without the
other; and a public key file that is larger than 1 MiB or whose first PEM block is not a
`PUBLIC KEY` or `CERTIFICATE`. Only that block is sent.

A signature file is refused when it is empty, larger than 1 MiB, holds PEM text, or does not
have the shape of a signature for the chosen algorithm: for `rsa-*`, 128 to 1024 bytes that
are neither text nor one DER structure; for `ecdsa-*`, exactly one DER sequence of two
integers. A private key in PEM or DER form, or a DER-encoded PKCS#12 file, picked in that field
is therefore not sent. This is not a verification: the controller, not the web form, checks the
signature against the script file.

**Publish** takes one passkey tap. Just before sending, the form reads who is signed in; when
the answer names another account or tenant (you signed in again in another tab, for example),
it sends nothing and asks you to reload. The result shows the script id, version, content hash and
approval hash, says when the version was already published and nothing changed, and opens the
API permissions of that version on request. Other content, metadata or another signature under
a stored version is refused (`VERSION_EXISTS`), as with cfg. After `PUBLISH_INCOMPLETE`,
`PUBLISH_OUTCOME_UNKNOWN` or no answer, publish the same version again: the form keeps its
input. A cancelled tap means that attempt published nothing. While
the form stays open and the controller refuses the same input on a further attempt, or you cancel
that tap, the form also says that the earlier attempt may have stored the version. It leaves that
out for `VERSION_EXISTS`: the stored version is another one than yours.

A field of a new version that you leave as it was filled in is sent as listed, so a tag that
holds a comma or an empty allowed value stays as it was. An open run panel keeps the selector
and the parameter values through a publish. When the script list cannot be read again, the
page keeps the rows it has and offers **Try again**.

#### What a version needs before it runs

This holds for a version published from cfg and from the web:

- **A signature.** A steward that is not locked runs a library script only with a detached
  signature from a key in its `trusted_keys`. The controller checks the signature against the
  key you gave, not that your stewards trust that key. A PowerShell file signed only with
  Authenticode, which is what `cfg script sign` does on Windows, counts as unsigned: sign it
  with `cfg script sign` on Linux or macOS to get a detached signature. See the
  [signing guide](../guides/script-signing-ci.md).
- **API permissions, when the script calls the API.** A new version gets the script basic set
  only; permissions are set per version and are not copied from an earlier one. Set them with
  `cfg script permissions set <id> --version <version>`.
- **A person's publish.** [Run now](#running-a-library-script-now) needs a version that a
  person's account published, or that a person approved. A publish with an admin certificate
  that is bound to no account stores the version and does not count as a person's publish.

### Running a library script now

A library script runs only as a step of a workflow run: the controller has no other route
that starts one and refuses to queue one from any other path. Running a library script now
is one act: the person signs the run (one passkey tap, or a signature with their operator
signing certificate), then one request that carries the signature runs the script
version's one-step workflow (`script-run-<script id>`, numbered as the script version,
whose one script step runs exactly that script version). The devices (`targets`, a selector inside the run tenant)
and the parameter values (`param_<name>`, literal values of the parameters the script
version declares) are given with each run; they are never part of the workflow.

The one-step workflow is never saved or published: it adds nothing to the script version,
so the controller builds it from the script version whenever it is run. It runs only while
a person published the script version with a tap (`cfg script publish` or the web Scripts
view, which call `POST /api/v1/scripts/{id}/versions`; `script:publish`, a tap) or approved it with a tap (`content-approval:approve`, the script
approvals of the web console), and that person's account exists or, after it was deleted, the controller holds that person's deleted-account record. A person deleted with no such record (an account removed as an earlier release did) leaves nothing that stands. As for a workflow
publication, that person being disabled or no longer holding the permission does not stop
the version; a revocation of what the person set up does, for a publish or approval made
before it or within about a minute after it. The same person publishing the version
again after that makes it runnable again, as does an approval of it with a tap by another
person whose own approval counts (`cfg automation approve script`, or Approve in the web
script approval panel), which replaces the approval that no longer counts; an approval that
still counts is kept, and the answer names its approver. The approval lists show an approval
that no longer counts for run now, with the reason: the web panel marks it "Not counted for
run now" and offers Approve, and `cfg automation approval list` shows it in the `RUN NOW`
column. A script version that reached the library
any other way, such as by git sync, does not run now until a person publishes or approves
it with a tap, and a version whose content changed under the same id and version does not
run. A script of an ancestor tenant's library runs now in a child tenant on the
ancestor person's publish. When more than one library of the run tenant's chain holds the
script id, the controller does not pick one: it answers `409` `WORKFLOW_NAME_AMBIGUOUS` with
the holders, and `?origin=<tenant>` names the library meant. The one-step workflow's content
hash covers the library that holds the script and the script content, so it changes when
either does. On the controller the flow is:

1. Optionally, `GET /api/v1/scripts/{id}/versions/{version}/run-workflow` shows whether
   the script version runs now (`published` or `unpublished`). It needs `workflow:execute`
   only, as the library read that picks the script does (`GET /api/v1/scripts`: `script:admin`,
   or `workflow:execute` for the run-pick view of id, name, description, shell, version and
   parameters, with no script content).
2. A person signs the run. A client sends the same version, parameter values and target
   selector, as `{"selector": "tag:web", "library_run": {"script_id": "<id>", "version":
   "<version>", "parameters": {"zone": "eu"}}}`, to `POST /api/v1/operator-payload/sign/begin`
   and `sign/finish` to sign with a passkey, or to
   `POST /api/v1/operator-payload/library-run/envelope` to get the envelope and sign it
   locally with the person's operator signing certificate. Both take the same `?tenant=`
   and `?origin=` as the execute. The envelope names the script version's exact bytes, the
   parameter values, the names of the parameters the controller fills per device from DNA,
   the matched stewards (the selector matches devices of the run tenant only, never of a
   tenant below it), a single-use nonce and an expiry 5 minutes ahead. Signing needs
   `operator-payload:sign` as well as `workflow:execute`.
3. Run it: `POST /api/v1/workflows/script-run-<id>/execute` with
   `{"version": "<version>", "inputs": {"targets": "tag:web", "param_zone": "eu"},
   "run_signature": {...}}` (`workflow:execute`; no `workflow:write` or `workflow:publish`).
   The signature is the person's one tap for the run: no separate presence tap is taken, and
   a person's run without one is refused (`400` `RUN_SIGNATURE_REQUIRED`) and nothing starts.
   A scoped API key that holds `workflow:execute` runs it with no tap and no signature, and
   its run is never operator-origin. `version` is the exact script version; it need not be
   the latest. Send the `content_hash` step 1 answered: when the content the script version
   builds has changed since, the run is refused (`409` `CONTENT_HASH_MISMATCH`). A version no
   person published with a tap is refused (`409` `VERSION_NOT_PUBLISHED`) and nothing starts.
   A signature over another version, other values, other DNA bindings or other stewards
   than the request's own is refused (`400` `RUN_SIGNATURE_NOT_VERIFIED`): the controller
   checks the proof over the targets the request sends. A signature that names a device
   that is not a device of the run tenant is refused (`400` `INVALID_RUN_SIGNATURE`). When
   the `targets` selector of the run matches a device the signature does not name, the
   run's step fails with nothing queued and the message says to sign the run again.
   Every principal of a person channel (web session, `cfg` session, admin certificate)
   must sign; one with no account cannot sign, so its run now is refused.
4. The execution's `run_id` variable names the run; read its status and per-device
   results with `GET /api/v1/runs/{run_id}` and `GET /api/v1/runs/{run_id}/jobs`, and
   cancel it with `DELETE /api/v1/runs/{run_id}`. `workflow:read` and `workflow:execute`
   in the run tenant are enough for these three.

Every steward a person's run now reaches verifies the person's signature itself before the
script starts. A steward whose version cannot verify it is sent nothing, and its job ends
`run_unsupported` (update the steward, then run again); a signature that expired before
the run reached its steward ends the job `expired`, with the text that the signature
expired, and nothing is sent. A person's run is never retried, even when the script is
idempotent: the person signed one attempt, so a failed attempt ends the job with that
attempt's result, and a copy of the run without the signature is never sent. A parameter
the controller fills from DNA that a device has no value for is sent no value, and the
steward runs the script without it, as a run no person signed would. Only a person's run now of
a `script-run-<id>` workflow reaches a locked-down (tampered) steward: its script runs
there without cfg API access, and only with the values the person signed. When the script version
declares API actions, the result it reports once the script has run says `ran without cfg API
access (steward locked)`. The
script's author must handle a failed API call, because on a locked steward every such call fails. A
script that declares a DNA-bound parameter (a `dna_path` or an admin DNA binding) does not
run there, with or without a value for it (`locked_run_dna_parameter`), and a steward whose
version cannot run a library script while locked ends its job `locked_run_unsupported`
(update the steward, then run again). A trigger's run now, a schedule, an event and an API
key run never reach a locked steward (their jobs end `refused`), and neither does a grant
run or any other workflow. A fan-out never carries a `script-run-<id>` workflow (it is refused), so it has no such commands. A "person" is an
account-bound principal. On a steward that is not locked, the script's relay gets the items
on the script version's permission list and the script basic set; a locked steward gets no
relay.

A parameter you give no value is filled per device (admin DNA binding,
then the parameter's `dna_path`, then its default); a value you give, even an empty one,
wins over all three. The names `script-run-*` cannot be saved, published, shared or fanned
out as workflows, a stored version under such a name is never read (it is not found, and a
workflow step that calls one fails), and the input `run_id` is reserved. A `param_<name>` the script version
does not declare, or a value holding `{{` or `${`, is refused before the run starts. A
`targets` selector that names a tenant, matches no device of the run tenant, or names a
device the run tenant does not hold or one that is deregistered or revoked, fails the
run with nothing queued. The selector `all` leaves deregistered and revoked devices out.
During a rolling upgrade a controller node that predates this step fails the run with nothing queued. See [Run now of a library script](../api/rest-api.md#run-now-of-a-library-script).

#### From cfg

`cfg steward run-script --script <id> --version <version> --target <selector>
[--param name=value ...] [--tenant <tenant>] [--origin <tenant>] [--wait]` runs one script version now. It
reads whether the version runs now first; when it is not `published` it runs nothing and
names [`cfg script publish`](#publishing-a-script-version).
Otherwise it confirms the matched stewards (`--yes` for more than one), runs
the workflow at that exact version with `--target` as `targets` and each `--param` as
`param_<name>`, waits at most a minute for the execution to name its run, and
prints the run ID. `cfg steward run-list` lists the runs of your own tenant, newest first, and
with `--tenant <tenant>` those of a tenant below it: a run started with `--tenant` is in that
tenant's list. A page holds 50 runs (`--limit`, at most 500), and `--offset` reads the next one.
`cfg steward run-status`, `run-result` and `run-cancel` then read and
cancel that run as any other; `run-status` also names the workflow execution. For a
person's signed run now, `run-status` and `run-result` (above its job table) print
`Signed by <username> (<account id>) with a passkey` (a WebAuthn signature) or the same line
`with a certificate` (an X.509 signature), and the web run detail shows the same line; neither shows
such a line for any other run. The username is there while the account exists, for the signer
and for a reader who may read that account now (`account:get`, with the assurance it asks for
and without a tap, in a tenant the reader may read); otherwise the line has the account ID
alone.

`run-result` shows, under its job table, one block per device with the script's exit code,
its output and its error text. A job with a result code (the controller refused it, for
example, or it expired) or that was cancelled shows `Result:` and the reason in place of the
exit code; a script that failed without an exit code (it timed out, for example, or did not
start) shows `Failed with no exit code` and the reason as its error text, without what the
script printed before, which the steward does not report; a job that has not ended shows `No result yet:` and
its status. `--device <steward id>` shows one device, and is an error when the run has no job for it. The texts come from the device, so each
line is indented, Windows line ends are shown as plain ones, and every other control character
except newline and tab, and every Unicode bidirectional control, is shown as `?`. A terminal
may still wrap a long line, and the next row then starts with the device's own text: use
`--device` or `-o json` when it matters which device said what. Each text is cut at 64 KB and
a line then says so; `-o json` holds both texts unaltered and as long as the controller has
them. The steward itself keeps at most 1 MB of a script's output and error text together, the
output first: the text it cut ends with `[output truncated at 1 MB]`, and when that is the
output, the error text is not kept. `run-script --wait` ends with the same report, with the
hostname after the steward ID where `cfg` could list the steward and its hostname has only
letters, digits, `.`, `_` and `-`. `run-script --wait --json` waits and then prints the same
results as JSON, one entry per device ([fields](cli-selectors.md#--json-output)).

`--target`
selects devices inside the run tenant only; name a child tenant with `--tenant`, never
in the selector. The run tenant is the tenant the controller names on the state read
(`run_tenant`): the `--tenant` tenant, otherwise the caller's own. The preview, the
confirm count, the stewards `cfg` signs for and the `--json` entries are that tenant's
stewards only. Matched stewards of other tenants are left out: `cfg` prints on stderr how
many, and that `--tenant <tenant>` runs the script there. When no steward of the run
tenant matches, `cfg` refuses before anything runs, with the same hint. A device of
another tenant that `--target` names by id (`id:`, or a bare steward ID) is not left
out: the controller refuses a run that names one, so `cfg` refuses it before the confirm
and before anything runs, says how many named devices belong to another tenant, and that
`--tenant <tenant>`, or leaving them out of `--target`, runs it. `cfg` counts only the
devices it can run on: a named device of another tenant that is deregistered or revoked
is dropped before the preview and is not counted as named. When no other match is left,
or what is left is refused as above, `cfg` refuses; when `cfg` goes ahead with the run
tenant's other matches (or without a preview, when it may not list stewards), the
controller refuses the run instead, before anything runs. Against a controller
that does not name the run tenant, `cfg` filters and refuses only with `--tenant`, on the
value as given. When more than one library of the run tenant's chain holds the script id,
the read is refused (`409` `WORKFLOW_NAME_AMBIGUOUS`): `cfg` prints the holders and the
`--origin <tenant>` that picks one, and nothing runs. `--origin` is sent on the read and on
the run. `--skip-offline` is not available for a library script. `cfg` signs the run before
it starts it: by default with the person's operator signing credential (the library-run
envelope, signed locally), or with a passkey (`--passkey` with `--authenticator`), and
sends the signature with the run.

`workflow:execute` and `operator-payload:sign` in the run tenant are the only permissions the
run itself needs: a person's run must be signed, and both ways to sign need
`operator-payload:sign`. A person who holds only those two cannot list stewards
(`steward:list`) or read the execution (`workflow:read`), so: with `--yes` cfg runs without
the matched-stewards preview, says the stewards could not be listed, and signs for the
devices the controller resolved and prints how many; without `--yes` it refuses before
anything runs and names `--yes` and `steward:list`. When the execution cannot be read for the run ID, cfg prints the execution ID
and that the run started (exit 0; `--json` gives `execution_id` and an empty `run_id`);
`--wait` returns an error that says the run started and that following it needs
`workflow:read`, because the run ID is learned only from that read. `--json` prints an
array with one entry per matched steward (`key`, `success`, and `payload` with `run_id`
and `execution_id`); when the stewards could not be listed it has the same shape, with one
entry whose `key` is the `--target` selector as given. `cfg script list` and `cfg script show <id>`
read the library with `script:admin` as before, or with `workflow:execute` alone as the
run-pick view.

#### From the web UI

The script run panel (Scripts, then a row of the library table) shows whether the script
version you picked runs now. Run script is enabled only for a published version: after
you resolve the target count, the confirm step shows the script, its version and the
number of stewards in the signed run (the devices the controller resolved for it); Confirm run signs the run with one passkey tap and runs it with that signature, waits for its run, and shows the run's
status, per-device results and a Cancel run control. Runs a workflow started name the
workflow in the run list and the run detail. Inline commands (Run command) stay
outside workflows. When more than one library of the chain holds the script, the panel
lists the holders in a Library select; the one you pick is sent as `?origin=` on the read
and on the run, and nothing runs until you pick.

A Run in select offers your own tenant, the default, and the tenants below it that the
console lists for you (active tenants you can open). It is not shown when there are none: a
root-scoped person and a person of the root tenant run in their own tenant. The script runs
in the tenant you pick, on that tenant's devices only. A tenant below yours is sent as
`?tenant=<id>` on the read of whether the version runs now, on the sign begin, on the run
and on the reads of its execution; your own tenant is sent as no `?tenant=`, as `cfg` sends
it only with `--tenant`. Resolve targets counts only the matched stewards of the run tenant
(by each steward's tenant). For a selector that names devices by ID (an `id:` term or a
bare steward ID), a named device of another tenant is not left out: the controller refuses
the whole run, so the panel says how many named devices belong to another tenant and that
picking their tenant in Run in (when it is offered) or leaving them out of the selector
runs it, and Run script stays disabled. For any other selector the panel says how many
matched stewards of other tenants are left out and, when Run in is offered, that picking
their tenant there runs the script on them. The confirm step names the tenant the run runs
in and shows the number of stewards in the signed run. Run in and the Run script / Run
command switch are disabled from Run script until the panel shows the started run or says
that it started, or until nothing was run. Picking another tenant clears the count and the
Library pick. When the tenants below yours cannot be listed, Run in is not offered and the
script runs in your own tenant; a root-scoped person then gets no count, and the confirm
step shows the number of stewards in the signed run.

Run history lists the runs of one tenant, newest first, 50 on a page. Its Runs of select offers
the same tenants as Run in and opens on the tenant of the last run you started since you opened
Scripts, or else on your own. A root-scoped person has no select and sees every run they may read.

A person who holds `workflow:execute` and `operator-payload:sign` (the run is signed) and not
`script:admin` picks and runs a script in the same panel: the library table loads the run-pick view (name, description, shell, version,
parameters), the approvals, privilege and permission-list panels are not offered, an
unpublished version cannot be run, and a refused steward listing does not block the run: the
confirm step still shows the number of stewards in the signed run, which the controller
resolved. When reading the execution is refused, the panel says the run
started, names the execution, and says that following it needs `workflow:read`.

#### On a schedule or on an event

A schedule or an event trigger of a library script is a [trigger](#workflow-triggers) of the
same one-step workflow, set up through the same trigger create
(`POST /api/v1/triggers`, a tap, the set-up check that pins the content the published
script version builds). A schedule fires on its time. An event trigger can be set up, but no
inbound route delivers events to a trigger yet (the controller has no webhook listener and no
log or SIEM event feed that fires a trigger); event delivery is planned separately. The
trigger pins `script-run-<id>` at the script version and stores the devices and the
parameter values as its `variables`: `targets` (a selector inside each run tenant) and
`param_<name>` (literal values). Every fire runs that version with exactly those run
inputs, in the trigger's tenants (its scope). Set-up refuses a script version no person published
with a tap (`version_not_published`), and a fire is refused (`version_not_verified`) once
that no longer holds (an administrator revoked what the publisher set up, or the publisher was deleted and the controller holds no deleted-account record of them; the publisher being disabled or losing `script:publish` does not stop it) or the content
the script version builds is no longer the pinned content (its content, or the library that
holds it, changed). A script id more than one library of the trigger tenant's chain holds is
refused at set-up and at fire (`version_not_found`). Set-up also refuses (`400 inputs_invalid`) stored inputs the version does not take: no
`targets`, a `param_<name>` the script version does not declare, or a value that is not a
literal, and a `targets` selector that names a tenant or does not parse. Only the stored
variables set the run inputs: when the fire starts the pinned version, an event payload or
header (even through the trigger's `payload_mapping`), a schedule's or event's field and
the body of a run now named `targets` or `param_<name>` (or like any other run input its
script steps read) are dropped, and the tenant comes only from the trigger's scope; other
event data still reaches the run as variables. A trigger's run calls other
workflows only at the versions its publication binds (set-up and each fire refuse a
version that calls workflows its publication does not bind with `calls_other_workflows`,
and one whose bound version no longer holds with `version_not_verified`). In every run, a
workflow that calls another workflow (a workflow step, an error workflow or a component)
cannot map one of its variables onto a run input of the called workflow's script steps:
that step fails before the called workflow starts. Setting the trigger up decides who may start which version where; what a run may do
comes from the version's permission list.

- **cfg:** `cfg workflow trigger create <name> --script <id> --version <version> --target
  <selector> [--param name=value ...] (--cron <expr> [--timezone <zone>] | --webhook-path
  <path>)`. See [cfg workflow trigger](#cfg-workflow-trigger).
- **Web UI:** in the script run panel, once the script version is published, Schedule
  (a name, a cron expression and an optional time zone) or On event (a name, a webhook
  path; set-up only, as no inbound route delivers events yet) creates the trigger with the target selector and parameter values the panel holds
  (a tap). The trigger is set up in your own tenant, and the form's "Runs in" sets where it
  runs, as `--scope` and `--tenants` do in `cfg`: this tenant (the default, no `scope`
  sent), all client tenants (`scope` mode `clients`) or chosen tenants below yours (`scope`
  mode `tenants` with their IDs). To have the trigger run in a client tenant, choose that
  tenant there. When you open the form with a tenant below yours picked in the panel's
  Run in, the form starts with that tenant as the one it runs in. A trigger resolves the
  script in your own tenant's library chain and names no library, so Schedule and On event
  are offered from your own tenant's read of the script version (no `?tenant=`, no
  `?origin=`), whatever Run in and the Library pick say, and changing those does not close
  or reset a form being filled in. When more than one library of your tenant's chain holds
  the script, or the version is not published from your own tenant, they are not offered
  and the panel says why. When reading the script in your own tenant fails while a tenant
  below or a library is picked, they are not offered and the panel says so with the read's
  error and a Retry that reads it again. "Runs as" binds an
  automation grant, as `--grant` does. A root-scoped person and a person of the root tenant
  set a trigger up that runs only in their own tenant. The panel lists the triggers of that workflow, with when they fire, the pinned
  version and their status. Manage triggers, below that list, opens the
  [Triggers page](#where-these-are-set), where you claim, edit, enable, disable, run and delete
  them. From the command line, use [`cfg workflow trigger`](#cfg-workflow-trigger).

### cfg workflow promote-hv-role

Promote a Hyper-V VM from standalone to Failover Cluster role by submitting the
embedded `promote-hv-role` workflow template with the resolved steward and cluster.

```bash
cfg workflow promote-hv-role <vmname> <host-selector> [--cluster <name>]
```

`<host-selector>` uses the same grammar as `cfg steward` commands — see
`docs/administration/cli-selectors.md` for the full reference. The selector
**must resolve to exactly one steward**; a selector matching zero or more than
one is always a hard error, never a silent pick. Use a tenant-path prefix or
`id:<steward-id>` to disambiguate across tenants that share a hostname.

When the resolved host belongs to exactly one cluster, `--cluster` is optional.
When it belongs to more than one cluster, `--cluster` is required to name which
cluster the VM should be promoted into.

The template's `set_ha_role` step needs `steward:write-config`, and its `move_resource_to_cluster` step needs `steward:write-config` and `cluster:write-policy`. After it saves the template version, `cfg workflow promote-hv-role` puts both on that version's [permission list](#workflow-version-permissions) (keeping any items already on it) before it starts the run, so you need both permissions yourself and confirm a presence tap. When the list already holds them, nothing changes; otherwise cfg prints the items it added. cfg refuses, and runs nothing, when the stored version does not hold exactly the template content it saved (another change to the same version) or when the workflow name no longer resolves to that version.

On success, prints the execution ID and status, which can be observed with:

```bash
cfg workflow status <execution-id> --workflow promote-hv-role
```

Example output:

```
Workflow submitted: promote-hv-role
Execution ID: exec_1782879897336049056_1
Status: running
```

**Disambiguating across tenants (multi-cluster case):**

```bash
# Unambiguous single-tenant host with one cluster:
cfg workflow promote-hv-role MyVM hv01

# Multi-tenant environment — use a tenant path to search one tenant and those below it:
cfg workflow promote-hv-role MyVM acme-corp/hv01

# Host in multiple clusters — specify which cluster:
cfg workflow promote-hv-role MyVM hv01 --cluster fc-east
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--cluster` | — | Cluster name (required only when the host belongs to more than one cluster) |
| `--url` | — | Controller API URL (env: CFGMS_API_URL) |
| `--tls-insecure` | false | Skip TLS verification (development only, env: CFGMS_TLS_INSECURE) |
| `--server-name` | — | Override TLS server name for certificate verification |

### cfg workflow trigger

List workflow triggers, show one, print its executions, disable or enable it, create one, claim it, change its pinned version, scope or authority, run it now, and delete it, through the `/api/v1/triggers` routes. The permission, assurance and presence-tap rules of those routes are in [Workflow Triggers](#workflow-triggers).

```bash
cfg workflow trigger list [--attention owner_unknown|not_pinned|stopped|schedule_off|cannot_run|any] [--tenant <id>]
cfg workflow trigger show <id> [--tenant <id>]
cfg workflow trigger executions <id> [--limit N] [--tenant <id>]
cfg workflow trigger disable <id> [--tenant <id>]
cfg workflow trigger enable <id> [--tenant <id>]
cfg workflow trigger create <name> (--workflow <name> [--input name=value]... | --script <id> --target <selector> [--param name=value]...) --version <MAJOR.MINOR.PATCH> (--cron <expr> [--timezone <zone>] | --webhook-path <path>) [--scope own|clients | --tenants a,b] [--grant <grant-id>] [--description <text>] [--tenant <id>]
cfg workflow trigger claim <id> --version <MAJOR.MINOR.PATCH> [--scope own|clients | --tenants a,b] [--grant <grant-id>] [--tenant <id>]
cfg workflow trigger set <id> [--version <MAJOR.MINOR.PATCH>] [--scope own|clients | --tenants a,b] [--grant <grant-id> | --owner-authority] [--schedule-enabled=true|false] [--tenant <id>]
cfg workflow trigger run <id> [--tenant <id>]
cfg workflow trigger delete <id> [--force] [--tenant <id>]
```

`<id>` is the trigger id, as printed in the ID column of `list`. An empty id, the id `.`, and an id that contains `/`, `\` or `..` are refused before a request is sent; `claim`, `set`, `run` and `delete` also refuse an id that contains control or invisible formatting characters.

**`list`** prints a plain-text table sorted by name with columns ID, NAME, TYPE, STATUS, WORKFLOW, NEXT RUN, VERSION, OWNER, RUNS IN, RUNS AS and ATTENTION. STATUS is the trigger's status as the controller reports it (`active`, `inactive`, `paused` or `error`). NEXT RUN prints the trigger's `schedule.next_execution` in UTC, and `-` when the trigger is not `active`, because a trigger that is not active does not fire at that time, or when the schedule is not due again (it is not enabled, its `end_time` comes first, it has reached `max_runs`, or the trigger's `error_handling` stopped it). Every controller node answers it, also before the first run; a schedule with `jitter` can start up to that many seconds later. `error_handling`, which is set through REST only, stops a schedule after a failed start (`on_error` set to `pause` or `disable`) or after `max_consecutive_failures` failed starts in a row. A start refused because a check could not be made (`authorization_unavailable`, for example while a store cannot be read) is not a failed start here. The STATUS stays `active` and `cfg workflow trigger run` still works, ATTENTION shows `stopped`, and `show` says when and after how many failed starts. The stop holds on every controller node and after a restart, until the trigger is enabled (`cfg workflow trigger enable <id>`), changed or claimed. The count of runs for `max_runs`, also set through REST only, does not hold for good, because only the memory of the controller node that ran the schedule keeps it: the schedule runs again after that node restarts, also when it is the only node (a scheduled run does not store the count, so the restart forgets the runs since the trigger was last changed), and when another node takes over the scheduler, which can already answer a NEXT RUN for it. A change to the trigger can start that count again. To stop a schedule for good, disable the trigger or give the schedule an `end_time`. VERSION is the pinned workflow version and OWNER the account that owns the trigger. RUNS IN is `own`, `clients` or `N tenants`; RUNS AS is `owner` or `grant <grant-id>`. ATTENTION is a comma list of `owner_unknown`, `not_pinned`, `stopped`, `schedule_off` (the trigger is `active` but its schedule is off, so no run starts at its times; `cfg workflow trigger set <id> --schedule-enabled` turns it on, `enable` does not) and `cannot_run` (the controller could not set the trigger up to fire, and its STATUS is `error`; or its STATUS is `active` and it finds no version to run: the workflow, the script or the pinned version was deleted, or, for a script, more than one library of the trigger's tenant chain holds it or the version cannot run as a workflow; `show` says why), followed, for an enabled trigger whose pinned version's publication does not verify now, by a comma and what to do (only what to do when none of those five applies), as the workflow list's NOTE prints it (for example `publish again after: <workflow> <bound version>, then <workflow> <bound version> (<reason>)`, or `publish again after: <workflow>, <workflow> (calls_not_bound)`; `not published` or `publish after: <workflow>, … (not_published)` for a pinned version with no publication; `set the version again (pinned_content_changed)` for a pinned version changed and published again since it was pinned; see [Why a published version is refused](#why-a-published-version-is-refused)). `-` stands for a value the controller does not report, so a controller without trigger ownership prints `-` in each of the last five columns.

**`create <name>`** sets up a schedule (`--cron`, read in `--timezone`, default UTC) or an event (`--webhook-path`, which must start with `/`; no inbound route delivers events to the trigger yet) trigger that pins `--version` of a published workflow; you become its owner. `--workflow` names the workflow and each `--input name=value` is a stored variable. `--script <id>` names the script version's one-step workflow `script-run-<id>` instead, stores `--target` as `targets` (required; a selector that names a tenant is refused, use `--tenant`; the same check applies to `--input targets=` of a `--workflow script-run-<id>`) and each `--param name=value` as `param_<name>` (see [On a schedule or on an event](#on-a-schedule-or-on-an-event)). `--scope`, `--tenants` and `--grant` are those of `claim`. Every value is checked before a request is sent, except the cron expression and the time zone: the controller refuses a schedule that cannot run and says why, for example `the schedule cannot run: it names a date that never comes` for `0 0 31 2 *`. A schedule names times on the clock of its time zone: a time that a clock change skips (02:30 on the day the clocks go forward) is skipped, not run late, and one that it repeats (01:30 on the day they go back) runs both times; a schedule in UTC meets neither. The controller looks for due schedules once a minute, so an expression with 6 fields (seconds first) does not run more often than that. `--timezone` takes an IANA name such as `Europe/Berlin`, not `Local`. The controller asks for a presence tap. The output names the trigger `id`, its `type`, the `workflow`, the pinned `version` and `content_hash` (the controller's `workflow_hash`), the cron expression and time zone or the webhook path, one `input` line per stored input, the `owner`, `runs_in`, `runs_as` and `status`; `--output json` prints the controller's answer. A refused set-up prints the reason sentence and code; for `inputs_invalid` it also prints the inputs the controller named.

`--attention` lists only the triggers that need that attention (`any` lists every trigger that shows something under ATTENTION, also one whose pinned version only has to be published); a value other than `owner_unknown`, `not_pinned`, `stopped`, `schedule_off`, `cannot_run` or `any` is refused before a request is sent.

```bash
cfg workflow trigger list --attention any
```

```
ID                                            NAME           TYPE      STATUS    WORKFLOW       NEXT RUN              VERSION  OWNER  RUNS IN    RUNS AS         ATTENTION
trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10  nightly-patch  schedule  active    patch-servers  2026-12-02T02:00:00Z  1.2.0    alice  2 tenants  grant grant-7   -
trigger_b81d2c77-0a35-4c1e-8a44-51c6d1c0e9aa  ticket-opened  webhook   inactive  triage-ticket  -                     -        -      own        owner           owner_unknown,not_pinned
```

When the controller returns no triggers, exits 0 and prints:

```
No triggers.
```

**`show <id>`** prints one field per line: `id`, `name`, `type`, `status` and `workflow`; `ownerless: true` for a trigger the controller reports as ownerless; for a trigger with a schedule `cron`, `schedule_enabled`, `last_run` and `next_run` (the trigger's `schedule.cron_expression`, `schedule.enabled`, `schedule.last_execution` and `schedule.next_execution`; `last_run` is when the schedule last started a run, not a run now; `next_run` is `-` when the trigger is not `active` or its schedule is not due again); then `owner`, `version` (the pinned version), `runs_in` (with the tenant list), `runs_as` (with the grant's tenant), `authorized_by`, `authorized_at`, `attention` (marked as in the list for an active trigger whose pinned version's publication does not verify, followed then by a `pinned_publication` row with the reason and what to publish), `status_reason` for a trigger marked `cannot_run` (for example `the schedule cannot run: it names a date that never comes`; its owner repairs it by editing the cron expression or the time zone in the web console, or with `PUT /api/v1/triggers/{id}`; or `version 1.0.0 of workflow nightly-report was not found, so no run starts; set the trigger to a version that exists, or delete the trigger`) and for one whose `error_handling` stopped its schedule (both reasons when both hold), `stopped` (the reason sentence and the time the controller stopped the trigger; for a trigger revoked with its owner's access, "revoked with its owner's access by `<administrator>` on `<time>`; a person must claim it to resume it") and `last_fire` (time, outcome and reason sentence), followed when the controller reports them by `since`, one `run` line per tenant with its execution id or, for a run that did not start, the failure sentence, the controller's detail (the refused step or inputs) and the refused execution id when one was recorded, one `dropped` line per tenant left out with the reason sentence, and the `fanout` id with the command that follows it. `-` stands for a value the trigger does not have.

```bash
cfg workflow trigger show trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10
```

```
id:                trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10
name:              nightly-patch
type:              schedule
status:            active
workflow:          patch-servers
cron:              0 2 * * *
schedule_enabled:  true
last_run:          2026-12-01T02:00:00Z
next_run:          2026-12-02T02:00:00Z
owner:             alice
version:           1.2.0
runs_in:           2 tenants (client-1,client-2)
runs_as:           grant grant-7 (tenant msp-a)
authorized_by:     alice
authorized_at:     2026-11-20T10:00:00Z
attention:         -
stopped:           -
last_fire:         2026-12-01T02:00:00Z started
  run:             client-1 execution exec_1782879897336049056_1
  run:             client-2 execution exec_1782879897336049056_2
  fanout:          fan_5d1c (cfg workflow fanout-status fan_5d1c)
```

**`executions <id>`** prints the trigger's recent fires that `GET /api/v1/triggers/{id}/executions` returns, newest first, from the controller's durable record: every schedule firing and run now, one row per run it started, per target whose start failed and per refused fire, with columns ID, STATUS, TENANT, STARTED, ENDED, WORKFLOW EXECUTION, ERROR. A started run is `success` with its workflow execution id, a start that failed is `failed` with its reason code in ERROR (and the refused run's execution id when one was recorded), and a refused fire is `skipped` with its reason code in ERROR. Times are UTC; `-` stands for a value the row does not have. The controller keeps the 50 most recent fires of a trigger. `--limit` is sent to the controller as the `limit` query parameter and counts rows (runs), not fires: a fire that started runs in many tenants can fill the default 50. The history keeps the first 20 runs of a fire of more than 20 tenants; every tenant's workflow execution stays readable through the workflow execution routes.

```bash
cfg workflow trigger executions trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10 --limit 10
```

```
ID                                         STATUS   STARTED               ENDED                 WORKFLOW EXECUTION          ERROR
exec_7c1e4b90-9f6a-4d2c-b0f3-2a5d8e6c4f17  success  2026-12-01T09:30:00Z  2026-12-01T09:30:01Z  exec_1782879897336049056_1  -
exec_a94f3d06-5b1c-4e8d-8c7a-3f2e1d0b9c58  failed   2026-11-30T16:12:00Z  2026-11-30T16:12:00Z  -                           workflow patch-servers not found
```

The WORKFLOW EXECUTION value is the execution id that [`cfg workflow status`](#cfg-workflow-status) takes, with the trigger's workflow as `--workflow`:

```bash
cfg workflow status exec_1782879897336049056_1 --workflow patch-servers
```

When the controller returns no executions, exits 0 and prints:

```
No executions.
```

**`disable <id>`** and **`enable <id>`** print the status the controller returns:

```
Trigger trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10 disabled (status: inactive)
Trigger trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10 enabled (status: active)
```

Enabling a trigger does not bypass the check the controller makes each time the trigger fires: a trigger with no owner, no pinned version, a deleted owner the controller cannot show was not root-bound (see [When the owner's access changes](#when-the-owners-access-changes)) or a revoked or expired grant stays refused until it is claimed or changed. A trigger whose set-up was revoked with its owner's access cannot be enabled (`409 TRIGGER_REVOKED`); a person must claim it. A trigger whose schedule cannot run cannot be enabled either (`400 schedule_invalid`). `cfg workflow trigger enable` prints the sentence for each refusal.

**Finding and claiming triggers that do not run.** A trigger with no known owner or no pinned version does not fire, and the controller stops a trigger below the root tenant whose deleted owner it cannot show was not root-bound, and one whose grant was revoked or expired. A trigger an administrator revoked with its owner's access is stopped too. List them, then claim each one:

```bash
cfg workflow trigger list --attention any
cfg workflow trigger claim trigger_b81d2c77-0a35-4c1e-8a44-51c6d1c0e9aa --version 1.2.0
```

**`claim <id>`** makes you the owner of the trigger and pins `--version` (required, `MAJOR.MINOR.PATCH` in plain digits). Without `--scope`, `--tenants` or `--grant` the trigger runs in your own tenant with you as its owner. `--scope clients` runs it in your client tenants; `--tenants a,b` runs it in exactly those tenants; `--grant <grant-id>` has that automation grant authorize the start. A trigger the controller had stopped, or whose set-up was revoked, becomes active again. It prints the new owner, version, scope, authority and status, and `status_reason` when the controller could not set the trigger up to fire:

```bash
cfg workflow trigger claim trigger_b81d2c77-0a35-4c1e-8a44-51c6d1c0e9aa --version 1.2.0 --tenants client-1,client-2 --grant grant-7
```

```
Trigger claimed
id:       trigger_b81d2c77-0a35-4c1e-8a44-51c6d1c0e9aa
owner:    alice
version:  1.2.0
runs_in:  2 tenants
runs_as:  grant grant-7
status:   active
```

**`set <id>`** changes the pinned version, scope or authority of a trigger you own, or turns its schedule on or off (`--schedule-enabled=true|false`; the trigger's status stays as it is); at least one flag is required. A run that is due when a schedule trigger is changed is not lost: it starts once, with the trigger as changed, unless its changed schedule may not run then ([limits](../api/rest-api.md#workflow-triggers)). `cfg` reads the trigger, changes only the fields the flags name and writes the whole trigger back; every other field is sent as the controller returned it. Because the whole object is written, a change someone else made between the read and the write is overwritten, its status included. The controller re-checks the owner, the pinned version, the scope and the grant on every write and again every time the trigger fires. `--owner-authority` has the owner authorize the start again, instead of a grant. Anyone but the owner is refused with `Only the owner can change this trigger. Take it over with: cfg workflow trigger claim <id> --version <version>`.

```bash
cfg workflow trigger set trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10 --version 1.3.0 --scope clients --owner-authority
```

`--scope` and `--tenants` cannot be given together, nor can `--grant` and `--owner-authority`. `--tenants` names at most 200 tenants, each once; a list that breaks either rule, a `--tenants` or `--grant` value with whitespace (leading, trailing or inside, as in `a, b`) or control characters, a bad version and a `--scope` other than `own` or `clients` are refused before a request is sent, and the error names the malformed value. The same rules apply to `claim`.

**`run <id>`** fires the trigger now: the run starts at once and its origin is the trigger, started for the trigger's owner or the grant it is bound to, not by the person who runs the command. It goes through the same check the controller makes each time the trigger fires; a person who is not the trigger's owner must also hold `workflow:execute` in every tenant the trigger runs in, or the run is refused (`run_now_not_permitted`) before anything about the trigger is checked; the refusal is not recorded on the trigger. The `trigger.fire` audit event names who ran it now (`run_now_by`). It prints the workflow execution it started (the first one, when the trigger runs in several tenants; `show` lists every run of the fire):

```bash
cfg workflow trigger run trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10
```

```
Trigger trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10 fired (workflow execution: exec_1782879897336049056_1) (started by the trigger)
Every run of this fire: cfg workflow trigger show trigger_3f0c9a52-6f0e-4a59-9d0b-7f8f4f1f2a10
```

**`delete <id>`** removes a trigger (`DELETE /api/v1/triggers/{id}`, `trigger:manage`). A deleted trigger never fires again, and the controller also removes the credentials it holds for a webhook trigger. It works for any trigger you may manage, including one with no owner (`owner_unknown`), which is the other way to deal with such a trigger besides `claim`. `cfg` asks for confirmation first; `--force` skips the question. It prints `Trigger <id> deleted`. The route takes no presence tap. An unknown trigger and a trigger of another tenant both end with `trigger "<id>" not found`.

```bash
cfg workflow trigger list --attention owner_unknown
cfg workflow trigger delete trigger_b81d2c77-0a35-4c1e-8a44-51c6d1c0e9aa
```

`enable`, `claim`, `set` and `run` ask for a presence tap, because their routes need one (see the table in [Workflow Triggers](#workflow-triggers)). When the controller answers with a presence challenge, `cfg` answers it and repeats the request with the same body: through the presence relay, which prints a code and a confirmation URL and waits for the passkey tap, or by itself in a session opened with `--authenticator` when the account can give presence (see [Presence-protected actions](operator-credentials.md#presence-protected-actions)). `disable` and `delete` take no tap.

When the controller refuses `claim`, `set`, `run` or `delete`, `cfg` prints one sentence for the refusal code and exits non-zero; an unknown code prints the controller's text. A refusal about a grant does not say whether the grant exists, and a refusal about a tenant of the scope does not say which tenant. For every verb that takes an id, a `404` from the controller ends with the error `trigger "<id>" not found`; an unknown trigger and a trigger of another tenant answer the same. Text that comes from the controller is printed with control characters and invisible formatting characters replaced by `?`.

With `--output json`, `list`, `show`, `claim`, `set` and `run` print the controller's answer as it was returned.

**`--tenant <id>`** is taken by every trigger verb and sent as the `tenant` query parameter on each of its requests (on both the read and the write of `set`). A root-scoped operator working inside a tenant crossing names the tenant with it, and the controller applies the crossing rule; a caller acting on the triggers of its own tenant leaves it out. An empty value, or one with whitespace or control characters, is refused before a request is sent.

```bash
cfg workflow trigger claim <id> --version 1.2.0 --tenant client-1
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--attention` | — | Only triggers that need attention: `owner_unknown`, `not_pinned`, `stopped`, `schedule_off`, `cannot_run` or `any`, which is every trigger that shows something under ATTENTION (`list` only) |
| `--limit` | 50 | Maximum number of executions to print (`executions` only; at least 1) |
| `--version` | — | Workflow version to pin, `MAJOR.MINOR.PATCH` (`claim`, required; `set`) |
| `--scope` | — | Where the trigger runs: `own` or `clients` (`claim`, `set`) |
| `--tenants` | — | Run in exactly these tenants, comma list, at most 200 (`claim`, `set`) |
| `--grant` | — | Run with this automation grant (`claim`, `set`) |
| `--owner-authority` | false | The owner authorizes the start, not a grant (`set` only) |
| `--schedule-enabled` | — | Turn the schedule on, or off with `=false` (`set` only) |
| `--force` | false | Skip the confirmation question (`delete` only) |
| `--tenant` | — | Act on the triggers of this tenant (a root-scoped caller names the tenant; needs an active tenant crossing); every verb |
| `--url` | — | Controller API URL (env: CFGMS_API_URL) |
| `--tls-insecure` | false | Skip TLS verification (development only, env: CFGMS_TLS_INSECURE) |
| `--server-name` | — | Override TLS server name for certificate verification |

---

## Sharing a workflow with client tenants

An MSP can make one published version of a workflow it owns available to all of its
descendant tenants (its clients and their sites).

**What the MSP does.** Store the workflow in the MSP tenant, publish the version
(`cfg workflow publish`, above), then share that version with
[`cfg workflow share <name> --version 1.2.0`](#cfg-workflow-share) (`PUT /api/v1/workflows/{id}/share`). Sharing needs the
`workflow:share` permission and a passkey tap; `workflow:write` alone is not enough, and
an API key cannot share. Only a version whose publication still verifies can be shared,
and a version that calls other workflows (a workflow, error_workflow or composite step,
or a workflow-level error workflow) can be shared only when its publication binds them
(`WORKFLOW_NOT_SHAREABLE` otherwise; publish it again to bind them) and every bound version
still verifies. A run through the share calls each workflow at the version its publication
binds, from the MSP's tenant, even when the client holds a workflow of the same name.
Sharing again with another version moves the pin; storing or publishing a newer version
does not. [`cfg workflow unshare <name>`](#cfg-workflow-unshare) (`DELETE /api/v1/workflows/{id}/share`) withdraws the share (no tap). The MSP's
own workflow list shows the share on its entry (`shared`: version, who shared it, when).
The root tenant cannot share (`WORKFLOW_SHARE_UNAVAILABLE`); sharing starts at the MSP
tenant.
Both actions are audited under the MSP tenant (`workflow.share`, `workflow.unshare`). See the
[REST API](../api/rest-api.md#put-apiv1workflowsidshare) for the routes.

**What a client user sees and can do.** A user in a client tenant who holds
`workflow:read` sees the shared workflow in the workflow list, marked with the MSP as
`origin_tenant`, `shared_version` and `read_only`, and can read the pinned version. With
`workflow:execute` the user runs it in their own tenant, at the pinned version, against
their own tenant's devices. Every run first checks that the version is still published
by the MSP; when the content changed, the publisher's passkey was removed or what the
publisher set up was revoked, the run is refused (`SHARED_VERSION_NOT_VERIFIED`). The
publisher being disabled or losing `workflow:publish` does not refuse it. The user sees and cancels
the runs they started this way, not runs the MSP's operators started in the tenant.

A root-scoped operator who works inside a client tenant (with `--tenant` and an active tenant
crossing) resolves workflow names in that tenant only. It neither sees nor runs a workflow
that the target's parent MSP shares, because no ancestor holds a name for it; the MSP's own
operators, or a user of the client tenant, run it.

**What a client cannot do.** A client cannot edit the shared workflow, its versions or the
share: every write and share route acts in the client's own tenant. A client that saves a
workflow under the same name creates its own workflow; both then appear in its list, each
naming its holder, and a request by name alone is refused as ambiguous
(`WORKFLOW_NAME_AMBIGUOUS`): the client names which one it means with
`?origin=<client tenant>` or `?origin=<MSP tenant>`
(`cfg workflow execute <name> --origin <tenant>`). A
client never sees a workflow the MSP has not shared, and one MSP's shares never reach
another MSP's tenants. After the MSP withdraws a share, clients can no longer start it;
runs already started finish and stay readable in the client's tenant.

### In the web console

**Sharing from the web console.** In the workflow builder, next to Publish, a published
version has "Share with tenants below" (the passkey tap is asked for centrally), and a shared
workflow shows the pinned version with "Stop sharing" (after a confirm step) and, when the
stored published version is a different one, or was saved over after it was shared, "Share this
version" to move or refresh the pin. The list marks such an entry "Shared with tenants below".

In the web console the shared workflow has an Origin column entry, "Shared by <tenant> ·
v<version> · read-only", and its drawer offers the Run tab (with the run history) and the
Preview tab: no builder link and no Schedule or Steps tab. Its list row has no trigger switch and no delete. The console passes
`?origin=<holder tenant>` on every call for an entry that names an origin (get, run, history,
status, cancel), so it never has to guess which holder of a name held twice is meant.

**Running in a client tenant from the console.** The Run tab of a workflow has a "Run in"
select, labelled "name (id)", for a user who is not root-scoped, whose own tenant has a parent
(is not the root tenant), and who has active tenants below their own that they can open. It
lists the user's own tenant (the default, labelled "name (id) — your tenant") and those tenants,
active ones the user can open at any depth below, sorted by name and then ID. A root-scoped user
and a user whose own tenant is the root tenant get no select and run in their own tenant: for
them the API resolves a name in the target tenant only and needs a tenant crossing per MSP. The
tenant list is read when the Run tab is shown; if it cannot be read, a one-line notice takes the
select's place and the workflow still runs in the user's own tenant.

The choice is sent as `?tenant=<tenant id>` on the execute call and on the history, status and
cancel calls of that tab, so the history shown is that tenant's. A call for another tenant also
names its holder: `?origin=` is the entry's origin when it has one, else the user's own tenant, so
a workflow of the same name in the target tenant or a tenant in between cannot make the name
ambiguous. The select is a choice on the run itself, not the shell's tenant scope switcher. A run
being followed keeps the tenant it started in when the select is changed.

The run detail shows the run record: who started it (kind and ID), the authority, the version,
the owner tenant when the version is an ancestor's, "shared" for a run through a share, and the
tenant it ran in. A refused tenant, an ambiguous name, a share whose publication no longer
verifies, a tenant that cannot be resolved (start, history and status), a run that could not be
cancelled and a share or Stop sharing the controller cannot process each show their own sentence.

## Running a workflow across client tenants

An MSP operator runs one of the MSP tenant's workflows in all or chosen client tenants at
once with `POST /api/v1/workflows/{id}/fanout`: `{"all_clients": true}` for every active
direct client of the MSP tenant (a suspended client gets no run), or `{"tenants": ["client-1", "client-2"]}` for chosen tenants of
the MSP's subtree, plus optional `inputs` and `variables` as on a single run. It needs
`workflow:execute` and the same passkey tap as a single run; a scoped API key needs no tap.
The controller starts one run per client tenant. Each run acts only in its tenant, with the
operator's permissions, and is recorded and audited there with its own outcome, so one
failed client never hides the others. The latest version of the MSP's own workflow runs;
a client's workflow or a workflow shared from above cannot be run this way.

Every target is checked before anything starts. If any named tenant is outside the MSP's
subtree, or does not exist, the whole request is refused with the same `TENANT_NOT_FOUND`
answer a single run gets, and nothing runs anywhere. At most 200 tenants can be named. An
operator or API key of the root tenant cannot fan out (`FANOUT_UNAVAILABLE`); it runs a
workflow in one tenant at a time.

**In the web console.** On the Run tab of a workflow of the user's own tenant, the "Run in"
select (see "Running in a client tenant from the console" above) gains "All client tenants" (the active direct client tenants) and "Chosen
tenants…" (a checklist of the tenants below the user's own) when tenants lie below the user's
own. They are not offered for a shared (read-only) workflow, for a workflow of another tenant,
or to a user who gets no "Run in" select (root-scoped, or in the root tenant). The run button
then reads "Run in N tenants", and the confirm step names the tenants, says that one run starts
in each tenant and that sending it again starts the runs again, and the console sends exactly
the tenants it named (`{"tenants": [...]}`, for "All client tenants" too, never `all_clients`).
More than 200 tenants are not sent: the run button is disabled and a line says that a run across
tenants takes at most 200 tenants and to send them in groups with "Chosen tenants…". When a
"Run in" select is shown, the confirm step of a single run names the tenant it runs in, the
user's own included. If the tenant list changes and a selected tenant is no longer in it, the
console drops it from the selection (a single tenant falls back to the user's own), says so in
a notice that stays until the selection is changed or a run is started, and closes an open
confirm step whose target changed, so the user confirms again. The confirm button sends a start
once: a second press while the request is open sends nothing.

The result replaces the single-run status: one row per tenant with the outcome (started,
refused with its reason, or pending), the live status of the run (running, completed, failed,
cancelled, awaiting approval), its end time and error, and an "Open run" button that opens that
run's detail in its tenant. The view polls every 3 seconds (every 10 seconds once nothing has
changed for 30 seconds), one read at a time, until no tenant is pending and every started run
has ended. A read with no answer in 20 seconds counts as failed; the view stops after a `404` or
five failed reads in a row and offers Retry. A record still `starting` with tenants pending that
was started more than 6 minutes ago (by the controller's clock, from the `Date` header of the
answer) and unchanged for a minute while the view watched it is shown as "These tenants were not
attempted and will not be resumed."; the view keeps reading it and drops that line if the record
changes. "Runs across tenants" under the Run tab lists this workflow's earlier fan-outs (with a
Refresh button, and the read error when the list cannot be read) and opens one in the same view.
A run that waits at an approval step shows its approval in the run detail, listed and decided
with `?tenant=<client tenant>`; the operator who started the run is told "Someone else must
decide this approval." If the answer to the start is lost, the console says the runs may have
started, points to "Runs across tenants" instead of offering a retry, and reloads that list
every 5 seconds for up to 5 minutes (it stops earlier in the two cases below). The console cannot tell who started an entry (it does not
know the signed-in account's ID), so it never claims to have found the run. It compares with
the list only when that list was read, with no read still open, after the previous run across
tenants this view sent; when an entry appears that was not in it, it says "The list below was
read after your request. A run across tenants started around <time> may be the one you sent."
Without such an earlier list it names no entry and no time: after the first successful read it
says "The list below was read after your request, so the console cannot tell which run is new.
Check it before sending again." and stops reloading. If neither happens in 5 minutes it says
that no new run appeared and asks the user to check the list with Refresh before sending again.

The answer lists each client with `started` (and its execution ID) or `refused` (and a
reason). `GET /api/v1/workflows/fanouts` lists the MSP tenant's fan-outs, and
`GET /api/v1/workflows/fanouts/{fanout_id}` shows each client's run with its live status.
Each run is read, cancelled and, when it stops at an approval step, approved or rejected
with `?tenant=<client tenant>` on the execution and approval routes. If the controller
stops while starting the runs, the fan-out record shows which clients were attempted; the
rest stay `pending` and are not started later. The runs start while the request is
answered, so a large fan-out takes a moment to answer. A fan-out is not repeated safely:
if the answer is lost, check `GET /api/v1/workflows/fanouts` before sending it again, or
every run starts a second time. One fan-out per MSP tenant can be starting at a time
(`FANOUT_IN_PROGRESS` otherwise). See the
[REST API](../api/rest-api.md#post-apiv1workflowsidfanout) for the routes. `cfg` offers the
start, the status and the list, below. `cfg` has no workflow approval verbs; approve or
reject a run that stopped at an approval step through the API routes named above.

### cfg workflow fanout

Run a workflow stored in your own tenant in every client tenant, or in chosen ones. Give exactly one of
`--tenants` (comma-separated, repeatable) and `--all-clients`; both or neither is refused before anything is sent.

```bash
# Every active direct client of your tenant (a suspended client gets no run)
cfg workflow fanout patch-linux-fleet --all-clients --authenticator agent-1

# Chosen client tenants, with an input given to every run
cfg workflow fanout patch-linux-fleet --tenants client-1,client-2 --input ring=canary --authenticator agent-1
```

The controller asks for a presence tap, which `cfg` answers through its normal step-up path. `--input key=value` follows the rule of [`cfg workflow execute`](#cfg-workflow-execute). Output:

```
Fan-out ID:  fo_0123456789abcdef0123456789abcdef
Workflow:    patch-linux-fleet
Version:     1.2.0
TENANT    STATUS   EXECUTION    REASON
client-1  started  exec_17_1    -
client-2  refused  -            target_unavailable
1 started, 1 refused
```

**A non-zero exit after the table means some runs did start.** The command exits non-zero when any tenant was refused, but the controller has already accepted the request and started the others; running the command again would start those a second time. Read the table first. The same holds when the answer never arrives (the connection drops or the 300-second request timeout passes) or cannot be read: the controller starts every target inside the request and goes on if `cfg` leaves, so the runs may have started; `cfg` says so and points to `cfg workflow fanout-list`. Check it before running the command again. A refused request (nothing started) prints one error and no table: `TENANT_NOT_FOUND` says at least one named tenant is not available to you (unknown or outside your tenant subtree; the answer does not say which) and nothing was started, `FANOUT_UNAVAILABLE` says a caller of the root tenant cannot fan out, and `INVALID_FANOUT_TARGETS` says the fan-out needs between 1 and 200 target tenants (also the answer when `--all-clients` finds no client tenant, or more than 200). `--output json` prints the controller's response unchanged.

| Flag | Default | Description |
|------|---------|-------------|
| `--tenants` | — | Client tenants to run in, comma-separated (repeatable) |
| `--all-clients` | false | Run in every active direct client tenant (a suspended client gets no run) |
| `--input` | — | Value for a declared input as `key=value` (repeatable) |
| `--url` | — | Controller API URL (env: CFGMS_API_URL) |
| `--tls-insecure` | false | Skip TLS verification (development only, env: CFGMS_TLS_INSECURE) |
| `--server-name` | — | Override TLS server name for certificate verification |

### cfg workflow fanout-status and fanout-list

Follow a fan-out with its id (`fo_` and 32 hex digits; any other shape is refused locally):

```bash
cfg workflow fanout-status fo_0123456789abcdef0123456789abcdef
cfg workflow fanout-list
```

`fanout-status` prints the fan-out and one row per tenant with the live state of its run: TENANT, STATUS (`pending`, `started` or `refused`), EXECUTION, RUN STATUS, ENDED, ERROR. When tenants are `pending` it says so: they were not attempted and are not resumed. It exits non-zero when any tenant was refused or is pending, or any run failed. `fanout-list` prints your tenant's fan-outs, newest first (at most 100): ID, WORKFLOW, VERSION, STARTED, STATE, TARGETS (the number of tenants). Both take the connection flags of `fanout` and `--output json`. The flat verb names keep a workflow called `list` or `status` addressable as `cfg workflow fanout <name>`.

## Workflow Triggers

A trigger starts a workflow later, on a schedule, with no one present. An event trigger can be set up, but no inbound route delivers events to a trigger yet; event delivery is planned separately. [`cfg workflow trigger`](#cfg-workflow-trigger) lists triggers (with their owner, pinned version, where they run and why one does not run), shows one, prints its executions, enables and disables it, creates a schedule or event trigger, claims it, changes its pinned version, scope or authority, runs it now and deletes it; the web console creates, edits, claims, enables, disables, deletes and runs triggers. Creating a trigger is done with `cfg workflow trigger create`, in the web console or through the API. Both use the `/api/v1/triggers` routes, which are gated by `trigger:create` (create), `trigger:update` (update and claim) and `trigger:manage` (every other route). `cfg workflow trigger enable` asks for a presence tap, as the Enable row of the table below requires; `cfg workflow trigger disable` does not.

A trigger is a persistent way to run a workflow, so the controller holds trigger changes to the same bar as running the workflow once:

| Action | Route | Permission | Presence tap | `workflow:execute` |
|---|---|---|---|---|
| Create | `POST /api/v1/triggers` | `trigger:create` | Required | Required |
| Update (re-target or re-schedule) | `PUT /api/v1/triggers/{id}` | `trigger:update` | Required | Required |
| Claim (take over) | `POST /api/v1/triggers/{id}/claim` | `trigger:update` | Required | Required |
| Enable | `POST /api/v1/triggers/{id}/enable` | `trigger:manage` | Required | Not checked |
| Run now | `POST /api/v1/triggers/{id}/execute` | `trigger:manage` | Required | Required |
| Disable | `POST /api/v1/triggers/{id}/disable` | `trigger:manage` | Not required | Not checked |
| Delete | `DELETE /api/v1/triggers/{id}` | `trigger:manage` | Not required | Not checked |
| Read (list, get, executions, health) | `GET` | `trigger:manage` | Not required | Not checked |

- A human session needs strong assurance for every trigger route. The presence tap is a passkey assertion, asked for through the same step-up prompt as other tapped actions. Disable, delete and reads take no tap because stopping or removing automation is a de-escalation and a read changes nothing; they still need a strong session.
- Editing a workflow (`workflow:write`), creating a trigger (`trigger:create`), changing or claiming a trigger (`trigger:update`) and running a workflow (`workflow:execute`) are granted independently, and no permission implies another. `trigger:manage` alone cannot create, update or claim a trigger. Creating, updating, claiming or running a trigger also needs `workflow:execute`: the caller must hold both. Holders of `trigger:manage` who used to create or update triggers need `trigger:create` and `trigger:update` granted. A caller without it is refused with `403`, and the refusal does not say whether the named workflow exists. The tap is checked first, so a caller without `workflow:execute` has already spent a tap.
- A scoped API key is never asked for a tap on enable, run now, disable, delete and reads, and needs `workflow:execute` for run now. An API key is refused with `403` on create, update and claim, even when it holds `trigger:create`, `trigger:update` and `workflow:execute`: only a person with a presence tap creates, changes or claims a trigger.
- Every trigger records the principal that created it (`created_by`) and the principal that last updated it (`updated_by`; an update, enable or disable sets it). Both come from the authenticated caller; a `created_by` in a request body is ignored and an update keeps the original creator.

### Owner and pinned version

Every trigger has an **owner** and a **pinned version**:

- The owner is the person who created the trigger, or who last claimed it. It is set by the controller, never from a request body, and is shown as `owner`. Only the owner can change the trigger; anyone else claims it first. The owner's `workflow:execute` is required to set the trigger up or claim it, and is not checked again at each fire (only the root rule below applies); the run record names the trigger and authority `owner`. The run's own permissions come from the pinned version's permission list, not from the owner.
- The pinned version (`workflow_version`) is one exact, published version of the workflow, chosen when the trigger is created or claimed. It is required. The pin is the content, not only the number: the controller stores the version's content hash (`workflow_hash`). A trigger always runs that content: saving or publishing a newer version does not change what it runs, and a pinned version that is overwritten in place and published again does not run (`version_not_verified`) until its owner pins it again with an update or a claim. Nothing is pinned automatically.
- The controller refuses to set up a trigger whose owner the fire-time check would refuse at once (`permission_missing`), for example a root agent account.
- A trigger is set up on its owner's `workflow:execute` in each tenant and then fires for that owner, or, when it is bound to an automation grant (`{"kind": "grant", "grant_id": "..."}`), by that grant's reach, and each run is then a grant-bound run of that grant (the run bounds and run guard apply). Either way the run's permissions come from the pinned version's permission list. Binding needs `automation-grant:create` in the grant's tenant; a revoked or expired grant stops the trigger. See [Automation Grants](../security/automation-grants.md).

  Each target of a grant-bound trigger opens one run binding, and a grant has at most 5 open runs (`maxOpenAutomationRunsPerGrant`): beyond that a target fails with `grant_run_refused`. Trigger runs share that cap with the runs the grant's credential holder starts. A binding left open by a controller stop ends after the run lifetime (`MaxAutomationRunLifetime`).

  When the trusted ingress that fires a trigger for an event names the tenant it mapped the event to, the fire runs only in that tenant, and only when that tenant is one of the trigger's resolved targets: in its scope, available, and inside the bound grant's reach (for an owner-authority trigger, the owner's reach). Otherwise nothing runs and the fire is refused with `event_tenant_outside_scope`; the trigger is not stopped. That tenant is never read from the event payload, the trigger's variables or workflow inputs.

Each time a trigger fires (schedule or run now), the controller reads the trigger and the owner's account fresh from the store, so a change made through any controller node counts at once, and checks, in this order, that the trigger is active, has an owner and a pinned version, that the owner's account still exists or the owner was deleted without having been root-bound (a disabled owner, or one who lost a permission, a role or a tenant, does not stop the fire; see [When the owner's access changes](#when-the-owners-access-changes)), that a bound grant is still usable, that each target tenant is still reachable (for an owner of the root tenant, only where its root reach allows; under a grant, the grant's reach), and that the pinned version still exists, its publication still verifies and its content is the pinned content. An owner whose account lives in the root tenant holds no standing reach into other tenants: like a root-scope owner, it needs an active tenant crossing there. A run now by a person who is not the trigger's owner also needs that person to hold `workflow:execute` in every tenant the trigger runs in; the run's origin stays the trigger. If any check fails, nothing runs. Run now answers `409` with the reason code, or `403 run_now_not_permitted` for a person who may not start it; the reasons are listed in the [REST reference](../api/rest-api.md#workflow-triggers).

### A trigger across client tenants

By default a trigger runs in its own tenant. Its `scope` can name more tenants; set it when creating, updating or claiming the trigger: in the web console with "Runs in" on the trigger form and in the claim dialog, with `cfg workflow trigger claim` and `cfg workflow trigger set` (`--scope`, `--tenants`), or through the API:

- `{"mode": "tenants", "tenants": ["client-1", "client-2"]}` runs in the named tenants, each the trigger's tenant or one inside its subtree, at most 200. The trigger's own tenant runs only when it is named.
- `{"mode": "clients"}` runs in every active direct child of the trigger's tenant, worked out again at each fire: a client added later is included, a suspended client is skipped. It is the same set as `"all_clients": true` of a fan-out and never includes the trigger's own tenant.

You must hold `workflow:execute` in every tenant you name (for `clients`, in every current client); a tenant that is unknown, outside the trigger tenant's subtree or outside your reach refuses the set-up with one answer (`scope_tenant_unavailable`) that does not say which. An account of the root tenant, a root-scope account and a trigger of the root tenant can only use the trigger's own tenant (`scope_root_unsupported`): a run set never spans MSPs. The scope is never taken from workflow inputs, the trigger's variables or an event payload.

Each fire starts one run per tenant, each in its own tenant, for the owner (an owner of the root tenant only where its root reach allows) or within the bound grant's reach. A start that fails in one tenant does not stop the others. Such a fire is a fan-out: it appears in `GET /api/v1/workflows/fanouts` and `GET /api/v1/workflows/fanouts/{fanout_id}` like a person's fan-out, started by the trigger, and `last_fire` shows `fanout_id` and each tenant's run (`runs`). Before the runs start, each tenant is checked again: one that was deleted, suspended or moved out of the subtree is left out (`tenant_unavailable`), one an owner of the root tenant can no longer run in because its ADR-025 crossing ended is left out (`owner_lost_access`), and under `clients` tenants after the first 200 by ID are left out (`over_limit`). Left-out tenants show in `last_fire.dropped` and each is audited as a denied `trigger.fire` under the trigger's tenant and, unless it was deleted or moved out of the subtree, under its own. Leaving a tenant out never stops the trigger; when no tenant is left the fire is refused (`owner_lost_access`, or `no_target` when tenants were left out for other reasons or the scope named none, such as `clients` with no active client). If the tenant tree cannot be read, or the fan-out record cannot be stored (`record_unavailable`), the whole fire is refused and nothing starts. Each client's audit shows its own run and no other client's. A client that got no run because it was left out or the fire was refused sees the reason there, and sees when a fire stopped the trigger. A fire for an event of one client concerns only that client, unless it stops the trigger. The full list of tenants is audited under the trigger's tenant. Creating, changing, claiming, enabling, disabling, revoking or deleting the trigger is also shown in the audit of each client its scope covers, and a change that takes a client out of the scope in that client's audit, without naming another client.

### What a trigger decides

A trigger decides who may start which workflow version, and where. What a run may do is not set on the trigger: it comes from the permission list of the workflow version the trigger pins (see [Workflow version permissions](#workflow-version-permissions)), the same list that holds a manual run of that version. Every run start, manual or by a trigger or an automation grant, goes through one start check that asks only whether the origin may start this content in that tenant and whether the content is the content named; nothing else is checked at start. A person's start checks that the person may trigger the workflow in that tenant (`workflow:execute` there, decided for each tenant of a fan-out) and that a version carrying a publication still verifies, with or without a script step (`409 WORKFLOW_PUBLICATION_NOT_VERIFIED` otherwise): a person may run an unpublished version of their own or an inherited library, whose permission list is bound to that body, and each item on it was checked against the account that added it. A trigger additionally pins a published version, and an automation grant names an exact version approved for automation. A run calls each workflow at the version its publication binds: every start of a published calling version, a person's included, checks each bound version at every depth (stored at that version, the bound content, a publication that verifies now) and is refused when one no longer holds (`version_not_verified`, `409 WORKFLOW_PUBLICATION_NOT_VERIFIED`, `409 SHARED_VERSION_NOT_VERIFIED` through a share), or `authorization_unavailable` (`503`) when a bound version cannot be read; a bound version needs no approval for automation of its own. A trigger, an automation grant and a run of a shared version refuse a version that calls other workflows (a workflow, error_workflow or composite step, or a workflow-level error workflow, at any depth) its publication does not bind, a draft or a version published before publications bound their calls: setting up, changing or claiming a trigger on such a version is refused (`calls_other_workflows`), and a grant start of one is refused `409 WORKFLOW_CALLS_OTHER_WORKFLOWS`; publish it again to bind the workflows it calls. A person's own run of an unpublished calling version starts, and each version it calls is checked when it loads, as a direct start of it is: a called version whose publication no longer verifies fails the calling step and the run, and none of its steps run; a published called version that verifies runs as that publication (its script steps run and its own calls run at the versions it binds); an unpublished called version runs only if it has no script step, and one with a script step is refused before any of its steps run. A run whose call is refused stores on the run and the step only "a called workflow did not pass its version check", behind the step's own prefix where it has one (for example `nested workflow execution failed: `), naming no bound version or reason; the called run's rejected record stores it, and names the workflow, only when the refusal happens at that run's admission (a refusal when the call loads creates no child record). The controller's log holds the bound version and the reason. A create, update or claim body that still sends the removed `setup_grant` field is refused with `400 removed_field`, and a trigger an earlier release stored with one keeps working with the field ignored.

### When the owner's access changes

A trigger keeps running when its owner's access changes (the account is disabled, a permission or a role is removed, or the account moves to another tenant), and so does its pinned version's publication when its publisher's access changes: verification checks the publication's passkey signature against the credential registered to the publisher account, never whether that account is enabled or holds `workflow:publish`. A change to a person's access never stops, by itself, anything that person set up; only a revocation of what they set up does (below), and it stops their triggers and their publications at once. The person stays the recorded owner, and the trigger's fires, and the runs it already started, go on as before. An owner of the root tenant (root-scope, or an account of the root tenant) runs a trigger below the root tenant only while an active ADR-025 crossing allows it, else that tenant is left out (`owner_lost_access`). Changing or creating a trigger, and claiming one, still needs the person's current access.

A **deleted** owner is decided on what the controller kept of the account. Deleting an account (`DELETE /api/v1/accounts/{username}`) first writes a deleted-account record to the same secret store: the account's ID, username, tenant, root scope, software-authenticator flag, registered passkey public keys and revoked credential IDs, bound admin certificates (serial, fingerprint, label and times) and when it was deleted, taken from the account as stored at the end of the delete. It holds no secret, and no account list, lookup or login ever reads it as an account. If it cannot be written the delete fails (`500 ACCOUNT_DELETE_FAILED`) and the account stays, disabled. At each fire, and for each run the trigger already started, an owner with no account record is decided as follows:

- **Deleted, and not root-bound** (the deleted account was not root-scope and did not live in the root tenant): the trigger keeps running, in its own tenant and in every tenant of its scope, exactly as for a disabled owner. It is never stopped for the delete, and the runs name the deleted person as owner.
- **Root-bound, or not known** (the deleted account was root-scope or lived in the root tenant, or there is no deleted-account record, for example the account was deleted by an earlier release): the controller cannot show that the trigger is not root-owned, so a trigger outside the root tenant does not fire (`owner_deleted`), a run it already started ends at its next step, relay call or send, and the trigger is stopped once it has been refused, fire after fire, for at least five minutes (below). A trigger of the root tenant keeps running as it did for the live owner: it reaches nothing outside the root tenant.
- If the deleted-account record cannot be read, or the root tenant cannot be resolved, the fire is refused with `authorization_unavailable` and the trigger is not stopped.

A **deleted publisher's** publications keep verifying too: verification checks the signature against the passkey public keys the deleted-account record keeps, so a version a deleted person published still runs, for a manual run by another person, a trigger fire and an automation grant run alike, until what that person set up is revoked (below). An account deleted by an earlier release has no deleted-account record, and its publications stop verifying; a deleted-account record that cannot be read refuses the publication.

An administrator who changes or removes a person's access can also **revoke what the person set up**: every trigger and schedule the account owns, in every tenant, and every workflow version the account published. The controller first stores one set-up revocation record for the account (kept after the account is deleted). Every run start reads it: a publication whose publish ceremony began before it, or within about a minute after it (an allowance for clock skew between controller nodes), stops verifying, so a manual run, a trigger fire (`version_not_verified`) and an automation grant run of that version are refused in every tenant, whoever owns the trigger, until a person who may publish publishes the version again. Each revoked trigger becomes `inactive`, `stopped` records `owner_access_revoked`, the time and the administrator (`by`), and it carries the attention marker `stopped`. A run it already started ends at its next step, relay call or send. A trigger claimed by someone else in the meantime is not revoked; one already revoked is left as it is. A revoked trigger cannot be enabled (`409 TRIGGER_REVOKED`), an update or a disable keeps it revoked, and only a claim resumes it, under the person who claims it; a trigger an administrator had disabled before it was revoked stays disabled after the claim. An update, enable, disable or claim that meets a change stored by another node or request meanwhile (a revocation, a stop, another update) never overwrites it: it is decided again on the fresh trigger, and if the trigger changes again it answers `409 TRIGGER_CHANGED` (reload and retry).

The choice is offered where the access is changed: `revoke_set_up: true` in the body of `PUT /api/v1/accounts/{username}`, and `?revoke_set_up=true` on `DELETE /api/v1/accounts/{username}` and on `DELETE /api/v1/rbac/subjects/{id}/roles/{role_id}` (for a subject that is an account). `POST /api/v1/accounts/{username}/revoke-set-up` revokes on its own, for example when a compromise is found later, and `GET /api/v1/accounts/{username}/set-up` lists what a revoke would stop. For a person already deleted, `GET /api/v1/deleted-accounts` lists the deleted accounts in your scope, `POST /api/v1/deleted-accounts/{id}/revoke-set-up` revokes what that person set up (the same revocation, gate and response) and `GET /api/v1/deleted-accounts/{id}/set-up` lists what it would stop; a deleted person's triggers and publications keep running until then. The revocation runs only after the account change was written. Each response lists the triggers revoked (`revoked_set_up`) and any that could not be (`revoke_failed`, with `revoke_incomplete: true`), naming only triggers in tenants you can see, and says whether the person's publications were revoked (`publications_revoked`; when the record could not be stored it is `false`, `revoke_incomplete` is `true` and the triggers are still revoked: retry with the standalone route, or the deleted-account route after a delete). The account change's audit event records the choice (`revoke_set_up`) and its outcome over every tenant (when it was made, `set_up_revoked_at`; whether the publications were revoked, `publications_revoked`; how many triggers were revoked, failed or could not be read; and whether anything was left unrevoked), and each revoked trigger is audited as `trigger.revoke` under its own tenant; a revoke through the deleted-account route is audited as `account.set_up_revoked` with `deleted: true`. See [REST API: what an account set up](../api/rest-api.md#what-an-account-set-up).

> **Revoke together with the access change.** A revocation alone does not stop the person from claiming the triggers back: a claim needs only their current access. When an account may be compromised, disable it (or remove its trigger and `workflow:execute` permissions) in the same change as the revoke.

> **Rolling upgrades.** A controller node of the previous release that enables or updates a revoked trigger clears the revocation. Finish the upgrade of every controller node before relying on a revocation, and run `POST /api/v1/accounts/{username}/revoke-set-up` again after the upgrade.

In the web console the choice is a checkbox, off by default, in the confirm step of disabling an account, saving a permission list that removes a permission, revoking a role and deleting an account, and each account row has **Revoke what this person set up** for the standalone route; the **Deleted accounts** tab offers the same action for each deleted account in your scope; see [Revoking what an account set up in the web console](operator-credentials.md#revoking-what-an-account-set-up-in-the-web-console).

With `cfg`, the choice is `--revoke-set-up` on `cfg account update`, `cfg account delete` and `cfg role revoke` (the role revoke prints one line, without it, saying that what the person set up keeps running and naming `cfg account revoke-set-up <username>`); without it nothing is sent: after an update the person's triggers keep running, and after a delete they are decided as described above for a deleted owner. `cfg account set-up <username>` lists what a revoke would stop, and `cfg account revoke-set-up <username>` revokes on its own. Each prints `Revoked N schedules and triggers: <ids>`, and `Revoked the workflow versions this person published` when the controller says so; when the revocation is incomplete (the warning says when the publications were not revoked) or the controller does not confirm it they warn on standard error and exit non-zero. The warning names the failed ids and the retry command; after `cfg account delete` the account is gone, so the retry is `cfg account deleted revoke-set-up <id>` (the ID is in `cfg account deleted list`), and the warning says that until then the triggers not revoked keep running, except one outside the root tenant whose owner was root-bound, which is refused as `owner_deleted` fire after fire and stopped once refused for at least five minutes. `cfg account deleted list` lists the deleted accounts in your scope, and `cfg account deleted set-up <id>` and `cfg account deleted revoke-set-up <id>` list and revoke what a deleted person set up, at any time after the delete. A delete with `--revoke-set-up` stores the person's set-up revocation record before the account is removed and fails, leaving the account disabled, when it cannot be stored, so after a delete only triggers can be left unrevoked. `--revoke-set-up` on `cfg account update` is accepted only with `--disabled=true` or `--permission`. See [cfg account](operator-credentials.md#cfg-account-update) and [cfg role revoke](operator-credentials.md#cfg-role-assign-cfg-role-revoke-and-cfg-role-assigned).

### What stops a trigger, and how it is shown

- **The owner's account is deleted and the controller cannot show the owner was not root-bound** (a trigger outside the root tenant; see [When the owner's access changes](#when-the-owners-access-changes)): every fire is refused at once (`owner_deleted`), and the trigger is stopped once the account has been missing, fire after fire, for at least five minutes (`last_fire.since` shows since when); a store that briefly fails to read an account must not stop a trigger, because a stop needs a person to undo it. A stopped trigger's status becomes `inactive`, `stopped` records the reason and the time, and it carries the attention marker `stopped`. It does not fire again until it is enabled or claimed. Disabling a stopped trigger clears `stopped`: the admin's disable becomes the reason it is inactive, and a later claim leaves it disabled.
- **The owner's set-up was revoked** (`owner_access_revoked`): stopped as described above; only a claim resumes it. In the web console the trigger list shows "Revoked with its owner's access by <administrator> on <time>. A person must claim it to resume it.", offers Claim and no Enable for it, and shows the same sentence if an enable is refused with `TRIGGER_REVOKED`.
- **A root-tenant owner's crossing ended in every target tenant** (`owner_lost_access`), **the pinned version was deleted** (`version_not_found`), **its publication no longer verifies** (`version_not_verified`, for example what its publisher set up was revoked, also when a workflow it calls is no longer published at the version its publication binds) or **it calls other workflows its publication does not bind** (`calls_other_workflows`, a trigger an earlier release set up on such a version): that run is refused and the trigger stays `active`. It tries again at its next fire, unless its `error_handling` stops its schedule after failed starts. An active trigger whose pinned version was deleted carries the attention marker `cannot_run` before it fires, in `cfg`, the web console and the API, until that version exists again or the trigger is set to another one; the controller does not disable or delete it for that. A version that cannot be read is not marked, a fire is refused with `authorization_unavailable`, and `error_handling` does not count that fire as a failed start. This also holds for a stored version that is damaged so that it no longer decodes: the schedule keeps trying, and each refusal shows in the trigger's last fire, in the audit record and in the controller's error log. To end it, set the trigger to another version. For `calls_other_workflows`, publish the version again to bind the workflows it calls and pin the new publication with an update or a claim.

The outcome of the last fire is shown on the trigger as `last_fire`: when, `started` or `refused` (or `failed` when the check allowed the fire but no run could be started, with the runs' reason when all failed for the same one, else `start_failed`), the reason, the tenants it ran in, the tenants it left out with the reason, and the execution IDs. Each run that did not start says why (`step_not_permitted`, `step_permissions_unavailable`, `inputs_invalid`, `version_not_verified`, `grant_run_refused` or `start_failed`), names the refused execution when one was recorded and, for a refused step or refused inputs, carries the controller's sentence (`error_detail`). Every controller node shows the stored `last_fire`. Every fire is audited as `trigger.fire`. Runs missed while a trigger did not fire are never replayed.

### Where these are set

In the web console, a workflow's triggers are on the Schedule tab of its drawer in the workflow list. **All triggers**, above that list, opens the Triggers page (`/workflows/triggers`), which lists every trigger of your tenant with the same columns and actions. It is the place for a trigger whose workflow has no Schedule tab: a trigger of a library script (its workflow `script-run-<id>` is not in the workflow list) and a trigger whose workflow was deleted, which starts no run and, while it is active and has a pinned version, is marked "Does not run": disable it, delete it, or edit it to start another workflow. An edit there keeps the script's target selector and parameter values as they are stored. When the tenants below yours cannot be listed, the page says so and an edit keeps where the trigger runs. To set up a new trigger of a library script, use Schedule or On event in the script's run panel.

In the web console the trigger form asks for the cron expression and the time zone of a schedule (empty is UTC) and has a "Schedule is on" box, and the form and the claim dialog ask for the workflow version to pin, where the trigger runs ("Runs in": this tenant, all client tenants, or chosen tenants) and who authorizes the start ("Runs as": the owner, or an automation grant the user may bind). The trigger list shows the owner, the pinned version, where and as whom each trigger runs, why a trigger does not run, when an active schedule runs next, and the last fire with one line per tenant: its execution, or why it did not start. `cfg workflow trigger list` and `show` print the same; `set` also turns a schedule on or off (`--schedule-enabled`); `claim` and `set` change the pinned version (`--version`), the scope (`--scope own|clients`, `--tenants`) and the authority (`--grant`, `--owner-authority`). See [cfg workflow trigger](#cfg-workflow-trigger).

### Claiming a trigger

An admin lists the triggers that need attention with `GET /api/v1/triggers?attention=owner_unknown` (no owner), `?attention=not_pinned`, `?attention=stopped` or `?attention=any` (every trigger that the list marks, also one whose pinned version is not published), and claims or deletes each one: `cfg workflow trigger list --attention owner_unknown`, then `cfg workflow trigger claim` or `cfg workflow trigger delete`, or the same in the web console. A claim (`POST /api/v1/triggers/{id}/claim`) is a full set-up: a presence tap, `trigger:update` and `workflow:execute` in the trigger's tenant, and the choice of a published version to pin (`{"workflow_version": "1.2.0"}`, always required). The claimant becomes the owner and inherits none of the previous owner's choices: the scope and authority go back to the trigger's own tenant and the owner unless the claim names them. A trigger whose schedule cannot run can be claimed, so that its new owner can repair it; the claim answers it in `error` with the reason. A claim of a trigger the fire-time check stopped, or whose set-up was revoked with its owner's access while it was active, makes it active again; a trigger an admin disabled (also one disabled before it was revoked) stays disabled until it is enabled.

> **Upgrade note:** triggers created before this change have no owner and no pinned version. They **do not fire** until a person claims them and pins a published version. A creator recorded in `created_by` is not taken as the owner. List them with `?attention=owner_unknown`.

## Notify Steps in Automated Runs

A notify, http or webhook step of any run, whoever triggered it, may send only when its version's declared list holds the act (`workflow:notify` or `workflow:call-external`) and the scheme, host and port of its URL are written literally in the workflow (save refuses a templated host, and the run refuses it too). None of these steps follows a redirect to another origin, and a failed request reports the scheme and host only. See [automation grants](../security/automation-grants.md#notify-steps) for the security properties.
