# Automation Grants: Threat Model and Residual Risks

This guide covers the security properties of automation grants and pre-approved content as the controller implements them today. [ADR-036](../architecture/decisions/036-scoped-automation-grants-and-pre-approved-content.md) is the decision record. The [controller operating model](../architecture/controller-operating-model.md#automation-grants-and-pre-approved-content-adr-036) describes the mechanics and the [REST API guide](../api/rest-api.md#automation-grants-and-approvals) lists every route.

Every script runs as SYSTEM on the endpoint. The question this design answers is which approval a script or workflow needs before it runs with no human tap. A pre-approved version can be run by an automation grant. Nothing else is available to a grant: it reads, and it runs pre-approved content.

**Wiring status.** The controller composition root installs the grant store, the approval store, library modes, approvals, workflow publication and the script-step approver and the tenant notify channel resolver for restricted workflow runs, on every controller node that has a config store. A grant-started run of a pinned, approved workflow queues a script step whose exact version is approved for the run tenant, and refuses one that is pending, changed or not approved; each refusal is recorded on the run with its reason. A missing approval store, script library or tenant manager makes the approver deny, so a script step fails closed. A notify step of a grant-started workflow is delivered only to a channel registered in the run tenant and is refused for every other destination; with no notify channel store wired, every notify step is refused.

## What a grant can and cannot do

| Property | Behavior |
|---|---|
| Principal | A machine principal with no permissions, never root scoped, never implicit admin. Credential `cfgag_<id>_<secret>`, accepted only as `Authorization: Bearer`. |
| Creation | Presence tap, strong assurance, audited. An end date is optional and has no maximum; without one the grant lasts until it is revoked. The secret is shown once; only its SHA-256 is stored, in the secrets provider. |
| Revocation | Strong assurance, no tap. Takes effect on the next call, because every call re-reads the grant. Ends the grant's open runs. |
| Reach | Only the closed route table: begin and end a run, five reads, list and start library scripts, start and read pinned workflow versions. Any other route is refused with `403`. |
| Tenant | Each run is locked to one tenant, which must be the grant tenant or a descendant. Devices must be in exactly the run tenant. |
| Content | Only content that passes the evaluator for the exact version: the header declaration or `preapproved_for_automation` must be present in every mode, and the owner tenant's library mode decides the rest. A run the grant starts acts with its content's permission list, like any other run: a script run holds the script version's list, a workflow's script step holds the items on both the script and the workflow version's lists (plus the basic set), each read when its command is dispatched. The grant decides only what it may start and where. The run uses its content's list in the run tenant, also for content owned by an ancestor tenant (an MSP's script or workflow shared down): that list was set by an editor of the owner tenant, and the relay applies it, confined to the run tenant. |
| Endpoint | The steward verifies the library script signature against its own trusted keys. |

## Publishing a script version

An operator adds a script to a tenant's library with `POST /api/v1/scripts` or `POST /api/v1/scripts/{id}/versions` ([REST API](../api/rest-api.md#script-publication)). Publishing a version approves nothing. It stores one immutable version, with its optional signature, in the caller's own tenant library; whether that version may then run under a grant is decided exactly as before, by the content-approval evaluator and the library mode (`signed`, `approve` or `comment`), and the steward still verifies the signature against its own trusted keys. A signature is checked at publish only against its own public key, so a version signed with an untrusted key is stored and then denied (`signed` mode) or left to the approval record (`approve` mode).

- **Who can publish.** Permission `script:publish`, strong assurance, a presence tap on every call, human channels only. No default role holds it; the implicit administrator holds it, and any other account holds it only when an operator grants it. An API key or a grant principal cannot publish.
- **Where.** The caller's own tenant only; a root-scoped caller writes the root library only. A grant resolves a script through the run tenant and then each ancestor up to the grant tenant, so a version published in a client tenant under an id the MSP library also uses shadows the MSP's script for runs in that client tenant. A newly published version under `comment` mode with the header declaration is pre-approved by the declaration alone (see residual risk (c)).
- **Versions.** Immutable. A lower version can be added after a higher one; the library's `latest` pointer only moves forward, so a grant run that names no version still resolves to the highest version (a person's run always names its version).
- **Audit.** `script.publish`, stored in the audit store before the version is stored; if it cannot be stored nothing is stored. A follow-up `script.publish` event always carries the detail `outcome`: result `failure` with the response status means this request stored nothing; result `success` with `already_stored` means a concurrent identical publish stored the version (the answer is `200`, or `500` `PUBLISH_INCOMPLETE` when the publish then fails after the store). A version write that returned an error but did land completes the publish with no follow-up event. When the controller cannot tell whether the version write landed it answers `500` `PUBLISH_OUTCOME_UNKNOWN` and writes no follow-up event; repeating the identical publish settles it. A failure after this request stored the version writes no follow-up event and answers `500` `PUBLISH_INCOMPLETE`: the version is in the library, `latest` may not have moved, and repeating the identical publish finishes it. A re-publish of a version that was already stored writes no event. Follow-up events are best effort. The library is the record of whether a version exists: check a lone success event against it.

## How a workflow opts in

A workflow version opts in to grant-run use with `preapproved_for_automation: true` on the saved definition. The flag is only the request: a verified publication or the owner tenant's library mode still decides approval, and a version without the flag is refused with `APPROVAL_PENDING` in every mode, a published one included. Set it in one of these ways:

- The `preapproved_for_automation` field of the `POST /api/v1/workflows` or `PUT /api/v1/workflows/{id}` body. A `PUT` replaces the definition, so a body without the field clears it.
- `preapproved_for_automation: true` in the YAML file given to `cfg workflow run` (flat, or under the top-level `workflow:` key).
- The "Request automation use" checkbox under "Schedule & inputs" in the web workflow builder. A builder save sends the stored value back, so an unrelated edit does not clear it.

The field can be set by anyone who can save the workflow, which includes a scoped API key holding `workflow:write`, with no passkey tap. It is only the request. In a tenant whose workflow library is in `comment` mode the request alone makes the version runnable by a grant, so `comment` mode means that whoever can save a workflow can make it automation-runnable. `approve` and `signed` modes, and a verified publication, still decide approval.

The flag is part of the version's canonical content. Changing it changes the content hash, so an existing publication or approval of that version stops applying and the version must be published or approved again.

## Notify steps in restricted runs

A notify step of a grant-started workflow can reach only a channel the run tenant registered. The checks are:

| Property | Behavior |
|---|---|
| Registration | `notify-channel:create`: strong assurance and a presence tap, no API key, audited as `notify_channel.create`. The URL must be `https`, name a host, carry no user information and contain no template, quote, backslash, space, control or non-ASCII character (percent-encode those); it is at most 2048 bytes. A name is required, at most 128 bytes, free of control and Unicode formatting characters, and unique in the tenant. A tenant holds at most 50 channels, and the same URL twice in one tenant is refused with `409`. The audit event is recorded before the channel is written; if it cannot be recorded nothing is written. Name and URL uniqueness and the cap are checked under a lock inside one controller process; two controller nodes registering at the same moment can each pass the checks. |
| Removal | `notify-channel:delete`: strong assurance, no tap, because removing a channel only removes power. It is audited as `notify_channel.delete`, recorded before the removal. The next notify step naming the channel is refused, because every check reads the registry. An unreadable registry record can be removed the same way, by its storage key. |
| Storage | The channel registry does not store, log, audit or return the URL: webhook URLs often carry a token. The stored record holds the SHA-256 of the exact URL, the scheme and host for display, the name, the creator and the creation time. The API and `cfg` show everything but the hash, so a holder of `notify-channel:read` cannot test guesses of a URL against it. **The workflow definition that names the channel holds the URL exactly as written** (a templated destination is refused), so anyone who can read the workflow can read the URL, and a token in it is as readable as the workflow is. Keep a secret out of a notify URL where the workflow is widely readable. |
| Match | The step's URL must equal the registered URL exactly, byte for byte; a different path, query, case or trailing slash is a different destination. A URL built from inputs or variables (it contains a template) is refused. |
| Scope | A channel counts only for the tenant it is registered in, which is the run tenant. A channel of a parent, child or sibling tenant does not count. A registry read error refuses the step. The routes that manage channels hold a caller that is not root-scoped but belongs to the root tenant to the ADR-025 crossing rule for every other tenant. |
| Delivery | The engine sends the notification through its HTTP client, which verifies the server certificate and refuses loopback, private, link-local and other non-public destinations. A restricted run follows no redirect: a channel is an exact URL, so a redirect answer fails the step and its target is never requested. A failed delivery reports the scheme and host and a short fixed reason (name resolution failed, connection refused, TLS verification failed, timed out, redirect not followed, protocol error), never the server's own text, in the step result, the execution error, the log and every read of the execution, including the one a grant can make. |
| Reach | A grant credential cannot register, list or remove channels: these routes are not in the grant route table. |

A registered channel receives the step's title, message, severity, the workflow name, the execution id and the step name. Registering a channel is therefore a decision about where run output may go, and it takes a tap for that reason. A workflow approved for automation names its channel by URL, so the approval hash covers the destination; changing the URL needs a new version and a new approval. The registry never returns the URL, but that approved workflow holds it.

## Script steps outside a grant

A human session takes a passkey tap to save a workflow and a tap to start one (a scoped API key holding `workflow:write` or `workflow:execute` needs no tap); the steps of a running workflow take no per-step tap. A script step runs outside a grant only from a workflow version published with a tap. The publication, not the script evaluator, covers such a step, because the publication binds the script content as well as the workflow's own: when the publisher taps, the controller resolves every `script_id` and `script_version` the version's script steps name in the workflow tenant's library and the passkey assertion signs each one's approval hash (content, shell, timeout and parameter schema). Publishing refuses a step whose reference does not resolve (`SCRIPT_REFERENCE_UNRESOLVED`), including a step with no `script_version`. At run time the step reads its script version from the library of the tenant that owns the workflow version and is refused with nothing queued when the publication has no binding for it or the version's approval hash now differs from the bound one: a version rewritten by any path after publication, or a version published before bindings existed (publish it again). A step that passes is pinned to that version, and the queue refuses it at dispatch if the content changed after the step queued. The publication is verified at each start, so a scheduled, webhook or API-key run of a published version needs no tap, and risk (d) applies to it. Script steps of nested workflows and of a resumed approval tail are refused outside a grant in v1. The steward's signature check applies to these steps as to every library run.

## Triggers

A trigger runs a workflow later with no one present, so creating or changing one needs the same tap as running the workflow. Creating a trigger (`trigger:create`), updating its target or schedule or claiming it (`trigger:update`), enabling it and running it on demand (`trigger:manage`) each need strong assurance and a presence tap, and all but enable need `workflow:execute` (enable needs the tap but names no new target, so it does not check `workflow:execute`). The permissions are separate and none implies another: `trigger:manage` alone cannot create or change a trigger. Without this, a hijacked session holding a trigger permission could arm a persistent schedule or webhook that the same session could not start once without a tap.

Deleting and disabling a trigger and reading triggers take no tap: stopping or removing automation is a de-escalation. They still need a strong session, because the permission is classified once for every trigger route. On the `trigger:manage` routes a scoped API key is treated as for `workflow:execute`: never asked for a tap, and it must still hold `workflow:execute` to run a trigger. An API key is refused on create and update even when it holds `trigger:create`, `trigger:update` and `workflow:execute`, and an automation grant reaches no trigger route.

Every trigger records the principal that created it and the principal that last updated it, taken from the authenticated caller and never from the request body. Every trigger also has an owner (its creator, or whoever last claimed it, server-set) and one pinned, published version of its workflow, which is required at set-up and is what every fire runs. The pin is the content: set-up stores the version's content hash (`workflow_hash`), so saving or publishing a newer version does not change what a trigger runs, and a pinned version overwritten in place and published again is refused at fire time until it is pinned again. Set-up refuses an owner the fire-time check would refuse at once. Claiming a trigger (`POST /api/v1/triggers/{id}/claim`) is a full set-up: a presence tap, `trigger:update`, `workflow:execute` in the trigger's tenant and the choice of the pinned version, which is required; the claimant becomes the owner and inherits none of the previous owner's scope, authority or pin, and a trigger the fire-time check stopped becomes active again. A trigger stored by a trigger manager without the controller's set-up check has no owner and never fires. Missed runs are never replayed.

A trigger is re-authorized each time it fires, at one fire-time check (`api.Server.AuthorizeTriggerFire`), which every fire path reaches: the cron scheduler, a webhook, the SIEM processor and run now. It decides on the trigger as read from the trigger store at that moment, never on a node's own copy, and on the owner's account as read from the account store, never from a node's cache, so a delete, disable or claim made through another controller node counts at once. It fails closed and checks, in this order: the trigger is active; it has an owner (`owner_unknown`); it has a pinned version (`no_pinned_version`); the owner's account can be read (`authorization_unavailable`), still exists (`owner_deleted`) and is enabled (`owner_disabled`); for a grant-bound trigger the grant is read (see Triggers bound to a grant); each target tenant is resolved and the owner still holds `workflow:execute` there (`owner_lost_access`; a tenant that is gone is dropped as `tenant_unavailable`), where a root-scope owner, and an owner account that lives in the root tenant without being root-scope, holds it only in the root tenant itself or while it has an active ADR-025 crossing there, so a standing trigger never acts as a standing crossing, and a root agent account never passes; and the pinned version exists (`version_not_found`), its publication verifies now and its content is the pinned content (`version_not_verified`). An account the store cannot read, or a missing account store, refuses without stopping (`authorization_unavailable`). A deleted or disabled owner stops the trigger (inactive, with the reason recorded) until it is enabled or claimed; the other refusals refuse that run only. After the targets are resolved and narrowed to a mapped event tenant, and before the version check, a run now by a person who is not the trigger's owner needs that person to be allowed to trigger the workflow too (`workflow:execute` in every target tenant, under the same tenant rules as an owner); otherwise the run now is refused with `403 run_now_not_permitted`, audited as a denied `trigger.fire`, and not recorded as the trigger's last fire. The run's origin stays the trigger. No other place adds a fire-time check; the checks are the trigger branch of the one start check (see One start check). Runs act with the owner's authority, or the bound grant's, and carry a run record that says so; the run's tenant comes from the trigger, never from the event payload or the trigger's variables. Every fire is audited as `trigger.fire`.

The fire record (`last_fire`, and a stop) is a read-modify-write of the stored trigger that never writes webhook credentials and never re-creates a deleted trigger; a stop applies only while the stored owner is the one the check decided on. With the SQLite and PostgreSQL trigger stores the write is conditional on the record being unchanged since it was read, so a concurrent change is never overwritten; after three conflicts the fire record is dropped. What stays possible: the check decides on the trigger as read when the fire starts, so a disable, delete or claim stored after that read does not stop that one run.

Triggers created before owners were recorded have no owner and no pinned version: they do not fire, are listed with `?attention=owner_unknown`, and fire again only after a person claims them. A trigger's scope may name several tenants of its subtree (`tenants`) or its active direct children resolved at each fire (`clients`). It is set only by a person at set-up, never from workflow inputs, variables or an event payload, and the creator must be able to run in every tenant it names; any tenant that is unknown, outside the subtree or outside the creator's reach refuses the whole set-up with one identical answer that does not reveal whether the tenant exists. Root-scope owners, root-tenant accounts and root-tenant triggers keep scope `own`, so a run set never spans MSPs. At each fire every target is checked again: a tenant that is gone, suspended or moved out of the subtree is dropped (`tenant_unavailable`), a tenant the owner can no longer run in is dropped (`owner_lost_access`), and each drop is recorded and audited under the trigger's tenant only; a tenant-tree read error refuses the whole fire rather than dropping a tenant. Each remaining tenant gets its own run, run record and `trigger.fire` event naming only its own run (the full list is audited under the trigger's tenant only, so no client sees another client), and one failed or panicking start does not hide the others. A fan-out fire never starts without its durable fan-out record (`record_unavailable`). Scope tenant ids must match a stored tenant exactly.

### Triggers bound to a grant

A trigger can run under a named automation grant instead of its owner's permissions (`authority: {"kind": "grant", "grant_id": ...}`). Binding hands the grant's authority to a schedule or an event, so it needs the right to create such a grant: the person setting it up must hold `automation-grant:create` with reach over the grant's tenant, the grant must belong to the trigger's tenant or an ancestor, be neither revoked nor expired, and cover every tenant of the trigger's scope, and the pinned version must be approved for automation. Every refusal about the grant is the same answer (`grant_unavailable`), so it does not reveal whether a grant id exists. The controller stores the grant's tenant with the binding.

At each fire the one fire-time check reads the grant again: a revoked or expired grant stops the trigger and records why; a missing grant record refuses each fire and stops the trigger after five minutes missing; an unreadable grant refuses without a stop. The owner's account must still exist and be enabled, but the grant's reach replaces the owner's `workflow:execute`: a target outside the grant tenant's subtree is dropped. The run's tenant comes from the trigger's scope, narrowed to the tenant trusted ingress mapped the event to when there is one (`event_tenant_outside_scope` when that tenant is not in the scope), and never from a payload value. Each target is a real grant run: a run binding under the grant (its open-run cap applies) and a restricted run with the grant's limits, read plus pre-approved content, guarded so that a grant revoked during the run stops it at its next step. The binding ends when the run finishes.

Each target of a grant-bound trigger opens one run binding, and a grant has at most 5 open runs (`maxOpenAutomationRunsPerGrant`): beyond that a target fails with `grant_run_refused`. Trigger runs share that cap with the runs the grant's credential holder starts. A binding left open by a controller stop ends after the run lifetime (`MaxAutomationRunLifetime`).

### One start check

Every workflow run starts through one check (`api.Server.authorizeRunStart`): a person's manual run (`POST /api/v1/workflows/{id}/execute`) and each target of a person's fan-out, every trigger fire (through `AuthorizeTriggerFire` above), and an automation grant's workflow start (`POST /api/v1/automation/runs/{run_id}/workflows/{name}`). It decides only that the origin may start this content here, and nothing else is checked at start:

- a trigger's run now by a person who is not its owner: that person may trigger the workflow in every tenant the trigger's scope names, decided first, before anything about the trigger, its owner or its grant is read, so a refused caller learns nothing about them; the refusal (`403 run_now_not_permitted`) is never stored on the trigger and never stops it;
- the origin is not revoked: the trigger is active and its owner's account exists and is enabled; the grant, read fresh, is neither revoked nor expired;
- the origin may trigger the content in each run tenant, decided per tenant: a person holds `workflow:execute` there (an account read fresh, under the same rules as a trigger's owner, including the ADR-025 crossing a root-tenant account needs below the root tenant; an API key within its own tenant's subtree), so each target of a fan-out is decided on its own; a trigger's owner holds `workflow:execute` there, or, under a grant, the tenant lies in the grant's reach; a grant's run tenant exists, is active and lies in its reach;
- the content is the content the start names. A trigger pins a published version: it exists, its publication verifies now and its content hash is the pinned one. A grant names an exact version that must be approved for automation. A version run through its owner's share is the shared content and its publication verifies in the owner tenant. A person's own run is not pinned: a person may run an unpublished version of their own or an inherited library, because its permission list is bound to that body's content hash and was checked against the person who set it, and a script step still runs only from a version whose publication the engine verifies.

Every run now names its caller (`run_now_by`) in the `trigger.fire` audit event, started or refused. A refused start never reaches the engine. A person's manual run that is refused answers `403 START_NOT_PERMITTED`, `409 SHARED_VERSION_NOT_VERIFIED` or `503 START_CHECK_UNAVAILABLE` and is audited as a denied `workflow.run`; a grant start answers as the grant workflow route documents.

What a run may do is not decided at start: it comes from the permission list of the content version it runs, which the engine resolves and enforces; a script step reaches the API with its content's permission lists only (see [Script Version Permissions](../api/rest-api.md#script-version-permissions)). Setting up a schedule or trigger decides who may trigger which version where; a trigger carries no permission list of its own. A create, update or claim body that still sends the removed `setup_grant` field is refused with `400 removed_field`, and a trigger an earlier release stored with one loads with the field ignored.

The registration approval workflow (`steward-registration-approval`) does not start through this check: no person starts it and no trigger records an owner for it. The controller runs the latest stored version of that name in the token's tenant for each registration request, held to that version's permission list.

## Threat model

### Grant theft

An attacker who holds the credential acts as the grant until it is revoked or, if its creator chose an end date, until that date.

What the attacker can do: open runs on any tenant in the grant's subtree, read steward lists and DNA of devices in the run tenant, list the scripts the run tenant can resolve, and run versions that are already pre-approved on devices of the run tenant.

What bounds it:

- Revocation is immediate on every node. A grant ends on the end date its creator chose, if any; otherwise only revocation ends it.
- A grant has at most 5 open runs and at most 20 begin attempts per minute, and a run lasts at most one hour.
- The route table is closed, so the credential cannot push configuration, control services, open a terminal or approve anything. An approval, a library mode change, a grant change and a publication need a human session.
- Content runs only as a pinned version that was evaluated, with params limited to declared literals. The target count is bounded by the tenant's target limit.
- The steward refuses an unsigned library script whatever the controller decided.
- Failed credential attempts are throttled per source address.

Response: revoke the grant (`DELETE /api/v1/automation/grants/{id}`), which also ends its open runs, then review the audit trail for the grant id (see [What to monitor](#what-to-monitor-in-audit)).

### Phished admin

An admin account that is taken over for a short time can do what the admin can do with a presence tap. For this design that is: create a grant, approve a script or workflow version, change a library's approval mode, publish a workflow version and publish a script version. A grant created during the takeover lasts until it is revoked, or until its end date if the attacker set one.

What bounds it:

- Each of those actions needs a presence tap (a passkey assertion), and publication is the assertion itself over the exact version hash and the approval hash of every library script version the workflow's script steps reference. A stolen cookie or session alone does not carry the tap.
- Approval is bound to the approval hash of one exact version. A later change to the content needs a new approval.
- The library mode is a rarely touched setting. Changing it is tapped and audited, and the audit event is written before the change is applied.
- The controller holds no workflow-signing key, so a compromised controller cannot mint a published workflow version, and once a version is published it cannot rebind it to other script content: the script bindings are inside the signed envelope, and a script version that changes after publication stops that workflow's script step from running. The bindings are resolved by the controller when the ceremony begins; `begin` returns them, and the `workflow.publish` audit event records them.
- The steward's own trusted keys decide whether a library script runs on the endpoint, and they are not changed by an approval.

Response: revoke the grants the account created, withdraw the approvals it made (`DELETE /api/v1/automation/approvals/{kind}s/...`), set the library modes back and review `content_library.mode_change`, `content_approval.approve`, `automation_grant.create`, `script.publish` and `workflow.publish` events for the account. A script version the account published stays in the library (versions cannot be withdrawn); withdraw its approval and remove the account's `script:publish` permission or disable the account. Withdrawing the account's `workflow:publish` permission or disabling the account makes every workflow publication it signed stop verifying.

### Comment mode

In `comment` mode the header declaration alone pre-approves a script (or the `preapproved_for_automation` flag a workflow version), and the repository's own access control is the only protection. A person who can write to the repository can make content that automation will run. See residual risk (c).

## Residual risks

These risks remain by design. They are listed so an operator can decide whether the controls around them are enough.

### (a) The event tenant is declared by the grant holder

The controller cannot verify the triggering external event. The grant holder declares the tenant of the event when it begins a run, and the controller only checks that the tenant lies in the grant tenant's subtree. A holder that is wrong, or compromised, can declare any tenant in the subtree for any event reference.

Bounds: the event reference is bound to the first tenant it is declared for, so the same event can never be re-bound to another tenant (`409`); a grant has at most 5 open runs; begin attempts are rate limited to 20 per minute per grant. These bound how many tenants one credential can touch at once. They do not make the declaration true. Scope a grant to the smallest subtree that works, for example one client tenant, rather than to a broad MSP tenant, when the system that holds the credential cannot be trusted to name the tenant correctly.

### (b) With steward `script_signing.policy` not `required`, approve and comment mode trust the controller

For content that is not a library run, a steward whose `script_signing.policy` is not `required` has nothing independent to check, so the approve and comment mode decision rests on the controller alone.

The exception, verified for every content path a grant can reach today, is the library run: a library script start, a library-script step of a grant-started workflow and a library-script step of a tap-published workflow all queue the script with its library identity and signature. The steward refuses any library script without a valid signature from a key in its own trusted keys, under every policy and trust mode (see [script signing](../guides/script-signing-ci.md)). So for those paths controller approval alone never makes unsigned content run on an endpoint, and a script that is approved in `approve` or `comment` mode but unsigned is refused by the steward instead of run. The residual risk is therefore limited to a path that is not a library run; no such path is reachable by a grant today. Set `script_signing.policy: required` on endpoints of clients that need a guarantee that does not depend on that fact.

### (c) Comment mode makes repository write access equal to SYSTEM execution through automation

In `comment` mode a commit that adds the declaration to a script is enough for automation to run it as SYSTEM on every device of the run tenant that trusts its signature. If the repository's signing pipeline signs what is committed, write access to the repository is execution as SYSTEM.

The mode is opt-in, per tenant and per library, and changing it needs a tap and is audited. There is no parent floor: the mode of a library is set by the tenant that owns it, so an administrator of a client tenant can choose `comment` for that client's own library even when the MSP tenant uses `signed`. A grant created at the MSP tenant that resolves that library runs its content under the owner's mode. Review the `content_library.mode_change` events for each tenant, and prefer `signed` or `approve`.

### (d) Workflow publications have no maximum age

A publication is the passkey assertion over one workflow version. The controller verifies it again at every evaluation and applies no maximum age. A publication lapses only when the version changes or moves tenant, when its stored script bindings differ from the signed ones, or when the signer loses the passkey, the account or `workflow:publish` in the workflow's tenant. A version published years ago still runs while its signer is intact.

### (e) The grant can read every script of the run tenant and the inherited libraries it can resolve

`GET /api/v1/automation/runs/{run_id}/scripts` lists, for every script in the run tenant's library chain, the identifier, name, latest version, owner tenant, evaluator state, reason and approval hash, whether or not the script is pre-approved. No grant route returns script text, but a holder learns what exists and which versions are pre-approved. The grant can also read the stewards and DNA of devices in the run tenant and the results of the runs it started.

### (f) Restricted workflows: lapse and revocation checks and dispatched steps

In a restricted (grant-started) workflow run, the run guard (run open, grant neither revoked nor expired) runs before every step, and each library-script step is evaluated again under its own owner tenant's mode and records when it is reached, so a withdrawn approval or a changed signature is seen at the next script step. A workflow publication is verified when the run is evaluated and started; a signer that lapses afterwards does not stop a run already in progress. A script step that was already dispatched to a steward when the revocation or lapse happened is not recalled: queued commands are cancelled at dequeue and before dispatch, but a script the steward has started runs to its end.

### (g) The inheritance ceiling is the grant tenant

A run resolves scripts and workflows through the run tenant, then each ancestor up to and including the grant tenant, and never above it. A grant at an MSP tenant can therefore run content owned by the MSP tenant and by every tenant between it and the run tenant, under each owner's mode and records. In `signed` mode the signature must verify under the owner tenant's effective trusted keys and, when the run tenant has trusted keys of its own, under the run tenant's effective keys. A version with no signature, or an owner with no trusted keys, falls back to `approve`, and a signature that is present and does not verify is denied.

### (h) A grant has no maximum age

A grant with no end date works until someone revokes it, so a credential that leaked and was never noticed stays usable. The controller re-reads the grant on every call, so a revocation is seen on the next call. The limits on runs, the closed route table, pre-approved content only and the audit record of every run under the grant's identity bound what a holder can do meanwhile. Give a grant an end date when its use is time-limited. The grant list (`GET /api/v1/automation/grants`, `cfg automation grant list`) lists each grant with its tenant and end date, and the audit records filed under a grant id show whether the grant is still in use. Revoke a grant that is no longer needed.

## What to monitor in audit

Records of automation calls are filed under the run tenant with the grant id, run id and event reference. Alert on these:

| Event | What to look for |
|---|---|
| `automation_grant.create`, `automation_grant.revoke` | A grant you did not expect, a grant with no end date where one was expected, a grant at a broad tenant. The `expires_at` detail is the end date or `none`. |
| `notify_channel.create`, `notify_channel.delete` | A channel you did not expect, and its display host (scheme and host only; the audit event never carries the URL). Filed under the channel's tenant. |
| `content_library.mode_change` | Any change to `comment` or `approve`, especially for a client tenant's library. |
| `script.publish` | A script version you did not expect, the actor, `signed` false where signing is expected, and a follow-up event with result `failure` and detail `outcome` (a publish that was recorded but stored nothing; `already_stored` with result `success` means a concurrent identical publish stored it). Filed under the publishing tenant. Publishing approves nothing, so a new version alone does not run under a grant. |
| `content_approval.approve`, `content_approval.revoke` | Approvals outside the normal change window, and the actor. |
| `workflow.publish` | A publication of a workflow that opts in to automation. |
| `automation.run.begin` (denied) | Reasons `tenant_outside_grant_subtree`, `event_bound_to_other_tenant`, `open_run_cap` and `begin_rate_limit` mean a holder is declaring wrong tenants or events, or is looping. |
| `automation.run.begin` (success) | Many distinct tenants or event references from one grant in a short time. |
| `automation.call` (denied) | Reasons `grant_revoked`, `grant_expired`, `run_not_found`, `run_belongs_to_another_grant`, `query_names_another_tenant` and `body_names_another_tenant` after a revocation or from an unexpected source. |
| `automation.script.run` | Scripts, versions and approval hashes you do not expect; denied runs with `content_not_approved`, `approval_pending` and `target_outside_run_tenant`; unusually large device counts. |
| `automation.script.list` | Frequent enumeration of the library. |
| `automation.workflow.run` | Workflows and versions you do not expect; denied runs with `restricted_validation_failed`. |

Failed grant credential attempts are logged, not audited, and throttled per source address; watch the controller log for `Automation grant credential refused`. A pending change notice by email, and the pending list at `GET /api/v1/automation/approvals/scripts/pending`, show scripts that changed after approval.
