# ADR-036: Scoped Automation Grants and Pre-Approved Content

**Status:** Accepted; amended 2026-11-10 (Amendment 1), 2026-11-25 (Amendment 2), 2026-12-05 (Amendment 3) and 2026-12-19 (Amendment 4)

**Date:** 2026-10-23

**Deciders:** Founder, Architecture

**Related:** ADR-021 §8 (automation terminal at `AssuranceMachine`), ADR-021 Amendment 2 and the operator-payload signing cross-reference (#3695), ADR-025 (tenant access boundary), ADR-022 (entity graph / case workflow), Epic #5300 (web admin parity), Epic [#5421](https://github.com/cfg-is/cfgms/issues/5421), Epic [#5980](https://github.com/cfg-is/cfgms/issues/5980) (Amendment 1), Epic [#6521](https://github.com/cfg-is/cfgms/issues/6521) (Amendment 2), Epics [#6621](https://github.com/cfg-is/cfgms/issues/6621) and [#6490](https://github.com/cfg-is/cfgms/issues/6490) (Amendment 3), Epic [#6900](https://github.com/cfg-is/cfgms/issues/6900) (Amendment 4).

---

## Context

ADR-021 §8 made automation terminal at `AssuranceMachine` and required a new ADR before any automated flow could do more. That flow now exists: a triage agent that starts on a PSA ticket-creation event with no human present, and gathers information from endpoints by running scripts.

Every script runs as SYSTEM. So the question is not what account a script runs as. It is **which approval a script or workflow needs before it can run without a per-action human tap**.

Three facts shape the decision:

1. MSPs keep their scripts in one git repository. Not every script in it should be runnable by automation.
2. Most MSPs do not sign scripts today. A per-version hash approval alone means every edit in git silently breaks automation until someone re-approves it in CFGMS.
3. A web-only admin builds workflows in the browser and holds no signing key.

## Decision

### 1. Content is tap-required by default; pre-approval is the exception

A script or workflow needs a per-action human tap to run or schedule, unless it is **pre-approved**. A pre-approved script or workflow can be run by an automation grant (§3) with no human present.

A script **requests** pre-approval with a declaration in its header comment block. The declaration is a request. The declaration is required in every approval mode: content without it is never run by an automation grant, whatever its signature or approval state. Whether it is enough to grant pre-approval depends on the library's approval mode (§2).

### 2. Each content library has an approval mode

| Mode | A new version becomes pre-approved when |
|---|---|
| `signed` (default) | It carries a valid signature from a key in the tenant's trusted script-signing keys. If the version is unsigned, or the tenant has no trusted keys, the version falls back to `approve`. |
| `approve` | An admin approves that exact version (content hash) with a presence tap. When the content changes, automation runs of it pause, admins are notified with a diff, and re-approval is one tap. |
| `comment` | The header declaration alone is sufficient. The repository's own access control is the only protection. |

Approval is always bound to a content hash. An approval never carries over to a different version.

**Changing a library's approval mode requires a presence tap and is audited.** It is a rarely touched setting that bounds the blast radius of a phished admin.

**The endpoint has the final say.** A steward whose `steward.cfg` sets `script_signing.policy: required` refuses unsigned content in every mode. An MSP can hold sensitive clients to signed content even when a library runs in `comment` mode.

### 3. Automation grants

An **automation grant** is a scoped machine principal, created once by an admin with a presence tap. All human approval happens when the grant is configured, never while it runs.

- **Reach:** a grant is created at a tenant (typically the MSP tenant) and may act in that tenant's subtree.
- **Per-run tenant lock:** each run is bound to exactly one tenant — the tenant of the triggering event (for example, the PSA ticket's client). A run can never act in a second tenant and never crosses a tenant boundary (ADR-025).
- **Actions:** read operations and running pre-approved scripts and workflows. Nothing else. Every other action — config push, service control, terminal, and every permission with a presence requirement — stays human-only.
- **Expiry and revocation:** a grant has no forced expiry: it lasts until it is revoked, and its creator may choose an end date ([Amendment 2](#amendment-2-2026-11-25-a-grant-has-no-forced-expiry), 2026-11-25). A grant can be revoked at once. Every run is audited under the grant's identity and the triggering event.

Schedules and triggers: see [Amendment 3](#amendment-3-2026-12-05-schedules-triggers-and-the-access-their-runs-get) (2026-12-05). Runs a grant triggers: see [Amendment 4](#amendment-4-2026-12-19-a-run-is-a-trigger-permissions-sit-on-the-content) (2026-12-19).

### 4. Workflows published in the browser are signed by the publishing tap

Publishing a workflow version from the web UI requires a presence tap. The WebAuthn assertion is made over the hash of the exact workflow version, using the same ceremony as operator-payload signing (#3695). The assertion **is** the version's signature. The controller stores it with the version and verifies it before any automated run.

Note (2026-12-12): the envelope the assertion signs also carries, for each library script version the version's script steps reference, that script version's approval hash in the workflow's tenant. Publishing refuses a reference that does not resolve, and a published script step runs only the bound script version at the bound hash (Epic #6604).

The controller holds no workflow-signing key. A compromised controller therefore cannot mint a pre-approved workflow version on its own.

Automated runs execute a pinned, approved version, never "latest". An edit that is not yet published by a tap cannot run without a human.

Workflows synced from git follow the same three approval modes as scripts.

### 5. ADR-021 §8 is amended

§8's "no exception mechanism" is replaced by this ADR. Machine principals have exactly two elevation paths: automation grants (§3) and the rollout credential ([Amendment 1](#amendment-1-2026-11-10-rollout-credential-for-continuous-deployment)). Automation grants never reach a permission that requires presence.

[Amendment 3](#amendment-3-2026-12-05-schedules-triggers-and-the-access-their-runs-get) (2026-12-05) adds a third path: the set-up grant of a schedule or trigger.

Note (2026-12-19): [Amendment 4](#amendment-4-2026-12-19-a-run-is-a-trigger-permissions-sit-on-the-content) removes the set-up grant. What a run may do is the declared list of its content version.

This ADR governs machine principals only. AI agents that act as operators are treated as users with their own accounts, not as machine principals.

Note (2026-12-05): the rule for agent user accounts is ADR-021 [Amendment 10](021-identity-assurance-levels.md#amendment-10-2026-11-11-software-authenticators-for-dedicated-agent-accounts-epic-6075), [Amendment 11](021-identity-assurance-levels.md#amendment-11-2026-11-13-a-software-authenticator-on-a-dedicated-root-scope-agent-account-issue-6225) and [Amendment 12](021-identity-assurance-levels.md#amendment-12-2026-11-13-server-verified-tpm-attestation-for-a-root-agent-accounts-software-authenticator-issue-6227) (Epic #6075).

## Non-Goals

- **Limited (non-SYSTEM) run accounts on endpoints.** All scripts run as SYSTEM. This may be revisited later.
- **Remediation by automation.** Fix actions stay human-tapped in this version.
- **Ticket-scoped access.** An investigation scoped to one ticket, with devices added as they are confirmed in scope, is a later refinement of §3. It narrows a grant and does not replace it.

## Consequences

**Positive**
- A triage agent can work end to end from a PSA event with no human in the loop, inside a bounded scope.
- Signed libraries update from git with no CFGMS re-approval.
- An unsigned git edit cannot silently change what automation runs, except in the opt-in `comment` mode.

**Negative / costs**
- `approve` mode pauses automation on every content change until someone taps.
- `comment` mode makes repository write access equal to fleet-wide SYSTEM execution through automation. This is opt-in, the mode change is tapped and audited, and stewards can refuse it.
- A new principal type (automation grant) touches RBAC, assurance, audit and tenant scoping.

## Prerequisite

Saved-script (library) runs must work end to end before any of this is built: the controller must wire the script library and forward the library script's identity and signature to the steward (Issue #5422).

---

## Amendment 1 (2026-11-10): Rollout credential for continuous deployment

**Implementation status:** not yet built. Delivered by fix [#6053](https://github.com/cfg-is/cfgms/issues/6053) (binary approval) and stories [#6065](https://github.com/cfg-is/cfgms/issues/6065), [#6066](https://github.com/cfg-is/cfgms/issues/6066), [#6067](https://github.com/cfg-is/cfgms/issues/6067), [#6068](https://github.com/cfg-is/cfgms/issues/6068) and [#6069](https://github.com/cfg-is/cfgms/issues/6069) under Epic #5980.

### Context

Continuous deployment publishes a steward binary, approves it and rolls it out with no human acting per build. Ordinary API keys can already publish binaries, dispatch upgrades and start rollouts (#5298 kept them working). They cannot approve a binary: the approve route requires a presence tap and refuses machine principals (#6053), and every upgrade path requires an approved binary. §3 grants do not cover this either, because their actions are limited to reads and pre-approved content.

### Decision

1. **Rollout credential.** A rollout credential is an API key with the explicit kind `rollout`, stored on the key record. Only a dedicated route sets the kind; the generic API-key route cannot. An admin mints it once with a presence tap and must already hold every permission it receives. It is bound to the admin's tenant, has a required expiry within a fixed maximum, is shown once and can be revoked at once. The kind is never inferred from a permission set.
2. **Permissions.** Exactly `installer:publish:steward`, `installer:dispatch:steward`, `installer:read` and `monitoring:write-markers`. It cannot approve a binary through the approve route, change any setting or mint credentials.
3. **Per-cell opt-in.** Each controller cell has an "unattended rollouts" setting. It is off by default, changing it requires a presence tap, and every change is audited. While it is off, the rollout credential is refused on binary publish, upgrade dispatch and rollout start. The setting does not affect other API keys.
4. **Automatic approval.** A binary published by the rollout credential while the setting is on, whose publisher signature verified at publish, is approved automatically. The approval is a durable record bound to the SHA-256 of those bytes, with `approved_by` set to `unattended:<credential-id>`, and it is audited as its own action. Different bytes need a new approval. Turning the setting off later does not revoke approvals already recorded.
5. **Accepted for any deployment.** This is the accepted continuous-deployment path for every cell, including hosted SaaS cells. Each cell opts in through its own setting.

### Threat-model bounds

A stolen rollout credential:

- can roll out only binaries signed by a publisher key the controller already trusts; the credential holds no signing key;
- cannot reach a steward that verifies signatures itself (`module_trust.mode: strict`) with anything that steward does not trust;
- acts only within its tenant;
- stops working when it expires, is revoked, or the cell's setting is turned off;
- leaves an audit record and a deploy marker for every publish, approval, rollout and halt.

The cell setting is the rarely touched control that bounds this. A phished admin who turns it on must tap, and the change is audited.

### Consequences

- Continuous deployment needs one tapped setup step per cell (mint the credential and turn the setting on), then runs with no human per build.
- A second machine principal kind exists beside automation grants, and RBAC, assurance and audit treat it explicitly.
- The publisher signing key, not the credential, is the trust root for what reaches stewards. Protecting that key is the deployment pipeline's responsibility.

---

## Amendment 2 (2026-11-25): A grant has no forced expiry

**Status:** Accepted · **Deciders:** Founder · **Amends:** §3, "Expiry and revocation"

### Context

§3 gave every grant an expiry, and the controller required one of at most 90 days. All human approval for a grant happens when it is configured (§3). A forced end date stops a working automation on that date with nobody acting, unless a person renews the grant in time.

### Decision

1. **No forced expiry.** A grant has no end date that the product forces. It lasts until a person revokes it.
2. **An end date is optional.** The person who creates a grant may choose an end date. There is no maximum. An end date in the past is refused.
3. **Revocation is unchanged.** A grant can be revoked at once. The controller checks the grant on each run, so a revoked grant stops on its next call.

### Unchanged

- Creating a grant requires a presence tap (§3).
- Reach, the per-run tenant lock and the permitted actions (§3).
- Every run is audited under the grant's identity and the triggering event (§3).
- A grant runs only pre-approved content, and an approval is bound to one content hash (§1, §2, §4).
- The rollout credential keeps its required expiry within a fixed maximum ([Amendment 1](#amendment-1-2026-11-10-rollout-credential-for-continuous-deployment)).

### Does not decide

Which actions a workflow may give an agent. The "Actions" rule of §3 stands as written.

### Consequences

- An automation that a person set up keeps running until a person revokes its grant.
- The credential of a grant with no end date stays usable until the grant is revoked. Revocation, the check on each run and the audit record of every run bound it; see [residual risk (h)](../../security/automation-grants.md#h-a-grant-has-no-maximum-age).

---

## Amendment 3 (2026-12-05): Schedules, triggers and the access their runs get

**Status:** Accepted · **Deciders:** Founder · **Amends:** §3 and §5 · Built by epics #6621 and #6490

Note (2026-12-19): points 2, 3, 5, 7 and 8, the threat-model bounds and the Consequences are changed by [Amendment 4](#amendment-4-2026-12-19-a-run-is-a-trigger-permissions-sit-on-the-content).

### Context

§3 lets only an automation grant act with no person present, and only for reads and pre-approved content. Schedules and triggers already start workflows and scripts with no person present. Today such a run has no principal: nothing records on whose authority it acts, and nothing checks that authority when it fires. A scheduled script also cannot call the API, because the steward must not hold standing API access (founder decision 2026-12-01).

### Decision

1. **A schedule or trigger runs on its owner's authority.** The person who creates it is its owner. Creating it, or changing its scope or its grant, needs a presence tap and `workflow:execute` in every tenant it names. Its scope is always inside the owner's subtree and is never taken from workflow inputs, trigger payloads or a script.

2. **The set-up grant.** When the owner sets it up, the owner chooses the permissions its runs get: the set-up grant. Its runs, both the workflow steps and the API calls of the scripts it starts, act with exactly those permissions in the run's tenant, and with nothing more.
   - The set-up grant may hold any permission that the owner holds in that tenant and that needs no presence tap.
   - It never holds config push, service control, terminal (remote shell), or the creation of a key or a grant (API keys, automation grants, set-up grants), whatever the owner holds.
   - A schedule or trigger with no set-up grant gives its runs no API access.
   - The set-up grant, who set it and when are stored with the schedule or trigger and audited.

3. **One check when it fires.** Each time a schedule or trigger fires, one authorization point checks, before the run starts, that the owner is still active, that the owner still holds each granted permission in the target tenant, and that the schedule or trigger is not revoked. A failed check stops that run, records why, and fails closed. There is one such point; later rules extend it and do not add a second one.

4. **Pinned content.** A schedule or trigger runs a pinned, published version, never "latest" (§4). The content rules of §1 and §2 apply unchanged.

5. **Script runs reach the API through the relay, with no key.** A script run started by a schedule or trigger gets no API key. It calls the API through the steward's relay, and the controller serves each call with the set-up grant's permissions for that one run. That access ends when the run reports done, when the script's timeout passes, when the send to the steward fails, and when the check of point 3 would fail. A script run that a person starts gets the same bounds: no presence permission, none of the never list of point 2, only the run's tenant, and the same end of access.

6. **One run, one tenant, also across clients.** A run is locked to exactly one tenant (§3). When an MSP runs one workflow across all or chosen client tenants, the controller makes one run per client tenant. Each run is locked to its tenant, has its own outcome and audit record, and one failure does not hide the others. No run includes a tenant outside the MSP.

7. **Shared workflows and manual runs.** An MSP may make a published workflow available to its client tenants. A user in a client tenant who holds `workflow:execute` may run it in their own tenant, at its pinned version, and cannot edit it; editing stays with the tenant that owns it. A person's manual run targets one tenant inside the person's subtree, chosen explicitly, and runs with the person's own permissions. A root caller still needs an ADR-025 crossing.

8. **Automation grants are unchanged.** A schedule or trigger may run under a named automation grant instead of a set-up grant. The run then keeps the §3 actions of that grant: reads and pre-approved content.

### Threat-model bounds

- An admin account may be phished for a short time. Setting up a schedule or trigger needs a presence tap, so a stolen session without the passkey cannot create one.
- A phished admin who can tap can set up a schedule with the admin's untapped permissions. It is bounded by the never list, audited, revocable at once, and stopped by the point-3 check when the owner loses a permission or is disabled. This risk is accepted.
- No device holds standing API access. Access exists for one run only.
- A permission that needs presence is never given to a run (§5).

### Unchanged

- §1 and §2: what content may run with no person present.
- §3 for automation grants: reach, the per-run tenant lock and their actions.
- §4: tap-signed publication, verified before every automated run.
- Amendments 1 and 2.

### Consequences

- A scheduled or triggered workflow can do what its owner chose at set-up, within the bounds above, across the owner's clients one run per client.
- A scheduled script can call the API for the length of one run, with no key on the device.
- Every schedule and trigger has an owner and a recorded grant, and every fire is checked and audited.
- Each new run of a schedule depends on its owner's account staying active. When an owner leaves, the owner's schedules stop until someone else takes them over.

## Amendment 4 (2026-12-19): A run is a trigger; permissions sit on the content

**Status:** Accepted · **Deciders:** Founder · **Amends:** §1, §2, §3, §5 and Amendment 3 · Built by epic #6900

### Context

Amendment 3 put what a run may do on the schedule or trigger: a set-up grant chosen by its owner. A library script could also start through three routes with separate rules: the direct run, the automation grant's script run and the workflow script step. Each new rule had to be built three times, and the set-up grant was chosen again for each schedule. The founder decided that a run is a trigger, not a save, and that what content may do is checked on the content.

### Decision

1. **One way in.** A library script runs on a steward only as a step of a workflow run. Run now, a schedule, an event trigger and an automation grant each start a workflow run. Inline commands and steward actions, which a present person signs for one action, keep their own routes and are not workflow runs.

2. **A run is a trigger.** When a run starts, one check decides that the person, or the schedule, trigger or grant, may trigger that content in that tenant and is not revoked. Nothing else is checked at start. Creating a schedule or trigger stays a tapped act (Amendment 3 point 1). It decides who may trigger which content, where. It does not choose what the run may do.

3. **Run now is one tap.** Run now of a library script triggers a one-step workflow built from that script version. Targets and parameter values are run inputs, never content. Once a person has published the script version with a tap, a tech runs it now with one tap and needs only the right to trigger it. Taps for content sit at content time, never at run time.

4. **Permissions sit on the content.** Each script and workflow version carries a declared list of what it may do: its API actions and its steward actions. When a person saves or approves the version in cfg, each item is checked against that person, who must hold it. The list may hold any permission that person holds, also one that needs a presence tap. A version that widens the list is checked again. A run never does more than its version's list and the script basic set, and acts only in its run's tenant.

5. **The script basic set.** Every script may run on the endpoint and write the custom DNA properties that an admin defined in cfg, on the asset it runs on. That is all. A script never reads DNA. A value it needs from DNA is a declared parameter, filled by the controller at dispatch and passed as a parameter or an environment variable. The script body is never changed.

6. **Received content brings no authority.** A script received through git sync, a share-down or an import has the basic set only. A received workflow may run its script steps, each with the basic set, and nothing else. More takes effect only after a person edits the content's properties in cfg and holds each item. The approval modes of §1 and §2 decide whether the bytes may run; they never add permissions.

7. **Step acts have permissions.** Running a cloud workflow module, an outbound HTTP, SaaS API or webhook call, sending a notification, creating an approval gate, and the cluster-policies write of a resource move each have their own permission. They go on the declared list like any other item.

8. **Relay access is the run's.** A script step reaches the API only through the steward's relay, with no key on the device. The controller serves each call with the run's permissions for that one run. The relay accepts only that run's script process and its children. Access ends when the run reports done, when its timeout passes, when the send to the steward fails, and on any revocation, also for a run that already fired.

9. **Automation grants are triggers.** A grant decides what pre-approved content it may trigger and in which tenants: its reach and the per-run tenant lock of §3 stay. A run it triggers acts with its content's list and the script basic set, like any other run. The grant's own direct actions stay reads and triggering pre-approved content.

10. **What a person set up keeps working.** When a person's access changes or ends, the schedules and triggers they set up, the content lists they approved and the versions they published keep working by default. The admin who makes the change is offered the option to revoke them. A revocation stops all of them at once and ends access at once, also for a run that already fired. A root-owned trigger in an MSP tenant still acts only while an ADR-025 crossing is active.

11. **A locked steward.** Only a one-step script workflow that a person runs now reaches a locked-down steward. Its script runs, but the relay serves it no API calls. Schedules, events and grants never reach a locked steward.

### Threat-model bounds

- A phished admin who can tap and edits content in cfg can give it any permission that admin holds, also a permission that needs presence. Runs of that content can use it many times. This risk is accepted.
- It is bounded by: an edit in cfg by a person who holds each item (a git push, share-down or import adds nothing); the audit of each list change and who approved it; one tenant per run; access for one run only; a revocation that ends access at once; and the option to revoke at an owner change. A response to a compromise must use that option.
- Steward-side settings still bound the endpoint: `module_trust.mode: strict`, `script_signing.policy: required` and the baked-in publisher identity cannot be changed by a cfg push alone.
- No device holds standing API access.

### Replaces

- Amendment 3 point 2 (the set-up grant and its never list).
- Amendment 3 point 3, the stop when the owner is no longer active or no longer holds a permission. The check that the schedule or trigger is not revoked stays.
- Amendment 3 point 5, the set-up grant's permissions and the never list. The end of access stays and is extended by point 8 above.
- Amendment 3 point 7, "runs with the person's own permissions". A person's manual run needs the right to trigger, and the content's list applies.
- Amendment 3 point 8.
- Amendment 3 threat-model bounds, second and fourth bullets, and its Consequences.
- §3 "Actions" and §5 "Automation grants never reach a permission that requires presence", for the runs a grant triggers. The grant's own actions are unchanged.

### Unchanged

- §1 and §2: the approval modes decide what bytes may run with no person present.
- §4: tap-signed publication, verified before every automated run. A script step outside an automation grant runs only from content a person published with a tap.
- Amendment 3 points 1, 4 and 6: scope is never taken from inputs, payloads or a script; pinned content; one run per tenant.
- ADR-006: the steward's four execution paths.
- Amendments 1 and 2.

### Does not decide

- Delivery of events from outside the controller (an inbound route). That is its own decision.

### Consequences

- Every run, whatever starts it, passes the same start check and acts with what its content declares.
- A tech runs a published script now with one tap.
- A scheduled or triggered script can call the API for the length of one run, with no key on the device.
- An owner's departure does not stop their schedules unless an admin chooses to revoke.
