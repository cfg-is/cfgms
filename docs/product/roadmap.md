# CFGMS Development Roadmap

The [vision](vision.md) owns product intent. This page owns release priorities,
existing-work pointers and remaining scope decisions. Issues own executable work;
[CHANGELOG.md](../../CHANGELOG.md) owns release history. Reconcile source and
current issue scope before scheduling: a release outcome is not a new build task,
and implementation is not proof of runtime verification or release readiness.

## Active SaaS release priorities

No dates or version numbers are assigned here. API-first delivery ships each
capability on the web UI and `cfg` together; any `cfg` command named in user
documentation exists with the documented behaviour. Limited shipped module
coverage is acceptable; silent failures are not.

### Early beta

| Outcome | Existing foundation and next scope decision |
|---------|--------------------------------------------|
| Windows, macOS and Linux stewards | Reuse native-platform CI, installer and launcher recovery work. [#6572](https://github.com/cfg-is/cfgms/issues/6572) owns the verification for Windows and Linux: a repeatable check that a steward installs, upgrades and reconnects. The macOS steward is built and not proven; its proof is required before go-live and is not part of #6572. This is proof of the existing path, not another generic platform epic. |
| Interactive stored-DNA and live-query workspace | Fleet search/DNA views and questions over fact kinds exist: `POST /api/v1/query`, `cfg query` and the web page `/query`. Raw queries over the tables of a query set exist in the REST API (`POST /api/v1/query/raw`), in `cfg query raw` and on the page `/query`. Delivered foundation: [#5460](https://github.com/cfg-is/cfgms/issues/5460) (the web query screen) and [#6439](https://github.com/cfg-is/cfgms/issues/6439) (query completeness: matched, answered, not reached, failed). Stewards run live queries themselves with the pinned osquery ([osquery module](../architecture/modules/osquery.md)); proven with the real binary on Linux, and the live fact kinds also on a Windows Server host. [#6542](https://github.com/cfg-is/cfgms/issues/6542) owns the remaining scope: the full fleet-wide query journey, freshness and partial results, built on that foundation without duplicating it. A question and a raw query need a strong sign-in and no presence tap. Scope boundary for that work: a technician runs a live query and can write their own query, limited to the reviewed safe tables in the query set applied to their role. |
| General read-only investigation agent | Reuse cockpit #2854, evidence cards and case updates. [#6489](https://github.com/cfg-is/cfgms/issues/6489) owns hypothesis/tool iteration, a shared operator input and open-question cards; existing findings rendering does not establish those capabilities. |
| Microsoft 365 integration | Reuse directory inventory/convergence and read surfaces under [#5497](https://github.com/cfg-is/cfgms/issues/5497). Exact beta operations remain a product scope decision. |
| Tenant baselines, read and compare | Per-tenant software baselines with client and device exceptions; Microsoft 365 tenant security settings and Intune policies read and compared across tenants with drift reported, without enforcement yet. [#6450](https://github.com/cfg-is/cfgms/issues/6450) owns the software baseline, which comes first inside new-computer setup; [#6449](https://github.com/cfg-is/cfgms/issues/6449) owns the Microsoft 365 and Intune read and compare. |

#### Early-beta delivery enablers

These do not add operator features. They are how merged changes are validated
continuously on a running deployment before beta users depend on them.

| Enabler | Existing work and boundary |
|---------|----------------------------|
| Continuous deployment to a test cell | [#5980](https://github.com/cfg-is/cfgms/issues/5980): a pull-based flow on the test cell's own infrastructure builds, signs with a test-cell key and deploys the newest green `develop` revision to the controller and, when steward code changed, the steward fleet, with automatic rollback. CI publishes no per-commit artifacts or signed releases. Delivered foundation for steward auto-rollout: [#5976](https://github.com/cfg-is/cfgms/issues/5976) and [#5977](https://github.com/cfg-is/cfgms/issues/5977) keep steward rollouts and steward upgrade records in the shared database. Production deployment is out of scope. |
| Zero-downtime schema evolution | Delivered under [#5978](https://github.com/cfg-is/cfgms/issues/5978): the N/N-1 expand/contract rule that lets schema changes ship under continuous rolling deploys, documented in [storage architecture](../architecture/storage-architecture.md#schema-evolution-n--n-1). Every later schema change follows that rule. |
| Test-cell observability and alerting | [#5979](https://github.com/cfg-is/cfgms/issues/5979): signals, deploy markers, retained history and an alert sink that an agent operations session consumes. Thresholds are measured before they are set. |
| Continuous load and chaos | [#5981](https://github.com/cfg-is/cfgms/issues/5981) runs low-footprint virtual and real stewards against the test cell continuously. [#5982](https://github.com/cfg-is/cfgms/issues/5982) runs scheduled fault injection checked against steady-state hypotheses. |
| Agent user accounts | An AI agent that owns the test cell (deploys, exercises every user flow, runs high-velocity QA) acts as a **user**, not a machine principal: its own named account, roles, tenant and environment scope, audit records marked as agent, and a human able to disable it. A presence tap proves the account holder approved the action, not that a human is present; synced and password-manager passkeys are already allowed, so an agent's software passkey carries the same assurance. A later per-tenant policy may require hardware-bound passkeys, which would also exclude agent software passkeys. Delivered foundation, built under [#6075](https://github.com/cfg-is/cfgms/issues/6075): the software authenticator for a dedicated agent account under a default-off controller policy, headless step-up, and the software-authenticator marker on audit records ([ADR-021](../architecture/decisions/021-identity-assurance-levels.md) Amendments 10–12; [agent onboarding](../administration/agent-onboarding.md)). Remaining: the live end-to-end run on a test cell that #6075 stays open for, which waits for [#5980](https://github.com/cfg-is/cfgms/issues/5980); marking every agent account as an agent identity, where the controller marks only the root-scope agent principal and each software-authenticator use; and the decision in [#6489](https://github.com/cfg-is/cfgms/issues/6489) on whether an investigation run acts under an agent account. Continuous deployment itself uses the API-key rollout credential (ADR-036 Amendment 1). |

The deploy agent, load harness and chaos runner live in the
[cfgms-tooling](https://github.com/cfg-is/cfgms-tooling) repository. Product
hooks stay in this repository. Test-cell environment details are kept out of
both.

### Launch

| Outcome | Remaining acceptance or scope boundary |
|---------|---------------------------------------|
| Reliable updates, queries and shipped operations | Preserve steward identity/connectivity through controller/steward updates. Agree measured quality targets for live queries and shipped modules/workflows. Verify failed/missed operations are visible with optional alerts; retry/error handling is composable. Advanced recovery is not a blanket V1 gate. |
| M365 onboarding/offboarding and licensing | User/group lifecycle, details, licensing and basic membership. Delivered foundation: [#5563](https://github.com/cfg-is/cfgms/issues/5563) (user create, enable/disable and group membership; it left out licenses, deletion and password reset). [#6467](https://github.com/cfg-is/cfgms/issues/6467) owns the launch scenarios that add licensing, offboarding actions, password reset and deletion. |
| New-computer setup on Windows, macOS and Linux | CFGMS stands on its own: the steward enrolls a new device and converges it to its tenant baseline (applications, settings, users, security) with live per-step progress and a completion report, faster and with more visibility than MDM provisioning. Autopilot or another MDM may deploy the steward; Intune keeps the MDM functions, and everything an agent can do on the device is done by the steward. CFGMS is not an MDM. [#6450](https://github.com/cfg-is/cfgms/issues/6450) owns this outcome. |
| Application install and configuration | Native package managers only: winget, Chocolatey (opt-in, never the community feed by default), Homebrew, apt, dnf, yum and pacman, which the stdlib `package` module already selects. Verify install, removal, version and drift on each platform; Homebrew refuses to run as root, so verify the macOS path runs as the Homebrew owner. A CFGMS package repository and per-application management are not launch scope. [#6451](https://github.com/cfg-is/cfgms/issues/6451) owns this outcome. |
| Patch management | OS and third-party patching through approval rings with a per-client compliance report. [#6452](https://github.com/cfg-is/cfgms/issues/6452) owns this outcome. |
| Microsoft 365 and Intune baselines enforced | Declared Microsoft 365 tenant security settings and Intune policy baselines applied across tenants with drift detection and remediation through approved policy change. [#6449](https://github.com/cfg-is/cfgms/issues/6449) owns this outcome, after its early-beta read and compare. |
| Starter monitoring and alerts | A small built-in alert set (disk, services, endpoint protection health, offline devices) feeding alert lifecycle, PSA sync and the cockpit. Full threshold-monitoring parity with an RMM is not a launch gate. [#6457](https://github.com/cfg-is/cfgms/issues/6457) owns the alert set and the alert lifecycle inside CFGMS; syncing that lifecycle to PSA tickets belongs to the connector epics ([#6466](https://github.com/cfg-is/cfgms/issues/6466), [#6456](https://github.com/cfg-is/cfgms/issues/6456)). |
| Prebuilt MSP workflows | Onboard user, offboard user and new computer, adaptable by MSPs, on the existing workflow engine. [#6453](https://github.com/cfg-is/cfgms/issues/6453) owns the three workflows; the capabilities they compose are built by their own epics, among them [#6467](https://github.com/cfg-is/cfgms/issues/6467) and [#6450](https://github.com/cfg-is/cfgms/issues/6450). |
| Prebuilt reports | Patch, asset and compliance reports across all authorized tenants, filterable by tenant, with scheduling. [#6448](https://github.com/cfg-is/cfgms/issues/6448) owns the reports; the patch data they show comes from patch management ([#6452](https://github.com/cfg-is/cfgms/issues/6452)). |
| Remote control | Launch a ScreenConnect session from the asset view. On Windows, a just-in-time Remote Desktop tunnel from the technician's localhost to the device over the steward's existing mutual-TLS connection: per-session authorization with a presence tap, short-lived, audited, no inbound port on the device. The tunnel is the remote-shell execution path, so it follows that path's authorization contract. CFGMS does not build a remote-desktop protocol. [#6454](https://github.com/cfg-is/cfgms/issues/6454) owns this outcome. |
| SaaS onboarding and metering | MSP sign-up, steward deployment through the MSP's existing RMM, and usage metering by endpoint and tenant. [#6455](https://github.com/cfg-is/cfgms/issues/6455) owns this outcome. |
| PAX8 | Subscription visibility/audit and procurement/quantity changes as onboarding/offboarding workflow steps, subject to API capabilities and subscription terms. [#6491](https://github.com/cfg-is/cfgms/issues/6491) owns this outcome. |
| HaloPSA | Ticket/client/asset context for the cockpit, license-count reconciliation and configurable bidirectional alert lifecycle workflows. Halo embedding is exploratory, not a launch gate. [#6466](https://github.com/cfg-is/cfgms/issues/6466) owns this outcome and defines the shared PSA connector contract that every PSA connector implements. |
| Second PSA connector | Autotask or ConnectWise Manage with the same alert lifecycle and context scope as HaloPSA; which one is a scope decision. [#6456](https://github.com/cfg-is/cfgms/issues/6456) owns it as a second implementation of the shared PSA connector contract from [#6466](https://github.com/cfg-is/cfgms/issues/6466). |
| Unattended ticket triage | [#6525](https://github.com/cfg-is/cfgms/issues/6525) owns the outcome: a new PSA ticket gets a triage note from an agent with no person present, after an MSP admin set up the triage workflow once. [#6520](https://github.com/cfg-is/cfgms/issues/6520) owns the step that lets such a workflow ask about endpoints with no person present. Boundary: the agent only reads. It sends no SQL: it asks the one endpoint-facts interface ([#6542](https://github.com/cfg-is/cfgms/issues/6542)) for a kind of fact within the approved query set a person assigned to it, and the controller decides whether the answer needs a live query. The MSP supplies its own model credential. Triage depends on separate epics and does not rebuild them: the PSA connector ([#6466](https://github.com/cfg-is/cfgms/issues/6466)), the investigation agent ([#6489](https://github.com/cfg-is/cfgms/issues/6489)), authorized automation ([#6490](https://github.com/cfg-is/cfgms/issues/6490)) and the endpoint-facts interface (#6542). |
| Authorized automation and investigation | Delivered foundation: [#5421](https://github.com/cfg-is/cfgms/issues/5421) built scoped automation grants and pre-approved scripts and workflows ([ADR-036](../architecture/decisions/036-scoped-automation-grants-and-pre-approved-content.md)). [#6490](https://github.com/cfg-is/cfgms/issues/6490) owns trigger/schedule scope, caller-bounded manual runs, fire-time revocation, delegated reuse and authorized MSP-wide workflows, reconciled with ADR-036 and [ADR-025](../architecture/decisions/025-tenant-access-boundary.md); it covers approval and authorization foundations, not the triage agent or PSA connector. The vision owns incident/problem escalation, evergreen filters, read-only investigation and additive ticket-update rules. Event delivery to event triggers (webhook and SIEM) from outside the controller is roadmap scope: no inbound route reaches them. |

Halo knowledge base and Notion are the initial knowledge sources; exact release
timing remains open. Additional major PSA/documentation connectors are fast-follow
candidates, not automatic launch requirements.

### Existing implementation owners

Use these paths to ground planning rather than maintaining a parallel story-status
ledger here. Fetch current issue scope/status when acting on a reference.

- [Fleet overview](../../web/src/fleet/FleetOverview.tsx) filters the displayed
  page; [fleet question API](../../features/controller/api/handlers_osquery.go) asks
  stewards, which check and run the queries, and reads stored facts, with an outcome and the
  rows of each device. Neither alone establishes the
  intended iterative workspace.
- [Cockpit view](../../web/src/cockpit/CockpitView.tsx),
  [investigation rail](../../web/src/cockpit/InvestigationRail.tsx) and
  [evidence canvas](../../web/src/cockpit/EvidenceCanvas.tsx) own current surfaces.
  [#6489](https://github.com/cfg-is/cfgms/issues/6489) owns the agent and shared-input scope that builds on them.
- [M365 inventory and convergence](../../features/controller/directory/),
  [directory web views](../../web/src/directory/) and
  [M365 modules](../../features/workflow/modules/m365/README.md) provide existing
  paths. #5561–5563 cover inventory/convergence/writes; #5557/#5558/#5565 cover
  API/CLI/web reads. #5566 covers browser one-time password reveal.
- [Launcher lifecycle](../../cmd/cfgms-steward-launcher/lifecycle_test.go) and
  [fleet upgrade tests](../../test/e2e/fleet/launcher_upgrade_test.go) cover recovery
  scenarios; inspect actual runs for release acceptance. [Execution persistence](../../features/workflow/engine_execution_store.go)
  provides workflow record infrastructure, not proof that every missed trigger or
  restart scenario is handled.
- #5549 covers drift controls through the wire and per-module overrides; it
  excludes per-resource overrides. Reconcile that remaining granularity with the
  vision instead of claiming the full control model is delivered.

### Launch stretch

Network management (Outpost) and a network-experience slice of DEX share equal
priority. Neither is a launch gate; both are built opportunistically when the
main pipeline has capacity (for example during bug hunting or manual testing),
and otherwise follow shortly after launch.

| Outcome | Scope boundary |
|---------|----------------|
| Network management | Cloud-managed network equipment through vendor APIs as workflow modules (declared state and drift). On-premises discovery, topology in the entity graph, configuration backup and change detection through `outpost` modules running on a steward host (ADR-006); this needs an ADR for the outpost runtime and per-job, device-scoped credential release. SNMP collection reuses permissively licensed open-source components embedded, or copyleft components only as separate processes, so the commercial embedding licence stays possible. Polled metrics need a storage decision. |
| Network experience: call quality and DNS | Answer whether poor call or application quality is caused inside the client's network, using Microsoft 365 call records, steward per-segment probes (device, gateway, ISP edge, service edge), Wi-Fi and adapter state, and network-device counters, correlated in the cockpit. End-user DNS health: per-resolver latency, timeouts, failures and misconfigured resolver sets on all three platforms. Collection overhead is measured before it is committed. |

### Deferred priorities

DEX experiences beyond the network-experience slice, self-hosting and standalone steward product work, and
broader M365 coverage are deferred. Existing code and accepted
contracts remain reusable. Version/date assignments, numeric quality targets and
exact lifecycle actions require evidence and explicit scope decisions.

## Deferred capability direction

DEX should establish application/device baselines, experience timelines and
hardware recommendations based on observed performance. Scoring, correlation,
predictive recommendations and experience-driven remediation require measured
signals and validated collection overhead. Detailed collection technology and
numeric budgets need evidence before commitment. Cross-client aggregation needs
an explicit authorization and consent design.

Graph and temporal contracts already live in
[ADR-017](../architecture/decisions/017-dna-composition-and-sync.md),
[ADR-022](../architecture/decisions/022-entity-graph-model-and-access-contract.md)
and [ADR-023](../architecture/decisions/023-entity-graph-storage-shape.md).
These remain relevant to current queries and investigations; deferring DEX does
not defer existing graph contracts. Future simulation and expanded discovery
must build on those contracts rather than introduce a parallel model.

Outpost provides network observation and management (see Launch stretch) and
future proxy/cache capabilities.
Additional SaaS, PSA, RMM and knowledge connectors follow demand and beta feedback.
Candidates include broader M365 services, other cloud suites, Zoom call-quality
reporting, whichever of ConnectWise Manage and Autotask is not the second launch
PSA connector, SyncroMSP, ScreenConnect, Datto RMM, IT Glue and Hudu. These are actual
integration candidates, not launch commitments or examples of fictional clients.

## Unscheduled candidates requiring reconciliation

These preserve capability requests from the prior backlog without retaining its
stale claims about what is missing. They are not new unchecked build tasks.
Before scheduling, inspect current source, accepted decisions and open/closed
issues; remove candidates already delivered or covered elsewhere.

| Area | Candidate outcome and current source of constraints |
|------|----------------------------------------------------|
| Controller operations | Online backup/restore; steward recovery across controller peers consistent with ADR-007, ADR-013 and ADR-031. |
| Recovery and workflow debugging | Progressive rollback, health verification, resume/retry and live workflow debugging. Reuse current rollback and execution infrastructure; advanced recovery is not a blanket launch gate. |
| Configuration composition | Conditional inheritance, templates and expressions using DNA; reconcile existing DNA-filtered role matching before defining new behavior. |
| Credentials and trust | Local-user credential distribution/rotation, script publisher-chain verification, operator signing and enrollment proof. Check current secret/trust decisions and security work before declaring gaps. |
| Directory expansion | AD custom schema and broader directory operations beyond the existing #5497 scope, including comparing two directories (for example on-premises AD against M365) and OU hierarchy / domain DNA, both built on stored directory DNA; reconcile removed or renamed modules before proposing build work. |
| Operator administration | Terminal-session controls and credential-store coverage; inspect current API/CLI/web implementations rather than infer absence from old docs. |
| Module platform coverage | Backend-specific stdlib and runner coverage plus missing inventory facts, evaluated individually against current module code and tests. |
| Authorization | Effective role grants and revocation, reconciled with the current request path and scoped automation design. |
| Endpoint live operations | Process/service telemetry, control and remote shell: reuse existing asset tabs and epic #2738; assess remaining gaps from reachable code and current issue scope. |

## Release and architecture references

Use [Versioning Policy](../development/versioning-policy.md) for release rules,
[CHANGELOG.md](../../CHANGELOG.md) for released history, and
[LICENSING.md](../../LICENSING.md) for licensing. No new LTS or compatibility
promise is introduced by this roadmap.

Architecture belongs in [operating models](../architecture/README.md) and
[accepted decisions](../architecture/decisions/README.md), rather than duplicated
roadmap architecture sections. Epic readiness and verification terminology live
in [Product Planning](../development/product-planning.md).

## Capability Tags

Feature work is tagged with the **product capability that consumes it** — the end-in-mind, not the topic. Tags are **multi-valued**: a story that serves several capabilities carries all of them, and a multi-tag story is a signal that it is *foundational* — its schema/interface must satisfy every listed consumer at once. This is how the twin's and DEX's Tier-1 data-model commitments get built in early instead of retrofitted.

Controlled vocabulary (grows deliberately, not ad hoc):

- `cms` — core config management: desired-state convergence, drift, modules
- `twin` — digital twin: entity model, topology graph, temporal state, simulation
- `dex` — digital employee experience: endpoint experience signals, baselines, root-cause
- `workflow` — automation / workflow engine
- `directory` — identity & directory services (M365, AD/Entra)
- `web` — web UI and visualization surfaces
- `msp` — MSP tool integrations (PSA / RMM / documentation)

Applied going forward (backlog + future work); pure hygiene/infra (CI, refactors, security sweeps) carries no capability tag. Roadmap items carry these tags inline; the parallel **`cap:*` GitHub label namespace** (orthogonal to Projects-V2 work-queue state, purely descriptive, multi-valued) is live end-to-end — created by `/agent-setup`, applied at epic/story creation via `pipeline-helper.sh create-epic|create-story --cap`, passed to `techlead` with `--cap` (`.claude/agents/techlead.md`), and carried issue→PR by `lock-sweep`. A capability tag names the *consumer* of the work, never queue state. It coexists with the community **component** labels (`workflow`, `dna`, `security`, `api`, `modules` in `docs/development/issue-triage.md`), which are a distinct *topic* axis — cap = who consumes it, component = what it's about.
