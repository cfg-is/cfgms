# Architecture Decision Records (ADRs)

This directory contains Architecture Decision Records (ADRs) for CFGMS - important architectural decisions made during the project's evolution.

## What is an ADR?

An Architecture Decision Record captures a significant architectural decision, its context, the decision made, and its consequences. ADRs help teams understand:

- Why certain architectural choices were made
- What alternatives were considered
- What trade-offs were accepted
- What consequences (positive and negative) were anticipated

## ADR Format

Each ADR follows this structure:

```markdown
# ADR NNN: Title

**Status**: Proposed | Accepted | Deprecated | Superseded

**Date**: YYYY-MM-DD

**Deciders**: Team members involved

## Context
What is the issue we're facing? What factors are in play?

## Decision
What are we going to do about it?

## Consequences
What becomes easier or harder by making this decision?
```

## ADR Lifecycle

- **Proposed**: Under discussion, not yet approved
- **Accepted**: Approved and being/has been implemented
- **Deprecated**: No longer relevant but kept for historical context
- **Superseded**: Replaced by another ADR (link to replacement)

## An ADR Holds Only the Current Truth

An ADR says what is true now. When a later decision or the code makes a part of it
wrong or outdated, rewrite or remove that part in place, in the ADR that holds it.

- Leave no "Note (date)", "Amendment N" or "superseded" paragraph beside text that no
  longer holds. A reader who looks up a rule must see only the rule.
- Keep the rationale, the alternatives and the accepted constraints that still explain
  the decision.
- Git history keeps the earlier text. Whoever needs it reads the history of the file.
- Give sections stable names, and point to a section by its name, so that a pointer in
  code or in another document survives a rewrite. Move the pointers in the same pull
  request when a name must change.

**Approval:** a new rule, or a changed rule, needs the founder's word-for-word approval.
A rewrite that only brings the text in line with the current decisions and the code adds
no rule. It is checked against both and does not need the founder's approval.

## Index of ADRs

### Active Decisions

| ADR | Title | Date | Status |
|-----|-------|------|--------|
| [001](001-central-provider-compliance-enforcement.md) | Central Provider Compliance Enforcement | 2025-10-20 | Accepted |
| [002](002-steward-bootstrap-for-controllers.md) | Steward Bootstrap for Controller Nodes | 2026-03-30 | Accepted |
| [003](003-storage-data-taxonomy.md) | Storage Data Taxonomy | 2026-04-13 | Accepted |
| [004](004-audit-chain-integrity.md) | Audit Chain Integrity via HMAC-Keyed Hash Chain | 2026-04-21 | Accepted |
| [005](005-logging-interface-for-transport-providers.md) | Logging Interface for Transport Providers | 2026-05-04 | Accepted |
| [006](006-module-packaging-and-distribution.md) | Module Packaging and Distribution | 2026-06-05 | Accepted |
| [007](007-controller-upgrade-and-state-externalization.md) | Controller Upgrade and State Externalization Strategy | 2026-06-15 | Accepted |
| [008](008-durable-execution-substrate.md) | Durable Execution Substrate for the Workflow Engine | 2026-06-15 | Accepted |
| [009](009-hyperv-vm-provisioning-from-install-media.md) | Hyper-V VM Provisioning from Install Media (ISO → Managed Endpoint) | 2026-06-18 | Accepted |
| [010](010-steward-side-provisioning-enrollment.md) | Steward-Side Provisioning Enrollment — Controller-Supplied Join Token, IP-Trust Admission, Media Cleanup | 2026-06-19 | Accepted |
| [011](011-registration-refresh.md) | Registration-Refresh for Stewards Offline Past mTLS Cert Expiry | 2026-06-20 | Accepted |
| [012](012-steward-event-telemetry-stream.md) | Steward Event/Telemetry Stream to Controller | 2026-06-23 | Accepted |
| [013](013-steward-controller-trust-and-distribution.md) | Steward Controller-Trust Anchoring and Binary Distribution | 2026-06-24 | Accepted |
| [014](014-cfg-sessions-and-credential-unlock.md) | cfg Admin Sessions and Credential Storage (Zero Standing Privilege) (incl. Amendment 1: device-bound sessions) | 2026-06-28 | Accepted |
| [015](015-story-materialization-at-decomposition.md) | Story Materialization at Decomposition | 2026-07-03 | Accepted |
| [016](016-steward-module-foundation.md) | Steward Module Foundation — stdlib set, repository layout, DNA-fragment contract | 2026-07-04 | Accepted (2026-07-08) |
| [017](017-dna-composition-and-sync.md) | DNA Composition & Sync — fragment model, authority resolution, partial-sync validation (incl. Amendment 1: twin/DEX data-model commitments) | 2026-07-04 | Accepted (2026-07-08) |
| [018](018-web-session-semantics.md) | Web-Session Semantics (Browser Credential Login) | 2026-07-04 | Accepted |
| [019](019-third-party-module-inclusion-and-trust.md) | Third-Party Module Inclusion and Delegated Publisher Trust | 2026-07-04 | Accepted |
| [020](020-dna-required-field-declaration.md) | DNA Required-Field Declaration — per-configuration-type contract, module-manifest sourced | 2026-07-13 | Accepted |
| [021](021-identity-assurance-levels.md) | Identity Assurance Levels and Step-Up Authentication | 2026-07-16 | Accepted |
| [022](022-entity-graph-model-and-access-contract.md) | Entity Graph — logical model and access contract | 2026-07-21 | Accepted |
| [023](023-entity-graph-storage-shape.md) | Entity Graph storage shape — relational observation-log store | 2026-07-21 | Accepted |
| [024](024-module-observation-vs-convergence.md) | Module Observation vs Convergence — the `observe_when` predicate and the controller-mediated observation loop | 2026-07-22 | Accepted |
| [025](025-tenant-access-boundary.md) | SaaS-Operator ↔ MSP Tenant Access Boundary (incl. Amendment 1: ancestry-based boundary check, not path-prefix matching) | 2026-07-30 | Accepted |
| [026](026-reboot-windows.md) | Reboot Windows — device-scoped reboot gating with tenant inheritance and structured schedules (incl. Amendment 1: the window governs autonomous user-impacting actions; operator-console override under permission and audit; Amendment 2: who the window governs) | 2026-07-22 | Accepted |
| [027](027-tenant-suspension-archive-and-cascading-deletion.md) | Tenant Suspension, Archive, and Cascading Deletion Lifecycle | 2026-07-31 | Accepted |
| [029](029-controller-leadership-authority.md) | Controller Leadership Authority — Lease-Backed Authority and Fenced Side Effects | 2026-08-18 | Amended by ADR-031 |
| [030](030-controller-secret-material-at-rest.md) | Controller Secret Material at Rest — Root of Trust per Deployment Shape | 2026-08-20 | Accepted |
| [031](031-controller-cluster-service-model.md) | Controller Cluster Service Model — Any-Node Service, Durable Delivery, Minimal Leadership | 2026-09-01 | Accepted |
| [032](032-saas-deployment-topology-and-trust.md) | SaaS Deployment Topology and Trust Hierarchy — Cells, Shared Root, Steward-Held Keys | 2026-09-01 | Accepted |
| [033](033-audit-sink-architecture-and-adversary-bound.md) | Audit Sink Architecture and Adversary Bound — Pluggable Sink, Local-Durable Default, WORM/Object-Lock Recommended Production Option | 2026-09-11 | Accepted |
| [034](034-steward-identity-clones.md) | Steward Identity Clones — Detection, Split and Removal | 2026-10-11 | Accepted |
| [035](035-admin-declared-cluster-membership.md) | Admin-Declared Cluster Membership | 2026-10-21 | Accepted |
| [036](036-scoped-automation-grants-and-pre-approved-content.md) | Scoped Automation Grants and Pre-Approved Content (incl. Amendment 1: rollout credential for continuous deployment; Amendment 2: a grant has no forced expiry; Amendment 3: schedules, triggers and the access their runs get) | 2026-10-23 | Accepted |
| [037](037-steward-command-compatibility.md) | Steward Command Compatibility — Capability Declaration, Connection-Scoped Floor and the Support-Floor Rule | 2026-11-18 | Accepted |

### Superseded/Deprecated

None. A fully superseded ADR is removed; the superseding ADR records its lineage
(for example, ADR-031 records ADR-028), and Git history keeps the prior text.

ADR-011 and ADR-029 remain active but are **amended** by ADR-031; see their status lines.

## Creating a New ADR

1. **Choose the next number**: Look at the index above and use the next sequential number
2. **Copy the template**: Use an existing ADR as a template
3. **Fill in the sections**: Focus on context, decision, and consequences
4. **Set status to "Proposed"**: Start as proposed until the founder approves the text word for word
5. **Update this index**: Add your ADR to the table above
6. **Rewrite what it changes**: If the decision changes a part of another ADR, rewrite that part there, in the same pull request
7. **Submit PR**: Get team review before merging

## When to Create an ADR

Create an ADR when making decisions about:

- **System Architecture**: Major structural changes (e.g., adding central providers)
- **Technology Choices**: Selecting frameworks, databases, protocols
- **Patterns & Practices**: Establishing coding patterns or development workflows
- **Trade-offs**: When accepting significant trade-offs that affect the system
- **Enforcement Mechanisms**: Changes to how we enforce architectural rules

**Don't create ADRs for**:

- Minor implementation details
- Routine bug fixes
- Refactoring that doesn't change architecture
- Decisions that are easily reversible

## Best Practices

1. **Keep it concise**: 1-3 pages is ideal
2. **Include context**: Explain the problem, not just the solution
3. **Document alternatives**: Show what else was considered
4. **Be honest about consequences**: Include both positive and negative outcomes
5. **Link related ADRs**: Reference related decisions
6. **Keep only the current truth**: If a part of a decision is replaced, rewrite that part in place. If the whole decision is replaced, remove the ADR; the new ADR records its lineage

## Resources

- [ADR GitHub Organization](https://adr.github.io/) - ADR best practices and tools
- [Michael Nygard's ADR format](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions) - Original ADR proposal
- [Markdown Architectural Decision Records (MADR)](https://adr.github.io/madr/) - Alternative template format

## Integration with CFGMS Development

ADRs are referenced in:

- **CLAUDE.md**: Link to relevant ADRs for major architectural decisions
- **PR Reviews**: `/pr-review` may reference ADRs during Phase 3 (Architecture & Design)
- **Story Planning**: `/story-start` may suggest creating ADR for significant changes
- **Documentation**: Architecture docs in `docs/architecture/` may reference specific ADRs
