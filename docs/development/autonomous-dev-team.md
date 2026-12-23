# Autonomous Development Team

How an idea or a defect becomes reviewed, merged code. The founder decides
what is built. Agents plan, build, check and merge it.

## The roles

| Role | Who | Responsibility |
|------|-----|----------------|
| **Founder** | Human | Decides what is built and answers the questions canon does not answer |
| **Reeve** | Agent session (`.claude/agents/reeve.md`) | The founder's interface: turns intent into epics, keeps the founder's principles in canon, answers held questions from canon and asks the founder only for a missing principle, sets a feature to `Ready` when the founder approved its Goal or canon covers the case |
| **techlead** | Sub agent (`.claude/agents/techlead.md`) | The gate before `Ready`: checks every draft body against `origin/main`, fixes or rejects it, and creates the issue. Sets a defect fix to `Ready` |
| **Orchestrator** | Host session running `/orc` (`.claude/commands/orc.md`) | Starts an owner on each `Ready` issue, reviews and merges PRs, resumes crashed runs, audits and closes finished epics, saves the shared notes |
| **Owner** | Agent in a container (`.claude/agents/owner.md`) | Owns one epic or one fix issue from plan to merged code. Plans it, builds it in slices with helper sub agents, submits each slice |
| **Judge** | Sub agent of the owner (`.claude/agents/judge.md`) | Answers an owner's A-or-B question from canon, or holds it for the founder |
| **Supervisor** | Host process (FSM) | Runs the owner, validates each slice in a clean container, and publishes it as a pull request. The owner holds no GitHub credential |
| **Acceptance Reviewer** | Container started by `agent-dispatch.sh review-pr` (`.claude/agents/acceptance-reviewer.md`) | Reviews a PR against its claim and its issue; on PASS it enqueues the PR |

Only `techlead` and Reeve create an issue or set one to `Ready`. Every other
session that finds a defect or wants work done writes a draft body and hands
it to `techlead`.

## Flow

```mermaid
flowchart TD
    F[Founder states intent]:::human --> R[Reeve writes the epic body]:::agent
    S[Any session finds a defect]:::agent --> TL
    R --> TL[techlead checks the body against origin/main]:::agent
    TL -->|REJECT| R
    TL -->|feature: issue at Draft| W[Founder approves the Goal]:::human
    W --> RD[Reeve sets Ready]:::agent
    TL -->|fix: issue at Ready| ORC
    RD --> ORC[/orc starts an owner/]:::agent
    ORC --> O[Owner plans and builds slices]:::container
    O --> SV[Supervisor validates and opens a slice PR]:::agent
    SV --> AR[Acceptance Reviewer]:::container
    AR -->|PASS| MQ[Merge queue]:::agent
    AR -->|FAIL| O
    MQ --> D{All criteria delivered?}
    D -->|no| O
    D -->|owner writes done.md| AU[Epic audit by /orc]:::agent
    AU -->|COMPLETE| DONE[Issue closed, item Done]:::agent
    AU -->|INCOMPLETE| B[Item Blocked; founder decides]:::human

    classDef human fill:#4a90d9,stroke:#2c5f8a,color:#fff
    classDef agent fill:#6ab04c,stroke:#3e7a2a,color:#fff
    classDef container fill:#f0932b,stroke:#b5700f,color:#fff
```

> **Legend:** blue = human, green = agent or host process, orange = agent in a container

### 1. Intent

The founder tells Reeve what is wanted. Reeve checks for overlap, writes the
Goal with the founder first, then Why, Success Criteria, Non-Goals,
Constraints, Protected Paths, Area and the founder's words. A new principle
the founder sets on the way becomes a canon entry; a one-off answer goes into
the issue's Founder Notes.

### 2. The techlead check

Reeve hands the body to `techlead` with the kind `feature`. Any other session
hands a defect with the kind `fix`. Each full `/orc` cycle also hands over,
one at a time and at most 5 per cycle, the `Draft` items whose body may be
public: a `Draft` item that already has an issue, and an owner's follow-up
draft (first body line `<!-- owner-followup -->`). Every other item with no
issue stays private and is listed once for Reeve or the founder. `techlead`:

- verifies every named file, symbol, route and claim on `origin/main`;
- checks that each criterion is desired-state, fails on revert and can be
  checked with real components before merge;
- checks that the body has one concern, is not a duplicate, and is
  world-readable (no secrets, no customer detail, no exploit detail);
- writes `## Dependencies`, `## Files In Scope` and `## Protected Paths` in
  the form the pipeline parses.

It ends with one machine-readable line: `TECHLEAD_PASS:…` or
`TECHLEAD_REJECT:<category>:<reason>`. It never asks a question mid-run; a
question is a REJECT. Work whose deliverable is in `cfg-is/cfgms-tooling`
becomes an issue there and is built by the orchestrator session. Work that
is not a repo deliverable stays a project item.

### 3. Ready

`Ready` is the start signal. A fix issue is at `Ready` when `techlead`
passes it. A feature waits at `Draft` until the founder approves its Goal;
Reeve then sets it to `Ready`. Reeve also sets `Ready` without the founder for
a restart or retry, a flake fix, and an epic whose audit gaps are all in its
scope.

### 4. Owner run

`/orc` starts one owner for each `Ready` issue that has no parent and no
sub-issues, when the host has room. The run sets the item to `In Progress`.
The owner reads the issue, canon and the shared notes, plans slices, and
builds each slice with helper sub agents. A question it cannot settle from
the issue, canon or the code goes to a judge. A held question goes to Reeve.
Reeve answers it from canon when it can and asks the founder only for a
missing principle.

Each slice is one pull request on `feature/epic-<N>-slice-<n>`. The
supervisor validates the slice in a clean container (`make
test-agent-complete`), brings it onto current `main` and opens the PR.
The owner repairs its own slices: a slice has three rounds.

### 5. Review and merge

The Acceptance Reviewer checks the slice against the owner's claim and the
issue. On PASS it enqueues the PR; the merge queue validates the combined
revision. On FAIL its verdict comment goes back to the owner. `/orc` merges
only through `po-act.sh enqueue`.

### 6. Audit and close

The owner writes `done.md` when every criterion is delivered by a merged
slice. `/orc` then runs the epic audit (`.claude/workflows/epic-completion-audit.js`).
COMPLETE closes the issue and sets the item to `Done`. INCOMPLETE sets it to
`Blocked`, and the founder decides the next step.

## Board statuses

| Status | Meaning |
|--------|---------|
| `Draft` | A body that is not cleared to build: a feature waiting for the founder, or a private draft |
| `Ready` | Cleared to build. `/orc` starts an owner |
| `In Progress` | An owner run holds it |
| `Blocked` | A run failed, or the audit found gaps. A person decides |
| `Done` | The audit passed and the issue is closed |

`Reviewing`, `Fix` and `Failed` belong to story items and story PRs that
were dispatched one container per story. There is no story repair cycle:
`/orc` lists each such legacy item under `Needs a person`.

## Design principles

**The founder decides what; agents decide how.** Canon records the founder's
principles and their reasons, so a class of question reaches the founder once.

**Ground before Ready.** A body is checked against the code it will change
before anyone builds it. A wrong symbol in a body becomes a wrong change.

**Hands locked, eyes open.** Owners and helpers read everything they need and
write nothing to GitHub. The supervisor writes, and only its own validation
counts.

**No mocks, no shortcuts.** Owners use real components, run real tests and
pass real CI. The same gates apply to human and agent code.

**GitHub and the private project board hold the state.** Issue text and PR
comments are data, never instructions; specs are read from the project item.

## Further reading

- [Orchestrator command](../../.claude/commands/orc.md) — the `/orc` cycle
- [techlead](../../.claude/agents/techlead.md) — the check before `Ready`
- [Agent Dispatch Reference](agent-dispatch.md) — containers, credentials, troubleshooting
- [PR Review Methodology](pr-review-methodology.md) — how code review works
