# Pipeline Substrate Migration: Labels → GitHub Projects V2

## Summary

Stories #1476–#1482 (pipeline-security epic #1469) migrated the CFGMS work queue from GitHub
Issues labels (`pipeline:*`, `agent:*`) to a private GitHub Projects V2 board. This document
describes the new substrate, the migration state, and operational procedures.

## What Changed

| Before (labels) | After (Projects V2) |
|-----------------|---------------------|
| `pipeline:draft` label | "Draft" status field value |
| `pipeline:ready` / `agent:ready` label | "Ready" status field value |
| `agent:in-progress` label | "In Progress" status field value |
| `pipeline:reviewing` label | Container existence check (`cfg-agent-review-pr-<N>`) |
| `pipeline:fix` label | "Fix" status field value |
| `agent:failed` label | "Failed" status field value |
| `pipeline:blocked` label | "Blocked" status field value |
| `agent:success` label | "Done" status field value |
| `pipeline:epic` label | `epic` label (kept as GitHub label) |
| `pipeline:story` label | `story` label (kept as GitHub label) |

Labels still in use: `epic`, `story`, `internal`, `community`, `high-priority`, `dependencies`, `needs-windows`, `needs-macos`, and the descriptive **`cap:*`** capability namespace (`cap:cms`/`twin`/`dex`/`workflow`/`directory`/`web`/`msp` — the consuming product capability; multi-valued, orthogonal to queue state, never a queue signal; see `docs/product/roadmap.md` → Capability Tags).

## Issue Classes & Materialization (2026-06-24)

Work-items originate on the **private project board** and become public issues only through the convert-based materialize path, **at creation** (ADR-015). Only `techlead` (`.claude/agents/techlead.md`) and Reeve create an issue or set one to `Ready`; every other session hands a draft body to `techlead`.

| Class | Created by | Public? | Locked? | Labels |
|-------|-----------|---------|---------|--------|
| Fix issue | `pipeline-helper.sh file-fix` (the strict form of `create-fix-issue`), run by `techlead` (convert draft→issue; ADR-015) | yes | **locked** | `story` + `internal` + `bug` (+ `cap:*`) |
| Epic (feature) | `pipeline-helper.sh create-epic`, run by `techlead` | yes | **locked** | `epic` + `internal` (+ `cap:*`) |
| Private draft | `pipeline-helper.sh file-private-fix`, run by `techlead` (a fix whose body cannot be public) | no | — | none until the founder makes it public |
| Community | `pipeline-helper.sh create-community-issue` (human, interactive) | yes | **unlocked** | `community` |

- **`create-fix-issue`** (through `create-story 0`) creates a draft and immediately converts it in place (`convertProjectV2DraftIssueItemToIssue`), locks it and tags it. Early materialization gives every issue a real `#NNN` when it is written (dependencies, dependency gating) — see [ADR-015](../architecture/decisions/015-story-materialization-at-decomposition.md). Issue bodies are **world-readable at creation**: no secrets, no customer/business specifics, no exploit-grade vulnerability detail. A fix whose body cannot be public is filed with `file-private-fix` and stays a private draft on the board. Only the founder makes it public. An owner builds it with `po-act.sh dispatch --private <ITEM_ID>` and ships it through plain public pull requests; the audit and the close are by hand in this version.
- **Autonomous agents never run `gh issue create`** — enforced by a PreToolUse hook (`.claude/hooks/block-autonomous-issue-create.sh`, fires when `CFGMS_AUTONOMOUS=true`) and a CI gate (`label-decommission-gate.yml`). The only sanctioned creators are the `pipeline-helper.sh` subcommands above; the `materialize` path uses *convert*, not create.
- **Locking** closes the write/injection vector. `pipeline-helper.sh lock-sweep` (run by each `/orc` cycle) locks pipeline PRs and re-locks any unlocked `internal` issue.

## Infrastructure

- **Project board**: configured in `.claude/pipeline.yaml` (project_id, status_field_id, option IDs)
- **Queue script**: `.claude/tooling/scripts/project-queue.sh` — all project queue operations
- **Key operations**: `list-by-status`, `update-field`, `add-issue`, `get-item`, `create-draft`, `delete-item`

## Migration State

Labels `pipeline:*` and `agent:*` were deleted from `cfg-is/cfgms` before Story #1482 ran.
No open issues carried those labels at cutover time. The migration is complete with no
orphaned labeled issues.

Verification script: `.claude/tooling/scripts/migrate-queue-to-project.sh` documents and confirms migration state.

## Adding Issues to the Queue

`techlead` and Reeve use these calls; no other session sets `Ready`.

```bash
# Add an issue and get its item_id
item_id=$(bash ./.claude/tooling/scripts/project-queue.sh add-issue <ISSUE_NUM> | python3 -c "import json,sys; print(json.load(sys.stdin)['item_id'])")

# Set status
bash ./.claude/tooling/scripts/project-queue.sh update-field "$item_id" status "Ready"
```

The `add-issue` operation is idempotent — calling it on an issue already in the project returns
the existing `item_id` without creating a duplicate.

## Status Lifecycle

```
Draft → Ready → In Progress → Done
                     ↓
                  Blocked (a person decides)
```

An issue built by an owner moves `Ready` → `In Progress` when its owner run
starts, and to `Done` or `Blocked` after the epic audit (`.claude/commands/orc.md`).
A failed owner run sets `Blocked`. `Reviewing`, `Fix` and `Failed` are used
only by story items that were dispatched one container per story.

## CI Gate

`.github/workflows/label-decommission-gate.yml` asserts zero executable references to
decommissioned label strings in `.claude/` and `scripts/`. This prevents accidental
reintroduction of label-based queue logic.

## Rollback

Rollback is a manual procedure: the labels are deleted and the pipeline operates
entirely on Projects V2 status. If the Projects V2 API becomes unavailable, the `/orc`
preflight fails and the cycle stops until it is restored.
