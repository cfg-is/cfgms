# Merge Protocol

This document describes how PRs merge into `main` in CFGMS and what to do when multiple PRs touch overlapping files. It extends [git-workflow.md](git-workflow.md), which covers branching, PR creation, and squash merge mechanics.

## Overview

PRs targeting `main` merge via the **GitHub merge queue**. The queue builds each PR on top of the current `main` tip, runs all required checks against the combined state, and squash-merges if checks pass. Strict "up to date" is off on `main`, so a PR that is only behind `main` needs no rebase.

## How the Queue Works

1. A PR is marked for merge (`gh pr merge --squash` or the GitHub UI)
2. GitHub creates a temporary branch: `main` tip + the PR's changes
3. The required checks run against that combined state (`validator` is a
   queue stub there: the host validator already passed the PR head):
   - `validator`
   - `integration-tests`
   - `Build Gate`
   - `Controller Integration Tests (Linux)`
   - `security-deployment-gate`
   - `trivy-scan`
   - `CodeQL`
   - `zizmor`
   - `frontend-checks`
   - `CLA signature check`
   - `fleet-e2e-tests`
   - `steward-compat-e2e`

   Read the set from the ruleset rather than trusting this list:

   ```bash
   gh api repos/cfg-is/cfgms/rulesets/11647684 \
     --jq '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
   ```

   Several of these run for real on only one side of the PR / merge-queue split and
   post a stub context on the other — see `CLAUDE.md` → Required CI Checks for which
   side each one really runs on.
4. If all checks pass → PR is squash-merged into `main`
5. If any check fails → PR is ejected from the queue; author/agent is notified

## For Interactive Mode

After `/pr-review` approves:

```bash
gh pr merge <PR_NUM> --squash
```

Do **not** use `--auto`. The merge queue (`--squash` without `--auto`) enqueues the PR. GitHub drives it from there.

## For Agent-Dispatched PRs

The acceptance reviewer enqueues the PR with `.claude/tooling/scripts/po-act.sh enqueue <PR>` when all acceptance criteria are met and CI is green. The script wraps `gh pr merge --squash` with author-trust and head-SHA checks; see `CLAUDE.md` (Merging). The queue then validates the combined state and merges if checks pass.

## When Manual Rebase Is Still Needed

The merge queue handles the stale-base case automatically — most PRs never need a manual rebase. The exception is **genuine content conflicts**: cases where `git merge` would produce a conflict that GitHub cannot auto-resolve.

Signs you need a manual rebase:
- GitHub shows "This branch has conflicts that must be resolved"
- The merge queue ejects the PR with a conflict message

Steps:

```bash
# 1. Fetch latest main
git fetch origin main

# 2. Rebase your branch onto it
git rebase origin/main

# 3. If conflicts arise, resolve them file by file, then continue
git add <resolved-file>
git rebase --continue

# 4. Push the rebased branch
git push --force-with-lease origin <your-branch>
```

**Do not use `--force` without `--lease`.** `--force-with-lease` refuses the push if the remote has commits you have not fetched, preventing accidental overwrite of a collaborator's push.

After the force-push, re-mark the PR for merge (`gh pr merge <PR_NUM> --squash`). The queue validates the new state and merges if checks pass.

## What Is a Cross-Cutting Change

A PR is cross-cutting if it modifies a type, interface, or import path that is used by files outside its primary package.

Examples:
- **Storage interface taxonomy (PR #772)** — renamed types in `pkg/storage/interfaces`, which every storage consumer imports. Any PR that also touched a storage consumer was downstream of #772.
- **Sensitive-field redaction (PR #777)** — added a logging import alias that conflicted with the alias introduced in #772's companion changes. The alias collision caused a one-character build break (see [Incident Reference](#incident-reference)).

Non-cross-cutting (single-package work, no exported type changes): a PR that only adds a new endpoint handler and its tests, touching no shared interfaces.

**Quick heuristic:** run `git diff --name-only origin/main...HEAD` and check whether any of those files are in `pkg/*/interfaces/`, `pkg/storage/`, `pkg/logging/`, `pkg/secrets/`, `pkg/cert/`, or any other package listed as a Pluggable or Direct Provider in CLAUDE.md. If yes, treat the PR as cross-cutting.

## Detecting File Overlap With Other Open PRs

The merge queue orders merges automatically — you don't need to manually order them. But you may want to detect overlap early to avoid unnecessary rebase cycles.

```bash
# For each open PR, check its changed files
gh pr diff <PR_NUMBER> --name-only

# Compare against your own changed files
git diff --name-only origin/main...HEAD

# Any file appearing in both lists = expect your PR to be rebased
# after the first one merges (queue handles it), OR ejected if there's
# a content conflict (manual rebase required)
```

## Rules for Dispatch Agents

1. After making changes, the acceptance reviewer checks CI status against the queue's combined-state validation. Green CI is authoritative.
2. If the queue ejects the PR for a content conflict, the dispatch or fix agent must rebase manually (see [When Manual Rebase Is Still Needed](#when-manual-rebase-is-still-needed)) and re-queue.
3. Agents do NOT serialize by decision — the queue decides order. Agents just react to queue outcomes.

## Incident Reference

On 2026-04-20, PR #777 was validated against a base-branch snapshot that predated PR #772. Both were cross-cutting and their changes collided in a way that neither PR's CI could see, so the base branch broke after both merged, and hotfix PR #785 repaired it.

The merge queue prevents this class of bug: it runs the required checks against the current base tip plus the PR, so a collision surfaces as a failed queue run and the PR is ejected before the broken state reaches `main`.

See [branch-protection-rules.md](./branch-protection-rules.md) for full ruleset details including merge queue configuration.
