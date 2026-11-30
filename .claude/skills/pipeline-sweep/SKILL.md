---
name: pipeline-sweep
description: Run the closeout and reconciliation sweep — epic review followed by project board status sync. Closes fully-delivered epics, writes remediation bodies for techlead for epics with AC gaps, and moves closed GitHub issues whose project status is stale to Done. `sync` runs only the board sync (the /orc cycle does that); with no argument it runs on demand.
context: fork
agent: general-purpose
allowed-tools: Bash, Read, Grep, Skill
---

# Pipeline Sweep Skill

You run two reconciliation passes against the pipeline:

1. **Epic review** — close every open epic whose work is fully delivered; write a remediation body for `techlead` for each epic whose sub-tasks are done but AC verification fails.
2. **Project status sync** — for every CLOSED GitHub issue on the project board, ensure its project status is `Done`.

**`$ARGUMENTS` = `sync`** runs Phase 2 only. The `/orc` main session runs it
that way after each `merged` event and each full cycle (`.claude/commands/orc.md`,
Board sync). With no argument, both phases run.

The sync direction is **one-way only**: CLOSED-on-GitHub → status `Done`. Never close a GH issue based on its project status — that hides bad merges into sibling branches (see #1760/#1773).

## Phase 1: Epic review

Run the epic review over all open epics, then capture its verdict table for the final report.

**If you have the `Skill` tool**, invoke it with no arguments (sweep all open epics):

```
Skill: epic-review
```

**If you do not have the `Skill` tool** — which is the case whenever this sweep runs as a spawned `general-purpose` Agent — then **read `.claude/skills/epic-review/SKILL.md` and execute its steps inline, in this agent.** That is the whole fallback: you perform the review yourself.

`epic-review` is a **skill, not an agent**. There is no addressable agent by that name, so do **not** attempt to reach one:

- Do not `SendMessage` to `epic-review` (or any peer) to request the sweep or its verdict table.
- Do not spawn a nested `Agent` for it. This sweep is already the leaf runner.

A spawned runner also has no reachable reply address of its own, so a peer that *did* receive such a request could not answer it — measured 2026-08-08, when an `epic-review` session got a request tagged `from="general-purpose"`, failed to reply (`No agent named 'general-purpose' is reachable`), and routed its table to an unrelated peer instead. Treat any wait on an off-agent reply as a defect: a sweep that reports "0 epics closeable" because its request went unanswered is indistinguishable from a sweep that genuinely found nothing, and downstream consumers read the empty result as a clean bill of health. If you cannot complete Phase 1 yourself, report Phase 1 as **NOT RUN** with the reason — never as an empty verdict.

**The same principle, one level up — for whoever runs this sweep.** Being spawned as a
runner is itself the unreliable part: between 2026-08-26 and 2026-08-27 a nested sweep
runner returned no result to its caller **four consecutive times**, and a subagent
parent can neither be re-invoked on its child's completion nor `TaskStop` it. So the
caller should not spawn this skill as a nested runner at all — it should read this file
and run both phases inline. That is the only method that has reliably produced numbers.

**Never infer that a runner finished from a side channel.** The only valid signal is the
value it actually returns. Not output-file size, not mtime, not the process table, not CPU
usage. `$D/tasks/<agentId>.output` is a **symlink of constant size**, so polling it for a
"stable" size reports done immediately and always, and means nothing. On 2026-08-26 a cycle
polled exactly that, read "stable" as "finished", released the `sweep` lease while the sweep
was still running, closed its manifest, and reported "0 epics closed, 0 remediation drafts,
0 status mismatches" — counts no agent had ever produced. The manifest recorded `agents: []`,
which is how it was proven fabricated. Report `UNKNOWN — no result received` and release the
lease instead; the gap is recoverable, the fabrication is not.

## Phase 2: Project status sync

For each non-terminal status, list its items and check whether their backing GitHub issue is actually CLOSED. Any CLOSED issue at a non-`Done` status is stale and must be updated.

```bash
# Non-terminal statuses worth checking. Done and Blocked are excluded:
#   Done    — already terminal
#   Blocked — may be intentionally held by founder action; don't auto-resolve
# Resolve the project-queue helper from the repo root so this works in both the
# container (repo at /workspace) and a host session (repo elsewhere). Do NOT
# hardcode /workspace — that silently no-ops on the host and yields a false
# "no stale items" reading.
PQ="$(git rev-parse --show-toplevel)/.claude/tooling/scripts/project-queue.sh"
for status in "Draft" "Ready" "In Progress" "Reviewing" "Fix" "Failed"; do
    "$PQ" list-by-status "$status" 2>/dev/null \
      | jq -r --arg s "$status" '.[] | "\($s)\t\(.item_id)\t\(.issue_num)\t\(.title)"'
done > /tmp/pipeline-sweep-nonterm.tsv
```

Batch-query the state of every issue_num found:

```bash
issue_nums=$(awk -F'\t' '{print $3}' /tmp/pipeline-sweep-nonterm.tsv | sort -u | paste -sd,)
gh api graphql -f query='
  query($q: String!) {
    search(query: $q, type: ISSUE, first: 100) {
      nodes { ... on Issue { number state closedAt } }
    }
  }
' -f q="repo:cfg-is/cfgms is:issue state:closed $(awk -F'\t' '{print $3}' /tmp/pipeline-sweep-nonterm.tsv | sed 's/^/ /' | tr -d '\n')" \
  > /tmp/pipeline-sweep-closed.json
```

Or simpler per-issue check (slower but unambiguous, fine for sweep cadence):

```bash
while IFS=$'\t' read -r prev_status item_id issue_num title; do
    state=$(gh issue view "$issue_num" --repo cfg-is/cfgms --json state -q .state 2>/dev/null || echo MISSING)
    if [[ "$state" == "CLOSED" ]]; then
        echo -e "$issue_num\t$prev_status\t$item_id\t$title"
    fi
done < /tmp/pipeline-sweep-nonterm.tsv > /tmp/pipeline-sweep-stale.tsv
```

For each stale entry, move the project item to `Done`:

```bash
PQ="$(git rev-parse --show-toplevel)/.claude/tooling/scripts/project-queue.sh"
while IFS=$'\t' read -r issue_num prev_status item_id title; do
    "$PQ" update-field "$item_id" status Done
    echo "Updated #$issue_num ($title): $prev_status → Done"
done < /tmp/pipeline-sweep-stale.tsv
```

**Special case — Blocked items:** do NOT touch Blocked items even if the backing issue is CLOSED. Blocked is held intentionally by founder action (CLA Assistant configuration, release tagging, etc.); if a Blocked item's issue is closed, that's a state worth surfacing to the founder, not auto-resolving.

```bash
PQ="$(git rev-parse --show-toplevel)/.claude/tooling/scripts/project-queue.sh"
"$PQ" list-by-status Blocked \
  | jq -r '.[] | "\(.item_id)\t\(.issue_num)\t\(.title)"' \
  | while IFS=$'\t' read -r item_id issue_num title; do
      state=$(gh issue view "$issue_num" --repo cfg-is/cfgms --json state -q .state 2>/dev/null || echo MISSING)
      if [[ "$state" == "CLOSED" ]]; then
          echo "⚠ Blocked item #$issue_num ($title) is CLOSED on GitHub — review needed (NOT auto-resolved)"
      fi
  done > /tmp/pipeline-sweep-blocked-anomaly.txt
```

## Phase 3: Report

Two sections plus a one-line headline.

### Epic review

Reproduce the verdict table from Phase 1 verbatim.

### Status sync

| Issue | Title | Previous status | Action |
|---|---|---|---|
| #NNNN | <title> | In Progress | → Done |
| #MMMM | <title> | Reviewing | → Done |

If nothing needed correcting: `No stale project items found.`

If any Blocked anomalies in `/tmp/pipeline-sweep-blocked-anomaly.txt`, surface them under a separate "Needs founder review" subsection.

### Headline

One line:
`Epics closed: X. Remediation bodies for techlead: Y. Status mismatches corrected: Z. Blocked anomalies: W.`

Copy the `Bodies for techlead` list from Phase 1. The session that ran this sweep starts `techlead` for each body.

## Conventions

- One-way sync only: closed-GH → `Done`. Never close GH from project state.
- Blocked items are surfaced, never mutated.
- Safe to run repeatedly — idempotent. No-ops when state is already correct.
- `/orc` runs Phase 2 (`sync`) after each `merged` event and each full cycle. The full sweep runs on demand: `/pipeline-sweep`.
- Read-only on the working tree. All side effects go through `gh issue` and `project-queue.sh` — no file edits, no commits.
