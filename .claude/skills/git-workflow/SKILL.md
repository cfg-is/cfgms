---
name: git-workflow
description: CFGMS Git workflow rules for branch naming, merge targets, and push procedures. Reference knowledge for PR creation and branch management.
user-invocable: false
---

# CFGMS Git Workflow Rules

## Branch Naming
- Feature branches: `feature/story-[NUMBER]-[description]`
- Hotfix branches: `hotfix/[description]`
- Tooling branches: `tooling/[description]`

## Merge Target Rules (CRITICAL)
- `feature/*`, `hotfix/*` and `tooling/*` → `main` (ALWAYS). Every PR squash-merges through the merge queue.
- A release is an annotated `vX.Y.Z` tag on a `main` commit. A normal release has no release PR and no release branch.
- A fix for an older release goes to a `release/vX.Y` line cut from that release's tag. A human merges it; the pipeline never does.

## PR Creation
- Always use `--base main`
- Check for existing PR on branch before creating: `gh pr list --head [branch] --state=open`
- If existing PR found, update it with `gh pr edit` instead of creating duplicate

## Push Procedures
- Verify all changes committed before push: `git status --porcelain`
- Push with upstream tracking: `git push -u origin HEAD`
- After push, verify remote is up to date

## Branch Validation

Determine the correct PR base branch from the current branch name:
- `feature/*`, `hotfix/*` or `tooling/*` → base is `main`
- Anything else → ERROR: unexpected branch pattern

Use `git branch --show-current` to get the current branch, then match the prefix.
Do NOT compose multi-line bash scripts or use `$()` command substitution for this — use the Bash tool with simple single commands and apply the logic in your reasoning.
