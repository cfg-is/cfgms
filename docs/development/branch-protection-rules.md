# Branch Protection Rules

This document describes the active GitHub Rulesets configuration for CFGMS. These rules enforce the development workflow described in [git-workflow.md](./git-workflow.md).

All protection is enforced via GitHub Rulesets, not legacy branch protection rules. Read the live configuration rather than trusting this page; each section shows the command that re-derives it.

## Overview

| Ruleset | ID | Target | Rule types |
|---------|----|--------|------------|
| Main Branch Protection | 11647684 | `main` | `required_status_checks`, `merge_queue`, `deletion`, `non_fast_forward` |
| Release Branch Protection | 11647689 | `release/*` | `non_fast_forward`, `deletion` |
| Retired develop | 29766611 | `develop` | `update`, `deletion`; `develop` is retired and read-only |

All three rulesets have enforcement `active`.

---

## Main Branch (`main`)

**Ruleset**: Main Branch Protection (ID: 11647684)
**Enforcement**: Active

### Rules

| Rule type | Setting |
|-----------|---------|
| `required_status_checks` | 12 contexts (below); `strict_required_status_checks_policy: false`; `do_not_enforce_on_create: false` |
| `merge_queue` | Squash merge; see [Merge Queue](#merge-queue) |
| `deletion` | `main` cannot be deleted |
| `non_fast_forward` | Force pushes to `main` are blocked |

### Required Status Checks (12 total)

- `integration-tests`
- `Build Gate`
- `security-deployment-gate`
- `Controller Integration Tests (Linux)`
- `zizmor`
- `CLA signature check`
- `trivy-scan`
- `CodeQL`
- `frontend-checks`
- `fleet-e2e-tests`
- `steward-compat-e2e`
- `validator`

Read the list from the ruleset rather than trusting this page:

```bash
gh api repos/cfg-is/cfgms/rulesets/11647684 \
  --jq '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
```

Strict "require branches to be up to date" is off, so a PR that is only behind `main` is not blocked; the merge queue validates the PR on top of the current `main` tip.

A green context can come from a stub that posts on one event while the real job runs on another. Which side each context really runs on is documented in `CLAUDE.md` (Required CI Checks) and in [.github/workflows/README.md](../../.github/workflows/README.md); inspect the workflow definitions before treating a context as proof that a scan ran.

### Merge Queue

**How it works:**
1. A PR is enqueued (`gh pr merge <PR> --squash`, without `--auto`, or the GitHub UI)
2. GitHub creates a temporary merge-queue branch: the current `main` tip plus the PR's changes
3. All 12 required contexts report against that combined state
4. If checks pass, the PR is squash-merged into `main`
5. If checks fail, the PR is ejected from the queue

**Configuration** (ruleset 11647684, `merge_queue` parameters):

| Parameter | Value |
|-----------|-------|
| `merge_method` | `SQUASH` |
| `grouping_strategy` | `ALLGREEN` |
| `max_entries_to_build` | 2 |
| `min_entries_to_merge` | 1 |
| `max_entries_to_merge` | 5 |
| `min_entries_to_merge_wait_minutes` | 0 |
| `check_response_timeout_minutes` | 30 |

Read the parameters from the ruleset:

```bash
gh api repos/cfg-is/cfgms/rulesets/11647684 \
  --jq '.rules[]|select(.type=="merge_queue").parameters'
```

A manual rebase is needed only for a genuine content conflict; see [merge-protocol.md](./merge-protocol.md).

---

## Release Branches (`release/*`)

**Ruleset**: Release Branch Protection (ID: 11647689)
**Enforcement**: Active, wildcard pattern `refs/heads/release/*`

| Rule type | Setting |
|-----------|---------|
| `non_fast_forward` | Force pushes are blocked |
| `deletion` | Deletion is blocked |

The ruleset has **no** `required_status_checks` rule, so CI results do not gate a push to a `release/*` branch. Releases are annotated `vX.Y.Z` tags on `main`; see [git-workflow.md](./git-workflow.md#release-workflow).

```bash
# Returns nothing — there is no required_status_checks rule on this ruleset.
gh api repos/cfg-is/cfgms/rulesets/11647689 \
  --jq '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
```

---

## Retired Branch

**Ruleset**: ID 29766611 (named in the [Overview](#overview) table); the branch it targets is retired and read-only.
**Enforcement**: Active

| Rule type | Setting |
|-----------|---------|
| `update` | Pushes to the branch are blocked |
| `deletion` | The branch cannot be deleted |

---

## Viewing Rulesets

```bash
# List the rulesets
gh api repos/cfg-is/cfgms/rulesets --jq '.[] | {id, name, enforcement}'

# Full definition of one ruleset
gh api repos/cfg-is/cfgms/rulesets/11647684
gh api repos/cfg-is/cfgms/rulesets/11647689
gh api repos/cfg-is/cfgms/rulesets/29766611
```

Ruleset changes are made by repository administrators in the repository settings (Rules > Rulesets) or through the same API.

---

## Related Documentation

- [Git Workflow](./git-workflow.md) - Development workflow and branching strategy
- [Merge Protocol](./merge-protocol.md) - Merge queue behavior and conflict handling
- [Workflows README](../../.github/workflows/README.md) - Workflow definitions and trigger matrix
