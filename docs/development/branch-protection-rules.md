# Branch Protection Rules

This document describes the active GitHub Rulesets configuration for CFGMS. These rules enforce the development workflow described in [git-workflow.md](./git-workflow.md).

**Related**: Issue #283 - Configure branch protection rules and release automation

## Overview

CFGMS uses GitHub Rulesets to protect branches in a GitFlow-style branching model:

| Branch | Purpose | Required checks | Ruleset ID |
|--------|---------|-----------------|------------|
| `main` | Production-ready releases | 8 | 11647678 |
| `develop` | Integration branch | **11** | 11647684 |
| `release/*` | Release candidates | 0 | 11647689 |

The column was previously a "Protection Level" of Strict / Moderate / Standard,
which ranked the branches in the opposite order to what the rulesets actually
enforce: `develop` carries the most required checks and `release/*` carries none.
Counts are stated instead, because they are checkable — see each section below
for the `gh api` command that re-derives them.

`develop` holding the largest set is deliberate, not an anomaly. It is the branch
every feature PR merges into, so it is where the gate has to be strongest;
`main` is reached only by a `develop → main` release PR whose content has already
cleared those ten.

**Implementation**: All protection is enforced via GitHub Rulesets (modern approach), not legacy branch protection rules.

---

## Main Branch (`main`)

**Ruleset**: Main Branch Protection (ID: 11647678)
**Enforcement**: Active
**Bypass Actors**: None (strict for everyone, including administrators)

### Protection Rules

| Rule | Status | Purpose |
|------|--------|---------|
| Deletion | ❌ Blocked | Prevent accidental main branch deletion |
| Force pushes | ❌ Blocked | Preserve commit history |
| Pull request required | ✅ Required | No direct commits to main |
| Required approvals | 1 | Peer review required |
| Dismiss stale reviews | ✅ Yes | Re-review after new commits |
| Require approval of most recent push | ✅ Yes | Prevent last-minute self-approval |
| Require conversation resolution | ✅ Yes | All PR comments must be resolved |
| Status checks required | ✅ Yes | All CI checks must pass |

### Required Status Checks (8 total)

- `unit-tests` - Core functionality validation
- `integration-tests` - Fast comprehensive + production-critical tests
- `Build Gate` - Cross-platform compilation + Docker integration tests
- `security-deployment-gate` - Security vulnerability blocking
- `release-gate-tests`, `release-gate-production`, `release-gate-security`,
  `release-gate-zizmor` - posted only by a pull request to main; each passes
  only when the real jobs it needs ran on that pull request and succeeded

Read the list from the ruleset rather than trusting this page:

```bash
gh api repos/cfg-is/cfgms/rulesets/11647678 \
  --jq '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
```

**Adding the release gates:** the four `release-gate-*` contexts are added to
this ruleset right after the change that introduces their jobs merges to
develop (they do not exist before it). Until then the ruleset lists the first
four only.

**Why the release gates exist:** the merge queue advances develop to the
commit it tested, and that commit already carries the queue's passing
`integration-tests`, `security-deployment-gate` and `Build Gate` check runs. A
`develop → main` pull request has that commit as its head, so those contexts
can show green from the queue's runs before the pull
request's own jobs post. No merge-queue run posts a `release-gate-*` context,
so they hold the pull request until its own real jobs finish. See
[.github/workflows/README.md](../../.github/workflows/README.md#release-pull-requests).

**Note**: `main` is reached only by a `develop → main` release PR, so the content
has already cleared develop's checks.

---

## Develop Branch (`develop`)

**Ruleset**: Develop Branch Protection (ID: 11647684)
**Enforcement**: Active
**Bypass Actors**: None

### Protection Rules

| Rule | Status | Purpose |
|------|--------|---------|
| Deletion | ❌ Blocked | Prevent accidental develop branch deletion |
| Force pushes | ❌ Blocked | Preserve commit history |
| Pull request required | ✅ Required | Feature branches must use PRs |
| Required approvals | 1 | Peer review required |
| Dismiss stale reviews | ✅ Yes | Re-review after new commits |
| Require approval of most recent push | ✅ Yes | Prevent last-minute self-approval |
| Require conversation resolution | ✅ Yes | All PR comments must be resolved |
| Status checks required | ✅ Yes | CI checks must pass |
| Merge queue | ✅ Enabled | Serialized merge with post-rebase validation (replaces strict mode) |

### Required Status Checks (12 total)

- `validator` - Host-side PR validator (`make test-agent-complete`) commit status; queue stub
- `integration-tests` - Fast comprehensive + production-critical tests
- `Build Gate` - Cross-platform compilation + Docker integration tests
- `security-deployment-gate` - Security vulnerability blocking
- `Controller Integration Tests (Linux)` - Controller integration test suite
- `trivy-scan` - Filesystem vulnerabilities, secrets, misconfiguration
- `CodeQL` - Semantic code analysis
- `zizmor` - Workflow security (action pins, cache poisoning, injection)
- `frontend-checks` - `web/` typecheck, lint and tests
- `CLA signature check` - Contributor licence agreement
- `fleet-e2e-tests` - Docker fleet end-to-end suite (merge queue; PR-side stub)
- `steward-compat-e2e` - Support-floor steward against the current controller (daily and on release refs; stub on PRs and in the queue)

Read the list from the ruleset rather than trusting this page:

```bash
gh api repos/cfg-is/cfgms/rulesets/11647684 \
  --jq '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
```

**Rationale**: Direct required checks pattern (Story #322) replaced the earlier
approach of gating on aggregate workflow results. The `production-risk-assessment`
and `integration-test-gate` jobs this list used to name no longer exist — the
former is commented out in `production-gates.yml`, the latter is absent — so they
are not "excluded" so much as retired.

**Advisory, not required**: `nancy-scan`, `gosec-scan` and `staticcheck-scan`,
plus `security-validation`, the `security-scan.yml` aggregate that evaluates them.
Their jobs fail on findings, but a red one does not block a merge — the ruleset
does not list them. Treat a finding there as real work, not as optional.

### Merge Queue

Enabled in Story #801. The merge queue replaces the previous `strict_required_status_checks_policy` (strict mode, enabled in #793).

**How it works:**
1. A PR marked for merge enters a serial queue
2. GitHub creates a temporary merge-queue branch: current develop tip + the PR's changes
3. All 12 required contexts report against that combined (post-rebase) state; some are stubs or path-gated there (see the table above)
4. If checks pass, the PR is squash-merged into develop
5. If checks fail, the PR is ejected from the queue and the author is notified

**Configuration** (Ruleset 11647684):
- Merge method: squash (preserves commit convention)
- Max entries to merge: 1 (serial — prevents ordering bugs like #785)
- Check response timeout: 60 minutes
- Grouping strategy: ALLGREEN (each PR must pass individually)

**Why merge queue instead of strict mode**: Strict mode required every PR author/agent to manually rebase before merge, which was manual work that compounded across the autonomous pipeline. Merge queues perform the rebase and re-validation automatically, eliminating that work for the ~80% of PRs with no genuine content conflict.

**Manual rebases are still needed** for genuine content conflicts (estimated ~20% of cases). A rebase is required only when `git merge` would produce a conflict that GitHub cannot auto-resolve.

**Post-merge sanity catch**: `.github/workflows/develop-sanity.yml` runs `go build ./...` on every push to develop (i.e., after every squash-merge). If the build fails it automatically opens a `pipeline:incident` issue linking to the failed run. This is a complementary catch mechanism for the residual cases not covered by pre-merge validation — it does not replace the required status checks above.

---

## Release Branches (`release/*`)

**Ruleset**: Release Branch Protection (ID: 11647689)
**Enforcement**: Active with wildcard pattern
**Bypass Actors**: None

### Protection Rules

| Rule | Status | Purpose |
|------|--------|---------|
| Deletion | ✅ Allowed | Cleanup after merge to main |
| Force pushes | ❌ Blocked | Preserve release history |
| Pull request required | ❌ Not required | Release automation pushes directly |
| Status checks required | ✅ Yes | Full validation before release |

### Required Status Checks (none)

The Release Branch Protection ruleset configures **no** required status checks.
Deletion and force-push rules apply; CI results do not gate a push to a
`release/*` branch.

```bash
# Returns nothing — there is no required_status_checks rule on this ruleset.
gh api repos/cfg-is/cfgms/rulesets/11647689 \
  --jq '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
```

**This is a deliberate accepted risk, not an oversight** (decided 2026-08-05,
recorded in #3199). Release branches are cut from `develop`, whose eleven checks
have already run on every commit, so content reaching `release/*` has been
validated. The residual gap is only what happens to the branch *after* the cut —
a cherry-pick, hotfix, force-merge or mistaken push is gated by nothing.
Exploiting that requires write access, so it is defence-in-depth rather than an
externally reachable weakness.

Revisit if release-branch hotfixing becomes routine; that is the condition under
which the residual gap starts to matter. The likely remedy is the four contexts
that gate `main`, since a release branch is what becomes `main` — but any check
added here must be verified to actually trigger on `release/*` first, because a
required context whose workflow never runs blocks the branch permanently.

---

## Workflow Integration

### Status Check Sources

The context name is the job's `name:`, not its key — these were measured by
grepping `name: <context>` across `.github/workflows/`.

**Required on `develop`** (all twelve). Since CI trim phase 1b several contexts are
posted by a gate job that stubs on one event and path-gates on another; see
[the workflows README](../../.github/workflows/README.md#gate-jobs-stubbed-and-path-gated-contexts-ci-trim-phase-1b):

| Context name | Real run | Stub |
|---|---|---|
| `validator` | host-side PR validator commit status (`make test-agent-complete` on the PR head) | `validator-queue-stub.yml` (queue) |
| `integration-tests` | `test-suite.yml` (daily, dispatch, `v*` tags, PR to main) | `test-suite.yml` gate (every PR and the queue) |
| `Build Gate` | `cross-platform-build.yml` (Postgres leg path-gated in the queue) | `documentation.yml` (docs-only PRs only) |
| `security-deployment-gate` | `production-gates.yml` (queue, path-gated) | `production-gates.yml` gate (PR); `documentation.yml` (docs-only PRs only) |
| `Controller Integration Tests (Linux)` | `production-gates.yml` (queue, path-gated) | `production-gates.yml` gate (PR); `documentation.yml` (docs-only PRs only) |
| `trivy-scan` | `security-scan.yml` (queue, path-gated) | `security-scan.yml` gate (PR); `documentation.yml` (docs-only PRs only) |
| `CodeQL` | `codeql-analysis.yml` | `codeql-stub.yml` |
| `zizmor` | `zizmor.yml` (PR, path-gated to `.github/**`) | `zizmor.yml` gate (queue) |
| `frontend-checks` | `frontend-ci.yml` | none |
| `CLA signature check` | `cla-check.yml` | none |
| `fleet-e2e-tests` | `fleet-e2e.yml` (`merge_group` only) | `fleet-e2e-pr-stub.yml` (`pull_request` only) |
| `steward-compat-e2e` | `steward-compat-e2e.yml` (daily, `release/**`, `v*` tags, dispatch) | `steward-compat-e2e.yml` gate (queue); `fleet-e2e-pr-stub.yml` (PR) |

**Advisory, not required** — these fail on findings but do not block a merge:

| Context name | Source workflow |
|---|---|
| `nancy-scan` | `security-scan.yml` |
| `gosec-scan` | `security-scan.yml` (`workflow_dispatch` only) |
| `staticcheck-scan` | `security-scan.yml` (`workflow_dispatch` only) |
| `security-validation` | `security-scan.yml` |

---

## Related Documentation

- [Git Workflow](./git-workflow.md) - Development workflow and branching strategy
- [Production Gates](../../.github/workflows/production-gates.yml) - Security and quality gates
