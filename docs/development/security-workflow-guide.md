# CFGMS Security Workflow Guide

## Overview

This guide provides comprehensive documentation for the CFGMS security workflow, covering the complete pipeline from local development to production deployment. The security workflow ensures that no critical vulnerabilities reach production while providing automated remediation guidance and emergency override capabilities.

## Table of Contents

1. [Security Tools Overview](#security-tools-overview)
2. [Local Development Workflow](#local-development-workflow)
3. [GitHub Actions Integration](#github-actions-integration)
4. [Production Deployment Gates](#production-deployment-gates)
5. [Emergency Override Process](#emergency-override-process)
6. [Automated Remediation](#automated-remediation)
7. [Troubleshooting](#troubleshooting)
8. [Performance Optimization](#performance-optimization)
9. [Metrics and Monitoring](#metrics-and-monitoring)

## Security Tools Overview

The CFGMS security workflow integrates four complementary security scanning tools:

### 1. Trivy - Vulnerability Scanning

- **Purpose**: Scans filesystem for known vulnerabilities in dependencies and infrastructure
- **Scope**: Critical/High CVEs, secrets, misconfigurations
- **Blocking**: Partly. `trivy-scan` (`security-scan.yml`) and `security-deployment-gate` (`production-gates.yml`) are required contexts that run Trivy with `--exit-code 1`, but since CI trim phase 1b (2026-12-05) the scan runs in the merge queue only when the entry changes a dependency or image input (`scripts/ci-path-filter.sh`, suite `deps`); otherwise both contexts pass without a scan, and on pull requests both are stubs. The daily scheduled run on develop scans the whole tree, including secrets and misconfiguration, and a finding there does not block a merge — it is found after the fact
- **SARIF Support**: Yes (GitHub Security tab integration; uploaded with `if: always()` so findings land in the Security tab even when the job fails)

### 2. Nancy - Go Dependency Scanning

- **Purpose**: Specialized Go module vulnerability scanning
- **Scope**: Go dependencies and transitive dependencies
- **Blocking**: No (informational, but tracked)
- **SARIF Support**: No (custom integration)

#### CVE suppression file (`.nancy-ignore`)

When a CVE cannot be remediated because no patched upstream release exists, suppress it
in `.nancy-ignore` at the repository root rather than silencing the entire scan.

**Format** (nancy v2.1.1):

```
# Comment lines start with #
CVE-YYYY-NNNNN until=YYYY-MM-DD
```

The `until=YYYY-MM-DD` field sets an expiry: once the date lapses nancy re-reports
the CVE as a live finding, which forces a re-review. Every entry must have an expiry
at most 15 days after the suppression date.

**What justifies an entry:**

- No patched upstream release exists at the time of suppression.
- The affected package cannot be removed or replaced without significant rework.
- The CVE has been triaged and the risk is accepted for the suppression period.

**What does NOT justify an entry:**

- "We haven't gotten around to it yet." Upgrade the dependency instead.
- Blanket suppression of multiple unrelated CVEs — one entry per CVE, no wildcards.
- Suppressing a CVE that a newer release fixes.

**Adding a suppression:**

1. Confirm no fixed release exists: `go list -m -versions <module>` to check upstream.
2. Add an entry to `.nancy-ignore` with a comment block naming the package, the reason,
   and the expiry.  Keep the comment immediately above the CVE line.
3. Run `make security-deps` (requires `GUIDE_TOKEN`) to confirm the scan now passes.
4. Open a PR — the `nancy-scan` CI job validates it.

**Reviewing suppressions (weekly dependency scan):**

When `dependency-pin-check.yml` fires or the `/refresh-pins` skill runs:

1. Check each entry in `.nancy-ignore` for entries near or past their `until=` date.
2. Run `go list -m -versions <module>` for each suppressed package to see if a fix landed.
3. If a fix exists: upgrade via `go get <module>@<version>` and remove the entry.
4. If no fix: renew the `until=` date (at most 15 days out) and update the comment with today's re-check date.

**Active suppressions:** `.nancy-ignore` is the list. Each entry's comment block names
the package, the reason and the expiry.

**Scoping verification — a second, unrelated CVE still fails the gate:**

`make security-deps` runs `scripts/verify-nancy-ignore-scope.sh` against `.nancy-ignore`
before invoking nancy, and fails closed on:

- any entry containing a wildcard character (`*`, `?`, `[`) — nancy has no glob
  matching, so a wildcard is either a no-op or a mistaken attempt at a blanket
  ignore, and either way it is rejected;
- a missing or malformed `until=YYYY-MM-DD` expiry — nancy v2.1.1 aborts parsing
  the *rest of the file* on the first bad date (the error is swallowed by its
  caller, `internal/cmd/root.go`), so a broken second entry would silently drop
  every entry after it, including ones that were previously working;
- duplicate entries for the same CVE.

This was verified directly against nancy's source (tag `v2.1.1`, commit
`8fde7f5dde1cf4b0f6443a60c9f87d6eaa1b980f`): `internal/ossindex/types.go`
`maybeExclude` matches with `v.Cve == ex || v.ID == ex` — plain string equality,
no prefix or pattern matching. `scripts/verify-nancy-ignore-scope.sh` replicates
that exact check (and nancy's two parsing regexes, `unixComments` and
`untilComment`) against a synthetic CVE id that is deliberately absent from the
file, and fails if that synthetic id is ever reported as excluded — proving, on
every `make security-deps` run and with no network or `GUIDE_TOKEN` required,
that only the literal ids listed in `.nancy-ignore` are ever suppressed. See
`scripts/verify-nancy-ignore-scope_test.sh` for the fixture coverage (run with
`bash scripts/verify-nancy-ignore-scope_test.sh`).

To additionally confirm end-to-end against a live Sonatype Guide scan: with a
valid `GUIDE_TOKEN` exported, temporarily add an unrelated, genuinely vulnerable
module (e.g. `go get github.com/dgrijalva/jwt-go@v3.2.0+incompatible`, which
carries known, unfixed CVEs) to a scratch `go.mod`, run `make security-deps`, and
confirm it still exits non-zero — then discard the scratch change.

### npm audit gate (`web/`)

The `Security audit` step of the `frontend-checks` lane (`frontend-ci.yml`) and
`npm run audit` in `web/` both run `scripts/npm-audit-gate.sh`. The gate runs
`npm audit --json` and fails on every high or critical advisory, the same
threshold as `npm audit --audit-level=high`, except advisories covered by an
active entry in `web/npm-audit-exceptions.txt`.

- **Entry format**: `GHSA-xxxx-xxxx-xxxx package=<npm-package> until=YYYY-MM-DD`
  with a rationale comment beside it. IDs are exact literals: a wildcard, a
  prefix, a non-GHSA id, a missing `package=`, or a missing or unparseable
  `until=` fails the gate.
- **Expiry**: an entry applies only while today (UTC) is before `until=`. On or
  after that date the gate fails on the advisory again.
- **Patched-release rule**: an entry also stops applying when the newest
  published version of its package (`npm view <package> version`) is newer than
  the newest version resolved in `web/package-lock.json`. A newer release is the
  only way an advisory with no fix becomes fixable, so the lockfile must be
  updated then. `npm audit`'s `fixAvailable` is not used: it can propose a
  semver-major downgrade.
- **Dependent packages**: a high/critical finding on a dependent package (its
  `via` is the name of another vulnerable package) is tolerated only when every
  advisory it traces to is an active exception. Any other advisory in the chain
  fails the gate.
- **Fail closed**: empty `npm audit` output, JSON without `.vulnerabilities`, an
  unreachable `npm view`, or a package missing from the lockfile fails the gate.
- **15-day maximum**: every entry should expire at most 15 days after it is added,
  as with `.nancy-ignore`. This is a review convention; the gate cannot know when
  an entry was added.
- **Removal**: when a patched release exists, run `cd web && npm update <package>`
  and delete the entry.

`scripts/npm-audit-gate_test.sh` covers the gate offline with fixture audit
documents and an injected date (`NPM_AUDIT_GATE_TODAY`) and newest published
version (`NPM_AUDIT_GATE_LATEST_<PACKAGE>`); `make test-scripts` runs it.

### 3. gosec - Go Security Patterns

- **Purpose**: Static analysis for Go security anti-patterns
- **Scope**: 127+ security checks for common Go vulnerabilities
- **Blocking**: No (informational, but tracked)
- **SARIF Support**: Yes (GitHub Security tab integration)
- **Invocation**: always through `scripts/run-gosec.sh` (CI and `make security-gosec`). gosec passes the absolute path of every non-test file in a package to `golang.org/x/tools/go/packages`, which splits the list into chunks once it exceeds 16,383 characters; a chunked package fails with `undefined:` type errors rather than findings. The wrapper scans from a private, per-run short root (`mktemp -d /tmp/gXXXXXX` holding a one-character symlink `s` to the checkout, about 14 characters, removed on exit), verifies the link target, and first runs `scripts/check-gosec-load-length.sh`, which fails when any package's file list exceeds 15,000 characters, naming the package, its length and the limit. The same guard runs on the whole repository as the first step of `make test` (`make check-gosec-load-length`, which uses `go list` and does not need gosec), so a package over the limit fails there before the Go test groups. A package within the limit but above 14,500 characters (a margin of 500, set with `GOSEC_LOAD_WARN_MARGIN`) is named on stderr as a `WARNING`; the exit code stays 0. The remedy is to split the package; do not exclude it from gosec.

### 4. staticcheck - Advanced Static Analysis

- **Purpose**: Advanced Go code quality and correctness analysis
- **Scope**: 47 categories of code quality issues
- **Blocking**: No (code quality focus)
- **SARIF Support**: Limited (JSON output converted)

### 5. CodeQL - Semantic Code Analysis

- **Purpose**: Deep semantic / data-flow analysis (taint tracking) for vulnerability classes like path-injection (CWE-22), log-injection (CWE-117), and clear-text logging (CWE-312)
- **Scope**: Whole-program data flow, run in GitHub Actions (`codeql-analysis.yml`)
- **Blocking**: Two checks are named `CodeQL` on a Go PR, and the ruleset context is not pinned to an app. The `github-actions` one (`codeql-summary`) fails only when the analysis job fails (build, extraction or SARIF upload), never on alerts, because `fail-on` is unset. The native `github-advanced-security` one concluded `failure` on PR commits that added new high or critical alerts, and is not posted on `merge_group`. Whether a failing native check blocks enqueueing while the `github-actions` check passes is **open** (see [What blocks a Go PR with a new CodeQL alert](#what-blocks-a-go-pr-with-a-new-codeql-alert)). Findings also post as PR review threads; main's ruleset requires thread resolution, so they gate release PRs in practice
- **SARIF Support**: Native (results land in the Security → Code scanning tab)

#### What blocks a Go PR with a new CodeQL alert

Spike #5973. This subsection records what is established and what is not. It changes no workflow. Four kinds of evidence are used and labelled:

- **[repo]** — read from files in this repository at the time of writing; re-checkable with `git`.
- **[observed 2026-11-07]** — a live observation recorded on #5973 for PR #5965 (head `95909f340e69d00c08b12b3053fc563ef8620d60`).
- **[observed 2026-11-08]** — read-only GitHub API reads (`gh api` GET, GraphQL, timeline) collected on 2026-11-08 and recorded on PR #5988. The session that wrote this subsection had no GitHub access and copied these results; it did not re-query them.
- **[open]** — not established. Nothing marked open may be read as fact.

Apps: `github-actions` is the Actions app (id 15368); `github-advanced-security` is the native code-scanning app (id 57789).

**Check runs named `CodeQL`**

| Event | Check run `CodeQL` from app (`app.slug`) | Posted by | Conclusion | Posted? |
|---|---|---|---|---|
| `pull_request` (Go/web/CodeQL-config paths) | `github-actions` | `codeql-analysis.yml` job `codeql-summary` (`name: CodeQL`), e.g. [run 42256356085](https://github.com/cfg-is/cfgms/actions/runs/42256356085) on PR [#5965](https://github.com/cfg-is/cfgms/pull/5965) | `success` on every commit in the alert cases below, including those where the native check concluded `failure` [observed 2026-11-08] | yes [observed 2026-11-07] |
| `pull_request` (Go/web/CodeQL-config paths) | `github-advanced-security` | native code scanning, not a workflow job | `success` with no new alert; `failure` when the PR adds a new high or critical alert; `neutral` when a base configuration is not found (cases below) [observed 2026-11-08] | yes [observed 2026-11-07] |
| `pull_request` (no Go/web paths) | `github-actions` | `codeql-stub.yml` job `CodeQL`; always `success` [repo] | `success` — e.g. docs-only PRs #5985 and #5987 had only this `CodeQL` check [observed 2026-11-08] | yes |
| `merge_group` | `github-actions` | `codeql-analysis.yml` job `codeql-summary`; `merge_group` ignores `paths`, so it runs for every group. Since the CI trim (2026-12-04) it is a stub there: `analyze` is skipped on `merge_group` and the job passes only on that skip [repo] | `success` on 5 of 5 merge_group commits read (table below) [observed 2026-11-08] | yes |
| `merge_group` | `github-advanced-security` | native code scanning | none posted | **no** — absent on 5 of 5 merge_group commits read [observed 2026-11-08] |

The matrix jobs report as `CodeQL Analysis (go)` and `CodeQL Analysis (javascript-typescript)` (job name × matrix language) [repo]; they are not named `CodeQL`.

**1. The `codeql-summary` job.** It has `needs: [analyze]` and `if: always()`, and exits 0 only when `needs.analyze.result == success` [repo]. It therefore concludes `failure` when `analyze` fails for any reason, including the 34 SARIF upload errors measured in merge-queue runs over 14 days (counts from the Actions API, per #5973). It never reads alert data. Observed: on PRs 5177, 5075, 4636 and 4635/4642 it concluded `success` on the same commit where the native check concluded `failure` (table below) [observed 2026-11-08].

**2. `analyze` and the commented-out `fail-on`.** The `Perform CodeQL Analysis` step has `# fail-on: high` commented out ("disabled for initial setup") [repo]. Consistent with the observation in item 1, `analyze` — and so `codeql-summary` — does not fail because alerts exist. This matches `.claude/agents/acceptance-reviewer.md` Phase 2.1, where CodeQL "runs advisory".

**3. The `github-advanced-security` `CodeQL` check.**

*Pull request — it does fail on a new alert.* A GraphQL scan of the latest head commit of 1050 PRs (created 2026-09-04 to 2026-11-08) found 764 `success` ("No new alerts in code changed by this pull request"), 3 `neutral` and 0 `failure` on a final head. Reading per-commit check runs on the 18 PRs that had PR-only alerts (`code-scanning/alerts?ref=refs/pull/<N>/merge`) found `failure` on intermediate commits [observed 2026-11-08]:

| PR | Commit | Native `CodeQL` conclusion and title | Same-commit `github-actions` `CodeQL` |
|---|---|---|---|
| 5177 | `c37ddc33afb88d905a458077c81c5bf4487dc6d0` | `failure`: 1 new alert including 1 high — [check run](https://github.com/cfg-is/cfgms/runs/117692252181) | `success` — [job](https://github.com/cfg-is/cfgms/actions/runs/39133065615/job/117693513497) |
| 5075 | `da6005ec6b1aa076b646725c8e2e3c0ed146bfd0` | `failure`: 3 new alerts including 3 high — [check run](https://github.com/cfg-is/cfgms/runs/117142614649) | `success` — [job](https://github.com/cfg-is/cfgms/actions/runs/38951016105/job/117145299644) |
| 4636 | `c07e06a7df5f925e5e5b162cfe02f657d1078170` | `failure`: 14 new alerts including 13 high — [check run](https://github.com/cfg-is/cfgms/runs/111998264722) | `success` — [job](https://github.com/cfg-is/cfgms/actions/runs/37379547216/job/112015520478) |
| 4635 / 4642 | `8a5facd0d19cbbd236d3530ee7497f373fe4fcce` | `failure`: 122 new alerts including 7 critical — [check run](https://github.com/cfg-is/cfgms/runs/112000944011) | `success` — [job](https://github.com/cfg-is/cfgms/actions/runs/37380190509/job/112002377722) |

Further `failure` check runs, same-commit `github-actions` check not read: PR 5810 `9a57523cf8a641f2877c357aee1f030f920fde53` ([5 high](https://github.com/cfg-is/cfgms/runs/127131135429)), PR 5703 `3758c7752570bd9e506acb4bec05cf3293316148` ([4 high](https://github.com/cfg-is/cfgms/runs/124479848391)), PR 4372 `d581341428a8f8f0bf7a7774574462e02e645f0b` ([1 high](https://github.com/cfg-is/cfgms/runs/108944155755)), PR 4490 (four commits, e.g. [1 high](https://github.com/cfg-is/cfgms/runs/110639048885)).

Every failing case had at least one high or critical alert. A new alert of medium or lower severity alone was not observed; whether it fails is [open].

*`neutral` case.* PR 5599 head `6c70e066…`: native `CodeQL` `neutral`, "Code scanning cannot determine the alerts introduced by this pull request, because 1 configuration present on refs/heads/develop was not found: /language:javascript-typescript" — [check run](https://github.com/cfg-is/cfgms/runs/124251941282). PR 5599 was enqueued 2026-10-30T19:18:04Z and merged 19:36:46Z [observed 2026-11-08]. The same text appears on open PR 5989 for `/language:go` ([check run](https://github.com/cfg-is/cfgms/runs/128598422503)). GitHub documents that required status checks must have a `successful`, `skipped` or `neutral` status ([About protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches)), so a `neutral` native check does not block.

*merge_group — not posted.* `commits/<sha>/check-runs?per_page=100` was read for five merge_group commits; the only checks named `CodeQL` were from `github-actions` and all concluded `success` [observed 2026-11-08]:

| merge_group run | Head SHA | Checks named `CodeQL` |
|---|---|---|
| [pr-5987](https://github.com/cfg-is/cfgms/actions/runs/42434483596) | `fcb2957c5944f81f732a40cd0105cde9928e3598` | 1: `github-actions` success |
| [pr-5986](https://github.com/cfg-is/cfgms/actions/runs/42430222866) | `5f2c83cb7313d698734a83e63df961f60c7e0f40` | 2: both `github-actions` success (this run and [push run 42431255252](https://github.com/cfg-is/cfgms/actions/runs/42431255252) on develop) |
| [pr-5985](https://github.com/cfg-is/cfgms/actions/runs/42427708327) | `5c581f547c6671282a73329ab96ff271a88aca91` | 1: `github-actions` success |
| [pr-5984](https://github.com/cfg-is/cfgms/actions/runs/42420660003) | `78a71be54274813743c89e197a1f6e83ce4f1ad0` | 1: `github-actions` success |
| [pr-5971](https://github.com/cfg-is/cfgms/actions/runs/42370890718) | `168580dd3756aae8722cf07eef4da433db1ba799` | 1: `github-actions` success |

Open default-branch alerts 1563 (JavaScript, medium) and 1634 (`go/weak-sensitive-data-hashing`, high) had open instances on every recent `refs/heads/gh-readonly-queue/develop/pr-*` ref, and those merge_group commits still carried only a passing `github-actions` `CodeQL` [observed 2026-11-08]. The merge_group analysis does not turn alerts into a failure. This agrees with the `merge_group` comment in `codeql-analysis.yml` that the native status is PR-only; five commits is a sample, not an exhaustive read.

*Check-failure threshold — setting unreadable.* The following were read [observed 2026-11-08]: `GET repos/cfg-is/cfgms/code-scanning/default-setup` returns 200 with `state: not-configured` (advanced setup through the workflow) and no threshold field; `GET repos/cfg-is/cfgms` `.security_and_analysis` has no threshold field; `GET repos/cfg-is/cfgms/rules/branches/develop` returns only ruleset 11647684, which has no `code_scanning` rule; `GET orgs/cfg-is/rulesets` returns 404; `GET repos/cfg-is/cfgms/branches/develop/protection` returns 404 ("Branch not protected"). The repository's check-failure threshold therefore **could not be read** and is not assumed. The observed behaviour (high and critical fail) is consistent with GitHub's documented default, "If the code scanning results check finds any problems with a severity of `error`, `critical`, or `high`, the check fails", which the page says can be overridden in repository settings ([Triaging code scanning alerts in pull requests](https://docs.github.com/en/code-security/code-scanning/managing-code-scanning-alerts/triaging-code-scanning-alerts-in-pull-requests)). Whether this repository overrides it is [open]. The configurable thresholds are described in [Set code scanning merge protection](https://docs.github.com/en/code-security/code-scanning/managing-your-code-scanning-configuration/set-code-scanning-merge-protection).

**4. The unpinned ruleset context.** Ruleset 11647684 (`Develop Branch Protection`, target `refs/heads/develop`, active) has `required_status_checks` with exactly `{"context":"CodeQL"}` (no `integration_id`) and `strict_required_status_checks_policy: false`; its `merge_queue` rule uses grouping `ALLGREEN` and method `SQUASH` [observed 2026-11-08]. A check run named `CodeQL` from any app can satisfy the context. On a Go PR two such check runs exist: PR #5986 head `650ca19b58d2b9f24a28fbadd846f883b6654f67` has `github-actions` `success` ([job](https://github.com/cfg-is/cfgms/actions/runs/42429107572/job/128574962743)) and `github-advanced-security` `success` ([check run](https://github.com/cfg-is/cfgms/runs/128574138965)) [observed 2026-11-08].

What GitHub does when two same-named check runs from different apps disagree is **not documented** on the pages read ([About protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches), [Available rules for rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets), [Troubleshooting required status checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/troubleshooting-required-status-checks), the two code-scanning pages above). They say a check and a commit status with the same name must both pass, and that the same job name in multiple workflows "can cause ambiguous status check results and block pull requests from being merged"; neither covers two check runs from two apps. No observed case had the two disagree at the moment of enqueue: in PRs 4372, 4490, 5075, 5177, 5703 and 5810, `added_to_merge_queue` (timeline API) happened only after a later commit whose native check was `success` [observed 2026-11-08]. Which check GitHub evaluates when they disagree is [open].

**Can a Go PR with a new, undismissed CodeQL alert be enqueued?** Not established, and the one missing link is narrow.

- Established: on `pull_request` the native `github-advanced-security` `CodeQL` check concludes `failure` for new high or critical alerts, while the `github-actions` `CodeQL` check on the same commit concludes `success` (items 1 and 3).
- Established: on `merge_group` the native check is not posted, and the `github-actions` `CodeQL` passes even with open high alerts present on the queue ref. The queue run does not reject on alerts.
- Open: whether a failing native check blocks enqueueing while a same-named `github-actions` check passes (item 4). In 60+ days no PR was enqueued with a failing native check on its head: 0 of 764 final heads failed, so history cannot say whether GitHub would have refused. Medium-only alerts and the repository threshold are also open.
- Closing it needs GitHub documentation for same-name check runs from two apps, or a throwaway **draft** PR that adds one well-known test pattern, is never marked ready or enqueued, and is closed unmerged, with its `mergeStateStatus` and `mergeable` recorded while the native check is `failure` and the `github-actions` check is `success`. No such PR was opened for this spike.

Independently of GitHub's checks, the agent pipeline's acceptance review (`.claude/agents/acceptance-reviewer.md` Phase 2.1) blocks agent PRs on new alerts on the PR merge ref [repo]; it does not cover human-authored PRs.

**Contradictions with existing comments [repo].** The header of `codeql-stub.yml` and the `merge_group` comment in `codeql-analysis.yml` say a stub on merge_group "would false-green a Go PR's real findings", and `.github/workflows/README.md` calls the real analysis "authoritative" in the queue. The observations above do not support that: the merge_group `codeql-summary` run reads only the analysis job result, and the native check that does fail on alerts is not posted on merge_group. The CI trim that removed the merge_group analysis corrected those files (see **Done** below).

**Implication for the merge-queue run.** Removing the merge_group analysis would not let a Go PR with a new alert through that the queue run catches today: the queue run does not fail on alerts (observed, 5 of 5 commits, with open high alerts on the queue refs), and the only check that fails on alerts runs on `pull_request`, which a change to the `merge_group` trigger does not touch. What the queue run does produce is eviction on analysis or SARIF upload failure (34 in 14 days). Whether a PR with a failing native check can be enqueued at all is decided at the pull request, by the open item 4, and is independent of the queue analysis. If the merge_group analysis is removed, `merge_group` must still produce a job named `CodeQL` (for example a stub that triggers on `merge_group`), because a queue that requires `CodeQL` otherwise waits forever; `test_codeql_context_present_on_merge_group` in `scripts/test-scripts.sh` fails if neither workflow provides one. The follow-up story can proceed on that basis, and should file the draft-PR experiment separately if the enqueue question matters to it.

**Done (CI trim, founder decision 2026-12-02).** The merge_group analysis was removed on this basis: `codeql-summary` posts `CodeQL` as a stub on `merge_group`, the comments named above were corrected, and develop is analyzed by a daily schedule instead of on every push. The enqueue question (item 4) is still open.

#### Custom models & false positives (IMPORTANT)

CodeQL cannot see our runtime validators, so it raises false positives where a value is actually sanitized. We correct this with a **CodeQL data-extension pack**, not by editing the upstream `github/codeql` repo:

- **Pack source**: `.github/codeql/extensions/` — `qlpack.yml` (`cfg-is/cfgms-go-extensions`) plus `models/*.model.yml`.
- **Publish requirement**: the pack is referenced *by name* from `.github/codeql/codeql-config.yml` (`packs:`) and **must be published to the ghcr.io CodeQL pack registry** by `.github/workflows/codeql-pack-publish.yml`. **Local-path pack references are not supported by the codeql-action** — a model file on disk does nothing until the pack is republished.
- **Bump the version (REQUIRED for every model change)**: editing a `models/*.yml` does nothing on its own. `codeql pack publish` refuses to overwrite an existing `<name>@<version>` and no-ops (`"already exists"`); the publish workflow treats that as a green no-op. You **must bump `version:` in `.github/codeql/extensions/qlpack.yml`** in the same change, or the registry keeps serving the old pack and your model stays inert (it will still *bundle* fine, masking the problem).
- **Already modeled**: `safeJoin` (path-injection), `ValidateAndCleanPath` (path-injection), `SanitizeLogValue` + `RedactedID` (log-injection / clear-text-logging).

Decision path for a CodeQL alert:

1. **Genuine bug** → fix the code (e.g. wrap operator-supplied values in `logging.SanitizeLogValue`).
2. **False positive with a real, value-returning sanitizer** (e.g. `safeJoin`, `ValidateAndCleanPath`) → add/extend a model. Use **both** `barrierModel` (kind = the sink kind, e.g. `path-injection`; CodeQL ≥ 2.25.2) **and** `summaryModel(kind=value)` together — neither is reliable alone across all taint-flow paths (json.Decode field-selection flows bypass barrierModel in some CodeQL versions; summaryModel can miss other paths). Also prefer refactoring the call site to *use the sanitizer's return value* (e.g. `cleanedBase := ValidateAndCleanPath(...)`) rather than discarding it — a code-level taint barrier is more robust than any model. Verify the exact `barrierModel` tuple format against `github/codeql:go/ql/lib/ext/` — the format is finicky and CI is the only reliable verification (CodeQL can't be modeled-and-tested purely locally).
3. **False positive from a guard-style validator** (returns only `error`, e.g. blobstore `validateKey`/`validateKeyComponent`) or a **heuristic source** (CodeQL flagging a variable *named* `*SecretKey` that holds a SecretStore key *reference*, not a value) → data extensions can't cleanly model these; **dismiss the alert with justification** (or refactor to a value-returning sanitizer that *can* be modeled).
4. **False positive from struct field-insensitivity** (CodeQL traces taint through a whole struct because one field is a secret — e.g. `APIKey.Key` — even though only non-secret fields are logged) → these **cannot** be fixed by extension-pack models (no field-access barrier primitive exists). Dismiss with justification; confirm via grep that no secret/credential field value is passed to the logger at the flagged site.
5. **Heuristic source you control the name of** → **rename the identifier**. This is strictly better than dismissal: it clears the alert permanently and stops it re-firing at every new sink the value reaches. See the exact regexes below before choosing a replacement name.

##### The sensitive-name heuristic, exactly

`clear-text-logging` classifies a source by **identifier name alone**, regardless of type — a `bool` named `PasswordSet` is a "secret". The matcher lives in the CodeQL Go pack at `semmle/go/security/SensitiveActions.qll` (module `HeuristicNames`) and consults **no** data extension, so the pack cannot suppress it. There are exactly three source patterns:

| Classification | Regex |
|---|---|
| secret | `(?is).*((?<!is)secret\|(?<!un\|is)trusted).*` |
| account info | `(?is).*(puid\|username\|userid).*` |
| password | `(?is).*pass(wd\|word\|code\|phrase)(?!.*question).*` and `(?is).*(auth(entication\|ori[sz]ation)?\|api\|secret)key.*` |

A name matching any of them is a source **unless** it also matches the suppressor `(?is).*(test|redact|censor|obfuscate|hash|md5|(?<!un)mask|sha|((?<!un)(en))?(crypt|code)).*`. That suppressor is also what makes a *call* a barrier (`ObfuscatorCall`) — which is why `logging.RedactedID` blocks clear-text-logging flow but `logging.SanitizeLogValue` does not.

Notably **`credential` is not a trigger word** — it appears in no regex in the Go pack. `HasCredential`, `credentialRef`, `userStoreRef` and `passStoreRef` are all clean; `userSecretKey`, `passSecretKey`, `passwdFile`, `PasswordSet` and `secretKey` were not. Test a candidate name against the table above before committing to it, and read the local pack copy (`~/.codeql/packages/codeql/go-all/<version>/semmle/go/security/SensitiveActions.qll`) rather than trusting this table if the two disagree.

#### Model inventory and dismissal log (most recent first)

| Pack version | Alert IDs | Kind | Resolution | Notes |
|---|---|---|---|---|
| 0.0.11 | #1298 | reflected-xss | Dismiss | `features/reports/api/handlers.go:166` — `w.Write(exportData)` after `html/template.Execute`. False positive: `X-Content-Type-Options: nosniff` is set (line 164); `setExportHeaders` sets a format-derived `Content-Type` (line 165); the only HTML-typed output path (`FormatHTML`) renders through Go's contextually-auto-escaping `html/template.Execute` with no `template.HTML()` or unsafe-cast bypass found. CodeQL does not model `html/template` auto-escaping as a sanitizer barrier. |
| 0.0.11 | #668 | log-injection | Code fix | `features/controller/api/handlers_deployments.go:45` — `"error", err` in `s.logger.Error("Failed to list push records", ...)`. Wrapped raw `err` in `logging.SanitizeLogValue(err.Error())`. Data-extension pack cannot suppress log-injection alerts (sanitizer classes are hardcoded in the upstream query); code fix is the only valid disposition. |
| 0.0.11 | #1304 | log-injection | Code fix | `features/rbac/manager.go:906-908` — `"subject_id", subjectID` and `"error", invErr` in `slog.Warn("rbac: failed to invalidate subject cache after RevokeRole", ...)`. Wrapped both raw values in `logging.SanitizeLogValue(...)`. Same hardcoded-sanitizer constraint as #668; code fix only. |
| 0.0.11 | #1240, #1241 | zipslip | Model | `features/modules/extended/github_runner.safeJoin` added as `summaryModel` + `barrierModel(path-injection)`. A second, independent `safeJoin` from the flatfile one already modelled — it rejects any `..` segment and re-verifies containment with `filepath.Rel` before returning the extraction target. |
| 0.0.11 | #1289, #1284, #1285, #1116–#1121, #1126–#1130, #1138, #1139 | clear-text-logging | Rename | Name-heuristic FPs, fixed at the source by renaming the five identifiers that were classified as secrets by name: `PasswordSet`→`HasCredential` (a bool; also renames the module yaml key `password_set`→`has_credential`), `userSecretKey`/`passSecretKey`→`userStoreRef`/`passStoreRef` (hyperv — SecretStore *lookup keys*, not values), `passwdFile`→`userDBPath` (the path `/etc/passwd`), `secretKey`→`credentialRef` (api — a store lookup path). See "The sensitive-name heuristic, exactly" above for why these names matched and why the replacements do not. |
| 0.0.11 | #1232 | log-injection | Dismiss | `handlers_ip_trust.go:78` — the flagged argument is `req.PreSeeded`, a `bool`. CodeQL is field-insensitive over the JSON-decoded request struct and does not type-filter the `slog` variadic `...any`, so a boolean is reported as a log-injection sink argument. A bool cannot carry CR/LF; there is nothing to sanitize. |
| 0.0.11 | #530 | path-injection | Dismiss | `pkg/security/fileaccess.go:189` — the `os.Stat(parent)` existence probe inside `ValidateAndCleanPath`'s deepest-existing-ancestor walk. The sink is *inside the sanitizer itself*, after the pre-resolution containment check at lines 160–164 has already proven the path is inside the base, so the pack's `barrierModel` on the function's return value cannot apply. Read-only probe; no path outside the base is ever touched. |
| 0.0.10 | #1101 | clear-text-logging | Dismiss | Map field-insensitivity FP: `PasswordSet bool` in `stdlib/user/interface.go ToMap()` taints the generic `configMap` used by the hyperv executor; CodeQL propagates taint to `configMap["vhd_path"]` → `cfg.VHDPath` → `seedVHDPath()` → `mediaPath` in `vm_provision.go:876`. `mediaPath` is a filesystem path, not a credential; `PasswordSet` is a boolean flag. No secret value is logged at that site (grep-confirmed). Cannot be modeled (no map-key/field-access barrier primitive). |
| 0.0.7 | #745, #746 | path-injection | Code fix + model | `git_store.go`: use `cleanedBase` (return value of `ValidateAndCleanPath`) instead of raw `tenantID` in `filepath.Join`. `ValidateAndCleanPath` added as `summaryModel` + `barrierModel` in `path-injection-sanitizers.model.yml`. |
| 0.0.7 | #669, #713, #714, #715, #722 | log-injection | Model + dismiss | `SanitizeLogValue` `summaryModel(kind=value)` added as belt-and-suspenders over existing `barrierModel` (json.Decode field-selection flows bypass barrierModel alone). Alerts dismissed as FP: all sites already wrap input in `SanitizeLogValue`; the barrierModel is correct but insufficiently reliable. |
| 0.0.7 | #774, #777 | clear-text-logging | Dismiss | Struct field-insensitivity FP: `keyInfo.ID`/`keyInfo.TenantID` (middleware.go) and `deviceID` (controller_service.go) are non-secret fields; the struct's `Key`/`Token` field is never logged. Cannot be modeled (no field-access barrier primitive). |
| 0.0.6 | #747–#751 | log-injection | Dismiss | handlers_registration_refresh.go — json.Decode field-selection sources; all sites use `SanitizeLogValue`. Same heuristic-source class as #669–#722. |
| 0.0.5 | safeJoin | path-injection | Model | `summaryModel` + `barrierModel` for `pkg/storage/providers/flatfile.safeJoin`. |

### 6. Go Native Fuzzing

- **Purpose**: Finds panics and unexpected crashes in parse/decode boundaries under adversarial input — the threat-model-relevant surfaces a compromised steward or malicious config push would hit
- **Scope**: CFGMS-owned parse surfaces (does NOT fuzz `crypto/x509`, `google.golang.org/protobuf`, or any vendored library's own internals)
- **Blocking**: **NOT a PR gate** — time-boxed fuzzing is flaky as a required check. Runs nightly via `.github/workflows/fuzz-nightly.yml`
- **Discovery**: `scripts/fuzz-all.sh` auto-discovers all `Fuzz*` targets via `go test -list '^Fuzz'` for each listed package — any new `Fuzz*` target in a listed package is picked up automatically, no workflow edit needed

**Fuzz targets:**

| Target | File | Surface |
|--------|------|---------|
| `FuzzUnmarshalStewardConfig` | `pkg/config/manager_fuzz_test.go` | `yaml.Unmarshal` + `ValidateConfiguration` on steward config payloads (the config-parsing boundary a malformed `cfg push` would hit) |
| `FuzzReassembleDNA` | `features/controller/transport/dna_handler_fuzz_test.go` | Both `json.Unmarshal` calls in `reassembleDNA` on concatenated steward-supplied `DNAChunk` payload bytes (the compromised-steward-to-controller wire boundary) |
| `FuzzParseEID` | `pkg/entitygraph/types/eid_fuzz_test.go` | Hand-rolled `ParseEID` parser on steward/directory-supplied identifier strings |
| `FuzzParseCertificateFromPEM` | `pkg/cert/utils_fuzz_test.go` | PEM decode + `x509.ParseCertificate` (mTLS-everywhere means cert parsing is the highest threat-model-relevant fuzz surface) |
| `FuzzParseCertificateChainFromPEM` | `pkg/cert/utils_fuzz_test.go` | Multi-block `pem.Decode` loop |
| `FuzzParsePrivateKeyFromPEM` | `pkg/cert/utils_fuzz_test.go` | PEM block type dispatch to `x509.ParsePKCS1PrivateKey` / `ParsePKCS8PrivateKey` / `ParseECPrivateKey` |
| `FuzzGzipDecompress` | `features/controller/fleet/storage/compression_fuzz_test.go` | Storage read-back decompression boundary: gzip-decompress then `proto.Unmarshal` into `commonpb.DNA`. Decompression-bomb surface — an attacker writing to the config store's compressed blob could trigger unbounded memory growth. |
| `FuzzOptimizedDNADecompress` | `features/controller/fleet/storage/compression_fuzz_test.go` | Distinct second decode boundary for the `dna-optimized` compressor: gzip-decompress then `json.Unmarshal` into `serializedOptimizedPayload`, then manual field-by-field reconstruction with index bounds checks. |
| `FuzzSplitCSVLine` | `features/steward/dna/hardware_parse_fuzz_test.go` | RFC-4180 CSV parser (hardware_parse.go:27) on raw CIM/WMI command output — real untrusted-input boundary when the invoked binary is compromised or its output is truncated/malformed. |
| `FuzzCimDataRows` | `features/steward/dna/hardware_parse_fuzz_test.go` | Multi-row CSV splitter (hardware_parse.go:55) — exercises header-skip and blank-line-skip logic. |
| `FuzzParseCIMComputerSystem` | `features/steward/dna/hardware_parse_fuzz_test.go` | Full Win32_ComputerSystem CIM parse pipeline including `strconv.ParseInt` on the TotalPhysicalMemory field. |
| `FuzzParseCIMMemoryModules` | `features/steward/dna/hardware_parse_fuzz_test.go` | Multi-row memory module parser — sums capacities across arbitrarily many rows; higher combinatorial complexity than single-row parsers. |

> **Why no `FuzzZstdDecompress` or `FuzzLZ4Decompress`:** `ZstdCompressor.Decompress` and `LZ4Compressor.Decompress` are one-line delegates to `GzipCompressor.Decompress` (compression.go:225, :308 — design decision documented at line 219: "zstd/LZ4 compression requires build tags... GZIP is the universal fallback"). A separate fuzz target for either would exercise the exact same code path as `FuzzGzipDecompress` and add zero real coverage.

**Corpus locations:** `<package>/testdata/fuzz/<FuzzName>/` — crash entries are committed as regression fixtures and uploaded as workflow artifacts by `fuzz-nightly.yml`.

**Local run:**

```bash
# Run a single target for 30 seconds
go test -run='^$' -fuzz='^FuzzParseEID$' -fuzztime=30s ./pkg/entitygraph/types/

# Run all targets via the auto-discovery script (same as CI)
./scripts/fuzz-all.sh 30s
```

### 7. OpenSSF Scorecard

- **Purpose**: Measures supply-chain security posture across 18 checks (dependency pinning, token
  permissions, code review, branch protection, SAST, fuzzing, and more)
- **Scope**: `develop` branch state (Scorecard scores the default branch regardless of which branch
  the workflow runs from)
- **Blocking**: No — runs post-merge on push to `develop` and weekly; NOT a required PR check
- **SARIF Support**: Yes (published to GitHub Security tab and to the OSSF public dashboard)
- **Workflow**: `.github/workflows/scorecard.yml`

#### Baseline (2026-07-24, commit fa292575, Scorecard v5.5.0)

**Overall score: 6.3 / 10**

Scored using Scorecard CLI v5.5.0 with the default `GITHUB_TOKEN` against `develop` commit
`fa292575`. Two checks (`CII-Best-Practices`, `Vulnerabilities`) hit network errors in the
container environment and are excluded from the average; they will resolve on the first GitHub
Actions workflow run (the GHA runner has the required external API access). The score above is the
real CLI-measured value — the first `workflow_dispatch` after the workflow lands on `develop` will
produce the definitive GHA-run score.

**Checks at full marks (10/10):** CI-Tests, Dangerous-Workflow, Dependency-Update-Tool, Fuzzing,
License, Maintained, Packaging, SAST, Security-Policy.

**Checks below full marks — gap list:**

| Check | Score | Gap / Rationale | Owning Story or Status |
|-------|-------|-----------------|------------------------|
| Binary-Artifacts | 9/10 | Scorecard detected binaries in the repository | Follow-up investigation |
| Pinned-Dependencies | 7/10 | ~~Dockerfiles use image tags without SHA digest~~ **Resolved (Issue #3202)**: all six `FROM` lines across `.claude/tooling/devcontainer/Dockerfile`, `cmd/steward/Dockerfile{,.debian}` and `Dockerfile.test-runner` are now digest-pinned. Remaining findings are `goCommand` (`go install …@vX.Y.Z` in `security-scan.yml`), `downloadThenRun` (`curl … \| sh` in the devcontainer) and `npmCommand` — see "Accepted risks" below. | Docker image pinning done + digest-drift tracking added to `dependency-pin-check.yml` |
| CII-Best-Practices | -1/10¹ | No OpenSSF Best Practices badge obtained; expected 0/10 on GHA run | Future improvement |
| Vulnerabilities | -1/10¹ | OSV scanner failed due to container network restriction; Trivy + Nancy run as blocking gates in `security-scan.yml`; expected 10/10 on GHA run | Covered by existing blocking gates |
| Token-Permissions | 0/10 | **Resolved (Issue #3202)**: `develop-sanity.yml` and `cla-check.yml` moved their write grants from workflow top level to job level; `test-suite.yml`, `fuzz-nightly.yml` and `dependency-pin-check.yml` gained a top-level `permissions: {}`. Every workflow except `frontend-ci.yml` (which grants only `contents: read`) now starts from default-deny. Three jobs still declare write scopes they genuinely need — see "Accepted risks" below. | Migration done; re-score on the next Scorecard run |
| Signed-Releases | 0/10 | No releases cut yet; no cosign / sigstore provenance attached | Future — when release process is established |
| Contributors | 0/10 | 0 contributing organizations; Scorecard rewards multi-org contribution | **Accepted gap — solo-dev model (CLAUDE.md)** |
| Code-Review | 0/10 | 0 approved changesets found; branch protection deliberately omits required reviewers (CLAUDE.md: "squash-only, no-review, solo-friendly") | **Accepted gap — solo-dev model (CLAUDE.md)**. Will improve to 10/10 when team expansion adds required reviews. |
| Branch-Protection | 0/10 | Two compounding factors: (1) default `GITHUB_TOKEN` lacks `administration:read` scope, so Scorecard cannot read the branch ruleset — a founder-provisioned fine-grained PAT added as `SCORECARD_READ_TOKEN` is required to unlock this; (2) even with a PAT, branch protection deliberately omits required PR reviewers (CLAUDE.md solo-dev model), which caps the score below 8/10 regardless. | **Accepted gap — solo-dev model (CLAUDE.md)**. PAT provisioning is a founder-owned decision. No `SCORECARD_READ_TOKEN` secret is provisioned by this story. |

¹ `CII-Best-Practices` and `Vulnerabilities` hit network errors during the container CLI run.
Expected GHA scores: `CII-Best-Practices` → 0/10 (no badge); `Vulnerabilities` → 10/10
(no unfixed known CVEs in OSV data; Trivy/Nancy blocking gates confirm this).

**Realistic ceiling given the solo-dev model: ~7.5–8.0, not 9.0+**

The source issue's "toward 9.0+" framing is walked back here. Even with all fixable gaps
resolved (Token-Permissions, Pinned-Dependencies, Binary-Artifacts, Signed-Releases,
CII-Best-Practices), Code-Review (0/10) and Contributors (0/10) are structurally capped by the
solo operating model, and Branch-Protection stays below 8/10 without required reviewers. This
ceiling is structural — not a gap list to chase.

**Fuzzing:** 10/10 (native Go fuzz targets; Scorecard recognises Go native fuzzing since v5). Score
may improve further as additional fuzz surfaces land from related stories.

#### Accepted risks (Issue #3202)

These Scorecard alerts stay open deliberately. Each has a reason; none is un-triaged.

| Alert | Reason |
|---|---|
| `TokenPermissionsID` — `codeql-pack-publish.yml:publish` (`packages: write`) | Publishes the CodeQL extension pack to ghcr.io. Write to packages is the job. |
| `TokenPermissionsID` — `dast-scan.yml:dast-scan` (`security-events: write`) | Uploads ZAP SARIF to the Security tab. Write to security-events is the job. |
| `PinnedDependenciesID` — `goCommand` (`go install …@vX.Y.Z` in `security-scan.yml`) | Tool installs are version-pinned, and the module checksum database plus `go.sum` provide the integrity guarantee a hash pin would. `dependency-pin-check.yml` already tracks these versions weekly. |
| `PinnedDependenciesID` — `downloadThenRun` / `npmCommand` (`.claude/tooling/devcontainer/Dockerfile`) | Developer container only — never part of a released artifact or of any steward/controller image. Every other `npm install -g` in this Dockerfile (OpenCode) is version-pinned and tracked by `dependency-pin-check.yml`. Claude Code is a deliberate exception (founder decision 2026-10-01, Issue #4473): it installs npm's `stable` dist-tag at build time instead of a pin, because its release cadence (several times a week) makes a hand-maintained pin lag constantly; the resolved version is recorded as the `cfgms.claude_code_version` image label instead. Codex is the second exemption (founder decision 2026-10-13, Issue #4969): it installs npm's `latest` dist-tag (Codex publishes no `stable` tag) so the CLI does not lag the account's model list; the resolved version is recorded as the `cfgms.codex_version` label. See `.claude/skills/refresh-pins/references/cooldown-policy.md`. |
| `CodeReviewID` (0/10), `Contributors` (0/10), `BranchProtectionID` | Structural to the solo operating model documented in `CLAUDE.md` (squash-only, no required reviewers). Not a gap to chase — see "Realistic ceiling" above. |
| `CIIBestPracticesID` | No OpenSSF Best Practices badge obtained. Applying for one is a founder-owned decision, not a code change. |
| `VulnerabilitiesID` | OSV scanner network failure in the container run. Trivy and Nancy run as blocking gates and cover the same ground; expected 10/10 on a GHA run. |

**Base-image digests are now tracked.** Digest pinning freezes the image, so a patched re-push of the
same tag is no longer picked up automatically. `dependency-pin-check.yml` resolves each pinned
`FROM … @sha256:…` against the tag's current digest on its weekly run and reports drift into the
`dependency-pins` issue, so a stale base image surfaces the same way a stale tool version does.

### 8. OWASP ZAP — Dynamic Application Security Testing

- **Purpose**: Unauthenticated baseline DAST scan (spider + passive rules) against the controller's single HTTPS listener, covering both the REST API and the embedded SPA (`features/controller/api/spa.go`).
- **Scope**: Public surface only — no authenticated crawl. Authenticated DAST is a follow-on story.
- **Blocking**: Advisory — not a required merge-queue check. Findings are visible in the workflow artifacts; see below for the escalation path.
- **Workflow file**: `.github/workflows/dast-scan.yml`
- **Triggers**: `workflow_dispatch` (manual) + weekly schedule (Sunday 03:00 UTC).

#### Controller bootstrap (no external DB needed)

The scan uses a self-contained flatfile-storage controller:
- `DefaultConfig().Storage.Provider` = `"flatfile"` — no `CFGMS_STORAGE_PROVIDER` override needed, no database service.
- Certs auto-generated by `pkg/cert.Manager` on first boot into the mounted `/app/certs` volume.
- `CFGMS_HTTP_LISTEN_ADDR=0.0.0.0:8080` overrides the loopback-only default (`127.0.0.1:8080`, Story #1919) so ZAP can reach the container. ZAP's Docker container runs with `--network=host` (see zaproxy/action-baseline source), making `localhost:8080` reachable.
- **`CFGMS_ENABLE_TEST_ENDPOINTS` and `CFGMS_SEED_TEST_TOKENS` are NOT set.** The DAST target runs with production auth posture.

#### ZAP self-signed cert

ZAP's baseline scan sends requests directly to the target and does not validate the server's certificate chain by design (it is a DAST tool, not a browser). The controller's auto-generated cert includes `localhost` as a SAN, so ZAP's hostname resolution is correct even if chain validation were enabled.

#### Rules file (`.zap/rules.tsv`)

Suppresses known-acceptable false positives for the CI scanning surface. Format:

```
# Comment
plugin_id<TAB>threshold
# threshold: IGNORE | INFO | LOW | MEDIUM | HIGH | FAIL
```

Populate this file after the first manual run reveals the alert baseline. Only suppress confirmed false positives that are specific to the CI context (localhost, self-signed cert, flatfile storage) — do not suppress production-relevant findings.

#### Artifacts and findings

- **Workflow artifacts**: ZAP HTML, JSON, and Markdown reports are uploaded as `zap-dast-report` (30-day retention).
- **SARIF**: `zaproxy/action-baseline` does not generate SARIF natively. Use the JSON artifact to review findings. A follow-on story can add a SARIF converter step and upload to the Security tab.

#### Escalation path for findings

1. Run `workflow_dispatch` → download `zap-dast-report` artifact.
2. Review the HTML report for findings at MEDIUM/HIGH severity.
3. Genuine issues → fix the code and open a PR.
4. Confirmed false positives specific to CI surface → add an IGNORE entry in `.zap/rules.tsv` with a comment explaining why.
5. Suppress nothing blindly — every entry in `rules.tsv` must have a justification comment.

### 9. Snyk & SonarCloud — Tool Evaluation

This section records the explicit keep/drop decision for Snyk and SonarCloud, evaluated against
the security tooling stack already running in CI (§§1–8 above). The evaluation answers the
acceptance criterion originally scoped in Issue #2930 and landed via Issue #3083.

#### Snyk — Decision: DROP

- **Purpose**: Developer-first SCA (Software Composition Analysis) platform combining CVE scanning
  of dependencies (`snyk test`), container image scanning (`snyk container test`), and SAST
  (`snyk code test`).
- **Unique coverage over the existing stack**: Minimal.
  - CVE / dependency scanning: Trivy (§1) already scans the filesystem for CRITICAL/HIGH CVEs and
    is a blocking PR gate; Nancy (§2) specifically targets Go module vulnerabilities using OSV
    data. Snyk's SCA surface is a subset of what Trivy + Nancy already cover.
  - Container image scanning: Trivy (`--scanners vuln`) covers Docker images; the
    `security-deployment-gate` already runs Trivy with `--exit-code 1` in `production-gates.yml`.
  - SAST (`snyk code`): pattern-based; CodeQL (§5) provides deeper whole-program data-flow /
    taint-tracking analysis for the same vulnerability classes (path-injection, log-injection,
    clear-text logging). gosec (§3) covers Go-specific security anti-patterns. Snyk Code would be
    a weaker, overlapping signal with no gap to fill.
- **Operational cost**: new `SNYK_TOKEN` organization secret required; new CI job to maintain;
  SaaS dependency; paid tier required for private repositories beyond the OSS free quota.
- **Decision: DROP.** The existing Trivy + Nancy + gosec + CodeQL stack covers Snyk's entire scope
  with a blocking gate (Trivy) and deeper semantic analysis (CodeQL). Adding Snyk would increase
  operational surface and introduce a SaaS dependency without adding unique detection capability.

#### SonarCloud — Decision: DROP

- **Purpose**: Cloud-based code quality and security analysis platform offering quality rules,
  security hotspot detection, and taint-flow analysis across Go and TypeScript in a unified
  dashboard.
- **Unique coverage over the existing stack**: Marginal.
  - Go quality and security rules: staticcheck (§4) covers 47 categories of code quality and
    correctness; gosec (§3) covers Go security anti-patterns. SonarCloud's Go ruleset is largely a
    subset of what these two tools already report.
  - TypeScript security analysis: CodeQL (§5) was extended to TypeScript during Issue #2930
    (`language: ['go', 'typescript']`), providing deep data-flow analysis for the SPA. The lint
    gate also runs `eslint-plugin-security` for pattern-based TypeScript security checks.
  - Multi-language unified dashboard: provides a single-pane view, but all gate results are already
    visible in the GitHub Security tab via SARIF (Trivy, gosec, CodeQL all upload SARIF). The
    incremental value of a separate SonarCloud dashboard is low in the solo-dev model.
- **Operational cost**: new `SONAR_TOKEN` organization secret required; new CI job to maintain;
  paid tier required for private repositories (the free SonarCloud tier is OSS/public-repo only;
  CFGMS is AGPL-3.0 but the repository is private); multi-language scan setup adds maintenance
  complexity.
- **Decision: DROP.** The existing staticcheck + gosec + CodeQL (Go + TypeScript) + eslint-plugin-security
  stack covers SonarCloud's scope. The unified-dashboard benefit is not material given SARIF already
  surfaces all findings in the GitHub Security tab. Operational cost (new secret, new CI job, paid
  subscription for private repo) is not justified by the marginal incremental coverage.

## Local Development Workflow

### Prerequisites

Install security tools locally:

```bash
# Install all security tools
make install-nancy

# Install individual tools (Ubuntu/Debian)
sudo apt-get install trivy
go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0
GOTOOLCHAIN="$(go env GOVERSION)" go install honnef.co/go/tools/cmd/staticcheck@2026.2.2
```

### Development Security Commands

```bash
# Quick security check (development)
make security-check

# Comprehensive security scan (pre-commit)
make security-scan

# Non-blocking scan (CI-friendly)
make security-scan-nonblocking

# Generate remediation report for Claude Code
make security-remediation-report

# Unified development validation
make test-commit
```

### Integration with CLAUDE.md Workflow

The security workflow is integrated into the mandatory CLAUDE.md development process:

```bash
# Step 6: Run Security Scanning (MANDATORY)
make security-scan  # MUST pass before proceeding

# Alternative: Unified validation (RECOMMENDED)
make test-commit  # Runs: test + lint + security-scan
```

## GitHub Actions Integration

### Security Scanning Workflow

**File**: `.github/workflows/security-scan.yml`

**Features**:

- Parallel execution across 4 security tools
- SARIF output for GitHub Security tab integration
- Tool-specific caching for performance
- Automated remediation report generation
- Failure notifications with actionable guidance

**Triggers**:

- Push to `develop` and `main` branches
- Pull requests to `develop` and `main` branches
- Manual workflow dispatch with scan type options

**Parallel Jobs**:

1. `trivy-scan` - Vulnerability scanning with SARIF output
2. `nancy-scan` - Go dependency scanning
3. `gosec-scan` - Security pattern analysis with SARIF output
4. `staticcheck-scan` - Code quality analysis
5. `security-validation` - Consolidated results and reporting

### Production Deployment Gates

**File**: `.github/workflows/production-gates.yml`

**Security Gate Features**:

- Critical/High vulnerability blocking via Trivy (`--exit-code 1`)
- Emergency override mechanism
- Comprehensive audit trail
- Integration with existing release gates

**Scope**: `security-deployment-gate` runs only the blocking Trivy scan. Advisory tools (nancy, gosec, staticcheck) run as non-required contexts in `security-scan.yml` and are not executed here.

**Gate Flow**:

1. `security-deployment-gate` - Primary security validation (Trivy only)
2. `production-risk-assessment` - Risk analysis (requires security approval)

## Production Deployment Gates

### Security Gate Logic

The security deployment gate blocks production deployments when:

- **Critical vulnerabilities** are detected (CVE severity: CRITICAL)
- **High vulnerabilities** are detected (CVE severity: HIGH)
- Security scanning tools fail to execute properly

### Gate Decision Matrix

| Security Status | Deployment Allowed | Action Required |
|----------------|-------------------|-----------------|
| Clean | ✅ Yes | Proceed with deployment |
| Medium/Low Issues | ✅ Yes | Monitor and plan remediation |
| High Issues | ❌ No | Fix vulnerabilities or use override |
| Critical Issues | ❌ No | **Mandatory fix** or emergency override |

### Integration Points

All production gates depend on security approval:

- `production-risk-assessment` requires `security-deployment-gate` success

## Emergency Override Process

### When to Use Emergency Override

Emergency override should only be used for:

- **Critical production outages** requiring immediate fixes
- **Security vulnerabilities** in production that need urgent patching
- **Business-critical deployments** that cannot wait for vulnerability fixes

### Override Methods

#### Method 1: Workflow Dispatch

1. Go to Actions → Production Risk Gates → Run workflow
2. Set `emergency_override` to `true`
3. Provide detailed `override_reason`
4. Submit and monitor execution

#### Method 2: Emergency File

1. Create `EMERGENCY_DEPLOYMENT` file in repository root
2. Commit and push to trigger deployment
3. File presence automatically enables override

### Override Audit Trail

Every override creates comprehensive audit documentation:

- **Deployment details**: Branch, commit, actor, timestamp
- **Override reason**: Justification and authorization
- **Security status**: Issues present during override
- **Approval chain**: Required post-deployment actions

**Audit Artifacts**:

- `security-deployment-audit` (90-day retention)

### Post-Override Requirements

When emergency override is used:

1. **Immediate Risk Assessment**: Document security risks
2. **Remediation Planning**: Create timeline for fixes
3. **Security Review**: Obtain security team approval
4. **Follow-up Deployment**: Apply security fixes ASAP

## Automated Remediation

### Claude Code Integration

The security workflow generates structured JSON reports for automated remediation:

```bash
# Generate remediation report
make security-remediation-report

# Output location
/tmp/cfgms-security-remediation.json
```

### Remediation Report Structure

```json
{
  "timestamp": "2025-08-04T16:15:33Z",
  "project": "cfgms",
  "scanning_tools": ["trivy", "nancy", "gosec", "staticcheck"],
  "summary": {
    "total_issues": 327,
    "critical": 1,
    "high": 1,
    "medium": 87,
    "low": 238
  },
  "remediation_suggestions": [
    {
      "tool": "trivy",
      "category": "dependency_vulnerabilities",
      "severity": "CRITICAL_HIGH",
      "auto_fixable": true,
      "claude_prompt": "Fix critical and high vulnerability dependencies...",
      "priority": 1,
      "validation_command": "make security-trivy"
    }
  ]
}
```

### Automated Remediation Workflow

1. **Detection**: Security scan identifies issues
2. **Report Generation**: Structured JSON created
3. **Claude Code Processing**: AI applies fixes automatically
4. **Validation**: Run security scans to verify fixes
5. **Commit**: Push remediated code

### Remediation Priority

1. **Priority 1**: CRITICAL/HIGH CVEs (deployment blocking)
2. **Priority 2**: Dependency vulnerabilities (same session)
3. **Priority 3**: Security patterns (high → medium)
4. **Priority 4**: Code quality (cleanup/refactoring)

## Performance Optimization

### Parallel Execution

The security workflow uses parallel job execution for optimal performance:

**Before Optimization**: Sequential execution (~15-20 minutes)

```
trivy → nancy → gosec → staticcheck → validation
```

**After Optimization**: Parallel execution (~5-8 minutes)

```
┌─ trivy-scan (3-5 min)
├─ nancy-scan (1-2 min)  
├─ gosec-scan (2-4 min)
└─ staticcheck-scan (3-5 min)
    ↓
security-validation (1 min)
```

### Caching Strategy

Each security tool uses optimized caching:

#### Go Module Caching

```yaml
- name: Cache Go modules
  uses: actions/cache@v3
  with:
    path: ~/go/pkg/mod
    key: ${{ runner.os }}-[tool]-go-${{ hashFiles('**/go.sum') }}
    restore-keys: |
      ${{ runner.os }}-[tool]-go-
```

#### Tool-Specific Caching

- **Trivy**: Database and cache directory caching
- **Nancy**: Binary and database caching
- **gosec**: Go module and binary caching
- **staticcheck**: Go module and analysis caching

### Performance Benchmarks

| Tool | Sequential Time | Parallel Time | Improvement |
|------|----------------|---------------|-------------|
| Trivy | 3-5 min | 3-5 min | Baseline |
| Nancy | 1-2 min | 1-2 min | Baseline |
| gosec | 2-4 min | 2-4 min | Baseline |
| staticcheck | 3-5 min | 3-5 min | Baseline |
| **Total** | **15-20 min** | **5-8 min** | **60-70% faster** |

### Resource Optimization

- **Timeout Management**: Tool-specific timeouts prevent hanging
- **Memory Limits**: Prevent resource exhaustion
- **Concurrent Limits**: Optimal parallel job count
- **Artifact Management**: Efficient artifact upload/download

## Metrics and Monitoring

### Workflow Effectiveness Metrics

The security workflow collects the following metrics:

#### Security Scan Metrics

- **Vulnerability Detection Rate**: Issues found per scan
- **False Positive Rate**: Invalid alerts per tool
- **Remediation Time**: Time from detection to fix
- **Scan Success Rate**: Successful scans vs failures

#### Performance Metrics

- **Scan Duration**: Time per tool and total workflow
- **Cache Hit Rate**: Caching effectiveness
- **Resource Usage**: CPU, memory, and artifact storage
- **Parallel Efficiency**: Speedup from parallelization

#### Deployment Gate Metrics

- **Blocking Rate**: Deployments blocked by security issues
- **Override Usage**: Emergency override frequency and reasons
- **Gate Effectiveness**: Issues caught before production
- **Remediation Success**: Fixes applied successfully

#### Developer Experience Metrics

- **Local vs CI Consistency**: Tool behavior across environments
- **Developer Adoption**: Usage of local security commands
- **Remediation Automation**: Claude Code usage statistics
- **Workflow Completion Time**: End-to-end development cycle

### Metrics Collection Implementation

```bash
# Workflow effectiveness analysis
make security-workflow-metrics

# Performance benchmarking
make benchmark-security-workflow
```

### Metrics Dashboard

Future implementation will include:

- **Grafana Dashboard**: Real-time security metrics
- **Prometheus Integration**: Metrics collection and alerting
- **GitHub Insights**: Repository security health scores
- **Team Metrics**: Developer productivity and security adoption

## Team Expansion Preparation

### PR-Based Workflow Foundation

The current security workflow is designed to scale for team expansion:

#### Current State (Individual Development)

- Security scans on `develop` and `main` pushes
- Direct branch commits with security validation
- Manual emergency overrides

#### Future State (Team Development)

- Security scans on all pull requests
- Branch protection rules requiring security approval
- Code review integration with security results
- Automated PR status checks

### Branch Protection Configuration

When ready for team expansion, implement:

```yaml
# .github/branch-protection.yml
branches:
  develop:
    protection:
      required_status_checks:
        strict: true
        contexts:
          - "security-validation"
          - "trivy-scan"
          - "gosec-scan"
      enforce_admins: true
      required_pull_request_reviews:
        required_approving_review_count: 1
        dismiss_stale_reviews: true
```

### Code Review Integration

Future enhancements for team workflows:

- **Security Review Bot**: Automated security feedback on PRs
- **Risk Assessment Comments**: Automated risk analysis
- **Remediation Suggestions**: In-line fix recommendations
- **Security Score**: PR security health metrics

### Training and Onboarding

Documentation prepared for team expansion:

- **Security Workflow Training**: Complete guide for new developers
- **Tool-Specific Guides**: Individual tool documentation
- **Troubleshooting Runbook**: Common issues and solutions
- **Best Practices**: Security-first development guidelines

## Troubleshooting

### Common Issues and Solutions

#### Issue: Trivy Database Update Failures

**Symptoms**: `trivy` fails with database update errors
**Solution**:

```bash
# Clear Trivy cache and database
trivy clean --all
# Retry scan
make security-trivy
```

#### Issue: Nancy Binary Download Failures

**Symptoms**: `nancy` installation fails or binary not found
**Solution**:

```bash
# Reinstall Nancy with platform detection
make install-nancy
# Verify installation
nancy --version
```

#### Issue: gosec False Positives

**Symptoms**: `gosec` reports issues in vendor code or test files
**Solution**:

```bash
# Add exclusions to .gosecrc file
echo 'exclude-dirs: vendor,testdata' > .gosecrc
# Or exclude specific rules
gosec -exclude G204 ./...
```

#### Issue: staticcheck Performance Issues

**Symptoms**: `staticcheck` runs slowly or times out
**Solution**:

```bash
# Run with specific packages only
staticcheck ./features/... ./pkg/...
# Or increase timeout
staticcheck -timeout 10m ./...
```

### GitHub Actions Troubleshooting

#### Issue: Security Gate Not Blocking Deployment

**Symptoms**: Deployment proceeds despite security issues
**Diagnosis**:

1. Check security gate job logs
2. Verify `deployment-allowed` output
3. Review security scan results

**Solution**:

```bash
# Debug security gate logic
gh run view [run-id] --log
# Check specific job outputs
gh api repos/cfg-is/cfgms/actions/runs/[run-id]/jobs
```

#### Issue: Emergency Override Not Working

**Symptoms**: Override inputs ignored or not processed
**Diagnosis**:

1. Verify workflow dispatch inputs
2. Check override reason provided
3. Review audit trail generation

**Solution**:

```bash
# Verify workflow inputs
gh workflow run production-gates.yml \
  --field emergency_override=true \
  --field override_reason="Critical production fix"
```

### Performance Issues

#### Issue: Slow Security Scans

**Symptoms**: Workflow takes longer than expected
**Diagnosis**:

1. Check individual tool performance
2. Review cache hit rates
3. Analyze resource usage

**Solution**:

- Optimize Go module caching
- Increase parallel job limits
- Reduce scan scope if appropriate

#### Issue: Cache Misses

**Symptoms**: Tools reinstalling on every run
**Diagnosis**:

1. Verify cache key generation
2. Check cache size limits
3. Review cache restoration logs

**Solution**:

```yaml
# Optimize cache keys
key: ${{ runner.os }}-${{ runner.arch }}-tool-${{ hashFiles('**/go.sum') }}
```

### Support and Escalation

For additional support:

1. **Internal Documentation**: Check `docs/development/` directory
2. **GitHub Issues**: Create issue with `security` label
3. **Security Team**: Escalate critical security issues
4. **DevOps Team**: Infrastructure and CI/CD issues

## Summary

The CFGMS security workflow provides comprehensive protection from development to production:

- **4 Security Tools**: Vulnerability scanning, dependency analysis, security patterns, code quality
- **Parallel Execution**: 60-70% performance improvement
- **GitHub Integration**: SARIF output, Security tab, status checks
- **Production Gates**: Critical vulnerability blocking with emergency override
- **Automated Remediation**: Claude Code integration for automatic fixes
- **Comprehensive Audit**: Full audit trail for all security decisions
- **Team Ready**: Foundation prepared for team expansion and PR workflows

The workflow ensures security-first development while maintaining developer productivity and providing clear paths for issue resolution.
