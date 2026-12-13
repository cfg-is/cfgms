# GitHub Actions Workflows

This directory contains automated CI/CD workflows for CFGMS. All workflows are active for the public repository.

## Required Status Checks (develop ruleset)

These are the exact context names configured as required checks in the develop
branch ruleset. All twelve must pass (or be satisfied by a stub) before a PR can
merge. Verify this list against the ruleset rather than trusting it:

```bash
gh api repos/cfg-is/cfgms/rulesets/11647684 \
  --jq '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
```

| Context name | Source workflow |
|---|---|
| `validator` | Not a workflow on a PR: the host-side PR validator posts it as a commit status after `make test-agent-complete` passes on the PR head. In the queue, `validator-queue-stub.yml` (`merge_group` only) |
| `integration-tests` | `test-suite.yml` gate job: a passing stub on every PR (docs-only included) and in the queue; the suite runs daily, on dispatch, on `v*` tag pushes and on a PR to main |
| `Build Gate` | `cross-platform-build.yml` (queue; Postgres leg path-gated) / `cross-platform-build-pr.yml` (PR) or `documentation.yml` stub |
| `security-deployment-gate` | `production-gates.yml` gate job: PR stub; queue scan only when a dependency or image input changed. `documentation.yml` stub on docs-only PRs |
| `Controller Integration Tests (Linux)` | `production-gates.yml` gate job: PR stub; queue suite only when its package closure changed. `documentation.yml` stub on docs-only PRs |
| `zizmor` | `zizmor.yml` gate job: real audit on PRs that change `.github/**` (or the filter), queue stub |
| `CLA signature check` | `cla-check.yml` — no stub |
| `frontend-checks` | `frontend-ci.yml` — no stub |
| `trivy-scan` | `security-scan.yml` gate job: PR stub; queue scan only when a dependency or image input changed. `documentation.yml` stub on docs-only PRs |
| `CodeQL` | `codeql-analysis.yml` or `codeql-stub.yml`; in the queue, the `CodeQL` job of `codeql-analysis.yml` as a stub (the analysis runs on the PR) |
| `fleet-e2e-tests` | `fleet-e2e.yml` (queue) or `fleet-e2e-pr-stub.yml` (PR) |
| `steward-compat-e2e` | `steward-compat-e2e.yml` gate job: queue stub; the suite runs daily on develop, on `release/**` and `v*` tag pushes and on dispatch. `fleet-e2e-pr-stub.yml` on PRs |

`validator` covers the Linux-runnable PR checks that no longer run as workflow jobs
on a PR: `make test` (unit tests and the shell-script suite), `make lint` and
`make lint-windows` (golangci-lint, its staticcheck linter included),
`make lint-log-injection`, `make check-architecture` (with
`scripts/check-no-python-in-core.sh`), `make complexity-check`,
`make duplication-check`, `make security-scan` (gosec, Trivy, committed binary
artifacts, and Nancy when `GUIDE_TOKEN` is set), `make build-cross-validate`,
`make test-macos-compile`, `make test-install-sh` and `make test-e2e-nodocker`.
It also runs `test-fast`, `test-production-critical` and `test-frontend`.
`validator-queue-stub.yml` must keep `merge_group` as its only trigger, and no other
workflow may define a job named `validator`: on a PR the context comes only from
the host's commit status.

Docs-only PRs are served by stub jobs in `documentation.yml` for the four contexts
whose real workflow is paths-ignored for documentation (`Build Gate`,
`security-deployment-gate`, `Controller Integration Tests (Linux)`, `trivy-scan`),
plus the advisory `security-validation`. `documentation.yml` also triggers on a code
PR that touches a doc or a workflow file, and a stub that posted there passed before
the real check reported (PR #6712: its `Build Gate` passed 10.5 minutes early). So
each stub `needs:` the `docs-only` job, which lists the PR's files through the API
and classifies them with the base branch's `scripts/ci-path-filter.sh` (suite
`nondocs`, the same documentation set the real workflows paths-ignore). A stub runs
only when that printed `nondocs=false`; otherwise it is skipped, and a job skipped
by its `if:` posts the raw `${{ ... }}` text of its name expression (see below), never
the context. Any defect yields
`nondocs=true`: on a real docs-only PR the contexts then stay missing and the PR
blocks visibly. `integration-tests` has no stub: `test-suite.yml`'s gate posts it on
every PR. `test_ci_required_context_posters` checks one poster per context on a
docs-only PR and only the real one on a PR that changes code beside docs. The stubs
never post in the queue (#3189): do not add `merge_group` back to this workflow — a
stub that posts green in the queue lets a PR merge before the real job it stands in
for has finished.

An event-gated stub is weaker than it looks: a job whose `if:` is false still posts
a check run with conclusion `skipped`, and GitHub accepts that as satisfying a
required check. A skipped job with a plain name posts that name. A skipped job whose
name is an expression posts the raw `${{ ... }}` text of the expression, not the
evaluated name (measured on PR #6774); that text never equals a context. Only a job
that runs gets the evaluated name. Exclusivity is therefore enforced by **trigger**,
or by a skipped job's name being an expression, never by `if:` on a plain name:

- `cross-platform-build-pr.yml` — `pull_request` (plus `schedule` / `workflow_dispatch` for the daily full Windows run; neither is a queue event)
- `cross-platform-build.yml` — `merge_group` / `workflow_dispatch` only
- `documentation.yml` — **no `merge_group` trigger at all**

None of these three may gain the trigger it currently lacks; each carries a comment
saying so. See CLAUDE.md → Stub exclusivity for the four measured queue commits that
established this.

`CLA signature check` and `frontend-checks` carry no path filter and no stub: their
real job runs on every `pull_request` and every `merge_group`. `frontend-ci.yml`
deliberately has no workflow-level paths filter and detects `web/**` changes inside
the job instead, because a required check that never creates a check run blocks the
merge queue indefinitely.

### Gate jobs: stubbed and path-gated contexts (CI trim phase 1b)

Six contexts are posted by a **gate job** in the same workflow as the real job, the
pattern `codeql-analysis.yml` uses: the real job carries a different name (for example
`Controller Integration Tests (Linux) (run)`), and the gate job carries the context
name, `needs:` the real job, runs `if: always()` and decides its verdict with
`scripts/ci-gate-rule.sh`. A `needs:` alone cannot keep a gate honest: a skipped real
job still posts, so the gate must be the only job with that name in every workflow the
event triggers. `scripts/test-scripts.sh` (`test_ci_required_context_posters`) lists
every poster of every required context per event and fails on any other.

**No required context outside pull-request and queue events.** A develop -> main
pull request has the develop head as its head SHA, so a check run that a scheduled,
manual or push run leaves on the develop head (even a `skipped` one) counts toward
main's required contexts. Every job that carries a required-context name in a
workflow with a `schedule`, `workflow_dispatch` or `push` trigger therefore names
itself with one fixed expression:

```yaml
name: ${{ contains(fromJSON('["pull_request","merge_group"]'), github.event_name) && 'trivy-scan' || format('trivy-scan ({0})', github.event_name) }}
```

When the job runs it posts `trivy-scan` on the listed events and
`trivy-scan (schedule)` (and so on) elsewhere. When its `if:` skips it, it posts the
raw `${{ ... }}` text of the expression, which is not a context either.
`test_ci_required_context_posters` evaluates each job's `if:` and name per event,
fails if any required context is posted on `schedule`, `workflow_dispatch` or `push`,
and fails if a listed pull-request or queue poster would be skipped.

`ci-gate-rule.sh <event> <run_result> <stub_events> <filter_events> <changes_result> <filter_output> <label> <base_ref>`:

- **pull request to main** (`base_ref` is `main`) — passes only on `success`, whatever
  the lists say. main has no merge queue, so a develop -> main release pull request runs
  each real job (its `if:` names `github.base_ref == 'main'`) and must pass it.
- **stub event** — passes only when the real job was `skipped`. A real job that ran on
  a stub event is a wiring defect, so `success` there fails too.
- **filter event** — `scripts/macos-gate-rule.sh`: `success` passes; `skipped` passes
  only when the `changes` job succeeded and its output is exactly `false`.
- **any other event** — passes only on `success`.

| Context | Workflow | Stub events | Filter events (suite) |
|---|---|---|---|
| `integration-tests` | `test-suite.yml` | `pull_request`, `merge_group` | — |
| `steward-compat-e2e` | `steward-compat-e2e.yml` | `merge_group` | — |
| `zizmor` | `zizmor.yml` | `merge_group` | `pull_request` (`zizmor`) |
| `trivy-scan` | `security-scan.yml` | `pull_request` | `merge_group` (`deps`) |
| `security-deployment-gate` | `production-gates.yml` | `pull_request` | `merge_group` (`deps`) |
| `Controller Integration Tests (Linux)` | `production-gates.yml` | `pull_request` | `merge_group` (`controller_integration`) |
| `Build Gate` (Postgres leg) | `cross-platform-build.yml` | — | `merge_group` (`postgres`) |

### Release pull requests

The merge queue advances develop to the commit it tested, and that commit carries
the queue's own check runs: `integration-tests` (a stub), `security-deployment-gate`
(a stub when the entry changed no `deps` input) and the real `Build Gate`. A
develop -> main pull request has that commit as its head, so main's required
contexts can show green from those runs before the pull request's own must-succeed
gates post.

Four `release-gate-*` contexts close that gap. main's ruleset (11647678) requires
them; they are added to it right after the change that introduced them merges.

| Context | Workflow | Needs (each must succeed) |
|---|---|---|
| `release-gate-tests` | `test-suite.yml` | `integration-tests (run)` |
| `release-gate-production` | `production-gates.yml` | `security-deployment-gate (scan)`, `Controller Integration Tests (Linux) (run)` |
| `release-gate-security` | `security-scan.yml` | `trivy-scan (scan)`, `secret-scan` |
| `release-gate-zizmor` | `zizmor.yml` | `zizmor (audit)` |

Each job is named
`${{ github.event_name == 'pull_request' && github.base_ref == 'main' && 'X' || 'X (not a release pull request)' }}`,
runs on `if: always() && github.event_name == 'pull_request' && github.base_ref == 'main'`
so it posts a failure when a need failed or was skipped, and checks every need's
result in `toJSON(needs)` with `jq`. On every other event it is skipped and posts its
raw name text, so no merge-queue, develop pull request, schedule, dispatch or push run
posts the plain name.

**Why four contexts, not one.** `needs:` cannot reach a job in another workflow. One
context would need either copies of the real jobs in one workflow (four suites
duplicated and drifting), turning the four workflows into reusable workflows (every
real job's check name changes and the release pull request runs each suite twice), or
a job that polls the check-runs API (the merge-group runs on the same SHA have the
same job names, so it would have to tell runs apart by event and wait on them). One
gate per workflow uses plain `needs:` and adds four names to one ruleset.

**Retargeted pull requests.** `pull_request` here has no `edited` type, so a pull
request opened against develop and retargeted to main gets no run on retargeting. Its
`release-gate-*` contexts are missing, which blocks the merge until the next push to
the head branch or a close and reopen starts the runs. Adding `edited` would re-run
every suite on every title or body edit of every pull request.

**A docs-only release.** `production-gates.yml` and `security-scan.yml` skip a pull
request that changes only documentation (`paths-ignore`), so a docs-only develop ->
main pull request gets no `release-gate-production` or `release-gate-security` and
stays blocked (main's ruleset has no bypass actors). A release carries code, so this
is not expected; if it happens, the release has to wait for a code change.

`test_ci_required_context_posters` checks that on a pull request to main exactly these
four jobs post these names and run, that nothing else posts them on any event, each
job's `needs:` and `if:`, and its `jq` check against sample needs.

**Path filter.** Each `changes` job runs `scripts/ci-path-filter.sh --base <base_sha>
--head <head_sha> <suite>...` (merge group: `merge_group.base_sha`/`head_sha`; pull
request: the PR base and head) and prints `<suite>=true|false`. Any defect — a bad
SHA, a failed `git diff`, an empty list, a failed `go list`, an unknown suite — prints
`true` for every suite, and the real jobs run on `!cancelled() && (... != 'false')`,
so a failed `changes` job runs them too. Suites:

- `zizmor`, `deps`, `nancy` — path patterns (`.github/**`; dependency manifests and
  lockfiles, Dockerfiles, compose files, `.trivyignore`, `.github/ci-images.yml`;
  `go.mod`/`go.sum`, `.nancy-ignore`, the Makefile).
- `controller_integration`, `postgres` — the package closure of the suite's own
  `go test` packages (`go list -deps -test`, with the integration tag where the
  workflow uses it) plus the binaries the compose stack builds, embedded files,
  `testdata/`, every file in a test package's directory, and listed extras (SQL init
  files, migrations, compose and setup scripts). `go.mod`, `go.sum`, the Makefile,
  every workflow, the filter scripts, compose files and Dockerfiles always run both.
  A file outside any Go package and outside the known non-code trees (`docs/`,
  `.claude/`, `web/`, `scripts/`, …) runs both. Tests that read repository files
  are found by the marker of `scripts/windows-pr-filter.sh` and must be classified
  in the filter; an unclassified one makes every `.go` change run the suite. Test
  files that run `go build` at test time (`exec.Command` with a `"build"`
  argument) must be classified too, with each package they build added to the
  suite's build specs (today `./cmd/cfg` and
  `features/steward/execution/testdata/yaml_module` for Controller Integration);
  an unclassified one makes every `.go` change run the suite.

**Daily full runs.** Each gated suite also runs unfiltered on a schedule on the
default branch: `test-suite.yml` 04:30 UTC (`integration-tests`), `steward-compat-e2e.yml`
05:00, `production-gates.yml` 05:30 (Controller Integration and the
security-deployment-gate scan; HA step skipped), `cross-platform-build.yml` 06:00
(Postgres, and schema-compat against the develop head's first parent),
`security-scan.yml` 06:30 (trivy and nancy) and `docker-security.yml` 07:00. Nothing
notifies anyone of a failed scheduled run yet.

---

## Active Workflows

### Build & Test

#### `test-suite.yml` — Test Suite Validation

**Triggers**: Pull Requests to main/develop, Merge Group, `v*` tag pushes, daily schedule (04:30 UTC), Manual dispatch

Unit tests do not run here: `make test` runs in the `validator` required status.

**Jobs**:
- `changes` — PR only: classifies the PR as docs-only or code with `.github/scripts/classify-docs-only.sh`. No job in this workflow reads its output; it stays because the cfgms-tooling test `classify_docs_only.test.sh` asserts this job calls the classifier
- `integration-tests` (job name `integration-tests (run)`) — daily schedule, `workflow_dispatch`, `v*` tag pushes and pull requests to main only: `go test -race -short ./test/integration ./test/integration/ha`, the two test/integration packages no other CI job runs (Issue #4220)
- `integration-tests-gate` — posts the `integration-tests` context: a passing stub on every PR to develop (docs-only included; it is the only PR-side poster) and in the merge queue; on a PR to main it requires the real job's success; on other events it reports the real result as `integration-tests (<event>)`
- `release-gate-tests` — posted only on a PR to main (see [Release pull requests](#release-pull-requests))

**Runtime**: integration-tests not yet measured after #4220.

---

#### `cross-platform-build-pr.yml` — Cross-Platform Build Validation (PR)

**Triggers**: Pull Requests to main/develop, plus a daily `schedule` and `workflow_dispatch` that run every Windows leg with no filter — deliberately no `merge_group`,
so it can post nothing in the queue, not even a skipped run.

The cross-compile check, the darwin/arm64 compile of the macOS test binaries and the
non-Docker e2e suite run in the `validator` required status (`make build-cross-validate`,
`make test-macos-compile`, `make test-e2e-nodocker`), not here.

**Jobs**:
- `changes` — classifies the PR's files. Emits `code` (not documentation-only), `macos` (Issue #5974) and one `win_*` output per Windows leg (`win_api`, `win_controller`, `win_steward`, `win_cmd`, `win_cmd_steward`, `win_rest`)
- `windows-api`, `windows-controller`, `windows-steward`, `windows-cmd`, `windows-cmd-steward-1`, `windows-cmd-steward-2`, `windows-cmd-steward-3`, `windows-cmd-steward-4`, `windows-rest` — native Windows unit tests (no `-race`), each `timeout-minutes: 15`, each gated on its own `win_*` output. `scripts/windows-pr-filter.sh` sets a leg's output to `false` only when it ran to completion and no changed file is in that leg's `GOOS=windows` test closure (packages read from the leg's own Makefile target), its extra paths, or — for any `.go` change — when it holds a test that scans the repository's Go source (`SMOKE_GO_SCANNERS` in the script). Tests that read repository files by repo-root lookup or relative path (`filepath.Join("..", ...)`, `"../../../docs/..."`) are found by a marker and classified; a new one that is not classified counts as a scanner. `go.mod`, `go.sum`, the Makefile, this workflow and the filter run every leg; any defect runs every leg (fail closed). The daily schedule runs all nine and posts no `Build Gate`: the gate job is skipped there and posts the raw `${{ ... }}` text of its name expression; nothing notifies anyone of a failed scheduled run yet. `windows-cmd` runs every `./cmd/...` package except `cmd/steward` with `go test -json`; `windows-cmd-steward-1`, `-2`, `-3` and `-4` run `cmd/steward` as four `-run` name shards (single-package, so `-v` output streams; `-4` is `^TestRepair`, `-3` the complement of the other three). Each shard recipe runs `go test` through `scripts/cmd-steward-shard-budget.sh`, which reports the shard's summed top-level test seconds in the job log and summary and raises a `::warning` annotation above 300 s (Issue #6328). Every job that runs `cmd/steward` uses `-timeout=6m` (at most `timeout-minutes` minus 9), so a stalled test ends in Go's timeout panic naming it, not a job cancel (Issue #6010; see `docs/development/ci-test-tiers.md`)
- `macos-providers`, `macos-steward` (`features/steward` and `cmd` without `cmd/steward`), `macos-cmd-steward-1`, `macos-cmd-steward-2`, `macos-cmd-steward-3`, `macos-cmd-steward-4` (the four name shards of `cmd/steward`, single-package `go test -v`, `-timeout=6m`), `macos-rest-1`, `macos-rest-2` — native macOS unit tests (`-race`, each `timeout-minutes: 15` with `-timeout` at most that minus 9, Issue #6033), run only when `changes.outputs.macos == 'true'`. `scripts/macos-pr-filter.sh` sets it to `false` only when it ran to completion and no changed file is in the macOS package closure (the `GOOS=darwin` dependency closure of the macOS binaries, their test-only imports except controller-only packages, their directories, `testdata/` trees and embedded files). Any defect in the file list or in `go list` resolves to `true` (fail closed: macOS does not run in the merge queue)
- `macos-brew-live` (Issue #6464) — `macos-latest`, same `changes.outputs.macos == 'true'` trigger, `timeout-minutes: 15`. Not a unit-test leg: it proves the `package` module started as root runs `brew` as the Homebrew prefix owner (Issue #6459), which the non-root unit legs cannot. It builds the test binary as the runner user (`go test -c -tags brewlive`) and runs only that binary under `sudo` (hosted macOS runners have passwordless `sudo`; Homebrew is at its fixed path, owned by the runner user), restricted to `TestBrewLiveRunsAsPrefixOwner` so no other test runs as root. It installs, lists and removes the `hello` formula and fails if its keg is owned by root
- `build-gate-pr-stub` — emits the PR-side `Build Gate` context; fails unless `changes` succeeded with a `code` output of exactly `true` or `false`; accepts a skipped macOS leg only through `scripts/macos-gate-rule.sh` (`changes` succeeded and `macos` exactly `false`); `macos-brew-live` is judged by its own `scripts/macos-gate-rule.sh` call with the same rule; each Windows leg is judged by the same script with its own `win_*` output

#### `cross-platform-build.yml` — Cross-Platform Build Validation

**Triggers**: Merge Group, daily schedule (06:00 UTC), Manual dispatch — deliberately no `pull_request`.

**Jobs**:
- `native-builds` — Linux only, one job (Issues #4220, #5972): `make build` against the merge commit, to catch a PR that breaks the build only in combination with what merged ahead of it. No unit group reruns here: all four run on pull requests (`make test` in the `validator` required status), on the PR head only. Dropping the api and controller-core rerun on the merge commit (CI trim 2026-12-04, founder plan A) is an accepted loss of merge-commit coverage: queue run 44442929275 caught `TestWorkflowExecute_EditedVersionNeedsPublishingAgain` there. Windows and macOS run on the PR side only (`cross-platform-build-pr.yml`, Issue #4219). The macOS legs are skipped when the PR does not touch the macOS package closure (see `cross-platform-build-pr.yml` above, Issue #5974).
- `changes` — merge queue only: `scripts/ci-path-filter.sh` over `merge_group.base_sha..head_sha` for the `postgres` suite.
- `postgres-integration` — the Postgres-backed suites no PR job can run (the `features/controller/server` database subtests, and the integration-tagged cert and database-provider suites) plus `check-schema-compat.sh`; the part of the former `Integration Tests (Docker)` job no other job repeats. In the queue it runs only when the entry touches the suite's package closure; daily and on dispatch it always runs.
- `build-gate` — emits the queue-side `Build Gate` context; `needs: [changes, native-builds, postgres-integration]`, so it cannot report before they finish. Native must be `success`; the Postgres leg goes through `scripts/ci-gate-rule.sh` (filter event `merge_group`), so a skipped Postgres leg passes only when `changes` succeeded and printed `postgres=false`.

---

#### `fleet-e2e.yml` — Fleet E2E Tests

**Triggers**: Merge Group only (not pull_request — moved off PR per #2550 audit)

**Jobs**:
- `fleet-e2e-tests` — runs fleet end-to-end scenario tests; emits the `fleet-e2e-tests` context (required in the develop ruleset; `fleet-e2e-pr-stub.yml` posts it on PRs)

**Runtime**: ~10–20 min

---

#### `steward-compat-e2e.yml` — Steward Compat E2E

**Triggers**: Merge Group, daily schedule (05:00 UTC), push of `release/**` branches and `v*` tags, manual dispatch (`workflow_dispatch`)

**Jobs**:
- `steward-compat-e2e` (job name `steward-compat-e2e (run)`) — builds the support floor's steward from its release tag (`test/compat/steward-support.yaml`) and runs it against the controller built from the checked-out commit (`make test-e2e-compat`, Issue #6314). It does not run in the merge queue (CI trim phase 1b). It lives apart from `fleet-e2e.yml` so a dispatch run creates no `fleet-e2e-tests` check run on the PR head.
- `steward-compat-e2e-gate` — posts the required `steward-compat-e2e` context: a passing stub in the merge queue; on other events it reports the real result as `steward-compat-e2e (<event>)`. Its PR-side stub is the `steward-compat-e2e` job in `fleet-e2e-pr-stub.yml` (`pull_request` only, never `merge_group`).
- **Before merge**: run `gh workflow run steward-compat-e2e.yml --ref <branch>` and check the `steward-compat-e2e` job. See [Steward Compatibility Harness](../../docs/testing/steward-compat.md).

**Runtime**: ~10–20 min

---

### Security

#### `security-scan.yml` — Security Scanning Workflow

**Triggers**: Pull Requests, Merge Group, `v*` tag pushes, daily schedule (06:30 UTC), Manual dispatch

**What it does**:
- `changes` (PR and queue) — `scripts/ci-path-filter.sh` for the `deps` and `nancy` suites
- `source-security-contract` — `v*` tags, the daily schedule and dispatch: rejects committed compiled artifacts and runs `TestEveryHTTPRouteHasSecurityClassification`. On a PR the `validator` runs both (`make security-scan`, `make test`)
- `secret-scan` — `trivy fs . --scanners secret --exit-code 1` on every event (no vulnerability database; seconds). `trivy-scan-gate` needs it and fails the `trivy-scan` context unless it succeeded, so a secret blocks every PR and queue entry. A canary step first scans a GitHub-token-shaped string generated at run time (outside the checkout, same flags); unless Trivy exits 1 on it, the job fails, so a suppressed rule or a scanner that finds nothing cannot pass silently
- `release-gate-security` — posted only on a PR to main; passes only when `trivy-scan (scan)` and `secret-scan` succeeded on it (see [Release pull requests](#release-pull-requests))
- Trivy filesystem scan (`trivy-scan (scan)`) — in the queue only when `deps` is not `false`; always on a PR to main, `v*` tags, the daily schedule and dispatch. `trivy-scan-gate` posts the `trivy-scan` required context (PR stub to develop, queue filter rule, success required on a PR to main)
- Every `trivy fs` run (here and in `production-gates.yml`) passes `--config <empty file> --secret-config <missing path> --ignorefile .trivyignore`, so a `trivy.yaml` or `trivy-secret.yaml` a PR adds cannot change the scan; Trivy config and ignore files at any depth are `deps` inputs
- gosec, staticcheck — `workflow_dispatch` only. On a PR the `validator` runs gosec (`make security-scan`) and golangci-lint's staticcheck linter (`make lint`)
- nancy — Go dependency vulnerability checking on PRs and in the queue when `nancy` is not `false`, and on the daily schedule. With no `GUIDE_TOKEN` on a fork or bot PR it reports `skipped-no-token` (an explicit skip that passes); the queue has the secret and scans
- Uploads SARIF to GitHub Security tab
- `security-validation` — advisory aggregate; a filtered scanner's `skipped` passes only through `scripts/macos-gate-rule.sh` (filter succeeded and printed `false`)

**Runtime**: ~2–5 min (measured 2026-07-13: ~2.5 min)

---

#### `codeql-analysis.yml` — CodeQL Security Analysis

**Triggers**: Pull Requests (Go/CodeQL/web paths), Merge Group, push to main, daily schedule (develop), Manual dispatch

**What it does**:
- Semantic code analysis for Go (with `cfg-is/cfgms-go-extensions` data-extension pack) and `javascript-typescript` (web SPA), on pull requests, the daily schedule, pushes to main and manual runs
- Uploads findings to GitHub Security tab
- Emits the `CodeQL` required context for Go and web PRs
- On `merge_group` the analysis does not run: the `CodeQL` job posts the required context as a stub (founder decision, 2026-12-02). Findings gate on the PR

**Runtime**: ~5–10 min

---

#### `codeql-stub.yml` — CodeQL Stub

**Triggers**: Pull Requests that touch no Go code, CodeQL config, or web sources (exact complement of `codeql-analysis.yml`'s path filter)

**What it does**: Emits `CodeQL` as success for docs-only / scripts-only / yaml-only PRs so the required check is satisfied without running the full analysis. Does NOT trigger on `merge_group`; `codeql-analysis.yml` posts the queue's `CodeQL` context.

**Runtime**: <1 min

---

#### `codeql-pack-publish.yml` — Publish CodeQL Extension Pack

**Triggers**: push to main/develop touching `.github/codeql/extensions/**`, Manual dispatch

**What it does**: Publishes the `cfg-is/cfgms-go-extensions` CodeQL data-extension pack to ghcr.io. Required because `codeql-action`'s `packs:` input rejects local-path references; the pack must be registry-published for `codeql-analysis.yml` to consume it. Idempotent: re-publishing the same version is a no-op.

---

#### `dast-scan.yml` — OWASP ZAP DAST Scan

**Triggers**: Manual dispatch (`workflow_dispatch`), Weekly schedule (Sunday 03:00 UTC)

**What it does**: Builds the controller image, starts it with flatfile storage (no external DB), production auth posture (no `CFGMS_ENABLE_TEST_ENDPOINTS`/`CFGMS_SEED_TEST_TOKENS`), and runs an OWASP ZAP baseline scan (spider + passive rules) against `https://localhost:8080` — the single listener serving both the REST API and the embedded SPA. Results uploaded as the `zap-dast-report` artifact. Advisory only, not a required check.

**Rules file**: `.zap/rules.tsv` — add IGNORE entries only for confirmed false positives; see `docs/development/security-workflow-guide.md` §6.

**Runtime**: ~15–25 min (dominated by Docker build + ZAP spider)

---

#### `docker-security.yml` — Docker Security Scanning

**Triggers**: Pull Requests that change `cmd/**/Dockerfile*`, `.dockerignore`, `go.mod`/`go.sum`, `.github/ci-images.yml`, the Trivy installer, `scripts/mirror-ci-images.sh` or the workflow; daily schedule (07:00 UTC, the full run); Manual dispatch

**What it does**: Scans container images for vulnerabilities, validates Dockerfile best practices, generates SBOM. Not a required context.

**Runtime**: ~3–5 min

---

#### `zizmor.yml` — zizmor

**Triggers**: Pull Requests to main/develop, Merge Group, push to main/develop touching `.github/**` (keeps the code-scanning baseline), Manual dispatch

**What it does**: Runs [zizmor](https://github.com/zizmorcore/zizmor) GitHub Actions security audit (job name `zizmor (audit)`). On a PR it runs only when `scripts/ci-path-filter.sh` reports `zizmor=true` (`.github/**` or the filter and gate scripts changed); push, dispatch and a PR to main always run it; the merge queue never does. `zizmor-gate` posts the `zizmor` required context (queue stub, PR filter rule). `continue-on-error: true` on the scan step so findings are uploaded as SARIF without blocking; the required-check gate is the enforcing mechanism.

**Runtime**: <1 min (measured 2026-07-13: ~20 s)

---

#### `scorecard.yml` — OpenSSF Scorecard

**Triggers**: Weekly schedule (Saturday 05:41 UTC), Manual dispatch

**What it does**: Runs the [OpenSSF Scorecard](https://github.com/ossf/scorecard) supply-chain
security analysis against the default branch. Measures 18 checks (token permissions, branch
protection, code review, dependency pinning, SAST, fuzzing, signed releases, and more). Publishes
results to the OSSF public dashboard (`publish_results: true`) and uploads SARIF to the GitHub
Security tab. Uses the default `GITHUB_TOKEN`; Branch-Protection under-reports without a
founder-provisioned `SCORECARD_READ_TOKEN` fine-grained PAT (accepted gap — see
`docs/development/security-workflow-guide.md §7`). NOT a required PR check.

**Baseline score**: 6.3/10 (2026-07-24, commit fa292575, Scorecard CLI v5.5.0 — see §7 of the
security workflow guide for the full per-check gap list).

**Runtime**: ~5–10 min

---

#### `dependency-pin-check.yml` — Dependency Pin Freshness Check

**Triggers**: Weekly schedule (Wednesday 09:00 UTC), Manual dispatch, Pull Requests touching Dockerfiles/workflows/Makefile

**Jobs**:
- `denylist-check` — hard-fails any PR that pins a known-compromised Trivy version (CVE-2026-33634)
- `check-tool-versions` — schedule/manual only; checks gosec, staticcheck, gitleaks, nancy, trufflehog, trivy, go-licenses, golangci-lint, and Go toolchain against latest releases, plus the digest of every image in `.github/ci-images.yml`; opens a GitHub issue if outdated and outputs the drifted image refs
- `mirror-new-digests` — schedule/manual only (`packages: write`); calls `ci-image-mirror.yml` once per drifted image ref so the new digest is mirrored before any bump story exists

---

#### `ci-image-mirror.yml` — CI Image Mirror

**Triggers**: Push to `main` or `develop` touching `.github/ci-images.yml` or the workflow file, `workflow_call` (from `dependency-pin-check.yml`), Manual dispatch. Deliberately no `pull_request` / `pull_request_target` of its own: the job holds `packages: write`. A pin-bump PR reaches it through `workflow_call` from the `mirror-pins` job of `docker-security.yml` and `agent-image-build.yml` (same-repository PRs only; fork bumps are mirrored by a maintainer with `gh workflow run ci-image-mirror.yml -f upstream_ref=<ref>`).

**Jobs**:
- `mirror` — runs `scripts/mirror-ci-images.sh`, copying each image in `.github/ci-images.yml` to `ghcr.io/cfg-is/ci-mirror/<name>:<tag>` with its digest unchanged. Optional `upstream_ref` input mirrors a single new digest.

**PR-time flow**: `docker-security.yml` and `agent-image-build.yml` each run `pin-diff` (read-only; `mirror-ci-images.sh --changed-refs` against the PR base list) then `mirror-pins` (`packages: write`; skipped for forks and when no list entry changed), which calls this workflow once per added or changed ref. Their image-pulling jobs `needs:` it with `if: !cancelled() && needs.mirror-pins.result != 'failure'`, so a failed mirror blocks them and a skipped one does not.

See `docs/development/ci-infrastructure-setup.md` → CI Image Mirror.

---

### Compliance & Quality

#### `production-gates.yml` — Production Risk Gates

**Triggers**: Pull Requests, Merge Group, daily schedule (05:30 UTC), Manual dispatch. No push trigger: a tag push would make the jobs' module caches writable from a release context (zizmor cache-poisoning)

**What it does**:
- `changes` (queue) — `scripts/ci-path-filter.sh` for `controller_integration` and `deps`
- `security-deployment-gate (scan)` — `trivy fs` on the tree; in the queue only when `deps` is not `false`; always on a PR to main. `security-deployment-gate-result` posts the `security-deployment-gate` context (PR stub to develop, queue filter rule, success required on a PR to main)
- `Controller Integration Tests (Linux) (run)` — in the queue only when `controller_integration` is not `false`; always on a PR to main, the daily schedule and dispatch. `integration-tests-controller-gate` posts the `Controller Integration Tests (Linux)` context (PR stub to develop, queue filter rule, success required on a PR to main)
- Production readiness verification (dispatch on main only)

---

#### `license-check.yml` — License Compliance

**Triggers**: Pull Requests, push to main/develop

**What it does**: Validates all dependencies have compatible licenses; generates license report and SBOM.

**Runtime**: ~2–3 min

---

#### `cla-check.yml` — CLA Check

**Triggers**: `pull_request_target` (opened/synchronize/reopened/ready_for_review), Merge Group

**What it does**: Verifies the PR author has signed the CFGMS CLA v2.0 by appearing in `CONTRIBUTORS.md`. Posts a sign-in comment on unsigned PRs. Bot accounts and maintainers (`jrdnr`, `cfg-agent`) are bypassed. Merge Group trigger is a no-op pass-through (authorship was verified at PR time). Emits `CLA signature check` required context.

**Runtime**: <1 min

---

#### `label-decommission-gate.yml` — Label Decommission Gate

**Triggers**: Pull Requests to main/develop

**What it does**: Asserts that no executable code paths reference decommissioned `pipeline:*` or `agent:*` labels (all work-queue state is now in GitHub Projects V2). Also asserts no raw `gh issue create` calls outside the sanctioned `pipeline-helper.sh` paths.

**Runtime**: <1 min

---

### Documentation

#### `documentation.yml` — Documentation Validation

**Triggers**: Pull Requests touching `docs/**`, `*.md`, `.claude/**` (and a few other non-code paths); daily schedule (06:00 UTC); Manual dispatch. **Deliberately no Merge Group** — its docs-only stubs would otherwise post `skipped` runs that satisfy required contexts in the queue.

**Jobs**:
- `validate-claude-md` — verifies CLAUDE.md contains required structural concepts and that all internal file references resolve; runs on `pull_request`, `schedule` and dispatch (blocking)
- `validate-roadmap` — checks `docs/product/roadmap.md` format; runs on `pull_request`, `schedule` and dispatch
- `documentation-summary` — step summary aggregating both jobs
- `docs-only` — PR only: lists the PR's files through the API and runs the base branch's `scripts/ci-path-filter.sh ... nondocs`; prints `nondocs=false` only for a docs-only PR (fail closed)
- Stub jobs: `Build Gate`, `security-deployment-gate`, `Controller Integration Tests (Linux)`, `trivy-scan` and the advisory `security-validation` — each runs and posts its context only when `docs-only` printed `nondocs=false`; on any other PR it is skipped and posts the raw `${{ ... }}` text of its name expression, never the context. `integration-tests` and `fleet-e2e-tests` are posted by their own workflows on every PR

**Runtime**: <1 min per job

---

### Monitoring

#### `develop-sanity.yml` — Develop Branch Sanity

**Triggers**: push to main/develop, daily schedule, Manual dispatch

**What it does**:
- `build-sanity` (`Post-merge build check`, pushes only): runs `go build ./...` after every merge. On failure, opens a `pipeline:incident`-labeled issue with the build output. Not a PR gate. The cfgms-tooling test cell requires this check name on the commit it deploys.
- `warm-go-cache`: writes the default-branch Go module/build cache (`<os>-go-modules-<hash(go.sum)>`) for Linux, Windows and macOS, the only cache that PR and queue jobs restore. It runs on a default-branch push that changes a `go.sum`, on the daily schedule (re-creates an entry GitHub evicted) and on manual dispatch; each leg first looks the key up (`lookup-only`) and does nothing when the entry exists.

**Runtime**: build check ~1 min; cache warm seconds when the entry exists, a few minutes per OS when it warms

---

## Workflow Trigger Matrix

| Workflow | push | pull_request | merge_group | Schedule | Manual |
|---|---|---|---|---|---|
| `test-suite.yml` | `v*` tags | ✅ | ✅ | Daily (`integration-tests`) | ✅ |
| `cross-platform-build-pr.yml` | ❌ | ✅ | ❌ | Daily (all Windows legs) | ✅ |
| `cross-platform-build.yml` | ❌ | ❌ | ✅ | Daily (Postgres + schema-compat) | ✅ |
| `fleet-e2e.yml` | ❌ | ❌ | ✅ | ❌ | ❌ |
| `steward-compat-e2e.yml` | `release/**`, `v*` tags | ❌ | stub only | Daily | ✅ |
| `security-scan.yml` | `v*` tags | ✅ | ✅ (trivy, nancy path-gated) | Daily (trivy + nancy) | ✅ |
| `codeql-analysis.yml` | main only | ✅ (Go/CodeQL/web paths) | stub only | Daily | ✅ |
| `codeql-stub.yml` | ❌ | ✅ (non-Go/non-web) | ❌ | ❌ | ❌ |
| `codeql-pack-publish.yml` | ✅ (extensions path) | ❌ | ❌ | ❌ | ✅ |
| `dast-scan.yml` | ❌ | ❌ | ❌ | Weekly Sun | ✅ |
| `docker-security.yml` | ❌ | ✅ (path-filtered) | ❌ | Daily | ✅ |
| `zizmor.yml` | ✅ (`.github/**`) | ✅ (audit when `.github/**` changed) | stub only | ❌ | ✅ |
| `scorecard.yml` | ❌ | ❌ | ❌ | Weekly Sat | ✅ |
| `dependency-pin-check.yml` | ❌ | ✅ (path-filtered) | ❌ | Weekly Wed | ✅ |
| `ci-image-mirror.yml` | main/develop (`.github/ci-images.yml`, workflow file); PRs via `workflow_call` | ❌ (deliberate) | ❌ | ❌ | ✅ (+ `workflow_call`) |
| `production-gates.yml` | ❌ | ✅ (stubs) | ✅ (path-gated) | Daily | ✅ |
| `license-check.yml` | ✅ | ✅ | ❌ | ❌ | ❌ |
| `cla-check.yml` | ❌ | pull_request_target | ✅ | ❌ | ❌ |
| `label-decommission-gate.yml` | ❌ | ✅ | ❌ | ❌ | ❌ |
| `documentation.yml` | ❌ | ✅ (paths) | ❌ (deliberate) | Daily | ✅ |
| `validator-queue-stub.yml` | ❌ | ❌ (deliberate) | ✅ (stub) | ❌ | ❌ |
| `golangci-lint.yml` | ❌ | ❌ | ❌ | ❌ | ✅ |
| `develop-sanity.yml` | ✅ (cache warm only on `go.sum` changes) | ❌ | ❌ | Daily (cache warm) | ✅ |
| `frontend-ci.yml` | ❌ | ✅ | ✅ | ❌ | ✅ |

---

## Running Workflows Locally

```bash
# The validator's PR check (unit tests, lint, architecture, complexity,
# duplication, security scans, cross-compile, macOS test compile, e2e without Docker)
make test-agent-complete

# Fast unit tests
make test

# Pre-commit validation (tests + security + lint)
make test-commit

# Complete CI validation — matches all required checks
make test-complete

# Security scans
make security-scan

# Architecture constraint check
make check-architecture
```

---

## Troubleshooting

**Security scan blocking merge**: check the GitHub Security tab, run `make security-scan` locally. For CodeQL findings, genuine bugs → fix the code; false positives → extend `.github/codeql/extensions/` (see `docs/development/security-workflow-guide.md`).

**Cross-platform build failures**: verify code compiles on the target platform; check platform-specific build tags; review `Makefile` cross-compilation targets.

**CLA check failing**: add your name to `CONTRIBUTORS.md` in the format shown in the bot comment. The check re-runs on the next push.

**CodeQL pack publish failing** with "already exists": expected — bump `version:` in `.github/codeql/extensions/qlpack.yml` only when changing the model.

---

## References

- [Commit & PR Standards](../../docs/development/commit-and-pr-standards.md)
- [Security Workflow Guide](../../docs/development/security-workflow-guide.md)
- [GitHub Actions Documentation](https://docs.github.com/en/actions)
