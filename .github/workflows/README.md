# GitHub Actions Workflows

This directory contains automated CI/CD workflows for CFGMS. All workflows are active for the public repository.

## Required Status Checks (develop ruleset)

These are the exact context names configured as required checks in the develop
branch ruleset. All ten must pass (or be satisfied by a stub) before a PR can
merge. Verify this list against the ruleset rather than trusting it:

```bash
gh api repos/cfg-is/cfgms/rulesets/11647684 \
  --jq '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
```

| Context name | Source workflow |
|---|---|
| `unit-tests` | `test-suite.yml` (PR/merge_group) or `documentation.yml` stub |
| `integration-tests` | `test-suite.yml` (PR/merge_group) or `documentation.yml` stub |
| `Build Gate` | `cross-platform-build.yml` (queue) / `cross-platform-build-pr.yml` (PR) or `documentation.yml` stub |
| `security-deployment-gate` | `production-gates.yml` or `documentation.yml` stub |
| `Controller Integration Tests (Linux)` | `production-gates.yml` or `documentation.yml` stub |
| `zizmor` | `zizmor.yml` — no stub |
| `CLA signature check` | `cla-check.yml` — no stub |
| `frontend-checks` | `frontend-ci.yml` — no stub |
| `trivy-scan` | `security-scan.yml` or `documentation.yml` stub |
| `CodeQL` | `codeql-analysis.yml` or `codeql-stub.yml`; in the queue, the `CodeQL` job of `codeql-analysis.yml` as a stub (the analysis runs on the PR) |

Docs-only PRs are served by stub jobs in `documentation.yml` (paths-filtered to
`docs/**`, `*.md`, `.claude/**`) for the seven contexts that have one. Every one of
those stubs is gated `if: github.event_name == 'pull_request'` (#3189): the workflow
still triggers on `merge_group`, but each stub job skips there, so in the queue the
real job is the sole poster of its context. Do not add `merge_group` back to a stub
— a stub that posts green in the queue lets a PR merge before the real job it stands
in for has finished.

An event-gated stub is weaker than it looks: a job whose `if:` is false still posts
a check run with conclusion `skipped`, and GitHub accepts that as satisfying a
required check. Exclusivity is therefore enforced by **trigger**, not by `if:`:

- `cross-platform-build-pr.yml` — `pull_request` (plus `schedule` / `workflow_dispatch` for the daily full Windows run; neither is a queue event)
- `cross-platform-build.yml` — `merge_group` / `workflow_dispatch` only
- `documentation.yml` — **no `merge_group` trigger at all**

None of these three may gain the trigger it currently lacks; each carries a comment
saying so. See CLAUDE.md → Stub exclusivity for the four measured queue commits that
established this.

The other three contexts — `zizmor`, `CLA signature check` and `frontend-checks` —
carry no path filter and no stub: their real job runs on every `pull_request` and
every `merge_group`. `frontend-ci.yml` deliberately has no workflow-level paths
filter and detects `web/**` changes inside the job instead, because a required check
that never creates a check run blocks the merge queue indefinitely.

---

## Active Workflows

### Build & Test

#### `test-suite.yml` — Test Suite Validation

**Triggers**: Pull Requests to main/develop, Merge Group, push to main, Manual dispatch

**Jobs**:
- `unit-tests` — `make check-stdlib-completeness` (ADR-016 clause 6 gate) then `make test` with `CFGMS_TEST_INTEGRATION=0`; every PR; emits the `unit-tests` required context
- `integration-tests` — merge queue only (PR-side stub): `go test -race -short ./test/integration ./test/integration/ha`, the two test/integration packages no other CI job runs (Issue #4220); emits the `integration-tests` required context
- `cross-feature-tests` / `production-readiness` / `synthetic-monitoring` — workflow_dispatch `all`/`full` level only

**Runtime**: unit-tests ~5 min per leg (measured 2026-09-24 from PR runs); integration-tests not yet measured after #4220.

---

#### `cross-platform-build-pr.yml` — Cross-Platform Build Validation (PR)

**Triggers**: Pull Requests to main/develop, plus a daily `schedule` and `workflow_dispatch` that run every Windows leg with no filter — deliberately no `merge_group`,
so it can post nothing in the queue, not even a skipped run.

**Jobs**:
- `cross-compile-check` — `make build-cross-validate` for all targets (Linux/macOS/Windows AMD64+ARM64)
- `changes` — classifies the PR's files. Emits `code` (not documentation-only; gates the e2e and compile legs), `macos` (Issue #5974) and one `win_*` output per Windows leg (`win_api`, `win_controller`, `win_steward`, `win_cmd`, `win_cmd_steward`, `win_rest`)
- `windows-api`, `windows-controller`, `windows-steward`, `windows-cmd`, `windows-cmd-steward-1`, `windows-cmd-steward-2`, `windows-cmd-steward-3`, `windows-cmd-steward-4`, `windows-rest` — native Windows unit tests (no `-race`), each `timeout-minutes: 15`, each gated on its own `win_*` output. `scripts/windows-pr-filter.sh` sets a leg's output to `false` only when it ran to completion and no changed file is in that leg's `GOOS=windows` test closure (packages read from the leg's own Makefile target), its extra paths, or — for any `.go` change — when it holds a test that scans the repository's Go source (`SMOKE_GO_SCANNERS` in the script). Tests that read repository files by repo-root lookup or relative path (`filepath.Join("..", ...)`, `"../../../docs/..."`) are found by a marker and classified; a new one that is not classified counts as a scanner. `go.mod`, `go.sum`, the Makefile, this workflow and the filter run every leg; any defect runs every leg (fail closed). The daily schedule runs all nine and posts no `Build Gate` (the gate job runs on `pull_request` only); nothing notifies anyone of a failed scheduled run yet. `windows-cmd` runs every `./cmd/...` package except `cmd/steward` with `go test -json`; `windows-cmd-steward-1`, `-2`, `-3` and `-4` run `cmd/steward` as four `-run` name shards (single-package, so `-v` output streams; `-4` is `^TestRepair`, `-3` the complement of the other three). Each shard recipe runs `go test` through `scripts/cmd-steward-shard-budget.sh`, which reports the shard's summed top-level test seconds in the job log and summary and raises a `::warning` annotation above 300 s (Issue #6328). Every job that runs `cmd/steward` uses `-timeout=6m` (at most `timeout-minutes` minus 9), so a stalled test ends in Go's timeout panic naming it, not a job cancel (Issue #6010; see `docs/development/ci-test-tiers.md`)
- `macos-test-compile` — Linux, every code PR: `make test-macos-compile` compiles and links the macOS-shipped test binaries for `darwin/arm64` without running them, so a darwin-only test-build break fails the PR even when the macOS legs are skipped
- `macos-providers`, `macos-steward` (`features/steward` and `cmd` without `cmd/steward`), `macos-cmd-steward-1`, `macos-cmd-steward-2`, `macos-cmd-steward-3`, `macos-cmd-steward-4` (the four name shards of `cmd/steward`, single-package `go test -v`, `-timeout=6m`), `macos-rest-1`, `macos-rest-2` — native macOS unit tests (`-race`, each `timeout-minutes: 15` with `-timeout` at most that minus 9, Issue #6033), run only when `changes.outputs.macos == 'true'`. `scripts/macos-pr-filter.sh` sets it to `false` only when it ran to completion and no changed file is in the macOS package closure (the `GOOS=darwin` dependency closure of the macOS binaries, their test-only imports except controller-only packages, their directories, `testdata/` trees and embedded files). Any defect in the file list or in `go list` resolves to `true` (fail closed: macOS does not run in the merge queue)
- `macos-brew-live` (Issue #6464) — `macos-latest`, same `changes.outputs.macos == 'true'` trigger, `timeout-minutes: 15`. Not a unit-test leg: it proves the `package` module started as root runs `brew` as the Homebrew prefix owner (Issue #6459), which the non-root unit legs cannot. It builds the test binary as the runner user (`go test -c -tags brewlive`) and runs only that binary under `sudo` (hosted macOS runners have passwordless `sudo`; Homebrew is at its fixed path, owned by the runner user), restricted to `TestBrewLiveRunsAsPrefixOwner` so no other test runs as root. It installs, lists and removes the `hello` formula and fails if its keg is owned by root
- `build-gate-pr-stub` — emits the PR-side `Build Gate` context; accepts a skipped macOS leg only through `scripts/macos-gate-rule.sh` (`changes` succeeded and `macos` exactly `false`); `macos-brew-live` is judged by its own `scripts/macos-gate-rule.sh` call with the same rule; each Windows leg is judged by the same script with its own `win_*` output

#### `cross-platform-build.yml` — Cross-Platform Build Validation

**Triggers**: Merge Group, Manual dispatch — deliberately no `pull_request`.

**Jobs**:
- `native-builds` — Linux only, one job (Issues #4220, #5972): `make build` against the merge commit, to catch a PR that breaks the build only in combination with what merged ahead of it. No unit group reruns here: all four run on pull requests (`test-suite.yml`), on the PR head only. Dropping the api and controller-core rerun on the merge commit (CI trim 2026-12-04, founder plan A) is an accepted loss of merge-commit coverage: queue run 44442929275 caught `TestWorkflowExecute_EditedVersionNeedsPublishingAgain` there. Windows and macOS run on the PR side only (`cross-platform-build-pr.yml`, Issue #4219). The macOS legs are skipped when the PR does not touch the macOS package closure (see `cross-platform-build-pr.yml` above, Issue #5974).
- `postgres-integration` — the Postgres-backed suites no PR job can run (the `features/controller/server` database subtests, and the integration-tagged cert and database-provider suites); the part of the former `Integration Tests (Docker)` job no other job repeats.
- `build-gate` — emits the queue-side `Build Gate` context; `needs: [native-builds, postgres-integration]`, so it cannot report before they finish.

---

#### `fleet-e2e.yml` — Fleet E2E Tests

**Triggers**: Merge Group only (not pull_request — moved off PR per #2550 audit)

**Jobs**:
- `fleet-e2e-tests` — runs fleet end-to-end scenario tests; emits the `fleet-e2e-tests` context (required check in develop ruleset via `documentation.yml` stub on docs PRs)

**Runtime**: ~10–20 min

---

#### `steward-compat-e2e.yml` — Steward Compat E2E

**Triggers**: Merge Group and manual dispatch (`workflow_dispatch`)

**Jobs**:
- `steward-compat-e2e` — builds the support floor's steward from its release tag (`test/compat/steward-support.yaml`) and runs it against the controller built from the merge commit (`make test-e2e-compat`, Issue #6314); advisory (not in the ruleset's required contexts). It lives apart from `fleet-e2e.yml` so a dispatch run creates no `fleet-e2e-tests` check run on the PR head. Its PR-side stub is the `steward-compat-e2e` job in `fleet-e2e-pr-stub.yml` (`pull_request` only, never `merge_group`).
- **Before merge**: run `gh workflow run steward-compat-e2e.yml --ref <branch>` and check the `steward-compat-e2e` job. See [Steward Compatibility Harness](../../docs/testing/steward-compat.md).

**Runtime**: ~10–20 min

---

### Security

#### `security-scan.yml` — Security Scanning Workflow

**Triggers**: Pull Requests, Merge Group, push to main/develop, Daily schedule (3 AM UTC)

**What it does**:
- Trivy filesystem scan (emits `trivy-scan` required context)
- gosec — Go security static analysis
- staticcheck — advanced Go static analysis
- nancy — Go dependency vulnerability checking
- Uploads SARIF to GitHub Security tab
- Emits `security-deployment-gate` context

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

**Triggers**: Pull Requests, push to main/develop, Manual dispatch

**What it does**: Scans container images for vulnerabilities, validates Dockerfile best practices, generates SBOM.

**Runtime**: ~3–5 min

---

#### `zizmor.yml` — zizmor

**Triggers**: Pull Requests to main/develop, Merge Group, push to main/develop touching `.github/**` (keeps the code-scanning baseline), Manual dispatch

**What it does**: Runs [zizmor](https://github.com/zizmorcore/zizmor) GitHub Actions security audit. Emits the `zizmor` required context. `continue-on-error: true` on the scan step so findings are uploaded as SARIF without blocking; the required-check gate is the enforcing mechanism.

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

**Triggers**: Pull Requests, Merge Group, push to main/develop, Manual dispatch

**What it does**:
- Emits `Build Gate` and `security-deployment-gate` required contexts
- Cross-platform integration tests and production readiness verification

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

**Triggers**: Pull Requests touching `docs/**`, `*.md`, `.claude/**` (and a few other non-code paths); push to main (same paths); Manual dispatch. **Deliberately no Merge Group** — its docs-only stubs would otherwise post `skipped` runs that satisfy required contexts in the queue.

**Jobs**:
- `validate-claude-md` — verifies CLAUDE.md contains required structural concepts and that all internal file references resolve; runs on `pull_request` and `push` (blocking)
- `validate-roadmap` — checks `docs/product/roadmap.md` format; runs on `pull_request` and `push`
- `documentation-summary` — step summary aggregating both jobs
- Stub jobs: `unit-tests`, `integration-tests`, `Build Gate`, `security-deployment-gate`, `Controller Integration Tests (Linux)`, `fleet-e2e-tests`, `trivy-scan` — satisfy all required check contexts for docs-only PRs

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

| Workflow | push main/develop | pull_request | merge_group | Schedule | Manual |
|---|---|---|---|---|---|
| `test-suite.yml` | push main only | ✅ | ✅ | ❌ | ✅ |
| `cross-platform-build-pr.yml` | ❌ | ✅ | ❌ | Daily (all Windows legs) | ✅ |
| `cross-platform-build.yml` | ❌ | ❌ | ✅ | ❌ | ✅ |
| `fleet-e2e.yml` | ❌ | ❌ | ✅ | ❌ | ❌ |
| `steward-compat-e2e.yml` | ❌ | ❌ | ✅ | ❌ | ✅ |
| `security-scan.yml` | ✅ | ✅ | ✅ | Daily 3 AM UTC | ❌ |
| `codeql-analysis.yml` | main only | ✅ (Go/CodeQL/web paths) | stub only | Daily | ✅ |
| `codeql-stub.yml` | ❌ | ✅ (non-Go/non-web) | ❌ | ❌ | ❌ |
| `codeql-pack-publish.yml` | ✅ (extensions path) | ❌ | ❌ | ❌ | ✅ |
| `dast-scan.yml` | ❌ | ❌ | ❌ | Weekly Sun | ✅ |
| `docker-security.yml` | ✅ | ✅ | ❌ | ❌ | ✅ |
| `zizmor.yml` | ✅ (`.github/**`) | ✅ | ✅ | ❌ | ✅ |
| `scorecard.yml` | ❌ | ❌ | ❌ | Weekly Sat | ✅ |
| `dependency-pin-check.yml` | ❌ | ✅ (path-filtered) | ❌ | Weekly Wed | ✅ |
| `ci-image-mirror.yml` | main/develop (`.github/ci-images.yml`, workflow file); PRs via `workflow_call` | ❌ (deliberate) | ❌ | ❌ | ✅ (+ `workflow_call`) |
| `production-gates.yml` | ✅ | ✅ | ✅ | ❌ | ✅ |
| `license-check.yml` | ✅ | ✅ | ❌ | ❌ | ❌ |
| `cla-check.yml` | ❌ | pull_request_target | ✅ | ❌ | ❌ |
| `label-decommission-gate.yml` | ❌ | ✅ | ❌ | ❌ | ❌ |
| `documentation.yml` | push main (paths) | ✅ (paths) | ❌ (deliberate) | ❌ | ✅ |
| `develop-sanity.yml` | ✅ (cache warm only on `go.sum` changes) | ❌ | ❌ | Daily (cache warm) | ✅ |
| `frontend-ci.yml` | ❌ | ✅ | ✅ | ❌ | ✅ |

---

## Running Workflows Locally

```bash
# Fast unit tests (same as test-suite.yml unit-tests job)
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
