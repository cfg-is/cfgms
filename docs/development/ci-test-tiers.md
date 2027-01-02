# CI Test Tiers — Cost, Value, and Overlap Audit

**Date:** 2026-09-18 · **Story:** #4165 · **Status:** Proposal only. This document changes
no workflow, test, or gate. Every "remove" or "move" item in [Tier proposal](#ac6-tier-proposal)
is a candidate for its own follow-up story, pending founder approval.

## Purpose

CI has grown one workflow at a time, each with its own trigger and its own reason. No one
document says, for the fleet as a whole: what does a PR author wait for, what does the merge
queue re-validate, and does each of those checks still earn its slot. This audit extends the
method of `docs/archive/ci-longpole-audit.md` (2026-07-10, which covered only
`production-gates.yml` and `fleet-e2e.yml`) to every workflow in `.github/workflows/` and to
`make test`'s internals, and proposes a tiering toward an **8-minute PR-side verdict**.

## Method

All figures below come from the GitHub Actions API (`gh run list`, `gh api
.../actions/runs/<id>/jobs`), pulled **2026-09-18**, not from estimates. Every section
states the literal command, the sample size, and the oldest/newest `createdAt` in that
sample, so the pull is reproducible. Duration = `completed_at − started_at` for the named
job (not the whole run), computed via `jq`/Python `fromdateiso8601` from the job list.

This audit reuses rather than repeats two things already measured elsewhere:

- **`unit-tests`'s internal timing** is Issue #4151's own measurement (its PR, #4155, is
  open, not yet merged, as of this pull — `gh pr view 4155 --json state,mergedAt` →
  `{"state":"OPEN","mergedAt":null}`). This doc's [AC5](#ac5-inside-make-test) cites #4151's
  numbers directly rather than re-measuring, per this story's Out of Scope.
- Two long-pole gates' PR-time value (`production-gates.yml`, `fleet-e2e.yml`) were already
  judged by `ci-longpole-audit.md` in 2026-07-10. This audit re-samples both from current
  data (the 2026-07 numbers are ~2.5 months stale) rather than trusting the old figures, and
  the new samples corroborate the same structural conclusion for `fleet-e2e.yml` (see
  [AC3](#ac3-value-per-job)).

**Branch ruleset required-status-checks** (the authoritative required list used throughout
this doc), pulled fresh rather than trusted from CLAUDE.md's copy:

```bash
gh api repos/cfg-is/cfgms/rulesets/11647684 --jq \
  '.rules[]|select(.type=="required_status_checks").parameters.required_status_checks[].context'
```
→ `unit-tests`, `integration-tests`, `Build Gate`, `security-deployment-gate`,
`Controller Integration Tests (Linux)`, `zizmor`, `CLA signature check`, `trivy-scan`,
`CodeQL`, `frontend-checks`. Merge queue config (`grouping_strategy: ALLGREEN`,
`merge_method: SQUASH`) confirmed via the same ruleset's `merge_queue` rule.

**Rate-limit hygiene.** Four workflow clusters were pulled in parallel sessions against the
same token; combined consumption across all of them was ~2,700 of the 5,000/hr budget (the
budget reset mid-audit, at `reset: 1789767975`), never forcing a partial-data cutoff. Each
section below carries its own literal commands; raw JSON/JSONL is retained in
`/tmp/ci-audit/` for anyone re-verifying a number (not committed — scratch only).

## Current state: the validator gate (CI trim phase 2)

The `validator` context is required on develop (ruleset 11647684). On a pull request it
is a commit status that the host-side PR validator posts after `make test-agent-complete`
passes on the PR head; `validator-queue-stub.yml` posts it in the merge queue. The
workflow jobs it replaced no longer run on a pull request:

| Removed PR job | Workflow | Validator make target that covers it |
|---|---|---|
| `unit-tests` aggregator, `unit-tests-controller-core`, `-heavy-providers`, `-rest`, `-api`, `-scripts` | `test-suite.yml` | `make test` (the four Go groups and `test-scripts`), `make check-stdlib-completeness`, `make test-install-sh` |
| `architecture-check` | `test-suite.yml` | `make check-architecture` (runs `scripts/check-no-python-in-core.sh`) |
| `complexity-gate`, `duplication-gate` | `test-suite.yml` | `make complexity-check`, `make duplication-check` |
| `unit-tests-mq-stub` | `unit-tests-queue-stub.yml` (deleted) | none needed: `unit-tests` is no longer a develop context |
| `gosec-scan`, `staticcheck-scan` (now `workflow_dispatch` only) | `security-scan.yml` | `make security-scan` (gosec), `make lint` (golangci-lint's staticcheck linter) |
| `source-security-contract` (now `v*` tags, schedule, dispatch) | `security-scan.yml` | `make security-scan` (`check-binary-artifacts`), `make test` (`TestEveryHTTPRouteHasSecurityClassification`) |
| `golangci-lint` (both GOOS legs; now `workflow_dispatch` only) | `golangci-lint.yml` | `make lint`, `make lint-windows` |
| `lint-log-injection` | `lint-log-injection.yml` (deleted) | `make lint-log-injection` |
| `cross-compile-check` | `cross-platform-build-pr.yml` | `make build-cross-validate` |
| `macos-test-compile` | `cross-platform-build-pr.yml` | `make test-macos-compile` |
| `e2e` (`TestE2EScenarios`, no Docker) | `cross-platform-build-pr.yml` | `make test-e2e-nodocker` |

The PR-side `Build Gate` now aggregates only the native Windows and macOS legs (and
`macos-brew-live`, `linux-launcher-guard-live`, `macos-launcher-guard-live` and `windows-launcher-guard-live`); it still fails unless `changes` succeeded with a `code` output of
exactly `true` or `false`, and judges every skipped leg with
`scripts/macos-gate-rule.sh`.

`test-suite.yml`, `security-scan.yml`, `production-gates.yml` and `documentation.yml`
no longer trigger on a push to main. `test-suite.yml` and `security-scan.yml` run on `v*`
tag pushes, their daily schedule and `workflow_dispatch`; `production-gates.yml` runs on
its daily schedule and `workflow_dispatch` only (a tag-push trigger would expose its
setup-go caches to cache poisoning), and its production-readiness load tests run on a
manual dispatch on main; `documentation.yml` runs daily.

main's ruleset (11647678) still lists `unit-tests`, which no workflow posts, so a
develop -> main release pull request is blocked until the planned switch to main as the
working branch deletes that ruleset. A release needed before the switch first needs
`unit-tests` replaced by `validator` in 11647678.

## Current state: queue stubs and path gates (CI trim phase 1b, 2026-12-05)

Founder decision A (2026-12-05). The inventory below is the 2026-09-18 measurement and
still names the removed `*-pr-stub` jobs and the PR jobs listed in the validator section
above; the posters of each required context are now
the gate jobs described in
[the workflows README](../../.github/workflows/README.md#gate-jobs-stubbed-and-path-gated-contexts-ci-trim-phase-1b),
and `scripts/test-scripts.sh` pins them per event.

"Pull request now" is a pull request to develop. A pull request to main (a release; main
has no merge queue) runs the real `integration-tests`, `security-deployment-gate`,
`trivy-scan`, Controller Integration and `zizmor` jobs, and their gates require success.
Those gates alone do not hold it: the develop head it merges is the commit the merge
queue tested, which already carries the queue's passing `integration-tests`,
`security-deployment-gate` and `Build Gate` runs. Four `release-gate-*`
contexts, posted only by a pull request to main and passing only when the real jobs
they need succeeded on it, are therefore required on main (ruleset 11647678; added
right after the change that introduced them merges). See
[Release pull requests](../../.github/workflows/README.md#release-pull-requests).

| Context | Merge queue now | Pull request now | Full run |
|---|---|---|---|
| `integration-tests` | passing stub | passing stub | daily 04:30 UTC, dispatch, `v*` tags, pull request to main |
| `steward-compat-e2e` | passing stub | stub (`fleet-e2e-pr-stub.yml`) | daily 05:00 UTC, `release/**` and `v*` pushes, dispatch |
| `zizmor` | passing stub | audit only when `.github/**` (or the filter scripts) changed | push to main/develop touching `.github/**`, pull request to main |
| `trivy-scan`, `security-deployment-gate` | scan only when a dependency, image or Trivy config input changed (`deps`); `trivy-scan` also needs `secret-scan`, which runs on every event | stub (`trivy-scan` still needs `secret-scan`) | daily 06:30 / 05:30 UTC, `v*` tags, dispatch, pull request to main |
| `nancy-scan` (advisory) | scan only when `go.mod`/`go.sum`/`.nancy-ignore`/Makefile changed (`nancy`); it did not run in the queue before | same filter; fork and bot PRs with no `GUIDE_TOKEN` report `skipped-no-token` | daily 06:30 UTC |
| `docker-security` (advisory) | not run | only when an image input changed (workflow `paths`) | daily 07:00 UTC |
| `Controller Integration Tests (Linux)` | suite only when its package closure changed (`controller_integration`) | stub | daily 05:30 UTC, dispatch, pull request to main |
| `validator` | passing stub (`validator-queue-stub.yml`, `merge_group` only) | commit status from the host-side PR validator; no workflow posts it | none (not a workflow) |
| Postgres + schema-compat (`Build Gate` leg) | suite only when its package closure changed (`postgres`) | not run (as before) | daily 06:00 UTC, schema-compat base = the first parent of the develop head |

**Docs-only stubs (2026-12-05 review).** `documentation.yml`'s stubs posted their
context on any PR that touched a doc or a workflow file, so on a code PR the stub
passed before the real check (PR #6712: `Build Gate` 10.5 minutes early). They now
post only when a `docs-only` job, using the base branch's filter (suite `nondocs`),
says every file is documentation (a renamed file's old name counts, and a head that
moved while the files were listed is not docs-only). On any other PR a stub is skipped, and a job skipped
by its `if:` posts the raw `${{ ... }}` text of its name expression (measured on PR
#6774), never the context. The `integration-tests` stub is gone because
`test-suite.yml`'s gate posts that context on every PR.

**Catch rates behind the decision** (45-day window of queue runs, pulled 2026-12-04 for the
CI trim plan):

- Queue `integration-tests`: 0 failures in 834 runs.
- `steward-compat-e2e`: 13 failures, all on 2026-11-18, the day the suite was introduced
  (bring-up); none caught a regression.
- `zizmor` in the queue: failures were infrastructure only; workflow files rarely interact
  across PRs, and the PR audit still runs on every `.github/**` change.
- `trivy-scan`, `security-deployment-gate`, `nancy-scan`, `docker-security`: every failure was a
  newly published CVE against an unchanged input, or infrastructure — the kind a daily run
  on develop catches without blocking an unrelated PR.
- `Controller Integration Tests (Linux)`: 1 catch in 45 days, at about 1,550 runner-min/wk.
- Postgres: 2 unique catches, both on PRs that changed database or storage code — inside
  the `postgres` closure, so the filter would have run the suite on both.

**Accepted coverage loss.**

- trivy's `misconfig` scanner no longer runs on every queue entry; a misconfiguration
  added in a PR that touches no dependency or image input is found by the daily run. The
  `secret` scanner still reads every pull request and queue entry: `secret-scan` in
  `security-scan.yml` runs on every event, and the `trivy-scan` gate fails without it.
- A regression that only `integration-tests` or `steward-compat-e2e` would catch lands, and
  is found by the next daily run (up to 24 hours later).
- Controller Integration and Postgres: a change outside the closure that still breaks the
  suite (a runtime file read the marker scan does not find, a service change outside the
  listed extras) lands and is found by the daily run. So is a flake, which now surfaces
  later.
- `pkg/cert`'s repository-wide architecture scanner runs in the Postgres suite but is not
  a trigger for it; the same scanner runs in the validator's `make test` on every PR.
- The filter script and the gate rule come from the PR's own tree (the merge-group
  tree), as the macOS and Windows filters do, so a PR is judged by the filter it
  ships. Today's filter lists itself, the gate scripts and every workflow as
  always-run, but a PR can drop that rule in the same change and skip the suites.
  The controls are review of `.github/**` and `scripts/ci-*` changes and the daily
  runs, which use the develop tree. The same trust applies to every workflow file a
  PR edits.
- Nothing notifies anyone of a failed scheduled run yet (same gap as the daily Windows
  run).

**Filter on real queue entries.** `scripts/ci-path-filter.sh` was run over the last 100
first-parent develop commits (2026-11-29 to 2026-12-05; each squash commit's
`parent..commit` diff, with the tree checked out at the commit). Suites that would have
run: `zizmor` 7/100, `deps` 9/100, `nancy` 7/100, `controller_integration` 68/100,
`postgres` 49/100; 31/100 ran neither Docker suite; no entry hit a fail-closed defect.

**Savings (estimate, not measured).** From the CI trim plan's per-run figures (78.5
queue entries/wk) and the sample fractions above, net of the new daily runs: Postgres +
schema-compat ~490 runner-min/wk (1,169 × 0.51 − 7 × 15.3), Controller Integration
~210 (908 × 0.32 − 7 × 11.4), `steward-compat-e2e` ~290 (323 − 7 × 4.9),
`integration-tests` ~215 (236 − 7 × 3.0), `trivy-scan` and `security-deployment-gate`
~60, `zizmor` ~60 (27 queue + ~35 PR), nancy in the queue and daily costs ~3 more. Net ~1,320
runner-min/wk. Queue wall clock: on the ~51% of entries that skip Postgres, the long
pole falls from the `Build Gate` chain (Postgres 15.3 min p50) to `fleet-e2e-tests`
(12.4 min p50), about 3 minutes per such entry.

---

## AC1: Inventory

Every job, grouped by workflow file. **Required** column checks the ruleset list above
verbatim — a job can be "real" on one side and "stub" on the other; both rows are listed
where relevant, per CLAUDE.md's "Stub exclusivity" caution that a skipped stub is not
evidence a check ran.

### `test-suite.yml`

Query: `gh run list --workflow test-suite.yml --event {pull_request,merge_group} --limit 50 --json databaseId,conclusion,createdAt,updatedAt,status,headSha`, then per-run `gh api repos/cfg-is/cfgms/actions/runs/<id>/jobs --paginate`.
PR sample: n=50, `2026-09-17T04:45:33Z`→`2026-09-18T21:22:01Z`. Queue sample: n=50, `2026-09-16T11:39:16Z`→`2026-09-18T20:50:15Z`.

| Job | Trigger | Runner | Required | n | Median | P90 |
|---|---|---|---|---|---|---|
| `unit-tests` | **PR real** (also push-main, workflow_dispatch) | ubuntu-latest | ✅ `unit-tests` | 50 | 831s / 13.85m | 899s / 14.98m |
| `unit-tests-mq-stub` | queue (posts `unit-tests`) | ubuntu-latest | stub for ✅ above | 50 | ~instant | ~instant |
| `integration-tests` | **queue real** (also push-main, workflow_dispatch) | ubuntu-latest | ✅ `integration-tests` | 50 | 203s / 3.38m | 217s / 3.62m |
| `integration-tests-pr-stub` (removed in CI trim phase 1b; `integration-tests-gate` posts the context) | PR (posts `integration-tests`) | ubuntu-latest | stub for ✅ above | 50 | ~instant | ~instant |
| `cross-feature-tests` | `workflow_dispatch(test_level∈{all,full})` / push-main only | ubuntu-latest | not required | **0/50 on PR, 0/50 on queue** — never executes on either | — | — |
| `production-readiness` | push-main / `workflow_dispatch(test_level=full)` only | ubuntu-latest | not required | 0/50 queue; 9 push-main runs found (0/9 succeeded) | — | — |
| `synthetic-monitoring` | needs `production-readiness` | ubuntu-latest | not required | 0 executions found anywhere in history sampled | — | — |
| `test-summary` | needs `[unit-tests, integration-tests]` | ubuntu-latest | not required (aggregation) | 50/50 both sides | ~instant | ~instant |

**Structural finding:** `cross-feature-tests`, `production-readiness`, and `synthetic-monitoring`
are graph-reachable (they have `needs:` on jobs that do run) but their own `if:` conditions
gate on `workflow_dispatch` inputs or `push`-to-`main`, both false on every `pull_request` and
`merge_group` event. They **never ran once** across 100 sampled PR+queue runs. See
[AC6](#ac6-tier-proposal) for the "zombie job" cleanup candidate this produces.

### `production-gates.yml`

Query: `gh run list --workflow production-gates.yml --event merge_group --limit 50 --json ...`, n=50, `2026-09-16T11:39:16Z`→`2026-09-18T20:50:15Z`. (No `pull_request` pull — its only PR-side jobs are pure stubs with no timing content.)

| Job | Trigger | Runner | Required | n | Median | P90 |
|---|---|---|---|---|---|---|
| `security-deployment-gate-pr-stub` (removed in CI trim phase 1b; `security-deployment-gate-result` posts the context) | PR (posts `security-deployment-gate`) | ubuntu-latest | stub for ✅ below | 50 | ~instant | ~instant |
| `security-deployment-gate` | **queue real** (also push-main, workflow_dispatch) | ubuntu-latest | ✅ `security-deployment-gate` | 50 | 34s / 0.56m | 38s / 0.63m |
| `integration-tests-controller-pr-stub` (removed in CI trim phase 1b; `integration-tests-controller-gate` posts the context) | PR (posts `Controller Integration Tests (Linux)`) | ubuntu-latest | stub for ✅ below | 50 | ~instant | ~instant |
| `integration-tests-controller` | **queue real** | ubuntu-latest | ✅ `Controller Integration Tests (Linux)` | 50 | 610s / 10.17m | 645s / 10.75m |
| `comprehensive-e2e-tests` | queue real, `needs: [integration-tests-controller]` | ubuntu-latest | not required | 50 | 170s / 2.83m | 181s / 3.02m |
| `integration-tests-steward` (ubuntu-latest leg) | queue real, matrix | ubuntu-latest | not required | 50 | 274s / 4.57m | 301s / 5.02m |
| `integration-tests-steward` (windows-latest leg) | queue real, matrix | windows-latest | not required | 50 | 582s / 9.70m | 613s / 10.22m (2 failures) |
| `integration-tests-steward` (macos-latest leg) | queue real, matrix | macos-latest | not required | 49* | 349s / 5.82m | 445s / 7.42m |
| `production-readiness-validation` | push-main only | ubuntu-latest | not required | 0/50 (never a push-main event in this sample) | — | — |

\* one macOS leg in the 50-run sample was `in_progress` at pull time; excluded.

### `cross-platform-build.yml` + `cross-platform-build-pr.yml`

Queries: `gh run list --workflow cross-platform-build.yml --event merge_group --limit 50` (n=50, `2026-09-16T11:39:16Z`→`2026-09-18T20:50:15Z`); `gh run list --workflow cross-platform-build-pr.yml --event pull_request --limit 50` (n=50, `2026-09-17T04:45:33Z`→`2026-09-18T21:22:01Z`).

| Job | Trigger | Runner | Required | n | Median | P90 |
|---|---|---|---|---|---|---|
| `cross-compile-check` (`Cross-Platform Compilation Check`, runs `make build-cross-validate` — Linux/macOS/Windows AMD64+ARM64 cross-compile, no native execution) | **PR real** | ubuntu-latest | feeds ✅ `Build Gate` stub | 50 | 273s / 4.55m | 390s / 6.50m |
| `build-gate-pr-stub` | PR (posts `Build Gate`), `needs: [cross-compile-check]` | ubuntu-latest | stub for ✅ `Build Gate` | 50 | 3s / 0.05m own-step (waits on `cross-compile-check` first) | 4s / 0.07m |
| `native-builds` (Linux) — one job since Issue #5972; the measurement in this row predates the change and covers the former two-shard layout | **queue real** | ubuntu-latest | via `needs` of ✅ `Build Gate` | 50 | 724s / 12.06m | 756s / 12.60m |
| `native-builds` (macOS) | queue real, matrix | macos-latest | via `needs` of ✅ `Build Gate` | 50 | 891s / 14.85m | 1042s / 17.37m |
| `native-builds` (Windows) — builds **and runs the native test suite**, not compile-only | queue real, matrix | windows-latest | via `needs` of ✅ `Build Gate` | 50 | 1057s / 17.61m | 1168s / 19.47m (**8 failures**) |
| `integration-tests` (Docker) | queue real | ubuntu-latest | via `needs` of ✅ `Build Gate` | 50 | 443s / 7.38m | 456s / 7.60m |
| `build-gate` | queue real, `needs: [native-builds, integration-tests]` | ubuntu-latest | ✅ `Build Gate` | 50 | own step 3s / 0.05m; **effective (gated) time = 1060s / 17.66m** | own step 4s / 0.07m; **effective = 1172s / 19.54m** |

**Native macOS unit-test legs (PR side, current state).** `cross-platform-build-pr.yml` runs 8 native macOS
legs (`macos-providers`, `macos-steward`, `macos-cmd-steward-1`, `macos-cmd-steward-2`, `macos-cmd-steward-3`, `macos-cmd-steward-4`, `macos-rest-1`, `macos-rest-2`), all
`-race`, each with `timeout-minutes: 15`. They test only code that
ships on macOS: the in-module packages with test files in the `GOOS=darwin` dependency closure of
`./cmd/steward`, `./cmd/cfgms-steward-launcher` and `./cmd/cfg`, derived by the Makefile at run time
(`MACOS_SHIPPED_PKGS`). Controller packages that no macOS binary contains are not tested there; the few
`features/controller/...` packages that are in the closure stay until the steward stops depending on them.
`scripts/test-scripts.sh` (`test_macos_groups_cover_exactly_shipped_packages`) asserts the union of the
`test-go-group-macos-*` lists equals that set. The rest group is split across two legs by measured per-package weight
(`MACOS_REST_WEIGHTS` in the `Makefile`, longest-first onto the least-loaded shard) rather than by list
position, so `features/workflow` and `pkg/storage/interfaces` land on different shards. Its `go test` runs with
`-timeout=9m` (under the 15-minute job limit) so a hung package fails by name instead of the job being cancelled. The measurements in the tables above predate this scoping.
- **`cmd/steward` has its own four legs.** `cmd/steward` grew from about 200 s (2026-11-05) to 403-515 s under `-race -short` on
  macOS, and the shared steward leg was cancelled at its 15-minute cap on 2026-11-10 with no output naming a test. It now runs
  as four name shards, each a single-package `go test -v -race -short -timeout=6m` in its own job: `macos-cmd-steward-1`
  (`make test-go-group-macos-cmd-steward-1`, `^TestRegisterAndConnect_[^U]`), `macos-cmd-steward-2`
  (`^Test(Tamper|Identity)`), `macos-cmd-steward-3` (the explicit complement of shards 1, 2 and 4, `go test -run` has no
  negation) and `macos-cmd-steward-4` (`^TestRepair`). The split was two shards until Issue #6296: shard 2 of that split (every
  test but `TestReg*`) timed out at 6m on PR #6292 once the `TestTamperAlarm_FaultCleared_*` tests landed. It became four shards
  in Issue #6328: shard 3 timed out at 6m on PR #6325 (349.5 s of passed top-level tests, `TestRepair*` 178.6 s of them). `macos-steward` (`make test-go-group-macos-steward`) keeps `features/steward` and every other
  shipped `cmd` package, uses `-json` because it runs several packages, and also uses `-timeout=6m`. The
  `-timeout` and streaming rules and their measured basis are the ones in the Windows cmd paragraph below: `-timeout` at most
  `timeout-minutes` minus 9, and `-json` or a single package so output streams. On macOS the preamble measured 51-65 s of job setup
  plus 179-268 s from the `make` step to the `cmd/steward` binary start. `test_macos_cmd_steward_timeout_and_streaming` enforces
  both rules for every macOS job that runs `cmd/steward`.
- **Shard weights and budget.** Each `cmd/steward` shard's summed top-level test time must stay at or under 300 s, which is 60 s
  of headroom under the 360 s `-timeout`. Summed top-level seconds measured from the macOS job logs of nine PR runs on
  2026-11-18 (the old three-shard split): shard 1 117.3 to 122.7 s, shard 2 131.0 to 171.7 s, the old shard 3 224.4 to 349.5 s
  (the maximum timed out). Of the old shard 3, `TestRepair*` was 77.6 to 178.6 s and the rest 171 to 218 s. The same test set
  varies by up to 125 s between runs on one runner, so one passing run does not show that a shard fits, and the Linux per-test
  weights (`TestRepair*` 9.2 s on 2026-11-16) understate the macOS and Windows times of the timer-bound and `-race` tests. The
  `Makefile` comment above `MACOS_CMD_STEWARD_RUN_1` records the weights.
- **Budget annotation.** Every `cmd/steward` shard recipe (both platforms) runs `go test` through
  `scripts/cmd-steward-shard-budget.sh <label> $(CMD_STEWARD_SHARD_BUDGET_S) -- go test ...`. The script keeps `go test`'s exit
  status, sums the `--- PASS|FAIL: Test...` durations of top-level tests (indented subtests are not counted), prints
  `SHARD_BUDGET <label> sum=<s>s budget=<b>s tests=<n>`, appends a row to the job summary and, above 300 s, raises a
  `::warning title=cmd/steward shard over budget` annotation that shows on the PR without opening the log. A run that hits
  `-timeout` still reports the sum of the tests that finished. The script warns and does not fail: the sum varies too much
  between runs for a fail line below `-timeout`, and a line at or above it would repeat the timeout. When a shard's annotation
  appears, move a test family into its own shard as Issue #6328 did for `TestRepair*`. `test_cmd_steward_shard_budget_wrapper`
  covers the script and that every shard recipe calls it.
  `test_macos_groups_cover_exactly_shipped_packages` asserts that every real top-level `Test*` name of `cmd/steward` for
  `GOOS=darwin` (from `go list` TestGoFiles and XTestGoFiles), near-miss probes for each prefix the patterns name
  (`TestTampe`, `TestTamperX`, `TestRepai`, `TestRepairX`, `TestRegisterAndConnect_U` and so on) and every `Test` plus up to three characters match
  exactly one shard.

**Native Windows cmd legs (PR side, current state).** `cross-platform-build-pr.yml` runs four Windows jobs for `./cmd/...`,
each with `timeout-minutes: 15` and no `-race`: `windows-cmd` (`make test-go-group-windows-cmd`, every `./cmd/...` package except
`cmd/steward`) and `windows-cmd-steward-1` / `-2` / `-3` / `-4` (`make test-go-group-windows-cmd-steward-1` / `-2` / `-3` / `-4`, the
four name shards of `cmd/steward`). Every one of them runs `go test -short -timeout=6m`.
- **Why `-timeout=6m`.** `-timeout` counts from the test binary's start, not the job's. Measured on windows-latest
  (2026-11-09): job setup up to 152 s, then about 280 s from the `make` step to the binary start, about 7.2 minutes in all. A
  `-timeout=10m` in a 15-minute job therefore fired at or after the cancel, so a stalled test ended in `The operation was
  canceled` with no output naming it. The rule is `-timeout` at most `timeout-minutes` minus 9 (15-minute job: 6m), so Go's own
  `panic: test timed out` with the `running tests:` list and a goroutine dump comes first and the job concludes `failure`.
  `test_windows_cmd_steward_timeout_and_streaming` in `scripts/test-scripts.sh` enforces it for every Windows job that runs
  `cmd/steward`.
- **Streaming rule.** `go test` streams output only for a single package, with `-p 1`, or with `-json`; with several packages
  it holds each package's `-v` output until the package ends. The `cmd/steward` shards are single-package `-v` invocations;
  the multi-package `windows-cmd` remainder uses `-json`, which also keeps the per-test pass/skip result that
  `cmd/cfgms-steward-launcher` needs. The guard fails a `cmd/steward` invocation that shares a `go test` run with other
  packages and has no `-json`.
- **Why four shards.** `cmd/steward` alone ran 439-511 s on Windows (109 s on 2026-10-30; the growth is 146 tests added since,
  and is not Windows-specific: 391 s on Linux), which does not fit a 6-minute `-timeout` in one job. Two shards (`^Test(Reg|Run)`
  and its complement) held until Issue #6296: every new test landed in shard 2, which timed out at 6m on PR #6292. The shards
  split the top-level test names with `-run`: shard 1 is `^TestRegisterAndConnect_[^U]`, shard 2 is `^Test(Tamper|Identity)`
  shard 4 is `^TestRepair` and shard 3 is the explicit complement of the three (`go test -run` has no negation), the same split
  as on macOS. Shard 3 alone reached 239.4 to 347.2 s across nine PR runs (301.8 s on PR #6296 itself); without `TestRepair*`
  it is 171 to 218 s, and `TestRepair*` alone is 51.0 to 125.9 s on Windows. The `Makefile` comment above
  `GO_GROUP_WINDOWS_CMD_STEWARD` records the weights and how the complement is built; the budget script is described under the
  macOS `cmd/steward` legs above.
  `test_windows_steward_groups_cover_exactly_steward_and_cmd` asserts that every real top-level `Test*` name of `cmd/steward`
  for `GOOS=windows`, near-miss probes for each prefix the patterns name and every `Test` plus up to three characters match
  exactly one shard.

**macOS legs run only when the PR touches the macOS package closure (PR side, current state).** The `changes` job in
`cross-platform-build-pr.yml` emits a second output, `macos` (`true` or `false`), next to `code`; the eight macOS legs run when
`macos == 'true'` and are skipped otherwise. The Windows legs have their own
per-leg filter (below). `macos` comes
from `scripts/macos-pr-filter.sh`, which runs `GOOS=darwin go list` on the PR merge ref. The closure is (1) the in-module
packages in the dependency closure of the three macOS binaries (`MACOS_SHIPPED_ROOTS` in the `Makefile`, shared with
`MACOS_SHIPPED_PKGS`), with no test-file predicate; (2) plus the in-module packages from `go list -deps -test` of those, except
packages under `features/controller/` or `cmd/controller/` that are not already in (1) — controller code that closure tests
start in-process and that never ships on macOS; (3) each package's directory, `testdata/` tree and embedded files. A changed
file triggers `macos=true` when it is in a closure package directory (any file type), under its `testdata/`, or an embedded
file; renamed files count under both names; `go.mod`, `go.sum`, `Makefile`, `cross-platform-build-pr.yml` and the filter script
always trigger. Closure tests that read another package's source text (for example `cmd/cfg/cmd/webauthn_test.go`) are not
triggers: the result does not depend on the OS, and the validator's `make test` runs those tests on Linux on every PR
(`cmd/steward` in `test-go-group-heavy-providers`, `cmd/cfg` and `cmd/cfg/cmd` in `test-go-group-rest`).

The filter **fails closed**, because macOS does not run in the merge queue: a `go list` error or empty package list, an
empty or unreadable file list, an unlistable rename set, any `code=true` classification defect, or any unexpected error
yields `macos=true` (with a `::warning::`); `macos=false` is emitted only when the filter ran to completion and found no
closure file. `build-gate-pr-stub` accepts a `skipped` macOS leg only through `scripts/macos-gate-rule.sh`: `changes` must have
concluded `success` and its `macos` output must be exactly `false`; an empty or unexpected output, a `changes` failure, or a
leg `failure`/`cancelled` fails the gate. `test_macos_gate_rule` and `test_macos_pr_filter` in `scripts/test-scripts.sh` (run
by `make test` in the validator) run both scripts against the real repository.

A skipped macOS leg would also skip the darwin test build of closure-reachable controller code, so the validator's
`make test-macos-compile` compiles and links every macOS-shipped test binary for `darwin/arm64` without running it, on every
PR.

**Windows legs run only when the PR touches that leg's closure (PR side, current state, CI trim 2026-12-04, founder decision
F1 = A).** `changes` emits one output per Windows leg (`win_api`, `win_controller`, `win_steward`, `win_cmd`, `win_cmd_steward`
for the four `cmd/steward` shards, `win_rest`) from `scripts/windows-pr-filter.sh`, and each leg runs only when its output is
`true`. A leg's test packages come from its own `make test-go-group-windows-*` target with `CFGMS_TEST_GROUP_LIST_ONLY=1` and
`GOOS=windows`, so the filter cannot drift from what the leg runs; its closure is every in-module package of
`GOOS=windows go list -deps -test` of those packages, with each package's directory, `testdata/` tree and embedded files, as
for macOS. A leg also runs on its extra paths (for example `scripts/cmd-steward-shard-budget.sh` for the `cmd/steward` shards,
`examples/ci-runners/` for `windows-rest`) and, on any `.go` change, when it holds a `GOOS=windows` test that scans the
repository's Go source (the smoke rule: the import graph cannot see those reads). The marker is the addendum's repo-root names
plus the relative-path reads a grep of every `GOOS=windows` test file found (`filepath.Join("..", ...)`, `"../../../docs/..."`,
`os.ReadFile("../...")` and the like). Every test package with the marker is classified in the script as a scanner or as reviewed
(its reads are covered by the closure or by a per-leg extra path, a temporary directory, or an untracked file); an unclassified
one counts as a scanner. `go.mod`, `go.sum`, `Makefile`,
`cross-platform-build-pr.yml`, `scripts/go-fetch-retry.sh` and the filter run every leg. The filter fails closed like the
macOS one: any defect gives `true` for every leg. `build-gate-pr-stub` judges each Windows leg with
`scripts/macos-gate-rule.sh` and that leg's output. A daily `schedule` (and `workflow_dispatch`) runs all nine legs, and the three live launcher jobs below, with no
filter on the default branch, to catch flakes and graph misses. Those runs post no `Build Gate` check (`build-gate-pr-stub`
is skipped there, and a job skipped by its `if:` posts the raw `${{ ... }}` text of its name expression, not the evaluated
name, measured on PR #6774), because a skipped required check name on the develop head would count for
a develop -> main pull request with the same head SHA, and a failed one would read as not green to the test cell. A failed scheduled run shows only on its Actions run page: nothing notifies anyone of it yet (follow-up). `test_windows_pr_filter` and `test_build_gate_windows_legs` in
`scripts/test-scripts.sh` cover the filter and the wiring.

**Live root-to-owner job (PR side, current state, Issue #6464).** The eight macOS legs run as the non-root runner user, so the
`package` module's switch from root to the Homebrew prefix owner (Issue #6459) never executes in them. The separate job
`macos-brew-live` is not a unit-test leg and is not part of the count of eight. It runs on `macos-latest` under the same
trigger (`changes.outputs.macos == 'true'`). It builds the test binary as the runner user (`go test -c -tags brewlive`, so the
Go module and build caches stay runner-owned) and then runs only that binary under `sudo`, restricted with `-test.run` to
`TestBrewLiveRunsAsPrefixOwner` in `features/modules/stdlib/package/brew_live_darwin_test.go`. Started as root, the test uses the
real provider from `newHomebrewManager()` to install, list and remove the `hello` formula, then asserts the keg directory and every
entry under it belong to the owner of the Homebrew repository directory and not to root. It fails rather than skips when it is
not root, when `brew` is missing at its fixed path, or when `hello` is already installed. The `brewlive` build tag keeps the file
out of `golangci-lint` and `make test-macos-compile`. `build-gate-pr-stub` judges the job with its own
`scripts/macos-gate-rule.sh` call (same skip rule as the legs), and `test_build_gate_requires_macos_brew_live` in
`scripts/test-scripts.sh` asserts the wiring.

**Live launcher guard jobs (PR side, current state, Epic #6896).** The launcher guard's real-mechanism tests in
`features/steward/launcherupdate` start, enable and restart real system services, which needs root or an elevated token,
so the Linux and macOS unit legs skip them. Three further jobs, none a unit-test leg, run them on every OS:
`linux-launcher-guard-live` on `ubuntu-latest` (runs `^TestRealSystemd`, real
systemd), `macos-launcher-guard-live` on `macos-latest` (runs `^TestRealLaunchd`,
real launchd) and `windows-launcher-guard-live` on `windows-latest` (runs
`^TestRealWindows`, the real Service Control Manager and Task Scheduler). All three have the same trigger,
`changes.outputs.live_launcher == 'true'`: they run on the daily `schedule`, on a manual `workflow_dispatch`, and on a pull
request that changes launcher or install code. `scripts/live-launcher-pr-filter.sh` decides that for a pull request from an
explicit list of paths, not from the Go package closure (the rollout tests build `features/controller/api`, whose closure is
nearly the whole controller). The list names the launcher update code (`features/steward/launcherupdate/`,
`features/steward/detachedjob/`), the launcher program
(`cmd/cfgms-steward-launcher/`), the steward install code (`cmd/steward/service/` and the launcher guard and registration-token
files of `cmd/steward/`), the full removal (`features/steward/removal/`, `cmd/steward/full_removal*`), the launcher and upgrade files of `features/steward/client/` and `features/controller/api/`, the
launcher declaration files of `features/controller/service/` and `pkg/config/`, `pkg/modules/trust/launcher.go`, the floor release
inputs (`scripts/compat/build-tag-steward.sh`, `test/compat/steward-support.yaml`), the PR workflow, the filter and
`scripts/macos-gate-rule.sh`; the script holds the exact entries. `go.mod` and `go.sum` are not in it: the daily run covers a
dependency change. The filter fails closed like the others: it prints `false` only when it ran to completion on the full file list
(renamed files' old names included) and no file matched; any defect, and any list entry that matches nothing in the checkout, gives
`true`. Each job has `permissions: contents: read`;
the Linux job has `timeout-minutes: 90` (its second and third test steps, below), the macOS job 50 and the Windows job 60, because of their second test step (below). Each builds the test binary as the runner user (`go test -c`, so the Go caches stay
runner-owned) and runs only that binary, restricted with `-test.run` to its pattern, from the package directory because the
tests `go build` their helper programs from `./testdata`: under `sudo` on Linux and macOS, directly on Windows, where the
hosted runner is already elevated. All three set `CFGMS_REQUIRE_REAL_MECHANISM=1`, which turns a skip of a real-mechanism
test (no root or elevation, no systemd as PID 1) into a failure, so a job cannot pass on skipped tests. The
`windows-steward` unit leg also runs the Windows tests (the runner is elevated) when its own closure changes; the dedicated
job runs them whenever `live_launcher` is `true`.
All three jobs then run `TestLiveStewardLauncherRollout` (`features/controller/api`): it builds that package's test
binary as the runner user and runs it from the package directory (on Linux and macOS as root, on Windows directly), after warming the
build cache by building `./cmd/steward` and `./cmd/cfgms-steward-launcher` with the test step's environment and `-trimpath`, with
`CFGMS_LIVE_STEWARD_INSTALL=1`, restricted to `^TestLiveStewardLauncherRollout$` with `-test.timeout 25m`. The test builds the real steward (the test publisher key
baked in with the release build's `-ldflags -X`) and launchers, installs the steward with its own `install` command as the
production service (`cfgms-steward.service` on Linux, the `com.cfgms.steward` LaunchDaemon on macOS, the `CFGMSSteward` service on Windows) at the production paths, registers it with a controller in the test process, rolls out a
new launcher (committed) and one that cannot start (rolled back to the previous launcher), then calls the launcher rollback route
to make the steward run the older installed launcher again (committed), and asserts the fixed path bytes,
the guard's result and the reports the controller receives. Last it runs `cfgms-steward uninstall --purge --all` twice from the
install bundle and asserts that no service, guard, `cfgms` account (Linux) or CFGMS-named path, to a depth of four below the system folders it looks in, is left that was
not there before the install. Without `CFGMS_LIVE_STEWARD_INSTALL=1` it skips, so it never
installs the production service in a unit leg; with it, it fails without root or when a steward install exists. Its cleanup
uninstalls with `--purge` and removes what is left at the production paths.
The rollout tests also start from the support floor release's launcher (`floor:` in `test/compat/steward-support.yaml`):
each job fetches the floor tag and builds that launcher as the runner user (Linux and macOS with
`scripts/compat/build-tag-steward.sh`, Windows from a `git archive` of the tag), passing it to the test run as
`CFGMS_FLOOR_LAUNCHER`. The `windows-steward` leg builds the floor launcher the same way before its test step. Without
`CFGMS_FLOOR_LAUNCHER` the tests build it from a local floor tag.
The Linux job then runs `TestLiveFloorStewardFirstLauncherRollout` (`features/controller/api`, a Linux-only test file) as
root with `CFGMS_LIVE_STEWARD_INSTALL=1`, restricted to `^TestLiveFloorStewardFirstLauncherRollout$` with
`-test.timeout 30m`. The runner user extracts the floor tag's tree with `git archive` into `$RUNNER_TEMP/floor-src`
(passed as `CFGMS_FLOOR_SRC`), and the warm step builds the floor release from it as root. The test builds the floor
steward and launcher from that tree with `scripts/compat/build-tag-steward.sh --source-dir` (the tag's own recipe, the
test publisher key baked in), installs the floor steward with its own `install --regtoken` (its launcher, its
`cfgms-steward.service` with the token in the launcher's `--child-args`), declares a launcher (the floor steward places
nothing), upgrades the steward to the current build through `POST /api/v1/stewards/upgrade` (the upgrade record commits and
the same steward reports the new version under the floor launcher), and waits for the current steward to place the declared
launcher, the guard to commit it and the controller to receive launcher v1.5.0 with change state committed. It then asserts
the token is gone from the unit file and from the argv of the service's main process (which runs the new launcher's
bytes), replaced by the placeholder `legacy-token-removed`, and that the steward the launcher started is given no
`--regtoken`. It registers the token with `::add-mask::` and prints `***` for it in its diagnostics. With
`CFGMS_LIVE_STEWARD_INSTALL=1` and no `CFGMS_FLOOR_SRC` it fails. Its cleanup uninstalls with the current steward's
`uninstall --purge` and removes what the floor install left at the production paths.
`build-gate-pr-stub` judges each job with its own
`scripts/macos-gate-rule.sh` call with `$LIVE_LAUNCHER_CHANGES` (the labels are `Linux`, `Windows` and the default `macOS`), never
in the unit-leg loop. A skipped job passes only when `changes` succeeded and the output is exactly `false`; a failed or cancelled
job fails the gate. `test_live_launcher_pr_filter` and `test_build_gate_live_launcher_jobs` in `scripts/test-scripts.sh` cover the
filter and the wiring.

**Queue Linux native build (current state).** `cross-platform-build.yml` runs one `native-builds` job, `Native Build (Linux)`,
on `merge_group` and `workflow_dispatch`: `make build` against the merge commit, and no unit group. All four groups
(api, controller-core, heavy-providers, rest) run on every pull request in the validator's `make test` with the same make
targets and flags, but on the PR head only. The CI trim (2026-12-04, plan Q3, founder plan A) dropped the api and controller-core rerun on
the merge commit, and that is a real loss of coverage, accepted for its cost: a test that passes on its PR and fails only in
combination with what merged ahead of it now lands. Queue run 44442929275 caught
`TestWorkflowExecute_EditedVersionNeedsPublishingAgain` that way. The same trim removed the three `TestE2EScenarios`
scenarios from `Controller Integration Tests (Linux)` (`production-gates.yml`); the PR still runs every scenario, so that too
is lost only on the merge commit. `build-gate` `needs:` both
`native-builds` and `postgres-integration` and fails unless native is `success`; since CI trim phase 1b a `skipped` Postgres
leg passes when the queue path filter printed `postgres=false` (see [Current state](#current-state-queue-stubs-and-path-gates-ci-trim-phase-1b-2026-12-05)). `scripts/test-scripts.sh`
(`test_queue_native_build_runs_only_shard_1_content`) asserts all three properties. The Linux row in the table above measures
the former two-shard layout.

### `security-scan.yml`

Queries per event, n=50 run-level each; job-level timing sampled at n=15 (PR/queue) or n=10 (push) of those 50 due to volume. PR: `2026-09-17T04:45:33Z`→`2026-09-18T21:22:01Z`. Queue: `2026-09-16T11:39:16Z`→`2026-09-18T20:50:15Z`. Push (main/tags): 44 total runs exist (fewer than 50 requested — exhausted); only 2 fall inside the last 90 days.

| Job | Trigger | Runner | Required | n (sampled) | Median | P90 |
|---|---|---|---|---|---|---|
| `source-security-contract` | both real | ubuntu-latest | not itself required (feeds `security-validation`) | 15/15 | PR 107s/1.78m; queue 106s/1.77m | PR 110s; queue 109s |
| `trivy-scan-pr-stub` (removed in CI trim phase 1b; `trivy-scan-gate` posts the context) | PR (posts `trivy-scan`) | ubuntu-latest | stub for ✅ below | 15 | 4s | 5s |
| `trivy-scan` | **queue real** (also push-main, tags) | ubuntu-latest | ✅ `trivy-scan` | 15 | 26s / 0.43m | 31s / 0.52m |
| `nancy-scan` | **PR real** (confirmed running, not credential-skipping — see AC3) | ubuntu-latest | advisory | 15 | 25s | 30s |
| `gosec-scan` | **PR real** | ubuntu-latest | advisory | 15 | 239s / 3.98m | 260s / 4.33m |
| `staticcheck-scan` | **PR real** | ubuntu-latest | advisory | 15 | 185s / 3.08m | 198s / 3.30m |
| `security-validation` | both real (aggregate, `needs` all 5 scanners) | ubuntu-latest | advisory (per CLAUDE.md) | 15/15 | PR 18s; queue 17s | PR 22s; queue 20s |
| `production-gate` | push-main/tags only | ubuntu-latest | not required | 10 | 3s (7 success, 2 skipped, 1 failure) | 4s |
| `security-summary` | both | ubuntu-latest | not required | 15/15 | 3s | 4s |

### `docker-security.yml`, `license-check.yml`, `dependency-pin-check.yml`

Path-filtered PR-only workflows. Contrary to this story's own scope-note assumption
("rarely triggers"), measured data shows all three fill a full 50-run page within 34-40
days — the path filters match often in practice (Dockerfile/go.mod/go.sum churn is common).

| Job | Trigger | Runner | Required | n (of 50) | Median | P90 |
|---|---|---|---|---|---|---|
| `scan-controller` (`docker-security.yml`) | PR real, path-gated | ubuntu-latest | not required | 15 | 158s / 2.63m | 204s / 3.40m |
| `scan-steward` (`docker-security.yml`) | PR real, path-gated | ubuntu-latest | not required | 14 | 139s / 2.32m | 181s / 3.02m |
| `Check Dependency Licenses` (`license-check.yml`) | PR real, path-gated | ubuntu-latest | not required | 15 | 55s / 0.92m | 64s / 1.07m |
| `Compromised Version Denylist` (`dependency-pin-check.yml`) | PR real, path-gated (+ schedule) | ubuntu-latest | not required | 15 of 47 | 7s | 8s |
| `Weekly Dependency CVE Scan` / `Check Pinned Tool Versions` | **schedule only** | ubuntu-latest | not required | 3/3 (full population) | 23-27s / 13-19s | — |

### `codeql-analysis.yml` / `codeql-stub.yml`

**Current state (CI trim, founder decision 2026-12-02):** the real analysis runs on pull requests (path-filtered), on a daily
schedule on develop and on pushes to main. On `merge_group` the `analyze` job does not run and the `CodeQL` job posts the
required context as a stub. The measurements below are from when the queue ran the real analysis.

Query per side, n=50 run-level, n=20 job-level sample. PR (path-filtered to Go/module-graph/`.github/codeql/**`/`web/**`): `2026-09-09T14:15:34Z`→`2026-09-18T20:22:21Z` (spans 9.24 days — this workflow fires less often than the daily-active ones below). Queue (unfiltered): `2026-09-16T14:09:48Z`→`2026-09-18T21:38:23Z`.

| Job | Trigger | Runner | Required | n | Median | P90 |
|---|---|---|---|---|---|---|
| `analyze` (go) | both real | ubuntu-latest | ✅ `CodeQL` (via `codeql-summary`) | PR 20; queue 19* | PR 341s/5.68m; queue 359s/5.98m | PR 359s/5.98m; queue 374s/6.23m |
| `analyze` (javascript-typescript) | both real | ubuntu-latest | ✅ `CodeQL` | PR 20; queue 20 | PR 87s/1.45m; queue 92s/1.53m | PR 92s; queue 94s |
| `codeql-summary` | both real | ubuntu-latest | ✅ `CodeQL` (posts context) | 20/19* | ~3s both sides | ~4s |
| `CodeQL` (`codeql-stub.yml`) | PR only, `paths-ignore` complement | ubuntu-latest | stub for ✅ above | 20 | ~3s | ~5s |

\* one queue-side sample run was `in_progress` at pull time, excluded (n=19).

**Matrix note:** the YAML's own comment lists 7 CodeQL-supported languages
(`cpp, csharp, go, java, javascript-typescript, python, ruby`); the actual
`strategy.matrix.language` only runs `go` and `javascript-typescript` — the comment is stale.

**Stub-vs-real split** (matched 9.24-day window, `codeql-stub.yml` pulled at `--limit 200` and filtered to the same window as the `analyze` PR sample): stub ≈124 runs, real ≈50 runs (~71%/29%). Not a clean partition — `paths`/`paths-ignore` both fire on a PR touching files in both sets, the same double-fire mechanism CLAUDE.md documents for `Build Gate`.

### `golangci-lint.yml`, `lint-log-injection.yml`, `zizmor.yml`, `frontend-ci.yml`, `cla-check.yml`, `label-decommission-gate.yml`

n=20 job-level samples per side (of 50 run-level pulls) unless noted. PR window `2026-09-17T04:45-05:06Z`→`2026-09-18T21:22:01Z`; queue window `2026-09-16T14:09:48-49Z`→`2026-09-18T21:38:23Z`.

| Job | Trigger | Runner | Required | Median (PR / queue) | P90 (PR / queue) |
|---|---|---|---|---|---|
| `golangci-lint` (linux leg, `GOOS=linux`) | both, path-gated skip on docs-only PRs | ubuntu-latest | **not in ruleset** despite CLAUDE.md calling it "CI-level blocking" (#3442; promotion is epic #3175, undecided) | 223s/3.72m / 225s/3.75m | 231s/3.85m / 233s/3.88m |
| `golangci-lint` (windows leg, `GOOS=windows` on the same Linux runner) | both | ubuntu-latest | same as above | 236s/3.93m / 236s/3.93m | 244s/4.07m / 243s/4.05m |
| `lint-log-injection` | both, no path filter | ubuntu-latest | not required | 24s / 25s | 26s / 27s |
| `zizmor` | both, no path filter, no stub | ubuntu-latest | ✅ `zizmor` | 24s / 22s | 29s / 26s |
| `frontend-checks` | both, no path filter, no stub | ubuntu-latest | ✅ `frontend-checks` | 8s / 8s **— no `web/**`-touching run fell in either 20-run sample; this is the change-detection short-circuit cost, not a measured full npm cycle** | 10s / 10s |
| `cla-check` | `pull_request_target` + `merge_group` | ubuntu-latest | ✅ `CLA signature check` | 7s / 4s | 8s / 4s |
| `no-pipeline-labels` (`label-decommission-gate.yml`) | PR only | ubuntu-latest | not required | 6s | 8s |

### `fleet-e2e.yml`

Query: `gh run list --workflow fleet-e2e.yml --event merge_group --limit 50 --json ...`, n=50, `2026-09-16T14:09:49Z`→`2026-09-18T21:38:23Z`; job timing over the 49 `success` runs.

| Job | Trigger | Runner | Required | n | Median | P90 |
|---|---|---|---|---|---|---|
| `fleet-e2e-tests` (`make test-e2e-fleet`, `./test/e2e/fleet/...`) | **queue only**, moved off PR by the 2026-07-10 long-pole audit | ubuntu-latest | **not in ruleset** — see the accuracy note below | 49 | 603s / 10.05m | 625s / 10.42m |

**Accuracy note on "still enforced at merge":** `ci-longpole-audit.md`'s original decision text
says moving `fleet-e2e.yml` to `merge_group`-only "retains enforcement" because "a failure is
pipeline-visible and triggers the fix cycle." That is operationally true, but `fleet-e2e-tests`
is **not** in the branch ruleset's required-status-checks list (verified above) — a red
`fleet-e2e-tests` run does not, by itself, block GitHub's merge queue from merging that entry.
Enforcement here means "someone/something is watching," not "the queue mechanically blocks."
Worth stating precisely so a future reader doesn't assume ruleset-level blocking exists where
it doesn't.

### Schedule- or push-only workflows (no PR/queue side)

Per this story's Implementation Notes, these get their actual trigger and available
run-history stats, not a forced 50-run PR/queue figure.

| Workflow | Trigger | Last 5 runs |
|---|---|---|
| `fuzz-nightly.yml` | schedule, daily 02:00 UTC | 5/5 success |
| `dast-scan.yml` | schedule, weekly Sun 03:00 UTC + workflow_dispatch | **5/5 failure** (2025-08-16 through 2026-09-13) — flagged as a candidate follow-up, see [AC8](#ac8-candidate-follow-up-stories) |
| `scorecard.yml` | push-to-develop + weekly schedule | 5/5 success (push side) |
| `release.yml` | push, tags `v*.*.*` | 5/5 failure, all from signed-release runs (2026-05-23–27, and `v0.10.5`, which lacked signing inputs); rewritten as the unsigned checksum-only release (#4732), first tag push pending |
| `develop-sanity.yml` | push-to-develop | 5/5 success |
| `codeql-pack-publish.yml` | push to main/develop, path-gated to `.github/codeql/extensions/**` + workflow_dispatch | 5/5 success, infrequent (weeks apart) |

---

## AC2: Critical path

### PR side

Every PR-side real job lives in a **different workflow file**, and no workflow file has a
cross-file `needs:` — GitHub Actions can't express that. So the wall-clock time to a PR
verdict is the **slowest single real job**, not a sum:

| Job | Median | P90 | Required? |
|---|---|---|---|
| **`unit-tests`** | **13.85m** | **14.98m** | ✅ dominant bottleneck by a wide margin |
| `CodeQL` (`analyze` go + `codeql-summary`) | 5.68m | 5.98m | ✅ |
| `Build Gate` (`cross-compile-check` + stub) | 4.60m | 6.57m | ✅ |
| `gosec-scan` | 3.98m | 4.33m | advisory |
| `golangci-lint` (windows leg) | 3.93m | 4.07m | not required |
| `staticcheck-scan` | 3.08m | 3.30m | advisory |
| `scan-controller` (docker-security, path-gated) | 2.63m | 3.40m | not required |
| `source-security-contract` | 1.78m | 1.83m | feeds advisory |
| `CodeQL` (js/ts leg, same context as above) | 1.45m | 1.53m | ✅ |
| `Check Dependency Licenses` (path-gated) | 0.92m | 1.07m | not required |
| everything else (`nancy-scan`, `lint-log-injection`, `zizmor`, `label-decommission-gate`, `cla-check`, `frontend-checks`, `security-validation`) | ≤0.5m each | ≤0.5m each | mixed |

**PR verdict wall-clock = max(above) = `unit-tests` at 13.85m median / 14.98m p90.** No
`needs:` chain exists on the PR side except `Build Gate`'s (`cross-compile-check` →
`build-gate-pr-stub`, ~4.6-6.6m total), and that chain is nowhere near the `unit-tests`
figure. This is the same conclusion #4151 already reached from its own data; this audit's
independent 50-run pull (§AC1) corroborates it.

### Queue side

Queue-side workflows also run in parallel (same `merge_group` event, separate files), but
**within** three files there are real `needs:` chains:

| Workflow chain | Jobs | Median | P90 | Required context |
|---|---|---|---|---|
| `test-suite.yml` | `unit-tests-mq-stub` → `integration-tests` → `test-summary` | 3.38m | 3.62m | `integration-tests` |
| `production-gates.yml` | `integration-tests-controller` (standalone) | 10.17m | 10.75m | `Controller Integration Tests (Linux)` |
| `production-gates.yml` | `integration-tests-controller` → `comprehensive-e2e-tests` (not required, doesn't delay the context above — it posts at `integration-tests-controller` completion) | 13.00m | 13.77m | — (informational only) |
| `production-gates.yml` | `security-deployment-gate` (standalone) | 0.56m | 0.63m | `security-deployment-gate` |
| `cross-platform-build.yml` | max(`native-builds` 3-way matrix, `integration-tests`) → `build-gate` | **17.66m** | **19.54m** | **`Build Gate`** |
| `security-scan.yml` | `trivy-scan` (standalone, doesn't wait on the other 4 scanners) | 0.43m | 0.52m | `trivy-scan` |
| `codeql-analysis.yml` | `analyze`(go, tallest leg) → `codeql-summary` | 6.00m | 6.25m | `CodeQL` |
| `zizmor.yml` | `zizmor` | 0.37m | 0.43m | `zizmor` |
| `frontend-ci.yml` | `frontend-checks` | 0.13m | 0.17m | `frontend-checks` |
| `cla-check.yml` | `cla-check` (merge_group short-circuit) | 0.07m | 0.07m | `CLA signature check` |

**Queue verdict wall-clock = max(above) = `cross-platform-build.yml`'s `Build Gate` chain
at 17.66m median / 19.54m p90, bottlenecked on `Native Build (Windows)`.** This is the
single most important structural fact in this audit: **the required `Build Gate` context
cannot post until the slowest of the three native-build legs finishes**, and that leg is
Windows at 17.61m median (vs. 12.06m Linux, 14.85m macOS) — see [AC3](#ac3-value-per-job)
for why, and [AC6](#ac6-tier-proposal) for what (not) to do about it.

**Non-required jobs still consuming queue runner-time in parallel** (don't extend the
critical path above, but are real compute cost per queue entry): `fleet-e2e-tests` (10.05m),
`integration-tests-steward` Windows leg (9.70m), `comprehensive-e2e-tests` (2.83m),
`golangci-lint` (~3.9m both legs). A queue entry today runs on the order of 15-20 separate
jobs simultaneously; several 5-20 minutes long regardless of whether they gate the merge.

---

## AC3: Value per job

Method: every `failure` conclusion in each sampled window inspected via
`gh run view <id> --log-failed`, classified **real** (genuine code/test defect) vs.
**flaky/infra** (network, cache race, ref-expiry), then **unique** (no cheaper PR-side check
covers this code path) vs. **redundant** (a cheaper check on the same commit also failed) —
the exact method `ci-longpole-audit.md` established.

| Job | n sampled | Failures | Real | Flaky/infra | Unique | Redundant |
|---|---|---|---|---|---|---|
| `unit-tests` (PR) | 50 | 3 | 3 | 0 | 3 (no other required check caught these specific script-test defects) | 0 |
| `integration-tests` (queue) | 50 | 0 | — | — | — | — |
| `Controller Integration Tests (Linux)` | 50 | 0 | — | — | — | — |
| `Comprehensive E2E Testing` | 50 | 0 | — | — | — | — |
| `Steward Integration Tests` (ubuntu) | 50 | 0 | — | — | — | — |
| `Steward Integration Tests` (windows) | 50 | 2 | 2 | 0 | 2 (Windows-only leg; Linux integration in `test-suite.yml` can't catch it) | 0 |
| `Steward Integration Tests` (macos) | 49 | 0 | — | — | — | — |
| `Native Build (Linux)` | 50 | 0 | — | — | — | — |
| `Native Build (macOS)` | 50 | 0 | — | — | — | — |
| `Native Build (Windows)` | 50 | 8 | 7 | 1 (proxy.golang.org stream reset) | **8/8** (queue-only leg; no PR job runs native Windows tests) | 0 |
| `Integration Tests (Docker)` | 50 | 0 | — | — | — | — |
| `source-security-contract` | 50 (queue) | 1 | 0 | 1 (proxy.golang.org stream reset, cascades to `security-validation`) | n/a (infra) | n/a |
| `trivy-scan` (real) | 15/10 | 0 | — | — | — | — |
| `nancy-scan` / `gosec-scan` / `staticcheck-scan` | 15 each | 0 | — | — | — | — |
| `security-validation` | 50 | 1 | 0 | 1 (cascaded from `source-security-contract`) | n/a | n/a |
| `scan-controller`/`scan-steward` (docker-security) | 50 full pop | 7 | unclear — 5 runs' plain-text log shows trivy completing with no visible CVE table before exit 1; couldn't confirm severity-threshold vs. other cause without the SARIF artifact | 2 confirmed infra (podman socket / registry auth) | needs follow-up | needs follow-up |
| `Check Dependency Licenses` | 50 full pop | 1 | 0 | 1 (job-level `cancelled`, concurrency supersede — run-level API reported "failure", a conclusion-mismatch worth noting as-is) | n/a | n/a |
| `analyze` (CodeQL go/js, queue) | 50 | 2 | 0 | 2 (Go-module cache tar race; merge-queue ref-expiry race — both `JOB_STATUS_CONFIGURATION_ERROR`, not analysis results) | n/a | n/a |
| `lint-log-injection` (PR) | 50 | 2 | 2 | 0 | 2 (only PR-time checker for unsanitized log values) | 0 |
| `golangci-lint`, `zizmor`, `frontend-checks`, `label-decommission-gate`, `cla-check` | 50 each, both sides | 0 | — | — | — | — |
| `fleet-e2e-tests` | 49 | 0 | — | — | — | — |

**Reading the zero-failure rows honestly:** a 0/50 failure rate in this window is not proof
of low value — it can equally mean the check is healthy *and* still catching real defects
that simply didn't recur in this window, or that it has genuinely low unique-catch value (as
`ci-longpole-audit.md` found for `fleet-e2e.yml` in July, at 1/60 unique). This audit's
current fleet-e2e sample (0/49 failures) is *consistent with* that July finding but is not,
on its own, new evidence for either direction — noted rather than over-interpreted.

**All ten real-or-flaky merge-queue failures observed across the two 50-run
`production-gates.yml`/`cross-platform-build.yml` samples were on a `windows-latest` runner**
(8 `Native Build (Windows)`, 2 `Steward Integration Tests (windows-latest)`). Zero on Linux
or macOS legs in either sample.

### The 2026-09-18 queue evictions, matched to run IDs

| # | Run / job | Time (UTC) | Evicted PR | Failed test | Issue |
|---|---|---|---|---|---|
| 1 | 35337524783 / `Native Build (Windows)` | 11:01–11:15 | pr-4138 | `TestHTTPWebhookHandler_SanitizesRemoteAddrAndUserAgentInLogFile` — Windows file-handle leak, `pkg/logging` file provider | **#4145** (closed, fixed by PR #4156 / commit 215f2bc5) |
| 2 | 35377032785 / `Native Build (Windows)` | 17:55–18:14 | pr-4153 | `TestSupervise_RepairsMissingServiceRegistration` — SCM delete-pending race, `cmd/cfgms-steward-launcher` | **#4159** (open) |
| 3 | 35381599352 / `Native Build (Windows)` | 18:44–18:58 | pr-4156 | `TestHAStatus_Leader_IsLeaderTrue` — 5s `require.Eventually` leadership-window miss | **#4160** occurrence 1 (open) |
| 4 | 35387575049 / `Native Build (Windows)` | 19:44–20:00 | pr-4161 | `TestDeploymentModeProgression/Cluster` + `TestSingletonJob_SlowCycleRenewsAcrossTTL_NoDuplicateRun` — same wall-clock-budget flake class as #3 | **#4160** occurrence 2 (open; issue body records this as the same class "widened") |
| 5 | 35389227101 / `Steward Integration Tests (windows-latest)` | 20:02–20:08 | pr-4149 | `TestSyncDNAHandler_FullSync_EmptyAttrsFragmentsPresent_Succeeds`, `features/steward/client` | **no tracking issue found** as of this pull |

All five failed tests are **genuine test-timing/race defects that only manifest under native
Windows execution** — not compile errors. This matters directly for [AC6](#ac6-tier-proposal)'s
Windows question below.

(Issue #4147, the `w32tm` non-admin access-denied defect, is related but was found on a
self-hosted validation host, not in this 50-run `merge_group` sample — it is not one of the
five eviction events.)

---

## AC4: Overlap map

Concrete, evidenced duplication — not every "two things touch Go code" pairing, but places
where the **same package, same test names, or same source tree** is exercised more than once
on the same commit:

1. **`pkg/cert` — tested twice per queue entry.** `unit-tests`'s `make test` runs a plain
   `go test -race -short` over `pkg/...` (no build tag), ~82.3s for this package per #4151's
   measurement. `cross-platform-build.yml`'s `Integration Tests (Docker)` job (queue-only,
   part of the required `Build Gate` chain) separately runs
   `go test -v -race -p 1 -tags=integration -timeout=20m ./pkg/cert/... ./pkg/storage/providers/database/... ./features/controller/run/... ./features/controller/fleet/storage/...`
   — a different build tag and DB dependency, so not a pure duplicate, but the package
   compiles and its non-integration-tagged tests execute in both jobs on the same commit.

2. **`test/integration/transport` — the actual duplicate.** `production-gates.yml`'s
   `Controller Integration Tests (Linux)` job runs
   `go test -v -race -timeout=10m $(go list ./test/integration/... | grep -v "test/integration$" | grep -v "test/integration/ha$")`
   — a broad sweep that includes `test/integration/transport` (only the bare `test/integration`
   and `test/integration/ha` packages are excluded). `cross-platform-build.yml`'s
   `Integration Tests (Docker)` job separately re-runs
   `go test -v -race -timeout=15m ./test/integration/transport/... -run "TestRegistration"`.
   Both jobs are queue-only, both feed a required context (`Controller Integration Tests
   (Linux)` and `Build Gate` respectively), both trigger off the same `merge_group` commit.
   `TestRegistration`-family tests genuinely run twice.

3. **Both-side required checks re-scan unchanged code by construction.** `CodeQL`, `zizmor`,
   `frontend-checks`, and `CLA signature check` each run once at PR-push time and again at
   merge-queue time for the *same diff* (a PR that doesn't change between approval and merge
   entry). Per-PR-lifecycle duplicate cost: CodeQL ≈5.68m + 6.00m ≈ **11.7 min**, `zizmor`
   ≈24s+22s, `frontend-checks` ≈8s+8s, CLA ≈7s+4s. The three cheap ones are justified
   insurance (a rebase could change content cheaply); CodeQL's ~6-minute queue-side repeat is
   the one substantial instance of this pattern — not recommended for removal (see AC6: no
   cheaper check replaces CodeQL's semantic analysis), but worth naming as the largest
   "same thing, twice" cost in the fleet.

4. **`golangci-lint` also runs full-repo lint on both sides** (~3.9m PR + ~3.9m queue ≈
   7.8 min per PR lifecycle) for the same both-sides-by-construction reason. Not required,
   but real duplicate compute.

5. **Not overlap (checked and ruled out):** `fleet-e2e.yml` runs `./test/e2e/fleet/...`
   (a distinct package from `production-gates.yml`'s `test/e2e` root-scenario subset) —
   complementary coverage, not duplication.

---

## AC5: Inside `make test`

Reusing #4151's own measurement (its PR #4155 is open, unmerged, as of this pull — see
[Method](#method)) rather than re-deriving it, per this story's Out of Scope:

| Phase | Wall time | Share | Bound |
|---|---|---|---|
| Go test phase (`go test -race -short -timeout=10m $(go list ./... \| grep -v modules\|integration\|e2e)`) | ~625s | ~74% | **CPU-bound** — the 4-vCPU hosted runner saturates under `-race`; PR #4155 found that re-splitting the same work into more parallel processes *inside* one job made it slower (15m21s), because the contention is real CPU, not idle wall time. Needs more runners/jobs, not more `-p`. |
| — of which `features/controller/api` alone | 322.3s | >half of the Go phase | Same package, 2,009 top-level tests (`go test -list`), no pathological single test (slowest 4.6s, median ~0.13s under `-race`) — slow because of test *count* × per-test SQLite-schema cost (~164ms/test under race amplification), not one hang. |
| — `features/controller/server` | 105.5s | | same profile, smaller |
| — `features/controller/initialization` | 91.7s | | |
| — `pkg/cert` | 82.3s | | |
| — `pkg/controlplane/providers/grpc` | 70.6s | | |
| — `features/steward/client` | 64.7s | | |
| Script phase (`scripts/test-scripts.sh`) | ~218s | ~26% | **Wall-bound** — ~108 sequential `test_*` functions; one of them (`test_claude_pipeline_suites`) loops sequentially over 30 independent `.claude/tooling/scripts/tests/*` suites. Each suite is lightweight and self-contained (own `mktemp -d`), so this is a pure "not parallelized yet" cost, not CPU contention — `nproc`-wide batching (#4155's proposed fix) is the right lever. |
| — of which `test_claude_pipeline_suites`'s slowest suites | `security_review_cli.test.sh` 64s, `pipeline_watch.test.sh` 27s, `investigator_launch.test.sh` 12s, `cycle_manifest.test.sh` 8s, rest ≤2s each | | |

### Coverage gaps found alongside the cost data (not this story's to fix, but relevant to AC5)

- **Four (soon five, with #4154) `.claude/tooling/devcontainer/*_test.sh` suites never run in CI at all**
  (Issue #4163) — they guard the agent-container egress firewall, DNS allowlist, entrypoint,
  and credential delivery, and pass locally but gate nothing in CI today.

---

## AC6: Tier proposal

Every tier assignment below is the **current** state plus the evidence for keeping it there,
except where a change is explicitly proposed (marked **PROPOSED**).

### Every-PR (fast, catches most) — keep as-is

`unit-tests` (dominant real-bug catcher: 3/3 PR failures in-sample were real and unique;
its slowness is #4151's problem, not a tiering problem), `CodeQL` (required; both queue
failures in-sample were infra, zero false negatives observable, no cheaper check performs
semantic analysis), `Build Gate`'s `cross-compile-check` (cheap, catches genuine
cross-compile breaks before the expensive native matrix), `zizmor`, `CLA signature check`,
`frontend-checks` (required, cheap; see gap note under AC1), `lint-log-injection` (2/2
PR failures in-sample were real and unique — no other checker flags unsanitized log values),
`nancy-scan` (confirmed running for real against a live `GUIDE_TOKEN`, not silently skipping),
`license-check` and `dependency-pin-check`'s denylist job (both path-gated, cheap, both
100% success in-sample but that's expected — they guard against rare events), `golangci-lint`
(not required today, but its own file's comment records a **139-finding Windows-only
backlog** cleared before promotion to blocking in #3442 — proven historical divergence value
even though this window shows 0 failures on either `GOOS` leg).

### Queue-only — keep as-is, with one exception argued below

`integration-tests` (`test-suite.yml`), `Controller Integration Tests (Linux)`,
`comprehensive-e2e-tests`, `integration-tests-steward` (all 3 OSes), `native-builds` (all 3
OSes, via `Build Gate`), `Integration Tests (Docker)`, `security-deployment-gate`,
`trivy-scan` (real), `security-validation`, `production-gate`, `fleet-e2e-tests`. Windows
and macOS coverage in particular: `ci-longpole-audit.md`'s original 2026-07 finding (8/10 PR
failures were unique Windows-integration catches no cheaper check can reach) still holds
structurally — this audit's fresh sample finds the same pattern (10/10 real-or-flaky
merge-queue failures were Windows-only, 0 on Linux/macOS).

**The Windows question, answered directly (AC6 requires this explicitly):**
**Do not move the native Windows build+test matrix to PR-side.** The evidence rules this out
on cost *and* on effectiveness:

- **Cost:** `Native Build (Windows)` costs 17.61m median / 19.47m p90 *by itself*. Adding
  that to every PR push (rather than once per queue entry) directly contradicts the 8-minute
  target and the workflow's own design comment ("validated once against the merge commit
  rather than paying for it twice per PR").
- **Effectiveness:** all 8 sampled `Native Build (Windows)` failures and both
  `Steward Integration Tests (windows-latest)` failures are **test-timing/race defects**
  (`TestHAStatus_Leader_IsLeaderTrue`, `TestSingletonJob_SlowCycleRenewsAcrossTTL...`,
  `TestSyncDNAHandler...`, etc.) that only manifest under actual native Windows execution —
  not compile errors. `cross-platform-build-pr.yml`'s existing PR-side `cross-compile-check`
  (`make build-cross-validate`) **already cross-compiles for Windows/macOS/Linux** from a
  Linux runner today; every failure in this audit's sample would have compiled cleanly and
  would not have been caught by any cheaper PR-side check, because catching them requires the
  same native runner and the same wall-clock exposure the queue job already pays for.
- **The real lever already exists and is already in motion:** these are flaky/timing
  *product* defects (lease-timing budgets in `pkg/ha`/`pkg/lease`, an SCM race, a file-handle
  leak), already tracked as bugs — #4145 (closed, fixed), #4159 (open), #4160 (open, two
  occurrences of the same class). Fixing the underlying flakiness reduces evictions; moving
  where the test runs does not.

### Nightly/scheduled — keep as-is

`fuzz-nightly.yml`, `dependency-cve-scan`, `check-tool-versions`, `scorecard.yml`,
`codeql-pack-publish.yml`, `develop-sanity.yml`. `dast-scan.yml` and `release.yml` need
investigation before a tier judgment is possible — see AC8.

### Remove or restructure — **PROPOSED**

- **`cross-feature-tests`, `production-readiness`, `synthetic-monitoring` in
  `test-suite.yml` are configured dead code on every trigger that matters.** They ran 0/50
  times on `pull_request`, 0/50 times on `merge_group`, and the only real executions found
  anywhere in history are 7 `workflow_dispatch` runs (one of which exercised
  `cross-feature-tests`) and 9 push-to-`main` runs, of which **0/9 succeeded** and whose
  matrix leg names (`disaster-recovery`, `monitoring-integration`, `security-audit`) don't
  even match the current file's 2-leg matrix (`load-testing`, `performance-benchmarks`) —
  i.e., the last real, still-relevant signal from these jobs predates a matrix rewrite.
  Removing a trigger path that produces zero current-state signal isn't "removing coverage
  a cheaper check still needs to provide" (this story's stated bar for removal) — there is no
  coverage today to preserve. **Proposed as its own follow-up story** to either wire these to
  something that actually runs (e.g., `push`-to-`main` post-merge smoke, matched to the
  current matrix) or delete the unreachable trigger paths and their stale comments.

---

## AC7: Target and projection

**PR side.** Current PR verdict floor is `unit-tests` at 13.85m median / 14.98m p90 — every
other PR-side job is smaller, so the whole PR-side wall-clock time today tracks `unit-tests`
almost exactly. #4155 (open, unmerged) is the story that owns bringing this down; this audit
does not have its post-fix number. What this audit *can* say: once `unit-tests` drops below
the next-tallest PR-side pole, that pole becomes the new floor. In descending order, those
poles are: **`CodeQL`** (5.68m median / 5.98m p90) and **`Build Gate`'s `cross-compile-check`**
(4.60m median / 6.57m p90), then `gosec-scan` (3.98m) and `golangci-lint` (3.93m).

- **If #4155 lands `unit-tests` under ~6 minutes:** the ≤8-minute PR target is reachable
  **on current infrastructure, no larger runner or added parallelism needed** — the next
  pole (`CodeQL` at ~6m) already clears 8 minutes with room to spare, and nothing else comes
  close.
- **If #4155 lands `unit-tests` anywhere above ~8 minutes:** the target is not reached
  regardless of anything else in this fleet, since `unit-tests` alone would still exceed it.
- This audit takes no position on which outcome #4155 will produce — that is precisely the
  measurement its own AC2 commits to recording.

**Queue side.** No ≤8-minute target is stated for the queue in this story (queue is "the
authoritative gate," not the PR-author-facing verdict). Current required critical path is
**17.66m median / 19.54m p90**, bottlenecked on `Native Build (Windows)`. This audit proposes
no queue-side structural change (the Windows question above concludes "don't move it"), so
the projected queue wall time under this proposal is **unchanged: ~17.66m median / ~19.54m
p90** — any further reduction would mean either speeding up the Windows native-build/test
step itself (a runner-performance or test-parallelism investment, not a tiering change) or
accepting the current figure as the cost of catching genuine Windows-only defects before
`develop`. This audit does not have data to say a runner upgrade would help (no
CPU/memory profiling of the Windows leg was pulled) — that would be a prerequisite
measurement for a future story, not a conclusion this one can draw.

---

## AC8: Candidate follow-up stories

Each item below is a candidate only — no workflow, test, or Makefile change has been made in
this story, and none should be filed as an issue without founder approval per this story's
own scope.

1. **Wire or remove the dead `test-suite.yml` production/synthetic-monitoring trigger paths.**
   Evidence: [AC6](#ac6-tier-proposal) above (0/50 PR, 0/50 queue, 0/9 push-to-main success,
   stale matrix-leg names).
   Files In Scope: `.github/workflows/test-suite.yml`.

2. **Investigate `dast-scan.yml`'s 5-consecutive-run failure streak** (2025-08-16 through
   2026-09-13, weekly). Evidence: [AC1](#ac1-inventory), schedule-only workflows table. No
   log inspection was done in this audit (out of the PR/queue sample scope) — the follow-up
   story's first AC should be root-causing the failure before deciding a fix.
   Files In Scope: `.github/workflows/dast-scan.yml` (investigation may reveal the fix lives
   elsewhere, e.g. the target service being scanned).

3. **Confirm `release.yml`'s current health with a real tag push**, or archive/update it if
   the workflow itself has drifted since 2026-05-27 (the failures found are all from a single
   old window with no subsequent tag push to re-test against). Evidence: AC1 schedule-only
   table.
   Files In Scope: `.github/workflows/release.yml`.

4. **Resolve the 5 unclassified `docker-security.yml` `Scan Controller Image` / `Scan Steward
   Image` failures** (trivy exits 1 with no visible CVE table in the plain-text log — SARIF
   output means the console has no human-readable failure reason). Evidence: [AC3](#ac3-value-per-job).
   Files In Scope: `.github/workflows/docker-security.yml` (add a console-readable
   vulnerability table alongside the SARIF upload, so a future failure is diagnosable from
   the workflow log alone).

5. **Re-measure `frontend-checks`' real cost** against an actual `web/**`-touching PR — the
   20-run samples on both sides only captured the change-detection short-circuit path (~8s),
   not a full install/lint/typecheck/test/build cycle. Evidence: AC1 gap note.
   Files In Scope: none (a measurement task, not a code change — could ride along with the
   next PR that genuinely touches `web/`).

6. **Re-run this audit's `docker-security.yml` / `license-check.yml` / `dependency-pin-check.yml`
   "rarely triggers" assumption correction into their own workflow comments**, since all
   three actually fire on most PRs in this repo today (path filters matching go.mod/go.sum/
   Dockerfile churn far more often than their `paths:` comments imply) — a maintainer reading
   the current comments would under-budget their PR-side cost.
   Files In Scope: `.github/workflows/docker-security.yml`, `.github/workflows/license-check.yml`,
   `.github/workflows/dependency-pin-check.yml` (comment-only correction).

No item above proposes removing a check without naming what still covers its risk, per this
story's constraint — items 1-6 are cleanup/investigation/measurement, not risk removal.

---

*This audit's raw pulls (JSON/JSONL, ~1,170 lines of intermediate markdown) are retained in
`/tmp/ci-audit/` on the machine that ran it, not committed to the repo. Anyone re-verifying a
figure should re-run the literal command shown in that section rather than trust the cached
numbers here — CI timing drifts, and this document is a snapshot dated 2026-09-18.*
