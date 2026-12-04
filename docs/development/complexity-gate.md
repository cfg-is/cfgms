# Complexity Report

`make complexity-report` measures every production Go function in the repository, partitions the population into seven segments from a committed manifest, and writes a versioned machine-readable metric file. The report is report-only: high complexity never fails it. The `check` subcommand (see [Gate rules](#gate-rules)) enforces no-worsening rules against a fresh measurement of the merge-base with `origin/$CFGMS_BASE_BRANCH` (default `develop`; see [The baseline is the merge-base](#the-baseline-is-the-merge-base)). No measurement output is committed.

The in-repo analyzer exists because the per-function Halstead metrics and the exact counting rules below are not available from an off-the-shelf linter, and the measurement must be reproducible from the repository alone with no new module dependency.

## What is measured

Every production function or method with a body, in all build configurations (grep-level view: `//go:build windows` files are measured on Linux). Excluded: `_test.go`, `*.pb.go`, generated files, and the top-level `test/`, `web/` and `scripts/` trees, plus `bin/`, `build/`, `data/`, `node_modules/`, `vendor/`, dot-directories and nested modules. The file walk is exported as `analyzer.WalkProduction` and shared with the duplication gate, so both measure the identical population.

Per function: cyclomatic complexity (CC) and Halstead volume, difficulty and effort. Function literals are folded into their declaring function.

### Counting rules (summary)

CC is 1 plus one for each `if`, `for`, `range`, non-default `case` of a switch or type switch, non-default `select` clause, and each `&&` / `||`. `else`, `default`, the switch statement itself, `defer` and `go` add nothing. `if err != nil { return err }` counts like any other `if`. The authoritative rules are in `scripts/complexity/analyzer`.

A **hotspot** is a function with CC > 10. **Excess** is the sum of `max(CC - 10, 0)` over functions.

## Segments

The manifest (`scripts/complexity/manifest.json`) assigns every function to exactly one of seven segments by repo-relative path prefix.

| Segment | Paths | Covers | Cannot see |
|---------|-------|--------|------------|
| `controller` | `features/controller/` | Controller-private feature logic | Shared packages, steward-side logic, `features-shared` |
| `steward` | `features/steward/` | Steward-private feature logic | Shared packages, controller-side logic, `features-shared` |
| `workflow` | `features/workflow/` | Workflow engine and execution logic | Modules it invokes, shared packages, hosting controller services |
| `modules` | `features/modules/` | Module implementations | Module runtime and packaging in `pkg/`, invoking steward/controller code |
| `pkg` | `pkg/`, `api/` | Shared packages, central providers, non-generated `api/` Go | Feature logic, command wiring, generated protobuf code |
| `cmd` | `cmd/` | Command entry points | The logic the commands call into |
| `features-shared` | `features/config/`, `features/monitoring/`, `features/rbac/`, `features/reports/`, `features/tenant/`, `features/terminal/` | Cross-component feature packages shared by controller and steward | Component-private logic in `features/controller` and `features/steward` |

The seventh segment, `features-shared`, is a product-owner decision beyond the epic's six named segments: without it the six feature directories shared by controller and steward would be unclassified.

`features-shared` names its directories one by one and never uses `features/` or a glob, so a new `features/<dir>` is reported as unclassified by name and a person decides its segment.

### Partition checks

The run exits 1 and sets `status: "fail"` when any function is:

- **unclassified** — in the aggregate but in no segment;
- **claimed twice** — in two segments;
- **foreign** — in a segment but absent from the aggregate;

or when segment function counts or excess do not sum to the aggregate, or two functions share an identity. The loader rejects a manifest with a missing `covers` or `cannot_see`, an unknown or duplicate segment name, empty paths, a bare `features/` prefix, or overlapping prefixes.

A manifest prefix with no measured production function (for example an all-test directory) prints a `WARN` and does not fail the run.

Exit codes: 0 report written and partition clean; 1 partition or duplicate-identity violation; 2 IO or parse error.

## Metric file contract

`-out` (default `bin/complexity/metrics.json`) is written on every run, whether it passes or fails; on an error before measurement completes it is written with `status: "error"` if the directory is writable.

| Field | Meaning |
|-------|---------|
| `schema_version` | Metric-file schema version (1) |
| `base_commit` | `git rev-parse origin/$CFGMS_BASE_BRANCH` (default `develop`) at run time (`-base-commit` overrides) |
| `analyzer_version` | Version of the counting rules |
| `manifest_sha256` | sha256 of the committed `manifest.json` bytes |
| `hotspot_threshold` | 10 |
| `status` | `pass`, `fail` or `error` |
| `form` | `full` or `hotspots` |
| `violations` | Partition and error messages |
| `aggregate`, `segments` | `functions, hotspots, aggregate_excess, mean_cc, p95_volume, p95_effort, over20, over30, over50` |
| `functions` | One object per line: `id, file, line, seg, cc, n1, n2, N1, N2, vol, diff, eff` |

Percentiles use nearest rank: the element at index `ceil(p*n)-1` of the ascending series. The model, writers, reader and `NearestRank` live in `scripts/complexity/metrics` so later tooling can import them.

The per-run metric file is gitignored (`bin/`) and uploaded as a CI artifact, never committed, because a committed per-run file would conflict on every concurrent PR. No measurement data is committed to the repository.

## Gate rules

`go run ./scripts/complexity check -root . -manifest scripts/complexity/manifest.json` (`make complexity-check`) measures the current tree, measures **Previous** (the merge-base tree), and evaluates three rules. The current tree goes through the same measure-and-partition path as `report`; a partition violation is a finding printed as `partition: <violation>`. Previous is measured with the analyzer only, with no partition, because older trees predate the manifest. `-current <file>` replaces the current measurement and exists for tests only.

Rules are pure functions in `scripts/complexity/gate`; they do no IO.

### The baseline is the merge-base

All three rules compare to **Previous**, the tree at the merge-base with the base branch (`origin/$CFGMS_BASE_BRANCH`, default `develop`), measured fresh by the same analyzer on every run. Previous and Current are measured over the same population (the whole tree, same exclusions), so a tree identical to its merge-base produces no findings.

- **Develop is the ratchet.** Develop only receives gate-passing code, so it advances only on passing merges, which is the property a committed ratchet provided.
- **Analyzer changes cannot go stale.** Both sides are re-measured by the running analyzer, so a counting-rule change compares like with like and there is no regeneration procedure.
- **Nothing is committed.** No baseline, inventory or other measurement output lives in the repository.
- **Fail closed.** A shallow clone, an unresolvable base ref or an invalid `CFGMS_BASE_BRANCH` exits 2.

| Rule | Fails when |
|------|-----------|
| 1 aggregate | versus Previous, hotspot count, aggregate excess or P95 Halstead effort (nearest rank) increases. Equal passes. Each metric is its own finding. The P95 effort finding fires when `P95(Current) > max(P95(Previous), P95(Previous restricted to identities also in Current))`; see [Rule 1 P95 comparison](#rule-1-p95-comparison). |
| 2 hotspot growth | an identity in both Previous and current, with Previous CC > 10, has current CC > Previous CC. |
| 3 changed function | a function is **changed** and has CC > 10, unless it reduces an existing hotspot (Previous CC > 10 and current CC < Previous CC). |

A function is **changed** when its file is in the touched set and any of its metrics (CC or any Halstead field) differ between Previous and current. An identity absent from Previous counts as different. Functions in untouched files and functions identical to Previous are never subject to rule 3.

Deleted hotspots fire nothing under rule 2. A **renamed or moved** hotspot is a new identity: rule 2 no longer sees it, and rule 3 applies, so it must be at CC <= 10 or reduce below its Previous CC (it has none, so it must be <= 10).

### Warn-only and neutral metrics

An increase in mean CC or P95 volume prints `WARN: <metric> <base> -> <cur>` and leaves the exit code unchanged. A change in function count affects nothing. Percentiles use nearest rank (see above).

### Failure format

One line per finding on stdout:

```text
<file>:<line>: rule <2|3>: <identity> CC <base> -> <cur>
aggregate: rule 1: <metric> <base> -> <cur>
partition: <violation>
```

`<line>` is the function's line in the current tree. For rule 3, `<base>` is the Previous CC (0 for a new function).

Exit codes: 0 pass (warnings allowed), 1 any finding, 2 IO or git error.

### Merge-base and touched files

The base branch is the `CFGMS_BASE_BRANCH` setting from the environment, default `develop` (the same setting cfgms-tooling passes into the validator container; CI sets it to the repository's default branch, so a release pull request into `main` is still measured against the pipeline's base branch). A value that is not a plain branch name (components of letters, digits and `. _ -` joined by single `/`, at most 100 characters, no `..`, not ending in `.lock` or `.`, not `HEAD`) is refused with exit 2 before any git command runs. The base ref is `origin/<base branch>`, then `<base branch>`; if neither resolves, `check` exits 2. If `git rev-parse --is-shallow-repository` is true, or `git merge-base HEAD <ref>` fails, `check` exits 2 with `history too shallow to compute merge-base; fetch full history (actions/checkout fetch-depth: 0 or git fetch --unshallow)`. A failure to resolve the merge-base is never treated as "no files touched" or "all files touched".

The touched set is `git diff --name-only <merge-base>` (committed, staged and unstaged tracked changes) united with `git ls-files --others --exclude-standard` (untracked files), because the local pre-commit run happens before the commit exists. Paths are repo-root-relative with forward slashes, and are compared to `Function.File` after slash normalisation.

CI event shapes, all needing full history (`fetch-depth: 0`):

- `pull_request`: the checkout is the PR merge commit, so merge-base..HEAD is the PR diff.
- `merge_group`: the checkout is the queue branch tip, with `origin/<default branch>` as its base.

Previous is materialised by `MaterializeRef` in `gittree.go`, which reads `git archive <ref>` with the standard library tar reader into a temporary directory. It never touches the working tree or index.

### Rule 1 P95 comparison

Each P95 is the nearest rank over the ascending `Effort` values of a function set. The sets are Current (all functions), Previous (all functions) and Previous restricted to identities that also exist in Current. The reported `Base` is the `max` of the two Previous P95 values and `Cur` is the Current P95. Deleting functions that exist only in Previous therefore cannot raise Current P95 above the threshold, because a pure deletion leaves Current equal to the restricted set. The threshold is never below `P95(Previous)`, so the comparison is never stricter than comparing the two whole-tree P95 values. A new function or a raised effort lifts Current P95 above the threshold as before.

When either side has no function list, or has `form: hotspots` (a hotspot-only list cannot reproduce a P95), the rule compares the precomputed `Aggregate.P95Effort` values. `hotspots` and `aggregate_excess` always compare `Aggregate`.

A renamed or moved function is a new identity, so it counts as an addition plus a deletion; the threshold makes a pure rename neutral, but a rename combined with other changes is judged as a whole. Deleting low-effort functions raises the threshold, so a later pull request may add functions up to the new P95.

Rule 3 has been replayed against recent merged develop PRs with `make complexity-replay`; the measured result is in [complexity-gate-calibration.md](complexity-gate-calibration.md).

## Limits

Blocking is evaluated per pull request; two pull requests that each pass alone can together raise P95 effort above develop's, and the develop-side run surfaces it.

Phase 2 reduction targets will reference a pinned develop commit SHA, re-measured on demand.

## CI and anti-gaming

### Where the gate runs

- `make test-commit` runs `complexity-check` locally.
- The `complexity-gate` job in `.github/workflows/test-suite.yml` runs `make complexity-check` on every `pull_request` and `merge_group`, with a full-history checkout and no path filter. The `unit-tests` aggregator lists it in `needs:` and checks its result before the docs-only exit, so a docs-only pull request cannot skip it.
- In the merge queue the job runs and posts its own `complexity-gate` context, but blocking is pull-request-side only, through the aggregator. The context is not in the branch ruleset's required checks.

### Baseline

There is no ratchet file to move. Each run re-measures the merge-base with `origin/$CFGMS_BASE_BRANCH` (default `develop`) and compares the working tree against that fresh measurement, so a pull request is judged against its base branch as it stands when the check runs. The checkout therefore needs full history (`fetch-depth: 0`).

### Protected paths

`scripts/complexity/manifest.json`, the counting rules under `scripts/complexity/analyzer/` and the tooling under `scripts/complexity/` are protected against quiet edits by three controls: the CLAUDE.md scope constraints, a `CODEOWNERS` entry for `/scripts/complexity/`, and an acceptance-reviewer rule that lists every changed path there and treats a manifest or analyzer edit as a finding unless the story names it. The `CODEOWNERS` entry adds specificity but no new reviewer, because the default `*` entry already names the same owner.
