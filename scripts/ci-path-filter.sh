#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# ci-path-filter.sh — decide, per suite, whether a change can affect a CI suite
# that is path-gated in the merge queue or on the pull request (CI trim phase
# 1b, founder decision A, 2026-12-05).
#
# Usage:
#   scripts/ci-path-filter.sh --base <sha> --head <sha> [--root <dir>] <suite>...
#   scripts/ci-path-filter.sh --files <changed-files> [--root <dir>] <suite>...
#   scripts/ci-path-filter.sh --print-closure <suite> [--root <dir>]
#   scripts/ci-path-filter.sh --print-markers <suite> [--root <dir>]
#
#   --base/--head  the change is `git diff --name-only --no-renames
#                  <base>...<head>` in <root> (both names of a rename are
#                  listed). In the merge queue: merge_group.base_sha and
#                  merge_group.head_sha; on a pull request:
#                  pull_request.base.sha and pull_request.head.sha.
#   --files        one changed path per line, relative to the module root
#   --root         repository root to evaluate (default: this script's repo)
#
# Suites (output: one `<suite>=true|false` line each, in the order asked):
#   zizmor                  zizmor.yml's audit: any file under .github/
#   deps                    trivy-scan (security-scan.yml) and
#                           security-deployment-gate (production-gates.yml):
#                           dependency manifests, lockfiles and image inputs
#   nancy                   nancy-scan (security-scan.yml): the Go module graph
#   controller_integration  Controller Integration Tests (Linux)
#                           (production-gates.yml)
#   postgres                Postgres Integration Tests (Linux) + the N / N-1
#                           schema-compat check (cross-platform-build.yml)
#   nondocs                 documentation.yml's docs-only stubs: true when any
#                           changed file is outside the documentation set that
#                           cross-platform-build-pr.yml, security-scan.yml and
#                           production-gates.yml paths-ignore (docs/**, root
#                           *.md, .claude/**/*.md, LICENSE, .gitignore,
#                           .editorconfig). A stub posts its context only on
#                           `nondocs=false`; any defect prints true, so the
#                           stub stays silent and the real workflow decides.
#
# Warnings go to stderr as `::warning::` workflow commands; each verdict's
# reason goes to stderr too.
#
# THIS FILTER MUST FAIL CLOSED. A wrongly skipped suite lets a change merge
# without the validation it needs. Any defect — a bad argument, an unreadable
# or empty change list, a failed `git diff`, a `go list` error, an empty
# closure, any unexpected error — prints `true` for EVERY suite asked for.
# `false` is printed for a suite only when the filter ran to completion and no
# rule below matched.
#
# Pattern suites (zizmor, deps, nancy) run when any changed file matches the
# suite's pattern list. The lists are bash `case` globs, where `*` also
# matches `/`.
#
# Closure suites (controller_integration, postgres) run when any rule matches:
#   1. Always: SHARED_ALWAYS below (go.mod, go.sum, the Makefile, every
#      workflow and .github/scripts file, this script and the gate rule
#      scripts, docker-compose files, Dockerfiles, .dockerignore, .env.test*).
#   2. Extras: files the suite reads that are not in a Go package directory
#      (suite_extras below: compose volume sources, helper scripts, files a
#      test reads by relative path).
#   3. Closure: the in-module packages of `go list -deps` of what the suite
#      runs (suite_specs below: the exact package patterns and build tags the
#      workflow uses; test packages with -test). A changed file matches when
#      it is one of a closure package's embedded files, a Go build source
#      (.go, assembly, cgo sources, .syso) in a closure package directory, or
#      any file in — or under the testdata/ tree of — one of the suite's own
#      test packages (tests read files there by relative path).
#   4. Repository readers: a test package of the suite whose test files carry
#      the marker of scripts/windows-pr-filter.sh (a repository-root lookup or
#      a relative read that climbs out of the package) must be classified in
#      suite_reviewed below. An unclassified one makes ANY `.go` change run the
#      suite, with a `::warning::` asking for it to be classified.
#   5. Unknown path: a file that rules 1-4 did not match is looked up by its
#      nearest directory holding a `.go` file (its own directory first).
#      Under one of the suite's own test packages (a subdirectory a test may
#      read by relative path) it runs the suite. Under any other package it
#      does not: a non-test
#      package reaches a file outside its own directory only by embedding it
#      (rule 3), and the binaries run in containers that see only the compose
#      volumes (rule 2). A file deleted from under a closure package still
#      runs it, because the head tree's embed lists cannot show a deleted
#      file. With no Go package above it, the file is known not
#      to matter only under a documentation/tooling area or as a root file
#      listed in IRRELEVANT_* below. Anything else (a new top-level
#      directory, an unlisted root file, an asset under test/ with no Go
#      package above it) runs the suite.
#
# Tests: test_ci_path_filter in scripts/test-scripts.sh (fixtures, fail-closed
# cases and mutations), and test_ci_path_filter_matches_workflows (the
# package patterns here match the workflows' go test lines).

set -uo pipefail

ALL_SUITES=(zizmor deps nancy controller_integration postgres nondocs)

# The documentation set: a pull request whose every file is in it gets no
# cross-platform-build-pr.yml, security-scan.yml or production-gates.yml run
# (their pull_request paths-ignore lists), so documentation.yml stubs those
# contexts. Keep this in step with those three lists.
is_docs_file() {
    local f="$1"
    case "$f" in
        docs/*) return 0 ;;
        LICENSE|.gitignore|.editorconfig) return 0 ;;
    esac
    [[ "$f" != */* && "$f" == *.md ]] && return 0
    [[ "$f" == .claude/* && "$f" == *.md ]] && return 0
    return 1
}

# Pattern suites.
suite_patterns() {
    case "$1" in
        zizmor)
            printf '%s\n' '.github/*' 'scripts/ci-path-filter.sh' 'scripts/ci-gate-rule.sh' \
                'scripts/macos-gate-rule.sh' ;;
        deps)
            # Trivy's vulnerability scanner reads the dependency manifests and
            # lockfiles; its misconfiguration scanner reads the Dockerfiles;
            # the image inputs are the Dockerfiles, their build context
            # ignore file and the mirrored base images. Trivy's own config
            # and ignore files, at any depth, can change what it reports (the
            # Trivy jobs pass an explicit config, so only .trivyignore is
            # read today). The secret scanner reads every file: secret-scan
            # in security-scan.yml runs on every event, unfiltered.
            printf '%s\n' 'go.mod' 'go.sum' '*/go.mod' '*/go.sum' \
                'Cargo.toml' 'Cargo.lock' '*/Cargo.toml' '*/Cargo.lock' \
                'package.json' 'package-lock.json' '*/package.json' '*/package-lock.json' \
                'pnpm-lock.yaml' '*/pnpm-lock.yaml' 'yarn.lock' '*/yarn.lock' \
                'Dockerfile*' '*/Dockerfile*' '.dockerignore' 'docker-compose*' \
                '.github/ci-images.yml' '.github/scripts/install-trivy.sh' \
                'trivy.yaml' '*/trivy.yaml' 'trivy-secret.yaml' '*/trivy-secret.yaml' \
                '.trivyignore' '*/.trivyignore' '.trivyignore.yaml' '*/.trivyignore.yaml' \
                '.github/workflows/security-scan.yml' '.github/workflows/production-gates.yml' \
                'scripts/ci-path-filter.sh' 'scripts/ci-gate-rule.sh' 'scripts/macos-gate-rule.sh' ;;
        nancy)
            # make security-deps: `go list -json -deps ./...` piped to nancy,
            # after scripts/verify-nancy-ignore-scope.sh checks .nancy-ignore.
            printf '%s\n' 'go.mod' 'go.sum' '.nancy-ignore' 'Makefile' \
                'scripts/verify-nancy-ignore-scope.sh' '.github/workflows/security-scan.yml' \
                'scripts/ci-path-filter.sh' 'scripts/ci-gate-rule.sh' 'scripts/macos-gate-rule.sh' ;;
        *) return 1 ;;
    esac
}

is_closure_suite() {
    case "$1" in
        controller_integration|postgres) return 0 ;;
        *) return 1 ;;
    esac
}

# Rule 1 for closure suites (bash case globs).
SHARED_ALWAYS=(
    go.mod go.sum go.work go.work.sum Makefile
    '.github/workflows/*' '.github/scripts/*'
    scripts/ci-path-filter.sh scripts/ci-gate-rule.sh scripts/macos-gate-rule.sh
    scripts/go-fetch-retry.sh
    'docker-compose*' '*/docker-compose*'
    'Dockerfile*' '*/Dockerfile*' .dockerignore
    '.env.test*'
)

# Rule 3: one line per `go list` run, `<kind>|<tags>|<patterns>`. kind `test`
# lists with -test; kind `build` lists the binary for both CGO_ENABLED values
# (the runner builds with cgo, the Dockerfiles without). The patterns are the
# workflows' own; test_ci_path_filter_matches_workflows checks them.
#   controller_integration: production-gates.yml runs
#     go test $(go list ./test/integration/... | grep -v "test/integration$" | grep -v "test/integration/ha$")
#     (CI_TEST_PACKAGES below expands to that list), builds bin/controller
#     (make generate-test-certificates) and, through docker compose, the
#     controller image (GO_BUILD_TAGS cfgms_test_endpoints in
#     docker-compose.test.yml) and the steward image.
#   postgres: cross-platform-build.yml runs
#     go test ./pkg/testing/storage/... ./features/controller/server/...
#     go test -tags=integration ./pkg/cert/... ./pkg/storage/providers/database/... ./features/controller/run/... ./features/controller/fleet/storage/...
#     and scripts/check-schema-compat.sh, which runs the database package
#     suite with -tags=integration (inside the second pattern set).
suite_specs() {
    case "$1" in
        controller_integration)
            echo "test||CI_TEST_PACKAGES"
            echo "build||./cmd/controller ./cmd/steward"
            echo "build|cfgms_test_endpoints|./cmd/controller"
            # Built with `go build` at test time by
            # test/integration/transport/module_distribution_test.go.
            echo "build||./cmd/cfg ./features/steward/execution/testdata/yaml_module" ;;
        postgres)
            echo "test||./pkg/testing/storage/... ./features/controller/server/..."
            echo "test|integration|./pkg/cert/... ./pkg/storage/providers/database/... ./features/controller/run/... ./features/controller/fleet/storage/..." ;;
        *) return 1 ;;
    esac
}

# Rule 2: an entry ending in `/` matches every file under that directory; any
# other entry is a bash case glob.
suite_extras() {
    case "$1" in
        controller_integration)
            # test/integration/: the suite's own fixtures and configs (the
            # standalone config is a compose volume). test/fixtures/,
            # test/sql/, test/timescaledb/, test/module-execution/: compose
            # volume sources. The three scripts: make test-integration-setup,
            # make generate-test-certificates, make test-transport-setup and
            # test/integration/transport/tls_security_test.go run them.
            # cmd/cfg/cmd/: test/integration/controller/health_routes_test.go
            # parses its .go files. .github/ci-images.yml: the mirrored base
            # images the Dockerfiles pull.
            printf '%s\n' test/integration/ test/fixtures/ test/sql/ test/timescaledb/ \
                test/module-execution/ scripts/generate-test-credentials.sh \
                scripts/wait-for-services.sh scripts/generate-invalid-test-certs.sh \
                cmd/cfg/cmd/ .github/ci-images.yml ;;
        postgres)
            # test/sql/ and test/timescaledb/: the Postgres and TimescaleDB
            # init scripts (compose volumes). Any .sql file, wherever it is.
            # The schema-compat check and its self-test, and the two
            # make test-integration-setup scripts. features/controller/server
            # reads ../api/server.go, walks every .go file under
            # features/controller/ (module_trust_wiring_test.go), and reads
            # test/fixtures/ha/ and two docs (signal_doc_test.go).
            printf '%s\n' test/sql/ test/timescaledb/ '*.sql' \
                scripts/check-schema-compat.sh scripts/check-schema-compat_test.sh \
                scripts/generate-test-credentials.sh scripts/wait-for-services.sh \
                features/controller/ test/fixtures/ha/ \
                docs/operations/service-level-signals.md docs/monitoring.md ;;
        *) ;;
    esac
}

# Rule 4: test packages with the repository-read marker that were reviewed.
# Each names what it reads and the rule that covers it.
suite_reviewed() {
    case "$1" in
        controller_integration)
            # test/integration/controller: docker-compose.test.yml and
            #   .env.test (rule 1), cmd/cfg/cmd/ (rule 2).
            # test/integration/transport: scripts/generate-invalid-test-certs.sh
            #   (rule 2); everything else it writes is under t.TempDir().
            printf '%s\n' test/integration/controller test/integration/transport ;;
        postgres)
            # features/controller/server: rule 2 lists everything it reads.
            # pkg/cert: architecture_linux_test.go walks every .go file in the
            #   repository. It has no build tag, so the validator's make test runs it
            #   on every Go change (make test partitions every package); this
            #   suite only reruns it on the merge commit. It is not a trigger.
            printf '%s\n' features/controller/server pkg/cert ;;
        *) ;;
    esac
}

# Rule 4b: test files that run `go build` (exec.Command plus a "build"
# argument) were reviewed: each package they build is a build spec in
# suite_specs. An unreviewed one makes ANY `.go` change run the suite, because
# the filter cannot see what it builds. Paths are test files, not packages, so
# a new builder in a reviewed package is caught too.
suite_builders_reviewed() {
    case "$1" in
        controller_integration)
            # Builds ./cmd/cfg and features/steward/execution/testdata/yaml_module.
            printf '%s\n' test/integration/transport/module_distribution_test.go ;;
        *) ;;
    esac
}
GO_BUILD_MARKER_EXEC='exec\.Command'
GO_BUILD_MARKER_ARG='"build"'

# Rule 5: known not to affect a closure suite (when not matched above).
IRRELEVANT_PREFIXES=(
    docs/ .claude/ web/ examples/ templates/ build/ .devcontainer/ .zap/ scripts/ .github/
)
IRRELEVANT_ROOT_FILES=(
    LICENSE CODEOWNERS .gitignore .gitattributes .gitmodules .editorconfig
    .markdownlint.json .golangci.yml .gosec.json staticcheck.conf .gitleaks.toml
    .secrets.baseline .pre-commit-config.yaml .agent-dispatch.yaml .nancy-ignore
    .trivyignore windows-setup.ps1 buf.gen.yaml buf.yaml .env.local.example
)

# The marker scripts/windows-pr-filter.sh uses for tests that read repository
# files outside their package; read from that script so the two cannot drift.
read_smoke_marker() {
    local line
    line=$(grep -E "^SMOKE_MARKER='" "$root/scripts/windows-pr-filter.sh" 2>/dev/null) || return 1
    line="${line#SMOKE_MARKER=\'}"
    line="${line%\'}"
    [ -n "$line" ] || return 1
    printf '%s' "$line"
}

base_arg=""
head_arg=""
files_arg=""
root_arg=""
mode="filter"
print_suite=""
suites=()

all_true() {
    local s
    for s in "${suites[@]}"; do echo "${s}=true"; done
}

fail_closed() {
    echo "::warning::ci-path-filter: $1 — assuming every requested suite is affected" >&2
    all_true
    exit 0
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --base)  base_arg="${2:-}"; shift 2 || break ;;
        --head)  head_arg="${2:-}"; shift 2 || break ;;
        --files) files_arg="${2:-}"; shift 2 || break ;;
        --root)  root_arg="${2:-}"; shift 2 || break ;;
        --print-closure) mode="print-closure"; print_suite="${2:-}"; shift 2 || break ;;
        --print-markers) mode="print-markers"; print_suite="${2:-}"; shift 2 || break ;;
        --*) suites=("${ALL_SUITES[@]}"); fail_closed "unknown argument '$1'" ;;
        *) suites+=("$1"); shift ;;
    esac
done

if [ "$mode" != "filter" ]; then
    if ! is_closure_suite "$print_suite"; then
        echo "ci-path-filter: '${print_suite}' is not a closure suite (controller_integration, postgres)" >&2
        exit 2
    fi
    suites=("$print_suite")
else
    if [ "${#suites[@]}" -eq 0 ]; then
        suites=("${ALL_SUITES[@]}")
        fail_closed "no suite named"
    fi
    for s in "${suites[@]}"; do
        if ! suite_patterns "$s" >/dev/null 2>&1 && ! is_closure_suite "$s" && [ "$s" != nondocs ]; then
            fail_closed "unknown suite '$s' (valid: ${ALL_SUITES[*]})"
        fi
    done
fi

root="${root_arg:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
[ -d "$root" ] || fail_closed "root '$root' is not a directory"
root=$(cd "$root" && pwd) || fail_closed "cannot enter root"

work=$(mktemp -d) || fail_closed "cannot create a temporary directory"
trap 'rm -rf "$work"' EXIT
# Nothing below reads standard input; a command that tried (a grep handed a
# path that parsed as an option, say) gets end-of-file, never the caller's
# input or a loop's list.
exec < /dev/null

# ---- the change list ------------------------------------------------------
if [ "$mode" = "filter" ]; then
    if [ -n "$files_arg" ]; then
        { [ -z "$base_arg" ] && [ -z "$head_arg" ]; } || fail_closed "--files cannot be combined with --base/--head"
        [ -r "$files_arg" ] || fail_closed "changed-file list '$files_arg' is unreadable"
        cat "$files_arg" > "$work/changed.txt" 2>/dev/null || fail_closed "cannot read '$files_arg'"
    else
        [ -n "$base_arg" ] && [ -n "$head_arg" ] || fail_closed "need --files, or both --base and --head"
        [[ "$base_arg" =~ ^[0-9a-f]{7,64}$ ]] || fail_closed "--base '${base_arg}' is not a commit id"
        [[ "$head_arg" =~ ^[0-9a-f]{7,64}$ ]] || fail_closed "--head '${head_arg}' is not a commit id"
        # -z and core.quotePath=false: names arrive raw and NUL-separated, so a
        # non-ASCII name is not C-quoted into a path that matches nothing.
        git -C "$root" -c core.quotePath=false diff -z --name-only --no-renames "${base_arg}...${head_arg}" \
            > "$work/changed.z" 2> "$work/diff.err" \
            || fail_closed "git diff ${base_arg}...${head_arg} failed: $(head -c 300 "$work/diff.err" | tr '\n' ' ')"
        # The rest of the filter is line-based: a name holding a newline cannot
        # be matched reliably, so it fails closed.
        if [ "$(tr -cd '\n' < "$work/changed.z" | wc -c)" -ne 0 ]; then
            fail_closed "a changed path contains a newline"
        fi
        tr '\0' '\n' < "$work/changed.z" > "$work/changed.txt" || fail_closed "cannot split the changed-file list"
    fi
    sed -i 's/\r$//; s/^\.\///; /^[[:space:]]*$/d' "$work/changed.txt" || fail_closed "cannot normalise the changed-file list"
    [ -s "$work/changed.txt" ] || fail_closed "the changed-file list is empty"
fi

# match_glob <file> <pattern>: bash case glob, or a directory prefix ending in /.
match_glob() {
    local f="$1" p="$2"
    if [[ "$p" == */ ]]; then
        [[ "$f" == "$p"* ]]
        return
    fi
    # shellcheck disable=SC2254 # the pattern is a glob on purpose
    case "$f" in
        $p) return 0 ;;
    esac
    return 1
}

# first_match <list-file>: print the first changed file matching any pattern
# in <list-file>; exit 1 when none does.
first_match() {
    local f p
    while IFS= read -r f <&3; do
        while IFS= read -r p <&4; do
            [ -n "$p" ] || continue
            if match_glob "$f" "$p"; then
                printf '%s' "$f"
                return 0
            fi
        done 4< "$1"
    done 3< "$work/changed.txt"
    return 1
}

# ---- closure suites ---------------------------------------------------------
LIST_FMT='{{if and (not .Standard) .Module}}{{if .Module.Main}}D{{"\t"}}{{.Dir}}{{"\n"}}{{range .EmbedFiles}}F{{"\t"}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}{{range .TestEmbedFiles}}F{{"\t"}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}{{range .XTestEmbedFiles}}F{{"\t"}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}{{end}}{{end}}'
TESTFILES_FMT='{{$d := .Dir}}{{range .TestGoFiles}}{{$d}}{{"\t"}}{{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{$d}}{{"\t"}}{{.}}{{"\n"}}{{end}}'

relativize() {
    awk -F'\t' -v root="$root/" '
        function rel(p) {
            if (index(p, root) == 1) return substr(p, length(root) + 1)
            if (p == substr(root, 1, length(root) - 1)) return "."
            return p
        }
        { print $1 "\t" rel($2) }' "$1" | sort -u
}

ci_test_packages() {
    (cd "$root" && go list ./test/integration/...) > "$work/ci-pkgs.raw" 2> "$work/ci-pkgs.err" || return 1
    grep -v 'test/integration$' "$work/ci-pkgs.raw" | grep -v 'test/integration/ha$' > "$work/ci-pkgs" || return 1
    [ -s "$work/ci-pkgs" ] || return 1
    tr '\n' ' ' < "$work/ci-pkgs"
}

# compute_suite <suite>: writes $work/<suite>.{dirs,files,testpkgs,markers,scanners}.
compute_suite() {
    local suite="$1" base="$work/$1" kind tags pats cgo n=0
    : > "$base.raw"; : > "$base.tf"; : > "$base.testpkgs.abs"
    while IFS='|' read -r kind tags pats; do
        [ -n "$kind" ] || continue
        n=$((n + 1))
        if [ "$pats" = "CI_TEST_PACKAGES" ]; then
            pats=$(ci_test_packages) || fail_closed "go list ./test/integration/... failed or listed no packages: $(head -c 300 "$work/ci-pkgs.err" 2>/dev/null | tr '\n' ' ')"
        fi
        if [ "$kind" = "test" ]; then
            # shellcheck disable=SC2086 # package patterns, one per word
            (cd "$root" && GOOS=linux go list -tags="$tags" -f 'D{{"\t"}}{{.Dir}}' $pats) \
                >> "$base.testpkgs.abs" 2> "$base.err" \
                || fail_closed "go list (tags '${tags}') of $suite test packages failed: $(head -c 300 "$base.err" | tr '\n' ' ')"
            # shellcheck disable=SC2086
            (cd "$root" && GOOS=linux go list -deps -test -tags="$tags" -f "$LIST_FMT" $pats) \
                >> "$base.raw" 2> "$base.err" \
                || fail_closed "go list -deps -test (tags '${tags}') for $suite failed: $(head -c 300 "$base.err" | tr '\n' ' ')"
            # shellcheck disable=SC2086
            (cd "$root" && GOOS=linux go list -tags="$tags" -f "$TESTFILES_FMT" $pats) \
                >> "$base.tf" 2> "$base.err" \
                || fail_closed "go list of $suite test files failed: $(head -c 300 "$base.err" | tr '\n' ' ')"
        else
            for cgo in 0 1; do
                # shellcheck disable=SC2086
                (cd "$root" && GOOS=linux CGO_ENABLED="$cgo" go list -deps -tags="$tags" -f "$LIST_FMT" $pats) \
                    >> "$base.raw" 2> "$base.err" \
                    || fail_closed "go list -deps (tags '${tags}', CGO_ENABLED=${cgo}) for $suite failed: $(head -c 300 "$base.err" | tr '\n' ' ')"
            done
        fi
    done < <(suite_specs "$suite")
    [ "$n" -gt 0 ] || fail_closed "no package spec for $suite"
    relativize "$base.raw" > "$base.rel" || fail_closed "cannot relativize $suite paths"
    awk -F'\t' '$1 == "D" { print $2 }' "$base.rel" | sort -u > "$base.dirs"
    awk -F'\t' '$1 == "F" { print $2 }' "$base.rel" | sort -u > "$base.files"
    [ -s "$base.dirs" ] || fail_closed "the $suite closure has no package directories"
    relativize "$base.testpkgs.abs" | awk -F'\t' '{ print $2 }' | sort -u > "$base.testpkgs" \
        || fail_closed "cannot relativize $suite test packages"
    [ -s "$base.testpkgs" ] || fail_closed "the $suite has no test packages"

    # Rule 4.
    local marker dir file pkg
    marker=$(read_smoke_marker) || fail_closed "cannot read SMOKE_MARKER from scripts/windows-pr-filter.sh"
    : > "$base.tfpaths"
    while IFS=$'\t' read -r dir file; do
        [ -n "$dir" ] || continue
        [ -r "$dir/$file" ] || fail_closed "cannot read test file $dir/$file"
        printf '%s\0' "$dir/$file" >> "$base.tfpaths"
    done < "$base.tf"
    # One grep per batch of files, not per file. grep exits 1 when no file
    # in a batch matches; only 2 (an error) fails, and xargs then exits 123.
    # shellcheck disable=SC2016 # $0 and $@ belong to the inner sh
    local grep_l='grep -l "$@"; [ "$?" -le 1 ]'
    xargs -0 -r sh -c "$grep_l" grep -E -e "$marker" -- < "$base.tfpaths" > "$base.marked" \
        || fail_closed "cannot scan the $suite test files for repository reads"
    sed 's#/[^/]*$##; s#^#D\t#' "$base.marked" > "$base.markers.abs"
    xargs -0 -r sh -c "$grep_l" grep -E -e "$GO_BUILD_MARKER_EXEC" -- < "$base.tfpaths" > "$base.exec" \
        || fail_closed "cannot scan the $suite test files for go build"
    tr '\n' '\0' < "$base.exec" | xargs -0 -r sh -c "$grep_l" grep -F -e "$GO_BUILD_MARKER_ARG" -- > "$base.built" \
        || fail_closed "cannot scan the $suite test files for go build"
    sed 's#^#F\t#' "$base.built" > "$base.builders.abs"
    relativize "$base.markers.abs" | awk -F'\t' '{ print $2 }' | sort -u > "$base.markers" \
        || fail_closed "cannot relativize $suite marker packages"
    suite_reviewed "$suite" | sort -u > "$base.reviewed"
    : > "$base.scanners"
    while IFS= read -r pkg; do
        [ -n "$pkg" ] || continue
        if ! grep -qxF -- "$pkg" "$base.reviewed"; then
            echo "::warning::ci-path-filter: $pkg ($suite) has a test that reads repository files and is not classified in suite_reviewed — any .go change runs $suite" >&2
            printf '%s\n' "$pkg" >> "$base.scanners"
        fi
    done < "$base.markers"
    # Rule 4b.
    relativize "$base.builders.abs" | awk -F'\t' '{ print $2 }' | sort -u > "$base.builders" \
        || fail_closed "cannot relativize $suite go-build test files"
    suite_builders_reviewed "$suite" | sort -u > "$base.builders.reviewed"
    while IFS= read -r file; do
        [ -n "$file" ] || continue
        if ! grep -qxF -- "$file" "$base.builders.reviewed"; then
            echo "::warning::ci-path-filter: $file ($suite) runs go build and is not classified in suite_builders_reviewed — any .go change runs $suite" >&2
            printf '%s\n' "$file" >> "$base.scanners"
        fi
    done < "$base.builders"
}

case "$mode" in
    print-closure) compute_suite "$print_suite"; cat "$work/$print_suite.dirs"; exit 0 ;;
    print-markers) compute_suite "$print_suite"; cat "$work/$print_suite.markers" "$work/$print_suite.builders"; exit 0 ;;
esac

# Directories holding a .go file in the evaluated tree (rule 5).
go_dirs_ready=false
ensure_go_dirs() {
    [ "$go_dirs_ready" = true ] && return 0
    (cd "$root" && find . \( -name .git -o -name node_modules \) -prune -o -type f -name '*.go' -print) \
        > "$work/gofiles.raw" 2> "$work/gofiles.err" || return 1
    sed 's#^\./##; s#/[^/]*$##' "$work/gofiles.raw" | sort -u > "$work/godirs" || return 1
    [ -s "$work/godirs" ] || return 1
    go_dirs_ready=true
}

# match_closure <suite>: exit 0 and print the reason when the suite must run,
# exit 1 when no rule matched, anything else is a defect.
match_closure() {
    local suite="$1" base="$work/$1" hit
    printf '%s\n' "${SHARED_ALWAYS[@]}" > "$base.always"
    if hit=$(first_match "$base.always"); then
        echo "a shared file changed: $hit"; return 0
    fi
    suite_extras "$suite" > "$base.extra"
    if hit=$(first_match "$base.extra"); then
        echo "a file the suite reads changed: $hit"; return 0
    fi
    local st=0
    hit=$(awk -v dirs="$base.dirs" -v files="$base.files" -v tests="$base.testpkgs" '
        function load(path, set,   line) {
            while ((getline line < path) > 0) set[line] = 1
            close(path)
        }
        BEGIN { load(dirs, D); load(files, F); load(tests, T) }
        {
            f = $0
            if (f in F) { print f; found = 1; exit 0 }
            d = f
            if (index(d, "/") == 0) d = "."; else sub(/\/[^\/]*$/, "", d)
            if (d in T) { print f; found = 1; exit 0 }
            if ((d in D) && f ~ /\.(go|s|S|c|h|cc|cpp|cxx|hh|hpp|hxx|m|f|F|for|f90|syso|swig|swigcxx)$/) { print f; found = 1; exit 0 }
            p = f
            while (index(p, "/") > 0) {
                sub(/\/[^\/]*$/, "", p)
                n = split(p, parts, "/")
                if (parts[n] == "testdata") {
                    q = p; sub(/\/?testdata$/, "", q)
                    if (q == "") q = "."
                    if (q in T) { print f; found = 1; exit 0 }
                }
            }
        }
        END { exit (found ? 0 : 1) }
    ' "$work/changed.txt") || st=$?
    case "$st" in
        0) echo "a closure package changed: $hit"; return 0 ;;
        1) ;;
        *) return 2 ;;
    esac
    if [ -s "$base.scanners" ] && grep -qE '\.go$' "$work/changed.txt"; then
        echo "a .go file changed and an unclassified repository reader is in the suite ($(head -3 "$base.scanners" | tr '\n' ' '))"
        return 0
    fi
    # Rule 5: every remaining file must be known not to matter.
    ensure_go_dirs || return 2
    local f d known pfx rf
    # Changed paths come from the pull request: read them on fd 3 so nothing
    # in the body can consume the list, and pass them after `--` so a path
    # starting with `-` is never an option.
    while IFS= read -r f <&3; do
        known=false
        d="$f"
        while [[ "$d" == */* ]]; do
            d="${d%/*}"
            if grep -qxF -- "$d" "$work/godirs"; then
                if grep -qxF -- "$d" "$base.testpkgs"; then
                    echo "a file under test package $d changed: $f"; return 0
                fi
                # A deleted file is not in the head tree's embed lists, so
                # rule 3 cannot see it leave an embedded directory.
                if grep -qxF -- "$d" "$base.dirs" && [ ! -e "$root/$f" ]; then
                    echo "a file under closure package $d was deleted: $f"; return 0
                fi
                known=true
                break
            fi
        done
        if [ "$known" = false ]; then
            for pfx in "${IRRELEVANT_PREFIXES[@]}"; do
                [[ "$f" == "$pfx"* ]] && { known=true; break; }
            done
        fi
        if [ "$known" = false ] && [[ "$f" != */* ]]; then
            [[ "$f" == *.md ]] && known=true
            for rf in "${IRRELEVANT_ROOT_FILES[@]}"; do
                [ "$f" = "$rf" ] && { known=true; break; }
            done
        fi
        if [ "$known" = false ]; then
            echo "an unclassified path changed: $f"; return 0
        fi
    done 3< "$work/changed.txt"
    return 1
}

declare -A verdict=()
for s in "${suites[@]}"; do
    [ -n "${verdict[$s]:-}" ] && continue
    status=0
    if is_closure_suite "$s"; then
        compute_suite "$s"
        why=$(match_closure "$s") || status=$?
    elif [ "$s" = nondocs ]; then
        status=1
        while IFS= read -r f <&3; do
            if ! is_docs_file "$f"; then
                status=0; why="a file outside the documentation set changed: $f"; break
            fi
        done 3< "$work/changed.txt"
    else
        suite_patterns "$s" > "$work/$s.patterns" || fail_closed "no patterns for $s"
        why=$(first_match "$work/$s.patterns") || status=$?
        [ "$status" -eq 0 ] && why="an input changed: $why"
    fi
    case "$status" in
        # The matched name comes from the change; squeeze `::` so it cannot
        # read as a workflow command.
        0) verdict[$s]=true;  echo "$s runs: $(printf '%s' "$why" | tr -s ':' | tr -d '\r')" >&2 ;;
        1) verdict[$s]=false; echo "$s skipped: no changed file matches its rules" >&2 ;;
        *) fail_closed "matching the changed files for $s failed (exit ${status})" ;;
    esac
done

for s in "${suites[@]}"; do
    echo "${s}=${verdict[$s]}"
done
