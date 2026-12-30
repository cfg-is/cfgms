#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# windows-pr-filter.sh — decide, per leg, whether a pull request can affect the
# native Windows unit-test legs of cross-platform-build-pr.yml (CI trim,
# founder decision F1 = A, 2026-12-02).
#
# Usage:
#   scripts/windows-pr-filter.sh --files <changed-files> [--renamed <old-names>] [--root <module-dir>]
#   scripts/windows-pr-filter.sh --print-packages <leg> [--root <module-dir>]
#   scripts/windows-pr-filter.sh --print-closure <leg> [--root <module-dir>]
#   scripts/windows-pr-filter.sh --print-smoke <leg> [--root <module-dir>]
#   scripts/windows-pr-filter.sh --print-markers <leg> [--root <module-dir>]
#
#   --files    one changed path per line, relative to the module root
#   --renamed  optional: the pre-rename names of renamed files, one per line.
#              Kept in a separate file so the workflow's `listed ==
#              changed_files` completeness check is not affected.
#   --root     module root to evaluate (default: the repository root)
#   --print-packages <leg>  print the leg's test packages and exit
#   --print-closure <leg>   print the module-relative package directories of
#                           the leg's closure, one per line, and exit
#   --print-smoke <leg>     print the leg's scanner packages (rule 4) and exit
#   --print-markers <leg>   print every leg package with the rule 4 marker
#
# Legs (one output line each, in this order):
#   win_api          windows-api            make test-go-group-windows-api
#   win_controller   windows-controller     make test-go-group-windows-controller
#   win_steward      windows-steward        make test-go-group-windows-steward
#   win_cmd          windows-cmd            make test-go-group-windows-cmd
#   win_cmd_steward  windows-cmd-steward-1..4  make test-go-group-windows-cmd-steward-1
#                    (the four shards test the same package, cmd/steward)
#   win_rest         windows-rest           make test-go-group-windows-rest
#
# Output: exactly those six lines on stdout, each `<leg>=true` or
# `<leg>=false`. Warnings go to stderr as `::warning::` workflow commands.
#
# THIS FILTER MUST FAIL CLOSED. A wrongly skipped leg ships untested Windows
# code (Windows does not run in the merge queue). Any defect — an unreadable or
# empty input list, a `go list` or `make` error, an empty package list or
# closure, any unexpected error — prints `true` for EVERY leg. `false` is
# printed for a leg only when the filter ran to completion and no rule below
# matched for that leg.
#
# Rules (a leg runs when any of them matches a changed file):
#   1. Always: go.mod, go.sum, the Makefile, the PR workflow, this script and
#      scripts/go-fetch-retry.sh (every leg calls it). Those run every leg.
#   2. Closure: the leg's test packages are read from the Makefile's own
#      group targets (CFGMS_TEST_GROUP_LIST_ONLY=1, GOOS=windows), so the
#      filter cannot drift from what the leg tests. The closure is every
#      in-module package in `GOOS=windows go list -deps -test` of those
#      packages. A changed file matches when its directory is a closure
#      package directory (any file there, not only *.go), it is under such a
#      directory's testdata/ tree, or it is one of the package's EmbedFiles,
#      TestEmbedFiles or XTestEmbedFiles.
#   3. Per-leg extras: files a leg reads that are not in a package directory
#      (LEG_EXTRA below, from the CI-trim addendum's Q2 table).
#   4. Smoke: tests that read repository files outside their own package
#      are invisible to the import graph. They are found at run time: a test
#      package of the leg whose GOOS=windows test files carry the marker the
#      CI-trim addendum used for its 35 files
#      (`repoRoot|findRepoRoot|moduleRoot|projectRoot|runtime.Caller`). Each
#      such package must be classified below:
#        SMOKE_GO_SCANNERS  read Go source across the repository, so ANY
#                           changed `.go` file runs the leg that holds them;
#        SMOKE_REVIEWED     read only specific files that rule 2 or rule 3
#                           already cover, a temporary directory, or an
#                           untracked file; no extra trigger.
#      A marker package in neither list is treated as a scanner (any `.go`
#      change runs its leg) and gets a `::warning::` asking for it to be
#      classified, so a new repository-reading test makes the leg run more,
#      never less. --print-smoke lists a leg's scanner packages.
#      (Most of the addendum's 35 files are `_linux_test.go` or tagged and do
#      not compile for windows.)
#
# The pattern follows scripts/macos-pr-filter.sh (one closure, one verdict);
# this script differs by computing one closure per leg and by rule 4, so the
# two are kept as separate scripts rather than one script with OS switches.
#
# Tests: test_windows_pr_filter (this script) and test_build_gate_windows_legs
# (the workflow wiring) in scripts/test-scripts.sh.

set -uo pipefail

LEGS=(win_api win_controller win_steward win_cmd win_cmd_steward win_rest)

ALWAYS_TRIGGER=(
    go.mod
    go.sum
    Makefile
    .github/workflows/cross-platform-build-pr.yml
    scripts/windows-pr-filter.sh
    scripts/go-fetch-retry.sh
)

# Rule 3: per-leg extra trigger paths. An entry ending in `/` matches every
# file under that directory; an entry `<dir>/**<suffix>` matches every file
# under <dir> whose name ends in <suffix>; any other entry matches that one
# file. Each entry names the test that reads it (rule 4 found the readers).
#   win_api:  features/controller/api reads docs/security/architecture.md,
#             docs/operations/service-level-signals.md,
#             docs/architecture/steward-operating-model.md and
#             features/workflow/templates/promote-hv-role.yaml
#   win_controller: features/controller/config reads docs/deployment/ and the
#             controller and steward Dockerfiles; features/controller/server
#             reads test/fixtures/ha/, docker-compose.test.yml, docs/operations/,
#             docs/monitoring.md and docs/deployment/container/
#   win_steward: features/steward/config reads docs/deployment/steward.cfg;
#             features/steward/modules/install reads the stdlib module tree,
#             whose packages are not in its import closure; features/steward/
#             factory reads the activedirectory module.yaml and builds
#             features/steward/modules/runtime/testdata/echo_module;
#             features/steward/launcherupdate builds cmd/cfgms-steward-launcher
#             (its only in-module package outside the leg's closure);
#             features/steward/removal reads build/windows/cfgms-steward.wxs
#   win_cmd:  cmd/cfg/cmd reads docs/administration/agent-onboarding.md,
#             features/workflow/examples/*.yaml, pkg/credential/ and
#             features/controller/api/handlers_webauthn.go
#   win_cmd_steward: the shard time-budget wrapper the four recipes call;
#             cmd/steward scans features/steward/client/ and pkg/controlplane/
#             and reads features/steward/dna/testdata/
#   win_rest: github_runner reads examples/ci-runners/; the script module
#             reads templates/scripts/; features/modules/stdlib/file reads
#             every docs/**.cfg and stdlib/time reads docs/examples/;
#             features/modules reads the m365 module.yaml files;
#             features/modules/adapter builds the runtime echo_module;
#             pkg/migrate/blob reads docker-compose.test.yml;
#             pkg/testing/dnasnapshot reads features/steward/dna/testdata/
leg_extra() {
    case "$1" in
        win_api)
            printf '%s\n' docs/security/architecture.md \
                docs/operations/service-level-signals.md \
                docs/architecture/steward-operating-model.md \
                features/workflow/templates/ ;;
        win_controller)
            printf '%s\n' docs/deployment/ docs/operations/ docs/monitoring.md \
                cmd/controller/Dockerfile cmd/steward/Dockerfile \
                cmd/steward/Dockerfile.debian test/fixtures/ docker-compose.test.yml ;;
        win_steward)
            printf '%s\n' docs/deployment/ features/modules/stdlib/ \
                features/modules/extended/activedirectory/module.yaml \
                features/steward/modules/runtime/testdata/ \
                cmd/cfgms-steward-launcher/ build/windows/cfgms-steward.wxs ;;
        win_cmd)
            printf '%s\n' docs/administration/agent-onboarding.md \
                features/workflow/examples/ pkg/credential/ \
                features/controller/api/handlers_webauthn.go ;;
        win_cmd_steward)
            printf '%s\n' scripts/cmd-steward-shard-budget.sh \
                features/steward/client/ pkg/controlplane/ \
                features/steward/dna/testdata/ ;;
        win_rest)
            printf '%s\n' examples/ci-runners/ templates/scripts/ 'docs/**.cfg' \
                docs/examples/ features/workflow/modules/m365/ \
                features/steward/modules/runtime/testdata/ docker-compose.test.yml \
                features/steward/dna/testdata/ ;;
        *) ;;
    esac
}

leg_target() {
    case "$1" in
        win_api)         echo test-go-group-windows-api ;;
        win_controller)  echo test-go-group-windows-controller ;;
        win_steward)     echo test-go-group-windows-steward ;;
        win_cmd)         echo test-go-group-windows-cmd ;;
        win_cmd_steward) echo test-go-group-windows-cmd-steward-1 ;;
        win_rest)        echo test-go-group-windows-rest ;;
        *) return 1 ;;
    esac
}

# The addendum's names for a repository-root lookup, plus the relative-path
# reads found by grepping every GOOS=windows test file for `..` (2026-12-04):
#   - a filepath.Join that starts at ".." or climbs two levels in a row:
#     filepath.Join("..", "workflow", ...), filepath.Join(wd, "..", "..", ...)
#   - a variable set to a bare ".." / "../.." literal: root := ".."
#   - a literal that climbs to a top-level repository entry:
#     "../../../docs/...", "../../features/...", "../../docker-compose.test.yml"
#   - a file or exec call whose argument climbs out of the package:
#     os.ReadFile("../api/server.go"), parser.ParseFile("../../types/..."),
#     parser.ParseFile(token.NewFileSet(), "../../x.go", nil, 0) (a nested
#     call before the path), exec.Command("go", "build", ..., "../../steward/...")
# Path-traversal test inputs ("../../etc/passwd", a "..", "../x" in a table of
# bad names, SecureReadFile(dir, "../../../etc/passwd")) match none of these,
# so they do not need classifying. A match that is still only a traversal
# input (features/modules/stdlib/file: filepath.Join(base, "subdir", "..",
# "..", "escape")) is classified below like any other.
SMOKE_MARKER='repoRoot|findRepoRoot|moduleRoot|projectRoot|runtime\.Caller|Join\(("\.\.", *)+"|Join\([^)]*"\.\.", *"\.\.", *"|(:=|=) *"\.\.(/\.\.)*" *$|"(\.\./)+(docs|features|pkg|cmd|test|api|web|scripts|examples|templates|Makefile|docker-compose|go\.mod)|\b(ReadFile|ParseFile|ParseDir|Open|Glob|ReadDir|Stat|LoadWithPath|Command)\(([^"]*"[^"]*")*[^"]*"\.\./'

# Rule 4 classification (module-relative package directories).
SMOKE_GO_SCANNERS=(
    features/controller/api               # no_isadmin_test.go greps every non-test .go file; six store tests parse every .go file under features/, pkg/, cmd/
    features/controller/commands          # operator_origin_test.go parses every .go file under cmd/, features/, pkg/
    features/controller/server            # module_trust_wiring_test.go reads every .go file under features/controller/
    features/steward/factory              # bundle_test.go walks every .go file in the repository
    pkg/secrets/providers/oskeychain      # provider_test.go scans the working tree for a token
)
SMOKE_REVIEWED=(
    features/controller/config            # docs/deployment/, the Dockerfiles (rule 3)
    features/steward/config               # docs/deployment/steward.cfg (rule 3)
    features/steward/modules/install      # features/modules/stdlib/ (rule 3)
    features/modules/extended/github_runner   # examples/ci-runners/ (rule 3)
    features/modules/stdlib/script        # templates/scripts/ (rule 3)
    features/modules/stdlib/file          # docs/**.cfg (rule 3); the other match is a traversal input under a temp dir
    features/modules/stdlib/time          # docs/examples/role-configs/time-sync.cfg (rule 3)
    features/modules                      # features/workflow/modules/m365/*/module.yaml (rule 3)
    features/modules/adapter              # features/steward/modules/runtime/testdata/ (rule 3)
    features/workflow/modules/m365/entra_admin_unit   # .env.local, never tracked
    features/workflow/modules/m365/entra_application  # .env.local, never tracked
    features/workflow/modules/m365/entra_group        # .env.local, never tracked
    features/workflow/modules/m365/entra_user         # .env.local, never tracked
    cmd/cfg/cmd                           # docs, workflow examples, pkg/credential/, handlers_webauthn.go (rule 3)
    cmd/steward                           # features/steward/client/, pkg/controlplane/, dna testdata (rule 3); moduleRoot is a temp dir
    pkg/migrate/blob                      # docker-compose.test.yml (rule 3)
    pkg/controlplane/providers/grpc       # parses pkg/controlplane/types/messages.go, in its closure (rule 2)
    pkg/modules/trust                     # the Makefile (rule 1): make -n -C ../../.. build-steward
    pkg/testing/dnasnapshot               # features/steward/dna/testdata/ (rule 3)
    features/steward/client               # features/modules/extended/osquery/module.yaml, in its closure (rule 2)
    features/steward/launcherupdate       # builds cmd/cfgms-steward-launcher (rule 3); its other imports are in the closure (rule 2)
    features/steward/removal              # build/windows/cfgms-steward.wxs (rule 3)
)

files_arg=""
renamed_arg=""
root_arg=""
mode="filter"
print_leg=""

all_true() {
    local leg
    for leg in "${LEGS[@]}"; do echo "${leg}=true"; done
}

fail_closed() {
    echo "::warning::windows-pr-filter: $1 — assuming every Windows leg is affected" >&2
    all_true
    exit 0
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --files)    files_arg="${2:-}"; shift 2 || break ;;
        --renamed)  renamed_arg="${2:-}"; shift 2 || break ;;
        --root)     root_arg="${2:-}"; shift 2 || break ;;
        --print-packages) mode="print-packages"; print_leg="${2:-}"; shift 2 || break ;;
        --print-closure)  mode="print-closure"; print_leg="${2:-}"; shift 2 || break ;;
        --print-smoke)    mode="print-smoke"; print_leg="${2:-}"; shift 2 || break ;;
        --print-markers)  mode="print-markers"; print_leg="${2:-}"; shift 2 || break ;;
        *) fail_closed "unknown argument '$1'" ;;
    esac
done

if [ "$mode" = "filter" ]; then
    [ -n "$files_arg" ] || fail_closed "no --files argument"
    [ -r "$files_arg" ] || fail_closed "changed-file list '$files_arg' is unreadable"
else
    if ! leg_target "$print_leg" >/dev/null 2>&1; then
        echo "windows-pr-filter: unknown leg '${print_leg}' (valid: ${LEGS[*]})" >&2
        exit 2
    fi
fi

root="${root_arg:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
[ -d "$root" ] || fail_closed "module root '$root' is not a directory"
root=$(cd "$root" && pwd) || fail_closed "cannot enter module root"
[ -r "$root/Makefile" ] || fail_closed "no readable Makefile in $root"

module=$(cd "$root" && go list -m 2>/dev/null) || fail_closed "go list -m failed in $root"
[ -n "$module" ] || fail_closed "go list -m returned no module path"

work=$(mktemp -d) || fail_closed "cannot create a temporary directory"
trap 'rm -rf "$work"' EXIT

# One line per package: D<TAB>dir, plus F<TAB>file<TAB>dir for each embedded
# file. Dir is absolute; relativize() makes it module-relative.
LIST_FMT='{{if and (not .Standard) .Module}}{{if .Module.Main}}D{{"\t"}}{{.Dir}}{{"\n"}}{{range .EmbedFiles}}F{{"\t"}}{{$.Dir}}/{{.}}{{"\t"}}{{$.Dir}}{{"\n"}}{{end}}{{range .TestEmbedFiles}}F{{"\t"}}{{$.Dir}}/{{.}}{{"\t"}}{{$.Dir}}{{"\n"}}{{end}}{{range .XTestEmbedFiles}}F{{"\t"}}{{$.Dir}}/{{.}}{{"\t"}}{{$.Dir}}{{"\n"}}{{end}}{{end}}{{end}}'

# Test files compiled for the package: <dir><TAB><file> per line.
TESTFILES_FMT='{{$d := .Dir}}{{range .TestGoFiles}}{{$d}}{{"\t"}}{{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{$d}}{{"\t"}}{{.}}{{"\n"}}{{end}}'

relativize() {
    awk -F'\t' -v root="$root/" '
        function rel(p) {
            if (index(p, root) == 1) return substr(p, length(root) + 1)
            if (p == substr(root, 1, length(root) - 1)) return "."
            return p
        }
        $1 == "D" { print "D\t" rel($2) "\t" rel($2) }
        $1 == "F" { print "F\t" rel($2) "\t" rel($3) }' "$1" | sort -u
}

# leg_packages <leg> <out>: the leg's test packages, from the Makefile.
leg_packages() {
    local leg="$1" out="$2" target
    target=$(leg_target "$leg") || return 1
    (cd "$root" && GOOS=windows CFGMS_TEST_GROUP_LIST_ONLY=1 \
        make --no-print-directory -s "$target") > "$out.raw" 2> "$out.err" || return 1
    grep -E "^${module//./\\.}(/|\$)" "$out.raw" | sort -u > "$out" || return 1
    [ -s "$out" ]
}

# compute_leg <leg>: writes $work/<leg>.{pkgs,dirs,files,smoke}.
compute_leg() {
    local leg="$1" base="$work/$1"
    leg_packages "$leg" "$base.pkgs" \
        || fail_closed "make $(leg_target "$leg") (list only) failed or listed no packages: $(head -c 300 "$base.pkgs.err" 2>/dev/null | tr '\n' ' ')"

    # shellcheck disable=SC2046 # package list, one import path per word
    (cd "$root" && GOOS=windows go list -deps -test -f "$LIST_FMT" $(cat "$base.pkgs")) \
        > "$base.raw" 2> "$base.err" \
        || fail_closed "go list -deps -test for $leg failed: $(head -c 300 "$base.err" | tr '\n' ' ')"
    relativize "$base.raw" > "$base.rel" || fail_closed "cannot relativize $leg paths"
    awk -F'\t' '$1 == "D" { print $2 }' "$base.rel" | sort -u > "$base.dirs"
    awk -F'\t' '$1 == "F" { print $2 }' "$base.rel" | sort -u > "$base.files"
    [ -s "$base.dirs" ] || fail_closed "the $leg closure has no package directories"

    # Rule 4: test packages of this leg whose GOOS=windows test files carry
    # the repo-read marker, then the scanners among them.
    # shellcheck disable=SC2046
    (cd "$root" && GOOS=windows go list -f "$TESTFILES_FMT" $(cat "$base.pkgs")) \
        > "$base.tf" 2> "$base.tf.err" \
        || fail_closed "go list of $leg test files failed: $(head -c 300 "$base.tf.err" | tr '\n' ' ')"
    : > "$base.markers.abs"
    local dir file
    while IFS=$'\t' read -r dir file; do
        [ -n "$dir" ] || continue
        [ -r "$dir/$file" ] || fail_closed "cannot read test file $dir/$file"
        if grep -qE "$SMOKE_MARKER" "$dir/$file"; then
            printf 'D\t%s\n' "$dir" >> "$base.markers.abs"
        fi
    done < "$base.tf"
    relativize "$base.markers.abs" | awk -F'\t' '{ print $2 }' | sort -u > "$base.markers" \
        || fail_closed "cannot relativize $leg marker packages"
    : > "$base.smoke"
    local pkg
    while IFS= read -r pkg; do
        [ -n "$pkg" ] || continue
        if in_list "$pkg" "${SMOKE_GO_SCANNERS[@]}"; then
            printf '%s\n' "$pkg" >> "$base.smoke"
        elif ! in_list "$pkg" "${SMOKE_REVIEWED[@]}"; then
            echo "::warning::windows-pr-filter: $pkg has a test that reads repository files and is not classified in SMOKE_GO_SCANNERS or SMOKE_REVIEWED — treating it as a scanner" >&2
            printf '%s\n' "$pkg" >> "$base.smoke"
        fi
    done < "$base.markers"
}

in_list() {
    local needle="$1" item
    shift
    for item in "$@"; do
        [ "$item" = "$needle" ] && return 0
    done
    return 1
}

case "$mode" in
    print-packages)
        compute_leg "$print_leg"; cat "$work/$print_leg.pkgs"; exit 0 ;;
    print-closure)
        compute_leg "$print_leg"; cat "$work/$print_leg.dirs"; exit 0 ;;
    print-smoke)
        compute_leg "$print_leg"; cat "$work/$print_leg.smoke"; exit 0 ;;
    print-markers)
        compute_leg "$print_leg"; cat "$work/$print_leg.markers"; exit 0 ;;
esac

# Read and normalise the changed files.
cat "$files_arg" > "$work/changed.txt" 2>/dev/null || fail_closed "cannot read '$files_arg'"
if [ -n "$renamed_arg" ]; then
    [ -r "$renamed_arg" ] || fail_closed "renamed-file list '$renamed_arg' is unreadable"
    cat "$renamed_arg" >> "$work/changed.txt" || fail_closed "cannot read '$renamed_arg'"
fi
sed -i 's/\r$//; s/^\.\///; /^[[:space:]]*$/d' "$work/changed.txt" || fail_closed "cannot normalise the changed-file list"
[ -s "$work/changed.txt" ] || fail_closed "the changed-file list is empty"

# Rule 1.
printf '%s\n' "${ALWAYS_TRIGGER[@]}" > "$work/always.txt"
if grep -qxF -f "$work/always.txt" "$work/changed.txt"; then
    echo "an always-trigger file changed — every Windows leg runs: $(grep -xF -f "$work/always.txt" "$work/changed.txt" | head -3 | tr '\n' ' ')" >&2
    all_true
    exit 0
fi

any_go=false
if grep -qE '\.go$' "$work/changed.txt"; then
    any_go=true
fi

# match_leg <leg>: exit 0 and print the first matching file when a rule
# matches, exit 1 when none does, anything else is a defect.
match_leg() {
    local leg="$1" base="$work/$1"
    leg_extra "$leg" > "$base.extra"
    local st=0
    awk -v dirs="$base.dirs" -v files="$base.files" -v extra="$base.extra" '
        function load(path, set,   line) {
            while ((getline line < path) > 0) set[line] = 1
            close(path)
        }
        BEGIN {
            load(dirs, D); load(files, F)
            n_extra = 0
            while ((getline line < extra) > 0) { if (line != "") X[++n_extra] = line }
            close(extra)
        }
        {
            f = $0
            if (f in F) { print f; found = 1; exit 0 }
            for (i = 1; i <= n_extra; i++) {
                x = X[i]
                if (x ~ /\/$/) { if (index(f, x) == 1) { print f; found = 1; exit 0 } }
                else if ((k = index(x, "/**")) > 0) {
                    pre = substr(x, 1, k); suf = substr(x, k + 3)
                    if (index(f, pre) == 1 && length(f) >= length(pre) + length(suf) \
                        && substr(f, length(f) - length(suf) + 1) == suf) { print f; found = 1; exit 0 }
                }
                else if (f == x) { print f; found = 1; exit 0 }
            }
            d = f
            if (index(d, "/") == 0) d = "."; else sub(/\/[^\/]*$/, "", d)
            if (d in D) { print f; found = 1; exit 0 }
            # Under <dir>/testdata/ of a closure package: walk the parents.
            p = f
            while (index(p, "/") > 0) {
                sub(/\/[^\/]*$/, "", p)
                n = split(p, parts, "/")
                if (parts[n] == "testdata") {
                    q = p; sub(/\/?testdata$/, "", q)
                    if (q == "") q = "."
                    if (q in D) { print f; found = 1; exit 0 }
                }
            }
        }
        END { exit (found ? 0 : 1) }
    ' "$work/changed.txt" || st=$?
    # Closure and extras first, so the log names the file when one matches.
    if [ "$st" -eq 1 ] && [ "$any_go" = true ] && [ -s "$base.smoke" ]; then
        echo "a .go file changed and the leg holds repository Go scanners ($(head -3 "$base.smoke" | tr '\n' ' '))"
        return 0
    fi
    return "$st"
}

declare -A verdict=()
for leg in "${LEGS[@]}"; do
    compute_leg "$leg"
    status=0
    why=$(match_leg "$leg") || status=$?
    case "$status" in
        # The matched name comes from the PR; squeeze `::` so it cannot read
        # as a workflow command.
        0) verdict[$leg]=true;  echo "$leg runs: $(printf '%s' "$why" | tr -s ':' | tr -d '\r')" >&2 ;;
        1) verdict[$leg]=false; echo "$leg skipped: no changed file in its closure or extras, and no scanner rule" >&2 ;;
        *) fail_closed "matching the changed files for $leg failed (exit ${status})" ;;
    esac
done

for leg in "${LEGS[@]}"; do
    echo "${leg}=${verdict[$leg]}"
done
