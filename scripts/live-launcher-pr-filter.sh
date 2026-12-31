#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# live-launcher-pr-filter.sh — decide whether a pull request can affect the
# three live launcher jobs of cross-platform-build-pr.yml
# (linux-launcher-guard-live, macos-launcher-guard-live and
# windows-launcher-guard-live).
#
# Usage:
#   scripts/live-launcher-pr-filter.sh --files <changed-files> [--renamed <old-names>] [--root <module-dir>]
#   scripts/live-launcher-pr-filter.sh --print-entries
#
#   --files    one changed path per line, relative to the module root
#   --renamed  optional: the pre-rename names of renamed files, one per line.
#              Kept in a separate file so the workflow's `listed ==
#              changed_files` completeness check is not affected.
#   --root     module root to check the entries against (default: the
#              repository root)
#   --print-entries  print the entries of the list below, one per line, and
#              exit (used by the tests)
#
# Output: exactly one line on stdout, `live_launcher=true` or
# `live_launcher=false`. Warnings go to stderr as `::warning::` workflow
# commands.
#
# THIS FILTER MUST FAIL CLOSED. The live jobs run on a pull request only when
# this filter says so, and the merge queue does not repeat them. Any defect —
# an unreadable or empty input list, an unknown argument, an entry of the list
# that matches nothing in the checkout, any unexpected error — resolves to
# `live_launcher=true`. `live_launcher=false` is printed only when the filter
# ran to completion on the whole list and no changed file matched an entry.
#
# The list below is explicit. It is not the Go package closure: the live
# rollout tests build features/controller/api, whose closure is nearly the
# whole controller, so a closure rule would run the jobs on almost every pull
# request. Each entry names code the live tests exercise:
#
#   - the real service managers (systemd, launchd, SCM), the guard, the
#     launcher placement and rollback: features/steward/launcherupdate/ and
#     features/steward/detachedjob/
#   - the launcher program itself: cmd/cfgms-steward-launcher/
#   - the steward install, uninstall and purge that write the production
#     service definition: cmd/steward/service/, the full removal
#     (features/steward/removal/, cmd/steward/full_removal*), and the launcher
#     guard command and the launcher's registration-token handling in
#     cmd/steward/
#   - the steward side of a rollout and of the floor steward upgrade: the
#     launcher and upgrade parts of features/steward/client/
#   - the controller side: launcher publish, approve, rollout, rollback and
#     steward upgrade in features/controller/api/, the launcher declaration in
#     features/controller/service/ and pkg/config/, and the live test files and
#     their driver
#   - the publisher signature check of a launcher: pkg/modules/trust/launcher.go
#   - the floor release the tests start from: scripts/compat/build-tag-steward.sh
#     and test/compat/steward-support.yaml
#   - the CI wiring: the PR workflow, this script and scripts/macos-gate-rule.sh
#
# go.mod and go.sum are not in the list: the daily run covers a dependency
# change.
#
# Entry forms: a path ending in `/` matches every file below that directory;
# a path ending in `*` matches every file whose path starts with the text
# before the `*`; any other path matches that file only. Every entry must match
# something in the checkout (a directory, a file or a prefix with at least one
# file); an entry that matches nothing is a defect, so a rename cannot
# silently empty the rule. test_live_launcher_pr_filter in
# scripts/test-scripts.sh checks the same.
#
# Tests: test_live_launcher_pr_filter in scripts/test-scripts.sh.

set -uo pipefail

ENTRIES=(
    features/steward/launcherupdate/
    features/steward/detachedjob/
    cmd/cfgms-steward-launcher/
    cmd/steward/service/
    features/steward/removal/
    'cmd/steward/full_removal*'
    'cmd/steward/launcher_guard*'
    'cmd/steward/legacy_regtoken*'
    'features/steward/client/client_transport_launcher*'
    'features/steward/client/client_transport_upgrade*'
    'features/steward/client/launcher_identity*'
    'features/controller/api/launcher_*'
    'features/controller/api/handlers_launcher*'
    'features/controller/api/handlers_steward_binary*'
    'features/controller/api/handlers_upgrade*'
    'features/controller/api/steward_binary_approval_store*'
    features/controller/api/routes_launchers.go
    features/controller/api/binary_artifact_kind.go
    features/controller/api/rollout_markers.go
    features/controller/api/export_test.go
    'features/controller/service/launcher_*'
    pkg/config/launcher_declaration_keys.go
    pkg/modules/trust/launcher.go
    scripts/compat/build-tag-steward.sh
    test/compat/steward-support.yaml
    .github/workflows/cross-platform-build-pr.yml
    scripts/live-launcher-pr-filter.sh
    scripts/macos-gate-rule.sh
)

files_arg=""
renamed_arg=""
root_arg=""
mode="filter"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --files)    files_arg="${2:-}"; shift 2 || break ;;
        --renamed)  renamed_arg="${2:-}"; shift 2 || break ;;
        --root)     root_arg="${2:-}"; shift 2 || break ;;
        --print-entries) mode="print"; shift ;;
        *) echo "::warning::live-launcher-pr-filter: unknown argument '$1'" >&2; echo "live_launcher=true"; exit 0 ;;
    esac
done

fail_closed() {
    echo "::warning::live-launcher-pr-filter: $1 — assuming the live launcher jobs are affected" >&2
    echo "live_launcher=true"
    exit 0
}

if [ "$mode" = "print" ]; then
    printf '%s\n' "${ENTRIES[@]}"
    exit 0
fi

[ -n "$files_arg" ] || fail_closed "no --files argument"
[ -r "$files_arg" ] || fail_closed "changed-file list '$files_arg' is unreadable"

root="${root_arg:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
[ -d "$root" ] || fail_closed "module root '$root' is not a directory"
root=$(cd "$root" && pwd) || fail_closed "cannot enter module root"

# Every entry must match something in the checkout.
for entry in "${ENTRIES[@]}"; do
    case "$entry" in
        */)
            [ -d "$root/$entry" ] || fail_closed "list entry '$entry' is not a directory in the checkout"
            ;;
        *\*)
            prefix="${entry%\*}"
            # shellcheck disable=SC2086 # the glob is the point; $prefix has no spaces or wildcards
            compgen -G "$root/${prefix}*" > /dev/null || fail_closed "list entry '$entry' matches no file in the checkout"
            ;;
        *)
            [ -f "$root/$entry" ] || fail_closed "list entry '$entry' is not a file in the checkout"
            ;;
    esac
done

work=$(mktemp -d) || fail_closed "cannot create a temporary directory"
trap 'rm -rf "$work"' EXIT

cat "$files_arg" > "$work/changed.txt" 2>/dev/null || fail_closed "cannot read '$files_arg'"
if [ -n "$renamed_arg" ]; then
    [ -r "$renamed_arg" ] || fail_closed "renamed-file list '$renamed_arg' is unreadable"
    cat "$renamed_arg" >> "$work/changed.txt" || fail_closed "cannot read '$renamed_arg'"
fi
sed -i 's/\r$//; /^[[:space:]]*$/d' "$work/changed.txt" || fail_closed "cannot normalise the changed-file list"
[ -s "$work/changed.txt" ] || fail_closed "the changed-file list is empty"

matched=""
while IFS= read -r f || [ -n "$f" ]; do
    f="${f#./}"
    for entry in "${ENTRIES[@]}"; do
        case "$entry" in
            */)
                [ "${f#"$entry"}" != "$f" ] && matched="$f"
                ;;
            *\*)
                prefix="${entry%\*}"
                [ "${f#"$prefix"}" != "$f" ] && matched="$f"
                ;;
            *)
                [ "$f" = "$entry" ] && matched="$f"
                ;;
        esac
        [ -n "$matched" ] && break 2
    done
done < "$work/changed.txt"

if [ -n "$matched" ]; then
    # A file name may carry `::`; keep it from forming a workflow command.
    echo "launcher or install code changed — the live launcher jobs run: ${matched//::/: :}" >&2
    echo "live_launcher=true"
else
    echo "no changed file is launcher or install code — the live launcher jobs are skipped" >&2
    echo "live_launcher=false"
fi
