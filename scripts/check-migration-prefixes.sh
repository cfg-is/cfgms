#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# check-migration-prefixes.sh — fail when the numeric prefixes of a
# migrations directory are duplicated, malformed or have a gap.
#
# Two pull requests can each add a file with the same prefix (for example
# 022_*.sql) to pkg/storage/providers/database/migrations/. Git sees two
# different file names, so there is no conflict and both merge. This check
# makes that state fail:
#
#   - every entry in the directory (dot entries excepted) must be a regular
#     file named NNN_<name>.sql: three digits, `_`, a name of letters,
#     digits and `_`, and `.sql`. A subdirectory, a dangling symlink or a
#     stray file such as 004_x.sql.bak is refused rather than counted as a
#     migration;
#   - no prefix may be used by more than one entry;
#   - the prefixes must be contiguous from the lowest one present up to the
#     highest one (the sequence need not start at 001);
#   - the directory must hold at least one migration.
#
# Every problem found is reported before the script exits, so one run names
# all of them.
#
# Usage: scripts/check-migration-prefixes.sh [dir]
#   dir defaults to pkg/storage/providers/database/migrations under the
#   repository root.
#
# Exit codes:
#   0  the prefixes are unique and contiguous; one line names the range
#   1  a duplicate, malformed name, gap or empty directory was found
#   2  usage error (too many arguments, or dir is not a directory)
#
# Needs only bash (indexed arrays, no bash 4 features); makes no network call.

set -uo pipefail

# Byte-wise character classes and glob order, whatever the caller's locale.
export LC_ALL=C

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_DIR="$REPO_ROOT/pkg/storage/providers/database/migrations"

if [[ $# -gt 1 ]]; then
    echo "usage: $0 [dir]" >&2
    exit 2
fi

dir="${1:-$DEFAULT_DIR}"

if [[ ! -d "$dir" ]]; then
    echo "check-migration-prefixes: not a directory: $dir" >&2
    exit 2
fi

shopt -s nullglob
entries=("$dir"/*)
shopt -u nullglob

if [[ ${#entries[@]} -eq 0 ]]; then
    echo "check-migration-prefixes: no migration files in $dir" >&2
    exit 1
fi

errors=0
# Indexed by the prefix's numeric value (0-999): files_by_num[n] holds the
# names that use prefix n, separated by ", "; count_by_num[n] their number.
files_by_num=()
count_by_num=()
lowest=""
highest=""

for path in "${entries[@]}"; do
    name="${path##*/}"
    if [[ ! "$name" =~ ^([0-9]{3})_[A-Za-z0-9_]+\.sql$ ]]; then
        printf 'check-migration-prefixes: malformed name (want NNN_<name>.sql): %q\n' "$name" >&2
        errors=$((errors + 1))
        continue
    fi
    if [[ ! -f "$path" ]]; then
        printf 'check-migration-prefixes: not a regular file: %q\n' "$name" >&2
        errors=$((errors + 1))
        continue
    fi
    # Force base 10: a prefix such as 008 is not an octal literal.
    num=$((10#${BASH_REMATCH[1]}))
    if [[ -n "${files_by_num[$num]:-}" ]]; then
        files_by_num[$num]+=", $name"
    else
        files_by_num[$num]="$name"
    fi
    count_by_num[$num]=$((${count_by_num[$num]:-0} + 1))
    if [[ -z "$lowest" || $num -lt $lowest ]]; then
        lowest=$num
    fi
    if [[ -z "$highest" || $num -gt $highest ]]; then
        highest=$num
    fi
done

if [[ -n "$lowest" ]]; then
    for ((n = lowest; n <= highest; n++)); do
        count=${count_by_num[$n]:-0}
        if [[ $count -eq 0 ]]; then
            printf 'check-migration-prefixes: gap: no migration with prefix %03d\n' "$n" >&2
            errors=$((errors + 1))
        elif [[ $count -gt 1 ]]; then
            printf 'check-migration-prefixes: duplicate prefix %03d: %s\n' "$n" "${files_by_num[$n]}" >&2
            errors=$((errors + 1))
        fi
    done
fi

if [[ $errors -gt 0 ]]; then
    echo "check-migration-prefixes: $errors problem(s) in $dir" >&2
    exit 1
fi

printf 'check-migration-prefixes: OK: %03d to %03d, %d files, unique and contiguous in %s\n' \
    "$lowest" "$highest" "${#entries[@]}" "$dir"
exit 0
