#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# changed-files.sh — the files a change touches, for the changed-file gates
# (security-precommit and the first block of check-architecture).
#
# A change is the union of:
#   * the staged files:  git diff --cached --name-only --diff-filter=ACM
#   * the committed range: merge-base(HEAD, origin/<base>)..HEAD, same filter
# where <base> is CFGMS_BASE_BRANCH (default develop). origin/<base> is tried
# first, then the local <base> branch (the order scripts/complexity uses).
#
# Both clone shapes the validator uses are covered: a slice clone has HEAD at
# the base with the candidate tree staged (the staged half finds it); a PR
# clone has the change committed on HEAD (the range half finds it). On a dev
# machine committing on a feature branch, the staged files are always listed;
# the branch's own committed files are added when a merge base resolves.
#
# Usage:
#   scripts/changed-files.sh               print the changed paths, sorted, one per line
#   scripts/changed-files.sh --merge-base  print the merge base commit, or nothing
#                                          when none resolves outside the validator
#
# When CFGMS_VALIDATOR=1 and no merge base resolves, the script fails (exit 2)
# instead of printing a list: an empty list there would read as "nothing
# changed" and every changed-file gate would pass without scanning anything.
#
# Exit codes: 0 = printed; 2 = invalid CFGMS_BASE_BRANCH, no merge base under
# the validator, a git error, or a usage error.

set -euo pipefail

die() {
    echo "changed-files.sh: $*" >&2
    exit 2
}

mode="list"
case "${1:-}" in
    "") ;;
    --merge-base) mode="merge-base" ;;
    *) die "unknown argument '${1}' (usage: changed-files.sh [--merge-base])" ;;
esac
[[ $# -le 1 ]] || die "too many arguments (usage: changed-files.sh [--merge-base])"

# CFGMS_BASE_BRANCH must be a plain branch name. Same rule as scripts/complexity
# validBaseBranch() and cfgms-tooling scripts/fsm/basebranch.py valid():
# components of [A-Za-z0-9][A-Za-z0-9._-]* joined by single "/", at most 100
# characters, no "..", not ending in ".lock" or ".", not HEAD. An accepted
# value can never start with "-", so it is never read as a git option.
base="${CFGMS_BASE_BRANCH:-develop}"
if [[ ${#base} -lt 1 || ${#base} -gt 100 ]] ||
    ! [[ "$base" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$ ]] ||
    [[ "$base" == *..* || "$base" == *.lock || "$base" == *. || "$base" == "HEAD" ]]; then
    die "CFGMS_BASE_BRANCH \"${base}\" is not a plain branch name (letters, digits, . _ - and /)"
fi

git rev-parse --git-dir >/dev/null 2>&1 || die "not inside a git repository"

merge_base=""
if git rev-parse --verify --quiet HEAD^{commit} >/dev/null; then
    for ref in "origin/${base}" "${base}"; do
        git rev-parse --verify --quiet "refs/remotes/${ref}^{commit}" >/dev/null 2>&1 ||
            git rev-parse --verify --quiet "refs/heads/${ref}^{commit}" >/dev/null 2>&1 ||
            continue
        if mb=$(git merge-base HEAD "$ref" 2>/dev/null) && [[ -n "$mb" ]]; then
            merge_base="$mb"
            break
        fi
    done
fi

if [[ -z "$merge_base" && "${CFGMS_VALIDATOR:-}" == "1" ]]; then
    die "no merge base between HEAD and origin/${base} (or ${base}); under CFGMS_VALIDATOR=1 an empty change list is refused (fetch the base branch with full history)"
fi

if [[ "$mode" == "merge-base" ]]; then
    [[ -z "$merge_base" ]] || printf '%s\n' "$merge_base"
    exit 0
fi

if [[ -z "$merge_base" ]]; then
    echo "changed-files.sh: no merge base with origin/${base}; listing staged files only" >&2
fi

staged=$(git diff --cached --name-only --diff-filter=ACM) || die "git diff --cached failed"
committed=""
if [[ -n "$merge_base" ]]; then
    committed=$(git diff --name-only --diff-filter=ACM "${merge_base}..HEAD") ||
        die "git diff ${merge_base}..HEAD failed"
fi

printf '%s\n%s\n' "$staged" "$committed" | grep -v '^$' | LC_ALL=C sort -u || true
