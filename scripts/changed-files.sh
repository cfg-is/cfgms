#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# changed-files.sh — the files a change touches, for the changed-file gates
# (security-precommit and the first block of check-architecture).
#
# A change is the union of:
#   * the staged files:    git diff --cached --name-only --diff-filter=ACMRT
#   * the committed range: merge-base(HEAD, origin/<base>)..HEAD, same filter
# where <base> is CFGMS_BASE_BRANCH (default develop). A rename is listed under
# its new path; a deleted file is not listed (there is nothing left to scan).
#
# Both clone shapes the validator uses are covered: a slice clone has HEAD at
# the base with the candidate tree staged (the staged half finds it); a PR
# clone has the change committed on HEAD (the range half finds it). On a dev
# machine committing on a feature branch, the staged files are always listed;
# the branch's own committed files are added when a merge base resolves.
#
# The list can be empty (a deletion-only change). Callers must not treat an
# empty list as "nothing to scan" for history scans: run those on the range
# whenever --merge-base prints a commit other than HEAD.
#
# Usage:
#   scripts/changed-files.sh               print the changed paths, sorted, one per line
#   scripts/changed-files.sh -z            the same, NUL-terminated (any file name)
#   scripts/changed-files.sh --merge-base  print the merge base commit, or nothing
#                                          when none resolves outside the validator
#
# The base is refs/remotes/origin/<base>. Outside the validator the local
# refs/heads/<base> is the fallback. Under CFGMS_VALIDATOR=1 the script fails
# (exit 2) instead of printing a list when:
#   * origin/<base> does not exist (no local-branch fallback there),
#   * the clone is shallow (a merge base in shallow history cannot be trusted),
#   * no merge base resolves, or
#   * HEAD is the merge base and nothing is staged (a clone that holds no change).
# An empty list in those cases would read as "nothing changed" and every
# changed-file gate would pass without scanning anything.
#
# Exit codes: 0 = printed; 2 = invalid CFGMS_BASE_BRANCH, a refused validator
# clone (above), a git error, or a usage error.

set -euo pipefail

die() {
    echo "changed-files.sh: $*" >&2
    exit 2
}

mode="list"
case "${1:-}" in
    "") ;;
    --merge-base) mode="merge-base" ;;
    -z) mode="nul" ;;
    *) die "unknown argument '${1}' (usage: changed-files.sh [-z | --merge-base])" ;;
esac
[[ $# -le 1 ]] || die "too many arguments (usage: changed-files.sh [-z | --merge-base])"

validator=false
[[ "${CFGMS_VALIDATOR:-}" == "1" ]] && validator=true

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

# core.quotePath=false: print non-ASCII names as they are, not octal-quoted.
gitq() { git -c core.quotePath=false "$@"; }

head_sha=$(git rev-parse --verify --quiet 'HEAD^{commit}' || true)

refs=("refs/remotes/origin/${base}")
$validator || refs+=("refs/heads/${base}")

merge_base=""
no_base_reason=""
if [[ -z "$head_sha" ]]; then
    no_base_reason="HEAD has no commit"
elif [[ "$(git rev-parse --is-shallow-repository)" == "true" ]]; then
    no_base_reason="the clone is shallow; a merge base in shallow history cannot be trusted (git fetch --unshallow)"
else
    for ref in "${refs[@]}"; do
        git rev-parse --verify --quiet "${ref}^{commit}" >/dev/null || continue
        if mb=$(git merge-base HEAD "$ref" 2>/dev/null) && [[ -n "$mb" ]]; then
            merge_base="$mb"
            break
        fi
    done
    [[ -n "$merge_base" ]] || no_base_reason="no merge base between HEAD and ${refs[*]}"
fi

if $validator; then
    [[ -n "$merge_base" ]] ||
        die "${no_base_reason}; under CFGMS_VALIDATOR=1 an empty change list is refused (fetch origin/${base} with full history)"
    if [[ "$merge_base" == "$head_sha" ]] && git diff --cached --quiet; then
        die "HEAD is the merge base with origin/${base} and nothing is staged: this clone holds no change; under CFGMS_VALIDATOR=1 that is refused"
    fi
fi

if [[ "$mode" == "merge-base" ]]; then
    [[ -z "$merge_base" ]] || printf '%s\n' "$merge_base"
    exit 0
fi

if [[ -z "$merge_base" ]]; then
    echo "changed-files.sh: ${no_base_reason}; listing staged files only" >&2
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
gitq diff --cached --name-only -z --diff-filter=ACMRT >>"$tmp" || die "git diff --cached failed"
if [[ -n "$merge_base" ]]; then
    gitq diff --name-only -z --diff-filter=ACMRT "${merge_base}..HEAD" >>"$tmp" ||
        die "git diff ${merge_base}..HEAD failed"
fi

if [[ "$mode" == "nul" ]]; then
    LC_ALL=C sort -z -u "$tmp"
else
    LC_ALL=C sort -z -u "$tmp" | tr '\0' '\n'
fi
