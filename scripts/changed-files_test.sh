#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# changed-files_test.sh — Tests for scripts/changed-files.sh.
#
# changed-files.sh feeds the changed-file gates (security-precommit's secret
# scan and check-architecture's first block). An empty or short list makes
# those gates pass without scanning, so every case here asserts the exact list.
# Fixtures are real git repositories: an "origin" with a develop branch and a
# clone of it, in the two shapes the validator uses (HEAD at the base with the
# change staged; the change committed on HEAD), plus the fail-closed paths.
#
# Run: bash scripts/changed-files_test.sh
# Exit codes: 0 = all tests passed, 1 = any test failed

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/changed-files.sh"

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/cfgms-changed-files.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT INT TERM

PASS_COUNT=0
FAIL_COUNT=0
_pass() { echo "[PASS] $1"; PASS_COUNT=$((PASS_COUNT + 1)); }
_fail() { echo "[FAIL] $1"; FAIL_COUNT=$((FAIL_COUNT + 1)); }

# Isolate from the caller's git configuration and validator settings.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
unset CFGMS_VALIDATOR CFGMS_BASE_BRANCH

# new_clone prints the path of a clone whose origin has develop with base.txt
# and old.txt committed; the clone is checked out at origin/develop.
new_clone() {
    local origin clone
    origin="$(mktemp -d "$SCRATCH/origin.XXXXXX")"
    git -C "$origin" init -q -b develop
    echo base >"$origin/base.txt"
    echo old >"$origin/old.txt"
    git -C "$origin" add base.txt old.txt
    git -C "$origin" commit -q -m base
    clone="$(mktemp -d "$SCRATCH/clone.XXXXXX")"
    git clone -q "$origin" "$clone"
    printf '%s' "$clone"
}

# run_in DIR [ENV...] -- [ARGS...]: run the script in DIR; sets OUT and RC.
run_in() {
    local dir="$1"; shift
    local -a envs=()
    while [[ $# -gt 0 && "$1" != "--" ]]; do envs+=("$1"); shift; done
    [[ "${1:-}" == "--" ]] && shift
    RC=0
    OUT=$(cd "$dir" && env "${envs[@]+"${envs[@]}"}" bash "$SCRIPT" "$@" 2>"$SCRATCH/stderr") || RC=$?
    ERR=$(cat "$SCRATCH/stderr")
}

expect_list() {
    local name="$1" want="$2"
    if [[ $RC -ne 0 ]]; then
        _fail "$name: exit $RC (stderr: $ERR)"
    elif [[ "$OUT" != "$want" ]]; then
        _fail "$name: got [$(echo "$OUT" | tr '\n' ' ')] want [$(echo "$want" | tr '\n' ' ')]"
    else
        _pass "$name"
    fi
}

# Shape 1 (slice validator clone): HEAD == base, the change is staged.
test_staged_at_base() {
    local c; c=$(new_clone)
    echo new >"$c/new.txt"
    echo changed >"$c/base.txt"
    git -C "$c" rm -q old.txt
    git -C "$c" add new.txt base.txt
    run_in "$c" CFGMS_VALIDATOR=1 --
    expect_list "HEAD at base with staged change lists the staged A/M files, not the deletion" \
        "$(printf 'base.txt\nnew.txt')"
    run_in "$c" CFGMS_VALIDATOR=1 -- --merge-base
    expect_list "HEAD at base: --merge-base prints HEAD" "$(git -C "$c" rev-parse HEAD)"
}

# Shape 2 (PR clone): the change is committed on HEAD, nothing staged.
test_committed_head() {
    local c mb; c=$(new_clone)
    mb=$(git -C "$c" rev-parse HEAD)
    git -C "$c" checkout -q -b feature
    mkdir -p "$c/pkg"
    echo one >"$c/pkg/a.go"
    git -C "$c" add pkg/a.go
    git -C "$c" commit -q -m one
    echo two >"$c/b.txt"
    git -C "$c" add b.txt
    git -C "$c" commit -q -m two
    run_in "$c" CFGMS_VALIDATOR=1 --
    expect_list "committed head lists every file of merge-base..HEAD" "$(printf 'b.txt\npkg/a.go')"
    run_in "$c" CFGMS_VALIDATOR=1 -- --merge-base
    expect_list "committed head: --merge-base prints the base commit" "$mb"

    # Union: a staged file on top of committed work is listed once with the rest.
    echo three >"$c/c.txt"
    echo again >>"$c/b.txt"
    git -C "$c" add c.txt b.txt
    run_in "$c" --
    expect_list "staged and committed files are unioned without duplicates" \
        "$(printf 'b.txt\nc.txt\npkg/a.go')"
}

# The base branch moved on after the branch point: only the branch's own files.
test_base_advanced() {
    local c origin; c=$(new_clone)
    origin=$(git -C "$c" remote get-url origin)
    git -C "$c" checkout -q -b feature
    echo mine >"$c/mine.txt"
    git -C "$c" add mine.txt
    git -C "$c" commit -q -m mine
    echo theirs >"$origin/theirs.txt"
    git -C "$origin" add theirs.txt
    git -C "$origin" commit -q -m theirs
    git -C "$c" fetch -q origin
    run_in "$c" CFGMS_VALIDATOR=1 --
    expect_list "files landed on the base after the branch point are not listed" "mine.txt"
}

# CFGMS_BASE_BRANCH selects the base; origin/<base> is used.
test_custom_base_branch() {
    local c origin; c=$(new_clone)
    origin=$(git -C "$c" remote get-url origin)
    git -C "$origin" branch main
    git -C "$c" fetch -q origin
    git -C "$c" checkout -q -b feature origin/main
    echo x >"$c/x.txt"
    git -C "$c" add x.txt
    git -C "$c" commit -q -m x
    run_in "$c" CFGMS_VALIDATOR=1 CFGMS_BASE_BRANCH=main --
    expect_list "CFGMS_BASE_BRANCH=main measures against origin/main" "x.txt"
}

# Fail closed: no merge base under the validator, never an empty list.
test_no_merge_base_validator_fails() {
    local c; c=$(new_clone)
    git -C "$c" update-ref -d refs/remotes/origin/develop
    git -C "$c" branch -q -m develop feature 2>/dev/null || true
    echo s >"$c/s.txt"
    git -C "$c" add s.txt
    run_in "$c" CFGMS_VALIDATOR=1 --
    if [[ $RC -eq 2 && -z "$OUT" && "$ERR" == *"no merge base"* ]]; then
        _pass "no merge base under CFGMS_VALIDATOR=1 exits 2 with no list"
    else
        _fail "no merge base under CFGMS_VALIDATOR=1: rc=$RC out=[$OUT] err=[$ERR]"
    fi
    run_in "$c" CFGMS_VALIDATOR=1 -- --merge-base
    if [[ $RC -eq 2 && -z "$OUT" ]]; then
        _pass "no merge base under CFGMS_VALIDATOR=1: --merge-base exits 2"
    else
        _fail "no merge base under CFGMS_VALIDATOR=1 --merge-base: rc=$RC out=[$OUT]"
    fi

    # Dev machine (no CFGMS_VALIDATOR): staged files only, with a note.
    run_in "$c" --
    expect_list "no merge base on a dev machine lists the staged files" "s.txt"
    if [[ "$ERR" != *"staged files only"* ]]; then
        _fail "no merge base on a dev machine does not say it listed staged files only"
    fi
    run_in "$c" -- --merge-base
    expect_list "no merge base on a dev machine: --merge-base prints nothing" ""
}

test_invalid_base_branch() {
    local c bad; c=$(new_clone)
    for bad in "-x" "a..b" "HEAD" "x.lock" "x." "a//b" "a b" "/a" '$(id)'; do
        run_in "$c" "CFGMS_BASE_BRANCH=$bad" --
        if [[ $RC -eq 2 && -z "$OUT" && "$ERR" == *"not a plain branch name"* ]]; then
            _pass "CFGMS_BASE_BRANCH=\"$bad\" is refused"
        else
            _fail "CFGMS_BASE_BRANCH=\"$bad\": rc=$RC out=[$OUT] err=[$ERR]"
        fi
    done
}

test_not_a_repo_and_usage() {
    local d; d="$(mktemp -d "$SCRATCH/norepo.XXXXXX")"
    run_in "$d" GIT_CEILING_DIRECTORIES="$SCRATCH" --
    if [[ $RC -eq 2 && -z "$OUT" ]]; then _pass "outside a git repository exits 2"; else _fail "outside a repo: rc=$RC out=[$OUT]"; fi
    local c; c=$(new_clone)
    run_in "$c" -- --bogus
    if [[ $RC -eq 2 ]]; then _pass "unknown argument exits 2"; else _fail "unknown argument: rc=$RC"; fi
}

test_staged_at_base
test_committed_head
test_base_advanced
test_custom_base_branch
test_no_merge_base_validator_fails
test_invalid_base_branch
test_not_a_repo_and_usage

echo ""
echo "changed-files_test.sh: ${PASS_COUNT} passed, ${FAIL_COUNT} failed"
[[ $FAIL_COUNT -eq 0 ]]
