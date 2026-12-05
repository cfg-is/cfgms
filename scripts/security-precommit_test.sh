#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# security-precommit_test.sh — runs the real `make security-precommit` target
# against throwaway git repositories and asserts what reaches gitleaks.
#
# Each fixture is an origin with a develop branch that carries this
# repository's Makefile, scripts/changed-files.sh and .gitleaks.toml, plus a
# clone in which a change is made. The target runs with CFGMS_VALIDATOR=1, the
# validator's setting (truffleHog is skipped there, so nothing leaves the host).
#
# The fake credential is generated at run time from /dev/urandom in the
# scratch repositories; no token-shaped string is stored in this file.
#
# Needs gitleaks. Without it the suite exits 3 (skip), except under
# CFGMS_VALIDATOR=1, where gitleaks is required and its absence fails.
#
# Run: bash scripts/security-precommit_test.sh
# Exit codes: 0 = all passed, 1 = a test failed, 3 = skipped (no gitleaks)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v gitleaks >/dev/null 2>&1; then
    if [[ "${CFGMS_VALIDATOR:-}" == "1" ]]; then
        echo "[FAIL] gitleaks is not installed; the validator requires it"
        exit 1
    fi
    echo "[SKIP] gitleaks is not installed; security-precommit fixtures not run"
    exit 3
fi

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/cfgms-secprecommit.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT INT TERM

PASS_COUNT=0
FAIL_COUNT=0
_pass() { echo "[PASS] $1"; PASS_COUNT=$((PASS_COUNT + 1)); }
_fail() { echo "[FAIL] $1"; FAIL_COUNT=$((FAIL_COUNT + 1)); }

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
unset CFGMS_BASE_BRANCH

# fake_token prints a random string in the shape of a GitHub personal access
# token (a default gitleaks rule). It is generated here, never stored.
fake_token() {
    local raw
    raw=$(head -c 96 /dev/urandom | base64 | tr -d '\n' | LC_ALL=C tr -dc 'A-Za-z0-9')
    printf '%s_%s' "ghp" "${raw:0:36}"
}

# new_clone prints a clone of a fresh origin whose develop carries the target's
# inputs; the clone is on branch feature at origin/develop.
new_clone() {
    local origin clone
    origin="$(mktemp -d "$SCRATCH/origin.XXXXXX")"
    git -C "$origin" init -q -b develop
    mkdir -p "$origin/scripts" "$origin/config"
    cp "$REPO_ROOT/Makefile" "$origin/Makefile"
    cp "$REPO_ROOT/scripts/changed-files.sh" "$origin/scripts/changed-files.sh"
    cp "$REPO_ROOT/.gitleaks.toml" "$origin/.gitleaks.toml"
    echo "name=app" >"$origin/config/app.env"
    git -C "$origin" add -A
    git -C "$origin" commit -q -m base
    clone="$(mktemp -d "$SCRATCH/clone.XXXXXX")"
    git clone -q "$origin" "$clone"
    git -C "$clone" checkout -q -b feature
    printf '%s' "$clone"
}

commit_all() { git -C "$1" add -A && git -C "$1" commit -q -m "$2"; }

# run_target DIR: runs make security-precommit as the validator; sets RC and OUT.
run_target() {
    RC=0
    OUT=$(CFGMS_VALIDATOR=1 make --no-print-directory -C "$1" security-precommit 2>&1) || RC=$?
}

expect_blocked() {
    if [[ $RC -ne 0 && "$OUT" == *"SECRETS DETECTED"* ]]; then
        _pass "$1"
    else
        _fail "$1 (rc=$RC)"
        echo "$OUT" | tail -15 | sed 's/^/    /'
    fi
}

test_clean_change_passes() {
    local c; c=$(new_clone)
    echo "port=8080" >>"$c/config/app.env"
    commit_all "$c" clean
    run_target "$c"
    if [[ $RC -eq 0 && "$OUT" == *"PRE-COMMIT SECRET SCAN PASSED"* && "$OUT" == *"truffleHog: NOT RUN in the validator"* ]]; then
        _pass "a clean committed change passes and says truffleHog did not run"
    else
        _fail "clean change: rc=$RC"
        echo "$OUT" | tail -15 | sed 's/^/    /'
    fi
}

# A secret committed and then deleted inside the range: the final change list
# is empty, and the range scan must still find it.
test_secret_added_then_removed() {
    local c; c=$(new_clone)
    printf 'token=%s\n' "$(fake_token)" >"$c/config/leak.env"
    commit_all "$c" add
    git -C "$c" rm -q config/leak.env
    git -C "$c" commit -q -m remove
    run_target "$c"
    expect_blocked "a secret added and removed within the range is found although the change list is empty"
}

# A rename in the same range as a secret: the rename is listed, the secret found.
test_secret_with_rename() {
    local c; c=$(new_clone)
    git -C "$c" mv config/app.env config/renamed.env
    commit_all "$c" rename
    printf 'token=%s\n' "$(fake_token)" >>"$c/config/renamed.env"
    commit_all "$c" secret
    run_target "$c"
    expect_blocked "a secret added to a renamed file is found"
}

# A secret that only a merge commit introduces (content added while resolving
# the merge): found because merge commits are diffed against their first parent.
test_secret_in_merge_commit() {
    local c; c=$(new_clone)
    git -C "$c" checkout -q -b side
    echo "side=1" >"$c/config/side.env"
    commit_all "$c" side
    git -C "$c" checkout -q feature
    echo "feature=1" >"$c/config/feature.env"
    commit_all "$c" feature
    git -C "$c" merge -q --no-ff --no-commit side
    printf 'token=%s\n' "$(fake_token)" >"$c/config/merge.env"
    git -C "$c" add config/merge.env
    git -C "$c" commit -q -m merge
    run_target "$c"
    expect_blocked "a secret introduced only by a merge commit is found"
}

# The slice-validator shape: HEAD at the base, the change staged.
test_staged_secret() {
    local c; c=$(new_clone)
    printf 'token=%s\n' "$(fake_token)" >"$c/config/staged.env"
    git -C "$c" add config/staged.env
    run_target "$c"
    expect_blocked "a staged secret with HEAD at the base is found"
}

# A changed-files.sh failure fails the target instead of scanning nothing.
test_changed_files_failure_fails() {
    local c; c=$(new_clone)
    echo "x=1" >>"$c/config/app.env"
    commit_all "$c" x
    git -C "$c" update-ref -d refs/remotes/origin/develop
    run_target "$c"
    if [[ $RC -ne 0 && "$OUT" == *"refusing to report a secret-scan pass"* ]]; then
        _pass "a changed-files.sh failure fails security-precommit"
    else
        _fail "changed-files.sh failure: rc=$RC"
        echo "$OUT" | tail -15 | sed 's/^/    /'
    fi
}

test_clean_change_passes
test_secret_added_then_removed
test_secret_with_rename
test_secret_in_merge_commit
test_staged_secret
test_changed_files_failure_fails

echo ""
echo "security-precommit_test.sh: ${PASS_COUNT} passed, ${FAIL_COUNT} failed"
[[ $FAIL_COUNT -eq 0 ]]
