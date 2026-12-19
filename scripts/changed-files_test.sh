#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# changed-files_test.sh — Tests for scripts/changed-files.sh.
#
# changed-files.sh feeds the changed-file gates (security-precommit's secret
# scan and check-architecture's first block). An empty or short list makes
# those gates pass without scanning, so every case here asserts the exact list.
# Fixtures are real git repositories: an "origin" with a main branch and a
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

# new_clone prints the path of a clone whose origin has main with base.txt
# and old.txt committed; the clone is checked out at origin/main.
new_clone() {
    local origin clone
    origin="$(mktemp -d "$SCRATCH/origin.XXXXXX")"
    git -C "$origin" init -q -b main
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
    expect_list "HEAD at base with staged change lists the added and modified files (a deleted file has nothing to scan)" \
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
# The base defaults to main; an explicit CFGMS_BASE_BRANCH still wins. The
# origin has main and develop at different commits: develop forks at the base
# commit and adds develop-only.txt, main then adds main-only.txt, and the change
# x.txt is committed on a branch from origin/main.
test_default_and_explicit_base() {
    local c origin fork main_tip
    c=$(new_clone)
    origin=$(git -C "$c" remote get-url origin)
    fork=$(git -C "$origin" rev-parse HEAD)
    git -C "$origin" checkout -q -b develop
    echo d >"$origin/develop-only.txt"
    git -C "$origin" add develop-only.txt
    git -C "$origin" commit -q -m develop-only
    git -C "$origin" checkout -q main
    echo m >"$origin/main-only.txt"
    git -C "$origin" add main-only.txt
    git -C "$origin" commit -q -m main-only
    main_tip=$(git -C "$origin" rev-parse HEAD)
    git -C "$c" fetch -q origin
    git -C "$c" checkout -q -b feature origin/main
    echo x >"$c/x.txt"
    git -C "$c" add x.txt
    git -C "$c" commit -q -m x

    run_in "$c" CFGMS_VALIDATOR=1 --
    expect_list "CFGMS_BASE_BRANCH unset measures against origin/main" "x.txt"
    run_in "$c" CFGMS_VALIDATOR=1 -- --merge-base
    expect_list "CFGMS_BASE_BRANCH unset: --merge-base is the main merge base" "$main_tip"
    run_in "$c" --
    expect_list "CFGMS_BASE_BRANCH unset on a dev machine measures against main" "x.txt"
    run_in "$c" -- --merge-base
    expect_list "CFGMS_BASE_BRANCH unset on a dev machine: --merge-base is the main merge base" "$main_tip"

    run_in "$c" CFGMS_VALIDATOR=1 CFGMS_BASE_BRANCH=develop --
    expect_list "CFGMS_BASE_BRANCH=develop measures against origin/develop" "main-only.txt
x.txt"
    run_in "$c" CFGMS_VALIDATOR=1 CFGMS_BASE_BRANCH=develop -- --merge-base
    expect_list "CFGMS_BASE_BRANCH=develop: --merge-base is the develop merge base" "$fork"
}

# Fail closed: no merge base under the validator, never an empty list.
test_no_merge_base_validator_fails() {
    local c; c=$(new_clone)
    git -C "$c" update-ref -d refs/remotes/origin/main
    git -C "$c" branch -q -m main feature 2>/dev/null || true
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

# A rename is listed under its new path, staged or committed (a rename filter
# that drops R would leave a rename-only change with an empty list).
test_renames() {
    local c; c=$(new_clone)
    git -C "$c" mv old.txt renamed-staged.txt
    run_in "$c" CFGMS_VALIDATOR=1 --
    expect_list "a staged rename is listed under its new path" "renamed-staged.txt"

    c=$(new_clone)
    git -C "$c" checkout -q -b feature
    git -C "$c" mv old.txt renamed-committed.txt
    git -C "$c" commit -q -m rename
    run_in "$c" CFGMS_VALIDATOR=1 --
    expect_list "a committed rename is listed under its new path" "renamed-committed.txt"
}

# A deletion-only range: nothing to list, but the merge base is still printed,
# so the history scans of the range still run.
test_deletion_only_range() {
    local c mb; c=$(new_clone)
    mb=$(git -C "$c" rev-parse HEAD)
    git -C "$c" checkout -q -b feature
    git -C "$c" rm -q old.txt
    git -C "$c" commit -q -m delete
    run_in "$c" CFGMS_VALIDATOR=1 --
    expect_list "a deletion-only range lists no files and exits 0" ""
    run_in "$c" CFGMS_VALIDATOR=1 -- --merge-base
    expect_list "a deletion-only range still prints the merge base for the range scans" "$mb"
}

# -z lists any file name NUL-terminated; the default mode prints non-ASCII
# names unquoted.
test_unusual_names() {
    local c; c=$(new_clone)
    git -C "$c" checkout -q -b feature
    mkdir -p "$c/pkg"
    echo 1 >"$c/pkg/a b.go"
    echo 2 >"$c/pkg/caf$(printf '\xc3\xa9').go"
    echo 3 >"$c/pkg/new"$'\n'"line.go"
    git -C "$c" add -A pkg
    git -C "$c" commit -q -m names
    local got want
    got=$(cd "$c" && CFGMS_VALIDATOR=1 bash "$SCRIPT" -z | od -An -c | tr -s ' \n' ' ')
    want=$(printf 'pkg/a b.go\0pkg/caf\xc3\xa9.go\0pkg/new\nline.go\0' | LC_ALL=C sort -z | od -An -c | tr -s ' \n' ' ')
    if [[ "$got" == "$want" ]]; then
        _pass "-z lists names with a space, non-ASCII bytes and a newline, NUL-terminated"
    else
        _fail "-z output: got [$got] want [$want]"
    fi
    run_in "$c" CFGMS_VALIDATOR=1 --
    if grep -qxF "pkg/caf$(printf '\xc3\xa9').go" <<<"$OUT" && grep -qxF 'pkg/a b.go' <<<"$OUT"; then
        _pass "the line mode prints non-ASCII names unquoted"
    else
        _fail "the line mode quoted or dropped a name: [$OUT]"
    fi
}

# Under the validator only origin/<base> counts; a dev machine may fall back
# to the local branch.
test_local_branch_fallback() {
    local c; c=$(new_clone)
    git -C "$c" checkout -q -b feature
    echo f >"$c/f.txt"
    git -C "$c" add f.txt
    git -C "$c" commit -q -m f
    git -C "$c" update-ref -d refs/remotes/origin/main
    run_in "$c" CFGMS_VALIDATOR=1 --
    if [[ $RC -eq 2 && -z "$OUT" ]]; then
        _pass "under CFGMS_VALIDATOR=1 a local main is not used in place of origin/main"
    else
        _fail "validator local-branch fallback: rc=$RC out=[$OUT]"
    fi
    run_in "$c" --
    expect_list "a dev machine falls back to the local main branch" "f.txt"
}

# A shallow clone: the validator refuses it; a dev machine lists staged files.
test_shallow_clone() {
    local c origin shallow
    c=$(new_clone)
    origin=$(git -C "$c" remote get-url origin)
    echo more >"$origin/more.txt"
    git -C "$origin" add more.txt
    git -C "$origin" commit -q -m more
    shallow="$(mktemp -d "$SCRATCH/shallow.XXXXXX")"
    git clone -q --depth 1 "file://$origin" "$shallow"
    echo s >"$shallow/s.txt"
    git -C "$shallow" add s.txt
    run_in "$shallow" CFGMS_VALIDATOR=1 --
    if [[ $RC -eq 2 && -z "$OUT" && "$ERR" == *shallow* ]]; then
        _pass "a shallow clone is refused under CFGMS_VALIDATOR=1"
    else
        _fail "shallow clone under validator: rc=$RC out=[$OUT] err=[$ERR]"
    fi
    run_in "$shallow" --
    expect_list "a shallow clone on a dev machine lists the staged files" "s.txt"
}

# HEAD at the merge base with nothing staged holds no change: the validator
# refuses it instead of passing every gate on an empty list.
test_empty_validator_clone() {
    local c; c=$(new_clone)
    run_in "$c" CFGMS_VALIDATOR=1 --
    if [[ $RC -eq 2 && -z "$OUT" && "$ERR" == *"holds no change"* ]]; then
        _pass "HEAD at the merge base with nothing staged is refused under CFGMS_VALIDATOR=1"
    else
        _fail "empty validator clone: rc=$RC out=[$OUT] err=[$ERR]"
    fi
    run_in "$c" --
    expect_list "HEAD at the merge base with nothing staged lists nothing on a dev machine" ""
}

# check-architecture consumes the -z list end to end. One commit holds a
# violation of every first-block rule, each in a file whose name has a space, a
# newline, non-ASCII bytes, a leading dash or a double quote; every rule must
# fire and name its file.
arch_fixture() {
    local c; c=$(new_clone)
    mkdir -p "$c/scripts" "$c/features/x"
    cp "$REPO_ROOT/Makefile" "$c/Makefile"
    cp "$SCRIPT" "$c/scripts/changed-files.sh"
    printf 'module example.invalid/x\n\ngo 1.22\n' >"$c/go.mod"
    git -C "$c" add -A
    git -C "$c" commit -q -m "fixture base"
    git -C "$c" update-ref refs/remotes/origin/main HEAD
    git -C "$c" checkout -q -b feature
    printf 'package x\n\nimport "crypto/tls"\n\nvar c = tls.Config{}\n' >"$c/features/x/a b.go"
    printf 'package x\n\nimport "crypto/tls"\n\nvar k, _ = tls.LoadX509KeyPair("", "")\n' >"$c/features/x/c"$'\n'"d.go"
    printf 'package x\n\nimport "crypto/x509"\n\nvar p = x509.NewCertPool()\n' >"$c/features/x/caf$(printf '\xc3\xa9').go"
    printf 'package x\n\nimport "database/sql"\n\nvar d, _ = sql.Open("", "")\n' >"$c/features/x/-rf.go"
    printf 'package x\n\nvar l = logrus.New()\n' >"$c/features/x/q\"uote.go"
    printf 'package x\n\nvar e = smtp.SendMail\n' >"$c/features/x/t	ab.go"
    printf 'package x\n\ntype MyCache struct{}\n' >"$c/features/x/c ache.go"
    printf 'package x\n\nvar pw = "cfgms_test_password"\n' >"$c/features/x/p w.go"
    git -C "$c" add -A
    git -C "$c" commit -q -m names
    printf '%s' "$c"
}

test_check_architecture_unusual_names() {
    local c; c=$(arch_fixture)
    RC=0
    OUT=$(CFGMS_VALIDATOR=1 make --no-print-directory -C "$c" check-architecture 2>&1) || RC=$?
    local want ok=true
    for want in "Found direct tls.Config{} creation" "Found tls.LoadX509KeyPair()" \
        "Found x509.NewCertPool()" "Found storage implementation" "Found logger creation" \
        "Found notification implementation" "Found custom Cache type" "Found hardcoded passwords" \
        "features/x/a b.go" "d.go" "features/x/caf$(printf '\xc3\xa9').go" "features/x/-rf.go" \
        "features/x/q\"uote.go" "features/x/t	ab.go" "features/x/c ache.go" "features/x/p w.go" \
        "Found 8 central provider violation(s)"; do
        if [[ "$OUT" != *"$want"* ]]; then
            _fail "check-architecture over unusual names: missing [$want]"
            ok=false
        fi
    done
    if [[ $RC -eq 0 ]]; then
        _fail "check-architecture over unusual names exited 0"
        ok=false
    fi
    $ok && _pass "check-architecture fires every first-block rule on files with a space, newline, tab, non-ASCII, leading dash and quote in the name"
    $ok || echo "$OUT" | sed -n '/Checking TLS/,/central provider violation/p' | head -40 | sed 's/^/    /'
}

# A listed Go file missing from the working tree: the validator fails; a dev
# machine names it, skips it and still checks the rest.
test_check_architecture_unreadable_file() {
    local c; c=$(arch_fixture)
    rm -f -- "$c/features/x/a b.go"
    RC=0
    OUT=$(CFGMS_VALIDATOR=1 make --no-print-directory -C "$c" check-architecture 2>&1) || RC=$?
    if [[ $RC -ne 0 && "$OUT" == *"changed Go files listed but not readable in the working tree"* && "$OUT" == *"a\ b.go"* ]]; then
        _pass "a listed Go file missing from the working tree fails check-architecture under CFGMS_VALIDATOR=1"
    else
        _fail "validator unreadable file: rc=$RC"
        echo "$OUT" | sed -n '/Checking TLS/,/Checking storage/p' | head -12 | sed 's/^/    /'
    fi
    RC=0
    OUT=$(make --no-print-directory -C "$c" check-architecture 2>&1) || RC=$?
    if [[ $RC -ne 0 && "$OUT" == *"are not checked"* && "$OUT" == *"a\ b.go"* && "$OUT" == *"Found storage implementation"* && "$OUT" != *"Found direct tls.Config{} creation"* ]]; then
        _pass "on a dev machine a missing file is named and skipped and the other files are still checked"
    else
        _fail "dev-machine unreadable file: rc=$RC"
        echo "$OUT" | sed -n '/Checking TLS/,/Checking storage/p' | head -12 | sed 's/^/    /'
    fi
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
test_default_and_explicit_base
test_no_merge_base_validator_fails
test_renames
test_deletion_only_range
test_unusual_names
test_local_branch_fallback
test_shallow_clone
test_empty_validator_clone
test_check_architecture_unusual_names
test_check_architecture_unreadable_file
test_invalid_base_branch
test_not_a_repo_and_usage

echo ""
echo "changed-files_test.sh: ${PASS_COUNT} passed, ${FAIL_COUNT} failed"
[[ $FAIL_COUNT -eq 0 ]]
