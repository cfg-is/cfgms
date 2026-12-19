#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# Tests for scripts/check-migration-prefixes.sh.
#
# Each case builds a throwaway migrations directory under one temporary root
# (removed on exit) and runs the checker against it. The last cases run the
# checker against the real migrations directory with no argument.
#
# Usage: bash scripts/check-migration-prefixes_test.sh

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKER="$REPO_ROOT/scripts/check-migration-prefixes.sh"

PASS=0
FAIL=0

pass() {
    echo "  ✅ $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "  ❌ $1"
    FAIL=$((FAIL + 1))
}

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

# make_dir <name> <file>... creates $TMP_ROOT/<name> holding the given
# (empty) files and echoes its path.
make_dir() {
    local d="$TMP_ROOT/$1"
    shift
    mkdir -p "$d"
    local f
    for f in "$@"; do
        : >"$d/$f"
    done
    echo "$d"
}

# run_checker <args>... runs the checker, storing exit code in RC and the
# combined output in OUT.
run_checker() {
    OUT="$(bash "$CHECKER" "$@" 2>&1)"
    RC=$?
}

# expect_rc <want> <label>
expect_rc() {
    if [[ $RC -eq $1 ]]; then
        pass "$2: exit $1"
    else
        fail "$2: want exit $1, got $RC; output: $OUT"
    fi
}

# expect_out <text> <label>
expect_out() {
    if [[ "$OUT" == *"$1"* ]]; then
        pass "$2: output names '$1'"
    else
        fail "$2: output does not name '$1'; output: $OUT"
    fi
}

echo "check-migration-prefixes.sh tests"

# --- contiguous fixture starting above 001 passes --------------------------
d=$(make_dir ok 005_a.sql 006_b.sql 007_c.sql)
run_checker "$d"
expect_rc 0 "contiguous 005-007"
expect_out "005 to 007" "contiguous 005-007"
lines=$(printf '%s\n' "$OUT" | wc -l)
if [[ $lines -eq 1 ]]; then
    pass "contiguous 005-007: prints one line"
else
    fail "contiguous 005-007: want one line, got $lines: $OUT"
fi

# --- duplicate prefix ------------------------------------------------------
d=$(make_dir dup 003_a.sql 004_first.sql 004_second.sql 005_c.sql)
run_checker "$d"
expect_rc 1 "duplicate 004"
expect_out "004_first.sql" "duplicate 004"
expect_out "004_second.sql" "duplicate 004"
expect_out "duplicate prefix 004" "duplicate 004"

# --- gap -------------------------------------------------------------------
d=$(make_dir gap 003_a.sql 004_b.sql 006_d.sql)
run_checker "$d"
expect_rc 1 "gap at 005"
expect_out "no migration with prefix 005" "gap at 005"

# A gap whose missing number would read as octal (008, 009) is still named.
d=$(make_dir gap_octal 007_a.sql 009_c.sql)
run_checker "$d"
expect_rc 1 "gap at 008"
expect_out "no migration with prefix 008" "gap at 008"

# --- malformed names -------------------------------------------------------
d=$(make_dir malformed_word 003_a.sql 004_b.sql notes.sql)
run_checker "$d"
expect_rc 1 "name without a prefix"
expect_out "notes.sql" "name without a prefix"

d=$(make_dir malformed_two 003_a.sql 04_b.sql)
run_checker "$d"
expect_rc 1 "two-digit prefix"
expect_out "04_b.sql" "two-digit prefix"

d=$(make_dir malformed_four 003_a.sql 0004_b.sql)
run_checker "$d"
expect_rc 1 "four-digit prefix"
expect_out "0004_b.sql" "four-digit prefix"

d=$(make_dir malformed_dash 003_a.sql 004-b.sql)
run_checker "$d"
expect_rc 1 "prefix followed by - not _"
expect_out "004-b.sql" "prefix followed by - not _"

d=$(make_dir malformed_noext 003_a.sql 004_b)
run_checker "$d"
expect_rc 1 "name without .sql"
expect_out "004_b" "name without .sql"

d=$(make_dir malformed_bak 003_a.sql 004_b.sql 004_b.sql.bak)
run_checker "$d"
expect_rc 1 "stray backup file"
expect_out "004_b.sql.bak" "stray backup file"

d=$(make_dir malformed_nothing 003_a.sql 004_.sql)
run_checker "$d"
expect_rc 1 "nothing after the prefix"
expect_out "004_.sql" "nothing after the prefix"

d=$(make_dir malformed_space 003_a.sql "004_b c.sql")
run_checker "$d"
expect_rc 1 "space in the name"

# --- entries that are not regular files ------------------------------------
d=$(make_dir subdir 003_a.sql)
mkdir "$d/004_b.sql"
run_checker "$d"
expect_rc 1 "subdirectory named like a migration"
expect_out "not a regular file: 004_b.sql" "subdirectory named like a migration"

d=$(make_dir dangling 003_a.sql)
ln -s "$TMP_ROOT/no-such-target" "$d/004_b.sql"
run_checker "$d"
expect_rc 1 "dangling symlink"
expect_out "not a regular file: 004_b.sql" "dangling symlink"

# --- several problems in one directory are all reported --------------------
d=$(make_dir several 007_a.sql 008_x.sql 008_y.sql 010_c.sql notes.txt)
run_checker "$d"
expect_rc 1 "several problems"
expect_out "duplicate prefix 008: 008_x.sql, 008_y.sql" "several problems"
expect_out "no migration with prefix 009" "several problems"
expect_out "notes.txt" "several problems"
expect_out "3 problem(s)" "several problems"

# --- empty directory -------------------------------------------------------
d=$(make_dir empty)
run_checker "$d"
expect_rc 1 "empty directory"
expect_out "no migration files" "empty directory"

d=$(make_dir dot_only)
: >"$d/.gitkeep"
run_checker "$d"
expect_rc 1 "directory with only a dot entry"
expect_out "no migration files" "directory with only a dot entry"

# --- usage errors ----------------------------------------------------------
run_checker "$TMP_ROOT/does-not-exist"
expect_rc 2 "missing directory"

run_checker "$TMP_ROOT/ok" "$TMP_ROOT/ok"
expect_rc 2 "two arguments"

# --- the real migrations directory, default argument -----------------------
start=$(date +%s%N)
run_checker
end=$(date +%s%N)
expect_rc 0 "real migrations directory"
expect_out "003 to" "real migrations directory"
lines=$(printf '%s\n' "$OUT" | wc -l)
if [[ $lines -eq 1 ]]; then
    pass "real migrations directory: prints one line"
else
    fail "real migrations directory: want one line, got $lines: $OUT"
fi
elapsed_ms=$(((end - start) / 1000000))
if [[ $elapsed_ms -lt 2000 ]]; then
    pass "real migrations directory: ran in ${elapsed_ms}ms (< 2000ms)"
else
    fail "real migrations directory: ran in ${elapsed_ms}ms (want < 2000ms)"
fi

echo ""
echo "Passed: $PASS  Failed: $FAIL"
[[ $FAIL -eq 0 ]]
