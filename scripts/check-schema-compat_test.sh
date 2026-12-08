#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# Tests for scripts/check-schema-compat.sh (Issue #6097, Epic #5978).
#
# Builds two `git worktree`s of the current commit as the base and head trees,
# patches them (the patches touch only those temporary trees, never the
# repository tree) and runs the real check against the real test Postgres:
#
#   1. a head that drops a column the base code reads      -> direction A FAIL, exit 1
#   2. a head that adds a nullable column                  -> both PASS, exit 0
#   3. a base without the keep-schema mode                 -> NOT RUN, exit 2
#   4. an unreachable database                             -> NOT RUN, exit 2
#   5. a base whose suite drops a table                    -> FAIL: suite rebuilt the schema
#   6. every database test skipped (-short)                -> NOT RUN, exit 2
#   7. a suite in which no store test passes               -> NOT RUN, exit 2
#   8. psql missing from PATH                              -> NOT RUN, exit 2
#   9. an apply step fails with a known error              -> direction B FAIL, exit 1,
#                                                             the error text is printed
#  10. the failure diagnostics                             -> the start-time query returns
#                                                             a timestamp; with no docker the
#                                                             log tail is one "unavailable" line
#
# A case that records a failure then prints, after its failure lines, the Postgres
# test server's start time (SELECT pg_postmaster_start_time()) read before and
# after the case, so a server restart during the case shows, and the last
# PG_LOG_TAIL lines of the cfgms-postgres-test container log (docker logs), or one
# "postgres log unavailable" line when docker or the container is not there. A
# case with no failure prints nothing extra.
#
# Each run is narrowed with CFGMS_SCHEMA_COMPAT_TEST_RUN to the node registry and
# config store tests, because the check runs several times here.
#
# Needs psql, go, jq and git on PATH and the Postgres test service, with the
# CFGMS_TEST_DB_* variables exported (.env.test). Unlike the fixture-only suites
# under scripts/, it therefore runs in the postgres-integration job of
# .github/workflows/cross-platform-build.yml, not from scripts/test-scripts.sh.
# It fails, never skips, when its preconditions are missing.
#
# Usage: bash scripts/check-schema-compat_test.sh

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECKER="$REPO_ROOT/scripts/check-schema-compat.sh"
PKG_REL="pkg/storage/providers/database"

# The Postgres test container (container_name of the postgres-test service in
# docker-compose.test.yml) and how many of its log lines a failing case prints.
PG_CONTAINER="cfgms-postgres-test"
PG_LOG_TAIL=200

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

for tool in psql go jq git; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: $tool is required on PATH" >&2
        exit 1
    fi
done
if [[ -z "${CFGMS_TEST_DB_PASSWORD:-}" ]]; then
    echo "ERROR: CFGMS_TEST_DB_PASSWORD is not set (source .env.test with set -a)" >&2
    exit 1
fi

# The narrow suite: node registry and config store tests.
NARROW_RUN='TestDatabaseNodeRegistryStore_|TestDatabaseConfigStore_'

TMP="$(mktemp -d)"
BASE="$TMP/base"
HEAD="$TMP/head"
cleanup() {
    local wt
    for wt in "$BASE" "$HEAD"; do
        git -C "$REPO_ROOT" worktree remove --force "$wt" >/dev/null 2>&1 || true
    done
    git -C "$REPO_ROOT" worktree prune >/dev/null 2>&1 || true
    rm -rf "$TMP"
}
trap cleanup EXIT

git -C "$REPO_ROOT" worktree add --detach "$BASE" HEAD >/dev/null 2>&1
git -C "$REPO_ROOT" worktree add --detach "$HEAD" HEAD >/dev/null 2>&1

# restore_trees puts both worktrees back to the commit.
restore_trees() {
    local wt
    for wt in "$BASE" "$HEAD"; do
        git -C "$wt" checkout --quiet -- .
        git -C "$wt" clean --quiet -fd
    done
}

# insert_after_anchor <tree> <statement>: add a SQL statement to
# CreateNodeRegistryTable, after its last ALTER TABLE line. Fails the run when the
# anchor is gone, so a drifted anchor is loud rather than a silently unpatched pass.
ANCHOR='ADD COLUMN IF NOT EXISTS started_at TIMESTAMP WITH TIME ZONE;'
insert_after_anchor() {
    local tree="$1" statement="$2" file="$1/$PKG_REL/schemas.go"
    if [[ "$(grep -cF "$ANCHOR" "$file")" -ne 1 ]]; then
        echo "ERROR: patch anchor not found exactly once in $file" >&2
        exit 1
    fi
    awk -v anchor="$ANCHOR" -v add="$statement" \
        '{ print } index($0, anchor) { print "\t\t" add }' "$file" >"$file.patched"
    mv "$file.patched" "$file"
    if ! grep -qF "$statement" "$file"; then
        echo "ERROR: patch did not apply to $file" >&2
        exit 1
    fi
}

# run_check [VAR=value ...]: run the check on the two worktrees. Sets
# RC and OUT (stdout and stderr together).
RC=0
OUT=""
run_check() {
    RC=0
    OUT="$(env CFGMS_SCHEMA_COMPAT_TEST_RUN="$NARROW_RUN" "$@" \
        "$CHECKER" --base-dir "$BASE" --head-dir "$HEAD" 2>&1)" || RC=$?
}

expect_rc() {
    local want="$1" label="$2"
    if [[ "$RC" -eq "$want" ]]; then
        pass "$label: exit $want"
    else
        fail "$label: want exit $want, got $RC"
        echo "$OUT" | tail -n 30 | sed 's/^/      /'
    fi
}

expect_out() {
    local needle="$1" label="$2"
    if grep -qF -- "$needle" <<<"$OUT"; then
        pass "$label: prints '$needle'"
    else
        fail "$label: output lacks '$needle'"
        echo "$OUT" | tail -n 30 | sed 's/^/      /'
    fi
}

# pg_start_time prints the test server's pg_postmaster_start_time(), or
# `unreachable` when the query fails. It reads the real server: the connection
# comes from this script's own CFGMS_TEST_DB_* environment (the checker's
# defaults), never from a case's per-run override. The password reaches psql only
# as PGPASSWORD in that one process's environment. Always returns 0.
pg_start_time() {
    local t=""
    if t="$(PGPASSWORD="${CFGMS_TEST_DB_PASSWORD:-}" PGCONNECT_TIMEOUT=10 psql -X -q -w -At \
        -h "${CFGMS_TEST_DB_HOST:-localhost}" -p "${CFGMS_TEST_DB_PORT:-5432}" \
        -U "${CFGMS_TEST_DB_USER:-cfgms_test}" -d "${CFGMS_TEST_DB_NAME:-cfgms_test}" \
        -c 'SELECT pg_postmaster_start_time()' 2>/dev/null)" && [[ -n "$t" ]]; then
        echo "${t%%$'\n'*}"
    else
        echo "unreachable"
    fi
    return 0
}

# pg_log_tail prints the last PG_LOG_TAIL lines of the Postgres test container's
# log (stdout and stderr together), indented under a header line, or exactly one
# `  diagnostics: postgres log unavailable (<reason>)` line when docker is not on
# PATH or `docker logs` fails. It prints that log and nothing else: never the
# container's settings or environment. Always returns 0.
pg_log_tail() {
    local log="" reason=""
    if ! command -v docker >/dev/null 2>&1; then
        echo "  diagnostics: postgres log unavailable (docker is not on PATH)"
        return 0
    fi
    if ! log="$(docker logs --tail "$PG_LOG_TAIL" "$PG_CONTAINER" 2>&1)"; then
        reason="${log%%$'\n'*}"
        echo "  diagnostics: postgres log unavailable (docker logs $PG_CONTAINER failed: ${reason:-no output})"
        return 0
    fi
    echo "  diagnostics: last $PG_LOG_TAIL lines of the $PG_CONTAINER log:"
    if [[ -n "$log" ]]; then
        printf '%s\n' "$log" | sed 's/^/    /' || true
    fi
    return 0
}

# case_begin <N> / case_end bracket every case. case_end prints the server start
# time before and after the case and the log tail, only when the case grew FAIL.
CASE_NUM=""
CASE_FAIL_BEFORE=0
CASE_START_TIME=""
case_begin() {
    CASE_NUM="$1"
    CASE_FAIL_BEFORE="$FAIL"
    CASE_START_TIME="$(pg_start_time)"
}
case_end() {
    if ((FAIL > CASE_FAIL_BEFORE)); then
        echo "  diagnostics (case $CASE_NUM): postgres start time before: $CASE_START_TIME, after: $(pg_start_time)"
        pg_log_tail
    fi
    return 0
}

echo "🧪 scripts/check-schema-compat.sh"
echo "=================================="

# --- 1. breaking head: drops a column the base code reads ------------------
echo "case 1: head drops a column the base revision's stores read"
case_begin 1
restore_trees
# `address` rather than `version`: the base code's own CreateNodeRegistryTable
# re-adds `version` with ADD COLUMN IF NOT EXISTS, which would mask the drop.
insert_after_anchor "$HEAD" 'ALTER TABLE cfgms_node_registry DROP COLUMN address;'
run_check
expect_rc 1 "breaking head"
expect_out "A (base code, head schema): FAIL" "breaking head"
expect_out "failing tests" "breaking head"
# A failing suite test's own output follows its name.
expect_out "        --- FAIL: TestDatabase" "breaking head"
case_end

# --- 2. expand-only head: adds a nullable column ---------------------------
echo "case 2: head adds a nullable column"
case_begin 2
restore_trees
insert_after_anchor "$HEAD" 'ALTER TABLE cfgms_node_registry ADD COLUMN IF NOT EXISTS compat_probe TEXT;'
run_check
expect_rc 0 "expand-only head"
expect_out "A (base code, head schema): PASS" "expand-only head"
expect_out "B (head code, base schema): PASS" "expand-only head"
case_end

# --- 3. base revision without keep-schema mode -----------------------------
echo "case 3: base revision lacks the keep-schema mode"
case_begin 3
restore_trees
sed -i 's/"CFGMS_TEST_KEEP_SCHEMA"/"CFGMS_TEST_NO_SUCH_MODE"/' "$BASE/$PKG_REL"/*_test.go
if grep -qF '"CFGMS_TEST_KEEP_SCHEMA"' "$BASE/$PKG_REL"/*_test.go; then
    echo "ERROR: keep-schema patch did not apply" >&2
    exit 1
fi
run_check
expect_rc 2 "missing harness"
expect_out "NOT RUN: base revision lacks the compat harness" "missing harness"
case_end

# --- 4. unreachable database -----------------------------------------------
echo "case 4: the database is unreachable"
case_begin 4
restore_trees
# Port 1 is never a Postgres server; this is the only value that differs.
run_check CFGMS_TEST_DB_PORT=1
expect_rc 2 "unreachable database"
expect_out "NOT RUN" "unreachable database"
expect_out "unreachable" "unreachable database"
case_end

# --- 5. a suite that drops a table -----------------------------------------
echo "case 5: a base test drops a table"
case_begin 5
restore_trees
cat >"$BASE/$PKG_REL/zz_compat_selftest_drop_test.go" <<'GO'
package database

import "testing"

// TestCompatSelfTestDropsTable stands in for a test that rebuilds the schema.
func TestCompatSelfTestDropsTable(t *testing.T) {
	db := getTestDB(t)
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`DROP TABLE IF EXISTS cfgms_node_registry`); err != nil {
		t.Fatal(err)
	}
}
GO
NARROW_SAVED="$NARROW_RUN"
NARROW_RUN="$NARROW_RUN|TestCompatSelfTestDropsTable"
run_check
NARROW_RUN="$NARROW_SAVED"
expect_rc 1 "schema-rebuilding suite"
expect_out "FAIL: suite rebuilt the schema" "schema-rebuilding suite"
expect_out "cfgms_node_registry" "schema-rebuilding suite"
case_end

# --- 6. every database test skipped ----------------------------------------
echo "case 6: -short skips every database test"
case_begin 6
restore_trees
run_check GOFLAGS=-short
expect_rc 2 "all tests skipped"
expect_out "NOT RUN" "all tests skipped"
if grep -qE '^[AB] \(.*\): PASS' <<<"$OUT"; then
    fail "all tests skipped: a direction was reported PASS"
else
    pass "all tests skipped: no direction reported PASS"
fi
case_end

# --- 7. a suite in which no store test passes ------------------------------
echo "case 7: the suite selects only a test that never opens the database"
case_begin 7
restore_trees
NARROW_SAVED="$NARROW_RUN"
NARROW_RUN='^TestDatabaseProvider_ClusterCapable_True$'
run_check
NARROW_RUN="$NARROW_SAVED"
expect_rc 2 "no store test passed"
expect_out "NOT RUN: no database store test passed" "no store test passed"
case_end

# --- 8. psql is not on PATH ------------------------------------------------
echo "case 8: psql is missing"
case_begin 8
restore_trees
EMPTY_BIN="$TMP/empty-bin"
mkdir -p "$EMPTY_BIN"
RC=0
OUT="$(PATH="$EMPTY_BIN" "$BASH" "$CHECKER" --base-dir "$BASE" --head-dir "$HEAD" 2>&1)" || RC=$?
expect_rc 2 "psql missing"
expect_out "NOT RUN: required tool 'psql' is not on PATH" "psql missing"
case_end

# --- 9. an apply step fails with a known error -----------------------------
echo "case 9: an apply step fails with a known error"
case_begin 9
restore_trees
# The apply test finds every Create*Store method of the provider by reflection,
# so this method makes the BASE tree's apply step (direction B) fail.
cat >"$BASE/$PKG_REL/zz_compat_selftest_fail_store_test.go" <<'GO'
package database

import "errors"

// CreateCompatSelfTestFailStore stands in for a store whose creation fails.
func (p *DatabaseProvider) CreateCompatSelfTestFailStore(config map[string]interface{}) (interface{}, error) {
	return nil, errors.New("compat-selftest-sentinel-apply-error")
}
GO
run_check
expect_rc 1 "failing apply step"
expect_out "B (head code, base schema): FAIL" "failing apply step"
expect_out "CreateCompatSelfTestFailStore failed" "failing apply step"
expect_out "compat-selftest-sentinel-apply-error" "failing apply step"
# The name keeps its own line, and the error is in the indented block under it.
if grep -A 20 -xF -- '    TestSchemaCompat_ApplyAllStores' <<<"$OUT" |
    grep -qE '^ {8}.*compat-selftest-sentinel-apply-error'; then
    pass "failing apply step: the error is printed under the test's name"
else
    fail "failing apply step: the error is not printed under the test's name"
    echo "$OUT" | tail -n 30 | sed 's/^/      /'
fi
case_end

# --- 10. the failure diagnostics -------------------------------------------
echo "case 10: the failure diagnostics"
case_begin 10
TS_RE='^[0-9]{4}-[0-9]{2}-[0-9]{2} '
DIAG_TIME="$(pg_start_time)"
if [[ "$DIAG_TIME" =~ $TS_RE ]]; then
    pass "failure diagnostics: the server start time is a timestamp"
else
    fail "failure diagnostics: the server start time is '$DIAG_TIME', not a timestamp"
fi
EMPTY_BIN="$TMP/empty-bin"
mkdir -p "$EMPTY_BIN"
DIAG_RC=0
DIAG_OUT="$(PATH="$EMPTY_BIN" pg_log_tail)" || DIAG_RC=$?
if [[ "$DIAG_RC" -eq 0 ]]; then
    pass "failure diagnostics: the log tail without docker returns 0"
else
    fail "failure diagnostics: the log tail without docker returned $DIAG_RC"
fi
if [[ -n "$DIAG_OUT" && "$DIAG_OUT" != *$'\n'* && "$DIAG_OUT" == *"postgres log unavailable"* ]]; then
    pass "failure diagnostics: the log tail without docker is one 'postgres log unavailable' line"
else
    fail "failure diagnostics: the log tail without docker is not one 'postgres log unavailable' line"
    printf '%s\n' "$DIAG_OUT" | sed 's/^/      /'
fi
# A case that grew FAIL prints the start-time line first. Run case_end in a
# subshell with FAIL raised there, so this script's own count is untouched.
DIAG_OUT="$(
    FAIL=$((FAIL + 1))
    case_end
)"
DIAG_LINE_RE='^  diagnostics \(case 10\): postgres start time before: [0-9]{4}-[0-9]{2}-[0-9]{2} .*, after: ([0-9]{4}-[0-9]{2}-[0-9]{2} .*|unreachable)$'
if [[ "${DIAG_OUT%%$'\n'*}" =~ $DIAG_LINE_RE ]]; then
    pass "failure diagnostics: a failing case prints the start time before and after it"
else
    fail "failure diagnostics: a failing case does not print the start time line"
    echo "      ${DIAG_OUT%%$'\n'*}"
fi
# A case with no failure prints nothing extra.
DIAG_OUT="$(
    CASE_FAIL_BEFORE="$FAIL"
    case_end
)"
if [[ -z "$DIAG_OUT" ]]; then
    pass "failure diagnostics: a case with no failure prints nothing"
else
    fail "failure diagnostics: a case with no failure printed diagnostics"
fi
case_end

echo
echo "Passed: $PASS  Failed: $FAIL"
if [[ "$FAIL" -ne 0 ]]; then
    exit 1
fi
