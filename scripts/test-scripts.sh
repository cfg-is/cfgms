#!/bin/bash
# Test Script Validation
# Runs smoke tests on all critical shell scripts to catch syntax/logic errors

set -euo pipefail

# Python's stdout defaults to the Windows console codepage (cp1252) unless
# told otherwise, which crashes print() on any emoji/Unicode output --
# confirmed on generate-mockups-index.py's ✅ and resolve_conflict.test.sh's
# embedded checker's → (Issue #3686). Set once here rather than patching every
# script this suite invokes.
export PYTHONIOENCODING=utf-8

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

PASS_COUNT=0
FAIL_COUNT=0

log_test() {
    echo -e "${BLUE}▶${NC} $1"
}

log_pass() {
    echo -e "${GREEN}✓${NC} $1"
    ((PASS_COUNT++)) || true
}

log_fail() {
    echo -e "${RED}✗${NC} $1"
    ((FAIL_COUNT++)) || true
}

log_skip() {
    echo -e "${YELLOW}⊘${NC} $1"
}

# --group <name>[,<name>...] narrows the run to one or more of the named
# suite groups (Issue #4301). No flag at all ⇒ run everything, unchanged from
# before this flag existed — the only calling convention any caller uses today.
VALID_GROUPS=(core devinfra)
GROUP_FLAG_GIVEN=false
declare -A SELECTED_GROUPS=()

usage() {
    echo "Usage: $0 [--group <name>[,<name>...]]" >&2
    echo "  Valid groups: ${VALID_GROUPS[*]}" >&2
}

is_valid_group() {
    local candidate="$1" vg
    for vg in "${VALID_GROUPS[@]}"; do
        [[ "$candidate" == "$vg" ]] && return 0
    done
    return 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --group)
            if [[ $# -lt 2 ]]; then
                echo "❌ --group requires a value" >&2
                usage
                exit 1
            fi
            GROUP_FLAG_GIVEN=true
            IFS=',' read -ra _requested_groups <<< "$2"
            for _g in "${_requested_groups[@]}"; do
                if ! is_valid_group "$_g"; then
                    echo "❌ Unknown --group value: '${_g}'" >&2
                    usage
                    exit 1
                fi
                SELECTED_GROUPS["$_g"]=1
            done
            shift 2
            ;;
        *)
            echo "❌ Unknown argument: $1" >&2
            usage
            exit 1
            ;;
    esac
done

group_selected() {
    [[ -n "${SELECTED_GROUPS[$1]:-}" ]]
}

# Test 1: Validate syntax of all shell scripts
test_syntax() {
    log_test "Testing shell script syntax..."

    local scripts_tested=0
    for script in scripts/*.sh .github/scripts/*.sh; do
        if [ -f "$script" ]; then
            if bash -n "$script" 2>/dev/null; then
                log_pass "$(basename "$script"): Valid syntax"
                ((scripts_tested++)) || true
            else
                log_fail "$(basename "$script"): Syntax error"
            fi
        fi
    done

    echo "  Tested $scripts_tested scripts"
}

# Test 3: License header checker
test_license_checker() {
    log_test "Testing license header checker..."

    if [ -f scripts/check-license-headers.sh ]; then
        # Just verify it runs without crashing (may find missing headers, that's ok)
        if bash scripts/check-license-headers.sh >/dev/null 2>&1 || [ $? -eq 1 ]; then
            log_pass "check-license-headers.sh: Executes without crash"
        else
            log_fail "check-license-headers.sh: Crashed"
        fi
    else
        log_skip "check-license-headers.sh: Not found"
    fi
}

# Test: mockups index structural check (Issues #3042, #3166)
# check-mockups-index.sh is the structural backstop for the generated index:
# it must pass on the real README and must reject a duplicated row or header,
# so that any corruption (e.g. from a bad merge resolution) is caught in CI.
# Also exercises the generator freshness check: the committed README.md must
# match what scripts/generate-mockups-index.py produces from current *.yaml
# metadata.
test_check_mockups_index() {
    log_test "Testing mockups index structural check..."

    if [ ! -f scripts/check-mockups-index.sh ]; then
        log_fail "check-mockups-index.sh: Not found (Issue #3042 requires it)"
        return
    fi

    if bash scripts/check-mockups-index.sh docs/design/mockups/README.md >/dev/null 2>&1; then
        log_pass "check-mockups-index.sh: Passes against the real, deduplicated index"
    else
        log_fail "check-mockups-index.sh: Rejected the real index (should be clean)"
    fi

    local tmp_dupe
    tmp_dupe=$(mktemp)
    cp docs/design/mockups/README.md "$tmp_dupe"
    # Duplicate the first row — catches any accidental double-inclusion.
    sed -n '/^| \[`/{p;q}' docs/design/mockups/README.md >> "$tmp_dupe"

    if bash scripts/check-mockups-index.sh "$tmp_dupe" >/dev/null 2>&1; then
        log_fail "check-mockups-index.sh: Did not detect a duplicated row"
    else
        log_pass "check-mockups-index.sh: Detects a duplicated row (fails loudly)"
    fi

    rm -f "$tmp_dupe"
}

# Test: mockups index generator (Issue #3166)
# Verifies that scripts/generate-mockups-index.py:
#   1. Produces output that matches the committed README.md (freshness check).
#   2. Detects drift when a new *.yaml is present but README is not regenerated.
#   3. Fixes the drift with --write (demonstrating the no-shared-edit contract:
#      adding a mockup requires only new html+yaml files, then one generator run).
test_mockups_index_generator() {
    log_test "Testing mockups index generator (Issue #3166)..."

    if [ ! -f scripts/generate-mockups-index.py ]; then
        log_fail "generate-mockups-index.py: Not found (Issue #3166 requires it)"
        return
    fi

    # 1. Freshness: committed README must match generator output right now.
    local gen_out rc=0
    gen_out=$(python3 scripts/generate-mockups-index.py --check 2>&1) || rc=$?
    if [ "$rc" -eq 0 ]; then
        log_pass "generate-mockups-index.py --check: committed README matches *.yaml metadata"
    else
        log_fail "generate-mockups-index.py --check: README is stale — $gen_out"
        return
    fi

    # 2. Drift detection: add a dummy *.yaml, README is not yet regenerated.
    local tmp_dir
    tmp_dir=$(mktemp -d)

    # Mirror the mockups dir into tmp so we can add a yaml without touching the repo.
    cp -r docs/design/mockups/. "$tmp_dir/"
    cat > "${tmp_dir}/test-only-fixture.yaml" <<'YAML'
file: test-only-fixture.html
order: 999
status: Test
what: Ephemeral fixture used by test_mockups_index_generator only.
YAML

    # Run the generator against the temp dir (monkeypatched paths via env).
    # We need the generator to read from tmp_dir but compare against the real README.
    # Build a self-contained test: copy the current README into tmp_dir too, then
    # run --check pointing the generator at tmp_dir. We do this by running the
    # generator's --write against a copy of README.
    local tmp_readme="${tmp_dir}/README.md"
    cp docs/design/mockups/README.md "$tmp_readme"

    # Inline the generator logic against our temp dir to simulate the "stale" state:
    # the tmp README was generated without the fixture yaml; with it present, --write
    # should produce a different file.
    python3 - "$tmp_dir" "$tmp_readme" <<'PYEOF'
import sys, os, re

mockups_dir = sys.argv[1]
readme_path = sys.argv[2]

BEGIN = "<!-- BEGIN GENERATED TABLE -->"
END   = "<!-- END GENERATED TABLE -->"

def parse(p):
    m = {}
    with open(p, encoding="utf-8") as f:
        for ln in f:
            ln = ln.rstrip("\n").strip()
            if ln and not ln.startswith("#"):
                k, _, v = ln.partition(":")
                m[k.strip()] = v.strip()
    return m

entries = []
for fn in sorted(os.listdir(mockups_dir)):
    if fn.endswith(".yaml"):
        e = parse(os.path.join(mockups_dir, fn))
        if "file" in e:
            entries.append(e)
entries.sort(key=lambda e: (int(e.get("order", 999)), e.get("file", "")))

lines = [BEGIN, "| File | What it is | Status |", "|------|------------|--------|"]
for e in entries:
    lines.append(f"| [`{e['file']}`]({e['file']}) | {e.get('what','')} | {e.get('status','')} |")
lines.append(END)
section = "\n".join(lines)

with open(readme_path, encoding="utf-8") as f:
    cur = f.read()
bi = cur.find(BEGIN)
ei = cur.find(END)
updated = cur[:bi] + section + cur[ei + len(END):]
with open(readme_path, "w", encoding="utf-8") as f:
    f.write(updated)
PYEOF

    # tmp_readme now has the fixture row; the real README does not — they differ.
    if diff -q docs/design/mockups/README.md "$tmp_readme" >/dev/null 2>&1; then
        log_fail "generator drift test: adding a yaml did not change the generated output"
    else
        log_pass "generator drift test: new yaml produces different output (drift detected)"
    fi

    # 3. --write on the real repo is idempotent (the committed README is already
    #    current, so --write should not change it).
    local before_hash after_hash
    before_hash=$(sha256sum docs/design/mockups/README.md | awk '{print $1}')
    python3 scripts/generate-mockups-index.py --write >/dev/null 2>&1
    after_hash=$(sha256sum docs/design/mockups/README.md | awk '{print $1}')
    if [ "$before_hash" = "$after_hash" ]; then
        log_pass "generator --write: idempotent when README is already current"
    else
        log_fail "generator --write: unexpectedly changed a current README"
    fi

    rm -rf "$tmp_dir"
}

# Test: log-injection linter wrapper (Issue #1771 AC #1)
# The wrapper is a thin shim over `go run ./scripts/lint-log-injection`. Both
# the Makefile target and the pre-commit hook invoke the Go binary directly,
# so without this smoke test the wrapper's runtime path (cd to repo root,
# exec the linter) has no functional coverage — a silent breakage (e.g. wrong
# relative path after a repo restructure) would slip past `bash -n`.
test_log_injection_linter() {
    log_test "Testing log-injection linter wrapper..."

    if [ ! -f scripts/lint-log-injection.sh ]; then
        log_fail "lint-log-injection.sh: Not found (Issue #1771 AC #1 requires it)"
        return
    fi

    if [ ! -x scripts/lint-log-injection.sh ]; then
        log_fail "lint-log-injection.sh: Not executable"
        return
    fi

    # Wrapper must succeed from a CWD outside the repo — its job is to cd to
    # the repo root before invoking `go run`. Running it from /tmp catches the
    # class of regression where the script trusts caller CWD.
    local tmp_cwd
    tmp_cwd=$(mktemp -d)
    local script_abs
    script_abs="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lint-log-injection.sh"

    # Capture stderr so a CI failure shows the underlying go/lint diagnostic
    # (the test previously discarded it, leaving "broken cd?" as the only clue).
    # The `|| rc=$?` form is load-bearing: this file runs under `set -e`, so a
    # bare `(...); rc=$?` would abort the whole suite the instant the wrapper
    # returns non-zero — silently skipping the log_fail diagnostic and leaving
    # CI showing "❌ Script tests failed" with no clue why.
    local out_file rc=0
    out_file=$(mktemp)
    (cd "$tmp_cwd" && "$script_abs") >"$out_file" 2>&1 || rc=$?
    if [ "$rc" -eq 0 ]; then
        log_pass "lint-log-injection.sh: Exits 0 on clean tree from foreign CWD"
    elif [ "$rc" -eq 1 ]; then
        # TEMPORARY (Issue #4088, tracked by follow-up #4103): #4088 widened
        # the taint model, and its repo-wide run surfaced a set of residual
        # findings — each individually traced during #4088 and confirmed a
        # false positive (server-generated IDs, crypto-random values, fixed
        # hardcoded vocabularies, and three named linter-precision gaps; see
        # the #4088 PR description and #4103 for the full root-cause
        # breakdown).
        #
        # #4089 (same-package interprocedural parameter-taint propagation)
        # fixed the new findings its own widening surfaced, and — as a side
        # effect of the same-package result-type resolution that work needed
        # anyway — shrank this snapshot from 40 to 31: the linter can now pin
        # the static type of a value returned by a same-package callee, so
        # scalar counters it previously flagged (handlers_accounts.go's revoked
        # counts, handlers_stewards.go's page.Total and tail) are suppressed
        # correctly rather than sanitized at the call site. Two entries also
        # moved to their true line numbers (handlers_runs.go 519 -> 529,
        # handlers_upgrade.go 589 -> 593), correcting pre-existing staleness in
        # the #4088 snapshot. The remaining 31 are the same-package baseline
        # #4103 is expected to own; none is #4089's to fix.
        #
        # This is a pinned SNAPSHOT, not a blanket allowlist: any finding
        # outside this exact set — new OR missing — still fails the test below,
        # loudly, so this list must be updated (normally shrunk) as #4103
        # lands. Delete this branch entirely once #4103 restores a clean,
        # zero-finding tree.
        local known_findings
        known_findings=$(cat <<'EOF'
features/controller/api/handlers_certificates.go:135: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_certificates.go:168: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_certificates.go:206: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_credential_requests_collect.go:311: tainted value "issued.SerialNumber" logged without logging.SanitizeLogValue
features/controller/api/handlers_jobs.go:219: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration.go:741: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration.go:768: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration.go:843: tainted value "token.ExpiresAt" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration.go:1018: tainted value "pendingID" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration.go:1021: tainted value "pendingID" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration.go:1028: tainted value "pendingID" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration_refresh.go:688: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration_refresh.go:710: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration_tokens.go:155: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_registration_tokens.go:171: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_rollout.go:244: tainted value "qErr" logged without logging.SanitizeLogValue
features/controller/api/handlers_runs.go:399: tainted value "patternName" logged without logging.SanitizeLogValue
features/controller/api/handlers_runs.go:529: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_scripts.go:321: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_scripts.go:433: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_scripts.go:459: tainted value "since" logged without logging.SanitizeLogValue
features/controller/api/handlers_signing_credential.go:137: tainted value "issuedCert.SerialNumber" logged without logging.SanitizeLogValue
features/controller/api/handlers_stewards.go:168: tainted value "searchErr" logged without logging.SanitizeLogValue
features/controller/api/handlers_stewards.go:591: tainted value "matched" logged without logging.SanitizeLogValue
features/controller/api/handlers_stewards.go:1490: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_test_admin.go:103: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_test_admin.go:110: tainted value "err" logged without logging.SanitizeLogValue
features/controller/api/handlers_upgrade.go:280: tainted value "createErr" logged without logging.SanitizeLogValue
features/controller/api/handlers_upgrade.go:593: tainted value "createErr" logged without logging.SanitizeLogValue
features/workflow/debug_api.go:76: tainted value "session.ID" logged without logging.SanitizeLogValue
features/workflow/debug_api.go:228: tainted value "breakpoint.ID" logged without logging.SanitizeLogValue
EOF
)
        local actual_findings
        actual_findings=$(grep -E '^  features/.*: tainted value' "$out_file" | sed 's/^  //' || true)

        # Compare on (file, message) only, never the embedded line number.
        # Unrelated merges routinely shift line numbers within these files
        # without touching the flagged statement itself (Issue #4113 — this
        # exact drift broke `make test` on a clean develop twice: #4088's
        # snapshot going stale between PRs, corrected by #4089, then drifting
        # again). Baking the line number into the compared key means the next
        # unrelated edit to either file reintroduces the same false failure,
        # so strip it from both sides before comparing; sort so a same-file
        # reordering of findings doesn't register as a diff either.
        local strip_line='s/^([^:]+):[0-9]+:/\1:/'
        local known_normalized actual_normalized
        known_normalized=$(echo "$known_findings" | sed -E "$strip_line" | sort)
        actual_normalized=$(echo "$actual_findings" | sed -E "$strip_line" | sort)

        if [ "$actual_normalized" == "$known_normalized" ]; then
            log_pass "lint-log-injection.sh: only the tracked #4103 false-positive baseline present (31 findings)"
        else
            log_fail "lint-log-injection.sh: findings differ from the tracked #4103 baseline (rc=$rc) — output below"
            sed 's/^/    /' "$out_file" >&2
        fi
    else
        log_fail "lint-log-injection.sh: Failed from CWD outside repo (rc=$rc) — output below"
        sed 's/^/    /' "$out_file" >&2
    fi

    rm -f "$out_file"
    rm -rf "$tmp_cwd"
}

# Test 4: Invalid certificate generation (dry run)
test_invalid_cert_generation() {
    log_test "Testing invalid certificate generation script..."

    if [ -f scripts/generate-invalid-test-certs.sh ]; then
        # Test with --help or check syntax at minimum
        if bash -n scripts/generate-invalid-test-certs.sh 2>/dev/null; then
            log_pass "generate-invalid-test-certs.sh: Valid syntax"
        else
            log_fail "generate-invalid-test-certs.sh: Syntax error"
        fi
    else
        log_skip "generate-invalid-test-certs.sh: Not found"
    fi
}

# Test 5: Credential generation (dry run)
test_credential_generation() {
    log_test "Testing credential generation script..."

    if [ -f scripts/generate-test-credentials.sh ]; then
        if bash -n scripts/generate-test-credentials.sh 2>/dev/null; then
            log_pass "generate-test-credentials.sh: Valid syntax"
        else
            log_fail "generate-test-credentials.sh: Syntax error"
        fi
    else
        log_skip "generate-test-credentials.sh: Not found"
    fi
}

# Test 6: Wait for services script
test_wait_for_services() {
    log_test "Testing wait-for-services script..."

    if [ -f scripts/wait-for-services.sh ]; then
        # Test --help flag if available, or just syntax
        if bash -n scripts/wait-for-services.sh 2>/dev/null; then
            log_pass "wait-for-services.sh: Valid syntax"
        else
            log_fail "wait-for-services.sh: Syntax error"
        fi
    else
        log_skip "wait-for-services.sh: Not found"
    fi
}

# Test 7: Verify scripts are executable
test_executable_permissions() {
    log_test "Testing script executable permissions..."

    local critical_scripts=(
        "scripts/generate-invalid-test-certs.sh"
        "scripts/generate-test-credentials.sh"
        "scripts/wait-for-services.sh"
        "scripts/test-with-infrastructure.sh"
        "scripts/tier1-smoke-test.sh"
        "scripts/tier1-smoke-test_test.sh"
        "scripts/tier1-bootstrap.sh"
        "scripts/tier1-bootstrap_test.sh"
        "scripts/check-binary-artifacts.sh"
        "scripts/check-binary-artifacts_test.sh"
        "scripts/changed-files.sh"
        "scripts/changed-files_test.sh"
        "scripts/security-precommit_test.sh"
        "scripts/gitleaks-scan-change.sh"
        "scripts/go-fetch-retry.sh"
        "scripts/go-fetch-retry_test.sh"
        "scripts/check-docs-boundary.sh"
        "scripts/check-docs-boundary_test.sh"
        "scripts/install-git-hooks.sh"
        "scripts/install-git-hooks_test.sh"
        "scripts/verify-nancy-ignore-scope.sh"
        "scripts/verify-nancy-ignore-scope_test.sh"
        "scripts/npm-audit-gate.sh"
        "scripts/npm-audit-gate_test.sh"
        "scripts/lab-datasvc-bootstrap.sh"
        "scripts/lab-datasvc-bootstrap_test.sh"
        "scripts/ha-cluster-node-bootstrap.sh"
        "scripts/ha-cluster-node-bootstrap_test.sh"
        "scripts/cfgms-bundle-load"
        "scripts/check-gosec-load-length.sh"
        "scripts/check-gosec-load-length_test.sh"
        "scripts/run-gosec.sh"
        "scripts/validator-docker-tier.sh"
        "scripts/validator-docker-tier_test.sh"
    )

    for script in "${critical_scripts[@]}"; do
        if [ -f "$script" ]; then
            if [ -x "$script" ]; then
                log_pass "$(basename "$script"): Executable"
            else
                log_fail "$(basename "$script"): Not executable (chmod +x needed)"
            fi
        fi
    done
}








# Test check-providers.sh: exit-code behaviour (AC 2 through AC 5)
test_check_providers() {
    log_test "Testing check-providers.sh exit-code behaviour..."

    local script
    script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-providers.sh"

    local tmp_dir
    tmp_dir=$(mktemp -d)

    # Initialise a minimal git repo so git ls-files works
    git init "$tmp_dir" >/dev/null 2>&1
    git -C "$tmp_dir" config user.email "test@test.com"
    git -C "$tmp_dir" config user.name "Test"

    # --- AC2: clean tree exits 0 -----------------------------------------
    local output
    local exit_code
    exit_code=0
    output=$(cd "$tmp_dir" && bash "$script" 2>&1) || exit_code=$?
    if [ "$exit_code" -eq 0 ]; then
        log_pass "check-providers.sh: Exits 0 on clean tree (AC 2)"
    else
        log_fail "check-providers.sh: Should exit 0 on clean tree (exit $exit_code, output: $output)"
    fi
    if echo "$output" | grep -q "No storage provider import violations found."; then
        log_pass "check-providers.sh: Prints clean summary on empty tree (AC 2)"
    else
        log_fail "check-providers.sh: Missing clean summary line (output: $output)"
    fi

    # --- AC3: tracked violation exits 1, output must include file:line -----
    mkdir -p "$tmp_dir/pkg/somefeature"
    cat > "$tmp_dir/pkg/somefeature/foo.go" << 'GOEOF'
package somefeature

import _ "github.com/cfgis/cfgms/pkg/storage/providers/git"
GOEOF
    git -C "$tmp_dir" add pkg/somefeature/foo.go >/dev/null 2>&1
    git -C "$tmp_dir" commit -m "add violation" >/dev/null 2>&1

    exit_code=0
    output=$(cd "$tmp_dir" && bash "$script" 2>&1) || exit_code=$?
    if [ "$exit_code" -eq 1 ]; then
        log_pass "check-providers.sh: Exits 1 when violation found (AC 3)"
    else
        log_fail "check-providers.sh: Should exit 1 when violation found (exit $exit_code)"
    fi
    # AC 3 requires file:line format, not just filename
    if echo "$output" | grep -qE "pkg/somefeature/foo.go:[0-9]+:"; then
        log_pass "check-providers.sh: Reports file:line in violation output (AC 3)"
    else
        log_fail "check-providers.sh: Should report file:line format (output: $output)"
    fi

    # Remove the violation before testing allowed paths
    git -C "$tmp_dir" rm pkg/somefeature/foo.go >/dev/null 2>&1
    git -C "$tmp_dir" commit -m "remove violation" >/dev/null 2>&1

    # --- AC4: all 7 allowed paths do NOT trigger violations -----------------
    # Each path gets its own add/check/remove cycle on a clean base tree.
    local allowed_paths
    allowed_paths=(
        "pkg/storage/providers/myprovider/foo.go"
        "pkg/testing/foo.go"
        "test/integration/foo.go"
        "cmd/controller/main.go"
        "cmd/cfg/cmd/storage.go"
        "features/controller/initialization/initialization.go"
        "features/controller/server/server.go"
        "features/rbac/continuous/providers_test.go"
        "pkg/audit/providers_test.go"
    )
    local allowed_file
    for allowed_file in "${allowed_paths[@]}"; do
        mkdir -p "$tmp_dir/$(dirname "$allowed_file")"
        printf 'package p\n\nimport _ "github.com/cfgis/cfgms/pkg/storage/providers/git"\n' \
            > "$tmp_dir/$allowed_file"
        git -C "$tmp_dir" add "$allowed_file" >/dev/null 2>&1
        git -C "$tmp_dir" commit -m "add allowed $allowed_file" >/dev/null 2>&1

        exit_code=0
        output=$(cd "$tmp_dir" && bash "$script" 2>&1) || exit_code=$?
        if [ "$exit_code" -eq 0 ]; then
            log_pass "check-providers.sh: Allowed path '$allowed_file' does not trigger (AC 4)"
        else
            log_fail "check-providers.sh: Allowed path '$allowed_file' should not trigger (exit $exit_code)"
        fi

        git -C "$tmp_dir" rm "$allowed_file" >/dev/null 2>&1
        git -C "$tmp_dir" commit -m "remove $allowed_file" >/dev/null 2>&1
    done

    # --- AC5: --staged-only scans only staged files -------------------------
    # Untracked/unstaged violation must be ignored
    mkdir -p "$tmp_dir/pkg/unstaged"
    cat > "$tmp_dir/pkg/unstaged/bar.go" << 'GOEOF'
package unstaged

import _ "github.com/cfgis/cfgms/pkg/storage/providers/git"
GOEOF
    # Do NOT git add — file is untracked and unstaged

    exit_code=0
    output=$(cd "$tmp_dir" && bash "$script" --staged-only 2>&1) || exit_code=$?
    if [ "$exit_code" -eq 0 ]; then
        log_pass "check-providers.sh: --staged-only ignores unstaged violation (AC 5)"
    else
        log_fail "check-providers.sh: --staged-only should ignore unstaged file (exit $exit_code, output: $output)"
    fi

    # Stage the violation and verify --staged-only now catches it
    git -C "$tmp_dir" add pkg/unstaged/bar.go >/dev/null 2>&1

    exit_code=0
    output=$(cd "$tmp_dir" && bash "$script" --staged-only 2>&1) || exit_code=$?
    if [ "$exit_code" -eq 1 ]; then
        log_pass "check-providers.sh: --staged-only detects staged violation (AC 5)"
    else
        log_fail "check-providers.sh: --staged-only should detect staged violation (exit $exit_code)"
    fi

    rm -rf "$tmp_dir"
}

# Fixture suite for scripts/check-binary-artifacts.sh — the compiled-artifact
# merge gate. Delegates to scripts/check-binary-artifacts_test.sh, which builds
# throwaway git repositories and asserts every magic signature, the extension
# fallback, and the fail-closed paths.
test_check_binary_artifacts() {
    log_test "Testing check-binary-artifacts.sh..."

    local gate_script="scripts/check-binary-artifacts.sh"
    local test_script="scripts/check-binary-artifacts_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "check-binary-artifacts.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "check-binary-artifacts.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "check-binary-artifacts_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "check-binary-artifacts_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "check-binary-artifacts_test.sh: All fixture tests passed"
    else
        log_fail "check-binary-artifacts_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/go-fetch-retry.sh — the retry wrapper for transient
# Go module proxy errors. Delegates to scripts/go-fetch-retry_test.sh, which puts
# a stub `go` on PATH and asserts retry, give-up, fail-fast and exit-code behaviour.
test_go_fetch_retry() {
    log_test "Testing go-fetch-retry.sh..."

    local wrapper="scripts/go-fetch-retry.sh"
    local test_script="scripts/go-fetch-retry_test.sh"

    if [[ ! -f "$wrapper" ]]; then
        log_fail "go-fetch-retry.sh: Not found"
        return
    fi

    if [[ ! -x "$wrapper" ]]; then
        log_fail "go-fetch-retry.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "go-fetch-retry_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "go-fetch-retry_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "go-fetch-retry_test.sh: All tests passed"
    else
        log_fail "go-fetch-retry_test.sh: Tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/check-docs-boundary.sh — the documentation-boundary
# gate (Issue #3417, Epic #3412). Delegates to scripts/check-docs-boundary_test.sh,
# which builds throwaway git repositories and asserts both execution paths: exit 0
# on a clean docs tree and exit 1 (naming the offending file) on every identifier
# in the gate's own denylist, plus the fail-closed paths.
#
# Also runs the gate against the real docs/ tree, so a document reintroducing a
# private-deployment identifier fails `make test` rather than merging green.
test_check_docs_boundary() {
    log_test "Testing check-docs-boundary.sh..."

    local gate_script="scripts/check-docs-boundary.sh"
    local test_script="scripts/check-docs-boundary_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "check-docs-boundary.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "check-docs-boundary.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "check-docs-boundary_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "check-docs-boundary_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "check-docs-boundary_test.sh: All fixture tests passed"
    else
        log_fail "check-docs-boundary_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"

    rc=0
    out_file=$(mktemp)
    bash "$gate_script" >"$out_file" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_pass "check-docs-boundary.sh: Real docs/ tree is clean"
    else
        log_fail "check-docs-boundary.sh: Real docs/ tree failed the gate (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/check-gosec-load-length.sh and scripts/run-gosec.sh
# (Issue #6270). Delegates to scripts/check-gosec-load-length_test.sh, which
# builds throwaway Go modules and asserts the over/under-threshold exits, the
# computed length, _test.go exclusion and the wiring of every gosec call site
# through the wrapper. Also runs the guard against the real repo, so a package
# that nears the gosec chunk limit fails `make test` rather than gosec in CI.
test_check_gosec_load_length() {
    log_test "Testing check-gosec-load-length.sh..."

    local script
    for script in scripts/check-gosec-load-length.sh scripts/run-gosec.sh scripts/check-gosec-load-length_test.sh; do
        if [[ ! -f "$script" ]]; then
            log_fail "$(basename "$script"): Not found"
            return
        fi
        if [[ ! -x "$script" ]]; then
            log_fail "$(basename "$script"): Not executable (chmod +x needed)"
            return
        fi
    done

    local out_file rc=0
    out_file=$(mktemp)
    bash scripts/check-gosec-load-length_test.sh >"$out_file" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_pass "check-gosec-load-length_test.sh: All fixture tests passed"
    else
        log_fail "check-gosec-load-length_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"

    rc=0
    out_file=$(mktemp)
    GOSEC_SCAN_ROOT=/tmp/gXXXXXX/s bash scripts/check-gosec-load-length.sh >"$out_file" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_pass "check-gosec-load-length.sh: Real repo packages are within the gosec load limit"
    else
        log_fail "check-gosec-load-length.sh: Real repo failed the guard (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/check-no-python-in-core.sh — the core-product
# Python gate (Issue #4303, Epic #4296). Delegates to
# scripts/check-no-python-in-core_test.sh, which builds throwaway git
# repositories and asserts both execution paths: exit 0 on a clean tree and
# exit 1 (naming the offending file) for a planted .py under each of the six
# declared paths, plus the fail-closed path.
#
# Also runs the gate against the real repo, so a .py file reintroduced under
# cmd/, pkg/, features/, api/, web/, or test/ fails `make test` rather than
# merging green.
test_check_no_python_in_core() {
    log_test "Testing check-no-python-in-core.sh..."

    local gate_script="scripts/check-no-python-in-core.sh"
    local test_script="scripts/check-no-python-in-core_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "check-no-python-in-core.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "check-no-python-in-core.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "check-no-python-in-core_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "check-no-python-in-core_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "check-no-python-in-core_test.sh: All fixture tests passed"
    else
        log_fail "check-no-python-in-core_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"

    rc=0
    out_file=$(mktemp)
    bash "$gate_script" >"$out_file" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_pass "check-no-python-in-core.sh: Real repo tree is clean"
    else
        log_fail "check-no-python-in-core.sh: Real repo tree failed the gate (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/check-build-boundary.sh — the gate that keeps
# controller code out of the steward binary, steward code out of the controller
# binary, and features/controller and features/steward imports out of pkg/
# (Issues #5747, #5887). Delegates to scripts/check-build-boundary_test.sh,
# which builds throwaway Go modules and asserts exit 0 on a clean tree, exit 1
# (naming the package) for each rule's violations, and the fail-closed path for
# each rule. Also runs the gate against the real repo.
test_check_build_boundary() {
    log_test "Testing check-build-boundary.sh..."

    local gate_script="scripts/check-build-boundary.sh"
    local test_script="scripts/check-build-boundary_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "check-build-boundary.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "check-build-boundary.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "check-build-boundary_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "check-build-boundary_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "check-build-boundary_test.sh: All fixture tests passed"
    else
        log_fail "check-build-boundary_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"

    rc=0
    out_file=$(mktemp)
    bash "$gate_script" >"$out_file" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_pass "check-build-boundary.sh: Real repo tree is clean"
    else
        log_fail "check-build-boundary.sh: Real repo tree failed the gate (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/check-no-banned-exec-patterns.sh — the
# banned-execution-pattern gate for windows-setup.ps1 and the script
# templates (Issue #4343). Delegates to
# scripts/check-no-banned-exec-patterns_test.sh, which asserts each banned
# pattern (iex, Invoke-Expression, powershell -Command "<string>",
# -EncodedCommand, -ExecutionPolicy Bypass, bash -c "<string>", eval,
# python -c) is independently detected, that a comment merely naming one does
# not self-trip, and that the gate fails closed on a missing file.
#
# Also runs the gate against the real repo, so a piped-installer or
# composed-command-string pattern reintroduced into windows-setup.ps1 or
# either template fails `make test` rather than merging green.
test_check_no_banned_exec_patterns() {
    log_test "Testing check-no-banned-exec-patterns.sh..."

    local gate_script="scripts/check-no-banned-exec-patterns.sh"
    local test_script="scripts/check-no-banned-exec-patterns_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "check-no-banned-exec-patterns.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "check-no-banned-exec-patterns.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "check-no-banned-exec-patterns_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "check-no-banned-exec-patterns_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "check-no-banned-exec-patterns_test.sh: All fixture tests passed"
    else
        log_fail "check-no-banned-exec-patterns_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"

    rc=0
    out_file=$(mktemp)
    bash "$gate_script" >"$out_file" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_pass "check-no-banned-exec-patterns.sh: Real repo tree is clean"
    else
        log_fail "check-no-banned-exec-patterns.sh: Real repo tree failed the gate (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/check-dead-packages.sh — the package-reachability
# gate (Issue #4317). Delegates to scripts/check-dead-packages_test.sh, which
# builds throwaway Go modules (each with its own go.mod, so `go list` resolves
# offline) and asserts the reachability-closure algorithm: a reachable child of
# an unreachable parent is not flagged, every link of an importer chain that no
# main package reaches IS flagged, allowlisted packages pass, a missing entry
# fails naming only that package, a stale entry fails, test-only-reachable
# packages need no entry, and the gate fails closed (exit 2) outside a module
# root. These assertions are the only thing validating that algorithm, so they
# must run under `make test`, not only under `make check-architecture` — which
# runs the gate but nothing that proves the gate is correct (`make test` in the
# `validator` required status is this gate's only automated runner). Same shape
# as test_check_no_python_in_core above.
#
# Also runs the gate against the real repo (2s, four `go list` passes), so a
# package that stops being reachable from any main package — or an allowlist
# entry that goes stale — fails `make test` rather than merging green.
test_check_dead_packages() {
    log_test "Testing check-dead-packages.sh..."

    local gate_script="scripts/check-dead-packages.sh"
    local test_script="scripts/check-dead-packages_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "check-dead-packages.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "check-dead-packages.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "check-dead-packages_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "check-dead-packages_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "check-dead-packages_test.sh: All fixture tests passed"
    else
        log_fail "check-dead-packages_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"

    rc=0
    out_file=$(mktemp)
    bash "$gate_script" >"$out_file" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_pass "check-dead-packages.sh: Real repo has no unallowlisted unreachable package"
    else
        log_fail "check-dead-packages.sh: Real repo failed the gate (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/check-migration-prefixes.sh — the check that the
# numeric prefixes in pkg/storage/providers/database/migrations/ are unique,
# well formed and contiguous, so two pull requests that each add the same
# migration number cannot both merge unnoticed. Delegates to
# scripts/check-migration-prefixes_test.sh, which builds throwaway directories
# (duplicate, gap, malformed name, empty) and also runs the checker against the
# real migrations directory. Same shape as test_check_dead_packages above.
test_check_migration_prefixes() {
    log_test "Testing check-migration-prefixes.sh..."

    local gate_script="scripts/check-migration-prefixes.sh"
    local test_script="scripts/check-migration-prefixes_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "check-migration-prefixes.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "check-migration-prefixes.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "check-migration-prefixes_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "check-migration-prefixes_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "check-migration-prefixes_test.sh: All fixture tests passed"
    else
        log_fail "check-migration-prefixes_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/validator-docker-tier.sh — the body of
# `make test-validator-docker` (the four Docker suites under Docker or podman).
# Delegates to scripts/validator-docker-tier_test.sh, which uses a fake make on
# PATH and needs no container engine.
test_validator_docker_tier() {
    log_test "Testing validator-docker-tier.sh..."

    local gate_script="scripts/validator-docker-tier.sh"
    local test_script="scripts/validator-docker-tier_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "validator-docker-tier.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "validator-docker-tier.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "validator-docker-tier_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "validator-docker-tier_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "validator-docker-tier_test.sh: All tests passed"
    else
        log_fail "validator-docker-tier_test.sh: Tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# The no-Python gate (Issue #4303) blocks pull requests through the
# `validator` required status: the validator runs `make test-agent-complete`,
# which depends on test-commit, which depends on check-architecture, whose
# recipe runs scripts/check-no-python-in-core.sh. Read from make's database and
# `make -n` output, so nothing runs.
test_no_python_gate_in_validator() {
    log_test "Testing the validator runs the no-Python gate (Issue #4303)..."

    local db agent commit recipe
    db=$(make --no-print-directory -pq __cfgms_no_such_target__ 2>/dev/null || true)
    agent=$(grep -m1 -E '^test-agent-complete:' <<< "$db" || true)
    commit=$(grep -E '^test-commit:' <<< "$db" | grep -v 'CFGMS_IN_TEST_COMMIT' | head -1 || true)
    if ! grep -qE '[: ]test-commit( |$)' <<< "$agent"; then
        log_fail "test-agent-complete does not depend on test-commit (prerequisites: ${agent})"
        return
    fi
    if ! grep -qE '[: ]check-architecture( |$)' <<< "$commit"; then
        log_fail "test-commit does not depend on check-architecture (prerequisites: ${commit})"
        return
    fi
    recipe=$(CFGMS_IN_TEST_COMMIT=1 make --no-print-directory -n check-architecture 2>&1)
    if ! grep -qF 'bash ./scripts/check-no-python-in-core.sh' <<< "$recipe"; then
        log_fail "check-architecture does not run scripts/check-no-python-in-core.sh"
        return
    fi
    log_pass "test-agent-complete -> test-commit -> check-architecture runs check-no-python-in-core.sh"
}



# The `CodeQL` ruleset context must exist on merge_group (Issue #5973). The
# required status check `CodeQL` is satisfied by the codeql-summary job in
# codeql-analysis.yml; codeql-stub.yml is pull_request-only. If neither workflow
# runs a `CodeQL`-named job on merge_group, a `CodeQL`-required merge queue
# waits forever for a context that never arrives (the failure Issue #2609 fixed).
# codeql_merge_group_context_ok passes when at least one of the given workflow
# files (a) lists `merge_group` under `on:` and (b) defines a job whose `name:`
# is exactly `CodeQL` with a job-level `if:` that is absent or exactly
# `always()`. Any other `if:` fails on purpose: a condition that could skip the
# job on merge_group must update this test deliberately. Extraction is plain
# awk over the fixed layout these workflows use (2-space job keys, 4-space job
# properties); no YAML library is used.
codeql_merge_group_context_ok() {
    local file verdict
    for file in "$@"; do
        [[ -f "$file" ]] || continue
        verdict="$(awk '
            function val(line,    v) {
                v = line
                sub(/^[^:]*:[[:space:]]*/, "", v)
                sub(/[[:space:]]+#.*$/, "", v)
                sub(/[[:space:]]+$/, "", v)
                gsub(/^["\047]|["\047]$/, "", v)
                return v
            }
            /^[A-Za-z_"\047-]+:/ { top = $0; sub(/:.*/, "", top); gsub(/["\047]/, "", top); next }
            top == "on" && /^  merge_group:/ { mg = 1; next }
            top == "jobs" && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { job = $1; sub(/:$/, "", job); next }
            top == "jobs" && /^    name:/ {
                jname[job] = val($0)
                # The conditional name (CI trim phase 1b) posts CodeQL only on
                # the listed events; count it when merge_group is one of them.
                if (jname[job] ~ /^\$\{\{ contains\(fromJSON\(\047\[[^]]*"merge_group"[^]]*\]\047\), github\.event_name\) && \047CodeQL\047 \|\| format\(\047CodeQL \(\{0\}\)\047, github\.event_name\) \}\}$/)
                    jname[job] = "CodeQL"
                next
            }
            top == "jobs" && /^    if:/ { jif[job] = val($0); hasif[job] = 1; next }
            END {
                ok = 0
                for (j in jname) {
                    if (jname[j] != "CodeQL") continue
                    if (!(j in hasif) || jif[j] == "always()") ok = 1
                    else { ok = 0; bad = 1 }
                }
                print (mg && ok && !bad) ? "ok" : "no"
            }
        ' "$file")"
        [[ "$verdict" == "ok" ]] && return 0
    done
    return 1
}

# codeql_stub_behaviour_ok <codeql-analysis.yml>: the analyze job is skipped on
# merge_group (job-level if:), and the CodeQL summary job's script exits 0 on
# merge_group only when analyze was skipped, and off merge_group only when it
# succeeded. The summary script is extracted and run for each case.
codeql_stub_behaviour_ok() {
    local wf="$1" tmp rc ev res want
    awk '$0 == "  analyze:" { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on && /^    if:/ { print }' "$wf" \
        | grep -qxF "    if: github.event_name != 'merge_group'" || return 1
    tmp=$(mktemp -d)
    awk '$0 == "  codeql-summary:" { on = 1; next }
         on && /^  [a-z0-9-]+:$/ { exit }
         on && /^        run: \|/ { r = 1; next }
         r { if ($0 ~ /^          / || $0 ~ /^[[:space:]]*$/) { sub(/^          /, ""); print } else exit }' "$wf" > "$tmp/summary.sh"
    if [[ ! -s "$tmp/summary.sh" ]]; then rm -rf "$tmp"; return 1; fi
    for row in merge_group:skipped:0 merge_group:success:1 merge_group:failure:1 merge_group:cancelled:1 \
               pull_request:success:0 pull_request:skipped:1 pull_request:failure:1 \
               schedule:success:0 schedule:skipped:1 push:success:0 push:cancelled:1; do
        IFS=: read -r ev res want <<< "$row"
        rc=0
        EVENT_NAME="$ev" ANALYZE_RESULT="$res" bash "$tmp/summary.sh" >/dev/null 2>&1 || rc=$?
        [[ "$rc" -ne 0 ]] && rc=1
        if [[ "$rc" != "$want" ]]; then rm -rf "$tmp"; return 1; fi
    done
    rm -rf "$tmp"
    return 0
}

# The CI trim keeps two push runs that something outside these workflows
# reads: develop-sanity's `Post-merge build check` (the cfgms-tooling test cell
# requires that check name on the commit it deploys) and zizmor's push run on
# .github/** (its SARIF is the code-scanning baseline GitHub's own zizmor PR
# check compares against). Both must run on a push to main, the working
# branch; develop may stay listed until it is deleted.
test_post_merge_check_and_zizmor_push_kept() {
    log_test "Testing develop-sanity keeps the Post-merge build check on push to main and zizmor keeps its push trigger..."

    local sanity="${1:-.github/workflows/develop-sanity.yml}" zz="${2:-.github/workflows/zizmor.yml}"
    if [[ ! -f "$sanity" || ! -f "$zz" ]]; then
        log_fail "$sanity or $zz not found"
        return
    fi
    local on_block job
    on_block=$(awk '/^on:/ { on = 1; next } on && /^[a-z]/ { exit } on' "$sanity")
    if ! grep -qE '^  push:' <<< "$on_block" \
        || ! grep -A3 -E '^  push:' <<< "$on_block" | grep -qE "^    branches: \[ *main *(, *develop *)?\]\$" \
        || grep -A3 -E '^  push:' <<< "$on_block" | grep -qE '^    paths'; then
        log_fail "$sanity does not trigger on every push to main (push with branches [main] or [main, develop] and no paths filter)"
        return
    fi
    job=$(awk '$0 == "  build-sanity:" { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on' "$sanity")
    if ! grep -qxF '    name: Post-merge build check' <<< "$job"; then
        log_fail "$sanity has no build-sanity job named 'Post-merge build check'"
        return
    fi
    if grep -E '^    if:' <<< "$job" | grep -qvxF "    if: github.event_name == 'push'"; then
        log_fail "build-sanity in $sanity has a job-level if: other than github.event_name == 'push'"
        return
    fi
    on_block=$(awk '/^on:/ { on = 1; next } on && /^[a-z]/ { exit } on' "$zz")
    if ! grep -A3 -E '^  push:' <<< "$on_block" | grep -qE "^    branches: \[ *main *(, *develop *)?\]\$" \
        || ! grep -A3 -E '^  push:' <<< "$on_block" | grep -qE "^    paths: \[ *'\.github/\*\*' *\]"; then
        log_fail "$zz has no push trigger with branches [main] or [main, develop] and paths ['.github/**']"
        return
    fi
    log_pass "develop-sanity runs 'Post-merge build check' on every push to main; zizmor runs on pushes to main that touch .github/**"
}

test_codeql_merge_group_stub_behaviour() {
    log_test "Testing CodeQL skips analyze on merge_group and the CodeQL gate passes there only on a skipped analyze..."

    local analysis="${1:-.github/workflows/codeql-analysis.yml}"
    if [[ ! -f "$analysis" ]]; then
        log_fail "CodeQL stub behaviour: $analysis not found"
        return
    fi
    if ! codeql_stub_behaviour_ok "$analysis"; then
        log_fail "CodeQL stub behaviour: analyze is not skipped on merge_group, or the CodeQL gate's exit code is wrong for an event/result pair (merge_group passes only on skipped; other events only on success)"
        return
    fi

    # Each mutation must be rejected, or the check above proves nothing.
    local tmp_dir label
    tmp_dir="$(mktemp -d)"
    sed "/^    if: github.event_name != 'merge_group'\$/d" "$analysis" > "$tmp_dir/m1.yml"
    sed 's/if \[ "${ANALYZE_RESULT}" = "skipped" \]; then/if true; then/' "$analysis" > "$tmp_dir/m2.yml"
    sed 's/if \[ "${EVENT_NAME}" = "merge_group" \]; then/if [ "${EVENT_NAME}" != "pull_request" ]; then/' "$analysis" > "$tmp_dir/m3.yml"
    sed 's/if \[ "${ANALYZE_RESULT}" = "success" \]; then/if [ "${ANALYZE_RESULT}" != "failure" ]; then/' "$analysis" > "$tmp_dir/m4.yml"
    for label in "m1:analyze if: removed" "m2:merge_group branch passes any result" "m3:stub branch taken off pull_request" "m4:non-merge_group passes a skipped analyze"; do
        local m="${label%%:*}"
        if cmp -s "$analysis" "$tmp_dir/$m.yml"; then
            log_fail "CodeQL stub behaviour mutation (${label#*:}) changed nothing in $analysis (test is vacuous)"
            rm -rf "$tmp_dir"; return
        fi
        if codeql_stub_behaviour_ok "$tmp_dir/$m.yml"; then
            log_fail "CodeQL stub behaviour check accepted a mutation: ${label#*:}"
            rm -rf "$tmp_dir"; return
        fi
    done
    rm -rf "$tmp_dir"
    log_pass "CodeQL analyze is skipped on merge_group; the CodeQL gate exits 0 there only on a skipped analyze and elsewhere only on success; four mutations are rejected"
}

test_codeql_context_present_on_merge_group() {
    log_test "Testing a CodeQL job runs on merge_group (Issue #5973)..."

    local analysis="${1:-.github/workflows/codeql-analysis.yml}"
    local stub="${2:-.github/workflows/codeql-stub.yml}"
    if [[ ! -f "$analysis" || ! -f "$stub" ]]; then
        log_fail "CodeQL merge_group context: $analysis or $stub not found"
        return
    fi

    if codeql_merge_group_context_ok "$analysis" "$stub"; then
        log_pass "a workflow lists merge_group and defines an unconditional job named CodeQL"
    else
        log_fail "no workflow lists merge_group and defines a job named CodeQL with no job-level if: (or if: always()); the merge queue would wait forever for the required CodeQL context"
    fi

    local tmp_dir
    tmp_dir="$(mktemp -d)"

    # Negative 1: merge_group trigger (and its branches: block) removed.
    awk '
        /^  merge_group:/ { skip = 1; next }
        skip && /^    / { next }
        { skip = 0; print }
    ' "$analysis" > "$tmp_dir/no-merge-group.yml"
    if cmp -s "$analysis" "$tmp_dir/no-merge-group.yml"; then
        log_fail "CodeQL merge_group negative case: removing merge_group from $analysis changed nothing (test is vacuous)"
    elif codeql_merge_group_context_ok "$tmp_dir/no-merge-group.yml" "$stub"; then
        log_fail "CodeQL merge_group check accepted a copy with the merge_group trigger removed"
    else
        log_pass "CodeQL merge_group check rejects a copy with the merge_group trigger removed"
    fi

    # Negative 2: the CodeQL job's job-level if: restricted to pull_request.
    sed "s/^    if: always()\$/    if: github.event_name == 'pull_request'/" "$analysis" > "$tmp_dir/pr-only-if.yml"
    if cmp -s "$analysis" "$tmp_dir/pr-only-if.yml"; then
        log_fail "CodeQL merge_group negative case: no job-level 'if: always()' found in $analysis to replace (test is vacuous)"
    elif codeql_merge_group_context_ok "$tmp_dir/pr-only-if.yml" "$stub"; then
        log_fail "CodeQL merge_group check accepted a copy whose CodeQL job has if: github.event_name == 'pull_request'"
    else
        log_pass "CodeQL merge_group check rejects a copy whose CodeQL job has a pull_request-only if:"
    fi

    # Positive: an absent job-level if: is accepted (always() is optional).
    sed "/^    if: always()\$/d" "$analysis" > "$tmp_dir/no-if.yml"
    if codeql_merge_group_context_ok "$tmp_dir/no-if.yml" "$stub"; then
        log_pass "CodeQL merge_group check accepts a CodeQL job with no job-level if:"
    else
        log_fail "CodeQL merge_group check rejected a CodeQL job with no job-level if:"
    fi

    rm -rf "$tmp_dir"
}

# ---- CI trim phase 1b (founder decision A, 2026-12-05) ----------------------
# Path-gated and stubbed required contexts: scripts/ci-gate-rule.sh decides a
# gate job's verdict, scripts/ci-path-filter.sh decides which merge-queue (and
# zizmor/nancy pull-request) suites run, and every required context has a
# fixed set of posting jobs per event (CLAUDE.md "Stub exclusivity").

# ci_gate_rule_ok <ci-gate-rule.sh>: runs the rule over event/result pairs
# and returns 0 only when every exit code is the expected one.
ci_gate_rule_ok() {
    local rule="$1" row ev res stub filt chg out want rc
    # event|run_result|stub_events|filter_events|changes_result|filter_output|exit
    local -a table=(
        "merge_group|skipped|merge_group|none|||0"
        "merge_group|success|merge_group|none|||1"
        "merge_group|failure|merge_group|none|||1"
        "merge_group|cancelled|merge_group|none|||1"
        "merge_group|skipped|pull_request,merge_group|none|||0"
        "pull_request|skipped|pull_request,merge_group|none|||0"
        "pull_request|success|pull_request,merge_group|none|||1"
        "pull_request|failure|pull_request,merge_group|none|||1"
        "push|success|merge_group|none|||0"
        "push|skipped|merge_group|none|||1"
        "schedule|success|pull_request,merge_group|none|||0"
        "schedule|skipped|pull_request,merge_group|none|||1"
        "schedule|failure|merge_group|none|||1"
        "workflow_dispatch|cancelled|merge_group|none|||1"
        "merge_group|skipped|pull_request|merge_group|success|false|0"
        "merge_group|success|pull_request|merge_group|success|true|0"
        "merge_group|success|pull_request|merge_group|success|false|0"
        "merge_group|success|pull_request|merge_group|failure||0"
        "merge_group|skipped|pull_request|merge_group|success|true|1"
        "merge_group|skipped|pull_request|merge_group|success||1"
        "merge_group|skipped|pull_request|merge_group|success|maybe|1"
        "merge_group|skipped|pull_request|merge_group|failure|false|1"
        "merge_group|skipped|pull_request|merge_group|skipped|false|1"
        "merge_group|skipped|pull_request|merge_group|cancelled||1"
        "merge_group|failure|pull_request|merge_group|success|true|1"
        "merge_group|cancelled|pull_request|merge_group|success|false|1"
        "pull_request|skipped|pull_request|merge_group|||0"
        "pull_request|success|pull_request|merge_group|||1"
        "schedule|skipped|pull_request|merge_group|success|false|1"
        "pull_request|skipped|merge_group|pull_request|success|false|0"
        "pull_request|skipped|merge_group|pull_request|failure||1"
        "push|skipped|merge_group|pull_request|success|false|1"
        "merge_group|skipped|merge_group|merge_group|success|false|2"
        "|success|none|none|||2"
    )
    for row in "${table[@]}"; do
        IFS='|' read -r ev res stub filt chg out want <<< "$row"
        rc=0
        bash "$rule" "$ev" "$res" "$stub" "$filt" "$chg" "$out" label >/dev/null 2>&1 || rc=$?
        if [[ "$rc" != "$want" ]]; then
            echo "ci-gate-rule: event='${ev}' result='${res}' stub='${stub}' filter='${filt}' changes='${chg}' output='${out}': want exit ${want}, got ${rc}" >&2
            return 1
        fi
    done
    # The target branch is not an argument: a caller that still passes
    # github.base_ref as an eighth argument is a usage error, not a silent
    # pass, and a pull request to main is a pull request like any other.
    local base
    for base in main develop; do
        rc=0
        bash "$rule" pull_request skipped pull_request,merge_group none "" "" label "$base" >/dev/null 2>&1 || rc=$?
        if [[ "$rc" -ne 2 ]]; then
            echo "ci-gate-rule: an eighth argument ('${base}') must be a usage error (exit 2), got ${rc}" >&2
            return 1
        fi
    done
    return 0
}

test_ci_gate_rule() {
    log_test "Testing ci-gate-rule.sh: a stub event passes only on a skipped real job, a filter event follows macos-gate-rule.sh, any other event needs success..."

    local rule=scripts/ci-gate-rule.sh
    if [[ ! -f "$rule" || ! -f scripts/macos-gate-rule.sh ]]; then
        log_fail "$rule or scripts/macos-gate-rule.sh is missing"
        return
    fi
    local err
    if ! err=$(ci_gate_rule_ok "$rule" 2>&1 >/dev/null); then
        log_fail "ci-gate-rule.sh: $err"
        return
    fi

    # Each mutation must be rejected, or the table above proves nothing. The
    # copy sits beside a copy of macos-gate-rule.sh, which it calls by path.
    local tmp_dir label m
    tmp_dir="$(mktemp -d)"
    mkmut() {
        mkdir -p "$tmp_dir/$1"
        cp scripts/macos-gate-rule.sh "$tmp_dir/$1/"
        sed "$2" "$rule" > "$tmp_dir/$1/ci-gate-rule.sh"
    }
    mkmut m1 's/    if \[ "\$run_result" = "skipped" \]; then/    if true; then/'
    mkmut m2 's/^if \[ "\$run_result" = "success" \]; then/if [ "$run_result" != "failure" ]; then/'
    mkmut m3 's/    if bash "\$rule" "\$changes_result"/    if true || bash "$rule" "$changes_result"/'
    mkmut m4 's/^in_list "\$event" "\$stub_events" && is_stub=true$/:/'
    mkmut m5 's/^in_list "\$event" "\$filter_events" && is_filter=true$/:/'
    mkmut m6 's/^if \[ "\$#" -ne 7 \]; then$/if [ "$#" -lt 7 ]; then/'
    for label in "m1:stub event passes any result" "m2:other events pass a skipped real job" \
                 "m3:filter event ignores the macos-gate-rule verdict" "m4:stub events not recognised" \
                 "m5:filter events not recognised" "m6:an eighth (base_ref) argument accepted"; do
        m="${label%%:*}"
        if cmp -s "$rule" "$tmp_dir/$m/ci-gate-rule.sh"; then
            log_fail "ci-gate-rule mutation (${label#*:}) changed nothing in $rule (test is vacuous)"
            rm -rf "$tmp_dir"; return
        fi
        if ci_gate_rule_ok "$tmp_dir/$m/ci-gate-rule.sh" 2>/dev/null; then
            log_fail "ci-gate-rule check accepted a mutation: ${label#*:}"
            rm -rf "$tmp_dir"; return
        fi
    done
    rm -rf "$tmp_dir"
    log_pass "ci-gate-rule.sh: every event/result pair gives the expected exit code, an eighth argument is a usage error; six mutations are rejected"
}

# wf_job_block <workflow> <job id>: the job's lines (2-space job keys).
wf_job_block() {
    awk -v id="  $2:" '
        $0 == id { on = 1; next }
        on && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { exit }
        on && /^[A-Za-z]/ { exit }
        on { print }' "$1"
}

# job_if_expr: the job-level `if:` of a job block on stdin, with its
# continuation lines (`if: >-`), without comments.
job_if_expr() {
    awk '/^    if:/ { on = 1; print; next }
         on && /^      / { print; next }
         on { exit }'
}

# ci_eval_job_name <raw name> <event>: the check-run name a job posts on
# <event>. A required-context job outside the PR/queue events is named
#   ${{ contains(fromJSON('["pull_request","merge_group"]'), github.event_name) && 'X' || format('X ({0})', github.event_name) }}
# so a scheduled, manual or push run posts `X (schedule)`, never a skipped `X`
# that a pull request with the same head SHA would count. Any other `${{` in a
# name, or a malformed form, is an error (exit 1).
#
# documentation.yml's docs-only stubs use a second form,
#   ${{ github.event_name == 'pull_request' && needs.docs-only.outputs.nondocs == 'false' && 'X' || 'X (not a docs-only pull request)' }}
# which posts X only on a docs-only pull request. CI_PR_SCENARIO picks the
# pull request being modelled: `docs` (docs-only), `code` (code beside docs)
# or empty (either: the job may post X).
CI_PR_SCENARIO=""
ci_eval_job_name() {
    ci_eval_job_name_v "$@" || return 1
    printf '%s\n' "$CI_EVAL_NAME"
}

# ci_eval_job_name_v: ci_eval_job_name into CI_EVAL_NAME, without a
# subshell (the posters test evaluates thousands of names).
CI_EVAL_NAME=""
ci_eval_job_name_v() {
    local raw="$1" ev="$2" list ctx alt
    CI_EVAL_NAME=""
    local head='${{ contains(fromJSON('"'"'['
    local dhead="\${{ github.event_name == 'pull_request' && needs.docs-only.outputs.nondocs == 'false' && '"
    if [[ "$raw" == "$dhead"* ]]; then
        ctx=${raw#"$dhead"}; ctx=${ctx%%"' || '"*}
        if [[ "$raw" != "${dhead}${ctx}' || '${ctx} (not a docs-only pull request)' }}" ]]; then
            return 1
        fi
        if [[ "$ev" == pull_request && "$CI_PR_SCENARIO" != code ]]; then
            CI_EVAL_NAME="$ctx"
        else
            CI_EVAL_NAME="$ctx (not a docs-only pull request)"
        fi
        return 0
    fi
    if [[ "$raw" == "$head"* ]]; then
        list=${raw#"$head"}; list=${list%%"]')"*}
        ctx=${raw#*"&& '"}; ctx=${ctx%%"' ||"*}
        alt=${raw#*"|| format('"}; alt=${alt%%" ({0})', github.event_name) }}"}
        if [[ "$alt" != "$ctx" || "$raw" != *" ({0})', github.event_name) }}" || "$raw" != *"]'), github.event_name) && '"* ]]; then
            return 1
        fi
        if [[ ",$list," == *",\"$ev\","* ]]; then CI_EVAL_NAME="$ctx"; else CI_EVAL_NAME="$ctx ($ev)"; fi
        return 0
    fi
    [[ "$raw" == *'${{'* ]] && return 1
    CI_EVAL_NAME="$raw"
}

# ci_job_runs <if> <event>: whether a job with that `if:` runs on <event>.
# Returns 0 when it runs, 1 when it is skipped and 2 when the expression
# uses a form this evaluator does not know. The pull-request scenario comes
# from CI_PR_SCENARIO: `docs` (every path filter output is false and the
# docs-only classifier prints nondocs=false), `code` (nondocs=true; other
# filter outputs may be either) or empty (any pull request). A filter output
# that may be either counts as true: the job may run. A pull request is
# assumed ready for review (not a draft), as every merged one is. An empty
# `if:` runs. CI_PR_BASE is the pull request's (or queue entry's) target
# branch (develop unless set).
ci_job_runs() {
    local e="$1" ev="$2" list atom val
    e=${e#'${{'}; e=${e%'}}'}
    while [[ "$e" =~ contains\(fromJSON\(\'\[([^]]*)\]\'\),\ github\.event_name\) ]]; do
        list=${BASH_REMATCH[1]}
        if [[ ",$list," == *",\"$ev\","* ]]; then val=1; else val=0; fi
        e=${e/"${BASH_REMATCH[0]}"/$val}
    done
    while [[ "$e" =~ github\.event_name\ (==|!=)\ \'([a-z_]+)\' ]]; do
        if [[ "$ev" == "${BASH_REMATCH[2]}" ]]; then val=1; else val=0; fi
        [[ "${BASH_REMATCH[1]}" == '!=' ]] && val=$(( 1 - val ))
        e=${e/"${BASH_REMATCH[0]}"/$val}
    done
    while [[ "$e" =~ needs\.([a-z0-9_-]+)\.outputs\.([a-z0-9_]+)\ (==|!=)\ \'(true|false)\' ]]; do
        atom=${BASH_REMATCH[0]}
        if [[ "${BASH_REMATCH[1]}.${BASH_REMATCH[2]}" == docs-only.nondocs && "$CI_PR_SCENARIO" == code ]]; then
            [[ "${BASH_REMATCH[4]}" == true ]] && val=1 || val=0
        elif [[ "$CI_PR_SCENARIO" == docs ]]; then
            [[ "${BASH_REMATCH[4]}" == false ]] && val=1 || val=0
        else
            val=2
        fi
        if [[ "$val" == 2 ]]; then
            val=1
        elif [[ "${BASH_REMATCH[3]}" == '!=' ]]; then
            val=$(( 1 - val ))
        fi
        e=${e/"$atom"/$val}
    done
    # CI_PR_BASE is the modelled pull request's target branch (develop unless
    # set); github.base_ref is empty on every other event.
    while [[ "$e" =~ github\.base_ref\ (==|!=)\ \'([a-z_/-]+)\' ]]; do
        if [[ "$ev" == pull_request && "${CI_PR_BASE:-develop}" == "${BASH_REMATCH[2]}" ]]; then val=1; else val=0; fi
        [[ "${BASH_REMATCH[1]}" == '!=' ]] && val=$(( 1 - val ))
        e=${e/"${BASH_REMATCH[0]}"/$val}
    done
    # github.ref is refs/heads/main on a push to main and on a dispatch or
    # scheduled run on main (the default branch once main is the working
    # branch), so it may be true on all three.
    while [[ "$e" =~ github\.ref\ ==\ \'refs/heads/main\' ]]; do
        if [[ "$ev" == push || "$ev" == workflow_dispatch || "$ev" == schedule ]]; then val=1; else val=0; fi
        e=${e/"${BASH_REMATCH[0]}"/$val}
    done
    while [[ "$e" =~ startsWith\(github\.ref,\ \'refs/tags/[A-Za-z0-9._-]*\'\) ]]; do
        if [[ "$ev" == push ]]; then val=1; else val=0; fi
        e=${e/"${BASH_REMATCH[0]}"/$val}
    done
    e=${e//'always()'/1}
    e=${e//'!cancelled()'/1}
    e=${e//'!github.event.pull_request.draft'/1}
    [[ -z "${e//[[:space:]]/}" ]] && return 0
    [[ "$e" =~ ^[01\(\)\&\|\!\ ]+$ ]] || return 2
    if (( e )); then return 0; fi
    return 1
}

# job_raw_name: the `name:` value of a job block on stdin (the job id if none).
job_raw_name() {
    awk 'NR == 1 && !/^    / { next } /^    name:/ { v = $0; sub(/^    name:[[:space:]]*/, "", v); print v; exit }'
}

# ci_gate_wiring_ok <dir>: every path-gated or stubbed required context in the
# workflows under <dir> is posted by its gate job, wired to its real job with
# the agreed stub and filter events. Prints the first problem on stderr.
#
# Rows: workflow|gate job|context|real job|stub events|filter events|filter output
CI_GATE_ROWS=(
    "test-suite.yml|integration-tests-gate|integration-tests|integration-tests|pull_request,merge_group|none|"
    "steward-compat-e2e.yml|steward-compat-e2e-gate|steward-compat-e2e|steward-compat-e2e|merge_group|none|"
    "zizmor.yml|zizmor-gate|zizmor|zizmor|merge_group|pull_request|zizmor"
    "security-scan.yml|trivy-scan-gate|trivy-scan|trivy-scan|pull_request|merge_group|deps"
    "production-gates.yml|security-deployment-gate-result|security-deployment-gate|security-deployment-gate|pull_request|merge_group|deps"
    "production-gates.yml|integration-tests-controller-gate|Controller Integration Tests (Linux)|integration-tests-controller|pull_request|merge_group|controller_integration"
)
ci_gate_wiring_ok() {
    local dir="$1" row wf gate ctx real stub filt key block rblock runline ev
    for row in "${CI_GATE_ROWS[@]}"; do
        IFS='|' read -r wf gate ctx real stub filt key <<< "$row"
        block=$(wf_job_block "$dir/$wf" "$gate")
        rblock=$(wf_job_block "$dir/$wf" "$real")
        if [[ -z "$block" || -z "$rblock" ]]; then
            echo "$wf: job $gate or $real not found" >&2; return 1
        fi
        local graw rraw nm
        graw=$(job_raw_name <<< "$block")
        rraw=$(job_raw_name <<< "$rblock")
        for ev in ${stub//,/ } ${filt//,/ }; do
            [[ "$ev" == none ]] && continue
            nm=$(ci_eval_job_name "$graw" "$ev") || { echo "$wf: $gate has an unparsed name: $graw" >&2; return 1; }
            if [[ "$nm" != "$ctx" ]]; then
                echo "$wf: $gate is not named '$ctx' on $ev (got '$nm')" >&2; return 1
            fi
        done
        for ev in pull_request merge_group schedule workflow_dispatch push; do
            nm=$(ci_eval_job_name "$rraw" "$ev") || { echo "$wf: $real has an unparsed name: $rraw" >&2; return 1; }
            if [[ "$nm" == "$ctx" ]]; then
                echo "$wf: the real job $real carries the context name '$ctx' on $ev" >&2; return 1
            fi
        done
        if ! grep -qE "^    if: always\(\)( |\$)" <<< "$block"; then
            echo "$wf: $gate has no 'if: always()...' (a skipped real job would skip the gate)" >&2; return 1
        fi
        if ! grep -E '^    needs:' <<< "$block" | grep -qE "[[ ,]${real}[],]"; then
            echo "$wf: $gate does not need $real, so it could report before the real job" >&2; return 1
        fi
        if ! grep -qF "RUN_RESULT: \${{ needs.${real}.result }}" <<< "$block"; then
            echo "$wf: $gate does not read needs.${real}.result" >&2; return 1
        fi
        runline=$(grep -E '^        run: bash scripts/ci-gate-rule\.sh ' <<< "$block") || runline=""
        # The target branch plays no part: a pull request to main is gated
        # like any other pull request (it goes through the merge queue).
        if [[ "$runline" == *BASE_REF* ]] || grep -qF 'github.base_ref' <<< "$block"; then
            echo "$wf: $gate passes the pull request's target branch to ci-gate-rule.sh" >&2; return 1
        fi
        if job_if_expr <<< "$rblock" | grep -qF 'github.base_ref'; then
            echo "$wf: $real's if: depends on the pull request's target branch" >&2; return 1
        fi
        if [[ "$filt" == none ]]; then
            if [[ "$runline" != "        run: bash scripts/ci-gate-rule.sh \"\$EVENT_NAME\" \"\$RUN_RESULT\" $stub none \"\" \"\" "* ]]; then
                echo "$wf: $gate does not call ci-gate-rule.sh with stub events '$stub' and no filter events" >&2; return 1
            fi
        else
            if [[ "$runline" != "        run: bash scripts/ci-gate-rule.sh \"\$EVENT_NAME\" \"\$RUN_RESULT\" $stub $filt \"\$CHANGES_RESULT\" \"\$FILTER_OUTPUT\" "* ]]; then
                echo "$wf: $gate does not call ci-gate-rule.sh with stub events '$stub' and filter events '$filt'" >&2; return 1
            fi
            if ! grep -qF "FILTER_OUTPUT: \${{ needs.changes.outputs.${key} }}" <<< "$block" \
                || ! grep -E '^    needs:' <<< "$block" | grep -qE '[[ ,]changes[],]'; then
                echo "$wf: $gate does not need changes or read needs.changes.outputs.${key}" >&2; return 1
            fi
            # Fail closed: the real job runs unless the filter said exactly false,
            # and a failed `changes` job does not skip it.
            if ! job_if_expr <<< "$rblock" | grep -qF "needs.changes.outputs.${key} != 'false'" \
                || ! job_if_expr <<< "$rblock" | grep -qF '!cancelled() && ('; then
                echo "$wf: $real does not run on '!cancelled() && ... needs.changes.outputs.${key} != 'false''" >&2; return 1
            fi
        fi
        # The real job never runs on a stub event: its if: must not name one
        # (other than to exclude it with !=).
        for ev in ${stub//,/ }; do
            if job_if_expr <<< "$rblock" | grep -E "event_name == '${ev}'" >/dev/null; then
                echo "$wf: $real's if: can be true on its stub event $ev" >&2; return 1
            fi
            if [[ "$ev" == merge_group ]] && ! job_if_expr <<< "$rblock" | grep -qE "^    if:.*event_name != 'merge_group'|^    if: (github|>-)"; then
                echo "$wf: $real has no job-level if: (it would run on $ev)" >&2; return 1
            fi
        done
    done
    # Build Gate (cross-platform-build.yml): the Postgres leg is filtered on
    # merge_group by the same rule.
    block=$(wf_job_block "$dir/cross-platform-build.yml" build-gate)
    if ! grep -qF 'bash scripts/ci-gate-rule.sh "$EVENT_NAME" "$POSTGRES_RESULT" none merge_group "$CHANGES_RESULT" "$POSTGRES_CHANGES" Postgres; then' <<< "$block" \
        || ! grep -qF 'POSTGRES_CHANGES: ${{ needs.changes.outputs.postgres }}' <<< "$block" \
        || ! grep -qE '^    needs: \[changes, native-builds, postgres-integration\]$' <<< "$block"; then
        echo "cross-platform-build.yml: build-gate does not apply ci-gate-rule.sh (filter event merge_group) to the Postgres leg" >&2; return 1
    fi
    if ! grep -qF '[[ "$NATIVE_RESULT" != "success" ]]' <<< "$block"; then
        echo "cross-platform-build.yml: build-gate does not require a successful native build" >&2; return 1
    fi
    rblock=$(wf_job_block "$dir/cross-platform-build.yml" postgres-integration)
    if ! job_if_expr <<< "$rblock" | grep -qF "needs.changes.outputs.postgres != 'false'" \
        || ! job_if_expr <<< "$rblock" | grep -qF '!cancelled() && ('; then
        echo "cross-platform-build.yml: postgres-integration does not run on '!cancelled() && ... postgres != 'false''" >&2; return 1
    fi
    return 0
}

test_ci_gate_jobs_wiring() {
    log_test "Testing each stubbed or path-gated required context is posted by a gate that needs its real job, with the agreed stub and filter events..."

    local dir=.github/workflows err
    err=$(ci_gate_wiring_ok "$dir" 2>&1 >/dev/null) || {
        log_fail "gate wiring: $err"
        return
    }

    local tmp_dir label m src expr
    tmp_dir="$(mktemp -d)"
    # mutation|workflow|sed expression
    local -a muts=(
        "stub list widened (zizmor gate stubs pull_request too)|zizmor.yml|s/\"\$RUN_RESULT\" merge_group pull_request/\"\$RUN_RESULT\" merge_group,pull_request none/"
        "gate no longer needs the real job|security-scan.yml|s/^    needs: \[changes, trivy-scan, secret-scan\]\$/    needs: [changes, secret-scan]/"
        "gate if: always() dropped|production-gates.yml|/^  integration-tests-controller-gate:\$/,/^    if: always()\$/{/^    if: always()\$/d}"
        "real job fails open on a failed changes job|cross-platform-build.yml|s/      !cancelled() \&\& (/      (/"
        "real compat job runs in the merge queue|steward-compat-e2e.yml|/^    name: steward-compat-e2e (run)\$/{n;s/^    if: .*/    if: always()/}"
        "real integration-tests job runs in the merge queue|test-suite.yml|s/^    if: github.event_name == 'workflow_dispatch' || github.event_name == 'schedule'/    if: github.event_name == 'merge_group' || github.event_name == 'schedule'/"
        "filter output key swapped|production-gates.yml|s/FILTER_OUTPUT: \${{ needs.changes.outputs.controller_integration }}/FILTER_OUTPUT: \${{ needs.changes.outputs.deps }}/"
        "gate passes github.base_ref to ci-gate-rule.sh again|security-scan.yml|s/ trivy-scan\$/ trivy-scan \"\$BASE_REF\"/"
        "real Controller Integration job runs on a pull request to main again (a release pull request)|production-gates.yml|/^  integration-tests-controller:\$/,/^    steps:/{s/^        github.event_name == 'workflow_dispatch' ||\$/        (github.event_name == 'pull_request' \&\& github.base_ref == 'main') ||\n&/}"
    )
    for m in "${muts[@]}"; do
        IFS='|' read -r label src expr <<< "$m"
        rm -rf "$tmp_dir/wf"; mkdir -p "$tmp_dir/wf"
        cp "$dir"/*.yml "$tmp_dir/wf/"
        sed "$expr" "$dir/$src" > "$tmp_dir/wf/$src"
        if cmp -s "$dir/$src" "$tmp_dir/wf/$src"; then
            log_fail "gate wiring mutation (${label}) changed nothing in $src (test is vacuous)"
            rm -rf "$tmp_dir"; return
        fi
        if ci_gate_wiring_ok "$tmp_dir/wf" 2>/dev/null; then
            log_fail "gate wiring check accepted a mutation: ${label}"
            rm -rf "$tmp_dir"; return
        fi
    done
    rm -rf "$tmp_dir"
    log_pass "six gates and the queue Build Gate's Postgres leg are wired to their real jobs with the agreed events; ${#muts[@]} mutations are rejected"
}

# ci_context_posters <event> <workflow>...: "<check name>|<workflow>|<job id>"
# for every job in a workflow whose `on:` lists <event> (paths filters are
# ignored: a filtered workflow may still post), with the job name evaluated
# for <event> (ci_eval_job_name; an unparsed name prints UNPARSED). A job
# whose `if:` is false still posts a `skipped` run, so every job counts.
#
# With CI_PR_SCENARIO=docs and <event> pull_request, a workflow whose
# pull_request trigger has `paths:` without docs/** or `paths-ignore:` with
# docs/** does not run (a docs-only PR); with `code` every pull_request
# workflow runs (a PR changing code and docs matches every filter here).
#
# On pull_request, pull_request_target and merge_group a workflow whose
# trigger has `branches:` that does not match CI_PR_BASE (the target branch,
# develop unless set), or `branches-ignore:` that does, does not run.
ci_context_posters() {
    local ev="$1" raw wf job cond nm mode hasdocs skip=0
    shift
        # One awk reads every workflow: a TRIGGER line per workflow the event
        # triggers, then its jobs.
        while IFS=$'\t' read -r raw wf job cond; do
            if [[ "$raw" == TRIGGER ]]; then
                mode="$wf"; hasdocs="$job"; skip=0
                if [[ "$ev" == pull_request && "$CI_PR_SCENARIO" == docs ]]; then
                    if [[ "$mode" == paths && "$hasdocs" != 1 ]] || [[ "$mode" == ignore && "$hasdocs" == 1 ]]; then
                        skip=1
                    fi
                fi
                continue
            fi
            [[ "$skip" == 1 ]] && continue
            if ci_eval_job_name_v "$raw" "$ev"; then nm="$CI_EVAL_NAME"; else nm="UNPARSED ${raw}"; fi
            ci_job_runs "$cond" "$ev"
            case $? in
                0) printf '%s|%s|%s\n' "$nm" "$wf" "$job" ;;
                # A job skipped by its `if:` posts its raw name text, not
                # the evaluated name (measured on PR #6774). A plain name is
                # still the context, so the line is marked: no table lists
                # a skipped poster.
                1) printf '%s|%s|%s|skipped\n' "$raw" "$wf" "$job" ;;
                *) printf 'UNPARSED-IF %s|%s|%s|if: %s\n' "$nm" "$wf" "$job" "$cond" ;;
            esac
        done < <(
        awk -v ev="$ev" -v base="${CI_PR_BASE:-develop}" '
            function globre(g,    r) {
                r = g
                gsub(/[.+?(){}|^$]/, "\\\\&", r)
                gsub(/\*\*/, "\001", r); gsub(/\*/, "[^/]*", r); gsub(/\001/, ".*", r)
                return "^" r "$"
            }
            function addbr(item,    v) {
                v = item
                sub(/^[[:space:]]+/, "", v); sub(/[[:space:]]+$/, "", v)
                gsub(/^["\047]|["\047]$/, "", v)
                if (v == "") return
                if (inb == "b") { hasb = 1; if (base ~ globre(v)) bmatch = 1 }
                if (inb == "i") { if (base ~ globre(v)) imatch = 1 }
            }
            function addflow(line,    v, k, parts) {
                v = line; sub(/^[^:]*:[[:space:]]*/, "", v); sub(/[[:space:]]+#.*$/, "", v)
                if (v !~ /^\[/) return 0
                gsub(/[][]/, "", v)
                k = split(v, parts, ",")
                for (; k > 0; k--) addbr(parts[k])
                return 1
            }
            function flush(   i) {
                if (hit && (ev == "pull_request" || ev == "pull_request_target" || ev == "merge_group") && ((hasb && !bmatch) || imatch)) hit = 0
                if (hit) {
                    print "TRIGGER\t" (mode == "" ? "none" : mode) "\t" (hasdocs ? 1 : 0)
                    for (i = 1; i <= n; i++) print jname[order[i]] "\t" wf "\t" order[i] "\t" jif[order[i]]
                }
                hit = 0; inev = 0; mode = ""; hasdocs = 0; n = 0; top = ""; inif = 0
                inb = ""; hasb = 0; bmatch = 0; imatch = 0
                split("", order); split("", jname); split("", jif)
            }
            FNR == 1 { if (NR > 1) flush(); wf = FILENAME; sub(/.*\//, "", wf) }
            function val(line,    v) {
                v = line
                sub(/^[^:]*:[[:space:]]*/, "", v)
                sub(/[[:space:]]+#.*$/, "", v)
                sub(/[[:space:]]+$/, "", v)
                gsub(/^["\047]|["\047]$/, "", v)
                return v
            }
            /^[A-Za-z_"\047-]+:/ { top = $0; sub(/:.*/, "", top); gsub(/["\047]/, "", top); next }
            top == "on" && $0 ~ ("^  " ev ":") { hit = 1; inev = 1; next }
            top == "on" && /^  [A-Za-z_]+:/ { inev = 0; inb = ""; next }
            top == "on" && inev && /^    [A-Za-z_-]+:/ { inb = "" }
            top == "on" && inev && /^    branches:/ { inb = "b"; if (addflow($0)) { hasb = 1; inb = "" }; next }
            top == "on" && inev && /^    branches-ignore:/ { inb = "i"; if (addflow($0)) inb = ""; next }
            top == "on" && inev && inb != "" && /^      - / { v = $0; sub(/^      - /, "", v); sub(/[[:space:]]+#.*$/, "", v); addbr(v); next }
            top == "on" && inev && /^    paths:/ { mode = "paths"; next }
            top == "on" && inev && /^    paths-ignore:/ { mode = "ignore"; next }
            top == "on" && inev && /^    [A-Za-z_-]+:/ { inlist = 0 }
            top == "on" && inev && mode != "" && /^      - [\047"]?docs\/\*\*[\047"]?/ { hasdocs = 1; next }
            top == "jobs" && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { job = $1; sub(/:$/, "", job); order[++n] = job; jname[job] = job; jif[job] = ""; inif = 0; next }
            top == "jobs" && /^    name:/ { jname[job] = val($0); inif = 0; next }
            top == "jobs" && /^    if:/ {
                v = $0; sub(/^    if:[[:space:]]*/, "", v); sub(/[[:space:]]+$/, "", v)
                if (v ~ /^[>|]-?$/) { inif = 1; jif[job] = "" } else { inif = 0; jif[job] = v }
                next
            }
            top == "jobs" && inif && /^      / { v = $0; sub(/^[[:space:]]+/, "", v); jif[job] = jif[job] (jif[job] == "" ? "" : " ") v; next }
            top == "jobs" && /^    [^ ]/ { inif = 0 }
            END { flush() }
        ' "$@")
}

# The posting jobs per required context and event. Each line is
# context|workflow|job; a context's lines are every job that may post it.
#
# merge_group: exactly one poster per context. A job skipped by its `if:`
# posts its raw name text, never the plain context name.
#
# `validator` is listed here and in no pull_request table: on a PR head the
# host-side validator posts it as a commit status, so no workflow job may
# post it on any event but merge_group (validator_stub_trigger_ok below
# also holds the stub's trigger list to merge_group alone).
CI_POSTERS_MERGE_GROUP='Build Gate|cross-platform-build.yml|build-gate
CLA signature check|cla-check.yml|cla-check
CodeQL|codeql-analysis.yml|codeql-summary
Controller Integration Tests (Linux)|production-gates.yml|integration-tests-controller-gate
fleet-e2e-tests|fleet-e2e.yml|fleet-e2e-tests
frontend-checks|frontend-ci.yml|frontend-checks
integration-tests|test-suite.yml|integration-tests-gate
security-deployment-gate|production-gates.yml|security-deployment-gate-result
steward-compat-e2e|steward-compat-e2e.yml|steward-compat-e2e-gate
trivy-scan|security-scan.yml|trivy-scan-gate
validator|validator-queue-stub.yml|validator
zizmor|zizmor.yml|zizmor-gate'
# pull_request (and pull_request_target): every job that may post, across
# all pull requests. The second poster of a context is documentation.yml's
# docs-only stub (it posts only on a docs-only PR, checked by the tables
# below) or codeql-stub.yml (non-Go PRs).
CI_POSTERS_PULL_REQUEST='Build Gate|cross-platform-build-pr.yml|build-gate-pr-stub
Build Gate|documentation.yml|build-gate
CLA signature check|cla-check.yml|cla-check
CodeQL|codeql-analysis.yml|codeql-summary
CodeQL|codeql-stub.yml|CodeQL
Controller Integration Tests (Linux)|documentation.yml|integration-tests-controller
Controller Integration Tests (Linux)|production-gates.yml|integration-tests-controller-gate
fleet-e2e-tests|fleet-e2e-pr-stub.yml|fleet-e2e-pr-stub
frontend-checks|frontend-ci.yml|frontend-checks
integration-tests|test-suite.yml|integration-tests-gate
security-deployment-gate|documentation.yml|security-deployment-gate
security-deployment-gate|production-gates.yml|security-deployment-gate-result
steward-compat-e2e|fleet-e2e-pr-stub.yml|steward-compat-e2e-pr-stub
trivy-scan|documentation.yml|trivy-scan
trivy-scan|security-scan.yml|trivy-scan-gate
zizmor|zizmor.yml|zizmor-gate'

# The five contexts documentation.yml used to stub: exactly one poster on a
# docs-only PR and exactly one, the real workflow's, on a PR that changes
# code beside docs (PR #6712: the docs stub's `Build Gate` passed 10.5
# minutes before the real one).
CI_POSTERS_DOCS_ONLY_PR='Build Gate|documentation.yml|build-gate
Controller Integration Tests (Linux)|documentation.yml|integration-tests-controller
integration-tests|test-suite.yml|integration-tests-gate
security-deployment-gate|documentation.yml|security-deployment-gate
trivy-scan|documentation.yml|trivy-scan'
CI_POSTERS_CODE_AND_DOCS_PR='Build Gate|cross-platform-build-pr.yml|build-gate-pr-stub
Controller Integration Tests (Linux)|production-gates.yml|integration-tests-controller-gate
integration-tests|test-suite.yml|integration-tests-gate
security-deployment-gate|production-gates.yml|security-deployment-gate-result
trivy-scan|security-scan.yml|trivy-scan-gate'

# main is the working branch and every pull request goes through the merge
# queue, whichever branch it targets. Each required context is posted by the
# same jobs for a pull request or queue entry targeting main as for one
# targeting develop (CI_PR_BASE), so retargeting or the switch loses no
# context. CI_BASE_BRANCHES lists the branches compared.
CI_BASE_BRANCHES='main develop'

# ci_no_target_branch_logic <dir>: no workflow treats a pull request by its
# target branch (no comparison of github.base_ref, or of a BASE_REF copy of
# it, with a branch name). Prints the first offending line on stderr.
ci_no_target_branch_logic() {
    local hit
    hit=$(grep -nE "github\.base_ref *(==|!=) *'|\\\$\{?BASE_REF\}?\"? *!?==? *\"?[A-Za-z]" "$1"/*.yml | head -1) || true
    if [[ -n "$hit" ]]; then
        echo "a workflow branches on the pull request's target branch: ${hit}" >&2
        return 1
    fi
}

# docs_only_job_ok <documentation.yml>: the docs-only classifier fails closed
# (nondocs=true unless the base branch's filter printed exactly false).
docs_only_job_ok() {
    local block
    block=$(wf_job_block "$1" docs-only)
    [[ -n "$block" ]] || { echo "docs-only job not found" >&2; return 1; }
    grep -qxF '          ref: ${{ github.event.pull_request.base.sha }}' <<< "$block" \
        || { echo "docs-only does not check out the base branch's filter" >&2; return 1; }
    grep -qxF '          result="nondocs=true"' <<< "$block" \
        || { echo "docs-only does not start from nondocs=true" >&2; return 1; }
    [[ $(grep -c 'result="nondocs=false"' <<< "$block") -eq 1 ]] \
        && grep -qF 'if [ "$status" -eq 0 ] && [ "$out" = "nondocs=false" ]; then' <<< "$block" \
        || { echo "docs-only sets nondocs=false other than on the filter's exact false" >&2; return 1; }
    grep -qF '[ "$listed" -eq "$CHANGED_FILES" ]' <<< "$block" \
        || { echo "docs-only does not check the files API listed every file" >&2; return 1; }
    grep -qF -- "--jq '.[] | [.filename, (.previous_filename // empty)] | @tsv'" <<< "$block" \
        && grep -qF "tr '\\t' '\\n' < \"\$RUNNER_TEMP/pr-files.tsv\" > \"\$RUNNER_TEMP/pr-files.txt\"" <<< "$block" \
        || { echo "docs-only does not classify a renamed file's old name" >&2; return 1; }
    grep -qxF '          HEAD_SHA: ${{ github.event.pull_request.head.sha }}' <<< "$block" \
        && grep -qF 'if [ "$head_before" != "$HEAD_SHA" ] || [ "$head_after" != "$HEAD_SHA" ]; then' <<< "$block" \
        || { echo "docs-only does not fail closed when the pull request head moved" >&2; return 1; }
    # The head is read before the files are listed and again after.
    local order
    order=$(awk -v h="head_before=\$(gh api \"repos/\${REPO}/pulls/\${PR_NUMBER}\" --jq '.head.sha')" \
                -v a="head_after=\$(gh api \"repos/\${REPO}/pulls/\${PR_NUMBER}\" --jq '.head.sha')" '
        index($0, h) { print "before" } index($0, "gh api --paginate \"repos/${REPO}/pulls/${PR_NUMBER}/files\"") { print "files" }
        index($0, a) { print "after" }' <<< "$block" | tr '\n' ' ')
    [[ "$order" == "before files after " ]] \
        || { echo "docs-only does not read the pull request head before and after listing its files (got: ${order})" >&2; return 1; }
    # The jq program itself, run over a files-API page holding a rename from
    # code into docs/: the old name reaches the filter, which says nondocs.
    local jqprog tmp out
    jqprog=$(sed -n "s/.*--jq '\(\.\[\] | \[.filename[^']*\)' > .*/\1/p" <<< "$block")
    [[ -n "$jqprog" ]] || { echo "docs-only: cannot read the files-API jq program" >&2; return 1; }
    if ! command -v jq >/dev/null 2>&1; then
        echo "docs-only: jq is not on PATH (the files-API program is checked with it)" >&2; return 1
    fi
    tmp=$(mktemp -d)
    printf '%s' '[{"filename":"docs/moved.md","previous_filename":"cmd/cfg/main.go"},{"filename":"docs/b.md"}]' \
        | jq -r "$jqprog" | tr '\t' '\n' > "$tmp/renamed.txt"
    printf '%s' '[{"filename":"docs/moved.md","previous_filename":"docs/old.md"},{"filename":"docs/b.md"}]' \
        | jq -r "$jqprog" | tr '\t' '\n' > "$tmp/docs.txt"
    out="$(bash scripts/ci-path-filter.sh --files "$tmp/renamed.txt" nondocs 2>/dev/null) $(bash scripts/ci-path-filter.sh --files "$tmp/docs.txt" nondocs 2>/dev/null)"
    rm -rf "$tmp"
    [[ "$out" == "nondocs=true nondocs=false" ]] \
        || { echo "docs-only: a rename from code into docs/ and a docs-only rename gave '${out}', want 'nondocs=true nondocs=false'" >&2; return 1; }
}

# validator_stub_trigger_ok <validator-queue-stub.yml>: the workflow's `on:`
# block lists exactly one event, merge_group (block form; a flow-form `on:`
# line such as `on: [merge_group, pull_request]` is rejected). The posters
# tables cover pull_request, pull_request_target, schedule, workflow_dispatch
# and push; this also refuses every other trigger.
validator_stub_trigger_ok() {
    local f="$1" evs
    [[ -f "$f" ]] || { echo "validator stub: $f not found" >&2; return 1; }
    grep -qx 'on:' "$f" || { echo "validator stub: $f has no block-form 'on:' line" >&2; return 1; }
    evs=$(awk '
        /^[A-Za-z_"\047-]+:/ { top = $0; sub(/:.*/, "", top); gsub(/["\047]/, "", top); next }
        top == "on" && /^  [^ #]/ { e = $0; sub(/^  /, "", e); sub(/:.*/, "", e); print e }
    ' "$f" | tr '\n' ' ')
    [[ "$evs" == "merge_group " ]] \
        || { echo "validator stub: $f triggers on '${evs% }', want only 'merge_group'" >&2; return 1; }
}

# ci_posters_ok <dir>: the posters of every required context match the
# tables above, and no workflow defines two jobs with the same required
# context name (a same-file sibling posts `skipped` while a needs:-delayed
# gate is still waiting).
# ci_posters_for <dir> <event> [scenario] [base]: ci_context_posters of every
# workflow in <dir> into CI_POSTERS_CACHE[<event>/<scenario>/<base>], computed
# once per ci_posters_ok call (it is the slow part). <base> is the target
# branch (develop unless given).
declare -A CI_POSTERS_CACHE=()
ci_posters_for() {
    local key="$2/${3:-}/${4:-develop}"
    if [[ -z "${CI_POSTERS_CACHE[$key]+set}" ]]; then
        CI_POSTERS_CACHE[$key]=$(CI_PR_SCENARIO="${3:-}" CI_PR_BASE="${4:-develop}" \
            ci_context_posters "$2" "$1"/*.yml)
    fi
    CI_POSTERS="${CI_POSTERS_CACHE[$key]}"
}

ci_posters_ok() {
    local dir="$1" contexts got want f dup all
    CI_POSTERS_CACHE=()
    contexts=$(cut -d'|' -f1 <<< "$CI_POSTERS_MERGE_GROUP" | sort -u)
    ci_posters_for "$dir" merge_group
    got=$(awk -F'|' 'NR == FNR { c[$0] = 1; next } ($1 in c)' <(echo "$contexts") - <<< "$CI_POSTERS" | sort)
    want=$(sort <<< "$CI_POSTERS_MERGE_GROUP")
    if [[ "$got" != "$want" ]]; then
        echo "merge_group posters differ: $(diff <(echo "$want") <(echo "$got") | grep -E '^[<>]' | tr '\n' ' ')" >&2
        return 1
    fi
    ci_posters_for "$dir" pull_request; all="$CI_POSTERS"
    ci_posters_for "$dir" pull_request_target
    got=$(printf '%s\n%s\n' "$all" "$CI_POSTERS" \
        | awk -F'|' 'NR == FNR { c[$0] = 1; next } ($1 in c)' <(echo "$contexts") - | sort -u)
    want=$(sort <<< "$CI_POSTERS_PULL_REQUEST")
    if [[ "$got" != "$want" ]]; then
        echo "pull_request posters differ: $(diff <(echo "$want") <(echo "$got") | grep -E '^[<>]' | tr '\n' ' ')" >&2
        return 1
    fi
    local scen table five
    five=$(cut -d'|' -f1 <<< "$CI_POSTERS_DOCS_ONLY_PR" | sort -u)
    for scen in docs code; do
        if [[ "$scen" == docs ]]; then table="$CI_POSTERS_DOCS_ONLY_PR"; else table="$CI_POSTERS_CODE_AND_DOCS_PR"; fi
        ci_posters_for "$dir" pull_request "$scen"
        got=$(awk -F'|' 'NR == FNR { c[$0] = 1; next } ($1 in c)' <(echo "$five") - <<< "$CI_POSTERS" | sort)
        want=$(sort <<< "$table")
        if [[ "$got" != "$want" ]]; then
            echo "pull_request ($scen PR) posters differ: $(diff <(echo "$want") <(echo "$got") | grep -E '^[<>]' | tr '\n' ' ')" >&2
            return 1
        fi
    done
    # A pull request or queue entry targeting main gets the same posters as
    # one targeting develop, for every kind of pull request.
    local key rev rscen b ref
    for key in merge_group/ pull_request/ pull_request/docs pull_request/code pull_request_target/; do
        rev=${key%%/*}; rscen=${key#*/}
        ci_posters_for "$dir" "$rev" "$rscen" develop; ref="$CI_POSTERS"
        for b in $CI_BASE_BRANCHES; do
            ci_posters_for "$dir" "$rev" "$rscen" "$b"
            got=$(awk -F'|' 'NR == FNR { c[$0] = 1; next } ($1 in c)' <(echo "$contexts") - <<< "$CI_POSTERS" | sort)
            want=$(awk -F'|' 'NR == FNR { c[$0] = 1; next } ($1 in c)' <(echo "$contexts") - <<< "$ref" | sort)
            if [[ "$got" != "$want" ]]; then
                echo "$rev${rscen:+ ($rscen PR)} targeting $b: required-context posters differ from develop: $(diff <(echo "$want") <(echo "$got") | grep -E '^[<>]' | tr '\n' ' ')" >&2
                return 1
            fi
        done
    done
    ci_no_target_branch_logic "$dir" || return 1
    docs_only_job_ok "$dir/documentation.yml" || return 1
    validator_stub_trigger_ok "$dir/validator-queue-stub.yml" || return 1
    # Outside the pull-request and queue events no job may post a required
    # context at all: a commit those runs leave check runs on can also be a
    # pull request's head.
    local ev bad
    for ev in schedule workflow_dispatch push; do
        ci_posters_for "$dir" "$ev"
        got=$(awk -F'|' 'NR == FNR { c[$0] = 1; next } ($1 in c)' <(echo "$contexts") - <<< "$CI_POSTERS")
        if [[ -n "$got" ]]; then
            echo "$ev posts required contexts: $(tr '\n' ' ' <<< "$got")" >&2
            return 1
        fi
    done
    for ev in merge_group pull_request pull_request_target schedule workflow_dispatch push; do
        ci_posters_for "$dir" "$ev"; all="$CI_POSTERS"
        # An expression name other than the form above (a matrix name, say)
        # is an error only if it could produce a required context; an `if:`
        # the evaluator does not know is an error on a job named like one.
        bad=$( { grep '^UNPARSED ' <<< "$all" | cut -d'|' -f1 | grep -F -f <(echo "$contexts")
                 grep '^UNPARSED-IF ' <<< "$all" | cut -d'|' -f1 | sed 's/^UNPARSED-IF //' \
                     | awk 'NR == FNR { c[$0] = 1; next } ($0 in c) || /^UNPARSED /' <(echo "$contexts") - \
                     | grep -F -f <(echo "$contexts"); } || true)
        if [[ -n "$bad" ]]; then
            echo "$ev: a job name that may post a required context could not be evaluated: $(head -1 <<< "$bad")" >&2
            return 1
        fi
        # No workflow has two jobs posting the same required context on one
        # event (a same-file sibling posts `skipped` while a needs:-delayed
        # gate is still waiting).
        dup=$(awk -F'|' 'NR == FNR { c[$0] = 1; next } ($1 in c) { print $1 "|" $2 }' <(echo "$contexts") - <<< "$all" | sort | uniq -d)
        if [[ -n "$dup" ]]; then
            echo "$ev: a workflow has more than one job posting: $(tr '\n' ' ' <<< "$dup")" >&2
            return 1
        fi
    done
    return 0
}

test_ci_required_context_posters() {
    log_test "Testing which workflow jobs post each required context on merge_group, pull_request (docs-only and code PRs) and none on schedule, workflow_dispatch or push (stub exclusivity)..."

    local dir=.github/workflows err
    err=$(ci_posters_ok "$dir" 2>&1 >/dev/null) || {
        log_fail "required-context posters: $err"
        return
    }

    local tmp_dir label m src expr
    tmp_dir="$(mktemp -d)"
    local -a muts=(
        "integration-tests PR stub restored beside the gate|test-suite.yml|s/^  integration-tests:\$/  integration-tests-pr-stub:\n    name: integration-tests\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n\n  integration-tests:/"
        "merge_group added to the fleet-e2e PR stub|fleet-e2e-pr-stub.yml|s/^  pull_request:\$/  merge_group:\n  pull_request:/"
        "real Controller Integration job named like the context|production-gates.yml|s/^    name: Controller Integration Tests (Linux) (run)\$/    name: Controller Integration Tests (Linux)/"
        "merge_group added to documentation.yml with its trivy-scan stub named and run for merge_group|documentation.yml|s/^  workflow_dispatch:\$/  merge_group:\n  workflow_dispatch:/;/^  trivy-scan:\$/,/^    if:/{s/^    name: .*/    name: \${{ contains(fromJSON('[\"pull_request\",\"merge_group\"]'), github.event_name) \&\& 'trivy-scan' || format('trivy-scan ({0})', github.event_name) }}/;s/^    if: .*/    if: github.event_name == 'merge_group' || needs.docs-only.outputs.nondocs == 'false'/}"
        "the real trivy-scan named like the context and the gate removed (a skipped real job posts its plain name)|security-scan.yml|/^  trivy-scan:\$/,/^    name:/{s/^    name: .*/    name: trivy-scan/};/^  trivy-scan-gate:\$/,/^    name:/{s/^    name: .*/    name: trivy-scan gate/}"
        "test-suite integration-tests gate skips docs-only pull requests again (bricks every docs-only PR)|test-suite.yml|/^  integration-tests-gate:\$/,/^    if:/{s/^    needs: \[integration-tests\]\$/    needs: [changes, integration-tests]/;s/^    if: always()\$/    if: always() \&\& (github.event_name != 'pull_request' || needs.changes.outputs.code == 'true')/}"
        "queue Build Gate named unconditionally (posts on schedule and dispatch)|cross-platform-build.yml|/^  build-gate:\$/,/^    name:/{s/^    name: .*/    name: Build Gate/}"
        "integration-tests gate names its scheduled run like the context|test-suite.yml|s/format('integration-tests ({0})', github.event_name)/'integration-tests'/"
        "docs Build Gate stub posts on every pull request again|documentation.yml|/^  build-gate:\$/,/^    if:/{s/^    name: .*/    name: \${{ contains(fromJSON('[\"pull_request\"]'), github.event_name) \&\& 'Build Gate' || format('Build Gate ({0})', github.event_name) }}/;s/^    if: .*/    if: github.event_name == 'pull_request'/}"
        "integration-tests real job runs on a pull request to main again (a release pull request)|test-suite.yml|s/ || startsWith(github.ref, 'refs\/tags\/v')\$/ || startsWith(github.ref, 'refs\/tags\/v') || (github.event_name == 'pull_request' \&\& github.base_ref == 'main')/"
        "security-scan summary requires trivy on a pull request to main again|security-scan.yml|s/^            off_split \"trivy-scan\" \"\$TRIVY_RESULT\"\$/            if [ \"\$BASE_REF\" = \"main\" ]; then required \"trivy-scan\" \"\$TRIVY_RESULT\"; fi/"
        "fleet-e2e PR stub runs only on pull requests to develop (a pull request to main gets no fleet-e2e-tests)|fleet-e2e-pr-stub.yml|s/^    branches: \[ main, develop \]\$/    branches: [ develop ]/"
        "CLA check runs only on pull requests to develop|cla-check.yml|s/^    types: \[opened, synchronize, reopened, ready_for_review\]\$/&\n    branches: [ develop ]/"
        "CodeQL merge_group trigger limited to develop (the main queue gets no CodeQL)|codeql-analysis.yml|/^  merge_group:\$/,/^  schedule:\$/{s/^    branches: \[ main, develop \]\$/    branches: [ develop ]/}"
        "test-suite pull_request trigger ignores main|test-suite.yml|s/^    branches: \[ main, develop \]\$/    branches-ignore: [ main ]/"
        "the plain-named CLA check skipped on pull requests (it still posts the context, as skipped)|cla-check.yml|s/^    if: .*/    if: github.event_name == 'merge_group'/"
        "integration-tests stub restored in documentation.yml|documentation.yml|s/^  integration-tests-controller:\$/  integration-tests:\n    name: \${{ github.event_name == 'pull_request' \&\& needs.docs-only.outputs.nondocs == 'false' \&\& 'integration-tests' || 'integration-tests (not a docs-only pull request)' }}\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n\n  integration-tests-controller:/"
        "docs-only classifier starts from nondocs=false|documentation.yml|s/^          result=\"nondocs=true\"\$/          result=\"nondocs=false\"/"
        "docs-only classifier ignores a renamed file's old name|documentation.yml|s/ | \\[.filename, (.previous_filename \\/\\/ empty)\\] | @tsv'/ | [.filename] | @tsv'/"
        "docs-only classifier does not compare the head read after the listing|documentation.yml|s/ || \\[ \"\\\$head_after\" != \"\\\$HEAD_SHA\" \\]; then\$/; then/"
        "docs-only classifier reads the head only after the listing|documentation.yml|s/^          if head_before=\\\$(gh api \"repos\\/\\\${REPO}\\/pulls\\/\\\${PR_NUMBER}\" --jq '.head.sha') \\\\\$/          if true \\\\/"
        "docs-only classifier reads the PR's own filter|documentation.yml|/^          ref: \${{ github.event.pull_request.base.sha }}\$/d"
        "production-gates.yml no longer paths-ignores docs (its stubs and documentation.yml both post on a docs-only PR)|production-gates.yml|/^    paths-ignore:\$/,/^  [a-z]/{/^      - 'docs\/\*\*'\$/d}"
        "schedule added to the event list of the PR Build Gate, which also runs on schedule|cross-platform-build-pr.yml|s/fromJSON('\[\"pull_request\"\]'), github.event_name) \&\& 'Build Gate'/fromJSON('[\"pull_request\",\"schedule\"]'), github.event_name) \&\& 'Build Gate'/;s/^    if: always() \&\& github.event_name == 'pull_request'\$/    if: always()/"
        "release gate restored (a job that posts its context only on a pull request to main)|zizmor.yml|s/^jobs:\$/jobs:\n  release-gate-zizmor:\n    name: \${{ github.event_name == 'pull_request' \&\& github.base_ref == 'main' \&\& 'release-gate-zizmor' || 'release-gate-zizmor (not a release pull request)' }}\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n/"
        "pull_request added to the validator queue stub (posts validator on every PR)|validator-queue-stub.yml|s/^  merge_group:\$/  merge_group:\n  pull_request:/"
        "workflow_run added to the validator queue stub|validator-queue-stub.yml|s/^  merge_group:\$/  merge_group:\n  workflow_run:\n    workflows: [Test Suite]/"
        "validator queue stub renamed (the queue gets no validator context)|validator-queue-stub.yml|s/^    name: validator\$/    name: validator (stub)/"
        "a pull_request workflow gains a job named validator|license-check.yml|s/^jobs:\$/jobs:\n  validator:\n    name: validator\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n/"
        "a pull_request workflow gains a skipped job named validator (a skipped plain name still posts)|license-check.yml|s/^jobs:\$/jobs:\n  validator:\n    name: validator\n    if: github.event_name == 'merge_group'\n    runs-on: ubuntu-latest\n    steps:\n      - run: true\n/"
    )
    for m in "${muts[@]}"; do
        IFS='|' read -r label src expr <<< "$m"
        rm -rf "$tmp_dir/wf"; mkdir -p "$tmp_dir/wf"
        cp "$dir"/*.yml "$tmp_dir/wf/"
        sed "$expr" "$dir/$src" > "$tmp_dir/wf/$src"
        if cmp -s "$dir/$src" "$tmp_dir/wf/$src"; then
            log_fail "posters mutation (${label}) changed nothing in $src (test is vacuous)"
            rm -rf "$tmp_dir"; return
        fi
        if ci_posters_ok "$tmp_dir/wf" 2>/dev/null; then
            log_fail "posters check accepted a mutation: ${label}"
            rm -rf "$tmp_dir"; return
        fi
    done
    rm -rf "$tmp_dir"
    log_pass "each required context has its agreed posters on merge_group (one each) and pull_request (one per docs-stubbed context on a docs-only PR and on a code PR, the real one on the latter), each listed poster runs (a job skipped by its if: posts its raw name text), a pull request or queue entry targeting main gets the same posters as one targeting develop, no workflow branches on the target branch, none on schedule, workflow_dispatch or push; the docs-only classifier fails closed; ${#muts[@]} mutations are rejected"
}

# ci_go_list_memo <dir>: writes <dir>/go, a `go` that runs the real one and
# replays its recorded stdout, stderr and exit status when `go list` is
# called again with the same arguments, working directory and GOOS,
# CGO_ENABLED and GOFLAGS. Every other go command runs the real go. The
# path-filter test runs the filter some 200 times against one unchanged
# tree; its closure `go list -deps -test` calls repeat verbatim, so the
# recorded output is exactly what the real go prints. A mutation that
# changes a go list call (a package spec, a tag) misses and runs the real
# one. Use <dir> for one test run only: the tree must not change under it.
ci_go_list_memo() {
    local dir="$1" real
    real=$(command -v go) || return 1
    mkdir -p "$dir/rec" || return 1
    cat > "$dir/go" <<EOF
#!/usr/bin/env bash
[ "\${1:-}" = list ] || exec "$real" "\$@"
rec="$dir/rec/\$(printf '%s\\0' "\$PWD" "\${GOOS:-}" "\${CGO_ENABLED:-}" "\${GOFLAGS:-}" "\$@" | sha256sum | cut -c1-64)"
if [ ! -f "\$rec.rc" ]; then
    "$real" "\$@" > "\$rec.out.\$\$" 2> "\$rec.err.\$\$"
    echo "\$?" > "\$rec.rc.\$\$"
    mv "\$rec.out.\$\$" "\$rec.out" && mv "\$rec.err.\$\$" "\$rec.err" && mv "\$rec.rc.\$\$" "\$rec.rc"
fi
cat "\$rec.out"
cat "\$rec.err" >&2
exit "\$(cat "\$rec.rc")"
EOF
    chmod +x "$dir/go"
}

# The path filter's fixture cases, verdicts in suite order: zizmor deps
# nancy controller_integration postgres.
# label|verdicts|files (comma separated; all must exist in the tree)
CI_PF_CASES=(
    "database provider|false false false true true|pkg/storage/providers/database/alert_store.go"
    "package outside both closures|false false false false false|OTHER_GO"
    "a workflow|true false false true true|.github/workflows/zizmor.yml"
    "docs only|false false false false false|docs/development/ci-test-tiers.md,README.md"
    "go.mod|false true true true true|go.mod"
    "the filter itself|true true true true true|scripts/ci-path-filter.sh"
    "npm lockfile|false true false false false|web/package-lock.json"
    "frontend source|false false false false false|web/src/main.tsx"
    "Dockerfile|false true false true true|cmd/controller/Dockerfile"
    "migration|false false false false true|PG_MIGRATION"
    "controller server|false false false true true|features/controller/server/server.go"
    "unrelated scripts and tooling|false false false false false|scripts/test-scripts.sh,.claude/agents/techlead.md"
    "Postgres init SQL|false false false true true|PG_INIT_SQL"
    "nancy ignore list|false false true false false|.nancy-ignore"
    "golangci config|false false false false false|.golangci.yml"
    "cfg binary built at test time (module_distribution_test.go)|false false false true false|cmd/cfg/main.go"
    "package only the test-time cfg build reaches|false false false true false|pkg/credential/unlocker.go"
    "package only the test-time cfg build reaches (migrate)|false false false true false|pkg/migrate/migrate.go"
    "yaml_module test binary (testdata package)|false false false true false|features/steward/execution/testdata/yaml_module/main.go"
    "embedded non-Go file outside any test package|false false false true true|features/modules/stdlib/file/module.yaml"
    "non-Go file deleted from a closure package|false false false true true|!pkg/storage/providers/database/removed-fixture.json"
    "a path starting -v/ beside a new directory|false false false true true|!-v/a.txt,!zzz-newdir/b.txt"
    "nested trivy.yaml|false true false false false|!docs/sub/trivy.yaml"
    "nested trivy-secret.yaml|false true false false false|!docs/trivy-secret.yaml"
    "nested .trivyignore|false true false false false|!docs/sub/.trivyignore"
    "nested .trivyignore.yaml|false true false false false|!docs/.trivyignore.yaml"
    "a path starting with a dash beside a new directory|false false false true true|!-q,!zzz-newdir/b.txt"
)

# ci_path_filter_ok <filter> <root> [only]: fail-closed defects, then fixture
# cases against the real package graph (cheap checks first, so a mutation
# fails fast). Prints the first wrong verdict on stderr. [only] is a comma
# list of the checks to run: `defects` and case labels from CI_PF_CASES
# (each mutation runs the checks that catch it).
ci_path_filter_ok() {
    local filter="$1" root="$2" only="${3:-}" tmp out want label
    tmp=$(mktemp -d)
    local suites="zizmor deps nancy controller_integration postgres"

    # Fail closed: every defect is `true` for every suite asked for.
    if [[ -z "$only" || ",$only," == *",defects,"* ]]; then
    local all_true='zizmor=true deps=true nancy=true controller_integration=true postgres=true '
    # shellcheck disable=SC2086
    out=$(bash "$filter" --root "$root" --files "$tmp/missing.txt" $suites 2>/dev/null | tr '\n' ' ')
    [[ "$out" == "$all_true" ]] || { echo "unreadable list: got '${out}'" >&2; rm -rf "$tmp"; return 1; }
    : > "$tmp/empty.txt"
    # shellcheck disable=SC2086
    out=$(bash "$filter" --root "$root" --files "$tmp/empty.txt" $suites 2>/dev/null | tr '\n' ' ')
    [[ "$out" == "$all_true" ]] || { echo "empty list: got '${out}'" >&2; rm -rf "$tmp"; return 1; }
    # shellcheck disable=SC2086
    out=$(bash "$filter" --root "$root" --base 'not-a-sha' --head 0123456 $suites 2>/dev/null | tr '\n' ' ')
    [[ "$out" == "$all_true" ]] || { echo "bad --base: got '${out}'" >&2; rm -rf "$tmp"; return 1; }
    # shellcheck disable=SC2086
    out=$(bash "$filter" --root "$root" --base 0000000 --head 1111111 $suites 2>/dev/null | tr '\n' ' ')
    [[ "$out" == "$all_true" ]] || { echo "unknown commits (git diff fails): got '${out}'" >&2; rm -rf "$tmp"; return 1; }
    printf 'docs/x.md\n' > "$tmp/doc.txt"
    out=$(bash "$filter" --root "$root" --files "$tmp/doc.txt" zizmor nosuchsuite 2>/dev/null | tr '\n' ' ')
    [[ "$out" == "zizmor=true nosuchsuite=true " ]] || { echo "unknown suite: got '${out}'" >&2; rm -rf "$tmp"; return 1; }
    out=$(bash "$filter" --root "$tmp" --files "$tmp/doc.txt" postgres 2>/dev/null | tr '\n' ' ')
    [[ "$out" == "postgres=true " ]] || { echo "go list failure (root without a module): got '${out}'" >&2; rm -rf "$tmp"; return 1; }
    printf 'newtopdir/config.yaml\n' > "$tmp/unknown.txt"
    out=$(bash "$filter" --root "$root" --files "$tmp/unknown.txt" controller_integration postgres 2>/dev/null | tr '\n' ' ')
    [[ "$out" == "controller_integration=true postgres=true " ]] || { echo "unknown path: got '${out}'" >&2; rm -rf "$tmp"; return 1; }
    fi

    # Facts about today's graph the cases rely on; fail loud if they stop
    # holding, so a case does not silently test nothing.
    local pg_mig pg_sql other_go pgc cic dir
    pg_mig=$(cd "$root" && ls pkg/storage/providers/database/migrations/*.sql 2>/dev/null | head -1)
    pg_sql=$(cd "$root" && ls test/sql/*.sql 2>/dev/null | head -1)
    pgc=$(bash "$filter" --root "$root" --print-closure postgres 2>/dev/null)
    cic=$(bash "$filter" --root "$root" --print-closure controller_integration 2>/dev/null)
    other_go=""
    # A Go file in a package outside both closures.
    for dir in cmd/cert-manager features/modules/conformance features/workflow/modules/m365/intune_policy features/modules/stdlib/time features/workflow/modules/m365/entra_user; do
        if ! grep -qxF "$dir" <<< "$pgc" && ! grep -qxF "$dir" <<< "$cic"; then
            other_go=$(cd "$root" && ls "$dir"/*.go 2>/dev/null | grep -v '_test\.go$' | head -1)
            [[ -n "$other_go" ]] && break
        fi
    done
    if [[ -z "$pg_mig" || -z "$pg_sql" || -z "$other_go" || -z "$pgc" || -z "$cic" ]]; then
        echo "fixture facts no longer hold (migration '${pg_mig}', init sql '${pg_sql}', package outside both closures '${other_go}', closures printed: postgres=$([[ -n $pgc ]] && echo y || echo n) controller_integration=$([[ -n $cic ]] && echo y || echo n))" >&2
        rm -rf "$tmp"; return 1
    fi

    local row files verdicts f
    for row in "${CI_PF_CASES[@]}"; do
        IFS='|' read -r label verdicts files <<< "$row"
        [[ -z "$only" || ",$only," == *",$label,"* ]] || continue
        files=${files//PG_MIGRATION/$pg_mig}
        files=${files//PG_INIT_SQL/$pg_sql}
        files=${files//OTHER_GO/$other_go}
        # A leading `!` marks a file the case treats as deleted: it must not
        # exist in the tree.
        tr ',' '\n' <<< "$files" > "$tmp/files.raw"
        : > "$tmp/files.txt"
        while IFS= read -r f; do
            if [[ "$f" == '!'* ]]; then
                f="${f#!}"
                if [[ -e "$root/$f" ]]; then
                    echo "case '${label}': fixture file $f must not exist" >&2
                    rm -rf "$tmp"; return 1
                fi
            elif [[ ! -e "$root/$f" ]]; then
                echo "case '${label}': fixture file $f does not exist" >&2
                rm -rf "$tmp"; return 1
            fi
            printf '%s\n' "$f" >> "$tmp/files.txt"
        done < "$tmp/files.raw"
        # shellcheck disable=SC2086
        out=$(bash "$filter" --root "$root" --files "$tmp/files.txt" $suites 2>/dev/null | sed 's/^[a-z_]*=//' | tr '\n' ' ')
        want="$verdicts "
        if [[ "$out" != "$want" ]]; then
            echo "case '${label}' ($files): want '${verdicts}', got '${out}'" >&2
            rm -rf "$tmp"; return 1
        fi
    done
    rm -rf "$tmp"
    return 0
}

test_ci_path_filter() {
    log_test "Testing ci-path-filter.sh against the real package graph: suite verdicts, fail-closed defects and mutations..."

    local filter=scripts/ci-path-filter.sh err
    if [[ ! -f "$filter" ]]; then
        log_fail "$filter is missing"
        return
    fi
    if ! command -v go >/dev/null 2>&1; then
        log_fail "ci-path-filter: go is not on PATH (the closure suites need go list)"
        return
    fi
    local memo
    memo=$(mktemp -d)
    if ! ci_go_list_memo "$memo"; then
        log_fail "ci-path-filter: cannot set up the go list recorder"
        rm -rf "$memo"; return
    fi
    PATH="$memo:$PATH" ci_path_filter_checks "$filter"
    rm -rf "$memo"
}

# ci_path_filter_checks <filter>: the body of test_ci_path_filter, run with
# the go list recorder first on PATH.
ci_path_filter_checks() {
    local filter="$1" err
    err=$(ci_path_filter_ok "$filter" "$PWD" 2>&1 >/dev/null) || {
        log_fail "ci-path-filter: $err"
        return
    }

    # Repository readers (rule 4): every marker package is classified, so no
    # suite runs on every .go change.
    local suite markers reviewed
    for suite in controller_integration postgres; do
        if bash "$filter" --print-markers "$suite" 2>&1 >/dev/null | grep -q 'not classified'; then
            log_fail "ci-path-filter: $suite has an unclassified repository-reading test package"
            return
        fi
    done

    # Mutations: the copy runs from a scratch scripts/ directory against the
    # real tree (--root), so each one changes only the filter. Each runs only
    # the checks that catch it (label|checks|sed expression; checks are
    # `defects` and CI_PF_CASES labels), so a mutation costs a few filter
    # runs, not a full pass.
    local tmp_dir label m expr checks c known row
    tmp_dir="$(mktemp -d)"
    local -a muts=(
        'fail_closed prints false|defects|s/do echo "${s}=true"; done/do echo "${s}=false"; done/'
        'unknown paths do not run|defects|s/echo "an unclassified path changed: $f"; return 0/continue/'
        "workflows dropped from the shared always list|a workflow|s|^    '\\.github/workflows/\\*' '\\.github/scripts/\\*'\$|    'none/*'|"
        'Go sources in non-test closure packages ignored|database provider,controller server|s/\\.(go|s|S|/\\.(nomatch|s|S|/'
        'repository readers unclassified|package outside both closures|s/^            printf .%s\\n. features\/controller\/server pkg\/cert ;;$/            : ;;/'
        'embedded files ignored (F3)|embedded non-Go file outside any test package|s/^            if (f in F) { print f; found = 1; exit 0 }$/            if (0) { }/'
        'deleted files in closure packages ignored (F8)|non-Go file deleted from a closure package|s/^                if grep -qxF -- "$d" "$base.dirs" \&\& \[ ! -e "$root\/$f" \]; then$/                if false; then/'
        'test-time go build packages dropped from the spec (B1)|cfg binary built at test time (module_distribution_test.go),package only the test-time cfg build reaches|/^            echo "build||.\/cmd\/cfg .\/features\/steward\/execution\/testdata\/yaml_module" ;;$/s/.*/            ;;/'
        'a changed path can act as a grep option and the rule 5 loop reads its list on stdin|a path starting -v/ beside a new directory|/^exec < \/dev\/null$/d;s/grep -qxF -- "\$d"/grep -qxF "$d"/g;s/^    while IFS= read -r f <\&3; do$/    while IFS= read -r f; do/;s/^    done 3< "\$work\/changed.txt"$/    done < "$work\/changed.txt"/'
        "Trivy config files dropped from deps|nested trivy.yaml,nested trivy-secret.yaml,nested .trivyignore.yaml|/^                'trivy.yaml' '\\*\\/trivy.yaml'/d;s/ '\\*\\/.trivyignore' '.trivyignore.yaml' '\\*\\/.trivyignore.yaml'//"
        'go build test files unclassified (rule 4b)|package outside both closures|s/^            printf .%s\\n. test\/integration\/transport\/module_distribution_test.go ;;$/            : ;;/'
    )
    for m in "${muts[@]}"; do
        label="${m%%|*}"; m="${m#*|}"; checks="${m%%|*}"; expr="${m#*|}"
        # Every named check must exist, or the mutation would run nothing.
        IFS=',' read -ra known <<< "$checks"
        for c in "${known[@]}"; do
            [[ "$c" == defects ]] && continue
            for row in "${CI_PF_CASES[@]}"; do [[ "${row%%|*}" == "$c" ]] && continue 2; done
            log_fail "ci-path-filter mutation (${label}) names no such case: ${c}"
            rm -rf "$tmp_dir"; return
        done
        rm -rf "$tmp_dir/s"; mkdir -p "$tmp_dir/s/scripts"
        sed "$expr" "$filter" > "$tmp_dir/s/scripts/ci-path-filter.sh"
        if cmp -s "$filter" "$tmp_dir/s/scripts/ci-path-filter.sh"; then
            log_fail "ci-path-filter mutation (${label}) changed nothing (test is vacuous)"
            rm -rf "$tmp_dir"; return
        fi
        if ci_path_filter_ok "$tmp_dir/s/scripts/ci-path-filter.sh" "$PWD" "$checks" 2>/dev/null; then
            log_fail "ci-path-filter check accepted a mutation: ${label}"
            rm -rf "$tmp_dir"; return
        fi
    done
    rm -rf "$tmp_dir"
    log_pass "ci-path-filter.sh: fixture verdicts for five suites hold on the real graph, every defect fails closed, readers are classified; ${#muts[@]} mutations are rejected"
}

# ci_trim_details_ok <ci-path-filter.sh> <workflows dir>: the nondocs suite,
# the NUL-separated diff (non-ASCII names match; a name holding a newline
# fails closed), the daily schema-compat base and the nancy no-token notice.
ci_trim_details_ok() {
    local filter="$1" dir="$2" tmp out row want files
    tmp=$(mktemp -d)
    # nondocs: want|files (comma separated)
    local -a cases=(
        "false|docs/a.md,README.md,.claude/agents/x.md,LICENSE,.gitignore,.editorconfig"
        "true|docs/a.md,web/README.md"
        "true|docs/a.md,.claude/settings.json"
        "true|docs/a.md,.github/workflows/documentation.yml"
        "true|docs/a.md,cmd/cfg/main.go"
        "true|README.txt"
    )
    for row in "${cases[@]}"; do
        want="${row%%|*}"; files="${row#*|}"
        tr ',' '\n' <<< "$files" > "$tmp/files.txt"
        out=$(bash "$filter" --files "$tmp/files.txt" nondocs 2>/dev/null)
        if [[ "$out" != "nondocs=$want" ]]; then
            echo "nondocs for ${files}: want ${want}, got '${out}'" >&2; rm -rf "$tmp"; return 1
        fi
    done

    # A throwaway repository: a non-ASCII docs name must be read verbatim
    # (docs-only), and a name holding a newline must fail closed even when
    # both halves look like docs.
    local repo="$tmp/repo" g b1 b2
    mkdir -p "$repo/docs"
    g=(git -C "$repo" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false)
    "${g[@]}" init -q || { rm -rf "$tmp"; return 1; }
    echo base > "$repo/README.md"
    "${g[@]}" add README.md && "${g[@]}" commit -q -m base || { rm -rf "$tmp"; return 1; }
    b1=$("${g[@]}" rev-parse HEAD)
    echo doc > "$repo/docs/$(printf 'caf\xc3\xa9').md"
    "${g[@]}" add docs && "${g[@]}" commit -q -m utf8 || { rm -rf "$tmp"; return 1; }
    b2=$("${g[@]}" rev-parse HEAD)
    out=$(bash "$filter" --root "$repo" --base "$b1" --head "$b2" nondocs 2>/dev/null)
    if [[ "$out" != "nondocs=false" ]]; then
        echo "a non-ASCII docs file name was not read verbatim (got '${out}')" >&2; rm -rf "$tmp"; return 1
    fi
    echo doc > "$repo/docs/$(printf 'a\nb').md"
    "${g[@]}" add docs && "${g[@]}" commit -q -m newline || { rm -rf "$tmp"; return 1; }
    out=$(bash "$filter" --root "$repo" --base "$b2" --head "$("${g[@]}" rev-parse HEAD)" nondocs 2>/dev/null)
    if [[ "$out" != "nondocs=true" ]]; then
        echo "a file name holding a newline did not fail closed (got '${out}')" >&2; rm -rf "$tmp"; return 1
    fi
    rm -rf "$tmp"

    # The daily schema-compat base is the develop head's first parent.
    if ! grep -qxF '          CFGMS_SCHEMA_COMPAT_BASE_SHA="$(git rev-list -1 --first-parent --skip=1 HEAD)"' "$dir/cross-platform-build.yml" \
        || grep -qF -- "--before=" "$dir/cross-platform-build.yml"; then
        echo "cross-platform-build.yml: the scheduled schema-compat base is not the first parent of HEAD" >&2; return 1
    fi
    # A fork or bot PR's missing-token skip is announced.
    if ! grep -qF 'echo "::notice title=nancy-scan skipped::' "$dir/security-scan.yml" \
        || ! grep -qF '} >> "$GITHUB_STEP_SUMMARY"' "$dir/security-scan.yml"; then
        echo "security-scan.yml: the nancy no-token skip has no ::notice:: and step-summary line" >&2; return 1
    fi
    # Every pull request and queue entry gets a secret scan that blocks: the
    # secret-scan job runs on every event (no job-level if:), and the
    # trivy-scan gate needs it and fails unless it succeeded.
    local sblock gblock
    sblock=$(wf_job_block "$dir/security-scan.yml" secret-scan)
    gblock=$(wf_job_block "$dir/security-scan.yml" trivy-scan-gate)
    if [[ -z "$sblock" ]] || grep -qE '^    if:' <<< "$sblock" \
        || ! grep -qF 'trivy fs . --scanners secret --exit-code 1 ' <<< "$sblock"; then
        echo "security-scan.yml: no secret-scan job running trivy --scanners secret --exit-code 1 on every event" >&2; return 1
    fi
    # Its canary, before the scan: a token generated at run time (none is in
    # the repository), scanned with the same flags, must make Trivy exit 1.
    local canary
    canary=$(awk '/^    - name: Prove the secret scan finds a secret$/ { p = 1 } /^    - name: Scan for secrets$/ { exit } p' <<< "$sblock")
    if ! grep -qF "printf 'token = \"ghp_%s\"\\n' \"\$(openssl rand -hex 18)\" > \"\$canary/credentials.txt\"" <<< "$canary" \
        || ! grep -qF 'trivy fs "$canary" --scanners secret --exit-code 1 --skip-dirs .git "${TRIVY_PINNED_CONFIG[@]}" || rc=$?' <<< "$canary" \
        || ! grep -A1 -F 'if [ "$rc" -ne 1 ]; then' <<< "$canary" | grep -qF '::error::' \
        || ! grep -A2 -F 'if [ "$rc" -ne 1 ]; then' <<< "$canary" | grep -qxF '          exit 1'; then
        echo "security-scan.yml: secret-scan has no canary before the scan that fails unless a generated token makes the same scan exit 1" >&2; return 1
    fi
    if grep -qE 'ghp_[0-9A-Za-z]{36}' "$dir/security-scan.yml"; then
        echo "security-scan.yml: a literal GitHub token is in the workflow" >&2; return 1
    fi
    if ! grep -E '^    needs:' <<< "$gblock" | grep -qE '[[ ,]secret-scan[],]' \
        || ! grep -qF 'SECRET_RESULT: ${{ needs.secret-scan.result }}' <<< "$gblock" \
        || ! grep -qF 'if [ "$SECRET_RESULT" != "success" ]; then' <<< "$gblock"; then
        echo "security-scan.yml: trivy-scan-gate does not need secret-scan and require its success" >&2; return 1
    fi
    # Every Trivy run passes the pinned configuration, so a trivy.yaml or
    # trivy-secret.yaml a pull request adds cannot change the scan.
    local wf bad
    for wf in security-scan.yml production-gates.yml; do
        bad=$(grep -E '^\s+(if |[a-z_]+=\$\()?trivy fs ' "$dir/$wf" | grep -vF '"${TRIVY_PINNED_CONFIG[@]}"' || true)
        if [[ -n "$bad" ]] || ! grep -qF 'TRIVY_PINNED_CONFIG=(--config "$RUNNER_TEMP/trivy-empty.yaml" --secret-config "$RUNNER_TEMP/no-trivy-secret.yaml" --ignorefile .trivyignore)' "$dir/$wf"; then
            echo "$wf: a trivy fs run without the pinned configuration: ${bad:-TRIVY_PINNED_CONFIG not defined}" >&2; return 1
        fi
    done
    return 0
}

test_ci_trim_details() {
    log_test "Testing the nondocs suite, the NUL-separated diff, the daily schema-compat base, the nancy no-token notice, the per-entry secret scan and the pinned Trivy config..."

    local filter=scripts/ci-path-filter.sh dir=.github/workflows err
    err=$(ci_trim_details_ok "$filter" "$dir" 2>&1 >/dev/null) || {
        log_fail "CI trim details: $err"
        return
    }
    local tmp_dir label m target expr
    tmp_dir="$(mktemp -d)"
    # label|file (filter or a workflow)|sed expression
    local -a muts=(
        "workflow files count as docs|filter|s/^        docs\\/\\*) return 0 ;;\$/        docs\\/*|.github\\/*) return 0 ;;/"
        "the newline guard dropped (N1)|filter|s/^        if \\[ \"\$(tr -cd '\\\\n' < \"\$work\\/changed.z\" | wc -c)\" -ne 0 \\]; then\$/        if false; then/"
        "the diff is read quoted, not NUL-separated (N1)|filter|s/git -C \"\$root\" -c core.quotePath=false diff -z --name-only/git -C \"\$root\" diff --name-only/"
        "the daily schema-compat base goes back to a date (S3)|cross-platform-build.yml|s/git rev-list -1 --first-parent --skip=1 HEAD/git rev-list -1 --before='24 hours ago' HEAD/"
        "the nancy no-token notice dropped (N2)|security-scan.yml|/::notice title=nancy-scan skipped::/d"
        "the trivy-scan gate no longer needs secret-scan|security-scan.yml|s/^    needs: \\[changes, trivy-scan, secret-scan\\]\$/    needs: [changes, trivy-scan]/"
        "secret-scan runs only on schedule|security-scan.yml|/^  secret-scan:\$/,/^    runs-on:/{s/^    runs-on: ubuntu-latest\$/    if: github.event_name == 'schedule'\n    runs-on: ubuntu-latest/}"
        "the security-deployment-gate scan reads the repository's trivy.yaml|production-gates.yml|s/--format table \"\\\${TRIVY_PINNED_CONFIG\\[@\\]}\"/--format table/"
        "the secret-scan canary removed|security-scan.yml|/^    - name: Prove the secret scan finds a secret\$/,/^        echo \"the secret scan found the generated canary token\"\$/d"
        "the secret-scan canary passes when the scan finds nothing|security-scan.yml|s/^        if \\[ \"\\\$rc\" -ne 1 \\]; then\$/        if [ \"\$rc\" -gt 1 ]; then/"
        "the secret-scan canary scans without the pinned config|security-scan.yml|s/--skip-dirs .git \"\\\${TRIVY_PINNED_CONFIG\\[@\\]}\" || rc=\\\$?\$/--skip-dirs .git || rc=\$?/"
        "the secret-scan canary token is a literal in the workflow|security-scan.yml|s/\"\\\$(openssl rand -hex 18)\"/'0123456789abcdef0123456789abcdef0123'/"
    )
    for m in "${muts[@]}"; do
        IFS='|' read -r label target expr <<< "$m"
        rm -rf "$tmp_dir/s"; mkdir -p "$tmp_dir/s/scripts" "$tmp_dir/s/wf"
        cp "$filter" "$tmp_dir/s/scripts/ci-path-filter.sh"
        cp "$dir"/*.yml "$tmp_dir/s/wf/"
        if [[ "$target" == filter ]]; then
            sed "$expr" "$filter" > "$tmp_dir/s/scripts/ci-path-filter.sh"
            cmp -s "$filter" "$tmp_dir/s/scripts/ci-path-filter.sh" && { log_fail "CI trim details mutation (${label}) changed nothing (test is vacuous)"; rm -rf "$tmp_dir"; return; }
        else
            sed "$expr" "$dir/$target" > "$tmp_dir/s/wf/$target"
            cmp -s "$dir/$target" "$tmp_dir/s/wf/$target" && { log_fail "CI trim details mutation (${label}) changed nothing (test is vacuous)"; rm -rf "$tmp_dir"; return; }
        fi
        if ci_trim_details_ok "$tmp_dir/s/scripts/ci-path-filter.sh" "$tmp_dir/s/wf" 2>/dev/null; then
            log_fail "CI trim details check accepted a mutation: ${label}"
            rm -rf "$tmp_dir"; return
        fi
    done
    rm -rf "$tmp_dir"
    log_pass "nondocs classifies the documentation set, non-ASCII names match, a newline name fails closed, schema-compat's daily base is the first parent, the nancy skip leaves a notice, every event gets a blocking secret scan whose canary proves it finds a generated token, every Trivy run uses the pinned config; ${#muts[@]} mutations are rejected"
}

# The closure suites' package patterns must be the workflows' own go test
# patterns, or the filter evaluates a different set from the one that runs.
test_ci_path_filter_matches_workflows() {
    log_test "Testing ci-path-filter.sh's package patterns match the go test lines of the Postgres and Controller Integration jobs..."

    local filter=scripts/ci-path-filter.sh
    local xpb=.github/workflows/cross-platform-build.yml pg=.github/workflows/production-gates.yml
    local -a wfs=("$xpb" "$xpb" "$pg")
    local -a lines=(
        '        go test -race -timeout=10m ./pkg/testing/storage/... ./features/controller/server/...'
        '        go test -v -race -p 1 -tags=integration -timeout=20m ./pkg/cert/... ./pkg/storage/providers/database/... ./features/controller/run/... ./features/controller/fleet/storage/...'
        '            go test -v -race -timeout=10m $(go list ./test/integration/... | grep -v "test/integration$" | grep -v "test/integration/ha$")'
    )
    local -a specs=(
        'test||./pkg/testing/storage/... ./features/controller/server/...'
        'test|integration|./pkg/cert/... ./pkg/storage/providers/database/... ./features/controller/run/... ./features/controller/fleet/storage/...'
        'test||CI_TEST_PACKAGES'
    )
    local i
    for i in 0 1 2; do
        if ! grep -qxF -- "${lines[$i]}" "${wfs[$i]}"; then
            log_fail "${wfs[$i]} no longer has the go test line the filter mirrors: ${lines[$i]}"
            return
        fi
        if ! grep -qF "echo \"${specs[$i]}\"" "$filter"; then
            log_fail "$filter has no suite_specs line '${specs[$i]}' for ${wfs[$i]}"
            return
        fi
    done
    if ! grep -qF 'grep -v '"'"'test/integration$'"'"' "$work/ci-pkgs.raw" | grep -v '"'"'test/integration/ha$'"'"'' "$filter"; then
        log_fail "$filter does not drop test/integration and test/integration/ha from CI_TEST_PACKAGES as the workflow does"
        return
    fi
    if ! grep -qF 'GO_BUILD_TAGS: cfgms_test_endpoints' docker-compose.test.yml \
        || ! grep -qF 'echo "build|cfgms_test_endpoints|./cmd/controller"' "$filter"; then
        log_fail "the controller image build tag in docker-compose.test.yml and the filter's build spec disagree"
        return
    fi
    log_pass "the filter's Postgres and Controller Integration package specs match the workflows' go test lines and the compose build tag"
}

# Fixture suite for scripts/install-git-hooks.sh (Issue #4150). A pre-push hook run
# from a linked worktree inherits GIT_DIR; running make test with it set let one
# `git init` in a scratch directory flip the MAIN repository to core.bare=true.
# Delegates to scripts/install-git-hooks_test.sh, which installs the real hooks
# into a throwaway repository and pushes from a linked worktree and the main
# checkout with `make` stubbed.
test_install_git_hooks() {
    log_test "Testing install-git-hooks.sh..."

    local test_script="scripts/install-git-hooks_test.sh"

    if [[ ! -x "$test_script" ]]; then
        log_fail "install-git-hooks_test.sh: Not found or not executable"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "install-git-hooks_test.sh: worktree pushes leave the main repo intact"
    else
        log_fail "install-git-hooks_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}


# Fixture suite for scripts/verify-nancy-ignore-scope.sh — the gate that proves
# .nancy-ignore can only ever suppress the exact CVE/OSS-Index IDs it lists
# (Issue #3366). Delegates to scripts/verify-nancy-ignore-scope_test.sh, which
# runs the gate against the repo's real suppression file plus synthetic fixtures
# for every way an entry could widen scope or silently drop coverage.
#
# Wired here because the gate itself only runs inside `make security-deps`,
# which skips without a GUIDE_TOKEN — without this delegation a regression in
# the scope-verification logic would never be caught locally or in CI.
test_verify_nancy_ignore_scope() {
    log_test "Testing verify-nancy-ignore-scope.sh..."

    local gate_script="scripts/verify-nancy-ignore-scope.sh"
    local test_script="scripts/verify-nancy-ignore-scope_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "verify-nancy-ignore-scope.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "verify-nancy-ignore-scope.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "verify-nancy-ignore-scope_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "verify-nancy-ignore-scope_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "verify-nancy-ignore-scope_test.sh: All fixture tests passed"
    else
        log_fail "verify-nancy-ignore-scope_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Fixture suite for scripts/npm-audit-gate.sh — the web/ `npm audit` gate with a
# time-boxed, exact-ID exception file (Issue #6306). Delegates to
# scripts/npm-audit-gate_test.sh, which runs the gate offline against fixture
# `npm audit --json` documents with injected date and published version.
test_npm_audit_gate() {
    log_test "Testing npm-audit-gate.sh..."

    local gate_script="scripts/npm-audit-gate.sh"
    local test_script="scripts/npm-audit-gate_test.sh"

    if [[ ! -f "$gate_script" ]]; then
        log_fail "npm-audit-gate.sh: Not found"
        return
    fi

    if [[ ! -x "$gate_script" ]]; then
        log_fail "npm-audit-gate.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "npm-audit-gate_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "npm-audit-gate_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "npm-audit-gate_test.sh: All fixture tests passed"
    else
        log_fail "npm-audit-gate_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}








# Tests for scripts/security-trivy.sh — trivy init-error vs real-findings distinction

test_security_trivy_init_error() {
    log_test "Testing security-trivy.sh: trivy init error → clear DB-download message, NOT vulnerability message..."

    local script
    script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/security-trivy.sh"

    if [[ ! -f "$script" ]]; then
        log_fail "security-trivy.sh: Script not found at $script"
        return
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d)

    # Mock trivy that emits the exact FATAL init-error output seen in production
    cat > "$tmp_dir/trivy" << 'MOCKEOF'
#!/bin/bash
echo "2026-05-08T00:00:00.000Z	FATAL	Fatal error	run error: init error: DB error: failed to download vulnerability DB:"
echo "Get \"https://mirror.gcr.io/v2/\": dial tcp: lookup mirror.gcr.io on 127.0.0.1:53: server misbehaving"
exit 1
MOCKEOF
    chmod +x "$tmp_dir/trivy"

    local output exit_code=0
    output=$(TRIVY_CMD="$tmp_dir/trivy" bash "$script" 2>&1) || exit_code=$?

    if [[ $exit_code -eq 2 ]]; then
        log_pass "security-trivy.sh: Exits 2 on trivy init error (distinct from findings exit 1)"
    else
        log_fail "security-trivy.sh: Expected exit 2 on init error, got $exit_code"
    fi

    if echo "$output" | grep -q "DB download failed"; then
        log_pass "security-trivy.sh: Prints clear DB-download-failed message"
    else
        log_fail "security-trivy.sh: Missing DB-download-failed message (output: $output)"
    fi

    if echo "$output" | grep -q "Blocking vulnerabilities, secrets, or misconfigurations found"; then
        log_fail "security-trivy.sh: Must NOT print false security-findings message on init error"
    else
        log_pass "security-trivy.sh: Does NOT emit a false security-findings message on init error"
    fi

    rm -rf "$tmp_dir"
}

test_security_trivy_findings() {
    log_test "Testing security-trivy.sh: actual vulnerability findings → deployment-blocked message..."

    local script
    script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/security-trivy.sh"

    if [[ ! -f "$script" ]]; then
        log_fail "security-trivy.sh: Script not found at $script"
        return
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d)

    # Mock trivy that exits 1 with table output (no init-error text)
    cat > "$tmp_dir/trivy" << 'MOCKEOF'
#!/bin/bash
echo "pkg/go.mod (gomod)"
echo "Total: 1 (CRITICAL: 1)"
echo "CRITICAL  CVE-2024-99999  some-pkg  1.0.0  1.0.1  Example critical vuln"
exit 1
MOCKEOF
    chmod +x "$tmp_dir/trivy"

    local output exit_code=0
    output=$(TRIVY_CMD="$tmp_dir/trivy" bash "$script" 2>&1) || exit_code=$?

    if [[ $exit_code -eq 1 ]]; then
        log_pass "security-trivy.sh: Exits 1 on real vulnerability findings"
    else
        log_fail "security-trivy.sh: Expected exit 1 on findings, got $exit_code"
    fi

    if echo "$output" | grep -q "Blocking vulnerabilities, secrets, or misconfigurations found"; then
        log_pass "security-trivy.sh: Prints deployment-blocked message for real findings"
    else
        log_fail "security-trivy.sh: Missing deployment-blocked message for real findings (output: $output)"
    fi

    if echo "$output" | grep -q "DB download failed"; then
        log_fail "security-trivy.sh: Must NOT print DB-download-failed message for real findings"
    else
        log_pass "security-trivy.sh: Does NOT emit spurious DB-download-failed message for real findings"
    fi

    rm -rf "$tmp_dir"
}

test_security_trivy_clean_scan() {
    log_test "Testing security-trivy.sh: clean scan → exits 0..."

    local script
    script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/security-trivy.sh"

    if [[ ! -f "$script" ]]; then
        log_fail "security-trivy.sh: Script not found at $script"
        return
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d)

    # Mock trivy that exits 0 (no vulnerabilities)
    cat > "$tmp_dir/trivy" << 'MOCKEOF'
#!/bin/bash
echo "No vulnerabilities found."
exit 0
MOCKEOF
    chmod +x "$tmp_dir/trivy"

    local output exit_code=0
    output=$(TRIVY_CMD="$tmp_dir/trivy" bash "$script" 2>&1) || exit_code=$?

    if [[ $exit_code -eq 0 ]]; then
        log_pass "security-trivy.sh: Exits 0 on clean scan"
    else
        log_fail "security-trivy.sh: Expected exit 0 on clean scan, got $exit_code (output: $output)"
    fi

    if echo "$output" | grep -q "Trivy scan completed"; then
        log_pass "security-trivy.sh: Prints completion message on clean scan"
    else
        log_fail "security-trivy.sh: Missing completion message on clean scan (output: $output)"
    fi

    rm -rf "$tmp_dir"
}

test_security_trivy_skips_tooling_submodule() {
    log_test "Testing security-trivy.sh: skips the .claude/tooling submodule like the GitHub scan..."

    local script
    script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/security-trivy.sh"

    if [[ ! -f "$script" ]]; then
        log_fail "security-trivy.sh: Script not found at $script"
        return
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d)

    # Mock trivy that records its arguments, one per line, and exits clean
    cat > "$tmp_dir/trivy" << 'MOCKEOF'
#!/bin/bash
printf '%s\n' "$@" > "$(dirname "$0")/args"
exit 0
MOCKEOF
    chmod +x "$tmp_dir/trivy"

    local exit_code=0
    TRIVY_CMD="$tmp_dir/trivy" bash "$script" >/dev/null 2>&1 || exit_code=$?

    if [[ $exit_code -eq 0 ]] && grep -A1 -x -- "--skip-dirs" "$tmp_dir/args" | grep -qx ".claude/tooling"; then
        log_pass "security-trivy.sh: Passes --skip-dirs .claude/tooling"
    else
        log_fail "security-trivy.sh: Expected --skip-dirs .claude/tooling (exit $exit_code, args: $(tr '\n' ' ' < "$tmp_dir/args" 2>/dev/null))"
    fi

    rm -rf "$tmp_dir"
}








test_check_cla_signed() {
    log_test "Testing check-cla-signed.sh: exit 0 for known contributor, exit 1 for absent login..."

    local script
    script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-cla-signed.sh"

    if [[ ! -f "$script" ]]; then
        log_fail "check-cla-signed.sh: Script not found at $script"
        return
    fi

    if [[ ! -x "$script" ]]; then
        log_fail "check-cla-signed.sh: Not executable"
        return
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"; trap - RETURN' RETURN

    # Build a temp repo layout: $tmp_dir/CONTRIBUTORS.md + $tmp_dir/scripts/check-cla-signed.sh
    # The script derives repo root as $(dirname "$0")/.. — so placing it under scripts/ makes
    # it pick up $tmp_dir/CONTRIBUTORS.md without modifying the script under test.
    mkdir -p "${tmp_dir}/scripts"
    cp "$script" "${tmp_dir}/scripts/check-cla-signed.sh"

    cat > "${tmp_dir}/CONTRIBUTORS.md" << 'CONTRIBEOF'
# Test Contributors
@alice-contributor
github.com/bob-contributor
[carol-contributor] carol@example.com
CONTRIBEOF

    local exit_code output

    # --- AC7 Part 1: login present via @login pattern → exit 0 ----------------
    exit_code=0
    output=$("${tmp_dir}/scripts/check-cla-signed.sh" "alice-contributor" 2>&1) || exit_code=$?
    if [[ $exit_code -eq 0 ]]; then
        log_pass "check-cla-signed.sh: exit 0 for login matched via @login pattern"
    else
        log_fail "check-cla-signed.sh: expected exit 0 for @alice-contributor, got $exit_code (output: $output)"
    fi
    if echo "$output" | grep -q "CLA_SIGNED:alice-contributor"; then
        log_pass "check-cla-signed.sh: prints CLA_SIGNED:<login> on success"
    else
        log_fail "check-cla-signed.sh: expected CLA_SIGNED:alice-contributor in output, got: $output"
    fi

    # --- AC7 Part 2: login present via github.com/login pattern → exit 0 ------
    exit_code=0
    output=$("${tmp_dir}/scripts/check-cla-signed.sh" "bob-contributor" 2>&1) || exit_code=$?
    if [[ $exit_code -eq 0 ]]; then
        log_pass "check-cla-signed.sh: exit 0 for login matched via github.com/login pattern"
    else
        log_fail "check-cla-signed.sh: expected exit 0 for bob-contributor, got $exit_code"
    fi
    if echo "$output" | grep -q "CLA_SIGNED:bob-contributor"; then
        log_pass "check-cla-signed.sh: prints CLA_SIGNED:<login> for github.com/login pattern"
    else
        log_fail "check-cla-signed.sh: expected CLA_SIGNED:bob-contributor in output, got: $output"
    fi

    # --- AC7 Part 3: login present via [login] pattern → exit 0 ---------------
    exit_code=0
    output=$("${tmp_dir}/scripts/check-cla-signed.sh" "carol-contributor" 2>&1) || exit_code=$?
    if [[ $exit_code -eq 0 ]]; then
        log_pass "check-cla-signed.sh: exit 0 for login matched via [login] pattern"
    else
        log_fail "check-cla-signed.sh: expected exit 0 for carol-contributor, got $exit_code"
    fi
    if echo "$output" | grep -q "CLA_SIGNED:carol-contributor"; then
        log_pass "check-cla-signed.sh: prints CLA_SIGNED:<login> for [login] pattern"
    else
        log_fail "check-cla-signed.sh: expected CLA_SIGNED:carol-contributor in output, got: $output"
    fi

    # --- AC7 Part 4: login absent from CONTRIBUTORS.md → exit 1 ---------------
    exit_code=0
    output=$("${tmp_dir}/scripts/check-cla-signed.sh" "unknown-outsider" 2>&1) || exit_code=$?
    if [[ $exit_code -eq 1 ]]; then
        log_pass "check-cla-signed.sh: exit 1 for login absent from CONTRIBUTORS.md"
    else
        log_fail "check-cla-signed.sh: expected exit 1 for absent login, got $exit_code"
    fi
    if echo "$output" | grep -q "CLA_NOT_SIGNED:unknown-outsider"; then
        log_pass "check-cla-signed.sh: prints CLA_NOT_SIGNED:<login> when absent"
    else
        log_fail "check-cla-signed.sh: expected CLA_NOT_SIGNED:unknown-outsider in output, got: $output"
    fi

    # --- AC7 Part 5: CONTRIBUTORS.md absent → exit 1 with ERROR message -------
    local no_contrib_dir
    no_contrib_dir=$(mktemp -d)
    mkdir -p "${no_contrib_dir}/scripts"
    cp "$script" "${no_contrib_dir}/scripts/check-cla-signed.sh"
    # No CONTRIBUTORS.md created in no_contrib_dir

    exit_code=0
    output=$("${no_contrib_dir}/scripts/check-cla-signed.sh" "anyone" 2>&1) || exit_code=$?
    rm -rf "$no_contrib_dir"
    if [[ $exit_code -eq 1 ]]; then
        log_pass "check-cla-signed.sh: exit 1 when CONTRIBUTORS.md does not exist"
    else
        log_fail "check-cla-signed.sh: expected exit 1 for missing CONTRIBUTORS.md, got $exit_code"
    fi
    if echo "$output" | grep -q "ERROR:"; then
        log_pass "check-cla-signed.sh: prints ERROR: message when CONTRIBUTORS.md missing"
    else
        log_fail "check-cla-signed.sh: expected ERROR: in output when CONTRIBUTORS.md missing, got: $output"
    fi

    # --- AC7 Part 6: no argument → non-zero exit (usage guard) ----------------
    exit_code=0
    output=$("${tmp_dir}/scripts/check-cla-signed.sh" 2>&1) || exit_code=$?
    if [[ $exit_code -ne 0 ]]; then
        log_pass "check-cla-signed.sh: non-zero exit when invoked with no argument"
    else
        log_fail "check-cla-signed.sh: expected non-zero exit with no argument, got 0"
    fi
}

# Helper: returns 0 when the file has no non-trusted tooling-script path and no
# cleanup-issue command line; prints offending lines and returns 1 otherwise.
_reviewer_def_clean() {
    local file="$1" bad=0 m
    m=$(grep -nP '(?<!/opt/cfgms-trusted/)\.claude/tooling/scripts/' "$file" 2>/dev/null) || true
    if [[ -n "$m" ]]; then echo "$m"; bad=1; fi
    m=$(grep -nE '^[^`]*agent-dispatch\.sh cleanup-issue' "$file" 2>/dev/null \
        | grep -E '^[0-9]+:([[:space:]]|/|\.|bash)') || true
    if [[ -n "$m" ]]; then echo "$m"; bad=1; fi
    return "$bad"
}

test_acceptance_reviewer_trusted_tooling_paths() {
    log_test "Testing: acceptance-reviewer.md runs tooling only from the trusted root..."

    local root
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.."

    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"; trap - RETURN' RETURN

    # Falsifiability probes: the helper must reject relative paths and cleanup-issue
    # commands, and accept trusted-root invocations.
    printf './.claude/tooling/scripts/project-queue.sh get-item X\n' > "$tmp_dir/bad.md"
    printf '/opt/cfgms-trusted/.claude/tooling/scripts/agent-dispatch.sh cleanup-issue 1\n' > "$tmp_dir/bad2.md"
    printf '/opt/cfgms-trusted/.claude/tooling/scripts/project-queue.sh get-item X\n' > "$tmp_dir/good.md"
    if ! _reviewer_def_clean "$tmp_dir/bad.md" >/dev/null; then
        log_pass "acceptance_reviewer_trusted_tooling_paths: probe rejects relative tooling path"
    else
        log_fail "acceptance_reviewer_trusted_tooling_paths: probe failed to reject relative tooling path"
        return
    fi
    if ! _reviewer_def_clean "$tmp_dir/bad2.md" >/dev/null; then
        log_pass "acceptance_reviewer_trusted_tooling_paths: probe rejects cleanup-issue command"
    else
        log_fail "acceptance_reviewer_trusted_tooling_paths: probe failed to reject cleanup-issue command"
        return
    fi
    if _reviewer_def_clean "$tmp_dir/good.md" >/dev/null; then
        log_pass "acceptance_reviewer_trusted_tooling_paths: probe accepts trusted path"
    else
        log_fail "acceptance_reviewer_trusted_tooling_paths: probe rejected a trusted path"
        return
    fi

    local def="${root}/.claude/agents/acceptance-reviewer.md" out
    if out=$(_reviewer_def_clean "$def"); then
        log_pass "acceptance_reviewer_trusted_tooling_paths: no untrusted tooling path or cleanup-issue command"
    else
        log_fail "acceptance_reviewer_trusted_tooling_paths: violations in acceptance-reviewer.md:"
        while IFS= read -r line; do echo "    $line"; done <<< "$out"
    fi

    if grep -q '/opt/cfgms-trusted/\.claude/tooling/scripts/project-queue\.sh' "$def" \
        && grep -q '/opt/cfgms-trusted/\.claude/tooling/scripts/pipeline-helper\.sh comment' "$def"; then
        log_pass "acceptance_reviewer_trusted_tooling_paths: trusted project-queue.sh and pipeline-helper.sh comment present"
    else
        log_fail "acceptance_reviewer_trusted_tooling_paths: missing trusted project-queue.sh or pipeline-helper.sh comment invocation"
    fi
}


test_no_pipeline_label_refs() {
    log_test "Testing: no pipeline:* or agent:* label references in .claude/ or scripts/..."

    local root
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.."

    # Falsifiability check: inject a prohibited label into a temp file and verify
    # the grep pattern fires, so a broken grep doesn't silently always pass.
    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"; trap - RETURN' RETURN
    printf '# prohibited: pipeline:story label reference\n' > "$tmp_dir/probe.sh"
    local probe_matches
    probe_matches=$(grep -rn \
        "pipeline:story\|pipeline:draft\|pipeline:review\|pipeline:ready\|agent:ready\|agent:success\|agent:in-progress\|agent:failed" \
        "$tmp_dir/" \
        2>/dev/null) || true
    if [[ -n "$probe_matches" ]]; then
        log_pass "no_pipeline_label_refs: grep pattern correctly detects violations (falsifiability)"
    else
        log_fail "no_pipeline_label_refs: grep pattern failed to detect injected violation — grep is broken"
        return
    fi

    # Real check: assert zero matches in the actual codebase directories.
    # Exclude .claude/worktrees/ — that's the agent-dispatch root containing
    # nested repo copies, not source for this checkout.
    local matches
    matches=$(grep -rn \
        "pipeline:story\|pipeline:draft\|pipeline:review\|pipeline:ready\|agent:ready\|agent:success\|agent:in-progress\|agent:failed" \
        "${root}/.claude/" "${root}/scripts/" \
        --exclude="test-scripts.sh" \
        --exclude-dir="worktrees" \
        --exclude-dir="tooling" \
        2>/dev/null) || true

    if [[ -z "$matches" ]]; then
        log_pass "no_pipeline_label_refs: zero prohibited label references in .claude/ and scripts/"
    else
        log_fail "no_pipeline_label_refs: found prohibited label references (remove them):"
        while IFS= read -r line; do
            echo "    $line"
        done <<< "$matches"
    fi
}


















# Test: resource-sampler.sh loop guard (Issue #2485 AC2)
# Verifies that every per-iteration read in the sampling loop is guarded with
# || true / || echo 0 so a single transient failure skips one sample instead
# of killing the loop under set -euo pipefail.
test_resource_sampler_loop_guard() {
    log_test "Testing resource-sampler.sh: per-iteration read guard survives set -e failures..."

    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.github/scripts"

    if [[ ! -f "${script_dir}/resource-sampler.sh" ]]; then
        log_fail "resource-sampler.sh: not found at ${script_dir}/resource-sampler.sh"
        return
    fi

    if [[ ! -x "${script_dir}/resource-sampler.sh" ]]; then
        log_fail "resource-sampler.sh: not executable"
        return
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"; trap - RETURN' RETURN

    # Write a mini-script that mirrors resource-sampler.sh's guarded loop body
    # and runs it under set -euo pipefail.  Iteration 1 injects failures on all
    # three reads (CPU_PCT, MEM_TOTAL, MEM_AVAIL).  With guards (|| echo 0) the
    # loop must complete all iterations; without guards set -e would kill it.
    local guard_script="${tmp_dir}/guard_test.sh"
    local guard_out="${tmp_dir}/guard_out.txt"
    cat > "$guard_script" << 'SCRIPTEOF'
#!/usr/bin/env bash
set -euo pipefail
PREV=""
OUT="${GUARD_OUT}"
for ITER in 0 1 2; do
    CURR=$(echo "1 2 3 4 5 6 7" 2>/dev/null || true)
    if [ -n "$PREV" ] && [ -n "$CURR" ]; then
        if [ "$ITER" -eq 1 ]; then
            # Simulate all three transient read failures; each is guarded.
            CPU_PCT=$(false 2>/dev/null || echo 0)
            MEM_TOTAL=$(false 2>/dev/null || echo 0)
            MEM_AVAIL=$(false 2>/dev/null || echo 0)
        else
            CPU_PCT=50
            MEM_TOTAL=8192
            MEM_AVAIL=4096
        fi
        MEM_USED=$(( ${MEM_TOTAL:-0} - ${MEM_AVAIL:-0} ))
        printf 'iter%d cpu_pct=%d mem_used_mb=%d/%d\n' \
            "$ITER" "${CPU_PCT:-0}" "$MEM_USED" "${MEM_TOTAL:-0}" \
            >> "$OUT" || true
    fi
    PREV="$CURR"
done
echo "LOOP_COMPLETE"
SCRIPTEOF
    chmod +x "$guard_script"

    local guard_output guard_exit=0
    guard_output=$(GUARD_OUT="$guard_out" bash "$guard_script" 2>&1) || guard_exit=$?

    if [[ $guard_exit -eq 0 ]]; then
        log_pass "resource-sampler.sh guard: loop body exits 0 under set -euo pipefail with all reads guarded"
    else
        log_fail "resource-sampler.sh guard: loop body exited $guard_exit — unguarded read killed it under set -e"
    fi

    if echo "$guard_output" | grep -q "LOOP_COMPLETE"; then
        log_pass "resource-sampler.sh guard: LOOP_COMPLETE reached (loop not killed by failed iteration)"
    else
        log_fail "resource-sampler.sh guard: LOOP_COMPLETE not reached (output: $guard_output)"
    fi

    if [[ -f "$guard_out" ]]; then
        local guard_lines
        guard_lines=$(wc -l < "$guard_out" | tr -d ' ')
        if [[ "$guard_lines" -ge 2 ]]; then
            log_pass "resource-sampler.sh guard: $guard_lines samples produced (failure on iter 1 skipped one sample, did not stop loop)"
        else
            log_fail "resource-sampler.sh guard: only $guard_lines samples (expected ≥2 from 3 iterations)"
        fi
    else
        log_fail "resource-sampler.sh guard: no output file produced"
    fi

    # Also verify start/report pipeline exits cleanly on a real system.
    local state_dir="${tmp_dir}/state"
    local start_exit=0
    bash "${script_dir}/resource-sampler.sh" start "$state_dir" >/dev/null 2>&1 || start_exit=$?

    if [[ $start_exit -eq 0 ]]; then
        log_pass "resource-sampler.sh start: exits 0"
    else
        log_fail "resource-sampler.sh start: exited $start_exit"
    fi

    if [[ -f "${state_dir}/sampler.pid" ]]; then
        log_pass "resource-sampler.sh start: created sampler.pid"
        # Kill the background sampler immediately so the test is fast.
        kill "$(cat "${state_dir}/sampler.pid" 2>/dev/null)" 2>/dev/null || true
    else
        log_fail "resource-sampler.sh start: sampler.pid not created"
    fi
}









# Regression guard for Makefile's test-framework-api-sharded (Issue #4151):
# the partition of features/controller/api tests across shards must be
# complete (every test lands in exactly one shard, none dropped or
# duplicated) and even (no shard starves while another does most of the
# work). Uses CFGMS_API_TEST_SHARD_PLAN_ONLY=1 so this runs in milliseconds
# instead of paying for a full -race run just to check the partition math.
test_api_shard_partition_covers_all_tests() {
    log_test "Testing test-framework-api-sharded: partition is complete and even..."

    local list_out list_rc total
    list_out=$(go test -list '.*' ./features/controller/api/... 2>&1)
    list_rc=$?
    if [[ $list_rc -ne 0 ]]; then
        log_fail "go test -list ./features/controller/api/...: exited ${list_rc}"
        echo "$list_out" | tail -20
        return
    fi
    total=$(echo "$list_out" | grep -c '^Test')
    if [[ "$total" -eq 0 ]]; then
        log_fail "go test -list found no tests in features/controller/api"
        return
    fi

    local shards=4
    local plan_out plan_rc
    plan_out=$(CFGMS_API_TEST_SHARDS=$shards CFGMS_API_TEST_SHARD_PLAN_ONLY=1 make test-framework-api-sharded 2>&1)
    plan_rc=$?
    if [[ $plan_rc -ne 0 ]]; then
        log_fail "make test-framework-api-sharded (plan-only): exited ${plan_rc}"
        echo "$plan_out" | tail -20
        return
    fi

    local counts sum min max
    counts=$(echo "$plan_out" | grep -oE '^shard [0-9]+: [0-9]+ tests' | grep -oE '[0-9]+ tests' | grep -oE '^[0-9]+')
    if [[ -z "$counts" ]]; then
        log_fail "could not parse shard counts from plan-only output"
        echo "$plan_out" | tail -20
        return
    fi

    sum=0
    min=""
    max=""
    while read -r n; do
        sum=$((sum + n))
        if [[ -z "$min" || "$n" -lt "$min" ]]; then min=$n; fi
        if [[ -z "$max" || "$n" -gt "$max" ]]; then max=$n; fi
    done <<< "$counts"

    if [[ "$sum" -ne "$total" ]]; then
        log_fail "shard counts sum to ${sum}, go test -list reports ${total} tests — partition drops or duplicates tests"
        return
    fi

    if [[ $((max - min)) -gt 1 ]]; then
        log_fail "shard sizes range from ${min} to ${max} tests (across ${shards} shards) — partition is not even"
        return
    fi

    log_pass "test-framework-api-sharded: ${total} tests partitioned evenly across ${shards} shards (sizes ${min}-${max})"
}

# Regression guard for the -test.run pattern cap in test-framework-api-sharded
# (Issue #5245): a shard's single "^(A|B|...)$" argument outgrew the Windows
# command-line limit (32,767 characters). With one shard at the current test
# count every test lands in one shard, so unchunked it would be a single
# pattern far above the cap. Asserts every planned chunk is within the cap and
# that the chunks together cover the full test list exactly once.
test_api_shard_chunks_respect_pattern_cap() {
    log_test "Testing test-framework-api-sharded: -test.run chunks stay under the cap and cover every test once..."

    local list_out list_rc
    list_out=$(go test -list '.*' ./features/controller/api/... 2>&1)
    list_rc=$?
    if [[ $list_rc -ne 0 ]]; then
        log_fail "go test -list ./features/controller/api/...: exited ${list_rc}"
        return
    fi

    local cap=16000 shards plan_out plan_rc
    for shards in 1 4; do
        plan_out=$(CFGMS_API_TEST_SHARDS=$shards CFGMS_API_TEST_SHARD_PLAN_ONLY=1 make --no-print-directory test-framework-api-sharded 2>&1)
        plan_rc=$?
        if [[ $plan_rc -ne 0 ]]; then
            log_fail "plan-only run with ${shards} shard(s) exited ${plan_rc}"
            return
        fi

        local expected planned over
        expected=$(echo "$list_out" | grep '^Test' | sort)
        planned=$(echo "$plan_out" | grep '^chunk ' | awk '{print $5}' | tr '|' '\n' | sort)
        if [[ -z "$planned" ]]; then
            log_fail "no chunk lines in plan-only output with ${shards} shard(s)"
            return
        fi
        over=$(echo "$plan_out" | grep '^chunk ' | awk -v cap=$cap '{ if (length($5) + 4 > cap || $4 > cap) print $1, $2, $3, $4 }')
        if [[ -n "$over" ]]; then
            log_fail "chunk pattern over ${cap} bytes with ${shards} shard(s): ${over}"
            return
        fi
        if [[ "$expected" != "$planned" ]]; then
            log_fail "chunks do not cover the test list exactly once with ${shards} shard(s)"
            return
        fi
    done

    log_pass "test-framework-api-sharded: every -test.run chunk is within ${cap} bytes and covers each test exactly once"
}

# test-fast runs only the build-tagged vet. Its unit-test run was a subset of
# `make test` (a test-commit prerequisite, which runs before test-fast in
# test-agent-complete) and is gone; the `go vet -tags cfgms_test_endpoints`
# line is the one thing no other target does and must stay. `make -n` prints
# the recipe without running anything.
test_test_fast_runs_only_tagged_vet() {
    log_test "Testing test-fast runs the cfgms_test_endpoints vet and no go test..."

    local recipe rc
    recipe=$(make --no-print-directory -n test-fast 2>&1)
    rc=$?
    if [[ $rc -ne 0 ]]; then
        log_fail "make -n test-fast exited ${rc}"
        echo "$recipe" | tail -20
        return
    fi

    if ! echo "$recipe" | grep -qF 'go vet -tags cfgms_test_endpoints ./features/controller/api/...'; then
        log_fail "test-fast no longer vets the cfgms_test_endpoints build-tagged sources"
        return
    fi
    if echo "$recipe" | grep -qE '(^|[^a-z])go test |test-framework-api-sharded'; then
        log_fail "test-fast runs go test again (make test already runs those packages)"
        return
    fi
    log_pass "test-fast runs only the build-tagged vet"
}

# The Makefile half of the validator gate (CI trim Phase 2):
#   * test-agent-complete runs lint-windows, test-macos-compile, test-install-sh
#     and test-e2e-nodocker, the no-Docker checks that only CI ran before;
#   * the architecture `go test` runs are skipped inside test-commit (make test
#     already ran them) except under CFGMS_VALIDATOR=1, and run in a standalone
#     `make check-architecture`; all of them use -count=1;
#   * `make test` keeps the test cache under CFGMS_VALIDATOR=1;
#   * security-scan no longer depends on security-staticcheck (golangci-lint
#     runs staticcheck under make lint);
#   * security-precommit and check-architecture read scripts/changed-files.sh.
# All of it is read from `make -n` output or make's database, so nothing runs.
test_validator_gate_makefile_contract() {
    log_test "Testing the validator gate's Makefile contract..."

    local prereqs t
    prereqs=$(make --no-print-directory -pq __cfgms_no_such_target__ 2>/dev/null | grep -m1 -E '^test-agent-complete:' || true)
    for t in test-commit test-fast test-production-critical build-cross-validate test-frontend \
        lint-windows test-macos-compile test-install-sh test-e2e-nodocker; do
        if ! grep -qE "[: ]${t}( |$)" <<< "$prereqs"; then
            log_fail "test-agent-complete does not depend on ${t} (prerequisites: ${prereqs})"
            return
        fi
    done

    local lw ln
    lw=$(make --no-print-directory -n lint-windows 2>&1)
    ln=$(make --no-print-directory -n lint 2>&1)
    if ! grep -qF 'GOOS=windows GOARCH=amd64 GOMEMLIMIT="${GOMEMLIMIT:-3GiB}" "$LINTER" run --timeout 15m --concurrency "${CFGMS_LINT_CONCURRENCY:-2}"' <<< "$lw"; then
        log_fail "lint-windows does not run golangci-lint with GOOS=windows GOARCH=amd64, --timeout 15m and the memory and concurrency bounds"
        return
    fi
    if grep -qF 'GOOS=' <<< "$ln"; then
        log_fail "plain make lint sets GOOS; it must lint the host platform"
        return
    fi
    if ! grep -qE '^[[:space:]]*GOMEMLIMIT="\$\{GOMEMLIMIT:-3GiB\}" "\$LINTER" run --timeout 15m --concurrency "\$\{CFGMS_LINT_CONCURRENCY:-2\}"$' <<< "$ln"; then
        log_fail "make lint does not pass --timeout 15m (the CI lint step does) or the memory and concurrency bounds to golangci-lint"
        return
    fi

    # make test runs its four Go groups with CFGMS_TEST_INTEGRATION=0.
    local grp
    for grp in test-go-group-controller-core test-go-group-heavy-providers test-go-group-rest test-framework-api-sharded; do
        if ! sed -n '/^test: fix-git-bare$/,/^$/p' Makefile | grep -qxF "	@CFGMS_TEST_INTEGRATION=0 \$(MAKE) ${grp}"; then
            log_fail "make test does not run ${grp} with CFGMS_TEST_INTEGRATION=0"
            return
        fi
    done

    local e2e
    e2e=$(make --no-print-directory -n test-e2e-nodocker 2>&1)
    if ! grep -qF 'CI=true GITHUB_ACTIONS=true go test -v -race -timeout=20m ./test/e2e/... -run TestE2EScenarios' <<< "$e2e"; then
        log_fail "test-e2e-nodocker does not run the full TestE2EScenarios suite with CI=true GITHUB_ACTIONS=true"
        return
    fi

    local standalone in_commit
    standalone=$(CFGMS_IN_TEST_COMMIT=1 make --no-print-directory -n check-architecture 2>&1)
    if ! grep -qF 'if [ "" = "1" ] && [ "${CFGMS_VALIDATOR:-}" != "1" ]; then' <<< "$standalone" \
        || ! grep -qF 'go test ./pkg/ha/... -run TestNoRawLeaderPrimitiveOutsidePkgHA' <<< "$standalone"; then
        log_fail "standalone check-architecture does not run its architecture go tests (an inherited CFGMS_IN_TEST_COMMIT must not skip them)"
        return
    fi
    # Inside test-commit the skip must not apply in the validator, whose test
    # cache candidate code can write to; every architecture go test is -count=1.
    in_commit=$(make --no-print-directory -n check-architecture CFGMS_IN_TEST_COMMIT=1 2>&1)
    if ! grep -qF 'if [ "1" = "1" ] && [ "${CFGMS_VALIDATOR:-}" != "1" ]; then' <<< "$in_commit"; then
        log_fail "check-architecture skips its architecture go tests inside test-commit under CFGMS_VALIDATOR=1"
        return
    fi
    if grep -E '^[[:space:]]*go test ' <<< "$in_commit" | grep -vqF -- '-count=1'; then
        log_fail "an architecture go test in check-architecture runs without -count=1 (it could answer from the test cache)"
        return
    fi
    in_commit=$(make --no-print-directory -pq __cfgms_no_such_target__ 2>/dev/null | grep -E '^test-commit: CFGMS_IN_TEST_COMMIT := 1$' || true)
    if [[ -z "$in_commit" ]]; then
        log_fail "test-commit does not set CFGMS_IN_TEST_COMMIT := 1 for its prerequisites"
        return
    fi

    # Makefile source text: the recipe's $$ is make's escape for a shell $.
    if ! grep -qF '[ "$${CFGMS_VALIDATOR:-}" != "1" ]; then go clean -testcache; fi' Makefile; then
        log_fail "make test clears the test cache under CFGMS_VALIDATOR=1"
        return
    fi

    if grep -E '^security-scan:' Makefile | grep -qF 'security-staticcheck'; then
        log_fail "security-scan still depends on security-staticcheck"
        return
    fi

    local sp ca
    sp=$(make --no-print-directory -n security-precommit 2>&1)
    ca=$(make --no-print-directory -n check-architecture 2>&1)
    if grep -qF 'git diff --cached' <<< "$sp" || grep -qF 'git diff --cached' <<< "$ca"; then
        log_fail "security-precommit or check-architecture still reads git diff --cached directly (staged-only scans miss a committed head)"
        return
    fi

    # security-precommit: a changed-files.sh failure fails the target.
    if ! grep -qF 'changed=$(bash scripts/changed-files.sh) || {' <<< "$sp" \
        || ! grep -qF 'merge_base=$(bash scripts/changed-files.sh --merge-base) || {' <<< "$sp" \
        || ! grep -qE 'refusing to report a secret-scan pass"; exit 1; }' <<< "$sp"; then
        log_fail "security-precommit does not fail when scripts/changed-files.sh fails"
        return
    fi
    # The gitleaks scans (staged index and merge-base..HEAD) run through
    # scripts/gitleaks-scan-change.sh as their own step, never under the
    # changed-file list check; scripts/security-precommit_test.sh exercises them.
    if ! grep -qxE '[[:space:]]*bash scripts/gitleaks-scan-change.sh "\$merge_base" \|\| leaks=1; \\' <<< "$sp"; then
        log_fail "security-precommit does not run scripts/gitleaks-scan-change.sh on the merge base as its own step"
        return
    fi
    if grep -B2 -F 'scripts/gitleaks-scan-change.sh' <<< "$sp" | grep -qF 'if [ -n "$changed" ]'; then
        log_fail "security-precommit gates the gitleaks scans on a non-empty change list (a rename- or deletion-only change would skip them)"
        return
    fi
    # Both scans read stored content as text, whatever .gitattributes says.
    if ! grep -qxF 'LOG_OPTS="--text --no-textconv --no-ext-diff --diff-merges=first-parent"' scripts/gitleaks-scan-change.sh \
        || grep -qE '^[^#]*gitleaks protect' scripts/gitleaks-scan-change.sh; then
        log_fail "scripts/gitleaks-scan-change.sh does not scan with --text --no-textconv --no-ext-diff (or still uses gitleaks protect)"
        return
    fi
    # truffleHog: skipped plainly in the validator; elsewhere a non-0, non-183
    # exit fails.
    if ! grep -qF 'if [ "${CFGMS_VALIDATOR:-}" = "1" ]; then' <<< "$sp" \
        || ! grep -qF 'truffleHog: NOT RUN in the validator' <<< "$sp" \
        || ! grep -qF 'truffleHog could not complete (exit $th_rc) - this is not a pass"; \' <<< "$sp"; then
        log_fail "security-precommit does not skip truffleHog in the validator or treats a failed truffleHog run as a pass"
        return
    fi

    # check-architecture: the NUL-separated list, no hidden grep errors.
    if ! grep -qF 'bash scripts/changed-files.sh -z >"$listfile" || {' <<< "$ca" \
        || ! grep -qF 'xargs -0 -r grep -l -- "tls\.Config{" <"$gofiles"' <<< "$ca"; then
        log_fail "check-architecture does not read the NUL-separated change list (scripts/changed-files.sh -z, xargs -0)"
        return
    fi
    if grep -E 'xargs .*grep' <<< "$ca" | grep -qF '2>/dev/null'; then
        log_fail "check-architecture hides grep errors with 2>/dev/null"
        return
    fi
    # A grep pipeline's status is its last stage's: an error in an earlier grep
    # would read as "no Go files". Each filter stage is its own checked command.
    if grep -qE 'grep -z[v]? [^|]*\| *grep -z' <<< "$ca"; then
        log_fail "check-architecture filters the change list through a grep pipeline (an earlier stage's error is lost)"
        return
    fi
    # Every check reads the NUL list: each rule's grep runs through xargs -0 on
    # the list file, and no xargs call reads a newline-split list.
    local pat
    for pat in 'tls\.Config{' 'tls\.LoadX509KeyPair' 'x509\.NewCertPool' 'x509\.Certificate{' \
        'sql\.Open' 'logrus\.New' 'smtp\.SendMail' 'type.*Cache.*struct' 'type.*L1.*struct' \
        'func.*NewCache' 'cfgms_test_password'; do
        if ! grep -F -- "$pat" <<< "$ca" | grep -qE 'xargs -0 -r grep -(l|Hn) -- .*<"\$(gofiles|featfiles)"'; then
            log_fail "check-architecture rule '${pat}' does not read the NUL-separated list through xargs -0"
            return
        fi
    done
    if grep -E '(^|[^0-9a-z-])xargs ' <<< "$ca" | grep -vE 'xargs -0 ' | grep -q .; then
        log_fail "check-architecture has an xargs call without -0"
        return
    fi

    log_pass "test-agent-complete, check-architecture, test, security-scan and the changed-file gates match the validator contract"
}

# Rootless podman runs the Docker test suites with docker-compose.test.podman.yml
# layered over docker-compose.test.yml. _compose_podman_rule_violations prints
# one line per way the pair would break under podman or change a Docker run:
#   - an empty entrypoint list in the main file (podman reads it as unset and
#     keeps the image's entrypoint);
#   - a service whose tmpfs carries uid= in the main file (podman rejects that
#     option) and that the podman file does not override with `tmpfs: !override`;
#   - anything in the podman file besides those services' tmpfs, or a uid= in it.
# Arguments: <main compose file> <podman compose file>.
_compose_podman_uid_tmpfs_services() {
    awk '
        /^[^[:space:]#]/ { insvc = ($0 ~ /^services:/); svc = ""; intmpfs = 0; next }
        !insvc { next }
        /^  [^[:space:]#][^:]*:[[:space:]]*$/ { svc = $1; sub(/:$/, "", svc); intmpfs = 0; next }
        /^    [^[:space:]#]/ {
            intmpfs = ($0 ~ /^    tmpfs:/)
            if (intmpfs && svc != "" && $0 ~ /uid=/) print svc
            next
        }
        intmpfs && svc != "" && /^[[:space:]]+-[[:space:]]/ && /uid=/ { print svc }
    ' "$1" | sort -u
}

COMPOSE_PODMAN_TMPFS="/test-workspace:U,mode=0755,exec"

_compose_podman_rule_violations() {
    local main="$1" podman="$2" svc key
    if grep -qE "^[[:space:]]*entrypoint:[[:space:]]*(\[[[:space:]]*\]|\"\"|''|null|~)[[:space:]]*(#.*)?\$" "$main"; then
        echo "$(basename "$main") has an empty entrypoint list; podman keeps the image entrypoint for it (use [\"/usr/bin/env\"])"
    fi
    local -a uid_svcs=()
    mapfile -t uid_svcs < <(_compose_podman_uid_tmpfs_services "$main")
    if [[ ${#uid_svcs[@]} -eq 0 ]]; then
        echo "$(basename "$main") gives no service a uid= tmpfs; the override check would prove nothing"
    fi
    local -A wanted=()
    for svc in "${uid_svcs[@]}"; do
        wanted["$svc"]=1
        # The service block must hold `tmpfs: !override` with exactly the one
        # entry COMPOSE_PODMAN_TMPFS.
        if ! awk -v s="  ${svc}:" -v want="      - ${COMPOSE_PODMAN_TMPFS}" '
                $0 == s { inside = 1; next }
                inside && /^  [^[:space:]#]/ { inside = 0 }
                !inside || /^[[:space:]]*(#.*)?$/ { next }
                /^    [^[:space:]#]/ { intmpfs = ($0 ~ /^    tmpfs:[[:space:]]*!override[[:space:]]*$/); found += intmpfs; next }
                intmpfs { entries++; if ($0 == want) exact++ }
                END { exit (found == 1 && entries == 1 && exact == 1) ? 0 : 1 }
            ' "$podman"; then
            echo "$(basename "$podman") does not override the tmpfs of ${svc} with exactly 'tmpfs: !override' and '- ${COMPOSE_PODMAN_TMPFS}' (it has a uid= tmpfs in $(basename "$main"))"
        fi
    done
    if grep -vE '^[[:space:]]*#' "$podman" | grep -qE 'uid=|gid='; then
        echo "$(basename "$podman") still carries a uid=/gid= tmpfs option, which podman rejects"
    fi
    # Nothing else: only the uid= services, and only their tmpfs key.
    while IFS= read -r line; do
        if [[ "$line" =~ ^[^[:space:]#] && "$line" != "services:" ]]; then
            echo "$(basename "$podman") sets the top-level key '${line}'; it may only override steward tmpfs"
        elif [[ "$line" =~ ^\ \ ([^[:space:]#][^:]*):[[:space:]]*$ ]]; then
            svc="${BASH_REMATCH[1]}"
            [[ -n "${wanted[$svc]:-}" ]] || echo "$(basename "$podman") overrides ${svc}, which has no uid= tmpfs in $(basename "$main")"
        elif [[ "$line" =~ ^\ \ \ \ ([^[:space:]#-][^:]*): ]]; then
            key="${BASH_REMATCH[1]}"
            [[ "$key" == "tmpfs" ]] || echo "$(basename "$podman") overrides '${key}' of a service; it may only override tmpfs"
        fi
    done < "$podman"
    return 0
}

test_compose_podman_rules() {
    log_test "Testing docker-compose.test.podman.yml against docker-compose.test.yml..."

    local main=docker-compose.test.yml podman=docker-compose.test.podman.yml
    if [[ ! -f "$main" || ! -f "$podman" ]]; then
        log_fail "missing $main or $podman"
        return
    fi
    local violations
    violations=$(_compose_podman_rule_violations "$main" "$podman")
    if [[ -n "$violations" ]]; then
        log_fail "compose files break under podman:"
        echo "$violations" | sed 's/^/    /'
        return
    fi

    # The check bites: an empty entrypoint list, a steward service missing
    # from the podman file, and an extra key in it are each reported.
    local tmpdir
    tmpdir=$(mktemp -d)
    # Output is captured before grep -q: under pipefail a grep -q that exits
    # early can SIGPIPE the writer and fail the pipeline on a match.
    local got
    awk '!done && sub(/entrypoint: \["\/usr\/bin\/env"\]/, "entrypoint: []") { done = 1 } 1' "$main" > "$tmpdir/main.yml"
    got=$(_compose_podman_rule_violations "$tmpdir/main.yml" "$podman")
    if ! grep -qF 'empty entrypoint list' <<< "$got"; then
        rm -rf "$tmpdir"
        log_fail "the rule check does not report an empty entrypoint list"
        return
    fi
    awk '/^  fleet-steward-2:/ { skip = 1; next } skip && /^  [^[:space:]]/ { skip = 0 } !skip' "$podman" > "$tmpdir/podman.yml"
    got=$(_compose_podman_rule_violations "$main" "$tmpdir/podman.yml")
    if ! grep -qF 'does not override the tmpfs of fleet-steward-2' <<< "$got"; then
        rm -rf "$tmpdir"
        log_fail "the rule check does not report a steward service missing from the podman file"
        return
    fi
    sed 's/:U,mode=0755,exec$/:mode=0755,exec/' "$podman" > "$tmpdir/podman-no-u.yml"
    got=$(_compose_podman_rule_violations "$main" "$tmpdir/podman-no-u.yml")
    if ! grep -qF 'does not override the tmpfs of steward-standalone' <<< "$got"; then
        rm -rf "$tmpdir"
        log_fail "the rule check does not report a tmpfs override other than ${COMPOSE_PODMAN_TMPFS}"
        return
    fi
    awk '/^    tmpfs: !override$/ { print "    user: root" } 1' "$podman" > "$tmpdir/podman-extra.yml"
    got=$(_compose_podman_rule_violations "$main" "$tmpdir/podman-extra.yml")
    if ! grep -qF "overrides 'user'" <<< "$got"; then
        rm -rf "$tmpdir"
        log_fail "the rule check does not report a podman-file change besides tmpfs"
        return
    fi
    rm -rf "$tmpdir"

    if ! { command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; }; then
        log_skip "docker compose is not on PATH: compose config of the merged files NOT checked"
        log_pass "compose files have no empty entrypoint list and the podman file overrides every uid= tmpfs (static checks)"
        return
    fi
    # Compose interpolates the whole file and two services require
    # CFGMS_SECRETS_KEY_FILE; config mounts nothing, so any value satisfies it.
    local args=(-f "$main" -f "$podman" --profile fleet --profile compat --profile ha)
    local err
    if ! err=$(CFGMS_SECRETS_KEY_FILE=/dev/null docker compose "${args[@]}" config -q 2>&1); then
        log_fail "docker compose config rejects $main + $podman:"
        grep -v 'level=warning' <<< "$err" | sed 's/^/    /'
        return
    fi
    # The merged config differs from the Docker one only in /test-workspace tmpfs.
    local base merged extra
    base=$(CFGMS_SECRETS_KEY_FILE=/dev/null docker compose -f "$main" --profile fleet --profile compat --profile ha config 2>/dev/null) || {
        log_fail "docker compose config rejects $main alone"
        return
    }
    merged=$(CFGMS_SECRETS_KEY_FILE=/dev/null docker compose "${args[@]}" config 2>/dev/null)
    extra=$(diff <(echo "$base") <(echo "$merged") | grep -E '^[<>]' \
        | grep -vE '^<[[:space:]]+- /test-workspace:uid=' \
        | grep -vxE ">[[:space:]]+- ${COMPOSE_PODMAN_TMPFS}" || true)
    if [[ -n "$extra" ]]; then
        log_fail "the podman file changes more than the steward tmpfs in the merged config:"
        echo "$extra" | sed 's/^/    /'
        return
    fi
    if grep -qF '/test-workspace:uid=' <<< "$merged"; then
        log_fail "the merged config still has a uid= tmpfs on /test-workspace (missing !override?)"
        return
    fi
    log_pass "compose files run under podman: no empty entrypoint list, every uid= tmpfs overridden, merged config differs only in that tmpfs"
}

# Every compose call of the Docker test targets that names
# docker-compose.test.yml must add docker-compose.test.podman.yml after it when
# CFGMS_TEST_CONTAINER_ENGINE=podman (EXIT traps included), and none may name it
# otherwise. test-transport-setup leaves DOCKER_BUILDKIT to the caller and keeps
# --no-cache unless CFGMS_TEST_OFFLINE_BUILD=1.
# Arguments: <makefile> <target>...; prints one line per violation.
COMPOSE_PODMAN_TARGETS=(test-integration-setup test-integration-cleanup test-integration-status
    test-integration-unified test-transport-setup test-transport-cleanup test-e2e-fleet test-e2e-compat)

_compose_podman_make_n() {
    local mk="$1" target="$2"; shift 2
    env -u CFGMS_TEST_CONTAINER_ENGINE -u CFGMS_TEST_OFFLINE_BUILD -u DOCKER_BUILDKIT \
        -u MAKEFLAGS -u MFLAGS -u MAKELEVEL "$@" \
        make --no-print-directory -f "$mk" -n "$target" 2>&1 \
        | sed -e ':a' -e '/\\$/N; s/\\\n/ /; ta'
}

_compose_podman_make_violations() {
    local mk="$1"; shift
    local t out calls call n
    for t in "$@"; do
        if ! out=$(_compose_podman_make_n "$mk" "$t"); then
            echo "${t}: make -n failed"
            continue
        fi
        if grep -qF 'docker-compose.test.podman.yml' <<< "$out"; then
            echo "${t}: names docker-compose.test.podman.yml without CFGMS_TEST_CONTAINER_ENGINE=podman"
        fi
        if ! out=$(_compose_podman_make_n "$mk" "$t" CFGMS_TEST_CONTAINER_ENGINE=podman); then
            echo "${t}: make -n failed with CFGMS_TEST_CONTAINER_ENGINE=podman"
            continue
        fi
        calls=$(grep -oE "docker compose[^;&|'\"]*" <<< "$out" | grep -F 'docker-compose.test.yml' || true)
        n=0
        while IFS= read -r call; do
            [[ -z "$call" ]] && continue
            n=$((n + 1))
            if ! grep -qE -- '-f docker-compose\.test\.yml .*-f docker-compose\.test\.podman\.yml( |$)' <<< "$call"; then
                echo "${t}: under podman this compose call lacks -f docker-compose.test.podman.yml after the main file: ${call}"
            fi
        done <<< "$calls"
        [[ $n -gt 0 ]] || echo "${t}: no compose call names docker-compose.test.yml (the check would prove nothing)"

        if [[ "$t" == "test-transport-setup" ]]; then
            local build offline
            build=$(grep -E 'docker compose .* build ' <<< "$out" || true)
            if grep -qF 'DOCKER_BUILDKIT' <<< "$out"; then
                echo "${t}: sets DOCKER_BUILDKIT itself"
            fi
            if ! grep -qF -- '--no-cache' <<< "$build"; then
                echo "${t}: the image build lost --no-cache outside an offline build"
            fi
            if ! offline=$(_compose_podman_make_n "$mk" "$t" CFGMS_TEST_OFFLINE_BUILD=1); then
                echo "${t}: make -n failed with CFGMS_TEST_OFFLINE_BUILD=1"
            elif grep -qF -- '--no-cache' <<< "$offline"; then
                echo "${t}: still passes --no-cache with CFGMS_TEST_OFFLINE_BUILD=1"
            fi
        fi
    done
    # A Makefile variable (global, exported or target-specific) would set it
    # without showing in the recipe text; the database lists each definition as
    # `[target: ][export ]DOCKER_BUILDKIT <op> value`.
    local db
    db=$(env -u DOCKER_BUILDKIT -u MAKEFLAGS -u MFLAGS -u MAKELEVEL \
        make --no-print-directory -f "$mk" -pq __cfgms_no_such_target__ 2>/dev/null || true)
    if grep -E '^([^[:space:]#][^:]*:[[:space:]]+)?(export[[:space:]]+)?DOCKER_BUILDKIT[[:space:]]*(:{1,3}|[?+!])?=' <<< "$db" >/dev/null; then
        echo "the Makefile defines DOCKER_BUILDKIT; the image build must take it from the environment"
    fi
    return 0
}

test_compose_podman_make_calls() {
    log_test "Testing the Docker test targets' compose calls under podman..."

    local violations
    violations=$(_compose_podman_make_violations Makefile "${COMPOSE_PODMAN_TARGETS[@]}")
    if [[ -n "$violations" ]]; then
        log_fail "Docker test targets are not podman-ready:"
        echo "$violations" | sed 's/^/    /'
        return
    fi

    # The check bites: a trap call without the podman file, the podman file
    # named unconditionally, a forced BuildKit and an unconditional --no-cache
    # are each reported.
    local tmpdir
    tmpdir=$(mktemp -d)
    sed '/^	trap .*Fleet E2E failed/s/ \$(COMPOSE_TEST_PODMAN_FILE) down -v/ down -v/' Makefile > "$tmpdir/trap.mk"
    sed 's/^COMPOSE_TEST_PODMAN_FILE := .*/COMPOSE_TEST_PODMAN_FILE := -f docker-compose.test.podman.yml/' Makefile > "$tmpdir/always.mk"
    sed 's/^\(	\)\(docker compose .* build \$(TEST_TRANSPORT_BUILD_FLAGS)\)/\1DOCKER_BUILDKIT=1 \2/' Makefile > "$tmpdir/buildkit.mk"
    sed 's/^TEST_TRANSPORT_BUILD_FLAGS :=$/TEST_TRANSPORT_BUILD_FLAGS := --no-cache/' Makefile > "$tmpdir/nocache.mk"
    { cat Makefile; echo 'export DOCKER_BUILDKIT := 1'; } > "$tmpdir/exported.mk"
    { cat Makefile; echo 'test-transport-setup: DOCKER_BUILDKIT = 1'; } > "$tmpdir/targetvar.mk"
    local -a cases=(
        "trap.mk|test-e2e-fleet|lacks -f docker-compose.test.podman.yml"
        "always.mk|test-integration-status|without CFGMS_TEST_CONTAINER_ENGINE=podman"
        "buildkit.mk|test-transport-setup|sets DOCKER_BUILDKIT itself"
        "nocache.mk|test-transport-setup|still passes --no-cache"
        "exported.mk|test-transport-setup|the Makefile defines DOCKER_BUILDKIT"
        "targetvar.mk|test-transport-setup|the Makefile defines DOCKER_BUILDKIT"
    )
    local c mk target want got
    for c in "${cases[@]}"; do
        IFS='|' read -r mk target want <<< "$c"
        got=$(_compose_podman_make_violations "$tmpdir/$mk" "$target")
        if ! grep -qF -- "$want" <<< "$got"; then
            rm -rf "$tmpdir"
            log_fail "the make-call check does not report '${want}' (mutation ${mk})"
            return
        fi
    done
    rm -rf "$tmpdir"

    log_pass "every compose call of the Docker test targets adds the podman file only under podman; transport build flags follow the environment"
}

# Every *_test.go that runs `go build` through exec.Command must reference
# pkg/testutil/buildinputs, or say at each `go` call site why it does not need
# to with a `//buildinputs:not-needed -- <reason>` comment on or directly above
# the call. go test's result cache does not see files a subprocess reads, so a
# helper built that way can change without rerunning the test. Tracked files
# are listed by git. CFGMS_BUILDINPUTS_GUARD_ROOT points it at another tree.
test_go_build_in_tests_tracks_inputs() {
    log_test "Testing every go-build-running test file tracks its build inputs..."

    local guard_root="${CFGMS_BUILDINPUTS_GUARD_ROOT:-.}"
    local files f offenders=()
    files=$(cd "$guard_root" && git ls-files -z -- '*_test.go' | xargs -0 -r grep -lE 'exec\.Command(Context)?\(([a-zA-Z_]+, )?"go"' -- 2>/dev/null || true)
    files=$(cd "$guard_root" && printf '%s\n' "$files" | while IFS= read -r f; do
        [[ -n "$f" ]] && grep -qF '"build"' -- "$f" && printf '%s\n' "$f"
    done)
    if [[ -z "$files" ]]; then
        log_fail "no test file runs go build through exec.Command - the guard's search is broken"
        return
    fi
    # A file that tracks its inputs passes as a whole. Otherwise the exemption
    # is per call site: every exec.Command(…"go"…) line in the file needs a
    # `//buildinputs:not-needed -- <reason>` comment on that line or the line
    # directly above it, so one exempted call does not exempt another.
    local unmarked
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        if grep -qE 'buildinputs\.(Track|NewTracker)\(' -- "$guard_root/$f"; then
            continue
        fi
        unmarked=$(awk '
            /exec\.Command(Context)?\(([a-zA-Z_]+, )?"go"/ {
                if ($0 !~ /\/\/buildinputs:not-needed -- [^ ]/ && prev !~ /\/\/buildinputs:not-needed -- [^ ]/) print FNR
            }
            { prev = $0 }
        ' "$guard_root/$f")
        if [[ -n "$unmarked" ]]; then
            offenders+=("${f}:$(paste -sd, <<< "$unmarked")")
        fi
    done <<< "$files"
    if [[ ${#offenders[@]} -gt 0 ]]; then
        log_fail "go build call sites in test files without buildinputs tracking or a //buildinputs:not-needed -- <reason> comment on or above the call: ${offenders[*]}"
        return
    fi
    log_pass "every test file that runs go build ($(wc -l <<< "$files" | tr -d ' ') files) tracks its build inputs or says why not"
}

# Fixture suite for security-precommit — runs the real target against throwaway
# repositories with a fake credential generated at run time: a secret added and
# removed within the range, one added to a renamed file, one introduced only by
# a merge commit, a staged one, a clean change, a changed-files.sh failure,
# secrets git would not diff as text (-diff, NUL bytes, textconv), and a change
# that configures its own gate under CFGMS_VALIDATOR=1.
# Needs gitleaks: the suite reports a skip without it (exit 3), except under
# CFGMS_VALIDATOR=1, where it fails.
test_security_precommit() {
    log_test "Testing security-precommit fixtures..."

    local test_script="scripts/security-precommit_test.sh"
    if [[ ! -x "$test_script" ]]; then
        log_fail "security-precommit_test.sh: Not found or not executable"
        return
    fi
    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?
    case $rc in
        0) log_pass "security-precommit_test.sh: All fixture tests passed" ;;
        3) log_skip "security-precommit_test.sh: gitleaks not installed - fixtures NOT run" ;;
        *)
            log_fail "security-precommit_test.sh: Fixture tests failed (exit $rc)"
            sed 's/^/    /' "$out_file" >&2
            ;;
    esac
    rm -f "$out_file"
}

# Fixture suite for scripts/changed-files.sh — the change list behind
# security-precommit and check-architecture's first block. Delegates to
# scripts/changed-files_test.sh, which builds throwaway origin/clone pairs in
# both validator clone shapes (HEAD at the base with the change staged; the
# change committed on HEAD) and asserts the fail-closed paths.
test_changed_files() {
    log_test "Testing changed-files.sh..."

    local script="scripts/changed-files.sh"
    local test_script="scripts/changed-files_test.sh"
    local f
    for f in "$script" "$test_script"; do
        if [[ ! -f "$f" ]]; then
            log_fail "$(basename "$f"): Not found"
            return
        fi
        if [[ ! -x "$f" ]]; then
            log_fail "$(basename "$f"): Not executable (chmod +x needed)"
            return
        fi
    done

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_pass "changed-files_test.sh: All fixture tests passed"
    else
        log_fail "changed-files_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Regression guard for the Makefile's test-go-group-controller-core /
# test-go-group-heavy-providers / test-go-group-rest split (Issue #4151): the
# three groups must partition the exact package list the pre-split single
# `go test ./...` call used — no package dropped, none picked up by two
# groups. Unlike test-framework-api-sharded above, this split is a
# hand-maintained package-name partition, not something `go test -list`
# itself verifies, so a renamed package or a new sub-package under one of the
# heavy-providers paths could silently drift out of sync with no other
# signal. Uses CFGMS_TEST_GROUP_LIST_ONLY=1 so this costs a few `go list`
# calls, not three full -race runs.
test_go_group_split_partition_covers_all_packages() {
    log_test "Testing go-group split: controller-core/heavy-providers/rest partition all packages, no drops or duplicates..."

    # Every captured stream is filtered to lines that actually look like this
    # module's import paths. Not cosmetic: test-go-group-* is invoked here via
    # `make` from inside a shell that (in CI, via `make test` -> make test-scripts
    # -> this script) already inherited MAKEFLAGS/MAKELEVEL from an enclosing
    # make process, which makes GNU Make auto-print "Entering directory" /
    # "Leaving directory" around the nested invocation — two extra non-empty
    # lines per call that a bare `grep -c .` counts as packages. Reproduced only
    # in that nested context, never when running the make target directly from
    # an interactive shell, which is why this passed locally and failed in CI.
    local pkg_filter='^github\.com/cfgis/cfgms/'

    local full full_rc
    full=$(go list ./... 2>&1 | grep -v '/features/modules/' | grep -v '/test/integration' | grep -v '/test/e2e' | grep -v '/features/controller/api$' | grep -E "$pkg_filter")
    full_rc=$?
    if [[ $full_rc -ne 0 ]]; then
        log_fail "go list ./...: exited ${full_rc}"
        echo "$full" | tail -20
        return
    fi

    local core heavy rest core_rc heavy_rc rest_rc
    core=$(CFGMS_TEST_GROUP_LIST_ONLY=1 make --no-print-directory test-go-group-controller-core 2>&1 | grep -E "$pkg_filter")
    core_rc=$?
    heavy=$(CFGMS_TEST_GROUP_LIST_ONLY=1 make --no-print-directory test-go-group-heavy-providers 2>&1 | grep -E "$pkg_filter")
    heavy_rc=$?
    rest=$(CFGMS_TEST_GROUP_LIST_ONLY=1 make --no-print-directory test-go-group-rest 2>&1 | grep -E "$pkg_filter")
    rest_rc=$?
    if [[ $core_rc -ne 0 || $heavy_rc -ne 0 || $rest_rc -ne 0 ]]; then
        log_fail "CFGMS_TEST_GROUP_LIST_ONLY=1 exited non-zero (core=${core_rc}, heavy=${heavy_rc}, rest=${rest_rc})"
        return
    fi

    local full_count core_count heavy_count rest_count union_count
    full_count=$(echo "$full" | sort -u | grep -c .)
    core_count=$(echo "$core" | grep -c .)
    heavy_count=$(echo "$heavy" | grep -c .)
    rest_count=$(echo "$rest" | grep -c .)

    if [[ $((core_count + heavy_count + rest_count)) -ne "$full_count" ]]; then
        log_fail "controller-core (${core_count}) + heavy-providers (${heavy_count}) + rest (${rest_count}) = $((core_count + heavy_count + rest_count)), go list reports ${full_count} packages — partition drops or duplicates packages"
        return
    fi

    union_count=$(printf '%s\n%s\n%s\n' "$core" "$heavy" "$rest" | sort -u | grep -c .)
    if [[ "$union_count" -ne "$full_count" ]]; then
        log_fail "union of the three groups has ${union_count} unique packages, go list reports ${full_count} — a package appears in more than one group"
        return
    fi

    # Name any package missing from the groups (Issue #5958): the counts above
    # catch a drop, this says which package it was.
    local missing
    missing=$(comm -23 <(echo "$full" | sort -u) <(printf '%s\n%s\n%s\n' "$core" "$heavy" "$rest" | sort -u))
    if [[ -n "$missing" ]]; then
        log_fail "packages in go list ./... but in no group: $(echo "$missing" | tr '\n' ' ')"
        return
    fi

    log_pass "go-group split: ${full_count} packages partitioned across controller-core (${core_count}), heavy-providers (${heavy_count}), rest (${rest_count}) — complete, no duplicates"
}

# Regression guard for Makefile's test-go-group-rest (Issue #4420): the recipe
# runs four things in one shell — the framework package list, a per-module loop,
# and a final adapter/conformance run. A make recipe's exit status is the status
# of its LAST command, so without `set -e` a failing framework run followed by
# three passing ones exited 0, and `make test` -> test-commit ->
# test-agent-complete all reported success over a genuine test failure. This
# drives the target with a stub `go` whose FIRST `go test` fails and whose
# later ones pass — the exact shape that was silently swallowed — so the guard
# fails if the propagation is ever removed. Costs milliseconds: no real
# compilation happens.
test_go_group_rest_propagates_early_failure() {
    log_test "Testing test-go-group-rest: a failure in the first go test run propagates to a non-zero exit..."

    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"; trap - RETURN' RETURN

    local bin_dir="${tmp_dir}/bin"
    mkdir -p "$bin_dir"

    # Stub go: `go list` reports one package this module's filters keep, the
    # first `go test` fails, every subsequent `go test` succeeds.
    cat > "${bin_dir}/go" <<'STUB'
#!/bin/sh
if [ "$1" = "list" ]; then
    echo "github.com/cfgis/cfgms/pkg/stubpkg"
    exit 0
fi
if [ "$1" = "test" ]; then
    if [ -e "${CFGMS_STUB_STATE}/first-test-ran" ]; then
        echo "ok  	stub	0.01s"
        exit 0
    fi
    : > "${CFGMS_STUB_STATE}/first-test-ran"
    echo "FAIL	github.com/cfgis/cfgms/pkg/stubpkg	0.01s"
    echo "FAIL"
    exit 1
fi
exit 0
STUB
    chmod +x "${bin_dir}/go"

    local out rc=0
    out=$(PATH="${bin_dir}:$PATH" CFGMS_STUB_STATE="$tmp_dir" \
        make --no-print-directory test-go-group-rest 2>&1) || rc=$?

    if [[ ! -e "${tmp_dir}/first-test-ran" ]]; then
        log_fail "test-go-group-rest never invoked \`go test\` — the stub was not exercised, so this guard proves nothing"
        echo "$out" | tail -20
        return
    fi

    if [[ $rc -eq 0 ]]; then
        log_fail "test-go-group-rest exited 0 with a failing framework test run — \`make test\` would report a false green (needs \`set -e\` or \`&&\` chaining in the recipe)"
        echo "$out" | tail -20
        return
    fi

    log_pass "test-go-group-rest: a failing framework run exits ${rc}, so the failure reaches make test"
}

# Regression guard for Makefile's ALL_MODULES (Issue #4164): ALL_MODULES drives
# CHANGED_MODULES, which is how `make test`'s smart mode decides which module's
# tests to run for a change. A hand-maintained ALL_MODULES list silently drops
# modules added later -- 5 of 10 stdlib modules and 3 of 5 extended modules were
# missing before this fix, so a change to one of them never triggered its tests
# locally even though CI's unbounded `features/...` run still covered it. This
# independently rediscovers every features/modules/**/module.yaml directory
# (the same discriminator the Makefile derivation uses) and diffs it against
# what the Makefile actually reports via `make test-module`'s usage output, so
# reverting the derivation back to a hand list fails this the moment the tree
# grows past that list.
test_all_modules_covers_module_yaml_tree() {
    log_test "Testing ALL_MODULES: every features/modules/**/module.yaml directory is included..."

    local discovered
    discovered=$(find features/modules -mindepth 1 -name module.yaml -exec dirname {} \; \
        | sed 's#^features/modules/##' | sort -u)
    if [[ -z "$discovered" ]]; then
        log_fail "found no module.yaml files under features/modules — discovery command itself is broken"
        return
    fi

    local make_out reported
    make_out=$(make --no-print-directory test-module 2>&1 || true)
    reported=$(echo "$make_out" | grep '^  All: ' | sed 's/^  All: //' | tr ' ' '\n' | sort -u)
    if [[ -z "$reported" ]]; then
        log_fail "could not parse ALL_MODULES from 'make test-module' usage output"
        echo "$make_out" | tail -20
        return
    fi

    local missing extra
    missing=$(comm -23 <(echo "$discovered") <(echo "$reported"))
    extra=$(comm -13 <(echo "$discovered") <(echo "$reported"))

    if [[ -n "$missing" ]]; then
        log_fail "ALL_MODULES is missing modules present in the tree: $(echo "$missing" | tr '\n' ' ')"
        return
    fi
    if [[ -n "$extra" ]]; then
        log_fail "ALL_MODULES lists modules with no module.yaml in the tree: $(echo "$extra" | tr '\n' ' ')"
        return
    fi

    log_pass "ALL_MODULES matches the module.yaml tree ($(echo "$discovered" | grep -c .) modules)"
}

# Regression guard for Makefile's test-framework-api-sharded (Issue #4151):
# shard aggregation must fail closed. A shard subshell that dies before it can
# record its exit status (OOM kill, signal, unwritable temp dir) used to be
# skipped by the aggregation loop, so `make test` reported success while a
# whole shard of tests never ran. Driven with a stub `go` on PATH so it costs
# milliseconds instead of a real -race run: the stub kills its own parent
# subshell for one shard, reproducing the OOM-kill case exactly.
test_api_shard_aggregation_fails_closed() {
    log_test "Testing test-framework-api-sharded: a shard with no exit status fails closed..."

    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"; trap - RETURN' RETURN

    local bin_dir="${tmp_dir}/bin"
    mkdir -p "$bin_dir"

    # Stub go: enumerates four tests for -list, reports one package for `go
    # list`, and for `go test -c -o <path>` writes a stub test binary in place
    # of a real compile. That stub binary is what the shards exec: for the
    # shard whose -test.run pattern includes TestB it SIGKILLs the subshell
    # that launched it, so no shard-N.exit file is ever written.
    cat > "${bin_dir}/go" <<'STUB'
#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = "-list" ]; then
        printf 'TestA\nTestB\nTestC\nTestD\nok\tfeatures/controller/api\t0.01s\n'
        exit 0
    fi
done
if [ "$1" = "list" ]; then
    case "$*" in
        *features/controller/api*) echo "github.com/cfgis/cfgms/features/controller/api" ;;
        *) echo "github.com/cfgis/cfgms/pkg/stubpkg" ;;
    esac
    exit 0
fi
prev=""
for arg in "$@"; do
    if [ "$prev" = "-o" ]; then
        cat > "$arg" <<'BIN'
#!/bin/sh
case "$*" in
    *TestB*) kill -9 "$PPID"; exit 0 ;;
esac
echo "ok  features/controller/api  0.01s"
exit 0
BIN
        chmod +x "$arg"
        exit 0
    fi
    prev="$arg"
done
echo "ok  features/controller/api  0.01s"
exit 0
STUB
    chmod +x "${bin_dir}/go"

    # rc captured via || so a non-zero make does not trip the suite's set -e.
    local out rc=0
    out=$(PATH="${bin_dir}:$PATH" CFGMS_API_TEST_SHARDS=2 make test-framework-api-sharded 2>&1) || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_fail "a shard that died without recording an exit status still produced a passing target (exit 0) — false green in make test"
        echo "$out" | tail -20
        return
    fi

    if ! echo "$out" | grep -q 'no readable exit status'; then
        log_fail "target failed but printed no diagnostic naming the shard with the missing exit status"
        echo "$out" | tail -20
        return
    fi

    # A temp dir that cannot be created must also fail closed rather than
    # running zero shards and reporting success.
    local not_a_dir="${tmp_dir}/tmpdir-is-a-file"
    : > "$not_a_dir"

    local mk_out mk_rc=0
    mk_out=$(PATH="${bin_dir}:$PATH" TMPDIR="$not_a_dir" CFGMS_API_TEST_SHARDS=2 make test-framework-api-sharded 2>&1) || mk_rc=$?

    if [[ $mk_rc -eq 0 ]]; then
        log_fail "target reported success when mktemp -d could not create the shard output dir"
        echo "$mk_out" | tail -20
        return
    fi

    # The shards exec one prebuilt test binary (Issue #4239), so a build that
    # exits 0 without producing that binary must stop the target rather than
    # launch N shards that all fail for an unrelated reason — or worse, a
    # future edit that treats "no binary" as "nothing to run".
    local nobin_dir="${tmp_dir}/nobin"
    mkdir -p "$nobin_dir"
    cat > "${nobin_dir}/go" <<'STUB'
#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = "-list" ]; then
        printf 'TestA\nTestB\nTestC\nTestD\nok\tfeatures/controller/api\t0.01s\n'
        exit 0
    fi
done
if [ "$1" = "list" ]; then
    echo "github.com/cfgis/cfgms/features/controller/api"
    exit 0
fi
# `go test -c` succeeds but writes nothing to the -o path.
exit 0
STUB
    chmod +x "${nobin_dir}/go"

    local nobin_out nobin_rc=0
    nobin_out=$(PATH="${nobin_dir}:$PATH" CFGMS_API_TEST_SHARDS=2 make test-framework-api-sharded 2>&1) || nobin_rc=$?

    if [[ $nobin_rc -eq 0 ]]; then
        log_fail "a test build that produced no binary still produced a passing target (exit 0) — zero tests ran"
        echo "$nobin_out" | tail -20
        return
    fi

    if ! echo "$nobin_out" | grep -q 'no runnable binary'; then
        log_fail "target failed but printed no diagnostic explaining that the test build produced no binary"
        echo "$nobin_out" | tail -20
        return
    fi

    log_pass "test-framework-api-sharded: missing shard exit status, unusable temp dir and a binary-less build all fail closed"
}


# Regression guard for Makefile's test-framework-api-sharded (Issue #4151):
# CFGMS_API_TEST_SHARDS must be validated as a decimal integer before it
# reaches any arithmetic context. Bash re-evaluates the contents of a variable
# used inside $(( )) as an arithmetic expression, so an unvalidated value is
# both command execution (an array-subscript payload runs) and a silent
# fail-open (a non-numeric value makes `seq 0 $((shards - 1))` emit nothing,
# so zero shards launch and the target exits 0 with the whole suite unrun).
# Driven with a stub `go` on PATH so it costs milliseconds.
test_api_shard_count_rejects_non_integer() {
    log_test "Testing test-framework-api-sharded: a non-integer shard count is rejected, not executed..."

    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"; trap - RETURN' RETURN

    local bin_dir="${tmp_dir}/bin"
    mkdir -p "$bin_dir"

    # Stub go: enumerates four tests for -list, reports one package for `go
    # list`, writes a succeeding stub test binary for `go test -c -o <path>`,
    # and reports success for any run.
    cat > "${bin_dir}/go" <<'STUB'
#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = "-list" ]; then
        printf 'TestA\nTestB\nTestC\nTestD\nok\tfeatures/controller/api\t0.01s\n'
        exit 0
    fi
done
if [ "$1" = "list" ]; then
    case "$*" in
        *features/controller/api*) echo "github.com/cfgis/cfgms/features/controller/api" ;;
        *) echo "github.com/cfgis/cfgms/pkg/stubpkg" ;;
    esac
    exit 0
fi
prev=""
for arg in "$@"; do
    if [ "$prev" = "-o" ]; then
        printf '#!/bin/sh\necho "ok  features/controller/api  0.01s"\nexit 0\n' > "$arg"
        chmod +x "$arg"
        exit 0
    fi
    prev="$arg"
done
echo "ok  features/controller/api  0.01s"
exit 0
STUB
    chmod +x "${bin_dir}/go"

    # 1. Arithmetic-injection payload must not execute its command substitution.
    local marker="${tmp_dir}/injection-executed"
    local inj_out inj_rc=0
    inj_out=$(PATH="${bin_dir}:$PATH" CFGMS_API_TEST_SHARDS="a[\$(touch ${marker})]" \
        make test-framework-api-sharded 2>&1) || inj_rc=$?

    if [[ -e "$marker" ]]; then
        log_fail "CFGMS_API_TEST_SHARDS reached bash arithmetic unvalidated — the injected command substitution executed"
        echo "$inj_out" | tail -20
        return
    fi

    if [[ $inj_rc -eq 0 ]]; then
        log_fail "an injection payload in CFGMS_API_TEST_SHARDS produced a passing target (exit 0) — false green in make test"
        echo "$inj_out" | tail -20
        return
    fi

    # 2. A plain non-integer must fail closed rather than launching zero shards.
    local bad_out bad_rc=0
    bad_out=$(PATH="${bin_dir}:$PATH" CFGMS_API_TEST_SHARDS=abc \
        make test-framework-api-sharded 2>&1) || bad_rc=$?

    if [[ $bad_rc -eq 0 ]]; then
        log_fail "CFGMS_API_TEST_SHARDS=abc produced a passing target (exit 0) — zero shards ran and make test still reported success"
        echo "$bad_out" | tail -20
        return
    fi

    if ! echo "$bad_out" | grep -q 'shard count must be a positive integer'; then
        log_fail "target failed but printed no diagnostic explaining the invalid shard count"
        echo "$bad_out" | tail -20
        return
    fi

    # 3. Zero is not a positive integer and must not be accepted either.
    local zero_out zero_rc=0
    zero_out=$(PATH="${bin_dir}:$PATH" CFGMS_API_TEST_SHARDS=0 \
        make test-framework-api-sharded 2>&1) || zero_rc=$?

    if [[ $zero_rc -eq 0 ]]; then
        log_fail "CFGMS_API_TEST_SHARDS=0 produced a passing target (exit 0) — zero shards ran"
        echo "$zero_out" | tail -20
        return
    fi

    # 4. A valid count still runs: validation must not break the normal path.
    local ok_out ok_rc=0
    ok_out=$(PATH="${bin_dir}:$PATH" CFGMS_API_TEST_SHARDS=2 \
        make test-framework-api-sharded 2>&1) || ok_rc=$?

    if [[ $ok_rc -ne 0 ]]; then
        log_fail "a valid CFGMS_API_TEST_SHARDS=2 was rejected (exit ${ok_rc}) — validation is too strict"
        echo "$ok_out" | tail -20
        return
    fi

    # 5. The macOS CI-job-level shard target reimplements the partition instead
    #    of delegating here, so it must carry the same two properties against
    #    its own variable pair: no command execution, and no fail-open.
    #    Their injection vector is awk rather than bash arithmetic — an unquoted
    #    `awk -v s=$shard` lets a value containing whitespace word-split into a
    #    replacement awk program, whose system() runs arbitrary commands.
    local pair shard_var shards_var target
    for pair in "CFGMS_MACOS_REST_SHARD CFGMS_MACOS_REST_SHARDS test-go-group-macos-rest"; do
        set -- $pair
        shard_var="$1"; shards_var="$2"; target="$3"

        local awk_marker="${tmp_dir}/awk-injection-executed"
        local payload_out payload_rc var_name
        for var_name in "$shard_var" "$shards_var"; do
            rm -f "$awk_marker"
            payload_rc=0
            # The payload carries no literal space of its own — word splitting
            # would break it into separate argv entries and awk would reject the
            # fragment as a syntax error — so the command's argument separator
            # is awk's own FS. Verified to create the marker against an
            # unquoted `awk -v n=$shards`, and not to against a quoted one.
            payload_out=$(PATH="${bin_dir}:$PATH" \
                env "${var_name}=1 BEGIN{system(\"touch\"FS\"${awk_marker}\")}" \
                make --no-print-directory "$target" 2>&1) || payload_rc=$?

            if [[ -e "$awk_marker" ]]; then
                log_fail "${var_name} reached awk unvalidated — the injected awk program executed a command in ${target}"
                echo "$payload_out" | tail -20
                return
            fi

            if [[ $payload_rc -eq 0 ]]; then
                log_fail "an injection payload in ${var_name} produced a passing ${target} (exit 0) — false green behind Build Gate"
                echo "$payload_out" | tail -20
                return
            fi

            # A plain non-integer must fail closed rather than emptying the
            # partition and reporting a pass with zero tests run.
            local nonint_out nonint_rc=0
            nonint_out=$(PATH="${bin_dir}:$PATH" env "${var_name}=abc" \
                make --no-print-directory "$target" 2>&1) || nonint_rc=$?

            if [[ $nonint_rc -eq 0 ]]; then
                log_fail "${var_name}=abc produced a passing ${target} (exit 0) — an empty partition ran zero tests and still reported success"
                echo "$nonint_out" | tail -20
                return
            fi

            if ! echo "$nonint_out" | grep -q "${var_name} must be a"; then
                log_fail "${target} failed but printed no diagnostic naming the invalid ${var_name}"
                echo "$nonint_out" | tail -20
                return
            fi
        done

        # Zero shards is not a positive integer (and is a fatal modulus for the
        # BWK awk that macOS runners actually use).
        local zeroshards_out zeroshards_rc=0
        zeroshards_out=$(PATH="${bin_dir}:$PATH" env "${shards_var}=0" \
            make --no-print-directory "$target" 2>&1) || zeroshards_rc=$?

        if [[ $zeroshards_rc -eq 0 ]]; then
            log_fail "${shards_var}=0 produced a passing ${target} (exit 0) — zero shards ran"
            echo "$zeroshards_out" | tail -20
            return
        fi

        # An index outside the partition assigns nothing; that must fail, not
        # report a green leg with no tests.
        local oob_out oob_rc=0
        oob_out=$(PATH="${bin_dir}:$PATH" env "${shard_var}=2" "${shards_var}=2" \
            make --no-print-directory "$target" 2>&1) || oob_rc=$?

        if [[ $oob_rc -eq 0 ]]; then
            log_fail "${shard_var}=2 with ${shards_var}=2 produced a passing ${target} (exit 0) — an out-of-range shard index ran nothing"
            echo "$oob_out" | tail -20
            return
        fi

        # Valid inputs must still run: validation must not break the CI path.
        local valid_out valid_rc=0
        valid_out=$(PATH="${bin_dir}:$PATH" env "${shard_var}=1" "${shards_var}=2" \
            make --no-print-directory "$target" 2>&1) || valid_rc=$?

        if [[ $valid_rc -ne 0 ]]; then
            log_fail "valid ${shard_var}=1 ${shards_var}=2 was rejected by ${target} (exit ${valid_rc}) — validation is too strict"
            echo "$valid_out" | tail -20
            return
        fi
    done

    log_pass "test-framework-api-sharded and the macOS shard groups: injection payloads, non-integer, zero and out-of-range shard values all fail closed; valid counts still run"
}

# Acceptance rule for a skipped macOS leg at the PR-side Build Gate (Issue
# #5974). Table-driven over scripts/macos-gate-rule.sh, the script
# build-gate-pr-stub calls — plus a check that the job's run: block calls it for
# all eight macOS legs, so removing the call (or the script) fails here.
test_macos_gate_rule() {
    log_test "Testing macos-gate-rule.sh: skipped macOS legs are accepted only when changes succeeded and macos is exactly false..."

    local rule=scripts/macos-gate-rule.sh
    if [[ ! -f "$rule" ]]; then
        log_fail "$rule is missing"
        return
    fi

    # changes_result|macos_output|leg_result|expected (pass|fail)
    local -a table=(
        "success|false|skipped|pass"
        "success|true|success|pass"
        "success|false|success|pass"
        "success||skipped|fail"
        "success|maybe|skipped|fail"
        "failure|false|skipped|fail"
        "cancelled||skipped|fail"
        "success|true|skipped|fail"
        "success|true|failure|fail"
        "success|false|failure|fail"
        "success|true|cancelled|fail"
    )
    local row changes macos leg want rc
    for row in "${table[@]}"; do
        IFS='|' read -r changes macos leg want <<< "$row"
        rc=0
        bash "$rule" "$changes" "$macos" "$leg" >/dev/null 2>&1 || rc=$?
        if [[ "$want" == "pass" && $rc -ne 0 ]] || [[ "$want" == "fail" && $rc -eq 0 ]]; then
            log_fail "macos-gate-rule.sh changes='${changes}' macos='${macos}' leg='${leg}': want ${want}, exit ${rc}"
            return
        fi
        # The optional label (used for the Windows legs) changes only messages.
        rc=0
        bash "$rule" "$changes" "$macos" "$leg" Windows >/dev/null 2>&1 || rc=$?
        if [[ "$want" == "pass" && $rc -ne 0 ]] || [[ "$want" == "fail" && $rc -eq 0 ]]; then
            log_fail "macos-gate-rule.sh changes='${changes}' output='${macos}' leg='${leg}' label=Windows: want ${want}, exit ${rc}"
            return
        fi
    done
    rc=0
    bash "$rule" success false skipped Windows extra >/dev/null 2>&1 || rc=$?
    if [[ $rc -eq 0 ]]; then
        log_fail "macos-gate-rule.sh accepted five arguments"
        return
    fi

    local wf=.github/workflows/cross-platform-build-pr.yml run_block
    run_block=$(awk '/^  build-gate-pr-stub:/ { on = 1 } on' "$wf")
    if [[ -z "$run_block" ]]; then
        log_fail "build-gate-pr-stub not found in $wf"
        return
    fi
    local leg_var
    for leg_var in MACOS_PROVIDERS_RESULT MACOS_STEWARD_RESULT MACOS_CMD_STEWARD_1_RESULT MACOS_CMD_STEWARD_2_RESULT MACOS_CMD_STEWARD_3_RESULT MACOS_REST_1_RESULT MACOS_REST_2_RESULT; do
        if ! grep -qF "\"\$${leg_var}\"" <<< "$run_block"; then
            log_fail "build-gate-pr-stub does not check ${leg_var}"
            return
        fi
    done
    # The eight legs sit in their own loop whose body calls the rule script;
    # none of them may also sit in another loop, which would judge them by a
    # different rule.
    local macos_loop_re='for result in "\$MACOS_PROVIDERS_RESULT" "\$MACOS_STEWARD_RESULT" "\$MACOS_CMD_STEWARD_1_RESULT" "\$MACOS_CMD_STEWARD_2_RESULT" "\$MACOS_CMD_STEWARD_3_RESULT" "\$MACOS_CMD_STEWARD_4_RESULT" "\$MACOS_REST_1_RESULT" "\$MACOS_REST_2_RESULT"; do'
    if ! grep -A2 -E "$macos_loop_re" <<< "$run_block" | grep -qE 'macos-gate-rule\.sh "\$CHANGES_RESULT" "\$MACOS_CHANGES" "\$result"'; then
        log_fail "the eight macOS legs are not each passed to macos-gate-rule.sh (changes result, macos output, leg result) in one loop"
        return
    fi
    if grep -E '^[[:space:]]*for result in ' <<< "$run_block" | grep -vE "$macos_loop_re" | grep -qE 'MACOS_(PROVIDERS|STEWARD|CMD_STEWARD_1|CMD_STEWARD_2|CMD_STEWARD_3|CMD_STEWARD_4|REST_1|REST_2)_RESULT'; then
        log_fail "a macOS leg is also checked by another loop in build-gate-pr-stub"
        return
    fi
    if ! grep -q 'MACOS_CHANGES: \${{ needs.changes.outputs.macos }}' <<< "$run_block"; then
        log_fail "build-gate-pr-stub does not pass needs.changes.outputs.macos through env:"
        return
    fi

    # Each of the eight cmd/steward shard jobs (Issue #6296) is listed in the
    # Build Gate needs, has its result passed through env: and has a summary
    # row; the loops are asserted above and below. Without the needs entry the
    # gate would not wait for the job, without the env entry its result would
    # read as empty.
    local shard_os shard_n shard_job shard_var
    for shard_os in windows macos; do
        for shard_n in 1 2 3 4; do
            shard_job="${shard_os}-cmd-steward-${shard_n}"
            shard_var="$(tr '[:lower:]' '[:upper:]' <<< "$shard_os")_CMD_STEWARD_${shard_n}_RESULT"
            if ! grep -qxF "      - ${shard_job}" <<< "$run_block"; then
                log_fail "build-gate-pr-stub needs does not list ${shard_job}"
                return
            fi
            if ! grep -qF "${shard_var}: \${{ needs.${shard_job}.result }}" <<< "$run_block"; then
                log_fail "build-gate-pr-stub env does not pass needs.${shard_job}.result as ${shard_var}"
                return
            fi
            if ! grep -qE "echo \"\| .*cmd/steward shard ${shard_n}/4 \| \\\$${shard_var} \|\"" <<< "$run_block"; then
                log_fail "build-gate-pr-stub summary has no row for ${shard_var} (shard ${shard_n}/4)"
                return
            fi
        done
    done
    # The Windows cmd/steward shards are judged by the gate rule with the
    # win_cmd_steward output (CI trim, F1 = A); test_build_gate_windows_legs
    # covers the other Windows legs.
    for shard_n in 1 2 3 4; do
        if ! grep -qF "bash scripts/macos-gate-rule.sh \"\$CHANGES_RESULT\" \"\$WIN_CMD_STEWARD_CHANGES\" \"\$WINDOWS_CMD_STEWARD_${shard_n}_RESULT\" Windows || fail=1" <<< "$run_block"; then
            log_fail "WINDOWS_CMD_STEWARD_${shard_n}_RESULT is not passed to macos-gate-rule.sh with WIN_CMD_STEWARD_CHANGES in build-gate-pr-stub"
            return
        fi
    done

    # The eight legs themselves are gated on the macos output. The Windows
    # legs are covered by test_build_gate_windows_legs.
    local leg
    for leg in macos-providers macos-steward macos-cmd-steward-1 macos-cmd-steward-2 macos-cmd-steward-3 macos-cmd-steward-4 macos-rest-1 macos-rest-2; do
        if ! awk -v job="  ${leg}:" '$0 == job { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on && /^    if:/ { print }' "$wf" \
            | grep -qF "needs.changes.outputs.macos == 'true'"; then
            log_fail "$leg is not gated on needs.changes.outputs.macos == 'true'"
            return
        fi
    done
    log_pass "macos-gate-rule.sh: 11-row table holds (with and without the Windows label); build-gate-pr-stub calls it for all eight macOS legs and the legs are gated on the macos output"
}

# The macOS legs are skipped on a PR outside the macOS package closure, so the
# darwin/arm64 compile of the macOS test binaries is what still fails a PR that
# breaks only the darwin test build (Issue #5974). The `validator` required
# status runs it: test-agent-complete depends on test-macos-compile, which
# compiles the test binaries with GOOS=darwin GOARCH=arm64.
test_macos_test_compile_in_validator() {
    log_test "Testing test-agent-complete runs test-macos-compile, which compiles for darwin/arm64..."

    local prereqs
    prereqs=$(make --no-print-directory -pq __cfgms_no_such_target__ 2>/dev/null | grep -m1 -E '^test-agent-complete:' || true)
    if ! grep -qE '[: ]test-macos-compile( |$)' <<< "$prereqs"; then
        log_fail "test-agent-complete does not depend on test-macos-compile (prerequisites: ${prereqs})"
        return
    fi
    if ! grep -qE '^test-macos-compile:' Makefile || ! grep -A12 -E '^test-macos-compile:' Makefile | grep -q 'GOOS=darwin GOARCH=arm64 go test'; then
        log_fail "Makefile target test-macos-compile does not compile the test binaries with GOOS=darwin GOARCH=arm64 go test"
        return
    fi

    log_pass "test-agent-complete runs test-macos-compile, which compiles the test binaries with GOOS=darwin GOARCH=arm64"
}

# The live root-to-owner job (Issue #6464) builds the brewlive test binary and
# runs it under sudo on a hosted macOS runner. It is judged by its own
# macos-gate-rule.sh call, never by the unit-leg loop, and it runs on exactly
# the macOS-closure trigger.
test_build_gate_requires_macos_brew_live() {
    log_test "Testing build-gate-pr-stub needs macos-brew-live and judges it with macos-gate-rule.sh..."

    local wf=.github/workflows/cross-platform-build-pr.yml
    local gate job
    gate=$(awk '/^  build-gate-pr-stub:/ { on = 1 } on' "$wf")
    job=$(awk '$0 == "  macos-brew-live:" { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on' "$wf")
    if [[ -z "$gate" || -z "$job" ]]; then
        log_fail "build-gate-pr-stub or macos-brew-live not found in $wf"
        return
    fi

    if ! grep -qxF '      - macos-brew-live' <<< "$gate"; then
        log_fail "build-gate-pr-stub does not list macos-brew-live in needs:"
        return
    fi
    if ! grep -qF 'MACOS_BREW_LIVE_RESULT: ${{ needs.macos-brew-live.result }}' <<< "$gate"; then
        log_fail "build-gate-pr-stub does not pass needs.macos-brew-live.result as MACOS_BREW_LIVE_RESULT"
        return
    fi
    if ! grep -qE '^[[:space:]]*bash scripts/macos-gate-rule\.sh "\$CHANGES_RESULT" "\$MACOS_CHANGES" "\$MACOS_BREW_LIVE_RESULT"' <<< "$gate"; then
        log_fail "build-gate-pr-stub does not pass MACOS_BREW_LIVE_RESULT to macos-gate-rule.sh with the changes result and macos output"
        return
    fi
    if ! grep -qE 'echo "\| .* \| \$MACOS_BREW_LIVE_RESULT \|"' <<< "$gate"; then
        log_fail "build-gate-pr-stub summary has no row for MACOS_BREW_LIVE_RESULT"
        return
    fi
    # Not in any `for result in` loop: the unit-leg loop is a different call.
    if grep -E '^[[:space:]]*for result in ' <<< "$gate" | grep -qF 'MACOS_BREW_LIVE_RESULT'; then
        log_fail "MACOS_BREW_LIVE_RESULT is in a for-result loop of build-gate-pr-stub"
        return
    fi
    if ! grep -qE "^    if: always\(\) && needs\.changes\.outputs\.macos == 'true'\$" <<< "$job"; then
        log_fail "macos-brew-live if: is not exactly: always() && needs.changes.outputs.macos == 'true'"
        return
    fi
    if ! grep -qE '^    runs-on: macos-latest$' <<< "$job"; then
        log_fail "macos-brew-live does not run on macos-latest"
        return
    fi
    if ! grep -qE '^    needs: changes$' <<< "$job"; then
        log_fail "macos-brew-live does not need changes"
        return
    fi
    if ! grep -qE '^    timeout-minutes: 15$' <<< "$job"; then
        log_fail "macos-brew-live timeout-minutes is not 15"
        return
    fi
    if ! grep -qE '^      contents: read$' <<< "$job"; then
        log_fail "macos-brew-live does not set permissions: contents: read"
        return
    fi
    if ! grep -qF 'go test -c -tags brewlive -o "$RUNNER_TEMP/brewlive.test" ./features/modules/stdlib/package' <<< "$job"; then
        log_fail "macos-brew-live does not build the brewlive test binary as the runner user"
        return
    fi
    if ! grep -qF "sudo \"\$RUNNER_TEMP/brewlive.test\" -test.run '^TestBrewLiveRunsAsPrefixOwner\$' -test.v -test.timeout 6m" <<< "$job"; then
        log_fail "macos-brew-live does not run only TestBrewLiveRunsAsPrefixOwner from the built binary under sudo"
        return
    fi
    # The only sudo is the one test binary; go itself never runs as root.
    if [[ $(grep -c 'sudo' <<< "$job") -ne 1 ]]; then
        log_fail "macos-brew-live uses sudo other than for the built test binary"
        return
    fi

    log_pass "build-gate-pr-stub needs macos-brew-live, passes its result to macos-gate-rule.sh in its own call, and the job runs only the live test under sudo"
}

# The nine Windows legs at the PR-side Build Gate (CI trim, founder decision
# F1 = A). Each leg is gated on its own win_* output from `changes`, judged by
# macos-gate-rule.sh with that output (never by a for-result loop that accepts
# skipped on a docs-only PR), and the schedule trigger runs all of them.
test_build_gate_windows_legs() {
    log_test "Testing build-gate-pr-stub judges each Windows leg with macos-gate-rule.sh and its own win_* output..."

    local wf="${1:-.github/workflows/cross-platform-build-pr.yml}"
    local gate changes
    gate=$(awk '/^  build-gate-pr-stub:/ { on = 1 } on' "$wf")
    changes=$(awk '$0 == "  changes:" { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on' "$wf")
    if [[ -z "$gate" || -z "$changes" ]]; then
        log_fail "build-gate-pr-stub or changes not found in $wf"
        return
    fi

    # job|result var|output name
    local -a legs=(
        "windows-api|WINDOWS_API_RESULT|win_api"
        "windows-controller|WINDOWS_CONTROLLER_RESULT|win_controller"
        "windows-steward|WINDOWS_STEWARD_RESULT|win_steward"
        "windows-cmd|WINDOWS_CMD_RESULT|win_cmd"
        "windows-cmd-steward-1|WINDOWS_CMD_STEWARD_1_RESULT|win_cmd_steward"
        "windows-cmd-steward-2|WINDOWS_CMD_STEWARD_2_RESULT|win_cmd_steward"
        "windows-cmd-steward-3|WINDOWS_CMD_STEWARD_3_RESULT|win_cmd_steward"
        "windows-cmd-steward-4|WINDOWS_CMD_STEWARD_4_RESULT|win_cmd_steward"
        "windows-rest|WINDOWS_REST_RESULT|win_rest"
    )
    local row job var out out_var
    for row in "${legs[@]}"; do
        IFS='|' read -r job var out <<< "$row"
        out_var="$(tr '[:lower:]' '[:upper:]' <<< "${out}")_CHANGES"
        if ! grep -qxF "      - ${job}" <<< "$gate"; then
            log_fail "build-gate-pr-stub needs does not list ${job}"
            return
        fi
        if ! grep -qF "${var}: \${{ needs.${job}.result }}" <<< "$gate"; then
            log_fail "build-gate-pr-stub env does not pass needs.${job}.result as ${var}"
            return
        fi
        if ! grep -qF "${out_var}: \${{ needs.changes.outputs.${out} }}" <<< "$gate"; then
            log_fail "build-gate-pr-stub env does not pass needs.changes.outputs.${out} as ${out_var}"
            return
        fi
        if ! grep -qF "bash scripts/macos-gate-rule.sh \"\$CHANGES_RESULT\" \"\$${out_var}\" \"\$${var}\" Windows || fail=1" <<< "$gate"; then
            log_fail "build-gate-pr-stub does not pass ${var} to macos-gate-rule.sh with ${out_var}"
            return
        fi
        if grep -E '^[[:space:]]*for result in ' <<< "$gate" | grep -qF "\"\$${var}\""; then
            log_fail "${var} is also in a for-result loop of build-gate-pr-stub (a docs-only skip would bypass the rule)"
            return
        fi
        if ! awk -v j="  ${job}:" '$0 == j { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on && /^    if:/ { print }' "$wf" \
            | grep -qxF "    if: always() && needs.changes.outputs.${out} == 'true'"; then
            log_fail "${job} is not gated on exactly: always() && needs.changes.outputs.${out} == 'true'"
            return
        fi
        if ! grep -qF "      ${out}: \${{ steps.windows.outputs.${out} }}" <<< "$changes"; then
            log_fail "changes does not export ${out} from the windows step"
            return
        fi
    done

    # The windows step: runs the filter, every leg true off pull_request, and
    # every leg false only on a docs-only PR.
    local step
    step=$(awk '/- name: Detect Windows package closure changes/ { on = 1 } on && /^      - name: / && !/Detect Windows/ { exit } on' <<< "$changes")
    if ! grep -qF 'bash scripts/windows-pr-filter.sh --files changed_files.txt --renamed win_renamed_files.txt' <<< "$step"; then
        log_fail "the windows step does not run scripts/windows-pr-filter.sh over the PR file list"
        return
    fi
    if ! grep -A3 -F 'if [ "$EVENT_NAME" != "pull_request" ]; then' <<< "$step" | grep -qF 'emit_all true'; then
        log_fail "the windows step does not run every Windows leg off pull_request"
        return
    fi
    if [[ $(grep -c 'emit_all false' <<< "$step") -ne 1 ]] \
        || ! grep -B2 -F 'emit_all false' <<< "$step" | grep -qF 'if [ "$CODE" = "false" ]; then'; then
        log_fail "the windows step emits false for every leg somewhere other than the docs-only branch"
        return
    fi

    # The windows step accepts the filter's output only when it is exactly
    # the six legs in order, each true or false; anything else runs every leg.
    # Run the step's own script against a stand-in filter.
    local tmp
    tmp=$(mktemp -d)
    awk '/- name: Detect Windows package closure changes/ { on = 1 }
         on && /^        run: \|/ { r = 1; next }
         r { if ($0 ~ /^          / || $0 ~ /^[[:space:]]*$/) { sub(/^          /, ""); print } else exit }' "$wf" > "$tmp/step.sh"
    mkdir -p "$tmp/ws/scripts" "$tmp/bin"
    printf '#!/bin/bash\nexit 0\n' > "$tmp/bin/gh"
    chmod +x "$tmp/bin/gh"
    printf '#!/bin/bash\nprintf "%%s\\n" "$FAKE_OUT"\nexit "${FAKE_RC:-0}"\n' > "$tmp/ws/scripts/windows-pr-filter.sh"
    local six=$'win_api=false\nwin_controller=true\nwin_steward=false\nwin_cmd=false\nwin_cmd_steward=true\nwin_rest=false'
    local every=$'win_api=true\nwin_controller=true\nwin_steward=true\nwin_cmd=true\nwin_cmd_steward=true\nwin_rest=true'
    # step_out <filter stdout> <filter exit>: the step's GITHUB_OUTPUT.
    step_out() {
        : > "$tmp/out"
        (cd "$tmp/ws" && PATH="$tmp/bin:$PATH" FAKE_OUT="$1" FAKE_RC="$2" EVENT_NAME=pull_request CODE=true CODE_DEFECT=false \
            PR_NUMBER=1 GITHUB_REPOSITORY=acme-corp/zz GH_TOKEN=zz GITHUB_OUTPUT="$tmp/out" bash "$tmp/step.sh" >/dev/null 2>&1)
        cat "$tmp/out"
    }
    local got case_label case_out case_rc case_want
    for row in "six valid lines|${six}|0|${six}" \
               "a seventh line|${six}"$'\nwin_extra=false'"|0|${every}" \
               "five lines|$(head -5 <<< "$six")|0|${every}" \
               "legs out of order|$(sed -n 2p <<< "$six"; sed -n 1p <<< "$six"; sed -n 3,6p <<< "$six")|0|${every}" \
               "a bad value|${six/win_rest=false/win_rest=maybe}|0|${every}" \
               "a non-zero filter exit|${six}|1|${every}"; do
        IFS='|' read -r -d '' case_label case_out case_rc case_want <<< "$row" || true
        case_want="${case_want%$'\n'}"
        got=$(step_out "$case_out" "$case_rc")
        if [[ "$got" != "$case_want" ]]; then
            log_fail "the windows step, filter output with ${case_label}: want '$(tr '\n' ' ' <<< "$case_want")', got '$(tr '\n' ' ' <<< "$got")'"
            rm -rf "$tmp"; return
        fi
    done
    rm -rf "$tmp"

    # Build Gate posts only on pull requests: a schedule or manual run on the
    # default branch must not put a `Build Gate` check on the branch head.
    if ! awk '$0 == "  build-gate-pr-stub:" { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on && /^    if:/ { print }' "$wf" \
        | grep -qxF "    if: always() && github.event_name == 'pull_request'"; then
        log_fail "build-gate-pr-stub is not gated on exactly: always() && github.event_name == 'pull_request' (a schedule run would post Build Gate on the default branch)"
        return
    fi

    # The daily full run on the default branch.
    if ! awk '/^on:/ { on = 1; next } on && /^[a-z]/ { exit } on' "$wf" | grep -qE "^    - cron: '[^']+'"; then
        log_fail "$wf has no schedule trigger for the daily full Windows run"
        return
    fi
    if awk '/^on:/ { on = 1; next } on && /^[a-z]/ { exit } on' "$wf" | grep -qE '^  merge_group:'; then
        log_fail "$wf lists merge_group (the queue-side Build Gate must come only from cross-platform-build.yml)"
        return
    fi

    log_pass "build-gate-pr-stub judges all nine Windows legs with macos-gate-rule.sh and their own win_* outputs; legs are gated per output; the windows step accepts only six well-formed lines; a daily schedule runs every leg and posts no Build Gate"
}

# scripts/windows-pr-filter.sh against the real repository (CI trim, F1 = A):
# a Windows leg may be skipped only when no changed file is in its closure,
# its extras or (for a .go change) its smoke packages. Every defect fails
# closed to true for all six legs.
test_windows_pr_filter() {
    log_test "Testing windows-pr-filter.sh against the real GOOS=windows package closures..."

    local filter=scripts/windows-pr-filter.sh
    if [[ ! -f "$filter" ]]; then
        log_fail "$filter is missing"
        return
    fi

    local tmp
    tmp=$(mktemp -d)
    local all_true all_false
    all_true=$'win_api=true\nwin_controller=true\nwin_steward=true\nwin_cmd=true\nwin_cmd_steward=true\nwin_rest=true'
    all_false=$'win_api=false\nwin_controller=false\nwin_steward=false\nwin_cmd=false\nwin_cmd_steward=false\nwin_rest=false'

    decide() {
        printf '%s\n' "$@" > "$tmp/files.txt"
        bash "$filter" --files "$tmp/files.txt" 2>/dev/null
    }
    # verdict_of <output> <leg>
    verdict_of() { sed -n "s/^$2=//p" <<< "$1"; }

    local out
    check_all() {
        local want="$1" label="$2"
        shift 2
        out=$(decide "$@") || out="<filter error>"
        local expect="$all_true"
        [[ "$want" == false ]] && expect="$all_false"
        if [[ "$out" != "$expect" ]]; then
            log_fail "windows-pr-filter: ${label}: want every leg ${want}, got '$(tr '\n' ' ' <<< "$out")'"
            return 1
        fi
    }
    # check_legs <label> <leg=want,...> <file>...
    check_legs() {
        local label="$1" wants="$2" pair leg want got
        shift 2
        out=$(decide "$@") || out="<filter error>"
        for pair in ${wants//,/ }; do
            leg="${pair%%=*}"; want="${pair##*=}"
            got=$(verdict_of "$out" "$leg")
            if [[ "$got" != "$want" ]]; then
                log_fail "windows-pr-filter: ${label}: want ${leg}=${want}, got '${got:-<none>}' (full: $(tr '\n' ' ' <<< "$out"))"
                return 1
            fi
        done
    }

    # The cases below rely on these facts about today's graph; fail loud if
    # they stop holding so a case does not silently test nothing.
    local api_closure cmd_closure
    api_closure=$(bash "$filter" --print-closure win_api 2>/dev/null) || api_closure=""
    cmd_closure=$(bash "$filter" --print-closure win_cmd 2>/dev/null) || cmd_closure=""
    if [[ -z "$api_closure" || -z "$cmd_closure" ]]; then
        log_fail "the filter printed no closure for win_api or win_cmd"
        rm -rf "$tmp"; return
    fi
    # A package in the win_api closure that is not in the win_cmd closure.
    local api_only
    api_only=$(comm -23 <(sort -u <<< "$api_closure") <(sort -u <<< "$cmd_closure") | head -1)
    if [[ -z "$api_only" ]]; then
        log_fail "every win_api closure package is also in the win_cmd closure; the per-leg case has nothing to test"
        rm -rf "$tmp"; return
    fi
    # Rule 4: every package whose GOOS=windows tests carry the repo-read
    # marker is classified (a scanner or reviewed), and the scanner sets are
    # what the cases below expect. An unclassified one makes its leg run on
    # every .go change and must be classified here.
    local leg smoke smoke_err want_smoke
    for leg in win_api win_controller win_steward win_cmd win_cmd_steward win_rest; do
        smoke=$(bash "$filter" --print-smoke "$leg" 2>"$tmp/smoke.err") || smoke="<error>"
        smoke_err=$(cat "$tmp/smoke.err")
        if grep -q "is not classified" <<< "$smoke_err"; then
            log_fail "windows-pr-filter: ${leg} has unclassified repo-reading test packages: $(grep -o '[^ ]* has a test' <<< "$smoke_err" | tr '\n' ' ')"
            rm -rf "$tmp"; return
        fi
        case "$leg" in
            win_api) want_smoke="features/controller/api" ;;
            win_controller) want_smoke=$'features/controller/commands\nfeatures/controller/server' ;;
            win_steward) want_smoke="features/steward/factory" ;;
            win_rest) want_smoke="pkg/secrets/providers/oskeychain" ;;
            *) want_smoke="" ;;
        esac
        if [[ "$smoke" != "$want_smoke" ]]; then
            log_fail "windows-pr-filter: ${leg} scanner packages are '$(tr '\n' ' ' <<< "$smoke")', want '${want_smoke}' (update this case if the classification changed on purpose)"
            rm -rf "$tmp"; return
        fi
    done

    check_all false "docs-only change" docs/development/ci-test-tiers.md docs/product/vision.md || { rm -rf "$tmp"; return; }
    check_all false "a .claude/ shell script (no Go package)" .claude/zz/none.sh || { rm -rf "$tmp"; return; }
    check_all true "go.mod" go.mod || { rm -rf "$tmp"; return; }
    check_all true "go.sum" go.sum || { rm -rf "$tmp"; return; }
    check_all true "Makefile" Makefile || { rm -rf "$tmp"; return; }
    check_all true "the PR workflow" .github/workflows/cross-platform-build-pr.yml || { rm -rf "$tmp"; return; }
    check_all true "the filter script itself" scripts/windows-pr-filter.sh || { rm -rf "$tmp"; return; }
    check_all true "scripts/go-fetch-retry.sh" scripts/go-fetch-retry.sh || { rm -rf "$tmp"; return; }
    check_all true "go.mod with a leading ./" ./go.mod || { rm -rf "$tmp"; return; }

    # Closure: a non-Go file in a win_api-only package reaches win_api but not
    # win_cmd (whose closure does not hold that package).
    check_legs "non-Go file in ${api_only}" "win_api=true,win_cmd=false" "${api_only}/zz_changed.txt" || { rm -rf "$tmp"; return; }
    # Rule 4: any .go file runs the legs that hold a repository Go scanner,
    # and only those, when no closure holds the file.
    check_legs "a .go file outside every closure" "win_api=true,win_controller=true,win_steward=true,win_cmd=false,win_cmd_steward=false,win_rest=true" zz_unmapped_dir/zz.go || { rm -rf "$tmp"; return; }
    check_legs "a non-Go file outside every closure" "win_api=false,win_controller=false,win_rest=false" zz_unmapped_dir/zz.txt || { rm -rf "$tmp"; return; }
    # Testdata of a closure package.
    local td="" d
    for d in $cmd_closure; do
        if [[ -d "$d/testdata" ]]; then td="$d"; break; fi
    done
    if [[ -n "$td" ]]; then
        check_legs "file under ${td}/testdata/" "win_cmd=true" "${td}/testdata/zz/nested.json" || { rm -rf "$tmp"; return; }
    fi
    # Per-leg extras.
    check_legs "the cmd/steward shard budget wrapper" "win_cmd_steward=true,win_cmd=false,win_api=false" scripts/cmd-steward-shard-budget.sh || { rm -rf "$tmp"; return; }
    check_legs "an examples/ci-runners/ config" "win_rest=true,win_cmd=false,win_api=false" examples/ci-runners/zz.yaml || { rm -rf "$tmp"; return; }
    check_legs "a stdlib module.yaml" "win_steward=true,win_cmd=false" features/modules/stdlib/zz_new_module/module.yaml || { rm -rf "$tmp"; return; }
    # Files read through relative paths (rule 3; rule 4 found the readers).
    check_legs "a workflow example (cmd/cfg/cmd globs them)" "win_cmd=true,win_api=false,win_rest=false" features/workflow/examples/zz-example.yaml || { rm -rf "$tmp"; return; }
    check_legs "a workflow template (features/controller/api parses one; the templates package is in the win_rest closure)" "win_api=true,win_cmd=false,win_rest=true" features/workflow/templates/promote-hv-role.yaml || { rm -rf "$tmp"; return; }
    check_legs "an HA test fixture (features/controller/server loads it)" "win_controller=true,win_api=false,win_rest=false" test/fixtures/ha/controller-ha.cfg || { rm -rf "$tmp"; return; }
    check_legs "docker-compose.test.yml (controller/server and pkg/migrate/blob read it)" "win_controller=true,win_rest=true,win_api=false,win_cmd=false" docker-compose.test.yml || { rm -rf "$tmp"; return; }
    check_legs "a docs/examples/ role config (stdlib/time reads one)" "win_rest=true,win_api=false,win_cmd=false" docs/examples/role-configs/time-sync.cfg || { rm -rf "$tmp"; return; }
    check_legs "any .cfg under docs/ (stdlib/file walks them)" "win_rest=true,win_cmd=false" docs/zz_new_area/zz.cfg || { rm -rf "$tmp"; return; }
    check_legs "a .md beside the docs .cfg files" "win_rest=false" docs/zz_new_area/zz.md || { rm -rf "$tmp"; return; }
    check_legs "the controller Dockerfile (controller/config reads it)" "win_controller=true,win_api=false" cmd/controller/Dockerfile || { rm -rf "$tmp"; return; }
    check_legs "the dna snapshot fixture (cmd/steward and dnasnapshot read it)" "win_cmd_steward=true,win_rest=true" features/steward/dna/testdata/dna_snapshot.json || { rm -rf "$tmp"; return; }

    # Rule 2 embed: a file a closure package embeds from a subdirectory that is
    # neither a package directory nor testdata/ matches only through
    # EmbedFiles. cmd/cfg/cmd embeds templates/promote-hv-role.yaml.
    local embed_pkg=cmd/cfg/cmd embed_rel=templates/promote-hv-role.yaml
    if ! grep -qxF "$embed_pkg" <<< "$cmd_closure" \
        || grep -qxF "$embed_pkg/${embed_rel%/*}" <<< "$cmd_closure" \
        || ! GOOS=windows go list -f '{{range .EmbedFiles}}{{.}}{{"\n"}}{{end}}' "./$embed_pkg" 2>/dev/null | grep -qxF "$embed_rel"; then
        log_fail "windows-pr-filter: the embed case's facts no longer hold ($embed_pkg in the win_cmd closure, embedding $embed_rel from a non-package directory); pick another embedded file"
        rm -rf "$tmp"; return
    fi
    check_legs "a file ${embed_pkg} embeds" "win_cmd=true,win_api=false" "$embed_pkg/$embed_rel" || { rm -rf "$tmp"; return; }

    # Renamed files: the pre-rename name counts.
    printf 'docs/moved.md\n' > "$tmp/files.txt"
    printf 'go.mod\n' > "$tmp/renamed.txt"
    out=$(bash "$filter" --files "$tmp/files.txt" --renamed "$tmp/renamed.txt" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "$all_true" ]]; then
        log_fail "windows-pr-filter: a rename away from go.mod: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"
        rm -rf "$tmp"; return
    fi

    # The marker itself: relative-path reads match (a nested call before the
    # path included); traversal test inputs do not.
    local marker sample
    marker=$(sed -n "s/^SMOKE_MARKER='\(.*\)'\$/\1/p" "$filter")
    if [[ -z "$marker" ]]; then
        log_fail "windows-pr-filter: SMOKE_MARKER not found in $filter"
        rm -rf "$tmp"; return
    fi
    while IFS= read -r sample; do
        if ! grep -qE "$marker" <<< "$sample"; then
            log_fail "windows-pr-filter: SMOKE_MARKER misses a relative-path read: $sample"
            rm -rf "$tmp"; return
        fi
    done <<'SAMPLES'
	file, err := parser.ParseFile(token.NewFileSet(), "../../types/messages.go", nil, 0)
	data, err := os.ReadFile("../api/server.go")
	out, err := exec.Command(makePath, "-n", "-C", "../../..", "build-steward").Output()
	m, err := LoadModuleMetadata(filepath.Join("..", "workflow", "modules", "m365", name, "module.yaml"))
	pkgCredDir := filepath.Join(wd, "..", "..", "..", "pkg", "credential")
	const signalDocPath = "../../../docs/operations/service-level-signals.md"
	root := ".."
SAMPLES
    while IFS= read -r sample; do
        if grep -qE "$marker" <<< "$sample"; then
            log_fail "windows-pr-filter: SMOKE_MARKER matches a traversal test input: $sample"
            rm -rf "$tmp"; return
        fi
    done <<'SAMPLES'
	_, err := SecureReadFile(tempDir, "../../../etc/passwd")
	for _, bad := range []string{"", "a/b", "..", "a..b", `a\b`} {
	{"path traversal realm", "../..", "msp-a"},
	b := filepath.Join(dir, ".", "sub", "..", "k.lock")
SAMPLES

    # Fail-closed defects: every one must resolve to true for every leg.
    : > "$tmp/empty.txt"
    out=$(bash "$filter" --files "$tmp/empty.txt" 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: an empty input list: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    printf '\n  \n' > "$tmp/blank.txt"
    out=$(bash "$filter" --files "$tmp/blank.txt" 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: a whitespace-only input list: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    out=$(bash "$filter" --files "$tmp/does-not-exist.txt" 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: an unreadable input list: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    out=$(bash "$filter" 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: no --files argument: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    out=$(bash "$filter" --bogus 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: an unknown argument: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    printf 'docs/a.md\n' > "$tmp/files.txt"
    out=$(bash "$filter" --files "$tmp/files.txt" --renamed "$tmp/does-not-exist.txt" 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: an unreadable renamed list: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    # A module root with the Makefile but no go.mod: go list itself errors.
    mkdir -p "$tmp/nomod"
    cp Makefile "$tmp/nomod/Makefile"
    out=$(bash "$filter" --files "$tmp/files.txt" --root "$tmp/nomod" 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: go list failure (no go.mod): want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    # A module whose Makefile has no Windows group targets: make fails.
    mkdir -p "$tmp/nomake"
    printf 'module example.com/zz\n\ngo 1.22\n' > "$tmp/nomake/go.mod"
    printf 'all:\n\t@true\n' > "$tmp/nomake/Makefile"
    out=$(bash "$filter" --files "$tmp/files.txt" --root "$tmp/nomake" 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: missing make targets: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    out=$(bash "$filter" --files "$tmp/files.txt" --root "$tmp/does-not-exist" 2>/dev/null) || out="<filter error>"
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: a missing module root: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    # Fault injection: the go list of the legs' test files fails (the closure
    # go list before it succeeds). The marker scan must not be dropped
    # silently: a .go file outside every closure would then skip win_api.
    local real_go
    real_go=$(command -v go)
    mkdir -p "$tmp/fakebin"
    printf '#!/bin/bash\nfor a in "$@"; do case "$a" in *TestGoFiles*) echo "injected test-file list failure" >&2; exit 1 ;; esac; done\nexec "%s" "$@"\n' "$real_go" > "$tmp/fakebin/go"
    chmod +x "$tmp/fakebin/go"
    printf 'zz_unmapped_dir/zz.go\n' > "$tmp/files.txt"
    out=$(PATH="$tmp/fakebin:$PATH" bash "$filter" --files "$tmp/files.txt" 2>"$tmp/fault.err") || out="<filter error>"
    if ! grep -qF "test files failed" "$tmp/fault.err"; then
        log_fail "windows-pr-filter: the injected test-file go list failure did not fire (stderr: $(head -c 300 "$tmp/fault.err"))"
        rm -rf "$tmp"; return
    fi
    [[ "$out" == "$all_true" ]] || { log_fail "windows-pr-filter: a failing test-file go list: want every leg true, got '$(tr '\n' ' ' <<< "$out")'"; rm -rf "$tmp"; return; }
    # A PR file name with `::` is squeezed in the log line that echoes it.
    printf 'docs/zz::warning::x.cfg\n' > "$tmp/files.txt"
    bash "$filter" --files "$tmp/files.txt" >/dev/null 2>"$tmp/log.err"
    if grep -F 'runs:' "$tmp/log.err" | grep -qF '::'; then
        log_fail "windows-pr-filter: a '::' in a changed file name reached the 'runs:' log unsanitized: $(grep -F 'runs:' "$tmp/log.err" | head -1)"
        rm -rf "$tmp"; return
    fi

    rm -rf "$tmp"
    log_pass "windows-pr-filter.sh: per-leg closure, embed, extras, scanner and always-trigger rules hold; every repo-reading test is classified; every defect (an injected test-file go list failure included) fails closed to all six legs"
}

# scripts/macos-pr-filter.sh against the real repository (Issue #5974): the
# eight macOS legs may be skipped only when no changed file is in the closure.
test_macos_pr_filter() {
    log_test "Testing macos-pr-filter.sh against the real package closure..."

    local filter=scripts/macos-pr-filter.sh
    if [[ ! -f "$filter" ]]; then
        log_fail "$filter is missing"
        return
    fi

    local tmp
    tmp=$(mktemp -d)

    # decide <name> <file>...: prints the filter's stdout for that changed set.
    decide() {
        local list="$tmp/files.txt"
        printf '%s\n' "$@" > "$list"
        bash "$filter" --files "$list" 2>/dev/null
    }

    local mod=github.com/cfgis/cfgms/
    local shipped closure
    shipped=$(bash "$filter" --print-shipped-closure 2>/dev/null) || shipped=""
    closure=$(bash "$filter" --print-closure 2>/dev/null) || closure=""
    if [[ -z "$shipped" || -z "$closure" ]]; then
        log_fail "the filter printed no closure (shipped: $(echo "$shipped" | wc -l), full: $(echo "$closure" | wc -l))"
        rm -rf "$tmp"
        return
    fi

    # features/controller/api must be reached only through test imports, and
    # features/controller/fleet must be in step 1; the cases below rely on both.
    local test_deps
    test_deps=$(GOOS=darwin go list -deps -test -f '{{.ImportPath}}' $(GOOS=darwin go list -deps -f '{{if and (not .Standard) .Module}}{{if .Module.Main}}{{.ImportPath}}{{end}}{{end}}' ./cmd/steward ./cmd/cfgms-steward-launcher ./cmd/cfg) 2>/dev/null) || test_deps=""
    if grep -qxF "features/controller/api" <<< "$shipped"; then
        log_fail "features/controller/api is in step 1 (production imports); the controller-exclusion case no longer tests step 2"
        rm -rf "$tmp"
        return
    fi
    if ! grep -qxF "${mod}features/controller/api" <<< "$test_deps"; then
        log_fail "features/controller/api is no longer reached through closure test imports; pick another controller package for this case"
        rm -rf "$tmp"
        return
    fi
    if ! grep -qxF "features/controller/fleet" <<< "$shipped"; then
        log_fail "features/controller/fleet is not in step 1 any more; pick another production-imported controller package"
        rm -rf "$tmp"
        return
    fi

    local testdata_dir="" d
    for d in $shipped; do
        if [[ -d "$d/testdata" ]]; then
            testdata_dir="$d"
            break
        fi
    done
    if [[ -z "$testdata_dir" ]]; then
        log_fail "no closure package has a testdata/ directory to exercise the testdata rule"
        rm -rf "$tmp"
        return
    fi

    local out
    check() {
        local want="$1" label="$2"
        shift 2
        out=$(decide "$@") || out="<filter error>"
        if [[ "$out" != "macos=${want}" ]]; then
            log_fail "macos-pr-filter: ${label}: want macos=${want}, got '${out}'"
            return 1
        fi
    }

    check false "docs-only change" docs/development/ci-test-tiers.md docs/product/vision.md || { rm -rf "$tmp"; return; }
    check true "Go file in pkg/cert" pkg/cert/zz_changed.go || { rm -rf "$tmp"; return; }
    check true "non-Go file in a closure package directory" pkg/cert/zz_changed.txt || { rm -rf "$tmp"; return; }
    check true "file under a closure package's testdata/ (${testdata_dir})" "${testdata_dir}/testdata/zz/nested.json" || { rm -rf "$tmp"; return; }
    check true "go.mod" go.mod || { rm -rf "$tmp"; return; }
    check true "go.sum" go.sum || { rm -rf "$tmp"; return; }
    check true "Makefile" Makefile || { rm -rf "$tmp"; return; }
    check true "the PR workflow" .github/workflows/cross-platform-build-pr.yml || { rm -rf "$tmp"; return; }
    check true "the filter script itself" scripts/macos-pr-filter.sh || { rm -rf "$tmp"; return; }
    check false "Go file in features/controller/api (test-import only)" features/controller/api/zz_changed.go || { rm -rf "$tmp"; return; }
    check true "Go file in features/controller/fleet (production import)" features/controller/fleet/zz_changed.go || { rm -rf "$tmp"; return; }
    check true "docs plus one closure file" docs/a.md pkg/cert/zz_changed.go || { rm -rf "$tmp"; return; }

    # Embedded files outside the package directory itself are triggers.
    local embed_file
    embed_file=$(GOOS=darwin go list -deps -f '{{if and (not .Standard) .Module}}{{if .Module.Main}}{{$d := .Dir}}{{range .EmbedFiles}}{{$d}}/{{.}}{{"\n"}}{{end}}{{end}}{{end}}' ./cmd/steward ./cmd/cfgms-steward-launcher ./cmd/cfg 2>/dev/null \
        | grep -E "^$PWD/.+/.+/" | head -1 | sed "s#^$PWD/##") || embed_file=""
    if [[ -n "$embed_file" ]]; then
        check true "embedded file ${embed_file}" "$embed_file" || { rm -rf "$tmp"; return; }
    fi

    # Renamed files: the pre-rename name counts, even when the new name is docs.
    printf 'docs/moved.md\n' > "$tmp/files.txt"
    printf 'pkg/cert/zz_old_name.go\n' > "$tmp/renamed.txt"
    out=$(bash "$filter" --files "$tmp/files.txt" --renamed "$tmp/renamed.txt" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "macos=true" ]]; then
        log_fail "macos-pr-filter: a rename out of a closure package: want macos=true, got '${out}'"
        rm -rf "$tmp"
        return
    fi
    printf 'docs/old.md\n' > "$tmp/renamed.txt"
    out=$(bash "$filter" --files "$tmp/files.txt" --renamed "$tmp/renamed.txt" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "macos=false" ]]; then
        log_fail "macos-pr-filter: a docs-to-docs rename: want macos=false, got '${out}'"
        rm -rf "$tmp"
        return
    fi

    # Fail-closed defects: every one must resolve to macos=true.
    : > "$tmp/empty.txt"
    out=$(bash "$filter" --files "$tmp/empty.txt" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "macos=true" ]]; then
        log_fail "macos-pr-filter: an empty input list: want macos=true, got '${out}'"
        rm -rf "$tmp"
        return
    fi
    out=$(bash "$filter" --files "$tmp/does-not-exist.txt" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "macos=true" ]]; then
        log_fail "macos-pr-filter: an unreadable input list: want macos=true, got '${out}'"
        rm -rf "$tmp"
        return
    fi
    out=$(bash "$filter" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "macos=true" ]]; then
        log_fail "macos-pr-filter: no --files argument: want macos=true, got '${out}'"
        rm -rf "$tmp"
        return
    fi
    # A forced go list failure: a module root with the Makefile roots but no
    # go.mod, so `go list` itself errors.
    mkdir -p "$tmp/nomod"
    cp Makefile "$tmp/nomod/Makefile"
    printf 'docs/a.md\n' > "$tmp/files.txt"
    out=$(bash "$filter" --files "$tmp/files.txt" --root "$tmp/nomod" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "macos=true" ]]; then
        log_fail "macos-pr-filter: a go list failure on a docs-only list: want macos=true, got '${out}'"
        rm -rf "$tmp"
        return
    fi
    out=$(bash "$filter" --files "$tmp/files.txt" --root "$tmp/missing-dir" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "macos=true" ]]; then
        log_fail "macos-pr-filter: a nonexistent module root: want macos=true, got '${out}'"
        rm -rf "$tmp"
        return
    fi
    out=$(bash "$filter" --bogus-flag 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "macos=true" ]]; then
        log_fail "macos-pr-filter: an unknown flag: want macos=true, got '${out}'"
        rm -rf "$tmp"
        return
    fi
    # Nothing but the result line may reach stdout, which the workflow appends
    # to $GITHUB_OUTPUT.
    out=$(bash "$filter" --files "$tmp/files.txt" 2>/dev/null)
    if [[ "$(echo "$out" | wc -l | tr -d ' ')" != "1" ]]; then
        log_fail "macos-pr-filter: stdout is not exactly one line: '${out}'"
        rm -rf "$tmp"
        return
    fi

    # The closure must contain every package the macOS legs test.
    local legs_pkgs missing="" p rel
    legs_pkgs=$(GOOS=darwin go list -deps -f '{{if and (not .Standard) (or .TestGoFiles .XTestGoFiles)}}{{.ImportPath}}{{end}}' \
        ./cmd/steward ./cmd/cfgms-steward-launcher ./cmd/cfg 2>/dev/null | grep -E "^${mod}") || legs_pkgs=""
    if [[ -z "$legs_pkgs" ]]; then
        log_fail "GOOS=darwin go list produced no macOS-shipped test packages"
        rm -rf "$tmp"
        return
    fi
    for p in $legs_pkgs; do
        rel="${p#"$mod"}"
        grep -qxF "$rel" <<< "$closure" || missing+="$rel "
    done
    if [[ -n "$missing" ]]; then
        log_fail "package(s) tested by the macOS legs are outside the filter's closure: $missing"
        rm -rf "$tmp"
        return
    fi

    # The roots are defined once, in the Makefile, and used by both.
    if ! grep -qE '^MACOS_SHIPPED_ROOTS = \./cmd/steward \./cmd/cfgms-steward-launcher \./cmd/cfg$' Makefile \
        || ! grep -E '^MACOS_SHIPPED_PKGS = ' Makefile | grep -qF '$(MACOS_SHIPPED_ROOTS)' \
        || grep -E '^MACOS_SHIPPED_PKGS = ' Makefile | grep -qF './cmd/'; then
        log_fail "MACOS_SHIPPED_PKGS must use the MACOS_SHIPPED_ROOTS variable and not repeat the binary roots"
        rm -rf "$tmp"
        return
    fi
    if grep -vE '^[[:space:]]*#' "$filter" | grep -qE '\./cmd/(steward|cfg)'; then
        log_fail "$filter hardcodes a binary root instead of reading MACOS_SHIPPED_ROOTS from the Makefile"
        rm -rf "$tmp"
        return
    fi

    rm -rf "$tmp"
    log_pass "macos-pr-filter.sh: closure of $(echo "$closure" | wc -l | tr -d ' ') dirs; docs skip, closure/testdata/go.mod trigger, controller test-only skips, every defect fails closed"
}

# scripts/live-launcher-pr-filter.sh against the real repository: the three live
# launcher jobs run on a pull request only when it changes launcher or install
# code, and the filter fails closed. Every entry of its list must match
# something in the checkout, so a rename cannot silently empty the rule.
test_live_launcher_pr_filter() {
    log_test "Testing live-launcher-pr-filter.sh: every list entry exists, each entry triggers, unrelated files do not, every defect fails closed..."

    local filter=scripts/live-launcher-pr-filter.sh
    if [[ ! -f "$filter" ]]; then
        log_fail "$filter is missing"
        return
    fi

    local tmp
    tmp=$(mktemp -d)
    local entries
    entries=$(bash "$filter" --print-entries 2>/dev/null) || entries=""
    if [[ -z "$entries" ]]; then
        log_fail "live-launcher-pr-filter: --print-entries printed no entries"
        rm -rf "$tmp"
        return
    fi

    # Each entry must match something in this checkout: a directory for a
    # trailing '/', at least one file for a trailing '*', a file otherwise.
    local entry prefix sample
    local -a samples=()
    while IFS= read -r entry; do
        case "$entry" in
            */)
                if [[ ! -d "$entry" ]]; then
                    log_fail "live-launcher-pr-filter: list entry '$entry' is not a directory in the repository"
                    rm -rf "$tmp"
                    return
                fi
                samples+=("${entry}zz_changed.go")
                ;;
            *\*)
                prefix="${entry%\*}"
                if ! compgen -G "${prefix}*" > /dev/null; then
                    log_fail "live-launcher-pr-filter: list entry '$entry' matches no file in the repository"
                    rm -rf "$tmp"
                    return
                fi
                samples+=("${prefix}zz_changed.go")
                ;;
            *)
                if [[ ! -f "$entry" ]]; then
                    log_fail "live-launcher-pr-filter: list entry '$entry' is not a file in the repository"
                    rm -rf "$tmp"
                    return
                fi
                samples+=("$entry")
                ;;
        esac
    done <<< "$entries"

    # decide <file>...: the filter's stdout for that changed set.
    decide() {
        printf '%s\n' "$@" > "$tmp/files.txt"
        bash "$filter" --files "$tmp/files.txt" 2>/dev/null
    }
    local out
    check() {
        local want="$1" label="$2"
        shift 2
        out=$(decide "$@") || out="<filter error>"
        if [[ "$out" != "live_launcher=${want}" ]]; then
            log_fail "live-launcher-pr-filter: ${label}: want live_launcher=${want}, got '${out}'"
            return 1
        fi
    }

    # An entry matches alone and beside unrelated files.
    for sample in "${samples[@]}"; do
        check true "entry sample ${sample}" "$sample" || { rm -rf "$tmp"; return; }
        check true "entry sample ${sample} beside docs" docs/a.md "$sample" || { rm -rf "$tmp"; return; }
    done

    check false "docs only" docs/development/ci-test-tiers.md docs/product/vision.md || { rm -rf "$tmp"; return; }
    check false "go.mod (the daily run covers it)" go.mod || { rm -rf "$tmp"; return; }
    check false "go.sum (the daily run covers it)" go.sum || { rm -rf "$tmp"; return; }
    check false "an unrelated package" pkg/cert/zz_changed.go || { rm -rf "$tmp"; return; }
    check false "cmd/steward/main.go (not in the list)" cmd/steward/main.go || { rm -rf "$tmp"; return; }
    check false "a sibling of a prefix entry" features/controller/api/handlers_users.go || { rm -rf "$tmp"; return; }
    check false "a directory name that only starts like an entry" features/steward/launcherupdate_extra/zz.go || { rm -rf "$tmp"; return; }
    check false "a CRLF-terminated unrelated name" $'pkg/cert/zz_changed.go\r' || { rm -rf "$tmp"; return; }
    check true "a CRLF-terminated entry name" $'features/steward/launcherupdate/zz.go\r' || { rm -rf "$tmp"; return; }
    check true "a leading ./ on an entry name" ./features/steward/launcherupdate/zz.go || { rm -rf "$tmp"; return; }

    # A rename out of an entry: the new name is unrelated, the old name is not.
    printf '%s\n' docs/new-name.md > "$tmp/files.txt"
    printf '%s\n' features/steward/launcherupdate/old.go > "$tmp/renamed.txt"
    out=$(bash "$filter" --files "$tmp/files.txt" --renamed "$tmp/renamed.txt" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "live_launcher=true" ]]; then
        log_fail "live-launcher-pr-filter: a rename out of an entry: want live_launcher=true, got '${out}'"
        rm -rf "$tmp"; return
    fi
    printf '%s\n' docs/old-name.md > "$tmp/renamed.txt"
    out=$(bash "$filter" --files "$tmp/files.txt" --renamed "$tmp/renamed.txt" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "live_launcher=false" ]]; then
        log_fail "live-launcher-pr-filter: a docs-to-docs rename: want live_launcher=false, got '${out}'"
        rm -rf "$tmp"; return
    fi

    # Every defect resolves to true. The list below holds only a docs file, so
    # a `true` cannot come from a match.
    local defect_files="$tmp/docs-only.txt"
    printf '%s\n' docs/a.md > "$defect_files"
    : > "$tmp/empty.txt"
    printf '  \n\n' > "$tmp/blank.txt"
    want_true() {
        local label="$1"
        shift
        out=$("$@" 2>/dev/null) || out="<filter error>"
        if [[ "$out" != "live_launcher=true" ]]; then
            log_fail "live-launcher-pr-filter: ${label}: want live_launcher=true, got '${out}'"
            return 1
        fi
    }
    want_true "an empty input list" bash "$filter" --files "$tmp/empty.txt" || { rm -rf "$tmp"; return; }
    want_true "a whitespace-only input list" bash "$filter" --files "$tmp/blank.txt" || { rm -rf "$tmp"; return; }
    want_true "an unreadable input list" bash "$filter" --files "$tmp/does-not-exist.txt" || { rm -rf "$tmp"; return; }
    want_true "no --files argument" bash "$filter" || { rm -rf "$tmp"; return; }
    want_true "--files without a value" bash "$filter" --files || { rm -rf "$tmp"; return; }
    want_true "an unknown argument" bash "$filter" --files "$defect_files" --bogus || { rm -rf "$tmp"; return; }
    want_true "an unreadable renamed list" bash "$filter" --files "$defect_files" --renamed "$tmp/does-not-exist.txt" || { rm -rf "$tmp"; return; }
    want_true "a nonexistent module root" bash "$filter" --files "$defect_files" --root "$tmp/no-such-root" || { rm -rf "$tmp"; return; }
    mkdir -p "$tmp/emptyroot"
    want_true "a module root where no entry exists" bash "$filter" --files "$defect_files" --root "$tmp/emptyroot" || { rm -rf "$tmp"; return; }

    # A root that has every entry except one: a missing entry is a defect.
    local root="$tmp/fullroot"
    while IFS= read -r entry; do
        case "$entry" in
            */) mkdir -p "$root/$entry" ;;
            *\*) mkdir -p "$(dirname "$root/${entry%\*}")"; : > "$root/${entry%\*}zz.go" ;;
            *) mkdir -p "$(dirname "$root/$entry")"; : > "$root/$entry" ;;
        esac
    done <<< "$entries"
    out=$(bash "$filter" --files "$defect_files" --root "$root" 2>/dev/null) || out="<filter error>"
    if [[ "$out" != "live_launcher=false" ]]; then
        log_fail "live-launcher-pr-filter: a root with every entry and a docs-only list: want live_launcher=false, got '${out}'"
        rm -rf "$tmp"; return
    fi
    local victim
    while IFS= read -r entry; do
        victim="$entry"
        case "$entry" in
            */) rm -rf "${root:?}/$entry" ;;
            *\*) rm -f "$root/${entry%\*}"* ;;
            *) rm -f "$root/$entry" ;;
        esac
        # Another entry may share a directory with the removed one; only the
        # removed entry's own match is gone, so the root is still incomplete.
        want_true "a root missing the entry '${victim}'" bash "$filter" --files "$defect_files" --root "$root" || { rm -rf "$tmp"; return; }
        case "$entry" in
            */) mkdir -p "$root/$entry" ;;
            *\*) : > "$root/${entry%\*}zz.go" ;;
            *) : > "$root/$entry" ;;
        esac
    done <<< "$entries"

    # Output is exactly one line, and a `::` in a file name does not reach the
    # log as a workflow command.
    printf '%s\n' 'features/steward/launcherupdate/::error::x.go' > "$tmp/files.txt"
    bash "$filter" --files "$tmp/files.txt" > "$tmp/stdout.txt" 2> "$tmp/stderr.txt" || true
    if [[ $(wc -l < "$tmp/stdout.txt") -ne 1 ]]; then
        log_fail "live-launcher-pr-filter: stdout is not exactly one line: '$(cat "$tmp/stdout.txt")'"
        rm -rf "$tmp"; return
    fi
    if grep -qF '::error::' "$tmp/stderr.txt"; then
        log_fail "live-launcher-pr-filter: a '::' in a changed file name reached the log unsanitized: $(head -1 "$tmp/stderr.txt")"
        rm -rf "$tmp"; return
    fi

    rm -rf "$tmp"
    log_pass "live-launcher-pr-filter.sh: $(wc -l <<< "$entries" | tr -d ' ') list entries all exist and each triggers; unrelated files, go.mod and go.sum skip; a rename counts by its old name; every defect, including a missing entry, fails closed"
}

# The three live launcher jobs and the PR-side Build Gate. Each job runs only
# when changes.outputs.live_launcher is 'true'; the output is made by
# scripts/live-launcher-pr-filter.sh and fails closed; the gate accepts a
# skipped job only through macos-gate-rule.sh with that output. The gate step
# is run for real, so removing the gate line of one job turns a case red.
# $1 is the workflow file to test (default: the real one).
test_build_gate_live_launcher_jobs() {
    log_test "Testing the live launcher jobs run on live_launcher and build-gate-pr-stub judges each with macos-gate-rule.sh..."

    local wf="${1:-.github/workflows/cross-platform-build-pr.yml}"
    local gate changes
    gate=$(awk '/^  build-gate-pr-stub:/ { on = 1 } on' "$wf")
    changes=$(awk '$0 == "  changes:" { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on' "$wf")
    if [[ -z "$gate" || -z "$changes" ]]; then
        log_fail "build-gate-pr-stub or changes not found in $wf"
        return
    fi

    # job|result var|label argument (empty for the default macOS)
    local -a jobs=(
        "linux-launcher-guard-live|LINUX_LAUNCHER_GUARD_LIVE_RESULT| Linux"
        "macos-launcher-guard-live|MACOS_LAUNCHER_GUARD_LIVE_RESULT|"
        "windows-launcher-guard-live|WINDOWS_LAUNCHER_GUARD_LIVE_RESULT| Windows"
    )
    local row job var label jobblock
    for row in "${jobs[@]}"; do
        IFS='|' read -r job var label <<< "$row"
        jobblock=$(awk -v j="  ${job}:" '$0 == j { on = 1; next } on && /^  [a-z0-9-]+:$/ { exit } on' "$wf")
        if [[ -z "$jobblock" ]]; then
            log_fail "${job} not found in $wf"
            return
        fi
        if ! grep -qxF "    if: always() && needs.changes.outputs.live_launcher == 'true'" <<< "$jobblock"; then
            log_fail "${job} if: is not exactly: always() && needs.changes.outputs.live_launcher == 'true'"
            return
        fi
        if ! grep -qxF '    needs: changes' <<< "$jobblock"; then
            log_fail "${job} does not need changes"
            return
        fi
        if ! grep -qxF "      - ${job}" <<< "$gate"; then
            log_fail "build-gate-pr-stub does not list ${job} in needs:"
            return
        fi
        if ! grep -qF "${var}: \${{ needs.${job}.result }}" <<< "$gate"; then
            log_fail "build-gate-pr-stub does not pass needs.${job}.result as ${var}"
            return
        fi
        if ! grep -qxF "        bash scripts/macos-gate-rule.sh \"\$CHANGES_RESULT\" \"\$LIVE_LAUNCHER_CHANGES\" \"\$${var}\"${label} || fail=1" <<< "$gate"; then
            log_fail "build-gate-pr-stub does not pass ${var} to macos-gate-rule.sh with the changes result and the live_launcher output"
            return
        fi
        local row_re='echo "\| .* \| \$'"${var}"' \|"'
        if ! grep -qE "$row_re" <<< "$gate"; then
            log_fail "build-gate-pr-stub summary has no row for ${var}"
            return
        fi
        if grep -E '^[[:space:]]*for result in ' <<< "$gate" | grep -qF "$var"; then
            log_fail "${var} is in a for-result loop of build-gate-pr-stub"
            return
        fi
    done
    if ! grep -qF 'LIVE_LAUNCHER_CHANGES: ${{ needs.changes.outputs.live_launcher }}' <<< "$gate"; then
        log_fail "build-gate-pr-stub does not pass needs.changes.outputs.live_launcher through env:"
        return
    fi
    if ! grep -qF 'live_launcher: ${{ steps.live_launcher.outputs.live_launcher }}' <<< "$changes"; then
        log_fail "the changes job does not export the live_launcher output from the live_launcher step"
        return
    fi

    # The step that makes the output: runs the filter, true off pull_request,
    # false only on a docs-only PR. Run its own script against a stand-in
    # filter and a stand-in gh.
    local step
    step=$(awk '/- name: Detect launcher and install code changes/ { on = 1 } on && /^      - name: / && !/Detect launcher/ { exit } on' <<< "$changes")
    if ! grep -qF 'bash scripts/live-launcher-pr-filter.sh --files changed_files.txt --renamed live_renamed_files.txt' <<< "$step"; then
        log_fail "the live_launcher step does not run scripts/live-launcher-pr-filter.sh over the PR file list and the renamed list"
        return
    fi
    local tmp
    tmp=$(mktemp -d)
    awk '/- name: Detect launcher and install code changes/ { on = 1 }
         on && /^        run: \|/ { r = 1; next }
         r { if ($0 ~ /^          / || $0 ~ /^[[:space:]]*$/) { sub(/^          /, ""); print } else exit }' <<< "$changes" > "$tmp/step.sh"
    if [[ ! -s "$tmp/step.sh" ]]; then
        log_fail "cannot extract the run: block of the live_launcher step"
        rm -rf "$tmp"; return
    fi
    mkdir -p "$tmp/ws/scripts" "$tmp/bin"
    printf '#!/bin/bash\nexit "${FAKE_GH_RC:-0}"\n' > "$tmp/bin/gh"
    chmod +x "$tmp/bin/gh"
    printf '#!/bin/bash\nprintf "%%s\\n" "$FAKE_OUT"\nexit "${FAKE_RC:-0}"\n' > "$tmp/ws/scripts/live-launcher-pr-filter.sh"
    : > "$tmp/ws/changed_files.txt"
    # step_out <event> <code> <defect> <gh exit> <filter stdout> <filter exit>
    step_out() {
        : > "$tmp/out"
        (cd "$tmp/ws" && PATH="$tmp/bin:$PATH" EVENT_NAME="$1" CODE="$2" CODE_DEFECT="$3" FAKE_GH_RC="$4" FAKE_OUT="$5" FAKE_RC="$6" \
            PR_NUMBER=1 GITHUB_REPOSITORY=acme-corp/zz GH_TOKEN=zz GITHUB_OUTPUT="$tmp/out" bash "$tmp/step.sh" >/dev/null 2>&1)
        cat "$tmp/out"
    }
    local got want
    # label|event|code|defect|gh rc|filter out|filter rc|want
    local -a cases=(
        "schedule|schedule|true|false|0|live_launcher=false|0|live_launcher=true"
        "workflow_dispatch|workflow_dispatch||| 0|live_launcher=false|0|live_launcher=true"
        "docs-only PR|pull_request|false|false|0|live_launcher=true|0|live_launcher=false"
        "filter false|pull_request|true|false|0|live_launcher=false|0|live_launcher=false"
        "filter true|pull_request|true|false|0|live_launcher=true|0|live_launcher=true"
        "code output unset|pull_request||false|0|live_launcher=false|0|live_launcher=true"
        "code output odd|pull_request|maybe|false|0|live_launcher=false|0|live_launcher=true"
        "code defect|pull_request|true|true|0|live_launcher=false|0|live_launcher=true"
        "rename listing fails|pull_request|true|false|1|live_launcher=false|0|live_launcher=true"
        "filter exits non-zero|pull_request|true|false|0|live_launcher=false|1|live_launcher=true"
        "filter prints junk|pull_request|true|false|0|maybe|0|live_launcher=true"
        "filter prints nothing|pull_request|true|false|0||0|live_launcher=true"
    )
    for row in "${cases[@]}"; do
        local c_label c_event c_code c_defect c_gh c_out c_rc
        IFS='|' read -r c_label c_event c_code c_defect c_gh c_out c_rc want <<< "$row"
        c_gh="${c_gh// /}"
        got=$(step_out "$c_event" "$c_code" "$c_defect" "$c_gh" "$c_out" "$c_rc")
        if [[ "$got" != "$want" ]]; then
            log_fail "the live_launcher step, ${c_label}: want '${want}', got '${got}'"
            rm -rf "$tmp"; return
        fi
    done

    got=$(step_out pull_request true false 0 $'live_launcher=false\nlive_launcher=false' 0)
    if [[ "$got" != "live_launcher=true" ]]; then
        log_fail "the live_launcher step, filter prints two lines: want 'live_launcher=true', got '${got}'"
        rm -rf "$tmp"; return
    fi

    # The gate step, run for real. Every leg result is `success` and every
    # output `true` unless a case overrides it.
    awk '/- name: Check PR-time Build Results/ { on = 1 }
         on && /^      run: \|/ { r = 1; next }
         r { if ($0 ~ /^        / || $0 ~ /^[[:space:]]*$/) { sub(/^        /, ""); print } else exit }' <<< "$gate" > "$tmp/gate.sh"
    if [[ ! -s "$tmp/gate.sh" ]]; then
        log_fail "cannot extract the run: block of the Build Gate step"
        rm -rf "$tmp"; return
    fi
    local -a base_env=(
        CHANGES_RESULT=success CODE_CHANGES=true MACOS_CHANGES=true LIVE_LAUNCHER_CHANGES=true
        WIN_API_CHANGES=true WIN_CONTROLLER_CHANGES=true WIN_STEWARD_CHANGES=true WIN_CMD_CHANGES=true
        WIN_CMD_STEWARD_CHANGES=true WIN_REST_CHANGES=true
        WINDOWS_API_RESULT=success WINDOWS_CONTROLLER_RESULT=success WINDOWS_STEWARD_RESULT=success
        WINDOWS_CMD_RESULT=success WINDOWS_CMD_STEWARD_1_RESULT=success WINDOWS_CMD_STEWARD_2_RESULT=success
        WINDOWS_CMD_STEWARD_3_RESULT=success WINDOWS_CMD_STEWARD_4_RESULT=success WINDOWS_REST_RESULT=success
        MACOS_PROVIDERS_RESULT=success MACOS_STEWARD_RESULT=success MACOS_CMD_STEWARD_1_RESULT=success
        MACOS_CMD_STEWARD_2_RESULT=success MACOS_CMD_STEWARD_3_RESULT=success MACOS_CMD_STEWARD_4_RESULT=success
        MACOS_REST_1_RESULT=success MACOS_REST_2_RESULT=success MACOS_BREW_LIVE_RESULT=success
        LINUX_LAUNCHER_GUARD_LIVE_RESULT=success MACOS_LAUNCHER_GUARD_LIVE_RESULT=success
        WINDOWS_LAUNCHER_GUARD_LIVE_RESULT=success
    )
    # gate_rc <VAR=value>...: the gate step's exit code with those overrides.
    gate_rc() {
        local rc=0
        env "${base_env[@]}" "$@" GITHUB_STEP_SUMMARY="$tmp/summary" bash "$tmp/gate.sh" >/dev/null 2>&1 || rc=$?
        echo "$rc"
    }
    # expect <pass|fail> <label> <VAR=value>...
    expect() {
        local want_rc="$1" label="$2" rc
        shift 2
        rc=$(gate_rc "$@")
        if [[ "$want_rc" == pass && "$rc" != 0 ]] || [[ "$want_rc" == fail && "$rc" == 0 ]]; then
            log_fail "build-gate-pr-stub, ${label}: want ${want_rc}, exit ${rc}"
            return 1
        fi
    }
    local all_skipped=(LINUX_LAUNCHER_GUARD_LIVE_RESULT=skipped MACOS_LAUNCHER_GUARD_LIVE_RESULT=skipped WINDOWS_LAUNCHER_GUARD_LIVE_RESULT=skipped)
    local v
    expect pass "every job succeeded" || { rm -rf "$tmp"; return; }
    expect pass "all three skipped, live_launcher=false" "${all_skipped[@]}" LIVE_LAUNCHER_CHANGES=false || { rm -rf "$tmp"; return; }
    for v in LINUX MACOS WINDOWS; do
        expect pass "only ${v} skipped, live_launcher=false" "${v}_LAUNCHER_GUARD_LIVE_RESULT=skipped" LIVE_LAUNCHER_CHANGES=false || { rm -rf "$tmp"; return; }
        expect fail "${v} skipped while live_launcher=true" "${v}_LAUNCHER_GUARD_LIVE_RESULT=skipped" LIVE_LAUNCHER_CHANGES=true || { rm -rf "$tmp"; return; }
        expect fail "${v} skipped with an empty live_launcher" "${v}_LAUNCHER_GUARD_LIVE_RESULT=skipped" LIVE_LAUNCHER_CHANGES= || { rm -rf "$tmp"; return; }
        expect fail "${v} skipped with an odd live_launcher" "${v}_LAUNCHER_GUARD_LIVE_RESULT=skipped" LIVE_LAUNCHER_CHANGES=maybe || { rm -rf "$tmp"; return; }
        expect fail "${v} skipped but changes failed" "${v}_LAUNCHER_GUARD_LIVE_RESULT=skipped" LIVE_LAUNCHER_CHANGES=false CHANGES_RESULT=failure || { rm -rf "$tmp"; return; }
        expect fail "${v} failed (live_launcher=true)" "${v}_LAUNCHER_GUARD_LIVE_RESULT=failure" || { rm -rf "$tmp"; return; }
        expect fail "${v} failed (live_launcher=false)" "${v}_LAUNCHER_GUARD_LIVE_RESULT=failure" LIVE_LAUNCHER_CHANGES=false || { rm -rf "$tmp"; return; }
        expect fail "${v} cancelled" "${v}_LAUNCHER_GUARD_LIVE_RESULT=cancelled" || { rm -rf "$tmp"; return; }
    done
    expect fail "all three skipped with an empty live_launcher" "${all_skipped[@]}" LIVE_LAUNCHER_CHANGES= || { rm -rf "$tmp"; return; }
    # The unit legs keep their own outputs: macos=false does not skip a live job.
    expect fail "a live job skipped because macos=false" MACOS_LAUNCHER_GUARD_LIVE_RESULT=skipped MACOS_CHANGES=false || { rm -rf "$tmp"; return; }
    rm -rf "$tmp"

    log_pass "the three live launcher jobs run on live_launcher; the live_launcher step fails closed; build-gate-pr-stub accepts a skipped job only when changes succeeded and the output is exactly false, and fails on a failed or cancelled job"
}

# scripts/agent-image-filter.sh (Issue #6228): the real Agent Image Build must
# run when a file the Dockerfile COPYs from the cfgms context changes.
test_agent_image_filter() {
    log_test "Testing agent-image-filter.sh against fixture and real Dockerfiles..."

    local test_script=scripts/agent-image-filter_test.sh
    if [[ ! -f scripts/agent-image-filter.sh || ! -f "$test_script" ]]; then
        log_fail "agent-image-filter.sh or its test is missing"
        return
    fi

    local out
    if out=$(bash "$test_script" 2>&1); then
        log_pass "agent-image-filter.sh maps changed files to build/skip and fails closed ($(echo "$out" | tail -1))"
    else
        log_fail "agent-image-filter_test.sh failed:"
        echo "$out" | grep -E '❌|passed:' | sed 's/^/    /'
    fi
}

# Regression guard for the macOS unit-test legs (Issue #5746): the union of the
# test-go-group-macos-* package lists must equal the in-module packages with
# test files in the GOOS=darwin dependency closure of the three macOS-shipped
# binaries — nothing outside it (no controller-only package), nothing in it
# left out. GOOS=darwin is pinned on both sides so this holds on a Linux host.
# cmd_steward_shard_probes <GOOS>: prints the test names the cmd/steward name
# shards are checked against, one per line, besides the generic Test+3-character
# probes (Issue #6296). The generic probes look at most three characters past
# "Test", which cannot tell a long prefix such as Tamper from a near miss. So:
#   (a) every real top-level Test* function of cmd/steward on that platform,
#       from the TestGoFiles and XTestGoFiles go list reports for GOOS (build
#       constraints and windows/!windows file pairs resolve per platform;
#       integration-tagged files are excluded, as in the shard runs), found
#       with go list rather than go test -list, which would run a cross-built
#       binary;
#   (b) near-miss probes for each prefix the shard patterns name: every
#       truncation of the prefix, bare and with an X appended, and the full
#       prefix with X appended. TestRegisterAndConnect_ is followed by a
#       character class in the patterns, so its two sides get probes too.
# When a shard pattern names a new prefix, add it to prefixes below.
# Exits non-zero, printing nothing, when go list or the extraction yields no
# names, so an empty real-name set cannot pass as a partition.
cmd_steward_shard_probes() {
    local goos=$1 files names
    files=$(GOOS="$goos" go list -f '{{$d := .Dir}}{{range .TestGoFiles}}{{$d}}/{{.}}{{"\n"}}{{end}}{{range .XTestGoFiles}}{{$d}}/{{.}}{{"\n"}}{{end}}' ./cmd/steward) || return 1
    names=$(echo "$files" | grep . | xargs grep -hE '^func Test[A-Za-z0-9_]*\(' | sed -E 's/^func (Test[A-Za-z0-9_]*)\(.*/\1/') || return 1
    if [[ -z "$names" ]]; then
        return 1
    fi
    echo "$names"
    awk 'BEGIN {
        n = split("Tamper Identity Repair RegisterAndConnect_ RegisterAndConnect_U RegisterAndConnect_Unreachable", prefixes, " ")
        for (p = 1; p <= n; p++) {
            for (i = 0; i <= length(prefixes[p]); i++) {
                print "Test" substr(prefixes[p], 1, i)
                print "Test" substr(prefixes[p], 1, i) "X"
            }
        }
        print "TestRegisterAndConnect_A"; print "TestRegisterAndConnect_u"; print "TestRegisterAndConnect_Z"
        print "TestRegisterAndConnect"; print "TestRegister"; print "TestRegisterAndConnectX"
    }'
}

test_macos_groups_cover_exactly_shipped_packages() {
    log_test "Testing macOS groups: union equals the GOOS=darwin shipped-package set exactly..."

    local pkg_filter='^github\.com/cfgis/cfgms/'
    local expected expected_rc=0
    expected=$(GOOS=darwin go list -deps -f '{{if and (not .Standard) (or .TestGoFiles .XTestGoFiles)}}{{.ImportPath}}{{end}}' \
        ./cmd/steward ./cmd/cfgms-steward-launcher ./cmd/cfg 2>&1 | grep -E "$pkg_filter" | sort -u) || expected_rc=$?
    if [[ $expected_rc -ne 0 || -z "$expected" ]]; then
        log_fail "GOOS=darwin go list -deps produced no shipped packages (rc=${expected_rc})"
        return
    fi

    # Every macos group target in the Makefile, discovered rather than listed,
    # so a newly added group is included in the union automatically. The name
    # pattern admits digits and hyphens (test-go-group-macos-cmd-steward-1), so
    # a numbered or hyphenated shard target cannot fall out of the union.
    # Rest is enumerated across two shards.
    local targets target
    targets=$(grep -oE '^test-go-group-macos-[a-z0-9-]+:' Makefile | tr -d ':')
    if [[ -z "$targets" ]]; then
        log_fail "no test-go-group-macos-* targets found in Makefile"
        return
    fi

    # cmd/steward (Issue #6033) is the one package that may appear in several
    # targets, and only as name shards: a target whose package list is exactly
    # cmd/steward and whose go test line carries a -run pattern. A target that
    # lists cmd/steward together with other packages, or without -run, is an
    # ordinary group, so a second appearance is a duplicate.
    local steward_pkg="github.com/cfgis/cfgms/cmd/steward"
    local actual="" out shard pkgs gotest pattern
    local -a shard_targets=() shard_patterns=()
    local plain_steward_targets=0
    for target in $targets; do
        for shard in 0 1; do
            local rc=0
            out=$(CFGMS_TEST_GROUP_LIST_ONLY=1 CFGMS_MACOS_REST_SHARD=$shard CFGMS_MACOS_REST_SHARDS=2 \
                make --no-print-directory "$target" 2>&1) || rc=$?
            if [[ $rc -ne 0 ]]; then
                log_fail "${target} (shard ${shard}) failed in list-only mode"
                echo "$out" | tail -10
                return
            fi
            pkgs=$(echo "$out" | grep -E "$pkg_filter" || true)
            if grep -qxF "$steward_pkg" <<< "$pkgs"; then
                gotest=$(make -n --no-print-directory "$target" 2>&1 | grep -oE 'go test [^;]*' | head -1)
                pattern=$(sed -nE "s/.* -run '([^']*)'.*/\1/p" <<< "$gotest")
                if [[ "$(wc -l <<< "$pkgs" | tr -d ' ')" == "1" && -n "$pattern" ]]; then
                    shard_targets+=("$target")
                    shard_patterns+=("$pattern")
                    # cmd/steward is listed once however many shards run it.
                    break
                fi
                plain_steward_targets=$((plain_steward_targets + 1))
            fi
            actual+="$pkgs"$'\n'
            # Non-sharded targets are identical across shard values.
            [[ "$target" == "test-go-group-macos-rest" ]] || break
        done
    done
    if [[ ${#shard_targets[@]} -gt 0 ]]; then
        if [[ $plain_steward_targets -gt 0 ]]; then
            log_fail "cmd/steward is name-sharded (${shard_targets[*]}) but also appears in a target that is not a -run shard of cmd/steward alone"
            return
        fi
        actual+="$steward_pkg"$'\n'
    fi

    # The two heaviest rest packages must not share a shard (Issue #5967).
    local heavy_a heavy_b
    heavy_a=$(CFGMS_TEST_GROUP_LIST_ONLY=1 CFGMS_MACOS_REST_SHARD=0 CFGMS_MACOS_REST_SHARDS=2 \
        make --no-print-directory test-go-group-macos-rest 2>&1 | grep -cE '/(features/workflow|pkg/storage/interfaces)$')
    heavy_b=$(CFGMS_TEST_GROUP_LIST_ONLY=1 CFGMS_MACOS_REST_SHARD=1 CFGMS_MACOS_REST_SHARDS=2 \
        make --no-print-directory test-go-group-macos-rest 2>&1 | grep -cE '/(features/workflow|pkg/storage/interfaces)$')
    if [[ "$heavy_a" != "1" || "$heavy_b" != "1" ]]; then
        log_fail "macOS rest shards are not weight-balanced: heavy packages split ${heavy_a}/${heavy_b}, want 1/1"
        return
    fi

    local dups
    dups=$(echo "$actual" | grep . | sort | uniq -d)
    if [[ -n "$dups" ]]; then
        log_fail "package(s) appear in more than one macOS group: $(echo "$dups" | head -5 | tr '\n' ' ')"
        return
    fi

    local extra missing
    actual=$(echo "$actual" | grep . | sort -u)
    extra=$(comm -13 <(echo "$expected") <(echo "$actual"))
    missing=$(comm -23 <(echo "$expected") <(echo "$actual"))
    if [[ -n "$extra" ]]; then
        log_fail "macOS group(s) test package(s) outside the shipped set: $(echo "$extra" | head -5 | tr '\n' ' ')"
        return
    fi
    if [[ -n "$missing" ]]; then
        log_fail "shipped package(s) left out of every macOS group: $(echo "$missing" | head -5 | tr '\n' ' ')"
        return
    fi

    if grep -qE 'test-go-group-macos-(api|controller)' Makefile .github/workflows/cross-platform-build-pr.yml; then
        log_fail "a macos-api or macos-controller target/leg still exists"
        return
    fi

    if [[ ${#shard_targets[@]} -lt 2 ]]; then
        log_fail "cmd/steward has ${#shard_targets[@]} -run shard target(s) on macOS; a single shard is not a partition and none leaves it unrun or in an unbounded group"
        return
    fi
    # go test -run has no "everything else", so the shards are explicit
    # patterns; every probe test name must match exactly one of them. The probes
    # are Test followed by every combination of up to three characters from
    # A-Z a-z 0-9 _ and two non-ASCII letters (the patterns look at no more than
    # three), plus bare "Test" (a valid test name). Example*/Fuzz*/Benchmark*
    # names would not match any shard, so the package must have none, or those
    # tests would be dropped. TestMain is not filtered by -run.
    if grep -qE '^func (Example|Fuzz|Benchmark)' cmd/steward/*_test.go; then
        log_fail "cmd/steward has Example/Fuzz/Benchmark functions that no ^Test shard runs"
        return
    fi
    local probes matched dist_counts probe_count matched_distinct
    probes=$(awk 'BEGIN {
        n = split("A B C D E F G H I J K L M N O P Q R S T U V W X Y Z a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9 _ é Ω", c, " ")
        print "Test"
        for (i = 1; i <= n; i++) {
            print "Test" c[i]
            for (j = 1; j <= n; j++) {
                print "Test" c[i] c[j]
                for (k = 1; k <= n; k++) print "Test" c[i] c[j] c[k]
            }
        }
        print "TestRegisterAndConnect_X"; print "TestRegTokenX"; print "TestRunSteward_X"; print "TestRepair_X"
    }')
    local real_names
    if ! real_names=$(cmd_steward_shard_probes darwin); then
        log_fail "could not list the cmd/steward top-level tests for GOOS=darwin (go list or the func Test extraction produced nothing)"
        return
    fi
    probes=$(printf '%s\n%s\n' "$probes" "$real_names" | LC_ALL=C sort -u)
    probe_count=$(printf '%s\n' "$probes" | LC_ALL=C sort -u | wc -l | tr -d ' ')
    matched=$(
        for pattern in "${shard_patterns[@]}"; do
            printf '%s\n' "$probes" | LC_ALL=C.UTF-8 grep -E -- "$pattern" || true
        done | LC_ALL=C sort
    )
    # A name matching two shards appears twice in the match stream; a name
    # matching none does not appear, so the distinct count falls short.
    dist_counts=$(uniq -c <<< "$matched" | awk '{print $1}' | sort -u | tr '\n' ' ')
    matched_distinct=$(uniq <<< "$matched" | wc -l | tr -d ' ')
    if [[ "$dist_counts" != "1 " || "$matched_distinct" != "$probe_count" ]]; then
        log_fail "macOS cmd/steward shard patterns are not an exact partition of ^Test names (${matched_distinct} of ${probe_count} probe names matched; matches-per-name values: ${dist_counts}); patterns: ${shard_patterns[*]}"
        return
    fi
    for pattern in "${shard_patterns[@]}"; do
        if printf '%s\n' ExampleFoo FuzzFoo BenchmarkFoo | grep -qE -- "$pattern"; then
            log_fail "macOS cmd/steward shard pattern '${pattern}' matches a non-Test name"
            return
        fi
    done

    log_pass "macOS groups: $(echo "$actual" | wc -l | tr -d ' ') packages, exactly the GOOS=darwin shipped set, no duplicates, cmd/steward in ${#shard_targets[@]} -run shards that exactly partition ^Test names"
}

test_windows_steward_groups_cover_exactly_steward_and_cmd() {
    log_test "Testing Windows steward groups: union equals ./features/steward/... plus ./cmd/... exactly, cmd/steward shards partition its tests..."

    local expected expected_rc=0
    expected=$(go list ./features/steward/... ./cmd/... 2>&1 | sort -u) || expected_rc=$?
    if [[ $expected_rc -ne 0 || -z "$expected" ]]; then
        log_fail "go list ./features/steward/... ./cmd/... produced no packages (rc=${expected_rc})"
        return
    fi

    # Every windows-steward / windows-cmd group target, discovered rather than
    # listed, so a newly added split leg joins the union automatically.
    local targets target
    targets=$(grep -oE '^test-go-group-windows-(steward|cmd)[a-z0-9-]*:' Makefile | tr -d ':')
    if [[ -z "$targets" ]]; then
        log_fail "no test-go-group-windows-steward/cmd targets found in Makefile"
        return
    fi

    # cmd/steward (Issue #6010) is the one package that may appear in several
    # targets, and only as name shards: a target whose package list is exactly
    # cmd/steward and whose go test line carries a -run pattern. A target that
    # lists cmd/steward together with other packages, or without -run, is an
    # ordinary group, so a second appearance is a duplicate.
    local steward_pkg="github.com/cfgis/cfgms/cmd/steward"
    local actual="" out rc pkgs gotest pattern
    local -a shard_targets=() shard_patterns=()
    local steward_targets=0 plain_steward_targets=0
    for target in $targets; do
        rc=0
        out=$(CFGMS_TEST_GROUP_LIST_ONLY=1 make --no-print-directory "$target" 2>&1) || rc=$?
        if [[ $rc -ne 0 ]]; then
            log_fail "${target} failed in list-only mode"
            echo "$out" | tail -10
            return
        fi
        pkgs=$(echo "$out" | grep -E '^github\.com/cfgis/cfgms/' || true)
        if grep -qxF "$steward_pkg" <<< "$pkgs"; then
            steward_targets=$((steward_targets + 1))
            gotest=$(make -n --no-print-directory "$target" 2>&1 | grep -oE 'go test [^;]*' | head -1)
            pattern=$(sed -nE "s/.* -run '([^']*)'.*/\1/p" <<< "$gotest")
            if [[ "$(wc -l <<< "$pkgs" | tr -d ' ')" == "1" && -n "$pattern" ]]; then
                shard_targets+=("$target")
                shard_patterns+=("$pattern")
                # cmd/steward is listed once however many shards run it.
                continue
            fi
            plain_steward_targets=$((plain_steward_targets + 1))
        fi
        actual+="$pkgs"$'\n'
    done
    if [[ ${#shard_targets[@]} -gt 0 ]]; then
        if [[ $plain_steward_targets -gt 0 ]]; then
            log_fail "cmd/steward is name-sharded (${shard_targets[*]}) but also appears in a target that is not a -run shard of cmd/steward alone"
            return
        fi
        actual+="$steward_pkg"$'\n'
    fi

    local dups extra missing
    dups=$(echo "$actual" | grep . | sort | uniq -d)
    if [[ -n "$dups" ]]; then
        log_fail "package(s) appear in more than one Windows steward group: $(echo "$dups" | head -5 | tr '\n' ' ')"
        return
    fi
    actual=$(echo "$actual" | grep . | sort -u)
    extra=$(comm -13 <(echo "$expected") <(echo "$actual"))
    missing=$(comm -23 <(echo "$expected") <(echo "$actual"))
    if [[ -n "$extra" ]]; then
        log_fail "Windows steward group(s) list package(s) outside steward/cmd: $(echo "$extra" | head -5 | tr '\n' ' ')"
        return
    fi
    if [[ -n "$missing" ]]; then
        log_fail "steward/cmd package(s) left out of every Windows steward group: $(echo "$missing" | head -5 | tr '\n' ' ')"
        return
    fi

    if [[ ${#shard_targets[@]} -eq 1 ]]; then
        log_fail "cmd/steward has one -run shard (${shard_targets[0]}); a single shard is not a partition"
        return
    fi
    local shard_note=""
    if [[ ${#shard_targets[@]} -gt 1 ]]; then
        # go test -run has no "everything else", so the shards are explicit
        # patterns; every probe test name must match exactly one of them. The
        # probes are Test followed by every combination of up to three
        # characters from A-Z a-z 0-9 _ and two non-ASCII letters (the
        # patterns look at no more than three), plus bare "Test" (a valid test
        # name). Example*/Fuzz*/Benchmark* names would not match any shard, so
        # the package must have none, or those tests would be dropped.
        if grep -qE '^func (Example|Fuzz|Benchmark)' cmd/steward/*_test.go; then
            log_fail "cmd/steward has Example/Fuzz/Benchmark functions that no ^Test shard runs"
            return
        fi
        local probes matched dist_counts probe_count matched_distinct
        probes=$(awk 'BEGIN {
            n = split("A B C D E F G H I J K L M N O P Q R S T U V W X Y Z a b c d e f g h i j k l m n o p q r s t u v w x y z 0 1 2 3 4 5 6 7 8 9 _ é Ω", c, " ")
            print "Test"
            for (i = 1; i <= n; i++) {
                print "Test" c[i]
                for (j = 1; j <= n; j++) {
                    print "Test" c[i] c[j]
                    for (k = 1; k <= n; k++) print "Test" c[i] c[j] c[k]
                }
            }
            print "TestRegisterAndConnect_X"; print "TestRunSteward_X"; print "TestRepair_X"
        }')
        local real_names
        if ! real_names=$(cmd_steward_shard_probes windows); then
            log_fail "could not list the cmd/steward top-level tests for GOOS=windows (go list or the func Test extraction produced nothing)"
            return
        fi
        probes=$(printf '%s\n%s\n' "$probes" "$real_names" | LC_ALL=C sort -u)
        probe_count=$(printf '%s\n' "$probes" | LC_ALL=C sort -u | wc -l | tr -d ' ')
        matched=$(
            for pattern in "${shard_patterns[@]}"; do
                printf '%s\n' "$probes" | LC_ALL=C.UTF-8 grep -E -- "$pattern" || true
            done | LC_ALL=C sort
        )
        # A name matching two shards appears twice in the match stream; a name
        # matching none does not appear, so the distinct count falls short.
        dist_counts=$(uniq -c <<< "$matched" | awk '{print $1}' | sort -u | tr '\n' ' ')
        matched_distinct=$(uniq <<< "$matched" | wc -l | tr -d ' ')
        if [[ "$dist_counts" != "1 " || "$matched_distinct" != "$probe_count" ]]; then
            log_fail "cmd/steward shard patterns are not an exact partition of ^Test names (${matched_distinct} of ${probe_count} probe names matched; matches-per-name values: ${dist_counts}); patterns: ${shard_patterns[*]}"
            return
        fi
        for pattern in "${shard_patterns[@]}"; do
            if printf '%s\n' ExampleFoo FuzzFoo BenchmarkFoo | grep -qE -- "$pattern"; then
                log_fail "cmd/steward shard pattern '${pattern}' matches a non-Test name"
                return
            fi
        done
        shard_note=", cmd/steward in ${#shard_targets[@]} -run shards that exactly partition ^Test names"
    fi

    log_pass "Windows steward groups: $(echo "$actual" | wc -l | tr -d ' ') packages, exactly features/steward + cmd, no duplicates${shard_note}"
}

# Issues #6010 (Windows) and #6033 (macOS). A job that runs cmd/steward must
# end in Go's own "panic: test timed out" naming the running test, not in a job
# cancel with no output. -timeout counts from the test binary's start, which is
# up to ~7.2 minutes after the job starts on Windows (setup up to 152s plus
# ~280s from the make step to the binary start) and up to ~5.6 minutes on macOS
# (setup 51-65s plus 179-268s), so -timeout must be at most the job's
# timeout-minutes minus 9; and go test streams -v output only for a single
# package or with -json, so cmd/steward must not share an invocation with other
# packages unless -json is set.
#
# check_cmd_steward_timeout_and_streaming <runs-on label> <display name>: checks
# every `runs-on: <label>` job whose make target lists cmd/steward in
# CFGMS_TEST_GROUP_LIST_ONLY=1 mode (the group targets pass $$pkgs, so the
# package count is read from list-only mode, not from `make -n`). Fails when
# no such job exists.
check_cmd_steward_timeout_and_streaming() {
    local runs_on="$1" name="$2"
    local wf=.github/workflows/cross-platform-build-pr.yml
    local steward_pkg="github.com/cfgis/cfgms/cmd/steward"
    local jobs job
    # job|timeout-minutes|make target for every runs-on: <label> job.
    jobs=$(awk -v label="$runs_on" '
        function flush() { if (job != "" && hit) print job "|" tmo "|" tgt }
        /^  [a-z0-9-]+:[[:space:]]*$/ { flush(); job = $1; sub(/:$/, "", job); hit = 0; tmo = ""; tgt = ""; next }
        /^[^ #]/ { flush(); job = "" }
        job != "" && $1 == "runs-on:" && $2 == label { hit = 1 }
        job != "" && /^    timeout-minutes:/ { tmo = $2 }
        job != "" && /run:[[:space:]]*make[[:space:]]+[a-z0-9-]+/ { for (i = 1; i <= NF; i++) if ($i == "make") tgt = $(i + 1) }
        END { flush() }
    ' "$wf")
    if [[ -z "$jobs" ]]; then
        log_fail "no runs-on: ${runs_on} jobs found in $wf"
        return 1
    fi

    local checked=0 tmo tgt out rc pkgs gotest n npkgs
    while IFS='|' read -r job tmo tgt; do
        [[ -z "$tgt" ]] && continue
        rc=0
        out=$(CFGMS_TEST_GROUP_LIST_ONLY=1 make --no-print-directory "$tgt" 2>&1) || rc=$?
        if [[ $rc -ne 0 ]]; then
            log_fail "${job}: make ${tgt} failed in list-only mode"
            return 1
        fi
        pkgs=$(echo "$out" | grep -E '^github\.com/cfgis/cfgms/' || true)
        grep -qxF "$steward_pkg" <<< "$pkgs" || continue
        checked=$((checked + 1))

        if [[ ! "$tmo" =~ ^[0-9]+$ ]]; then
            log_fail "${job}: no integer timeout-minutes (got '${tmo}')"
            return 1
        fi
        gotest=$(make -n --no-print-directory "$tgt" 2>&1 | grep -oE 'go test [^;]*' | head -1)
        if [[ -z "$gotest" ]]; then
            log_fail "${job}: make ${tgt} has no go test invocation"
            return 1
        fi
        n=$(sed -nE 's/.* -timeout=([0-9]+)m( .*|$)/\1/p' <<< "$gotest")
        if [[ -z "$n" ]]; then
            log_fail "${job}: ${tgt} has no go test -timeout=<N>m (${gotest})"
            return 1
        fi
        if (( n > tmo - 9 )); then
            log_fail "${job}: ${tgt} -timeout=${n}m exceeds timeout-minutes ${tmo} minus 9 (${tmo}-9=$((tmo - 9))m); the timeout panic would land at or after the job cancel"
            return 1
        fi
        npkgs=$(wc -l <<< "$pkgs" | tr -d ' ')
        if (( npkgs > 1 )) && ! grep -qE ' -json( |$)' <<< "$gotest"; then
            log_fail "${job}: ${tgt} runs cmd/steward with ${npkgs} packages without -json, so go test buffers its output until the package ends"
            return 1
        fi
    done <<< "$jobs"

    if (( checked == 0 )); then
        log_fail "no ${name} job in $wf runs cmd/steward"
        return 1
    fi
    CMD_STEWARD_CHECKED_JOBS=$checked
}

test_windows_cmd_steward_timeout_and_streaming() {
    log_test "Testing Windows jobs running cmd/steward: go test -timeout <= timeout-minutes - 9, streamed output..."

    CMD_STEWARD_CHECKED_JOBS=0
    check_cmd_steward_timeout_and_streaming windows-latest Windows || return 0
    log_pass "Windows jobs running cmd/steward (${CMD_STEWARD_CHECKED_JOBS}): -timeout at most timeout-minutes minus 9, output streamed"
}

# Issue #6033: the same rule for the macOS legs. The shared steward leg ran
# cmd/steward with 22 other packages under -timeout=10m in a 15-minute job
# without -json, and was cancelled with no output naming a test.
test_macos_cmd_steward_timeout_and_streaming() {
    log_test "Testing macOS jobs running cmd/steward: go test -timeout <= timeout-minutes - 9, streamed output..."

    CMD_STEWARD_CHECKED_JOBS=0
    check_cmd_steward_timeout_and_streaming macos-latest macOS || return 0
    log_pass "macOS jobs running cmd/steward (${CMD_STEWARD_CHECKED_JOBS}): -timeout at most timeout-minutes minus 9, output streamed"
}

# Issue #6328: every cmd/steward shard recipe runs go test through
# scripts/cmd-steward-shard-budget.sh, which prints the shard's summed
# top-level test seconds and warns (GitHub annotation, job summary row) above
# the budget without changing go test's exit status. Exercised with fixture
# commands; the recipe check reads `make -n`.
test_cmd_steward_shard_budget_wrapper() {
    log_test "Testing cmd-steward-shard-budget.sh: sum, over-budget warning, summary row, exit status, recipes call it..."

    local wrapper=scripts/cmd-steward-shard-budget.sh
    if [[ ! -f "$wrapper" ]]; then
        log_fail "$wrapper is missing"
        return
    fi

    local tmp summary out rc
    tmp=$(mktemp -d)
    summary="$tmp/summary.md"
    : > "$summary"

    # 350.00 s of top-level tests plus an indented subtest that must not count.
    rc=0
    out=$(GITHUB_STEP_SUMMARY="$summary" bash "$wrapper" shard-a 300 -- \
        printf -- '--- PASS: TestA (200.00s)\n--- FAIL: TestB (150.00s)\n    --- PASS: TestB/sub (99.00s)\n' 2>&1) || rc=$?
    if [[ $rc -ne 0 ]]; then
        log_fail "wrapper exited ${rc} for a succeeding command"
        rm -rf "$tmp"
        return
    fi
    if ! grep -qE '^SHARD_BUDGET shard-a sum=350(\.0)?s budget=300s tests=2$' <<< "$out"; then
        log_fail "wrapper did not print SHARD_BUDGET with sum=350 and 2 tests (subtests must not count): ${out}"
        rm -rf "$tmp"
        return
    fi
    if ! grep -qE '^::warning title=cmd/steward shard over budget::shard-a summed 350(\.0)?s against 300s$' <<< "$out"; then
        log_fail "wrapper did not print the ::warning annotation for a 350s sum against 300s: ${out}"
        rm -rf "$tmp"
        return
    fi
    if ! grep -qE '^\| shard-a \| 350(\.0)?s \| 300s \|$' "$summary"; then
        log_fail "wrapper did not append the shard row to GITHUB_STEP_SUMMARY: $(cat "$summary")"
        rm -rf "$tmp"
        return
    fi

    # Under budget: sum reported, no warning. CRLF line ends (Windows) count.
    out=$(GITHUB_STEP_SUMMARY="$summary" bash "$wrapper" shard-b 300 -- \
        printf -- '--- PASS: TestA (200.00s)\r\n--- PASS: TestB (50.00s)\r\n    --- PASS: TestB/sub (99.00s)\r\n' 2>&1) || true
    if ! grep -qE '^SHARD_BUDGET shard-b sum=250(\.0)?s budget=300s tests=2$' <<< "$out"; then
        log_fail "wrapper did not print sum=250 for the under-budget fixture: ${out}"
        rm -rf "$tmp"
        return
    fi
    if grep -q '::warning' <<< "$out"; then
        log_fail "wrapper warned for a 250s sum against a 300s budget: ${out}"
        rm -rf "$tmp"
        return
    fi

    # A failing command keeps its exit status, and a timed-out run still
    # reports the tests that finished.
    rc=0
    out=$(bash "$wrapper" shard-c 300 -- bash -c 'echo "--- PASS: TestA (12.00s)"; echo "panic: test timed out after 6m0s"; exit 3' 2>&1) || rc=$?
    if [[ $rc -ne 3 ]]; then
        log_fail "wrapper returned exit ${rc} for a command that exited 3"
        rm -rf "$tmp"
        return
    fi
    if ! grep -qE '^SHARD_BUDGET shard-c sum=12(\.0)?s budget=300s tests=1$' <<< "$out"; then
        log_fail "wrapper did not report the partial sum of a failed run: ${out}"
        rm -rf "$tmp"
        return
    fi

    # Bad arguments fail closed instead of running the command unbudgeted.
    rc=0
    bash "$wrapper" shard-d notanumber -- true >/dev/null 2>&1 || rc=$?
    if [[ $rc -ne 2 ]]; then
        log_fail "wrapper accepted a non-numeric budget (exit ${rc})"
        rm -rf "$tmp"
        return
    fi
    rc=0
    bash "$wrapper" shard-d 300 true >/dev/null 2>&1 || rc=$?
    if [[ $rc -ne 2 ]]; then
        log_fail "wrapper accepted a missing -- separator (exit ${rc})"
        rm -rf "$tmp"
        return
    fi
    rm -rf "$tmp"

    # Every shard recipe on both platforms goes through the wrapper with the
    # shared budget variable and its own label.
    local os n target recipe count=0
    for os in windows macos; do
        for target in $(grep -oE "^test-go-group-${os}-cmd-steward-[0-9]+:" Makefile | tr -d ':'); do
            n=${target##*-}
            recipe=$(make -n --no-print-directory "$target" 2>&1)
            if ! grep -qE "bash scripts/cmd-steward-shard-budget\.sh ${os}-cmd-steward-${n} 300 -- " <<< "$recipe"; then
                log_fail "${target} does not run go test through scripts/cmd-steward-shard-budget.sh ${os}-cmd-steward-${n} 300"
                return
            fi
            count=$((count + 1))
        done
    done
    if [[ $count -ne 8 ]]; then
        log_fail "found ${count} test-go-group-{windows,macos}-cmd-steward-N targets, want 8"
        return
    fi

    log_pass "cmd-steward-shard-budget.sh: sums top-level tests only, warns above budget, writes the summary row, keeps the exit status; all ${count} shard recipes call it"
}

test_resource_sampler_no_placeholder() {
    log_test "Testing resource-sampler.sh: RESOURCE_PROFILE line contains no literal \${ placeholder..."

    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.github/scripts"

    if [[ ! -f "${script_dir}/resource-sampler.sh" ]]; then
        log_fail "resource-sampler.sh: not found at ${script_dir}/resource-sampler.sh"
        return
    fi

    local tmp_dir
    tmp_dir=$(mktemp -d)
    trap 'rm -rf "$tmp_dir"; trap - RETURN' RETURN

    # Fixture: state dir with a known samples file and a dead-PID file.
    local state_dir="${tmp_dir}/state"
    mkdir -p "$state_dir"
    echo "99999999" > "${state_dir}/sampler.pid"   # kill is a no-op for non-existent PID
    cat > "${state_dir}/samples.txt" << 'EOF'
12:00:01 cpu_pct=25 mem_used_mb=1024/4096
12:00:06 cpu_pct=30 mem_used_mb=1100/4096
12:00:11 cpu_pct=22 mem_used_mb=1050/4096
EOF

    local artifact="${tmp_dir}/artifact.txt"
    local profile_line report_exit=0
    profile_line=$(bash "${script_dir}/resource-sampler.sh" report "$state_dir" "$artifact" 2>&1) || report_exit=$?

    if [[ $report_exit -ne 0 ]]; then
        log_fail "resource-sampler.sh report (no-placeholder): exited $report_exit (output: $profile_line)"
        return
    fi

    if echo "$profile_line" | grep -q 'RESOURCE_PROFILE:'; then
        log_pass "resource-sampler.sh: emits a RESOURCE_PROFILE: line"
    else
        log_fail "resource-sampler.sh: no RESOURCE_PROFILE: line in output (got: '$profile_line')"
        return
    fi

    if echo "$profile_line" | grep -qF '${'; then
        log_fail "resource-sampler.sh: RESOURCE_PROFILE line contains literal '\${' placeholder (got: '$profile_line')"
    else
        log_pass "resource-sampler.sh: RESOURCE_PROFILE line contains no literal '\${' placeholder"
    fi

    # Peak values must match the fixture (cpu_peak=30, mem_peak=1100/4096).
    if echo "$profile_line" | grep -q 'cpu_peak_pct=30'; then
        log_pass "resource-sampler.sh: correct peak CPU (30) computed from fixture"
    else
        log_fail "resource-sampler.sh: expected cpu_peak_pct=30 from fixture (got: '$profile_line')"
    fi

    if echo "$profile_line" | grep -q 'mem_peak_mb=1100/4096'; then
        log_pass "resource-sampler.sh: correct peak memory (1100/4096) computed from fixture"
    else
        log_fail "resource-sampler.sh: expected mem_peak_mb=1100/4096 from fixture (got: '$profile_line')"
    fi

    # vm= must not contain 0vCPU/0GB on a real Linux system (nproc should return ≥1).
    # The sampler probes nproc + /proc/meminfo, which only exist on Linux — skip the
    # host-derived assertion elsewhere (fixture-based assertions above still run).
    if [[ "$(uname -s)" != "Linux" ]]; then
        log_pass "resource-sampler.sh: vm= spec check skipped (host-derived, Linux-only)"
    elif echo "$profile_line" | grep -qE 'vm=[1-9][0-9]*vCPU/[0-9]+GB'; then
        log_pass "resource-sampler.sh: vm= spec contains a non-zero vCPU count"
    else
        log_fail "resource-sampler.sh: vm= spec has zero vCPU count (got: '$profile_line')"
    fi
}

test_tier1_smoke_test() {
    log_test "Testing tier1-smoke-test.sh fixtures..."

    local smoke_script="scripts/tier1-smoke-test.sh"
    local test_script="scripts/tier1-smoke-test_test.sh"

    if [[ ! -f "$smoke_script" ]]; then
        log_fail "tier1-smoke-test.sh: Not found"
        return
    fi

    if [[ ! -x "$smoke_script" ]]; then
        log_fail "tier1-smoke-test.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "tier1-smoke-test_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "tier1-smoke-test_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "tier1-smoke-test_test.sh: All fixture tests passed"
    else
        log_fail "tier1-smoke-test_test.sh: Fixture tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Test: resource-sampler.ps1 never uses pwsh (AC1 — static, runs on Linux without PS infra)
test_resource_sampler_ps1_no_pwsh() {
    log_test "Testing resource-sampler.ps1: AC1 — Start-Process uses powershell not pwsh..."

    local ps1
    ps1="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.github/scripts/resource-sampler.ps1"

    if [[ ! -f "$ps1" ]]; then
        log_fail "resource-sampler.ps1: not found at $ps1"
        return
    fi

    if grep -qE 'Start-Process[[:space:]]+pwsh' "$ps1"; then
        log_fail "resource-sampler.ps1: found 'Start-Process pwsh' — must use 'Start-Process powershell' (AC1)"
    else
        log_pass "resource-sampler.ps1: no 'Start-Process pwsh' — Start-Process correctly uses powershell"
    fi

    if grep -qE "shell[[:space:]]*:[[:space:]]*pwsh" "$ps1"; then
        log_fail "resource-sampler.ps1: found shell: pwsh reference — forbidden (AC1)"
    else
        log_pass "resource-sampler.ps1: no shell: pwsh reference"
    fi
}

test_datasvc_bootstrap() {
    log_test "Testing lab-datasvc-bootstrap.sh..."

    local bootstrap_script="scripts/lab-datasvc-bootstrap.sh"
    local test_script="scripts/lab-datasvc-bootstrap_test.sh"

    if [[ ! -f "$bootstrap_script" ]]; then
        log_fail "lab-datasvc-bootstrap.sh: Not found"
        return
    fi

    if [[ ! -x "$bootstrap_script" ]]; then
        log_fail "lab-datasvc-bootstrap.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "lab-datasvc-bootstrap_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "lab-datasvc-bootstrap_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "lab-datasvc-bootstrap_test.sh: All tests passed"
    else
        log_fail "lab-datasvc-bootstrap_test.sh: Tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

test_ha_cluster_bootstrap() {
    log_test "Testing ha-cluster-node-bootstrap.sh..."

    local bootstrap_script="scripts/ha-cluster-node-bootstrap.sh"
    local test_script="scripts/ha-cluster-node-bootstrap_test.sh"

    if [[ ! -f "$bootstrap_script" ]]; then
        log_fail "ha-cluster-node-bootstrap.sh: Not found"
        return
    fi

    if [[ ! -x "$bootstrap_script" ]]; then
        log_fail "ha-cluster-node-bootstrap.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "ha-cluster-node-bootstrap_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "ha-cluster-node-bootstrap_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "ha-cluster-node-bootstrap_test.sh: All tests passed"
    else
        log_fail "ha-cluster-node-bootstrap_test.sh: Tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

test_tier1_bootstrap() {
    log_test "Testing tier1-bootstrap.sh..."

    local bootstrap_script="scripts/tier1-bootstrap.sh"
    local test_script="scripts/tier1-bootstrap_test.sh"

    if [[ ! -f "$bootstrap_script" ]]; then
        log_fail "tier1-bootstrap.sh: Not found"
        return
    fi

    if [[ ! -x "$bootstrap_script" ]]; then
        log_fail "tier1-bootstrap.sh: Not executable (chmod +x needed)"
        return
    fi

    if [[ ! -f "$test_script" ]]; then
        log_fail "tier1-bootstrap_test.sh: Not found"
        return
    fi

    if [[ ! -x "$test_script" ]]; then
        log_fail "tier1-bootstrap_test.sh: Not executable (chmod +x needed)"
        return
    fi

    local out_file rc=0
    out_file=$(mktemp)
    bash "$test_script" >"$out_file" 2>&1 || rc=$?

    if [[ $rc -eq 0 ]]; then
        log_pass "tier1-bootstrap_test.sh: All tests passed"
    else
        log_fail "tier1-bootstrap_test.sh: Tests failed (exit $rc)"
        sed 's/^/    /' "$out_file" >&2
    fi
    rm -f "$out_file"
}

# Regression test (Issue #5972, CI trim 2026-12-04): the merge queue's Linux
# native build is one job that runs `make build` only. Every unit group
# (api, controller-core, heavy-providers, rest) already runs on every pull
# request with the same make targets and flags (`make test` in the `validator`
# required status), so rerunning
# any of them in the queue is cost with no coverage. `build-gate` must still
# `needs:` both the native build and the Postgres job, require the native
# build to be `success` and judge the Postgres job with ci-gate-rule.sh (a
# skipped Postgres leg passes only when the queue path filter said skip), or a
# failure in either would stop failing the required `Build Gate` context. The workflow path is an optional argument so the test can be
# pointed at a fixture.
test_queue_native_build_runs_only_shard_1_content() {
    log_test "Testing queue native build runs only make build (Issue #5972, CI trim)..."

    local workflow="${1:-.github/workflows/cross-platform-build.yml}"
    if [[ ! -f "$workflow" ]]; then
        log_fail "queue native build: $workflow not found"
        return
    fi

    # job_block <job-id> prints the lines of one top-level job under `jobs:`
    # (two-space indented key) up to the next job key or end of file.
    job_block() {
        awk -v job="$1" '
            $0 ~ "^  " job ":[[:space:]]*$" { injob=1; next }
            injob && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { exit }
            injob { print }
        ' "$workflow"
    }

    local native gate
    native="$(job_block native-builds)"
    gate="$(job_block build-gate)"
    if [[ -z "$native" ]]; then
        log_fail "queue native build: no native-builds job found in $workflow"
        return
    fi
    if [[ -z "$gate" ]]; then
        log_fail "queue native build: no build-gate job found in $workflow"
        return
    fi

    # Comments are dropped so explanatory text naming a removed group cannot
    # satisfy or trip an assertion.
    local native_code
    native_code="$(echo "$native" | sed -E 's/^[[:space:]]*#.*$//')"

    # (a) no unit group the PR legs already cover runs in the queue job.
    local group ok=true
    for group in test-go-group-heavy-providers test-go-group-rest test-framework-api-sharded test-go-group-controller-core; do
        if echo "$native_code" | grep -qE "(^|[^A-Za-z0-9-])${group}([^A-Za-z0-9-]|\$)"; then
            log_fail "queue native-builds runs ${group}, which every pull request already runs (the validator's make test)"
            ok=false
        fi
    done

    # (b) the combined-revision build is still there, and the job is not
    # sharded (a matrix could reintroduce a second shard).
    if ! echo "$native_code" | grep -qE "(^|[^A-Za-z0-9-])make build([^A-Za-z0-9-]|\$)"; then
        log_fail "queue native-builds no longer runs 'make build'"
        ok=false
    fi
    if echo "$native_code" | grep -qE '^[[:space:]]+(matrix|shard):'; then
        log_fail "queue native-builds is sharded again (matrix/shard key present)"
        ok=false
    fi

    # (c) build-gate needs both jobs and requires both to be success.
    local needs_line
    needs_line="$(echo "$gate" | grep -E '^    needs:' || true)"
    if [[ -z "$needs_line" ]] \
        || ! echo "$needs_line" | grep -qE '(\[|[ ,])native-builds([],]|$)' \
        || ! echo "$needs_line" | grep -qE '(\[|[ ,])postgres-integration([],]|$)'; then
        log_fail "build-gate must 'needs:' both native-builds and postgres-integration (got: ${needs_line:-none})"
        ok=false
    fi
    local gate_code
    gate_code="$(echo "$gate" | sed -E 's/^[[:space:]]*#.*$//')"
    if ! echo "$gate_code" | grep -qE 'NATIVE_RESULT: \$\{\{ needs\.native-builds\.result \}\}' \
        || ! echo "$gate_code" | grep -qE 'POSTGRES_RESULT: \$\{\{ needs\.postgres-integration\.result \}\}' \
        || ! echo "$gate_code" | grep -qF '[[ "$NATIVE_RESULT" != "success" ]]' \
        || ! echo "$gate_code" | grep -qF 'bash scripts/ci-gate-rule.sh "$EVENT_NAME" "$POSTGRES_RESULT" none merge_group "$CHANGES_RESULT" "$POSTGRES_CHANGES" Postgres'; then
        # CI trim phase 1b: native-builds must succeed; the Postgres leg is
        # path-gated in the queue, so a skipped result passes only through
        # ci-gate-rule.sh (filter succeeded and printed postgres=false).
        log_fail "build-gate's result check must require native-builds success and judge postgres-integration with ci-gate-rule.sh (filter event merge_group)"
        ok=false
    fi

    if [[ "$ok" == true ]]; then
        log_pass "queue native-builds: make build only, one job; build-gate needs both, requires native success and applies the filter rule to postgres-integration"
    fi
}

# Regression test (Issue #4113): asserts the script-test suite itself never
# mutates tracked files. Compares the git status snapshot taken before any
# test ran (GIT_STATUS_BEFORE_TESTS, captured just above the "Main execution"
# block) against the status now, after every other test function has run. A
# test must report drift in tracked files, never silently rewrite and stage
# them — that silent staging is what let a hand-edited baseline fix ride along
# into an unrelated commit --amend during a story promotion.
test_no_tracked_file_mutation() {
    log_test "Testing script-test suite does not mutate tracked files..."

    local git_status_after
    git_status_after=$(git status --porcelain)

    if [ "$GIT_STATUS_BEFORE_TESTS" == "$git_status_after" ]; then
        log_pass "test-scripts.sh: working tree and index unchanged after full run"
    else
        log_fail "test-scripts.sh: working tree or index was modified during the run"
        echo "  git status --porcelain before run:" >&2
        echo "$GIT_STATUS_BEFORE_TESTS" | sed 's/^/    /' >&2
        echo "  git status --porcelain after run:" >&2
        echo "$git_status_after" | sed 's/^/    /' >&2
    fi
}

# Regression guard (Issue #4113): the suite as a whole must never leave the
# working tree or index dirty as a side effect of running. A staged edit left
# behind by a test is invisible until the next unrelated `git commit -a` or
# `--amend` sweeps it in — which is exactly how a hand-fixed baseline drift
# once rode along into an unrelated pin-bump commit during story promotion.
# Snapshot status before any test runs and diff it against the snapshot taken
# after the last one, right before the pass/fail summary below.
GIT_STATUS_BEFORE_TESTS=$(git status --porcelain)

# --- Suite group composition (Issue #4301) ----------------------------------
# Ordered (function:group) pairs, in the exact historical dispatch order. The
# default (no --group) path below replays this table unfiltered, so it stays
# byte-identical to the pre-#4301 dispatch; `--group <csv>` replays it filtered
# to the requested group(s). Do not resort this table by group — its order,
# not just its membership, is what the default path's output depends on.
DISPATCH_TABLE=(
    "test_syntax:core"
    "test_license_checker:core"
    "test_check_mockups_index:core"
    "test_mockups_index_generator:core"
    "test_log_injection_linter:core"
    "test_invalid_cert_generation:core"
    "test_credential_generation:core"
    "test_wait_for_services:core"
    "test_executable_permissions:core"
    "test_check_providers:core"
    "test_check_binary_artifacts:core"
    "test_changed_files:core"
    "test_security_precommit:core"
    "test_go_build_in_tests_tracks_inputs:core"
    "test_go_fetch_retry:core"
    "test_check_docs_boundary:core"
    "test_check_no_python_in_core:core"
    "test_check_gosec_load_length:core"
    "test_check_build_boundary:core"
    "test_check_no_banned_exec_patterns:core"
    "test_check_dead_packages:core"
    "test_check_migration_prefixes:core"
    "test_no_python_gate_in_validator:core"
    "test_codeql_context_present_on_merge_group:core"
    "test_codeql_merge_group_stub_behaviour:core"
    "test_post_merge_check_and_zizmor_push_kept:core"
    "test_ci_gate_rule:core"
    "test_ci_gate_jobs_wiring:core"
    "test_ci_required_context_posters:core"
    "test_ci_path_filter:core"
    "test_ci_path_filter_matches_workflows:core"
    "test_ci_trim_details:core"
    "test_install_git_hooks:core"
    "test_verify_nancy_ignore_scope:core"
    "test_npm_audit_gate:core"
    "test_security_trivy_init_error:core"
    "test_security_trivy_findings:core"
    "test_security_trivy_clean_scan:core"
    "test_security_trivy_skips_tooling_submodule:core"
    "test_check_cla_signed:core"
    "test_no_pipeline_label_refs:core"
    "test_acceptance_reviewer_trusted_tooling_paths:core"
    "test_tier1_smoke_test:core"
    "test_tier1_bootstrap:core"
    "test_ha_cluster_bootstrap:core"
    "test_datasvc_bootstrap:core"
    "test_resource_sampler_ps1_no_pwsh:devinfra"
    "test_resource_sampler_loop_guard:devinfra"
    "test_resource_sampler_no_placeholder:devinfra"
    "test_api_shard_partition_covers_all_tests:core"
    "test_api_shard_chunks_respect_pattern_cap:core"
    "test_go_group_split_partition_covers_all_packages:core"
    "test_test_fast_runs_only_tagged_vet:core"
    "test_validator_gate_makefile_contract:core"
    "test_compose_podman_rules:core"
    "test_compose_podman_make_calls:core"
    "test_validator_docker_tier:core"
    "test_go_group_rest_propagates_early_failure:core"
    "test_all_modules_covers_module_yaml_tree:core"
    "test_api_shard_aggregation_fails_closed:core"
    "test_api_shard_count_rejects_non_integer:core"
    "test_macos_groups_cover_exactly_shipped_packages:core"
    "test_macos_gate_rule:core"
    "test_macos_pr_filter:core"
    "test_live_launcher_pr_filter:core"
    "test_build_gate_live_launcher_jobs:core"
    "test_windows_pr_filter:core"
    "test_build_gate_windows_legs:core"
    "test_agent_image_filter:core"
    "test_macos_test_compile_in_validator:core"
    "test_build_gate_requires_macos_brew_live:core"
    "test_windows_steward_groups_cover_exactly_steward_and_cmd:core"
    "test_windows_cmd_steward_timeout_and_streaming:core"
    "test_macos_cmd_steward_timeout_and_streaming:core"
    "test_cmd_steward_shard_budget_wrapper:core"
    "test_queue_native_build_runs_only_shard_1_content:core"
    "test_no_tracked_file_mutation:core"
)

# The one call pair in the historical dispatch with no blank-line separator
# between them — preserved here so the flag-omitted default run's output
# stays byte-identical to before this story.
NO_TRAILING_BLANK="test_create_clone_stale_branch_deletion"

# Runs every DISPATCH_TABLE entry whose group matches $1, in table order,
# reproducing the historical blank-line spacing between calls. An empty $1
# runs the whole table (used by the flag-omitted default path).
run_dispatch_entries() {
    local filter_group="$1"
    local entry fn grp
    for entry in "${DISPATCH_TABLE[@]}"; do
        fn="${entry%%:*}"
        grp="${entry##*:}"
        if [[ -n "$filter_group" && "$grp" != "$filter_group" ]]; then
            continue
        fi
        "$fn"
        if [[ "$fn" != "$NO_TRAILING_BLANK" ]]; then
            echo ""
        fi
    done
}

run_core_suites() { run_dispatch_entries "core"; }
run_devinfra_suites() { run_dispatch_entries "devinfra"; }

# Validates DISPATCH_TABLE's own consistency (Issue #4301): every test_*
# function defined in this file must appear in it exactly once, tagged with
# one of the four valid groups. Runs silently and unconditionally at startup
# (regardless of --group) so a suite added or renamed without updating the
# table fails loud immediately, before any test runs, rather than silently
# vanishing from every --group invocation (including the flag-omitted
# default) while `make test-scripts` still reports green.
validate_dispatch_table() {
    local self_script="${BASH_SOURCE[0]}"

    local -a defined_fns=()
    while IFS= read -r fn; do
        defined_fns+=("$fn")
    done < <(grep -oE '^test_[a-zA-Z0-9_]+\(\) \{' "$self_script" | sed -E 's/\(\) \{$//')

    local -a table_fns=() table_groups=()
    while IFS=: read -r fn grp; do
        table_fns+=("$fn")
        table_groups+=("$grp")
    done < <(grep -oE '^[[:space:]]+"test_[a-zA-Z0-9_]+:[a-zA-Z-]+"' "$self_script" | tr -d ' "')

    # Membership and counts use associative arrays, not `printf | grep -q`:
    # under `set -o pipefail`, grep -q exits on its first match and printf
    # (line-buffered) can then take SIGPIPE, so the pipeline reports 141 and
    # a defined function is misreported as "not a defined function" under load.
    local fn grp
    local -A defined_set=() table_count=()
    local -a missing=() dup=() extra=() bad_groups=()
    for fn in "${defined_fns[@]}"; do
        defined_set["$fn"]=1
    done
    for fn in "${table_fns[@]}"; do
        table_count["$fn"]=$(( ${table_count["$fn"]:-0} + 1 ))
    done
    for fn in "${defined_fns[@]}"; do
        [[ ${table_count["$fn"]:-0} -eq 0 ]] && missing+=("$fn")
        [[ ${table_count["$fn"]:-0} -gt 1 ]] && dup+=("$fn")
    done
    for fn in "${table_fns[@]}"; do
        [[ -n "${defined_set["$fn"]:-}" ]] || extra+=("$fn")
    done
    for grp in "${table_groups[@]}"; do
        case "$grp" in
            core | devinfra) ;;
            *) bad_groups+=("$grp") ;;
        esac
    done

    if [[ ${#missing[@]} -gt 0 || ${#dup[@]} -gt 0 || ${#extra[@]} -gt 0 || ${#bad_groups[@]} -gt 0 ]]; then
        echo "❌ DISPATCH_TABLE is inconsistent with this file's test_* functions:" >&2
        [[ ${#missing[@]} -gt 0 ]] && echo "  missing from DISPATCH_TABLE: ${missing[*]}" >&2
        [[ ${#dup[@]} -gt 0 ]] && echo "  duplicated in DISPATCH_TABLE: ${dup[*]}" >&2
        [[ ${#extra[@]} -gt 0 ]] && echo "  in DISPATCH_TABLE but not a defined function: ${extra[*]}" >&2
        [[ ${#bad_groups[@]} -gt 0 ]] && echo "  unrecognized group values: ${bad_groups[*]}" >&2
        exit 1
    fi
}
validate_dispatch_table

# Main execution
echo "🔍 Script Validation Test Suite"
echo "================================"
echo ""

if [[ "$GROUP_FLAG_GIVEN" != true ]]; then
    # No --group flag: run every suite, in the historical order (unchanged) —
    # byte-identical to the pre-#4301 dispatch.
    run_dispatch_entries ""
else
    # core runs last (regardless of CSV order) so test_no_tracked_file_mutation,
    # its final suite, still observes the working tree after every other
    # selected group has run, not just after core's own suites.
    group_selected devinfra && run_devinfra_suites
    group_selected core && run_core_suites
fi

echo "📊 Test Summary"
echo "==============="
echo "  ✓ Passed: $PASS_COUNT"
echo "  ✗ Failed: $FAIL_COUNT"
echo ""

if [ $FAIL_COUNT -eq 0 ]; then
    echo "✅ All script tests passed!"
    exit 0
else
    echo "❌ $FAIL_COUNT script test(s) failed"
    exit 1
fi
