#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# security-precommit_test.sh — runs the real `make security-precommit` target
# against throwaway git repositories and asserts what reaches gitleaks.
#
# Each fixture is an origin with a develop branch that carries this
# repository's Makefile, scripts/changed-files.sh, scripts/gitleaks-scan-change.sh
# and .gitleaks.toml, plus a clone in which a change is made. The target runs
# with CFGMS_VALIDATOR=1, the validator's setting (truffleHog is skipped there,
# so nothing leaves the host).
#
# Beyond plain secrets, the fixtures cover content git would not diff as text
# (a -diff attribute, a NUL-prefixed file, a textconv driver; staged and
# committed) and a change that tries to configure its own gate (.gitleaks.toml
# allowlist, .gitleaksignore, gitleaks:allow, no base config).
#
# The fake credential is generated at run time from /dev/urandom in the
# scratch repositories; no token-shaped string is stored in this file. A token
# holding a stopword of the base .gitleaks.toml (gitleaks drops such a finding)
# is never used: the stopwords are read from that file, and the suite fails
# before any fixture when they cannot be read.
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

# read_stopwords FILE prints, one per line and in lower case, the stopwords of
# the top-level [allowlist] table of a gitleaks config. It fails when the file
# cannot be read or the list is missing or empty.
read_stopwords() {
    local words
    [[ -r "$1" ]] || return 1
    words=$(awk '
        /^[[:space:]]*\[/ && !in_list {
            in_allowlist = ($0 ~ /^[[:space:]]*\[allowlist\][[:space:]]*(#.*)?$/)
        }
        in_allowlist && !in_list && /^[[:space:]]*stopwords[[:space:]]*=[[:space:]]*\[/ {
            in_list = 1
            sub(/^[^[]*\[/, "")
        }
        in_list {
            # Walk the line: a quoted string is a word, # starts a comment
            # (the rest of the line), and ] closes the list.
            line = $0
            while (match(line, /"[^"]*"|\047[^\047]*\047|#|\]/)) {
                tok = substr(line, RSTART, RLENGTH)
                if (tok == "#") break
                if (tok == "]") { in_list = 0; break }
                word = substr(tok, 2, length(tok) - 2)
                if (word != "") print word
                line = substr(line, RSTART + RLENGTH)
            }
        }
    ' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]') || return 1
    [[ -n "$words" ]] || return 1
    printf '%s\n' "$words"
}

# has_stopword STRING succeeds when STRING, in lower case, contains one of
# STOPWORDS, the comparison gitleaks makes before it drops a finding.
has_stopword() {
    local lower word
    lower=$(printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]')
    while IFS= read -r word; do
        [[ -n "$word" && "$lower" == *"$word"* ]] && return 0
    done <<<"$STOPWORDS"
    return 1
}

# fake_token prints a random string in the shape of a GitHub personal access
# token (a default gitleaks rule). It is generated here, never stored. A token
# holding a stopword is drawn again; without stopwords it prints nothing and
# fails.
fake_token() {
    local raw token tries=0
    if [[ -z "${STOPWORDS:-}" ]]; then
        echo "fake_token: no gitleaks stopwords loaded; refusing to make a token" >&2
        return 1
    fi
    while [[ $tries -lt 100 ]]; do
        tries=$((tries + 1))
        raw=$(head -c 96 /dev/urandom | base64 | tr -d '\n' | LC_ALL=C tr -dc 'A-Za-z0-9')
        token=$(printf '%s_%s' "ghp" "${raw:0:36}")
        if ! has_stopword "$token"; then
            printf '%s' "$token"
            return 0
        fi
    done
    echo "fake_token: every token drawn held a gitleaks stopword" >&2
    return 1
}

if ! STOPWORDS=$(read_stopwords "$REPO_ROOT/.gitleaks.toml"); then
    echo "[FAIL] could not read the [allowlist] stopwords from $REPO_ROOT/.gitleaks.toml; no fake token is made without them"
    exit 1
fi
# The self-check below runs a copy of this script against a config without
# stopwords and needs only the load above. It asks for that with an argument,
# not an environment variable, so a stray export cannot skip the fixtures.
if [[ "${1:-}" == "--stopword-load-only" ]]; then
    exit 0
fi

# new_clone prints a clone of a fresh origin whose develop carries the target's
# inputs; the clone is on branch feature at origin/develop. With the argument
# "no-config" the origin's develop has no .gitleaks.toml.
new_clone() {
    local origin clone
    origin="$(mktemp -d "$SCRATCH/origin.XXXXXX")"
    git -C "$origin" init -q -b develop
    mkdir -p "$origin/scripts" "$origin/config"
    cp "$REPO_ROOT/Makefile" "$origin/Makefile"
    cp "$REPO_ROOT/scripts/changed-files.sh" "$origin/scripts/changed-files.sh"
    cp "$REPO_ROOT/scripts/gitleaks-scan-change.sh" "$origin/scripts/gitleaks-scan-change.sh"
    if [[ "${1:-}" != "no-config" ]]; then
        cp "$REPO_ROOT/.gitleaks.toml" "$origin/.gitleaks.toml"
    fi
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
# NUL bytes (gitleaks echoes a finding's line, redacted) are dropped from OUT.
run_target() {
    RC=0
    CFGMS_VALIDATOR=1 make --no-print-directory -C "$1" security-precommit >"$SCRATCH/out" 2>&1 || RC=$?
    OUT=$(tr -d '\0' <"$SCRATCH/out")
}

# Blocked because gitleaks reported a finding, not because a scan errored.
expect_blocked() {
    if [[ $RC -ne 0 && "$OUT" == *"SECRETS DETECTED"* && "$OUT" == *"leaks found:"* ]]; then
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

# --- Content git would not show as text -------------------------------------
# gitleaks reads `git log -p`, and git obeys the change's own .gitattributes.
# A path marked -diff, or a file holding a NUL byte, would be diffed as
# "Binary files differ" with no content; a textconv driver would rewrite it.

# write_secret DIR KIND: KIND "diff-attr" marks *.env -diff and writes the
# secret to config/leak.env; "nul" writes it after three NUL bytes to
# config/leak.dat; "textconv" maps *.env to a textconv driver that prints
# nothing and writes the secret to config/leak.env.
write_secret() {
    local c="$1"
    case "$2" in
        diff-attr)
            echo '*.env -diff' >"$c/.gitattributes"
            printf 'token=%s\n' "$(fake_token)" >"$c/config/leak.env"
            ;;
        nul)
            printf '\0\0\0token=%s\n' "$(fake_token)" >"$c/config/leak.dat"
            ;;
        textconv)
            echo '*.env diff=hide' >"$c/.gitattributes"
            git -C "$c" config diff.hide.textconv true
            printf 'token=%s\n' "$(fake_token)" >"$c/config/leak.env"
            ;;
    esac
}

# run_dev_scan DIR: runs the scan script as a developer's pre-commit does (no
# CFGMS_VALIDATOR; gitleaks reads the working tree, where git applies the
# change's .gitattributes). The script is called directly, so truffleHog never
# runs. Sets RC and OUT.
run_dev_scan() {
    local mb
    RC=0
    mb=$(git -C "$1" merge-base HEAD refs/remotes/origin/develop)
    (cd "$1" && env -u CFGMS_VALIDATOR bash scripts/gitleaks-scan-change.sh "$mb") >"$SCRATCH/out" 2>&1 || RC=$?
    OUT=$(tr -d '\0' <"$SCRATCH/out")
}

expect_dev_found() {
    if [[ $RC -eq 1 && "$OUT" == *"leaks found:"* ]]; then
        _pass "$1 (developer pre-commit)"
    else
        _fail "$1 (developer pre-commit, rc=$RC)"
        echo "$OUT" | tail -15 | sed 's/^/    /'
    fi
}

# Each hidden-content case runs both as the validator (make, CFGMS_VALIDATOR=1)
# and as a developer's pre-commit.
test_hidden_staged() {
    local c; c=$(new_clone)
    write_secret "$c" "$1"
    git -C "$c" add -A
    run_target "$c"
    expect_blocked "$2"
    run_dev_scan "$c"
    expect_dev_found "$2"
}

test_hidden_committed() {
    local c; c=$(new_clone)
    write_secret "$c" "$1"
    commit_all "$c" hidden
    run_target "$c"
    expect_blocked "$2"
    run_dev_scan "$c"
    expect_dev_found "$2"
}

# --- The change does not configure its own gate (validator) -----------------

# The change adds its own path to the global allowlist in .gitleaks.toml.
test_candidate_allowlist_ignored() {
    local c; c=$(new_clone)
    sed -i "s|^paths = \[\$|paths = [ '''config/.*''',|" "$c/.gitleaks.toml"
    if ! grep -qF "paths = [ '''config/.*'''," "$c/.gitleaks.toml"; then
        _fail "fixture setup: the .gitleaks.toml allowlist edit did not apply"
        return
    fi
    printf 'token=%s\n' "$(fake_token)" >"$c/config/leak.env"
    commit_all "$c" allowlist
    run_target "$c"
    expect_blocked "a change that allowlists its own secret in .gitleaks.toml is still blocked in the validator"
}

# The change ignores its own finding through .gitleaksignore.
test_candidate_gitleaksignore_ignored() {
    local c; c=$(new_clone)
    printf 'token=%s\n' "$(fake_token)" >"$c/config/leak.env"
    commit_all "$c" secret
    printf '%s:config/leak.env:github-pat:1\n' "$(git -C "$c" rev-parse HEAD)" >"$c/.gitleaksignore"
    commit_all "$c" ignore
    run_target "$c"
    expect_blocked "a change that lists its own finding in .gitleaksignore is still blocked in the validator"
}

# The change marks its secret with an inline gitleaks:allow comment.
test_inline_allow_ignored() {
    local c; c=$(new_clone)
    printf 'token=%s # gitleaks:allow\n' "$(fake_token)" >"$c/config/leak.env"
    commit_all "$c" allow
    run_target "$c"
    expect_blocked "a secret with an inline gitleaks:allow comment is still blocked in the validator"
}

# No .gitleaks.toml on the base branch: the validator fails closed rather than
# reading the change's copy or gitleaks' defaults.
test_missing_base_config_fails() {
    local c; c=$(new_clone no-config)
    cp "$REPO_ROOT/.gitleaks.toml" "$c/.gitleaks.toml"
    commit_all "$c" config
    run_target "$c"
    if [[ $RC -ne 0 && "$OUT" == *"could not read .gitleaks.toml from refs/remotes/origin/develop"* ]]; then
        _pass "a base branch without .gitleaks.toml fails the validator scan"
    else
        _fail "missing base .gitleaks.toml: rc=$RC"
        echo "$OUT" | tail -15 | sed 's/^/    /'
    fi
}

# The base config's path allowlists still apply in both scans: a secret in an
# allowlisted test fixture path is not reported.
test_allowlisted_path_passes() {
    local c; c=$(new_clone)
    mkdir -p "$c/features/demo"
    printf 'package demo\n\nconst tok = "%s"\n' "$(fake_token)" >"$c/features/demo/fixture_test.go"
    commit_all "$c" fixture
    mkdir -p "$c/features/staged"
    printf 'package staged\n\nconst tok = "%s"\n' "$(fake_token)" >"$c/features/staged/fixture_test.go"
    git -C "$c" add -A
    run_target "$c"
    if [[ $RC -eq 0 && "$OUT" == *"PRE-COMMIT SECRET SCAN PASSED"* ]]; then
        _pass "the base config's path allowlist applies to the staged and committed scans"
    else
        _fail "allowlisted path: rc=$RC"
        echo "$OUT" | tail -15 | sed 's/^/    /'
    fi
}

# --- Self-check of the stopword filter (before any fixture) -----------------
# None of the strings below is token-shaped.

selfcheck_stopword_filter() {
    if has_stopword "xxTeStxx"; then
        _pass "self-check: a string holding a stopword in mixed case is refused"
    else
        _fail "self-check: has_stopword accepted xxTeStxx"
    fi
    if has_stopword "XXMOCKXX"; then
        _pass "self-check: a string holding a stopword in upper case is refused"
    else
        _fail "self-check: has_stopword accepted XXMOCKXX"
    fi
    if ! has_stopword "xxqzqzxx"; then
        _pass "self-check: a string with no stopword is accepted"
    else
        _fail "self-check: has_stopword refused xxqzqzxx"
    fi
    local tok
    tok=$(fake_token)
    if [[ -n "$tok" ]] && ! has_stopword "$tok"; then
        _pass "self-check: fake_token returns a token with no stopword"
    else
        _fail "self-check: fake_token returned an empty token or one holding a stopword"
    fi
    # Every character a token can hold is a stopword here, so every draw must
    # be refused: fake_token gives up and prints nothing.
    local rc=0 every
    every=$(printf '%s\n' 0 1 2 3 4 5 6 7 8 9 a b c d e f g h i j k l m n o p q r s t u v w x y z _)
    tok=$(STOPWORDS="$every" fake_token 2>/dev/null) || rc=$?
    if [[ $rc -ne 0 && -z "$tok" ]]; then
        _pass "self-check: fake_token never returns a token that holds a stopword"
    else
        _fail "self-check: fake_token returned a token holding a stopword (rc=$rc)"
    fi
}

# The stopwords cannot be read: the reader fails, fake_token makes no token,
# and the suite stops before any fixture.
selfcheck_unreadable_stopwords() {
    local dir out rc
    dir="$(mktemp -d "$SCRATCH/stopwords.XXXXXX")"
    printf '[allowlist]\npaths = []\n' >"$dir/none.toml"
    printf '[allowlist]\nstopwords = []\n' >"$dir/empty.toml"
    printf '[[rules]]\nid = "r"\n[rules.allowlist]\nstopwords = ["xx"]\n[allowlist]\npaths = []\n' >"$dir/rule-only.toml"
    # A ] inside a comment does not end the list early.
    printf '[allowlist]\nstopwords = [\n    "aa", # was [bb]\n    # "cc"\n    "dd",\n]\n' >"$dir/comments.toml"
    out=$(read_stopwords "$dir/comments.toml" | tr '\n' ' ') || true
    if [[ "$out" == "aa dd " ]]; then
        _pass "self-check: read_stopwords reads every word of a list with comments"
    else
        _fail "self-check: read_stopwords read [$out] from a list with comments"
    fi
    local f
    for f in missing none empty rule-only; do
        if read_stopwords "$dir/$f.toml" >/dev/null; then
            _fail "self-check: read_stopwords accepted a config with no [allowlist] stopwords ($f)"
        else
            _pass "self-check: read_stopwords fails on a config with no [allowlist] stopwords ($f)"
        fi
    done

    rc=0
    out=$(STOPWORDS="" fake_token 2>/dev/null) || rc=$?
    if [[ $rc -ne 0 && -z "$out" ]]; then
        _pass "self-check: fake_token makes no token when no stopwords are loaded"
    else
        _fail "self-check: fake_token made a token without stopwords (rc=$rc)"
    fi

    # The whole suite, from a copy whose repository root has a .gitleaks.toml
    # without the stopwords list, fails at load.
    mkdir -p "$dir/repo/scripts"
    cp "${BASH_SOURCE[0]}" "$dir/repo/scripts/security-precommit_test.sh"
    sed 's/^stopwords[[:space:]]*=/stopwords_removed =/' "$REPO_ROOT/.gitleaks.toml" >"$dir/repo/.gitleaks.toml"
    if ! grep -q '^stopwords_removed =' "$dir/repo/.gitleaks.toml"; then
        _fail "self-check setup: the stopwords key edit did not apply"
        return
    fi
    rc=0
    out=$(bash "$dir/repo/scripts/security-precommit_test.sh" --stopword-load-only 2>&1) || rc=$?
    if [[ $rc -eq 1 && "$out" == *"could not read the [allowlist] stopwords"* ]]; then
        _pass "self-check: the suite fails when .gitleaks.toml has no stopwords list"
    else
        _fail "self-check: the suite did not fail without a stopwords list (rc=$rc)"
        echo "$out" | tail -5 | sed 's/^/    /'
    fi
}

selfcheck_stopword_filter
selfcheck_unreadable_stopwords

test_clean_change_passes
test_secret_added_then_removed
test_secret_with_rename
test_secret_in_merge_commit
test_staged_secret
test_changed_files_failure_fails
test_hidden_staged diff-attr "a staged secret in a path marked -diff is found"
test_hidden_committed diff-attr "a committed secret in a path marked -diff is found"
test_hidden_staged nul "a staged secret in a NUL-prefixed binary file is found"
test_hidden_committed nul "a committed secret in a NUL-prefixed binary file is found"
test_hidden_staged textconv "a staged secret behind a textconv diff driver is found"
test_hidden_committed textconv "a committed secret behind a textconv diff driver is found"
test_candidate_allowlist_ignored
test_candidate_gitleaksignore_ignored
test_inline_allow_ignored
test_missing_base_config_fails
test_allowlisted_path_passes

echo ""
echo "security-precommit_test.sh: ${PASS_COUNT} passed, ${FAIL_COUNT} failed"
[[ $FAIL_COUNT -eq 0 ]]
