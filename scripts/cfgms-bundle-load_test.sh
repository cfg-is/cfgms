#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# cfgms-bundle-load_test.sh — Tests for the EXIT trap of scripts/cfgms-bundle-load.
#
# Each case runs in a bash process of its own: the test writes a small driver
# script into its temp directory and runs it with `bash --noprofile --norc`.
# The driver sources cfgms-bundle-load, writes the value of CFGMS_ADMIN_BUNDLE
# and the content of that file to record files, does the action of the case and
# exits. The test then checks which files are left.
#
# The OS keychain tool is replaced by a stub `secret-tool` on PATH that prints
# a fixed dummy string, so the test needs no keychain and no real bundle. It
# runs the Linux branch of the script and skips on every other OS.
#
# Usage:
#   bash scripts/cfgms-bundle-load_test.sh
#
# Exit codes: 0 = all cases passed (or skipped: not Linux), 1 = any case failed

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE_LOAD="${SCRIPT_DIR}/cfgms-bundle-load"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "SKIP: cfgms-bundle-load_test.sh runs the Linux branch of the script; this OS is $(uname -s)"
    exit 0
fi

PASS=0
FAIL=0

pass() { echo "PASS: $1"; ((PASS++)) || true; }
fail() { echo "FAIL: $1"; ((FAIL++)) || true; }

DUMMY_BUNDLE="dummy-bundle-for-test"

TEST_DIR="$(mktemp -d)"
STUB_DIR="${TEST_DIR}/bin"
mkdir -p "$STUB_DIR"

# is_bundle_temp_path reports whether a path has the form of a temp file that
# cfgms-bundle-load creates. Assertions and the cleanup use it, so an empty or
# wrong record can neither pass a "file is gone" check nor get a file removed.
is_bundle_temp_path() {
    [[ "$1" == /tmp/cfgms-bundle-*.yaml && "${1#/tmp/}" != */* ]]
}

# cleanup removes every temp file a record file names (a failing case leaves
# its bundle temp file behind) and then the test's own directory.
cleanup() {
    local record path
    for record in "$TEST_DIR"/*/record*; do
        [[ -f "$record" ]] || continue
        path="$(<"$record")"
        if is_bundle_temp_path "$path"; then
            rm -f -- "$path"
        fi
    done
    rm -rf -- "$TEST_DIR"
}
trap cleanup EXIT

# Stand-in for the OS keychain tool: answers the one lookup the script makes.
cat > "${STUB_DIR}/secret-tool" <<'STUB'
#!/usr/bin/env bash
if [[ "$*" == "lookup service cfgms bundle admin" ]]; then
    printf '%s' "dummy-bundle-for-test"
    exit 0
fi
exit 1
STUB
chmod +x "${STUB_DIR}/secret-tool"

# The drivers read these; nothing of the caller's bundle setup may leak in.
export BUNDLE_LOAD
export PATH="${STUB_DIR}:${PATH}"
unset CFGMS_ADMIN_BUNDLE BASH_ENV

# new_case creates the directory of a case, sets CASE_DIR and DRIVER, and
# exports CASE_DIR for the driver.
new_case() {
    CASE_DIR="${TEST_DIR}/$1"
    DRIVER="${CASE_DIR}/driver.sh"
    mkdir -p "$CASE_DIR"
    export CASE_DIR
}

# run_driver runs the driver of the current case in a bash process of its own.
# Output goes to ${CASE_DIR}/output; the exit status is in DRIVER_RC.
run_driver() {
    DRIVER_RC=0
    bash --noprofile --norc "$DRIVER" > "${CASE_DIR}/output" 2>&1 || DRIVER_RC=$?
}

# check_loaded_then_removed asserts, for one record file of the current case,
# that the driver saw a real bundle temp file (the recorded path has the
# script's form and the copied content is the stub's dummy string) and that
# this file is gone now that the driver has exited.
#   $1 = case label, $2 = record file name, $3 = content file name
check_loaded_then_removed() {
    local label="$1" record="${CASE_DIR}/$2" content="${CASE_DIR}/$3"
    local path=""
    [[ -f "$record" ]] && path="$(<"$record")"

    if ! is_bundle_temp_path "$path"; then
        fail "${label}: no bundle temp file path recorded (got '${path}')"
        echo "  driver output:"; sed 's/^/    /' "${CASE_DIR}/output"
        return
    fi
    if [[ ! -f "$content" || "$(<"$content")" != "$DUMMY_BUNDLE" ]]; then
        fail "${label}: temp file ${path} did not hold the stub's bundle while the driver ran"
        return
    fi
    if [[ -e "$path" ]]; then
        fail "${label}: temp file ${path} still exists after the shell exited"
        return
    fi
    pass "${label}: temp file held the bundle and was removed at exit"
}

# check_driver_ok asserts the driver exited with status 0.
check_driver_ok() {
    if [[ "$DRIVER_RC" -eq 0 ]]; then
        pass "$1: driver exited 0"
    else
        fail "$1: driver exited ${DRIVER_RC}"
        echo "  driver output:"; sed 's/^/    /' "${CASE_DIR}/output"
    fi
}

# ── Case: plain exit ──────────────────────────────────────────────────────────

new_case plain-exit
cat > "$DRIVER" <<'DRIVER'
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 0
DRIVER
run_driver
check_driver_ok "plain exit"
check_loaded_then_removed "plain exit" record content

# ── Case: unset ───────────────────────────────────────────────────────────────

new_case unset
cat > "$DRIVER" <<'DRIVER'
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
unset CFGMS_ADMIN_BUNDLE
exit 0
DRIVER
run_driver
check_driver_ok "unset"
check_loaded_then_removed "unset" record content

# ── Case: repointed ───────────────────────────────────────────────────────────

new_case repointed
cat > "$DRIVER" <<'DRIVER'
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
printf '%s\n' "not the script's file" > "$CASE_DIR/other.yaml"
CFGMS_ADMIN_BUNDLE="$CASE_DIR/other.yaml"
exit 0
DRIVER
run_driver
check_driver_ok "repointed"
check_loaded_then_removed "repointed" record content
if [[ -f "${CASE_DIR}/other.yaml" ]]; then
    pass "repointed: other.yaml still exists"
else
    fail "repointed: other.yaml was removed at exit"
fi

# ── Case: existing trap ───────────────────────────────────────────────────────

new_case existing-trap
MARKER_QUOTED="$(printf '%q' "${CASE_DIR}/marker")"
{
    printf 'trap %s EXIT\n' "'touch ${MARKER_QUOTED}'"
    cat <<'DRIVER'
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 0
DRIVER
} > "$DRIVER"
run_driver
check_driver_ok "existing trap"
check_loaded_then_removed "existing trap" record content
if [[ -f "${CASE_DIR}/marker" ]]; then
    pass "existing trap: the caller's EXIT trap still ran"
else
    fail "existing trap: the caller's EXIT trap did not run (marker file missing)"
fi

# ── Case: existing trap with quotes and two lines ─────────────────────────────
# `trap -p` prints each single quote of the command as '\''. The script has to
# turn that back into the command as the caller wrote it: single quotes, double
# quotes, a variable that is read at exit, and a second line.

new_case existing-trap-quoted
cat > "$DRIVER" <<'DRIVER'
trap 'touch "$CASE_DIR"/'\''quoted marker'\''
touch "$CASE_DIR/second-line"' EXIT
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 0
DRIVER
run_driver
check_driver_ok "existing trap, quoted"
check_loaded_then_removed "existing trap, quoted" record content
if [[ -f "${CASE_DIR}/quoted marker" && -f "${CASE_DIR}/second-line" ]]; then
    pass "existing trap, quoted: both lines of the caller's EXIT trap ran"
else
    fail "existing trap, quoted: the caller's EXIT trap did not run as written"
    echo "  driver output:"; sed 's/^/    /' "${CASE_DIR}/output"
fi

# ── Case: existing trap sees the exit status ──────────────────────────────────
# In an EXIT trap, `$?` is the status the shell exits with. The caller's trap
# must still see it after the script has put its own command in front, and the
# shell must still exit with it.

new_case existing-trap-status
cat > "$DRIVER" <<'DRIVER'
trap 'printf "%s\n" "$?" > "$CASE_DIR/status"' EXIT
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 7
DRIVER
run_driver
check_loaded_then_removed "existing trap sees the exit status" record content
if [[ -f "${CASE_DIR}/status" && "$(<"${CASE_DIR}/status")" == "7" && "$DRIVER_RC" -eq 7 ]]; then
    pass "existing trap sees the exit status: the caller's trap saw 7 and the shell exited 7"
else
    fail "existing trap sees the exit status: trap saw '$(cat "${CASE_DIR}/status" 2>/dev/null)', shell exited ${DRIVER_RC}, expected 7 and 7"
fi

# ── Case: existing trap sees the exit status under set -e ─────────────────────
# With `set -e` a command that fails ends the shell, and a non-zero status
# inside the EXIT trap could end the trap early. The script is sourced twice
# here, so two of its commands stand in front of the caller's trap.

new_case existing-trap-status-errexit
cat > "$DRIVER" <<'DRIVER'
set -e
trap 'printf "%s\n" "$?" > "$CASE_DIR/status"' EXIT
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-1"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-1"
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-2"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-2"
(exit 7)
printf '%s\n' "reached" > "$CASE_DIR/after-failure"
DRIVER
run_driver
check_loaded_then_removed "existing trap sees the exit status under set -e, first file" record-1 content-1
check_loaded_then_removed "existing trap sees the exit status under set -e, second file" record-2 content-2
if [[ -e "${CASE_DIR}/after-failure" ]]; then
    fail "existing trap sees the exit status under set -e: the driver ran on after the failing command"
elif [[ -f "${CASE_DIR}/status" && "$(<"${CASE_DIR}/status")" == "7" && "$DRIVER_RC" -eq 7 ]]; then
    pass "existing trap sees the exit status under set -e: the caller's trap saw 7 and the shell exited 7"
else
    fail "existing trap sees the exit status under set -e: trap saw '$(cat "${CASE_DIR}/status" 2>/dev/null)', shell exited ${DRIVER_RC}, expected 7 and 7"
fi

# ── Case: existing trap calls exit ────────────────────────────────────────────
# A caller's trap may end the shell itself. The temp file must be removed
# before that, and the status the caller's trap chooses must be the one the
# shell exits with.

new_case existing-trap-exits
cat > "$DRIVER" <<'DRIVER'
trap 'printf "%s\n" "$?" > "$CASE_DIR/status"; exit 9' EXIT
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 4
DRIVER
run_driver
check_loaded_then_removed "existing trap calls exit" record content
if [[ -f "${CASE_DIR}/status" && "$(<"${CASE_DIR}/status")" == "4" && "$DRIVER_RC" -eq 9 ]]; then
    pass "existing trap calls exit: the caller's trap saw 4 and the shell exited 9"
else
    fail "existing trap calls exit: trap saw '$(cat "${CASE_DIR}/status" 2>/dev/null)', shell exited ${DRIVER_RC}, expected 4 and 9"
fi

# ── Case: existing trap does not parse ────────────────────────────────────────
# A caller's trap with a syntax error fails at exit, with or without the
# script. It must not keep the temp file from being removed.

new_case existing-trap-broken
cat > "$DRIVER" <<'DRIVER'
trap "echo unbalanced'" EXIT
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 0
DRIVER
run_driver
check_loaded_then_removed "existing trap does not parse" record content

# ── Case: sourced in a subshell ───────────────────────────────────────────────
# In a subshell bash still prints the EXIT trap of the parent shell, but the
# subshell does not run it. The script must not make the subshell run it: the
# parent's trap runs once, when the parent exits. The temp file belongs to the
# subshell and is removed when the subshell exits.

new_case subshell
cat > "$DRIVER" <<'DRIVER'
trap 'printf "%s\n" "parent trap" >> "$CASE_DIR/parent-trap-runs"' EXIT
(
    source "$BUNDLE_LOAD"
    printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
    cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
)
if [[ -e "$(<"$CASE_DIR/record")" ]]; then
    printf '%s\n' "still there" > "$CASE_DIR/after-subshell"
else
    printf '%s\n' "removed" > "$CASE_DIR/after-subshell"
fi
exit 0
DRIVER
run_driver
check_driver_ok "sourced in a subshell"
check_loaded_then_removed "sourced in a subshell" record content
if [[ -f "${CASE_DIR}/after-subshell" && "$(<"${CASE_DIR}/after-subshell")" == "removed" ]]; then
    pass "sourced in a subshell: the temp file was removed when the subshell exited"
else
    fail "sourced in a subshell: the temp file was not removed when the subshell exited"
fi
if [[ -f "${CASE_DIR}/parent-trap-runs" && "$(wc -l < "${CASE_DIR}/parent-trap-runs")" -eq 1 ]]; then
    pass "sourced in a subshell: the parent's EXIT trap ran once"
else
    fail "sourced in a subshell: the parent's EXIT trap ran $(wc -l < "${CASE_DIR}/parent-trap-runs" 2>/dev/null || echo 0) times, expected 1"
fi

# ── Case: sourced twice in a subshell ─────────────────────────────────────────
# The second run in the same subshell must keep the removal the first run
# registered there, and still not run the parent's trap. A third run one
# subshell deeper must not take over the removal of the outer files: they are
# still there when the inner subshell has exited.

new_case subshell-twice
cat > "$DRIVER" <<'DRIVER'
trap 'printf "%s\n" "parent trap" >> "$CASE_DIR/parent-trap-runs"' EXIT
(
    source "$BUNDLE_LOAD"
    printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-1"
    cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-1"
    source "$BUNDLE_LOAD"
    printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-2"
    cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-2"
    (
        source "$BUNDLE_LOAD"
        printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-3"
        cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-3"
    )
    if [[ -f "$(<"$CASE_DIR/record-1")" && -f "$(<"$CASE_DIR/record-2")" && ! -e "$(<"$CASE_DIR/record-3")" ]]; then
        printf '%s\n' "outer kept, inner removed" > "$CASE_DIR/after-inner"
    fi
)
exit 0
DRIVER
run_driver
check_driver_ok "sourced twice in a subshell"
check_loaded_then_removed "sourced twice in a subshell, first file" record-1 content-1
check_loaded_then_removed "sourced twice in a subshell, second file" record-2 content-2
check_loaded_then_removed "sourced twice in a subshell, file of the inner subshell" record-3 content-3
if [[ -f "${CASE_DIR}/after-inner" ]]; then
    pass "sourced twice in a subshell: the inner subshell removed its own file and left the outer two"
else
    fail "sourced twice in a subshell: after the inner subshell, the outer files were gone or the inner file was left"
fi
if [[ -f "${CASE_DIR}/parent-trap-runs" && "$(wc -l < "${CASE_DIR}/parent-trap-runs")" -eq 1 ]]; then
    pass "sourced twice in a subshell: the parent's EXIT trap ran once"
else
    fail "sourced twice in a subshell: the parent's EXIT trap ran $(wc -l < "${CASE_DIR}/parent-trap-runs" 2>/dev/null || echo 0) times, expected 1"
fi

# ── Case: subshell of a shell that loaded the bundle ──────────────────────────
# The parent's own removal trap is shown in the subshell too. A run in the
# subshell must not take it over: the parent's temp file has to be there until
# the parent exits.

new_case subshell-of-loaded-shell
cat > "$DRIVER" <<'DRIVER'
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-1"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-1"
(
    source "$BUNDLE_LOAD"
    printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-2"
    cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-2"
)
if [[ -f "$CFGMS_ADMIN_BUNDLE" && ! -e "$(<"$CASE_DIR/record-2")" ]]; then
    printf '%s\n' "parent kept, subshell removed" > "$CASE_DIR/after-subshell"
fi
exit 0
DRIVER
run_driver
check_driver_ok "subshell of a shell that loaded the bundle"
check_loaded_then_removed "subshell of a shell that loaded the bundle, parent file" record-1 content-1
check_loaded_then_removed "subshell of a shell that loaded the bundle, subshell file" record-2 content-2
if [[ -f "${CASE_DIR}/after-subshell" ]]; then
    pass "subshell of a shell that loaded the bundle: the parent's file outlived the subshell"
else
    fail "subshell of a shell that loaded the bundle: the subshell removed the parent's file, or left its own"
fi

# ── Case: sourced twice ───────────────────────────────────────────────────────

new_case sourced-twice
cat > "$DRIVER" <<'DRIVER'
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-1"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-1"
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-2"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-2"
exit 0
DRIVER
run_driver
check_driver_ok "sourced twice"
check_loaded_then_removed "sourced twice, first file" record-1 content-1
check_loaded_then_removed "sourced twice, second file" record-2 content-2
if [[ -f "${CASE_DIR}/record-1" && -f "${CASE_DIR}/record-2" \
      && "$(<"${CASE_DIR}/record-1")" != "$(<"${CASE_DIR}/record-2")" ]]; then
    pass "sourced twice: each run created a temp file of its own"
else
    fail "sourced twice: the two runs did not record two different temp files"
fi

# ── Case: exit status ─────────────────────────────────────────────────────────
# The trap must not change the status the shell exits with.

new_case exit-status
cat > "$DRIVER" <<'DRIVER'
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 7
DRIVER
run_driver
check_loaded_then_removed "exit status" record content
if [[ "$DRIVER_RC" -eq 7 ]]; then
    pass "exit status: the shell's exit status 7 is kept"
else
    fail "exit status: expected 7, got ${DRIVER_RC}"
fi

# ── Case: noclobber ───────────────────────────────────────────────────────────
# A shell with `set -o noclobber` refuses `>` onto an existing file. The script
# writes into the file mktemp created, so it must still load the bundle there.

new_case noclobber
cat > "$DRIVER" <<'DRIVER'
trap 'touch "$CASE_DIR/marker"' EXIT
set -o noclobber
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 0
DRIVER
run_driver
check_driver_ok "noclobber"
check_loaded_then_removed "noclobber" record content
if [[ -f "${CASE_DIR}/marker" ]]; then
    pass "noclobber: the caller's EXIT trap still ran"
else
    fail "noclobber: the caller's EXIT trap did not run (marker file missing)"
fi

# ── Case: posix mode ──────────────────────────────────────────────────────────
# In posix mode bash prints `trap -- - EXIT` when no EXIT trap is set. That is
# not an existing trap: no message about a replaced trap, and the second run
# still keeps the removal of the first.

new_case posix-mode
cat > "$DRIVER" <<'DRIVER'
set -o posix
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-1"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-1"
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record-2"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content-2"
exit 0
DRIVER
run_driver
check_driver_ok "posix mode"
check_loaded_then_removed "posix mode, first file" record-1 content-1
check_loaded_then_removed "posix mode, second file" record-2 content-2
if grep -q 'EXIT trap' "${CASE_DIR}/output"; then
    fail "posix mode: the script reported a replaced EXIT trap although none was set"
    echo "  driver output:"; sed 's/^/    /' "${CASE_DIR}/output"
else
    pass "posix mode: no message about a replaced EXIT trap"
fi

# ── Case: helper variables ────────────────────────────────────────────────────
# The script runs in the caller's shell; it must leave none of its helper
# variables (all named _cfgms_*) behind.

new_case helper-variables
cat > "$DRIVER" <<'DRIVER'
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
compgen -A variable _cfgms_ > "$CASE_DIR/leaked"
exit 0
DRIVER
run_driver
check_driver_ok "helper variables"
check_loaded_then_removed "helper variables" record content
if [[ -f "${CASE_DIR}/leaked" && ! -s "${CASE_DIR}/leaked" ]]; then
    pass "helper variables: no _cfgms_* variable is left in the shell"
else
    fail "helper variables: left in the shell: $(tr '\n' ' ' < "${CASE_DIR}/leaked" 2>/dev/null || echo '(no record)')"
fi

# ── Case: unreadable existing trap ────────────────────────────────────────────
# bash prints a trap whose whole command is one single quote as \' and not in
# the '...' form. The script cannot recover that command: it must say so and
# still remove its own temp file.

new_case unreadable-trap
cat > "$DRIVER" <<'DRIVER'
trap "'" EXIT
source "$BUNDLE_LOAD"
printf '%s\n' "$CFGMS_ADMIN_BUNDLE" > "$CASE_DIR/record"
cp "$CFGMS_ADMIN_BUNDLE" "$CASE_DIR/content"
exit 0
DRIVER
run_driver
check_driver_ok "unreadable existing trap"
check_loaded_then_removed "unreadable existing trap" record content
if grep -q 'cfgms-bundle-load: .*EXIT trap' "${CASE_DIR}/output"; then
    pass "unreadable existing trap: the script reported that the trap is replaced"
else
    fail "unreadable existing trap: no message about the replaced trap"
    echo "  driver output:"; sed 's/^/    /' "${CASE_DIR}/output"
fi

# ── Case: mktemp fails ────────────────────────────────────────────────────────
# With no temp file there is nothing to load and nothing to remove: the script
# must stop with status 1, export nothing and leave the caller's trap alone.

new_case mktemp-fails
FAIL_BIN="${CASE_DIR}/bin"
mkdir -p "$FAIL_BIN"
cat > "${FAIL_BIN}/mktemp" <<'STUB'
#!/usr/bin/env bash
echo "mktemp: stub failure" >&2
exit 1
STUB
chmod +x "${FAIL_BIN}/mktemp"
cat > "$DRIVER" <<'DRIVER'
trap 'touch "$CASE_DIR/marker"' EXIT
PATH="$CASE_DIR/bin:$PATH"
source "$BUNDLE_LOAD"
printf '%s\n' "$?" > "$CASE_DIR/source-rc"
printf '%s\n' "${CFGMS_ADMIN_BUNDLE-<unset>}" > "$CASE_DIR/bundle-var"
trap -p EXIT > "$CASE_DIR/trap-after"
compgen -A variable _cfgms_ > "$CASE_DIR/leaked"
exit 0
DRIVER
run_driver
check_driver_ok "mktemp fails"
if [[ -f "${CASE_DIR}/source-rc" && "$(<"${CASE_DIR}/source-rc")" == "1" ]]; then
    pass "mktemp fails: sourcing returned 1"
else
    fail "mktemp fails: sourcing did not return 1"
    echo "  driver output:"; sed 's/^/    /' "${CASE_DIR}/output"
fi
if [[ -f "${CASE_DIR}/bundle-var" && "$(<"${CASE_DIR}/bundle-var")" == "<unset>" ]]; then
    pass "mktemp fails: CFGMS_ADMIN_BUNDLE is not set"
else
    fail "mktemp fails: CFGMS_ADMIN_BUNDLE was set to '$(cat "${CASE_DIR}/bundle-var" 2>/dev/null)'"
fi
if [[ -f "${CASE_DIR}/trap-after" \
      && "$(<"${CASE_DIR}/trap-after")" == "trap -- 'touch \"\$CASE_DIR/marker\"' EXIT" \
      && -f "${CASE_DIR}/marker" ]]; then
    pass "mktemp fails: the caller's EXIT trap is unchanged and ran"
else
    fail "mktemp fails: the caller's EXIT trap was changed: $(cat "${CASE_DIR}/trap-after" 2>/dev/null)"
fi
if [[ -f "${CASE_DIR}/leaked" && ! -s "${CASE_DIR}/leaked" ]]; then
    pass "mktemp fails: no _cfgms_* variable is left in the shell"
else
    fail "mktemp fails: left in the shell: $(tr '\n' ' ' < "${CASE_DIR}/leaked" 2>/dev/null || echo '(no record)')"
fi

# ── Case: bundle write fails ──────────────────────────────────────────────────
# mktemp is replaced by a stub that names a link to /dev/full, where every
# write fails. The script must stop with status 1, export nothing and remove
# the path at once (not only at exit); the caller's trap must still run.

new_case write-fails
FAIL_BIN="${CASE_DIR}/bin"
mkdir -p "$FAIL_BIN"
cat > "${FAIL_BIN}/mktemp" <<'STUB'
#!/usr/bin/env bash
ln -s /dev/full "${CASE_DIR}/cfgms-bundle-stub.yaml"
printf '%s\n' "${CASE_DIR}/cfgms-bundle-stub.yaml"
STUB
chmod +x "${FAIL_BIN}/mktemp"
cat > "$DRIVER" <<'DRIVER'
trap 'touch "$CASE_DIR/marker"' EXIT
PATH="$CASE_DIR/bin:$PATH"
source "$BUNDLE_LOAD"
printf '%s\n' "$?" > "$CASE_DIR/source-rc"
printf '%s\n' "${CFGMS_ADMIN_BUNDLE-<unset>}" > "$CASE_DIR/bundle-var"
if [[ -L "$CASE_DIR/cfgms-bundle-stub.yaml" ]]; then
    printf '%s\n' "still there" > "$CASE_DIR/after-source"
else
    printf '%s\n' "removed" > "$CASE_DIR/after-source"
fi
compgen -A variable _cfgms_ > "$CASE_DIR/leaked"
exit 0
DRIVER
if [[ ! -c /dev/full ]]; then
    fail "bundle write fails: /dev/full is not there, the case cannot make the write fail"
else
    run_driver
    check_driver_ok "bundle write fails"
    if [[ -f "${CASE_DIR}/source-rc" && "$(<"${CASE_DIR}/source-rc")" == "1" ]]; then
        pass "bundle write fails: sourcing returned 1"
    else
        fail "bundle write fails: sourcing did not return 1"
        echo "  driver output:"; sed 's/^/    /' "${CASE_DIR}/output"
    fi
    if [[ -f "${CASE_DIR}/bundle-var" && "$(<"${CASE_DIR}/bundle-var")" == "<unset>" ]]; then
        pass "bundle write fails: CFGMS_ADMIN_BUNDLE is not set"
    else
        fail "bundle write fails: CFGMS_ADMIN_BUNDLE was set to '$(cat "${CASE_DIR}/bundle-var" 2>/dev/null)'"
    fi
    if [[ -f "${CASE_DIR}/after-source" && "$(<"${CASE_DIR}/after-source")" == "removed" ]]; then
        pass "bundle write fails: the path was removed before the script returned"
    else
        fail "bundle write fails: the path was still there after the script returned"
    fi
    if [[ -f "${CASE_DIR}/marker" ]]; then
        pass "bundle write fails: the caller's EXIT trap still ran"
    else
        fail "bundle write fails: the caller's EXIT trap did not run (marker file missing)"
    fi
    if [[ -f "${CASE_DIR}/leaked" && ! -s "${CASE_DIR}/leaked" ]]; then
        pass "bundle write fails: no _cfgms_* variable is left in the shell"
    else
        fail "bundle write fails: left in the shell: $(tr '\n' ' ' < "${CASE_DIR}/leaked" 2>/dev/null || echo '(no record)')"
    fi
fi

# ── Summary ───────────────────────────────────────────────────────────────────

echo ""
echo "Results: ${PASS} passed, ${FAIL} failed"
if [[ "$FAIL" -gt 0 ]]; then
    exit 1
fi
exit 0
