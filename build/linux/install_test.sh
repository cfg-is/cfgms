#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# install_test.sh — Tests for build/linux/install.sh.
#
# Requires: openssl (for cert generation and fingerprint computation)
#
# Usage:
#   bash build/linux/install_test.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SH="$SCRIPT_DIR/install.sh"

PASS=0
FAIL=0

pass() { echo "PASS: $1"; ((PASS++)) || true; }
fail() { echo "FAIL: $1"; ((FAIL++)) || true; }

# ── Generate a test CA cert ───────────────────────────────────────────────────

CERT_DIR="$(mktemp -d)"
trap 'rm -rf "$CERT_DIR"' EXIT

openssl req -x509 -newkey ed25519 \
    -keyout "$CERT_DIR/ca.key" \
    -out "$CERT_DIR/ca.crt" \
    -days 1 -noenc \
    -subj "/CN=test-ca" 2>/dev/null

# Correct fingerprint: lowercase hex, no colons (matches marker.go format).
CORRECT_FP="$(openssl x509 -noout -fingerprint -sha256 -in "$CERT_DIR/ca.crt" 2>/dev/null \
    | sed 's/.*=//; s/://g' | tr '[:upper:]' '[:lower:]')"

# ── Helpers ───────────────────────────────────────────────────────────────────

# make_install_dir populates a temp directory with install.sh and a mock
# cfgms-steward binary. The mock writes the --controller-ca file to the expected
# location under CFGMS_INSTALL_PREFIX so tests can verify cert placement.
make_install_dir() {
    local dir="$1"
    cp "$INSTALL_SH" "$dir/install.sh"
    chmod +x "$dir/install.sh"

    cat > "$dir/cfgms-steward" <<'MOCK'
#!/usr/bin/env bash
# Mock cfgms-steward: simulates cert placement under CFGMS_INSTALL_PREFIX.
CA_CERT_SRC=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        install)   shift ;;
        --controller-ca) CA_CERT_SRC="$2"; shift 2 ;;
        *)         shift ;;
    esac
done
if [[ -n "$CA_CERT_SRC" ]]; then
    PREFIX="${CFGMS_INSTALL_PREFIX:-}"
    DEST="${PREFIX}/etc/cfgms/controller-ca.crt"
    mkdir -p "$(dirname "$DEST")"
    cp "$CA_CERT_SRC" "$DEST"
fi
exit 0
MOCK
    chmod +x "$dir/cfgms-steward"
}

# make_token_file DIR writes a 0600 registration token file owned by the current
# user into DIR and prints its path.
make_token_file() {
    local path="$1/regtoken"
    (umask 077 && printf '%s' "tok-test" > "$path")
    echo "$path"
}

# run_install executes install.sh from DIR with CFGMS_INSTALL_PREFIX set to
# PREFIX. Additional positional arguments are forwarded to install.sh.
# After the call, LAST_EXIT and LAST_OUTPUT are set.
LAST_EXIT=0
LAST_OUTPUT=""
run_install() {
    local dir="$1"
    local prefix="${2:-}"
    shift 2
    LAST_EXIT=0
    LAST_OUTPUT="$(CFGMS_INSTALL_PREFIX="$prefix" bash "$dir/install.sh" "$@" 2>&1)" \
        || LAST_EXIT=$?
}

# ── Test 1: Missing --regtoken-file exits 1 with usage message ────────────────────

T1="$(mktemp -d)"
make_install_dir "$T1"

run_install "$T1" ""

if [[ $LAST_EXIT -eq 1 ]] && echo "$LAST_OUTPUT" | grep -qi "regtoken"; then
    pass "test1: missing --regtoken-file exits 1 with usage message"
else
    fail "test1: expected exit 1 and 'regtoken' in output (exit=$LAST_EXIT output='$LAST_OUTPUT')"
fi
rm -rf "$T1"

# ── Test 2: Fingerprint mismatch exits 1 and does not write the cert ─────────

T2="$(mktemp -d)"
T2_PREFIX="$(mktemp -d)"
make_install_dir "$T2"
cp "$CERT_DIR/ca.crt" "$T2/ca.crt"

WRONG_FP="0000000000000000000000000000000000000000000000000000000000000000"
run_install "$T2" "$T2_PREFIX" --regtoken-file "$(make_token_file "$T2")" --fingerprint "$WRONG_FP"

T2_CERT="$T2_PREFIX/etc/cfgms/controller-ca.crt"
if [[ $LAST_EXIT -eq 1 ]] && [[ ! -f "$T2_CERT" ]]; then
    pass "test2: fingerprint mismatch exits 1 and does not write the cert"
else
    fail "test2: expected exit 1 and no cert at $T2_CERT (exit=$LAST_EXIT cert_exists=$([ -f "$T2_CERT" ] && echo yes || echo no))"
fi
rm -rf "$T2" "$T2_PREFIX"

# ── Test 3: Correct fingerprint exits 0 and writes cert to prefixed path ─────

T3="$(mktemp -d)"
T3_PREFIX="$(mktemp -d)"
make_install_dir "$T3"
cp "$CERT_DIR/ca.crt" "$T3/ca.crt"

run_install "$T3" "$T3_PREFIX" --regtoken-file "$(make_token_file "$T3")" --fingerprint "$CORRECT_FP"

T3_CERT="$T3_PREFIX/etc/cfgms/controller-ca.crt"
if [[ $LAST_EXIT -eq 0 ]] && [[ -f "$T3_CERT" ]]; then
    pass "test3: correct fingerprint exits 0 and writes cert to prefixed path"
else
    fail "test3: expected exit 0 and cert at $T3_CERT (exit=$LAST_EXIT cert_exists=$([ -f "$T3_CERT" ] && echo yes || echo no))"
fi
rm -rf "$T3" "$T3_PREFIX"

# ── Test 4: Interactive mode with 'y' proceeds and exits 0 ───────────────────

T4="$(mktemp -d)"
T4_PREFIX="$(mktemp -d)"
make_install_dir "$T4"
cp "$CERT_DIR/ca.crt" "$T4/ca.crt"

LAST_EXIT=0
LAST_OUTPUT="$(echo "y" | CFGMS_INSTALL_PREFIX="$T4_PREFIX" bash "$T4/install.sh" \
    --regtoken-file "$(make_token_file "$T4")" 2>&1)" || LAST_EXIT=$?

if [[ $LAST_EXIT -eq 0 ]]; then
    pass "test4: interactive 'y' exits 0"
else
    fail "test4: expected exit 0 for interactive 'y' (exit=$LAST_EXIT output='$LAST_OUTPUT')"
fi
rm -rf "$T4" "$T4_PREFIX"

# ── Test 5: Interactive mode with 'N' exits 1 ────────────────────────────────

T5="$(mktemp -d)"
T5_PREFIX="$(mktemp -d)"
make_install_dir "$T5"
cp "$CERT_DIR/ca.crt" "$T5/ca.crt"

LAST_EXIT=0
LAST_OUTPUT="$(echo "N" | CFGMS_INSTALL_PREFIX="$T5_PREFIX" bash "$T5/install.sh" \
    --regtoken-file "$(make_token_file "$T5")" 2>&1)" || LAST_EXIT=$?

if [[ $LAST_EXIT -eq 1 ]] && echo "$LAST_OUTPUT" | grep -q "aborted"; then
    pass "test5: interactive 'N' exits 1 with abort message"
else
    fail "test5: expected exit 1 and 'aborted' message for 'N' (exit=$LAST_EXIT output='$LAST_OUTPUT')"
fi
rm -rf "$T5" "$T5_PREFIX"

# ── Test 6: Interactive mode with empty input exits 1 ────────────────────────

T6="$(mktemp -d)"
T6_PREFIX="$(mktemp -d)"
make_install_dir "$T6"
cp "$CERT_DIR/ca.crt" "$T6/ca.crt"

LAST_EXIT=0
LAST_OUTPUT="$(echo "" | CFGMS_INSTALL_PREFIX="$T6_PREFIX" bash "$T6/install.sh" \
    --regtoken-file "$(make_token_file "$T6")" 2>&1)" || LAST_EXIT=$?

if [[ $LAST_EXIT -eq 1 ]] && echo "$LAST_OUTPUT" | grep -q "aborted"; then
    pass "test6: interactive empty input exits 1 with abort message"
else
    fail "test6: expected exit 1 and 'aborted' message for empty input (exit=$LAST_EXIT output='$LAST_OUTPUT')"
fi
rm -rf "$T6" "$T6_PREFIX"

# ── Test 7: --controller-ca explicit path overrides ./ca.crt default ─────────

T7="$(mktemp -d)"
T7_PREFIX="$(mktemp -d)"
make_install_dir "$T7"
# No ca.crt in $T7 — pass --controller-ca explicitly.

run_install "$T7" "$T7_PREFIX" \
    --regtoken-file "$(make_token_file "$T7")" \
    --fingerprint "$CORRECT_FP" \
    --controller-ca "$CERT_DIR/ca.crt"

T7_CERT="$T7_PREFIX/etc/cfgms/controller-ca.crt"
if [[ $LAST_EXIT -eq 0 ]] && [[ -f "$T7_CERT" ]]; then
    pass "test7: explicit --controller-ca path works and writes cert to prefixed path"
else
    fail "test7: expected exit 0 and cert at $T7_CERT (exit=$LAST_EXIT cert_exists=$([ -f "$T7_CERT" ] && echo yes || echo no))"
fi
rm -rf "$T7" "$T7_PREFIX"

# ── Test 8 & 9: Version-stamping ldflags round-trip ──────────────────────────
#
# Builds cfgms-steward twice using the same ldflags pattern as STEWARD_BUILD_FLAGS:
# once with VERSION injected, once with the pre-story default (0.5.0-dev).
# Requires: go toolchain available on PATH.

REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
VERSION_BIN_DIR="$(mktemp -d)"

TEST_VERSION="v1.9.9-test-stamp"
PLACEHOLDER_KEY="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

# Test 8: build with injected VERSION and assert --version reports it.
STAMPED_LDFLAGS="-s -w -X main.ControllerURL=https://localhost:9080 -X main.SecurityProfile=public-beta -X github.com/cfgis/cfgms/pkg/version.Version=${TEST_VERSION} -X github.com/cfgis/cfgms/pkg/modules/trust.cfgmsPublisherPublicKey=${PLACEHOLDER_KEY}"
if go build \
    -trimpath \
    -ldflags "$STAMPED_LDFLAGS" \
    -o "$VERSION_BIN_DIR/cfgms-steward-stamped" \
    "$REPO_ROOT/cmd/steward" 2>/dev/null; then
    VERSION_OUT="$("$VERSION_BIN_DIR/cfgms-steward-stamped" --version 2>/dev/null || true)"
    if echo "$VERSION_OUT" | grep -q "$TEST_VERSION"; then
        pass "test8: injected VERSION stamps into --version output"
    else
        fail "test8: --version should contain '$TEST_VERSION' (got: '$VERSION_OUT')"
    fi
else
    fail "test8: go build failed for stamped binary"
fi

# Test 9: build with default VERSION (0.5.0-dev) and assert --version is unchanged.
DEFAULT_LDFLAGS="-s -w -X main.ControllerURL=https://localhost:9080 -X main.SecurityProfile=public-beta -X github.com/cfgis/cfgms/pkg/version.Version=0.5.0-dev -X github.com/cfgis/cfgms/pkg/modules/trust.cfgmsPublisherPublicKey=${PLACEHOLDER_KEY}"
if go build \
    -trimpath \
    -ldflags "$DEFAULT_LDFLAGS" \
    -o "$VERSION_BIN_DIR/cfgms-steward-default" \
    "$REPO_ROOT/cmd/steward" 2>/dev/null; then
    DEFAULT_OUT="$("$VERSION_BIN_DIR/cfgms-steward-default" --version 2>/dev/null || true)"
    if echo "$DEFAULT_OUT" | grep -q "0.5.0-dev"; then
        pass "test9: default build version matches pre-story baseline (0.5.0-dev)"
    else
        fail "test9: --version should contain '0.5.0-dev' for default build (got: '$DEFAULT_OUT')"
    fi
else
    fail "test9: go build failed for default binary"
fi

# Test 9b: the controller root CA fingerprint list is stamped via ldflags and
# shows on the status "Root CA:" line; a build without it prints "none".
ROOT_FP_A="$(printf 'ab%.0s' $(seq 32))"
ROOT_FP_B="$(printf '01%.0s' $(seq 32))"
ROOT_LDFLAGS="$DEFAULT_LDFLAGS -X main.ControllerRootFingerprints=${ROOT_FP_A},${ROOT_FP_B}"
if go build -trimpath -ldflags "$ROOT_LDFLAGS" -o "$VERSION_BIN_DIR/cfgms-steward-rootfp" "$REPO_ROOT/cmd/steward" 2>/dev/null; then
    ROOT_OUT="$(env -i "$VERSION_BIN_DIR/cfgms-steward-rootfp" status 2>/dev/null || true)"
    if echo "$ROOT_OUT" | grep -q "Root CA:.*${ROOT_FP_A},${ROOT_FP_B}"; then
        pass "test9b: root CA fingerprints stamp into status output"
    else
        fail "test9b: status should list baked fingerprints (got: '$ROOT_OUT')"
    fi
else
    fail "test9b: go build failed for root-fingerprint binary"
fi
NONE_OUT="$(env -i "$VERSION_BIN_DIR/cfgms-steward-default" status 2>/dev/null || true)"
if echo "$NONE_OUT" | grep -q "Root CA:.*none"; then
    pass "test9c: build without root fingerprints prints none"
else
    fail "test9c: status should print 'Root CA: none' (got: '$NONE_OUT')"
fi

# Test 9d: build-pkg.sh refuses a malformed root fingerprint before building.
for bad in "ABCDEF" "$(printf 'A%.0s' $(seq 64))" "${ROOT_FP_A},zz" "${ROOT_FP_A},${ROOT_FP_A},${ROOT_FP_A},${ROOT_FP_A},${ROOT_FP_A}"; do
    if PKG_OUT="$(CONTROLLER_ROOT_FPS="$bad" bash "$REPO_ROOT/build/darwin/build-pkg.sh" --binary-path /nonexistent 2>&1)"; then
        fail "test9d: build-pkg.sh accepted malformed CONTROLLER_ROOT_FPS '$bad'"
    elif echo "$PKG_OUT" | grep -q "CONTROLLER_ROOT_FPS must be"; then
        pass "test9d: build-pkg.sh refuses malformed CONTROLLER_ROOT_FPS"
    else
        fail "test9d: build-pkg.sh failed for the wrong reason on '$bad'"
    fi
done

# Test 9e: the Makefile refuses a malformed STEWARD_CONTROLLER_ROOT_FP and stamps a valid one.
if make -C "$REPO_ROOT" -n build-steward STEWARD_CONTROLLER_ROOT_FP="ABC" >/dev/null 2>&1; then
    fail "test9e: Makefile accepted malformed STEWARD_CONTROLLER_ROOT_FP"
else
    pass "test9e: Makefile refuses malformed STEWARD_CONTROLLER_ROOT_FP"
fi
# Capture the whole dry run before matching: piping make into `grep -q` lets
# grep exit at the first match, make then dies of SIGPIPE on its next write and
# pipefail turns the pipeline false. Checking make's own exit status also keeps
# a failed dry run from passing the "omits" check.
if T9E_STAMP_OUT="$(make -C "$REPO_ROOT" -n build-steward STEWARD_CONTROLLER_ROOT_FP="$ROOT_FP_A" 2>/dev/null)"; then
    if [[ "$T9E_STAMP_OUT" == *"main.ControllerRootFingerprints=${ROOT_FP_A}"* ]]; then
        pass "test9e: Makefile stamps STEWARD_CONTROLLER_ROOT_FP"
    else
        fail "test9e: Makefile should stamp STEWARD_CONTROLLER_ROOT_FP"
    fi
else
    fail "test9e: make -n build-steward failed (STEWARD_CONTROLLER_ROOT_FP set)"
fi
if T9E_UNSET_OUT="$(make -C "$REPO_ROOT" -n build-steward 2>/dev/null)"; then
    if [[ "$T9E_UNSET_OUT" == *"ControllerRootFingerprints"* ]]; then
        fail "test9e: Makefile stamped root fingerprints when unset"
    else
        pass "test9e: Makefile omits root fingerprints when unset"
    fi
else
    fail "test9e: make -n build-steward failed (STEWARD_CONTROLLER_ROOT_FP unset)"
fi

rm -rf "$VERSION_BIN_DIR"

# ── Test 10: stdlib modules are staged as bundle installation roots ──────────
# install.sh used to skip a missing source silently, so a staging change that
# installs nothing passed every other test. Assemble real roots with the signer
# (module.yaml + bundle.yaml sidecar + binary) and assert what lands on disk.

T10="$(mktemp -d)"
T10_PREFIX="$(mktemp -d)"
make_install_dir "$T10"
SIGNER_BIN="$T10/sign-module-bundle"
if ! (cd "$REPO_ROOT" && go build -o "$SIGNER_BIN" ./scripts/sign-module-bundle); then
    fail "test10: could not build scripts/sign-module-bundle"
else
    printf '#!/bin/sh\nexit 0\n' > "$T10/stub-module-bin"
    T10_MODULES=()
    for mdir in "$REPO_ROOT"/features/modules/stdlib/*/; do
        T10_MODULES+=("$(basename "$mdir")")
    done
    T10_ASSEMBLED=1
    for m in "${T10_MODULES[@]}"; do
        "$SIGNER_BIN" assemble \
            --manifest "$REPO_ROOT/features/modules/stdlib/$m/module.yaml" \
            --binary "$T10/stub-module-bin" \
            --os linux --arch amd64 \
            --out "$T10/modules/$m" >/dev/null 2>&1 || T10_ASSEMBLED=0
    done
    run_install "$T10" "$T10_PREFIX" --regtoken-file "$(make_token_file "$T10")"
    T10_OK=1
    T10_UID="$(id -u)"
    T10_ROOT="$T10_PREFIX/usr/local/lib/cfgms/modules"
    for m in "${T10_MODULES[@]}"; do
        [[ -f "$T10_ROOT/$m/module.yaml" ]] || T10_OK=0
        [[ -f "$T10_ROOT/$m/bundle.yaml" ]] || T10_OK=0
        [[ -x "$T10_ROOT/$m/cfgms-module-$m" ]] || T10_OK=0
        # Byte-for-byte manifest: the content hash covers it.
        cmp -s "$REPO_ROOT/features/modules/stdlib/$m/module.yaml" "$T10_ROOT/$m/module.yaml" || T10_OK=0
        # No flat binary left beside the roots.
        [[ ! -e "$T10_ROOT/cfgms-module-$m" ]] || T10_OK=0
        # Ownership: every installed entry belongs to the installing user (root
        # under sudo), never inherited from the extracted source tree.
        while IFS= read -r -d '' f; do
            [[ "$(stat -c '%u' "$f")" == "$T10_UID" ]] || T10_OK=0
        done < <(find "$T10_ROOT/$m" -print0)
        # Modes: exactly what the assembler set, no group/other write bits.
        [[ "$(stat -c '%a' "$T10_ROOT/$m")" == "755" ]] || T10_OK=0
        [[ "$(stat -c '%a' "$T10_ROOT/$m/cfgms-module-$m")" == "755" ]] || T10_OK=0
        [[ "$(stat -c '%a' "$T10_ROOT/$m/module.yaml")" == "644" ]] || T10_OK=0
        [[ "$(stat -c '%a' "$T10_ROOT/$m/bundle.yaml")" == "644" ]] || T10_OK=0
    done
    if [[ $T10_ASSEMBLED -eq 1 && ${#T10_MODULES[@]} -gt 0 && $LAST_EXIT -eq 0 && $T10_OK -eq 1 ]]; then
        pass "test10: stdlib bundle roots staged (module.yaml, bundle.yaml, binary) for ${#T10_MODULES[@]} modules"
    else
        fail "test10: bundle roots not staged correctly (assembled=$T10_ASSEMBLED exit=$LAST_EXIT ok=$T10_OK modules=${#T10_MODULES[@]})"
    fi
fi
rm -rf "$T10" "$T10_PREFIX"

# ── Tests 11-14: registration token is passed by file, never on argv ────────
# A stub cfgms-steward records its arguments and the content of the file given
# to --regtoken-file, and where that file lives, so the tests can prove the token
# value never appears in argv and that a temporary file is removed afterwards.

make_recording_dir() {
    local dir="$1"
    make_install_dir "$dir"
    cat > "$dir/cfgms-steward" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$(dirname "$0")/args.txt"
while [[ $# -gt 0 ]]; do
    if [[ "$1" == "--regtoken-file" ]]; then
        cp "$2" "$(dirname "$0")/token-seen.txt"
        printf '%s' "$2" > "$(dirname "$0")/token-path.txt"
        stat -c '%a' "$2" > "$(dirname "$0")/token-mode.txt"
    fi
    shift
done
exit 0
STUB
    chmod +x "$dir/cfgms-steward"
}

TOKEN_FIXTURE="fixture-value-for-argv-test"

# Test 11: --regtoken is refused with a message naming --regtoken-file; the stub never runs.
T11="$(mktemp -d)"; T11_PREFIX="$(mktemp -d)"
make_recording_dir "$T11"
run_install "$T11" "$T11_PREFIX" --regtoken "$TOKEN_FIXTURE"
T11_EQ_OK=0
run_install "$T11" "$T11_PREFIX" "--regtoken=$TOKEN_FIXTURE"
[[ $LAST_EXIT -eq 1 ]] && T11_EQ_OK=1
run_install "$T11" "$T11_PREFIX" --regtoken "$TOKEN_FIXTURE"
if [[ $LAST_EXIT -eq 1 && $T11_EQ_OK -eq 1 ]] \
    && echo "$LAST_OUTPUT" | grep -q -- "--regtoken-file" \
    && ! echo "$LAST_OUTPUT" | grep -q -- "$TOKEN_FIXTURE" \
    && [[ ! -e "$T11/args.txt" ]]; then
    pass "test11: --regtoken exits 1 naming --regtoken-file; steward never invoked"
else
    fail "test11: --regtoken not refused (exit=$LAST_EXIT output='$LAST_OUTPUT')"
fi
rm -rf "$T11" "$T11_PREFIX"

# Test 12: --regtoken-file passes the operator's file through and never deletes it.
T12="$(mktemp -d)"; T12_PREFIX="$(mktemp -d)"
make_recording_dir "$T12"
printf '%s' "$TOKEN_FIXTURE" > "$T12/operator.token"; chmod 600 "$T12/operator.token"
run_install "$T12" "$T12_PREFIX" --regtoken-file "$T12/operator.token"
if [[ $LAST_EXIT -eq 0 ]] \
    && grep -qx -- "--regtoken-file" "$T12/args.txt" \
    && ! grep -q -- "$TOKEN_FIXTURE" "$T12/args.txt" \
    && [[ "$(cat "$T12/token-seen.txt")" == "$TOKEN_FIXTURE" ]] \
    && [[ -f "$T12/operator.token" ]]; then
    pass "test12: --regtoken-file used, token not in argv, operator file kept"
else
    fail "test12: --regtoken-file hand-off wrong (exit=$LAST_EXIT output='$LAST_OUTPUT')"
fi
rm -rf "$T12" "$T12_PREFIX"

# Test 13: both flags together is an error and the stub never runs.
T13="$(mktemp -d)"; T13_PREFIX="$(mktemp -d)"
make_recording_dir "$T13"
printf '%s' "$TOKEN_FIXTURE" > "$T13/operator.token"; chmod 600 "$T13/operator.token"
run_install "$T13" "$T13_PREFIX" --regtoken "$TOKEN_FIXTURE" --regtoken-file "$T13/operator.token"
if [[ $LAST_EXIT -ne 0 && ! -e "$T13/args.txt" ]] && ! echo "$LAST_OUTPUT" | grep -q -- "$TOKEN_FIXTURE"; then
    pass "test13: --regtoken with --regtoken-file fails"
else
    fail "test13: expected failure with both flags (exit=$LAST_EXIT output='$LAST_OUTPUT')"
fi
rm -rf "$T13" "$T13_PREFIX"

# Test 14: unsafe token files are refused before the steward runs.
T14="$(mktemp -d)"; T14_PREFIX="$(mktemp -d)"
make_recording_dir "$T14"
: > "$T14/empty.token"; chmod 600 "$T14/empty.token"
run_install "$T14" "$T14_PREFIX" --regtoken-file "$T14/empty.token"
T14_EMPTY_OK=0
[[ $LAST_EXIT -ne 0 && ! -e "$T14/args.txt" ]] && T14_EMPTY_OK=1

printf '%s' "$TOKEN_FIXTURE" > "$T14/open.token"; chmod 644 "$T14/open.token"
run_install "$T14" "$T14_PREFIX" --regtoken-file "$T14/open.token"
T14_MODE_OK=0
[[ $LAST_EXIT -ne 0 && ! -e "$T14/args.txt" ]] && ! echo "$LAST_OUTPUT" | grep -q -- "$TOKEN_FIXTURE" && T14_MODE_OK=1

T14_OWNER_OK=1
if [[ "$(id -u)" == "0" ]]; then
    printf '%s' "$TOKEN_FIXTURE" > "$T14/other.token"; chmod 600 "$T14/other.token"
    chown 65534 "$T14/other.token"
    run_install "$T14" "$T14_PREFIX" --regtoken-file "$T14/other.token"
    T14_OWNER_OK=0
    [[ $LAST_EXIT -ne 0 && ! -e "$T14/args.txt" ]] && ! echo "$LAST_OUTPUT" | grep -q -- "$TOKEN_FIXTURE" && T14_OWNER_OK=1
fi
if [[ $T14_EMPTY_OK -eq 1 && $T14_MODE_OK -eq 1 && $T14_OWNER_OK -eq 1 ]]; then
    pass "test14: empty, mode 0644 (and non-root-owned when root) token files refused"
else
    fail "test14: unsafe token file accepted (empty=$T14_EMPTY_OK mode=$T14_MODE_OK owner=$T14_OWNER_OK)"
fi
rm -rf "$T14" "$T14_PREFIX"

# ── Summary ───────────────────────────────────────────────────────────────────

echo ""
echo "Results: $PASS passed, $FAIL failed"

if [[ $FAIL -gt 0 ]]; then
    exit 1
fi
