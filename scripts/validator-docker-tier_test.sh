#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# Tests for scripts/validator-docker-tier.sh.
#
# The orchestrator cases put a fake `make` first on PATH; it logs its
# arguments and exits with a code chosen per target (FAKE_MAKE_FAIL). The
# builder cases source the script and call its functions. Nothing here needs
# Docker or podman.
#
# Usage: bash scripts/validator-docker-tier_test.sh

set -uo pipefail

# The cases set these themselves; a caller's values must not leak in.
unset CFGMS_DOCKER_TIER_SUITES CFGMS_TEST_CONTAINER_ENGINE DOCKER_BUILDKIT FAKE_MAKE_FAIL

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/validator-docker-tier.sh"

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

BIN="$TMP_ROOT/bin"
MAKE_LOG="$TMP_ROOT/make.log"
mkdir -p "$BIN"
cat >"$BIN/make" <<'FAKE'
#!/usr/bin/env bash
# Fake make: log the target, fail with exit 3 when it is listed in FAKE_MAKE_FAIL.
target="${*: -1}"
echo "$*" >>"$FAKE_MAKE_LOG"
for t in ${FAKE_MAKE_FAIL:-}; do
    [[ "$t" == "$target" ]] && exit 3
done
exit 0
FAKE
chmod +x "$BIN/make"

OUT=""
RC=0

# run_tier <args>... runs the real script as a child process with the fake make.
run_tier() {
    : >"$MAKE_LOG"
    OUT="$(PATH="$BIN:$PATH" FAKE_MAKE_LOG="$MAKE_LOG" bash "$SCRIPT" "$@" 2>&1)"
    RC=$?
}

expect() { # expect <label> <condition-rc>
    if [[ $2 -eq 0 ]]; then pass "$1"; else fail "$1; output: $OUT"; fi
}

has_line() { grep -qxF -- "$1" <<<"$2"; }

# make_targets prints the logged make targets, one per line.
make_targets() { awk '{print $NF}' "$MAKE_LOG"; }

suite_targets() { make_targets | grep '^test-validator-docker-'; }

summary_lines() { grep -E '^(PASS|FAIL) ' <<<"$OUT"; }

echo "orchestrator"

run_tier
[[ $RC -eq 0 ]]; expect "default: exit 0" $?
want=$'test-validator-docker-controller-integration\ntest-validator-docker-postgres\ntest-validator-docker-fleet\ntest-validator-docker-compat'
[[ "$(suite_targets)" == "$want" ]]; expect "default: four suites in order" $?
want=$(for s in controller-integration postgres fleet compat; do
    echo "test-validator-docker-$s"
    echo "test-transport-cleanup"
    echo "test-integration-cleanup"
done)
[[ "$(make_targets)" == "$want" ]]; expect "default: cleanup after every suite" $?
[[ "$(summary_lines | grep -c '^PASS ')" == 4 ]]; expect "default: four PASS lines" $?
has_line "PASS controller_integration" "$OUT" && has_line "PASS compat" "$OUT"; expect "default: PASS names use suite names" $?

FAKE_MAKE_FAIL="test-validator-docker-postgres" run_tier
export FAKE_MAKE_FAIL=""
[[ $RC -ne 0 ]]; expect "postgres fails: non-zero exit" $?
has_line "FAIL postgres (exit 3)" "$OUT"; expect "postgres fails: FAIL line with exit code" $?
[[ "$(summary_lines | grep -c '^PASS ')" == 3 ]]; expect "postgres fails: other three PASS" $?
[[ "$(suite_targets | wc -l)" == 4 ]]; expect "postgres fails: loop did not stop" $?

for s in controller_integration postgres fleet compat; do
    t="test-validator-docker-${s//_/-}"
    FAKE_MAKE_FAIL="$t" run_tier
    [[ $RC -eq 1 ]] && has_line "FAIL $s (exit 3)" "$OUT" && [[ "$(suite_targets | wc -l)" == 4 ]]
    expect "suite $s failing fails the script" $?
done

for c in test-transport-cleanup test-integration-cleanup; do
    FAKE_MAKE_FAIL="$c" run_tier
    [[ $RC -eq 1 && "$(summary_lines | grep -c '^FAIL .* (cleanup failed)$')" == 4 && "$(summary_lines | wc -l)" == 4 ]]
    expect "failing $c fails the script, one FAIL line per suite" $?
    [[ "$(make_targets | grep -c '^test-integration-cleanup$')" == 4 ]]
    expect "failing $c: integration cleanup still ran after every suite" $?
done

FAKE_MAKE_FAIL="test-validator-docker-fleet test-transport-cleanup" run_tier
has_line "FAIL fleet (exit 3; cleanup failed)" "$OUT" && [[ "$(summary_lines | wc -l)" == 4 ]]
expect "suite and cleanup failing: one combined FAIL line" $?

CFGMS_DOCKER_TIER_SUITES="fleet postgres" run_tier
[[ $RC -eq 0 ]]; expect "subset: exit 0" $?
[[ "$(suite_targets)" == $'test-validator-docker-fleet\ntest-validator-docker-postgres' ]]
expect "subset: only fleet then postgres" $?
[[ "$(summary_lines | wc -l)" == 2 ]]; expect "subset: two summary lines" $?

CFGMS_DOCKER_TIER_SUITES="postgres bogus" run_tier
[[ $RC -eq 2 ]]; expect "unknown name: exit 2" $?
grep -q 'bogus' <<<"$OUT"; expect "unknown name: output names it" $?
[[ ! -s "$MAKE_LOG" ]]; expect "unknown name: nothing ran" $?

CFGMS_DOCKER_TIER_SUITES="   " run_tier
[[ $RC -eq 2 && ! -s "$MAKE_LOG" ]]; expect "empty list: exit 2, nothing ran" $?

run_tier suite bogus
[[ $RC -eq 2 ]]; expect "suite bogus: exit 2" $?

CFGMS_TEST_CONTAINER_ENGINE=nerdctl run_tier
[[ $RC -eq 2 && ! -s "$MAKE_LOG" ]]; expect "unknown engine: exit 2, nothing ran" $?

echo "builders"

# in_script <code>: runs <code> in a subshell that has sourced the script.
in_script() {
    (
        # shellcheck disable=SC1090
        source "$SCRIPT"
        set +e
        eval "$1"
    ) 2>&1
}

OUT="$(XDG_RUNTIME_DIR=/run/user/4242 in_script 'runner_run_command podman /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
[[ "$OUT" == "podman run "* ]]; expect "podman: starts with podman run" $?
[[ "$OUT" == *" --userns=keep-id:uid=1001,gid=1001 "* ]]; expect "podman: keep-id userns" $?
[[ "$OUT" == *" -v /run/user/4242/podman.sock:/var/run/docker.sock "* ]]; expect "podman: socket mount" $?
[[ "$OUT" != *"--group-add"* ]]; expect "podman: no group-add" $?
[[ "$OUT" == *" cfgms-test-runner" ]]; expect "podman: ends with image" $?
[[ "$OUT" != *DOCKER_BUILDKIT* ]]; expect "podman: no BuildKit env when unset" $?
OUT="$(XDG_RUNTIME_DIR=/run/user/4242 DOCKER_BUILDKIT=0 in_script 'runner_run_command podman /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
[[ "$OUT" == *" -e DOCKER_BUILDKIT=0 "* && "$OUT" == *" cfgms-test-runner" ]]; expect "podman: BuildKit env passed when set" $?
OUT="$(XDG_RUNTIME_DIR= in_script 'runner_run_command podman /repo/x 999; echo "rc=$?"')"
[[ "$OUT" == *"rc=2" ]]; expect "podman: empty XDG_RUNTIME_DIR fails" $?

OUT="$(in_script 'runner_run_command docker /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
want="docker run --rm --network cfgms-test --group-add 999 -v /repo/x:/repo/x -v /var/run/docker.sock:/var/run/docker.sock -w /repo/x -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true cfgms-test-runner"
[[ "$OUT" == "$want" ]]; expect "docker: command equals the CI line" $?

OUT="$(in_script 'runner_test_script')"
ok=0
for needle in 'go test -v -race -timeout=10m' './test/integration/...' 'grep -v "test/integration$"' 'grep -v "test/integration/ha$"'; do
    grep -qF -- "$needle" <<<"$OUT" || ok=1
done
expect "runner script: go test line and package filters" $ok
! grep -q 'TestE2EScenarios' <<<"$OUT"; expect "runner script: no TestE2EScenarios" $?

FIX="$TMP_ROOT/fix"
mkdir -p "$FIX"
cat >"$FIX/A" <<'DF'
# comment
FROM --platform=linux/amd64 registry.example/go:1@digestA AS builder
RUN true
from registry.example/base:2@digestB
FROM Builder
FROM scratch
FROM registry.example/go:1@digestA
DF
cat >"$FIX/B" <<'DF'
FROM registry.example/base:2@digestB
FROM registry.example/other:3 AS final
FROM registry.example/go:1@digestA
DF
OUT="$(in_script "dockerfile_base_images '$FIX/A' '$FIX/B'")"
[[ "$OUT" == $'registry.example/go:1@digestA\nregistry.example/base:2@digestB\nregistry.example/other:3' ]]
expect "dockerfile_base_images: fixtures" $?

cd "$REPO_ROOT" || exit 1
files=(cmd/steward/Dockerfile cmd/steward/Dockerfile.debian cmd/controller/Dockerfile Dockerfile.test-runner)
want="$(awk '
    FNR == 1 { delete st }
    $1 == "FROM" {
        ref = ""; for (i = 2; i <= NF; i++) if ($i !~ /^--/) { ref = $i; break }
        if (!(ref in st) && !(ref in seen)) { seen[ref] = 1; print ref }
        if ($(i + 1) == "AS") st[$(i + 2)] = 1
    }' "${files[@]}")"
OUT="$(in_script "dockerfile_base_images ${files[*]}")"
[[ -n "$OUT" && "$OUT" == "$want" ]]; expect "dockerfile_base_images: real Dockerfiles match FROM lines" $?
bad=0
while IFS= read -r ref; do [[ "$ref" == *@* ]] || bad=1; done <<<"$OUT"
expect "dockerfile_base_images: every real ref is digest-pinned" $bad

# A fake engine: `image inspect` finds nothing, `pull` succeeds and is logged.
ENGINE_LOG="$TMP_ROOT/engine.log"
cat >"$BIN/fake-engine" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >>"$FAKE_ENGINE_LOG"
[[ "$1" == "image" ]] && exit 1
exit 0
FAKE
chmod +x "$BIN/fake-engine"
: >"$ENGINE_LOG"
OUT="$(PATH="$BIN:$PATH" FAKE_ENGINE_LOG="$ENGINE_LOG" in_script 'ENGINE=fake-engine; prepull_base_images; echo "rc=$?"')"
pulled="$(awk '$1 == "pull" {print $2}' "$ENGINE_LOG")"
[[ "$OUT" == *"rc=0" && -n "$pulled" && "$pulled" == "$want" ]]
expect "prepull: pulls every FROM image of the real Dockerfiles that is absent" $?
EMPTY="$TMP_ROOT/empty"
mkdir -p "$EMPTY"
: >"$ENGINE_LOG"
OUT="$(cd "$EMPTY" && PATH="$BIN:$PATH" FAKE_ENGINE_LOG="$ENGINE_LOG" in_script 'ENGINE=fake-engine; prepull_base_images; echo "rc=$?"')"
[[ "$OUT" == *"rc=1" && ! -s "$ENGINE_LOG" ]]; expect "prepull: no Dockerfiles fails, pulls nothing" $?
mkdir -p "$EMPTY/cmd/steward" "$EMPTY/cmd/controller"
for f in cmd/steward/Dockerfile cmd/steward/Dockerfile.debian cmd/controller/Dockerfile Dockerfile.test-runner; do
    printf 'ARG BASE\nFROM ${BASE}\n' >"$EMPTY/$f"
done
OUT="$(cd "$EMPTY" && PATH="$BIN:$PATH" FAKE_ENGINE_LOG="$ENGINE_LOG" in_script 'ENGINE=fake-engine; prepull_base_images; echo "rc=$?"')"
[[ "$OUT" == *"rc=1" && ! -s "$ENGINE_LOG" ]]; expect "prepull: unresolved build argument fails" $?

[[ "$(grep -c 'sha256:' "$SCRIPT")" == 0 ]]; expect "script has no hard-coded digest" $?

echo "compat floor tag"
REPO="$TMP_ROOT/repo"
mkdir -p "$REPO/test/compat"
(
    cd "$REPO" || exit 1
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
    git init -q . &&
        git config user.name tester && git config user.email tester@example.invalid &&
        git config commit.gpgsign false &&
        printf 'floor: v9.9.9\n' >test/compat/steward-support.yaml &&
        git add test/compat/steward-support.yaml && git commit -q -m init
) >/dev/null 2>&1
OUT="$(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null in_script 'compat_floor_tag_check; echo "rc=$?"')"
[[ "$OUT" == *"rc=1" && "$OUT" == *v9.9.9* && "$OUT" == *"git fetch --tags"* ]]; expect "floor tag missing: fails and says how to fix" $?
git -C "$REPO" tag v9.9.9
OUT="$(cd "$REPO" && GIT_CONFIG_GLOBAL=/dev/null in_script 'compat_floor_tag_check; echo "rc=$?"')"
[[ "$OUT" == "rc=0" ]]; expect "floor tag present: passes" $?

echo "static checks"
bash -n "$SCRIPT" && bash -n "${BASH_SOURCE[0]}"; expect "bash -n" $?
if command -v shellcheck >/dev/null 2>&1; then
    OUT="$(shellcheck "$SCRIPT" "${BASH_SOURCE[0]}" 2>&1)"
    expect "shellcheck" $?
else
    echo "  (shellcheck not installed; skipped)"
fi

echo ""
echo "validator-docker-tier_test: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
