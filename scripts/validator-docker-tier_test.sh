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
# The suite-body cases run the real script in suite mode as a child process
# against a fixture repo, with one fake tool symlinked as make, go, docker,
# podman, stat and sleep (and as the two schema-compat scripts). It logs every
# call, with the environment variables that matter, to one call log.
#
# Usage: bash scripts/validator-docker-tier_test.sh
#
# The file-wide shellcheck exceptions are deliberate: every case is a
# condition followed by `expect "<label>" $?` (SC2319), and in_script takes
# shell code in single quotes that the sourced script expands (SC2016).
# shellcheck disable=SC2319,SC2016

set -uo pipefail

# Git in the fixture repos must not read the caller's configuration, and a
# caller's GIT_DIR/GIT_WORK_TREE (a git hook exports them) must not point the
# fixture git calls at the caller's repository.
# shellcheck disable=SC2046
unset $(git rev-parse --local-env-vars)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

# The cases set these themselves; a caller's values must not leak in.
for v in $(compgen -e | grep -E '^(CFGMS_|FAKE_)'); do unset "$v"; done
unset DOCKER_BUILDKIT DOCKER_HOST XDG_RUNTIME_DIR COMPOSE_BAKE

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
# Unix socket paths are limited to ~100 characters, so the sockets live in a short dir.
SOCKS="$(mktemp -d /tmp/vdt.XXXXXX)"
trap 'rm -rf "$TMP_ROOT" "$SOCKS"' EXIT

# mksock <path> creates a unix socket file (it stays after the process exits).
mksock() {
    mkdir -p "$(dirname "$1")"
    python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$1"
    if [[ ! -S "$1" ]]; then
        echo "cannot create the unix socket $1 (python3 is needed); aborting" >&2
        exit 1
    fi
}
XDG_OK="$SOCKS/xdg"
SOCK_OK="$XDG_OK/podman/podman.sock"
mksock "$SOCK_OK"
SOCK_OTHER="$SOCKS/other.sock"
mksock "$SOCK_OTHER"
XDG_LEGACY="$SOCKS/legacy"
mksock "$XDG_LEGACY/podman.sock"
XDG_NONE="$SOCKS/none"
mkdir -p "$XDG_NONE"

BIN="$TMP_ROOT/bin"
MAKE_LOG="$TMP_ROOT/make.log"
DH_LOG="$TMP_ROOT/dh.log"
mkdir -p "$BIN"
cat >"$BIN/make" <<'FAKE'
#!/usr/bin/env bash
# Fake make: log the target, fail with exit 3 when it is listed in FAKE_MAKE_FAIL.
target="${*: -1}"
echo "$*" >>"$FAKE_MAKE_LOG"
echo "${DOCKER_HOST:-}" >>"$FAKE_DH_LOG"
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
    : >"$DH_LOG"
    OUT="$(PATH="$BIN:$PATH" FAKE_MAKE_LOG="$MAKE_LOG" FAKE_DH_LOG="$DH_LOG" bash "$SCRIPT" "$@" 2>&1)"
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

echo "orchestrator under podman"

CFGMS_TEST_CONTAINER_ENGINE=podman XDG_RUNTIME_DIR="$XDG_OK" run_tier
[[ $RC -eq 0 && "$(suite_targets | wc -l)" == 4 && "$(make_targets | wc -l)" == 12 ]]
expect "podman: all suites and cleanups ran" $?
[[ "$(wc -l <"$DH_LOG")" == 12 && "$(sort -u "$DH_LOG")" == "unix://$SOCK_OK" ]]
expect "podman: every suite and cleanup make call sees DOCKER_HOST=unix://<socket>" $?
CFGMS_TEST_CONTAINER_ENGINE=podman DOCKER_HOST="unix://$SOCK_OTHER" XDG_RUNTIME_DIR="$XDG_NONE" run_tier
[[ $RC -eq 0 && "$(sort -u "$DH_LOG")" == "unix://$SOCK_OTHER" ]]
expect "podman: DOCKER_HOST socket wins over XDG_RUNTIME_DIR" $?
run_tier
[[ $RC -eq 0 && "$(sort -u "$DH_LOG")" == "" ]]; expect "docker: DOCKER_HOST left unset for make calls" $?
CFGMS_TEST_CONTAINER_ENGINE=podman XDG_RUNTIME_DIR="$XDG_NONE" run_tier
[[ $RC -ne 0 && ! -s "$MAKE_LOG" ]] && grep -q 'systemctl --user start podman.socket' <<<"$OUT"
expect "podman, no socket: fails before anything ran" $?
CFGMS_TEST_CONTAINER_ENGINE=podman XDG_RUNTIME_DIR="$XDG_NONE" CFGMS_DOCKER_TIER_SUITES="postgres bogus" run_tier
[[ $RC -eq 2 && ! -s "$MAKE_LOG" ]]; expect "podman, no socket, unknown suite: still exit 2" $?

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

PSOCK=/run/user/4242/podman/podman.sock
OUT="$(in_script "runner_run_command podman /repo/x 999 $PSOCK && echo \"\${RUNNER_CMD[*]}\"")"
[[ "$OUT" == "podman run "* ]]; expect "podman: starts with podman run" $?
[[ "$OUT" == *" --userns=keep-id:uid=1001,gid=1001 "* ]]; expect "podman: keep-id userns" $?
[[ "$OUT" == *" -v $PSOCK:/var/run/docker.sock "* ]]; expect "podman: socket mount" $?
[[ "$OUT" == *" -e CFGMS_TEST_CONTAINER_ENGINE=podman "* ]]; expect "podman: engine env for the runner" $?
[[ "$OUT" == *" --security-opt label=disable "* ]]; expect "podman: SELinux label separation off for the socket and repo mounts" $?
[[ "$OUT" != *"--group-add"* ]]; expect "podman: no group-add" $?
[[ "$OUT" == *" cfgms-test-runner" ]]; expect "podman: ends with image" $?
[[ "$OUT" != *DOCKER_BUILDKIT* ]]; expect "podman: no BuildKit env when unset" $?
OUT="$(DOCKER_BUILDKIT=0 in_script "runner_run_command podman /repo/x 999 $PSOCK && echo \"\${RUNNER_CMD[*]}\"")"
[[ "$OUT" == *" -e DOCKER_BUILDKIT=0 "* && "$OUT" == *" cfgms-test-runner" ]]; expect "podman: BuildKit env passed when set" $?
OUT="$(in_script 'runner_run_command podman /repo/x 999; echo "rc=$?"')"
[[ "$OUT" == *"rc=2" ]]; expect "podman: no socket path fails" $?
OUT="$(in_script 'PODMAN_SOCK=/s/p.sock; runner_run_command podman /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
[[ "$OUT" == *" -v /s/p.sock:/var/run/docker.sock "* ]]; expect "podman: socket defaults to PODMAN_SOCK" $?

OUT="$(XDG_RUNTIME_DIR="$XDG_OK" in_script 'ENGINE=podman; use_engine; use_engine; echo "$DOCKER_HOST|$PODMAN_SOCK"')"
[[ "$OUT" == "unix://$SOCK_OK|$SOCK_OK" ]]; expect "use_engine podman: twice is harmless, exports DOCKER_HOST" $?
OUT="$(in_script 'ENGINE=docker; use_engine; echo "[${DOCKER_HOST-unset}]"')"
[[ "$OUT" == "[unset]" ]]; expect "use_engine docker: leaves DOCKER_HOST unset" $?
OUT="$(DOCKER_HOST=tcp://h:1 in_script 'ENGINE=docker; use_engine; echo "[$DOCKER_HOST]"')"
[[ "$OUT" == "[tcp://h:1]" ]]; expect "use_engine docker: leaves DOCKER_HOST as set" $?
OUT="$(XDG_RUNTIME_DIR="$XDG_NONE" in_script 'ENGINE=podman; (use_engine); echo "rc=$?"')"
[[ "$OUT" == *"rc=1" ]]; expect "use_engine podman: missing socket exits 1" $?
for dh in tcp://127.0.0.1:2375 unix://rel/path.sock "unix://$SOCK_OTHER:x" /abs/no-scheme; do
    OUT="$(DOCKER_HOST="$dh" in_script 'podman_socket_path; echo "rc=$?"')"
    [[ "$OUT" == *"$dh"* && "$OUT" == *"rc=2" ]]; expect "podman_socket_path: DOCKER_HOST '$dh' rejected with exit 2" $?
done
OUT="$(XDG_RUNTIME_DIR="" in_script 'podman_socket_path; echo "rc=$?"')"
[[ "$OUT" == *"rc=2" ]]; expect "podman_socket_path: empty XDG_RUNTIME_DIR and no DOCKER_HOST exits 2" $?

OUT="$(in_script 'runner_run_command docker /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
want="docker run --rm --network cfgms-test --group-add 999 -v /repo/x:/repo/x -v /var/run/docker.sock:/var/run/docker.sock -w /repo/x -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true cfgms-test-runner"
[[ "$OUT" == "$want" ]]; expect "docker: command equals the expected line" $?
# The same line, read from the Controller Integration job: the words from
# `docker run` to the runner image, with the job's $DOCKER_GID and $(pwd)
# replaced by the values given to runner_run_command.
ci_line="$(awk '
    /^ *docker run --rm \\$/ { on = 1 }
    on { line = line " " $0 }
    on && / cfgms-test-runner \\$/ { print line; exit }
' "$REPO_ROOT/.github/workflows/production-gates.yml" | tr -d '\\"' | tr -s ' ' | sed 's/^ //; s/ $//')"
ci_line="${ci_line//\$DOCKER_GID/999}"
ci_line="${ci_line//\$(pwd)//repo/x}"
[[ -n "$ci_line" && "$OUT" == "$ci_line" ]]; expect "docker: command equals the production-gates.yml line; got CI line: $ci_line" $?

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
    git init -q . &&
        git config user.name tester && git config user.email tester@example.invalid &&
        git config commit.gpgsign false &&
        printf 'floor: v9.9.9\n' >test/compat/steward-support.yaml &&
        git add test/compat/steward-support.yaml && git commit -q -m init
) >/dev/null 2>&1
OUT="$(cd "$REPO" && in_script 'compat_floor_tag_check; echo "rc=$?"')"
[[ "$OUT" == *"rc=1" && "$OUT" == *v9.9.9* && "$OUT" == *"git fetch --tags"* ]]; expect "floor tag missing: fails and says how to fix" $?
git -C "$REPO" tag v9.9.9
OUT="$(cd "$REPO" && in_script 'compat_floor_tag_check; echo "rc=$?"')"
[[ "$OUT" == "rc=0" ]]; expect "floor tag present: passes" $?

echo "suite bodies (real script, fixture repo, fake tools)"

FXR="$TMP_ROOT/fxr"
FBIN="$TMP_ROOT/fbin"
CALLS="$TMP_ROOT/calls.log"
mkdir -p "$FXR/scripts" "$FXR/cmd/steward" "$FXR/cmd/controller" "$FXR/test/compat" "$FBIN"
cp "$SCRIPT" "$FXR/scripts/validator-docker-tier.sh"
for f in cmd/steward/Dockerfile cmd/steward/Dockerfile.debian cmd/controller/Dockerfile Dockerfile.test-runner; do
    cp "$REPO_ROOT/$f" "$FXR/$f"
done
echo 'CFGMS_FIXTURE_ENV=from-env-test' >"$FXR/.env.test"
echo 'floor: v9.9.9' >"$FXR/test/compat/steward-support.yaml"
cat >"$TMP_ROOT/fake-tool" <<'FAKE'
#!/usr/bin/env bash
# Fake tool: log the call and its environment; exit 3 when FAKE_FAIL occurs in the call.
name="$(basename "$0")"
args="${*//$'\n'/ }"
line="$name${args:+ $args}"
echo "$line @@ DOCKER_HOST=${DOCKER_HOST:-} CFGMS_TEST_INTEGRATION=${CFGMS_TEST_INTEGRATION:-} COMPOSE_BAKE=${COMPOSE_BAKE:-} CFGMS_SCHEMA_COMPAT_BASE_SHA=${CFGMS_SCHEMA_COMPAT_BASE_SHA:-} CFGMS_FIXTURE_ENV=${CFGMS_FIXTURE_ENV:-}" >>"$FAKE_LOG"
if [[ -n "${FAKE_FAIL:-}" && "$line" == *"$FAKE_FAIL"* ]]; then
    exit 3
fi
case "$name" in
    stat) echo 998 ;;
    docker | podman) [[ "${1:-}" == image && "${2:-}" == inspect ]] && exit 1 ;;
esac
exit 0
FAKE
chmod +x "$TMP_ROOT/fake-tool"
for t in make go docker podman stat sleep; do ln -s "$TMP_ROOT/fake-tool" "$FBIN/$t"; done
for t in check-schema-compat.sh check-schema-compat_test.sh; do ln -s "$TMP_ROOT/fake-tool" "$FXR/scripts/$t"; done
(
    cd "$FXR" || exit 1
    git init -q . &&
        git config user.name tester && git config user.email tester@example.invalid &&
        git config commit.gpgsign false &&
        git add scripts cmd test .env.test Dockerfile.test-runner && git commit -q -m fixture
) >/dev/null 2>&1
FXSHA="$(git -C "$FXR" rev-parse HEAD)"
[[ -n "$FXSHA" ]]; expect "fixture repo has a commit" $?

# run_fx <suite> [VAR=value]... runs the real script copy in suite mode.
run_fx() {
    local suite="$1"
    shift
    : >"$CALLS"
    OUT="$(env PATH="$FBIN:$PATH" FAKE_LOG="$CALLS" "$@" \
        bash "$FXR/scripts/validator-docker-tier.sh" suite "$suite" 2>&1)"
    RC=$?
}

# calls prints the logged calls without their environment part.
calls() { sed 's/ @@ .*//' "$CALLS"; }
# envs prints the environment part of every call whose line starts with $1.
envs() { grep -F -- "$1" "$CALLS" | sed 's/.* @@ //'; }

BASES="$(cd "$REPO_ROOT" && in_script 'dockerfile_base_images cmd/steward/Dockerfile cmd/steward/Dockerfile.debian cmd/controller/Dockerfile Dockerfile.test-runner')"
RUNNER_SCRIPT_FLAT="$(in_script runner_test_script)"; RUNNER_SCRIPT_FLAT="${RUNNER_SCRIPT_FLAT//$'\n'/ }"
# expected_prepull <engine> prints the inspect+pull call pair of every base image.
expected_prepull() {
    local ref
    while IFS= read -r ref; do
        echo "$1 image inspect $ref"
        echo "$1 pull $ref"
    done <<<"$BASES"
}
INFRA=$'make --no-print-directory test-integration-setup\nmake --no-print-directory generate-test-certificates\nmake --no-print-directory test-transport-setup'

run_fx controller_integration
[[ $RC -eq 0 ]]; expect "ci docker: exit 0" $?
[[ "$(calls | grep '^make ')" == "$INFRA" ]]; expect "ci docker: make calls are exactly the three setup targets" $?
want="$INFRA"$'\n'"$(expected_prepull docker)"$'\n'"docker build -t cfgms-test-runner -f Dockerfile.test-runner ."$'\n'"stat -c %g /var/run/docker.sock"
[[ "$(calls | sed '$d')" == "$want" ]]; expect "ci docker: setup, pull of every base image, build, gid lookup, then run" $?
[[ -n "$BASES" && "$(calls | grep -c '^docker pull ')" == "$(wc -l <<<"$BASES")" ]]; expect "ci docker: every Dockerfile base image pulled" $?
want="docker run --rm --network cfgms-test --group-add 998 -v $FXR:$FXR -v /var/run/docker.sock:/var/run/docker.sock -w $FXR -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true cfgms-test-runner sh -c $RUNNER_SCRIPT_FLAT"
[[ "$(calls | tail -n 1)" == "$want" ]]; expect "ci docker: run line is the CI line with the docker gid, ending in sh -c <script>" $?
[[ "$(grep -vc 'DOCKER_HOST= CFGMS' "$CALLS")" == 0 ]]; expect "ci docker: DOCKER_HOST empty in every call" $?

for f in test-transport-setup build "run --rm"; do
    run_fx controller_integration FAKE_FAIL="$f"
    last="$(calls | tail -n 1)"
    [[ $RC -ne 0 && "$last" == *"$f"* ]]; expect "ci docker: failing '$f' fails the suite and stops there" $?
done
run_fx controller_integration FAKE_FAIL="test-transport-setup"
! grep -q -E '^docker ' <<<"$(calls)"; expect "ci docker: setup failure: no docker call after it" $?
run_fx controller_integration FAKE_FAIL="build"
! grep -q '^docker run' <<<"$(calls)"; expect "ci docker: build failure: no run" $?
run_fx controller_integration FAKE_FAIL="docker pull"
first_base="$(head -n 1 <<<"$BASES")"
[[ $RC -ne 0 && "$(calls | grep -c '^docker pull ')" == 5 && "$(calls | grep '^docker pull ' | sort -u)" == "docker pull $first_base" ]]
expect "pull retry: five attempts at the first base image, then the suite fails" $?
[[ "$(calls | grep '^sleep ')" == $'sleep 3\nsleep 6\nsleep 12\nsleep 24' ]]; expect "pull retry: delays 3, 6, 12, 24 seconds" $?
! grep -q -E '^docker (build|run) ' <<<"$(calls)"; expect "pull retry: no build or run after the pull failed" $?

CIP=(CFGMS_TEST_CONTAINER_ENGINE=podman)
run_fx controller_integration "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK"
[[ $RC -eq 0 ]]; expect "ci podman: exit 0" $?
[[ "$(calls | grep -c '^make ')" == 3 && "$(envs 'make ' | sort -u)" == *"DOCKER_HOST=unix://$SOCK_OK "* && "$(envs 'make ' | sort -u | wc -l)" == 1 ]]
expect "ci podman: every make call has DOCKER_HOST=unix://<socket>" $?
[[ "$(calls | grep -c '^podman build -t cfgms-test-runner -f Dockerfile.test-runner \.$')" == 1 ]]; expect "ci podman: podman build" $?
run="$(calls | grep '^podman run')"
[[ "$run" == "podman run --rm --userns=keep-id:uid=1001,gid=1001 "* && "$run" == *" -v $SOCK_OK:/var/run/docker.sock "* \
    && "$run" == *" -e CFGMS_TEST_CONTAINER_ENGINE=podman "* && "$run" != *"--group-add"* && "$run" == *" cfgms-test-runner sh -c "* ]]
expect "ci podman: run line has keep-id, socket mount and engine env, no group-add" $?
! grep -qE '^(docker|stat) ' <<<"$(calls)"; expect "ci podman: no docker and no stat call" $?

run_fx controller_integration "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_NONE" DOCKER_HOST="unix://$SOCK_OTHER"
run="$(calls | grep '^podman run')"
[[ $RC -eq 0 && "$run" == *" -v $SOCK_OTHER:/var/run/docker.sock "* && "$(envs 'make ' | sort -u)" == "DOCKER_HOST=unix://$SOCK_OTHER "* ]]
expect "ci podman: DOCKER_HOST socket is mounted and exported" $?
run_fx controller_integration "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" DOCKER_HOST=tcp://127.0.0.1:2375
[[ $RC -ne 0 && "$OUT" == *tcp://127.0.0.1:2375* && ! -s "$CALLS" ]]; expect "ci podman: tcp DOCKER_HOST rejected, nothing ran" $?
run_fx controller_integration "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_LEGACY"
[[ $RC -ne 0 && "$OUT" == *"$XDG_LEGACY/podman/podman.sock"* && "$OUT" == *"systemctl --user start podman.socket"* && ! -s "$CALLS" ]]
expect "ci podman: legacy socket path not accepted, message names the right path, nothing ran" $?
run_fx controller_integration "${CIP[@]}" XDG_RUNTIME_DIR=
[[ $RC -ne 0 && ! -s "$CALLS" ]]; expect "ci podman: empty XDG_RUNTIME_DIR, nothing ran" $?

PGWF="$REPO_ROOT/.github/workflows/cross-platform-build.yml"
GOLINES="$(awk '
    /- name: Run Postgres-backed tests/ { instep = 1; next }
    instep && /^[[:space:]]*$/ { exit }
    instep && /^[[:space:]]*go test / { sub(/^[[:space:]]+/, ""); print }
' "$PGWF")"
[[ "$(wc -l <<<"$GOLINES")" == 2 && -n "$GOLINES" ]]; expect "postgres: extracted exactly two go test lines from the workflow" $?
GO1="go $(sed -n 1p <<<"$GOLINES" | sed 's/^go //')"
GO2="go $(sed -n 2p <<<"$GOLINES" | sed 's/^go //')"

run_fx postgres
[[ $RC -eq 0 ]]; expect "postgres: exit 0" $?
want="make --no-print-directory test-integration-setup"$'\n'"$GO1"$'\n'"$GO2"$'\n'"check-schema-compat.sh"$'\n'"check-schema-compat_test.sh"
[[ "$(calls)" == "$want" ]]; expect "postgres: setup, the two workflow go test lines in order, compat, compat self-test" $?
[[ "$(envs 'go ')" == "$(printf '%s\n' "DOCKER_HOST= CFGMS_TEST_INTEGRATION=1 COMPOSE_BAKE= CFGMS_SCHEMA_COMPAT_BASE_SHA= CFGMS_FIXTURE_ENV=from-env-test" "DOCKER_HOST= CFGMS_TEST_INTEGRATION=1 COMPOSE_BAKE= CFGMS_SCHEMA_COMPAT_BASE_SHA= CFGMS_FIXTURE_ENV=from-env-test")" ]]
expect "postgres: go test runs with CFGMS_TEST_INTEGRATION=1 and .env.test loaded" $?
[[ "$(envs 'check-schema-compat.sh')" == *"CFGMS_SCHEMA_COMPAT_BASE_SHA=$FXSHA "* ]]; expect "postgres: compat base is the HEAD sha" $?
run_fx postgres CFGMS_SCHEMA_COMPAT_BASE_SHA=abc123
[[ $RC -eq 0 && "$(envs 'check-schema-compat.sh')" == *"CFGMS_SCHEMA_COMPAT_BASE_SHA=abc123 "* ]]; expect "postgres: preset compat base is kept" $?
run_fx postgres FAKE_FAIL="pkg/testing/storage"
[[ $RC -ne 0 && "$(calls | grep -c '^go ')" == 1 ]] && ! grep -q check-schema-compat <<<"$(calls)"; expect "postgres: first go test failing stops before compat" $?
run_fx postgres FAKE_FAIL="check-schema-compat.sh"
[[ $RC -ne 0 ]] && ! grep -q check-schema-compat_test <<<"$(calls)"; expect "postgres: compat failing stops before its self-test" $?

run_fx fleet
[[ $RC -eq 0 && "$(calls)" == "make --no-print-directory test-e2e-fleet" && "$(envs make)" == *"COMPOSE_BAKE=1 "* ]]
expect "fleet docker: one make test-e2e-fleet with COMPOSE_BAKE=1" $?
run_fx fleet "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK"
[[ $RC -eq 0 && "$(calls)" == "make --no-print-directory test-e2e-fleet" && "$(envs make)" == "DOCKER_HOST=unix://$SOCK_OK CFGMS_TEST_INTEGRATION= COMPOSE_BAKE= "* ]]
expect "fleet podman: COMPOSE_BAKE empty, DOCKER_HOST=unix://<socket>" $?
run_fx fleet FAKE_FAIL=test-e2e-fleet
[[ $RC -ne 0 ]]; expect "fleet: failing make fails the suite" $?

run_fx compat
[[ $RC -ne 0 && "$OUT" == *v9.9.9* && "$OUT" == *"git fetch --tags"* && ! -s "$CALLS" ]]; expect "compat: missing floor tag fails, names it, no make call" $?
git -C "$FXR" tag v9.9.9
run_fx compat
[[ $RC -eq 0 && "$(calls)" == "make --no-print-directory test-e2e-compat" && "$(envs make)" == *"COMPOSE_BAKE=1 "* ]]
expect "compat: with the tag, make test-e2e-compat runs" $?
run_fx compat "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK"
[[ $RC -eq 0 && "$(envs make)" == "DOCKER_HOST=unix://$SOCK_OK "* ]]; expect "compat podman: DOCKER_HOST exported to make" $?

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
