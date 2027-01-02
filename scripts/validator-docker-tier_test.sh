#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# Tests for scripts/validator-docker-tier.sh.
#
# The orchestrator cases run a copy of the script in a fixture checkout, with a
# fake `make` first on PATH; it logs its arguments and exits with a code chosen
# per target (FAKE_MAKE_FAIL). FAKE_SUITE_HOOK is shell code it runs in a suite
# target: the interrupt and lock cases use it to act while a suite runs. The
# builder cases source the script and call its functions. Nothing here needs
# Docker or podman.
#
# One fake tool (fake-tool) is symlinked as the tools: docker, podman,
# psql, jq, ip, id, stat, go, sleep (and the two schema-compat scripts), so a
# real docker, podman, psql, jq, ip or id on the host is never reached. It logs
# every call, with the environment variables that matter, to $FAKE_LOG, and is
# configured by environment variables:
#   FAKE_FAIL   exit 3 when this text occurs in the call line (name + arguments)
#   FAKE_RULES  newline separated rules "<text>|||<stdout>": the first rule whose
#               <text> occurs in the call line prints <stdout> (printf %b, so \n
#               works) and the call exits 0. Used for `docker ps`,
#               `docker network ls`, `ip -4 -o addr`, `id -u` and the like.
#               Without a rule, `podman info` answers netavark / SELinux off.
# The suite-body cases run the real script in suite mode as a child process
# against a fixture repo, with a PATH of fakes in front of the real one; the
# "tool missing" cases use a PATH that holds only symlinks to basic tools plus
# the chosen fakes, so their result does not depend on the host.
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
unset DOCKER_BUILDKIT DOCKER_HOST XDG_RUNTIME_DIR COMPOSE_BAKE COMPOSE_PROJECT_NAME RUNNER_HOST_UID RUNNER_HOST_GID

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
ENV_LOG="$TMP_ROOT/env.log"
ORCH_CALLS="$TMP_ROOT/orch-calls.log"
mkdir -p "$BIN"
cat >"$TMP_ROOT/fake-tool" <<'FAKE'
#!/usr/bin/env bash
# Fake tool: log the call and its environment; exit 3 when FAKE_FAIL occurs in
# the call; print the stdout of the first matching FAKE_RULES rule.
name="$(basename "$0")"
args="${*//$'\n'/ }"
line="$name${args:+ $args}"
echo "$line @@ DOCKER_HOST=${DOCKER_HOST:-} CFGMS_TEST_INTEGRATION=${CFGMS_TEST_INTEGRATION:-} COMPOSE_BAKE=${COMPOSE_BAKE:-} CFGMS_SCHEMA_COMPAT_BASE_SHA=${CFGMS_SCHEMA_COMPAT_BASE_SHA:-} CFGMS_FIXTURE_ENV=${CFGMS_FIXTURE_ENV:-} DOCKER_BUILDKIT=${DOCKER_BUILDKIT-unset} COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-}" >>"$FAKE_LOG"
if [[ "$name" == docker && -n "${FAKE_HANG:-}" && -e "$FAKE_HANG" ]]; then
    exec sleep 60
fi
if [[ -n "${FAKE_FAIL:-}" && "$line" == *"$FAKE_FAIL"* ]]; then
    exit 3
fi
# FAKE_LATE_RULES names a file: the rules count only once it exists.
[[ -z "${FAKE_LATE_RULES:-}" || -e "$FAKE_LATE_RULES" ]] || FAKE_RULES=""
while IFS= read -r rule; do
    [[ -n "$rule" ]] || continue
    if [[ "$line" == *"${rule%%|||*}"* ]]; then
        printf '%b\n' "${rule#*|||}"
        exit 0
    fi
done <<<"${FAKE_RULES:-}"
case "$name" in
    stat) echo 998 ;;
    id) echo 1001 ;;
    docker | podman) [[ "${1:-}" == image && "${2:-}" == inspect ]] && exit 1 ;;
esac
if [[ "$name" == podman && "${1:-}" == info ]]; then
    case "$line" in
        *NetworkBackend*) echo netavark ;;
        *SELinuxEnabled*) echo false ;;
    esac
fi
# make generate-test-certificates: record whether the stale dirs are still there.
if [[ "$name" == make && "$line" == *generate-test-certificates* ]]; then
    echo "data=$([[ -e test/integration/data ]] && echo present || echo gone) certs=$([[ -e test/integration/transport/certs ]] && echo present || echo gone)" >>"$FAKE_LOG.gen"
    # Write what the real target writes (controller.cfg stays when its init fails).
    mkdir -p test/integration/data test/integration/logs test/integration/transport/certs/ca test/integration/mqtt_quic/certs
    touch test/integration/transport/certs/ca/ca.key test/integration/mqtt_quic/certs/expired-key.pem controller.cfg
fi
exit 0
FAKE
chmod +x "$TMP_ROOT/fake-tool"
for t in docker podman psql jq ip id go stat; do ln -s "$TMP_ROOT/fake-tool" "$BIN/$t"; done
cat >"$BIN/make" <<'FAKE'
#!/usr/bin/env bash
# Fake make: log the target, fail with exit 3 when it is listed in FAKE_MAKE_FAIL.
target="${*: -1}"
echo "$*" >>"$FAKE_MAKE_LOG"
echo "${DOCKER_HOST:-}" >>"$FAKE_DH_LOG"
echo "BK=${DOCKER_BUILDKIT-unset} BAKE=${COMPOSE_BAKE-unset} PROJECT=${COMPOSE_PROJECT_NAME-unset}" >>"$FAKE_ENV_LOG"
echo "make $target" >>"$FAKE_LOG"
if [[ "$target" == test-validator-docker-* ]]; then
    eval "${FAKE_SUITE_HOOK:-}"
else
    eval "${FAKE_CLEANUP_HOOK:-}"
fi
for t in ${FAKE_MAKE_FAIL:-}; do
    [[ "$t" == "$target" ]] && exit 3
done
exit 0
FAKE
chmod +x "$BIN/make"

OUT=""
RC=0

# new_checkout <dir> makes a fixture checkout: a copy of the script and the real
# compose file. The script takes a lock on its checkout and removes credential
# files there, so it never runs in the real repository.
new_checkout() {
    mkdir -p "$1/scripts"
    cp "$SCRIPT" "$1/scripts/validator-docker-tier.sh"
    cp "$REPO_ROOT/docker-compose.test.yml" "$1/docker-compose.test.yml"
}
OFX="$TMP_ROOT/ofx"
new_checkout "$OFX"

# run_tier <args>... runs the script in the fixture checkout (or $TIER_SCRIPT) as
# a child process with the fake make and the fake docker family in front of PATH.
# TIER_LAUNCH is a command prefix for it. A shell cannot trap a signal that was
# ignored when it started, and the caller of this test may ignore some.
DEFAULT_SIGNALS=(env "--default-signal=HUP,INT,PIPE,TERM")
run_tier() {
    : >"$MAKE_LOG"
    : >"$DH_LOG"
    : >"$ENV_LOG"
    : >"$ORCH_CALLS"
    OUT="$(PATH="$BIN:$PATH" FAKE_MAKE_LOG="$MAKE_LOG" FAKE_DH_LOG="$DH_LOG" FAKE_ENV_LOG="$ENV_LOG" FAKE_LOG="$ORCH_CALLS" \
        ${TIER_LAUNCH:-} "${DEFAULT_SIGNALS[@]}" bash "${TIER_SCRIPT:-$OFX/scripts/validator-docker-tier.sh}" "$@" 2>&1)"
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

CFGMS_DOCKER_TIER_SUITES=ha run_tier
[[ $RC -eq 0 && "$(make_targets)" == $'test-validator-docker-ha\ntest-transport-cleanup\ntest-integration-cleanup' ]]
expect "ha: only test-validator-docker-ha, then both cleanup targets" $?
[[ "$(summary_lines)" == "PASS ha" ]]; expect "ha: one PASS line" $?
CFGMS_DOCKER_TIER_SUITES=ha FAKE_MAKE_FAIL="test-validator-docker-ha" run_tier
[[ $RC -eq 1 && "$(summary_lines)" == "FAIL ha (exit 3)" && "$(make_targets | wc -l)" == 3 ]]
expect "ha failing: FAIL line, cleanup still ran" $?

CFGMS_DOCKER_TIER_SUITES="postgres bogus" run_tier
[[ $RC -eq 2 ]]; expect "unknown name: exit 2" $?
grep -q 'bogus' <<<"$OUT"; expect "unknown name: output names it" $?
[[ ! -s "$MAKE_LOG" ]]; expect "unknown name: nothing ran" $?

CFGMS_DOCKER_TIER_SUITES=$'postgres\nfleet' FAKE_MAKE_FAIL="test-validator-docker-fleet" run_tier
[[ $RC -eq 1 ]]; expect "line break: suite after it fails the script" $?
[[ "$(suite_targets)" == $'test-validator-docker-postgres\ntest-validator-docker-fleet' ]]
expect "line break: both suites ran in order" $?
has_line "FAIL fleet (exit 3)" "$OUT"; expect "line break: FAIL line for the second suite" $?

CFGMS_DOCKER_TIER_SUITES=$'\tfleet\t\n  compat\n\n' run_tier
[[ $RC -eq 0 && "$(suite_targets)" == $'test-validator-docker-fleet\ntest-validator-docker-compat' ]]
expect "tabs and line breaks: fleet then compat" $?

CFGMS_DOCKER_TIER_SUITES=$'postgres\nbogus' run_tier
[[ $RC -eq 2 && ! -s "$MAKE_LOG" ]]; expect "unknown name after line break: exit 2, nothing ran" $?
grep -q 'bogus' <<<"$OUT"; expect "unknown name after line break: output names it" $?

CFGMS_DOCKER_TIER_SUITES=$' \t\n ' run_tier
[[ $RC -eq 2 && ! -s "$MAKE_LOG" ]]; expect "whitespace-only list with line break: exit 2, nothing ran" $?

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

echo "orchestrator: engine build env"

CFGMS_TEST_CONTAINER_ENGINE=podman XDG_RUNTIME_DIR="$XDG_OK" COMPOSE_PROJECT_NAME=tierproj run_tier
[[ $RC -eq 0 && "$(wc -l <"$ENV_LOG")" == 12 && "$(sort -u "$ENV_LOG")" == "BK=0 BAKE=false PROJECT=tierproj" ]]
expect "podman: every make call sees DOCKER_BUILDKIT=0, COMPOSE_BAKE=false and the project" $?
CFGMS_TEST_CONTAINER_ENGINE=podman XDG_RUNTIME_DIR="$XDG_OK" DOCKER_BUILDKIT=1 COMPOSE_BAKE=true COMPOSE_PROJECT_NAME=tierproj run_tier
[[ $RC -eq 0 && "$(sort -u "$ENV_LOG")" == "BK=0 BAKE=false PROJECT=tierproj" ]]
expect "podman: a caller's DOCKER_BUILDKIT=1 and COMPOSE_BAKE=true are overridden" $?
COMPOSE_PROJECT_NAME=tierproj run_tier
[[ $RC -eq 0 && "$(sort -u "$ENV_LOG")" == "BK=unset BAKE=unset PROJECT=tierproj" ]]
expect "docker: the script does not set DOCKER_BUILDKIT or COMPOSE_BAKE" $?
DOCKER_BUILDKIT=1 COMPOSE_PROJECT_NAME=tierproj run_tier
[[ "$(sort -u "$ENV_LOG")" == "BK=1 BAKE=unset PROJECT=tierproj" ]]; expect "docker: a caller's DOCKER_BUILDKIT is left alone" $?

echo "orchestrator: compose project"

PDIR="$TMP_ROOT/My.Repo_X"
new_checkout "$PDIR"
TIER_SCRIPT="$PDIR/scripts/validator-docker-tier.sh" run_tier
[[ $RC -eq 0 && "$(sort -u "$ENV_LOG")" == "BK=unset BAKE=unset PROJECT=myrepo_x" ]]
expect "project: directory My.Repo_X is normalised to myrepo_x and exported to make" $?
TIER_SCRIPT="$PDIR/scripts/validator-docker-tier.sh" COMPOSE_PROJECT_NAME="Custom.P-1" run_tier
[[ $RC -eq 0 && "$(sort -u "$ENV_LOG")" == "BK=unset BAKE=unset PROJECT=customp-1" ]]
expect "project: COMPOSE_PROJECT_NAME wins over the directory and is normalised" $?
TIER_SCRIPT="$PDIR/scripts/validator-docker-tier.sh" run_tier
grep -q 'network ls -q --filter label=com.docker.compose.project=myrepo_x$' <(sed 's/ @@ .*//' "$ORCH_CALLS"); expect "project: the sweep looks at the networks of the normalised name" $?
EDIR="$TMP_ROOT/..."
new_checkout "$EDIR"
TIER_SCRIPT="$EDIR/scripts/validator-docker-tier.sh" run_tier
[[ $RC -eq 2 && ! -s "$MAKE_LOG" && "$OUT" == *COMPOSE_PROJECT_NAME* ]]; expect "project: empty after normalisation exits 2, nothing ran" $?
TIER_SCRIPT="$EDIR/scripts/validator-docker-tier.sh" COMPOSE_PROJECT_NAME="..." run_tier
[[ $RC -eq 2 && ! -s "$MAKE_LOG" ]]; expect "project: empty COMPOSE_PROJECT_NAME value after normalisation exits 2" $?
TIER_SCRIPT="$EDIR/scripts/validator-docker-tier.sh" run_tier suite fleet
[[ $RC -eq 2 ]]; expect "project: suite mode also exits 2 on an empty project" $?

echo "orchestrator: own-checkout sweep"

# Containers are ours by their working_dir label, not by project name.
ROOT_P="$(cd "$OFX" && pwd -P)"
PS_KEY='ps -a --format {{.ID}}'
OURS_ONLY="$PS_KEY|||cid1|name-one|tierproj|$ROOT_P\\ncid2|name-two|cfgms-test|$OFX"
NETS=$'network ls -q --filter label=com.docker.compose.project=cfgms-test|||ctnet\nnetwork ls -q --filter label=com.docker.compose.project=tierproj|||projnet\nvolume ls -q --filter label=com.docker.compose.project=cfgms-test|||ctvol\nvolume ls -q --filter label=com.docker.compose.project=tierproj|||projvol'
removed_calls() { sed 's/ @@ .*//' "$ORCH_CALLS" | grep -E '^docker (rm|network rm|volume rm) '; }

FAKE_RULES="$OURS_ONLY"$'\n'"$NETS" COMPOSE_PROJECT_NAME=tierproj run_tier
[[ $RC -eq 0 && "$(summary_lines | grep -c '^PASS ')" == 4 ]]; expect "sweep: leftovers removed, all four suites still PASS" $?
grep -qF "warning: removing leftovers of this checkout ($ROOT_P): containers [name-one name-two] networks [projnet ctnet] volumes [projvol ctvol]" <<<"$OUT"
expect "sweep: warning line names the leftovers" $?
want=$(for _ in 1 2 3 4 5; do printf '%s\n' "docker rm -f -v cid1 cid2" "docker network rm projnet ctnet" "docker volume rm projvol ctvol"; done)
[[ "$(removed_calls)" == "$want" ]]; expect "sweep: once before the first suite and after each of the four cleanups; containers of any project with our working dir, networks and volumes of tierproj and cfgms-test" $?
first_rm="$(grep -n '^docker rm ' "$ORCH_CALLS" | head -n 1 | cut -d: -f1)"
first_suite="$(grep -n '^make test-validator-docker-' "$ORCH_CALLS" | head -n 1 | cut -d: -f1)"
[[ -n "$first_rm" && -n "$first_suite" && "$first_rm" -lt "$first_suite" ]]; expect "sweep: runs before the first suite" $?
cleanup_one="$(grep -n '^make test-integration-cleanup' "$ORCH_CALLS" | head -n 1 | cut -d: -f1)"
[[ "$(sed -n "$((cleanup_one + 1))p" "$ORCH_CALLS")" == "docker ps -a --format {{.ID}}"* ]]; expect "sweep: runs right after the cleanup targets" $?
[[ "$(sed 's/ @@ .*//' "$ORCH_CALLS" | grep -E '^docker (network|volume) ls ' | grep -vc 'label=com.docker.compose.project=')" == 0 ]]
expect "sweep: every network and volume listing filters on a project label" $?

# A container of the same project name but another working dir is never touched.
FOREIGN_SAME="$PS_KEY|||cid1|name-one|tierproj|$OFX\\ncid9|alien|tierproj|/other/checkout\\ncid8|alien2||/other/none"
FAKE_RULES="$FOREIGN_SAME"$'\n'"$NETS" COMPOSE_PROJECT_NAME=tierproj run_tier
[[ $RC -eq 0 ]] && ! removed_calls | grep -qE 'cid9|cid8|alien'; expect "sweep: a same-named project from another working dir: its containers are never passed to rm" $?
! removed_calls | grep -qE 'projnet|projvol' && ! grep -qE 'network ls .*project=tierproj|volume ls .*project=tierproj' "$ORCH_CALLS"
expect "sweep: its networks and volumes are neither listed nor removed" $?
grep -qF "warning: leaving the networks and volumes of compose project 'tierproj': containers of other working dirs still use it: /other/checkout" <<<"$OUT"
expect "sweep: a warning names the shared project and the other working dir" $?
removed_calls | grep -qxF 'docker network rm ctnet'; expect "sweep: networks of cfgms-test are removed when no foreign cfgms-test container remains" $?

# Containers of the fixed Go-helper project cfgms-test with our working dir are removed.
CT_OURS="$PS_KEY|||cid3|ct-one|cfgms-test|$OFX\\ncid4|ct-two|cfgms-test|$ROOT_P"
FAKE_RULES="$CT_OURS"$'\n'"$NETS" COMPOSE_PROJECT_NAME=tierproj run_tier
removed_calls | grep -qxF 'docker rm -f -v cid3 cid4'; expect "sweep: cfgms-test containers with our working dir (logical or physical) are removed" $?
# ... but their networks and volumes stay while a foreign cfgms-test container is left.
CT_MIXED="$PS_KEY|||cid3|ct-one|cfgms-test|$OFX\\ncid7|ct-alien|cfgms-test|/other/checkout"
FAKE_RULES="$CT_MIXED"$'\n'"$NETS" COMPOSE_PROJECT_NAME=tierproj run_tier
removed_calls | grep -qxF 'docker rm -f -v cid3' && ! removed_calls | grep -qE 'cid7|ctnet|ctvol'; expect "sweep: cfgms-test networks and volumes stay while another working dir's cfgms-test container exists; that container is not removed" $?
grep -qF "warning: leaving the networks and volumes of compose project 'cfgms-test': containers of other working dirs still use it: /other/checkout" <<<"$OUT"
expect "sweep: warning names cfgms-test and the other working dir" $?
removed_calls | grep -qxF 'docker network rm projnet'; expect "sweep: our own project's networks are removed meanwhile" $?

FAKE_RULES="" COMPOSE_PROJECT_NAME=tierproj run_tier
! removed_calls && [[ "$OUT" != *"removing leftovers"* ]]; expect "sweep: nothing to remove, no rm call and no warning" $?
FAKE_RULES="$OURS_ONLY" FAKE_FAIL="docker rm -f" COMPOSE_PROJECT_NAME=tierproj run_tier
[[ $RC -eq 1 && "$(summary_lines | grep -c '^FAIL .* (cleanup failed)$')" == 4 ]]; expect "sweep: failing docker rm fails the cleanup of every suite" $?
grep -q "could not sweep leftovers of compose project 'tierproj'" <<<"$OUT"; expect "sweep: failing first sweep only warns" $?
FAKE_FAIL="network ls" COMPOSE_PROJECT_NAME=tierproj run_tier
[[ $RC -eq 1 && "$(summary_lines | grep -c '^FAIL .* (cleanup failed)$')" == 4 ]]; expect "sweep: failing listing fails the cleanup" $?
FAKE_RULES="$OURS_ONLY" CFGMS_DOCKER_TIER_SUITES="fleet" FAKE_MAKE_FAIL="test-validator-docker-fleet" COMPOSE_PROJECT_NAME=tierproj run_tier
has_line "FAIL fleet (exit 3)" "$OUT"; expect "sweep: a removal that worked does not turn a suite failure into a cleanup failure" $?

# The test runner is no compose container: it has only the working dir label.
FAKE_RULES="$PS_KEY|||rid|runner-x||$OFX\\nrid9|runner-y||/other/checkout" CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ $RC -eq 0 && "$(removed_calls)" == $'docker rm -f -v rid\ndocker rm -f -v rid' ]]
expect "sweep: a container with only our working dir label is removed, one of another checkout is not" $?
FAKE_RULES="$PS_KEY|||cid9|alien|tierproj|"$'\n'"$NETS" COMPOSE_PROJECT_NAME=tierproj CFGMS_DOCKER_TIER_SUITES=fleet run_tier
! removed_calls | grep -qE 'cid9|projnet|projvol'; expect "sweep: a container of our project without a working dir label counts as another checkout's" $?

CREDS=(.env.test .cfgms-test-secrets.key docker-compose.test.override.yml)
# make_creds <dir>: the files generate-test-credentials.sh writes, as text to compare.
make_creds() { local f; for f in "${CREDS[@]}"; do echo "first run $f" >"$1/$f"; done; }
# creds_kept <dir>: all of them exist and are unchanged. creds_gone <dir>: none exists.
creds_kept() { local f; for f in "${CREDS[@]}"; do [[ "$(cat "$1/$f" 2>/dev/null)" == "first run $f" ]] || return 1; done; }
creds_gone() { local f; for f in "${CREDS[@]}"; do [[ ! -e "$1/$f" ]] || return 1; done; }
CLEANUPS=$'test-transport-cleanup\ntest-integration-cleanup'
orch_calls() { sed 's/ @@ .*//' "$ORCH_CALLS"; }

make_creds "$OFX"
FAKE_RULES="$FOREIGN_SAME" COMPOSE_PROJECT_NAME=tierproj CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ "$(make_targets)" == test-validator-docker-fleet && "$(summary_lines)" == "PASS fleet" ]]
expect "shared project: the suite ran and no cleanup target was called" $?
grep -qF "not calling test-integration-cleanup: containers of other working dirs use compose project 'tierproj': /other/checkout" <<<"$OUT"
expect "shared project: a warning names the project and the other working dir" $?
[[ "$(removed_calls)" == $'docker rm -f -v cid1\ndocker network rm ctnet\ndocker rm -f -v cid1\ndocker network rm ctnet' || "$(removed_calls)" == $'docker rm -f -v cid1\ndocker rm -f -v cid1' ]]
expect "shared project: only the container of this checkout is removed" $?
creds_gone "$OFX"; expect "shared project: the credential files are gone" $?

# The other checkout starts its containers while the first cleanup target runs.
FAKE_CLEANUP_HOOK="touch '$TMP_ROOT/late'" FAKE_LATE_RULES="$TMP_ROOT/late" FAKE_RULES="$FOREIGN_SAME" COMPOSE_PROJECT_NAME=tierproj CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ "$(make_targets)" == $'test-validator-docker-fleet\ntest-transport-cleanup' ]]; expect "shared project: checked again before the second cleanup target" $?
rm -f "$TMP_ROOT/late"

echo "orchestrator: refused preflight"

PS_NAMES='ps -a --format {{.Names}}'
PG_FOREIGN="$PS_NAMES|||cfgms-postgres-test|cfgms|/other/checkout"
make_creds "$OFX"
FAKE_RULES="$PG_FOREIGN" CFGMS_DOCKER_TIER_SUITES=postgres run_tier
[[ $RC -eq 1 && ! -s "$MAKE_LOG" ]] && ! removed_calls; expect "refused: exit 1, no make call (suite or cleanup target), no rm call" $?
[[ "$(summary_lines)" == "FAIL postgres (refused by the preflight; not started)" ]]; expect "refused: one FAIL line for the suite" $?
[[ "$OUT" == *"cfgms-postgres-test (compose project 'cfgms', working dir '/other/checkout')"* ]]; expect "refused: the output names the container" $?
creds_kept "$OFX"; expect "refused: the credential files are untouched" $?
[[ "$(orch_calls | grep -c '^docker ps -a --format {{.ID}}')" == 1 ]]; expect "refused: no sweep for the suite, only the one before the first suite" $?
FAKE_RULES="$PG_FOREIGN" CFGMS_DOCKER_TIER_SUITES="postgres fleet" run_tier
[[ $RC -eq 1 && "$(make_targets)" == "test-validator-docker-fleet"$'\n'"$CLEANUPS" ]] && has_line "PASS fleet" "$OUT"
expect "refused: the next suite runs and is cleaned up" $?
make_creds "$OFX"
FAKE_RULES="$PG_FOREIGN" run_tier suite postgres
[[ $RC -eq 1 && ! -s "$MAKE_LOG" ]] && ! removed_calls && creds_kept "$OFX"; expect "refused, suite form: exit 1, nothing called or removed" $?

echo "orchestrator: interrupt"

# suite_hook <signal> <target>: the running suite notes its process and a child,
# signals the script (its parent) and then waits for the child. When nobody stops
# it, it ends after a minute and says so. The child does not hold the output open.
suite_hook() {
    rm -f "$TMP_ROOT/suite.pids" "$TMP_ROOT/suite.finished"
    echo "sleep 60 >/dev/null 2>&1 & echo \"\$\$ \$!\" >'$TMP_ROOT/suite.pids'; grep SigIgn /proc/\$\$/status >'$TMP_ROOT/suite.sigign'; kill -s $1 -- $2; wait; touch '$TMP_ROOT/suite.finished'"
}
# suite_gone: both noted processes were ended (a zombie has ended too); the suite
# did not run to its end.
suite_gone() {
    [[ ! -e "$TMP_ROOT/suite.finished" ]] || return 1
    local p n=0 pids=()
    read -r -a pids <"$TMP_ROOT/suite.pids"
    for p in "${pids[@]}"; do
        n=$((n + 1))
        ! kill -0 "$p" 2>/dev/null || grep -q '^State:[[:space:]]*Z' "/proc/$p/status" 2>/dev/null || return 1
    done
    [[ $n -eq 2 ]]
}
RUNNER_RULE="$PS_KEY|||rid|runner-x||$OFX"
# after_suite prints the calls that follow the suite target, without the listings.
after_suite() { orch_calls | sed '1,/^make test-validator-docker-/d' | grep -E '^make |^docker [a-z ]*rm '; }
# interrupt <signal> [target]: run the suite fleet, interrupted by the hook.
interrupt() {
    make_creds "$OFX"
    FAKE_SUITE_HOOK="$(suite_hook "$1" "${2:-\$PPID}")" FAKE_RULES="$RUNNER_RULE" CFGMS_DOCKER_TIER_SUITES="fleet compat" run_tier
}
for pair in TERM:143 INT:130 HUP:129; do
    sig="${pair%%:*}"
    interrupt "$sig"
    [[ $RC -eq "${pair#*:}" ]]; expect "SIG$sig to the script alone: exit ${pair#*:}; got $RC" $?
    [[ "$OUT" == *"SIG$sig: stopping suite fleet and cleaning up after it"* ]]; expect "SIG$sig: a message says so" $?
    suite_gone; expect "SIG$sig: the suite and its child process have ended" $?
    calls_after="$(after_suite)"
    [[ "$(head -n 1 <<<"$calls_after")" == "docker rm -f -v rid" && "$(tail -n 3 <<<"$calls_after")" == $'make test-transport-cleanup\nmake test-integration-cleanup\ndocker rm -f -v rid' ]]
    expect "SIG$sig: the runner is removed first, then both cleanup targets and the sweep run; got: $calls_after" $?
    creds_gone "$OFX"; expect "SIG$sig: the credential files are gone" $?
    [[ "$(suite_targets)" == test-validator-docker-fleet ]] && ! summary_lines >/dev/null; expect "SIG$sig: the next suite does not start and there is no summary" $?
done
ign="$(awk '{ print $2 }' "$TMP_ROOT/suite.sigign")"
[[ -n "$ign" && $((0x$ign & 2)) -eq 0 ]]; expect "the suite does not run with SIGINT ignored; ignored signals: $ign" $?
# The docker CLI of a runner that does not react to SIGTERM ends only when the
# runner is removed, so that has to come before the wait for the suite.
rm -f "$TMP_ROOT/runner.removed" "$TMP_ROOT/runner.up"
FAKE_SUITE_HOOK="trap '' TERM; touch '$TMP_ROOT/runner.up'; kill \$PPID; until grep -q '^docker rm -f -v rid' '$ORCH_CALLS'; do sleep 0.1; done; touch '$TMP_ROOT/runner.removed'" \
    FAKE_LATE_RULES="$TMP_ROOT/runner.up" FAKE_RULES="$RUNNER_RULE" CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ $RC -eq 143 && -e "$TMP_ROOT/runner.removed" ]]; expect "the runner is removed while the suite still waits for it" $?
# Ctrl-C reaches the whole process group; SIGTERM follows during the cleanup.
TIER_LAUNCH="setsid -w" FAKE_CLEANUP_HOOK="kill -s TERM -- -\$(cat '$TMP_ROOT/script.pid')" \
    interrupt INT "-\$(echo \$PPID | tee '$TMP_ROOT/script.pid')"
[[ $RC -eq 130 ]] && suite_gone && creds_gone "$OFX" && [[ "$(make_targets | tail -n 2)" == "$CLEANUPS" ]]
expect "SIGINT to the process group, then SIGTERM during the cleanup: exit 130, all cleaned up" $?
# A suite that ignores SIGTERM is killed; the copy has a short grace time.
sed 's/^STOP_GRACE_SECONDS=30$/STOP_GRACE_SECONDS=1/' "$SCRIPT" >"$OFX/scripts/validator-docker-tier.sh"
! cmp -s "$SCRIPT" "$OFX/scripts/validator-docker-tier.sh"; expect "the grace time can be shortened in the copy" $?
make_creds "$OFX"
FAKE_SUITE_HOOK="trap '' TERM; $(suite_hook TERM '$PPID')" CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ $RC -eq 143 ]] && suite_gone && creds_gone "$OFX"; expect "a suite that ignores SIGTERM is killed after the grace time" $?
cp "$SCRIPT" "$OFX/scripts/validator-docker-tier.sh"
FAKE_MAKE_FAIL=test-transport-cleanup interrupt TERM
[[ $RC -eq 143 && "$OUT" == *"the cleanup after suite fleet failed"* && "$(make_targets | tail -n 2)" == "$CLEANUPS" ]] && creds_gone "$OFX"
expect "interrupt: a failing cleanup target is reported, the other steps still run, the exit code stays 143" $?
# A suite that is killed cannot remove its temporary files and worktrees: they are
# in the directory of the run, which goes away. RUN_NOTE holds its TMPDIR.
RUN_NOTE="$TMP_ROOT/run.note"
git -C "$OFX" init -q . && git -C "$OFX" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q --allow-empty -m init
TMP_HOOK="echo \"\$TMPDIR\" >'$RUN_NOTE'; echo key >\"\$(mktemp)\"; git worktree add -q --detach \"\$TMPDIR/wt\" HEAD;"
for how in TERM none; do
    hook="$TMP_HOOK"
    [[ "$how" == none ]] || hook="$TMP_HOOK $(suite_hook "$how" '$PPID')"
    FAKE_SUITE_HOOK="$hook" CFGMS_DOCKER_TIER_SUITES=fleet run_tier
    note="$(cat "$RUN_NOTE")"
    [[ "$note" == */cfgms-tier.*/tmp && ! -e "${note%/tmp}" && "$(git -C "$OFX" worktree list | wc -l)" == 1 ]]
    expect "temporary files and worktrees of the suite are gone (signal: $how); its TMPDIR was $note" $?
done
rm -rf "$OFX/.git"
# An engine that does not answer: the calls end at the time limit (1 s in the copy).
sed 's/^ENGINE_CALL_SECONDS=.*/ENGINE_CALL_SECONDS=1/' "$SCRIPT" >"$OFX/scripts/validator-docker-tier.sh"
make_creds "$OFX"
FAKE_SUITE_HOOK="touch '$TMP_ROOT/engine.hangs'; $(suite_hook TERM '$PPID')" FAKE_HANG="$TMP_ROOT/engine.hangs" CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ $RC -eq 143 && "$OUT" == *"cannot list the containers"* ]] && suite_gone && creds_gone "$OFX"; expect "interrupt with an engine that hangs: the script still ends, the files are gone" $?
rm -f "$TMP_ROOT/engine.hangs"
# The same for a cleanup target that does not end.
sed 's/^CLEANUP_TARGET_SECONDS=.*/CLEANUP_TARGET_SECONDS=1/' "$SCRIPT" >"$OFX/scripts/validator-docker-tier.sh"
rm -f "$TMP_ROOT/cleanup.finished"
FAKE_CLEANUP_HOOK="sleep 30 >/dev/null 2>&1; touch '$TMP_ROOT/cleanup.finished'" CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ $RC -eq 1 && "$(summary_lines)" == "FAIL fleet (cleanup failed)" && "$(make_targets | tail -n 2)" == "$CLEANUPS" && ! -e "$TMP_ROOT/cleanup.finished" ]]
expect "a cleanup target that hangs is ended at its time limit and fails the cleanup" $?
cp "$SCRIPT" "$OFX/scripts/validator-docker-tier.sh"
# The reader of the output ends while the suite runs (for example `| tee`, Ctrl-C).
make_creds "$OFX"
: >"$MAKE_LOG"
PATH="$BIN:$PATH" FAKE_MAKE_LOG="$MAKE_LOG" FAKE_DH_LOG="$DH_LOG" FAKE_ENV_LOG="$ENV_LOG" FAKE_LOG="$ORCH_CALLS" CFGMS_DOCKER_TIER_SUITES=fleet \
    FAKE_SUITE_HOOK="for i in \$(seq 100); do [[ -e '$TMP_ROOT/reader.gone' ]] && break; sleep 0.1; done" \
    "${DEFAULT_SIGNALS[@]}" bash "$OFX/scripts/validator-docker-tier.sh" 2>/dev/null | { read -r _; read -r _; exec 0<&-; touch "$TMP_ROOT/reader.gone"; }
RC="${PIPESTATUS[0]}"
[[ $RC -eq 141 && "$(make_targets | tail -n 2)" == "$CLEANUPS" ]] && creds_gone "$OFX"; expect "closed output pipe: exit 141 and all cleaned up; got $RC" $?

echo "orchestrator: one run per checkout"

# second_run <VAR=value>... [suite <name>]: from inside a running suite, start the
# script again in the same checkout; its logs, output and exit code go to second.*.
SECOND="$TMP_ROOT/second"
second_run() {
    echo "env -u FAKE_SUITE_HOOK -u CFGMS_DOCKER_TIER_RUN FAKE_MAKE_LOG='$SECOND.make' FAKE_LOG='$SECOND.calls' $1 bash '$OFX/scripts/validator-docker-tier.sh' ${2:-} >'$SECOND.out' 2>&1; echo \$? >'$SECOND.rc'"
}
for second in "docker:A=b:" "podman:CFGMS_TEST_CONTAINER_ENGINE=podman XDG_RUNTIME_DIR=$XDG_OK:" "suite form:A=b:suite postgres" "other project:COMPOSE_PROJECT_NAME=other:"; do
    label="${second%%:*}" rest="${second#*:}"
    rm -f "$SECOND".*
    : >"$SECOND.calls"
    : >"$SECOND.make"
    make_creds "$OFX"
    FAKE_SUITE_HOOK="$(second_run "${rest%%:*}" "${rest#*:}"); cat .env.test .cfgms-test-secrets.key >'$SECOND.creds'" FAKE_RULES="$OURS_ONLY" CFGMS_DOCKER_TIER_SUITES=fleet run_tier
    [[ "$(cat "$SECOND.rc")" == 1 && "$(cat "$SECOND.out")" == *"another run is active in this checkout"* ]]
    expect "second run ($label): exit 1 and a message; got: $(cat "$SECOND.out")" $?
    [[ ! -s "$SECOND.make" ]] && ! grep -qE ' rm ' "$SECOND.calls"; expect "second run ($label): no make and no rm call" $?
    [[ "$(cat "$SECOND.creds")" == $'first run .env.test\nfirst run .cfgms-test-secrets.key' ]]; expect "second run ($label): the files of the first run are unchanged" $?
    [[ $RC -eq 0 ]] && has_line "PASS fleet" "$OUT"; expect "second run ($label): the first run goes on and passes" $?
done
# The first run is gone (SIGKILL) while its suite still runs: no lock is left.
FAKE_SUITE_HOOK="exec >/dev/null 2>&1; $(suite_hook KILL '$PPID')" CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ $RC -eq 137 ]] && ! suite_gone; expect "SIGKILL: the script is gone, its suite still runs" $?
CFGMS_DOCKER_TIER_SUITES=fleet run_tier
[[ $RC -eq 0 && "$(summary_lines)" == "PASS fleet" ]]; expect "a lock of a process that is gone does not stop the next run" $?
# shellcheck disable=SC2046
kill $(cat "$TMP_ROOT/suite.pids") 2>/dev/null
[[ "$(cd "$OFX" && find . -type f | sort)" == $'./docker-compose.test.yml\n./scripts/validator-docker-tier.sh' ]]
expect "no lock file or other file is left in the checkout" $?
HOLD="$(mktemp -d "$TMP_ROOT/noflock.XXXX")"
for t in bash env dirname tr id timeout; do ln -s "$(type -P "$t")" "$HOLD/$t"; done
OUT="$(PATH="$HOLD" bash "$OFX/scripts/validator-docker-tier.sh" 2>&1)"; RC=$?
[[ $RC -eq 1 && "$OUT" == *"missing host tools: flock, setsid"* ]]; expect "without flock and setsid: exit 1, both named" $?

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
[[ "$OUT" == *" --label com.docker.compose.project.working_dir=/repo/x "* ]]; expect "podman: the working dir label" $?
[[ "$OUT" == *" -v $PSOCK:/var/run/docker.sock "* ]]; expect "podman: socket mount" $?
[[ "$OUT" == *" -e CFGMS_TEST_CONTAINER_ENGINE=podman "* ]]; expect "podman: engine env for the runner" $?
[[ "$OUT" == *" --security-opt label=disable "* ]]; expect "podman: SELinux label separation off for the socket and repo mounts" $?
[[ "$OUT" != *"--group-add"* ]]; expect "podman: no group-add" $?
[[ "$OUT" == *" cfgms-test-runner" ]]; expect "podman: ends with image" $?
[[ "$OUT" == *" -e DOCKER_BUILDKIT=0 -e COMPOSE_BAKE=false cfgms-test-runner" ]]; expect "podman: classic build env, then the image" $?
OUT="$(DOCKER_BUILDKIT=1 COMPOSE_BAKE=true in_script "runner_run_command podman /repo/x 999 $PSOCK && echo \"\${RUNNER_CMD[*]}\"")"
[[ "$OUT" == *" -e DOCKER_BUILDKIT=0 -e COMPOSE_BAKE=false cfgms-test-runner" && "$OUT" != *DOCKER_BUILDKIT=1* && "$OUT" != *COMPOSE_BAKE=true* ]]
expect "podman: the caller's BuildKit setting is not passed through" $?
OUT="$(in_script 'runner_run_command podman /repo/x 999; echo "rc=$?"')"
[[ "$OUT" == *"rc=2" ]]; expect "podman: no socket path fails" $?
OUT="$(in_script 'PODMAN_SOCK=/s/p.sock; runner_run_command podman /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
[[ "$OUT" == *" -v /s/p.sock:/var/run/docker.sock "* ]]; expect "podman: socket defaults to PODMAN_SOCK" $?

OUT="$(XDG_RUNTIME_DIR="$XDG_OK" in_script 'ENGINE=podman; use_engine; use_engine; echo "$DOCKER_HOST|$PODMAN_SOCK"')"
[[ "$OUT" == "unix://$SOCK_OK|$SOCK_OK" ]]; expect "use_engine podman: twice is harmless, exports DOCKER_HOST" $?
OUT="$(XDG_RUNTIME_DIR="$XDG_OK" DOCKER_BUILDKIT=1 COMPOSE_BAKE=true in_script 'ENGINE=podman; use_engine; echo "$DOCKER_BUILDKIT|$COMPOSE_BAKE"')"
[[ "$OUT" == "0|false" ]]; expect "use_engine podman: forces DOCKER_BUILDKIT=0 and COMPOSE_BAKE=false" $?
OUT="$(in_script 'ENGINE=docker; use_engine; echo "[${DOCKER_HOST-unset}|${DOCKER_BUILDKIT-unset}|${COMPOSE_BAKE-unset}]"')"
[[ "$OUT" == "[unset|unset|unset]" ]]; expect "use_engine docker: leaves DOCKER_HOST, DOCKER_BUILDKIT and COMPOSE_BAKE unset" $?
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

OUT="$(RUNNER_HOST_UID=1001 RUNNER_HOST_GID=1001 in_script 'runner_run_command docker /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
want="docker run --rm --label com.docker.compose.project.working_dir=/repo/x --network cfgms-test --group-add 999 -v /repo/x:/repo/x -v /var/run/docker.sock:/var/run/docker.sock -w /repo/x -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true cfgms-test-runner"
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
# CI has a fresh host per job, so its line has no label for the sweep.
[[ -n "$ci_line" ]]; expect "the docker run line is found in production-gates.yml" $?
ci_line="${ci_line/#docker run --rm /docker run --rm --label com.docker.compose.project.working_dir=/repo/x }"
[[ "$OUT" == "$ci_line" ]]; expect "docker: command equals the production-gates.yml line plus the label; got CI line: $ci_line" $?
OUT="$(RUNNER_HOST_UID=1000 RUNNER_HOST_GID=1000 in_script 'runner_run_command docker /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
want="${ci_line% cfgms-test-runner} --user 1000:1000 -e HOME=/tmp cfgms-test-runner"
[[ "$OUT" == "$want" ]]; expect "docker: uid 1000 adds --user 1000:1000 -e HOME=/tmp before the image; got: $OUT" $?
OUT="$(RUNNER_HOST_UID=1000 RUNNER_HOST_GID=1234 in_script 'runner_run_command docker /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
[[ "$OUT" == *" --user 1000:1234 -e HOME=/tmp cfgms-test-runner" ]]; expect "docker: the gid of --user comes from RUNNER_HOST_GID" $?
OUT="$(PATH="$BIN:$PATH" FAKE_LOG="$TMP_ROOT/id.log" FAKE_RULES=$'id -u|||4321\nid -g|||8765' in_script 'runner_run_command docker /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
[[ "$OUT" == *" --user 4321:8765 -e HOME=/tmp cfgms-test-runner" ]]; expect "docker: without RUNNER_HOST_UID/GID the ids come from id -u / id -g" $?
for bad in "RUNNER_HOST_UID=abc RUNNER_HOST_GID=1000" "RUNNER_HOST_UID=1000 RUNNER_HOST_GID=-1" "RUNNER_HOST_UID=10;0 RUNNER_HOST_GID=1000"; do
    OUT="$(env "${bad%% *}" "${bad#* }" bash -c "source '$SCRIPT'"'; set +e; runner_run_command docker /repo/x 999; echo "rc=$?"' 2>&1)"
    [[ "$OUT" == *"must be numeric"* && "$OUT" == *"rc=2" ]]; expect "docker: non-numeric runner ids ($bad) are rejected with rc 2" $?
done
FAKE_RC_BIN="$TMP_ROOT/idfail"
mkdir -p "$FAKE_RC_BIN"
printf '#!/usr/bin/env bash\nexit 4\n' >"$FAKE_RC_BIN/id"
chmod +x "$FAKE_RC_BIN/id"
OUT="$(PATH="$FAKE_RC_BIN:$PATH" in_script 'runner_run_command docker /repo/x 999; echo "rc=$?"')"
[[ "$OUT" == "rc=2" ]]; expect "docker: a failing id -u is not masked, rc 2" $?
OUT="$(PATH="$BIN:$PATH" FAKE_LOG="$TMP_ROOT/id.log" in_script 'runner_run_command docker /repo/x 999 && echo "${RUNNER_CMD[*]}"')"
[[ "$OUT" == "$ci_line" ]]; expect "docker: default ids of uid 1001 give exactly the CI line" $?

OUT="$(in_script 'normalize_project_name "My.Repo_X"; echo "|"; normalize_project_name "__A-b C"; echo "|"; normalize_project_name "..."; echo "|"')"
[[ "$OUT" == $'myrepo_x|\na-bc|\n|' ]]; expect "normalize_project_name: lowercase, drop other chars, strip leading non-alnum; got: $OUT" $?

OUT="$(cd "$REPO_ROOT" && in_script 'compose_network_subnet cfgms-test')"
want="$(grep -m1 -oE 'subnet: *[0-9./]+' "$REPO_ROOT/docker-compose.test.yml" | awk '{print $2}')"
[[ -n "$want" && "$OUT" == "$want" ]]; expect "compose_network_subnet: reads the cfgms-test subnet of the real compose file" $?
OUT="$(cd "$REPO_ROOT" && in_script 'compose_services | wc -l')"
[[ "$OUT" == "$(grep -cE '^[[:space:]]+container_name:' "$REPO_ROOT/docker-compose.test.yml")" && "$OUT" -gt 10 ]]
expect "compose_services: one row per container_name of the real compose file" $?
OUT="$(cd "$REPO_ROOT" && in_script 'compose_services | grep -c "^postgres-test|cfgms-postgres-test|database$"')"
[[ "$OUT" == 1 ]]; expect "compose_services: service, container name and profiles of postgres-test" $?
OUT="$(cd "$REPO_ROOT" && in_script 'compose_services | grep "^timescaledb-test|"')"
[[ "$OUT" == "timescaledb-test|cfgms-timescaledb-test|timescale ha" ]]; expect "compose_services: several profiles of timescaledb-test" $?
# The suite lists, against the real compose file: fleet and compat are the
# services of their profile (counted independently with grep), the other two
# are fixed lists that must resolve. A new fleet/compat service or a renamed
# one fails here until the expectation is updated.
for pair in fleet:"fleet-controller fleet-steward-1 fleet-steward-2" compat:"compat-controller compat-steward-floor" \
    postgres:"cfgms-postgres-test cfgms-timescaledb-test" \
    controller_integration:"cfgms-postgres-test cfgms-timescaledb-test controller-standalone steward-standalone steward-true-standalone"; do
    st="${pair%%:*}"
    OUT="$(cd "$REPO_ROOT" && in_script "suite_container_names $st | tr '\n' ' '")"
    [[ "$OUT" == "${pair#*:} " ]]; expect "suite_container_names $st: the real compose file declares exactly ${pair#*:}; got: $OUT" $?
done
OUT="$(cd "$REPO_ROOT" && in_script "suite_container_names ha | tr '\n' ' '")"
[[ "$OUT" == "cfgms-postgres-test cfgms-timescaledb-test cfgms-s3-test cfgms-openbao-test cfgms-ha-ca-init controller-east controller-central controller-west steward-east steward-central steward-west cfgms-git-server-ha " ]]
expect "suite_container_names ha: the real compose file declares them all; got: $OUT" $?
[[ "$(grep -cE '^      - fleet( |$)' "$REPO_ROOT/docker-compose.test.yml")" == 3 && "$(grep -cE '^      - compat( |$)' "$REPO_ROOT/docker-compose.test.yml")" == 2 ]]
expect "compose file: three fleet and two compat profile entries (matches the lists above)" $?

OUT="$(in_script 'runner_test_script')"
ok=0
for needle in 'go test -v -race -timeout=10m' './test/integration/...' 'grep -v "test/integration$"' 'grep -v "test/integration/ha$"'; do
    grep -qF -- "$needle" <<<"$OUT" || ok=1
done
expect "runner script: go test line and package filters" $ok
! grep -q 'TestE2EScenarios' <<<"$OUT"; expect "runner script: no TestE2EScenarios" $?

OUT="$(in_script 'runner_ha_test_script')"
[[ "$(grep -c 'go test ' <<<"$OUT")" == 1 && "$(grep 'go test ' <<<"$OUT" | grep -oE '\./[^ ]+')" == "./test/integration/ha/..." ]]
expect "ha runner script: one go test line, only ./test/integration/ha/...; got: $OUT" $?
minutes="$(sed -n 's/.*go test .*-timeout=\([0-9][0-9]*\)m .*/\1/p' <<<"$OUT")"
[[ -n "$minutes" && "$minutes" -ge 60 ]]; expect "ha runner script: go test timeout of 60 minutes or more; got: ${minutes:-none}" $?
[[ "$(head -n 1 <<<"$OUT")" == "set -e" ]] && grep -qxF 'bash scripts/go-fetch-retry.sh mod download' <<<"$OUT"
expect "ha runner script: set -e and module download with retry" $?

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
cat >"$FXR/docker-compose.test.yml" <<'YML'
x-ha-hosts: &ha-hosts
  - "controller-east:172.20.0.11"
  - "timescaledb-test:172.20.1.21"
services:
  postgres-test:
    container_name: cfgms-postgres-test
    profiles:
      - database  # a comment
  timescaledb-test:
    container_name: "quoted-ts"  # a comment
    profiles: [timescale, ha]
  controller-standalone:
    container_name: ctl-standalone
  steward-standalone:
    container_name: 'sq-name'
  steward-true-standalone:
    container_name: st-true
  redis-test:
    container_name: cfgms-redis-test
  fleet-controller:
    container_name: fleet-controller
    profiles:
      - fleet
  fleet-steward-1:
    container_name: fleet-s1
    profiles:
      - fleet
  compat-controller:
    container_name: compat-c
    profiles:
      - compat
  s3-test:
    container_name: cfgms-s3-test
  openbao-test:
    container_name: cfgms-openbao-test
  ha-ca-init:
    container_name: cfgms-ha-ca-init
  controller-east:
    container_name: controller-east
  controller-central:
    container_name: controller-central
  controller-west:
    container_name: controller-west
  steward-east:
    container_name: steward-east
  steward-central:
    container_name: steward-central
  steward-west:
    container_name: steward-west
  git-server-ha:
    container_name: cfgms-git-server-ha
networks:
  cfgms-test:
    driver: bridge
    ipam:
      config:
        - subnet: 172.20.0.0/16
  cfgms-fleet:
    ipam:
      config:
        - subnet: 10.88.0.0/16
YML
for t in make go docker podman stat sleep psql jq ip id; do ln -s "$TMP_ROOT/fake-tool" "$FBIN/$t"; done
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

FX_LABEL="--label com.docker.compose.project.working_dir=$FXR"
FX_RUN="$TMP_ROOT/fx-run"
FXR_ROOT="$(cd "$FXR" && pwd -P)"
mkdir -p "$FX_RUN"
echo "$$ $FXR_ROOT" >"$FX_RUN/owner"

# run_fx <suite> [VAR=value]... runs the real script copy in suite mode, as the
# child call of a run (CFGMS_DOCKER_TIER_RUN is set): only the suite body.
run_fx() {
    local suite="$1"
    shift
    : >"$CALLS"
    : >"$CALLS.gen"
    mkdir -p "$FXR/test/integration/data" "$FXR/test/integration/transport/certs/ca"
    touch "$FXR/test/integration/data/stale" "$FXR/test/integration/transport/certs/ca/.cfgms-initialized"
    OUT="$(env PATH="$FBIN:$PATH" FAKE_LOG="$CALLS" CFGMS_DOCKER_TIER_RUN="$FX_RUN" RUNNER_HOST_UID=1001 RUNNER_HOST_GID=1001 "$@" \
        bash "$FXR/scripts/validator-docker-tier.sh" suite "$suite" 2>&1)"
    RC=$?
}

# rawcalls prints every logged call without its environment part; calls drops
# the preflight probes (docker compose version, the docker ps listing, podman info, ip, id)
# so the cases on the suite's own work stay exact.
rawcalls() { sed 's/ @@ .*//' "$CALLS"; }
calls() { rawcalls | grep -vE '^(docker compose version|docker ps -a --format|podman info|ip |id )' || true; }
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
want="$(expected_prepull docker)"$'\n'"$INFRA"$'\n'"docker build -t cfgms-test-runner -f Dockerfile.test-runner ."$'\n'"stat -c %g /var/run/docker.sock"
[[ "$(calls | sed '$d')" == "$want" ]]; expect "ci docker: pull of every base image, then setup, build, gid lookup, then run" $?
[[ -n "$BASES" && "$(calls | grep -c '^docker pull ')" == "$(wc -l <<<"$BASES")" ]]; expect "ci docker: every Dockerfile base image pulled" $?
want="docker run --rm $FX_LABEL --network cfgms-test --group-add 998 -v $FXR:$FXR -v /var/run/docker.sock:/var/run/docker.sock -w $FXR -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true cfgms-test-runner sh -c $RUNNER_SCRIPT_FLAT"
[[ "$(calls | tail -n 1)" == "$want" ]]; expect "ci docker: run line is the CI line with the docker gid, ending in sh -c <script>" $?
[[ "$(grep -vc 'DOCKER_HOST= CFGMS' "$CALLS")" == 0 ]]; expect "ci docker: DOCKER_HOST empty in every call" $?

for f in test-transport-setup build "run --rm"; do
    run_fx controller_integration FAKE_FAIL="$f"
    last="$(calls | tail -n 1)"
    [[ $RC -ne 0 && "$last" == *"$f"* ]]; expect "ci docker: failing '$f' fails the suite and stops there" $?
done
run_fx controller_integration FAKE_FAIL="test-transport-setup"
! grep -q -E '^docker (build|run) ' <<<"$(calls)"; expect "ci docker: setup failure: no runner build and no run after it" $?
run_fx controller_integration FAKE_FAIL="docker pull"
! grep -q '^make ' <<<"$(calls)"; expect "ci docker: a failed base image pull stops before any make call" $?
run_fx controller_integration
[[ "$(cat "$CALLS.gen")" == "data=gone certs=gone" ]]; expect "ci docker: stale test/integration/data and transport/certs are gone before generate-test-certificates" $?
calls_flat="$(calls | tr '\n' '~')"
[[ "$calls_flat" == *"make --no-print-directory test-integration-setup~make --no-print-directory generate-test-certificates~"* ]]; expect "ci docker: generate-test-certificates follows test-integration-setup" $?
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
[[ "$run" == "podman run --rm $FX_LABEL --userns=keep-id:uid=1001,gid=1001 "* && "$run" == *" -v $SOCK_OK:/var/run/docker.sock "* \
    && "$run" == *" -e CFGMS_TEST_CONTAINER_ENGINE=podman "* && "$run" != *"--group-add"* && "$run" == *" cfgms-test-runner sh -c "* ]]
expect "ci podman: run line has keep-id, socket mount and engine env, no group-add" $?
! grep -qE '^(docker|stat) ' <<<"$(calls)"; expect "ci podman: no docker and no stat call" $?
[[ "$(envs 'make ' | sort -u | grep -c 'DOCKER_BUILDKIT=0 ')" == 1 && "$(envs 'make ' | sort -u | grep -c 'COMPOSE_BAKE=false ')" == 1 ]]
expect "ci podman: make calls see DOCKER_BUILDKIT=0 and COMPOSE_BAKE=false" $?
[[ "$run" == *" -e DOCKER_BUILDKIT=0 -e COMPOSE_BAKE=false cfgms-test-runner sh -c "* ]]; expect "ci podman: run line passes the classic build env" $?
[[ "$(envs 'make ' | sort -u)" == *"COMPOSE_PROJECT_NAME=fxr" ]]; expect "ci podman: make calls see COMPOSE_PROJECT_NAME=fxr" $?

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
[[ "$(envs 'go ')" == "$(printf '%s\n' "DOCKER_HOST= CFGMS_TEST_INTEGRATION=1 COMPOSE_BAKE= CFGMS_SCHEMA_COMPAT_BASE_SHA= CFGMS_FIXTURE_ENV=from-env-test DOCKER_BUILDKIT=unset COMPOSE_PROJECT_NAME=fxr" "DOCKER_HOST= CFGMS_TEST_INTEGRATION=1 COMPOSE_BAKE= CFGMS_SCHEMA_COMPAT_BASE_SHA= CFGMS_FIXTURE_ENV=from-env-test DOCKER_BUILDKIT=unset COMPOSE_PROJECT_NAME=fxr")" ]]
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
[[ $RC -eq 0 && "$(calls)" == "make --no-print-directory test-e2e-fleet" && "$(envs make)" == "DOCKER_HOST=unix://$SOCK_OK CFGMS_TEST_INTEGRATION= COMPOSE_BAKE=false "* ]]
expect "fleet podman: COMPOSE_BAKE=false, DOCKER_HOST=unix://<socket>" $?
run_fx fleet FAKE_FAIL=test-e2e-fleet
[[ $RC -ne 0 ]]; expect "fleet: failing make fails the suite" $?

run_fx compat
[[ $RC -ne 0 && "$OUT" == *v9.9.9* && "$OUT" == *"git fetch --tags"* && -z "$(calls)" ]]; expect "compat: missing floor tag fails, names it, no make call" $?
git -C "$FXR" tag v9.9.9
run_fx compat
[[ $RC -eq 0 && "$(calls)" == "make --no-print-directory test-e2e-compat" && "$(envs make)" == *"COMPOSE_BAKE=1 "* ]]
expect "compat: with the tag, make test-e2e-compat runs" $?
run_fx compat "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK"
[[ $RC -eq 0 && "$(envs make)" == "DOCKER_HOST=unix://$SOCK_OK "* ]]; expect "compat podman: DOCKER_HOST exported to make" $?

echo "suite bodies: docker runner user and build env"

run_fx controller_integration
[[ "$(envs 'make ' | sort -u | grep -c 'DOCKER_BUILDKIT=unset ')" == 1 && "$(envs 'make ' | sort -u | wc -l)" == 1 ]]
expect "ci docker: the script sets no DOCKER_BUILDKIT" $?
run_fx controller_integration RUNNER_HOST_UID=1000 RUNNER_HOST_GID=1000
want="docker run --rm $FX_LABEL --network cfgms-test --group-add 998 -v $FXR:$FXR -v /var/run/docker.sock:/var/run/docker.sock -w $FXR -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true --user 1000:1000 -e HOME=/tmp cfgms-test-runner sh -c $RUNNER_SCRIPT_FLAT"
[[ $RC -eq 0 && "$(calls | tail -n 1)" == "$want" ]]; expect "ci docker: uid 1000 run line carries --user 1000:1000 -e HOME=/tmp before the image" $?
run_fx controller_integration RUNNER_HOST_UID= RUNNER_HOST_GID= FAKE_RULES=$'id -u|||1234\nid -g|||5678'
[[ $RC -eq 0 && "$(calls | tail -n 1)" == *" --user 1234:5678 -e HOME=/tmp cfgms-test-runner sh -c "* ]]; expect "ci docker: default host ids come from id -u / id -g" $?

echo "suite body: ha"

HA_SCRIPT_FLAT="$(in_script runner_ha_test_script)"; HA_SCRIPT_FLAT="${HA_SCRIPT_FLAT//$'\n'/ }"
HA_SETUP="make --no-print-directory test-integration-setup"
HA_HOSTS="--add-host controller-east:172.20.0.11 --add-host timescaledb-test:172.20.1.21"
run_fx ha
want="$(expected_prepull docker)"$'\n'"$HA_SETUP"$'\n'"docker build -t cfgms-test-runner -f Dockerfile.test-runner ."$'\n'"stat -c %g /var/run/docker.sock"
want="$want"$'\n'"docker run --rm $FX_LABEL --network cfgms-test --group-add 998 -v $FXR:$FXR -v /var/run/docker.sock:/var/run/docker.sock -w $FXR -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true $HA_HOSTS cfgms-test-runner sh -c $HA_SCRIPT_FLAT"
[[ $RC -eq 0 && "$(calls)" == "$want" ]]; expect "ha docker: pull, integration setup only, runner build, gid lookup, run of the ha script" $?
[[ -e "$FXR/test/integration/data/stale" && ! -s "$CALLS.gen" ]]; expect "ha docker: no certificate generation and no removal of test data" $?
[[ "$(envs 'docker run')" == *"CFGMS_FIXTURE_ENV=from-env-test "* ]]; expect "ha docker: the run sees .env.test" $?
run_fx ha "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK"
run="$(calls | tail -n 1)"
[[ $RC -eq 0 && "$run" == "podman run --rm $FX_LABEL --userns=keep-id:uid=1001,gid=1001 --security-opt label=disable --network cfgms-test -v $FXR:$FXR -v $SOCK_OK:/var/run/docker.sock -w $FXR -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true -e CFGMS_TEST_CONTAINER_ENGINE=podman -e DOCKER_BUILDKIT=0 -e COMPOSE_BAKE=false $HA_HOSTS cfgms-test-runner sh -c $HA_SCRIPT_FLAT" ]]
expect "ha podman: the podman run line, ending in the ha script" $?
[[ "$(calls | grep -c '^podman build -t cfgms-test-runner ')" == 1 ]] && ! grep -qE '^(docker|stat) ' <<<"$(calls)"
expect "ha podman: podman build, no docker and no stat call" $?
for f in "docker pull" test-integration-setup "docker build"; do
    run_fx ha FAKE_FAIL="$f"
    [[ $RC -ne 0 ]] && ! grep -q '^docker run ' <<<"$(calls)"; expect "ha: failing '$f' fails the suite, no run" $?
done
run_fx ha FAKE_FAIL="run --rm"
[[ $RC -ne 0 ]]; expect "ha: a failing test run fails the suite" $?
cp "$FXR/docker-compose.test.yml" "$TMP_ROOT/compose.hosts"
sed '/^x-ha-hosts:/,/^services:/{/^services:/!d}' "$TMP_ROOT/compose.hosts" >"$FXR/docker-compose.test.yml"
run_fx ha
[[ $RC -ne 0 && "$OUT" == *"no x-ha-hosts entries"* && -z "$(calls)" ]]; expect "ha: a compose file without host entries fails before any call" $?
cp "$TMP_ROOT/compose.hosts" "$FXR/docker-compose.test.yml"
OUT="$(cd "$REPO_ROOT" && bash -c "source '$SCRIPT'; ha_host_args && printf '%s\n' \"\${RUNNER_HOST_ARGS[@]}\"")"
[[ "$(grep -c '^--add-host$' <<<"$OUT")" == 6 && "$(grep -cE '^[a-z0-9-]+:172\.20\.[0-9]+\.[0-9]+$' <<<"$OUT")" == 6 ]]; expect "ha: six host entries read from the real compose file" $?

echo "suite form called directly"

# run_direct <suite> [VAR=value]...: the suite form as a person calls it.
run_direct() { rm -rf "$FXR/test/integration/logs" "$FXR/test/integration/mqtt_quic" "$FXR/controller.cfg"; direct_as_is "$@"; }
direct_as_is() { make_creds "$FXR"; echo 'CFGMS_FIXTURE_ENV=from-env-test' >"$FXR/.env.test"; run_fx "$1" CFGMS_DOCKER_TIER_RUN= "${@:2}"; }
FX_CLEANUPS=$'make --no-print-directory test-transport-cleanup\nmake --no-print-directory test-integration-cleanup'
run_direct controller_integration
[[ $RC -eq 0 && "$(calls | grep '^make ')" == "$INFRA"$'\n'"$FX_CLEANUPS" && "$(calls | grep -c '^docker run ')" == 1 ]]
expect "direct: the suite body runs once, then both cleanup targets" $?
creds_gone "$FXR"; expect "direct: the credential files are gone" $?
[[ -s "$CALLS.gen" && "$(cd "$FXR" && echo test/integration/* test/integration/transport/*)" == "test/integration/transport test/integration/transport/*" && ! -e "$FXR/controller.cfg" ]]
expect "direct: the generated certificates, test data, logs and controller.cfg are gone" $?
mkdir -p "$FXR/test/integration/logs" "$FXR/test/integration/mqtt_quic/certs"
echo mine >"$FXR/test/integration/logs/mine"
echo mine >"$FXR/test/integration/mqtt_quic/certs/mine"
direct_as_is controller_integration
[[ $RC -eq 0 && -e "$FXR/test/integration/logs/mine" && -e "$FXR/test/integration/mqtt_quic/certs/mine" && ! -e "$FXR/test/integration/data" && ! -e "$FXR/controller.cfg" ]]
expect "direct: directories that were there before the suite stay" $?
run_direct controller_integration FAKE_FAIL="docker pull"
[[ $RC -eq 1 && -e "$FXR/test/integration/data/stale" && -e "$FXR/test/integration/transport/certs/ca/.cfgms-initialized" ]]
expect "direct: a suite that fails before it generates certificates leaves the ones of an earlier run" $?
run_direct postgres FAKE_FAIL="pkg/testing/storage"
[[ $RC -eq 3 && "$(calls | grep '^make ' | tail -n 2)" == "$FX_CLEANUPS" ]] && creds_gone "$FXR"; expect "direct: a failing suite is cleaned up and keeps its exit code" $?
[[ -e "$FXR/test/integration/data/stale" ]]; expect "direct: postgres does not touch the test data" $?
run_direct postgres FAKE_FAIL="test-transport-cleanup"
[[ $RC -eq 1 && "$(calls | grep -c test-integration-cleanup)" == 1 ]]; expect "direct: a failed cleanup fails a suite that passed" $?
# A leftover CFGMS_DOCKER_TIER_RUN is not taken for a child call: with the lock held,
# the suite form is refused. Own is the control: it is a child call and runs.
STALE="$TMP_ROOT/stale-run"
mkdir -p "$STALE"
for own in "dead:4194305 $FXR_ROOT" "other checkout:$$ $OFX" "own:$$ $FXR_ROOT"; do
    echo "${own#*:}" >"$STALE/owner"
    OUT="$(cd "$FXR" && flock -n . env PATH="$FBIN:$PATH" FAKE_LOG="$CALLS" CFGMS_DOCKER_TIER_RUN="$STALE" bash scripts/validator-docker-tier.sh suite fleet 2>&1)"; RC=$?
    if [[ "$own" == own:* ]]; then [[ $RC -eq 0 ]]; else [[ $RC -eq 1 && "$OUT" == *"another run is active"* ]]; fi
    expect "CFGMS_DOCKER_TIER_RUN of a run that is '${own%%:*}'" $?
done
echo 'CFGMS_FIXTURE_ENV=from-env-test' >"$FXR/.env.test"

# hermetic_path <dir> <fake>... fills <dir> with symlinks to basic tools and to
# the fake tool under each given name, and prints the dir.
hermetic_path() {
    local d="$1" t real
    shift
    mkdir -p "$d"
    for t in bash env awk sed grep git cat mkdir rm dirname basename tr sort head tail wc cut timeout; do
        [[ "$t" == git && -n "${HERMETIC_NO_GIT:-}" ]] && continue
        real="$(type -P "$t")" && ln -sf "$real" "$d/$t"
    done
    for t in "$@"; do ln -sf "$TMP_ROOT/fake-tool" "$d/$t"; done
    printf '%s' "$d"
}

echo "preflight: host tools"

# missing_list prints the tools named after "missing host tools:" in the output.
missing_list() { grep 'missing host tools' <<<"$OUT" | sed 's/.*missing host tools: //'; }

HB="$(hermetic_path "$TMP_ROOT/hb1" make go docker jq)"
run_fx postgres PATH="$HB"
[[ $RC -ne 0 && "$(missing_list)" == "psql" && "$OUT" == *check-schema-compat.sh* && "$OUT" == *"PostgreSQL client"* ]] && ! grep -q '^make ' <<<"$(rawcalls)"
expect "postgres without psql: fails fast naming psql only, no make call" $?
HB="$(hermetic_path "$TMP_ROOT/hb2" make docker)"
run_fx postgres PATH="$HB"
[[ $RC -ne 0 && "$(missing_list)" == "go, psql, jq" && "$(grep -c 'missing host tools' <<<"$OUT")" == 1 ]]
expect "postgres without go, psql and jq: one message names all three" $?
HB="$(hermetic_path "$TMP_ROOT/hb3" make go docker psql jq)"
run_fx postgres PATH="$HB"
[[ $RC -eq 0 ]]; expect "postgres with exactly its tools on PATH: passes (hermetic PATH works)" $?
HB="$(hermetic_path "$TMP_ROOT/hb4" make go docker)"
run_fx fleet PATH="$HB"
[[ $RC -eq 0 ]]; expect "fleet without psql and jq: passes" $?
HB="$(hermetic_path "$TMP_ROOT/hb5" make docker psql jq)"
run_fx fleet PATH="$HB"
[[ $RC -ne 0 && "$(missing_list)" == "go" && -z "$(calls)" ]]; expect "fleet without go: fails naming go" $?
HB="$(HERMETIC_NO_GIT=1 hermetic_path "$TMP_ROOT/hb5g" make go docker)"
run_fx fleet PATH="$HB"
[[ $RC -ne 0 && "$(missing_list)" == "git" && -z "$(calls)" ]]; expect "fleet without git: fails naming git" $?
HB="$(hermetic_path "$TMP_ROOT/hb6" make go docker)"
run_fx controller_integration PATH="$HB"
[[ $RC -ne 0 && "$(missing_list)" == "stat" && -z "$(calls)" ]]; expect "controller_integration under docker without stat: fails naming stat" $?
HB="$(hermetic_path "$TMP_ROOT/hb7" make go docker)"
run_fx compat PATH="$HB"
[[ $RC -eq 0 ]]; expect "compat with make go docker git: passes" $?
HB="$(hermetic_path "$TMP_ROOT/hb8" make go docker)"
run_fx fleet "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" PATH="$HB"
[[ $RC -ne 0 && "$(missing_list)" == "podman" ]]; expect "podman without the podman tool: fails naming podman only" $?
HB="$(hermetic_path "$TMP_ROOT/hb9" make go podman)"
run_fx fleet "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" PATH="$HB"
[[ $RC -ne 0 && "$(missing_list)" == "docker" ]]; expect "podman without the docker CLI: the missing list is exactly docker" $?
HB="$(hermetic_path "$TMP_ROOT/hb10" make go docker podman)"
run_fx fleet "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" PATH="$HB"
[[ $RC -eq 0 ]]; expect "podman with make go docker podman: fleet passes without stat, psql, jq" $?

HB="$(hermetic_path "$TMP_ROOT/hbha" make go docker)"
run_fx ha PATH="$HB"
[[ $RC -ne 0 && "$(missing_list)" == "stat" && -z "$(calls)" ]]; expect "ha under docker without stat: fails naming stat" $?

for s in controller_integration postgres fleet compat ha; do
    run_fx "$s" FAKE_FAIL="compose version"
    [[ $RC -ne 0 && "$(missing_list)" == *"docker compose"* ]] && ! grep -q '^make ' <<<"$(rawcalls)"
    expect "$s: missing docker compose plugin fails the suite, no make call" $?
done
run_fx fleet "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" FAKE_FAIL="compose version"
[[ $RC -ne 0 && "$(missing_list)" == *"docker compose"* ]]; expect "podman: missing docker compose plugin fails the suite" $?

echo "preflight: foreign containers"

# Lines are <name>|<compose project>|<working dir>. Ownership is the working dir.
FXR_P="$(cd "$FXR" && pwd -P)"
PSN='ps -a --format {{.Names}}'
F_PG="$PSN|||cfgms-postgres-test|other|/elsewhere\\nquoted-ts||\\nunrelated|other|/elsewhere\\nsq-name|fxr|$FXR"
for s in controller_integration postgres; do
    run_fx "$s" FAKE_RULES="$F_PG"
    [[ $RC -ne 0 && "$OUT" == *"cfgms-postgres-test (compose project 'other', working dir '/elsewhere')"* && "$OUT" == *"quoted-ts (no compose project, no working dir label)"* \
        && "$OUT" != *unrelated* && "$OUT" != *sq-name* && "$OUT" == *"docker rm -f cfgms-postgres-test quoted-ts"* ]]
    expect "$s: foreign containers named with project and working dir, plus the docker rm -f command" $?
    ! grep -qE '^(docker rm|make )' <<<"$(rawcalls)"; expect "$s: foreign containers: no rm call and no make call" $?
done
for s in fleet compat; do
    run_fx "$s" FAKE_RULES="$F_PG"
    [[ $RC -eq 0 ]]; expect "$s: a foreign postgres/timescale container is no failure (the suite never starts them)" $?
done
run_fx fleet FAKE_RULES="$PSN|||fleet-controller|other|/elsewhere"
[[ $RC -ne 0 && "$OUT" == *"fleet-controller (compose project 'other'"* ]]; expect "fleet: a foreign fleet-controller fails the suite" $?
for s in controller_integration postgres compat; do
    run_fx "$s" FAKE_RULES="$PSN|||fleet-controller|other|/elsewhere"
    [[ $RC -eq 0 ]]; expect "$s: a foreign fleet-controller is no failure" $?
done
run_fx compat FAKE_RULES="$PSN|||compat-c|other|/elsewhere"
[[ $RC -ne 0 && "$OUT" == *"compat-c (compose project 'other'"* ]]; expect "compat: a foreign compat container fails the suite" $?
run_fx controller_integration FAKE_RULES="$PSN|||st-true|other|/elsewhere"
[[ $RC -ne 0 && "$OUT" == *st-true* ]]; expect "controller_integration: the container of steward-true-standalone is checked" $?
run_fx postgres "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" FAKE_RULES="$F_PG"
[[ $RC -ne 0 && "$OUT" == *"podman rm -f cfgms-postgres-test quoted-ts"* ]] && ! grep -q ' rm ' <<<"$(rawcalls)"
expect "podman: the remove command names podman and nothing is removed" $?
run_fx postgres FAKE_RULES="$PSN|||cfgms-postgres-test|fxr|$FXR\\nquoted-ts|cfgms-test|$FXR_P"
[[ $RC -eq 0 ]]; expect "containers with our working dir (logical or physical), whatever their project, are no failure" $?
run_fx postgres FAKE_RULES="$PSN|||cfgms-postgres-test|fxr|/elsewhere"
[[ $RC -ne 0 && "$OUT" == *"working dir '/elsewhere'"* ]]; expect "a container of our project name from another working dir is foreign" $?
run_fx postgres FAKE_RULES="$PSN|||somebody|other|/elsewhere\\nunrelated||"
[[ $RC -eq 0 ]]; expect "foreign containers with other names are no failure" $?
cp "$FXR/docker-compose.test.yml" "$TMP_ROOT/compose.bak"
sed '/^  steward-true-standalone:/,/^  redis-test:/{/^  redis-test:/!d}' "$TMP_ROOT/compose.bak" >"$FXR/docker-compose.test.yml"
run_fx controller_integration
[[ $RC -ne 0 && "$OUT" == *"lists service 'steward-true-standalone', which docker-compose.test.yml does not declare"* ]] && ! grep -q '^make ' <<<"$(rawcalls)"
expect "drift: a suite service missing from the compose file fails loudly, before any make call" $?
run_fx postgres
[[ $RC -eq 0 ]]; expect "drift in another suite's service does not fail postgres" $?
sed '/^  fleet-controller:/,/^  compat-controller:/{/^  compat-controller:/!d}' "$TMP_ROOT/compose.bak" >"$FXR/docker-compose.test.yml"
run_fx fleet
[[ $RC -ne 0 && "$OUT" == *"no service of docker-compose.test.yml belongs to suite fleet"* ]]; expect "drift: no service with the fleet profile fails the suite" $?
sed '/^    container_name: cfgms-postgres-test$/d' "$TMP_ROOT/compose.bak" >"$FXR/docker-compose.test.yml"
run_fx postgres
[[ $RC -ne 0 && "$OUT" == *"service 'postgres-test' of suite postgres has no container_name"* ]]; expect "drift: a suite service without container_name fails the suite" $?
cp "$TMP_ROOT/compose.bak" "$FXR/docker-compose.test.yml"

for c in controller-east cfgms-postgres-test cfgms-s3-test cfgms-openbao-test cfgms-ha-ca-init cfgms-git-server-ha; do
    run_fx ha FAKE_RULES="$PSN|||$c|other|/elsewhere"
    [[ $RC -ne 0 && "$OUT" == *"$c (compose project 'other'"* ]] && ! grep -qE '^(docker rm|make )' <<<"$(rawcalls)"
    expect "ha: a foreign $c blocks the suite before any make call" $?
done

echo "preflight: podman host"

for s in controller_integration postgres fleet compat ha; do
    run_fx "$s" "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" FAKE_RULES=$'NetworkBackend|||cni'
    [[ $RC -ne 0 && "$OUT" == *"network backend is 'cni'"* && "$OUT" == *"netavark with aardvark-dns"* ]] && ! grep -q '^make ' <<<"$(rawcalls)"
    expect "$s under podman: a cni network backend fails the suite before any make call" $?
done
run_fx fleet "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" FAKE_FAIL="info --format {{.Host.NetworkBackend}}"
[[ $RC -ne 0 && "$OUT" == *"podman info failed"* ]] && ! grep -q '^make ' <<<"$(rawcalls)"; expect "podman: a failing podman info fails the suite" $?
run_fx fleet "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" FAKE_RULES=$'SELinuxEnabled|||true'
[[ $RC -eq 0 && "$OUT" == *"WARNING: SELinux is enabled"* && "$OUT" == *"label=false"* && "$OUT" == *"systemctl --user restart podman.service"* ]]
expect "podman: SELinux enabled is a warning, not a failure" $?
run_fx fleet "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK"
[[ $RC -eq 0 && "$OUT" != *WARNING* ]]; expect "podman: SELinux off prints no warning" $?
run_fx fleet
! grep -q '^podman ' <<<"$(rawcalls)"; expect "docker: podman info is never called" $?

echo "preflight: podman subnet"

# addr_rule <interface line>... builds the FAKE_RULES text for ip -4 -o addr show.
IPK='ip -4 -o addr'
for cidr in 172.20.0.1/16 172.16.5.1/12 172.20.5.5/24 172.20.0.0/16; do
    for s in controller_integration postgres ha; do
        run_fx "$s" "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" FAKE_RULES="$IPK|||1: lo    inet 127.0.0.1/8 scope host lo\\n3: br-x    inet $cidr brd 0.0.0.0 scope global br-x"
        [[ $RC -ne 0 && "$OUT" == *"172.20.0.0/16"* && "$OUT" == *"inet $cidr"* && "$OUT" != *"inet 127.0.0.1"* && "$OUT" == *"env -u DOCKER_HOST docker network rm"* ]] && ! grep -q '^make ' <<<"$(rawcalls)"
        expect "$s under podman: interface $cidr overlaps the compose subnet and fails, naming the interface line" $?
    done
done
[[ "$(rawcalls | grep '^ip ')" == "ip -4 -o addr show" ]]; expect "podman: the interfaces are read with ip -4 -o addr show" $?
for cidr in 10.0.0.5/24 127.0.0.1/8 172.21.0.1/16 192.168.1.2/24; do
    run_fx postgres "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" FAKE_RULES="$IPK|||1: lo    inet $cidr scope host lo"
    [[ $RC -eq 0 ]]; expect "postgres under podman: interface $cidr does not overlap and passes" $?
done
for s in fleet compat; do
    run_fx "$s" "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" FAKE_RULES="$IPK|||3: br-x    inet 172.20.0.1/16 scope global br-x"
    [[ $RC -eq 0 ]] && ! grep -q '^ip ' <<<"$(rawcalls)"; expect "$s under podman: the subnet is not checked" $?
done
run_fx controller_integration FAKE_RULES="$IPK|||3: br-x    inet 172.20.0.1/16 scope global br-x"
[[ $RC -eq 0 ]] && ! grep -q '^ip ' <<<"$(rawcalls)"; expect "controller_integration under docker: the subnet is not checked" $?
HB="$(hermetic_path "$TMP_ROOT/hb11" make go docker podman psql jq)"
run_fx postgres "${CIP[@]}" XDG_RUNTIME_DIR="$XDG_OK" PATH="$HB"
[[ $RC -eq 0 && "$OUT" == *"ip not found"* && "$OUT" == *172.20.0.0/16* ]] && grep -q '^make ' <<<"$(rawcalls)"
expect "postgres under podman without ip: one note, then the suite continues" $?

echo "makefile cleanup recipes (real runs in a fixture dir)"

# The recipes run against a copy of the Makefile in a temp dir with a fake
# docker first on PATH; never in the real repository (integration cleanup
# deletes .env.test there).
MKF="$TMP_ROOT/mkfx"
MKBIN="$TMP_ROOT/mkbin"
MKLOG="$TMP_ROOT/mk.log"
mkdir -p "$MKF" "$MKBIN"
cp "$REPO_ROOT/Makefile" "$MKF/Makefile"
cat >"$MKBIN/docker" <<'FAKE'
#!/usr/bin/env bash
# Fake docker: log the arguments and the key file variable; fail calls naming
# the override file when FAKE_DOCKER_FAIL_OVERRIDE is set.
echo "$* @@ KEY=${CFGMS_SECRETS_KEY_FILE-unset}" >>"$MK_LOG"
[[ -n "${FAKE_DOCKER_FAIL_OVERRIDE:-}" && "$*" == *docker-compose.test.override.yml* ]] && exit 1
exit 0
FAKE
chmod +x "$MKBIN/docker"
# mk_run <target> [with-env] [VAR=value]... runs the recipe in the fixture.
mk_run() {
    local target="$1" withenv="$2"
    shift 2
    : >"$MKLOG"
    rm -f "$MKF/.env.test" "$MKF/docker-compose.test.override.yml"
    echo key >"$MKF/.cfgms-test-secrets.key"
    if [[ "$withenv" == with-env ]]; then
        echo 'CFGMS_SECRETS_KEY_FILE=/tmp/dummy-key' >"$MKF/.env.test"
    fi
    echo 'services: {}' >"$MKF/docker-compose.test.override.yml"
    OUT="$(env -u CFGMS_TEST_CONTAINER_ENGINE -u CFGMS_SECRETS_KEY_FILE -u MAKEFLAGS -u MFLAGS -u MAKELEVEL \
        PATH="$MKBIN:$PATH" MK_LOG="$MKLOG" "$@" make --no-print-directory -C "$MKF" "$target" 2>&1)"
    RC=$?
}
mk_run test-transport-cleanup with-env
[[ $RC -eq 0 && "$(wc -l <"$MKLOG")" == 1 && "$(cat "$MKLOG")" == *"--profile ha down --remove-orphans -v @@ KEY=/tmp/dummy-key" ]]
expect "test-transport-cleanup: the compose down sees CFGMS_SECRETS_KEY_FILE from .env.test, with --profile ha" $?
mk_run test-transport-cleanup no-env
[[ $RC -eq 0 && "$(cat "$MKLOG")" == *"--profile ha down --remove-orphans -v @@ KEY=/dev/null" ]]
expect "test-transport-cleanup: without .env.test the key file defaults to /dev/null" $?
mk_run test-transport-cleanup no-env FAKE_DOCKER_FAIL_OVERRIDE=1 CFGMS_SECRETS_KEY_FILE=/tmp/own-key
[[ "$(cat "$MKLOG")" == *"KEY=/tmp/own-key" ]]; expect "test-transport-cleanup: a key file already in the environment is kept" $?
cp "$MKBIN/docker" "$MKBIN/docker.real"
printf '#!/usr/bin/env bash\necho "boom: engine down" >&2\nexit 1\n' >"$MKBIN/docker"
mk_run test-transport-cleanup no-env
[[ $RC -eq 0 && "$OUT" == *"boom: engine down"* ]]; expect "test-transport-cleanup: a failing down stays visible (stderr kept) and does not fail the target" $?
mv "$MKBIN/docker.real" "$MKBIN/docker"
mk_run test-integration-cleanup with-env
[[ ! -e "$MKF/.env.test" && ! -e "$MKF/.cfgms-test-secrets.key" ]]; expect "test-integration-cleanup: removes .cfgms-test-secrets.key together with .env.test" $?
[[ $RC -eq 0 && "$(wc -l <"$MKLOG")" == 1 && "$(cat "$MKLOG")" == *"-f docker-compose.test.override.yml --profile database --profile timescale down -v --remove-orphans @@ KEY=/tmp/dummy-key" ]]
expect "test-integration-cleanup: down with --profile database --profile timescale and the key file from .env.test" $?
mk_run test-integration-cleanup no-env FAKE_DOCKER_FAIL_OVERRIDE=1
[[ $RC -eq 0 && "$(wc -l <"$MKLOG")" == 2 && "$(grep -c -- '--profile database --profile timescale down -v --remove-orphans @@ KEY=/dev/null' "$MKLOG")" == 2 ]] \
    && ! grep -q 'override' <<<"$(sed -n 2p "$MKLOG")"
expect "test-integration-cleanup: both down calls (with and without the override file) carry both profiles; key file /dev/null without .env.test" $?
[[ ! -e "$MKF/.env.test" && ! -e "$MKF/docker-compose.test.override.yml" ]]; expect "test-integration-cleanup: removes the generated .env.test and override file" $?

echo "makefile targets (dry runs in a fixture dir)"

# make still runs a recipe line that names $(MAKE) under -n, so the dry runs use
# the Makefile copy and the fake docker too.
mk_dry() {
    : >"$MKLOG"
    OUT="$(env -u CFGMS_TEST_CONTAINER_ENGINE -u MAKEFLAGS -u MFLAGS -u MAKELEVEL \
        PATH="$MKBIN:$PATH" MK_LOG="$MKLOG" make --no-print-directory -C "$MKF" -n "$1" 2>/dev/null)"
    RC=$?
}
for pair in test-validator-docker: \
    test-validator-docker-controller-integration:controller_integration \
    test-validator-docker-postgres:postgres test-validator-docker-fleet:fleet \
    test-validator-docker-compat:compat test-validator-docker-ha:ha; do
    t="${pair%%:*}" s="${pair#*:}"
    mk_dry "$t"
    want="./scripts/validator-docker-tier.sh${s:+ suite $s}"
    [[ $RC -eq 0 && "$OUT" == "$want" ]]; expect "$t: runs $want" $?
    grep -qE "^\.PHONY:.* $t( |\$)" "$MKF/Makefile"; expect "$t: is .PHONY" $?
done
mk_dry test-integration-ha
[[ $RC -eq 0 && "$OUT" == "CFGMS_DOCKER_TIER_SUITES=ha ./scripts/validator-docker-tier.sh" ]]
expect "test-integration-ha: runs the tier script with CFGMS_DOCKER_TIER_SUITES=ha" $?
grep -qE '^\.PHONY:.* test-integration-ha( |$)' "$MKF/Makefile" && grep -qE '^test-integration-ha: +## .+' "$MKF/Makefile"
expect "test-integration-ha: is .PHONY and has a help text" $?
mk_dry test-e2e-ci
[[ $RC -eq 0 ]] && grep -qF 'grep -v "test/integration/ha$"' <<<"$OUT"
expect "test-e2e-ci: leaves test/integration/ha out of go test" $?
grep -E 'echo .*test/integration/ha is not run here.*make test-integration-ha' <<<"$OUT" >/dev/null
expect "test-e2e-ci: says that HA is not run and names make test-integration-ha" $?
mk_dry test-integration-unified
[[ $RC -eq 0 ]] && ! grep -qE 'go test[^;&|]*test/integration/ha' <<<"$OUT"
expect "test-integration-unified: no go test of test/integration/ha" $?
grep -qF 'make test-integration-ha' <<<"$OUT"; expect "test-integration-unified: names make test-integration-ha" $?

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
