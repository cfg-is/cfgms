#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# validator-docker-tier.sh — body of `make test-validator-docker`: runs the four
# Docker test suites GitHub CI runs (controller integration, Postgres, fleet
# E2E, steward compat E2E) in sequence, under Docker or rootless podman. It can
# also run the HA suite (./test/integration/ha), which is not one of the four
# and runs only when named (make test-integration-ha).
#
# Usage:
#   scripts/validator-docker-tier.sh                 run the listed suites, then print a summary
#   scripts/validator-docker-tier.sh suite <name>    run one suite, without a summary
#
# Both forms take the lock, check the host, run the suite in a child process and
# clean up after it. The child process (for the first form: through its Make
# target) is this script again, in the suite form, with CFGMS_DOCKER_TIER_RUN
# set; that call runs only the suite body.
#
# Environment:
#   CFGMS_TEST_CONTAINER_ENGINE  "podman" or empty/unset (docker); anything else exits 2
#   CFGMS_DOCKER_TIER_SUITES     whitespace separated suite names to run, in order
#                                (default: controller_integration postgres fleet
#                                compat; "ha" is valid but only runs when named)
#   DOCKER_HOST                  docker: left alone (never set or unset here).
#                                podman: optional, must be unix://<absolute path
#                                without ':'> naming the podman API socket; any
#                                other value exits 2. Unset, the socket is
#                                $XDG_RUNTIME_DIR/podman/podman.sock (what stock
#                                rootless podman listens on); XDG_RUNTIME_DIR must
#                                then be set (else exit 2). The socket must exist
#                                (else exit 1; run: systemctl --user start
#                                podman.socket). Under podman the script exports
#                                DOCKER_HOST=unix://<socket> so the `docker compose`
#                                calls in the Make targets reach podman, and mounts
#                                the socket into the test runner. Podman builds
#                                through its native classic build API, so under
#                                podman the script also exports DOCKER_BUILDKIT=0
#                                and COMPOSE_BAKE=false (overriding the caller):
#                                the BuildKit path through the podman socket fails
#                                ("unable to join session keyring").
#   COMPOSE_PROJECT_NAME         compose project of this run (default: the
#                                repository directory name). Normalised like
#                                compose does (lowercase, only [a-z0-9_-], first
#                                char [a-z0-9]) and exported; empty exits 2.
#   RUNNER_HOST_UID/_GID         docker only: ids the runner container runs as
#                                (default: the ids of the calling user).
#   CFGMS_DOCKER_TIER_RUN        internal, set by the script for its own child
#                                call: the private directory of the run. Do not
#                                set it.
#   TMPDIR                       where the private directory of the run is made
#                                (default /tmp). The suite gets a TMPDIR in it.
#
# One run per checkout: a run holds an flock on the repository root directory,
# for both engines and both forms of the call. A second run in the same checkout
# stops at once with exit 1 and changes nothing. The kernel drops the lock when
# the script process ends, however it ends, and no lock file exists.
#
# Host prerequisites: flock, setsid (util-linux) and timeout, checked first. Then,
# per suite, before any slow step, all missing tools reported at once: make, git,
# go, the docker CLI with the compose plugin (also under podman, where it talks to
# the podman socket), podman under podman, stat for controller_integration and ha
# under docker, psql and jq for postgres
# (scripts/check-schema-compat.sh needs them). The preflight also fails when a
# container that is not from this checkout (its compose working_dir label is not
# the repository root) holds a fixed container_name of docker-compose.test.yml
# that the suite starts, and, under podman, when the network backend is not
# netavark (every suite) or when the cfgms-test subnet overlaps a host interface
# address (controller_integration, postgres and ha). An enabled SELinux only warns.
# It names what it found and never removes anything of another checkout. A suite
# that the preflight refuses does not start: it gets a FAIL line, nothing is
# cleaned up or swept for it, and the next suite goes on.
#
# Cleanup: after each suite that ran, passed or not:
#   1. Both cleanup Make targets. They remove by compose project name, so they
#      are left out, with a warning, while a container of another working dir
#      uses this run's project.
#   2. The files of the run: .env.test, .cfgms-test-secrets.key and
#      docker-compose.test.override.yml (also when an earlier `make
#      test-integration-setup` made them), and the temporary files of the suite
#      with the git worktrees in them. After controller_integration also the
#      certificates and test data it generated: test/integration/data and
#      test/integration/transport/certs (it deletes those of earlier runs before
#      it generates its own), and test/integration/mqtt_quic,
#      test/integration/logs and controller.cfg when they were not there before.
#   3. A sweep of what this checkout left: containers whose compose working_dir
#      label is the repository root (any project, including the fixed cfgms-test
#      project of the Go integration helpers; the test runner carries the label
#      too), and the networks and volumes of this run's project, of cfgms-test
#      and of the removed containers' projects, unless a container of another
#      working dir still uses that project (then it warns and leaves them).
# The same sweep runs once before the first suite. Images and built binaries
# stay. ha generates no certificates here (its compose service ha-ca-init makes
# the CA) and runs only the integration setup; the suite starts its own cluster
# from inside the runner.
#
# Interrupt: SIGINT, SIGTERM, SIGHUP and SIGPIPE end the run, whether they reach
# only this script or the whole process group. A suite that runs is stopped at
# once: the script ends its process group (SIGTERM, then SIGKILL after 30
# seconds), removes the test runner container, does the cleanup above and exits.
# Outside a suite the signal takes effect when the current command has ended. More
# signals do not stop the cleanup. Engine calls and cleanup targets have a time
# limit, so an engine that does not answer cannot hold the script. A signal that
# the caller ignores (nohup: SIGHUP) stays ignored.
# After a SIGKILL nothing is cleaned up, and a suite that runs goes on until it
# ends by itself. The sweep of the next run removes the containers, networks and
# volumes; generated files can stay.
#
# Exit codes: 0 all passed, 1 a suite or a cleanup failed, a preflight refused a
# suite, another run is active, or the podman socket, flock, setsid or timeout is
# missing, 2 usage or configuration error, 129 SIGHUP, 130 SIGINT, 141 SIGPIPE,
# 143 SIGTERM. In the suite form a suite that failed gives its own exit code.

set -euo pipefail

DEFAULT_SUITES=(controller_integration postgres fleet compat)
VALID_SUITES=("${DEFAULT_SUITES[@]}" ha)
ENGINE="docker"
RUNNER_CMD=()
RUNNER_HOST_ARGS=()
RUNNER_LABEL="com.docker.compose.project.working_dir"
PODMAN_SOCK=""
PROJECT=""

# Files and directories that hold what a run generates (relative to the root).
CREDENTIAL_FILES=(.env.test .cfgms-test-secrets.key docker-compose.test.override.yml)
GENERATED_DIRS=(test/integration/transport/certs test/integration/data)
# Also written by generate-test-certificates, but not cleared before it: they are
# removed only when they were not there before the suite.
GENERATED_IF_NEW=(test/integration/mqtt_quic test/integration/mqtt_quic/certs test/integration/logs controller.cfg)

# How long an interrupted suite may take for its own teardown before SIGKILL.
STOP_GRACE_SECONDS=30

# Time limits for one engine call and for one cleanup target of the cleanup.
ENGINE_CALL_SECONDS=120
CLEANUP_TARGET_SECONDS=300

# State of a run. OPEN_SUITE names the suite that has started and is not cleaned
# up yet; NEW_PATHS are the GENERATED_IF_NEW entries that were absent before it.
# RUN_DIR is the private directory of the run: "owner" holds the pid of the run and
# the repository root, "tmp" is the TMPDIR of the suite, and "generated" exists
# once the suite has started to generate certificates.
OPEN_SUITE=""
NEW_PATHS=()
RUN_DIR=""

die_usage() {
    echo "validator-docker-tier: $*" >&2
    exit 2
}

resolve_engine() {
    case "${CFGMS_TEST_CONTAINER_ENGINE:-}" in
        podman) ENGINE="podman" ;;
        "") ENGINE="docker" ;;
        *) die_usage "CFGMS_TEST_CONTAINER_ENGINE must be 'podman' or empty (docker), got '${CFGMS_TEST_CONTAINER_ENGINE}'" ;;
    esac
}

# normalize_project_name <raw> prints the name the way compose normalises it:
# lowercase, every char outside [a-z0-9_-] deleted, then leading chars that are
# not [a-z0-9] stripped. May print nothing.
normalize_project_name() {
    local p
    # ASCII only on purpose: compose lowercases ASCII letters, whatever the locale.
    # shellcheck disable=SC2018,SC2019
    p="$(printf '%s' "$1" | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9_-')"
    printf '%s' "${p#"${p%%[a-z0-9]*}"}"
}

# resolve_project sets PROJECT from COMPOSE_PROJECT_NAME or the repository
# directory name (the current directory) and exports COMPOSE_PROJECT_NAME.
resolve_project() {
    PROJECT="$(normalize_project_name "${COMPOSE_PROJECT_NAME:-${PWD##*/}}")"
    [[ -n "$PROJECT" ]] || die_usage "compose project name is empty after normalisation; set COMPOSE_PROJECT_NAME"
    export COMPOSE_PROJECT_NAME="$PROJECT"
}

is_valid_suite() {
    local s
    for s in "${VALID_SUITES[@]}"; do
        [[ "$s" == "$1" ]] && return 0
    done
    return 1
}

# validate_suites <name>... exits 2 on an empty list or any unknown name.
validate_suites() {
    if [[ $# -eq 0 ]]; then
        die_usage "empty suite list (valid: ${VALID_SUITES[*]})"
    fi
    local s
    for s in "$@"; do
        is_valid_suite "$s" || die_usage "unknown suite '$s' (valid: ${VALID_SUITES[*]})"
    done
}

# dockerfile_base_images <file>... prints the unique image refs of the FROM
# lines, one per line, in first-seen order. --platform flags, AS clauses,
# references to an earlier stage of the same file and scratch are skipped.
dockerfile_base_images() {
    awk '
        FNR == 1 { delete stages }
        toupper($1) == "FROM" {
            i = 2
            while (i <= NF && $i ~ /^--/) i++
            ref = $i
            stage = ""
            if (toupper($(i + 1)) == "AS") stage = tolower($(i + 2))
            if (ref != "" && ref != "scratch" && !(tolower(ref) in stages) && !(ref in seen)) {
                seen[ref] = 1
                print ref
            }
            if (stage != "") stages[stage] = 1
        }
    ' "$@"
}

# pull_with_retry <ref>: same policy as the CI workflow (5 attempts, 3s delay, doubling).
pull_with_retry() {
    local image="$1" attempt=1 max_attempts=5 delay=3
    until "$ENGINE" pull "$image"; do
        if [[ "$attempt" -ge "$max_attempts" ]]; then
            echo "failed to pull $image after $max_attempts attempts" >&2
            return 1
        fi
        echo "pull of $image failed (attempt $attempt/$max_attempts); retrying in ${delay}s"
        sleep "$delay"
        attempt=$((attempt + 1))
        delay=$((delay * 2))
    done
}

# prepull_base_images pulls every base image of the Dockerfiles the suite
# builds that is not in the local image store yet. It fails when the FROM lines
# cannot be read, name no image, or hold an unresolved build argument, so a
# renamed Dockerfile cannot turn the pre-pull into a silent no-op.
prepull_base_images() {
    local refs ref
    refs="$(dockerfile_base_images cmd/steward/Dockerfile cmd/steward/Dockerfile.debian \
        cmd/controller/Dockerfile Dockerfile.test-runner)" || {
        echo "cannot read the base images from the Dockerfile FROM lines" >&2
        return 1
    }
    if [[ -z "$refs" ]]; then
        echo "no base image found in the Dockerfile FROM lines" >&2
        return 1
    fi
    while IFS= read -r ref; do
        if [[ "$ref" == *'$'* ]]; then
            echo "FROM line uses a build argument the pre-pull cannot resolve: $ref" >&2
            return 1
        fi
        if "$ENGINE" image inspect "$ref" >/dev/null 2>&1; then
            echo "base image present: $ref"
        else
            pull_with_retry "$ref" || return 1
        fi
    done <<<"$refs"
}

# podman_socket_path prints the podman API socket path to use. Returns 2 for a
# DOCKER_HOST that is not unix://<absolute path without ':'> (the path is used
# in a -v src:dst mount) or an unset XDG_RUNTIME_DIR when DOCKER_HOST is unset,
# and 1 when the chosen path is not a socket.
podman_socket_path() {
    local sock
    if [[ -n "${DOCKER_HOST:-}" ]]; then
        sock="${DOCKER_HOST#unix://}"
        if [[ "$DOCKER_HOST" != unix://* || "$sock" != /* || "$sock" == *:* ]]; then
            echo "DOCKER_HOST '$DOCKER_HOST' is not usable under podman; it must be unix://<absolute path without ':'>" >&2
            return 2
        fi
    else
        if [[ -z "${XDG_RUNTIME_DIR:-}" ]]; then
            echo "XDG_RUNTIME_DIR is not set; rootless podman needs it for the API socket" >&2
            return 2
        fi
        sock="$XDG_RUNTIME_DIR/podman/podman.sock"
    fi
    if [[ ! -S "$sock" ]]; then
        echo "podman API socket not found at '$sock'; run: systemctl --user start podman.socket" >&2
        return 1
    fi
    printf '%s\n' "$sock"
}

# use_engine points the docker CLI at podman when ENGINE=podman: it resolves the
# socket (exit code of podman_socket_path on failure: 2 config, 1 missing
# socket), records it in PODMAN_SOCK and exports DOCKER_HOST, and forces the
# classic build API for compose (DOCKER_BUILDKIT=0, COMPOSE_BAKE=false). Under
# docker it changes nothing. Safe to call twice.
use_engine() {
    if [[ "$ENGINE" != "podman" ]]; then
        return 0
    fi
    local sock rc=0
    sock="$(podman_socket_path)" || rc=$?
    if [[ $rc -ne 0 ]]; then
        exit "$rc"
    fi
    PODMAN_SOCK="$sock"
    export DOCKER_HOST="unix://$sock"
    export DOCKER_BUILDKIT=0 COMPOSE_BAKE=false
}

# runner_run_command <engine> <repo_dir> <docker_gid> [podman_socket] fills
# RUNNER_CMD with the run command up to and including the image name. Under
# podman the socket (default PODMAN_SOCK) is mounted at /var/run/docker.sock and
# the gid is unused. RUNNER_HOST_ARGS goes in before the image name. The label is
# the one compose sets, so that sweep_own_project finds the runner too.
runner_run_command() {
    local engine="$1" repo="$2" gid="$3" sock="${4:-${PODMAN_SOCK:-}}"
    case "$engine" in
        docker)
            local uid="${RUNNER_HOST_UID:-}" gids="${RUNNER_HOST_GID:-}"
            [[ -n "$uid" ]] || uid="$(id -u)" || return 2
            [[ -n "$gids" ]] || gids="$(id -g)" || return 2
            if [[ ! "$uid" =~ ^[0-9]+$ || ! "$gids" =~ ^[0-9]+$ ]]; then
                echo "runner user ids must be numeric, got uid '$uid' gid '$gids' (RUNNER_HOST_UID/RUNNER_HOST_GID)" >&2
                return 2
            fi
            RUNNER_CMD=(docker run --rm --label "$RUNNER_LABEL=$repo" --network cfgms-test --group-add "$gid"
                -v "$repo:$repo" -v /var/run/docker.sock:/var/run/docker.sock
                -w "$repo" -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true)
            # The runner image runs as uid 1001 (the GitHub runner user). On any
            # other host that user cannot read the 0700 directories the host user
            # generated in the repository (test/integration/data, the transport
            # CA dir), so the container runs as the host user: the Docker
            # equivalent of podman's keep-id.
            if [[ "$uid" != 1001 ]]; then
                RUNNER_CMD+=(--user "$uid:$gids" -e HOME=/tmp)
            fi
            RUNNER_CMD+=(${RUNNER_HOST_ARGS[@]+"${RUNNER_HOST_ARGS[@]}"} cfgms-test-runner)
            ;;
        podman)
            if [[ -z "$sock" ]]; then
                echo "no podman socket path for the runner mount" >&2
                return 2
            fi
            # label=disable: on an SELinux host a confined container may not
            # connect to the user's API socket or read the repo mount.
            # podman builds through its native classic API, not BuildKit.
            RUNNER_CMD=(podman run --rm --label "$RUNNER_LABEL=$repo" "--userns=keep-id:uid=1001,gid=1001"
                --security-opt label=disable --network cfgms-test
                -v "$repo:$repo" -v "$sock:/var/run/docker.sock"
                -w "$repo" -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true
                -e CFGMS_TEST_CONTAINER_ENGINE=podman
                -e DOCKER_BUILDKIT=0 -e COMPOSE_BAKE=false
                ${RUNNER_HOST_ARGS[@]+"${RUNNER_HOST_ARGS[@]}"} cfgms-test-runner)
            ;;
        *)
            echo "unknown engine '$engine'" >&2
            return 2
            ;;
    esac
}

# runner_test_script prints the shell text run inside the runner container.
# TestE2EScenarios is left out on purpose: it is in-process and uses none of
# these Docker services (CI runs it on the pull request instead).
runner_test_script() {
    cat <<'SCRIPT'
set -e
bash scripts/go-fetch-retry.sh mod download
pkgs=$(go list ./test/integration/... | grep -v "test/integration$" | grep -v "test/integration/ha$")
if [ -z "$pkgs" ]; then
  echo "no integration packages found" >&2
  exit 1
fi
go test -v -race -timeout=10m $pkgs
SCRIPT
}

# runner_ha_test_script prints the shell text run inside the runner container
# for the ha suite. The runner has no Go build cache volume, so every run
# executes the tests.
runner_ha_test_script() {
    cat <<'SCRIPT'
set -e
bash scripts/go-fetch-retry.sh mod download
go test -v -race -timeout=60m ./test/integration/ha/...
SCRIPT
}

# ha_host_args fills RUNNER_HOST_ARGS with one --add-host per entry of x-ha-hosts
# in docker-compose.test.yml, so that the HA tests reach the cluster without the
# name service of the container network. An empty list fails.
ha_host_args() {
    local entry
    RUNNER_HOST_ARGS=()
    while IFS= read -r entry; do
        RUNNER_HOST_ARGS+=(--add-host "$entry")
    done < <(awk '
        /^x-ha-hosts:/ { on = 1; next }
        on && /^  - / { gsub(/["\047]/, "", $2); print $2; next }
        /^[^ #]/ { on = 0 }' docker-compose.test.yml)
    if [[ ${#RUNNER_HOST_ARGS[@]} -eq 0 ]]; then
        echo "validator-docker-tier: no x-ha-hosts entries in docker-compose.test.yml" >&2
        return 1
    fi
}

# compose_services prints one line per service of docker-compose.test.yml:
# "<service>|<container_name>|<profiles, space separated>". The container name
# and profiles are empty when the service declares none. Quotes and trailing
# comments are stripped; profiles may be a block list or an inline [a, b] list.
compose_services() {
    awk '
        function emit() { if (svc != "") print svc "|" cname "|" prof }
        function clean(v) { sub(/#.*/, "", v); gsub(/["\047]/, "", v); gsub(/^[ \t]+|[ \t]+$/, "", v); return v }
        /^[^ #]/ { insvc = ($1 == "services:"); if (!insvc) { emit(); svc = "" } ; inprof = 0; next }
        !insvc { next }
        /^  [A-Za-z0-9_.-]+:[ \t]*(#.*)?$/ { emit(); svc = $1; sub(/:$/, "", svc); cname = ""; prof = ""; inprof = 0; next }
        /^    container_name:/ { v = $0; sub(/^    container_name:/, "", v); cname = clean(v); inprof = 0; next }
        /^    profiles:/ {
            v = $0; sub(/^    profiles:/, "", v); v = clean(v); gsub(/[\[\],]/, " ", v)
            prof = v; inprof = 1; next
        }
        inprof && /^      - / { v = $0; sub(/^      - /, "", v); prof = prof " " clean(v); next }
        /^    [A-Za-z_]/ { inprof = 0 }
        END { emit() }
    ' docker-compose.test.yml | sed 's/|  */|/; s/  */ /g'
}

# suite_services <suite> prints the compose services the suite starts, one per
# line. controller_integration and postgres start a fixed set (their Make
# targets name them); fleet and compat start every service of their profile.
# ha is the set of test-integration-setup plus what
# test/integration/ha/docker_helper.go starts; the other services of profile ha
# are built by it but not started.
suite_services() {
    case "$1" in
        controller_integration)
            printf '%s\n' postgres-test timescaledb-test controller-standalone steward-standalone steward-true-standalone ;;
        postgres) printf '%s\n' postgres-test timescaledb-test ;;
        ha)
            printf '%s\n' postgres-test timescaledb-test s3-test openbao-test ha-ca-init \
                controller-east controller-central controller-west \
                steward-east steward-central steward-west git-server-ha ;;
        fleet | compat) compose_services | awk -F'|' -v p="$1" '{ n = split($3, a, " "); for (i = 1; i <= n; i++) if (a[i] == p) print $1 }' ;;
    esac
}

# suite_container_names <suite> prints the container_name of every service the
# suite starts. A listed service the compose file lacks (or one without a
# container_name) is drift between this script and the compose file: it fails.
suite_container_names() {
    local suite="$1" svc table row cname rc=0 n=0
    table="$(compose_services)"
    while IFS= read -r svc; do
        [[ -n "$svc" ]] || continue
        n=$((n + 1))
        row="$(awk -F'|' -v s="$svc" '$1 == s { print $2; found = 1 } END { exit !found }' <<<"$table")" || {
            echo "validator-docker-tier: suite $suite lists service '$svc', which docker-compose.test.yml does not declare; update suite_services" >&2
            rc=1
            continue
        }
        cname="$row"
        if [[ -z "$cname" ]]; then
            echo "validator-docker-tier: service '$svc' of suite $suite has no container_name in docker-compose.test.yml" >&2
            rc=1
            continue
        fi
        printf '%s\n' "$cname"
    done < <(suite_services "$suite")
    if [[ $n -eq 0 ]]; then
        echo "validator-docker-tier: no service of docker-compose.test.yml belongs to suite $suite; update suite_services" >&2
        rc=1
    fi
    return "$rc"
}

# repo_root_matches <path> succeeds when <path> is this checkout's root, as the
# logical or the physical working directory (compose records one of them in the
# com.docker.compose.project.working_dir label).
repo_root_matches() {
    [[ -n "$1" && ( "$1" == "$(pwd -L)" || "$1" == "$(pwd -P)" ) ]]
}

# compose_network_subnet <network> prints the first ipam subnet of a top-level
# network of docker-compose.test.yml.
compose_network_subnet() {
    awk -v net="$1" '
        /^[^ #]/ { top = ($1 == "networks:"); cur = ""; next }
        top && /^  [A-Za-z0-9_.-]+:/ { cur = $1; sub(/:$/, "", cur); next }
        top && cur == net {
            for (i = 1; i < NF; i++) if ($i == "subnet:") {
                v = $(i + 1); sub(/#.*/, "", v); gsub(/["\047]/, "", v)
                print v; exit
            }
        }' docker-compose.test.yml
}

# preflight_tools <suite> fails, naming every missing host tool at once.
preflight_tools() {
    local suite="$1" t missing=() list="" hint=0
    local tools=(make git go docker)
    [[ "$ENGINE" == "podman" ]] && tools+=(podman)
    [[ ("$suite" == "controller_integration" || "$suite" == "ha") && "$ENGINE" == "docker" ]] && tools+=(stat)
    [[ "$suite" == "postgres" ]] && tools+=(psql jq)
    for t in "${tools[@]}"; do
        command -v "$t" >/dev/null 2>&1 || missing+=("$t")
    done
    # The Make targets call `docker compose` under both engines.
    if command -v docker >/dev/null 2>&1 && ! docker compose version >/dev/null 2>&1; then
        missing+=("docker compose (the compose plugin)")
    fi
    [[ ${#missing[@]} -gt 0 ]] || return 0
    for t in "${missing[@]}"; do
        list="${list:+$list, }$t"
        [[ "$t" == psql || "$t" == jq ]] && hint=1
    done
    echo "validator-docker-tier: suite $suite cannot run, missing host tools: $list" >&2
    if [[ $hint -eq 1 ]]; then
        echo "scripts/check-schema-compat.sh needs psql and jq on the host; install the PostgreSQL client and jq" >&2
    fi
    return 1
}

# engine_call <docker argument>... is docker with a time limit: an engine that does
# not answer must not hold the script and its lock. timeout also
# moves the call to its own process group, which a second Ctrl-C does not reach.
engine_call() {
    timeout -k 10 "$ENGINE_CALL_SECONDS" docker "$@"
}

# preflight_foreign_containers <suite> fails when a container that is not from
# this checkout (its com.docker.compose.project.working_dir label is not our
# repository root; a missing label counts as foreign) holds a container_name the
# suite starts. It only reports; it never removes them.
preflight_foreign_containers() {
    local suite="$1" wanted listing line name proj wd desc foreign=() list=""
    wanted="$(suite_container_names "$suite")" || return 1
    listing="$(engine_call ps -a --format '{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}')" || {
        echo "validator-docker-tier: cannot list containers with docker ps" >&2
        return 1
    }
    while IFS='|' read -r name proj wd; do
        [[ -n "$name" ]] || continue
        grep -qxF -- "$name" <<<"$wanted" || continue
        ! repo_root_matches "$wd" || continue
        foreign+=("$name")
        desc="no compose project"
        [[ -z "$proj" ]] || desc="compose project '$proj'"
        if [[ -n "$wd" ]]; then desc="$desc, working dir '$wd'"; else desc="$desc, no working dir label"; fi
        list="$list  $name ($desc)"$'\n'
    done <<<"$listing"
    [[ ${#foreign[@]} -gt 0 ]] || return 0
    {
        echo "validator-docker-tier: containers of another checkout hold fixed container names that suite $suite starts:"
        printf '%s' "$list"
        echo "remove them yourself if they are stale: $ENGINE rm -f ${foreign[*]}"
    } >&2
    return 1
}

# ip4_to_int <a.b.c.d> prints the address as an integer.
ip4_to_int() {
    local a b c d
    IFS=. read -r a b c d <<<"$1"
    echo $(((a << 24) + (b << 16) + (c << 8) + d))
}

# cidr_overlap <a.b.c.d/n> <a.b.c.d/n> succeeds when one network contains the
# other (what podman checks before it creates a network).
cidr_overlap() {
    local ia ib na nb k
    ia="$(ip4_to_int "${1%/*}")" ib="$(ip4_to_int "${2%/*}")" na="${1#*/}" nb="${2#*/}"
    k=$((na < nb ? na : nb))
    (((ia >> (32 - k)) == (ib >> (32 - k))))
}

# preflight_podman_subnet fails under podman when the subnet of network
# cfgms-test overlaps an address of a host interface: podman refuses to create
# the network then. Prints the overlapping interface lines.
preflight_podman_subnet() {
    local subnet addrs line cidr hits=""
    subnet="$(compose_network_subnet cfgms-test)"
    if [[ -z "$subnet" ]]; then
        echo "note: no subnet for network cfgms-test in docker-compose.test.yml; subnet check skipped"
        return 0
    fi
    if ! command -v ip >/dev/null 2>&1; then
        echo "note: ip not found; cannot check whether subnet $subnet of network cfgms-test overlaps a host interface"
        return 0
    fi
    addrs="$(ip -4 -o addr show 2>/dev/null)" || addrs=""
    while IFS= read -r line; do
        cidr="$(awk '{ for (i = 1; i < NF; i++) if ($i == "inet") { print $(i + 1); exit } }' <<<"$line")"
        [[ "$cidr" == */* ]] || continue
        if cidr_overlap "$subnet" "$cidr"; then hits="$hits$line"$'\n'; fi
    done <<<"$addrs"
    [[ -n "$hits" ]] || return 0
    {
        echo "validator-docker-tier: subnet $subnet of network cfgms-test overlaps a host interface address:"
        printf '%s' "$hits"
        echo "podman cannot create network cfgms-test. If a Docker network holds it, remove it on the Docker engine:"
        echo "  env -u DOCKER_HOST docker network ls"
        echo "  env -u DOCKER_HOST docker network rm <name>"
    } >&2
    return 1
}

# preflight_podman_host checks the podman setup the test containers rely on:
# the netavark network backend (container name lookup between test containers
# needs netavark with aardvark-dns) and, as a warning only, SELinux.
preflight_podman_host() {
    local backend selinux
    backend="$(timeout -k 10 "$ENGINE_CALL_SECONDS" podman info --format '{{.Host.NetworkBackend}}' 2>&1)" || {
        echo "validator-docker-tier: podman info failed: $backend" >&2
        return 1
    }
    if [[ "$backend" != netavark ]]; then
        echo "validator-docker-tier: podman network backend is '$backend'; container name lookup between test containers needs netavark with aardvark-dns" >&2
        return 1
    fi
    selinux="$(timeout -k 10 "$ENGINE_CALL_SECONDS" podman info --format '{{.Host.Security.SELinuxEnabled}}' 2>/dev/null)" || selinux=""
    if [[ "$selinux" == true ]]; then
        echo "WARNING: SELinux is enabled; bind mounts of compose-created containers need '[containers] label=false' in ~/.config/containers/containers.conf, then: systemctl --user restart podman.service"
    fi
}

# preflight_suite <name> fails the suite fast, before any slow step, when the
# host cannot run it.
preflight_suite() {
    local suite="$1" rc=0
    preflight_tools "$suite" || return 1
    if [[ "$ENGINE" == "podman" ]]; then
        preflight_podman_host || return 1
    fi
    preflight_foreign_containers "$suite" || rc=1
    if [[ "$ENGINE" == "podman" && ( "$suite" == "controller_integration" || "$suite" == "postgres" || "$suite" == "ha" ) ]]; then
        preflight_podman_subnet || rc=1
    fi
    return "$rc"
}

step() {
    echo ""
    echo "==> $*"
}

suite_controller_integration_infra() {
    step "controller_integration: test infrastructure"
    make --no-print-directory test-integration-setup
    # A reused checkout holds the CA and data of an earlier run, and the
    # controller refuses to initialise when test/integration/transport/certs/ca
    # has .cfgms-initialized. Both directories are gitignored (nothing tracked),
    # and the next step regenerates them. From here on their content belongs to
    # this run: the note in its directory tells the cleanup to remove it.
    touch "$CFGMS_DOCKER_TIER_RUN/generated"
    rm -rf "${GENERATED_DIRS[@]}"
    make --no-print-directory generate-test-certificates
    make --no-print-directory test-transport-setup
}

# run_in_runner <suite> <script> builds the runner image and runs the shell text
# <script> in it, with .env.test loaded.
run_in_runner() {
    local suite="$1" script="$2"
    step "$suite: build runner image"
    "$ENGINE" build -t cfgms-test-runner -f Dockerfile.test-runner .
    step "$suite: run tests in runner"
    local repo gid=""
    repo="$(pwd)"
    if [[ "$ENGINE" == "docker" ]]; then
        gid="$(stat -c '%g' /var/run/docker.sock)"
    fi
    runner_run_command "$ENGINE" "$repo" "$gid"
    set -a
    # shellcheck disable=SC1091
    . ./.env.test
    set +a
    "${RUNNER_CMD[@]}" sh -c "$script"
}

suite_controller_integration() {
    preflight_suite controller_integration || return 1
    # Before the infrastructure: test-transport-setup builds images from these
    # base images.
    step "controller_integration: pre-pull base images ($ENGINE)"
    prepull_base_images
    suite_controller_integration_infra
    run_in_runner controller_integration "$(runner_test_script)"
}

suite_ha() {
    preflight_suite ha || return 1
    ha_host_args || return 1
    step "ha: pre-pull base images ($ENGINE)"
    prepull_base_images
    step "ha: test infrastructure"
    # Credentials, postgres and timescaledb, and with them the network
    # cfgms-test that the runner joins.
    make --no-print-directory test-integration-setup
    run_in_runner ha "$(runner_ha_test_script)"
}

suite_postgres() {
    preflight_suite postgres || return 1
    step "postgres: test infrastructure"
    make --no-print-directory test-integration-setup
    set -a
    # shellcheck disable=SC1091
    . ./.env.test
    set +a
    # CI's `go clean -cache` and `df` steps are runner disk measures and are left out.
    step "postgres: Postgres-backed tests"
    CFGMS_TEST_INTEGRATION=1 go test -race -timeout=10m ./pkg/testing/storage/... ./features/controller/server/...
    CFGMS_TEST_INTEGRATION=1 go test -v -race -p 1 -tags=integration -timeout=20m \
        ./pkg/cert/... ./pkg/storage/providers/database/... ./features/controller/run/... ./features/controller/fleet/storage/...
    step "postgres: schema compatibility (N / N-1)"
    # In the validator clone HEAD stays at the base commit and the work tree
    # holds the candidate, so HEAD is the N-1 side and the compat script's
    # default head is the work tree.
    CFGMS_SCHEMA_COMPAT_BASE_SHA="${CFGMS_SCHEMA_COMPAT_BASE_SHA:-$(git rev-parse HEAD)}"
    export CFGMS_SCHEMA_COMPAT_BASE_SHA
    echo "schema-compat base (N-1): $CFGMS_SCHEMA_COMPAT_BASE_SHA; head (N): the work tree"
    if git diff --quiet "$CFGMS_SCHEMA_COMPAT_BASE_SHA" -- 2>/dev/null; then
        echo "note: the work tree equals the base commit, so both sides are the same revision"
    fi
    scripts/check-schema-compat.sh
    step "postgres: schema compatibility self-test"
    scripts/check-schema-compat_test.sh
}

# export_compose_bake sets COMPOSE_BAKE=1 under docker unless already set.
export_compose_bake() {
    if [[ "$ENGINE" == "docker" ]]; then
        export COMPOSE_BAKE="${COMPOSE_BAKE:-1}"
    fi
}

suite_fleet() {
    preflight_suite fleet || return 1
    step "fleet: make test-e2e-fleet"
    export_compose_bake
    make --no-print-directory test-e2e-fleet
}

# compat_floor_tag_check verifies the support-floor tag exists in the current
# repository. Fails, never skips.
compat_floor_tag_check() {
    local tag
    tag="$(awk '$1 == "floor:" {print $2}' test/compat/steward-support.yaml)"
    if [[ -z "$tag" ]]; then
        echo "no floor in test/compat/steward-support.yaml" >&2
        return 1
    fi
    if ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
        echo "support floor tag '$tag' is not in this clone; run: git fetch --tags" >&2
        return 1
    fi
}

suite_compat() {
    preflight_suite compat || return 1
    step "compat: floor tag check"
    compat_floor_tag_check
    step "compat: make test-e2e-compat"
    export_compose_bake
    make --no-print-directory test-e2e-compat
}

run_suite() {
    case "$1" in
        controller_integration) suite_controller_integration ;;
        postgres) suite_postgres ;;
        fleet) suite_fleet ;;
        compat) suite_compat ;;
        ha) suite_ha ;;
        *) die_usage "unknown suite '$1' (valid: ${VALID_SUITES[*]})" ;;
    esac
}

# list_containers prints every container as "<id>|<name>|<project>|<working dir>".
list_containers() {
    engine_call ps -a --format '{{.ID}}|{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}'
}

# foreign_project_dirs <listing> <project> prints, on one line, the working dirs
# of the containers of a compose project that are not from this checkout. Nothing
# printed means that no other checkout uses the project.
foreign_project_dirs() {
    local id name proj wd dirs=""
    while IFS='|' read -r id name proj wd; do
        [[ -n "$id" && "$proj" == "$2" ]] || continue
        ! repo_root_matches "$wd" || continue
        [[ -n "$wd" ]] || wd="(no working dir label)"
        [[ $'\n'"$dirs" == *$'\n'"$wd"$'\n'* ]] || dirs="$dirs$wd"$'\n'
    done <<<"$1"
    dirs="${dirs%$'\n'}"
    printf '%s' "${dirs//$'\n'/ }"
}

# sweep_own_project removes what this checkout's runs leave behind, including
# services of disabled profiles that `compose down` cannot reach:
#  - every container whose com.docker.compose.project.working_dir label is this
#    repository root, whatever its project (the Go integration helpers use a
#    fixed project cfgms-test);
#  - the networks and volumes of the project PROJECT, of cfgms-test and of the
#    projects of the removed containers, but only when no container of another
#    working dir still uses the project (networks and volumes carry no
#    working_dir label); otherwise it warns and leaves them.
# Prints one warning line naming what it removes. Returns 1 when a listing or a
# removal fails.
sweep_own_project() {
    local listing id name proj wd rc=0 ids=() names="" projects id_list
    local p nets vols all_nets="" all_vols="" rm_nets=() rm_vols=() other_dirs
    listing="$(list_containers)" || return 1
    projects="$PROJECT"$'\n'"cfgms-test"
    while IFS='|' read -r id name proj wd; do
        [[ -n "$id" ]] || continue
        if repo_root_matches "$wd"; then
            ids+=("$id")
            names="${names:+$names }$name"
            [[ -z "$proj" ]] || projects="$projects"$'\n'"$proj"
        fi
    done <<<"$listing"
    projects="$(printf '%s\n' "$projects" | awk 'NF && !seen[$0]++')"
    while IFS= read -r p; do
        other_dirs="$(foreign_project_dirs "$listing" "$p")"
        if [[ -n "$other_dirs" ]]; then
            echo "warning: leaving the networks and volumes of compose project '$p': containers of other working dirs still use it: $other_dirs"
            continue
        fi
        nets="$(engine_call network ls -q --filter "label=com.docker.compose.project=$p")" || return 1
        vols="$(engine_call volume ls -q --filter "label=com.docker.compose.project=$p")" || return 1
        all_nets="$all_nets${nets:+$nets$'\n'}"
        all_vols="$all_vols${vols:+$vols$'\n'}"
    done <<<"$projects"
    [[ ${#ids[@]} -gt 0 || -n "$all_nets$all_vols" ]] || return 0
    id_list="${all_nets//$'\n'/ }"
    echo "warning: removing leftovers of this checkout ($(pwd -P)): containers [$names] networks [${id_list% }] volumes [$(printf '%s' "${all_vols//$'\n'/ }" | sed 's/ $//')]"
    if [[ ${#ids[@]} -gt 0 ]]; then
        engine_call rm -f -v "${ids[@]}" || rc=1
    fi
    if [[ -n "$all_nets" ]]; then
        read -r -a rm_nets <<<"${all_nets//$'\n'/ }"
        engine_call network rm "${rm_nets[@]}" || rc=1
    fi
    if [[ -n "$all_vols" ]]; then
        read -r -a rm_vols <<<"${all_vols//$'\n'/ }"
        engine_call volume rm "${rm_vols[@]}" || rc=1
    fi
    return "$rc"
}

# remove_generated_files removes the files this run made: the credentials, the
# temporary files of the suite, and the certificates and test data when the suite
# got as far as generating them.
remove_generated_files() {
    local rc=0 line
    rm -f "${CREDENTIAL_FILES[@]}" || rc=1
    # The schema check keeps worktrees in its temporary directory; one that was
    # killed leaves them registered in the repository.
    while IFS= read -r line; do
        [[ "$line" != "worktree ${RUN_DIR:?}/tmp/"* ]] || git worktree remove --force "${line#worktree }" || rc=1
    done <<<"$(git worktree list --porcelain 2>/dev/null)"
    rm -rf "${RUN_DIR:?}/tmp" || rc=1
    if [[ -e "${RUN_DIR:?}/generated" ]]; then
        rm -rf "${GENERATED_DIRS[@]}" ${NEW_PATHS[@]+"${NEW_PATHS[@]}"} || rc=1
    fi
    return "$rc"
}

# run_cleanup_target <target> calls a cleanup Make target. The targets remove by
# compose project name, which another checkout can share, so the call is left out
# while a container of another working dir uses the project of this run.
run_cleanup_target() {
    local listing dirs
    if ! listing="$(list_containers)"; then
        echo "warning: cannot list the containers; not calling $1"
        return 1
    fi
    dirs="$(foreign_project_dirs "$listing" "$PROJECT")"
    if [[ -n "$dirs" ]]; then
        echo "warning: not calling $1: containers of other working dirs use compose project '$PROJECT': $dirs"
        return 0
    fi
    timeout -k 10 "$CLEANUP_TARGET_SECONDS" make --no-print-directory "$1"
}

# cleanup_after cleans up after a suite that ran. Every step runs, also when one
# before it failed.
cleanup_after() {
    local rc=0
    run_cleanup_target test-transport-cleanup || rc=1
    run_cleanup_target test-integration-cleanup || rc=1
    remove_generated_files || rc=1
    sweep_own_project || rc=1
    return "$rc"
}

# acquire_lock makes this the only run in the checkout, or exits 1. The lock is an
# flock on the repository root directory through file descriptor 9. The commands
# below that can leave a process behind get the descriptor closed (9<&-), so that
# only this process holds the lock.
acquire_lock() {
    local t absent="" rc=0
    for t in flock setsid timeout; do
        command -v "$t" >/dev/null 2>&1 || absent="${absent:+$absent, }$t"
    done
    if [[ -n "$absent" ]]; then
        echo "validator-docker-tier: missing host tools: $absent (packages util-linux and coreutils)" >&2
        exit 1
    fi
    exec 9<.
    flock -n -E 75 9 || rc=$?
    if [[ $rc -eq 75 ]]; then
        echo "validator-docker-tier: another run is active in this checkout ($(pwd -P)); wait until it ends or stop it" >&2
        exit 1
    elif [[ $rc -ne 0 ]]; then
        echo "validator-docker-tier: cannot lock the directory $(pwd -P)" >&2
        exit 1
    fi
}

# start_run takes the lock, sets the traps and removes what an earlier run left.
start_run() {
    acquire_lock
    trap on_exit EXIT
    trap 'on_signal 129 SIGHUP' HUP
    trap 'on_signal 130 SIGINT' INT
    trap 'on_signal 141 SIGPIPE' PIPE
    trap 'on_signal 143 SIGTERM' TERM
    RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cfgms-tier.XXXXXX")"
    RUN_DIR="$(cd "$RUN_DIR" && pwd -P)"
    printf '%s %s\n' "$$" "$(pwd -P)" >"$RUN_DIR/owner"
    export CFGMS_DOCKER_TIER_RUN="$RUN_DIR"
    sweep_own_project 9<&- || echo "warning: could not sweep leftovers of compose project '$PROJECT'; continuing"
}

# on_signal <exit code> <name> ends the run; on_exit does the work. Later signals
# are ignored, so that they cannot stop the cleanup.
on_signal() {
    trap '' HUP INT PIPE TERM
    echo "validator-docker-tier: $2: stopping${OPEN_SUITE:+ suite $OPEN_SUITE and cleaning up after it}" >&2 2>/dev/null || true
    exit "$1"
}

# on_exit stops and cleans up a suite that is still open. The output of the cleanup
# is collected first: a reader that is gone (closed terminal, ended pipe) must not
# make its calls fail.
on_exit() {
    local rc=$? out cleaned=0
    trap '' HUP INT PIPE TERM
    set +e
    if [[ -n "$OPEN_SUITE" ]]; then
        stop_suite
        out="$(cleanup_after 2>&1 9<&-)" || cleaned=1
        printf '%s\n' "$out" 2>/dev/null
        [[ $cleaned -eq 0 ]] || echo "validator-docker-tier: the cleanup after suite $OPEN_SUITE failed; the next run sweeps what is left" >&2 2>/dev/null
    fi
    [[ -z "$RUN_DIR" ]] || rm -rf "${RUN_DIR:?}" 2>/dev/null
    exit "$rc"
}

# signal_suite <signal> <pid> signals the process group of the suite, or only the
# process when it is so new that it has no group yet.
signal_suite() {
    kill -s "$1" -- "-$2" 2>/dev/null || kill -s "$1" "$2" 2>/dev/null
}

# stop_suite ends the suite that run_in_child started, if it still runs. The
# runner container goes first: the engine owns it, so it does not end with the
# suite, and while it runs it can start containers again.
stop_suite() {
    local child i
    child="$(jobs -p)"
    if [[ -n "$child" ]]; then
        signal_suite TERM "$child"
        remove_runner
        for ((i = 0; i < STOP_GRACE_SECONDS * 10; i++)); do
            kill -0 -- "-$child" 2>/dev/null || break
            sleep 0.1
        done
        signal_suite KILL "$child"
        wait "$child" 2>/dev/null
    fi
    remove_runner
}

# remove_runner removes the test runner container of this checkout: the one with
# our working dir label that compose did not create (no project label).
remove_runner() {
    local listing id name proj wd
    listing="$(list_containers 9<&- 2>/dev/null)" || return 0
    while IFS='|' read -r id name proj wd; do
        if [[ -n "$id" && -z "$proj" ]] && repo_root_matches "$wd"; then
            engine_call rm -f -v "$id" >/dev/null 2>&1 9<&-
        fi
    done <<<"$listing"
    return 0
}

# run_in_child <command>... runs the command in its own session and returns its
# exit code. Bash runs a trap only after a foreground child has ended, but at once
# during `wait`; and the own process group lets stop_suite end everything the
# command started. The suite gets its own TMPDIR: its recipes keep key files there,
# and one that is killed does not remove them.
run_in_child() {
    mkdir -p "${RUN_DIR:?}/tmp"
    (
        export TMPDIR="$RUN_DIR/tmp"
        exec setsid "$@"
    ) 9<&- </dev/null &
    wait "$!"
}

# run_guarded <suite> <command>... runs the command as the body of a suite and
# cleans up after it. Returns 1 when the preflight refuses the suite: nothing
# started then, so nothing is cleaned up. Otherwise it returns 0 with the exit
# code in SUITE_RC and the result of the cleanup in CLEANUP_RC. The suite repeats
# the preflight and prints its notes, so they are dropped here.
run_guarded() {
    local suite="$1" p
    shift
    SUITE_RC=0
    CLEANUP_RC=0
    preflight_suite "$suite" >/dev/null 9<&- || return 1
    NEW_PATHS=()
    if [[ "$suite" == controller_integration ]]; then
        for p in "${GENERATED_IF_NEW[@]}"; do
            [[ -e "$p" || -L "$p" ]] || NEW_PATHS+=("$p")
        done
    fi
    rm -f "${RUN_DIR:?}/generated"
    OPEN_SUITE="$suite"
    run_in_child "$@" || SUITE_RC=$?
    step "cleanup after $suite"
    cleanup_after 9<&- || CLEANUP_RC=1
    OPEN_SUITE=""
}

# run_single <suite> is the suite form called by a person: one suite, no summary.
run_single() {
    use_engine
    start_run
    run_guarded "$1" bash "scripts/${BASH_SOURCE[0]##*/}" suite "$1" || return 1
    [[ $SUITE_RC -ne 0 ]] || return "$CLEANUP_RC"
    return "$SUITE_RC"
}

# is_child_call succeeds when CFGMS_DOCKER_TIER_RUN names the directory of a run
# that is alive and works in this checkout. A value left over in the environment, or
# one of another checkout, does not skip the lock.
is_child_call() {
    local pid="" root="" owner="${CFGMS_DOCKER_TIER_RUN:-}/owner"
    [[ -n "${CFGMS_DOCKER_TIER_RUN:-}" && -f "$owner" && -O "$owner" ]] || return 1
    read -r pid root <"$owner" || return 1
    [[ "$root" == "$(pwd -P)" ]] && kill -0 "$pid" 2>/dev/null
}

orchestrate() {
    local suites
    # -d '' reads the whole value, so names split on any whitespace (space,
    # tab, line break); read then returns 1 at end of input.
    read -r -d '' -a suites <<<"${CFGMS_DOCKER_TIER_SUITES:-${DEFAULT_SUITES[*]}}" || true
    validate_suites "${suites[@]+"${suites[@]}"}"
    use_engine
    start_run

    # One summary line per suite. A failed cleanup fails the suite it followed:
    # what it leaves behind can break the next suite.
    local summary=() failed=0 s
    for s in "${suites[@]}"; do
        step "suite $s"
        if ! run_guarded "$s" make --no-print-directory "test-validator-docker-${s//_/-}"; then
            summary+=("FAIL $s (refused by the preflight; not started)")
            failed=1
        elif [[ $SUITE_RC -eq 0 && $CLEANUP_RC -eq 0 ]]; then
            summary+=("PASS $s")
        elif [[ $SUITE_RC -eq 0 ]]; then
            summary+=("FAIL $s (cleanup failed)")
            failed=1
        elif [[ $CLEANUP_RC -eq 0 ]]; then
            summary+=("FAIL $s (exit $SUITE_RC)")
            failed=1
        else
            summary+=("FAIL $s (exit $SUITE_RC; cleanup failed)")
            failed=1
        fi
    done

    echo ""
    echo "Docker tier summary"
    echo "==================="
    printf '%s\n' "${summary[@]}"
    return "$failed"
}

main() {
    unset CDPATH
    cd "$(dirname "${BASH_SOURCE[0]}")/.."
    resolve_engine
    resolve_project
    case "${1:-}" in
        "") orchestrate ;;
        suite)
            [[ $# -eq 2 ]] || die_usage "usage: $0 suite <name>"
            is_valid_suite "$2" || die_usage "unknown suite '$2' (valid: ${VALID_SUITES[*]})"
            if is_child_call; then
                use_engine
                run_suite "$2"
            else
                run_single "$2"
            fi
            ;;
        *) die_usage "usage: $0 [suite <name>]" ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
