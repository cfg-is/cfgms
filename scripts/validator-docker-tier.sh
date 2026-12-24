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
#   scripts/validator-docker-tier.sh suite <name>    run one suite body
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
#
# Host prerequisites (checked per suite before any slow step, all missing tools
# reported at once): make, git, go, the docker CLI with the compose plugin (also
# under podman, where it talks to the podman socket), podman under podman, stat
# for controller_integration and ha under docker, psql and jq for postgres
# (scripts/check-schema-compat.sh needs them). The preflight also fails when a
# container that is not from this checkout (its compose working_dir label is not
# the repository root) holds a fixed container_name of docker-compose.test.yml
# that the suite starts, and, under podman, when the network backend is not
# netavark (every suite) or when the cfgms-test subnet overlaps a host interface
# address (controller_integration, postgres and ha). An enabled SELinux only warns.
# It names what it found and never removes anything of another checkout.
#
# Cleanup: after each suite both cleanup Make targets run, then everything this
# checkout left is swept: containers whose compose working_dir label is the
# repository root (any project, including the fixed cfgms-test project of the Go
# integration helpers), and the networks and volumes of this run's project, of
# cfgms-test and of the removed containers' projects, unless a container of
# another working dir still uses that project (then it warns and leaves them).
# The same sweep runs once before the first suite. controller_integration also
# deletes the gitignored test/integration/data and transport/certs of earlier
# runs before it generates new certificates. ha generates no certificates here
# (its compose service ha-ca-init makes the CA) and runs only the integration
# setup; the suite starts its own cluster from inside the runner.
#
# Exit codes: 0 all passed, 1 a suite or a cleanup failed or the podman socket
# is missing, 2 usage or configuration error.

set -euo pipefail

DEFAULT_SUITES=(controller_integration postgres fleet compat)
VALID_SUITES=("${DEFAULT_SUITES[@]}" ha)
ENGINE="docker"
RUNNER_CMD=()
RUNNER_HOST_ARGS=()
PODMAN_SOCK=""
PROJECT=""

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
# the gid is unused. RUNNER_HOST_ARGS goes in before the image name.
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
            RUNNER_CMD=(docker run --rm --network cfgms-test --group-add "$gid"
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
            RUNNER_CMD=(podman run --rm "--userns=keep-id:uid=1001,gid=1001"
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

# preflight_foreign_containers <suite> fails when a container that is not from
# this checkout (its com.docker.compose.project.working_dir label is not our
# repository root; a missing label counts as foreign) holds a container_name the
# suite starts. It only reports; it never removes them.
preflight_foreign_containers() {
    local suite="$1" wanted listing line name proj wd desc foreign=() list=""
    wanted="$(suite_container_names "$suite")" || return 1
    listing="$(docker ps -a --format '{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}')" || {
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
    backend="$(podman info --format '{{.Host.NetworkBackend}}' 2>&1)" || {
        echo "validator-docker-tier: podman info failed: $backend" >&2
        return 1
    }
    if [[ "$backend" != netavark ]]; then
        echo "validator-docker-tier: podman network backend is '$backend'; container name lookup between test containers needs netavark with aardvark-dns" >&2
        return 1
    fi
    selinux="$(podman info --format '{{.Host.Security.SELinuxEnabled}}' 2>/dev/null)" || selinux=""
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
    # and the next step regenerates them.
    rm -rf test/integration/transport/certs test/integration/data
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

# run_one_suite <name> runs a suite as its own make target; a failure is
# returned, never fatal to the caller.
run_one_suite() {
    make --no-print-directory "test-validator-docker-${1//_/-}"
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
    local listing line id name proj wd rc=0 ids=() names="" others="" projects id_list
    local p nets vols all_nets="" all_vols="" rm_nets=() rm_vols=() other_dirs
    listing="$(docker ps -a --format '{{.ID}}|{{.Names}}|{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}')" || return 1
    projects="$PROJECT"$'\n'"cfgms-test"
    while IFS='|' read -r id name proj wd; do
        [[ -n "$id" ]] || continue
        if repo_root_matches "$wd"; then
            ids+=("$id")
            names="${names:+$names }$name"
            [[ -z "$proj" ]] || projects="$projects"$'\n'"$proj"
        else
            others="$others$proj|$wd"$'\n'
        fi
    done <<<"$listing"
    projects="$(printf '%s\n' "$projects" | awk 'NF && !seen[$0]++')"
    while IFS= read -r p; do
        other_dirs="$(awk -F'|' -v p="$p" '$1 == p { print $2 }' <<<"$others" | awk '!seen[$0]++' | tr '\n' ' ')"
        if [[ -n "${other_dirs// /}" ]]; then
            echo "warning: leaving the networks and volumes of compose project '$p': containers of other working dirs still use it: ${other_dirs% }"
            continue
        fi
        nets="$(docker network ls -q --filter "label=com.docker.compose.project=$p")" || return 1
        vols="$(docker volume ls -q --filter "label=com.docker.compose.project=$p")" || return 1
        all_nets="$all_nets${nets:+$nets$'\n'}"
        all_vols="$all_vols${vols:+$vols$'\n'}"
    done <<<"$projects"
    [[ ${#ids[@]} -gt 0 || -n "$all_nets$all_vols" ]] || return 0
    id_list="${all_nets//$'\n'/ }"
    echo "warning: removing leftovers of this checkout ($(pwd -P)): containers [$names] networks [${id_list% }] volumes [$(printf '%s' "${all_vols//$'\n'/ }" | sed 's/ $//')]"
    if [[ ${#ids[@]} -gt 0 ]]; then
        docker rm -f -v "${ids[@]}" || rc=1
    fi
    if [[ -n "$all_nets" ]]; then
        read -r -a rm_nets <<<"${all_nets//$'\n'/ }"
        docker network rm "${rm_nets[@]}" || rc=1
    fi
    if [[ -n "$all_vols" ]]; then
        read -r -a rm_vols <<<"${all_vols//$'\n'/ }"
        docker volume rm "${rm_vols[@]}" || rc=1
    fi
    return "$rc"
}

# cleanup_after runs both cleanup targets, even when the first one fails, then
# sweeps what is left of this compose project.
cleanup_after() {
    local rc=0
    make --no-print-directory test-transport-cleanup || rc=1
    make --no-print-directory test-integration-cleanup || rc=1
    sweep_own_project || rc=1
    return "$rc"
}

orchestrate() {
    local suites
    # -d '' reads the whole value, so names split on any whitespace (space,
    # tab, line break); read then returns 1 at end of input.
    read -r -d '' -a suites <<<"${CFGMS_DOCKER_TIER_SUITES:-${DEFAULT_SUITES[*]}}" || true
    validate_suites "${suites[@]+"${suites[@]}"}"
    use_engine

    sweep_own_project || echo "warning: could not sweep leftovers of compose project '$PROJECT'; continuing"

    # One summary line per suite. A failed cleanup fails the suite it followed:
    # what it leaves behind can break the next suite.
    local summary=() failed=0 s rc cleanup_rc
    for s in "${suites[@]}"; do
        step "suite $s"
        rc=0
        run_one_suite "$s" || rc=$?
        step "cleanup after $s"
        cleanup_rc=0
        cleanup_after || cleanup_rc=1
        if [[ $rc -eq 0 && $cleanup_rc -eq 0 ]]; then
            summary+=("PASS $s")
        elif [[ $rc -eq 0 ]]; then
            summary+=("FAIL $s (cleanup failed)")
            failed=1
        elif [[ $cleanup_rc -eq 0 ]]; then
            summary+=("FAIL $s (exit $rc)")
            failed=1
        else
            summary+=("FAIL $s (exit $rc; cleanup failed)")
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
    cd "$(dirname "${BASH_SOURCE[0]}")/.."
    resolve_engine
    resolve_project
    case "${1:-}" in
        "") orchestrate ;;
        suite)
            [[ $# -eq 2 ]] || die_usage "usage: $0 suite <name>"
            is_valid_suite "$2" || die_usage "unknown suite '$2' (valid: ${VALID_SUITES[*]})"
            use_engine
            run_suite "$2"
            ;;
        *) die_usage "usage: $0 [suite <name>]" ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
