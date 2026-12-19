#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# validator-docker-tier.sh — body of `make test-validator-docker`: runs the four
# Docker test suites GitHub CI runs (controller integration, Postgres, fleet
# E2E, steward compat E2E) in sequence, under Docker or rootless podman.
#
# Usage:
#   scripts/validator-docker-tier.sh                 run every suite, then print a summary
#   scripts/validator-docker-tier.sh suite <name>    run one suite body
#
# Environment:
#   CFGMS_TEST_CONTAINER_ENGINE  "podman" or empty/unset (docker); anything else exits 2
#   CFGMS_DOCKER_TIER_SUITES     whitespace separated suite names to run, in order
#                                (default: all four)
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
#                                the socket into the test runner.
#
# Exit codes: 0 all passed, 1 a suite or a cleanup failed or the podman socket
# is missing, 2 usage or configuration error.

set -euo pipefail

VALID_SUITES=(controller_integration postgres fleet compat)
ENGINE="docker"
RUNNER_CMD=()
PODMAN_SOCK=""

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
# socket), records it in PODMAN_SOCK and exports DOCKER_HOST. Under docker it
# changes nothing. Safe to call twice.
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
}

# runner_run_command <engine> <repo_dir> <docker_gid> [podman_socket] fills
# RUNNER_CMD with the run command up to and including the image name. Under
# podman the socket (default PODMAN_SOCK) is mounted at /var/run/docker.sock and
# the gid is unused.
runner_run_command() {
    local engine="$1" repo="$2" gid="$3" sock="${4:-${PODMAN_SOCK:-}}"
    case "$engine" in
        docker)
            RUNNER_CMD=(docker run --rm --network cfgms-test --group-add "$gid"
                -v "$repo:$repo" -v /var/run/docker.sock:/var/run/docker.sock
                -w "$repo" -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true
                cfgms-test-runner)
            ;;
        podman)
            if [[ -z "$sock" ]]; then
                echo "no podman socket path for the runner mount" >&2
                return 2
            fi
            # label=disable: on an SELinux host a confined container may not
            # connect to the user's API socket or read the repo mount.
            RUNNER_CMD=(podman run --rm "--userns=keep-id:uid=1001,gid=1001"
                --security-opt label=disable --network cfgms-test
                -v "$repo:$repo" -v "$sock:/var/run/docker.sock"
                -w "$repo" -e CFGMS_TEST_INTEGRATION=1 -e GITHUB_ACTIONS=true
                -e CFGMS_TEST_CONTAINER_ENGINE=podman)
            # podman has no BuildKit; pass the caller's setting through only when set.
            if [[ -n "${DOCKER_BUILDKIT:-}" ]]; then
                RUNNER_CMD+=(-e "DOCKER_BUILDKIT=$DOCKER_BUILDKIT")
            fi
            RUNNER_CMD+=(cfgms-test-runner)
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

step() {
    echo ""
    echo "==> $*"
}

suite_controller_integration_infra() {
    step "controller_integration: test infrastructure"
    make --no-print-directory test-integration-setup
    make --no-print-directory generate-test-certificates
    make --no-print-directory test-transport-setup
}

suite_controller_integration() {
    # use_engine (called before the suite body) already failed on a missing
    # podman socket, before any slow setup step.
    suite_controller_integration_infra
    step "controller_integration: pre-pull base images ($ENGINE)"
    prepull_base_images
    step "controller_integration: build runner image"
    "$ENGINE" build -t cfgms-test-runner -f Dockerfile.test-runner .
    step "controller_integration: run tests in runner"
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
    "${RUNNER_CMD[@]}" sh -c "$(runner_test_script)"
}

suite_postgres() {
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
        ./pkg/cert/... ./pkg/storage/providers/database/... ./features/controller/run/...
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
        *) die_usage "unknown suite '$1' (valid: ${VALID_SUITES[*]})" ;;
    esac
}

# run_one_suite <name> runs a suite as its own make target; a failure is
# returned, never fatal to the caller.
run_one_suite() {
    make --no-print-directory "test-validator-docker-${1//_/-}"
}

# cleanup_after runs both cleanup targets, even when the first one fails.
cleanup_after() {
    local rc=0
    make --no-print-directory test-transport-cleanup || rc=1
    make --no-print-directory test-integration-cleanup || rc=1
    return "$rc"
}

orchestrate() {
    local suites
    read -r -a suites <<<"${CFGMS_DOCKER_TIER_SUITES:-${VALID_SUITES[*]}}"
    validate_suites "${suites[@]+"${suites[@]}"}"
    use_engine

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
