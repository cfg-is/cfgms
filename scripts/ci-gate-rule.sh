#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# ci-gate-rule.sh — decide whether a required context passes, from the result
# of the real job behind it (CI trim phase 1b, founder decision A,
# 2026-12-05). One gate job per required context calls this, `needs:` the real
# job, and runs with `if: always()`, so it cannot finish before the real job
# does (the CodeQL pattern of codeql-analysis.yml).
#
# Usage:
#   scripts/ci-gate-rule.sh <event> <run_result> <stub_events> <filter_events> \
#                           <changes_result> <filter_output> <label> <base_ref>
#
#   event           github.event_name
#   run_result      needs.<real job>.result
#   stub_events     comma-separated events on which the real job never runs
#                   (the context is a stub there), or `none`
#   filter_events   comma-separated events on which the real job runs only
#                   when the path filter says so, or `none`
#   changes_result  needs.changes.result (only read on a filter event)
#   filter_output   the filter's output for this suite (only read on a filter
#                   event)
#   label           for messages only
#   base_ref        github.base_ref (the pull request's target branch; empty
#                   on other events)
#
# Rule:
#   pull request   to main: passes only when the real job succeeded, whatever
#                  the lists say. main has no merge queue, so a develop -> main
#                  release pull request is the last check before main; the
#                  real job runs on it (its `if:` names
#                  `github.base_ref == 'main'`).
#   stub event     passes only when the real job was skipped. A real job that
#                  ran there means its `if:` was changed: fail, so the change
#                  is noticed.
#   filter event   the rule of scripts/macos-gate-rule.sh: passes when the
#                  real job succeeded, or when it was skipped while `changes`
#                  succeeded and the filter output is exactly `false`.
#   any other      passes only when the real job succeeded.
#
# A failed, cancelled or unexpected result never passes. An event in both
# lists, or a malformed argument list, is a usage error (exit 2).
#
# Exit codes: 0 pass, 1 fail (reason on stderr), 2 usage error.
#
# Tests: test_ci_gate_rule in scripts/test-scripts.sh.

set -euo pipefail

if [ "$#" -ne 8 ]; then
    echo "usage: $0 <event> <run_result> <stub_events> <filter_events> <changes_result> <filter_output> <label> <base_ref>" >&2
    exit 2
fi

event="$1"
run_result="$2"
stub_events="$3"
filter_events="$4"
changes_result="$5"
filter_output="$6"
label="$7"
base_ref="$8"

if [ -z "$event" ]; then
    echo "::error::${label}: no event name" >&2
    exit 2
fi

in_list() {
    local needle="$1" list="$2" item
    [ "$list" = "none" ] && return 1
    IFS=',' read -ra items <<< "$list"
    for item in "${items[@]}"; do
        [ "$item" = "$needle" ] && return 0
    done
    return 1
}

is_stub=false
is_filter=false
in_list "$event" "$stub_events" && is_stub=true
in_list "$event" "$filter_events" && is_filter=true
if [ "$is_stub" = true ] && [ "$is_filter" = true ]; then
    echo "::error::${label}: event '${event}' is listed as both a stub and a filter event" >&2
    exit 2
fi
if [ "$event" = "pull_request" ] && [ "$base_ref" = "main" ]; then
    is_stub=false
    is_filter=false
fi

if [ "$is_stub" = true ]; then
    if [ "$run_result" = "skipped" ]; then
        echo "${label}: ${event} stub — the real job does not run on this event"
        exit 0
    fi
    echo "::error::${label}: the real job was expected to be skipped on ${event}, got '${run_result:-<unset>}'" >&2
    exit 1
fi

if [ "$is_filter" = true ]; then
    rule="$(dirname "${BASH_SOURCE[0]}")/macos-gate-rule.sh"
    if bash "$rule" "$changes_result" "$filter_output" "$run_result" "$label"; then
        if [ "$run_result" = "skipped" ]; then
            echo "${label}: skipped on ${event} — the path filter found no change that affects it"
        else
            echo "${label}: the real job succeeded"
        fi
        exit 0
    fi
    exit 1
fi

if [ "$run_result" = "success" ]; then
    echo "${label}: the real job succeeded"
    exit 0
fi
echo "::error::${label}: the real job must succeed on ${event}, got '${run_result:-<unset>}'" >&2
exit 1
