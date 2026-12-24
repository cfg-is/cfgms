#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026 Jordan Ritz
#
# macos-gate-rule.sh — decide whether one native macOS or Windows leg's
# result is acceptable to the PR-side Build Gate (Issue #5974; Windows legs
# since the CI trim, founder decision F1 = A).
#
# Usage:
#   scripts/macos-gate-rule.sh <changes_result> <leg_output> <leg_result> [<label>]
#
#   changes_result  needs.changes.result of cross-platform-build-pr.yml
#   leg_output      the change-filter output for this leg: needs.changes.outputs.macos
#                   for a macOS leg, needs.changes.outputs.win_<leg> for a
#                   Windows leg, needs.changes.outputs.live_launcher for a live
#                   launcher job (may be empty)
#   leg_result      needs.<leg>.result
#   label           optional, for messages only: macOS (default), Windows or Linux
#
# Exit codes:
#   0  the leg result is acceptable
#   1  it is not (the reason is on stderr)
#
# The macOS legs are skipped on a pull request that does not touch the macOS
# package closure (scripts/macos-pr-filter.sh); each Windows leg is skipped on
# a pull request that does not touch its own GOOS=windows closure
# (scripts/windows-pr-filter.sh); the three live launcher jobs are skipped on a
# pull request that changes no launcher or install code
# (scripts/live-launcher-pr-filter.sh). None of them runs in the merge queue,
# so a skipped leg is only believable when `changes` succeeded AND the leg's output is
# exactly `false`. An empty or unexpected output, a failed `changes` job, or a
# failed/cancelled leg is rejected. A leg that ran and succeeded is accepted
# whatever the output says.
#
# The same rule accepts a merge-queue suite skipped by scripts/ci-path-filter.sh
# (CI trim phase 1b): cross-platform-build.yml's Build Gate calls this script
# for the Postgres leg, and scripts/ci-gate-rule.sh calls it for every
# path-gated required context.
#
# Tests: test_macos_gate_rule in scripts/test-scripts.sh.

set -euo pipefail

if [ "$#" -ne 3 ] && [ "$#" -ne 4 ]; then
    echo "usage: $0 <changes_result> <leg_output> <leg_result> [<label>]" >&2
    exit 1
fi

changes_result="$1"
macos_output="$2"
leg_result="$3"
label="${4:-macOS}"

case "$leg_result" in
    success)
        exit 0
        ;;
    skipped)
        if [ "$changes_result" != "success" ]; then
            echo "::error::${label} leg skipped but change detection did not succeed (result: ${changes_result:-<unset>})" >&2
            exit 1
        fi
        if [ "$macos_output" != "false" ]; then
            echo "::error::${label} leg skipped but its change output is '${macos_output:-<unset>}', not 'false'" >&2
            exit 1
        fi
        exit 0
        ;;
    *)
        echo "::error::${label} leg result '${leg_result:-<unset>}' is not acceptable" >&2
        exit 1
        ;;
esac
