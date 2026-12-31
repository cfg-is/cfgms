#!/usr/bin/env bash
# PreToolUse(Agent): the rule is .claude/tooling/scripts/helper_model_gate.py.
# Exit 2 blocks the call; every other result allows it.
gate="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}/.claude/tooling/scripts/helper_model_gate.py"
[[ -f "$gate" ]] || exit 0
python3 "$gate"; rc=$?
[[ $rc -eq 2 ]] && exit 2
exit 0
