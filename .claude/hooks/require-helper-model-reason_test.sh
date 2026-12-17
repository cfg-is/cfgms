#!/usr/bin/env bash
# Tests for require-helper-model-reason.sh, the PreToolUse(Agent) gate.
# Run from the repository root: bash .claude/hooks/require-helper-model-reason_test.sh
# Each case runs the real hook against the real agent definitions in .claude/agents/.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOOK="$ROOT/.claude/hooks/require-helper-model-reason.sh"
STDERR_FILE="$(mktemp)"
trap 'rm -f "$STDERR_FILE"' EXIT

pass=0
fail=0

# run_case <name> <expected-exit> <autonomous: true|unset> <stdin>
run_case() {
  local name="$1" want="$2" auto="$3" input="$4" got
  if [[ "$auto" == "true" ]]; then
    printf '%s' "$input" | CLAUDE_PROJECT_DIR="$ROOT" CFGMS_AUTONOMOUS=true bash "$HOOK" 2>"$STDERR_FILE"
  else
    printf '%s' "$input" | env -u CFGMS_AUTONOMOUS CLAUDE_PROJECT_DIR="$ROOT" bash "$HOOK" 2>"$STDERR_FILE"
  fi
  got=$?
  if [[ "$got" == "$want" ]]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    echo "FAIL: $name: exit $got, want $want" >&2
    sed 's/^/  stderr: /' "$STDERR_FILE" >&2
  fi
}

# assert_stderr_names_reason <name>: the last refusal tells the model about the Model reason: line.
assert_stderr_names_reason() {
  if grep -q 'Model reason:' "$STDERR_FILE"; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    echo "FAIL: $1: stderr does not name the 'Model reason:' line" >&2
  fi
}

# agent_input <subagent_type or ""> <model or ""> <prompt>: builds the PreToolUse JSON.
agent_input() {
  python3 -c '
import json, sys
st, model, prompt = sys.argv[1], sys.argv[2], sys.argv[3]
ti = {"description": "build a piece", "prompt": prompt}
if st:
    ti["subagent_type"] = st
if model:
    ti["model"] = model
print(json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Agent", "tool_input": ti}))
' "$1" "$2" "$3"
}

BRIEF=$'Build the parser and its tests.\nReturn a commit on branch work.'
REASONED=$'Build the parser and its tests.\nModel reason: the grammar rewrite failed twice on Sonnet already\nReturn a commit on branch work.'
SHORT_REASON=$'Build the parser and its tests.\nModel reason: Sonnet failed twice\nReturn a commit.'

# Criterion 1: general-purpose + opus + no reason line is refused, and stderr names the line.
run_case "general-purpose opus no reason" 2 true "$(agent_input general-purpose opus "$BRIEF")"
assert_stderr_names_reason "general-purpose opus no reason"

# Criterion 2: an id containing opus, a definition with no model: line, a short reason.
run_case "opus model id no reason" 2 true "$(agent_input general-purpose claude-opus-4-x "$BRIEF")"
run_case "upper-case opus id no reason" 2 true "$(agent_input general-purpose Claude-OPUS-4 "$BRIEF")"
run_case "investigator opus no reason" 2 true "$(agent_input investigator opus "$BRIEF")"
run_case "reason under five words" 2 true "$(agent_input general-purpose opus "$SHORT_REASON")"
run_case "missing subagent_type opus no reason" 2 true "$(agent_input "" opus "$BRIEF")"
run_case "path-like subagent_type opus no reason" 2 true "$(agent_input ../agents/security-engineer opus "$BRIEF")"
run_case "non-string subagent_type opus no reason" 2 true '{"tool_input": {"subagent_type": ["security-engineer"], "model": "opus", "prompt": "build it"}}'
run_case "indented reason line" 2 true "$(agent_input general-purpose opus $'Build it.\n  Model reason: the grammar rewrite failed twice on Sonnet')"

# Criterion 3: the same call with a reason line of five or more words passes.
run_case "general-purpose opus with reason" 0 true "$(agent_input general-purpose opus "$REASONED")"
run_case "investigator opus with reason" 0 true "$(agent_input investigator opus "$REASONED")"

# Criterion 4: no model, sonnet, a definition that sets its own model, and fork all pass.
run_case "no model" 0 true "$(agent_input general-purpose "" "$BRIEF")"
run_case "sonnet" 0 true "$(agent_input general-purpose sonnet "$BRIEF")"
run_case "haiku" 0 true "$(agent_input general-purpose haiku "$BRIEF")"
run_case "security-engineer opus" 0 true "$(agent_input security-engineer opus "$BRIEF")"
run_case "fork opus" 0 true "$(agent_input fork opus "$BRIEF")"

# Criterion 5: interactive sessions are not affected.
run_case "not autonomous" 0 unset "$(agent_input general-purpose opus "$BRIEF")"

# Criterion 6: the hook never blocks on its own parse error.
run_case "empty stdin" 0 true ""
run_case "malformed json" 0 true '{"tool_input": {"model": "opus"'
run_case "json not an object" 0 true '["opus"]'
run_case "tool_input not an object" 0 true '{"tool_input": "opus"}'

echo "require-helper-model-reason: $pass passed, $fail failed"
[[ "$fail" -eq 0 ]]
