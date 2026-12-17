#!/usr/bin/env bash
# PreToolUse(Agent) gate — an autonomous session starts a builder helper on Opus
# only with a written reason.
#
# Builder helpers run on Sonnet (.claude/agents/owner.md, the Model bullet). An
# explicit Opus model on an Agent call is refused unless the brief carries a line
# that starts with `Model reason:` followed by at least 5 words.
#
# Checked: tool_input.model names Opus (contains "opus", any case) and
# subagent_type is missing, general-purpose, or an agent definition in
# $CLAUDE_PROJECT_DIR/.claude/agents/<type>.md whose frontmatter sets no model:.
# Not checked: no model, other models, subagent_type fork, and named agents whose
# definition sets their own model.
#
# Fires only when CFGMS_AUTONOMOUS=true. Any parse error allows the call: this
# hook never blocks on its own failure. Exit 2 blocks the call and returns the
# reason to the agent.
set -euo pipefail

# Gate autonomous sessions only.
[[ "${CFGMS_AUTONOMOUS:-}" == "true" ]] || exit 0

project_dir="${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"

verdict=$(HOOK_PROJECT_DIR="$project_dir" python3 -c '
import json, os, re, sys

def defines_own_model(project_dir, subagent_type):
    # A name that is not a plain file name has no definition here.
    if not isinstance(subagent_type, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", subagent_type):
        return False
    path = os.path.join(project_dir, ".claude", "agents", subagent_type + ".md")
    if not os.path.isfile(path):
        return False
    fences = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.rstrip("\r\n").strip() == "---":
                fences += 1
                if fences == 2:
                    return False
                continue
            if fences == 1 and re.match(r"model:[ \t]*[^ \t\r\n#]", line):
                return True
    return False

def has_reason(prompt):
    for line in prompt.splitlines():
        m = re.match(r"Model reason:(.*)$", line)
        if m and len(m.group(1).split()) >= 5:
            return True
    return False

try:
    tool_input = json.load(sys.stdin).get("tool_input") or {}
    model = tool_input.get("model") or ""
    subagent_type = tool_input.get("subagent_type") or ""
    prompt = tool_input.get("prompt") or ""
    if not isinstance(model, str) or "opus" not in model.lower():
        print("")
    elif subagent_type == "fork":
        print("")
    elif subagent_type and subagent_type != "general-purpose" and defines_own_model(os.environ["HOOK_PROJECT_DIR"], subagent_type):
        print("")
    elif isinstance(prompt, str) and has_reason(prompt):
        print("")
    else:
        print("block")
except Exception:
    print("")
' 2>/dev/null || echo "")

if [[ "$verdict" == "block" ]]; then
  echo "BLOCKED: builder helpers run on Sonnet (.claude/agents/owner.md, the Model bullet)." >&2
  echo "To start this helper on Opus, add a line to the brief (the prompt) that starts with" >&2
  echo "'Model reason:' and says, in at least 5 words, why Sonnet would cost a redo." >&2
  echo "Otherwise drop the model parameter, or pass model: sonnet." >&2
  exit 2
fi
exit 0
