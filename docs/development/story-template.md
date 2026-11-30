## Parent Epic

#<EPIC_NUMBER> — <epic title>

## Goal

<One paragraph describing what should be observable / true when this story is done. Outcome, not task list.>

## Dependencies

<One of two forms:>

<Form 1 — no deps:>
None

<Form 2 — issue deps. Every open dependency holds an owner start until the
named issue is closed:>
- #NNN — <reason>
- #MMM — <reason> — <when external PR known: (PR PPP)>

<Form 3 — a pure file overlap with another open issue. It never holds an owner
start; it is shown as information only. Exactly this form: one issue number,
a dash, `file-conflict`, then `:` and a reason:>
- #NNN — file-conflict: both edit `path/to/file.go`

<IMPORTANT: the preflight parser rejects prose without #NNN. Only `None` / `none.` / `n/a` / empty are accepted as empty markers. Put PR numbers in the form `PR 123`, never `#123`: every #NNN in this section becomes an issue dependency.>

<IMPORTANT: story bodies are world-readable at creation (ADR-015). No secrets, no customer/business specifics, no exploit-grade vulnerability detail — a body that must stay private cannot become an issue (see check 7 in .claude/agents/techlead.md).>

## Out of Scope

- <Explicit list of nearby code/files/behaviors the dev agent must NOT touch>
- <Use "None" only if genuinely nothing adjacent is at risk>

## Files In Scope

- `path/to/file.go` — <what to do with this file>
- `path/to/file_test.go` — <what tests to add>

<IMPORTANT: the preflight parser requires at least one file path (backticked or bare) in this section.>

## Docs In Scope

- `docs/path/to/doc.md` — <what to update>

<Use "None — no product-shape change" with justification only if the story genuinely doesn't change observable shape. See check 6 ("Docs and tests currency") in .claude/agents/techlead.md.>

## Mockup

<Optional. Include only when the founder supplied a mockup for this work: name
the file under docs/design/mockups/ and require the built screen to match it.
Omit otherwise. Web work follows docs/design/web-ui-design-tokens.css and
docs/design/web-ui-design-system.md.>

## Environment

<Optional. Omit for ordinary Linux-buildable work (the default). Set `windows`
(or `macos`) when the story needs that host's environment: (1) native OS behavior
a Linux container can't build/live-test, OR (2) full end-to-end deployment tests
and troubleshooting — the Windows host runs the Linux-controller + Linux/Windows-
minion matrix that a container can't. An owner container is Linux, so `/orc`
starts no owner for an issue that names another environment.>

## Reference Implementation

- <Pointer to existing pattern in the codebase to follow, with file:line>
- <Relevant architecture doc>

## Implementation Notes

<Specific technical guidance for the dev agent:>
- Central providers to use
- Interfaces to implement
- Edge cases to handle
- Security considerations

## Acceptance Criteria

- [ ] <Specific, testable criterion>
- [ ] [REQUIRED TEST] <Test that MUST exist for the story to be accepted>
- [ ] <Another criterion>
- [ ] Tests added/updated for all behavior changes (unit + integration where applicable)
- [ ] Docs updated — enumerate or write "N/A — no product-shape change" with justification
- [ ] `make test-complete` passes

<Mark every AC requiring a specific test with [REQUIRED TEST]. Acceptance review treats these as hard gates.>

<Never tell the dev agent to commit, push, open or update a PR, run `gh`, or record CI run numbers, links or pass counts in the PR body. The dev agent has no GitHub access: the dispatch harness (FSM supervisor) validates the change with `make test-agent-complete`, then commits, pushes and opens the PR itself, and CI evidence lives in the PR's checks. Write CI criteria as "required CI checks pass"; the acceptance reviewer verifies them from the checks.>
