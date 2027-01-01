# Pin Cooldown Policy

Why we wait, how long, and when we override.

## The 3-day default

Default cooldown: **3 days** from upstream release `published_at` before bumping a pin.

### Why we wait at all

Three classes of incident the cooldown defends against:

1. **Supply-chain compromise** — malicious or compromised release that the upstream maintainer or registry yanks within hours-to-days. CVE-2026-33634 (compromised Trivy v0.69.4-6, ref `docs/runbooks/trivy-rollback.md`) is the canonical example. The maintainer yanked the bad versions within 48 hours. A 3-day window catches the obvious cases without making us laggards.
2. **Regression in the release** — the release builds and ships but introduces a behavior regression that surfaces over 24-72 hours of community use. Bumping immediately means we run into the regression too.
3. **Build/install issues** — the release artifact has a missing file, wrong checksum, or broken installer. Caught quickly by the broader community.

### Why 3 days specifically

| Threshold | Pro | Con |
|---|---|---|
| 0 days (immediate) | Always on the latest | Full exposure to supply-chain attacks |
| 3 days (default) | Catches supply-chain yanks (48-72h typical) | Brief lag on patches |
| 7 days | More conservative | Real lag during active CVE waves |
| 14 days | Maximum caution | Months behind on routine updates |

The CFGMS posture is **3 days routine, override on CI-blocking CVE**. Aligned with the founder's stated policy ("3-5 days from release unless upgrade faster is warranted to fix a current vulnerability").

## Per-pin overrides

The default is 3 days for every pin discovered. Per-pin overrides live in a small JSON file alongside this doc:

`.claude/skills/refresh-pins/references/cooldown-overrides.json` (optional — absent file means "all pins use the default")

Example:

```json
{
  "go-toolchain": {"cooldown_days": 5, "reason": "stdlib bumps touch the entire build; extra caution"},
  "gosec":        {"cooldown_days": 2, "reason": "low blast radius; faster refresh OK"}
}
```

Claude reads this in Phase 3 and applies the per-pin value when present.

### Claude Code CLI exemption

Claude Code is **exempt from the cooldown — and from pin tracking entirely.**
Founder decision, 2026-10-01 (Issue #4473): Claude Code ships several
releases a week, so the standard 3-day cooldown almost always lags what's
actually shipping — on 2026-10-01, 2.1.285 was held until 2026-10-02 while
2.1.286 had already shipped. Each lag cost a bump story and a review cycle
for no supply-chain benefit the other pins get from waiting.

Instead, `.claude/tooling/devcontainer/Dockerfile` and `windows-setup.ps1` install npm's
`stable` dist-tag at build/setup time. The agent image takes 2.1.354 when
`stable` is older (`CFGMS_CLAUDE_CODE_MIN`). There is no pinned version for
`dependency-pin-check.yml` to compare against upstream, and
`discover-pins.py` does not emit a `claude-code-cli` inventory entry — do not
file a bump story for it; there is nothing to bump. The version actually
installed is still recorded, as the `cfgms.claude_code_version` image label
(`agent-dispatch.sh health-check` prints it), so a run can always be traced
to a specific Claude Code version despite none being pinned in source.

### Codex CLI exemption

The Codex CLI is **exempt from the cooldown and from pin tracking**, on the
same terms as Claude Code. Founder decision, 2026-10-13 (Issue #4969): Codex
is the security-review harness's subscription lane, the account-side model
list changes often, and a stale CLI can lag what the account serves.
`.claude/tooling/devcontainer/Dockerfile` installs npm's `latest` dist-tag at build time
(`latest`, not `stable`, because Codex publishes no `stable` tag; alphas are
published under `alpha`). `discover-pins.py` emits no Codex entry — do not file
a bump story for it. The installed version is recorded as the
`cfgms.codex_version` image label.

### MCP/agent-tooling pins (kind `mcp`)

These use the **default 3-day cooldown** for the *version* decision — same few days as any other pin. We deliberately do NOT lengthen the cooldown for them. The extra safety for agent tooling is not a longer wait; it's the **blast-radius classification** in `decision-matrix.md` ("MCP server pins"): a release that renames/removes a tool we consume routes to a human-reviewed **rewire story** (touching the `.claude/agents/*.md` allowlists + prose), not a mechanical bump that could auto-merge. So a non-breaking MCP server patch refreshes routinely after 3 days, while a breaking one is gated by review regardless of how long it's been out.

## Override conditions (skip the cooldown)

The cooldown is overridden when ANY of these are true:

1. **Active CVE blocking required CI** — see `decision-matrix.md` for the precise definition. This is the common case.
2. **`--urgent` flag** at invocation time — founder asserts urgency from external knowledge (Trivy DB lag, supply-chain announcement, etc.).
3. **Cooldown override file exists with `force: true`** — emergency mode, set by the founder for a specific pin. Documented in the audit log immediately. Removed after the bump lands.
4. **Reachable shipped-stdlib vulnerability** (`go-toolchain` only). See `decision-matrix.md` row 1a: an OSV `stdlib` entry against the current toolchain, a fixed patch release, and `govulncheck` reporting it reachable. This overrides any per-pin `go-toolchain` cooldown, including a longer one set in the overrides file.

When the cooldown is overridden, **the audit log entry is mandatory**.

## The audit log

Location: `.pipeline-scratch/pin-overrides.log`

Format (one line per override, append-only):

```
<ISO-8601 UTC>  <pin-name>  <from>→<to>  <reason>  story:#<NNNN>
```

Examples:

```
2026-05-12T15:30:14Z  go-toolchain  1.25.9→1.25.10  CVE-2026-33811 (+4 more) blocking security-deployment-gate  story:#1444
2026-05-15T08:12:00Z  trivy         v0.70.0→v0.71.0  --urgent (founder: yanked-version-announcement)            story:#1450
```

Rationale (why an append-only log):

- **Auditability**: every bump-without-cooldown leaves a record of why
- **Pattern detection**: if the same pin gets overridden repeatedly, the cooldown for that pin may need tuning
- **Forensics**: when a future incident traces back to a too-fast bump, the log shows the decision and its rationale
- **Append-only**: rewriting history defeats the audit purpose. Use a new line to correct a prior entry.

Claude appends one line: Read the file, then Write it back with the new line at the end (the Write tool; no shell redirect). Existing lines are never changed.

## When NOT to override

Even with these signals, do NOT skip cooldown when:

- The CVE severity is `MEDIUM` or `LOW` (only HIGH/CRITICAL justifies the override). Condition 4 is the exception: the Go vulnerability database assigns no CVSS severity, so `govulncheck` reachability takes the place of severity there.
- The CVE is in a code path the project doesn't exercise (mark as `accept-risk` in a tracking issue rather than racing to bump). For condition 4 this is exactly what `govulncheck` reachability decides: an unreachable stdlib entry does not override.
- The release was published less than 6 hours ago — `published_at < 6 hours` is too fresh even with a CVE; wait the minimum 6h for any obvious supply-chain yank to surface

The 6-hour minimum is hard-coded; it's not configurable per pin, and it applies to every override condition, including condition 4. A release that's been out less than 6 hours is too fresh to trust, full stop.
