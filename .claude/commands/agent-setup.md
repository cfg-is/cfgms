---
name: agent-setup
description: One-time setup for agent dispatch infrastructure
parameters:
  - name: action
    description: "Optional: 'rebuild' to force rebuild the container image, 'creds' to refresh Claude credentials only"
    required: false
---

# Agent Setup Command

One-time bootstrap for agent dispatch. Builds the container image, sets up credentials, and creates required directories. Safe to run multiple times (idempotent).

## Execution Flow

Every `docker` command below runs after `source .claude/tooling/scripts/lib/container-runtime.sh` in the same shell. `docker` is then a function that calls the host's selected runtime (`~/.config/cfgms/container-runtime`: docker or podman). Without it, a podman host builds into Docker's image store, which the pipeline never reads.

1. **Check prerequisites**:
   ```bash
   source .claude/tooling/scripts/lib/container-runtime.sh
   docker info >/dev/null 2>&1  # container runtime running?
   gh auth status               # GitHub authenticated?
   ```
   If either fails, provide specific fix instructions and stop.

2. **If `$ARGUMENTS` is 'creds'**: Headless agent containers use a long-lived token from the TPM2-bound `systemd-creds` credential `~/.config/cfgms/claude-oauth-token.cred` (token mode); if it is absent they fall back to bind-mounting the host's `~/.claude/.credentials.json`. Walk the user through the one-time token setup below if `check-creds` does not report `CREDS_MODE:token`; the fallback needs `claude` logged in on this host. Verify with `./.claude/tooling/scripts/agent-dispatch.sh check-creds` and stop (skip all other steps).

3. **Health check** (runs when image already exists and `$ARGUMENTS` is NOT 'rebuild'):
   ```bash
   ./.claude/tooling/scripts/agent-dispatch.sh health-check
   ```
   Parse the output lines:
   - `WARN:image_age:...` — Image is stale, recommend rebuild
   - `WARN:claude_version:...` — Version mismatch, recommend rebuild
   - `WARN:image_inputs_stale:...` — Image was built from a different revision of `.claude/tooling/devcontainer` than this checkout (Dockerfile or a runtime-mounted script changed since the last build); recommend rebuild
   - `INFO:claude_code_version:...` — the `cfgms.claude_code_version` label on `cfg-agent:latest`: the exact Claude Code release this image installed (Issue #4473 — not a pinned version, so this label is the only record of it)
   - `WARN:creds:...` — Credentials missing
   - If any `WARN:image_age`, `WARN:claude_version`, or `WARN:image_inputs_stale` lines appear, recommend: "Image is stale. Run `/agent-setup rebuild` to refresh Trivy DB, Go modules, and Claude Code."
   - If the only warning is `WARN:creds`, proceed normally (step 5 handles it)
   - If no warnings, print "Image is healthy" and proceed

4. **If `$ARGUMENTS` is 'rebuild'**: Force rebuild with `--no-cache` (refreshes Trivy DB and Go modules).

5. **Build agent container image** (use `run_in_background` since this takes 3-5 minutes). The `cfgms.build_inputs_hash` label records the git tree hash of `devcontainer` at the `.claude/tooling` submodule's HEAD — the exact set of paths the Dockerfile copies from and every runtime-mounted script (`setup-env.sh`, `review-entrypoint.sh`, `agent-context.sh`, `investigator-entrypoint.sh`) lives under. Every launch compares this label against the current checkout (Issue #4388), with two behaviours:

   - **Dev-agent launches refuse.** `po-act.sh dispatch`, `dispatch --branch`, `dispatch-fix`, `resolve-conflict` and `dispatch resume` start FSM supervisor runs whose agent and validator entrypoints and prompts are baked into the image. On a mismatch (or a missing label) they print `IMAGE_STALE:<image>:<checkout>` and `…_REFUSED:<target>:image_stale` and exit 3, before any lease, claim or container. They never build, rebuild or retag the image. **After any change under `.claude/tooling/devcontainer/` — including a `.claude/tooling` submodule bump that changes it — rebuild the image (`/agent-setup rebuild`, or step 5 here) before the next dispatch**, or every dev, fix and resolve dispatch is refused.
   - **The other launch subcommands rebuild.** `live`, `launch-interactive`, `review-pr` and `launch-investigator` in `agent-dispatch.sh` print `IMAGE_STALE:…`, rebuild the image under the rebuild lock, and refuse (`IMAGE_REBUILD_FAILED:…`) only when that rebuild fails.

   Claude Code is exempt from this image's pin-and-cooldown policy (Issue #4473, founder decision 2026-10-01): resolve npm's current `stable` release first, then pass it as both the `CLAUDE_CODE_VERSION_OVERRIDE` build-arg (so the installed version is pinned to exactly what was resolved, not re-resolved inside the build) and the `cfgms.claude_code_version` label (so it's recorded on the image the same way `cfgms.build_inputs_hash` is):
   The Codex CLI is exempt the same way (Issue #4969, founder decision 2026-10-13), but resolves npm's `latest` dist-tag because Codex publishes no `stable` tag; pass `CODEX_CLI_VERSION_OVERRIDE` and the `cfgms.codex_version` label alongside the Claude Code ones:
   ```bash
   CC_VERSION=$(curl -fsSL "https://registry.npmjs.org/@anthropic-ai/claude-code" | jq -r '.["dist-tags"].stable')
   CODEX_VERSION=$(curl -fsSL "https://registry.npmjs.org/@openai/codex" | jq -r '.["dist-tags"].latest')
   source .claude/tooling/scripts/lib/container-runtime.sh
   docker build --label "cfgms.build_inputs_hash=$(git -C .claude/tooling rev-parse --verify HEAD:devcontainer)" --build-arg "CLAUDE_CODE_VERSION_OVERRIDE=${CC_VERSION}" --label "cfgms.claude_code_version=${CC_VERSION}" --build-arg "CODEX_CLI_VERSION_OVERRIDE=${CODEX_VERSION}" --label "cfgms.codex_version=${CODEX_VERSION}" -t cfg-agent:latest -f .claude/tooling/devcontainer/Dockerfile .
   ```
   For rebuild: `docker build --no-cache --label "cfgms.build_inputs_hash=$(git -C .claude/tooling rev-parse --verify HEAD:devcontainer)" --build-arg "CLAUDE_CODE_VERSION_OVERRIDE=${CC_VERSION}" --label "cfgms.claude_code_version=${CC_VERSION}" --build-arg "CODEX_CLI_VERSION_OVERRIDE=${CODEX_VERSION}" --label "cfgms.codex_version=${CODEX_VERSION}" -t cfg-agent:latest -f .claude/tooling/devcontainer/Dockerfile .`

   This is also how the Claude Code version actually moves forward: there is
   no automatic trigger — the git-tree-hash staleness gate above only fires
   on a `.claude/tooling/devcontainer/` content change, which a new npm release does not
   produce. A rebuild (this step, run manually or via `/agent-setup rebuild`)
   is what picks up a newer release; the `WARN:image_age` (image >= 7 days
   old) and `WARN:claude_version` (host `claude` newer than the container's)
   health-check signals below are what prompt one.

   **Reclaiming old images and cache:** each rebuild leaves the previous image and
   its layers behind. You do not need to prune by hand — `agent-dispatch.sh
   cleanup-stale` (run by every `/orc` cycle) prunes unused images and BuildKit cache
   once disk usage reaches `CFGMS_AGENT_DOCKER_PRUNE_AT` (default `0.80`),
   keeping anything newer than `CFGMS_AGENT_DOCKER_PRUNE_IMAGE_AGE` /
   `CFGMS_AGENT_DOCKER_PRUNE_CACHE_AGE` (default `168h` each, so recent cache and
   base layers survive Docker Hub's anonymous pull limit). It never touches an
   image used by any container, `cfg-agent:latest`, or any volume, and skips
   (`DOCKER_PRUNED:skipped=build_in_progress`) while a rebuild holds the rebuild
   lock. Result line: `DOCKER_PRUNED:images=<bytes>:cache=<bytes>`.

   While waiting, proceed with steps 6-8 (they're independent).

6. **Verify Claude credentials**: In token mode (`check-creds` reports `CREDS_MODE:token`) nothing more is needed. Otherwise containers fall back to bind-mounting the host's `~/.claude/.credentials.json`, so no separate container-side login is needed.

   - Check if credentials already exist on the host:
     ```bash
     test -f "$HOME/.claude/.credentials.json" && echo "exists"
     ```
   - If credentials exist and `$ARGUMENTS` is not 'creds': skip
   - If credentials missing: tell the user to run `claude` normally on this host to log in, then confirm when done.

7. **Create directories**:
   ```bash
   mkdir -p ../worktrees
   ```

8. **Verify GitHub labels exist** (idempotent):
   ```bash
   gh label create "epic" --color "3E4B9E" --description "Top-level epic (internal, locked)" --force
   gh label create "story" --color "0E8A16" --description "Story work-item (materialized from a private project draft at dispatch)" --force
   gh label create "internal" --color "5319E7" --description "Automated internal pipeline item — locked to external comment. Contributors: see CONTRIBUTING." --force
   gh label create "community" --color "0E8A16" --description "Community-reported issue (public, open for comment). Bugs & feature requests welcome." --force
   gh label create "high-priority" --color "D73A4A" --description "Escalation requiring founder attention" --force
   ```
   **Capability tags** (`cap:*`) — descriptive product-capability namespace (multi-valued, non-state; orthogonal to Projects-V2 work-queue state). Vocabulary is authoritative in `docs/product/roadmap.md` → Capability Tags. Shared color so they read as one namespace:
   ```bash
   # GitHub caps label descriptions at 100 chars — keep these terse.
   gh label create "cap:cms"       --color "1D76DB" --description "Consumer: core config management (convergence, drift, modules)" --force
   gh label create "cap:twin"     --color "1D76DB" --description "Consumer: digital twin (entity model, topology, temporal state)" --force
   gh label create "cap:dex"       --color "1D76DB" --description "Consumer: digital employee experience (endpoint signals, baselines)" --force
   gh label create "cap:workflow"  --color "1D76DB" --description "Consumer: automation / workflow engine" --force
   gh label create "cap:directory" --color "1D76DB" --description "Consumer: identity & directory services (M365, AD/Entra)" --force
   gh label create "cap:web"       --color "1D76DB" --description "Consumer: web UI and visualization surfaces" --force
   gh label create "cap:msp"       --color "1D76DB" --description "Consumer: MSP integrations (PSA / RMM / docs)" --force
   ```
   Note: `pipeline:*` and `agent:*` labels were decommissioned (Story #1482). Work queue state is now in GitHub Projects V2 — see `.claude/tooling/scripts/project-queue.sh`. `cap:*` is the sanctioned **descriptive** namespace; it never encodes queue state.

9. **Verify setup** (after image build completes):
   ```bash
   source .claude/tooling/scripts/lib/container-runtime.sh
   docker run --rm --entrypoint claude cfg-agent:latest --version  # Should print claude version
   ```

10. **Print summary**:
   - Image: built/exists
   - Credentials: configured/missing
   - Labels: created
   - Worktree dir: ready
   - "Setup complete. Use `/dispatch <issue#>` to launch agents."

## Error Handling

- **Docker not installed**: Provide install link, stop
- **GitHub not authenticated**: Tell user to run `gh auth login`, stop
- **Image build fails**: Show build output, suggest checking Dockerfile
- **OAuth flow fails**: Tell user to retry by running `claude` normally on the host to re-authenticate
- **Network issues during build**: Suggest checking internet connection

## Agent token setup

Headless agent containers authenticate with a long-lived subscription token (from `claude setup-token`) passed as `CLAUDE_CODE_OAUTH_TOKEN`, not with the host's refreshing session. The token is held as a TPM2-bound `systemd-creds` credential, so only ciphertext is on disk and it decrypts only on this host.

```bash
sudo usermod -aG tss "$USER"      # then start a NEW login session so the group applies
claude setup-token                # prints the long-lived token
mkdir -p ~/.config/cfgms
read -rs T; printf %s "$T" | systemd-creds encrypt --with-key=tpm2 --name=claude-oauth-token - ~/.config/cfgms/claude-oauth-token.cred; unset T
chmod 600 ~/.config/cfgms/claude-oauth-token.cred
```

Verify with `./.claude/tooling/scripts/agent-dispatch.sh check-creds` (expect `CREDS_MODE:token`). To rotate the token, run `claude setup-token` again and re-run the `read -rs T; ... systemd-creds encrypt` line (it overwrites the file). If the credential is absent, cannot be decrypted, or decryption exceeds 15 s, launches fall back to bind-mounting `~/.claude/.credentials.json` and print one `WARN:agent_token:<absent|decrypt_failed|timeout>` line; a launch never blocks on this.
