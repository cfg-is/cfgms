# CFGMS Git Workflow and Branching Strategy

This document outlines the Git workflow, branching strategy, and PR process for CFGMS. For automated workflow, use `/story-start`, `/story-commit`, `/story-complete`.

## Branching Strategy

`main` is the only long-lived branch. Every change reaches it through a pull
request that squash-merges through the merge queue.

### Branch Hierarchy

- `main` - The working branch and the release source (protected, merge queue)
- `feature/*` - New feature development (temporary)
- `fix/*` - Bug fixes (temporary)
- `docs/*` - Documentation updates (temporary)
- `refactor/*` - Code improvements (temporary)
- `release/vX.Y` - Hotfix line for an older release, cut from its tag (only when needed)

### Branch Protection Rules

- `main`: pull requests only, squash merge through the merge queue, required status checks, cannot be deleted
- `release/*`: no deletion, no non-fast-forward pushes
- Work branches: created from and merged back to `main`

See [branch protection rules](branch-protection-rules.md) for the rulesets.

## Feature Branch Workflow

### 1. Starting New Work

```bash
# Always start from main
git switch main
git pull origin main

# Create feature branch with proper naming
git switch -c feature/story-[NUMBER]-[brief-description]

# Examples:
git switch -c feature/story-166-logging-migration
git switch -c feature/story-167-enhanced-security
```

### 2. During Development

```bash
# Regular commits to feature branch (stage specific files only)
git add pkg/logging/provider.go pkg/logging/provider_test.go
git commit -m "Implement core logging provider migration"

# Push feature branch to remote
git push origin feature/story-166-logging-migration

# Keep feature branch updated with main (if needed)
git fetch origin main
git merge origin/main
```

### 3. Completing Work

```bash
# Final push of feature branch
git push origin feature/story-166-logging-migration

# Create PR: feature → main
gh pr create --base main --title "Implement Story #166: Logging Provider Migration"

# After the PR merges, cleanup
git switch main
git pull origin main
git branch -D feature/story-166-logging-migration
```

## Branch Naming Conventions

### Standard Patterns

- **Feature**: `feature/story-[NUMBER]-[description]`
- **Bug Fix**: `fix/issue-[NUMBER]-[description]` or `fix/[brief-description]`
- **Documentation**: `docs/[topic]` or `docs/story-[NUMBER]-docs`
- **Refactoring**: `refactor/[component]-[description]`
- **Hotfix**: `hotfix/[critical-issue-description]`

### Examples

```bash
# Good examples
feature/story-166-logging-migration
feature/story-167-m365-consent-flow
fix/issue-123-race-condition
fix/docker-compose-v2-compatibility
docs/api-documentation-update
refactor/storage-interface-cleanup
hotfix/security-vulnerability-cve-2023-1234

# Bad examples (avoid)
feature/my-work
fix/broken-stuff
refactor/cleanup
docs/updates
```

## Pull Request Process

Every pull request targets `main`. A hotfix branch is an ordinary pull
request to `main`; it goes through the same queue.

### PR Creation Template

```bash
gh pr create --base main --title "Implement Story #[NUMBER]: [description]" --body "$(cat <<'EOF'
## Summary
[Brief description of the changes]

### Changes Made
- [List key changes]
- [Include any breaking changes]

### Test Results
✅ All tests passing
✅ Security scan clean
✅ Linting passed

### Basic Security Review
[Brief summary - no hardcoded secrets, SQL injection prevention, input validation present]

🤖 Generated with [Claude Code](https://claude.ai/code)

Co-Authored-By: Claude <noreply@anthropic.com>
EOF
)"
```

### Keeping Your Branch Up to Date

The merge queue tests each entry against the current `main` plus the entries
ahead of it, so a pull request does not need to be current with `main` to
merge. Update it when it has conflicts with `main`, or when you need a change
that landed on `main`:

```bash
git fetch origin main
git merge origin/main
git push origin <your-branch>
```

### PR Merge Settings

`main` accepts squash merges through the merge queue only. Pipeline pull
requests are queued with `.claude/tooling/scripts/po-act.sh enqueue <PR>` (see
[merge protocol](merge-protocol.md)). A person queues a reviewed pull request
with:

```bash
gh pr merge [PR_NUMBER] --squash
```

## PR Review Process

### Mandatory Review Requirements

- **Code Review**: All PRs require review before merge
- **Status Checks**: Tests, security scans, and linting must pass
- **Approval**: At least one approving review required
- **Fresh Context**: Use structured 5-phase review methodology

### Review Commands

```bash
# Review PR using structured methodology
/pr-review [PR_NUMBER]

# Or manual review following docs/development/pr-review-methodology.md
```

## Release Workflow

A release is an annotated `vX.Y.Z` tag on a `main` commit. There is no
release branch, no release pull request and no back-sync.

```
feature/* → main (squash, merge queue) → CHANGELOG PR → tag vX.Y.Z on main
```

**Step-by-step:**

```bash
# 1. Move the Unreleased CHANGELOG entries into a "## [X.Y.Z]" section.
#    This is a normal pull request to main through the merge queue.
git switch main
git pull origin main
git switch -c docs/changelog-vX.Y.Z
git add CHANGELOG.md
git commit -m "docs: CHANGELOG for vX.Y.Z (no story)"
git push -u origin docs/changelog-vX.Y.Z
gh pr create --base main --title "docs: CHANGELOG for vX.Y.Z (no story)"

# 2. After that PR merges, tag the chosen main commit (annotated; the tag
#    must be canonical semver).
git switch main
git pull origin main
git tag -a vX.Y.Z -m "Release vX.Y.Z"
git push origin vX.Y.Z
```

Pushing the tag runs `.github/workflows/release.yml`. It checks that the tag
is annotated canonical semver and that its commit is reachable from
`origin/main`, builds the unsigned binaries, writes `SHA256SUMS`, and uses the
CHANGELOG section for `vX.Y.Z` as the notes. There is no manual
`gh release create` step.

- The release is a DRAFT unless the repository variable
  `CFGMS_PUBLIC_RELEASE_BINARIES` is exactly `true`. Review the draft, then
  publish it by hand if intended.
- If the tag already has a published release, the workflow fails and changes
  nothing.
- Re-running the workflow on the same tag is idempotent (edits notes,
  replaces assets).

### Hotfix for an Older Release

A fix for the current code is a normal pull request to `main`, followed by a
new tag. A fix for an older release, when one is needed, goes to a
`release/vX.Y` line cut from that release's tag:

```bash
git fetch origin --tags
git switch -c release/vX.Y vX.Y.Z
git push -u origin release/vX.Y
```

The fix lands on `main` first; a person cherry-picks it into a pull request to
`release/vX.Y` and merges it. The pipeline never merges into `release/*`.
`release.yml` refuses a tag whose commit is not reachable from `origin/main`,
so it does not publish a tag on a `release/vX.Y` line.

## Commit Message Standards

### Commit Message Format

```
[Type] Brief description (50 chars max)

Detailed explanation if needed (wrap at 72 chars)
- Key change 1
- Key change 2
- Security considerations

Basic Security Review: [summary]
```

### Commit Types

- **Implement**: New features or major functionality
- **Fix**: Bug fixes and issue resolution
- **Update**: Enhancements to existing features
- **Refactor**: Code improvements without functionality changes
- **Test**: Test additions or improvements
- **Docs**: Documentation changes
- **Security**: Security-related changes

### Examples

```
Implement Story #166: Global logging provider migration

- Migrate all CFGMS modules to use global logging provider
- Add structured logging fields (tenant_id, session_id, component)
- Update error handling with proper context propagation
- Ensure tenant isolation in all log entries

Basic Security Review: No hardcoded secrets, proper error handling,
input validation maintained for all logging calls
```

## Git Configuration

### Recommended Settings

```bash
# Set up user information
git config --global user.name "Your Name"
git config --global user.email "your.email@example.com"

# Useful aliases
git config --global alias.co checkout
git config --global alias.br branch
git config --global alias.ci commit
git config --global alias.st status
git config --global alias.unstage 'reset HEAD --'
git config --global alias.last 'log -1 HEAD'
git config --global alias.visual '!gitk'

# Better diff and merge tools
git config --global diff.tool vimdiff
git config --global merge.tool vimdiff

# Push current branch by default
git config --global push.default current

# Rebase instead of merge on pull (optional)
git config --global pull.rebase true
```

## Multi-Tenancy & Configuration Inheritance

The Git workflow supports CFGMS's multi-tenant architecture:

### Configuration Storage

- **Hierarchical Configuration Inheritance**: MSP (Level 0) → Client (Level 1) → Group (Level 2) → Device (Level 3)
- **Declarative Merging**: Named resources replace entire blocks rather than field-level merging
- **Source Tracking**: Every configuration value includes source attribution and hierarchy level
- **REST API Access**: `/api/v1/stewards/{id}/config/effective` endpoint provides merged configuration with inheritance metadata

### Branch Strategy for Multi-Tenant Features

- Feature branches for tenant-specific functionality
- Careful testing across tenant boundaries
- Configuration inheritance validation in PRs

## Troubleshooting

### Common Issues

#### Merge Conflicts

```bash
# When merge conflicts occur
git status  # See conflicted files
# Edit files to resolve conflicts
git add [resolved-files]
git commit -m "Resolve merge conflicts"
```

#### Branch Cleanup

```bash
# List all branches
git branch -a

# Delete local feature branch
git branch -D feature/old-branch

# Delete remote tracking branch
git push origin --delete feature/old-branch
```

#### Sync Issues

```bash
# If local main is behind remote
git switch main
git pull origin main

# If feature branch needs updating
git switch feature/story-123-branch
git merge origin/main
```

### Emergency Procedures

#### Accidental Commit to Wrong Branch

```bash
# Move commit to correct branch
git log --oneline -5  # Get commit hash
git checkout correct-branch
git cherry-pick [commit-hash]
git checkout wrong-branch
git reset --hard HEAD~1  # Remove commit from wrong branch
```

#### Corrupted Repository

```bash
# Check repository integrity
git fsck --full

# If corrupted, re-clone
cd ..
git clone [repository-url] cfgms-new
cd cfgms-new
# Copy any uncommitted work from old directory
```

---

## Automated Workflow

For automated Git workflow that enforces these standards:

- **`/story-start`** - Creates feature branch with validation
- **`/story-commit`** - Creates commits with proper validation
- **`/story-complete`** - Creates PR and manages cleanup

These slash commands ensure adherence to the Git workflow while providing intelligent automation.
