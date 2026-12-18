# CFGMS Git Workflow and Branching Strategy

This document outlines the Git workflow, branching strategy, and PR process for CFGMS. For automated workflow, use `/story-start`, `/story-commit`, `/story-complete`.

## Branching Strategy

CFGMS uses a single long-lived branch, `main`, plus **MANDATORY short-lived feature branches** cut from it.

### Branch Hierarchy

- `main` - The default and only working branch (protected)
- `feature/*` - New feature development (temporary)
- `fix/*` - Bug fixes (temporary)
- `docs/*` - Documentation updates (temporary)
- `refactor/*` - Code improvements (temporary)
- `release/*` - Protected branch namespace (no force pushes or deletion); the release process below does not use a release branch

### Branch Protection Rules

- `main`: required status checks (12 contexts), merge queue with squash merge, no deletion, no force pushes
- `release/*`: no force pushes, no deletion, no required checks
- Feature branches: created from `main` and merged back into `main` through the merge queue

See [Branch Protection Summary](#branch-protection-summary) and [branch-protection-rules.md](branch-protection-rules.md) for the live rulesets.

## Feature Branch Workflow

### 1. Starting New Work

```bash
# Always start from main
git checkout main
git pull origin main

# Create feature branch with proper naming
git checkout -b feature/story-[NUMBER]-[brief-description]

# Examples:
git checkout -b feature/story-166-logging-migration
git checkout -b feature/story-167-enhanced-security
```

### 2. During Development

```bash
# Regular commits to feature branch
git add <specific files>
git commit -m "Implement core logging provider migration"

# Push feature branch to remote
git push origin feature/story-166-logging-migration
```

Updating the branch is only needed for a real conflict or a merge queue ejection; see [Keeping Your Branch Up to Date](#keeping-your-branch-up-to-date).

### 3. Completing Work

```bash
# Final push of feature branch
git push origin feature/story-166-logging-migration

# Create PR: feature -> main
gh pr create --base main --title "Implement Story #166: Logging Provider Migration"

# After the PR merges, cleanup
git checkout main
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

All PRs target `main`.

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

Strict "require branches to be up to date" is **off** on `main` (`strict_required_status_checks_policy: false`). A PR that is merely behind `main` does not need a rebase: the merge queue builds a temporary branch of the current `main` tip plus the PR and runs the required checks against that combined revision.

Update your branch only when there is a real content conflict or the merge queue ejects the PR:

```bash
# Rebase your branch onto the latest main
git fetch origin main
git rebase origin/main

# Push the rebased branch (force-with-lease is safe — it won't overwrite remote changes you haven't seen)
git push --force-with-lease origin <your-branch>
```

After the push, re-enqueue the PR. See [merge-protocol.md](merge-protocol.md) for the queue behavior and conflict handling.

### PR Merge Settings

Merges into `main` go through the merge queue and use the squash method; no merge-commit method exists on `main`.

```bash
# Enqueue a PR (interactive; do not use --auto)
gh pr merge [PR_NUMBER] --squash
```

Agent-dispatched PRs are enqueued with `.claude/tooling/scripts/po-act.sh enqueue <PR>`; see [merge-protocol.md](merge-protocol.md).

## PR Review Process

### Mandatory Review Requirements

- **Code Review**: Every PR is reviewed before it is enqueued (`/pr-review` in interactive mode; the acceptance reviewer for agent PRs)
- **Status Checks**: The 12 required contexts must pass in the merge queue
- **Rulesets**: The `main` ruleset enforces the required status checks and the merge queue; it has no required-approval rule (see [branch-protection-rules.md](branch-protection-rules.md))
- **Fresh Context**: Use structured 5-phase review methodology

### Review Commands

```bash
# Review PR using structured methodology
/pr-review [PR_NUMBER]

# Or manual review following docs/development/pr-review-methodology.md
```

## Release Workflow

A release is an annotated `vX.Y.Z` tag pushed on a `main` commit. There is no release branch, release PR or back-sync step.

1. Land the `## [X.Y.Z]` section in `CHANGELOG.md` on `main` through a normal PR.
2. On an up-to-date `main`, create and push the tag:

```bash
git checkout main
git pull origin main
git tag -a vX.Y.Z -m "Release vX.Y.Z"
git push origin vX.Y.Z
```

Pushing the tag triggers `.github/workflows/release.yml`. It validates that the tag is annotated, canonical semantic versioning and reachable from `origin/main`, then builds every binary twice and compares them, writes detached installer signatures and checksums, and publishes the GitHub release. The release is a draft unless the repository variable `CFGMS_PUBLIC_RELEASE_BINARIES` is exactly `true`.

For tag rules and versioning see [versioning-policy.md](versioning-policy.md#git-tags-and-releases). For checking published artifacts see [release-artifact-verification.md](../deployment/release-artifact-verification.md).

### Branch Protection Summary

All branch protection is enforced via GitHub rulesets. Details and the commands to re-derive them are in [branch-protection-rules.md](branch-protection-rules.md).

| Branch | Rules | Required Checks |
|--------|-------|-----------------|
| `main` | Merge queue (squash), no deletion, no force pushes | 12 contexts: integration-tests, Build Gate, security-deployment-gate, Controller Integration Tests (Linux), zizmor, CLA signature check, trivy-scan, CodeQL, frontend-checks, fleet-e2e-tests, steward-compat-e2e, validator |
| `release/*` | No force pushes, no deletion | None |
| `develop` | `develop` is retired and read-only; nothing branches from, targets or syncs with it. | None |

### Hotfix Workflow

```bash
# 1. Create a hotfix branch from main
git checkout main
git pull origin main
git checkout -b hotfix/critical-security-fix

# 2. Fix the issue
# ... make changes ...
git add <specific files>
git commit -m "Fix critical security vulnerability"

# 3. Add the ## [X.Y.Z] section to CHANGELOG.md in the same PR or a follow-up PR to main
# 4. Create the PR to main and enqueue it
gh pr create --base main --title "Hotfix: Critical Security Fix"

# 5. After the PR merges, tag the new version on main
git checkout main
git pull origin main
git tag -a vX.Y.Z -m "Release vX.Y.Z"
git push origin vX.Y.Z
```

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
git checkout main
git pull origin main

# If feature branch needs updating
git checkout feature/story-123-branch
git fetch origin main
git rebase origin/main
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
