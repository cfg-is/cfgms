---
name: story-commit
description: Commit changes with mandatory validation checks. MUST use for ALL commits during story development — never use raw git commit. Use when the user says "commit", "save changes", "checkpoint", or wants to commit their work.
parameters:
  - name: message
    description: The commit message (optional - auto-generates from diff if omitted)
    required: false
  - name: story_number
    description: Story number for the commit message reference (optional - auto-detects from branch)
    required: false
---

# Story Commit Command

Commit changes with all mandatory validation gates.

## Execution Flow

### 1. Mandatory Validation Sequence (ALL BLOCKING)

Run each validation sequentially. Stop on first failure.

1. **Tests** (BLOCKING):
   ```bash
   make test
   ```
   100% pass rate required. Zero tolerance.

2. **Linting** (BLOCKING):
   ```bash
   make lint
   ```

3. **Secret Scanning** (BLOCKING):
   ```bash
   make security-precommit
   ```
   Scans ONLY staged files. Two-layer: gitleaks + truffleHog.

4. **Architecture Compliance** (BLOCKING):
   ```bash
   make check-architecture
   ```
   Catches central provider violations (TLS outside pkg/cert, storage outside pkg/storage, etc).

5. **Security Scanning** (BLOCKING):
   ```bash
   make security-scan
   ```
   Critical/high vulnerabilities block the commit.

If ANY step fails: report specific failures, block commit. User must fix and retry.

### 2. Commit Message Generation

**If message provided**: Use it directly, appending story reference and security review summary.

**If no message provided**: Auto-generate from `git diff --staged`:
- Analyze changed files and their purpose
- Generate conventional commit message format: `<scope>: <what changed> (Issue #NNN)`
- Include 3-5 bullet points of key modifications
- Append basic security review summary
- Append `Co-Authored-By: Claude <noreply@anthropic.com>`

### 3. Create Commit

```bash
git add [relevant files]
git commit -m "[message]"
```

## Error Handling

- **Validation fails**: Report which step failed with specific details. Block commit.
- **No staged changes**: Warn user, suggest files to stage based on `git status`.
