// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// repoFile reads a file relative to the repository root (two levels above this package).
func repoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(rel)))
	require.NoError(t, err, rel)
	return string(b)
}

// The end-to-end failure output for a doctored baseline is covered by TestCheckExitFinding.

func TestWiringMakefileTestCommit(t *testing.T) {
	var line string
	for _, l := range strings.Split(repoFile(t, "Makefile"), "\n") {
		if strings.HasPrefix(l, "test-commit:") && !strings.Contains(l, "export") {
			line = l
		}
	}
	require.NotEmpty(t, line, "test-commit prerequisite line")
	assert.Contains(t, strings.Fields(line), "complexity-check")
}

// Pull requests are gated by the `validator` required status, which runs
// `make test-agent-complete`. It reaches complexity-check and
// duplication-check through test-commit (asserted by the two
// TestWiringMakefileTestCommit tests); no workflow job runs either gate on a
// pull request.
func TestWiringValidatorRunsTestCommit(t *testing.T) {
	var line string
	for _, l := range strings.Split(repoFile(t, "Makefile"), "\n") {
		if strings.HasPrefix(l, "test-agent-complete:") {
			line = l
		}
	}
	require.NotEmpty(t, line, "test-agent-complete prerequisite line")
	assert.Contains(t, strings.Fields(line), "test-commit")
}

func TestWiringProtectedPaths(t *testing.T) {
	assert.Contains(t, repoFile(t, "CODEOWNERS"), "/scripts/complexity/")
	assert.Contains(t, repoFile(t, ".claude/agents/acceptance-reviewer.md"), "scripts/complexity/")
	claude := repoFile(t, "CLAUDE.md")
	assert.Contains(t, claude, "scripts/complexity/manifest.json")
	assert.Contains(t, claude, "scripts/complexity/analyzer/")
}

func TestWiringMakefileTestCommitDuplication(t *testing.T) {
	var line string
	for _, l := range strings.Split(repoFile(t, "Makefile"), "\n") {
		if strings.HasPrefix(l, "test-commit:") && !strings.Contains(l, "export") {
			line = l
		}
	}
	require.NotEmpty(t, line, "test-commit prerequisite line")
	assert.Contains(t, strings.Fields(line), "duplication-check")
}

func TestWiringDuplicationProtectedPaths(t *testing.T) {
	assert.Contains(t, repoFile(t, "CODEOWNERS"), "/scripts/complexity/")
	reviewer := repoFile(t, ".claude/agents/acceptance-reviewer.md")
	assert.Contains(t, reviewer, "DefaultThreshold")
	assert.Contains(t, reviewer, "duplication:justified")
}
