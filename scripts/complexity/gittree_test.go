// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runGit runs git in dir with a fixed identity and fails the test on error.
func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
		"-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = gitCleanEnv()
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, root, name, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(name))
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
}

// pinBaseBranch sets CFGMS_BASE_BRANCH=develop for the test, so a fixture
// whose base is develop measures the same whatever the calling environment
// sets (the validator sets CFGMS_BASE_BRANCH=main once main is the base).
func pinBaseBranch(t *testing.T) {
	t.Helper()
	t.Setenv(baseBranchEnv, "develop")
}

// unsetBaseBranch removes CFGMS_BASE_BRANCH for the test (restored after).
func unsetBaseBranch(t *testing.T) {
	t.Helper()
	t.Setenv(baseBranchEnv, "")
	require.NoError(t, os.Unsetenv(baseBranchEnv))
}

// synthRepo creates a repo whose develop branch holds files, with a feature
// branch checked out. It pins CFGMS_BASE_BRANCH=develop for the test.
func synthRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	pinBaseBranch(t)
	root := t.TempDir()
	runGit(t, root, "init", "-q", "-b", "develop")
	for n, b := range files {
		writeFile(t, root, n, b)
	}
	runGit(t, root, "add", "-A")
	runGit(t, root, "commit", "-q", "-m", "base")
	runGit(t, root, "checkout", "-q", "-b", "feature/x")
	return root
}

func TestTouchedFilesCoversCommittedStagedUnstagedUntracked(t *testing.T) {
	root := synthRepo(t, map[string]string{
		"pkg/a.go": "package pkg\n", "pkg/b.go": "package pkg\n", "pkg/c.go": "package pkg\n", "pkg/d.go": "package pkg\n",
	})
	mb, err := MergeBase(root)
	require.NoError(t, err)

	writeFile(t, root, "pkg/a.go", "package pkg\n\nfunc A() {}\n")
	runGit(t, root, "commit", "-q", "-am", "committed")
	writeFile(t, root, "pkg/b.go", "package pkg\n\nfunc B() {}\n")
	runGit(t, root, "add", "pkg/b.go")
	writeFile(t, root, "pkg/c.go", "package pkg\n\nfunc C() {}\n")
	writeFile(t, root, "pkg/new.go", "package pkg\n")

	got, err := TouchedFiles(root, mb)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"pkg/a.go", "pkg/b.go", "pkg/c.go", "pkg/new.go"}, got)
}

func TestMergeBaseFailsClosed(t *testing.T) {
	t.Run("no base ref", func(t *testing.T) {
		pinBaseBranch(t)
		root := t.TempDir()
		runGit(t, root, "init", "-q", "-b", "main")
		writeFile(t, root, "a.go", "package a\n")
		runGit(t, root, "add", "-A")
		runGit(t, root, "commit", "-q", "-m", "x")
		_, err := MergeBase(root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "origin/develop")
	})
	t.Run("shallow clone", func(t *testing.T) {
		src := synthRepo(t, map[string]string{"a.go": "package a\n"})
		writeFile(t, src, "b.go", "package a\n")
		runGit(t, src, "add", "-A")
		runGit(t, src, "commit", "-q", "-m", "more")
		clone := filepath.Join(t.TempDir(), "clone")
		runGit(t, src, "clone", "-q", "--depth", "1", "--branch", "develop", "file://"+src, clone)
		_, err := MergeBase(clone)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "history too shallow to compute merge-base")
	})
}

// TestMergeBaseFollowsBaseBranchSetting builds a repo whose base branch is
// main (no develop ref anywhere) and checks MergeBase measures against main
// when CFGMS_BASE_BRANCH=main, prefers origin/main over a local main, and
// measures against main too when the setting is unset (main is the default).
// With a develop default the unset case would fail: no develop ref exists.
func TestMergeBaseFollowsBaseBranchSetting(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "-q", "-b", "main")
	writeFile(t, root, "a.go", "package a\n")
	runGit(t, root, "add", "-A")
	runGit(t, root, "commit", "-q", "-m", "base")
	mainSHA := runGit(t, root, "rev-parse", "main")
	runGit(t, root, "checkout", "-q", "-b", "feature/x")
	writeFile(t, root, "b.go", "package a\n")
	runGit(t, root, "add", "-A")
	runGit(t, root, "commit", "-q", "-m", "feature")

	t.Run("setting main", func(t *testing.T) {
		t.Setenv(baseBranchEnv, "main")
		mb, err := MergeBase(root)
		require.NoError(t, err)
		assert.Equal(t, mainSHA, mb)
	})

	t.Run("origin ref first", func(t *testing.T) {
		t.Setenv(baseBranchEnv, "main")
		// A local main that moved ahead of origin/main: origin/main wins.
		featureSHA := runGit(t, root, "rev-parse", "HEAD")
		runGit(t, root, "update-ref", "refs/remotes/origin/main", mainSHA)
		runGit(t, root, "update-ref", "refs/heads/main", featureSHA)
		t.Cleanup(func() {
			runGit(t, root, "update-ref", "refs/heads/main", mainSHA)
			runGit(t, root, "update-ref", "-d", "refs/remotes/origin/main")
		})
		mb, err := MergeBase(root)
		require.NoError(t, err)
		assert.Equal(t, mainSHA, mb)
	})

	t.Run("setting unset", func(t *testing.T) {
		unsetBaseBranch(t)
		// origin/main is absent here (the subtest above deletes it in its
		// cleanup), so the default resolves through the local main branch.
		runGit(t, root, "update-ref", "-d", "refs/remotes/origin/main")
		mb, err := MergeBase(root)
		require.NoError(t, err)
		assert.Equal(t, mainSHA, mb)
	})
}

// TestGitBaseCommitFollowsBaseBranchSetting checks report's base_commit reads
// origin/<CFGMS_BASE_BRANCH>: with main set it is origin/main's SHA, and with
// the setting unset it is origin/main's SHA too (main is the default; the
// fixture has no origin/develop, so a develop default would give unknown).
func TestGitBaseCommitFollowsBaseBranchSetting(t *testing.T) {
	root := t.TempDir()
	runGit(t, root, "init", "-q", "-b", "main")
	writeFile(t, root, "a.go", "package a\n")
	runGit(t, root, "add", "-A")
	runGit(t, root, "commit", "-q", "-m", "base")
	sha := runGit(t, root, "rev-parse", "HEAD")
	runGit(t, root, "update-ref", "refs/remotes/origin/main", sha)

	t.Setenv(baseBranchEnv, "main")
	got, err := gitBaseCommit(root)
	require.NoError(t, err)
	assert.Equal(t, sha, got)

	unsetBaseBranch(t)
	got, err = gitBaseCommit(root)
	require.NoError(t, err)
	assert.Equal(t, sha, got)
}

// TestBaseBranchRefusesInvalidValue checks that a CFGMS_BASE_BRANCH that is
// not a plain branch name is refused before any git command runs: PATH holds
// no git binary, so a git call would fail with a different error.
func TestBaseBranchRefusesInvalidValue(t *testing.T) {
	for _, v := range []string{"-x", "a..b", "HEAD", "x.lock", strings.Repeat("a", 101), "a//b", "/a", "a/", "x.", ".a", "a b"} {
		t.Run(v[:min(len(v), 12)], func(t *testing.T) {
			t.Setenv(baseBranchEnv, v)
			t.Setenv("PATH", t.TempDir())
			dir := t.TempDir()

			_, err := MergeBase(dir)
			require.Error(t, err)
			assert.ErrorIs(t, err, errInvalidBaseBranch)

			_, _, err = replayWindow(dir, 1)
			assert.ErrorIs(t, err, errInvalidBaseBranch)

			_, err = gitBaseCommit(dir)
			assert.ErrorIs(t, err, errInvalidBaseBranch)
		})
	}
}

// TestBaseBranchAcceptsPlainNames checks the default (main) and that each
// accepted value, develop included, is returned as set.
func TestBaseBranchAcceptsPlainNames(t *testing.T) {
	unsetBaseBranch(t)
	b, err := BaseBranch()
	require.NoError(t, err)
	assert.Equal(t, "main", b)
	// Set but empty takes the default too.
	t.Setenv(baseBranchEnv, "")
	b, err = BaseBranch()
	require.NoError(t, err)
	assert.Equal(t, "main", b)
	for _, v := range []string{"main", "develop", "release/v1.2", "a_b-c.d", strings.Repeat("a", 100)} {
		t.Setenv(baseBranchEnv, v)
		b, err := BaseBranch()
		require.NoError(t, err)
		assert.Equal(t, v, b)
	}
}

func TestMaterializeRefLeavesWorktreeAndIndexUnchanged(t *testing.T) {
	root := synthRepo(t, map[string]string{"pkg/a.go": "package pkg\n\nfunc Old() {}\n"})
	writeFile(t, root, "pkg/a.go", "package pkg\n\nfunc New() {}\n")
	writeFile(t, root, "untracked.txt", "u")
	runGit(t, root, "add", "pkg/a.go")
	beforeStatus := runGit(t, root, "status", "--porcelain")
	beforeIndex := runGit(t, root, "ls-files", "-s")

	fsys, cleanup, err := materializeRef(root, "develop")
	require.NoError(t, err)
	defer cleanup()
	b, err := fs.ReadFile(fsys, "pkg/a.go")
	require.NoError(t, err)
	assert.Contains(t, string(b), "Old")
	_, err = fs.Stat(fsys, "untracked.txt")
	assert.Error(t, err)

	assert.Equal(t, beforeStatus, runGit(t, root, "status", "--porcelain"))
	assert.Equal(t, beforeIndex, runGit(t, root, "ls-files", "-s"))
	cur, err := os.ReadFile(filepath.Join(root, "pkg", "a.go"))
	require.NoError(t, err)
	assert.Contains(t, string(cur), "New")
}

func TestMaterializeRefUnknownRef(t *testing.T) {
	root := synthRepo(t, map[string]string{"a.go": "package a\n"})
	_, _, err := materializeRef(root, "no-such-ref")
	assert.Error(t, err)
}

func TestMaterializeRefRejectsOptionLikeRef(t *testing.T) {
	root := synthRepo(t, map[string]string{"a.go": "package a\n"})
	_, _, err := materializeRef(root, "--output=x")
	assert.Error(t, err)
}

// TestGitCallsIgnoreHookEnvironment sets the variables git exports to a hook,
// pointing at a separate repository, and checks the fixtures and production
// helpers neither touch it nor read it.
func TestGitCallsIgnoreHookEnvironment(t *testing.T) {
	calling := t.TempDir()
	runGit(t, calling, "init", "-q", "-b", "main")
	gitDir := filepath.Join(calling, ".git")
	cfgBefore, err := os.ReadFile(filepath.Join(gitDir, "config"))
	require.NoError(t, err)
	t.Setenv("GIT_DIR", gitDir)
	t.Setenv("GIT_WORK_TREE", calling)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(gitDir, "index"))
	t.Setenv("GIT_COMMON_DIR", gitDir)

	root := synthRepo(t, map[string]string{"pkg/a.go": "package pkg\n"})
	mb, err := MergeBase(root)
	require.NoError(t, err)
	assert.Equal(t, runGit(t, root, "rev-parse", "develop"), mb)
	_, err = TouchedFiles(root, mb)
	require.NoError(t, err)

	cfgAfter, err := os.ReadFile(filepath.Join(gitDir, "config"))
	require.NoError(t, err)
	assert.Equal(t, string(cfgBefore), string(cfgAfter))
	_, err = os.Stat(filepath.Join(gitDir, "index"))
	assert.True(t, os.IsNotExist(err), "calling repository index must not be created")
}
