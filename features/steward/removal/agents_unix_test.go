// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package removal

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/shirou/gopsutil/v3/process"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const agentHelperEnv = "CFGMS_TEST_AGENT_HELPER"

// TestAgentHelper is the program TestRunningAgents starts: it lives until its
// standard input closes.
func TestAgentHelper(t *testing.T) {
	if os.Getenv(agentHelperEnv) != "" {
		_, _ = io.Copy(io.Discard, os.Stdin)
	}
}

// A real process with the steward's name is listed when it is privileged, which
// it is when the test runs as root, and only then.
func TestRunningAgents(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	binary, err := os.ReadFile(self) //nolint:gosec // the test binary
	require.NoError(t, err)
	agent := filepath.Join(t.TempDir(), "cfgms-steward")
	require.NoError(t, os.WriteFile(agent, binary, 0o700)) //nolint:gosec // test: an executable copy

	cmd := exec.Command(agent, "-test.run=^TestAgentHelper$") //nolint:gosec // test: the copy above
	cmd.Env = append(os.Environ(), agentHelperEnv+"=1")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	pids, err := RunningAgents()
	require.NoError(t, err)

	assert.NotContains(t, pids, int32(os.Getpid()))
	if os.Geteuid() == 0 {
		assert.Contains(t, pids, int32(cmd.Process.Pid))
	} else {
		assert.NotContains(t, pids, int32(cmd.Process.Pid))
	}
}

// A process takes its name from a link, so any user can name a set-uid program
// like the steward. Its program file tells what it is.
func TestAProgramNamedAfterAnAgentThroughALinkIsNoAgent(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	require.NoError(t, err)
	link := filepath.Join(t.TempDir(), "cfgms-steward")
	symlink(t, sleep, link)
	cmd := exec.Command(link, "60") //nolint:gosec // test: the link above
	require.NoError(t, cmd.Start())
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	p, err := process.NewProcess(int32(cmd.Process.Pid)) //nolint:gosec // a PID fits
	require.NoError(t, err)
	assert.False(t, runsAgentFile(p))
}

func TestOnlyTheEffectiveRootCounts(t *testing.T) {
	assert.True(t, rootUIDs([]int32{0}))
	assert.True(t, rootUIDs([]int32{1000, 0, 0, 0}))
	assert.False(t, rootUIDs([]int32{0, 1000, 0, 0}))
	assert.False(t, rootUIDs([]int32{1000}))
	assert.False(t, rootUIDs(nil))
}

func TestSamePIDNamespace(t *testing.T) {
	proc := t.TempDir()
	symlink(t, "pid:[1]", filepath.Join(proc, "self", "ns", "pid"))
	symlink(t, "pid:[1]", filepath.Join(proc, "7", "ns", "pid"))
	symlink(t, "pid:[2]", filepath.Join(proc, "8", "ns", "pid"))

	assert.True(t, samePIDNamespace(proc, 7))
	assert.False(t, samePIDNamespace(proc, 8))
	assert.True(t, samePIDNamespace(proc, 9), "unreadable counts as the same")
}
