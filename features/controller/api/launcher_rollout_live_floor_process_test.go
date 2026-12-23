// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build linux || darwin || windows

package api_test

import (
	"io"
	"os"
	"os/exec"
	"testing"

	"github.com/stretchr/testify/require"
)

// liveInspectChildEnv makes TestLiveInspectProcess act as the child it starts.
const liveInspectChildEnv = "CFGMS_LIVE_INSPECT_CHILD"

// TestLiveInspectProcess checks, without an install, the process functions
// TestLiveFloorStewardFirstLauncherRollout judges the installed service with:
// they find a child of this process and read its executable, the bytes it runs
// and its arguments, a quoted one with spaces included.
func TestLiveInspectProcess(t *testing.T) {
	if os.Getenv(liveInspectChildEnv) == "1" {
		// The child lives until the parent closes its standard input.
		_, err := os.Stdout.Write([]byte("up"))
		require.NoError(t, err)
		_, err = io.Copy(io.Discard, os.Stdin)
		require.NoError(t, err)
		return
	}

	exe, err := os.Executable()
	require.NoError(t, err)
	args := []string{"-test.run", "^TestLiveInspectProcess$", "--", "--child-args", "--regtoken value --controller-url https://127.0.0.1:1"}
	cmd := exec.Command(exe, args...) // #nosec G204 -- test: this test binary with fixed arguments
	cmd.Env = append(os.Environ(), liveInspectChildEnv+"=1")
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	})
	_, err = io.ReadFull(stdout, make([]byte, 2))
	require.NoError(t, err, "the child must start")

	children, err := liveChildPIDs(os.Getpid())
	require.NoError(t, err)
	require.Contains(t, children, cmd.Process.Pid)

	p, err := liveInspectProcess(cmd.Process.Pid)
	require.NoError(t, err)
	want, err := os.Stat(exe)
	require.NoError(t, err)
	for what, path := range map[string]string{"exe": p.exe, "image": p.image} {
		got, err := os.Stat(path)
		require.NoError(t, err, what)
		require.True(t, os.SameFile(want, got), "%s %s is not the test binary %s", what, path, exe)
	}
	require.Equal(t, args, p.args[1:], "the arguments after argv[0]")

	_, err = liveInspectProcess(-1)
	require.Error(t, err, "a process that does not exist is an error")
}
