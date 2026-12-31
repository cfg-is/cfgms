// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testUnit = "acme-collector.service"

// unitJob is otherJob with the tool and unit file of a test.
func unitJob(systemctl, unitPath string) Job {
	j := otherJob("/opt/acme/releases/2.0/acme-collector")
	j.Systemctl, j.UnitPath = systemctl, unitPath
	return j
}

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, data, 0o600))
}

func gone(path string) bool {
	_, err := os.Lstat(path)
	return os.IsNotExist(err)
}

// stubTool writes a tiny executable that stands in for a fixed OS tool whose
// only job here is to report "forked, nothing else happened".
func stubTool(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	// #nosec G306 -- test tool must be executable.
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	return path
}

// recordingSystemctl stands in for systemctl (an OS tool, not CFGMS code): it
// appends each argv to a calls file and answers is-active with activeState
// and stop and reset-failed with stopBody. It returns the tool and the calls
// file.
func recordingSystemctl(t *testing.T, activeState, stopBody string) (tool, calls string) {
	t.Helper()
	calls = filepath.Join(t.TempDir(), "calls")
	tool = stubTool(t, "systemctl", `echo "$*" >> '`+calls+`'
case "$1" in
is-active) echo `+activeState+`; [ `+activeState+` = active ] || exit 3 ;;
stop|reset-failed) `+stopBody+` ;;
esac
exit 0`)
	return tool, calls
}

func systemctlCalls(t *testing.T, calls string) []string {
	t.Helper()
	data, err := os.ReadFile(calls) // #nosec G304 -- test temp path
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func TestUnitArgv_IsFixed(t *testing.T) {
	j := otherJob("/x")
	for _, tc := range []struct {
		got, want []string
	}{
		{j.isActiveArgv(), []string{"is-active", testUnit}},
		{daemonReloadArgv(), []string{"daemon-reload"}},
		{j.enableArgv(), []string{"enable", testUnit}},
		{j.startArgv(), []string{"start", testUnit}},
		{j.resetFailedArgv(), []string{"reset-failed", testUnit}},
		{j.stopArgv(), []string{"stop", testUnit}},
		{j.disableArgv(), []string{"disable", testUnit}},
	} {
		assert.Equal(t, tc.want, tc.got)
	}
}

// TestJob_DefaultPaths: without the test seams a job uses the fixed unit path
// and the fixed systemctl.
func TestJob_DefaultPaths(t *testing.T) {
	j := otherJob("/x")
	assert.Equal(t, "/etc/systemd/system/acme-collector.service", j.unitPath())
	assert.Equal(t, SystemctlPath(), j.systemctl())
}

func TestFirstExisting(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "present")
	writeTestFile(t, present, nil)
	missing := filepath.Join(dir, "missing")
	assert.Equal(t, present, firstExisting([]string{missing, present}))
	assert.Equal(t, missing, firstExisting([]string{missing, filepath.Join(dir, "other")}), "the first candidate")
}

// TestUnitFile_OtherJob: the unit file carries the job's own names,
// executable, argument and exit status; After= and RestartPreventExitStatus=
// are left out when the job sets none.
func TestUnitFile_OtherJob(t *testing.T) {
	j := otherJob("/opt/acme/releases/2.0/acme-collector")
	got, err := j.UnitFile()
	require.NoError(t, err)
	assert.Equal(t, `[Unit]
Description=Acme collector
After=network-online.target
ConditionFileIsExecutable=/opt/acme/releases/2.0/acme-collector
StartLimitIntervalSec=600
StartLimitBurst=10

[Service]
Type=simple
ExecStart=/opt/acme/releases/2.0/acme-collector collect-run
Restart=on-failure
RestartSec=10
RestartPreventExitStatus=64

[Install]
WantedBy=multi-user.target
`, string(got))

	j.After, j.NoRestartExit = "", 0
	got, err = j.UnitFile()
	require.NoError(t, err)
	assert.NotContains(t, string(got), "After=")
	assert.NotContains(t, string(got), "RestartPreventExitStatus=")

	for _, bad := range []string{"", "relative", "/opt/a b", "/opt/%n", "/opt/x\nExecStartPre=/bin/true", "/opt/../x"} {
		_, err := otherJob(bad).UnitFile()
		assert.Error(t, err, "%q", bad)
	}
}

// TestUnregister_Remove: removal disables the unit, removes the unit
// file and reloads systemd.
func TestUnregister_Remove(t *testing.T) {
	tool, calls := recordingSystemctl(t, "inactive", "")
	unitPath := filepath.Join(t.TempDir(), testUnit)
	writeTestFile(t, unitPath, []byte("[Unit]\n"))
	r := unitJob(tool, unitPath)
	require.NoError(t, r.Unregister(context.Background()))
	require.True(t, gone(unitPath))
	require.Equal(t, []string{"disable acme-collector.service", "daemon-reload"}, systemctlCalls(t, calls))
}

// TestUnregister_RemoveWithoutUnitFile: with the unit file already
// gone (for example removed before a crash), removal still disables and
// reloads. A disable that fails because there is no unit file is not an
// error, and a boot symlink left without its unit file is removed.
func TestUnregister_RemoveWithoutUnitFile(t *testing.T) {
	calls := filepath.Join(t.TempDir(), "calls")
	tool := stubTool(t, "systemctl", `echo "$*" >> '`+calls+`'
case "$1" in
disable) echo "Failed to disable unit: Unit file acme-collector.service does not exist." >&2; exit 1 ;;
esac
exit 0`)
	dir := t.TempDir()
	unitPath := filepath.Join(dir, testUnit)
	wants := filepath.Join(dir, "multi-user.target.wants", testUnit)
	require.NoError(t, os.MkdirAll(filepath.Dir(wants), 0o755))
	require.NoError(t, os.Symlink(unitPath, wants))
	r := unitJob(tool, unitPath)
	require.NoError(t, r.Unregister(context.Background()))
	require.Equal(t, []string{"disable acme-collector.service", "daemon-reload"}, systemctlCalls(t, calls))
	require.True(t, gone(wants), "the dangling boot symlink is removed")

	// A regular file at the symlink's place is not ours; it stays.
	writeTestFile(t, wants, []byte("not a link"))
	require.NoError(t, r.Unregister(context.Background()))
	require.FileExists(t, wants)
}

// TestUnregister_ReloadFailureIsReported: daemon-reload is not
// optional; its failure is returned.
func TestUnregister_ReloadFailureIsReported(t *testing.T) {
	tool := stubTool(t, "systemctl", `[ "$1" = daemon-reload ] && { echo "Failed to reload daemon" >&2; exit 1; }; exit 0`)
	r := unitJob(tool, filepath.Join(t.TempDir(), testUnit))
	require.ErrorContains(t, r.Unregister(context.Background()), "Failed to reload daemon")
}

// TestUnregister_DisableFailureKeepsTheUnitFile: when disable fails
// the unit file stays, so a later removal can retry it.
func TestUnregister_DisableFailureKeepsTheUnitFile(t *testing.T) {
	tool := stubTool(t, "systemctl", `echo "Failed to connect to bus" >&2; exit 1`)
	unitPath := filepath.Join(t.TempDir(), testUnit)
	writeTestFile(t, unitPath, []byte("[Unit]\n"))
	err := unitJob(tool, unitPath).Unregister(context.Background())
	require.ErrorContains(t, err, "Failed to connect to bus")
	require.FileExists(t, unitPath)
}

// TestUnregister_RemovesLeftoverTemps: removal also deletes temp
// files an interrupted unit file write left in the unit directory.
func TestUnregister_RemovesLeftoverTemps(t *testing.T) {
	tool, _ := recordingSystemctl(t, "inactive", "")
	unitPath := filepath.Join(t.TempDir(), testUnit)
	leftover := filepath.Join(filepath.Dir(unitPath), testTempPrefix+"42")
	writeTestFile(t, leftover, []byte("partial"))
	require.NoError(t, unitJob(tool, unitPath).Unregister(context.Background()))
	require.True(t, gone(leftover))
}
