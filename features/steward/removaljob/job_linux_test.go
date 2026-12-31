// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The production job over a script in place of systemctl: its start verb runs
// the program of the unit file's ExecStart, as systemd would.
func TestTheSystemdJobRunsTheRemoval(t *testing.T) {
	f := newStarter(t, testBinary(t))
	tools := t.TempDir()
	calls := filepath.Join(tools, "calls")
	unitPath := filepath.Join(tools, "cfgms-agent-removal.service")
	script := `#!/bin/sh
echo "$*" >> '` + calls + `'
if [ "$1" = start ]; then
	set -- $(sed -n 's/^ExecStart=//p' '` + unitPath + `')
	"$1" ` + helperArgs[0] + ` >'` + tools + `/log' 2>&1 </dev/null &
fi
exit 0
`
	systemctl := filepath.Join(tools, "systemctl")
	require.NoError(t, os.WriteFile(systemctl, []byte(script), 0o700)) // #nosec G306 -- a test tool
	t.Setenv(helperState, f.state)
	t.Setenv(helperFolder, f.folder)
	t.Setenv(helperUnit, unitPath)
	t.Setenv(helperSystemctl, systemctl)
	job := definition(f.folder)
	job.UnitPath, job.Systemctl = unitPath, systemctl
	f.s.Job = osJob{job}

	release, _, err := f.s.Start(context.Background(), executionID)
	require.NoError(t, err)

	unit, err := os.ReadFile(unitPath)
	require.NoError(t, err)
	assert.Contains(t, string(unit), "ExecStart="+CopyPath(f.folder)+" agent-removal\n")
	assert.Contains(t, string(unit), "After=cfgms-steward.service\n")
	assert.Contains(t, string(unit), "RestartPreventExitStatus=78\n")
	release()

	// The job process has no handle here: its last act is the result file.
	require.Eventually(t, func() bool {
		data, err := os.ReadFile(filepath.Join(f.state, "result"))
		return err == nil && len(data) > 0
	}, longWait, 20*time.Millisecond)
	assert.Equal(t, []string{"ok"}, lines(t, filepath.Join(f.state, "result")))
	assert.Len(t, reports(t, f.state), 1)
	assert.NoDirExists(t, f.folder)
	assert.NoFileExists(t, unitPath)
	const unitName = " cfgms-agent-removal.service"
	unregister := []string{"disable" + unitName, "daemon-reload", "reset-failed" + unitName}
	want := append([]string{"stop" + unitName}, unregister...) // what an earlier job left
	want = append(want, "daemon-reload", "enable"+unitName, "reset-failed"+unitName, "start"+unitName)
	assert.Equal(t, append(want, unregister...), lines(t, calls), "the job unregisters itself")
}
