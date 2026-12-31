// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

func TestExitStatus(t *testing.T) {
	boom := errors.New("boom")
	for _, goos := range []string{"linux", "windows", "darwin"} {
		assert.Equal(t, 0, exitStatus(goos, nil))
		assert.Equal(t, 1, exitStatus(goos, boom))
	}
	assert.Equal(t, launcherupdate.GuardExitCannotRetry, exitStatus("linux", noRestart(boom)))
	assert.Equal(t, launcherupdate.GuardExitCannotRetry, exitStatus("windows", noRestart(boom)))
	assert.Equal(t, 0, exitStatus("darwin", noRestart(boom)))
	assert.ErrorIs(t, noRestart(boom), boom)
	assert.Equal(t, 0, exitStatus("darwin", noLaunchdRestart(boom)))
	assert.Equal(t, 1, exitStatus("linux", noLaunchdRestart(boom)))
	assert.Equal(t, 1, exitStatus("windows", noLaunchdRestart(boom)))
	assert.ErrorIs(t, noLaunchdRestart(boom), boom)
	assert.NoError(t, noLaunchdRestart(nil))
}

// Administrators write allow rules from these names.
func TestTheFixedNames(t *testing.T) {
	job := definition(DefaultFolder())
	assert.Equal(t, "cfgms-agent-removal", job.SystemdUnit)
	assert.Equal(t, "com.cfgms.agent-removal", job.LaunchdLabel)
	assert.Equal(t, `\CFGMS-AgentRemoval`, job.WindowsTask)
	assert.Equal(t, "agent-removal", job.Subcommand)
	assert.Equal(t, ".cfgms-agent-removal-", job.TempPrefix)
	assert.Equal(t, "PT2H", job.TimeLimit)
	assert.Equal(t, 78, job.NoRestartExit)
	assert.Equal(t, CopyPath(DefaultFolder()), job.Exe)
}
