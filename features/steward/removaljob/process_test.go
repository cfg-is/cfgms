// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A job that is killed in the middle of the removal is started again, as the OS
// does at boot, and finishes it with one report in all.
func TestAKilledJobFinishesTheRemovalWhenItRunsAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		mode    string
		state   string
		reports int
	}{
		"before the identity is all that is left": {modeBlockBefore, StateAccepted, 0},
		"after the report":                        {modeBlockAfter, StateFinished, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStarter(t, testBinary(t))
			job := f.runsProcess(t, tc.mode)
			release, _, err := f.s.Start(context.Background(), executionID)
			require.NoError(t, err)
			release()
			require.Eventually(t, func() bool { return exists(filepath.Join(f.state, "blocked")) },
				longWait, 20*time.Millisecond)

			job().kill()

			assert.FileExists(t, filepath.Join(f.state, "identity"))
			assert.FileExists(t, f.job.registration())
			assert.Len(t, reports(t, f.state), tc.reports)
			m, err := loadMarker(f.folder)
			require.NoError(t, err)
			assert.Equal(t, tc.state, m.State)
			assert.Equal(t, 1, m.Attempts)

			startProcess(t, f.state, f.folder, modeRun).wait(t)

			assert.Equal(t, []string{"ok"}, lines(t, filepath.Join(f.state, "result")))
			assert.NoFileExists(t, filepath.Join(f.state, "identity"))
			assert.NoFileExists(t, f.job.registration())
			assertCleaned(t, f.folder)
			assert.Len(t, reports(t, f.state), 1)
		})
	}
}
