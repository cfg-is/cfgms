// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// install puts a steward service back on the device.
func (r *run) install(t *testing.T) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(r.state, "program"), nil, 0o600))
}

func TestAnInstallationDuringTheFinishedReportKeepsItsIdentity(t *testing.T) {
	r := newRun(t)
	record := fileReport(r.state)
	r.runner.Report = func(ctx context.Context, m Marker, rep stewardremoval.Report) error {
		r.install(t)
		return record(ctx, m, rep)
	}

	require.NoError(t, r.runner.Run(context.Background()))

	assert.True(t, r.has("program"))
	assert.True(t, r.has("identity"), "the new installation has the same steward ID")
	require.Len(t, reports(t, r.state), 1)
	r.assertDone(t)
}

func TestAnInstallationBeforeAnIdentityRetryKeepsItsIdentity(t *testing.T) {
	r := resumedFinished(t)
	tries := 0
	r.runner.RemoveIdentity = func() error {
		if tries++; tries == 1 {
			r.install(t)
			return errors.New("in use")
		}
		return identityRemoval(r.state)()
	}

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, 1, tries)
	assert.True(t, r.has("identity"))
	r.assertDone(t)
}

// A removal that was deferred because the service state could not be read has
// no record of a removed service, and the controller was told that the device
// tries again: the service that is there at the next start is the old one.
func TestADeferredRemovalRemovesTheServiceItCouldNotSee(t *testing.T) {
	r := newRun(t)
	r.setMarker(t, func(m *Marker) { m.RetryReported = true })

	require.NoError(t, r.runner.Run(context.Background()))

	assert.False(t, r.has("program"))
	assert.False(t, r.has("identity"))
	all := reports(t, r.state)
	require.Len(t, all, 1)
	assert.Equal(t, stewardremoval.OutcomeFinished, all[0].Outcome)
	r.assertDone(t)
}

func TestAtTheRunLimitAReportedRemovalIsNotReportedAgain(t *testing.T) {
	r := newRun(t)
	r.setMarker(t, func(m *Marker) { m.Attempts, m.RetryReported = maxAttempts, true })
	r.runner.ServiceInstalled = func() (bool, error) { return false, errors.New("boom") }

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Empty(t, reports(t, r.state))
	r.assertDone(t)
}

func TestANewInstallationIsReportedOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		change  func(*Marker)
		reports int
	}{
		"finished not reported": {change: func(m *Marker) { m.State = StateFinished }, reports: 1},
		"finished reported":     {change: func(m *Marker) { m.State, m.Reported = StateFinished, true }},
		"deferred not reported": {change: func(m *Marker) { m.ServiceRemoved = true }, reports: 1},
		"deferred reported":     {change: func(m *Marker) { m.ServiceRemoved, m.RetryReported = true, true }},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRun(t)
			r.setMarker(t, tc.change)

			require.NoError(t, r.runner.Run(context.Background()))

			assert.True(t, r.has("program"))
			assert.True(t, r.has("identity"))
			all := reports(t, r.state)
			require.Len(t, all, tc.reports)
			if tc.reports > 0 {
				assert.Equal(t, stewardremoval.OutcomeFailed, all[0].Outcome)
				assert.Equal(t, installedAgainReason, all[0].Reason)
			}
			r.assertDone(t)
		})
	}
}

func TestARecordOfTheRemovedServiceThatFailedIsSavedLater(t *testing.T) {
	r := newRun(t)
	path := filepath.Join(r.folder, markerName)
	r.runner.RetryRemovalEvery = time.Millisecond
	r.runner.ServiceInstalled = func() (bool, error) { return true, nil }
	r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error { return stewardremoval.ErrRefused }
	tries := 0
	r.runner.Remove = func(uninstalled func(), _ func([]string, error) error) ([]string, error) {
		if tries++; tries == 1 {
			content, err := os.ReadFile(path) // #nosec G304 -- test temp path
			require.NoError(t, err)
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Mkdir(path, 0o700))
			uninstalled()
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.WriteFile(path, content, 0o600))
		}
		return nil, errors.New("a file stays")
	}

	require.ErrorIs(t, r.runner.Run(context.Background()), ErrNoRestart)

	assert.True(t, r.marker(t).ServiceRemoved)
}

func TestAtTheRunLimitAFinishedRemovalEndsWithoutTheServiceState(t *testing.T) {
	r := resumedFinished(t)
	r.setMarker(t, func(m *Marker) { m.Attempts = maxAttempts })
	r.runner.ServiceInstalled = func() (bool, error) { return false, errors.New("boom") }

	require.NoError(t, r.runner.Run(context.Background()))

	assert.True(t, r.has("identity"))
	r.assertDone(t)
}

// systemd restarts a failed job; past the run limit it must stop.
func TestPastTheRunLimitAJobThatCannotUnregisterIsNotRestarted(t *testing.T) {
	for name, change := range map[string]func(*Marker){
		"failed":   func(m *Marker) { m.State = StateFailed },
		"finished": func(m *Marker) { m.State = StateFinished },
		"accepted": func(*Marker) {},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRun(t)
			r.setMarker(t, func(m *Marker) {
				change(m)
				m.Attempts, m.Reported, m.RetryReported = maxAttempts, false, name == "accepted"
			})
			r.job.fail["unregister"] = errors.New("boom")
			r.runner.ServiceInstalled = func() (bool, error) { return false, nil }
			r.runner.RetryFirst = time.Millisecond

			err := r.runner.Run(context.Background())

			require.ErrorContains(t, err, "remove the registration")
			assert.Equal(t, exitNoRestart, exitStatus("linux", err))
			assert.Empty(t, reports(t, r.state))
		})
	}
}

func TestTheReportAtTheRunLimitNamesTheLastFailure(t *testing.T) {
	r := newRun(t)
	tries := 0
	r.runner.Remove = goneThenBroken(r, &tries, func() bool { return true })
	r.runner.RetryRemovalEvery = time.Millisecond
	r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error { return stewardremoval.ErrRefused }
	require.ErrorIs(t, r.runner.Run(context.Background()), ErrNoRestart)
	r.setMarker(t, func(m *Marker) { m.Attempts = maxAttempts })
	r.runner.Report = fileReport(r.state)

	require.NoError(t, r.runner.Run(context.Background()))

	all := reports(t, r.state)
	require.Len(t, all, 1)
	assert.Contains(t, all[0].Reason, "a file stays")
	assert.Equal(t, []string{"a note"}, all[0].Left)
	r.assertDone(t)
}
