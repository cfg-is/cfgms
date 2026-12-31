// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/cmd/steward/service"
	"github.com/cfgis/cfgms/features/steward/removal"
)

// removalRun is a full removal with the real engine over a temp tree. The OS
// actions, which need root and an installed service, only note that they ran,
// as does one thing of the engine per stage.
type removalRun struct {
	dir   string
	state service.ServiceStatus
	fail  map[string]error
	calls []string
	f     fullRemoval
}

func newRemovalRun(t *testing.T) *removalRun {
	t.Helper()
	r := &removalRun{dir: t.TempDir(), state: service.ServiceStatus{Installed: true, Running: true}, fail: map[string]error{}}
	footprint := removal.Footprint{}
	things := map[removal.ThingID]removal.Thing{
		removal.ThingMSI: {Remove: func() error { return r.call("msi") }},
	}
	for stage, name := range map[removal.Stage]string{
		removal.StageData: "data", removal.StageProgram: "program", removal.StageIdentity: "identity",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(r.dir, name), nil, 0o600))
		footprint.Entries = append(footprint.Entries, removal.Entry{Base: r.dir, Rel: name, Kind: removal.KindFile, Stage: stage})
		footprint.Things = append(footprint.Things, removal.ThingRef{ID: removal.ThingID(name), Name: name + " thing", Stage: stage})
		things[removal.ThingID(name)] = removal.Thing{Remove: func() error { return r.call(name) }}
	}
	r.f = fullRemoval{
		status:        func() (*service.ServiceStatus, error) { return &r.state, r.call("status") },
		stop:          func() error { return r.call("stop") },
		start:         func() error { return r.call("start") },
		uninstall:     func() error { return r.call("uninstall") },
		stopGuard:     func() error { return r.call("guard") },
		waitForAgents: func() error { return r.call("agents") },
		engine:        &removal.Engine{Footprint: footprint, Things: things, RetryFor: -1},
	}
	return r
}

func (r *removalRun) call(name string) error {
	r.calls = append(r.calls, name)
	return r.fail[name]
}

// left lists the stage files that are still there.
func (r *removalRun) left() []string {
	var left []string
	for _, name := range []string{"data", "program", "identity"} {
		if _, err := os.Lstat(filepath.Join(r.dir, name)); err == nil {
			left = append(left, name)
		}
	}
	return left
}

var fullOrder = []string{"status", "stop", "guard", "stop", "data", "msi", "uninstall", "agents", "program", "hook", "identity"}

func TestFullRemovalOrder(t *testing.T) {
	r := newRemovalRun(t)
	hooked := []error{errors.New("not called")}

	require.NoError(t, r.f.run(func(err error) error {
		hooked = []error{err}
		assert.Equal(t, []string{"identity"}, r.left(), "the identity is still there for the report")
		return r.call("hook")
	}))

	assert.Equal(t, fullOrder, r.calls)
	assert.Equal(t, []error{nil}, hooked)
	assert.Empty(t, r.left())
}

func TestFullRemovalOfACleanDeviceDoesNotStopAnything(t *testing.T) {
	r := newRemovalRun(t)
	r.state = service.ServiceStatus{}
	require.NoError(t, r.f.run(nil))
	assert.NotContains(t, r.calls, "stop")
}

func TestFullRemovalHookKeepsTheIdentity(t *testing.T) {
	r := newRemovalRun(t)
	stop := errors.New("shutting down")

	err := r.f.run(func(error) error { return stop })

	assert.ErrorIs(t, err, stop)
	assert.Equal(t, []string{"identity"}, r.left())
}

func TestFullRemovalFailures(t *testing.T) {
	boom := errors.New("boom")
	all := []string{"data", "program", "identity"}
	cases := map[string]struct {
		calls []string
		left  []string
	}{
		"status":    {[]string{"status", "hook"}, all},
		"stop":      {[]string{"status", "stop", "start", "hook"}, all},
		"guard":     {[]string{"status", "stop", "guard", "start", "hook"}, all},
		"data":      {[]string{"status", "stop", "guard", "stop", "data", "start", "hook"}, []string{"program", "identity"}},
		"msi":       {[]string{"status", "stop", "guard", "stop", "data", "msi", "start", "hook"}, []string{"program", "identity"}},
		"uninstall": {[]string{"status", "stop", "guard", "stop", "data", "msi", "uninstall", "hook"}, []string{"program", "identity"}},
		"agents":    {[]string{"status", "stop", "guard", "stop", "data", "msi", "uninstall", "agents", "hook"}, []string{"program", "identity"}},
		"program":   {fullOrder[:len(fullOrder)-1], []string{"identity"}},
		"identity":  {fullOrder, nil},
	}
	for step, want := range cases {
		t.Run(step, func(t *testing.T) {
			r := newRemovalRun(t)
			r.fail[step] = boom
			var reported error

			err := r.f.run(func(e error) error {
				reported = e
				return r.call("hook")
			})

			assert.ErrorIs(t, err, boom)
			assert.Equal(t, want.calls, r.calls)
			assert.Equal(t, want.left, r.left())
			if step != "identity" {
				assert.ErrorIs(t, reported, boom)
			}
		})
	}
}

func TestFullRemovalRefusesALinkBeforeStoppingAnything(t *testing.T) {
	r := newRemovalRun(t)
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "keep"), nil, 0o600))
	if err := os.Symlink(outside, filepath.Join(r.dir, "link")); err != nil {
		require.Equal(t, "windows", runtime.GOOS, err)
		t.Skipf("creating a symlink needs a privilege this account lacks: %v", err)
	}
	r.f.engine.Footprint.Entries = append(r.f.engine.Footprint.Entries,
		removal.Entry{Base: r.dir, Rel: "link", Kind: removal.KindTree, Stage: removal.StageIdentity})

	err := r.f.run(nil)

	assert.ErrorContains(t, err, "is a link")
	assert.Equal(t, []string{"status"}, r.calls)
	assert.Equal(t, []string{"data", "program", "identity"}, r.left())
}

func TestFullRemovalLeavesAStoppedServiceStopped(t *testing.T) {
	r := newRemovalRun(t)
	r.state.Running = false
	r.fail["data"] = errors.New("boom")
	require.Error(t, r.f.run(nil))
	assert.Equal(t, []string{"status", "stop", "guard", "stop", "data"}, r.calls)
}

func TestFullRemovalStartsAServiceInAnUnknownStateAgain(t *testing.T) {
	r := newRemovalRun(t)
	r.state = service.ServiceStatus{Installed: true, RunningErr: errors.New("no answer")}
	r.fail["data"] = errors.New("boom")
	require.Error(t, r.f.run(nil))
	assert.Equal(t, []string{"status", "stop", "guard", "stop", "data", "start"}, r.calls)
}

func TestFullRemovalNeedsToKnowWhetherTheServiceIsInstalled(t *testing.T) {
	r := newRemovalRun(t)
	unknown := errors.New("no answer")
	r.state = service.ServiceStatus{InstalledErr: unknown, RunningErr: unknown}
	require.ErrorIs(t, r.f.run(nil), unknown)
	assert.Equal(t, []string{"status"}, r.calls)
	assert.Equal(t, []string{"data", "program", "identity"}, r.left())
}

func TestFullRemovalReportsAFailedRestart(t *testing.T) {
	r := newRemovalRun(t)
	data, start := errors.New("data"), errors.New("start")
	r.fail["data"], r.fail["start"] = data, start
	err := r.f.run(nil)
	assert.ErrorIs(t, err, data)
	assert.ErrorIs(t, err, start)
}

func TestWaitForNoAgent(t *testing.T) {
	calls := 0
	ending := func() ([]int32, error) {
		calls++
		if calls < 3 {
			return []int32{7}, nil
		}
		return nil, nil
	}
	require.NoError(t, waitForNoAgent(ending, time.Minute, time.Millisecond))
	assert.Equal(t, 3, calls)

	staying := func() ([]int32, error) { return []int32{41, 42}, nil }
	//timing:justified -- the processes never end, so the limit only ends the test
	err := waitForNoAgent(staying, 10*time.Millisecond, time.Millisecond)
	assert.ErrorContains(t, err, "PID [41 42]")

	boom := errors.New("boom")
	assert.ErrorIs(t, waitForNoAgent(func() ([]int32, error) { return nil, boom }, time.Minute, time.Millisecond), boom)
}

func TestRefuseToRunFromTheInstallFolder(t *testing.T) {
	install, job := `C:\Program Files\CFGMS`, `C:\Program Files\CFGMS-Removal`
	err := refuseInstalledExe(install+`\cfgms-steward.exe`, install, job)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "run a copy from another folder")
	err = refuseInstalledExe(job+`\cfgms-steward.exe`, install, job)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "use another copy")
	assert.NoError(t, refuseInstalledExe(`C:\Temp\cfgms-steward.exe`, install, job))
	// Elsewhere a running program can be deleted.
	assert.NoError(t, refuseInstalledExe("/opt/cfgms-removal/cfgms-steward", "", "/opt/cfgms-removal"))
}

func TestAllNeedsPurge(t *testing.T) {
	assert.ErrorContains(t, runUninstall(false, true), "--all requires --purge")
}

func TestUninstallHelpDescribesAll(t *testing.T) {
	cmd := buildUninstallCommand()
	require.NotNil(t, cmd.Flags().Lookup("all"))
	assert.Contains(t, cmd.Long, "enroll")
}
