// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/cmd/steward/service"
	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/features/steward/removal"
	"github.com/cfgis/cfgms/features/steward/removaljob"
)

// How long a stopped steward may take to end.
const (
	agentWait  = 30 * time.Second
	agentEvery = 500 * time.Millisecond
)

// fullRemoval is `uninstall --purge --all`. The OS actions are fields because
// they need privileges and a real installed service.
type fullRemoval struct {
	status func() (*service.ServiceStatus, error)
	stop   func() error
	start  func() error
	// uninstall removes the service without purging: the engine removes the
	// binaries and the token.
	uninstall     func() error
	stopGuard     func() error
	waitForAgents func() error
	// withdrawJob removes what a removal job left, and refuses while one runs.
	// The job's own removal has none.
	withdrawJob func() error
	// uninstalled is called each time the removal learns that the service is
	// gone. Only the removal job has it.
	uninstalled func()
	engine      *removal.Engine
}

// run removes the steward from the device. hook, when not nil, is called once
// with the outcome so far while the identity is still on the device; the
// identity is removed only when everything before it succeeded and hook then
// returns nil. After a failure the returned error is that failure, whatever
// hook returns.
func (f fullRemoval) run(hook func(error) error) error {
	err := f.removeProgram()
	var held error
	if hook != nil {
		held = hook(err)
	}
	if err != nil {
		return err
	}
	if held != nil {
		return held
	}
	return f.engine.Run(removal.StageIdentity)
}

func (f fullRemoval) removeProgram() error {
	installed, wasRunning, err := f.serviceState()
	if err != nil {
		return err
	}
	if !installed {
		f.noteUninstalled()
	}
	// Before anything is stopped: what the engine refuses changes nothing.
	if err := f.engine.Check(); err != nil {
		return err
	}
	if f.withdrawJob != nil {
		if err := f.withdrawJob(); err != nil {
			return fmt.Errorf("failed to remove the removal job: %w", err)
		}
	}
	err = f.beforePurge(installed)
	// The installer's custom action, part of beforePurge, deletes the service.
	f.lookForUninstalled()
	if err != nil {
		return f.restart(wasRunning, err)
	}
	if err := f.uninstall(); err != nil {
		return err
	}
	f.noteUninstalled()
	if err := f.waitForAgents(); err != nil {
		return err
	}
	return f.engine.Run(removal.StageProgram)
}

func (f fullRemoval) noteUninstalled() {
	if f.uninstalled != nil {
		f.uninstalled()
	}
}

// lookForUninstalled notes a service that is not there any more, for a caller
// that wants to know.
func (f fullRemoval) lookForUninstalled() {
	if f.uninstalled == nil {
		return
	}
	if installed, _, err := f.serviceState(); err == nil && !installed {
		f.uninstalled()
	}
}

// serviceState reports whether the service is installed and whether it runs. An
// installed service whose state cannot be read counts as running, so that a
// removal that stops half way does not leave the device without its agent.
func (f fullRemoval) serviceState() (installed, running bool, err error) {
	status, err := f.status()
	if err != nil {
		return false, false, fmt.Errorf("failed to query service status: %w", err)
	}
	if status.InstalledErr != nil {
		return false, false, fmt.Errorf("failed to find out whether the service is installed: %w", status.InstalledErr)
	}
	return status.Installed, status.Installed && (status.Running || status.RunningErr != nil), nil
}

// beforePurge is every step before the service is removed. After a failure of
// one of them a service that ran is started again, which fails when an MSI whose
// custom action ran has deleted it already.
func (f fullRemoval) beforePurge(installed bool) error {
	if installed {
		if err := f.stop(); err != nil {
			return fmt.Errorf("failed to stop the service: %w", err)
		}
	}
	if err := f.stopGuard(); err != nil {
		return fmt.Errorf("failed to stop the launcher guard: %w", err)
	}
	// A guard that was ending may have started the service again.
	if installed {
		if err := f.stop(); err != nil {
			return fmt.Errorf("failed to stop the service: %w", err)
		}
	}
	if err := f.engine.Run(removal.StageData); err != nil {
		return err
	}
	// Before the service is removed: the installer's custom action runs the installed steward.
	return f.engine.RemoveMSI()
}

func (f fullRemoval) restart(wasRunning bool, cause error) error {
	if !wasRunning {
		return cause
	}
	if err := f.start(); err != nil {
		return errors.Join(cause, fmt.Errorf("failed to start the service again: %w", err))
	}
	return cause
}

// waitForNoAgent polls find until it lists no process, for at most limit.
func waitForNoAgent(find func() ([]int32, error), limit, every time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		pids, err := find()
		if err != nil {
			return err
		}
		if len(pids) == 0 {
			return nil
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("a steward is still running (PID %v): end it, then run again", pids)
		}
		time.Sleep(every)
	}
}

// refuseInstalledExe refuses an exe that lies in installDir or in the removal
// job's folder jobDir (Windows only, where a running exe cannot be deleted);
// installDir is empty elsewhere.
func refuseInstalledExe(exe, installDir, jobDir string) error {
	switch {
	case installDir == "":
		return nil
	case removal.Inside(exe, installDir):
		return fmt.Errorf("cannot remove everything while running from %s: run a copy from another folder", installDir)
	case removal.Inside(exe, jobDir):
		return fmt.Errorf("cannot remove everything while running the removal job's copy in %s: use another copy of the program", jobDir)
	}
	return nil
}

// removalInput is the input of the footprint of this device. Tests put it below
// a temporary folder.
var removalInput = func() removal.Input {
	in := removal.DefaultInput()
	in.ControllerInstalled = removal.ControllerInstalled(in)
	return in
}

// withStewardHome adds, on macOS, the home under which the identity folder
// certStoreDir lies: the service that wrote it and the process that removes it
// need not have the same HOME.
func withStewardHome(in removal.Input, certStoreDir string) removal.Input {
	home, ok := strings.CutSuffix(filepath.ToSlash(certStoreDir), "/Library/Application Support/cfgms/steward/certs")
	if in.GOOS == "darwin" && ok && home != "" && !slices.Contains(in.MacHomes, home) {
		in.MacHomes = append(in.MacHomes, home)
	}
	return in
}

// newFullRemoval is the removal of the footprint of in with the production
// parts, for `uninstall --purge --all` and for the removal job.
func newFullRemoval(svc service.Manager, in removal.Input) fullRemoval {
	footprint := removal.Compute(in)
	return fullRemoval{
		status:    svc.Status,
		stop:      svc.Stop,
		start:     svc.Start,
		uninstall: func() error { return svc.Uninstall(false) },
		stopGuard: launcherupdate.StopGuard,
		waitForAgents: func() error {
			return waitForNoAgent(removal.RunningAgents, agentWait, agentEvery)
		},
		engine: &removal.Engine{
			Footprint:       footprint,
			Things:          removal.SystemThings(footprint),
			DeleteAtRestart: removal.DeleteAtRestart(),
		},
	}
}

// withdrawRemovalJob removes the registration and the folder of a removal job,
// and refuses while one runs.
func withdrawRemovalJob() error {
	starter := &removaljob.Starter{Folder: removalJobFolder, Job: removalJob(removalJobFolder)}
	return starter.Withdraw(context.Background())
}

// byHandRemoval is the removal of `uninstall --purge --all`: it also removes
// what a removal job left, and refuses while one runs.
func byHandRemoval(svc service.Manager) (fullRemoval, removal.Input) {
	in := removalInput()
	in.RemovalJob = true
	f := newFullRemoval(svc, in)
	f.withdrawJob = withdrawRemovalJob
	return f, in
}

// runFullRemoval removes everything from this device with the production parts.
func runFullRemoval(exe string, svc service.Manager) error {
	f, in := byHandRemoval(svc)

	// Resolves short (8.3) names and symbolic links, so that the check sees the real path.
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		resolved = exe
	}
	if err := refuseInstalledExe(resolved, f.engine.Footprint.InstallDir, removalJobFolder); err != nil {
		return err
	}

	if in.ControllerInstalled {
		fmt.Println("A controller is installed on this host: only the steward's own files are removed.")
	}
	err = f.run(nil)
	if err == nil {
		fmt.Println("CFGMS Steward removed from this device. The device must enroll again to be managed.")
	}
	for _, note := range f.engine.Notes() {
		fmt.Println("Left on the device: " + note)
	}
	return err
}
