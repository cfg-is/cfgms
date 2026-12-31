// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/cfgis/cfgms/cmd/steward/service"
	"github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/features/steward/removal"
	"github.com/cfgis/cfgms/features/steward/removaljob"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// removalReportTimeout bounds one request of a removal report.
const removalReportTimeout = 30 * time.Second

// The folder and the OS job of a removal. Tests point them at a temporary
// folder and a job that registers nothing with the OS.
var (
	removalJobFolder = removaljob.DefaultFolder()
	removalJob       = removaljob.NewJob
)

// newServiceManager is the OS service manager of the program exe. Tests give one
// that changes nothing.
var newServiceManager = func(exe string) service.Manager { return service.New(exe) }

// buildAgentRemovalCommand returns the hidden `cfgms-steward agent-removal`
// subcommand: the body of the job a steward starts for steward.remove. The OS
// runs it outside the steward service. It takes no flags and no arguments.
func buildAgentRemovalCommand() *cobra.Command {
	return &cobra.Command{
		Use:    removaljob.Subcommand,
		Short:  "Remove the agent from this device (started by the steward)",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return newRemovalRunner(logging.NewLogger(logLevelFromEnv())).Run(ctx)
		},
	}
}

// newRemovalRunner is the job with the production parts.
func newRemovalRunner(logger logging.Logger) *removaljob.Runner {
	folder := removalJobFolder
	build := func() (fullRemoval, error) { return jobFullRemoval(folder) }
	return &removaljob.Runner{
		Folder:         folder,
		Job:            removalJob(folder),
		Remove:         jobRemoval(build),
		RemoveIdentity: jobIdentityRemoval(build),
		ServiceInstalled: func() (bool, error) {
			f, err := build()
			if err != nil {
				return false, err
			}
			installed, _, err := f.serviceState()
			return installed, err
		},
		Report:          removalReport(logger),
		StewardID:       storedStewardID,
		DeleteAtRestart: removal.DeleteAtRestart(),
		Log:             logger,
	}
}

// jobFullRemoval is the removal the job of folder runs: the one of
// `uninstall --purge --all`, without the job's own files.
func jobFullRemoval(folder string) (fullRemoval, error) {
	certStoreDir, err := removaljob.IdentityFolder(folder)
	if err != nil {
		return fullRemoval{}, err
	}
	exe, err := os.Executable()
	if err != nil {
		return fullRemoval{}, fmt.Errorf("failed to determine executable path: %w", err)
	}
	return newFullRemoval(service.New(exe), withStewardHome(removalInput(), certStoreDir)), nil
}

// jobRemoval is removaljob.Runner.Remove over the removal build gives.
func jobRemoval(build func() (fullRemoval, error)) func(func(), func([]string, error) error) ([]string, error) {
	return func(uninstalled func(), hook func([]string, error) error) ([]string, error) {
		f, err := build()
		if err != nil {
			return nil, err
		}
		f.uninstalled = uninstalled
		err = f.run(func(failed error) error { return hook(f.engine.Notes(), failed) })
		if err != nil {
			err = startIfStopped(f, err)
		}
		return f.engine.Notes(), err
	}
}

// startIfStopped starts an installed service that does not run after the job's
// removal failed with cause. The job stopped it, in this run or in one before,
// so it does not matter whether it ran when this run began.
func startIfStopped(f fullRemoval, cause error) error {
	s, err := f.status()
	if err != nil || s.InstalledErr != nil || !s.Installed || s.Running {
		return cause
	}
	return f.restart(true, cause)
}

// jobIdentityRemoval is removaljob.Runner.RemoveIdentity over the removal
// build gives.
func jobIdentityRemoval(build func() (fullRemoval, error)) func() error {
	return func() error {
		f, err := build()
		if err != nil {
			return err
		}
		return f.engine.Run(removal.StageIdentity)
	}
}

// storedStewardID is the steward ID of the identity stored in certStoreDir, ""
// when none is stored.
func storedStewardID(certStoreDir string) (string, error) {
	id, err := loadIdentity(certStoreDir)
	if err != nil || id == nil {
		return "", err
	}
	return id.StewardID, nil
}

// errNoStoredIdentity says that no identity is stored, so nothing can sign a
// report.
var errNoStoredIdentity = errors.New("removal report: no stored identity")

// removalReport sends a report once, over mTLS with the stored identity. A
// report without a stored identity is refused: sending it again cannot help.
func removalReport(logger logging.Logger) removaljob.ReportFunc {
	return func(ctx context.Context, m removaljob.Marker, r stewardremoval.Report) error {
		httpClient, err := removalReportClient(m.CertStoreDir, m.InstallerCA, logger)
		if errors.Is(err, errNoStoredIdentity) {
			return fmt.Errorf("%w: %w", stewardremoval.ErrRefused, err)
		}
		if err != nil {
			return err
		}
		defer httpClient.CloseIdleConnections()
		return stewardremoval.Send(ctx, httpClient, m.ControllerURL, r)
	}
}

// removalReportClient is an HTTPS client with the identity stored in
// certStoreDir. It trusts the server as the tamper alarm's link does: through
// reportOnlyAnchor, else through the CA that the installer's file and the pin of
// the identity give. installerCA is that file, "" for the one of this process.
func removalReportClient(certStoreDir, installerCA string, logger logging.Logger) (*http.Client, error) {
	id, err := loadIdentity(certStoreDir)
	if err != nil {
		return nil, fmt.Errorf("removal report: stored identity: %w", err)
	}
	if id == nil {
		return nil, errNoStoredIdentity
	}
	anchor, err := removalAnchor(id, installerCA, logger)
	if err != nil {
		return nil, fmt.Errorf("removal report: %w", err)
	}
	certMgr, err := loadReportOnlyCertManager(certStoreDir)
	if err != nil {
		return nil, fmt.Errorf("removal report: %w", err)
	}
	tlsConfig, err := certMgr.CreateOnDemandClientTLSConfig([]byte(anchor), tls.VersionTLS13)
	if err != nil {
		return nil, fmt.Errorf("removal report: %w", err)
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		Timeout:   removalReportTimeout,
	}, nil
}

// removalAnchor is the CA a removal report trusts the controller through.
func removalAnchor(id *StewardIdentity, installerCA string, logger logging.Logger) (string, error) {
	path := func() string {
		if installerCA != "" {
			return installerCA
		}
		return resolveRegistrationCACertPath(logger)
	}
	anchor, err := reportOnlyAnchorFrom(id, trustSourceFromMode(id.TrustMode), path)
	if err == nil {
		return anchor, nil
	}
	if rebuilt := reconstructPinnedCAFrom(id, path); rebuilt != "" {
		return rebuilt, nil
	}
	return "", err
}

// installerCAFile is the installer's CA file as this process resolves it, as an
// absolute path, "" when there is none.
func installerCAFile(logger logging.Logger) string {
	path := resolveRegistrationCACertPath(logger)
	if path == "" {
		return ""
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return ""
	}
	return abs
}

// canReportRemoval builds the client that the job reports with.
func canReportRemoval(certStoreDir, installerCA string, logger logging.Logger) error {
	httpClient, err := removalReportClient(certStoreDir, installerCA, logger)
	if err != nil {
		return fmt.Errorf("the removal could not be reported: %w", err)
	}
	httpClient.CloseIdleConnections()
	return nil
}

// newAgentRemover is what a connected steward runs steward.remove with.
// controllerURL is the controller's HTTPS REST base and certStoreDir the
// steward's identity folder.
func newAgentRemover(controllerURL, certStoreDir string, logger logging.Logger) commands.Remover {
	exe, exeErr := runningProgram()
	svc := newServiceManager(exe)
	check := removalCheck(svc.IsElevated, svc.Status, func() error {
		return newFullRemoval(svc, withStewardHome(removalInput(), certStoreDir)).engine.Check()
	})
	installerCA := installerCAFile(logger)
	return &removaljob.Starter{
		Folder:          removalJobFolder,
		Job:             removalJob(removalJobFolder),
		Exe:             exe,
		ControllerURL:   controllerURL,
		CertStoreDir:    certStoreDir,
		InstallerCAPath: installerCA,
		StewardID:       func() (string, error) { return storedStewardID(certStoreDir) },
		Check: func() error {
			if err := errors.Join(exeErr, check()); err != nil {
				return err
			}
			return canReportRemoval(certStoreDir, installerCA, logger)
		},
		Log: logger,
	}
}

// runningProgram is the file of this process with links resolved: a steward
// that the launcher runs is below <root>/versions.
func runningProgram() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to determine executable path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return exe, nil
	}
	return resolved, nil
}

// removalCheck is why this steward cannot be removed: it lacks the rights, it
// is not installed as a service, or the removal would refuse the device.
func removalCheck(elevated func() bool, status func() (*service.ServiceStatus, error), footprint func() error) func() error {
	return func() error {
		if !elevated() {
			return errors.New("the steward does not run as root or an administrator")
		}
		s, err := status()
		if err != nil {
			return fmt.Errorf("failed to query service status: %w", err)
		}
		if !s.Installed {
			return errors.New("the steward is not installed as a service on this device")
		}
		return footprint()
	}
}
