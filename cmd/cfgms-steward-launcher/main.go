// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// cfgms-steward-launcher is the OS service entry point for the CFGMS
// steward. It supervises the actual steward binary (kept in a versioned
// subdirectory) and auto-rolls-back to the previous version when a new
// one fails its startup window.
//
// # Subcommands
//
//	cfgms-steward-launcher run              Supervise the current version (the default; what the OS service manager invokes).
//	cfgms-steward-launcher swap <ver> <exe> Stage <exe> as version <ver> and make it current. Used by the operator (or by `cfg steward upgrade`) to push a new binary.
//	cfgms-steward-launcher rollback         Restore the previous-recorded version as current.
//	cfgms-steward-launcher status           Print the current and previous version names.
//
// The connected-steward upgrade path verifies the publisher signature before
// invoking swap. The privileged launcher independently rejects semantic-version
// downgrades unless an operator explicitly supplies --allow-downgrade; manual
// callers remain responsible for authenticating the staged binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	"github.com/cfgis/cfgms/features/steward/logoutbox"
)

func main() {
	// On Windows, the SCM invokes us with no console and expects the
	// process to RegisterServiceCtrlHandler + report SERVICE_RUNNING.
	// tryRunAsService detects that environment and dispatches into the
	// svc.Run loop; on non-Windows or when invoked interactively it's a
	// no-op and we fall through to the regular CLI handling.
	if tryRunAsService() {
		return
	}
	if len(os.Args) < 2 {
		// Default behaviour: supervise. The OS service manager invokes
		// the launcher without args.
		os.Exit(runRun([]string{}))
	}
	switch os.Args[1] {
	case "run":
		os.Exit(runRun(os.Args[2:]))
	case "swap":
		os.Exit(runSwap(os.Args[2:]))
	case "rollback":
		os.Exit(runRollback(os.Args[2:]))
	case "status":
		os.Exit(runStatus(os.Args[2:]))
	case "-h", "--help", "help":
		printUsage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "launcher: unknown subcommand %q\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage: cfgms-steward-launcher [run|swap|rollback|status] [flags]\n")
	fmt.Fprintf(os.Stderr, "Run with --help on each subcommand for details.\n")
}

// runRun is the interactive entry point (`cfgms-steward-launcher run`).
// It parses the `run` flag set, then delegates to runSuperviseWithCtx
// after wiring up signal handling on os.Interrupt / SIGTERM.
func runRun(args []string) int {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()
	return runSuperviseWithCtx(ctx, args)
}

// runSuperviseWithCtx parses the `run` flag set and starts the
// supervision loop. Shared by the interactive runRun() entry point and
// the Windows-service Execute() handler (which cancels ctx on SCM
// Stop / Shutdown instead of via signal).
func runSuperviseWithCtx(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	root := fs.String("root", defaultRoot(), "Install root holding current.txt + versions/")
	startupWindow := fs.Duration("startup-window", launcherupdate.DefaultStartupWindow, "How long a child must run to be considered healthy")
	maxRollbacks := fs.Int("max-rollbacks", 1, "Cap on auto-rollback attempts per Supervise call")
	childArgs := fs.String("child-args", "", "Space-separated args forwarded to the supervised steward (e.g. \"--regtoken-file <path>\")")
	certStoreDir := fs.String("cert-store-dir", defaultCertStoreDir(), "Directory where upgrade flag files are written for the steward to pick up on reconnect")
	maxVersions := fs.Int("max-versions", 3, "Maximum number of old version directories to retain past the quarantine window (0 = unlimited)")
	maxBytes := fs.Int64("max-bytes", 500*1024*1024, "Maximum total bytes for retained version directories past the quarantine window (0 = unlimited)")
	quarantineWindow := fs.Duration("quarantine-window", time.Hour, "Minimum time a previous version directory is kept available for rollback")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "launcher run: %v\n", err)
		return 2
	}

	sup := &Supervisor{
		Layout:            Layout{Root: *root, StewardBinaryName: defaultStewardBinaryName()},
		StartupWindow:     *startupWindow,
		MaxRollbackCycles: *maxRollbacks,
		Stdout:            os.Stdout,
		Stderr:            os.Stderr,
		ExtraArgs:         strings.Fields(*childArgs),
		CertStoreDir:      *certStoreDir,
		RetentionPolicy: RetentionPolicy{
			QuarantineWindow: *quarantineWindow,
			MaxVersions:      *maxVersions,
			MaxBytes:         *maxBytes,
		},
	}

	log, err := logoutbox.OpenWriter(sup.Layout.LogDir(), launcherLogLimits)
	if err != nil {
		fmt.Fprintf(os.Stderr, "launcher: the launcher's log is not kept for the controller: %v\n", err)
	} else {
		sup.Log = log
		defer func() { _ = log.Close() }()
	}

	if err := sup.Supervise(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "launcher run: %v\n", err)
		return 1
	}
	return 0
}

func runSwap(args []string) int {
	fs := flag.NewFlagSet("swap", flag.ExitOnError)
	root := fs.String("root", defaultRoot(), "Install root holding current.txt + versions/")
	allowDowngrade := fs.Bool("allow-downgrade", false, "Permit an explicit rollback to an older semantic version")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "launcher swap: %v\n", err)
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintf(os.Stderr, "launcher swap: usage: cfgms-steward-launcher swap <version> <source-exe>\n")
		return 2
	}

	layout := Layout{Root: *root, StewardBinaryName: defaultStewardBinaryName()}
	version := fs.Arg(0)
	sourceExe := fs.Arg(1)

	dst, err := layout.StageBinaryWithOptions(version, sourceExe, StageOptions{
		AllowDowngrade: *allowDowngrade,
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "launcher swap: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(os.Stdout, "launcher: staged %q as version %q at %q\n", sourceExe, version, dst)
	_, _ = fmt.Fprintf(os.Stdout, "launcher: next steward restart will exec the new version\n")
	return 0
}

func runRollback(args []string) int {
	fs := flag.NewFlagSet("rollback", flag.ExitOnError)
	root := fs.String("root", defaultRoot(), "Install root holding current.txt + versions/")
	if err := fs.Parse(args); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "launcher rollback: %v\n", err)
		return 2
	}

	layout := Layout{Root: *root, StewardBinaryName: defaultStewardBinaryName()}
	newCurrent, err := layout.Rollback()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "launcher rollback: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(os.Stdout, "launcher: rolled back; new active version is %q\n", newCurrent)
	_, _ = fmt.Fprintf(os.Stdout, "launcher: next steward restart will exec the rolled-back version\n")
	return 0
}

func runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	root := fs.String("root", defaultRoot(), "Install root holding current.txt + versions/")
	if err := fs.Parse(args); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "launcher status: %v\n", err)
		return 2
	}

	layout := Layout{Root: *root, StewardBinaryName: defaultStewardBinaryName()}
	ps, stateErr := layout.loadState()
	if stateErr != nil {
		_, _ = fmt.Fprintf(os.Stderr, "launcher status: read state: %v\n", stateErr)
		return 1
	}
	current := ps.Current
	previous := ps.Previous
	if current == "" {
		current = "<none>"
	}
	if previous == "" {
		previous = "<none>"
	}
	_, _ = fmt.Fprintf(os.Stdout, "Root:                %s\n", *root)
	_, _ = fmt.Fprintf(os.Stdout, "Current:             %s\n", current)
	_, _ = fmt.Fprintf(os.Stdout, "Previous:            %s\n", previous)
	_, _ = fmt.Fprintf(os.Stdout, "ConsecutiveFailures: %d\n", ps.ConsecutiveFailures)
	return 0
}

// defaultRoot returns the OS-conventional install root for the steward.
// Operators can override with --root on any subcommand for testing.
func defaultRoot() string {
	switch runtime.GOOS {
	case "windows":
		programFiles := os.Getenv("ProgramFiles")
		if programFiles == "" {
			programFiles = `C:\Program Files`
		}
		return filepath.Join(programFiles, "CFGMS")
	default:
		return "/opt/cfgms"
	}
}

// defaultStewardBinaryName returns the OS-conventional name of the steward
// binary inside each versions/<name>/ directory.
func defaultStewardBinaryName() string {
	if runtime.GOOS == "windows" {
		return "cfgms-steward.exe"
	}
	return "cfgms-steward"
}

// defaultCertStoreDir returns the platform-specific stable directory for the
// steward's on-demand client certificate store. Mirrors defaultCertStoreDir()
// in cmd/steward/main.go so the launcher writes upgrade flag files to the same
// path the steward process reads them from.
func defaultCertStoreDir() string {
	switch runtime.GOOS {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "cfgms", "steward", "certs")
	case "darwin":
		home, _ := os.UserHomeDir()
		if home == "" {
			home = "/tmp"
		}
		return filepath.Join(home, "Library", "Application Support", "cfgms", "steward", "certs")
	default:
		return "/var/lib/cfgms/steward/certs"
	}
}
