// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

// Windows Service Control Manager integration.
//
// When the SCM invokes the launcher with no console (the StartService
// path), the binary must call svc.Run with a Handler that reports
// SERVICE_RUNNING within ~30s and responds to control codes (Stop,
// Shutdown, Interrogate). Without this the SCM kills the process with
// "Error 1053: the service did not respond in a timely fashion."
//
// tryRunAsService detects the SCM-invoked context via
// svc.IsWindowsService(). When it returns true we never come back —
// the function calls os.Exit after svc.Run completes (success or
// failure). When it returns false (interactive invocation, e.g. an
// operator running `cfgms-steward-launcher status`) main() proceeds
// with normal CLI handling.

package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/windows/svc"
)

// scmServiceName is the name the SCM started this process as: the first
// argument of ServiceMain, which windowsServiceHandler.Execute records. It is
// unset in a process the SCM did not start as a service.
var scmServiceName atomic.Pointer[string]

// recordSCMServiceName stores args[0], the service name, when there is one.
func recordSCMServiceName(args []string) {
	if len(args) > 0 {
		name := args[0]
		scmServiceName.Store(&name)
	}
}

// runningAsService reports whether the SCM started this process as the
// service name (service names ignore case).
func runningAsService(name string) bool { return sameServiceName(scmServiceName.Load(), name) }

// sameServiceName reports whether got names the service name.
func sameServiceName(got *string, name string) bool {
	return got != nil && strings.EqualFold(*got, name)
}

// tryRunAsService returns true after handing control to svc.Run; the
// caller should treat that as "process is done." Returns false if
// we're NOT running under the SCM (interactive console invocation) so
// the caller falls through to the regular CLI dispatch.
func tryRunAsService() bool {
	isService, err := svc.IsWindowsService()
	if err != nil {
		// Defensive: log to stderr (which the console branch will
		// honour) and fall through to interactive.
		fmt.Fprintf(os.Stderr, "launcher: svc.IsWindowsService failed: %v\n", err)
		return false
	}
	if !isService {
		return false
	}
	// We're under the SCM. Hand off to svc.Run, which blocks until the
	// service stops. Any error from Run propagates to the OS as a
	// non-zero process exit.
	if err := svc.Run("cfgms-steward-launcher", &windowsServiceHandler{args: os.Args[1:]}); err != nil {
		fmt.Fprintf(os.Stderr, "launcher: svc.Run failed: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
	return true // unreachable, but the signature needs a return
}

// windowsServiceHandler bridges the SCM control protocol to the
// launcher's regular Supervise loop.
//
// On Start: report StartPending, kick off runSuperviseWithCtx in a
// goroutine, then report Running.
// On Stop/Shutdown: cancel the context, wait for Supervise to return,
// report Stopped.
// On Interrogate: echo back the last known status.
// On supervise-exit-on-its-own: report Stopped with the launcher's
// return code as the service-specific exit code.
type windowsServiceHandler struct {
	// args is os.Args[1:] from the original launcher invocation —
	// typically ["run", "--child-args", "..."]. The handler strips a
	// leading "run" if present, since runSuperviseWithCtx parses the
	// `run` flag set directly.
	args []string
}

func (h *windowsServiceHandler) Execute(args []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	// args[0] is the name the SCM started this service as; the service
	// registration self-repair acts only for CFGMSSteward.
	recordSCMServiceName(args)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Filter the leading subcommand token if present so the supervise
	// helper sees only its own flags.
	superviseArgs := h.args
	if len(superviseArgs) > 0 && superviseArgs[0] == "run" {
		superviseArgs = superviseArgs[1:]
	}

	done := make(chan int, 1)
	go func() {
		done <- runSuperviseWithCtx(ctx, superviseArgs)
	}()

	const accepts = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.Running, Accepts: accepts}

	for {
		select {
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				status <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				// Wait for the supervise goroutine to finish so the SCM
				// knows we've fully released resources. Bounded by the
				// SCM's own stop timeout (usually 30s).
				code := <-done
				status <- svc.Status{State: svc.Stopped}
				return false, uint32(code)
			}
		case code := <-done:
			// Supervise exited on its own. It only returns on cancellation, so
			// this is a safety net for an unexpected exit (e.g. rejected
			// arguments or layout open failure). A non-zero code is reported as a
			// service-specific exit so Win32_Service.ExitCode is non-zero and
			// the SCM applies its configured recovery actions (RESTART).
			// A zero code (unexpected clean supervise exit) is reported as a
			// clean stop — no recovery needed.
			cancel()
			status <- svc.Status{State: svc.Stopped}
			if code != 0 {
				return true, uint32(code)
			}
			return false, 0
		}
	}
}
