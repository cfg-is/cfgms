// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package service provides OS service management for the cfgms-steward binary.
// It supports Linux (systemd), Windows (native service API), and macOS (launchd).
//
// Platform-specific implementations are separated by build tags:
//   - manager_linux.go (//go:build linux)
//   - manager_windows.go (//go:build windows)
//   - manager_darwin.go (//go:build darwin)
//   - manager_stub.go (//go:build !linux && !windows && !darwin)
package service

import (
	"errors"
	"strings"
)

// ServiceStatus describes the current observed state of the steward OS service.
type ServiceStatus struct {
	// Installed is true if the service has been registered with the OS.
	Installed bool
	// Running is true if the service is currently active/running.
	Running bool
	// ServiceName is the OS-level service identifier.
	ServiceName string
	// InstallPath is the path where the binary is installed.
	InstallPath string
	// ControllerURL is the --controller-url in the definition of the installed
	// service. It is empty when the definition has none, when no service is
	// installed, and when ControllerURLErr is set.
	ControllerURL string

	// The errors below say that a value could not be read, so the field they
	// belong to is unknown and not false or empty. A refusal for missing rights
	// matches fs.ErrPermission. None of them carries the text of the definition.

	// InstalledErr: it is not known whether the service is installed.
	// ControllerURLErr is then set too.
	InstalledErr error
	// RunningErr: it is not known whether the service runs.
	RunningErr error
	// ControllerURLErr: the definition of the service could not be read, or not
	// in full.
	ControllerURLErr error
}

// errDefinitionForm means that the service definition does not pass the steward
// its arguments the way Install writes them, so they cannot be read from it.
var errDefinitionForm = errors.New("the service definition is not in the form that install writes")

// controllerURLFlag is the steward flag that Install puts in the service
// definition for an address given at install.
const controllerURLFlag = "--controller-url"

// controllerURLFromChildArgs returns the --controller-url in a --child-args
// value, or "" when it has none. The launcher splits the value on whitespace, and
// the last of several flags wins in the steward.
func controllerURLFromChildArgs(childArgs string) string {
	url := ""
	fields := strings.Fields(childArgs)
	for i, field := range fields {
		if value, ok := strings.CutPrefix(field, controllerURLFlag+"="); ok {
			url = value
		} else if field == controllerURLFlag && i+1 < len(fields) {
			url = fields[i+1]
		}
	}
	return url
}

// Manager manages the steward OS service lifecycle.
// Each platform provides its own implementation via the newManager factory.
type Manager interface {
	// Install copies the binary to the platform-standard location, writes the
	// registration token to the root/Administrators-only token file, and
	// registers the OS service to start automatically with --regtoken-file
	// pointing at that file. The token itself never appears in the service
	// definition.
	// Install is idempotent: if the service already exists it is stopped, the
	// binary replaced, and the service restarted.
	// Requires elevated privileges (root on Linux/macOS, Administrator on Windows).
	//
	// When controllerURL is non-empty, it is embedded in the service definition
	// (ExecStart/launchd args/CreateService args) as --controller-url so the
	// steward connects to the specified URL on startup (ADR-013 §3, Issue #1517).
	//
	// When caCertPEM is non-empty, Install writes the CA cert to the platform-standard
	// path before registering the service. When expectedFingerprint is also non-empty,
	// the cert's SHA-256 fingerprint is verified first and Install returns an error
	// without writing the cert or registering the service if it does not match.
	Install(token, controllerURL, caCertPEM, expectedFingerprint string) error

	// Uninstall stops and removes the OS service definition.
	// If purge is true the installed binary is also deleted.
	// Requires elevated privileges.
	Uninstall(purge bool) error

	// Stop stops the running OS service without removing or disabling its
	// definition, so the service stays enabled for the next boot. It returns
	// only once the service has stopped; a service supervisor does not restart
	// a service stopped through the service manager. Stopping a service that is
	// installed but not running succeeds. Requires elevated privileges.
	Stop() error

	// Start starts the installed service. Starting a service that already runs
	// succeeds. Requires elevated privileges.
	Start() error

	// RegistrationTokenConfigured reports whether the registration token file
	// exists and is non-empty. It never returns the token, and it does not read
	// the service definition, which carries only the file path.
	RegistrationTokenConfigured() (bool, error)

	// Status returns the current state of the OS service and the controller
	// address in its definition. It runs without elevated privileges; a value that
	// needs them is reported as an error field of ServiceStatus.
	Status() (*ServiceStatus, error)

	// IsElevated returns true if the current process has the privileges
	// required to install or uninstall the service.
	IsElevated() bool
}

// New returns the platform-specific Manager for the current OS.
// binaryPath should be the path returned by os.Executable().
func New(binaryPath string) Manager {
	return newManager(binaryPath)
}
