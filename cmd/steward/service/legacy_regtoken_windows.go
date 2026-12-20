// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package service

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/cfgis/cfgms/features/steward/legacytoken"
)

// RemoveLegacyRegistrationToken replaces the registration token value in the
// SCM binary path of a floor-installed (v0.10.5) steward service with
// LegacyTokenPlaceholder, keeping the --regtoken flag. The service is not
// restarted: the running launcher keeps the arguments it was started with
// until its next start. A binary path without a legacy pair, or already
// holding the placeholder, is not written. The token value is never logged,
// returned or written anywhere else.
func RemoveLegacyRegistrationToken() (LegacyTokenOutcome, error) {
	return removeLegacyTokenFromService(windowsServiceName)
}

// removeLegacyTokenFromService is RemoveLegacyRegistrationToken for the named
// service, so tests can run it against a throwaway service.
func removeLegacyTokenFromService(name string) (LegacyTokenOutcome, error) {
	scm, err := mgr.Connect()
	if err != nil {
		return "", fmt.Errorf("connect to the service control manager: %w", err)
	}
	defer func() { _ = scm.Disconnect() }()

	s, err := scm.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return LegacyTokenNoDefinition, nil
	}
	if err != nil {
		return "", fmt.Errorf("open service %s: %w", name, err)
	}
	defer func() { _ = s.Close() }()

	cfg, err := s.Config()
	if err != nil {
		return "", fmt.Errorf("read service %s configuration: %w", name, err)
	}
	binaryPath, outcome := rewriteServiceCommandLineLegacyToken(cfg.BinaryPathName)
	if outcome != LegacyTokenRemoved {
		return outcome, nil
	}
	cfg.BinaryPathName = binaryPath
	if err := s.UpdateConfig(cfg); err != nil {
		return updateConfigFailure(s, name, binaryPath, err)
	}
	return LegacyTokenRemoved, nil
}

// rewriteServiceCommandLineLegacyToken rewrites an SCM binary path: the
// launcher executable followed by its arguments. A binary path that does not
// split into a command line is unrecognized.
func rewriteServiceCommandLineLegacyToken(binaryPath string) (string, LegacyTokenOutcome) {
	argv, err := windows.DecomposeCommandLine(binaryPath)
	if err != nil || len(argv) == 0 {
		return binaryPath, LegacyTokenUnrecognized
	}
	args, outcome := legacytoken.RewriteLauncherArgv(argv[1:])
	if outcome != LegacyTokenRemoved {
		return binaryPath, outcome
	}
	return windows.ComposeCommandLine(append([]string{argv[0]}, args...)), outcome
}

// updateConfigFailure reports a failed UpdateConfig. UpdateConfig changes the
// binary path first and the description, SID type and delayed start after it,
// so the binary path is read back to tell a partial update from a failed one.
func updateConfigFailure(s *mgr.Service, name, wantBinaryPath string, updateErr error) (LegacyTokenOutcome, error) {
	after, readErr := s.Config()
	if readErr == nil && after.BinaryPathName == wantBinaryPath {
		return LegacyTokenRemoved, fmt.Errorf("token removed from service %s binary path, but the rest of its configuration was not updated: %w", name, updateErr)
	}
	return "", fmt.Errorf("update service %s configuration (token not removed): %w", name, updateErr)
}
