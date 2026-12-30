// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// legacyUnitPath is the unit file RemoveLegacyRegistrationToken rewrites.
// Tests point it at a file in a temp directory.
var legacyUnitPath = linuxSystemdUnit

// systemdReload makes systemd reread the rewritten unit file, and
// systemdNeedsReload reports whether systemd still holds an older version of
// the steward unit than the file. Tests replace both so they never query or
// reload the host's systemd.
var (
	systemdReload      = reloadSystemdUnits
	systemdNeedsReload = stewardUnitNeedsReload
)

// RemoveLegacyRegistrationToken replaces the registration token value in the
// systemd unit of a floor-installed (v0.10.5) steward with
// LegacyTokenPlaceholder, keeping the --regtoken flag. The unit is rewritten
// atomically with its mode (v0.10.5 wrote 0600) and owner kept, then systemd
// reloads its unit definitions. The service is not restarted: the running
// launcher keeps the arguments it was started with until its next start. A
// unit without a legacy pair is not written.
//
// A unit that already holds the placeholder is not written either, but a
// reload after an earlier rewrite may have failed or been interrupted, leaving
// systemd on the old ExecStart with the token: when systemd reports
// NeedDaemonReload=yes for the steward unit it is reloaded now
// (LegacyTokenReloaded). The token value is never logged, returned or written
// anywhere else.
func RemoveLegacyRegistrationToken() (LegacyTokenOutcome, error) {
	outcome, err := rewriteDefinitionFile(legacyUnitPath, rewriteSystemdUnitLegacyToken)
	if err != nil {
		return outcome, err
	}
	switch outcome {
	case LegacyTokenRemoved:
		if err := systemdReload(); err != nil {
			return LegacyTokenRemoved, fmt.Errorf("token removed from the unit file, but systemd did not reload it: %w", err)
		}
	case LegacyTokenAlreadyRemoved:
		return reloadIfStale()
	}
	return outcome, nil
}

// reloadIfStale reloads systemd when it still holds an older version of a unit
// file that already holds the placeholder.
func reloadIfStale() (LegacyTokenOutcome, error) {
	stale, err := systemdNeedsReload()
	if err != nil {
		return LegacyTokenAlreadyRemoved, fmt.Errorf("could not tell whether systemd loaded the rewritten unit: %w", err)
	}
	if !stale {
		return LegacyTokenAlreadyRemoved, nil
	}
	if err := systemdReload(); err != nil {
		return LegacyTokenAlreadyRemoved, fmt.Errorf("the unit file holds the placeholder, but systemd did not reload it: %w", err)
	}
	return LegacyTokenReloaded, nil
}

// systemctlTimeout bounds each systemctl call, so a hung systemd never keeps
// the removal (which runs beside the start) waiting. Tests shorten it.
var systemctlTimeout = 30 * time.Second

// runSystemctl runs systemctl with args under systemctlTimeout and returns its
// stdout. A failure carries the trimmed stderr; a timeout says so.
func runSystemctl(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), systemctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, systemctlPath, args...) //#nosec G204 -- fixed systemctl arguments
	// A killed systemctl may leave a child holding its output open; stop
	// waiting for it shortly after the kill.
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	name := "systemctl " + strings.Join(args, " ")
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("%s timed out after %s", name, systemctlTimeout)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// stewardUnitNeedsReload reports whether systemd reports NeedDaemonReload=yes
// for the steward unit: the unit file changed since systemd loaded it.
func stewardUnitNeedsReload() (bool, error) {
	out, err := runSystemctl("show", "--property=NeedDaemonReload", "--value", linuxServiceName)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) == "yes", nil
}

// reloadSystemdUnits runs `systemctl daemon-reload` and checks that systemd no
// longer reports the steward unit as changed on disk.
func reloadSystemdUnits() error {
	if _, err := runSystemctl("daemon-reload"); err != nil {
		return err
	}
	stale, err := stewardUnitNeedsReload()
	if err != nil {
		return err
	}
	if stale {
		return errors.New("systemd still reports NeedDaemonReload=yes for the steward unit")
	}
	return nil
}
