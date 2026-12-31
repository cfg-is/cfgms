// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"strconv"
	"strings"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration/identity"
)

const (
	serviceAccount = "cfgms"
	pkgID          = "com.cfgms.steward"
	eventSource    = "cfgms-steward"
	// msiUpgradeCode is the fixed UpgradeCode of build/windows/cfgms-steward.wxs.
	msiUpgradeCode = "{A5B3C0D1-E2F4-4A6B-8C9D-0E1F2A3B4C5D}"
	// maxSystemUID bounds the system account range; a higher UID is a person.
	maxSystemUID = 999
	// userdelNoUser is the userdel exit status for an account that does not exist.
	userdelNoUser = 6
)

// deviceKeysThing removes the device keys of dirs from the file, TPM, CNG and
// Secure Enclave backends.
func deviceKeysThing(dirs []Entry) Thing {
	return Thing{Remove: func() error {
		var errs []error
		for _, dir := range dirs {
			// A link is refused at the folder itself too: the keys behind it are not
			// the steward's to remove.
			dir.Shared = false
			if err := refused(dir); err != nil {
				errs = append(errs, err)
				continue
			}
			errs = append(errs, identity.RemoveAllStoredKeys(dir.Path()))
		}
		return errors.Join(errs...)
	}}
}

// accountThing is the service account, present only while its UID is in the
// system range: an account outside it was not made for a service, so it stays
// and a line on standard output says so.
func accountThing(name, userdel string, lookup func(string) (*user.User, error)) Thing {
	return Thing{
		Present: func() (bool, error) {
			u, err := lookup(name)
			var unknown user.UnknownUserError
			if errors.As(err, &unknown) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			uid, err := strconv.Atoi(u.Uid)
			if err != nil {
				return false, err
			}
			if uid <= 0 || uid > maxSystemUID {
				fmt.Printf("Leaving the account %s: its UID %d is not a system account's.\n", name, uid)
				return false, nil
			}
			return true, nil
		},
		Remove: func() error {
			err := runTool(userdel, name)
			if exitCode(err) == userdelNoUser {
				return nil
			}
			return err
		},
	}
}

// receiptThing is the macOS installer receipt of id.
func receiptThing(pkgutil, id string) Thing {
	return Thing{
		Present: func() (bool, error) {
			err := runTool(pkgutil, "--pkg-info", id)
			if exitCode(err) > 0 {
				return false, nil
			}
			return err == nil, err
		},
		Remove: func() error { return runTool(pkgutil, "--forget", id) },
	}
}

// runTool runs a system tool at a fixed path. The arguments are constants, or a
// product code that Windows Installer returned.
func runTool(path string, args ...string) error {
	// #nosec G204 -- callers pass a fixed absolute tool path; for the arguments see above.
	out, err := exec.Command(path, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", path, err, logging.SanitizeLogValue(strings.TrimSpace(string(out))))
	}
	return nil
}

// exitCode is the exit status in err, or -1 when err carries none.
func exitCode(err error) int {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode()
	}
	return -1
}

// msiExitOK reports whether an msiexec uninstall exit status is success: done,
// product unknown, or done with a restart pending.
func msiExitOK(code int) bool { return code == 0 || code == 1605 || code == 3010 }
