// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package sqlitefile

import "os"

// checkReadWrite returns an error if this process may not read and write the existing file
// at path. It opens the file, which is the check that follows the access control list. On
// Windows a lock belongs to the handle that took it, so closing this one leaves the locks
// of the pools in place; on other systems it would drop them (see the package comment).
func checkReadWrite(path string) error {
	// #nosec G304 -- operator-configured database path (storage config/DSN); same target sql.Open opens next
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return f.Close()
}
