// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package removal

import (
	"errors"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// windowsFolders asks Windows for ProgramData and the Windows folder.
func windowsFolders() (programData, systemRoot string) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		programData = `C:\ProgramData`
	}
	systemRoot, err = windows.GetSystemWindowsDirectory()
	if err != nil {
		systemRoot = `C:\Windows`
	}
	return programData, systemRoot
}

// DeleteAtRestart returns how one file or empty folder is scheduled for
// deletion at the next restart.
func DeleteAtRestart() func(path string) error {
	return func(path string) error {
		ptr, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		return windows.MoveFileEx(ptr, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	}
}

func controllerServiceRegistered() (bool, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Services\CFGMSController`, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, key.Close()
}
