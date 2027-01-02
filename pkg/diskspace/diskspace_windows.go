// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package diskspace

import (
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Of returns the space of the volume that holds dir.
func Of(dir string) (Usage, error) {
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return Usage{}, fmt.Errorf("failed to convert directory path: %w", err)
	}
	var available, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(name, &available, &total, &free); err != nil {
		return Usage{}, fmt.Errorf("GetDiskFreeSpaceExW failed: %w", err)
	}
	return Usage{Total: total, Used: total - free, Available: available}, nil
}

// SameVolume reports whether a and b are on one drive or share. A volume mounted into a
// directory of the drive counts as the drive.
func SameVolume(a, b string) (bool, error) {
	absA, err := filepath.Abs(a)
	if err != nil {
		return false, fmt.Errorf("failed to get the volume: %w", err)
	}
	absB, err := filepath.Abs(b)
	if err != nil {
		return false, fmt.Errorf("failed to get the volume: %w", err)
	}
	return strings.EqualFold(filepath.VolumeName(absA), filepath.VolumeName(absB)), nil
}
