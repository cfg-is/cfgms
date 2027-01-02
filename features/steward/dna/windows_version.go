// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dna

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// firstWindows11Build is the lowest build number of Windows 11. Windows Server 2022 and
// Windows 10 have lower ones; Windows Server 2025 has a higher one.
const firstWindows11Build = 22000

// windowsVersionKey reads the values of the registry key that holds the version of
// Windows. registry.Key has these methods. The reader of the key lives in this NON
// build-tagged file so that Linux CI covers it.
type windowsVersionKey interface {
	GetStringValue(name string) (value string, valueType uint32, err error)
	GetIntegerValue(name string) (value uint64, valueType uint32, err error)
}

// readWindowsVersion sets windows_caption (for example "Windows 11 Pro"),
// windows_build_number and windows_version, which ends in the update revision (for
// example "10.0.26200.6584"). When the revision cannot be read, windows_version ends in
// the build. The error names each value that could not be read.
func readWindowsVersion(key windowsVersionKey, attributes map[string]string) error {
	var failed []error
	text := func(name string) string {
		value, _, err := key.GetStringValue(name)
		return noteUnread(&failed, name, value, err)
	}
	number := func(name string) string {
		value, _, err := key.GetIntegerValue(name)
		return noteUnread(&failed, name, strconv.FormatUint(value, 10), err)
	}
	product, build := text("ProductName"), text("CurrentBuildNumber")
	major, minor := number("CurrentMajorVersionNumber"), number("CurrentMinorVersionNumber")
	revision := number("UBR")

	if product != "" {
		attributes["windows_caption"] = windowsName(product, build)
	}
	if build != "" {
		attributes["windows_build_number"] = build
	}
	if major != "" && minor != "" && build != "" {
		version := major + "." + minor + "." + build
		if revision != "" {
			version += "." + revision
		}
		attributes["windows_version"] = version
	}
	return errors.Join(failed...)
}

// noteUnread returns the value, or nothing when it could not be read or is empty. It
// adds the reason to failed.
func noteUnread(failed *[]error, name, value string, err error) string {
	if err == nil && value == "" {
		err = errors.New("the value is empty")
	}
	if err != nil {
		*failed = append(*failed, fmt.Errorf("read the registry value %s: %w", name, err))
		return ""
	}
	return value
}

// windowsName returns the name of a Windows with this ProductName and build. The
// ProductName of Windows 11 starts with "Windows 10"; the build tells the two apart. The
// edition stays. The name of a Windows Server starts in another way and does not change.
func windowsName(product, build string) string {
	edition, isClient := strings.CutPrefix(product, "Windows 10")
	number, err := strconv.Atoi(build)
	if !isClient || err != nil || number < firstWindows11Build {
		return product
	}
	return "Windows 11" + edition
}
