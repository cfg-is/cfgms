// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package file

import (
	"fmt"
	"maps"
	"reflect"
	"strconv"

	"github.com/cfgis/cfgms/features/modules"
)

// maxMode is the largest mode the module accepts: the setuid, setgid and sticky
// bits are not supported.
const maxMode = 0777

// presentOnlyFields describe a resource that exists. Get cannot report them for an
// absent one, so they are no part of the desired state of an absent resource.
var presentOnlyFields = []string{"content", "permissions", "mode", "owner", "group", "recursive"}

var _ modules.DesiredStateNormalizer = (*fileModule)(nil)

// NormalizeDesired implements modules.DesiredStateNormalizer. It returns a copy of
// config in which a declared "mode" is the string Get emits and a declared
// "permissions" is an int, or an error when the module cannot use a declared value.
// A zero value enforces no mode, so the copy leaves it out, as if it were not declared.
// For state "absent" the copy leaves out the fields that describe a present resource.
func (m *fileModule) NormalizeDesired(config map[string]interface{}) (map[string]interface{}, error) {
	mode, err := declaredMode(config)
	if err != nil {
		return nil, err
	}
	normalized := maps.Clone(config)
	if mode == 0 {
		delete(normalized, "permissions")
		delete(normalized, "mode")
	}
	if _, ok := normalized["permissions"]; ok {
		normalized["permissions"] = mode
	}
	if _, ok := normalized["mode"]; ok {
		normalized["mode"] = modeString(mode)
	}
	if normalized["state"] == "absent" {
		for _, field := range presentOnlyFields {
			delete(normalized, field)
		}
	}
	return normalized, nil
}

// modeString is the canonical form of the "mode" field.
func modeString(mode int) string {
	return fmt.Sprintf("%#o", mode)
}

// declaredMode returns the mode that config declares with "permissions", with its
// alias "mode", or with both. It returns 0 when config declares neither.
func declaredMode(config map[string]interface{}) (int, error) {
	permissionsValue, hasPermissions := config["permissions"]
	modeValue, hasMode := config["mode"]

	var permissions, mode int
	var err error
	if hasPermissions {
		if permissions, err = parseModeNumber("permissions", permissionsValue); err != nil {
			return 0, err
		}
	}
	if hasMode {
		if mode, err = parseMode(modeValue); err != nil {
			return 0, err
		}
	}

	if !hasMode {
		return permissions, nil
	}
	if hasPermissions && permissions != mode {
		return 0, fmt.Errorf("%w: permissions %s and mode %s are both declared and differ",
			ErrInvalidPermissions, modeString(permissions), modeString(mode))
	}
	return mode, nil
}

// parseMode reads a "mode" value: a string of octal digits, or a number.
func parseMode(value interface{}) (int, error) {
	text, ok := value.(string)
	if !ok {
		return parseModeNumber("mode", value)
	}
	// Base 8 with an explicit base accepts digits only: no sign, prefix or underscore.
	mode, err := strconv.ParseUint(text, 8, 64)
	if err != nil || mode > maxMode {
		return 0, fmt.Errorf(`%w: mode %.20q is not a string of octal digits from "0000" to "0777"`, ErrInvalidPermissions, text)
	}
	return int(mode), nil // #nosec G115 -- bounded by maxMode above
}

// parseModeNumber reads a mode given as an integer. It refuses a float, also a whole
// one: YAML decodes a mistyped octal number such as 0438 as the float 438, and taking
// that for a mode would set 0666. A caller that hands the module a config decoded from
// a protobuf struct, where every number is a float64, must convert it first. The
// steward does so by writing a delivered config to YAML and reading it back, which
// makes every whole number an int again, also one that was mistyped like this.
func parseModeNumber(field string, value interface{}) (int, error) {
	switch v := reflect.ValueOf(value); {
	case v.CanInt() && v.Int() >= 0 && v.Int() <= maxMode:
		return int(v.Int()), nil
	case v.CanUint() && v.Uint() <= maxMode:
		return int(v.Uint()), nil // #nosec G115 -- bounded by maxMode above
	case v.CanInt() || v.CanUint():
		return 0, fmt.Errorf("%w: %s %d is not from 0 to 0777 (octal); write the leading zero, a number without it is decimal",
			ErrInvalidPermissions, field, value)
	}
	return 0, fmt.Errorf("%w: %s %.20q (%T) is not an octal number such as 0640", ErrInvalidPermissions, field, fmt.Sprint(value), value)
}
