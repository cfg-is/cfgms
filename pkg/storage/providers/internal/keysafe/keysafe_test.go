// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package keysafe_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/providers/internal/keysafe"
)

func TestValidateLeafField_RejectsTraversalInputs(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"path traversal relative", "../etc/passwd"},
		{"path traversal embedded", "foo/../bar"},
		{"null byte", "with\x00null"},
		{"absolute path", "/abs"},
		{"backslash traversal", `..\\windows`},
		{"windows drive letter", "C:foo"},
		{"single dot", "."},
		{"trailing dot", "foo."},
		{"trailing space", "foo "},
		{"leading space", " foo"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := keysafe.ValidateLeafField("test_field", tc.value)
			assert.Error(t, err, "expected rejection of %q", tc.value)
		})
	}
}

func TestValidateLeafField_AcceptsValidInputs(t *testing.T) {
	valid := []string{
		"",
		"config",
		"my-config",
		"my_config",
		"config123",
		"UPPER",
		"mixedCase",
	}
	for _, v := range valid {
		t.Run(v, func(t *testing.T) {
			err := keysafe.ValidateLeafField("test_field", v)
			assert.NoError(t, err, "expected acceptance of %q", v)
		})
	}
}

// TestValidateLeafField_WindowsFileNameRule: on every OS, a segment that holds a
// character a Windows file name cannot hold, or whose base name before the first "."
// is a reserved device name in any letter case, is refused; a name that only starts
// or ends like one is accepted.
func TestValidateLeafField_WindowsFileNameRule(t *testing.T) {
	for value, refused := range map[string]bool{
		"a:b": true, "a*b": true, "a?b": true, "a<b": true, "a>b": true, "a|b": true, `a"b`: true,
		"CON": true, "con": true, "con.txt": true, "COM1": true, "LPT9.log": true, "aux.tar.gz": true,
		"PRN": true, "nul": true, "Lpt1": true,
		"deploy": false, "CONSOLE": false, "COM10": false, "nul-check": false, "My-Script_v1.2": false,
		"deploy-con": false, "LPT0": false, "1.0.0": false,
	} {
		t.Run(value, func(t *testing.T) {
			err := keysafe.ValidateLeafField("name", value)
			if refused {
				assert.Error(t, err, "expected refusal of %q", value)
			} else {
				assert.NoError(t, err, "expected acceptance of %q", value)
			}
		})
	}
}

func TestValidateLeafField_EmptyAllowed(t *testing.T) {
	require.NoError(t, keysafe.ValidateLeafField("scope", ""))
}

func TestValidateTenantID_RejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"double slash", "root//msp-a"},
		{"leading slash", "/root"},
		{"trailing slash", "root/"},
		{"dotdot segment", "root/.."},
		{"dot segment", "root/."},
		{"backslash", `root\msp-a`},
		{"null byte", "root/\x00tenant"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := keysafe.ValidateTenantID(tc.value)
			assert.Error(t, err, "expected rejection of %q", tc.value)
		})
	}
}

func TestValidateTenantID_AcceptsHierarchicalID(t *testing.T) {
	valid := []string{
		"root",
		"root/msp-a",
		"root/msp-a/client-1",
		"root/msp-a/client-1/sub-tenant",
		"single-tenant",
	}
	for _, v := range valid {
		t.Run(v, func(t *testing.T) {
			err := keysafe.ValidateTenantID(v)
			assert.NoError(t, err, "expected acceptance of %q", v)
		})
	}
}

func TestValidateTenantID_ErrorContainsFieldInfo(t *testing.T) {
	err := keysafe.ValidateTenantID("root/../escaped")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenant ID")
}

func TestValidateLeafField_ErrorContainsFieldName(t *testing.T) {
	err := keysafe.ValidateLeafField("namespace", "../etc")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "namespace")
}

func TestValidateLeafField_SanitizesControlCharsInError(t *testing.T) {
	err := keysafe.ValidateLeafField("name", "abc\x00def")
	require.Error(t, err)
	// The raw null byte must not appear verbatim in the error string.
	assert.NotContains(t, err.Error(), "\x00")
}
