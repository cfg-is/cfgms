// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testGuardRoot is a launcher root in the running OS's path syntax. The
// validator never touches the disk; a literal root keeps the test free of
// temp-dir names (8.3 short names with '~' on Windows runners).
func testGuardRoot() string {
	if runtime.GOOS == "windows" {
		return `C:\Program Files\CFGMS`
	}
	return "/opt/cfgms"
}

func TestValidateWindowsGuardExe(t *testing.T) {
	root := testGuardRoot()
	versions := filepath.Join(root, "versions")
	sep := string(filepath.Separator)
	good := filepath.Join(versions, "1.2.3", "cfgms-steward.exe")
	require.NoError(t, validateWindowsGuardExe(root, good))

	bad := map[string]string{
		"relative":            filepath.Join("versions", "1.2.3", "cfgms-steward.exe"),
		"not clean":           versions + sep + "1.2.3" + sep + ".." + sep + "1.2.3" + sep + "cfgms-steward.exe",
		"outside versions":    filepath.Join(root, "cfgms-steward.exe"),
		"versions dir itself": versions,
		"sibling prefix":      filepath.Join(root, "versionsX", "1", "cfgms-steward.exe"),
		"quote":               filepath.Join(versions, `1"2`, "cfgms-steward.exe"),
		"percent":             filepath.Join(versions, "%TEMP%", "cfgms-steward.exe"),
		"too long":            filepath.Join(versions, strings.Repeat("a", 260), "cfgms-steward.exe"),
		"ampersand":           filepath.Join(versions, "1&2", "cfgms-steward.exe"),
		"tilde":               filepath.Join(versions, "1~2", "cfgms-steward.exe"),
		"colon not drive":     filepath.Join(versions, "1:2", "cfgms-steward.exe"),
		"stream":              filepath.Join(versions, "1", "cfgms-steward.exe:alt"),
		"non-ascii":           filepath.Join(versions, "1é", "cfgms-steward.exe"),
		"newline":             filepath.Join(versions, "1\n2", "cfgms-steward.exe"),
		"empty":               "",
	}
	for name, exe := range bad {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, validateWindowsGuardExe(root, exe))
		})
	}
	assert.Error(t, validateWindowsGuardExe("", good), "an empty root never validates")
}
