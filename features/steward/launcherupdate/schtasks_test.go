// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests pin the exact schtasks.exe argument vectors and the parsing of
// its output. They are pure functions, so they run on every OS; the Windows
// spawner that executes them is exercised for real in
// mechanism_windows_test.go.

const testTask = `\CFGMS\LauncherGuard`

const testGuardExe = `C:\Program Files\CFGMS\versions\1.2.3\cfgms-steward.exe`

func TestSchtasksArgs_ExactArgv(t *testing.T) {
	xmlPath := `C:\Program Files\CFGMS\launchers\guard-task.xml`
	assert.Equal(t, []string{"/Delete", "/TN", testTask, "/F"}, schtasksDeleteArgs(testTask))
	assert.Equal(t, []string{"/Create", "/XML", xmlPath, "/TN", testTask, "/F"}, schtasksCreateArgs(testTask, xmlPath))
	assert.Equal(t, []string{"/Query", "/TN", testTask, "/XML"}, schtasksQueryXMLArgs(testTask))
	assert.Equal(t, []string{"/Run", "/I", "/TN", testTask}, schtasksRunArgs(testTask))
	assert.Equal(t, []string{"/End", "/TN", testTask}, schtasksEndArgs(testTask))
}

// decodeUTF16LE decodes BOM-prefixed UTF-16 LE bytes.
func decodeUTF16LE(t *testing.T, raw []byte) string {
	t.Helper()
	require.GreaterOrEqual(t, len(raw), 2)
	require.Equal(t, []byte{0xFF, 0xFE}, raw[:2], "UTF-16 LE byte order mark")
	require.Zero(t, len(raw)%2)
	u := make([]uint16, 0, len(raw)/2-1)
	for i := 2; i < len(raw); i += 2 {
		u = append(u, uint16(raw[i])|uint16(raw[i+1])<<8)
	}
	return string(utf16.Decode(u))
}

func TestGuardTaskXML_Content(t *testing.T) {
	raw, err := guardTaskXML(testGuardExe)
	require.NoError(t, err)
	doc := decodeUTF16LE(t, raw)
	assert.True(t, strings.HasPrefix(doc, `<?xml version="1.0" encoding="UTF-16"?>`), doc)

	var task taskDefinition
	require.NoError(t, unmarshalTaskXML([]byte(doc), &task))
	assert.Equal(t, "D:(A;;FA;;;SY)(A;;FA;;;BA)", task.RegistrationInfo.SecurityDescriptor)
	assert.Equal(t, "S-1-5-18", task.Principals.Principal.UserID)
	assert.Equal(t, "HighestAvailable", task.Principals.Principal.RunLevel)
	s := task.Settings
	assert.Equal(t, "IgnoreNew", s.MultipleInstancesPolicy)
	assert.Equal(t, "false", s.DisallowStartIfOnBatteries)
	assert.Equal(t, "false", s.StopIfGoingOnBatteries)
	assert.Equal(t, "true", s.AllowHardTerminate)
	assert.Equal(t, "false", s.StartWhenAvailable)
	assert.Equal(t, "true", s.AllowStartOnDemand)
	assert.Equal(t, "PT30M", s.ExecutionTimeLimit)
	assert.Equal(t, testGuardExe, task.Actions.Exec.Command)
	assert.Equal(t, GuardSubcommand, task.Actions.Exec.Arguments)
	assert.NotContains(t, doc, "<Triggers>", "the task has no trigger: only /Run starts it")
}

func TestGuardTaskXML_EscapesCommand(t *testing.T) {
	raw, err := guardTaskXML(`C:\a&b<c\cfgms-steward.exe`)
	require.NoError(t, err)
	doc := decodeUTF16LE(t, raw)
	assert.Contains(t, doc, `C:\a&amp;b&lt;c\cfgms-steward.exe`)
}

func TestVerifyGuardTask(t *testing.T) {
	raw, err := guardTaskXML(testGuardExe)
	require.NoError(t, err)
	// schtasks /Query /XML may print UTF-16 (as written) or 8-bit text that
	// still declares UTF-16; both must verify.
	require.NoError(t, verifyGuardTask(raw, testGuardExe))
	require.NoError(t, verifyGuardTask([]byte(decodeUTF16LE(t, raw)), testGuardExe))

	assert.Error(t, verifyGuardTask(raw, `C:\Program Files\CFGMS\versions\9\cfgms-steward.exe`), "another command")
	other := strings.Replace(decodeUTF16LE(t, raw), "S-1-5-18", "S-1-5-21-1-2-3-1001", 1)
	assert.Error(t, verifyGuardTask([]byte(other), testGuardExe), "another principal")
	args := strings.Replace(decodeUTF16LE(t, raw), "<Arguments>launcher-guard</Arguments>", "<Arguments>x</Arguments>", 1)
	assert.Error(t, verifyGuardTask([]byte(args), testGuardExe), "other arguments")
	assert.Error(t, verifyGuardTask([]byte("ERROR: not xml"), testGuardExe))
	assert.Error(t, verifyGuardTask(nil, testGuardExe))
}

// TestVerifyGuardTask_RejectsBypasses: a registration that would run anything
// besides the guard, as anyone but SYSTEM, or at any other time is refused.
func TestVerifyGuardTask_RejectsBypasses(t *testing.T) {
	raw, err := guardTaskXML(testGuardExe)
	require.NoError(t, err)
	doc := decodeUTF16LE(t, raw)
	mutate := func(old, repl string) []byte {
		t.Helper()
		require.Contains(t, doc, old)
		return []byte(strings.Replace(doc, old, repl, 1))
	}
	cases := map[string][]byte{
		"two execs":          mutate("</Exec>", `</Exec><Exec><Command>C:\evil.exe</Command></Exec>`),
		"com handler":        mutate("</Exec>", `</Exec><ComHandler><ClassId>{00000000-0000-0000-0000-000000000000}</ClassId></ComHandler>`),
		"exec extra element": mutate("</Arguments>", `</Arguments><WorkingDirectory>C:\x</WorkingDirectory>`),
		"boot trigger":       mutate("<Principals>", `<Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers><Principals>`),
		"second principal":   mutate("</Principal>", `</Principal><Principal id="Other"><UserId>S-1-5-18</UserId></Principal>`),
		"context mismatch":   mutate(`Context="Author"`, `Context="Other"`),
		"wrong namespace":    mutate(taskSchemaNS, "urn:other"),
		"unknown element":    mutate("<Principals>", `<Data>x</Data><Principals>`),
		"trailing content":   []byte(doc + "<Task></Task>"),
		"no action":          mutate("<Exec>", "<Exec2>"),
	}
	for name, out := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, verifyGuardTask(out, testGuardExe))
		})
	}

	empty := mutate("<Principals>", `<Triggers /><Principals>`)
	assert.NoError(t, verifyGuardTask(empty, testGuardExe), "an empty Triggers element is no trigger")
	assert.NoError(t, verifyGuardTask([]byte(doc+"\r\n"), testGuardExe), "trailing whitespace is fine")
}

// TestVerifyGuardTask_ToleratesExportForms: the export may quote the
// command or change its case, and may name SYSTEM by account name (resolved
// to S-1-5-18 on Windows only).
func TestVerifyGuardTask_ToleratesExportForms(t *testing.T) {
	raw, err := guardTaskXML(testGuardExe)
	require.NoError(t, err)
	doc := decodeUTF16LE(t, raw)

	quoted := strings.Replace(doc, "<Command>"+testGuardExe+"</Command>",
		"<Command>&quot;"+strings.ToLower(testGuardExe)+"&quot;</Command>", 1)
	require.NotEqual(t, doc, quoted)
	assert.NoError(t, verifyGuardTask([]byte(quoted), testGuardExe), "quoted, lower-case command")

	named := strings.Replace(doc, "<UserId>S-1-5-18</UserId>", "<UserId>SYSTEM</UserId>", 1)
	require.NotEqual(t, doc, named)
	if runtime.GOOS == "windows" {
		assert.NoError(t, verifyGuardTask([]byte(named), testGuardExe), "SYSTEM resolves to S-1-5-18")
	} else {
		assert.Error(t, verifyGuardTask([]byte(named), testGuardExe), "only the SID is accepted off Windows")
	}
	users := strings.Replace(doc, "<UserId>S-1-5-18</UserId>", "<UserId>BUILTIN\\Users</UserId>", 1)
	assert.Error(t, verifyGuardTask([]byte(users), testGuardExe), "another account")
	other := strings.Replace(doc, "<Command>"+testGuardExe+"</Command>",
		"<Command>&quot;"+testGuardExe+".x&quot;</Command>", 1)
	assert.Error(t, verifyGuardTask([]byte(other), testGuardExe), "another command")
}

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
