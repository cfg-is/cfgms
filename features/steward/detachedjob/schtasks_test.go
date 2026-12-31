// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package detachedjob

import (
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests pin the exact schtasks.exe argument vectors and the parsing of
// its output. They are pure functions, so they run on every OS; the Windows
// operations that execute them is exercised for real in
// features/steward/launcherupdate (mechanism_windows_test.go).

const testTask = `\Acme\Collector`

const testExe = `C:\Program Files\Acme\releases\2.0\acme-collector.exe`

// otherJob is a job that shares no name, path, argument or limit with the
// launcher guard.
func otherJob(exe string) Job {
	return Job{
		SystemdUnit: "acme-collector", LaunchdLabel: "com.acme.collector", WindowsTask: testTask,
		Description: "Acme collector", Exe: exe, Subcommand: "collect-run", After: "network-online.target",
		NoRestartExit: 64, TimeLimit: "PT2H", TempPrefix: ".acme-collector-",
	}
}

func TestSchtasksArgs_ExactArgv(t *testing.T) {
	xmlPath := `C:\Program Files\CFGMS\launchers\guard-task.xml`
	assert.Equal(t, []string{"/Delete", "/TN", testTask, "/F"}, schtasksDeleteArgs(testTask))
	assert.Equal(t, []string{"/Create", "/XML", xmlPath, "/TN", testTask, "/F"}, schtasksCreateArgs(testTask, xmlPath))
	assert.Equal(t, []string{"/Query", "/TN", testTask, "/XML"}, schtasksQueryXMLArgs(testTask))
	assert.Equal(t, []string{"/Run", "/TN", testTask}, schtasksRunArgs(testTask), "no /I, so the IgnoreNew instance policy holds")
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

func TestTaskXML_Content(t *testing.T) {
	raw, err := otherJob(testExe).TaskXML()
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
	assert.Equal(t, "PT2H", s.ExecutionTimeLimit)
	assert.Equal(t, testExe, task.Actions.Exec.Command)
	assert.Equal(t, "collect-run", task.Actions.Exec.Arguments)
	assert.Equal(t, "true", task.Triggers.Boot.Enabled, "a boot trigger runs the job again after a reboot while it is registered")
	assert.Equal(t, 1, strings.Count(doc, "<BootTrigger>"), "the boot trigger is the only trigger")
	for _, other := range []string{"<LogonTrigger", "<TimeTrigger", "<CalendarTrigger", "<EventTrigger", "<IdleTrigger", "<RegistrationTrigger", "<SessionStateChangeTrigger"} {
		assert.NotContains(t, doc, other)
	}
	assert.NotContains(t, doc, "RestartOnFailure", "Task Scheduler never restarts a job that failed: a failing job must not loop")
	assert.NotContains(t, doc, "<Delay>", "the boot trigger runs the job at once")
}

func TestTaskXML_EscapesCommand(t *testing.T) {
	raw, err := otherJob(`C:\a&b<c\cfgms-steward.exe`).TaskXML()
	require.NoError(t, err)
	doc := decodeUTF16LE(t, raw)
	assert.Contains(t, doc, `C:\a&amp;b&lt;c\cfgms-steward.exe`)
}

func TestVerifyTaskXML(t *testing.T) {
	raw, err := otherJob(testExe).TaskXML()
	require.NoError(t, err)
	// schtasks /Query /XML may print UTF-16 (as written) or 8-bit text that
	// still declares UTF-16; both must verify.
	require.NoError(t, otherJob(testExe).VerifyTaskXML(raw))
	require.NoError(t, otherJob(testExe).VerifyTaskXML([]byte(decodeUTF16LE(t, raw))))

	assert.Error(t, otherJob(`C:\Program Files\CFGMS\versions\9\cfgms-steward.exe`).VerifyTaskXML(raw), "another command")
	other := strings.Replace(decodeUTF16LE(t, raw), "S-1-5-18", "S-1-5-21-1-2-3-1001", 1)
	assert.Error(t, otherJob(testExe).VerifyTaskXML([]byte(other)), "another principal")
	args := strings.Replace(decodeUTF16LE(t, raw), "<Arguments>collect-run</Arguments>", "<Arguments>x</Arguments>", 1)
	assert.Error(t, otherJob(testExe).VerifyTaskXML([]byte(args)), "other arguments")
	assert.Error(t, otherJob(testExe).VerifyTaskXML([]byte("ERROR: not xml")))
	assert.Error(t, otherJob(testExe).VerifyTaskXML(nil))
}

// The task's trigger and instance policy as xml.MarshalIndent writes
// them in Job.TaskXML.
const (
	bootEnabled   = "<BootTrigger>\n      <Enabled>true</Enabled>"
	triggersBlock = "<Triggers>\n    " + bootEnabled + "\n    </BootTrigger>\n  </Triggers>"
	ignoreNew     = "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
	guardSD       = "<SecurityDescriptor>" + taskSecurityDescriptor + "</SecurityDescriptor>"
)

// TestVerifyTaskXML_RejectsBypasses: a registration that would run anything
// besides the job, as anyone but SYSTEM, at any other time than at boot and
// on demand, without its boot trigger, that Task Scheduler would restart after
// a failure, that would end a running instance or run a second one when it is
// started again (any instance policy but IgnoreNew), or whose security
// descriptor lets anyone but SYSTEM and Administrators read or change it is
// refused.
func TestVerifyTaskXML_RejectsBypasses(t *testing.T) {
	raw, err := otherJob(testExe).TaskXML()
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
		"logon trigger":      mutate("</BootTrigger>", `</BootTrigger><LogonTrigger><Enabled>true</Enabled></LogonTrigger>`),
		"two boot triggers":  mutate("</BootTrigger>", `</BootTrigger><BootTrigger><Enabled>true</Enabled></BootTrigger>`),
		"disabled boot":      mutate(bootEnabled, strings.Replace(bootEnabled, "true", "false", 1)),
		"no trigger":         mutate(triggersBlock, ""),
		"empty triggers":     mutate(triggersBlock, "<Triggers />"),
		"restart on failure": mutate("</Settings>", `<RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure></Settings>`),
		"stop existing":      mutate(ignoreNew, strings.Replace(ignoreNew, "IgnoreNew", "StopExisting", 1)),
		"parallel instances": mutate(ignoreNew, strings.Replace(ignoreNew, "IgnoreNew", "Parallel", 1)),
		"queued instances":   mutate(ignoreNew, strings.Replace(ignoreNew, "IgnoreNew", "Queue", 1)),
		"no descriptor":      mutate(guardSD, ""),
		"empty descriptor":   mutate(guardSD, "<SecurityDescriptor></SecurityDescriptor>"),
		"two descriptors":    mutate(guardSD, guardSD+guardSD),
		"users may read":     mutate(guardSD, sdElem(taskSecurityDescriptor+"(A;;FR;;;BU)")),
		"everyone":           mutate(guardSD, sdElem("D:(A;;FA;;;WD)")),
		"no dacl":            mutate(guardSD, sdElem("O:BAG:SY")),
		"null dacl":          mutate(guardSD, sdElem("D:NO_ACCESS_CONTROL")),
		"owner users":        mutate(guardSD, sdElem("O:BU"+taskSecurityDescriptor)),
		"sacl":               mutate(guardSD, sdElem(taskSecurityDescriptor+"S:(AU;FA;FA;;;WD)")),
		"inheriting dacl":    mutate(guardSD, sdElem("D:AI(A;;FA;;;SY)(A;;FA;;;BA)")),
		"no registration":    mutate("<RegistrationInfo>", "<RegistrationInfo2>"),
		"second principal":   mutate("</Principal>", `</Principal><Principal id="Other"><UserId>S-1-5-18</UserId></Principal>`),
		"context mismatch":   mutate(`Context="Author"`, `Context="Other"`),
		"wrong namespace":    mutate(taskSchemaNS, "urn:other"),
		"unknown element":    mutate("<Principals>", `<Data>x</Data><Principals>`),
		"trailing content":   []byte(doc + "<Task></Task>"),
		"no action":          mutate("<Exec>", "<Exec2>"),
	}
	for name, out := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, otherJob(testExe).VerifyTaskXML(out))
		})
	}

	assert.NoError(t, otherJob(testExe).VerifyTaskXML([]byte(doc+"\r\n")), "trailing whitespace is fine")
}

// sdElem is a RegistrationInfo SecurityDescriptor element holding sddl.
func sdElem(sddl string) string { return "<SecurityDescriptor>" + sddl + "</SecurityDescriptor>" }

// TestVerifyTaskXML_ToleratesExportForms: the export may quote the
// command or change its case, may name SYSTEM by account name (resolved to
// S-1-5-18 on Windows only), and may print the security descriptor with
// SYSTEM or Administrators as owner and group and a protected DACL.
func TestVerifyTaskXML_ToleratesExportForms(t *testing.T) {
	raw, err := otherJob(testExe).TaskXML()
	require.NoError(t, err)
	doc := decodeUTF16LE(t, raw)

	quoted := strings.Replace(doc, "<Command>"+testExe+"</Command>",
		"<Command>&quot;"+strings.ToLower(testExe)+"&quot;</Command>", 1)
	require.NotEqual(t, doc, quoted)
	assert.NoError(t, otherJob(testExe).VerifyTaskXML([]byte(quoted)), "quoted, lower-case command")

	named := strings.Replace(doc, "<UserId>S-1-5-18</UserId>", "<UserId>SYSTEM</UserId>", 1)
	require.NotEqual(t, doc, named)
	if runtime.GOOS == "windows" {
		assert.NoError(t, otherJob(testExe).VerifyTaskXML([]byte(named)), "SYSTEM resolves to S-1-5-18")
	} else {
		assert.Error(t, otherJob(testExe).VerifyTaskXML([]byte(named)), "only the SID is accepted off Windows")
	}
	implicit := strings.Replace(doc, bootEnabled, "<BootTrigger>", 1)
	require.NotEqual(t, doc, implicit)
	assert.NoError(t, otherJob(testExe).VerifyTaskXML([]byte(implicit)), "a boot trigger without Enabled is enabled")
	selfClosing := strings.Replace(doc, triggersBlock, "<Triggers>\r\r\n    <BootTrigger />\r\r\n  </Triggers>", 1)
	require.NotEqual(t, doc, selfClosing)
	assert.NoError(t, otherJob(testExe).VerifyTaskXML([]byte(selfClosing)), "Windows exports an empty boot trigger as <BootTrigger />")
	for _, sd := range []string{
		"O:BAG:SY" + taskSecurityDescriptor,
		"O:SYG:S-1-5-18" + taskSecurityDescriptor,
		"D:P(A;;FA;;;SY)(A;;FA;;;BA)",
		" " + taskSecurityDescriptor + "\n",
	} {
		exported := strings.Replace(doc, guardSD, sdElem(sd), 1)
		require.NotEqual(t, doc, exported)
		assert.NoError(t, otherJob(testExe).VerifyTaskXML([]byte(exported)), "descriptor %q", sd)
	}
	defaultPolicy := strings.Replace(doc, ignoreNew, "", 1)
	require.NotEqual(t, doc, defaultPolicy)
	assert.NoError(t, otherJob(testExe).VerifyTaskXML([]byte(defaultPolicy)), "no MultipleInstancesPolicy is IgnoreNew, the default")
	users := strings.Replace(doc, "<UserId>S-1-5-18</UserId>", "<UserId>BUILTIN\\Users</UserId>", 1)
	assert.Error(t, otherJob(testExe).VerifyTaskXML([]byte(users)), "another account")
	other := strings.Replace(doc, "<Command>"+testExe+"</Command>",
		"<Command>&quot;"+testExe+".x&quot;</Command>", 1)
	assert.Error(t, otherJob(testExe).VerifyTaskXML([]byte(other)), "another command")
}
