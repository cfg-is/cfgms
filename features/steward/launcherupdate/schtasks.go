// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"
)

// The schtasks.exe argument vectors, the guard task definition and its
// verification that the Windows guard spawner (mechanism_windows.go) uses.
// They are pure functions without a build tag so their exact output is tested
// on every OS; only Windows executes them.

// maxGuardExeLen keeps the guard path within MAX_PATH.
const maxGuardExeLen = 259

// systemSID is the LocalSystem account the guard task runs as.
const systemSID = "S-1-5-18"

// guardTaskSecurityDescriptor lets only SYSTEM and Administrators read or
// change the registered task.
const guardTaskSecurityDescriptor = "D:(A;;FA;;;SY)(A;;FA;;;BA)"

// guardTaskSDPattern is guardTaskSecurityDescriptor as an export may print
// it: an owner and a group may be named, each SYSTEM or Administrators (by
// alias or SID), and the DACL may be protected (P). The DACL itself must be
// exactly the guard's: full access for SYSTEM and Administrators, nothing
// else, and no SACL.
var guardTaskSDPattern = regexp.MustCompile(`^(O:(SY|BA|S-1-5-18|S-1-5-32-544))?(G:(SY|BA|S-1-5-18|S-1-5-32-544))?D:P?\(A;;FA;;;SY\)\(A;;FA;;;BA\)$`)

const taskSchemaNS = "http://schemas.microsoft.com/windows/2004/02/mit/task"

// taskDefinition is the subset of the Task Scheduler 1.2 schema the guard task
// uses. Its one trigger is a boot trigger: Spawn starts the task with /Run,
// and Task Scheduler starts it again at boot for as long as the task stays
// registered, which is while a launcher change is pending. The elements are in
// the order `schtasks /Query /XML` exports them.
type taskDefinition struct {
	XMLName          xml.Name             `xml:"Task"`
	Version          string               `xml:"version,attr"`
	Xmlns            string               `xml:"xmlns,attr,omitempty"`
	RegistrationInfo taskRegistrationInfo `xml:"RegistrationInfo"`
	Triggers         taskTriggers         `xml:"Triggers"`
	Principals       taskPrincipals       `xml:"Principals"`
	Settings         taskSettings         `xml:"Settings"`
	Actions          taskActions          `xml:"Actions"`
}

type taskRegistrationInfo struct {
	Description        string `xml:"Description"`
	SecurityDescriptor string `xml:"SecurityDescriptor"`
}

type taskTriggers struct {
	Boot taskBootTrigger `xml:"BootTrigger"`
}

// taskBootTrigger starts the task when the system boots, without a delay.
type taskBootTrigger struct {
	Enabled string `xml:"Enabled"`
}

type taskPrincipals struct {
	Principal taskPrincipal `xml:"Principal"`
}

type taskPrincipal struct {
	ID       string `xml:"id,attr"`
	UserID   string `xml:"UserId"`
	RunLevel string `xml:"RunLevel"`
}

type taskSettings struct {
	MultipleInstancesPolicy    string `xml:"MultipleInstancesPolicy"`
	DisallowStartIfOnBatteries string `xml:"DisallowStartIfOnBatteries"`
	StopIfGoingOnBatteries     string `xml:"StopIfGoingOnBatteries"`
	AllowHardTerminate         string `xml:"AllowHardTerminate"`
	StartWhenAvailable         string `xml:"StartWhenAvailable"`
	AllowStartOnDemand         string `xml:"AllowStartOnDemand"`
	Enabled                    string `xml:"Enabled"`
	ExecutionTimeLimit         string `xml:"ExecutionTimeLimit"`
}

type taskActions struct {
	Context string   `xml:"Context,attr"`
	Exec    taskExec `xml:"Exec"`
}

type taskExec struct {
	Command   string `xml:"Command"`
	Arguments string `xml:"Arguments"`
}

// guardTaskXML returns the guard task definition as UTF-16 LE with a byte
// order mark, the encoding schtasks /Create /XML reads. It runs
// `<stewardExe> launcher-guard` as SYSTEM at the highest run level, on demand
// and at boot, on battery too, for at most 30 minutes, and never starts a
// second instance. It has no RestartOnFailure setting, so Task Scheduler never
// starts a guard again because it failed: a guard that exits with
// GuardExitCannotRetry does not loop, and runs again only at the next boot or
// steward start.
func guardTaskXML(stewardExe string) ([]byte, error) {
	task := taskDefinition{
		Version: "1.2",
		Xmlns:   taskSchemaNS,
		RegistrationInfo: taskRegistrationInfo{
			Description:        "CFGMS launcher guard (ADR-013 Amendment 1)",
			SecurityDescriptor: guardTaskSecurityDescriptor,
		},
		Triggers:   taskTriggers{Boot: taskBootTrigger{Enabled: "true"}},
		Principals: taskPrincipals{Principal: taskPrincipal{ID: "Author", UserID: systemSID, RunLevel: "HighestAvailable"}},
		Settings: taskSettings{
			MultipleInstancesPolicy:    "IgnoreNew",
			DisallowStartIfOnBatteries: "false",
			StopIfGoingOnBatteries:     "false",
			AllowHardTerminate:         "true",
			StartWhenAvailable:         "false",
			AllowStartOnDemand:         "true",
			Enabled:                    "true",
			ExecutionTimeLimit:         "PT30M",
		},
		Actions: taskActions{Context: "Author", Exec: taskExec{Command: stewardExe, Arguments: GuardSubcommand}},
	}
	body, err := xml.MarshalIndent(task, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("launcherupdate: encode guard task: %w", err)
	}
	doc := `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n" + string(body) + "\r\n"
	units := utf16.Encode([]rune(doc))
	out := make([]byte, 2+2*len(units))
	out[0], out[1] = 0xFF, 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2+2*i:], u)
	}
	return out, nil
}

// xmlElem names an element the read-back decodes only to count or refuse.
type xmlElem struct {
	XMLName xml.Name
}

// taskReadBack is the registered task as `schtasks /Query /XML` prints it,
// decoded so that anything besides the guard's own definition shows up:
// the security descriptor, every principal, every action, every trigger, the
// instance policy, a restart setting and every unknown element.
type taskReadBack struct {
	XMLName          xml.Name
	RegistrationInfo *struct {
		SecurityDescriptor []string `xml:"SecurityDescriptor"`
	} `xml:"RegistrationInfo"`
	Settings *struct {
		MultipleInstancesPolicy string   `xml:"MultipleInstancesPolicy"`
		RestartOnFailure        *xmlElem `xml:"RestartOnFailure"`
	} `xml:"Settings"`
	Triggers *struct {
		Boot []struct {
			Enabled string `xml:"Enabled"`
		} `xml:"BootTrigger"`
		Any []xmlElem `xml:",any"`
	} `xml:"Triggers"`
	Principals struct {
		Principal []taskPrincipal `xml:"Principal"`
		Any       []xmlElem       `xml:",any"`
	} `xml:"Principals"`
	Actions struct {
		Context string `xml:"Context,attr"`
		Exec    []struct {
			Command   string    `xml:"Command"`
			Arguments string    `xml:"Arguments"`
			Any       []xmlElem `xml:",any"`
		} `xml:"Exec"`
		Any []xmlElem `xml:",any"`
	} `xml:"Actions"`
	Any []xmlElem `xml:",any"`
}

// verifyGuardTask checks the `schtasks /Query /TN <task> /XML` output. The
// task must be a Task Scheduler task with exactly one principal, SYSTEM, one
// action, an Exec of exactly `<stewardExe> launcher-guard` in that
// principal's context, one enabled boot trigger and no other trigger, the
// IgnoreNew instance policy, no RestartOnFailure setting, the guard's
// security descriptor (checkTaskSecurityDescriptor), no unknown element and
// nothing after the document.
func verifyGuardTask(out []byte, stewardExe string) error {
	var task taskReadBack
	if err := decodeTaskReadBack(decodeSchtasksText(out), &task); err != nil {
		return fmt.Errorf("launcherupdate: read registered guard task: %w", err)
	}
	if err := checkTaskShape(&task); err != nil {
		return fmt.Errorf("launcherupdate: registered guard task: %w", err)
	}
	p := task.Principals.Principal[0]
	if !isSystemAccount(p.UserID) || task.Actions.Context != p.ID {
		return fmt.Errorf("launcherupdate: registered guard task runs as %q (context %q), not SYSTEM", p.UserID, task.Actions.Context)
	}
	e := task.Actions.Exec[0]
	if !sameGuardCommand(e.Command, stewardExe) || e.Arguments != GuardSubcommand || len(e.Any) != 0 {
		return fmt.Errorf("launcherupdate: registered guard task runs %q %q, not the guard", e.Command, e.Arguments)
	}
	return nil
}

// isSystemAccount accepts the SID S-1-5-18, or (on Windows) an account name
// that resolves to it, as an export may print either.
func isSystemAccount(userID string) bool {
	return userID == systemSID || accountNameIsSystem(userID)
}

// sameGuardCommand compares the exported command with the guard path: Windows
// paths ignore case, and an export may quote the path.
func sameGuardCommand(command, stewardExe string) bool {
	c := strings.TrimSpace(command)
	if len(c) >= 2 && c[0] == '"' && c[len(c)-1] == '"' {
		c = c[1 : len(c)-1]
	}
	return strings.EqualFold(c, stewardExe)
}

// checkTaskShape refuses a document that is not exactly one Task in the Task
// Scheduler namespace with one principal, one Exec action, one enabled boot
// trigger, the IgnoreNew instance policy (checkTaskSettings) and no unknown
// element.
func checkTaskShape(task *taskReadBack) error {
	switch {
	case task.XMLName.Space != taskSchemaNS || task.XMLName.Local != "Task":
		return fmt.Errorf("root element %q in namespace %q", task.XMLName.Local, task.XMLName.Space)
	case len(task.Any) != 0:
		return fmt.Errorf("unexpected element %q", task.Any[0].XMLName.Local)
	case len(task.Principals.Principal) != 1 || len(task.Principals.Any) != 0:
		return errors.New("not exactly one principal")
	case len(task.Actions.Exec) != 1 || len(task.Actions.Any) != 0:
		return errors.New("not exactly one Exec action")
	}
	if err := checkTaskSettings(task); err != nil {
		return err
	}
	if err := checkTaskSecurityDescriptor(task); err != nil {
		return err
	}
	return checkTaskTriggers(task)
}

// checkTaskSecurityDescriptor requires exactly one RegistrationInfo
// SecurityDescriptor, and that it is guardTaskSecurityDescriptor
// (guardTaskSDPattern): a registration that anyone else may read or change is
// refused.
func checkTaskSecurityDescriptor(task *taskReadBack) error {
	if task.RegistrationInfo == nil || len(task.RegistrationInfo.SecurityDescriptor) != 1 {
		return errors.New("not exactly one security descriptor")
	}
	sd := strings.TrimSpace(task.RegistrationInfo.SecurityDescriptor[0])
	if !guardTaskSDPattern.MatchString(sd) {
		return fmt.Errorf("security descriptor %q, not %q", sd, guardTaskSecurityDescriptor)
	}
	return nil
}

// checkTaskSettings refuses a RestartOnFailure setting, which would start a
// failed guard again, and any instance policy but IgnoreNew (an export may
// leave it out, as it is the default): Spawn runs a registration that
// verifies while a guard may run from it already, and only IgnoreNew makes
// that run a no-op. StopExisting would end that guard, Parallel and Queue
// would run a second one.
func checkTaskSettings(task *taskReadBack) error {
	if task.Settings == nil {
		return nil
	}
	if task.Settings.RestartOnFailure != nil {
		return errors.New("a RestartOnFailure setting would restart a failed guard")
	}
	if policy := strings.TrimSpace(task.Settings.MultipleInstancesPolicy); policy != "" && policy != "IgnoreNew" {
		return fmt.Errorf("instance policy %q, not IgnoreNew", policy)
	}
	return nil
}

// checkTaskTriggers requires exactly one boot trigger, not disabled (an
// export may leave out Enabled, which then defaults to true), and no other
// trigger.
func checkTaskTriggers(task *taskReadBack) error {
	tr := task.Triggers
	switch {
	case tr == nil || len(tr.Boot) == 0:
		return errors.New("no boot trigger")
	case len(tr.Any) != 0:
		return fmt.Errorf("unexpected trigger %q", tr.Any[0].XMLName.Local)
	case len(tr.Boot) != 1:
		return errors.New("more than one boot trigger")
	case isXMLFalse(tr.Boot[0].Enabled):
		return errors.New("the boot trigger is disabled")
	}
	return nil
}

// isXMLFalse reports whether v is an xs:boolean false.
func isXMLFalse(v string) bool {
	v = strings.TrimSpace(v)
	return v == "false" || v == "0"
}

// decodeTaskReadBack decodes one document from doc and refuses anything but
// whitespace, comments and processing instructions after it.
func decodeTaskReadBack(doc []byte, v *taskReadBack) error {
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := d.Decode(v); err != nil {
		return err
	}
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if !ignorableToken(tok) {
			return errors.New("content after the task definition")
		}
	}
}

func ignorableToken(tok xml.Token) bool {
	switch t := tok.(type) {
	case xml.CharData:
		return len(bytes.TrimSpace(t)) == 0
	case xml.Comment, xml.ProcInst:
		return true
	}
	return false
}

// decodeSchtasksText returns out as UTF-8: UTF-16 LE (with a byte order mark,
// or recognised by its zero high bytes) is decoded; anything else is taken as
// it is (the guard path is ASCII, so an 8-bit code page reads the same).
func decodeSchtasksText(out []byte) []byte {
	hasBOM := len(out) >= 2 && out[0] == 0xFF && out[1] == 0xFE
	looksUTF16 := len(out) >= 2 && out[0] != 0 && out[1] == 0
	if !hasBOM && !looksUTF16 {
		return out
	}
	if hasBOM {
		out = out[2:]
	}
	units := make([]uint16, 0, len(out)/2)
	for i := 0; i+1 < len(out); i += 2 {
		units = append(units, uint16(out[i])|uint16(out[i+1])<<8)
	}
	return []byte(string(utf16.Decode(units)))
}

// unmarshalTaskXML decodes already-UTF-8 task XML, whatever encoding its
// declaration names.
func unmarshalTaskXML(doc []byte, v *taskDefinition) error {
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	return d.Decode(v)
}

// schtasksDeleteArgs removes the task; /F skips the confirmation.
func schtasksDeleteArgs(taskName string) []string {
	return []string{"/Delete", "/TN", taskName, "/F"}
}

// schtasksCreateArgs registers the task from the definition file.
func schtasksCreateArgs(taskName, xmlPath string) []string {
	return []string{"/Create", "/XML", xmlPath, "/TN", taskName, "/F"}
}

// schtasksQueryXMLArgs prints the registered task definition.
func schtasksQueryXMLArgs(taskName string) []string {
	return []string{"/Query", "/TN", taskName, "/XML"}
}

// schtasksRunArgs starts the task now. It has no /I: /I runs the task
// ignoring its constraints, and with it Task Scheduler starts a second guard
// beside one it already runs instead of keeping to the task's IgnoreNew
// instance policy. The task has no condition that /I would be needed for (it
// runs on battery and allows a start on demand).
func schtasksRunArgs(taskName string) []string {
	return []string{"/Run", "/TN", taskName}
}

// schtasksEndArgs ends a running instance of the task.
func schtasksEndArgs(taskName string) []string {
	return []string{"/End", "/TN", taskName}
}

// validateWindowsGuardExe accepts only a clean absolute path strictly below
// <root>\versions\ made of the characters [A-Za-z0-9 ._+:()-] and the path
// separator (a colon only after the drive letter), within MAX_PATH. The
// allowlist keeps quotes, percent signs (Task Scheduler expands environment
// variables), XML-special and non-ASCII characters and alternate data streams
// out of the task. The prefix compare ignores case because Windows
// paths do; the spawner using it is Windows-only.
func validateWindowsGuardExe(root, exe string) error {
	if root == "" || !filepath.IsAbs(exe) || filepath.Clean(exe) != exe {
		return fmt.Errorf("launcherupdate: guard executable must be a clean absolute path: %q", exe)
	}
	if err := checkGuardPathChars(exe); err != nil {
		return err
	}
	prefix := filepath.Join(root, "versions") + string(filepath.Separator)
	if len(exe) <= len(prefix) || !strings.EqualFold(exe[:len(prefix)], prefix) {
		return fmt.Errorf("launcherupdate: guard executable is not under %s: %q", prefix, exe)
	}
	if len(exe) > maxGuardExeLen {
		return fmt.Errorf("launcherupdate: guard executable path is too long: %q", exe)
	}
	return nil
}

// checkGuardPathChars refuses a character outside the allowlist, and a ':'
// anywhere but after the drive letter (elsewhere it names an alternate data
// stream or is not a path at all).
func checkGuardPathChars(exe string) error {
	for i, r := range exe {
		if !guardPathRune(r) || (r == ':' && i != 1) {
			return fmt.Errorf("launcherupdate: guard executable path contains %q at %d: %q", r, i, exe)
		}
	}
	return nil
}

func guardPathRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == filepath.Separator:
		return true
	}
	return strings.ContainsRune(` ._+\:()-`, r)
}
