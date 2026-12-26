// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package osquery

import (
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privateDirSDDL lets only SYSTEM and Administrators use the private folder and
// what is created in it. Go does not turn a file mode into rights on Windows.
const privateDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// limitExitCode is the exit code of a process this package killed.
const limitExitCode = 1

// configureProcess starts osquery without a console. A console would need a
// second process, which the job does not allow.
func configureProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP,
	}
}

func makePrivateDir(workRoot string) (string, error) {
	sd, err := windows.SecurityDescriptorFromString(privateDirSDDL)
	if err != nil {
		return "", err
	}
	path := filepath.Join(workRoot, runDirPrefix+rand.Text())
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	// It fails when the folder exists, so nobody can prepare it.
	if err := windows.CreateDirectory(name, sa); err != nil {
		return "", &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return path, nil
}

// CheckParents accepts every folder. The work folder of a steward lies below
// %ProgramData%\cfgms. At each start, before a stream is opened, the steward
// restricts that whole tree to SYSTEM and Administrators (secureStewardDataDir in
// cmd/steward, with security.AdoptStewardDataDir) and does not go into normal mode
// when it cannot. In %ProgramData% itself a user can create folders but not rename
// or remove one of an administrator.
func CheckParents(string) error { return nil }

// platformEnv adds the few variables Windows programs cannot start without. They
// come from the system, not from the environment of the steward.
func platformEnv(d runDir) []string {
	env := []string{"USERPROFILE=" + d.home(), "TEMP=" + d.temp(), "TMP=" + d.temp()}
	if root, err := windows.GetSystemWindowsDirectory(); err == nil {
		env = append(env, "SystemRoot="+root, "windir="+root, "SystemDrive="+filepath.VolumeName(root))
	}
	return env
}

// processGuard holds the job object of one running process. The kernel allows no
// second process and kills the process when the steward dies.
//
// Memory and written bytes are measured. A job object does not end a process that
// needs more memory than the job allows: it lets the allocation fail, and the
// process can hang on that. So the job allows an eighth more than the limit, which
// bounds a process between two measurements, and the watch kills a process whose
// peak is over the limit.
//
// cmd/cfgms-steward-launcher has a job object too. It lives in another binary,
// sets no limits and leaks its handle on purpose, so the code is not shared.
type processGuard struct{ job, process windows.Handle }

func guardProcess(p *os.Process, limits Limits) (*processGuard, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("create job object: %w", err)
	}
	g := &processGuard{job: job}
	if err := g.attach(p, limits); err != nil {
		g.close()
		return nil, err
	}
	return g, nil
}

func (g *processGuard) attach(p *os.Process, limits Limits) error {
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
				windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY |
				windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
				windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
			ActiveProcessLimit: 1,
		},
		ProcessMemoryLimit: uintptr(limits.MemoryBytes + limits.MemoryBytes/8),
	}
	if _, err := windows.SetInformationJobObject(g.job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil { // #nosec G103 -- Win32 struct
		return fmt.Errorf("set job limits: %w", err)
	}
	// os.Process keeps its own handle until Wait, so the id cannot be reused here.
	process, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(p.Pid)) // #nosec G115 -- a Windows pid is a DWORD
	if err != nil {
		return fmt.Errorf("open process: %w", err)
	}
	g.process = process
	if err := windows.AssignProcessToJobObject(g.job, process); err != nil {
		return fmt.Errorf("assign process to job: %w", err)
	}
	_, _, err = g.usage()
	return err
}

// jobAccounting is JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION.
type jobAccounting struct {
	_  [4]int64  // times
	_  [4]uint32 // counters
	io windows.IO_COUNTERS
}

// usage returns the highest private memory so far and the bytes the process wrote.
func (g *processGuard) usage() (memory, written int64, err error) {
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	if err := windows.QueryInformationJobObject(g.job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits)), nil); err != nil { // #nosec G103 -- Win32 struct
		return 0, 0, fmt.Errorf("measure memory: %w", err)
	}
	var info jobAccounting
	if err := windows.QueryInformationJobObject(g.job, windows.JobObjectBasicAndIoAccountingInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), nil); err != nil { // #nosec G103 -- Win32 struct
		return 0, 0, fmt.Errorf("measure written bytes: %w", err)
	}
	return int64(limits.PeakProcessMemoryUsed), int64(info.io.WriteTransferCount), nil // #nosec G115 -- byte counts
}

func (g *processGuard) kill() { _ = windows.TerminateJobObject(g.job, limitExitCode) }

func (g *processGuard) waitExit() { _, _ = windows.WaitForSingleObject(g.process, windows.INFINITE) }

func (g *processGuard) exited() bool {
	event, err := windows.WaitForSingleObject(g.process, 0)
	return err == nil && event == windows.WAIT_OBJECT_0
}

func (g *processGuard) close() {
	if g.process != 0 {
		_ = windows.CloseHandle(g.process)
	}
	_ = windows.CloseHandle(g.job)
}

// limitFromExit returns nil: no exit code of Windows names a limit.
func limitFromExit(*os.ProcessState) error { return nil }
