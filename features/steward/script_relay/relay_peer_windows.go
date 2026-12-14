// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//go:build windows

package scriptrelay

import (
	"errors"
	"fmt"
	"net"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// The peer rule on Windows: the process that connected the pipe (its id read
// with GetNamedPipeClientProcessId, never from the request) must be a member of
// the run's Job Object. The executor assigns the script's root process to the
// job while it is still suspended, so it and every process it starts belong to
// the job, and nothing else does. Process ids are reused, so the peer must
// also have been created no later than the connection was accepted; a later
// one holds a reused id, not the process that connected.

var (
	modKernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procIsProcessInJob = modKernel32.NewProc("IsProcessInJob")
)

var (
	errNoJob      = errors.New("the script process has no job object")
	errPeerReused = errors.New("the peer process started after the connection was accepted")
	errNotInJob   = errors.New("the peer process is not in the script's job object")
)

// processRoot holds the relay's own duplicate of the run's job handle, so it
// stays valid after the executor releases its handle.
type processRoot struct {
	job windows.Handle
}

// newProcessRoot duplicates the job handle the executor reported. A run without
// a job cannot be checked, so it is an error: every connection is refused. The
// user id argument is unused on Windows, where job membership decides.
func newProcessRoot(p script.StartedProcess, _ int) (*processRoot, error) {
	if p.Job == 0 {
		return nil, errNoJob
	}
	self := windows.CurrentProcess()
	var dup windows.Handle
	if err := windows.DuplicateHandle(self, windows.Handle(p.Job), self, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, fmt.Errorf("duplicate the job handle: %w", err)
	}
	return &processRoot{job: dup}, nil
}

// close releases the duplicated job handle.
func (p *processRoot) close() {
	if p.job != 0 {
		_ = windows.CloseHandle(p.job)
		p.job = 0
	}
}

// admits returns nil when the process that connected conn is a member of the
// run's job and was created no later than acceptedAt.
func (p *processRoot) admits(conn net.Conn, acceptedAt uint64) error {
	f, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("the connection has no pipe handle")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		return fmt.Errorf("read the peer process id: %w", err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("open the peer process: %w", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return fmt.Errorf("read the peer process start time: %w", err)
	}
	if filetimeValue(creation) > acceptedAt {
		return errPeerReused
	}
	in, err := isProcessInJob(h, p.job)
	if err != nil {
		return fmt.Errorf("check the peer process job: %w", err)
	}
	if !in {
		return errNotInJob
	}
	return nil
}

// isProcessInJob reports whether process is a member of job. job must not be
// 0: IsProcessInJob with a NULL job asks about any job.
func isProcessInJob(process, job windows.Handle) (bool, error) {
	if job == 0 {
		return false, errNoJob
	}
	// result is the BOOL output parameter of the Win32 call.
	var result int32
	r1, _, callErr := procIsProcessInJob.Call(uintptr(process), uintptr(job), uintptr(unsafe.Pointer(&result))) //nolint:gosec // output parameter of the Win32 call
	if r1 == 0 {
		return false, callErr
	}
	return result != 0, nil
}

// filetimeValue returns ft as one 100-nanosecond count.
func filetimeValue(ft windows.Filetime) uint64 {
	return uint64(ft.HighDateTime)<<32 | uint64(ft.LowDateTime)
}

// peerClockNow returns the current time as a FILETIME count, the unit of a
// process's creation time.
func peerClockNow() uint64 {
	return filetimeValue(windows.NsecToFiletime(time.Now().UnixNano()))
}
