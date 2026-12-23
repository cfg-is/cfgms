// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"

	"golang.org/x/sys/unix"
)

// The launchd part of TestLiveFloorStewardFirstLauncherRollout.

// liveFloorDefinitionName is the service definition the floor install writes.
const liveFloorDefinitionName = liveDaemonDir + "/" + liveStewardLabel + ".plist"

// liveRestartReloadsDefinition: the guard restarts the loaded job with launchctl
// kickstart, and launchd keeps the arguments the job was loaded with, token
// included, until it next loads the plist (normally at the next boot). That is an
// accepted limit of RemoveLegacyRegistrationToken
// (cmd/steward/service/legacy_regtoken_darwin.go).
const liveRestartReloadsDefinition = false

// liveServiceDefinition is the content of the steward plist.
func liveServiceDefinition() (string, error) {
	b, err := os.ReadFile(liveFloorDefinitionName)
	return string(b), err
}

// livePrintPID matches the pid line of `launchctl print` for a running job. The
// job's own properties are indented by one tab; nested blocks by more.
var livePrintPID = regexp.MustCompile(`(?m)^\tpid = ([0-9]+)$`)

// liveServiceMainPID is the main process of the steward daemon.
func liveServiceMainPID() (int, error) {
	out, err := exec.Command("launchctl", "print", "system/"+liveStewardLabel).Output() // #nosec G204 -- test: fixed launchctl verb and label
	if err != nil {
		return 0, fmt.Errorf("launchctl print system/%s: %w", liveStewardLabel, err)
	}
	m := livePrintPID.FindSubmatch(out)
	if m == nil {
		return 0, fmt.Errorf("launchd reports no pid for system/%s", liveStewardLabel)
	}
	return strconv.Atoi(string(m[1]))
}

// liveInspectProcess reads the process pid from the kern.procargs2 sysctl. Its
// image is the path it was started from: launchd starts the launcher from the
// fixed path, which nothing writes after the guard's restart.
func liveInspectProcess(pid int) (liveProc, error) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return liveProc{}, fmt.Errorf("sysctl kern.procargs2 of process %d: %w", pid, err)
	}
	p, err := parseLiveProcArgs(raw)
	if err != nil {
		return liveProc{}, fmt.Errorf("process %d: %w", pid, err)
	}
	return p, nil
}

// parseLiveProcArgs parses a kern.procargs2 value: argc (a native 32-bit
// integer), the executable path, NUL padding, then argc NUL-terminated
// arguments (and the environment, which is not read).
func parseLiveProcArgs(raw []byte) (liveProc, error) {
	const argcSize = 4
	if len(raw) < argcSize {
		return liveProc{}, errors.New("kern.procargs2 is too short")
	}
	argc := int(int32(binary.NativeEndian.Uint32(raw))) //nolint:gosec // argc is a C int
	exe, rest, ok := bytes.Cut(raw[argcSize:], []byte{0})
	if !ok {
		return liveProc{}, errors.New("kern.procargs2 holds no executable path")
	}
	rest = bytes.TrimLeft(rest, "\x00")
	p := liveProc{exe: string(exe), image: string(exe)}
	for i := 0; i < argc; i++ {
		arg, tail, ok := bytes.Cut(rest, []byte{0})
		if !ok {
			return liveProc{}, fmt.Errorf("kern.procargs2 holds %d of %d arguments", i, argc)
		}
		p.args, rest = append(p.args, string(arg)), tail
	}
	return p, nil
}

// liveChildPIDs returns the processes whose parent is pid.
func liveChildPIDs(pid int) ([]int, error) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, fmt.Errorf("sysctl kern.proc.all: %w", err)
	}
	var children []int
	for i := range procs {
		if int(procs[i].Eproc.Ppid) == pid {
			children = append(children, int(procs[i].Proc.P_pid))
		}
	}
	return children, nil
}
