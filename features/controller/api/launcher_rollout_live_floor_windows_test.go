// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api_test

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// The Service Control Manager part of TestLiveFloorStewardFirstLauncherRollout.

// liveFloorDefinitionName is the service definition the floor install writes.
const liveFloorDefinitionName = "the SCM binary path of service " + liveStewardService

// liveRestartReloadsDefinition: the SCM starts the launcher from the binary path
// of the service at each start, so the guard's restart uses the new arguments.
const liveRestartReloadsDefinition = true

// liveBuildFloor builds the floor steward and launcher from the tag's tree src
// into outDir, publisherKey baked in, and returns the build output. It uses the
// go build recipe of the floor's own release script for Windows
// (scripts/release/build-reproducible.sh in the tag: CGO off, -trimpath, the
// public-beta profile), without the commit, date and Go version stamps;
// scripts/compat/build-tag-steward.sh, which the other platforms use, needs make
// and writes binaries without .exe. src is not written.
func liveBuildFloor(src, tag, outDir, publisherKey string, env []string) (string, error) {
	const module = "github.com/cfgis/cfgms"
	common := "-s -w -X " + module + "/pkg/version.Version=" + tag
	output := ""
	for _, b := range []liveBuild{
		{out: filepath.Join(outDir, "cfgms-steward-launcher.exe"), pkg: "./cmd/cfgms-steward-launcher", ldflags: common},
		{out: filepath.Join(outDir, "cfgms-steward.exe"), pkg: "./cmd/steward", ldflags: common +
			" -X main.SecurityProfile=public-beta -X " + module + "/pkg/modules/trust.cfgmsPublisherPublicKey=" + publisherKey},
	} {
		out, err := liveBuildFloorBinary(src, b, env)
		output += out
		if err != nil {
			return output, fmt.Errorf("go build %s: %w", b.pkg, err)
		}
	}
	return output, nil
}

// liveBuildFloorBinary runs one go build in the floor tree, bounded.
func liveBuildFloorBinary(src string, b liveBuild, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), liveBuildTimeout)
	defer cancel()
	// #nosec G204 -- the go tool with fixed package paths; the tag has release-tag characters only (checkFloorSource).
	cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", b.ldflags, "-o", b.out, b.pkg)
	cmd.Dir = src
	cmd.Env = append(append([]string(nil), env...), "CGO_ENABLED=0", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// withLiveService runs fn on the steward service.
func withLiveService(fn func(*mgr.Service) error) error {
	scm, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service control manager: %w", err)
	}
	defer func() { _ = scm.Disconnect() }()
	s, err := scm.OpenService(liveStewardService)
	if err != nil {
		return fmt.Errorf("open service %s: %w", liveStewardService, err)
	}
	defer func() { _ = s.Close() }()
	return fn(s)
}

// liveServiceDefinition is the SCM binary path of the steward service.
func liveServiceDefinition() (string, error) {
	path := ""
	err := withLiveService(func(s *mgr.Service) error {
		cfg, err := s.Config()
		path = cfg.BinaryPathName
		return err
	})
	return path, err
}

// liveServiceMainPID is the process of the steward service.
func liveServiceMainPID() (int, error) {
	pid := 0
	err := withLiveService(func(s *mgr.Service) error {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("query service %s: %w", liveStewardService, err)
		}
		if st.ProcessId == 0 {
			return fmt.Errorf("service %s has no process (state %d)", liveStewardService, st.State)
		}
		pid = int(st.ProcessId)
		return nil
	})
	return pid, err
}

// liveInspectProcess reads the image path and the command line of process pid.
// The SCM starts the launcher from the fixed path, which nothing writes after
// the guard's restart, so the image path reads the bytes it runs.
func liveInspectProcess(pid int) (liveProc, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)) //nolint:gosec // a process ID the OS returned
	if err != nil {
		return liveProc{}, fmt.Errorf("open process %d: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(h) }()

	name := make([]uint16, windows.MAX_LONG_PATH)
	size := uint32(len(name)) //nolint:gosec // a constant length
	if err := windows.QueryFullProcessImageName(h, 0, &name[0], &size); err != nil {
		return liveProc{}, fmt.Errorf("image path of process %d: %w", pid, err)
	}
	commandLine, err := liveCommandLine(h)
	if err != nil {
		return liveProc{}, fmt.Errorf("command line of process %d: %w", pid, err)
	}
	args, err := windows.DecomposeCommandLine(commandLine)
	if err != nil {
		return liveProc{}, fmt.Errorf("split the command line of process %d: %w", pid, err)
	}
	exe := windows.UTF16ToString(name[:size])
	return liveProc{exe: exe, image: exe, args: args}, nil
}

// liveCommandLine is the command line of the process h: a UNICODE_STRING
// followed by the characters it points at.
func liveCommandLine(h windows.Handle) (string, error) {
	// A UNICODE_STRING holds at most 64 KiB. uint64 elements align the header.
	buf := make([]uint64, (64<<10)/8+4)
	size := uint32(len(buf) * 8) //nolint:gosec // a constant length
	if err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), size, &size); err != nil {
		return "", err
	}
	return (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String(), nil
}

// liveChildPIDs returns the processes whose parent is pid.
func liveChildPIDs(pid int) ([]int, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("list the processes: %w", err)
	}
	defer func() { _ = windows.CloseHandle(snap) }()
	var children []int
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snap, &entry); err == nil; err = windows.Process32Next(snap, &entry) {
		if int(entry.ParentProcessID) == pid {
			children = append(children, int(entry.ProcessID))
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, fmt.Errorf("list the processes: %w", err)
	}
	return children, nil
}
