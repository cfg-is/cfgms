// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package osquery

import (
	"fmt"
	"os"
	"sync"

	"github.com/ebitengine/purego"
)

const (
	libSystemPath = "/usr/lib/libSystem.B.dylib"
	// rusageInfoV4Flavor is RUSAGE_INFO_V4 of <sys/resource.h>.
	rusageInfoV4Flavor = 4
)

// rusageInfoV4 is struct rusage_info_v4 of <sys/resource.h>.
type rusageInfoV4 struct {
	uuid                 [16]byte
	_                    [7]uint64 // user_time .. resident_size
	physFootprint        uint64
	_                    [8]uint64 // proc_start_abstime .. child_elapsed_abstime
	_                    [2]uint64 // diskio_bytesread, diskio_byteswritten
	_                    [9]uint64 // cpu_time_qos_default .. serviced_system_time
	logicalWrites        uint64
	lifetimeMaxFootprint uint64
	_                    [6]uint64 // instructions .. runnable_time
}

// procPidRusage resolves proc_pid_rusage(3) once. It is called through purego so
// that the darwin steward keeps building with CGO_ENABLED=0.
var procPidRusage = sync.OnceValues(func() (fn func(pid, flavor int32, info *rusageInfoV4) int32, err error) {
	defer func() {
		// purego panics on an unresolvable symbol.
		if r := recover(); r != nil {
			fn, err = nil, fmt.Errorf("resolve proc_pid_rusage: %v", r)
		}
	}()
	lib, err := purego.Dlopen(libSystemPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	if err != nil {
		return nil, fmt.Errorf("load libSystem: %w", err)
	}
	purego.RegisterLibFunc(&fn, lib, "proc_pid_rusage")
	return fn, nil
})

// processGuard holds the limits of one running process. macOS lets nobody limit
// another process, so memory and written bytes are measured and the process is
// killed when it is over a limit.
type processGuard struct{ pid int }

func guardProcess(p *os.Process, _ Limits) (*processGuard, error) {
	g := &processGuard{pid: p.Pid}
	if _, _, err := g.usage(); err != nil {
		return nil, err
	}
	return g, nil
}

// usage returns the highest physical footprint so far and the bytes written to
// files.
func (g *processGuard) usage() (memory, written int64, err error) {
	rusage, err := procPidRusage()
	if err != nil {
		return 0, 0, err
	}
	var info rusageInfoV4
	if rc := rusage(int32(g.pid), rusageInfoV4Flavor, &info); rc != 0 { // #nosec G115 -- a pid fits int32
		return 0, 0, fmt.Errorf("proc_pid_rusage returned %d", rc)
	}
	return int64(max(info.physFootprint, info.lifetimeMaxFootprint)), int64(info.logicalWrites), nil // #nosec G115 -- byte counts
}

func (g *processGuard) close() {}
