// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package osquery

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// cpuGrace is the processor time a query gets above its time limit.
const cpuGrace = 2 * time.Second

// processGuard holds the limits of one running process.
//
// The kernel enforces memory, the size of each file and processor time. The last
// one ends a process that is left alone because the steward died. The sum over
// all files is measured, because the kernel limits only each single file.
type processGuard struct{ pid int }

func guardProcess(p *os.Process, limits Limits) (*processGuard, error) {
	cpu := uint64((limits.Timeout + cpuGrace + time.Second - 1) / time.Second) // #nosec G115 -- positive
	memory, file := uint64(limits.MemoryBytes), uint64(limits.TempBytes)       // #nosec G115 -- positive
	for _, l := range []struct {
		name     string
		resource int
		value    unix.Rlimit
	}{
		{"memory", unix.RLIMIT_DATA, unix.Rlimit{Cur: memory, Max: memory}},
		{"temporary files", unix.RLIMIT_FSIZE, unix.Rlimit{Cur: file, Max: file}},
		// Not 0: with 0 the kernel still sends a dump to a core_pattern program,
		// and the dump holds the answer. 1 stops that too, see core(5).
		{"core dump", unix.RLIMIT_CORE, unix.Rlimit{Cur: 1, Max: 1}},
		// One second between the two, so the signal names the limit.
		{"processor time", unix.RLIMIT_CPU, unix.Rlimit{Cur: cpu, Max: cpu + 1}},
	} {
		if err := unix.Prlimit(p.Pid, l.resource, &l.value, nil); err != nil {
			return nil, fmt.Errorf("%s: %w", l.name, err)
		}
	}
	g := &processGuard{pid: p.Pid}
	if _, _, err := g.usage(); err != nil {
		return nil, err
	}
	return g, nil
}

// usage returns the bytes the process wrote. Memory is 0: the kernel enforces it.
func (g *processGuard) usage() (memory, written int64, err error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", g.pid))
	if err != nil {
		return 0, 0, fmt.Errorf("measure written bytes: %w", err)
	}
	for lines := bufio.NewScanner(bytes.NewReader(data)); lines.Scan(); {
		if value, ok := bytes.CutPrefix(lines.Bytes(), []byte("wchar: ")); ok {
			written, err = strconv.ParseInt(string(value), 10, 64)
			return 0, written, err
		}
	}
	return 0, 0, errors.New("measure written bytes: no counter")
}

func (g *processGuard) close() {}
