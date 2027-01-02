// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/shirou/gopsutil/v3/process"
)

// agentNames are the file names of the programs that are a running steward, as
// they are installed. A name that starts with agentPrefix is one too: a download
// is named after its platform (cfgms-steward-amd64), the bundled launcher
// cfgms-steward-launcher.
var agentNames = []string{"cfgms-steward", "cfgms-launcher"}

const agentPrefix = "cfgms-steward-"

// RunningAgents lists the other privileged steward and launcher processes of
// this host. An ordinary user's own process of the same name does not count.
func RunningAgents() ([]int32, error) {
	processes, err := process.Processes()
	if err != nil {
		return nil, fmt.Errorf("list the running processes: %w", err)
	}
	var pids []int32
	for _, p := range processes {
		if int(p.Pid) == os.Getpid() {
			continue
		}
		name, err := p.Name()
		if err != nil {
			continue // the process has ended
		}
		if isAgent(name) && privileged(p) && runsAgentFile(p) {
			pids = append(pids, p.Pid)
		}
	}
	return pids, nil
}

// isAgent reports whether name, the file name of a running program, is a steward
// or a launcher.
func isAgent(name string) bool {
	if ext := filepath.Ext(name); strings.EqualFold(ext, ".exe") {
		name = strings.ToLower(strings.TrimSuffix(name, ext))
	}
	return slices.Contains(agentNames, name) || strings.HasPrefix(name, agentPrefix)
}
