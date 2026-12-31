// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/cfgis/cfgms/features/steward/removal"
)

// The removal by hand removes the job's files under the names the job has.
func TestTheFootprintNamesTheJobsFiles(t *testing.T) {
	temp := tempPrefix + "123"
	for goos, want := range map[string][]string{
		"linux":   {"cfgms-removal", systemdUnit + ".service", temp},
		"darwin":  {"cfgms-removal", launchdLabel + ".plist", temp},
		"windows": {"CFGMS-Removal"},
	} {
		in := removal.Input{GOOS: goos, ProgramData: "data", ProgramFiles: "files", SystemRoot: "system"}
		without := removal.Compute(in)
		in.RemovalJob = true
		added := removal.Compute(in).Entries
		for _, name := range want {
			assert.True(t, covers(added, name), "%s: %s", goos, name)
			assert.False(t, covers(without.Entries, name), "%s: the job's own removal lists %s", goos, name)
		}
	}
}

func covers(entries []removal.Entry, name string) bool {
	for _, e := range entries {
		if filepath.Base(e.Path()) == name || (e.Names != nil && e.Names.MatchString(name)) {
			return true
		}
	}
	return false
}
