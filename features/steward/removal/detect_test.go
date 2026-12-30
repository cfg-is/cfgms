// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestControllerDetection(t *testing.T) {
	signs := map[string][]string{
		"linux":   {"/etc/systemd/system/cfgms-controller.service", "/usr/local/bin/cfgms-controller", "/etc/cfgms/controller.cfg", "/var/lib/cfgms/certs/ca/ca.crt", "/var/lib/cfgms/storage/x", "/var/lib/cfgms/cutover.state.json", "/var/lib/cfgms/cutover.history.jsonl"},
		"darwin":  {"/Library/LaunchDaemons/com.cfgms.controller.plist", "/usr/local/bin/cfgms-controller", "/etc/cfgms/controller.cfg", "/var/lib/cfgms/certs/ca/ca.crt", "/var/lib/cfgms/storage/x", "/var/lib/cfgms/cutover.state.json", "/var/lib/cfgms/cutover.history.jsonl"},
		"windows": {"/Program Files/CFGMS/cfgms-controller.exe", "/ProgramData/cfgms/controller.cfg", "/ProgramData/cfgms/certs/ca/ca.crt", "/ProgramData/cfgms/storage/x", "/ProgramData/cfgms/cutover.state.json", "/ProgramData/cfgms/cutover.history.jsonl"},
	}
	for goos, paths := range signs {
		assert.False(t, ControllerInstalled(testInput(goos, t.TempDir(), false)), goos)
		for _, p := range paths {
			root := t.TempDir()
			seed(t, root, []string{p})
			assert.True(t, ControllerInstalled(testInput(goos, root, false)), "%s: %s", goos, p)
		}
	}
}

func TestFailedDetectionCountsAsShared(t *testing.T) {
	// A NUL byte makes every check fail on every OS, rather than report absence.
	assert.True(t, ControllerInstalled(testInput("linux", "bad\x00root", false)))
}
