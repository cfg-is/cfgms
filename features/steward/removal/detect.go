// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package removal

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// controllerSigns are the files that show a controller on the host
// (cmd/controller/service), its data and the files of its upgrades
// (cfg controller upgrade) included.
func controllerSigns(in Input) []string {
	b := &builder{in: in}
	data := "/var/lib/cfgms"
	if in.GOOS == "windows" {
		data = filepath.Join(in.ProgramData, "cfgms")
	}
	return append(serviceSigns(in), b.path(data, "certs", "ca"), b.path(data, "storage"),
		b.path(data, "cutover.state.json"), b.path(data, "cutover.history.jsonl"))
}

func serviceSigns(in Input) []string {
	b := &builder{in: in}
	switch in.GOOS {
	case "windows":
		return []string{
			b.path(in.ProgramFiles, "CFGMS", "cfgms-controller.exe"),
			b.path(in.ProgramData, "cfgms", "controller.cfg"),
		}
	case "darwin":
		return []string{
			b.path("/Library/LaunchDaemons/com.cfgms.controller.plist"),
			b.path("/usr/local/bin/cfgms-controller"),
			b.path("/etc/cfgms/controller.cfg"),
		}
	default:
		return []string{
			b.path("/etc/systemd/system/cfgms-controller.service"),
			b.path("/usr/local/bin/cfgms-controller"),
			b.path("/etc/cfgms/controller.cfg"),
		}
	}
}

// ControllerInstalled reports whether a controller shares the host. A check that
// fails counts as yes, so nothing shared is removed on a guess.
func ControllerInstalled(in Input) bool {
	for _, p := range controllerSigns(in) {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	if in.GOOS != "windows" || in.Root != "" {
		return false
	}
	registered, err := controllerServiceRegistered()
	return registered || err != nil
}
