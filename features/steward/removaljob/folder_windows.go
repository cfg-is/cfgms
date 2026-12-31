// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"strings"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
)

const (
	copyName      = "cfgms-steward.exe"
	programFiles  = `C:\Program Files`
	defaultFolder = programFiles + `\CFGMS-Removal`
)

// checkParent accepts C:\Program Files as it is: Windows protects it and owns
// it as TrustedInstaller, which detachedjob.CheckTrustedDir does not accept as
// an owner. Every other parent must pass that check.
func checkParent(dir string) error {
	if strings.EqualFold(dir, programFiles) {
		return nil
	}
	return detachedjob.CheckTrustedDir(dir)
}

func validateExe(folder, exe string) error { return detachedjob.ValidateWindowsExe(folder, exe) }
