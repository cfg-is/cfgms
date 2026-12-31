// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package removaljob

import "github.com/cfgis/cfgms/features/steward/detachedjob"

const (
	copyName      = "cfgms-steward"
	defaultFolder = "/opt/cfgms-removal"
)

func checkParent(dir string) error { return detachedjob.CheckTrustedDir(dir) }

func validateExe(folder, exe string) error { return detachedjob.ValidatePOSIXExe(folder, exe) }
