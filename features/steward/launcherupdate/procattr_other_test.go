// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !linux && !windows

package launcherupdate

import "syscall"

// setParentDeathSignal has no equivalent outside Linux; there the steward
// stand-in (fakeproc) still exits on its own once re-parented.
func setParentDeathSignal(*syscall.SysProcAttr) {}
