// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import "syscall"

// setParentDeathSignal makes the kernel kill a launcher the e2e test started
// when the test process dies, so a crashed test leaves no launcher behind.
func setParentDeathSignal(attr *syscall.SysProcAttr) { attr.Pdeathsig = syscall.SIGKILL }
