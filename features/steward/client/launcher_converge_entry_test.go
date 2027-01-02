// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Test entry point of a launcher convergence run for a declaration.
package client

import "context"

// observeDeclaration records desired, with no downgrade authorization, as the
// latest launcher declaration, unordered by config fetch. Production code
// observes a declaration only through observeFetched.
func (s *launcherConvergeState) observeDeclaration(desired string) {
	s.observeDeclarationAllowing(desired, false)
}

// observeDeclarationAllowing is observeDeclaration with the declaration's
// allow_launcher_downgrade.
func (s *launcherConvergeState) observeDeclarationAllowing(desired string, allowDowngrade bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observeLocked(desired, allowDowngrade)
}

// triggerLauncherConvergence observes desiredLauncherVersion and runs one
// launcher convergence for it, as a convergence tick does after it observed
// its stored config's declaration.
func (c *TransportClient) triggerLauncherConvergence(ctx context.Context, desiredLauncherVersion string, allowLauncherDowngrade bool) {
	c.launcherConverge.observeDeclarationAllowing(desiredLauncherVersion, allowLauncherDowngrade)
	c.convergeLauncher(ctx, desiredLauncherVersion, allowLauncherDowngrade)
}
