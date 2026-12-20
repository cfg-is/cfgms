// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"errors"

	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// ErrLauncherDeclarationManaged is returned when a general config write would set,
// change or drop a launcher declaration (steward.upgrade.desired_launcher_version and
// steward.upgrade.allow_launcher_downgrade). A declaration is written only through the
// launcher rollout API, which holds its own permission, passkey tap, approved-launcher
// check and audit (ADR-013 Amendment 1, point 4).
var ErrLauncherDeclarationManaged = errors.New("the launcher declaration is set only through the launcher rollout API")

// launcherDeclaration is the launcher declaration a config document holds.
type launcherDeclaration struct {
	version        string
	allowDowngrade bool
}

func launcherDeclarationOf(c *stewardtypes.StewardConfig) launcherDeclaration {
	if c == nil {
		return launcherDeclaration{}
	}
	return launcherDeclaration{
		version:        c.Steward.Upgrade.DesiredLauncherVersion,
		allowDowngrade: c.Steward.Upgrade.AllowLauncherDowngrade,
	}
}

func (d launcherDeclaration) set() bool { return d.version != "" || d.allowDowngrade }

// LauncherDeclarationSet reports whether c sets either launcher declaration field.
func LauncherDeclarationSet(c *stewardtypes.StewardConfig) bool {
	return launcherDeclarationOf(c).set()
}

// carryLauncherDeclaration applies the general-write rule to next, a document about to
// replace current (nil when nothing is stored). requested is the declaration the
// caller's document held before any carry-forward, so a retried atomic update judges
// the caller's request, not an earlier attempt's result. inherited is the steward's
// effective declaration (GET /stewards/{id}/config returns it), or the zero value.
//
// A requested declaration that is set and differs from the stored one is refused with
// ErrLauncherDeclarationManaged, except that when nothing is declared at this level a
// request equal to the inherited declaration is a read-back of the effective config and
// counts as not set. In every accepted case the stored declaration is carried into next,
// so a general write never sets, pins or drops one. A stored document that does not
// parse holds no declaration this rule can carry, and is replaced as before.
func carryLauncherDeclaration(current *cfgconfig.ConfigEntry, next *stewardtypes.StewardConfig, requested, inherited launcherDeclaration) error {
	stored := storedLauncherDeclaration(current)
	if requested.set() && requested != stored && (stored.set() || requested != inherited) {
		return ErrLauncherDeclarationManaged
	}
	next.Steward.Upgrade.DesiredLauncherVersion = stored.version
	next.Steward.Upgrade.AllowLauncherDowngrade = stored.allowDowngrade
	return nil
}

// refuseDeclaredLauncher is the delete check: a stored document that declares a launcher
// is refused with ErrLauncherDeclarationManaged. A document that does not parse holds
// no declaration the resolver could apply, and may be deleted.
func refuseDeclaredLauncher(current *cfgconfig.ConfigEntry) error {
	if storedLauncherDeclaration(current).set() {
		return ErrLauncherDeclarationManaged
	}
	return nil
}

// storedLauncherDeclaration is the launcher declaration the stored document current
// holds: the zero value when nothing is stored or the document does not parse.
func storedLauncherDeclaration(current *cfgconfig.ConfigEntry) launcherDeclaration {
	if current == nil {
		return launcherDeclaration{}
	}
	parsed := &stewardtypes.StewardConfig{}
	if yaml.Unmarshal(current.Data, parsed) != nil {
		return launcherDeclaration{}
	}
	return launcherDeclarationOf(parsed)
}

// effectiveLauncherDeclaration returns the launcher declaration in stewardID's effective
// configuration, resolved through the tenant hierarchy. It is resolved only when the
// caller's document sets one (requested); a resolution failure yields the zero value, so
// the write is judged against the stored declaration alone (fails closed).
func (s *ConfigurationServiceV2) effectiveLauncherDeclaration(ctx context.Context, tenantID, stewardID string, requested launcherDeclaration) launcherDeclaration {
	if !requested.set() || s.inheritanceResolver == nil {
		return launcherDeclaration{}
	}
	effective, err := s.inheritanceResolver.ResolveConfiguration(ctx, tenantID, stewardID)
	if err != nil || effective == nil {
		return launcherDeclaration{}
	}
	return launcherDeclarationOf(effective.Config)
}
