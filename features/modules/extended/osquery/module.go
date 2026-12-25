// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Package osquery runs read-only queries with the osquery binary of an
// ADR-006-compliant extended module bundle. Runner (run.go) runs one checked
// query inside hard limits and is the only code that starts osquery. The module
// uses it for the four curated fact domains host:cpu, host:memory, host:os and
// host:bios, matching the allowlist in features/steward/dna/fragments.go
// hostFactFragmentSpecs.
//
// Set() is permanently unimplemented.
//
// # Which binary is executed
//
// The only binary ever executed is the one carried by the installed,
// publisher-signed osquery bundle (ADR-006). Before every run it must pass
// PreExecVerifier.VerifyBeforeExec, lie in a folder tree only administrators can
// write, and have the SHA-256 compiled in for the pinned release (release.go).
// There is no host-install fallback path: the module never runs whatever osquery
// happens to be present at a well-known system location such as
// /usr/bin/osqueryi or /usr/local/bin/osqueryi. Those locations are outside CFGMS's control (unknown
// provenance and version, defeating pinnedVersion) and on some platforms are
// writable by non-root local users, which under the CFGMS threat model — where
// a steward runs privileged on a host that may be compromised — is a local
// privilege escalation into the steward's context.
//
// A module or Runner constructed without an Installation therefore fails closed
// with ErrNoVerifiedInstallation rather than falling back to any path.
package osquery

import (
	"context"
	"errors"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	stewardtrust "github.com/cfgis/cfgms/pkg/modules/trust"
)

// pinnedVersion is the osquery release this bundle ships. A version bump also
// needs new hashes in release.go. The scheduled dependency check reads this line.
//
// The pin is only meaningful because the executed binary comes from the signed
// bundle: a host-install path would run whatever version is installed there.
const pinnedVersion = "5.24.1"

// ErrNoVerifiedInstallation is returned when the module or Runner was built
// without an installed osquery bundle to verify against. It is a fail-closed
// error, never a signal to fall back to a host-installed osquery binary.
var ErrNoVerifiedInstallation = errors.New(
	"osquery: no verified bundle installation configured; refusing to execute any binary")

// Installation identifies the installed osquery bundle whose binary this module
// executes, together with the trust policy to enforce against it.
//
// Root is the directory the bundle was installed into; Bundle is the ADR-006
// bundle record (manifest, os-arch keyed binary paths, publisher signatures,
// signed content hash) describing what should be there. TrustMode is the
// steward.cfg module_trust.mode in force, and AdditionalPublishers are the
// operator-configured publisher names from module_trust.additional_publishers
// (resolved to key material by PreExecVerifier.VerifyBeforeExec when TrustMode
// is strict).
//
// CheckTree reports an error when anyone but an administrator can write in the
// folder tree it is given. It is required: with nil nothing is run. The
// module-tree check of the steward (features/steward/modules/install) fits; this
// package cannot import it, because the controller imports this package.
//
// WorkRoot is the folder, as an absolute path, below which each run gets a
// private folder. It must be a folder of the steward in which no other user can
// rename or delete entries.
//
// CheckParents reports an error when another user can put another folder in the
// place of the path it is given. It is required like CheckTree. In production it is
// the function CheckParents of this package; only tests, whose folders lie in a
// folder that everyone can write to, change it.
//
// The zero value carries no bundle, so a module built from it fails closed.
type Installation struct {
	Bundle               *bundle.Bundle
	Root                 string
	TrustMode            stewardtrust.TrustMode
	AdditionalPublishers []string
	CheckTree            func(root string) error
	WorkRoot             string
	CheckParents         func(path string) error
}

// osqueryModule implements modules.Module for read-only host fact observation.
// osquery is never a managed authority — it observes the four curated host:*
// fact domains (host:cpu, host:memory, host:os, host:bios) and never converges
// resource state.
type osqueryModule struct {
	runner *Runner
}

// New returns an osquery module that executes the binary carried by the
// installed, publisher-signed bundle described by install. Every check of the
// binary is repeated before every query.
func New(install Installation) modules.Module {
	return &osqueryModule{runner: NewRunner(install)}
}

// IsActiveAndHealthy returns true if the installed binary passes every check that
// Run makes before a start, without spawning any process. Used by the DNA
// collector's per-cycle source-selection gate (Issue #3565, ADR-017 Amendment 3).
//
// Returns false when no installation is configured (ErrNoVerifiedInstallation)
// or when any check fails.
func (m *osqueryModule) IsActiveAndHealthy() bool {
	_, err := m.runner.verifiedBinPath(m.runner.install)
	return err == nil
}

// Get returns the current host facts for the requested kind from osquery.
// Supported kinds: "host:cpu", "host:memory", "host:os", "host:bios".
// Returns an error for unknown kinds. Fails closed on zero osquery rows.
//
// The four kinds share one Runner, so a call during another one returns ErrBusy.
func (m *osqueryModule) Get(ctx context.Context, kind string) (modules.ConfigState, error) {
	return getHostFact(ctx, m.runner, kind)
}

// Set permanently returns ErrNotImplemented — osquery is a read-only observer
// and is never a managed authority that converges resource state. This is an
// architectural invariant of the osquery epic, not a temporary stub.
func (m *osqueryModule) Set(_ context.Context, _ string, _ modules.ConfigState) error {
	return modules.ErrNotImplemented
}
