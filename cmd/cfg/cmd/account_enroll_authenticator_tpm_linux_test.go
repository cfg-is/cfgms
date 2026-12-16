// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build linux && cgo

package cmd

// cfg account create --enroll-authenticator --root-scope with a TPM-held authenticator
// (Epic #6825), against the real running controller of the approved-key journey and a
// software TPM (pkg/softauthn/tpmkey/tpmkeytest). Each refusal comes before the create:
// no account, no tap, and the local record unchanged.

import (
	"testing"

	"github.com/cfgis/cfgms/pkg/softauthn/tpmkey/tpmkeytest"
)

const sameHostRootAgent = "root-agent-tpm"

func TestAccountCreate_EnrollAuthenticatorRootAgentTPMRefusals(t *testing.T) {
	sim := startSimTPM(t, tpmkeytest.Options{})
	c := startJourneyController(t)
	c.setupJourney(t)
	runAgent(t, "create", sameHostRootAgent, "--key-provider", "tpm", "--url", c.base,
		"--rp-id", journeyRPID, "--origin", c.origin, "--ca-cert", c.caPath)

	run := func(t *testing.T) (string, error) {
		_, stderr, err := c.runAdmin(t, "account", "create", "--username", sameHostRootAgent, "--root-scope",
			"--permission", "workflow:list", "--enroll-authenticator", sameHostRootAgent)
		return stderr, err
	}

	t.Run("refused: the root agent setting is off", func(t *testing.T) {
		before := len(c.tapped())
		stderr, err := run(t)
		c.assertNothingCreated(t, before, sameHostRootAgent, stderr, err,
			"does not allow software authenticators for root agent accounts",
			"webauthn.allow_software_authenticators.root_agent_accounts")
		assertRecordUnchanged(t, sameHostRootAgent)
	})

	c.api.SetSoftwareAuthenticatorRootAgentAccounts(true)
	t.Cleanup(func() { c.api.SetSoftwareAuthenticatorRootAgentAccounts(false) })

	t.Run("refused: the TPM cannot be opened", func(t *testing.T) {
		useTPMOpener(t, noTPM)
		before := len(c.tapped())
		stderr, err := run(t)
		c.assertNothingCreated(t, before, sameHostRootAgent, stderr, err,
			`authenticator "`+sameHostRootAgent+`" needs its TPM and it cannot be opened`)
		assertRecordUnchanged(t, sameHostRootAgent)
	})

	t.Run("refused: the TPM has no endorsement key certificate", func(t *testing.T) {
		sim.UndefineEKCertificate(t)
		before := len(c.tapped())
		stderr, err := run(t)
		c.assertNothingCreated(t, before, sameHostRootAgent, stderr, err,
			`authenticator "`+sameHostRootAgent+`" cannot offer a TPM proof`, "endorsement key certificate")
		assertRecordUnchanged(t, sameHostRootAgent)
	})
}
