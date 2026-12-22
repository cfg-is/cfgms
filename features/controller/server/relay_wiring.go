// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/api"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/pkg/controlplane/signerchain"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// relaySources are the signer, signing-version source, signer-chain builder and
// fencing-term source the job dispatcher signs, chains and stamps its commands
// with. The relay handler is given the same ones, so a relay_response carries a
// signature from the same signer over the same payload version, the same signer
// chain and the same term as a dispatcher command to that steward.
type relaySources struct {
	signer   signature.Signer
	versions controlplaneTypes.SigningVersionSource
	chains   *signerchain.SignerChainBuilder
	terms    api.RelayTermSource
}

// newRelayHandler builds the script API relay handler: the run manager holds the
// per-run grants, the full API router serves the relayed request (so the relay
// principal passes authenticationMiddleware) and the dispatcher supplies the
// operator-origin marker. It returns nil when the controller has no transport,
// and therefore nothing to relay on.
//
// The handler answers on the node-local control plane: a relay_request event
// arrives on the node holding the steward's stream, which is also where the
// answer has to be sent.
func (s *Server) newRelayHandler(runManager *controllerrun.Manager) *api.RelayHandler {
	if s.controlPlane == nil || s.jobDispatcher == nil || runManager == nil {
		return nil
	}
	h := api.NewRelayHandler(s.controlPlane, runManager, s.httpServer.GetRouter(), s.relaySources.signer, s.logger)
	h.SetSigningVersionSource(s.relaySources.versions)
	h.SetSignerChains(s.relaySources.chains)
	h.SetTermSource(s.relaySources.terms)
	h.SetRunPermissionFilter(s.httpServer)
	h.SetRunOriginChecker(s.httpServer)
	// The predicate the dispatcher is given; nil (refuse all) when none was built.
	h.SetLockdownChecker(s.lockdown)
	return h
}
