// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Issue #6806: a steward-certificate route must accept a steward on every controller
// node of a cluster, not only on the node holding the steward in its live registry.
// A node that does not hold the steward resolves it from the shared durable steward
// store, with the same terminal-status and revocation bars.

// peerNodes is a two-node cluster: one CA and revocation store (one certificate
// manager), one shared steward store, and an approved binary published on node B.
type peerNodes struct {
	nodeA, nodeB *Server
	store        business.StewardStore
	content      []byte
	path         string
}

func setupPeerNodes(t *testing.T) peerNodes {
	t.Helper()
	nodeA, _ := setupStewardBinaryDownloadServer(t, nil)
	nodeB, fixB := setupStewardBinaryDownloadServer(t, nil)
	nodeB.certManager = nodeA.certManager

	st := wireSharedStewardStore(t, nodeA)
	nodeB.SetStewardStore(st)
	nodeB.controllerService.SetStewardStore(st)

	content := []byte("peer-node-steward-binary-bytes")
	publishAndApprove(t, nodeB, fixB, authDownloadTenant, authDownloadVersion, content)
	return peerNodes{
		nodeA:   nodeA,
		nodeB:   nodeB,
		store:   st,
		content: content,
		path:    authDownloadPath(authDownloadVersion, authDownloadTenant),
	}
}

// registerOnNodeA registers a steward through node A, gives it a durable record with
// status, and asserts node B does not hold it in its live registry.
func (p peerNodes) registerOnNodeA(t *testing.T, id string, status business.StewardStatus) testSteward {
	t.Helper()
	ts := newTestSteward(t, p.nodeA, id, "client-1")
	seedSteward(t, p.store, &business.StewardRecord{ID: id, TenantID: "client-1", Status: status})
	_, known := p.nodeB.controllerService.GetStewardInfo(id)
	require.False(t, known, "precondition: steward %q is not in node B's live registry", id)
	return ts
}

func TestStewardBinaryAuthenticated_PeerNodeServesStewardRegisteredElsewhere(t *testing.T) {
	p := setupPeerNodes(t)
	steward := p.registerOnNodeA(t, "steward-peer-accepted", business.StewardStatusActive)

	rec := serveRequest(p.nodeB, steward.download(p.path))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, p.content, rec.Body.Bytes())
}

func TestStewardBinaryAuthenticated_PeerNodeRefusals(t *testing.T) {
	p := setupPeerNodes(t)

	unregistered := newUnregisteredTestSteward(t, p.nodeA, "steward-peer-unregistered")
	_, known := p.nodeB.controllerService.GetStewardInfo(unregistered.id)
	require.False(t, known, "precondition: unregistered steward is not in node B's live registry")

	revokedCert := p.registerOnNodeA(t, "steward-peer-revoked-cert", business.StewardStatusActive)
	require.NoError(t, p.nodeB.certManager.Revoke(revokedCert.serial))

	noTenant := newUnregisteredTestSteward(t, p.nodeA, "steward-peer-no-tenant")
	seedSteward(t, p.store, &business.StewardRecord{ID: noTenant.id, Status: business.StewardStatusActive})

	cases := map[string]testSteward{
		"no durable record":           unregistered,
		"active record, no tenant":    noTenant,
		"durable record deregistered": p.registerOnNodeA(t, "steward-peer-deregistered", business.StewardStatusDeregistered),
		"durable record revoked":      p.registerOnNodeA(t, "steward-peer-revoked", business.StewardStatusRevoked),
		"active record, revoked cert": revokedCert,
	}
	for name, st := range cases {
		t.Run(name, func(t *testing.T) {
			rec := serveRequest(p.nodeB, st.download(p.path))
			assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.False(t, bytes.Contains(rec.Body.Bytes(), p.content), "refusal must not carry binary bytes")
		})
	}
}

func TestStewardRevocationManifest_PeerNodeServesStewardRegisteredElsewhere(t *testing.T) {
	server, certMgr := setupManifestServerWithoutAccount(t)
	st := wireSharedStewardStore(t, server)

	const peerID = "steward-manifest-peer"
	seedSteward(t, st, &business.StewardRecord{ID: peerID, TenantID: "client-1", Status: business.StewardStatusActive})
	_, known := server.controllerService.GetStewardInfo(peerID)
	require.False(t, known, "precondition: steward is known only from the durable store")

	rec, _ := getStewardRevocationManifest(t, server, certMgr, peerID)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	const unknownID = "steward-manifest-unknown"
	_, known = server.controllerService.GetStewardInfo(unknownID)
	require.False(t, known, "precondition: unknown steward has no live entry")
	rec, _ = getStewardRevocationManifest(t, server, certMgr, unknownID)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
}
