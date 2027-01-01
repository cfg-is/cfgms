// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"bytes"
	"fmt"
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
	t.Parallel()
	p := setupPeerNodes(t)
	steward := p.registerOnNodeA(t, "steward-peer-accepted", business.StewardStatusActive)

	rec := serveRequest(p.nodeB, steward.download(p.path))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, p.content, rec.Body.Bytes())
}

func TestStewardBinaryAuthenticated_PeerNodeRefusals(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

// TestStewardCertificateRoutes_EntryOnNodeAndRecord: a steward with an active entry on the
// node is served or refused by its durable record, and by the entry when no record exists.
func TestStewardCertificateRoutes_EntryOnNodeAndRecord(t *testing.T) {
	t.Parallel()
	server, fix := setupStewardBinaryDownloadServer(t, nil)
	ensureSharedSigningCertificate(t, server.certManager)
	store := wireSharedStewardStore(t, server)
	content := []byte("entry-and-record-steward-binary-bytes")
	publishAndApprove(t, server, fix, authDownloadTenant, authDownloadVersion, content)
	path := authDownloadPath(authDownloadVersion, authDownloadTenant)
	unreadable := unreadableStewardStore{StewardStore: store}

	cases := []struct {
		name   string
		store  business.StewardStore
		record business.StewardStatus // empty: no record
		want   int
	}{
		{"active record", store, business.StewardStatusActive, http.StatusOK},
		{"deregistered record", store, business.StewardStatusDeregistered, http.StatusForbidden},
		{"active record, read fails", unreadable, business.StewardStatusActive, http.StatusForbidden},
		{"deregistered record, read fails", unreadable, business.StewardStatusDeregistered, http.StatusForbidden},
		{"no record", store, "", http.StatusOK},
		{"no store", nil, "", http.StatusOK},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("steward-entry-and-record-%d", i)
			steward := newTestSteward(t, server, id, "client-1")
			if tc.record != "" {
				seedSteward(t, store, &business.StewardRecord{ID: id, TenantID: "client-1", Status: tc.record})
			}
			info, known := server.controllerService.GetStewardInfo(id)
			require.True(t, known, "precondition: the node has an entry")
			require.Equal(t, "active", info.Status, "precondition: the entry is active")
			server.SetStewardStore(tc.store)

			manifest, _ := getStewardRevocationManifest(t, server, server.certManager, id)
			assert.Equal(t, tc.want, manifest.Code, "manifest: %s", manifest.Body.String())

			download := serveRequest(server, steward.download(path))
			assert.Equal(t, tc.want, download.Code, "download")
			assert.Equal(t, tc.want == http.StatusOK, bytes.Equal(download.Body.Bytes(), content), "download body")
		})
	}
}
