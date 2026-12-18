// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/modules/trust"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Exports for the external test package api_test. The launcher rollout flow test
// (launcher_rollout_flow_test.go) runs a whole controller, which it can only build
// from features/controller/server, a package that imports this one; it drives the
// launcher routes of that controller's API server with the in-package fixtures
// below, so the publisher key, the approving person and the dispatching person are
// the ones every launcher route test here uses.

// LauncherFlowTenant is the tenant the driver publishes launchers in and whose
// stewards its dispatcher may declare a launcher for.
const LauncherFlowTenant = approveTestTenant

// LauncherRolloutDriver drives the real launcher publish, approve and rollout
// routes of a Server behind the real permission middleware.
type LauncherRolloutDriver struct {
	f *launcherRolloutFixture
}

// NewLauncherRolloutDriver wires a test publisher key into srv (the key publish
// verifies launcher signatures with) and registers the launcher and launcher
// rollout routes on a router of its own over srv.
func NewLauncherRolloutDriver(t *testing.T, srv *Server) *LauncherRolloutDriver {
	t.Helper()
	return &LauncherRolloutDriver{
		f: launcherRolloutFixtureOn(launcherFixtureOn(newApproveFixtureOn(t, srv, newStewardBinaryFixture(t)))),
	}
}

// PublisherTrustStore holds the test publisher key. A steward given it verifies
// a launcher download against the key the controller verified the publish with.
func (d *LauncherRolloutDriver) PublisherTrustStore() trust.TrustStore {
	return d.f.fix.store
}

// PublisherPublicKeyBase64 is the test publisher's Ed25519 public key in the
// standard base64 form a release build bakes into the steward
// (pkg/modules/trust.cfgmsPublisherPublicKey).
func (d *LauncherRolloutDriver) PublisherPublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(d.f.fix.pub)
}

// PublishLauncher publishes content, signed with the test publisher key, as the
// launcher of version for platform/arch in LauncherFlowTenant.
func (d *LauncherRolloutDriver) PublishLauncher(version, platform, arch string, content []byte) *httptest.ResponseRecorder {
	return d.f.publishLauncher(version, platform, arch, content, d.f.fix.signLauncher(content, version, platform, arch), false)
}

// ApproveLauncher approves the published launcher content as a person with a
// presence tap.
func (d *LauncherRolloutDriver) ApproveLauncher(version, platform, arch string, content []byte) *httptest.ResponseRecorder {
	return d.f.approveLauncher(approverPrincipal("alice"), version, platform, arch, hexSHA256(content))
}

// StartLauncherRollout declares version for stewardID through POST
// /api/v1/launcher-rollout as a person with the dispatch permission and a tap.
func (d *LauncherRolloutDriver) StartLauncherRollout(stewardID, version string) *httptest.ResponseRecorder {
	body, err := json.Marshal(launcherRolloutRequest{StewardID: stewardID, Version: version})
	require.NoError(d.f.t, err)
	return d.f.start(string(body))
}

// ConfigUpdateDeliveries returns the durable config-update delivery records
// (sync_config) the controller holds for stewardID.
func (d *LauncherRolloutDriver) ConfigUpdateDeliveries(stewardID string) []*business.CommandRecord {
	d.f.t.Helper()
	require.NotNil(d.f.t, d.f.srv.commandStore, "the controller has a command store")
	recs, err := d.f.srv.commandStore.ListCommandRecords(context.Background(), &business.CommandFilter{StewardID: stewardID})
	require.NoError(d.f.t, err)
	var out []*business.CommandRecord
	for _, r := range recs {
		if r.Type == string(controlplaneTypes.CommandSyncConfig) {
			out = append(out, r)
		}
	}
	return out
}

// CIError prints msg as a GitHub Actions error annotation titled title (nothing
// outside GitHub Actions), for failure details a test in package api_test must
// make readable without the job log.
func CIError(title, msg string) { ciError(title, msg) }
