// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/cfgis/cfgms/pkg/session"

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
// verifies launcher and steward binary signatures with) and registers the steward
// binary, steward upgrade, launcher, launcher rollout and steward routes on a
// router of its own over srv.
func NewLauncherRolloutDriver(t *testing.T, srv *Server) *LauncherRolloutDriver {
	t.Helper()
	f := launcherRolloutFixtureOn(launcherFixtureOn(newApproveFixtureOn(t, srv, newStewardBinaryFixture(t))))
	registerStewardUpgradeRoutes(srv, f.router.PathPrefix("/api/v1").Subrouter())
	registerStewardRoutes(srv, f.router.PathPrefix("/api/v1").Subrouter())
	registerStewardRemovalRoutes(srv, f.router.PathPrefix("/api/v1").Subrouter())
	return &LauncherRolloutDriver{f: f}
}

// configWriter is a person who may write and delete steward configuration in
// LauncherFlowTenant.
func configWriter() *Principal {
	return &Principal{
		ID: "lr-config-admin", Assurance: session.AssuranceStrong, TenantID: approveTestTenant,
		Permissions: []string{"steward:write-config", "steward:delete-config"},
	}
}

// PutStewardConfig stores yamlBody as stewardID's configuration document through
// PUT /api/v1/stewards/{id}/config as a person with the write-config permission.
func (d *LauncherRolloutDriver) PutStewardConfig(stewardID, yamlBody string) *httptest.ResponseRecorder {
	d.f.t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/stewards/"+url.PathEscape(stewardID)+"/config", strings.NewReader(yamlBody))
	req.Header.Set("Content-Type", "application/yaml")
	req = withPrincipal(req, configWriter())
	rec := httptest.NewRecorder()
	d.f.router.ServeHTTP(rec, req)
	return rec
}

// DeleteStewardConfig deletes stewardID's configuration document through DELETE
// /api/v1/stewards/{id}/config as a person with the delete-config permission.
func (d *LauncherRolloutDriver) DeleteStewardConfig(stewardID string) *httptest.ResponseRecorder {
	return d.f.do(configWriter(), http.MethodDelete, "/api/v1/stewards/"+url.PathEscape(stewardID)+"/config", "", false)
}

// StewardConnected reports whether stewardID has a control channel registered
// on this controller.
func (d *LauncherRolloutDriver) StewardConnected(stewardID string) bool {
	d.f.srv.mu.RLock()
	reg := d.f.srv.registry
	d.f.srv.mu.RUnlock()
	if reg == nil {
		return false
	}
	_, ok := reg.Get(stewardID)
	return ok
}

// DropStewardConnection ends stewardID's control channel from the controller's
// side, as a lost connection ends it, and reports whether one was registered.
// The steward sees its stream end and reconnects.
func (d *LauncherRolloutDriver) DropStewardConnection(stewardID string) bool {
	d.f.srv.mu.RLock()
	reg := d.f.srv.registry
	d.f.srv.mu.RUnlock()
	if reg == nil {
		return false
	}
	conn, ok := reg.Get(stewardID)
	if !ok || conn.Evict == nil {
		return false
	}
	conn.Evict(status.Error(codes.Unavailable, "connection dropped by the test"))
	return true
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

// StartTenantLauncherRollout declares version for tenantID's policy document through
// POST /api/v1/launcher-rollout as a person with the dispatch permission and a tap.
func (d *LauncherRolloutDriver) StartTenantLauncherRollout(tenantID, version string) *httptest.ResponseRecorder {
	return d.launcherRollout("", launcherRolloutRequest{TenantID: tenantID, Version: version}, true)
}

// RollbackLauncher declares the older version for stewardID, with the launcher
// downgrade authorized, through POST /api/v1/launcher-rollout/rollback.
func (d *LauncherRolloutDriver) RollbackLauncher(stewardID, version string) *httptest.ResponseRecorder {
	return d.launcherRollout("/rollback", launcherRolloutRequest{StewardID: stewardID, Version: version}, false)
}

// RollbackTenantLauncher declares the older version for tenantID's policy document, with
// the launcher downgrade authorized, through POST /api/v1/launcher-rollout/rollback.
func (d *LauncherRolloutDriver) RollbackTenantLauncher(tenantID, version string) *httptest.ResponseRecorder {
	return d.launcherRollout("/rollback", launcherRolloutRequest{TenantID: tenantID, Version: version}, false)
}

// MarkStewardLost puts stewardID in the state a controller that restarted after the
// steward went silent holds it in: lost in the durable record and in the live registry.
func (d *LauncherRolloutDriver) MarkStewardLost(stewardID string) {
	d.f.t.Helper()
	_, err := d.f.srv.stewardStore.TransitionStewardStatus(context.Background(), stewardID,
		business.StewardStatusLost, business.StewardStatusRegistered, business.StewardStatusActive)
	require.NoError(d.f.t, err)
	require.NoError(d.f.t, d.f.srv.controllerService.UpdateStewardStatus(stewardID, string(business.StewardStatusLost)))
	live, durable := d.StewardStatuses(stewardID)
	require.Equal(d.f.t, []string{"lost", "lost"}, []string{live, durable})
}

// failingBatchStore is a command store whose batch insert reports a failure: before
// anything is written, or, with committed set, after the batch was written, as a
// connection that breaks during the commit does.
type failingBatchStore struct {
	business.CommandStore
	committed bool
}

func (s failingBatchStore) CreateCommandRecords(ctx context.Context, records []*business.CommandRecord) error {
	if s.committed {
		if err := s.CommandStore.CreateCommandRecords(ctx, records); err != nil {
			return err
		}
	}
	return errors.New("connection broken by the test")
}

// FailBatchRecords makes the controller's batch insert of delivery records report a
// failure from now on; committed says whether the batch is written all the same.
func (d *LauncherRolloutDriver) FailBatchRecords(committed bool) {
	store := d.f.srv.commandStore
	if failing, ok := store.(failingBatchStore); ok {
		store = failing.CommandStore
	}
	d.f.srv.commandStore = failingBatchStore{CommandStore: store, committed: committed}
}

// WaitConfigDeliveries waits until the background deliveries of the tenant-level writes
// made so far have ended.
func (d *LauncherRolloutDriver) WaitConfigDeliveries() { d.f.srv.configDeliveryWG.Wait() }

// StewardStatuses returns stewardID's status in the live registry and in the durable
// record.
func (d *LauncherRolloutDriver) StewardStatuses(stewardID string) (live, durable string) {
	d.f.t.Helper()
	info, ok := d.f.srv.controllerService.GetStewardInfo(stewardID)
	require.True(d.f.t, ok, "the steward has a registry entry")
	rec, err := d.f.srv.stewardStore.GetSteward(context.Background(), stewardID)
	require.NoError(d.f.t, err)
	return info.Status, string(rec.Status)
}

// RequestAgentRemoval asks for the removal of the agent of stewardID through POST
// /api/v1/stewards/{id}/removal, as a person of LauncherFlowTenant who signs the
// request with an operator certificate bound to the account.
func (d *LauncherRolloutDriver) RequestAgentRemoval(stewardID string) *httptest.ResponseRecorder {
	d.f.t.Helper()
	n := &actionNode{t: d.f.t, server: d.f.srv, router: d.f.router}
	signed := n.signAction(stewardRemovalAction(stewardID), map[string]interface{}{}, actionOpts{steward: stewardID})
	person := actionPrincipal(testSignerAccountID)
	person.TenantID = LauncherFlowTenant
	return n.do(http.MethodPost, "/api/v1/stewards/"+url.PathEscape(stewardID)+"/removal", person, signed.body)
}

// StewardRecord returns the durable record of stewardID.
func (d *LauncherRolloutDriver) StewardRecord(stewardID string) (*business.StewardRecord, error) {
	return d.f.srv.stewardStore.GetSteward(context.Background(), stewardID)
}

// HaltLauncherRollout removes stewardID's own launcher declaration through POST
// /api/v1/launcher-rollout/halt.
func (d *LauncherRolloutDriver) HaltLauncherRollout(stewardID string) *httptest.ResponseRecorder {
	return d.launcherRollout("/halt", launcherRolloutRequest{StewardID: stewardID}, false)
}

// HaltTenantLauncherRollout removes tenantID's launcher declaration through POST
// /api/v1/launcher-rollout/halt.
func (d *LauncherRolloutDriver) HaltTenantLauncherRollout(tenantID string) *httptest.ResponseRecorder {
	return d.launcherRollout("/halt", launcherRolloutRequest{TenantID: tenantID}, false)
}

// launcherRollout posts req to the launcher rollout route at lrPath+suffix as the
// dispatching person, with a presence tap when tap is set.
func (d *LauncherRolloutDriver) launcherRollout(suffix string, req launcherRolloutRequest, tap bool) *httptest.ResponseRecorder {
	body, err := json.Marshal(req)
	require.NoError(d.f.t, err)
	return d.f.do(lrDispatcher(), http.MethodPost, lrPath+suffix, string(body), tap)
}

// PublishStewardBinary publishes content, signed with the test publisher key, as
// the steward binary of version for platform/arch in LauncherFlowTenant, through
// the publish handler as a machine principal of that tenant (the publish route
// admits one; an approval is still a person's).
func (d *LauncherRolloutDriver) PublishStewardBinary(version, platform, arch string, content []byte) *httptest.ResponseRecorder {
	return publishKind(d.f.srv, d.f.srv.handlePublishStewardBinary,
		"/api/v1/installer/steward-binaries/"+version+"/"+platform+"/"+arch, version, platform, arch,
		d.f.fix.signContent(content, version, platform, arch), content, false)
}

// ApproveStewardBinary approves the published steward binary content through POST
// /api/v1/installer/steward-binaries/{version}/{platform}/{arch}/approve as a
// person with a presence tap.
func (d *LauncherRolloutDriver) ApproveStewardBinary(version, platform, arch string, content []byte) *httptest.ResponseRecorder {
	return d.f.approveHash(approverPrincipal("alice"), version, platform, arch, hexSHA256(content))
}

// DispatchStewardUpgrade dispatches the approved steward binary of version for
// platform/arch to stewardID through POST /api/v1/stewards/upgrade as a person
// with the dispatch permission and a tap. A 202 response carries data.upgrade_id.
func (d *LauncherRolloutDriver) DispatchStewardUpgrade(stewardID, version, platform, arch string) *httptest.ResponseRecorder {
	body, err := json.Marshal(dispatchUpgradeRequest{Selector: "id:" + stewardID, Version: version, Platform: platform, Arch: arch})
	require.NoError(d.f.t, err)
	return d.f.do(lrDispatcher(), http.MethodPost, "/api/v1/stewards/upgrade", string(body), true)
}

// StewardUpgradeStatus reads the upgrade record upgradeID through GET
// /api/v1/stewards/upgrade/{upgrade_id}; data.status is its state.
func (d *LauncherRolloutDriver) StewardUpgradeStatus(upgradeID string) *httptest.ResponseRecorder {
	return d.f.do(lrDispatcher(), http.MethodGet, "/api/v1/stewards/upgrade/"+url.PathEscape(upgradeID), "", false)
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

// CIMask registers value as a secret with GitHub Actions, so the job log shows
// *** for it (nothing outside GitHub Actions).
func CIMask(value string) { ciMask(value) }
