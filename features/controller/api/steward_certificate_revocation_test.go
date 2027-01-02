// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/signerchain"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	revSubject = "steward-subject"
	revOld     = "steward-old"
	revPending = "pending-subject"
	// revQueued is the steward ID addPending gives the entry revPending.
	revQueued = "steward-queued-" + revPending
)

// revocationCluster is a stewardCertCluster whose nodes can also run a ban and a repair.
type revocationCluster struct {
	*stewardCertCluster
	repair    repairSteward // the device keys and repair request of the repair case
	companion string        // the serial of the companion's certificate, empty without one
	onRequest func(*http.Request) *http.Request
}

func newRevocationCluster(t *testing.T) *revocationCluster {
	t.Helper()
	f := &revocationCluster{stewardCertCluster: newStewardCertCluster(t)}
	for _, n := range []signingCertNode{f.first, f.second} {
		lockdown := fleet.NewLockdown(f.storage.GetStewardStore(), logging.NewNoopLogger())
		lockdown.SetSender(&recordingTamperSender{})
		n.server.SetTamperStateNotifier(lockdown)
		n.server.SetRepairDelivery(&recordingRepairSender{},
			signature.NewDynamicSigner(service.NewSigningResolver(n.certMgr)), signerchain.NewSignerChainBuilder(n.certMgr))
	}
	return f
}

// env lets the single-node helpers act on node n.
func (f *revocationCluster) env(n signingCertNode) *repairEnv {
	return &repairEnv{tamperEnv: &tamperEnv{cloneEnv: &cloneEnv{
		server: n.server, steward: f.storage.GetStewardStore(), certMgr: n.certMgr, tokenSt: f.tokens,
		deviceKey: []byte("device-key-of-the-queued-machine"), onRequest: f.onRequest,
	}}}
}

func (f *revocationCluster) record(t *testing.T, id string) *business.StewardRecord {
	t.Helper()
	rec, err := f.storage.GetStewardStore().GetSteward(context.Background(), id)
	require.NoError(t, err)
	return rec
}

// requireRevocation checks on both nodes whether each serial is revoked.
func (f *revocationCluster) requireRevocation(t *testing.T, want bool, serials ...string) {
	t.Helper()
	for _, n := range []signingCertNode{f.first, f.second} {
		for _, serial := range serials {
			revoked, err := n.certMgr.IsRevoked(serial)
			require.NoError(t, err)
			assert.Equal(t, want, revoked, "serial %s", serial)
		}
	}
}

func rotateOn(n signingCertNode, tenant, stewardID string) *httptest.ResponseRecorder {
	return callClone(n.server.handleRotateCredentials, http.MethodPost, "/", map[string]string{"id": stewardID}, tenant, nil)
}

func rotated(t *testing.T, rec *httptest.ResponseRecorder) rotateCredentialsResponse {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp rotateCredentialsResponse
	decodeCloneData(t, rec, &resp)
	require.NotNil(t, resp.CurrentCertificate)
	return resp
}

func requireNotFoundAnswer(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), stewardCertificatesNotFoundCode)
}

// revocationCaller is one of the actions that end a steward's certificates.
type revocationCaller struct {
	name      string
	subject   string // the steward whose certificates the case is about
	companion string // another identity whose certificate is known, so that the action reaches subject
	bound     string // the record whose device binding the action can change
	prepare   func(*testing.T, *revocationCluster)
	call      func(*testing.T, *revocationCluster, signingCertNode) *httptest.ResponseRecorder
	// The outcome when subject's current certificate is not known.
	refused      int
	statusAfter  business.StewardStatus
	deviceMoves  bool
	failureAudit string
}

func addActive(t *testing.T, f *revocationCluster) {
	t.Helper()
	f.env(f.first).addSteward(t, revSubject, cloneTenant, cloneDeviceA, business.StewardStatusActive)
}

func addTamperedSubject(t *testing.T, f *revocationCluster) {
	t.Helper()
	f.env(f.first).addTampered(t, revSubject, cloneTenant, cloneDeviceA, -1)
}

// addLockedCopy seeds an old identity, a locked copy of it and the copy's queued entry.
func addLockedCopy(oldID string) func(*testing.T, *revocationCluster) {
	return func(t *testing.T, f *revocationCluster) {
		t.Helper()
		env := f.env(f.first)
		env.addTampered(t, oldID, cloneTenant, cloneDeviceA, -1)
		env.addTampered(t, revQueued, cloneTenant, cloneDeviceB, -1)
		env.addPending(t, revPending, cloneTenant, oldID, cloneDeviceB)
	}
}

func addRepair(t *testing.T, f *revocationCluster) {
	t.Helper()
	env := f.env(f.first)
	f.repair = repairSteward{id: revSubject, oldKS: newDeviceKey(t), newKS: newDeviceKey(t)}
	env.addTamperedWithKey(t, revSubject, f.repair.oldKS, "file")
	_, _, err := f.repair.newKS.GenerateOrLoad(context.Background())
	require.NoError(t, err)
	f.repair.repairID = env.requestRepair(t, revSubject, nil).RepairID
}

func callRotate(_ *testing.T, f *revocationCluster, n signingCertNode) *httptest.ResponseRecorder {
	return callClone(f.env(n).handler(n.server.handleRotateCredentials), http.MethodPost, "/",
		map[string]string{"id": revSubject}, cloneTenant, nil)
}

func callMove(oldID string) func(*testing.T, *revocationCluster, signingCertNode) *httptest.ResponseRecorder {
	return func(_ *testing.T, f *revocationCluster, n signingCertNode) *httptest.ResponseRecorder {
		return f.env(n).link(oldID, revPending, false)
	}
}

func callBan(_ *testing.T, f *revocationCluster, n signingCertNode) *httptest.ResponseRecorder {
	env := f.env(n)
	return env.post(env.handler(env.server.handleBanTamperedSteward), "ban", revSubject, cloneTenant, nil)
}

func callRepair(t *testing.T, f *revocationCluster, n signingCertNode) *httptest.ResponseRecorder {
	t.Helper()
	rs := f.repair
	rs.env = f.env(n)
	return rs.complete(rs.request(t, rs.newKS, nil))
}

func revocationCallers() []revocationCaller {
	const conflict, failed = http.StatusConflict, http.StatusInternalServerError
	const active, locked, revoked = business.StewardStatusActive, business.StewardStatusTampered, business.StewardStatusRevoked
	return []revocationCaller{
		{"rotate", revSubject, "", revSubject, addActive, callRotate, conflict, active, false, auditActionCredentialsRotated},
		{"move", revSubject, "", revSubject, func(t *testing.T, f *revocationCluster) {
			addActive(t, f)
			f.env(f.first).addPending(t, revPending, cloneTenant, revSubject, cloneDeviceB)
		}, callMove(revSubject), conflict, active, true, auditActionIdentityMoved},
		{"link: old identity", revSubject, revQueued, revSubject, addLockedCopy(revSubject), callMove(revSubject),
			conflict, locked, false, auditActionLinkFailed},
		{"link: locked copy", revQueued, revOld, revOld, addLockedCopy(revOld), callMove(revOld),
			conflict, locked, false, auditActionLinkFailed},
		{"ban", revSubject, "", revSubject, addTamperedSubject, callBan, conflict, revoked, false, auditActionTamperBanned},
		{"repair completion", revSubject, "", revSubject, addRepair, callRepair, failed, locked, false, auditActionTamperRepairFailed},
	}
}

// eachRevocationCaller runs test for every caller on a new cluster with the caller's state.
func eachRevocationCaller(t *testing.T, test func(*testing.T, *revocationCluster, revocationCaller)) {
	t.Helper()
	for _, caller := range revocationCallers() {
		t.Run(caller.name, func(t *testing.T) {
			f := newRevocationCluster(t)
			caller.prepare(t, f)
			if caller.companion != "" {
				f.companion = provisionedSerial(t, f.first, caller.companion)
			}
			test(t, f, caller)
		})
	}
}

// requireIssuedByRepairKept checks that the certificate a repair completion answers is not revoked.
func (f *revocationCluster) requireIssuedByRepairKept(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var resp RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	leaf, err := cert.ParseCertificateFromPEM([]byte(resp.ClientCert))
	require.NoError(t, err)
	f.requireRevocation(t, false, leaf.SerialNumber.String())
}

func TestStewardRevocation_RegisteredOnOneNodeRotatedOnTheOther(t *testing.T) {
	f := newRevocationCluster(t)
	issued := f.register(t, f.first)
	require.Equal(t, http.StatusOK, issued.rec.Code, issued.rec.Body.String())
	serial := currentOf(t, f.first, issued.stewardID).LastIssued
	require.NotEmpty(t, serial)

	resp := rotated(t, rotateOn(f.second, stewardCertTenant, issued.stewardID))
	assert.Contains(t, resp.RevokedSerials, serial)
	assert.Equal(t, certificateRevokedNow, resp.CurrentCertificate.State)
	f.requireRevocation(t, true, serial)
}

func TestStewardRevocation_CertificatesOfBothNodes(t *testing.T) {
	for name, pick := range rotatingNodes() {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serials := []string{provisionedSerial(t, f.first, revSubject), provisionedSerial(t, f.second, revSubject)}

			resp := rotated(t, rotateOn(pick(f), cloneTenant, revSubject))
			assert.ElementsMatch(t, serials, resp.RevokedSerials)
			f.requireRevocation(t, true, serials...)
		})
	}
}

func rotatingNodes() map[string]func(*revocationCluster) signingCertNode {
	return map[string]func(*revocationCluster) signingCertNode{
		"rotate on the first node":  func(f *revocationCluster) signingCertNode { return f.first },
		"rotate on the second node": func(f *revocationCluster) signingCertNode { return f.second },
	}
}

func TestStewardRevocation_EveryCallerEndsACertificateOfTheOtherNode(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		serial := provisionedSerial(t, f.first, caller.subject)

		rec := caller.call(t, f, f.second)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		f.requireRevocation(t, true, serial)
		if caller.failureAudit == auditActionTamperRepairFailed {
			f.requireIssuedByRepairKept(t, rec)
		}
	})
}

func TestStewardRevocation_CertificateKnownOnlyFromADirectory(t *testing.T) {
	tests := []struct {
		name                        string
		beforeRestart, afterRestart bool // when the steward connects with the certificate
		state                       string
	}{
		{"connected before the node started again", true, false, certificateRevokedNow},
		{"connected after the node started again", false, true, certificateRevokedNow},
		{"connects after the refusal", false, false, certificateRevokedBefore},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serial := generateClient(t, f.first, revSubject, 1, nil)
			observe := func(when bool, n signingCertNode) {
				if when {
					n.server.ObserveAcceptedPeer(context.Background(), revSubject, serial)
				}
			}
			observe(tt.beforeRestart, f.first)
			f.first = f.restart(t, f.first)
			observe(tt.afterRestart, f.second)

			if !tt.beforeRestart && !tt.afterRestart {
				requireNotFoundAnswer(t, rotateOn(f.second, cloneTenant, revSubject))
				f.requireRevocation(t, true, serial)
				assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
				observe(true, f.second)
			}
			resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
			assert.Equal(t, []string{serial}, resp.CurrentCertificate.Serials)
			assert.Equal(t, tt.state, resp.CurrentCertificate.State)
			f.requireRevocation(t, true, serial)
		})
	}
}

// The steward gets the new certificate the way it does in the field: with its device key.
func TestStewardRevocation_RepeatAfterTheStewardRefreshed(t *testing.T) {
	f := newRevocationCluster(t)
	deviceKey := f.addRefreshSteward(t)
	first := generateClient(t, f.first, refreshSteward, 1, nil)
	f.first = f.restart(t, f.first)
	refusal := rotateOn(f.second, stewardCertTenant, refreshSteward)
	requireNotFoundAnswer(t, refusal)
	assert.Contains(t, refusal.Body.String(), "refresh")

	refreshed := refreshWith(t, f.first, deviceKey)
	require.Equal(t, http.StatusOK, refreshed.Code, refreshed.Body.String())
	renewed := currentOf(t, f.first, refreshSteward).LastIssued
	require.NotEmpty(t, renewed)

	resp := rotated(t, rotateOn(f.second, stewardCertTenant, refreshSteward))
	assert.Equal(t, []string{renewed}, resp.RevokedSerials)
	assert.Equal(t, []string{first}, resp.PreviouslyRevokedSerials)
	assert.Equal(t, []string{renewed}, resp.CurrentCertificate.Serials)
	f.requireRevocation(t, true, first, renewed)
}

// An action on the other node overtakes a refresh that has recorded its certificate and has not
// answered yet.
func TestStewardRevocation_OvertakenRefreshIsWithheld(t *testing.T) {
	rotate := func(f *revocationCluster) *httptest.ResponseRecorder {
		return rotateOn(f.second, stewardCertTenant, refreshSteward)
	}
	tests := map[string]struct {
		known    bool // a node knows the certificate the steward uses
		overtake func(*testing.T, *revocationCluster)
		status   business.StewardStatus
	}{
		"rotated": {true, func(t *testing.T, f *revocationCluster) {
			rotated(t, rotate(f))
		}, business.StewardStatusArchived},
		"certificate in use not known": {false, func(t *testing.T, f *revocationCluster) {
			requireNotFoundAnswer(t, rotate(f))
		}, business.StewardStatusActive},
		"certificate revoked by the other node": {true, func(t *testing.T, f *revocationCluster) {
			_, err := f.second.server.revokeStewardCertificates(context.Background(), refreshSteward)
			require.NoError(t, err)
		}, business.StewardStatusRegistered},
		"bound to another device": {true, func(t *testing.T, f *revocationCluster) {
			require.NoError(t, f.storage.GetStewardStore().RebindStewardIdentity(context.Background(),
				refreshSteward, cloneDeviceB, []byte("another key"), "file", ""))
		}, business.StewardStatusActive},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			deviceKey := f.addRefreshSteward(t)
			current := ""
			if tt.known {
				current = provisionedSerial(t, f.second, refreshSteward)
				f.first.server.ObserveAcceptedPeer(context.Background(), refreshSteward, current)
			}
			store := f.first.failRecords()
			store.prefixes = []string{}
			store.afterStore = func() { tt.overtake(t, f) }

			rec := refreshWith(t, f.first, deviceKey)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "BEGIN CERTIFICATE")
			assert.Equal(t, tt.status, f.record(t, refreshSteward).Status)
			assert.Equal(t, current, currentOf(t, f.second, refreshSteward).LastIssued, "the withheld certificate is not current")
			requireStewardCertificatesRevoked(t, f.first)
		})
	}
}

// queueRefresh sends the refresh of an archived steward to the first node, where it waits for an
// approval, and returns the pending ID.
func (f *revocationCluster) queueRefresh(t *testing.T, deviceKey ed25519.PrivateKey) string {
	t.Helper()
	queued := refreshWith(t, f.first, deviceKey)
	require.Equal(t, http.StatusAccepted, queued.Code, queued.Body.String())
	var resp RefreshCompleteResponse
	require.NoError(t, json.Unmarshal(queued.Body.Bytes(), &resp))
	return resp.PendingID
}

func approveRefreshOn(n signingCertNode, pendingID string) *httptest.ResponseRecorder {
	return callClone(n.server.handleApproveRefresh, http.MethodPost, "/", map[string]string{"pending_id": pendingID}, stewardCertTenant, nil)
}

// The steward is archived already when its refresh is approved, so a rotation on the other node
// that runs during the approval changes neither its status nor its device.
func TestStewardRevocation_RotationDuringAnApproval(t *testing.T) {
	steps := map[string]func(f *revocationCluster, rotate func()){
		"before the certificate is recorded": func(f *revocationCluster, rotate func()) { f.first.failRecords().beforeStore = rotate },
		"after the certificate is recorded":  func(f *revocationCluster, rotate func()) { f.first.failRecords().afterStore = rotate },
		"before the status changes": func(f *revocationCluster, rotate func()) {
			f.first.server.stewardStore = &hookedStewardStore{StewardStore: f.storage.GetStewardStore(), onTransition: rotate}
		},
		"before the certificate is named": func(f *revocationCluster, rotate func()) { f.first.failRecords().beforeSwap = rotate },
	}
	for name, at := range steps {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			deviceKey := f.addRefreshSteward(t)
			current := provisionedSerial(t, f.second, refreshSteward)
			rotated(t, rotateOn(f.second, stewardCertTenant, refreshSteward))
			pendingID := f.queueRefresh(t, deviceKey)
			ran := false
			at(f, func() {
				ran = true
				rotated(t, rotateOn(f.second, stewardCertTenant, refreshSteward))
			})
			if store, ok := f.first.server.secretStore.(*recordFaultStore); ok {
				store.prefixes = []string{}
			}

			rec := approveRefreshOn(f.first, pendingID)
			require.True(t, ran, "the rotation ran during the approval")
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.Equal(t, business.StewardStatusArchived, f.record(t, refreshSteward).Status)
			assert.Equal(t, current, currentOf(t, f.second, refreshSteward).LastIssued, "the withheld certificate is not current")
			requireStewardCertificatesRevoked(t, f.first)

			// The steward asks again and an approval lets it in.
			approved := approveRefreshOn(f.first, f.queueRefresh(t, deviceKey))
			require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())
			assert.Equal(t, business.StewardStatusRegistered, f.record(t, refreshSteward).Status)
			f.requireRevocation(t, false, currentOf(t, f.second, refreshSteward).LastIssued)
		})
	}
}

// Two rotations of one steward overlap: the one on the second node begins first, and the one on
// the first node runs while the second node reads the records.
func TestStewardRevocation_OverlappingRotations(t *testing.T) {
	tests := map[string]struct {
		known  bool
		inner  int
		status business.StewardStatus
	}{
		"the later one succeeds": {true, http.StatusOK, business.StewardStatusArchived},
		"both fail":              {false, http.StatusConflict, business.StewardStatusActive},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			if tt.known {
				provisionedSerial(t, f.first, revSubject)
			}
			store := f.second.failRecords()
			store.prefixes = []string{}
			store.beforeList = func() {
				inner := rotateOn(f.first, cloneTenant, revSubject)
				assert.Equal(t, tt.inner, inner.Code, inner.Body.String())
				store.prefixes = []string{stewardCertificateKeyPrefix}
			}

			outer := rotateOn(f.second, cloneTenant, revSubject)
			assert.Equal(t, http.StatusInternalServerError, outer.Code, outer.Body.String())
			assert.Equal(t, tt.status, f.record(t, revSubject).Status)
			assert.Contains(t, outer.Body.String(), "a newer rotation of this steward")
		})
	}
}

// The steps of two rotations, in the orders that one request inside the other cannot make.
func TestStewardRotation_Steps(t *testing.T) {
	type steps struct {
		older, later *stewardRotation
		began        func(*testing.T, signingCertNode) *stewardRotation
	}
	ctx := context.Background()
	succeed := func(t *testing.T, r *stewardRotation) {
		t.Helper()
		require.NoError(t, r.succeed(ctx, r.server.newStewardRevocation(revSubject)))
		require.NoError(t, r.archive(ctx))
	}
	tests := map[string]struct {
		run  func(*testing.T, *revocationCluster, steps)
		want business.StewardStatus
	}{
		"older succeeds, later fails": {func(t *testing.T, _ *revocationCluster, s steps) {
			succeed(t, s.older)
			require.ErrorIs(t, s.later.giveBack(ctx), errRotationOvertaken)
		}, business.StewardStatusArchived},
		"later succeeds, older fails": {func(t *testing.T, _ *revocationCluster, s steps) {
			succeed(t, s.later)
			require.ErrorIs(t, s.older.giveBack(ctx), errRotationOvertaken)
		}, business.StewardStatusArchived},
		"later fails, older succeeds": {func(t *testing.T, _ *revocationCluster, s steps) {
			require.NoError(t, s.later.giveBack(ctx))
			succeed(t, s.older)
		}, business.StewardStatusArchived},
		"older fails, later fails": {func(t *testing.T, _ *revocationCluster, s steps) {
			require.ErrorIs(t, s.older.giveBack(ctx), errRotationOvertaken)
			require.NoError(t, s.later.giveBack(ctx))
		}, business.StewardStatusActive},
		"older succeeds while the later one gives the status back": {func(t *testing.T, f *revocationCluster, s steps) {
			store := f.first.failRecords()
			store.prefixes = []string{}
			// The older one has archived the record before the later one changes it.
			store.beforeSwap = func() { require.NoError(t, s.older.succeed(ctx, s.older.server.newStewardRevocation(revSubject))) }
			require.ErrorIs(t, s.later.giveBack(ctx), errRotationOvertaken)
		}, business.StewardStatusArchived},
		"older succeeds and an operator issues a certificate while the later one gives the status back": {func(t *testing.T, f *revocationCluster, s steps) {
			store := f.first.failRecords()
			store.prefixes = []string{}
			store.beforeSwap = func() {
				succeed(t, s.older)
				require.NoError(t, f.storage.GetStewardStore().UpdateStewardStatus(ctx, revSubject, business.StewardStatusActive))
				provisionedSerial(t, f.second, revSubject)
			}
			require.ErrorIs(t, s.later.giveBack(ctx), errRotationOvertaken)
		}, business.StewardStatusArchived},
		"a third one starts while the later one gives the status back, and fails": {func(t *testing.T, f *revocationCluster, s steps) {
			store := f.first.failRecords()
			store.prefixes = []string{}
			store.beforeSwap = func() { require.NoError(t, s.began(t, f.second).giveBack(ctx)) }
			require.ErrorIs(t, s.later.giveBack(ctx), errRotationOvertaken)
		}, business.StewardStatusActive},
		"a third one after a success fails": {func(t *testing.T, f *revocationCluster, s steps) {
			succeed(t, s.later)
			require.NoError(t, s.began(t, f.second).giveBack(ctx))
		}, business.StewardStatusArchived},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			began := func(t *testing.T, n signingCertNode) *stewardRotation {
				t.Helper()
				rotation, err := n.server.beginRotation(ctx, f.record(t, revSubject))
				require.NoError(t, err)
				return rotation
			}
			tt.run(t, f, steps{older: began(t, f.second), later: began(t, f.first), began: began})
			assert.Equal(t, tt.want, f.record(t, revSubject).Status)
		})
	}
}

// Another rotation counts itself between the count and the archive step of this one. Both fail.
func TestStewardRotation_TwoBeginTogether(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	f.second.server.stewardStore = &hookedStewardStore{
		StewardStore: f.storage.GetStewardStore(),
		onTransition: func() { requireNotFoundAnswer(t, rotateOn(f.first, cloneTenant, revSubject)) },
	}

	outer := rotateOn(f.second, cloneTenant, revSubject)
	assert.Equal(t, http.StatusConflict, outer.Code, outer.Body.String())
	assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
}

func TestStewardRotation_EntryNotWritable(t *testing.T) {
	failWrites := func(store *recordFaultStore) {
		store.prefixes, store.writesOnly = []string{currentStewardCertificateKeyPrefix}, true
	}
	tests := map[string]struct {
		fail    func(*recordFaultStore)
		revoked bool
		failure string
	}{
		"at the start": {failWrites, false, "rotation_not_begun"},
		"at the end": {func(store *recordFaultStore) {
			store.prefixes = []string{}
			store.beforeList = func() { failWrites(store) }
		}, true, "rotation_not_ended"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serial := provisionedSerial(t, f.first, revSubject)
			tt.fail(f.second.failRecords())

			rec := rotateOn(f.second, cloneTenant, revSubject)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
			f.requireRevocation(t, tt.revoked, serial)
			events := f.env(f.second).auditActions(t, auditActionCredentialsRotated)
			require.Len(t, events, 1)
			assert.Equal(t, business.AuditResultFailure, events[0].Result)
			assert.Equal(t, tt.failure, events[0].Details["failure"])
		})
	}
}

// After a rotation the steward's entry says that a refresh needs an approval, also when the
// status of the record does not.
func TestStewardRotation_NextRefreshNeedsAnApproval(t *testing.T) {
	rotatedSteward := func(t *testing.T, status business.StewardStatus) (*revocationCluster, ed25519.PrivateKey) {
		f := newRevocationCluster(t)
		deviceKey := f.addRefreshSteward(t)
		provisionedSerial(t, f.second, refreshSteward)
		rotated(t, rotateOn(f.second, stewardCertTenant, refreshSteward))
		require.NoError(t, f.storage.GetStewardStore().UpdateStewardStatus(context.Background(), refreshSteward, status))
		return f, deviceKey
	}
	t.Run("queued until it is approved", func(t *testing.T) {
		f, deviceKey := rotatedSteward(t, business.StewardStatusActive)
		approved := approveRefreshOn(f.first, f.queueRefresh(t, deviceKey))
		require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())
		assert.False(t, currentOf(t, f.second, refreshSteward).ApprovalRequired)
		assert.Equal(t, http.StatusOK, refreshWith(t, f.first, deviceKey).Code, "the policy decides again")
	})
	t.Run("a locked steward renews and still needs it later", func(t *testing.T) {
		f, deviceKey := rotatedSteward(t, business.StewardStatusTampered)
		renewed := refreshWith(t, f.first, deviceKey)
		require.Equal(t, http.StatusOK, renewed.Code, renewed.Body.String())
		assert.True(t, currentOf(t, f.second, refreshSteward).ApprovalRequired)
	})
	t.Run("a certificate issued by an operator takes its place", func(t *testing.T) {
		f, deviceKey := rotatedSteward(t, business.StewardStatusActive)
		provisionedSerial(t, f.second, refreshSteward)
		assert.Equal(t, http.StatusOK, refreshWith(t, f.first, deviceKey).Code)
	})
	t.Run("entry not readable", func(t *testing.T) {
		f, deviceKey := rotatedSteward(t, business.StewardStatusActive)
		f.first.failRecords().prefixes = []string{currentStewardCertificateKeyPrefix}
		assert.Equal(t, http.StatusInternalServerError, refreshWith(t, f.first, deviceKey).Code)
	})
}

// A rotation runs after the refresh has loaded the record, on a tenant whose policy accepts it.
func TestStewardRevocation_RotationDuringAnAcceptedRefresh(t *testing.T) {
	for name, lateStatus := range map[string]business.StewardStatus{
		"record archived": business.StewardStatusArchived, "record not archived": business.StewardStatusActive,
	} {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			deviceKey := f.addRefreshSteward(t)
			current := provisionedSerial(t, f.second, refreshSteward)
			store := f.first.failRecords()
			store.prefixes = []string{}
			reads := 0
			store.beforeEntryRead = func() {
				if reads++; reads == 2 { // the gate has read the entry, the count is read next
					rotated(t, rotateOn(f.second, stewardCertTenant, refreshSteward))
					require.NoError(t, f.storage.GetStewardStore().UpdateStewardStatus(context.Background(), refreshSteward, lateStatus))
				}
			}

			rec := refreshWith(t, f.first, deviceKey)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.Equal(t, current, currentOf(t, f.second, refreshSteward).LastIssued, "the withheld certificate is not current")
			requireStewardCertificatesRevoked(t, f.first)
			f.queueRefresh(t, deviceKey)
		})
	}
}

// The queued machine can claim only after the revocation, so its certificate is neither revoked
// nor taken for the one of the previous machine.
func TestStewardRevocation_MoveRevokesBeforeItApproves(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	f.env(f.first).addPending(t, revPending, cloneTenant, revSubject, cloneDeviceB)
	entryStatus := func() string {
		entry, err := f.first.server.pendingStore.GetPendingByID(context.Background(), revPending)
		require.NoError(t, err)
		return entry.Status
	}
	store := f.second.failRecords()
	store.prefixes = []string{}
	reads := 0
	store.beforeEntryRead = func() {
		reads++
		assert.Equal(t, business.PendingRegistrationStatusPending, entryStatus())
	}

	requireNotFoundAnswer(t, callMove(revSubject)(t, f, f.second))
	assert.Positive(t, reads)
	assert.Equal(t, business.PendingRegistrationStatusApproved, entryStatus())
}

// Another action changes the status of the steward while a rotation runs.
func TestStewardRevocation_StatusChangesDuringARotation(t *testing.T) {
	set := func(t *testing.T, f *revocationCluster, status business.StewardStatus) {
		require.NoError(t, f.storage.GetStewardStore().UpdateStewardStatus(context.Background(), revSubject, status))
	}
	t.Run("changed between the read and the first step", func(t *testing.T) {
		f := newRevocationCluster(t)
		addActive(t, f)
		set(t, f, business.StewardStatusArchived)
		f.second.server.stewardStore = &hookedStewardStore{
			StewardStore: f.storage.GetStewardStore(),
			onRead:       func() { set(t, f, business.StewardStatusActive) },
		}

		requireNotFoundAnswer(t, rotateOn(f.second, cloneTenant, revSubject))
		assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
	})
	for status, code := range map[business.StewardStatus]int{
		business.StewardStatusRegistered: http.StatusOK,
		business.StewardStatusRevoked:    http.StatusConflict,
	} {
		t.Run("changed to "+string(status)+" during the revocation", func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serial := provisionedSerial(t, f.first, revSubject)
			store := f.second.failRecords()
			store.prefixes = []string{}
			store.beforeList = func() { set(t, f, status) }

			rec := rotateOn(f.second, cloneTenant, revSubject)
			require.Equal(t, code, rec.Code, rec.Body.String())
			f.requireRevocation(t, true, serial)
			want, result := business.StewardStatusArchived, business.AuditResultSuccess
			if code != http.StatusOK {
				want, result = status, business.AuditResultFailure
			}
			assert.Equal(t, want, f.record(t, revSubject).Status)
			events := f.env(f.second).auditActions(t, auditActionCredentialsRotated)
			require.Len(t, events, 1)
			assert.Equal(t, result, events[0].Result)
			assert.Contains(t, events[0].Details["revoked_serials"], serial)
		})
	}
}

func TestStewardRevocation_CertificateRecordedFromAConnection(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	ctx, leaf := connectionContext(t, f.first, revSubject)
	serial := leaf.SerialNumber.String()
	f.first.server.ObserveAcceptedPeer(ctx, revSubject, serial)

	resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
	assert.Equal(t, []string{serial}, resp.RevokedSerials)
	f.requireRevocation(t, true, serial)
}

func TestStewardRevocation_UnknownCurrentCertificateIsNeverASuccess(t *testing.T) {
	for name, older := range map[string]bool{"no certificate": false, "an older revoked certificate": true} {
		t.Run(name, func(t *testing.T) {
			eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
				if older {
					require.NoError(t, f.second.certMgr.Revoke(generateClient(t, f.second, caller.subject, 1, nil)))
				}
				device := f.record(t, caller.bound).DeviceID
				if caller.deviceMoves {
					device = cloneDeviceB
				}

				rec := caller.call(t, f, f.second)
				require.Equal(t, caller.refused, rec.Code, rec.Body.String())
				if caller.refused == http.StatusConflict {
					assert.Contains(t, rec.Body.String(), stewardCertificatesNotFoundCode)
				}
				assert.Equal(t, caller.statusAfter, f.record(t, caller.subject).Status)
				assert.Equal(t, device, f.record(t, caller.bound).DeviceID)
				if caller.companion != "" {
					assert.Equal(t, business.StewardStatusTampered, f.record(t, caller.companion).Status)
					f.requireRevocation(t, false, f.companion)
				}
				events := f.env(f.second).auditActions(t, caller.failureAudit)
				require.Len(t, events, 1)
				assert.Equal(t, business.AuditResultFailure, events[0].Result)
			})
		})
	}
}

func TestStewardRevocation_EarlierRevokedCertificateIsListedApart(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	earlier := generateClient(t, f.second, revSubject, 1, nil)
	require.NoError(t, f.second.certMgr.Revoke(earlier))
	current := provisionedSerial(t, f.first, revSubject)

	resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
	assert.Equal(t, []string{current}, resp.RevokedSerials)
	assert.Equal(t, []string{earlier}, resp.PreviouslyRevokedSerials)
	assert.Equal(t, certificateRevokedNow, resp.CurrentCertificate.State)
	f.requireRevocation(t, true, current)
}

func TestStewardRevocation_SecondRotate(t *testing.T) {
	for name, pick := range rotatingNodes() {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serial := provisionedSerial(t, f.first, revSubject)
			rotated(t, rotateOn(f.second, cloneTenant, revSubject))

			rec := rotateOn(pick(f), cloneTenant, revSubject)
			resp := rotated(t, rec)
			var raw map[string]json.RawMessage
			decodeCloneData(t, rec, &raw)
			assert.JSONEq(t, `[]`, string(raw["revoked_serials"]))
			assert.Equal(t, certificateRevokedBefore, resp.CurrentCertificate.State)
			assert.Equal(t, []string{serial}, resp.CurrentCertificate.Serials)
		})
	}
}

func TestStewardRevocation_StoreFailureIsNeverASuccess(t *testing.T) {
	failReads := func(prefix string) func(*revocationCluster, string) {
		return func(f *revocationCluster, stewardID string) {
			f.second.failRecords().prefixes = []string{prefix + stewardID}
		}
	}
	faults := map[string]func(*revocationCluster, string){
		"entry unreadable":     failReads(currentStewardCertificateKeyPrefix),
		"records unreadable":   failReads(stewardCertificateKeyPrefix),
		"revocation not saved": func(f *revocationCluster, _ string) { f.revocations.failing = true },
	}
	for name, fail := range faults {
		t.Run(name, func(t *testing.T) {
			eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
				serial := provisionedSerial(t, f.first, caller.subject)
				status := f.record(t, caller.subject).Status
				fail(f, caller.subject)

				rec := caller.call(t, f, f.second)
				assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
				assert.Equal(t, status, f.record(t, caller.subject).Status)
				f.requireRevocation(t, false, serial)
				events := f.env(f.second).auditActions(t, caller.failureAudit)
				require.Len(t, events, 1)
				assert.Equal(t, business.AuditResultFailure, events[0].Result)
			})
		})
	}
}

// makeUnreadable stores the record key under an encryption key that the nodes do not have.
func (f *revocationCluster) makeUnreadable(t *testing.T, secretType, key string) {
	t.Helper()
	nodesKey := os.Getenv("CFGMS_SECRETS_KEY_FILE")
	t.Setenv("CFGMS_SECRETS_KEY_FILE", writeTestSecretsKey(t))
	cfg := *f.first.server.cfg
	cfg.HA = nil // the flat-file store of the tests opens on a single node only
	store, err := NewSecretStore(&cfg)
	require.NoError(t, err)
	t.Setenv("CFGMS_SECRETS_KEY_FILE", nodesKey)
	defer func() { require.NoError(t, store.Close()) }()
	require.NoError(t, store.StoreSecret(context.Background(), certificateRecordRequest(secretType, key, "", map[string]string{})))
}

// requireFailedRevocation checks the answer and the audit event of a caller whose revocation
// failed after it had revoked serials.
func (f *revocationCluster) requireFailedRevocation(t *testing.T, caller revocationCaller, rec *httptest.ResponseRecorder, serials []string) {
	t.Helper()
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	events := f.env(f.second).auditActions(t, caller.failureAudit)
	require.Len(t, events, 1)
	assert.Equal(t, business.AuditResultFailure, events[0].Result)
	f.requireRevocation(t, true, serials...)
}

// requireNextActionSucceeds repeats the action of caller after it failed. A move has moved the
// identity already, so a rotation follows it. A repair needs a new request.
func (f *revocationCluster) requireNextActionSucceeds(t *testing.T, caller revocationCaller) {
	t.Helper()
	if caller.deviceMoves {
		caller.call = callRotate
	}
	if f.repair.repairID != "" {
		f.repair.repairID = f.env(f.second).requestRepair(t, revSubject, nil).RepairID
	}
	rec := caller.call(t, f, f.second)
	assert.Less(t, rec.Code, http.StatusMultipleChoices, rec.Body.String())
}

// The record of an older certificate cannot be read. Every known certificate is revoked, the action
// fails, and the next one succeeds.
func TestStewardRevocation_UnreadableRecord(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		older := provisionedSerial(t, f.first, caller.subject)
		serials := []string{older, provisionedSerial(t, f.first, caller.subject), provisionedSerial(t, f.first, caller.subject)}
		status := f.record(t, caller.subject).Status
		f.makeUnreadable(t, stewardCertificateSecretType, stewardCertificateRecordPrefix(caller.subject)+older)

		f.requireFailedRevocation(t, caller, caller.call(t, f, f.second), serials)
		assert.Equal(t, status, f.record(t, caller.subject).Status)
		if caller.companion != "" {
			assert.Equal(t, business.StewardStatusTampered, f.record(t, caller.companion).Status)
			f.requireRevocation(t, false, f.companion)
		}
		assert.Len(t, stewardRecords(t, f.second, caller.subject), len(serials))

		f.requireNextActionSucceeds(t, caller)
	})
}

// The entry on the current certificate cannot be read. The next action succeeds once a node knows
// the current certificate again.
func TestStewardRevocation_UnreadableEntry(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		serial := provisionedSerial(t, f.first, caller.subject)
		status := f.record(t, caller.subject).Status
		f.entryUnreadable(t, caller.subject)

		f.requireFailedRevocation(t, caller, caller.call(t, f, f.second), []string{serial})
		assert.Equal(t, status, f.record(t, caller.subject).Status)
		entry := currentOf(t, f.first, caller.subject)
		assert.Empty(t, entry.serials())
		assert.True(t, entry.ApprovalRequired)

		renewed := provisionedSerial(t, f.first, caller.subject)
		f.requireNextActionSucceeds(t, caller)
		f.requireRevocation(t, true, renewed)
	})
}

// entryUnreadable makes the entry on the current certificate of stewardID one that cannot be read.
func (f *revocationCluster) entryUnreadable(t *testing.T, stewardID string) {
	t.Helper()
	f.makeUnreadable(t, currentStewardCertificateSecretType, currentStewardCertificateKeyPrefix+stewardID)
}

// A record that can be read and does not say its serial or its type is revoked by its name.
func TestStewardRevocation_RecordWithoutContent(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	older := provisionedSerial(t, f.first, revSubject)
	current := provisionedSerial(t, f.first, revSubject)
	empty := certificateRecordRequest(stewardCertificateSecretType, stewardCertificateRecordPrefix(revSubject)+older, "", map[string]string{})
	empty.Metadata = nil
	require.NoError(t, f.first.server.secretStore.StoreSecret(context.Background(), empty))

	assert.ElementsMatch(t, []string{older, current}, rotated(t, rotateOn(f.second, cloneTenant, revSubject)).RevokedSerials)
	f.requireRevocation(t, true, older, current)
}

// The entry holds no earlier status, as one that was replaced. The rotation gives the status back that
// it found itself.
func TestStewardRotation_StatusComesFromTheRecordWhenTheEntryHasNone(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	ctx := context.Background()
	rotation, err := f.first.server.beginRotation(ctx, f.record(t, revSubject))
	require.NoError(t, err)
	require.NoError(t, rotation.update(ctx, func(entry *currentStewardCertificate) error {
		entry.StatusBefore = ""
		return nil
	}))

	require.NoError(t, rotation.giveBack(ctx))
	assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
}

// The action is repeated before a node knows the current certificate again.
func TestStewardRevocation_UnreadableEntryRepeatedAtOnce(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	serial := provisionedSerial(t, f.first, revSubject)
	f.entryUnreadable(t, revSubject)
	require.Equal(t, http.StatusInternalServerError, rotateOn(f.second, cloneTenant, revSubject).Code)

	requireNotFoundAnswer(t, rotateOn(f.first, cloneTenant, revSubject))
	assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
	f.requireRevocation(t, true, serial)
}

// The new entry has a higher rotation count than any entry before it, so a refresh that noted the
// count earlier is withheld.
func TestStewardRevocation_UnreadableEntryGetsAHigherCount(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	ctx := context.Background()
	for range 2 {
		provisionedSerial(t, f.first, revSubject)
		rotated(t, rotateOn(f.second, cloneTenant, revSubject))
		before := currentOf(t, f.first, revSubject).Rotation
		f.entryUnreadable(t, revSubject)
		require.NoError(t, f.second.server.replaceUnreadableEntry(ctx, revSubject))
		assert.Greater(t, currentOf(t, f.first, revSubject).Rotation, before)
		assert.ErrorIs(t, f.first.server.checkRotationCount(ctx, revSubject, before), errStewardChangedDuringRefresh)
	}
}

// Another node replaces the entry and names a new certificate while an action runs that could not
// read the entry. The action keeps what the other node wrote.
func TestStewardRevocation_UnreadableEntryReplacedMeanwhile(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	provisionedSerial(t, f.first, revSubject)
	f.entryUnreadable(t, revSubject)
	store := f.second.failRecords()
	store.prefixes = []string{}
	var renewed string
	store.beforeList = func() {
		assert.Equal(t, http.StatusInternalServerError, rotateOn(f.first, cloneTenant, revSubject).Code)
		renewed = provisionedSerial(t, f.first, revSubject)
	}

	_, err := f.second.server.revokeStewardCertificates(context.Background(), revSubject)
	require.ErrorIs(t, err, errCertificateRecordUnreadable)
	assert.Equal(t, renewed, currentOf(t, f.first, revSubject).LastIssued)
	f.requireRevocation(t, true, renewed)
	assert.Equal(t, []string{renewed}, rotated(t, rotateOn(f.first, cloneTenant, revSubject)).CurrentCertificate.Serials)
}

// Two rotations find the entry unreadable. The second one replaces nothing once the first has
// begun, so the status from before both is given back at the end.
func TestStewardRotation_TwoBeginOnAnUnreadableEntry(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	ctx := context.Background()
	serial := provisionedSerial(t, f.first, revSubject)
	f.entryUnreadable(t, revSubject)
	store := f.second.failRecords()
	store.prefixes = []string{}
	var first *stewardRotation
	store.beforeSwap = func() {
		var err error
		first, err = f.first.server.beginRotation(ctx, f.record(t, revSubject))
		require.NoError(t, err)
	}

	second, err := f.second.server.beginRotation(ctx, f.record(t, revSubject))
	require.NoError(t, err)
	require.NotNil(t, first)
	assert.Equal(t, business.StewardStatusArchived, f.record(t, revSubject).Status)
	for _, rotation := range []*stewardRotation{first, second} {
		_, err := rotation.revoke(ctx)
		require.ErrorIs(t, err, errCertificateRecordUnreadable)
	}
	require.ErrorIs(t, first.giveBack(ctx), errRotationOvertaken)
	require.NoError(t, second.giveBack(ctx))
	assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
	f.requireRevocation(t, true, serial)
}

// A single node takes the newest certificate of its directory as the current one. It does so only
// when it could read the entry and every record.
func TestStewardRevocation_UnreadableOnASingleNode(t *testing.T) {
	for name, record := range map[string][2]string{
		"entry":                   {currentStewardCertificateSecretType, currentStewardCertificateKeyPrefix + revSubject},
		"record":                  {stewardCertificateSecretType, stewardCertificateRecordPrefix(revSubject) + "4711"},
		"record without a serial": {stewardCertificateSecretType, stewardCertificateRecordPrefix(revSubject) + "no-serial"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			f.first.server.cfg.HA = nil
			addActive(t, f)
			serial := provisionedSerial(t, f.first, revSubject)
			f.makeUnreadable(t, record[0], record[1])

			rec := rotateOn(f.first, cloneTenant, revSubject)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.Equal(t, business.StewardStatusActive, f.record(t, revSubject).Status)
			f.requireRevocation(t, true, serial)

			rec = rotateOn(f.first, cloneTenant, revSubject)
			if name == "record without a serial" {
				assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
				return
			}
			assert.Equal(t, certificateRevokedBefore, rotated(t, rec).CurrentCertificate.State)
		})
	}
}

// The store takes no write of the new record, so the next action fails as well.
func TestStewardRevocation_UnreadableRecordStays(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	older := provisionedSerial(t, f.first, revSubject)
	current := provisionedSerial(t, f.first, revSubject)
	f.makeUnreadable(t, stewardCertificateSecretType, stewardCertificateRecordPrefix(revSubject)+older)
	store := f.second.failRecords()
	store.writesOnly, store.prefixes = true, []string{stewardCertificateKeyPrefix}

	for range 2 {
		rec := rotateOn(f.second, cloneTenant, revSubject)
		assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		f.requireRevocation(t, true, older, current)
	}
	store.prefixes = []string{}
	require.Equal(t, http.StatusInternalServerError, rotateOn(f.second, cloneTenant, revSubject).Code)
	rotated(t, rotateOn(f.second, cloneTenant, revSubject))
}

func TestStewardRevocation_RenewalAfterTheOtherNodeReadTheEntry(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	first := provisionedSerial(t, f.first, revSubject)
	require.Equal(t, first, currentOf(t, f.second, revSubject).LastIssued)
	second := provisionedSerial(t, f.first, revSubject)

	resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
	assert.ElementsMatch(t, []string{first, second}, resp.RevokedSerials)
	assert.Equal(t, []string{second}, resp.CurrentCertificate.Serials)
	f.requireRevocation(t, true, first, second)
}

func TestStewardRevocation_RenewedCertificateNotYetUsed(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	used := provisionedSerial(t, f.first, revSubject)
	f.first.server.ObserveAcceptedPeer(context.Background(), revSubject, used)
	renewed := provisionedSerial(t, f.first, revSubject)

	resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
	assert.ElementsMatch(t, []string{used, renewed}, resp.RevokedSerials)
	assert.ElementsMatch(t, []string{used, renewed}, resp.CurrentCertificate.Serials)
	f.requireRevocation(t, true, used, renewed)
}

func TestStewardRevocation_SingleNodeTakesTheNewestOfItsDirectory(t *testing.T) {
	for name, ha := range map[string]*config.HAConfig{"no HA settings": nil, "single mode": {Mode: "single"}} {
		t.Run(name, func(t *testing.T) {
			env := newCloneEnv(t)
			env.server.cfg.HA = ha
			node := signingCertNode{server: env.server, certMgr: env.certMgr}
			env.addSteward(t, revSubject, cloneTenant, cloneDeviceA, business.StewardStatusActive)
			env.addSteward(t, revOld, cloneTenant, cloneDeviceB, business.StewardStatusActive)
			serials := env.issueClientCerts(t, revSubject, 2)

			resp := rotated(t, rotateOn(node, cloneTenant, revSubject))
			assert.ElementsMatch(t, serials, resp.RevokedSerials)
			assert.Equal(t, serials[1:], resp.CurrentCertificate.Serials)
			assert.Empty(t, env.liveSerials(t, revSubject))

			requireNotFoundAnswer(t, rotateOn(node, cloneTenant, revOld))
		})
	}
}

func TestStewardRevocation_PendingStartStepChangesNothing(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		serial := provisionedSerial(t, f.first, caller.subject)
		subject, bound := f.record(t, caller.subject), f.record(t, caller.bound)
		pending, err := f.second.server.pendingStore.ListPending(context.Background(), cloneTenant)
		require.NoError(t, err)
		f.second.server.stewardCertificatesPending.Store(true)

		rec := caller.call(t, f, f.second)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, subject.Status, f.record(t, caller.subject).Status)
		assert.Equal(t, bound.Status, f.record(t, caller.bound).Status)
		assert.Equal(t, bound.DeviceID, f.record(t, caller.bound).DeviceID)
		after, err := f.second.server.pendingStore.ListPending(context.Background(), cloneTenant)
		require.NoError(t, err)
		assert.Equal(t, pending, after)
		f.requireRevocation(t, false, serial)

		// The same request, with the same repair nonce, succeeds once the step is done.
		f.second.server.stewardCertificatesPending.Store(false)
		rec = caller.call(t, f, f.second)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		f.requireRevocation(t, true, serial)
	})
}

func TestStewardRevocation_CertificateIssuedDuringTheCall(t *testing.T) {
	for name, at := range map[string]int{
		"before the rotation is counted": 1, "before the known certificates are listed": 2,
		"after the known certificates are revoked": 3, "before the rotation ends": 4,
	} {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			serials := []string{provisionedSerial(t, f.first, revSubject)}
			store := f.second.failRecords()
			store.prefixes = []string{}
			reads := 0
			store.beforeEntryRead = func() {
				if reads++; reads == at {
					serials = append(serials, provisionedSerial(t, f.first, revSubject))
				}
			}

			resp := rotated(t, rotateOn(f.second, cloneTenant, revSubject))
			require.Len(t, serials, 2, "a certificate was issued during the call")
			assert.ElementsMatch(t, serials, resp.RevokedSerials)
			assert.Equal(t, serials[1:], resp.CurrentCertificate.Serials)
			f.requireRevocation(t, true, serials...)
		})
	}
}

// The record is archived after the certificate of a refresh was recorded and before the refresh
// changes the status.
func TestStewardRevocation_ArchivedDuringAnAcceptedRefresh(t *testing.T) {
	f := newRevocationCluster(t)
	deviceKey := f.addRefreshSteward(t)
	stewards := f.storage.GetStewardStore()
	f.first.server.stewardStore = &hookedStewardStore{StewardStore: stewards, onTransition: func() {
		require.NoError(t, stewards.UpdateStewardStatus(context.Background(), refreshSteward, business.StewardStatusArchived))
	}}

	rec := refreshWith(t, f.first, deviceKey)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Equal(t, business.StewardStatusArchived, f.record(t, refreshSteward).Status)
	requireStewardCertificatesRevoked(t, f.first)
}

func TestStewardRevocation_ApprovalIsStoredWhenTheRequestEnds(t *testing.T) {
	f := newRevocationCluster(t)
	deviceKey := f.addRefreshSteward(t)
	provisionedSerial(t, f.second, refreshSteward)
	rotated(t, rotateOn(f.second, stewardCertTenant, refreshSteward))
	pendingID := f.queueRefresh(t, deviceKey)
	store := f.first.failRecords()
	store.prefixes = []string{}
	var request context.Context

	callClone(func(w http.ResponseWriter, r *http.Request) {
		request, store.beforeSwap = context.WithCancel(r.Context())
		f.first.server.handleApproveRefresh(w, r.WithContext(request))
	}, http.MethodPost, "/", map[string]string{"pending_id": pendingID}, stewardCertTenant, nil)
	require.Error(t, request.Err(), "the request ended before the certificate was named")
	entry, err := f.first.server.pendingRefreshStore.GetPendingRefreshByID(context.Background(), pendingID)
	require.NoError(t, err)
	assert.Equal(t, business.PendingRefreshStatusApproved, entry.Status)
	assert.NotEmpty(t, entry.ClaimBundle)
}

// Two certificates are issued during the call. The first is on the list and is named last, and
// the second is not on the list.
func TestStewardRevocation_CertificatesIssuedCrosswise(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		provisionedSerial(t, f.first, caller.subject)
		ctx := context.Background()
		listed := stewardCertificate{StewardID: caller.subject, Serial: "7001"}
		hidden := stewardCertificate{StewardID: caller.subject, Serial: "7002"}
		require.NoError(t, f.first.server.recordStewardCertificate(ctx, listed))
		store := f.second.failRecords()
		store.prefixes = []string{}
		store.afterList = func() {
			require.NoError(t, f.first.server.recordIssuedStewardCertificate(ctx, hidden))
			require.NoError(t, f.first.server.setCurrentStewardCertificate(ctx, caller.subject, currentStewardCertificateMetaIssued, listed.Serial))
		}

		rec := caller.call(t, f, f.second)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		f.requireRevocation(t, true, listed.Serial, hidden.Serial)
	})
}

func TestStewardRevocation_FinishesWhenTheCallerGoesAway(t *testing.T) {
	f := newRevocationCluster(t)
	serial := provisionedSerial(t, f.first, revSubject)
	f.second.failRecords().prefixes = []string{} // nothing fails but an ended context
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	revocation, err := f.second.server.revokeStewardCertificates(ctx, revSubject)
	require.NoError(t, err)
	assert.Equal(t, []string{serial}, revocation.RevokedSerials)
	f.requireRevocation(t, true, serial)
}

// contextStewardStore is the steward store with writes that fail once their context has ended, as
// they do on a database.
type contextStewardStore struct{ business.StewardStore }

func (s contextStewardStore) TransitionStewardStatus(ctx context.Context, id string, status business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return s.StewardStore.TransitionStewardStatus(ctx, id, status, from...)
}

func (s contextStewardStore) RebindStewardIdentityIf(ctx context.Context, id string, expected []byte, deviceID string, key []byte, level, alg string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.StewardStore.RebindStewardIdentityIf(ctx, id, expected, deviceID, key, level, alg)
}

// The request ends while the records are read; the steps after it still run.
func TestStewardRevocation_ActionFinishesWhenTheRequestEnds(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		device := f.record(t, caller.bound).DeviceID
		if caller.deviceMoves {
			device = cloneDeviceB
		}
		f.second.server.stewardStore = contextStewardStore{f.storage.GetStewardStore()}
		store := f.second.failRecords()
		store.prefixes = []string{}
		var request context.Context
		f.onRequest = func(r *http.Request) *http.Request {
			request, store.beforeEntryRead = context.WithCancel(r.Context())
			return r.WithContext(request)
		}

		rec := caller.call(t, f, f.second)
		require.Error(t, request.Err(), "the request ended during the call")
		assert.Equal(t, caller.refused, rec.Code, rec.Body.String())
		assert.Equal(t, caller.statusAfter, f.record(t, caller.subject).Status)
		assert.Equal(t, device, f.record(t, caller.bound).DeviceID, "the rollback ran")
		assert.Len(t, f.env(f.second).auditActions(t, caller.failureAudit), 1)
	})
}

// approvalFaultStore is the pending store with changes of a status that fail.
type approvalFaultStore struct {
	business.PendingRegistrationStore
}

func (approvalFaultStore) UpdateStatus(context.Context, string, string) error {
	return errRecordFault
}

func TestStewardRevocation_MoveWithoutAnApprovalIsPutBack(t *testing.T) {
	const baseline = `{"hostname":"known"}`
	const revoked, unknown, stillValid = "certificates of the steward are revoked", "is not known", "can still be valid"
	tests := map[string]struct {
		known   bool
		fail    func(*revocationCluster)
		device  string
		failure interface{} // the audited failure of the revocation
		says    []string
		saysNot []string
	}{
		"certificates revoked": {true, func(*revocationCluster) {}, cloneDeviceA, nil,
			[]string{"was not moved", revoked}, []string{unknown, stillValid}},
		"current certificate not known": {false, func(*revocationCluster) {}, cloneDeviceA, revocationCurrentUnknown,
			[]string{"was not moved", revoked, unknown}, []string{stillValid}},
		"revocation not saved": {true, func(f *revocationCluster) { f.revocations.failing = true }, cloneDeviceA, revocationFailed,
			[]string{"was not moved", stillValid}, []string{revoked, unknown}},
		"entry not readable": {true, func(f *revocationCluster) {
			f.second.failRecords().prefixes = []string{currentStewardCertificateKeyPrefix}
		}, cloneDeviceA, revocationFailed, []string{"was not moved", stillValid}, []string{revoked, unknown}},
		"baseline not written": {true, func(f *revocationCluster) {
			f.second.server.stewardStore = baselineFaultStore{f.second.server.stewardStore}
		}, cloneDeviceA, nil, []string{"was not moved, but the record has lost its provenance baseline", revoked}, []string{stillValid}},
		"previous device not bound again": {true, func(f *revocationCluster) {
			f.second.server.stewardStore = &changeOnceStore{StewardStore: f.second.server.stewardStore}
		}, cloneDeviceB, nil, []string{"could not be bound to its previous device", revoked}, []string{"was not moved", stillValid}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			f.env(f.first).addPending(t, revPending, cloneTenant, revSubject, cloneDeviceB)
			serial := ""
			if tt.known {
				serial = provisionedSerial(t, f.first, revSubject)
			}
			require.NoError(t, f.storage.GetStewardStore().SetStewardProvenance(context.Background(), revSubject, baseline))
			queuedID, healthy := f.queued(t).StewardID, f.second.server.pendingStore
			f.second.server.pendingStore = approvalFaultStore{healthy}
			tt.fail(f)

			rec := callMove(revSubject)(t, f, f.second)
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			for _, text := range tt.says {
				assert.Contains(t, rec.Body.String(), text)
			}
			for _, text := range tt.saysNot {
				assert.NotContains(t, rec.Body.String(), text)
			}
			assert.Equal(t, tt.device, f.record(t, revSubject).DeviceID)
			assert.Equal(t, queuedID, f.queued(t).StewardID, "the entry names the copy again")
			events := f.env(f.second).auditActions(t, auditActionIdentityMoved)
			require.Len(t, events, 1)
			assert.Equal(t, business.AuditResultFailure, events[0].Result)
			assert.Equal(t, "approval_failed", events[0].Details["failure"])
			assert.Equal(t, tt.failure, events[0].Details["revocation_failure"])
			restored := f.record(t, revSubject).LastProvenanceJSON == baseline
			assert.Equal(t, !restored, events[0].Details["rollback_failed"] == true)
			assert.Equal(t, strings.Contains(rec.Body.String(), "provenance baseline") || tt.device == cloneDeviceB, !restored)
			if tt.known {
				f.requireRevocation(t, tt.failure == nil, serial)
			}
		})
	}
}

// changeOnceStore is a real steward store that lets the first change of a status or of a device
// through and fails the ones after it.
type changeOnceStore struct {
	business.StewardStore
	changed bool
}

func (s *changeOnceStore) next() error {
	if s.changed {
		return errRecordFault
	}
	s.changed = true
	return nil
}

func (s *changeOnceStore) TransitionStewardStatus(ctx context.Context, id string, status business.StewardStatus, from ...business.StewardStatus) (bool, error) {
	if err := s.next(); err != nil {
		return false, err
	}
	return s.StewardStore.TransitionStewardStatus(ctx, id, status, from...)
}

func (s *changeOnceStore) RebindStewardIdentity(ctx context.Context, id, deviceID string, key []byte, level, alg string) error {
	if err := s.next(); err != nil {
		return err
	}
	return s.StewardStore.RebindStewardIdentity(ctx, id, deviceID, key, level, alg)
}

func (s *changeOnceStore) RebindStewardIdentityIf(ctx context.Context, id string, expected []byte, deviceID string, key []byte, level, alg string) error {
	if err := s.next(); err != nil {
		return err
	}
	return s.StewardStore.RebindStewardIdentityIf(ctx, id, expected, deviceID, key, level, alg)
}

// The revocation fails and the first step of the action cannot be undone.
func TestStewardRevocation_FailedRollbackIsAudited(t *testing.T) {
	eachRevocationCaller(t, func(t *testing.T, f *revocationCluster, caller revocationCaller) {
		if caller.name == "move" || strings.HasPrefix(caller.name, "link") {
			return // a move keeps the device, and a link fails before its first change
		}
		provisionedSerial(t, f.first, caller.subject)
		f.revocations.failing = true
		f.second.server.stewardStore = &changeOnceStore{StewardStore: f.second.server.stewardStore}

		rec := caller.call(t, f, f.second)
		assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		events := f.env(f.second).auditActions(t, caller.failureAudit)
		require.Len(t, events, 1)
		assert.Equal(t, true, events[0].Details["rollback_failed"])
	})
}

// reassignFaultStore is the pending store that fails to approve an entry, and to point an entry at
// another steward ID than allowed.
type reassignFaultStore struct {
	approvalFaultStore
	allowed string
}

func (s reassignFaultStore) ReassignPendingSteward(ctx context.Context, pendingID, stewardID string) error {
	if stewardID != s.allowed {
		return errRecordFault
	}
	return s.approvalFaultStore.ReassignPendingSteward(ctx, pendingID, stewardID)
}

// approvedByAnotherStore is the pending store where another operator approves the entry first.
type approvedByAnotherStore struct {
	business.PendingRegistrationStore
}

func (s approvedByAnotherStore) UpdateStatus(ctx context.Context, pendingID, status string) error {
	if err := s.PendingRegistrationStore.UpdateStatus(ctx, pendingID, status); err != nil {
		return err
	}
	return business.ErrPendingRegistrationNotFound
}

func TestStewardRevocation_MoveThatCannotPutTheEntryBack(t *testing.T) {
	stores := map[string]func(business.PendingRegistrationStore) business.PendingRegistrationStore{
		"store failure": func(s business.PendingRegistrationStore) business.PendingRegistrationStore {
			return reassignFaultStore{approvalFaultStore{s}, revSubject}
		},
		"approved by another operator": func(s business.PendingRegistrationStore) business.PendingRegistrationStore {
			return approvedByAnotherStore{s}
		},
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			f := newRevocationCluster(t)
			addActive(t, f)
			f.env(f.first).addPending(t, revPending, cloneTenant, revSubject, cloneDeviceB)
			provisionedSerial(t, f.first, revSubject)
			f.second.server.pendingStore = store(f.second.server.pendingStore)

			rec := callMove(revSubject)(t, f, f.second)
			assert.GreaterOrEqual(t, rec.Code, http.StatusConflict, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "still names this steward")
			assert.Equal(t, cloneDeviceA, f.record(t, revSubject).DeviceID)
			events := f.env(f.second).auditActions(t, auditActionIdentityMoved)
			require.Len(t, events, 1)
			assert.Equal(t, true, events[0].Details["rollback_failed"])
		})
	}
}

// baselineFaultStore is a real steward store that cannot write a provenance baseline.
type baselineFaultStore struct {
	business.StewardStore
}

func (baselineFaultStore) SetStewardProvenance(context.Context, string, string) error {
	return errRecordFault
}

func TestStewardRevocation_MoveThatCannotTakeTheQueuedEntry(t *testing.T) {
	f := newRevocationCluster(t)
	addActive(t, f)
	f.env(f.first).addPending(t, revPending, cloneTenant, revSubject, cloneDeviceB)
	serial := provisionedSerial(t, f.first, revSubject)
	f.second.server.pendingStore = reassignFaultStore{approvalFaultStore{f.second.server.pendingStore}, ""}

	rec := callMove(revSubject)(t, f, f.second)
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "was not moved. No certificate was revoked")
	assert.NotContains(t, rec.Body.String(), "queued entry")
	assert.Equal(t, cloneDeviceA, f.record(t, revSubject).DeviceID)
	f.requireRevocation(t, false, serial)
	events := f.env(f.second).auditActions(t, auditActionIdentityMoved)
	require.Len(t, events, 1)
	assert.Equal(t, "reassign_failed", events[0].Details["failure"])
	assert.NotContains(t, events[0].Details, "rollback_failed")
}

// A link that stops after it revoked certificates names them in its audit event.
func TestStewardRevocation_StoppedLinkNamesWhatItRevoked(t *testing.T) {
	t.Run("the entry is not approved", func(t *testing.T) {
		f := newRevocationCluster(t)
		addLockedCopy(revSubject)(t, f)
		provisionedSerial(t, f.first, revQueued)
		serial := provisionedSerial(t, f.first, revSubject)
		f.second.server.pendingStore = approvalFaultStore{f.second.server.pendingStore}

		rec := callMove(revSubject)(t, f, f.second)
		assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		events := f.env(f.second).auditActions(t, auditActionLinkFailed)
		require.Len(t, events, 1)
		assert.Equal(t, revSubject, events[0].Details["revoked_steward_id"])
		assert.Contains(t, events[0].Details["revoked_serials"], serial)
		assert.NotEmpty(t, events[0].Details["copy_revoked_serials"])
		assert.Equal(t, revQueued, f.queued(t).StewardID, "the entry names the copy again")
	})
	t.Run("the current certificate of the copy is not known", func(t *testing.T) {
		f := newRevocationCluster(t)
		addLockedCopy(revSubject)(t, f)
		provisionedSerial(t, f.first, revSubject)
		serial := generateClient(t, f.second, revQueued, 1, nil)

		rec := callMove(revSubject)(t, f, f.second)
		requireNotFoundAnswer(t, rec)
		assert.Contains(t, rec.Body.String(), "locked copy "+revQueued)
		assert.Contains(t, rec.Body.String(), "ban the copy")
		assert.NotContains(t, rec.Body.String(), "decommission")
		events := f.env(f.second).auditActions(t, auditActionLinkFailed)
		require.Len(t, events, 1)
		assert.Equal(t, revQueued, events[0].Details["revoked_steward_id"])
		assert.Contains(t, events[0].Details["revoked_serials"], serial)
	})
}

func (f *revocationCluster) queued(t *testing.T) *business.PendingRegistrationEntry {
	t.Helper()
	entry, err := f.first.server.pendingStore.GetPendingByID(context.Background(), revPending)
	require.NoError(t, err)
	return entry
}

// The steward connects after the link found no current certificate for the old identity and before
// the link revokes.
func TestStewardRevocation_LinkCountsItsOwnRevocations(t *testing.T) {
	f := newRevocationCluster(t)
	addLockedCopy(revSubject)(t, f)
	provisionedSerial(t, f.first, revQueued)
	serial := generateClient(t, f.first, revSubject, 1, nil)
	store := f.second.failRecords()
	store.prefixes = []string{}
	store.afterList = func() { f.first.server.ObserveAcceptedPeer(context.Background(), revSubject, serial) }

	rec := callMove(revSubject)(t, f, f.second)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data moveIdentityResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, []string{serial}, resp.Data.RevokedSerials)
	assert.Empty(t, resp.Data.PreviouslyRevokedSerials)
	require.NotNil(t, resp.Data.CurrentCertificate)
	assert.Equal(t, certificateRevokedNow, resp.Data.CurrentCertificate.State)
}
